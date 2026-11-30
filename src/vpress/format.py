# src/vpress/format.py
"""
VPA-1 binary format: core header, slot table, slot records.

This module is the ground truth for on-disk layout. It is deliberately
pure: no I/O, no key generation, no signing beyond calling a provided
signing callable. Everything here round-trips byte-for-byte, and every
reject condition from SPEC §5.8 is enforced in a `from_bytes` method.

Design notes (see docs/REVIEW_v0.1.md for what changed from the draft):

  * Manifest AAD is the core header ONLY. The slot table is not in the
    AAD, so slot add/remove does not invalidate the manifest tag.
  * Slot record is 160 bytes: 16-byte preamble + 64-byte meta + 80-byte
    payload. The admin slot carries both an X25519 `enc` (so admin can
    unwrap the DEK) and an Ed25519 `ed25519_pubkey` (so readers can
    verify the slot-table signature without an external lookup).
  * The Ed25519 signature at the end of the table signs
    SIG_DOMAIN || bytes[0:6080]. v0.2 log signatures must use a
    different SIG_DOMAIN.
  * Slot table is 6144 bytes: 8 header + 5120 slots + 952 padding +
    64 signature. Signed region is 6080 bytes.
  * Generation: 0xFFFFFFFF means "this copy is invalid; use the other".
    A generation of 0xFFFFFFFE is the max writable. If both copies are
    valid and have equal generations, their signed regions MUST be
    byte-identical (this is checked by the I/O layer, not here).

Reference: docs/SPEC.md §5 and §6.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Callable, Optional

# =====================================================================
# Constants
# =====================================================================

MAGIC = b"VPRESS"
VERSION_MAJOR = 1
VERSION_MINOR = 0

# Core header
HEADER_SIZE = 80
HEADER_OFFSET_MAGIC = 0x00
HEADER_OFFSET_VERSION_MAJOR = 0x06
HEADER_OFFSET_VERSION_MINOR = 0x07
HEADER_OFFSET_ARCHIVE_ID = 0x08
HEADER_OFFSET_CODEC = 0x18
HEADER_OFFSET_CHUNK_SIZE = 0x19
HEADER_OFFSET_FLAGS = 0x1D
HEADER_OFFSET_PARENT_ARCHIVE_ID = 0x1E
HEADER_OFFSET_RESERVED = 0x2E
HEADER_OFFSET_ADMIN_HASH = 0x30

# Slot table
SLOT_TABLE_SIZE = 6144
SLOT_TABLE_HEADER_SIZE = 8
SLOT_RECORD_SIZE = 160
SLOT_META_SIZE = 64
SLOT_PAYLOAD_SIZE = 80
SLOT_COUNT = 32
SIGNATURE_SIZE = 64
SIGNED_REGION_SIZE = SLOT_TABLE_SIZE - SIGNATURE_SIZE           # 6080
SLOTS_REGION_SIZE = SLOT_RECORD_SIZE * SLOT_COUNT               # 5120
PADDING_SIZE = SIGNED_REGION_SIZE - SLOT_TABLE_HEADER_SIZE - SLOTS_REGION_SIZE  # 952

# Slot record offsets
SLOT_OFF_TYPE       = 0x00
SLOT_OFF_ROLE       = 0x01
SLOT_OFF_RESERVED   = 0x02
SLOT_OFF_KEY_ID     = 0x08
SLOT_OFF_META       = 0x10
SLOT_OFF_PAYLOAD    = 0x50

# Slot table offsets
ST_OFF_GENERATION   = 0x00
ST_OFF_N_SLOTS      = 0x04
ST_OFF_LOG_PRESENT  = 0x05
ST_OFF_RESERVED     = 0x06
ST_OFF_SLOTS        = 0x08
ST_OFF_PADDING      = SLOT_TABLE_HEADER_SIZE + SLOTS_REGION_SIZE  # 5128
ST_OFF_SIGNATURE    = SIGNED_REGION_SIZE                          # 6080

# Generation
MAX_GENERATION      = 0xFFFFFFFE
INVALID_GENERATION  = 0xFFFFFFFF

# Chunk
MIN_CHUNK_SIZE = 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024

# Argon2 bounds (per-slot, so no "--kdf-low" concept is needed)
MIN_ARGON2_MEM_EXP    = 12  # 4 MiB
MAX_ARGON2_MEM_EXP    = 22  # 4 GiB
DEFAULT_ARGON2_MEM_EXP = 17  # 128 MiB — the recommended AND default
MIN_ARGON2_TIME = 1
MAX_ARGON2_TIME = 10
DEFAULT_ARGON2_TIME = 3
MIN_ARGON2_PAR = 1
MAX_ARGON2_PAR = 4
DEFAULT_ARGON2_PAR = 1

# Domain separation for slot-table signature (v0.2 log signatures use a
# DIFFERENT domain so the two cannot cross-verify).
SIG_DOMAIN = b"VPRESS-SLOT-TABLE-V1\x00"

# =====================================================================
# Exceptions — one subclass per reject class, so tests can assert on kind
# =====================================================================

class FormatError(ValueError):
    """Base class for all format-level rejections."""

class MagicError(FormatError):
    pass

class VersionError(FormatError):
    pass

class FieldRangeError(FormatError):
    pass

class ReservedNonZeroError(FormatError):
    pass

class SlotCountError(FormatError):
    pass

class SlotTypeError(FormatError):
    pass

class SlotRoleError(FormatError):
    pass

class SlotLayoutError(FormatError):
    pass

class SignatureError(FormatError):
    pass

class GenerationError(FormatError):
    pass

# =====================================================================
# Enums
# =====================================================================

class Codec(IntEnum):
    NONE = 0x00
    ZSTD = 0x01
    LZMA = 0x02


class SlotType(IntEnum):
    PASSPHRASE = 0x01
    HPKE       = 0x02
    ADMIN      = 0x03
    HYBRID_PQ  = 0x04   # reserved for v1.0; v0.1 readers MUST reject


class SlotRole(IntEnum):
    RECIPIENT = 0x00
    ESCROW    = 0x01
    ADMIN     = 0x02


# =====================================================================
# CoreHeader
# =====================================================================

@dataclass(frozen=True)
class CoreHeader:
    """
    The 80-byte immutable header. This is the ONLY AAD for chunks and for
    the manifest, so it must never change after creation.

    The admin_pubkey_hash pins the archive's admin signing identity. A
    reader verifies this by hashing the Ed25519 pubkey found in the
    type-0x03 slot and comparing.
    """

    archive_id: bytes              # 16 bytes, random per archive
    codec: Codec                   # 1 byte
    chunk_size: int                # 4 bytes, 1024..16 MiB
    admin_pubkey_hash: bytes       # 32 bytes, SHA-256 of admin Ed25519 pubkey

    def __post_init__(self) -> None:
        if len(self.archive_id) != 16:
            raise FieldRangeError(
                f"archive_id must be 16 bytes, got {len(self.archive_id)}"
            )
        if len(self.admin_pubkey_hash) != 32:
            raise FieldRangeError(
                f"admin_pubkey_hash must be 32 bytes, "
                f"got {len(self.admin_pubkey_hash)}"
            )
        if not isinstance(self.codec, Codec):
            raise FieldRangeError(f"codec must be a Codec, got {self.codec!r}")
        if not (MIN_CHUNK_SIZE <= self.chunk_size <= MAX_CHUNK_SIZE):
            raise FieldRangeError(
                f"chunk_size must be in [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}], "
                f"got {self.chunk_size}"
            )

    def to_bytes(self) -> bytes:
        return (
            MAGIC
            + bytes([VERSION_MAJOR, VERSION_MINOR])
            + self.archive_id
            + bytes([int(self.codec)])
            + struct.pack(">I", self.chunk_size)
            + b"\x00"                     # flags: must be zero in v0.1
            + b"\x00" * 16                # parent_archive_id: zero in v0.1
            + b"\x00\x00"                 # reserved
            + self.admin_pubkey_hash
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "CoreHeader":
        if len(data) != HEADER_SIZE:
            raise FormatError(f"core header must be {HEADER_SIZE} bytes, got {len(data)}")

        if data[HEADER_OFFSET_MAGIC:HEADER_OFFSET_MAGIC + 6] != MAGIC:
            raise MagicError(f"bad magic: {data[0:6]!r}")

        if data[HEADER_OFFSET_VERSION_MAJOR] != VERSION_MAJOR:
            raise VersionError(
                f"unsupported major version {data[HEADER_OFFSET_VERSION_MAJOR]}"
            )
        if data[HEADER_OFFSET_VERSION_MINOR] != VERSION_MINOR:
            raise VersionError(
                f"unsupported minor version {data[HEADER_OFFSET_VERSION_MINOR]}"
            )

        codec_byte = data[HEADER_OFFSET_CODEC]
        try:
            codec = Codec(codec_byte)
        except ValueError:
            raise FieldRangeError(f"unknown codec {codec_byte:#04x}") from None

        (chunk_size,) = struct.unpack(
            ">I", data[HEADER_OFFSET_CHUNK_SIZE:HEADER_OFFSET_CHUNK_SIZE + 4]
        )
        if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
            raise FieldRangeError(
                f"chunk_size {chunk_size} out of range "
                f"[{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
            )

        if data[HEADER_OFFSET_FLAGS] != 0:
            raise ReservedNonZeroError(
                f"flags must be zero in v0.1, got {data[HEADER_OFFSET_FLAGS]:#04x}"
            )

        if data[HEADER_OFFSET_PARENT_ARCHIVE_ID:
                HEADER_OFFSET_PARENT_ARCHIVE_ID + 16] != b"\x00" * 16:
            raise ReservedNonZeroError(
                "parent_archive_id must be zero in v0.1"
            )

        if data[HEADER_OFFSET_RESERVED:HEADER_OFFSET_RESERVED + 2] != b"\x00\x00":
            raise ReservedNonZeroError("reserved bytes must be zero")

        return cls(
            archive_id=data[HEADER_OFFSET_ARCHIVE_ID:HEADER_OFFSET_ARCHIVE_ID + 16],
            codec=codec,
            chunk_size=chunk_size,
            admin_pubkey_hash=data[HEADER_OFFSET_ADMIN_HASH:HEADER_OFFSET_ADMIN_HASH + 32],
        )


# =====================================================================
# Slot
# =====================================================================

@dataclass(frozen=True)
class Slot:
    """
    A single 160-byte slot record.

    The `meta` and `payload` layouts are type-dependent; per-type
    constructors (`passphrase`, `hpke`, `admin`) build validated instances
    and per-type accessors decode the fields.

    Reserved bytes in meta/payload MUST be zero when written. The reader
    tolerates non-zero reserved bytes inside `meta` and `payload` (they
    are covered by the slot-table signature, so an attacker who can
    tamper with them is already an admin). This matches the split between
    "structural" and "opaque" bytes.
    """

    type: SlotType
    role: SlotRole
    key_id: bytes           # 8 bytes
    meta: bytes             # 64 bytes
    payload: bytes          # 80 bytes

    def __post_init__(self) -> None:
        if len(self.key_id) != 8:
            raise FieldRangeError(f"key_id must be 8 bytes, got {len(self.key_id)}")
        if len(self.meta) != SLOT_META_SIZE:
            raise FieldRangeError(
                f"meta must be {SLOT_META_SIZE} bytes, got {len(self.meta)}"
            )
        if len(self.payload) != SLOT_PAYLOAD_SIZE:
            raise FieldRangeError(
                f"payload must be {SLOT_PAYLOAD_SIZE} bytes, got {len(self.payload)}"
            )
        self._validate_type_role_pairing()
        self._validate_type_specific()

    def _validate_type_role_pairing(self) -> None:
        if self.type == SlotType.ADMIN and self.role != SlotRole.ADMIN:
            raise SlotRoleError(
                f"admin slot must have role ADMIN, got {self.role.name}"
            )
        if self.type != SlotType.ADMIN and self.role == SlotRole.ADMIN:
            raise SlotRoleError(
                f"role ADMIN requires slot type ADMIN, got {self.type.name}"
            )

    def _validate_type_specific(self) -> None:
        if self.type == SlotType.HYBRID_PQ:
            raise SlotTypeError(
                "HYBRID_PQ slots are reserved for v0.2 and rejected in v0.1"
            )
        if self.type == SlotType.PASSPHRASE:
            mem_exp, time, par = self.meta[0], self.meta[1], self.meta[2]
            if not (MIN_ARGON2_MEM_EXP <= mem_exp <= MAX_ARGON2_MEM_EXP):
                raise FieldRangeError(
                    f"argon2 mem_exp {mem_exp} out of range "
                    f"[{MIN_ARGON2_MEM_EXP}, {MAX_ARGON2_MEM_EXP}]"
                )
            if not (MIN_ARGON2_TIME <= time <= MAX_ARGON2_TIME):
                raise FieldRangeError(
                    f"argon2 time {time} out of range "
                    f"[{MIN_ARGON2_TIME}, {MAX_ARGON2_TIME}]"
                )
            if not (MIN_ARGON2_PAR <= par <= MAX_ARGON2_PAR):
                raise FieldRangeError(
                    f"argon2 par {par} out of range "
                    f"[{MIN_ARGON2_PAR}, {MAX_ARGON2_PAR}]"
                )
        # HPKE and ADMIN slots have no field-level constraints beyond length.

    def to_bytes(self) -> bytes:
        return (
            bytes([int(self.type), int(self.role)])
            + b"\x00" * 6
            + self.key_id
            + self.meta
            + self.payload
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "Slot":
        if len(data) != SLOT_RECORD_SIZE:
            raise SlotLayoutError(
                f"slot record must be {SLOT_RECORD_SIZE} bytes, got {len(data)}"
            )
        type_byte = data[SLOT_OFF_TYPE]
        role_byte = data[SLOT_OFF_ROLE]
        try:
            slot_type = SlotType(type_byte)
        except ValueError:
            raise SlotTypeError(
                f"unknown or reserved slot type {type_byte:#04x}"
            ) from None
        try:
            role = SlotRole(role_byte)
        except ValueError:
            raise SlotRoleError(f"unknown role {role_byte:#04x}") from None

        if data[SLOT_OFF_RESERVED:SLOT_OFF_RESERVED + 6] != b"\x00" * 6:
            raise ReservedNonZeroError("slot reserved bytes must be zero")

        return cls(
            type=slot_type,
            role=role,
            key_id=data[SLOT_OFF_KEY_ID:SLOT_OFF_KEY_ID + 8],
            meta=data[SLOT_OFF_META:SLOT_OFF_META + SLOT_META_SIZE],
            payload=data[SLOT_OFF_PAYLOAD:SLOT_OFF_PAYLOAD + SLOT_PAYLOAD_SIZE],
        )

    # ---- Per-type constructors ----

    @classmethod
    def passphrase(
        cls,
        *,
        key_id: bytes,
        salt: bytes,
        mem_exp: int = DEFAULT_ARGON2_MEM_EXP,
        time: int = DEFAULT_ARGON2_TIME,
        par: int = DEFAULT_ARGON2_PAR,
        wrapped_dek: bytes,
        role: SlotRole = SlotRole.RECIPIENT,
    ) -> "Slot":
        if len(salt) != 16:
            raise FieldRangeError(f"salt must be 16 bytes, got {len(salt)}")
        if len(wrapped_dek) != 40:
            raise FieldRangeError(
                f"AES-KWP wrapped DEK must be 40 bytes, got {len(wrapped_dek)}"
            )
        meta = (
            bytes([mem_exp, time, par])
            + salt
            + b"\x00" * (SLOT_META_SIZE - 3 - 16)
        )
        payload = wrapped_dek + b"\x00" * (SLOT_PAYLOAD_SIZE - 40)
        return cls(
            type=SlotType.PASSPHRASE,
            role=role,
            key_id=key_id,
            meta=meta,
            payload=payload,
        )

    @classmethod
    def hpke(
        cls,
        *,
        key_id: bytes,
        enc: bytes,
        sealed_dek: bytes,
        role: SlotRole = SlotRole.RECIPIENT,
    ) -> "Slot":
        if len(enc) != 32:
            raise FieldRangeError(f"HPKE enc must be 32 bytes, got {len(enc)}")
        if len(sealed_dek) != 48:
            raise FieldRangeError(
                f"HPKE sealed DEK must be 48 bytes, got {len(sealed_dek)}"
            )
        meta = enc + b"\x00" * (SLOT_META_SIZE - 32)
        payload = sealed_dek + b"\x00" * (SLOT_PAYLOAD_SIZE - 48)
        return cls(
            type=SlotType.HPKE,
            role=role,
            key_id=key_id,
            meta=meta,
            payload=payload,
        )

    @classmethod
    def admin(
        cls,
        *,
        key_id: bytes,
        enc: bytes,
        ed25519_pubkey: bytes,
        sealed_dek: bytes,
    ) -> "Slot":
        if len(enc) != 32:
            raise FieldRangeError(f"HPKE enc must be 32 bytes, got {len(enc)}")
        if len(ed25519_pubkey) != 32:
            raise FieldRangeError(
                f"Ed25519 pubkey must be 32 bytes, got {len(ed25519_pubkey)}"
            )
        if len(sealed_dek) != 48:
            raise FieldRangeError(
                f"HPKE sealed DEK must be 48 bytes, got {len(sealed_dek)}"
            )
        meta = enc + ed25519_pubkey
        payload = sealed_dek + b"\x00" * (SLOT_PAYLOAD_SIZE - 48)
        return cls(
            type=SlotType.ADMIN,
            role=SlotRole.ADMIN,
            key_id=key_id,
            meta=meta,
            payload=payload,
        )

    # ---- Typed accessors ----

    @property
    def passphrase_salt(self) -> bytes:
        if self.type != SlotType.PASSPHRASE:
            raise SlotTypeError("not a passphrase slot")
        return self.meta[3:19]

    @property
    def passphrase_kdf_params(self) -> tuple[int, int, int]:
        if self.type != SlotType.PASSPHRASE:
            raise SlotTypeError("not a passphrase slot")
        return self.meta[0], self.meta[1], self.meta[2]

    @property
    def wrapped_dek(self) -> bytes:
        if self.type == SlotType.PASSPHRASE:
            return self.payload[:40]
        if self.type in (SlotType.HPKE, SlotType.ADMIN):
            return self.payload[:48]
        raise SlotTypeError(f"no wrapped DEK for slot type {self.type.name}")

    @property
    def hpke_enc(self) -> bytes:
        if self.type not in (SlotType.HPKE, SlotType.ADMIN):
            raise SlotTypeError("not an HPKE-based slot")
        return self.meta[:32]

    @property
    def admin_ed25519_pubkey(self) -> bytes:
        if self.type != SlotType.ADMIN:
            raise SlotTypeError("not an admin slot")
        return self.meta[32:64]


# =====================================================================
# SlotTable
# =====================================================================

@dataclass(frozen=True)
class SlotTable:
    """
    A single 6144-byte slot table copy.

    Note that a SlotTable knows nothing about the *other* copy. The I/O
    layer is responsible for reading both copies, verifying both, and
    selecting the active one. See `select_active` for the rule.
    """

    generation: int
    log_present: bool
    slots: tuple[Slot, ...]     # length 1..SLOT_COUNT
    signature: bytes            # 64 bytes; empty until signed
    padding: bytes = field(default_factory=lambda: os.urandom(PADDING_SIZE))

    def __post_init__(self) -> None:
        if not (0 <= self.generation <= MAX_GENERATION):
            raise GenerationError(
                f"generation must be in [0, {MAX_GENERATION}], "
                f"got {self.generation}"
            )
        if not (1 <= len(self.slots) <= SLOT_COUNT):
            raise SlotCountError(
                f"slots must be 1..{SLOT_COUNT}, got {len(self.slots)}"
            )
        if len(self.padding) != PADDING_SIZE:
            raise FieldRangeError(
                f"padding must be {PADDING_SIZE} bytes, got {len(self.padding)}"
            )
        if self.signature and len(self.signature) != SIGNATURE_SIZE:
            raise SignatureError(
                f"signature must be {SIGNATURE_SIZE} bytes, got {len(self.signature)}"
            )
        # Exactly one admin slot
        admin_count = sum(1 for s in self.slots if s.type == SlotType.ADMIN)
        if admin_count != 1:
            raise SlotCountError(
                f"exactly one ADMIN slot required, got {admin_count}"
            )

    # ---- Serialization ----

    def unsigned_bytes(self) -> bytes:
        """The first 6080 bytes that are covered by the Ed25519 signature."""
        buf = bytearray(SIGNED_REGION_SIZE)
        struct.pack_into(">I", buf, ST_OFF_GENERATION, self.generation)
        buf[ST_OFF_N_SLOTS] = len(self.slots)
        buf[ST_OFF_LOG_PRESENT] = 1 if self.log_present else 0
        buf[ST_OFF_RESERVED:ST_OFF_RESERVED + 2] = b"\x00\x00"
        for i, slot in enumerate(self.slots):
            offset = ST_OFF_SLOTS + i * SLOT_RECORD_SIZE
            buf[offset:offset + SLOT_RECORD_SIZE] = slot.to_bytes()
        buf[ST_OFF_PADDING:ST_OFF_PADDING + PADDING_SIZE] = self.padding
        return bytes(buf)

    def signed_bytes(self) -> bytes:
        """Full 6144 bytes including signature (must be signed first)."""
        if len(self.signature) != SIGNATURE_SIZE:
            raise SignatureError("slot table is not signed")
        return self.unsigned_bytes() + self.signature

    def signing_payload(self) -> bytes:
        """Domain-separated payload to pass to Ed25519 sign/verify."""
        return SIG_DOMAIN + self.unsigned_bytes()

    def sign(self, sign_fn: Callable[[bytes], bytes]) -> "SlotTable":
        """
        Return a new SlotTable with `signature` set to `sign_fn(payload)`.

        `sign_fn` is expected to be `lambda msg: ed25519_sk.sign(msg)`.
        Kept as a callable so this module has no crypto dependency.
        """
        sig = sign_fn(self.signing_payload())
        if len(sig) != SIGNATURE_SIZE:
            raise SignatureError(
                f"sign_fn returned {len(sig)} bytes, expected {SIGNATURE_SIZE}"
            )
        return SlotTable(
            generation=self.generation,
            log_present=self.log_present,
            slots=self.slots,
            signature=sig,
            padding=self.padding,
        )

    # ---- Parsing ----

    @classmethod
    def from_bytes(cls, data: bytes) -> "SlotTable":
        if len(data) != SLOT_TABLE_SIZE:
            raise SlotLayoutError(
                f"slot table must be {SLOT_TABLE_SIZE} bytes, got {len(data)}"
            )

        (generation,) = struct.unpack(">I", data[ST_OFF_GENERATION:ST_OFF_GENERATION + 4])
        if generation > MAX_GENERATION:
            raise GenerationError(
                f"generation {generation:#010x} is invalid marker "
                f"(0x{INVALID_GENERATION:08x}); use select_active to handle"
            )

        n_slots = data[ST_OFF_N_SLOTS]
        if not (1 <= n_slots <= SLOT_COUNT):
            raise SlotCountError(f"n_slots must be 1..{SLOT_COUNT}, got {n_slots}")

        log_byte = data[ST_OFF_LOG_PRESENT]
        if log_byte not in (0, 1):
            raise FieldRangeError(f"log_present must be 0 or 1, got {log_byte}")
        log_present = bool(log_byte)

        if data[ST_OFF_RESERVED:ST_OFF_RESERVED + 2] != b"\x00\x00":
            raise ReservedNonZeroError("slot table reserved bytes must be zero")

        slots = []
        for i in range(n_slots):
            offset = ST_OFF_SLOTS + i * SLOT_RECORD_SIZE
            slots.append(Slot.from_bytes(data[offset:offset + SLOT_RECORD_SIZE]))

        padding = data[ST_OFF_PADDING:ST_OFF_PADDING + PADDING_SIZE]
        signature = data[ST_OFF_SIGNATURE:ST_OFF_SIGNATURE + SIGNATURE_SIZE]

        return cls(
            generation=generation,
            log_present=log_present,
            slots=tuple(slots),
            signature=signature,
            padding=padding,
        )

    # ---- Signature verification ----

    def verify_signature(self, admin_pubkey: bytes) -> None:
        """
        Verify the slot-table signature against `admin_pubkey`.

        The caller is responsible for first confirming that
        SHA-256(admin_pubkey) matches the core header's admin_pubkey_hash,
        AND that `admin_pubkey` matches the `admin_ed25519_pubkey` field
        of the type-0x03 slot. Both checks are cheap and MUST happen
        before trusting this signature.
        """
        # Imported lazily so format.py has no hard crypto dependency
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if len(self.signature) != SIGNATURE_SIZE:
            raise SignatureError("slot table is not signed")
        try:
            Ed25519PublicKey.from_public_bytes(admin_pubkey).verify(
                self.signature, self.signing_payload()
            )
        except InvalidSignature as e:
            raise SignatureError("slot-table signature invalid") from e


# =====================================================================
# Copy-selection rule
# =====================================================================

def select_active(
    copy_a: Optional[SlotTable],
    copy_b: Optional[SlotTable],
    admin_pubkey: bytes,
) -> SlotTable:
    """
    Select the active copy from two verified copies (either may be None
    if that copy failed to parse).

    The rule (SPEC §5.8, corrected):
      * If only one copy verifies, use it.
      * If both verify, use the copy with the HIGHER generation.
      * If both verify and have EQUAL generations, their signed regions
        MUST be byte-identical. If not, this is a corruption signature
        and we reject.
      * If neither verifies, raise.
    """
    for c in (copy_a, copy_b):
        if c is not None:
            c.verify_signature(admin_pubkey)

    if copy_a is None and copy_b is None:
        raise SignatureError("no slot table copy has a valid signature")
    if copy_a is None:
        return copy_b  # type: ignore[return-value]
    if copy_b is None:
        return copy_a

    if copy_a.generation > copy_b.generation:
        return copy_a
    if copy_b.generation > copy_a.generation:
        return copy_b

    # Equal generations: signed regions must be identical.
    if copy_a.unsigned_bytes() != copy_b.unsigned_bytes():
        raise GenerationError(
            "both slot table copies are valid and have equal generation "
            f"{copy_a.generation}, but their signed regions differ"
        )
    return copy_a