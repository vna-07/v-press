# src/vpress/crypto.py
"""
V-Press cryptographic layer.

All symmetric operations use `cryptography` primitives
(AES-256-GCM, HKDF-SHA256, AES-KWP, Ed25519, X25519).
Argon2id is via argon2-cffi.

HPKE (RFC 9180) is implemented in-house for the single combination
V-Press needs: DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM,
base mode, single message. This avoids a single-maintainer dependency
(pyhpke) for the code path that unwraps the DEK. Validation against the
RFC 9180 published test vectors lives in tests/unit/test_hpke.py.

Design notes (see docs/REVIEW_v0.1.md):

  * Manifest AAD is the CORE HEADER ONLY. The slot table is NOT in the
    AAD. Slot add/remove therefore does not invalidate the manifest tag.
  * Admin slots wrap the DEK via HPKE (same primitive as recipient
    slots), so an admin key holder is a genuine slot holder.
  * Slot-table signatures are Ed25519 over SIG_DOMAIN || unsigned_bytes,
    where SIG_DOMAIN is defined in vpress.format. v0.2 log signatures
    MUST use a different domain.
  * Chunk nonce = 11-byte big-endian counter || 1-byte final flag.
    Truncation is detectable because the final flag is in the nonce
    and therefore in the authentication tag.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass
from typing import Optional

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .format import (
    MAX_ARGON2_MEM_EXP,
    MAX_ARGON2_PAR,
    MAX_ARGON2_TIME,
    MIN_ARGON2_MEM_EXP,
    MIN_ARGON2_PAR,
    MIN_ARGON2_TIME,
    SignatureError,
    Slot,
    SlotRole,
    SlotTable,
    SlotType,
)

# =====================================================================
# Constants
# =====================================================================

DEK_LEN = 32
FILE_KEY_LEN = 32
MANIFEST_KEY_LEN = 32
KEY_ID_LEN = 8
PUBKEY_HASH_LEN = 32
GCM_TAG_LEN = 16
CHUNK_NONCE_LEN = 12
MANIFEST_NONCE_LEN = 12
MANIFEST_LEN_FIELD_SIZE = 4
CORE_HEADER_SIZE = 80

# HPKE (RFC 9180) — only the single combination V-Press needs
_HPKE_MODE_BASE = 0x00
_HPKE_KEM_ID = 0x0020  # DHKEM(X25519, HKDF-SHA256)
_HPKE_KDF_ID = 0x0001  # HKDF-SHA256
_HPKE_AEAD_ID = 0x0002  # AES-256-GCM
_HPKE_SUITE_ID = (
    b"HPKE"
    + _HPKE_KEM_ID.to_bytes(2, "big")
    + _HPKE_KDF_ID.to_bytes(2, "big")
    + _HPKE_AEAD_ID.to_bytes(2, "big")
)
_HPKE_SHARED_SECRET_LEN = 32
_HPKE_KEY_LEN = 32
_HPKE_NONCE_LEN = 12

# =====================================================================
# Exceptions
# =====================================================================

class CryptoError(Exception):
    """Base class for all crypto-layer errors."""

class DecryptionError(CryptoError):
    """AEAD tag verification failed (tampering or wrong key)."""

class SlotUnwrapError(CryptoError):
    """A slot could not be unwrapped (wrong credential or tampered slot)."""

class CryptoSignatureError(CryptoError):
    """An Ed25519 signature did not verify."""

# =====================================================================
# Keypair (X25519 for HPKE + Ed25519 for signing)
# =====================================================================

@dataclass(frozen=True)
class Keypair:
    """
    A V-Press keypair: X25519 for HPKE DEK unwrapping, Ed25519 for
    signing. Both keys are independent; there is no requirement that
    they derive from the same seed.

    Every participant (recipient, escrow, admin) gets both halves.
    In v0.1 only admins sign (slot tables); in v0.2 recipients will
    also sign log entries with the Ed25519 half. Shipping both halves
    now avoids a key-file format bump in v0.2.
    """

    x25519_sk: X25519PrivateKey
    ed25519_sk: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "Keypair":
        return cls(
            x25519_sk=X25519PrivateKey.generate(),
            ed25519_sk=Ed25519PrivateKey.generate(),
        )

    @property
    def x25519_pub_bytes(self) -> bytes:
        return self.x25519_sk.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

    @property
    def ed25519_pub_bytes(self) -> bytes:
        return self.ed25519_sk.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

    def pubkey_hash(self) -> bytes:
        """SHA-256 of the Ed25519 public key."""
        return _sha256(self.ed25519_pub_bytes)

# =====================================================================
# Hashing / ID helpers
# =====================================================================

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def derive_key_id(pubkey: bytes) -> bytes:
    """8-byte slot key identifier from a public key (truncated SHA-256)."""
    return _sha256(pubkey)[:KEY_ID_LEN]

def derive_pubkey_hash(pubkey: bytes) -> bytes:
    """32-byte full fingerprint (for the core header admin_pubkey_hash)."""
    return _sha256(pubkey)

# =====================================================================
# Key derivation
# =====================================================================

def derive_file_key(dek: bytes, archive_id: bytes, file_id: bytes) -> bytes:
    """
    Per-file AEAD key.
        salt = archive_id || file_id
        info = b"vpress-file-v1"
        L    = 32
    Chunks from one file cannot be decrypted with another file's key.
    """
    if len(dek) != DEK_LEN:
        raise ValueError(f"DEK must be {DEK_LEN} bytes, got {len(dek)}")
    if len(archive_id) != 16:
        raise ValueError(f"archive_id must be 16 bytes, got {len(archive_id)}")
    if len(file_id) != 16:
        raise ValueError(f"file_id must be 16 bytes, got {len(file_id)}")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=FILE_KEY_LEN,
        salt=archive_id + file_id,
        info=b"vpress-file-v1",
    ).derive(dek)

def derive_manifest_key(dek: bytes, archive_id: bytes) -> bytes:
    """
    Manifest AEAD key.
        salt = archive_id
        info = b"vpress-manifest-v1"
        L    = 32
    """
    if len(dek) != DEK_LEN:
        raise ValueError(f"DEK must be {DEK_LEN} bytes, got {len(dek)}")
    if len(archive_id) != 16:
        raise ValueError(f"archive_id must be 16 bytes, got {len(archive_id)}")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=MANIFEST_KEY_LEN,
        salt=archive_id,
        info=b"vpress-manifest-v1",
    ).derive(dek)

# =====================================================================
# HPKE (RFC 9180) — base mode, single-shot, DHKEM(X25519) + HKDF-SHA256 + AES-256-GCM
# =====================================================================

def _hpke_labeled_extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
    labeled_ikm = b"HPKE-v1" + _HPKE_SUITE_ID + label + ikm
    return hmac.new(salt, labeled_ikm, hashlib.sha256).digest()

def _hpke_labeled_expand(
    prk: bytes, label: bytes, info: bytes, length: int
) -> bytes:
    labeled_info = (
        length.to_bytes(2, "big")
        + b"HPKE-v1"
        + _HPKE_SUITE_ID
        + label
        + info
    )
    return HKDFExpand(
        algorithm=hashes.SHA256(), length=length, info=labeled_info
    ).derive(prk)

def _hpke_extract_and_expand(dh: bytes, kem_context: bytes) -> bytes:
    eae_prk = _hpke_labeled_extract(b"", b"eae_prk", dh)
    return _hpke_labeled_expand(
        eae_prk, b"shared_secret", kem_context, _HPKE_SHARED_SECRET_LEN
    )

def _hpke_key_schedule(
    shared_secret: bytes, info: bytes
) -> tuple[bytes, bytes]:
    """Returns (key, base_nonce) for mode_base, psk=b"", psk_id=b""."""
    psk_id_hash = _hpke_labeled_extract(b"", b"psk_id_hash", b"")
    info_hash = _hpke_labeled_extract(b"", b"info_hash", info)
    key_schedule_context = bytes([_HPKE_MODE_BASE]) + psk_id_hash + info_hash
    secret = _hpke_labeled_extract(shared_secret, b"secret", b"")
    key = _hpke_labeled_expand(
        secret, b"key", key_schedule_context, _HPKE_KEY_LEN
    )
    base_nonce = _hpke_labeled_expand(
        secret, b"base_nonce", key_schedule_context, _HPKE_NONCE_LEN
    )
    return key, base_nonce

def hpke_seal(
    recipient_pubkey: bytes, plaintext: bytes, info: bytes
) -> tuple[bytes, bytes]:
    """
    Single-shot HPKE base-mode seal.

    Returns (enc, ciphertext), where `enc` is the encapsulated ephemeral
    public key (32 bytes for X25519) and `ciphertext` is
    len(plaintext) + 16 bytes (AES-256-GCM tag).
    """
    if len(recipient_pubkey) != 32:
        raise ValueError(
            f"recipient_pubkey must be 32 bytes, got {len(recipient_pubkey)}"
        )
    sk_e = X25519PrivateKey.generate()
    pk_e = sk_e.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    dh = sk_e.exchange(X25519PublicKey.from_public_bytes(recipient_pubkey))
    kem_context = pk_e + recipient_pubkey
    shared_secret = _hpke_extract_and_expand(dh, kem_context)
    key, base_nonce = _hpke_key_schedule(shared_secret, info)
    ct = AESGCM(key).encrypt(base_nonce, plaintext, associated_data=b"")
    return pk_e, ct

def hpke_open(
    recipient_sk: X25519PrivateKey,
    enc: bytes,
    ciphertext: bytes,
    info: bytes,
) -> bytes:
    """Single-shot HPKE base-mode open. Raises DecryptionError on failure."""
    if len(enc) != 32:
        raise ValueError(f"enc must be 32 bytes, got {len(enc)}")
    try:
        pk_e = X25519PublicKey.from_public_bytes(enc)
        dh = recipient_sk.exchange(pk_e)
        recipient_pub = recipient_sk.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        kem_context = enc + recipient_pub
        shared_secret = _hpke_extract_and_expand(dh, kem_context)
        key, base_nonce = _hpke_key_schedule(shared_secret, info)
        return AESGCM(key).decrypt(base_nonce, ciphertext, associated_data=b"")
    except InvalidTag as e:
        raise DecryptionError("HPKE open: AEAD tag verification failed") from e

# =====================================================================
# Slot wrapping
# =====================================================================

def _hpke_slot_info(
    archive_id: bytes, slot_type: SlotType, key_id: bytes
) -> bytes:
    """HPKE info binds the slot to the archive and its own identity."""
    return archive_id + bytes([int(slot_type)]) + key_id

def create_passphrase_slot(
    dek: bytes,
    passphrase: bytes,
    *,
    mem_exp: int = 17,
    time: int = 3,
    par: int = 1,
    role: SlotRole = SlotRole.RECIPIENT,
) -> Slot:
    """
    Argon2id KDF → AES-KWP wrap of the DEK.

    The passphrase slot's key_id is RANDOM per archive (not derived from
    the passphrase), to prevent cross-archive passphrase correlation.
    See SPEC §9.4.
    """
    if not (MIN_ARGON2_MEM_EXP <= mem_exp <= MAX_ARGON2_MEM_EXP):
        raise ValueError(
            f"mem_exp {mem_exp} out of range "
            f"[{MIN_ARGON2_MEM_EXP}, {MAX_ARGON2_MEM_EXP}]"
        )
    if not (MIN_ARGON2_TIME <= time <= MAX_ARGON2_TIME):
        raise ValueError(
            f"time {time} out of range [{MIN_ARGON2_TIME}, {MAX_ARGON2_TIME}]"
        )
    if not (MIN_ARGON2_PAR <= par <= MAX_ARGON2_PAR):
        raise ValueError(
            f"par {par} out of range [{MIN_ARGON2_PAR}, {MAX_ARGON2_PAR}]"
        )
    if len(dek) != DEK_LEN:
        raise ValueError(f"DEK must be {DEK_LEN} bytes")
    if not passphrase:
        raise ValueError("passphrase must not be empty")

    salt = os.urandom(16)
    kek = hash_secret_raw(
        secret=passphrase,
        salt=salt,
        time_cost=time,
        memory_cost=1 << mem_exp,  # KiB
        parallelism=par,
        hash_len=32,
        type=Argon2Type.ID,
    )
    wrapped = aes_key_wrap(kek, dek)
    return Slot.passphrase(
        key_id=os.urandom(KEY_ID_LEN),
        salt=salt,
        mem_exp=mem_exp,
        time=time,
        par=par,
        wrapped_dek=wrapped,
        role=role,
    )

def unwrap_passphrase_slot(slot: Slot, passphrase: bytes) -> bytes:
    """Recover the DEK from a passphrase slot. Raises SlotUnwrapError."""
    if slot.type != SlotType.PASSPHRASE:
        raise SlotUnwrapError("not a passphrase slot")
    mem_exp, time, par = slot.passphrase_kdf_params
    salt = slot.passphrase_salt
    kek = hash_secret_raw(
        secret=passphrase,
        salt=salt,
        time_cost=time,
        memory_cost=1 << mem_exp,
        parallelism=par,
        hash_len=32,
        type=Argon2Type.ID,
    )
    try:
        dek = aes_key_unwrap(kek, slot.wrapped_dek)
    except InvalidUnwrap as e:
        raise SlotUnwrapError(
            "passphrase unwrap failed (wrong passphrase or tampered slot)"
        ) from e
    if len(dek) != DEK_LEN:
        raise SlotUnwrapError(
            f"unwrapped DEK is {len(dek)} bytes, expected {DEK_LEN}"
        )
    return dek

def create_hpke_slot(
    dek: bytes,
    recipient_pubkey: bytes,
    archive_id: bytes,
    *,
    role: SlotRole = SlotRole.RECIPIENT,
) -> Slot:
    """HPKE-sealed DEK under the recipient's X25519 public key."""
    if role == SlotRole.ADMIN:
        raise ValueError("use create_admin_slot for admin slots")
    if len(dek) != DEK_LEN:
        raise ValueError(f"DEK must be {DEK_LEN} bytes")
    key_id = derive_key_id(recipient_pubkey)
    info = _hpke_slot_info(archive_id, SlotType.HPKE, key_id)
    enc, sealed = hpke_seal(recipient_pubkey, dek, info)
    return Slot.hpke(key_id=key_id, enc=enc, sealed_dek=sealed, role=role)

def unwrap_hpke_slot(
    slot: Slot, recipient_sk: X25519PrivateKey, archive_id: bytes
) -> bytes:
    """Recover the DEK from an HPKE slot."""
    if slot.type != SlotType.HPKE:
        raise SlotUnwrapError("not an HPKE slot")
    info = _hpke_slot_info(archive_id, SlotType.HPKE, slot.key_id)
    try:
        dek = hpke_open(recipient_sk, slot.hpke_enc, slot.wrapped_dek, info)
    except DecryptionError as e:
        raise SlotUnwrapError(f"HPKE unwrap failed: {e}") from e
    if len(dek) != DEK_LEN:
        raise SlotUnwrapError(
            f"unwrapped DEK is {len(dek)} bytes, expected {DEK_LEN}"
        )
    return dek

def create_admin_slot(
    dek: bytes, admin: Keypair, archive_id: bytes
) -> Slot:
    """
    Admin slot: HPKE-sealed DEK (so admin can unwrap) + Ed25519 public
    key in meta (so readers can verify slot-table signatures). The
    admin key is a ROLE KEY, not a person's key — see docs/BRANDING.md.
    """
    if len(dek) != DEK_LEN:
        raise ValueError(f"DEK must be {DEK_LEN} bytes")
    key_id = derive_key_id(admin.ed25519_pub_bytes)
    info = _hpke_slot_info(archive_id, SlotType.ADMIN, key_id)
    enc, sealed = hpke_seal(admin.x25519_pub_bytes, dek, info)
    return Slot.admin(
        key_id=key_id,
        enc=enc,
        ed25519_pubkey=admin.ed25519_pub_bytes,
        sealed_dek=sealed,
    )

def unwrap_admin_slot(
    slot: Slot, admin: Keypair, archive_id: bytes
) -> bytes:
    """Recover the DEK from an admin slot (requires admin X25519 key)."""
    if slot.type != SlotType.ADMIN:
        raise SlotUnwrapError("not an admin slot")
    info = _hpke_slot_info(archive_id, SlotType.ADMIN, slot.key_id)
    try:
        dek = hpke_open(admin.x25519_sk, slot.hpke_enc, slot.wrapped_dek, info)
    except DecryptionError as e:
        raise SlotUnwrapError(f"admin HPKE unwrap failed: {e}") from e
    if len(dek) != DEK_LEN:
        raise SlotUnwrapError(
            f"unwrapped DEK is {len(dek)} bytes, expected {DEK_LEN}"
        )
    return dek

# =====================================================================
# Slot-table signing (Ed25519, domain-separated)
# =====================================================================

def sign_slot_table(table: SlotTable, admin: Keypair) -> SlotTable:
    """Sign the slot table with the admin Ed25519 key (domain-separated)."""
    return table.sign(admin.ed25519_sk.sign)

def verify_slot_table(
    table: SlotTable, admin_pubkey_bytes: bytes
) -> None:
    """
    Verify the slot-table signature against `admin_pubkey_bytes`.

    The caller MUST separately confirm:
      * SHA-256(admin_pubkey_bytes) == core_header.admin_pubkey_hash
      * admin_pubkey_bytes == slot(type=0x03).admin_ed25519_pubkey
    This function checks only the signature itself.
    """
    try:
        table.verify_signature(admin_pubkey_bytes)
    except SignatureError as e:
        raise CryptoSignatureError(str(e)) from e

# =====================================================================
# Chunk encryption (AES-256-GCM, nonce = counter || final_flag)
# =====================================================================

def _chunk_nonce(chunk_index: int, is_final: bool) -> bytes:
    """11-byte big-endian counter || 1-byte final flag."""
    if not (0 <= chunk_index < (1 << 88)):
        raise ValueError(f"chunk_index out of range: {chunk_index}")
    return chunk_index.to_bytes(11, "big") + (b"\x01" if is_final else b"\x00")

def chunk_encrypt(
    file_key: bytes,
    core_header_bytes: bytes,
    chunk_index: int,
    is_final: bool,
    plaintext: bytes,
) -> bytes:
    """AES-256-GCM encrypt one chunk. AAD is the 80-byte core header."""
    if len(file_key) != FILE_KEY_LEN:
        raise ValueError(f"file_key must be {FILE_KEY_LEN} bytes")
    if len(core_header_bytes) != CORE_HEADER_SIZE:
        raise ValueError(
            f"core_header_bytes must be {CORE_HEADER_SIZE} bytes"
        )
    nonce = _chunk_nonce(chunk_index, is_final)
    return AESGCM(file_key).encrypt(nonce, plaintext, associated_data=core_header_bytes)

def chunk_decrypt(
    file_key: bytes,
    core_header_bytes: bytes,
    chunk_index: int,
    is_final: bool,
    ciphertext: bytes,
) -> bytes:
    """AES-256-GCM decrypt one chunk. Raises DecryptionError on failure."""
    if len(file_key) != FILE_KEY_LEN:
        raise ValueError(f"file_key must be {FILE_KEY_LEN} bytes")
    if len(core_header_bytes) != CORE_HEADER_SIZE:
        raise ValueError(
            f"core_header_bytes must be {CORE_HEADER_SIZE} bytes"
        )
    nonce = _chunk_nonce(chunk_index, is_final)
    try:
        return AESGCM(file_key).decrypt(nonce, ciphertext, associated_data=core_header_bytes)
    except InvalidTag as e:
        raise DecryptionError(
            f"chunk {chunk_index} (final={is_final}) authentication failed"
        ) from e

# =====================================================================
# Manifest encryption (AES-256-GCM, AAD = core header ONLY)
# =====================================================================

def encrypt_manifest(
    dek: bytes,
    archive_id: bytes,
    core_header_bytes: bytes,
    manifest_plaintext: bytes,
) -> bytes:
    """
    Encrypt the manifest and return the on-disk blob:
        [4-byte length][12-byte nonce][ct][16-byte tag]

    AAD is the CORE HEADER ONLY. The slot table is NOT in the AAD, so
    slot add/remove does not invalidate the manifest. See REVIEW_v0.1.
    """
    if len(core_header_bytes) != CORE_HEADER_SIZE:
        raise ValueError(
            f"core_header_bytes must be {CORE_HEADER_SIZE} bytes"
        )
    manifest_key = derive_manifest_key(dek, archive_id)
    nonce = os.urandom(MANIFEST_NONCE_LEN)
    ct_and_tag = AESGCM(manifest_key).encrypt(
        nonce, manifest_plaintext, associated_data=core_header_bytes
    )
    total_len = MANIFEST_NONCE_LEN + len(ct_and_tag)
    return (
        total_len.to_bytes(MANIFEST_LEN_FIELD_SIZE, "big")
        + nonce
        + ct_and_tag
    )

def decrypt_manifest(
    dek: bytes,
    archive_id: bytes,
    core_header_bytes: bytes,
    manifest_blob: bytes,
) -> tuple[bytes, int]:
    """
    Decrypt a manifest blob. Returns (plaintext, bytes_consumed).

    `bytes_consumed` = 4 + manifest_len, so the caller knows where the
    chunk section begins (offset relative to the start of `manifest_blob`).
    """
    if len(core_header_bytes) != CORE_HEADER_SIZE:
        raise ValueError(
            f"core_header_bytes must be {CORE_HEADER_SIZE} bytes"
        )
    if len(manifest_blob) < MANIFEST_LEN_FIELD_SIZE:
        raise DecryptionError("manifest blob too short for length prefix")
    (manifest_len,) = struct.unpack(
        ">I", manifest_blob[:MANIFEST_LEN_FIELD_SIZE]
    )
    if manifest_len < MANIFEST_NONCE_LEN + GCM_TAG_LEN:
        raise DecryptionError(
            f"manifest_len {manifest_len} too small "
            f"(min {MANIFEST_NONCE_LEN + GCM_TAG_LEN})"
        )
    expected_total = MANIFEST_LEN_FIELD_SIZE + manifest_len
    if len(manifest_blob) < expected_total:
        raise DecryptionError(
            f"manifest blob truncated: need {expected_total}, "
            f"have {len(manifest_blob)}"
        )
    body = manifest_blob[MANIFEST_LEN_FIELD_SIZE:expected_total]
    nonce = body[:MANIFEST_NONCE_LEN]
    ct_and_tag = body[MANIFEST_NONCE_LEN:]
    manifest_key = derive_manifest_key(dek, archive_id)
    try:
        pt = AESGCM(manifest_key).decrypt(
            nonce, ct_and_tag, associated_data=core_header_bytes
        )
    except InvalidTag as e:
        raise DecryptionError("manifest authentication failed") from e
    return pt, expected_total

# =====================================================================
# Convenience
# =====================================================================

def generate_dek() -> bytes:
    return os.urandom(DEK_LEN)

def generate_archive_id() -> bytes:
    return os.urandom(16)

def generate_file_id() -> bytes:
    return os.urandom(16)