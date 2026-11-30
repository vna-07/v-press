# src/vpress/io.py
"""
VPA-1 physical I/O layer.

This module handles the physical archive file: core header, two slot
table copies, manifest blob, and chunk section. It is the only module
that touches file descriptors.

Responsibilities:

  * Bootstrap sequence for slot-table selection (see below).
  * Verify admin_pubkey_hash against the active slot table.
  * Verify the slot-table Ed25519 signature against the admin pubkey.
  * Atomic writes via tempfile + fsync + os.replace.
  * Bounds-check manifest_len BEFORE the read (prevents 4 GiB alloc).
  * Expose file_size and chunk_offset so the caller can detect trailing
    bytes after manifest decryption (that check lives in archive.py).

Bootstrap sequence (fixed per REVIEW_v0.1):

  1. Read 80-byte core header. Parse and validate.
  2. Read both 6144-byte slot-table copies (treat each as bytes;
     parse failures do NOT abort — the other copy may be valid).
  3. For each copy that parses:
       a. Find the type-0x03 ADMIN slot.
       b. Verify SHA-256(admin_ed25519_pubkey) == admin_pubkey_hash.
       c. Verify the slot-table Ed25519 signature with that pubkey.
     Copies that fail any step are discarded.
  4. If both copies survive, verify their admin pubkeys agree.
  5. Call select_active() on the survivors. If both survive and have
     equal generation, their signed regions MUST be byte-identical.
  6. Read manifest length, bounds-check, read manifest body.

A tampered header that changes admin_pubkey_hash is caught because
either (a) the slot-table signatures won't verify, or (b) the chunks
won't verify (the header is AAD for chunks). This is documented in
SPEC §9.
"""

from __future__ import annotations

import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from .crypto import derive_pubkey_hash, verify_slot_table
from .format import (
    HEADER_SIZE,
    SLOT_TABLE_SIZE,
    CoreHeader,
    FormatError,
    GenerationError,
    SignatureError,
    SlotLayoutError,
    SlotTable,
    SlotType,
    select_active,
)

# =====================================================================
# Constants
# =====================================================================

MANIFEST_LEN_FIELD_SIZE = 4
MIN_MANIFEST_LEN = 28                                    # 12-byte nonce + 16-byte tag
MAX_MANIFEST_LEN = 64 * 1024 * 1024                      # 64 MiB per SPEC §8.10

PREAMBLE_SIZE = HEADER_SIZE + 2 * SLOT_TABLE_SIZE + MANIFEST_LEN_FIELD_SIZE

# =====================================================================
# RawArchive
# =====================================================================

@dataclass(frozen=True)
class RawArchive:
    """
    Physical structure of an archive, as read from disk.

    `manifest_blob` includes the 4-byte length prefix, so it can be
    passed directly to `crypto.decrypt_manifest`.

    `chunk_offset` is the absolute file offset where the chunk section
    begins. The caller seeks there to read chunks.

    `file_size` is the total file size on disk. Trailing bytes are
    detected by comparing `file_size - chunk_offset` against the
    manifest's `sum(chunks_bytes)` after manifest decryption.
    """
    header: CoreHeader
    slot_table: SlotTable
    manifest_blob: bytes
    chunk_offset: int
    file_size: int

    @property
    def chunk_section_size(self) -> int:
        return self.file_size - self.chunk_offset


# =====================================================================
# Admin-slot lookup
# =====================================================================

def _find_admin_slot(table: SlotTable):
    """Return the single type-0x03 slot, or raise FormatError."""
    for slot in table.slots:
        if slot.type == SlotType.ADMIN:
            return slot
    raise FormatError("no ADMIN slot in slot table")


# =====================================================================
# Bootstrap: parse + verify one slot-table copy
# =====================================================================

def _try_full_verify(
    header: CoreHeader, table_data: bytes
) -> tuple[Optional[SlotTable], Optional[bytes]]:
    """
    Try to parse and fully verify one slot-table copy.

    Returns (table, admin_pubkey) on success, (None, None) on any
    failure. Failure covers parse errors, missing ADMIN slot, admin
    hash mismatch, and signature failure. A failure here means "this
    copy is unusable", not "the archive is invalid" — the other copy
    may still be valid.
    """
    try:
        table = SlotTable.from_bytes(table_data)
    except (FormatError, SlotLayoutError):
        return None, None

    try:
        admin_slot = _find_admin_slot(table)
    except FormatError:
        return None, None

    admin_pubkey = admin_slot.admin_ed25519_pubkey
    if derive_pubkey_hash(admin_pubkey) != header.admin_pubkey_hash:
        return None, None

    try:
        verify_slot_table(table, admin_pubkey)
    except Exception:
        return None, None

    return table, admin_pubkey


# =====================================================================
# read_archive
# =====================================================================

def read_archive(path: os.PathLike | str) -> RawArchive:
    """
    Read and verify the physical structure of a VPA-1 archive.

    Does NOT decrypt the manifest or chunks. Does NOT write anything.
    After this returns, the caller has enough to verify the archive's
    structure and, with unlock material, decrypt the manifest.
    """
    path = Path(path)
    try:
        file_size = path.stat().st_size
    except FileNotFoundError as e:
        raise FormatError(f"archive not found: {path}") from e

    min_size = PREAMBLE_SIZE + MIN_MANIFEST_LEN
    if file_size < min_size:
        raise FormatError(
            f"file too small: {file_size} bytes (minimum {min_size})"
        )

    with open(path, "rb") as f:
        # 1. Core header
        header_data = f.read(HEADER_SIZE)
        if len(header_data) != HEADER_SIZE:
            raise FormatError(
                f"short read on header: got {len(header_data)}"
            )
        header = CoreHeader.from_bytes(header_data)

        # 2. Both slot-table copies
        slot_a_data = f.read(SLOT_TABLE_SIZE)
        slot_b_data = f.read(SLOT_TABLE_SIZE)
        if (len(slot_a_data) != SLOT_TABLE_SIZE
                or len(slot_b_data) != SLOT_TABLE_SIZE):
            raise FormatError("short read on slot tables")

        # 3. Bootstrap verification
        table_a, pub_a = _try_full_verify(header, slot_a_data)
        table_b, pub_b = _try_full_verify(header, slot_b_data)

        if table_a is None and table_b is None:
            raise SignatureError(
                "no slot-table copy passes admin hash and signature checks"
            )
        if (table_a is not None and table_b is not None
                and pub_a != pub_b):
            raise FormatError(
                "slot-table copies have inconsistent admin pubkeys"
            )

        admin_pubkey = pub_a if pub_a is not None else pub_b

        # 4. Active-copy selection
        try:
            active = select_active(table_a, table_b, admin_pubkey)
        except GenerationError as e:
            raise FormatError(f"slot-table selection failed: {e}") from e
        except SignatureError:
            # select_active re-verifies; since we already verified, this
            # shouldn't happen, but convert to a clearer error if it does.
            raise FormatError(
                "slot-table signature failed during selection "
                "(internal consistency error)"
            )

        # 5. Manifest length prefix — bounds-check BEFORE the read
        manifest_len_data = f.read(MANIFEST_LEN_FIELD_SIZE)
        if len(manifest_len_data) != MANIFEST_LEN_FIELD_SIZE:
            raise FormatError("short read on manifest length prefix")
        (manifest_len,) = struct.unpack(">I", manifest_len_data)

        if not (MIN_MANIFEST_LEN <= manifest_len <= MAX_MANIFEST_LEN):
            raise FormatError(
                f"manifest_len {manifest_len} out of range "
                f"[{MIN_MANIFEST_LEN}, {MAX_MANIFEST_LEN}]"
            )

        chunk_offset = PREAMBLE_SIZE + manifest_len
        if chunk_offset > file_size:
            raise FormatError(
                f"manifest_len {manifest_len} implies chunk_offset "
                f"{chunk_offset} > file size {file_size}"
            )

        # 6. Manifest body
        manifest_body = f.read(manifest_len)
        if len(manifest_body) != manifest_len:
            raise FormatError(
                f"short read on manifest: got {len(manifest_body)}, "
                f"expected {manifest_len}"
            )

    return RawArchive(
        header=header,
        slot_table=active,
        manifest_blob=manifest_len_data + manifest_body,
        chunk_offset=chunk_offset,
        file_size=file_size,
    )


# =====================================================================
# Validation for the two slot-table copies being written
# =====================================================================

def _validate_slot_pair(slot_a: SlotTable, slot_b: SlotTable) -> None:
    """
    Sanity checks before writing both copies.

    * Both must be signed.
    * Both must have an ADMIN slot with matching Ed25519 pubkeys.
    * If generations are equal, signed regions MUST be byte-identical
      (this is the "fresh archive" case: two identical copies at gen N).
    * If generations differ, no further check — the higher one wins
      on read, the lower is a fallback.
    """
    if not slot_a.signature:
        raise SignatureError("slot_a is not signed")
    if not slot_b.signature:
        raise SignatureError("slot_b is not signed")

    admin_a = _find_admin_slot(slot_a)
    admin_b = _find_admin_slot(slot_b)
    if admin_a.admin_ed25519_pubkey != admin_b.admin_ed25519_pubkey:
        raise ValueError(
            "slot-table copies have different admin pubkeys; "
            "both must be signed by the same admin key"
        )

    if slot_a.generation == slot_b.generation:
        if slot_a.unsigned_bytes() != slot_b.unsigned_bytes():
            raise ValueError(
                f"slot tables both have generation {slot_a.generation} "
                "but their signed regions differ; use distinct "
                "generations (N and N-1, or 0xFFFFFFFF for the "
                "inactive copy)"
            )


# =====================================================================
# write_archive
# =====================================================================

def write_archive(
    path: os.PathLike | str,
    header: CoreHeader,
    slot_a: SlotTable,
    slot_b: SlotTable,
    manifest_blob: bytes,
    chunk_iter: Iterator[bytes],
    *,
    temp_dir: Optional[os.PathLike | str] = None,
    force: bool = False,
) -> None:
    """
    Atomically write a VPA-1 archive.

    Steps:
      1. Write to a tempfile in the same directory (or temp_dir).
      2. fsync the tempfile.
      3. os.replace the tempfile onto `path`.

    If `chunk_iter` raises partway through, the tempfile is removed and
    no partial archive is published. If `os.replace` fails, the
    tempfile is removed.

    `manifest_blob` must include the 4-byte length prefix, as produced
    by `crypto.encrypt_manifest`.

    `force=False` refuses to overwrite an existing file.
    """
    path = Path(path)
    if not force and path.exists():
        raise FileExistsError(f"{path} already exists")

    # Manifest blob well-formedness
    if len(manifest_blob) < MANIFEST_LEN_FIELD_SIZE:
        raise ValueError(
            "manifest_blob must start with a 4-byte length prefix"
        )
    (claimed_len,) = struct.unpack(">I", manifest_blob[:MANIFEST_LEN_FIELD_SIZE])
    actual_body_len = len(manifest_blob) - MANIFEST_LEN_FIELD_SIZE
    if claimed_len != actual_body_len:
        raise ValueError(
            f"manifest_blob length prefix says {claimed_len}, "
            f"actual body is {actual_body_len}"
        )
    if not (MIN_MANIFEST_LEN <= claimed_len <= MAX_MANIFEST_LEN):
        raise ValueError(
            f"manifest_len {claimed_len} out of range "
            f"[{MIN_MANIFEST_LEN}, {MAX_MANIFEST_LEN}]"
        )

    _validate_slot_pair(slot_a, slot_b)

    temp_dir = Path(temp_dir) if temp_dir else path.parent
    fd, temp_path = tempfile.mkstemp(
        prefix=".vpress-", suffix=".tmp", dir=temp_dir,
    )
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(header.to_bytes())
            f.write(slot_a.signed_bytes())
            f.write(slot_b.signed_bytes())
            f.write(manifest_blob)
            for chunk in chunk_iter:
                f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_path, path)
    except BaseException:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise