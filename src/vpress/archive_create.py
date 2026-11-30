# src/vpress/archive_create.py
"""
VPA-1 archive creation.

Pipeline:

  1. Validate credentials and inputs. Refuse if no recipient, escrow, or
     passphrase would be able to open the archive.
  2. Generate archive_id and DEK.
  3. Build and serialize the core header (immutable, AAD for chunks).
  4. Walk the source directory: refuse symlinks, FIFOs, sockets, and
     devices; emit every directory (including empty ones) as a `dir`
     entry; emit every regular file as a `file` entry.
  5. Pass 1 (per file): stat before, compress to a temp file keyed by
     file_id, stat after. If size or mtime changed, abort. Compute
     chunk_count and chunks_bytes from the compressed size.
  6. Build the Manifest (sorted by name_bytes), encode canonical CBOR,
     encrypt with the manifest AEAD key.
  7. Build slots: admin, recipients, escrows, optional passphrase.
  8. Sign the slot table with the admin Ed25519 key. Write both copies
     at generation 0 (identical content, per REVIEW_v0.1).
  9. Pass 2: stream chunks from the temp files and call io.write_archive,
     which fsyncs and atomically publishes the archive.

Empty files: chunk_count=0, chunks_bytes=0, no temp file, no chunks.
The codec is NOT invoked on empty files. The extractor produces them
as zero-length files without calling a decompressor (SPEC §5.6).

Source-mutation detection: each file is stat'd before and after
compression. If st_size or st_mtime_ns changed, SourceMutationError is
raised and the archive is NOT published. This does not detect every
possible concurrent write (a file modified and restored to the same
size+mtime would slip through), but it catches the common case.
"""

from __future__ import annotations

import os
import shutil
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

import lzma
import zstandard

from .crypto import (
    Keypair,
    chunk_encrypt,
    create_admin_slot,
    create_hpke_slot,
    create_passphrase_slot,
    derive_file_key,
    encrypt_manifest,
    generate_archive_id,
    generate_dek,
    generate_file_id,
    sign_slot_table,
)
from .format import (
    MAX_CHUNK_SIZE,
    MIN_CHUNK_SIZE,
    PADDING_SIZE,
    Codec,
    CoreHeader,
    Slot,
    SlotRole,
    SlotTable,
)
from .io import write_archive
from .keyfile import PublicIdentity
from .manifest import (
    MANIFEST_FORMAT_VERSION,
    FileEntry,
    Manifest,
    encode_manifest,
)

# =====================================================================
# Constants
# =====================================================================

DEFAULT_CHUNK_SIZE = 1 << 20
DEFAULT_ZSTD_LEVEL = 19
MAX_MODE_BITS = 0o7777

# =====================================================================
# Errors
# =====================================================================

class ArchiveCreateError(Exception):
    """Base class for archive-creation errors."""


class SourceWalkError(ArchiveCreateError):
    """The source tree contains a file type we refuse to archive."""


class SourceMutationError(ArchiveCreateError):
    """A source file changed during compression."""


class CodecError(ArchiveCreateError):
    """The compression codec failed."""

# =====================================================================
# Result
# =====================================================================

@dataclass(frozen=True)
class CreateResult:
    archive_id: bytes
    archive_path: Path
    file_count: int
    dir_count: int
    plaintext_size: int
    compressed_size: int
    chunk_count: int
    slot_count: int
    codec: Codec
    chunk_size: int

# =====================================================================
# Source walk
# =====================================================================

def _to_name_bytes(rel_path: Path) -> bytes:
    """Convert a relative Path to the canonical name_bytes (utf-8, '/' sep)."""
    parts = rel_path.parts
    if not parts:
        raise SourceWalkError(f"empty relative path: {rel_path}")
    for p in parts:
        if p in (".", ".."):
            raise SourceWalkError(f"invalid path component: {rel_path}")
    joined = "/".join(parts)
    try:
        return joined.encode("utf-8")
    except UnicodeEncodeError as e:
        raise SourceWalkError(
            f"filename is not valid utf-8: {rel_path}: {e}"
        ) from e


def _walk_source(source_dir: Path) -> list[tuple[bytes, Path, str]]:
    """
    Walk source_dir. Returns [(name_bytes, abs_path, kind)] sorted by
    name_bytes ascending. kind is "file" or "dir".
    """
    if not source_dir.exists():
        raise SourceWalkError(f"source directory does not exist: {source_dir}")
    if not source_dir.is_dir():
        raise SourceWalkError(f"source is not a directory: {source_dir}")

    entries: list[tuple[bytes, Path, str]] = []

    for root, dirs, files in os.walk(source_dir, followlinks=False):
        root_path = Path(root)

        for d in list(dirs):
            full = root_path / d
            if os.path.islink(full):
                raise SourceWalkError(f"symlink directory refused: {full}")

        if root_path != source_dir:
            rel = root_path.relative_to(source_dir)
            entries.append((_to_name_bytes(rel), root_path, "dir"))

        for f in files:
            full = root_path / f
            if os.path.islink(full):
                raise SourceWalkError(f"symlink refused: {full}")
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode):
                raise SourceWalkError(
                    f"not a regular file (FIFO, socket, or device): {full}"
                )
            rel = full.relative_to(source_dir)
            entries.append((_to_name_bytes(rel), full, "file"))

    entries.sort(key=lambda e: e[0])
    return entries

# =====================================================================
# mtime + chunk math
# =====================================================================

def _format_mtime(mtime: float) -> str:
    return datetime.fromtimestamp(mtime, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _chunk_stats(compressed_size: int, chunk_size: int) -> tuple[int, int]:
    """Return (chunk_count, chunks_bytes) for a given compressed size."""
    if compressed_size == 0:
        return 0, 0
    chunk_count = (compressed_size + chunk_size - 1) // chunk_size
    chunks_bytes = compressed_size + chunk_count * 16
    return chunk_count, chunks_bytes

# =====================================================================
# Compression
# =====================================================================

def _compress_to_temp(
    src_path: Path,
    temp_path: Path,
    codec: Codec,
    *,
    plaintext_size: int,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
) -> int:
    """
    Compress src_path to temp_path. Returns compressed_size.

    For an empty file, writes nothing and returns 0. The codec is NOT
    invoked on empty files (SPEC §5.6).
    """
    if plaintext_size == 0:
        temp_path.write_bytes(b"")
        return 0

    if codec == Codec.NONE:
        shutil.copyfile(src_path, temp_path)
    elif codec == Codec.ZSTD:
        cctx = zstandard.ZstdCompressor(level=zstd_level)
        with open(src_path, "rb") as fin, open(temp_path, "wb") as fout:
            cctx.copy_stream(fin, fout)
    elif codec == Codec.LZMA:
        comp = lzma.LZMACompressor()
        with open(src_path, "rb") as fin, open(temp_path, "wb") as fout:
            while True:
                block = fin.read(1 << 20)
                if not block:
                    break
                fout.write(comp.compress(block))
            fout.write(comp.flush())
    else:
        raise CodecError(f"unknown codec: {codec}")

    return temp_path.stat().st_size

# =====================================================================
# Per-entry prep
# =====================================================================

@dataclass(frozen=True)
class _FilePrep:
    file_id: bytes
    temp_path: Path
    chunk_count: int
    chunks_bytes: int
    entry: FileEntry


def _prepare_file(
    abs_path: Path,
    name_bytes: bytes,
    temp_dir: Path,
    codec: Codec,
    chunk_size: int,
    zstd_level: int,
) -> _FilePrep:
    st_before = abs_path.stat()
    size_before = st_before.st_size
    mtime_ns_before = st_before.st_mtime_ns

    file_id = generate_file_id()
    temp_path = temp_dir / file_id.hex()
    compressed_size = _compress_to_temp(
        abs_path, temp_path, codec,
        plaintext_size=size_before, zstd_level=zstd_level,
    )

    st_after = abs_path.stat()
    if (st_after.st_size != size_before
            or st_after.st_mtime_ns != mtime_ns_before):
        raise SourceMutationError(
            f"file changed during compression: {abs_path}"
        )

    chunk_count, chunks_bytes = _chunk_stats(compressed_size, chunk_size)
    entry = FileEntry(
        file_id=file_id,
        name_bytes=name_bytes,
        name_encoding="utf-8",
        safe_name=None,
        kind="file",
        size=size_before,
        mtime_utc=_format_mtime(st_before.st_mtime),
        mode=st_before.st_mode & MAX_MODE_BITS,
        chunk_count=chunk_count,
        chunks_bytes=chunks_bytes,
    )
    return _FilePrep(
        file_id=file_id, temp_path=temp_path,
        chunk_count=chunk_count, chunks_bytes=chunks_bytes,
        entry=entry,
    )


def _prepare_dir(abs_path: Path, name_bytes: bytes) -> FileEntry:
    st = abs_path.stat()
    return FileEntry(
        file_id=generate_file_id(),
        name_bytes=name_bytes,
        name_encoding="utf-8",
        safe_name=None,
        kind="dir",
        size=0,
        mtime_utc=_format_mtime(st.st_mtime),
        mode=st.st_mode & MAX_MODE_BITS,
        chunk_count=0,
        chunks_bytes=0,
    )

# =====================================================================
# Chunk streaming
# =====================================================================

def _chunk_stream(
    preps: list[_FilePrep],
    dek: bytes,
    archive_id: bytes,
    header_bytes: bytes,
    chunk_size: int,
) -> Iterator[bytes]:
    for p in preps:
        if p.chunk_count == 0:
            continue
        file_key = derive_file_key(dek, archive_id, p.file_id)
        with open(p.temp_path, "rb") as f:
            for i in range(p.chunk_count):
                is_final = (i == p.chunk_count - 1)
                pt = f.read(chunk_size)
                if len(pt) == 0:
                    raise ArchiveCreateError(
                        f"unexpected EOF reading temp for {p.file_id.hex()}"
                    )
                yield chunk_encrypt(file_key, header_bytes, i, is_final, pt)

# =====================================================================
# Slot-table assembly
# =====================================================================

def _build_slot_table(
    dek: bytes,
    archive_id: bytes,
    admin: Keypair,
    recipients: list[PublicIdentity],
    escrows: list[PublicIdentity],
    passphrase: Optional[bytes],
) -> SlotTable:
    slots: list[Slot] = []
    slots.append(create_admin_slot(dek, admin, archive_id))
    for r in recipients:
        slots.append(create_hpke_slot(
            dek, r.x25519_pub, archive_id, role=SlotRole.RECIPIENT,
        ))
    for e in escrows:
        slots.append(create_hpke_slot(
            dek, e.x25519_pub, archive_id, role=SlotRole.ESCROW,
        ))
    if passphrase is not None:
        slots.append(create_passphrase_slot(dek, passphrase))

    unsigned = SlotTable(
        generation=0,
        log_present=False,
        slots=tuple(slots),
        signature=b"",
        padding=os.urandom(PADDING_SIZE),
    )
    return sign_slot_table(unsigned, admin)

# =====================================================================
# Public entry point
# =====================================================================

def create_archive(
    output_path: os.PathLike | str,
    source_dir: os.PathLike | str,
    *,
    admin: Keypair,
    recipients: Optional[list[PublicIdentity]] = None,
    escrows: Optional[list[PublicIdentity]] = None,
    passphrase: Optional[bytes] = None,
    codec: Codec = Codec.ZSTD,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    temp_dir: Optional[os.PathLike | str] = None,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
    force: bool = False,
) -> CreateResult:
    """
    Create a VPA-1 archive from source_dir.

    The archive is written atomically to output_path. On any failure no
    partial archive is published.
    """
    output_path = Path(output_path)
    source_dir = Path(source_dir)
    recipients = recipients or []
    escrows = escrows or []

    if not recipients and not escrows and passphrase is None:
        raise ArchiveCreateError(
            "at least one recipient, escrow, or passphrase is required"
        )
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ArchiveCreateError(
            f"chunk_size {chunk_size} out of range "
            f"[{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
        )
    if not output_path.parent.exists():
        raise ArchiveCreateError(
            f"output directory does not exist: {output_path.parent}"
        )
    if not force and output_path.exists():
        raise ArchiveCreateError(
            f"output already exists: {output_path} (use force=True)"
        )

    archive_id = generate_archive_id()
    dek = generate_dek()

    header = CoreHeader(
        archive_id=archive_id,
        codec=codec,
        chunk_size=chunk_size,
        admin_pubkey_hash=admin.pubkey_hash(),
    )
    header_bytes = header.to_bytes()

    walk_entries = _walk_source(source_dir)

    if temp_dir is None:
        temp_dir = output_path.parent / f".vpress-tmp-{archive_id.hex()}"
        temp_dir.mkdir(parents=False, exist_ok=False)
        created_temp = True
    else:
        temp_dir = Path(temp_dir)
        if not temp_dir.is_dir():
            raise ArchiveCreateError(
                f"temp_dir is not a directory: {temp_dir}"
            )
        created_temp = False

    try:
        file_preps: list[_FilePrep] = []
        entries: list[FileEntry] = []
        for name_bytes, abs_path, kind in walk_entries:
            if kind == "file":
                prep = _prepare_file(
                    abs_path, name_bytes, temp_dir,
                    codec, chunk_size, zstd_level,
                )
                file_preps.append(prep)
                entries.append(prep.entry)
            else:
                entries.append(_prepare_dir(abs_path, name_bytes))

        manifest = Manifest(
            format_version=MANIFEST_FORMAT_VERSION,
            files=tuple(entries),
        )
        manifest_plaintext = encode_manifest(manifest)
        manifest_blob = encrypt_manifest(
            dek, archive_id, header_bytes, manifest_plaintext,
        )

        slot_table = _build_slot_table(
            dek, archive_id, admin, recipients, escrows, passphrase,
        )

        write_archive(
            output_path,
            header=header,
            slot_a=slot_table,
            slot_b=slot_table,
            manifest_blob=manifest_blob,
            chunk_iter=_chunk_stream(
                file_preps, dek, archive_id, header_bytes, chunk_size,
            ),
            temp_dir=output_path.parent,
            force=force,
        )

        file_count = sum(1 for e in entries if e.kind == "file")
        dir_count = sum(1 for e in entries if e.kind == "dir")
        plaintext_size = sum(e.size for e in entries)
        compressed_size = sum(p.temp_path.stat().st_size for p in file_preps)
        total_chunks = sum(p.chunk_count for p in file_preps)

        return CreateResult(
            archive_id=archive_id,
            archive_path=output_path,
            file_count=file_count,
            dir_count=dir_count,
            plaintext_size=plaintext_size,
            compressed_size=compressed_size,
            chunk_count=total_chunks,
            slot_count=len(slot_table.slots),
            codec=codec,
            chunk_size=chunk_size,
        )
    finally:
        if created_temp:
            shutil.rmtree(temp_dir, ignore_errors=True)
        else:
            for p in temp_dir.iterdir():
                if p.is_file() and _looks_like_file_id(p.name):
                    try:
                        p.unlink()
                    except FileNotFoundError:
                        pass


def _looks_like_file_id(name: str) -> bool:
    return len(name) == 32 and all(c in "0123456789abcdef" for c in name)