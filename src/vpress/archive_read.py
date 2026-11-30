# src/vpress/archive_read.py
"""
VPA-1 archive reading, verification, and extraction.

Pipeline:

  open_archive(path, *, passphrase=None, keypair=None) -> OpenedArchive
    .verify()  -> VerifyReport (four distinct stages)
    .list()    -> list[FileEntry]
    .extract() -> ExtractResult

Four verification stages (SPEC §7.4):

  Structural      section layout, lengths, header constants,
                  no trailing bytes after last chunk.
  Cryptographic   admin signature (already verified by io.read_archive),
                  manifest AEAD tag, every chunk's AEAD tag,
                  chunk ordering, final-flag correctness.
  Content         per-file decompression, size matches manifest,
                  decompressor reaches EOF.
  Recovery        the supplied credential can unwrap the DEK and
                  every chunk; equivalent to "extract would succeed".

Extraction safety:

  * Manifest paths are re-validated during extraction, not trusted
    from the manifest alone.
  * Extraction happens in a staging directory; on failure, no
    partial tree is published.
  * The final rename (staging → dest) is atomic on POSIX when the
    parent directory is on the same filesystem.
  * dest may not be a symlink. With --overwrite, the existing tree is
    renamed to a backup, then removed after the publish succeeds; a
    crash between the two renames leaves the backup in place.
  * setuid, setgid, and sticky bits are stripped on extraction
    regardless of --preserve-mode.
  * Symlinks are never created (they cannot exist in v0.1 archives).
  * Decompression output is bounded by the manifest's declared size;
    a mismatch is a fail-closed error.
"""

from __future__ import annotations

import lzma
import os
import shutil
import stat
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional, Union

import zstandard

from .crypto import (
    DecryptionError,
    Keypair,
    SlotUnwrapError,
    chunk_decrypt,
    decrypt_manifest,
    derive_file_key,
    derive_key_id,
    unwrap_admin_slot,
    unwrap_hpke_slot,
    unwrap_passphrase_slot,
)
from .format import (
    Codec,
    FormatError,
    Slot,
    SlotType,
)
from .io import RawArchive, read_archive
from .manifest import (
    FileEntry,
    Manifest,
    ManifestError,
    decode_manifest,
)

# =====================================================================
# Constants
# =====================================================================

STAGING_PREFIX = ".vpress-extract-"
BACKUP_PREFIX = ".vpress-backup-"
MODE_BITS_TO_STRIP = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX

# =====================================================================
# Errors
# =====================================================================

class ArchiveReadError(Exception):
    """Base class for archive-read and extraction errors."""


class UnwrapError(ArchiveReadError):
    """No slot in the archive unwraps with the supplied credential."""


class ExtractionError(ArchiveReadError):
    """Extraction cannot proceed (destination exists, symlink in path)."""


class ContentError(ArchiveReadError):
    """Decompression or size verification failed."""

# =====================================================================
# Credential and result types
# =====================================================================

Credential = Union[bytes, Keypair]
"""A passphrase (bytes) or a Keypair (X25519 + Ed25519)."""


@dataclass(frozen=True)
class StageResult:
    passed: bool
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class VerifyReport:
    structural: StageResult
    cryptographic: StageResult
    content: StageResult
    recovery: StageResult

    @property
    def overall(self) -> bool:
        return (
            self.structural.passed
            and self.cryptographic.passed
            and self.content.passed
            and self.recovery.passed
        )


@dataclass(frozen=True)
class ExtractResult:
    files_extracted: int
    dirs_extracted: int
    bytes_written: int
    output_path: Path

# =====================================================================
# OpenedArchive
# =====================================================================

@dataclass
class OpenedArchive:
    """
    A parsed, unwrapped, manifest-decrypted archive.

    Holds the DEK in memory. Do not log, repr, or serialize this object
    without filtering. `dek` is marked `repr=False` for that reason.
    """

    path: Path
    raw: RawArchive
    dek: bytes = field(repr=False)
    manifest: Manifest

    # -----------------------------------------------------------------
    # Listing
    # -----------------------------------------------------------------

    def list(self) -> list[FileEntry]:
        """Return the manifest entries, sorted by name_bytes ascending."""
        return list(self.manifest.files)

    # -----------------------------------------------------------------
    # Verify
    # -----------------------------------------------------------------

    def verify(self) -> VerifyReport:
        """
        Run the four verification stages.

        Assumes structural checks in `io.read_archive` passed and the DEK
        unwrapped; the caller (verify_archive) handles failures that
        happen before an OpenedArchive exists.
        """
        structural = self._verify_structural()
        crypto = self._verify_crypto() if structural.passed else StageResult(
            passed=False, errors=["skipped: structural failure"],
        )
        content = self._verify_content() if (structural.passed and crypto.passed) else StageResult(
            passed=False, errors=["skipped: upstream failure"],
        )
        recovery = (
            StageResult(passed=True)
            if (structural.passed and crypto.passed and content.passed)
            else StageResult(passed=False, errors=["skipped: upstream failure"])
        )
        return VerifyReport(
            structural=structural,
            cryptographic=crypto,
            content=content,
            recovery=recovery,
        )

    def _verify_structural(self) -> StageResult:
        errors: list[str] = []
        expected = self.manifest.total_chunks_bytes()
        actual = self.raw.chunk_section_size
        if actual != expected:
            errors.append(
                f"trailing bytes: chunk section is {actual} bytes, "
                f"manifest declares {expected}"
            )
        return StageResult(passed=not errors, errors=errors)

    def _verify_crypto(self) -> StageResult:
        errors: list[str] = []
        try:
            for entry, index, is_final, _plaintext in self._iter_chunks():
                pass  # raising inside the iterator is what we care about
        except (DecryptionError, ContentError) as e:
            errors.append(str(e))
        return StageResult(passed=not errors, errors=errors)

    def _verify_content(self) -> StageResult:
        errors: list[str] = []
        try:
            with open(self.path, "rb") as f:
                f.seek(self.raw.chunk_offset)
                for entry in self.manifest.files:
                    if entry.kind == "dir":
                        continue
                    if entry.chunk_count == 0:
                        if entry.size != 0:
                            errors.append(
                                f"{entry.name_bytes!r}: chunk_count=0 "
                                f"but size={entry.size}"
                            )
                        continue
                    self._decompress_and_discard(f, entry)
        except ContentError as e:
            errors.append(str(e))
        return StageResult(passed=not errors, errors=errors)

    # -----------------------------------------------------------------
    # Chunk iteration
    # -----------------------------------------------------------------

    def _iter_chunks(self) -> Iterator[tuple[FileEntry, int, bool, bytes]]:
        """
        Yield (entry, index, is_final, plaintext) for every chunk in the
        archive, in physical order. Opens the file, seeks to chunk_offset,
        reads sequentially.
        """
        header_bytes = self.raw.header.to_bytes()
        with open(self.path, "rb") as f:
            f.seek(self.raw.chunk_offset)
            for entry in self.manifest.files:
                if entry.kind == "dir" or entry.chunk_count == 0:
                    continue
                file_key = derive_file_key(
                    self.dek, self.raw.header.archive_id, entry.file_id,
                )
                intermediate_on_disk = (entry.chunk_count - 1) * (
                    self.raw.header.chunk_size + 16
                )
                for i in range(entry.chunk_count):
                    is_final = (i == entry.chunk_count - 1)
                    if is_final:
                        last_plaintext_len = (
                            entry.chunks_bytes - intermediate_on_disk - 16
                        )
                        on_disk = last_plaintext_len + 16
                    else:
                        on_disk = self.raw.header.chunk_size + 16
                    blob = f.read(on_disk)
                    if len(blob) != on_disk:
                        raise ContentError(
                            f"{entry.name_bytes!r} chunk {i}: "
                            f"short read ({len(blob)} of {on_disk})"
                        )
                    pt = chunk_decrypt(
                        file_key, header_bytes, i, is_final, blob,
                    )
                    yield entry, i, is_final, pt

    # -----------------------------------------------------------------
    # Decompression
    # -----------------------------------------------------------------

    def _decompress_and_discard(self, f, entry: FileEntry) -> None:
        """Decompress one file, verify size and EOF, discard the output."""
        if self.raw.header.codec == Codec.NONE:
            # Just count the plaintext bytes; no decompression.
            self._skip_plaintext(f, entry)
            return
        dobj = self._make_decompressor()
        written = 0
        for ct_chunk in self._iter_compressed_chunks_for(f, entry):
            remaining = entry.size - written
            out = self._decompress_chunk(dobj, ct_chunk, remaining, entry.name_bytes, "verify")
            if len(out) > remaining:
                raise ContentError(
                    f"{entry.name_bytes!r}: decompressed size exceeds "
                    f"declared {entry.size}"
                )
            written += len(out)
        if not dobj.eof:
            raise ContentError(
                f"{entry.name_bytes!r}: compressed stream truncated "
                f"({written}/{entry.size} bytes decompressed)"
            )
        if dobj.unused_data:
            raise ContentError(
                f"{entry.name_bytes!r}: trailing bytes after compressed stream"
            )
        if written != entry.size:
            raise ContentError(
                f"{entry.name_bytes!r}: decompressed {written} bytes, "
                f"declared {entry.size}"
            )

    def _skip_plaintext(self, f, entry: FileEntry) -> None:
        """For Codec.NONE, count bytes without buffering."""
        remaining = entry.size
        for _ in self._iter_compressed_chunks_for(f, entry):
            pass
        # Compressed == plaintext for NONE; size check is against chunk bytes.
        # (chunks_bytes - entry.chunk_count*16) should equal entry.size.
        expected_ct = entry.chunk_count * 16 + entry.size
        if entry.chunks_bytes != expected_ct:
            raise ContentError(
                f"{entry.name_bytes!r}: chunks_bytes={entry.chunks_bytes} "
                f"!= {entry.size} + {entry.chunk_count}*16"
            )

    def _make_decompressor(self):
        if self.raw.header.codec == Codec.ZSTD:
            # Bound the window so a malicious stream cannot force
            # excessive allocation via decompressobj (which has no
            # max_length parameter, unlike lzma).
            return zstandard.ZstdDecompressor(
                max_window_size=128 * 1024 * 1024,
            ).decompressobj()
        if self.raw.header.codec == Codec.LZMA:
            return lzma.LZMADecompressor()
        raise ContentError(f"unknown codec: {self.raw.header.codec}")

    def _decompress_chunk(
        self, dobj, data: bytes, remaining: int, name: bytes, context: str,
    ) -> bytes:
        """Decompress one chunk with a post-hoc size cap."""
        if self.raw.header.codec == Codec.LZMA:
            out = dobj.decompress(data, max_length=remaining + 1)
        else:
            # zstandard's streaming decompressobj has no max_length.
            out = dobj.decompress(data)
        if len(out) > remaining:
            raise ContentError(
                f"{name!r}: decompressed size exceeds declared ({context})"
            )
        return out

    def _iter_compressed_chunks_for(
        self, f, entry: FileEntry
    ) -> Iterator[bytes]:
        """Yield the compressed plaintext of each chunk for one file."""
        header_bytes = self.raw.header.to_bytes()
        file_key = derive_file_key(
            self.dek, self.raw.header.archive_id, entry.file_id,
        )
        intermediate_on_disk = (entry.chunk_count - 1) * (
            self.raw.header.chunk_size + 16
        )
        for i in range(entry.chunk_count):
            is_final = (i == entry.chunk_count - 1)
            if is_final:
                last_plaintext_len = (
                    entry.chunks_bytes - intermediate_on_disk - 16
                )
                on_disk = last_plaintext_len + 16
            else:
                on_disk = self.raw.header.chunk_size + 16
            blob = f.read(on_disk)
            if len(blob) != on_disk:
                raise ContentError(
                    f"{entry.name_bytes!r} chunk {i}: "
                    f"short read ({len(blob)} of {on_disk})"
                )
            yield chunk_decrypt(file_key, header_bytes, i, is_final, blob)

    # -----------------------------------------------------------------
    # Extraction
    # -----------------------------------------------------------------

    def extract(
        self,
        dest: os.PathLike | str,
        *,
        overwrite: bool = False,
        preserve_mode: bool = False,
    ) -> ExtractResult:
        """
        Extract the archive to `dest`.

        Raises ExtractionError if dest is a symlink, or if dest exists
        and overwrite=False. On failure, no partial tree is published.
        """
        dest = Path(dest)

        if dest.is_symlink():
            raise ExtractionError(
                f"destination is a symlink: {dest} "
                "(refusing to follow)"
            )
        if dest.exists() and not overwrite:
            raise ExtractionError(
                f"destination exists: {dest} (use overwrite=True)"
            )

        dest.parent.mkdir(parents=True, exist_ok=True)
        staging = dest.parent / f"{STAGING_PREFIX}{uuid.uuid4().hex[:16]}"
        staging.mkdir(mode=0o700)

        try:
            files_extracted, dirs_extracted, bytes_written = (
                self._extract_to_staging(staging, preserve_mode)
            )
            self._fsync_tree(staging)
            self._publish(staging, dest, overwrite)
            return ExtractResult(
                files_extracted=files_extracted,
                dirs_extracted=dirs_extracted,
                bytes_written=bytes_written,
                output_path=dest,
            )
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise

    def _extract_to_staging(
        self, staging: Path, preserve_mode: bool,
    ) -> tuple[int, int, int]:
        files_extracted = 0
        dirs_extracted = 0
        bytes_written = 0
        staging_resolved = staging.resolve()

        # Directories first (paths sorted ascending ⇒ parents before children).
        for entry in self.manifest.files:
            if entry.kind != "dir":
                continue
            target = self._resolve_target(staging_resolved, entry)
            target.mkdir(exist_ok=True)
            mode = entry.mode if preserve_mode else 0o755
            mode &= ~MODE_BITS_TO_STRIP
            try:
                os.chmod(target, mode & 0o7777)
            except (NotImplementedError, OSError):
                pass
            dirs_extracted += 1

        # Files.
        with open(self.path, "rb") as f:
            f.seek(self.raw.chunk_offset)
            for entry in self.manifest.files:
                if entry.kind != "file":
                    continue
                target = self._resolve_target(staging_resolved, entry)
                target.parent.mkdir(parents=True, exist_ok=True)
                written = self._extract_file(f, entry, target, preserve_mode)
                bytes_written += written
                files_extracted += 1

        return files_extracted, dirs_extracted, bytes_written

    def _resolve_target(self, staging: Path, entry: FileEntry) -> Path:
        """
        Compute the target path under staging, refusing traversal.

        The manifest validator already enforced that paths are relative,
        non-..-containing, and non-empty. This is defence in depth: if
        the manifest validation ever has a gap, extraction still refuses.
        """
        try:
            name = entry.name_bytes.decode(entry.name_encoding)
        except UnicodeDecodeError as e:
            raise ExtractionError(
                f"{entry.name_bytes!r}: name is not valid "
                f"{entry.name_encoding}: {e}"
            ) from e
        if name.startswith("/") or "\x00" in name or "\\" in name:
            raise ExtractionError(f"{entry.name_bytes!r}: unsafe path")
        parts = name.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise ExtractionError(f"{entry.name_bytes!r}: unsafe path component")
        target = (staging / name).resolve()
        try:
            target.relative_to(staging)
        except ValueError as e:
            raise ExtractionError(
                f"{entry.name_bytes!r}: path escapes staging directory"
            ) from e
        return target

    def _extract_file(
        self, f, entry: FileEntry, target: Path, preserve_mode: bool,
    ) -> int:
        header_bytes = self.raw.header.to_bytes()

        if entry.chunk_count == 0:
            target.write_bytes(b"")
            self._apply_file_mode(target, entry, preserve_mode)
            return 0

        file_key = derive_file_key(
            self.dek, self.raw.header.archive_id, entry.file_id,
        )
        intermediate_on_disk = (entry.chunk_count - 1) * (
            self.raw.header.chunk_size + 16
        )

        written = 0
        if self.raw.header.codec == Codec.NONE:
            with open(target, "wb") as fout:
                for i in range(entry.chunk_count):
                    is_final = (i == entry.chunk_count - 1)
                    if is_final:
                        last_pt = entry.chunks_bytes - intermediate_on_disk - 16
                        on_disk = last_pt + 16
                    else:
                        on_disk = self.raw.header.chunk_size + 16
                    blob = f.read(on_disk)
                    if len(blob) != on_disk:
                        raise ContentError(
                            f"{entry.name_bytes!r} chunk {i}: short read"
                        )
                    try:
                        pt = chunk_decrypt(
                            file_key, header_bytes, i, is_final, blob,
                        )
                    except DecryptionError as e:
                        raise ContentError(
                            f"{entry.name_bytes!r} chunk {i}: authentication failed"
                        ) from e
                    fout.write(pt)
                    written += len(pt)
        else:
            dobj = self._make_decompressor()
            with open(target, "wb") as fout:
                for i in range(entry.chunk_count):
                    is_final = (i == entry.chunk_count - 1)
                    if is_final:
                        last_pt = entry.chunks_bytes - intermediate_on_disk - 16
                        on_disk = last_pt + 16
                    else:
                        on_disk = self.raw.header.chunk_size + 16
                    blob = f.read(on_disk)
                    if len(blob) != on_disk:
                        raise ContentError(
                            f"{entry.name_bytes!r} chunk {i}: short read"
                        )
                    try:
                        ct = chunk_decrypt(
                            file_key, header_bytes, i, is_final, blob,
                        )
                    except DecryptionError as e:
                        raise ContentError(
                            f"{entry.name_bytes!r} chunk {i}: authentication failed"
                        ) from e
                    remaining = entry.size - written
                    out = self._decompress_chunk(dobj, ct, remaining, entry.name_bytes, "extract")
                    if len(out) > remaining:
                        raise ContentError(
                            f"{entry.name_bytes!r}: decompressed size exceeds "
                            f"declared {entry.size}"
                        )
                    fout.write(out)
                    written += len(out)
                if not dobj.eof:
                    raise ContentError(
                        f"{entry.name_bytes!r}: compressed stream truncated"
                    )
                if dobj.unused_data:
                    raise ContentError(
                        f"{entry.name_bytes!r}: trailing bytes in stream"
                    )

        if written != entry.size:
            raise ContentError(
                f"{entry.name_bytes!r}: wrote {written}, declared {entry.size}"
            )
        self._apply_file_mode(target, entry, preserve_mode)
        return written

    def _apply_file_mode(
        self, target: Path, entry: FileEntry, preserve_mode: bool,
    ) -> None:
        mode = entry.mode if preserve_mode else 0o644
        mode &= ~MODE_BITS_TO_STRIP
        try:
            os.chmod(target, mode & 0o7777)
        except (NotImplementedError, OSError):
            pass

    def _fsync_tree(self, root: Path) -> None:
        """fsync every file and directory under `root` (POSIX)."""
        if os.name != "posix":
            return
        for dirpath, _dirnames, filenames in os.walk(root):
            for fname in filenames:
                fp = os.path.join(dirpath, fname)
                try:
                    fd = os.open(fp, os.O_RDONLY)
                except OSError:
                    continue
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            try:
                dfd = os.open(dirpath, os.O_RDONLY)
            except OSError:
                continue
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)

    def _publish(self, staging: Path, dest: Path, overwrite: bool) -> None:
        if not dest.exists():
            os.rename(staging, dest)
            return

        # dest exists; overwrite=False was rejected earlier, so this is
        # the --overwrite path. Rename dance with a backup.
        backup = dest.parent / f"{BACKUP_PREFIX}{uuid.uuid4().hex[:16]}"
        os.rename(dest, backup)
        try:
            os.rename(staging, dest)
        except BaseException:
            # Roll back: put the original tree back.
            os.rename(backup, dest)
            raise
        shutil.rmtree(backup, ignore_errors=True)

# =====================================================================
# Top-level open / verify / extract
# =====================================================================

def _try_unwrap_dek(
    raw: RawArchive, *, passphrase: Optional[bytes], keypair: Optional[Keypair],
) -> bytes:
    archive_id = raw.header.archive_id
    slots = raw.slot_table.slots

    if keypair is not None:
        recipient_kid = derive_key_id(keypair.x25519_pub_bytes)
        admin_kid = derive_key_id(keypair.ed25519_pub_bytes)
        for slot in slots:
            if slot.type == SlotType.HPKE and slot.key_id == recipient_kid:
                try:
                    return unwrap_hpke_slot(slot, keypair.x25519_sk, archive_id)
                except SlotUnwrapError as e:
                    raise UnwrapError(
                        "your recipient slot matched but its HPKE unwrap "
                        "failed; the slot may be corrupted"
                    ) from e
            if slot.type == SlotType.ADMIN and slot.key_id == admin_kid:
                try:
                    return unwrap_admin_slot(slot, keypair, archive_id)
                except SlotUnwrapError as e:
                    raise UnwrapError(
                        "your admin slot matched but its HPKE unwrap "
                        "failed; the slot may be corrupted"
                    ) from e

    if passphrase is not None:
        tried = False
        for slot in slots:
            if slot.type != SlotType.PASSPHRASE:
                continue
            tried = True
            try:
                return unwrap_passphrase_slot(slot, passphrase)
            except SlotUnwrapError:
                continue
        if not tried:
            raise UnwrapError("archive has no passphrase slot")

    raise UnwrapError(
        "no slot in the archive unwraps with the supplied credential"
    )


def open_archive(
    path: os.PathLike | str,
    *,
    passphrase: Optional[bytes] = None,
    keypair: Optional[Keypair] = None,
) -> OpenedArchive:
    """
    Parse an archive, unwrap the DEK with the supplied credential, and
    decrypt the manifest.

    Raises:
      FormatError / SignatureError   structural or signature failure
                                     (from io.read_archive)
      UnwrapError                    no slot matches the credential
      DecryptionError                manifest AEAD tag invalid
      ManifestError                  manifest schema or path violation
    """
    if passphrase is None and keypair is None:
        raise UnwrapError("supply a passphrase or keypair to open an archive")

    path = Path(path)
    raw = read_archive(path)

    dek = _try_unwrap_dek(raw, passphrase=passphrase, keypair=keypair)

    manifest_pt, _consumed = decrypt_manifest(
        dek, raw.header.archive_id, raw.header.to_bytes(), raw.manifest_blob,
    )
    manifest = decode_manifest(manifest_pt)

    return OpenedArchive(path=path, raw=raw, dek=dek, manifest=manifest)


def verify_archive(
    path: os.PathLike | str,
    *,
    passphrase: Optional[bytes] = None,
    keypair: Optional[Keypair] = None,
) -> VerifyReport:
    """
    Verify an archive end-to-end, reporting all four stages.

    Always returns a VerifyReport; never raises for archive-level
    problems. Programming errors (TypeError, etc.) still raise.
    """
    try:
        archive = open_archive(path, passphrase=passphrase, keypair=keypair)
    except FormatError as e:
        return VerifyReport(
            structural=StageResult(passed=False, errors=[str(e)]),
            cryptographic=StageResult(passed=False, errors=["skipped"]),
            content=StageResult(passed=False, errors=["skipped"]),
            recovery=StageResult(passed=False, errors=["skipped"]),
        )
    except UnwrapError as e:
        return VerifyReport(
            structural=StageResult(passed=True),
            cryptographic=StageResult(passed=False, errors=[str(e)]),
            content=StageResult(passed=False, errors=["skipped"]),
            recovery=StageResult(passed=False, errors=["skipped"]),
        )
    except (DecryptionError, ManifestError) as e:
        return VerifyReport(
            structural=StageResult(passed=True),
            cryptographic=StageResult(
                passed=False,
                errors=[f"manifest authentication failed: {e}"],
            ),
            content=StageResult(passed=False, errors=["skipped"]),
            recovery=StageResult(passed=False, errors=["skipped"]),
        )
    return archive.verify()


def extract_archive(
    path: os.PathLike | str,
    dest: os.PathLike | str,
    *,
    passphrase: Optional[bytes] = None,
    keypair: Optional[Keypair] = None,
    overwrite: bool = False,
    preserve_mode: bool = False,
) -> ExtractResult:
    """Open and extract in one call."""
    archive = open_archive(path, passphrase=passphrase, keypair=keypair)
    return archive.extract(
        dest, overwrite=overwrite, preserve_mode=preserve_mode,
    )