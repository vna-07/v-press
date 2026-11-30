# src/vpress/manifest.py
"""
VPA-1 manifest encoding and validation.

The manifest is a canonical CBOR document (RFC 8949 §4.2) that lists
every file and directory in the archive. It is encrypted with the
manifest AEAD key (derived from the DEK) before being written to disk,
so its contents are confidential and authenticated.

Schema (CDDL, RFC 8610):

  manifest = {
    "format_version": tstr,    ; must be "1.0"
    "files": [* file_entry],   ; sorted by name_bytes, bytewise ascending
  }

  file_entry = {
    "file_id": bstr .size 16,
    "name_bytes": bstr,        ; relative path, '/' separator
    "name_encoding": tstr,     ; must be "utf-8" in v0.1
    ? "safe_name": tstr,       ; ASCII-safe fallback for Windows
    "kind": "file" / "dir",
    "size": uint,
    "mtime_utc": tstr,         ; "YYYY-MM-DDTHH:MM:SSZ"
    "mode": uint,              ; POSIX mode bits, 0..0o7777
    "chunk_count": uint,
    "chunks_bytes": uint,
  }

Validation rules enforced by the constructor:

  * format_version MUST be "1.0".
  * Files MUST be sorted by name_bytes (bytewise ascending).
  * name_bytes MUST be unique (case-sensitive AND case-insensitive).
  * file_id values MUST be unique.
  * Paths MUST be relative, use '/' as separator, contain no NUL,
    backslash, leading '/', empty component, "." component, or ".."
    component.
  * Path length <= 4096 bytes. Path depth <= 256 components.
  * Every parent path of every file MUST appear in the manifest as a
    "dir" entry (complete-tree invariant).
  * Windows compatibility: no component may contain illegal
    characters (< > : " | ? *), control characters, or trailing dots
    or spaces; no component's base name (before the first dot) may be
    a Windows reserved name (CON, PRN, AUX, NUL, COM1-9, LPT1-9).
  * kind MUST be "file" or "dir". For "dir", size, chunk_count, and
    chunks_bytes MUST all be 0.
  * chunk_count == 0 iff chunks_bytes == 0. chunk_count == 0 requires
    size == 0.
  * mode MUST be in [0, 0o7777].
  * mtime_utc MUST be a valid ISO 8601 timestamp ending in "Z".

Canonical form:

  The on-disk bytes MUST be canonical CBOR. `decode_manifest` verifies
  this by re-encoding the parsed structure with canonical=True and
  comparing bytes. Any non-canonical input is rejected. This prevents
  two semantically-equivalent manifests from having different byte
  representations, which would break test vectors and complicate
  determinism reasoning.

Reference: docs/SPEC.md §5.6.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional

import cbor2

from .format import FormatError

# =====================================================================
# Constants
# =====================================================================

MANIFEST_FORMAT_VERSION = "1.0"
MAX_FILES = 1_000_000
MAX_PATH_BYTES = 4096
MAX_PATH_DEPTH = 256
ALLOWED_ENCODINGS = frozenset({"utf-8"})
MAX_MODE = 0o7777

_WINDOWS_RESERVED = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})
_WINDOWS_ILLEGAL = frozenset('<>:"|?*')

# =====================================================================
# Errors
# =====================================================================

class ManifestError(FormatError):
    """Base class for manifest errors."""


class ManifestCanonicalError(ManifestError):
    """The manifest bytes are not in canonical CBOR form."""


class ManifestSchemaError(ManifestError):
    """The manifest does not conform to the schema."""


class ManifestPathError(ManifestError):
    """A file path in the manifest is invalid or unsafe."""


class ManifestConflictError(ManifestError):
    """Two manifest entries conflict with each other."""


# =====================================================================
# Data classes
# =====================================================================

@dataclass(frozen=True)
class FileEntry:
    file_id: bytes
    name_bytes: bytes
    name_encoding: str
    safe_name: Optional[str]
    kind: str              # "file" | "dir"
    size: int
    mtime_utc: str
    mode: int
    chunk_count: int
    chunks_bytes: int

    def __post_init__(self) -> None:
        _validate_file_entry(self)


@dataclass(frozen=True)
class Manifest:
    format_version: str
    files: tuple[FileEntry, ...]

    def __post_init__(self) -> None:
        if self.format_version != MANIFEST_FORMAT_VERSION:
            raise ManifestSchemaError(
                f"format_version must be {MANIFEST_FORMAT_VERSION!r}, "
                f"got {self.format_version!r}"
            )
        if len(self.files) > MAX_FILES:
            raise ManifestSchemaError(
                f"too many files: {len(self.files)} > {MAX_FILES}"
            )
        _validate_manifest(self)

    @classmethod
    def from_unsorted(cls, entries: "list[FileEntry] | tuple[FileEntry, ...]") -> "Manifest":
        """Convenience constructor that sorts by name_bytes first."""
        sorted_entries = tuple(sorted(entries, key=lambda e: e.name_bytes))
        return cls(format_version=MANIFEST_FORMAT_VERSION, files=sorted_entries)

    def total_chunks_bytes(self) -> int:
        return sum(e.chunks_bytes for e in self.files)


# =====================================================================
# Encoding
# =====================================================================

def encode_manifest(manifest: Manifest) -> bytes:
    """Encode a validated Manifest to canonical CBOR bytes."""
    files_cbor = []
    for e in manifest.files:
        d: dict[str, Any] = {
            "file_id": e.file_id,
            "name_bytes": e.name_bytes,
            "name_encoding": e.name_encoding,
            "kind": e.kind,
            "size": e.size,
            "mtime_utc": e.mtime_utc,
            "mode": e.mode,
            "chunk_count": e.chunk_count,
            "chunks_bytes": e.chunks_bytes,
        }
        if e.safe_name is not None:
            d["safe_name"] = e.safe_name
        files_cbor.append(d)
    doc = {
        "format_version": manifest.format_version,
        "files": files_cbor,
    }
    return cbor2.dumps(doc, canonical=True)


# =====================================================================
# Decoding
# =====================================================================

def decode_manifest(data: bytes) -> Manifest:
    """
    Decode and fully validate a canonical CBOR manifest.

    Raises:
      * ManifestCanonicalError if the bytes are not canonical CBOR.
      * ManifestSchemaError if the schema is violated.
      * ManifestPathError if a path is invalid or unsafe.
      * ManifestConflictError if two entries conflict.
    """
    try:
        doc = cbor2.loads(data)
    except cbor2.CBORDecodeError as e:
        raise ManifestSchemaError(f"CBOR decode failed: {e}") from e

    # Canonical form check: re-encode and compare bytes.
    try:
        reencoded = cbor2.dumps(doc, canonical=True)
    except Exception as e:
        raise ManifestSchemaError(
            f"re-encoding for canonical check failed: {e}"
        ) from e
    if reencoded != data:
        raise ManifestCanonicalError(
            "manifest is not canonical CBOR "
            "(re-encode does not match original bytes)"
        )

    return _doc_to_manifest(doc)


def _doc_to_manifest(doc: Any) -> Manifest:
    if not isinstance(doc, dict):
        raise ManifestSchemaError("manifest must be a CBOR map")
    keys = set(doc.keys())
    if keys != {"format_version", "files"}:
        raise ManifestSchemaError(
            f"manifest must have exactly keys 'format_version' and 'files', "
            f"got {sorted(keys)}"
        )
    fv = doc["format_version"]
    if not isinstance(fv, str):
        raise ManifestSchemaError("format_version must be a text string")
    raw_files = doc["files"]
    if not isinstance(raw_files, list):
        raise ManifestSchemaError("files must be a CBOR array")
    entries = tuple(_doc_to_entry(x) for x in raw_files)
    return Manifest(format_version=fv, files=entries)


_REQUIRED_ENTRY_KEYS = frozenset({
    "file_id", "name_bytes", "name_encoding", "kind",
    "size", "mtime_utc", "mode", "chunk_count", "chunks_bytes",
})
_OPTIONAL_ENTRY_KEYS = frozenset({"safe_name"})


def _doc_to_entry(x: Any) -> FileEntry:
    if not isinstance(x, dict):
        raise ManifestSchemaError("file entry must be a CBOR map")
    present = set(x.keys())
    missing = _REQUIRED_ENTRY_KEYS - present
    extra = present - _REQUIRED_ENTRY_KEYS - _OPTIONAL_ENTRY_KEYS
    if missing:
        raise ManifestSchemaError(f"file entry missing keys: {sorted(missing)}")
    if extra:
        raise ManifestSchemaError(f"file entry has unexpected keys: {sorted(extra)}")

    try:
        return FileEntry(
            file_id=_expect_bytes(x["file_id"], "file_id"),
            name_bytes=_expect_bytes(x["name_bytes"], "name_bytes"),
            name_encoding=_expect_str(x["name_encoding"], "name_encoding"),
            safe_name=_expect_opt_str(x.get("safe_name"), "safe_name"),
            kind=_expect_str(x["kind"], "kind"),
            size=_expect_uint(x["size"], "size"),
            mtime_utc=_expect_str(x["mtime_utc"], "mtime_utc"),
            mode=_expect_uint(x["mode"], "mode"),
            chunk_count=_expect_uint(x["chunk_count"], "chunk_count"),
            chunks_bytes=_expect_uint(x["chunks_bytes"], "chunks_bytes"),
        )
    except ValueError as e:
        raise ManifestSchemaError(str(e)) from e


def _expect_bytes(v: Any, name: str) -> bytes:
    if not isinstance(v, bytes):
        raise ValueError(
            f"field {name!r} must be bytes, got {type(v).__name__}"
        )
    return v


def _expect_str(v: Any, name: str) -> str:
    if not isinstance(v, str):
        raise ValueError(
            f"field {name!r} must be str, got {type(v).__name__}"
        )
    return v


def _expect_opt_str(v: Any, name: str) -> Optional[str]:
    if v is None:
        return None
    return _expect_str(v, name)


def _expect_uint(v: Any, name: str) -> int:
    # CBOR may decode integers as int; bool is a subclass of int, exclude it.
    if not isinstance(v, int) or isinstance(v, bool):
        raise ValueError(
            f"field {name!r} must be int, got {type(v).__name__}"
        )
    if v < 0:
        raise ValueError(f"field {name!r} must be non-negative, got {v}")
    return v


# =====================================================================
# Per-entry validation
# =====================================================================

def _validate_file_entry(e: FileEntry) -> None:
    if len(e.file_id) != 16:
        raise ManifestSchemaError(
            f"file_id must be 16 bytes, got {len(e.file_id)}"
        )
    if e.name_encoding not in ALLOWED_ENCODINGS:
        raise ManifestSchemaError(
            f"name_encoding must be one of {sorted(ALLOWED_ENCODINGS)}, "
            f"got {e.name_encoding!r}"
        )
    if e.kind not in ("file", "dir"):
        raise ManifestSchemaError(
            f"kind must be 'file' or 'dir', got {e.kind!r}"
        )
    if not (0 <= e.mode <= MAX_MODE):
        raise ManifestSchemaError(
            f"mode must be in [0, {MAX_MODE:#o}], got {e.mode:#o}"
        )

    if e.size < 0 or e.chunk_count < 0 or e.chunks_bytes < 0:
        raise ManifestSchemaError(
            "size, chunk_count, chunks_bytes must be non-negative"
        )
    if (e.chunk_count == 0) != (e.chunks_bytes == 0):
        raise ManifestSchemaError(
            f"chunk_count==0 iff chunks_bytes==0, got "
            f"chunk_count={e.chunk_count}, chunks_bytes={e.chunks_bytes}"
        )
    if e.chunk_count == 0 and e.size != 0:
        raise ManifestSchemaError(
            f"chunk_count==0 requires size==0, got size={e.size}"
        )

    if e.kind == "dir":
        if e.size != 0 or e.chunk_count != 0 or e.chunks_bytes != 0:
            raise ManifestSchemaError(
                "directory entry must have size=0, chunk_count=0, "
                "chunks_bytes=0"
            )

    _validate_path(e.name_bytes, e.name_encoding)

    if e.safe_name is not None:
        _validate_safe_name(e.safe_name)

    _validate_mtime(e.mtime_utc)


def _validate_path(name_bytes: bytes, encoding: str) -> None:
    if not name_bytes:
        raise ManifestPathError("path is empty")
    if len(name_bytes) > MAX_PATH_BYTES:
        raise ManifestPathError(
            f"path length {len(name_bytes)} > {MAX_PATH_BYTES}"
        )
    if b"\x00" in name_bytes:
        raise ManifestPathError("path contains NUL byte")
    if b"\\" in name_bytes:
        raise ManifestPathError("path contains backslash")
    if name_bytes.startswith(b"/"):
        raise ManifestPathError("path must not start with /")

    components = name_bytes.split(b"/")
    if len(components) > MAX_PATH_DEPTH:
        raise ManifestPathError(
            f"path depth {len(components)} > {MAX_PATH_DEPTH}"
        )
    for c in components:
        if not c:
            raise ManifestPathError("path contains empty component")
        if c in (b".", b".."):
            raise ManifestPathError(
                f"path contains {c.decode()!r} component"
            )

    try:
        text = name_bytes.decode(encoding)
    except UnicodeDecodeError as e:
        raise ManifestPathError(
            f"path is not valid {encoding}: {e}"
        ) from e

    for component in text.split("/"):
        _validate_windows_component(component)


def _validate_windows_component(c: str) -> None:
    for ch in c:
        if ch in _WINDOWS_ILLEGAL:
            raise ManifestPathError(
                f"component {c!r} contains Windows-illegal character {ch!r}"
            )
        if ord(ch) < 0x20:
            raise ManifestPathError(
                f"component {c!r} contains control character {ord(ch):#04x}"
            )
    if c.endswith(".") or c.endswith(" "):
        raise ManifestPathError(
            f"component {c!r} ends with '.' or ' ' "
            "(silently stripped by Windows)"
        )
    base = c.split(".", 1)[0].upper()
    if base in _WINDOWS_RESERVED:
        raise ManifestPathError(
            f"component {c!r} has Windows reserved base name {base!r}"
        )


def _validate_safe_name(name: str) -> None:
    if not name:
        raise ManifestSchemaError("safe_name is empty")
    try:
        ascii_bytes = name.encode("ascii")
    except UnicodeEncodeError as e:
        raise ManifestSchemaError(
            f"safe_name must be ASCII: {e}"
        ) from e
    try:
        _validate_path(ascii_bytes, "ascii")
    except ManifestPathError as e:
        raise ManifestSchemaError(
            f"safe_name must be a valid path: {e}"
        ) from e


def _validate_mtime(mtime: str) -> None:
    if not mtime.endswith("Z"):
        raise ManifestSchemaError(
            f"mtime_utc must end with 'Z', got {mtime!r}"
        )
    try:
        datetime.strptime(mtime, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as e:
        raise ManifestSchemaError(
            f"mtime_utc is not a valid ISO 8601 timestamp: {e}"
        ) from e


# =====================================================================
# Cross-entry validation
# =====================================================================

def _validate_manifest(m: Manifest) -> None:
    files = m.files

    # 1. Sorted by name_bytes, strictly ascending.
    for i in range(1, len(files)):
        if files[i].name_bytes <= files[i - 1].name_bytes:
            raise ManifestConflictError(
                f"files must be sorted by name_bytes; "
                f"index {i-1}={files[i-1].name_bytes!r} >= "
                f"index {i}={files[i].name_bytes!r}"
            )

    # 2. file_id uniqueness.
    seen_ids: set[bytes] = set()
    for e in files:
        if e.file_id in seen_ids:
            raise ManifestConflictError(
                f"duplicate file_id {e.file_id.hex()}"
            )
        seen_ids.add(e.file_id)

    # 3. Case-insensitive path collision.
    seen_lower: dict[str, bytes] = {}
    for e in files:
        try:
            lower = e.name_bytes.decode(e.name_encoding).lower()
        except UnicodeDecodeError:
            # Already rejected in per-entry validation; defensive.
            continue
        if lower in seen_lower:
            raise ManifestConflictError(
                f"case-insensitive path collision: "
                f"{seen_lower[lower]!r} and {e.name_bytes!r}"
            )
        seen_lower[lower] = e.name_bytes

    # 4. Complete-tree invariant: every parent is a dir entry.
    by_path: dict[bytes, FileEntry] = {e.name_bytes: e for e in files}
    for e in files:
        parts = e.name_bytes.split(b"/")
        for i in range(1, len(parts)):
            prefix = b"/".join(parts[:i])
            parent = by_path.get(prefix)
            if parent is None:
                raise ManifestConflictError(
                    f"{e.name_bytes!r} has ancestor {prefix!r} "
                    "that is not in the manifest"
                )
            if parent.kind != "dir":
                raise ManifestConflictError(
                    f"{e.name_bytes!r} has ancestor {prefix!r} "
                    f"of kind {parent.kind!r}, expected 'dir'"
                )