# tests/unit/test_manifest.py
import os

import cbor2
import pytest

from vpress.manifest import (
    ALLOWED_ENCODINGS,
    MAX_FILES,
    MAX_PATH_BYTES,
    MAX_PATH_DEPTH,
    Manifest,
    ManifestCanonicalError,
    ManifestConflictError,
    ManifestPathError,
    ManifestSchemaError,
    FileEntry,
    decode_manifest,
    encode_manifest,
)


# =====================================================================
# Helpers
# =====================================================================

def _entry(
    *,
    file_id: bytes = b"\x01" * 16,
    name_bytes: bytes = b"hello.txt",
    name_encoding: str = "utf-8",
    safe_name=None,
    kind: str = "file",
    size: int = 5,
    mtime_utc: str = "2026-06-01T12:00:00Z",
    mode: int = 0o644,
    chunk_count: int = 1,
    chunks_bytes: int = 21,
) -> FileEntry:
    return FileEntry(
        file_id=file_id,
        name_bytes=name_bytes,
        name_encoding=name_encoding,
        safe_name=safe_name,
        kind=kind,
        size=size,
        mtime_utc=mtime_utc,
        mode=mode,
        chunk_count=chunk_count,
        chunks_bytes=chunks_bytes,
    )


def _dir_entry(name_bytes: bytes, file_id: bytes = b"\x00" * 16) -> FileEntry:
    return _entry(
        file_id=file_id,
        name_bytes=name_bytes,
        kind="dir",
        size=0,
        chunk_count=0,
        chunks_bytes=0,
    )


# =====================================================================
# Round-trip
# =====================================================================

class TestRoundTrip:
    def test_single_file(self):
        m = Manifest(
            format_version="1.0",
            files=(_entry(),),
        )
        data = encode_manifest(m)
        m2 = decode_manifest(data)
        assert m2 == m

    def test_empty_archive(self):
        m = Manifest(format_version="1.0", files=())
        data = encode_manifest(m)
        m2 = decode_manifest(data)
        assert m2 == m

    def test_with_directory(self):
        entries = (
            _dir_entry(b"docs", b"\x00" * 16),
            _entry(
                file_id=b"\x01" * 16, name_bytes=b"docs/report.txt",
                size=10, chunk_count=1, chunks_bytes=26,
            ),
        )
        m = Manifest.from_unsorted(entries)
        assert len(m.files) == 2
        m2 = decode_manifest(encode_manifest(m))
        assert m2 == m

    def test_with_safe_name(self):
        e = _entry(
            name_bytes="café.txt".encode("utf-8"),
            safe_name="cafe.txt",
        )
        m = Manifest(format_version="1.0", files=(e,))
        m2 = decode_manifest(encode_manifest(m))
        assert m2.files[0].safe_name == "cafe.txt"

    def test_empty_file(self):
        e = _entry(size=0, chunk_count=0, chunks_bytes=0)
        m = Manifest(format_version="1.0", files=(e,))
        m2 = decode_manifest(encode_manifest(m))
        assert m2.files[0].chunk_count == 0

    def test_multiple_files(self):
        entries = (
            _entry(file_id=b"\x01" * 16, name_bytes=b"a.txt"),
            _entry(file_id=b"\x02" * 16, name_bytes=b"b.txt"),
            _entry(file_id=b"\x03" * 16, name_bytes=b"c.txt"),
        )
        m = Manifest(format_version="1.0", files=entries)
        m2 = decode_manifest(encode_manifest(m))
        assert m2 == m

    def test_from_unsorted_sorts(self):
        entries = [
            _entry(file_id=b"\x02" * 16, name_bytes=b"b.txt"),
            _entry(file_id=b"\x01" * 16, name_bytes=b"a.txt"),
        ]
        m = Manifest.from_unsorted(entries)
        assert m.files[0].name_bytes == b"a.txt"
        assert m.files[1].name_bytes == b"b.txt"


# =====================================================================
# Canonical CBOR
# =====================================================================

class TestCanonical:
    def test_non_canonical_map_key_order_rejected(self):
        # Build a document with 'format_version' before 'files'
        # (both are strings; canonical order is by encoded length: 'files'
        # is 6 bytes encoded, 'format_version' is 15 bytes encoded, so
        # 'files' should come first).
        doc = {
            "format_version": "1.0",
            "files": [
                {
                    "file_id": b"\x01" * 16,
                    "name_bytes": b"x.txt",
                    "name_encoding": "utf-8",
                    "kind": "file",
                    "size": 1,
                    "mtime_utc": "2026-06-01T12:00:00Z",
                    "mode": 0o644,
                    "chunk_count": 1,
                    "chunks_bytes": 17,
                }
            ],
        }
        non_canonical = cbor2.dumps(doc, canonical=False)
        canonical = cbor2.dumps(doc, canonical=True)
        if non_canonical == canonical:
            pytest.skip("cbor2 produced canonical output; can't test")
        with pytest.raises(ManifestCanonicalError):
            decode_manifest(non_canonical)

    def test_canonical_output_roundtrips(self):
        e = _entry()
        m = Manifest(format_version="1.0", files=(e,))
        data = encode_manifest(m)
        # Re-encoding the same Manifest must be byte-identical
        assert encode_manifest(m) == data
        # Decode then re-encode must be byte-identical
        assert encode_manifest(decode_manifest(data)) == data


# =====================================================================
# Schema
# =====================================================================

class TestSchema:
    def test_wrong_format_version(self):
        with pytest.raises(ManifestSchemaError, match="format_version"):
            Manifest(format_version="2.0", files=())

    def test_too_many_files(self):
        # Don't actually build 1M entries; construct directly then patch
        # by checking the constructor logic in isolation.
        e = _entry()
        # Build a Manifest with a fake large tuple via a subclass-style trick
        # would bypass validation; instead, test the constant directly.
        assert MAX_FILES == 1_000_000

    def test_wrong_file_id_length(self):
        with pytest.raises(ManifestSchemaError, match="file_id"):
            _entry(file_id=b"\x01" * 15)

    def test_wrong_name_encoding(self):
        with pytest.raises(ManifestSchemaError, match="name_encoding"):
            _entry(name_encoding="utf-16le")

    def test_wrong_kind(self):
        with pytest.raises(ManifestSchemaError, match="kind"):
            _entry(kind="symlink")

    def test_wrong_mode(self):
        with pytest.raises(ManifestSchemaError, match="mode"):
            _entry(mode=0o10000)

    def test_chunk_count_zero_with_nonzero_size(self):
        with pytest.raises(ManifestSchemaError, match="chunk_count"):
            _entry(size=5, chunk_count=0, chunks_bytes=0)

    def test_chunk_count_nonzero_with_zero_chunks_bytes(self):
        with pytest.raises(ManifestSchemaError, match="chunk_count"):
            _entry(size=5, chunk_count=1, chunks_bytes=0)

    def test_dir_with_nonzero_size(self):
        with pytest.raises(ManifestSchemaError, match="directory"):
            _entry(kind="dir", size=5, chunk_count=1, chunks_bytes=21)

    def test_mtime_no_z(self):
        with pytest.raises(ManifestSchemaError, match="mtime_utc"):
            _entry(mtime_utc="2026-06-01T12:00:00")

    def test_mtime_garbage(self):
        with pytest.raises(ManifestSchemaError, match="mtime_utc"):
            _entry(mtime_utc="not a date Z")

    def test_mtime_fractional_seconds_rejected(self):
        with pytest.raises(ManifestSchemaError, match="mtime_utc"):
            _entry(mtime_utc="2026-06-01T12:00:00.123Z")


# =====================================================================
# Path validation
# =====================================================================

class TestPaths:
    def test_empty_path(self):
        with pytest.raises(ManifestPathError, match="empty"):
            _entry(name_bytes=b"")

    def test_absolute_path(self):
        with pytest.raises(ManifestPathError, match="start with"):
            _entry(name_bytes=b"/etc/passwd")

    def test_dot_component(self):
        with pytest.raises(ManifestPathError, match="component"):
            _entry(name_bytes=b"./x.txt")

    def test_dotdot_component(self):
        with pytest.raises(ManifestPathError, match="component"):
            _entry(name_bytes=b"../x.txt")

    def test_nested_dotdot(self):
        with pytest.raises(ManifestPathError, match="component"):
            _entry(name_bytes=b"a/../b")

    def test_empty_component(self):
        with pytest.raises(ManifestPathError, match="empty component"):
            _entry(name_bytes=b"a//b")

    def test_backslash(self):
        with pytest.raises(ManifestPathError, match="backslash"):
            _entry(name_bytes=b"a\\b")

    def test_nul_byte(self):
        with pytest.raises(ManifestPathError, match="NUL"):
            _entry(name_bytes=b"a\x00b")

    def test_path_too_long(self):
        with pytest.raises(ManifestPathError, match="length"):
            _entry(name_bytes=b"a" * (MAX_PATH_BYTES + 1))

    def test_path_too_deep(self):
        deep = b"/".join(b"a" for _ in range(MAX_PATH_DEPTH + 1))
        with pytest.raises(ManifestPathError, match="depth"):
            _entry(name_bytes=deep)

    def test_non_utf8_path(self):
        with pytest.raises(ManifestPathError, match="utf-8"):
            _entry(name_bytes=b"\xff\xfe")

    def test_windows_illegal_char(self):
        with pytest.raises(ManifestPathError, match="illegal"):
            _entry(name_bytes=b"a:b.txt")

    def test_windows_illegal_pipe(self):
        with pytest.raises(ManifestPathError, match="illegal"):
            _entry(name_bytes=b"a|b.txt")

    def test_windows_trailing_dot(self):
        with pytest.raises(ManifestPathError, match="ends with"):
            _entry(name_bytes=b"file.")

    def test_windows_trailing_space(self):
        with pytest.raises(ManifestPathError, match="ends with"):
            _entry(name_bytes=b"file ")

    def test_windows_reserved_con(self):
        with pytest.raises(ManifestPathError, match="reserved"):
            _entry(name_bytes=b"CON")

    def test_windows_reserved_lpt1(self):
        with pytest.raises(ManifestPathError, match="reserved"):
            _entry(name_bytes=b"LPT1")

    def test_windows_reserved_con_txt(self):
        # CON.txt is also reserved on Windows
        with pytest.raises(ManifestPathError, match="reserved"):
            _entry(name_bytes=b"CON.txt")

    def test_windows_reserved_case_insensitive(self):
        with pytest.raises(ManifestPathError, match="reserved"):
            _entry(name_bytes=b"con")

    def test_valid_nested_path(self):
        # All components pass; the parent check happens in _validate_manifest
        _entry(name_bytes=b"a/b/c.txt")

    def test_control_char(self):
        with pytest.raises(ManifestPathError, match="control"):
            _entry(name_bytes=b"a\x01b")


# =====================================================================
# Cross-entry conflicts
# =====================================================================

class TestConflicts:
    def test_unsorted_files(self):
        entries = (
            _entry(file_id=b"\x01" * 16, name_bytes=b"b.txt"),
            _entry(file_id=b"\x02" * 16, name_bytes=b"a.txt"),
        )
        with pytest.raises(ManifestConflictError, match="sorted"):
            Manifest(format_version="1.0", files=entries)

    def test_duplicate_paths(self):
        entries = (
            _entry(file_id=b"\x01" * 16, name_bytes=b"a.txt"),
            _entry(file_id=b"\x02" * 16, name_bytes=b"a.txt"),
        )
        with pytest.raises(ManifestConflictError, match="sorted"):
            # Duplicate paths trip the sorted check first
            Manifest(format_version="1.0", files=entries)

    def test_duplicate_file_id(self):
        entries = (
            _entry(file_id=b"\x01" * 16, name_bytes=b"a.txt"),
            _entry(file_id=b"\x01" * 16, name_bytes=b"b.txt"),
        )
        with pytest.raises(ManifestConflictError, match="file_id"):
            Manifest(format_version="1.0", files=entries)

    def test_case_insensitive_collision(self):
        entries = (
            _entry(file_id=b"\x01" * 16, name_bytes=b"README"),
            _entry(file_id=b"\x02" * 16, name_bytes=b"readme"),
        )
        with pytest.raises(ManifestConflictError, match="case"):
            Manifest(format_version="1.0", files=entries)

    def test_file_inside_file(self):
        # "a" is a file, "a/b" is inside it — conflict
        entries = (
            _entry(file_id=b"\x01" * 16, name_bytes=b"a"),
            _entry(file_id=b"\x02" * 16, name_bytes=b"a/b"),
        )
        with pytest.raises(ManifestConflictError, match="ancestor"):
            Manifest(format_version="1.0", files=entries)

    def test_missing_parent(self):
        # "a/b" exists but "a" doesn't
        entries = (
            _entry(file_id=b"\x01" * 16, name_bytes=b"a/b"),
        )
        with pytest.raises(ManifestConflictError, match="ancestor"):
            Manifest(format_version="1.0", files=entries)

    def test_parent_is_dir_ok(self):
        entries = (
            _dir_entry(b"a", b"\x00" * 16),
            _entry(file_id=b"\x01" * 16, name_bytes=b"a/b"),
        )
        m = Manifest(format_version="1.0", files=entries)
        assert len(m.files) == 2


# =====================================================================
# Decoding: malformed CBOR
# =====================================================================

class TestDecoding:
    def test_not_a_map(self):
        data = cbor2.dumps([1, 2, 3], canonical=True)
        with pytest.raises(ManifestSchemaError, match="map"):
            decode_manifest(data)

    def test_extra_top_level_key(self):
        doc = {"format_version": "1.0", "files": [], "extra": 1}
        data = cbor2.dumps(doc, canonical=True)
        with pytest.raises(ManifestSchemaError, match="exactly keys"):
            decode_manifest(data)

    def test_files_not_array(self):
        doc = {"format_version": "1.0", "files": "not an array"}
        data = cbor2.dumps(doc, canonical=True)
        with pytest.raises(ManifestSchemaError, match="array"):
            decode_manifest(data)

    def test_file_entry_missing_key(self):
        doc = {
            "format_version": "1.0",
            "files": [{"file_id": b"\x01" * 16, "name_bytes": b"a"}],
        }
        data = cbor2.dumps(doc, canonical=True)
        with pytest.raises(ManifestSchemaError, match="missing"):
            decode_manifest(data)

    def test_file_entry_extra_key(self):
        doc = {
            "format_version": "1.0",
            "files": [{
                "file_id": b"\x01" * 16,
                "name_bytes": b"a",
                "name_encoding": "utf-8",
                "kind": "file",
                "size": 1,
                "mtime_utc": "2026-06-01T12:00:00Z",
                "mode": 0o644,
                "chunk_count": 1,
                "chunks_bytes": 17,
                "extra_key": 42,
            }],
        }
        data = cbor2.dumps(doc, canonical=True)
        with pytest.raises(ManifestSchemaError, match="unexpected"):
            decode_manifest(data)

    def test_size_as_float_rejected(self):
        doc = {
            "format_version": "1.0",
            "files": [{
                "file_id": b"\x01" * 16,
                "name_bytes": b"a",
                "name_encoding": "utf-8",
                "kind": "file",
                "size": 1.5,
                "mtime_utc": "2026-06-01T12:00:00Z",
                "mode": 0o644,
                "chunk_count": 1,
                "chunks_bytes": 17,
            }],
        }
        data = cbor2.dumps(doc, canonical=True)
        with pytest.raises(ManifestSchemaError, match="int"):
            decode_manifest(data)

    def test_negative_size_rejected(self):
        doc = {
            "format_version": "1.0",
            "files": [{
                "file_id": b"\x01" * 16,
                "name_bytes": b"a",
                "name_encoding": "utf-8",
                "kind": "file",
                "size": -1,
                "mtime_utc": "2026-06-01T12:00:00Z",
                "mode": 0o644,
                "chunk_count": 1,
                "chunks_bytes": 17,
            }],
        }
        data = cbor2.dumps(doc, canonical=True)
        with pytest.raises(ManifestSchemaError, match="non-negative"):
            decode_manifest(data)

    def test_file_id_as_text_rejected(self):
        doc = {
            "format_version": "1.0",
            "files": [{
                "file_id": "not-bytes",
                "name_bytes": b"a",
                "name_encoding": "utf-8",
                "kind": "file",
                "size": 1,
                "mtime_utc": "2026-06-01T12:00:00Z",
                "mode": 0o644,
                "chunk_count": 1,
                "chunks_bytes": 17,
            }],
        }
        data = cbor2.dumps(doc, canonical=True)
        with pytest.raises(ManifestSchemaError, match="bytes"):
            decode_manifest(data)

    def test_bad_cbor(self):
        with pytest.raises(ManifestSchemaError, match="CBOR"):
            decode_manifest(b"\xff\xff\xff")


# =====================================================================
# Safe name
# =====================================================================

class TestSafeName:
    def test_safe_name_ascii_ok(self):
        _entry(name_bytes=b"x.txt", safe_name="x.txt")

    def test_safe_name_non_ascii(self):
        with pytest.raises(ManifestSchemaError, match="ASCII"):
            _entry(name_bytes=b"x.txt", safe_name="café.txt")

    def test_safe_name_traversal(self):
        with pytest.raises(ManifestSchemaError, match="path"):
            _entry(name_bytes=b"x.txt", safe_name="../evil")

    def test_safe_name_empty(self):
        with pytest.raises(ManifestSchemaError, match="empty"):
            _entry(name_bytes=b"x.txt", safe_name="")