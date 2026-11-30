# tests/unit/test_archive_read.py
import os
import shutil
import stat
import zstandard

import pytest

from vpress.archive_create import create_archive
from vpress.archive_read import (
    ContentError,
    ExtractionError,
    UnwrapError,
    VerifyReport,
    extract_archive,
    open_archive,
    verify_archive,
)
from vpress.crypto import Keypair
from vpress.format import Codec
from vpress.keyfile import PublicIdentity

# =====================================================================
# Fixtures
# =====================================================================

@pytest.fixture
def admin():
    return Keypair.generate()


@pytest.fixture
def source_tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_bytes(b"hello a\n")
    (src / "b.txt").write_bytes(b"hello b\n")
    (src / "sub").mkdir()
    (src / "sub" / "c.txt").write_bytes(b"hello c\n")
    (src / "empty.txt").write_bytes(b"")
    (src / "empty_dir").mkdir()
    return src


@pytest.fixture
def archive_path(tmp_path, source_tree, admin):
    out = tmp_path / "test.vpa"
    create_archive(
        out, source_tree, admin=admin,
        passphrase=b"test-pass", codec=Codec.NONE,
    )
    return out


@pytest.fixture
def archive_zstd(tmp_path, source_tree, admin):
    out = tmp_path / "test-zstd.vpa"
    create_archive(
        out, source_tree, admin=admin,
        passphrase=b"test-pass", codec=Codec.ZSTD,
    )
    return out


# =====================================================================
# open_archive
# =====================================================================

class TestOpen:
    def test_open_with_passphrase(self, archive_path):
        ar = open_archive(archive_path, passphrase=b"test-pass")
        assert ar.raw is not None
        assert len(ar.dek) == 32
        assert len(ar.manifest.files) == 6  # a.txt, b.txt, empty.txt, sub, sub/c.txt, empty_dir → wait

    def test_wrong_passphrase(self, archive_path):
        with pytest.raises(UnwrapError):
            open_archive(archive_path, passphrase=b"wrong")

    def test_no_credential(self, archive_path):
        with pytest.raises(UnwrapError):
            open_archive(archive_path)

    def test_open_with_keypair(self, tmp_path, source_tree):
        admin = Keypair.generate()
        recipient = Keypair.generate()
        out = tmp_path / "test.vpa"
        create_archive(
            out, source_tree, admin=admin,
            recipients=[PublicIdentity.from_keypair(recipient)],
            codec=Codec.NONE,
        )
        ar = open_archive(out, keypair=recipient)
        assert ar.manifest is not None

    def test_open_with_admin_keypair(self, tmp_path, source_tree):
        admin = Keypair.generate()
        out = tmp_path / "test.vpa"
        create_archive(out, source_tree, admin=admin, passphrase=b"x", codec=Codec.NONE)
        ar = open_archive(out, keypair=admin)
        assert ar.manifest is not None

    def test_wrong_keypair(self, tmp_path, source_tree):
        admin = Keypair.generate()
        recipient = Keypair.generate()
        other = Keypair.generate()
        out = tmp_path / "test.vpa"
        create_archive(
            out, source_tree, admin=admin,
            recipients=[PublicIdentity.from_keypair(recipient)],
            codec=Codec.NONE,
        )
        with pytest.raises(UnwrapError):
            open_archive(out, keypair=other)


# =====================================================================
# list
# =====================================================================

class TestList:
    def test_sorted(self, archive_path):
        ar = open_archive(archive_path, passphrase=b"test-pass")
        entries = ar.list()
        names = [e.name_bytes for e in entries]
        assert names == sorted(names)

    def test_contents(self, archive_path):
        ar = open_archive(archive_path, passphrase=b"test-pass")
        names = {e.name_bytes for e in ar.list()}
        assert b"a.txt" in names
        assert b"b.txt" in names
        assert b"sub" in names
        assert b"sub/c.txt" in names
        assert b"empty.txt" in names
        assert b"empty_dir" in names


# =====================================================================
# verify
# =====================================================================

class TestVerify:
    def test_all_stages_pass(self, archive_zstd):
        report = verify_archive(archive_zstd, passphrase=b"test-pass")
        assert report.overall
        assert report.structural.passed
        assert report.cryptographic.passed
        assert report.content.passed
        assert report.recovery.passed

    def test_wrong_passphrase(self, archive_path):
        report = verify_archive(archive_path, passphrase=b"wrong")
        assert not report.overall
        assert report.structural.passed  # layout is fine
        assert not report.cryptographic.passed
        assert not report.recovery.passed

    def test_bitflipped_chunk(self, archive_path):
        data = bytearray(archive_path.read_bytes())
        # Flip a byte in the middle of the chunk section
        ar = open_archive(archive_path, passphrase=b"test-pass")
        data[ar.raw.chunk_offset + 5] ^= 0xFF
        archive_path.write_bytes(bytes(data))
        report = verify_archive(archive_path, passphrase=b"test-pass")
        assert not report.overall
        assert not report.cryptographic.passed

    def test_truncated_archive(self, archive_path):
        data = archive_path.read_bytes()
        archive_path.write_bytes(data[:-20])
        report = verify_archive(archive_path, passphrase=b"test-pass")
        assert not report.overall
        assert not report.structural.passed or not report.content.passed

    def test_trailing_bytes(self, archive_path):
        data = archive_path.read_bytes()
        archive_path.write_bytes(data + b"\x00extra")
        report = verify_archive(archive_path, passphrase=b"test-pass")
        assert not report.overall
        assert not report.structural.passed

    def test_bad_magic(self, archive_path):
        data = bytearray(archive_path.read_bytes())
        data[0] = ord("X")
        archive_path.write_bytes(bytes(data))
        report = verify_archive(archive_path, passphrase=b"test-pass")
        assert not report.overall
        assert not report.structural.passed


# =====================================================================
# extract
# =====================================================================

class TestExtract:
    def test_roundtrip_none_codec(self, archive_path, source_tree, tmp_path):
        dest = tmp_path / "out"
        result = extract_archive(
            archive_path, dest, passphrase=b"test-pass",
        )
        assert result.files_extracted == 4  # a, b, c, empty.txt
        assert result.dirs_extracted == 2  # sub, empty_dir
        assert (dest / "a.txt").read_bytes() == b"hello a\n"
        assert (dest / "b.txt").read_bytes() == b"hello b\n"
        assert (dest / "sub" / "c.txt").read_bytes() == b"hello c\n"
        assert (dest / "empty.txt").read_bytes() == b""
        assert (dest / "empty_dir").is_dir()

    def test_roundtrip_zstd(self, archive_zstd, tmp_path):
        dest = tmp_path / "out"
        extract_archive(archive_zstd, dest, passphrase=b"test-pass")
        assert (dest / "a.txt").read_bytes() == b"hello a\n"
        assert (dest / "sub" / "c.txt").read_bytes() == b"hello c\n"

    def test_zstd_skips_empty_file(self, archive_zstd, tmp_path):
        dest = tmp_path / "out"
        extract_archive(archive_zstd, dest, passphrase=b"test-pass")
        assert (dest / "empty.txt").read_bytes() == b""
        assert (dest / "empty.txt").stat().st_size == 0

    def test_dest_exists_no_overwrite(self, archive_path, tmp_path):
        dest = tmp_path / "out"
        dest.mkdir()
        with pytest.raises(ExtractionError, match="exists"):
            extract_archive(archive_path, dest, passphrase=b"test-pass")

    def test_dest_exists_with_overwrite(self, archive_path, tmp_path):
        dest = tmp_path / "out"
        dest.mkdir()
        (dest / "old.txt").write_bytes(b"old")
        extract_archive(
            archive_path, dest, passphrase=b"test-pass", overwrite=True,
        )
        assert (dest / "a.txt").exists()
        assert not (dest / "old.txt").exists()

    def test_dest_is_symlink_refused(self, archive_path, tmp_path):
        if os.name != "posix":
            pytest.skip("symlink creation needs elevated privileges on Windows")
        target = tmp_path / "real-dir"
        target.mkdir()
        dest = tmp_path / "link"
        dest.symlink_to(target)
        with pytest.raises(ExtractionError, match="symlink"):
            extract_archive(archive_path, dest, passphrase=b"test-pass")

    def test_failure_cleans_staging(self, archive_path, tmp_path):
        # Corrupt a chunk so extraction fails partway
        data = bytearray(archive_path.read_bytes())
        ar = open_archive(archive_path, passphrase=b"test-pass")
        data[ar.raw.chunk_offset + 5] ^= 0xFF
        archive_path.write_bytes(bytes(data))
        dest = tmp_path / "out"
        with pytest.raises(ContentError):
            extract_archive(archive_path, dest, passphrase=b"test-pass")
        assert not dest.exists()
        # No staging residue
        assert list(tmp_path.glob(".vpress-extract-*")) == []

    def test_preserve_mode_false_default(self, archive_path, tmp_path):
        if os.name != "posix":
            pytest.skip("POSIX only")
        dest = tmp_path / "out"
        extract_archive(archive_path, dest, passphrase=b"test-pass")
        mode = (dest / "a.txt").stat().st_mode & 0o777
        assert mode == 0o644

    def test_preserve_mode_true(self, archive_path, tmp_path):
        if os.name != "posix":
            pytest.skip("POSIX only")
        dest = tmp_path / "out"
        extract_archive(
            archive_path, dest, passphrase=b"test-pass", preserve_mode=True,
        )
        # Source was written with default umask, so mode is 0o644-ish.
        mode = (dest / "a.txt").stat().st_mode & 0o777
        # No setuid/setgid/sticky bits
        assert (mode & 0o7000) == 0

    def test_no_setuid_on_extract(self, tmp_path, source_tree):
        if os.name != "posix":
            pytest.skip("POSIX only")
        src = tmp_path / "src2"
        src.mkdir()
        f = src / "suid.bin"
        f.write_bytes(b"binary")
        os.chmod(f, 0o4755)
        admin = Keypair.generate()
        out = tmp_path / "test.vpa"
        create_archive(
            out, src, admin=admin, passphrase=b"t", codec=Codec.NONE,
        )
        dest = tmp_path / "out"
        extract_archive(
            out, dest, passphrase=b"t", preserve_mode=True,
        )
        mode = (dest / "suid.bin").stat().st_mode
        assert (mode & stat.S_ISUID) == 0