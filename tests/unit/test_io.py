# tests/unit/test_io.py
import os
import struct
from pathlib import Path

import pytest

from vpress.crypto import (
    Keypair,
    create_admin_slot,
    encrypt_manifest,
    generate_archive_id,
    generate_dek,
    sign_slot_table,
)
from vpress.format import (
    CoreHeader,
    Codec,
    FormatError,
    GenerationError,
    SignatureError,
    SlotTable,
)
from vpress.io import (
    MANIFEST_LEN_FIELD_SIZE,
    MAX_MANIFEST_LEN,
    MIN_MANIFEST_LEN,
    PREAMBLE_SIZE,
    RawArchive,
    read_archive,
    write_archive,
)


# =====================================================================
# Fixtures
# =====================================================================

@pytest.fixture
def archive_parts():
    """Build header, one signed slot table, and a manifest blob."""
    admin = Keypair.generate()
    dek = generate_dek()
    archive_id = generate_archive_id()

    header = CoreHeader(
        archive_id=archive_id,
        codec=Codec.NONE,
        chunk_size=1 << 20,
        admin_pubkey_hash=admin.pubkey_hash(),
    )

    admin_slot = create_admin_slot(dek, admin, archive_id)
    table = SlotTable(
        generation=0,
        log_present=False,
        slots=(admin_slot,),
        signature=b"",
        padding=b"\x00" * 952,
    )
    signed_table = sign_slot_table(table, admin)

    # Empty manifest: an empty CBOR map (0xa0).
    manifest_plaintext = b"\xa0"
    manifest_blob = encrypt_manifest(
        dek, archive_id, header.to_bytes(), manifest_plaintext,
    )

    return {
        "admin": admin,
        "dek": dek,
        "header": header,
        "slot_table": signed_table,
        "manifest_blob": manifest_blob,
        "manifest_plaintext": manifest_plaintext,
    }


def _write_minimal(tmp_path: Path, parts) -> Path:
    path = tmp_path / "test.vpa"
    write_archive(
        path,
        header=parts["header"],
        slot_a=parts["slot_table"],
        slot_b=parts["slot_table"],
        manifest_blob=parts["manifest_blob"],
        chunk_iter=iter([]),
    )
    return path


# =====================================================================
# Round-trip
# =====================================================================

class TestRoundTrip:
    def test_minimal_archive(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        raw = read_archive(path)

        assert raw.header == archive_parts["header"]
        assert raw.manifest_blob == archive_parts["manifest_blob"]
        assert raw.file_size == path.stat().st_size
        assert raw.chunk_offset == PREAMBLE_SIZE + len(archive_parts["manifest_blob"]) - MANIFEST_LEN_FIELD_SIZE
        assert raw.chunk_section_size == 0

    def test_slot_table_preserved(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        raw = read_archive(path)
        # Signed regions (including signature) must match
        assert raw.slot_table.signed_bytes() == archive_parts["slot_table"].signed_bytes()

    def test_with_one_chunk(self, tmp_path, archive_parts):
        path = tmp_path / "chunked.vpa"
        write_archive(
            path,
            header=archive_parts["header"],
            slot_a=archive_parts["slot_table"],
            slot_b=archive_parts["slot_table"],
            manifest_blob=archive_parts["manifest_blob"],
            chunk_iter=iter([b"hello-world-chunk"]),
        )
        raw = read_archive(path)
        assert raw.chunk_section_size == len(b"hello-world-chunk")


# =====================================================================
# read_archive rejects
# =====================================================================

class TestReadRejects:
    def test_missing_file(self, tmp_path):
        with pytest.raises(FormatError):
            read_archive(tmp_path / "does-not-exist.vpa")

    def test_file_too_small(self, tmp_path):
        path = tmp_path / "tiny.vpa"
        path.write_bytes(b"\x00" * 100)
        with pytest.raises(FormatError, match="too small"):
            read_archive(path)

    def test_bad_magic(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        data = bytearray(path.read_bytes())
        data[0] = ord("X")
        path.write_bytes(bytes(data))
        with pytest.raises(FormatError):
            read_archive(path)

    def test_both_slot_tables_tampered(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        data = bytearray(path.read_bytes())
        # Flip one byte in each slot-table signature region
        sig_a_offset = 0x50 + 6080
        sig_b_offset = 0x50 + 6144 + 6080
        data[sig_a_offset] ^= 0xFF
        data[sig_b_offset] ^= 0xFF
        path.write_bytes(bytes(data))
        with pytest.raises(SignatureError):
            read_archive(path)

    def test_one_slot_table_tampered_falls_back(self, tmp_path, archive_parts):
        """If copy A is corrupt but B is valid, read must succeed."""
        path = _write_minimal(tmp_path, archive_parts)
        data = bytearray(path.read_bytes())
        # Corrupt slot table A's signature
        sig_a_offset = 0x50 + 6080
        data[sig_a_offset] ^= 0xFF
        path.write_bytes(bytes(data))
        raw = read_archive(path)  # must not raise
        # The surviving copy (B) is what we get
        assert raw.slot_table.signed_bytes() == archive_parts["slot_table"].signed_bytes()

    def test_manifest_len_too_small(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        data = bytearray(path.read_bytes())
        manifest_len_offset = 0x50 + 2 * 6144
        data[manifest_len_offset:manifest_len_offset + 4] = struct.pack(">I", MIN_MANIFEST_LEN - 1)
        path.write_bytes(bytes(data))
        with pytest.raises(FormatError, match="out of range"):
            read_archive(path)

    def test_manifest_len_too_large(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        data = bytearray(path.read_bytes())
        manifest_len_offset = 0x50 + 2 * 6144
        data[manifest_len_offset:manifest_len_offset + 4] = struct.pack(">I", MAX_MANIFEST_LEN + 1)
        path.write_bytes(bytes(data))
        with pytest.raises(FormatError, match="out of range"):
            read_archive(path)

    def test_manifest_len_exceeds_file(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        data = bytearray(path.read_bytes())
        manifest_len_offset = 0x50 + 2 * 6144
        # Set manifest_len to a value that is > file size
        data[manifest_len_offset:manifest_len_offset + 4] = struct.pack(">I", 0x100000)
        path.write_bytes(bytes(data))
        with pytest.raises(FormatError, match="chunk_offset"):
            read_archive(path)


# =====================================================================
# write_archive rejects and edge cases
# =====================================================================

class TestWriteRejects:
    def test_existing_file_without_force(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        with pytest.raises(FileExistsError):
            write_archive(
                path,
                header=archive_parts["header"],
                slot_a=archive_parts["slot_table"],
                slot_b=archive_parts["slot_table"],
                manifest_blob=archive_parts["manifest_blob"],
                chunk_iter=iter([]),
            )

    def test_existing_file_with_force(self, tmp_path, archive_parts):
        path = _write_minimal(tmp_path, archive_parts)
        write_archive(
            path,
            header=archive_parts["header"],
            slot_a=archive_parts["slot_table"],
            slot_b=archive_parts["slot_table"],
            manifest_blob=archive_parts["manifest_blob"],
            chunk_iter=iter([]),
            force=True,
        )

    def test_unsigned_slot_table(self, tmp_path, archive_parts):
        unsigned = SlotTable(
            generation=0,
            log_present=False,
            slots=(archive_parts["slot_table"].slots[0],),
            signature=b"",
            padding=b"\x00" * 952,
        )
        with pytest.raises(SignatureError):
            write_archive(
                tmp_path / "x.vpa",
                header=archive_parts["header"],
                slot_a=unsigned,
                slot_b=archive_parts["slot_table"],
                manifest_blob=archive_parts["manifest_blob"],
                chunk_iter=iter([]),
            )

    def test_manifest_blob_bad_prefix(self, tmp_path, archive_parts):
        bad_blob = b"\xff\xff\xff\xff" + b"data"
        with pytest.raises(ValueError, match="length prefix"):
            write_archive(
                tmp_path / "x.vpa",
                header=archive_parts["header"],
                slot_a=archive_parts["slot_table"],
                slot_b=archive_parts["slot_table"],
                manifest_blob=bad_blob,
                chunk_iter=iter([]),
            )

    def test_chunk_iter_raises_cleans_up(self, tmp_path, archive_parts):
        path = tmp_path / "x.vpa"

        def bad_iter():
            yield b"first"
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError, match="boom"):
            write_archive(
                path,
                header=archive_parts["header"],
                slot_a=archive_parts["slot_table"],
                slot_b=archive_parts["slot_table"],
                manifest_blob=archive_parts["manifest_blob"],
                chunk_iter=bad_iter(),
            )
        # No archive was published
        assert not path.exists()
        # No temp file was left behind
        leftovers = list(tmp_path.glob(".vpress-*"))
        assert leftovers == []

    def test_equal_generation_identical_ok(self, tmp_path, archive_parts):
        """Fresh archives write both copies at gen 0, identical content."""
        path = _write_minimal(tmp_path, archive_parts)
        assert path.exists()

    def test_equal_generation_different_fails(self, tmp_path, archive_parts):
        """Two different tables at the same generation is a bug, not a feature."""
        admin = archive_parts["admin"]
        # Build a second table at generation 0 with an extra recipient slot
        # (different content, same generation) — should be rejected.
        from vpress.crypto import create_hpke_slot, Keypair
        recipient = Keypair.generate()
        extra_slot = create_hpke_slot(
            archive_parts["dek"],
            recipient.x25519_pub_bytes,
            archive_parts["header"].archive_id,
        )
        admin_slot = archive_parts["slot_table"].slots[0]
        different = SlotTable(
            generation=0,
            log_present=False,
            slots=(admin_slot, extra_slot),
            signature=b"",
            padding=b"\x01" * 952,
        )
        different_signed = sign_slot_table(different, admin)

        with pytest.raises(ValueError, match="generation"):
            write_archive(
                tmp_path / "x.vpa",
                header=archive_parts["header"],
                slot_a=archive_parts["slot_table"],
                slot_b=different_signed,
                manifest_blob=archive_parts["manifest_blob"],
                chunk_iter=iter([]),
            )


# =====================================================================
# Slot edit simulation (the "double-buffer" pattern)
# =====================================================================

class TestSlotEditPattern:
    def test_write_gen_n_and_gen_n_minus_1(self, tmp_path, archive_parts):
        """
        After the first slot edit, the two copies have different
        generations. The reader must pick the higher.
        """
        admin = archive_parts["admin"]
        old_table = archive_parts["slot_table"]  # gen 0
        new_table = SlotTable(
            generation=1,
            log_present=False,
            slots=old_table.slots,
            signature=b"",
            padding=b"\x03" * 952,
        )
        new_signed = sign_slot_table(new_table, admin)

        path = tmp_path / "edited.vpa"
        write_archive(
            path,
            header=archive_parts["header"],
            slot_a=new_signed,
            slot_b=old_table,
            manifest_blob=archive_parts["manifest_blob"],
            chunk_iter=iter([]),
        )
        raw = read_archive(path)
        assert raw.slot_table.generation == 1