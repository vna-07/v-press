# tests/unit/test_crypto.py
import os

import pytest

from vpress.crypto import (
    CryptoSignatureError,
    DecryptionError,
    Keypair,
    MANIFEST_LEN_FIELD_SIZE,
    MANIFEST_NONCE_LEN,
    GCM_TAG_LEN,
    chunk_decrypt,
    chunk_encrypt,
    create_admin_slot,
    create_hpke_slot,
    create_passphrase_slot,
    decrypt_manifest,
    derive_file_key,
    derive_key_id,
    derive_manifest_key,
    derive_pubkey_hash,
    encrypt_manifest,
    generate_archive_id,
    generate_dek,
    sign_slot_table,
    unwrap_admin_slot,
    unwrap_hpke_slot,
    unwrap_passphrase_slot,
    verify_slot_table,
)
from vpress.format import (
    CoreHeader, Codec, Slot, SlotRole, SlotTable, SlotType,
)

# ---- Fixtures ----

@pytest.fixture
def header_bytes():
    h = CoreHeader(
        archive_id=b"\x01" * 16,
        codec=Codec.NONE,
        chunk_size=1 << 20,
        admin_pubkey_hash=b"\x02" * 32,
    )
    return h.to_bytes()

@pytest.fixture
def archive_id():
    return generate_archive_id()

@pytest.fixture
def dek():
    return generate_dek()

@pytest.fixture
def admin():
    return Keypair.generate()

@pytest.fixture
def recipient():
    return Keypair.generate()

@pytest.fixture
def table_with_admin(admin):
    admin_slot = create_admin_slot(
        b"\x00" * 32, admin, b"\x01" * 16,
    )
    t = SlotTable(
        generation=0,
        log_present=False,
        slots=(admin_slot,),
        signature=b"",
        padding=b"\x00" * 952,
    )
    return sign_slot_table(t, admin)

# ---- Key derivation ----

class TestKeyDerivation:
    def test_file_key_deterministic(self):
        dek = b"\x00" * 32
        aid = b"\x01" * 16
        fid = b"\x02" * 16
        k1 = derive_file_key(dek, aid, fid)
        k2 = derive_file_key(dek, aid, fid)
        assert k1 == k2
        assert len(k1) == 32

    def test_file_key_differs_per_file(self):
        dek = b"\x00" * 32
        aid = b"\x01" * 16
        k1 = derive_file_key(dek, aid, b"\x02" * 16)
        k2 = derive_file_key(dek, aid, b"\x03" * 16)
        assert k1 != k2

    def test_file_key_differs_per_archive(self):
        dek = b"\x00" * 32
        fid = b"\x02" * 16
        k1 = derive_file_key(dek, b"\x01" * 16, fid)
        k2 = derive_file_key(dek, b"\x02" * 16, fid)
        assert k1 != k2

    def test_manifest_key_differs_from_file_key(self):
        dek = b"\x00" * 32
        aid = b"\x01" * 16
        fid = b"\x02" * 16
        mk = derive_manifest_key(dek, aid)
        fk = derive_file_key(dek, aid, fid)
        assert mk != fk

    def test_wrong_dek_length(self):
        with pytest.raises(ValueError):
            derive_file_key(b"\x00" * 16, b"\x01" * 16, b"\x02" * 16)

    def test_wrong_archive_id_length(self):
        with pytest.raises(ValueError):
            derive_file_key(b"\x00" * 32, b"\x01" * 8, b"\x02" * 16)

    def test_wrong_file_id_length(self):
        with pytest.raises(ValueError):
            derive_file_key(b"\x00" * 32, b"\x01" * 16, b"\x02" * 8)

# ---- ID helpers ----

class TestKeyIds:
    def test_key_id_len(self):
        assert len(derive_key_id(b"\xff" * 32)) == 8

    def test_pubkey_hash_len(self):
        assert len(derive_pubkey_hash(b"\xff" * 32)) == 32

    def test_key_id_is_truncated_sha(self):
        h = derive_pubkey_hash(b"\x01" * 32)
        kid = derive_key_id(b"\x01" * 32)
        assert kid == h[:8]

# ---- HPKE ----

class TestHpke:
    def test_seal_open_roundtrip(self):
        from vpress.crypto import hpke_open, hpke_seal
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
        )
        sk = X25519PrivateKey.generate()
        pk = sk.public_key().public_bytes_raw() if hasattr(
            sk.public_key(), "public_bytes_raw"
        ) else sk.public_key().public_bytes(
            __import__("cryptography.hazmat.primitives.serialization",
                        fromlist=["Encoding"]).Encoding.Raw,
            __import__("cryptography.hazmat.primitives.serialization",
                        fromlist=["PublicFormat"]).PublicFormat.Raw,
        )
        info = b"test info"
        pt = b"hello hpke"
        enc, ct = hpke_seal(pk, pt, info)
        assert len(enc) == 32
        assert len(ct) == len(pt) + 16
        assert hpke_open(sk, enc, ct, info) == pt

    def test_wrong_info_fails(self):
        from vpress.crypto import hpke_open, hpke_seal
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
        )
        sk = X25519PrivateKey.generate()
        pk = sk.public_key().public_bytes_raw() if hasattr(
            sk.public_key(), "public_bytes_raw"
        ) else sk.public_key().public_bytes(
            __import__("cryptography.hazmat.primitives.serialization",
                        fromlist=["Encoding"]).Encoding.Raw,
            __import__("cryptography.hazmat.primitives.serialization",
                        fromlist=["PublicFormat"]).PublicFormat.Raw,
        )
        enc, ct = hpke_seal(pk, b"secret", b"info A")
        with pytest.raises(DecryptionError):
            hpke_open(sk, enc, ct, b"info B")

    def test_wrong_recipient_fails(self):
        from vpress.crypto import hpke_open, hpke_seal
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
        )
        sk_a = X25519PrivateKey.generate()
        sk_b = X25519PrivateKey.generate()
        pk_a = sk_a.public_key().public_bytes_raw() if hasattr(
            sk_a.public_key(), "public_bytes_raw"
        ) else sk_a.public_key().public_bytes(
            __import__("cryptography.hazmat.primitives.serialization",
                        fromlist=["Encoding"]).Encoding.Raw,
            __import__("cryptography.hazmat.primitives.serialization",
                        fromlist=["PublicFormat"]).PublicFormat.Raw,
        )
        enc, ct = hpke_seal(pk_a, b"secret", b"info")
        with pytest.raises(DecryptionError):
            hpke_open(sk_b, enc, ct, b"info")

    # RFC 9180 §A.1.2 test vectors live in test_hpke_rfc9180.py.
    # This class covers round-trip and negative behavior; the vector
    # file covers compatibility with the spec.

# ---- Passphrase slots ----

class TestPassphraseSlots:
    def test_roundtrip(self, dek):
        slot = create_passphrase_slot(dek, b"correct horse battery staple")
        assert slot.type == SlotType.PASSPHRASE
        assert unwrap_passphrase_slot(slot, b"correct horse battery staple") == dek

    def test_wrong_passphrase_fails(self, dek):
        slot = create_passphrase_slot(dek, b"right")
        with pytest.raises(Exception):
            unwrap_passphrase_slot(slot, b"wrong")

    def test_empty_passphrase_rejected(self, dek):
        with pytest.raises(ValueError):
            create_passphrase_slot(dek, b"")

    def test_mem_exp_bounds(self, dek):
        with pytest.raises(ValueError):
            create_passphrase_slot(dek, b"x", mem_exp=0)
        with pytest.raises(ValueError):
            create_passphrase_slot(dek, b"x", mem_exp=255)

    def test_slot_key_id_is_random(self, dek):
        s1 = create_passphrase_slot(dek, b"same passphrase")
        s2 = create_passphrase_slot(dek, b"same passphrase")
        # Random per archive, so different even for identical input
        assert s1.key_id != s2.key_id

    def test_role_can_be_escrow(self, dek):
        slot = create_passphrase_slot(dek, b"x", role=SlotRole.ESCROW)
        assert slot.role == SlotRole.ESCROW

# ---- HPKE slots ----

class TestHpkeSlots:
    def test_roundtrip(self, dek, recipient, archive_id):
        slot = create_hpke_slot(
            dek, recipient.x25519_pub_bytes, archive_id
        )
        assert slot.type == SlotType.HPKE
        assert unwrap_hpke_slot(slot, recipient.x25519_sk, archive_id) == dek

    def test_wrong_archive_id_fails(self, dek, recipient, archive_id):
        slot = create_hpke_slot(dek, recipient.x25519_pub_bytes, archive_id)
        with pytest.raises(Exception):
            unwrap_hpke_slot(slot, recipient.x25519_sk, b"\xff" * 16)

    def test_wrong_recipient_fails(self, dek, recipient, archive_id):
        slot = create_hpke_slot(
            dek, recipient.x25519_pub_bytes, archive_id
        )
        other = Keypair.generate()
        with pytest.raises(Exception):
            unwrap_hpke_slot(slot, other.x25519_sk, archive_id)

    def test_key_id_derived_from_pubkey(self, dek, recipient, archive_id):
        slot = create_hpke_slot(dek, recipient.x25519_pub_bytes, archive_id)
        assert slot.key_id == derive_key_id(recipient.x25519_pub_bytes)

    def test_admin_role_rejected(self, dek, recipient, archive_id):
        with pytest.raises(ValueError):
            create_hpke_slot(
                dek, recipient.x25519_pub_bytes, archive_id,
                role=SlotRole.ADMIN,
            )

    def test_escrow_role_accepted(self, dek, recipient, archive_id):
        slot = create_hpke_slot(
            dek, recipient.x25519_pub_bytes, archive_id,
            role=SlotRole.ESCROW,
        )
        assert slot.role == SlotRole.ESCROW

# ---- Admin slots ----

class TestAdminSlots:
    def test_roundtrip(self, dek, admin, archive_id):
        slot = create_admin_slot(dek, admin, archive_id)
        assert slot.type == SlotType.ADMIN
        assert slot.role == SlotRole.ADMIN
        assert unwrap_admin_slot(slot, admin, archive_id) == dek

    def test_admin_slot_contains_ed25519_pubkey(self, dek, admin, archive_id):
        slot = create_admin_slot(dek, admin, archive_id)
        assert slot.admin_ed25519_pubkey == admin.ed25519_pub_bytes

    def test_key_id_is_ed25519_hash(self, dek, admin, archive_id):
        slot = create_admin_slot(dek, admin, archive_id)
        assert slot.key_id == derive_key_id(admin.ed25519_pub_bytes)

    def test_wrong_admin_fails(self, dek, admin, archive_id):
        slot = create_admin_slot(dek, admin, archive_id)
        other = Keypair.generate()
        with pytest.raises(Exception):
            unwrap_admin_slot(slot, other, archive_id)

# ---- Slot-table signing ----

class TestSlotTableSigning:
    def test_sign_and_verify(self, table_with_admin, admin):
        verify_slot_table(table_with_admin, admin.ed25519_pub_bytes)

    def test_wrong_admin_fails(self, table_with_admin):
        other = Keypair.generate()
        with pytest.raises(CryptoSignatureError):
            verify_slot_table(table_with_admin, other.ed25519_pub_bytes)

    def test_domain_separation_matters(self, table_with_admin, admin):
        """A signature over the raw table (no domain) must not verify."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
        raw_sig = admin.ed25519_sk.sign(table_with_admin.unsigned_bytes())
        try:
            Ed25519PublicKey.from_public_bytes(
                admin.ed25519_pub_bytes
            ).verify(raw_sig, table_with_admin.signing_payload())
            pytest.fail("raw signature should not verify against domain-prefixed payload")
        except Exception:
            pass  # expected

# ---- Chunks ----

class TestChunks:
    def test_roundtrip(self, header_bytes):
        fk = b"\xaa" * 32
        pt = b"hello chunk"
        ct = chunk_encrypt(fk, header_bytes, 0, False, pt)
        assert len(ct) == len(pt) + 16
        assert chunk_decrypt(fk, header_bytes, 0, False, ct) == pt

    def test_wrong_chunk_index_fails(self, header_bytes):
        fk = b"\xaa" * 32
        ct = chunk_encrypt(fk, header_bytes, 0, False, b"hello")
        with pytest.raises(DecryptionError):
            chunk_decrypt(fk, header_bytes, 1, False, ct)

    def test_wrong_final_flag_fails(self, header_bytes):
        fk = b"\xaa" * 32
        ct = chunk_encrypt(fk, header_bytes, 0, True, b"hello")
        # Truncation attack: drop the tail, but here we just flip the flag
        with pytest.raises(DecryptionError):
            chunk_decrypt(fk, header_bytes, 0, False, ct)

    def test_wrong_aad_fails(self, header_bytes):
        fk = b"\xaa" * 32
        ct = chunk_encrypt(fk, header_bytes, 0, False, b"hello")
        other_header = (b"\x00" + header_bytes[1:])
        with pytest.raises(DecryptionError):
            chunk_decrypt(fk, other_header, 0, False, ct)

    def test_wrong_key_fails(self, header_bytes):
        fk = b"\xaa" * 32
        other = b"\xbb" * 32
        ct = chunk_encrypt(fk, header_bytes, 0, False, b"hello")
        with pytest.raises(DecryptionError):
            chunk_decrypt(other, header_bytes, 0, False, ct)

    def test_truncation_detected(self, header_bytes):
        """
        A truncated stream is 3 chunks where the attacker re-marks chunk 1
        as final. The tag will not verify because the final flag is in the
        nonce.
        """
        fk = b"\xaa" * 32
        # Simulate an attack: original had 3 chunks; attacker keeps 2 and
        # marks the last kept one as final. The attacker cannot forge the
        # tag because the nonce (and therefore the tag) depends on the
        # final flag.
        ct_original_2 = chunk_encrypt(fk, header_bytes, 1, False, b"chunk2")
        # Attacker tries to use it as the final chunk.
        with pytest.raises(DecryptionError):
            chunk_decrypt(fk, header_bytes, 1, True, ct_original_2)

# ---- Manifest ----

class TestManifest:
    def test_roundtrip(self, dek, archive_id, header_bytes):
        manifest = b'{"hello":"manifest"}'
        blob = encrypt_manifest(dek, archive_id, header_bytes, manifest)
        assert len(blob) == MANIFEST_LEN_FIELD_SIZE + MANIFEST_NONCE_LEN + len(manifest) + GCM_TAG_LEN
        pt, consumed = decrypt_manifest(dek, archive_id, header_bytes, blob)
        assert pt == manifest
        assert consumed == len(blob)

    def test_truncated_blob_rejected(self, dek, archive_id, header_bytes):
        blob = encrypt_manifest(dek, archive_id, header_bytes, b"x" * 100)
        with pytest.raises(DecryptionError):
            decrypt_manifest(dek, archive_id, header_bytes, blob[:-1])

    def test_tampered_tag_rejected(self, dek, archive_id, header_bytes):
        blob = bytearray(encrypt_manifest(dek, archive_id, header_bytes, b"x" * 100))
        blob[-1] ^= 0x01
        with pytest.raises(DecryptionError):
            decrypt_manifest(dek, archive_id, header_bytes, bytes(blob))

    def test_wrong_aad_rejected(self, dek, archive_id, header_bytes):
        blob = encrypt_manifest(dek, archive_id, header_bytes, b"x" * 100)
        other_header = b"\x00" + header_bytes[1:]
        with pytest.raises(DecryptionError):
            decrypt_manifest(dek, archive_id, other_header, blob)

    def test_slot_table_not_in_aad(self, dek, archive_id, header_bytes):
        """
        Changing the slot table must not invalidate the manifest. This is
        the fix for REVIEW_v0.1 §5.5. The AAD is the header only.
        """
        blob = encrypt_manifest(dek, archive_id, header_bytes, b"manifest")
        # Pretend the slot table changed; only the header is AAD, so this
        # must still decrypt.
        pt, _ = decrypt_manifest(dek, archive_id, header_bytes, blob)
        assert pt == b"manifest"

    def test_oversized_manifest_len_rejected(self, dek, archive_id, header_bytes):
        blob = b"\xff\xff\xff\xff" + b"\x00" * 100
        with pytest.raises(DecryptionError):
            decrypt_manifest(dek, archive_id, header_bytes, blob)