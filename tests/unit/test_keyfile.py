# tests/unit/test_keyfile.py
import base64
import json
import os

import pytest

from vpress.crypto import Keypair
from vpress.keyfile import (
    KEYFILE_FORMAT,
    KeyfileExistsError,
    KeyfileFormatError,
    KeyfilePermissionError,
    PassphraseFileError,
    PublicIdentity,
    read_passphrase_file,
    read_private_keyfile,
    read_public_keyfile,
    write_private_keyfile,
    write_public_keyfile,
)

@pytest.fixture
def keypair():
    return Keypair.generate()

@pytest.fixture
def keys_dir(tmp_path):
    d = tmp_path / "keys"
    d.mkdir()
    return d

# ---- Private key file ----

class TestPrivateKeyFile:
    def test_roundtrip(self, keypair, keys_dir):
        path = keys_dir / "alice.key"
        write_private_keyfile(path, keypair, name="alice")
        kp2, meta = read_private_keyfile(path)
        assert kp2.x25519_pub_bytes == keypair.x25519_pub_bytes
        assert kp2.ed25519_pub_bytes == keypair.ed25519_pub_bytes
        assert kp2.pubkey_hash() == keypair.pubkey_hash()
        assert meta.name == "alice"
        assert meta.created is not None

    def test_mode_0600(self, keypair, keys_dir):
        if os.name != "posix":
            pytest.skip("POSIX only")
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        assert (path.stat().st_mode & 0o777) == 0o600

    def test_refuses_overwrite(self, keypair, keys_dir):
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        with pytest.raises(KeyfileExistsError):
            write_private_keyfile(path, keypair)

    def test_unsafe_perms_rejected(self, keypair, keys_dir):
        if os.name != "posix":
            pytest.skip("POSIX only")
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        os.chmod(path, 0o644)
        with pytest.raises(KeyfilePermissionError):
            read_private_keyfile(path)

    def test_unsafe_perms_override(self, keypair, keys_dir):
        if os.name != "posix":
            pytest.skip("POSIX only")
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        os.chmod(path, 0o644)
        kp2, _ = read_private_keyfile(path, allow_unsafe_permissions=True)
        assert kp2.pubkey_hash() == keypair.pubkey_hash()

    def test_wrong_format_rejected(self, keypair, keys_dir):
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        doc = json.loads(path.read_text())
        doc["format"] = "vpress-keyfile-999"
        path.write_text(json.dumps(doc))
        with pytest.raises(KeyfileFormatError, match="format"):
            read_private_keyfile(path)

    def test_wrong_kind_rejected(self, keypair, keys_dir):
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        doc = json.loads(path.read_text())
        doc["kind"] = "public"
        path.write_text(json.dumps(doc))
        with pytest.raises(KeyfileFormatError, match="private"):
            read_private_keyfile(path)

    def test_corrupt_base64_rejected(self, keypair, keys_dir):
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        doc = json.loads(path.read_text())
        doc["x25519_private"] = "not base64!"
        path.write_text(json.dumps(doc))
        with pytest.raises(KeyfileFormatError, match="base64"):
            read_private_keyfile(path)

    def test_mismatched_pubkey_rejected(self, keypair, keys_dir):
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        doc = json.loads(path.read_text())
        other = Keypair.generate()
        doc["ed25519_public"] = base64.b64encode(
            other.ed25519_pub_bytes
        ).decode()
        path.write_text(json.dumps(doc))
        with pytest.raises(KeyfileFormatError, match="ed25519_public"):
            read_private_keyfile(path)

    def test_mismatched_fingerprint_rejected(self, keypair, keys_dir):
        path = keys_dir / "a.key"
        write_private_keyfile(path, keypair)
        doc = json.loads(path.read_text())
        doc["fingerprint"] = "00" * 32
        path.write_text(json.dumps(doc))
        with pytest.raises(KeyfileFormatError, match="fingerprint"):
            read_private_keyfile(path)

    def test_missing_dir(self, keypair, tmp_path):
        from vpress.keyfile import KeyfileError
        with pytest.raises(KeyfileError, match="directory"):
            write_private_keyfile(tmp_path / "none" / "a.key", keypair)

# ---- Public key file ----

class TestPublicKeyFile:
    def test_roundtrip(self, keypair, keys_dir):
        identity = PublicIdentity.from_keypair(keypair, name="alice")
        path = keys_dir / "alice.pub"
        write_public_keyfile(path, identity)
        identity2 = read_public_keyfile(path)
        assert identity2.x25519_pub == keypair.x25519_pub_bytes
        assert identity2.ed25519_pub == keypair.ed25519_pub_bytes
        assert identity2.name == "alice"
        assert identity2.fingerprint == keypair.pubkey_hash()

    def test_mode_0644(self, keypair, keys_dir):
        if os.name != "posix":
            pytest.skip("POSIX only")
        path = keys_dir / "a.pub"
        write_public_keyfile(path, PublicIdentity.from_keypair(keypair))
        assert (path.stat().st_mode & 0o777) == 0o644

    def test_refuses_overwrite(self, keypair, keys_dir):
        path = keys_dir / "a.pub"
        identity = PublicIdentity.from_keypair(keypair)
        write_public_keyfile(path, identity)
        with pytest.raises(KeyfileExistsError):
            write_public_keyfile(path, identity)

    def test_cross_check_fingerprint(self, keypair, keys_dir):
        path = keys_dir / "a.pub"
        write_public_keyfile(path, PublicIdentity.from_keypair(keypair))
        doc = json.loads(path.read_text())
        doc["fingerprint"] = "00" * 32
        path.write_text(json.dumps(doc))
        with pytest.raises(KeyfileFormatError, match="fingerprint"):
            read_public_keyfile(path)

    def test_fingerprint_properties(self, keypair):
        identity = PublicIdentity.from_keypair(keypair)
        assert len(identity.fingerprint) == 32
        assert len(identity.fingerprint_hex) == 64
        assert identity.fingerprint_colons.count(":") == 31

# ---- Passphrase file ----

class TestPassphraseFile:
    def test_plain(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_bytes(b"correct horse battery staple")
        assert read_passphrase_file(p) == b"correct horse battery staple"

    def test_lf(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_bytes(b"correct horse\n")
        assert read_passphrase_file(p) == b"correct horse"

    def test_crlf(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_bytes(b"correct horse\r\n")
        assert read_passphrase_file(p) == b"correct horse"

    def test_preserves_spaces(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_bytes(b"  padded pass  \n")
        assert read_passphrase_file(p) == b"  padded pass  "

    def test_multiline_rejected(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_bytes(b"line1\nline2\n")
        with pytest.raises(PassphraseFileError, match="multiple lines"):
            read_passphrase_file(p)

    def test_empty_rejected(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_bytes(b"")
        with pytest.raises(PassphraseFileError, match="empty"):
            read_passphrase_file(p)

    def test_only_newline_rejected(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_bytes(b"\n")
        with pytest.raises(PassphraseFileError, match="empty"):
            read_passphrase_file(p)

    def test_too_large_rejected(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_bytes(b"x" * 5000)
        with pytest.raises(PassphraseFileError, match="too large"):
            read_passphrase_file(p)

    def test_missing_file(self, tmp_path):
        with pytest.raises(PassphraseFileError, match="not found"):
            read_passphrase_file(tmp_path / "no-such-file")