# tests/unit/test_cli.py
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from vpress.cli import main


# =====================================================================
# Helpers
# =====================================================================

def run(argv):
    """Invoke main() and capture stdout/stderr."""
    from io import StringIO
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout = StringIO()
    sys.stderr = StringIO()
    try:
        code = main(argv)
        return code, sys.stdout.getvalue(), sys.stderr.getvalue()
    finally:
        sys.stdout, sys.stderr = old_out, old_err


def _keypair_and_source(tmp_path):
    """Create admin keypair, one recipient, and a small source tree."""
    admin_priv = tmp_path / "admin.key"
    admin_pub = tmp_path / "admin.pub"
    rec_priv = tmp_path / "rec.key"
    rec_pub = tmp_path / "rec.pub"

    code, _, err = run([
        "keygen", "--name", "admin",
        "--output", str(admin_priv), "--publish", str(admin_pub),
    ])
    assert code == 0, err

    code, _, err = run([
        "keygen", "--name", "rec",
        "--output", str(rec_priv), "--publish", str(rec_pub),
    ])
    assert code == 0, err

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_bytes(b"hello\n")
    (src / "sub").mkdir()
    (src / "sub" / "b.txt").write_bytes(b"world\n")

    return {
        "admin_priv": admin_priv,
        "admin_pub": admin_pub,
        "rec_priv": rec_priv,
        "rec_pub": rec_pub,
        "src": src,
    }


# =====================================================================
# --version
# =====================================================================

class TestVersion:
    def test_version_flag(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main(["--version"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "V-Press 0.1.0" in out
        assert "VPA specification: 1.0" in out

    def test_no_command_fails(self):
        with pytest.raises(SystemExit) as exc:
            main([])
        assert exc.value.code != 0


# =====================================================================
# keygen
# =====================================================================

class TestKeygen:
    def test_creates_files(self, tmp_path):
        priv = tmp_path / "alice.key"
        pub = tmp_path / "alice.pub"
        code, out, err = run([
            "keygen", "--name", "alice",
            "--output", str(priv), "--publish", str(pub),
        ])
        assert code == 0
        assert priv.exists()
        assert pub.exists()
        assert "Generated keypair" in out

    def test_json_mode(self, tmp_path):
        priv = tmp_path / "alice.key"
        pub = tmp_path / "alice.pub"
        code, out, err = run([
            "keygen", "--name", "alice", "--output", str(priv),
            "--publish", str(pub), "--json",
        ])
        assert code == 0
        doc = json.loads(out)
        assert doc["ok"] is True
        assert doc["command"] == "keygen"
        assert len(doc["fingerprint"]) == 64

    def test_default_publish_path(self, tmp_path):
        priv = tmp_path / "alice.key"
        code, out, err = run(["keygen", "--output", str(priv)])
        assert code == 0
        assert (tmp_path / "alice.key.pub").exists()

    def test_existing_output_fails(self, tmp_path):
        priv = tmp_path / "alice.key"
        code1, _, _ = run(["keygen", "--output", str(priv)])
        assert code1 == 0
        code2, _, err = run(["keygen", "--output", str(priv)])
        assert code2 == 1
        assert "exists" in err

    def test_force_overwrites(self, tmp_path):
        priv = tmp_path / "alice.key"
        code1, _, _ = run(["keygen", "--output", str(priv)])
        code2, _, _ = run(["keygen", "--output", str(priv), "--force"])
        assert code2 == 0


# =====================================================================
# create + verify + extract roundtrip
# =====================================================================

class TestFullRoundtrip:
    def test_roundtrip_passphrase(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"correct horse\n")

        out = tmp_path / "test.vpa"
        code, stdout, err = run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp),
            "--codec", "none",
        ])
        assert code == 0, err
        assert out.exists()

        code, stdout, err = run([
            "verify", str(out), "--passphrase-file", str(pp),
        ])
        assert code == 0, err
        assert "PASS" in stdout
        assert "Overall:         PASS" in stdout

        dest = tmp_path / "restored"
        code, stdout, err = run([
            "extract", str(out), "--output", str(dest),
            "--passphrase-file", str(pp),
        ])
        assert code == 0, err
        assert (dest / "a.txt").read_bytes() == b"hello\n"
        assert (dest / "sub" / "b.txt").read_bytes() == b"world\n"

    def test_roundtrip_recipient(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        out = tmp_path / "test.vpa"
        code, _, err = run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--recipient", str(kp["rec_pub"]),
            "--codec", "zstd",
        ])
        assert code == 0, err

        code, _, err = run([
            "verify", str(out), "--identity", str(kp["rec_priv"]),
        ])
        assert code == 0, err

    def test_verify_json(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"x\n")
        out = tmp_path / "test.vpa"
        run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp), "--codec", "none",
        ])
        code, out_text, _ = run([
            "verify", str(out), "--passphrase-file", str(pp), "--json",
        ])
        doc = json.loads(out_text)
        assert doc["ok"] is True
        assert doc["report"]["overall"] is True


# =====================================================================
# verify with wrong credential
# =====================================================================

class TestVerifyAuthFailure:
    def test_wrong_passphrase(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"correct\n")
        out = tmp_path / "test.vpa"
        run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp),
        ])
        wrong = tmp_path / "wrong.txt"
        wrong.write_bytes(b"incorrect\n")
        code, out_text, _ = run([
            "verify", str(out), "--passphrase-file", str(wrong), "--json",
        ])
        assert code == 2  # auth failure
        doc = json.loads(out_text)
        assert doc["ok"] is False
        assert doc["report"]["cryptographic"]["passed"] is False
        assert doc["report"]["structural"]["passed"] is True


# =====================================================================
# inspect
# =====================================================================

class TestInspect:
    def test_inspect_no_key(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"x\n")
        out = tmp_path / "test.vpa"
        run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp), "--codec", "none",
        ])
        code, stdout, _ = run(["inspect", str(out)])
        assert code == 0
        assert "V-Press Archive" in stdout
        assert "Slot table" in stdout

    def test_inspect_json(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"x\n")
        out = tmp_path / "test.vpa"
        run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp), "--codec", "none",
        ])
        code, out_text, _ = run(["inspect", str(out), "--json"])
        doc = json.loads(out_text)
        assert doc["ok"] is True
        assert doc["header"]["format"] == "VPA-1.0"
        assert len(doc["slot_table"]["slots"]) == 2  # admin + passphrase


# =====================================================================
# slot add / slot remove
# =====================================================================

class TestSlotManagement:
    def test_add_and_remove(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"x\n")

        extra_priv = tmp_path / "extra.key"
        extra_pub = tmp_path / "extra.pub"
        run([
            "keygen", "--name", "extra",
            "--output", str(extra_priv), "--publish", str(extra_pub),
        ])

        out = tmp_path / "test.vpa"
        run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp), "--codec", "none",
        ])

        # Add a slot
        code, stdout, _ = run([
            "slot", "add", str(out), "--admin", str(kp["admin_priv"]),
            "--recipient", str(extra_pub),
        ])
        assert code == 0, stdout
        # Verify generation bumped
        code, out_text, _ = run(["inspect", str(out), "--json"])
        doc = json.loads(out_text)
        assert doc["slot_table"]["generation"] == 1
        assert doc["slot_table"]["n_slots"] == 3

        # The extra recipient can now open it
        code, _, err = run([
            "verify", str(out), "--identity", str(extra_priv),
        ])
        assert code == 0, err

        # Remove the extra slot
        extra_kid = None
        for s in doc["slot_table"]["slots"]:
            if s["type"] == "hpke":
                extra_kid = s["key_id"]
        assert extra_kid

        code, stdout, _ = run([
            "slot", "remove", str(out), "--admin", str(kp["admin_priv"]),
            "--key-id", extra_kid,
        ])
        assert code == 0, stdout

        # The extra recipient no longer opens it
        code, _, _ = run([
            "verify", str(out), "--identity", str(extra_priv),
        ])
        assert code == 2

        # But the admin still does
        code, _, _ = run([
            "verify", str(out), "--identity", str(kp["admin_priv"]),
        ])
        assert code == 0

    def test_remove_nonexistent(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"x\n")
        out = tmp_path / "test.vpa"
        run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp),
        ])
        code, _, err = run([
            "slot", "remove", str(out), "--admin", str(kp["admin_priv"]),
            "--key-id", "0000000000000000",
        ])
        assert code == 1
        assert "no slot" in err

    def test_remove_admin_refused(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"x\n")
        out = tmp_path / "test.vpa"
        run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp),
        ])
        code, out_text, _ = run(["inspect", str(out), "--json"])
        doc = json.loads(out_text)
        admin_kid = next(
            s["key_id"] for s in doc["slot_table"]["slots"] if s["type"] == "admin"
        )
        code, _, err = run([
            "slot", "remove", str(out), "--admin", str(kp["admin_priv"]),
            "--key-id", admin_kid,
        ])
        assert code == 1
        assert "admin" in err


# =====================================================================
# Error mapping
# =====================================================================

class TestErrorMapping:
    def test_missing_archive(self, tmp_path):
        code, _, _ = run([
            "verify", str(tmp_path / "missing.vpa"),
            "--passphrase-file", str(tmp_path / "nope"),
        ])
        # No passphrase file → user error before archive is read
        assert code in (1, 3)

    def test_bad_magic(self, tmp_path):
        kp = _keypair_and_source(tmp_path)
        pp = tmp_path / "pass.txt"
        pp.write_bytes(b"x\n")
        out = tmp_path / "test.vpa"
        run([
            "create", str(out), str(kp["src"]),
            "--admin", str(kp["admin_priv"]),
            "--passphrase-file", str(pp), "--codec", "none",
        ])
        data = bytearray(out.read_bytes())
        data[0] = ord("X")
        out.write_bytes(bytes(data))
        code, _, _ = run([
            "verify", str(out), "--passphrase-file", str(pp),
        ])
        assert code == 4  # format error