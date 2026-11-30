# src/vpress/keyfile.py
"""
V-Press key file I/O.

Private key file (JSON, mode 0600):
  {
    "format": "vpress-keyfile-1",
    "kind": "private",
    "name": "alice",           // optional
    "created": "2026-11-29T...",  // ISO 8601, optional
    "x25519_private": "base64",
    "ed25519_private": "base64",
    "x25519_public":  "base64",
    "ed25519_public": "base64",
    "fingerprint":    "hex sha256 of ed25519_public"
  }

Public key file (JSON, mode 0644):
  Same minus the private fields.

Design notes:

  * Fingerprint is SHA-256 of the Ed25519 public key, matching
    Keypair.pubkey_hash() in crypto.py, matching the
    admin_pubkey_hash field in the core header. One definition of
    "identity of a key" across the codebase.
  * Private key writes are atomic: mkstemp in the same directory,
    fsync, hardlink to the destination. Hardlink gives O_EXCL
    semantics without an explicit open(O_CREAT|O_EXCL) race, and the
    file is never visible in a half-written state. On filesystems that
    don't support hardlinks, we fall back to os.replace (best-effort).
  * Permission check on read: refuse a POSIX private key file with
    mode & 0o077 != 0. The single most common key-file mistake is
    `chmod 644 keyfile.json` after copying it out of a secure location.
  * `--passphrase-file` reads exactly one line. Multi-line files are
    refused, not silently truncated, because that bug reports as
    "wrong passphrase" and wastes hours.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .crypto import Keypair, derive_pubkey_hash
from .format import FormatError

# =====================================================================
# Constants
# =====================================================================

KEYFILE_FORMAT = "vpress-keyfile-1"
PRIVATE_MODE = 0o600
PUBLIC_MODE = 0o644
MAX_PASSPHRASE_BYTES = 4096

# =====================================================================
# Errors
# =====================================================================

class KeyfileError(Exception):
    """Base class for key file I/O errors."""

class KeyfileFormatError(KeyfileError, FormatError):
    """The key file is malformed, wrong version, or wrong kind."""

class KeyfilePermissionError(KeyfileError):
    """A private key file has dangerously permissive permissions."""

class KeyfileExistsError(KeyfileError):
    """Refusing to overwrite an existing key file."""

class PassphraseFileError(KeyfileError):
    """The passphrase file is malformed (multi-line, empty, too large)."""

# =====================================================================
# PublicIdentity
# =====================================================================

@dataclass(frozen=True)
class PublicIdentity:
    """The public half of a V-Press keypair."""

    x25519_pub: bytes
    ed25519_pub: bytes
    name: Optional[str] = None
    created: Optional[str] = None

    def __post_init__(self) -> None:
        if len(self.x25519_pub) != 32:
            raise ValueError(
                f"x25519_pub must be 32 bytes, got {len(self.x25519_pub)}"
            )
        if len(self.ed25519_pub) != 32:
            raise ValueError(
                f"ed25519_pub must be 32 bytes, got {len(self.ed25519_pub)}"
            )

    @classmethod
    def from_keypair(
        cls, kp: Keypair, *, name: Optional[str] = None
    ) -> "PublicIdentity":
        return cls(
            x25519_pub=kp.x25519_pub_bytes,
            ed25519_pub=kp.ed25519_pub_bytes,
            name=name,
        )

    @property
    def fingerprint(self) -> bytes:
        return derive_pubkey_hash(self.ed25519_pub)

    @property
    def fingerprint_hex(self) -> str:
        return self.fingerprint.hex()

    @property
    def fingerprint_colons(self) -> str:
        h = self.fingerprint_hex
        return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


@dataclass(frozen=True)
class KeyMetadata:
    """Metadata about a key file that is not key material."""
    name: Optional[str] = None
    created: Optional[str] = None

# =====================================================================
# Base64 helpers
# =====================================================================

def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")

def _b64d(s: str, field: str) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except Exception as e:
        raise KeyfileFormatError(f"field {field!r} is not valid base64") from e

# =====================================================================
# Serialization
# =====================================================================

def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _serialize_private_keyfile(
    kp: Keypair, *, name: Optional[str], created: str
) -> bytes:
    x25519_priv = kp.x25519_sk.private_bytes(
        Encoding.Raw, PrivateFormat.Raw, NoEncryption()
    )
    ed25519_priv = kp.ed25519_sk.private_bytes(
        Encoding.Raw, PrivateFormat.Raw, NoEncryption()
    )
    pub = PublicIdentity.from_keypair(kp)
    doc = {
        "format": KEYFILE_FORMAT,
        "kind": "private",
        "name": name,
        "created": created,
        "x25519_private": _b64e(x25519_priv),
        "ed25519_private": _b64e(ed25519_priv),
        "x25519_public": _b64e(pub.x25519_pub),
        "ed25519_public": _b64e(pub.ed25519_pub),
        "fingerprint": pub.fingerprint_hex,
    }
    return json.dumps(doc, indent=2, sort_keys=True).encode("utf-8") + b"\n"

def _serialize_public_keyfile(pub: PublicIdentity) -> bytes:
    doc = {
        "format": KEYFILE_FORMAT,
        "kind": "public",
        "name": pub.name,
        "created": pub.created,
        "x25519_public": _b64e(pub.x25519_pub),
        "ed25519_public": _b64e(pub.ed25519_pub),
        "fingerprint": pub.fingerprint_hex,
    }
    return json.dumps(doc, indent=2, sort_keys=True).encode("utf-8") + b"\n"

# =====================================================================
# Atomic write
# =====================================================================

def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    """
    Write bytes to `path` atomically with the given mode.

    Two-step: write to a temp file in the same directory, fsync, then
    hardlink to the target. Hardlink gives O_EXCL semantics without a
    separate open() race — if the target appeared between the caller's
    `path.exists()` check and our `os.link`, the link fails with
    FileExistsError. Some filesystems (SMB, some FUSE) don't support
    hardlinks; we fall back to os.replace, which is not race-free but
    is best-effort.
    """
    parent = path.parent
    if not parent.exists():
        raise KeyfileError(f"directory does not exist: {parent}")

    fd, temp_path = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=parent
    )
    try:
        os.chmod(temp_path, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(temp_path, path)
        except FileExistsError:
            raise KeyfileExistsError(f"refusing to overwrite: {path}")
        except OSError:
            # Filesystem doesn't support hardlinks; best-effort replace.
            os.replace(temp_path, path)
            return
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass

# =====================================================================
# Private key files
# =====================================================================

def write_private_keyfile(
    path: os.PathLike | str,
    keypair: Keypair,
    *,
    name: Optional[str] = None,
) -> None:
    """Write a private key file (mode 0600). Refuses to overwrite."""
    path = Path(path)
    if path.exists():
        raise KeyfileExistsError(f"refusing to overwrite: {path}")
    data = _serialize_private_keyfile(
        keypair, name=name, created=_now_utc()
    )
    _atomic_write(path, data, PRIVATE_MODE)


def read_private_keyfile(
    path: os.PathLike | str,
    *,
    allow_unsafe_permissions: bool = False,
) -> tuple[Keypair, KeyMetadata]:
    """
    Read a private key file. Returns (keypair, metadata).

    On POSIX, refuses to read a file with group or world access unless
    `allow_unsafe_permissions` is True. Windows has no equivalent check
    (chmod is a no-op for world permissions); store key files in a
    directory with restrictive ACLs.
    """
    path = Path(path)
    if not path.exists():
        raise KeyfileError(f"key file not found: {path}")
    _check_private_permissions(path, allow_unsafe_permissions)
    try:
        doc = json.loads(path.read_bytes())
    except json.JSONDecodeError as e:
        raise KeyfileFormatError(f"not valid JSON: {e}") from e
    _validate_doc_header(doc, expected_kind="private")

    try:
        x25519_priv = _b64d(doc["x25519_private"], "x25519_private")
        ed25519_priv = _b64d(doc["ed25519_private"], "ed25519_private")
    except KeyError as e:
        raise KeyfileFormatError(f"missing field: {e}") from e
    if len(x25519_priv) != 32:
        raise KeyfileFormatError(
            f"x25519_private must be 32 bytes, got {len(x25519_priv)}"
        )
    if len(ed25519_priv) != 32:
        raise KeyfileFormatError(
            f"ed25519_private must be 32 bytes, got {len(ed25519_priv)}"
        )
    try:
        kp = Keypair(
            x25519_sk=X25519PrivateKey.from_private_bytes(x25519_priv),
            ed25519_sk=Ed25519PrivateKey.from_private_bytes(ed25519_priv),
        )
    except Exception as e:
        raise KeyfileFormatError(f"invalid key material: {e}") from e

    # Cross-check: derived pubkeys must match stored ones.
    if "x25519_public" in doc:
        if _b64d(doc["x25519_public"], "x25519_public") != kp.x25519_pub_bytes:
            raise KeyfileFormatError(
                "x25519_public does not match x25519_private"
            )
    if "ed25519_public" in doc:
        if _b64d(doc["ed25519_public"], "ed25519_public") != kp.ed25519_pub_bytes:
            raise KeyfileFormatError(
                "ed25519_public does not match ed25519_private"
            )
    if "fingerprint" in doc:
        if doc["fingerprint"] != kp.pubkey_hash().hex():
            raise KeyfileFormatError(
                "fingerprint does not match ed25519_public"
            )

    return kp, KeyMetadata(
        name=doc.get("name"), created=doc.get("created")
    )


def _check_private_permissions(path: Path, allow_unsafe: bool) -> None:
    if os.name != "posix":
        return
    st = path.stat()
    if st.st_mode & 0o077:
        msg = (
            f"private key file {path} has permissions "
            f"{stat.filemode(st.st_mode)}; expected 0600 or stricter"
        )
        if not allow_unsafe:
            raise KeyfilePermissionError(
                msg + " (pass allow_unsafe_permissions=True to override)"
            )

# =====================================================================
# Public key files
# =====================================================================

def write_public_keyfile(
    path: os.PathLike | str, identity: PublicIdentity
) -> None:
    """Write a public key file (mode 0644). Refuses to overwrite."""
    path = Path(path)
    if path.exists():
        raise KeyfileExistsError(f"refusing to overwrite: {path}")
    if identity.created is None:
        identity = PublicIdentity(
            x25519_pub=identity.x25519_pub,
            ed25519_pub=identity.ed25519_pub,
            name=identity.name,
            created=_now_utc(),
        )
    _atomic_write(path, _serialize_public_keyfile(identity), PUBLIC_MODE)


def read_public_keyfile(path: os.PathLike | str) -> PublicIdentity:
    """Read a public key file."""
    path = Path(path)
    if not path.exists():
        raise KeyfileError(f"key file not found: {path}")
    try:
        doc = json.loads(path.read_bytes())
    except json.JSONDecodeError as e:
        raise KeyfileFormatError(f"not valid JSON: {e}") from e
    _validate_doc_header(doc, expected_kind="public")

    try:
        x25519_pub = _b64d(doc["x25519_public"], "x25519_public")
        ed25519_pub = _b64d(doc["ed25519_public"], "ed25519_public")
    except KeyError as e:
        raise KeyfileFormatError(f"missing field: {e}") from e

    try:
        X25519PublicKey.from_public_bytes(x25519_pub)
        Ed25519PublicKey.from_public_bytes(ed25519_pub)
    except Exception as e:
        raise KeyfileFormatError(f"invalid public key material: {e}") from e

    if "fingerprint" in doc:
        expected = derive_pubkey_hash(ed25519_pub).hex()
        if doc["fingerprint"] != expected:
            raise KeyfileFormatError(
                "fingerprint does not match ed25519_public"
            )

    return PublicIdentity(
        x25519_pub=x25519_pub,
        ed25519_pub=ed25519_pub,
        name=doc.get("name"),
        created=doc.get("created"),
    )

# =====================================================================
# Document header validation
# =====================================================================

def _validate_doc_header(doc: object, *, expected_kind: str) -> None:
    if not isinstance(doc, dict):
        raise KeyfileFormatError("key file must be a JSON object")
    if doc.get("format") != KEYFILE_FORMAT:
        raise KeyfileFormatError(
            f"unknown format {doc.get('format')!r}; "
            f"expected {KEYFILE_FORMAT!r}"
        )
    if doc.get("kind") != expected_kind:
        raise KeyfileFormatError(
            f"expected a {expected_kind!r} key file, got {doc.get('kind')!r}"
        )

# =====================================================================
# Passphrase file
# =====================================================================

def read_passphrase_file(path: os.PathLike | str) -> bytes:
    """
    Read a passphrase from a file.

    Exactly one line. A single trailing \\r\\n or \\n is stripped;
    anything else (including internal newlines) is refused. Empty
    passphrases are refused. Files larger than MAX_PASSPHRASE_BYTES are
    refused.

    Whitespace at the start or end of the line is preserved; spaces can
    be part of a passphrase.
    """
    path = Path(path)
    if not path.exists():
        raise PassphraseFileError(f"passphrase file not found: {path}")
    size = path.stat().st_size
    if size > MAX_PASSPHRASE_BYTES:
        raise PassphraseFileError(
            f"passphrase file too large: {size} bytes "
            f"(max {MAX_PASSPHRASE_BYTES})"
        )
    raw = path.read_bytes()
    if raw.endswith(b"\r\n"):
        passphrase = raw[:-2]
    elif raw.endswith(b"\n"):
        passphrase = raw[:-1]
    else:
        passphrase = raw
    if b"\n" in passphrase or b"\r" in passphrase:
        raise PassphraseFileError(
            "passphrase file contains multiple lines; expected exactly one"
        )
    if not passphrase:
        raise PassphraseFileError("passphrase file is empty")
    return passphrase