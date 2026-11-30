# src/vpress/cli.py
"""
V-Press command-line interface.

Subcommands:
    keygen   Generate a keypair, write private and public key files.
    create   Create a VPA-1 archive from a directory tree.
    inspect  Read structural metadata without a key.
    verify   Run the four-stage verification report.
    extract  Extract an archive to a destination directory.
    slot     Manage slot-table entries (add, remove).

Global flags (per subcommand):
    --json    Emit a single JSON document on stdout.
    --quiet   Suppress non-essential stderr output.

Exit codes:
    0  Success.
    1  User error (bad arguments, missing file, existing destination).
    2  Authentication failure (wrong passphrase, no matching slot).
    3  I/O error.
    4  Format error (bad magic, bad signature, malformed archive).

Reference: docs/SPEC.md §7.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from getpass import getpass
from pathlib import Path
from typing import Any, Optional

from .archive_create import (
    ArchiveCreateError,
    DEFAULT_CHUNK_SIZE,
    create_archive,
)
from .archive_read import (
    ContentError,
    ExtractionError,
    UnwrapError,
    VerifyReport,
    extract_archive,
    open_archive,
    verify_archive,
)
from .crypto import (
    CryptoSignatureError,
    DecryptionError,
    Keypair,
    SlotUnwrapError,
    create_hpke_slot,
    derive_key_id,
    sign_slot_table,
    unwrap_admin_slot,
)
from .format import (
    HEADER_SIZE,
    PADDING_SIZE,
    SLOT_TABLE_SIZE,
    Codec,
    FormatError,
    SlotRole,
    SlotTable,
    SlotType,
)
from .io import read_archive
from .keyfile import (
    KeyfileError,
    PublicIdentity,
    read_passphrase_file,
    read_private_keyfile,
    read_public_keyfile,
    write_private_keyfile,
    write_public_keyfile,
)
from .manifest import ManifestError

# =====================================================================
# Version
# =====================================================================

VERSION = "0.1.0"
VPA_SPEC_VERSION = "1.0"

# =====================================================================
# Exit codes
# =====================================================================

EXIT_OK = 0
EXIT_USER = 1
EXIT_AUTH = 2
EXIT_IO = 3
EXIT_FORMAT = 4

# =====================================================================
# Helpers
# =====================================================================

def _emit_json(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, indent=2, sort_keys=False) + "\n")
    sys.stdout.flush()

def _info(args, message: str) -> None:
    if not getattr(args, "quiet", False):
        sys.stderr.write(message + "\n")
        sys.stderr.flush()

def _error(args, message: str, code: int) -> int:
    if getattr(args, "json", False):
        _emit_json({
            "ok": False,
            "command": getattr(args, "command", None),
            "error": message,
            "exit_code": code,
        })
    else:
        sys.stderr.write(f"vpress: {message}\n")
    return code

def _platform_string() -> str:
    return f"{platform.system().lower()}-{platform.machine()}"

def _version_string() -> str:
    return (
        f"V-Press {VERSION}\n"
        f"VPA specification: {VPA_SPEC_VERSION}\n"
        f"Engine: Python reference implementation\n"
        f"Platform: {_platform_string()}\n"
        f"Python: {platform.python_version()}\n"
    )

# =====================================================================
# Credential helpers
# =====================================================================

def _resolve_passphrase(args, *, required: bool) -> Optional[bytes]:
    """
    Return the passphrase bytes, or None if not provided and not required.

    Passphrases are NEVER accepted as command-line arguments. The only
    sources are --passphrase-file and an interactive TTY prompt.
    """
    if getattr(args, "passphrase_file", None):
        return read_passphrase_file(args.passphrase_file)
    if required:
        if sys.stdin.isatty():
            return getpass("Passphrase: ").encode("utf-8")
        raise ValueError(
            "passphrase required: use --passphrase-file "
            "(interactive prompt disabled because stdin is not a TTY)"
        )
    return None

def _resolve_keypair(args) -> Optional[Keypair]:
    if getattr(args, "identity", None):
        kp, _ = read_private_keyfile(args.identity)
        return kp
    return None

def _require_credential(args) -> tuple[Optional[bytes], Optional[Keypair]]:
    """Return (passphrase, keypair) with at least one non-None."""
    pp = _resolve_passphrase(args, required=False)
    kp = _resolve_keypair(args)
    if pp is None and kp is None:
        raise ValueError(
            "supply --identity or --passphrase-file"
        )
    return pp, kp

# =====================================================================
# Slot-table rewrite (used by slot add / slot remove)
# =====================================================================

def _rewrite_slot_tables(path: Path, new_table: SlotTable) -> None:
    """
    Write `new_table` to both slot-table copies, one at a time with
    fsync between them. A crash between the two writes leaves one copy
    at the new generation and one at the old; the reader picks the
    higher valid one. See REVIEW_v0.1 §3 and SPEC §5.3.
    """
    data = new_table.signed_bytes()
    if len(data) != SLOT_TABLE_SIZE:
        raise ValueError(
            f"signed table is {len(data)} bytes, expected {SLOT_TABLE_SIZE}"
        )
    with open(path, "r+b") as f:
        f.seek(HEADER_SIZE)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        f.seek(HEADER_SIZE + SLOT_TABLE_SIZE)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _unwrap_admin_dek(raw, admin_kp: Keypair) -> bytes:
    admin_kid = derive_key_id(admin_kp.ed25519_pub_bytes)
    for slot in raw.slot_table.slots:
        if slot.type == SlotType.ADMIN and slot.key_id == admin_kid:
            return unwrap_admin_slot(
                slot, admin_kp, raw.header.archive_id,
            )
    raise ValueError(
        "admin key does not match any admin slot in this archive"
    )


def _build_new_slot_table(
    raw,
    admin_kp: Keypair,
    new_slots: tuple,
) -> SlotTable:
    new_gen = raw.slot_table.generation + 1
    if new_gen > 0xFFFFFFFE:
        raise ValueError(
            "slot table generation exhausted; archive cannot be edited further"
        )
    unsigned = SlotTable(
        generation=new_gen,
        log_present=raw.slot_table.log_present,
        slots=new_slots,
        signature=b"",
        padding=os.urandom(PADDING_SIZE),
    )
    return sign_slot_table(unsigned, admin_kp)

# =====================================================================
# Command: keygen
# =====================================================================

def _cmd_keygen(args) -> int:
    out = Path(args.output)
    if out.exists() and not args.force:
        return _error(args, f"output exists: {out} (use --force)", EXIT_USER)
    if args.publish:
        pub_path = Path(args.publish)
        if pub_path.exists() and not args.force:
            return _error(
                args, f"publish exists: {pub_path} (use --force)", EXIT_USER,
            )
    else:
        pub_path = out.with_suffix(out.suffix + ".pub") if out.suffix else Path(str(out) + ".pub")

    kp = Keypair.generate()
    if out.exists() and args.force:
        out.unlink()
    write_private_keyfile(out, kp, name=args.name)

    identity = PublicIdentity.from_keypair(kp, name=args.name)
    if pub_path.exists() and args.force:
        pub_path.unlink()
    write_public_keyfile(pub_path, identity)

    if args.json:
        _emit_json({
            "ok": True,
            "command": "keygen",
            "private_key": str(out),
            "public_key": str(pub_path),
            "fingerprint": identity.fingerprint_hex,
        })
    else:
        print(f"Generated keypair: {args.name or '(unnamed)'}")
        print(f"  Private:     {out}")
        print(f"  Public:      {pub_path}")
        print(f"  Fingerprint: {identity.fingerprint_colons}")
    return EXIT_OK

# =====================================================================
# Command: create
# =====================================================================

def _parse_codec(name: str) -> Codec:
    try:
        return {"none": Codec.NONE, "zstd": Codec.ZSTD, "lzma": Codec.LZMA}[name]
    except KeyError:
        raise ValueError(f"unknown codec: {name!r}") from None


def _cmd_create(args) -> int:
    admin_kp, _ = read_private_keyfile(args.admin)

    recipients = []
    for path in (args.recipient or []):
        recipients.append(read_public_keyfile(path))

    escrows = []
    for path in (args.escrow or []):
        escrows.append(read_public_keyfile(path))

    passphrase = _resolve_passphrase(args, required=False)
    codec = _parse_codec(args.codec)

    result = create_archive(
        args.output,
        args.source,
        admin=admin_kp,
        recipients=recipients,
        escrows=escrows,
        passphrase=passphrase,
        codec=codec,
        chunk_size=args.chunk_size,
        temp_dir=args.temp_dir,
        force=args.force,
    )

    if args.json:
        _emit_json({
            "ok": True,
            "command": "create",
            "archive": str(result.archive_path),
            "archive_id": result.archive_id.hex(),
            "file_count": result.file_count,
            "dir_count": result.dir_count,
            "plaintext_size": result.plaintext_size,
            "compressed_size": result.compressed_size,
            "chunk_count": result.chunk_count,
            "slot_count": result.slot_count,
            "codec": result.codec.name.lower(),
            "chunk_size": result.chunk_size,
        })
    else:
        print(f"Archive created: {result.archive_path}")
        print(f"  Archive ID:    {result.archive_id.hex()}")
        print(f"  Files:         {result.file_count}")
        print(f"  Directories:   {result.dir_count}")
        print(f"  Plaintext:     {result.plaintext_size:,} bytes")
        print(f"  Compressed:    {result.compressed_size:,} bytes")
        print(f"  Chunks:        {result.chunk_count}")
        print(f"  Slots:         {result.slot_count}")
        print(f"  Codec:         {result.codec.name.lower()}")
    return EXIT_OK

# =====================================================================
# Command: inspect
# =====================================================================

def _cmd_inspect(args) -> int:
    raw = read_archive(args.archive)
    h = raw.header

    slots_public = []
    for s in raw.slot_table.slots:
        slots_public.append({
            "type": s.type.name.lower(),
            "role": s.role.name.lower(),
            "key_id": s.key_id.hex(),
        })

    if args.json:
        _emit_json({
            "ok": True,
            "command": "inspect",
            "archive": str(args.archive),
            "header": {
                "format": f"VPA-{VPA_SPEC_VERSION}",
                "archive_id": h.archive_id.hex(),
                "codec": h.codec.name.lower(),
                "chunk_size": h.chunk_size,
                "flags": 0,
                "parent_archive_id": None,
                "admin_pubkey_hash": h.admin_pubkey_hash.hex(),
            },
            "slot_table": {
                "generation": raw.slot_table.generation,
                "n_slots": len(slots_public),
                "slots": slots_public,
            },
            "manifest_len": len(raw.manifest_blob) - 4,
            "chunk_section_size": raw.chunk_section_size,
            "file_size": raw.file_size,
        })
    else:
        print(f"V-Press Archive: {args.archive}")
        print(f"  Format:         VPA-{VPA_SPEC_VERSION}")
        print(f"  Archive ID:     {h.archive_id.hex()}")
        print(f"  Codec:          {h.codec.name.lower()}")
        print(f"  Chunk size:     {h.chunk_size:,}")
        print(f"  Flags:          0x00")
        print(f"  Parent archive: (none)")
        print(f"  Admin hash:     {h.admin_pubkey_hash.hex()}")
        print()
        print(f"Slot table (generation {raw.slot_table.generation}):")
        for i, s in enumerate(slots_public, 1):
            print(
                f"  {i}. {s['type']:<11} role={s['role']:<10} "
                f"key_id={s['key_id']}"
            )
        print()
        print(f"  Manifest length:    {len(raw.manifest_blob) - 4:,} bytes")
        print(f"  Chunk section:      {raw.chunk_section_size:,} bytes")
        print(f"  File size:          {raw.file_size:,} bytes")
        print()
        print(
            "Note: cryptographic verification requires "
            "--identity or --passphrase-file."
        )
    return EXIT_OK

# =====================================================================
# Command: verify
# =====================================================================

def _format_stage(name: str, stage) -> tuple[str, str]:
    if stage.passed:
        return f"{name}:", "PASS"
    if any("skipped" in e for e in stage.errors):
        return f"{name}:", "SKIPPED"
    return f"{name}:", "FAIL"


def _cmd_verify(args) -> int:
    passphrase, keypair = _require_credential(args)
    report = verify_archive(
        args.archive, passphrase=passphrase, keypair=keypair,
    )

    exit_code = EXIT_OK if report.overall else EXIT_AUTH

    if args.json or args.report == "json":
        _emit_json({
            "ok": report.overall,
            "command": "verify",
            "archive": str(args.archive),
            "report": {
                "structural": {
                    "passed": report.structural.passed,
                    "errors": report.structural.errors,
                },
                "cryptographic": {
                    "passed": report.cryptographic.passed,
                    "errors": report.cryptographic.errors,
                },
                "content": {
                    "passed": report.content.passed,
                    "errors": report.content.errors,
                },
                "recovery": {
                    "passed": report.recovery.passed,
                    "errors": report.recovery.errors,
                },
                "overall": report.overall,
            },
            "exit_code": exit_code,
        })
        return exit_code

    raw = read_archive(args.archive)
    print("V-PRESS VERIFICATION REPORT")
    print("=" * 32)
    print()
    print(f"Archive:         {args.archive}")
    print(f"Archive ID:      {raw.header.archive_id.hex()}")
    print(f"Format:          VPA-{VPA_SPEC_VERSION}")
    print()
    for stage_name, stage in [
        ("Structural", report.structural),
        ("Cryptographic", report.cryptographic),
        ("Content", report.content),
        ("Recovery", report.recovery),
    ]:
        label, status = _format_stage(stage_name, stage)
        print(f"{label:<20}{status}")
        if not stage.passed:
            for err in stage.errors:
                if "skipped" in err:
                    continue
                print(f"  - {err}")
    print()
    print(f"Overall:         {'PASS' if report.overall else 'FAIL'}")
    return exit_code

# =====================================================================
# Command: extract
# =====================================================================

def _cmd_extract(args) -> int:
    passphrase, keypair = _require_credential(args)
    result = extract_archive(
        args.archive,
        args.output,
        passphrase=passphrase,
        keypair=keypair,
        overwrite=args.overwrite,
        preserve_mode=args.preserve_mode,
    )
    if args.json:
        _emit_json({
            "ok": True,
            "command": "extract",
            "archive": str(args.archive),
            "output": str(result.output_path),
            "files_extracted": result.files_extracted,
            "dirs_extracted": result.dirs_extracted,
            "bytes_written": result.bytes_written,
        })
    else:
        print(f"Extracted {result.files_extracted} file(s), "
              f"{result.dirs_extracted} director(ies) to {result.output_path}")
    return EXIT_OK

# =====================================================================
# Command: slot add / slot remove
# =====================================================================

def _cmd_slot_add(args) -> int:
    admin_kp, _ = read_private_keyfile(args.admin)
    raw = read_archive(args.archive)
    dek = _unwrap_admin_dek(raw, admin_kp)

    new_recipient = read_public_keyfile(args.recipient)
    role = SlotRole.ESCROW if args.role == "escrow" else SlotRole.RECIPIENT
    new_slot = create_hpke_slot(
        dek, new_recipient.x25519_pub, raw.header.archive_id, role=role,
    )

    existing_key_ids = {s.key_id for s in raw.slot_table.slots}
    if new_slot.key_id in existing_key_ids:
        return _error(
            args,
            f"slot with key_id {new_slot.key_id.hex()} already exists",
            EXIT_USER,
        )

    new_slots = raw.slot_table.slots + (new_slot,)
    new_table = _build_new_slot_table(raw, admin_kp, new_slots)
    _rewrite_slot_tables(Path(args.archive), new_table)

    if args.json:
        _emit_json({
            "ok": True,
            "command": "slot-add",
            "archive": str(args.archive),
            "key_id": new_slot.key_id.hex(),
            "role": role.name.lower(),
            "new_generation": new_table.generation,
        })
    else:
        print(f"Slot added: key_id={new_slot.key_id.hex()} role={role.name.lower()}")
        print(f"  New generation: {new_table.generation}")
    return EXIT_OK


def _cmd_slot_remove(args) -> int:
    admin_kp, _ = read_private_keyfile(args.admin)
    raw = read_archive(args.archive)
    _unwrap_admin_dek(raw, admin_kp)

    try:
        target = bytes.fromhex(args.key_id)
    except ValueError:
        return _error(args, f"invalid key_id hex: {args.key_id!r}", EXIT_USER)
    if len(target) != 8:
        return _error(args, "key_id must be 8 bytes (16 hex chars)", EXIT_USER)

    new_slots = tuple(
        s for s in raw.slot_table.slots if s.key_id != target
    )
    if len(new_slots) == len(raw.slot_table.slots):
        return _error(
            args, f"no slot with key_id {args.key_id}", EXIT_USER,
        )
    if not any(s.type == SlotType.ADMIN for s in new_slots):
        return _error(args, "cannot remove admin slot", EXIT_USER)

    new_table = _build_new_slot_table(raw, admin_kp, new_slots)
    _rewrite_slot_tables(Path(args.archive), new_table)

    if args.json:
        _emit_json({
            "ok": True,
            "command": "slot-remove",
            "archive": str(args.archive),
            "removed_key_id": args.key_id,
            "remaining_slots": len(new_slots),
            "new_generation": new_table.generation,
            "warning": (
                "slot removal stops future access via this slot; "
                "it does not revoke a DEK already unwrapped by the "
                "removed holder"
            ),
        })
    else:
        print(f"Slot removed: key_id={args.key_id}")
        print(f"  Remaining slots: {len(new_slots)}")
        print(f"  New generation:  {new_table.generation}")
        print()
        print("Note: slot removal stops future access via this slot,")
        print("but does not revoke a DEK the holder may have already unwrapped.")
    return EXIT_OK

# =====================================================================
# Argument parser
# =====================================================================

def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--json", action="store_true",
        help="Emit a single JSON document on stdout",
    )
    common.add_argument(
        "--quiet", "-q", action="store_true",
        help="Suppress non-essential stderr output",
    )

    parser = argparse.ArgumentParser(
        prog="vpress",
        description="V-Press: encrypted archival and recovery utility",
    )
    parser.add_argument(
        "--version", action="version", version=_version_string(),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # ---- keygen ----
    p = subparsers.add_parser("keygen", parents=[common],
                              help="Generate a keypair")
    p.add_argument("--name", help="Human-readable name (optional)")
    p.add_argument("--output", required=True,
                   help="Path to write the private key file")
    p.add_argument("--publish",
                   help="Path to write the public key file "
                        "(default: <output>.pub)")
    p.add_argument("--force", action="store_true",
                   help="Overwrite existing files")
    p.set_defaults(func=_cmd_keygen)

    # ---- create ----
    p = subparsers.add_parser("create", parents=[common],
                              help="Create a new archive")
    p.add_argument("output", help="Path to write the archive")
    p.add_argument("source", help="Directory to archive")
    p.add_argument("--admin", required=True,
                   help="Admin private key file (role key)")
    p.add_argument("--recipient", action="append",
                   help="Recipient public key file (repeatable)")
    p.add_argument("--escrow", action="append",
                   help="Escrow public key file (repeatable)")
    p.add_argument("--passphrase-file",
                   help="File containing the passphrase (one line)")
    p.add_argument("--codec", choices=["zstd", "lzma", "none"],
                   default="zstd", help="Compression codec (default: zstd)")
    p.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE,
                   help=f"Chunk size in bytes (default: {DEFAULT_CHUNK_SIZE})")
    p.add_argument("--temp-dir", help="Directory for temp files")
    p.add_argument("--force", action="store_true",
                   help="Overwrite existing archive")
    p.set_defaults(func=_cmd_create)

    # ---- inspect ----
    p = subparsers.add_parser("inspect", parents=[common],
                              help="Inspect archive structure (no key needed)")
    p.add_argument("archive", help="Path to the archive")
    p.set_defaults(func=_cmd_inspect)

    # ---- verify ----
    p = subparsers.add_parser("verify", parents=[common],
                              help="Verify archive integrity")
    p.add_argument("archive", help="Path to the archive")
    p.add_argument("--identity",
                   help="Private key file for HPKE or admin slot")
    p.add_argument("--passphrase-file",
                   help="File containing the passphrase")
    p.add_argument("--report", choices=["text", "json"], default="text",
                   help="Report format (default: text)")
    p.set_defaults(func=_cmd_verify)

    # ---- extract ----
    p = subparsers.add_parser("extract", parents=[common],
                              help="Extract archive to a destination")
    p.add_argument("archive", help="Path to the archive")
    p.add_argument("--output", required=True,
                   help="Destination directory")
    p.add_argument("--identity",
                   help="Private key file for HPKE or admin slot")
    p.add_argument("--passphrase-file",
                   help="File containing the passphrase")
    p.add_argument("--overwrite", action="store_true",
                   help="Overwrite an existing destination directory")
    p.add_argument("--preserve-mode", action="store_true",
                   help="Preserve file modes (setuid bits are always stripped)")
    p.set_defaults(func=_cmd_extract)

    # ---- slot (subcommand group) ----
    p = subparsers.add_parser("slot", help="Manage slot-table entries")
    slot_sub = p.add_subparsers(dest="slot_command", required=True)

    sp = slot_sub.add_parser("add", parents=[common], help="Add a slot")
    sp.add_argument("archive")
    sp.add_argument("--admin", required=True,
                    help="Admin private key file")
    sp.add_argument("--recipient", required=True,
                    help="Recipient public key file")
    sp.add_argument("--role", choices=["recipient", "escrow"],
                    default="recipient",
                    help="Slot role (default: recipient)")
    sp.set_defaults(func=_cmd_slot_add, command="slot-add")

    sp = slot_sub.add_parser("remove", parents=[common], help="Remove a slot")
    sp.add_argument("archive")
    sp.add_argument("--admin", required=True,
                    help="Admin private key file")
    sp.add_argument("--key-id", required=True,
                    help="key_id of the slot to remove (16 hex chars)")
    sp.set_defaults(func=_cmd_slot_remove, command="slot-remove")

    return parser

# =====================================================================
# Entry point
# =====================================================================

_EXCEPTION_MAP: list[tuple[type, int]] = [
    (KeyfileError, EXIT_USER),
    (UnwrapError, EXIT_AUTH),
    (DecryptionError, EXIT_AUTH),
    (SlotUnwrapError, EXIT_AUTH),
    (CryptoSignatureError, EXIT_AUTH),
    (FormatError, EXIT_FORMAT),
    (ManifestError, EXIT_FORMAT),
    (FileNotFoundError, EXIT_IO),
    (PermissionError, EXIT_IO),
    (ArchiveCreateError, EXIT_USER),
    (ExtractionError, EXIT_USER),
    (ContentError, EXIT_FORMAT),
    (ValueError, EXIT_USER),
    (OSError, EXIT_IO),
]


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        sys.stderr.write("\ninterrupted\n")
        return 130
    except Exception as e:
        for exc_type, code in _EXCEPTION_MAP:
            if isinstance(e, exc_type):
                return _error(args, str(e), code)
        # Unmapped exception: re-raise for the traceback
        raise


if __name__ == "__main__":
    sys.exit(main())