# V-Press

**Secure archival and recovery infrastructure.**
*Preserve the data. Preserve the access. Prove the integrity.*

V-Press is a command-line utility and Python library for creating and reading **VPA-1**, an encrypted archive format with independently recoverable access slots.

> **Status: unreviewed draft (spec v0.1).**
> The format, cryptographic construction and reference implementation have **not** been independently reviewed or audited. This project is published to invite scrutiny, not to certify fitness for production use. **Do not rely on it to protect data you cannot afford to lose** until the review gate described in [Project status](#project-status) is satisfied. Everything here is subject to change before v1.0.

---

## Contents

- [What is V-Press?](#what-is-v-press)
- [The problem](#the-problem)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Security model](#security-model)
- [Revocation: read this before relying on `slot remove`](#revocation-read-this-before-relying-on-slot-remove)
- [Cross-platform filenames](#cross-platform-filenames)
- [Operational guidance](#operational-guidance)
- [Resource limits](#resource-limits)
- [What V-Press is not](#what-v-press-is-not)
- [Project status](#project-status)
- [Repository layout](#repository-layout)
- [Prior art](#prior-art)
- [FAQ](#faq)
- [Contributing and security reports](#contributing-and-security-reports)
- [Licence](#licence)

---

## What is V-Press?

A `.vpa` file is a single, self-contained encrypted archive. It can be copied, backed up and stored like any other file, and later opened by **any one** of a set of independent holders: the original recipient, a Legal or IT escrow identity, or a passphrase holder.

The access structure of the archive is a first-class, inspectable and verifiable part of the file. You can see who holds a slot, add or remove slots without re-encrypting the payload, and verify the whole archive without writing plaintext to disk.

## The problem

Encryption answers *who can access this data now*. It does not answer what happens when the person, role, key or organisational structure that protects the data changes.

The gap V-Press targets is narrow and concrete: **a portable encrypted archive file whose access structure can be inspected, verified and (within defined trust assumptions) modified after creation, without re-encrypting the payload.**

Many systems use the same underlying pattern of wrapping one key per recipient (LUKS2 keyslots, CMS/S-MIME, sops, Windows EFS recovery agents). V-Press does not invent that pattern. Its contribution is combining it in a portable, offline-first archive file with a documented format and published test vectors. See [Prior art](#prior-art).

## How it works

A VPA-1 archive has these sections, in order:

```
+----------------------------------------------------------+
| Core header      immutable; AAD for every chunk          |
+----------------------------------------------------------+
| Slot table A     fixed-size, admin-signed                |
| Slot table B     double-buffered copy                    |
+----------------------------------------------------------+
| Encrypted manifest    names, sizes, tree, mtimes         |
+----------------------------------------------------------+
| Encrypted chunks      AES-256-GCM, per-file keys         |
+----------------------------------------------------------+
```

Four structural properties define the format:

1. **Immutable core header.** It carries the archive ID, codec, chunk size, parent-archive ID (reserved) and the hash of the archive's admin signing key. It is the authenticated associated data (AAD) for every encrypted chunk, so it never changes after creation.
2. **Fixed-size, double-buffered, admin-signed slot table.** Each recipient or escrow holder has an independent slot wrapping the same Data Encryption Key (DEK). Slots are added or removed by writing the inactive copy of the table and signing it with the **admin key** (Ed25519). The payload is never touched. Because the signature comes from a dedicated admin key and not from a MAC derived from the DEK, an ordinary slot holder cannot strip someone else's slot.
3. **Encrypted manifest.** File names, sizes, directory structure and modification times are encrypted and authenticated. Names are stored as raw bytes with a declared encoding, with a fail-closed extraction policy for platforms that cannot represent them.
4. **Verify-without-extract.** `vpress verify` authenticates the header, slot table, manifest and every chunk, and reports four distinct stages (structural, cryptographic, content, recovery). It needs unlock material, because authenticated encryption requires the key, and it never writes plaintext to disk.

### Roles

| Role | Can do |
|---|---|
| **Recipient** | Extract and verify using their own key or passphrase. |
| **Escrow** | Same as a recipient; held by a recovery party (for example Legal or IT) who can open the archive without the creator. |
| **Admin** | Authorises slot-table changes by signing them. Holds no special decryption power by virtue of being admin. |

### Cryptography

V-Press uses standard primitives only. There are no custom constructions, and the VPA-1 wire format is the one non-standard component.

| Purpose | Algorithm | Standard |
|---|---|---|
| Payload encryption | AES-256-GCM | NIST SP 800-38D |
| Key derivation | HKDF-SHA256 | RFC 5869 |
| Passphrase KDF | Argon2id | RFC 9106 |
| Symmetric key wrap | AES-KWP | RFC 5649 |
| Public-key slots | HPKE (Base; X25519, HKDF-SHA256, AES-256-GCM) | RFC 9180 |
| Slot-table signature | Ed25519 | RFC 8032 |
| Manifest encoding | Canonical CBOR | RFC 8949 |

Chunk nonces include a **final-chunk flag**, so truncating an archive at a chunk boundary is detected. Archive IDs and per-file IDs are bound into key derivation and authentication, which prevents splicing chunks between files or between archives.

## Quick start

> The commands below are the v0.1 **draft** interface. Flags may change before the spec is frozen. See [`SPEC.md`](SPEC.md) §7 for the current reference.

### Install

V-Press is not yet published to PyPI. Install from source:

```bash
git clone [<repo-url>](https://github.com/vna-07/v-press)
cd vpress
pip install -e .
```

### 1. Generate keys

Each person or role generates a keypair. An admin key is a **role** key, not a personal one, because it cannot currently be rotated.

```bash
vpress keygen --name alice --output alice.key --publish alice.pub
vpress keygen --name legal --output legal.key --publish legal.pub
vpress keygen --name admin --output admin.key --publish admin.pub
```

Verify public-key fingerprints over an out-of-band channel before trusting a `.pub` file.

### 2. Create an archive

```bash
vpress create risk-models-2026.vpa ./Risk-Models-2026 \
    --recipient alice.pub \
    --escrow legal.pub \
    --admin admin.pub \
    --admin-signing-key admin.key
```

At least one recipient or escrow is required. To add a passphrase slot, pass `--passphrase-file <file>`. Never pass passphrases on the command line.

### 3. Inspect (no key needed)

```bash
vpress inspect risk-models-2026.vpa
```

Shows format, version, codec, chunk size, slot types and key IDs. It makes **no** cryptographic claims.

### 4. Verify (without extracting)

```bash
vpress verify risk-models-2026.vpa --identity legal.key
```

Run this as an escrow holder to confirm that your identity can actually recover the archive. A recovery drill is the only way to know that an escrow key still works.

### 5. Extract

```bash
vpress extract risk-models-2026.vpa --output ./restored --identity alice.key
```

Extraction goes to a staging directory, verifies every chunk, then publishes atomically. On any failure nothing partial is left behind.

### 6. Manage access

```bash
vpress slot add    risk-models-2026.vpa --admin-signing-key admin.key --recipient bob.pub --role recipient
vpress slot remove risk-models-2026.vpa --admin-signing-key admin.key --key-id <id>
```

Read [Revocation](#revocation-read-this-before-relying-on-slot-remove) before using `slot remove`.

## Command reference

| Command | Purpose | Needs a key? |
|---|---|---|
| `vpress keygen` | Generate an X25519 + Ed25519 keypair and optional public key file | No |
| `vpress create` | Create an archive from a source directory | Admin signing key + public keys |
| `vpress extract` | Verify and extract an archive | Yes |
| `vpress verify` | Four-stage verification; writes no plaintext | Yes |
| `vpress inspect` | Structural metadata only | No |
| `vpress slot add` / `remove` | Change access, payload untouched | Admin signing key |

**Automation.** `--json` gives machine-readable output on stdout and `--quiet` suppresses non-essential output. There is no animation and there are no prompts on non-TTY output or when `CI` is set.

**Exit codes.**

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | User error |
| `2` | Authentication failure |
| `3` | I/O error |
| `4` | Format error |

### Verification stages

| Stage | Establishes |
|---|---|
| Structural | Section layout, lengths, header constants |
| Cryptographic | Admin signature, manifest tag, chunk tags, ordering, final flags |
| Content | Decompression, manifest-to-payload consistency, file sizes |
| Recovery | The supplied identity can unwrap the DEK and read every chunk |

## Security model

### In scope

- Modification of ciphertext at rest (any chunk, the manifest or the slot table)
- Truncation of the archive
- Cross-archive and cross-file splicing
- Unauthorised access (each holder has an independent slot)
- Slot-table tampering by non-admin slot holders
- Malicious archives: path traversal, symlinks, decompression bombs, name collisions, KDF parameter abuse

### Out of scope

V-Press does **not** protect against:

- **Memory-resident key extraction.** Python cannot reliably zero key material. V-Press protects files at rest, not a compromised machine.
- **A malicious archive creator.** V-Press authenticates integrity, not the truthfulness of the contents.
- **An authorised holder copying plaintext.** No client-side tool can prevent this.
- **A compromised endpoint.** Malware on the decrypting machine can capture plaintext, keys and passphrases.
- **A compromised admin key.** A malicious admin can remove any slot or replace the slot table. This is a documented trust assumption.
- **A compromised escrow key.** It enables decryption of every archive encrypted to it.
- **Reverse engineering.** The source is public. Security rests on keys and format, not on secrecy.

### Integrity is not authenticity

A valid archive proves it was not modified after it was signed. It does not prove who made it. Someone with write access to your storage can replace an archive with another valid archive. An optional creator signature is a future consideration and is **not** in v0.1.

### Metadata leakage

- `key_id` (for HPKE and admin slots) is a stable fingerprint of a public key. Archives stored on untrusted storage can be linked to specific recipients.
- The admin public key hash in the header is the same across every archive an organisation creates with that admin key.
- Passphrase-slot `key_id` values are random per archive, so passphrases are not correlatable across archives.

## Revocation: read this before relying on `slot remove`

Three different operations are easy to confuse:

| Operation | Effect | Payload touched? |
|---|---|---|
| Slot removal | Stops future access *through that slot in the archive* | No |
| Slot rotation | Replaces the credentials for a slot | No |
| DEK rotation (planned, v0.2) | Re-encrypts with a new DEK; revokes earlier unwraps | Yes |

**`slot remove` is not cryptographic revocation.** Anyone who already unwrapped the DEK still holds it and can decrypt any copy of the archive they possess. In v0.1 there is no rotation command, so the answer to "a departed holder has the DEK" is: **extract, then re-create the archive with a fresh DEK.**

Likewise, V-Press cannot prove that plaintext was not copied. See [Security model](#security-model).

## Cross-platform filenames

Filenames are stored as raw bytes plus a declared encoding, so archives created on one OS extract on another or **fail closed** with a specific diagnostic naming the offending path and a suggested safe name.

Handled explicitly: Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), illegal characters, trailing dots and spaces, case-insensitive collisions, Unicode normalisation (NFC vs NFD), path length limits, absolute paths and `..` segments. Pass `--mangle-names` to extract under safe names with a warning.

Symlinks, FIFOs, sockets and devices are **refused** at creation in v0.1 (an error, not a silent skip).

## Operational guidance

- **Passphrases** are read only from `--passphrase-file` or an interactive prompt on a TTY. They are never accepted as command-line arguments.
- **Key files** are mode `0600` JSON. Store them in an OS keychain or a secrets manager, and never in source control.
- **Fingerprints.** Verify public-key fingerprints out of band before trusting a `.pub` file.
- **Lost keys.** If every slot's key is lost, the archive is unrecoverable. This is a property of encryption. Use several independent escrow slots and run recovery drills.
- **Live data.** Archiving a running database or VM disk produces a torn snapshot. Quiesce or snapshot first. `create` aborts if a file's size or mtime changes while it is being processed.
- **Temporary files.** `create` uses temp files for two-pass compression (use `--temp-dir` to control the location). On Unix they are mode `0600`; on Windows they inherit the temp directory's ACLs.
- **Crashes.** An interrupted `create` leaves an archive that fails verification. An interrupted `extract` leaves no published output. An interrupted `slot` edit leaves at most one table copy updated, and readers choose the valid higher-generation copy.
- **Backups.** V-Press is not a backup tool. Back up `.vpa` files with Borg, Restic or any tool you already use.

## Resource limits

Readers must reject archives that exceed these limits (v0.1):

| Resource | Limit |
|---|---|
| Files per archive | 1,000,000 |
| Path length | 4096 bytes |
| Path depth | 256 |
| Manifest length | 64 MiB |
| Chunks per file | 1,000,000 |
| Argon2id parameters | bounded (memory, time and parallelism caps in the spec) |

Full details, including the complete list of "reader MUST reject" conditions, are in [`SPEC.md`](SPEC.md) §5.8 and §8.

## What V-Press is not

- Not a general-purpose archiver or a ZIP/7-Zip/tar replacement
- Not a backup system (no deduplication, incremental backup or repository model)
- Not a transparent-decryption filesystem (no FUSE mount or shell extension; extraction is the only access path)
- Not a cloud service, account system or key server
- Not a password or secrets manager
- Not a replacement for full-disk encryption
- Not interoperable with other formats: a `.vpa` is not a ZIP, 7z, age or GPG file
- Not obfuscated
- Not a compliance certification, and it does not by itself make an organisation compliant with GDPR, HIPAA, SOX or any other regime

## Project status

**Spec v0.1: unreviewed draft.** V-Press will not be described as "production-ready", "independently audited", "enterprise-grade" or "cryptographically proven" until all of the following are true:

1. An independent cryptographer has reviewed the construction and signed off on the design.
2. The reference implementation has been fuzzed (atheris) for at least 10 CPU-hours per parser entry point.
3. A second, independent reader written from the spec alone passes all test vectors.
4. No unresolved vulnerabilities above medium severity remain in the tracker.

v1.0 will not be declared until these are met and the review report is published alongside the spec.

### Open design questions

These are tracked and being worked on before the v0.1 format is frozen:

- Exact slot-edit semantics, including what the older table copy still contains after a removal.
- How the admin signing key is handled at archive creation time.
- A hybrid post-quantum slot type (X25519 + ML-KEM), which should be defined before v1.0 so new archives can use it from the start.
- Generating all test vectors and byte-level examples from the reference implementation.

### Roadmap

| Version | Scope |
|---|---|
| **v0.1** | Core format, crypto engine, CLI (`keygen`, `create`, `extract`, `verify`, `inspect`, `slot`), test vectors, fuzzing. Gate: two independent readers pass. |
| **v0.1.1** | Progress bars on TTYs, stable JSON report schema. No cryptographic changes. |
| **v0.2** | Hash-linked signed access log, generation lineage, `vpress audit`, hardware-backed slots (FIDO2, TPM), hybrid-KEM slot type, DEK rotation. Format version 1.1; v0.1 readers will reject it. |
| **v1.0** | Independent security review and stable API. All gates above pass. |

### Versioning

v0.1 readers are **strict**: they reject anything that is not v0.1. No forward-compatibility claims are made until a compatibility mechanism has been designed and reviewed. There is no in-place format upgrade; changing the codec or admin key means extracting and creating a new archive.

### Long-term readability

The promise is that archives outlive their creators. The Python reference implementation is not guaranteed to survive, but the **format is**: the spec and versioned test vectors are published (PDF and Markdown), mirrored to a permanent archive, and a working reader written from the spec alone is a hard release gate.

## Repository layout

```
vpress/
├── README.md
├── SPEC.md              normative format and cryptographic specification
├── SECURITY.md          how to report vulnerabilities
├── CONTRIBUTING.md
├── LICENSE              Apache-2.0 (source)
├── src/vpress/          reference implementation (Python)
└── test_vectors/        CC0 positive and negative vectors
    ├── vpa1_minimal/
    ├── vpa1_truncated/
    ├── vpa1_bitflip_chunk/
    └── ...
```

Each positive vector demonstrates successful decryption. Each negative vector demonstrates the specific error a conforming reader must produce.

## Prior art

V-Press builds on, and should be described in relation to, existing systems that wrap one key per recipient:

- **LUKS2 keyslots:** multiple keyslots, each wrapping the master key.
- **CMS / S-MIME and OpenPGP:** enveloped data with per-recipient key transport.
- **sops:** structured-document encryption with per-recipient key wrapping.
- **Windows EFS recovery agents:** designated recovery identities for encrypted files.
- **Cloud KMS products:** multi-key access to key material.
- **Restic (multiple repository keys) and Borg:** encrypted backup repositories.
- **age:** multiple recipients, with the recipient set fixed at encryption time.
- **7-Zip:** AES-256 with encrypted headers, using single-password symmetric encryption.

V-Press's specific combination is a portable, offline-first archive file, a fixed-size double-buffered admin-signed slot table, verify-without-extract with distinct verification stages, and a documented format with published test vectors.

## FAQ

**Is V-Press a secure ZIP replacement?**
No. Use ZIP if you just need to compress and send files. V-Press addresses recoverable, verifiable access over time.

**What happens when the original creator leaves?**
An escrow holder (for example Legal or IT) opens the archive with their own key. They do not need the creator's key or presence.

**Can I verify an archive without a key?**
Not cryptographically, because authenticated encryption requires the key. `vpress inspect` reads structural metadata without one.

**Can I edit files inside a `.vpa`?**
Not in v0.1. Extract, edit, and create a new archive.

**What if I lose all my keys?**
The archive is unrecoverable. Use multiple independent escrow slots and run recovery drills.

**Can V-Press tell me who extracted an archive?**
Not in v0.1. The planned v0.2 access log is evidence of custody. It cannot prove that plaintext was not copied elsewhere.

**Will a `.vpa` still be readable in 20 years?**
That is the design goal, and it is why the spec, test vectors and second-reader gate exist. It is not yet a tested guarantee.

## Contributing and security reports

Corrections, attacks and independent reader implementations are welcome; see [`CONTRIBUTING.md`](CONTRIBUTING.md).

**Please report vulnerabilities privately** through the process in [`SECURITY.md`](SECURITY.md) (contact: `<security-contact>`), not in public issues. Coordinated disclosure is expected.

## Licence

- **Source code:** Apache License 2.0
- **Format specification:** CC BY 4.0
- **Test vectors:** CC0 where legally appropriate
