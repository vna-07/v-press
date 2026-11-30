# V-Press

> **Status: Unreviewed draft.** Do not use for production data or security-critical workloads until the format specification, implementation, and test vectors have been audited.

V-Press is a streaming archiver with encrypted metadata, chunked authenticated encryption, and multi-slot key wrapping so an archive can be opened by its owner or by a designated escrow holder without sharing private keys.

## Non-Goals

- **Not a general compression benchmark:** Default compression targets practical streaming rather than beating specialized compressors (`zstd` high levels, `xz`) on every corpus.
- **Not a novel cipher:** Relies on established primitives (such as AES-256-GCM, Argon2id, and X25519); correctness and format auditability are the priority.
- **Not full-disk, transport, or RAM protection:** Protects archive files at rest or in transit; does not protect running memory or reliably zero key material in Python.
- **Not zero-knowledge against escrow holders:** Escrow slots exist by design when configured; single-slot archives omit escrow.
- **Not a v0.1 GUI:** Focused on a small CLI and library.
