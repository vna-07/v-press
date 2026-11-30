+-------------------------------------------------------+
| Immutable Core Header (binds archive identity & AAD)   |
+-------------------------------------------------------+
| Double-Buffered Slot Table (admin-signed access slots)|
+-------------------------------------------------------+
| Encrypted Manifest (file tree, metadata, sizes)       |
+-------------------------------------------------------+
| Encrypted Payload Chunks (streaming, per-file keys)   |
+-------------------------------------------------------+
```[cite: 5, 7, 9, 10, 12]

---

## Core Capabilities

* **Multi-slot access & escrow:** Independent access slots allow owners, recipients, and designated recovery/escrow parties to unlock the archive separately[cite: 5, 6].
* **In-place slot updates:** Adding or removing access slots updates the slot table without re-encrypting the payload[cite: 5, 7, 12].
* **Encrypted metadata:** Paths, sizes, directory structure, and timestamps are protected inside the authenticated archive rather than left in plaintext[cite: 5, 9].
* **Verify without extraction:** Checks structural integrity, authentication, manifest consistency, and recovery capability without writing extracted plaintext to disk[cite: 5, 12].
* **Streaming & resource bounds:** Processes data in fixed chunks with strict safety limits against malformed inputs, oversized structures, and unsafe paths[cite: 10, 11, 13, 14].

---

## Non-Goals & Limitations

* **Not a backup or sync system:** No deduplication, incremental snapshots, cloud sync, or background services[cite: 5, 6, 19].
* **Not a filesystem or general archive replacement:** No FUSE mount or shell integration, and not a drop-in replacement for general archive or compression tools[cite: 5, 6, 19].
* **Not zero-knowledge against configured escrow slots:** Any party holding a valid slot key can unwrap access if permitted by the archive's slot configuration[cite: 14, 16, 19].
* **Not a cryptographic novelty or memory-hard enclave:** Built from established cryptographic standards; file-at-rest protection does not defend against compromised endpoints, live-memory inspection, or un-snapshotted live data[cite: 6, 11, 16, 17].
* **Not a compliance guarantee:** Provides technical building blocks only; organizational policy, key custody, and legal review remain external responsibilities[cite: 6, 19, 20].

---

## Licensing & Disclosure

* **Source code:** Apache License 2.0[cite: 2, 6]
* **Specification:** CC BY 4.0[cite: 2, 6]
* **Test vectors:** CC0 where applicable[cite: 2, 6]
* **Security issues:** Report privately according to `SECURITY.md` rather than opening public issues[cite: 6].
