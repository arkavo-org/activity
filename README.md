# activity

Post-quantum (CNSA 2.0) activity transparency log and policy enforcement point (PEP) for `activity.arkavo.net`.

- **Log:** C2SP tlog-tiles on disk with **SHA-384** tree hashes and **ML-DSA-87** signed checkpoints.
- **PEP:** Rust service that follows and verifies the tiles, indexes entries without decrypting them, and enforces access through the OpenTDF authorization decision endpoint. It returns encrypted entry parts (TDF-CBOR) with inclusion proofs. Clients decrypt through the KAS.
- **Libraries:** builds on the [arkavo-org fork of cloudflare/azul](https://github.com/arkavo-org/azul) (`tlog_core`, `tlog_tiles`, `tlog_checkpoint`, `signed_note`) with its `sha384` feature.

First client: Arkavo Creator activity widget.
