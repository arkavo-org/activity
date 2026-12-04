# activity

Post-quantum (CNSA 2.0) activity transparency log and policy enforcement point (PEP) for `activity.arkavo.net`.

- **Log:** C2SP tlog-tiles on disk with **SHA-384** tree hashes and **ML-DSA-87** signed checkpoints.
- **PEP:** Rust service that follows and verifies the tiles, indexes entries without decrypting them, and enforces access through the OpenTDF authorization decision endpoint. It returns encrypted entry parts (TDF-CBOR) with inclusion proofs. Clients decrypt through the KAS.
- **Libraries:** builds on the [arkavo-org fork of cloudflare/azul](https://github.com/arkavo-org/azul) (`tlog_core`, `tlog_tiles`, `tlog_checkpoint`, `signed_note`) with its `sha384` feature.

First client: Arkavo Creator activity widget.

## Run the log

`activity-logd` accepts signed entries from registered producers at `POST /v1/entries`. See the [entry format](docs/entry-format.md).

```sh
(umask 077; openssl rand 32 > log.seed)   # the log's private key; keep it secret
mkdir producers                           # one .vkey file per producer
cargo run --bin activity-logd -- \
  --dir log --origin activity.arkavo.net/log1 --seed-file log.seed --producers producers
```

It listens on `127.0.0.1:8600` and has no TLS, so put it behind a proxy that does. At startup it prints the log's verifier key.

## Verify the log

```sh
cargo run --bin activity-verify -- log \
  --dir log --origin activity.arkavo.net/log1 --vkey '<log key>'
```

`inclusion --index <n>` checks one entry. `consistency --old <checkpoint file>` checks that nothing covered by an older checkpoint was changed or removed.
