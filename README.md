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
  --dir log --origin activity.arkavo.net/test --seed-file log.seed --producers producers
```

It listens on `127.0.0.1:8600` and has no TLS, so put it behind a proxy that does. At startup it prints the log's verifier key.

On EU logs, add `--refuse-identity` so that entries can't say who did something.

## Let apps publish

`activity-pepd` lets apps register keys and [publish their own activity](docs/app-publishing.md). It runs on the same machine as the log, and only works with logs whose origin ends in `/test`.

```sh
cargo run --bin activity-pepd -- \
  --db accounts.db --producers producers --origin activity.arkavo.net/test
```

`accounts.db` links accounts to their keys. It's personal data: keep it private, and make sure backups honour deletions too. Each link is deleted at the first request after it stops being usable, 7 days after its month ends. The service listens on `127.0.0.1:8601` and has no TLS.

Nothing but the publishing service and the KASes should be able to reach `activity-logd`.

## Let people read their activity

`activity-readd` lets people [read their own entries](docs/reading.md). It runs on the same machine as the log.

```sh
cargo run --bin activity-readd -- \
  --dir log --origin activity.arkavo.net/test --vkey '<log key>' \
  --client-id '<client ID>' --client-secret-file client.secret --seen newest-checkpoint
```

The client ID and secret are this service's sign-in at `identity.arkavo.net`. The service listens on `127.0.0.1:8602` and has no TLS. If entries it already checked are changed or removed, it stops and won't start again. It remembers what it checked in the `--seen` file, so delete that file if you recreate a test log.

**This won't return anything yet.** It needs [authnz-rs#172](https://github.com/arkavo-org/authnz-rs/issues/172) and [arkavo-rs#175](https://github.com/arkavo-org/arkavo-rs/issues/175).

## Try the use cases

```sh
cargo test -p activity-pep --test use_cases -- --nocapture
```

This runs app publishing, streaming, FINRA records, EU evidence, C2PA capture, tampering and erasure end to end on your machine. The log, publishing service, read service, signatures and encryption are real. Sign-in, the authorization rules, the KAS and auditors' access are stand-ins. It doesn't cover independent key holders, key destruction, legal holds, re-wrapping, witnesses or owner tags.

## Verify the log

```sh
cargo run --bin activity-verify -- log \
  --dir log --origin activity.arkavo.net/test --vkey '<log key>'
```

`inclusion --index <n>` checks one entry. `consistency --old <checkpoint file>` checks that nothing covered by an older checkpoint was changed or removed.

## Mirror the MTC CA's log

`mtc/` holds `activity-mtcd`, an independent [tlog-mirror](https://c2sp.org/tlog-mirror) for Arkavo's Merkle Tree Certificate CA. It is its own Cargo workspace because MTC logs hash with SHA-256 and the crates above use SHA-384.

```sh
cd mtc
cargo run --bin activity-mtcd -- \
  --dir mtc-data --mirror-seed mirror.seed --ca-public ca.pub \
  --tls-cert tls.pem --tls-key tls.key
```

`--mirror-seed` is the mirror's raw 32-byte ML-DSA-44 seed and `--ca-public` the CA cosigner's raw ML-DSA-44 public key. The TLS certificate and key must be ML-DSA. The CA pushes checkpoints and entries to `https://127.0.0.1:8701/mtc/mirror`. Monitors read the checkpoint, which carries the CA's and the mirror's ML-DSA-44 signatures, and the tiles from `https://127.0.0.1:8700/mtc/ca/32473.1001/1`.
