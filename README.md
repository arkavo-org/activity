# activity

This repository is Arkavo's activity log for activity.arkavo.net: a CNSA 2.0 transparency log with SHA-384 tree hashes and ML-DSA-87 signed checkpoints. Separately, its mtc/ directory holds activity-mtcd, the tlog-mirror and cosigner for the issuance log of Arkavo MTC, Arkavo's experimental post-quantum Merkle Tree Certificate (MTC) authority in [certificate-authority](https://github.com/arkavo-org/certificate-authority), whose ACME front end is [registration-authority](https://github.com/arkavo-org/registration-authority). Merkle Tree Certificates are specified in draft-ietf-plants-merkle-tree-certs-09 from the IETF [PLANTS (PKI, Logs, And Tree Signatures) working group](https://datatracker.ietf.org/wg/plants/about/).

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

## Mirror the MTC CA's log (`activity-mtcd`)

`mtc/` holds `activity-mtcd`, a [tlog-mirror](https://c2sp.org/tlog-mirror) and cosigner for Arkavo's Merkle Tree Certificate CA. Arkavo operates both the CA and this mirror, so it is not an independent witness. It is its own Cargo workspace (`exclude = ["mtc"]`) because MTC logs hash with **SHA-256** and the crates above use **SHA-384** (`azul`'s `sha384` feature is crate-global).

### Features & security boundaries
- **Pluggable cosigner backends:** `software` (`0600` ML-DSA-44 PKCS#8 PEM or legacy 32-byte seed), `kms-envelope` (AES-256-GCM sealed key with external KMS command, local KEK, or PBKDF2 passphrase), and feature-gated `pkcs11` HSM. Local-disk signers are refused outside `--dev-mode` unless `--allow-software-signer-in-production` (alias `--allow-local-signer-in-production`) is explicitly set. The mirror user must not be able to change the KMS command, the PKCS#11 module, or any directory above them. The command gets only `ARKAVO_KMS_KEY_ID`, the region or project, and workload-identity credential settings from the environment (no `PATH`, static keys, endpoint or proxy variables).
- **Secret isolation:** `ticket.key` (`--ticket-key` or `--private-state-dir`), signer keys/envelopes/PINs, and TLS keys must live strictly outside `--dir` with `0600` + `O_NOFOLLOW` permissions and pairwise SPKI distinctness across all configured keys. The keys and roots the mirror checks others with (`--ca-public`, `--log-operator-spki`, `--submit-client-auth-root`) must be outside `--dir` too.
- **Parameterized Trust Anchor IDs:** `--ca-trust-anchor-id`, `--mirror-trust-anchor-id`, and `--log-number` (default `1`) derive cosigner names, log origin (`oid/1.3.6.1.4.1.<ca_id>.0.<log_number>`), and public routes (`/mtc/ca/<ca_id>/<log_number>/*` and `/mtc/<origin_hash>/*`). Documentation PEN `32473.*` is refused outside `--dev-mode` unless `--allow-documentation-pen` is set.
- **Split routers, PQ-TLS 1.3 & runtime isolation:**
  - Submission (`--listen`, default `127.0.0.1:8701`): mounts **only** `POST /mtc/mirror/add-checkpoint`, `POST /mtc/mirror/add-entries`, `POST /mtc/mirror/sign-subtree`, and authenticated ML-DSA-87 `COSE_Sign1` `POST /mtc/mirror/landmarks` (`--log-operator-spki`), secured with `--submit-cert`/`--submit-key` and mTLS `--submit-client-auth-root`. All three are required outside `--dev-mode`, on loopback too.
  - Public tiles (`--public-listen`): mounts **only** read-only `GET` checkpoint, landmarks (`503` until the stored document carries the log operator's signature), and tile endpoints inside an isolated bounded Tokio runtime with separate `--public-cert`/`--public-key` (`POST /mtc/mirror/*` returns `404`). Both TLS listeners enforce TLS 1.3 with `X25519MLKEM768`/`MLKEM1024` and ML-DSA keys only.
  - Admin (`--admin-listen`, optional loopback): serves plain HTTP `/healthz`, `/readyz`, and Prometheus `/metrics`. Supports strict `--config <PATH>` TOML configuration with CLI overrides (outside `--dev-mode`, the mirror user must not be able to change the file or any directory above it) and graceful `SIGTERM`/`SIGINT` connection draining.

```sh
cd mtc
cargo run --bin activity-mtcd -- \
  --dir mtc-public \
  --private-state-dir mtc-private \
  --ca-trust-anchor-id 54321.1001 \
  --mirror-trust-anchor-id 54321.1002 \
  --log-number 1 \
  --mirror-key mtc-private/mirror.pem \
  --ca-public ca.spki.pem \
  --log-operator-spki log-operator.spki.pem \
  --listen 127.0.0.1:8701 \
  --submit-cert submit.cert.pem --submit-key mtc-private/submit.key.pem \
  --submit-client-auth-root client-root.pem \
  --public-listen 127.0.0.1:8700 \
  --public-cert public.cert.pem --public-key mtc-private/public.key.pem \
  --admin-listen 127.0.0.1:8702 \
  --allow-software-signer-in-production
```

For local development on loopback with documentation PEN `32473.*` and plain HTTP, pass `--dev-mode`.

