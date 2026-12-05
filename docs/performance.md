# Performance Analysis & Benchmarks

Performance measurements for `activity-core`, `activity-log`, and `activity-verify`, compiled with `--release` (`rustc` edition 2024).

## Environment

- **Machine:** Apple M4 Max (16 cores, 128 GB RAM)
- **OS / FS:** macOS (APFS, NVMe) — `File::sync_all()` issues `fcntl(F_FULLFSYNC)` on macOS, flushing the hardware drive cache (~4–5 ms per barrier).
- **Baseline commit:** `730101b` (`log-core`)

---

**These numbers are from before the log hashed only the envelope and signature.** Reading and writing now also check each entry's parts. In a later comparison, `replay` of 4,096 entries went from 16 ms to 45 ms, and adding one entry took about 2.5 ms longer.

---

## Summary of Optimizations (`perf` branch vs `730101b`)

| Benchmark | Baseline (`730101b`) | Optimized (`perf`) | Improvement |
|---|---:|---:|---:|
| **HTTP Ingest — 4 concurrent producers** | 27.9 req/s (p50 `144.3 ms`) | **63.9 req/s** (p50 `63.0 ms`) | **2.29× throughput**, **-56% p50** |
| **HTTP Ingest — 8 concurrent producers** | 35.4 req/s (p50 `226.4 ms`) | **177.9 req/s** (p50 `45.3 ms`) | **5.03× throughput**, **-80% p50** |
| **HTTP Ingest — 32 concurrent producers** | ~28–35 req/s (serialized) | **630.3 req/s** (p50 `50.3 ms`) | **~18–22× throughput**, flat p50 |
| **HTTP Ingest — sequential (1 producer)** | 27.7 req/s (p50 `36.2 ms`) | **32.1 req/s** (p50 `31.5 ms`) | **+16% throughput**, **-13% p50** |
| **HTTP Ingest — idempotent retry** | 4,250 req/s (p50 `115.3 us`) | **6,515 req/s** (p50 `99.8 us`) | **1.53× throughput** |
| **`LogWriter::append` (`batch=1`, 6.4 KB)** | 26.9 entries/s | **31.5 entries/s** | **+17% throughput** |
| **`LogWriter::append` (`batch=16`)** | 398.6 entries/s (`40.1 ms/call`) | **492.7 entries/s** (`32.5 ms/call`) | **+24% throughput** |
| **`LogWriter::append` (`batch=64`)** | 1,397.6 entries/s (`45.8 ms/call`) | **1,658.7 entries/s** (`38.6 ms/call`) | **+19% throughput** |
| **`LogWriter::append` (`batch=256`)** | 5,132.6 entries/s (`49.9 ms/call`) | **5,385.9 entries/s** (`47.5 ms/call`) | **+5% throughput** |
| **`LogWriter::append` (`batch=1024`)** | 7,672.4 entries/s (`133.5 ms`) | **10,751.0 entries/s** (`95.3 ms`) | **+40% throughput** (`66.0 MB/s`) |
| **`read_entry` (from 256-entry bundle)** | 96.1 us | **52.8 us** | **1.82× faster (-45%)** |
| **`ingest::router` startup (4,096 entries)** | 43.9 ms | **35.5 ms** | **1.24× faster (-19%)** |
| **`replay` (4,096 entries / 27.1 MB)** | 19.3 ms (`1.40 GB/s`) | **18.5 ms** (`1.47 GB/s`) | **+4.6% faster** |
| **`Entry::encode` (6.4 KB / 10 KB / 55.9 KB)** | 626 ns / 688 ns / 3.30 us | **136 ns / 160 ns / 765 ns** | **4.3–4.6× faster** |
| **`Entry::decode` (6.4 KB / 10 KB / 55.9 KB)** | 1.62 us / 1.85 us / 8.38 us | **1.12 us / 1.31 us / 6.28 us** | **1.33–1.45× faster** |
| **`Entry::envelope` (canonical decode)** | 3.02 us | **2.22 us** | **1.36× faster** |
| **CLI `activity-verify log` (4,096 entries)** | 22.16 ms | **20.23 ms** | **-9% wall time** |
| **CLI `activity-verify inclusion`** | 2.51 ms | **2.00 ms** | **-20% wall time** |
| **CLI `activity-verify consistency`** | 2.15 ms | **1.85 ms** | **-14% wall time** |

---

## Changes Implemented

1. **Leader-follower group commit in `activity-log::ingest` (`crates/activity-log/src/ingest.rs`)**
   - Verified requests enqueue into a pending queue; a single leader drains up to `MAX_BATCH_SIZE` (`256`) waiting entries, validates per-producer sequence numbers and idempotent retries (including intra-batch duplicate retries and pipelining), commits all accepted entries in a single `LogWriter::append(&batch)` call, and hands off leadership cleanly with zero starvation and zero background threads.
   - Sequential callers commit immediately with zero artificial batching delay, while concurrent producers amortize disk `sync_all()` barriers and ML-DSA-87 checkpoint signing across the batch.

2. **`LogWriter`, `tiles`, and `replay` I/O & allocation optimizations (`writer.rs`, `tiles.rs`, `replay.rs`)**
   - **Checkpoint caching:** `LogWriter` caches the last verified `CheckpointText` across successful appends, clearing it before every write so any error still reloads and verifies from disk.
   - **Zero-copy bundle verification & extension:** `write_bundles` verifies existing partial bundle entries as borrowed slices with a single batched `hashes.read_hashes()` call, then appends encoded new entries directly to the raw buffer without cloning up to 255 `Vec<u8>`s.
   - **Parent-directory sync deduplication:** `write_file_and_rename` syncs and renames each tile/bundle file, then `append` syncs each unique touched parent directory once before writing and syncing the checkpoint — preserving strict crash durability (`tiles & dirs durable -> checkpoint rename -> checkpoint durable`).
   - **Zero-copy `replay` and single-entry `read_entry`:** `visit_bundle` streams `&[u8]` slices directly to `replay`, and `read_bundle_entry` skips preceding entries without allocating them.

3. **Zero-clone deterministic CBOR encoding & single-pass ingest verification (`entry.rs`, `ingest.rs`)**
   - `Entry::encode` and `Envelope::encode` write deterministic CBOR (RFC 8949 §4.2) directly into pre-allocated buffers instead of cloning payloads into intermediate `ciborium::Value` trees.
   - `Entry::sign` checks `MAX_ENTRY_LEN` via O(1) arithmetic (`encoded_len()`) instead of encoding the full entry.
   - `Entry::verify_with` decodes the envelope once during HTTP ingest instead of decoding and re-encoding it twice, and `Service::submit` transfers `Bytes` via `Vec::from(body)`.

---

## Detailed Measurements

### 1. `activity-core` — Crypto, CBOR & Entry Operations

| Operation | Baseline Mean | Optimized Mean | Optimized p50 | Optimized p99 | Optimized Throughput |
|---|---:|---:|---:|---:|---:|
| `MlDsa87NoteSigner::from_seed` | 209.1 us | 214.8 us | 212.0 us | 234.2 us | 4,656 ops/s |
| `sign_checkpoint` (ML-DSA-87) | 486.8 us | 577.7 us | 435.6 us | 2.55 ms | 1,731 ops/s |
| `open_signed_checkpoint` (ML-DSA-87) | 88.5 us | 91.9 us | 91.8 us | 110.1 us | 10,882 ops/s |
| `MlDsa87NoteVerifier::from_vkey` | 85.0 us | 88.4 us | 87.5 us | 105.0 us | 11,314 ops/s |
| `tdf::digests` (256 B payload / 578 B doc) | 2.81 us | 2.79 us | 2.67 us | 3.46 us | 358,434 ops/s |
| `tdf::digests` (2 KB payload / 2.3 KB doc) | 4.99 us | 4.91 us | 4.75 us | 6.00 us | 203,742 ops/s |
| `tdf::digests` (16 KB payload / 16.7 KB doc) | 22.36 us | 22.51 us | 21.79 us | 34.00 us | 44,428 ops/s |
| `tdf::digests` (28 KB payload / 28.3 KB doc) | 34.32 us | 35.87 us | 35.67 us | 45.21 us | 27,878 ops/s |

Entry lifecycle across payload sizes (ML-DSA-87 signature adds ~4.6 KB fixed overhead):

| Operation | Small (`6.4 KB`) | Medium (`10.0 KB`) | Large (`55.9 KB`) |
|---|---:|---:|---:|
| `Entry::sign` | 577.1 us (1,733/s) | 544.5 us (1,837/s) | 554.4 us (1,804/s) |
| `Entry::encode` | **136 ns** (7.31M/s) | **160 ns** (6.22M/s) | **765 ns** (1.31M/s) |
| `Entry::decode` (incl. canonical check) | **1.12 us** (890k/s) | **1.31 us** (764k/s) | **6.28 us** (159k/s) |
| `Entry::envelope` (incl. canonical check) | **2.19 us** (456k/s) | **2.22 us** (450k/s) | **2.23 us** (449k/s) |
| `Entry::verify` (sig + env + 2× `tdf::digests`) | 91.9 us (10.9k/s) | 93.1 us (10.7k/s) | 151.7 us (6.6k/s) |

*(Note: ML-DSA-87 hedged signing uses rejection sampling, so `sign_checkpoint` / `Entry::sign` means naturally vary ±15% across 100–200 samples.)*

### 2. `activity-log` — `LogWriter` Disk Durability & Batching

Single-entry appends (`batch=1`):

- **Small (`6.4 KB`, 260 appends across a tile boundary):** `31.5 entries/s` (`8.258 s` total; baseline `26.9 entries/s`, `9.680 s`)
  - Tile position ramp: idx `0..16` = `29.53 ms`, idx `120..136` = `32.31 ms`, idx `240..256` = `36.19 ms`, idx `256..260` (new tile) = `29.79 ms`
- **Large (`55.9 KB`, 64 appends):** `29.7 entries/s` (`2.157 s` total; baseline `26.3 entries/s`, `2.437 s`)
  - Tile position ramp: idx `0..8` = `33.72 ms`, idx `56..64` = `33.75 ms`

Batch size sweep (1,024 entries × `6.4 KB`):

| Batch Size | Calls | Baseline | Optimized | Optimized Throughput | Write Rate | Latency / Call |
|---:|---:|---:|---:|---:|---:|---:|
| `16` | 64 | 2.569 s | **2.078 s** | 492.7 entries/s | 3.0 MB/s | 32.48 ms |
| `64` | 16 | 732.7 ms | **617.4 ms** | 1,658.7 entries/s | 10.2 MB/s | 38.58 ms |
| `256` (1 full tile) | 4 | 199.5 ms | **190.1 ms** | 5,385.9 entries/s | 33.0 MB/s | 47.53 ms |
| `1024` (4 tiles) | 1 | 133.5 ms | **95.3 ms** | 10,751.0 entries/s | 66.0 MB/s | 95.25 ms |

### 3. Log Replay, Startup, Proofs & `activity-verify` CLI (4,096 entries / 27.14 MB)

| Operation | Baseline Mean | Optimized Mean | Optimized p50 | Optimized p95 | Optimized Throughput |
|---|---:|---:|---:|---:|---:|
| `LogWriter::open` | 6.67 ms | **5.97 ms** | 5.97 ms | 7.04 ms | 167.6 ops/s |
| `replay` (hash + tile verification) | 19.32 ms | **18.47 ms** | 18.57 ms | 19.23 ms | 221.8k entries/s (1.47 GB/s) |
| `ingest::router` startup | 43.89 ms | **35.50 ms** | 35.55 ms | 36.14 ms | 28.2 ops/s |
| `read_entry` (from 256-entry bundle) | 96.05 us | **52.79 us** | 52.08 us | 60.79 us | 18,944 ops/s |
| `inclusion_proof` (cold `TileHashReader`) | 75.19 us | **68.59 us** | 66.92 us | 84.29 us | 14,579 ops/s |
| `verify_inclusion` (SHA-384) | 5.29 us | **5.10 us** | 5.04 us | 6.29 us | 196,034 ops/s |
| `consistency_proof` (1024 → 4096, cold) | 14.72 us | 15.30 us | 14.04 us | 18.79 us | 65,348 ops/s |
| `verify_consistency` (1024 → 4096) | 210 ns | **183 ns** | 167 ns | 208 ns | 5.44M ops/s |
| CLI `activity-verify log` | 22.16 ms | **20.23 ms** | 20.24 ms | 21.50 ms | 49.4 ops/s |
| CLI `activity-verify inclusion` | 2.51 ms | **2.00 ms** | 2.03 ms | 2.41 ms | 500.2 ops/s |
| CLI `activity-verify consistency` | 2.15 ms | **1.85 ms** | 1.84 ms | 2.10 ms | 541.1 ops/s |

### 4. `activity-log` HTTP Ingest (`POST /v1/entries`, `6.9 KB` entries)

| Workload | Baseline | Optimized Throughput | Optimized p50 | Optimized p95 | Optimized p99 |
|---|---:|---:|---:|---:|---:|
| Sequential (1 producer × 100) | 27.7 req/s (p50 `36.2 ms`) | **32.1 req/s** | 31.46 ms | 34.99 ms | 45.74 ms |
| Concurrent (4 producers × 25) | 27.9 req/s (p50 `144.3 ms`) | **63.9 req/s** | 62.97 ms | 68.96 ms | 73.25 ms |
| Concurrent (8 producers × 25) | 35.4 req/s (p50 `226.4 ms`) | **177.9 req/s** | 45.25 ms | 57.91 ms | 58.72 ms |
| Concurrent (32 producers × 25) | *(serialized ~30 req/s)* | **630.3 req/s** | 50.27 ms | 66.57 ms | 69.39 ms |
| Idempotent retry (100 reqs) | 4,250 req/s (p50 `115.3 us`) | **6,515 req/s** | 99.79 us | 420.79 us | 478.12 us |
| Bad signature `401` (100 reqs) | 10,433 req/s (p50 `94.9 us`) | **10,685 req/s** | 92.38 us | 107.25 us | 122.00 us |

---

## Remaining Opportunities

- **Single-producer sequential latency (~31 ms on macOS APFS):** Dominated by the 6 `F_FULLFSYNC` barriers per append (bundle file + dir, hash tile file + dir, checkpoint file + dir). On Linux NVMe (`fsync` without `F_FULLFSYNC`), single-append latency is typically 5–10× lower. Further reducing single-writer latency on macOS would require changing the storage durability layout (e.g., an append-only WAL ahead of C2SP tile materialization).
- **`tdf::digests` zero-copy CBOR parsing:** Currently parses the full TDF document into a `ciborium::Value` tree (copying the ciphertext into a heap `Vec<u8>`); a streaming/zero-copy CBOR scanner could shave ~10–20 us off `Entry::verify` for large (55 KB) entries.
