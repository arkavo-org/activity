# Activity log entry format (version 1)

Each log entry is a producer-signed envelope plus encrypted parts. A part is a complete [TDF-CBOR](https://github.com/arkavo-org/specifications/tree/main/tdf-cbor) document, including its wrapped keys. The log hashes parts but never decrypts or changes them.

Everything uses deterministic CBOR (RFC 8949 §4.2). The log rejects any other encoding of the same data. An encoded entry can be at most 65,535 bytes.

## Entry

A CBOR array of three items:

1. Envelope, as a byte string
2. ML-DSA-87 signature over those exact envelope bytes, with context `activity.arkavo.net/envelope/v1`
3. Map of part kind to TDF-CBOR document (byte string)

Part kinds are `1` core (what happened) and `2` identity (who did it). `3` is reserved.

Each part must have an inline, encrypted binary payload.

## Envelope

| Key | Field | Type |
|---|---|---|
| 1 | Version, always `1` | uint |
| 2 | Entry type, always `1` (activity). `2` is reserved for re-wrap entries. | uint |
| 3 | Log origin | text |
| 4 | Producer ID: the name in the producer's verifier key | text |
| 5 | Producer sequence number: starts at 0 and goes up by exactly 1 | uint |
| 6 | Time: Unix seconds, rounded down to the hour | uint |
| 7 | Profile ID | text |
| 8 | Owner tag | 48 bytes |
| 9 | Map of part kind to part reference. It must list exactly the parts in the entry. | map |

## Part reference

| Key | Field | Value |
|---|---|---|
| 1 | TDF hash | SHA-384 of the whole TDF-CBOR document |
| 2 | Ciphertext hash | SHA-384 of the payload value (`5 → 6`) |
| 3 | Policy hash | SHA-384 of the policy bytes (`4 → 1 → 5`) |
| 4 | Plaintext commitment | HMAC-SHA384(salt, plaintext). The salt is 48 random bytes, kept inside the encrypted payload. |
| 5 | Key commitment | HMAC-SHA384(data key, `activity.arkavo.net/key-commitment/v1`) |

The owner tag is HMAC-SHA384(owner secret, `activity.arkavo.net/owner-tag/v1` followed by the owner's own sequence number as a big-endian 64-bit integer).

The log stores the owner tag and both commitments but can't check them.

## Producer keys

Each producer has an ML-DSA-87 key. Its public half is registered with the log as a one-line verifier key:

```
<producer ID>+<key ID>+<base64(type || public key)>
```

- `type` is the byte `0xff` followed by `activity.arkavo.net/ml-dsa-87-sha384/v1`.
- The key ID is the first 4 bytes of SHA-384(producer ID, `0x0A`, type, public key), as 8 lowercase hex digits.

## Submitting

Send the encoded entry as the body of `POST /v1/entries`.

| Status | Meaning |
|---|---|
| 200 `{"index": n}` | Logged. Sending the producer's latest entry again returns the same index, so retries are safe. |
| 400 | The entry is malformed, or is for another log |
| 401 | Unknown producer or bad signature |
| 409 `{"expected": n}` | Wrong sequence number |
| 413 | Over 65,535 bytes |

## Test vector

[`entry-v1.hex`](../crates/activity-core/testdata/entry-v1.hex) is a valid entry with both parts, signed with the ML-DSA-87 key derived from a seed of 32 `0x01` bytes. Its log origin is `activity.arkavo.net/test`.
