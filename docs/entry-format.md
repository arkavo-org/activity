# Activity log entry format (version 1)

Each log entry is a producer-signed envelope plus encrypted parts. A part is a complete [TDF-CBOR](https://github.com/arkavo-org/specifications/tree/main/tdf-cbor) document, including its wrapped keys. The log hashes parts but never decrypts or changes them.

Entries are binary: deterministic CBOR (RFC 8949 §4.2), never base64 or JSON. The log rejects any other encoding of the entry or envelope. An entry can be at most 65,535 bytes.

## Entry

A CBOR array of three items:

1. Envelope, as a byte string
2. ML-DSA-87 signature over those exact envelope bytes, with context `activity.arkavo.net/envelope/v1`
3. Map of part kind to TDF-CBOR document (byte string)

Part kinds are `1` core (what happened) and `2` identity (who did it). `3` is reserved.

Each part must have an inline, encrypted binary payload.

The [read service](reading.md) returns a part only to the readers in its TDF policy. `dataAttributes` must list 1 to 20 readers as `{"attribute": "https://arkavo.net/attr/log-reader/value/…"}`, with no other fields, and `dissem` must be empty. Nobody gets parts with any other policy.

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
| 4 | Plaintext commitment | HMAC-SHA384(salt, record) |
| 5 | Key commitment | HMAC-SHA384(data key, `activity.arkavo.net/key-commitment/v1`) |

The decrypted payload is a 48-byte random salt followed by the activity record.

## What the log hashes

The log's hash for an entry is SHA-384 of the byte `0x00` followed by the entry's bytes up to the parts map: the array header, envelope and signature.

The parts are covered by their hashes in the envelope. So if you may see only some of an entry's parts, you can still check that it's in the log. Always check the parts you have against the envelope too, because the log's hash alone doesn't cover them.

## Owner tag

The owner tag lets an owner find their own entries in the log. It's HMAC-SHA384(owner secret, message), where the message is these joined together:

1. `activity.arkavo.net/owner-tag/v1`
2. The producer ID
3. The producer sequence number, as a big-endian 64-bit integer

If the profile doesn't use owner tags, fill the field with random bytes.

## Example values

The first argument of HMAC-SHA384 is always the key. The log can't check these three values, so check your code against these examples:

| Value | Inputs | Result |
|---|---|---|
| Owner tag | Secret: 48 `0x05` bytes. Producer `kas.example.com`, sequence number 0. | `8c7e6aed4e49ffbdf9c6ffad5ca738321545fc0dbff3ab3dd5370d356f06b476be76b0b6e9f7b323e469f93398ec0634` |
| Plaintext commitment | Salt: 48 `0x06` bytes. Record: `hello`. | `bcf828d6e5419a7ab93280ba35b90a19fe4c3d44b7b811a34bc946375a4085d8809e11c7816e2e85f2dc25d1ef583899` |
| Key commitment | Data key: 32 `0x07` bytes | `62e366b934ace39d2dbe6325326c51b8c67a3a62158bf4ff73931b681faeb4127ab5af1c7547ed809642fd17fd05ad1e` |

## Producer keys

Each producer has an ML-DSA-87 key. A producer ID never gets a new key: to change keys, register a new ID, which starts numbering at 0 again. The key's public half is registered with the log as a one-line verifier key:

```
<producer ID>+<key ID>+<base64(type || public key)>
```

- `type` is the byte `0xff` followed by `activity.arkavo.net/ml-dsa-87-sha384/v1`.
- The key ID is the first 4 bytes of SHA-384(producer ID, `0x0A`, type, public key), as 8 lowercase hex digits.

## Submitting

Apps [publish through another service](app-publishing.md).

Send the entry's raw bytes as the body of `POST /v1/entries`.

| Status | Meaning |
|---|---|
| 200 `{"index": n}` | Logged. Sending the producer's latest entry again returns the same index, so retries are safe. |
| 400 | The entry is malformed, or is for another log |
| 401 | Unknown producer or bad signature |
| 409 `{"expected": n}` | Wrong sequence number |
| 413 | Over 65,535 bytes |
| 500 | The log couldn't confirm the write. The entry may or may not be logged. |

Save each entry before sending it. After a 500, a timeout or a lost connection, **resend exactly the same bytes** until you get another answer. Don't rebuild the entry: encrypting again changes it, so the log would treat it as new and the activity could be logged twice.

## Test vector

[`entry-v1.hex`](../crates/activity-core/testdata/entry-v1.hex) is a valid entry with both parts, signed with the ML-DSA-87 key derived from a seed of 32 `0x01` bytes. Its log origin is `activity.arkavo.net/test`. Its owner tag, commitments and encrypted payloads are filler bytes. The log's hash for it is `4ec7156b7cd2cdcc8a191f6f6af2b2ff16ccd65ed7bd81c6e451f1343822dac188e7e050f02a98d37d1d2dd3504afbe4`.
