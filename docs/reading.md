# Reading activity from an app

The read service (`activity-readd`) lets people read their own activity. It returns encrypted entries, each with a proof that it's in the log. Your app checks and decrypts them.

## Get entries

Send `GET /v1/activity` with the user's access token from `identity.arkavo.net`, as `Authorization: Bearer <token>`. The answer is newest first:

```json
{
  "checkpoint": "<signed checkpoint>",
  "entries": [{"index": 41, "entry": "<base64>", "proof": ["<base64>", "…"]}],
  "next": 41
}
```

To get the next page, add `?before=<next>`. Continue until `next` is `null`: a page can be short or even empty before that. `limit` sets the page size, from 1 to 100. The default is 20.

Users see the entries that list one of the pseudonyms (`https://arkavo.net/attr/log-reader/value/owner-…`) in their access token. Parts of an entry that they may not see are left out.

## Check each entry

1. Check the checkpoint's signature with the log's verifier key. It's a [C2SP checkpoint](https://c2sp.org/tlog-checkpoint) signed with ML-DSA-87.
2. Compute the [log's hash of the entry](entry-format.md#what-the-log-hashes), and check the proof against the checkpoint. It's an inclusion proof as in [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962#section-2.1.1), but with SHA-384.
3. Check each part against its three hashes in the [envelope](entry-format.md#part-reference).

In Rust, `activity_core::verify::verify_inclusion` does steps 2 and 3.

## Decrypt the parts

Each part is a complete TDF, so decrypt it like any other. The key server checks again that the user may read it. Then check the record against the plaintext commitment in the envelope.

Nobody checks what an app wrote in its own entries. Show `app.published.v1` entries as reported by the app.

## Check that nothing was removed

Save the newest checkpoint you've checked. Later, send `GET /v1/consistency?from=<its size>` with the access token. The answer has the current `checkpoint`, and a `proof` that the log still contains everything the old one covered. If the proof is wrong, entries were changed or removed.

`GET /v1/checkpoint` returns the current checkpoint on its own, and needs no token.

## Errors

| Status | Meaning |
|---|---|
| 400 | `limit` or `before` is wrong, or the log has fewer entries than `from` |
| 401 | The access token is invalid |
| 429 | More than 600 requests from this account in an hour |
| 500 | The log's files can't be read, or don't match its checkpoint |
| 503 | The access token or the user's permissions can't be checked right now |
