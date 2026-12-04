# Publishing activity from an app

An app signs its own activity entries and sends them to the publishing service (`activity-pepd`), which passes them to the log unchanged. Only test logs accept app entries for now.

Every request needs the user's access token from `identity.arkavo.net`, as `Authorization: Bearer <token>`.

## 1. Register a key

Do this once a month, on each device:

1. Create an ML-DSA-87 key. Keep the private key on the device.
2. Create a producer ID: `app-` and 16 random bytes as 32 lowercase hex digits. Never reuse one.
3. Build the key's [verifier key](entry-format.md#producer-keys) (`vkey`).
4. Sign these three lines with the ML-DSA context `activity.arkavo.net/registration/v1`. Join them with `\n`, with no newline at the end:

   ```
   <log origin>
   <arkavo_account_id from the access token>
   <vkey>
   ```

5. Send `POST /v1/producers` with `{"vkey": "…", "signature": "<base64>"}`.

A key covers the calendar month (UTC) it was registered in. Entries from that month are accepted until 7 days after it ends. Each new ID starts numbering at 0.

If you get 409, create a new producer ID and register again.

## 2. Publish an entry

Build an entry as described in the [entry format](entry-format.md), then send its raw bytes to `POST /v1/activity`.

Save each entry before sending it. After a 500, a 502, a timeout or a lost connection, **resend exactly the same bytes**. Building the entry again would log the activity twice.

## If a device is lost

`DELETE /v1/producers` deletes every link between the user's account and their keys, on all devices. The other devices then register new keys.

**This doesn't sign the lost device out.** Until its sign-in ends, it can register a new key and publish again.

## Answers

| Status | Meaning |
|---|---|
| 200 | Done. Publishing returns the entry's place in the log as `{"index": n}`. |
| 204 | The links are deleted |
| 400 | The request or entry is malformed, or isn't one apps may publish |
| 401 | The access token or the entry's signature is invalid |
| 403 | The key isn't registered to this user, or doesn't cover the entry's time |
| 409 | Registering: the producer ID is taken. Publishing: wrong sequence number, with the right one as `{"expected": n}`. |
| 429 | More than 100 requests from this account in an hour. Deleting links doesn't count. |
| 502 | The log can't be reached |
| 503 | The access token can't be checked right now |

## Profile: `app.published.v1`

The user published a recording or a stream.

- **Parts:** only the core part.
- **Record:** the CBOR map `{1: kind}`, where `kind` is `1` for a recording and `2` for a stream.
- **Owner tag:** random bytes.
- **TDF policy:** who may read the entry. `dataAttributes` is one `{"attribute": "…"}`: this month's `https://arkavo.net/attr/log-reader/value/owner-…` from the user's access token. `dissem` is an empty list. If the token doesn't have one yet, leave `dataAttributes` empty, but then the entry isn't private. Nothing else is accepted, because anyone with the entry can read its policy.

**Don't add anything to the record.** Entries are permanent, and EU logs must not hold personal data. Titles, links and recording IDs can all be traced to a person.
