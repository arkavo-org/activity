//! Activity log entries: a producer-signed envelope plus encrypted TDF-CBOR parts.
//!
//! See `docs/entry-format.md` for the encoding.

use crate::{note, tdf};
use ciborium::Value;
use ml_dsa::{MlDsa87, SigningKey, VerifyingKey};
use std::borrow::Borrow;
use std::collections::BTreeMap;

/// Largest encoded entry. Tile entry bundles use 16-bit length prefixes.
pub const MAX_ENTRY_LEN: usize = 65_535;

const ENVELOPE_CONTEXT: &[u8] = b"activity.arkavo.net/envelope/v1";
const VERSION: u64 = 1;
const ACTIVITY: u64 = 1;

/// Why an entry was rejected.
#[derive(Debug, thiserror::Error)]
pub enum EntryError {
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("entry is larger than {MAX_ENTRY_LEN} bytes")]
    TooLarge,
    #[error("producer signature is invalid")]
    BadSignature,
    #[error("entry belongs to another log")]
    WrongOrigin,
    #[error("{0:?} part doesn't match the envelope")]
    PartMismatch(PartKind),
    #[error(transparent)]
    Signing(#[from] signature::Error),
    #[error("entry isn't in the log: {0}")]
    NotInLog(#[from] tlog_core::TlogError),
}

/// Which part of an activity record a TDF holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PartKind {
    /// What happened.
    Core = 1,
    /// Who did it.
    Identity = 2,
}

impl PartKind {
    fn from_value(value: &Value) -> Result<Self, EntryError> {
        match as_u64(value)? {
            1 => Ok(Self::Core),
            2 => Ok(Self::Identity),
            _ => Err(EntryError::Malformed("part kind")),
        }
    }
}

/// What the envelope commits to for one part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartRef {
    pub tdf_hash: [u8; 48],
    pub ciphertext_hash: [u8; 48],
    pub policy_hash: [u8; 48],
    pub plaintext_commitment: [u8; 48],
    pub key_commitment: [u8; 48],
}

/// The readable, producer-signed description of an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub log_origin: String,
    pub producer_id: String,
    pub producer_seq: u64,
    /// Unix seconds, rounded down to the hour.
    pub time_bucket: u64,
    pub profile_id: String,
    pub owner_tag: [u8; 48],
    pub parts: BTreeMap<PartKind, PartRef>,
}

impl Envelope {
    fn encode(&self) -> Vec<u8> {
        let cap = 64
            + self.log_origin.len()
            + self.producer_id.len()
            + self.profile_id.len()
            + self.parts.len() * 260;
        let mut out = Vec::with_capacity(cap);
        cbor_head(&mut out, 5, 9);
        cbor_uint(&mut out, 1);
        cbor_uint(&mut out, VERSION);
        cbor_uint(&mut out, 2);
        cbor_uint(&mut out, ACTIVITY);
        cbor_uint(&mut out, 3);
        cbor_text(&mut out, &self.log_origin);
        cbor_uint(&mut out, 4);
        cbor_text(&mut out, &self.producer_id);
        cbor_uint(&mut out, 5);
        cbor_uint(&mut out, self.producer_seq);
        cbor_uint(&mut out, 6);
        cbor_uint(&mut out, self.time_bucket);
        cbor_uint(&mut out, 7);
        cbor_text(&mut out, &self.profile_id);
        cbor_uint(&mut out, 8);
        cbor_bytes(&mut out, &self.owner_tag);
        cbor_uint(&mut out, 9);
        cbor_head(&mut out, 5, self.parts.len() as u64);
        for (kind, part) in &self.parts {
            cbor_uint(&mut out, *kind as u64);
            cbor_head(&mut out, 5, 5);
            cbor_uint(&mut out, 1);
            cbor_bytes(&mut out, &part.tdf_hash);
            cbor_uint(&mut out, 2);
            cbor_bytes(&mut out, &part.ciphertext_hash);
            cbor_uint(&mut out, 3);
            cbor_bytes(&mut out, &part.policy_hash);
            cbor_uint(&mut out, 4);
            cbor_bytes(&mut out, &part.plaintext_commitment);
            cbor_uint(&mut out, 5);
            cbor_bytes(&mut out, &part.key_commitment);
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, EntryError> {
        let [
            version,
            entry_type,
            origin,
            producer,
            seq,
            time,
            profile,
            tag,
            parts,
        ] = fields(decode(bytes)?)?;
        if as_u64(&version)? != VERSION || as_u64(&entry_type)? != ACTIVITY {
            return Err(EntryError::Malformed("entry version or type"));
        }
        let parts = map(parts)?
            .into_iter()
            .map(|(kind, part)| {
                let [tdf, ciphertext, policy, plaintext, key] = fields(part)?;
                let part = PartRef {
                    tdf_hash: hash(tdf)?,
                    ciphertext_hash: hash(ciphertext)?,
                    policy_hash: hash(policy)?,
                    plaintext_commitment: hash(plaintext)?,
                    key_commitment: hash(key)?,
                };
                Ok((PartKind::from_value(&kind)?, part))
            })
            .collect::<Result<_, EntryError>>()?;
        let envelope = Self {
            log_origin: text(origin)?,
            producer_id: text(producer)?,
            producer_seq: as_u64(&seq)?,
            time_bucket: as_u64(&time)?,
            profile_id: text(profile)?,
            owner_tag: hash(tag)?,
            parts,
        };
        canonical(envelope.encode() == bytes, envelope)
    }
}

/// A log entry: the signed envelope and its encrypted parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub envelope_bytes: Vec<u8>,
    pub signature: Vec<u8>,
    /// Complete TDF-CBOR documents.
    pub parts: BTreeMap<PartKind, Vec<u8>>,
}

impl Entry {
    /// Signs an envelope with the producer's key.
    ///
    /// # Errors
    ///
    /// Returns an error if the encoded entry is over [`MAX_ENTRY_LEN`] or signing fails.
    pub fn sign(
        envelope: &Envelope,
        parts: BTreeMap<PartKind, Vec<u8>>,
        key: &SigningKey<MlDsa87>,
    ) -> Result<Self, EntryError> {
        let envelope_bytes = envelope.encode();
        let signature = note::sign(key, &envelope_bytes, ENVELOPE_CONTEXT)?;
        let entry = Self {
            envelope_bytes,
            signature,
            parts,
        };
        if entry.encoded_len() > MAX_ENTRY_LEN {
            return Err(EntryError::TooLarge);
        }
        Ok(entry)
    }

    fn encoded_len(&self) -> usize {
        let mut len = 1 // 3-element array head (0x83)
            + cbor_head_len(self.envelope_bytes.len() as u64)
            + self.envelope_bytes.len()
            + cbor_head_len(self.signature.len() as u64)
            + self.signature.len()
            + cbor_head_len(self.parts.len() as u64);
        for (kind, part) in &self.parts {
            len += cbor_head_len(*kind as u64) + cbor_head_len(part.len() as u64) + part.len();
        }
        len
    }

    /// The bytes that the log hashes: the encoded entry up to its parts. The envelope holds the
    /// parts' hashes.
    #[must_use]
    pub fn leaf(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        cbor_head(&mut out, 4, 3);
        cbor_bytes(&mut out, &self.envelope_bytes);
        cbor_bytes(&mut out, &self.signature);
        out
    }

    /// Encodes the entry as it's stored in the log.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.leaf();
        cbor_head(&mut out, 5, self.parts.len() as u64);
        for (kind, part) in &self.parts {
            cbor_uint(&mut out, *kind as u64);
            cbor_bytes(&mut out, part);
        }
        out
    }

    /// Decodes an entry. This doesn't check its signature or parts.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes aren't the one valid encoding of an entry.
    pub fn decode(bytes: &[u8]) -> Result<Self, EntryError> {
        let array = decode(bytes)?.into_array().ok();
        let Some(Ok([envelope, signature, parts])) = array.map(<[Value; 3]>::try_from) else {
            return Err(EntryError::Malformed("entry"));
        };
        let parts = map(parts)?
            .into_iter()
            .map(|(kind, part)| Ok((PartKind::from_value(&kind)?, bytes_of(part)?)))
            .collect::<Result<_, EntryError>>()?;
        let entry = Self {
            envelope_bytes: bytes_of(envelope)?,
            signature: bytes_of(signature)?,
            parts,
        };
        canonical(entry.encode() == bytes, entry)
    }

    /// Decodes the envelope without checking its signature.
    ///
    /// # Errors
    ///
    /// Returns an error if the envelope isn't validly encoded.
    pub fn envelope(&self) -> Result<Envelope, EntryError> {
        Envelope::decode(&self.envelope_bytes)
    }

    /// Checks the producer's signature, the log origin and every part.
    ///
    /// # Errors
    ///
    /// Returns an error naming the first check that failed.
    pub fn verify(
        &self,
        origin: &str,
        key: &VerifyingKey<MlDsa87>,
    ) -> Result<Envelope, EntryError> {
        if !note::verify(key, &self.envelope_bytes, ENVELOPE_CONTEXT, &self.signature) {
            return Err(EntryError::BadSignature);
        }
        let envelope = self.envelope()?;
        self.verify_envelope(origin, envelope)
    }

    /// Decodes the envelope once, looks up the producer's key via `key_for`, and checks the
    /// signature, log origin and every part.
    ///
    /// Returns `Ok(None)` if `key_for` returns `None` (unknown producer).
    ///
    /// # Errors
    ///
    /// Returns an error if the envelope is malformed, the signature is invalid, the origin
    /// doesn't match, or any part doesn't match the envelope.
    pub fn verify_with<K: Borrow<VerifyingKey<MlDsa87>>>(
        &self,
        origin: &str,
        key_for: impl FnOnce(&str) -> Option<K>,
    ) -> Result<Option<Envelope>, EntryError> {
        let envelope = self.envelope()?;
        let Some(key) = key_for(&envelope.producer_id) else {
            return Ok(None);
        };
        if !note::verify(
            key.borrow(),
            &self.envelope_bytes,
            ENVELOPE_CONTEXT,
            &self.signature,
        ) {
            return Err(EntryError::BadSignature);
        }
        self.verify_envelope(origin, envelope).map(Some)
    }

    fn verify_envelope(&self, origin: &str, envelope: Envelope) -> Result<Envelope, EntryError> {
        if envelope.log_origin != origin {
            return Err(EntryError::WrongOrigin);
        }
        if !envelope.time_bucket.is_multiple_of(3600) {
            return Err(EntryError::Malformed("time bucket"));
        }
        self.check_all_parts(&envelope)?;
        Ok(envelope)
    }

    /// Checks that the entry has every part its envelope lists, and that they match it.
    ///
    /// # Errors
    ///
    /// Returns an error if a part is missing, changed or not in the envelope.
    pub fn check_complete(&self) -> Result<(), EntryError> {
        self.check_all_parts(&self.envelope()?)
    }

    /// Checks that the entry belongs to `origin`, has every part its envelope lists, and that they
    /// match it.
    ///
    /// # Errors
    ///
    /// Returns an error if the envelope is malformed, belongs to another log, or a part is
    /// missing, changed or not in the envelope.
    pub fn check_complete_for(&self, origin: &str) -> Result<(), EntryError> {
        let envelope = self.envelope()?;
        if envelope.log_origin != origin {
            return Err(EntryError::WrongOrigin);
        }
        self.check_all_parts(&envelope)
    }

    fn check_all_parts(&self, envelope: &Envelope) -> Result<(), EntryError> {
        let mut listed = envelope.parts.keys();
        if let Some(missing) = listed.find(|kind| !self.parts.contains_key(kind)) {
            return Err(EntryError::PartMismatch(*missing));
        }
        self.check_parts(envelope)
    }

    /// Checks the parts that are present. Readers only get the ones they may see.
    pub(crate) fn check_parts(&self, envelope: &Envelope) -> Result<(), EntryError> {
        for (kind, part) in &self.parts {
            let actual = tdf::digests(part)?;
            let matches = envelope.parts.get(kind).is_some_and(|expected| {
                actual.tdf == expected.tdf_hash
                    && actual.ciphertext == expected.ciphertext_hash
                    && actual.policy == expected.policy_hash
            });
            if !matches {
                return Err(EntryError::PartMismatch(*kind));
            }
        }
        Ok(())
    }
}

fn cbor_head_len(val: u64) -> usize {
    if val < 24 {
        1
    } else if val <= u64::from(u8::MAX) {
        2
    } else if val <= u64::from(u16::MAX) {
        3
    } else if val <= u64::from(u32::MAX) {
        5
    } else {
        9
    }
}

fn cbor_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if let Ok(v) = u8::try_from(val) {
        out.push(prefix | 24);
        out.push(v);
    } else if let Ok(v) = u16::try_from(val) {
        out.push(prefix | 25);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(val) {
        out.push(prefix | 26);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_uint(out: &mut Vec<u8>, val: u64) {
    cbor_head(out, 0, val);
}

fn cbor_bytes(out: &mut Vec<u8>, data: &[u8]) {
    cbor_head(out, 2, data.len() as u64);
    out.extend_from_slice(data);
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

fn decode(bytes: &[u8]) -> Result<Value, EntryError> {
    ciborium::from_reader(bytes).map_err(|_| EntryError::Malformed("CBOR"))
}

/// Accepts a decoded value only if encoding it again gave the same bytes.
fn canonical<T>(is_canonical: bool, value: T) -> Result<T, EntryError> {
    is_canonical
        .then_some(value)
        .ok_or(EntryError::Malformed("encoding: not canonical"))
}

/// The inverse of a map with keys 1, 2, 3, …
fn fields<const N: usize>(value: Value) -> Result<[Value; N], EntryError> {
    let values: Vec<Value> = map(value)?.into_iter().map(|(_, v)| v).collect();
    values
        .try_into()
        .map_err(|_| EntryError::Malformed("number of fields"))
}

fn map(value: Value) -> Result<Vec<(Value, Value)>, EntryError> {
    value.into_map().map_err(|_| EntryError::Malformed("map"))
}

fn bytes_of(value: Value) -> Result<Vec<u8>, EntryError> {
    value
        .into_bytes()
        .map_err(|_| EntryError::Malformed("byte string"))
}

fn hash(value: Value) -> Result<[u8; 48], EntryError> {
    bytes_of(value)?
        .try_into()
        .map_err(|_| EntryError::Malformed("hash length"))
}

fn text(value: Value) -> Result<String, EntryError> {
    value.into_text().map_err(|_| EntryError::Malformed("text"))
}

fn as_u64(value: &Value) -> Result<u64, EntryError> {
    value
        .as_integer()
        .and_then(|i| u64::try_from(i).ok())
        .ok_or(EntryError::Malformed("unsigned integer"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tdf;
    use ciborium::Value;
    use ml_dsa::{Keypair, MlDsa87, SigningKey, VerifyingKey};
    use std::collections::BTreeMap;

    const ORIGIN: &str = "activity.arkavo.net/test";

    fn signing_key() -> SigningKey<MlDsa87> {
        SigningKey::from_seed(&[1; 32].into())
    }

    fn key() -> VerifyingKey<MlDsa87> {
        signing_key().verifying_key()
    }

    fn map(fields: Vec<(u64, Value)>) -> Value {
        Value::Map(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// A TDF-CBOR document laid out like the example in draft-00 §6.1.
    fn tdf_value(len: usize, is_encrypted: bool) -> Value {
        let key_access = map(vec![
            (1, 0.into()),
            (2, "https://kas.example.com/api/kas".into()),
            (3, 0.into()),
            (4, vec![0x33; 60].into()),
            (5, map(vec![(1, 1.into()), (2, vec![0x30; 48].into())])),
        ]);
        let encryption = map(vec![
            (1, 0.into()),
            (2, Value::Array(vec![key_access])),
            (3, map(vec![(1, 0.into()), (2, vec![0; 12].into())])),
            (
                4,
                map(vec![
                    (1, map(vec![(1, 1.into()), (2, vec![0x66; 48].into())])),
                    (2, 3.into()),
                ]),
            ),
            (
                5,
                br#"{"uuid":"1","body":{"dataAttributes":[],"dissem":[]}}"#
                    .to_vec()
                    .into(),
            ),
        ]);
        let payload = map(vec![
            (1, 0.into()),
            (2, 0.into()),
            (4, is_encrypted.into()),
            (6, vec![0x9c; len].into()),
        ]);
        map(vec![
            (1, "cbor".into()),
            (2, Value::Array(vec![1.into(), 0.into(), 0.into()])),
            (4, map(vec![(1, encryption)])),
            (5, payload),
        ])
    }

    fn to_bytes(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).unwrap();
        out
    }

    fn try_entry(core: usize, identity: usize) -> Result<Entry, EntryError> {
        let parts = BTreeMap::from([
            (PartKind::Core, to_bytes(&tdf_value(core, true))),
            (PartKind::Identity, to_bytes(&tdf_value(identity, true))),
        ]);
        let refs = parts
            .iter()
            .map(|(kind, part)| {
                let d = tdf::digests(part).unwrap();
                let part_ref = PartRef {
                    tdf_hash: d.tdf,
                    ciphertext_hash: d.ciphertext,
                    policy_hash: d.policy,
                    plaintext_commitment: [2; 48],
                    key_commitment: [3; 48],
                };
                (*kind, part_ref)
            })
            .collect();
        let envelope = Envelope {
            log_origin: ORIGIN.into(),
            producer_id: "kas.example.com".into(),
            producer_seq: 0,
            time_bucket: 1_796_400_000,
            profile_id: "streaming".into(),
            owner_tag: [4; 48],
            parts: refs,
        };
        Entry::sign(&envelope, parts, &signing_key())
    }

    fn entry(core: usize, identity: usize) -> Entry {
        try_entry(core, identity).unwrap()
    }

    #[test]
    fn round_trips_and_verifies() {
        let e = entry(1000, 1000);
        let d = Entry::decode(&e.encode()).unwrap();
        assert_eq!(d.verify(ORIGIN, &key()).unwrap().producer_seq, 0);
        assert!(d.verify("other.example", &key()).is_err());
        assert!(d.check_complete_for(ORIGIN).is_ok());
        assert!(matches!(
            d.check_complete_for("other.example"),
            Err(EntryError::WrongOrigin)
        ));
    }

    #[test]
    fn leaf_covers_the_signature_but_not_the_parts() {
        let full = entry(10, 10);
        assert!(full.encode().starts_with(&full.leaf()));
        let mut without_part = full.clone();
        without_part.parts.remove(&PartKind::Identity);
        assert_eq!(without_part.leaf(), full.leaf());
        let mut resigned = full.clone();
        resigned.signature[0] ^= 1;
        assert_ne!(resigned.leaf(), full.leaf());
    }

    #[test]
    fn rejects_bad_signature() {
        let mut e = entry(10, 10);
        e.signature[0] ^= 1;
        assert!(matches!(
            e.verify(ORIGIN, &key()),
            Err(EntryError::BadSignature)
        ));
    }

    #[test]
    fn rejects_altered_part_missing_part_and_unencrypted_tdf() {
        let mut e = entry(1000, 1000);
        *e.parts
            .get_mut(&PartKind::Core)
            .unwrap()
            .last_mut()
            .unwrap() ^= 1;
        assert!(matches!(
            e.verify(ORIGIN, &key()),
            Err(EntryError::PartMismatch(PartKind::Core))
        ));
        let mut e = entry(1000, 1000);
        e.parts.remove(&PartKind::Identity);
        assert!(matches!(
            e.verify(ORIGIN, &key()),
            Err(EntryError::PartMismatch(PartKind::Identity))
        ));
        assert!(tdf::digests(&to_bytes(&tdf_value(10, false))).is_err());
    }

    #[test]
    fn accepts_self_described_tdf() {
        let tagged = Value::Tag(55799, Box::new(tdf_value(10, true)));
        let plain = tdf::digests(&to_bytes(&tdf_value(10, true))).unwrap();
        let digests = tdf::digests(&to_bytes(&tagged)).unwrap();
        assert_eq!(digests.ciphertext, plain.ciphertext);
        assert_ne!(digests.tdf, plain.tdf);
    }

    #[test]
    fn rejects_tdf_with_duplicate_keys() {
        // Readers could disagree about which policy or payload applies.
        let mut fields = tdf_value(10, true).into_map().unwrap();
        fields.push(fields[3].clone());
        assert!(tdf::digests(&to_bytes(&Value::Map(fields))).is_err());
    }

    #[test]
    fn rejects_tdf_with_trailing_bytes() {
        let mut bytes = to_bytes(&tdf_value(10, true));
        bytes.push(0);
        assert!(tdf::digests(&bytes).is_err());
        assert!(tdf::policy(&bytes).is_none());
    }

    #[test]
    fn rejects_non_canonical_bytes() {
        let mut trailing = entry(10, 10).encode();
        trailing.push(0);
        assert!(Entry::decode(&trailing).is_err());
        // Array header 0x83 rewritten in the longer form 0x98 0x03.
        let long = [&[0x98, 0x03][..], &entry(10, 10).encode()[1..]].concat();
        assert!(Entry::decode(&long).is_err());
    }

    #[test]
    fn rejects_entries_over_the_size_limit() {
        entry(30_000, 20_000).verify(ORIGIN, &key()).unwrap();
        assert!(matches!(
            try_entry(60_000, 3_000),
            Err(EntryError::TooLarge)
        ));
    }

    #[test]
    fn matches_published_vector() {
        let hex = include_str!("../testdata/entry-v1.hex").trim();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let e = Entry::decode(&bytes).unwrap();
        assert_eq!(e.encode(), bytes);
        e.verify(ORIGIN, &key()).unwrap();
        let leaf: String = tlog_core::record_hash(&e.leaf())
            .0
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            leaf,
            "4ec7156b7cd2cdcc8a191f6f6af2b2ff16ccd65ed7bd81c6e451f1343822dac188e7e050f02a98d37d1d2dd3504afbe4"
        );
    }
}
