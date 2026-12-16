//! Authenticated `c2sp.org/mtc-tlog@v0.2.0` `/landmarks` verification, parsing,
//! and anti-equivocation transition validation.
//!
//! Matches `arkavo-org/certificate-authority` (`crates/ca-api/src/landmarks.rs`
//! and `crates/mtc/src/landmarks.rs`) wire-for-wire:
//! - Tagged `COSE_Sign1` (CBOR tag 18) with strict protected headers:
//!   `alg = ML-DSA-87 (-50)`, `kid = log_operator.key_id()` (UTF-8),
//!   `content_type = "text/plain"`.
//! - Unprotected headers, detached payloads, and non-canonical CBOR are rejected.
//! - External AAD is `b"arkavo-mtc-landmarks-v1\n" || configured log_origin`.
//! - Attached payload is the exact LF-terminated `c2sp.org/mtc-tlog@v0.2.0`
//!   document bytes.

use std::fmt::Write as _;

use coset::{
    CoseSign1, CoseSign1Builder, HeaderBuilder, RegisteredLabel, RegisteredLabelWithPrivate,
    TaggedCborSerializable, iana,
};

use crate::identity::is_valid_log_origin;
use crate::keys::{MlDsaKey, MlDsaLevel, MlDsaPublicKey};

/// Protected `content_type` header for signed `/landmarks` envelopes.
pub const LANDMARKS_COSE_CONTENT_TYPE: &str = "text/plain";

/// HTTP media type sent by `arkavo-ca` for `POST /mtc/mirror/landmarks`.
pub const COSE_SIGN1_MEDIA_TYPE: &str = "application/cose; cose-type=\"cose-sign1\"";

/// Domain-separation prefix for `/landmarks` `COSE_Sign1` external AAD.
pub const LANDMARKS_AAD_PREFIX: &[u8] = b"arkavo-mtc-landmarks-v1\n";

/// Maximum accepted byte length of a `COSE_Sign1`-wrapped `/landmarks` upload.
pub const MAX_LANDMARKS_COSE_BYTES: usize = 256 * 1024;

/// Maximum accepted byte length of a decoded `mtc-tlog@v0.2.0` `/landmarks` document.
pub const MAX_LANDMARKS_DOC_BYTES: usize = 128 * 1024;

/// Maximum number of landmark lines in a `/landmarks` document.
pub const MAX_LANDMARKS_LINES: usize = 4096;

/// Maximum `latest_landmark` and `tree_size` (`2^48 - 1`, `mtc-tlog@v0.2.0`).
pub const MAX_LANDMARK_VALUE: u64 = (1u64 << 48) - 1;

/// Why a signed `/landmarks` `COSE_Sign1` envelope failed verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LandmarksCoseError {
    /// Payload exceeds [`MAX_LANDMARKS_COSE_BYTES`].
    #[error("landmarks COSE envelope exceeds maximum size")]
    TooLarge,
    /// Malformed CBOR/COSE structure, unexpected header, detached payload, or non-canonical encoding.
    #[error("malformed landmarks COSE envelope: {0}")]
    Malformed(&'static str),
    /// Unknown key ID, wrong algorithm, non-ML-DSA-87 key, or invalid signature.
    #[error("unauthorized landmarks signature: {0}")]
    Unauthorized(&'static str),
}

/// Why an `mtc-tlog@v0.2.0` `/landmarks` document failed syntax validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LandmarksParseError {
    /// Syntax, range, encoding, or missing-expired-tail error.
    #[error("malformed mtc-tlog landmarks document: {0}")]
    Malformed(&'static str),
}

/// Why a syntactically valid `/landmarks` update was refused against mirror state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LandmarksTransitionError {
    /// `latest_landmark` is smaller than the previously accepted landmark number.
    #[error("landmarks rollback rejected")]
    Rollback,
    /// A landmark's `tree_size` exceeds the mirror's committed cosigned tree size.
    #[error("landmark tree size exceeds mirror committed tree size")]
    AheadOfCommittedTree,
    /// A landmark disagrees with previously accepted landmarks or violates monotonic history.
    #[error("landmarks equivocation rejected")]
    Equivocation,
}

/// One entry in a `c2sp.org/mtc-tlog@v0.2.0` `/landmarks` document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Landmark {
    /// Consecutive landmark number starting from `0` (implicit sentinel).
    pub number: u64,
    /// Issuance log tree size at allocation (`<= 2^48 - 1`).
    pub tree_size: u64,
    /// Expiration timestamp in Unix seconds.
    pub expiry: u64,
}

impl Landmark {
    /// Implicit landmark zero sentinel (`0 0`).
    pub const ZERO: Self = Self {
        number: 0,
        tree_size: 0,
        expiry: 0,
    };
}

/// Parsed and validated `c2sp.org/mtc-tlog@v0.2.0` `/landmarks` document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandmarkDocument {
    /// Most recent allocated landmark number (`0` when none exist yet).
    pub latest_landmark: u64,
    /// Consecutive descending landmarks starting at `latest_landmark`.
    pub entries: Vec<Landmark>,
}

impl LandmarkDocument {
    /// Empty landmark document (`0\n0 0\n`).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            latest_landmark: 0,
            entries: vec![Landmark::ZERO],
        }
    }

    /// Highest tree size referenced by this document (`0` for the empty document).
    #[must_use]
    pub fn latest_tree_size(&self) -> u64 {
        self.entries.first().map_or(0, |entry| entry.tree_size)
    }

    /// Highest expiry referenced by this document (`0` for the empty document).
    #[must_use]
    pub fn latest_expiry(&self) -> u64 {
        self.entries.first().map_or(0, |entry| entry.expiry)
    }

    /// Parses and strictly validates an incoming `mtc-tlog@v0.2.0` `/landmarks`
    /// document at Unix timestamp `now` (requiring at least one expired tail
    /// landmark with `expiry < now`).
    ///
    /// # Errors
    /// Fails closed on any grammar, canonical-integer, bound, ordering, or
    /// missing-expired-tail violation.
    pub fn parse(bytes: &[u8], now: u64) -> Result<Self, LandmarksParseError> {
        if now == 0 {
            return Err(LandmarksParseError::Malformed("clock unavailable"));
        }
        let doc = Self::parse_structure(bytes)?;
        let oldest = doc
            .entries
            .last()
            .ok_or(LandmarksParseError::Malformed("empty landmarks"))?;
        if oldest.expiry >= now {
            return Err(LandmarksParseError::Malformed(
                "missing expired tail landmark",
            ));
        }
        Ok(doc)
    }

    /// Parses and validates a previously persisted `/landmarks` document on
    /// startup reload without failing solely due to wall-clock rollback
    /// relative to an already-accepted expired tail.
    ///
    /// # Errors
    /// Fails closed on any grammar, canonical-integer, bound, or ordering error.
    pub fn parse_persisted(bytes: &[u8]) -> Result<Self, LandmarksParseError> {
        Self::parse_structure(bytes)
    }

    fn parse_structure(bytes: &[u8]) -> Result<Self, LandmarksParseError> {
        if bytes.is_empty() || bytes.len() > MAX_LANDMARKS_DOC_BYTES {
            return Err(LandmarksParseError::Malformed("document size"));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| LandmarksParseError::Malformed("utf-8"))?;
        if !text.ends_with('\n') || text.contains('\r') {
            return Err(LandmarksParseError::Malformed("line endings"));
        }
        let mut lines = text.split_terminator('\n');
        let header = lines
            .next()
            .ok_or(LandmarksParseError::Malformed("missing header"))?;
        let latest_landmark = parse_canonical_u64(header)?;
        if latest_landmark > MAX_LANDMARK_VALUE {
            return Err(LandmarksParseError::Malformed("latest landmark overflow"));
        }
        let mut entries = Vec::new();
        for (offset, line) in lines.enumerate() {
            if offset >= MAX_LANDMARKS_LINES {
                return Err(LandmarksParseError::Malformed("too many landmark lines"));
            }
            let offset_u64 = u64::try_from(offset)
                .map_err(|_| LandmarksParseError::Malformed("line index overflow"))?;
            if offset_u64 > latest_landmark {
                return Err(LandmarksParseError::Malformed(
                    "more lines than latest_landmark + 1",
                ));
            }
            let number = latest_landmark - offset_u64;
            let mut parts = line.split(' ');
            let size_str = parts
                .next()
                .ok_or(LandmarksParseError::Malformed("missing tree_size"))?;
            let expiry_str = parts
                .next()
                .ok_or(LandmarksParseError::Malformed("missing expiry"))?;
            if parts.next().is_some() {
                return Err(LandmarksParseError::Malformed("trailing field"));
            }
            let tree_size = parse_canonical_u64(size_str)?;
            let expiry = parse_canonical_u64(expiry_str)?;
            entries.push(Landmark {
                number,
                tree_size,
                expiry,
            });
        }
        let doc = Self {
            latest_landmark,
            entries,
        };
        doc.validate_structure()?;
        if doc.encode().as_bytes() != bytes {
            return Err(LandmarksParseError::Malformed("non-canonical encoding"));
        }
        Ok(doc)
    }

    fn validate_structure(&self) -> Result<(), LandmarksParseError> {
        if self.latest_landmark > MAX_LANDMARK_VALUE || self.entries.is_empty() {
            return Err(LandmarksParseError::Malformed("empty or out-of-range"));
        }
        let count_minus_one = u64::try_from(self.entries.len() - 1)
            .map_err(|_| LandmarksParseError::Malformed("count overflow"))?;
        if count_minus_one > self.latest_landmark {
            return Err(LandmarksParseError::Malformed("line count exceeds header"));
        }
        let mut prev: Option<Landmark> = None;
        for (offset, entry) in self.entries.iter().enumerate() {
            let offset_u64 = u64::try_from(offset)
                .map_err(|_| LandmarksParseError::Malformed("offset overflow"))?;
            let expected_number = self
                .latest_landmark
                .checked_sub(offset_u64)
                .ok_or(LandmarksParseError::Malformed("number underflow"))?;
            if entry.number != expected_number || entry.tree_size > MAX_LANDMARK_VALUE {
                return Err(LandmarksParseError::Malformed("entry number or size"));
            }
            if entry.number == 0 {
                if entry.tree_size != 0 || entry.expiry != 0 {
                    return Err(LandmarksParseError::Malformed("invalid landmark 0"));
                }
            } else if entry.tree_size == 0 {
                return Err(LandmarksParseError::Malformed("zero tree_size"));
            }
            if let Some(newer) = prev {
                if newer.tree_size <= entry.tree_size {
                    return Err(LandmarksParseError::Malformed(
                        "tree_size not strictly decreasing",
                    ));
                }
                if newer.expiry < entry.expiry {
                    return Err(LandmarksParseError::Malformed(
                        "expiry not weakly decreasing",
                    ));
                }
            }
            prev = Some(*entry);
        }
        Ok(())
    }

    /// Encodes the canonical LF-terminated `mtc-tlog@v0.2.0` text representation.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{}", self.latest_landmark);
        for entry in &self.entries {
            let _ = writeln!(out, "{} {}", entry.tree_size, entry.expiry);
        }
        out
    }

    /// Validates an incoming landmark document against the mirror's committed
    /// cosigned tree size and previously accepted landmark document.
    ///
    /// # Errors
    /// - [`LandmarksTransitionError::AheadOfCommittedTree`] if any landmark's
    ///   `tree_size` exceeds `committed_tree_size`.
    /// - [`LandmarksTransitionError::Rollback`] if `next.latest_landmark < prev.latest_landmark`.
    /// - [`LandmarksTransitionError::Equivocation`] if any overlapping landmark
    ///   number disagrees in `(tree_size, expiry)`, if the same `latest_landmark`
    ///   re-introduces dropped expired entries, or if a non-overlapping advance
    ///   fails strict `tree_size` / weak `expiry` monotonicity.
    pub fn check_transition(
        prev: Option<&Self>,
        next: &Self,
        committed_tree_size: u64,
    ) -> Result<(), LandmarksTransitionError> {
        if next.latest_tree_size() > committed_tree_size {
            return Err(LandmarksTransitionError::AheadOfCommittedTree);
        }
        let Some(prev) = prev else {
            return Ok(());
        };
        if next.latest_landmark < prev.latest_landmark {
            return Err(LandmarksTransitionError::Rollback);
        }
        let (Some(prev_oldest), Some(next_oldest)) = (prev.entries.last(), next.entries.last())
        else {
            return Err(LandmarksTransitionError::Equivocation);
        };
        // Pruned/expired landmarks must never be re-introduced in any later
        // document (whether `latest_landmark` stayed the same or advanced),
        // preventing tail-regrowth equivocation.
        if next_oldest.number < prev_oldest.number {
            return Err(LandmarksTransitionError::Equivocation);
        }

        // Compare every landmark number present in both documents.
        let mut had_overlap = false;
        for next_entry in &next.entries {
            if let Some(prev_entry) = prev.find(next_entry.number) {
                had_overlap = true;
                if prev_entry.tree_size != next_entry.tree_size
                    || prev_entry.expiry != next_entry.expiry
                {
                    return Err(LandmarksTransitionError::Equivocation);
                }
            }
        }

        // If `next` advanced far enough that its oldest entry is strictly newer
        // than `prev.latest_landmark`, ensure monotonic growth from `prev`'s tip.
        if !had_overlap
            && (next_oldest.number <= prev.latest_landmark
                || next_oldest.tree_size <= prev.latest_tree_size()
                || next_oldest.expiry < prev.latest_expiry())
        {
            return Err(LandmarksTransitionError::Equivocation);
        }
        Ok(())
    }

    fn find(&self, number: u64) -> Option<Landmark> {
        let offset = self.latest_landmark.checked_sub(number)?;
        let index = usize::try_from(offset).ok()?;
        self.entries.get(index).copied()
    }
}

/// Builds the domain-separated external AAD (`arkavo-mtc-landmarks-v1\n` || `log_origin`).
///
/// # Errors
/// Fails if `log_origin` is not a valid log origin.
pub fn landmarks_aad(log_origin: &str) -> Result<Vec<u8>, LandmarksCoseError> {
    if !is_valid_log_origin(log_origin) {
        return Err(LandmarksCoseError::Malformed("log origin"));
    }
    let mut aad = Vec::with_capacity(LANDMARKS_AAD_PREFIX.len() + log_origin.len());
    aad.extend_from_slice(LANDMARKS_AAD_PREFIX);
    aad.extend_from_slice(log_origin.as_bytes());
    Ok(aad)
}

/// Verifies a tagged ML-DSA-87 `COSE_Sign1` `/landmarks` envelope against
/// `expected_log_origin` and `expected_key`, returning the exact `mtc-tlog`
/// payload bytes.
///
/// # Errors
/// Fails closed on oversized input, non-ML-DSA-87 key, malformed or
/// non-canonical CBOR, unexpected headers, wrong `content_type`, unknown `kid`,
/// or invalid ML-DSA-87 signature.
pub fn verify_landmarks_cose(
    cose_bytes: &[u8],
    expected_log_origin: &str,
    expected_key: &MlDsaPublicKey,
) -> Result<Vec<u8>, LandmarksCoseError> {
    if cose_bytes.len() > MAX_LANDMARKS_COSE_BYTES {
        return Err(LandmarksCoseError::TooLarge);
    }
    if expected_key.level() != MlDsaLevel::L87 {
        return Err(LandmarksCoseError::Unauthorized(
            "log-operator key must be ML-DSA-87",
        ));
    }
    let aad = landmarks_aad(expected_log_origin)?;
    let sign1 = CoseSign1::from_tagged_slice(cose_bytes)
        .map_err(|_| LandmarksCoseError::Malformed("not a tagged COSE_Sign1"))?;
    if !sign1.unprotected.is_empty() {
        return Err(LandmarksCoseError::Malformed(
            "unprotected header not allowed",
        ));
    }
    let header = &sign1.protected.header;
    if !header.crit.is_empty()
        || !header.iv.is_empty()
        || !header.partial_iv.is_empty()
        || !header.counter_signatures.is_empty()
        || !header.rest.is_empty()
    {
        return Err(LandmarksCoseError::Malformed("unexpected protected header"));
    }
    if header.alg
        != Some(RegisteredLabelWithPrivate::Assigned(
            iana::Algorithm::ML_DSA_87,
        ))
    {
        return Err(LandmarksCoseError::Unauthorized("alg must be ML-DSA-87"));
    }
    match &header.content_type {
        Some(RegisteredLabel::Text(ct)) if ct == LANDMARKS_COSE_CONTENT_TYPE => {}
        _ => return Err(LandmarksCoseError::Malformed("content_type")),
    }
    let kid =
        std::str::from_utf8(&header.key_id).map_err(|_| LandmarksCoseError::Malformed("kid"))?;
    if kid != expected_key.key_id() {
        return Err(LandmarksCoseError::Unauthorized("unknown kid"));
    }
    let payload = sign1
        .payload
        .as_ref()
        .ok_or(LandmarksCoseError::Malformed("detached payload"))?;
    if payload.is_empty() {
        return Err(LandmarksCoseError::Malformed("empty payload"));
    }
    let canonical = CoseSign1Builder::new()
        .protected(header.clone())
        .payload(payload.clone())
        .signature(sign1.signature.clone())
        .build()
        .to_tagged_vec()
        .map_err(|_| LandmarksCoseError::Malformed("cbor"))?;
    if canonical.as_slice() != cose_bytes {
        return Err(LandmarksCoseError::Malformed("non-canonical cbor"));
    }
    sign1
        .verify_signature(&aad, |sig, tbs| {
            if sig.len() != MlDsaLevel::L87.signature_len() {
                return Err(LandmarksCoseError::Unauthorized("signature length"));
            }
            expected_key
                .verify(tbs, sig)
                .map_err(|_| LandmarksCoseError::Unauthorized("signature verification failed"))
        })
        .map_err(|_| LandmarksCoseError::Unauthorized("signature verification failed"))?;
    Ok(payload.clone())
}

/// Returns the document in a stored envelope without checking its signature, so a new
/// document can still be compared with it. Never serve the result.
pub(crate) fn unverified_payload(cose_bytes: &[u8]) -> Option<Vec<u8>> {
    CoseSign1::from_tagged_slice(cose_bytes).ok()?.payload
}

/// Signs exact `mtc-tlog@v0.2.0` `/landmarks` bytes into a tagged ML-DSA-87
/// `COSE_Sign1` envelope matching `arkavo-ca`'s wire format.
///
/// # Errors
/// Fails if `key` is not ML-DSA-87, `log_origin` or `mtc_tlog_bytes` is invalid,
/// or signing/encoding fails.
pub fn sign_landmarks_cose(
    key: &MlDsaKey,
    log_origin: &str,
    mtc_tlog_bytes: &[u8],
) -> Result<Vec<u8>, LandmarksCoseError> {
    if key.level() != MlDsaLevel::L87 {
        return Err(LandmarksCoseError::Unauthorized(
            "log-operator key must be ML-DSA-87",
        ));
    }
    if mtc_tlog_bytes.is_empty() || mtc_tlog_bytes.len() > MAX_LANDMARKS_DOC_BYTES {
        return Err(LandmarksCoseError::Malformed("landmarks payload"));
    }
    let aad = landmarks_aad(log_origin)?;
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ML_DSA_87)
        .key_id(key.public_key().key_id().into_bytes())
        .content_type(LANDMARKS_COSE_CONTENT_TYPE.to_owned())
        .build();
    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(mtc_tlog_bytes.to_vec())
        .try_create_signature(&aad, |tbs| {
            let sig = key
                .sign(tbs)
                .map_err(|_| LandmarksCoseError::Unauthorized("signing failed"))?;
            if sig.len() != MlDsaLevel::L87.signature_len() {
                return Err(LandmarksCoseError::Unauthorized("signature length"));
            }
            Ok(sig)
        })?
        .build();
    let encoded = sign1
        .to_tagged_vec()
        .map_err(|_| LandmarksCoseError::Malformed("cbor"))?;
    if encoded.len() > MAX_LANDMARKS_COSE_BYTES {
        return Err(LandmarksCoseError::TooLarge);
    }
    Ok(encoded)
}

fn parse_canonical_u64(text: &str) -> Result<u64, LandmarksParseError> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(LandmarksParseError::Malformed("non-canonical integer"));
    }
    text.parse()
        .map_err(|_| LandmarksParseError::Malformed("integer overflow"))
}
