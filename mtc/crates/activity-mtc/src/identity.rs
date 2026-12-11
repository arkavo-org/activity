//! Configurable CA and mirror cryptographic identity (Trust Anchor IDs,
//! log origin, cosigner names, and public route prefixes).
//!
//! All runtime identifiers derive from a validated [`MirrorIdentity`] so no
//! hardcoded IANA documentation PEN (`32473`) leaks into production
//! deployments.

use signed_note::KeyName;

/// IANA Private Enterprise Number reserved for documentation (RFC 5612).
pub const DOCUMENTATION_PEN: &str = "32473";

/// Development/test default CA Trust Anchor ID (documentation PEN).
pub const DEFAULT_CA_TRUST_ANCHOR_ID: &str = "32473.1001";

/// Development/test default mirror Trust Anchor ID (documentation PEN).
pub const DEFAULT_MIRROR_TRUST_ANCHOR_ID: &str = "32473.1002";

/// Default issuance log number.
pub const DEFAULT_LOG_NUMBER: u16 = 1;

/// Maximum binary `RELATIVE-OID` length in bytes per `draft-ietf-tls-trust-anchor-ids-08` §4.
pub const MAX_TRUST_ANCHOR_LEN: usize = 32;

/// Why a [`MirrorIdentity`] configuration was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// CA or mirror Trust Anchor ID is not a valid canonical `RELATIVE-OID` (`<= 32` binary bytes).
    #[error("invalid {role} trust anchor id: must be a valid RELATIVE-OID (<= 32 bytes binary)")]
    InvalidTrustAnchorId {
        /// Which identity failed (`"ca"` or `"mirror"`).
        role: &'static str,
    },
    /// CA and mirror Trust Anchor IDs must be distinct.
    #[error("CA and mirror trust anchor IDs must be distinct")]
    DuplicateTrustAnchorId,
    /// CA and mirror Trust Anchor IDs must not overlap as OID prefixes.
    #[error("CA and mirror trust anchor IDs must not overlap as OID prefixes")]
    OverlappingTrustAnchorId,
    /// Issuance log number must be `>= 1`.
    #[error("log number {0} must be at least 1")]
    InvalidLogNumber(u16),
    /// Derived signed-note cosigner name or log origin is invalid.
    #[error("derived signed-note name or log origin is invalid")]
    InvalidDerivedName,
    /// Documentation PEN `32473.*` is refused outside `--dev-mode` without explicit opt-in.
    #[error(
        "documentation PEN 32473 is refused outside --dev-mode without --allow-documentation-pen"
    )]
    DocumentationPenDisallowed,
}

/// Validated binary Trust Anchor Identifier (`RELATIVE-OID` relative to `1.3.6.1.4.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchorId {
    ber: Vec<u8>,
    dotted: String,
}

impl TrustAnchorId {
    /// Parses a canonical dotted `RELATIVE-OID` (e.g. `54321.1001`) and enforces
    /// the TAI-08 §4 `1..=32` binary byte limit.
    ///
    /// # Errors
    /// Fails if any arc is empty, non-numeric, has a leading zero, overflows `u64`,
    /// or encodes to more than [`MAX_TRUST_ANCHOR_LEN`] bytes.
    pub fn from_dotted(text: &str, role: &'static str) -> Result<Self, IdentityError> {
        if text.is_empty() {
            return Err(IdentityError::InvalidTrustAnchorId { role });
        }
        let mut ber = Vec::new();
        for (index, part) in text.split('.').enumerate() {
            let arc = parse_arc(part).ok_or(IdentityError::InvalidTrustAnchorId { role })?;
            if index == 0 && arc == 0 {
                // IANA Private Enterprise Number 0 is reserved.
                return Err(IdentityError::InvalidTrustAnchorId { role });
            }
            encode_arc(arc, &mut ber);
            if ber.len() > MAX_TRUST_ANCHOR_LEN {
                return Err(IdentityError::InvalidTrustAnchorId { role });
            }
        }
        if ber.is_empty() || ber.len() > MAX_TRUST_ANCHOR_LEN {
            return Err(IdentityError::InvalidTrustAnchorId { role });
        }
        Ok(Self {
            ber,
            dotted: text.to_owned(),
        })
    }

    /// Canonical base-128 `RELATIVE-OID` contents octets (X.690 §8.20).
    #[must_use]
    pub fn contents(&self) -> &[u8] {
        &self.ber
    }

    /// Canonical dotted form relative to `1.3.6.1.4.1`.
    #[must_use]
    pub fn dotted(&self) -> &str {
        &self.dotted
    }
}

/// Validated CA and mirror Trust Anchor IDs and issuance log number.
///
/// Consistently derives:
/// - CA cosigner signed-note name (`oid/1.3.6.1.4.1.<ca_id>`)
/// - Mirror cosigner signed-note name (`oid/1.3.6.1.4.1.<mirror_id>`)
/// - Log origin (`oid/1.3.6.1.4.1.<ca_id>.0.<log_number>`)
/// - Lowercase hex SHA-256 origin hash for `/mtc/<origin_hash>/*`
/// - Public CA prefix routes (`/mtc/ca/<ca_id>/<log_number>/*`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorIdentity {
    ca_trust_anchor_id: TrustAnchorId,
    mirror_trust_anchor_id: TrustAnchorId,
    log_number: u16,
    ca_cosigner_name: String,
    mirror_cosigner_name: String,
    log_origin: String,
    origin_hash: String,
}

impl MirrorIdentity {
    /// Validates and constructs a [`MirrorIdentity`].
    ///
    /// # Errors
    /// Fails closed if either Trust Anchor ID is invalid or exceeds 32 binary bytes,
    /// if CA and mirror IDs are identical or overlap as OID prefixes, if `log_number == 0`,
    /// or if any derived signed-note key name or log origin is invalid.
    pub fn new(
        ca_trust_anchor_id: &str,
        mirror_trust_anchor_id: &str,
        log_number: u16,
    ) -> Result<Self, IdentityError> {
        let ca_id = TrustAnchorId::from_dotted(ca_trust_anchor_id, "ca")?;
        let mirror_id = TrustAnchorId::from_dotted(mirror_trust_anchor_id, "mirror")?;
        if ca_id == mirror_id {
            return Err(IdentityError::DuplicateTrustAnchorId);
        }
        if is_oid_prefix(ca_id.dotted(), mirror_id.dotted())
            || is_oid_prefix(mirror_id.dotted(), ca_id.dotted())
        {
            return Err(IdentityError::OverlappingTrustAnchorId);
        }
        if log_number == 0 {
            return Err(IdentityError::InvalidLogNumber(log_number));
        }

        let ca_cosigner_name = format!("oid/1.3.6.1.4.1.{}", ca_id.dotted());
        let mirror_cosigner_name = format!("oid/1.3.6.1.4.1.{}", mirror_id.dotted());
        let log_origin = format!("oid/1.3.6.1.4.1.{}.0.{log_number}", ca_id.dotted());

        KeyName::new(ca_cosigner_name.clone()).map_err(|_| IdentityError::InvalidDerivedName)?;
        KeyName::new(mirror_cosigner_name.clone())
            .map_err(|_| IdentityError::InvalidDerivedName)?;
        if !is_valid_log_origin(&log_origin) {
            return Err(IdentityError::InvalidDerivedName);
        }

        let origin_hash = crate::origin_hash(&log_origin);
        Ok(Self {
            ca_trust_anchor_id: ca_id,
            mirror_trust_anchor_id: mirror_id,
            log_number,
            ca_cosigner_name,
            mirror_cosigner_name,
            log_origin,
            origin_hash,
        })
    }

    /// Explicit dev/test default identity (`32473.1001`, `32473.1002`, log `1`).
    #[must_use]
    pub fn documentation_default() -> Self {
        let log_origin =
            format!("oid/1.3.6.1.4.1.{DEFAULT_CA_TRUST_ANCHOR_ID}.0.{DEFAULT_LOG_NUMBER}");
        let origin_hash = crate::origin_hash(&log_origin);
        Self {
            ca_trust_anchor_id: TrustAnchorId {
                ber: vec![0x81, 0xfd, 0x59, 0x87, 0x69],
                dotted: DEFAULT_CA_TRUST_ANCHOR_ID.to_owned(),
            },
            mirror_trust_anchor_id: TrustAnchorId {
                ber: vec![0x81, 0xfd, 0x59, 0x87, 0x6a],
                dotted: DEFAULT_MIRROR_TRUST_ANCHOR_ID.to_owned(),
            },
            log_number: DEFAULT_LOG_NUMBER,
            ca_cosigner_name: format!("oid/1.3.6.1.4.1.{DEFAULT_CA_TRUST_ANCHOR_ID}"),
            mirror_cosigner_name: format!("oid/1.3.6.1.4.1.{DEFAULT_MIRROR_TRUST_ANCHOR_ID}"),
            log_origin,
            origin_hash,
        }
    }

    /// Validated CA Trust Anchor ID.
    #[must_use]
    pub const fn ca_trust_anchor_id(&self) -> &TrustAnchorId {
        &self.ca_trust_anchor_id
    }

    /// Validated mirror Trust Anchor ID.
    #[must_use]
    pub const fn mirror_trust_anchor_id(&self) -> &TrustAnchorId {
        &self.mirror_trust_anchor_id
    }

    /// Canonical dotted CA Trust Anchor ID (e.g. `54321.1001`).
    #[must_use]
    pub fn ca_id_dotted(&self) -> &str {
        self.ca_trust_anchor_id.dotted()
    }

    /// Canonical dotted mirror Trust Anchor ID (e.g. `54321.1002`).
    #[must_use]
    pub fn mirror_id_dotted(&self) -> &str {
        self.mirror_trust_anchor_id.dotted()
    }

    /// Configured issuance log number (`>= 1`).
    #[must_use]
    pub const fn log_number(&self) -> u16 {
        self.log_number
    }

    /// Derived CA cosigner signed-note key name (`oid/1.3.6.1.4.1.<ca_id>`).
    #[must_use]
    pub fn ca_cosigner_name(&self) -> &str {
        &self.ca_cosigner_name
    }

    /// Derived mirror cosigner signed-note key name (`oid/1.3.6.1.4.1.<mirror_id>`).
    #[must_use]
    pub fn mirror_cosigner_name(&self) -> &str {
        &self.mirror_cosigner_name
    }

    /// Derived log origin (`oid/1.3.6.1.4.1.<ca_id>.0.<log_number>`).
    #[must_use]
    pub fn log_origin(&self) -> &str {
        &self.log_origin
    }

    /// Lowercase hex SHA-256 of [`Self::log_origin`].
    #[must_use]
    pub fn origin_hash(&self) -> &str {
        &self.origin_hash
    }

    /// Canonical public CA log route prefix (`/mtc/ca/<ca_id>/<log_number>`).
    #[must_use]
    pub fn ca_log_prefix(&self) -> String {
        format!("/mtc/ca/{}/{}", self.ca_id_dotted(), self.log_number)
    }

    /// Canonical public CA checkpoint route (`/mtc/ca/<ca_id>/<log_number>/checkpoint`).
    #[must_use]
    pub fn ca_checkpoint_path(&self) -> String {
        format!("{}/checkpoint", self.ca_log_prefix())
    }

    /// Canonical public CA landmarks route (`/mtc/ca/<ca_id>/<log_number>/landmarks`).
    #[must_use]
    pub fn ca_landmarks_path(&self) -> String {
        format!("{}/landmarks", self.ca_log_prefix())
    }

    /// Canonical public monitoring prefix (`/mtc/<origin_hash>`).
    #[must_use]
    pub fn origin_log_prefix(&self) -> String {
        format!("/mtc/{}", self.origin_hash)
    }

    /// Returns `true` if either CA or mirror Trust Anchor ID uses IANA
    /// documentation PEN `32473`.
    #[must_use]
    pub fn uses_documentation_pen(&self) -> bool {
        is_documentation_pen(self.ca_id_dotted()) || is_documentation_pen(self.mirror_id_dotted())
    }

    /// Enforces that documentation PEN `32473.*` is refused outside `--dev-mode`
    /// unless `--allow-documentation-pen` is explicitly enabled.
    ///
    /// # Errors
    /// Returns [`IdentityError::DocumentationPenDisallowed`] if either ID uses
    /// PEN `32473` when `!dev_mode && !allow_documentation_pen`.
    pub fn validate_pen_policy(
        &self,
        dev_mode: bool,
        allow_documentation_pen: bool,
    ) -> Result<(), IdentityError> {
        if !dev_mode && self.uses_documentation_pen() && !allow_documentation_pen {
            return Err(IdentityError::DocumentationPenDisallowed);
        }
        Ok(())
    }
}

fn parse_arc(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

fn encode_arc(arc: u64, ber: &mut Vec<u8>) {
    for j in (0u32..=9).rev() {
        let group = arc >> (j * 7);
        if group != 0 || j == 0 {
            let mut byte = (group & 0x7f) as u8;
            if j != 0 {
                byte |= 0x80;
            }
            ber.push(byte);
        }
    }
}

fn is_documentation_pen(dotted: &str) -> bool {
    dotted == DOCUMENTATION_PEN || dotted.starts_with("32473.")
}

fn is_oid_prefix(parent: &str, child: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('.'))
}

pub(crate) fn is_valid_log_origin(origin: &str) -> bool {
    (1..=255).contains(&origin.len())
        && origin
            .bytes()
            .all(|byte| byte > 0x20 && byte < 0x7f && byte != b'+')
}
