//! Key material: the mirror's ML-DSA-44 cosigner, the CA's ML-DSA-44
//! verifier and the key that seals `add-entries` tickets.
//!
//! Both cosigners use pure ML-DSA-44 `subtree/v1` (c2sp.org/tlog-cosignature).
//! There is no Ed25519 or other fallback.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ml_dsa::{B32, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, VerifyingKey};
use sha2::{Digest as _, Sha256};
use signed_note::{KeyName, NoteError, NoteVerifier as _, SignatureType, VerifierList};
use tlog_cosignature::subtree_v1::{SubtreeV1CheckpointSigner, SubtreeV1NoteVerifier};
use tlog_mirror::TicketSealer;

use crate::{CA_COSIGNER_NAME, MIRROR_COSIGNER_NAME};

/// Length of a raw ML-DSA-44 public key (FIPS 204).
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;

/// Domain separator for the ticket key derived from the mirror seed.
const TICKET_KEY_LABEL: &[u8] = b"arkavo activity-mtc add-entries ticket key v1\0";

/// Key material could not be used.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The CA public key is not a raw 1312-byte ML-DSA-44 key.
    #[error("the CA public key must be a raw {ML_DSA_44_PUBLIC_KEY_LEN}-byte ML-DSA-44 key")]
    CaPublicKey,
    /// A cosigner name was rejected by signed-note.
    #[error("key name: {0}")]
    Name(#[from] NoteError),
}

/// The keys the mirror signs and verifies with.
pub struct Keys {
    mirror: SubtreeV1CheckpointSigner,
    mirror_verifier: SubtreeV1NoteVerifier,
    mirror_public: Vec<u8>,
    ca_verifier: SubtreeV1NoteVerifier,
    tickets: TicketSealer,
}

impl Keys {
    /// Builds the keys from the mirror's 32-byte ML-DSA-44 seed (FIPS 204
    /// `ξ`) and the CA cosigner's raw ML-DSA-44 public key.
    ///
    /// The ticket key is derived from the seed with SHA-256 under a fixed
    /// label, so tickets stay valid across restarts.
    ///
    /// # Errors
    ///
    /// Fails if the CA key is not 1312 bytes.
    pub fn new(mirror_seed: &[u8; 32], ca_public: &[u8]) -> Result<Self, KeyError> {
        let signing = ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from(*mirror_seed));
        let mirror_name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned())?;
        let verifying = signing.verifying_key();
        let mirror_public = verifying.encode().to_vec();
        let mirror_verifier = SubtreeV1NoteVerifier::new(mirror_name.clone(), verifying);
        let mirror = SubtreeV1CheckpointSigner::new(mirror_name, signing);

        let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(ca_public)
            .map_err(|_| KeyError::CaPublicKey)?;
        let ca_verifier = SubtreeV1NoteVerifier::new(
            KeyName::new(CA_COSIGNER_NAME.to_owned())?,
            VerifyingKey::decode(&encoded),
        );

        let ticket_key: [u8; 32] = Sha256::new()
            .chain_update(TICKET_KEY_LABEL)
            .chain_update(mirror_seed)
            .finalize()
            .into();
        Ok(Self {
            mirror,
            mirror_verifier,
            mirror_public,
            ca_verifier,
            tickets: TicketSealer::new(&ticket_key),
        })
    }

    /// The mirror's cosigner.
    #[must_use]
    pub fn mirror(&self) -> &SubtreeV1CheckpointSigner {
        &self.mirror
    }

    /// A verifier list holding only the CA cosigner.
    #[must_use]
    pub fn ca_verifiers(&self) -> VerifierList {
        VerifierList::new(vec![Box::new(self.ca_verifier.clone())])
    }

    /// A verifier list holding only the mirror cosigner.
    #[must_use]
    pub fn mirror_verifiers(&self) -> VerifierList {
        VerifierList::new(vec![Box::new(self.mirror_verifier.clone())])
    }

    /// The sealer for `add-entries` tickets.
    #[must_use]
    pub fn tickets(&self) -> &TicketSealer {
        &self.tickets
    }

    /// The mirror's signed-note verifier key,
    /// `<name>+<key id>+<base64(0x06 || public key)>`.
    #[must_use]
    pub fn mirror_vkey(&self) -> String {
        let mut material = vec![SignatureType::MlDsa44 as u8];
        material.extend_from_slice(&self.mirror_public);
        format!(
            "{}+{:08x}+{}",
            self.mirror_verifier.name(),
            self.mirror_verifier.key_id(),
            STANDARD.encode(material)
        )
    }
}
