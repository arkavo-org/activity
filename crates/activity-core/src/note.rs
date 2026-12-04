//! ML-DSA-87 signatures for C2SP signed notes and checkpoints.
//!
//! C2SP assigns no signature type to ML-DSA-87, so this uses the `0xff` escape followed by a
//! long identifier, and derives key IDs with SHA-384 instead of SHA-256.

use base64::{Engine, prelude::BASE64_STANDARD};
use getrandom::SysRng;
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa87, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha384};
use signed_note::{KeyName, Note, NoteError, NoteSigner, NoteVerifier, VerifierList};
use tlog_checkpoint::{CheckpointError, CheckpointText, open_checkpoint};

const SIGNATURE_TYPE: &[u8] = b"\xffactivity.arkavo.net/ml-dsa-87-sha384/v1";
const CHECKPOINT_CONTEXT: &[u8] = b"activity.arkavo.net/checkpoint/v1";

/// Signs with ML-DSA-87 in its hedged (randomized) mode.
pub(crate) fn sign(
    key: &SigningKey<MlDsa87>,
    msg: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, signature::Error> {
    let sig = key
        .expanded_key()
        .sign_randomized(msg, context, &mut SysRng)?;
    Ok(sig.encode().to_vec())
}

/// Verifies an ML-DSA-87 signature made with the same context.
pub(crate) fn verify(key: &VerifyingKey<MlDsa87>, msg: &[u8], context: &[u8], sig: &[u8]) -> bool {
    Signature::try_from(sig).is_ok_and(|sig| key.verify_with_context(msg, context, &sig))
}

fn key_id(name: &KeyName, public_key: &[u8]) -> u32 {
    let hash = Sha384::new()
        .chain_update(name.as_str())
        .chain_update(b"\n")
        .chain_update(SIGNATURE_TYPE)
        .chain_update(public_key)
        .finalize();
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

/// Verifies ML-DSA-87 note signatures.
#[derive(Clone)]
pub struct MlDsa87NoteVerifier {
    name: KeyName,
    id: u32,
    key: VerifyingKey<MlDsa87>,
}

impl MlDsa87NoteVerifier {
    fn new(name: KeyName, key: VerifyingKey<MlDsa87>) -> Self {
        let id = key_id(&name, &key.encode());
        Self { name, id, key }
    }

    /// Parses a verifier key: `<name>+<hex key ID>+<base64(signature type || public key)>`.
    ///
    /// # Errors
    ///
    /// Returns an error if the key is malformed, isn't ML-DSA-87, or has the wrong key ID.
    pub fn from_vkey(vkey: &str) -> Result<Self, NoteError> {
        // Base64 can contain `+`, so only the first two separate fields.
        let mut fields = vkey.trim_end().splitn(3, '+');
        let (Some(name), Some(id), Some(key)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(NoteError::Format);
        };
        let key = BASE64_STANDARD.decode(key).map_err(|_| NoteError::Format)?;
        let key = key.strip_prefix(SIGNATURE_TYPE).ok_or(NoteError::Alg)?;
        let key = EncodedVerifyingKey::<MlDsa87>::try_from(key).map_err(|_| NoteError::Format)?;
        let verifier = Self::new(KeyName::new(name.to_owned())?, VerifyingKey::decode(&key));
        if id != format!("{:08x}", verifier.id) {
            return Err(NoteError::Id);
        }
        Ok(verifier)
    }

    /// Encodes the key in the format [`Self::from_vkey`] parses.
    #[must_use]
    pub fn to_vkey(&self) -> String {
        let key = BASE64_STANDARD.encode([SIGNATURE_TYPE, &self.key.encode()].concat());
        format!("{}+{:08x}+{key}", self.name, self.id)
    }

    /// The raw public key.
    #[must_use]
    pub fn public_key(&self) -> &VerifyingKey<MlDsa87> {
        &self.key
    }
}

impl std::borrow::Borrow<VerifyingKey<MlDsa87>> for MlDsa87NoteVerifier {
    fn borrow(&self) -> &VerifyingKey<MlDsa87> {
        &self.key
    }
}

impl NoteVerifier for MlDsa87NoteVerifier {
    fn name(&self) -> &KeyName {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.id
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        verify(&self.key, msg, CHECKPOINT_CONTEXT, sig)
    }

    fn extract_timestamp_millis(&self, _sig: &[u8]) -> Result<Option<u64>, NoteError> {
        Ok(None)
    }
}

/// Signs notes with ML-DSA-87.
pub struct MlDsa87NoteSigner {
    key: SigningKey<MlDsa87>,
    verifier: MlDsa87NoteVerifier,
}

impl MlDsa87NoteSigner {
    /// Derives the key pair from a 32-byte FIPS 204 seed.
    #[must_use]
    pub fn from_seed(name: KeyName, seed: &[u8; 32]) -> Self {
        let key = SigningKey::from_seed(&(*seed).into());
        let verifier = MlDsa87NoteVerifier::new(name, key.verifying_key());
        Self { key, verifier }
    }

    /// The verifier for this signer's public key.
    #[must_use]
    pub fn verifier(&self) -> MlDsa87NoteVerifier {
        self.verifier.clone()
    }
}

impl NoteSigner for MlDsa87NoteSigner {
    fn name(&self) -> &KeyName {
        &self.verifier.name
    }

    fn key_id(&self) -> u32 {
        self.verifier.id
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, signature::Error> {
        sign(&self.key, msg, CHECKPOINT_CONTEXT)
    }
}

/// Signs a checkpoint and returns the encoded note.
///
/// # Errors
///
/// Returns an error if the system random number generator fails.
pub fn sign_checkpoint(
    text: &CheckpointText,
    signer: &MlDsa87NoteSigner,
) -> Result<Vec<u8>, NoteError> {
    let mut note = Note::new(&text.to_bytes(), &[])?;
    note.add_sigs(&[signer])?;
    Ok(note.to_bytes())
}

/// Parses a signed checkpoint and checks its signature and origin.
///
/// # Errors
///
/// Returns an error if the checkpoint is malformed, unsigned, or for another log.
pub fn open_signed_checkpoint(
    bytes: &[u8],
    origin: &str,
    verifier: &MlDsa87NoteVerifier,
) -> Result<CheckpointText, CheckpointError> {
    let verifiers = VerifierList::new(vec![Box::new(verifier.clone())]);
    // These signatures carry no timestamp, so the current time is never compared.
    open_checkpoint(origin, &verifiers, u64::MAX, bytes).map(|(text, _)| text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use signed_note::KeyName;
    use tlog_checkpoint::CheckpointText;
    use tlog_core::record_hash;

    const ORIGIN: &str = "activity.arkavo.net/test";

    fn signer() -> MlDsa87NoteSigner {
        MlDsa87NoteSigner::from_seed(KeyName::new(ORIGIN.into()).unwrap(), &[7; 32])
    }

    fn checkpoint() -> CheckpointText {
        CheckpointText::new(ORIGIN, 3, record_hash(b"root"), &[]).unwrap()
    }

    #[test]
    fn checkpoint_round_trips_through_vkey() {
        let note = sign_checkpoint(&checkpoint(), &signer()).unwrap();
        let v = MlDsa87NoteVerifier::from_vkey(&signer().verifier().to_vkey()).unwrap();
        assert_eq!(
            open_signed_checkpoint(&note, ORIGIN, &v).unwrap(),
            checkpoint()
        );
    }

    #[test]
    fn rejects_changed_text_wrong_key_and_wrong_origin() {
        let note = sign_checkpoint(&checkpoint(), &signer()).unwrap();
        let v = signer().verifier();
        let changed = String::from_utf8(note.clone())
            .unwrap()
            .replacen("\n3\n", "\n4\n", 1);
        assert!(open_signed_checkpoint(changed.as_bytes(), ORIGIN, &v).is_err());
        let other = MlDsa87NoteSigner::from_seed(KeyName::new(ORIGIN.into()).unwrap(), &[8; 32]);
        assert!(open_signed_checkpoint(&note, ORIGIN, &other.verifier()).is_err());
        assert!(open_signed_checkpoint(&note, "other.example", &v).is_err());
    }

    #[test]
    fn rejects_vkey_with_wrong_key_id() {
        let vkey = signer().verifier().to_vkey();
        let mut p: Vec<&str> = vkey.splitn(3, '+').collect();
        p[1] = "00000000";
        assert!(MlDsa87NoteVerifier::from_vkey(&p.join("+")).is_err());
    }
}
