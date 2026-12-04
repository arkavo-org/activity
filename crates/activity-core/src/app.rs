//! Keys that apps register so they can publish their own activity.

use crate::note::{self, MlDsa87NoteVerifier};
use ml_dsa::{MlDsa87, SigningKey};

/// Profile of "published a recording or stream" entries.
pub const PUBLISHED: &str = "app.published.v1";
/// Start of the attribute that lets someone read their own entries for a month. The rest is their
/// pseudonym for that month.
pub const OWNER: &str = "https://arkavo.net/attr/log-reader/value/owner-";

const REGISTRATION_CONTEXT: &[u8] = b"activity.arkavo.net/registration/v1";

/// Whether `id` is an app's producer ID: `app-` and 32 lowercase hex digits.
#[must_use]
pub fn is_producer_id(id: &str) -> bool {
    id.strip_prefix("app-").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Proves that the app registering `vkey` holds its private key.
///
/// # Errors
///
/// Returns an error if signing fails.
pub fn sign_registration(
    key: &SigningKey<MlDsa87>,
    vkey: &str,
    origin: &str,
    account: &str,
) -> Result<Vec<u8>, signature::Error> {
    note::sign(key, &message(vkey, origin, account), REGISTRATION_CONTEXT)
}

/// Checks a proof made by [`sign_registration`].
#[must_use]
pub fn verify_registration(
    key: &MlDsa87NoteVerifier,
    origin: &str,
    account: &str,
    signature: &[u8],
) -> bool {
    let message = message(&key.to_vkey(), origin, account);
    note::verify(key.public_key(), &message, REGISTRATION_CONTEXT, signature)
}

fn message(vkey: &str, origin: &str, account: &str) -> Vec<u8> {
    format!("{origin}\n{account}\n{vkey}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::MlDsa87NoteSigner;
    use signed_note::KeyName;

    const APP: &str = "app-000102030405060708090a0b0c0d0e0f";

    #[test]
    fn app_ids_are_safe_file_names() {
        assert!(is_producer_id(APP));
        for bad in [
            "kas.example.com",
            "app-",
            "app-../../etc/passwd",
            "app-000102030405060708090A0B0C0D0E0F",
        ] {
            assert!(!is_producer_id(bad), "{bad}");
        }
    }

    #[test]
    fn registration_is_bound_to_log_and_account() {
        let id = KeyName::new(APP.into()).unwrap();
        let key = MlDsa87NoteSigner::from_seed(id, &[1; 32]).verifier();
        let signing_key = SigningKey::from_seed(&[1; 32].into());
        let sig = sign_registration(&signing_key, &key.to_vkey(), "log/test", "alice").unwrap();
        assert!(verify_registration(&key, "log/test", "alice", &sig));
        assert!(!verify_registration(&key, "log/test", "bob", &sig));
        assert!(!verify_registration(&key, "other/test", "alice", &sig));
    }
}
