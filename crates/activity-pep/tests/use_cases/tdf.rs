//! Encrypted entry parts: TDF-CBOR documents with ML-KEM-1024 keys.

use base64::{Engine, prelude::BASE64_STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use opentdf::{Policy, tdf_cbor::TdfCbor, wrap_key_with_mlkem};
use opentdf_crypto::calculate_policy_binding;
use opentdf_crypto::kem::pqc::MlKemLevel;
use opentdf_kas::{KasMlKemKeypair, mlkem_unwrap, verify_standard_policy_binding};
use serde_json::{Value, json};
use sha2::Sha384;

pub fn new_kas_key() -> KasMlKemKeypair {
    KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap()
}

pub fn hmac384(key: &[u8], message: &[u8]) -> [u8; 48] {
    let mut mac = Hmac::<Sha384>::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// Encrypts `data` so that anyone entitled to one of `attributes` can open it. Also returns the
/// data key, which entries commit to.
pub fn encrypt(data: &[u8], attributes: &[String], kas_key: &str) -> (Vec<u8>, Vec<u8>) {
    // The library keeps the data key to itself and writes attributes in a form the OpenTDF platform
    // can't read. So wrap the key for ourselves first, then set the real policy and KAS key.
    let own = new_kas_key();
    let mut tdf = TdfCbor::encrypt(data)
        .kas_url("https://kas.example.com")
        .kas_key_id("poc")
        .kas_public_key(own.public_key_pem())
        .policy(Policy::new(String::new(), vec![], vec![]))
        .build()
        .unwrap();
    let info = &mut tdf.manifest.encryption_information;
    let access = &mut info.key_access[0];
    let wrapped = BASE64_STANDARD.decode(&access.wrapped_key).unwrap();
    let data_key = mlkem_unwrap(&wrapped, &own).unwrap();

    let attributes: Vec<Value> = attributes.iter().map(|a| json!({"attribute": a})).collect();
    let policy = json!({
        "uuid": "00000000-0000-0000-0000-000000000000",
        "body": {"dataAttributes": attributes, "dissem": []},
    })
    .to_string();
    access.wrapped_key = wrap_key_with_mlkem(kas_key, &data_key).unwrap();
    access.policy_binding.hash = calculate_policy_binding(&policy, &data_key).unwrap();
    info.policy = BASE64_STANDARD.encode(policy);
    (tdf.to_bytes().unwrap(), data_key.to_vec())
}

/// Who may open a TDF, from its readable policy.
pub fn attributes(tdf: &[u8]) -> Vec<String> {
    let tdf = TdfCbor::from_bytes(tdf).unwrap();
    let policy = BASE64_STANDARD
        .decode(&tdf.manifest.encryption_information.policy)
        .unwrap();
    let policy: Value = serde_json::from_slice(&policy).unwrap();
    let attributes = policy["body"]["dataAttributes"].as_array().unwrap();
    let names = attributes.iter().map(|a| a["attribute"].as_str().unwrap());
    names.map(str::to_owned).collect()
}

/// Decrypts a TDF. Returns its data and data key.
pub fn decrypt(tdf: &[u8], kas_key: &KasMlKemKeypair) -> (Vec<u8>, Vec<u8>) {
    let tdf = TdfCbor::from_bytes(tdf).unwrap();
    let info = &tdf.manifest.encryption_information;
    let access = &info.key_access[0];
    let wrapped = BASE64_STANDARD.decode(&access.wrapped_key).unwrap();
    let data_key = mlkem_unwrap(&wrapped, kas_key).unwrap();
    verify_standard_policy_binding(&data_key, &info.policy, &access.policy_binding.hash).unwrap();
    (tdf.decrypt_with_key(&data_key).unwrap(), data_key.to_vec())
}
