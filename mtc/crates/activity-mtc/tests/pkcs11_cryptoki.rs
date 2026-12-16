//! Integration tests executing the real `cryptoki` PKCS#11 driver against
//! `pkcs11-test-token` (`libpkcs11_test_token.{dylib,so}`).

#![cfg(feature = "pkcs11")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use activity_mtc::keys::{KeyError, write_private_file};
use activity_mtc::{
    MirrorHandle, MirrorIdentity, MlDsaKey, MlDsaLevel, Pkcs11Config, Pkcs11Signer, Signer,
    SignerError, SignerRole,
};
use aws_lc_rs::signature::{ML_DSA_44, UnparsedPublicKey};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use signed_note::{KeyName, Note, NoteSignature, SignatureType};
use tlog_checkpoint::CheckpointText;
use tlog_core::{
    Hash, Subtree, record_hash, stored_hash_index, stored_hashes_for_record_hash,
    subtree_consistency_proof, tree_hash,
};
use tlog_cosignature::subtree_v1::{build_cosigned_message, checkpoint_cosignature};
use tlog_mirror::{AddEntriesRequestHeader, EntryPackage};
use tlog_witness::{
    parse_add_checkpoint_response, parse_sign_subtree_response, serialize_add_checkpoint_request,
    serialize_sign_subtree_request,
};
use tower::ServiceExt;

fn test_token_module_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    let filename = "libpkcs11_test_token.dylib";
    #[cfg(target_os = "linux")]
    let filename = "libpkcs11_test_token.so";
    #[cfg(target_os = "windows")]
    let filename = "pkcs11_test_token.dll";

    let exe = std::env::current_exe().expect("current_exe");
    for ancestor in exe.ancestors().skip(1) {
        let candidate = ancestor.join(filename);
        if candidate.exists() {
            return candidate;
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for profile in ["debug", "release"] {
        let candidate = manifest_dir
            .join("../../target")
            .join(profile)
            .join(filename);
        if candidate.exists() {
            return candidate;
        }
    }
    panic!(
        "build test token first: `cargo build --manifest-path mtc/Cargo.toml -p pkcs11-test-token` (searched ancestors of {} for {filename})",
        exe.display()
    );
}

fn base_config(module_path: PathBuf, pin_file: PathBuf, key_label: &str) -> Pkcs11Config {
    Pkcs11Config {
        module_path,
        slot_id: None,
        token_label: Some("mtc-mirror".to_owned()),
        key_label: key_label.to_owned(),
        key_id_hex: None,
        pin_file: Some(pin_file),
        pin_env: None,
        spki_pem: None,
    }
}

/// The test can't install a module owned by another user.
fn open_test_signer(role: SignerRole, config: &Pkcs11Config) -> Result<Pkcs11Signer, SignerError> {
    Pkcs11Signer::open_allowing_self_owned_for_tests(role, config)
}

/// Copies the test token to `dir` without write permission.
fn read_only_test_token(dir: &Path) -> PathBuf {
    let built = test_token_module_path();
    let module = dir.join(built.file_name().unwrap());
    fs::copy(&built, &module).unwrap();
    fs::set_permissions(&module, fs::Permissions::from_mode(0o555)).unwrap();
    module
}

#[test]
fn cryptoki_driver_refuses_a_module_that_others_can_change() {
    let dir = tempfile::tempdir().unwrap();
    let pin_file = dir.path().join("hsm.pin");
    write_private_file(&pin_file, b"test-pin\n").unwrap();
    let module = read_only_test_token(dir.path());
    let cfg = base_config(module.clone(), pin_file.clone(), "mirror-good");
    open_test_signer(SignerRole::MirrorCosigner, &cfg).unwrap();

    let refused = |result: Result<Pkcs11Signer, SignerError>, reason: &str| {
        let err = result.unwrap_err();
        assert!(
            matches!(err, SignerError::Backend(text) if text.contains(reason)),
            "expected {reason:?}, got {err:?}"
        );
    };
    let role = SignerRole::MirrorCosigner;
    // Production never accepts a module owned by the current user, even a read-only one.
    if effective_uid() != 0 {
        refused(Pkcs11Signer::open(role, &cfg), "must not be owned");
    }
    fs::set_permissions(&module, fs::Permissions::from_mode(0o777)).unwrap();
    refused(open_test_signer(role, &cfg), "must not be group");
    let relative = base_config("libhsm.so".into(), pin_file, "mirror-good");
    refused(
        Pkcs11Signer::open(role, &relative),
        "must be an absolute path",
    );
}

/// Effective user ID, read from a file this process creates.
fn effective_uid() -> u32 {
    tempfile::NamedTempFile::new()
        .unwrap()
        .as_file()
        .metadata()
        .unwrap()
        .uid()
}

#[tokio::test]
async fn cryptoki_driver_enforces_custody_attributes_and_signs_mirror_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let module_path = read_only_test_token(dir.path());
    let pin_file = dir.path().join("hsm.pin");
    write_private_file(&pin_file, b"test-pin\n").unwrap();

    // 1. Happy path via token_label + key_id_hex + 0600 pin_file + matching spki_pem.
    let mut good_cfg = base_config(module_path.clone(), pin_file.clone(), "mirror-good");
    good_cfg.key_id_hex = Some("0102".to_owned());
    let signer = Arc::new(open_test_signer(SignerRole::MirrorCosigner, &good_cfg).unwrap());
    assert_eq!(signer.role(), SignerRole::MirrorCosigner);
    assert_eq!(signer.public_key().level(), MlDsaLevel::L44);

    // Matching spki_pem succeeds; mismatched spki_pem fails closed.
    let matching_spki = dir.path().join("mirror.spki.pem");
    fs::write(&matching_spki, signer.public_key().to_spki_pem()).unwrap();
    good_cfg.spki_pem = Some(matching_spki);
    let signer_with_spki = open_test_signer(SignerRole::MirrorCosigner, &good_cfg).unwrap();
    assert_eq!(signer_with_spki.public_key(), signer.public_key());

    let wrong_spki = dir.path().join("wrong.spki.pem");
    let other_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    fs::write(&wrong_spki, other_key.public_key().to_spki_pem()).unwrap();
    let mut bad_spki_cfg = good_cfg.clone();
    bad_spki_cfg.spki_pem = Some(wrong_spki);
    assert!(matches!(
        open_test_signer(SignerRole::MirrorCosigner, &bad_spki_cfg),
        Err(SignerError::Backend(_))
    ));

    // Opening by slot_id=1 works too.
    let mut slot_cfg = base_config(module_path.clone(), pin_file.clone(), "mirror-good");
    slot_cfg.slot_id = Some(1);
    slot_cfg.token_label = None;
    let slot_signer = open_test_signer(SignerRole::MirrorCosigner, &slot_cfg).unwrap();
    assert_eq!(slot_signer.public_key(), signer.public_key());

    // Wrong PIN fails closed.
    let bad_pin = dir.path().join("bad.pin");
    write_private_file(&bad_pin, b"wrong-pin").unwrap();
    let bad_pin_cfg = base_config(module_path.clone(), bad_pin, "mirror-good");
    assert!(matches!(
        open_test_signer(SignerRole::MirrorCosigner, &bad_pin_cfg),
        Err(SignerError::Backend(_))
    ));

    // Bad permissions and symlink on pin_file fail closed (0600 + O_NOFOLLOW).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let loose_pin = dir.path().join("loose.pin");
        write_private_file(&loose_pin, b"test-pin").unwrap();
        fs::set_permissions(&loose_pin, fs::Permissions::from_mode(0o644)).unwrap();
        let loose_cfg = base_config(module_path.clone(), loose_pin, "mirror-good");
        assert!(matches!(
            open_test_signer(SignerRole::MirrorCosigner, &loose_cfg),
            Err(SignerError::Key(KeyError::Permissions(_)))
        ));

        let pin_link = dir.path().join("link.pin");
        symlink(&pin_file, &pin_link).unwrap();
        let link_cfg = base_config(module_path.clone(), pin_link, "mirror-good");
        assert!(matches!(
            open_test_signer(SignerRole::MirrorCosigner, &link_cfg),
            Err(SignerError::Key(KeyError::Permissions(_)))
        ));
    }

    // 2. Fail-closed key custody & attribute checks (H1 regression suite).
    // Each case verifies the exact custody check that rejected the key.
    for (label, expected_msg) in [
        (
            "mirror-extractable",
            "PKCS#11 private key must have CKA_EXTRACTABLE=false",
        ),
        (
            "mirror-nonsensitive",
            "PKCS#11 private key must have CKA_SENSITIVE=true",
        ),
        (
            "mirror-not-always-sensitive",
            "PKCS#11 private key must have CKA_ALWAYS_SENSITIVE=true",
        ),
        (
            "mirror-not-never-extractable",
            "PKCS#11 private key must have CKA_NEVER_EXTRACTABLE=true",
        ),
        (
            "mirror-missing-sensitive",
            "PKCS#11 private key must have CKA_SENSITIVE=true",
        ),
        (
            "mirror-missing-extractable",
            "PKCS#11 private key must have CKA_EXTRACTABLE=false",
        ),
        (
            "mirror-missing-always-sensitive",
            "PKCS#11 private key must have CKA_ALWAYS_SENSITIVE=true",
        ),
        (
            "mirror-missing-never-extractable",
            "PKCS#11 private key must have CKA_NEVER_EXTRACTABLE=true",
        ),
        (
            "mirror-missing-param",
            "PKCS#11 private key missing CKA_PARAMETER_SET",
        ),
        (
            "mirror-mismatched-pub",
            "PKCS#11 startup probe signature did not verify against public key",
        ),
        (
            "mirror-no-sign",
            "PKCS#11 private key lookup must match exactly one signing ML-DSA key",
        ),
    ] {
        let cfg = base_config(module_path.clone(), pin_file.clone(), label);
        let err = open_test_signer(SignerRole::MirrorCosigner, &cfg)
            .expect_err(&format!("{label} must be refused"));
        assert!(
            matches!(err, SignerError::Backend(msg) if msg == expected_msg),
            "unexpected error for {label}: got {err:?}, expected Backend({expected_msg:?})"
        );
    }

    // Wrong ML-DSA parameter set (ML-DSA-87) returns SignerError::Level.
    let wrong_level_cfg = base_config(module_path, pin_file, "mirror-wrong-level");
    assert!(matches!(
        open_test_signer(SignerRole::MirrorCosigner, &wrong_level_cfg),
        Err(SignerError::Level {
            role: SignerRole::MirrorCosigner,
            expected: MlDsaLevel::L44,
            actual: MlDsaLevel::L87,
        })
    ));

    // 3. Full mirror handshake backed by real CryptokiSession signing over CKM_ML_DSA.
    let identity = MirrorIdentity::new("54321.1001", "54321.1002", 1).unwrap();
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let handle = MirrorHandle::open(
        &dir.path().join("public"),
        &dir.path().join("private/ticket.key"),
        identity.clone(),
        Arc::clone(&signer) as Arc<dyn Signer>,
        vec![ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let app = handle.submission_router();

    let entries: Vec<Vec<u8>> = (0..4u64)
        .map(|i| format!("pkcs11-entry-{i}").into_bytes())
        .collect();
    let mut hashes = std::collections::HashMap::<u64, Hash>::new();
    struct Reader<'a>(&'a std::collections::HashMap<u64, Hash>);
    impl tlog_core::HashReader for Reader<'_> {
        fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, tlog_core::TlogError> {
            indexes
                .iter()
                .map(|idx| {
                    self.0
                        .get(idx)
                        .copied()
                        .ok_or(tlog_core::TlogError::IndexesNotInTree)
                })
                .collect()
        }
    }
    for (i, entry) in entries.iter().enumerate() {
        let idx = u64::try_from(i).unwrap();
        let fresh =
            stored_hashes_for_record_hash(idx, record_hash(entry), &Reader(&hashes)).unwrap();
        let start = stored_hash_index(0, idx);
        for (at, h) in (start..).zip(fresh) {
            hashes.insert(at, h);
        }
    }
    let root = tree_hash(4, &Reader(&hashes)).unwrap();
    let text = CheckpointText::new(identity.log_origin(), 4, root, &[]).unwrap();
    let ca_name = KeyName::new(identity.ca_cosigner_name().to_owned()).unwrap();
    let ca_msg =
        build_cosigned_message(&ca_name, 1_700_000_000, identity.log_origin(), 0, 4, &root);
    let ca_raw = ca_key.sign(&ca_msg).unwrap();
    let ca_id = signed_note::compute_key_id(
        &ca_name,
        &[SignatureType::MlDsa44 as u8],
        ca_key.public_key().raw(),
    );
    let ca_sig = NoteSignature::new(
        ca_name,
        ca_id,
        checkpoint_cosignature(1_700_000_000, &ca_raw),
    );
    let ca_note = Note::new(&text.to_bytes(), &[ca_sig]).unwrap();

    let add_cp = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mtc/mirror/add-checkpoint")
                .body(Body::from(add_cp))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let whole = Subtree::new(0, 4).unwrap();
    let proof = subtree_consistency_proof(4, &whole, &Reader(&hashes)).unwrap();
    let pkg = EntryPackage {
        entries: entries.clone(),
        proof: proof.clone(),
    };
    let mut upload = Vec::new();
    AddEntriesRequestHeader {
        log_origin: identity.log_origin().to_owned(),
        upload_start: 0,
        upload_end: 4,
        ticket: Vec::new(),
    }
    .write_to(&mut upload)
    .unwrap();
    pkg.write_to(&mut upload).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mtc/mirror/add-entries")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(Body::from(upload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let mirror_sigs = parse_add_checkpoint_response(&body).unwrap();
    assert_eq!(mirror_sigs.len(), 1);
    let mirror_note = Note::new(ca_note.text(), &mirror_sigs).unwrap();

    let sub_req = serialize_sign_subtree_request(0, 4, &root, &proof, &mirror_note).unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mtc/mirror/sign-subtree")
                .body(Body::from(sub_req))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sub_body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let sub_sig = parse_sign_subtree_response(&sub_body).unwrap();

    // Verify Cryptoki-produced subtree signature via mtc-rustls raw aws-lc-rs path.
    let mirror_name = KeyName::new(identity.mirror_cosigner_name().to_owned()).unwrap();
    let expected_msg = build_cosigned_message(&mirror_name, 0, identity.log_origin(), 0, 4, &root);
    UnparsedPublicKey::new(&ML_DSA_44, signer.public_key().raw())
        .verify(&expected_msg, &sub_sig)
        .expect("real Cryptoki CKM_ML_DSA signature must verify under aws-lc-rs");
}
