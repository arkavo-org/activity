//! TLS 1.3 configurations restricted to post-quantum key exchange and ML-DSA
//! authentication for `activity-mtcd` submission and public listeners.
//!
//! - Protocol: TLS 1.3 only.
//! - Key exchange: `X25519MLKEM768` and `MLKEM1024` only (no classical fallback).
//! - Server and mTLS client authentication: ML-DSA-44/65/87 (PKCS#8) only.

use std::io::{self, ErrorKind};
use std::path::Path;
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::SigningKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use webpki::aws_lc_rs::{ML_DSA_44, ML_DSA_65, ML_DSA_87};

use crate::durable::read_regular_nofollow;
use crate::keys::{
    KeyError, MAX_PRIVATE_KEY_FILE_BYTES, MlDsaKey, MlDsaPublicKey, cert_is_signed_by,
    extract_cert_spki_der, read_private_bytes, validate_ca_root_cert,
};

/// Maximum certificate or root bundle PEM size accepted at startup.
pub const MAX_TLS_CERT_PEM_BYTES: u64 = 256 * 1024;

static PQ_SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_44, ML_DSA_65, ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

/// Errors loading or constructing PQ-TLS configurations.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Key permission, symlink, or SPKI extraction error.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// File I/O or PEM parsing error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// `rustls` rejected the certificate, key, or verifier.
    #[error("TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
    /// Client/server verifier construction failed.
    #[error("TLS verifier: {0}")]
    Verifier(String),
    /// Certificate/key consistency validation error.
    #[error("{0}")]
    Validation(&'static str),
}

/// Restricts TLS private keys strictly to PKCS#8 ML-DSA keys.
#[derive(Debug)]
struct MlDsaKeyProvider;

impl KeyProvider for MlDsaKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        if !matches!(key_der, PrivateKeyDer::Pkcs8(_)) {
            return Err(rustls::Error::General(
                "only PKCS#8 ML-DSA private keys are allowed".into(),
            ));
        }
        let key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key_der)?;
        if key
            .choose_scheme(&[
                SignatureScheme::ML_DSA_44,
                SignatureScheme::ML_DSA_65,
                SignatureScheme::ML_DSA_87,
            ])
            .is_none()
        {
            return Err(rustls::Error::General(
                "non-ML-DSA TLS signing key rejected".into(),
            ));
        }
        Ok(key)
    }
}

/// The `aws-lc-rs` crypto provider narrowed to TLS 1.3 suites, hybrid/PQ key
/// exchange (`X25519MLKEM768` / `MLKEM1024`), ML-DSA signing keys, and ML-DSA
/// signature verification.
#[must_use]
pub fn pq_provider() -> CryptoProvider {
    let base = aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::MLKEM1024,
        ],
        signature_verification_algorithms: PQ_SIGNATURE_ALGORITHMS,
        key_provider: &MlDsaKeyProvider,
        ..base
    }
}

/// Reads all PEM `CERTIFICATE` blocks from `path` with `O_NOFOLLOW` and a strict size cap.
///
/// # Errors
/// Fails on I/O, symlink/non-regular file, oversized file, invalid PEM, or empty certificate list.
pub fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let cert_pem = read_regular_nofollow(path, MAX_TLS_CERT_PEM_BYTES)?;
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, err.to_string()))?;
    if certs.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "tls certificate").into());
    }
    Ok(certs)
}

/// Extracts SPKI DER bytes from every PEM certificate in `path` (enforcing `O_NOFOLLOW` and size cap).
///
/// # Errors
/// Fails if the file cannot be read, contains invalid PEM, or any certificate has an invalid SPKI.
pub fn load_cert_chain_spkis(path: &Path) -> Result<Vec<Vec<u8>>, TlsError> {
    let certs = load_cert_chain(path)?;
    let mut spkis = Vec::with_capacity(certs.len());
    for cert in certs {
        spkis.push(extract_cert_spki_der(cert.as_ref())?);
    }
    Ok(spkis)
}

/// Builds a [`RootCertStore`] from PEM CA/root certificates at `path`.
///
/// Every certificate in `path` is validated to carry a canonical ML-DSA-44/65/87
/// SPKI and `BasicConstraints CA:TRUE`; non-ML-DSA, non-canonical, or non-CA
/// certificates fail closed immediately.
///
/// # Errors
/// Fails if the file cannot be read, contains no certificates, any certificate
/// is non-ML-DSA / malformed / not `CA:TRUE`, or `rustls` rejects it.
pub fn load_root_store(path: &Path) -> Result<RootCertStore, TlsError> {
    let (store, _) = load_root_store_with_spkis(path, false)?;
    Ok(store)
}

fn load_root_store_with_spkis(
    path: &Path,
    require_client_auth_compatible: bool,
) -> Result<(RootCertStore, Vec<Vec<u8>>), TlsError> {
    let certs = load_cert_chain(path)?;
    let mut store = RootCertStore::empty();
    let mut spkis = Vec::with_capacity(certs.len());
    for (idx, cert) in certs.into_iter().enumerate() {
        let spki = validate_ca_root_cert(cert.as_ref(), require_client_auth_compatible).map_err(
            |err| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    format!("{} root certificate[{idx}]: {err}", path.display()),
                )
            },
        )?;
        store.add(cert)?;
        spkis.push(spki);
    }
    Ok((store, spkis))
}

/// Loaded PQ-TLS 1.3 server configuration and single-read extracted SPKIs for
/// startup pairwise identity distinctness checks.
pub struct LoadedServerTls {
    /// Configured PQ-TLS 1.3 server config.
    pub config: Arc<ServerConfig>,
    /// Leaf certificate SPKI DER.
    pub leaf_spki: Vec<u8>,
    /// Any intermediate CA certificate SPKI DERs present in the server chain.
    pub extra_chain_spkis: Vec<Vec<u8>>,
    /// Client-auth trust-anchor SPKI DERs loaded from `client_auth_root` (empty if no mTLS).
    pub client_auth_root_spkis: Vec<Vec<u8>>,
    /// The served chain, leaf first.
    pub chain: Vec<CertificateDer<'static>>,
}

/// Refuses a server chain that a client-auth root has signed.
///
/// The client-auth root must be dedicated to submission clients. Comparing keys
/// can't show that a root also issues server certificates, because served chains
/// leave the root out, so check the signatures.
///
/// # Errors
/// Fails if a root signed any certificate in `chain`, or on malformed input.
pub fn verify_chain_not_signed_by_client_auth_roots(
    chain: &[CertificateDer<'_>],
    client_auth_root_spkis: &[Vec<u8>],
) -> Result<(), TlsError> {
    for spki in client_auth_root_spkis {
        let root = MlDsaPublicKey::from_spki_der(spki)?;
        for cert in chain {
            if cert_is_signed_by(cert.as_ref(), &root)? {
                return Err(TlsError::Validation(
                    "submit-client-auth-root must be dedicated to clients, but it signed a server TLS certificate",
                ));
            }
        }
    }
    Ok(())
}

/// Loads a PQ-TLS 1.3 [`ServerConfig`] from `cert_path` and `key_path` (mode
/// `0600`, `O_NOFOLLOW`, PKCS#8 ML-DSA matching the leaf certificate SPKI),
/// optionally enforcing mutual TLS against `client_auth_root` (read once,
/// enforcing canonical ML-DSA SPKI, `BasicConstraints CA:TRUE`, and — if an
/// `ExtendedKeyUsage` extension is present — requiring `clientAuth` without
/// `serverAuth` or `anyExtendedKeyUsage`).
///
/// # Errors
/// Fails closed on bad permissions/symlinks, non-ML-DSA keys or roots, leaf SPKI
/// mismatch, malformed intermediate CA certificates, non-CA or incompatible-EKU
/// client-auth roots, or rustls configuration errors.
pub fn load_server_tls_detailed(
    cert_path: &Path,
    key_path: &Path,
    client_auth_root: Option<&Path>,
) -> Result<LoadedServerTls, TlsError> {
    if CryptoProvider::get_default().is_none() {
        let _ = pq_provider().install_default();
    }
    let certs = load_cert_chain(cert_path)?;
    let leaf = certs
        .first()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "tls certificate"))?;
    let leaf_spki = extract_cert_spki_der(leaf.as_ref())?;
    let mut extra_chain_spkis = Vec::with_capacity(certs.len().saturating_sub(1));
    for (idx, inter) in certs[1..].iter().enumerate() {
        let spki = validate_ca_root_cert(inter.as_ref(), false).map_err(|err| {
            io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "{} intermediate certificate[{}]: {err}",
                    cert_path.display(),
                    idx + 1
                ),
            )
        })?;
        extra_chain_spkis.push(spki);
    }

    // Enforce strict 0600 + O_NOFOLLOW + O_NONBLOCK on the TLS private key.
    let key_pem = read_private_bytes(key_path, MAX_PRIVATE_KEY_FILE_BYTES)?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, err.to_string()))?;
    let PrivateKeyDer::Pkcs8(pkcs8) = &key else {
        return Err(TlsError::Validation(
            "tls private key must be PKCS#8 ML-DSA PEM",
        ));
    };
    let ml_dsa_key = MlDsaKey::from_pkcs8_der_any(pkcs8.secret_pkcs8_der())
        .map_err(|_| TlsError::Validation("tls private key must be ML-DSA-44/65/87 PKCS#8"))?;
    if ml_dsa_key.public_key().spki_der() != leaf_spki {
        return Err(TlsError::Validation(
            "tls private key does not match tls leaf certificate SPKI",
        ));
    }

    let (client_roots, client_auth_root_spkis) = match client_auth_root {
        Some(path) => {
            let (store, spkis) = load_root_store_with_spkis(path, true)?;
            (Some(store), spkis)
        }
        None => (None, Vec::new()),
    };

    let config = build_server_config(certs.clone(), key, client_roots)?;
    Ok(LoadedServerTls {
        config: Arc::new(config),
        leaf_spki,
        extra_chain_spkis,
        client_auth_root_spkis,
        chain: certs,
    })
}

/// Loads a PQ-TLS 1.3 [`ServerConfig`] from `cert_path` and `key_path` (mode
/// `0600`, `O_NOFOLLOW`, PKCS#8 ML-DSA matching the leaf certificate SPKI),
/// optionally enforcing mutual TLS against `client_auth_root`.
///
/// Returns `(server_config, leaf_spki_der)`. Use [`load_server_tls_detailed`] for
/// startup identity checks: it also returns the intermediate and client-auth root
/// keys from the same read, so they can't change between the check and the load.
///
/// # Errors
/// Fails closed on bad permissions/symlinks, non-ML-DSA keys or roots, leaf SPKI
/// mismatch, invalid client-auth root, or rustls configuration errors.
pub fn load_server_tls(
    cert_path: &Path,
    key_path: &Path,
    client_auth_root: Option<&Path>,
) -> Result<(Arc<ServerConfig>, Vec<u8>), TlsError> {
    let loaded = load_server_tls_detailed(cert_path, key_path, client_auth_root)?;
    Ok((loaded.config, loaded.leaf_spki))
}

/// Builds a PQ-TLS 1.3 [`ServerConfig`] from in-memory certificates, key, and
/// optional mTLS client trust store.
///
/// # Errors
/// Fails if `rustls` rejects the configuration or client verifier.
pub fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: Option<RootCertStore>,
) -> Result<ServerConfig, TlsError> {
    let provider = Arc::new(pq_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut config = match client_roots {
        Some(roots) => {
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|err| TlsError::Verifier(err.to_string()))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)?
        }
        None => builder.with_no_client_auth().with_single_cert(certs, key)?,
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Builds a PQ-TLS 1.3 [`ClientConfig`] trusting `roots`, optionally presenting
/// an ML-DSA client identity for mTLS.
///
/// # Errors
/// Fails if `rustls` rejects the configuration or server verifier.
pub fn build_client_config(
    roots: RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, TlsError> {
    let provider = Arc::new(pq_provider());
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|err| TlsError::Verifier(err.to_string()))?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_webpki_verifier(verifier);
    let mut config = match identity {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}
