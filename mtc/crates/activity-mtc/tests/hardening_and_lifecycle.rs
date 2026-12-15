//! Integration tests for Issue #12 production hardening & operational readiness:
//! - Split submit/public routers & separate PQ-TLS 1.3 (`X25519MLKEM768` / `MLKEM1024`)
//! - Optional mTLS client-auth on the submission listener
//! - `POST /mtc/mirror/*` returning `404` on `--public-listen`
//! - Bad private key permissions and bare relative `ticket.key` in a `0755` dir failing closed
//! - Admin `/healthz`, `/readyz`, `/metrics` and graceful `SIGTERM` drain.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use activity_mtc::keys::{MlDsaKey, MlDsaLevel, pem_encode};
use activity_mtc::{
    COSE_SIGN1_MEDIA_TYPE, MAX_PUBLIC_CONNECTIONS, MAX_SUBMIT_CONNECTIONS, MirrorHandle,
    MirrorIdentity, PROMETHEUS_CONTENT_TYPE, Signer, SignerRole, SoftwareSigner,
    build_client_config, build_server_config, load_root_store, load_server_tls, serve_tls_until,
    sign_landmarks_cose,
};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Bytes;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

// --- Minimal canonical DER X.509 v3 ML-DSA certificate builder for tests ---

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(u8::try_from(value.len()).unwrap());
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(value.len()).unwrap());
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn der_oid(encoded_contents: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded_contents)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + bytes.len());
    v.push(0x00);
    v.extend_from_slice(bytes);
    der_tlv(0x03, &v)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName) = 55 04 03
    let mut atv = Vec::new();
    atv.extend_from_slice(&der_oid(&[0x55, 0x04, 0x03]));
    atv.extend_from_slice(&der_tlv(0x0C, cn.as_bytes())); // UTF8String
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
    der_tlv(0x30, &rdn)
}

fn der_validity() -> Vec<u8> {
    // GeneralizedTime: 2020-01-01 .. 2099-01-01
    let mut inner = Vec::new();
    inner.extend_from_slice(&der_tlv(0x18, b"20200101000000Z"));
    inner.extend_from_slice(&der_tlv(0x18, b"20990101000000Z"));
    der_tlv(0x30, &inner)
}

fn der_ext(oid: &[u8], critical: bool, extn_value: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&der_oid(oid));
    if critical {
        inner.extend_from_slice(&[0x01, 0x01, 0xFF]);
    }
    inner.extend_from_slice(&der_tlv(0x04, extn_value));
    der_tlv(0x30, &inner)
}

fn build_ca_cert(cn: &str, serial: u8, key: &MlDsaKey) -> CertificateDer<'static> {
    let alg_id = key.level().algorithm_identifier_der();
    let name = der_cn_name(cn);
    // BasicConstraints (2.5.29.19 = 55 1D 13): SEQUENCE { BOOLEAN TRUE }
    let bc = der_ext(
        &[0x55, 0x1D, 0x13],
        true,
        &der_tlv(0x30, &[0x01, 0x01, 0xFF]),
    );
    // KeyUsage (2.5.29.15 = 55 1D 0F): keyCertSign (bit 5) + cRLSign (bit 6) -> 0x06 with 1 unused bit
    let ku = der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06]));
    let exts = der_tlv(0xA3, &der_tlv(0x30, &[bc, ku].concat()));

    sign_cert(serial, &name, &name, key, key, &alg_id, &exts)
}

/// Intermediate CA with `pathLenConstraint = 0`, signed by `issuer_key`.
fn build_intermediate_cert(
    cn: &str,
    serial: u8,
    subject_key: &MlDsaKey,
    issuer_cn: &str,
    issuer_key: &MlDsaKey,
) -> CertificateDer<'static> {
    let bc = der_ext(
        &[0x55, 0x1D, 0x13],
        true,
        &der_tlv(0x30, &[0x01, 0x01, 0xFF, 0x02, 0x01, 0x00]),
    );
    let ku = der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06]));
    sign_cert(
        serial,
        &der_cn_name(issuer_cn),
        &der_cn_name(cn),
        subject_key,
        issuer_key,
        &issuer_key.level().algorithm_identifier_der(),
        &der_tlv(0xA3, &der_tlv(0x30, &[bc, ku].concat())),
    )
}

fn build_leaf_cert(
    cn: &str,
    serial: u8,
    subject_key: &MlDsaKey,
    issuer_cn: &str,
    issuer_key: &MlDsaKey,
    server_auth: bool,
) -> CertificateDer<'static> {
    let alg_id = issuer_key.level().algorithm_identifier_der();
    let issuer = der_cn_name(issuer_cn);
    let subject = der_cn_name(cn);
    // BasicConstraints: CA=FALSE (empty SEQUENCE)
    let bc = der_ext(&[0x55, 0x1D, 0x13], true, &der_tlv(0x30, &[]));
    // KeyUsage: digitalSignature (bit 0) -> 0x80 with 7 unused bits
    let ku = der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x07, 0x80]));
    // ExtKeyUsage (2.5.29.37 = 55 1D 25):
    // serverAuth = 1.3.6.1.5.5.7.3.1 (2B 06 01 05 05 07 03 01)
    // clientAuth = 1.3.6.1.5.5.7.3.2 (2B 06 01 05 05 07 03 02)
    let eku_oid: &[u8] = if server_auth {
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
    } else {
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]
    };
    let eku = der_ext(
        &[0x55, 0x1D, 0x25],
        false,
        &der_tlv(0x30, &der_oid(eku_oid)),
    );
    // SubjectAltName (2.5.29.17 = 55 1D 11): [7] iPAddress 127.0.0.1 + [2] dNSName localhost
    let san_inner = [der_tlv(0x87, &[127, 0, 0, 1]), der_tlv(0x82, b"localhost")].concat();
    let san = der_ext(&[0x55, 0x1D, 0x11], false, &der_tlv(0x30, &san_inner));
    let exts = der_tlv(0xA3, &der_tlv(0x30, &[bc, ku, eku, san].concat()));

    sign_cert(
        serial,
        &issuer,
        &subject,
        subject_key,
        issuer_key,
        &alg_id,
        &exts,
    )
}

fn sign_cert(
    serial: u8,
    issuer: &[u8],
    subject: &[u8],
    subject_key: &MlDsaKey,
    issuer_key: &MlDsaKey,
    alg_id: &[u8],
    exts: &[u8],
) -> CertificateDer<'static> {
    let mut tbs_inner = Vec::new();
    // [0] EXPLICIT version v3 (INTEGER 2)
    tbs_inner.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
    // serialNumber
    tbs_inner.extend_from_slice(&[0x02, 0x01, serial]);
    // signature AlgorithmIdentifier
    tbs_inner.extend_from_slice(alg_id);
    // issuer
    tbs_inner.extend_from_slice(issuer);
    // validity
    tbs_inner.extend_from_slice(&der_validity());
    // subject
    tbs_inner.extend_from_slice(subject);
    // subjectPublicKeyInfo
    tbs_inner.extend_from_slice(&subject_key.public_key().spki_der());
    // [3] EXPLICIT extensions
    tbs_inner.extend_from_slice(exts);

    let tbs = der_tlv(0x30, &tbs_inner);
    let sig = issuer_key.sign(&tbs).unwrap();
    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(alg_id);
    cert_inner.extend_from_slice(&der_bit_string(&sig));
    CertificateDer::from(der_tlv(0x30, &cert_inner))
}

fn private_key_der(key: &MlDsaKey) -> PrivateKeyDer<'static> {
    let pem = key.to_pkcs8_pem().unwrap();
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap()
}

fn write_cert_pem(path: &Path, cert: &CertificateDer<'static>) {
    fs::write(path, pem_encode("CERTIFICATE", cert.as_ref())).unwrap();
}

fn reserve_loopback_port() -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn send_https(
    addr: SocketAddr,
    client_cfg: Arc<ClientConfig>,
    method: Method,
    path: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(client_cfg)
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let negotiated = tls.get_ref().1.negotiated_key_exchange_group();
    assert!(
        matches!(
            negotiated.map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768 | rustls::NamedGroup::MLKEM1024)
        ),
        "expected PQ key exchange group, got {negotiated:?}"
    );
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1");
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    let req = builder.body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    conn_task.abort();
    (status, bytes)
}

async fn send_plain_http(addr: SocketAddr, path: &str) -> Result<(StatusCode, Vec<u8>), String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
            .await
            .map_err(|e| e.to_string())?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, "127.0.0.1")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes()
        .to_vec();
    conn_task.abort();
    Ok((status, bytes))
}

#[tokio::test]
async fn pq_tls_mtls_split_listeners_and_keep_alive_shutdown() {
    let identity = MirrorIdentity::new("54321.1001", "54321.1002", 1).unwrap();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let log_op = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());

    let dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &dir.path().join("public"),
        &dir.path().join("private/ticket.key"),
        identity.clone(),
        mirror_signer,
        vec![ca_key.public_key().clone()],
        Some(log_op.public_key().clone()),
    )
    .unwrap();

    // Build distinct ML-DSA internal roots and server/client leaf certificates.
    let server_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let server_root_cert = build_ca_cert("mtc-test-server-root", 1, &server_root_key);
    let client_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let client_root_cert = build_ca_cert("mtc-test-client-root", 2, &client_root_key);

    let submit_leaf_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let submit_leaf_cert = build_leaf_cert(
        "submit.mtc.test",
        3,
        &submit_leaf_key,
        "mtc-test-server-root",
        &server_root_key,
        true,
    );
    let public_leaf_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let public_leaf_cert = build_leaf_cert(
        "public.mtc.test",
        4,
        &public_leaf_key,
        "mtc-test-server-root",
        &server_root_key,
        true,
    );
    let ca_client_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let ca_client_cert = build_leaf_cert(
        "ca-client.mtc.test",
        5,
        &ca_client_key,
        "mtc-test-client-root",
        &client_root_key,
        false,
    );

    let mut client_roots = RootCertStore::empty();
    client_roots.add(client_root_cert).unwrap();
    let submit_tls = Arc::new(
        build_server_config(
            vec![submit_leaf_cert],
            private_key_der(&submit_leaf_key),
            Some(client_roots),
        )
        .unwrap(),
    );
    let public_tls = Arc::new(
        build_server_config(
            vec![public_leaf_cert],
            private_key_der(&public_leaf_key),
            None,
        )
        .unwrap(),
    );

    let submit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let submit_addr = submit_listener.local_addr().unwrap();
    let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public_listener.local_addr().unwrap();

    let (shutdown_tx, mut submit_rx) = tokio::sync::watch::channel(false);
    let mut public_rx = submit_rx.clone();

    let submit_task = tokio::spawn(serve_tls_until(
        submit_listener,
        submit_tls,
        handle.submission_router(),
        MAX_SUBMIT_CONNECTIONS,
        Duration::from_secs(2),
        async move {
            let _ = submit_rx.wait_for(|&s| s).await;
        },
    ));
    let public_task = tokio::spawn(serve_tls_until(
        public_listener,
        public_tls,
        handle.public_router(),
        MAX_PUBLIC_CONNECTIONS,
        Duration::from_secs(2),
        async move {
            let _ = public_rx.wait_for(|&s| s).await;
        },
    ));

    let mut server_roots = RootCertStore::empty();
    server_roots.add(server_root_cert.clone()).unwrap();
    let pq_client_no_auth = Arc::new(build_client_config(server_roots.clone(), None).unwrap());
    let pq_client_mtls = Arc::new(
        build_client_config(
            server_roots.clone(),
            Some((vec![ca_client_cert], private_key_der(&ca_client_key))),
        )
        .unwrap(),
    );

    // 1. Classical-only TLS 1.3 client (X25519 only, no ML-KEM) MUST fail handshake.
    let classical_provider = Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    });
    let classical_client = Arc::new(
        ClientConfig::builder_with_provider(classical_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(server_roots)
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(public_addr).await.unwrap();
    assert!(
        TlsConnector::from(classical_client)
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
            .is_err(),
        "classical-only key exchange must be rejected fail-closed"
    );

    // 2. Submission listener requires mTLS: PQ client WITHOUT client cert fails with CertificateRequired.
    assert_mtls_rejected_with_alert(
        submit_addr,
        Arc::clone(&pq_client_no_auth),
        rustls::AlertDescription::CertificateRequired,
        "no client cert",
    )
    .await;

    // 3. Submission listener with valid mTLS client cert succeeds for signed landmarks.
    let cose = sign_landmarks_cose(&log_op, identity.log_origin(), b"0\n0 0\n").unwrap();
    let (status, _) = send_https(
        submit_addr,
        Arc::clone(&pq_client_mtls),
        Method::POST,
        "/mtc/mirror/landmarks",
        Some(COSE_SIGN1_MEDIA_TYPE),
        cose,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 4. Public listener rejects all POST /mtc/mirror/* with 404, and serves GET /landmarks.
    for path in [
        "/mtc/mirror/add-checkpoint",
        "/mtc/mirror/add-entries",
        "/mtc/mirror/sign-subtree",
        "/mtc/mirror/landmarks",
    ] {
        let (status, _) = send_https(
            public_addr,
            Arc::clone(&pq_client_no_auth),
            Method::POST,
            path,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "public POST {path}");
    }

    // 5. Establish a keep-alive connection to public listener, verify GET, then drain on shutdown.
    let tcp = TcpStream::connect(public_addr).await.unwrap();
    let tls = TlsConnector::from(pq_client_no_auth)
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(identity.ca_landmarks_path())
        .header(header::HOST, "127.0.0.1")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"0\n0 0\n");

    let _ = shutdown_tx.send(true);
    submit_task.await.unwrap().unwrap();
    public_task.await.unwrap().unwrap();

    // Keep-alive connection must be closed after graceful drain.
    let req2 = Request::builder()
        .method(Method::GET)
        .uri(identity.ca_landmarks_path())
        .header(header::HOST, "127.0.0.1")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let second = match sender.ready().await {
        Ok(()) => sender.send_request(req2).await,
        Err(err) => Err(err),
    };
    assert!(
        second.is_err(),
        "keep-alive connection must not remain open after shutdown"
    );
    conn_task.abort();
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn daemon_split_listeners_permissions_relative_ticket_and_sigterm_drain() {
    use std::os::unix::fs::PermissionsExt;

    let bin = env!("CARGO_BIN_EXE_activity-mtcd");
    let root = tempfile::tempdir().unwrap();
    let public_dir = root.path().join("public");
    let private_dir = root.path().join("private");
    fs::create_dir_all(&private_dir).unwrap();
    fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let log_op = MlDsaKey::generate(MlDsaLevel::L87).unwrap();

    let server_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let server_root_cert = build_ca_cert("mtcd-bin-server-root", 1, &server_root_key);
    let client_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let client_root_cert = build_ca_cert("mtcd-bin-client-root", 2, &client_root_key);

    let submit_tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let submit_tls_cert = build_leaf_cert(
        "submit.mtcd.local",
        3,
        &submit_tls_key,
        "mtcd-bin-server-root",
        &server_root_key,
        true,
    );
    let public_tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let public_tls_cert = build_leaf_cert(
        "public.mtcd.local",
        4,
        &public_tls_key,
        "mtcd-bin-server-root",
        &server_root_key,
        true,
    );
    let ca_client_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let ca_client_cert = build_leaf_cert(
        "ca.mtcd.local",
        5,
        &ca_client_key,
        "mtcd-bin-client-root",
        &client_root_key,
        false,
    );

    let mirror_key_path = private_dir.join("mirror.pem");
    let submit_key_path = private_dir.join("submit.key.pem");
    let public_key_path = private_dir.join("public.key.pem");
    mirror_key.write_pem_file(&mirror_key_path).unwrap();
    submit_tls_key.write_pem_file(&submit_key_path).unwrap();
    public_tls_key.write_pem_file(&public_key_path).unwrap();

    let ca_spki_path = root.path().join("ca.spki.pem");
    let log_op_spki_path = root.path().join("log-op.spki.pem");
    let server_root_path = root.path().join("server-root.pem");
    let client_root_path = root.path().join("client-root.pem");
    let submit_cert_path = root.path().join("submit.cert.pem");
    let public_cert_path = root.path().join("public.cert.pem");
    fs::write(&ca_spki_path, ca_key.public_key().to_spki_pem()).unwrap();
    fs::write(&log_op_spki_path, log_op.public_key().to_spki_pem()).unwrap();
    write_cert_pem(&server_root_path, &server_root_cert);
    write_cert_pem(&client_root_path, &client_root_cert);
    write_cert_pem(&submit_cert_path, &submit_tls_cert);
    write_cert_pem(&public_cert_path, &public_tls_cert);

    // 1. Bad private key permissions (0644) fail closed on daemon startup.
    fs::set_permissions(&mirror_key_path, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_perm_status = Command::new(bin)
        .args([
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-key",
            mirror_key_path.to_str().unwrap(),
            "--ca-public",
            ca_spki_path.to_str().unwrap(),
            "--allow-software-signer-in-production",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(
        !bad_perm_status.success(),
        "0644 mirror key must fail closed on startup"
    );
    fs::set_permissions(&mirror_key_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 2. Bare relative `--ticket-key ticket.key` in a 0755 working directory fails closed
    //    (verifying absolutization before check_private_dir_permissions).
    let loose_cwd = root.path().join("loose-cwd");
    fs::create_dir_all(&loose_cwd).unwrap();
    fs::set_permissions(&loose_cwd, fs::Permissions::from_mode(0o755)).unwrap();
    let rel_ticket_status = Command::new(bin)
        .current_dir(&loose_cwd)
        .args([
            "--dir",
            public_dir.to_str().unwrap(),
            "--ticket-key",
            "ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-key",
            mirror_key_path.to_str().unwrap(),
            "--ca-public",
            ca_spki_path.to_str().unwrap(),
            "--allow-software-signer-in-production",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(
        !rel_ticket_status.success(),
        "bare relative ticket.key inside 0755 cwd must fail closed"
    );

    // 3. Start full split-listener daemon (non-32473 PEN, separate PQ-TLS + submit mTLS + admin).
    let submit_addr = reserve_loopback_port();
    let public_addr = reserve_loopback_port();
    let admin_addr = reserve_loopback_port();

    let child = Command::new(bin)
        .args([
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--log-number",
            "2",
            "--mirror-key",
            mirror_key_path.to_str().unwrap(),
            "--ca-public",
            ca_spki_path.to_str().unwrap(),
            "--log-operator-spki",
            log_op_spki_path.to_str().unwrap(),
            "--listen",
            &submit_addr.to_string(),
            "--submit-cert",
            submit_cert_path.to_str().unwrap(),
            "--submit-key",
            submit_key_path.to_str().unwrap(),
            "--submit-client-auth-root",
            client_root_path.to_str().unwrap(),
            "--public-listen",
            &public_addr.to_string(),
            "--public-cert",
            public_cert_path.to_str().unwrap(),
            "--public-key",
            public_key_path.to_str().unwrap(),
            "--admin-listen",
            &admin_addr.to_string(),
            "--shutdown-timeout-secs",
            "5",
            "--allow-software-signer-in-production",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Ensure child is cleaned up if any assertion panics.
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut guard = ChildGuard(child);

    // Poll /healthz on --admin-listen until ready.
    let start = Instant::now();
    loop {
        if let Ok((status, body)) = send_plain_http(admin_addr, "/healthz").await
            && status == StatusCode::OK
        {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({ "status": "ok" })
            );
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "activity-mtcd did not become healthy in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (status, ready_body) = send_plain_http(admin_addr, "/readyz").await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let ready: serde_json::Value = serde_json::from_slice(&ready_body).unwrap();
    assert_eq!(ready["ready"], true);

    // Build PQ-TLS clients trusting server_root_path.
    let server_roots = load_root_store(&server_root_path).unwrap();
    let public_client = Arc::new(build_client_config(server_roots.clone(), None).unwrap());
    let submit_client = Arc::new(
        build_client_config(
            server_roots.clone(),
            Some((vec![ca_client_cert], private_key_der(&ca_client_key))),
        )
        .unwrap(),
    );
    // Untrusted client cert from a separate client-auth root (e.g. RA->CA root).
    let wrong_client_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let wrong_client_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let wrong_client_cert = build_leaf_cert(
        "ra.mtcd.local",
        6,
        &wrong_client_key,
        "other-client-root",
        &wrong_client_root_key,
        false,
    );
    let wrong_submit_client = Arc::new(
        build_client_config(
            server_roots,
            Some((vec![wrong_client_cert], private_key_der(&wrong_client_key))),
        )
        .unwrap(),
    );

    // Submission listener MUST reject unauthenticated (CertificateRequired) and
    // wrong-root (UnknownCA) clients with exact TLS mTLS alerts.
    assert_mtls_rejected_with_alert(
        submit_addr,
        Arc::clone(&public_client),
        rustls::AlertDescription::CertificateRequired,
        "no client cert",
    )
    .await;
    assert_mtls_rejected_with_alert(
        submit_addr,
        wrong_submit_client,
        rustls::AlertDescription::UnknownCA,
        "wrong client-auth root",
    )
    .await;

    // Public listener MUST return 404 for every POST /mtc/mirror/* route.
    for path in [
        "/mtc/mirror/add-checkpoint",
        "/mtc/mirror/add-entries",
        "/mtc/mirror/sign-subtree",
        "/mtc/mirror/landmarks",
    ] {
        let (status, _) = send_https(
            public_addr,
            Arc::clone(&public_client),
            Method::POST,
            path,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "public POST {path}");
    }

    // Dynamic public CA route for 54321.1001/2 serves landmarks.
    let (status, body) = send_https(
        public_addr,
        Arc::clone(&public_client),
        Method::GET,
        "/mtc/ca/54321.1001/2/landmarks",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"0\n0 0\n");

    // Authenticated POST /mtc/mirror/landmarks succeeds over mTLS on --listen.
    let origin = "oid/1.3.6.1.4.1.54321.1001.0.2";
    let cose = sign_landmarks_cose(&log_op, origin, b"0\n0 0\n").unwrap();
    let (status, _) = send_https(
        submit_addr,
        submit_client,
        Method::POST,
        "/mtc/mirror/landmarks",
        Some(COSE_SIGN1_MEDIA_TYPE),
        cose,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Admin /metrics reflects the submission counter and committed tree size.
    let (status, metrics_body) = send_plain_http(admin_addr, "/metrics").await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let metrics_text = String::from_utf8(metrics_body).unwrap();
    assert!(metrics_text.contains("mtcd_committed_tree_size 0\n"));
    assert!(
        metrics_text.contains("mtcd_submissions_total{endpoint=\"landmarks\",status=\"200\"} 1\n")
    );
    assert!(!PROMETHEUS_CONTENT_TYPE.is_empty());

    // 4. Send SIGTERM and verify activity-mtcd drains and exits cleanly with status 0.
    let pid = guard.0.id().to_string();
    let kill_status = Command::new("/bin/kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap();
    assert!(kill_status.success());

    let drain_start = Instant::now();
    let exit_status = loop {
        if let Some(status) = guard.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            drain_start.elapsed() < Duration::from_secs(5),
            "activity-mtcd did not drain cleanly on SIGTERM within 5s"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        exit_status.success(),
        "activity-mtcd must exit 0 after SIGTERM graceful drain, got {exit_status:?}"
    );
}

fn error_has_tls_alert(
    err: &(dyn std::error::Error + 'static),
    expected: rustls::AlertDescription,
) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(rustls::Error::AlertReceived(alert)) = e.downcast_ref::<rustls::Error>()
            && *alert == expected
        {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && error_has_tls_alert(inner, expected)
        {
            return true;
        }
        cur = e.source();
    }
    false
}

async fn assert_mtls_rejected_with_alert(
    addr: SocketAddr,
    client: Arc<ClientConfig>,
    expected_alert: rustls::AlertDescription,
    label: &str,
) {
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("tcp connect timeout")
        .expect("tcp connect must succeed before mTLS alert");
    let tls_res = tokio::time::timeout(
        Duration::from_secs(5),
        TlsConnector::from(client).connect(ServerName::try_from("127.0.0.1").unwrap(), tcp),
    )
    .await
    .expect("tls connect timeout");
    let saw_expected_alert = match tls_res {
        Err(err) => error_has_tls_alert(&err, expected_alert),
        Ok(tls) => {
            // In TLS 1.3 the server validates the client's Certificate/CertificateVerify
            // after sending ServerFinished, so the fatal mTLS alert arrives during the
            // first read on the HTTP/1.1 connection driver.
            let (mut sender, conn) = tokio::time::timeout(
                Duration::from_secs(5),
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)),
            )
            .await
            .expect("h1 handshake timeout")
            .expect("h1 handshake");
            let conn_task = tokio::spawn(conn);
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mtc/mirror/landmarks")
                .header(header::HOST, "127.0.0.1")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp_res = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
                .await
                .expect("send_request timeout");
            assert!(
                resp_res.is_err(),
                "submit mTLS listener unexpectedly returned HTTP response for {label}"
            );
            let conn_res = tokio::time::timeout(Duration::from_secs(5), conn_task)
                .await
                .expect("conn driver timeout")
                .expect("conn task join");
            let resp_is_alert = resp_res
                .as_ref()
                .err()
                .is_some_and(|e| error_has_tls_alert(e, expected_alert));
            let conn_is_alert = conn_res
                .as_ref()
                .err()
                .is_some_and(|e| error_has_tls_alert(e, expected_alert));
            resp_is_alert || conn_is_alert
        }
    };
    assert!(
        saw_expected_alert,
        "submit mTLS listener must reject {label} with TLS alert {expected_alert:?}"
    );
}

/// One TLS handshake over loopback, from the client's view.
async fn tls_handshake(
    server: Arc<rustls::ServerConfig>,
    client: Arc<ClientConfig>,
) -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (server_io, _) = listener.accept().await.unwrap();
        let _ = tokio_rustls::TlsAcceptor::from(server)
            .accept(server_io)
            .await;
    });
    let client_io = TcpStream::connect(addr).await.unwrap();
    let result = TlsConnector::from(client)
        .connect(ServerName::try_from("localhost").unwrap(), client_io)
        .await
        .map(|_| ())
        .map_err(|err| err.to_string());
    server_task.await.unwrap();
    result
}

/// A chain loaded from disk is served whole: a client that trusts only the root
/// reaches the leaf through the intermediate, and can't without it.
#[tokio::test]
async fn server_chain_with_intermediate_verifies_to_the_root() {
    let dir = tempfile::tempdir().unwrap();
    let root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let inter_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let leaf_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let root = build_ca_cert("chain-root", 1, &root_key);
    let inter = build_intermediate_cert("chain-inter", 2, &inter_key, "chain-root", &root_key);
    let leaf = build_leaf_cert("chain-leaf", 3, &leaf_key, "chain-inter", &inter_key, true);

    let root_path = dir.path().join("root.pem");
    let leaf_only = dir.path().join("leaf.pem");
    let full_chain = dir.path().join("chain.pem");
    let key_path = dir.path().join("leaf.key");
    write_cert_pem(&root_path, &root);
    write_cert_pem(&leaf_only, &leaf);
    fs::write(
        &full_chain,
        format!(
            "{}{}",
            pem_encode("CERTIFICATE", leaf.as_ref()),
            pem_encode("CERTIFICATE", inter.as_ref())
        ),
    )
    .unwrap();
    leaf_key.write_pem_file(&key_path).unwrap();

    let client = Arc::new(build_client_config(load_root_store(&root_path).unwrap(), None).unwrap());
    let (server, _) = load_server_tls(&full_chain, &key_path, None).unwrap();
    tls_handshake(server, Arc::clone(&client)).await.unwrap();

    let (server, _) = load_server_tls(&leaf_only, &key_path, None).unwrap();
    let err = tls_handshake(server, client).await.unwrap_err();
    assert!(err.contains("UnknownIssuer"), "{err}");
}
