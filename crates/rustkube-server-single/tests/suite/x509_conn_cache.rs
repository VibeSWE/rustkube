//! Authn is a trust boundary (integration rulebook policy 2.2): the shipped
//! server memoizes a successful X.509 client-certificate authentication per
//! TLS connection, so these negative/positive checks drive real keep-alive
//! connections against the in-process `SingleNodeServer` HTTPS stack:
//! a certificate TLS accepts but authn rejects is `401` on EVERY request
//! of one connection (a failure is never memoized as a success, nor
//! downgraded to anonymous), a valid bearer token still authenticates each
//! request beside it, and a valid certificate keeps its exact identity
//! across requests of one connection.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpStream;

use super::raw_https_post_json;

const SSR: &str = "/apis/authentication.k8s.io/v1/selfsubjectreviews";
const SSR_BODY: &str = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#;

/// One mTLS HTTP/1.1 keep-alive connection presenting `cert_pem`/`key_pem`.
struct Conn {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    port: u16,
}

impl Conn {
    async fn open(addr: SocketAddr, ca_pem: &str, cert_pem: &str, key_pem: &str) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap() {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        let certs: Vec<CertificateDer<'static>> = rk_authn::decode_pem_all(cert_pem, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let key = rk_authn::decode_pem_single_secret(key_pem, "PRIVATE KEY").unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                certs,
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("TLS must accept the certificate (authn is deferred)");
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ignored = conn.await;
        });
        Self {
            sender,
            port: addr.port(),
        }
    }

    /// POSTs a `SelfSubjectReview` on this connection (optionally with a
    /// bearer token) and returns the status and JSON body.
    async fn self_subject_review(&mut self, bearer: Option<&str>) -> (u16, Value) {
        self.sender
            .ready()
            .await
            .expect("keep-alive connection reused");
        let mut b = Request::builder()
            .method("POST")
            .uri(SSR)
            .header("host", format!("127.0.0.1:{}", self.port))
            .header("accept", "application/json")
            .header("content-type", "application/json");
        if let Some(token) = bearer {
            b = b.header("authorization", format!("Bearer {token}"));
        }
        let resp = self
            .sender
            .send_request(
                b.body(Full::new(Bytes::from_static(SSR_BODY.as_bytes())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x509_conn_memo_never_memoizes_rejected_certs_and_keeps_valid_identity() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle.kubeconfig_path()).unwrap(),
    )
    .unwrap();

    // A real ServiceAccount token for the bearer fallback.
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca_pem,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "TokenRequest: {body}");
    let token = serde_json::from_str::<Value>(&body).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Issued by the cluster's own client CA, so TLS (deferred verification)
    // completes, but serverAuth-only: x509 authn must reject it.
    let cluster_ca = handle.pki().signing_ca().unwrap();
    let server_only = cluster_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server(
                "kubernetes-admin",
                vec!["localhost".to_owned()],
                Vec::new(),
            ),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let mut bad = Conn::open(addr, &ca_pem, &server_only.cert_pem, &server_only.key_pem).await;
    for i in 0..3 {
        let (code, body) = bad.self_subject_review(None).await;
        assert_eq!(
            code, 401,
            "request {i} on the rejected-cert connection: {body}"
        );
        let (code, body) = bad.self_subject_review(Some(&token)).await;
        assert_eq!(
            code, 201,
            "bearer beside a rejected cert, request {i}: {body}"
        );
        assert_eq!(
            body["status"]["userInfo"]["username"], "system:serviceaccount:default:default",
            "{body}"
        );
    }

    // A valid client certificate keeps one exact identity across requests
    // of one connection (and on a second connection).
    let alice = cluster_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("x509-memo-alice", vec!["memo-devs".to_owned()]),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let mut first: Option<Value> = None;
    for _conn in 0..2 {
        let mut good = Conn::open(addr, &ca_pem, &alice.cert_pem, &alice.key_pem).await;
        for i in 0..3 {
            let (code, body) = good.self_subject_review(None).await;
            assert_eq!(code, 201, "valid cert request {i}: {body}");
            let user = body["status"]["userInfo"].clone();
            assert_eq!(user["username"], "x509-memo-alice", "{body}");
            assert!(
                user["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|g| g == "memo-devs"),
                "{body}"
            );
            match &first {
                None => first = Some(user),
                Some(f) => assert_eq!(&user, f, "identity changed across requests"),
            }
        }
    }
    handle.shutdown().await.unwrap();
}
