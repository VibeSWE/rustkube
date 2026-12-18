use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt as _, Full};
use hyper::server::conn::http1 as srv_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use rk_apiserver::{Authenticator as _, BoundObjectSource, ChainAuthenticator, Credentials};
use rk_authn::{
    AuthenticationConfiguration, AuthenticatorChain, CaBootstrapConfig, Clock as _, ClusterCa,
    LeafCertSpec, SystemClock,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::TempDir;
use tokio::net::TcpListener;

use super::*;

#[path = "props.rs"]
mod props;

/// Minimal base64url (no padding) encoder for test JWKs and ES256 JWTs.
fn b64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
    }
    let rem = chunks.remainder();
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn generate_es256_jwk(kid: &str) -> (EcdsaKeyPair, serde_json::Value) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": kid,
        "x": b64url(&pub_bytes[1..33]),
        "y": b64url(&pub_bytes[33..65]),
    });
    (kp, jwk)
}

fn sign_es256_jwt(kp: &EcdsaKeyPair, kid: &str, claims: &serde_json::Value) -> String {
    let hdr = b64url(
        serde_json::json!({"alg":"ES256","typ":"JWT","kid":kid})
            .to_string()
            .as_bytes(),
    );
    let pay = b64url(claims.to_string().as_bytes());
    let signing_input = format!("{hdr}.{pay}");
    let sig = kp
        .sign(&SystemRandom::new(), signing_input.as_bytes())
        .unwrap();
    format!("{signing_input}.{}", b64url(sig.as_ref()))
}

#[derive(Debug)]
struct EmptyBoundSource;

impl BoundObjectSource for EmptyBoundSource {
    fn prefetch<'a>(
        &'a self,
        _claims: &'a rk_authn::KubernetesClaims,
    ) -> rk_apiserver::auth::BoundFuture<'a> {
        Box::pin(async { Ok(rk_apiserver::BoundObjects::default()) })
    }
}

#[test]
fn anonymous_path_condition_matching() {
    assert!(is_anonymous_path_allowed("/anything", &[]));
    let root = vec!["/".to_owned()];
    assert!(is_anonymous_path_allowed("/api/v1/pods", &root));

    let conds = vec!["/healthz".to_owned(), "/livez/".to_owned()];
    assert!(is_anonymous_path_allowed("/healthz", &conds));
    assert!(is_anonymous_path_allowed("/healthz/ping", &conds));
    assert!(is_anonymous_path_allowed("/livez", &conds));
    assert!(is_anonymous_path_allowed("/livez/etcd", &conds));
    assert!(!is_anonymous_path_allowed("/healthzfoo", &conds));
    assert!(!is_anonymous_path_allowed("/healthz/../api", &conds));
    assert!(!is_anonymous_path_allowed("/healthz/%2e%2e/api", &conds));
    assert!(!is_anonymous_path_allowed("//healthz", &conds));
    assert!(!is_anonymous_path_allowed("/readyz", &conds));
    assert!(!is_anonymous_path_allowed("/api/v1/secrets", &conds));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_webhook_sender_drains_multiple_batches_on_shutdown() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_bg = Arc::clone(&received);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let rec_conn = Arc::clone(&rec_bg);
            // PERF-ALLOW(spawn-in-loop): test accept loop
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let rec_req = Arc::clone(&rec_conn);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        assert_eq!(parsed["kind"], "EventList");
                        assert_eq!(parsed["apiVersion"], "audit.k8s.io/v1");
                        for it in parsed["items"].as_array().unwrap() {
                            rec_req
                                .lock()
                                .unwrap()
                                .push(it["auditID"].as_str().unwrap().to_owned());
                        }
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(204)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    srv_http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });

    let ep = WebhookEndpoint::new(format!("http://{addr}/audit"), None, None, false).unwrap();
    let total = AUDIT_WEBHOOK_MAX_BATCH * 2 + 5;
    let (tx, rx) = mpsc::channel(total + 16);
    for i in 0..total {
        tx.send(format!(
            r#"{{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"e{i}"}}"#
        ))
        .await
        .unwrap();
    }
    let shutdown = rk_informer::ShutdownController::new();
    shutdown.shutdown();
    let task = spawn_audit_webhook_sender(ep, rx, shutdown.signal());
    task.await.unwrap();
    srv.abort();

    let got = received.lock().unwrap();
    let expected: Vec<String> = (0..total).map(|i| format!("e{i}")).collect();
    assert_eq!(*got, expected);
}

#[test]
fn audit_sink_counts_dropped_events_when_webhook_queue_is_full() {
    let (tx, mut rx) = mpsc::channel(2);
    let sink = AuditSink::new(0, None).unwrap().with_webhook(tx);
    assert!(sink.enabled());
    for i in 0..5 {
        sink.record_completion(crate::audit::AuditCompletion {
            username: format!("u{i}"),
            uid: String::new(),
            groups: Vec::new(),
            extra: std::collections::BTreeMap::new(),
            verb: "get".to_owned(),
            resource_request: false,
            api_group: String::new(),
            api_version: String::new(),
            resource: String::new(),
            subresource: String::new(),
            namespace: String::new(),
            name: String::new(),
            path: "/version".to_owned(),
            field_selector: String::new(),
            label_selector: String::new(),
            decision: crate::audit::AuditDecision::Allow,
            status_code: 200,
            duration: Duration::from_millis(1),
            reason: String::new(),
            access_review: None,
            annotations: std::collections::BTreeMap::new(),
            impersonated_user: None,
            impersonation_constraint: String::new(),
        });
    }
    assert_eq!(sink.webhook_dropped(), 3);
    assert!(rx.try_recv().is_ok());
    assert!(rx.try_recv().is_ok());
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn oidc_refresh_retains_existing_keys_on_empty_jwks_and_rejects_mismatch() {
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let leaf = ca
        .sign_leaf(
            &LeafCertSpec::server(
                "localhost",
                vec!["localhost".into()],
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            &SystemClock,
        )
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("https://localhost:{}", addr.port());

    let (kp, jwk) = generate_es256_jwk("k1");
    let jwks_state = Arc::new(Mutex::new(serde_json::json!({"keys": [jwk]}).to_string()));
    let jwks_bg = Arc::clone(&jwks_state);
    let disc_body = serde_json::json!({
        "issuer": format!("{base}/issuer"),
        "jwks_uri": format!("{base}/jwks"),
    })
    .to_string();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let disc_body = disc_body.clone();
            let jwks_conn = Arc::clone(&jwks_bg);
            // PERF-ALLOW(spawn-in-loop): test accept loop
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let disc_body = disc_body.clone();
                    let jwks_req = Arc::clone(&jwks_conn);
                    async move {
                        let body = if req.uri().path().ends_with("/openid-configuration") {
                            disc_body
                        } else {
                            jwks_req.lock().unwrap().clone()
                        };
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    srv_http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await,
                );
            });
        }
    });

    let make_auth = |url: String| {
        let cfg_json = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "AuthenticationConfiguration",
            "jwt": [{
                "issuer": {
                    "url": url,
                    "discoveryURL": format!("{base}/issuer"),
                    "certificateAuthority": ca.cert_pem(),
                    "audiences": ["k8s"],
                },
                "claimMappings": { "username": { "claim": "sub" } }
            }]
        })
        .to_string();
        let parsed = AuthenticationConfiguration::from_json(&cfg_json).unwrap();
        OidcJwtAuthenticator::new(parsed.jwt[0].clone(), Vec::new()).unwrap()
    };

    let matching = make_auth(format!("{base}/issuer"));
    refresh_oidc_authenticator(&matching, Duration::from_secs(5))
        .await
        .unwrap();

    let now = SystemClock.now_unix_secs();
    let jwt = sign_es256_jwt(
        &kp,
        "k1",
        &serde_json::json!({
            "iss": format!("{base}/issuer"),
            "sub": "alice",
            "aud": ["k8s"],
            "iat": now - 10,
            "exp": now + 300,
        }),
    );
    assert_eq!(
        matching
            .verify_token(&jwt, &[], &SystemClock)
            .unwrap()
            .identity
            .username,
        format!("{base}/issuer#alice")
    );

    // Transient empty JWKS must be rejected and MUST NOT wipe already-loaded keys.
    *jwks_state.lock().unwrap() = r#"{"keys":[]}"#.to_owned();
    let empty_err = refresh_oidc_authenticator(&matching, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(empty_err.contains("no supported verification keys"));
    assert!(matching.verify_token(&jwt, &[], &SystemClock).is_ok());

    // Issuer mismatch must be rejected.
    let mismatch = make_auth(format!("{base}/other-issuer"));
    let err = refresh_oidc_authenticator(&mismatch, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.contains("issuer mismatch"), "unexpected err: {err}");

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_authenticator_skips_non_bearer_and_strips_x509_provenance() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits_conn = Arc::clone(&hits_bg);
            // PERF-ALLOW(spawn-in-loop): test accept loop
            tokio::spawn(async move {
                let svc = service_fn(move |_req: http::Request<hyper::body::Incoming>| {
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    let resp = serde_json::json!({
                        "apiVersion": "authentication.k8s.io/v1",
                        "kind": "TokenReview",
                        "status": {
                            "authenticated": true,
                            "user": {
                                "username": "wh-user",
                                "extra": {
                                    EXTRA_CLIENT_CERT_SHA256: ["spoofed-sha"],
                                    EXTRA_CLIENT_CERT_PUBKEY_SHA256: ["spoofed-pk"],
                                    "custom.io/role": ["dev"],
                                }
                            }
                        }
                    })
                    .to_string();
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(resp)))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    srv_http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });

    let chain = Arc::new(ChainAuthenticator::new(
        AuthenticatorChain::new().with_allow_anonymous(false),
        Arc::new(EmptyBoundSource),
    ));
    let wh = Arc::new(WebhookTokenAuthenticator::new(
        WebhookEndpoint::new(format!("http://{addr}/review"), None, None, false).unwrap(),
        Duration::from_secs(2),
        Duration::ZERO,
    ));
    let ext = ExternalAuthenticator::new(chain, wh);

    for header in [
        None,
        Some(""),
        Some("Basic dXNlcjpwYXNz"),
        Some("Bearer"),
        Some("Bearer   "),
    ] {
        let creds = Credentials {
            authorization: header,
            ..Credentials::default()
        };
        assert!(ext.authenticate(&creds).await.is_err());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let creds = Credentials {
        authorization: Some("Bearer valid-tok"),
        ..Credentials::default()
    };
    let id = ext.authenticate(&creds).await.unwrap();
    assert_eq!(id.username, "wh-user");
    assert!(!id.extra.contains_key(EXTRA_CLIENT_CERT_SHA256));
    assert!(!id.extra.contains_key(EXTRA_CLIENT_CERT_PUBKEY_SHA256));
    assert_eq!(
        id.extra.get("custom.io/role"),
        Some(&vec!["dev".to_owned()])
    );
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn webhook_kubeconfig_supports_ca_file_mtls_and_current_context() {
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let srv_leaf = ca
        .sign_leaf(
            &LeafCertSpec::server(
                "localhost",
                vec!["localhost".into()],
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            &SystemClock,
        )
        .unwrap();
    let cli_leaf = ca
        .sign_leaf(
            &LeafCertSpec::client("webhook-client", Vec::new()),
            &SystemClock,
        )
        .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(ca.cert_pem(), "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(srv_leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let saw_client_cert = Arc::new(AtomicUsize::new(0));
    let saw_bg = Arc::clone(&saw_client_cert);
    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        if tls.get_ref().1.peer_certificates().is_some() {
            saw_bg.fetch_add(1, Ordering::SeqCst);
        }
        let svc = service_fn(|_req: http::Request<hyper::body::Incoming>| async move {
            Ok::<_, std::convert::Infallible>(
                http::Response::builder()
                    .status(200)
                    .body(Full::new(Bytes::from(r#"{"ok":true}"#)))
                    .unwrap(),
            )
        });
        drop(
            srv_http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await,
        );
    });

    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("ca.crt"), ca.cert_pem()).unwrap();
    std::fs::write(dir.path().join("client.crt"), &cli_leaf.cert_pem).unwrap();
    std::fs::write(dir.path().join("client.key"), cli_leaf.key_pem.as_str()).unwrap();
    let kc_path = dir.path().join("webhook.kubeconfig");
    std::fs::write(
        &kc_path,
        format!(
            r#"apiVersion: v1
kind: Config
current-context: prod
contexts:
- name: wrong
  context:
    cluster: bad-cluster
    user: no-user
- name: prod
  context:
    cluster: good-cluster
    user: mtls-user
clusters:
- name: bad-cluster
  cluster:
    server: https://127.0.0.1:1/nope
- name: good-cluster
  cluster:
    server: https://localhost:{}/hook
    certificate-authority: ca.crt
users:
- name: no-user
  user: {{}}
- name: mtls-user
  user:
    client-certificate: client.crt
    client-key: client.key
"#,
            addr.port()
        ),
    )
    .unwrap();

    let ep = WebhookEndpoint::from_kubeconfig_file(&kc_path).unwrap();
    let body = send_webhook_request(
        &ep,
        http::Method::POST,
        Bytes::from("{}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(body.as_ref(), br#"{"ok":true}"#);
    assert_eq!(saw_client_cert.load(Ordering::SeqCst), 1);
    drop(ep);
    srv.abort();

    // Reject insecure-skip-tls-verify and conflicting CA data + file.
    let insecure = r#"{"clusters":[{"name":"c","cluster":{"server":"https://localhost:8443","insecure-skip-tls-verify":true}}]}"#;
    assert!(WebhookEndpoint::parse_kubeconfig(insecure).is_err());
    let both_ca = r#"{"clusters":[{"name":"c","cluster":{"server":"https://localhost:8443","certificate-authority":"ca.crt","certificate-authority-data":"AAAA"}}]}"#;
    assert!(WebhookEndpoint::parse_kubeconfig(both_ca).is_err());
    let half_mtls = r#"{"clusters":[{"name":"c","cluster":{"server":"https://localhost:8443"}}],"users":[{"name":"u","user":{"client-certificate":"client.crt"}}]}"#;
    assert!(WebhookEndpoint::parse_kubeconfig(half_mtls).is_err());
}
