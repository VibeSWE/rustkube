//! F-244 (rc7 RC7-03): a joined worker's kubelet endpoint authenticates
//! client certificates with [`ClientCertAuthenticator`] (its own client CA)
//! THROUGH the TLS connection's X.509 memo, like the API server and the
//! embedded node: repeated requests on one keep-alive connection verify the
//! chain once; another certificate on another connection gets its own memo.

use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::Mutex;

use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SignedCertificate, SystemClock};
use rk_client_api::Identity;
use rk_kubelet_streaming::auth::{
    AuthzAttrs, Credentials, KubeletAuthenticator, KubeletAuthorizer,
};
use rk_kubelet_streaming::backend::{BoxFuture, ConfinedLogTarget, ProcessIo, StreamingBackend};
use rk_kubelet_streaming::{
    BackendError, ContainerRef, KubeletServer, PodRef, StreamRequest, TlsMaterial,
};
use rustkube::agent::kubelet_endpoint::ClientCertAuthenticator;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

/// The shipped worker authenticator, recording per request the connection
/// memo it was handed: `(memo address, full verifications, warm)`.
struct Recording {
    inner: ClientCertAuthenticator,
    seen: Mutex<Vec<(usize, u64, bool)>>,
}

impl Recording {
    fn last(&self) -> (usize, u64, bool) {
        *self
            .seen
            .lock()
            .unwrap()
            .last()
            .expect("a request was authenticated")
    }
}

impl KubeletAuthenticator for Recording {
    fn authenticate(&self, creds: &Credentials<'_>) -> Result<Identity, String> {
        let res = self.inner.authenticate(creds);
        let memo = creds
            .x509_cache
            .expect("the listener hands every request its connection memo");
        self.seen.lock().unwrap().push((
            std::ptr::from_ref(memo).addr(),
            memo.full_verifications(),
            memo.is_warm(),
        ));
        res
    }
}

struct AllowAll;

impl KubeletAuthorizer for AllowAll {
    fn authorize(&self, _identity: &Identity, _attrs: &AuthzAttrs<'_>) -> bool {
        true
    }
}

struct NoBackend;

impl StreamingBackend for NoBackend {
    fn exec<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async { Err(BackendError::not_found("unused")) })
    }
    fn attach<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async { Err(BackendError::not_found("unused")) })
    }
    fn dial<'a>(
        &'a self,
        _pod: &'a PodRef,
        _port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(async { Err(BackendError::not_found("unused")) })
    }
    fn log_target(
        &self,
        _target: &ContainerRef,
        _previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        Err(BackendError::not_found("unused"))
    }
}

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

/// One keep-alive mTLS connection to `addr` presenting `client`.
async fn connect(addr: SocketAddr, ca: &ClusterCa, client: &SignedCertificate) -> Tls {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(client.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// `GET /healthz` on the kept-alive `s`; reads exactly one response
/// (headers + `Content-Length` body) and returns its status.
async fn healthz(s: &mut Tls) -> u16 {
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let n = s.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed mid-response: {buf:?}");
        buf.extend_from_slice(chunk.get(..n).unwrap());
        let text = String::from_utf8_lossy(&buf).into_owned();
        let Some(end) = text.find("\r\n\r\n") else {
            continue;
        };
        let len: usize = text
            .get(..end)
            .unwrap()
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().unwrap())
            })
            .unwrap_or(0);
        if buf.len() >= end + 4 + len {
            return text.split(' ').nth(1).unwrap().parse().unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_kubelet_endpoint_authenticates_through_the_connection_x509_memo() {
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let serving = ca
        .sign_leaf(
            &LeafCertSpec::server(
                "kubelet",
                vec!["localhost".to_owned()],
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            &SystemClock,
        )
        .unwrap();
    let client = |cn: &str| {
        ca.sign_leaf(
            &LeafCertSpec::client(cn, vec!["system:masters".to_owned()]),
            &SystemClock,
        )
        .unwrap()
    };
    let (alice, bob) = (client("memo-alice"), client("memo-bob"));
    let authn = Arc::new(Recording {
        inner: ClientCertAuthenticator::new(&[ca.cert_der().to_vec()]).unwrap(),
        seen: Mutex::default(),
    });
    let server = KubeletServer::new(
        "memo-node",
        TlsMaterial {
            cert_chain: vec![CertificateDer::from(serving.cert_der.clone())],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(serving.key_pkcs8_der.to_vec())),
            client_ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
        },
        Arc::clone(&authn) as Arc<dyn KubeletAuthenticator>,
        Arc::new(AllowAll),
        Arc::new(NoBackend),
    )
    .unwrap()
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();
    let addr = server.local_addr();

    // One keep-alive connection: the chain is verified once, then served
    // from that connection's memo.
    let mut a = connect(addr, &ca, &alice).await;
    for i in 0..3 {
        assert_eq!(healthz(&mut a).await, 200, "precondition: request {i}");
    }
    let (memo_a, verified, warm) = authn.last();
    assert!(
        warm && verified == 1,
        "the worker authenticator must verify through the connection memo \
         (once per connection): verifications {verified}, warm {warm}"
    );
    assert!(
        authn
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|&(m, _, _)| m == memo_a),
        "every request of one connection gets that connection's memo"
    );

    // Another certificate, another connection: its own memo.
    let mut b = connect(addr, &ca, &bob).await;
    assert_eq!(healthz(&mut b).await, 200, "precondition: bob");
    let (memo_b, verified, _) = authn.last();
    assert_ne!(memo_b, memo_a, "memos are never shared across connections");
    assert_eq!(verified, 1, "bob's chain verified on bob's connection");
    assert_eq!(healthz(&mut a).await, 200);
    assert_eq!(
        authn.last(),
        (memo_a, 1, true),
        "untouched by bob's connection"
    );

    server.shutdown().await;
}
