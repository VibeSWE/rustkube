//! `node_proxy` end to end: a real `rk-apiserver` HTTPS server (x509 authn,
//! `rk-authz` RBAC) in front of a real `rk-kubelet-streaming` `:10250` mTLS
//! kubelet, every certificate signed by a real `rk-authn` cluster CA.
//!
//! Covers `pods/log` (plain, `follow=true` live appends, container
//! selection, `204` for unscheduled pods, WebSocket `binary.k8s.io` /
//! `base64.binary.k8s.io` framing), `pods/exec` + `pods/attach` over
//! WebSocket `v5.channel.k8s.io` and SPDY/3.1 (stdin half-close,
//! stdout/stderr, PTY resize, exit `Status`), `pods/portforward` over
//! WebSocket and SPDY (live TCP bytes), WebSocket → SPDY translation for a
//! kubelet that refuses WebSockets (exec, attach, port-forward channel
//! framing and the SPDY tunnel; the transport is chosen before the single
//! upstream request), strict upstream `101` validation (`502`),
//! `pods|services|nodes/proxy` (credential / `X-Remote-*` / hop-by-hop
//! stripping, CORS policy dropped, `Location` rewrite, bare-root `301`,
//! `hostNetwork` refusal, a backend that stops reading an upload → prompt
//! `504`), `dryRun` refusal (even ahead of name validation) and `CONNECT`
//! admission over the decoded options before any lookup or dial (validators
//! inspect `command`; mutated `command` / `container` / `path` reach the
//! kubelet and backend), translated port-forward uploads after the backend
//! half-closed first, discovery / OpenAPI advertising the connect
//! subresources only with the node proxy, kubelet serving-certificate
//! verification (untrusted CA, mismatched SAN → `502`, nothing leaked), the
//! apiserver's kubelet client certificate being required by the kubelet,
//! and exact subresource RBAC (`401` / `403` before any storage read, TCP
//! accept or kubelet runtime call).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::large_futures,
    clippy::needless_pass_by_value,
    clippy::format_push_string,
    unreachable_pub,
    missing_docs
)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use rk_admission::{
    AdmissionAttributes, AdmissionError, AdmissionObject, AdmissionOperation, ConnectOptions,
};
use rk_api_meta::ObjectMeta;
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject};
use rk_apiserver::{
    AdmissionPlugin, ApiPipeline, ApiServer, ChainAuthenticator, EndpointTls,
    KUBELET_WEBSOCKETS_FEATURE, KubeletClientConfig, NodeProxy, NodeProxyConfig, ServerHandle,
    TlsConfig,
};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SignedCertificate, SystemClock};
use rk_authz::{AuthzRequest, RbacObjectCache, RbacSnapshot, ResourceAttrs};
use rk_kubelet_streaming::auth::{AuthzAdapter, ChainAuthenticator as KubeletAuthn};
use rk_kubelet_streaming::backend::BoxFuture;
use rk_kubelet_streaming::{
    BackendError, ConfinedLogTarget, ContainerRef, KubeletServer, PodRef, ProcessIo, ProcessStdio,
    StreamRequest, StreamingBackend, TlsMaterial,
};
use rk_mvcc_cacher::MvccCacher;
use rk_stream::channel::{CLOSE_CHANNEL, status};
use rk_stream::spdy::exec::ExecStreams;
use rk_stream::spdy::portforward as spdy_pf;
use rk_stream::spdy::session::{Session, SessionConfig};
use rk_stream::ws::channel::{ExecCodec, PortForwardCodec, PortForwardMsg, serve_exec};
use rk_stream::ws::frame::{Message, WsCodec};
use rk_stream::ws::handshake::generate_key;
use rk_stream::ws::tunnel::WsTunnel;
use rk_stream::{
    Channel, ChannelMsg, ChannelSet, Role, StreamOptions, StreamProtocol, TerminalSize,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const NODE: &str = "worker-1";

type Header<'a> = (&'a str, &'a str);
type Headers<'a> = Vec<Header<'a>>;
const USERS: [&str; 9] = [
    "pod-reader",
    "log-reader",
    "exec-creator",
    "exec-getter",
    "streamer",
    "proxier",
    "csr-streamer",
    "other-csr-streamer",
    "admin",
];

/// F-257: the kubelet-serving CSR the F-230 fixture files; `csr-streamer`
/// may `get` exactly this object, `other-csr-streamer` only another one.
const PENDING_SERVING_CSR: &str = "node-serving-unapproved-node-1";

// ---------------------------------------------------------------------------
// PKI + RBAC
// ---------------------------------------------------------------------------

fn key_of(c: &SignedCertificate) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_pkcs8_der.to_vec()))
}

fn cert_of(c: &SignedCertificate) -> CertificateDer<'static> {
    CertificateDer::from(c.cert_der.clone())
}

fn new_ca() -> ClusterCa {
    ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap()
}

fn server_cert(ca: &ClusterCa, dns: &[&str], ips: &[IpAddr]) -> SignedCertificate {
    ca.sign_leaf(
        &LeafCertSpec::server(
            "server",
            dns.iter().map(|s| (*s).to_owned()).collect(),
            ips.to_vec(),
        ),
        &SystemClock,
    )
    .unwrap()
}

/// The genuine serving certificate of `node`'s kubelet: `system:node:<node>`
/// with the node's name and 127.0.0.1 as SANs.
fn kubelet_cert(ca: &ClusterCa, node: &str) -> SignedCertificate {
    ca.sign_leaf(
        &LeafCertSpec::server(
            format!("system:node:{node}"),
            vec![node.to_owned(), "localhost".to_owned()],
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        ),
        &SystemClock,
    )
    .unwrap()
}

/// DER length octets of `len`.
fn der_len(len: usize) -> Vec<u8> {
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => vec![short],
        _ => {
            let bytes: Vec<u8> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|&b| b == 0)
                .collect();
            let mut out = vec![0x80 | u8::try_from(bytes.len()).unwrap()];
            out.extend(bytes);
            out
        }
    }
}

/// `(header length, total length)` of the DER TLV at the start of `der`.
fn der_tlv(der: &[u8]) -> (usize, usize) {
    let first = usize::from(der[1]);
    if first < 0x80 {
        return (2, 2 + first);
    }
    let n = first & 0x7f;
    let len = der[2..2 + n]
        .iter()
        .fold(0_usize, |acc, &b| (acc << 8) | usize::from(b));
    (2 + n, 2 + n + len)
}

/// A kubelet serving certificate of `ca` for `node` (DNS SAN `node`,
/// `127.0.0.1`) whose Subject carries TWO Common Names, both
/// `system:node:<node>` (an `O` attribute retyped to `CN`, the TBS re-signed
/// by `ca`): chain, address and every CN / SAN would match, only the CN
/// multiplicity is wrong.
fn multi_cn_kubelet_cert(ca: &ClusterCa, node: &str) -> SignedCertificate {
    const OID_O: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x0a];
    const OID_CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let cn = format!("system:node:{node}");
    let mut spec = LeafCertSpec::server(
        cn.clone(),
        vec![node.to_owned()],
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    spec.organizations = vec![cn];
    let mut signed = ca.sign_leaf(&spec, &SystemClock).unwrap();
    let der = signed.cert_der.clone();
    let subject = rk_authn::parse_certificate(&der).unwrap().subject_der;
    let at = der
        .windows(subject.len())
        .position(|w| w == subject)
        .unwrap();
    let o = subject.windows(5).position(|w| w == OID_O).unwrap();
    let (outer_hdr, _) = der_tlv(&der);
    let (_, tbs_len) = der_tlv(&der[outer_hdr..]);
    let mut tbs = der[outer_hdr..outer_hdr + tbs_len].to_vec();
    let rest = &der[outer_hdr + tbs_len..];
    let (_, alg_len) = der_tlv(rest);
    let alg = &rest[..alg_len];
    tbs[at - outer_hdr + o..at - outer_hdr + o + 5].copy_from_slice(&OID_CN);
    let rng = ring::rand::SystemRandom::new();
    let key = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        ca.key_pkcs8_der(),
        &rng,
    )
    .unwrap();
    let sig = key.sign(&rng, &tbs).unwrap();
    let mut bits = vec![0x03];
    bits.extend(der_len(sig.as_ref().len() + 1));
    bits.push(0);
    bits.extend_from_slice(sig.as_ref());
    let body: Vec<u8> = [tbs.as_slice(), alg, &bits].concat();
    let mut cert = vec![0x30];
    cert.extend(der_len(body.len()));
    cert.extend(body);
    let parsed = rk_authn::parse_certificate(&cert).unwrap();
    assert_eq!(parsed.subject_cn_count, 2, "two Subject CNs");
    signed.cert_pem = rk_authn::encode_pem("CERTIFICATE", &cert);
    signed.cert_der = cert;
    signed
}

fn client_cert(ca: &ClusterCa, user: &str, groups: &[&str]) -> SignedCertificate {
    ca.sign_leaf(
        &LeafCertSpec::client(user, groups.iter().map(|g| (*g).to_owned()).collect()),
        &SystemClock,
    )
    .unwrap()
}

/// `get` on the named `certificates.k8s.io` CSR (F-257 fixture).
fn csr_get(name: &str) -> PolicyRule {
    PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec!["certificates.k8s.io".to_owned()],
        resources: vec!["certificatesigningrequests".to_owned()],
        resource_names: vec![name.to_owned()],
        ..PolicyRule::default()
    }
}

fn streamer_rules() -> Vec<PolicyRule> {
    vec![
        rule(&["get"], &["pods/log"]),
        rule(
            &["get", "create"],
            &["pods/exec", "pods/attach", "pods/portforward"],
        ),
    ]
}

fn rule(verbs: &[&str], resources: &[&str]) -> PolicyRule {
    PolicyRule {
        verbs: Some(verbs.iter().map(|s| (*s).to_owned()).collect()),
        api_groups: vec![String::new()],
        resources: resources.iter().map(|s| (*s).to_owned()).collect(),
        ..PolicyRule::default()
    }
}

/// Exact per-user ClusterRoles, compiled by `rk-authz`.
fn rbac() -> RbacSnapshot {
    let with_csr = |name: &str| {
        let mut rules = streamer_rules();
        rules.push(csr_get(name));
        rules
    };
    let roles: [(&str, Vec<PolicyRule>); 8] = [
        ("pod-reader", vec![rule(&["get", "list"], &["pods"])]),
        ("log-reader", vec![rule(&["get"], &["pods", "pods/log"])]),
        ("exec-creator", vec![rule(&["create"], &["pods/exec"])]),
        ("exec-getter", vec![rule(&["get"], &["pods/exec"])]),
        ("streamer", streamer_rules()),
        ("csr-streamer", with_csr(PENDING_SERVING_CSR)),
        ("other-csr-streamer", with_csr("node-serving-other-node-1")),
        (
            "proxier",
            vec![rule(
                &["get", "create", "update", "patch", "delete"],
                &["pods/proxy", "services/proxy", "nodes/proxy"],
            )],
        ),
    ];
    let mut cache = RbacObjectCache::new();
    for (name, rules) in roles {
        cache.upsert_cluster_role(ClusterRole {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            rules: Some(rules),
            ..ClusterRole::default()
        });
        cache.upsert_cluster_role_binding(ClusterRoleBinding {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            subjects: vec![Subject {
                kind: "User".to_owned(),
                api_group: "rbac.authorization.k8s.io".to_owned(),
                name: name.to_owned(),
                ..Subject::default()
            }],
            role_ref: RoleRef {
                api_group: "rbac.authorization.k8s.io".to_owned(),
                kind: "ClusterRole".to_owned(),
                name: name.to_owned(),
            },
            ..ClusterRoleBinding::default()
        });
    }
    cache.compile()
}

/// `system:masters` short-circuit + the compiled `rk-authz` RBAC snapshot.
struct RbacAuthz {
    snap: RbacSnapshot,
    /// Every decision (user, verb, resource/subresource) for assertions.
    log: Arc<Mutex<Vec<String>>>,
}

impl rk_apiserver::Authorizer for RbacAuthz {
    fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
        let sub = if a.subresource.is_empty() {
            a.resource.to_owned()
        } else {
            format!("{}/{}", a.resource, a.subresource)
        };
        self.log
            .lock()
            .unwrap()
            .push(format!("{}:{}:{sub}", a.identity.username, a.verb));
        if a.identity.groups.iter().any(|g| g == "system:masters") {
            return rk_apiserver::Decision::Allow;
        }
        let res = ResourceAttrs::new(a.api_group, a.resource)
            .subresource(a.subresource)
            .name(a.name);
        let req = AuthzRequest::resource(rk_authz::user_info(a.identity), a.verb, a.namespace, res);
        if self.snap.authorize(&req) == rk_authz::Decision::Allow {
            rk_apiserver::Decision::Allow
        } else {
            rk_apiserver::Decision::Deny(String::new())
        }
    }
}

// ---------------------------------------------------------------------------
// Kubelet runtime backend (real pipes / PTYs / TCP sockets)
// ---------------------------------------------------------------------------

struct TestBackend {
    log_root: PathBuf,
    calls: Arc<AtomicUsize>,
    /// The pod UID each runtime call was addressed with.
    uids: Arc<Mutex<Vec<Option<String>>>>,
}

impl TestBackend {
    fn record(&self, pod: &PodRef) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.uids.lock().unwrap().push(pod.uid.clone());
    }
}

fn process(stdio: ProcessStdio, f: impl FnOnce() -> i32 + Send + 'static) -> ProcessIo {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _sent = tx.send(f());
    });
    ProcessIo {
        stdio,
        exit: Box::pin(async move {
            rx.await
                .map_err(|_closed| BackendError::internal("process died"))
        }),
        detach_on_stdin_close: false,
    }
}

fn open_pty() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let flags = rustix::pty::OpenptFlags::RDWR
        | rustix::pty::OpenptFlags::NOCTTY
        | rustix::pty::OpenptFlags::CLOEXEC;
    let master = rustix::pty::openpt(flags)?;
    rustix::pty::grantpt(&master)?;
    rustix::pty::unlockpt(&master)?;
    let name = rustix::pty::ptsname(&master, Vec::new())?;
    let slave = rustix::fs::open(
        name.as_c_str(),
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    Ok((master, slave))
}

/// `pty-resize W H CODE`: waits for TIOCSWINSZ = WxH, prints it, exits CODE.
/// Anything else: stdin → `OUT:<UPPER>` on stdout, `ERR:diag` on stderr,
/// exit `command[1]`.
fn exec_process(req: &StreamRequest) -> Result<ProcessIo, BackendError> {
    let arg = |i: usize| req.command.get(i).cloned().unwrap_or_default();
    if req.tty && arg(0) == "pty-resize" {
        let (master, slave) = open_pty()?;
        let want: (u16, u16) = (arg(1).parse().unwrap_or(0), arg(2).parse().unwrap_or(0));
        let code: i32 = arg(3).parse().unwrap_or(0);
        return Ok(process(ProcessStdio::Pty { master }, move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut seen = (0, 0);
            while std::time::Instant::now() < deadline {
                if let Ok(ws) = rustix::termios::tcgetwinsize(&slave) {
                    seen = (ws.ws_col, ws.ws_row);
                    if seen == want {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let msg = format!("SIZE={}x{}\n", seen.0, seen.1);
            let _written = rustix::io::write(&slave, msg.as_bytes());
            drop(slave);
            code
        }));
    }
    let code: i32 = arg(1).parse().unwrap_or(0);
    pipes(req, move |input| {
        (
            format!("OUT:{}", String::from_utf8_lossy(&input).to_uppercase()).into_bytes(),
            b"ERR:diag\n".to_vec(),
            code,
        )
    })
}

/// Pipe-backed process: reads all of stdin (when requested), then writes
/// `f(stdin)`'s stdout / stderr and exits with its code.
fn pipes(
    req: &StreamRequest,
    f: impl FnOnce(Vec<u8>) -> (Vec<u8>, Vec<u8>, i32) + Send + 'static,
) -> Result<ProcessIo, BackendError> {
    let (in_r, in_w) = rustix::pipe::pipe()?;
    let (out_r, out_w) = rustix::pipe::pipe()?;
    let (err_r, err_w) = rustix::pipe::pipe()?;
    let (want_in, want_out, want_err) = (req.stdin, req.stdout, req.stderr);
    Ok(process(
        ProcessStdio::Pipes {
            stdin: want_in.then_some(in_w),
            stdout: want_out.then_some(out_r),
            stderr: want_err.then_some(err_r),
        },
        move || {
            let mut input = Vec::new();
            if want_in {
                std::fs::File::from(in_r).read_to_end(&mut input).unwrap();
            }
            let (out, err, code) = f(input);
            if want_out {
                std::fs::File::from(out_w).write_all(&out).unwrap();
            }
            if want_err {
                std::fs::File::from(err_w).write_all(&err).unwrap();
            }
            code
        },
    ))
}

impl StreamingBackend for TestBackend {
    fn exec<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        self.record(&target.pod);
        Box::pin(async move { exec_process(req) })
    }

    fn attach<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        self.record(&target.pod);
        let c = target.container.clone();
        Box::pin(async move {
            pipes(req, move |input| {
                let out = if input.is_empty() {
                    format!("attached-banner:{c}\n")
                } else {
                    format!("ATTACH:{}", String::from_utf8_lossy(&input).to_uppercase())
                };
                (out.into_bytes(), Vec::new(), 0)
            })
        })
    }

    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        self.record(pod);
        Box::pin(async move {
            let s = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
            Ok(OwnedFd::from(s))
        })
    }

    fn log_target(
        &self,
        target: &ContainerRef,
        _previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        self.record(&target.pod);
        ConfinedLogTarget::cri(
            self.log_root.clone(),
            format!("{}_{}_uid-1", target.pod.namespace, target.pod.name),
            target.container.clone(),
            "0.log".to_owned(),
        )
    }
}

// ---------------------------------------------------------------------------
// Counting store, counting TCP relay, CONNECT admission plugin
// ---------------------------------------------------------------------------

/// The real store, counting every point / range read.
struct CountingStore<S> {
    inner: S,
    reads: Arc<AtomicUsize>,
}

impl<S: rk_store_api::KvStore> rk_store_api::KvStore for CountingStore<S> {
    type Watch = S::Watch;

    fn current_revision(&self) -> rk_store_api::Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> rk_store_api::Revision {
        self.inner.compacted_revision()
    }

    fn read_index(
        &self,
    ) -> impl Future<Output = Result<rk_store_api::Revision, rk_store_api::StoreError>> + Send {
        self.inner.read_index()
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<rk_store_api::Revision>,
    ) -> impl Future<
        Output = Result<
            (Option<rk_store_api::KvEntry>, rk_store_api::Revision),
            rk_store_api::StoreError,
        >,
    > + Send {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.get(key, at)
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<rk_store_api::Revision>,
    ) -> impl Future<Output = Result<rk_store_api::ListPage, rk_store_api::StoreError>> + Send {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.list_page(prefix, start_after, limit, at)
    }

    fn txn(
        &self,
        req: rk_store_api::TxnRequest,
    ) -> impl Future<Output = Result<rk_store_api::TxnOutcome, rk_store_api::StoreError>> + Send
    {
        self.inner.txn(req)
    }

    fn batch_txn(
        &self,
        req: rk_store_api::BatchTxnRequest,
    ) -> impl Future<Output = Result<rk_store_api::BatchTxnResponse, rk_store_api::StoreError>> + Send
    {
        self.inner.batch_txn(req)
    }

    fn compact(
        &self,
        rev: rk_store_api::Revision,
    ) -> impl Future<Output = Result<rk_store_api::Revision, rk_store_api::StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(
        &self,
        prefix: &[u8],
        from_rev: rk_store_api::Revision,
    ) -> Result<Self::Watch, rk_store_api::StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, rk_store_api::StoreError> {
        self.inner.watch_list(prefix)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: rk_store_api::Revision,
    ) -> Result<Self::Watch, rk_store_api::StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

/// A TCP relay in front of `target` counting accepted connections.
async fn counting_relay(target: u16) -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut up) = TcpStream::connect((Ipv4Addr::LOCALHOST, target)).await else {
                    return;
                };
                let _copied = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    (port, accepts)
}

/// Records every `CONNECT` admission (`resource/subresource:OptionsKind`),
/// denies any connect to an object named `guarded` or any exec of
/// `["forbidden-cmd"]` (inspecting the decoded `PodExecOptions`), and
/// rewrites options: exec `["rewrite-me"]` → `["upper", "42"]`, attach
/// container `mutate-to-b` → `b`, proxy path `admission/rewrite` →
/// `admission/rewritten`, port-forwards of objects named `narrow*` keep only
/// their first port, and any proxy path `allowed/climb` becomes
/// `allowed/../secret`, `allowed/query` becomes `allowed/x?y=1` and
/// `allowed/fragment` becomes `allowed/x#frag`. Proxies of objects whose name contains `pathguard`
/// are only admitted under `allowed/` (a naive prefix check: it trusts the
/// path it is handed to be canonical).
struct ConnectAdmission {
    seen: Arc<Mutex<Vec<String>>>,
}

fn deny(attrs: &AdmissionAttributes, reason: &'static str, msg: &str) -> AdmissionError {
    AdmissionError::forbidden(
        reason,
        rk_api_meta::GroupResource {
            group: "",
            resource: &attrs.gvr.resource,
        },
        &attrs.name,
        msg,
    )
}

impl AdmissionPlugin for ConnectAdmission {
    fn admit(
        &self,
        attrs: &AdmissionAttributes,
        obj: &mut AdmissionObject,
        _old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        if attrs.operation != AdmissionOperation::Connect {
            return Ok(());
        }
        let kind = obj.as_connect().map_or("?", ConnectOptions::kind);
        self.seen.lock().unwrap().push(format!(
            "mutate:{}:{}:{kind}",
            attrs.gvr.resource, attrs.name
        ));
        if attrs.name.contains("pathguard") || attrs.name.contains("summary") {
            if let Some(
                ConnectOptions::PodProxy(rk_api_core::PodProxyOptions { path, .. })
                | ConnectOptions::ServiceProxy(rk_api_core::ServiceProxyOptions { path, .. })
                | ConnectOptions::NodeProxy(rk_api_core::NodeProxyOptions { path, .. }),
            ) = obj.as_connect()
            {
                self.seen
                    .lock()
                    .unwrap()
                    .push(format!("mutate-path:{}:{path}", attrs.name));
            }
        }
        match obj.as_connect_mut() {
            Some(ConnectOptions::PodExec(e))
                if e.command.as_deref() == Some(&["rewrite-me".to_owned()][..]) =>
            {
                e.command = Some(vec!["upper".to_owned(), "42".to_owned()]);
            }
            Some(ConnectOptions::PodAttach(a)) if a.container == "mutate-to-b" => {
                "b".clone_into(&mut a.container);
            }
            Some(ConnectOptions::PodProxy(p)) if p.path == "/admission/rewrite" => {
                "/admission/rewritten".clone_into(&mut p.path);
            }
            Some(ConnectOptions::PodPortForward(pf)) if attrs.name.starts_with("narrow") => {
                pf.ports.truncate(1);
            }
            Some(
                ConnectOptions::PodProxy(rk_api_core::PodProxyOptions { path, .. })
                | ConnectOptions::ServiceProxy(rk_api_core::ServiceProxyOptions { path, .. })
                | ConnectOptions::NodeProxy(rk_api_core::NodeProxyOptions { path, .. }),
            ) if path == "/allowed/climb" => {
                // A mutator re-introducing dot segments after the API
                // server's normalization.
                "/allowed/../secret".clone_into(path);
            }
            Some(
                ConnectOptions::PodProxy(rk_api_core::PodProxyOptions { path, .. })
                | ConnectOptions::ServiceProxy(rk_api_core::ServiceProxyOptions { path, .. })
                | ConnectOptions::NodeProxy(rk_api_core::NodeProxyOptions { path, .. }),
            ) if path == "/allowed/query" || path == "/allowed/fragment" => {
                // A mutator smuggling a query / fragment into the path.
                if path == "/allowed/query" {
                    "/allowed/x?y=1"
                } else {
                    "/allowed/x#frag"
                }
                .clone_into(path);
            }
            _ => {}
        }
        Ok(())
    }

    fn validate(
        &self,
        attrs: &AdmissionAttributes,
        obj: &AdmissionObject,
        _old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        if attrs.operation != AdmissionOperation::Connect {
            return Ok(());
        }
        self.seen
            .lock()
            .unwrap()
            .push(format!("validate:{}:{}", attrs.gvr.resource, attrs.name));
        if attrs.name == "guarded" {
            return Err(deny(
                attrs,
                "DenyGuardedConnect",
                "connections to guarded objects are not admitted",
            ));
        }
        if attrs.name.contains("pathguard") {
            let path = match obj.as_connect() {
                Some(
                    ConnectOptions::PodProxy(rk_api_core::PodProxyOptions { path, .. })
                    | ConnectOptions::ServiceProxy(rk_api_core::ServiceProxyOptions { path, .. })
                    | ConnectOptions::NodeProxy(rk_api_core::NodeProxyOptions { path, .. }),
                ) => path.as_str(),
                _ => "",
            };
            self.seen
                .lock()
                .unwrap()
                .push(format!("validate-path:{}:{path}", attrs.name));
            if !path.starts_with("/allowed/") {
                return Err(deny(
                    attrs,
                    "DenyProxyPath",
                    &format!("proxy path {path:?} is not under /allowed/"),
                ));
            }
        }
        if attrs.name.contains("summary") {
            let path = match obj.as_connect() {
                Some(
                    ConnectOptions::PodProxy(rk_api_core::PodProxyOptions { path, .. })
                    | ConnectOptions::ServiceProxy(rk_api_core::ServiceProxyOptions { path, .. })
                    | ConnectOptions::NodeProxy(rk_api_core::NodeProxyOptions { path, .. }),
                ) => path.as_str(),
                _ => "",
            };
            self.seen
                .lock()
                .unwrap()
                .push(format!("validate-path:{}:{path}", attrs.name));
            if attrs.name.contains("denysummary") && path == "/reports/v1:summary" {
                return Err(deny(
                    attrs,
                    "DenySummaryPath",
                    &format!("proxy path {path:?} is denied"),
                ));
            }
        }
        if let Some(ConnectOptions::PodExec(e)) = obj.as_connect() {
            assert_eq!(e.type_meta.api_version, "v1");
            assert_eq!(e.type_meta.kind, "PodExecOptions");
            if e.command.as_deref() == Some(&["forbidden-cmd".to_owned()][..]) {
                return Err(deny(
                    attrs,
                    "DenyCommand",
                    "command forbidden-cmd is not admitted",
                ));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Rig: kubelet + apiserver + seeded storage
// ---------------------------------------------------------------------------

struct Rig {
    _dir: tempfile::TempDir,
    log_root: PathBuf,
    ca: ClusterCa,
    users: BTreeMap<&'static str, SignedCertificate>,
    /// The real kubelet's own port (the Node advertises the counting relay).
    kubelet_port: u16,
    /// The certificate the apiserver presents to kubelets.
    kubelet_client: SignedCertificate,
    /// Kubelet runtime calls (exec, attach, dial, log_target).
    kubelet_calls: Arc<AtomicUsize>,
    /// The pod UID each of those calls was addressed with.
    kubelet_uids: Arc<Mutex<Vec<Option<String>>>>,
    /// TCP connections accepted in front of the kubelet.
    kubelet_accepts: Arc<AtomicUsize>,
    /// Storage point / range reads.
    store_reads: Arc<AtomicUsize>,
    /// `CONNECT` admission decisions.
    connects: Arc<Mutex<Vec<String>>>,
    proxy: Arc<NodeProxy>,
    authz_log: Arc<Mutex<Vec<String>>>,
    api: ServerHandle,
    _kubelet: rk_kubelet_streaming::ServerHandle,
}

struct KubeletOpts {
    /// The apiserver presents its kubelet client certificate.
    client_cert: bool,
    /// Adjusts the node-proxy configuration (timeouts).
    tune: fn(&mut NodeProxyConfig, &ClusterCa),
}

impl KubeletOpts {
    const DEFAULT: Self = Self {
        client_cert: true,
        tune: |_, _| {},
    };
}

impl Rig {
    async fn start() -> Self {
        Self::start_with(KubeletOpts::DEFAULT).await
    }

    /// `(store reads, kubelet TCP accepts, kubelet runtime calls)`.
    fn backend_counters(&self) -> (usize, usize, usize) {
        (
            self.store_reads.load(Ordering::SeqCst),
            self.kubelet_accepts.load(Ordering::SeqCst),
            self.kubelet_calls.load(Ordering::SeqCst),
        )
    }

    async fn start_with(opts: KubeletOpts) -> Self {
        let ca = new_ca();
        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().join("pods");
        std::fs::create_dir_all(&log_root).unwrap();

        // Real kubelet: mTLS (x509) authn + `system:masters` authz.
        let kubelet_serving = kubelet_cert(&ca, NODE);
        let bundle = rk_authn::CaBundle::from_single_der(ca.cert_der()).unwrap();
        let chain = rk_authn::AuthenticatorChain::new()
            .with_x509(Arc::new(rk_authn::X509Authenticator::new(bundle)));
        let lookup: Arc<dyn rk_authn::BoundObjectLookup> =
            Arc::new(rk_authn::InMemoryBoundObjectStore::new());
        let kauthn = Arc::new(KubeletAuthn::new(Arc::new(chain), lookup));
        let kauthz = Arc::new(AuthzAdapter::new(Arc::new(
            rk_authz::PrivilegedGroups::new(vec!["system:masters".to_owned()]),
        )));
        let calls = Arc::new(AtomicUsize::new(0));
        let kubelet_uids = Arc::new(Mutex::new(Vec::new()));
        let backend = Arc::new(TestBackend {
            log_root: log_root.clone(),
            calls: Arc::clone(&calls),
            uids: Arc::clone(&kubelet_uids),
        });
        let kubelet = KubeletServer::new(
            NODE,
            TlsMaterial {
                cert_chain: vec![cert_of(&kubelet_serving)],
                key: key_of(&kubelet_serving),
                client_ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
            },
            kauthn,
            kauthz,
            backend,
        )
        .unwrap()
        .with_limits(rk_kubelet_streaming::ServerLimits {
            log_poll_interval: Duration::from_millis(20),
            ..rk_kubelet_streaming::ServerLimits::default()
        });
        let kubelet = kubelet
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let kubelet_port = kubelet.local_addr().port();
        let (relay_port, kubelet_accepts) = counting_relay(kubelet_port).await;

        // Real apiserver: x509 authn, rk-authz RBAC, CONNECT admission, node
        // proxy, over a read-counting store.
        let authz_log = Arc::new(Mutex::new(Vec::new()));
        let store_reads = Arc::new(AtomicUsize::new(0));
        let connects = Arc::new(Mutex::new(Vec::new()));
        let store = CountingStore {
            inner: MvccCacher::new(),
            reads: Arc::clone(&store_reads),
        };
        let pipeline = Arc::new(
            ApiPipeline::new(store)
                .with_authorizer(RbacAuthz {
                    snap: rbac(),
                    log: Arc::clone(&authz_log),
                })
                .with_admission_plugin(Arc::new(ConnectAdmission {
                    seen: Arc::clone(&connects),
                })),
        );
        let bundle = rk_authn::CaBundle::from_single_der(ca.cert_der()).unwrap();
        let authn = ChainAuthenticator::new(
            rk_authn::AuthenticatorChain::new()
                .with_x509(Arc::new(rk_authn::X509Authenticator::new(bundle))),
            pipeline.clone(),
        );
        let kubelet_client = client_cert(&ca, "kube-apiserver-kubelet-client", &["system:masters"]);
        let mut proxy_cfg = NodeProxyConfig {
            kubelet: KubeletClientConfig {
                ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
                client_cert_chain: if opts.client_cert {
                    vec![cert_of(&kubelet_client)]
                } else {
                    Vec::new()
                },
                client_key: opts.client_cert.then(|| key_of(&kubelet_client)),
                preferred_address_types: vec!["InternalIP".to_owned()],
                ..KubeletClientConfig::default()
            },
            // Every backend in this suite listens on 127.0.0.1.
            allow_non_global_unicast: true,
            dial_timeout: Duration::from_secs(5),
            ..NodeProxyConfig::default()
        };
        (opts.tune)(&mut proxy_cfg, &ca);
        let proxy = Arc::new(NodeProxy::new(proxy_cfg).unwrap());
        let serving = server_cert(&ca, &["localhost"], &[IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let api = ApiServer::new(Arc::clone(&pipeline))
            .with_authenticator(authn)
            .with_tls(TlsConfig {
                cert_chain: vec![cert_of(&serving)],
                key: key_of(&serving),
                client_ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
            })
            .unwrap()
            .with_node_proxy(Arc::clone(&proxy))
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();

        let mut users = BTreeMap::new();
        for u in USERS {
            let groups: &[&str] = if u == "admin" {
                &["system:masters"]
            } else {
                &[]
            };
            users.insert(u, client_cert(&ca, u, groups));
        }
        let rig = Self {
            _dir: dir,
            log_root,
            ca,
            users,
            kubelet_port,
            kubelet_client,
            kubelet_calls: calls,
            kubelet_uids,
            kubelet_accepts,
            store_reads,
            connects,
            proxy,
            authz_log,
            api,
            _kubelet: kubelet,
        };
        rig.seed(relay_port).await;
        rig
    }

    fn tls(&self, user: Option<&str>) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca.cert_der().to_vec()))
            .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let b = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut cfg = match user {
            Some(u) => {
                let c = &self.users[u];
                b.with_client_auth_cert(vec![cert_of(c)], key_of(c))
                    .unwrap()
            }
            None => b.with_no_client_auth(),
        };
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    }

    async fn sender(&self, user: Option<&str>) -> client_http1::SendRequest<Full<Bytes>> {
        let tcp = TcpStream::connect(self.api.local_addr()).await.unwrap();
        let tls = self
            .tls(user)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
        tokio::spawn(async move {
            let _done = conn.with_upgrades().await;
        });
        sender
    }

    /// One request; the response body is left streaming.
    async fn send(
        &self,
        user: Option<&str>,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Response<Incoming> {
        let mut s = self.sender(user).await;
        let mut b = Request::builder().method(method).uri(path);
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            b = b.header("host", "localhost");
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        if !body.is_empty() {
            b = b.header("content-type", "application/json");
        }
        s.send_request(b.body(Full::new(Bytes::copy_from_slice(body))).unwrap())
            .await
            .unwrap()
    }

    async fn call(
        &self,
        user: Option<&str>,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (StatusCode, HeaderMap, Bytes) {
        let r = self.send(user, method, path, headers, body).await;
        let (parts, b) = r.into_parts();
        (
            parts.status,
            parts.headers,
            b.collect().await.unwrap().to_bytes(),
        )
    }

    async fn admin_json(&self, method: &str, path: &str, v: &Value) -> Value {
        let (code, _, body) = self
            .call(
                Some("admin"),
                method,
                path,
                &[],
                &serde_json::to_vec(v).unwrap(),
            )
            .await;
        assert!(
            code.is_success(),
            "{method} {path}: {code} {}",
            String::from_utf8_lossy(&body)
        );
        serde_json::from_slice(&body).unwrap()
    }

    /// Node (InternalIP 127.0.0.1 + the counting relay's port; the kubelet
    /// terminates WebSockets itself) and scheduled / unscheduled pods.
    async fn seed(&self, kubelet_port: u16) {
        self.add_node_with(NODE, kubelet_port, &[KUBELET_WEBSOCKETS_FEATURE])
            .await;
        self.add_pod("web", Some(NODE), &[("app", &[])]).await;
        self.add_pod("multi", Some(NODE), &[("a", &[]), ("b", &[])])
            .await;
        self.add_pod("pending", None, &[("app", &[])]).await;
    }

    async fn add_node(&self, name: &str, kubelet_port: u16) {
        self.add_node_with(name, kubelet_port, &[]).await;
    }

    async fn add_node_with(&self, name: &str, kubelet_port: u16, features: &[&str]) {
        let mut node = self
            .admin_json(
                "POST",
                "/api/v1/nodes",
                &json!({"metadata": {"name": name}}),
            )
            .await;
        node["status"] = json!({
            "addresses": [
                {"type": "Hostname", "address": "unresolvable.invalid"},
                {"type": "InternalIP", "address": "127.0.0.1"},
            ],
            "daemonEndpoints": {"kubeletEndpoint": {"Port": kubelet_port}},
            "declaredFeatures": features,
        });
        self.admin_json("PUT", &format!("/api/v1/nodes/{name}/status"), &node)
            .await;
    }

    async fn add_pod(&self, name: &str, node: Option<&str>, containers: &[(&str, &[(&str, u16)])]) {
        self.add_pod_at(name, node, containers, Ipv4Addr::LOCALHOST)
            .await;
    }

    async fn add_pod_at(
        &self,
        name: &str,
        node: Option<&str>,
        containers: &[(&str, &[(&str, u16)])],
        ip: Ipv4Addr,
    ) {
        let cs: Vec<Value> = containers
            .iter()
            .map(|(n, ports)| {
                let ports: Vec<Value> = ports
                    .iter()
                    .map(|(pn, p)| json!({"name": pn, "containerPort": p}))
                    .collect();
                json!({"name": n, "image": "busybox", "ports": ports})
            })
            .collect();
        let mut spec = json!({"containers": cs});
        if let Some(n) = node {
            spec["nodeName"] = json!(n);
        }
        let mut pod = self
            .admin_json(
                "POST",
                "/api/v1/namespaces/default/pods",
                &json!({"metadata": {"name": name, "namespace": "default"}, "spec": spec}),
            )
            .await;
        pod["status"] = json!({"phase": "Running", "podIP": ip.to_string(), "podIPs": [{"ip": ip.to_string()}]});
        self.admin_json(
            "PUT",
            &format!("/api/v1/namespaces/default/pods/{name}/status"),
            &pod,
        )
        .await;
    }

    fn write_log(&self, pod: &str, container: &str, lines: &[&str]) {
        let dir = self
            .log_root
            .join(format!("default_{pod}_uid-1"))
            .join(container);
        std::fs::create_dir_all(&dir).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("0.log"))
            .unwrap();
        for l in lines {
            writeln!(f, "2026-01-01T00:00:00.000000000Z stdout F {l}").unwrap();
        }
        f.flush().unwrap();
    }

    fn status_of(body: &[u8]) -> Value {
        serde_json::from_slice(body).unwrap_or_else(|_| {
            panic!("expected a Status, got {:?}", String::from_utf8_lossy(body))
        })
    }

    async fn wait_tunnels_closed(&self) {
        for _ in 0..300 {
            if self.proxy.active_tunnels() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} tunnels still open", self.proxy.active_tunnels());
    }
}

// ---------------------------------------------------------------------------
// Streaming clients
// ---------------------------------------------------------------------------

fn ws_headers<'a>(key: &'a str, protocols: &'a str) -> [(&'a str, &'a str); 5] {
    [
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", key),
        ("sec-websocket-protocol", protocols),
    ]
}

struct ExecOutcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: status::Outcome,
}

/// WebSocket `v5.channel.k8s.io` exec / attach through the apiserver.
async fn ws_exec(rig: &Rig, user: &str, path: &str, input: &[ChannelMsg]) -> ExecOutcome {
    ws_exec_as(
        rig,
        user,
        path,
        "v5.channel.k8s.io, v4.channel.k8s.io",
        StreamProtocol::V5,
        input,
    )
    .await
}

/// WebSocket exec / attach offering `offer`, expecting `want` negotiated.
async fn ws_exec_as(
    rig: &Rig,
    user: &str,
    path: &str,
    offer: &str,
    want: StreamProtocol,
    input: &[ChannelMsg],
) -> ExecOutcome {
    let key = generate_key();
    let resp = rig
        .send(Some(user), "GET", path, &ws_headers(&key, offer), b"")
        .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS, "{path}");
    assert_eq!(resp.headers()["sec-websocket-protocol"], want.name());
    assert_eq!(
        resp.headers()["sec-websocket-accept"],
        rk_stream::ws::handshake::accept_key(&key).as_str()
    );
    let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    let (wire, app) = ChannelSet::pair(32);
    let pump = tokio::spawn(serve_exec(
        io,
        Role::Client,
        ExecCodec::new(want, Role::Client),
        wire,
        None,
        1 << 20,
    ));
    for m in input {
        app.tx.send(m.clone()).await.unwrap();
    }
    collect(app, pump, want).await
}

async fn collect(
    mut app: ChannelSet,
    pump: tokio::task::JoinHandle<rk_stream::Result<()>>,
    proto: StreamProtocol,
) -> ExecOutcome {
    let (mut stdout, mut stderr, mut st) = (Vec::new(), Vec::new(), None);
    while let Some(msg) = tokio::time::timeout(Duration::from_secs(10), app.rx.recv())
        .await
        .unwrap()
    {
        match msg {
            ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
            ChannelMsg::Data(Channel::Stderr, d) => stderr.extend_from_slice(&d),
            ChannelMsg::Status(s) => st = Some(s),
            _ => {}
        }
    }
    drop(app.tx);
    pump.await.unwrap().unwrap();
    ExecOutcome {
        stdout,
        stderr,
        status: status::parse_for(proto, &st.expect("no exit status")).unwrap(),
    }
}

/// SPDY/3.1 (`v4.channel.k8s.io`) exec / attach through the apiserver.
async fn spdy_exec(
    rig: &Rig,
    user: &str,
    path: &str,
    opts: StreamOptions,
    input: &[ChannelMsg],
) -> ExecOutcome {
    let resp = rig
        .send(
            Some(user),
            "POST",
            path,
            &[
                ("connection", "Upgrade"),
                ("upgrade", "SPDY/3.1"),
                ("x-stream-protocol-version", "v4.channel.k8s.io"),
            ],
            b"",
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS, "{path}");
    assert_eq!(
        resp.headers()["x-stream-protocol-version"],
        "v4.channel.k8s.io"
    );
    let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    let (session, conn) = Session::new(io, Role::Client, SessionConfig::default());
    let conn_task = tokio::spawn(conn);
    let streams = ExecStreams::open(&session, opts, StreamProtocol::V4)
        .await
        .unwrap();
    let (wire, mut app) = ChannelSet::pair(32);
    let pump = tokio::spawn(streams.run_client(wire));
    for m in input {
        app.tx.send(m.clone()).await.unwrap();
    }
    let (mut stdout, mut stderr, mut st) = (Vec::new(), Vec::new(), None);
    while let Some(msg) = tokio::time::timeout(Duration::from_secs(10), app.rx.recv())
        .await
        .unwrap()
    {
        match msg {
            ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
            ChannelMsg::Data(Channel::Stderr, d) => stderr.extend_from_slice(&d),
            ChannelMsg::Status(s) => st = Some(s),
            _ => {}
        }
    }
    drop(app.tx);
    pump.await.unwrap().unwrap();
    session.close();
    let _closed = conn_task.await;
    ExecOutcome {
        stdout,
        stderr,
        status: status::parse_for(StreamProtocol::V4, &st.expect("no exit status")).unwrap(),
    }
}

fn stdin_then_close(data: &'static [u8]) -> [ChannelMsg; 2] {
    [
        ChannelMsg::Data(Channel::Stdin, Bytes::from_static(data)),
        ChannelMsg::Close(Channel::Stdin),
    ]
}

// ---------------------------------------------------------------------------
// 1. pods/log
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_logs_stream_follow_and_select_containers() {
    let rig = Rig::start().await;
    rig.write_log("web", "app", &["first", "second", "third"]);

    // Plain, sole container selected by default.
    let (code, h, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert!(
        h["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert_eq!(body.as_ref(), b"first\nsecond\nthird\n");

    // Options are forwarded (tailLines, timestamps, explicit container).
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log?container=app&tailLines=1&timestamps=true",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body.as_ref(), b"2026-01-01T00:00:00.000000000Z third\n");

    // follow=true streams live appends without buffering the stream.
    let resp = rig
        .send(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log?follow=true",
            &[],
            b"",
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    let read_until = |want: &'static str| want;
    while !String::from_utf8_lossy(&got).contains(read_until("third\n")) {
        let f = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        got.extend_from_slice(&f.into_data().unwrap());
    }
    rig.write_log("web", "app", &["live-1", "live-2"]);
    while !String::from_utf8_lossy(&got).contains("live-2\n") {
        let f = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("live log lines were not streamed")
            .unwrap()
            .unwrap();
        got.extend_from_slice(&f.into_data().unwrap());
    }
    assert_eq!(
        String::from_utf8_lossy(&got),
        "first\nsecond\nthird\nlive-1\nlive-2\n"
    );
    drop(body);

    // Multi-container pods need `container`.
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/multi/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let st = Rig::status_of(&body);
    assert_eq!(st["kind"], "Status");
    assert_eq!(
        st["message"],
        "a container name must be specified for pod multi, choose one of: [a b]"
    );
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/multi/log?container=zzz",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(
        Rig::status_of(&body)["message"],
        "container zzz is not valid for pod multi"
    );
    rig.write_log("multi", "b", &["from-b"]);
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/multi/log?container=b",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body.as_ref(), b"from-b\n");

    // Unscheduled pods have no logs yet: 204 (after container validation),
    // without any kubelet traffic.
    let before = rig.backend_counters();
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/pending/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::NO_CONTENT);
    assert!(body.is_empty());
    let after = rig.backend_counters();
    assert_eq!((after.1, after.2), (before.1, before.2));

    // Missing pods, invalid options, insecure backend refused.
    for (path, want) in [
        ("/api/v1/namespaces/default/pods/ghost/log", 404),
        (
            "/api/v1/namespaces/default/pods/pending/log?container=zzz",
            400,
        ),
        ("/api/v1/namespaces/default/pods/web/log?tailLines=-1", 422),
        // `stream` is never accepted on pods/log (upstream validation).
        ("/api/v1/namespaces/default/pods/web/log?stream=All", 422),
        ("/api/v1/namespaces/default/pods/web/log?stream=", 422),
        (
            "/api/v1/namespaces/default/pods/web/log?sinceTime=yesterday",
            400,
        ),
        (
            "/api/v1/namespaces/default/pods/web/log?insecureSkipTLSVerifyBackend=true",
            400,
        ),
    ] {
        let (code, _, body) = rig.call(Some("log-reader"), "GET", path, &[], b"").await;
        assert_eq!(
            code.as_u16(),
            want,
            "{path}: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(Rig::status_of(&body)["code"], want);
    }
    // The kubelet's own errors surface as a Status with its code.
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/multi/log?container=a",
            &[],
            b"",
        )
        .await;
    assert_eq!(
        code,
        StatusCode::NOT_FOUND,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(Rig::status_of(&body)["reason"], "NotFound");

    // Presence-only booleans and an RFC 3339 sinceTime reach the kubelet.
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log?timestamps&tailLines=1&sinceTime=2020-01-01T01%3A00%3A00%2B01%3A00",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body.as_ref(), b"2026-01-01T00:00:00.000000000Z live-2\n");

    // WebSocket logs, framed by the apiserver: binary.k8s.io …
    let msgs = ws_messages(
        &rig,
        "log-reader",
        "/api/v1/namespaces/default/pods/multi/log?container=b",
        Some("binary.k8s.io"),
    )
    .await;
    let (data, close) = msgs.split_at(msgs.len() - 1);
    assert!(
        matches!(&close[0], Message::Close(Some((1000, _)))),
        "{msgs:?}"
    );
    // Upstream `wsstream` readiness: one empty message first.
    assert_eq!(data[0], Message::Binary(Bytes::new()));
    let bin: Vec<u8> = data
        .iter()
        .flat_map(|m| match m {
            Message::Binary(b) => b.to_vec(),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(bin, b"from-b\n");
    // … base64.binary.k8s.io (text messages) …
    let msgs = ws_messages(
        &rig,
        "log-reader",
        "/api/v1/namespaces/default/pods/web/log?tailLines=2",
        Some("base64.binary.k8s.io"),
    )
    .await;
    use base64::Engine as _;
    assert_eq!(msgs[0], Message::Text(Bytes::new()));
    let mut decoded = Vec::new();
    for m in &msgs {
        match m {
            // One base64 document per message.
            Message::Text(t) => decoded.extend(
                base64::engine::general_purpose::STANDARD
                    .decode(t.as_ref())
                    .unwrap(),
            ),
            Message::Close(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(decoded, b"live-1\nlive-2\n");
    // … no subprotocol (binary, nothing echoed) …
    let msgs = ws_messages(
        &rig,
        "log-reader",
        "/api/v1/namespaces/default/pods/web/log?tailLines=1",
        None,
    )
    .await;
    assert_eq!(msgs[0], Message::Binary(Bytes::new()));
    assert_eq!(msgs[1], Message::Binary(Bytes::from_static(b"live-2\n")));
    // `follow=true` on a quiet log: the readiness message arrives before any
    // line, a client Ping is answered with its Pong, and a later line still
    // streams.
    {
        let key = generate_key();
        let resp = rig
            .send(
                Some("log-reader"),
                "GET",
                "/api/v1/namespaces/default/pods/web/log?follow=true&tailLines=0",
                &ws_headers(&key, "binary.k8s.io"),
                b"",
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1 << 20);
        let mut r = BytesMut::new();
        assert_eq!(
            next_ws_message(&mut io, &mut ws, &mut r).await,
            Message::Binary(Bytes::new())
        );
        let mut w = BytesMut::new();
        ws.encode(&Message::Ping(Bytes::from_static(b"hb")), &mut w);
        io.write_all(&w).await.unwrap();
        io.flush().await.unwrap();
        assert_eq!(
            next_ws_message(&mut io, &mut ws, &mut r).await,
            Message::Pong(Bytes::from_static(b"hb"))
        );
        rig.write_log("web", "app", &["after-ping"]);
        assert_eq!(
            next_ws_message(&mut io, &mut ws, &mut r).await,
            Message::Binary(Bytes::from_static(b"after-ping\n"))
        );
        w.clear();
        ws.encode(&Message::Close(None), &mut w);
        io.write_all(&w).await.unwrap();
    }
    // … and an unsupported subprotocol is a 400.
    let key = generate_key();
    let (code, _, _) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log",
            &ws_headers(&key, "v5.channel.k8s.io"),
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    rig.wait_tunnels_closed().await;
}

/// The next WebSocket message on `io` (10 s bound; EOF is a failure).
async fn next_ws_message<T: tokio::io::AsyncRead + Unpin>(
    io: &mut T,
    ws: &mut WsCodec,
    r: &mut BytesMut,
) -> Message {
    loop {
        if let Some(m) = ws.decode(r).unwrap() {
            return m;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), io.read_buf(r))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0, "stream ended early");
    }
}

/// Opens a WebSocket to `path` offering `protocol` and returns every message
/// up to (and including) the server's Close.
async fn ws_messages(rig: &Rig, user: &str, path: &str, protocol: Option<&str>) -> Vec<Message> {
    let key = generate_key();
    let mut hdrs = vec![
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", key.as_str()),
    ];
    if let Some(p) = protocol {
        hdrs.push(("sec-websocket-protocol", p));
    }
    let resp = rig.send(Some(user), "GET", path, &hdrs, b"").await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS, "{path}");
    assert_eq!(
        resp.headers()
            .get("sec-websocket-protocol")
            .map(|v| v.to_str().unwrap()),
        protocol
    );
    let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    let mut ws = WsCodec::new(Role::Client, 1 << 20);
    let mut r = BytesMut::new();
    let mut out = Vec::new();
    loop {
        if let Some(m) = ws.decode(&mut r).unwrap() {
            let close = matches!(m, Message::Close(_));
            out.push(m);
            if close {
                let mut w = BytesMut::new();
                ws.encode(&Message::Close(None), &mut w);
                let _sent = io.write_all(&w).await;
                return out;
            }
            continue;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), io.read_buf(&mut r))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            return out;
        }
    }
}

// ---------------------------------------------------------------------------
// 2. pods/exec + 3. pods/attach over WebSocket v5 and SPDY/3.1
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_and_attach_over_websocket_v5_and_spdy() {
    let rig = Rig::start().await;
    let exec = "/api/v1/namespaces/default/pods/web/exec";

    // WS v5: stdin + v5 CLOSE half-close → stdout / stderr / exit code 3.
    let o = ws_exec(
        &rig,
        "streamer",
        &format!("{exec}?command=upper&command=3&stdin=true&stdout=true&stderr=true"),
        &stdin_then_close(b"hello ws"),
    )
    .await;
    assert_eq!(o.stdout, b"OUT:HELLO WS");
    assert_eq!(o.stderr, b"ERR:diag\n");
    assert_eq!(o.status, status::Outcome::ExitCode(3));

    // WS v5 + PTY: resize on channel 4 reaches TIOCSWINSZ, success Status.
    let o = ws_exec(
        &rig,
        "streamer",
        &format!(
            "{exec}?container=app&command=pty-resize&command=120&command=40&command=0&stdin=true&stdout=true&tty=true"
        ),
        &[ChannelMsg::Resize(TerminalSize {
            width: 120,
            height: 40,
        })],
    )
    .await;
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("SIZE=120x40"),
        "{:?}",
        o.stdout
    );
    assert_eq!(o.status, status::Outcome::Success);

    // SPDY/3.1 fallback: pipes, stdin FIN, exit code 7.
    let o = spdy_exec(
        &rig,
        "streamer",
        &format!("{exec}?command=upper&command=7&stdin=true&stdout=true&stderr=true"),
        StreamOptions {
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        },
        &stdin_then_close(b"hello spdy"),
    )
    .await;
    assert_eq!(o.stdout, b"OUT:HELLO SPDY");
    assert_eq!(o.stderr, b"ERR:diag\n");
    assert_eq!(o.status, status::Outcome::ExitCode(7));

    // SPDY/3.1 + PTY resize.
    let o = spdy_exec(
        &rig,
        "streamer",
        &format!("{exec}?command=pty-resize&command=90&command=30&command=0&stdin=true&stdout=true&tty=true"),
        StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: true,
        },
        &[ChannelMsg::Resize(TerminalSize {
            width: 90,
            height: 30,
        })],
    )
    .await;
    assert!(String::from_utf8_lossy(&o.stdout).contains("SIZE=90x30"));
    assert_eq!(o.status, status::Outcome::Success);

    // attach over WS v5 (stdin echo) and SPDY (banner only).
    let attach = "/api/v1/namespaces/default/pods/web/attach";
    let o = ws_exec(
        &rig,
        "streamer",
        &format!("{attach}?stdin=true&stdout=true"),
        &stdin_then_close(b"attach me"),
    )
    .await;
    assert_eq!(o.stdout, b"ATTACH:ATTACH ME");
    assert_eq!(o.status, status::Outcome::Success);
    let o = spdy_exec(
        &rig,
        "streamer",
        &format!("{attach}?stdout=true"),
        StreamOptions {
            stdin: false,
            stdout: true,
            stderr: false,
            tty: false,
        },
        &[],
    )
    .await;
    assert_eq!(o.stdout, b"attached-banner:app\n");
    assert_eq!(o.status, status::Outcome::Success);
    rig.wait_tunnels_closed().await;

    // Validation: no upgrade, bad WS handshake, multi-container, no command,
    // unscheduled / missing pods — none of them reaches the kubelet.
    let before = rig.kubelet_calls.load(Ordering::SeqCst);
    let key = generate_key();
    let ws = ws_headers(&key, "v5.channel.k8s.io");
    let cases: Vec<(String, Headers<'_>, &str, u16, &str)> = vec![
        (
            format!("{exec}?command=ls&stdout=true"),
            vec![],
            "GET",
            400,
            "Upgrade request required",
        ),
        (
            format!("{exec}?command=ls&stdout=true"),
            vec![ws[0], ws[1], ("sec-websocket-version", "8"), ws[3], ws[4]],
            "GET",
            400,
            "Sec-WebSocket-Version",
        ),
        (
            format!("{exec}?command=ls&stdout=true"),
            vec![ws[0], ws[1], ws[2], ("sec-websocket-key", "short"), ws[4]],
            "GET",
            400,
            "Sec-WebSocket-Key",
        ),
        (
            format!("{exec}?command=ls&stdout=true"),
            vec![ws[0], ws[1], ws[2], ws[3]],
            "GET",
            400,
            "Sec-WebSocket-Protocol",
        ),
        (
            format!("{exec}?command=ls&stdout=true"),
            vec![ws[0], ("upgrade", "h2c")],
            "GET",
            400,
            "unsupported upgrade protocol",
        ),
        (
            format!("{exec}?stdout=true"),
            ws.to_vec(),
            "GET",
            400,
            "at least one command",
        ),
        (
            format!("{exec}?command=ls"),
            ws.to_vec(),
            "GET",
            400,
            "at least 1 of stdin",
        ),
        (
            "/api/v1/namespaces/default/pods/multi/exec?command=ls&stdout=true".to_owned(),
            ws.to_vec(),
            "GET",
            400,
            "choose one of: [a b]",
        ),
        (
            "/api/v1/namespaces/default/pods/pending/exec?command=ls&stdout=true".to_owned(),
            ws.to_vec(),
            "GET",
            400,
            "does not have a host assigned",
        ),
        (
            "/api/v1/namespaces/default/pods/ghost/attach?stdout=true".to_owned(),
            ws.to_vec(),
            "GET",
            404,
            "pods \"ghost\" not found",
        ),
        (
            format!("{attach}?container=b&stdout=true"),
            ws.to_vec(),
            "GET",
            400,
            "container b is not valid for pod web",
        ),
        // Authorization (verb `update`) runs before the method check …
        (
            format!("{exec}?command=ls&stdout=true"),
            vec![],
            "PUT",
            403,
            "cannot update resource \"pods/exec\"",
        ),
        // … and a permitted user gets 405.
        (
            format!("{exec}?command=ls&stdout=true"),
            vec![],
            "PUT@admin",
            405,
            "",
        ),
    ];
    for (path, hdrs, method, want, msg) in cases {
        let (method, user) = method.split_once('@').unwrap_or((method, "streamer"));
        let (code, _, body) = rig.call(Some(user), method, &path, &hdrs, b"").await;
        assert_eq!(
            code.as_u16(),
            want,
            "{method} {path}: {}",
            String::from_utf8_lossy(&body)
        );
        let st = Rig::status_of(&body);
        assert!(
            st["message"].as_str().unwrap().contains(msg),
            "{path}: {st}"
        );
    }
    assert_eq!(rig.kubelet_calls.load(Ordering::SeqCst), before);
}

// ---------------------------------------------------------------------------
// 4. pods/portforward over WebSocket and SPDY
// ---------------------------------------------------------------------------

async fn echo_server(prefix: &'static [u8]) -> u16 {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _n = s.read_to_end(&mut buf).await;
                let mut reply = prefix.to_vec();
                reply.extend_from_slice(&buf);
                let _w = s.write_all(&reply).await;
                let _s = s.shutdown().await;
            });
        }
    });
    port
}

/// TCP line-delimited echo server for WebSocket `v4.channel.k8s.io` tests
/// (v4 has no per-channel half-close frame; backend replies on `\n` and closes).
async fn line_echo_server(prefix: &'static [u8]) -> u16 {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 256];
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                        buf.truncate(pos);
                        break;
                    }
                }
                let mut reply = prefix.to_vec();
                reply.extend_from_slice(&buf);
                let _w = s.write_all(&reply).await;
                let _s = s.shutdown().await;
            });
        }
    });
    port
}

/// WebSocket `v4.channel.k8s.io` port-forward of two ports through `pf`
/// (upstream CRI port-forward accepts `""`, `v4.channel.k8s.io`,
/// `v4.base64.channel.k8s.io`, not `v5.channel.k8s.io`).
async fn ws_v4_port_forward(
    rig: &Rig,
    pf: &str,
    p1: u16,
    p2: u16,
    a: &[u8],
    b: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let key = generate_key();
    let resp = rig
        .send(
            Some("streamer"),
            "GET",
            &format!("{pf}?ports={p1}&ports={p2}"),
            &ws_headers(&key, "v5.channel.k8s.io, v4.channel.k8s.io"),
            b"",
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()["sec-websocket-protocol"],
        "v4.channel.k8s.io"
    );
    let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    let mut ws = WsCodec::new(Role::Client, 1 << 20);
    let mut codec = PortForwardCodec::new(Role::Client, vec![p1, p2]).unwrap();
    let mut w = BytesMut::new();
    codec.encode_data(0, a, &mut ws, &mut w).unwrap();
    codec.encode_data(1, b, &mut ws, &mut w).unwrap();
    io.write_all(&w).await.unwrap();
    io.flush().await.unwrap();
    let (mut got0, mut got1) = (Vec::new(), Vec::new());
    let mut r = BytesMut::new();
    loop {
        if let Some(msg) = ws.decode(&mut r).unwrap() {
            match msg {
                Message::Binary(p) => {
                    if let Some(PortForwardMsg::Data { index, payload }) = codec.decode(p).unwrap()
                    {
                        if index == 0 {
                            got0.extend_from_slice(&payload);
                        } else {
                            got1.extend_from_slice(&payload);
                        }
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        } else {
            let n = tokio::time::timeout(Duration::from_secs(10), io.read_buf(&mut r))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
        }
    }
    (got0, got1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_over_websocket_and_spdy() {
    let rig = Rig::start().await;
    let p1 = echo_server(b"P1:").await;
    let p2 = echo_server(b"P2:").await;
    let lp1 = line_echo_server(b"P1:").await;
    let lp2 = line_echo_server(b"P2:").await;
    let pf = "/api/v1/namespaces/default/pods/web/portforward";

    // WebSocket v4.channel.k8s.io port-forward, two ports (offering v5,v4 picks v4).
    let (got0, got1) = ws_v4_port_forward(&rig, pf, lp1, lp2, b"alpha\n", b"beta\n").await;
    assert_eq!(got0, b"P1:alpha");
    assert_eq!(got1, b"P2:beta");

    // SPDY/3.1 port-forward (ports travel in stream headers).
    {
        let resp = rig
            .send(
                Some("streamer"),
                "POST",
                pf,
                &[
                    ("connection", "Upgrade"),
                    ("upgrade", "SPDY/3.1"),
                    ("x-stream-protocol-version", spdy_pf::PROTOCOL_V1),
                ],
                b"",
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let (session, conn) = Session::new(io, Role::Client, SessionConfig::default());
        let conn_task = tokio::spawn(conn);
        let mut s1 = spdy_pf::open(&session, p1, "req-1").await.unwrap();
        let mut s2 = spdy_pf::open(&session, p2, "req-2").await.unwrap();
        s1.data.send(b"spdy-one").await.unwrap();
        s1.data.close().unwrap();
        s2.data.send(b"spdy-two").await.unwrap();
        s2.data.close().unwrap();
        let mut got1 = Vec::new();
        while let Some(c) = s1.data.recv().await.unwrap() {
            got1.extend_from_slice(&c);
        }
        let mut got2 = Vec::new();
        while let Some(c) = s2.data.recv().await.unwrap() {
            got2.extend_from_slice(&c);
        }
        assert_eq!(got1, b"P1:spdy-one");
        assert_eq!(got2, b"P2:spdy-two");
        session.close();
        let _closed = conn_task.await;
    }
    rig.wait_tunnels_closed().await;

    // A client that vanishes mid-tunnel leaks no task.
    {
        let key = generate_key();
        let resp = rig
            .send(
                Some("streamer"),
                "GET",
                &format!("{pf}?ports={p1}"),
                &ws_headers(&key, "v4.channel.k8s.io"),
                b"",
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let io = hyper::upgrade::on(resp).await.unwrap();
        assert_eq!(rig.proxy.active_tunnels(), 1);
        drop(io);
        rig.wait_tunnels_closed().await;
    }

    // Invalid ports never reach the kubelet.
    let key = generate_key();
    let (code, _, _) = rig
        .call(
            Some("streamer"),
            "GET",
            &format!("{pf}?ports=0"),
            &ws_headers(&key, "v4.channel.k8s.io"),
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
}

/// R1 P1-3: every kubelet request names the UID of the Pod object the API
/// server resolved — `/exec|attach/{ns}/{pod}/{uid}/{c}`,
/// `/portForward/{ns}/{pod}/{uid}` and `/containerLogs/…?podUID=` — so the
/// kubelet can never serve a same-name previous Pod's sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kubelet_requests_name_the_resolved_pod_uid() {
    let rig = Rig::start().await;
    let pod = rig
        .admin_json("GET", "/api/v1/namespaces/default/pods/web", &Value::Null)
        .await;
    let uid = pod["metadata"]["uid"].as_str().unwrap().to_owned();
    assert!(!uid.is_empty());

    rig.write_log("web", "app", &["uid-bound"]);
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let o = ws_exec(
        &rig,
        "streamer",
        "/api/v1/namespaces/default/pods/web/exec?command=upper&command=0&stdin=true&stdout=true",
        &stdin_then_close(b"uid"),
    )
    .await;
    assert_eq!(o.status, status::Outcome::Success);
    let o = ws_exec(
        &rig,
        "streamer",
        "/api/v1/namespaces/default/pods/web/attach?stdout=true",
        &[],
    )
    .await;
    assert_eq!(o.status, status::Outcome::Success);
    let (p1, p2) = (
        line_echo_server(b"P1:").await,
        line_echo_server(b"P2:").await,
    );
    let (got0, _) = ws_v4_port_forward(
        &rig,
        "/api/v1/namespaces/default/pods/web/portforward",
        p1,
        p2,
        b"a\n",
        b"b\n",
    )
    .await;
    assert_eq!(got0, b"P1:a");

    let seen = rig.kubelet_uids.lock().unwrap().clone();
    assert!(seen.len() >= 4, "{seen:?}");
    assert!(
        seen.iter().all(|u| u.as_deref() == Some(uid.as_str())),
        "kubelet calls {seen:?} must all name pod uid {uid}"
    );
}

// ---------------------------------------------------------------------------
// 5. pods/proxy, services/proxy, nodes/proxy
// ---------------------------------------------------------------------------

/// This host's routable (non-loopback) IPv4 source address, if any (a
/// connected UDP socket sends nothing). Falls back to Linux `/proc/net/fib_trie`
/// for sandboxed environments without a default route.
fn routable_ipv4() -> Option<Ipv4Addr> {
    if let Ok(s) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        if s.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).is_ok() {
            if let Ok(SocketAddr::V4(v4)) = s.local_addr() {
                let ip = *v4.ip();
                if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                    return Some(ip);
                }
            }
        }
    }
    let trie = std::fs::read_to_string("/proc/net/fib_trie").ok()?;
    let mut prev: Option<Ipv4Addr> = None;
    for line in trie.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("|-- ") {
            prev = rest.trim().parse::<Ipv4Addr>().ok();
        } else if trimmed.contains("LOCAL") {
            if let Some(ip) = prev.take() {
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_link_local()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && std::net::TcpListener::bind((ip, 0)).is_ok()
                {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Echoes method, path and request headers as JSON and sets a permissive
/// CORS policy; `/redirect` answers a `302` to an absolute path,
/// `/redirect-abs` a `302` to its own origin with only a query + fragment.
async fn http_backend() -> u16 {
    let l = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let method = req.method().to_string();
                    let target = req.uri().to_string();
                    let headers: BTreeMap<String, String> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                        .collect();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let mut resp = Response::new(Full::new(Bytes::from(
                        serde_json::to_vec(&json!({
                            "method": method,
                            "target": target,
                            "headers": headers,
                            "body": String::from_utf8_lossy(&body),
                        }))
                        .unwrap(),
                    )));
                    if target.starts_with("/redirect-abs") {
                        *resp.status_mut() = StatusCode::FOUND;
                        let to = format!("http://{}?next=%2Fa#frag", headers["host"]);
                        resp.headers_mut().insert("location", to.parse().unwrap());
                    } else if target.starts_with("/redirect") {
                        *resp.status_mut() = StatusCode::FOUND;
                        resp.headers_mut()
                            .insert("location", "/landing?from=redirect".parse().unwrap());
                    }
                    let h = resp.headers_mut();
                    h.insert("x-backend", "yes".parse().unwrap());
                    h.insert("access-control-allow-origin", "*".parse().unwrap());
                    h.insert("access-control-allow-credentials", "true".parse().unwrap());
                    h.insert(
                        "access-control-allow-headers",
                        "authorization".parse().unwrap(),
                    );
                    h.insert("access-control-allow-methods", "DELETE".parse().unwrap());
                    h.insert("access-control-max-age", "600".parse().unwrap());
                    Ok::<_, core::convert::Infallible>(resp)
                });
                let _served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_service_and_node_proxy_strip_credentials() {
    let rig = Rig::start().await;
    let port = http_backend().await;
    let port_s = port.to_string();
    // EndpointSlice validation (like upstream) refuses loopback addresses, so
    // the Service endpoint / pod IP is this host's routable IPv4 address.
    let host_ip = routable_ipv4();
    let pod_ip = host_ip.unwrap_or(Ipv4Addr::LOCALHOST);
    rig.add_pod_at("webapp", Some(NODE), &[("app", &[("http", port)])], pod_ip)
        .await;
    // Service `websvc` (port 80 → named port "http") + single-port named `websvc-named`
    // ("web") + single-port unnamed `websvc-unnamed` ("") + their EndpointSlices.
    if let Some(ip) = host_ip {
        rig.admin_json(
            "POST",
            "/api/v1/namespaces/default/services",
            &json!({"metadata": {"name": "websvc"}, "spec": {"ports": [{"name": "http", "port": 80, "targetPort": port}]}}),
        )
        .await;
        rig.admin_json(
            "POST",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            &json!({
                "metadata": {"name": "websvc-abc", "labels": {"kubernetes.io/service-name": "websvc"}},
                "addressType": "IPv4",
                "endpoints": [{
                    "addresses": [ip.to_string()],
                    "conditions": {"ready": true},
                    "targetRef": {"kind": "Pod", "namespace": "default", "name": "webapp"},
                }],
                "ports": [{"name": "http", "port": port, "protocol": "TCP"}],
            }),
        )
        .await;
        rig.admin_json(
            "POST",
            "/api/v1/namespaces/default/services",
            &json!({"metadata": {"name": "websvc-named"}, "spec": {"ports": [{"name": "web", "port": 80, "targetPort": port}]}}),
        )
        .await;
        rig.admin_json(
            "POST",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            &json!({
                "metadata": {"name": "websvc-named-abc", "labels": {"kubernetes.io/service-name": "websvc-named"}},
                "addressType": "IPv4",
                "endpoints": [{
                    "addresses": [ip.to_string()],
                    "conditions": {"ready": true},
                    "targetRef": {"kind": "Pod", "namespace": "default", "name": "webapp"},
                }],
                "ports": [{"name": "web", "port": port, "protocol": "TCP"}],
            }),
        )
        .await;
        rig.admin_json(
            "POST",
            "/api/v1/namespaces/default/services",
            &json!({"metadata": {"name": "websvc-unnamed"}, "spec": {"ports": [{"port": 80, "targetPort": port}]}}),
        )
        .await;
        rig.admin_json(
            "POST",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            &json!({
                "metadata": {"name": "websvc-unnamed-abc", "labels": {"kubernetes.io/service-name": "websvc-unnamed"}},
                "addressType": "IPv4",
                "endpoints": [{
                    "addresses": [ip.to_string()],
                    "conditions": {"ready": true},
                    "targetRef": {"kind": "Pod", "namespace": "default", "name": "webapp"},
                }],
                "ports": [{"name": "", "port": port, "protocol": "TCP"}],
            }),
        )
        .await;
    } else {
        eprintln!("no routable IPv4 address: skipping services/proxy endpoints");
    }

    let leaky = [
        ("authorization", "Bearer super-secret-apiserver-token"),
        // Impersonation is applied (authz runs as `proxier`), then dropped.
        ("impersonate-user", "proxier"),
        ("impersonate-extra-scopes", "view"),
        ("proxy-authorization", "Basic abc"),
        ("connection", "keep-alive, x-hop"),
        ("x-hop", "1"),
        ("keep-alive", "timeout=5"),
        ("te", "trailers"),
        // Front-proxy identity headers are never forwarded to a backend.
        ("x-remote-user", "mallory"),
        ("x-remote-uid", "uid-mallory"),
        ("X-Remote-Group", "system:masters"),
        ("X-Remote-Uid", "0"),
        ("X-Remote-Extra-Scopes", "everything"),
        ("x-app", "kept"),
    ];
    let mut cases = vec![
        // pods/proxy: default (first declared) port, path + query forwarded.
        (
            "/api/v1/namespaces/default/pods/webapp/proxy/api/items?limit=2".to_owned(),
            "/api/items?limit=2",
        ),
        // pods/proxy: explicit numeric port and traversal cleaned.
        (
            format!("/api/v1/namespaces/default/pods/http:webapp:{port_s}/proxy/a/../../b/"),
            "/b/",
        ),
        // nodes/proxy: a non-kubelet node port goes through the proxy transport.
        (
            format!("/api/v1/nodes/{NODE}:{port_s}/proxy/metrics"),
            "/metrics",
        ),
    ];
    if host_ip.is_some() {
        cases.extend([
            // services/proxy: numeric service port → named endpoint port.
            (
                "/api/v1/namespaces/default/services/websvc:80/proxy/svc?x=1".to_owned(),
                "/svc?x=1",
            ),
            (
                "/api/v1/namespaces/default/services/websvc:http/proxy".to_owned(),
                "/",
            ),
            // services/proxy: explicit named port on single-port named Service → 200.
            (
                "/api/v1/namespaces/default/services/websvc-named:web/proxy/explicit-named"
                    .to_owned(),
                "/explicit-named",
            ),
            // services/proxy: omitted port on single-port unnamed Service (name: "") → 200.
            (
                "/api/v1/namespaces/default/services/websvc-unnamed/proxy/default-unnamed"
                    .to_owned(),
                "/default-unnamed",
            ),
        ]);
    }
    for (path, want_target) in cases {
        let (code, h, body) = rig
            .call(Some("admin"), "POST", &path, &leaky, br#"{"payload":1}"#)
            .await;
        assert_eq!(
            code,
            StatusCode::OK,
            "{path}: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(h["x-backend"], "yes");
        // The backend's CORS policy is dropped (upstream removeCORSHeaders).
        for cors in [
            "access-control-allow-origin",
            "access-control-allow-credentials",
            "access-control-allow-headers",
            "access-control-allow-methods",
        ] {
            assert!(!h.contains_key(cors), "{path} relayed {cors}");
        }
        assert_eq!(h["access-control-max-age"], "600");
        let echo: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(echo["method"], "POST", "{path}");
        assert_eq!(echo["target"], want_target, "{path}");
        assert_eq!(echo["body"], r#"{"payload":1}"#);
        let hdrs = echo["headers"].as_object().unwrap();
        for leaked in [
            "authorization",
            "impersonate-user",
            "impersonate-extra-scopes",
            "proxy-authorization",
            "x-hop",
            "keep-alive",
            "te",
            "x-remote-user",
            "x-remote-uid",
            "x-remote-group",
            "x-remote-uid",
            "x-remote-extra-scopes",
        ] {
            assert!(
                !hdrs.contains_key(leaked),
                "{path} leaked {leaked}: {hdrs:?}"
            );
        }
        assert_eq!(hdrs["x-app"], "kept");
        // Upstream upgradeaware.go:246 preserves incoming Host ("localhost").
        let host = hdrs["host"].as_str().unwrap();
        assert_eq!(host, "localhost", "{path}: Host {host}");
        assert!(
            hdrs.contains_key("x-forwarded-uri"),
            "{path}: missing X-Forwarded-Uri: {hdrs:?}"
        );
        assert!(
            hdrs.contains_key("x-forwarded-for"),
            "{path}: missing X-Forwarded-For: {hdrs:?}"
        );
    }

    // Impersonation is honoured for authz, then its headers are dropped.
    let (code, _, body) = rig
        .call(
            Some("admin"),
            "GET",
            "/api/v1/namespaces/default/pods/webapp/proxy/imp",
            &[("impersonate-user", "proxier")],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let echo: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        !echo["headers"]
            .as_object()
            .unwrap()
            .contains_key("impersonate-user")
    );
    assert!(
        rig.authz_log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l == "proxier:get:pods/proxy")
    );

    // Redirects stay inside the proxy prefix.
    let (code, h, _) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/webapp/proxy/redirect",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::FOUND);
    assert_eq!(
        h["location"],
        "/api/v1/namespaces/default/pods/webapp/proxy/landing?from=redirect"
    );
    // A same-origin redirect with only a query + fragment keeps both.
    let (code, h, _) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/webapp/proxy/redirect-abs",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::FOUND);
    // Upstream `transport.go:157`: when `Location` host matches incoming `Host`
    // (`localhost`), scheme+host are preserved while the path is prefixed.
    assert_eq!(
        h["location"],
        "http://localhost/api/v1/namespaces/default/pods/webapp/proxy/?next=%2Fa#frag"
    );

    // A bare `…/proxy` GET / HEAD is redirected to `…/proxy/` (query kept),
    // without contacting the backend.
    let mut roots = vec![
        "/api/v1/namespaces/default/pods/webapp/proxy".to_owned(),
        format!("/api/v1/nodes/{NODE}/proxy"),
    ];
    if host_ip.is_some() {
        roots.push("/api/v1/namespaces/default/services/websvc:http/proxy".to_owned());
    }
    for root in roots {
        for method in ["GET", "HEAD"] {
            let (code, h, body) = rig
                .call(
                    Some("proxier"),
                    method,
                    &format!("{root}?a=1&b=%2F"),
                    &[],
                    b"",
                )
                .await;
            assert_eq!(code, StatusCode::MOVED_PERMANENTLY, "{method} {root}");
            assert_eq!(h["location"], format!("{root}/?a=1&b=%2F"));
            assert!(body.is_empty());
        }
    }

    // nodes/proxy without a port reaches the kubelet over verified mTLS.
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            &format!("/api/v1/nodes/{NODE}/proxy/healthz"),
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body.as_ref(), b"ok");

    // Encoded slashes follow Go `URL.Path` decoding + dot-cleaning before
    // forwarding the fresh backend URL (`/a/../b` -> `/b`, never climbing above `/`).
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/webapp/proxy/a%2f..%2fb",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let cleaned_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(cleaned_json["target"], "/b");

    // Malformed escapes, encoded control bytes, bad ids, unknown targets.
    for (path, want) in [
        ("/api/v1/namespaces/default/pods/webapp/proxy/a%zzb", 400),
        ("/api/v1/namespaces/default/pods/webapp/proxy/a%00b", 400),
        ("/api/v1/namespaces/default/pods/ftp:webapp:80/proxy/", 400),
        // Upstream service/storage.go:415 reads Service only for numeric ports;
        // omitted/non-numeric port on missing Service falls through to slices -> 503.
        ("/api/v1/namespaces/default/services/nosvc/proxy/", 503),
        ("/api/v1/namespaces/default/services/nosvc:80/proxy/", 404),
        (
            "/api/v1/namespaces/default/services/websvc:81/proxy/",
            if host_ip.is_some() { 503 } else { 404 },
        ),
        // Upstream ResourceLocation passes omitted :port through as ""; it does
        // not match a named EndpointSlice port ("http" / "web") → 503.
        (
            "/api/v1/namespaces/default/services/websvc/proxy/default-port",
            if host_ip.is_some() { 503 } else { 404 },
        ),
        (
            "/api/v1/namespaces/default/services/websvc-named/proxy/omitted-named",
            if host_ip.is_some() { 503 } else { 404 },
        ),
        ("/api/v1/nodes/ghost-node/proxy/", 404),
    ] {
        let (code, _, body) = rig.call(Some("proxier"), "GET", path, &[], b"").await;
        assert_eq!(
            code.as_u16(),
            want,
            "{path}: {}",
            String::from_utf8_lossy(&body)
        );
    }
}

/// agnhost `porter`-like backend on 127.0.0.1: `/` answers
/// `<a href="/rewriteme">test</a>` as `text/html`, `/plain` the same bytes as
/// `text/plain`, `/gz` the HTML gzip-encoded. Served over TLS with `cert`
/// (whatever it chains to) when given.
async fn html_backend(cert: Option<&SignedCertificate>) -> u16 {
    let acceptor = cert.map(|c| {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_of(c)], key_of(c))
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsAcceptor::from(Arc::new(cfg))
    });
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let html: &[u8] = br#"<a href="/rewriteme">test</a>"#;
                    let (body, ctype, gz) = match req.uri().path() {
                        "/plain" => (html.to_vec(), "text/plain", false),
                        "/gz" => {
                            let mut e = flate2::write::GzEncoder::new(
                                Vec::new(),
                                flate2::Compression::default(),
                            );
                            e.write_all(html).unwrap();
                            (e.finish().unwrap(), "text/html", true)
                        }
                        _ => (html.to_vec(), "text/html; charset=utf-8", false),
                    };
                    let mut resp = Response::new(Full::new(Bytes::from(body)));
                    resp.headers_mut()
                        .insert("content-type", ctype.parse().unwrap());
                    if gz {
                        resp.headers_mut()
                            .insert("content-encoding", "gzip".parse().unwrap());
                    }
                    Ok::<_, core::convert::Infallible>(resp)
                });
                let http = hyper::server::conn::http1::Builder::new();
                if let Some(a) = acceptor {
                    let Ok(tls) = a.accept(s).await else {
                        return;
                    };
                    let _served = http.serve_connection(TokioIo::new(tls), svc).await;
                } else {
                    let _served = http.serve_connection(TokioIo::new(s), svc).await;
                }
            });
        }
    });
    port
}

/// Conformance `[sig-network] Proxy version v1 should proxy through a
/// service and a pod`: `text/html` answers of `pods/proxy` have their
/// absolute-path links moved under the proxy prefix (upstream proxy
/// `Transport`), and an `https:` pod backend with a certificate the API
/// server cannot verify (agnhost `porter`'s self-signed one) is dialed like
/// upstream `CreateProxyTransport` does (`InsecureSkipVerify`), unless
/// `EndpointTls::Verified` is configured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_proxy_rewrites_html_and_dials_unverifiable_https_pods() {
    let self_signed = server_cert(&new_ca(), &["localhost"], &[]);
    let http_port = html_backend(None).await;
    let https_port = html_backend(Some(&self_signed)).await;
    let rig = Rig::start().await;
    rig.add_pod(
        "porter",
        Some(NODE),
        &[("app", &[("http", http_port), ("tls", https_port)])],
    )
    .await;
    let ns = "/api/v1/namespaces/default/pods";
    let get = |path: String| {
        let rig = &rig;
        async move {
            let (code, h, body) = rig.call(Some("admin"), "GET", &path, &[], b"").await;
            (path, code, h, String::from_utf8_lossy(&body).into_owned())
        }
    };
    for target in [
        format!("http:porter:{http_port}"),
        format!("porter:{http_port}"),
        "porter".to_owned(),
        format!("https:porter:{https_port}"),
        // Upstream `pod/strategy.go:598` + `test/e2e/network/proxy.go:258` only
        // resolve omitted pod ports, never explicit named container ports.
    ] {
        let prefix = format!("{ns}/{target}/proxy");
        let (path, code, h, body) = get(format!("{prefix}/")).await;
        assert_eq!(code, StatusCode::OK, "{path}: {body}");
        assert_eq!(
            body,
            format!(r#"<a href="{prefix}/rewriteme">test</a>"#),
            "{path}"
        );
        if let Some(len) = h.get("content-length") {
            assert_eq!(len.to_str().unwrap(), body.len().to_string(), "{path}");
        }
    }
    // Not HTML: relayed byte for byte.
    let (path, code, _, body) = get(format!("{ns}/porter:{http_port}/proxy/plain")).await;
    assert_eq!(code, StatusCode::OK, "{path}");
    assert_eq!(body, r#"<a href="/rewriteme">test</a>"#, "{path}");
    // gzip-coded HTML is decoded, rewritten and re-encoded.
    let gz_path = format!("{ns}/porter:{http_port}/proxy/gz");
    let (code, h, raw) = rig.call(Some("admin"), "GET", &gz_path, &[], b"").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(h["content-encoding"], "gzip");
    let mut html = String::new();
    flate2::read::GzDecoder::new(&raw[..])
        .read_to_string(&mut html)
        .unwrap();
    assert_eq!(
        html,
        format!(r#"<a href="{ns}/porter:{http_port}/proxy/rewriteme">test</a>"#)
    );

    // Opting into verification: a pod certificate chaining to the backend CA
    // bundle (here the rig's CA) for the pod IP is accepted, the
    // unverifiable one is refused before any request byte is sent.
    let strict = Rig::start_with(KubeletOpts {
        tune: |c, ca| {
            c.endpoint_tls = EndpointTls::Verified;
            c.backend_ca = vec![CertificateDer::from(ca.cert_der().to_vec())];
        },
        ..KubeletOpts::DEFAULT
    })
    .await;
    let trusted = server_cert(&strict.ca, &[], &[IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let trusted_port = html_backend(Some(&trusted)).await;
    strict
        .add_pod(
            "porter",
            Some(NODE),
            &[("app", &[("tls", https_port), ("good", trusted_port)])],
        )
        .await;
    let good = format!("{ns}/https:porter:{trusted_port}/proxy");
    let (code, _, body) = strict
        .call(Some("admin"), "GET", &format!("{good}/"), &[], b"")
        .await;
    assert_eq!(
        (code, String::from_utf8_lossy(&body).into_owned()),
        (
            StatusCode::OK,
            format!(r#"<a href="{good}/rewriteme">test</a>"#)
        )
    );
    let (code, _, body) = strict
        .call(
            Some("admin"),
            "GET",
            &format!("{ns}/https:porter:{https_port}/proxy/"),
            &[],
            b"",
        )
        .await;
    assert_eq!(
        code,
        StatusCode::BAD_GATEWAY,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let st = Rig::status_of(&body);
    assert!(
        st["message"].as_str().unwrap().contains("certificate"),
        "{st}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_refuses_loopback_targets_by_default() {
    let ca = new_ca();
    let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
    let proxy = Arc::new(
        NodeProxy::new(NodeProxyConfig {
            kubelet: KubeletClientConfig {
                ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
                ..KubeletClientConfig::default()
            },
            ..NodeProxyConfig::default()
        })
        .unwrap(),
    );
    let api = ApiServer::new(Arc::clone(&pipeline))
        .with_node_proxy(proxy)
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = api.local_addr();
    let req = |method: &'static str, path: &'static str, body: Value| async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut s, conn) = client_http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let r = s
            .send_request(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let code = r.status();
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (code, b)
    };
    let (code, _) = req(
        "POST",
        "/api/v1/namespaces/default/pods",
        json!({"metadata": {"name": "lo"}, "spec": {"containers": [{"name": "c", "image": "x"}]}}),
    )
    .await;
    assert!(code.is_success());
    let (_, b) = req("GET", "/api/v1/namespaces/default/pods/lo", Value::Null).await;
    let mut pod: Value = serde_json::from_slice(&b).unwrap();
    pod["status"] = json!({"podIP": "127.0.0.1"});
    let path: &'static str = "/api/v1/namespaces/default/pods/lo/status";
    let (code, _) = req("PUT", path, pod).await;
    assert!(code.is_success());
    let (code, body) = req(
        "GET",
        "/api/v1/namespaces/default/pods/lo:8080/proxy/",
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(Rig::status_of(&body)["message"], "address not allowed");

    // Host-network pods are refused for pods/proxy and services/proxy (their
    // address is the node's: proxying would reach node-host listeners).
    let (code, _) = req(
        "POST",
        "/api/v1/namespaces/default/pods",
        json!({"metadata": {"name": "hn"}, "spec": {"hostNetwork": true, "containers": [{"name": "c", "image": "x"}]}}),
    )
    .await;
    assert!(code.is_success());
    let (_, b) = req("GET", "/api/v1/namespaces/default/pods/hn", Value::Null).await;
    let mut pod: Value = serde_json::from_slice(&b).unwrap();
    pod["status"] = json!({"podIP": "10.0.0.5", "podIPs": [{"ip": "10.0.0.5"}]});
    let (code, _) = req("PUT", "/api/v1/namespaces/default/pods/hn/status", pod).await;
    assert!(code.is_success());
    let (code, _) = req(
        "POST",
        "/api/v1/namespaces/default/services",
        json!({"metadata": {"name": "hn-svc"}, "spec": {"ports": [{"port": 80, "targetPort": 8080}]}}),
    )
    .await;
    assert!(code.is_success());
    let (code, b) = req(
        "POST",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        json!({
            "metadata": {"name": "hn-svc-1", "labels": {"kubernetes.io/service-name": "hn-svc"}},
            "addressType": "IPv4",
            "endpoints": [{
                "addresses": ["10.0.0.5"],
                "conditions": {"ready": true},
                "targetRef": {"kind": "Pod", "namespace": "default", "name": "hn"},
            }],
            "ports": [{"port": 8080, "protocol": "TCP"}],
        }),
    )
    .await;
    assert!(code.is_success(), "{}", String::from_utf8_lossy(&b));
    // A slice of another Service (the label decides, not the slice name).
    let (code, _) = req(
        "POST",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        json!({
            "metadata": {"name": "hn-svc-other", "labels": {"kubernetes.io/service-name": "unrelated"}},
            "addressType": "IPv4",
            "endpoints": [{"addresses": ["10.0.0.9"], "conditions": {"ready": true},
                "targetRef": {"kind": "Pod", "namespace": "default", "name": "lo"}}],
            "ports": [{"port": 8080, "protocol": "TCP"}],
        }),
    )
    .await;
    assert!(code.is_success());
    for path in [
        "/api/v1/namespaces/default/pods/hn:8080/proxy/",
        "/api/v1/namespaces/default/services/hn-svc/proxy/",
        "/api/v1/namespaces/default/services/hn-svc:80/proxy/x",
    ] {
        let (code, body) = req("GET", path, Value::Null).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{path}");
        let msg = Rig::status_of(&body)["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(msg.contains("spec.hostNetwork"), "{path}: {msg}");
    }
    // Without a kubelet CA bundle the proxy cannot even be built.
    assert!(NodeProxy::new(NodeProxyConfig::default()).is_err());
    api.shutdown().await;
}

// ---------------------------------------------------------------------------
// 6. Kubelet serving certificate verification + apiserver client certificate
// ---------------------------------------------------------------------------

/// A TLS listener presenting `cert`; counts completed handshakes and every
/// decrypted byte received.
async fn rogue_kubelet(cert: &SignedCertificate) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_of(cert)], key_of(cert))
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (handshakes, bytes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (h2, b2) = (Arc::clone(&handshakes), Arc::clone(&bytes));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (acceptor, h, b) = (acceptor.clone(), Arc::clone(&h2), Arc::clone(&b2));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0_u8; 4096];
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    b.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });
    (port, handshakes, bytes)
}

/// F-230: a kubelet endpoint still waiting for its serving certificate (the
/// agent's `refuse_while_pending`, upstream `pkg/kubelet/kubelet.go:962-967`):
/// answers every `ClientHello` with a fatal `internal_error` alert.
async fn pending_kubelet() -> u16 {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                drop(s.read(&mut buf).await);
                drop(
                    s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50])
                        .await,
                );
                drop(s.shutdown().await);
                while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
            });
        }
    });
    port
}

/// F-230: `kubectl exec` / `logs` to a pod whose node has no approved
/// kubelet serving certificate fail at once (upstream: the kubelet refuses
/// the TLS handshake) with `502 error dialing backend`.
///
/// F-257 (RC8-01): the pending kubelet-serving CSR is named only to a
/// caller that may `get` that CSR; a pod-stream reader without that grant
/// (or with `get` on another CSR only) sees upstream's generic error, with
/// no CSR name or approval state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unapproved_kubelet_serving_cert_fails_fast_naming_the_csr_only_to_its_readers() {
    use base64::Engine as _;

    // A dial timeout far above the bound asserted below.
    let rig = Rig::start_with(KubeletOpts {
        tune: |c, _| c.dial_timeout = Duration::from_secs(30),
        ..KubeletOpts::DEFAULT
    })
    .await;
    let node = "unapproved-node";
    rig.add_node(node, pending_kubelet().await).await;
    rig.add_pod("unapproved-pod", Some(node), &[("app", &[])])
        .await;
    let csr = rk_authn::generate_node_serving_csr(
        node,
        &[node.to_owned()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )
    .unwrap();
    let request = base64::engine::general_purpose::STANDARD.encode(csr.csr_pem.as_bytes());
    rig.admin_json(
        "POST",
        "/apis/certificates.k8s.io/v1/certificatesigningrequests",
        &json!({
            "metadata": {"name": PENDING_SERVING_CSR},
            "spec": {
                "request": request,
                "signerName": "kubernetes.io/kubelet-serving",
                "usages": ["digital signature", "server auth"],
            },
        }),
    )
    .await;
    let key = generate_key();
    let mut checked = 0;
    for (path, upgrade) in [
        (
            "/api/v1/namespaces/default/pods/unapproved-pod/exec?command=ls&stdout=true",
            true,
        ),
        ("/api/v1/namespaces/default/pods/unapproved-pod/log", false),
    ] {
        let hdrs: Vec<(&str, &str)> = if upgrade {
            ws_headers(&key, "v5.channel.k8s.io").to_vec()
        } else {
            Vec::new()
        };
        for (user, named) in [
            ("streamer", false),
            ("other-csr-streamer", false),
            ("csr-streamer", true),
        ] {
            let started = std::time::Instant::now();
            let (code, _, body) = rig.call(Some(user), "GET", path, &hdrs, b"").await;
            let waited = started.elapsed();
            assert!(
                waited < Duration::from_secs(5),
                "{user} {path}: must fail at once, not at the dial timeout (waited {waited:?})"
            );
            assert_eq!(
                code,
                StatusCode::BAD_GATEWAY,
                "{user} {path}: {}",
                String::from_utf8_lossy(&body)
            );
            let st = Rig::status_of(&body);
            let msg = st["message"].as_str().unwrap();
            assert!(
                msg.starts_with("error dialing backend: "),
                "{user} {path}: {msg}"
            );
            let hint = "kubelet serving certificate for node \"unapproved-node\" not approved \
                        (CSR node-serving-unapproved-node-1 pending";
            if named {
                assert!(
                    msg.contains(hint),
                    "{user} {path}: a caller that may get the CSR is told its name: {msg}"
                );
            } else {
                for leak in [
                    PENDING_SERVING_CSR,
                    "kubelet serving certificate",
                    "not approved",
                    "not issued",
                    "pending",
                    "certificate approve",
                ] {
                    assert!(
                        !msg.contains(leak),
                        "{user} {path}: a caller without get on the CSR must not see {leak:?}: {msg}"
                    );
                }
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 6, "every (path, caller) pair must be checked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kubelet_serving_cert_is_verified_and_client_cert_presented() {
    let rig = Rig::start().await;
    // (a) Untrusted CA (self-signed chain) on 127.0.0.1.
    let other_ca = new_ca();
    let untrusted = server_cert(
        &other_ca,
        &["localhost"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    // (b) Trusted CA, but the SAN does not cover the node address.
    let mismatched = server_cert(
        &rig.ca,
        &["kubelet.example"],
        &[IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))],
    );
    for (node, cert, why) in [
        ("rogue-node", &untrusted, "invalid peer certificate"),
        ("mismatch-node", &mismatched, "not valid for name"),
    ] {
        let (port, handshakes, bytes) = rogue_kubelet(cert).await;
        rig.add_node(node, port).await;
        rig.add_pod(&format!("{node}-pod"), Some(node), &[("app", &[])])
            .await;
        let key = generate_key();
        let paths = [
            (
                format!(
                    "/api/v1/namespaces/default/pods/{node}-pod/exec?command=steal&stdin=true&stdout=true"
                ),
                true,
            ),
            (
                format!("/api/v1/namespaces/default/pods/{node}-pod/log"),
                false,
            ),
            (format!("/api/v1/nodes/{node}/proxy/healthz"), false),
        ];
        for (path, upgrade) in paths {
            let hdrs: Vec<(&str, &str)> = if upgrade {
                ws_headers(&key, "v5.channel.k8s.io").to_vec()
            } else {
                Vec::new()
            };
            let user = if path.contains("/nodes/") {
                "proxier"
            } else {
                "streamer"
            };
            let (code, _, body) = rig.call(Some(user), "GET", &path, &hdrs, b"").await;
            let want = StatusCode::BAD_GATEWAY;
            assert_eq!(code, want, "{path}: {}", String::from_utf8_lossy(&body));
            let st = Rig::status_of(&body);
            assert_eq!(st["code"], u64::from(want.as_u16()));
            assert!(st["message"].as_str().unwrap().contains(why), "{st}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            0,
            "{node}: TLS must never complete"
        );
        assert_eq!(
            bytes.load(Ordering::SeqCst),
            0,
            "{node}: no request byte may leak"
        );
    }

    // (c) Trusted CA and the node address, but the genuine kubelet
    // certificate of ANOTHER node (node A publishes node B's address and
    // port): refused DURING the TLS handshake (before client cert / Finished
    // or any request byte).
    // (d) Neither a `system:node:` subject nor the node's exact DNS name
    // (only a wildcard): refused likewise.
    // (e) Two Subject CNs (both naming this node, plus its DNS SAN): an
    // ambiguous identity, refused likewise.
    let node_b = kubelet_cert(&rig.ca, "impostor-b");
    let multi_cn = multi_cn_kubelet_cert(&rig.ca, "multi-cn-a");
    let wildcard = rig
        .ca
        .sign_leaf(
            &LeafCertSpec::server(
                "kubelet",
                vec!["*.impostor".to_owned(), "*".to_owned()],
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            &SystemClock,
        )
        .unwrap();
    for (node, cert) in [
        ("impostor-a", &node_b),
        ("wild-a", &wildcard),
        ("multi-cn-a", &multi_cn),
    ] {
        let (port, handshakes, bytes) = rogue_kubelet(cert).await;
        rig.add_node(node, port).await;
        rig.add_pod(&format!("{node}-pod"), Some(node), &[("app", &[])])
            .await;
        for (user, path) in [
            ("proxier", format!("/api/v1/nodes/{node}/proxy/healthz")),
            (
                "streamer",
                format!("/api/v1/namespaces/default/pods/{node}-pod/log"),
            ),
        ] {
            let (code, _, body) = rig.call(Some(user), "GET", &path, &[], b"").await;
            assert_eq!(
                code,
                StatusCode::BAD_GATEWAY,
                "{path}: {}",
                String::from_utf8_lossy(&body)
            );
            let st = Rig::status_of(&body);
            assert!(
                st["message"]
                    .as_str()
                    .unwrap()
                    .contains("does not identify node"),
                "{st}"
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            0,
            "{node}: impostor/ambiguous kubelet leaf must be rejected during TLS handshake"
        );
        assert_eq!(
            bytes.load(Ordering::SeqCst),
            0,
            "{node}: no request byte may reach another node's kubelet"
        );
    }

    // The real kubelet rejects an apiserver that presents no client cert.
    let anon = Rig::start_with(KubeletOpts {
        client_cert: false,
        ..KubeletOpts::DEFAULT
    })
    .await;
    anon.write_log("web", "app", &["secret"]);
    let key = generate_key();
    let (code, _, body) = anon
        .call(
            Some("streamer"),
            "GET",
            "/api/v1/namespaces/default/pods/web/exec?command=ls&stdout=true",
            &ws_headers(&key, "v5.channel.k8s.io"),
            b"",
        )
        .await;
    assert_eq!(
        code,
        StatusCode::UNAUTHORIZED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (code, _, body) = anon
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert!(!String::from_utf8_lossy(&body).contains("secret"));
    assert_eq!(anon.kubelet_calls.load(Ordering::SeqCst), 0);
    // … while the mTLS-configured apiserver is authenticated by the kubelet.
    rig.write_log("web", "app", &["visible"]);
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body.as_ref(), b"visible\n");
}

// ---------------------------------------------------------------------------
// 7. Exact subresource RBAC, before any lookup or dial
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subresource_rbac_is_enforced_before_lookup_and_dial() {
    let rig = Rig::start().await;
    let key = generate_key();
    let ws = ws_headers(&key, "v5.channel.k8s.io");
    let spdy = [
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", "v4.channel.k8s.io"),
    ];
    // Unauthenticated: 401 Status, nothing read, accepted or called.
    let before = rig.backend_counters();
    let (code, _, body) = rig
        .call(
            None,
            "GET",
            "/api/v1/namespaces/default/pods/web/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert_eq!(Rig::status_of(&body)["reason"], "Unauthorized");
    assert_eq!(rig.backend_counters(), before);

    // `get pods` only: every connect subresource is 403 — even for pods that
    // do not exist (authorization precedes the lookup): no storage read, no
    // TCP accept in front of the kubelet, no kubelet runtime call.
    for pod in ["web", "ghost"] {
        let ns = "/api/v1/namespaces/default";
        let cases: [(&str, String, &[Header<'_>]); 7] = [
            ("GET", format!("{ns}/pods/{pod}/log"), &[]),
            (
                "GET",
                format!("{ns}/pods/{pod}/exec?command=ls&stdout=true"),
                &ws,
            ),
            ("POST", format!("{ns}/pods/{pod}/attach?stdout=true"), &spdy),
            ("GET", format!("{ns}/pods/{pod}/portforward?ports=80"), &ws),
            ("GET", format!("{ns}/pods/{pod}/proxy/"), &[]),
            ("GET", format!("{ns}/services/{pod}/proxy/"), &[]),
            ("GET", format!("/api/v1/nodes/{pod}/proxy/"), &[]),
        ];
        for (method, path, hdrs) in cases {
            let (code, _, body) = rig.call(Some("pod-reader"), method, &path, hdrs, b"").await;
            assert_eq!(
                code,
                StatusCode::FORBIDDEN,
                "{path}: {}",
                String::from_utf8_lossy(&body)
            );
            let st = Rig::status_of(&body);
            assert_eq!(st["reason"], "Forbidden");
            assert!(
                st["message"]
                    .as_str()
                    .unwrap()
                    .contains("User \"pod-reader\" cannot"),
                "{st}"
            );
        }
    }
    assert_eq!(rig.backend_counters(), before);
    // A plain `get pods` still works for that user.
    let (code, _, _) = rig
        .call(
            Some("pod-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(rig.store_reads.load(Ordering::SeqCst) > before.0);

    // `get pods/log` allows logs only (the kubelet's log_target is counted).
    rig.write_log("web", "app", &["rbac-ok"]);
    let (code, _, body) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body.as_ref(), b"rbac-ok\n");
    let after_log = rig.backend_counters();
    assert!(after_log.1 > before.1 && after_log.2 > before.2);
    let before = after_log;
    let (code, _, _) = rig
        .call(
            Some("log-reader"),
            "GET",
            "/api/v1/namespaces/default/pods/web/exec?command=ls&stdout=true",
            &ws,
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert_eq!(rig.backend_counters(), before);

    // `create pods/exec` only: SPDY (POST → create) is allowed, while a
    // WebSocket GET needs `get` as well (v1.37 verb mapping).
    let o = spdy_exec(
        &rig,
        "exec-creator",
        "/api/v1/namespaces/default/pods/web/exec?command=upper&stdin=true&stdout=true",
        StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: false,
        },
        &stdin_then_close(b"create-only"),
    )
    .await;
    assert_eq!(o.stdout, b"OUT:CREATE-ONLY");
    rig.wait_tunnels_closed().await;
    let before = rig.backend_counters();
    let (code, _, body) = rig
        .call(
            Some("exec-creator"),
            "GET",
            "/api/v1/namespaces/default/pods/web/exec?command=ls&stdout=true",
            &ws,
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert!(
        Rig::status_of(&body)["message"]
            .as_str()
            .unwrap()
            .contains("cannot get resource \"pods/exec\"")
    );
    assert_eq!(rig.backend_counters(), before);
    {
        let log = rig.authz_log.lock().unwrap();
        assert!(log.iter().any(|l| l == "exec-creator:create:pods/exec"));
    }

    // `get pods/exec` only: the WebSocket GET passes the method check and is
    // refused at the forced second `create` check — before any storage read,
    // TCP accept or kubelet call.
    let (code, _, body) = rig
        .call(
            Some("exec-getter"),
            "GET",
            "/api/v1/namespaces/default/pods/web/exec?command=ls&stdout=true",
            &ws,
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert!(
        Rig::status_of(&body)["message"]
            .as_str()
            .unwrap()
            .contains("User \"exec-getter\" cannot create resource \"pods/exec\""),
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(rig.backend_counters(), before);
    {
        let log = rig.authz_log.lock().unwrap();
        let tail: Vec<&String> = log.iter().rev().take(2).collect();
        assert_eq!(
            tail,
            ["exec-getter:create:pods/exec", "exec-getter:get:pods/exec"]
        );
    }

    // `get` without `create` on pods/exec is not enough for a WebSocket GET:
    // the forced `create` check runs too.
    let (code, _, body) = rig
        .call(
            Some("streamer"),
            "GET",
            "/api/v1/namespaces/default/pods/web/exec?command=upper&stdout=true",
            &ws,
            b"",
        )
        .await;
    assert_eq!(
        code,
        StatusCode::SWITCHING_PROTOCOLS,
        "{}",
        String::from_utf8_lossy(&body)
    );
    {
        let log = rig.authz_log.lock().unwrap();
        let tail: Vec<&String> = log.iter().rev().take(2).collect();
        assert_eq!(
            tail,
            ["streamer:create:pods/exec", "streamer:get:pods/exec"]
        );
    }

    // Proxy verbs follow the HTTP method (OPTIONS → "" is never granted).
    // Missing service without numeric port -> 503 ServiceUnavailable (service/storage.go:415).
    for (method, want) in [("DELETE", 503), ("PATCH", 503), ("OPTIONS", 403)] {
        let (code, _, body) = rig
            .call(
                Some("proxier"),
                method,
                "/api/v1/namespaces/default/services/nosvc/proxy/",
                &[],
                b"",
            )
            .await;
        assert_eq!(
            code.as_u16(),
            want,
            "{method}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    {
        let log = rig.authz_log.lock().unwrap();
        assert!(log.iter().any(|l| l == "proxier:delete:services/proxy"));
        assert!(log.iter().any(|l| l == "proxier:patch:services/proxy"));
        assert!(log.iter().any(|l| l == "proxier::services/proxy"));
    }
}

// ---------------------------------------------------------------------------
// 8. dryRun refusal + CONNECT admission, before any lookup or dial
// ---------------------------------------------------------------------------

/// One request per connect route of `name`: (method, path, query, headers,
/// resource, options kind).
type ConnectRoute<'a> = (
    &'static str,
    String,
    &'static str,
    Vec<Header<'a>>,
    &'static str,
    &'static str,
);

fn connect_routes<'a>(name: &str, ws: &[Header<'a>], spdy: &[Header<'a>]) -> Vec<ConnectRoute<'a>> {
    let ns = "/api/v1/namespaces/default";
    vec![
        (
            "GET",
            format!("{ns}/pods/{name}/exec"),
            "command=ls&stdout=true",
            ws.to_vec(),
            "pods",
            "PodExecOptions",
        ),
        (
            "POST",
            format!("{ns}/pods/{name}/attach"),
            "stdout=true",
            spdy.to_vec(),
            "pods",
            "PodAttachOptions",
        ),
        (
            "GET",
            format!("{ns}/pods/{name}/portforward"),
            "ports=80",
            ws.to_vec(),
            "pods",
            "PodPortForwardOptions",
        ),
        (
            "GET",
            format!("{ns}/pods/{name}/proxy/x"),
            "",
            Vec::new(),
            "pods",
            "PodProxyOptions",
        ),
        (
            "GET",
            format!("{ns}/services/{name}/proxy/x"),
            "",
            Vec::new(),
            "services",
            "ServiceProxyOptions",
        ),
        (
            "GET",
            format!("/api/v1/nodes/{name}/proxy/healthz"),
            "",
            Vec::new(),
            "nodes",
            "NodeProxyOptions",
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_routes_refuse_dry_run_and_run_connect_admission() {
    let rig = Rig::start().await;
    let key = generate_key();
    let ws = ws_headers(&key, "v5.channel.k8s.io");
    let spdy = [
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", "v4.channel.k8s.io"),
    ];
    let routes = |name: &str| connect_routes(name, &ws, &spdy);

    // dryRun (any value, even empty) is refused on every connect route
    // after authorization — before admission, storage, or the kubelet.
    let before = rig.backend_counters();
    for (method, path, query, hdrs, _, _) in routes("web") {
        for dry in ["dryRun=All", "dryRun="] {
            let sep = if query.is_empty() { "" } else { "&" };
            let target = format!("{path}?{query}{sep}{dry}");
            let (code, _, body) = rig.call(Some("admin"), method, &target, &hdrs, b"").await;
            assert_eq!(
                code,
                StatusCode::BAD_REQUEST,
                "{target}: {}",
                String::from_utf8_lossy(&body)
            );
            let st = Rig::status_of(&body);
            assert_eq!(st["message"], "dryRun is not supported", "{target}");
            assert_eq!(st["reason"], "BadRequest");
        }
    }
    // … even ahead of name validation: a name that cannot exist (404
    // without dryRun) is still a 400 with it.
    for (target, hdrs) in [
        (
            "/api/v1/namespaces/default/pods/BadName/exec?command=ls&stdout=true",
            &ws[..],
        ),
        (
            "/api/v1/namespaces/Bad_NS/pods/web/attach?stdout=true",
            &spdy[..],
        ),
    ] {
        let (code, _, _) = rig.call(Some("admin"), "GET", target, hdrs, b"").await;
        assert_eq!(code, StatusCode::NOT_FOUND, "{target}");
        let dry = format!("{target}&dryRun=All");
        let (code, _, body) = rig.call(Some("admin"), "GET", &dry, hdrs, b"").await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{dry}");
        assert_eq!(Rig::status_of(&body)["message"], "dryRun is not supported");
    }
    assert_eq!(rig.backend_counters(), before);
    assert!(rig.connects.lock().unwrap().is_empty());

    // A denying CONNECT admission plugin refuses every connect route (with
    // the decoded options kind as the object) before any lookup or dial —
    // the targets need not even exist.
    for (method, path, query, hdrs, resource, kind) in routes("guarded") {
        let target = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let (code, _, body) = rig.call(Some("admin"), method, &target, &hdrs, b"").await;
        assert_eq!(
            code,
            StatusCode::FORBIDDEN,
            "{target}: {}",
            String::from_utf8_lossy(&body)
        );
        let st = Rig::status_of(&body);
        assert_eq!(st["reason"], "Forbidden");
        assert!(
            st["message"]
                .as_str()
                .unwrap()
                .contains("connections to guarded objects are not admitted"),
            "{st}"
        );
        let seen = rig.connects.lock().unwrap().clone();
        let n = seen.len();
        assert_eq!(
            seen[n - 2..],
            [
                format!("mutate:{resource}:guarded:{kind}"),
                format!("validate:{resource}:guarded"),
            ],
            "{target}"
        );
    }
    assert_eq!(rig.backend_counters(), before);

    // Admitted connects proceed (exec runs once); pods/log is not a connect.
    let o = ws_exec(
        &rig,
        "admin",
        "/api/v1/namespaces/default/pods/web/exec?command=upper&stdin=true&stdout=true",
        &stdin_then_close(b"admitted"),
    )
    .await;
    assert_eq!(o.stdout, b"OUT:ADMITTED");
    assert!(rig.connects.lock().unwrap().ends_with(&[
        "mutate:pods:web:PodExecOptions".to_owned(),
        "validate:pods:web".to_owned()
    ]));
    let admitted = rig.connects.lock().unwrap().len();
    rig.write_log("web", "app", &["no-connect"]);
    let (code, _, _) = rig
        .call(
            Some("admin"),
            "GET",
            "/api/v1/namespaces/default/pods/web/log",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(rig.connects.lock().unwrap().len(), admitted);
    rig.wait_tunnels_closed().await;
}

/// `CONNECT` admission sees the real decoded options and its mutations are
/// what the kubelet / backend receives: a validating plugin inspects
/// `PodExecOptions.command` (`["forbidden-cmd"]` denied, `["echo", "ok"]`
/// allowed), and a mutating plugin's rewritten `command` (exit code 42),
/// `container` (`mutate-to-b` → `b`, used for container selection) and
/// proxy `path` reach the kubelet and the backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_admission_inspects_and_mutates_decoded_options() {
    let rig = Rig::start().await;
    let exec = "/api/v1/namespaces/default/pods/web/exec";
    let calls = || rig.kubelet_calls.load(Ordering::SeqCst);

    // (a) Validating admission inspects the decoded command …
    let before = rig.backend_counters();
    let key = generate_key();
    let spdy = [
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", "v4.channel.k8s.io"),
    ];
    for (method, hdrs) in [
        ("GET", &ws_headers(&key, "v5.channel.k8s.io")[..]),
        ("POST", &spdy[..]),
    ] {
        let (code, _, body) = rig
            .call(
                Some("admin"),
                method,
                &format!("{exec}?command=forbidden-cmd&stdout=true"),
                hdrs,
                b"",
            )
            .await;
        assert_eq!(
            code,
            StatusCode::FORBIDDEN,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let st = Rig::status_of(&body);
        assert!(
            st["message"]
                .as_str()
                .unwrap()
                .contains("command forbidden-cmd is not admitted"),
            "{st}"
        );
    }
    // … before any lookup, dial or kubelet call.
    assert_eq!(rig.backend_counters(), before);
    // … and admits other commands.
    let o = ws_exec(
        &rig,
        "admin",
        &format!("{exec}?command=echo&command=ok&stdin=true&stdout=true"),
        &stdin_then_close(b"fine"),
    )
    .await;
    assert_eq!(o.stdout, b"OUT:FINE");
    assert_eq!(o.status, status::Outcome::Success);

    // (b) The mutated command is what the kubelet runs (exit code 42), over
    // WebSocket and SPDY, exactly once each.
    let c0 = calls();
    let o = ws_exec(
        &rig,
        "admin",
        &format!("{exec}?command=rewrite-me&stdin=true&stdout=true"),
        &stdin_then_close(b"mutated"),
    )
    .await;
    assert_eq!(o.stdout, b"OUT:MUTATED");
    assert_eq!(o.status, status::Outcome::ExitCode(42));
    let o = spdy_exec(
        &rig,
        "admin",
        &format!("{exec}?command=rewrite-me&stdin=true&stdout=true"),
        StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: false,
        },
        &stdin_then_close(b"spdy"),
    )
    .await;
    assert_eq!(o.stdout, b"OUT:SPDY");
    assert_eq!(o.status, status::Outcome::ExitCode(42));
    assert_eq!(calls(), c0 + 2);

    // The mutated container drives container selection: `multi` has `a`
    // and `b`, `mutate-to-b` does not exist.
    let o = ws_exec(
        &rig,
        "admin",
        "/api/v1/namespaces/default/pods/multi/attach?container=mutate-to-b&stdout=true",
        &[],
    )
    .await;
    assert_eq!(o.stdout, b"attached-banner:b\n");

    // The mutated proxy path is what the backend sees (query kept).
    let port = http_backend().await;
    rig.add_pod("pathpod", Some(NODE), &[("app", &[("http", port)])])
        .await;
    let (code, _, body) = rig
        .call(
            Some("admin"),
            "GET",
            "/api/v1/namespaces/default/pods/pathpod/proxy/admission/rewrite?x=1",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let echoed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(echoed["target"], "/admission/rewritten?x=1");
    assert!(rig.connects.lock().unwrap().ends_with(&[
        "mutate:pods:pathpod:PodProxyOptions".to_owned(),
        "validate:pods:pathpod".to_owned()
    ]));
    rig.wait_tunnels_closed().await;
}

/// A TCP service that sends a greeting, then reads `want_bytes` from the client
/// and writes `"done"` before shutting down.
async fn greet_then_echo_count_server(
    want_bytes: usize,
) -> (u16, tokio::sync::mpsc::Receiver<Vec<u8>>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                s.write_all(b"greeting").await.unwrap();
                let mut got = vec![0u8; want_bytes];
                s.read_exact(&mut got).await.unwrap();
                let _sent = tx.send(got).await;
                let _w = s.write_all(b"done").await;
                let _sh = s.shutdown().await;
            });
        }
    });
    (port, rx)
}

/// Translated WebSocket `v4.channel.k8s.io` port-forward to a SPDY-only kubelet:
/// receives the backend greeting, uploads 1 MiB in 64 KiB messages, then receives
/// `"done"` and a clean normal Close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn translated_port_forward_uploads_after_the_backend_half_closes() {
    let rig = Rig::start().await;
    let (kport, ws_attempts, _relayed) = spdy_only_kubelet(&rig).await;
    rig.add_node("spdy-node", kport).await;
    rig.add_pod("legacy", Some("spdy-node"), &[("app", &[])])
        .await;
    let payload: Vec<u8> = (0..1_usize << 20)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let (port, mut uploads) = greet_then_echo_count_server(payload.len()).await;
    let key = generate_key();
    let resp = rig
        .send(
            Some("streamer"),
            "GET",
            &format!("/api/v1/namespaces/default/pods/legacy/portforward?ports={port}"),
            &ws_headers(&key, "v4.channel.k8s.io"),
            b"",
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()["sec-websocket-protocol"],
        "v4.channel.k8s.io"
    );
    let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    let mut ws = WsCodec::new(Role::Client, 1 << 20);
    let mut codec = PortForwardCodec::new(Role::Client, vec![port]).unwrap();
    let mut r = BytesMut::new();
    // 1. Read the greeting.
    let mut got = Vec::new();
    while got.len() < b"greeting".len() {
        if let Some(msg) = ws.decode(&mut r).unwrap() {
            match msg {
                Message::Binary(p) => {
                    if let Some(PortForwardMsg::Data { index: 0, payload }) =
                        codec.decode(p).unwrap()
                    {
                        got.extend_from_slice(&payload);
                    }
                }
                Message::Close(c) => panic!("forward closed early: {c:?}"),
                _ => {}
            }
            continue;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), io.read_buf(&mut r))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0, "connection closed before greeting");
    }
    assert_eq!(got, b"greeting");
    // 2. Upload 1 MiB in 64 KiB messages.
    let mut w = BytesMut::new();
    for chunk in payload.chunks(64 * 1024) {
        codec.encode_data(0, chunk, &mut ws, &mut w).unwrap();
        io.write_all(&w).await.unwrap();
        w.clear();
    }
    io.flush().await.unwrap();
    // 3. Every uploaded byte reached the backend.
    let received = tokio::time::timeout(Duration::from_secs(10), uploads.recv())
        .await
        .expect("the backend never saw the end of the upload")
        .unwrap();
    assert_eq!(received.len(), payload.len());
    assert!(received == payload, "upload corrupted");
    // 4. Backend replies `"done"` and closes; forward closes normally.
    let mut tail = Vec::new();
    let close = loop {
        if let Some(msg) = ws.decode(&mut r).unwrap() {
            match msg {
                Message::Binary(p) => {
                    if let Some(PortForwardMsg::Data { index: 0, payload }) =
                        codec.decode(p).unwrap()
                    {
                        tail.extend_from_slice(&payload);
                    }
                }
                Message::Close(c) => break c,
                _ => {}
            }
            continue;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), io.read_buf(&mut r))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0, "no Close");
    };
    assert_eq!(tail, b"done");
    assert_eq!(close.map(|(code, _)| code), Some(1000));
    drop(io);
    assert_eq!(ws_attempts.load(Ordering::SeqCst), 0);
    rig.wait_tunnels_closed().await;
}

/// A plain-HTTP backend that reads one request head and then never reads
/// again (tiny receive buffer), holding the connection open. Counts heads.
async fn non_reading_backend() -> (u16, Arc<AtomicUsize>) {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    sock.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .unwrap();
    let l = sock.listen(16).unwrap();
    let port = l.local_addr().unwrap().port();
    let heads = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&heads);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                if read_head(&mut s).await.is_some() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(s);
            });
        }
    });
    (port, heads)
}

/// A backend that stops reading a large proxied upload: hyper stalls on TCP
/// backpressure and stops polling the body, yet the upload-progress
/// watchdog answers `504` within `upload_idle_timeout` instead of hanging.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_backend_upload_is_a_prompt_gateway_timeout() {
    let rig = Rig::start_with(KubeletOpts {
        tune: |c, _| c.upload_idle_timeout = Duration::from_millis(200),
        ..KubeletOpts::DEFAULT
    })
    .await;
    let (port, heads) = non_reading_backend().await;
    rig.add_pod("sink", Some(NODE), &[("app", &[("http", port)])])
        .await;
    let body = vec![b'x'; 16 << 20];
    let started = tokio::time::Instant::now();
    let resp = tokio::time::timeout(
        Duration::from_secs(20),
        rig.send(
            Some("admin"),
            "PUT",
            "/api/v1/namespaces/default/pods/sink/proxy/upload",
            &[],
            &body,
        ),
    )
    .await
    .expect("the proxy hung on a backend that stopped reading the upload");
    let elapsed = started.elapsed();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(heads.load(Ordering::SeqCst), 1);
}

/// A TCP relay listening on every interface (a routable pod / endpoint IP
/// reaches it) in front of `target` on `127.0.0.1`, counting connections.
async fn counting_relay_any(target: u16) -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut up) = TcpStream::connect((Ipv4Addr::LOCALHOST, target)).await else {
                    return;
                };
                let _copied = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    (port, accepts)
}

/// P1-1a: the proxied path is canonical **before** `CONNECT` admission and
/// re-canonicalized between the mutating and validating phases, so a
/// validator that only admits `allowed/*` can never be bypassed with
/// `allowed/../secret` (raw, percent-encoded, or re-introduced by a
/// mutator) on pod, service and node proxies: `403`, and the backend is
/// never contacted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_paths_are_canonical_for_connect_admission() {
    let rig = Rig::start().await;
    let (port, hits) = counting_relay_any(http_backend().await).await;
    let host_ip = routable_ipv4();
    let pod_ip = host_ip.unwrap_or(Ipv4Addr::LOCALHOST);
    rig.add_pod_at(
        "pathguard-pod",
        Some(NODE),
        &[("app", &[("http", port)])],
        pod_ip,
    )
    .await;
    rig.add_node("pathguard-node", rig.kubelet_port).await;
    let mut prefixes = vec![
        "/api/v1/namespaces/default/pods/pathguard-pod/proxy".to_owned(),
        format!("/api/v1/nodes/pathguard-node:{port}/proxy"),
    ];
    if let Some(ip) = host_ip {
        rig.admin_json(
            "POST",
            "/api/v1/namespaces/default/services",
            &json!({"metadata": {"name": "pathguard-svc"}, "spec": {"ports": [{"name": "http", "port": 80, "targetPort": port}]}}),
        )
        .await;
        rig.admin_json(
            "POST",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            &json!({
                "metadata": {"name": "pathguard-svc-abc", "labels": {"kubernetes.io/service-name": "pathguard-svc"}},
                "addressType": "IPv4",
                "endpoints": [{
                    "addresses": [ip.to_string()],
                    "conditions": {"ready": true},
                    "targetRef": {"kind": "Pod", "namespace": "default", "name": "pathguard-pod"},
                }],
                "ports": [{"name": "http", "port": port, "protocol": "TCP"}],
            }),
        )
        .await;
        prefixes.push("/api/v1/namespaces/default/services/pathguard-svc:80/proxy".to_owned());
    } else {
        eprintln!("no routable IPv4 address: skipping services/proxy");
    }
    for prefix in &prefixes {
        // Admitted: the backend sees exactly the validated path.
        let (code, _, body) = rig
            .call(
                Some("admin"),
                "GET",
                &format!("{prefix}/allowed/ok?x=1"),
                &[],
                b"",
            )
            .await;
        assert_eq!(
            code,
            StatusCode::OK,
            "{prefix}: {}",
            String::from_utf8_lossy(&body)
        );
        let echo: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(echo["target"], "/allowed/ok?x=1", "{prefix}");
        // Traversal out of `allowed/` (raw, encoded, doubled slashes, or
        // re-introduced by the mutator) is validated as the canonical path.
        let before = hits.load(Ordering::SeqCst);
        for rest in [
            "/allowed/../secret",
            "/allowed/%2e%2e/secret",
            "/allowed/./..//secret/x",
            "/allowed/climb",
            "/secret",
        ] {
            let (code, _, body) = rig
                .call(Some("admin"), "GET", &format!("{prefix}{rest}"), &[], b"")
                .await;
            assert_eq!(
                code,
                StatusCode::FORBIDDEN,
                "{prefix}{rest}: {}",
                String::from_utf8_lossy(&body)
            );
            let st = Rig::status_of(&body);
            assert!(
                st["message"].as_str().unwrap().contains("\"/secret"),
                "{prefix}{rest}: validators see the canonical leading-slash path: {st}"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            before,
            "{prefix}: a refused proxy request reached the backend"
        );
    }
    // Mutators and validators only ever saw canonical paths (the mutator
    // sees the normalized request path; the validator re-normalized output).
    let seen = rig.connects.lock().unwrap().clone();
    for phase in ["mutate-path:", "validate-path:"] {
        let n = seen.iter().filter(|l| l.starts_with(phase)).count();
        assert!(n >= 6 * prefixes.len(), "{phase} seen {n} times: {seen:?}");
    }
    let paths: Vec<&str> = seen
        .iter()
        .filter_map(|l| {
            l.strip_prefix("validate-path:")
                .or_else(|| l.strip_prefix("mutate-path:"))
        })
        .map(|l| l.rsplit_once(':').map_or(l, |(_, p)| p))
        .collect();
    for p in paths {
        assert!(
            p.is_empty()
                || (p.starts_with('/')
                    && !p
                        .trim_start_matches('/')
                        .split('/')
                        .any(|seg| seg == ".." || seg == "." || seg.is_empty())),
            "validator saw a non-canonical path {p:?}"
        );
    }
}

/// P1-1a: a mutating plugin that rewrites the proxied path to one carrying
/// a literal `?` or `#` (`allowed/x?y=1`, `allowed/x#frag`) is refused with
/// `400` before validating admission ever sees it (the backend request would
/// parse it as a query / fragment), on pod and node proxies; the backend is
/// never contacted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutated_proxy_paths_with_a_query_or_fragment_are_refused() {
    let rig = Rig::start().await;
    let (port, hits) = counting_relay_any(http_backend().await).await;
    let pod_ip = routable_ipv4().unwrap_or(Ipv4Addr::LOCALHOST);
    rig.add_pod_at(
        "pathguard-qpod",
        Some(NODE),
        &[("app", &[("http", port)])],
        pod_ip,
    )
    .await;
    rig.add_node("pathguard-qnode", rig.kubelet_port).await;
    for prefix in [
        "/api/v1/namespaces/default/pods/pathguard-qpod/proxy".to_owned(),
        format!("/api/v1/nodes/pathguard-qnode:{port}/proxy"),
    ] {
        // Control: an admitted path reaches the backend.
        let (code, _, body) = rig
            .call(
                Some("admin"),
                "GET",
                &format!("{prefix}/allowed/ok"),
                &[],
                b"",
            )
            .await;
        assert_eq!(
            code,
            StatusCode::OK,
            "{prefix}: {}",
            String::from_utf8_lossy(&body)
        );
        let before = hits.load(Ordering::SeqCst);
        for rest in ["/allowed/query", "/allowed/fragment"] {
            let (code, _, body) = rig
                .call(Some("admin"), "GET", &format!("{prefix}{rest}"), &[], b"")
                .await;
            assert_eq!(
                code,
                StatusCode::BAD_REQUEST,
                "{prefix}{rest}: {}",
                String::from_utf8_lossy(&body)
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            before,
            "{prefix}: a refused proxy request reached the backend"
        );
    }
    // Validators never saw a path carrying `?` / `#`.
    let seen = rig.connects.lock().unwrap().clone();
    assert!(
        seen.iter()
            .filter(|l| l.starts_with("validate-path:"))
            .all(|l| !l.contains('?') && !l.contains('#')),
        "{seen:?}"
    );
}

/// Opens a SPDY port-forward session for `path` (`websocket`: the
/// `SPDY/3.1+portforward.k8s.io` tunnel, else raw SPDY/3.1).
async fn spdy_port_forward_session(
    rig: &Rig,
    path: &str,
    websocket: bool,
) -> (Session, tokio::task::JoinHandle<rk_stream::Result<()>>) {
    let key = generate_key();
    let ws = [
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", key.as_str()),
        ("sec-websocket-protocol", "SPDY/3.1+portforward.k8s.io"),
    ];
    let spdy = [
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", spdy_pf::PROTOCOL_V1),
    ];
    let (method, headers): (&str, &[(&str, &str)]) = if websocket {
        ("GET", &ws)
    } else {
        ("POST", &spdy)
    };
    let resp = rig.send(Some("streamer"), method, path, headers, b"").await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS, "{path}");
    if websocket {
        assert_eq!(
            resp.headers()["sec-websocket-protocol"],
            "SPDY/3.1+portforward.k8s.io"
        );
    }
    let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    if websocket {
        let tunnel = WsTunnel::new(io, Role::Client, 1 << 20);
        let (session, conn) = Session::new(tunnel, Role::Client, SessionConfig::default());
        (session, tokio::spawn(conn))
    } else {
        let (session, conn) = Session::new(io, Role::Client, SessionConfig::default());
        (session, tokio::spawn(conn))
    }
}

/// P1-6 parity: upstream SPDY (raw and SPDY-over-WebSocket) gets the target
/// port from each SPDY stream (`CRI httpstream.go:246`), even when `?ports=`
/// lists a different port (or admission mutated `PodPortForwardOptions.ports`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_port_forward_uses_each_spdy_streams_target_port() {
    let rig = Rig::start().await;
    let (kport, _ws_attempts, _relayed) = spdy_only_kubelet(&rig).await;
    rig.add_node("spdy-node", kport).await;
    rig.add_pod("narrow", Some(NODE), &[("app", &[])]).await;
    rig.add_pod("narrow-legacy", Some("spdy-node"), &[("app", &[])])
        .await;
    let p1 = echo_server(b"P1:").await;
    let p2 = echo_server(b"P2:").await;
    for pod in ["narrow", "narrow-legacy"] {
        for websocket in [false, true] {
            let what = format!("{pod} websocket={websocket}");
            let path = format!("/api/v1/namespaces/default/pods/{pod}/portforward?ports={p1}");
            let (session, conn) = spdy_port_forward_session(&rig, &path, websocket).await;
            // Opening a stream to another listening port `p2` in the same pod succeeds.
            let mut s2 = spdy_pf::open(&session, p2, "p2-1").await.unwrap();
            s2.data.send(b"second").await.unwrap();
            s2.data.close().unwrap();
            let mut got2 = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), async {
                while let Some(c) = s2.data.recv().await.unwrap() {
                    got2.extend_from_slice(&c);
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{what}: second port hung"));
            assert_eq!(got2, b"P2:second", "{what}");

            let mut s1 = spdy_pf::open(&session, p1, "p1-1").await.unwrap();
            s1.data.send(b"hello").await.unwrap();
            s1.data.close().unwrap();
            let mut got1 = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), async {
                while let Some(c) = s1.data.recv().await.unwrap() {
                    got1.extend_from_slice(&c);
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{what}: first port hung"));
            assert_eq!(got1, b"P1:hello", "{what}");
            session.close();
            drop(conn.await);
            rig.wait_tunnels_closed().await;
        }
    }
}

/// P1-2: translated port-forward (WebSocket v4 / v5 → SPDY-only kubelet) to
/// a port nobody listens on, with a quiet client that never uploads a byte:
/// the kubelet's error is delivered on the port's error channel promptly,
/// without waiting for the client's upload to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn translated_port_forward_reports_backend_errors_to_a_quiet_client() {
    let rig = Rig::start().await;
    let (kport, _ws_attempts, _relayed) = spdy_only_kubelet(&rig).await;
    rig.add_node("spdy-node", kport).await;
    rig.add_pod("legacy", Some("spdy-node"), &[("app", &[])])
        .await;
    let closed = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        l.local_addr().unwrap().port()
    };
    for protocol in ["v4.channel.k8s.io", ""] {
        let key = generate_key();
        let hdrs: Vec<(&str, &str)> = if protocol.is_empty() {
            vec![
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", key.as_str()),
            ]
        } else {
            ws_headers(&key, protocol).to_vec()
        };
        let resp = rig
            .send(
                Some("streamer"),
                "GET",
                &format!("/api/v1/namespaces/default/pods/legacy/portforward?ports={closed}"),
                &hdrs,
                b"",
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let started = tokio::time::Instant::now();
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1 << 20);
        let mut codec = PortForwardCodec::new(Role::Client, vec![closed]).unwrap();
        let mut r = BytesMut::new();
        let error = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(msg) = ws.decode(&mut r).unwrap() {
                    match msg {
                        Message::Binary(p) if p.first() == Some(&CLOSE_CHANNEL) => {}
                        Message::Binary(p) => {
                            if let Some(PortForwardMsg::Error { index: 0, payload }) =
                                codec.decode(p).unwrap()
                            {
                                if !payload.is_empty() {
                                    return payload;
                                }
                            }
                        }
                        Message::Close(c) => panic!("{protocol}: closed without an error: {c:?}"),
                        _ => {}
                    }
                    continue;
                }
                let n = io.read_buf(&mut r).await.unwrap();
                assert_ne!(n, 0, "{protocol}: EOF without an error");
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{protocol}: no prompt error for a refused port"));
        let elapsed = started.elapsed();
        let text = String::from_utf8_lossy(&error);
        assert!(text.contains(&closed.to_string()), "{protocol}: {text:?}");
        assert!(elapsed < Duration::from_secs(2), "{protocol}: {elapsed:?}");
        drop(io);
        rig.wait_tunnels_closed().await;
    }
}

/// A plain-HTTP backend that reads one request head, then never reads again
/// (tiny receive buffer) while sending a `100 Continue` head every 50 ms.
async fn chatty_non_reading_backend() -> u16 {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    sock.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .unwrap();
    let l = sock.listen(16).unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                if read_head(&mut s).await.is_none() {
                    return;
                }
                for _ in 0..1200 {
                    if s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
        }
    });
    port
}

/// P1-4a: bytes the backend *sends* are not upload progress — a backend
/// that refuses the body while chattering `100 Continue` is still a prompt
/// `504` within `upload_idle_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backend_chatter_does_not_mask_a_stalled_upload() {
    let rig = Rig::start_with(KubeletOpts {
        tune: |c, _| c.upload_idle_timeout = Duration::from_millis(200),
        ..KubeletOpts::DEFAULT
    })
    .await;
    let port = chatty_non_reading_backend().await;
    rig.add_pod("chatty", Some(NODE), &[("app", &[("http", port)])])
        .await;
    let body = vec![b'x'; 16 << 20];
    let started = tokio::time::Instant::now();
    let resp = tokio::time::timeout(
        Duration::from_secs(20),
        rig.send(
            Some("admin"),
            "PUT",
            "/api/v1/namespaces/default/pods/chatty/proxy/upload",
            &[],
            &body,
        ),
    )
    .await
    .expect("backend chatter kept a stalled upload alive");
    let elapsed = started.elapsed();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

// ---------------------------------------------------------------------------
// 9. WebSocket → SPDY translation for kubelets without WebSocket support
// ---------------------------------------------------------------------------

fn kubelet_client_tls(rig: &Rig) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(rig.ca.cert_der().to_vec()))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![cert_of(&rig.kubelet_client)],
            key_of(&rig.kubelet_client),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

/// TLS acceptor presenting `node`'s genuine kubelet serving certificate.
fn kubelet_acceptor(rig: &Rig, node: &str) -> TlsAcceptor {
    let serving = kubelet_cert(&rig.ca, node);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_of(&serving)], key_of(&serving))
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(cfg))
}

/// Reads one HTTP/1.1 request head (at most 64 KiB).
async fn read_head<T: tokio::io::AsyncRead + Unpin>(io: &mut T) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut b = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 64 * 1024 || io.read(&mut b).await.ok()? == 0 {
            return None;
        }
        head.push(b[0]);
    }
    Some(head)
}

/// A kubelet front that does not support WebSockets (no
/// `ExtendWebSocketsToKubelet`): a WebSocket upgrade is answered `400`,
/// anything else is relayed over mTLS to the real kubelet. Returns its port,
/// the WebSocket attempts and the relayed requests.
async fn spdy_only_kubelet(rig: &Rig) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let acceptor = kubelet_acceptor(rig, "spdy-node");
    let connector = kubelet_client_tls(rig);
    let kubelet = rig.kubelet_port;
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (ws, relayed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (ws2, relayed2) = (Arc::clone(&ws), Arc::clone(&relayed));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (acceptor, connector) = (acceptor.clone(), connector.clone());
            let (ws, relayed) = (Arc::clone(&ws2), Arc::clone(&relayed2));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let Some(head) = read_head(&mut tls).await else {
                    return;
                };
                let lower = String::from_utf8_lossy(&head).to_ascii_lowercase();
                if lower.contains("\r\nupgrade: websocket") {
                    ws.fetch_add(1, Ordering::SeqCst);
                    let msg = "websockets are not supported by this kubelet";
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{msg}",
                        msg.len()
                    );
                    let _w = tls.write_all(resp.as_bytes()).await;
                    let _s = tls.shutdown().await;
                    return;
                }
                relayed.fetch_add(1, Ordering::SeqCst);
                let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, kubelet))
                    .await
                    .unwrap();
                let mut up = connector
                    .connect(ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()), tcp)
                    .await
                    .unwrap();
                up.write_all(&head).await.unwrap();
                let _copied = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
            });
        }
    });
    (port, ws, relayed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_streams_are_translated_for_spdy_only_kubelets() {
    let rig = Rig::start().await;
    let (port, ws_attempts, relayed) = spdy_only_kubelet(&rig).await;
    // The Node does not declare ExtendWebSocketsToKubelet.
    rig.add_node("spdy-node", port).await;
    rig.add_pod("legacy", Some("spdy-node"), &[("app", &[])])
        .await;
    let exec = "/api/v1/namespaces/default/pods/legacy/exec";
    let attach = "/api/v1/namespaces/default/pods/legacy/attach";
    let calls = || rig.kubelet_calls.load(Ordering::SeqCst);
    let c0 = calls();

    // WS v5 exec: stdin + v5 half-close → SPDY FIN; stdout / stderr; the
    // kubelet's v4 JSON exit Status reaches the v5 client.
    let o = ws_exec(
        &rig,
        "streamer",
        &format!("{exec}?command=upper&command=3&stdin=true&stdout=true&stderr=true"),
        &stdin_then_close(b"translated"),
    )
    .await;
    assert_eq!(o.stdout, b"OUT:TRANSLATED");
    assert_eq!(o.stderr, b"ERR:diag\n");
    assert_eq!(o.status, status::Outcome::ExitCode(3));
    // The exec started exactly once (no WebSocket attempt, no retry).
    assert_eq!(calls(), c0 + 1);
    assert_eq!(ws_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(relayed.load(Ordering::SeqCst), 1);

    // WS v5 + PTY: resize channel → SPDY resize stream → TIOCSWINSZ.
    let o = ws_exec(
        &rig,
        "streamer",
        &format!(
            "{exec}?command=pty-resize&command=100&command=20&command=0&stdin=true&stdout=true&tty=true"
        ),
        &[ChannelMsg::Resize(TerminalSize {
            width: 100,
            height: 20,
        })],
    )
    .await;
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("SIZE=100x20"),
        "{:?}",
        o.stdout
    );
    assert_eq!(o.status, status::Outcome::Success);

    // WS v5 attach.
    let o = ws_exec(
        &rig,
        "streamer",
        &format!("{attach}?stdin=true&stdout=true"),
        &stdin_then_close(b"legacy"),
    )
    .await;
    assert_eq!(o.stdout, b"ATTACH:LEGACY");
    assert_eq!(o.status, status::Outcome::Success);

    // A WS v4 client (no half-close) keeps its JSON exit Status.
    let o = ws_exec_as(
        &rig,
        "streamer",
        &format!("{exec}?command=upper&command=5&stdout=true&stderr=true"),
        "v4.channel.k8s.io",
        StreamProtocol::V4,
        &[],
    )
    .await;
    assert_eq!(o.stdout, b"OUT:");
    assert_eq!(o.status, status::Outcome::ExitCode(5));

    // WS v4 port-forward channel framing → per-port SPDY stream pairs.
    let p1 = echo_server(b"L1:").await;
    let lp1 = line_echo_server(b"L1:").await;
    let lp2 = line_echo_server(b"L2:").await;
    let pf = "/api/v1/namespaces/default/pods/legacy/portforward";
    let (got0, got1) = ws_v4_port_forward(&rig, pf, lp1, lp2, b"one\n", b"two\n").await;
    assert_eq!(got0, b"L1:one");
    assert_eq!(got1, b"L2:two");

    // `SPDY/3.1+portforward.k8s.io` tunnel (kubectl ≥ 1.30): a SPDY session
    // inside binary WebSocket messages, carried to the kubelet as SPDY.
    {
        let key = generate_key();
        let resp = rig
            .send(
                Some("streamer"),
                "GET",
                pf,
                &ws_headers(&key, "SPDY/3.1+portforward.k8s.io"),
                b"",
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers()["sec-websocket-protocol"],
            "SPDY/3.1+portforward.k8s.io"
        );
        let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let tunnel = WsTunnel::new(io, Role::Client, 1 << 20);
        let (session, conn) = Session::new(tunnel, Role::Client, SessionConfig::default());
        let conn_task = tokio::spawn(conn);
        let mut s = spdy_pf::open(&session, p1, "tunnel-1").await.unwrap();
        s.data.send(b"tunnelled").await.unwrap();
        s.data.close().unwrap();
        let mut got = Vec::new();
        while let Some(c) = tokio::time::timeout(Duration::from_secs(10), s.data.recv())
            .await
            .unwrap()
            .unwrap()
        {
            got.extend_from_slice(&c);
        }
        assert_eq!(got, b"L1:tunnelled");
        session.close();
        let _closed = conn_task.await;
    }
    rig.wait_tunnels_closed().await;

    // Every request went to the kubelet as SPDY, exactly once each:
    // 4 exec / attach + 2 port-forwards; 3 execs + 1 attach + 3 port dials.
    assert_eq!(ws_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(relayed.load(Ordering::SeqCst), 6);
    assert_eq!(calls(), c0 + 7);

    // Unsupported subprotocol offers are refused before any dial.
    let key = generate_key();
    for (path, offer) in [
        (
            format!("{exec}?command=ls&stdout=true"),
            "v9.channel.k8s.io",
        ),
        (format!("{pf}?ports={p1}"), "v3.channel.k8s.io"),
        // Channel framing needs `?ports=`.
        (pf.to_owned(), "v4.channel.k8s.io"),
    ] {
        let (code, _, body) = rig
            .call(
                Some("streamer"),
                "GET",
                &path,
                &ws_headers(&key, offer),
                b"",
            )
            .await;
        assert_eq!(
            code,
            StatusCode::BAD_REQUEST,
            "{path} {offer}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    assert_eq!(relayed.load(Ordering::SeqCst), 6);
}

// ---------------------------------------------------------------------------
// 10. Strict upstream 101 validation
// ---------------------------------------------------------------------------

/// Builds a scripted kubelet's response from the request head.
type Script = fn(&str) -> String;
/// (node, script, node declares WebSockets, method, headers, message).
type UpgradeCase<'a> = (&'a str, Script, bool, &'a str, &'a [Header<'a>], &'a str);

/// A TLS "kubelet" of `node` (its trusted serving certificate) answering
/// every request with `respond(request head)`, then closing.
async fn scripted_kubelet(rig: &Rig, node: &str, respond: Script) -> u16 {
    let acceptor = kubelet_acceptor(rig, node);
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let Some(head) = read_head(&mut tls).await else {
                    return;
                };
                let resp = respond(&String::from_utf8_lossy(&head));
                let _w = tls.write_all(resp.as_bytes()).await;
                let _f = tls.flush().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _s = tls.shutdown().await;
            });
        }
    });
    port
}

fn ws_key_of(head: &str) -> String {
    head.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim().to_owned())
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_upgrades_are_validated_strictly() {
    let rig = Rig::start().await;
    let ok200: Script =
        |_| "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_owned();
    let found302: Script = |_| {
        "HTTP/1.1 302 Found\r\nlocation: /elsewhere\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            .to_owned()
    };
    let no_connection: Script = |h| {
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n",
            rk_stream::ws::handshake::accept_key(&ws_key_of(h))
        )
    };
    let no_subprotocol: Script = |h| {
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            rk_stream::ws::handshake::accept_key(&ws_key_of(h))
        )
    };
    let wrong_upgrade: Script = |h| {
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n",
            rk_stream::ws::handshake::accept_key(&ws_key_of(h))
        )
    };
    let spdy_no_protocol: Script = |_| {
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n"
            .to_owned()
    };
    let key = generate_key();
    let ws = ws_headers(&key, "v5.channel.k8s.io");
    let spdy = [
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", "v4.channel.k8s.io"),
    ];
    let cases: [UpgradeCase<'_>; 8] = [
        (
            "ws-200",
            ok200,
            true,
            "GET",
            &ws,
            "instead of switching protocols",
        ),
        (
            "ws-302",
            found302,
            true,
            "GET",
            &ws,
            "instead of switching protocols",
        ),
        (
            "spdy-200",
            ok200,
            true,
            "POST",
            &spdy,
            "instead of switching protocols",
        ),
        // Translated (SPDY-only node) streams validate the kubelet's 101 too.
        (
            "tr-200",
            ok200,
            false,
            "GET",
            &ws,
            "instead of switching protocols",
        ),
        (
            "ws-noconn",
            no_connection,
            true,
            "GET",
            &ws,
            "Connection: Upgrade",
        ),
        (
            "ws-noproto",
            no_subprotocol,
            true,
            "GET",
            &ws,
            "did not select a subprotocol",
        ),
        (
            "ws-h2c",
            wrong_upgrade,
            true,
            "GET",
            &ws,
            "unexpected protocol",
        ),
        (
            "spdy-noproto",
            spdy_no_protocol,
            true,
            "POST",
            &spdy,
            "did not select a stream protocol",
        ),
    ];
    for (node, script, websockets, method, hdrs, why) in cases {
        let port = scripted_kubelet(&rig, node, script).await;
        let features: &[&str] = if websockets {
            &[KUBELET_WEBSOCKETS_FEATURE]
        } else {
            &[]
        };
        rig.add_node_with(node, port, features).await;
        let pod = format!("{node}-pod");
        rig.add_pod(&pod, Some(node), &[("app", &[])]).await;
        let path = format!("/api/v1/namespaces/default/pods/{pod}/exec?command=ls&stdout=true");
        let (code, _, body) = rig.call(Some("streamer"), method, &path, hdrs, b"").await;
        assert_eq!(
            code,
            StatusCode::BAD_GATEWAY,
            "{node}: {}",
            String::from_utf8_lossy(&body)
        );
        let st = Rig::status_of(&body);
        assert_eq!(st["code"], 502);
        assert!(
            st["message"].as_str().unwrap().contains(why),
            "{node}: {st}"
        );
    }
    assert_eq!(rig.proxy.active_tunnels(), 0);
}

/// `Sec-WebSocket-Protocol` offers the P1-1b scripted kubelets received.
static PF_OFFERS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn ws_protocol_offer(head: &str) -> String {
    head.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("sec-websocket-protocol")
                .then(|| v.trim().to_owned())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn ws_101(head: &str, protocol: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: {protocol}\r\n\r\n",
        rk_stream::ws::handshake::accept_key(&ws_key_of(head))
    )
}

/// Upstream `subresources.go:298-300`: when the node advertises
/// `ExtendWebSocketsToKubelet`, WebSocket port-forward passes the client's
/// `Sec-WebSocket-Protocol` offer through to the kubelet, and the API server
/// still rejects (`502`) a kubelet that echoes a subprotocol the client did NOT
/// offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_port_forward_validates_kubelet_chosen_subprotocol() {
    const TUNNEL: &str = "SPDY/3.1+portforward.k8s.io";
    let rig = Rig::start().await;
    let prefers_tunnel: Script = |h| {
        let offer = ws_protocol_offer(h);
        PF_OFFERS.lock().unwrap().push(offer.clone());
        let offered: Vec<&str> = offer.split(',').map(str::trim).collect();
        let chosen = if offered.contains(&TUNNEL) {
            TUNNEL
        } else {
            offered.first().copied().unwrap_or("")
        };
        ws_101(h, chosen)
    };
    let unoffered_proto: Script = |h| ws_101(h, "bogus.unoffered.k8s.io");
    let offer = format!("v4.channel.k8s.io, {TUNNEL}");
    for (node, script, want) in [
        ("pf-pin", prefers_tunnel, StatusCode::SWITCHING_PROTOCOLS),
        ("pf-rogue", unoffered_proto, StatusCode::BAD_GATEWAY),
    ] {
        let port = scripted_kubelet(&rig, node, script).await;
        rig.add_node_with(node, port, &[KUBELET_WEBSOCKETS_FEATURE])
            .await;
        let pod = format!("{node}-pod");
        rig.add_pod(&pod, Some(node), &[("app", &[])]).await;
        let key = generate_key();
        let resp = rig
            .send(
                Some("streamer"),
                "GET",
                &format!("/api/v1/namespaces/default/pods/{pod}/portforward?ports=80"),
                &ws_headers(&key, &offer),
                b"",
            )
            .await;
        let (parts, body) = resp.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        assert_eq!(
            parts.status,
            want,
            "{node}: {:?} {}",
            parts.headers,
            String::from_utf8_lossy(&body)
        );
        if want == StatusCode::SWITCHING_PROTOCOLS {
            assert_eq!(parts.headers["sec-websocket-protocol"], TUNNEL, "{node}");
        } else {
            let st = Rig::status_of(&body);
            assert!(
                st["message"]
                    .as_str()
                    .unwrap()
                    .contains("subprotocol the client did not offer"),
                "{node}: {st}"
            );
        }
    }
    rig.wait_tunnels_closed().await;
}

// ---------------------------------------------------------------------------
// 11. Discovery + OpenAPI advertise the connect subresources iff served
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_subresources_are_discoverable_only_with_the_node_proxy() {
    let ca = new_ca();
    let subs = [
        ("pods", "log"),
        ("pods", "exec"),
        ("pods", "attach"),
        ("pods", "portforward"),
        ("pods", "proxy"),
        ("services", "proxy"),
        ("nodes", "proxy"),
    ];
    for enabled in [false, true] {
        let mut server = ApiServer::new(Arc::new(ApiPipeline::new(MvccCacher::new())));
        if enabled {
            let proxy = NodeProxy::new(NodeProxyConfig {
                kubelet: KubeletClientConfig {
                    ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
                    ..KubeletClientConfig::default()
                },
                ..NodeProxyConfig::default()
            })
            .unwrap();
            server = server.with_node_proxy(Arc::new(proxy));
        }
        let api = server
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = api.local_addr();
        let get = |path: &'static str, accept: &'static str| async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let (mut s, conn) = client_http1::handshake(TokioIo::new(tcp)).await.unwrap();
            tokio::spawn(conn);
            let r = s
                .send_request(
                    Request::builder()
                        .uri(path)
                        .header("host", "localhost")
                        .header("accept", accept)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{path}");
            let b = r.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<Value>(&b).unwrap()
        };

        // Legacy discovery (`/api/v1`), with upstream verbs.
        let core = get("/api/v1", "application/json").await;
        let rs = core["resources"].as_array().unwrap();
        for (res, sub) in subs {
            let name = format!("{res}/{sub}");
            let found = rs.iter().find(|r| r["name"] == name.as_str());
            assert_eq!(found.is_some(), enabled, "legacy {name}");
            if let Some(r) = found {
                let verbs: Vec<&str> = r["verbs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                let want: &[&str] = match sub {
                    "log" => &["get"],
                    "proxy" => &["create", "delete", "get", "patch", "update"],
                    _ => &["create", "get"],
                };
                assert_eq!(verbs, want, "{name}");
            }
        }

        // Aggregated discovery (`/api`, apidiscovery.k8s.io/v2).
        let agg = get("/api", rk_apiserver::aggregated::AGGREGATED_JSON).await;
        let v1 = agg["items"][0]["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["version"] == "v1")
            .unwrap()
            .clone();
        for (res, sub) in subs {
            let r = v1["resources"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["resource"] == res)
                .unwrap();
            let has = r["subresources"]
                .as_array()
                .is_some_and(|ss| ss.iter().any(|s| s["subresource"] == sub));
            assert_eq!(has, enabled, "aggregated {res}/{sub}");
        }

        // OpenAPI v3 (`/openapi/v3/api/v1`) and v2.
        for doc in [
            get("/openapi/v3/api/v1", "application/json").await,
            get("/openapi/v2", "application/json").await,
        ] {
            let paths = doc["paths"].as_object().unwrap();
            for (path, op, id) in [
                (
                    "/api/v1/namespaces/{namespace}/pods/{name}/exec",
                    "get",
                    "connectCoreV1GetNamespacedPodExec",
                ),
                (
                    "/api/v1/namespaces/{namespace}/pods/{name}/portforward",
                    "post",
                    "connectCoreV1PostNamespacedPodPortforward",
                ),
                (
                    "/api/v1/namespaces/{namespace}/pods/{name}/log",
                    "get",
                    "readCoreV1NamespacedPodLog",
                ),
                (
                    "/api/v1/namespaces/{namespace}/services/{name}/proxy/{path}",
                    "put",
                    "connectCoreV1PutNamespacedServiceProxyWithPath",
                ),
                (
                    "/api/v1/nodes/{name}/proxy",
                    "delete",
                    "connectCoreV1DeleteNodeProxy",
                ),
            ] {
                assert_eq!(paths.contains_key(path), enabled, "openapi {path}");
                if enabled {
                    assert_eq!(paths[path][op]["operationId"], id, "{path} {op}");
                }
            }
        }
        api.shutdown().await;
    }
}
/// Finding (1): `pods/portforward` carries the API-resolved Pod UID on
/// `/portForward/{ns}/{pod}/{uid}` (`pkg/kubelet/server/server.go:640-645`, `1251-1259`),
/// rejects mismatched UIDs before `101 Switching Protocols`, and keeps an open SPDY
/// session pinned to the original Pod UID across delete + recreate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_binds_session_to_pod_uid_across_recreation() {
    use std::sync::RwLock;

    struct UidEnforcingBackend {
        current_uid: Arc<RwLock<Option<String>>>,
        uid1_port: u16,
        uid2_port: u16,
        uid1: String,
    }

    impl StreamingBackend for UidEnforcingBackend {
        fn exec<'a>(
            &'a self,
            _target: &'a ContainerRef,
            _req: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            Box::pin(async { Err(BackendError::internal("unused")) })
        }

        fn attach<'a>(
            &'a self,
            _target: &'a ContainerRef,
            _req: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            Box::pin(async { Err(BackendError::internal("unused")) })
        }

        fn resolve_port_forward_pod<'a>(
            &'a self,
            pod: &'a PodRef,
        ) -> BoxFuture<'a, Result<PodRef, BackendError>> {
            let cur = self.current_uid.read().unwrap().clone();
            let pod = pod.clone();
            Box::pin(async move {
                let Some(uid) = cur else {
                    return Err(BackendError::not_found("pod does not exist"));
                };
                if pod.uid.as_ref().is_some_and(|req| req != &uid) {
                    return Err(BackendError::not_found("pod not found"));
                }
                Ok(PodRef {
                    namespace: pod.namespace,
                    name: pod.name,
                    uid: Some(uid),
                })
            })
        }

        fn dial<'a>(
            &'a self,
            pod: &'a PodRef,
            _port: u16,
        ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
            let cur = self.current_uid.read().unwrap().clone();
            let uid = pod.uid.clone();
            let target_port = if cur.as_deref() == Some(self.uid1.as_str()) {
                self.uid1_port
            } else {
                self.uid2_port
            };
            Box::pin(async move {
                let Some(cur) = cur else {
                    return Err(BackendError::not_found("pod does not exist"));
                };
                if uid.as_ref().is_some_and(|u| u != &cur) {
                    return Err(BackendError::not_found("pod not found"));
                }
                let s = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, target_port))?;
                Ok(OwnedFd::from(s))
            })
        }

        fn log_target(
            &self,
            _target: &ContainerRef,
            _previous: bool,
        ) -> Result<ConfinedLogTarget, BackendError> {
            Err(BackendError::not_found("unused"))
        }
    }

    let p_uid1 = echo_server(b"UID1:").await;
    let p_uid2 = echo_server(b"UID2:").await;
    let rig = Rig::start().await;
    rig.add_pod("recreate-me", Some("uid-node"), &[("app", &[])])
        .await;
    let pod_json = rig
        .admin_json(
            "GET",
            "/api/v1/namespaces/default/pods/recreate-me",
            &Value::Null,
        )
        .await;
    let uid1 = pod_json["metadata"]["uid"].as_str().unwrap().to_owned();
    assert!(!uid1.is_empty());

    let current_uid = Arc::new(RwLock::new(Some(
        "deadbeef-0000-0000-0000-000000000000".to_owned(),
    )));
    let kubelet_serving = kubelet_cert(&rig.ca, "uid-node");
    let backend = Arc::new(UidEnforcingBackend {
        current_uid: Arc::clone(&current_uid),
        uid1_port: p_uid1,
        uid2_port: p_uid2,
        uid1: uid1.clone(),
    });
    let bundle = rk_authn::CaBundle::from_single_der(rig.ca.cert_der()).unwrap();
    let chain = rk_authn::AuthenticatorChain::new()
        .with_x509(Arc::new(rk_authn::X509Authenticator::new(bundle)));
    let lookup: Arc<dyn rk_authn::BoundObjectLookup> =
        Arc::new(rk_authn::InMemoryBoundObjectStore::new());
    let authn = Arc::new(KubeletAuthn::new(Arc::new(chain), lookup));
    let authz = Arc::new(AuthzAdapter::new(Arc::new(
        rk_authz::PrivilegedGroups::new(vec!["system:masters".to_owned()]),
    )));
    let kubelet = KubeletServer::new(
        "uid-node",
        TlsMaterial {
            cert_chain: vec![cert_of(&kubelet_serving)],
            key: key_of(&kubelet_serving),
            client_ca: vec![CertificateDer::from(rig.ca.cert_der().to_vec())],
        },
        authn,
        authz,
        backend,
    )
    .unwrap()
    .bind((Ipv4Addr::LOCALHOST, 0).into())
    .await
    .unwrap();
    rig.add_node("uid-node", kubelet.local_addr().port()).await;

    let pf = "/api/v1/namespaces/default/pods/recreate-me/portforward";
    let spdy_hdrs = [
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", spdy_pf::PROTOCOL_V1),
    ];

    // 1. Kubelet still caches a stale predecessor UID -> API server sends
    // `/portForward/default/recreate-me/<uid1>` and kubelet rejects with 404 BEFORE 101!
    let (code, _, body) = rig
        .call(Some("streamer"), "POST", pf, &spdy_hdrs, b"")
        .await;
    assert_eq!(
        code,
        StatusCode::NOT_FOUND,
        "stale kubelet UID must be rejected before 101: {}",
        String::from_utf8_lossy(&body)
    );

    // 2. Kubelet now holds uid1 -> upgrade succeeds and stream 1 reaches UID1.
    *current_uid.write().unwrap() = Some(uid1.clone());
    let resp = rig
        .send(Some("streamer"), "POST", pf, &spdy_hdrs, b"")
        .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    let (session, conn) = Session::new(io, Role::Client, SessionConfig::default());
    let conn_task = tokio::spawn(conn);

    let mut s1 = spdy_pf::open(&session, 80, "r1").await.unwrap();
    s1.data.send(b"hello").await.unwrap();
    s1.data.close().unwrap();
    let mut got1 = Vec::new();
    while let Some(c) = s1.data.recv().await.unwrap() {
        got1.extend_from_slice(&c);
    }
    assert_eq!(got1, b"UID1:hello");

    // 3. Pod is deleted & recreated with uid2 while the SPDY session stays open:
    // stream 2 MUST fail with "pod not found" and MUST NOT reach UID2!
    *current_uid.write().unwrap() = Some("22222222-2222-2222-2222-222222222222".to_owned());
    let mut s2 = spdy_pf::open(&session, 80, "r2").await.unwrap();
    drop(s2.data.send(b"hijack").await);
    drop(s2.data.close());
    let mut got2 = Vec::new();
    while let Ok(Some(c)) = s2.data.recv().await {
        got2.extend_from_slice(&c);
    }
    let mut err2 = Vec::new();
    while let Some(c) = s2.error.recv().await.unwrap() {
        err2.extend_from_slice(&c);
    }
    assert!(
        got2.is_empty(),
        "old port-forward session must never cross into recreated pod UID2: got {got2:?}"
    );
    let err2_str = String::from_utf8_lossy(&err2);
    assert!(
        err2_str.contains("pod not found"),
        "expected 'pod not found' on error stream, got: {err2_str:?}"
    );

    session.close();
    let _closed = conn_task.await;
    kubelet.shutdown().await;
}

// ---------------------------------------------------------------------------
// 13. A2-W2-5 R4 parity regressions (P0-1..4, P1-2..8, P2-1..2)
// ---------------------------------------------------------------------------

/// P0-1: `nodes/proxy` selects kubelet mTLS strictly by comparing the requested
/// port STRING with the published kubelet port string (`node/strategy.go:281`).
/// `nodes/https:N:0<kport>/proxy/healthz` and `nodes/N:0<kport>/proxy/healthz`
/// must use the ordinary proxy transport with NO kubelet client certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_proxy_selects_kubelet_mtls_by_port_string_not_number() {
    let rig = Rig::start_with(KubeletOpts {
        tune: |c, _| c.backend_ca = c.kubelet.ca.clone(),
        ..KubeletOpts::DEFAULT
    })
    .await;
    let node_obj = rig
        .admin_json("GET", &format!("/api/v1/nodes/{NODE}"), &Value::Null)
        .await;
    let kport = node_obj["status"]["daemonEndpoints"]["kubeletEndpoint"]["Port"]
        .as_u64()
        .unwrap();

    // Canonical kubelet port (omitted or exact string match) presents kubelet mTLS cert -> 200.
    for path in [
        format!("/api/v1/nodes/{NODE}/proxy/healthz"),
        format!("/api/v1/nodes/{NODE}:{kport}/proxy/healthz"),
        format!("/api/v1/nodes/https:{NODE}:{kport}/proxy/healthz"),
    ] {
        let (code, _, body) = rig.call(Some("proxier"), "GET", &path, &[], b"").await;
        assert_eq!(
            code,
            StatusCode::OK,
            "{path}: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(body.as_ref(), b"ok", "{path}");
    }

    // Leading-zero port (`0<kport>`) has numeric value == kport but string != kport.to_string():
    // must use ordinary proxy transport (NO kubelet client cert), so kubelet rejects with 401!
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            &format!("/api/v1/nodes/https:{NODE}:0{kport}/proxy/healthz"),
            &[],
            b"",
        )
        .await;
    assert_eq!(
        code,
        StatusCode::UNAUTHORIZED,
        "leading-zero HTTPS port must NOT present kubelet client cert: {}",
        String::from_utf8_lossy(&body)
    );
    // Plain scheme with leading-zero port does not use kubelet mTLS either (plain HTTP against TLS
    // kubelet fails at transport with 503, never 200).
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            &format!("/api/v1/nodes/{NODE}:0{kport}/proxy/healthz"),
            &[],
            b"",
        )
        .await;
    assert_ne!(
        code,
        StatusCode::OK,
        "leading-zero HTTP port must NOT use kubelet mTLS: {}",
        String::from_utf8_lossy(&body)
    );
}

/// P0-2: proxy strips `X-Remote-Uid` AND custom configured request-header
/// identity headers (`authentication.go:93-110`) before forwarding to backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_strips_x_remote_uid_and_configured_request_header_identity() {
    let rig = Rig::start_with(KubeletOpts {
        tune: |c, _| {
            c.request_header_identity = Some(rk_apiserver::IdentityHeaders::new(
                &["X-Front-User".to_owned()],
                &["X-Front-Group".to_owned()],
                &["X-Front-Uid".to_owned()],
                &["X-Front-Extra-".to_owned()],
            ));
        },
        ..KubeletOpts::DEFAULT
    })
    .await;
    let port = http_backend().await;
    rig.add_pod_at(
        "uid-echo",
        Some(NODE),
        &[("app", &[("http", port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/uid-echo/proxy/headers",
            &[
                ("X-Remote-User", "alice"),
                ("X-Remote-Uid", "uid-12345"),
                ("X-Remote-Group", "devs"),
                ("X-Remote-Extra-Team", "core"),
                ("X-Front-User", "front-alice"),
                ("X-Front-Uid", "front-uid-9"),
                ("X-Front-Group", "front-devs"),
                ("X-Front-Extra-Scope", "admin"),
                ("X-Benign", "keep-me"),
            ],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let echo: Value = serde_json::from_slice(&body).unwrap();
    let hdrs = echo["headers"].as_object().unwrap();
    for stripped in [
        "x-remote-user",
        "x-remote-uid",
        "x-remote-group",
        "x-remote-extra-team",
        "x-front-user",
        "x-front-uid",
        "x-front-group",
        "x-front-extra-scope",
    ] {
        assert!(
            !hdrs.contains_key(stripped),
            "header {stripped} leaked to backend: {hdrs:?}"
        );
    }
    assert_eq!(hdrs["x-benign"], "keep-me");
}

/// P0-3: CONNECT admission receives the actual `ConnectOptions` object with
/// upstream's leading-slash `path` representation (`get.go:150-163`):
/// `/reports/today`, `/reports/today/`, `/`, and `""` (bare root).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_admission_inspects_leading_slash_proxy_path_object() {
    let rig = Rig::start().await;
    let port = http_backend().await;
    rig.add_pod_at(
        "pathguard-inspect",
        Some(NODE),
        &[("app", &[("http", port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;
    rig.add_node("pathguard-node-inspect", rig.kubelet_port)
        .await;

    // Request `/allowed/reports/today` and `/allowed/reports/today/` -> admission
    // object `path` MUST start with `/`.
    for (req_path, want_path) in [
        (
            "/api/v1/namespaces/default/pods/pathguard-inspect/proxy/allowed/reports/today",
            "/allowed/reports/today",
        ),
        (
            "/api/v1/namespaces/default/pods/pathguard-inspect/proxy/allowed/reports/today/",
            "/allowed/reports/today/",
        ),
        (
            &format!("/api/v1/nodes/pathguard-node-inspect:{port}/proxy/allowed/reports/today"),
            "/allowed/reports/today",
        ),
    ] {
        let (code, _, body) = rig.call(Some("admin"), "GET", req_path, &[], b"").await;
        assert_eq!(
            code,
            StatusCode::OK,
            "{req_path}: {}",
            String::from_utf8_lossy(&body)
        );
        let seen = rig.connects.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|s| s.starts_with("validate-path:") && s.ends_with(&format!(":{want_path}"))),
            "{req_path}: expected validate-path ending in :{want_path}, got {seen:?}"
        );
    }

    // Request `/reports/today` against `pathguard-inspect` (which requires `/allowed/`):
    // validator sees literally `"/reports/today"` (with leading slash!).
    let (code, _, body) = rig
        .call(
            Some("admin"),
            "GET",
            "/api/v1/namespaces/default/pods/pathguard-inspect/proxy/reports/today",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let seen = rig.connects.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|s| s == "validate-path:pathguard-inspect:/reports/today"),
        "expected exact validate-path '/reports/today', got {seen:?}"
    );
    let st = Rig::status_of(&body);
    assert!(
        st["message"]
            .as_str()
            .unwrap()
            .contains("\"/reports/today\""),
        "{st}"
    );
}

/// P0-4: `pods/proxy` only resolves container ports when the port is OMITTED
/// (`pod/strategy.go:598`). An explicit port like `web:ui` is passed literally
/// and MUST NOT resolve against a container port named `ui`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_proxy_explicit_port_is_literal_not_container_port_name() {
    let rig = Rig::start().await;
    let port = http_backend().await;
    rig.add_pod_at(
        "ui-pod",
        Some(NODE),
        &[("app", &[("ui", port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;

    // Omitted port selects the first container port (`port`) -> 200.
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/ui-pod/proxy/health",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // Explicit named port `:ui` is NOT resolved against container ports -> fails (503, not 200).
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/ui-pod:ui/proxy/health",
            &[],
            b"",
        )
        .await;
    assert_eq!(
        code,
        StatusCode::SERVICE_UNAVAILABLE,
        "pods/ui-pod:ui/proxy/health must not dial container port {port}: {}",
        String::from_utf8_lossy(&body)
    );
}

/// P1-2 & P1-3: proxy preserves incoming `Host`, sets `X-Forwarded-Uri` and
/// `X-Forwarded-For`, rewrites HTML links (plain and gzip) while leaving
/// `<script>` bodies untouched, and does NOT double-prefix an already-prefixed
/// `Location` header.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_preserves_host_forwards_metadata_and_rewrites_html_and_location() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let target = req.uri().to_string();
                    let headers: BTreeMap<String, String> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                        .collect();
                    drop(req.into_body().collect().await);
                    let resp = if target.starts_with("/ui/plain") {
                        let html = concat!(
                            "<html><head><link href=\"/assets/app.css\"></head>",
                            "<body><a href=\"/next\">go</a>",
                            "<script>var x = \"href=/assets/untouched.js\";</script>",
                            "</body></html>"
                        );
                        let mut r = Response::new(Full::new(Bytes::from_static(html.as_bytes())));
                        r.headers_mut()
                            .insert("content-type", "text/html; charset=utf-8".parse().unwrap());
                        r
                    } else if target.starts_with("/ui/gzip") {
                        let html = "<a href=\"/assets/gz.css\">gz</a>";
                        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                        enc.write_all(html.as_bytes()).unwrap();
                        let gz = enc.finish().unwrap();
                        let mut r = Response::new(Full::new(Bytes::from(gz)));
                        r.headers_mut()
                            .insert("content-type", "text/html".parse().unwrap());
                        r.headers_mut()
                            .insert("content-encoding", "gzip".parse().unwrap());
                        r
                    } else if target.starts_with("/ui/already-prefixed") {
                        let mut r = Response::new(Full::new(Bytes::new()));
                        *r.status_mut() = StatusCode::FOUND;
                        r.headers_mut().insert(
                            "location",
                            "/api/v1/namespaces/default/pods/dash/proxy/ui/home"
                                .parse()
                                .unwrap(),
                        );
                        r
                    } else {
                        Response::new(Full::new(Bytes::from(
                            serde_json::to_vec(&json!({
                                "target": target,
                                "headers": headers,
                            }))
                            .unwrap(),
                        )))
                    };
                    Ok::<_, core::convert::Infallible>(resp)
                });
                drop(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .await,
                );
            });
        }
    });

    let rig = Rig::start().await;
    rig.add_pod_at(
        "dash",
        Some(NODE),
        &[("app", &[("http", port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;

    // P1-2: incoming Host preserved, X-Forwarded-Uri and X-Forwarded-For populated.
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/dash/proxy/headers?q=1",
            &[("host", "api.example")],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let echo: Value = serde_json::from_slice(&body).unwrap();
    let hdrs = echo["headers"].as_object().unwrap();
    assert_eq!(hdrs["host"], "api.example");
    assert_eq!(
        hdrs["x-forwarded-uri"],
        "/api/v1/namespaces/default/pods/dash/proxy/headers"
    );
    assert_eq!(hdrs["x-forwarded-for"], "127.0.0.1");

    // P1-3: plain HTML rewritten under proxy prefix; script raw text preserved.
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/dash/proxy/ui/plain",
            &[("host", "api.example")],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let html = String::from_utf8_lossy(&body);
    assert!(
        html.contains("href=\"/api/v1/namespaces/default/pods/dash/proxy/assets/app.css\""),
        "{html}"
    );
    assert!(
        html.contains("href=\"/api/v1/namespaces/default/pods/dash/proxy/next\""),
        "{html}"
    );
    assert!(
        html.contains("var x = \"href=/assets/untouched.js\";"),
        "script body must not be rewritten: {html}"
    );

    // P1-3: gzipped HTML is decompressed, rewritten, and re-compressed as gzip (transport.go:228).
    let (code, h, body) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/dash/proxy/ui/gzip",
            &[("host", "api.example")],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(h["content-encoding"], "gzip", "{h:?}");
    let mut gz_html = String::new();
    flate2::read::GzDecoder::new(body.as_ref())
        .read_to_string(&mut gz_html)
        .unwrap();
    assert!(
        gz_html.contains("href=\"/api/v1/namespaces/default/pods/dash/proxy/assets/gz.css\""),
        "{gz_html}"
    );

    // P1-3: Location already starting with proxy prefix is NOT double-prefixed.
    let (code, h, _) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/dash/proxy/ui/already-prefixed",
            &[("host", "api.example")],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::FOUND);
    assert_eq!(
        h["location"],
        "/api/v1/namespaces/default/pods/dash/proxy/ui/home"
    );
}

/// P1-4: unreachable backend returns `503 ServiceUnavailable` with
/// `"error trying to reach service"` (`transport.go:104`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_unreachable_backend_returns_503_service_unavailable() {
    let closed_port = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        l.local_addr().unwrap().port()
    };
    let rig = Rig::start().await;
    rig.add_pod_at(
        "dead-pod",
        Some(NODE),
        &[("app", &[("http", closed_port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;
    let (code, _, body) = rig
        .call(
            Some("proxier"),
            "GET",
            &format!("/api/v1/namespaces/default/pods/dead-pod:{closed_port}/proxy/health"),
            &[],
            b"",
        )
        .await;
    assert_eq!(
        code,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let st = Rig::status_of(&body);
    assert_eq!(st["code"], 503);
    assert_eq!(st["reason"], "ServiceUnavailable");
    assert!(
        st["message"]
            .as_str()
            .unwrap()
            .contains("error trying to reach service"),
        "{st}"
    );
}

/// P1-5 & P1-6: WebSocket port-forward accepts `""`, `v4.channel.k8s.io`,
/// `v4.base64.channel.k8s.io` (with real round-trip), rejects `v5.channel.k8s.io`
/// alone (`400`), and disjoint SPDY protocol offers return `403` with
/// `X-Accepted-Stream-Protocol-Versions: portforward.k8s.io`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_ws_subprotocols_and_spdy_disjoint_403() {
    use base64::Engine as _;

    let rig = Rig::start().await;
    let (kport, _, _) = spdy_only_kubelet(&rig).await;
    rig.add_node("spdy-node", kport).await;
    rig.add_pod("pf-spdy", Some("spdy-node"), &[("app", &[])])
        .await;
    let lp = line_echo_server(b"PF:").await;

    for pod in ["web", "pf-spdy"] {
        let pf = format!("/api/v1/namespaces/default/pods/{pod}/portforward");

        // v5 alone -> 400.
        let key = generate_key();
        let (code, _, _) = rig
            .call(
                Some("streamer"),
                "GET",
                &format!("{pf}?ports={lp}"),
                &ws_headers(&key, "v5.channel.k8s.io"),
                b"",
            )
            .await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{pod}: v5 alone must be 400");

        // Empty Sec-WebSocket-Protocol -> 101 with NO Sec-WebSocket-Protocol echoed.
        let key = generate_key();
        let resp = rig
            .send(
                Some("streamer"),
                "GET",
                &format!("{pf}?ports={lp}"),
                &[
                    ("connection", "Upgrade"),
                    ("upgrade", "websocket"),
                    ("sec-websocket-version", "13"),
                    ("sec-websocket-key", key.as_str()),
                ],
                b"",
            )
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::SWITCHING_PROTOCOLS,
            "{pod}: empty"
        );
        assert!(resp.headers().get("sec-websocket-protocol").is_none());
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1 << 20);
        let mut codec = PortForwardCodec::new(Role::Client, vec![lp]).unwrap();
        let mut w = BytesMut::new();
        codec.encode_data(0, b"empty\n", &mut ws, &mut w).unwrap();
        io.write_all(&w).await.unwrap();
        let mut r = BytesMut::new();
        let mut got = Vec::new();
        loop {
            if let Some(msg) = ws.decode(&mut r).unwrap() {
                match msg {
                    Message::Binary(p) => {
                        if let Some(PortForwardMsg::Data { index: 0, payload }) =
                            codec.decode(p).unwrap()
                        {
                            got.extend_from_slice(&payload);
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            } else if io.read_buf(&mut r).await.unwrap() == 0 {
                break;
            }
        }
        assert_eq!(got, b"PF:empty", "{pod}: empty");

        // v4.base64.channel.k8s.io -> 101 + full base64 text frame round-trip.
        let key = generate_key();
        let resp = rig
            .send(
                Some("streamer"),
                "GET",
                &format!("{pf}?ports={lp}"),
                &ws_headers(&key, "v4.base64.channel.k8s.io"),
                b"",
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS, "{pod}: b64");
        assert_eq!(
            resp.headers()["sec-websocket-protocol"],
            "v4.base64.channel.k8s.io"
        );
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1 << 20);
        let mut codec = PortForwardCodec::new(Role::Client, vec![lp]).unwrap();
        let mut w = BytesMut::new();
        let b64_in = base64::engine::general_purpose::STANDARD.encode(b"b64\n");
        ws.encode(&Message::Text(Bytes::from(format!("0{b64_in}"))), &mut w);
        io.write_all(&w).await.unwrap();
        let mut r = BytesMut::new();
        let mut got = Vec::new();
        loop {
            if let Some(msg) = ws.decode(&mut r).unwrap() {
                match msg {
                    Message::Text(p) => {
                        let (&ch_c, rest) = p.split_first().unwrap();
                        let decoded = base64::engine::general_purpose::STANDARD
                            .decode(rest)
                            .unwrap();
                        let mut raw = vec![ch_c - b'0'];
                        raw.extend_from_slice(&decoded);
                        if let Some(PortForwardMsg::Data { index: 0, payload }) =
                            codec.decode(Bytes::from(raw)).unwrap()
                        {
                            got.extend_from_slice(&payload);
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            } else if io.read_buf(&mut r).await.unwrap() == 0 {
                break;
            }
        }
        assert_eq!(got, b"PF:b64", "{pod}: b64");

        // Disjoint SPDY protocol offer -> 403 + X-Accepted-Stream-Protocol-Versions.
        let (code, h, _) = rig
            .call(
                Some("streamer"),
                "POST",
                &pf,
                &[
                    ("connection", "Upgrade"),
                    ("upgrade", "SPDY/3.1"),
                    ("x-stream-protocol-version", "unsupported.k8s.io"),
                ],
                b"",
            )
            .await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{pod}: disjoint SPDY");
        assert_eq!(
            h["x-accepted-stream-protocol-versions"],
            spdy_pf::PROTOCOL_V1,
            "{pod}: accepted versions header"
        );
    }
    rig.wait_tunnels_closed().await;
}

/// P1-7: port-forward startup errors from the kubelet (`4xx`/`5xx`) are relayed
/// verbatim at the API boundary (`upgradeaware.go:388`), NOT wrapped in a
/// synthetic Kubernetes `Status` object.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_relays_kubelet_errors_verbatim() {
    let rig = Rig::start().await;
    let not_found_kubelet: Script = |_| {
        let msg = "pod does not exist on kubelet\n";
        format!(
            "HTTP/1.1 404 Not Found\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{msg}",
            msg.len()
        )
    };
    let no_sandbox_kubelet: Script = |_| {
        let msg = "failed to find sandboxID for pod\n";
        format!(
            "HTTP/1.1 500 Internal Server Error\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{msg}",
            msg.len()
        )
    };
    let spdy_hdrs = [
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", spdy_pf::PROTOCOL_V1),
    ];

    for (node, script, want_status, want_body) in [
        (
            "pf-404-node",
            not_found_kubelet,
            StatusCode::NOT_FOUND,
            "pod does not exist on kubelet\n",
        ),
        (
            "pf-500-node",
            no_sandbox_kubelet,
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to find sandboxID for pod\n",
        ),
    ] {
        let port = scripted_kubelet(&rig, node, script).await;
        rig.add_node(node, port).await;
        let pod = format!("{node}-pod");
        rig.add_pod(&pod, Some(node), &[("app", &[])]).await;
        let (code, h, body) = rig
            .call(
                Some("streamer"),
                "POST",
                &format!("/api/v1/namespaces/default/pods/{pod}/portforward"),
                &spdy_hdrs,
                b"",
            )
            .await;
        assert_eq!(code, want_status, "{node}");
        assert_eq!(
            h["content-type"], "text/plain; charset=utf-8",
            "{node}: must relay kubelet content-type verbatim"
        );
        assert_eq!(
            String::from_utf8_lossy(&body),
            want_body,
            "{node}: must relay kubelet body verbatim without Status wrapper"
        );
    }
}

/// P2-1: missing Service with non-numeric/omitted port returns `503`
/// (`no endpoints available for service "missing"`), while numeric port returns
/// `404`; bare-root `GET /api/v1/nodes/lo-node/proxy` for a loopback node
/// returns `400 address not allowed` BEFORE the `301` redirect (`node/strategy.go:274`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_service_503_and_loopback_node_bare_root_400() {
    let ca = new_ca();
    let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
    let proxy = Arc::new(
        NodeProxy::new(NodeProxyConfig {
            kubelet: KubeletClientConfig {
                ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
                ..KubeletClientConfig::default()
            },
            ..NodeProxyConfig::default()
        })
        .unwrap(),
    );
    let api = ApiServer::new(Arc::clone(&pipeline))
        .with_node_proxy(proxy)
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = api.local_addr();
    let req = |method: &'static str, path: &'static str, body: Value| async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut s, conn) = client_http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let r = s
            .send_request(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let code = r.status();
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (code, b)
    };

    // Missing Service: omitted or named port -> 503 no endpoints available.
    for path in [
        "/api/v1/namespaces/default/services/missing/proxy/",
        "/api/v1/namespaces/default/services/missing:http/proxy/",
    ] {
        let (code, body) = req("GET", path, Value::Null).await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(
            Rig::status_of(&body)["message"],
            "no endpoints available for service \"missing\""
        );
    }
    // Missing Service with numeric port -> 404.
    let (code, _) = req(
        "GET",
        "/api/v1/namespaces/default/services/missing:80/proxy/",
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::NOT_FOUND);

    // Loopback node: bare root `/api/v1/nodes/lo-node/proxy` returns 400 BEFORE 301!
    let node_obj = json!({
        "metadata": {"name": "lo-node"},
        "status": {
            "addresses": [{"type": "InternalIP", "address": "127.0.0.1"}],
            "daemonEndpoints": {"kubeletEndpoint": {"Port": 10250}},
        }
    });
    let (code, _) = req("POST", "/api/v1/nodes", node_obj.clone()).await;
    assert!(code.is_success());
    let (code, _) = req("PUT", "/api/v1/nodes/lo-node/status", node_obj).await;
    assert!(code.is_success());

    let (code, body) = req("GET", "/api/v1/nodes/lo-node/proxy", Value::Null).await;
    assert_eq!(
        code,
        StatusCode::BAD_REQUEST,
        "loopback node bare root must be 400 before 301: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(Rig::status_of(&body)["message"], "address not allowed");
    api.shutdown().await;
}

/// P2-2: upgraded proxy requests (`GET .../proxy/socket?format=json`) omit the
/// raw client query on the backend upgrade (`upgradeaware.go:322`) and preserve
/// backend CORS headers on `101` (`upgradeaware.go:404`), while ordinary proxy
/// requests keep the query and strip the 4 CORS headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgraded_proxy_omits_raw_query_and_preserves_cors() {
    let seen_targets = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_bg = Arc::clone(&seen_targets);
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen_bg = Arc::clone(&seen_bg);
            tokio::spawn(async move {
                let Some(head_bytes) = read_head(&mut s).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&head_bytes);
                let first_line = head.lines().next().unwrap_or("");
                let target = first_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_owned();
                seen_bg.lock().unwrap().push(target);
                if head.to_ascii_lowercase().contains("upgrade: websocket") {
                    let accept = rk_stream::ws::handshake::accept_key(&ws_key_of(&head));
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Connection: Upgrade\r\n\
                         Upgrade: websocket\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         Access-Control-Allow-Origin: https://app.example\r\n\
                         Access-Control-Allow-Credentials: true\r\n\r\n"
                    );
                    drop(s.write_all(resp.as_bytes()).await);
                    drop(s.flush().await);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\n\
                                Content-Length: 2\r\n\
                                Access-Control-Allow-Origin: https://app.example\r\n\
                                Access-Control-Allow-Credentials: true\r\n\
                                Connection: close\r\n\r\nok";
                    drop(s.write_all(resp.as_bytes()).await);
                }
            });
        }
    });

    let rig = Rig::start().await;
    rig.add_pod_at(
        "ws-echo",
        Some(NODE),
        &[("app", &[("http", port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;

    // Ordinary request: keeps raw query, strips CORS headers.
    let (code, h, _) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/ws-echo/proxy/socket?format=json",
            &[],
            b"",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(!h.contains_key("access-control-allow-origin"));
    assert!(!h.contains_key("access-control-allow-credentials"));

    // Upgraded WebSocket request: omits raw query AND preserves CORS headers on 101.
    let key = generate_key();
    let resp = rig
        .send(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/ws-echo/proxy/socket?format=json",
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", key.as_str()),
            ],
            b"",
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()["access-control-allow-origin"],
        "https://app.example"
    );
    assert_eq!(resp.headers()["access-control-allow-credentials"], "true");
    drop(resp);

    let targets = seen_targets.lock().unwrap().clone();
    assert_eq!(
        targets,
        vec!["/socket?format=json".to_owned(), "/socket".to_owned()]
    );
    rig.wait_tunnels_closed().await;
}

/// R6-1: when both `ApiPipeline.aggregation` and `NodeProxyConfig.request_header_identity`
/// configure distinct custom front-proxy identity header names, proxied requests
/// strip the UNION of both sets (never dropping `request_header_identity`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_strips_union_of_aggregation_and_node_proxy_identity_headers() {
    let ca = new_ca();
    let port = http_backend().await;
    let mut agg_cfg = rk_apiserver::AggregationConfig::generate("").unwrap();
    agg_cfg.requestheader_username_headers = vec!["X-Agg-User".to_owned()];
    agg_cfg.requestheader_group_headers = vec!["X-Agg-Group".to_owned()];
    agg_cfg.requestheader_uid_headers = vec!["X-Agg-Uid".to_owned()];
    agg_cfg.requestheader_extra_headers_prefix = vec!["X-Agg-Extra-".to_owned()];

    let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()).with_aggregation(agg_cfg));
    let proxy = Arc::new(
        NodeProxy::new(NodeProxyConfig {
            kubelet: KubeletClientConfig {
                ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
                ..KubeletClientConfig::default()
            },
            allow_non_global_unicast: true,
            request_header_identity: Some(rk_apiserver::IdentityHeaders::new(
                &["X-Proxy-User".to_owned()],
                &["X-Proxy-Group".to_owned()],
                &["X-Proxy-Uid".to_owned()],
                &["X-Proxy-Extra-".to_owned()],
            )),
            ..NodeProxyConfig::default()
        })
        .unwrap(),
    );
    let api = ApiServer::new(Arc::clone(&pipeline))
        .with_node_proxy(proxy)
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = api.local_addr();

    let send_req = |method: &'static str,
                    path: &'static str,
                    hdrs: Vec<(&'static str, &'static str)>,
                    body: Vec<u8>| async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut s, conn) = client_http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost");
        for (k, v) in hdrs {
            b = b.header(k, v);
        }
        let r = s
            .send_request(b.body(Full::new(Bytes::from(body))).unwrap())
            .await
            .unwrap();
        let code = r.status();
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        (code, bytes)
    };

    let pod = json!({
        "metadata": {"name": "union-echo", "namespace": "default"},
        "spec": {
            "nodeName": NODE,
            "containers": [{
                "name": "app",
                "image": "app:v1",
                "ports": [{"name": "http", "containerPort": port}]
            }]
        }
    });
    let (code, created_body) = send_req(
        "POST",
        "/api/v1/namespaces/default/pods",
        vec![("content-type", "application/json")],
        serde_json::to_vec(&pod).unwrap(),
    )
    .await;
    assert!(
        code.is_success(),
        "{code}: {}",
        String::from_utf8_lossy(&created_body)
    );
    let mut created: Value = serde_json::from_slice(&created_body).unwrap();
    created["status"] = json!({
        "phase": "Running",
        "podIP": "127.0.0.1",
        "podIPs": [{"ip": "127.0.0.1"}]
    });
    let (code, status_body) = send_req(
        "PUT",
        "/api/v1/namespaces/default/pods/union-echo/status",
        vec![("content-type", "application/json")],
        serde_json::to_vec(&created).unwrap(),
    )
    .await;
    assert!(
        code.is_success(),
        "{code}: {}",
        String::from_utf8_lossy(&status_body)
    );

    let (code, body) = send_req(
        "GET",
        "/api/v1/namespaces/default/pods/union-echo/proxy/headers",
        vec![
            ("X-Agg-User", "agg-alice"),
            ("X-Agg-Group", "agg-admins"),
            ("X-Agg-Uid", "agg-uid-1"),
            ("X-Agg-Extra-Role", "cluster-admin"),
            ("X-Proxy-User", "proxy-bob"),
            ("X-Proxy-Group", "proxy-admins"),
            ("X-Proxy-Uid", "proxy-uid-2"),
            ("X-Proxy-Extra-Scope", "write"),
            ("X-Remote-User", "default-user"),
            ("X-Remote-Uid", "default-uid"),
            ("X-Keep", "ok"),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let echo: Value = serde_json::from_slice(&body).unwrap();
    let hdrs = echo["headers"].as_object().unwrap();
    for stripped in [
        "x-agg-user",
        "x-agg-group",
        "x-agg-uid",
        "x-agg-extra-role",
        "x-proxy-user",
        "x-proxy-group",
        "x-proxy-uid",
        "x-proxy-extra-scope",
        "x-remote-user",
        "x-remote-uid",
    ] {
        assert!(
            !hdrs.contains_key(stripped),
            "identity header {stripped} leaked to backend: {hdrs:?}"
        );
    }
    assert_eq!(hdrs["x-keep"], "ok");
    api.shutdown().await;
}

/// R6-2: equivalent percent-encoded unreserved proxy path spellings produce
/// identical `ProxyOptions.path` values and identical CONNECT admission
/// decisions (as well as identical canonical backend request paths).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_admission_normalizes_percent_encoded_unreserved_proxy_paths() {
    let rig = Rig::start().await;
    let port = http_backend().await;
    rig.add_pod_at(
        "pathguard-norm",
        Some(NODE),
        &[("app", &[("http", port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;

    // Allowed pair: literal vs percent-encoded unreserved chars.
    rig.connects.lock().unwrap().clear();
    let (c1, _, b1) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/pathguard-norm/proxy/allowed/reports",
            &[],
            b"",
        )
        .await;
    let (c2, _, b2) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/pathguard-norm/proxy/%61llowed/%72eports",
            &[],
            b"",
        )
        .await;
    assert_eq!(c1, StatusCode::OK, "{}", String::from_utf8_lossy(&b1));
    assert_eq!(c2, StatusCode::OK, "{}", String::from_utf8_lossy(&b2));
    let j1: Value = serde_json::from_slice(&b1).unwrap();
    let j2: Value = serde_json::from_slice(&b2).unwrap();
    assert_eq!(j1["target"], "/allowed/reports");
    assert_eq!(j2["target"], "/allowed/reports");
    let seen_allowed: Vec<String> = rig
        .connects
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.starts_with("validate-path:pathguard-norm:"))
        .cloned()
        .collect();
    assert_eq!(
        seen_allowed,
        vec![
            "validate-path:pathguard-norm:/allowed/reports".to_owned(),
            "validate-path:pathguard-norm:/allowed/reports".to_owned(),
        ]
    );

    // Denied pair: literal vs percent-encoded unreserved chars.
    rig.connects.lock().unwrap().clear();
    let (d1, _, _) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/pathguard-norm/proxy/secret/keys",
            &[],
            b"",
        )
        .await;
    let (d2, _, _) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/pathguard-norm/proxy/%73ecret/%6beys",
            &[],
            b"",
        )
        .await;
    assert_eq!(d1, StatusCode::FORBIDDEN);
    assert_eq!(d2, StatusCode::FORBIDDEN);
    let seen_denied: Vec<String> = rig
        .connects
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.starts_with("validate-path:pathguard-norm:"))
        .cloned()
        .collect();
    assert_eq!(
        seen_denied,
        vec![
            "validate-path:pathguard-norm:/secret/keys".to_owned(),
            "validate-path:pathguard-norm:/secret/keys".to_owned(),
        ]
    );
}

/// R8/R9 #2: CONNECT admission evaluates the Go-decoded `URL.Path` (decoding
/// `%3A` -> `:` and other percent-escapes), and outbound forwarding derives a
/// fresh backend URL from the admitted path via Go-compatible path escaping
/// (upstream `upgradeaware.go:243`, never copying `RawPath`). Literal
/// `/reports/v1:summary` and escaped `/reports/v1%3Asummary` produce both the
/// exact same admission object and the exact same upstream wire target
/// `/reports/v1:summary`; when a validator denies `/reports/v1:summary`, both
/// return 403 and the backend request counter stays 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_admission_decodes_colon_escaped_proxy_path_like_go_url_path() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let hits_bg = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let hits_bg = Arc::clone(&hits_bg);
                    async move {
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                        let raw_target = req.uri().path().to_owned();
                        // Match strictly on the exact upstream wire target (like
                        // Gorilla mux `UseEncodedPath`), so any discrepancy
                        // between literal `:` and `%3A` fails to route to the
                        // same handler.
                        let (status, body) = if raw_target == "/reports/v1:summary" {
                            (
                                StatusCode::OK,
                                json!({
                                    "handler": "v1-summary",
                                    "raw_target": raw_target,
                                }),
                            )
                        } else {
                            (StatusCode::NOT_FOUND, json!({"raw_target": raw_target}))
                        };
                        let mut resp = Response::new(Full::new(Bytes::from(
                            serde_json::to_vec(&body).unwrap(),
                        )));
                        *resp.status_mut() = status;
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                drop(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .await,
                );
            });
        }
    });

    let rig = Rig::start().await;
    rig.add_pod_at(
        "allow-summary",
        Some(NODE),
        &[("app", &[("http", port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;
    rig.add_pod_at(
        "denysummary-pod",
        Some(NODE),
        &[("app", &[("http", port)])],
        Ipv4Addr::LOCALHOST,
    )
    .await;

    // 1. Allowed pod: literal and `%3A`-escaped GET produce identical admission
    //    objects (`/reports/v1:summary`), identical upstream wire targets
    //    (`/reports/v1:summary`), and hit the same handler.
    rig.connects.lock().unwrap().clear();
    let (c1, _, b1) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/allow-summary/proxy/reports/v1:summary",
            &[],
            b"",
        )
        .await;
    let (c2, _, b2) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/allow-summary/proxy/reports/v1%3Asummary",
            &[],
            b"",
        )
        .await;
    assert_eq!(c1, StatusCode::OK, "{}", String::from_utf8_lossy(&b1));
    assert_eq!(c2, StatusCode::OK, "{}", String::from_utf8_lossy(&b2));
    let j1: Value = serde_json::from_slice(&b1).unwrap();
    let j2: Value = serde_json::from_slice(&b2).unwrap();
    assert_eq!(j1["handler"], "v1-summary");
    assert_eq!(j2["handler"], "v1-summary");
    assert_eq!(j1["raw_target"], "/reports/v1:summary");
    assert_eq!(j2["raw_target"], "/reports/v1:summary");
    let seen_allow: Vec<String> = rig
        .connects
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.starts_with("validate-path:allow-summary:"))
        .cloned()
        .collect();
    assert_eq!(
        seen_allow,
        vec![
            "validate-path:allow-summary:/reports/v1:summary".to_owned(),
            "validate-path:allow-summary:/reports/v1:summary".to_owned(),
        ]
    );

    // 2. Validator denying `/reports/v1:summary`: both literal and `%3A`-escaped
    //    spellings produce the exact same admission object, both return 403,
    //    and the backend request counter stays 0.
    rig.connects.lock().unwrap().clear();
    hits.store(0, Ordering::SeqCst);
    let (d1, _, _) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/denysummary-pod/proxy/reports/v1:summary",
            &[],
            b"",
        )
        .await;
    let (d2, _, _) = rig
        .call(
            Some("proxier"),
            "GET",
            "/api/v1/namespaces/default/pods/denysummary-pod/proxy/reports/v1%3Asummary",
            &[],
            b"",
        )
        .await;
    assert_eq!(d1, StatusCode::FORBIDDEN);
    assert_eq!(d2, StatusCode::FORBIDDEN);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "denied proxy requests must never reach the backend"
    );
    let seen_deny: Vec<String> = rig
        .connects
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.starts_with("validate-path:denysummary-pod:"))
        .cloned()
        .collect();
    assert_eq!(
        seen_deny,
        vec![
            "validate-path:denysummary-pod:/reports/v1:summary".to_owned(),
            "validate-path:denysummary-pod:/reports/v1:summary".to_owned(),
        ]
    );
}

/// Kubernetes 1.38 test/e2e/apimachinery/websocket_streaming.go offers
/// only v5. The pipe backend cannot produce output until it sees stdin EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_v5_only_exec_and_attach_deliver_stdin_eof() {
    let rig = Rig::start().await;
    for (route, expected, status) in [
        (
            "exec?command=upper&command=3&container=app",
            "OUT:ABCD1234",
            status::Outcome::ExitCode(3),
        ),
        (
            "attach?container=app",
            "ATTACH:ABCD1234",
            status::Outcome::Success,
        ),
    ] {
        let path = format!(
            "/api/v1/namespaces/default/pods/web/{route}&stdin=true&stdout=true&stderr=true"
        );
        let response = ws_exec_as(
            &rig,
            "streamer",
            &path,
            "v5.channel.k8s.io",
            StreamProtocol::V5,
            &stdin_then_close(b"abcd1234"),
        )
        .await;
        assert_eq!(response.stdout, expected.as_bytes());
        assert_eq!(response.status, status);
    }
    rig.wait_tunnels_closed().await;
}

/// The v1.38 client does not send a data-stream FIN after writing its
/// request. Backend EOF must terminate both streams, with no error payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_port_forward_backend_eof_without_client_fin() {
    let rig = Rig::start().await;
    let path = "/api/v1/namespaces/default/pods/web/portforward";
    for bind in [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
        let listener = TcpListener::bind((bind, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let backend = async move {
            let (mut socket, peer) = listener.accept().await.unwrap();
            assert!(peer.ip().is_loopback());
            let mut request = [0; 3];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"def");
            for _ in 0..10 {
                socket.write_all(&[b'x'; 10]).await.unwrap();
            }
            socket.shutdown().await.unwrap();
        };
        let (session, conn) = spdy_port_forward_session(&rig, path, true).await;
        let client = async {
            let mut streams = spdy_pf::open(&session, port, "0").await.unwrap();
            streams.data.send(b"def").await.unwrap();
            let data = async {
                let mut reply = Vec::new();
                while let Some(bytes) = streams.data.recv().await.unwrap() {
                    reply.extend_from_slice(&bytes);
                }
                assert_eq!(reply, [b'x'; 100]);
            };
            let errors = async {
                while let Some(bytes) = streams.error.recv().await.unwrap() {
                    assert!(bytes.is_empty(), "{bytes:?}");
                }
            };
            tokio::join!(data, errors);
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(backend, client);
        })
        .await
        .expect("tunnel waited for client FIN");
        session.close();
        let _closed = conn.await;
    }
    rig.wait_tunnels_closed().await;
}
