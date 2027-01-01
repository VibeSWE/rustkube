//! Consolidated integration test suite for `rk-kubelet-streaming` (single ELF binary).
//!
//! Covers all Phase-1 build-graph exit criteria end-to-end over real HTTPS TLS (`:10250`),
//! real `rk-authn` mTLS + ServiceAccount JWT + `rk-authz` RBAC, real `SCM_RIGHTS` fd
//! passing (`HelperServer` + `ScmBackend`), real Linux PTYs (`TIOCSWINSZ`), real TCP
//! forwarding, and cgroup v2 `/metrics/resource` scraping.

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::let_underscore_must_use
)]

mod logs_perf;
mod node_logs;

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream as StdTcpStream};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, UPGRADE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use rk_authn::{
    AuthenticatorChain, BoundObjectKind, CaBootstrapConfig, ClusterCa, InMemoryBoundObjectStore,
    IssueTokenParams, LeafCertSpec, ObjectRef, ServiceAccountTokenAuthenticator, SignedCertificate,
    SigningKey, SigningKeyRing, SystemClock, X509Authenticator,
};
use rk_authz::{Authorizer, AuthorizerChain, Decision, PrivilegedGroups};
use rk_client_api::Identity;
use rk_kubelet_streaming::auth::{
    AuthzAdapter, AuthzAttrs, ChainAuthenticator, Credentials as KubeletCredentials,
    KubeletAuthenticator, KubeletAuthorizer, SUBRESOURCE_CONFIGZ, SUBRESOURCE_HEALTHZ,
    SUBRESOURCE_LOG, SUBRESOURCE_METRICS, SUBRESOURCE_PROXY, SUBRESOURCE_STATS,
};
use rk_kubelet_streaming::backend::{
    AttemptState, BoxFuture, ConfinedLogTarget, ContainerLogState, ContainerLogStatus,
    InMemoryLogResolver, ProcessIo, StreamingBackend, locate_cri_log_at_least,
    locate_cri_log_confined,
};
use rk_kubelet_streaming::portforward::{NetnsDialer, NetnsPathDialer};
use rk_kubelet_streaming::scm::{HelperHandler, HelperServer, ScmBackend, Spawned, dial_in_netns};
use rk_kubelet_streaming::stats::{CgroupV2StatsSource, ContainerCgroupEntry, PodCgroupEntry};
use rk_kubelet_streaming::summary::{
    ContainerUsage, HostPaths, StaticInventorySummary, SummaryContainer, SummaryPod,
};
use rk_kubelet_streaming::{
    BackendError, ContainerRef, KubeletServer, PodRef, ProcessStdio, ReloadableServingCert,
    ServerHandle, ServerLimits, StreamRequest, TlsMaterial,
};
use rk_stream::channel::{CLOSE_CHANNEL, status};
use rk_stream::spdy::exec::ExecStreams;
use rk_stream::spdy::portforward::{self as spdy_pf, PROTOCOL_V1 as SPDY_PF_V1};
use rk_stream::spdy::session::{Session, SessionConfig};
use rk_stream::ws::channel::{ExecCodec, PortForwardCodec, PortForwardMsg, serve_exec};
use rk_stream::ws::frame::{CLOSE_NORMAL, Message, WsCodec};
use rk_stream::ws::handshake::{PortForwardProtocol, generate_key};
use rk_stream::ws::tunnel::WsTunnel;
use rk_stream::{
    Channel, ChannelMsg, ChannelSet, Role, StreamOptions, StreamProtocol, TerminalSize,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

const NODE_NAME: &str = "worker-node-1";

// -----------------------------------------------------------------------------
// Shared test harness: real PKI, real authn/authz, real SCM_RIGHTS helper.
// -----------------------------------------------------------------------------

struct TestPki {
    ca: ClusterCa,
    server: SignedCertificate,
    admin_client: SignedCertificate,
    healthz_only_client: SignedCertificate,
    log_only_client: SignedCertificate,
    proxy_get_client: SignedCertificate,
    proxy_create_client: SignedCertificate,
    nobody_client: SignedCertificate,
    stats_reader_client: SignedCertificate,
    configz_reader_client: SignedCertificate,
    sa_authn: Arc<ServiceAccountTokenAuthenticator>,
    bound_store: Arc<InMemoryBoundObjectStore>,
    metrics_reader_jwt: String,
}

impl TestPki {
    fn new() -> Self {
        let clock = SystemClock;
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).unwrap();
        let server = ca
            .sign_leaf(
                &LeafCertSpec::server(
                    "kubelet",
                    vec!["localhost".into()],
                    vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                ),
                &clock,
            )
            .unwrap();
        let admin_client = ca
            .sign_leaf(
                &LeafCertSpec::client("kube-apiserver", vec!["system:masters".into()]),
                &clock,
            )
            .unwrap();
        let healthz_only_client = ca
            .sign_leaf(&LeafCertSpec::client("healthz-only", vec![]), &clock)
            .unwrap();
        let log_only_client = ca
            .sign_leaf(&LeafCertSpec::client("log-only", vec![]), &clock)
            .unwrap();
        let proxy_get_client = ca
            .sign_leaf(&LeafCertSpec::client("proxy-get", vec![]), &clock)
            .unwrap();
        let proxy_create_client = ca
            .sign_leaf(&LeafCertSpec::client("proxy-create", vec![]), &clock)
            .unwrap();
        let nobody_client = ca
            .sign_leaf(&LeafCertSpec::client("nobody", vec![]), &clock)
            .unwrap();
        let stats_reader_client = ca
            .sign_leaf(&LeafCertSpec::client("stats-reader", vec![]), &clock)
            .unwrap();

        let configz_reader_client = ca
            .sign_leaf(&LeafCertSpec::client("configz-reader", vec![]), &clock)
            .unwrap();

        let signing_key = SigningKey::generate().unwrap();
        let ring = Arc::new(SigningKeyRing::new(signing_key));
        let sa_authn = Arc::new(
            ServiceAccountTokenAuthenticator::new("https://kubernetes.default.svc", ring).unwrap(),
        );
        let bound_store = Arc::new(InMemoryBoundObjectStore::new());
        bound_store.insert(
            BoundObjectKind::ServiceAccount,
            "monitoring",
            "metrics-reader",
            "sa-uid-1",
        );
        bound_store.insert_pod(
            "monitoring",
            "prom-scraper-0",
            "pod-uid-prom",
            "metrics-reader",
            None,
        );
        let mut params = IssueTokenParams::new("monitoring", "metrics-reader", "sa-uid-1");
        params.pod = Some(ObjectRef {
            name: "prom-scraper-0".into(),
            uid: "pod-uid-prom".into(),
        });
        let issued = sa_authn.issue_token(&params, &clock).unwrap();

        Self {
            ca,
            server,
            admin_client,
            healthz_only_client,
            log_only_client,
            proxy_get_client,
            proxy_create_client,
            nobody_client,
            stats_reader_client,
            configz_reader_client,
            sa_authn,
            bound_store,
            metrics_reader_jwt: issued.token,
        }
    }

    fn tls_material(&self) -> TlsMaterial {
        TlsMaterial {
            cert_chain: vec![CertificateDer::from(self.server.cert_der.clone())],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server.key_pkcs8_der.to_vec())),
            client_ca: vec![CertificateDer::from(self.ca.cert_der().to_vec())],
        }
    }

    fn authenticator(&self) -> Arc<ChainAuthenticator> {
        let bundle = rk_authn::CaBundle::from_single_der(self.ca.cert_der()).unwrap();
        let x509 = Arc::new(X509Authenticator::new(bundle));
        // Deliberately enable anonymous fallback on the underlying chain to prove
        // ChainAuthenticator + KubeletServer ALWAYS reject anonymous with 401!
        let chain = AuthenticatorChain::new()
            .with_allow_anonymous(true)
            .with_x509(x509)
            .with_service_account(Arc::clone(&self.sa_authn));
        let lookup: Arc<dyn rk_authn::BoundObjectLookup> = self.bound_store.clone();
        Arc::new(ChainAuthenticator::new(Arc::new(chain), lookup))
    }

    fn tls_connector(&self, client: Option<&SignedCertificate>) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca.cert_der().to_vec()))
            .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut cfg = match client {
            Some(c) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from(c.cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_pkcs8_der.to_vec())),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    }
}

/// Custom fine-grained RBAC-style authorizer plugged into `rk_authz::AuthorizerChain`
/// alongside `PrivilegedGroups` (`system:masters`).
struct TestPolicyAuthorizer;

impl Authorizer for TestPolicyAuthorizer {
    fn decide(&self, attrs: &rk_authz::Attributes<'_>) -> Decision {
        let rk_authz::Target::Resource(res) = attrs.request.target else {
            return Decision::NoOpinion;
        };
        if res.resource != "nodes" || res.name != NODE_NAME {
            return Decision::NoOpinion;
        }
        match (attrs.request.user.name, attrs.request.verb, res.subresource) {
            ("healthz-only", "get", SUBRESOURCE_HEALTHZ)
            | ("log-only", "get", SUBRESOURCE_LOG)
            | ("proxy-get", "get", SUBRESOURCE_PROXY)
            | ("proxy-create", "create", SUBRESOURCE_PROXY)
            | ("stats-reader", "get", SUBRESOURCE_STATS)
            | ("configz-reader", "get", SUBRESOURCE_CONFIGZ)
            | ("system:serviceaccount:monitoring:metrics-reader", "get", SUBRESOURCE_METRICS) => {
                Decision::Allow
            }
            _ => Decision::NoOpinion,
        }
    }
}

fn test_authorizer() -> Arc<dyn KubeletAuthorizer> {
    let chain = AuthorizerChain::new(vec![
        Arc::new(PrivilegedGroups::new(vec!["system:masters".into()])),
        Arc::new(TestPolicyAuthorizer),
    ]);
    Arc::new(AuthzAdapter::new(Arc::new(chain)))
}

/// Real `SCM_RIGHTS` runtime helper implementing PTY exec, pipe exec/attach, and TCP dial.
struct RealScmHelper {
    exec_calls: Arc<AtomicUsize>,
    quiet_released: Arc<AtomicBool>,
    quiet_stuck_release: Arc<AtomicBool>,
}

impl RealScmHelper {
    fn new() -> Self {
        Self {
            exec_calls: Arc::new(AtomicUsize::new(0)),
            quiet_released: Arc::new(AtomicBool::new(false)),
            quiet_stuck_release: Arc::new(AtomicBool::new(false)),
        }
    }

    fn open_pty() -> std::io::Result<(OwnedFd, OwnedFd)> {
        let flags = rustix::pty::OpenptFlags::RDWR
            | rustix::pty::OpenptFlags::NOCTTY
            | rustix::pty::OpenptFlags::CLOEXEC;
        let master = rustix::pty::openpt(flags)?;
        rustix::pty::grantpt(&master)?;
        rustix::pty::unlockpt(&master)?;
        let slave_name = rustix::pty::ptsname(&master, Vec::new())?;
        let slave = rustix::fs::open(
            slave_name.as_c_str(),
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        Ok((master, slave))
    }
}

impl HelperHandler for RealScmHelper {
    fn exec(&self, target: &ContainerRef, req: &StreamRequest) -> Result<Spawned, BackendError> {
        self.exec_calls.fetch_add(1, Ordering::SeqCst);
        if target.container == "missing" {
            return Err(BackendError::not_found("container not found"));
        }
        if req.tty && req.command.first().map(String::as_str) == Some("pty-eof") {
            let (master, slave) = Self::open_pty()?;
            // Ensure canonical mode with ECHO off (so output is deterministic) and VEOF = Ctrl-D.
            let mut termios = rustix::termios::tcgetattr(&slave)?;
            termios.local_modes |= rustix::termios::LocalModes::ICANON;
            termios.local_modes &= !rustix::termios::LocalModes::ECHO;
            rustix::termios::tcsetattr(&slave, rustix::termios::OptionalActions::Now, &termios)?;
            let wait = Box::new(move || -> i32 {
                let mut input = Vec::new();
                let mut buf = [0u8; 256];
                loop {
                    match rustix::io::read(&slave, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => input.extend_from_slice(&buf[..n]),
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => break,
                    }
                }
                let msg = format!("PTY_EOF_GOT:{}\n", String::from_utf8_lossy(&input));
                let _ = rustix::io::write(&slave, msg.as_bytes());
                drop(slave);
                0
            });
            return Ok(Spawned {
                stdio: ProcessStdio::Pty { master },
                wait,
            });
        }
        if req.tty && req.command.first().map(String::as_str) == Some("pty-resize-drain") {
            let (master, slave) = Self::open_pty()?;
            // Raw mode so Linux n_tty line discipline passes 100% of arbitrary stdin bytes
            // verbatim without canonical 4 KiB line-buffer truncation or echo backpressure.
            let mut termios = rustix::termios::tcgetattr(&slave)?;
            termios.make_raw();
            rustix::termios::tcsetattr(&slave, rustix::termios::OptionalActions::Now, &termios)?;
            let want_w: u16 = req
                .command
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(140);
            let want_h: u16 = req
                .command
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(52);
            let want_bytes: usize = req.command.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            let wait = Box::new(move || -> i32 {
                // Phase 1: wait for TIOCSWINSZ BEFORE reading a single byte of stdin!
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut observed = (0u16, 0u16);
                while std::time::Instant::now() < deadline {
                    if let Ok(ws) = rustix::termios::tcgetwinsize(&slave) {
                        observed = (ws.ws_col, ws.ws_row);
                        if observed == (want_w, want_h) {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                // Phase 2: now read all expected stdin bytes and hash them to prove zero loss!
                let mut got = 0usize;
                let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                let mut buf = [0u8; 8192];
                while got < want_bytes {
                    match rustix::io::read(&slave, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            for &b in &buf[..n] {
                                hash ^= u64::from(b);
                                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                            }
                            got += n;
                        }
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => break,
                    }
                }
                let msg = format!(
                    "SIZE={}x{} STDIN={} HASH={:016x}\n",
                    observed.0, observed.1, got, hash
                );
                let _ = rustix::io::write(&slave, msg.as_bytes());
                drop(slave);
                0
            });
            return Ok(Spawned {
                stdio: ProcessStdio::Pty { master },
                wait,
            });
        }
        if req.tty && req.command.first().map(String::as_str) == Some("pty-stdin-exact") {
            let (master, slave) = Self::open_pty()?;
            let mut termios = rustix::termios::tcgetattr(&slave)?;
            termios.make_raw();
            rustix::termios::tcsetattr(&slave, rustix::termios::OptionalActions::Now, &termios)?;
            let want_bytes: usize = req.command.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let wait = Box::new(move || -> i32 {
                let mut got = 0usize;
                let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                let mut buf = [0u8; 8192];
                while got < want_bytes {
                    match rustix::io::read(&slave, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            for &b in &buf[..n] {
                                hash ^= u64::from(b);
                                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                            }
                            got += n;
                        }
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => break,
                    }
                }
                let msg = format!("STDIN={got} HASH={hash:016x}\n");
                let _ = rustix::io::write(&slave, msg.as_bytes());
                drop(slave);
                0
            });
            return Ok(Spawned {
                stdio: ProcessStdio::Pty { master },
                wait,
            });
        }
        if req.tty {
            let (master, slave) = Self::open_pty()?;
            // Parse expected target size & exit code from command:
            // e.g. ["pty-resize", "132", "48", "42"]
            let want_w: u16 = req
                .command
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(132);
            let want_h: u16 = req
                .command
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(48);
            let exit_code: i32 = req.command.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            let wait = Box::new(move || -> i32 {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut observed = (0u16, 0u16);
                while std::time::Instant::now() < deadline {
                    if let Ok(ws) = rustix::termios::tcgetwinsize(&slave) {
                        observed = (ws.ws_col, ws.ws_row);
                        if observed == (want_w, want_h) {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                let msg = format!("SIZE={}x{}\n", observed.0, observed.1);
                let _ = rustix::io::write(&slave, msg.as_bytes());
                // Drop slave so master sees EIO (EOF) after draining.
                drop(slave);
                exit_code
            });
            return Ok(Spawned {
                stdio: ProcessStdio::Pty { master },
                wait,
            });
        }

        // Full-duplex deadlock regression mode: writes `stdout_bytes` (>256 KiB) to stdout
        // BEFORE reading a single byte of stdin!
        if req.command.first().map(String::as_str) == Some("full-duplex") {
            let stdout_bytes: usize = req
                .command
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(300 * 1024);
            let (in_r, in_w) = rustix::pipe::pipe()?;
            let (out_r, out_w) = rustix::pipe::pipe()?;
            let (err_r, err_w) = rustix::pipe::pipe()?;
            let wait = Box::new(move || -> i32 {
                // Phase 1: write >256 KiB to stdout BEFORE touching stdin!
                {
                    let mut out_f = std::fs::File::from(out_w);
                    let payload = vec![b'S'; stdout_bytes];
                    if out_f.write_all(&payload).is_err() {
                        return 2;
                    }
                }
                // Phase 2: now read all of stdin until EOF!
                let mut stdin_data = Vec::new();
                {
                    let mut in_f = std::fs::File::from(in_r);
                    let _ = in_f.read_to_end(&mut stdin_data);
                }
                // Phase 3: report exact stdin byte count on stderr!
                {
                    let mut err_f = std::fs::File::from(err_w);
                    let _ = write!(err_f, "STDIN_LEN={}", stdin_data.len());
                }
                0
            });
            return Ok(Spawned {
                stdio: ProcessStdio::Pipes {
                    stdin: Some(in_w),
                    stdout: Some(out_r),
                    stderr: Some(err_r),
                },
                wait,
            });
        }

        // Non-TTY pipes: read stdin until EOF (testing v5 CLOSE half-close), write
        // uppercase to stdout and diagnostic to stderr, return configured exit code.
        let (in_r, in_w) = rustix::pipe::pipe()?;
        let (out_r, out_w) = rustix::pipe::pipe()?;
        let (err_r, err_w) = rustix::pipe::pipe()?;
        let want_stdin = req.stdin;
        let want_stdout = req.stdout;
        let want_stderr = req.stderr;
        let exit_code: i32 = req.command.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);

        let wait = Box::new(move || -> i32 {
            let mut input = Vec::new();
            if want_stdin {
                let mut f = std::fs::File::from(in_r);
                let _ = f.read_to_end(&mut input);
            } else {
                drop(in_r);
            }
            if want_stdout {
                let upper = String::from_utf8_lossy(&input).to_uppercase();
                let mut f = std::fs::File::from(out_w);
                let _ = f.write_all(format!("OUT:{upper}").as_bytes());
            } else {
                drop(out_w);
            }
            if want_stderr {
                let mut f = std::fs::File::from(err_w);
                let _ = f.write_all(b"ERR:diag\n");
            } else {
                drop(err_w);
            }
            exit_code
        });

        Ok(Spawned {
            stdio: ProcessStdio::Pipes {
                stdin: want_stdin.then_some(in_w),
                stdout: want_stdout.then_some(out_r),
                stderr: want_stderr.then_some(err_r),
            },
            wait,
        })
    }

    fn attach(&self, target: &ContainerRef, req: &StreamRequest) -> Result<Spawned, BackendError> {
        if target.container == "quiet-stuck" {
            // Quiet child that holds stdin pipe open WITHOUT EVER READING until the test
            // sets `quiet_stuck_release`, so filling stdin genuinely saturates the pipe + channel.
            let (in_r, in_w) = rustix::pipe::pipe()?;
            let (out_r, out_w) = rustix::pipe::pipe()?;
            let release = Arc::clone(&self.quiet_stuck_release);
            let wait = Box::new(move || -> i32 {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while !release.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                drop(in_r);
                drop(out_w);
                0
            });
            return Ok(Spawned {
                stdio: ProcessStdio::Pipes {
                    stdin: req.stdin.then_some(in_w),
                    stdout: req.stdout.then_some(out_r),
                    stderr: None,
                },
                wait,
            });
        }
        if target.container == "quiet" {
            // Quiet long-lived attach: produces no output, blocks reading stdin until the
            // server drops the stdin write fd on client disconnect or server shutdown!
            let (in_r, in_w) = rustix::pipe::pipe()?;
            let (out_r, out_w) = rustix::pipe::pipe()?;
            let released = Arc::clone(&self.quiet_released);
            let wait = Box::new(move || -> i32 {
                let mut f = std::fs::File::from(in_r);
                let mut sink = Vec::new();
                let _ = f.read_to_end(&mut sink);
                drop(out_w);
                released.store(true, Ordering::SeqCst);
                0
            });
            return Ok(Spawned {
                stdio: ProcessStdio::Pipes {
                    stdin: req.stdin.then_some(in_w),
                    stdout: req.stdout.then_some(out_r),
                    stderr: None,
                },
                wait,
            });
        }
        let (out_r, out_w) = rustix::pipe::pipe()?;
        let wait = Box::new(move || -> i32 {
            let mut f = std::fs::File::from(out_w);
            let _ = f.write_all(b"attached-banner\n");
            0
        });
        Ok(Spawned {
            stdio: ProcessStdio::Pipes {
                stdin: None,
                stdout: req.stdout.then_some(out_r),
                stderr: None,
            },
            wait,
        })
    }

    fn dial(&self, _pod: &PodRef, port: u16) -> Result<OwnedFd, BackendError> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let stream = StdTcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        Ok(OwnedFd::from(stream))
    }
}

struct TestRig {
    _dir: tempfile::TempDir,
    log_root: PathBuf,
    log_resolver: Arc<InMemoryLogResolver>,
    cgroup_root: PathBuf,
    _helper: HelperServer,
    exec_calls: Arc<AtomicUsize>,
    quiet_released: Arc<AtomicBool>,
    quiet_stuck_release: Arc<AtomicBool>,
    pki: TestPki,
    handle: ServerHandle,
}

impl TestRig {
    async fn start(limits: ServerLimits) -> Self {
        Self::start_with(limits, None).await
    }

    /// [`Self::start`], serving `configz` on `/configz` when given.
    async fn start_with(limits: ServerLimits, configz: Option<&'static str>) -> Self {
        Self::start_configured(limits, |server| match configz {
            Some(doc) => server.with_configz(doc),
            None => server,
        })
        .await
    }

    /// [`Self::start`], with `configure` applied to the server.
    async fn start_configured(
        limits: ServerLimits,
        configure: impl FnOnce(KubeletServer) -> KubeletServer,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("helper.sock");
        let log_root = dir.path().join("pods");
        let cgroup_root = dir.path().join("cgroup");
        std::fs::create_dir_all(&log_root).unwrap();
        std::fs::create_dir_all(&cgroup_root).unwrap();

        let helper_impl = Arc::new(RealScmHelper::new());
        let exec_calls = Arc::clone(&helper_impl.exec_calls);
        let quiet_released = Arc::clone(&helper_impl.quiet_released);
        let quiet_stuck_release = Arc::clone(&helper_impl.quiet_stuck_release);
        let helper = HelperServer::bind(&sock_path, helper_impl).unwrap();
        let log_resolver = Arc::new(InMemoryLogResolver::new());
        let backend = Arc::new(ScmBackend::new(&sock_path, &log_root, log_resolver.clone()));
        let pki = TestPki::new();

        // Seed cgroup v2 fixture tree.
        std::fs::write(
            cgroup_root.join("cpu.stat"),
            "usage_usec 12500000\nuser_usec 10000000\nsystem_usec 2500000\n",
        )
        .unwrap();
        std::fs::write(cgroup_root.join("memory.current"), "200000000\n").unwrap();
        std::fs::write(cgroup_root.join("memory.stat"), "inactive_file 50000000\n").unwrap();

        let c1 = cgroup_root.join("kubepods/pod-web/nginx");
        std::fs::create_dir_all(&c1).unwrap();
        std::fs::write(c1.join("cpu.stat"), "usage_usec 1500000\n").unwrap();
        std::fs::write(c1.join("memory.current"), "32000000\n").unwrap();
        std::fs::write(c1.join("memory.stat"), "inactive_file 2000000\n").unwrap();

        let c2 = cgroup_root.join("kubepods/pod-web/sidecar");
        std::fs::create_dir_all(&c2).unwrap();
        std::fs::write(c2.join("cpu.stat"), "usage_usec 500000\n").unwrap();
        std::fs::write(c2.join("memory.current"), "10000000\n").unwrap();
        std::fs::write(c2.join("memory.stat"), "inactive_file 1000000\n").unwrap();

        let stats = CgroupV2StatsSource::new(&cgroup_root)
            .with_pods(vec![PodCgroupEntry {
                namespace: "default".into(),
                name: "web-0".into(),
                cgroup_rel_path: None,
                containers: vec![
                    ContainerCgroupEntry {
                        name: "nginx".into(),
                        cgroup_rel_path: PathBuf::from("kubepods/pod-web/nginx"),
                        start_time_seconds: Some(1_710_000_000.0),
                    },
                    ContainerCgroupEntry {
                        name: "sidecar".into(),
                        cgroup_rel_path: PathBuf::from("kubepods/pod-web/sidecar"),
                        start_time_seconds: Some(1_710_000_010.0),
                    },
                ],
            }])
            .into_arc();

        let server = KubeletServer::new(
            NODE_NAME,
            pki.tls_material(),
            pki.authenticator(),
            test_authorizer(),
            backend,
        )
        .unwrap()
        .with_stats(stats)
        .with_limits(limits);
        let server = configure(server);

        let handle = server
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();

        Self {
            _dir: dir,
            log_root,
            log_resolver,
            cgroup_root,
            _helper: helper,
            exec_calls,
            quiet_released,
            quiet_stuck_release,
            pki,
            handle,
        }
    }

    async fn connect(
        &self,
        client: Option<&SignedCertificate>,
    ) -> (
        client_http1::SendRequest<Empty<Bytes>>,
        tokio::task::JoinHandle<()>,
    ) {
        let tcp = TcpStream::connect(self.handle.local_addr()).await.unwrap();
        let connector = self.pki.tls_connector(client);
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
        let task = tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        (sender, task)
    }

    async fn request(
        &self,
        client: Option<&SignedCertificate>,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
    ) -> (StatusCode, http::HeaderMap, Bytes) {
        let (mut sender, _task) = self.connect(client).await;
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(tok) = bearer {
            builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        let req = builder.body(Empty::<Bytes>::new()).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body)
    }
}

/// `/configz` serves the embedder's document verbatim as `application/json`
/// to `get nodes/configz` (upstream `KubeletFineGrainedAuthz`) or the
/// `get nodes/proxy` fallback the API server's node proxy relies on; other
/// subresources are `403`, anonymous `401`, other methods `405`, and a
/// server without a document answers `404`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configz_serves_the_document_to_configz_or_proxy_readers() {
    const DOC: &str =
        r#"{"kubeletconfig":{"kind":"KubeletConfiguration","clusterDomain":"cluster.local"}}"#;
    let rig = TestRig::start_with(ServerLimits::default(), Some(DOC)).await;
    for client in [
        &rig.pki.configz_reader_client,
        &rig.pki.proxy_get_client,
        &rig.pki.admin_client,
    ] {
        let (status, headers, body) = rig
            .request(Some(client), Method::GET, "/configz", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(&body[..], DOC.as_bytes());
    }
    for client in [
        &rig.pki.healthz_only_client,
        &rig.pki.stats_reader_client,
        &rig.pki.proxy_create_client,
        &rig.pki.nobody_client,
    ] {
        let (status, _, _) = rig
            .request(Some(client), Method::GET, "/configz", None)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // `nodes/configz` grants nothing else.
    let (status, _, _) = rig
        .request(
            Some(&rig.pki.configz_reader_client),
            Method::GET,
            "/healthz",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = rig.request(None, Method::GET, "/configz", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = rig
        .request(Some(&rig.pki.admin_client), Method::POST, "/configz", None)
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    let bare = TestRig::start(ServerLimits::default()).await;
    let (status, _, _) = bare
        .request(Some(&bare.pki.admin_client), Method::GET, "/configz", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// -----------------------------------------------------------------------------
// 1. Authn / Authz / Method / Path Validation / Limits over Real HTTPS TLS
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_authn_authz_routing_and_limits() {
    let rig = TestRig::start(ServerLimits {
        max_concurrent_streams: 1,
        ..ServerLimits::default()
    })
    .await;

    // Seed a log file for default/web/app and register runtime metadata in `log_resolver`.
    let log_dir = rig.log_root.join("default_web_1111-aaaa").join("app");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::write(
        log_dir.join("0.log"),
        "2026-01-01T00:00:01Z stdout F hello\n",
    )
    .unwrap();
    rig.log_resolver.set(
        "default",
        "web",
        "app",
        ContainerLogState {
            pod_uid: "1111-aaaa".into(),
            current_attempt: 0,
            previous_attempt: None,
            current_state: AttemptState::Running,
            previous_state: AttemptState::Terminated,
        },
    );

    // P2-6: Unregistered pod on disk MUST return 404 (ScmBackend never guesses via mtime!).
    let unreg_dir = rig.log_root.join("default_unreg_9999-aaaa").join("app");
    std::fs::create_dir_all(&unreg_dir).unwrap();
    std::fs::write(
        unreg_dir.join("0.log"),
        "2026-01-01T00:00:01Z stdout F should-not-guess\n",
    )
    .unwrap();
    let (status, _, _) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/unreg/app",
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "ScmBackend must not fall back to mtime guessing for unregistered containers"
    );

    // P2-5: Caller with ONLY `get nodes/healthz` gets 200 on `/healthz` and 403 on `/containerLogs`!
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.healthz_only_client),
            Method::GET,
            "/healthz",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"ok");
    let (status, _, _) = rig
        .request(
            Some(&rig.pki.healthz_only_client),
            Method::GET,
            "/containerLogs/default/web/app",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Unauthenticated client -> 401 Unauthorized on every endpoint.
    let (status, headers, _) = rig.request(None, Method::GET, "/healthz", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(http::header::WWW_AUTHENTICATE));

    let (status, _, _) = rig
        .request(
            None,
            Method::GET,
            "/containerLogs/default/web/app",
            Some("bad.token.here"),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Authenticated `nobody` -> 403 Forbidden everywhere.
    for path in [
        "/healthz",
        "/metrics/resource",
        "/containerLogs/default/web/app",
    ] {
        let (status, _, _) = rig
            .request(Some(&rig.pki.nobody_client), Method::GET, path, None)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "path={path}");
    }

    // `log-only` (ONLY `get nodes/log`) -> MUST get 403 on `/containerLogs` (upstream uses `nodes/proxy`)!
    let (status, _, _) = rig
        .request(
            Some(&rig.pki.log_only_client),
            Method::GET,
            "/containerLogs/default/web/app",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // `proxy-get` (`get nodes/proxy`) -> 200 on `/containerLogs`, allowed on `GET /exec`
    // (reaches upgrade check -> 400), denied (`403`) on `POST /exec` and `/metrics/resource`!
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.proxy_get_client),
            Method::GET,
            "/containerLogs/default/web/app",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"hello\n");

    let (status, _, _) = rig
        .request(
            Some(&rig.pki.proxy_get_client),
            Method::GET,
            "/metrics/resource",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = rig
        .request(
            Some(&rig.pki.proxy_get_client),
            Method::GET,
            "/exec/default/web/app?command=sh&output=1",
            None,
        )
        .await;
    // Authz succeeded (`get nodes/proxy`), failed at missing Upgrade header -> 400 (NOT 403).
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = rig
        .request(
            Some(&rig.pki.proxy_get_client),
            Method::POST,
            "/exec/default/web/app?command=sh&output=1",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // `proxy-create` (`create nodes/proxy`) -> allowed on `POST /exec` (-> 400 missing upgrade),
    // denied (`403`) on `GET /exec` and `GET /containerLogs`!
    let (status, _, _) = rig
        .request(
            Some(&rig.pki.proxy_create_client),
            Method::POST,
            "/exec/default/web/app?command=sh&output=1",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = rig
        .request(
            Some(&rig.pki.proxy_create_client),
            Method::GET,
            "/exec/default/web/app?command=sh&output=1",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = rig
        .request(
            Some(&rig.pki.proxy_create_client),
            Method::GET,
            "/containerLogs/default/web/app",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Non-upstream query params (`stdin`/`stdout`) rejected with 400.
    let (status, _, _) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/exec/default/web/app?command=sh&stdout=1",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Strict RFC 6455 handshake: POST with Upgrade: websocket -> 405, invalid key -> 400,
    // missing Host -> 400, HTTP/1.0 -> 400, and NONE of them invoke the backend!
    let before_calls = rig.exec_calls.load(Ordering::SeqCst);
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/exec/default/web/app?command=sh&output=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp.headers().get(http::header::ALLOW).unwrap(), "GET");
    }
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri("/exec/default/web/app?command=sh&output=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "bad-key")
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    // P2-10: Missing Host header rejected with 400 before invoking backend!
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri("/exec/default/web/app?command=sh&output=1")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    // P2-10: Authenticated raw HTTP/1.0 WebSocket upgrade rejected with 400 and ZERO backend calls!
    {
        let tcp = TcpStream::connect(rig.handle.local_addr()).await.unwrap();
        let mut tls = rig
            .pki
            .tls_connector(Some(&rig.pki.admin_client))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let raw_req = format!(
            "GET /exec/default/web/app?command=sh&output=1 HTTP/1.0\r\n\
             Host: localhost\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n\
             \r\n",
            generate_key()
        );
        tls.write_all(raw_req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut resp_bytes = Vec::new();
        let _ = tls.read_to_end(&mut resp_bytes).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(
            resp_str.starts_with("HTTP/1.0 400 ") || resp_str.starts_with("HTTP/1.1 400 "),
            "HTTP/1.0 WebSocket upgrade must return 400 Bad Request, got: {resp_str:?}"
        );
    }
    assert_eq!(
        rig.exec_calls.load(Ordering::SeqCst),
        before_calls,
        "invalid WebSocket handshakes (including HTTP/1.0 and missing Host) must fail before invoking backend"
    );

    // `metrics-reader` (bound ServiceAccount Bearer JWT) -> 200 on /metrics/resource, 403 on logs;
    // then revoking the bound Pod immediately causes 401!
    let (status, headers, body) = rig
        .request(
            None,
            Method::GET,
            "/metrics/resource",
            Some(&rig.pki.metrics_reader_jwt),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .get(CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/plain")
    );
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("node_cpu_usage_seconds_total 12.5\n")
    );

    let (status, _, _) = rig
        .request(
            None,
            Method::GET,
            "/containerLogs/default/web/app",
            Some(&rig.pki.metrics_reader_jwt),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Authorization runs before HTTP method filtering (upstream `InstallAuthFilter`):
    // unauthorized callers probing `HEAD /metrics` (e.g. `curl -I`) get 403, never 405.
    let (status, _, _) = rig
        .request(Some(&rig.pki.nobody_client), Method::HEAD, "/metrics", None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = rig
        .request(
            None,
            Method::HEAD,
            "/containerLogs/default/web/app",
            Some(&rig.pki.metrics_reader_jwt),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, headers, _) = rig
        .request(Some(&rig.pki.admin_client), Method::HEAD, "/metrics", None)
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(headers.get(http::header::ALLOW).unwrap(), "GET");

    rig.pki
        .bound_store
        .remove_by_name(BoundObjectKind::Pod, "monitoring", "prom-scraper-0");
    let (status, _, _) = rig
        .request(
            None,
            Method::GET,
            "/metrics/resource",
            Some(&rig.pki.metrics_reader_jwt),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "deleting bound pod must immediately revoke bound ServiceAccount JWT"
    );

    // Admin (`system:masters`) -> 200 on /healthz, 405 on wrong method, 400 on path traversal.
    let (status, _, body) = rig
        .request(Some(&rig.pki.admin_client), Method::GET, "/healthz", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"ok");

    let (status, headers, _) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::POST,
            "/containerLogs/default/web/app",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(headers.get(http::header::ALLOW).unwrap(), "GET");

    let (status, _, _) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/../etc/passwd",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Concurrent stream limit (`max_concurrent_streams: 1`): hold one follow stream open,
    // verify second concurrent stream gets 503 Service Unavailable.
    let (mut s1, _t1) = rig.connect(Some(&rig.pki.admin_client)).await;
    let resp1 = s1
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/containerLogs/default/web/app?follow=true")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let (status2, _, _) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/web/app",
            None,
        )
        .await;
    assert_eq!(status2, StatusCode::SERVICE_UNAVAILABLE);

    drop(resp1);
    drop(s1);
    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 2. /containerLogs: CRI P/F, query filters, previous, and follow across rotation
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_filters_and_follow_across_rotation_and_truncation() {
    let rig = TestRig::start(ServerLimits {
        log_poll_interval: Duration::from_millis(15),
        ..ServerLimits::default()
    })
    .await;

    let log_dir = rig.log_root.join("default_logger_abcd-0001").join("app");
    std::fs::create_dir_all(&log_dir).unwrap();
    rig.log_resolver.set(
        "default",
        "logger",
        "app",
        ContainerLogState {
            pod_uid: "abcd-0001".into(),
            current_attempt: 1,
            previous_attempt: Some(0),
            current_state: AttemptState::Running,
            previous_state: AttemptState::Terminated,
        },
    );

    // Previous instance log (0.log) + current instance log (1.log).
    std::fs::write(
        log_dir.join("0.log"),
        "2026-01-01T00:00:00Z stdout F previous-crash\n",
    )
    .unwrap();
    let current = log_dir.join("1.log");
    std::fs::write(
        &current,
        concat!(
            "2026-01-01T00:00:01.000000000Z stdout F old-line\n",
            "2026-01-01T00:00:05.000000000Z stdout P part-1-\n",
            "2026-01-01T00:00:05.100000000Z stderr F interleaved-err\n",
            "2026-01-01T00:00:05.200000000Z stdout F part-2\n",
            "plain-fallback-line\n",
            "2026-01-01T00:00:10.000000000Z stdout F newest\n",
        ),
    )
    .unwrap();

    // CRI P/F reassembly + plain fallback + timestamps.
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/logger/app?timestamps=true&insecureSkipTLSVerifyBackend=true",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    assert_eq!(
        text,
        concat!(
            "2026-01-01T00:00:01.000000000Z old-line\n",
            "2026-01-01T00:00:05.100000000Z interleaved-err\n",
            "2026-01-01T00:00:05.000000000Z part-1-part-2\n",
            "plain-fallback-line\n",
            "2026-01-01T00:00:10.000000000Z newest\n",
        )
    );

    // tailLines=2
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/logger/app?tailLines=2",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"plain-fallback-line\nnewest\n");

    // sinceTime filter
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/logger/app?sinceTime=2026-01-01T00:00:05.200000000Z",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Plain line has no timestamp so it passes; CRI lines >= 00:00:05.2 pass (newest).
    assert_eq!(&body[..], b"plain-fallback-line\nnewest\n");

    // sinceSeconds filter (future/recent line passes, 2026-01-01 lines excluded)
    {
        let sec_dir = rig.log_root.join("default_sincepod_cafe-3333").join("app");
        std::fs::create_dir_all(&sec_dir).unwrap();
        rig.log_resolver.set(
            "default",
            "sincepod",
            "app",
            ContainerLogState {
                pod_uid: "cafe-3333".into(),
                current_attempt: 0,
                previous_attempt: None,
                current_state: AttemptState::Running,
                previous_state: AttemptState::Terminated,
            },
        );
        std::fs::write(
            sec_dir.join("0.log"),
            concat!(
                "2020-01-01T00:00:00.000000000Z stdout F ancient\n",
                "2099-01-01T00:00:00.000000000Z stdout F fresh\n",
            ),
        )
        .unwrap();
        let (status, _, body) = rig
            .request(
                Some(&rig.pki.admin_client),
                Method::GET,
                "/containerLogs/default/sincepod/app?sinceSeconds=60",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"fresh\n");
    }

    // limitBytes truncates cleanly
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/logger/app?limitBytes=12",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), 12);
    assert_eq!(&body[..], b"old-line\nint");

    // previous=true selects 0.log
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/logger/app?previous=true",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"previous-crash\n");

    // EXIT CRITERION #1: Live `follow=true` surviving BOTH rename+create rotation AND truncation!
    let rot_dir = rig.log_root.join("default_rotpod_beef-2222").join("app");
    std::fs::create_dir_all(&rot_dir).unwrap();
    rig.log_resolver.set(
        "default",
        "rotpod",
        "app",
        ContainerLogState {
            pod_uid: "beef-2222".into(),
            current_attempt: 0,
            previous_attempt: None,
            current_state: AttemptState::Running,
            previous_state: AttemptState::Terminated,
        },
    );
    let active_log = rot_dir.join("0.log");
    let mut old_writer = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&active_log)
        .unwrap();
    writeln!(old_writer, "2026-01-01T00:00:01Z stdout F line-0").unwrap();
    writeln!(old_writer, "2026-01-01T00:00:02Z stdout F line-1").unwrap();
    old_writer.flush().unwrap();

    let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/containerLogs/default/rotpod/app?follow=true")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();

    async fn read_until(collected: &mut String, body: &mut hyper::body::Incoming, needle: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !collected.contains(needle) {
                let frame = body.frame().await.expect("stream ended early").unwrap();
                if let Ok(data) = frame.into_data() {
                    collected.push_str(std::str::from_utf8(&data).unwrap());
                }
            }
        })
        .await
        .expect("timed out waiting for rotated log line");
    }

    let mut collected = String::new();

    read_until(&mut collected, &mut body, "line-1\n").await;

    // Rotate: write to old fd, rename active -> rotated, write one MORE line to old fd,
    // then create brand-new 0.log (new inode!) and write lines to it.
    writeln!(
        old_writer,
        "2026-01-01T00:00:03Z stdout F line-2-pre-rename"
    )
    .unwrap();
    old_writer.flush().unwrap();
    std::fs::rename(&active_log, rot_dir.join("0.log.20260101-000003")).unwrap();
    writeln!(
        old_writer,
        "2026-01-01T00:00:04Z stdout F line-3-old-inode-tail"
    )
    .unwrap();
    old_writer.flush().unwrap();
    drop(old_writer);

    let mut new_writer = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&active_log)
        .unwrap();
    writeln!(new_writer, "2026-01-01T00:00:05Z stdout F line-4-new-inode").unwrap();
    writeln!(new_writer, "2026-01-01T00:00:06Z stdout F line-5-new-inode").unwrap();
    new_writer.flush().unwrap();

    read_until(&mut collected, &mut body, "line-5-new-inode\n").await;

    // In-place truncation (copytruncate): truncate active_log to 0 and write a shorter line.
    let trunc_writer = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&active_log)
        .unwrap();
    let mut trunc_writer = trunc_writer;
    writeln!(trunc_writer, "2026-01-01T00:00:07Z stdout F line-6-trunc").unwrap();
    trunc_writer.flush().unwrap();

    read_until(&mut collected, &mut body, "line-6-trunc\n").await;

    assert_eq!(
        collected,
        concat!(
            "line-0\n",
            "line-1\n",
            "line-2-pre-rename\n",
            "line-3-old-inode-tail\n",
            "line-4-new-inode\n",
            "line-5-new-inode\n",
            "line-6-trunc\n",
        ),
        "exact zero-loss zero-duplicate log sequence across rotation and truncation"
    );

    drop(body);
    rig.handle.shutdown().await;
}

/// Kubelet `ReadLogs` parity: a caught-up `follow=true` stream ends with EOF once the
/// followed container instance exits (restart to a newer attempt, or runtime state
/// removed on pod teardown) after draining its last bytes, while a live instance keeps
/// streaming across several state checks. `previous=true&follow=true` ends at EOF.
/// (`stern` relies on this: it prints `- pod › container` and re-tails the restarted
/// instance; `kubectl logs -f` returns instead of hanging on a dead attempt.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_follow_ends_when_followed_container_exits() {
    let rig = TestRig::start(ServerLimits {
        log_poll_interval: Duration::from_millis(15),
        ..ServerLimits::default()
    })
    .await;
    let log_dir = rig.log_root.join("default_restarter_dead-0001").join("app");
    std::fs::create_dir_all(&log_dir).unwrap();
    let state = |current_attempt, previous_attempt, current_state| ContainerLogState {
        pod_uid: "dead-0001".into(),
        current_attempt,
        previous_attempt,
        current_state,
        previous_state: AttemptState::Terminated,
    };
    rig.log_resolver.set(
        "default",
        "restarter",
        "app",
        state(0, None, AttemptState::Running),
    );
    let run0 = log_dir.join("0.log");
    std::fs::write(&run0, "2026-01-01T00:00:01Z stdout F run0-line-0\n").unwrap();

    async fn open_follow(rig: &TestRig, query: &str) -> hyper::body::Incoming {
        let (mut sender, task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let resp = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/containerLogs/default/restarter/app?{query}"))
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        drop(task);
        resp.into_body()
    }
    async fn read_until(collected: &mut String, body: &mut hyper::body::Incoming, needle: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !collected.contains(needle) {
                let frame = body.frame().await.expect("stream ended early").unwrap();
                if let Ok(data) = frame.into_data() {
                    collected.push_str(std::str::from_utf8(&data).unwrap());
                }
            }
        })
        .await
        .expect("timed out waiting for log line");
    }
    async fn read_to_eof(collected: &mut String, body: &mut hyper::body::Incoming, secs: u64) {
        tokio::time::timeout(Duration::from_secs(secs), async {
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame.unwrap().into_data() {
                    collected.push_str(std::str::from_utf8(&data).unwrap());
                }
            }
        })
        .await
        .expect("follow stream did not end after the followed container exited");
    }

    // 1. A live instance keeps streaming across >2 liveness checks (no false EOF).
    let mut body = open_follow(&rig, "follow=true").await;
    let mut collected = String::new();
    read_until(&mut collected, &mut body, "run0-line-0\n").await;
    tokio::time::sleep(Duration::from_millis(2_600)).await;
    let mut w0 = OpenOptions::new().append(true).open(&run0).unwrap();
    writeln!(w0, "2026-01-01T00:00:02Z stdout F run0-line-1").unwrap();
    w0.flush().unwrap();
    read_until(&mut collected, &mut body, "run0-line-1\n").await;

    // 2. Restart: the exiting instance flushes its last words, then attempt 1 starts.
    writeln!(w0, "2026-01-01T00:00:03Z stdout F run0-last-words").unwrap();
    w0.flush().unwrap();
    drop(w0);
    std::fs::write(
        log_dir.join("1.log"),
        "2026-01-01T00:00:04Z stdout F run1-line-0\n",
    )
    .unwrap();
    rig.log_resolver.set(
        "default",
        "restarter",
        "app",
        state(1, Some(0), AttemptState::Running),
    );
    read_to_eof(&mut collected, &mut body, 10).await;
    assert_eq!(
        collected, "run0-line-0\nrun0-line-1\nrun0-last-words\n",
        "old instance drained fully, never mixed with the new attempt, then EOF"
    );

    // 3. A new follow tails attempt 1 and ends once the runtime state is removed.
    let mut body = open_follow(&rig, "follow=true").await;
    let mut collected = String::new();
    read_until(&mut collected, &mut body, "run1-line-0\n").await;
    assert!(rig.log_resolver.remove("default", "restarter", "app"));
    read_to_eof(&mut collected, &mut body, 10).await;
    assert_eq!(collected, "run1-line-0\n");

    // 4. `previous=true&follow=true` returns the terminated instance and ends at EOF.
    rig.log_resolver.set(
        "default",
        "restarter",
        "app",
        state(1, Some(0), AttemptState::Running),
    );
    let mut body = open_follow(&rig, "previous=true&follow=true").await;
    let mut collected = String::new();
    read_to_eof(&mut collected, &mut body, 5).await;
    assert_eq!(collected, "run0-line-0\nrun0-line-1\nrun0-last-words\n");

    // 5. P2-1: `previous=true&follow=true&tailLines=1` includes a trailing partial record.
    std::fs::write(&run0, b"first\nlast").unwrap();
    let mut body = open_follow(&rig, "previous=true&follow=true&tailLines=1").await;
    let mut collected = String::new();
    read_to_eof(&mut collected, &mut body, 5).await;
    assert_eq!(collected, "last\n");

    rig.handle.shutdown().await;
}

/// P1-1: `follow=true` on a Job/Pod whose container terminates without restarting while
/// its log file remains readable drains every byte (both when transitioning from
/// `Running` -> `Terminated` mid-follow and when opened after termination) and ends
/// cleanly with EOF instead of hanging.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_follow_ends_cleanly_when_completed_job_terminates() {
    let rig = TestRig::start(ServerLimits {
        log_poll_interval: Duration::from_millis(15),
        ..ServerLimits::default()
    })
    .await;

    let log_dir = rig
        .log_root
        .join("default_batch-job_0001-beef")
        .join("worker");
    std::fs::create_dir_all(&log_dir).unwrap();
    let log_path = log_dir.join("0.log");
    std::fs::write(&log_path, "2026-01-01T00:00:01Z stdout F job-started\n").unwrap();
    rig.log_resolver.set(
        "default",
        "batch-job",
        "worker",
        ContainerLogState {
            pod_uid: "0001-beef".into(),
            current_attempt: 0,
            previous_attempt: None,
            current_state: AttemptState::Running,
            previous_state: AttemptState::Terminated,
        },
    );

    let open_job_follow = |query: &str| {
        let uri = format!("/containerLogs/default/batch-job/worker?{query}");
        async {
            let (mut sender, task) = rig.connect(Some(&rig.pki.admin_client)).await;
            let resp = sender
                .send_request(
                    Request::builder()
                        .method(Method::GET)
                        .uri(uri)
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            drop(task);
            resp.into_body()
        }
    };

    // Case A: Follow starts while Running, container writes final lines (including a
    // trailing CRI partial) and terminates while `0.log` remains readable on disk.
    let mut body = open_job_follow("follow=true").await;
    let mut collected = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !collected.contains("job-started\n") {
            let frame = body.frame().await.expect("stream ended early").unwrap();
            if let Ok(data) = frame.into_data() {
                collected.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("timed out waiting for initial Job log line");

    {
        let mut w = OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(w, "2026-01-01T00:00:02Z stdout F job-step-2").unwrap();
        writeln!(w, "2026-01-01T00:00:03Z stdout P job-final-partial").unwrap();
        w.flush().unwrap();
    }
    rig.log_resolver.set(
        "default",
        "batch-job",
        "worker",
        ContainerLogState {
            pod_uid: "0001-beef".into(),
            current_attempt: 0,
            previous_attempt: None,
            current_state: AttemptState::Terminated,
            previous_state: AttemptState::Terminated,
        },
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                collected.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("follow stream hung on completed Job whose log file remained readable");
    assert_eq!(
        collected, "job-started\njob-step-2\njob-final-partial",
        "every byte including trailing partial (as written: upstream adds no newline) must drain before clean EOF"
    );

    // Case B: Opening `follow=true` AFTER the Job has already terminated drains every
    // byte and ends immediately with EOF (and respects `tailLines=1` on trailing partial).
    let mut body = open_job_follow("follow=true").await;
    let mut after = String::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                after.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("follow=true on already-terminated Job did not end immediately with EOF");
    assert_eq!(after, "job-started\njob-step-2\njob-final-partial");

    let mut body = open_job_follow("follow=true&tailLines=1").await;
    let mut tail = String::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                tail.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("follow=true&tailLines=1 on terminated Job did not end with EOF");
    assert_eq!(tail, "job-final-partial");

    rig.handle.shutdown().await;
}

/// What a [`ProbeActionBackend`] probe reports after it mutated the log directory.
#[derive(Clone, Copy)]
enum ProbeReport {
    /// The same attempt (`0.log`) is reported `Terminated`.
    SameAttemptTerminated,
    /// Plain filesystem discovery (picks the highest `<attempt>.log`, e.g. a new `1.log`).
    Discovered,
}

type ProbeAction = Box<dyn Fn(&Path) -> std::io::Result<()> + Send + Sync>;

/// Filesystem-discovery backend whose first *armed* `log_status` probe runs `action` on the
/// followed `0.log` path before answering.
///
/// The stream driver only probes after `poll_batch` returned `wait_for_more` (caught up at
/// EOF on the open inode), so the action lands deterministically in the window between the
/// follower's last EOF check and the report that its container instance ended.
struct ProbeActionBackend {
    log_root: PathBuf,
    armed: AtomicBool,
    fired: AtomicBool,
    action: ProbeAction,
    report: ProbeReport,
}

impl StreamingBackend for ProbeActionBackend {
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
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        locate_cri_log_confined(&self.log_root, target, previous, None)
    }
    fn log_status(&self, target: &ContainerRef) -> Result<ContainerLogStatus, BackendError> {
        let current = self.log_target(target, false)?;
        if !self.armed.load(Ordering::SeqCst) {
            return Ok(ContainerLogStatus::Active(current));
        }
        if !self.fired.swap(true, Ordering::SeqCst) {
            // The follower is caught up at EOF on the old inode right now.
            (self.action)(&current.full_path())?;
        }
        Ok(ContainerLogStatus::Active(match self.report {
            ProbeReport::SameAttemptTerminated => {
                current.with_attempt_state(AttemptState::Terminated)
            }
            ProbeReport::Discovered => self.log_target(target, false)?,
        }))
    }
}

/// Follow `default/<pod>/worker` (`0.log` seeded with `initial`) over real mTLS HTTP, wait
/// for `first_line`, arm the probe and return the complete body once the stream ends.
async fn follow_through_probe(
    pod: &str,
    initial: &str,
    first_line: &str,
    report: ProbeReport,
    action: ProbeAction,
) -> String {
    let dir = tempfile::tempdir().unwrap();
    let log_root = dir.path().join("pods");
    let ctr_dir = log_root
        .join(format!("default_{pod}_0002-beef"))
        .join("worker");
    std::fs::create_dir_all(&ctr_dir).unwrap();
    std::fs::write(ctr_dir.join("0.log"), initial).unwrap();

    let pki = TestPki::new();
    let backend = Arc::new(ProbeActionBackend {
        log_root: log_root.clone(),
        armed: AtomicBool::new(false),
        fired: AtomicBool::new(false),
        action,
        report,
    });
    let server = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend.clone(),
    )
    .unwrap()
    .with_limits(ServerLimits {
        log_poll_interval: Duration::from_millis(15),
        ..ServerLimits::default()
    });
    let handle = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();

    let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
    let tls = pki
        .tls_connector(Some(&pki.admin_client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    let _conn_task = tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/containerLogs/default/{pod}/worker?follow=true"))
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();

    let mut collected = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !collected.contains(first_line) {
            let frame = body.frame().await.expect("stream ended early").unwrap();
            if let Ok(data) = frame.into_data() {
                collected.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("timed out waiting for the initial log line");

    // Arm the probe: the next liveness check mutates the log directory and reports that
    // the followed instance ended.
    backend.armed.store(true, Ordering::SeqCst);

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                collected.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("follow stream hung after the followed instance ended");
    assert!(
        backend.fired.load(Ordering::SeqCst),
        "liveness probe never ran its action"
    );

    handle.shutdown().await;
    collected
}

/// Rotate `0.log` away, flush one trailing line to the old inode and write the container's
/// last line to a replacement `0.log`.
fn rotate_with_final_line(log_path: &Path, last_line: &str) -> std::io::Result<()> {
    let rotated = log_path.with_file_name("0.log.20260101-000002");
    std::fs::rename(log_path, &rotated)?;
    let mut old = OpenOptions::new().append(true).open(&rotated)?;
    old.write_all(b"2026-01-01T00:00:02Z stdout F tail-on-old-inode\n")?;
    old.flush()?;
    std::fs::write(
        log_path,
        format!("2026-01-01T00:00:03Z stdout F {last_line}\n"),
    )
}

/// R3 P1-2: a final CRI rotation that lands between the follower's caught-up EOF poll and
/// the liveness probe reporting the *same* attempt `Terminated` must not lose the lines in
/// the replacement `0.log`: `/containerLogs?follow=true` drains the old inode's tail, then
/// the rotated replacement, and only then ends cleanly with EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_follow_drains_final_rotation_on_same_attempt_termination() {
    let collected = Box::pin(follow_through_probe(
        "rot-job",
        "2026-01-01T00:00:01Z stdout F before-final-rot\n",
        "before-final-rot\n",
        ProbeReport::SameAttemptTerminated,
        Box::new(|log_path| rotate_with_final_line(log_path, "final-line-after-rotate")),
    ))
    .await;
    assert_eq!(
        collected, "before-final-rot\ntail-on-old-inode\nfinal-line-after-rotate\n",
        "old-inode tail and rotated replacement 0.log must both be delivered before EOF"
    );
}

/// R4 P0-1: the same final rotation, but the container then *restarts*: the probe finds a
/// newer attempt (`1.log`) instead of a `Terminated` attempt 0. The superseded follower
/// must still run the final confined drain of its own `0.log` (old inode tail, then the
/// replacement's last line, exactly once) and must never read the new attempt's `1.log`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_follow_drains_final_rotation_when_superseded_by_restart() {
    let collected = Box::pin(follow_through_probe(
        "rot-restart",
        "2026-01-01T00:00:01Z stdout F before-final-rot\n",
        "before-final-rot\n",
        ProbeReport::Discovered,
        Box::new(|log_path| {
            rotate_with_final_line(log_path, "old-attempt-last-line")?;
            std::fs::write(
                log_path.with_file_name("1.log"),
                "2026-01-01T00:00:04Z stdout F new-attempt-line-0\n\
                 2026-01-01T00:00:05Z stdout F new-attempt-line-1\n",
            )
        }),
    ))
    .await;
    assert_eq!(
        collected, "before-final-rot\ntail-on-old-inode\nold-attempt-last-line\n",
        "the superseded attempt's rotated last line must be delivered exactly once, with no \
         line of the newer attempt's 1.log"
    );
}

/// R5 P0-2: two completed rotations in the window before the followed attempt is
/// superseded. The follower is caught up on `A`; attempt 0 rotates `A` -> `B` -> `C` the way
/// kubelet's container log manager does (rename to `0.log.<timestamp>`, the previous
/// rotated file compressed to `.gz` and removed), then attempt 1 starts. `B` is still on
/// disk under its timestamp name, so the stream must be `A`'s tail, `B`, `C`, exactly once
/// and in rotation order, with no line of `1.log` (reading only the open inode and the
/// current `0.log` skipped every line unique to `B`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_follow_delivers_every_generation_after_two_rotations_and_a_restart() {
    let collected = Box::pin(follow_through_probe(
        "rot-twice",
        "2026-01-01T00:00:01Z stdout F a-first\n",
        "a-first\n",
        ProbeReport::Discovered,
        Box::new(|log_path| {
            // Rotation 1: A -> 0.log.<t1> (one more line lands in it), B = 0.log.
            let a_rotated = log_path.with_file_name("0.log.20260101-000002");
            std::fs::rename(log_path, &a_rotated)?;
            OpenOptions::new()
                .append(true)
                .open(&a_rotated)?
                .write_all(b"2026-01-01T00:00:02Z stdout F a-tail\n")?;
            std::fs::write(log_path, "2026-01-01T00:00:03Z stdout F b-only-line\n")?;
            // Rotation 2: A compressed (`.gz` written, plain file removed), B ->
            // 0.log.<t2>, C = 0.log.
            std::fs::write(
                log_path.with_file_name("0.log.20260101-000002.gz"),
                b"\x1f\x8b",
            )?;
            std::fs::remove_file(&a_rotated)?;
            std::fs::rename(log_path, log_path.with_file_name("0.log.20260101-000003"))?;
            std::fs::write(log_path, "2026-01-01T00:00:04Z stdout F c-last-line\n")?;
            // The container restarts: attempt 1.
            std::fs::write(
                log_path.with_file_name("1.log"),
                "2026-01-01T00:00:05Z stdout F new-attempt-line\n",
            )
        }),
    ))
    .await;
    assert_eq!(
        collected, "a-first\na-tail\nb-only-line\nc-last-line\n",
        "every retained generation of the superseded attempt, once and in rotation order"
    );
}

/// R4 P0-2: copytruncate at termination. The follower consumed `A`; in the probe window the
/// same inode is truncated and rewritten with `B` (same byte length as `A`) followed by
/// `C`, then the same attempt is reported `Terminated`. The stream must be `A, B, C` exactly
/// once and in order (not `A, C, B, C`: the final drain keeps the pre-read divergence
/// check, so it rewinds before reading from the stale offset).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_follow_final_drain_survives_copytruncate_at_termination() {
    const A: &str = "2026-01-01T00:00:01Z stdout F AAAA-1111\n";
    const B: &str = "2026-01-01T00:00:02Z stdout F BBBB-2222\n";
    const C: &str = "2026-01-01T00:00:03Z stdout F CCCC-3333\n";
    assert_eq!(A.len(), B.len());
    for report in [ProbeReport::SameAttemptTerminated, ProbeReport::Discovered] {
        let superseded = matches!(report, ProbeReport::Discovered);
        let collected = Box::pin(follow_through_probe(
            "ct-job",
            A,
            "AAAA-1111\n",
            report,
            Box::new(move |log_path| {
                use std::os::unix::fs::MetadataExt;
                let ino = std::fs::metadata(log_path)?.ino();
                let mut f = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(log_path)?;
                f.write_all(B.as_bytes())?;
                f.write_all(C.as_bytes())?;
                f.flush()?;
                assert_eq!(std::fs::metadata(log_path)?.ino(), ino, "must be in place");
                if superseded {
                    std::fs::write(
                        log_path.with_file_name("1.log"),
                        "2026-01-01T00:00:04Z stdout F new-attempt-line\n",
                    )?;
                }
                Ok(())
            }),
        ))
        .await;
        assert_eq!(
            collected, "AAAA-1111\nBBBB-2222\nCCCC-3333\n",
            "superseded={superseded}: A, then the rewritten B and C exactly once, in order"
        );
    }
}

/// P1-2: Under filesystem-only discovery (`locate_cri_log_confined(..., None)`), a slow
/// log rotation where `0.log` is renamed away and NOT reopened until AFTER 2+ liveness
/// check intervals (`CONTAINER_STATE_CHECK_PERIOD`) must keep the follow stream open and
/// deliver every line written to the reopened `0.log` — while actual pod/container
/// directory removal still ends the stream cleanly with EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_follow_survives_slow_log_rotation_under_fs_discovery() {
    struct FsDiscoveryBackend {
        log_root: PathBuf,
    }
    impl StreamingBackend for FsDiscoveryBackend {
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
            target: &ContainerRef,
            previous: bool,
        ) -> Result<ConfinedLogTarget, BackendError> {
            locate_cri_log_confined(&self.log_root, target, previous, None)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let log_root = dir.path().join("pods");
    let pod_dir = log_root.join("default_slowrot_cafe-0001");
    let ctr_dir = pod_dir.join("app");
    std::fs::create_dir_all(&ctr_dir).unwrap();
    let log_path = ctr_dir.join("0.log");
    std::fs::write(&log_path, "2026-01-01T00:00:01Z stdout F before-rotate\n").unwrap();

    let pki = TestPki::new();
    let backend = Arc::new(FsDiscoveryBackend {
        log_root: log_root.clone(),
    });
    let server = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap()
    .with_limits(ServerLimits {
        log_poll_interval: Duration::from_millis(20),
        ..ServerLimits::default()
    });
    let handle = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();

    let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
    let tls = pki
        .tls_connector(Some(&pki.admin_client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    let _conn_task = tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/containerLogs/default/slowrot/app?follow=true")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();

    let mut collected = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !collected.contains("before-rotate\n") {
            let frame = body.frame().await.expect("stream ended early").unwrap();
            if let Ok(data) = frame.into_data() {
                collected.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("timed out waiting for pre-rotation line");

    // Rename `0.log` away so NO numeric `<n>.log` file exists in `ctr_dir`, and wait
    // across >2 full `CONTAINER_STATE_CHECK_PERIOD` intervals (2.6s) before reopening!
    let rotated = ctr_dir.join("0.log.20260101-000002");
    std::fs::rename(&log_path, &rotated).unwrap();
    tokio::time::sleep(Duration::from_millis(2_600)).await;

    // Reopen `0.log` and write new lines; the follow stream MUST still be alive and emit them.
    std::fs::write(
        &log_path,
        concat!(
            "2026-01-01T00:00:05Z stdout F after-slow-rotate-1\n",
            "2026-01-01T00:00:06Z stdout F after-slow-rotate-2\n",
        ),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !collected.contains("after-slow-rotate-2\n") {
            let frame = body
                .frame()
                .await
                .expect("slow log rotation prematurely ended the follow stream!")
                .unwrap();
            if let Ok(data) = frame.into_data() {
                collected.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("timed out waiting for post-slow-rotation lines");
    assert_eq!(
        collected,
        "before-rotate\nafter-slow-rotate-1\nafter-slow-rotate-2\n"
    );

    // Removing the actual pod directory still ends the follow stream cleanly with EOF.
    std::fs::remove_dir_all(&pod_dir).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                collected.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("follow stream did not end after pod log directory removal");

    handle.shutdown().await;
}

/// A backend that, like a kubelet, knows from the container's status which restart
/// attempt is current (`attempt`), and resolves its log with
/// [`locate_cri_log_at_least`]. `after_first_resolve` runs once, right after the first
/// resolution: whatever happens to the container between "which attempt?" and the open.
struct AttemptBoundBackend {
    log_root: PathBuf,
    attempt: AtomicU64,
    resolves: AtomicUsize,
    after_first_resolve: Box<dyn Fn(&AttemptBoundBackend) + Send + Sync>,
}

impl StreamingBackend for AttemptBoundBackend {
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
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        let attempt = self.attempt.load(Ordering::SeqCst);
        let resolved = locate_cri_log_at_least(&self.log_root, target, previous, attempt);
        if self.resolves.fetch_add(1, Ordering::SeqCst) == 0 {
            (self.after_first_resolve)(self);
        }
        resolved
    }
}

/// R6 finding 6: a log request is bound to the container attempt that is current, not
/// to whichever `<n>.log` happens to be the newest on disk when it arrives.
///
/// Over real mTLS HTTP, with a backend that knows the current attempt:
/// * **start during a rotation** — the current attempt's `1.log` was just renamed away
///   and the runtime has not reopened it; `0.log` (the previous attempt) is the newest
///   numeric file. The request waits for `1.log` and serves it.
/// * **start during a restart** — attempt 2 is current but has not created `2.log`;
///   a follow waits for it and streams attempt 2.
/// * **restart between "which attempt?" and the open** — the attempt named first is
///   already replaced when its file is opened; the stream starts on the new one.
/// * **the file never appears** — `404` after the bounded wait, never another
///   attempt's log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_logs_start_is_bound_to_the_current_attempt() {
    fn line(text: &str) -> String {
        format!("2026-01-01T00:00:01Z stdout F {text}\n")
    }
    async fn start(pki: &TestPki, backend: Arc<AttemptBoundBackend>) -> ServerHandle {
        KubeletServer::new(
            NODE_NAME,
            pki.tls_material(),
            pki.authenticator(),
            test_authorizer(),
            backend,
        )
        .unwrap()
        .with_limits(ServerLimits {
            log_poll_interval: Duration::from_millis(15),
            ..ServerLimits::default()
        })
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap()
    }
    async fn get(
        pki: &TestPki,
        addr: SocketAddr,
        uri: &str,
    ) -> (StatusCode, hyper::body::Incoming) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = pki
            .tls_connector(Some(&pki.admin_client))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        (resp.status(), resp.into_body())
    }
    async fn read_until(body: &mut hyper::body::Incoming, out: &mut String, needle: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !out.contains(needle) {
                let frame = body.frame().await.expect("stream ended early").unwrap();
                if let Ok(data) = frame.into_data() {
                    out.push_str(std::str::from_utf8(&data).unwrap());
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {needle:?}; got {out:?}"));
    }
    fn fixture(pod: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().join("pods");
        let ctr_dir = log_root
            .join(format!("default_{pod}_0006-f00d"))
            .join("app");
        std::fs::create_dir_all(&ctr_dir).unwrap();
        (dir, log_root, ctr_dir)
    }
    fn backend(
        log_root: &Path,
        attempt: u64,
        after_first_resolve: Box<dyn Fn(&AttemptBoundBackend) + Send + Sync>,
    ) -> Arc<AttemptBoundBackend> {
        Arc::new(AttemptBoundBackend {
            log_root: log_root.to_path_buf(),
            attempt: AtomicU64::new(attempt),
            resolves: AtomicUsize::new(0),
            after_first_resolve,
        })
    }
    let pki = Arc::new(TestPki::new());
    // A rotated generation named as `rustkube-rt` names it.
    let rotated_1 = format!(
        "1.log.{}",
        rk_crilog::RotationStamp::from_unix(1_767_225_601, 7)
    );

    // Start during a rotation of the current attempt.
    {
        let (_dir, log_root, ctr_dir) = fixture("rotating");
        std::fs::write(ctr_dir.join("0.log"), line("attempt0-must-not-be-served")).unwrap();
        std::fs::write(ctr_dir.join(&rotated_1), line("attempt1-rotated")).unwrap();
        let handle = start(&pki, backend(&log_root, 1, Box::new(|_| {}))).await;
        let addr = handle.local_addr();
        let pending = {
            let pki = Arc::clone(&pki);
            tokio::spawn(async move {
                let (status, body) = get(&pki, addr, "/containerLogs/default/rotating/app").await;
                (status, body.collect().await.unwrap().to_bytes())
            })
        };
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            !pending.is_finished(),
            "the request must wait for the current attempt's log file"
        );
        std::fs::write(ctr_dir.join("1.log"), line("attempt1-reopened")).unwrap();
        let (status, body) = pending.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "attempt1-reopened\n", "during a rotation");
        handle.shutdown().await;
    }

    // Start during a container restart: the new attempt has no log file yet.
    {
        let (_dir, log_root, ctr_dir) = fixture("restarting");
        std::fs::write(ctr_dir.join("0.log"), line("attempt0-must-not-be-served")).unwrap();
        std::fs::write(ctr_dir.join("1.log"), line("attempt1-must-not-be-served")).unwrap();
        let handle = start(&pki, backend(&log_root, 2, Box::new(|_| {}))).await;
        let addr = handle.local_addr();
        let pending = {
            let pki = Arc::clone(&pki);
            tokio::spawn(async move {
                get(
                    &pki,
                    addr,
                    "/containerLogs/default/restarting/app?follow=true",
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            !pending.is_finished(),
            "a follow must wait for the restarted attempt's log file"
        );
        std::fs::write(ctr_dir.join("2.log"), line("attempt2-first")).unwrap();
        let (status, mut body) = pending.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        let mut out = String::new();
        read_until(&mut body, &mut out, "attempt2-first\n").await;
        let mut log2 = OpenOptions::new()
            .append(true)
            .open(ctr_dir.join("2.log"))
            .unwrap();
        log2.write_all(line("attempt2-second").as_bytes()).unwrap();
        read_until(&mut body, &mut out, "attempt2-second\n").await;
        assert_eq!(out, "attempt2-first\nattempt2-second\n", "during a restart");
        // `previous` is the attempt before the current one, whether or not the
        // current one has a file.
        let (status, body) = get(
            &pki,
            addr,
            "/containerLogs/default/restarting/app?previous=true",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body.collect().await.unwrap().to_bytes(),
            "attempt1-must-not-be-served\n"
        );
        handle.shutdown().await;
    }

    // The container restarts between the resolution and the open.
    {
        let (_dir, log_root, ctr_dir) = fixture("raced");
        std::fs::write(ctr_dir.join("1.log"), line("attempt1-already-replaced")).unwrap();
        let next = ctr_dir.join("2.log");
        let restart = Box::new(move |b: &AttemptBoundBackend| {
            std::fs::write(&next, line("attempt2-current")).unwrap();
            b.attempt.store(2, Ordering::SeqCst);
        });
        let handle = start(&pki, backend(&log_root, 1, restart)).await;
        let (status, body) = get(
            &pki,
            handle.local_addr(),
            "/containerLogs/default/raced/app",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body.collect().await.unwrap().to_bytes(),
            "attempt2-current\n",
            "a stream must not begin on an attempt that was already replaced"
        );
        handle.shutdown().await;
    }

    // The current attempt's file never appears: not found, never another attempt's log.
    {
        let (_dir, log_root, ctr_dir) = fixture("stuck");
        std::fs::write(ctr_dir.join("0.log"), line("attempt0-must-not-be-served")).unwrap();
        std::fs::write(ctr_dir.join(&rotated_1), line("attempt1-rotated")).unwrap();
        let handle = start(&pki, backend(&log_root, 1, Box::new(|_| {}))).await;
        let started = std::time::Instant::now();
        let (status, body) = get(
            &pki,
            handle.local_addr(),
            "/containerLogs/default/stuck/app",
        )
        .await;
        let text = String::from_utf8(body.collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
        assert!(!text.contains("attempt0"), "{text}");
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(500) && waited < Duration::from_secs(10),
            "the wait for the attempt's file must be bounded, took {waited:?}"
        );
        handle.shutdown().await;
    }
}

// -----------------------------------------------------------------------------
// 3. /exec & /attach: WebSocket v5 + SPDY/3.1, real SCM_RIGHTS, PTY resize,
//    NonZeroExitCode Status on channel 3, and v5 CLOSE half-close
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_and_attach_ws_v5_and_spdy_with_pty_resize_and_exit_code() {
    let rig = TestRig::start(ServerLimits::default()).await;

    // 3a. WebSocket v5 + real PTY + channel 4 TIOCSWINSZ resize + NonZeroExitCode(42) on ch 3.
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/exec/default/web/app?command=pty-resize&command=132&command=48&command=42&input=1&output=1&tty=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io, v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp: Response<hyper::body::Incoming> = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "v5.channel.k8s.io"
        );
        let upgraded = hyper::upgrade::on(resp).await.unwrap();
        let io = TokioIo::new(upgraded);

        let (wire_set, mut app_set) = ChannelSet::pair(32);
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let pump = tokio::spawn(serve_exec(
            io,
            Role::Client,
            codec,
            wire_set,
            None,
            1024 * 1024,
        ));

        // Send terminal resize {"Width":132,"Height":48} on channel 4.
        app_set
            .tx
            .send(ChannelMsg::Resize(TerminalSize {
                width: 132,
                height: 48,
            }))
            .await
            .unwrap();

        let mut stdout = Vec::new();
        let mut status_payload = None;
        while let Some(msg) = app_set.rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                ChannelMsg::Status(s) => status_payload = Some(s),
                _ => {}
            }
        }
        drop(app_set.tx);
        pump.await.unwrap().unwrap();

        let out_str = String::from_utf8_lossy(&stdout);
        assert!(
            out_str.contains("SIZE=132x48"),
            "expected PTY TIOCSWINSZ resize output, got {out_str:?}"
        );
        let outcome = status::parse_for(StreamProtocol::V5, &status_payload.unwrap()).unwrap();
        assert_eq!(outcome, status::Outcome::ExitCode(42));
    }

    // 3b. WebSocket v5 + Pipes + KEP-4006 [255, 0] CLOSE half-close delivering EOF to stdin.
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/exec/default/web/app?command=pipes&command=0&input=1&output=1&error=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = hyper::upgrade::on(resp).await.unwrap();
        let io = TokioIo::new(upgraded);

        let (wire_set, mut app_set) = ChannelSet::pair(32);
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let pump = tokio::spawn(serve_exec(
            io,
            Role::Client,
            codec,
            wire_set,
            None,
            1024 * 1024,
        ));

        app_set
            .tx
            .send(ChannelMsg::Data(
                Channel::Stdin,
                Bytes::from_static(b"hello half-close"),
            ))
            .await
            .unwrap();
        // Half-close stdin via v5 [255, 0] CLOSE so the helper's read_to_end completes!
        app_set
            .tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut status_payload = None;
        while let Some(msg) = app_set.rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                ChannelMsg::Data(Channel::Stderr, d) => stderr.extend_from_slice(&d),
                ChannelMsg::Status(s) => status_payload = Some(s),
                _ => {}
            }
        }
        drop(app_set.tx);
        pump.await.unwrap().unwrap();

        assert_eq!(stdout, b"OUT:HELLO HALF-CLOSE");
        assert_eq!(stderr, b"ERR:diag\n");
        assert_eq!(
            status::parse_for(StreamProtocol::V5, &status_payload.unwrap()).unwrap(),
            status::Outcome::Success
        );
    }

    // 3c. SPDY/3.1 fallback (`Upgrade: SPDY/3.1`, `v4.channel.k8s.io`) + PTY resize + NonZeroExitCode(7).
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/exec/default/web/app?command=pty-resize&command=90&command=30&command=7&input=1&output=1&tty=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "SPDY/3.1")
            .header("X-Stream-Protocol-Version", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("x-stream-protocol-version").unwrap(),
            "v4.channel.k8s.io"
        );
        let upgraded = hyper::upgrade::on(resp).await.unwrap();
        let (session, conn) = Session::new(
            TokioIo::new(upgraded),
            Role::Client,
            SessionConfig::default(),
        );
        let conn_task = tokio::spawn(conn);

        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: true,
        };
        let streams = ExecStreams::open(&session, opts, StreamProtocol::V4)
            .await
            .unwrap();
        let (wire_set, mut app_set) = ChannelSet::pair(32);
        let client_pump = tokio::spawn(streams.run_client(wire_set));

        app_set
            .tx
            .send(ChannelMsg::Resize(TerminalSize {
                width: 90,
                height: 30,
            }))
            .await
            .unwrap();

        let mut stdout = Vec::new();
        let mut status_payload = None;
        while let Some(msg) = app_set.rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                ChannelMsg::Status(s) => status_payload = Some(s),
                _ => {}
            }
        }
        drop(app_set.tx);
        client_pump.await.unwrap().unwrap();
        session.close();
        let _ = conn_task.await;

        assert!(
            String::from_utf8_lossy(&stdout).contains("SIZE=90x30"),
            "SPDY PTY resize failed: {:?}",
            String::from_utf8_lossy(&stdout)
        );
        assert_eq!(
            status::parse_for(StreamProtocol::V4, &status_payload.unwrap()).unwrap(),
            status::Outcome::ExitCode(7)
        );
    }

    // 3d. `/attach` over WebSocket v5 (no command required).
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/attach/default/web/app?output=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = hyper::upgrade::on(resp).await.unwrap();

        let (wire_set, mut app_set) = ChannelSet::pair(32);
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let pump = tokio::spawn(serve_exec(
            TokioIo::new(upgraded),
            Role::Client,
            codec,
            wire_set,
            None,
            1024 * 1024,
        ));
        let mut stdout = Vec::new();
        let mut status_payload = None;
        while let Some(msg) = app_set.rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                ChannelMsg::Status(s) => status_payload = Some(s),
                _ => {}
            }
        }
        drop(app_set.tx);
        pump.await.unwrap().unwrap();
        assert_eq!(stdout, b"attached-banner\n");
        assert_eq!(
            status::parse_for(StreamProtocol::V5, &status_payload.unwrap()).unwrap(),
            status::Outcome::Success
        );
    }

    // 3e. Missing container returns 404 before upgrading.
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/exec/default/web/missing?command=sh&output=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 4. /portForward: WebSocket v5/v4 + SPDY/3.1 + WS-SPDY tunnel via SCM_RIGHTS
// -----------------------------------------------------------------------------

async fn spawn_echo_server(prefix: &'static [u8]) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = sock.read_to_end(&mut buf).await;
                let mut reply = prefix.to_vec();
                reply.extend_from_slice(&buf);
                let _ = sock.write_all(&reply).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, handle)
}

async fn find_unused_port() -> u16 {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    listener.local_addr().unwrap().port()
}

async fn spawn_line_echo_server(prefix: &'static [u8]) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 256];
                while let Ok(n) = sock.read(&mut tmp).await {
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
                let _ = sock.write_all(&reply).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_ws_v5_v4_and_spdy_with_multiport_and_refused() {
    let rig = TestRig::start(ServerLimits::default()).await;
    let (p1, t1) = spawn_echo_server(b"P1:").await;
    let (p2, t2) = spawn_echo_server(b"P2:").await;
    let (lp1, lt1) = spawn_line_echo_server(b"P1:").await;
    let (lp2, lt2) = spawn_line_echo_server(b"P2:").await;
    let closed_port = find_unused_port().await;

    // 4a. WebSocket v4.channel.k8s.io concurrent multi-port (v5 is rejected per upstream CRI
    // websocket.go:100, so offering "v5, v4" negotiates v4).
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={lp1}&port={lp2}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header(
                "Sec-WebSocket-Protocol",
                "v5.channel.k8s.io, v4.channel.k8s.io",
            )
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "v4.channel.k8s.io"
        );
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());

        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let mut pf = PortForwardCodec::new(Role::Client, vec![lp1, lp2]).unwrap();
        let mut wbuf = BytesMut::new();
        pf.encode_data(0, b"alpha\n", &mut ws, &mut wbuf).unwrap();
        pf.encode_data(1, b"beta\n", &mut ws, &mut wbuf).unwrap();
        io.write_all(&wbuf).await.unwrap();
        io.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        let mut got0 = Vec::new();
        let mut got1 = Vec::new();
        loop {
            if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                match msg {
                    Message::Binary(payload) => {
                        if let Some(PortForwardMsg::Data { index, payload }) =
                            pf.decode(payload).unwrap()
                        {
                            if index == 0 {
                                got0.extend_from_slice(&payload);
                            } else if index == 1 {
                                got1.extend_from_slice(&payload);
                            }
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                break;
            }
        }
        assert_eq!(got0, b"P1:alpha");
        assert_eq!(got1, b"P2:beta");
    }

    // 4a-bis. Empty subprotocol and v4.base64.channel.k8s.io are accepted; v5 alone is 400;
    // disjoint SPDY protocol offer is 403 with X-Accepted-Stream-Protocol-Versions.
    {
        // Empty subprotocol: 101 with NO Sec-WebSocket-Protocol echoed.
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={lp1}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert!(resp.headers().get("sec-websocket-protocol").is_none());
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let mut pf = PortForwardCodec::new(Role::Client, vec![lp1]).unwrap();
        let mut wbuf = BytesMut::new();
        pf.encode_data(0, b"empty-proto\n", &mut ws, &mut wbuf)
            .unwrap();
        io.write_all(&wbuf).await.unwrap();
        io.flush().await.unwrap();
        let mut rbuf = BytesMut::new();
        let mut got = Vec::new();
        loop {
            if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                match msg {
                    Message::Binary(payload) => {
                        if let Some(PortForwardMsg::Data { index: 0, payload }) =
                            pf.decode(payload).unwrap()
                        {
                            got.extend_from_slice(&payload);
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                break;
            }
        }
        assert_eq!(got, b"P1:empty-proto");

        // v4.base64.channel.k8s.io: text frames with ASCII channel digit + base64 payload.
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={lp1}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v4.base64.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "v4.base64.channel.k8s.io"
        );
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let mut pf = PortForwardCodec::new(Role::Client, vec![lp1]).unwrap();
        let mut wbuf = BytesMut::new();
        // base64("base64-hi\n") == "YmFzZTY0LWhpCg=="
        ws.encode(
            &Message::Text(Bytes::from_static(b"0YmFzZTY0LWhpCg==")),
            &mut wbuf,
        );
        io.write_all(&wbuf).await.unwrap();
        io.flush().await.unwrap();
        let mut rbuf = BytesMut::new();
        let mut got = Vec::new();
        let decode_b64 = |input: &[u8]| -> Vec<u8> {
            let val = |b: u8| -> Option<u8> {
                match b {
                    b'A'..=b'Z' => Some(b - b'A'),
                    b'a'..=b'z' => Some(b - b'a' + 26),
                    b'0'..=b'9' => Some(b - b'0' + 52),
                    b'+' => Some(62),
                    b'/' => Some(63),
                    _ => None,
                }
            };
            let mut out = Vec::new();
            for chunk in input.chunks_exact(4) {
                let a = u32::from(val(chunk[0]).unwrap());
                let b = u32::from(val(chunk[1]).unwrap());
                out.push(((a << 2) | (b >> 4)) as u8);
                if chunk[2] != b'=' {
                    let c = u32::from(val(chunk[2]).unwrap());
                    out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
                    if chunk[3] != b'=' {
                        let d = u32::from(val(chunk[3]).unwrap());
                        out.push((((c & 0x03) << 6) | d) as u8);
                    }
                }
            }
            out
        };
        loop {
            if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                match msg {
                    Message::Text(payload) => {
                        let (&ch_c, rest) = payload.split_first().unwrap();
                        let decoded = decode_b64(rest);
                        let mut raw = vec![ch_c - b'0'];
                        raw.extend_from_slice(&decoded);
                        if let Some(PortForwardMsg::Data { index: 0, payload }) =
                            pf.decode(Bytes::from(raw)).unwrap()
                        {
                            got.extend_from_slice(&payload);
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                break;
            }
        }
        assert_eq!(got, b"P1:base64-hi");

        // Disjoint SPDY protocol offer -> 403 + X-Accepted-Stream-Protocol-Versions.
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/portForward/default/web")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "SPDY/3.1")
            .header("X-Stream-Protocol-Version", "bogus.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get("x-accepted-stream-protocol-versions")
                .unwrap(),
            SPDY_PF_V1
        );
    }
    lt1.abort();
    lt2.abort();

    // 4b. WebSocket v4.channel.k8s.io connection-refused error frame on odd channel.
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={closed_port}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "v4.channel.k8s.io"
        );
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let mut pf = PortForwardCodec::new(Role::Client, vec![closed_port]).unwrap();
        let mut rbuf = BytesMut::new();
        let mut err_text = String::new();
        loop {
            if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                match msg {
                    Message::Binary(payload) => {
                        if let Some(PortForwardMsg::Error { index: 0, payload }) =
                            pf.decode(payload).unwrap()
                        {
                            err_text.push_str(&String::from_utf8_lossy(&payload));
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                break;
            }
        }
        let mut close_buf = BytesMut::new();
        ws.encode(
            &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
            &mut close_buf,
        );
        let _ = io.write_all(&close_buf).await;
        assert!(
            err_text.contains(&closed_port.to_string()),
            "expected connection-refused error for port {closed_port}, got {err_text:?}"
        );
    }

    // 4b-ii. WebSocket v4.channel.k8s.io bidirectional data forwarding.
    {
        // Line-based echo server (replies immediately on receiving bytes, no EOF needed).
        let v4_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let v4_port = v4_listener.local_addr().unwrap().port();
        let v4_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = v4_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    let mut reply = b"V4:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.flush().await;
                }
            }
        });

        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={v4_port}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "v4.channel.k8s.io"
        );
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let mut pf = PortForwardCodec::new(Role::Client, vec![v4_port]).unwrap();
        let mut wbuf = BytesMut::new();
        pf.encode_data(0, b"v4-ping", &mut ws, &mut wbuf).unwrap();
        io.write_all(&wbuf).await.unwrap();
        io.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        let mut got = Vec::new();
        while got.len() < b"V4:v4-ping".len() {
            if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                match msg {
                    Message::Binary(payload) => {
                        if let Some(PortForwardMsg::Data { index: 0, payload }) =
                            pf.decode(payload).unwrap()
                        {
                            got.extend_from_slice(&payload);
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                break;
            }
        }
        assert_eq!(got, b"V4:v4-ping");
        let mut close_buf = BytesMut::new();
        ws.encode(
            &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
            &mut close_buf,
        );
        let _ = io.write_all(&close_buf).await;
        v4_srv.abort();
    }

    // 4c. SPDY/3.1 (`Upgrade: SPDY/3.1`, `portforward.k8s.io`) multi-port + refused error stream.
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/portForward/default/web")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "SPDY/3.1")
            .header("X-Stream-Protocol-Version", SPDY_PF_V1)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = hyper::upgrade::on(resp).await.unwrap();

        let (session, conn) = Session::new(
            TokioIo::new(upgraded),
            Role::Client,
            SessionConfig::default(),
        );
        let conn_task = tokio::spawn(conn);

        let mut s1 = spdy_pf::open(&session, p1, "req-1").await.unwrap();
        let mut s2 = spdy_pf::open(&session, p2, "req-2").await.unwrap();
        let mut s_refused = spdy_pf::open(&session, closed_port, "req-3").await.unwrap();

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
        let mut err_refused = Vec::new();
        while let Some(c) = s_refused.error.recv().await.unwrap() {
            err_refused.extend_from_slice(&c);
        }
        assert_eq!(got1, b"P1:spdy-one");
        assert_eq!(got2, b"P2:spdy-two");
        let err_str = String::from_utf8_lossy(&err_refused);
        assert!(
            err_str.contains(&closed_port.to_string()),
            "expected SPDY error stream message for refused port, got {err_str:?}"
        );

        session.close();
        let _ = conn_task.await;
    }

    // 4d. WebSocket `SPDY/3.1+portforward.k8s.io` tunnel.
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/portForward/default/web")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header(
                "Sec-WebSocket-Protocol",
                PortForwardProtocol::SpdyTunnel.name(),
            )
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            PortForwardProtocol::SpdyTunnel.name()
        );
        let upgraded = hyper::upgrade::on(resp).await.unwrap();
        let tunnel = WsTunnel::new(TokioIo::new(upgraded), Role::Client, 1024 * 1024);
        let (session, conn) = Session::new(tunnel, Role::Client, SessionConfig::default());
        let conn_task = tokio::spawn(conn);

        let mut s = spdy_pf::open(&session, p1, "tun-1").await.unwrap();
        s.data.send(b"tunneled").await.unwrap();
        s.data.close().unwrap();
        let mut got = Vec::new();
        while let Some(c) = s.data.recv().await.unwrap() {
            got.extend_from_slice(&c);
        }
        assert_eq!(got, b"P1:tunneled");
        session.close();
        let _ = conn_task.await;
    }

    t1.abort();
    t2.abort();
    rig.handle.shutdown().await;
}

/// Upstream CRI `portforward/httpstream.go:246`: SPDY (raw or tunnelled over
/// WebSocket) derives the target port from each SPDY stream's `port` header,
/// independent of any `?port=` query parameter (which is only parsed by the
/// channel WebSocket handler).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_port_forward_accepts_ports_from_each_spdy_stream() {
    let rig = TestRig::start(ServerLimits::default()).await;
    let (p1, echo1) = spawn_echo_server(b"P1:").await;
    let (p2, echo2) = spawn_echo_server(b"P2:").await;
    for websocket in [false, true] {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let b = Request::builder()
            .uri(format!("/portForward/default/web?port={p1}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade");
        let req = if websocket {
            b.method(Method::GET)
                .header(UPGRADE, "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header("Sec-WebSocket-Key", &key)
                .header(
                    "Sec-WebSocket-Protocol",
                    PortForwardProtocol::SpdyTunnel.name(),
                )
        } else {
            b.method(Method::POST)
                .header(UPGRADE, "SPDY/3.1")
                .header("X-Stream-Protocol-Version", SPDY_PF_V1)
        }
        .body(Empty::<Bytes>::new())
        .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let (session, conn) = if websocket {
            let tunnel = WsTunnel::new(io, Role::Client, 1024 * 1024);
            let (session, conn) = Session::new(tunnel, Role::Client, SessionConfig::default());
            (session, tokio::spawn(conn))
        } else {
            let (session, conn) = Session::new(io, Role::Client, SessionConfig::default());
            (session, tokio::spawn(conn))
        };

        // Stream for p2 (NOT listed in ?port=) succeeds just like p1.
        let mut s2 = spdy_pf::open(&session, p2, "p2-1").await.unwrap();
        s2.data.send(b"other").await.unwrap();
        s2.data.close().unwrap();
        let mut got2 = Vec::new();
        while let Some(c) = s2.data.recv().await.unwrap() {
            got2.extend_from_slice(&c);
        }
        assert_eq!(got2, b"P2:other", "websocket={websocket}");

        let mut s1 = spdy_pf::open(&session, p1, "p1-1").await.unwrap();
        s1.data.send(b"hi").await.unwrap();
        s1.data.close().unwrap();
        let mut got1 = Vec::new();
        while let Some(c) = s1.data.recv().await.unwrap() {
            got1.extend_from_slice(&c);
        }
        assert_eq!(got1, b"P1:hi", "websocket={websocket}");
        session.close();
        let _ = conn.await;
    }
    echo1.abort();
    echo2.abort();
    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 5. /metrics/resource: cgroup v2 fixture & Prometheus exposition format
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_resource_prometheus_cgroup_v2_and_scrape_error() {
    let rig = TestRig::start(ServerLimits::default()).await;

    let (status, headers, body) = rig
        .request(
            None,
            Method::GET,
            "/metrics/resource",
            Some(&rig.pki.metrics_reader_jwt),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(CONTENT_TYPE).unwrap(),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let text = std::str::from_utf8(&body).unwrap();
    for expected in [
        "# TYPE scrape_error gauge\nscrape_error 0\n",
        "# TYPE node_cpu_usage_seconds_total counter\nnode_cpu_usage_seconds_total 12.5\n",
        "# TYPE node_memory_working_set_bytes gauge\nnode_memory_working_set_bytes 150000000\n",
        "pod_cpu_usage_seconds_total{namespace=\"default\",pod=\"web-0\"} 2\n",
        "pod_memory_working_set_bytes{namespace=\"default\",pod=\"web-0\"} 39000000\n",
        "container_cpu_usage_seconds_total{container=\"nginx\",namespace=\"default\",pod=\"web-0\"} 1.5\n",
        "container_memory_working_set_bytes{container=\"nginx\",namespace=\"default\",pod=\"web-0\"} 30000000\n",
        "container_start_time_seconds{container=\"nginx\",namespace=\"default\",pod=\"web-0\"} 1710000000\n",
        "container_cpu_usage_seconds_total{container=\"sidecar\",namespace=\"default\",pod=\"web-0\"} 0.5\n",
        "container_memory_working_set_bytes{container=\"sidecar\",namespace=\"default\",pod=\"web-0\"} 9000000\n",
        "container_start_time_seconds{container=\"sidecar\",namespace=\"default\",pod=\"web-0\"} 1710000010\n",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }

    // Remove node cpu.stat to verify `scrape_error 1` is reported cleanly without crashing.
    std::fs::remove_file(rig.cgroup_root.join("cpu.stat")).unwrap();
    let (status, _, body) = rig
        .request(
            None,
            Method::GET,
            "/metrics/resource",
            Some(&rig.pki.metrics_reader_jwt),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    assert!(text.contains("scrape_error 1\n"), "got:\n{text}");

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 6. /stats/summary: stats/v1alpha1 JSON, `nodes/stats` authorization
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stats_summary_json_and_nodes_stats_authz() {
    let rig = TestRig::start(ServerLimits::default()).await;
    let stats = Some(&rig.pki.stats_reader_client);

    // `get nodes/stats` -> 200 `application/json`, upstream field names.
    let (status, headers, body) = rig
        .request(stats, Method::GET, "/stats/summary", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(CONTENT_TYPE).unwrap(), "application/json");
    let text = std::str::from_utf8(&body).unwrap();
    for needle in [
        "{\"node\":{\"nodeName\":\"worker-node-1\",\"startTime\":null,\"cpu\":{\"time\":",
        "\"usageCoreNanoSeconds\":12500000000}",
        "\"workingSetBytes\":150000000",
        "\"podRef\":{\"name\":\"web-0\",\"namespace\":\"default\",\"uid\":\"\"}",
        "{\"name\":\"nginx\",\"startTime\":\"2024-03-09T16:00:00Z\",\"cpu\":{\"time\":",
        "\"usageCoreNanoSeconds\":1500000000}",
        "{\"name\":\"sidecar\",\"startTime\":\"2024-03-09T16:00:10Z\"",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in {text}");
    }
    assert!(text.ends_with("}]}"), "{text}");
    let (status, _, body) = rig
        .request(
            stats,
            Method::GET,
            "/stats/summary?only_cpu_and_memory=true",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("\"workingSetBytes\"")
    );

    // Unauthenticated -> 401; `nodes/metrics` / `nodes/proxy` / nobody -> 403;
    // `POST` is `create nodes/stats` -> 403 for a `get`-only caller.
    let (status, _, _) = rig.request(None, Method::GET, "/stats/summary", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = rig
        .request(None, Method::GET, "/stats/summary", Some("not-a-jwt"))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = rig
        .request(
            None,
            Method::GET,
            "/stats/summary",
            Some(&rig.pki.metrics_reader_jwt),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "nodes/metrics is not nodes/stats"
    );
    for client in [&rig.pki.proxy_get_client, &rig.pki.nobody_client] {
        let (status, _, _) = rig
            .request(Some(client), Method::GET, "/stats/summary", None)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, _) = rig
        .request(stats, Method::POST, "/stats/summary", None)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "POST needs create nodes/stats"
    );
    let (status, _, _) = rig
        .request(stats, Method::GET, "/metrics/resource", None)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "nodes/stats is not nodes/metrics"
    );
    // `system:masters`: GET and POST (upstream serves both); PUT is 405.
    let admin = Some(&rig.pki.admin_client);
    let (status, _, _) = rig
        .request(admin, Method::POST, "/stats/summary", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = rig
        .request(admin, Method::PUT, "/stats/summary", None)
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    // `/metrics/resource` is unchanged for its own reader.
    let (status, _, _) = rig
        .request(
            None,
            Method::GET,
            "/metrics/resource",
            Some(&rig.pki.metrics_reader_jwt),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    rig.handle.shutdown().await;
}

/// A configured [`SummarySource`] replaces the snapshot-derived summary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stats_summary_uses_the_configured_source() {
    let pki = TestPki::new();
    let dir = tempfile::tempdir().unwrap();
    let cg = dir.path().join("cg");
    std::fs::create_dir_all(cg.join("pod-x/app")).unwrap();
    std::fs::write(cg.join("cpu.stat"), "usage_usec 7000000\n").unwrap();
    std::fs::write(cg.join("pod-x/app/cpu.stat"), "usage_usec 3000000\n").unwrap();
    std::fs::write(cg.join("pod-x/app/memory.current"), "4096\n").unwrap();
    std::fs::write(
        cg.join("pod-x/app/memory.stat"),
        "anon 1024\ninactive_file 96\n",
    )
    .unwrap();
    let mut paths = HostPaths::new(&cg);
    paths.proc_root = dir.path().join("proc");
    paths.node_fs = Some(dir.path().to_path_buf());
    let source = StaticInventorySummary::new(
        paths,
        vec![SummaryPod {
            namespace: "apps".into(),
            name: "x".into(),
            uid: "0f-1".into(),
            start_time: Some(1_710_000_000),
            cgroup_rel_path: None,
            memory_limit: None,
            metered_volumes: Vec::new(),
            containers: vec![SummaryContainer {
                name: "app".into(),
                start_time: Some(1_710_000_001),
                usage: ContainerUsage::Cgroup(PathBuf::from("pod-x/app")),
                runtime_id: None,
            }],
        }],
    );
    let sock = dir.path().join("helper.sock");
    let backend = Arc::new(ScmBackend::new(
        &sock,
        dir.path(),
        Arc::new(InMemoryLogResolver::new()),
    ));
    let handle = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap()
    .with_summary(Arc::new(source))
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();
    let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
    let tls = pki
        .tls_connector(Some(&pki.stats_reader_client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/stats/summary")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    for needle in [
        "\"usageCoreNanoSeconds\":7000000000}",
        "\"podRef\":{\"name\":\"x\",\"namespace\":\"apps\",\"uid\":\"0f-1\"},\"startTime\":\"2024-03-09T16:00:00Z\"",
        "\"workingSetBytes\":4000,\"rssBytes\":1024",
        "\"fs\":{\"time\":",
        "\"ephemeral-storage\":{\"time\":",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in {text}");
    }

    // Upstream `ParseForm`: a form-encoded POST body carries
    // `only_cpu_and_memory` like the query string (literal `true` only,
    // exactly one value across body + query); other content types are not
    // read.
    let post = |path: &'static str, ctype: Option<&'static str>, form: &'static str| {
        let addr = handle.local_addr();
        let connector = pki.tls_connector(Some(&pki.admin_client));
        async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut req = Request::builder().method(Method::POST).uri(path);
            if let Some(ct) = ctype {
                req = req.header(CONTENT_TYPE, ct);
            }
            let resp = sender
                .send_request(
                    req.body(Full::new(Bytes::from_static(form.as_bytes())))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    const FORM: Option<&str> = Some("application/x-www-form-urlencoded; charset=UTF-8");
    for (path, ctype, form, only) in [
        ("/stats/summary", FORM, "only_cpu_and_memory=true", true),
        ("/stats/summary", FORM, "only_cpu_and_memory=1", false),
        ("/stats/summary", None, "only_cpu_and_memory=true", false),
        ("/stats/summary?only_cpu_and_memory=true", FORM, "", true),
        (
            "/stats/summary?only_cpu_and_memory=true",
            FORM,
            "only_cpu_and_memory=true",
            false,
        ),
    ] {
        let (status, text) = post(path, ctype, form).await;
        assert_eq!(status, StatusCode::OK, "{path} {form}: {text}");
        assert!(text.contains("\"workingSetBytes\":4000"), "{text}");
        assert_eq!(
            !text.contains("\"fs\":"),
            only,
            "{path} {ctype:?} {form}: {text}"
        );
    }
    let (status, _) = post("/stats/summary", FORM, "only_cpu_and_memory=%zz").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "malformed form body");
    handle.shutdown().await;
}

// Keep unused-import lints clean on helper types we expose.
#[test]
fn authz_attrs_direct_check() {
    struct StaticAllow;
    impl KubeletAuthorizer for StaticAllow {
        fn authorize(&self, id: &Identity, attrs: &AuthzAttrs<'_>) -> bool {
            id.username == "ops" && attrs.subresource == SUBRESOURCE_METRICS
        }
    }
    let a = StaticAllow;
    assert!(a.authorize(
        &Identity::new("ops"),
        &AuthzAttrs {
            verb: "get",
            subresource: SUBRESOURCE_METRICS,
            node_name: NODE_NAME,
        }
    ));
}

// -----------------------------------------------------------------------------
// 6. P1-4: Full-duplex exec (>256 KiB stdout BEFORE >256 KiB stdin, zero deadlock)
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_full_duplex_large_stdout_before_stdin_no_deadlock() {
    let rig = TestRig::start(ServerLimits::default()).await;
    let payload_size = 300 * 1024usize;

    let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
    let key = generate_key();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/exec/default/web/app?command=full-duplex&command={payload_size}&input=1&output=1&error=1"
        ))
        .header(HOST, "localhost")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", &key)
        .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(resp).await.unwrap();

    let (wire_set, app_set) = ChannelSet::pair(32);
    let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
    let pump = tokio::spawn(serve_exec(
        TokioIo::new(upgraded),
        Role::Client,
        codec,
        wire_set,
        None,
        1024 * 1024,
    ));

    let ChannelSet {
        tx: app_tx,
        rx: mut app_rx,
    } = app_set;

    // Concurrently push >256 KiB stdin while reading >256 KiB stdout; the child writes
    // ALL 300 KiB of stdout BEFORE reading a single byte of stdin!
    let stdin_writer = tokio::spawn(async move {
        let chunk = Bytes::from(vec![b'I'; 16 * 1024]);
        let mut sent = 0usize;
        while sent < payload_size {
            let n = (payload_size - sent).min(chunk.len());
            app_tx
                .send(ChannelMsg::Data(Channel::Stdin, chunk.slice(..n)))
                .await
                .unwrap();
            sent += n;
        }
        app_tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .unwrap();
        // Keep `app_tx` alive until the caller finishes draining stdout/stderr/Status so
        // the client WebSocket writer doesn't emit Close(1000) prematurely.
        app_tx
    });

    let mut stdout_len = 0usize;
    let mut stderr = Vec::new();
    let mut status_payload = None;
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(msg) = app_rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdout, d) => stdout_len += d.len(),
                ChannelMsg::Data(Channel::Stderr, d) => stderr.extend_from_slice(&d),
                ChannelMsg::Status(s) => status_payload = Some(s),
                _ => {}
            }
        }
    })
    .await
    .expect("full-duplex exec deadlocked!");

    let app_tx = stdin_writer.await.unwrap();
    drop(app_tx);
    pump.await.unwrap().unwrap();

    assert_eq!(stdout_len, payload_size);
    assert_eq!(
        String::from_utf8(stderr).unwrap(),
        format!("STDIN_LEN={payload_size}")
    );
    assert_eq!(
        status::parse_for(StreamProtocol::V5, &status_payload.unwrap()).unwrap(),
        status::Outcome::Success
    );

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 7. P2-3 + P2-6: PTY canonical-mode VEOF on v5 CLOSE & SPDY FIN + exact v1 echo
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_pty_canonical_eof_and_exact_v1_protocol_echo() {
    let rig = TestRig::start(ServerLimits::default()).await;

    // 7a. WebSocket v5 + real canonical PTY + mid-line (no trailing '\n') input + CLOSE -> VEOF!
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/exec/default/web/app?command=pty-eof&input=1&output=1&tty=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = hyper::upgrade::on(resp).await.unwrap();

        let (wire_set, mut app_set) = ChannelSet::pair(32);
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let pump = tokio::spawn(serve_exec(
            TokioIo::new(upgraded),
            Role::Client,
            codec,
            wire_set,
            None,
            1024 * 1024,
        ));

        app_set
            .tx
            .send(ChannelMsg::Data(
                Channel::Stdin,
                Bytes::from_static(b"mid-line-no-nl"),
            ))
            .await
            .unwrap();
        app_set
            .tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .unwrap();

        let mut stdout = Vec::new();
        let mut status_payload = None;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(msg) = app_set.rx.recv().await {
                match msg {
                    ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                    ChannelMsg::Status(s) => status_payload = Some(s),
                    _ => {}
                }
            }
        })
        .await
        .expect("canonical PTY did not receive EOF on WebSocket v5 CLOSE!");
        drop(app_set.tx);
        pump.await.unwrap().unwrap();
        let out_str = String::from_utf8_lossy(&stdout);
        assert!(
            out_str.contains("PTY_EOF_GOT:mid-line-no-nl"),
            "unexpected PTY output: {out_str:?}"
        );
        assert_eq!(
            status::parse_for(StreamProtocol::V5, &status_payload.unwrap()).unwrap(),
            status::Outcome::Success
        );
    }

    // 7b. SPDY/3.1 + real canonical PTY + newline-terminated input + stdin FIN -> VEOF!
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/exec/default/web/app?command=pty-eof&input=1&output=1&tty=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "SPDY/3.1")
            .header("X-Stream-Protocol-Version", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = hyper::upgrade::on(resp).await.unwrap();

        let (session, conn) = Session::new(
            TokioIo::new(upgraded),
            Role::Client,
            SessionConfig::default(),
        );
        let conn_task = tokio::spawn(conn);
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: true,
        };
        let streams = ExecStreams::open(&session, opts, StreamProtocol::V4)
            .await
            .unwrap();
        let (wire_set, mut app_set) = ChannelSet::pair(32);
        let client_pump = tokio::spawn(streams.run_client(wire_set));

        app_set
            .tx
            .send(ChannelMsg::Data(
                Channel::Stdin,
                Bytes::from_static(b"spdy-pty-line\n"),
            ))
            .await
            .unwrap();
        app_set
            .tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .unwrap();

        let mut stdout = Vec::new();
        let mut status_payload = None;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(msg) = app_set.rx.recv().await {
                match msg {
                    ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                    ChannelMsg::Status(s) => status_payload = Some(s),
                    _ => {}
                }
            }
        })
        .await
        .expect("canonical PTY did not receive EOF on SPDY stdin FIN!");
        drop(app_set.tx);
        client_pump.await.unwrap().unwrap();
        session.close();
        let _ = conn_task.await;
        let out_str = String::from_utf8_lossy(&stdout);
        assert!(
            out_str.contains("PTY_EOF_GOT:spdy-pty-line"),
            "unexpected SPDY PTY output: {out_str:?}"
        );
        assert_eq!(
            status::parse_for(StreamProtocol::V4, &status_payload.unwrap()).unwrap(),
            status::Outcome::Success
        );
    }

    // 7c. Exact offered `v1.channel.k8s.io` token echoed verbatim (NOT rewritten to `channel.k8s.io`).
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/attach/default/web/app?output=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v1.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "v1.channel.k8s.io"
        );
    }

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 8. P1-5: Upgraded session connection permit, abrupt disconnect cleanup & shutdown
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgraded_session_disconnect_cleanup_and_graceful_shutdown() {
    // 8a. Abrupt client disconnect on a quiet long-lived attach releases backend fd,
    //     connection permit (max_connections=1), AND stream permit (max_concurrent_streams=1)!
    {
        let rig = TestRig::start(ServerLimits {
            max_connections: 1,
            max_concurrent_streams: 1,
            drain_timeout: Duration::from_secs(3),
            ..ServerLimits::default()
        })
        .await;

        let (mut sender, conn_task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let key = generate_key();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/attach/default/web/quiet?input=1&output=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = hyper::upgrade::on(resp).await.unwrap();

        // While the upgraded tunnel is open, the single connection permit is STILL held!
        let tcp2 = TcpStream::connect(rig.handle.local_addr()).await.unwrap();
        let tls2 = rig
            .pki
            .tls_connector(Some(&rig.pki.admin_client))
            .connect(ServerName::try_from("localhost").unwrap(), tcp2)
            .await;
        assert!(
            tls2.is_err(),
            "second connection must be rejected while upgraded tunnel holds max_connections=1 permit"
        );

        // Abruptly drop the client upgraded socket (no Close frame).
        drop(upgraded);
        drop(sender);
        let _ = conn_task.await;

        // Backend quiet process must see EOF and release immediately!
        tokio::time::timeout(Duration::from_secs(3), async {
            while !rig.quiet_released.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("quiet attach backend fd was not released after abrupt client disconnect");

        // Both connection permit and stream permit must now be available again!
        let (status, _, body) = rig
            .request(Some(&rig.pki.admin_client), Method::GET, "/healthz", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"ok");

        rig.handle.shutdown().await;
    }

    // 8b. Abrupt disconnect on idle portForward releases backend TCP socket & permits,
    //     and ServerHandle::shutdown().await tears down active upgraded tunnels cleanly!
    {
        let idle_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let idle_port = idle_listener.local_addr().unwrap().port();
        let backend_closed = Arc::new(AtomicBool::new(false));
        let bc = Arc::clone(&backend_closed);
        let idle_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = idle_listener.accept().await {
                let bc2 = Arc::clone(&bc);
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = sock.read(&mut buf).await;
                    bc2.store(true, Ordering::SeqCst);
                });
            }
        });

        let rig = TestRig::start(ServerLimits {
            max_connections: 2,
            max_concurrent_streams: 2,
            drain_timeout: Duration::from_secs(4),
            ..ServerLimits::default()
        })
        .await;

        // Open idle WebSocket portForward, then abruptly disconnect client -> backend closes!
        let (mut sender, conn_task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={idle_port}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut upgraded = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        // Read initial port announcement frame so we know the backend socket is connected.
        let mut tmp = [0u8; 16];
        let _ = upgraded.read(&mut tmp).await.unwrap();
        drop(upgraded);
        drop(sender);
        let _ = conn_task.await;

        tokio::time::timeout(Duration::from_secs(3), async {
            while !backend_closed.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("idle portForward backend socket was not closed on abrupt client disconnect");

        // Now keep a quiet upgraded attach active and invoke `shutdown().await`:
        // shutdown must propagate cancellation, close backend fd, and complete well before drain_timeout!
        rig.quiet_released.store(false, Ordering::SeqCst);
        let (mut sender2, _conn_task2) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/attach/default/web/quiet?input=1&output=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp2 = sender2.send_request(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::SWITCHING_PROTOCOLS);
        let _active_tunnel = hyper::upgrade::on(resp2).await.unwrap();

        let started = std::time::Instant::now();
        rig.handle.shutdown().await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown().await should propagate cancellation promptly, took {:?}",
            started.elapsed()
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !rig.quiet_released.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("shutdown().await did not tear down active upgraded tunnel");
        idle_srv.abort();
    }
}

// -----------------------------------------------------------------------------
// 9. P2-4 + P2-5: WS v4 clean completion + per-port isolation + pod write error
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_ws_v4_clean_eof_and_per_port_isolation_and_write_error() {
    let rig = TestRig::start(ServerLimits::default()).await;

    // 9a. P2-5: WebSocket v4 closes cleanly on backend EOF without client knowing byte count!
    {
        let srv_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let srv_port = srv_listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = srv_listener.accept().await {
                let _ = sock.write_all(b"dynamic-len-banner-from-v4-backend").await;
                let _ = sock.shutdown().await;
            }
        });

        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={srv_port}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let mut pf = PortForwardCodec::new(Role::Client, vec![srv_port]).unwrap();
        let mut rbuf = BytesMut::new();
        let mut got = Vec::new();
        let mut saw_close = false;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                    match msg {
                        Message::Binary(payload) => {
                            if let Some(PortForwardMsg::Data { index: 0, payload }) =
                                pf.decode(payload).unwrap()
                            {
                                got.extend_from_slice(&payload);
                            }
                        }
                        Message::Close(_) => {
                            saw_close = true;
                            break;
                        }
                        _ => {}
                    }
                } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                    break;
                }
            }
        })
        .await
        .expect("WebSocket v4 portForward hung instead of closing cleanly on backend EOF");
        assert!(saw_close, "expected WebSocket Close frame on v4 completion");
        assert_eq!(got, b"dynamic-len-banner-from-v4-backend");
        srv.abort();
    }

    // 9b. P2-4: Stalled port 0 does NOT head-of-line block healthy port 1; error frame emitted!
    {
        // Stalled backend on port 0: accepts socket and NEVER reads.
        let stalled_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let stalled_port = stalled_listener.local_addr().unwrap().port();
        let stalled_srv = tokio::spawn(async move {
            let _held = stalled_listener.accept().await.ok();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let (healthy_port, healthy_srv) = spawn_line_echo_server(b"OK:").await;

        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/portForward/default/web?port={stalled_port}&port={healthy_port}"
            ))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let mut pf = PortForwardCodec::new(Role::Client, vec![stalled_port, healthy_port]).unwrap();

        // Flood stalled port 0 past TCP send buffer + PORT_IN_MAX_BYTES, then send on healthy port 1!
        let big = vec![b'X'; 64 * 1024];
        let mut wbuf = BytesMut::new();
        for _ in 0..80 {
            pf.encode_data(0, &big, &mut ws, &mut wbuf).unwrap();
        }
        pf.encode_data(1, b"still-healthy\n", &mut ws, &mut wbuf)
            .unwrap();
        io.write_all(&wbuf).await.unwrap();
        io.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        let mut err0 = String::new();
        let mut got1 = Vec::new();
        tokio::time::timeout(Duration::from_secs(8), async {
            while got1 != b"OK:still-healthy" || err0.is_empty() {
                if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                    match msg {
                        Message::Binary(payload) => {
                            if let Some(m) = pf.decode(payload).unwrap() {
                                match m {
                                    PortForwardMsg::Error { index: 0, payload } => {
                                        err0.push_str(&String::from_utf8_lossy(&payload));
                                    }
                                    PortForwardMsg::Data { index: 1, payload } => {
                                        got1.extend_from_slice(&payload);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                    break;
                }
            }
        })
        .await
        .expect("stalled port head-of-line blocked healthy port!");

        assert_eq!(got1, b"OK:still-healthy");
        assert!(
            err0.contains(&stalled_port.to_string()),
            "expected error frame for stalled port {stalled_port}, got {err0:?}"
        );

        stalled_srv.abort();
        healthy_srv.abort();
    }

    // 9c. P2-4: Pod TCP write failure (RST) emits error frame on odd error channel.
    {
        let rst_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let rst_port = rst_listener.local_addr().unwrap().port();
        let rst_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = rst_listener.accept().await {
                // Wait for the client's first byte so v4 doesn't close on early FIN,
                // then drop while unread bytes are still queued (triggers TCP RST).
                let mut one = [0u8; 1];
                let _ = sock.read(&mut one).await;
                drop(sock);
            }
        });

        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={rst_port}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let mut pf = PortForwardCodec::new(Role::Client, vec![rst_port]).unwrap();

        // Send a burst of writes so the backend reads 1 byte, drops with unread data
        // (sending RST), and subsequent writes hit EPIPE/ECONNRESET.
        let mut wbuf = BytesMut::new();
        for _ in 0..16 {
            pf.encode_data(0, &vec![b'Z'; 8192], &mut ws, &mut wbuf)
                .unwrap();
        }
        let _ = io.write_all(&wbuf).await;
        let _ = io.flush().await;

        let mut rbuf = BytesMut::new();
        let mut err_text = String::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while err_text.is_empty() {
                if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                    match msg {
                        Message::Binary(payload) => {
                            if payload.first() != Some(&CLOSE_CHANNEL) {
                                if let Some(PortForwardMsg::Error { index: 0, payload }) =
                                    pf.decode(payload).unwrap()
                                {
                                    err_text.push_str(&String::from_utf8_lossy(&payload));
                                }
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                    break;
                }
            }
        })
        .await
        .expect("timed out waiting for pod write error frame");
        assert!(
            err_text.contains(&rst_port.to_string()),
            "expected pod TCP write error frame mentioning port {rst_port}, got {err_text:?}"
        );
        rst_srv.abort();
    }

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 10. P1-6 + P2-1 + P2-2 + P1-9 + P2-9: HTTPS E2E for confined logs, runtime
//     log resolver, non-UTF-8 logs, and Linux cgroup v2 root /proc/meminfo stats
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_confined_logs_resolver_and_linux_root_stats() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("helper.sock");
    let log_root = dir.path().join("pods");
    let cgroup_root = dir.path().join("cgroup");
    std::fs::create_dir_all(&log_root).unwrap();
    std::fs::create_dir_all(&cgroup_root).unwrap();

    // Real Linux root cgroup layout: cpu.stat + memory.stat present, NO memory.current.
    // The root working set is cAdvisor's `anon + file - inactive_file` from the root
    // memory.stat; the synthetic /proc/meminfo (whose `MemTotal - MemFree - ...` total
    // would be far larger) must not be used.
    std::fs::write(cgroup_root.join("cpu.stat"), "usage_usec 9000000\n").unwrap();
    std::fs::write(
        cgroup_root.join("memory.stat"),
        "anon 10485760\nfile 6291456\ninactive_file 2097152\nactive_file 4194304\n",
    )
    .unwrap();
    let meminfo = dir.path().join("meminfo");
    std::fs::write(
        &meminfo,
        "MemTotal: 204800 kB\nMemFree: 4096 kB\nAnonPages: 1 kB\nBuffers: 1 kB\nCached: 1 kB\nInactive(file): 2048 kB\n",
    )
    .unwrap();
    let stats = CgroupV2StatsSource::new(&cgroup_root)
        .with_proc_meminfo_path(&meminfo)
        .into_arc();

    // Seed an active pod dir and an older pod dir with NEWER mtime, plus a symlink escape & FIFO.
    let active_dir = log_root.join("default_respod_aaaa-1111").join("app");
    std::fs::create_dir_all(&active_dir).unwrap();
    std::fs::write(
        active_dir.join("0.log"),
        b"2026-01-01T00:00:01Z stdout F prev0\n",
    )
    .unwrap();
    let mut bin_log = Vec::new();
    bin_log.extend_from_slice(b"2026-01-01T00:00:02Z stdout F ");
    bin_log.extend_from_slice(&[0xff, 0xfe, b'o', b'k', b'\n']);
    std::fs::write(active_dir.join("2.log"), &bin_log).unwrap();

    std::thread::sleep(Duration::from_millis(20));
    let stale_dir = log_root.join("default_respod_bbbb-2222").join("app");
    std::fs::create_dir_all(&stale_dir).unwrap();
    std::fs::write(
        stale_dir.join("9.log"),
        b"2026-01-01T00:00:09Z stdout F stale\n",
    )
    .unwrap();

    let outside = dir.path().join("outside.secret");
    std::fs::write(&outside, b"SECRET\n").unwrap();
    let esc_dir = log_root.join("default_escpod_1111").join("app");
    std::fs::create_dir_all(&esc_dir).unwrap();
    std::os::unix::fs::symlink(&outside, esc_dir.join("0.log")).unwrap();

    let resolver = Arc::new(InMemoryLogResolver::new());
    resolver.set(
        "default",
        "respod",
        "app",
        ContainerLogState {
            pod_uid: "aaaa-1111".into(),
            current_attempt: 2,
            previous_attempt: Some(0),
            current_state: AttemptState::Running,
            previous_state: AttemptState::Terminated,
        },
    );
    resolver.set(
        "default",
        "escpod",
        "app",
        ContainerLogState {
            pod_uid: "1111".into(),
            current_attempt: 0,
            previous_attempt: None,
            current_state: AttemptState::Running,
            previous_state: AttemptState::Terminated,
        },
    );

    let helper = HelperServer::bind(&sock_path, Arc::new(RealScmHelper::new())).unwrap();
    let backend = Arc::new(ScmBackend::new(&sock_path, &log_root, resolver.clone()));
    let pki = TestPki::new();
    let server = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap()
    .with_stats(stats);
    let handle = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();

    let rig = TestRig {
        _dir: dir,
        log_root,
        log_resolver: resolver,
        cgroup_root,
        _helper: helper,
        exec_calls: Arc::new(AtomicUsize::new(0)),
        quiet_released: Arc::new(AtomicBool::new(false)),
        quiet_stuck_release: Arc::new(AtomicBool::new(false)),
        pki,
        handle,
    };

    // Runtime resolver picks active-uid/2.log (preserving raw non-UTF-8 bytes) over newer-mtime old-uid!
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/respod/app",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], &[0xff, 0xfe, b'o', b'k', b'\n']);

    // previous=true resolves attempt 0 from runtime state.
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/respod/app?previous=true",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"prev0\n");

    // Symlink escape rejected with 400 Bad Request!
    let (status, _, _) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/containerLogs/default/escpod/app",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Linux root cgroup v2 without memory.current publishes both node CPU and the root memory.stat working set with scrape_error 0!
    let (status, _, body) = rig
        .request(
            Some(&rig.pki.admin_client),
            Method::GET,
            "/metrics/resource",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    assert!(text.contains("scrape_error 0\n"), "got:\n{text}");
    assert!(
        text.contains("node_cpu_usage_seconds_total 9\n"),
        "got:\n{text}"
    );
    // anon + file - inactive_file = 10485760 + 6291456 - 2097152 = 14_680_064
    assert!(
        text.contains("node_memory_working_set_bytes 14680064\n"),
        "got:\n{text}"
    );

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 11. Real distinct Linux pod network namespace E2E (/portForward + dial_in_netns
//     + NetnsPathDialer + ScmBackend + KubeletServer)
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_real_pod_netns_e2e() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};

    // Child mode "pod": runs inside a brand-new Linux network namespace (`unshare -n`),
    // brings `lo` up, binds `127.0.0.1:0`, announces PORT and netns link, serves echo!
    if std::env::var("RK_NETNS_CHILD_MODE").as_deref() == Ok("pod") {
        let up = Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .expect("ip link set lo up");
        assert!(up.success(), "ip link set lo up failed: {up}");
        let ns = std::fs::read_link("/proc/self/ns/net").unwrap();
        let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind in pod netns");
        let port = listener.local_addr().unwrap().port();
        println!("POD_READY {port} {}", ns.display());
        let _ = std::io::stdout().flush();
        // Serve two connections (one for NetnsPathDialer direct check, one for KubeletServer ScmBackend E2E).
        for i in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut data = Vec::new();
                if i == 0 {
                    let _ = stream.read_to_end(&mut data);
                } else {
                    let mut tmp = [0u8; 256];
                    while let Ok(n) = stream.read(&mut tmp) {
                        if n == 0 {
                            break;
                        }
                        data.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = data.iter().position(|&b| b == b'\n') {
                            data.truncate(pos);
                            break;
                        }
                    }
                }
                let mut reply = b"POD_NETNS:".to_vec();
                reply.extend_from_slice(&data);
                let _ = stream.write_all(&reply);
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        }
        return;
    }

    // Child mode "helper": runs inside `unshare -Ur` (owning user namespace with CAP_SYS_ADMIN
    // while sharing the host network namespace), spawns the "pod" child inside `unshare -n`
    // (a distinct network namespace owned by this user namespace), verifies `NetnsPathDialer`,
    // and runs `HelperServer` backed by real `dial_in_netns("/proc/<pod_pid>/ns/net", ...)`!
    if std::env::var("RK_NETNS_CHILD_MODE").as_deref() == Ok("helper") {
        let sock_path = PathBuf::from(std::env::var("RK_NETNS_HELPER_SOCK").unwrap());
        let exe = std::env::current_exe().unwrap();
        let mut pod_child = Command::new("unshare")
            .args(["-n", "--"])
            .arg(&exe)
            .args(["--exact", "port_forward_real_pod_netns_e2e", "--nocapture"])
            .env("RK_NETNS_CHILD_MODE", "pod")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn pod netns child");

        let pod_pid = pod_child.id();
        let mut reader = std::io::BufReader::new(pod_child.stdout.take().unwrap());
        let mut pod_port = 0u16;
        let mut pod_ns = String::new();
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 {
            if let Some(rest) = line.trim().strip_prefix("POD_READY ") {
                let mut parts = rest.split_whitespace();
                pod_port = parts.next().unwrap().parse().unwrap();
                pod_ns = parts.next().unwrap().to_owned();
                break;
            }
            line.clear();
        }
        assert_ne!(pod_port, 0, "pod child did not report listening port");

        let host_ns = std::fs::read_link("/proc/self/ns/net")
            .unwrap()
            .display()
            .to_string();
        assert_ne!(
            pod_ns, host_ns,
            "pod netns inode must differ from host netns inode"
        );

        let netns_path = PathBuf::from(format!("/proc/{pod_pid}/ns/net"));

        // 1. Direct `NetnsPathDialer` verification into the distinct pod netns!
        let ns_for_dialer = netns_path.clone();
        let path_dialer = NetnsPathDialer::new(
            Arc::new(move |_pod| Ok(ns_for_dialer.clone())),
            Duration::from_secs(2),
        );
        let pod_ref = PodRef {
            namespace: "default".into(),
            name: "netns-pod".into(),
            uid: None,
        };
        let fd = path_dialer.dial(&pod_ref, pod_port).await.unwrap();
        let std_sock = StdTcpStream::from(fd);
        std_sock.set_nonblocking(true).unwrap();
        let mut sock = TcpStream::from_std(std_sock).unwrap();
        sock.write_all(b"via-path-dialer").await.unwrap();
        sock.shutdown().await.unwrap();
        let mut got = Vec::new();
        sock.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"POD_NETNS:via-path-dialer");

        // 2. Start `HelperServer` using real `dial_in_netns(&netns_path, port, ...)` for KubeletServer!
        struct NetnsHelper(PathBuf);
        impl HelperHandler for NetnsHelper {
            fn exec(&self, _t: &ContainerRef, _r: &StreamRequest) -> Result<Spawned, BackendError> {
                Err(BackendError::not_found("unused"))
            }
            fn attach(
                &self,
                _t: &ContainerRef,
                _r: &StreamRequest,
            ) -> Result<Spawned, BackendError> {
                Err(BackendError::not_found("unused"))
            }
            fn dial(&self, _pod: &PodRef, port: u16) -> Result<OwnedFd, BackendError> {
                dial_in_netns(&self.0, port, Duration::from_secs(2))
            }
        }
        let helper = HelperServer::bind(&sock_path, Arc::new(NetnsHelper(netns_path))).unwrap();
        println!("HELPER_READY {pod_port} {pod_ns}");
        let _ = std::io::stdout().flush();

        // Wait until pod child finishes its 2nd connection (from KubeletServer).
        let _ = pod_child.wait();
        helper.shutdown();
        return;
    }

    // Parent test driver: probe whether this kernel allows unprivileged `unshare -Ur`.
    let probe = Command::new("unshare")
        .args(["-Ur", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match probe {
        Ok(st) if st.success() => {}
        _ => {
            eprintln!(
                "skipping port_forward_real_pod_netns_e2e: kernel/AppArmor forbids unprivileged `unshare -Ur`"
            );
            return;
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("netns-helper.sock");
    let log_root = dir.path().join("pods");
    std::fs::create_dir_all(&log_root).unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut helper_child = Command::new("unshare")
        .args(["-Ur", "--"])
        .arg(&exe)
        .args(["--exact", "port_forward_real_pod_netns_e2e", "--nocapture"])
        .env("RK_NETNS_CHILD_MODE", "helper")
        .env("RK_NETNS_HELPER_SOCK", &sock_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn unshare -Ur helper");

    let mut reader = std::io::BufReader::new(helper_child.stdout.take().unwrap());
    let mut pod_port = 0u16;
    let mut pod_ns = String::new();
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        if let Some(rest) = line.trim().strip_prefix("HELPER_READY ") {
            let mut parts = rest.split_whitespace();
            pod_port = parts.next().unwrap().parse().unwrap();
            pod_ns = parts.next().unwrap().to_owned();
            break;
        }
        line.clear();
    }
    assert_ne!(pod_port, 0, "helper child did not become ready");

    let host_ns = std::fs::read_link("/proc/self/ns/net")
        .unwrap()
        .display()
        .to_string();
    assert_ne!(
        pod_ns, host_ns,
        "pod netns ({pod_ns}) must differ from host netns ({host_ns})"
    );

    // Prove the pod listener is genuinely unreachable from the host loopback!
    let host_dial = StdTcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, pod_port)),
        Duration::from_millis(200),
    );
    assert!(
        host_dial.is_err(),
        "pod netns port {pod_port} must NOT be reachable from host loopback!"
    );

    // Forward through real KubeletServer -> ScmBackend -> SCM_RIGHTS HelperServer -> dial_in_netns!
    let backend = Arc::new(ScmBackend::new(
        &sock_path,
        &log_root,
        Arc::new(InMemoryLogResolver::new()),
    ));
    let pki = TestPki::new();
    let server = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap();
    let handle = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();

    let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
    let tls = pki
        .tls_connector(Some(&pki.admin_client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    let _conn_task = tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/portForward/default/netns-pod?port={pod_port}"))
        .header(HOST, "localhost")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());

    let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
    let mut pf = PortForwardCodec::new(Role::Client, vec![pod_port]).unwrap();
    let mut wbuf = BytesMut::new();
    pf.encode_data(0, b"hello-isolated-pod-netns\n", &mut ws, &mut wbuf)
        .unwrap();
    io.write_all(&wbuf).await.unwrap();
    io.flush().await.unwrap();

    let mut rbuf = BytesMut::new();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                match msg {
                    Message::Binary(payload) => {
                        if payload.as_ref() == [CLOSE_CHANNEL, 0] {
                            break;
                        }
                        if let Some(PortForwardMsg::Data { index: 0, payload }) =
                            pf.decode(payload).unwrap()
                        {
                            got.extend_from_slice(&payload);
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            } else if io.read_buf(&mut rbuf).await.unwrap() == 0 {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for pod netns portForward reply");

    assert_eq!(got, b"POD_NETNS:hello-isolated-pod-netns");

    handle.shutdown().await;
    let status = helper_child.wait().unwrap();
    assert!(status.success(), "netns helper child failed: {status}");
}

// -----------------------------------------------------------------------------
// 12. P1-3: Custom StreamingBackend must reject symlinked container directories
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_streaming_backend_rejects_symlinked_container_dir() {
    struct CustomLogBackend {
        log_root: PathBuf,
    }
    impl StreamingBackend for CustomLogBackend {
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
            target: &ContainerRef,
            _previous: bool,
        ) -> Result<ConfinedLogTarget, BackendError> {
            let pod_dir = format!("{}_{}_1111", target.pod.namespace, target.pod.name);
            ConfinedLogTarget::cri(
                self.log_root.clone(),
                pod_dir,
                target.container.clone(),
                "0.log".into(),
            )
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let outside_dir = dir.path().join("outside-secrets");
    std::fs::create_dir_all(&outside_dir).unwrap();
    // Regular leaf log file inside an outside directory!
    std::fs::write(
        outside_dir.join("0.log"),
        b"2026-01-01T00:00:01Z stdout F SECRET_OUTSIDE\n",
    )
    .unwrap();

    let log_root = dir.path().join("pods");
    let pod_dir = log_root.join("default_sympod_1111");
    std::fs::create_dir_all(&pod_dir).unwrap();
    // Container directory is a SYMLINK pointing outside `log_root`!
    std::os::unix::fs::symlink(&outside_dir, pod_dir.join("app")).unwrap();

    let pki = TestPki::new();
    let backend = Arc::new(CustomLogBackend { log_root });
    let server = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap();
    let handle = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();

    let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
    let tls = pki
        .tls_connector(Some(&pki.admin_client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    let _conn_task = tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("/containerLogs/default/sympod/app")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "symlinked container dir with regular leaf file must be rejected even on custom StreamingBackend"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(!String::from_utf8_lossy(&body).contains("SECRET_OUTSIDE"));

    handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 13. P1-4: Full stdin must NOT block WebSocket disconnect cleanup or PTY resize
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_full_stdin_does_not_block_disconnect_or_pty_resize() {
    // 13a. Quiet pipe child holding stdin open without reading -> client fills stdin pipe +
    //      channel completely -> client drops TCP -> server releases permits within < 1s!
    {
        let rig = TestRig::start(ServerLimits {
            max_connections: 1,
            max_concurrent_streams: 1,
            drain_timeout: Duration::from_secs(3),
            ..ServerLimits::default()
        })
        .await;

        let log_dir = rig.log_root.join("default_web_1111-aaaa").join("app");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("0.log"), "2026-01-01T00:00:01Z stdout F ok\n").unwrap();
        rig.log_resolver.set(
            "default",
            "web",
            "app",
            ContainerLogState {
                pod_uid: "1111-aaaa".into(),
                current_attempt: 0,
                previous_attempt: None,
                current_state: AttemptState::Running,
                previous_state: AttemptState::Terminated,
            },
        );

        let (mut sender, conn_task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri("/attach/default/web/quiet-stuck?input=1&output=1")
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());

        // Read the server's initial ready frame so TCP close sends a clean FIN rather than
        // unread-buffer RST, exercising the hardest disconnect path!
        let mut ready_buf = [0u8; 16];
        let _ = io.read(&mut ready_buf).await.unwrap();

        // Completely saturate OS stdin pipe (64 KiB) + ChannelSet (32 slots) + TCP buffers!
        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let chunk = Bytes::from(vec![b'Q'; 16 * 1024]);
        let mut wbuf = BytesMut::new();
        for _ in 0..96 {
            codec
                .encode(
                    &ChannelMsg::Data(Channel::Stdin, chunk.clone()),
                    &mut ws,
                    &mut wbuf,
                )
                .unwrap();
        }
        // Write as much as the socket accepts before dropping the client TCP connection.
        let _ = tokio::time::timeout(Duration::from_millis(250), io.write_all(&wbuf)).await;
        drop(io);
        drop(sender);
        let _ = conn_task.await;

        // Server MUST release BOTH connection permit (max_connections=1) and stream permit
        // (max_concurrent_streams=1) within < 1s!
        let started = std::time::Instant::now();
        let mut ok = false;
        while started.elapsed() < Duration::from_secs(1) {
            if let Ok(tcp) = TcpStream::connect(rig.handle.local_addr()).await {
                if let Ok(tls) = rig
                    .pki
                    .tls_connector(Some(&rig.pki.admin_client))
                    .connect(ServerName::try_from("localhost").unwrap(), tcp)
                    .await
                {
                    if let Ok((mut s, c)) = client_http1::handshake(TokioIo::new(tls)).await {
                        let _t = tokio::spawn(async move {
                            let _ = c.with_upgrades().await;
                        });
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/containerLogs/default/web/app")
                            .body(Empty::<Bytes>::new())
                            .unwrap();
                        if let Ok(resp) = s.send_request(req).await {
                            if resp.status() == StatusCode::OK {
                                ok = true;
                                break;
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "server failed to release connection & stream permits within 1s after client disconnect with full stdin (elapsed {:?})",
            started.elapsed()
        );

        rig.quiet_stuck_release.store(true, Ordering::SeqCst);
        rig.handle.shutdown().await;
    }

    // 13b. PTY child holding stdin open without reading -> client floods 1 MiB of stdin ->
    //      client sends channel-4 resize -> TIOCSWINSZ applies IMMEDIATELY, AND THEN child
    //      reads 100% of all 1,048,576 stdin bytes intact with ZERO silent drops!
    {
        let rig = TestRig::start(ServerLimits::default()).await;
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let total_stdin_bytes: usize = 128 * 8 * 1024;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/exec/default/web/app?command=pty-resize-drain&command=140&command=52&command={total_stdin_bytes}&input=1&output=1&tty=1"
            ))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = hyper::upgrade::on(resp).await.unwrap();

        let (wire_set, mut app_set) = ChannelSet::pair(32);
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let pump = tokio::spawn(serve_exec(
            TokioIo::new(upgraded),
            Role::Client,
            codec,
            wire_set,
            None,
            1024 * 1024,
        ));

        // Flood PTY stdin completely (128 * 8 KiB = 1 MiB >> 4 KiB PTY kernel buffer) with
        // a non-repeating pattern so any dropped or corrupted byte fails the checksum!
        let mut expected_hash: u64 = 0xcbf2_9ce4_8422_2325;
        for chunk_idx in 0..128usize {
            let mut raw = Vec::with_capacity(8 * 1024);
            for j in 0..(8 * 1024) {
                let b = ((chunk_idx * 31 + j) % 251) as u8;
                expected_hash ^= u64::from(b);
                expected_hash = expected_hash.wrapping_mul(0x0000_0100_0000_01b3);
                raw.push(b);
            }
            app_set
                .tx
                .send(ChannelMsg::Data(Channel::Stdin, Bytes::from(raw)))
                .await
                .unwrap();
        }
        // Now send channel-4 resize event; it MUST preempt the full stdin queue and apply immediately!
        app_set
            .tx
            .send(ChannelMsg::Resize(TerminalSize {
                width: 140,
                height: 52,
            }))
            .await
            .unwrap();

        let mut stdout = Vec::new();
        let mut status_payload = None;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(msg) = app_set.rx.recv().await {
                match msg {
                    ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                    ChannelMsg::Status(s) => status_payload = Some(s),
                    _ => {}
                }
            }
        })
        .await
        .expect("PTY TIOCSWINSZ resize or full 1 MiB stdin drain timed out!");
        drop(app_set.tx);
        pump.await.unwrap().unwrap();

        let out_str = String::from_utf8_lossy(&stdout);
        let want_marker =
            format!("SIZE=140x52 STDIN={total_stdin_bytes} HASH={expected_hash:016x}");
        assert!(
            out_str.contains(&want_marker),
            "expected {want_marker:?} (TIOCSWINSZ + 100% intact 1 MiB stdin), got {out_str:?}"
        );
        assert_eq!(
            status::parse_for(StreamProtocol::V5, &status_payload.unwrap()).unwrap(),
            status::Outcome::Success
        );

        rig.handle.shutdown().await;
    }
}

// -----------------------------------------------------------------------------
// 15. P1-1: Single 600 KiB WebSocket PTY stdin frame delivered 100% intact
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_pty_600kib_single_frame_zero_stdin_loss() {
    let rig = TestRig::start(ServerLimits::default()).await;
    let payload_len: usize = 600 * 1024;
    let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/exec/default/web/app?command=pty-stdin-exact&command={payload_len}&input=1&output=1&tty=1"
        ))
        .header(HOST, "localhost")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(resp).await.unwrap();

    let (wire_set, mut app_set) = ChannelSet::pair(32);
    let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
    let pump = tokio::spawn(serve_exec(
        TokioIo::new(upgraded),
        Role::Client,
        codec,
        wire_set,
        None,
        1024 * 1024,
    ));

    // Build ONE single 600 KiB WebSocket binary stdin frame (fits 1 MiB limit, > old 512 KiB cap).
    let mut expected_hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut payload = Vec::with_capacity(payload_len);
    for i in 0..payload_len {
        let b = ((i * 17 + 3) % 251) as u8;
        expected_hash ^= u64::from(b);
        expected_hash = expected_hash.wrapping_mul(0x0000_0100_0000_01b3);
        payload.push(b);
    }
    app_set
        .tx
        .send(ChannelMsg::Data(Channel::Stdin, Bytes::from(payload)))
        .await
        .unwrap();

    let mut stdout = Vec::new();
    let mut status_payload = None;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(msg) = app_set.rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                ChannelMsg::Status(s) => status_payload = Some(s),
                _ => {}
            }
        }
    })
    .await
    .expect("600 KiB single-frame PTY stdin timed out");
    drop(app_set.tx);
    pump.await.unwrap().unwrap();

    let out_str = String::from_utf8_lossy(&stdout);
    let want = format!("STDIN={payload_len} HASH={expected_hash:016x}");
    assert!(
        out_str.contains(&want),
        "600 KiB single-frame PTY stdin lost/corrupted bytes: expected {want:?}, got {out_str:?}"
    );
    assert_eq!(
        status::parse_for(StreamProtocol::V5, &status_payload.unwrap()).unwrap(),
        status::Outcome::Success
    );

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 16. P2-8: Raw SPDY upgrades require HTTP/1.1 + single non-empty Host header
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_upgrade_rejects_missing_host_and_http10_without_invoking_backend() {
    let rig = TestRig::start(ServerLimits::default()).await;
    assert_eq!(rig.exec_calls.load(Ordering::SeqCst), 0);

    // Send raw TLS HTTP requests so hyper client never auto-synthesizes a Host header.
    let cases = [
        // 1. /exec raw SPDY missing Host
        concat!(
            "POST /exec/default/web/app?command=echo&output=1 HTTP/1.1\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: SPDY/3.1\r\n",
            "X-Stream-Protocol-Version: v4.channel.k8s.io\r\n",
            "\r\n"
        ),
        // 2. /exec raw SPDY over HTTP/1.0 (even with Host)
        concat!(
            "POST /exec/default/web/app?command=echo&output=1 HTTP/1.0\r\n",
            "Host: localhost\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: SPDY/3.1\r\n",
            "X-Stream-Protocol-Version: v4.channel.k8s.io\r\n",
            "\r\n"
        ),
        // 3. /attach raw SPDY missing Host
        concat!(
            "POST /attach/default/web/app?output=1 HTTP/1.1\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: SPDY/3.1\r\n",
            "X-Stream-Protocol-Version: v4.channel.k8s.io\r\n",
            "\r\n"
        ),
        // 4. /portForward raw SPDY missing Host
        concat!(
            "POST /portForward/default/web HTTP/1.1\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: SPDY/3.1\r\n",
            "X-Stream-Protocol-Version: portforward.k8s.io\r\n",
            "\r\n"
        ),
        // 5. /portForward raw SPDY over HTTP/1.0
        concat!(
            "POST /portForward/default/web HTTP/1.0\r\n",
            "Host: localhost\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: SPDY/3.1\r\n",
            "X-Stream-Protocol-Version: portforward.k8s.io\r\n",
            "\r\n"
        ),
    ];

    for raw_req in cases {
        let tcp = TcpStream::connect(rig.handle.local_addr()).await.unwrap();
        let mut tls = rig
            .pki
            .tls_connector(Some(&rig.pki.admin_client))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(raw_req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut resp_buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut resp_buf))
            .await
            .expect("timed out reading 400 response")
            .unwrap();
        let head = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            head.starts_with("HTTP/1.1 400 ") || head.starts_with("HTTP/1.0 400 "),
            "expected 400 Bad Request for raw SPDY request {raw_req:?}, got {head:?}"
        );
    }

    assert_eq!(
        rig.exec_calls.load(Ordering::SeqCst),
        0,
        "invalid raw SPDY upgrades must NEVER invoke the backend"
    );

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 14. WebSocket portForward rejects v5 (CRI websocket.go:100) while v4 allows 128
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_ws_v5_rejected_while_v4_allows_128() {
    let rig = TestRig::start(ServerLimits::default()).await;
    let ports_127 = (1..=127)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let ports_128 = (1..=128)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let ports_129 = (1..=129)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");

    // v5.channel.k8s.io is NOT registered by upstream CRI port-forward -> 400 Bad Request!
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={ports_127}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 128 ports on v4 -> 101 Switching Protocols!
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={ports_128}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "v4.channel.k8s.io"
        );
    }

    // 129 ports on v4 -> 400 Bad Request (2*129 > 256 channel bytes)!
    {
        let (mut sender, _task) = rig.connect(Some(&rig.pki.admin_client)).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/portForward/default/web?port={ports_129}"))
            .header(HOST, "localhost")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 16. R5 P1-3: a WebSocket Close with stdin still queued for a child that never reads it
//     completes the Close handshake and releases the session's permits promptly.
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_ws_close_with_unread_stdin_releases_permits_promptly() {
    let rig = TestRig::start(ServerLimits {
        max_connections: 1,
        max_concurrent_streams: 1,
        drain_timeout: Duration::from_secs(3),
        ..ServerLimits::default()
    })
    .await;

    let log_dir = rig.log_root.join("default_web_1111-aaaa").join("app");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::write(log_dir.join("0.log"), "2026-01-01T00:00:01Z stdout F ok\n").unwrap();
    rig.log_resolver.set(
        "default",
        "web",
        "app",
        ContainerLogState {
            pod_uid: "1111-aaaa".into(),
            current_attempt: 0,
            previous_attempt: None,
            current_state: AttemptState::Running,
            previous_state: AttemptState::Terminated,
        },
    );

    let (mut sender, conn_task) = rig.connect(Some(&rig.pki.admin_client)).await;
    let req = Request::builder()
        .method(Method::GET)
        .uri("/attach/default/web/quiet-stuck?input=1&output=1")
        .header(HOST, "localhost")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());

    // 44 x 16 KiB of stdin for a child that never reads it: ~4 chunks fill the 64 KiB
    // pipe (one more blocks the stdin pump in `write_all`), 32 fill the ChannelSet and the
    // remaining ~7 queue as decoded events in the server's `PendingInbound` (below its
    // 16-event cap, so socket reads never pause and the Close behind them is read). Then
    // a normal Close.
    let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
    let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
    let chunk = Bytes::from(vec![b'C'; 16 * 1024]);
    let mut wbuf = BytesMut::new();
    for _ in 0..44 {
        codec
            .encode(
                &ChannelMsg::Data(Channel::Stdin, chunk.clone()),
                &mut ws,
                &mut wbuf,
            )
            .unwrap();
    }
    ws.encode(
        &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
        &mut wbuf,
    );
    tokio::time::timeout(Duration::from_secs(5), io.write_all(&wbuf))
        .await
        .expect("server stopped reading before the Close frame")
        .unwrap();
    io.flush().await.unwrap();

    // The Close handshake completes: the server echoes Close(1000).
    let mut rbuf = BytesMut::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            while let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                if matches!(msg, Message::Close(Some((CLOSE_NORMAL, _)))) {
                    return;
                }
            }
            assert!(
                io.read_buf(&mut rbuf).await.unwrap() > 0,
                "EOF before the Close echo"
            );
        }
    })
    .await
    .expect("Close handshake did not complete");

    // With the client still connected, the session must exit and release BOTH the
    // connection permit (max_connections=1) and the stream permit (max_concurrent_streams=1)
    // within 1s — without waiting for the child (released only after 10s) to read stdin.
    let started = std::time::Instant::now();
    let mut ok = false;
    while started.elapsed() < Duration::from_secs(1) {
        if let Ok(tcp) = TcpStream::connect(rig.handle.local_addr()).await {
            if let Ok(tls) = rig
                .pki
                .tls_connector(Some(&rig.pki.admin_client))
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
            {
                if let Ok((mut s, c)) = client_http1::handshake(TokioIo::new(tls)).await {
                    let _t = tokio::spawn(async move {
                        let _ = c.with_upgrades().await;
                    });
                    let req = Request::builder()
                        .method(Method::GET)
                        .uri("/containerLogs/default/web/app")
                        .body(Empty::<Bytes>::new())
                        .unwrap();
                    if let Ok(resp) = s.send_request(req).await {
                        if resp.status() == StatusCode::OK {
                            ok = true;
                            break;
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ok,
        "kubelet session kept its permits after the Close handshake with unread stdin queued (elapsed {:?})",
        started.elapsed()
    );

    drop(io);
    drop(sender);
    let _ = conn_task.await;
    rig.quiet_stuck_release.store(true, Ordering::SeqCst);
    rig.handle.shutdown().await;
}

/// R9 P2-2: `ScmBackend` + `ContainerLogResolver` MUST inspect the previous attempt's
/// actual drain/termination state (`previous_state`) rather than unconditionally forcing
/// `AttemptState::Terminated` on `previous=true`, keeping `--previous -f` open for
/// trailing writes while a successor attempt runs and ending cleanly once `previous_state`
/// transitions to `Terminated`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scm_backend_previous_follow_honors_previous_drain_state() {
    let rig = TestRig::start(ServerLimits {
        log_poll_interval: Duration::from_millis(20),
        ..ServerLimits::default()
    })
    .await;

    let log_dir = rig.log_root.join("default_prevscm_4444-aaaa").join("app");
    std::fs::create_dir_all(&log_dir).unwrap();
    let log0 = log_dir.join("0.log");
    let log1 = log_dir.join("1.log");
    std::fs::write(&log0, "2026-01-01T00:00:00Z stdout F prev-scm-initial\n").unwrap();
    std::fs::write(&log1, "2026-01-01T00:00:00Z stdout F current-scm-attempt\n").unwrap();

    // Attempt 1 is running while previous attempt 0 is still draining (`previous_state = Running`).
    rig.log_resolver.set(
        "default",
        "prevscm",
        "app",
        ContainerLogState {
            pod_uid: "4444-aaaa".into(),
            current_attempt: 1,
            previous_attempt: Some(0),
            current_state: AttemptState::Running,
            previous_state: AttemptState::Running,
        },
    );

    let (mut sender, task) = rig.connect(Some(&rig.pki.admin_client)).await;
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/containerLogs/default/prevscm/app?previous=true&follow=true")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();

    let first = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .unwrap()
        .expect("stream ended early")
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(first.as_ref(), b"prev-scm-initial\n");

    // Wait past `CONTAINER_STATE_CHECK_PERIOD` while `previous_state` is still Running:
    // the stream MUST stay open (never prematurely ended by `current_attempt = 1` or
    // unconditional `AttemptState::Terminated`)!
    let premature = tokio::time::timeout(
        rk_kubelet_streaming::logs::CONTAINER_STATE_CHECK_PERIOD + Duration::from_millis(250),
        body.frame(),
    )
    .await;
    assert!(
        premature.is_err(),
        "SCM --previous -f ended prematurely while previous_state was Running: {premature:?}"
    );

    // Delayed trailing write lands on attempt 0, then previous attempt finishes draining.
    {
        let mut w = OpenOptions::new().append(true).open(&log0).unwrap();
        writeln!(w, "2026-01-01T00:00:01Z stdout F prev-scm-trailing").unwrap();
        w.flush().unwrap();
    }
    rig.log_resolver.set(
        "default",
        "prevscm",
        "app",
        ContainerLogState {
            pod_uid: "4444-aaaa".into(),
            current_attempt: 1,
            previous_attempt: Some(0),
            current_state: AttemptState::Running,
            previous_state: AttemptState::Terminated,
        },
    );

    let mut rest = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                rest.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
    })
    .await
    .expect("SCM --previous -f did not end once previous_state became Terminated");
    assert_eq!(rest, "prev-scm-trailing\n");

    drop(sender);
    let _ = task.await;
    rig.handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// Serving-certificate rotation: `KubeletServer::with_serving_cert`
// -----------------------------------------------------------------------------

/// A backend for TLS-only checks (`/healthz` never reaches it).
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

/// One `GET /healthz` over an existing `connector`; returns the HTTP status,
/// server leaf certificate presented/cached, and whether TLS resumed.
async fn healthz_with_connector(
    connector: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
) -> (StatusCode, Vec<u8>, bool) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let resumed = tls.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.to_vec())
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    let _conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let _body = resp.into_body().collect().await.unwrap();
    (status, leaf, resumed)
}

/// One `GET /healthz` as `client`; returns the status and the leaf the
/// server presented in that handshake.
async fn healthz_with_peer(
    pki: &TestPki,
    addr: SocketAddr,
    client: &SignedCertificate,
) -> (StatusCode, Vec<u8>) {
    let connector = pki.tls_connector(Some(client));
    let (status, leaf, _resumed) = healthz_with_connector(&connector, addr).await;
    (status, leaf)
}

#[tokio::test]
async fn reloadable_serving_cert_resumes_mtls_without_server_session_storage() {
    let pki = TestPki::new();
    let pair = pki.tls_material();
    let mut cfg = pki.tls_material().into_rustls().unwrap();
    cfg.cert_resolver = Arc::new(ReloadableServingCert::new(pair.cert_chain, pair.key).unwrap());
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let connector = pki.tls_connector(Some(&pki.admin_client));
    for resumed in [false, true] {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let name = ServerName::try_from("localhost").unwrap();
        let (mut server, mut client) = tokio::try_join!(
            Box::pin(acceptor.accept(a)),
            Box::pin(connector.connect(name, b)),
        )
        .unwrap();
        let session = server.get_ref().1;
        assert_eq!(
            session.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            session.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
            resumed
        );
        let leaf = session.peer_certificates().unwrap().first().unwrap();
        assert_eq!(leaf.as_ref(), pki.admin_client.cert_der.as_slice());
        // Read through the post-handshake tickets before reconnecting.
        server.write_u8(1).await.unwrap();
        server.flush().await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 1);
    }
}

/// Full handshakes present the CURRENT pair of a [`ReloadableServingCert`]
/// (an established connection keeps its own); a pair whose key does not
/// match its leaf is refused and the working pair is kept; client-CA
/// verification and authn/authz are unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reloadable_serving_cert_rotates_for_new_handshakes() {
    let pki = TestPki::new();
    let next = pki
        .ca
        .sign_leaf(
            &LeafCertSpec::server(
                "kubelet-rotated",
                vec!["localhost".into()],
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            &SystemClock,
        )
        .unwrap();
    let pair = |c: &SignedCertificate| {
        (
            vec![CertificateDer::from(c.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_pkcs8_der.to_vec())),
        )
    };
    let (chain, key) = pair(&pki.server);
    let serving = Arc::new(ReloadableServingCert::new(chain, key).unwrap());
    let handle = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        Arc::new(NoBackend),
    )
    .unwrap()
    .with_serving_cert(Arc::clone(&serving))
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();
    let addr = handle.local_addr();

    // Reuse one client connector across rotation: steady-state reconnects
    // resume via stateless tickets, and rotating the serving cert must rotate
    // the ticket key so the reused connector performs a full handshake and sees
    // the new leaf instead of resuming the old serving identity.
    let reused = pki.tls_connector(Some(&pki.admin_client));
    let (status, leaf, resumed) = healthz_with_connector(&reused, addr).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(leaf, pki.server.cert_der);
    assert!(!resumed, "first handshake must be full");

    let (status, leaf, resumed) = healthz_with_connector(&reused, addr).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(leaf, pki.server.cert_der);
    assert!(resumed, "second handshake before rotation must resume");

    let (chain, key) = pair(&next);
    serving.replace(chain, key).unwrap();
    assert_eq!(
        serving.current_leaf().map(|c| c.to_vec()),
        Some(next.cert_der.clone())
    );
    let (status, leaf, resumed) = healthz_with_connector(&reused, addr).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !resumed,
        "rotation must invalidate prior TLS tickets for reused clients"
    );
    assert_eq!(
        leaf, next.cert_der,
        "reused connector must observe the rotated leaf after replacement"
    );

    let (status, leaf, resumed) = healthz_with_connector(&reused, addr).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        resumed,
        "subsequent handshake must resume under rotated key"
    );
    assert_eq!(leaf, next.cert_der);

    // Mismatched key (the old pair's key with the new leaf): refused, kept.
    let (chain, _) = pair(&next);
    let (_, old_key) = pair(&pki.server);
    assert!(serving.replace(chain, old_key).is_err());
    assert!(serving.replace(Vec::new(), pair(&next).1).is_err());
    let (status, leaf) = healthz_with_peer(&pki, addr, &pki.admin_client).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(leaf, next.cert_der);

    // Client-CA verification and authorization still apply after rotation.
    let (status, _) = healthz_with_peer(&pki, addr, &pki.nobody_client).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    handle.shutdown().await;
}

/// A file-backed identity is replaced as one value on the running listener:
/// the certificate, the client CA and the authenticator change together, an
/// invalid set changes nothing, and no connection is refused or left waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_identity_changes_certificate_and_client_ca_together() {
    let (old, new) = (TestPki::new(), TestPki::new());
    let handle = KubeletServer::new(
        NODE_NAME,
        old.tls_material(),
        old.authenticator(),
        test_authorizer(),
        Arc::new(NoBackend),
    )
    .unwrap()
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();
    let addr = handle.local_addr();
    let (status, leaf) = healthz_with_peer(&old, addr, &old.admin_client).await;
    assert_eq!(
        (status, leaf),
        (StatusCode::OK, old.server.cert_der.clone())
    );

    // The new certificate with the old key: refused, the old identity serves.
    let mixed = TlsMaterial {
        cert_chain: new.tls_material().cert_chain,
        ..old.tls_material()
    };
    assert!(handle.replace_identity(mixed, new.authenticator()).is_err());
    let (status, leaf) = healthz_with_peer(&old, addr, &old.admin_client).await;
    assert_eq!(
        (status, leaf),
        (StatusCode::OK, old.server.cert_der.clone())
    );

    handle
        .replace_identity(new.tls_material(), new.authenticator())
        .unwrap();
    for _ in 0..20 {
        let (status, leaf) = healthz_with_peer(&new, addr, &new.admin_client).await;
        assert_eq!(
            (status, leaf),
            (StatusCode::OK, new.server.cert_der.clone())
        );
    }
    // A client of the old CA is no longer let in.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let old_client = new.tls_connector(Some(&old.admin_client));
    if let Ok(mut tls) = old_client.connect(name, tcp).await {
        // TLS 1.3 reports the refused client certificate on the first read.
        let mut buf = [0_u8; 1];
        assert!(!matches!(tls.read(&mut buf).await, Ok(n) if n > 0));
    }
    handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 18. Finding (1): `/portForward` resolves & pins Pod UID before `101 Switching Protocols`
//     (upstream `pkg/kubelet/server/server.go:1251-1266`).
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_resolves_and_pins_pod_uid_before_upgrade() {
    use std::sync::{Mutex, RwLock};

    struct PinningBackend {
        current_uid: Arc<RwLock<Option<String>>>,
        observed_dial_uids: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl StreamingBackend for PinningBackend {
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
            port: u16,
        ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
            let cur = self.current_uid.read().unwrap().clone();
            let pod_uid = pod.uid.clone();
            self.observed_dial_uids
                .lock()
                .unwrap()
                .push(pod_uid.clone());
            Box::pin(async move {
                let Some(cur) = cur else {
                    return Err(BackendError::not_found("pod does not exist"));
                };
                if pod_uid.as_ref().is_some_and(|u| u != &cur) {
                    return Err(BackendError::not_found("pod not found"));
                }
                let s = StdTcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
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

    let pki = TestPki::new();
    let current_uid = Arc::new(RwLock::new(None::<String>));
    let observed_dial_uids = Arc::new(Mutex::new(Vec::new()));
    let backend: Arc<dyn StreamingBackend> = Arc::new(PinningBackend {
        current_uid: Arc::clone(&current_uid),
        observed_dial_uids: Arc::clone(&observed_dial_uids),
    });
    let handle = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap()
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();

    let send_spdy_pf = |path: String| {
        let pki = &pki;
        let addr = handle.local_addr();
        async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = pki
                .tls_connector(Some(&pki.admin_client))
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
            let task = tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri(&path)
                .header(HOST, "localhost")
                .header(CONNECTION, "Upgrade")
                .header(UPGRADE, "SPDY/3.1")
                .header("X-Stream-Protocol-Version", "portforward.k8s.io")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            (resp, task)
        }
    };

    // 1. Missing pod -> 404 BEFORE 101 Switching Protocols.
    let (resp, _t) = send_spdy_pf("/portForward/default/web".to_owned()).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 2. Wrong UID in path -> 404 BEFORE 101 Switching Protocols.
    *current_uid.write().unwrap() = Some("11111111-1111-1111-1111-111111111111".to_owned());
    let (resp, _t) =
        send_spdy_pf("/portForward/default/web/22222222-2222-2222-2222-222222222222".to_owned())
            .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 3. Path without UID resolves and pins UID-1 into the session; after pod recreation
    //    to UID-2, subsequent SPDY streams still carry UID-1 and fail with "pod not found".
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                if let Ok(n) = s.read(&mut b).await {
                    let _ = s.write_all(&b[..n]).await;
                }
            });
        }
    });

    let (resp, _t) = send_spdy_pf("/portForward/default/web".to_owned()).await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    let (session, conn) = Session::new(io, Role::Client, SessionConfig::default());
    let conn_task = tokio::spawn(conn);

    let mut s1 = spdy_pf::open(&session, echo_port, "s1").await.unwrap();
    s1.data.send(b"ok").await.unwrap();
    s1.data.close().unwrap();
    let mut got = Vec::new();
    while let Some(c) = s1.data.recv().await.unwrap() {
        got.extend_from_slice(&c);
    }
    assert_eq!(got, b"ok");

    *current_uid.write().unwrap() = Some("22222222-2222-2222-2222-222222222222".to_owned());
    let mut s2 = spdy_pf::open(&session, echo_port, "s2").await.unwrap();
    drop(s2.data.send(b"cross").await);
    drop(s2.data.close());
    let mut got2 = Vec::new();
    while let Ok(Some(c)) = s2.data.recv().await {
        got2.extend_from_slice(&c);
    }
    assert!(
        got2.is_empty(),
        "must not echo bytes from recreated pod: {got2:?}"
    );
    let mut err_buf = Vec::new();
    while let Some(c) = s2.error.recv().await.unwrap() {
        err_buf.extend_from_slice(&c);
    }
    assert!(
        String::from_utf8_lossy(&err_buf).contains("pod not found"),
        "expected 'pod not found', got {:?}",
        String::from_utf8_lossy(&err_buf)
    );
    let uids = observed_dial_uids.lock().unwrap().clone();
    assert_eq!(
        uids,
        vec![
            Some("11111111-1111-1111-1111-111111111111".to_owned()),
            Some("11111111-1111-1111-1111-111111111111".to_owned()),
        ],
        "both dials in the session must stay pinned to UID-1"
    );

    session.close();
    let _ = conn_task.await;
    handle.shutdown().await;
}

/// P1-1 regression: a port-forward session pins the selected `PodSandboxId` at
/// session creation (`kuberuntime_sandbox.go:355`), not only the Pod UID.
/// Replacing the sandbox under the SAME Pod UID must reject subsequent streams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forward_pins_sandbox_id_under_same_pod_uid() {
    use rk_kubelet_streaming::PortForwardTarget;
    use std::sync::{Mutex, RwLock};

    struct SandboxPinBackend {
        pod_uid: String,
        active_sandbox: Arc<RwLock<String>>,
        observed_sandboxes: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl StreamingBackend for SandboxPinBackend {
        fn exec<'a>(
            &'a self,
            _t: &'a ContainerRef,
            _r: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            Box::pin(async { Err(BackendError::internal("unused")) })
        }

        fn attach<'a>(
            &'a self,
            _t: &'a ContainerRef,
            _r: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            Box::pin(async { Err(BackendError::internal("unused")) })
        }

        fn resolve_port_forward_target<'a>(
            &'a self,
            pod: &'a PodRef,
        ) -> BoxFuture<'a, Result<PortForwardTarget, BackendError>> {
            let uid = self.pod_uid.clone();
            let sb = self.active_sandbox.read().unwrap().clone();
            let pod = pod.clone();
            Box::pin(async move {
                if pod.uid.as_ref().is_some_and(|u| u != &uid) {
                    return Err(BackendError::not_found("pod not found"));
                }
                Ok(PortForwardTarget {
                    pod: PodRef {
                        namespace: pod.namespace,
                        name: pod.name,
                        uid: Some(uid),
                    },
                    sandbox_id: Some(sb),
                })
            })
        }

        fn dial<'a>(
            &'a self,
            _pod: &'a PodRef,
            _port: u16,
        ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
            Box::pin(async { Err(BackendError::internal("must use dial_target")) })
        }

        fn dial_target<'a>(
            &'a self,
            target: &'a PortForwardTarget,
            port: u16,
        ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
            let cur_sb = self.active_sandbox.read().unwrap().clone();
            let uid = self.pod_uid.clone();
            self.observed_sandboxes
                .lock()
                .unwrap()
                .push(target.sandbox_id.clone());
            let target = target.clone();
            Box::pin(async move {
                if target.pod.uid.as_deref() != Some(uid.as_str()) {
                    return Err(BackendError::not_found("pod not found"));
                }
                if target.sandbox_id.as_deref() != Some(cur_sb.as_str()) {
                    return Err(BackendError::internal("pod sandbox replaced"));
                }
                let s = StdTcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
                Ok(OwnedFd::from(s))
            })
        }

        fn log_target(
            &self,
            _t: &ContainerRef,
            _p: bool,
        ) -> Result<ConfinedLogTarget, BackendError> {
            Err(BackendError::not_found("unused"))
        }
    }

    let active_sandbox = Arc::new(RwLock::new("sb-gen-1".to_owned()));
    let observed_sandboxes = Arc::new(Mutex::new(Vec::new()));
    let backend = Arc::new(SandboxPinBackend {
        pod_uid: "11111111-1111-1111-1111-111111111111".to_owned(),
        active_sandbox: Arc::clone(&active_sandbox),
        observed_sandboxes: Arc::clone(&observed_sandboxes),
    });
    let pki = TestPki::new();
    let handle = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap()
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();

    let (echo_port, echo_task) = spawn_echo_server(b"SB1:").await;
    let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
    let tls = pki
        .tls_connector(Some(&pki.admin_client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    let _conn_task = tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/portForward/default/web/11111111-1111-1111-1111-111111111111")
        .header(HOST, "localhost")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "SPDY/3.1")
        .header("X-Stream-Protocol-Version", SPDY_PF_V1)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    let (session, spdy_conn) = Session::new(io, Role::Client, SessionConfig::default());
    let spdy_task = tokio::spawn(spdy_conn);

    // Stream 1 reaches sb-gen-1.
    let mut s1 = spdy_pf::open(&session, echo_port, "s1").await.unwrap();
    s1.data.send(b"ok").await.unwrap();
    s1.data.close().unwrap();
    let mut got1 = Vec::new();
    while let Some(c) = s1.data.recv().await.unwrap() {
        got1.extend_from_slice(&c);
    }
    assert_eq!(got1, b"SB1:ok");

    // Replace sandbox under the SAME Pod UID -> stream 2 MUST fail!
    *active_sandbox.write().unwrap() = "sb-gen-2".to_owned();
    let mut s2 = spdy_pf::open(&session, echo_port, "s2").await.unwrap();
    drop(s2.data.send(b"hijack").await);
    drop(s2.data.close());
    let mut got2 = Vec::new();
    while let Ok(Some(c)) = s2.data.recv().await {
        got2.extend_from_slice(&c);
    }
    assert!(
        got2.is_empty(),
        "replacement sandbox must not receive stream"
    );
    let mut err2 = Vec::new();
    while let Some(c) = s2.error.recv().await.unwrap() {
        err2.extend_from_slice(&c);
    }
    assert!(
        String::from_utf8_lossy(&err2).contains("pod sandbox replaced"),
        "expected sandbox replaced error, got {:?}",
        String::from_utf8_lossy(&err2)
    );
    assert_eq!(
        *observed_sandboxes.lock().unwrap(),
        vec![Some("sb-gen-1".to_owned()), Some("sb-gen-1".to_owned())]
    );

    session.close();
    let _ = spdy_task.await;
    echo_task.abort();
    handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// 11. HTTP/1.1 keep-alive & RFC 9110 zstd/gzip response compression
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_compression_and_keep_alive_across_endpoints() {
    use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, VARY};

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("helper.sock");
    let log_root = dir.path().join("pods");
    let cgroup_root = dir.path().join("cgroup");
    std::fs::create_dir_all(&log_root).unwrap();
    std::fs::create_dir_all(&cgroup_root).unwrap();

    // Seed node + 20 pods x 2 containers for realistic /metrics/resource and /stats/summary sizes.
    std::fs::write(
        cgroup_root.join("cpu.stat"),
        "usage_usec 125000000\nuser_usec 100000000\nsystem_usec 25000000\n",
    )
    .unwrap();
    std::fs::write(cgroup_root.join("memory.current"), "4294967296\n").unwrap();
    std::fs::write(cgroup_root.join("memory.stat"), "inactive_file 536870912\n").unwrap();

    let mut pods = Vec::with_capacity(20);
    for i in 0..20usize {
        let mut containers = Vec::with_capacity(2);
        for (c_idx, cname) in ["app", "sidecar"].iter().enumerate() {
            let rel = PathBuf::from(format!("kubepods/pod-{i:02}/{cname}"));
            let full = cgroup_root.join(&rel);
            std::fs::create_dir_all(&full).unwrap();
            std::fs::write(
                full.join("cpu.stat"),
                format!("usage_usec {}\n", 1_000_000 + i * 50_000 + c_idx * 10_000),
            )
            .unwrap();
            std::fs::write(
                full.join("memory.current"),
                format!("{}\n", 64_000_000 + i * 1_000_000 + c_idx * 500_000),
            )
            .unwrap();
            std::fs::write(
                full.join("memory.stat"),
                format!("inactive_file {}\n", 4_000_000 + i * 100_000),
            )
            .unwrap();
            containers.push(ContainerCgroupEntry {
                name: (*cname).to_owned(),
                cgroup_rel_path: rel,
                start_time_seconds: Some(1_710_000_000.0 + (i as f64)),
            });
        }
        pods.push(PodCgroupEntry {
            namespace: format!("team-{}", i % 4),
            name: format!("workload-deployment-7f8b9c-{i:04}"),
            cgroup_rel_path: None,
            containers,
        });
    }

    let helper = HelperServer::bind(&sock_path, Arc::new(RealScmHelper::new())).unwrap();
    let log_resolver = Arc::new(InMemoryLogResolver::new());
    let backend = Arc::new(ScmBackend::new(&sock_path, &log_root, log_resolver.clone()));
    let pki = TestPki::new();
    let stats = CgroupV2StatsSource::new(&cgroup_root)
        .with_pods(pods)
        .into_arc();

    // Seed small (<512 B), medium (~8 KiB), and large (~128 KiB streaming) container logs.
    let register_log = |pod: &str, uid: &str, content: &str| {
        let p = log_root.join(format!("default_{pod}_{uid}")).join("app");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("0.log"), content).unwrap();
        log_resolver.set(
            "default",
            pod,
            "app",
            ContainerLogState {
                pod_uid: uid.to_owned(),
                current_attempt: 0,
                previous_attempt: None,
                current_state: AttemptState::Running,
                previous_state: AttemptState::Terminated,
            },
        );
    };
    register_log("tiny", "aaaa-0001", "2026-01-01T00:00:01Z stdout F small\n");
    let med_line = "2026-01-01T00:00:01Z stdout F request completed status=200 latency_ms=12 path=/api/v1/pods\n";
    register_log("medium", "aaaa-0002", &med_line.repeat(120));
    let big_line = "2026-01-01T00:00:01Z stdout F streaming-log-payload-0123456789abcdef worker=node-1 ok=true\n";
    register_log("large", "aaaa-0003", &big_line.repeat(2_000));

    let handle = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap()
    .with_stats(stats)
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();

    // Establish ONE TLS + HTTP/1.1 connection and reuse it across all requests.
    let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
    let tls = pki
        .tls_connector(Some(&pki.admin_client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    async fn send(
        sender: &mut client_http1::SendRequest<Empty<Bytes>>,
        method: Method,
        uri: &str,
        accept_encoding: Option<&str>,
    ) -> (StatusCode, http::HeaderMap, Bytes) {
        sender.ready().await.unwrap();
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(HOST, "localhost");
        if let Some(ae) = accept_encoding {
            b = b.header(ACCEPT_ENCODING, ae);
        }
        let resp = sender
            .send_request(b.body(Empty::<Bytes>::new()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body)
    }

    fn decode(enc: &str, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        match enc {
            "zstd" => {
                zstd::stream::read::Decoder::new(data)
                    .unwrap()
                    .read_to_end(&mut out)
                    .unwrap();
            }
            "gzip" => {
                flate2::read::MultiGzDecoder::new(data)
                    .read_to_end(&mut out)
                    .unwrap();
            }
            other => panic!("unexpected encoding {other}"),
        }
        out
    }

    // 1. /metrics/resource: identity vs zstd vs gzip on the SAME keep-alive connection.
    let (st, h_raw, raw_metrics) = send(&mut sender, Method::GET, "/metrics/resource", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h_raw.get(CONTENT_ENCODING).is_none());
    assert_eq!(h_raw.get(VARY).unwrap(), "Accept-Encoding");
    assert!(raw_metrics.len() >= 512);

    let (st, h_zstd, zstd_metrics) = send(
        &mut sender,
        Method::GET,
        "/metrics/resource",
        Some("zstd, gzip"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h_zstd.get(CONTENT_ENCODING).unwrap(), "zstd");
    assert_eq!(h_zstd.get(VARY).unwrap(), "Accept-Encoding");
    assert_eq!(
        h_zstd
            .get(CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<usize>()
            .unwrap(),
        zstd_metrics.len()
    );
    assert_eq!(decode("zstd", &zstd_metrics), raw_metrics.as_ref());
    assert!(
        zstd_metrics.len() * 5 <= raw_metrics.len(),
        "expected >=80% zstd reduction on /metrics/resource: raw={} wire={}",
        raw_metrics.len(),
        zstd_metrics.len()
    );

    let (st, h_gzip, gzip_metrics) = send(
        &mut sender,
        Method::GET,
        "/metrics/resource",
        Some("zstd;q=0, gzip"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h_gzip.get(CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(h_gzip.get(VARY).unwrap(), "Accept-Encoding");
    assert_eq!(decode("gzip", &gzip_metrics), raw_metrics.as_ref());
    assert!(
        gzip_metrics.len() * 5 <= raw_metrics.len(),
        "expected >=80% gzip reduction on /metrics/resource: raw={} wire={}",
        raw_metrics.len(),
        gzip_metrics.len()
    );

    // 2. /stats/summary: identity vs zstd vs gzip (GET & POST) on the SAME connection.
    let (st, _, raw_summary) = send(&mut sender, Method::GET, "/stats/summary", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(raw_summary.len() >= 512);

    let (st, h_sz, zstd_summary) = send(
        &mut sender,
        Method::GET,
        "/stats/summary",
        Some("gzip, zstd"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h_sz.get(CONTENT_ENCODING).unwrap(), "zstd");
    assert_eq!(h_sz.get(VARY).unwrap(), "Accept-Encoding");
    let dec_sz = decode("zstd", &zstd_summary);
    // Validate JSON parses cleanly and carries all 20 pods (timestamps may tick by 1s).
    assert!(dec_sz.starts_with(b"{\"node\":"));
    assert!(
        zstd_summary.len() * 5 <= raw_summary.len(),
        "expected >=80% zstd reduction on /stats/summary: raw={} wire={}",
        raw_summary.len(),
        zstd_summary.len()
    );

    let (st, h_sg, gzip_summary) =
        send(&mut sender, Method::POST, "/stats/summary", Some("x-gzip")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h_sg.get(CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(h_sg.get(VARY).unwrap(), "Accept-Encoding");
    let dec_sg = decode("gzip", &gzip_summary);
    assert!(dec_sg.starts_with(b"{\"node\":"));
    assert!(
        gzip_summary.len() * 5 <= raw_summary.len(),
        "expected >=80% gzip reduction on /stats/summary: raw={} wire={}",
        raw_summary.len(),
        gzip_summary.len()
    );
    eprintln!(
        "wire reduction: /metrics/resource raw={}B zstd={}B ({:.1}%) gzip={}B ({:.1}%) | /stats/summary raw={}B zstd={}B ({:.1}%) gzip={}B ({:.1}%)",
        raw_metrics.len(),
        zstd_metrics.len(),
        100.0 * (1.0 - (zstd_metrics.len() as f64) / (raw_metrics.len() as f64)),
        gzip_metrics.len(),
        100.0 * (1.0 - (gzip_metrics.len() as f64) / (raw_metrics.len() as f64)),
        raw_summary.len(),
        zstd_summary.len(),
        100.0 * (1.0 - (zstd_summary.len() as f64) / (raw_summary.len() as f64)),
        gzip_summary.len(),
        100.0 * (1.0 - (gzip_summary.len() as f64) / (raw_summary.len() as f64)),
    );

    for coding in ["gzip", "zstd"] {
        let (status, headers, wire) = send(
            &mut sender,
            Method::GET,
            "/metrics",
            Some(&format!("{coding}, identity;q=0")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get(CONTENT_ENCODING).unwrap(), coding);
        assert_eq!(headers.get(VARY).unwrap(), "Accept-Encoding");
        assert!(!decode(coding, &wire).is_empty());
    }

    // 3. RFC 9110 `q=0` rejections -> 406 Not Acceptable + Vary: Accept-Encoding.
    for path in [
        "/metrics",
        "/metrics/resource",
        "/stats/summary",
        "/containerLogs/default/tiny/app",
    ] {
        let (st, h, _) = send(&mut sender, Method::GET, path, Some("*;q=0")).await;
        assert_eq!(st, StatusCode::NOT_ACCEPTABLE, "{path}");
        assert_eq!(h.get(VARY).unwrap(), "Accept-Encoding");
    }

    // 4. Non-follow /containerLogs: tiny (<512 B), forced tiny, medium (buffered), large (>64 KiB streaming).
    let (st, h_tiny, body_tiny) = send(
        &mut sender,
        Method::GET,
        "/containerLogs/default/tiny/app",
        Some("zstd, gzip"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(h_tiny.get(CONTENT_ENCODING).is_none());
    assert_eq!(h_tiny.get(VARY).unwrap(), "Accept-Encoding");
    assert_eq!(body_tiny.as_ref(), b"small\n");

    let (st, h_tiny_f, body_tiny_f) = send(
        &mut sender,
        Method::GET,
        "/containerLogs/default/tiny/app",
        Some("zstd, identity;q=0"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h_tiny_f.get(CONTENT_ENCODING).unwrap(), "zstd");
    assert_eq!(h_tiny_f.get(VARY).unwrap(), "Accept-Encoding");
    assert_eq!(decode("zstd", &body_tiny_f), b"small\n");

    let expected_med = "request completed status=200 latency_ms=12 path=/api/v1/pods\n".repeat(120);
    for (ae, enc) in [("zstd, gzip", "zstd"), ("gzip", "gzip")] {
        let (st, h, wire) = send(
            &mut sender,
            Method::GET,
            "/containerLogs/default/medium/app",
            Some(ae),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(h.get(CONTENT_ENCODING).unwrap(), enc);
        assert_eq!(h.get(VARY).unwrap(), "Accept-Encoding");
        assert!(h.get(CONTENT_LENGTH).is_some());
        assert_eq!(decode(enc, &wire), expected_med.as_bytes());
        assert!(wire.len() * 5 <= expected_med.len());
    }

    let expected_large =
        "streaming-log-payload-0123456789abcdef worker=node-1 ok=true\n".repeat(2_000);
    assert!(expected_large.len() > 64 * 1024);
    for (ae, enc) in [("zstd, gzip", "zstd"), ("gzip", "gzip")] {
        let (st, h, wire) = send(
            &mut sender,
            Method::GET,
            "/containerLogs/default/large/app",
            Some(ae),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(h.get(CONTENT_ENCODING).unwrap(), enc);
        assert_eq!(h.get(VARY).unwrap(), "Accept-Encoding");
        assert_eq!(decode(enc, &wire), expected_large.as_bytes());
        assert!(wire.len() * 5 <= expected_large.len());
    }

    // 5. follow=true rejects identity;q=0 with 406 cleanly on the same connection.
    let (st, h_f406, _) = send(
        &mut sender,
        Method::GET,
        "/containerLogs/default/tiny/app?follow=true",
        Some("zstd, identity;q=0"),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_ACCEPTABLE);
    assert_eq!(h_f406.get(VARY).unwrap(), "Accept-Encoding");

    // 6. Final /healthz confirms the single keep-alive TLS connection is still alive and healthy.
    let (st, _, healthz) = send(&mut sender, Method::GET, "/healthz", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(healthz.as_ref(), b"ok");

    drop(sender);
    let _ = conn_task.await;
    drop(helper);
    handle.shutdown().await;
}

// -----------------------------------------------------------------------------
// F-059: one X.509 memo per kubelet TLS connection.
// -----------------------------------------------------------------------------

/// Authenticates the client certificate through the connection's memo
/// ([`X509Authenticator::authenticate_der_cached`], the API server path) at
/// `clock`, recording `(memo address, full verifications)` per request.
struct MemoAuthn {
    x509: X509Authenticator,
    clock: Arc<rk_authn::FixedClock>,
    seen: std::sync::Mutex<Vec<(usize, u64)>>,
}

impl MemoAuthn {
    fn last(&self) -> (usize, u64) {
        *self
            .seen
            .lock()
            .unwrap()
            .last()
            .expect("a request was authenticated")
    }
}

impl KubeletAuthenticator for MemoAuthn {
    fn authenticate(&self, creds: &KubeletCredentials<'_>) -> Result<Identity, String> {
        let memo = creds.x509_cache.ok_or("no per-connection X.509 memo")?;
        let (leaf, intermediates) = creds
            .client_cert_chain
            .split_first()
            .ok_or("no client certificate")?;
        let res = self
            .x509
            .authenticate_der_cached(memo, leaf, intermediates, &*self.clock, |id| id)
            .map_err(|e| e.to_string());
        self.seen
            .lock()
            .unwrap()
            .push((std::ptr::from_ref(memo).addr(), memo.full_verifications()));
        res
    }
}

/// One mTLS HTTP/1.1 keep-alive connection presenting `client`.
async fn keep_alive_conn(
    pki: &TestPki,
    addr: SocketAddr,
    client: &SignedCertificate,
) -> client_http1::SendRequest<Empty<Bytes>> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = pki
        .tls_connector(Some(client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    drop(tokio::spawn(async move {
        let _ = conn.await;
    }));
    sender
}

/// `GET /healthz` on `conn`, draining the body so the connection is reused.
async fn healthz_on(conn: &mut client_http1::SendRequest<Empty<Bytes>>) -> StatusCode {
    conn.ready().await.unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header(HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = conn.send_request(req).await.unwrap();
    let status = resp.status();
    drop(resp.into_body().collect().await);
    status
}

/// F-059: the kubelet endpoint hands every request the memo of ITS TLS
/// connection: repeated requests on one connection verify the chain once;
/// a different certificate on a new connection gets its own memo; a chain
/// past its validity window, or one whose CA was removed, is rejected on
/// every request and never served from the memo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kubelet_x509_memo_is_per_connection_and_never_serves_an_invalid_chain() {
    let pki = TestPki::new();
    let now = rk_authn::Clock::now_unix_secs(&SystemClock);
    let authn = Arc::new(MemoAuthn {
        x509: X509Authenticator::new(
            rk_authn::CaBundle::from_single_der(pki.ca.cert_der()).unwrap(),
        ),
        clock: Arc::new(rk_authn::FixedClock::new(now)),
        seen: std::sync::Mutex::default(),
    });
    let handle = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        Arc::clone(&authn) as Arc<dyn KubeletAuthenticator>,
        test_authorizer(),
        Arc::new(NoBackend),
    )
    .unwrap()
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();
    let addr = handle.local_addr();

    // One connection: verified once, then served from its memo.
    let mut admin = keep_alive_conn(&pki, addr, &pki.admin_client).await;
    for _ in 0..3 {
        assert_eq!(healthz_on(&mut admin).await, StatusCode::OK);
    }
    let (admin_memo, verified) = authn.last();
    assert_eq!(verified, 1, "one chain verification per connection");
    assert!(
        authn
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|&(m, _)| m == admin_memo),
        "every request of a connection uses its memo"
    );

    // Another certificate on a new connection: a separate memo.
    let mut other = keep_alive_conn(&pki, addr, &pki.healthz_only_client).await;
    assert_eq!(healthz_on(&mut other).await, StatusCode::OK);
    let (other_memo, verified) = authn.last();
    assert_ne!(
        other_memo, admin_memo,
        "memos are never shared across connections"
    );
    assert_eq!(verified, 1);
    assert_eq!(healthz_on(&mut admin).await, StatusCode::OK);
    assert_eq!(
        authn.last(),
        (admin_memo, 1),
        "untouched by the other connection"
    );

    // Past the chain's notAfter: rejected on every request, never the memo.
    authn.clock.set(pki.admin_client.not_after_unix + 1);
    for n in 2..4 {
        assert_eq!(
            healthz_on(&mut admin).await,
            StatusCode::UNAUTHORIZED,
            "an expired chain is never served from the memo"
        );
        assert_eq!(authn.last(), (admin_memo, n), "re-verified, not memoized");
    }

    // The issuing CA removed (revoked trust): rejected, never the memo.
    authn.clock.set(now);
    let other_ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    authn
        .x509
        .reload_ca_bundle(rk_authn::CaBundle::from_single_der(other_ca.cert_der()).unwrap());
    assert_eq!(
        healthz_on(&mut other).await,
        StatusCode::UNAUTHORIZED,
        "a chain whose CA is no longer trusted is never served from the memo"
    );
    assert_eq!(authn.last(), (other_memo, 2));
    handle.shutdown().await;
}

/// N0 (`proofs/n0_cri_security.lean`): end-to-end TLS kubelet streaming server
/// reverse-proxying `/exec` and `/portForward` to a loopback CRI streaming server
/// while stripping sensitive request/response headers, refusing SSRF URLs, and
/// refusing `302` redirects.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cri_streaming_proxy_tunnels_and_enforces_security_invariants() {
    use hyper::server::conn::http1 as server_http1;
    use hyper::service::service_fn;
    use rk_kubelet_streaming::StreamProxyKind;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[derive(Clone)]
    struct CriProxyBackend {
        exec_url: String,
        pf_url: String,
        ssrf_url: String,
        redirect_url: String,
    }

    impl StreamingBackend for CriProxyBackend {
        fn exec<'a>(
            &'a self,
            _target: &'a ContainerRef,
            _req: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            Box::pin(async { Err(BackendError::internal("local exec must not be called")) })
        }
        fn attach<'a>(
            &'a self,
            _target: &'a ContainerRef,
            _req: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            Box::pin(async { Err(BackendError::internal("local attach must not be called")) })
        }
        fn dial<'a>(
            &'a self,
            _pod: &'a PodRef,
            _port: u16,
        ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
            Box::pin(async { Err(BackendError::internal("local dial must not be called")) })
        }
        fn log_target(
            &self,
            _target: &ContainerRef,
            _previous: bool,
        ) -> Result<ConfinedLogTarget, BackendError> {
            Err(BackendError::not_found("unused"))
        }
        fn stream_proxy_url<'a>(
            &'a self,
            kind: StreamProxyKind<'a>,
        ) -> BoxFuture<'a, Result<Option<String>, BackendError>> {
            let url = match kind {
                StreamProxyKind::Exec { target, .. } => match target.container.as_str() {
                    "ssrf" => self.ssrf_url.clone(),
                    "redir" => self.redirect_url.clone(),
                    _ => self.exec_url.clone(),
                },
                StreamProxyKind::Attach { .. } => self.exec_url.clone(),
                StreamProxyKind::PortForward { .. } => self.pf_url.clone(),
            };
            Box::pin(async move { Ok(Some(url)) })
        }
    }

    // Start a mock loopback CRI streaming HTTP/1.1 server.
    let cri_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cri_addr = cri_listener.local_addr().unwrap();
    let seen_paths: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_paths_srv = Arc::clone(&seen_paths);
    let cri_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = cri_listener.accept().await {
            let seen = Arc::clone(&seen_paths_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let path_q = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_owned())
                            .unwrap_or_default();
                        seen.lock().unwrap().push(path_q.clone());

                        // Prove sensitive client headers were stripped and Host rewritten.
                        assert!(
                            req.headers().get("authorization").is_none(),
                            "Authorization header leaked to CRI streaming server"
                        );
                        assert!(
                            req.headers().get("cookie").is_none(),
                            "Cookie header leaked to CRI streaming server"
                        );
                        assert_eq!(
                            req.headers().get("host").and_then(|v| v.to_str().ok()),
                            Some(cri_addr.to_string().as_str())
                        );

                        if path_q.starts_with("/redirect/") {
                            let resp = http::Response::builder()
                                .status(StatusCode::FOUND)
                                .header("location", "http://169.254.169.254:80/evil")
                                .body(http_body_util::Full::new(Bytes::from_static(b"redirect")))
                                .unwrap();
                            return Ok::<_, core::convert::Infallible>(resp);
                        }

                        let on_upgrade = hyper::upgrade::on(req);
                        tokio::spawn(async move {
                            if let Ok(upgraded) = on_upgrade.await {
                                let mut io = TokioIo::new(upgraded);
                                let mut buf = [0u8; 64];
                                if let Ok(n) = io.read(&mut buf).await {
                                    let mut reply = b"echo:".to_vec();
                                    reply.extend_from_slice(&buf[..n]);
                                    let _ = io.write_all(&reply).await;
                                    let _ = io.shutdown().await;
                                }
                            }
                        });

                        let resp = http::Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header("upgrade", "websocket")
                            .header("connection", "Upgrade")
                            .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                            .header("sec-websocket-protocol", "v5.channel.k8s.io")
                            // Forbidden header: kubelet proxy must strip it!
                            .header("set-cookie", "evil=1")
                            .body(http_body_util::Full::new(Bytes::new()))
                            .unwrap();
                        Ok::<_, core::convert::Infallible>(resp)
                    }
                });
                let _ = server_http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let pki = TestPki::new();
    let backend = Arc::new(CriProxyBackend {
        exec_url: format!("http://{cri_addr}/exec/tok-exec"),
        pf_url: format!("http://{cri_addr}/portforward/tok-pf"),
        ssrf_url: "http://169.254.169.254:80/latest/meta-data".to_owned(),
        redirect_url: format!("http://{cri_addr}/redirect/tok-redir"),
    });
    let handle = KubeletServer::new(
        NODE_NAME,
        pki.tls_material(),
        pki.authenticator(),
        test_authorizer(),
        backend,
    )
    .unwrap()
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();
    let addr = handle.local_addr();

    let send_ws = |path: &str, proto: &str| {
        let pki_ref = &pki;
        let path = path.to_owned();
        let proto = proto.to_owned();
        async move {
            let connector = pki_ref.tls_connector(Some(&pki_ref.admin_client));
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
            let conn_task = tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });
            let req = Request::builder()
                .method(Method::GET)
                .uri(&path)
                .header("host", "localhost")
                .header("upgrade", "websocket")
                .header("connection", "Upgrade")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-protocol", &proto)
                .header("authorization", "Bearer must-not-leak")
                .header("cookie", "sid=must-not-leak")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            (resp, conn_task)
        }
    };

    // 1. Exec WebSocket reverse proxy: bidirectional tunnel + Set-Cookie stripped.
    let (resp, conn_task) = send_ws(
        "/exec/default/demo/app?command=sh&input=1&output=1",
        "v5.channel.k8s.io",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert!(
        resp.headers().get("set-cookie").is_none(),
        "forbidden Set-Cookie header must be stripped from 101 response"
    );
    let upgraded = hyper::upgrade::on(resp).await.unwrap();
    let mut io = TokioIo::new(upgraded);
    io.write_all(b"ping-cri").await.unwrap();
    let mut echoed = Vec::new();
    io.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"echo:ping-cri");
    conn_task.abort();

    // 2. PortForward WebSocket reverse proxy: propagates numeric port query params.
    let (resp, conn_task) = send_ws(
        "/portForward/default/demo?port=8080&port=8443",
        "v4.channel.k8s.io",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(resp).await.unwrap();
    let mut io = TokioIo::new(upgraded);
    io.write_all(b"pf-ok").await.unwrap();
    let mut echoed = Vec::new();
    io.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"echo:pf-ok");
    conn_task.abort();
    assert!(
        seen_paths
            .lock()
            .unwrap()
            .iter()
            .any(|p| p == "/portforward/tok-pf?port=8080&port=8443"),
        "expected port query params forwarded to CRI portforward endpoint, saw {:?}",
        *seen_paths.lock().unwrap()
    );

    // 3. SSRF target rejected before dialing.
    let (resp, conn_task) = send_ws(
        "/exec/default/demo/ssrf?command=sh&output=1",
        "v5.channel.k8s.io",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    conn_task.abort();

    // 4. Upstream 302 redirect rejected with 502 and never followed.
    let (resp, conn_task) = send_ws(
        "/exec/default/demo/redir?command=sh&output=1",
        "v5.channel.k8s.io",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(resp.headers().get("location").is_none());
    conn_task.abort();

    handle.shutdown().await;
    cri_task.abort();
}
