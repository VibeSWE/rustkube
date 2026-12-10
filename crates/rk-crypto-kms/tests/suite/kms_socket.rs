//! The gRPC-over-HTTP/2 Unix-socket KMS v2 transport against an *independent* HTTP/2
//! implementation (`h2` on `tokio`) standing in for an unmodified upstream gRPC plugin:
//! `/v2.KeyManagementService/{Status,Encrypt,Decrypt}` round trips, multi-frame
//! messages, trailers-only errors, one absolute deadline over connect / writes / reads,
//! and errors that never carry text received from the plugin.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_crypto_kms::kmsv2::proto;
use rk_crypto_kms::{
    Annotations, KmsEncryptResponse, KmsEnvelopeOptions, KmsError, KmsErrorKind, KmsMethod,
    KmsProvider, KmsStatus, KmsTransport, KmsV2UnixSocketProvider, LocalKms, Transformer,
    UnixSocketTransport,
};
use rk_store_api::{KvStore, TxnRequest};
use zeroize::Zeroizing;

use crate::common::{
    MARKER, block_on, committed, contains, key, local_kms, mem_store, secret_key, secret_value,
    secrets,
};

fn socket_path(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rk-kms-h2-{name}-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("kms.sock")
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(f)
        .unwrap();
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Mode {
    /// Answers every call (headers, DATA, trailers).
    Normal,
    /// Fails every call with `PERMISSION_DENIED` and a `grpc-message` carrying
    /// [`MARKER`] (headers, then trailers).
    Leaky,
    /// Fails every call with a trailers-only `NOT_FOUND` response.
    TrailersOnly,
    /// Accepts the stream, reads the request, never answers.
    Stall,
    /// Enforces the propagated `grpc-timeout` like grpc-go: `RST_STREAM(CANCEL)` once
    /// it expires.
    CancelAtDeadline,
    /// `RST_STREAM(CANCEL)` right away (not a deadline).
    CancelNow,
}

/// Request metadata the server saw (to prove the client speaks real gRPC).
#[derive(Clone, Debug, Default)]
struct Seen {
    path: String,
    content_type: String,
    te: String,
    grpc_timeout: String,
    body_len: usize,
}

type SeenLog = Arc<Mutex<Vec<Seen>>>;

/// An `h2` gRPC server on `path` serving `kms` (runs until the test binary exits).
fn serve_h2(path: &Path, kms: Arc<dyn KmsProvider>, mode: Mode) -> SeenLog {
    let listener = UnixListener::bind(path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let seen = SeenLog::default();
    let log = Arc::clone(&seen);
    spawn("h2-kms-plugin", move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::UnixListener::from_std(listener).unwrap();
            loop {
                let Ok((io, _)) = listener.accept().await else {
                    continue;
                };
                let (kms, log) = (Arc::clone(&kms), Arc::clone(&log));
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(io).await else {
                        return;
                    };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        tokio::spawn(handle(
                            req,
                            respond,
                            Arc::clone(&kms),
                            mode,
                            Arc::clone(&log),
                        ));
                    }
                });
            }
        });
    });
    seen
}

fn header(req: &http::Request<h2::RecvStream>, name: &str) -> String {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn grpc_code(e: &KmsError) -> u32 {
    match e.kind() {
        KmsErrorKind::UnknownKeyId => 5,
        _ => 14,
    }
}

fn dispatch(kms: &dyn KmsProvider, path: &str, msg: &[u8]) -> Result<Vec<u8>, u32> {
    match KmsMethod::from_grpc_path(path) {
        Some(KmsMethod::Status) => kms
            .status()
            .map(|s| proto::encode_status_response(&s))
            .map_err(|e| grpc_code(&e)),
        Some(KmsMethod::Encrypt) => {
            let (pt, uid) = proto::decode_encrypt_request(msg).map_err(|_bad| 3u32)?;
            kms.encrypt(&uid, &pt)
                .map(|r| proto::encode_encrypt_response(&r))
                .map_err(|e| grpc_code(&e))
        }
        Some(KmsMethod::Decrypt) => {
            let r = proto::decode_decrypt_request(msg).map_err(|_bad| 3u32)?;
            kms.decrypt(&r.uid, &r.ciphertext, &r.key_id, &r.annotations)
                .map(|pt| proto::encode_decrypt_response(&pt).to_vec())
                .map_err(|e| grpc_code(&e))
        }
        None => Err(12),
    }
}

fn grpc_status(code: u32, message: Option<&str>) -> http::HeaderMap {
    let mut h = http::HeaderMap::new();
    h.insert("grpc-status", code.to_string().parse().unwrap());
    if let Some(m) = message {
        h.insert("grpc-message", m.parse().unwrap());
    }
    h
}

async fn handle(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    kms: Arc<dyn KmsProvider>,
    mode: Mode,
    log: SeenLog,
) {
    let path = req.uri().path().to_owned();
    let mut seen = Seen {
        path: path.clone(),
        content_type: header(&req, "content-type"),
        te: header(&req, "te"),
        grpc_timeout: header(&req, "grpc-timeout"),
        body_len: 0,
    };
    let mut body = req.into_body();
    let mut buf = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        buf.extend_from_slice(&chunk);
    }
    seen.body_len = buf.len();
    log.lock().unwrap().push(seen);
    // gRPC length-prefixed message: uncompressed flag + u32 big-endian length.
    assert_eq!(buf[0], 0, "uncompressed");
    let len = u32::from_be_bytes(buf[1..5].try_into().unwrap()) as usize;
    assert_eq!(buf.len(), 5 + len, "exactly one message");
    let msg = &buf[5..];

    let ok = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    match mode {
        Mode::Stall => std::future::pending::<()>().await,
        Mode::CancelAtDeadline => {
            let ms: u64 = log
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .grpc_timeout
                .trim_end_matches('m')
                .parse()
                .unwrap();
            // Blocking sleep is fine: this test server handles one call at a time.
            thread::sleep(Duration::from_millis(ms));
            respond.send_reset(h2::Reason::CANCEL);
        }
        Mode::CancelNow => respond.send_reset(h2::Reason::CANCEL),
        Mode::Leaky => {
            let mut s = respond.send_response(ok, false).unwrap();
            let leak = format!("denied: plaintext={MARKER} \u{1b}[31m");
            s.send_trailers(grpc_status(7, Some(&leak))).unwrap();
        }
        Mode::TrailersOnly => {
            let r = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .header("grpc-status", "5")
                .header("grpc-message", MARKER)
                .body(())
                .unwrap();
            respond.send_response(r, true).unwrap();
        }
        Mode::Normal => match dispatch(&*kms, &path, msg) {
            Ok(out) => {
                let mut s = respond.send_response(ok, false).unwrap();
                let mut framed = Vec::with_capacity(out.len() + 5);
                framed.push(0);
                framed.extend_from_slice(&u32::try_from(out.len()).unwrap().to_be_bytes());
                framed.extend_from_slice(&out);
                s.send_data(Bytes::from(framed), false).unwrap();
                s.send_trailers(grpc_status(0, None)).unwrap();
            }
            Err(code) => {
                let mut s = respond.send_response(ok, false).unwrap();
                s.send_trailers(grpc_status(code, Some("upstream detail")))
                    .unwrap();
            }
        },
    }
}

#[test]
fn grpc_h2_plugin_roundtrip_health_and_key_rotation() {
    let path = socket_path("ok");
    let plugin = local_kms("key-v1", 0x21);
    let seen = serve_h2(&path, plugin.clone(), Mode::Normal);
    let client = KmsV2UnixSocketProvider::unix(&path, Duration::from_secs(2));
    assert_eq!(client.health_check().unwrap().key_id, "key-v1");

    let wrapped = client.encrypt("uid-1", &[7; 32]).unwrap();
    assert_eq!(wrapped.key_id, "key-v1");
    let none = Annotations::new();
    assert_eq!(
        client
            .decrypt("uid-2", &wrapped.ciphertext, "key-v1", &none)
            .unwrap()
            .as_slice(),
        &[7; 32]
    );
    assert_eq!(
        client
            .decrypt("uid-3", &wrapped.ciphertext, "key-nope", &none)
            .unwrap_err()
            .kind(),
        KmsErrorKind::UnknownKeyId,
        "grpc NOT_FOUND"
    );
    {
        let seen = seen.lock().unwrap();
        let paths: Vec<&str> = seen.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/v2.KeyManagementService/Status",
                "/v2.KeyManagementService/Encrypt",
                "/v2.KeyManagementService/Decrypt",
                "/v2.KeyManagementService/Decrypt",
            ]
        );
        for s in seen.iter() {
            assert_eq!(s.content_type, "application/grpc");
            assert_eq!(s.te, "trailers");
            assert!(s.grpc_timeout.ends_with('m'), "{s:?}");
        }
        assert_eq!(seen[0].body_len, 5, "empty StatusRequest message");
    }

    let store = mem_store(secrets(vec![
        Transformer::kms(
            "socket-kms",
            Arc::new(client),
            KmsEnvelopeOptions::default(),
        )
        .unwrap(),
    ]));
    store.config().self_test().unwrap();
    let k = secret_key("ns", "sock");
    committed(block_on(store.txn(TxnRequest::create(k.clone(), secret_value("sock", 1)))).unwrap());
    let raw = block_on(store.inner().get(&k, None))
        .unwrap()
        .0
        .unwrap()
        .value;
    assert!(raw.starts_with(b"k8s:enc:kms:v2:socket-kms:"));
    assert!(!contains(&raw, MARKER.as_bytes()));

    // KMS-side key rotation: a new KEK; old objects still unwrap through the socket.
    plugin.add_key("key-v2", key(0x22)).unwrap();
    plugin.set_primary("key-v2").unwrap();
    store.config().clear_dek_caches();
    let r = block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
    assert_eq!((r.scanned, r.rotated), (1, 1));
    let raw = block_on(store.inner().get(&k, None))
        .unwrap()
        .0
        .unwrap()
        .value;
    assert!(contains(&raw, b"key-v2"));
    store.config().clear_dek_caches();
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("sock", 1)
    );
}

/// A plugin that issues ~20 KiB of annotations: every Encrypt response and Decrypt
/// request spans several 16 KiB HTTP/2 DATA frames.
struct BigAnnotations(Arc<LocalKms>);

fn big_annotations() -> Annotations {
    let mut a = Annotations::new();
    a.insert("big.kms.example.com".into(), vec![0xa5; 20 * 1024]);
    a
}

impl KmsProvider for BigAnnotations {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        self.0.status()
    }
    fn encrypt(&self, uid: &str, pt: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        let mut r = self.0.encrypt(uid, pt)?;
        r.annotations = big_annotations();
        Ok(r)
    }
    fn decrypt(
        &self,
        uid: &str,
        ct: &[u8],
        key_id: &str,
        ann: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        assert_eq!(
            *ann,
            big_annotations(),
            "annotations survive both directions"
        );
        self.0.decrypt(uid, ct, key_id, ann)
    }
}

#[test]
fn grpc_h2_multi_frame_messages() {
    let path = socket_path("big");
    serve_h2(
        &path,
        Arc::new(BigAnnotations(local_kms("key-v1", 0x31))),
        Mode::Normal,
    );
    let client = KmsV2UnixSocketProvider::unix(&path, Duration::from_secs(2));
    let wrapped = client.encrypt("uid", &[9; 32]).unwrap();
    assert_eq!(wrapped.annotations, big_annotations());
    let seed = client
        .decrypt(
            "uid",
            &wrapped.ciphertext,
            &wrapped.key_id,
            &wrapped.annotations,
        )
        .unwrap();
    assert_eq!(seed.as_slice(), &[9; 32]);

    // Through the envelope: the annotations land in the stored object.
    let store = mem_store(secrets(vec![
        Transformer::kms("big", Arc::new(client), KmsEnvelopeOptions::default()).unwrap(),
    ]));
    let k = secret_key("ns", "big");
    committed(block_on(store.txn(TxnRequest::create(k.clone(), secret_value("big", 1)))).unwrap());
    store.config().clear_dek_caches();
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("big", 1)
    );

    // A response above the client's message cap fails closed.
    let small = KmsV2UnixSocketProvider::new(
        UnixSocketTransport::new(&path).with_max_message(4096),
        Duration::from_secs(2),
    );
    assert_eq!(
        small.encrypt("uid", &[9; 32]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
}

fn assert_no_leak(e: &KmsError) {
    for s in [format!("{e}"), format!("{e:?}")] {
        assert!(!s.contains(MARKER), "plugin text leaked: {s}");
        assert!(!s.contains("denied: plaintext"), "plugin text leaked: {s}");
        assert!(!s.contains('\u{1b}'), "control bytes leaked: {s}");
    }
}

#[test]
fn grpc_errors_never_carry_plugin_text() {
    let path = socket_path("leaky");
    serve_h2(&path, local_kms("key-v1", 1), Mode::Leaky);
    let client = KmsV2UnixSocketProvider::unix(&path, Duration::from_secs(2));
    let e = client.status().unwrap_err();
    assert_eq!(
        e.kind(),
        KmsErrorKind::ProviderUnavailable,
        "PERMISSION_DENIED"
    );
    assert_no_leak(&e);
    let e = client.encrypt("uid", &[1; 32]).unwrap_err();
    assert_no_leak(&e);

    let path = socket_path("trailers-only");
    serve_h2(&path, local_kms("key-v1", 1), Mode::TrailersOnly);
    let client = KmsV2UnixSocketProvider::unix(&path, Duration::from_secs(2));
    let e = client
        .decrypt("uid", b"x", "key-v1", &Annotations::new())
        .unwrap_err();
    assert_eq!(
        e.kind(),
        KmsErrorKind::UnknownKeyId,
        "trailers-only NOT_FOUND"
    );
    assert_no_leak(&e);
}

const DEADLINE: Duration = Duration::from_millis(300);
const SLACK: Duration = Duration::from_millis(700);

fn timed(path: &Path) -> (KmsError, Duration) {
    let t = UnixSocketTransport::new(path);
    let start = Instant::now();
    let e = t.call(KmsMethod::Status, &[], DEADLINE).unwrap_err();
    (e, start.elapsed())
}

fn assert_timeout(path: &Path, what: &str) {
    let (e, took) = timed(path);
    assert_eq!(e.kind(), KmsErrorKind::Timeout, "{what}: {e}");
    assert!(
        took >= DEADLINE.mul_f32(0.9),
        "{what}: returned early {took:?}"
    );
    assert!(
        took < DEADLINE + SLACK,
        "{what}: deadline not enforced ({took:?})"
    );
}

#[test]
fn deadline_bounds_stalled_h2_plugin() {
    let path = socket_path("stall");
    serve_h2(&path, local_kms("key-v1", 1), Mode::Stall);
    assert_timeout(&path, "h2 stream never answered");
}

/// A plugin enforcing our propagated `grpc-timeout` (grpc-go resets with `CANCEL`)
/// reports a timeout; a `CANCEL` long before the deadline is an unavailable plugin.
#[test]
fn propagated_grpc_timeout_cancel_is_a_timeout() {
    let path = socket_path("cancel-deadline");
    serve_h2(&path, local_kms("key-v1", 1), Mode::CancelAtDeadline);
    for _ in 0..5 {
        let (e, took) = timed(&path);
        assert_eq!(e.kind(), KmsErrorKind::Timeout, "{e}");
        assert!(took < DEADLINE + SLACK, "{took:?}");
    }
    let path = socket_path("cancel-now");
    serve_h2(&path, local_kms("key-v1", 1), Mode::CancelNow);
    let (e, took) = timed(&path);
    assert_eq!(e.kind(), KmsErrorKind::ProviderUnavailable, "{e}");
    assert!(took < DEADLINE, "{took:?}");
}

#[test]
fn deadline_bounds_silent_and_dripping_peers() {
    // Accepts, never reads or writes.
    let path = socket_path("blackhole");
    let l = UnixListener::bind(&path).unwrap();
    spawn("blackhole", move || {
        let mut held = Vec::new();
        for s in l.incoming() {
            held.push(s);
        }
    });
    assert_timeout(&path, "silent peer");

    // Drips one byte every 50 ms forever (each read succeeds, but the call must still
    // end at its absolute deadline rather than per-read timeouts).
    let path = socket_path("drip");
    let l = UnixListener::bind(&path).unwrap();
    spawn("drip", move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            spawn("drip-conn", move || {
                // SETTINGS frame header announcing a 1000-byte payload, then zeros.
                let mut bytes = vec![0x00, 0x03, 0xe8, 0x04, 0x00, 0, 0, 0, 0];
                bytes.extend(std::iter::repeat_n(0u8, 1000));
                let mut sink = [0u8; 4096];
                s.set_nonblocking(true).unwrap();
                for b in bytes {
                    drop(s.read(&mut sink));
                    if s.write_all(&[b]).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            });
        }
    });
    assert_timeout(&path, "dripping peer");
}

/// A listener that never accepts with a full backlog: `connect(2)` itself would block
/// forever without the deadline.
#[cfg(target_os = "linux")]
#[test]
fn deadline_bounds_connect_to_a_full_backlog() {
    use socket2::{Domain, SockAddr, Socket, Type};
    let path = socket_path("backlog");
    let addr = SockAddr::unix(&path).unwrap();
    let server = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    server.bind(&addr).unwrap();
    server.listen(0).unwrap();
    let mut fill = Vec::new();
    for _ in 0..64 {
        let c = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        c.set_nonblocking(true).unwrap();
        if c.connect(&addr).is_err() {
            break;
        }
        fill.push(c);
    }
    assert!(
        !fill.is_empty() && fill.len() < 64,
        "backlog filled ({})",
        fill.len()
    );
    assert_timeout(&path, "non-accepting listener");
    drop((server, fill));
}

#[test]
fn transport_failures_fail_closed() {
    let path = socket_path("missing");
    let (e, _) = timed(&path);
    assert_eq!(e.kind(), KmsErrorKind::ProviderUnavailable, "{e}");

    // Not an HTTP/2 peer.
    let path = socket_path("http1");
    let l = UnixListener::bind(&path).unwrap();
    spawn("http1", move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut sink = [0u8; 1024];
            drop(s.read(&mut sink));
            drop(s.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n"));
        }
    });
    let (e, _) = timed(&path);
    assert_eq!(e.kind(), KmsErrorKind::ProtocolError, "{e}");

    // F-193: the same HTTP/1.1 reply sent without reading anything, then a close. The
    // client's write races the close (`EPIPE` or a successful write); either way the
    // reply it already received makes this a protocol error.
    let path = socket_path("http1-eager");
    let l = UnixListener::bind(&path).unwrap();
    spawn("http1-eager", move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            drop(s.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n"));
        }
    });
    for _ in 0..20 {
        let (e, _) = timed(&path);
        assert_eq!(e.kind(), KmsErrorKind::ProtocolError, "{e}");
    }

    // A peer that hangs up mid-call.
    let path = socket_path("hangup");
    let l = UnixListener::bind(&path).unwrap();
    spawn("hangup", move || {
        for s in l.incoming() {
            let Ok(mut s): Result<UnixStream, _> = s else {
                continue;
            };
            let mut sink = [0u8; 16];
            drop(s.read(&mut sink));
        }
    });
    let (e, _) = timed(&path);
    assert!(
        matches!(
            e.kind(),
            KmsErrorKind::ProviderUnavailable | KmsErrorKind::ProtocolError
        ),
        "{e}"
    );
}

/// Interop with an external, unmodified upstream KMS v2 plugin (for example one built
/// on `k8s.io/kms/pkg/service.NewGRPCService` / grpc-go). Run with
/// `RK_KMS_PLUGIN_SOCKET=/path/to/plugin.sock cargo test -p rk-crypto-kms --test suite
/// external_ -- --ignored`. The plugin must return the same annotations on `Decrypt`
/// that it issued on `Encrypt`; a `Decrypt` with uid `slow` may stall to exercise the
/// deadline.
#[test]
#[ignore = "needs an external KMS v2 plugin socket (RK_KMS_PLUGIN_SOCKET)"]
fn external_upstream_grpc_plugin_interop() {
    let path =
        PathBuf::from(std::env::var_os("RK_KMS_PLUGIN_SOCKET").expect("RK_KMS_PLUGIN_SOCKET"));
    let client = KmsV2UnixSocketProvider::unix(&path, Duration::from_secs(3));
    let status = client.health_check().unwrap();
    let wrapped = client.encrypt("uid-1", &[0x42; 32]).unwrap();
    assert_eq!(wrapped.key_id, status.key_id);
    let seed = client
        .decrypt(
            "uid-2",
            &wrapped.ciphertext,
            &wrapped.key_id,
            &wrapped.annotations,
        )
        .unwrap();
    assert_eq!(seed.as_slice(), &[0x42; 32]);
    let e = client
        .decrypt(
            "uid-3",
            &wrapped.ciphertext,
            "no-such-key",
            &wrapped.annotations,
        )
        .unwrap_err();
    for s in [format!("{e}"), format!("{e:?}")] {
        assert!(!s.contains("hunter2") && !s.contains("no-such-key"), "{s}");
    }
    let start = Instant::now();
    let slow = KmsV2UnixSocketProvider::unix(&path, Duration::from_millis(300));
    let e = slow
        .decrypt(
            "slow",
            &wrapped.ciphertext,
            &wrapped.key_id,
            &wrapped.annotations,
        )
        .unwrap_err();
    assert_eq!(e.kind(), KmsErrorKind::Timeout, "{e}");
    assert!(start.elapsed() < Duration::from_secs(1));

    let store = mem_store(secrets(vec![
        Transformer::kms("external", Arc::new(client), KmsEnvelopeOptions::default()).unwrap(),
    ]));
    store.config().self_test().unwrap();
    let k = secret_key("ns", "external");
    committed(
        block_on(store.txn(TxnRequest::create(k.clone(), secret_value("external", 1)))).unwrap(),
    );
    store.config().clear_dek_caches();
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("external", 1)
    );
    println!("external plugin interop ok: key_id={}", status.key_id);
}
