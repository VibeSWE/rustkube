//! Live interop against upstream Go `github.com/moby/spdystream` (kubectl / client-go /
//! kubelet's SPDY/3.1 stack), in both roles. Builds `tests/interop_go` with the local Go
//! toolchain.
//!
//! * No `go` on `PATH` → the tests print a notice and pass, unless
//!   `RK_STREAM_REQUIRE_GO=1`, in which case they fail (CI / gboat sandboxes set it).
//! * `go` must be able to fetch `github.com/moby/spdystream` (or have it in the module cache).

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};

use rk_stream::Role;
use rk_stream::spdy::frame::rst;
use rk_stream::spdy::portforward::{self, PortForwardPairer};
use rk_stream::spdy::{Headers, Session, SessionConfig, SpdyStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const T: Duration = Duration::from_secs(90);

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 253) as u8).collect()
}

/// Build the Go harness once per test binary; `None` if Go is unavailable and not required.
fn go_harness() -> Option<PathBuf> {
    static BUILT: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let required = std::env::var_os("RK_STREAM_REQUIRE_GO").is_some_and(|v| v != "0");
            let go = std::env::var_os("GO").map_or_else(|| PathBuf::from("go"), PathBuf::from);
            let go_ok = Command::new(&go)
                .arg("version")
                .output()
                .is_ok_and(|o| o.status.success());
            if !go_ok {
                assert!(
                    !required,
                    "RK_STREAM_REQUIRE_GO is set but `go` is not runnable"
                );
                eprintln!("skipping Go spdystream interop: `go` not found");
                return None;
            }
            let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/interop_go");
            let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("spdystream-interop");
            let status = Command::new(&go)
                .args(["build", "-o"])
                .arg(&out)
                .arg(".")
                .current_dir(&src)
                .status()
                .expect("spawn go build");
            assert!(status.success(), "go build of tests/interop_go failed");
            Some(out)
        })
        .clone()
}

/// Collect a child's stdout lines on a thread, echoing them for the test log.
fn lines_of(stdout: std::process::ChildStdout) -> std_mpsc::Receiver<String> {
    let (tx, rx) = std_mpsc::sync_channel(256);
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            println!("[go] {line}");
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// Child exit can precede the reader's final send. Drain until its sender drops,
/// with one deadline for the entire remaining output.
async fn drain_stdout(lines: std_mpsc::Receiver<String>, role: &str) -> Vec<String> {
    tokio::task::spawn_blocking(move || {
        let mut output = Vec::new();
        let deadline = Instant::now() + T;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match lines.recv_timeout(remaining) {
                Ok(line) => output.push(line),
                Err(std_mpsc::RecvTimeoutError::Disconnected) => return Ok(output),
                Err(std_mpsc::RecvTimeoutError::Timeout) => break,
            }
        }
        Err(output)
    })
    .await
    .expect("join Go stdout drain")
    .unwrap_or_else(|output| panic!("timed out draining Go {role} stdout: {output:#?}"))
}

async fn read_all(stream: &mut SpdyStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.recv().await.expect("recv") {
        out.extend_from_slice(&chunk);
    }
    out
}

// -------------------------------------------------------------------------------------
// Go client → rk-stream server
// -------------------------------------------------------------------------------------

async fn rust_server(session: Session, push_ok: oneshot::Sender<()>) {
    let mut pairer = PortForwardPairer::new(64);
    let mut push_ok = Some(push_ok);
    while let Some(stream) = session.accept().await {
        let kind = stream
            .headers()
            .get("streamtype")
            .unwrap_or_default()
            .to_owned();
        match kind.as_str() {
            "echo" => {
                if stream.headers().get("x-index").is_none() {
                    // Go joins repeated values with NUL; they must survive our inflater.
                    assert_eq!(
                        stream.headers().get_all("x-multi").collect::<Vec<_>>(),
                        ["a", "b"]
                    );
                }
                stream
                    .reply(&Headers::new().with("x-rk", "echo"), false)
                    .unwrap();
                tokio::spawn(async move {
                    let mut stream = stream;
                    while let Some(chunk) = stream.recv().await.unwrap() {
                        stream.send(&chunk).await.unwrap();
                    }
                    stream.close().unwrap();
                });
            }
            "stdout" => {
                stream.reply(&Headers::new(), false).unwrap();
                tokio::spawn(async move {
                    stream.send(&pattern(1 << 20)).await.unwrap();
                    stream.close().unwrap();
                    let mut stream = stream;
                    assert_eq!(read_all(&mut stream).await, b"");
                });
            }
            "reset-me" => {
                stream.reply(&Headers::new(), false).unwrap();
                stream.reset(rst::CANCEL);
            }
            "push" => {
                stream.reply(&Headers::new(), false).unwrap();
                let session = session.clone();
                let push_ok = push_ok.take().expect("one push");
                tokio::spawn(async move {
                    // Open a stream towards the Go client; its handler mirrors it.
                    let mut out = session
                        .open_stream(Headers::new().with("streamtype", "from-rk"), false)
                        .await
                        .unwrap();
                    assert_eq!(out.id() % 2, 0, "server-initiated ids are even");
                    assert_eq!(out.reply_headers().unwrap().get("x-go"), Some("mirror"));
                    let payload = pattern(300_000);
                    out.send(&payload).await.unwrap();
                    out.close().unwrap();
                    assert!(read_all(&mut out).await == payload);
                    stream.send(b"push-ok").await.unwrap();
                    stream.close().unwrap();
                    push_ok.send(()).unwrap();
                });
            }
            "data" | "error" => {
                if let Some(mut pf) = pairer.push(stream).unwrap() {
                    tokio::spawn(async move {
                        let body = read_all(&mut pf.data).await;
                        pf.data
                            .send(format!("rk:{}:{}:", pf.port, pf.request_id).as_bytes())
                            .await
                            .unwrap();
                        pf.data.send(&body).await.unwrap();
                        pf.data.close().unwrap();
                        // kubectl half-closed the error stream immediately.
                        assert_eq!(read_all(&mut pf.error).await, b"");
                        pf.error.close().unwrap();
                    });
                }
            }
            other => panic!("unexpected streamtype {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn go_spdystream_client_against_rk_stream_server() {
    let Some(harness) = go_harness() else { return };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut child = Command::new(&harness)
        .args(["client", &addr.to_string()])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn go client");
    let lines = lines_of(child.stdout.take().unwrap());

    let (tcp, _) = timeout(T, listener.accept()).await.unwrap().unwrap();
    tcp.set_nodelay(true).unwrap();
    let (session, conn) = Session::new(tcp, Role::Server, SessionConfig::default());
    let conn = tokio::spawn(conn);
    let (push_tx, push_rx) = oneshot::channel();
    let server = tokio::spawn(rust_server(session, push_tx));

    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    let output = drain_stdout(lines, "client").await;
    assert!(status.success(), "Go client failed: {output:#?}");
    assert!(output.iter().any(|l| l == "GO-CLIENT OK"), "{output:#?}");
    for check in [
        "client-ping",
        "client-echo-4MiB",
        "client-64-concurrent-streams",
        "client-server-to-client-1MiB",
        "client-portforward",
        "client-observes-rst",
        "client-accepts-server-stream",
    ] {
        assert!(
            output.iter().any(|l| l == &format!("OK {check}")),
            "missing {check}: {output:#?}"
        );
    }
    timeout(T, push_rx).await.unwrap().unwrap();
    // The Go client sent GOAWAY and closed: the connection future completes cleanly.
    timeout(T, conn).await.unwrap().unwrap().unwrap();
    timeout(T, server).await.unwrap().unwrap();
}

// -------------------------------------------------------------------------------------
// rk-stream client → Go server
// -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rk_stream_client_against_go_spdystream_server() {
    let Some(harness) = go_harness() else { return };
    let mut child = Command::new(&harness)
        .arg("server")
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn go server");
    let lines = lines_of(child.stdout.take().unwrap());
    let first = lines.recv_timeout(T).expect("LISTENING line");
    let addr = first
        .strip_prefix("LISTENING ")
        .expect("LISTENING prefix")
        .to_owned();

    let tcp = TcpStream::connect(&addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let (session, conn) = Session::new(tcp, Role::Client, SessionConfig::default());
    let conn = tokio::spawn(conn);

    // Accept the stream the Go server will open towards us (after "push") and mirror it.
    let mirror = tokio::spawn({
        let session = session.clone();
        async move {
            let mut s = session.accept().await.expect("go-initiated stream");
            assert_eq!(s.id() % 2, 0);
            assert_eq!(s.headers().get("streamtype"), Some("from-go"));
            s.reply(&Headers::new().with("x-go", "mirror"), false)
                .unwrap();
            while let Some(chunk) = s.recv().await.unwrap() {
                s.send(&chunk).await.unwrap();
            }
            s.close().unwrap();
        }
    });

    timeout(T, session.ping()).await.unwrap().unwrap();

    // 1. Large echo through a Go mirror (Go never sends WINDOW_UPDATE: `Auto` must not stall).
    {
        let mut s = timeout(
            T,
            session.open_stream(
                Headers::new()
                    .with("streamType", "echo")
                    .with("x-multi", "a")
                    .with("x-multi", "b"),
                false,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(s.reply_headers().unwrap().get("x-go"), Some("mirror"));
        let payload = pattern(4 * 1024 * 1024 + 5);
        let (mut rd, mut wr) = tokio::io::split(&mut s);
        let (w, r) = timeout(T, async {
            tokio::join!(
                async {
                    wr.write_all(&payload).await.unwrap();
                    wr.shutdown().await.unwrap();
                },
                async {
                    let mut buf = Vec::new();
                    rd.read_to_end(&mut buf).await.unwrap();
                    buf
                }
            )
        })
        .await
        .unwrap();
        let () = w;
        assert!(
            r == payload,
            "echo mismatch: {} vs {}",
            r.len(),
            payload.len()
        );
        println!("OK rk-client-echo-4MiB");
    }

    // 2. Many concurrent streams.
    {
        let mut tasks = Vec::new();
        for i in 0..64 {
            let session = session.clone();
            tasks.push(tokio::spawn(async move {
                let mut s = session
                    .open_stream(
                        Headers::new()
                            .with("streamtype", "echo")
                            .with("x-multi", "a")
                            .with("x-multi", "b"),
                        false,
                    )
                    .await
                    .unwrap();
                let msg = format!("rk-{i};").repeat(64);
                s.send(msg.as_bytes()).await.unwrap();
                s.close().unwrap();
                assert_eq!(read_all(&mut s).await, msg.as_bytes());
            }));
        }
        for t in tasks {
            timeout(T, t).await.unwrap().unwrap();
        }
        println!("OK rk-client-64-concurrent-streams");
    }

    // 3. Bulk server → client.
    {
        let mut s = session
            .open_stream(Headers::new().with("streamtype", "stdout"), false)
            .await
            .unwrap();
        s.close().unwrap();
        assert!(timeout(T, read_all(&mut s)).await.unwrap() == pattern(1 << 20));
        println!("OK rk-client-bulk-1MiB");
    }

    // 4. kubectl-style port-forward against a Go server pairing by requestID.
    for (port, id) in [(8080u16, "0"), (6443, "1")] {
        let mut pf = timeout(T, portforward::open(&session, port, id))
            .await
            .unwrap()
            .unwrap();
        pf.data.send(b"hello").await.unwrap();
        pf.data.close().unwrap();
        assert_eq!(
            read_all(&mut pf.data).await,
            format!("go:{port}:{id}:hello").as_bytes()
        );
        assert_eq!(read_all(&mut pf.error).await, b"no-error");
    }
    println!("OK rk-client-portforward");

    // 5. Refused stream → RST_STREAM(REFUSED_STREAM) before any reply.
    assert_eq!(
        timeout(
            T,
            session.open_stream(Headers::new().with("streamtype", "reset-me"), false)
        )
        .await
        .unwrap()
        .unwrap_err(),
        rk_stream::Error::StreamReset(rst::REFUSED_STREAM)
    );
    println!("OK rk-client-observes-refused");

    // 6. Go server pings us; Go server opens a stream to us.
    for kind in ["ping-me", "push"] {
        let mut s = session
            .open_stream(Headers::new().with("streamtype", kind), false)
            .await
            .unwrap();
        s.close().unwrap();
        assert_eq!(timeout(T, read_all(&mut s)).await.unwrap(), b"");
    }
    timeout(T, mirror).await.unwrap().unwrap();

    session.close();
    drop(session);
    timeout(T, conn).await.unwrap().unwrap().unwrap();
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    let output = drain_stdout(lines, "server").await;
    assert!(status.success(), "Go server failed: {output:#?}");
    assert!(output.iter().all(|l| !l.starts_with("FAIL")), "{output:#?}");
    for check in [
        "OK server-push-echo-300KB",
        "OK server-ping",
        "GO-SERVER DONE",
    ] {
        assert!(
            output.iter().any(|l| l == check),
            "missing {check}: {output:#?}"
        );
    }
}
