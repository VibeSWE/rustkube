//! R9-01: the shipped listener starts the request deadline at RECEIPT
//! (`filters/request_deadline.go:64-99`, `server/config.go:1048-1111`):
//! a slow body and a priority-and-fairness queue spend it, and the
//! client is answered `504` at the deadline.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_apiserver::ApiPipeline;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::tests::{bob_one_seat_apf, open_ephemeral_store, spawn_test_conn_server};

/// Sends `head` (and `body`, after `late`), returns the status line, the
/// body and the time to the first response byte.
async fn exchange(
    addr: std::net::SocketAddr,
    head: &str,
    body: &'static [u8],
    late: Duration,
) -> (String, String, Duration) {
    let started = Instant::now();
    let raw = TcpStream::connect(addr).await.expect("connect");
    let (mut rd, mut wr) = raw.into_split();
    wr.write_all(head.as_bytes()).await.expect("write head");
    let writer = tokio::spawn(async move {
        tokio::time::sleep(late).await;
        // The server may have answered and closed already.
        let _late = wr.write_all(body).await;
        wr
    });
    let mut buf = Vec::new();
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), rd.read_exact(&mut first))
        .await
        .expect("a response")
        .expect("read");
    let took = started.elapsed();
    buf.push(first[0]);
    let _rest = tokio::time::timeout(Duration::from_secs(5), rd.read_to_end(&mut buf)).await;
    drop(writer.await);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (status, rest) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = status.lines().next().unwrap_or_default().to_owned();
    (status, rest.to_owned(), took)
}

fn request(method: &str, path: &str, token: &str, body_len: usize) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Bearer {token}\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {body_len}\r\n\
         Connection: close\r\n\
         \r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_body_spends_the_deadline_started_at_receipt() {
    let store = open_ephemeral_store();
    let pipeline = Arc::new(ApiPipeline::new(store.clone()));
    let apf = bob_one_seat_apf(false, Duration::from_millis(100));
    let (addr, shutdown_tx, stop_tx, task) =
        spawn_test_conn_server(pipeline, apf, Duration::from_secs(10)).await;
    let now = Duration::ZERO;
    let ns = br#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}"#;
    let (st, b, _) = exchange(
        addr,
        &request("POST", "/api/v1/namespaces", "admin", ns.len()),
        ns,
        now,
    )
    .await;
    assert!(st.contains(" 201 ") || st.contains(" 409 "), "{st} {b}");
    let cm = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"late"}}"#;
    let cms = "/api/v1/namespaces/default/configmaps";
    let (st, b, _) = exchange(addr, &request("POST", cms, "admin", cm.len()), cm, now).await;
    assert!(st.contains(" 201 "), "{st} {b}");

    // The body arrives 1.5 s after the request, past its 1 s deadline.
    let late = format!("{cms}/late?timeout=1s");
    let (st, b, took) = exchange(
        addr,
        &request("DELETE", &late, "admin", 2),
        b"{}",
        Duration::from_millis(1500),
    )
    .await;
    assert!(st.starts_with("HTTP/1.1 504 "), "{st} {b}");
    let status: serde_json::Value = serde_json::from_str(&b).expect("Status JSON");
    assert_eq!(status["reason"], "Timeout", "{b}");
    assert_eq!(
        status["message"],
        "Timeout: request did not complete within requested timeout - context deadline exceeded"
    );
    assert!(
        took < Duration::from_millis(1400),
        "answered at the deadline: {took:?}"
    );
    let (st, b, _) = exchange(
        addr,
        &request("GET", &format!("{cms}/late"), "admin", 0),
        b"",
        now,
    )
    .await;
    assert!(st.starts_with("HTTP/1.1 200 "), "nothing deleted: {st} {b}");

    stop_tx.send_replace(Some(tokio::time::Instant::now()));
    let _ignored = shutdown_tx.send(());
    let _joined = task.await;
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .expect("shutdown store");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_request_spends_the_deadline_started_at_receipt() {
    let store = open_ephemeral_store();
    let pipeline = Arc::new(ApiPipeline::new(store.clone()));
    // One seat, queuing for up to 5 s.
    let apf = bob_one_seat_apf(true, Duration::from_secs(5));
    let (addr, shutdown_tx, stop_tx, task) =
        spawn_test_conn_server(pipeline, apf, Duration::from_secs(10)).await;
    let cms = "/api/v1/namespaces/ns/configmaps";
    // Bob's stalled body holds the only seat.
    let mut holder = TcpStream::connect(addr).await.expect("connect");
    holder
        .write_all(format!("{}{{\"partial\":", request("POST", cms, "bob-token", 100)).as_bytes())
        .await
        .expect("write partial request");
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (st, b, took) = exchange(
        addr,
        &request("GET", &format!("{cms}?timeout=1s"), "bob-token", 0),
        b"",
        Duration::ZERO,
    )
    .await;
    assert!(st.starts_with("HTTP/1.1 504 "), "{st} {b}");
    let status: serde_json::Value = serde_json::from_str(&b).expect("Status JSON");
    assert_eq!(
        status["message"],
        "Timeout: request did not complete within the allotted timeout"
    );
    assert!(
        took < Duration::from_millis(2000),
        "answered at the deadline: {took:?}"
    );

    drop(holder);
    stop_tx.send_replace(Some(tokio::time::Instant::now()));
    let _ignored = shutdown_tx.send(());
    let _joined = task.await;
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .expect("shutdown store");
}
