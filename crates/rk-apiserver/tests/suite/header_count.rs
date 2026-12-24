//! Header values per HTTP/1.1 request. v1.38 accepts `maxHeaderValueCount`
//! (16384, `staging/src/k8s.io/apiserver/pkg/server/secure_serving.go`), so a
//! user with hundreds of groups can be impersonated or proxied.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rk_apiserver::server::MAX_HTTP1_HEADER_VALUES;
use rk_apiserver::{ApiPipeline, ApiServer};
use rk_mvcc_cacher::MvccCacher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// `GET` with `n` header values in total; returns the status code,
/// `0` when the server only closed the connection.
async fn get_with_headers(addr: SocketAddr, n: usize) -> u16 {
    let mut head = format!(
        "GET /api/v1/namespaces/default/configmaps HTTP/1.1\r\nhost: {addr}\r\nimpersonate-user: alice\r\n"
    );
    for i in 2..n {
        write!(head, "impersonate-group: g-{i}\r\n").unwrap();
    }
    head.push_str("\r\n");
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    drop(tcp.write_all(head.as_bytes()).await);
    let mut buf = vec![0u8; 64];
    // A refused request may also end in a reset, before the `431` is read.
    let read = timeout(Duration::from_secs(20), tcp.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    String::from_utf8_lossy(&buf[..read])
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[test]
fn a_user_with_hundreds_of_groups_can_be_impersonated() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let srv = ApiServer::new(Arc::new(ApiPipeline::new(MvccCacher::new())))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        for (values, code) in [
            (50, 200),
            // Hyper's default limit is 100.
            (101, 200),
            (2_000, 200),
            (MAX_HTTP1_HEADER_VALUES + 1, 431),
        ] {
            assert_eq!(
                get_with_headers(addr, values).await,
                code,
                "{values} values"
            );
        }
        srv.shutdown().await;
    });
}
