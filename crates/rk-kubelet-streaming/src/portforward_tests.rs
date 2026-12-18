use super::tests::MapDialer;
use super::*;

/// Reproduces upstream `portforward.go` (`issue-74551`): the pod backend
/// (`agnhost netexec /header`) reads only the HTTP headers, writes
/// `200 OK`, and closes the socket without draining a multi-MiB POST body.
/// The client must still receive the complete `200 OK` response (and no
/// spurious `errorStream` failure that tears down the session).
#[tokio::test]
async fn spdy_drains_backend_reply_when_backend_closes_without_reading_post_body() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let body_len: usize = 3 * 1024 * 1024;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = listener.local_addr().unwrap().port();
    let backend_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = Vec::new();
                let mut chunk = [0u8; 256];
                while !hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    hdr.extend_from_slice(chunk.get(..n).unwrap_or_default());
                }
                drop(s.write_all(reply).await);
                // Close immediately with unread request body bytes in recvq.
                drop(s);
            });
        }
    });

    let mut map = std::collections::BTreeMap::new();
    map.insert(80, backend_port);
    let dialer: Arc<dyn NetnsDialer> = Arc::new(MapDialer(map));
    let pod = PodRef {
        namespace: "default".into(),
        name: "issue-74551".into(),
        uid: None,
    };

    let (server_io, client_io) = tokio::io::duplex(256 * 1024);
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_task = tokio::spawn(serve_upgraded_with_shutdown(
        server_io,
        PortForwardUpgrade::WsSpdyTunnel {
            accept: String::new(),
        },
        pod,
        dialer,
        1 << 20,
        stop_rx,
    ));

    let client_tunnel = WsTunnel::new(client_io, Role::Client, 1 << 20);
    let (client, client_conn) = Session::new(
        client_tunnel,
        Role::Client,
        SessionConfig {
            send_flow_control: rk_stream::spdy::session::SendFlowControl::Ignore,
            ..SessionConfig::default()
        },
    );
    let conn_task = tokio::spawn(client_conn);

    for iter in 0..8 {
        let pair = rk_stream::spdy::portforward::open(&client, 80, &format!("req-{iter}"))
            .await
            .unwrap();
        let (mut data_rd, mut data_wr) = tokio::io::split(pair.data);
        let mut err_stream = pair.error;

        let send_task = tokio::spawn(async move {
            let hdr = format!(
                "POST /header HTTP/1.1\r\nHost: localhost\r\nContent-Length: {body_len}\r\n\r\n"
            );
            if data_wr.write_all(hdr.as_bytes()).await.is_err() {
                return;
            }
            let block = vec![b'x'; 32 * 1024];
            let mut sent = 0;
            while sent < body_len {
                let take = (body_len - sent).min(block.len());
                if data_wr
                    .write_all(block.get(..take).unwrap_or_default())
                    .await
                    .is_err()
                {
                    return;
                }
                sent += take;
            }
        });

        let (got_data, got_err) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut data_out = Vec::new();
            let mut tmp = vec![0u8; 256];
            loop {
                match data_rd.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => {
                        data_out.extend_from_slice(tmp.get(..n).unwrap_or_default());
                        if data_out.len() >= reply.len() {
                            break;
                        }
                    }
                    Err(e) => panic!(
                        "iter {iter}: data read error after {} bytes: {e}",
                        data_out.len()
                    ),
                }
            }
            let mut err_out = Vec::new();
            while let Ok(Some(c)) = err_stream.recv().await {
                err_out.extend_from_slice(&c);
            }
            (data_out, err_out)
        })
        .await
        .unwrap_or_else(|_| panic!("iter {iter}: timed out waiting for backend reply"));

        send_task.abort();
        assert_eq!(got_data, reply, "iter {iter}: truncated/missing reply");
        assert!(
            got_err.is_empty(),
            "iter {iter}: unexpected error stream: {:?}",
            String::from_utf8_lossy(&got_err)
        );
    }

    client.close();
    let _sent = stop_tx.send(true);
    drop(conn_task.await);
    drop(srv_task.await);
    backend_task.abort();
}
