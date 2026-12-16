//! `pods/log` in the shipped server (krew R6/R7/n1): the log follower, crash-loop
//! attempts, RBAC revocation, WebSocket frames and anonymous-auth gates.

use super::*;

// ---------------------------------------------------------------------------
// test-kubectl-krew-plugins R6: `pods/log` in the shipped server, and the log
// follower over files written by the runtime's real rotation code.
// ---------------------------------------------------------------------------

fn numbered(tag: &str, range: core::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("{tag}-{i:05}")).collect()
}

/// Polls `follower` until it reports "caught up" twice in a row (the poll that
/// moves to a new generation does not read it yet), collecting its output.
fn drain_follower(follower: &mut rk_kubelet_streaming::logs::LogFollower) -> String {
    let mut out = Vec::new();
    let mut idle = 0;
    for _ in 0..10_000 {
        let batch = follower.poll_batch().unwrap();
        assert!(!batch.done, "a running attempt's follow must not finish");
        idle = if batch.wait_for_more && batch.chunks.is_empty() {
            idle + 1
        } else {
            0
        };
        out.extend(batch.chunks.concat());
        if idle == 2 {
            return String::from_utf8(out).unwrap();
        }
    }
    panic!("follower never caught up");
}

/// [R6 finding 1] The follower walks the generations `rustkube-rt` itself leaves
/// on disk. The writer below is the runtime's real rotation code (`CriLog`),
/// not hand-written file names: while the follower is caught up on generation
/// `A`, the writer rotates several times (`A -> B -> C -> …`), so retained
/// generations lie between the follower's file and the live `0.log`. Every
/// line must arrive exactly once, in the order written, whether the wall clock
/// behaves, stands still (rotations within one tick) or steps back.
#[test]
fn krew_r6_follower_walks_generations_written_by_the_real_rotation_code() {
    use rk_kubelet_streaming::backend::ConfinedLogTarget;
    use rk_kubelet_streaming::logs::{LogFollower, LogOptions, Timestamp};
    use rustkube_rt::crilog::{CriLog, RotationPolicy, rotated_files};
    use std::time::{Duration, UNIX_EPOCH};

    let base = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    // Wall-clock second of each burst of lines (a burst spans several rotations).
    let clocks: [(&str, [u64; 4]); 3] = [
        ("advancing", [10, 20, 30, 40]),
        ("standing still", [10, 10, 10, 10]),
        ("stepping back", [50, 20, 20, 5]),
    ];
    for (what, seconds) in clocks {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("logs");
        let live = root.join("default_web_0a1b2c3d").join("app").join("0.log");
        let policy = RotationPolicy {
            max_size: 400,
            max_files: 64,
        };
        let mut log = CriLog::open(&root, &live, policy).unwrap();
        let mut expected = Vec::new();
        let mut received = String::new();

        let first = numbered("warmup", 0..3);
        write_cri_lines(&mut log, base, &first);
        expected.extend(first);
        let target = ConfinedLogTarget::cri(
            root,
            "default_web_0a1b2c3d".to_owned(),
            "app".to_owned(),
            "0.log".to_owned(),
        )
        .unwrap();
        let opts = LogOptions {
            follow: true,
            ..LogOptions::default()
        };
        let (mut follower, initial) =
            LogFollower::open_confined(target, opts, Timestamp::now()).unwrap();
        received.push_str(core::str::from_utf8(&initial.concat()).unwrap());
        received.push_str(&drain_follower(&mut follower));

        for (burst, secs) in seconds.into_iter().enumerate() {
            let before = log.rotations;
            let lines = numbered(&format!("burst{burst}"), 0..40);
            write_cri_lines(&mut log, base + Duration::from_secs(secs), &lines);
            assert!(
                log.rotations >= before + 3,
                "{what}: a burst must leave generations between the follower and 0.log"
            );
            expected.extend(lines);
            received.push_str(&drain_follower(&mut follower));
        }
        assert_eq!(log.prune_errors, 0, "{what}");
        assert!(rotated_files(&live).unwrap().len() >= 12, "{what}");
        assert_eq!(received, joined(&expected), "clock {what}");
    }
}

/// An HTTP/1.1 connection to one of the server's TLS listeners (verified as
/// `server_name`) as `client`.
async fn open_tls_connection(
    addr: SocketAddr,
    server_name: &'static str,
    ca_pem: &str,
    client: (&str, &str),
) -> hyper::client::conn::http1::SendRequest<Empty<Bytes>> {
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> = rk_authn::decode_pem_all(client.0, "CERTIFICATE")
        .unwrap()
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key = rk_authn::decode_pem_single_secret(client.1, "PRIVATE KEY").unwrap();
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
        .connect(ServerName::try_from(server_name).unwrap(), tcp)
        .await
        .unwrap();
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    sender
}

/// A streamed `GET` (`kubectl logs -f`): the status and the still-open body.
async fn open_log_stream(
    addr: SocketAddr,
    server_name: &'static str,
    path: &str,
    ca_pem: &str,
    client: (&str, &str),
) -> (u16, hyper::body::Incoming) {
    let mut sender = open_tls_connection(addr, server_name, ca_pem, client).await;
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    (resp.status().as_u16(), resp.into_body())
}

/// Reads `body` until `buf` holds `lines` complete lines (10 s without a frame fails).
async fn read_stream_lines(body: &mut hyper::body::Incoming, buf: &mut Vec<u8>, lines: usize) {
    while buf.iter().filter(|b| **b == b'\n').count() < lines {
        let frame = tokio::time::timeout(Duration::from_secs(10), body.frame())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "log stream stalled after {} of {lines} lines",
                    buf.iter().filter(|b| **b == b'\n').count()
                )
            })
            .expect("log stream ended early")
            .unwrap();
        if let Some(data) = frame.data_ref() {
            buf.extend_from_slice(data);
        }
    }
}

/// Reads `body` to its end (the server closes a follow when the attempt ended).
async fn read_stream_to_end(body: &mut hyper::body::Incoming, buf: &mut Vec<u8>) {
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(15), body.frame())
        .await
        .expect("log stream did not end")
    {
        if let Some(data) = frame.unwrap().data_ref() {
            buf.extend_from_slice(data);
        }
    }
}

/// [R6 finding 5] `kubectl logs` / `kubectl logs -f` against the shipped server:
/// `pods/log` is in discovery (and no connect subresource the server does not
/// serve), the request is authorized as `get pods/log`, relayed by the API
/// server to the node's kubelet endpoint (the port the Node publishes) and
/// answered by the log follower from the files under the kubelet's log root.
///
/// The log files are written by `rustkube-rt`'s real writer at the path the
/// kubelet handed the (fake) runtime, so rotation is the runtime's own. One
/// follow stays open across several rotations and ends, complete, when the
/// container is restarted; a request that arrives while the new attempt has no
/// log file yet waits for it instead of serving the previous attempt's log
/// ([R6 finding 6]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r6_pods_log_is_served_by_the_shipped_server_through_the_kubelet_endpoint() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "log-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    // Discovery lists `pods/log` alongside the other connect subresources served
    // by `rk-apiserver-node-proxy`.
    let (code, body) = raw_https_get(addr, "/api/v1", &ca, Some(admin)).await;
    assert_eq!(code, 200, "{body}");
    let v1: serde_json::Value = serde_json::from_str(&body).unwrap();
    let resources: Vec<&serde_json::Value> = v1["resources"].as_array().unwrap().iter().collect();
    let log = resources
        .iter()
        .find(|r| r["name"] == "pods/log")
        .expect("pods/log must be in /api/v1 discovery");
    assert_eq!(log["kind"], "Pod");
    assert_eq!(log["namespaced"], true);
    assert_eq!(log["verbs"], serde_json::json!(["get"]));
    for served in [
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "pods/proxy",
        "services/proxy",
        "nodes/proxy",
    ] {
        assert!(
            resources.iter().any(|r| r["name"] == served),
            "{served} is served by rk-apiserver-node-proxy and must be in discovery"
        );
    }

    // The Node publishes the port the kubelet endpoint really listens on.
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");
    let node = remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "log-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        node.0.status.daemon_endpoints.kubelet_endpoint.port,
        i32::from(kubelet_addr.port())
    );

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "logs"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(&remote, &ctx, "default", "logs", Duration::from_secs(10)).await;
    let uid = pod.metadata.uid.clone();
    let (id0, path0) = running_app_attempt(&handle, &uid, 0).await;
    let log_root = dir.path().join("logs");
    assert_eq!(
        path0,
        log_root
            .join(format!("default_logs_{uid}"))
            .join("app")
            .join("0.log")
    );
    let policy = RotationPolicy {
        max_size: 2048,
        max_files: 64,
    };
    let mut log0 = CriLog::open(&log_root, &path0, policy).unwrap();
    let mut attempt0 = numbered("attempt0", 0..5);
    write_cri_lines(&mut log0, SystemTime::now(), &attempt0);

    let base = "/api/v1/namespaces/default/pods/logs/log";
    let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
    assert_eq!((code, body.as_str()), (200, joined(&attempt0).as_str()));
    let (code, body) = raw_https_get(addr, &format!("{base}?tailLines=2"), &ca, Some(admin)).await;
    assert_eq!(
        (code, body.as_str()),
        (200, joined(&attempt0[3..]).as_str())
    );
    let (code, body) =
        raw_https_get(addr, &format!("{base}?container=nosuch"), &ca, Some(admin)).await;
    assert_eq!(code, 400, "{body}");

    // `kubectl logs -f`, held open across rotations made by the real writer.
    let (code, mut stream) = open_log_stream(
        addr,
        "localhost",
        &format!("{base}?follow=true"),
        &ca,
        admin,
    )
    .await;
    assert_eq!(code, 200);
    let mut followed = Vec::new();
    read_stream_lines(&mut stream, &mut followed, attempt0.len()).await;
    for burst in 0..6 {
        let lines = numbered(&format!("attempt0-burst{burst}"), 0..40);
        write_cri_lines(&mut log0, SystemTime::now(), &lines);
        attempt0.extend(lines);
        // Mostly let the follower fall generations behind; sometimes let it catch up.
        if burst % 3 == 2 {
            read_stream_lines(&mut stream, &mut followed, attempt0.len()).await;
        }
    }
    assert!(log0.rotations >= 4, "rotations: {}", log0.rotations);
    read_stream_lines(&mut stream, &mut followed, attempt0.len()).await;
    assert_eq!(
        String::from_utf8(followed.clone()).unwrap(),
        joined(&attempt0)
    );

    // Container restart during the follow: the last lines of the attempt are
    // delivered, then the stream ends (as upstream: a follow is of one attempt).
    let last = numbered("attempt0-last", 0..3);
    write_cri_lines(&mut log0, SystemTime::now(), &last);
    attempt0.extend(last);
    drop(log0);
    handle.fake_kubelet().unwrap().runtime.crash(&id0, 1);
    read_stream_to_end(&mut stream, &mut followed).await;
    assert_eq!(
        String::from_utf8(followed).unwrap(),
        joined(&attempt0),
        "the follow must deliver every line of the attempt once, in order"
    );

    // The restarted attempt logs to `1.log`, which does not exist yet: a request
    // now waits for it. The newest file on disk is attempt 0's and is not served.
    let (_id1, path1) = running_app_attempt(&handle, &uid, 1).await;
    assert_eq!(path1.file_name().unwrap(), "1.log");
    assert!(!path1.exists());
    let pending = {
        let (ca, cert, key) = (
            ca.clone(),
            kc.client_cert_pem.clone(),
            kc.client_key_pem.clone(),
        );
        tokio::spawn(async move { raw_https_get(addr, base, &ca, Some((&cert, &key))).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !pending.is_finished(),
        "a request must wait for the attempt's log file"
    );
    let attempt1 = numbered("attempt1", 0..4);
    let mut log1 = CriLog::open(&log_root, &path1, policy).unwrap();
    write_cri_lines(&mut log1, SystemTime::now(), &attempt1);
    let (code, body) = pending.await.unwrap();
    assert_eq!((code, body.as_str()), (200, joined(&attempt1).as_str()));

    // `--previous` is the attempt before the runtime's current one.
    let (code, body) =
        raw_https_get(addr, &format!("{base}?previous=true"), &ca, Some(admin)).await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body.ends_with(&joined(&attempt0[attempt0.len() - 3..])),
        "{body}"
    );
    assert!(!body.contains("attempt1"), "{body}");

    // Authorized like upstream: `get pods/log` in the namespace, nothing less.
    let alice = handle
        .pki()
        .issue_client_cert("alice", vec!["system:authenticated".to_owned()])
        .unwrap();
    let alice_pem = (alice.cert_pem.as_str(), alice.key_pem.as_str());
    let (code, body) = raw_https_get(addr, base, &ca, Some(alice_pem)).await;
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("pods/log") || body.contains("\"log\""),
        "{body}"
    );
    remote
        .create_typed(
            &ctx,
            &CrObj(ClusterRole {
                type_meta: ClusterRole::type_meta(),
                metadata: ObjectMeta {
                    name: "pod-log-reader".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![rule(&["get"], "", &["pods/log"], &[])]),
                aggregation_rule: None,
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed(
            &ctx,
            &user_binding("alice-pod-log-reader", "alice", "pod-log-reader"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("alice may read pod logs", || async {
        raw_https_get(addr, base, &ca, Some(alice_pem)).await.0 == 200
    })
    .await;
    // ... which does not open the node's kubelet endpoint to her.
    // (Its certificate is the node's: the node name and IP, not `localhost`.)
    let kubelet_path = "/containerLogs/default/logs/app";
    for (who, client, want) in [("alice", alice_pem, 403), ("admin", admin, 200)] {
        let (code, mut body) =
            open_log_stream(kubelet_addr, "log-node", kubelet_path, &ca, client).await;
        let mut text = Vec::new();
        read_stream_to_end(&mut body, &mut text).await;
        let text = String::from_utf8(text).unwrap();
        assert_eq!(code, want, "{who} at the kubelet endpoint: {text}");
        if want == 200 {
            assert_eq!(text, joined(&attempt1));
        }
    }

    // An unknown pod subresource is still 404.
    let (code, body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/pods/logs/nosuch",
        &ca,
        Some(admin),
    )
    .await;
    assert_eq!(code, 404, "{body}");

    // A pod that is not there.
    let (code, body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/pods/absent/log",
        &ca,
        Some(admin),
    )
    .await;
    assert_eq!(code, 404, "{body}");

    // The request is audited as what it is.
    let audited = handle.audit().any(|r| {
        r.username == "alice"
            && r.resource == "pods"
            && r.subresource == "log"
            && r.status_code == 200
    });
    assert!(audited, "the relayed pods/log request must be audited");

    handle.shutdown().await.unwrap();
}

/// [R7 finding 5 (P1)] A recreated Pod must NEVER receive its predecessor's logs
/// while the predecessor's sandbox still exists and the new Pod's sandbox does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r7_f5_recreated_pod_never_serves_predecessor_logs() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "recreate-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "recreated"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let old_pod = wait_for_pod_running(
        &remote,
        &ctx,
        "default",
        "recreated",
        Duration::from_secs(10),
    )
    .await;
    let old_uid = old_pod.metadata.uid.clone();
    let (_old_cid, old_path) = running_app_attempt(&handle, &old_uid, 0).await;
    let log_root = dir.path().join("logs");
    let mut old_log = CriLog::open(
        &log_root,
        &old_path,
        RotationPolicy {
            max_size: 4096,
            max_files: 8,
        },
    )
    .unwrap();
    write_cri_lines(
        &mut old_log,
        SystemTime::now(),
        &["old-pod-secret-log".to_owned()],
    );
    drop(old_log);

    // Confirm old pod's logs are readable first.
    let base = "/api/v1/namespaces/default/pods/recreated/log";
    let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
    assert_eq!((code, body.as_str()), (200, "old-pod-secret-log\n"));

    // Hold the kubelet informer's Pod lookup frozen at `old_uid` (deliberately one revision
    // behind!) AND hold the old sandbox in the runtime so cached UID, PodStatus, and retained
    // sandbox ALL agree on the predecessor across delete + recreate!
    let fake = handle.fake_kubelet().unwrap();
    assert!(
        fake.pods.freeze_pod("default", "recreated"),
        "expected kubelet informer to have cached old pod before recreate"
    );
    fake.runtime.fail_sandbox_removals(100);
    remote
        .delete_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "recreated",
            &DeleteOptions {
                grace_period_seconds: Some(0),
                ..DeleteOptions::default()
            },
        )
        .await
        .unwrap();
    // Wait until the API object is gone, then recreate with the same name.
    wait_until("old pod deleted from API", || async {
        remote
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                "recreated",
                &GetOptions::default(),
            )
            .await
            .is_err()
    })
    .await;
    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "recreated"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("new pod scheduled", || async {
        remote
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                "recreated",
                &GetOptions::default(),
            )
            .await
            .ok()
            .is_some_and(|p| !p.0.spec.node_name.is_empty() && p.0.metadata.uid != old_uid)
    })
    .await;
    let new_pod = remote
        .get_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "recreated",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0;
    let new_uid = new_pod.metadata.uid.clone();
    assert_ne!(new_uid, old_uid);
    // No convergence sleep: verify the kubelet informer is STILL pinned to `old_uid` AND
    // the old sandbox is still alive while the API server has `new_uid`!
    let (cached_pod, _) = fake
        .pods
        .pod_and_status("default", "recreated")
        .expect("frozen kubelet pod lookup must still see predecessor");
    assert_eq!(
        cached_pod.metadata.uid, old_uid,
        "kubelet informer must deliberately lag one revision behind at old_uid"
    );
    assert!(
        fake.runtime.sandbox_uids().contains(&old_uid),
        "old sandbox should still be present"
    );
    assert!(
        !fake.runtime.sandbox_uids().contains(&new_uid),
        "new sandbox should not exist yet"
    );

    // Requesting logs for the recreated Pod MUST NOT return the predecessor's logs:
    // API server forwards `X-RustKube-Pod-UID: <new_uid>` and kubelet rejects the mismatch!
    let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
    assert!(
        code != 200 && !body.contains("old-pod-secret-log"),
        "recreated pod received predecessor's logs! status={code} body={body:?}"
    );

    // Clear frozen view & injected failure so shutdown cleans up cleanly.
    fake.pods.clear_frozen();
    fake.runtime.fail_sandbox_removals(0);
    handle.shutdown().await.unwrap();
}

/// [R7 finding 6 (P1)] `kubectl logs --previous` during `CrashLoopBackOff` must
/// select `lastState.terminated.containerID` (the just-exited crash), NOT the
/// second-highest runtime attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r7_f6_previous_logs_during_crashloopbackoff_selects_last_terminated_attempt() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "crashloop-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "crashloop"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(
        &remote,
        &ctx,
        "default",
        "crashloop",
        Duration::from_secs(10),
    )
    .await;
    let uid = pod.metadata.uid.clone();
    let log_root = dir.path().join("logs");
    let policy = RotationPolicy {
        max_size: 4096,
        max_files: 8,
    };

    // Attempt 0 runs, writes attempt-0 logs, then crashes (exit 1).
    let (id0, path0) = running_app_attempt(&handle, &uid, 0).await;
    let mut log0 = CriLog::open(&log_root, &path0, policy).unwrap();
    write_cri_lines(
        &mut log0,
        SystemTime::now(),
        &["crash-attempt-0".to_owned()],
    );
    drop(log0);
    handle.fake_kubelet().unwrap().runtime.crash(&id0, 1);

    // Attempt 1 restarts immediately (first restart has 0 backoff), writes attempt-1 logs,
    // then crashes (exit 1) -> enters CrashLoopBackOff (10s backoff, so attempt 2 is pending).
    let (id1, path1) = running_app_attempt(&handle, &uid, 1).await;
    let mut log1 = CriLog::open(&log_root, &path1, policy).unwrap();
    write_cri_lines(
        &mut log1,
        SystemTime::now(),
        &["crash-attempt-1".to_owned()],
    );
    drop(log1);
    handle.fake_kubelet().unwrap().runtime.crash(&id1, 1);

    // Wait for CrashLoopBackOff with lastState.terminated = attempt 1.
    wait_until(
        "pod enters CrashLoopBackOff with attempt 1 in lastState",
        || async {
            let Ok(p) = remote
                .get_typed::<PodObj>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    "crashloop",
                    &GetOptions::default(),
                )
                .await
            else {
                return false;
            };
            p.0.status.container_statuses.iter().any(|cs| {
                cs.name == "app"
                    && cs
                        .state
                        .waiting
                        .as_ref()
                        .is_some_and(|w| w.reason == "CrashLoopBackOff")
                    && cs
                        .last_state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.container_id.ends_with(&id1))
            })
        },
    )
    .await;

    // During CrashLoopBackOff, `--previous` MUST return attempt 1's logs (`lastState.terminated`),
    // NOT attempt 0's logs!
    let base = "/api/v1/namespaces/default/pods/crashloop/log";
    let (code, body) =
        raw_https_get(addr, &format!("{base}?previous=true"), &ca, Some(admin)).await;
    assert_eq!(
        (code, body.as_str()),
        (200, "crash-attempt-1\n"),
        "--previous during CrashLoopBackOff must serve lastState.terminated (attempt 1), got: {body:?}"
    );

    handle.shutdown().await.unwrap();
}

/// [R7 finding 7 (P1)] The API server's kubelet client certificate MUST NOT carry
/// `O=system:masters`; deleting its RBAC binding MUST deny a fresh `pods/log` request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r7_f7_revoking_kubelet_client_rbac_denies_fresh_log_request() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "rbac-kubelet-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "rbaclog"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod =
        wait_for_pod_running(&remote, &ctx, "default", "rbaclog", Duration::from_secs(10)).await;
    let uid = pod.metadata.uid.clone();
    let (_id0, path0) = running_app_attempt(&handle, &uid, 0).await;
    let log_root = dir.path().join("logs");
    let mut log0 = CriLog::open(
        &log_root,
        &path0,
        RotationPolicy {
            max_size: 4096,
            max_files: 8,
        },
    )
    .unwrap();
    write_cri_lines(&mut log0, SystemTime::now(), &["before-revoke".to_owned()]);
    drop(log0);

    let base = "/api/v1/namespaces/default/pods/rbaclog/log";
    let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
    assert_eq!((code, body.as_str()), (200, "before-revoke\n"));

    // The kubelet client's ClusterRoleBinding must exist and deleting it must revoke access.
    remote
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            "kubeadm:apiserver-kubelet-client",
            &DeleteOptions::default(),
        )
        .await
        .expect("ClusterRoleBinding/kubeadm:apiserver-kubelet-client must exist");

    wait_until(
        "revoked kubelet client RBAC denies fresh pods/log",
        || async {
            let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
            code != 200 && !body.contains("before-revoke")
        },
    )
    .await;

    // [R7 P2-1] Direct kubelet endpoint also authenticates valid ServiceAccount
    // bearer tokens (no client cert), enforcing `get nodes/proxy` via live RBAC.
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");
    let tr_body = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#;
    let (tr_code, tr_resp) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca,
        Some(admin),
        tr_body,
    )
    .await;
    assert_eq!(tr_code, 201, "mint default SA token: {tr_resp}");
    let sa_token = serde_json::from_str::<serde_json::Value>(&tr_resp).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let kubelet_bearer_get = |token: &str| {
        let ca = ca.clone();
        let token = token.to_owned();
        async move {
            let mut roots = rustls::RootCertStore::empty();
            for der in rk_authn::decode_pem_all(&ca, "CERTIFICATE").unwrap() {
                roots.add(CertificateDer::from(der)).unwrap();
            }
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let tcp = TcpStream::connect(kubelet_addr).await.unwrap();
            let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
                .connect(ServerName::try_from("rbac-kubelet-node").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ignored = conn.await;
            });
            let req = Request::builder()
                .method("GET")
                .uri("/containerLogs/default/rbaclog/app")
                .header("host", format!("127.0.0.1:{}", kubelet_addr.port()))
                .header("authorization", format!("Bearer {token}"))
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let status = resp.status().as_u16();
            let mut body_bytes = Vec::new();
            let mut incoming = resp.into_body();
            read_stream_to_end(&mut incoming, &mut body_bytes).await;
            (status, String::from_utf8(body_bytes).unwrap())
        }
    };

    // Bogus token -> 401; valid SA token without nodes/proxy RBAC -> 403.
    let (code, _) = kubelet_bearer_get("not-a-valid-jwt").await;
    assert_eq!(code, 401);
    let (code, body) = kubelet_bearer_get(&sa_token).await;
    assert_eq!(code, 403, "SA token without RBAC must be 403: {body}");

    // Grant `system:kubelet-api-admin` to `system:serviceaccount:default:default` -> 200!
    remote
        .create_typed(
            &ctx,
            &user_binding(
                "default-sa-kubelet-api",
                "system:serviceaccount:default:default",
                "system:kubelet-api-admin",
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until(
        "SA bearer token authorized on direct kubelet endpoint",
        || async {
            let (code, body) = kubelet_bearer_get(&sa_token).await;
            code == 200 && body == "before-revoke\n"
        },
    )
    .await;

    handle.shutdown().await.unwrap();
}

/// [R7 finding 9 (P1)] WebSocket `pods/log` (`Upgrade: websocket`,
/// `Sec-WebSocket-Protocol: binary.k8s.io`) must complete the 101 upgrade AND
/// deliver actual log frames through the shipped HTTPS listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r7_f9_websocket_pods_log_delivers_frames_through_shipped_https_listener() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "ws-log-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "wslog"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod =
        wait_for_pod_running(&remote, &ctx, "default", "wslog", Duration::from_secs(10)).await;
    let uid = pod.metadata.uid.clone();
    let (_id0, path0) = running_app_attempt(&handle, &uid, 0).await;
    let log_root = dir.path().join("logs");
    let mut log0 = CriLog::open(
        &log_root,
        &path0,
        RotationPolicy {
            max_size: 4096,
            max_files: 8,
        },
    )
    .unwrap();
    write_cri_lines(&mut log0, SystemTime::now(), &["ws-frame-hello".to_owned()]);
    drop(log0);

    // Open raw TLS HTTP/1.1 connection and request WebSocket upgrade on pods/log.
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(&ca, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        rk_authn::decode_pem_all(&kc.client_cert_pem, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = rk_authn::decode_pem_single_secret(&kc.client_key_pem, "PRIVATE KEY").unwrap();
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
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let req = format!(
        "GET /api/v1/namespaces/default/pods/wslog/log HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Protocol: binary.k8s.io\r\n\r\n",
        addr.port()
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    // Read HTTP response headers + WebSocket frames until we get payload bytes or timeout.
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0, "TLS stream closed before 101 headers");
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return pos + 4;
            }
        }
    })
    .await
    .expect("timed out waiting for 101 response");
    let head = String::from_utf8_lossy(&raw[..header_end]);
    assert!(
        head.starts_with("HTTP/1.1 101 "),
        "expected 101 Switching Protocols, got: {head:?}"
    );
    // Compute RFC 6455 Sec-WebSocket-Accept = Base64(SHA-1(key || GUID)).
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    );
    let expected_accept = {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = digest.as_ref();
        let mut out = String::with_capacity(28);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TBL[(b0 >> 2) as usize] as char);
            out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(if chunk.len() > 1 {
                TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TBL[(b2 & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    };
    assert_eq!(expected_accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    let mut got_proto = None;
    let mut got_accept = None;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "sec-websocket-protocol" => got_proto = Some(v.trim().to_owned()),
                "sec-websocket-accept" => got_accept = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }
    assert_eq!(
        got_proto.as_deref(),
        Some("binary.k8s.io"),
        "missing/wrong binary.k8s.io protocol header: {head:?}"
    );
    assert_eq!(
        got_accept.as_deref(),
        Some(expected_accept.as_str()),
        "Sec-WebSocket-Accept mismatch: {head:?}"
    );

    let mut ws_bytes = raw[header_end..].to_vec();
    let payload = tokio::time::timeout(Duration::from_secs(5), async {
        let mut collected = Vec::new();
        let mut in_binary = false;
        loop {
            // Parse strict unmasked server->client RFC 6455 binary frames (`binary.k8s.io`).
            while ws_bytes.len() >= 2 {
                let fin = (ws_bytes[0] & 0x80) != 0;
                let rsv = ws_bytes[0] & 0x70;
                let opcode = ws_bytes[0] & 0x0f;
                let masked = (ws_bytes[1] & 0x80) != 0;
                assert_eq!(rsv, 0, "unexpected non-zero RSV bits in WebSocket frame");
                assert!(!masked, "server->client WebSocket frame must not be masked");
                let len_byte = ws_bytes[1] & 0x7f;
                let (hdr_len, pay_len) = if len_byte < 126 {
                    (2usize, usize::from(len_byte))
                } else if len_byte == 126 {
                    if ws_bytes.len() < 4 {
                        break;
                    }
                    (
                        4,
                        usize::from(u16::from_be_bytes([ws_bytes[2], ws_bytes[3]])),
                    )
                } else {
                    if ws_bytes.len() < 10 {
                        break;
                    }
                    let n = u64::from_be_bytes([
                        ws_bytes[2],
                        ws_bytes[3],
                        ws_bytes[4],
                        ws_bytes[5],
                        ws_bytes[6],
                        ws_bytes[7],
                        ws_bytes[8],
                        ws_bytes[9],
                    ]);
                    (10, usize::try_from(n).unwrap())
                };
                if ws_bytes.len() < hdr_len + pay_len {
                    break;
                }
                let frame_payload = ws_bytes[hdr_len..hdr_len + pay_len].to_vec();
                ws_bytes.drain(..hdr_len + pay_len);
                match opcode {
                    0x2 => {
                        assert!(
                            !in_binary,
                            "unexpected new binary frame while fragmented binary message is active"
                        );
                        collected.extend_from_slice(&frame_payload);
                        in_binary = !fin;
                    }
                    0x0 => {
                        assert!(
                            in_binary,
                            "unexpected WebSocket continuation frame outside an active binary message"
                        );
                        collected.extend_from_slice(&frame_payload);
                        in_binary = !fin;
                    }
                    0x1 => {
                        panic!("binary.k8s.io WebSocket stream sent forbidden text frame (opcode 0x1)");
                    }
                    0x8 => {
                        assert!(fin && !in_binary, "invalid close frame state");
                        return collected;
                    }
                    0x9 | 0xa => {
                        assert!(fin, "control frame must not be fragmented");
                    }
                    other => panic!("unexpected WebSocket opcode 0x{other:x}"),
                }
            }
            if !in_binary
                && collected
                    .windows(b"ws-frame-hello\n".len())
                    .any(|w| w == b"ws-frame-hello\n")
            {
                return collected;
            }
            let n = tls.read(&mut buf).await.unwrap();
            if n == 0 {
                return collected;
            }
            ws_bytes.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("timed out waiting for WebSocket pods/log frames (listener lacks upgrade support!)");
    let text = String::from_utf8(payload).unwrap();
    assert_eq!(text, "ws-frame-hello\n");

    handle.shutdown().await.unwrap();
}

/// Verifies the interaction between `N1` anonymous authentication / pre-body
/// authorization and `pods/log` node-proxy routing:
/// 1. With `--anonymous-auth=true` (default), unauthenticated `GET`/`POST` to
///    `pods/log` (including unsent `Content-Length` bodies and percent-encoded
///    `/%6cog` paths) fail closed immediately with `403 Forbidden`, never leak
///    pod logs, never buffer request bodies, and record `pods/log` audit
///    denials, while authorized `GET pods/log` returns `200 OK` and audits
///    `Allow`.
/// 2. With `--anonymous-auth=false`, unauthenticated `pods/log` (plain and
///    percent-encoded) fail closed with `401 Unauthorized` while authorized
///    `GET pods/log` still succeeds with `200 OK`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_n1_pods_log_anonymous_auth_403_401_pre_body_and_authorized() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    // --- Part 1: --anonymous-auth=true (default) ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Ephemeral;
        cfg.node_name = "anon-log-node".to_owned();
        assert!(cfg.anonymous_auth);
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let addr = handle.local_addr();
        let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
        let ctx = RequestContext::new(Identity::default());
        let ca = handle.pki().ca_cert_pem().to_owned();
        let kc = handle.pki().admin_kubeconfig(handle.server_url());
        let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

        remote
            .create_typed(
                &ctx,
                &sample_pod("default", "anon-log-pod"),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let pod = wait_for_pod_running(
            &remote,
            &ctx,
            "default",
            "anon-log-pod",
            Duration::from_secs(10),
        )
        .await;
        let (_cid, path0) = running_app_attempt(&handle, &pod.metadata.uid, 0).await;
        let log_root = dir.path().join("logs");
        let policy = RotationPolicy {
            max_size: 4096,
            max_files: 4,
        };
        let mut log0 = CriLog::open(&log_root, &path0, policy).unwrap();
        write_cri_lines(
            &mut log0,
            SystemTime::now(),
            &["secret-pod-log-line".to_owned()],
        );
        drop(log0);

        let log_path = "/api/v1/namespaces/default/pods/anon-log-pod/log";
        let encoded_log_path = "/api/v1/namespaces/default/pods/anon-log-pod/%6cog";

        // Anonymous GET pods/log -> 403 Forbidden, no log leak, audited.
        let (code, body) = raw_https_get(addr, log_path, &ca, None).await;
        assert_eq!(code, 403, "anonymous GET pods/log must return 403: {body}");
        assert!(
            !body.contains("secret-pod-log-line"),
            "anonymous 403 must never leak pod logs: {body}"
        );

        // Anonymous GET/POST pods/log and percent-encoded /%6cog with unsent
        // Content-Length body must immediately return 403 without buffering.
        for req_bytes in [
            format!(
                "GET {log_path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n"
            ),
            format!(
                "POST {log_path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n"
            ),
            format!(
                "GET {encoded_log_path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n"
            ),
        ] {
            let (pre_code, pre_resp) = raw_tls_exchange_bytes(
                addr,
                &ca,
                None,
                req_bytes.as_bytes(),
                Duration::from_secs(3),
                false,
            )
            .await
            .unwrap_or_else(|e| panic!("anonymous pods/log with unsent body must not hang: {e}"));
            assert_eq!(
                pre_code, 403,
                "anonymous pods/log with unsent body must return 403 immediately: {pre_resp}"
            );
            assert!(
                !pre_resp.contains("secret-pod-log-line"),
                "anonymous response must never leak pod logs: {pre_resp}"
            );
        }

        // Authorized admin GET pods/log -> 200 OK with expected log output.
        let (ok_code, ok_body) = raw_https_get(addr, log_path, &ca, Some(admin)).await;
        assert_eq!(
            ok_code, 200,
            "authorized GET pods/log must return 200: {ok_body}"
        );
        assert_eq!(ok_body, "secret-pod-log-line\n");

        // Verify audit trail captured both the anonymous Deny (403) and admin Allow (200).
        let records = handle.audit().snapshot();
        assert!(
            records.iter().any(|r| {
                r.username == "system:anonymous"
                    && r.resource_request
                    && r.resource == "pods"
                    && r.subresource == "log"
                    && r.verb == "get"
                    && r.decision == AuditDecision::Deny
                    && r.status_code == 403
            }),
            "audit trail must record anonymous 403 Deny on pods/log"
        );
        assert!(
            records.iter().any(|r| {
                r.resource_request
                    && r.resource == "pods"
                    && r.subresource == "log"
                    && r.verb == "get"
                    && r.decision == AuditDecision::Allow
                    && r.status_code == 200
            }),
            "audit trail must record authorized 200 Allow on pods/log"
        );

        handle.shutdown().await.unwrap();
    }

    // --- Part 2: --anonymous-auth=false ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Ephemeral;
        cfg.node_name = "noanon-log-node".to_owned();
        cfg.anonymous_auth = false;
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let addr = handle.local_addr();
        let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
        let ctx = RequestContext::new(Identity::default());
        let ca = handle.pki().ca_cert_pem().to_owned();
        let kc = handle.pki().admin_kubeconfig(handle.server_url());
        let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

        remote
            .create_typed(
                &ctx,
                &sample_pod("default", "noanon-log-pod"),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let pod = wait_for_pod_running(
            &remote,
            &ctx,
            "default",
            "noanon-log-pod",
            Duration::from_secs(10),
        )
        .await;
        let (_cid, path0) = running_app_attempt(&handle, &pod.metadata.uid, 0).await;
        let log_root = dir.path().join("logs");
        let policy = RotationPolicy {
            max_size: 4096,
            max_files: 4,
        };
        let mut log0 = CriLog::open(&log_root, &path0, policy).unwrap();
        write_cri_lines(
            &mut log0,
            SystemTime::now(),
            &["private-pod-log-line".to_owned()],
        );
        drop(log0);

        let log_path = "/api/v1/namespaces/default/pods/noanon-log-pod/log";
        let encoded_log_path = "/api/v1/namespaces/default/pods/noanon-log-pod/%6cog";

        for path in [log_path, encoded_log_path] {
            let (code, body) = raw_https_get(addr, path, &ca, None).await;
            assert_eq!(
                code, 401,
                "unauthenticated GET {path} with --anonymous-auth=false must return 401: {body}"
            );
            assert!(
                !body.contains("private-pod-log-line"),
                "401 response must never leak pod logs: {body}"
            );
        }

        let (ok_code, ok_body) = raw_https_get(addr, log_path, &ca, Some(admin)).await;
        assert_eq!(
            ok_code, 200,
            "authorized GET pods/log with --anonymous-auth=false must return 200: {ok_body}"
        );
        assert_eq!(ok_body, "private-pod-log-line\n");

        handle.shutdown().await.unwrap();
    }
}

/// Custom `--log-root` propagates uniformly to `KubeletConfig`, `/configz`
/// (`podLogsDir`), legacy `<parent>/containers` symlinks, log streaming, and
/// pod deletion cleanup.
#[tokio::test]
async fn custom_log_root_unifies_configz_streaming_and_legacy_symlinks() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = tempfile::tempdir().unwrap();
    let custom_pods_dir = dir.path().join("custom-log-root").join("pods");
    let custom_containers_dir = dir.path().join("custom-log-root").join("containers");

    let mut cfg = ServerConfig::for_tests(dir.path().join("data"));
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "localhost".to_owned();
    cfg.log_root = Some(custom_pods_dir.clone());
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    // 1. Kubelet `/configz` reports the configured `podLogsDir`.
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");
    let (cz_code, cz_body) = raw_https_get(kubelet_addr, "/configz", &ca, Some(admin)).await;
    assert_eq!(cz_code, 200, "{cz_body}");
    let cz: serde_json::Value = serde_json::from_str(&cz_body).unwrap();
    assert_eq!(
        cz["kubeletconfig"]["podLogsDir"],
        serde_json::json!(custom_pods_dir.to_string_lossy().as_ref())
    );

    // 2. Pod created on the node gets its CRI log path under `custom_pods_dir`
    // and its legacy symlink under sibling `custom_containers_dir`.
    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "custom-log-pod"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(
        &remote,
        &ctx,
        "default",
        "custom-log-pod",
        Duration::from_secs(10),
    )
    .await;
    let uid = pod.metadata.uid.clone();
    let (cid0, path0) = running_app_attempt(&handle, &uid, 0).await;
    assert!(
        path0.starts_with(&custom_pods_dir),
        "container log_path {} must live under custom --log-root {}",
        path0.display(),
        custom_pods_dir.display()
    );

    let policy = RotationPolicy {
        max_size: 4096,
        max_files: 4,
    };
    let mut log0 = CriLog::open(&custom_pods_dir, &path0, policy).unwrap();
    write_cri_lines(
        &mut log0,
        SystemTime::now(),
        &["hello-custom-log-root".to_owned()],
    );
    drop(log0);

    // Legacy symlink exists and resolves through `../pods/...` to the CRI log.
    let legacy_link = custom_containers_dir.join(format!("custom-log-pod_default_app-{cid0}.log"));
    assert_eq!(
        std::fs::read_link(&legacy_link).expect("legacy symlink in sibling containers dir"),
        PathBuf::from(format!("../pods/default_custom-log-pod_{uid}/app/0.log"))
    );
    assert!(
        std::fs::read_to_string(&legacy_link)
            .unwrap()
            .contains("hello-custom-log-root")
    );

    // 3. Log streaming reads from `custom_pods_dir`.
    let (log_code, log_body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/pods/custom-log-pod/log",
        &ca,
        Some(admin),
    )
    .await;
    assert_eq!(log_code, 200, "{log_body}");
    assert_eq!(log_body, "hello-custom-log-root\n");

    // 4. Deleting the pod cleans up both `custom_pods_dir` entry and legacy symlink.
    remote
        .delete_typed::<rk_kubelet::api::PodObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "custom-log-pod",
            &rk_client_api::DeleteOptions::default(),
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while legacy_link.symlink_metadata().is_ok()
        || custom_pods_dir
            .join(format!("default_custom-log-pod_{uid}"))
            .exists()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for pod log dir and legacy symlink cleanup"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    handle.shutdown().await.unwrap();
}
