//! F-332: a pod `DELETE` with `gracePeriodSeconds=9223372036854775807`
//! (or a pod whose `terminationGracePeriodSeconds` is `i64::MAX`) used to
//! panic the kubelet's pod worker on `Instant + Duration` overflow, which
//! with the shipped `panic = "abort"` release profile took the whole server
//! down. Driven through the shipped server path (real apiserver, scheduler
//! binding, kubelet, durable store) with the fake runtime.

use std::sync::Mutex;

use super::*;

const NS: &str = "default";

/// Panic messages seen anywhere in this process (a pod worker runs on a
/// spawned task, so its panic never reaches the test thread by itself).
static PANICS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Records every panic message (keeping the default report), once per process.
fn record_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let p = info.payload();
            let msg = match (p.downcast_ref::<&str>(), p.downcast_ref::<String>()) {
                (Some(s), _) => (*s).to_owned(),
                (None, Some(s)) => s.clone(),
                (None, None) => String::new(),
            };
            let at = info
                .location()
                .map_or_else(String::new, |l| format!("{}:{}", l.file(), l.line()));
            PANICS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("{msg} at {at}"));
            prev(info);
        }));
    });
}

/// Fails on any recorded time-arithmetic overflow panic (the F-332 class).
fn assert_no_overflow_panic(stage: &str) {
    let seen = PANICS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let bad: Vec<&String> = seen
        .iter()
        .filter(|m| m.contains("overflow") || m.contains("instant.rs"))
        .collect();
    assert!(
        bad.is_empty(),
        "{stage}: a server task panicked on time overflow (F-332): {bad:?}"
    );
}

fn huge_grace_pod(name: &str, node: &str) -> PodObj {
    let mut p = sample_pod(NS, name);
    p.0.spec.node_name = node.to_owned();
    p.0.spec.termination_grace_period_seconds = Some(i64::MAX);
    p
}

async fn get_pod(r: &RemoteClient, name: &str) -> Result<Pod, ClientError> {
    r.get_typed::<PodObj>(
        &RequestContext::new(Identity::default()),
        NamespaceScope::Namespaced(NS.to_owned()),
        name,
        &GetOptions::default(),
    )
    .await
    .map(|p| p.0)
}

/// `/readyz` answers `200 ok` (the process is up and serving).
async fn assert_ready(handle: &ServerHandle, stage: &str) {
    let ca = handle.pki().ca_cert_pem().to_owned();
    let (code, body) = raw_https_get(handle.local_addr(), "/readyz", &ca, None).await;
    assert_eq!((code, body.as_str()), (200, "ok"), "{stage}: /readyz");
}

/// Waits until `name` is gone from the API (`NotFound`), checking that the
/// server keeps serving and no task panicked meanwhile.
async fn wait_gone(handle: &ServerHandle, r: &RemoteClient, name: &str, within: Duration) {
    let deadline = Instant::now() + within;
    loop {
        match get_pod(r, name).await {
            Err(e) if e.is_not_found() => break,
            other => {
                assert_no_overflow_panic(name);
                assert!(
                    Instant::now() < deadline,
                    "{name} never deleted: {:?}",
                    other.map(|p| (p.metadata.deletion_timestamp, p.status.phase))
                );
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_ready(handle, name).await;
}

/// Waits until the kubelet sent `app` its stop (and checks no panic).
async fn wait_stop_sent(fake: &rk_kubelet::fake::FakeRuntime, stage: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !fake.op_names().iter().any(|op| op.starts_with("stop app#")) {
        assert_no_overflow_panic(stage);
        assert!(
            Instant::now() < deadline,
            "{stage}: kubelet never stopped the container: {:?}",
            fake.op_names()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `DELETE` with `gracePeriodSeconds=i64::MAX` over JSON (as kubectl sends
/// it): accepted (upstream accepts any non-negative value), answered with
/// `deletionGracePeriodSeconds=i64::MAX` and a representable, decodable
/// `deletionTimestamp`; the kubelet sends the container its stop (it exits
/// on `SIGTERM`) and the pod is deleted — the server stays up throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_with_max_grace_period_keeps_the_server_up() {
    record_panics();
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());
    let node = cfg.node_name.clone();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let fake = handle.fake_kubelet().unwrap().clone();

    let mut p = sample_pod(NS, "max-grace");
    p.0.spec.node_name.clone_from(&node);
    remote
        .create_typed(&ctx, &p, &CreateOptions::default())
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, NS, "max-grace", Duration::from_secs(30)).await;

    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let (code, body) = raw_https_request_body(
        handle.local_addr(),
        "DELETE",
        "/api/v1/namespaces/default/pods/max-grace",
        &ca,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
        &[("content-type", "application/json")],
        Bytes::from_static(br#"{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":9223372036854775807}"#),
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "DELETE gracePeriodSeconds=i64::MAX: {body}");

    // The kubelet acts on it: the container is sent its stop with the
    // (saturated) grace instead of the pod worker panicking.
    wait_stop_sent(&fake.runtime, "after DELETE").await;
    assert_ready(&handle, "after DELETE").await;

    // The stored object (as answered) keeps the requested grace and a
    // representable, decodable `deletionTimestamp`.
    assert!(
        body.contains("\"deletionGracePeriodSeconds\":9223372036854775807"),
        "{body}"
    );
    let ts = body
        .split("\"deletionTimestamp\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("deletionTimestamp in the DELETE response");
    let ts = rk_api_meta::wellknown::Time::parse(ts)
        .unwrap_or_else(|e| panic!("deletionTimestamp {ts:?} must round-trip: {e:?}"));
    assert!(ts.unix_seconds() > 0, "{ts:?}");

    wait_gone(&handle, &remote, "max-grace", Duration::from_secs(60)).await;
    assert_no_overflow_panic("end");
    handle.shutdown().await.unwrap();
}

/// A pod created with `terminationGracePeriodSeconds=i64::MAX` survives a
/// server restart (the restarted kubelet re-syncs it and starts its
/// container again) and then a default `DELETE` (grace from the spec): the
/// kubelet stops the container without panicking, `/readyz` stays OK and
/// the pod is deleted.
///
/// (A restart WHILE such a pod is terminating with a container that ignores
/// `SIGTERM` is not exercised: the kubelet joins in-flight graceful kills on
/// shutdown, so server stop waits out any long grace — a separate,
/// pre-existing behaviour, not an overflow.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_termination_grace_pod_survives_restart_and_delete() {
    record_panics();
    let dir = TempDir::new().unwrap();
    let node = "f332-node";
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    remote
        .create_typed(
            &ctx,
            &huge_grace_pod("forever", node),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, NS, "forever", Duration::from_secs(30)).await;
    assert_no_overflow_panic("before restart");
    handle.shutdown().await.unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("restart with a max-grace pod");
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let fake = handle.fake_kubelet().unwrap().clone();
    assert_ready(&handle, "after restart").await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while !fake
        .runtime
        .op_names()
        .iter()
        .any(|op| op.starts_with("start app#"))
    {
        assert_no_overflow_panic("after restart");
        assert!(
            Instant::now() < deadline,
            "restarted kubelet never started app: {:?}",
            fake.runtime.op_names()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    wait_for_pod_running(&remote, &ctx, NS, "forever", Duration::from_secs(30)).await;

    remote
        .delete_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced(NS),
            "forever",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    wait_stop_sent(&fake.runtime, "after DELETE").await;
    assert_ready(&handle, "after DELETE").await;
    wait_gone(&handle, &remote, "forever", Duration::from_secs(60)).await;
    assert_no_overflow_panic("end");
    handle.shutdown().await.unwrap();
}
