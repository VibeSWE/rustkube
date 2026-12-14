//! F-332: a pod `DELETE` with `gracePeriodSeconds=9223372036854775807`
//! (or a pod whose `terminationGracePeriodSeconds` is `i64::MAX`) used to
//! panic the kubelet's pod worker on `Instant + Duration` overflow, which
//! with the shipped `panic = "abort"` release profile took the whole server
//! down. Driven through the shipped server path (real apiserver, scheduler
//! binding, kubelet, durable store) with the fake runtime.
//!
//! Upstream semantics (R3-3): `time.Duration(MaxInt64) * time.Second` wraps
//! to `-1s`, so the apiserver stores `deletionTimestamp = now - 1s` and the
//! kubelet's kill is short (upstream: an immediate `SIGKILL`; here the
//! two-second minimum stop window).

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

/// Waits until the kubelet sent `app` its stop (and checks no panic), and
/// checks it was the short kill upstream's wrapped `MaxInt64` grace gives:
/// the two-second minimum window, not decades.
async fn wait_stop_sent(fake: &rk_kubelet::fake::FakeRuntime, stage: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let ops = fake.op_names();
        if let Some(op) = ops.iter().find(|op| op.starts_with("stop app#")) {
            assert!(op.ends_with(" grace=2s"), "{stage}: not a short kill: {op}");
            break;
        }
        assert_no_overflow_panic(stage);
        assert!(
            Instant::now() < deadline,
            "{stage}: kubelet never stopped the container: {:?}",
            fake.op_names()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Unix seconds now.
fn unix_now() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(d.as_secs()).unwrap()
}

/// `DELETE` with `gracePeriodSeconds=i64::MAX` over JSON (as kubectl sends
/// it): accepted (upstream accepts any non-negative value), answered with
/// `deletionGracePeriodSeconds=i64::MAX` and upstream's wrapped
/// `deletionTimestamp` (`now - 1s`, delete.go:163); the kubelet sends the
/// container a short stop and the pod is deleted — the server stays up
/// throughout.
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
    p.0.spec.termination_grace_period_seconds = Some(30);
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
    let after = unix_now();
    assert_eq!(code, 200, "DELETE gracePeriodSeconds=i64::MAX: {body}");

    // The kubelet acts on it: the container is sent a short stop instead
    // of the pod worker panicking.
    wait_stop_sent(&fake.runtime, "after DELETE").await;
    assert_ready(&handle, "after DELETE").await;

    // The stored object (as answered) keeps the requested grace and
    // upstream's wrapped, decodable `deletionTimestamp`: one second before
    // the request's `now`.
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
    assert!(
        ts.unix_seconds() < after && ts.unix_seconds() >= after - 60,
        "{ts:?} vs now {after}"
    );

    wait_gone(&handle, &remote, "max-grace", Duration::from_secs(60)).await;
    assert_no_overflow_panic("end");
    handle.shutdown().await.unwrap();
}

/// A pod created with `terminationGracePeriodSeconds=i64::MAX` survives a
/// server restart (the restarted kubelet re-syncs it and starts its
/// container again) and then a default `DELETE` (grace from the spec, which
/// wraps like upstream): the kubelet sends a short stop without panicking,
/// `/readyz` stays OK and the pod is deleted.
///
/// (Server stop joining in-flight LONG graceful kills is F-336, tracked
/// separately; this grace is a short kill.)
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

/// The admin kubeconfig of `handle` (client cert + key).
fn admin_kubeconfig(handle: &ServerHandle) -> rk_authn::AdminKubeconfig {
    rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle.kubeconfig_path()).unwrap(),
    )
    .unwrap()
}

/// Admin request over HTTPS with a body of `content_type`.
async fn admin_request(
    handle: &ServerHandle,
    method: &str,
    path: &str,
    content_type: &str,
    body: &'static [u8],
) -> (u16, String) {
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = admin_kubeconfig(handle);
    raw_https_request_body(
        handle.local_addr(),
        method,
        path,
        &ca,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
        &[
            ("content-type", content_type),
            ("accept", "application/json"),
        ],
        Bytes::from_static(body),
    )
    .await
    .unwrap()
}

/// `(deletionTimestamp seconds, deletionGracePeriodSeconds)` from a JSON
/// GET; the timestamp must decode (four-digit year).
async fn stamp_of(handle: &ServerHandle, name: &str, stage: &str) -> (i64, i64) {
    let path = format!("/api/v1/namespaces/default/pods/{name}");
    let (code, body) = admin_request(handle, "GET", &path, "application/json", b"").await;
    assert_eq!(code, 200, "{stage}: GET {name}: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let ts = v["metadata"]["deletionTimestamp"]
        .as_str()
        .unwrap_or_else(|| panic!("{stage}: no deletionTimestamp: {body}"));
    let ts = rk_api_meta::wellknown::Time::parse(ts)
        .unwrap_or_else(|e| panic!("{stage}: deletionTimestamp {ts:?} must decode: {e:?}"));
    let grace = v["metadata"]["deletionGracePeriodSeconds"]
        .as_i64()
        .unwrap_or_else(|| panic!("{stage}: no deletionGracePeriodSeconds: {body}"));
    (ts.unix_seconds(), grace)
}

/// `DeleteOptions` body with `gracePeriodSeconds`.
fn delete_body(grace: i64) -> &'static [u8] {
    let s = format!(r#"{{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":{grace}}}"#);
    Box::leak(s.into_bytes().into_boxed_slice())
}

/// F-332 (R4-3): an rc16 pending deletion — `deletionTimestamp = start +
/// grace` in saturating seconds, with a grace whose nanoseconds overflow
/// `i64`, held by a finalizer, bound to a node that never shows up — written
/// raw to the durable store, survives a restart (WAL replay). A re-DELETE
/// recovers its start from the rc16 deadline (`start + 600`, where the
/// Go-wrapped start is ~584 years off and an unknown start would give
/// `now + 600`); a DELETE 5 then shortens to now (`start + 5` is past, Go's
/// `grace = 1`); a force gives `(now, 0)`; every JSON GET after a
/// `DELETE` decodes; and a
/// finalizer-removing merge patch deletes it.
///
/// (The re-DELETE uses 600 s rather than 5 s because the restart takes
/// longer than 5 s: `start + 5` would already be in the past.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16_pending_deletion_replays_and_stays_readable() {
    const G: i64 = 300_000_000_000;
    record_panics();
    let dir = TempDir::new().unwrap();
    let node = "f332-rc16-node";
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    // rc16's start (the first DELETE's `now`): 300 s ago.
    let start = unix_now() - 300;
    let mut pod = rk_api_core::Pod::default();
    pod.metadata.name = "rc16".to_owned();
    pod.metadata.namespace = NS.to_owned();
    pod.metadata.uid = "00000000-0000-0000-0000-0000000000a1".to_owned();
    pod.metadata.creation_timestamp = rk_api_meta::wellknown::Time::from_unix_seconds(start - 100);
    pod.metadata.finalizers = vec!["example.com/hold".to_owned()];
    pod.metadata.deletion_timestamp =
        Some(rk_api_meta::wellknown::Time::from_unix_seconds(start + G));
    pod.metadata.deletion_grace_period_seconds = Some(G);
    pod.spec.node_name = "f332-offline-node".to_owned();
    pod.spec.containers = Some(vec![rk_api_core::core_v1::Container {
        name: "c".to_owned(),
        image: "busybox".to_owned(),
        ..rk_api_core::core_v1::Container::default()
    }]);
    // As stored: defaulted on create.
    rk_api_core::defaults::apply_defaults_pod(&mut pod);
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&pod, &mut raw).unwrap();
    handle
        .store()
        .txn(TxnRequest::put("/registry/pods/default/rc16", raw))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("restart replays the rc16 record");
    assert_ready(&handle, "after restart").await;
    let path = "/api/v1/namespaces/default/pods/rc16";
    // The replayed rc16 record itself is served as stored (its legacy
    // deadline is a five-digit year: legacy data, not decoded here); every
    // value the server writes from here on must decode.
    let (code, body) = admin_request(&handle, "GET", path, "application/json", b"").await;
    assert_eq!(code, 200, "GET replayed rc16 record: {body}");
    assert!(
        body.contains("\"deletionGracePeriodSeconds\":300000000000"),
        "replayed rc16 record: {body}"
    );

    let (code, body) = admin_request(
        &handle,
        "DELETE",
        path,
        "application/json",
        delete_body(600),
    )
    .await;
    assert_eq!(code, 200, "re-DELETE 600: {body}");
    assert_eq!(
        stamp_of(&handle, "rc16", "re-DELETE 600").await,
        (start + 600, 600),
        "start recovered from the rc16 deadline"
    );

    let before = unix_now();
    let (code, body) =
        admin_request(&handle, "DELETE", path, "application/json", delete_body(5)).await;
    assert_eq!(code, 200, "re-DELETE 5: {body}");
    let (ts, grace) = stamp_of(&handle, "rc16", "re-DELETE 5").await;
    assert_eq!(grace, 1, "start + 5 is past: Go's grace 1");
    assert!(ts >= before && ts <= unix_now(), "{ts} vs now {before}");

    let before = unix_now();
    let (code, body) =
        admin_request(&handle, "DELETE", path, "application/json", delete_body(0)).await;
    assert_eq!(code, 200, "force: {body}");
    let (ts, grace) = stamp_of(&handle, "rc16", "force").await;
    assert_eq!(grace, 0);
    assert!(ts >= before && ts <= unix_now(), "{ts} vs now {before}");

    let (code, body) = admin_request(
        &handle,
        "PATCH",
        path,
        "application/merge-patch+json",
        br#"{"metadata":{"finalizers":null}}"#,
    )
    .await;
    assert_eq!(code, 200, "finalizer-removing PATCH: {body}");
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    wait_gone(&handle, &remote, "rc16", Duration::from_secs(30)).await;
    assert_no_overflow_panic("end");
    handle.shutdown().await.unwrap();
}
