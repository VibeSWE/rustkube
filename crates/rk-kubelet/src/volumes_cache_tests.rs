use super::*;

#[tokio::test]
async fn volume_source_cache_refcounts_evicts_and_tracks_revisions() {
    use crate::clock::{SharedClock, SystemClock};
    use crate::fake::FakeApiServer;
    use rk_client_api::Identity;

    let clock: SharedClock = Arc::new(SystemClock);
    let server = FakeApiServer::new(clock);
    let api = Arc::new(server.clone());
    let ctx = RequestContext::new(Identity::node("n1").expect("id"));
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let cache = VolumeSourceCache::with_ttl(Duration::from_secs(60)).with_shutdown(stop_rx);

    let mut cm = v1::ConfigMap::default();
    cm.metadata.namespace = "default".to_owned();
    cm.metadata.name = "shared-cfg".to_owned();
    cm.data = Some(BTreeMap::from([("k".to_owned(), "v1".to_owned())]));
    server.create(&cm).expect("create cm");

    let mk_pod = |uid: &str| {
        let mut p = v1::Pod::default();
        p.metadata.namespace = "default".to_owned();
        p.metadata.name = format!("pod-{uid}");
        p.metadata.uid = uid.to_owned();
        p.spec.volumes.push(v1::Volume {
            name: "cfg".to_owned(),
            volume_source: v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: v1::LocalObjectReference {
                        name: "shared-cfg".to_owned(),
                    },
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        });
        p
    };

    let p1 = mk_pod("u1");
    let p2 = mk_pod("u2");

    let _ = Box::pin(fetch_volume_sources_cached(
        &api,
        &ctx,
        &p1,
        None,
        SystemTime::now(),
        false,
        &cache,
    ))
    .await
    .expect("fetch p1");
    let _ = Box::pin(fetch_volume_sources_cached(
        &api,
        &ctx,
        &p2,
        None,
        SystemTime::now(),
        false,
        &cache,
    ))
    .await
    .expect("fetch p2");
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.watch_count(), 1);

    let rev1 = cache.volume_source_revisions(&p1).expect("rev1");
    assert_eq!(rev1.len(), 1);

    // Updating the ConfigMap pushes through the watch and advances the revision.
    let mut cm2 = server
        .get::<v1::ConfigMap>("default", "shared-cfg")
        .expect("get cm");
    cm2.data = Some(BTreeMap::from([("k".to_owned(), "v2".to_owned())]));
    server.force_update(&cm2).expect("update cm");
    for _ in 0..32 {
        if cache.volume_source_revisions(&p1) != Some(rev1.clone()) {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let rev2 = cache.volume_source_revisions(&p1).expect("rev2");
    assert_ne!(rev1, rev2, "watch update must bump revision");

    // Releasing pod 1 keeps the entry and watch alive for pod 2.
    cache.release_pod("u1");
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.watch_count(), 1);

    // Releasing pod 2 (last referencing pod) evicts payload and aborts watch.
    cache.release_pod("u2");
    assert_eq!(cache.len(), 0, "payload evicted when refcount reaches 0");
    assert_eq!(
        cache.watch_count(),
        0,
        "watch aborted when refcount reaches 0"
    );
}

fn test_cm(name: &str, val: &str, immutable: bool) -> v1::ConfigMap {
    let mut cm = v1::ConfigMap::default();
    cm.metadata.namespace = "default".to_owned();
    cm.metadata.name = name.to_owned();
    cm.immutable = immutable.then_some(true);
    cm.data = Some(BTreeMap::from([("k".to_owned(), val.to_owned())]));
    cm
}

fn test_secret(name: &str, val: &[u8]) -> v1::Secret {
    let mut s = v1::Secret::default();
    s.metadata.namespace = "default".to_owned();
    s.metadata.name = name.to_owned();
    s.data = Some(BTreeMap::from([("tok".to_owned(), Some(val.to_vec()))]));
    s
}

fn test_source_pod(uid: &str, cms: &[&str], secrets: &[&str]) -> v1::Pod {
    let mut p = v1::Pod::default();
    p.metadata.namespace = "default".to_owned();
    p.metadata.name = format!("pod-{uid}");
    p.metadata.uid = uid.to_owned();
    for &name in cms {
        p.spec.volumes.push(v1::Volume {
            name: format!("v-{name}"),
            volume_source: v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: v1::LocalObjectReference {
                        name: name.to_owned(),
                    },
                    optional: Some(true),
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        });
    }
    for &name in secrets {
        p.spec.volumes.push(v1::Volume {
            name: format!("v-{name}"),
            volume_source: v1::VolumeSource {
                secret: Some(Box::new(v1::SecretVolumeSource {
                    secret_name: name.to_owned(),
                    optional: Some(true),
                    ..v1::SecretVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        });
    }
    p
}

async fn yield_tasks() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

async fn fetch_cached(
    api: &Arc<crate::fake::FakeApiServer>,
    ctx: &RequestContext,
    pod: &v1::Pod,
    cache: &VolumeSourceCache,
) -> VolumeSources {
    Box::pin(fetch_volume_sources_cached(
        api,
        ctx,
        pod,
        None,
        SystemTime::now(),
        false,
        cache,
    ))
    .await
    .expect("fetch_volume_sources_cached")
}

#[tokio::test(start_paused = true)]
async fn volume_source_cache_stops_watching_after_forbidden_and_refreshes_by_ttl() {
    use crate::clock::{SharedClock, SystemClock};
    use crate::fake::{FakeApiServer, FakeVerb};
    use rk_api_meta::Status;
    use rk_client_api::{ClientError, Identity};

    let clock: SharedClock = Arc::new(SystemClock);
    let server = FakeApiServer::new(clock);
    let api = Arc::new(server.clone());
    let ctx = RequestContext::new(Identity::node("n1").expect("id"));
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let ttl = Duration::from_secs(60);
    let cache = VolumeSourceCache::with_ttl(ttl).with_shutdown(stop_rx);

    server.create(&test_cm("cm-1", "v1", false)).expect("cm-1");
    server.create(&test_cm("cm-2", "v1", false)).expect("cm-2");
    server.create(&test_cm("cm-3", "v1", false)).expect("cm-3");
    server
        .create(&test_cm("cm-imm", "fixed", true))
        .expect("imm");
    server.create(&test_secret("sec-1", b"s1")).expect("sec-1");

    // Inject a single 403 per kind (NodeAuthorizer's `get`-only contract).
    let forbidden = || {
        ClientError::from_status(Status::failure(
            403,
            "Forbidden",
            "can only get individual resources of this type",
        ))
    };
    server.inject_fault(FakeVerb::Watch, "configmaps", forbidden());
    server.inject_fault(FakeVerb::Watch, "secrets", forbidden());

    let p1 = test_source_pod("u1", &["cm-1", "cm-2", "cm-imm"], &["sec-1"]);
    let p2 = test_source_pod("u2", &["cm-1"], &["sec-1"]);
    let p3 = test_source_pod("u3", &["cm-3"], &[]);

    let _ = fetch_cached(&api, &ctx, &p1, &cache).await;
    yield_tasks().await;
    assert_eq!(server.count(FakeVerb::Watch, "configmaps"), 1);
    assert_eq!(server.count(FakeVerb::Watch, "secrets"), 1);
    assert_eq!(cache.watch_count(), 0);
    assert_eq!(cache.len(), 4);
    assert_eq!(server.count(FakeVerb::Get, "configmaps"), 3);
    assert_eq!(server.count(FakeVerb::Get, "secrets"), 1);
    assert!(cache.volume_source_revisions(&p1).is_some());

    // Within TTL, p2 hits cache (0 GETs, 0 WATCHes) and a new cm-3 does not watch.
    let _ = fetch_cached(&api, &ctx, &p2, &cache).await;
    let _ = fetch_cached(&api, &ctx, &p3, &cache).await;
    assert_eq!(server.count(FakeVerb::Get, "configmaps"), 4);
    assert_eq!(server.count(FakeVerb::Get, "secrets"), 1);
    assert_eq!(server.count(FakeVerb::Watch, "configmaps"), 1);
    assert_eq!(server.count(FakeVerb::Watch, "secrets"), 1);

    // Mutate cm-1 and sec-1, delete cm-2, and advance past TTL.
    let mut cm1 = server
        .get::<v1::ConfigMap>("default", "cm-1")
        .expect("get cm-1");
    cm1.data = Some(BTreeMap::from([("k".to_owned(), "v2".to_owned())]));
    server.force_update(&cm1).expect("update cm-1");
    let mut sec1 = server
        .get::<v1::Secret>("default", "sec-1")
        .expect("get sec-1");
    sec1.data = Some(BTreeMap::from([("tok".to_owned(), Some(b"s2".to_vec()))]));
    server.force_update(&sec1).expect("update sec-1");
    server
        .delete::<v1::ConfigMap>("default", "cm-2", Some(0))
        .expect("delete cm-2");

    tokio::time::advance(ttl + Duration::from_secs(1)).await;
    assert!(cache.volume_source_revisions(&p1).is_none());

    let refreshed = fetch_cached(&api, &ctx, &p1, &cache).await;
    let cm_val = refreshed
        .config_maps
        .get("cm-1")
        .and_then(|o| o.as_ref())
        .and_then(|d| d.data.get("k"))
        .map(String::as_str);
    assert_eq!(cm_val, Some("v2"));
    assert!(
        refreshed
            .config_maps
            .get("cm-2")
            .is_some_and(Option::is_none)
    );
    let sec_val = refreshed
        .secrets
        .get("sec-1")
        .and_then(|o| o.as_ref())
        .and_then(|d| d.data.get("tok"))
        .map(Vec::as_slice);
    assert_eq!(sec_val, Some(b"s2".as_slice()));
    // Only mutable cm-1 and deleted cm-2 were re-fetched; cm-imm stayed cached.
    assert_eq!(server.count(FakeVerb::Get, "configmaps"), 6);
    assert_eq!(server.count(FakeVerb::Get, "secrets"), 2);
    // Deleted cm-2 was evicted (cm-1, cm-imm, cm-3, sec-1 remain).
    assert_eq!(cache.len(), 4);

    for _ in 0..3 {
        tokio::time::advance(ttl + Duration::from_secs(1)).await;
        let _ = fetch_cached(&api, &ctx, &p1, &cache).await;
        tokio::task::yield_now().await;
    }
    assert_eq!(server.count(FakeVerb::Watch, "configmaps"), 1);
    assert_eq!(server.count(FakeVerb::Watch, "secrets"), 1);
    assert_eq!(cache.watch_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn volume_source_cache_retries_watch_after_transient_error_or_aborted_probe() {
    use crate::clock::{SharedClock, SystemClock};
    use crate::fake::{FakeApiServer, FakeVerb};
    use rk_api_meta::Status;
    use rk_client_api::{ClientError, Identity};

    let clock: SharedClock = Arc::new(SystemClock);
    let server = FakeApiServer::new(clock);
    let api = Arc::new(server.clone());
    let ctx = RequestContext::new(Identity::node("n1").expect("id"));
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let ttl = Duration::from_secs(60);
    let cache = VolumeSourceCache::with_ttl(ttl).with_shutdown(stop_rx);

    server.create(&test_cm("cm-1", "v1", false)).expect("cm-1");
    server.create(&test_secret("sec-1", b"s1")).expect("sec-1");

    // 1. Abort the probe before it is polled: capability must reset to Unknown.
    let p_abort = test_source_pod("abort", &["cm-1"], &[]);
    let _ = fetch_cached(&api, &ctx, &p_abort, &cache).await;
    cache.release_pod("abort");
    tokio::task::yield_now().await;

    // 2. Transient 503 must not latch Forbidden; next TTL refresh retries and succeeds.
    server.inject_fault(
        FakeVerb::Watch,
        "configmaps",
        ClientError::from_status(Status::failure(503, "ServiceUnavailable", "busy")),
    );
    let p_live = test_source_pod("live", &["cm-1"], &[]);
    let _ = fetch_cached(&api, &ctx, &p_live, &cache).await;
    yield_tasks().await;
    assert_eq!(server.count(FakeVerb::Watch, "configmaps"), 1);
    assert_eq!(cache.watch_count(), 0);

    tokio::time::advance(ttl + Duration::from_secs(1)).await;
    let _ = fetch_cached(&api, &ctx, &p_live, &cache).await;
    yield_tasks().await;
    assert_eq!(server.count(FakeVerb::Watch, "configmaps"), 2);
    assert_eq!(cache.watch_count(), 1);

    // 3. Secret 403 does not affect ConfigMap watch capability.
    server.inject_fault(
        FakeVerb::Watch,
        "secrets",
        ClientError::from_status(Status::failure(403, "Forbidden", "get only")),
    );
    let p_sec = test_source_pod("sec", &[], &["sec-1"]);
    let _ = fetch_cached(&api, &ctx, &p_sec, &cache).await;
    yield_tasks().await;
    assert_eq!(server.count(FakeVerb::Watch, "secrets"), 1);
    assert_eq!(cache.watch_count(), 1);

    server.create(&test_cm("cm-2", "v1", false)).expect("cm-2");
    let _ = cache
        .get_config_map(&api, &ctx, "default", "cm-2")
        .await
        .expect("get cm-2");
    yield_tasks().await;
    assert_eq!(server.count(FakeVerb::Watch, "configmaps"), 3);
    assert_eq!(cache.watch_count(), 2);
}

#[tokio::test(start_paused = true)]
async fn initial_fetch_refreshes_unwatched_mutable_configmap_after_coalesce_window() {
    use crate::clock::{SharedClock, SystemClock};
    use crate::fake::{FakeApiServer, FakeVerb};
    use rk_api_meta::Status;
    use rk_client_api::{ClientError, Identity};

    let clock: SharedClock = Arc::new(SystemClock);
    let server = FakeApiServer::new(clock);
    let api = Arc::new(server.clone());
    let ctx = RequestContext::new(Identity::node("n1").expect("id"));
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let cache = VolumeSourceCache::with_ttl(Duration::from_secs(60)).with_shutdown(stop_rx);

    server.create(&test_cm("cm-1", "v1", false)).expect("cm-1");
    server.inject_fault(
        FakeVerb::Watch,
        "configmaps",
        ClientError::from_status(Status::failure(403, "Forbidden", "get only")),
    );

    let p1 = test_source_pod("u1", &["cm-1"], &[]);
    let p2 = test_source_pod("u2", &["cm-1"], &[]);
    let p3 = test_source_pod("u3", &["cm-1"], &[]);

    let s1 = fetch_cached(&api, &ctx, &p1, &cache).await;
    yield_tasks().await;
    assert_eq!(server.count(FakeVerb::Get, "configmaps"), 1);

    // Within 1s burst window, a new pod still coalesces with 0 extra GETs.
    let _ = fetch_cached(&api, &ctx, &p2, &cache).await;
    assert_eq!(server.count(FakeVerb::Get, "configmaps"), 1);

    // Mutate cm-1 and advance 2s (well inside the 60s periodic TTL).
    let mut updated = server.get::<v1::ConfigMap>("default", "cm-1").expect("get");
    updated.data = Some(BTreeMap::from([("k".to_owned(), "v2".to_owned())]));
    server.force_update(&updated).expect("update");
    tokio::time::advance(Duration::from_secs(2)).await;

    // Periodic refresh of an already-started pod (`prev = Some`) keeps 60s TTL (0 GETs).
    let periodic = Box::pin(fetch_volume_sources_cached(
        &api,
        &ctx,
        &p1,
        Some(&s1),
        SystemTime::now(),
        false,
        &cache,
    ))
    .await
    .expect("periodic");
    assert_eq!(server.count(FakeVerb::Get, "configmaps"), 1);
    assert_eq!(
        periodic
            .config_maps
            .get("cm-1")
            .and_then(|o| o.as_ref())
            .and_then(|d| d.data.get("k"))
            .map(String::as_str),
        Some("v1")
    );

    // Initial fetch of a newly started replacement pod (`prev = None`) re-fetches `v2`.
    let s3 = fetch_cached(&api, &ctx, &p3, &cache).await;
    assert_eq!(server.count(FakeVerb::Get, "configmaps"), 2);
    assert_eq!(
        s3.config_maps
            .get("cm-1")
            .and_then(|o| o.as_ref())
            .and_then(|d| d.data.get("k"))
            .map(String::as_str),
        Some("v2")
    );
}
