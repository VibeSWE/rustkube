//! F-167: an external `v1beta1.metrics.k8s.io` create replaces the local
//! built-in registration only once it is released — never while it is
//! terminating or held by a finalizer (a replacement would hand out a new
//! uid and drop them, bypassing finalization) — and never a customized one.

use super::tests::external_metrics_api_service;
use super::*;

const HOLD: &str = "example.com/hold";

#[tokio::test]
async fn takeover_waits_for_a_released_local_registration() {
    let kv = rk_mvcc_cacher::MvccCacher::new();
    let metrics = Arc::new(rk_metrics_api::MetricsApi::new(
        rk_metrics_api::MetricsConfig::default(),
    ));
    let p = ApiPipeline::new(kv)
        .with_aggregation(AggregationConfig::generate("").unwrap())
        .with_metrics_api(Arc::clone(&metrics));
    let id = controller_identity();
    let w = WriteOpts::new(&id, false);
    let get = || async {
        p.lookup::<APIService>("", BUILTIN_METRICS_API_SERVICE)
            .await
            .unwrap()
    };
    let create =
        || async { Box::pin(p.create::<APIService>("", external_metrics_api_service(), &w)).await };
    // Sets the local registration's finalizers (an UPDATE that drops the
    // last one of a terminating object deletes it).
    macro_rules! set_finalizers {
        ($fins:expr) => {{
            let mut cur = get().await.expect("the local registration");
            cur.metadata.finalizers = $fins;
            Box::pin(p.update::<APIService>(
                "",
                BUILTIN_METRICS_API_SERVICE,
                cur,
                UpdateMode::Main,
                &w,
            ))
            .await
            .unwrap();
        }};
    }
    let refused = |e: ApiError, why: &str| {
        assert_eq!(e.code(), 409, "{}", e.message());
        assert!(
            e.message().contains("cannot be replaced yet") && e.message().contains(why),
            "{}",
            e.message()
        );
    };

    p.reconcile_aggregation().await.unwrap();
    let local = get().await.unwrap();
    assert!(is_builtin_metrics_local(&local) && takeover_blocked(&local).is_none());

    // Held by a finalizer: refused (dry-run too), the local one untouched.
    set_finalizers!(vec![HOLD.to_owned()]);
    refused(create().await.unwrap_err(), HOLD);
    let dry = WriteOpts::new(&id, true);
    let e = Box::pin(p.create::<APIService>("", external_metrics_api_service(), &dry))
        .await
        .unwrap_err();
    refused(e, HOLD);
    let held = get().await.unwrap();
    assert_eq!(held.metadata.uid, local.metadata.uid);
    assert!(is_builtin_metrics_local(&held));

    // Released again (finalizer removed, never deleted): replaceable, and the
    // external one adopts nothing of it (own uid, no finalizers).
    set_finalizers!(Vec::new());
    let ext = create().await.unwrap();
    assert_ne!(ext.metadata.uid, local.metadata.uid);
    assert!(ext.metadata.finalizers.is_empty() && ext.spec.service.is_some());

    // Back to the local one (deleting the external one restores it).
    Box::pin(p.delete::<APIService>(
        "",
        BUILTIN_METRICS_API_SERVICE,
        &DeleteOptions::default(),
        &w,
    ))
    .await
    .unwrap();
    Box::pin(p.reconcile_local(p.aggregation.as_deref().unwrap()))
        .await
        .unwrap();
    let local = get().await.unwrap();
    assert!(is_builtin_metrics_local(&local));

    // Terminating (deleted while a finalizer holds it): refused.
    set_finalizers!(vec![HOLD.to_owned()]);
    Box::pin(p.delete::<APIService>(
        "",
        BUILTIN_METRICS_API_SERVICE,
        &DeleteOptions::default(),
        &w,
    ))
    .await
    .unwrap();
    let terminating = get().await.unwrap();
    assert!(terminating.metadata.deletion_timestamp.is_some());
    refused(create().await.unwrap_err(), "being deleted");
    assert_eq!(get().await.unwrap().metadata.uid, local.metadata.uid);

    // Finalized (last finalizer removed: gone): a plain create succeeds.
    set_finalizers!(Vec::new());
    assert!(get().await.is_none());
    let ext = create().await.unwrap();
    assert_ne!(ext.metadata.uid, local.metadata.uid);
    assert!(ext.metadata.deletion_timestamp.is_none() && ext.metadata.finalizers.is_empty());
}

#[tokio::test]
async fn a_customized_registration_is_never_replaced() {
    let kv = rk_mvcc_cacher::MvccCacher::new();
    let metrics = Arc::new(rk_metrics_api::MetricsApi::new(
        rk_metrics_api::MetricsConfig::default(),
    ));
    let p = ApiPipeline::new(kv)
        .with_aggregation(AggregationConfig::generate("").unwrap())
        .with_metrics_api(Arc::clone(&metrics));
    let id = controller_identity();
    let w = WriteOpts::new(&id, false);
    p.reconcile_aggregation().await.unwrap();
    let mut custom = p
        .lookup::<APIService>("", BUILTIN_METRICS_API_SERVICE)
        .await
        .unwrap()
        .unwrap();
    // The user took it over: relabeled and annotated, so it is no longer the
    // built-in local registration.
    let mut labels = BTreeMap::new();
    labels.insert("owner".to_owned(), "platform-team".to_owned());
    custom.metadata.labels = Some(labels);
    let (custom, _) = Box::pin(p.update::<APIService>(
        "",
        BUILTIN_METRICS_API_SERVICE,
        custom,
        UpdateMode::Main,
        &w,
    ))
    .await
    .unwrap();
    assert!(!is_builtin_metrics_local(&custom));
    let e = Box::pin(p.create::<APIService>("", external_metrics_api_service(), &w))
        .await
        .unwrap_err();
    assert_eq!(e.code(), 409, "{}", e.message());
    let after = p
        .lookup::<APIService>("", BUILTIN_METRICS_API_SERVICE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.metadata.uid, custom.metadata.uid);
    assert_eq!(
        after.metadata.resource_version,
        custom.metadata.resource_version
    );
    assert_eq!(after.metadata.labels, custom.metadata.labels);
    assert!(after.spec.service.is_none());
}
