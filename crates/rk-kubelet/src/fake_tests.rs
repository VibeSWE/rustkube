use super::*;
use crate::api::PodObj;
use crate::clock::SystemClock;
use rk_client_api::Identity;

fn ctx() -> RequestContext {
    RequestContext::new(Identity::node("n1").expect("identity"))
}

#[tokio::test]
async fn rv_conflicts_and_graceful_pod_delete() {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let mut pod = v1::Pod::default();
    pod.metadata.name = "p".to_owned();
    pod.metadata.namespace = "default".to_owned();
    pod.spec.node_name = "n1".to_owned();
    let created = api
        .create_typed(&ctx(), &Typed(pod), &CreateOptions::default())
        .await
        .expect("create");
    let mut stale = created.clone();
    let mut fresh = created.clone();
    fresh.status.phase = "Running".to_owned();
    api.update_status(&ctx(), &fresh, &UpdateOptions::default())
        .await
        .expect("status");
    stale.status.phase = "Pending".to_owned();
    let e = api
        .update_status(&ctx(), &stale, &UpdateOptions::default())
        .await
        .expect_err("stale");
    assert!(e.is_conflict());
    api.delete::<v1::Pod>("default", "p", None).expect("delete");
    let p = api.get::<v1::Pod>("default", "p").expect("still there");
    assert!(p.metadata.deletion_timestamp.is_some());
    assert_eq!(p.metadata.deletion_grace_period_seconds, Some(30));
    let r = api
        .delete_typed::<PodObj>(
            &ctx(),
            NamespaceScope::namespaced("default"),
            "p",
            &DeleteOptions {
                grace_period_seconds: Some(0),
                ..DeleteOptions::default()
            },
        )
        .await;
    assert!(r.is_ok());
    assert!(api.get::<v1::Pod>("default", "p").is_none());
    assert!(selector_matches("spec.nodeName=n1", "x", "d", "n1", ""));
    assert!(!selector_matches("spec.nodeName=n1", "x", "d", "n2", ""));
    assert!(selector_matches(
        "spec.nodeName=n1,spec.driver=d1",
        "x",
        "",
        "n1",
        "d1"
    ));
    assert!(!selector_matches(
        "spec.nodeName=n1,spec.driver=d1",
        "x",
        "",
        "n1",
        "d2"
    ));
}
