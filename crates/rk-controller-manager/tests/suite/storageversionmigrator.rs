//! End-to-end tests for [`rk_controller_manager::StorageVersionMigrator`]
//! running inside [`ControllerManager`] against [`FakeServer`]:
//!
//! * every object of the migrated resource is rewritten (across more than
//!   one `limit` / `continue` page) BEFORE `Succeeded=True`;
//! * a resumed migration (`status.resourceVersion` already stamped) still
//!   resolves and lists its resource: a resource gone meanwhile ends
//!   `Failed=True`, never `Succeeded=True`;
//! * a migration of a resource missing from discovery is left untouched for
//!   upstream's one-minute grace after `metadata.creationTimestamp` (a
//!   client may write its own conditions meanwhile) and only then fails.

use rk_api_core::ConfigMap;
use rk_api_meta::meta_v1::GroupResource;
use rk_api_meta::{Condition, ObjectMeta, Time};
use rk_api_storagemigration::StorageVersionMigration;
use rk_controller_manager::ControllerName;
use rk_controller_manager::storageversionmigrator::{
    CONDITION_FAILED, CONDITION_RUNNING, CONDITION_SUCCEEDED, DISCOVERY_GRACE_SECS, REASON_RUNNING,
    REASON_SUCCEEDED, REWRITE_PAGE,
};

use crate::fake::FakeServer;
use crate::{base_config, consistently, eventually, make_ns, start, stop};

const NS: &str = "svm";

fn svm(name: &str, group: &str, resource: &str) -> StorageVersionMigration {
    let mut s = StorageVersionMigration {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        ..StorageVersionMigration::default()
    };
    s.spec.resource = GroupResource {
        group: group.to_owned(),
        resource: resource.to_owned(),
    };
    s
}

fn condition(s: &StorageVersionMigration, type_: &str) -> Option<String> {
    s.status
        .conditions
        .iter()
        .find(|c| c.type_ == type_)
        .map(|c| c.status.clone())
}

fn stored(server: &FakeServer, name: &str) -> StorageVersionMigration {
    server
        .get::<StorageVersionMigration>("", name)
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_object_is_rewritten_across_pages_before_success() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    // Small pages so the pass needs several `continue` round trips.
    let page = 3;
    server.page_kind("", "configmaps", page, true);
    let count = page * 2 + 1;
    let mut before = Vec::new();
    for i in 0..count {
        let cm = server
            .create_obj(ConfigMap {
                metadata: ObjectMeta {
                    name: format!("cm-{i}"),
                    namespace: NS.to_owned(),
                    ..ObjectMeta::default()
                },
                ..ConfigMap::default()
            })
            .await;
        before.push((cm.metadata.name, cm.metadata.resource_version));
    }
    assert!(i64::try_from(page).unwrap() < REWRITE_PAGE);

    let h = start(
        &server,
        base_config(&[ControllerName::StorageVersionMigrator]),
    )
    .await;
    server.create_obj(svm("m", "", "configmaps")).await;
    eventually(&server, NS, "migration m to succeed", || {
        condition(&stored(&server, "m"), CONDITION_SUCCEEDED).as_deref() == Some("True")
    })
    .await;
    let done = stored(&server, "m");
    assert!(!done.status.resource_version.is_empty(), "{done:?}");
    assert_eq!(
        condition(&done, CONDITION_RUNNING).as_deref(),
        Some("False")
    );
    assert_eq!(condition(&done, CONDITION_FAILED), None);
    assert!(
        done.status
            .conditions
            .iter()
            .any(|c| c.type_ == CONDITION_SUCCEEDED && c.reason == REASON_SUCCEEDED)
    );
    for (name, rv) in &before {
        let now = server.get::<ConfigMap>(NS, name).unwrap();
        assert_ne!(
            &now.metadata.resource_version, rv,
            "{name} was not rewritten by the migration"
        );
    }
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resumed_migration_of_a_vanished_resource_fails() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    // A migration stamped by an earlier run, for a resource no longer
    // served.
    let mut resumed = svm("gone", "surface.invalid", "widgets");
    resumed.status.resource_version = "7".to_owned();
    resumed.status.conditions.push(Condition {
        type_: CONDITION_RUNNING.to_owned(),
        status: "True".to_owned(),
        reason: REASON_RUNNING.to_owned(),
        message: "The migration is running".to_owned(),
        last_transition_time: Time::from_unix_seconds(1),
        ..Condition::default()
    });
    server.create_obj(resumed).await;
    // Created long ago: past the discovery grace.
    server.set_creation_timestamp::<StorageVersionMigration>(
        "",
        "gone",
        Time::from_unix_seconds(1),
    );

    let h = start(
        &server,
        base_config(&[ControllerName::StorageVersionMigrator]),
    )
    .await;
    eventually(&server, NS, "resumed migration to fail", || {
        condition(&stored(&server, "gone"), CONDITION_FAILED).as_deref() == Some("True")
    })
    .await;
    let failed = stored(&server, "gone");
    assert_eq!(condition(&failed, CONDITION_SUCCEEDED), None, "{failed:?}");
    assert_eq!(
        condition(&failed, CONDITION_RUNNING).as_deref(),
        Some("False")
    );
    assert_eq!(failed.status.resource_version, "7");
    stop(h).await;
}

/// Upstream `SVMController.sync` / `ResourceVersionController.sync`: a
/// resource missing from the REST mapper is requeued while
/// `CreationTimestamp.Add(time.Minute).After(time.Now())`, and only then
/// failed. The v1.37 CRUD conformance test (a migration of the unserved core
/// `foo` resource whose `status.conditions` it replaces by a lone
/// `TestCondition`) relies on that grace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unserved_resource_fails_only_after_the_discovery_grace() {
    assert_eq!(DISCOVERY_GRACE_SECS, 60);
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    let h = start(
        &server,
        base_config(&[ControllerName::StorageVersionMigrator]),
    )
    .await;
    server.create_obj(svm("fresh", "", "foo")).await;
    consistently(
        "a fresh migration of an unserved resource is left untouched",
        std::time::Duration::from_secs(2),
        || {
            let s = stored(&server, "fresh");
            s.status.conditions.is_empty() && s.status.resource_version.is_empty()
        },
    )
    .await;
    // The conformance status write: conditions replaced wholesale.
    let mut fresh = stored(&server, "fresh");
    fresh.status.conditions = vec![Condition {
        type_: "TestCondition".to_owned(),
        status: "True".to_owned(),
        reason: "TestReason".to_owned(),
        message: "TestMessage".to_owned(),
        last_transition_time: Time::from_unix_seconds(1_767_225_600),
        ..Condition::default()
    }];
    server.update_status_now(fresh);
    consistently(
        "the client-written condition stands within the grace",
        std::time::Duration::from_secs(1),
        || {
            let s = stored(&server, "fresh");
            condition(&s, CONDITION_FAILED).is_none() && condition(&s, "TestCondition").is_some()
        },
    )
    .await;

    // Past the grace: Failed=True, client conditions kept, no Running/RV.
    server.set_creation_timestamp::<StorageVersionMigration>(
        "",
        "fresh",
        Time::from_unix_seconds(1),
    );
    eventually(&server, NS, "the migration to fail after the grace", || {
        condition(&stored(&server, "fresh"), CONDITION_FAILED).as_deref() == Some("True")
    })
    .await;
    let failed = stored(&server, "fresh");
    assert_eq!(condition(&failed, CONDITION_SUCCEEDED), None, "{failed:?}");
    assert_eq!(condition(&failed, CONDITION_RUNNING), None, "{failed:?}");
    assert_eq!(condition(&failed, "TestCondition").as_deref(), Some("True"));
    assert!(failed.status.resource_version.is_empty(), "{failed:?}");
    stop(h).await;
}
