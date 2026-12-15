//! End-to-end tests for the ClusterRole aggregation controller
//! ([`rk_controller_manager::clusterroleaggregation`]) inside
//! [`ControllerManager`] against [`FakeServer`].

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_meta::{LabelSelector, ObjectMeta};
use rk_api_rbac::{AggregationRule, ClusterRole, PolicyRule};
use rk_controller_manager::ControllerName;

use crate::fake::FakeServer;
use crate::{base_config, consistently, eventually, start, stop};

const TO_ADMIN: &str = "rbac.authorization.k8s.io/aggregate-to-admin";
const TO_EDIT: &str = "rbac.authorization.k8s.io/aggregate-to-edit";

fn rule(verbs: &[&str], resource: &str) -> PolicyRule {
    PolicyRule {
        verbs: Some(verbs.iter().map(|v| (*v).to_owned()).collect()),
        api_groups: vec!["example.com".to_owned()],
        resources: vec![resource.to_owned()],
        ..PolicyRule::default()
    }
}

fn labelled(name: &str, labels: &[&str], rules: Vec<PolicyRule>) -> ClusterRole {
    ClusterRole {
        metadata: ObjectMeta {
            name: name.to_owned(),
            labels: Some(
                labels
                    .iter()
                    .map(|l| ((*l).to_owned(), "true".to_owned()))
                    .collect(),
            ),
            ..ObjectMeta::default()
        },
        rules: Some(rules),
        ..ClusterRole::default()
    }
}

fn aggregated(name: &str, labels: &[&str], select: &str) -> ClusterRole {
    let mut r = labelled(name, labels, Vec::new());
    r.rules = None;
    r.aggregation_rule = Some(Box::new(AggregationRule {
        cluster_role_selectors: vec![LabelSelector {
            match_labels: Some(BTreeMap::from([(select.to_owned(), "true".to_owned())])),
            ..LabelSelector::default()
        }],
    }));
    r
}

fn rules(server: &FakeServer, name: &str) -> Vec<PolicyRule> {
    server
        .get::<ClusterRole>("", name)
        .and_then(|r| r.rules)
        .unwrap_or_default()
}

/// A CRD's `aggregate-to-admin` role shows up in `admin`'s stored rules,
/// also through a nested aggregated role (`edit` is itself labelled
/// `aggregate-to-admin`); adding a role extends and deleting one shrinks
/// the stored rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregated_rules_are_written_and_follow_changes() {
    let server = FakeServer::new();
    server.create_obj(aggregated("admin", &[], TO_ADMIN)).await;
    server
        .create_obj(aggregated("edit", &[TO_ADMIN], TO_EDIT))
        .await;
    server
        .create_obj(labelled(
            "crd-admin",
            &[TO_ADMIN],
            vec![rule(&["*"], "widgets")],
        ))
        .await;
    let h = start(
        &server,
        base_config(&[ControllerName::ClusterRoleAggregation]),
    )
    .await;
    eventually(&server, "", "admin aggregates crd-admin", || {
        rules(&server, "admin") == vec![rule(&["*"], "widgets")]
    })
    .await;
    server
        .create_obj(labelled(
            "crd-edit",
            &[TO_EDIT],
            vec![rule(&["get"], "gadgets")],
        ))
        .await;
    eventually(&server, "", "edit and admin pick up crd-edit", || {
        rules(&server, "edit") == vec![rule(&["get"], "gadgets")]
            && rules(&server, "admin") == vec![rule(&["*"], "widgets"), rule(&["get"], "gadgets")]
    })
    .await;
    server
        .delete_obj::<ClusterRole>("", "crd-admin", None)
        .await
        .unwrap();
    eventually(&server, "", "admin drops crd-admin", || {
        rules(&server, "admin") == vec![rule(&["get"], "gadgets")]
    })
    .await;
    stop(h).await;
}

/// Roles without an `aggregationRule` are never written, and a converged
/// aggregated role is not rewritten (no `resourceVersion` churn).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_and_converged_roles_are_left_alone() {
    let server = FakeServer::new();
    let plain = server
        .create_obj(labelled("view-ish", &[], vec![rule(&["get"], "things")]))
        .await;
    server
        .create_obj(labelled(
            "crd-view",
            &[TO_ADMIN],
            vec![rule(&["list"], "things")],
        ))
        .await;
    let mut admin = aggregated("admin", &[], TO_ADMIN);
    admin.rules = Some(vec![rule(&["list"], "things")]);
    let admin = server.create_obj(admin).await;
    let h = start(
        &server,
        base_config(&[ControllerName::ClusterRoleAggregation]),
    )
    .await;
    consistently("no writes", Duration::from_millis(400), || {
        let rv = |n: &str| {
            server
                .get::<ClusterRole>("", n)
                .map(|r| r.metadata.resource_version)
        };
        rv("view-ish") == Some(plain.metadata.resource_version.clone())
            && rv("admin") == Some(admin.metadata.resource_version.clone())
    })
    .await;
    stop(h).await;
}
