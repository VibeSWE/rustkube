//! F-223 tests: tolerate-all DaemonSets in the legacy pod-CIDR steps.
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

use rk_api_apps::{DaemonSet, DaemonSetSpec};
use rk_api_core::{
    Affinity, Event, Node, NodeAffinity, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    Pod, PodAntiAffinity, PodSpec, PodTemplateSpec, PreferredSchedulingTerm, Toleration,
};
use rk_api_meta::{ObjectMeta, OwnerReference};
use rk_client_api::mock::{MockClient, MockVerb};
use rk_client_api::{
    ContentFormat, CreateOptions, EncodedBody, Identity, ListOptions, NamespaceScope,
    RequestContext, ResourceObject, RkClient,
};
use rk_controller_manager::Kube;
use rk_kubelet::api::Typed;

use super::*;
use crate::config::Ipv4Cidr;
use crate::node_ipam::{
    LegacyHolder, NodeCidrPolicy, REASON_CIDR_NOT_AVAILABLE, SharedIpam, legacy_pod_cidr_steps,
    legacy_pod_cidr_steps_with,
};

fn policy() -> NodeCidrPolicy {
    let cluster: Ipv4Cidr = "10.244.0.0/16".parse().expect("cidr");
    NodeCidrPolicy::new(cluster, 24).expect("policy")
}

fn exists_all() -> Toleration {
    Toleration {
        operator: "Exists".to_owned(),
        ..Toleration::default()
    }
}

fn req(key: &str, op: &str, values: &[&str]) -> NodeSelectorRequirement {
    NodeSelectorRequirement {
        key: key.to_owned(),
        operator: op.to_owned(),
        values: values.iter().map(|v| (*v).to_owned()).collect(),
    }
}

fn required(terms: Vec<NodeSelectorTerm>) -> Affinity {
    Affinity {
        node_affinity: Some(Box::new(NodeAffinity {
            required_during_scheduling_ignored_during_execution: Some(Box::new(NodeSelector {
                node_selector_terms: Some(terms),
            })),
            ..NodeAffinity::default()
        })),
        ..Affinity::default()
    }
}

/// Two terms: one with an expression, one with only a field.
fn two_terms() -> Affinity {
    required(vec![
        NodeSelectorTerm {
            match_expressions: vec![req("topology.kubernetes.io/zone", "In", &["a"])],
            ..NodeSelectorTerm::default()
        },
        NodeSelectorTerm {
            match_fields: vec![req("metadata.name", "NotIn", &["gpu-1"])],
            ..NodeSelectorTerm::default()
        },
    ])
}

fn ds(
    ns: &str,
    name: &str,
    tolerations: Vec<Toleration>,
    host_network: bool,
    affinity: Option<Affinity>,
    generation: i64,
) -> DaemonSet {
    DaemonSet {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            uid: format!("uid-{ns}-{name}"),
            generation,
            ..ObjectMeta::default()
        },
        spec: DaemonSetSpec {
            template: PodTemplateSpec {
                spec: PodSpec {
                    tolerations,
                    host_network,
                    affinity: affinity.map(Box::new),
                    ..PodSpec::default()
                },
                ..PodTemplateSpec::default()
            },
            ..DaemonSetSpec::default()
        },
        ..DaemonSet::default()
    }
}

fn daemon_pod(ds_ns: &str, ds_name: &str, node: &str) -> Pod {
    Pod {
        metadata: ObjectMeta {
            namespace: ds_ns.to_owned(),
            name: format!("{ds_name}-{node}"),
            owner_references: vec![OwnerReference {
                api_version: "apps/v1".to_owned(),
                kind: "DaemonSet".to_owned(),
                name: ds_name.to_owned(),
                uid: format!("uid-{ds_ns}-{ds_name}"),
                controller: Some(true),
                ..OwnerReference::default()
            }],
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            node_name: node.to_owned(),
            ..PodSpec::default()
        },
        ..Pod::default()
    }
}

const REQ: &str =
    "/spec/template/spec/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution";

fn expr_json(host: &str) -> String {
    format!(r#"{{"key":"kubernetes.io/hostname","operator":"NotIn","values":["{host}"]}}"#)
}

fn pos(hay: &str, needle: &str) -> usize {
    hay.find(needle)
        .unwrap_or_else(|| panic!("{needle:?} missing: {hay}"))
}

#[tokio::test]
async fn f223_holder_report_names_only_tolerate_all_daemonsets_with_patch_undo_and_step4() {
    // A legacy holder `cp` (whole /16) blocks `w1`; the node controller's
    // Event on `w1` must name exactly the DaemonSets with a pod on `cp`
    // that tolerate the migration taint, with each one's exact opt-in
    // nodeAffinity exclusion, its exact undo, and how step (4) counts it.
    let mock = MockClient::with_format(ContentFormat::Json);
    let admin = RequestContext::new(Identity::new("test-admin"));
    let node = Node {
        metadata: ObjectMeta {
            name: "cp".to_owned(),
            labels: Some(BTreeMap::from([(
                HOSTNAME_LABEL.to_owned(),
                "cp-host".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        ..Node::default()
    };
    mock.create_typed(&admin, &Typed(node), &CreateOptions::default())
        .await
        .expect("node");
    let only_no_execute = Toleration {
        operator: "Exists".to_owned(),
        effect: "NoExecute".to_owned(),
        ..Toleration::default()
    };
    let sets = [
        // Tolerates every taint, hostNetwork, no affinity: named, may be
        // excluded from the zero-pods count by name.
        (
            ds("kube-system", "cni", vec![exists_all()], true, None, 2),
            "cp",
        ),
        // Tolerates every taint, pod network, two required terms: named,
        // must have no pod left.
        (
            ds(
                "monitoring",
                "agent",
                vec![exists_all()],
                false,
                Some(two_terms()),
                7,
            ),
            "cp",
        ),
        // A normal DaemonSet (the taint stops it): never named.
        (ds("default", "plain", Vec::new(), false, None, 1), "cp"),
        // Tolerates only NoExecute: the NoSchedule taint stops it.
        (
            ds(
                "kube-system",
                "noexec",
                vec![only_no_execute],
                false,
                None,
                1,
            ),
            "cp",
        ),
        // Tolerates every taint but has no pod on the holder.
        (
            ds("other", "elsewhere", vec![exists_all()], false, None, 1),
            "w9",
        ),
    ];
    for (d, node) in sets {
        let p = daemon_pod(&d.metadata.namespace, &d.metadata.name, node);
        mock.create_typed(&admin, &Kube::new(d), &CreateOptions::default())
            .await
            .expect("ds");
        mock.create_typed(&admin, &Kube::new(p), &CreateOptions::default())
            .await
            .expect("pod");
    }

    let ipam = SharedIpam::new(policy());
    ipam.with(|a| {
        let _seen = a.observe("cp", "10.244.0.0/16");
    });
    assert_eq!(ipam.allocate("w1"), None);
    let before = mock.recorded_calls().len();
    let node_ctx = RequestContext::new(crate::authz::node_controller_identity());
    crate::controllers::post_ipam_reports(&mock, &node_ctx, &ipam).await;

    let events = mock
        .list_typed::<Kube<Event>>(
            &admin,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect("events");
    let [ev] = events.items.as_slice() else {
        panic!("{:?}", events.items);
    };
    assert_eq!(
        (ev.0.involved_object.name.as_str(), ev.0.reason.as_str()),
        ("w1", REASON_CIDR_NOT_AVAILABLE)
    );
    let msg = ev.0.message.as_str();
    assert!(
        msg.contains(
            "these DaemonSets with a pod on cp tolerated the taint: kube-system/cni, \
             monitoring/agent (list again"
        ),
        "{msg}"
    );
    for absent in ["default/plain", "noexec", "elsewhere", "and 0 more"] {
        assert!(!msg.contains(absent), "{absent:?} named: {msg}");
    }
    let e = expr_json("cp-host");
    let cni_patch = format!(
        "kube-system/cni: `kubectl patch daemonset cni -n kube-system --type=json -p \
         '[{{\"op\":\"test\",\"path\":\"/metadata/generation\",\"value\":2}},\
         {{\"op\":\"add\",\"path\":\"/spec/template/spec/affinity\",\"value\":\
         {{\"nodeAffinity\":{{\"requiredDuringSchedulingIgnoredDuringExecution\":\
         {{\"nodeSelectorTerms\":[{{\"matchExpressions\":[{e}]}}]}}}}}}}}]'`"
    );
    let cni_undo = format!(
        "kube-system/cni: `kubectl patch daemonset cni -n kube-system --type=json -p \
         '[{{\"op\":\"test\",\"path\":\"/spec/template/spec/affinity\",\"value\":\
         {{\"nodeAffinity\":{{\"requiredDuringSchedulingIgnoredDuringExecution\":\
         {{\"nodeSelectorTerms\":[{{\"matchExpressions\":[{e}]}}]}}}}}}}},\
         {{\"op\":\"remove\",\"path\":\"/spec/template/spec/affinity\"}}]'`"
    );
    let agent_patch = format!(
        "monitoring/agent: `kubectl patch daemonset agent -n monitoring --type=json -p \
         '[{{\"op\":\"test\",\"path\":\"/metadata/generation\",\"value\":7}},\
         {{\"op\":\"add\",\"path\":\"{REQ}/nodeSelectorTerms/0/matchExpressions/-\",\"value\":{e}}},\
         {{\"op\":\"add\",\"path\":\"{REQ}/nodeSelectorTerms/1/matchExpressions\",\"value\":[{e}]}}]'`"
    );
    let agent_undo = format!(
        "monitoring/agent: `kubectl patch daemonset agent -n monitoring --type=json -p \
         '[{{\"op\":\"test\",\"path\":\"{REQ}/nodeSelectorTerms/0/matchExpressions/1\",\"value\":{e}}},\
         {{\"op\":\"remove\",\"path\":\"{REQ}/nodeSelectorTerms/0/matchExpressions/1\"}},\
         {{\"op\":\"test\",\"path\":\"{REQ}/nodeSelectorTerms/1/matchExpressions\",\"value\":[{e}]}},\
         {{\"op\":\"remove\",\"path\":\"{REQ}/nodeSelectorTerms/1/matchExpressions\"}}]'`"
    );
    let step4 = "only these run with hostNetwork and may be excluded from the count, each by \
                 name: kube-system/cni; no pod of these may remain: monitoring/agent)";
    let order = [
        pos(msg, "(3)"),
        pos(msg, ":NoSchedule"),
        pos(msg, "RustKube never makes for you"),
        pos(msg, &cni_patch),
        pos(msg, &agent_patch),
        pos(msg, "evict only pods owned by a DaemonSet"),
        pos(msg, "(4)"),
        pos(msg, step4),
        pos(msg, "(5)"),
        pos(msg, "(6)"),
        pos(msg, &cni_undo),
        pos(msg, &agent_undo),
        pos(msg, "Waiting nodes"),
    ];
    assert!(order.is_sorted(), "{order:?}: {msg}");
    // Nothing is force-deleted and nothing is applied for the operator.
    for banned in ["kubectl delete pod", "NoExecute"] {
        assert!(!msg.contains(banned), "{banned:?}: {msg}");
    }

    // Durability: the lookup only reads (under the controller-manager
    // identity); the one write is the node controller's Event.
    let cm = crate::authz::controller_manager_identity().username;
    let calls = mock.recorded_calls();
    let calls = calls.get(before..).unwrap_or_default();
    assert!(
        calls
            .iter()
            .filter(|c| c.identity.username == cm)
            .all(|c| matches!(c.verb, MockVerb::Get | MockVerb::List)),
        "{calls:?}"
    );
    let writes: Vec<_> = calls
        .iter()
        .filter(|c| !matches!(c.verb, MockVerb::Get | MockVerb::List))
        .collect();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert!(
        writes
            .iter()
            .all(|c| c.verb == MockVerb::Create && c.path.ends_with("/events")),
        "{writes:?}"
    );
}

#[test]
fn f223_text_only_steps_list_tolerate_all_daemonsets_with_patch_undo_and_named_step4() {
    // Without a lookup (or when it is stale) the steps still say how to
    // find tolerate-all DaemonSets and how to exclude and restore them.
    let hint = legacy_pod_cidr_steps("cp", "10.244.0.0/16", policy());
    let e = expr_json("cp");
    let whole_patch = format!(
        "`[{{\"op\":\"add\",\"path\":\"/spec/template/spec/affinity\",\"value\":\
         {{\"nodeAffinity\":{{\"requiredDuringSchedulingIgnoredDuringExecution\":\
         {{\"nodeSelectorTerms\":[{{\"matchExpressions\":[{e}]}}]}}}}}}}}]`"
    );
    let whole_undo = format!(
        "`[{{\"op\":\"test\",\"path\":\"/spec/template/spec/affinity\",\"value\":\
         {{\"nodeAffinity\":{{\"requiredDuringSchedulingIgnoredDuringExecution\":\
         {{\"nodeSelectorTerms\":[{{\"matchExpressions\":[{e}]}}]}}}}}}}},\
         {{\"op\":\"remove\",\"path\":\"/spec/template/spec/affinity\"}}]`"
    );
    let term_patch = format!(
        "`{{\"op\":\"add\",\"path\":\"{REQ}/nodeSelectorTerms/I/matchExpressions/-\",\"value\":{e}}}`"
    );
    let term_undo = format!(
        "`{{\"op\":\"test\",\"path\":\"{REQ}/nodeSelectorTerms/I/matchExpressions/K\",\"value\":{e}}},\
         {{\"op\":\"remove\",\"path\":\"{REQ}/nodeSelectorTerms/I/matchExpressions/K\"}}`"
    );
    let order = [
        pos(&hint, "(3)"),
        pos(&hint, ":NoSchedule"),
        pos(&hint, "operator Exists and no key"),
        pos(&hint, LIST_DAEMONSETS_CMD),
        pos(
            &hint,
            "explicit opt-in edit of that DaemonSet that RustKube never makes for you",
        ),
        pos(&hint, &e),
        pos(&hint, "to every term of its"),
        pos(&hint, "existing terms and expressions stay"),
        pos(&hint, &term_patch),
        pos(&hint, &whole_patch),
        pos(&hint, "write down its exact undo patch first"),
        pos(&hint, &term_undo),
        pos(&hint, &whole_undo),
        pos(&hint, "replaces its pods on every node"),
        pos(&hint, "evict only pods owned by a DaemonSet"),
        pos(&hint, "(4)"),
        pos(
            &hint,
            "DaemonSet you explicitly name as excluded from this count",
        ),
        pos(&hint, "hostNetwork: true"),
        pos(&hint, "makes no CNI ADD for a hostNetwork pod"),
        pos(&hint, "selected by no PodDisruptionBudget"),
        pos(
            &hint,
            "write down each DaemonSet you exclude, every other pod must be gone",
        ),
        pos(&hint, "(5)"),
        pos(&hint, "(6)"),
        pos(
            &hint,
            "apply the undo patch of each nodeAffinity exclusion you made in (3)",
        ),
        pos(&hint, "Waiting nodes"),
    ];
    assert!(order.is_sorted(), "{order:?}: {hint}");
    for banned in ["kubectl delete pod", "NoExecute", "When this was written"] {
        assert!(!hint.contains(banned), "{banned:?}: {hint}");
    }
}

fn json_of(d: &DaemonSet) -> Vec<u8> {
    Kube::new(d.clone())
        .encode(ContentFormat::Json)
        .expect("encode")
        .as_slice()
        .to_vec()
}

fn ds_of(json: &[u8]) -> DaemonSet {
    Kube::<DaemonSet>::decode(&EncodedBody::json(json.to_vec()))
        .expect("decode")
        .0
}

fn apply(doc: &[u8], patch: &str) -> Result<Vec<u8>, String> {
    rk_apiserver::patch::apply_untyped(
        rk_apiserver::patch::PatchKind::Json,
        doc,
        patch.as_bytes(),
        rk_wire::FieldValidation::Strict,
    )
    .map(|(j, _)| j)
    .map_err(|e| e.to_string())
}

fn terms_of(d: &DaemonSet) -> Vec<NodeSelectorTerm> {
    d.spec
        .template
        .spec
        .affinity
        .as_ref()
        .and_then(|a| a.node_affinity.as_ref())
        .and_then(|n| {
            n.required_during_scheduling_ignored_during_execution
                .as_ref()
        })
        .and_then(|s| s.node_selector_terms.clone())
        .unwrap_or_default()
}

#[test]
fn f223_exclusion_patch_adds_to_every_term_and_undo_restores_each_affinity_shape() {
    let host = "cp-host";
    let mine = req(HOSTNAME_LABEL, "NotIn", &[host]);
    let anti = Affinity {
        pod_anti_affinity: Some(Box::new(PodAntiAffinity::default())),
        ..Affinity::default()
    };
    let preferred = Affinity {
        node_affinity: Some(Box::new(NodeAffinity {
            preferred_during_scheduling_ignored_during_execution: vec![PreferredSchedulingTerm {
                weight: 5,
                preference: NodeSelectorTerm {
                    match_expressions: vec![req("disk", "In", &["ssd"])],
                    ..NodeSelectorTerm::default()
                },
            }],
            ..NodeAffinity::default()
        })),
        ..Affinity::default()
    };
    for (label, aff) in [
        ("none", None),
        ("pod anti-affinity only", Some(anti)),
        ("preferred node affinity only", Some(preferred)),
        ("two required terms", Some(two_terms())),
    ] {
        let orig = ds("ns", "d", vec![exists_all()], false, aff, 4);
        let doc = json_of(&orig);
        let ex = exclusion_patches(orig.spec.template.spec.affinity.as_deref(), host, 4);
        let patch = ex
            .patch
            .clone()
            .unwrap_or_else(|| panic!("{label}: no patch"));
        let patched_doc = apply(&doc, &patch).unwrap_or_else(|e| panic!("{label}: {e}"));
        let patched = ds_of(&patched_doc);
        let (before, after) = (terms_of(&orig), terms_of(&patched));
        assert_eq!(after.len(), before.len().max(1), "{label}");
        for (i, t) in after.iter().enumerate() {
            let old = before.get(i).cloned().unwrap_or_default();
            // Every term gains the exclusion; nothing existing changes.
            assert!(t.match_expressions.contains(&mine), "{label} term {i}");
            assert!(
                t.match_expressions.starts_with(&old.match_expressions),
                "{label}"
            );
            assert_eq!(t.match_fields, old.match_fields, "{label}");
        }
        let (oa, pa) = (
            orig.spec.template.spec.affinity.as_deref(),
            patched.spec.template.spec.affinity.as_deref(),
        );
        assert_eq!(
            oa.and_then(|a| a.pod_anti_affinity.clone()),
            pa.and_then(|a| a.pod_anti_affinity.clone()),
            "{label}"
        );
        let preferred = |a: Option<&Affinity>| {
            a.and_then(|a| a.node_affinity.as_ref())
                .map(|n| {
                    n.preferred_during_scheduling_ignored_during_execution
                        .clone()
                })
                .unwrap_or_default()
        };
        assert_eq!(preferred(oa), preferred(pa), "{label}");
        // The exact undo restores the original object.
        let undone = apply(&patched_doc, &ex.undo).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(ds_of(&undone), ds_of(&doc), "{label}");
        // A patch computed from a stale read is refused, not misapplied.
        let mut newer = orig.clone();
        newer.metadata.generation = 5;
        assert!(apply(&json_of(&newer), &patch).is_err(), "{label}");
        // The undo refuses once the exclusion it removes is gone.
        assert!(apply(&doc, &ex.undo).is_err(), "{label}");
    }
    // Already excluded in every term: no patch; the undo removes it.
    let applied = ds("ns", "d", vec![exists_all()], false, None, 4);
    let first = exclusion_patches(None, host, 4);
    let applied_doc = apply(&json_of(&applied), &first.patch.unwrap_or_default()).expect("apply");
    let applied = ds_of(&applied_doc);
    let again = exclusion_patches(applied.spec.template.spec.affinity.as_deref(), host, 5);
    assert_eq!(again.patch, None);
    let undone = ds_of(&apply(&applied_doc, &again.undo).expect("undo"));
    assert_eq!(
        terms_of(&undone).first().map(|t| t.match_expressions.len()),
        Some(0)
    );
}

#[test]
fn f223_detection_matches_upstream_toleration_rules_and_bounds_the_names() {
    let tol = |key: &str, op: &str, effect: &str| Toleration {
        key: key.to_owned(),
        operator: op.to_owned(),
        effect: effect.to_owned(),
        ..Toleration::default()
    };
    assert!(tolerates_migration_taint(&[exists_all()]));
    assert!(tolerates_migration_taint(&[tol(
        "",
        "Exists",
        "NoSchedule"
    )]));
    assert!(tolerates_migration_taint(&[tol(
        MIGRATION_TAINT_KEY,
        "Exists",
        ""
    )]));
    assert!(!tolerates_migration_taint(&[tol(
        "",
        "Exists",
        "NoExecute"
    )]));
    assert!(!tolerates_migration_taint(&[tol(
        "node.kubernetes.io/unschedulable",
        "Exists",
        ""
    )]));
    assert!(!tolerates_migration_taint(&[]));

    // A pod whose controller UID differs (a re-created DaemonSet of the
    // same name) or with no controller does not name the DaemonSet.
    let d = ds("ns", "a", vec![exists_all()], false, None, 1);
    let mut stale = daemon_pod("ns", "a", "cp");
    if let Some(r) = stale.metadata.owner_references.first_mut() {
        r.uid = "old".to_owned();
    }
    let mut orphan = daemon_pod("ns", "a", "cp");
    orphan.metadata.owner_references.clear();
    assert!(
        tolerating_daemonsets("cp", "cp", core::slice::from_ref(&d), &[stale, orphan]).is_empty()
    );
    assert_eq!(
        tolerating_daemonsets("cp", "cp", &[d], &[daemon_pod("ns", "a", "cp")]).len(),
        1
    );

    // Seven found: five named in namespace/name order, then "and 2 more".
    let names = ["g", "c", "a", "f", "b", "e", "d"];
    let dss: Vec<DaemonSet> = names
        .iter()
        .map(|n| ds("ns", n, vec![exists_all()], true, None, 1))
        .collect();
    let pods: Vec<Pod> = names.iter().map(|n| daemon_pod("ns", n, "cp")).collect();
    let found = tolerating_daemonsets("cp", "cp", &dss, &pods);
    let scan = DaemonSetScan::Listed(found);
    let hint = legacy_pod_cidr_steps_with("cp", "10.244.0.0/16", policy(), Some(&scan));
    assert!(
        hint.contains(
            "tolerated the taint: ns/a, ns/b, ns/c, ns/d, ns/e and 2 more (the listing command"
        ),
        "{hint}"
    );
    assert!(!hint.contains("ns/f:") && !hint.contains("ns/g:"), "{hint}");
    assert!(
        hint.contains("check the 2 more from the listing command"),
        "{hint}"
    );
    assert_eq!(
        hint,
        legacy_pod_cidr_steps_with("cp", "10.244.0.0/16", policy(), Some(&scan)),
        "deterministic"
    );
    // A failed lookup keeps the listing command and says so.
    let failed = DaemonSetScan::Failed("list pods: forbidden".to_owned());
    let h = LegacyHolder {
        holder: "cp".to_owned(),
        cidr: "10.244.0.0/16".to_owned(),
    };
    let msg = crate::node_ipam::no_free_block_legacy_message(policy(), &h, Some(&failed));
    assert!(msg.contains("could not list them when this was written (list pods: forbidden)"));
    assert!(msg.contains(LIST_DAEMONSETS_CMD), "{msg}");
}

#[tokio::test]
async fn f223b_node_get_failure_reports_unverified_with_placeholder_not_holder_name() {
    // F-223b: the holder's Node get fails. Its hostname label is unread, so
    // nothing may be classified with a guessed value (a `NotIn` on a value
    // that is not the real label leaves the node selected): the DaemonSets
    // are named as unverified, the patches carry the placeholder, and a
    // WARN names the holder and the error class (never the error text).
    let mock = MockClient::with_format(ContentFormat::Json);
    let admin = RequestContext::new(Identity::new("test-admin"));
    let node = Node {
        metadata: ObjectMeta {
            name: "cp".to_owned(),
            labels: Some(BTreeMap::from([(
                HOSTNAME_LABEL.to_owned(),
                "cp-host".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        ..Node::default()
    };
    mock.create_typed(&admin, &Typed(node), &CreateOptions::default())
        .await
        .expect("node");
    let sets = [
        ds("kube-system", "cni", vec![exists_all()], true, None, 2),
        ds(
            "monitoring",
            "agent",
            vec![exists_all()],
            false,
            Some(two_terms()),
            7,
        ),
    ];
    for d in sets {
        let p = daemon_pod(&d.metadata.namespace, &d.metadata.name, "cp");
        mock.create_typed(&admin, &Kube::new(d), &CreateOptions::default())
            .await
            .expect("ds");
        mock.create_typed(&admin, &Kube::new(p), &CreateOptions::default())
            .await
            .expect("pod");
    }
    let secret = "bearer-s3cr3t-in-error-text";
    mock.inject_error(
        "/api/v1/nodes/cp",
        rk_client_api::ClientError::transport(format!("connection reset ({secret})")),
    );

    let ipam = SharedIpam::new(policy());
    ipam.with(|a| {
        let _seen = a.observe("cp", "10.244.0.0/16");
    });
    assert_eq!(ipam.allocate("w1"), None);
    let before = mock.recorded_calls().len();
    let mark = crate::log::cursor();
    let node_ctx = RequestContext::new(crate::authz::node_controller_identity());
    crate::controllers::post_ipam_reports(&mock, &node_ctx, &ipam).await;

    let events = mock
        .list_typed::<Kube<Event>>(
            &admin,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect("events");
    let [ev] = events.items.as_slice() else {
        panic!("{:?}", events.items);
    };
    let msg = ev.0.message.as_str();
    // Behaviour: named, marked unverified, with how to read the label.
    assert!(
        msg.contains(
            "kube-system/cni, monitoring/agent (list again if this is stale); they are \
             unverified (node lookup failed: transport): cp's kubernetes.io/hostname label \
             unread; check `kubectl get node cp -L kubernetes.io/hostname`"
        ),
        "{msg}"
    );
    // Not classified with a guess: neither the holder name nor any value
    // is presented as the hostname label, the placeholder is.
    for guessed in [expr_json("cp"), expr_json("cp-host")] {
        assert!(!msg.contains(&guessed), "guessed {guessed}: {msg}");
    }
    let e = expr_json(HOSTNAME_PLACEHOLDER);
    let cni_patch = format!(
        "kube-system/cni: `kubectl patch daemonset cni -n kube-system --type=json -p \
         '[{{\"op\":\"test\",\"path\":\"/metadata/generation\",\"value\":2}},\
         {{\"op\":\"add\",\"path\":\"/spec/template/spec/affinity\",\"value\":\
         {{\"nodeAffinity\":{{\"requiredDuringSchedulingIgnoredDuringExecution\":\
         {{\"nodeSelectorTerms\":[{{\"matchExpressions\":[{e}]}}]}}}}}}}}]'`"
    );
    let agent_undo = format!(
        "monitoring/agent: `kubectl patch daemonset agent -n monitoring --type=json -p \
         '[{{\"op\":\"test\",\"path\":\"{REQ}/nodeSelectorTerms/0/matchExpressions/1\",\"value\":{e}}},\
         {{\"op\":\"remove\",\"path\":\"{REQ}/nodeSelectorTerms/0/matchExpressions/1\"}},\
         {{\"op\":\"test\",\"path\":\"{REQ}/nodeSelectorTerms/1/matchExpressions\",\"value\":[{e}]}},\
         {{\"op\":\"remove\",\"path\":\"{REQ}/nodeSelectorTerms/1/matchExpressions\"}}]'`"
    );
    let step4 = "(unverified (node lookup failed), not classified here: kube-system/cni, \
                 monitoring/agent; check each by the rule above with the listing command";
    let order = [
        pos(msg, "(3)"),
        pos(msg, LIST_DAEMONSETS_CMD),
        pos(msg, &cni_patch),
        pos(msg, "(4)"),
        pos(msg, step4),
        pos(msg, "(6)"),
        pos(
            msg,
            "(with the same kubernetes.io/hostname value in place of <hostname-label-value>)",
        ),
        pos(msg, &agent_undo),
    ];
    assert!(order.is_sorted(), "{order:?}: {msg}");
    for classified in [
        "only these run with hostNetwork",
        "no pod of these may remain",
    ] {
        assert!(!msg.contains(classified), "{classified:?}: {msg}");
    }
    assert!(!msg.contains(secret), "{msg}");

    // The WARN path: holder and error class, no error text.
    let warns: Vec<_> = crate::log::entries_since(mark)
        .into_iter()
        .filter(|l| l.event == "migration_node_lookup_failed")
        .collect();
    let [w] = warns.as_slice() else {
        panic!("{warns:?}");
    };
    assert_eq!(
        (w.level, w.component),
        (crate::log::LogLevel::Warn, "node-ipam")
    );
    assert!(
        w.detail.contains("node=\"cp\" error_class=\"transport\""),
        "{w:?}"
    );
    assert!(!w.format_line().contains(secret), "{w:?}");

    // The Node get was attempted (and failed); still only reads plus the
    // node controller's one Event.
    let calls = mock.recorded_calls();
    let calls = calls.get(before..).unwrap_or_default();
    assert!(
        calls
            .iter()
            .any(|c| c.verb == MockVerb::Get && c.path == "/api/v1/nodes/cp"),
        "{calls:?}"
    );
    let writes: Vec<_> = calls
        .iter()
        .filter(|c| !matches!(c.verb, MockVerb::Get | MockVerb::List))
        .collect();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert!(
        writes
            .iter()
            .all(|c| c.verb == MockVerb::Create && c.path.ends_with("/events")),
        "{writes:?}"
    );
}

#[tokio::test]
async fn f223c_unlabeled_node_reports_unverified_no_holder_name_not_in() {
    // F-223c: the holder's Node get succeeds but the Node has no (or an
    // empty) kubernetes.io/hostname label. A `NotIn` requirement matches a
    // node without the label, so `NotIn [cp]` (the old fallback) would leave
    // cp selected: a silent no-op. The scan must report unverified with its
    // own reason, offer no exclusion keyed on a guess, leave step (4)
    // unclassified and WARN once naming the node and the reason.
    let unlabeled = BTreeMap::from([("kubernetes.io/os".to_owned(), "linux".to_owned())]);
    let mut empty = unlabeled.clone();
    empty.insert(HOSTNAME_LABEL.to_owned(), String::new());
    for (case, labels) in [
        ("absent", Some(unlabeled)),
        ("empty", Some(empty)),
        ("none", None),
    ] {
        let mock = MockClient::with_format(ContentFormat::Json);
        let admin = RequestContext::new(Identity::new("test-admin"));
        let node = Node {
            metadata: ObjectMeta {
                name: "cp".to_owned(),
                labels,
                ..ObjectMeta::default()
            },
            ..Node::default()
        };
        mock.create_typed(&admin, &Typed(node), &CreateOptions::default())
            .await
            .expect("node");
        let sets = [
            ds("kube-system", "cni", vec![exists_all()], true, None, 2),
            ds(
                "monitoring",
                "agent",
                vec![exists_all()],
                false,
                Some(two_terms()),
                7,
            ),
        ];
        for d in sets {
            let p = daemon_pod(&d.metadata.namespace, &d.metadata.name, "cp");
            mock.create_typed(&admin, &Kube::new(d), &CreateOptions::default())
                .await
                .expect("ds");
            mock.create_typed(&admin, &Kube::new(p), &CreateOptions::default())
                .await
                .expect("pod");
        }

        let ipam = SharedIpam::new(policy());
        ipam.with(|a| {
            let _seen = a.observe("cp", "10.244.0.0/16");
        });
        assert_eq!(ipam.allocate("w1"), None, "{case}");
        let before = mock.recorded_calls().len();
        let mark = crate::log::cursor();
        let node_ctx = RequestContext::new(crate::authz::node_controller_identity());
        crate::controllers::post_ipam_reports(&mock, &node_ctx, &ipam).await;

        let events = mock
            .list_typed::<Kube<Event>>(
                &admin,
                NamespaceScope::Namespaced("default".to_owned()),
                &ListOptions::default(),
            )
            .await
            .expect("events");
        let [ev] = events.items.as_slice() else {
            panic!("{case}: {:?}", events.items);
        };
        let msg = ev.0.message.as_str();
        // Unverified with its own reason, and the manual instruction.
        assert!(
            msg.contains(
                "kube-system/cni, monitoring/agent (list again if this is stale); they are \
                 unverified (node has no kubernetes.io/hostname label): a NotIn on that label \
                 matches a node without it, so no exclusion is built from a guess; label cp \
                 first (`kubectl label node cp kubernetes.io/hostname=VALUE --overwrite`"
            ),
            "{case}: {msg}"
        );
        assert!(
            msg.contains("or edit each affinity by hand to exclude only cp"),
            "{case}: {msg}"
        );
        // No patch, undo or shape carries the holder name (or the empty
        // value) as a NotIn value; the placeholder stands in.
        for guessed in [expr_json("cp"), expr_json("")] {
            assert!(!msg.contains(&guessed), "{case}: guessed {guessed}: {msg}");
        }
        let e = expr_json(HOSTNAME_PLACEHOLDER);
        let cni_patch = format!(
            "kube-system/cni: `kubectl patch daemonset cni -n kube-system --type=json -p \
             '[{{\"op\":\"test\",\"path\":\"/metadata/generation\",\"value\":2}},\
             {{\"op\":\"add\",\"path\":\"/spec/template/spec/affinity\",\"value\":\
             {{\"nodeAffinity\":{{\"requiredDuringSchedulingIgnoredDuringExecution\":\
             {{\"nodeSelectorTerms\":[{{\"matchExpressions\":[{e}]}}]}}}}}}}}]'`"
        );
        let step4 = "(unverified (node has no kubernetes.io/hostname label), not classified \
                     here: kube-system/cni, monitoring/agent; check each by the rule above";
        let order = [
            pos(msg, "(3)"),
            pos(
                msg,
                "cp has no kubernetes.io/hostname label: label it first with a value on no \
                 other node and fill that in",
            ),
            pos(msg, &cni_patch),
            pos(msg, "(4)"),
            pos(msg, step4),
            pos(msg, "(6)"),
            pos(
                msg,
                "(with the same kubernetes.io/hostname value in place of <hostname-label-value>)",
            ),
        ];
        assert!(order.is_sorted(), "{case}: {order:?}: {msg}");
        for classified in [
            "only these run with hostNetwork",
            "no pod of these may remain",
            "node lookup failed",
        ] {
            assert!(!msg.contains(classified), "{case}: {classified:?}: {msg}");
        }

        // One WARN naming the node and the reason.
        let warns: Vec<_> = crate::log::entries_since(mark)
            .into_iter()
            .filter(|l| l.event == "migration_node_hostname_unlabeled")
            .collect();
        let [w] = warns.as_slice() else {
            panic!("{case}: {warns:?}");
        };
        assert_eq!(
            (w.level, w.component),
            (crate::log::LogLevel::Warn, "node-ipam"),
            "{case}"
        );
        assert!(
            w.detail
                .contains("node=\"cp\" reason=\"node has no kubernetes.io/hostname label\""),
            "{case}: {w:?}"
        );

        // Read-only: the node controller's one Event is the only write.
        let calls = mock.recorded_calls();
        let calls = calls.get(before..).unwrap_or_default();
        let writes: Vec<_> = calls
            .iter()
            .filter(|c| !matches!(c.verb, MockVerb::Get | MockVerb::List))
            .collect();
        let [only] = writes.as_slice() else {
            panic!("{case}: {writes:?}");
        };
        assert!(
            only.verb == MockVerb::Create && only.path.ends_with("/events"),
            "{case}: {only:?}"
        );
    }
}

const ZONE: &str = "topology.kubernetes.io/zone";

fn labeled_node(name: &str, labels: &[(&str, &str)]) -> Node {
    Node {
        metadata: ObjectMeta {
            name: name.to_owned(),
            labels: Some(
                labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            ),
            ..ObjectMeta::default()
        },
        ..Node::default()
    }
}

fn zone_term(zone: &str) -> NodeSelectorTerm {
    NodeSelectorTerm {
        match_expressions: vec![req(ZONE, "In", &[zone])],
        ..NodeSelectorTerm::default()
    }
}

#[test]
fn f249_exclusion_keeps_empty_terms_and_selectors_and_deselects_only_the_holder() {
    // F-249: an empty required term (no matchExpressions, no matchFields)
    // and an empty required selector match no node. The exclusion must
    // leave them so: added to an empty term it becomes an ORed branch that
    // selects nearly every other node. Judged by the DaemonSet controller's
    // own placement (`node_should_run`) on the patch as the API server
    // applies it, the patched template selects exactly the original nodes
    // minus the holder.
    use rk_controller_manager::workloads::daemonset::node_should_run;
    let host = "cp-host";
    let nodes = [
        labeled_node("cp", &[(HOSTNAME_LABEL, host), (ZONE, "a")]),
        labeled_node("n2", &[(HOSTNAME_LABEL, "n2"), (ZONE, "a")]),
        labeled_node("n3", &[(HOSTNAME_LABEL, "n3"), (ZONE, "b")]),
        labeled_node("n4", &[]),
    ];
    let selected = |d: &DaemonSet| -> Vec<String> {
        nodes
            .iter()
            .filter(|n| node_should_run(d, n).0)
            .map(|n| n.metadata.name.clone())
            .collect()
    };
    let no_terms = Affinity {
        node_affinity: Some(Box::new(NodeAffinity {
            required_during_scheduling_ignored_during_execution: Some(Box::new(NodeSelector {
                node_selector_terms: None,
            })),
            ..NodeAffinity::default()
        })),
        ..Affinity::default()
    };
    let empty = NodeSelectorTerm::default;
    for (label, aff) in [
        (
            "empty term plus a valid term",
            required(vec![empty(), zone_term("a")]),
        ),
        (
            "valid term plus an empty term",
            required(vec![zone_term("a"), empty()]),
        ),
        ("only an empty term", required(vec![empty()])),
        ("empty nodeSelectorTerms list", required(Vec::new())),
        ("no nodeSelectorTerms", no_terms),
        ("two required terms", two_terms()),
    ] {
        let orig = ds("ns", "d", vec![exists_all()], false, Some(aff), 4);
        let doc = json_of(&orig);
        let ex = exclusion_patches(orig.spec.template.spec.affinity.as_deref(), host, 4);
        let patched = match &ex.patch {
            Some(p) => ds_of(&apply(&doc, p).unwrap_or_else(|e| panic!("{label}: {e}"))),
            None => orig.clone(),
        };
        let mut want = selected(&orig);
        want.retain(|n| n != "cp");
        assert_eq!(
            selected(&patched),
            want,
            "{label}: projected set is not the original minus cp; patch {:?}",
            ex.patch
        );
        // Empty terms (and an empty term list) stay exactly as they were.
        let (before, after) = (terms_of(&orig), terms_of(&patched));
        assert_eq!(after.len(), before.len(), "{label}: {after:?}");
        for (b, a) in before.iter().zip(&after) {
            if b.match_expressions.is_empty() && b.match_fields.is_empty() {
                assert_eq!(a, b, "{label}: an empty term gained {a:?}");
            }
        }
        // Whatever was patched, the exact undo restores the original.
        if ex.patch.is_some() {
            let undone = apply(&json_of(&patched), &ex.undo)
                .unwrap_or_else(|e| panic!("{label}: undo: {e}"));
            assert_eq!(ds_of(&undone), ds_of(&doc), "{label}");
        }
    }
}

/// F-249: runs the node controller's report over `nodes` and `sets` (each
/// with a pod on the holder `cp`), with the Node list failing when
/// `fail_node_list`; returns the Event message after checking the lookup
/// only read.
async fn f249_report(nodes: Vec<Node>, sets: Vec<DaemonSet>, fail_node_list: bool) -> String {
    let mock = MockClient::with_format(ContentFormat::Json);
    let admin = RequestContext::new(Identity::new("test-admin"));
    for n in nodes {
        mock.create_typed(&admin, &Typed(n), &CreateOptions::default())
            .await
            .expect("node");
    }
    for d in sets {
        let p = daemon_pod(&d.metadata.namespace, &d.metadata.name, "cp");
        mock.create_typed(&admin, &Kube::new(d), &CreateOptions::default())
            .await
            .expect("ds");
        mock.create_typed(&admin, &Kube::new(p), &CreateOptions::default())
            .await
            .expect("pod");
    }
    if fail_node_list {
        mock.inject_error(
            "/api/v1/nodes",
            rk_client_api::ClientError::transport("injected"),
        );
    }
    let ipam = SharedIpam::new(policy());
    ipam.with(|a| {
        let _seen = a.observe("cp", "10.244.0.0/16");
    });
    assert_eq!(ipam.allocate("w1"), None);
    let before = mock.recorded_calls().len();
    let node_ctx = RequestContext::new(crate::authz::node_controller_identity());
    crate::controllers::post_ipam_reports(&mock, &node_ctx, &ipam).await;
    // Diagnostics only: reads, plus the node controller's one Event.
    let calls = mock.recorded_calls();
    let calls = calls.get(before..).unwrap_or_default();
    let writes: Vec<_> = calls
        .iter()
        .filter(|c| !matches!(c.verb, MockVerb::Get | MockVerb::List))
        .collect();
    let [only] = writes.as_slice() else {
        panic!("{writes:?}");
    };
    assert!(
        only.verb == MockVerb::Create && only.path.ends_with("/events"),
        "{only:?}"
    );
    let events = mock
        .list_typed::<Kube<Event>>(
            &admin,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect("events");
    let [ev] = events.items.as_slice() else {
        panic!("{:?}", events.items);
    };
    ev.0.message.clone()
}

#[tokio::test]
async fn f249_scan_prints_only_patches_proven_against_the_listed_nodes() {
    // F-249: a patch is printed only when, over the listed Nodes, it
    // deselects exactly the holder. `twin` carries cp's hostname label, so
    // cni's `NotIn [cp-host]` would also drop twin: unproven, no patch.
    // agent's empty term stays empty and only its zone term is patched.
    let nodes = vec![
        labeled_node("cp", &[(HOSTNAME_LABEL, "cp-host"), (ZONE, "a")]),
        labeled_node("twin", &[(HOSTNAME_LABEL, "cp-host"), (ZONE, "b")]),
        labeled_node("n3", &[(HOSTNAME_LABEL, "n3"), (ZONE, "b")]),
    ];
    let sets = vec![
        ds("kube-system", "cni", vec![exists_all()], true, None, 2),
        ds(
            "monitoring",
            "agent",
            vec![exists_all()],
            false,
            Some(required(vec![NodeSelectorTerm::default(), zone_term("a")])),
            7,
        ),
    ];
    let msg = Box::pin(f249_report(nodes, sets, false)).await;
    let e = expr_json("cp-host");
    let agent_patch = format!(
        "monitoring/agent: `kubectl patch daemonset agent -n monitoring --type=json -p \
         '[{{\"op\":\"test\",\"path\":\"/metadata/generation\",\"value\":7}},\
         {{\"op\":\"add\",\"path\":\"{REQ}/nodeSelectorTerms/1/matchExpressions/-\",\"value\":{e}}}]'`"
    );
    assert!(msg.contains(&agent_patch), "{msg}");
    let term0 = format!("{REQ}/nodeSelectorTerms/0/matchExpressions");
    assert!(!msg.contains(&term0), "the empty term is patched: {msg}");
    assert!(!msg.contains("kubectl patch daemonset cni"), "{msg}");
    let order = [
        pos(msg.as_str(), "(3)"),
        pos(
            msg.as_str(),
            "kube-system/cni: unverified (it would also change node twin), no patch printed: \
             edit its required node affinity by hand so it selects exactly the nodes it selects \
             now except cp",
        ),
        pos(msg.as_str(), &agent_patch),
        pos(msg.as_str(), "(6)"),
        pos(
            msg.as_str(),
            "kube-system/cni: undo your hand edit from (3)",
        ),
    ];
    assert!(order.is_sorted(), "{order:?}: {msg}");
}

#[tokio::test]
async fn f249_node_list_failure_prints_no_patch() {
    // F-249: without the Node list nothing is proven, so no patch (and no
    // undo patch) is printed; each DaemonSet says why.
    let nodes = vec![labeled_node("cp", &[(HOSTNAME_LABEL, "cp-host")])];
    let sets = vec![
        ds("kube-system", "cni", vec![exists_all()], true, None, 2),
        ds(
            "monitoring",
            "agent",
            vec![exists_all()],
            false,
            Some(two_terms()),
            7,
        ),
    ];
    let msg = Box::pin(f249_report(nodes, sets, true)).await;
    for name in ["cni -n kube-system", "agent -n monitoring"] {
        assert!(
            !msg.contains(&format!("kubectl patch daemonset {name}")),
            "{name}: {msg}"
        );
    }
    for d in ["kube-system/cni", "monitoring/agent"] {
        assert!(
            msg.contains(&format!("{d}: unverified (list nodes: ")),
            "{d}: {msg}"
        );
        assert!(
            msg.contains(&format!("{d}: undo your hand edit from (3)")),
            "{d}: {msg}"
        );
    }
}
