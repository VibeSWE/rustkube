//! Soundness of [`AdmissionChain::state_needs`]: across a matrix of
//! (phase, operation, subresource, object, caller), every
//! [`StateNeeds`] field the chain actually reads through
//! [`ClusterStateLookup`] is declared, so a host that prefetches only the
//! declared state never hides an object from a plugin.

use std::collections::BTreeMap;
use std::sync::Mutex;

use rk_admission::plugins::MIRROR_POD_ANNOTATION_KEY;
use rk_admission::{
    AdmissionAttributes, AdmissionChain, AdmissionObject, AdmissionOperation, AdmissionPhase,
    ClusterStateLookup, FakeClusterState, NamespaceState, PriorityClass, PriorityClassInfo,
    RuntimeClassInfo, ServiceAccountInfo, StateNeeds,
};
use rk_api_core::{
    Container, EphemeralContainer, EphemeralContainerCommon, LimitRange, LimitRangeItem,
    LimitRangeSpec, Node, PersistentVolumeClaim, Pod, PodSpec,
};
use rk_api_meta::{ObjectMeta, OwnerReference};
use rk_client_api::{GROUP_SYSTEM_NODES, GroupVersionResource, Identity, Subresource};

/// Delegates to a [`FakeClusterState`], recording which [`StateNeeds`]
/// fields were read.
struct Recorder {
    inner: FakeClusterState,
    seen: Mutex<StateNeeds>,
}

impl Recorder {
    fn mark(&self, f: impl FnOnce(&mut StateNeeds)) {
        f(&mut self.seen.lock().unwrap());
    }
}

/// Overrides the tracked reads plus the required `get_namespace`; every
/// other method keeps its trait default, which matches the fixture (it holds
/// none of that state).
impl ClusterStateLookup for Recorder {
    fn get_namespace(&self, name: &str) -> Option<NamespaceState> {
        self.inner.get_namespace(name)
    }
    fn get_service_account(&self, namespace: &str, name: &str) -> Option<ServiceAccountInfo> {
        self.mark(|s| s.service_account = true);
        self.inner.get_service_account(namespace, name)
    }
    fn get_priority_class(&self, name: &str) -> Option<PriorityClassInfo> {
        self.mark(|s| s.priority_classes = true);
        self.inner.get_priority_class(name)
    }
    fn default_priority_class(&self) -> Option<PriorityClassInfo> {
        self.mark(|s| s.priority_classes = true);
        self.inner.default_priority_class()
    }
    fn get_limit_ranges(&self, namespace: &str) -> Vec<LimitRange> {
        self.mark(|s| s.limit_ranges = true);
        self.inner.get_limit_ranges(namespace)
    }
    fn get_node(&self, name: &str) -> Option<Node> {
        self.mark(|s| s.owner_node = true);
        self.inner.get_node(name)
    }
    fn get_runtime_class(&self, name: &str) -> Option<RuntimeClassInfo> {
        self.mark(|s| s.runtime_class = true);
        self.inner.get_runtime_class(name)
    }
}

fn recorder() -> Recorder {
    let mut s = FakeClusterState::with_defaults();
    s.add_runtime_class(RuntimeClassInfo::new("rc", "runc"));
    s.add_node(Node {
        metadata: ObjectMeta {
            name: "n1".to_owned(),
            ..ObjectMeta::default()
        },
        ..Node::default()
    });
    s.add_limit_range(
        "default",
        LimitRange {
            metadata: ObjectMeta {
                name: "lr".to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LimitRangeSpec {
                limits: Some(vec![LimitRangeItem {
                    type_: "Container".to_owned(),
                    ..LimitRangeItem::default()
                }]),
            },
            ..LimitRange::default()
        },
    );
    Recorder {
        inner: s,
        seen: Mutex::new(StateNeeds::NONE),
    }
}

fn pod(sa: &str, mirror: bool) -> Pod {
    let mut p = Pod {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "p".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![Container {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                ..Container::default()
            }]),
            service_account_name: sa.to_owned(),
            ..PodSpec::default()
        },
        ..Pod::default()
    };
    if mirror {
        p.metadata.annotations = Some(BTreeMap::from([(
            MIRROR_POD_ANNOTATION_KEY.to_owned(),
            "x".to_owned(),
        )]));
        "n1".clone_into(&mut p.spec.node_name);
        p.metadata.owner_references.push(OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: "n1".to_owned(),
            uid: "uid-n1".to_owned(),
            controller: Some(true),
            block_owner_deletion: None,
        });
    } else {
        p.spec.runtime_class_name = Some("rc".to_owned());
        p.spec.ephemeral_containers.push(EphemeralContainer {
            ephemeral_container_common: EphemeralContainerCommon {
                name: "dbg".to_owned(),
                image: "busybox".to_owned(),
                ..EphemeralContainerCommon::default()
            },
            target_container_name: "c".to_owned(),
        });
    }
    p
}

/// `(attrs-without-op, object)` fixtures.
fn objects() -> Vec<(GroupVersionResource, AdmissionObject)> {
    let pods = GroupVersionResource::core_v1("pods");
    let pvc = PersistentVolumeClaim {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "c".to_owned(),
            ..ObjectMeta::default()
        },
        ..PersistentVolumeClaim::default()
    };
    let pc = PriorityClass {
        metadata: ObjectMeta {
            name: "pc".to_owned(),
            ..ObjectMeta::default()
        },
        value: 10,
        global_default: true,
        preemption_policy: None,
    };
    vec![
        (pods.clone(), AdmissionObject::pod(pod("", false))),
        (pods.clone(), AdmissionObject::pod(pod("default", false))),
        (pods, AdmissionObject::pod(pod("", true))),
        (
            GroupVersionResource::core_v1("persistentvolumeclaims"),
            AdmissionObject::persistent_volume_claim(pvc),
        ),
        (
            GroupVersionResource::new("scheduling.k8s.io", "v1", "priorityclasses"),
            AdmissionObject::priority_class(pc),
        ),
    ]
}

#[test]
fn declared_state_needs_cover_every_chain_read() {
    let chain = AdmissionChain::default();
    let callers = [
        Identity::apiserver(),
        Identity::new("system:node:n1").with_group(GROUP_SYSTEM_NODES),
    ];
    let ops = [
        AdmissionOperation::Create,
        AdmissionOperation::Update,
        AdmissionOperation::Delete,
    ];
    let subs = [
        "",
        "status",
        "resize",
        "ephemeralcontainers",
        "binding",
        "eviction",
    ];
    let mut covered = StateNeeds::NONE;
    for (gvr, obj) in objects() {
        for caller in &callers {
            for op in ops {
                for sub in subs {
                    let mut attrs = AdmissionAttributes::new(gvr.clone(), op, caller.clone())
                        .with_namespace(if gvr.resource == "priorityclasses" {
                            ""
                        } else {
                            "default"
                        })
                        .with_name(obj.metadata().name.clone());
                    if !sub.is_empty() {
                        attrs = attrs.with_subresource(Subresource::Custom(sub.to_owned()));
                    }
                    let old = (op != AdmissionOperation::Create).then(|| obj.clone());
                    for phase in [AdmissionPhase::Mutate, AdmissionPhase::Validate] {
                        let state = recorder();
                        let mut o = obj.clone();
                        // Rejections are fine: only the reads matter.
                        let outcome = match phase {
                            AdmissionPhase::Mutate => {
                                chain.admit_mutate(&attrs, &mut o, old.as_ref(), &state)
                            }
                            AdmissionPhase::Validate => {
                                chain.admit_validate(&attrs, &o, old.as_ref(), &state)
                            }
                        };
                        drop(outcome);
                        let seen = *state.seen.lock().unwrap();
                        let needs = chain.state_needs(phase, &attrs);
                        assert_eq!(
                            seen.union(needs),
                            needs,
                            "{phase:?} {op:?} {}/{sub} by {}: read {seen:?}, declared {needs:?}",
                            gvr.resource,
                            caller.username,
                        );
                        covered = covered.union(seen);
                    }
                }
            }
        }
    }
    // The matrix really exercises every field (the check above is not vacuous).
    assert_eq!(covered, StateNeeds::ALL);
}

#[test]
fn pod_status_and_plain_updates_need_nothing() {
    let chain = AdmissionChain::default();
    for (op, sub) in [
        (AdmissionOperation::Update, "status"),
        (AdmissionOperation::Update, ""),
        (AdmissionOperation::Delete, ""),
    ] {
        let mut attrs = AdmissionAttributes::for_pod("default", "p", op, Identity::apiserver());
        if !sub.is_empty() {
            attrs = attrs.with_subresource(Subresource::Custom(sub.to_owned()));
        }
        for phase in [AdmissionPhase::Mutate, AdmissionPhase::Validate] {
            assert_eq!(
                chain.state_needs(phase, &attrs),
                StateNeeds::NONE,
                "{op:?} {sub}"
            );
        }
    }
    let create = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    assert_eq!(
        chain.state_needs(AdmissionPhase::Mutate, &create),
        StateNeeds::ALL
    );
    let resize = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Update,
        Identity::apiserver(),
    )
    .with_subresource(Subresource::Custom("resize".to_owned()));
    assert!(
        chain
            .state_needs(AdmissionPhase::Validate, &resize)
            .limit_ranges
    );
    let eph = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Update,
        Identity::apiserver(),
    )
    .with_subresource(Subresource::Custom("ephemeralcontainers".to_owned()));
    assert!(
        chain
            .state_needs(AdmissionPhase::Validate, &eph)
            .service_account
    );
}

/// A lookup that holds no `CSIDriver` objects knows no driver: it must not
/// answer whether one declares a token audience.
#[test]
fn a_lookup_without_csi_drivers_reports_them_missing() {
    let state = recorder();
    let found = state.csi_driver_has_token_audience("csi.example.com", "vault");
    assert_eq!(found, None);
}
