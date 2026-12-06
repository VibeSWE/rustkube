//! Typed per-kind REST strategy ([`ApiKind`]) for every registered resource.
//!
//! Mirrors the upstream `pkg/registry/<group>/<resource>/strategy.go`
//! contracts the generic pipeline needs:
//!
//! * **Defaulting** (`SetDefaults_*`, re-applied on every storage decode),
//! * **`PrepareForCreate`** (status reset, pod `Pending` + `qosClass`,
//!   namespace `Active` + `kubernetes` finalizer),
//! * **`PrepareForUpdate`** (status preserved on the main resource, spec
//!   preserved on `/status`; the generic pipeline bumps `generation` when
//!   [`ApiKind::spec_eq`] reports a spec change on generation-tracking kinds),
//! * **Validation** (`Validate` / `ValidateUpdate`, falling back to
//!   `ValidateObjectMeta` for kinds without a dedicated validator),
//! * field-selector extraction, pod graceful deletion, `/scale` and Table
//!   printing.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use rk_admission::AdmissionObject;
use rk_api_meta::schema::Message;
use rk_api_meta::validation::{
    ErrorList, FieldError, FieldPath, name_is_dns_subdomain, validate_object_meta,
    validate_object_meta_update,
};
use rk_api_meta::{ListMeta, ObjectMeta, Quantity, Table, TypeMeta};
use rk_wire::{TableOptions, WireError};

use crate::registry::{self, ResourceDef};

/// Concrete Rust types of every registered kind (the `with_kind!` targets).
pub mod types {
    pub use rk_api_apiextensions::CustomResourceDefinition;
    pub use rk_api_apiregistration::APIService;
    pub use rk_api_apps::{ControllerRevision, DaemonSet, Deployment, ReplicaSet, StatefulSet};
    pub use rk_api_autoscaling::HorizontalPodAutoscaler;
    pub use rk_api_batch::Job;
    pub use rk_api_certificates::CertificateSigningRequest;
    pub use rk_api_coordination::Lease;
    pub use rk_api_core::{
        ConfigMap, Endpoints, Event, LimitRange, Namespace, Node, PersistentVolume,
        PersistentVolumeClaim, Pod, PodTemplate, ReplicationController, ResourceQuota, Secret,
        Service, ServiceAccount,
    };
    pub use rk_api_discovery::EndpointSlice;
    /// `events.k8s.io/v1` `Event` (distinct Rust type from core `v1` `Event`).
    pub use rk_api_events::Event as EventV1;
    pub use rk_api_networking::{IPAddress, Ingress, IngressClass, NetworkPolicy, ServiceCIDR};
    pub use rk_api_node::RuntimeClass;
    pub use rk_api_policy::PodDisruptionBudget;
    pub use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
    pub use rk_api_scheduling::PriorityClass;
    pub use rk_api_storage::{
        CSIDriver, CSINode, CSIStorageCapacity, StorageClass, VolumeAttachment,
        VolumeAttributesClass,
    };
}

use types::*;

/// `/scale` view of a scalable workload (`autoscaling/v1.Scale` fields).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScaleView {
    /// `spec.replicas` (defaulted to 1 when unset, like upstream).
    pub spec_replicas: i32,
    /// `status.replicas`.
    pub status_replicas: i32,
    /// Serialized label selector (`status.selector`).
    pub selector: String,
}

/// Namespace-lifecycle delete state (`namespaces` REST `Delete`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleDelete {
    /// Ordinary generic deletion.
    Generic,
    /// First DELETE of a live namespace: set `deletionTimestamp`, move to
    /// `status.phase: Terminating` and keep the object.
    StartTerminating,
    /// Already terminating with `spec.finalizers` pending: never removed
    /// from storage until the namespace controller clears them.
    Finalizing,
}

/// An RBAC object whose writes need the upstream policy-based `escalate` /
/// `bind` storage checks.
#[derive(Clone, Copy, Debug)]
pub enum RbacObject<'a> {
    /// `roles`.
    Role(&'a Role),
    /// `clusterroles`.
    ClusterRole(&'a ClusterRole),
    /// `rolebindings`.
    RoleBinding(&'a RoleBinding),
    /// `clusterrolebindings`.
    ClusterRoleBinding(&'a ClusterRoleBinding),
}

/// Typed REST strategy of one served kind.
pub trait ApiKind:
    Message + Clone + PartialEq + fmt::Debug + Send + Sync + Unpin + 'static
{
    /// Registry entry.
    const DEF: &'static ResourceDef;
    /// `<Kind>List` message.
    type List: Message + Send + Sync + 'static;

    /// `metadata`.
    fn meta(&self) -> &ObjectMeta;
    /// `metadata` (mutable).
    fn meta_mut(&mut self) -> &mut ObjectMeta;
    /// `apiVersion` / `kind` (mutable).
    fn type_meta_mut(&mut self) -> &mut TypeMeta;
    /// Builds the `<Kind>List` (with `apiVersion` / `kind` set).
    fn new_list(meta: ListMeta, items: Vec<Self>) -> Self::List;

    /// Stamps the served `apiVersion` / `kind`.
    fn stamp_type_meta(&mut self) {
        let tm = self.type_meta_mut();
        if tm.api_version != Self::DEF.api_version() {
            Self::DEF.api_version().clone_into(&mut tm.api_version);
        }
        if tm.kind != Self::DEF.kind {
            Self::DEF.kind.clone_into(&mut tm.kind);
        }
    }

    /// Scheme defaulting (`SetObjectDefaults_*`).
    fn apply_defaults(&mut self) {}

    /// `PrepareForCreate` beyond the generic metadata handling.
    fn prepare_for_create(&mut self) {}

    /// `PrepareForCreate` steps that need the object's final identity (the
    /// assigned `uid` and the, possibly generated, name): a `Job`'s generated
    /// selector and pod-template labels. Runs once the name is known and
    /// again, with the name it replaces in `renamed_from`, when a
    /// `generateName` collision renames the object.
    fn prepare_named(&mut self, _renamed_from: Option<&str>) {}

    /// The clock-dependent part of `PrepareForCreate` (run right after
    /// [`Self::prepare_for_create`] with the creation time), e.g. a local
    /// `APIService`'s `Available` condition.
    fn stamp_create_time(&mut self, _now: rk_api_meta::Time) {}

    /// Main-resource `PrepareForUpdate`: carry fields the main endpoint must
    /// not change (status) over from `old`.
    fn prepare_for_update(&mut self, _old: &Self) {}

    /// Normalizes a freshly decoded **stored** object before anything reads
    /// it (GET / LIST / WATCH, the PATCH base and the `old` object of an
    /// update), e.g. legacy `Secret.stringData` folded into `data`.
    fn normalize_stored(&mut self) {}

    /// The versioned -> internal conversion of a **request** object
    /// (`pkg/apis/core/v1/conversion.go`), run before field tracking so a
    /// non-apply write owns the fields that are actually stored: Secret
    /// `stringData` becomes `data`.
    fn convert_incoming(&mut self) {}

    /// The main resource strategy's reset fields (`GetResetFields`), when it
    /// differs from the default (`Exclude(["status"])` for kinds with a status
    /// subresource, else `All`). E.g. CSR resets both `spec` and `status`
    /// (`pkg/registry/certificates/certificates/strategy.go:55-68`).
    const MAIN_RESET: Option<&'static [&'static [&'static str]]> = None;

    /// The `/status` strategy's reset fields (`GetResetFields`):
    ///
    /// * `None`: `/status` writes only `status` (everything else, `metadata`
    ///   included, is kept from the stored object) and owns only `status`;
    /// * `Some(paths)`: `/status` adopts everything from the request except
    ///   `status`-unrelated top-level fields (`spec`) and the listed
    ///   `metadata` paths, which are kept from the stored object and never
    ///   owned through `/status` (e.g. a Service `/status` write may set
    ///   labels and annotations: `service/strategy.go`).
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = None;

    /// The `/approval` strategy's reset fields (`GetResetFields`):
    ///
    /// * `None`: `/approval` writes only `status` (stored metadata kept);
    /// * `Some(paths)`: `/approval` adopts everything from the request except
    ///   the listed paths (e.g. CSR resets `spec` and `status.certificate`,
    ///   keeping request metadata: `pkg/registry/certificates/certificates/strategy.go:265-278`).
    const APPROVAL_RESET: Option<&'static [&'static [&'static str]]> = None;

    /// `/status` `PrepareForUpdate`: `self` is a copy of the stored object;
    /// adopt the status of `new`.
    fn adopt_status(&mut self, _new: &Self) {}

    /// Clock-dependent part of `/status` `PrepareForUpdate` (run right after
    /// [`Self::adopt_status_at`]), e.g. `PersistentVolume`'s
    /// `status.lastPhaseTransitionTime`.
    fn stamp_status_update_time(&mut self, _old: &Self, _now: rk_api_meta::Time) {}

    /// `/status` `PrepareForUpdate` with the server clock (used by kinds such
    /// as CSR that populate condition timestamps).
    fn adopt_status_at(&mut self, new: &Self, _now: rk_api_meta::Time) {
        self.adopt_status(new);
    }

    /// Extra `ShouldDeleteDuringUpdate` gate (namespaces also require empty
    /// `spec.finalizers`).
    fn deletable_on_update(&self) -> bool {
        true
    }

    /// Whether the generation-relevant spec is unchanged.
    fn spec_eq(&self, _old: &Self) -> bool {
        true
    }

    /// `Validate`.
    fn validate(&self) -> ErrorList {
        validate_meta::<Self>(self.meta())
    }

    /// `ValidateUpdate`.
    fn validate_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &FieldPath::new("metadata"))
    }

    /// Strategy `WarningsOnCreate`: non-fatal `Warning` response headers on
    /// successful create (and create-on-update).
    fn warnings_on_create(&self) -> Vec<String> {
        Vec::new()
    }

    /// Strategy `WarningsOnUpdate`: non-fatal `Warning` response headers on
    /// successful main-resource update.
    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        Vec::new()
    }

    /// `/status` `ValidateUpdate` (`ValidateObjectMetaUpdate` plus the
    /// kind's status rules, e.g. non-negative replica counts).
    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &FieldPath::new("metadata"))
    }

    /// `namespaces/finalize` `ValidateUpdate`.
    fn validate_finalize_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &FieldPath::new("metadata"))
    }

    /// `PrepareForCreate` steps that need the authenticated requester
    /// (`certificatesigningrequests` record `spec.username` / `uid` /
    /// `groups` / `extra` from the caller, never from the request body).
    fn stamp_requester(&mut self, _identity: &rk_client_api::Identity) {}

    /// `/approval` `PrepareForUpdate`: `self` is a copy of the stored
    /// object; adopt the approval conditions of `new`.
    fn adopt_approval(&mut self, _new: &Self) {}

    /// `/approval` `PrepareForUpdate` with the server clock (used by CSR to
    /// run upstream `populateConditionTimestamps`).
    fn adopt_approval_at(&mut self, new: &Self, _now: rk_api_meta::Time) {
        self.adopt_approval(new);
    }

    /// `/approval` `ValidateUpdate`.
    fn validate_approval_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &FieldPath::new("metadata"))
    }

    /// `/ephemeralcontainers` `PrepareForUpdate`: `self` is a copy of the stored
    /// object; adopt only `spec.ephemeralContainers` from `new` and drop
    /// default-disabled pod fields relative to `old`.
    fn adopt_ephemeral_containers(&mut self, _new: &Self, _old: &Self) {}

    /// `/ephemeralcontainers` `ValidateUpdate`.
    fn validate_ephemeral_containers_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &FieldPath::new("metadata"))
    }

    /// Upstream `certificates/approval` + `certificates/signing` admission:
    /// `Some((verb, signerName))` when this `mode` write of `self` over
    /// `old` additionally requires `verb` (`approve` / `sign`) on
    /// `certificates.k8s.io` `signers/<signerName>` (or `<domain>/*`).
    fn signer_permission<'s>(
        &'s self,
        _old: &Self,
        _mode: crate::pipeline::UpdateMode,
    ) -> Option<(&'static str, &'s str)> {
        None
    }

    /// Namespace-lifecycle delete state ([`LifecycleDelete::Generic`] for
    /// every kind but `Namespace`).
    fn lifecycle_delete(&self) -> LifecycleDelete {
        LifecycleDelete::Generic
    }

    /// Applies [`LifecycleDelete::StartTerminating`] (`Namespace` only).
    fn start_terminating(&mut self, _now: rk_api_meta::Time) {}

    /// The RBAC view of this object (RBAC kinds only).
    fn rbac(&self) -> Option<RbacObject<'_>> {
        None
    }

    /// `Service` view for the ClusterIP / NodePort allocator.
    fn service_mut(&mut self) -> Option<&mut Service> {
        None
    }

    /// Read-only `Service` view (reservation release on removal).
    fn service(&self) -> Option<&Service> {
        None
    }

    /// `DefaultGarbageCollectionPolicy() == rest.OrphanDependents`: a DELETE
    /// that names no propagation policy (and whose object carries neither
    /// GC finalizer) orphans the dependents (`batch/v1` `Job`s, for
    /// backward compatibility).
    const ORPHAN_DEPENDENTS_BY_DEFAULT: bool = false;

    /// Kind-specific DELETE refusal (`403`), e.g. system `PriorityClass`es.
    fn delete_forbidden(&self) -> Option<String> {
        None
    }

    /// Upstream `scheme.AddFieldLabelConversionFunc`: returns the canonical
    /// selectable field name when `label` is a legacy alias (e.g. Pod
    /// `spec.host` -> `spec.nodeName`).
    fn convert_field_label(_label: &str) -> Option<&'static str> {
        None
    }

    /// Kind-specific field-selector value for `label` (beyond
    /// `metadata.name` / `metadata.namespace`).
    fn field(&self, _label: &str) -> Option<Cow<'_, str>> {
        None
    }

    /// `CheckGracefulDelete`: the effective grace period, or `None` when the
    /// kind does not support graceful deletion.
    fn graceful_delete_seconds(&self, _requested: Option<i64>) -> Option<i64> {
        None
    }

    /// `/scale` view.
    fn scale(&self) -> Option<ScaleView> {
        None
    }

    /// Sets `spec.replicas` (`/scale` PUT); `false` when unsupported.
    fn set_replicas(&mut self, _replicas: i32) -> bool {
        false
    }

    /// Wraps a copy for the admission chain.
    fn to_admission(&self) -> AdmissionObject {
        AdmissionObject::other(self.meta().clone())
    }

    /// Adopts admission mutations.
    fn adopt_admission(&mut self, obj: AdmissionObject) {
        *self.meta_mut() = obj.metadata().clone();
    }

    /// `Some` for a `ResourceQuota` (recounted when created or its `spec`
    /// is updated, see [`crate::quota`]).
    fn resource_quota(&self) -> Option<&rk_api_core::ResourceQuota> {
        None
    }

    /// `Some` for a `ResourceQuota` (recounted when created or its `spec`
    /// is updated, see [`crate::quota`]).
    fn resource_quota_mut(&mut self) -> Option<&mut rk_api_core::ResourceQuota> {
        None
    }

    /// Server-side Table of `items`.
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError>;

    /// Encodes `self` into the storage protobuf representation (defaults to
    /// `self`'s own protobuf envelope; cohabiting versions like
    /// `events.k8s.io/v1` `Event` convert to the storage version `core/v1`).
    fn encode_for_storage(&mut self, out: &mut Vec<u8>) -> Result<(), WireError> {
        rk_wire::encode_protobuf(self, out)
    }

    /// Decodes a stored protobuf entry into `Self` (defaults to `Self`'s own
    /// protobuf envelope; cohabiting versions convert from the storage version).
    fn decode_from_storage(raw: &[u8], opts: &rk_wire::DecodeOptions) -> Result<Self, WireError> {
        rk_wire::decode_protobuf(raw, opts)
    }

    /// Whether this kind accepts JSON payloads carrying an alternate cohabiting
    /// `apiVersion` (e.g. `events.k8s.io/v1` <-> `v1` for `Event`).
    const SUPPORTS_ALTERNATE_JSON: bool = false;

    /// Whether this kind uses a no-op name generator that returns
    /// `metadata.generateName` verbatim instead of appending a random suffix
    /// (upstream `ipaddress.Strategy` embeds `noopNameGenerator{}` at
    /// `pkg/registry/networking/ipaddress/strategy.go:37-45`).
    const NOOP_NAME_GENERATOR: bool = false;

    /// Decodes a JSON document carrying an alternate cohabiting `apiVersion`
    /// into `Self` (returning `None` when `(api_version, kind)` is not a
    /// supported conversion for `Self`).
    fn decode_alternate_json(
        _api_version: &str,
        _kind: &str,
        _raw: &[u8],
        _opts: &rk_wire::DecodeOptions,
        _warnings: &mut Vec<String>,
    ) -> Option<Result<Self, WireError>> {
        None
    }
}

/// `ValidateObjectMeta` with the DNS-subdomain name rule.
pub fn validate_meta<K: ApiKind>(meta: &ObjectMeta) -> ErrorList {
    validate_object_meta(
        meta,
        K::DEF.namespaced,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    )
}

/// Generic field lookup: `metadata.name`, `metadata.namespace`, then the
/// kind-specific [`ApiKind::field`].
pub fn field_value<'a, K: ApiKind>(obj: &'a K, label: &str) -> Option<Cow<'a, str>> {
    match label {
        "metadata.name" => Some(Cow::Borrowed(obj.meta().name.as_str())),
        "metadata.namespace" => Some(Cow::Borrowed(obj.meta().namespace.as_str())),
        _ => obj.field(label),
    }
}

macro_rules! api_kind {
    ($ty:ty, $list:ty, $def:ident { $($items:tt)* }) => {
        impl ApiKind for $ty {
            const DEF: &'static ResourceDef = &registry::$def;
            type List = $list;

            #[inline]
            fn meta(&self) -> &ObjectMeta {
                &self.metadata
            }

            #[inline]
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }

            #[inline]
            fn type_meta_mut(&mut self) -> &mut TypeMeta {
                &mut self.type_meta
            }

            fn new_list(metadata: ListMeta, items: Vec<Self>) -> Self::List {
                <$list>::from_parts(metadata, items)
            }

            $($items)*
        }

        impl ListParts<$ty> for $list {
            fn from_parts(metadata: ListMeta, items: Vec<$ty>) -> Self {
                Self {
                    type_meta: <$list>::type_meta(),
                    metadata,
                    items: Some(items),
                }
            }
        }
    };
}

/// `<Kind>List` construction.
pub trait ListParts<K>: Sized {
    /// Builds the list.
    fn from_parts(metadata: ListMeta, items: Vec<K>) -> Self;
}

macro_rules! defaults {
    ($f:path) => {
        fn apply_defaults(&mut self) {
            $f(self);
        }
    };
}

macro_rules! validators {
    ($v:path, $vu:path) => {
        fn validate(&self) -> ErrorList {
            $v(self)
        }

        fn validate_update(&self, old: &Self) -> ErrorList {
            $vu(self, old)
        }
    };
}

/// Status kinds: status is reset on create, preserved on main updates and
/// replaced on `/status` updates.
macro_rules! status_kind {
    (reset) => {
        fn prepare_for_create(&mut self) {
            self.status = Default::default();
        }
        status_kind!();
    };
    () => {
        fn prepare_for_update(&mut self, old: &Self) {
            self.status.clone_from(&old.status);
        }

        fn adopt_status(&mut self, new: &Self) {
            self.status.clone_from(&new.status);
        }
    };
}

macro_rules! spec_eq {
    () => {
        fn spec_eq(&self, old: &Self) -> bool {
            rk_api_core::semantic_eq(&self.spec, &old.spec)
        }
    };
}

macro_rules! printer_table {
    () => {
        fn table(
            items: &[Self],
            list: Option<&ListMeta>,
            opts: &TableOptions,
        ) -> Result<Table, WireError> {
            match (list, items) {
                (None, [one]) => rk_wire::table_for_object(one, opts),
                (list, items) => {
                    rk_wire::table_for_list(items, list.unwrap_or(&ListMeta::default()), opts)
                }
            }
        }
    };
}

macro_rules! default_table {
    () => {
        fn table(
            items: &[Self],
            list: Option<&ListMeta>,
            opts: &TableOptions,
        ) -> Result<Table, WireError> {
            match (list, items) {
                (None, [one]) => rk_wire::default_table_for_object(one, opts),
                (list, items) => rk_wire::default_table_for_list(
                    items,
                    list.unwrap_or(&ListMeta::default()),
                    opts,
                ),
            }
        }
    };
}

macro_rules! admission_variant {
    ($variant:ident) => {
        fn to_admission(&self) -> AdmissionObject {
            AdmissionObject::$variant(Box::new(self.clone()))
        }

        fn adopt_admission(&mut self, obj: AdmissionObject) {
            match obj {
                AdmissionObject::$variant(o) => *self = *o,
                other => *self.meta_mut() = other.metadata().clone(),
            }
        }
    };
}

// ---------------------------------------------------------------------------
// core/v1
// ---------------------------------------------------------------------------

/// `GetPodQOS` over `cpu` / `memory` requests and limits of every
/// (init) container.
#[must_use]
pub fn pod_qos(spec: &rk_api_core::PodSpec) -> &'static str {
    if let Some(pod_res) = spec.resources.as_deref() {
        let pod_level_set = pod_res
            .requests
            .iter()
            .flatten()
            .chain(pod_res.limits.iter().flatten())
            .any(|(k, _)| k == "cpu" || k == "memory" || k.starts_with("hugepages-"));
        if pod_level_set {
            let mut any = false;
            let mut guaranteed = true;
            for res in ["cpu", "memory"] {
                let req = pod_res
                    .requests
                    .as_ref()
                    .and_then(|m| m.get(res))
                    .filter(|q| !q.is_zero());
                let lim = pod_res
                    .limits
                    .as_ref()
                    .and_then(|m| m.get(res))
                    .filter(|q| !q.is_zero());
                any |= req.is_some() || lim.is_some();
                match (req, lim) {
                    (Some(r), Some(l)) if quantity_eq(r, l) => {}
                    _ => guaranteed = false,
                }
            }
            return if !any {
                "BestEffort"
            } else if guaranteed {
                "Guaranteed"
            } else {
                "Burstable"
            };
        }
    }
    let mut any = false;
    let mut guaranteed = true;
    let containers = spec
        .containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .chain(&spec.init_containers);
    for c in containers {
        let requests = c.resources.requests.as_ref();
        let limits = c.resources.limits.as_ref();
        for res in ["cpu", "memory"] {
            let req = requests.and_then(|m| m.get(res)).filter(|q| !q.is_zero());
            let lim = limits.and_then(|m| m.get(res)).filter(|q| !q.is_zero());
            any |= req.is_some() || lim.is_some();
            match (req, lim) {
                (_, None) => guaranteed = false,
                (Some(r), Some(l)) if !quantity_eq(r, l) => guaranteed = false,
                _ => {}
            }
        }
    }
    if !any {
        "BestEffort"
    } else if guaranteed {
        "Guaranteed"
    } else {
        "Burstable"
    }
}

fn quantity_eq(a: &Quantity, b: &Quantity) -> bool {
    a.cmp(b).is_eq()
}

fn bool_str(b: bool) -> Cow<'static, str> {
    Cow::Borrowed(if b { "true" } else { "false" })
}

api_kind!(Pod, rk_api_core::PodList, PODS {
    defaults!(rk_api_core::defaults::apply_defaults_pod);
    validators!(
        rk_api_core::validation::validate_pod,
        rk_api_core::validation::validate_pod_update
    );
    printer_table!();
    admission_variant!(Pod);
    spec_eq!();

    fn prepare_for_create(&mut self) {
        self.status = rk_api_core::PodStatus {
            phase: "Pending".to_owned(),
            qos_class: pod_qos(&self.spec).to_owned(),
            ..rk_api_core::PodStatus::default()
        };
        rk_api_core::defaults::drop_disabled_pod_spec_fields(&mut self.spec, None);
        if !self.spec.scheduling_gates.is_empty() {
            self.status.conditions.push(rk_api_core::PodCondition {
                type_: "PodScheduled".to_owned(),
                status: "False".to_owned(),
                reason: "SchedulingGated".to_owned(),
                message: "Scheduling is blocked due to non-empty scheduling gates".to_owned(),
                ..rk_api_core::PodCondition::default()
            });
        }
        // `mutateTopologySpreadConstraints` (`pkg/registry/core/pod/strategy.go:99,932-948`):
        // merge pod label values for `matchLabelKeys` into `labelSelector.matchExpressions`
        // before `ValidatePodCreate`. Both `MatchLabelKeysInPodTopologySpread` and
        // `MatchLabelKeysInPodTopologySpreadSelectorMerge` are beta/on in v1.37.3.
        if let Some(labels) = self.metadata.labels.as_ref() {
            for constraint in &mut self.spec.topology_spread_constraints {
                if constraint.match_label_keys.is_empty() {
                    continue;
                }
                let Some(sel) = constraint.label_selector.as_deref_mut() else {
                    continue;
                };
                for key in &constraint.match_label_keys {
                    if let Some(value) = labels.get(key) {
                        sel.match_expressions
                            .push(rk_api_meta::LabelSelectorRequirement {
                                key: key.clone(),
                                operator: "In".to_owned(),
                                values: vec![value.clone()],
                            });
                    }
                }
            }
        }
    }

    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        rk_api_core::defaults::drop_disabled_pod_spec_fields(&mut self.spec, Some(&old.spec));
    }

    fn adopt_ephemeral_containers(&mut self, new: &Self, old: &Self) {
        self.spec
            .ephemeral_containers
            .clone_from(&new.spec.ephemeral_containers);
        rk_api_core::defaults::drop_disabled_pod_spec_fields(&mut self.spec, Some(&old.spec));
    }

    fn validate_ephemeral_containers_update(&self, old: &Self) -> ErrorList {
        rk_api_core::validation::validate_pod_ephemeral_containers_update(self, old)
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
        if self.status.qos_class.is_empty() {
            self.status.qos_class = pod_qos(&self.spec).to_owned();
        }
    }

    /// `podStatusStrategy`: `spec`, `metadata.deletionTimestamp`, and
    /// `metadata.ownerReferences` are reset; the rest of the metadata
    /// (annotations, labels, finalizers, ...) stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[
        &["spec"],
        &["metadata", "deletionTimestamp"],
        &["metadata", "ownerReferences"],
    ]);

    /// `ValidatePodStatusUpdate`: generic `ValidateObjectMetaUpdate` plus
    /// Pod-specific annotation update validation (`pod-deletion-cost` with
    /// `pkg/api/pod/util.go:498` compatibility for pre-existing invalid values,
    /// mirror-pod and legacy AppArmor annotation immutability) and rejection
    /// of terminal-to-active phase transitions (`Succeeded`/`Failed` ->
    /// non-terminal).
    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let mp = FieldPath::new("metadata");
        let mut errs = validate_object_meta_update(&self.metadata, &old.metadata, &mp);
        errs.append(
            rk_api_core::validation::validate_pod_specific_annotation_updates(
                self,
                old,
                &mp.child("annotations"),
            ),
        );
        if matches!(old.status.phase.as_str(), "Succeeded" | "Failed")
            && !matches!(self.status.phase.as_str(), "Succeeded" | "Failed")
        {
            errs.push(FieldError::invalid(
                &FieldPath::new("status").child("phase"),
                self.status.phase.as_str(),
                "cannot transition from terminal phase to non-terminal phase",
            ));
        }
        errs
    }

    /// `pkg/apis/core/v1/conversion.go:34-55`: legacy `spec.host` -> `spec.nodeName`.
    fn convert_field_label(label: &str) -> Option<&'static str> {
        (label == "spec.host").then_some("spec.nodeName")
    }

    /// `pkg/registry/core/pod/strategy.go:533-553` (`ToSelectableFields`) and
    /// `pkg/apis/core/v1/conversion.go:34-55` (accepts `status.podIPs` and
    /// maps `spec.host` -> `spec.nodeName`; `ToSelectableFields` leaves
    /// `status.podIPs` unset so `fields.Set.Get("status.podIPs") == ""`).
    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        let s = &self.spec;
        Some(match label {
            "spec.nodeName" | "spec.host" => Cow::Borrowed(s.node_name.as_str()),
            "spec.restartPolicy" => Cow::Borrowed(s.restart_policy.as_str()),
            "spec.schedulerName" => Cow::Borrowed(s.scheduler_name.as_str()),
            "spec.serviceAccountName" => Cow::Borrowed(s.service_account_name.as_str()),
            "spec.hostNetwork" => bool_str(s.host_network),
            "status.phase" => Cow::Borrowed(self.status.phase.as_str()),
            "status.podIP" => Cow::Borrowed(
                self.status
                    .pod_ips
                    .first()
                    .map_or(self.status.pod_ip.as_str(), |p| p.ip.as_str()),
            ),
            "status.podIPs" => Cow::Borrowed(""),
            "status.nominatedNodeName" => Cow::Borrowed(self.status.nominated_node_name.as_str()),
            _ => return None,
        })
    }

    fn graceful_delete_seconds(&self, requested: Option<i64>) -> Option<i64> {
        let mut period = requested
            .or(self.spec.termination_grace_period_seconds)
            .unwrap_or(0);
        if self.spec.node_name.is_empty()
            || matches!(self.status.phase.as_str(), "Failed" | "Succeeded")
        {
            period = 0;
        }
        Some(if period < 0 { 1 } else { period })
    }
});

api_kind!(Service, rk_api_core::ServiceList, SERVICES {
    defaults!(rk_api_core::defaults::apply_defaults_service);
    validators!(
        rk_api_core::validation::validate_service,
        rk_api_core::validation::validate_service_update
    );
    printer_table!();
    admission_variant!(Service);

    fn prepare_for_create(&mut self) {
        self.status = Default::default();
    }

    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        // Upstream `pkg/registry/core/service/strategy.go:319-321`
        // (`dropTypeDependentFields`): clear load-balancer status once the
        // Service is no longer of type `LoadBalancer`.
        if self.spec.type_ != "LoadBalancer" {
            self.status.load_balancer = Default::default();
        }
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    /// `serviceStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_core::validation::validate_service_status_update(self, old)
    }

    fn service_mut(&mut self) -> Option<&mut Service> {
        Some(self)
    }

    fn service(&self) -> Option<&Service> {
        Some(self)
    }

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        match label {
            "spec.clusterIP" => Some(Cow::Borrowed(self.spec.cluster_ip.as_str())),
            "spec.type" => Some(Cow::Borrowed(self.spec.type_.as_str())),
            _ => None,
        }
    }
});

api_kind!(Endpoints, rk_api_core::EndpointsList, ENDPOINTS {
    defaults!(rk_api_core::defaults::apply_defaults_endpoints);
    validators!(
        rk_api_core::validation::validate_endpoints,
        rk_api_core::validation::validate_endpoints_update
    );
    printer_table!();
});

api_kind!(ConfigMap, rk_api_core::ConfigMapList, CONFIGMAPS {
    defaults!(rk_api_core::defaults::apply_defaults_config_map);
    validators!(
        rk_api_core::validation::validate_config_map,
        rk_api_core::validation::validate_config_map_update
    );
    printer_table!();
    admission_variant!(ConfigMap);
});

/// Write-only `stringData` (the v1 → internal conversion): every entry
/// overwrites `data[key]` with its UTF-8 bytes, then `stringData` is cleared
/// so it is never stored or returned.
pub fn merge_secret_string_data(secret: &mut Secret) {
    let Some(sd) = secret.string_data.take() else {
        return;
    };
    let data = secret.data.get_or_insert_with(BTreeMap::new);
    for (k, v) in sd {
        data.insert(k, Some(v.into_bytes()));
    }
}

api_kind!(Secret, rk_api_core::SecretList, SECRETS {
    defaults!(rk_api_core::defaults::apply_defaults_secret);
    validators!(
        rk_api_core::validation::validate_secret,
        rk_api_core::validation::validate_secret_update
    );
    printer_table!();
    admission_variant!(Secret);

    fn prepare_for_create(&mut self) {
        merge_secret_string_data(self);
    }

    fn prepare_for_update(&mut self, _old: &Self) {
        merge_secret_string_data(self);
    }

    fn convert_incoming(&mut self) {
        merge_secret_string_data(self);
    }

    /// Pre-R2 objects may have been stored with `stringData`: fold it into
    /// `data` on every read so it is never returned and a later PATCH to
    /// `data` is applied on top of (not clobbered by) the legacy values.
    fn normalize_stored(&mut self) {
        merge_secret_string_data(self);
    }

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        (label == "type").then_some(Cow::Borrowed(self.type_.as_str()))
    }
});

api_kind!(ServiceAccount, rk_api_core::ServiceAccountList, SERVICEACCOUNTS {
    validators!(
        rk_api_core::validation::validate_service_account,
        rk_api_core::validation::validate_service_account_update
    );
    printer_table!();
    admission_variant!(ServiceAccount);
});

api_kind!(Namespace, rk_api_core::NamespaceList, NAMESPACES {
    defaults!(rk_api_core::defaults::apply_defaults_namespace);
    validators!(
        rk_api_core::validation::validate_namespace,
        rk_api_core::validation::validate_namespace_update
    );
    printer_table!();
    admission_variant!(Namespace);

    fn prepare_for_create(&mut self) {
        rk_api_core::defaults::prepare_namespace_for_create(self);
    }

    fn prepare_for_update(&mut self, old: &Self) {
        self.spec.finalizers.clone_from(&old.spec.finalizers);
        self.status.clone_from(&old.status);
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    /// `namespaceStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    fn deletable_on_update(&self) -> bool {
        self.spec.finalizers.is_empty()
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_namespace_status_update(self, old)
    }

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        (label == "status.phase").then_some(Cow::Borrowed(self.status.phase.as_str()))
    }

    fn validate_finalize_update(&self, old: &Self) -> ErrorList {
        validate_namespace_finalize_update(self, old)
    }

    fn lifecycle_delete(&self) -> LifecycleDelete {
        if self.metadata.deletion_timestamp.is_none() {
            LifecycleDelete::StartTerminating
        } else if !self.spec.finalizers.is_empty() {
            LifecycleDelete::Finalizing
        } else {
            LifecycleDelete::Generic
        }
    }

    fn start_terminating(&mut self, now: rk_api_meta::Time) {
        self.metadata.deletion_timestamp = Some(now);
        "Terminating".clone_into(&mut self.status.phase);
    }
});

/// `ValidateNamespaceStatusUpdate` (`core/validation/validation.go`): the
/// phase must be `Active` while `metadata.deletionTimestamp` is unset and
/// `Terminating` once it is set (unknown phases are rejected either way).
#[must_use]
pub fn validate_namespace_status_update(new: &Namespace, old: &Namespace) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let path = FieldPath::new("status").child("Phase");
    let phase = new.status.phase.as_str();
    if new.metadata.deletion_timestamp.is_none() {
        if phase != "Active" {
            errs.push(FieldError::invalid(
                &path,
                phase,
                "may only be 'Active' if `deletionTimestamp` is empty",
            ));
        }
    } else if phase != "Terminating" {
        errs.push(FieldError::invalid(
            &path,
            phase,
            "may only be 'Terminating' if `deletionTimestamp` is not empty",
        ));
    }
    errs
}

/// `helper.IsStandardFinalizerName` (`kubernetes`, `orphan`, `foregroundDeletion`).
const STANDARD_FINALIZERS: [&str; 3] = ["kubernetes", "orphan", "foregroundDeletion"];

/// `ValidateNamespaceFinalizeUpdate`: `ValidateObjectMetaUpdate` plus every
/// `spec.finalizers[i]` must be a qualified name, and an unprefixed name must
/// be a standard finalizer.
#[must_use]
pub fn validate_namespace_finalize_update(new: &Namespace, old: &Namespace) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let path = FieldPath::new("spec").child("finalizers");
    for (i, f) in new.spec.finalizers.iter().enumerate() {
        let p = path.index(i);
        for msg in rk_api_meta::validation::is_qualified_name(f) {
            errs.push(FieldError::invalid(&p, f.as_str(), msg));
        }
        if !f.contains('/') && !STANDARD_FINALIZERS.contains(&f.as_str()) {
            errs.push(FieldError::invalid(
                &p,
                f.as_str(),
                "name is neither a standard finalizer name nor is it fully qualified",
            ));
        }
    }
    errs
}

api_kind!(Node, rk_api_core::NodeList, NODES {
    defaults!(rk_api_core::defaults::apply_defaults_node);
    validators!(
        rk_api_core::validation::validate_node,
        rk_api_core::validation::validate_node_update
    );
    printer_table!();
    admission_variant!(Node);
    // Nodes register with their initial status (no reset on create).
    status_kind!();

    /// `nodeStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        (label == "spec.unschedulable").then(|| bool_str(self.spec.unschedulable))
    }
});

api_kind!(PersistentVolume, rk_api_core::PersistentVolumeList, PERSISTENTVOLUMES {
    defaults!(rk_api_core::defaults::apply_defaults_persistent_volume);
    validators!(
        rk_api_core::validation::validate_persistent_volume,
        rk_api_core::validation::validate_persistent_volume_update
    );
    printer_table!();
    status_kind!();

    /// `persistentvolumeStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    fn prepare_for_create(&mut self) {
        self.status = rk_api_core::PersistentVolumeStatus {
            phase: "Pending".to_owned(),
            ..Default::default()
        };
    }

    fn stamp_create_time(&mut self, now: rk_api_meta::Time) {
        self.status.last_phase_transition_time = Some(now);
    }

    /// `persistentvolumeStatusStrategy.PrepareForUpdate`
    /// (`pkg/registry/core/persistentvolume/strategy.go:144-160`).
    fn stamp_status_update_time(&mut self, old: &Self, now: rk_api_meta::Time) {
        if old.status.phase == self.status.phase
            && self.status.last_phase_transition_time.is_none()
        {
            self.status.last_phase_transition_time = old.status.last_phase_transition_time;
        } else if old.status.phase != self.status.phase
            && (self.status.last_phase_transition_time.is_none()
                || self.status.last_phase_transition_time
                    == old.status.last_phase_transition_time)
        {
            self.status.last_phase_transition_time = Some(now);
        }
    }
});

/// `volume.beta.kubernetes.io/storage-class` (pre-`storageClassName` claims).
const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

fn storage_request(m: Option<&BTreeMap<String, Quantity>>) -> Option<&Quantity> {
    m.and_then(|m| m.get("storage"))
}

fn validate_non_negative_resources(
    list: Option<&BTreeMap<String, Quantity>>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let zero = Quantity::default();
    for (k, q) in list.into_iter().flatten() {
        if *q < zero {
            errs.push(FieldError::invalid(
                &path.key(k),
                q.as_str(),
                "must be greater than or equal to 0",
            ));
        }
    }
}

/// Validates a `PersistentVolumeClaim` on create: metadata plus non-negative
/// `spec.resources.{requests,limits}` quantities.
#[must_use]
pub fn validate_pvc_create(pvc: &PersistentVolumeClaim) -> ErrorList {
    let mut errs = validate_meta::<PersistentVolumeClaim>(&pvc.metadata);
    let rp = FieldPath::new("spec").child("resources");
    validate_non_negative_resources(
        pvc.spec.resources.requests.as_ref(),
        &rp.child("requests"),
        &mut errs,
    );
    validate_non_negative_resources(
        pvc.spec.resources.limits.as_ref(),
        &rp.child("limits"),
        &mut errs,
    );
    errs
}

/// `ValidatePersistentVolumeClaimUpdate`: the spec is immutable except a
/// one-time `volumeName` bind, the beta storage-class annotation upgrade and,
/// for bound claims, `resources.requests` (expansion) and
/// `volumeAttributesClassName`; `resources.requests.storage` may only shrink
/// while it stays above `status.capacity` (`RecoverVolumeExpansionFailure`,
/// GA since v1.34).
#[must_use]
pub fn validate_pvc_update(new: &PersistentVolumeClaim, old: &PersistentVolumeClaim) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let rp = FieldPath::new("spec").child("resources");
    validate_non_negative_resources(
        new.spec.resources.requests.as_ref(),
        &rp.child("requests"),
        &mut errs,
    );
    validate_non_negative_resources(
        new.spec.resources.limits.as_ref(),
        &rp.child("limits"),
        &mut errs,
    );
    let mut want = new.spec.clone();
    if old.spec.volume_name.is_empty() {
        want.volume_name.clone_from(&old.spec.volume_name);
    }
    let old_ann = old
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(BETA_STORAGE_CLASS_ANNOTATION));
    let new_ann = new
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(BETA_STORAGE_CLASS_ANNOTATION));
    let upgrade_from_annotation = old.spec.storage_class_name.is_none()
        && old_ann.is_some()
        && new_ann == old_ann
        && new.spec.storage_class_name.as_ref() == old_ann;
    // `validateStorageClassUpgradeFromNil` (RetroactiveDefaultStorageClass,
    // GA): a claim created without a class and without the beta annotation
    // may get `storageClassName` assigned once; it is immutable afterwards.
    let upgrade_from_nil = old.spec.storage_class_name.is_none() && old_ann.is_none();
    if upgrade_from_annotation || upgrade_from_nil {
        // The one-time assignment is only granted to a valid class name
        // (`ValidatePersistentVolumeClaimSpec` → `ValidateClassName`); it is
        // validated before being cleared for the immutability comparison.
        if let Some(sc) = new
            .spec
            .storage_class_name
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            let path = FieldPath::new("spec").child("storageClassName");
            for msg in name_is_dns_subdomain(sc, false) {
                errs.push(FieldError::invalid(&path, sc, msg));
            }
        }
        want.storage_class_name = None;
    }
    if new.status.phase == "Bound" {
        if let (Some(reqs), Some(old_req)) = (
            want.resources.requests.as_mut(),
            storage_request(old.spec.resources.requests.as_ref()),
        ) {
            reqs.insert("storage".to_owned(), old_req.clone());
        }
        want.volume_attributes_class_name
            .clone_from(&old.spec.volume_attributes_class_name);
    }
    if want != old.spec {
        errs.push(FieldError::forbidden(
            &FieldPath::new("spec"),
            "spec is immutable after creation except resources.requests and volumeAttributesClassName for bound claims",
        ));
    }
    let new_size = storage_request(new.spec.resources.requests.as_ref());
    let old_size = storage_request(old.spec.resources.requests.as_ref());
    if let (Some(n), Some(o)) = (new_size, old_size) {
        if n.cmp(o).is_lt() {
            let cap = storage_request(old.status.capacity.as_ref());
            if cap.is_none_or(|c| !n.cmp(c).is_gt()) {
                errs.push(FieldError::forbidden(
                    &FieldPath::new("spec")
                        .child("resources")
                        .child("requests")
                        .child("storage"),
                    "field can not be less than status.capacity",
                ));
            }
        }
    }
    errs
}

api_kind!(PersistentVolumeClaim, rk_api_core::PersistentVolumeClaimList, PERSISTENTVOLUMECLAIMS {
    defaults!(rk_api_core::defaults::apply_defaults_persistent_volume_claim);
    printer_table!();
    admission_variant!(PersistentVolumeClaim);
    status_kind!();

    /// `persistentvolumeclaimStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    fn validate(&self) -> ErrorList {
        validate_pvc_create(self)
    }

    fn validate_update(&self, old: &Self) -> ErrorList {
        validate_pvc_update(self, old)
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let mut errs =
            validate_object_meta_update(&self.metadata, &old.metadata, &FieldPath::new("metadata"));
        let sp = FieldPath::new("status");
        validate_non_negative_resources(
            self.status.allocated_resources.as_ref(),
            &sp.child("allocatedResources"),
            &mut errs,
        );
        validate_non_negative_resources(
            self.status.capacity.as_ref(),
            &sp.child("capacity"),
            &mut errs,
        );
        errs
    }

    fn prepare_for_create(&mut self) {
        self.status = rk_api_core::PersistentVolumeClaimStatus {
            phase: "Pending".to_owned(),
            ..Default::default()
        };
    }
});

api_kind!(Event, rk_api_core::EventList, EVENTS {
    printer_table!();

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        let io = &self.involved_object;
        Some(Cow::Borrowed(match label {
            "involvedObject.kind" => io.kind.as_str(),
            "involvedObject.namespace" => io.namespace.as_str(),
            "involvedObject.name" => io.name.as_str(),
            "involvedObject.uid" => io.uid.as_str(),
            "involvedObject.apiVersion" => io.api_version.as_str(),
            "involvedObject.resourceVersion" => io.resource_version.as_str(),
            "involvedObject.fieldPath" => io.field_path.as_str(),
            "reason" => self.reason.as_str(),
            "reportingComponent" => self.reporting_component.as_str(),
            // Upstream `pkg/registry/core/event/strategy.go:115` (`ToSelectableFields`):
            // when legacy `source.component` is empty, fall back to `reportingComponent`
            // (populated from `events.k8s.io/v1`'s `reportingController`).
            "source" => {
                if self.source.component.is_empty() {
                    self.reporting_component.as_str()
                } else {
                    self.source.component.as_str()
                }
            }
            "type" => self.type_.as_str(),
            _ => return None,
        }))
    }

    fn decode_from_storage(
        raw: &[u8],
        opts: &rk_wire::DecodeOptions,
    ) -> Result<Self, WireError> {
        match rk_wire::decode_protobuf::<Self>(raw, opts) {
            Ok(mut core) => {
                translate_event_managed_fields(&mut core.metadata.managed_fields, true);
                Ok(core)
            }
            Err(primary_err) => rk_wire::decode_protobuf::<EventV1>(raw, opts)
                .map(|v1| event_v1_to_core(&v1))
                .map_err(|_fallback_err| primary_err),
        }
    }

    const SUPPORTS_ALTERNATE_JSON: bool = true;

    fn decode_alternate_json(
        api_version: &str,
        kind: &str,
        raw: &[u8],
        opts: &rk_wire::DecodeOptions,
        warnings: &mut Vec<String>,
    ) -> Option<Result<Self, WireError>> {
        if api_version == "events.k8s.io/v1" && (kind.is_empty() || kind == "Event") {
            Some(
                rk_wire::decode_json::<EventV1>(raw, opts, warnings)
                    .map(|v1| event_v1_to_core(&v1)),
            )
        } else {
            None
        }
    }
});

api_kind!(LimitRange, rk_api_core::LimitRangeList, LIMITRANGES {
    defaults!(rk_api_core::defaults::apply_defaults_limit_range);
    validators!(
        rk_api_core::validation::validate_limit_range,
        rk_api_core::validation::validate_limit_range_update
    );
    default_table!();
});

api_kind!(ResourceQuota, rk_api_core::ResourceQuotaList, RESOURCEQUOTAS {
    printer_table!();
    validators!(quota_validation::validate, quota_validation::validate_update);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        quota_validation::validate_status_update(self, old)
    }

    fn resource_quota(&self) -> Option<&rk_api_core::ResourceQuota> {
        Some(self)
    }

    fn resource_quota_mut(&mut self) -> Option<&mut rk_api_core::ResourceQuota> {
        Some(self)
    }
    status_kind!(reset);

    /// `resourcequotaStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
});

/// Upstream `ValidateResourceQuota` / `ValidateResourceQuotaUpdate` /
/// `ValidateResourceQuotaStatusUpdate` (`pkg/apis/core/validation`,
/// Kubernetes v1.37.3): resource names valid for quota, non-negative
/// (and, for counted resources, integral) quantities in `spec.hard`,
/// `status.hard` and `status.used`, known scopes valid for every hard
/// resource, scope-selector operators and value counts, no conflicting
/// scopes, and immutable `spec.scopes`.
pub mod quota_validation {
    use std::collections::{BTreeMap, BTreeSet};

    use rk_api_core::{ResourceQuota, ResourceQuotaSpec, ScopedResourceSelectorRequirement};
    use rk_api_meta::Quantity;
    use rk_api_meta::validation::{
        BadValue, ErrorList, FieldError, FieldPath, is_qualified_name, validate_object_meta_update,
    };

    use super::validate_meta;

    /// `helper.standardQuotaResources`.
    const STANDARD_QUOTA_RESOURCES: &[&str] = &[
        "cpu",
        "memory",
        "ephemeral-storage",
        "requests.cpu",
        "requests.memory",
        "requests.storage",
        "requests.ephemeral-storage",
        "limits.cpu",
        "limits.memory",
        "limits.ephemeral-storage",
        "pods",
        "resourcequotas",
        "services",
        "replicationcontrollers",
        "secrets",
        "persistentvolumeclaims",
        "configmaps",
        "services.nodeports",
        "services.loadbalancers",
    ];

    /// `helper.standardResources`.
    const STANDARD_RESOURCES: &[&str] = &[
        "cpu",
        "memory",
        "ephemeral-storage",
        "requests.cpu",
        "requests.memory",
        "requests.ephemeral-storage",
        "limits.cpu",
        "limits.memory",
        "limits.ephemeral-storage",
        "pods",
        "resourcequotas",
        "services",
        "replicationcontrollers",
        "secrets",
        "configmaps",
        "persistentvolumeclaims",
        "storage",
        "requests.storage",
        "services.nodeports",
        "services.loadbalancers",
    ];

    /// `helper.integerResources`.
    const INTEGER_RESOURCES: &[&str] = &[
        "pods",
        "resourcequotas",
        "services",
        "replicationcontrollers",
        "secrets",
        "configmaps",
        "persistentvolumeclaims",
        "services.nodeports",
        "services.loadbalancers",
    ];

    /// `helper.IsStandardResourceQuotaScope`.
    pub const STANDARD_SCOPES: &[&str] = &[
        "Terminating",
        "NotTerminating",
        "BestEffort",
        "NotBestEffort",
        "PriorityClass",
        "VolumeAttributesClass",
        "CrossNamespacePodAffinity",
    ];

    /// `helper.podComputeQuotaResources`.
    const POD_COMPUTE: &[&str] = &[
        "cpu",
        "memory",
        "limits.cpu",
        "limits.memory",
        "requests.cpu",
        "requests.memory",
    ];

    const NEGATIVE: &str = "must be greater than or equal to 0";

    fn is_quota_hugepage(name: &str) -> bool {
        name.starts_with("hugepages-") || name.starts_with("requests.hugepages-")
    }

    fn is_standard_quota_resource(name: &str) -> bool {
        STANDARD_QUOTA_RESOURCES.contains(&name) || is_quota_hugepage(name)
    }

    fn is_native(name: &str) -> bool {
        !name.contains('/') || name.contains("kubernetes.io/")
    }

    /// `helper.IsExtendedResourceName`.
    fn is_extended(name: &str) -> bool {
        !is_native(name)
            && !name.starts_with("requests.")
            && is_qualified_name(&format!("requests.{name}")).is_empty()
    }

    fn is_integer_resource(name: &str) -> bool {
        INTEGER_RESOURCES.contains(&name) || is_extended(name)
    }

    /// `helper.IsResourceQuotaScopeValidForResource`.
    #[must_use]
    pub fn scope_valid_for_resource(scope: &str, resource: &str) -> bool {
        match scope {
            "Terminating"
            | "NotTerminating"
            | "NotBestEffort"
            | "PriorityClass"
            | "CrossNamespacePodAffinity" => resource == "pods" || POD_COMPUTE.contains(&resource),
            "BestEffort" => resource == "pods",
            "VolumeAttributesClass" => {
                resource == "persistentvolumeclaims" || resource == "requests.storage"
            }
            _ => true,
        }
    }

    /// Go `%#v` of a `[]core.ResourceQuotaScope`.
    fn go_scopes(scopes: &[String]) -> BadValue {
        go_slice("[]core.ResourceQuotaScope", scopes)
    }

    fn go_slice(ty: &str, items: &[String]) -> BadValue {
        BadValue::GoSyntax(go_slice_text(ty, items))
    }

    /// Go `%#v` of a string-typed slice (`T(nil)` when empty).
    fn go_slice_text(ty: &str, items: &[String]) -> String {
        if items.is_empty() {
            return format!("{ty}(nil)");
        }
        let quoted: Vec<String> = items.iter().map(|s| format!("{s:?}")).collect();
        format!("{ty}{{{}}}", quoted.join(", "))
    }

    /// Go `%#v` of a `core.ScopeSelector`.
    fn go_selector(exprs: &[ScopedResourceSelectorRequirement]) -> BadValue {
        let reqs: Vec<String> = exprs
            .iter()
            .map(|r| {
                let values = go_slice_text("[]string", &r.values);
                format!(
                    "core.ScopedResourceSelectorRequirement{{ScopeName:{:?}, Operator:{:?}, Values:{values}}}",
                    r.scope_name, r.operator
                )
            })
            .collect();
        let list = if reqs.is_empty() {
            "[]core.ScopedResourceSelectorRequirement(nil)".to_owned()
        } else {
            format!(
                "[]core.ScopedResourceSelectorRequirement{{{}}}",
                reqs.join(", ")
            )
        };
        BadValue::GoSyntax(format!("core.ScopeSelector{{MatchExpressions:{list}}}"))
    }

    /// `ValidateResourceQuotaResourceName` (`validateResourceName` plus the
    /// standard quota name check for unqualified names).
    fn validate_resource_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
        let msgs = is_qualified_name(name);
        if !msgs.is_empty() {
            for m in msgs {
                errs.push(FieldError::invalid(path, name, m));
            }
        } else if !(name.contains('/')
            || STANDARD_RESOURCES.contains(&name)
            || is_quota_hugepage(name))
        {
            errs.push(FieldError::invalid(
                path,
                name,
                "must be a standard resource type or fully qualified",
            ));
        }
        if !name.contains('/') && !is_standard_quota_resource(name) {
            errs.push(FieldError::invalid(
                path,
                name,
                "must be a standard resource for quota",
            ));
        }
    }

    /// `ValidateResourceQuantityValue`.
    fn validate_quantity(name: &str, q: &Quantity, path: &FieldPath, errs: &mut ErrorList) {
        if *q < Quantity::default() {
            errs.push(FieldError::invalid(path, q.as_str(), NEGATIVE));
        }
        if is_integer_resource(name) && q.as_milli_i64().is_some_and(|m| m % 1000 != 0) {
            errs.push(FieldError::invalid(path, q.as_str(), "must be an integer"));
        }
    }

    fn validate_list(
        list: Option<&BTreeMap<String, Quantity>>,
        path: &FieldPath,
        errs: &mut ErrorList,
    ) {
        for (k, v) in list.into_iter().flatten() {
            let p = path.key(k);
            validate_resource_name(k, &p, errs);
            validate_quantity(k, v, &p, errs);
        }
    }

    fn hard_keys(spec: &ResourceQuotaSpec) -> Vec<&str> {
        spec.hard
            .iter()
            .flatten()
            .map(|(k, _)| k.as_str())
            .collect()
    }

    fn conflicting(scopes: &BTreeSet<&str>) -> bool {
        (scopes.contains("BestEffort") && scopes.contains("NotBestEffort"))
            || (scopes.contains("Terminating") && scopes.contains("NotTerminating"))
    }

    /// `validateResourceQuotaScopes`.
    fn validate_scopes(spec: &ResourceQuotaSpec, path: &FieldPath, errs: &mut ErrorList) {
        if spec.scopes.is_empty() {
            return;
        }
        let path = path.child("scopes");
        let hard = hard_keys(spec);
        let mut seen = BTreeSet::new();
        for scope in &spec.scopes {
            if !STANDARD_SCOPES.contains(&scope.as_str()) {
                errs.push(FieldError::invalid(
                    &path,
                    go_scopes(&spec.scopes),
                    "unsupported scope",
                ));
            }
            for k in &hard {
                if is_standard_quota_resource(k) && !scope_valid_for_resource(scope, k) {
                    errs.push(FieldError::invalid(
                        &path,
                        go_scopes(&spec.scopes),
                        "unsupported scope applied to resource",
                    ));
                }
            }
            seen.insert(scope.as_str());
        }
        if conflicting(&seen) {
            errs.push(FieldError::invalid(
                &path,
                go_scopes(&spec.scopes),
                "conflicting scopes",
            ));
        }
    }

    /// `validateScopedResourceSelectorRequirement`: one requirement.
    fn validate_requirement(
        spec: &ResourceQuotaSpec,
        req: &ScopedResourceSelectorRequirement,
        path: &FieldPath,
        errs: &mut ErrorList,
    ) {
        let exprs = spec
            .scope_selector
            .as_deref()
            .map(|s| s.match_expressions.as_slice())
            .unwrap_or_default();
        if !STANDARD_SCOPES.contains(&req.scope_name.as_str()) {
            errs.push(FieldError::invalid(
                &path.child("scopeName"),
                &req.scope_name,
                "unsupported scope",
            ));
        }
        for k in hard_keys(spec) {
            if is_standard_quota_resource(k) && !scope_valid_for_resource(&req.scope_name, k) {
                errs.push(FieldError::invalid(
                    path,
                    go_selector(exprs),
                    "unsupported scope applied to resource",
                ));
            }
        }
        if matches!(
            req.scope_name.as_str(),
            "BestEffort"
                | "NotBestEffort"
                | "Terminating"
                | "NotTerminating"
                | "CrossNamespacePodAffinity"
        ) && req.operator != "Exists"
        {
            errs.push(FieldError::invalid(
                &path.child("operator"),
                &req.operator,
                "must be 'Exists' when scope is any of ResourceQuotaScopeTerminating, ResourceQuotaScopeNotTerminating, ResourceQuotaScopeBestEffort, ResourceQuotaScopeNotBestEffort or ResourceQuotaScopeCrossNamespacePodAffinity",
            ));
        }
        match req.operator.as_str() {
            "In" | "NotIn" if req.values.is_empty() => errs.push(FieldError::required(
                &path.child("values"),
                "must be at least one value when `operator` is 'In' or 'NotIn' for scope selector",
            )),
            "Exists" | "DoesNotExist" if !req.values.is_empty() => {
                errs.push(FieldError::invalid(
                    &path.child("values"),
                    go_slice("[]string", &req.values),
                    "must be no value when `operator` is 'Exist' or 'DoesNotExist' for scope selector",
                ));
            }
            "In" | "NotIn" | "Exists" | "DoesNotExist" => {}
            _ => errs.push(FieldError::invalid(
                &path.child("operator"),
                &req.operator,
                "not a valid selector operator",
            )),
        }
    }

    /// `validateScopeSelector`.
    fn validate_scope_selector(spec: &ResourceQuotaSpec, path: &FieldPath, errs: &mut ErrorList) {
        let Some(sel) = spec.scope_selector.as_deref() else {
            return;
        };
        let path = path.child("scopeSelector").child("matchExpressions");
        let mut seen = BTreeSet::new();
        for req in &sel.match_expressions {
            validate_requirement(spec, req, &path, errs);
            seen.insert(req.scope_name.as_str());
        }
        if conflicting(&seen) {
            errs.push(FieldError::invalid(
                &path,
                go_scopes(&spec.scopes),
                "conflicting scopes",
            ));
        }
    }

    /// `ValidateResourceQuotaSpec`.
    #[must_use]
    pub fn validate_spec(spec: &ResourceQuotaSpec, path: &FieldPath) -> ErrorList {
        let mut errs = ErrorList::default();
        validate_list(spec.hard.as_ref(), &path.child("hard"), &mut errs);
        validate_scopes(spec, path, &mut errs);
        validate_scope_selector(spec, path, &mut errs);
        errs
    }

    fn validate_status(q: &ResourceQuota, errs: &mut ErrorList) {
        let sp = FieldPath::new("status");
        validate_list(q.status.hard.as_ref(), &sp.child("hard"), errs);
        validate_list(q.status.used.as_ref(), &sp.child("used"), errs);
    }

    /// `ValidateResourceQuota`.
    #[must_use]
    pub fn validate(q: &ResourceQuota) -> ErrorList {
        let mut errs = validate_meta::<ResourceQuota>(&q.metadata);
        errs.append(validate_spec(&q.spec, &FieldPath::new("spec")));
        validate_status(q, &mut errs);
        errs
    }

    /// `ValidateResourceQuotaUpdate`.
    #[must_use]
    pub fn validate_update(new: &ResourceQuota, old: &ResourceQuota) -> ErrorList {
        let mut errs =
            validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
        errs.append(validate_spec(&new.spec, &FieldPath::new("spec")));
        let new_scopes: BTreeSet<&str> = new.spec.scopes.iter().map(String::as_str).collect();
        let old_scopes: BTreeSet<&str> = old.spec.scopes.iter().map(String::as_str).collect();
        if new_scopes != old_scopes {
            errs.push(FieldError::invalid(
                &FieldPath::new("spec").child("scopes"),
                go_scopes(&new.spec.scopes),
                "field is immutable",
            ));
        }
        errs
    }

    /// `ValidateResourceQuotaStatusUpdate`.
    #[must_use]
    pub fn validate_status_update(new: &ResourceQuota, old: &ResourceQuota) -> ErrorList {
        let mut errs =
            validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
        validate_status(new, &mut errs);
        errs
    }
}

/// Accumulates `ValidateObjectMetaUpdate` plus status count rules.
struct StatusRules {
    errs: ErrorList,
    path: FieldPath,
}

impl StatusRules {
    fn new(new: &ObjectMeta, old: &ObjectMeta) -> Self {
        Self {
            errs: validate_object_meta_update(new, old, &FieldPath::new("metadata")),
            path: FieldPath::new("status"),
        }
    }

    /// `ValidateNonnegativeField`.
    fn nonneg(&mut self, field: &str, v: i64) -> &mut Self {
        self.errs
            .append(rk_api_meta::validation::validate_nonnegative_field(
                v,
                &self.path.child(field),
            ));
        self
    }

    /// `field <= bound` (`Invalid(..., "cannot be greater than status.<bound>")`).
    fn at_most(&mut self, field: &str, v: i32, bound_name: &str, bound: i32) -> &mut Self {
        if v > bound {
            self.errs.push(FieldError::invalid(
                &self.path.child(field),
                i64::from(v),
                format!("cannot be greater than status.{bound_name}"),
            ));
        }
        self
    }

    fn finish(&mut self) -> ErrorList {
        core::mem::take(&mut self.errs)
    }
}

api_kind!(ReplicationController, rk_api_core::ReplicationControllerList, REPLICATIONCONTROLLERS {
    admission_variant!(ReplicationController);
    printer_table!();
    status_kind!(reset);

    /// `rcStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
    spec_eq!();

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        StatusRules::new(&self.metadata, &old.metadata)
            .nonneg("replicas", st.replicas.into())
            .nonneg("fullyLabeledReplicas", st.fully_labeled_replicas.into())
            .nonneg("readyReplicas", st.ready_replicas.into())
            .nonneg("availableReplicas", st.available_replicas.into())
            .nonneg("observedGeneration", st.observed_generation)
            .at_most("fullyLabeledReplicas", st.fully_labeled_replicas, "replicas", st.replicas)
            .at_most("readyReplicas", st.ready_replicas, "replicas", st.replicas)
            .at_most("availableReplicas", st.available_replicas, "replicas", st.replicas)
            .at_most("availableReplicas", st.available_replicas, "readyReplicas", st.ready_replicas)
            .finish()
    }

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        (label == "status.replicas").then(|| Cow::Owned(self.status.replicas.to_string()))
    }

    fn scale(&self) -> Option<ScaleView> {
        let selector = self.spec.selector.as_ref().map_or_else(String::new, |m| {
            m.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",")
        });
        Some(ScaleView {
            spec_replicas: self.spec.replicas.unwrap_or(1),
            status_replicas: self.status.replicas,
            selector,
        })
    }

    fn set_replicas(&mut self, replicas: i32) -> bool {
        self.spec.replicas = Some(replicas);
        true
    }
});

api_kind!(PodTemplate, rk_api_core::PodTemplateList, PODTEMPLATES {
    defaults!(rk_api_core::defaults::apply_defaults_pod_template);
    validators!(
        rk_api_core::validation::validate_pod_template,
        rk_api_core::validation::validate_pod_template_update
    );
    admission_variant!(PodTemplate);
    printer_table!();

    /// `podTemplateStrategy.PrepareForCreate`
    /// (`pkg/registry/core/podtemplate/strategy.go:52`): drop disabled pod
    /// template fields before validation.
    fn prepare_for_create(&mut self) {
        rk_api_core::validation::drop_disabled_pod_template_fields(&mut self.template, None);
    }

    /// `podTemplateStrategy.PrepareForUpdate`
    /// (`pkg/registry/core/podtemplate/strategy.go:82`): drop disabled pod
    /// template fields before generation comparison and validation.
    fn prepare_for_update(&mut self, old: &Self) {
        rk_api_core::validation::drop_disabled_pod_template_fields(
            &mut self.template,
            Some(&old.template),
        );
    }

    /// `podTemplateStrategy.PrepareForUpdate`
    /// (`pkg/registry/core/podtemplate/strategy.go:86`): uses
    /// `apiequality.Semantic.DeepEqual` so `None` and `Some(empty)` maps/slices
    /// (e.g. `nodeSelector: {}`) do not bump `metadata.generation`.
    fn spec_eq(&self, old: &Self) -> bool {
        rk_api_core::semantic_eq(&self.template, &old.template)
    }
});

// ---------------------------------------------------------------------------
// apps/v1
// ---------------------------------------------------------------------------

macro_rules! apps_scale {
    () => {
        fn scale(&self) -> Option<ScaleView> {
            Some(ScaleView {
                spec_replicas: self.spec.replicas.unwrap_or(1),
                status_replicas: self.status.replicas,
                selector: rk_wire::table::selector_string(self.spec.selector.as_deref())
                    .unwrap_or_default(),
            })
        }

        fn set_replicas(&mut self, replicas: i32) -> bool {
            self.spec.replicas = Some(replicas);
            true
        }
    };
}

fn opt_nonneg(r: &mut StatusRules, field: &str, v: Option<i32>) {
    if let Some(v) = v {
        r.nonneg(field, v.into());
    }
}

api_kind!(Deployment, rk_api_apps::DeploymentList, DEPLOYMENTS {
    defaults!(rk_api_apps::defaults::apply_defaults_deployment);
    validators!(
        rk_api_apps::validation::validate_deployment,
        rk_api_apps::validation::validate_deployment_update
    );
    printer_table!();
    admission_variant!(Deployment);
    status_kind!(reset);

    /// `deploymentStatusStrategy`: `spec` and `metadata.labels` are reset;
    /// the rest of the metadata (annotations, ...) stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> =
        Some(&[&["spec"], &["metadata", "labels"]]);
    apps_scale!();

    /// `deploymentStrategy.PrepareForUpdate` (`strategy.go:117`): spec
    /// **or annotation** changes bump `metadata.generation` (annotations
    /// are copied onto the ReplicaSets).
    fn spec_eq(&self, old: &Self) -> bool {
        rk_api_core::semantic_eq(&self.spec, &old.spec)
            && rk_api_core::semantic_eq(&self.metadata.annotations, &old.metadata.annotations)
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        let mut r = StatusRules::new(&self.metadata, &old.metadata);
        r.nonneg("observedGeneration", st.observed_generation)
            .nonneg("replicas", st.replicas.into())
            .nonneg("updatedReplicas", st.updated_replicas.into())
            .nonneg("readyReplicas", st.ready_replicas.into())
            .nonneg("availableReplicas", st.available_replicas.into())
            .nonneg("unavailableReplicas", st.unavailable_replicas.into());
        opt_nonneg(&mut r, "terminatingReplicas", st.terminating_replicas);
        opt_nonneg(&mut r, "collisionCount", st.collision_count);
        // `ValidateDeploymentStatus` (`apps/validation/validation.go`).
        r.at_most("updatedReplicas", st.updated_replicas, "replicas", st.replicas)
            .at_most("readyReplicas", st.ready_replicas, "replicas", st.replicas)
            .at_most("availableReplicas", st.available_replicas, "replicas", st.replicas)
            .at_most("availableReplicas", st.available_replicas, "readyReplicas", st.ready_replicas)
            .finish()
    }
});

api_kind!(ReplicaSet, rk_api_apps::ReplicaSetList, REPLICASETS {
    defaults!(rk_api_apps::defaults::apply_defaults_replica_set);
    validators!(
        rk_api_apps::validation::validate_replica_set,
        rk_api_apps::validation::validate_replica_set_update
    );
    printer_table!();
    admission_variant!(ReplicaSet);
    status_kind!(reset);

    /// `rsStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
    spec_eq!();
    apps_scale!();

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        let mut r = StatusRules::new(&self.metadata, &old.metadata);
        r.nonneg("replicas", st.replicas.into())
            .nonneg("fullyLabeledReplicas", st.fully_labeled_replicas.into())
            .nonneg("readyReplicas", st.ready_replicas.into())
            .nonneg("availableReplicas", st.available_replicas.into())
            .nonneg("observedGeneration", st.observed_generation);
        opt_nonneg(&mut r, "terminatingReplicas", st.terminating_replicas);
        r.at_most("fullyLabeledReplicas", st.fully_labeled_replicas, "replicas", st.replicas)
            .at_most("readyReplicas", st.ready_replicas, "replicas", st.replicas)
            .at_most("availableReplicas", st.available_replicas, "replicas", st.replicas)
            .at_most("availableReplicas", st.available_replicas, "readyReplicas", st.ready_replicas)
            .finish()
    }

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        (label == "status.replicas").then(|| Cow::Owned(self.status.replicas.to_string()))
    }
});

api_kind!(DaemonSet, rk_api_apps::DaemonSetList, DAEMONSETS {
    defaults!(rk_api_apps::defaults::apply_defaults_daemon_set);
    validators!(
        rk_api_apps::validation::validate_daemon_set,
        rk_api_apps::validation::validate_daemon_set_update
    );
    printer_table!();
    admission_variant!(DaemonSet);
    status_kind!(reset);

    /// `daemonSetStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
    spec_eq!();

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        let mut r = StatusRules::new(&self.metadata, &old.metadata);
        r.nonneg("currentNumberScheduled", st.current_number_scheduled.into())
            .nonneg("numberMisscheduled", st.number_misscheduled.into())
            .nonneg("desiredNumberScheduled", st.desired_number_scheduled.into())
            .nonneg("numberReady", st.number_ready.into())
            .nonneg("observedGeneration", st.observed_generation)
            .nonneg("updatedNumberScheduled", st.updated_number_scheduled.into())
            .nonneg("numberAvailable", st.number_available.into())
            .nonneg("numberUnavailable", st.number_unavailable.into());
        opt_nonneg(&mut r, "collisionCount", st.collision_count);
        r.finish()
    }
});

api_kind!(StatefulSet, rk_api_apps::StatefulSetList, STATEFULSETS {
    admission_variant!(StatefulSet);
    defaults!(rk_api_apps::defaults::apply_defaults_stateful_set);
    validators!(
        rk_api_apps::validation::validate_stateful_set,
        rk_api_apps::validation::validate_stateful_set_update
    );
    printer_table!();
    status_kind!(reset);

    /// `statefulSetStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
    spec_eq!();
    apps_scale!();

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        let mut r = StatusRules::new(&self.metadata, &old.metadata);
        r.nonneg("observedGeneration", st.observed_generation)
            .nonneg("replicas", st.replicas.into())
            .nonneg("readyReplicas", st.ready_replicas.into())
            .nonneg("currentReplicas", st.current_replicas.into())
            .nonneg("updatedReplicas", st.updated_replicas.into())
            .nonneg("availableReplicas", st.available_replicas.into());
        opt_nonneg(&mut r, "collisionCount", st.collision_count);
        r.at_most("readyReplicas", st.ready_replicas, "replicas", st.replicas)
            .at_most("currentReplicas", st.current_replicas, "replicas", st.replicas)
            .at_most("updatedReplicas", st.updated_replicas, "replicas", st.replicas)
            .at_most("availableReplicas", st.available_replicas, "replicas", st.replicas)
            .at_most("availableReplicas", st.available_replicas, "readyReplicas", st.ready_replicas)
            .finish()
    }
});

api_kind!(ControllerRevision, rk_api_apps::ControllerRevisionList, CONTROLLERREVISIONS {
    printer_table!();
});

// ---------------------------------------------------------------------------
// certificates.k8s.io/v1
// ---------------------------------------------------------------------------

/// `certificates.k8s.io/v1` CSR condition types.
const CSR_APPROVED: &str = "Approved";
const CSR_DENIED: &str = "Denied";
const CSR_FAILED: &str = "Failed";
/// Every upstream `KeyUsage` value (`k8s.io/api/certificates/v1`).
const CSR_KEY_USAGES: &[&str] = &[
    "signing",
    "digital signature",
    "content commitment",
    "key encipherment",
    "key agreement",
    "data encipherment",
    "cert sign",
    "crl sign",
    "encipher only",
    "decipher only",
    "any",
    "server auth",
    "client auth",
    "code signing",
    "email protection",
    "s/mime",
    "ipsec end system",
    "ipsec tunnel",
    "ipsec user",
    "timestamping",
    "ocsp signing",
    "microsoft sgc",
    "netscape sgc",
];

fn csr_conditions_of<'a>(
    csr: &'a CertificateSigningRequest,
    type_: &'a str,
) -> impl Iterator<Item = &'a rk_api_certificates::CertificateSigningRequestCondition> + 'a {
    csr.status
        .conditions
        .iter()
        .filter(move |c| c.type_ == type_)
}

/// Upstream `preserveConditionInstances`
/// (`pkg/registry/certificates/certificates/strategy.go:188-200`): copies
/// instances of `type_` from `old` into `new` in-place when counts match;
/// leaves `new` untouched when instances were added or removed so
/// `validate_csr_update` produces the `Forbidden` field error.
fn preserve_csr_condition_instances(
    new: &mut CertificateSigningRequest,
    old: &CertificateSigningRequest,
    type_: &str,
) -> bool {
    let old_indices: Vec<usize> = old
        .status
        .conditions
        .iter()
        .enumerate()
        .filter_map(|(i, c)| (c.type_ == type_).then_some(i))
        .collect();
    let new_indices: Vec<usize> = new
        .status
        .conditions
        .iter()
        .enumerate()
        .filter_map(|(i, c)| (c.type_ == type_).then_some(i))
        .collect();
    if old_indices.len() != new_indices.len() {
        return false;
    }
    for (old_i, new_i) in old_indices.into_iter().zip(new_indices) {
        if let (Some(src), Some(dst)) = (
            old.status.conditions.get(old_i),
            new.status.conditions.get_mut(new_i),
        ) {
            dst.clone_from(src);
        }
    }
    true
}

/// Upstream `populateConditionTimestamps`
/// (`pkg/registry/certificates/certificates/strategy.go:217-239`): fills zero
/// `lastUpdateTime` with `now` and zero `lastTransitionTime` with the matching
/// `(type, status)` condition's existing `lastTransitionTime` or `now`.
fn populate_csr_condition_timestamps(
    new: &mut CertificateSigningRequest,
    old: &CertificateSigningRequest,
    now: rk_api_meta::Time,
) {
    for c in &mut new.status.conditions {
        if c.last_update_time.is_zero() {
            c.last_update_time = now;
        }
        if c.last_transition_time.is_zero() {
            let mut last_transition = now;
            for old_c in &old.status.conditions {
                if old_c.type_ == c.type_
                    && old_c.status == c.status
                    && !old_c.last_transition_time.is_zero()
                {
                    last_transition = old_c.last_transition_time;
                    break;
                }
            }
            c.last_transition_time = last_transition;
        }
    }
}

/// Upstream `validateConditions` (`pkg/apis/certificates/validation/validation.go:228-278`):
/// status checks shared by create, main update, `/status` and `/approval`.
fn validate_csr_conditions(csr: &CertificateSigningRequest) -> ErrorList {
    let mut errs = ErrorList::default();
    let path = FieldPath::new("status").child("conditions");
    let mut seen: Vec<&str> = Vec::new();
    let mut has_approved = false;
    let mut has_denied = false;
    for (i, c) in csr.status.conditions.iter().enumerate() {
        let p = path.index(i);
        if c.type_.is_empty() {
            errs.push(FieldError::required(&p.child("type"), ""));
        }
        let is_true_only = matches!(c.type_.as_str(), CSR_APPROVED | CSR_DENIED | CSR_FAILED);
        if c.status.is_empty() {
            errs.push(FieldError::required(&p.child("status"), ""));
        } else if is_true_only {
            if c.status != "True" {
                errs.push(FieldError::not_supported(
                    &p.child("status"),
                    c.status.as_str(),
                    &["True"],
                ));
            }
        } else if !matches!(c.status.as_str(), "True" | "False" | "Unknown") {
            errs.push(FieldError::not_supported(
                &p.child("status"),
                c.status.as_str(),
                &["False", "True", "Unknown"],
            ));
        }
        match c.type_.as_str() {
            CSR_APPROVED => {
                has_approved = true;
                if has_denied {
                    errs.push(FieldError::invalid(
                        &path,
                        c.type_.as_str(),
                        "Approved and Denied conditions are mutually exclusive",
                    ));
                }
            }
            CSR_DENIED => {
                has_denied = true;
                if has_approved {
                    errs.push(FieldError::invalid(
                        &path,
                        c.type_.as_str(),
                        "Approved and Denied conditions are mutually exclusive",
                    ));
                }
            }
            _ => {}
        }
        if seen.contains(&c.type_.as_str()) {
            errs.push(FieldError::duplicate(&p.child("type"), c.type_.as_str()));
        } else {
            seen.push(c.type_.as_str());
        }
    }
    errs
}

/// Upstream `ValidateCertificateSigningRequestCreate`.
fn validate_csr(csr: &CertificateSigningRequest) -> ErrorList {
    let mut errs = validate_meta::<CertificateSigningRequest>(&csr.metadata);
    let spec = FieldPath::new("spec");
    match csr.spec.request.as_deref() {
        None | Some([]) => errs.push(FieldError::required(&spec.child("request"), "")),
        Some(req) => {
            // Upstream `x509.ParseCertificateRequest` + `CheckSignature`:
            // structure AND proof of possession, for every signer.
            if let Err(e) = rk_authn::verify_pkcs10_pem(req) {
                errs.push(FieldError::invalid(
                    &spec.child("request"),
                    "",
                    format!("must be a single valid PEM-encoded CERTIFICATE REQUEST: {e}"),
                ));
            }
        }
    }
    let signer = csr.spec.signer_name.as_str();
    if signer.is_empty() {
        errs.push(FieldError::required(&spec.child("signerName"), ""));
    } else if signer
        .split_once('/')
        .is_none_or(|(domain, path)| domain.is_empty() || path.is_empty() || !domain.contains('.'))
    {
        errs.push(FieldError::invalid(
            &spec.child("signerName"),
            signer,
            "must be a fully qualified domain and path of the form 'example.com/signer-name'",
        ));
    }
    if csr.spec.usages.is_empty() {
        errs.push(FieldError::required(&spec.child("usages"), ""));
    }
    for (i, u) in csr.spec.usages.iter().enumerate() {
        if !CSR_KEY_USAGES.contains(&u.as_str()) {
            errs.push(FieldError::not_supported(
                &spec.child("usages").index(i),
                u.as_str(),
                CSR_KEY_USAGES,
            ));
        }
    }
    if let Some(secs) = csr.spec.expiration_seconds {
        if secs < 600 {
            errs.push(FieldError::invalid(
                &spec.child("expirationSeconds"),
                secs.to_string(),
                "may not specify a duration less than 600 seconds (10 minutes)",
            ));
        }
    }
    errs.append(validate_csr_conditions(csr));
    errs
}

/// Upstream `validateCertificateSigningRequestUpdate`
/// (`pkg/apis/certificates/validation/validation.go:280-336`): object metadata
/// and metadata update rules, valid conditions, non-removable `Approved` /
/// `Denied` / `Failed` conditions, subresource-gated approval & certificate
/// updates, and immutable certificate once issued.
fn validate_csr_update(
    new: &CertificateSigningRequest,
    old: &CertificateSigningRequest,
    allow_setting_approval_conditions: bool,
    allow_setting_certificate: bool,
) -> ErrorList {
    let mut errs = validate_meta::<CertificateSigningRequest>(&new.metadata);
    errs.append(validate_csr_conditions(new));
    let meta_errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let cond_path = FieldPath::new("status").child("conditions");
    for t in [CSR_APPROVED, CSR_DENIED, CSR_FAILED] {
        let old_count = csr_conditions_of(old, t).count();
        let new_count = csr_conditions_of(new, t).count();
        if new_count < old_count {
            errs.push(FieldError::forbidden(
                &cond_path,
                format!("updates may not remove a condition of type {t:?}"),
            ));
        }
    }
    if !allow_setting_approval_conditions {
        for t in [CSR_APPROVED, CSR_DENIED] {
            let old_conds: Vec<_> = csr_conditions_of(old, t).collect();
            let new_conds: Vec<_> = csr_conditions_of(new, t).collect();
            if new_conds.len() > old_conds.len() {
                errs.push(FieldError::forbidden(
                    &cond_path,
                    format!("updates may not add a condition of type {t:?}"),
                ));
            } else if new_conds.len() == old_conds.len() && old_conds != new_conds {
                errs.push(FieldError::forbidden(
                    &cond_path,
                    format!("updates may not modify a condition of type {t:?}"),
                ));
            }
        }
    }
    if new.status.certificate != old.status.certificate {
        let cert_path = FieldPath::new("status").child("certificate");
        if !allow_setting_certificate {
            errs.push(FieldError::forbidden(
                &cert_path,
                "updates may not set certificate content",
            ));
        } else if old
            .status
            .certificate
            .as_deref()
            .is_some_and(|c| !c.is_empty())
        {
            errs.push(FieldError::forbidden(
                &cert_path,
                "updates may not modify existing certificate content",
            ));
        }
    }
    errs.append(meta_errs);
    errs
}

api_kind!(CertificateSigningRequest, rk_api_certificates::CertificateSigningRequestList, CERTIFICATESIGNINGREQUESTS {
    default_table!();
    admission_variant!(CertificateSigningRequest);

    /// Upstream `csrStrategy.GetResetFields`
    /// (`pkg/registry/certificates/certificates/strategy.go:55-68`).
    const MAIN_RESET: Option<&'static [&'static [&'static str]]> =
        Some(&[&["spec"], &["status"]]);

    /// Upstream `csrStatusStrategy.GetResetFields`
    /// (`pkg/registry/certificates/certificates/strategy.go:155-168`):
    /// `spec` and `status.conditions` are reset; `metadata` stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> =
        Some(&[&["spec"], &["status", "conditions"]]);

    /// Upstream `csrApprovalStrategy.GetResetFields`
    /// (`pkg/registry/certificates/certificates/strategy.go:265-278`):
    /// `spec` and `status.certificate` are reset; `metadata` stays writable.
    const APPROVAL_RESET: Option<&'static [&'static [&'static str]]> =
        Some(&[&["spec"], &["status", "certificate"]]);

    fn validate(&self) -> ErrorList {
        validate_csr(self)
    }

    fn validate_update(&self, old: &Self) -> ErrorList {
        validate_csr_update(self, old, false, false)
    }

    /// `csrStrategy.PrepareForCreate`
    /// (`pkg/registry/certificates/certificates/strategy.go:77-101`): status is cleared.
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
    }

    /// `csrStrategy.PrepareForUpdate`
    /// (`pkg/registry/certificates/certificates/strategy.go:105-111`):
    /// main endpoint never changes `spec` or `status`.
    fn prepare_for_update(&mut self, old: &Self) {
        self.spec.clone_from(&old.spec);
        self.status.clone_from(&old.status);
    }

    /// `csrStatusStrategy.PrepareForUpdate`
    /// (`pkg/registry/certificates/certificates/strategy.go:170-184`):
    /// preserves `Approved` / `Denied` in-place and populates condition timestamps.
    fn adopt_status_at(&mut self, new: &Self, now: rk_api_meta::Time) {
        let old = self.clone();
        self.status.clone_from(&new.status);
        preserve_csr_condition_instances(self, &old, CSR_APPROVED);
        preserve_csr_condition_instances(self, &old, CSR_DENIED);
        populate_csr_condition_timestamps(self, &old, now);
    }

    /// `csrApprovalStrategy.PrepareForUpdate`
    /// (`pkg/registry/certificates/certificates/strategy.go:282-293`):
    /// updates only `status.conditions` (preserving `spec` and `status.certificate`)
    /// and populates condition timestamps.
    fn adopt_approval_at(&mut self, new: &Self, now: rk_api_meta::Time) {
        let old = self.clone();
        self.status.conditions.clone_from(&new.status.conditions);
        populate_csr_condition_timestamps(self, &old, now);
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_csr_update(self, old, false, true)
    }

    fn validate_approval_update(&self, old: &Self) -> ErrorList {
        validate_csr_update(self, old, true, false)
    }

    /// Every `/approval` write needs `approve`; a `/status` write that
    /// changes `status.certificate` **or** `status.conditions` (e.g. a
    /// signer recording `Failed=True`) needs `sign` (upstream admission
    /// plugins `CertificateApproval` / `CertificateSigning`,
    /// `plugin/pkg/admission/certificates/signing/admission.go`).
    fn signer_permission<'s>(
        &'s self,
        old: &Self,
        mode: crate::pipeline::UpdateMode,
    ) -> Option<(&'static str, &'s str)> {
        let signer = self.spec.signer_name.as_str();
        match mode {
            crate::pipeline::UpdateMode::Approval => Some(("approve", signer)),
            crate::pipeline::UpdateMode::Status
                if self.status.certificate != old.status.certificate
                    || self.status.conditions != old.status.conditions =>
            {
                Some(("sign", signer))
            }
            _ => None,
        }
    }

    fn stamp_requester(&mut self, identity: &rk_client_api::Identity) {
        let spec = &mut self.spec;
        spec.username.clone_from(&identity.username);
        spec.uid.clone_from(&identity.uid);
        spec.groups.clone_from(&identity.groups);
        spec.extra = (!identity.extra.is_empty()).then(|| {
            identity
                .extra
                .iter()
                .map(|(k, v)| (k.clone(), Some(v.clone())))
                .collect()
        });
    }

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        match label {
            "spec.signerName" => Some(Cow::Borrowed(self.spec.signer_name.as_str())),
            _ => None,
        }
    }
});

// ---------------------------------------------------------------------------
// coordination / discovery / events
// ---------------------------------------------------------------------------

api_kind!(Lease, rk_api_coordination::LeaseList, LEASES {
    validators!(
        rk_api_coordination::validation::validate_lease,
        rk_api_coordination::validation::validate_lease_update
    );
    printer_table!();
    admission_variant!(Lease);
});

api_kind!(EndpointSlice, rk_api_discovery::EndpointSliceList, ENDPOINTSLICES {
    defaults!(rk_api_discovery::defaults::apply_defaults_endpoint_slice);
    validators!(
        rk_api_discovery::validation::validate_endpoint_slice,
        rk_api_discovery::validation::validate_endpoint_slice_update
    );
    printer_table!();

    fn spec_eq(&self, old: &Self) -> bool {
        self.address_type == old.address_type
            && rk_api_core::semantic_eq(&self.endpoints, &old.endpoints)
            && rk_api_core::semantic_eq(&self.ports, &old.ports)
    }
});

/// Equivalent top-level field names between `events.k8s.io/v1` and `core/v1`.
const EVENT_MANAGED_FIELD_PAIRS: &[(&str, &str)] = &[
    ("note", "message"),
    ("regarding", "involvedObject"),
    ("deprecatedSource", "source"),
    ("deprecatedFirstTimestamp", "firstTimestamp"),
    ("deprecatedLastTimestamp", "lastTimestamp"),
    ("deprecatedCount", "count"),
    ("reportingController", "reportingComponent"),
];

fn translate_event_field_name(name: &str, to_core: bool) -> Option<&'static str> {
    EVENT_MANAGED_FIELD_PAIRS.iter().find_map(|&(ev1, core)| {
        if to_core && name == ev1 {
            Some(core)
        } else if !to_core && name == core {
            Some(ev1)
        } else {
            None
        }
    })
}

/// Unions two `FieldsV1` trees with SMD set semantics
/// ([`rk_ssa::smd::FieldSet::union`]): a parent owned as a member (`{}`) and
/// a child of it (`{"f:a":{}}`) merge to the canonical `{".":{},"f:a":{}}`,
/// never dropping the parent ownership. `None` when either side is malformed.
fn union_fields_v1(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let a = rk_ssa::smd::FieldSet::from_fields_v1(a).ok()?;
    let b = rk_ssa::smd::FieldSet::from_fields_v1(b).ok()?;
    Some(a.union(&b).to_fields_v1())
}

/// Renames the top-level Event fields of one `FieldsV1` tree between the two
/// schemas. Two source fields mapping onto one target (e.g. both `f:note`
/// and `f:message`) are unioned with SMD set semantics. `None` when the tree
/// is malformed or nothing needed renaming (the raw bytes are kept as-is).
fn translate_fields_v1(raw: &[u8], to_core: bool) -> Option<Vec<u8>> {
    use rk_ssa::smd::{FieldSet, PathElement};
    let set = FieldSet::from_fields_v1(raw).ok()?;
    let mut renamed = false;
    let mut out = FieldSet::new();
    for path in set.paths() {
        let mut elems = path.0;
        if let Some(PathElement::Field(name)) = elems.first_mut() {
            if let Some(mapped) = translate_event_field_name(name, to_core) {
                mapped.clone_into(name);
                renamed = true;
            }
        }
        out.insert(&elems);
    }
    renamed.then(|| out.to_fields_v1())
}

/// Manager identity of one `managedFields` entry, matching `rk-ssa`:
/// `(manager, operation, api_version, subresource)` with `api_version`
/// ignored for `Apply`.
type ManagerIdentity = (String, String, String, String);

fn manager_identity(e: &rk_api_meta::ManagedFieldsEntry) -> ManagerIdentity {
    let api_version = if e.operation == "Apply" {
        String::new()
    } else {
        e.api_version.clone()
    };
    (
        e.manager.clone(),
        e.operation.clone(),
        api_version,
        e.subresource.clone(),
    )
}

/// Translates `metadata.managedFields` entries between `events.k8s.io/v1` and
/// `core/v1` schemas so SSA conflict detection and ownership transfer see the
/// exact same field paths across both cohabiting versions.
///
/// Whenever translation causes two entries to share the same manager identity
/// ([`manager_identity`]), their `fields_v1` sets are unioned with SMD set
/// semantics ([`union_fields_v1`]) into the first entry's slot, keeping the
/// latest `time`. Deduplication is one `O(1)` hash lookup per entry
/// (`O(M)` overall) and preserves the original output order.
fn translate_event_managed_fields(
    entries: &mut Vec<rk_api_meta::ManagedFieldsEntry>,
    to_core: bool,
) {
    let (from_ver, to_ver) = if to_core {
        ("events.k8s.io/v1", "v1")
    } else {
        ("v1", "events.k8s.io/v1")
    };
    for entry in entries.iter_mut() {
        if entry.api_version != from_ver {
            continue;
        }
        entry.api_version = to_ver.to_owned();
        if let Some(fv1) = entry.fields_v1.as_mut().filter(|f| !f.is_zero()) {
            if let Some(translated) = translate_fields_v1(fv1.raw(), to_core) {
                *fv1 = rk_api_meta::FieldsV1::new(translated);
            }
        }
    }
    if entries.len() < 2 {
        return;
    }
    let mut index: std::collections::HashMap<ManagerIdentity, usize> =
        std::collections::HashMap::with_capacity(entries.len());
    let mut merged: Vec<rk_api_meta::ManagedFieldsEntry> = Vec::with_capacity(entries.len());
    for entry in core::mem::take(entries) {
        let slot = match index.entry(manager_identity(&entry)) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(merged.len());
                merged.push(entry);
                continue;
            }
            std::collections::hash_map::Entry::Occupied(o) => *o.get(),
        };
        let Some(existing) = merged.get_mut(slot) else {
            continue;
        };
        existing.time = match (existing.time, entry.time) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if existing.fields_type.is_empty() && !entry.fields_type.is_empty() {
            existing.fields_type = entry.fields_type;
        }
        if entry.operation == "Apply" && entry.api_version == to_ver {
            existing.api_version = entry.api_version;
        }
        match (
            existing.fields_v1.as_ref().filter(|f| !f.is_zero()),
            entry.fields_v1.as_ref().filter(|f| !f.is_zero()),
        ) {
            (Some(a), Some(b)) => {
                if let Some(unioned) = union_fields_v1(a.raw(), b.raw()) {
                    existing.fields_v1 = Some(rk_api_meta::FieldsV1::new(unioned));
                }
            }
            (None, Some(_)) => {
                existing.fields_v1 = entry.fields_v1;
            }
            _ => {}
        }
    }
    *entries = merged;
}

/// Converts `events.k8s.io/v1` `Event` into the storage version (`core/v1` `Event`).
fn event_v1_to_core(v1: &EventV1) -> Event {
    let mut metadata = v1.metadata.clone();
    translate_event_managed_fields(&mut metadata.managed_fields, true);
    Event {
        type_meta: TypeMeta::new("v1", "Event"),
        metadata,
        involved_object: v1.regarding.clone(),
        reason: v1.reason.clone(),
        message: v1.note.clone(),
        source: v1.deprecated_source.clone(),
        first_timestamp: v1.deprecated_first_timestamp,
        last_timestamp: v1.deprecated_last_timestamp,
        count: v1.deprecated_count,
        type_: v1.type_.clone(),
        event_time: v1.event_time,
        series: v1.series.as_deref().map(|s| {
            Box::new(rk_api_core::EventSeries {
                count: s.count,
                last_observed_time: s.last_observed_time,
            })
        }),
        action: v1.action.clone(),
        related: v1.related.clone(),
        reporting_component: v1.reporting_controller.clone(),
        reporting_instance: v1.reporting_instance.clone(),
    }
}

/// Converts the storage version (`core/v1` `Event`) into `events.k8s.io/v1` `Event`.
fn core_to_event_v1(mut core: Event) -> EventV1 {
    translate_event_managed_fields(&mut core.metadata.managed_fields, false);
    EventV1 {
        type_meta: TypeMeta::new("events.k8s.io/v1", "Event"),
        metadata: core.metadata,
        event_time: core.event_time,
        series: core.series.map(|s| {
            Box::new(rk_api_events::EventSeries {
                count: s.count,
                last_observed_time: s.last_observed_time,
            })
        }),
        reporting_controller: core.reporting_component,
        reporting_instance: core.reporting_instance,
        action: core.action,
        reason: core.reason,
        regarding: core.involved_object,
        related: core.related,
        note: core.message,
        type_: core.type_,
        deprecated_source: core.source,
        deprecated_first_timestamp: core.first_timestamp,
        deprecated_last_timestamp: core.last_timestamp,
        deprecated_count: core.count,
    }
}

api_kind!(EventV1, rk_api_events::EventList, EVENTS_V1 {
    validators!(
        rk_api_events::validation::validate_event,
        rk_api_events::validation::validate_event_update
    );

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        let reg = &self.regarding;
        Some(Cow::Borrowed(match label {
            "regarding.kind" => reg.kind.as_str(),
            "regarding.namespace" => reg.namespace.as_str(),
            "regarding.name" => reg.name.as_str(),
            "regarding.uid" => reg.uid.as_str(),
            "regarding.apiVersion" => reg.api_version.as_str(),
            "regarding.resourceVersion" => reg.resource_version.as_str(),
            "regarding.fieldPath" => reg.field_path.as_str(),
            "reason" => self.reason.as_str(),
            "reportingController" => self.reporting_controller.as_str(),
            "type" => self.type_.as_str(),
            _ => return None,
        }))
    }

    fn encode_for_storage(&mut self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let core = event_v1_to_core(self);
        rk_wire::encode_protobuf(&core, out)
    }

    const SUPPORTS_ALTERNATE_JSON: bool = true;

    fn decode_alternate_json(
        api_version: &str,
        kind: &str,
        raw: &[u8],
        opts: &rk_wire::DecodeOptions,
        warnings: &mut Vec<String>,
    ) -> Option<Result<Self, WireError>> {
        if api_version == "v1" && (kind.is_empty() || kind == "Event") {
            Some(rk_wire::decode_json::<Event>(raw, opts, warnings).map(core_to_event_v1))
        } else {
            None
        }
    }

    fn decode_from_storage(
        raw: &[u8],
        opts: &rk_wire::DecodeOptions,
    ) -> Result<Self, WireError> {
        match rk_wire::decode_protobuf::<Event>(raw, opts) {
            Ok(core) => Ok(core_to_event_v1(core)),
            Err(primary_err) => rk_wire::decode_protobuf::<Self>(raw, opts)
                .map(|mut v1| {
                    translate_event_managed_fields(&mut v1.metadata.managed_fields, false);
                    v1
                })
                .map_err(|_fallback_err| primary_err),
        }
    }
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::event_v1(items, list, opts)
    }
});

// ---------------------------------------------------------------------------
// rbac.authorization.k8s.io/v1
// ---------------------------------------------------------------------------

api_kind!(Role, rk_api_rbac::RoleList, ROLES {
    validators!(
        rk_api_rbac::validation::validate_role,
        rk_api_rbac::validation::validate_role_update
    );
    default_table!();

    fn rbac(&self) -> Option<RbacObject<'_>> {
        Some(RbacObject::Role(self))
    }
});

api_kind!(RoleBinding, rk_api_rbac::RoleBindingList, ROLEBINDINGS {
    defaults!(rk_api_rbac::defaults::apply_defaults_role_binding);
    validators!(
        rk_api_rbac::validation::validate_role_binding,
        rk_api_rbac::validation::validate_role_binding_update
    );
    printer_table!();

    fn rbac(&self) -> Option<RbacObject<'_>> {
        Some(RbacObject::RoleBinding(self))
    }
});

api_kind!(ClusterRole, rk_api_rbac::ClusterRoleList, CLUSTERROLES {
    validators!(
        rk_api_rbac::validation::validate_cluster_role,
        rk_api_rbac::validation::validate_cluster_role_update
    );
    printer_table!();

    fn rbac(&self) -> Option<RbacObject<'_>> {
        Some(RbacObject::ClusterRole(self))
    }
});

api_kind!(ClusterRoleBinding, rk_api_rbac::ClusterRoleBindingList, CLUSTERROLEBINDINGS {
    defaults!(rk_api_rbac::defaults::apply_defaults_cluster_role_binding);
    validators!(
        rk_api_rbac::validation::validate_cluster_role_binding,
        rk_api_rbac::validation::validate_cluster_role_binding_update
    );
    printer_table!();

    fn rbac(&self) -> Option<RbacObject<'_>> {
        Some(RbacObject::ClusterRoleBinding(self))
    }
});

// ---------------------------------------------------------------------------
// networking.k8s.io/v1
// ---------------------------------------------------------------------------

api_kind!(Ingress, rk_api_networking::IngressList, INGRESSES {
    admission_variant!(Ingress);
    validators!(
        rk_api_networking::validation::validate_ingress_create,
        rk_api_networking::validation::validate_ingress_update
    );
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::ingress(items, list, opts)
    }
    status_kind!(reset);

    /// `ingressStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
    spec_eq!();

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_networking::validation::validate_ingress_status_update(self, old)
    }

    /// `ingressStrategy.WarningsOnCreate`
    /// (`pkg/registry/networking/ingress/strategy.go:103-111`): warn when the
    /// deprecated `kubernetes.io/ingress.class` annotation is set without
    /// `spec.ingressClassName`.
    fn warnings_on_create(&self) -> Vec<String> {
        let ann = rk_api_networking::validation::ANNOTATION_INGRESS_CLASS;
        let has_ann = self
            .metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key(ann));
        if has_ann && self.spec.ingress_class_name.is_none() {
            vec![format!(
                "annotation {ann:?} is deprecated, please use 'spec.ingressClassName' instead"
            )]
        } else {
            Vec::new()
        }
    }
});

api_kind!(NetworkPolicy, rk_api_networking::NetworkPolicyList, NETWORKPOLICIES {
    defaults!(rk_api_networking::defaults::apply_defaults_network_policy);
    validators!(
        rk_api_networking::validation::validate_network_policy,
        rk_api_networking::validation::validate_network_policy_update
    );
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::network_policy(items, list, opts)
    }
    fn spec_eq(&self, old: &Self) -> bool {
        // Upstream `networkPolicyStrategy.PrepareForUpdate` uses
        // `reflect.DeepEqual` (`pkg/registry/networking/networkpolicy/strategy.go:61`),
        // which distinguishes nil vs empty map (`matchLabels: None` vs `Some({})`).
        self.spec == old.spec
    }
});

api_kind!(IngressClass, rk_api_networking::IngressClassList, INGRESSCLASSES {
    defaults!(rk_api_networking::defaults::apply_defaults_ingress_class);
    validators!(
        rk_api_networking::validation::validate_ingress_class,
        rk_api_networking::validation::validate_ingress_class_update
    );
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::ingress_class(items, list, opts)
    }
    spec_eq!();
});

api_kind!(IPAddress, rk_api_networking::IPAddressList, IPADDRESSES {
    const NOOP_NAME_GENERATOR: bool = true;
    validators!(
        rk_api_networking::validation::validate_ip_address,
        rk_api_networking::validation::validate_ip_address_update
    );
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::ip_address(items, list, opts)
    }
});

api_kind!(ServiceCIDR, rk_api_networking::ServiceCIDRList, SERVICECIDRS {
    validators!(
        rk_api_networking::validation::validate_service_cidr,
        rk_api_networking::validation::validate_service_cidr_update
    );
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::service_cidr(items, list, opts)
    }
    status_kind!(reset);

    /// `serviceCIDRStatusStrategy.GetResetFields` + `PrepareForUpdate`
    /// (`pkg/registry/networking/servicecidr/strategy.go:136-157`,
    /// `apimachinery/pkg/apis/meta/v1/helpers.go:265`): `spec` and the
    /// `ResetObjectMetaForStatus` metadata fields are restored from `old`
    /// (so submitted fields outside that list, such as `metadata.generateName`,
    /// survive).
    ///
    /// Also notes `ServiceCIDRStatusFieldWiping`
    /// (`pkg/registry/networking/servicecidr/strategy.go:71-86`,
    /// `pkg/features/kube_features.go:2160-2163`, default `true` since v1.36):
    /// fixed at its v1.37.3 default (`status_kind!(reset)`); RustKube exposes
    /// no feature-gate flag to disable it.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> =
        Some(&[&["spec"], &["metadata"]]);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_networking::validation::validate_service_cidr_status_update(self, old)
    }
});

// ---------------------------------------------------------------------------
// policy/v1 + autoscaling/v1
// ---------------------------------------------------------------------------

api_kind!(PodDisruptionBudget, rk_api_policy::PodDisruptionBudgetList, PODDISRUPTIONBUDGETS {
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::pod_disruption_budget(items, list, opts)
    }
    status_kind!(reset);

    /// `podDisruptionBudgetStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
    spec_eq!();

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        StatusRules::new(&self.metadata, &old.metadata)
            .nonneg("disruptionsAllowed", st.disruptions_allowed.into())
            .nonneg("currentHealthy", st.current_healthy.into())
            .nonneg("desiredHealthy", st.desired_healthy.into())
            .nonneg("expectedPods", st.expected_pods.into())
            .nonneg("observedGeneration", st.observed_generation)
            .finish()
    }
});

api_kind!(HorizontalPodAutoscaler, rk_api_autoscaling::HorizontalPodAutoscalerList, HORIZONTALPODAUTOSCALERS {
    defaults!(rk_api_autoscaling::defaults::apply_defaults_horizontal_pod_autoscaler);
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::horizontal_pod_autoscaler(items, list, opts)
    }
    status_kind!(reset);

    /// `autoscalerStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
});

// ---------------------------------------------------------------------------
// scheduling.k8s.io/v1
// ---------------------------------------------------------------------------

fn priority_class_admission(pc: &PriorityClass) -> rk_admission::PriorityClass {
    rk_admission::PriorityClass {
        metadata: pc.metadata.clone(),
        value: pc.value,
        global_default: pc.global_default,
        preemption_policy: pc.preemption_policy.clone(),
    }
}

api_kind!(PriorityClass, rk_api_scheduling::PriorityClassList, PRIORITYCLASSES {
    defaults!(rk_api_scheduling::defaults::apply_defaults_priority_class);
    validators!(
        rk_api_scheduling::validation::validate_priority_class,
        rk_api_scheduling::validation::validate_priority_class_update
    );
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::priority_class(items, list, opts)
    }

    fn to_admission(&self) -> AdmissionObject {
        AdmissionObject::priority_class(priority_class_admission(self))
    }

    fn adopt_admission(&mut self, obj: AdmissionObject) {
        match obj {
            AdmissionObject::PriorityClass(pc) => {
                let pc = *pc;
                self.metadata = pc.metadata;
                self.value = pc.value;
                self.global_default = pc.global_default;
                self.preemption_policy = pc.preemption_policy;
            }
            other => self.metadata = other.metadata().clone(),
        }
    }

    /// `priorityclass` REST `Delete`: system classes are undeletable.
    fn delete_forbidden(&self) -> Option<String> {
        rk_api_scheduling::validation::SYSTEM_PRIORITY_CLASSES
            .iter()
            .any(|(n, _)| *n == self.metadata.name)
            .then(|| "this is a system priority class and cannot be deleted".to_owned())
    }
});

// ---------------------------------------------------------------------------
// batch/v1
// ---------------------------------------------------------------------------

api_kind!(Job, rk_api_batch::JobList, JOBS {
    defaults!(rk_api_batch::defaults::apply_defaults_job);
    validators!(
        rk_api_batch::validation::validate_job,
        rk_api_batch::validation::validate_job_update
    );

    /// `jobStrategy.PrepareForUpdate` uses `apiequality.Semantic.DeepEqual`
    /// to decide whether `metadata.generation` bumps.
    fn spec_eq(&self, old: &Self) -> bool {
        rk_api_meta::semantic::semantic_eq(&self.spec, &old.spec)
    }

    fn warnings_on_create(&self) -> Vec<String> {
        rk_api_batch::warnings::warnings_on_create_job(self)
    }

    fn warnings_on_update(&self, old: &Self) -> Vec<String> {
        rk_api_batch::warnings::warnings_on_update_job(self, old)
    }

    /// `jobStatusStrategy`: only `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    /// `jobStrategy.DefaultGarbageCollectionPolicy`: `batch/v1` orphans.
    const ORPHAN_DEPENDENTS_BY_DEFAULT: bool = true;

    /// `jobStrategy.PrepareForCreate`: the status is reset and disabled
    /// fields are dropped (the selector is generated by
    /// [`Self::prepare_named`], once `uid` and name exist).
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
        rk_api_batch::validation::drop_disabled_fields(&mut self.spec, None);
    }

    /// `generateSelectorIfNeeded`. A `generateName` collision renames the
    /// object: the `job-name` labels generated for the lost name are
    /// regenerated for the new one (labels the client set are kept).
    fn prepare_named(&mut self, renamed_from: Option<&str>) {
        use rk_api_batch::validation::{JOB_NAME_LABEL, LEGACY_JOB_NAME_LABEL};
        if let (Some(lost), Some(labels)) = (renamed_from, self.spec.template.metadata.labels.as_mut())
        {
            if self.spec.manual_selector != Some(true) {
                for key in [LEGACY_JOB_NAME_LABEL, JOB_NAME_LABEL] {
                    if labels.get(key).is_some_and(|v| v == lost) {
                        labels.remove(key);
                    }
                }
            }
        }
        rk_api_batch::validation::generate_selector_if_needed(self);
    }

    /// `jobStrategy.PrepareForUpdate`: the status is kept from the stored
    /// object and disabled fields are dropped unless already in use.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        rk_api_batch::validation::drop_disabled_fields(&mut self.spec, Some(&old.spec));
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_batch::validation::validate_job_status_update(self, old)
    }

    /// `JobToSelectableFields`.
    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        (label == "status.successful").then(|| Cow::Owned(self.status.succeeded.to_string()))
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::job(items, list, opts)
    }
});

// ---------------------------------------------------------------------------
// storage.k8s.io/v1
// ---------------------------------------------------------------------------

api_kind!(StorageClass, rk_api_storage::StorageClassList, STORAGECLASSES {
    defaults!(rk_api_storage::defaults::apply_defaults_storage_class);
    validators!(
        rk_api_storage::validation::validate_storage_class,
        rk_api_storage::validation::validate_storage_class_update
    );

    fn warnings_on_create(&self) -> Vec<String> {
        rk_api_storage::warnings::warnings_for_storage_class(self)
    }

    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        rk_api_storage::warnings::warnings_for_storage_class(self)
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::storage_class(items, list, opts)
    }
});

api_kind!(CSIDriver, rk_api_storage::CSIDriverList, CSIDRIVERS {
    defaults!(rk_api_storage::defaults::apply_defaults_csi_driver);
    validators!(
        rk_api_storage::validation::validate_csi_driver,
        rk_api_storage::validation::validate_csi_driver_update
    );

    /// `csiDriverStrategy.PrepareForUpdate`: a spec change bumps
    /// `metadata.generation` (which create leaves unset, like upstream).
    fn prepare_for_update(&mut self, old: &Self) {
        if !rk_api_meta::semantic::semantic_eq(&self.spec, &old.spec) {
            self.metadata.generation = old.metadata.generation + 1;
        }
    }

    fn warnings_on_create(&self) -> Vec<String> {
        rk_api_storage::warnings::warnings_on_create_csi_driver(self)
    }

    fn warnings_on_update(&self, old: &Self) -> Vec<String> {
        rk_api_storage::warnings::warnings_on_update_csi_driver(self, old)
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::csi_driver(items, list, opts)
    }
});

api_kind!(CSINode, rk_api_storage::CSINodeList, CSINODES {
    validators!(
        rk_api_storage::validation::validate_csi_node,
        rk_api_storage::validation::validate_csi_node_update
    );

    /// `csiNodeStrategy.PrepareForCreate`: the status is reset.
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
    }

    /// `csiNodeStrategy.PrepareForUpdate`: the status is kept.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
    }

    /// `csiNodeStatusStrategy.PrepareForUpdate`: metadata and `spec` are
    /// kept; `status.storageHealth` is dropped unless already in use
    /// (`CSIVolumeHealth` is off by default).
    fn adopt_status(&mut self, new: &Self) {
        let in_use = !self.status.storage_health.is_empty();
        self.status.clone_from(&new.status);
        if !in_use {
            self.status.storage_health.clear();
        }
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_storage::validation::validate_csi_node_status_update(self, old)
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::csi_node(items, list, opts)
    }
});

api_kind!(
    CSIStorageCapacity,
    rk_api_storage::CSIStorageCapacityList,
    CSISTORAGECAPACITIES {
    validators!(
        rk_api_storage::validation::validate_csi_storage_capacity,
        rk_api_storage::validation::validate_csi_storage_capacity_update
    );

    fn warnings_on_create(&self) -> Vec<String> {
        rk_api_storage::warnings::warnings_for_csi_storage_capacity(self)
    }

    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        rk_api_storage::warnings::warnings_for_csi_storage_capacity(self)
    }

    default_table!();
});

api_kind!(
    VolumeAttachment,
    rk_api_storage::VolumeAttachmentList,
    VOLUMEATTACHMENTS {
    defaults!(rk_api_storage::defaults::apply_defaults_volume_attachment);
    validators!(
        rk_api_storage::validation::validate_volume_attachment,
        rk_api_storage::validation::validate_volume_attachment_update
    );

    // `volumeAttachmentStrategy`: the status is reset on create, kept on
    // main updates; `/status` keeps metadata and `spec`.
    status_kind!(reset);

    /// `volumeAttachmentStatusStrategy.ValidateUpdate`.
    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_storage::validation::validate_volume_attachment_update(self, old)
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::volume_attachment(items, list, opts)
    }
});

api_kind!(
    VolumeAttributesClass,
    rk_api_storage::VolumeAttributesClassList,
    VOLUMEATTRIBUTESCLASSES {
    validators!(
        rk_api_storage::validation::validate_volume_attributes_class,
        rk_api_storage::validation::validate_volume_attributes_class_update
    );

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::volume_attributes_class(items, list, opts)
    }
});

// ---------------------------------------------------------------------------
// node.k8s.io/v1
// ---------------------------------------------------------------------------

api_kind!(RuntimeClass, rk_api_node::RuntimeClassList, RUNTIMECLASSES {
    validators!(
        rk_api_node::validation::validate_runtime_class,
        rk_api_node::validation::validate_runtime_class_update
    );

    fn warnings_on_create(&self) -> Vec<String> {
        rk_api_node::warnings::warnings_for_runtime_class(self)
    }

    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        rk_api_node::warnings::warnings_for_runtime_class(self)
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::runtime_class(items, list, opts)
    }
});

// ---------------------------------------------------------------------------
// apiextensions.k8s.io/v1 + apiregistration.k8s.io/v1 (opt-in)
// ---------------------------------------------------------------------------

api_kind!(
    CustomResourceDefinition,
    rk_api_apiextensions::CustomResourceDefinitionList,
    CUSTOMRESOURCEDEFINITIONS {
    defaults!(rk_crd::validation::set_defaults);
    validators!(
        rk_crd::validation::validate_crd,
        rk_crd::validation::validate_crd_update
    );
    spec_eq!();
    default_table!();

    /// Strategy `PrepareForCreate`: status reset, `storedVersions =
    /// [storage version]`.
    fn prepare_for_create(&mut self) {
        rk_crd::validation::prepare_for_create(self);
    }

    /// Strategy `PrepareForUpdate`: status kept; a new storage version is
    /// recorded in `status.storedVersions`.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        if let Some(sv) = rk_crd::validation::storage_version(self).map(str::to_owned) {
            let stored = self.status.stored_versions.get_or_insert_with(Vec::new);
            if !stored.contains(&sv) {
                stored.push(sv);
            }
        }
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_crd::validation::validate_crd_status_update(self, old)
    }

    /// CRD REST `Delete`: the first DELETE only marks the CRD for deletion
    /// (`deletionTimestamp`, the cleanup finalizer, `Terminating=True`); the
    /// finalization controller deletes the instances and then the CRD.
    fn lifecycle_delete(&self) -> LifecycleDelete {
        if self.metadata.deletion_timestamp.is_none() {
            LifecycleDelete::StartTerminating
        } else {
            LifecycleDelete::Generic
        }
    }

    fn start_terminating(&mut self, now: rk_api_meta::Time) {
        self.metadata.deletion_timestamp = Some(now);
        self.metadata.deletion_grace_period_seconds = Some(0);
        if !self
            .metadata
            .finalizers
            .iter()
            .any(|f| f == rk_crd::CLEANUP_FINALIZER)
        {
            self.metadata
                .finalizers
                .push(rk_crd::CLEANUP_FINALIZER.to_owned());
        }
        rk_crd::set_condition(
            self,
            rk_crd::condition::TERMINATING,
            "True",
            "InstanceDeletionPending",
            "CustomResourceDefinition marked for deletion; CustomResource deletion will begin soon",
            now,
        );
    }
});

api_kind!(APIService, rk_api_apiregistration::APIServiceList, APISERVICES {
    defaults!(crate::aggregation::validation::set_defaults);
    validators!(
        crate::aggregation::validation::validate_api_service,
        crate::aggregation::validation::validate_api_service_update
    );
    spec_eq!();
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::api_service(items, list, opts)
    }
    status_kind!();

    /// `apiServerStrategy.PrepareForCreate`: the status is reset, and a
    /// local `APIService` (`spec.service: null`) is immediately
    /// `Available=True` / `Local`.
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
    }

    fn stamp_create_time(&mut self, now: rk_api_meta::Time) {
        crate::aggregation::validation::mark_local_available(self, now);
    }

    /// `apiServerStatusStrategy.PrepareForUpdate`: `spec`, labels,
    /// annotations, finalizers and owner references are kept from the
    /// stored object.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[
        &["spec"],
        &["metadata", "labels"],
        &["metadata", "annotations"],
        &["metadata", "finalizers"],
        &["metadata", "ownerReferences"],
    ]);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        crate::aggregation::validation::validate_api_service_status_update(self, old)
    }
});

/// Labels of `meta` as a lookup closure for selector matching.
pub fn label_lookup<'a>(meta: &'a ObjectMeta) -> impl Fn(&str) -> Option<&'a str> + 'a {
    let labels: Option<&'a BTreeMap<String, String>> = meta.labels.as_ref();
    move |k| labels.and_then(|m| m.get(k)).map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_qos_classes() {
        let mut spec = rk_api_core::PodSpec {
            containers: Some(vec![rk_api_core::Container::default()]),
            ..Default::default()
        };
        assert_eq!(pod_qos(&spec), "BestEffort");
        let q = Quantity::parse("100m").unwrap();
        let mut m = BTreeMap::new();
        m.insert("cpu".to_owned(), q.clone());
        m.insert("memory".to_owned(), Quantity::parse("64Mi").unwrap());
        if let Some(c) = spec.containers.as_mut().and_then(|c| c.first_mut()) {
            c.resources.limits = Some(m.clone());
        }
        assert_eq!(pod_qos(&spec), "Guaranteed");
        m.remove("memory");
        if let Some(c) = spec.containers.as_mut().and_then(|c| c.first_mut()) {
            c.resources.limits = Some(m);
        }
        assert_eq!(pod_qos(&spec), "Burstable");
    }

    #[test]
    fn pod_graceful_period() {
        let mut p = Pod::default();
        p.spec.termination_grace_period_seconds = Some(30);
        assert_eq!(p.graceful_delete_seconds(None), Some(0), "unscheduled");
        p.spec.node_name = "n".into();
        assert_eq!(p.graceful_delete_seconds(None), Some(30));
        assert_eq!(p.graceful_delete_seconds(Some(-5)), Some(1));
        p.status.phase = "Succeeded".into();
        assert_eq!(p.graceful_delete_seconds(Some(10)), Some(0));
        assert_eq!(ConfigMap::default().graceful_delete_seconds(None), None);
    }

    #[test]
    fn field_values() {
        let mut p = Pod::default();
        p.metadata.name = "a".into();
        p.spec.node_name = "n1".into();
        assert_eq!(field_value(&p, "metadata.name").as_deref(), Some("a"));
        assert_eq!(field_value(&p, "spec.nodeName").as_deref(), Some("n1"));
        assert_eq!(
            field_value(&p, "spec.hostNetwork").as_deref(),
            Some("false")
        );
        assert!(field_value(&p, "spec.nope").is_none());
    }

    fn mf_entry(
        manager: &str,
        operation: &str,
        api_version: &str,
        secs: i64,
        fields: &str,
    ) -> rk_api_meta::ManagedFieldsEntry {
        rk_api_meta::ManagedFieldsEntry {
            manager: manager.to_owned(),
            operation: operation.to_owned(),
            api_version: api_version.to_owned(),
            time: Some(rk_api_meta::Time::from_unix_seconds(secs)),
            fields_type: "FieldsV1".to_owned(),
            fields_v1: Some(rk_api_meta::FieldsV1::new(fields.as_bytes().to_vec())),
            subresource: String::new(),
        }
    }

    fn fields_json(e: &rk_api_meta::ManagedFieldsEntry) -> serde_json::Value {
        let raw = e
            .fields_v1
            .as_ref()
            .map(|f| f.raw().to_vec())
            .unwrap_or_default();
        serde_json::from_slice(&raw).unwrap_or_default()
    }

    /// R3 P1-1: a parent owned as a member (`f:labels: {}`) unioned with a
    /// child of it (`f:labels: {"f:a": {}}`) keeps the parent ownership.
    #[test]
    fn event_managed_fields_union_keeps_parent_and_child_ownership() {
        for (first, second) in [("events.k8s.io/v1", "v1"), ("v1", "events.k8s.io/v1")] {
            let parent = r#"{"f:metadata":{"f:labels":{}},"f:note":{}}"#;
            let child = r#"{"f:metadata":{"f:labels":{"f:a":{}}},"f:reason":{}}"#;
            let fields = |v: &str, f: &str| {
                if v == "v1" {
                    f.replace("f:note", "f:message")
                } else {
                    f.to_owned()
                }
            };
            let mut entries = vec![
                mf_entry("mgr", "Update", first, 10, &fields(first, parent)),
                mf_entry("mgr", "Update", second, 20, &fields(second, child)),
            ];
            translate_event_managed_fields(&mut entries, true);
            assert_eq!(entries.len(), 1, "{entries:?}");
            let got = entries.first().map(fields_json).unwrap_or_default();
            assert_eq!(
                got,
                serde_json::json!({
                    "f:message": {},
                    "f:metadata": {"f:labels": {".": {}, "f:a": {}}},
                    "f:reason": {}
                }),
                "{first} + {second}"
            );
            assert_eq!(
                entries.first().and_then(|e| e.time),
                Some(rk_api_meta::Time::from_unix_seconds(20))
            );
            // Round-trip back to events.k8s.io/v1 keeps the same set.
            translate_event_managed_fields(&mut entries, false);
            let back = entries.first().map(fields_json).unwrap_or_default();
            assert_eq!(
                back,
                serde_json::json!({
                    "f:note": {},
                    "f:metadata": {"f:labels": {".": {}, "f:a": {}}},
                    "f:reason": {}
                })
            );
        }

        // Two source fields renamed onto one target inside ONE entry
        // (`f:regarding` owned whole, `f:involvedObject.name` owned) union too.
        let mut one = vec![mf_entry(
            "mgr",
            "Update",
            "events.k8s.io/v1",
            1,
            r#"{"f:involvedObject":{"f:name":{}},"f:regarding":{}}"#,
        )];
        translate_event_managed_fields(&mut one, true);
        assert_eq!(
            one.first().map(fields_json).unwrap_or_default(),
            serde_json::json!({"f:involvedObject": {".": {}, "f:name": {}}})
        );
    }

    /// R3 P1-6: deduplication is one hash lookup per entry and keeps the
    /// first-seen output order across many distinct managers.
    #[test]
    fn event_managed_fields_dedup_is_linear_and_order_preserving() {
        const MANAGERS: usize = 2_000;
        let mut entries = Vec::with_capacity(MANAGERS * 2);
        for i in 0..MANAGERS {
            entries.push(mf_entry(
                &format!("mgr-{i:05}"),
                "Update",
                "v1",
                1,
                r#"{"f:reason":{}}"#,
            ));
        }
        // Every manager also has an events.k8s.io/v1 twin that collides
        // after translation, interleaved in reverse order.
        for i in (0..MANAGERS).rev() {
            entries.push(mf_entry(
                &format!("mgr-{i:05}"),
                "Update",
                "events.k8s.io/v1",
                2,
                r#"{"f:note":{}}"#,
            ));
        }
        // An Apply entry merges regardless of apiVersion.
        entries.push(mf_entry("mgr-00007", "Apply", "v1", 3, r#"{"f:type":{}}"#));
        entries.push(mf_entry(
            "mgr-00007",
            "Apply",
            "events.k8s.io/v1",
            4,
            r#"{"f:action":{}}"#,
        ));

        let started = std::time::Instant::now();
        translate_event_managed_fields(&mut entries, true);
        let elapsed = started.elapsed();

        assert_eq!(entries.len(), MANAGERS + 1);
        for (i, e) in entries.iter().take(MANAGERS).enumerate() {
            assert_eq!(e.manager, format!("mgr-{i:05}"), "order at {i}");
            assert_eq!(e.operation, "Update");
            assert_eq!(e.api_version, "v1");
            assert_eq!(e.time, Some(rk_api_meta::Time::from_unix_seconds(2)));
            assert_eq!(
                fields_json(e),
                serde_json::json!({"f:message": {}, "f:reason": {}})
            );
        }
        let apply = entries.last().map(fields_json).unwrap_or_default();
        assert_eq!(apply, serde_json::json!({"f:action": {}, "f:type": {}}));
        // A quadratic scan over 4k entries is ~8M identity comparisons
        // (plus re-encodes); the linear pass is a few milliseconds even in
        // debug builds. Generous bound to stay deterministic on loaded CI.
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "dedup took {elapsed:?}"
        );
    }
}
