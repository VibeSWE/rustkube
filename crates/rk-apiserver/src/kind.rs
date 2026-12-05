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
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rk_admission::AdmissionObject;
use rk_api_meta::schema::Message;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, invalid_each, is_dns1123_subdomain,
    is_qualified_name, is_valid_label_value, name_is_dns_subdomain, validate_annotations,
    validate_dns1123_label, validate_dns1123_subdomain, validate_label_name, validate_labels,
    validate_object_meta, validate_object_meta_update,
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
    pub use rk_api_policy::PodDisruptionBudget;
    pub use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
    pub use rk_api_resource::{DeviceClass, ResourceClaim, ResourceClaimTemplate, ResourceSlice};
    pub use rk_api_scheduling::PriorityClass;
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

    /// `/status` `PrepareForUpdate`: `self` is a copy of the stored object;
    /// adopt the status of `new`.
    fn adopt_status(&mut self, _new: &Self) {}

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

    /// `/status` `ValidateUpdate` (`ValidateObjectMetaUpdate` plus the
    /// kind's status rules, e.g. non-negative replica counts).
    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &FieldPath::new("metadata"))
    }

    /// `namespaces/finalize` `ValidateUpdate`.
    fn validate_finalize_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &FieldPath::new("metadata"))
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

    /// Kind-specific DELETE refusal (`403`), e.g. system `PriorityClass`es.
    fn delete_forbidden(&self) -> Option<String> {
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
            self.spec == old.spec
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
        if !self.spec.scheduling_gates.is_empty() {
            self.status.conditions.push(rk_api_core::PodCondition {
                type_: "PodScheduled".to_owned(),
                status: "False".to_owned(),
                reason: "SchedulingGated".to_owned(),
                message: "Scheduling is blocked due to non-empty scheduling gates".to_owned(),
                ..rk_api_core::PodCondition::default()
            });
        }
    }

    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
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
    /// mirror-pod and legacy AppArmor annotation immutability).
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
        errs
    }

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        let s = &self.spec;
        Some(match label {
            "spec.nodeName" => Cow::Borrowed(s.node_name.as_str()),
            "spec.restartPolicy" => Cow::Borrowed(s.restart_policy.as_str()),
            "spec.schedulerName" => Cow::Borrowed(s.scheduler_name.as_str()),
            "spec.serviceAccountName" => Cow::Borrowed(s.service_account_name.as_str()),
            "spec.hostNetwork" => bool_str(s.host_network),
            "status.phase" => Cow::Borrowed(self.status.phase.as_str()),
            "status.podIP" => Cow::Borrowed(self.status.pod_ip.as_str()),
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
    status_kind!(reset);

    /// `serviceStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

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
});

/// `volume.beta.kubernetes.io/storage-class` (pre-`storageClassName` claims).
const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

fn storage_request(m: Option<&BTreeMap<String, Quantity>>) -> Option<&Quantity> {
    m.and_then(|m| m.get("storage"))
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

    fn validate_update(&self, old: &Self) -> ErrorList {
        validate_pvc_update(self, old)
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
});

api_kind!(LimitRange, rk_api_core::LimitRangeList, LIMITRANGES {
    default_table!();
});

api_kind!(ResourceQuota, rk_api_core::ResourceQuotaList, RESOURCEQUOTAS {
    printer_table!();
    status_kind!(reset);

    /// `resourcequotaStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
});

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
    printer_table!();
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

/// `apiequality.Semantic.DeepEqual` for annotations (`nil` == empty).
fn annotations_eq(a: &ObjectMeta, b: &ObjectMeta) -> bool {
    let norm = |m: &ObjectMeta| m.annotations.clone().filter(|m| !m.is_empty());
    norm(a) == norm(b)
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
        self.spec == old.spec && annotations_eq(&self.metadata, &old.metadata)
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
            && self.endpoints == old.endpoints
            && self.ports == old.ports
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
});

api_kind!(NetworkPolicy, rk_api_networking::NetworkPolicyList, NETWORKPOLICIES {
    defaults!(rk_api_networking::defaults::apply_defaults_network_policy);
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::network_policy(items, list, opts)
    }
    spec_eq!();
});

api_kind!(IngressClass, rk_api_networking::IngressClassList, INGRESSCLASSES {
    defaults!(rk_api_networking::defaults::apply_defaults_ingress_class);
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::ingress_class(items, list, opts)
    }
});

api_kind!(IPAddress, rk_api_networking::IPAddressList, IPADDRESSES {
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::ip_address(items, list, opts)
    }
});

api_kind!(ServiceCIDR, rk_api_networking::ServiceCIDRList, SERVICECIDRS {
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::service_cidr(items, list, opts)
    }
    status_kind!(reset);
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

// ---------------------------------------------------------------------------
// resource.k8s.io/v1 (opt-in)
// ---------------------------------------------------------------------------
//
// Validation ported from upstream v1.37.3
// `pkg/apis/resource/validation/validation.go`; field paths, error types and
// details follow it so clients see the same `Status` causes. Upstream runs
// scheme defaulting first; RustKube stores these kinds undefaulted, so an
// empty `allocationMode` is validated as `ExactCount` and an empty toleration
// `operator` as `Equal`.
//
// Not ported (every validator below shares these omissions):
//
// * CEL compilation and cost limits of selector expressions (the DRA `device`
//   CEL environment lives in the scheduler crate);
// * the content of node selectors (`corevalidation.ValidateNodeSelector`), of
//   `status.devices[].conditions` and the IP syntax of `networkData.ips`;
// * `CapacityRequestPolicy` value / range arithmetic;
// * the admin-access namespace-label authorization of the REST strategy;
// * fields of feature gates that are off by default in v1.37
//   (`derivedAttributes`, `skipNodeOperations`, `nodeAllocatableResources`,
//   `partitionTypeAttribute`, `compatibilityGroups`): upstream drops them
//   before validation.

/// `resource.AllocationResultsMaxSize`.
const DRA_ALLOCATION_RESULTS_MAX: usize = 32;
/// `resource.DeviceRequestsMaxSize`.
const DRA_DEVICE_REQUESTS_MAX: usize = DRA_ALLOCATION_RESULTS_MAX;
/// `resource.FirstAvailableDeviceRequestMaxSize`.
const DRA_FIRST_AVAILABLE_MAX: usize = 8;
/// `resource.DeviceSelectorsMaxSize`.
const DRA_DEVICE_SELECTORS_MAX: usize = 32;
/// `resource.DeviceConstraintsMaxSize`.
const DRA_DEVICE_CONSTRAINTS_MAX: usize = 32;
/// `resource.DeviceConfigMaxSize`.
const DRA_DEVICE_CONFIG_MAX: usize = 32;
/// `2 * resource.DeviceConfigMaxSize` (class + claim configuration).
const DRA_ALLOCATION_CONFIG_MAX: usize = 2 * DRA_DEVICE_CONFIG_MAX;
/// `resource.CELSelectorExpressionMaxLength`.
const DRA_CEL_EXPRESSION_MAX_LEN: usize = 10 * 1024;
/// `resource.OpaqueParametersMaxLength`.
const DRA_OPAQUE_PARAMETERS_MAX_LEN: usize = 10 * 1024;
/// `resource.ResourceClaimReservedForMaxSize`.
const DRA_RESERVED_FOR_MAX: usize = 256;
/// `resource.DriverNameMaxLength`.
const DRA_DRIVER_NAME_MAX_LEN: usize = 63;
/// `resource.PoolNameMaxLength`.
const DRA_POOL_NAME_MAX_LEN: usize = 253;
/// `resource.DeviceMaxIDLength`.
const DRA_DEVICE_MAX_ID_LEN: usize = 32;
/// `resource.BindingConditionsMaxSize`.
const DRA_BINDING_CONDITIONS_MAX: usize = 4;
/// `resource.BindingFailureConditionsMaxSize`.
const DRA_BINDING_FAILURE_CONDITIONS_MAX: usize = 4;
/// `resource.AllocatedDeviceStatusMaxConditions`.
const DRA_DEVICE_STATUS_CONDITIONS_MAX: usize = 8;
/// `resource.AllocatedDeviceStatusDataMaxLength`.
const DRA_DEVICE_STATUS_DATA_MAX_LEN: usize = 10 * 1024;
/// `resource.NetworkDeviceDataMaxIPs`.
const DRA_NETWORK_IPS_MAX: usize = 16;
/// `resource.NetworkDeviceDataInterfaceNameMaxLength`.
const DRA_NETWORK_INTERFACE_NAME_MAX_LEN: usize = 256;
/// `resource.NetworkDeviceDataHardwareAddressMaxLength`.
const DRA_NETWORK_HARDWARE_ADDRESS_MAX_LEN: usize = 128;
/// `resource.ResourceSliceMaxDevices`.
const DRA_SLICE_DEVICES_MAX: usize = 128;
/// `resource.ResourceSliceMaxDevicesWithAdvancedFeatures`.
const DRA_SLICE_DEVICES_ADVANCED_MAX: usize = 64;
/// `resource.ResourceSliceMaxCounterSets`.
const DRA_SLICE_COUNTER_SETS_MAX: usize = 8;
/// `resource.ResourceSliceMaxCountersPerCounterSet`.
const DRA_SLICE_COUNTERS_PER_SET_MAX: usize = 32;
/// `resource.ResourceSliceMaxDeviceCounterConsumptionsPerDevice`.
const DRA_SLICE_CONSUMPTIONS_PER_DEVICE_MAX: usize = 2;
/// `resource.ResourceSliceMaxCountersPerDeviceCounterConsumption`.
const DRA_SLICE_COUNTERS_PER_CONSUMPTION_MAX: usize = 32;
/// `resource.ResourceSliceMaxAttributesAndCapacitiesPerDevice`.
const DRA_DEVICE_ATTRIBUTES_AND_CAPACITIES_MAX: usize = 32;
/// `resource.ResourceSliceMaxAttributeValuesPerDevice`.
const DRA_DEVICE_ATTRIBUTE_VALUES_MAX: usize = 48;
/// `resource.DeviceAttributeMaxValueLength`.
const DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN: usize = 64;
/// `resource.DeviceTaintsMaxLength`.
const DRA_DEVICE_TAINTS_MAX: usize = 16;
/// `validDeviceTaintEffects` as `sets.List` prints it.
const DRA_TAINT_EFFECTS: [&str; 3] = ["NoExecute", "NoSchedule", "None"];
/// `validateRequestNameRef`'s detail.
const DRA_REQUEST_REF_MSG: &str = "must be the name of a request in the claim or the name of a request and a subrequest separated by '/'";

fn dra_len(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn is_lowercase_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// The size gate of upstream `validateSlice` / `validateSet` / `validateMap`:
/// reports `TooMany` and returns `false` when `len` exceeds `max`, in which
/// case the items are not validated ("maxSize check short-circuits for DOS
/// protection").
fn dra_fits(len: usize, max: Option<usize>, path: &FieldPath, errs: &mut ErrorList) -> bool {
    match max {
        Some(max) if len > max => {
            errs.push(FieldError::too_many(path, dra_len(len), dra_len(max)));
            false
        }
        _ => true,
    }
}

/// The uniqueness half of upstream `validateSet`: `Duplicate(path[i], key)`
/// for every repeated key.
fn dra_unique<K: Ord + AsRef<str>>(
    keys: impl Iterator<Item = K>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let mut seen = BTreeSet::new();
    for (i, key) in keys.enumerate() {
        if seen.contains(&key) {
            errs.push(FieldError::duplicate(&path.index(i), key.as_ref()));
        } else {
            seen.insert(key);
        }
    }
}

/// `validateDriverName` (`corevalidation.ValidateCSIDriverName`).
fn dra_driver_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    if name.is_empty() {
        errs.push(FieldError::required(path, ""));
        return;
    }
    if name.len() > DRA_DRIVER_NAME_MAX_LEN {
        errs.push(FieldError::too_long(path, dra_len(DRA_DRIVER_NAME_MAX_LEN)));
    }
    errs.append(invalid_each(
        path,
        name,
        is_dns1123_subdomain(&name.to_lowercase()),
    ));
}

/// `validatePoolName`: `/`-separated DNS subdomains.
fn dra_pool_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    if name.is_empty() {
        errs.push(FieldError::required(path, ""));
        return;
    }
    if name.len() > DRA_POOL_NAME_MAX_LEN {
        errs.push(FieldError::too_long(path, dra_len(DRA_POOL_NAME_MAX_LEN)));
    }
    for part in name.split('/') {
        errs.append(validate_dns1123_subdomain(part, path));
    }
}

/// `validateNodeName` (`corevalidation.ValidateNodeName`).
fn dra_node_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    errs.append(invalid_each(path, name, name_is_dns_subdomain(name, false)));
}

/// The error text of `uuid.Validate` (github.com/google/uuid), `None` when
/// `s` is one of the forms it accepts.
fn dra_uuid_error(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let body = match bytes.len() {
        36 => bytes,
        45 => {
            let (prefix, rest) = bytes.split_at(9);
            if !prefix.eq_ignore_ascii_case(b"urn:uuid:") {
                return Some(format!(
                    "invalid urn prefix: {:?}",
                    String::from_utf8_lossy(prefix)
                ));
            }
            rest
        }
        38 => match bytes {
            [b'{', body @ .., b'}'] => body,
            _ => return Some("invalid bracketed UUID format".to_owned()),
        },
        32 => {
            return (!bytes.iter().all(u8::is_ascii_hexdigit))
                .then(|| "invalid UUID format".to_owned());
        }
        n => return Some(format!("invalid UUID length: {n}")),
    };
    let well_formed = body.iter().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => *b == b'-',
        _ => b.is_ascii_hexdigit(),
    });
    (!well_formed).then(|| "invalid UUID format".to_owned())
}

/// `validateUID` (`shareID`).
fn dra_share_id(uid: &str, path: &FieldPath, errs: &mut ErrorList) {
    if let Some(e) = dra_uuid_error(uid) {
        errs.push(FieldError::invalid(
            path,
            uid,
            format!("error validating uid: {e}"),
        ));
    } else if !is_lowercase_uuid(uid) {
        errs.push(FieldError::invalid(
            path,
            uid,
            "uid must be in RFC 4122 normalized form, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` with lowercase hexadecimal characters",
        ));
    }
}

/// `validateCIdentifier`.
fn dra_c_identifier(id: &str, path: &FieldPath, errs: &mut ErrorList) {
    if id.len() > DRA_DEVICE_MAX_ID_LEN {
        errs.push(FieldError::too_long(path, dra_len(DRA_DEVICE_MAX_ID_LEN)));
    }
    let bytes = id.as_bytes();
    let well_formed = matches!(bytes.first(), Some(b) if b.is_ascii_alphabetic() || *b == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !well_formed {
        errs.push(FieldError::invalid(
            path,
            id,
            "a valid C identifier must start with alphabetic character or '_', followed by a string of alphanumeric characters or '_' (e.g. 'my_name',  or 'MY_NAME',  or 'MyName', regex used for validation is '[A-Za-z_][A-Za-z0-9_]*')",
        ));
    }
}

/// `validateQualifiedName`: a C identifier, optionally prefixed by a driver
/// domain and `/` (as upstream, more than one `/` is not rejected).
fn dra_qualified_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    let mut parts = name.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(id), None, _) => {
            dra_c_identifier(id, path, errs);
        }
        (Some(domain), Some(id), None) => {
            if domain.is_empty() {
                errs.push(FieldError::invalid(
                    path,
                    "",
                    "the domain must not be empty",
                ));
            } else {
                dra_driver_name(domain, path, errs);
            }
            if id.is_empty() {
                errs.push(FieldError::invalid(path, "", "the name must not be empty"));
            } else {
                dra_c_identifier(id, path, errs);
            }
        }
        _ => {}
    }
}

/// `validateFullyQualifiedName`: a qualified name that carries a domain.
fn dra_fully_qualified_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    dra_qualified_name(name, path, errs);
    if !name.contains('/') {
        errs.push(FieldError::invalid(
            path,
            name,
            "a fully qualified name must be a domain and a name separated by a slash",
        ));
    }
}

/// Upstream `requestNames` (`gatherRequestNames`): every request name with
/// the names of its `firstAvailable` subrequests (`None` for a request
/// without alternatives).
struct DraRequestNames<'a>(BTreeMap<&'a str, Option<BTreeSet<&'a str>>>);

impl<'a> DraRequestNames<'a> {
    fn gather(claim: &'a rk_api_resource::DeviceClaim) -> Self {
        let mut names = BTreeMap::new();
        for r in claim.requests.as_deref().unwrap_or_default() {
            let subs = (!r.first_available.is_empty())
                .then(|| r.first_available.iter().map(|s| s.name.as_str()).collect());
            names.insert(r.name.as_str(), subs);
        }
        Self(names)
    }

    /// `requestNames.Has`: `<request>` or `<request>/<subrequest>`.
    fn has(&self, name: &str) -> bool {
        let mut segments = name.split('/');
        let (Some(request), sub, None) = (segments.next(), segments.next(), segments.next()) else {
            return false;
        };
        match (self.0.get(request), sub) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(subs), Some(sub)) => subs.as_ref().is_some_and(|s| s.contains(sub)),
        }
    }
}

/// `validateRequestNameRef`.
fn dra_request_ref(
    name: &str,
    path: &FieldPath,
    names: &DraRequestNames<'_>,
    errs: &mut ErrorList,
) {
    if name.split('/').count() > 2 {
        errs.push(FieldError::invalid(path, name, DRA_REQUEST_REF_MSG));
        return;
    }
    for segment in name.split('/') {
        errs.append(validate_dns1123_label(segment, path));
    }
    if !names.has(name) {
        errs.push(FieldError::invalid(path, name, DRA_REQUEST_REF_MSG));
    }
}

/// A `requests` reference list (constraints, claim and allocation
/// configuration): a bounded set of [`dra_request_ref`]s.
fn dra_request_refs(
    refs: &[String],
    path: &FieldPath,
    names: &DraRequestNames<'_>,
    errs: &mut ErrorList,
) {
    if dra_fits(refs.len(), Some(DRA_DEVICE_REQUESTS_MAX), path, errs) {
        for (i, r) in refs.iter().enumerate() {
            dra_request_ref(r, &path.index(i), names, errs);
        }
        dra_unique(refs.iter(), path, errs);
    }
}

/// `validateSelectorSlice` / `validateSelector`. `stored` selectors (an
/// update that leaves them untouched) skip the expression checks.
fn dra_selectors(
    selectors: &[rk_api_resource::DeviceSelector],
    path: &FieldPath,
    stored: bool,
    errs: &mut ErrorList,
) {
    if !dra_fits(selectors.len(), Some(DRA_DEVICE_SELECTORS_MAX), path, errs) {
        return;
    }
    for (i, selector) in selectors.iter().enumerate() {
        let cel_path = path.index(i).child("cel");
        let Some(cel) = selector.cel.as_deref() else {
            errs.push(FieldError::required(&cel_path, ""));
            continue;
        };
        if !stored && cel.expression.len() > DRA_CEL_EXPRESSION_MAX_LEN {
            errs.push(FieldError::too_long(
                &cel_path.child("expression"),
                dra_len(DRA_CEL_EXPRESSION_MAX_LEN),
            ));
        }
    }
}

/// `validateDeviceAllocationMode` after `SetDefaults_ExactDeviceRequest` /
/// `SetDefaults_DeviceSubRequest` (empty mode is `ExactCount`, whose zero
/// count is `1`).
fn dra_allocation_mode(
    mode: &str,
    count: i64,
    mode_path: &FieldPath,
    count_path: &FieldPath,
    errs: &mut ErrorList,
) {
    match mode {
        "All" => {
            if count != 0 {
                errs.push(FieldError::invalid(
                    count_path,
                    count,
                    "must not be specified when allocationMode is 'All'",
                ));
            }
        }
        "" | "ExactCount" => {
            if count < 0 {
                errs.push(FieldError::invalid(
                    count_path,
                    count,
                    "must be greater than zero",
                ));
            }
        }
        other => {
            errs.push(FieldError::not_supported(
                mode_path,
                other,
                &["All", "ExactCount"],
            ));
        }
    }
}

/// `validateDeviceToleration` (an empty `operator` defaults to `Equal`).
fn dra_toleration(
    toleration: &rk_api_resource::DeviceToleration,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    if !toleration.key.is_empty() {
        errs.append(validate_label_name(&toleration.key, &path.child("key")));
    }
    let value = toleration.value.as_str();
    match toleration.operator.as_str() {
        "Exists" => {
            if !value.is_empty() {
                errs.push(FieldError::invalid(
                    &path.child("value"),
                    value,
                    "must be empty for operator `Exists`",
                ));
            }
        }
        "" | "Equal" => {
            errs.append(invalid_each(
                &path.child("value"),
                value,
                is_valid_label_value(value),
            ));
        }
        other => {
            errs.push(FieldError::not_supported(
                &path.child("operator"),
                other,
                &["Equal", "Exists"],
            ));
        }
    }
    let effect = toleration.effect.as_str();
    if !effect.is_empty() && !DRA_TAINT_EFFECTS.contains(&effect) {
        errs.push(FieldError::not_supported(
            &path.child("effect"),
            effect,
            &DRA_TAINT_EFFECTS,
        ));
    }
}

/// `validateDeviceClass` (a request's `deviceClassName`).
fn dra_device_class_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    if name.is_empty() {
        errs.push(FieldError::required(path, ""));
    } else {
        errs.append(validate_dns1123_subdomain(name, path));
    }
}

/// The checks `validateExactDeviceRequest` and `validateDeviceSubRequest`
/// share.
fn dra_request_body(
    device_class_name: &str,
    selectors: &[rk_api_resource::DeviceSelector],
    allocation_mode: &str,
    count: i64,
    tolerations: &[rk_api_resource::DeviceToleration],
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    dra_device_class_name(device_class_name, &path.child("deviceClassName"), errs);
    dra_selectors(selectors, &path.child("selectors"), false, errs);
    dra_allocation_mode(
        allocation_mode,
        count,
        &path.child("allocationMode"),
        &path.child("count"),
        errs,
    );
    let tolerations_path = path.child("tolerations");
    for (i, toleration) in tolerations.iter().enumerate() {
        dra_toleration(toleration, &tolerations_path.index(i), errs);
    }
}

/// `validateDeviceRequest`: a DNS-label name and exactly one of `exactly` or
/// a bounded set of uniquely named `firstAvailable` alternatives.
fn dra_device_request(
    request: &rk_api_resource::DeviceRequest,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    errs.append(validate_dns1123_label(&request.name, &path.child("name")));
    match (
        request.exactly.as_deref(),
        request.first_available.as_slice(),
    ) {
        (None, []) => {
            errs.push(FieldError::required(
                path,
                "exactly one of `exactly` or `firstAvailable` is required",
            ));
        }
        (Some(_), [_, ..]) => {
            errs.push(FieldError::invalid(
                path,
                BadValue::Null,
                "exactly one of `exactly` or `firstAvailable` is required, but multiple fields are set",
            ));
        }
        (None, subs) => {
            let subs_path = path.child("firstAvailable");
            if dra_fits(subs.len(), Some(DRA_FIRST_AVAILABLE_MAX), &subs_path, errs) {
                for (i, sub) in subs.iter().enumerate() {
                    let sub_path = subs_path.index(i);
                    errs.append(validate_dns1123_label(&sub.name, &sub_path.child("name")));
                    dra_request_body(
                        &sub.device_class_name,
                        &sub.selectors,
                        &sub.allocation_mode,
                        sub.count,
                        &sub.tolerations,
                        &sub_path,
                        errs,
                    );
                }
                dra_unique(subs.iter().map(|s| s.name.as_str()), &subs_path, errs);
            }
        }
        (Some(exactly), []) => {
            dra_request_body(
                &exactly.device_class_name,
                &exactly.selectors,
                &exactly.allocation_mode,
                exactly.count,
                &exactly.tolerations,
                &path.child("exactly"),
                errs,
            );
        }
    }
}

/// `validateDeviceConstraint`.
fn dra_constraint(
    constraint: &rk_api_resource::DeviceConstraint,
    path: &FieldPath,
    names: &DraRequestNames<'_>,
    errs: &mut ErrorList,
) {
    dra_request_refs(&constraint.requests, &path.child("requests"), names, errs);
    if let Some(attribute) = constraint.match_attribute.as_deref() {
        dra_fully_qualified_name(attribute, &path.child("matchAttribute"), errs);
    } else if let Some(attribute) = constraint.distinct_attribute.as_deref() {
        dra_fully_qualified_name(attribute, &path.child("distinctAttribute"), errs);
    } else {
        errs.push(FieldError::required(
            path,
            r#"exactly one of "matchAttribute" or "distinctAttribute" is required, but multiple fields are set"#,
        ));
    }
}

/// `validateRawExtension`: required, bounded unless `stored`, and a JSON
/// object.
fn dra_raw_extension(
    raw: &rk_api_meta::RawExtension,
    path: &FieldPath,
    stored: bool,
    max_len: usize,
    errs: &mut ErrorList,
) {
    let bytes = raw.raw().unwrap_or_default();
    if bytes.is_empty() {
        errs.push(FieldError::required(path, ""));
        return;
    }
    if !stored && bytes.len() > max_len {
        errs.push(FieldError::too_long(path, dra_len(max_len)));
        return;
    }
    // `write_json` validates and compacts the payload (transcoding CBOR).
    let mut json = Vec::new();
    if raw.write_json(&mut json).is_err() {
        errs.push(FieldError::invalid(
            path,
            "<value omitted>",
            "error parsing data as JSON",
        ));
    } else if json == b"null" {
        errs.push(FieldError::required(path, ""));
    } else if json.first() != Some(&b'{') {
        errs.push(FieldError::invalid(
            path,
            "<value omitted>",
            "must be a valid JSON object",
        ));
    }
}

/// `validateDeviceConfiguration` / `validateOpaqueConfiguration`.
fn dra_device_configuration(
    config: &rk_api_resource::DeviceConfiguration,
    path: &FieldPath,
    stored: bool,
    errs: &mut ErrorList,
) {
    let opaque_path = path.child("opaque");
    let Some(opaque) = config.opaque.as_deref() else {
        errs.push(FieldError::required(&opaque_path, ""));
        return;
    };
    dra_driver_name(&opaque.driver, &opaque_path.child("driver"), errs);
    dra_raw_extension(
        &opaque.parameters,
        &opaque_path.child("parameters"),
        stored,
        DRA_OPAQUE_PARAMETERS_MAX_LEN,
        errs,
    );
}

/// `validateDeviceClaim` at `path` (`spec.devices`, or `spec.spec.devices`
/// of a template): bounded, uniquely named requests, constraints and
/// configuration whose request references name declared (sub)requests.
fn dra_device_claim(claim: &rk_api_resource::DeviceClaim, path: &FieldPath, errs: &mut ErrorList) {
    let names = DraRequestNames::gather(claim);
    let requests = claim.requests.as_deref().unwrap_or_default();
    let requests_path = path.child("requests");
    if dra_fits(
        requests.len(),
        Some(DRA_DEVICE_REQUESTS_MAX),
        &requests_path,
        errs,
    ) {
        for (i, request) in requests.iter().enumerate() {
            dra_device_request(request, &requests_path.index(i), errs);
        }
        dra_unique(
            requests.iter().map(|r| r.name.as_str()),
            &requests_path,
            errs,
        );
    }
    let constraints_path = path.child("constraints");
    if dra_fits(
        claim.constraints.len(),
        Some(DRA_DEVICE_CONSTRAINTS_MAX),
        &constraints_path,
        errs,
    ) {
        for (i, constraint) in claim.constraints.iter().enumerate() {
            dra_constraint(constraint, &constraints_path.index(i), &names, errs);
        }
    }
    let config_path = path.child("config");
    if dra_fits(
        claim.config.len(),
        Some(DRA_DEVICE_CONFIG_MAX),
        &config_path,
        errs,
    ) {
        for (i, config) in claim.config.iter().enumerate() {
            let item_path = config_path.index(i);
            dra_request_refs(&config.requests, &item_path.child("requests"), &names, errs);
            dra_device_configuration(&config.device_configuration, &item_path, false, errs);
        }
    }
}

/// `validateDeviceBindingParameters`.
fn dra_binding_conditions(
    conditions: &[String],
    failure_conditions: &[String],
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let conditions_path = path.child("bindingConditions");
    let failures_path = path.child("bindingFailureConditions");
    if dra_fits(
        conditions.len(),
        Some(DRA_BINDING_CONDITIONS_MAX),
        &conditions_path,
        errs,
    ) {
        for (i, condition) in conditions.iter().enumerate() {
            errs.append(validate_label_name(condition, &conditions_path.index(i)));
        }
    }
    if dra_fits(
        failure_conditions.len(),
        Some(DRA_BINDING_FAILURE_CONDITIONS_MAX),
        &failures_path,
        errs,
    ) {
        for (i, condition) in failure_conditions.iter().enumerate() {
            errs.append(validate_label_name(condition, &failures_path.index(i)));
        }
    }
    dra_unique(conditions.iter(), &conditions_path, errs);
    dra_unique(failure_conditions.iter(), &failures_path, errs);
    for (i, condition) in failure_conditions.iter().enumerate() {
        if conditions.contains(condition) {
            errs.push(FieldError::invalid(
                &failures_path.index(i),
                condition,
                "bindingFailureConditions must not overlap with bindingConditions",
            ));
        }
    }
    if conditions.is_empty() && !failure_conditions.is_empty() {
        errs.push(FieldError::invalid(
            &conditions_path,
            BadValue::string_list(Some(conditions)),
            "bindingConditions are required to use bindingFailureConditions",
        ));
    }
    if failure_conditions.is_empty() && !conditions.is_empty() {
        errs.push(FieldError::invalid(
            &failures_path,
            BadValue::string_list(Some(failure_conditions)),
            "bindingFailureConditions are required to use bindingConditions",
        ));
    }
}

/// `structured.SharedDeviceID` as an error value.
fn dra_shared_device_id(driver: &str, pool: &str, device: &str, share_id: Option<&str>) -> String {
    match share_id {
        Some(share_id) => format!("{driver}/{pool}/{device}/{share_id}"),
        None => format!("{driver}/{pool}/{device}"),
    }
}

/// `validateAllocationResult` for a NEW allocation (`status.allocation` set
/// on a previously unallocated claim): bounded results that reference
/// declared (sub)requests and name a well-formed driver / pool / device, and
/// bounded configuration from a known source.
fn dra_allocation_result(
    allocation: &rk_api_resource::AllocationResult,
    path: &FieldPath,
    names: &DraRequestNames<'_>,
    errs: &mut ErrorList,
) {
    let results = &allocation.devices.results;
    let results_path = path.child("devices").child("results");
    if dra_fits(
        results.len(),
        Some(DRA_ALLOCATION_RESULTS_MAX),
        &results_path,
        errs,
    ) {
        for (i, result) in results.iter().enumerate() {
            let item_path = results_path.index(i);
            dra_request_ref(&result.request, &item_path.child("request"), names, errs);
            dra_driver_name(&result.driver, &item_path.child("driver"), errs);
            dra_pool_name(&result.pool, &item_path.child("pool"), errs);
            errs.append(validate_dns1123_label(
                &result.device,
                &item_path.child("device"),
            ));
            dra_binding_conditions(
                &result.binding_conditions,
                &result.binding_failure_conditions,
                &item_path,
                errs,
            );
            let tolerations_path = item_path.child("tolerations");
            for (ti, toleration) in result.tolerations.iter().enumerate() {
                dra_toleration(toleration, &tolerations_path.index(ti), errs);
            }
            if let Some(share_id) = result.share_id.as_deref() {
                dra_share_id(share_id, &item_path.child("shareID"), errs);
            }
        }
    }
    let config = &allocation.devices.config;
    let config_path = path.child("devices").child("config");
    if dra_fits(
        config.len(),
        Some(DRA_ALLOCATION_CONFIG_MAX),
        &config_path,
        errs,
    ) {
        for (i, item) in config.iter().enumerate() {
            let item_path = config_path.index(i);
            let source = item.source.as_str();
            if source.is_empty() {
                errs.push(FieldError::required(&item_path.child("source"), ""));
            } else if !matches!(source, "FromClaim" | "FromClass") {
                errs.push(FieldError::not_supported(
                    &item_path.child("source"),
                    source,
                    &["FromClaim", "FromClass"],
                ));
            }
            dra_request_refs(&item.requests, &item_path.child("requests"), names, errs);
            dra_device_configuration(&item.device_configuration, &item_path, false, errs);
        }
    }
}

/// `validateDeviceStatus`: a well-formed device that the claim's allocation
/// actually contains, with bounded conditions, data and network data.
fn dra_device_status(
    device: &rk_api_resource::AllocatedDeviceStatus,
    path: &FieldPath,
    allocated: &BTreeSet<(&str, &str, &str, Option<&str>)>,
    errs: &mut ErrorList,
) {
    let share_id = device.share_id.as_deref();
    dra_driver_name(&device.driver, &path.child("driver"), errs);
    dra_pool_name(&device.pool, &path.child("pool"), errs);
    errs.append(validate_dns1123_label(
        &device.device,
        &path.child("device"),
    ));
    if let Some(share_id) = share_id {
        dra_share_id(share_id, &path.child("shareID"), errs);
    }
    let id = (
        device.driver.as_str(),
        device.pool.as_str(),
        device.device.as_str(),
        share_id,
    );
    if !allocated.contains(&id) {
        errs.push(FieldError::invalid(
            path,
            dra_shared_device_id(&device.driver, &device.pool, &device.device, share_id),
            "must be an allocated device in the claim",
        ));
    }
    let conditions = device.conditions.as_deref().unwrap_or_default();
    if conditions.len() > DRA_DEVICE_STATUS_CONDITIONS_MAX {
        errs.push(FieldError::too_many(
            &path.child("conditions"),
            dra_len(conditions.len()),
            dra_len(DRA_DEVICE_STATUS_CONDITIONS_MAX),
        ));
    }
    if let Some(data) = device.data.as_ref() {
        if data.raw().is_some_and(|raw| !raw.is_empty()) {
            dra_raw_extension(
                data,
                &path.child("data"),
                false,
                DRA_DEVICE_STATUS_DATA_MAX_LEN,
                errs,
            );
        }
    }
    if let Some(network) = device.network_data.as_deref() {
        let network_path = path.child("networkData");
        if network.interface_name.len() > DRA_NETWORK_INTERFACE_NAME_MAX_LEN {
            errs.push(FieldError::too_long(
                &network_path.child("interfaceName"),
                dra_len(DRA_NETWORK_INTERFACE_NAME_MAX_LEN),
            ));
        }
        if network.hardware_address.len() > DRA_NETWORK_HARDWARE_ADDRESS_MAX_LEN {
            errs.push(FieldError::too_long(
                &network_path.child("hardwareAddress"),
                dra_len(DRA_NETWORK_HARDWARE_ADDRESS_MAX_LEN),
            ));
        }
        let ips_path = network_path.child("ips");
        if dra_fits(
            network.ips.len(),
            Some(DRA_NETWORK_IPS_MAX),
            &ips_path,
            errs,
        ) {
            dra_unique(network.ips.iter(), &ips_path, errs);
        }
    }
}

/// `ValidateResourceClaim` (create): object metadata and the device claim
/// (see [`dra_device_claim`]).
pub fn validate_resource_claim(claim: &ResourceClaim) -> ErrorList {
    let mut errs = validate_object_meta(
        &claim.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    dra_device_claim(
        &claim.spec.devices,
        &FieldPath::new("spec").child("devices"),
        &mut errs,
    );
    errs
}

/// `ValidateResourceClaimUpdate` (main UPDATE): `spec` is immutable; as
/// upstream, the stored spec is not validated again.
pub fn validate_resource_claim_update(new: &ResourceClaim, old: &ResourceClaim) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    if new.spec != old.spec {
        errs.push(FieldError::immutable(&FieldPath::new("spec"), ""));
    }
    errs
}

/// `ValidateResourceClaimStatusUpdate` (`/status`):
///
/// - `status.reservedFor` is a set of at most 256 consumers keyed by `uid`,
///   each with `resource`, `name` and `uid`; it requires an allocation, and
///   no consumer may be added while the claim is being deleted;
/// - `status.devices` is a set of well-formed statuses of allocated devices;
/// - a populated `status.allocation` is immutable (deallocate first); a new
///   allocation is validated by [`dra_allocation_result`], in particular every
///   result must reference a request (or `request/subrequest`) of the spec.
pub fn validate_resource_claim_status_update(
    new: &ResourceClaim,
    old: &ResourceClaim,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let names = DraRequestNames::gather(&new.spec.devices);
    let status = &new.status;
    let status_path = FieldPath::new("status");
    let alloc_path = status_path.child("allocation");
    let reserved_path = status_path.child("reservedFor");
    let devices_path = status_path.child("devices");

    if dra_fits(
        status.reserved_for.len(),
        Some(DRA_RESERVED_FOR_MAX),
        &reserved_path,
        &mut errs,
    ) {
        for (i, consumer) in status.reserved_for.iter().enumerate() {
            let consumer_path = reserved_path.index(i);
            if consumer.resource.is_empty() {
                errs.push(FieldError::required(&consumer_path.child("resource"), ""));
            }
            if consumer.name.is_empty() {
                errs.push(FieldError::required(&consumer_path.child("name"), ""));
            }
            if consumer.uid.is_empty() {
                errs.push(FieldError::required(&consumer_path.child("uid"), ""));
            }
        }
        dra_unique(
            status.reserved_for.iter().map(|c| c.uid.as_str()),
            &reserved_path,
            &mut errs,
        );
    }

    let allocated: BTreeSet<(&str, &str, &str, Option<&str>)> = status
        .allocation
        .as_deref()
        .into_iter()
        .flat_map(|a| &a.devices.results)
        .map(|r| {
            (
                r.driver.as_str(),
                r.pool.as_str(),
                r.device.as_str(),
                r.share_id.as_deref(),
            )
        })
        .collect();
    for (i, device) in status.devices.iter().enumerate() {
        dra_device_status(device, &devices_path.index(i), &allocated, &mut errs);
    }
    dra_unique(
        status
            .devices
            .iter()
            .map(|d| dra_shared_device_id(&d.driver, &d.pool, &d.device, d.share_id.as_deref())),
        &devices_path,
        &mut errs,
    );

    if !status.reserved_for.is_empty() {
        let deleting =
            new.metadata.deletion_timestamp.is_some() || old.metadata.deletion_timestamp.is_some();
        if status.allocation.is_none() {
            errs.push(FieldError::forbidden(
                &reserved_path,
                "may not be specified when `allocated` is not set",
            ));
        } else if deleting
            && status
                .reserved_for
                .iter()
                .any(|c| !old.status.reserved_for.contains(c))
        {
            // Consumers may be removed while the claim is being deallocated,
            // but not added.
            errs.push(FieldError::forbidden(
                &reserved_path,
                "new entries may not be added while `deallocationRequested` or `deletionTimestamp` are set",
            ));
        }
    }

    match (
        old.status.allocation.as_deref(),
        status.allocation.as_deref(),
    ) {
        (Some(old_allocation), Some(allocation)) => {
            // Unmodified results are not validated again (validation of new
            // results is tighter than what stored ones had to pass).
            if old_allocation != allocation {
                errs.push(FieldError::immutable(&alloc_path, ""));
            }
        }
        (None, Some(allocation)) => {
            dra_allocation_result(allocation, &alloc_path, &names, &mut errs);
        }
        (_, None) => {}
    }

    errs
}

/// `ValidateResourceClaimTemplate` (create): object metadata, the template's
/// labels / annotations and the embedded claim spec at `spec.spec`.
pub fn validate_resource_claim_template(template: &ResourceClaimTemplate) -> ErrorList {
    let mut errs = validate_object_meta(
        &template.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    let spec_path = FieldPath::new("spec");
    let meta_path = spec_path.child("metadata");
    errs.append(validate_annotations(
        template.spec.metadata.annotations.as_ref(),
        &meta_path.child("annotations"),
    ));
    errs.append(validate_labels(
        template.spec.metadata.labels.as_ref(),
        &meta_path.child("labels"),
    ));
    dra_device_claim(
        &template.spec.spec.devices,
        &spec_path.child("spec").child("devices"),
        &mut errs,
    );
    errs
}

/// `ValidateResourceClaimTemplateUpdate`: `spec` is immutable.
pub fn validate_resource_claim_template_update(
    new: &ResourceClaimTemplate,
    old: &ResourceClaimTemplate,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    if new.spec != old.spec {
        errs.push(FieldError::immutable(&FieldPath::new("spec"), ""));
    }
    errs
}

/// `v1helper.IsExtendedResourceName`.
fn dra_is_extended_resource_name(name: &str) -> bool {
    let native = !name.contains('/') || name.contains("kubernetes.io/");
    !native
        && !name.starts_with("requests.")
        && is_qualified_name(&format!("requests.{name}")).is_empty()
}

/// `validateDeviceClassSpec`: bounded selectors and opaque configuration and
/// a well-formed `extendedResourceName`. Selectors / configuration an update
/// leaves untouched are "stored" and exempt from the length limits.
fn dra_device_class_spec(
    spec: &rk_api_resource::DeviceClassSpec,
    old: Option<&rk_api_resource::DeviceClassSpec>,
    errs: &mut ErrorList,
) {
    let path = FieldPath::new("spec");
    let stored_selectors = old.is_some_and(|o| o.selectors == spec.selectors);
    dra_selectors(
        &spec.selectors,
        &path.child("selectors"),
        stored_selectors,
        errs,
    );
    let stored_config = old.is_some_and(|o| o.config == spec.config);
    let config_path = path.child("config");
    if dra_fits(
        spec.config.len(),
        Some(DRA_DEVICE_CONFIG_MAX),
        &config_path,
        errs,
    ) {
        for (i, config) in spec.config.iter().enumerate() {
            dra_device_configuration(
                &config.device_configuration,
                &config_path.index(i),
                stored_config,
                errs,
            );
        }
    }
    if let Some(name) = spec.extended_resource_name.as_deref() {
        if !dra_is_extended_resource_name(name) {
            errs.push(FieldError::invalid(
                &path.child("extendedResourceName"),
                name,
                "must be a valid extended resource name",
            ));
        }
    }
}

/// `ValidateDeviceClass` (create).
pub fn validate_device_class(class: &DeviceClass) -> ErrorList {
    let mut errs = validate_object_meta(
        &class.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    dra_device_class_spec(&class.spec, None, &mut errs);
    errs
}

/// `ValidateDeviceClassUpdate`: the spec is mutable and validated again.
pub fn validate_device_class_update(new: &DeviceClass, old: &DeviceClass) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    dra_device_class_spec(&new.spec, Some(&old.spec), &mut errs);
    errs
}

/// Upstream `semverRe`: the semver.org 2.0.0 grammar (no `v` prefix, no
/// leading zeros in numeric identifiers).
fn dra_is_semver(version: &str) -> bool {
    let (rest, build) = match version.split_once('+') {
        Some((rest, build)) => (rest, Some(build)),
        None => (version, None),
    };
    let (core, prerelease) = match rest.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (rest, None),
    };
    let numeric = |s: &str| {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
    };
    let identifier =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let prerelease_identifier =
        |s: &str| identifier(s) && (numeric(s) || s.bytes().any(|b| !b.is_ascii_digit()));
    core.split('.').count() == 3
        && core.split('.').all(numeric)
        && prerelease.is_none_or(|p| p.split('.').all(prerelease_identifier))
        && build.is_none_or(|b| b.split('.').all(identifier))
}

/// `validateDeviceAttributeVersionValue`.
fn dra_version_value(version: &str, path: &FieldPath, errs: &mut ErrorList) {
    if !dra_is_semver(version) {
        errs.push(FieldError::invalid(
            path,
            version,
            "must be a string compatible with semver.org spec 2.0.0",
        ));
    }
    if version.len() > DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN {
        errs.push(FieldError::too_long(
            path,
            dra_len(DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN),
        ));
    }
}

/// `validateDeviceAttributeStringValue`.
fn dra_string_value(value: &str, path: &FieldPath, errs: &mut ErrorList) {
    if value.len() > DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN {
        errs.push(FieldError::too_long(
            path,
            dra_len(DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN),
        ));
    }
}

/// `validateDeviceAttribute`: exactly one value, strings and versions bounded
/// and versions semver. (An empty list is indistinguishable from an absent
/// one here and counts as absent.)
fn dra_device_attribute(
    attribute: &rk_api_resource::DeviceAttribute,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let mut values = usize::from(attribute.bool.is_some())
        + usize::from(attribute.int.is_some())
        + usize::from(!attribute.bools.is_empty())
        + usize::from(!attribute.ints.is_empty());
    if let Some(value) = attribute.string.as_deref() {
        values += 1;
        dra_string_value(value, &path.child("string"), errs);
    }
    if let Some(version) = attribute.version.as_deref() {
        values += 1;
        dra_version_value(version, &path.child("version"), errs);
    }
    if !attribute.strings.is_empty() {
        values += 1;
        let strings_path = path.child("strings");
        for (i, value) in attribute.strings.iter().enumerate() {
            dra_string_value(value, &strings_path.index(i), errs);
        }
    }
    if !attribute.versions.is_empty() {
        values += 1;
        let versions_path = path.child("versions");
        for (i, version) in attribute.versions.iter().enumerate() {
            dra_version_value(version, &versions_path.index(i), errs);
        }
    }
    if values != 1 {
        errs.push(FieldError::invalid(
            path,
            "",
            "exactly one value must be specified",
        ));
    }
}

/// `validateDeviceTaint` (a new or changed taint).
fn dra_device_taint(taint: &rk_api_resource::DeviceTaint, path: &FieldPath, errs: &mut ErrorList) {
    errs.append(validate_label_name(&taint.key, &path.child("key")));
    let value = taint.value.as_str();
    if !value.is_empty() {
        errs.append(invalid_each(
            &path.child("value"),
            value,
            is_valid_label_value(value),
        ));
    }
    let effect = taint.effect.as_str();
    if effect.is_empty() {
        errs.push(FieldError::required(&path.child("effect"), ""));
    } else if !DRA_TAINT_EFFECTS.contains(&effect) {
        errs.push(FieldError::not_supported(
            &path.child("effect"),
            effect,
            &DRA_TAINT_EFFECTS,
        ));
    }
}

/// `validateCounterSet` / `validateDeviceCounterConsumption`: a DNS-label
/// name at `name_field` and a non-empty, bounded map of DNS-label counters.
fn dra_counters(
    name: &str,
    name_field: &str,
    counters: Option<&BTreeMap<String, rk_api_resource::Counter>>,
    max: usize,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let name_path = path.child(name_field);
    if name.is_empty() {
        errs.push(FieldError::required(&name_path, ""));
    } else {
        errs.append(validate_dns1123_label(name, &name_path));
    }
    let counters_path = path.child("counters");
    let Some(counters) = counters.filter(|c| !c.is_empty()) else {
        errs.push(FieldError::required(&counters_path, ""));
        return;
    };
    if dra_fits(counters.len(), Some(max), &counters_path, errs) {
        for key in counters.keys() {
            errs.append(validate_dns1123_label(key, &counters_path));
        }
    }
}

/// The attribute and capacity half of `validateDevice`: at most 32 entries
/// and 48 attribute values, qualified names, exactly one value per attribute,
/// and no `requestPolicy` unless the device allows multiple allocations
/// (capacities an update leaves untouched are not validated again).
fn dra_device_attributes(
    device: &rk_api_resource::Device,
    old: Option<&rk_api_resource::Device>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let attributes = device.attributes.as_ref();
    let capacity = device.capacity.as_ref();
    let entries = attributes.map_or(0, BTreeMap::len) + capacity.map_or(0, BTreeMap::len);
    if entries > DRA_DEVICE_ATTRIBUTES_AND_CAPACITIES_MAX {
        errs.push(FieldError::invalid(
            path,
            dra_len(entries),
            format!(
                "the total number of attributes and capacities must not exceed {DRA_DEVICE_ATTRIBUTES_AND_CAPACITIES_MAX}"
            ),
        ));
    }
    // Every scalar counts once and every list item separately.
    let values: usize = attributes
        .into_iter()
        .flat_map(BTreeMap::values)
        .map(|a| (a.bools.len() + a.ints.len() + a.strings.len() + a.versions.len()).max(1))
        .sum();
    if values > DRA_DEVICE_ATTRIBUTE_VALUES_MAX {
        errs.push(FieldError::invalid(
            path,
            dra_len(values),
            format!(
                "the total number of attribute values must not exceed {DRA_DEVICE_ATTRIBUTE_VALUES_MAX}"
            ),
        ));
    }
    let attributes_path = path.child("attributes");
    for (name, attribute) in attributes.into_iter().flatten() {
        dra_qualified_name(name, &attributes_path, errs);
        dra_device_attribute(attribute, &attributes_path.key(name), errs);
    }

    if !old.is_some_and(|o| o.capacity == device.capacity) {
        let capacity_path = path.child("capacity");
        let multi_allocatable = device.allow_multiple_allocations == Some(true);
        for (name, item) in capacity.into_iter().flatten() {
            dra_qualified_name(name, &capacity_path, errs);
            if item.request_policy.is_some() && !multi_allocatable {
                errs.push(FieldError::forbidden(
                    &capacity_path.key(name).child("requestPolicy"),
                    "allowMultipleAllocations must be true",
                ));
            }
        }
    }
}

/// The node-selection half of `validateDevice`: with
/// `perDeviceNodeSelection` exactly one of `nodeName`, `nodeSelector` and
/// `allNodes` is required, without it none may be set.
fn dra_device_node_selection(
    device: &rk_api_resource::Device,
    per_device_node_selection: bool,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    if per_device_node_selection {
        const ONE_OF: &str = "exactly one of `nodeName`, `nodeSelector`, or `allNodes` is required when `perDeviceNodeSelection` is set to true in the ResourceSlice spec";
        let mut set: Vec<&str> = Vec::with_capacity(3);
        if let Some(node_name) = device.node_name.as_deref() {
            let node_name_path = path.child("nodeName");
            if node_name.is_empty() {
                errs.push(FieldError::invalid(
                    &node_name_path,
                    node_name,
                    "must not be empty",
                ));
            } else {
                set.push("`nodeName`");
                dra_node_name(node_name, &node_name_path, errs);
            }
        }
        if device.node_selector.is_some() {
            set.push("`nodeSelector`");
        }
        if let Some(all_nodes) = device.all_nodes {
            if all_nodes {
                set.push("`allNodes`");
            } else {
                errs.push(FieldError::invalid(
                    &path.child("allNodes"),
                    all_nodes,
                    "must be either unset or set to true",
                ));
            }
        }
        if set.is_empty() {
            errs.push(FieldError::required(path, ONE_OF));
        } else if set.len() > 1 {
            errs.push(FieldError::invalid(
                path,
                format!("{{{}}}", set.join(", ")),
                ONE_OF,
            ));
        }
    } else if device.node_name.is_some()
        || device.node_selector.is_some()
        || device.all_nodes.is_some()
    {
        errs.push(FieldError::invalid(
            path,
            BadValue::Null,
            "`nodeName`, `nodeSelector` and `allNodes` can only be set if `perDeviceNodeSelection` is set to true in the ResourceSlice spec",
        ));
    }
}

/// `validateDevice`: a DNS-label name, bounded and well-formed attributes,
/// capacities (validated again only when changed), taints (ditto) and counter
/// consumption, node selection consistent with `perDeviceNodeSelection`, and
/// binding conditions.
fn dra_device(
    device: &rk_api_resource::Device,
    old: Option<&rk_api_resource::Device>,
    per_device_node_selection: bool,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    errs.append(validate_dns1123_label(&device.name, &path.child("name")));

    dra_device_attributes(device, old, path, errs);

    if !old.is_some_and(|o| o.taints == device.taints) {
        let taints_path = path.child("taints");
        if dra_fits(
            device.taints.len(),
            Some(DRA_DEVICE_TAINTS_MAX),
            &taints_path,
            errs,
        ) {
            for (i, taint) in device.taints.iter().enumerate() {
                dra_device_taint(taint, &taints_path.index(i), errs);
            }
        }
    }

    let consumes_path = path.child("consumesCounters");
    if dra_fits(
        device.consumes_counters.len(),
        Some(DRA_SLICE_CONSUMPTIONS_PER_DEVICE_MAX),
        &consumes_path,
        errs,
    ) {
        for (i, consumption) in device.consumes_counters.iter().enumerate() {
            dra_counters(
                &consumption.counter_set,
                "counterSet",
                consumption.counters.as_ref(),
                DRA_SLICE_COUNTERS_PER_CONSUMPTION_MAX,
                &consumes_path.index(i),
                errs,
            );
        }
        dra_unique(
            device
                .consumes_counters
                .iter()
                .map(|c| c.counter_set.as_str()),
            &consumes_path,
            errs,
        );
    }

    dra_device_node_selection(device, per_device_node_selection, path, errs);
    dra_binding_conditions(
        &device.binding_conditions,
        &device.binding_failure_conditions,
        path,
        errs,
    );
}

/// The node-selection half of `validateResourceSliceSpec`: exactly one of
/// `nodeName`, `nodeSelector` (with exactly one term), `allNodes` and
/// `perDeviceNodeSelection`.
fn dra_slice_node_selection(
    spec: &rk_api_resource::ResourceSliceSpec,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    const ONE_OF: &str = "exactly one of `nodeName`, `nodeSelector`, `allNodes`, `perDeviceNodeSelection` is required";
    let node_name_path = path.child("nodeName");
    let mut set: Vec<&str> = Vec::with_capacity(4);
    if let Some(node_name) = spec.node_name.as_deref() {
        if node_name.is_empty() {
            errs.push(FieldError::invalid(
                &node_name_path,
                node_name,
                "must be either unset or set to a non-empty string",
            ));
        } else {
            set.push("`nodeName`");
            dra_node_name(node_name, &node_name_path, errs);
        }
    }
    if let Some(selector) = spec.node_selector.as_deref() {
        set.push("`nodeSelector`");
        // The single-term rule simplifies merging the selectors of devices
        // that are allocated from different slices.
        let terms = selector.node_selector_terms.as_deref().unwrap_or_default();
        if terms.len() != 1 {
            errs.push(FieldError::invalid(
                &path.child("nodeSelector").child("nodeSelectorTerms"),
                BadValue::GoSyntax(format!("<{} terms>", terms.len())),
                "must have exactly one node selector term",
            ));
        }
    }
    if let Some(all_nodes) = spec.all_nodes {
        if all_nodes {
            set.push("`allNodes`");
        } else {
            errs.push(FieldError::invalid(
                &path.child("allNodes"),
                all_nodes,
                "must be either unset or set to true",
            ));
        }
    }
    if let Some(per_device) = spec.per_device_node_selection {
        if per_device {
            set.push("`perDeviceNodeSelection`");
        } else {
            errs.push(FieldError::invalid(
                &path.child("perDeviceNodeSelection"),
                per_device,
                "must be either unset or set to true",
            ));
        }
    }
    if set.is_empty() {
        errs.push(FieldError::required(path, ONE_OF));
    } else if set.len() > 1 {
        errs.push(FieldError::invalid(
            path,
            format!("{{{}}}", set.join(", ")),
            format!("{ONE_OF}, but multiple fields are set"),
        ));
    }
}

/// `validateResourceSliceSpec`: a well-formed driver and pool; on update
/// `driver`, `pool.name` and `nodeName` are immutable; exactly one of
/// `nodeName`, `nodeSelector` (one term), `allNodes`,
/// `perDeviceNodeSelection`; either shared counters or devices; a bounded set
/// of uniquely named devices ([`dra_device`]) and counter sets.
fn dra_resource_slice_spec(
    spec: &rk_api_resource::ResourceSliceSpec,
    old: Option<&rk_api_resource::ResourceSliceSpec>,
    errs: &mut ErrorList,
) {
    let path = FieldPath::new("spec");
    let pool_path = path.child("pool");
    let node_name_path = path.child("nodeName");
    dra_driver_name(&spec.driver, &path.child("driver"), errs);
    dra_pool_name(&spec.pool.name, &pool_path.child("name"), errs);
    if spec.pool.resource_slice_count <= 0 {
        errs.push(FieldError::invalid(
            &pool_path.child("resourceSliceCount"),
            spec.pool.resource_slice_count,
            "must be greater than zero",
        ));
    }
    if spec.pool.generation < 0 {
        errs.push(FieldError::invalid(
            &pool_path.child("generation"),
            spec.pool.generation,
            "must be greater than or equal to zero",
        ));
    }
    if let Some(old) = old {
        if spec.pool.name != old.pool.name {
            errs.push(FieldError::immutable(
                &pool_path.child("name"),
                spec.pool.name.as_str(),
            ));
        }
        if spec.driver != old.driver {
            errs.push(FieldError::immutable(
                &path.child("driver"),
                spec.driver.as_str(),
            ));
        }
        if spec.node_name != old.node_name {
            errs.push(FieldError::immutable(
                &node_name_path,
                BadValue::opt_str(spec.node_name.as_deref()),
            ));
        }
    }

    dra_slice_node_selection(spec, &path, errs);

    if !spec.shared_counters.is_empty() && !spec.devices.is_empty() {
        errs.push(FieldError::invalid(
            &path,
            "",
            "only one of `sharedCounters` or `devices` is allowed",
        ));
    }

    // Device taints, counter consumption and list attributes halve the limit.
    let advanced = spec.devices.iter().any(|d| {
        !d.taints.is_empty()
            || !d.consumes_counters.is_empty()
            || d.attributes.iter().flat_map(BTreeMap::values).any(|a| {
                !(a.bools.is_empty()
                    && a.ints.is_empty()
                    && a.strings.is_empty()
                    && a.versions.is_empty())
            })
    });
    let max_devices = if advanced {
        DRA_SLICE_DEVICES_ADVANCED_MAX
    } else {
        DRA_SLICE_DEVICES_MAX
    };
    let devices_path = path.child("devices");
    if dra_fits(spec.devices.len(), Some(max_devices), &devices_path, errs) {
        let per_device = spec.per_device_node_selection == Some(true);
        for (i, device) in spec.devices.iter().enumerate() {
            let old_device = old.and_then(|o| o.devices.iter().find(|d| d.name == device.name));
            dra_device(device, old_device, per_device, &devices_path.index(i), errs);
        }
        dra_unique(
            spec.devices.iter().map(|d| d.name.as_str()),
            &devices_path,
            errs,
        );
    }

    let counter_sets_path = path.child("sharedCounters");
    if dra_fits(
        spec.shared_counters.len(),
        Some(DRA_SLICE_COUNTER_SETS_MAX),
        &counter_sets_path,
        errs,
    ) {
        for (i, counter_set) in spec.shared_counters.iter().enumerate() {
            dra_counters(
                &counter_set.name,
                "name",
                counter_set.counters.as_ref(),
                DRA_SLICE_COUNTERS_PER_SET_MAX,
                &counter_sets_path.index(i),
                errs,
            );
        }
        dra_unique(
            spec.shared_counters.iter().map(|c| c.name.as_str()),
            &counter_sets_path,
            errs,
        );
    }
}

/// `ValidateResourceSlice` (create).
pub fn validate_resource_slice(slice: &ResourceSlice) -> ErrorList {
    let mut errs = validate_object_meta(
        &slice.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    dra_resource_slice_spec(&slice.spec, None, &mut errs);
    errs
}

/// `ValidateResourceSliceUpdate`: `spec.driver`, `spec.pool.name` and
/// `spec.nodeName` are immutable; everything else is validated again.
pub fn validate_resource_slice_update(new: &ResourceSlice, old: &ResourceSlice) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    dra_resource_slice_spec(&new.spec, Some(&old.spec), &mut errs);
    errs
}

// `deviceclass` strategy: the spec is mutable and `metadata.generation`
// tracks it (`gen = true` in the registry).
api_kind!(DeviceClass, rk_api_resource::DeviceClassList, DEVICECLASSES {
    validators!(validate_device_class, validate_device_class_update);
    default_table!();
    spec_eq!();
});

api_kind!(ResourceClaim, rk_api_resource::ResourceClaimList, RESOURCECLAIMS {
    validators!(validate_resource_claim, validate_resource_claim_update);
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::resource_claim(items, list, opts)
    }
    status_kind!(reset);
    spec_eq!();

    /// `resourceclaim.statusStrategy.PrepareForUpdate`: `spec` is kept and
    /// `metav1.ResetObjectMetaForStatus` keeps labels, annotations,
    /// finalizers and owner references from the stored object.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[
        &["spec"],
        &["metadata", "labels"],
        &["metadata", "annotations"],
        &["metadata", "finalizers"],
        &["metadata", "ownerReferences"],
    ]);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_resource_claim_status_update(self, old)
    }
});

// `resourceclaimtemplate` strategy: the spec is immutable.
api_kind!(
    ResourceClaimTemplate,
    rk_api_resource::ResourceClaimTemplateList,
    RESOURCECLAIMTEMPLATES {
    validators!(
        validate_resource_claim_template,
        validate_resource_claim_template_update
    );
    default_table!();
    spec_eq!();
});

// `resourceslice` strategy: `metadata.generation` tracks the spec
// (`gen = true` in the registry).
api_kind!(ResourceSlice, rk_api_resource::ResourceSliceList, RESOURCESLICES {
    validators!(validate_resource_slice, validate_resource_slice_update);
    default_table!();
    spec_eq!();

    /// `resourceslice.toSelectableFields`: an unset `spec.nodeName` selects
    /// as the empty string.
    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        let spec = &self.spec;
        Some(Cow::Borrowed(match label {
            "spec.nodeName" => spec.node_name.as_deref().unwrap_or_default(),
            "spec.driver" => spec.driver.as_str(),
            "spec.pool.name" => spec.pool.name.as_str(),
            _ => return None,
        }))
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

    /// `rk-scheduler-preemption-dra` R4 P1-10: the `validateRawExtension`
    /// branches no JSON request reaches (a payload decoded from protobuf or
    /// CBOR storage is kept verbatim), and its `stored` length exemption.
    #[test]
    fn dra_raw_extension_rejects_payloads_json_requests_cannot_carry() {
        let path = FieldPath::new("parameters");
        let check = |raw: &[u8], stored: bool| {
            let mut errs = ErrorList::default();
            let raw = rk_api_meta::RawExtension::new(raw.to_vec());
            dra_raw_extension(&raw, &path, stored, 16, &mut errs);
            errs.iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        assert_eq!(check(br#"{"a":1}"#, false), [] as [&str; 0]);
        assert_eq!(check(b"", false), ["parameters: Required value"]);
        assert_eq!(check(b" null ", false), ["parameters: Required value"]);
        assert_eq!(
            check(b"{not json", false),
            ["parameters: Invalid value: \"<value omitted>\": error parsing data as JSON"]
        );
        // A bare CBOR map (no self-described tag) is not JSON either.
        assert_eq!(
            check(&[0xa0], false),
            ["parameters: Invalid value: \"<value omitted>\": error parsing data as JSON"]
        );
        assert_eq!(
            check(b"[1]", false),
            ["parameters: Invalid value: \"<value omitted>\": must be a valid JSON object"]
        );
        let long = br#"{"blob":"0123456789"}"#;
        assert_eq!(
            check(long, false),
            ["parameters: Too long: may not be more than 16 bytes"]
        );
        // Already-stored payloads are exempt from the length limit only.
        assert_eq!(check(long, true), [] as [&str; 0]);
        assert_eq!(check(b"", true), ["parameters: Required value"]);
    }

    /// R4 P1-12: `ValidateDeviceClassUpdate` exempts unchanged (stored)
    /// selectors and configuration from the length limits, as upstream's
    /// `stored` flag; any change to them is validated in full again.
    #[test]
    fn dra_device_class_update_exempts_only_stored_selectors_and_config() {
        let long_expression = "1".repeat(DRA_CEL_EXPRESSION_MAX_LEN + 1);
        let long_parameters = format!(
            r#"{{"blob":"{}"}}"#,
            "x".repeat(DRA_OPAQUE_PARAMETERS_MAX_LEN)
        );
        let mut old = DeviceClass::default();
        old.metadata.name = "gpu".to_owned();
        old.metadata.resource_version = "1".to_owned();
        old.spec.selectors = vec![rk_api_resource::DeviceSelector {
            cel: Some(Box::new(rk_api_resource::CELDeviceSelector {
                expression: long_expression,
            })),
        }];
        let mut config = rk_api_resource::DeviceClassConfiguration::default();
        config.device_configuration.opaque =
            Some(Box::new(rk_api_resource::OpaqueDeviceConfiguration {
                driver: "gpu.example.com".to_owned(),
                parameters: rk_api_meta::RawExtension::new(long_parameters.into_bytes()),
            }));
        old.spec.config = vec![config];
        let fields = |errs: ErrorList| errs.iter().map(ToString::to_string).collect::<Vec<_>>();

        // On create both are over the limit.
        assert_eq!(
            fields(validate_device_class(&old)),
            [
                "spec.selectors[0].cel.expression: Too long: may not be more than 10240 bytes",
                "spec.config[0].opaque.parameters: Too long: may not be more than 10240 bytes",
            ]
        );
        // Unchanged on update: exempt.
        let mut new = old.clone();
        new.spec.extended_resource_name = Some("example.com/gpu".to_owned());
        assert_eq!(
            fields(validate_device_class_update(&new, &old)),
            [] as [&str; 0]
        );
        // Changing one list re-validates that list only.
        let mut selectors_changed = old.clone();
        selectors_changed
            .spec
            .selectors
            .push(rk_api_resource::DeviceSelector::default());
        assert_eq!(
            fields(validate_device_class_update(&selectors_changed, &old)),
            [
                "spec.selectors[0].cel.expression: Too long: may not be more than 10240 bytes",
                "spec.selectors[1].cel: Required value",
            ]
        );
        let mut config_changed = old.clone();
        config_changed
            .spec
            .config
            .push(rk_api_resource::DeviceClassConfiguration::default());
        assert_eq!(
            fields(validate_device_class_update(&config_changed, &old)),
            [
                "spec.config[0].opaque.parameters: Too long: may not be more than 10240 bytes",
                "spec.config[1].opaque: Required value",
            ]
        );
    }
}
