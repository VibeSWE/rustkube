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
use std::sync::LazyLock;

use rk_admission::AdmissionObject;
use rk_api_core::template::drop_disabled_template_fields;
use rk_api_core::validation::compute_pod_qos;
use rk_api_meta::schema::Message;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, invalid_each, is_dns1123_subdomain,
    is_qualified_name, is_valid_label_value, name_is_dns_subdomain, validate_annotations,
    validate_declared_immutable, validate_dns1123_label, validate_dns1123_subdomain,
    validate_label_name, validate_labels, validate_object_meta, validate_object_meta_update,
};
use rk_api_meta::{ListMeta, ObjectMeta, Quantity, Table, TypeMeta};
use rk_wire::{TableOptions, WireError};

use crate::registry::{self, ResourceDef};

/// Concrete Rust types of every registered kind (the `with_kind!` targets).
pub mod types {
    /// `resource.k8s.io/v1beta2` views of the `v1` kinds.
    pub use super::resource::v1beta2::{
        DeviceClassV1Beta2, DeviceTaintRuleV1Beta2, ResourceClaimTemplateV1Beta2,
        ResourceClaimV1Beta2, ResourceSliceV1Beta2,
    };
    pub use rk_api_admissionregistration::{
        MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, MutatingWebhookConfiguration,
        ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
        ValidatingWebhookConfiguration,
    };
    pub use rk_api_apiextensions::CustomResourceDefinition;
    pub use rk_api_apiregistration::APIService;
    pub use rk_api_apps::{ControllerRevision, DaemonSet, Deployment, ReplicaSet, StatefulSet};
    pub use rk_api_autoscaling::HorizontalPodAutoscaler;
    /// `autoscaling/v2` `HorizontalPodAutoscaler` (the storage version).
    pub use rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler as HorizontalPodAutoscalerV2;
    pub use rk_api_batch::{CronJob, Job};
    pub use rk_api_certificates::{
        CertificateSigningRequest, ClusterTrustBundle, PodCertificateRequest,
    };
    pub use rk_api_coordination::Lease;
    pub use rk_api_core::{
        ConfigMap, Endpoints, Event, LimitRange, Namespace, Node, PersistentVolume,
        PersistentVolumeClaim, Pod, PodTemplate, ReplicationController, ResourceQuota, Secret,
        Service, ServiceAccount,
    };
    pub use rk_api_discovery::EndpointSlice;
    /// `events.k8s.io/v1` `Event` (distinct Rust type from core `v1` `Event`).
    pub use rk_api_events::Event as EventV1;
    pub use rk_api_flowcontrol::{FlowSchema, PriorityLevelConfiguration};
    pub use rk_api_networking::{IPAddress, Ingress, IngressClass, NetworkPolicy, ServiceCIDR};
    pub use rk_api_node::RuntimeClass;
    pub use rk_api_policy::PodDisruptionBudget;
    pub use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
    pub use rk_api_resource::{
        DeviceClass, DeviceTaintRule, ResourceClaim, ResourceClaimTemplate, ResourceSlice,
    };
    pub use rk_api_scheduling::PriorityClass;
    pub use rk_api_storage::{
        CSIDriver, CSINode, CSIStorageCapacity, StorageClass, VolumeAttachment,
        VolumeAttributesClass,
    };
    pub use rk_api_storagemigration::StorageVersionMigration;
}

use types::*;

mod network_warnings;

// These paths are immutable across requests, including for successful updates.
static METADATA_PATH: LazyLock<FieldPath> = LazyLock::new(|| FieldPath::new("metadata"));
static ANNOTATIONS_PATH: LazyLock<FieldPath> = LazyLock::new(|| METADATA_PATH.child("annotations"));
static STATUS_PATH: LazyLock<FieldPath> = LazyLock::new(|| FieldPath::new("status"));

/// Upstream `rest.GarbageCollectionPolicy`
/// (`k8s.io/apiserver/pkg/registry/rest/delete.go`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GarbageCollectionPolicy {
    /// Default (`rest.DeleteDependents`): background deletion unless the
    /// client or object finalizers request otherwise.
    DeleteDependents,
    /// `rest.OrphanDependents`: a DELETE with no explicit propagation policy
    /// (and neither GC finalizer on the object) adds the `orphan` finalizer
    /// (`core/v1` `ReplicationController`, `batch/v1` `Job`).
    OrphanDependents,
    /// `rest.Unsupported`: the store does not support GC finalizers (`Event`).
    Unsupported,
}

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

/// An admission policy or binding whose writes need parameter-read
/// authorization (`spec.paramKind` on policies, `spec.paramRef` on bindings).
#[derive(Clone, Copy, Debug)]
pub enum AdmissionParamObject<'a> {
    /// `validatingadmissionpolicies`.
    ValidatingPolicy(&'a ValidatingAdmissionPolicy),
    /// `mutatingadmissionpolicies`.
    MutatingPolicy(&'a MutatingAdmissionPolicy),
    /// `validatingadmissionpolicybindings`.
    ValidatingBinding(&'a ValidatingAdmissionPolicyBinding),
    /// `mutatingadmissionpolicybindings`.
    MutatingBinding(&'a MutatingAdmissionPolicyBinding),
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
    /// selector and pod-template labels, or a Namespace name label. Runs once the name is known and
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

    /// The clock-dependent part of main-resource `PrepareForUpdate` (run
    /// right after [`Self::prepare_for_update`], before the generation
    /// check, with the request time), e.g. a `DeviceTaintRule`'s
    /// `spec.taint.timeAdded` bump when the effect changes.
    fn stamp_update_time(&mut self, _old: &Self, _now: rk_api_meta::Time) {}

    /// Normalizes a freshly decoded **stored** object before anything reads
    /// it (GET / LIST / WATCH, the PATCH base and the `old` object of an
    /// update), e.g. legacy `Secret.stringData` folded into `data`.
    fn normalize_stored(&mut self) {}

    /// Whether decoding only protobuf field 1 (`metadata: ObjectMeta`) yields
    /// the exact same `ObjectMeta` as `decode_from_storage`, `apply_defaults`,
    /// and `normalize_stored` (false for kinds whose read defaults or
    /// conversions mutate `metadata.labels` or `metadata.annotations`).
    const METADATA_ONLY_PROTO_DECODE: bool = true;

    /// Whether a canonical stored `k8s\0` protobuf envelope can be returned on
    /// `GET`/`LIST` after splicing `metadata.resourceVersion` without full
    /// typed decoding (`false` for kinds with read-side conversions,
    /// `normalize_stored`, or read decoration such as `Service`).
    const RAW_PROTO_PASSTHROUGH: bool = Self::METADATA_ONLY_PROTO_DECODE;

    /// Metadata view passed to `validate_common_fields` / status-update
    /// metadata checks. Defaults to [`Self::meta`]; `DaemonSet` strips
    /// `deprecated.daemonset.template.generation` to match upstream's internal
    /// `*apps.DaemonSet` (`pkg/apis/apps/v1/conversion.go:110-112`,
    /// `apimachinery/pkg/api/validation/objectmeta.go:61`).
    fn meta_for_validation(&self) -> Cow<'_, ObjectMeta> {
        Cow::Borrowed(self.meta())
    }

    /// The versioned -> internal conversion of a **request** object
    /// (`pkg/apis/core/v1/conversion.go`), run before field tracking so a
    /// non-apply write owns the fields that are actually stored: Secret
    /// `stringData` becomes `data`, and `DaemonSet` materializes
    /// `deprecated.daemonset.template.generation` (`"0"` when omitted).
    fn convert_incoming(&mut self) {}

    /// The main resource strategy's reset fields (`GetResetFields`), when it
    /// differs from the default (`Exclude(["status"])` for kinds with a status
    /// subresource, else `All`). E.g. CSR resets both `spec` and `status`
    /// (`pkg/registry/certificates/certificates/strategy.go:55-68`).
    const MAIN_RESET: Option<&'static [&'static [&'static str]]> = None;

    /// Scheme defaulting of a **request** object that depends on the request
    /// time (run right after [`Self::convert_incoming`], before field
    /// tracking, on CREATE and UPDATE), together with the
    /// [`Self::apply_defaults`] an in-process caller's typed object has not
    /// seen yet: `resource.k8s.io` requests are validated as defaulted, and
    /// a `ResourceSlice` device taint without `timeAdded` gets the request
    /// time.
    fn default_incoming(&mut self, _now: rk_api_meta::Time) {}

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

    /// `/status` `PrepareForUpdate` steps that run on the object the write
    /// will store, after the generic status / metadata reset (e.g. a
    /// DaemonSet keeps its stored `templateGeneration` annotation).
    fn finish_status_update(&mut self, _old: &Self) {}

    /// The versioned -> internal conversion of a decoded **request** body
    /// failing (`<Kind> in version "<v>" cannot be handled as a <Kind>:
    /// <err>`, 400): `Err(err)` when the body cannot convert (e.g. a
    /// DaemonSet `deprecated.daemonset.template.generation` that is not an
    /// integer).
    fn check_incoming(&self) -> Result<(), String> {
        Ok(())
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

    /// Whether the upstream strategy embeds `rest.DeclarativeValidation`
    /// (every in-tree registry this server serves does; the apiextensions
    /// and kube-aggregator stores do not). Its handwritten errors then pass
    /// through `validate.FilterCoveredHandwrittenErrors`, whose
    /// `ErrorList.Filter` drops repeated messages
    /// (`apiserver/pkg/registry/rest/validate.go:421`):
    /// [`ErrorList::dedup_by_message`].
    const DECLARATIVE_VALIDATION: bool = true;

    /// `Validate`.
    fn validate(&self) -> ErrorList {
        validate_meta::<Self>(self.meta())
    }

    /// `ValidateUpdate`.
    fn validate_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &METADATA_PATH)
    }

    /// API-level deprecation warning (`Warning: 299 - "<msg>"`) emitted on
    /// every REST request against this kind (e.g. `v1 Endpoints` in v1.33+).
    const DEPRECATION_WARNING: Option<&'static str> = None;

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

    /// Status subresources have a separate warning strategy from main updates.
    fn warnings_on_status_update(&self) -> Vec<String> {
        Vec::new()
    }

    /// `PrepareForUpdate` of a spec-writing subresource
    /// ([`crate::pipeline::UpdateMode::EphemeralContainers`] /
    /// [`crate::pipeline::UpdateMode::Resize`]): every change the
    /// subresource does not own is replaced by `old`'s value. The default
    /// (no such subresource) keeps nothing of the request.
    fn prepare_spec_subresource(&mut self, old: &Self, _mode: crate::pipeline::UpdateMode) {
        let rv = core::mem::take(&mut self.meta_mut().resource_version);
        *self = old.clone();
        self.meta_mut().resource_version = rv;
    }

    /// `ValidateUpdate` of a spec-writing subresource (see
    /// [`Self::prepare_spec_subresource`]).
    fn validate_spec_subresource(
        &self,
        old: &Self,
        _mode: crate::pipeline::UpdateMode,
    ) -> ErrorList {
        self.validate_update(old)
    }

    /// `/status` `ValidateUpdate` (`ValidateObjectMetaUpdate` plus the
    /// kind's status rules, e.g. non-negative replica counts).
    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &METADATA_PATH)
    }

    /// `namespaces/finalize` `ValidateUpdate`.
    fn validate_finalize_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &METADATA_PATH)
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
        validate_object_meta_update(self.meta(), old.meta(), &METADATA_PATH)
    }

    /// `/ephemeralcontainers` `PrepareForUpdate`: `self` is a copy of the stored
    /// object; adopt only `spec.ephemeralContainers` from `new` and drop
    /// default-disabled pod fields relative to `old`.
    fn adopt_ephemeral_containers(&mut self, _new: &Self, _old: &Self) {}

    /// `/ephemeralcontainers` `ValidateUpdate`.
    fn validate_ephemeral_containers_update(&self, old: &Self) -> ErrorList {
        validate_object_meta_update(self.meta(), old.meta(), &METADATA_PATH)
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

    /// [`Self::signer_permission`] for CREATE: `Some((verb, signerName))`
    /// when creating `self` additionally requires `verb` on
    /// `certificates.k8s.io` `signers/<signerName>` (upstream
    /// `ClusterTrustBundleAttest`: `attest`).
    fn create_signer_permission(&self) -> Option<(&'static str, &str)> {
        None
    }

    /// Namespace-lifecycle delete state ([`LifecycleDelete::Generic`] for
    /// every kind but `Namespace`).
    fn lifecycle_delete(&self) -> LifecycleDelete {
        LifecycleDelete::Generic
    }

    /// Applies [`LifecycleDelete::StartTerminating`] (`Namespace` and
    /// `CustomResourceDefinition`): the first DELETE's update callback, which
    /// a write conflict re-runs on the fresh object, so an existing
    /// `deletionTimestamp` is kept (namespace `storage.go:189-192`, CRD
    /// `etcd.go:137-141`).
    fn start_terminating(&mut self, _now: rk_api_meta::Time) {}

    /// The RBAC view of this object (RBAC kinds only).
    fn rbac(&self) -> Option<RbacObject<'_>> {
        None
    }

    /// The `resource.k8s.io` view of this object, for the strategy checks
    /// that read the namespace or consult the authorizer (`ResourceClaim`
    /// and `ResourceClaimTemplate` only).
    fn dra(&self) -> Option<crate::dra::DraObject<'_>> {
        None
    }

    /// The admission policy / binding view of this object for parameter-read
    /// authorization checks.
    fn admission_param(&self) -> Option<AdmissionParamObject<'_>> {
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

    /// Read-only `APIService` view (`APIService` only): a create of an
    /// external `v1beta1.metrics.k8s.io` replaces the local built-in one
    /// ([`crate::aggregation::builtin_metrics_takeover`]).
    fn api_service(&self) -> Option<&APIService> {
        None
    }

    /// `DefaultGarbageCollectionPolicy`
    /// (`k8s.io/apiserver/pkg/registry/rest/delete.go`):
    /// * `core/v1` `ReplicationController` (`pkg/registry/core/replicationcontroller/strategy.go:60-72`)
    ///   and `batch/v1` `Job` (`pkg/registry/batch/job/strategy.go:62-74`) return
    ///   `OrphanDependents`.
    /// * `core/v1` and `events.k8s.io/v1` `Event` (`pkg/registry/core/event/strategy.go:47-49`)
    ///   return `Unsupported`.
    /// * All other served v1 kinds return `DeleteDependents`.
    const GC_POLICY: GarbageCollectionPolicy = GarbageCollectionPolicy::DeleteDependents;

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
/// replaced on `/status` updates. `(template)` also runs
/// `pod.DropDisabledTemplateFields` on `spec.template`.
macro_rules! status_kind {
    (template) => {
        fn prepare_for_create(&mut self) {
            self.status = Default::default();
            drop_disabled_template_fields(&mut self.spec.template, None);
        }

        fn prepare_for_update(&mut self, old: &Self) {
            self.status.clone_from(&old.status);
            drop_disabled_template_fields(&mut self.spec.template, Some(&old.spec.template));
        }

        fn adopt_status(&mut self, new: &Self) {
            self.status.clone_from(&new.status);
        }
    };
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
            rk_api_meta::semantic_eq(&self.spec, &old.spec)
        }
    };
}

macro_rules! printer_table {
    ($printer:ident) => {
        fn table(
            items: &[Self],
            list: Option<&ListMeta>,
            opts: &TableOptions,
        ) -> Result<Table, WireError> {
            crate::table::$printer(items, list, opts)
        }
    };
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

fn bool_str(b: bool) -> Cow<'static, str> {
    Cow::Borrowed(if b { "true" } else { "false" })
}

/// Upstream `podStrategy.WarningsOnCreate` (`pkg/registry/core/pod/strategy.go:132`)
/// and `podutil.GetWarningsForPod` (`pkg/api/pod/warnings.go`):
/// non-DNS1123-label names, deprecated Pod annotations, and legacy seccomp
/// annotations without an accompanying `seccompProfile` field.
fn pod_warnings_on_create(pod: &Pod) -> Vec<String> {
    let mut warnings = Vec::new();
    let name = &pod.metadata.name;
    if !name.is_empty() && !is_dns1123_label_str(name) {
        warnings.push(
            "metadata.name: this is used in the Pod's hostname, which can result in surprising behavior; a DNS label is recommended: [a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-', and must start and end with an alphanumeric character (e.g. 'my-name',  or '123-abc', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?')]".to_owned(),
        );
    }
    let Some(anns) = pod.metadata.annotations.as_ref() else {
        return warnings;
    };
    const DEPRECATED_ANNOTATIONS: [(&str, &str); 3] = [
        (
            "scheduler.alpha.kubernetes.io/critical-pod",
            "non-functional in v1.16+; use the \"priorityClassName\" field instead",
        ),
        (
            "security.alpha.kubernetes.io/sysctls",
            "non-functional in v1.11+; use the \"sysctls\" field instead",
        ),
        (
            "security.alpha.kubernetes.io/unsafe-sysctls",
            "non-functional in v1.11+; use the \"sysctls\" field instead",
        ),
    ];
    for &(key, msg) in &DEPRECATED_ANNOTATIONS {
        if anns.contains_key(key) {
            warnings.push(format!("metadata.annotations[{key:?}]: {msg}"));
        }
    }
    const SECCOMP_POD_KEY: &str = "seccomp.security.alpha.kubernetes.io/pod";
    const SECCOMP_CONTAINER_PREFIX: &str = "container.seccomp.security.alpha.kubernetes.io/";
    let pod_has_seccomp = pod
        .spec
        .security_context
        .as_deref()
        .is_some_and(|sc| sc.seccomp_profile.is_some());
    if !pod_has_seccomp && anns.contains_key(SECCOMP_POD_KEY) {
        warnings.push(format!(
            "metadata.annotations[{SECCOMP_POD_KEY:?}]: non-functional in v1.27+; use the \"seccompProfile\" field instead"
        ));
    }
    for k in anns.keys() {
        if let Some(cname) = k.strip_prefix(SECCOMP_CONTAINER_PREFIX) {
            let has_field = pod
                .spec
                .containers
                .as_deref()
                .unwrap_or_default()
                .iter()
                .chain(&pod.spec.init_containers)
                .find(|c| c.name == cname)
                .and_then(|c| c.security_context.as_deref())
                .is_some_and(|sc| sc.seccomp_profile.is_some());
            if !has_field {
                warnings.push(format!(
                    "metadata.annotations[{k:?}]: non-functional in v1.27+; use the \"seccompProfile\" field instead"
                ));
            }
        }
    }
    warnings
}

fn is_dns1123_label_str(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    let is_alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    b.first().copied().is_some_and(is_alnum)
        && b.last().copied().is_some_and(is_alnum)
        && b.iter().all(|&c| is_alnum(c) || c == b'-')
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

    fn warnings_on_create(&self) -> Vec<String> {
        pod_warnings_on_create(self)
    }

    fn prepare_for_create(&mut self) {
        rk_api_core::template::drop_disabled_pod_spec_fields(&mut self.spec, None);
        rk_api_core::defaults::default_pod_level_resources(self);
        self.status = rk_api_core::PodStatus {
            phase: "Pending".to_owned(),
            qos_class: compute_pod_qos(&self.spec).to_owned(),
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
        // `mutateTopologySpreadConstraints` (`pkg/registry/core/pod/strategy.go:99,932-948`):
        // merge pod label values for `matchLabelKeys` into `labelSelector.matchExpressions`
        // before `ValidatePodCreate`. Both `MatchLabelKeysInPodTopologySpread` and
        // `MatchLabelKeysInPodTopologySpreadSelectorMerge` are on in v1.38.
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
        // `PodLevelResourcesFixDefaulting`: keep existing pod-level resources
        // for clients that completely drop `spec.resources` on update. They
        // are not defaulted again: only `pods/resize` may change them.
        if self.spec.resources.is_none() && old.spec.resources.is_some() {
            self.spec.resources.clone_from(&old.spec.resources);
        }
        rk_api_core::template::drop_disabled_pod_spec_fields(&mut self.spec, Some(&old.spec));
    }

    fn adopt_ephemeral_containers(&mut self, new: &Self, old: &Self) {
        self.spec
            .ephemeral_containers
            .clone_from(&new.spec.ephemeral_containers);
        rk_api_core::template::drop_disabled_pod_spec_fields(&mut self.spec, Some(&old.spec));
    }

    fn validate_ephemeral_containers_update(&self, old: &Self) -> ErrorList {
        rk_api_core::validation::validate_pod_ephemeral_containers_update(self, old)
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    fn finish_status_update(&mut self, old: &Self) {
        rk_api_core::validation::prepare_pod_status_update(&mut self.status, &old.status);
    }

    /// `podEphemeralContainersStrategy` / `podResizeStrategy`
    /// `PrepareForUpdate`.
    fn prepare_spec_subresource(&mut self, old: &Self, mode: crate::pipeline::UpdateMode) {
        if mode == crate::pipeline::UpdateMode::Resize {
            rk_api_core::validation::drop_non_resize_updates(self, old);
        } else {
            rk_api_core::validation::drop_non_ephemeral_container_updates(self, old);
        }
        rk_api_core::template::drop_disabled_pod_spec_fields(&mut self.spec, Some(&old.spec));
    }

    /// `ValidatePodEphemeralContainersUpdate` / `ValidatePodResize`.
    fn validate_spec_subresource(
        &self,
        old: &Self,
        mode: crate::pipeline::UpdateMode,
    ) -> ErrorList {
        if mode == crate::pipeline::UpdateMode::Resize {
            rk_api_core::validation::validate_pod_resize(self, old)
        } else {
            rk_api_core::validation::validate_pod_ephemeral_containers_update(self, old)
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

    /// `ValidatePodStatusUpdate`: generic `ValidateObjectMetaUpdate`,
    /// Pod-specific annotation update validation (`pod-deletion-cost` with
    /// `pkg/api/pod/util.go:498` compatibility for pre-existing invalid values,
    /// mirror-pod and legacy AppArmor annotation immutability), rejection of
    /// terminal-to-active phase transitions (`Succeeded`/`Failed` ->
    /// non-terminal), and the core Pod status and container transition checks.
    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let mut errs = validate_object_meta_update(&self.metadata, &old.metadata, &METADATA_PATH);
        errs.append(
            rk_api_core::validation::validate_pod_specific_annotation_updates(
                self,
                old,
                &ANNOTATIONS_PATH,
            ),
        );
        if matches!(old.status.phase.as_str(), "Succeeded" | "Failed")
            && !matches!(self.status.phase.as_str(), "Succeeded" | "Failed")
        {
            errs.push(FieldError::invalid(
                &STATUS_PATH.child("phase"),
                self.status.phase.as_str(),
                "cannot transition from terminal phase to non-terminal phase",
            ));
        }
        errs.append(rk_api_core::validation::validate_pod_status_update(
            &self.status,
            &old.status,
            &self.spec,
            &STATUS_PATH,
        ));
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
    fn warnings_on_create(&self) -> Vec<String> {
        network_warnings::service(self)
    }

    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        network_warnings::service(self)
    }

    fn warnings_on_status_update(&self) -> Vec<String> {
        network_warnings::load_balancer_status(
            self.status.load_balancer.ingress.iter().map(|entry| entry.ip.as_str()),
        )
    }

    const RAW_PROTO_PASSTHROUGH: bool = false;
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
    const DEPRECATION_WARNING: Option<&'static str> =
        Some("v1 Endpoints is deprecated in v1.33+; use discovery.k8s.io/v1 EndpointSlice");
    defaults!(rk_api_core::defaults::apply_defaults_endpoints);
    validators!(
        rk_api_core::validation::validate_endpoints,
        rk_api_core::validation::validate_endpoints_update
    );
    fn warnings_on_create(&self) -> Vec<String> {
        network_warnings::endpoints(self)
    }

    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        network_warnings::endpoints(self)
    }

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

    const RAW_PROTO_PASSTHROUGH: bool = false;

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        (label == "type").then_some(Cow::Borrowed(self.type_.as_str()))
    }
});

/// Canonicalizes `ServiceAccount.secrets[]` entries to `{name}` only,
/// matching upstream `pkg/registry/core/serviceaccount/strategy.go` (`cleanSecretReferences`).
fn canonicalize_service_account_secrets(sa: &mut ServiceAccount) {
    for secret in &mut sa.secrets {
        let name = core::mem::take(&mut secret.name);
        *secret = rk_api_core::ObjectReference {
            name,
            ..rk_api_core::ObjectReference::default()
        };
    }
}

fn has_mountable_secrets_annotation(sa: &ServiceAccount) -> bool {
    sa.metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(rk_admission::ENFORCE_MOUNTABLE_SECRETS_ANNOTATION))
}

api_kind!(ServiceAccount, rk_api_core::ServiceAccountList, SERVICEACCOUNTS {
    validators!(
        rk_api_core::validation::validate_service_account,
        rk_api_core::validation::validate_service_account_update
    );
    printer_table!();
    admission_variant!(ServiceAccount);

    fn warnings_on_create(&self) -> Vec<String> {
        if has_mountable_secrets_annotation(self) {
            vec![format!("metadata.annotations[{}]: deprecated in v1.32+; prefer separate namespaces to isolate access to mounted secrets", rk_admission::ENFORCE_MOUNTABLE_SECRETS_ANNOTATION)]
        } else {
            Vec::new()
        }
    }

    fn warnings_on_update(&self, old: &Self) -> Vec<String> {
        if has_mountable_secrets_annotation(old) {
            Vec::new()
        } else {
            self.warnings_on_create()
        }
    }

    fn prepare_for_create(&mut self) {
        canonicalize_service_account_secrets(self);
    }

    fn prepare_for_update(&mut self, _old: &Self) {
        canonicalize_service_account_secrets(self);
    }
});

api_kind!(Namespace, rk_api_core::NamespaceList, NAMESPACES {
    const METADATA_ONLY_PROTO_DECODE: bool = false;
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

    fn prepare_named(&mut self, _renamed_from: Option<&str>) {
        rk_api_core::defaults::ensure_namespace_name_label(self);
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
        self.metadata.deletion_timestamp.get_or_insert(now);
        if self.status.phase != "Terminating" {
            "Terminating".clone_into(&mut self.status.phase);
        }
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

    /// `nodeStrategy.PrepareForCreate`: gated-off runtime-handler features
    /// are dropped.
    fn prepare_for_create(&mut self) {
        drop_node_cgroup_namespaces(&mut self.status, None);
    }

    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
    }

    fn adopt_status(&mut self, new: &Self) {
        let old = core::mem::take(&mut self.status);
        self.status.clone_from(&new.status);
        drop_node_cgroup_namespaces(&mut self.status, Some(&old));
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_core::validation::validate_node_status_update(self, old)
    }

    /// `nodeStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        (label == "spec.unschedulable").then(|| bool_str(self.spec.unschedulable))
    }
});

/// `node.dropDisabledRuntimeHandlerFeatures`: `cgroupNamespaces` is cleared
/// (`CgroupNamespacesSupport` is off) unless the stored Node reports it.
fn drop_node_cgroup_namespaces(
    status: &mut rk_api_core::NodeStatus,
    old: Option<&rk_api_core::NodeStatus>,
) {
    let in_use = old.is_some_and(|o| {
        o.runtime_handlers.iter().any(|h| {
            h.features
                .as_deref()
                .is_some_and(|f| f.cgroup_namespaces.is_some())
        })
    });
    if in_use {
        return;
    }
    for f in status
        .runtime_handlers
        .iter_mut()
        .filter_map(|h| h.features.as_deref_mut())
    {
        f.cgroup_namespaces = None;
    }
}

/// Annotation marking an API-enforced, irreversible reclaim transition on a
/// `Delete`-policy `PersistentVolume`. Once persisted, `reclaimPolicy` cannot
/// be changed (e.g. to `Retain`) and the marker cannot be cleared; conversely,
/// the marker can only be set on a `Delete` PV that is `Released` or deleting.
pub const PV_RECLAIM_IN_PROGRESS_ANNOTATION: &str = "local.csi.rustkube.io/reclaim-in-progress";

fn has_pv_reclaim_in_progress(meta: &ObjectMeta) -> bool {
    meta.annotations
        .as_ref()
        .and_then(|a| a.get(PV_RECLAIM_IN_PROGRESS_ANNOTATION))
        .is_some_and(|v| !v.is_empty())
}

/// Validates `PersistentVolume` creation: `PV_RECLAIM_IN_PROGRESS_ANNOTATION`
/// cannot be set on create.
#[must_use]
pub fn validate_pv_create(pv: &PersistentVolume) -> ErrorList {
    let mut errs = validate_meta::<PersistentVolume>(&pv.metadata);
    errs.append(pv_reclaim_marker_create_errors(pv));
    errs
}

/// The [`PV_RECLAIM_IN_PROGRESS_ANNOTATION`] rule of [`validate_pv_create`]
/// alone (no metadata validation).
fn pv_reclaim_marker_create_errors(pv: &PersistentVolume) -> ErrorList {
    let mut errs = ErrorList::new();
    if has_pv_reclaim_in_progress(&pv.metadata) {
        errs.push(FieldError::forbidden(
            &ANNOTATIONS_PATH,
            "local.csi.rustkube.io/reclaim-in-progress cannot be set on create",
        ));
    }
    errs
}

/// Validates `PersistentVolume` main updates: makes `Delete` reclaim an
/// API-enforced transition so either a `Retain` policy update wins (blocking
/// reclaim) or reclaim wins (rejecting any subsequent `Retain` policy change
/// or marker removal).
#[must_use]
pub fn validate_pv_update(new: &PersistentVolume, old: &PersistentVolume) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(pv_reclaim_marker_update_errors(new, old));
    errs
}

/// The [`PV_RECLAIM_IN_PROGRESS_ANNOTATION`] rules of [`validate_pv_update`]
/// alone (no metadata validation).
fn pv_reclaim_marker_update_errors(new: &PersistentVolume, old: &PersistentVolume) -> ErrorList {
    let mut errs = ErrorList::new();
    let old_reclaiming = has_pv_reclaim_in_progress(&old.metadata);
    let new_reclaiming = has_pv_reclaim_in_progress(&new.metadata);
    if !old_reclaiming && new_reclaiming {
        let eligible = old.spec.persistent_volume_reclaim_policy == "Delete"
            && new.spec.persistent_volume_reclaim_policy == "Delete"
            && (old.status.phase == "Released" || old.metadata.deletion_timestamp.is_some());
        if !eligible {
            errs.push(FieldError::forbidden(
                &ANNOTATIONS_PATH,
                "local.csi.rustkube.io/reclaim-in-progress can only be set on a Released or deleting Delete-policy PersistentVolume",
            ));
        }
    } else if old_reclaiming {
        if !new_reclaiming {
            errs.push(FieldError::forbidden(
                &ANNOTATIONS_PATH,
                "local.csi.rustkube.io/reclaim-in-progress cannot be removed once reclaim has started",
            ));
        }
        if new.spec.persistent_volume_reclaim_policy != old.spec.persistent_volume_reclaim_policy {
            errs.push(FieldError::forbidden(
                &FieldPath::new("spec").child("persistentVolumeReclaimPolicy"),
                "persistentVolumeReclaimPolicy is immutable while reclaim is in progress",
            ));
        }
    }
    errs
}

/// Validates `PersistentVolume` `/status` updates: metadata stays writable
/// under `STATUS_RESET`, so `/status` must never add or remove
/// `PV_RECLAIM_IN_PROGRESS_ANNOTATION`.
#[must_use]
pub fn validate_pv_status_update(new: &PersistentVolume, old: &PersistentVolume) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    if has_pv_reclaim_in_progress(&new.metadata) != has_pv_reclaim_in_progress(&old.metadata) {
        errs.push(FieldError::forbidden(
            &ANNOTATIONS_PATH,
            "local.csi.rustkube.io/reclaim-in-progress cannot be added or removed via /status",
        ));
    }
    errs
}

api_kind!(PersistentVolume, rk_api_core::PersistentVolumeList, PERSISTENTVOLUMES {
    defaults!(rk_api_core::defaults::apply_defaults_persistent_volume);
    printer_table!();
    status_kind!();

    /// `persistentvolumeStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    /// Upstream `ValidatePersistentVolume` plus the API-enforced
    /// [`PV_RECLAIM_IN_PROGRESS_ANNOTATION`] rule ([`validate_pv_create`]).
    fn validate(&self) -> ErrorList {
        let mut errs = rk_api_core::validation::validate_persistent_volume(self);
        errs.append(pv_reclaim_marker_create_errors(self));
        errs
    }

    /// Upstream `ValidatePersistentVolumeUpdate` plus the API-enforced
    /// [`PV_RECLAIM_IN_PROGRESS_ANNOTATION`] transition ([`validate_pv_update`]).
    fn validate_update(&self, old: &Self) -> ErrorList {
        let mut errs = rk_api_core::validation::validate_persistent_volume_update(self, old);
        errs.append(pv_reclaim_marker_update_errors(self, old));
        errs
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_pv_status_update(self, old)
    }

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
/// GA since v1.34). `volumeAttributesClassName` may not be cleared once
/// `status.currentVolumeAttributesClassName` is set.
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
            // Missing `old.status.capacity.storage` is the zero quantity in
            // upstream Go (a zero `resource.Quantity`), not a forbidden shrink.
            let zero = Quantity::default();
            let cap = storage_request(old.status.capacity.as_ref()).unwrap_or(&zero);
            if !n.cmp(cap).is_gt() {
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
    // Upstream reports this field separately from the general spec error.
    if new.spec.volume_mode != old.spec.volume_mode {
        errs.push(FieldError::immutable(
            &FieldPath::new("volumeMode"),
            BadValue::opt_str(new.spec.volume_mode.as_deref()),
        ));
    }
    // Once a class was applied it can be changed but not removed.
    if old.status.current_volume_attributes_class_name.is_some()
        && new.spec.volume_attributes_class_name != old.spec.volume_attributes_class_name
    {
        let detail = match new.spec.volume_attributes_class_name.as_deref() {
            None => Some(
                "update to nil is forbidden when status.currentVolumeAttributesClassName is not nil",
            ),
            Some("") => Some(
                "update to empty string is forbidden when status.currentVolumeAttributesClassName is not nil",
            ),
            Some(_) => None,
        };
        if let Some(detail) = detail {
            errs.push(FieldError::forbidden(
                &FieldPath::new("spec").child("volumeAttributesClassName"),
                detail,
            ));
        }
    }
    errs
}

/// `ClaimResourceStatus` values accepted in
/// `status.allocatedResourceStatuses` (upstream `resizeStatusSet`, sorted).
const PVC_RESIZE_STATUSES: [&str; 5] = [
    "ControllerResizeInfeasible",
    "ControllerResizeInProgress",
    "NodeResizeInfeasible",
    "NodeResizeInProgress",
    "NodeResizePending",
];

/// `helper.IsNativeResource`: unqualified names and `kubernetes.io/...`.
fn is_native_pvc_resource(name: &str) -> bool {
    !name.contains('/') || name.contains("kubernetes.io/")
}

/// Upstream `validatePersistentVolumeClaimResourceKey`: a qualified name and,
/// for native resources, only `storage`.
fn validate_pvc_resource_key(value: &str, path: &FieldPath, errs: &mut ErrorList) {
    let msgs = is_qualified_name(value);
    if !msgs.is_empty() {
        for m in msgs {
            errs.push(FieldError::invalid(path, value, m));
        }
        return;
    }
    if is_native_pvc_resource(value) && value != "storage" {
        errs.push(FieldError::not_supported(path, value, &["storage"]));
    }
}

/// Upstream `ValidatePersistentVolumeClaimStatusUpdate`
/// (`RecoverVolumeExpansionFailure` is GA): metadata update, non-negative
/// capacity, and `allocatedResourceStatuses` values / `allocatedResources`
/// resource keys and non-negative quantities.
#[must_use]
pub fn validate_pvc_status_update(
    new: &PersistentVolumeClaim,
    old: &PersistentVolumeClaim,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let sp = FieldPath::new("status");
    validate_non_negative_resources(
        new.status.capacity.as_ref(),
        &sp.child("capacity"),
        &mut errs,
    );
    if let Some(statuses) = new.status.allocated_resource_statuses.as_ref() {
        let path = sp.child("allocatedResourceStatuses");
        for (key, value) in statuses {
            validate_pvc_resource_key(key, &path, &mut errs);
            if !PVC_RESIZE_STATUSES.contains(&value.as_str()) {
                errs.push(FieldError::not_supported(
                    &path,
                    key.as_str(),
                    &PVC_RESIZE_STATUSES,
                ));
            }
        }
    }
    if let Some(resources) = new.status.allocated_resources.as_ref() {
        let path = sp.child("allocatedResources");
        let zero = Quantity::default();
        for (key, q) in resources {
            let mut key_errs = ErrorList::new();
            validate_pvc_resource_key(key, &path, &mut key_errs);
            if !key_errs.is_empty() {
                errs.append(key_errs);
                continue;
            }
            if *q < zero {
                errs.push(FieldError::invalid(
                    &path.key(key),
                    q.as_str(),
                    "must be greater than or equal to 0",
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

    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
    }

    /// `DropDisabledFieldsFromStatus`: `healthStatus` is dropped
    /// (`CSIVolumeHealth` is off) unless the stored claim has one.
    fn adopt_status(&mut self, new: &Self) {
        let in_use = self.status.health_status.is_some();
        self.status.clone_from(&new.status);
        if !in_use {
            self.status.health_status = None;
        }
    }

    /// `persistentvolumeclaimStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    fn validate(&self) -> ErrorList {
        validate_pvc_create(self)
    }

    fn validate_update(&self, old: &Self) -> ErrorList {
        validate_pvc_update(self, old)
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_pvc_status_update(self, old)
    }

    fn prepare_for_create(&mut self) {
        self.status = rk_api_core::PersistentVolumeClaimStatus {
            phase: "Pending".to_owned(),
            ..Default::default()
        };
    }
});

api_kind!(Event, rk_api_core::EventList, EVENTS {
    const RAW_PROTO_PASSTHROUGH: bool = false;
    /// `eventStrategy.DefaultGarbageCollectionPolicy`
    /// (`pkg/registry/core/event/strategy.go:47-49`): `rest.Unsupported`.
    const GC_POLICY: GarbageCollectionPolicy = GarbageCollectionPolicy::Unsupported;
    validators!(
        rk_api_events::validation::validate_core_event,
        rk_api_events::validation::validate_core_event_update
    );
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
            Ok(core) => Ok(core),
            Err(primary_err) => rk_wire::decode_protobuf::<EventV1>(raw, opts)
                .map(event_v1_to_core)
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
                    .map(event_v1_to_core),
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

    /// Only on create: upstream `WarningsOnUpdate` returns none, for the main
    /// resource and `/status`.
    fn warnings_on_create(&self) -> Vec<String> {
        resource_quota_warnings_on_create(self)
    }
});

/// Upstream `resourcequotaStrategy.WarningsOnCreate`
/// (`pkg/registry/core/resourcequota/strategy.go`, Kubernetes v1.38.0): a
/// request quota above the limit quota of the same resource. The bare `cpu`
/// and `memory` names count only when their `requests.` name is absent.
fn resource_quota_warnings_on_create(quota: &rk_api_core::ResourceQuota) -> Vec<String> {
    const CHECKED: [(&str, Option<&str>, &str); 4] = [
        ("requests.cpu", Some("cpu"), "limits.cpu"),
        ("requests.memory", Some("memory"), "limits.memory"),
        ("requests.storage", None, "limits.storage"),
        (
            "requests.ephemeral-storage",
            None,
            "limits.ephemeral-storage",
        ),
    ];
    let Some(hard) = quota.spec.hard.as_ref() else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    for (prefixed, bare, limit_name) in CHECKED {
        let Some((request_name, request)) = [Some(prefixed), bare]
            .into_iter()
            .flatten()
            .find_map(|name| hard.get(name).map(|q| (name, q)))
        else {
            continue;
        };
        if let Some(limit) = hard.get(limit_name).filter(|limit| request > *limit) {
            warnings.push(format!(
                "ResourceQuota {request_name} ({request}) should be less than {limit_name} ({limit})"
            ));
        }
    }
    warnings
}

/// Upstream `ValidateResourceQuota` / `ValidateResourceQuotaUpdate` /
/// `ValidateResourceQuotaStatusUpdate` (`pkg/apis/core/validation`,
/// Kubernetes v1.38.0): resource names valid for quota, non-negative
/// (and, for counted resources, integral) quantities in `spec.hard`,
/// `status.hard` and `status.used`, known scopes valid for every hard
/// resource, scope-selector operators and value counts, no conflicting
/// scopes, and immutable `spec.scopes`. An update does not check a quantity
/// again that the stored object already holds under the same name.
pub mod quota_validation {
    use std::collections::{BTreeMap, BTreeSet};

    use rk_api_core::validation::validate_resource_quantity_value;
    use rk_api_core::{ResourceQuota, ResourceQuotaSpec, ScopedResourceSelectorRequirement};
    use rk_api_meta::Quantity;
    use rk_api_meta::validation::{
        BadValue, ErrorList, FieldError, FieldPath, is_qualified_name, json_quote,
        json_string_list, validate_object_meta_update,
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

    fn is_quota_hugepage(name: &str) -> bool {
        name.starts_with("hugepages-") || name.starts_with("requests.hugepages-")
    }

    fn is_standard_quota_resource(name: &str) -> bool {
        STANDARD_QUOTA_RESOURCES.contains(&name) || is_quota_hugepage(name)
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

    /// A named string type (`core.ResourceName`, `core.ResourceQuotaScope`,
    /// `core.ScopeSelectorOperator`): `Error.ErrorBody` prints only a plain
    /// `string` with `%q` and everything else through `json.Marshal`.
    fn named_string(s: &str) -> BadValue {
        BadValue::GoSyntax(json_quote(s))
    }

    /// `json.Marshal` of a string-typed slice. An empty list is a nil slice
    /// (`null`) here, since the decoded object does not tell the two apart.
    fn json_list(items: &[String]) -> BadValue {
        BadValue::string_list((!items.is_empty()).then_some(items))
    }

    /// `json.Marshal` of the internal `core.ScopeSelector`, whose fields have
    /// no JSON tags and so keep their Go names.
    fn json_selector(exprs: &[ScopedResourceSelectorRequirement]) -> BadValue {
        let reqs: Vec<String> = exprs
            .iter()
            .map(|r| {
                let values = if r.values.is_empty() {
                    "null".to_owned()
                } else {
                    json_string_list(&r.values)
                };
                format!(
                    "{{\"ScopeName\":{},\"Operator\":{},\"Values\":{values}}}",
                    json_quote(&r.scope_name),
                    json_quote(&r.operator)
                )
            })
            .collect();
        BadValue::GoSyntax(format!("{{\"MatchExpressions\":[{}]}}", reqs.join(",")))
    }

    /// `ValidateResourceQuotaResourceName` (`validateResourceName` plus the
    /// standard quota name check for unqualified names).
    fn validate_resource_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
        let msgs = is_qualified_name(name);
        if !msgs.is_empty() {
            for m in msgs {
                errs.push(FieldError::invalid(path, named_string(name), m));
            }
        } else if !(name.contains('/')
            || STANDARD_RESOURCES.contains(&name)
            || is_quota_hugepage(name))
        {
            errs.push(FieldError::invalid(
                path,
                named_string(name),
                "must be a standard resource type or fully qualified",
            ));
        }
        if !name.contains('/') && !is_standard_quota_resource(name) {
            errs.push(FieldError::invalid(
                path,
                named_string(name),
                "must be a standard resource for quota",
            ));
        }
    }

    type Hard = BTreeMap<String, Quantity>;

    /// `validateResourceQuotaResourceList`: a value that `stored` holds under
    /// the same name was accepted when it was stored.
    fn validate_list(
        list: Option<&Hard>,
        stored: [Option<&Hard>; 2],
        path: &FieldPath,
        errs: &mut ErrorList,
    ) {
        for (k, v) in list.into_iter().flatten() {
            let p = path.key(k);
            validate_resource_name(k, &p, errs);
            if !stored.into_iter().flatten().any(|s| s.get(k) == Some(v)) {
                errs.append(validate_resource_quantity_value(k, v, &p));
            }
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
                    json_list(&spec.scopes),
                    "unsupported scope",
                ));
            }
            for k in &hard {
                if is_standard_quota_resource(k) && !scope_valid_for_resource(scope, k) {
                    errs.push(FieldError::invalid(
                        &path,
                        json_list(&spec.scopes),
                        "unsupported scope applied to resource",
                    ));
                }
            }
            seen.insert(scope.as_str());
        }
        if conflicting(&seen) {
            errs.push(FieldError::invalid(
                &path,
                json_list(&spec.scopes),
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
                named_string(&req.scope_name),
                "unsupported scope",
            ));
        }
        for k in hard_keys(spec) {
            if is_standard_quota_resource(k) && !scope_valid_for_resource(&req.scope_name, k) {
                errs.push(FieldError::invalid(
                    path,
                    json_selector(exprs),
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
                named_string(&req.operator),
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
                    json_list(&req.values),
                    "must be no value when `operator` is 'Exist' or 'DoesNotExist' for scope selector",
                ));
            }
            "In" | "NotIn" | "Exists" | "DoesNotExist" => {}
            _ => errs.push(FieldError::invalid(
                &path.child("operator"),
                named_string(&req.operator),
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
                json_list(&spec.scopes),
                "conflicting scopes",
            ));
        }
    }

    /// `validateResourceQuotaSpec`.
    fn validate_spec(spec: &ResourceQuotaSpec, old_hard: Option<&Hard>) -> ErrorList {
        let path = FieldPath::new("spec");
        let mut errs = ErrorList::default();
        validate_list(
            spec.hard.as_ref(),
            [old_hard, None],
            &path.child("hard"),
            &mut errs,
        );
        validate_scopes(spec, &path, &mut errs);
        validate_scope_selector(spec, &path, &mut errs);
        errs
    }

    /// The quota controller copies `spec.hard` into `status.hard`, so a stored
    /// spec value counts as stored there too.
    fn validate_status(q: &ResourceQuota, old: Option<&ResourceQuota>, errs: &mut ErrorList) {
        let sp = FieldPath::new("status");
        let old_hard = old.and_then(|o| o.status.hard.as_ref());
        let old_spec = old.and_then(|o| o.spec.hard.as_ref());
        let old_used = old.and_then(|o| o.status.used.as_ref());
        validate_list(
            q.status.hard.as_ref(),
            [old_hard, old_spec],
            &sp.child("hard"),
            errs,
        );
        validate_list(
            q.status.used.as_ref(),
            [old_used, None],
            &sp.child("used"),
            errs,
        );
    }

    /// `ValidateResourceQuota`.
    #[must_use]
    pub fn validate(q: &ResourceQuota) -> ErrorList {
        let mut errs = validate_meta::<ResourceQuota>(&q.metadata);
        errs.append(validate_spec(&q.spec, None));
        validate_status(q, None, &mut errs);
        errs
    }

    /// `ValidateResourceQuotaUpdate`.
    #[must_use]
    pub fn validate_update(new: &ResourceQuota, old: &ResourceQuota) -> ErrorList {
        let mut errs =
            validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
        errs.append(validate_spec(&new.spec, old.spec.hard.as_ref()));
        let new_scopes: BTreeSet<&str> = new.spec.scopes.iter().map(String::as_str).collect();
        let old_scopes: BTreeSet<&str> = old.spec.scopes.iter().map(String::as_str).collect();
        if new_scopes != old_scopes {
            errs.push(FieldError::invalid(
                &FieldPath::new("spec").child("scopes"),
                json_list(&new.spec.scopes),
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
        validate_status(new, Some(old), &mut errs);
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

    /// Rules between the metadata and the status rules.
    fn extra(&mut self, errs: ErrorList) -> &mut Self {
        self.errs.append(errs);
        self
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
    const METADATA_ONLY_PROTO_DECODE: bool = false;
    admission_variant!(ReplicationController);
    defaults!(rk_api_core::defaults::apply_defaults_replication_controller);
    validators!(
        rk_api_core::validation::validate_replication_controller,
        rk_api_core::validation::validate_replication_controller_update
    );
    printer_table!();

    fn prepare_for_create(&mut self) {
        self.status = Default::default();
        if let Some(t) = self.spec.template.as_deref_mut() {
            drop_disabled_template_fields(t, None);
        }
    }

    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        if let Some(t) = self.spec.template.as_deref_mut() {
            drop_disabled_template_fields(t, old.spec.template.as_deref());
        }
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    /// `rcStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
    /// `rcStrategy.DefaultGarbageCollectionPolicy`
    /// (`pkg/registry/core/replicationcontroller/strategy.go:60-72`):
    /// `core/v1` orphans dependents by default for backward compatibility.
    const GC_POLICY: GarbageCollectionPolicy = GarbageCollectionPolicy::OrphanDependents;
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
        drop_disabled_template_fields(&mut self.template, None);
    }

    /// `podTemplateStrategy.PrepareForUpdate`
    /// (`pkg/registry/core/podtemplate/strategy.go:82`): drop disabled pod
    /// template fields before generation comparison and validation.
    fn prepare_for_update(&mut self, old: &Self) {
        drop_disabled_template_fields(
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

    /// `deploymentStrategy.PrepareForCreate`: `deployment.DropDisabledFields`
    /// clears `spec.scheduling` (`WorkloadWithDeployment` is off).
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
        self.spec.scheduling = None;
        drop_disabled_template_fields(&mut self.spec.template, None);
    }

    /// `deploymentStrategy.PrepareForUpdate`: a stored `spec.scheduling`
    /// stays writable.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        if old.spec.scheduling.is_none() {
            self.spec.scheduling = None;
        }
        drop_disabled_template_fields(&mut self.spec.template, Some(&old.spec.template));
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    /// `deploymentStatusStrategy`: `spec` and `metadata.labels` are reset;
    /// the rest of the metadata (annotations, ...) stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> =
        Some(&[&["spec"], &["metadata", "labels"]]);
    apps_scale!();

    /// `deploymentStrategy.PrepareForUpdate` (`strategy.go:117`): spec
    /// **or annotation** changes bump `metadata.generation` (annotations
    /// are copied onto the ReplicaSets).
    fn spec_eq(&self, old: &Self) -> bool {
        rk_api_meta::semantic_eq(&self.spec, &old.spec)
            && rk_api_meta::semantic_eq(&self.metadata.annotations, &old.metadata.annotations)
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        let mut r = StatusRules::new(&self.metadata, &old.metadata);
        r.extra(rk_api_apps::validation::delegation_immutable(&self.metadata, &old.metadata))
            .nonneg("observedGeneration", st.observed_generation)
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
    status_kind!(template);

    /// `rsStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);
    spec_eq!();
    apps_scale!();

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        let mut r = StatusRules::new(&self.metadata, &old.metadata);
        r.extra(rk_api_apps::validation::delegation_immutable(&self.metadata, &old.metadata))
            .nonneg("replicas", st.replicas.into())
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

    /// `daemonSetStrategy.PrepareForCreate`: status reset, and
    /// `templateGeneration` (the `deprecated.daemonset.template.generation`
    /// annotation) at least `1`.
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
        rk_api_apps::strategy::prepare_daemon_set_create(self);
    }

    /// `daemonSetStrategy.PrepareForUpdate`: status kept, the stored
    /// `templateGeneration` kept (`+ 1` on a template change).
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        rk_api_apps::strategy::prepare_daemon_set_update(self, old);
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    /// `daemonSetStatusStrategy.PrepareForUpdate` resets the internal spec,
    /// `templateGeneration` included.
    fn finish_status_update(&mut self, old: &Self) {
        rk_api_apps::strategy::prepare_daemon_set_status_update(self, old);
    }

    /// `Convert_v1_DaemonSet_To_apps_DaemonSet` parses the annotation.
    fn check_incoming(&self) -> Result<(), String> {
        rk_api_apps::strategy::template_generation(self).map(drop)
    }

    /// `Convert_v1_DaemonSet_To_apps_DaemonSet` ->
    /// `Convert_apps_DaemonSet_To_v1_DaemonSet` (`pkg/apis/apps/v1/conversion.go:88-89`,
    /// `apiserver/pkg/endpoints/handlers/create.go:195`): upstream converts the
    /// incoming internal DaemonSet back to `apps/v1` for field tracking,
    /// materializing `deprecated.daemonset.template.generation` (`"0"` when
    /// omitted, or canonical decimal of the parsed int) so the writer owns
    /// `f:deprecated.daemonset.template.generation`.
    fn convert_incoming(&mut self) {
        rk_api_apps::strategy::normalize_stored_daemon_set(self);
    }

    /// Strips `deprecated.daemonset.template.generation` before
    /// `ValidateAnnotationsSize` (`pkg/apis/apps/v1/conversion.go:110-112`).
    fn meta_for_validation(&self) -> Cow<'_, ObjectMeta> {
        rk_api_apps::strategy::meta_without_template_generation(&self.metadata)
    }

    /// `Convert_v1_DaemonSet_To_apps_DaemonSet` ->
    /// `Convert_apps_DaemonSet_To_v1_DaemonSet` (`pkg/apis/apps/v1/conversion.go:83-91, 102-116`):
    /// a legacy DaemonSet stored without `deprecated.daemonset.template.generation`
    /// decodes as `TemplateGeneration = 0` and surfaces `"0"`.
    fn normalize_stored(&mut self) {
        rk_api_apps::strategy::normalize_stored_daemon_set(self);
    }

    const METADATA_ONLY_PROTO_DECODE: bool = false;

    /// `daemonSetStatusStrategy`: `spec` is reset; metadata stays writable.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    /// `daemonSetStrategy.PrepareForUpdate` (`pkg/registry/apps/daemonset/strategy.go:106-113`):
    /// semantic equality (`apiequality.Semantic.DeepEqual`) on `spec`.
    fn spec_eq(&self, old: &Self) -> bool {
        rk_api_apps::strategy::daemon_set_spec_semantic_eq(self, old)
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        let st = &self.status;
        let new_meta = self.meta_for_validation();
        let old_meta = old.meta_for_validation();
        let mut r = StatusRules::new(&new_meta, &old_meta);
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
    status_kind!(template);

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
    validators!(
        rk_api_apps::validation::validate_controller_revision,
        rk_api_apps::validation::validate_controller_revision_update
    );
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

/// Upstream `validateConditions` (`pkg/apis/certificates/validation/validation.go`):
/// status checks shared by create, `/status` and `/approval`.
fn validate_csr_conditions(csr: &CertificateSigningRequest) -> ErrorList {
    let mut errs = ErrorList::default();
    let path = FieldPath::new("status").child("conditions");
    let mut seen: Vec<&str> = Vec::new();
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
        if seen.contains(&c.type_.as_str()) {
            errs.push(FieldError::duplicate(&p.child("type"), c.type_.as_str()));
        } else {
            seen.push(c.type_.as_str());
        }
    }
    errs
}

/// The declarative `zeroOrOneOf` union of
/// `CertificateSigningRequestStatus.conditions` (v1.38; the handwritten check
/// is gone): `Approved` and `Denied` exclude each other. An update that keeps
/// the stored membership is not checked again.
fn validate_csr_decision(
    csr: &CertificateSigningRequest,
    old: Option<&CertificateSigningRequest>,
) -> ErrorList {
    const APPROVED: &str = "conditions[{\"type\": \"Approved\"}]";
    const DENIED: &str = "conditions[{\"type\": \"Denied\"}]";
    let decision = |csr: &CertificateSigningRequest| {
        [CSR_APPROVED, CSR_DENIED].map(|t| csr_conditions_of(csr, t).next().is_some())
    };
    let new = decision(csr);
    if new != [true, true] || old.is_some_and(|o| decision(o) == new) {
        return ErrorList::new();
    }
    FieldError::invalid(
        &FieldPath::new("status").child("conditions"),
        format!("{{{APPROVED}, {DENIED}}}"),
        format!("must specify at most one of: `{APPROVED}`, `{DENIED}`"),
    )
    .into()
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
    errs.append(validate_csr_decision(csr, None));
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
    errs.append(validate_csr_decision(new, Some(old)));
    errs
}

api_kind!(CertificateSigningRequest, rk_api_certificates::CertificateSigningRequestList, CERTIFICATESIGNINGREQUESTS {
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::certificate_signing_request(items, list, opts)
    }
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

    /// `ValidateCertificateSigningRequestUpdate` (v1.38): the main endpoint
    /// keeps the stored `spec` and `status`
    /// ([`Self::prepare_for_update`]), so only the metadata can change and a
    /// stored request that today's rules reject stays updatable.
    fn validate_update(&self, old: &Self) -> ErrorList {
        let mut errs =
            validate_object_meta_update(&self.metadata, &old.metadata, &FieldPath::new("metadata"));
        errs.append(validate_declared_immutable(&self.spec, &old.spec, &FieldPath::new("spec")));
        errs.append(validate_declared_immutable(
            &self.status,
            &old.status,
            &FieldPath::new("status"),
        ));
        errs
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

/// Validates a `certificates.k8s.io` signer name (`<domain>/<path>`).
fn validate_cert_signer_name(signer: &str, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if signer.len() > 571 {
        errs.push(FieldError::too_long(path, 571));
    }
    match signer.split_once('/') {
        None => errs.push(FieldError::invalid(
            path,
            signer,
            "must be a fully qualified domain and path of the form 'example.com/signer-name'",
        )),
        Some((domain, seg)) => {
            if domain.is_empty()
                || seg.is_empty()
                || !domain.contains('.')
                || !name_is_dns_subdomain(domain, false).is_empty()
            {
                errs.push(FieldError::invalid(
                    path,
                    signer,
                    "must be a fully qualified domain and path of the form 'example.com/signer-name'",
                ));
            } else if seg.len() > 512
                || seg.contains("..")
                || seg.contains("//")
                || seg.starts_with('/')
                || seg.ends_with('/')
                || !seg.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'-' | b'.' | b'_' | b'/')
                })
            {
                errs.push(FieldError::invalid(
                    path,
                    signer,
                    "signerName path contains invalid characters",
                ));
            }
        }
    }
    errs
}

/// Stateless name validator for `ClusterTrustBundle` metadata (`:` allowed when
/// prefixed by a signer name; exact signer-prefix coupling is checked in
/// [`validate_cluster_trust_bundle`]).
fn cluster_trust_bundle_name_fn(name: &str, prefix: bool) -> Vec<String> {
    if name.len() > 253 {
        return vec!["must be no more than 253 characters".to_owned()];
    }
    match name.rfind(':') {
        Some(0) => {
            vec!["ClusterTrustBundle without signer name must not have \":\" in its name".into()]
        }
        Some(split) => {
            let rest = name.get(split + 1..).unwrap_or_default();
            if prefix && rest.is_empty() {
                Vec::new()
            } else {
                name_is_dns_subdomain(rest, prefix)
            }
        }
        None => name_is_dns_subdomain(name, prefix),
    }
}

/// Maximum size of `ClusterTrustBundle.spec.trustBundle` (1 MiB, upstream limit).
const MAX_TRUST_BUNDLE_BYTES: usize = 1024 * 1024;
const MAX_TRUST_BUNDLE_BYTES_I64: i64 = 1024 * 1024;

/// Validates a PEM certificate list: non-empty, <= 1 MiB, strictly PEM
/// `CERTIFICATE` blocks, each a valid X.509 certificate, no duplicates.
/// With `require_ca` (`ClusterTrustBundle.spec.trustBundle`), every
/// certificate must also assert Basic Constraints `cA: TRUE`: an end-entity
/// certificate is never a trust anchor. Issued `certificateChain`s pass
/// `false` (their leaf is an end-entity certificate).
fn validate_trust_bundle_pem(bundle: &str, path: &FieldPath, require_ca: bool) -> ErrorList {
    let mut errs = ErrorList::new();
    if bundle.is_empty() {
        errs.push(FieldError::required(path, "must not be empty"));
        return errs;
    }
    if bundle.len() > MAX_TRUST_BUNDLE_BYTES {
        errs.push(FieldError::too_long(path, MAX_TRUST_BUNDLE_BYTES_I64));
        return errs;
    }
    match rk_authn::decode_pem_all(bundle, "CERTIFICATE") {
        Err(e) => errs.push(FieldError::invalid(
            path,
            "<redacted>",
            format!("must contain only valid PEM CERTIFICATE blocks: {e}"),
        )),
        Ok(ders) => {
            if ders.is_empty() {
                errs.push(FieldError::invalid(
                    path,
                    "<redacted>",
                    "must contain at least one PEM CERTIFICATE block",
                ));
                return errs;
            }
            let mut seen = std::collections::BTreeSet::new();
            for (i, der) in ders.iter().enumerate() {
                match rk_authn::parse_certificate(der) {
                    Err(e) => {
                        errs.push(FieldError::invalid(
                            path,
                            "<redacted>",
                            format!("certificate {i} is invalid X.509: {e}"),
                        ));
                        continue;
                    }
                    Ok(cert) if require_ca && !cert.is_ca() => {
                        errs.push(FieldError::invalid(
                            path,
                            "<redacted>",
                            format!(
                                "certificate {i} is not a CA certificate (Basic Constraints cA must be TRUE)"
                            ),
                        ));
                    }
                    Ok(_) => {}
                }
                if !seen.insert(der.as_slice()) {
                    errs.push(FieldError::duplicate(path, format!("certificate[{i}]")));
                }
            }
        }
    }
    errs
}

/// Upstream `ValidateClusterTrustBundle`.
fn validate_cluster_trust_bundle(ctb: &ClusterTrustBundle) -> ErrorList {
    let meta_path = FieldPath::new("metadata");
    let mut errs = validate_object_meta(
        &ctb.metadata,
        false,
        cluster_trust_bundle_name_fn,
        &meta_path,
    );
    let spec = FieldPath::new("spec");
    let signer = ctb.spec.signer_name.as_str();
    if signer.is_empty() {
        if ctb.metadata.name.contains(':') {
            errs.push(FieldError::invalid(
                &meta_path.child("name"),
                &ctb.metadata.name,
                "ClusterTrustBundle without signer name must not have \":\" in its name",
            ));
        }
    } else {
        errs.append(validate_cert_signer_name(signer, &spec.child("signerName")));
        let expected_prefix = format!("{}:", signer.replace('/', ":"));
        if !ctb.metadata.name.is_empty() {
            match ctb.metadata.name.strip_prefix(expected_prefix.as_str()) {
                None => errs.push(FieldError::invalid(
                    &meta_path.child("name"),
                    &ctb.metadata.name,
                    format!(
                        "ClusterTrustBundle for signerName {signer} must be named with prefix {expected_prefix}"
                    ),
                )),
                Some("") => errs.push(FieldError::invalid(
                    &meta_path.child("name"),
                    &ctb.metadata.name,
                    "must have a non-empty suffix after the signerName prefix",
                )),
                Some(rest) => {
                    for msg in name_is_dns_subdomain(rest, false) {
                        errs.push(FieldError::invalid(
                            &meta_path.child("name"),
                            &ctb.metadata.name,
                            msg,
                        ));
                    }
                }
            }
        }
    }
    errs.append(validate_trust_bundle_pem(
        &ctb.spec.trust_bundle,
        &spec.child("trustBundle"),
        true,
    ));
    errs
}

/// Upstream `ValidateClusterTrustBundleUpdate`.
fn validate_cluster_trust_bundle_update(
    new: &ClusterTrustBundle,
    old: &ClusterTrustBundle,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let spec = FieldPath::new("spec");
    errs.append(validate_declared_immutable(
        &new.spec.signer_name,
        &old.spec.signer_name,
        &spec.child("signerName"),
    ));
    errs.append(validate_trust_bundle_pem(
        &new.spec.trust_bundle,
        &spec.child("trustBundle"),
        true,
    ));
    errs
}

api_kind!(ClusterTrustBundle, rk_api_certificates::ClusterTrustBundleList, CLUSTERTRUSTBUNDLES {
    validators!(validate_cluster_trust_bundle, validate_cluster_trust_bundle_update);
    // `clustertrustbundle` strategy (v1.38): spec changes bump
    // `metadata.generation`. `podcertificaterequests` have an immutable spec,
    // so theirs stays `1`.
    spec_eq!();

    /// Upstream `ClusterTrustBundleAttest` admission
    /// (`plugin/pkg/admission/certificates/ctbattest`): publishing trust
    /// anchors for a `signerName` requires `attest` on that signer.
    fn create_signer_permission(&self) -> Option<(&'static str, &str)> {
        let signer = self.spec.signer_name.as_str();
        (!signer.is_empty()).then_some(("attest", signer))
    }

    /// Updates that leave both `spec` and `metadata.labels` unchanged skip
    /// the attest check (storage migration / GC finalizer writes). A
    /// label-only change still needs `attest`: `clusterTrustBundle`
    /// projections select bundles by label, so relabelling decides which
    /// trust anchors reach Pods.
    fn signer_permission<'s>(
        &'s self,
        old: &Self,
        _mode: crate::pipeline::UpdateMode,
    ) -> Option<(&'static str, &'s str)> {
        let signer = self.spec.signer_name.as_str();
        let anchors_change =
            self.spec != old.spec || self.metadata.labels != old.metadata.labels;
        (!signer.is_empty() && anchors_change).then_some(("attest", signer))
    }
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::cluster_trust_bundle(items, list, opts)
    }
    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        match label {
            "spec.signerName" => Some(Cow::Borrowed(self.spec.signer_name.as_str())),
            _ => None,
        }
    }
});

/// Default `PodCertificateRequest.spec.maxExpirationSeconds` (24h).
const DEFAULT_PCR_MAX_EXPIRATION_SECONDS: i32 = 86_400;
/// Minimum `PodCertificateRequest.spec.maxExpirationSeconds` (1h).
const MIN_PCR_MAX_EXPIRATION_SECONDS: i32 = 3_600;
/// Maximum `PodCertificateRequest.spec.maxExpirationSeconds` (91 days).
const MAX_PCR_MAX_EXPIRATION_SECONDS: i32 = 91 * 24 * 60 * 60;
/// Maximum `maxExpirationSeconds` for `kubernetes.io/*` signers
/// (`certificates.KubernetesMaxMaxExpirationSeconds`, 24h).
const KUBERNETES_MAX_PCR_MAX_EXPIRATION_SECONDS: i32 = 86_400;

/// Upstream `certificates.IsKubernetesSignerName`: the signer's domain is
/// `kubernetes.io` or a subdomain of it.
fn is_kubernetes_signer_name(signer: &str) -> bool {
    let host = signer.split_once('/').map_or(signer, |(h, _)| h);
    host == "kubernetes.io" || host.ends_with(".kubernetes.io")
}

fn apply_defaults_pcr(pcr: &mut PodCertificateRequest) {
    if pcr.spec.max_expiration_seconds.is_none() {
        pcr.spec.max_expiration_seconds = Some(DEFAULT_PCR_MAX_EXPIRATION_SECONDS);
    }
}

/// Upstream `ValidatePodCertificateRequestCreate`.
fn validate_pcr(pcr: &PodCertificateRequest) -> ErrorList {
    let mut errs = validate_meta::<PodCertificateRequest>(&pcr.metadata);
    let spec = FieldPath::new("spec");
    if pcr.spec.signer_name.is_empty() {
        errs.push(FieldError::required(&spec.child("signerName"), ""));
    } else {
        errs.append(validate_cert_signer_name(
            &pcr.spec.signer_name,
            &spec.child("signerName"),
        ));
    }
    for (field, val) in [
        ("podName", pcr.spec.pod_name.as_str()),
        ("podUID", pcr.spec.pod_uid.as_str()),
        ("serviceAccountName", pcr.spec.service_account_name.as_str()),
        ("serviceAccountUID", pcr.spec.service_account_uid.as_str()),
        ("nodeName", pcr.spec.node_name.as_str()),
        ("nodeUID", pcr.spec.node_uid.as_str()),
    ] {
        if val.is_empty() {
            errs.push(FieldError::required(&spec.child(field), ""));
        }
    }
    match pcr
        .spec
        .stub_pkc_s10_request
        .as_deref()
        .filter(|b| !b.is_empty())
    {
        None => errs.push(FieldError::required(&spec.child("stubPKCS10Request"), "")),
        // Proof of possession: the stub must be a well-formed PKCS#10 request
        // self-signed by the key the signer will certify.
        // The key must also be one of the `podCertificate` key types the
        // kubelet generates (`rk_authn::POD_CERTIFICATE_KEY_TYPES`), the same
        // set Pod validation accepts.
        Some(der) => {
            if let Err(e) = rk_authn::verify_pkcs10_der(der) {
                errs.push(FieldError::invalid(
                    &spec.child("stubPKCS10Request"),
                    "<redacted>",
                    format!("must be a valid, self-signed PKCS#10 request: {e}"),
                ));
            } else if let Err(e) = rk_authn::pkcs10_pod_certificate_key_type(der) {
                errs.push(FieldError::invalid(
                    &spec.child("stubPKCS10Request"),
                    "<redacted>",
                    format!("unsupported key type: {e}"),
                ));
            }
        }
    }
    errs.append(rk_api_meta::validation::validate_annotations(
        pcr.spec.unverified_user_annotations.as_ref(),
        &spec.child("unverifiedUserAnnotations"),
    ));
    if let Some(secs) = pcr.spec.max_expiration_seconds {
        let ep = spec.child("maxExpirationSeconds");
        if secs < MIN_PCR_MAX_EXPIRATION_SECONDS {
            errs.push(FieldError::invalid(
                &ep,
                i64::from(secs),
                "may not specify a duration less than 3600 seconds (1 hour)",
            ));
        }
        if secs > MAX_PCR_MAX_EXPIRATION_SECONDS {
            errs.push(FieldError::invalid(
                &ep,
                i64::from(secs),
                "may not specify a duration greater than 7862400 seconds (91 days)",
            ));
        } else if is_kubernetes_signer_name(&pcr.spec.signer_name)
            && secs > KUBERNETES_MAX_PCR_MAX_EXPIRATION_SECONDS
        {
            errs.push(FieldError::invalid(
                &ep,
                i64::from(secs),
                "may not specify a duration greater than 86400 seconds (24 hours) for kubernetes.io signers",
            ));
        }
    }
    errs
}

/// Upstream `ValidatePodCertificateRequestUpdate`.
fn validate_pcr_update(new: &PodCertificateRequest, old: &PodCertificateRequest) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    if new.spec != old.spec {
        errs.push(FieldError::immutable(&FieldPath::new("spec"), ""));
    }
    errs
}

/// `PodCertificateRequest` condition types that end the request without
/// issuance.
const PCR_TERMINAL_CONDITIONS: [&str; 3] = ["Denied", "Failed", "UnsupportedKeyType"];

fn pcr_terminal(status: &rk_api_certificates::PodCertificateRequestStatus) -> bool {
    status
        .conditions
        .iter()
        .any(|c| c.status == "True" && PCR_TERMINAL_CONDITIONS.contains(&c.type_.as_str()))
}

/// Whether `status` carries an `Issued=True` condition.
fn pcr_issued(status: &rk_api_certificates::PodCertificateRequestStatus) -> bool {
    status
        .conditions
        .iter()
        .any(|c| c.status == "True" && c.type_ == "Issued")
}

/// Upstream `ValidatePodCertificateRequestStatusUpdate`: a request is decided
/// once (issued, or a terminal `Denied` / `Failed` / `UnsupportedKeyType`
/// condition), and an issued `certificateChain` must certify the key of
/// `spec.stubPKCS10Request` with `notBefore` / `notAfter` matching the leaf,
/// a lifetime in `[1h, spec.maxExpirationSeconds]` and `beginRefreshAt`
/// inside the validity window.
fn validate_pcr_status_update(
    new: &PodCertificateRequest,
    old: &PodCertificateRequest,
) -> ErrorList {
    let mut errs = validate_pcr_update(new, old);
    let status = FieldPath::new("status");
    let decided = !old.status.certificate_chain.is_empty() || pcr_terminal(&old.status);
    if decided && new.status != old.status {
        errs.push(FieldError::forbidden(
            &status,
            "status may not be modified once the request is issued, denied or failed",
        ));
        return errs;
    }
    // `Issued=True` iff a certificateChain is present: a chain without the
    // condition, or the condition without a chain, is an inconsistent
    // issuance state that consumers (the kubelet) must never observe.
    let issued = pcr_issued(&new.status);
    if new.status.certificate_chain.is_empty() {
        if issued {
            errs.push(FieldError::invalid(
                &status.child("certificateChain"),
                "",
                "must be set when the Issued condition is True",
            ));
        }
        return errs;
    }
    if !issued {
        errs.push(FieldError::invalid(
            &status.child("conditions"),
            "<redacted>",
            "an Issued=True condition is required when certificateChain is set",
        ));
    }
    if pcr_terminal(&new.status) {
        errs.push(FieldError::forbidden(
            &status.child("conditions"),
            "an issued request may not carry a Denied, Failed or UnsupportedKeyType condition",
        ));
    }
    let chain_path = status.child("certificateChain");
    let chain_errs = validate_trust_bundle_pem(&new.status.certificate_chain, &chain_path, false);
    if !chain_errs.is_empty() {
        errs.append(chain_errs);
        return errs;
    }
    errs.append(validate_pcr_issued_leaf(new, &status, &chain_path));
    errs
}

/// The issued half of [`validate_pcr_status_update`]: the leaf of a
/// well-formed `certificateChain` certifies the stub's key, and the status
/// times match it and the requested lifetime.
fn validate_pcr_issued_leaf(
    new: &PodCertificateRequest,
    status: &FieldPath,
    chain_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let leaf = rk_authn::decode_pem_all(&new.status.certificate_chain, "CERTIFICATE")
        .ok()
        .and_then(|ders| ders.into_iter().next())
        .and_then(|der| rk_authn::parse_certificate(&der).ok());
    let Some(leaf) = leaf else {
        errs.push(FieldError::invalid(
            chain_path,
            "<redacted>",
            "leaf certificate could not be parsed",
        ));
        return errs;
    };
    let stub_key = new
        .spec
        .stub_pkc_s10_request
        .as_deref()
        .and_then(|der| rk_authn::verify_pkcs10_der(der).ok());
    if stub_key.as_deref() != Some(leaf.subject_public_key.as_slice()) {
        errs.push(FieldError::invalid(
            chain_path,
            "<redacted>",
            "leaf certificate does not certify the public key of spec.stubPKCS10Request",
        ));
    }
    let times = [
        ("notBefore", new.status.not_before),
        ("beginRefreshAt", new.status.begin_refresh_at),
        ("notAfter", new.status.not_after),
    ];
    let mut secs = [0_i64; 3];
    for ((field, t), out) in times.iter().zip(secs.iter_mut()) {
        match t {
            Some(t) if !t.is_zero() => *out = t.unix_seconds(),
            _ => {
                errs.push(FieldError::required(
                    &status.child(field),
                    "must be set when certificateChain is issued",
                ));
                return errs;
            }
        }
    }
    let [not_before, begin_refresh, not_after] = secs;
    if not_before != leaf.not_before_unix {
        errs.push(FieldError::invalid(
            &status.child("notBefore"),
            not_before,
            "must match the NotBefore of the leaf certificate",
        ));
    }
    if not_after != leaf.not_after_unix {
        errs.push(FieldError::invalid(
            &status.child("notAfter"),
            not_after,
            "must match the NotAfter of the leaf certificate",
        ));
    }
    let lifetime = not_after.saturating_sub(not_before);
    let max = i64::from(
        new.spec
            .max_expiration_seconds
            .unwrap_or(DEFAULT_PCR_MAX_EXPIRATION_SECONDS),
    );
    if lifetime < i64::from(MIN_PCR_MAX_EXPIRATION_SECONDS) || lifetime > max {
        errs.push(FieldError::invalid(
            chain_path,
            "<redacted>",
            format!(
                "leaf certificate lifetime ({lifetime}s) must be between 3600s and spec.maxExpirationSeconds ({max}s)"
            ),
        ));
    }
    if begin_refresh < not_before || begin_refresh > not_after {
        errs.push(FieldError::invalid(
            &status.child("beginRefreshAt"),
            begin_refresh,
            "must lie between notBefore and notAfter",
        ));
    }
    errs
}

api_kind!(PodCertificateRequest, rk_api_certificates::PodCertificateRequestList, PODCERTIFICATEREQUESTS {
    defaults!(apply_defaults_pcr);
    validators!(validate_pcr, validate_pcr_update);
    status_kind!(reset);
    admission_variant!(PodCertificateRequest);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_pcr_status_update(self, old)
    }

    /// Upstream `podcertificaterequest` status strategy: every `/status`
    /// write (issuing, denying or failing a request) requires `sign` on
    /// `signers/<spec.signerName>`.
    fn signer_permission<'s>(
        &'s self,
        _old: &Self,
        mode: crate::pipeline::UpdateMode,
    ) -> Option<(&'static str, &'s str)> {
        (mode == crate::pipeline::UpdateMode::Status)
            .then_some(("sign", self.spec.signer_name.as_str()))
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::pod_certificate_request(items, list, opts)
    }

    fn field(&self, label: &str) -> Option<Cow<'_, str>> {
        match label {
            "spec.signerName" => Some(Cow::Borrowed(self.spec.signer_name.as_str())),
            "spec.nodeName" => Some(Cow::Borrowed(self.spec.node_name.as_str())),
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

    /// `leaseStrategy.PrepareForCreate` with `CoordinatedLeaderElection` off
    /// (its v1.38 default).
    fn prepare_for_create(&mut self) {
        self.spec.strategy = None;
        self.spec.preferred_holder = None;
    }

    /// `leaseStrategy.PrepareForUpdate` with `CoordinatedLeaderElection` off:
    /// each field stays writable only while the stored Lease sets it.
    fn prepare_for_update(&mut self, old: &Self) {
        if old.spec.strategy.is_none() {
            self.spec.strategy = None;
        }
        if old.spec.preferred_holder.is_none() {
            self.spec.preferred_holder = None;
        }
    }
});

mod endpoint_slice;

api_kind!(EndpointSlice, rk_api_discovery::EndpointSliceList, ENDPOINTSLICES {
    defaults!(rk_api_discovery::defaults::apply_defaults_endpoint_slice);
    validators!(
        rk_api_discovery::validation::validate_endpoint_slice,
        rk_api_discovery::validation::validate_endpoint_slice_update
    );
    printer_table!();

    fn prepare_for_create(&mut self) {
        for ep in self.endpoints.iter_mut().flatten() {
            ep.deprecated_topology = None;
        }
    }

    fn prepare_for_update(&mut self, old: &Self) {
        endpoint_slice::drop_topology_on_update(self, old);
    }

    fn warnings_on_create(&self) -> Vec<String> {
        network_warnings::endpoint_slice(self, true)
    }

    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        network_warnings::endpoint_slice(self, false)
    }

    fn spec_eq(&self, old: &Self) -> bool {
        self.address_type == old.address_type
            && rk_api_core::semantic_eq(&self.metadata.labels, &old.metadata.labels)
            && rk_api_core::semantic_eq(&self.endpoints, &old.endpoints)
            && rk_api_core::semantic_eq(&self.ports, &old.ports)
    }
});

/// These fields have the same Rust types in both APIs. Moving them also
/// preserves managedFields entries with their original API versions.
/// TypeMeta and the version-specific EventSeries are handled separately.
fn swap_event_fields(core: &mut Event, v1: &mut EventV1) {
    use std::mem::swap;
    swap(&mut core.metadata, &mut v1.metadata);
    swap(&mut core.involved_object, &mut v1.regarding);
    swap(&mut core.reason, &mut v1.reason);
    swap(&mut core.message, &mut v1.note);
    swap(&mut core.source, &mut v1.deprecated_source);
    swap(
        &mut core.first_timestamp,
        &mut v1.deprecated_first_timestamp,
    );
    swap(&mut core.last_timestamp, &mut v1.deprecated_last_timestamp);
    swap(&mut core.count, &mut v1.deprecated_count);
    swap(&mut core.type_, &mut v1.type_);
    swap(&mut core.event_time, &mut v1.event_time);
    swap(&mut core.action, &mut v1.action);
    swap(&mut core.related, &mut v1.related);
    swap(&mut core.reporting_component, &mut v1.reporting_controller);
    swap(&mut core.reporting_instance, &mut v1.reporting_instance);
}

fn take_core_event(v1: &mut EventV1) -> Event {
    let mut core = Event {
        series: v1.series.as_deref().map(|s| {
            Box::new(rk_api_core::EventSeries {
                count: s.count,
                last_observed_time: s.last_observed_time,
            })
        }),
        ..Event::default()
    };
    swap_event_fields(&mut core, v1);
    core
}

fn event_v1_to_core(mut v1: EventV1) -> Event {
    let mut core = take_core_event(&mut v1);
    core.type_meta = TypeMeta::new("v1", "Event");
    core
}

fn core_to_event_v1(mut core: Event) -> EventV1 {
    let mut v1 = EventV1 {
        type_meta: TypeMeta::new("events.k8s.io/v1", "Event"),
        series: core.series.as_deref().map(|s| {
            Box::new(rk_api_events::EventSeries {
                count: s.count,
                last_observed_time: s.last_observed_time,
            })
        }),
        ..EventV1::default()
    };
    swap_event_fields(&mut core, &mut v1);
    v1
}

api_kind!(EventV1, rk_api_events::EventList, EVENTS_V1 {
    const RAW_PROTO_PASSTHROUGH: bool = false;
    /// `eventStrategy.DefaultGarbageCollectionPolicy`
    /// (`pkg/registry/core/event/strategy.go:47-49`): `rest.Unsupported`.
    const GC_POLICY: GarbageCollectionPolicy = GarbageCollectionPolicy::Unsupported;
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
        // Restore the caller's payload on both success and encoding error.
        let mut core = take_core_event(self);
        let result = rk_wire::encode_protobuf_as(&core, "v1", "Event", out);
        swap_event_fields(&mut core, self);
        result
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
    fn warnings_on_status_update(&self) -> Vec<String> {
        network_warnings::load_balancer_status(
            self.status.load_balancer.ingress.iter().map(|entry| entry.ip.as_str()),
        )
    }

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
    fn warnings_on_create(&self) -> Vec<String> {
        network_warnings::network_policy(self)
    }

    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        network_warnings::network_policy(self)
    }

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

    /// Mirrors the `service-cidr-controller`'s immediate Ready publication:
    /// every newly created non-deleting ServiceCIDR is usable by the Service
    /// allocator and reported `Ready=True` (upstream
    /// `pkg/controller/servicecidrs/servicecidrs_controller.go`).
    fn stamp_create_time(&mut self, now: rk_api_meta::Time) {
        let message = if self.metadata.name == "kubernetes" {
            "Kubernetes default Service CIDR is ready"
        } else {
            "Kubernetes Service CIDR is ready"
        };
        self.status.conditions = vec![rk_api_meta::Condition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            observed_generation: 0,
            last_transition_time: now,
            reason: String::new(),
            message: message.to_owned(),
        }];
    }
});

// ---------------------------------------------------------------------------
// policy/v1 + autoscaling/v1
// ---------------------------------------------------------------------------

mod pdb;

api_kind!(PodDisruptionBudget, rk_api_policy::PodDisruptionBudgetList, PODDISRUPTIONBUDGETS {
    validators!(pdb::validate, pdb::validate_update);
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
        let mut rules = StatusRules::new(&self.metadata, &old.metadata);
        if !st.conditions.is_empty() {
            dra_conditions(&st.conditions, &rules.path.child("conditions"), &mut rules.errs);
        }
        // policy/v1 validates observedGeneration on each condition. Only
        // the four budget counters have a top-level nonnegative rule.
        rules
            .nonneg("disruptionsAllowed", st.disruptions_allowed.into())
            .nonneg("currentHealthy", st.current_healthy.into())
            .nonneg("desiredHealthy", st.desired_healthy.into())
            .nonneg("expectedPods", st.expected_pods.into())
            .finish()
    }
});

/// Decodes a stored HPA: the storage version is `autoscaling/v2`; entries
/// written before v2 was served are `autoscaling/v1`.
fn decode_stored_hpa_v2(
    raw: &[u8],
    opts: &rk_wire::DecodeOptions,
) -> Result<HorizontalPodAutoscalerV2, WireError> {
    match rk_wire::decode_protobuf::<HorizontalPodAutoscalerV2>(raw, opts) {
        Ok(v2) => Ok(v2),
        Err(primary_err) => rk_wire::decode_protobuf::<HorizontalPodAutoscaler>(raw, opts)
            .map(|v1| crate::hpa::v1_to_v2(&v1))
            .map_err(|_fallback_err| primary_err),
    }
}

/// `apiequality.Semantic.DeepEqual` of two v2 HPA specs for the generation
/// bump: quantities compare by value through their canonical form already
/// (`Quantity` equality), so plain equality is the upstream comparison.
fn hpa_v1_spec_eq(new: &HorizontalPodAutoscaler, old: &HorizontalPodAutoscaler) -> bool {
    crate::hpa::v1_to_v2(new).spec == crate::hpa::v1_to_v2(old).spec
}

// `autoscaling/v1` is served by conversion (`pkg/apis/autoscaling/v1/
// conversion.go`): validation and the generation bump run on the converted
// `autoscaling/v2` object, exactly like upstream runs them on the internal
// type, and the object is stored as `autoscaling/v2`.
api_kind!(HorizontalPodAutoscaler, rk_api_autoscaling::HorizontalPodAutoscalerList, HORIZONTALPODAUTOSCALERS {
    const METADATA_ONLY_PROTO_DECODE: bool = false;
    defaults!(rk_api_autoscaling::defaults::apply_defaults_horizontal_pod_autoscaler);
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::horizontal_pod_autoscaler(items, list, opts)
    }

    fn prepare_for_create(&mut self) {
        self.status = Default::default();
        // Status lives partly in the round-trip annotations of a v1 object.
        if let Some(a) = self.metadata.annotations.as_mut() {
            for key in crate::hpa::STATUS_ANNOTATIONS {
                a.remove(key);
            }
        }
    }

    /// `autoscalerStrategy.PrepareForUpdate`: the status is kept from the
    /// stored object, including the part a v1 object carries in the
    /// `current-metrics` / `conditions` round-trip annotations.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        let old_a = old.metadata.annotations.as_ref();
        for key in crate::hpa::STATUS_ANNOTATIONS {
            match old_a.and_then(|a| a.get(key)) {
                Some(v) => {
                    self.metadata
                        .annotations
                        .get_or_insert_with(Default::default)
                        .insert(key.to_owned(), v.clone());
                }
                None => {
                    if let Some(a) = self.metadata.annotations.as_mut() {
                        a.remove(key);
                    }
                }
            }
        }
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    /// `autoscalerStatusStrategy`: `spec` and the two spec-carrying v1
    /// round-trip annotations (`metrics`, `behavior`) are preserved from the
    /// stored object, while status updates (including `conditions` and
    /// `current-metrics` annotations) are accepted through v1 `/status`.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[
        &["spec"],
        &["metadata", "annotations", crate::hpa::METRIC_SPECS_ANNOTATION],
        &["metadata", "annotations", crate::hpa::BEHAVIOR_ANNOTATION],
    ]);

    fn spec_eq(&self, old: &Self) -> bool {
        hpa_v1_spec_eq(self, old)
    }

    fn validate(&self) -> ErrorList {
        rk_api_autoscaling::validation::validate_horizontal_pod_autoscaler(
            &crate::hpa::v1_to_v2(self),
        )
    }

    fn validate_update(&self, old: &Self) -> ErrorList {
        rk_api_autoscaling::validation::validate_horizontal_pod_autoscaler_update(
            &crate::hpa::v1_to_v2(self),
            &crate::hpa::v1_to_v2(old),
        )
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_autoscaling::validation::validate_horizontal_pod_autoscaler_status_update(
            &crate::hpa::v1_to_v2(self),
            &crate::hpa::v1_to_v2(old),
        )
    }

    fn encode_for_storage(&mut self, out: &mut Vec<u8>) -> Result<(), WireError> {
        // The envelope names the storage version (`autoscaling/v2`), as upstream's does.
        let mut v2 = crate::hpa::v1_to_v2(self);
        v2.stamp_type_meta();
        rk_wire::encode_protobuf(&v2, out)
    }

    fn decode_from_storage(
        raw: &[u8],
        opts: &rk_wire::DecodeOptions,
    ) -> Result<Self, WireError> {
        match rk_wire::decode_protobuf::<HorizontalPodAutoscalerV2>(raw, opts) {
            Ok(v2) => Ok(crate::hpa::v2_to_v1(&v2)),
            Err(primary_err) => rk_wire::decode_protobuf::<Self>(raw, opts)
                .map_err(|_fallback_err| primary_err),
        }
    }
});

api_kind!(
    HorizontalPodAutoscalerV2,
    rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscalerList,
    HORIZONTALPODAUTOSCALERS_V2 {
        defaults!(rk_api_autoscaling::defaults::v2::apply_defaults_horizontal_pod_autoscaler);
        validators!(
            rk_api_autoscaling::validation::validate_horizontal_pod_autoscaler,
            rk_api_autoscaling::validation::validate_horizontal_pod_autoscaler_update
        );
        fn table(
            items: &[Self],
            list: Option<&ListMeta>,
            opts: &TableOptions,
        ) -> Result<Table, WireError> {
            crate::table::horizontal_pod_autoscaler_v2(items, list, opts)
        }
        status_kind!(reset);
        spec_eq!();

        /// `Convert_v2_HorizontalPodAutoscaler_To_autoscaling_...`: the
        /// reserved v1 round-trip annotations never enter through v2.
        fn convert_incoming(&mut self) {
            crate::hpa::drop_round_trip_annotations(&mut self.metadata.annotations);
        }

        /// `Convert_autoscaling_HorizontalPodAutoscaler_To_v2_...`: ... and
        /// never leave through it.
        fn normalize_stored(&mut self) {
            crate::hpa::drop_round_trip_annotations(&mut self.metadata.annotations);
        }

        const METADATA_ONLY_PROTO_DECODE: bool = false;

        /// `autoscalerStatusStrategy`: `spec` is reset; metadata stays writable.
        const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

        fn validate_status_update(&self, old: &Self) -> ErrorList {
            rk_api_autoscaling::validation::validate_horizontal_pod_autoscaler_status_update(
                self, old,
            )
        }

        fn decode_from_storage(
            raw: &[u8],
            opts: &rk_wire::DecodeOptions,
        ) -> Result<Self, WireError> {
            decode_stored_hpa_v2(raw, opts)
        }
    }
);

// ---------------------------------------------------------------------------
// batch/v1
// ---------------------------------------------------------------------------

api_kind!(CronJob, rk_api_batch::CronJobList, CRONJOBS {
    defaults!(rk_api_batch::defaults::apply_defaults_cron_job);
    validators!(
        rk_api_batch::validation::validate_cron_job,
        rk_api_batch::validation::validate_cron_job_update
    );
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::cron_job(items, list, opts)
    }
    spec_eq!();

    fn warnings_on_create(&self) -> Vec<String> {
        rk_api_batch::warnings::warnings_on_create_cron_job(self)
    }

    fn warnings_on_update(&self, old: &Self) -> Vec<String> {
        rk_api_batch::warnings::warnings_on_update_cron_job(self, old)
    }

    /// `cronJobStatusStrategy`: `spec` is reset; metadata stays writable.
    /// Upstream runs no validation on a CronJob `/status` write beyond the
    /// generic metadata update rules (the trait default).
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    /// `cronJobStrategy.PrepareForCreate`: the status is reset and the job
    /// template's disabled fields are dropped.
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
        rk_api_batch::validation::drop_disabled_fields(&mut self.spec.job_template.spec, None);
    }

    /// `cronJobStrategy.PrepareForUpdate`: the status is kept and the job
    /// template's disabled fields are dropped unless already in use.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        rk_api_batch::validation::drop_disabled_fields(
            &mut self.spec.job_template.spec,
            Some(&old.spec.job_template.spec),
        );
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }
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
    const METADATA_ONLY_PROTO_DECODE: bool = false;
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

    /// `jobStrategy.DefaultGarbageCollectionPolicy`
    /// (`pkg/registry/batch/job/strategy.go:62-74`): `batch/v1` orphans.
    const GC_POLICY: GarbageCollectionPolicy = GarbageCollectionPolicy::OrphanDependents;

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

    /// `csiNodeStrategy.PrepareForCreate`: the status is reset and
    /// `driverRegistrations` dropped (`CSIControllerGetNodeInfo` is off).
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
        self.spec.driver_registrations.clear();
    }

    /// `csiNodeStrategy.PrepareForUpdate`: the status is kept, and
    /// `driverRegistrations` only when already in use.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        if old.spec.driver_registrations.is_empty() {
            self.spec.driver_registrations.clear();
        }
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

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::csi_storage_capacity(items, list, opts)
    }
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
// flowcontrol.apiserver.k8s.io/v1
// ---------------------------------------------------------------------------

/// Upstream `ValidateFlowSchema`'s mandatory guard: the specs of the
/// mandatory `exempt` / `catch-all` `FlowSchema`s must equal the fixed
/// (defaulted) bootstrap values.
fn validate_mandatory_flow_schema(fs: &FlowSchema, errs: &mut ErrorList) {
    let Some(mut mand) = rk_apf::mandatory_flow_schemas()
        .into_iter()
        .find(|m| m.metadata.name == fs.metadata.name)
    else {
        return;
    };
    rk_api_flowcontrol::defaults::apply_defaults_flow_schema(&mut mand);
    if mand.spec != fs.spec {
        errs.push(rk_api_meta::validation::FieldError::new(
            rk_api_meta::validation::FieldErrorType::Invalid,
            &FieldPath::new("spec"),
            rk_api_meta::validation::BadValue::Omitted,
            format!("spec of '{}' must equal the fixed value", fs.metadata.name),
        ));
    }
}

/// Upstream `ValidatePriorityLevelConfiguration`'s mandatory guard:
/// `catch-all` must equal the fixed value; `exempt` may only change its
/// `spec.exempt` (`nominalConcurrencyShares` / `lendablePercent`).
fn validate_mandatory_priority_level(pl: &PriorityLevelConfiguration, errs: &mut ErrorList) {
    let Some(mut mand) = rk_apf::mandatory_priority_level_configurations()
        .into_iter()
        .find(|m| m.metadata.name == pl.metadata.name)
    else {
        return;
    };
    rk_api_flowcontrol::defaults::apply_defaults_priority_level_configuration(&mut mand);
    let name = &pl.metadata.name;
    let (ok, msg) = if name == rk_apf::PL_EXEMPT {
        (
            pl.spec.type_ == mand.spec.type_ && pl.spec.limited.is_none(),
            format!("spec of '{name}' except the 'spec.exempt' field must equal the fixed value"),
        )
    } else {
        (
            pl.spec == mand.spec,
            format!("spec of '{name}' must equal the fixed value"),
        )
    };
    if !ok {
        errs.push(rk_api_meta::validation::FieldError::new(
            rk_api_meta::validation::FieldErrorType::Invalid,
            &FieldPath::new("spec"),
            rk_api_meta::validation::BadValue::Omitted,
            msg,
        ));
    }
}

api_kind!(FlowSchema, rk_api_flowcontrol::FlowSchemaList, FLOWSCHEMAS {
    defaults!(rk_api_flowcontrol::defaults::apply_defaults_flow_schema);
    status_kind!(reset);
    spec_eq!();

    fn validate(&self) -> ErrorList {
        let mut errs = rk_api_flowcontrol::validation::validate_flow_schema(self);
        validate_mandatory_flow_schema(self, &mut errs);
        errs
    }

    fn validate_update(&self, old: &Self) -> ErrorList {
        let mut errs = rk_api_flowcontrol::validation::validate_flow_schema_update(self, old);
        validate_mandatory_flow_schema(self, &mut errs);
        errs
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_flowcontrol::validation::validate_flow_schema_status_update(self, old)
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::flow_schema(items, list, opts)
    }
});

api_kind!(
    PriorityLevelConfiguration,
    rk_api_flowcontrol::PriorityLevelConfigurationList,
    PRIORITYLEVELCONFIGURATIONS {
    defaults!(rk_api_flowcontrol::defaults::apply_defaults_priority_level_configuration);
    status_kind!(reset);
    spec_eq!();

    fn validate(&self) -> ErrorList {
        let mut errs =
            rk_api_flowcontrol::validation::validate_priority_level_configuration(self);
        validate_mandatory_priority_level(self, &mut errs);
        errs
    }

    fn validate_update(&self, old: &Self) -> ErrorList {
        let mut errs =
            rk_api_flowcontrol::validation::validate_priority_level_configuration_update(self, old);
        validate_mandatory_priority_level(self, &mut errs);
        errs
    }

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_api_flowcontrol::validation::validate_priority_level_configuration_status_update(
            self, old,
        )
    }

    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::priority_level_configuration(items, list, opts)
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

    /// Strategy `PrepareForUpdate` (`strategy.go:91-107`) compares the
    /// decoded internal spec, so a formatting-only edit of a schema's JSON
    /// values (`default`, `example`, `enum`) keeps the generation.
    fn spec_eq(&self, old: &Self) -> bool {
        rk_crd::semantic::crd_specs_semantically_equal(&self.spec, &old.spec)
    }

    /// The apiextensions `strategy` has no declarative validation.
    const DECLARATIVE_VALIDATION: bool = false;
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

    /// CRD `statusStrategy` (`strategy.go:309-316`): `spec` comes from the
    /// stored object, `metadata` from the request
    /// (`ResetObjectMetaForStatus(&new, &new)` resets nothing), reset field
    /// `spec`. The cleanup finalizer is removed this way (`crd_finalizer.go:172-173`),
    /// so a definition whose stored defaults an update would refuse can
    /// still be deleted (F-320 audit2 R5-3).
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[&["spec"]]);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        rk_crd::validation::validate_crd_status_update(self, old)
    }

    /// Strategy `WarningsOnCreate`: `unrecognized format` (F-333).
    fn warnings_on_create(&self) -> Vec<String> {
        rk_crd::warnings::warnings_on_create(self)
    }

    /// Strategy `WarningsOnUpdate`: newly introduced `unrecognized format`s.
    fn warnings_on_update(&self, old: &Self) -> Vec<String> {
        rk_crd::warnings::warnings_on_update(self, old)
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
        if self.metadata.deletion_timestamp.is_none() {
            self.metadata.deletion_timestamp = Some(now);
            self.metadata.deletion_grace_period_seconds = Some(0);
        }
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

// ---------------------------------------------------------------------------
// admissionregistration.k8s.io/v1
// ---------------------------------------------------------------------------

/// `admissionregistration.k8s.io/v1` validation (`pkg/apis/admissionregistration/validation`):
/// object metadata plus the same compile-time checks the dynamic admission
/// engine applies when it installs the object (`rk_admission::policy`), so
/// every stored configuration is one the live engine accepts.
mod admission_config {
    use rk_admission::policy::{matching, mutating, validating, webhook};
    use rk_api_admissionregistration::{
        MatchResources, MutatingWebhook, ParamKind, ParamRef, RuleWithOperations, ValidatingWebhook,
    };
    use rk_api_meta::LabelSelector;
    use rk_api_meta::validation::{
        ErrorList, FieldError, FieldPath, validate_label_selector, webhook_service_path_echo,
        webhook_service_path_errors,
    };

    use super::types::{
        MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, MutatingWebhookConfiguration,
        ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
        ValidatingWebhookConfiguration,
    };
    use super::{ApiKind, validate_meta, validate_object_meta_update};

    /// `v1` `sideEffects` (required; `Some` / `Unknown` are `v1beta1` only).
    const SIDE_EFFECTS_V1: &[&str] = &["None", "NoneOnDryRun"];
    /// Valid `paramRef.parameterNotFoundAction` values.
    const PARAM_NOT_FOUND_ACTIONS: &[&str] = &["Allow", "Deny"];

    /// Reports an engine compile error on its specific nested field path when
    /// prefixed with `<path>: <detail>` (or `<name>: <path>: <detail>`),
    /// otherwise on `default_field`.
    fn engine_err(errs: &mut ErrorList, default_field: &str, msg: &str) {
        let trimmed = msg
            .split_once(": ")
            .filter(|(_, rest)| rest.starts_with("spec.") || rest.starts_with("webhooks["))
            .map_or(msg, |(_, rest)| rest);
        if let Some((path, detail)) = trimmed.split_once(": ") {
            if path.starts_with("spec.") || path.starts_with("webhooks[") || path == "spec" {
                errs.push(FieldError::invalid(&FieldPath::new(path), "", detail));
                return;
            }
        }
        errs.push(FieldError::invalid(&FieldPath::new(default_field), "", msg));
    }

    fn engine(errs: &mut ErrorList, field: &str, r: Result<(), String>) {
        if let Err(e) = r {
            engine_err(errs, field, &e);
        }
    }

    /// Validates a single webhook's v1 rules, match rules and label selectors.
    #[allow(clippy::too_many_arguments)]
    fn webhook_v1(
        errs: &mut ErrorList,
        i: usize,
        name: &str,
        side_effects: Option<&str>,
        review_versions: Option<&[String]>,
        rules: &[RuleWithOperations],
        namespace_selector: Option<&LabelSelector>,
        object_selector: Option<&LabelSelector>,
        service_path: Option<&str>,
    ) {
        let p = FieldPath::new("webhooks").index(i);
        // Upstream `ValidateWebhookService` `path` rule: one `Invalid` per
        // failure (bounded count), valued with the (bounded) path.
        if let Some(path) = service_path {
            let found = webhook_service_path_errors(path);
            if !found.is_empty() {
                let pp = p.child("clientConfig").child("service").child("path");
                let shown = webhook_service_path_echo(path);
                for why in found {
                    errs.push(FieldError::invalid(&pp, shown.as_str(), why));
                }
            }
        }
        if !name.is_empty() && name.split('.').filter(|s| !s.is_empty()).count() < 3 {
            errs.push(FieldError::invalid(
                &p.child("name"),
                name,
                "should be a domain with at least three segments separated by dots",
            ));
        }
        match side_effects {
            None => errs.push(FieldError::required(
                &p.child("sideEffects"),
                "must specify one of None, NoneOnDryRun",
            )),
            Some(v) if !SIDE_EFFECTS_V1.contains(&v) => errs.push(FieldError::not_supported(
                &p.child("sideEffects"),
                v,
                SIDE_EFFECTS_V1,
            )),
            Some(_) => {}
        }
        if review_versions.is_none_or(<[String]>::is_empty) {
            errs.push(FieldError::required(
                &p.child("admissionReviewVersions"),
                "must specify one of v1, v1beta1",
            ));
        }
        let rules_path = p.child("rules");
        for (ri, r) in rules.iter().enumerate() {
            matching::validate_rule_with_operations(r, &rules_path.index(ri), errs);
        }
        errs.append(validate_label_selector(
            namespace_selector,
            &p.child("namespaceSelector"),
        ));
        errs.append(validate_label_selector(
            object_selector,
            &p.child("objectSelector"),
        ));
    }

    fn mutating_webhooks(ws: &[MutatingWebhook], errs: &mut ErrorList) {
        for (i, w) in ws.iter().enumerate() {
            webhook_v1(
                errs,
                i,
                &w.name,
                w.side_effects.as_deref(),
                w.admission_review_versions.as_deref(),
                &w.rules,
                w.namespace_selector.as_deref(),
                w.object_selector.as_deref(),
                w.client_config
                    .service
                    .as_ref()
                    .and_then(|s| s.path.as_deref()),
            );
        }
    }

    fn validating_webhooks(ws: &[ValidatingWebhook], errs: &mut ErrorList) {
        for (i, w) in ws.iter().enumerate() {
            webhook_v1(
                errs,
                i,
                &w.name,
                w.side_effects.as_deref(),
                w.admission_review_versions.as_deref(),
                &w.rules,
                w.namespace_selector.as_deref(),
                w.object_selector.as_deref(),
                w.client_config
                    .service
                    .as_ref()
                    .and_then(|s| s.path.as_deref()),
            );
        }
    }

    /// `spec.paramKind` validation.
    fn param_kind(errs: &mut ErrorList, pk: Option<&ParamKind>) {
        let Some(pk) = pk else {
            return;
        };
        let p = FieldPath::new("spec").child("paramKind");
        if pk.api_version.is_empty() {
            errs.push(FieldError::required(&p.child("apiVersion"), ""));
        }
        if pk.kind.is_empty() {
            errs.push(FieldError::required(&p.child("kind"), ""));
        }
    }

    /// `spec.paramRef` validation.
    fn param_ref(errs: &mut ErrorList, pr: Option<&ParamRef>) {
        let Some(pr) = pr else {
            return;
        };
        let p = FieldPath::new("spec").child("paramRef");
        if !pr.name.is_empty() && pr.selector.is_some() {
            errs.push(FieldError::invalid(
                &p,
                "",
                "name and selector are mutually exclusive",
            ));
        } else if pr.name.is_empty() && pr.selector.is_none() {
            errs.push(FieldError::required(
                &p,
                "one of name or selector must be set",
            ));
        }
        errs.append(validate_label_selector(
            pr.selector.as_deref(),
            &p.child("selector"),
        ));
        if let Some(action) = pr.parameter_not_found_action.as_deref() {
            if !PARAM_NOT_FOUND_ACTIONS.contains(&action) {
                errs.push(FieldError::not_supported(
                    &p.child("parameterNotFoundAction"),
                    action,
                    PARAM_NOT_FOUND_ACTIONS,
                ));
            }
        }
    }

    /// `matchConstraints` of a policy: required, with valid `resourceRules`,
    /// `excludeResourceRules`, `matchPolicy` and label selectors.
    fn match_constraints(errs: &mut ErrorList, m: Option<&MatchResources>) {
        let p = FieldPath::new("spec").child("matchConstraints");
        match m {
            None => errs.push(FieldError::required(&p, "")),
            Some(m) => matching::validate_match_resources(m, &p, true, errs),
        }
    }

    /// `matchResources` of a binding: optional, but when set every selector
    /// and rule must be valid.
    fn match_resources(errs: &mut ErrorList, m: Option<&MatchResources>) {
        if let Some(m) = m {
            let p = FieldPath::new("spec").child("matchResources");
            matching::validate_match_resources(m, &p, false, errs);
        }
    }

    fn update<K: ApiKind>(new: &K, old: &K, validate: fn(&K) -> ErrorList) -> ErrorList {
        let mut errs =
            validate_object_meta_update(new.meta(), old.meta(), &FieldPath::new("metadata"));
        errs.append(validate(new));
        errs
    }

    pub(super) fn mwc(c: &MutatingWebhookConfiguration) -> ErrorList {
        let mut errs = validate_meta::<MutatingWebhookConfiguration>(&c.metadata);
        mutating_webhooks(&c.webhooks, &mut errs);
        if errs.is_empty() {
            engine(
                &mut errs,
                "webhooks",
                webhook::compile_mutating(c).map(drop),
            );
        }
        errs
    }

    pub(super) fn mwc_update(
        n: &MutatingWebhookConfiguration,
        o: &MutatingWebhookConfiguration,
    ) -> ErrorList {
        update(n, o, mwc)
    }

    pub(super) fn vwc(c: &ValidatingWebhookConfiguration) -> ErrorList {
        let mut errs = validate_meta::<ValidatingWebhookConfiguration>(&c.metadata);
        validating_webhooks(&c.webhooks, &mut errs);
        if errs.is_empty() {
            engine(
                &mut errs,
                "webhooks",
                webhook::compile_validating(c).map(drop),
            );
        }
        errs
    }

    pub(super) fn vwc_update(
        n: &ValidatingWebhookConfiguration,
        o: &ValidatingWebhookConfiguration,
    ) -> ErrorList {
        update(n, o, vwc)
    }

    pub(super) fn vap(p: &ValidatingAdmissionPolicy) -> ErrorList {
        let mut errs = validate_meta::<ValidatingAdmissionPolicy>(&p.metadata);
        param_kind(&mut errs, p.spec.param_kind.as_deref());
        match_constraints(&mut errs, p.spec.match_constraints.as_deref());
        let compiled = validating::compile_policy(p);
        if let Some(e) = compiled.error.as_deref() {
            engine_err(&mut errs, "spec", e);
        }
        for e in compiled.audit_annotation_errors() {
            engine_err(&mut errs, "spec", e);
        }
        errs
    }

    pub(super) fn vap_update(
        n: &ValidatingAdmissionPolicy,
        o: &ValidatingAdmissionPolicy,
    ) -> ErrorList {
        update(n, o, vap)
    }

    pub(super) fn vapb(b: &ValidatingAdmissionPolicyBinding) -> ErrorList {
        let mut errs = validate_meta::<ValidatingAdmissionPolicyBinding>(&b.metadata);
        param_ref(&mut errs, b.spec.param_ref.as_deref());
        match_resources(&mut errs, b.spec.match_resources.as_deref());
        engine(&mut errs, "spec", validating::compile_binding(b).map(drop));
        errs
    }

    pub(super) fn vapb_update(
        n: &ValidatingAdmissionPolicyBinding,
        o: &ValidatingAdmissionPolicyBinding,
    ) -> ErrorList {
        update(n, o, vapb)
    }

    pub(super) fn map(p: &MutatingAdmissionPolicy) -> ErrorList {
        let mut errs = validate_meta::<MutatingAdmissionPolicy>(&p.metadata);
        param_kind(&mut errs, p.spec.param_kind.as_deref());
        match_constraints(&mut errs, p.spec.match_constraints.as_deref());
        let compiled = mutating::compile_policy(p);
        if let Some(e) = compiled.error.as_deref() {
            engine_err(&mut errs, "spec", e);
        }
        errs
    }

    pub(super) fn map_update(
        n: &MutatingAdmissionPolicy,
        o: &MutatingAdmissionPolicy,
    ) -> ErrorList {
        update(n, o, map)
    }

    pub(super) fn mapb(b: &MutatingAdmissionPolicyBinding) -> ErrorList {
        let mut errs = validate_meta::<MutatingAdmissionPolicyBinding>(&b.metadata);
        param_ref(&mut errs, b.spec.param_ref.as_deref());
        match_resources(&mut errs, b.spec.match_resources.as_deref());
        engine(&mut errs, "spec", mutating::compile_binding(b).map(drop));
        errs
    }

    pub(super) fn mapb_update(
        n: &MutatingAdmissionPolicyBinding,
        o: &MutatingAdmissionPolicyBinding,
    ) -> ErrorList {
        update(n, o, mapb)
    }
}

api_kind!(MutatingWebhookConfiguration, rk_api_admissionregistration::MutatingWebhookConfigurationList, MUTATINGWEBHOOKCONFIGURATIONS {
    defaults!(rk_api_admissionregistration::defaults::apply_defaults_mutating_webhook_configuration);
    validators!(admission_config::mwc, admission_config::mwc_update);
    printer_table!(mutating_webhook_configuration);

    /// `mutatingWebhookConfigurationStrategy`: any `webhooks` change bumps
    /// `metadata.generation`.
    fn spec_eq(&self, old: &Self) -> bool {
        self.webhooks == old.webhooks
    }
});

api_kind!(ValidatingWebhookConfiguration, rk_api_admissionregistration::ValidatingWebhookConfigurationList, VALIDATINGWEBHOOKCONFIGURATIONS {
    defaults!(rk_api_admissionregistration::defaults::apply_defaults_validating_webhook_configuration);
    validators!(admission_config::vwc, admission_config::vwc_update);
    printer_table!(validating_webhook_configuration);

    /// `validatingWebhookConfigurationStrategy`: any `webhooks` change bumps
    /// `metadata.generation`.
    fn spec_eq(&self, old: &Self) -> bool {
        self.webhooks == old.webhooks
    }
});

api_kind!(ValidatingAdmissionPolicy, rk_api_admissionregistration::ValidatingAdmissionPolicyList, VALIDATINGADMISSIONPOLICIES {
    defaults!(rk_api_admissionregistration::defaults::apply_defaults_validating_admission_policy);
    validators!(admission_config::vap, admission_config::vap_update);
    printer_table!(validating_admission_policy);
    status_kind!(reset);
    spec_eq!();

    fn admission_param(&self) -> Option<AdmissionParamObject<'_>> {
        Some(AdmissionParamObject::ValidatingPolicy(self))
    }
});

api_kind!(ValidatingAdmissionPolicyBinding, rk_api_admissionregistration::ValidatingAdmissionPolicyBindingList, VALIDATINGADMISSIONPOLICYBINDINGS {
    defaults!(rk_api_admissionregistration::defaults::apply_defaults_validating_admission_policy_binding);
    validators!(admission_config::vapb, admission_config::vapb_update);
    printer_table!(validating_admission_policy_binding);
    spec_eq!();

    fn admission_param(&self) -> Option<AdmissionParamObject<'_>> {
        Some(AdmissionParamObject::ValidatingBinding(self))
    }
});

api_kind!(MutatingAdmissionPolicy, rk_api_admissionregistration::MutatingAdmissionPolicyList, MUTATINGADMISSIONPOLICIES {
    defaults!(rk_api_admissionregistration::defaults::apply_defaults_mutating_admission_policy);
    validators!(admission_config::map, admission_config::map_update);
    printer_table!(mutating_admission_policy);
    spec_eq!();

    fn admission_param(&self) -> Option<AdmissionParamObject<'_>> {
        Some(AdmissionParamObject::MutatingPolicy(self))
    }
});

api_kind!(MutatingAdmissionPolicyBinding, rk_api_admissionregistration::MutatingAdmissionPolicyBindingList, MUTATINGADMISSIONPOLICYBINDINGS {
    defaults!(rk_api_admissionregistration::defaults::apply_defaults_mutating_admission_policy_binding);
    validators!(admission_config::mapb, admission_config::mapb_update);
    printer_table!(mutating_admission_policy_binding);
    spec_eq!();

    fn admission_param(&self) -> Option<AdmissionParamObject<'_>> {
        Some(AdmissionParamObject::MutatingBinding(self))
    }
});

api_kind!(APIService, rk_api_apiregistration::APIServiceList, APISERVICES {
    defaults!(crate::aggregation::validation::set_defaults);
    validators!(
        crate::aggregation::validation::validate_api_service,
        crate::aggregation::validation::validate_api_service_update
    );
    spec_eq!();

    /// The kube-aggregator `apiServerStrategy` has no declarative validation.
    const DECLARATIVE_VALIDATION: bool = false;
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::api_service(items, list, opts)
    }

    /// `apiServerStrategy.PrepareForUpdate`: the status is kept from the
    /// stored object, except that a stale `Available=True` / `Local` is
    /// dropped once `spec.service` is set (a local → Service takeover), so
    /// nothing reads the remote backend as available before its first probe.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        crate::aggregation::validation::clear_stale_local_available(self);
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    fn api_service(&self) -> Option<&APIService> {
        Some(self)
    }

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

mod resource;
pub use resource::*;

// ---------------------------------------------------------------------------
// storagemigration.k8s.io/v1
// ---------------------------------------------------------------------------

/// `storagemigration.MigrationRunning`.
pub const SVM_CONDITION_RUNNING: &str = "Running";
/// `storagemigration.MigrationSucceeded`.
pub const SVM_CONDITION_SUCCEEDED: &str = "Succeeded";
/// `storagemigration.MigrationFailed`.
pub const SVM_CONDITION_FAILED: &str = "Failed";

/// Upstream `isConditionTrue` of the storage version migration validation.
fn svm_condition_true(svm: &StorageVersionMigration, type_: &str) -> bool {
    svm.status
        .conditions
        .iter()
        .any(|c| c.type_ == type_ && c.status == "True")
}

/// `ValidateStorageVersionMigration` (create): DNS-subdomain name and a
/// required `spec.resource.resource` (`spec.resource.group` may be empty:
/// the legacy core group).
pub fn validate_storage_version_migration(svm: &StorageVersionMigration) -> ErrorList {
    let mut errs = validate_object_meta(
        &svm.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    if svm.spec.resource.resource.is_empty() {
        errs.push(FieldError::required(
            &FieldPath::new("spec").child("resource").child("resource"),
            "resource is required",
        ));
    }
    errs
}

/// `ValidateStorageVersionMigrationUpdate`: the create rules,
/// `ValidateObjectMetaUpdate`, and an immutable `spec.resource` (the group
/// and resource being migrated never change).
pub fn validate_storage_version_migration_update(
    new: &StorageVersionMigration,
    old: &StorageVersionMigration,
) -> ErrorList {
    let mut errs = validate_storage_version_migration(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    ));
    let path = FieldPath::new("spec").child("resource");
    let (n, o) = (&new.spec.resource, &old.spec.resource);
    if n.group != o.group {
        errs.push(FieldError::invalid(
            &path.child("group"),
            n.group.as_str(),
            "field is immutable",
        ));
    }
    if n.resource != o.resource {
        errs.push(FieldError::invalid(
            &path.child("resource"),
            n.resource.as_str(),
            "field is immutable",
        ));
    }
    errs
}

/// `ValidateStorageVersionMigrationStatusUpdate`: `ValidateObjectMetaUpdate`,
/// a `status.resourceVersion` that never changes once set, at most one of
/// `Succeeded` / `Failed` true, `Running` false once either is true, neither
/// terminal condition ever reverted, and `metav1validation.ValidateConditions`.
pub fn validate_storage_version_migration_status_update(
    new: &StorageVersionMigration,
    old: &StorageVersionMigration,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let status = FieldPath::new("status");
    if !old.status.resource_version.is_empty()
        && new.status.resource_version != old.status.resource_version
    {
        errs.push(FieldError::invalid(
            &status.child("resourceVersion"),
            new.status.resource_version.as_str(),
            "field is immutable",
        ));
    }
    let conditions = status.child("conditions");
    let succeeded = svm_condition_true(new, SVM_CONDITION_SUCCEEDED);
    let failed = svm_condition_true(new, SVM_CONDITION_FAILED);
    let running = svm_condition_true(new, SVM_CONDITION_RUNNING);
    if succeeded && failed {
        errs.push(FieldError::invalid(
            &conditions,
            SVM_CONDITION_SUCCEEDED,
            "Both success and failed conditions cannot be true at the same time",
        ));
    }
    if running && (succeeded || failed) {
        errs.push(FieldError::invalid(
            &conditions,
            SVM_CONDITION_RUNNING,
            "Running condition cannot be true when success or failed conditions are true",
        ));
    }
    if svm_condition_true(old, SVM_CONDITION_SUCCEEDED) && !succeeded {
        errs.push(FieldError::invalid(
            &conditions,
            SVM_CONDITION_SUCCEEDED,
            "Success condition cannot be set to false once it is true",
        ));
    }
    if svm_condition_true(old, SVM_CONDITION_FAILED) && !failed {
        errs.push(FieldError::invalid(
            &conditions,
            SVM_CONDITION_FAILED,
            "Failed condition cannot be set to false once it is true",
        ));
    }
    dra_conditions(&new.status.conditions, &conditions, &mut errs);
    errs
}

// `storageversionmigration` strategy (KEP-4192): the status is reset on
// create and kept on main updates; `/status` keeps `spec`.
api_kind!(StorageVersionMigration, rk_api_storagemigration::StorageVersionMigrationList, STORAGEVERSIONMIGRATIONS {
    validators!(
        validate_storage_version_migration,
        validate_storage_version_migration_update
    );
    printer_table!(storage_version_migration);
    status_kind!(reset);

    /// `storageVersionMigrationStatusStrategy`
    /// (`pkg/registry/storagemigration/storagemigration/strategy.go`):
    /// `GetResetFields` resets `metadata` and `spec`, and `PrepareForUpdate`
    /// keeps `spec` plus `metav1.ResetObjectMetaForStatus` (labels,
    /// annotations, finalizers, owner references, ... from the stored object).
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> =
        Some(&[&["spec"], &["metadata"]]);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_storage_version_migration_status_update(self, old)
    }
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
    spec_eq!();

    /// `SetObjectDefaults_ResourceClaim`.
    fn apply_defaults(&mut self) {
        crate::dra::default_claim_spec(&mut self.spec);
        crate::dra::default_claim_status(&mut self.status);
    }

    fn default_incoming(&mut self, _now: rk_api_meta::Time) {
        self.apply_defaults();
    }

    /// `resourceclaimStrategy.PrepareForCreate`: the status is reset and
    /// disabled-gate fields are dropped.
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
        crate::dra::drop_disabled_claim_spec(&mut self.spec, None);
    }

    /// `resourceclaimStrategy.PrepareForUpdate`: the status is kept and
    /// disabled-gate fields the stored spec does not use are dropped.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
        crate::dra::drop_disabled_claim_spec(&mut self.spec, Some(&old.spec));
    }

    /// `resourceclaimStatusStrategy.PrepareForUpdate` (`self` is the stored
    /// claim): disabled-gate status fields are dropped and the status of
    /// deallocated devices is pruned before validation.
    fn adopt_status(&mut self, new: &Self) {
        let old = core::mem::replace(&mut self.status, new.status.clone());
        crate::dra::prepare_claim_status(&mut self.status, &old);
    }

    fn dra(&self) -> Option<crate::dra::DraObject<'_>> {
        Some(crate::dra::DraObject::Claim(self))
    }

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
    printer_table!(resource_claim_template);
    spec_eq!();

    /// `SetObjectDefaults_ResourceClaimTemplate`.
    fn apply_defaults(&mut self) {
        crate::dra::default_claim_spec(&mut self.spec.spec);
    }

    fn default_incoming(&mut self, _now: rk_api_meta::Time) {
        self.apply_defaults();
    }

    /// `resourceClaimTemplateStrategy.PrepareForCreate`.
    fn prepare_for_create(&mut self) {
        crate::dra::drop_disabled_claim_spec(&mut self.spec.spec, None);
    }

    /// `resourceClaimTemplateStrategy.PrepareForUpdate`.
    fn prepare_for_update(&mut self, old: &Self) {
        crate::dra::drop_disabled_claim_spec(&mut self.spec.spec, Some(&old.spec.spec));
    }

    fn dra(&self) -> Option<crate::dra::DraObject<'_>> {
        Some(crate::dra::DraObject::Template(self))
    }
});

/// `resourceSliceStrategy.WarningsOnCreate` / `WarningsOnUpdate`
/// (`pkg/registry/resource/resourceslice/strategy.go:81`).
fn dra_driver_case_warnings(driver: &str) -> Vec<String> {
    if driver != driver.to_lowercase() {
        vec![format!(
            "spec.driver: driver names should be lowercase; {driver:?} contains uppercase characters"
        )]
    } else {
        Vec::new()
    }
}

// `resourceslice` strategy: `metadata.generation` tracks the spec
// (`gen = true` in the registry).
api_kind!(ResourceSlice, rk_api_resource::ResourceSliceList, RESOURCESLICES {
    admission_variant!(ResourceSlice);
    validators!(validate_resource_slice, validate_resource_slice_update);
    printer_table!(resource_slice);
    spec_eq!();

    fn warnings_on_create(&self) -> Vec<String> {
        dra_driver_case_warnings(&self.spec.driver)
    }

    fn warnings_on_update(&self, _old: &Self) -> Vec<String> {
        dra_driver_case_warnings(&self.spec.driver)
    }

    /// `SetDefaults_DeviceTaint`: `timeAdded` defaults to the request time.
    fn default_incoming(&mut self, now: rk_api_meta::Time) {
        crate::dra::default_slice_taints(self, now);
    }

    /// `resourceSliceStrategy.PrepareForCreate`.
    fn prepare_for_create(&mut self) {
        crate::dra::drop_disabled_slice(self, None);
    }

    /// `resourceSliceStrategy.PrepareForUpdate`: upstream compares the specs
    /// (for `metadata.generation`) BEFORE it drops disabled-gate fields, so
    /// an update whose only change is such a field still bumps the
    /// generation although the stored spec stays the same.
    fn prepare_for_update(&mut self, old: &Self) {
        let changed = self.spec != old.spec;
        crate::dra::drop_disabled_slice(self, Some(old));
        if changed && self.spec == old.spec {
            self.metadata.generation = old.metadata.generation + 1;
        }
    }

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
mod v138_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_qos_classes() {
        let mut spec = rk_api_core::PodSpec {
            containers: Some(vec![rk_api_core::Container::default()]),
            ..Default::default()
        };
        assert_eq!(compute_pod_qos(&spec), "BestEffort");
        let q = Quantity::parse("100m").unwrap();
        let mut m = BTreeMap::new();
        m.insert("cpu".to_owned(), q);
        m.insert("memory".to_owned(), Quantity::parse("64Mi").unwrap());
        if let Some(c) = spec.containers.as_mut().and_then(|c| c.first_mut()) {
            c.resources.limits = Some(m.clone());
            c.resources.requests = Some(m.clone());
        }
        assert_eq!(compute_pod_qos(&spec), "Guaranteed");
        m.remove("memory");
        if let Some(c) = spec.containers.as_mut().and_then(|c| c.first_mut()) {
            c.resources.limits = Some(m);
        }
        assert_eq!(compute_pod_qos(&spec), "Burstable");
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

    /// PA-4: converting an `Event` between `v1` and `events.k8s.io/v1`
    /// keeps every `managedFields` entry verbatim (upstream never
    /// re-versions managed fields on conversion).
    #[test]
    fn event_conversion_keeps_managed_fields_verbatim() {
        let entry = |api_version: &str, fields: &str| rk_api_meta::ManagedFieldsEntry {
            manager: "m".to_owned(),
            operation: "Update".to_owned(),
            api_version: api_version.to_owned(),
            time: Some(rk_api_meta::Time::from_unix_seconds(1)),
            fields_type: "FieldsV1".to_owned(),
            fields_v1: Some(rk_api_meta::FieldsV1::new(fields.as_bytes().to_vec())),
            subresource: String::new(),
        };
        let entries = vec![
            entry("v1", r#"{"f:message":{},"f:involvedObject":{}}"#),
            entry("events.k8s.io/v1", r#"{"f:note":{},"f:regarding":{}}"#),
        ];
        let mut core = Event::default();
        core.metadata.managed_fields.clone_from(&entries);
        let v1 = core_to_event_v1(core);
        assert_eq!(v1.metadata.managed_fields, entries);
        assert_eq!(event_v1_to_core(v1).metadata.managed_fields, entries);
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
        let long_expression = "1".repeat(crate::dra::CEL_SELECTOR_EXPRESSION_MAX_LEN + 1);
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

    /// A typed object from its JSON form, decoded like a request body.
    fn typed<M: Message>(json: &serde_json::Value) -> M {
        let mut warnings = Vec::new();
        rk_wire::decode_json(
            json.to_string().as_bytes(),
            &rk_wire::DecodeOptions::default(),
            &mut warnings,
        )
        .unwrap()
    }

    #[allow(clippy::needless_pass_by_value)]
    fn slice_of(spec: serde_json::Value) -> ResourceSlice {
        typed(&serde_json::json!({
            "metadata": {"name": "s"},
            "spec": spec
        }))
    }

    #[allow(clippy::needless_pass_by_value)]
    fn messages(errs: ErrorList) -> Vec<String> {
        errs.iter().map(ToString::to_string).collect()
    }

    /// `rk-scheduler-preemption-dra` R5-20: the rules of list-type attribute
    /// values, which any write can carry since v1.38 (`DRAListTypeAttributes`).
    #[test]
    fn dra_list_attribute_rules_guard_slices_that_already_have_list_values() {
        let slice = |devices: serde_json::Value| {
            slice_of(serde_json::json!({
                "driver": "gpu.example.com",
                "pool": {"name": "pool-a", "generation": 1, "resourceSliceCount": 1},
                "nodeName": "n1",
                "devices": devices
            }))
        };
        let device = |attributes: serde_json::Value| serde_json::json!([{"name": "g0", "attributes": attributes}]);
        assert_eq!(
            messages(validate_resource_slice(&slice(device(
                serde_json::json!({"ids": {"ints": [1, 2]}, "tags": {"strings": ["a"]},
                                   "flags": {"bools": [true]}, "fw": {"versions": ["1.2.3"]}})
            )))),
            [] as [&str; 0]
        );
        let ids: Vec<i64> = (0..49).collect();
        let errs = messages(validate_resource_slice(&slice(device(
            serde_json::json!({"ids": {"ints": ids}}),
        ))));
        assert!(
            errs.iter()
                .any(|e| e.starts_with("spec.devices[0]: Invalid value: ")
                    && e.ends_with("the total number of attribute values must not exceed 48")),
            "{errs:?}"
        );
        assert_eq!(
            messages(validate_resource_slice(&slice(device(
                serde_json::json!({"model": {"strings": ["ok", "x".repeat(65)]}})
            )))),
            [
                "spec.devices[0].attributes[model].strings[1]: Too long: may not be more than 64 bytes"
            ]
        );
        let errs = messages(validate_resource_slice(&slice(device(
            serde_json::json!({"model": {"versions": ["1.2.3", "1.2"]}}),
        ))));
        assert!(
            matches!(errs.as_slice(), [e] if e.starts_with(
                "spec.devices[0].attributes[model].versions[1]: Invalid value: \"1.2\": must be a string compatible with semver.org spec 2.0.0"
            )),
            "{errs:?}"
        );
        // A slice with list attributes is limited to 64 devices.
        let mut devices: Vec<serde_json::Value> = (0..65)
            .map(|i| serde_json::json!({"name": format!("g{i}")}))
            .collect();
        assert_eq!(
            messages(validate_resource_slice(&slice(serde_json::json!(devices)))),
            [] as [&str; 0]
        );
        if let Some(first) = devices.first_mut() {
            first["attributes"] = serde_json::json!({"models": {"strings": ["a", "b"]}});
        }
        assert_eq!(
            messages(validate_resource_slice(&slice(serde_json::json!(devices)))),
            ["spec.devices: Too many: 65: must have at most 64 items"]
        );
    }

    /// R5-16: a stored selector is not compiled again (it was valid when it
    /// was written), a new or changed one is.
    #[test]
    fn dra_device_class_update_compiles_only_new_selectors() {
        let class = |expressions: &[&str]| {
            let mut class = DeviceClass::default();
            class.metadata.name = "gpu".to_owned();
            class.metadata.resource_version = "1".to_owned();
            class.spec.selectors = expressions
                .iter()
                .map(|e| rk_api_resource::DeviceSelector {
                    cel: Some(Box::new(rk_api_resource::CELDeviceSelector {
                        expression: (*e).to_owned(),
                    })),
                })
                .collect();
            class
        };
        // Stored before the expression was checked at admission.
        let old = class(&["noSuchVar", "1"]);
        let errs = messages(validate_device_class(&old));
        assert!(
            matches!(errs.as_slice(), [a, b]
                if a.starts_with("spec.selectors[0].cel.expression: Invalid value: \"noSuchVar\": compilation failed: ")
                    && b == "spec.selectors[1].cel.expression: Invalid value: \"1\": must evaluate to bool or the unknown type, not int"),
            "{errs:?}"
        );
        let mut unchanged = old.clone();
        unchanged.spec.extended_resource_name = Some("example.com/gpu".to_owned());
        assert_eq!(
            messages(validate_device_class_update(&unchanged, &old)),
            [] as [&str; 0]
        );
        // Any change to the list validates the whole list as new.
        let changed = class(&["noSuchVar", "true"]);
        let errs = messages(validate_device_class_update(&changed, &old));
        assert!(
            matches!(errs.as_slice(), [a]
                if a.starts_with("spec.selectors[0].cel.expression: Invalid value: \"noSuchVar\": compilation failed: ")),
            "{errs:?}"
        );
    }

    /// R5-18 / R5-16 / R6 P0-14: the helpers behind the request policy and the
    /// `skipNodeOperations` rules.
    #[test]
    fn dra_quantity_keys_map_keys_and_skip_node_operations() {
        let key = |s: &str| {
            let q = Quantity::parse(s).unwrap();
            DraQuantityKey::from_quantity(&q)
        };
        let disp = |s: &str| {
            let q = Quantity::parse(s).unwrap();
            DraQuantityKey::from_quantity(&q).display_bounded(&q)
        };
        assert_eq!(disp("1Gi"), "1073741824");
        assert_eq!(disp("1k"), "1000");
        assert_eq!(disp("1000"), "1000");
        assert_eq!(disp("1500m"), "1.5");
        assert_eq!(disp("-2"), "-2");
        assert_eq!(disp("0"), "0");
        assert_eq!(key("1"), key("1.0"));
        assert_eq!(key("1"), key("1000m"));
        assert_eq!(key("-0"), key("0"));
        assert_eq!(key("1k"), key("1000"));
        assert_eq!(key("1Gi"), key("1073741824"));
        // Huge exponents stay O(input_len) without zero-expanding.
        assert_eq!(key("1e999999"), key("10e999998"));
        assert_eq!(key("1e1000000000"), key("10e999999999"));
        assert_ne!(key("1e1000000000"), key("2e1000000000"));
        assert_eq!(disp("1e1000000000"), "1e1000000000");

        assert_eq!(dra_map_key("memory"), "memory");
        let long = "k".repeat(97);
        let shown = dra_map_key(&long);
        assert!(shown.len() < long.len() && shown.contains("..."), "{shown}");
        assert_eq!(dra_map_key(&"k".repeat(96)), "k".repeat(96));

        let check = |ops: &[&str]| {
            let mut errs = ErrorList::default();
            let ops: Vec<String> = ops.iter().map(|s| (*s).to_owned()).collect();
            dra_skip_node_operations(&ops, &FieldPath::new("skipNodeOperations"), &mut errs);
            messages(errs)
        };
        assert_eq!(check(&[]), [] as [&str; 0]);
        assert_eq!(
            check(&["NodePrepareResources", "NodeUnprepareResources"]),
            [] as [&str; 0]
        );
        assert_eq!(check(&["*"]), [] as [&str; 0]);
        assert_eq!(
            check(&["NodePrepareResources"]),
            [
                "skipNodeOperations: Invalid value: [\"NodePrepareResources\"]: NodePrepareResources cannot be skipped unless NodeUnprepareResources is also skipped"
            ]
        );
        assert_eq!(
            check(&["Reboot"]),
            [
                "skipNodeOperations[0]: Unsupported value: \"Reboot\": supported values: \"*\", \"NodePrepareResources\", \"NodeUnprepareResources\""
            ]
        );
        assert_eq!(
            check(&["*", "*"]),
            ["skipNodeOperations[1]: Duplicate value: \"*\""]
        );
    }

    /// Astra R2 P1-2: `PersistentVolume` reclaim transition is API-enforced.
    #[test]
    fn pv_reclaim_in_progress_transition_is_api_enforced() {
        let mut base = PersistentVolume::default();
        base.metadata.name = "pv-1".to_owned();
        base.metadata.resource_version = "10".to_owned();
        base.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
        base.status.phase = "Released".to_owned();

        // Cannot set reclaim-in-progress on create.
        let mut on_create = base.clone();
        on_create.metadata.annotations = Some(BTreeMap::from([(
            PV_RECLAIM_IN_PROGRESS_ANNOTATION.to_owned(),
            "n1:1".to_owned(),
        )]));
        assert!(!validate_pv_create(&on_create).is_empty());

        // Cannot set reclaim-in-progress on a Bound PV or a Retain PV.
        let mut bound = base.clone();
        bound.status.phase = "Bound".to_owned();
        let mut bound_marked = bound.clone();
        bound_marked.metadata.annotations = on_create.metadata.annotations.clone();
        assert!(!validate_pv_update(&bound_marked, &bound).is_empty());

        let mut retain = base.clone();
        retain.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        let mut retain_marked = retain.clone();
        retain_marked.metadata.annotations = on_create.metadata.annotations;
        assert!(!validate_pv_update(&retain_marked, &retain).is_empty());

        // Allowed: Released Delete PV transitions into reclaim-in-progress.
        let mut reclaiming = base.clone();
        reclaiming.metadata.annotations = Some(BTreeMap::from([(
            PV_RECLAIM_IN_PROGRESS_ANNOTATION.to_owned(),
            "n1:1".to_owned(),
        )]));
        assert!(validate_pv_update(&reclaiming, &base).is_empty());

        // Allowed: retry refreshes the reclaim token while keeping policy Delete.
        let mut retry = reclaiming.clone();
        retry.metadata.annotations = Some(BTreeMap::from([(
            PV_RECLAIM_IN_PROGRESS_ANNOTATION.to_owned(),
            "n1:2".to_owned(),
        )]));
        assert!(validate_pv_update(&retry, &reclaiming).is_empty());

        // Rejected: changing reclaimPolicy to Retain once reclaim has started.
        let mut flip_retain = reclaiming.clone();
        flip_retain.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        assert!(!validate_pv_update(&flip_retain, &reclaiming).is_empty());

        // Rejected: removing the reclaim-in-progress marker (via main or /status).
        let mut stripped = reclaiming.clone();
        stripped.metadata.annotations = None;
        assert!(!validate_pv_update(&stripped, &reclaiming).is_empty());
        assert!(!validate_pv_status_update(&stripped, &reclaiming).is_empty());
        assert!(!validate_pv_status_update(&reclaiming, &base).is_empty());
    }
}
