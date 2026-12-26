//! Built-in resource registry (57 resources over 17 API groups).
//!
//! One `'static` [`ResourceDef`] per served `group/version/resource`, carrying
//! everything the request pipeline needs that is not typed behaviour: scope,
//! the upstream etcd storage prefix (`pkg/registry/**/storage`), served
//! subresources, generation tracking, delete response shape, TTL and the
//! supported field-selector labels.
//!
//! Typed behaviour (defaulting, strategy, validation, field extraction) lives
//! on [`crate::kind::ApiKind`]; [`with_kind!`](crate::with_kind) maps a
//! [`ResourceId`] to its concrete Rust type with one static `match` (no
//! per-request `dyn` dispatch).

/// `/status` subresource.
pub const SUB_STATUS: u8 = 1;
/// `/scale` subresource (`autoscaling/v1.Scale`).
pub const SUB_SCALE: u8 = 1 << 1;
/// `pods/binding`.
pub const SUB_BINDING: u8 = 1 << 2;
/// `pods/eviction`.
pub const SUB_EVICTION: u8 = 1 << 3;
/// `namespaces/finalize`.
pub const SUB_FINALIZE: u8 = 1 << 4;
/// `certificatesigningrequests/approval`.
pub const SUB_APPROVAL: u8 = 1 << 5;
/// `pods/ephemeralcontainers`.
pub const SUB_EPHEMERAL_CONTAINERS: u8 = 1 << 6;
/// `pods/resize` (KEP-1287, `podResizeStrategy`).
pub const SUB_RESIZE: u8 = 1 << 7;

/// Stable identifier of every registered resource (static dispatch key).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum ResourceId {
    Pods,
    Services,
    Endpoints,
    ConfigMaps,
    Secrets,
    ServiceAccounts,
    Namespaces,
    Nodes,
    PersistentVolumes,
    PersistentVolumeClaims,
    Events,
    LimitRanges,
    ResourceQuotas,
    ReplicationControllers,
    PodTemplates,
    Deployments,
    ReplicaSets,
    DaemonSets,
    StatefulSets,
    ControllerRevisions,
    Leases,
    EndpointSlices,
    EventsV1,
    Roles,
    RoleBindings,
    ClusterRoles,
    ClusterRoleBindings,
    Ingresses,
    NetworkPolicies,
    IngressClasses,
    IpAddresses,
    ServiceCidrs,
    PodDisruptionBudgets,
    HorizontalPodAutoscalers,
    PriorityClasses,
    CertificateSigningRequests,
    ClusterTrustBundles,
    PodCertificateRequests,
    // ---- served-surface additions (kept together; see `ALL`) --------------
    /// `batch/v1` `jobs`.
    Jobs,
    /// `storage.k8s.io/v1` `storageclasses`.
    StorageClasses,
    /// `storage.k8s.io/v1` `csidrivers`.
    CsiDrivers,
    /// `storage.k8s.io/v1` `csinodes`.
    CsiNodes,
    /// `storage.k8s.io/v1` `csistoragecapacities`.
    CsiStorageCapacities,
    /// `storage.k8s.io/v1` `volumeattachments`.
    VolumeAttachments,
    /// `storage.k8s.io/v1` `volumeattributesclasses`.
    VolumeAttributesClasses,
    /// `node.k8s.io/v1` `runtimeclasses`.
    RuntimeClasses,
    /// `admissionregistration.k8s.io/v1` `mutatingwebhookconfigurations`.
    MutatingWebhookConfigurations,
    /// `admissionregistration.k8s.io/v1` `validatingwebhookconfigurations`.
    ValidatingWebhookConfigurations,
    /// `admissionregistration.k8s.io/v1` `validatingadmissionpolicies`.
    ValidatingAdmissionPolicies,
    /// `admissionregistration.k8s.io/v1` `validatingadmissionpolicybindings`.
    ValidatingAdmissionPolicyBindings,
    /// `admissionregistration.k8s.io/v1` `mutatingadmissionpolicies`.
    MutatingAdmissionPolicies,
    /// `admissionregistration.k8s.io/v1` `mutatingadmissionpolicybindings`.
    MutatingAdmissionPolicyBindings,
    FlowSchemas,
    PriorityLevelConfigurations,
    /// `batch/v1` `cronjobs`.
    CronJobs,
    /// `autoscaling/v2` `horizontalpodautoscalers` (cohabits with, and is
    /// the storage version of, `autoscaling/v1`).
    HorizontalPodAutoscalersV2,
    /// `storagemigration.k8s.io/v1` `storageversionmigrations` (KEP-4192).
    StorageVersionMigrations,
    /// `apiextensions.k8s.io/v1` `customresourcedefinitions` (opt-in:
    /// served only by a pipeline built with CRDs enabled, never in
    /// [`ALL`]).
    CustomResourceDefinitions,
    /// `apiregistration.k8s.io/v1` `apiservices` (opt-in: served only by a
    /// pipeline built with the aggregation layer enabled, never in [`ALL`]).
    ApiServices,
    /// `resource.k8s.io/v1` `deviceclasses` (opt-in: served only when dynamic
    /// resource allocation is enabled, never in [`ALL`]).
    DeviceClasses,
    /// `resource.k8s.io/v1` `resourceclaims` (opt-in: served only by a
    /// pipeline built with dynamic resource allocation enabled, never in
    /// [`ALL`]).
    ResourceClaims,
    /// `resource.k8s.io/v1` `resourceclaimtemplates` (opt-in: served only when
    /// dynamic resource allocation is enabled, never in [`ALL`]).
    ResourceClaimTemplates,
    /// `resource.k8s.io/v1` `resourceslices` (opt-in: served only when dynamic
    /// resource allocation is enabled, never in [`ALL`]).
    ResourceSlices,
    /// `resource.k8s.io/v1` `devicetaintrules` (KEP-5055; opt-in: served only
    /// when dynamic resource allocation is enabled, never in [`ALL`]).
    DeviceTaintRules,
    /// `resource.k8s.io/v1beta2` `deviceclasses` (opt-in: [`DraServing::V1AndV1Beta2`];
    /// stored as `v1`).
    DeviceClassesV1Beta2,
    /// `resource.k8s.io/v1beta2` `resourceclaims` (opt-in: [`DraServing::V1AndV1Beta2`];
    /// stored as `v1`).
    ResourceClaimsV1Beta2,
    /// `resource.k8s.io/v1beta2` `resourceclaimtemplates` (opt-in: [`DraServing::V1AndV1Beta2`];
    /// stored as `v1`).
    ResourceClaimTemplatesV1Beta2,
    /// `resource.k8s.io/v1beta2` `resourceslices` (opt-in: [`DraServing::V1AndV1Beta2`];
    /// stored as `v1`).
    ResourceSlicesV1Beta2,
    /// `resource.k8s.io/v1beta2` `devicetaintrules` (opt-in: [`DraServing::V1AndV1Beta2`];
    /// stored as `v1`).
    DeviceTaintRulesV1Beta2,
}

const _: () = assert!(core::mem::size_of::<ResourceId>() == 1);

/// Static description of one served resource.
#[derive(Debug)]
pub struct ResourceDef {
    /// Dispatch key.
    pub id: ResourceId,
    /// API group (`""` = legacy core).
    pub group: &'static str,
    /// API version.
    pub version: &'static str,
    /// Plural resource name.
    pub resource: &'static str,
    /// Singular resource name (discovery).
    pub singular: &'static str,
    /// Kind.
    pub kind: &'static str,
    /// List kind.
    pub list_kind: &'static str,
    /// Namespace-scoped.
    pub namespaced: bool,
    /// Storage key prefix including the trailing `/` (`/registry/pods/`).
    pub prefix: &'static str,
    /// Served subresources (`SUB_*` bits).
    pub sub: u8,
    /// `metadata.generation` is maintained by the strategy (1 on create,
    /// `+1` on every spec change).
    pub tracks_generation: bool,
    /// DELETE answers with the deleted object instead of a `Status`.
    pub return_deleted: bool,
    /// PUT on a missing object creates it (`AllowCreateOnUpdate`). Matches
    /// the upstream v1.37.3 strategies: `true` only for `services`
    /// (`pkg/registry/core/service/strategy.go:103-105`), `endpoints`,
    /// both `events` APIs, `limitranges`
    /// (`core/limitrange/strategy.go:69-71`), `leases` and the four RBAC
    /// kinds (`rbac/{role,rolebinding,clusterrole,clusterrolebinding}/strategy.go`).
    /// Pinned by the `create_on_update_matches_upstream` test.
    pub create_on_update: bool,
    /// PUT without `metadata.resourceVersion` overwrites the latest stored
    /// state (`AllowUnconditionalUpdate`). `false` rejects it with `422`
    /// `metadata.resourceVersion: must be specified for an update`
    /// (`coordination/v1` `Lease`, `policy/v1` `PodDisruptionBudget`).
    pub unconditional_update: bool,
    /// Storage TTL in seconds (`0` = none; core `events` use 1h).
    pub ttl_secs: u32,
    /// Discovery short names.
    pub short_names: &'static [&'static str],
    /// Kind-specific field-selector labels (beyond `metadata.name` /
    /// `metadata.namespace`).
    pub field_labels: &'static [&'static str],
}

impl ResourceDef {
    /// `apiVersion` string (`v1` or `group/version`).
    #[must_use]
    pub fn api_version(&self) -> &'static str {
        // Every served group/version pair is enumerated so the string is `'static`.
        match (self.group, self.version) {
            ("", _) => "v1",
            ("apps", _) => "apps/v1",
            ("coordination.k8s.io", _) => "coordination.k8s.io/v1",
            ("discovery.k8s.io", _) => "discovery.k8s.io/v1",
            ("events.k8s.io", _) => "events.k8s.io/v1",
            ("rbac.authorization.k8s.io", _) => "rbac.authorization.k8s.io/v1",
            ("networking.k8s.io", _) => "networking.k8s.io/v1",
            ("policy", _) => "policy/v1",
            ("autoscaling", "v2") => "autoscaling/v2",
            ("autoscaling", _) => "autoscaling/v1",
            ("scheduling.k8s.io", _) => "scheduling.k8s.io/v1",
            ("certificates.k8s.io", _) => "certificates.k8s.io/v1",
            ("batch", _) => "batch/v1",
            ("storage.k8s.io", _) => "storage.k8s.io/v1",
            ("node.k8s.io", _) => "node.k8s.io/v1",
            ("admissionregistration.k8s.io", _) => "admissionregistration.k8s.io/v1",
            ("flowcontrol.apiserver.k8s.io", _) => "flowcontrol.apiserver.k8s.io/v1",
            ("apiextensions.k8s.io", _) => "apiextensions.k8s.io/v1",
            ("apiregistration.k8s.io", _) => "apiregistration.k8s.io/v1",
            ("resource.k8s.io", "v1beta2") => "resource.k8s.io/v1beta2",
            ("resource.k8s.io", _) => "resource.k8s.io/v1",
            ("storagemigration.k8s.io", _) => "storagemigration.k8s.io/v1",
            _ => "",
        }
    }

    /// Upstream Go internal package name for `fmt.Sprintf("%T", obj)` in
    /// `endpoints/handlers/response.go:418,438` (e.g. `core`, `apps`, `rbac`).
    #[must_use]
    pub fn go_pkg(&self) -> &str {
        if self.group.is_empty() {
            "core"
        } else {
            self.group.split('.').next().unwrap_or(self.group)
        }
    }

    /// Whether `sub` (`SUB_*`) is served.
    #[must_use]
    pub const fn has(&self, sub: u8) -> bool {
        self.sub & sub != 0
    }

    /// Whether `DELETE` on the collection (`deletecollection`) is supported.
    ///
    /// Upstream `pkg/registry/core/namespace/storage/storage.go:44-308`:
    /// `namespaces` implements `rest.GracefulDeleter` but not
    /// `rest.CollectionDeleter`, so no `deletecollection` route is installed.
    #[must_use]
    pub const fn allows_delete_collection(&self) -> bool {
        !matches!(self.id, ResourceId::Namespaces)
    }

    /// Whether the upstream REST storage implements
    /// `rest.CorruptObjectDeleterProvider`
    /// (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/delete.go:147`).
    ///
    /// Upstream deletable storages that do NOT implement it (and therefore
    /// fail `ignoreStoreReadErrorWithClusterBreakingPotential=true` with
    /// `500 InternalError` before authorization and before reading storage):
    /// - `namespaces`: `pkg/registry/core/namespace/storage/storage.go:44` holds
    ///   `store *genericregistry.Store` as a named field rather than embedding it.
    /// - `roles`, `rolebindings`, `clusterroles`, `clusterrolebindings`: wrapped
    ///   in `pkg/registry/rbac/*/policybased/storage.go` (wired at
    ///   `pkg/registry/rbac/rest/storage_rbac.go:110-125`), which embeds the
    ///   `rest.StandardStorage` interface (omitting `CorruptObjectDeleterProvider`)
    ///   and does not forward `GetCorruptObjDeleter`.
    #[must_use]
    pub const fn allows_unsafe_delete(&self) -> bool {
        !matches!(
            self.id,
            ResourceId::Namespaces
                | ResourceId::Roles
                | ResourceId::RoleBindings
                | ResourceId::ClusterRoles
                | ResourceId::ClusterRoleBindings
        )
    }

    /// Storage key of one object.
    #[must_use]
    pub fn key(&self, namespace: &str, name: &str) -> String {
        let mut k = String::with_capacity(self.prefix.len() + namespace.len() + name.len() + 1);
        k.push_str(self.prefix);
        if self.namespaced {
            k.push_str(namespace);
            k.push('/');
        }
        k.push_str(name);
        k
    }

    /// Storage prefix of a collection (`namespace = ""` lists every namespace).
    #[must_use]
    pub fn collection_prefix(&self, namespace: &str) -> String {
        let mut k = String::with_capacity(self.prefix.len() + namespace.len() + 1);
        k.push_str(self.prefix);
        if self.namespaced && !namespace.is_empty() {
            k.push_str(namespace);
            k.push('/');
        }
        k
    }

    /// Pre-upgrade storage prefix whose unexpired entries remain readable on
    /// `GET` / `LIST` after prefix unification (e.g. `events.k8s.io/v1`
    /// persisted under `/registry/events.k8s.io/events/` before unifying onto
    /// `/registry/events/`).
    #[must_use]
    pub const fn legacy_prefix(&self) -> Option<&'static str> {
        match self.id {
            ResourceId::Events | ResourceId::EventsV1 => Some("/registry/events.k8s.io/events/"),
            _ => None,
        }
    }

    /// Pre-upgrade storage key of one object, if this resource has a legacy
    /// read prefix.
    #[must_use]
    pub fn legacy_key(&self, namespace: &str, name: &str) -> Option<String> {
        let prefix = self.legacy_prefix()?;
        let mut k = String::with_capacity(prefix.len() + namespace.len() + name.len() + 1);
        k.push_str(prefix);
        if self.namespaced {
            k.push_str(namespace);
            k.push('/');
        }
        k.push_str(name);
        Some(k)
    }

    /// Pre-upgrade collection prefix (`namespace = ""` lists every namespace),
    /// if this resource has a legacy read prefix.
    #[must_use]
    pub fn legacy_collection_prefix(&self, namespace: &str) -> Option<String> {
        let prefix = self.legacy_prefix()?;
        let mut k = String::with_capacity(prefix.len() + namespace.len() + 1);
        k.push_str(prefix);
        if self.namespaced && !namespace.is_empty() {
            k.push_str(namespace);
            k.push('/');
        }
        Some(k)
    }

    /// Which upstream field-label conversion func serves this kind
    /// (`Scheme.ConvertFieldLabel`,
    /// `staging/src/k8s.io/apimachinery/pkg/runtime/scheme.go:472-478`).
    #[must_use]
    pub const fn field_label_conversion(&self) -> FieldLabelConversion {
        use ResourceId as R;
        match self.id {
            // `pkg/apis/core/v1/conversion.go:34-55` (Pod), `:75-87` (ReplicationController),
            // `:267-289` (Event), `:304-316` (Secret), `:318-331` (Service);
            // `pkg/apis/events/v1/conversion.go:63-86` (events.k8s.io Event);
            // `pkg/apis/batch/v1/conversion.go` (Job: `status.successful`);
            // `pkg/apis/certificates/v1/conversion.go` (PodCertificateRequest).
            R::Pods
            | R::ReplicationControllers
            | R::Events
            | R::Secrets
            | R::Services
            | R::EventsV1
            | R::Jobs
            | R::PodCertificateRequests => FieldLabelConversion::Custom { namespace: true },
            // `pkg/apis/core/v1/conversion.go:60-72` (Node), `:291-302` (Namespace);
            // `pkg/apis/certificates/v1/conversion.go:30-41` (CertificateSigningRequest, ClusterTrustBundle);
            // `pkg/apis/resource/{v1,v1beta2}/conversion.go` (ResourceSlice).
            R::Nodes
            | R::Namespaces
            | R::CertificateSigningRequests
            | R::ClusterTrustBundles
            | R::ResourceSlices
            | R::ResourceSlicesV1Beta2 => FieldLabelConversion::Custom { namespace: false },
            _ => FieldLabelConversion::Default,
        }
    }

    /// Whether `label` is a supported field-selector label, exactly as
    /// upstream's conversion func accepts it ([`Self::field_label_conversion`]):
    /// the default func takes only `metadata.name` / `metadata.namespace`
    /// (even on cluster-scoped kinds); a kind-specific func takes
    /// `metadata.name`, its [`Self::field_labels`] and `metadata.namespace`
    /// only where it lists it.
    #[must_use]
    pub fn supports_field(&self, label: &str) -> bool {
        match self.field_label_conversion() {
            FieldLabelConversion::Default => {
                matches!(label, "metadata.name" | "metadata.namespace")
            }
            FieldLabelConversion::Custom { namespace } => {
                label == "metadata.name"
                    || (namespace && label == "metadata.namespace")
                    || self.field_labels.contains(&label)
            }
        }
    }
}

/// Upstream field-label conversion func of a kind (`fieldSelector` keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldLabelConversion {
    /// `runtime.DefaultMetaV1FieldSelectorConversion`: `metadata.name` and
    /// `metadata.namespace` only; rejects with `"X" is not a known field
    /// selector: only "metadata.name", "metadata.namespace"`.
    Default,
    /// A kind-specific `AddFieldLabelConversionFunc`; rejects with `field
    /// label not supported: X`.
    Custom {
        /// Whether the func lists `metadata.namespace`.
        namespace: bool,
    },
}

macro_rules! def {
    (
        $name:ident, $id:ident, $group:literal, $version:literal, $resource:literal,
        $singular:literal, $kind:literal, $list:literal, ns = $ns:literal, prefix = $prefix:literal,
        sub = $sub:expr, gen = $gen:literal, ret = $ret:literal, cou = $cou:literal,
        uu = $uu:literal, ttl = $ttl:literal,
        short = [$($short:literal),*], fields = [$($field:literal),*]
    ) => {
        #[doc = concat!("`", $group, "/", $version, "` `", $resource, "`.")]
        pub static $name: ResourceDef = ResourceDef {
            id: ResourceId::$id,
            group: $group,
            version: $version,
            resource: $resource,
            singular: $singular,
            kind: $kind,
            list_kind: $list,
            namespaced: $ns,
            prefix: $prefix,
            sub: $sub,
            tracks_generation: $gen,
            return_deleted: $ret,
            create_on_update: $cou,
            unconditional_update: $uu,
            ttl_secs: $ttl,
            short_names: &[$($short),*],
            field_labels: &[$($field),*],
        };
    };
}

// ---- core/v1 ---------------------------------------------------------------
// `pkg/apis/core/v1/conversion.go:34-55`: Pod field label conversion accepts
// `status.podIPs` and legacy alias `spec.host` (mapped to `spec.nodeName`).
def!(PODS, Pods, "", "v1", "pods", "pod", "Pod", "PodList", ns = true, prefix = "/registry/pods/",
    sub = SUB_STATUS | SUB_BINDING | SUB_EVICTION | SUB_EPHEMERAL_CONTAINERS | SUB_RESIZE, gen = true, ret = true, cou = false, uu = true, ttl = 0,
    short = ["po"], fields = ["spec.nodeName", "spec.restartPolicy", "spec.schedulerName",
    "spec.serviceAccountName", "spec.hostNetwork", "status.phase", "status.podIP",
    "status.podIPs", "status.nominatedNodeName", "spec.host"]);
def!(SERVICES, Services, "", "v1", "services", "service", "Service", "ServiceList", ns = true,
    prefix = "/registry/services/specs/", sub = SUB_STATUS, gen = false, ret = true, cou = true, uu = true,
    ttl = 0, short = ["svc"], fields = ["spec.clusterIP", "spec.type"]);
def!(ENDPOINTS, Endpoints, "", "v1", "endpoints", "endpoints", "Endpoints", "EndpointsList",
    ns = true, prefix = "/registry/services/endpoints/", sub = 0, gen = false, ret = false,
    cou = true, uu = true, ttl = 0, short = ["ep"], fields = []);
def!(CONFIGMAPS, ConfigMaps, "", "v1", "configmaps", "configmap", "ConfigMap", "ConfigMapList",
    ns = true, prefix = "/registry/configmaps/", sub = 0, gen = false, ret = false, cou = false, uu = true,
    ttl = 0, short = ["cm"], fields = []);
def!(SECRETS, Secrets, "", "v1", "secrets", "secret", "Secret", "SecretList", ns = true,
    prefix = "/registry/secrets/", sub = 0, gen = false, ret = false, cou = false, uu = true, ttl = 0,
    short = [], fields = ["type"]);
// `ret = true`: `ReturnDeletedObject: true` in upstream
// `pkg/registry/core/{serviceaccount,persistentvolume,persistentvolumeclaim,
// resourcequota,podtemplate}/storage/storage.go` (also pods, services and
// namespaces; every other served store returns a `Status`).
def!(SERVICEACCOUNTS, ServiceAccounts, "", "v1", "serviceaccounts", "serviceaccount",
    "ServiceAccount", "ServiceAccountList", ns = true, prefix = "/registry/serviceaccounts/",
    sub = 0, gen = false, ret = true, cou = false, uu = true, ttl = 0, short = ["sa"], fields = []);
def!(NAMESPACES, Namespaces, "", "v1", "namespaces", "namespace", "Namespace", "NamespaceList",
    ns = false, prefix = "/registry/namespaces/", sub = SUB_STATUS | SUB_FINALIZE, gen = false,
    ret = true, cou = false, uu = true, ttl = 0, short = ["ns"], fields = ["status.phase"]);
def!(NODES, Nodes, "", "v1", "nodes", "node", "Node", "NodeList", ns = false,
    prefix = "/registry/minions/", sub = SUB_STATUS, gen = false, ret = false, cou = false, uu = true, ttl = 0,
    short = ["no"], fields = ["spec.unschedulable"]);
def!(PERSISTENTVOLUMES, PersistentVolumes, "", "v1", "persistentvolumes", "persistentvolume",
    "PersistentVolume", "PersistentVolumeList", ns = false, prefix = "/registry/persistentvolumes/",
    sub = SUB_STATUS, gen = false, ret = true, cou = false, uu = true, ttl = 0, short = ["pv"], fields = []);
def!(PERSISTENTVOLUMECLAIMS, PersistentVolumeClaims, "", "v1", "persistentvolumeclaims",
    "persistentvolumeclaim", "PersistentVolumeClaim", "PersistentVolumeClaimList", ns = true,
    prefix = "/registry/persistentvolumeclaims/", sub = SUB_STATUS, gen = false, ret = true,
    cou = false, uu = true, ttl = 0, short = ["pvc"], fields = []);
def!(EVENTS, Events, "", "v1", "events", "event", "Event", "EventList", ns = true,
    prefix = "/registry/events/", sub = 0, gen = false, ret = false, cou = true, uu = true, ttl = 3600,
    short = ["ev"], fields = ["involvedObject.kind", "involvedObject.namespace",
    "involvedObject.name", "involvedObject.uid", "involvedObject.apiVersion",
    "involvedObject.resourceVersion", "involvedObject.fieldPath", "reason",
    "reportingComponent", "source", "type"]);
def!(LIMITRANGES, LimitRanges, "", "v1", "limitranges", "limitrange", "LimitRange",
    "LimitRangeList", ns = true, prefix = "/registry/limitranges/", sub = 0, gen = false,
    ret = false, cou = true, uu = true, ttl = 0, short = ["limits"], fields = []);
def!(RESOURCEQUOTAS, ResourceQuotas, "", "v1", "resourcequotas", "resourcequota",
    "ResourceQuota", "ResourceQuotaList", ns = true, prefix = "/registry/resourcequotas/",
    sub = SUB_STATUS, gen = false, ret = true, cou = false, uu = true, ttl = 0, short = ["quota"],
    fields = []);
def!(REPLICATIONCONTROLLERS, ReplicationControllers, "", "v1", "replicationcontrollers",
    "replicationcontroller", "ReplicationController", "ReplicationControllerList", ns = true,
    prefix = "/registry/controllers/", sub = SUB_STATUS | SUB_SCALE, gen = true, ret = false,
    cou = false, uu = true, ttl = 0, short = ["rc"], fields = ["status.replicas"]);
def!(PODTEMPLATES, PodTemplates, "", "v1", "podtemplates", "podtemplate", "PodTemplate",
    "PodTemplateList", ns = true, prefix = "/registry/podtemplates/", sub = 0, gen = true,
    ret = true, cou = false, uu = true, ttl = 0, short = [], fields = []);

// ---- apps/v1 ---------------------------------------------------------------
def!(DEPLOYMENTS, Deployments, "apps", "v1", "deployments", "deployment", "Deployment",
    "DeploymentList", ns = true, prefix = "/registry/deployments/", sub = SUB_STATUS | SUB_SCALE,
    gen = true, ret = false, cou = false, uu = true, ttl = 0, short = ["deploy"], fields = []);
def!(REPLICASETS, ReplicaSets, "apps", "v1", "replicasets", "replicaset", "ReplicaSet",
    "ReplicaSetList", ns = true, prefix = "/registry/replicasets/", sub = SUB_STATUS | SUB_SCALE,
    gen = true, ret = false, cou = false, uu = true, ttl = 0, short = ["rs"], fields = []);
def!(DAEMONSETS, DaemonSets, "apps", "v1", "daemonsets", "daemonset", "DaemonSet",
    "DaemonSetList", ns = true, prefix = "/registry/daemonsets/", sub = SUB_STATUS, gen = true,
    ret = false, cou = false, uu = true, ttl = 0, short = ["ds"], fields = []);
def!(STATEFULSETS, StatefulSets, "apps", "v1", "statefulsets", "statefulset", "StatefulSet",
    "StatefulSetList", ns = true, prefix = "/registry/statefulsets/",
    sub = SUB_STATUS | SUB_SCALE, gen = true, ret = false, cou = false, uu = true, ttl = 0, short = ["sts"],
    fields = []);
def!(CONTROLLERREVISIONS, ControllerRevisions, "apps", "v1", "controllerrevisions",
    "controllerrevision", "ControllerRevision", "ControllerRevisionList", ns = true,
    prefix = "/registry/controllerrevisions/", sub = 0, gen = false, ret = false, cou = false, uu = true,
    ttl = 0, short = [], fields = []);

// ---- coordination.k8s.io / discovery.k8s.io / events.k8s.io -----------------
def!(LEASES, Leases, "coordination.k8s.io", "v1", "leases", "lease", "Lease", "LeaseList",
    ns = true, prefix = "/registry/leases/", sub = 0, gen = false, ret = false, cou = true, uu = false,
    ttl = 0, short = [], fields = []);
def!(ENDPOINTSLICES, EndpointSlices, "discovery.k8s.io", "v1", "endpointslices",
    "endpointslice", "EndpointSlice", "EndpointSliceList", ns = true,
    prefix = "/registry/endpointslices/", sub = 0, gen = true, ret = false, cou = false, uu = true, ttl = 0,
    short = [], fields = []);
def!(EVENTS_V1, EventsV1, "events.k8s.io", "v1", "events", "event", "Event", "EventList",
    ns = true, prefix = "/registry/events/", sub = 0, gen = false, ret = false,
    cou = true, uu = true, ttl = 3600, short = ["ev"], fields = ["regarding.kind",
    "regarding.namespace", "regarding.name", "regarding.uid", "regarding.apiVersion",
    "regarding.resourceVersion", "regarding.fieldPath", "reason", "reportingController", "type"]);

// ---- rbac.authorization.k8s.io/v1 ------------------------------------------
def!(ROLES, Roles, "rbac.authorization.k8s.io", "v1", "roles", "role", "Role", "RoleList",
    ns = true, prefix = "/registry/roles/", sub = 0, gen = false, ret = false, cou = true, uu = true,
    ttl = 0, short = [], fields = []);
def!(ROLEBINDINGS, RoleBindings, "rbac.authorization.k8s.io", "v1", "rolebindings",
    "rolebinding", "RoleBinding", "RoleBindingList", ns = true, prefix = "/registry/rolebindings/",
    sub = 0, gen = false, ret = false, cou = true, uu = true, ttl = 0, short = [], fields = []);
def!(CLUSTERROLES, ClusterRoles, "rbac.authorization.k8s.io", "v1", "clusterroles",
    "clusterrole", "ClusterRole", "ClusterRoleList", ns = false, prefix = "/registry/clusterroles/",
    sub = 0, gen = false, ret = false, cou = true, uu = true, ttl = 0, short = [], fields = []);
def!(CLUSTERROLEBINDINGS, ClusterRoleBindings, "rbac.authorization.k8s.io", "v1",
    "clusterrolebindings", "clusterrolebinding", "ClusterRoleBinding", "ClusterRoleBindingList",
    ns = false, prefix = "/registry/clusterrolebindings/", sub = 0, gen = false, ret = false,
    cou = true, uu = true, ttl = 0, short = [], fields = []);

// ---- networking.k8s.io/v1 ----------------------------------------------------
def!(INGRESSES, Ingresses, "networking.k8s.io", "v1", "ingresses", "ingress", "Ingress",
    "IngressList", ns = true, prefix = "/registry/ingress/", sub = SUB_STATUS, gen = true,
    ret = false, cou = false, uu = true, ttl = 0, short = ["ing"], fields = []);
def!(NETWORKPOLICIES, NetworkPolicies, "networking.k8s.io", "v1", "networkpolicies",
    "networkpolicy", "NetworkPolicy", "NetworkPolicyList", ns = true,
    prefix = "/registry/networkpolicies/", sub = 0, gen = true, ret = false, cou = false, uu = true, ttl = 0,
    short = ["netpol"], fields = []);
def!(INGRESSCLASSES, IngressClasses, "networking.k8s.io", "v1", "ingressclasses",
    "ingressclass", "IngressClass", "IngressClassList", ns = false,
    prefix = "/registry/ingressclasses/", sub = 0, gen = true, ret = false, cou = false, uu = true, ttl = 0,
    short = [], fields = []);
def!(IPADDRESSES, IpAddresses, "networking.k8s.io", "v1", "ipaddresses", "ipaddress",
    "IPAddress", "IPAddressList", ns = false, prefix = "/registry/ipaddresses/", sub = 0,
    gen = false, ret = false, cou = false, uu = true, ttl = 0, short = ["ip"], fields = []);
def!(SERVICECIDRS, ServiceCidrs, "networking.k8s.io", "v1", "servicecidrs", "servicecidr",
    "ServiceCIDR", "ServiceCIDRList", ns = false, prefix = "/registry/servicecidrs/",
    sub = SUB_STATUS, gen = false, ret = false, cou = false, uu = true, ttl = 0, short = [], fields = []);

// ---- policy/v1 + autoscaling/v1 ---------------------------------------------
def!(PODDISRUPTIONBUDGETS, PodDisruptionBudgets, "policy", "v1", "poddisruptionbudgets",
    "poddisruptionbudget", "PodDisruptionBudget", "PodDisruptionBudgetList", ns = true,
    prefix = "/registry/poddisruptionbudgets/", sub = SUB_STATUS, gen = true, ret = false,
    cou = false, uu = false, ttl = 0, short = ["pdb"], fields = []);
def!(HORIZONTALPODAUTOSCALERS, HorizontalPodAutoscalers, "autoscaling", "v1",
    "horizontalpodautoscalers", "horizontalpodautoscaler", "HorizontalPodAutoscaler",
    "HorizontalPodAutoscalerList", ns = true, prefix = "/registry/horizontalpodautoscalers/",
    sub = SUB_STATUS, gen = true, ret = false, cou = false, uu = true, ttl = 0, short = ["hpa"], fields = []);
// `autoscaling/v2` is the preferred and the storage version; both versions
// share one storage prefix and convert on the way in and out
// (`pkg/apis/autoscaling/v1/conversion.go`).
def!(HORIZONTALPODAUTOSCALERS_V2, HorizontalPodAutoscalersV2, "autoscaling", "v2",
    "horizontalpodautoscalers", "horizontalpodautoscaler", "HorizontalPodAutoscaler",
    "HorizontalPodAutoscalerList", ns = true, prefix = "/registry/horizontalpodautoscalers/",
    sub = SUB_STATUS, gen = true, ret = false, cou = false, uu = true, ttl = 0, short = ["hpa"], fields = []);

// ---- batch/v1 ----------------------------------------------------------------
def!(CRONJOBS, CronJobs, "batch", "v1", "cronjobs", "cronjob", "CronJob", "CronJobList",
    ns = true, prefix = "/registry/cronjobs/", sub = SUB_STATUS, gen = true, ret = false,
    cou = false, uu = true, ttl = 0, short = ["cj"], fields = []);

// ---- scheduling.k8s.io/v1 ----------------------------------------------------
def!(PRIORITYCLASSES, PriorityClasses, "scheduling.k8s.io", "v1", "priorityclasses",
    "priorityclass", "PriorityClass", "PriorityClassList", ns = false,
    prefix = "/registry/priorityclasses/", sub = 0, gen = true, ret = false, cou = false,
    uu = true, ttl = 0, short = ["pc"], fields = []);

// ---- certificates.k8s.io/v1 --------------------------------------------------
def!(CERTIFICATESIGNINGREQUESTS, CertificateSigningRequests, "certificates.k8s.io", "v1",
    "certificatesigningrequests", "certificatesigningrequest", "CertificateSigningRequest",
    "CertificateSigningRequestList", ns = false,
    prefix = "/registry/certificatesigningrequests/", sub = SUB_STATUS | SUB_APPROVAL,
    gen = false, ret = false, cou = false, uu = true, ttl = 0, short = ["csr"],
    fields = ["spec.signerName"]);
def!(CLUSTERTRUSTBUNDLES, ClusterTrustBundles, "certificates.k8s.io", "v1",
    "clustertrustbundles", "clustertrustbundle", "ClusterTrustBundle",
    "ClusterTrustBundleList", ns = false,
    prefix = "/registry/clustertrustbundles/", sub = 0,
    gen = true, ret = false, cou = false, uu = true, ttl = 0, short = [],
    fields = ["spec.signerName"]);
def!(PODCERTIFICATEREQUESTS, PodCertificateRequests, "certificates.k8s.io", "v1",
    "podcertificaterequests", "podcertificaterequest", "PodCertificateRequest",
    "PodCertificateRequestList", ns = true,
    prefix = "/registry/podcertificaterequests/", sub = SUB_STATUS,
    gen = true, ret = false, cou = false, uu = true, ttl = 0, short = [],
    fields = ["spec.signerName", "spec.nodeName"]);

// ---- batch/v1 ----------------------------------------------------------------
// `cronjobs` stay unserved: their owner node (`rk-controllers-rest`) is not
// done (`tools/served-surface/surface.json`).
def!(JOBS, Jobs, "batch", "v1", "jobs", "job", "Job", "JobList", ns = true,
    prefix = "/registry/jobs/", sub = SUB_STATUS, gen = true, ret = false, cou = false, uu = true,
    ttl = 0, short = [], fields = ["status.successful"]);

// ---- storage.k8s.io/v1 -------------------------------------------------------
def!(STORAGECLASSES, StorageClasses, "storage.k8s.io", "v1", "storageclasses", "storageclass",
    "StorageClass", "StorageClassList", ns = false, prefix = "/registry/storageclasses/", sub = 0,
    gen = false, ret = true, cou = false, uu = true, ttl = 0, short = ["sc"], fields = []);
def!(CSIDRIVERS, CsiDrivers, "storage.k8s.io", "v1", "csidrivers", "csidriver", "CSIDriver",
    "CSIDriverList", ns = false, prefix = "/registry/csidrivers/", sub = 0, gen = false,
    ret = true, cou = false, uu = false, ttl = 0, short = [], fields = []);
def!(CSINODES, CsiNodes, "storage.k8s.io", "v1", "csinodes", "csinode", "CSINode",
    "CSINodeList", ns = false, prefix = "/registry/csinodes/", sub = SUB_STATUS, gen = false,
    ret = true, cou = false, uu = false, ttl = 0, short = [], fields = []);
def!(CSISTORAGECAPACITIES, CsiStorageCapacities, "storage.k8s.io", "v1", "csistoragecapacities",
    "csistoragecapacity", "CSIStorageCapacity", "CSIStorageCapacityList", ns = true,
    prefix = "/registry/csistoragecapacities/", sub = 0, gen = false, ret = false, cou = false,
    uu = false, ttl = 0, short = [], fields = []);
def!(VOLUMEATTACHMENTS, VolumeAttachments, "storage.k8s.io", "v1", "volumeattachments",
    "volumeattachment", "VolumeAttachment", "VolumeAttachmentList", ns = false,
    prefix = "/registry/volumeattachments/", sub = SUB_STATUS, gen = false, ret = true,
    cou = false, uu = false, ttl = 0, short = [], fields = []);
def!(VOLUMEATTRIBUTESCLASSES, VolumeAttributesClasses, "storage.k8s.io", "v1",
    "volumeattributesclasses", "volumeattributesclass", "VolumeAttributesClass",
    "VolumeAttributesClassList", ns = false, prefix = "/registry/volumeattributesclasses/",
    sub = 0, gen = false, ret = true, cou = false, uu = true, ttl = 0, short = ["vac"],
    fields = []);

// ---- node.k8s.io/v1 ----------------------------------------------------------
def!(RUNTIMECLASSES, RuntimeClasses, "node.k8s.io", "v1", "runtimeclasses", "runtimeclass",
    "RuntimeClass", "RuntimeClassList", ns = false, prefix = "/registry/runtimeclasses/", sub = 0,
    gen = false, ret = false, cou = true, uu = false, ttl = 0, short = [], fields = []);

// ---- admissionregistration.k8s.io/v1 ------------------------------------------
// Upstream storage `pkg/registry/admissionregistration/**/storage`: generic
// stores under `/registry/<resource>/<name>`; every strategy tracks
// `metadata.generation` (bumped on spec / `webhooks` changes), disallows
// unconditional PUT updates (`AllowUnconditionalUpdate() = false`), and only
// `validatingadmissionpolicies` serves `/status` (`status.typeChecking`).
def!(MUTATINGWEBHOOKCONFIGURATIONS, MutatingWebhookConfigurations,
    "admissionregistration.k8s.io", "v1", "mutatingwebhookconfigurations",
    "mutatingwebhookconfiguration", "MutatingWebhookConfiguration",
    "MutatingWebhookConfigurationList", ns = false,
    prefix = "/registry/mutatingwebhookconfigurations/", sub = 0, gen = true, ret = false,
    cou = false, uu = false, ttl = 0, short = [], fields = []);
def!(VALIDATINGWEBHOOKCONFIGURATIONS, ValidatingWebhookConfigurations,
    "admissionregistration.k8s.io", "v1", "validatingwebhookconfigurations",
    "validatingwebhookconfiguration", "ValidatingWebhookConfiguration",
    "ValidatingWebhookConfigurationList", ns = false,
    prefix = "/registry/validatingwebhookconfigurations/", sub = 0, gen = true, ret = false,
    cou = false, uu = false, ttl = 0, short = [], fields = []);
def!(VALIDATINGADMISSIONPOLICIES, ValidatingAdmissionPolicies,
    "admissionregistration.k8s.io", "v1", "validatingadmissionpolicies",
    "validatingadmissionpolicy", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyList",
    ns = false, prefix = "/registry/validatingadmissionpolicies/", sub = SUB_STATUS, gen = true,
    ret = false, cou = false, uu = false, ttl = 0, short = [], fields = []);
def!(VALIDATINGADMISSIONPOLICYBINDINGS, ValidatingAdmissionPolicyBindings,
    "admissionregistration.k8s.io", "v1", "validatingadmissionpolicybindings",
    "validatingadmissionpolicybinding", "ValidatingAdmissionPolicyBinding",
    "ValidatingAdmissionPolicyBindingList", ns = false,
    prefix = "/registry/validatingadmissionpolicybindings/", sub = 0, gen = true, ret = false,
    cou = false, uu = false, ttl = 0, short = [], fields = []);
def!(MUTATINGADMISSIONPOLICIES, MutatingAdmissionPolicies,
    "admissionregistration.k8s.io", "v1", "mutatingadmissionpolicies",
    "mutatingadmissionpolicy", "MutatingAdmissionPolicy", "MutatingAdmissionPolicyList",
    ns = false, prefix = "/registry/mutatingadmissionpolicies/", sub = 0, gen = true,
    ret = false, cou = false, uu = false, ttl = 0, short = [], fields = []);
def!(MUTATINGADMISSIONPOLICYBINDINGS, MutatingAdmissionPolicyBindings,
    "admissionregistration.k8s.io", "v1", "mutatingadmissionpolicybindings",
    "mutatingadmissionpolicybinding", "MutatingAdmissionPolicyBinding",
    "MutatingAdmissionPolicyBindingList", ns = false,
    prefix = "/registry/mutatingadmissionpolicybindings/", sub = 0, gen = true, ret = false,
    cou = false, uu = false, ttl = 0, short = [], fields = []);

/// The six `admissionregistration.k8s.io/v1` resources whose objects
/// configure dynamic admission. Upstream webhook
/// `IsExemptAdmissionConfigurationResource`: requests on all six never reach
/// admission webhooks (a broken webhook can always be repaired).
pub static ADMISSION_CONFIGURATION: [&ResourceDef; 6] = [
    &MUTATINGWEBHOOKCONFIGURATIONS,
    &VALIDATINGWEBHOOKCONFIGURATIONS,
    &VALIDATINGADMISSIONPOLICIES,
    &VALIDATINGADMISSIONPOLICYBINDINGS,
    &MUTATINGADMISSIONPOLICIES,
    &MUTATINGADMISSIONPOLICYBINDINGS,
];

/// The four `admissionregistration.k8s.io/v1` policy and binding resources.
/// Upstream `policy/generic/plugin.go` `IsExemptAdmissionConfigurationResource`:
/// CEL admission policies exempt only these four resources so VAP/MAP can
/// protect `ValidatingWebhookConfiguration` and `MutatingWebhookConfiguration`.
pub static ADMISSION_POLICY_CONFIGURATION: [&ResourceDef; 4] = [
    &VALIDATINGADMISSIONPOLICIES,
    &VALIDATINGADMISSIONPOLICYBINDINGS,
    &MUTATINGADMISSIONPOLICIES,
    &MUTATINGADMISSIONPOLICYBINDINGS,
];

/// Whether `group` / `resource` is an [`ADMISSION_CONFIGURATION`] resource
/// (exempt from dynamic admission webhooks).
#[must_use]
pub fn is_admission_configuration(group: &str, resource: &str) -> bool {
    group == "admissionregistration.k8s.io"
        && ADMISSION_CONFIGURATION
            .iter()
            .any(|d| d.resource == resource)
}

/// Whether `group` / `resource` is an [`ADMISSION_POLICY_CONFIGURATION`]
/// resource (exempt from CEL admission policies).
#[must_use]
pub fn is_admission_policy_configuration(group: &str, resource: &str) -> bool {
    group == "admissionregistration.k8s.io"
        && ADMISSION_POLICY_CONFIGURATION
            .iter()
            .any(|d| d.resource == resource)
}

// ---- flowcontrol.apiserver.k8s.io/v1 ------------------------------------------
// Upstream `registry/flowcontrol/{flowschema,prioritylevelconfiguration}`:
// generation tracked (`Generation = 1` on create, `+1` on spec change),
// status preserved on main updates, unconditional updates allowed.
def!(FLOWSCHEMAS, FlowSchemas, "flowcontrol.apiserver.k8s.io", "v1", "flowschemas",
    "flowschema", "FlowSchema", "FlowSchemaList", ns = false,
    prefix = "/registry/flowschemas/", sub = SUB_STATUS, gen = true, ret = false, cou = false,
    uu = true, ttl = 0, short = [], fields = []);
def!(PRIORITYLEVELCONFIGURATIONS, PriorityLevelConfigurations, "flowcontrol.apiserver.k8s.io",
    "v1", "prioritylevelconfigurations", "prioritylevelconfiguration",
    "PriorityLevelConfiguration", "PriorityLevelConfigurationList", ns = false,
    prefix = "/registry/prioritylevelconfigurations/", sub = SUB_STATUS, gen = true,
    ret = false, cou = false, uu = true, ttl = 0, short = [], fields = []);

// ---- apiextensions.k8s.io/v1 (opt-in) ---------------------------------------
def!(CUSTOMRESOURCEDEFINITIONS, CustomResourceDefinitions, "apiextensions.k8s.io", "v1",
    "customresourcedefinitions", "customresourcedefinition", "CustomResourceDefinition",
    "CustomResourceDefinitionList", ns = false,
    prefix = "/registry/apiextensions.k8s.io/customresourcedefinitions/", sub = SUB_STATUS,
    gen = true, ret = false, cou = false, uu = true, ttl = 0, short = ["crd", "crds"], fields = []);

// ---- apiregistration.k8s.io/v1 (opt-in) -------------------------------------
// Upstream `kube-aggregator` storage: `/registry/apiregistration.k8s.io/apiservices/<name>`;
// no generation tracking (`apiServerStrategy` never bumps it), and no
// unconditional update (`AllowUnconditionalUpdate() == false`: a PUT must
// carry `metadata.resourceVersion`).
def!(APISERVICES, ApiServices, "apiregistration.k8s.io", "v1", "apiservices", "apiservice",
    "APIService", "APIServiceList", ns = false,
    prefix = "/registry/apiregistration.k8s.io/apiservices/", sub = SUB_STATUS, gen = false,
    ret = false, cou = false, uu = false, ttl = 0, short = [], fields = []);

// ---- resource.k8s.io/v1 (opt-in) -------------------------------------------
// Upstream `pkg/registry/resource/*`: `deviceclasses`, `resourceclaims`
// (`/status` carries allocation and `reservedFor`), `resourceclaimtemplates`
// and `resourceslices`. The `deviceclass` and `resourceslice` strategies
// maintain `metadata.generation` (1 on create, `+1` per spec change); the
// claim and template strategies do not. `resourceslices` select on the
// field labels of `resourceslice.toSelectableFields` (the upstream
// ResourceSlice controller lists and watches by `spec.driver`).
// Upstream `pkg/registry/resource/{deviceclass,resourceclaim,resourceclaimtemplate,resourceslice}/storage/storage.go`:
// all four set `ReturnDeletedObject: true`.
def!(DEVICECLASSES, DeviceClasses, "resource.k8s.io", "v1", "deviceclasses",
    "deviceclass", "DeviceClass", "DeviceClassList", ns = false,
    prefix = "/registry/deviceclasses/", sub = 0, gen = true, ret = true,
    cou = false, uu = true, ttl = 0, short = [], fields = []);
def!(RESOURCECLAIMS, ResourceClaims, "resource.k8s.io", "v1", "resourceclaims",
    "resourceclaim", "ResourceClaim", "ResourceClaimList", ns = true,
    prefix = "/registry/resourceclaims/", sub = SUB_STATUS, gen = false, ret = true,
    cou = false, uu = true, ttl = 0, short = [], fields = []);
def!(RESOURCECLAIMTEMPLATES, ResourceClaimTemplates, "resource.k8s.io", "v1",
    "resourceclaimtemplates", "resourceclaimtemplate", "ResourceClaimTemplate",
    "ResourceClaimTemplateList", ns = true,
    prefix = "/registry/resourceclaimtemplates/", sub = 0, gen = false, ret = true,
    cou = false, uu = true, ttl = 0, short = [], fields = []);
def!(RESOURCESLICES, ResourceSlices, "resource.k8s.io", "v1", "resourceslices",
    "resourceslice", "ResourceSlice", "ResourceSliceList", ns = false,
    prefix = "/registry/resourceslices/", sub = 0, gen = true, ret = true,
    cou = false, uu = true, ttl = 0, short = [],
    fields = ["spec.nodeName", "spec.driver", "spec.pool.name"]);
// Upstream `pkg/registry/resource/devicetaintrule/storage/storage.go:42-44`
// (`NewRESTv1`, KEP-5055, GA and default-on in v1.37 through
// `DRADeviceTaintRules`): cluster-scoped, a `/status` subresource
// (`ResetObjectMetaForStatus`), `metadata.generation` tracks the spec,
// `ReturnDeletedObject: false` for `v1`, and `AllowUnconditionalUpdate() ==
// false` for `v1` (a PUT must carry `metadata.resourceVersion`).
def!(DEVICETAINTRULES, DeviceTaintRules, "resource.k8s.io", "v1", "devicetaintrules",
    "devicetaintrule", "DeviceTaintRule", "DeviceTaintRuleList", ns = false,
    prefix = "/registry/devicetaintrules/", sub = SUB_STATUS, gen = true, ret = false,
    cou = false, uu = false, ttl = 0, short = [], fields = []);

// ---- resource.k8s.io/v1beta2 (opt-in) --------------------------------------
// Beta group-versions are off by default upstream
// (`--runtime-config=resource.k8s.io/v1beta2=true` turns this one on). It
// shares the `v1` storage. The REST storage is the `v1` one except for
// `devicetaintrules`: its `NewRESTLegacy`
// (`pkg/registry/resource/devicetaintrule/storage/storage.go`) keeps
// `ReturnDeletedObject: true` and allows an unconditional PUT.
def!(DEVICECLASSES_V1BETA2, DeviceClassesV1Beta2, "resource.k8s.io", "v1beta2", "deviceclasses",
    "deviceclass", "DeviceClass", "DeviceClassList", ns = false,
    prefix = "/registry/deviceclasses/", sub = 0, gen = true, ret = true,
    cou = false, uu = true, ttl = 0, short = [], fields = []);
def!(RESOURCECLAIMS_V1BETA2, ResourceClaimsV1Beta2, "resource.k8s.io", "v1beta2", "resourceclaims",
    "resourceclaim", "ResourceClaim", "ResourceClaimList", ns = true,
    prefix = "/registry/resourceclaims/", sub = SUB_STATUS, gen = false, ret = true,
    cou = false, uu = true, ttl = 0, short = [], fields = []);
def!(RESOURCECLAIMTEMPLATES_V1BETA2, ResourceClaimTemplatesV1Beta2, "resource.k8s.io", "v1beta2",
    "resourceclaimtemplates", "resourceclaimtemplate", "ResourceClaimTemplate",
    "ResourceClaimTemplateList", ns = true,
    prefix = "/registry/resourceclaimtemplates/", sub = 0, gen = false, ret = true,
    cou = false, uu = true, ttl = 0, short = [], fields = []);
def!(RESOURCESLICES_V1BETA2, ResourceSlicesV1Beta2, "resource.k8s.io", "v1beta2", "resourceslices",
    "resourceslice", "ResourceSlice", "ResourceSliceList", ns = false,
    prefix = "/registry/resourceslices/", sub = 0, gen = true, ret = true,
    cou = false, uu = true, ttl = 0, short = [],
    fields = ["spec.nodeName", "spec.driver", "spec.pool.name"]);
def!(DEVICETAINTRULES_V1BETA2, DeviceTaintRulesV1Beta2, "resource.k8s.io", "v1beta2", "devicetaintrules",
    "devicetaintrule", "DeviceTaintRule", "DeviceTaintRuleList", ns = false,
    prefix = "/registry/devicetaintrules/", sub = SUB_STATUS, gen = true, ret = true,
    cou = false, uu = true, ttl = 0, short = [], fields = []);

// ---- storagemigration.k8s.io/v1 -------------------------------------------------
// Upstream `pkg/registry/storagemigration/storageversionmigration` (KEP-4192,
// GA in v1.37): cluster-scoped, a `/status` subresource that keeps `spec`,
// no `metadata.generation` tracking, and `AllowUnconditionalUpdate() ==
// false` (a PUT must carry `metadata.resourceVersion`).
def!(STORAGEVERSIONMIGRATIONS, StorageVersionMigrations, "storagemigration.k8s.io", "v1",
    "storageversionmigrations", "storageversionmigration", "StorageVersionMigration",
    "StorageVersionMigrationList", ns = false, prefix = "/registry/storageversionmigrations/",
    sub = SUB_STATUS, gen = false, ret = false, cou = false, uu = false, ttl = 0, short = [],
    fields = []);

/// Every registered resource in discovery order.
pub static ALL: [&ResourceDef; 57] = [
    &PODS,
    &SERVICES,
    &ENDPOINTS,
    &CONFIGMAPS,
    &SECRETS,
    &SERVICEACCOUNTS,
    &NAMESPACES,
    &NODES,
    &PERSISTENTVOLUMES,
    &PERSISTENTVOLUMECLAIMS,
    &EVENTS,
    &LIMITRANGES,
    &RESOURCEQUOTAS,
    &REPLICATIONCONTROLLERS,
    &PODTEMPLATES,
    &DEPLOYMENTS,
    &REPLICASETS,
    &DAEMONSETS,
    &STATEFULSETS,
    &CONTROLLERREVISIONS,
    &LEASES,
    &ENDPOINTSLICES,
    &EVENTS_V1,
    &ROLES,
    &ROLEBINDINGS,
    &CLUSTERROLES,
    &CLUSTERROLEBINDINGS,
    &INGRESSES,
    &NETWORKPOLICIES,
    &INGRESSCLASSES,
    &IPADDRESSES,
    &SERVICECIDRS,
    &PODDISRUPTIONBUDGETS,
    &HORIZONTALPODAUTOSCALERS,
    &PRIORITYCLASSES,
    &CERTIFICATESIGNINGREQUESTS,
    &CLUSTERTRUSTBUNDLES,
    &PODCERTIFICATEREQUESTS,
    // Served-surface additions.
    &JOBS,
    &STORAGECLASSES,
    &CSIDRIVERS,
    &CSINODES,
    &CSISTORAGECAPACITIES,
    &VOLUMEATTACHMENTS,
    &VOLUMEATTRIBUTESCLASSES,
    &RUNTIMECLASSES,
    &MUTATINGADMISSIONPOLICIES,
    &MUTATINGADMISSIONPOLICYBINDINGS,
    &MUTATINGWEBHOOKCONFIGURATIONS,
    &VALIDATINGADMISSIONPOLICIES,
    &VALIDATINGADMISSIONPOLICYBINDINGS,
    &VALIDATINGWEBHOOKCONFIGURATIONS,
    &FLOWSCHEMAS,
    &PRIORITYLEVELCONFIGURATIONS,
    &CRONJOBS,
    &HORIZONTALPODAUTOSCALERS_V2,
    &STORAGEVERSIONMIGRATIONS,
];

/// Served API groups (preferred version first), in discovery order.
pub static GROUPS: [(&str, &str); 18] = [
    ("apps", "v1"),
    ("events.k8s.io", "v1"),
    ("autoscaling", "v2"),
    ("autoscaling", "v1"),
    ("policy", "v1"),
    ("rbac.authorization.k8s.io", "v1"),
    ("certificates.k8s.io", "v1"),
    ("networking.k8s.io", "v1"),
    ("admissionregistration.k8s.io", "v1"),
    ("coordination.k8s.io", "v1"),
    ("discovery.k8s.io", "v1"),
    ("scheduling.k8s.io", "v1"),
    ("batch", "v1"),
    ("storage.k8s.io", "v1"),
    ("node.k8s.io", "v1"),
    ("flowcontrol.apiserver.k8s.io", "v1"),
    ("storagemigration.k8s.io", "v1"),
    ("", "v1"),
];

/// Looks up `group/version/resource` in O(1) via static dispatch.
#[must_use]
pub fn lookup(group: &str, version: &str, resource: &str) -> Option<&'static ResourceDef> {
    match (group, version, resource) {
        ("", "v1", "pods") => Some(&PODS),
        ("", "v1", "services") => Some(&SERVICES),
        ("", "v1", "endpoints") => Some(&ENDPOINTS),
        ("", "v1", "configmaps") => Some(&CONFIGMAPS),
        ("", "v1", "secrets") => Some(&SECRETS),
        ("", "v1", "serviceaccounts") => Some(&SERVICEACCOUNTS),
        ("", "v1", "namespaces") => Some(&NAMESPACES),
        ("", "v1", "nodes") => Some(&NODES),
        ("", "v1", "persistentvolumes") => Some(&PERSISTENTVOLUMES),
        ("", "v1", "persistentvolumeclaims") => Some(&PERSISTENTVOLUMECLAIMS),
        ("", "v1", "events") => Some(&EVENTS),
        ("", "v1", "limitranges") => Some(&LIMITRANGES),
        ("", "v1", "resourcequotas") => Some(&RESOURCEQUOTAS),
        ("", "v1", "replicationcontrollers") => Some(&REPLICATIONCONTROLLERS),
        ("", "v1", "podtemplates") => Some(&PODTEMPLATES),
        ("apps", "v1", "deployments") => Some(&DEPLOYMENTS),
        ("apps", "v1", "replicasets") => Some(&REPLICASETS),
        ("apps", "v1", "daemonsets") => Some(&DAEMONSETS),
        ("apps", "v1", "statefulsets") => Some(&STATEFULSETS),
        ("apps", "v1", "controllerrevisions") => Some(&CONTROLLERREVISIONS),
        ("coordination.k8s.io", "v1", "leases") => Some(&LEASES),
        ("discovery.k8s.io", "v1", "endpointslices") => Some(&ENDPOINTSLICES),
        ("events.k8s.io", "v1", "events") => Some(&EVENTS_V1),
        ("rbac.authorization.k8s.io", "v1", "roles") => Some(&ROLES),
        ("rbac.authorization.k8s.io", "v1", "rolebindings") => Some(&ROLEBINDINGS),
        ("rbac.authorization.k8s.io", "v1", "clusterroles") => Some(&CLUSTERROLES),
        ("rbac.authorization.k8s.io", "v1", "clusterrolebindings") => Some(&CLUSTERROLEBINDINGS),
        ("networking.k8s.io", "v1", "ingresses") => Some(&INGRESSES),
        ("networking.k8s.io", "v1", "networkpolicies") => Some(&NETWORKPOLICIES),
        ("networking.k8s.io", "v1", "ingressclasses") => Some(&INGRESSCLASSES),
        ("networking.k8s.io", "v1", "ipaddresses") => Some(&IPADDRESSES),
        ("networking.k8s.io", "v1", "servicecidrs") => Some(&SERVICECIDRS),
        ("policy", "v1", "poddisruptionbudgets") => Some(&PODDISRUPTIONBUDGETS),
        ("autoscaling", "v1", "horizontalpodautoscalers") => Some(&HORIZONTALPODAUTOSCALERS),
        ("scheduling.k8s.io", "v1", "priorityclasses") => Some(&PRIORITYCLASSES),
        ("certificates.k8s.io", "v1", "certificatesigningrequests") => {
            Some(&CERTIFICATESIGNINGREQUESTS)
        }
        ("certificates.k8s.io", "v1", "clustertrustbundles") => Some(&CLUSTERTRUSTBUNDLES),
        ("certificates.k8s.io", "v1", "podcertificaterequests") => Some(&PODCERTIFICATEREQUESTS),
        ("batch", "v1", "jobs") => Some(&JOBS),
        ("storage.k8s.io", "v1", "storageclasses") => Some(&STORAGECLASSES),
        ("storage.k8s.io", "v1", "csidrivers") => Some(&CSIDRIVERS),
        ("storage.k8s.io", "v1", "csinodes") => Some(&CSINODES),
        ("storage.k8s.io", "v1", "csistoragecapacities") => Some(&CSISTORAGECAPACITIES),
        ("storage.k8s.io", "v1", "volumeattachments") => Some(&VOLUMEATTACHMENTS),
        ("storage.k8s.io", "v1", "volumeattributesclasses") => Some(&VOLUMEATTRIBUTESCLASSES),
        ("node.k8s.io", "v1", "runtimeclasses") => Some(&RUNTIMECLASSES),
        ("admissionregistration.k8s.io", "v1", "mutatingadmissionpolicies") => {
            Some(&MUTATINGADMISSIONPOLICIES)
        }
        ("admissionregistration.k8s.io", "v1", "mutatingadmissionpolicybindings") => {
            Some(&MUTATINGADMISSIONPOLICYBINDINGS)
        }
        ("admissionregistration.k8s.io", "v1", "mutatingwebhookconfigurations") => {
            Some(&MUTATINGWEBHOOKCONFIGURATIONS)
        }
        ("admissionregistration.k8s.io", "v1", "validatingadmissionpolicies") => {
            Some(&VALIDATINGADMISSIONPOLICIES)
        }
        ("admissionregistration.k8s.io", "v1", "validatingadmissionpolicybindings") => {
            Some(&VALIDATINGADMISSIONPOLICYBINDINGS)
        }
        ("admissionregistration.k8s.io", "v1", "validatingwebhookconfigurations") => {
            Some(&VALIDATINGWEBHOOKCONFIGURATIONS)
        }
        ("flowcontrol.apiserver.k8s.io", "v1", "flowschemas") => Some(&FLOWSCHEMAS),
        ("flowcontrol.apiserver.k8s.io", "v1", "prioritylevelconfigurations") => {
            Some(&PRIORITYLEVELCONFIGURATIONS)
        }
        ("batch", "v1", "cronjobs") => Some(&CRONJOBS),
        ("autoscaling", "v2", "horizontalpodautoscalers") => Some(&HORIZONTALPODAUTOSCALERS_V2),
        ("storagemigration.k8s.io", "v1", "storageversionmigrations") => {
            Some(&STORAGEVERSIONMIGRATIONS)
        }
        _ => None,
    }
}

/// [`lookup`] plus the opt-in [`CUSTOMRESOURCEDEFINITIONS`] when `crds`.
#[must_use]
pub fn lookup_with(
    group: &str,
    version: &str,
    resource: &str,
    crds: bool,
) -> Option<&'static ResourceDef> {
    lookup_opt(group, version, resource, crds, false)
}

/// Opt-in `resource.k8s.io/v1` resource definitions served when dynamic
/// resource allocation is enabled (never in [`ALL`]).
const DRA_DEFS: [&ResourceDef; 5] = [
    &DEVICECLASSES,
    &RESOURCECLAIMS,
    &RESOURCECLAIMTEMPLATES,
    &RESOURCESLICES,
    &DEVICETAINTRULES,
];

/// Opt-in `resource.k8s.io/v1beta2` resource definitions, in [`DRA_DEFS`]
/// order: the same storage served at the beta version.
const DRA_V1BETA2_DEFS: [&ResourceDef; 5] = [
    &DEVICECLASSES_V1BETA2,
    &RESOURCECLAIMS_V1BETA2,
    &RESOURCECLAIMTEMPLATES_V1BETA2,
    &RESOURCESLICES_V1BETA2,
    &DEVICETAINTRULES_V1BETA2,
];

/// Which `resource.k8s.io` versions the server serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DraServing {
    /// None (the built-in catalog alone).
    #[default]
    Off,
    /// `v1`.
    V1,
    /// `v1` (preferred, and the storage version) and `v1beta2`.
    V1AndV1Beta2,
}

impl DraServing {
    /// Every definition served in this mode.
    fn defs(self) -> impl Iterator<Item = &'static ResourceDef> {
        let v1: &[&'static ResourceDef] = if self == Self::Off { &[] } else { &DRA_DEFS };
        let beta: &[&'static ResourceDef] = if self == Self::V1AndV1Beta2 {
            &DRA_V1BETA2_DEFS
        } else {
            &[]
        };
        v1.iter().chain(beta).copied()
    }

    /// Every version `group` / `resource` is served at when it is served at
    /// more than one (what `matchPolicy: Equivalent` may match a hook rule
    /// at); empty otherwise.
    pub(crate) fn equivalent_versions(self, group: &str, resource: &str) -> Vec<String> {
        if self != Self::V1AndV1Beta2 {
            return Vec::new();
        }
        self.defs()
            .filter(|d| d.group == group && d.resource == resource)
            .map(|d| d.version.to_owned())
            .collect()
    }
}

/// [`lookup_opt`] plus the opt-in `resource.k8s.io` kinds of `dra`.
#[must_use]
pub fn lookup_served(
    group: &str,
    version: &str,
    resource: &str,
    crds: bool,
    aggregation: bool,
    dra: DraServing,
) -> Option<&'static ResourceDef> {
    lookup_opt(group, version, resource, crds, aggregation).or_else(|| {
        dra.defs()
            .find(|d| d.group == group && d.version == version && d.resource == resource)
    })
}

/// Namespaced resource definition for `(group, resource)` across [`ALL`] and
/// the opt-in DRA kinds (for storage recounts that do not know the version).
#[must_use]
pub fn served_namespaced_def(group: &str, resource: &str) -> Option<&'static ResourceDef> {
    ALL.iter()
        .copied()
        .chain(DRA_DEFS)
        .find(|d| d.group == group && d.resource == resource && d.namespaced)
}

/// [`lookup`] plus the opt-in [`CUSTOMRESOURCEDEFINITIONS`] when `crds` and
/// [`APISERVICES`] when `aggregation`.
#[must_use]
pub fn lookup_opt(
    group: &str,
    version: &str,
    resource: &str,
    crds: bool,
    aggregation: bool,
) -> Option<&'static ResourceDef> {
    let is = |d: &ResourceDef| d.group == group && d.version == version && d.resource == resource;
    lookup(group, version, resource).or_else(|| {
        if crds && is(&CUSTOMRESOURCEDEFINITIONS) {
            Some(&CUSTOMRESOURCEDEFINITIONS)
        } else if aggregation && is(&APISERVICES) {
            Some(&APISERVICES)
        } else {
            None
        }
    })
}

/// Whether `group/version` is built in: upstream installs a go-restful
/// `WebService` for it, which answers every path below it. Any other
/// group-version is a CRD's, or nobody's.
#[must_use]
pub fn installs_group_version(
    group: &str,
    version: &str,
    crds: bool,
    aggregation: bool,
    dra: DraServing,
) -> bool {
    let is = |d: &ResourceDef| d.group == group && d.version == version;
    in_group_version(group, version).next().is_some()
        || (version == "v1" && matches!(group, "authentication.k8s.io" | "authorization.k8s.io"))
        || (crds && is(&CUSTOMRESOURCEDEFINITIONS))
        || (aggregation && is(&APISERVICES))
        || dra.defs().any(is)
}

/// Every resource served under `group/version`.
pub fn in_group_version<'a>(
    group: &'a str,
    version: &'a str,
) -> impl Iterator<Item = &'static ResourceDef> + 'a {
    ALL.iter()
        .copied()
        .filter(move |d| d.group == group && d.version == version)
}

/// Statically dispatches on a [`ResourceId`], binding the concrete
/// [`ApiKind`](crate::kind::ApiKind) type to `$K` inside `$body`.
///
/// ```ignore
/// with_kind!(def.id, |K| pipeline.get::<K>(ns, name).await)
/// ```
#[macro_export]
macro_rules! with_kind {
    ($id:expr, |$K:ident| $body:expr) => {{
        use $crate::registry::ResourceId as __Rid;
        match $id {
            __Rid::Pods => {
                type $K = $crate::kind::types::Pod;
                $body
            }
            __Rid::Services => {
                type $K = $crate::kind::types::Service;
                $body
            }
            __Rid::Endpoints => {
                type $K = $crate::kind::types::Endpoints;
                $body
            }
            __Rid::ConfigMaps => {
                type $K = $crate::kind::types::ConfigMap;
                $body
            }
            __Rid::Secrets => {
                type $K = $crate::kind::types::Secret;
                $body
            }
            __Rid::ServiceAccounts => {
                type $K = $crate::kind::types::ServiceAccount;
                $body
            }
            __Rid::Namespaces => {
                type $K = $crate::kind::types::Namespace;
                $body
            }
            __Rid::Nodes => {
                type $K = $crate::kind::types::Node;
                $body
            }
            __Rid::PersistentVolumes => {
                type $K = $crate::kind::types::PersistentVolume;
                $body
            }
            __Rid::PersistentVolumeClaims => {
                type $K = $crate::kind::types::PersistentVolumeClaim;
                $body
            }
            __Rid::Events => {
                type $K = $crate::kind::types::Event;
                $body
            }
            __Rid::LimitRanges => {
                type $K = $crate::kind::types::LimitRange;
                $body
            }
            __Rid::ResourceQuotas => {
                type $K = $crate::kind::types::ResourceQuota;
                $body
            }
            __Rid::ReplicationControllers => {
                type $K = $crate::kind::types::ReplicationController;
                $body
            }
            __Rid::PodTemplates => {
                type $K = $crate::kind::types::PodTemplate;
                $body
            }
            __Rid::Deployments => {
                type $K = $crate::kind::types::Deployment;
                $body
            }
            __Rid::ReplicaSets => {
                type $K = $crate::kind::types::ReplicaSet;
                $body
            }
            __Rid::DaemonSets => {
                type $K = $crate::kind::types::DaemonSet;
                $body
            }
            __Rid::StatefulSets => {
                type $K = $crate::kind::types::StatefulSet;
                $body
            }
            __Rid::ControllerRevisions => {
                type $K = $crate::kind::types::ControllerRevision;
                $body
            }
            __Rid::Leases => {
                type $K = $crate::kind::types::Lease;
                $body
            }
            __Rid::EndpointSlices => {
                type $K = $crate::kind::types::EndpointSlice;
                $body
            }
            __Rid::EventsV1 => {
                type $K = $crate::kind::types::EventV1;
                $body
            }
            __Rid::Roles => {
                type $K = $crate::kind::types::Role;
                $body
            }
            __Rid::RoleBindings => {
                type $K = $crate::kind::types::RoleBinding;
                $body
            }
            __Rid::ClusterRoles => {
                type $K = $crate::kind::types::ClusterRole;
                $body
            }
            __Rid::ClusterRoleBindings => {
                type $K = $crate::kind::types::ClusterRoleBinding;
                $body
            }
            __Rid::Ingresses => {
                type $K = $crate::kind::types::Ingress;
                $body
            }
            __Rid::NetworkPolicies => {
                type $K = $crate::kind::types::NetworkPolicy;
                $body
            }
            __Rid::IngressClasses => {
                type $K = $crate::kind::types::IngressClass;
                $body
            }
            __Rid::IpAddresses => {
                type $K = $crate::kind::types::IPAddress;
                $body
            }
            __Rid::ServiceCidrs => {
                type $K = $crate::kind::types::ServiceCIDR;
                $body
            }
            __Rid::PodDisruptionBudgets => {
                type $K = $crate::kind::types::PodDisruptionBudget;
                $body
            }
            __Rid::HorizontalPodAutoscalers => {
                type $K = $crate::kind::types::HorizontalPodAutoscaler;
                $body
            }
            __Rid::PriorityClasses => {
                type $K = $crate::kind::types::PriorityClass;
                $body
            }
            __Rid::CertificateSigningRequests => {
                type $K = $crate::kind::types::CertificateSigningRequest;
                $body
            }
            __Rid::ClusterTrustBundles => {
                type $K = $crate::kind::types::ClusterTrustBundle;
                $body
            }
            __Rid::PodCertificateRequests => {
                type $K = $crate::kind::types::PodCertificateRequest;
                $body
            }
            __Rid::Jobs => {
                type $K = $crate::kind::types::Job;
                $body
            }
            __Rid::StorageClasses => {
                type $K = $crate::kind::types::StorageClass;
                $body
            }
            __Rid::CsiDrivers => {
                type $K = $crate::kind::types::CSIDriver;
                $body
            }
            __Rid::CsiNodes => {
                type $K = $crate::kind::types::CSINode;
                $body
            }
            __Rid::CsiStorageCapacities => {
                type $K = $crate::kind::types::CSIStorageCapacity;
                $body
            }
            __Rid::VolumeAttachments => {
                type $K = $crate::kind::types::VolumeAttachment;
                $body
            }
            __Rid::VolumeAttributesClasses => {
                type $K = $crate::kind::types::VolumeAttributesClass;
                $body
            }
            __Rid::RuntimeClasses => {
                type $K = $crate::kind::types::RuntimeClass;
                $body
            }
            __Rid::MutatingWebhookConfigurations => {
                type $K = $crate::kind::types::MutatingWebhookConfiguration;
                $body
            }
            __Rid::ValidatingWebhookConfigurations => {
                type $K = $crate::kind::types::ValidatingWebhookConfiguration;
                $body
            }
            __Rid::ValidatingAdmissionPolicies => {
                type $K = $crate::kind::types::ValidatingAdmissionPolicy;
                $body
            }
            __Rid::ValidatingAdmissionPolicyBindings => {
                type $K = $crate::kind::types::ValidatingAdmissionPolicyBinding;
                $body
            }
            __Rid::MutatingAdmissionPolicies => {
                type $K = $crate::kind::types::MutatingAdmissionPolicy;
                $body
            }
            __Rid::MutatingAdmissionPolicyBindings => {
                type $K = $crate::kind::types::MutatingAdmissionPolicyBinding;
                $body
            }
            __Rid::FlowSchemas => {
                type $K = $crate::kind::types::FlowSchema;
                $body
            }
            __Rid::PriorityLevelConfigurations => {
                type $K = $crate::kind::types::PriorityLevelConfiguration;
                $body
            }
            __Rid::CronJobs => {
                type $K = $crate::kind::types::CronJob;
                $body
            }
            __Rid::HorizontalPodAutoscalersV2 => {
                type $K = $crate::kind::types::HorizontalPodAutoscalerV2;
                $body
            }
            __Rid::StorageVersionMigrations => {
                type $K = $crate::kind::types::StorageVersionMigration;
                $body
            }
            __Rid::CustomResourceDefinitions => {
                type $K = $crate::kind::types::CustomResourceDefinition;
                $body
            }
            __Rid::ApiServices => {
                type $K = $crate::kind::types::APIService;
                $body
            }
            __Rid::DeviceClasses => {
                type $K = $crate::kind::types::DeviceClass;
                $body
            }
            __Rid::ResourceClaims => {
                type $K = $crate::kind::types::ResourceClaim;
                $body
            }
            __Rid::ResourceClaimTemplates => {
                type $K = $crate::kind::types::ResourceClaimTemplate;
                $body
            }
            __Rid::ResourceSlices => {
                type $K = $crate::kind::types::ResourceSlice;
                $body
            }
            __Rid::DeviceTaintRules => {
                type $K = $crate::kind::types::DeviceTaintRule;
                $body
            }
            __Rid::DeviceClassesV1Beta2 => {
                type $K = $crate::kind::types::DeviceClassV1Beta2;
                $body
            }
            __Rid::ResourceClaimsV1Beta2 => {
                type $K = $crate::kind::types::ResourceClaimV1Beta2;
                $body
            }
            __Rid::ResourceClaimTemplatesV1Beta2 => {
                type $K = $crate::kind::types::ResourceClaimTemplateV1Beta2;
                $body
            }
            __Rid::ResourceSlicesV1Beta2 => {
                type $K = $crate::kind::types::ResourceSliceV1Beta2;
                $body
            }
            __Rid::DeviceTaintRulesV1Beta2 => {
                type $K = $crate::kind::types::DeviceTaintRuleV1Beta2;
                $body
            }
        }
    }};
}

/// Statically dispatches on a [`ResourceId`] that supports the `/scale`
/// subresource ([`SUB_SCALE`]), avoiding dead `/scale` monomorphizations across
/// the 60+ non-scalable built-in kinds.
///
/// Exhaustiveness against [`ALL`] (`d.has(SUB_SCALE)`) is pinned by
/// `registry::tests::registry_is_consistent`.
#[macro_export]
macro_rules! with_scale_kind {
    ($id:expr, |$K:ident| $body:expr, _ => $fallback:expr) => {{
        use $crate::registry::ResourceId as __Rid;
        match $id {
            __Rid::ReplicationControllers => {
                type $K = $crate::kind::types::ReplicationController;
                $body
            }
            __Rid::Deployments => {
                type $K = $crate::kind::types::Deployment;
                $body
            }
            __Rid::ReplicaSets => {
                type $K = $crate::kind::types::ReplicaSet;
                $body
            }
            __Rid::StatefulSets => {
                type $K = $crate::kind::types::StatefulSet;
                $body
            }
            _ => $fallback,
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kind::ApiKind;

    #[test]
    fn registry_is_consistent() {
        let mut seen = std::collections::BTreeSet::new();
        for d in ALL {
            assert!(
                seen.insert((d.group, d.version, d.resource)),
                "dup {}",
                d.resource
            );
            assert!(d.prefix.starts_with("/registry/") && d.prefix.ends_with('/'));
            assert!(!d.api_version().is_empty(), "{}", d.resource);
            assert_eq!(
                lookup(d.group, d.version, d.resource).map(|x| x.id),
                Some(d.id)
            );
            assert!(GROUPS.iter().any(|(g, v)| *g == d.group && *v == d.version));
        }
        assert_eq!(PODS.key("ns", "p"), "/registry/pods/ns/p");
        assert_eq!(NODES.key("", "n1"), "/registry/minions/n1");
        assert_eq!(PODS.collection_prefix(""), "/registry/pods/");
        assert_eq!(PODS.collection_prefix("a"), "/registry/pods/a/");
        assert!(PODS.supports_field("spec.nodeName") && !PODS.supports_field("spec.bogus"));
        assert!(lookup("", "v1", "bogus").is_none());
        for d in ADMISSION_CONFIGURATION {
            assert!(ALL.iter().any(|a| core::ptr::eq(*a, d)), "{}", d.resource);
            assert!(is_admission_configuration(d.group, d.resource));
            assert_eq!(d.api_version(), "admissionregistration.k8s.io/v1");
        }
        assert!(!is_admission_configuration(
            "admissionregistration.k8s.io",
            "pods"
        ));
        assert!(!is_admission_configuration(
            "",
            "validatingwebhookconfigurations"
        ));
        for d in ALL {
            let dispatched = crate::with_scale_kind!(d.id, |K| Some(K::DEF.id), _ => None);
            assert_eq!(
                dispatched,
                d.has(SUB_SCALE).then_some(d.id),
                "with_scale_kind! must match SUB_SCALE for {}",
                d.resource
            );
        }
    }

    /// DL6: exactly the stores upstream builds with `ReturnDeletedObject:
    /// true` return the deleted object from `DELETE`.
    #[test]
    fn return_deleted_matches_upstream_stores() {
        let mut ret: Vec<&str> = ALL
            .iter()
            .filter(|d| d.return_deleted)
            .map(|d| d.resource)
            .collect();
        ret.sort_unstable();
        assert_eq!(
            ret,
            [
                "csidrivers",
                "csinodes",
                "namespaces",
                "persistentvolumeclaims",
                "persistentvolumes",
                "pods",
                "podtemplates",
                "resourcequotas",
                "serviceaccounts",
                "services",
                "storageclasses",
                "volumeattachments",
                "volumeattributesclasses",
            ]
        );
    }

    /// LS7: field-label acceptance follows upstream's per-kind conversion
    /// funcs; the default func ignores kind-specific labels entirely.
    #[test]
    fn field_label_acceptance_matches_upstream_conversion_funcs() {
        for d in ALL {
            if d.field_label_conversion() == FieldLabelConversion::Default {
                assert!(d.field_labels.is_empty(), "{}", d.resource);
                assert!(d.supports_field("metadata.namespace"), "{}", d.resource);
            }
            assert!(d.supports_field("metadata.name"), "{}", d.resource);
            assert!(!d.supports_field(" metadata.name"), "{}", d.resource);
        }
        assert!(!NAMESPACES.supports_field("metadata.namespace"));
        assert!(!NODES.supports_field("metadata.namespace"));
        assert!(!CERTIFICATESIGNINGREQUESTS.supports_field("metadata.namespace"));
        assert!(PODS.supports_field("metadata.namespace"));
        assert!(EVENTS_V1.supports_field("metadata.namespace"));
        assert!(JOBS.supports_field("status.successful"));
        assert!(JOBS.supports_field("metadata.namespace"));
        assert!(!REPLICASETS.supports_field("status.replicas"));
        assert!(REPLICATIONCONTROLLERS.supports_field("status.replicas"));
        // Cluster-scoped default kinds still accept `metadata.namespace`.
        assert!(CLUSTERROLES.supports_field("metadata.namespace"));
        assert!(PERSISTENTVOLUMES.supports_field("metadata.namespace"));
    }

    /// Upstream v1.37.3 `AllowCreateOnUpdate()` per served resource
    /// (`pkg/registry/**/strategy.go`; `kube-aggregator` / `apiextensions`
    /// registries for the opt-in kinds). The exhaustive `match` makes every
    /// new [`ResourceId`] pick a value.
    const fn upstream_allow_create_on_update(id: ResourceId) -> bool {
        match id {
            // core/service/strategy.go:103-105, core/endpoint/strategy.go:71-73,
            // core/event/strategy.go:74-76 (both Event APIs),
            // core/limitrange/strategy.go:69-71, coordination/lease/strategy.go:85-87,
            // node/runtimeclass/strategy.go:53-55,
            // rbac/{role,rolebinding,clusterrolebinding}/strategy.go:53-55,
            // rbac/clusterrole/strategy.go:54-56.
            ResourceId::Services
            | ResourceId::Endpoints
            | ResourceId::Events
            | ResourceId::EventsV1
            | ResourceId::LimitRanges
            | ResourceId::Leases
            | ResourceId::RuntimeClasses
            | ResourceId::Roles
            | ResourceId::RoleBindings
            | ResourceId::ClusterRoles
            | ResourceId::ClusterRoleBindings => true,
            ResourceId::Pods
            | ResourceId::ConfigMaps
            | ResourceId::Secrets
            | ResourceId::ServiceAccounts
            | ResourceId::Namespaces
            | ResourceId::Nodes
            | ResourceId::PersistentVolumes
            | ResourceId::PersistentVolumeClaims
            | ResourceId::ResourceQuotas
            | ResourceId::ReplicationControllers
            | ResourceId::PodTemplates
            | ResourceId::Deployments
            | ResourceId::ReplicaSets
            | ResourceId::DaemonSets
            | ResourceId::StatefulSets
            | ResourceId::ControllerRevisions
            | ResourceId::EndpointSlices
            | ResourceId::Ingresses
            | ResourceId::NetworkPolicies
            | ResourceId::IngressClasses
            | ResourceId::IpAddresses
            | ResourceId::ServiceCidrs
            | ResourceId::PodDisruptionBudgets
            | ResourceId::HorizontalPodAutoscalers
            | ResourceId::PriorityClasses
            | ResourceId::CertificateSigningRequests
            | ResourceId::ClusterTrustBundles
            | ResourceId::PodCertificateRequests
            | ResourceId::Jobs
            | ResourceId::StorageClasses
            | ResourceId::CsiDrivers
            | ResourceId::CsiNodes
            | ResourceId::CsiStorageCapacities
            | ResourceId::VolumeAttachments
            | ResourceId::VolumeAttributesClasses
            | ResourceId::MutatingWebhookConfigurations
            | ResourceId::ValidatingWebhookConfigurations
            | ResourceId::ValidatingAdmissionPolicies
            | ResourceId::ValidatingAdmissionPolicyBindings
            | ResourceId::MutatingAdmissionPolicies
            | ResourceId::MutatingAdmissionPolicyBindings
            | ResourceId::FlowSchemas
            | ResourceId::PriorityLevelConfigurations
            | ResourceId::CronJobs
            | ResourceId::HorizontalPodAutoscalersV2
            | ResourceId::StorageVersionMigrations
            | ResourceId::CustomResourceDefinitions
            | ResourceId::ApiServices
            | ResourceId::DeviceClasses
            | ResourceId::ResourceClaims
            | ResourceId::ResourceClaimTemplates
            | ResourceId::ResourceSlices
            | ResourceId::DeviceTaintRules
            | ResourceId::DeviceClassesV1Beta2
            | ResourceId::ResourceClaimsV1Beta2
            | ResourceId::ResourceClaimTemplatesV1Beta2
            | ResourceId::ResourceSlicesV1Beta2
            | ResourceId::DeviceTaintRulesV1Beta2 => false,
        }
    }

    #[test]
    fn create_on_update_matches_upstream() {
        for d in ALL
            .iter()
            .copied()
            .chain([&CUSTOMRESOURCEDEFINITIONS, &APISERVICES])
            .chain(DraServing::V1AndV1Beta2.defs())
        {
            assert_eq!(
                d.create_on_update,
                upstream_allow_create_on_update(d.id),
                "{}/{} {}: AllowCreateOnUpdate differs from upstream v1.37.3",
                d.group,
                d.version,
                d.resource
            );
        }
    }

    #[test]
    fn lookup_matches_every_entry_in_all() {
        for &d in &ALL {
            let found = lookup(d.group, d.version, d.resource);
            assert!(
                found.is_some_and(|f| core::ptr::eq(f, d)),
                "lookup({:?}, {:?}, {:?}) did not return ALL entry",
                d.group,
                d.version,
                d.resource
            );
        }
        assert!(lookup("nonexistent.io", "v1", "widgets").is_none());
    }
}
