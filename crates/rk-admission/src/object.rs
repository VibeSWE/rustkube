//! Static-dispatch [`AdmissionObject`], [`AdmissionOperation`], and
//! [`AdmissionAttributes`] contracts (zero `&dyn` per-object overhead).

use core::fmt;
use std::borrow::Cow;

use rk_api_apps::{DaemonSet, Deployment, ReplicaSet, StatefulSet};
use rk_api_authentication::{SelfSubjectReview, TokenRequest, TokenReview};
use rk_api_authorization::{
    LocalSubjectAccessReview, SelfSubjectAccessReview, SelfSubjectRulesReview, SubjectAccessReview,
};
use rk_api_autoscaling::Scale;
use rk_api_batch::{CronJob, Job};
use rk_api_certificates::{CertificateSigningRequest, PodCertificateRequest};
use rk_api_coordination::Lease;
use rk_api_core::{
    Binding, ConfigMap, Namespace, Node, NodeProxyOptions, PersistentVolumeClaim, Pod,
    PodAttachOptions, PodExecOptions, PodPortForwardOptions, PodProxyOptions, PodTemplate,
    PodTemplateSpec, ReplicationController, Secret, Service, ServiceAccount, ServiceProxyOptions,
};
use rk_api_meta::{ObjectMeta, PartialObjectMetadata};
use rk_api_networking::Ingress;
use rk_api_policy::Eviction;
use rk_api_resource::ResourceSlice;
use rk_client_api::{GroupVersionResource, Identity, Subresource};

/// Lightweight representation of a `scheduling.k8s.io/v1` `PriorityClass`
/// for `Priority` admission validation (`globalDefault` uniqueness).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PriorityClass {
    /// Standard Kubernetes object metadata (`metadata.name`, etc.).
    pub metadata: ObjectMeta,
    /// Integer priority value (`PriorityClass.value`).
    pub value: i32,
    /// Whether `globalDefault: true` is set on this `PriorityClass`.
    pub global_default: bool,
    /// Optional `preemptionPolicy` (`"PreemptLowerPriority"` or `"Never"`).
    pub preemption_policy: Option<String>,
}

/// Kubernetes admission operation verb.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum AdmissionOperation {
    /// Creating a new object or subresource (`POST`).
    Create,
    /// Updating or patching an existing object or subresource (`PUT` / `PATCH`).
    Update,
    /// Deleting an object (`DELETE`).
    Delete,
    /// Connecting to a proxy/exec/attach/portforward subresource (`CONNECT`).
    Connect,
}

const _: () = assert!(core::mem::size_of::<AdmissionOperation>() == 1);

impl AdmissionOperation {
    /// Canonical uppercase Kubernetes operation name (`CREATE`, `UPDATE`, `DELETE`, `CONNECT`).
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
        }
    }
}

impl fmt::Display for AdmissionOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonicalizes a [`Subresource`], mapping any [`Subresource::Custom`] carrying a
/// built-in wire name (`"status"`, `"scale"`, `"binding"`, `"eviction"`, `"token"`,
/// `"finalize"`, `"ephemeralcontainers"`, `"resize"`) to its typed variant, and
/// normalizing an empty custom string `""` to `None`.
#[must_use]
pub fn canonicalize_subresource(subresource: Subresource) -> Option<Subresource> {
    match subresource {
        Subresource::Custom(s) => match s.as_str() {
            "" => None,
            "status" => Some(Subresource::Status),
            "scale" => Some(Subresource::Scale),
            "binding" => Some(Subresource::Binding),
            "eviction" => Some(Subresource::Eviction),
            "token" => Some(Subresource::Token),
            "finalize" => Some(Subresource::Finalize),
            "ephemeralcontainers" => Some(Subresource::EphemeralContainers),
            "resize" => Some(Subresource::Resize),
            _ => Some(Subresource::Custom(s)),
        },
        typed => Some(typed),
    }
}

fn needs_subresource_canonicalization(subresource: Option<&Subresource>) -> bool {
    matches!(
        subresource,
        Some(Subresource::Custom(s))
            if matches!(
                s.as_str(),
                "" | "status"
                    | "scale"
                    | "binding"
                    | "eviction"
                    | "token"
                    | "finalize"
                    | "ephemeralcontainers"
                    | "resize"
            )
    )
}

/// Request metadata passed to every mutating and validating admission plugin.
#[derive(Clone, Debug, PartialEq)]
pub struct AdmissionAttributes {
    /// Target Group/Version/Resource.
    pub gvr: GroupVersionResource,
    /// Optional subresource (e.g. `status`, `binding`, `resize`, `finalize`).
    pub subresource: Option<Subresource>,
    /// Target namespace (empty for cluster-scoped resources).
    pub namespace: String,
    /// Target object name (may be empty on `Create` when `generateName` is used).
    pub name: String,
    /// Admission verb (`Create`, `Update`, `Delete`, `Connect`).
    pub operation: AdmissionOperation,
    /// Authenticated caller [`Identity`].
    pub identity: Identity,
    /// Whether `?dryRun=All` was requested.
    pub dry_run: bool,
}

impl AdmissionAttributes {
    /// Constructs [`AdmissionAttributes`] for the given resource, operation, and caller.
    #[must_use]
    pub fn new(
        gvr: GroupVersionResource,
        operation: AdmissionOperation,
        identity: Identity,
    ) -> Self {
        Self {
            gvr,
            subresource: None,
            namespace: String::new(),
            name: String::new(),
            operation,
            identity,
            dry_run: false,
        }
    }

    /// Convenience constructor for a core `v1/pods` request.
    #[must_use]
    pub fn for_pod(
        namespace: impl Into<String>,
        name: impl Into<String>,
        operation: AdmissionOperation,
        identity: Identity,
    ) -> Self {
        Self::new(GroupVersionResource::core_v1("pods"), operation, identity)
            .with_namespace(namespace)
            .with_name(name)
    }

    /// Convenience constructor for a core `v1/nodes` request.
    #[must_use]
    pub fn for_node(
        name: impl Into<String>,
        operation: AdmissionOperation,
        identity: Identity,
    ) -> Self {
        Self::new(GroupVersionResource::core_v1("nodes"), operation, identity).with_name(name)
    }

    /// Convenience constructor for a core `v1/namespaces` request.
    #[must_use]
    pub fn for_namespace(
        name: impl Into<String>,
        operation: AdmissionOperation,
        identity: Identity,
    ) -> Self {
        Self::new(
            GroupVersionResource::core_v1("namespaces"),
            operation,
            identity,
        )
        .with_name(name)
    }

    /// Attaches a subresource (e.g. `Subresource::Status`, `Subresource::Binding`),
    /// canonicalizing any [`Subresource::Custom`] matching a built-in wire name
    /// (and normalizing empty `""` to `None`).
    #[must_use]
    pub fn with_subresource(mut self, subresource: Subresource) -> Self {
        self.subresource = canonicalize_subresource(subresource);
        self
    }

    /// Returns the canonical wire subresource name (`""` when no subresource is targeted).
    #[inline]
    #[must_use]
    pub fn subresource_str(&self) -> &str {
        self.subresource.as_ref().map_or("", Subresource::as_str)
    }

    /// Returns `true` when this request targets a non-empty subresource.
    #[inline]
    #[must_use]
    pub fn has_subresource(&self) -> bool {
        !self.subresource_str().is_empty()
    }

    /// Returns a borrowed view when `self.subresource` is already canonical, or an
    /// owned copy with `subresource` normalized via [`canonicalize_subresource`].
    #[must_use]
    pub fn with_canonical_subresource(&self) -> Cow<'_, Self> {
        if !needs_subresource_canonicalization(self.subresource.as_ref()) {
            return Cow::Borrowed(self);
        }
        let mut owned = self.clone();
        owned.subresource = owned.subresource.and_then(canonicalize_subresource);
        Cow::Owned(owned)
    }

    /// Sets the target namespace.
    #[must_use]
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = namespace.into();
        self
    }

    /// Sets the target object name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Marks the request as dry-run.
    #[must_use]
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    /// Resolves the effective namespace, preferring `self.namespace` and
    /// falling back to `obj.metadata().namespace`.
    #[inline]
    #[must_use]
    pub fn effective_namespace<'a>(&'a self, obj: &'a AdmissionObject) -> &'a str {
        self.effective_namespace_in(obj.metadata())
    }

    /// [`Self::effective_namespace`] over the object's already borrowed
    /// `metadata` (lets a plugin hold it while mutating a disjoint field
    /// such as `spec` instead of copying it into a `String`).
    #[inline]
    #[must_use]
    pub(crate) fn effective_namespace_in<'a>(&'a self, meta: &'a ObjectMeta) -> &'a str {
        if !self.namespace.is_empty() {
            &self.namespace
        } else {
            &meta.namespace
        }
    }

    /// [`Self::effective_name`] over the object's already borrowed
    /// `metadata` (see [`Self::effective_namespace_in`]).
    #[inline]
    #[must_use]
    pub(crate) fn effective_name_in<'a>(&'a self, meta: &'a ObjectMeta) -> &'a str {
        if !self.name.is_empty() {
            &self.name
        } else {
            &meta.name
        }
    }

    /// Resolves the effective object name, preferring `self.name` and falling
    /// back to `obj.metadata().name`.
    #[inline]
    #[must_use]
    pub fn effective_name<'a>(&'a self, obj: &'a AdmissionObject) -> &'a str {
        self.effective_name_in(obj.metadata())
    }

    /// Returns `true` if this request targets core `v1/<resource>`.
    #[inline]
    #[must_use]
    pub fn is_core_resource(&self, resource: &str) -> bool {
        self.gvr.is_core() && self.gvr.resource == resource
    }
}

/// The decoded options object of a connect subresource request (upstream
/// `ConnectResource` admits `*api.PodExecOptions`, … as the `CONNECT`
/// object): every decoded field (`command`, `container`, `stdin` / `stdout`
/// / `stderr` / `tty`, `ports`, `path`) is visible to validating plugins, and
/// whatever a mutating plugin changes is what the API server then uses.
#[derive(Clone, Debug, PartialEq)]
pub enum ConnectOptions {
    /// `pods/exec`.
    PodExec(PodExecOptions),
    /// `pods/attach`.
    PodAttach(PodAttachOptions),
    /// `pods/portforward`.
    PodPortForward(PodPortForwardOptions),
    /// `pods/proxy`.
    PodProxy(PodProxyOptions),
    /// `services/proxy`.
    ServiceProxy(ServiceProxyOptions),
    /// `nodes/proxy`.
    NodeProxy(NodeProxyOptions),
}

impl ConnectOptions {
    /// The options kind (`PodExecOptions`, …).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::PodExec(_) => "PodExecOptions",
            Self::PodAttach(_) => "PodAttachOptions",
            Self::PodPortForward(_) => "PodPortForwardOptions",
            Self::PodProxy(_) => "PodProxyOptions",
            Self::ServiceProxy(_) => "ServiceProxyOptions",
            Self::NodeProxy(_) => "NodeProxyOptions",
        }
    }
}

/// A `CONNECT` admission object: the target's coordinates (`metadata.name`
/// / `metadata.namespace`) plus its decoded [`ConnectOptions`].
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectRequest {
    /// The connected object's name / namespace.
    pub metadata: ObjectMeta,
    /// The decoded (and, after mutating admission, possibly rewritten)
    /// options.
    pub options: ConnectOptions,
}

/// An unstructured (custom resource) admission object: typed `metadata`
/// plus every other top-level member as canonical JSON.
///
/// A mutating plugin may rewrite `metadata` and / or `content` (keeping it
/// a JSON object); the API server re-prunes and re-defaults the result
/// against the custom resource's structural schema before validating it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CustomObject {
    /// `apiVersion` (`group/version`).
    pub api_version: String,
    /// `kind`.
    pub kind: String,
    /// `metadata`.
    pub metadata: ObjectMeta,
    /// The object without `apiVersion` / `kind` / `metadata` (e.g.
    /// `{"spec":{…},"status":{…}}`), as a JSON object.
    pub content_json: String,
}

/// Static-dispatch typed Phase-1 admission object enum.
///
/// Every variant boxes its API struct so `size_of::<AdmissionObject>() <= 24 B`,
/// keeping enum moves cheap and avoiding `clippy::large_enum_variant`.
#[derive(Clone, Debug, PartialEq)]
pub enum AdmissionObject {
    /// Core `v1` `Pod`.
    Pod(Box<Pod>),
    /// Core `v1` `Namespace`.
    Namespace(Box<Namespace>),
    /// Core `v1` `Service`.
    Service(Box<Service>),
    /// Core `v1` `ServiceAccount`.
    ServiceAccount(Box<ServiceAccount>),
    /// Core `v1` `Node`.
    Node(Box<Node>),
    /// Core `v1` `ConfigMap`.
    ConfigMap(Box<ConfigMap>),
    /// Core `v1` `Secret`.
    Secret(Box<Secret>),
    /// Core `v1` `Binding` (`pods/binding` subresource payload).
    Binding(Box<Binding>),
    /// Core `v1` `PersistentVolumeClaim`.
    PersistentVolumeClaim(Box<PersistentVolumeClaim>),
    /// `authentication.k8s.io/v1` `TokenRequest` (`serviceaccounts/token` payload).
    TokenRequest(Box<TokenRequest>),
    /// `authentication.k8s.io/v1` `SelfSubjectReview`.
    SelfSubjectReview(Box<SelfSubjectReview>),
    /// `authentication.k8s.io/v1` `TokenReview`.
    TokenReview(Box<TokenReview>),
    /// `authorization.k8s.io/v1` `SelfSubjectAccessReview`.
    SelfSubjectAccessReview(Box<SelfSubjectAccessReview>),
    /// `authorization.k8s.io/v1` `SelfSubjectRulesReview`.
    SelfSubjectRulesReview(Box<SelfSubjectRulesReview>),
    /// `authorization.k8s.io/v1` `SubjectAccessReview`.
    SubjectAccessReview(Box<SubjectAccessReview>),
    /// `authorization.k8s.io/v1` `LocalSubjectAccessReview`.
    LocalSubjectAccessReview(Box<LocalSubjectAccessReview>),
    /// `coordination.k8s.io/v1` `Lease`.
    Lease(Box<Lease>),
    /// `policy/v1` `Eviction` (`pods/eviction` subresource payload).
    Eviction(Box<Eviction>),
    /// `scheduling.k8s.io/v1` `PriorityClass`.
    PriorityClass(Box<PriorityClass>),
    /// `certificates.k8s.io/v1` `CertificateSigningRequest`.
    CertificateSigningRequest(Box<CertificateSigningRequest>),
    /// `certificates.k8s.io/v1` `PodCertificateRequest`.
    PodCertificateRequest(Box<PodCertificateRequest>),
    /// `resource.k8s.io/v1` `ResourceSlice`.
    ResourceSlice(Box<ResourceSlice>),
    /// `networking.k8s.io/v1` `Ingress`.
    Ingress(Box<Ingress>),
    /// `apps/v1` `Deployment`.
    Deployment(Box<Deployment>),
    /// `apps/v1` `ReplicaSet`.
    ReplicaSet(Box<ReplicaSet>),
    /// `apps/v1` `DaemonSet`.
    DaemonSet(Box<DaemonSet>),
    /// `apps/v1` `StatefulSet`.
    StatefulSet(Box<StatefulSet>),
    /// Core `v1` `ReplicationController`.
    ReplicationController(Box<ReplicationController>),
    /// Core `v1` `PodTemplate`.
    PodTemplate(Box<PodTemplate>),
    /// `batch/v1` `Job`.
    Job(Box<Job>),
    /// `batch/v1` `CronJob`.
    CronJob(Box<CronJob>),
    /// The decoded options of a `CONNECT` (`pods/exec`, …, `nodes/proxy`).
    Connect(Box<ConnectRequest>),
    /// Any other Phase-1/CRD object carrying [`PartialObjectMetadata`].
    Other(Box<PartialObjectMetadata>),
    /// A custom resource (unstructured content).
    Custom(Box<CustomObject>),
    /// `autoscaling/v1` `Scale` (the `/scale` subresource payload of a
    /// custom resource: `spec.replicas`, `status.replicas`,
    /// `status.selector`).
    Scale(Box<Scale>),
}

const _: () = assert!(core::mem::size_of::<AdmissionObject>() <= 24);

impl AdmissionObject {
    /// Wraps a [`Pod`].
    #[must_use]
    pub fn pod(pod: Pod) -> Self {
        Self::Pod(Box::new(pod))
    }

    /// Wraps a [`Namespace`].
    #[must_use]
    pub fn namespace(ns: Namespace) -> Self {
        Self::Namespace(Box::new(ns))
    }

    /// Wraps a [`Service`].
    #[must_use]
    pub fn service(svc: Service) -> Self {
        Self::Service(Box::new(svc))
    }

    /// Wraps a [`ServiceAccount`].
    #[must_use]
    pub fn service_account(sa: ServiceAccount) -> Self {
        Self::ServiceAccount(Box::new(sa))
    }

    /// Wraps a [`Node`].
    #[must_use]
    pub fn node(node: Node) -> Self {
        Self::Node(Box::new(node))
    }

    /// Wraps a [`ConfigMap`].
    #[must_use]
    pub fn config_map(cm: ConfigMap) -> Self {
        Self::ConfigMap(Box::new(cm))
    }

    /// Wraps a [`Secret`].
    #[must_use]
    pub fn secret(secret: Secret) -> Self {
        Self::Secret(Box::new(secret))
    }

    /// Wraps a [`Binding`].
    #[must_use]
    pub fn binding(binding: Binding) -> Self {
        Self::Binding(Box::new(binding))
    }

    /// Wraps a [`PersistentVolumeClaim`].
    #[must_use]
    pub fn persistent_volume_claim(pvc: PersistentVolumeClaim) -> Self {
        Self::PersistentVolumeClaim(Box::new(pvc))
    }

    /// Wraps a [`TokenRequest`].
    #[must_use]
    pub fn token_request(tr: TokenRequest) -> Self {
        Self::TokenRequest(Box::new(tr))
    }

    /// Wraps a [`SelfSubjectReview`].
    #[must_use]
    pub fn self_subject_review(review: SelfSubjectReview) -> Self {
        Self::SelfSubjectReview(Box::new(review))
    }

    /// Wraps a [`TokenReview`].
    #[must_use]
    pub fn token_review(review: TokenReview) -> Self {
        Self::TokenReview(Box::new(review))
    }

    /// Wraps a [`SelfSubjectAccessReview`].
    #[must_use]
    pub fn self_subject_access_review(review: SelfSubjectAccessReview) -> Self {
        Self::SelfSubjectAccessReview(Box::new(review))
    }

    /// Wraps a [`SelfSubjectRulesReview`].
    #[must_use]
    pub fn self_subject_rules_review(review: SelfSubjectRulesReview) -> Self {
        Self::SelfSubjectRulesReview(Box::new(review))
    }

    /// Wraps a [`SubjectAccessReview`].
    #[must_use]
    pub fn subject_access_review(review: SubjectAccessReview) -> Self {
        Self::SubjectAccessReview(Box::new(review))
    }

    /// Wraps a [`LocalSubjectAccessReview`].
    #[must_use]
    pub fn local_subject_access_review(review: LocalSubjectAccessReview) -> Self {
        Self::LocalSubjectAccessReview(Box::new(review))
    }

    /// Wraps a [`Lease`].
    #[must_use]
    pub fn lease(lease: Lease) -> Self {
        Self::Lease(Box::new(lease))
    }

    /// Wraps an [`Eviction`].
    #[must_use]
    pub fn eviction(eviction: Eviction) -> Self {
        Self::Eviction(Box::new(eviction))
    }

    /// Wraps a [`PriorityClass`].
    #[must_use]
    pub fn priority_class(pc: PriorityClass) -> Self {
        Self::PriorityClass(Box::new(pc))
    }

    /// Wraps a [`CertificateSigningRequest`].
    #[must_use]
    pub fn certificate_signing_request(csr: CertificateSigningRequest) -> Self {
        Self::CertificateSigningRequest(Box::new(csr))
    }

    /// Wraps a [`PodCertificateRequest`].
    #[must_use]
    pub fn pod_certificate_request(pcr: PodCertificateRequest) -> Self {
        Self::PodCertificateRequest(Box::new(pcr))
    }

    /// Wraps a `resource.k8s.io/v1` [`ResourceSlice`].
    #[must_use]
    pub fn resource_slice(slice: ResourceSlice) -> Self {
        Self::ResourceSlice(Box::new(slice))
    }

    /// Wraps a `networking.k8s.io/v1` [`Ingress`].
    #[must_use]
    pub fn ingress(ingress: Ingress) -> Self {
        Self::Ingress(Box::new(ingress))
    }

    /// Wraps a [`Deployment`].
    #[must_use]
    pub fn deployment(deploy: Deployment) -> Self {
        Self::Deployment(Box::new(deploy))
    }

    /// Wraps a [`ReplicaSet`].
    #[must_use]
    pub fn replica_set(rs: ReplicaSet) -> Self {
        Self::ReplicaSet(Box::new(rs))
    }

    /// Wraps a [`DaemonSet`].
    #[must_use]
    pub fn daemon_set(ds: DaemonSet) -> Self {
        Self::DaemonSet(Box::new(ds))
    }

    /// The pod template of a pod-template-bearing object (Deployment,
    /// ReplicaSet, DaemonSet, StatefulSet, ReplicationController,
    /// PodTemplate, Job, CronJob).
    #[must_use]
    pub fn pod_template(&self) -> Option<&PodTemplateSpec> {
        match self {
            Self::Deployment(o) => Some(&o.spec.template),
            Self::ReplicaSet(o) => Some(&o.spec.template),
            Self::DaemonSet(o) => Some(&o.spec.template),
            Self::StatefulSet(o) => Some(&o.spec.template),
            Self::ReplicationController(o) => o.spec.template.as_deref(),
            Self::PodTemplate(o) => Some(&o.template),
            Self::Job(o) => Some(&o.spec.template),
            Self::CronJob(o) => Some(&o.spec.job_template.spec.template),
            _ => None,
        }
    }

    /// Returns `Some(&Service)` if this object is a [`Service`].
    #[inline]
    #[must_use]
    pub fn as_service(&self) -> Option<&Service> {
        match self {
            Self::Service(s) => Some(s),
            _ => None,
        }
    }

    /// Wraps the decoded options of a `CONNECT` to `metadata`'s object.
    #[must_use]
    pub fn connect(metadata: ObjectMeta, options: ConnectOptions) -> Self {
        Self::Connect(Box::new(ConnectRequest { metadata, options }))
    }

    /// Wraps a custom resource.
    #[must_use]
    pub fn custom(obj: CustomObject) -> Self {
        Self::Custom(Box::new(obj))
    }

    /// Returns `Some(&CustomObject)` for a custom resource.
    #[inline]
    #[must_use]
    pub fn as_custom(&self) -> Option<&CustomObject> {
        match self {
            Self::Custom(c) => Some(c),
            _ => None,
        }
    }

    /// Returns `Some(&mut CustomObject)` for a custom resource.
    #[inline]
    #[must_use]
    pub fn as_custom_mut(&mut self) -> Option<&mut CustomObject> {
        match self {
            Self::Custom(c) => Some(c),
            _ => None,
        }
    }

    /// Wraps an `autoscaling/v1` [`Scale`].
    #[must_use]
    pub fn scale(scale: Scale) -> Self {
        Self::Scale(Box::new(scale))
    }

    /// Returns `Some(&Scale)` for a `/scale` payload.
    #[inline]
    #[must_use]
    pub fn as_scale(&self) -> Option<&Scale> {
        match self {
            Self::Scale(s) => Some(s),
            _ => None,
        }
    }

    /// Returns `Some(&mut Scale)` for a `/scale` payload.
    #[inline]
    #[must_use]
    pub fn as_scale_mut(&mut self) -> Option<&mut Scale> {
        match self {
            Self::Scale(s) => Some(s),
            _ => None,
        }
    }

    /// Wraps an arbitrary object represented by its [`ObjectMeta`].
    #[must_use]
    pub fn other(metadata: ObjectMeta) -> Self {
        Self::Other(Box::new(PartialObjectMetadata {
            metadata,
            ..PartialObjectMetadata::default()
        }))
    }

    /// Borrows this object's [`ObjectMeta`].
    #[inline]
    #[must_use]
    pub fn metadata(&self) -> &ObjectMeta {
        match self {
            Self::Pod(o) => &o.metadata,
            Self::Namespace(o) => &o.metadata,
            Self::Service(o) => &o.metadata,
            Self::ServiceAccount(o) => &o.metadata,
            Self::Node(o) => &o.metadata,
            Self::ConfigMap(o) => &o.metadata,
            Self::Secret(o) => &o.metadata,
            Self::Binding(o) => &o.metadata,
            Self::PersistentVolumeClaim(o) => &o.metadata,
            Self::TokenRequest(o) => &o.metadata,
            Self::SelfSubjectReview(o) => &o.metadata,
            Self::TokenReview(o) => &o.metadata,
            Self::SelfSubjectAccessReview(o) => &o.metadata,
            Self::SelfSubjectRulesReview(o) => &o.metadata,
            Self::SubjectAccessReview(o) => &o.metadata,
            Self::LocalSubjectAccessReview(o) => &o.metadata,
            Self::Lease(o) => &o.metadata,
            Self::Eviction(o) => &o.metadata,
            Self::PriorityClass(o) => &o.metadata,
            Self::CertificateSigningRequest(o) => &o.metadata,
            Self::PodCertificateRequest(o) => &o.metadata,
            Self::ResourceSlice(o) => &o.metadata,
            Self::Ingress(o) => &o.metadata,
            Self::Deployment(o) => &o.metadata,
            Self::ReplicaSet(o) => &o.metadata,
            Self::DaemonSet(o) => &o.metadata,
            Self::StatefulSet(o) => &o.metadata,
            Self::ReplicationController(o) => &o.metadata,
            Self::PodTemplate(o) => &o.metadata,
            Self::Job(o) => &o.metadata,
            Self::CronJob(o) => &o.metadata,
            Self::Connect(o) => &o.metadata,
            Self::Other(o) => &o.metadata,
            Self::Custom(o) => &o.metadata,
            Self::Scale(o) => &o.metadata,
        }
    }

    /// Mutably borrows this object's [`ObjectMeta`].
    #[inline]
    #[must_use]
    pub fn metadata_mut(&mut self) -> &mut ObjectMeta {
        match self {
            Self::Pod(o) => &mut o.metadata,
            Self::Namespace(o) => &mut o.metadata,
            Self::Service(o) => &mut o.metadata,
            Self::ServiceAccount(o) => &mut o.metadata,
            Self::Node(o) => &mut o.metadata,
            Self::ConfigMap(o) => &mut o.metadata,
            Self::Secret(o) => &mut o.metadata,
            Self::Binding(o) => &mut o.metadata,
            Self::PersistentVolumeClaim(o) => &mut o.metadata,
            Self::TokenRequest(o) => &mut o.metadata,
            Self::SelfSubjectReview(o) => &mut o.metadata,
            Self::TokenReview(o) => &mut o.metadata,
            Self::SelfSubjectAccessReview(o) => &mut o.metadata,
            Self::SelfSubjectRulesReview(o) => &mut o.metadata,
            Self::SubjectAccessReview(o) => &mut o.metadata,
            Self::LocalSubjectAccessReview(o) => &mut o.metadata,
            Self::Lease(o) => &mut o.metadata,
            Self::Eviction(o) => &mut o.metadata,
            Self::PriorityClass(o) => &mut o.metadata,
            Self::CertificateSigningRequest(o) => &mut o.metadata,
            Self::PodCertificateRequest(o) => &mut o.metadata,
            Self::ResourceSlice(o) => &mut o.metadata,
            Self::Ingress(o) => &mut o.metadata,
            Self::Deployment(o) => &mut o.metadata,
            Self::ReplicaSet(o) => &mut o.metadata,
            Self::DaemonSet(o) => &mut o.metadata,
            Self::StatefulSet(o) => &mut o.metadata,
            Self::ReplicationController(o) => &mut o.metadata,
            Self::PodTemplate(o) => &mut o.metadata,
            Self::Job(o) => &mut o.metadata,
            Self::CronJob(o) => &mut o.metadata,
            Self::Connect(o) => &mut o.metadata,
            Self::Other(o) => &mut o.metadata,
            Self::Custom(o) => &mut o.metadata,
            Self::Scale(o) => &mut o.metadata,
        }
    }

    /// Returns `Some(&Pod)` if this object is a [`Pod`].
    #[inline]
    #[must_use]
    pub fn as_pod(&self) -> Option<&Pod> {
        match self {
            Self::Pod(p) => Some(p),
            _ => None,
        }
    }

    /// Returns `Some(&mut Pod)` if this object is a [`Pod`].
    #[inline]
    #[must_use]
    pub fn as_pod_mut(&mut self) -> Option<&mut Pod> {
        match self {
            Self::Pod(p) => Some(p),
            _ => None,
        }
    }

    /// Returns `Some(&Node)` if this object is a [`Node`].
    #[inline]
    #[must_use]
    pub fn as_node(&self) -> Option<&Node> {
        match self {
            Self::Node(n) => Some(n),
            _ => None,
        }
    }

    /// Returns `Some(&mut Node)` if this object is a [`Node`].
    #[inline]
    #[must_use]
    pub fn as_node_mut(&mut self) -> Option<&mut Node> {
        match self {
            Self::Node(n) => Some(n),
            _ => None,
        }
    }

    /// Returns `Some(&PersistentVolumeClaim)` if this object is a [`PersistentVolumeClaim`].
    #[inline]
    #[must_use]
    pub fn as_pvc(&self) -> Option<&PersistentVolumeClaim> {
        match self {
            Self::PersistentVolumeClaim(p) => Some(p),
            _ => None,
        }
    }

    /// Returns `Some(&mut PersistentVolumeClaim)` if this object is a [`PersistentVolumeClaim`].
    #[inline]
    #[must_use]
    pub fn as_pvc_mut(&mut self) -> Option<&mut PersistentVolumeClaim> {
        match self {
            Self::PersistentVolumeClaim(p) => Some(p),
            _ => None,
        }
    }

    /// Returns `Some(&TokenRequest)` if this object is a [`TokenRequest`].
    #[inline]
    #[must_use]
    pub fn as_token_request(&self) -> Option<&TokenRequest> {
        match self {
            Self::TokenRequest(t) => Some(t),
            _ => None,
        }
    }

    /// Returns `Some(&SelfSubjectReview)` if this object is a [`SelfSubjectReview`].
    #[inline]
    #[must_use]
    pub fn as_self_subject_review(&self) -> Option<&SelfSubjectReview> {
        match self {
            Self::SelfSubjectReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&mut SelfSubjectReview)` if this object is a [`SelfSubjectReview`].
    #[inline]
    #[must_use]
    pub fn as_self_subject_review_mut(&mut self) -> Option<&mut SelfSubjectReview> {
        match self {
            Self::SelfSubjectReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&TokenReview)` if this object is a [`TokenReview`].
    #[inline]
    #[must_use]
    pub fn as_token_review(&self) -> Option<&TokenReview> {
        match self {
            Self::TokenReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&mut TokenReview)` if this object is a [`TokenReview`].
    #[inline]
    #[must_use]
    pub fn as_token_review_mut(&mut self) -> Option<&mut TokenReview> {
        match self {
            Self::TokenReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&SelfSubjectAccessReview)` if this object is a [`SelfSubjectAccessReview`].
    #[inline]
    #[must_use]
    pub fn as_self_subject_access_review(&self) -> Option<&SelfSubjectAccessReview> {
        match self {
            Self::SelfSubjectAccessReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&mut SelfSubjectAccessReview)` if this object is a [`SelfSubjectAccessReview`].
    #[inline]
    #[must_use]
    pub fn as_self_subject_access_review_mut(&mut self) -> Option<&mut SelfSubjectAccessReview> {
        match self {
            Self::SelfSubjectAccessReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&SelfSubjectRulesReview)` if this object is a [`SelfSubjectRulesReview`].
    #[inline]
    #[must_use]
    pub fn as_self_subject_rules_review(&self) -> Option<&SelfSubjectRulesReview> {
        match self {
            Self::SelfSubjectRulesReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&mut SelfSubjectRulesReview)` if this object is a [`SelfSubjectRulesReview`].
    #[inline]
    #[must_use]
    pub fn as_self_subject_rules_review_mut(&mut self) -> Option<&mut SelfSubjectRulesReview> {
        match self {
            Self::SelfSubjectRulesReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&SubjectAccessReview)` if this object is a [`SubjectAccessReview`].
    #[inline]
    #[must_use]
    pub fn as_subject_access_review(&self) -> Option<&SubjectAccessReview> {
        match self {
            Self::SubjectAccessReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&mut SubjectAccessReview)` if this object is a [`SubjectAccessReview`].
    #[inline]
    #[must_use]
    pub fn as_subject_access_review_mut(&mut self) -> Option<&mut SubjectAccessReview> {
        match self {
            Self::SubjectAccessReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&LocalSubjectAccessReview)` if this object is a [`LocalSubjectAccessReview`].
    #[inline]
    #[must_use]
    pub fn as_local_subject_access_review(&self) -> Option<&LocalSubjectAccessReview> {
        match self {
            Self::LocalSubjectAccessReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&mut LocalSubjectAccessReview)` if this object is a [`LocalSubjectAccessReview`].
    #[inline]
    #[must_use]
    pub fn as_local_subject_access_review_mut(&mut self) -> Option<&mut LocalSubjectAccessReview> {
        match self {
            Self::LocalSubjectAccessReview(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some(&Lease)` if this object is a [`Lease`].
    #[inline]
    #[must_use]
    pub fn as_lease(&self) -> Option<&Lease> {
        match self {
            Self::Lease(l) => Some(l),
            _ => None,
        }
    }

    /// Returns `Some(&Eviction)` if this object is a [`Eviction`].
    #[inline]
    #[must_use]
    pub fn as_eviction(&self) -> Option<&Eviction> {
        match self {
            Self::Eviction(e) => Some(e),
            _ => None,
        }
    }

    /// Returns `Some(&PriorityClass)` if this object is a [`PriorityClass`].
    #[inline]
    #[must_use]
    pub fn as_priority_class(&self) -> Option<&PriorityClass> {
        match self {
            Self::PriorityClass(pc) => Some(pc),
            _ => None,
        }
    }

    /// Returns `Some(&CertificateSigningRequest)` for a CSR.
    #[inline]
    #[must_use]
    pub fn as_certificate_signing_request(&self) -> Option<&CertificateSigningRequest> {
        match self {
            Self::CertificateSigningRequest(c) => Some(c),
            _ => None,
        }
    }

    /// Returns `Some(&PodCertificateRequest)` for a PCR.
    #[inline]
    #[must_use]
    pub fn as_pod_certificate_request(&self) -> Option<&PodCertificateRequest> {
        match self {
            Self::PodCertificateRequest(p) => Some(p),
            _ => None,
        }
    }

    /// Returns `Some(&ResourceSlice)` for a `resource.k8s.io/v1` `ResourceSlice`.
    #[inline]
    #[must_use]
    pub fn as_resource_slice(&self) -> Option<&ResourceSlice> {
        match self {
            Self::ResourceSlice(s) => Some(s),
            _ => None,
        }
    }

    /// Returns `Some(&Ingress)` for a `networking.k8s.io/v1` `Ingress`.
    #[inline]
    #[must_use]
    pub fn as_ingress(&self) -> Option<&Ingress> {
        match self {
            Self::Ingress(i) => Some(i),
            _ => None,
        }
    }

    /// Returns `Some(&mut Ingress)` for a `networking.k8s.io/v1` `Ingress`.
    #[inline]
    #[must_use]
    pub fn as_ingress_mut(&mut self) -> Option<&mut Ingress> {
        match self {
            Self::Ingress(i) => Some(i),
            _ => None,
        }
    }

    /// Returns `Some(&ConnectOptions)` for a `CONNECT` object.
    #[inline]
    #[must_use]
    pub fn as_connect(&self) -> Option<&ConnectOptions> {
        match self {
            Self::Connect(c) => Some(&c.options),
            _ => None,
        }
    }

    /// Returns `Some(&mut ConnectOptions)` for a `CONNECT` object.
    #[inline]
    #[must_use]
    pub fn as_connect_mut(&mut self) -> Option<&mut ConnectOptions> {
        match self {
            Self::Connect(c) => Some(&mut c.options),
            _ => None,
        }
    }

    /// Returns `true` if this object variant is known to be cluster-scoped.
    #[inline]
    #[must_use]
    pub fn is_known_cluster_scoped(&self) -> bool {
        matches!(
            self,
            Self::Namespace(_)
                | Self::Node(_)
                | Self::PriorityClass(_)
                | Self::CertificateSigningRequest(_)
                | Self::ResourceSlice(_)
                | Self::SelfSubjectReview(_)
                | Self::TokenReview(_)
                | Self::SelfSubjectAccessReview(_)
                | Self::SelfSubjectRulesReview(_)
                | Self::SubjectAccessReview(_)
        )
    }
}

impl From<Pod> for AdmissionObject {
    fn from(v: Pod) -> Self {
        Self::pod(v)
    }
}

impl From<Namespace> for AdmissionObject {
    fn from(v: Namespace) -> Self {
        Self::namespace(v)
    }
}

impl From<Service> for AdmissionObject {
    fn from(v: Service) -> Self {
        Self::service(v)
    }
}

impl From<ServiceAccount> for AdmissionObject {
    fn from(v: ServiceAccount) -> Self {
        Self::service_account(v)
    }
}

impl From<Node> for AdmissionObject {
    fn from(v: Node) -> Self {
        Self::node(v)
    }
}

impl From<ConfigMap> for AdmissionObject {
    fn from(v: ConfigMap) -> Self {
        Self::config_map(v)
    }
}

impl From<Secret> for AdmissionObject {
    fn from(v: Secret) -> Self {
        Self::secret(v)
    }
}

impl From<Binding> for AdmissionObject {
    fn from(v: Binding) -> Self {
        Self::binding(v)
    }
}

impl From<PersistentVolumeClaim> for AdmissionObject {
    fn from(v: PersistentVolumeClaim) -> Self {
        Self::persistent_volume_claim(v)
    }
}

impl From<TokenRequest> for AdmissionObject {
    fn from(v: TokenRequest) -> Self {
        Self::token_request(v)
    }
}

impl From<Lease> for AdmissionObject {
    fn from(v: Lease) -> Self {
        Self::lease(v)
    }
}

impl From<Eviction> for AdmissionObject {
    fn from(v: Eviction) -> Self {
        Self::eviction(v)
    }
}

impl From<PriorityClass> for AdmissionObject {
    fn from(v: PriorityClass) -> Self {
        Self::priority_class(v)
    }
}

impl From<Deployment> for AdmissionObject {
    fn from(v: Deployment) -> Self {
        Self::deployment(v)
    }
}

impl From<ReplicaSet> for AdmissionObject {
    fn from(v: ReplicaSet) -> Self {
        Self::replica_set(v)
    }
}

impl From<DaemonSet> for AdmissionObject {
    fn from(v: DaemonSet) -> Self {
        Self::daemon_set(v)
    }
}

impl From<CertificateSigningRequest> for AdmissionObject {
    fn from(v: CertificateSigningRequest) -> Self {
        Self::certificate_signing_request(v)
    }
}

impl From<PodCertificateRequest> for AdmissionObject {
    fn from(v: PodCertificateRequest) -> Self {
        Self::pod_certificate_request(v)
    }
}

impl From<ResourceSlice> for AdmissionObject {
    fn from(v: ResourceSlice) -> Self {
        Self::resource_slice(v)
    }
}

impl From<Ingress> for AdmissionObject {
    fn from(v: Ingress) -> Self {
        Self::ingress(v)
    }
}
