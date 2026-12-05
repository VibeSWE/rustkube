//! Built-in admission (`rk_admission::AdmissionChain`) integration, plus
//! out-of-tree [`AdmissionPlugin`]s run after it (upstream webhook / policy
//! position), and `CONNECT` admission of the connect subresources
//! ([`ApiPipeline::admit_connect`]).
//!
//! The chain is synchronous; the cluster state it consults (namespace
//! phase, the pod's ServiceAccount, namespace LimitRanges for Pods **and**
//! PersistentVolumeClaims, PriorityClasses) is prefetched asynchronously
//! into a [`Snapshot`] before the call. Storage list / decode errors while
//! building the snapshot fail the request (they are never silently treated
//! as "no state").

use rk_admission::{
    AdmissionAttributes, AdmissionError, AdmissionObject, AdmissionOperation, ClusterStateLookup,
    ConnectOptions, NamespaceState, PriorityClassInfo, ServiceAccountInfo,
};
use rk_api_authentication::TokenRequest;
use rk_api_core::{LimitRange, Namespace, Node, Pod, ServiceAccount};
use rk_api_meta::ObjectMeta;
use rk_api_scheduling::PriorityClass;
use rk_client_api::Identity;
use rk_client_api::{GroupVersionResource, Subresource};
use rk_store_api::KvStore;

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::{ApiPipeline, WriteOpts};
use crate::registry::{self, ResourceDef};

/// An admission plugin configured on an [`ApiPipeline`]
/// ([`ApiPipeline::with_admission_plugin`]). Plugins run, in registration
/// order, after the built-in chain of the same phase, for every admitted
/// operation — `CREATE`, `UPDATE`, `DELETE` and `CONNECT` (`pods/exec`,
/// `pods/attach`, `pods/portforward`, `pods/proxy`, `services/proxy`,
/// `nodes/proxy`, whose object is an [`AdmissionObject::Connect`] carrying
/// the decoded connect options, e.g. `PodExecOptions`; a mutating plugin may
/// rewrite them). Any error rejects the request with the error's `Status`.
pub trait AdmissionPlugin: Send + Sync + 'static {
    /// Mutating phase.
    ///
    /// # Errors
    /// The rejection.
    fn admit(
        &self,
        attrs: &AdmissionAttributes,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        let _unused = (attrs, obj, old);
        Ok(())
    }

    /// Validating phase.
    ///
    /// # Errors
    /// The rejection.
    fn validate(
        &self,
        attrs: &AdmissionAttributes,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        let _unused = (attrs, obj, old);
        Ok(())
    }
}

fn rejected(e: &AdmissionError) -> ApiError {
    ApiError::from_status(e.to_status())
}

/// `(group, version, resource)` of an admitted request.
pub(crate) type Gvr<'a> = (&'a str, &'a str, &'a str);

/// Request coordinates handed to the admission chain.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Admit<'a> {
    pub(crate) op: AdmissionOperation,
    pub(crate) ns: &'a str,
    pub(crate) name: &'a str,
    pub(crate) sub: &'a str,
}

/// Prefetched, read-only cluster state for one admission call.
#[derive(Debug, Default)]
pub(crate) struct Snapshot {
    namespace: Option<(String, NamespaceState)>,
    service_account: Option<(String, String, ServiceAccountInfo)>,
    pod: Option<(String, String, Pod)>,
    /// The `Node` a Pod's `kind: Node` owner reference names (mirror Pods:
    /// `NodeRestriction` verifies the owner UID against it).
    node: Option<Box<Node>>,
    limit_ranges: Vec<LimitRange>,
    priority_classes: Option<Vec<PriorityClassInfo>>,
}

fn pc_info(pc: &PriorityClass) -> PriorityClassInfo {
    PriorityClassInfo {
        name: pc.metadata.name.clone(),
        value: pc.value,
        global_default: pc.global_default,
        preemption_policy: pc.preemption_policy.clone(),
    }
}

impl ClusterStateLookup for Snapshot {
    fn get_namespace(&self, name: &str) -> Option<NamespaceState> {
        self.namespace
            .as_ref()
            .filter(|(n, _)| n == name)
            .map(|(_, s)| *s)
    }

    fn get_service_account(&self, namespace: &str, name: &str) -> Option<ServiceAccountInfo> {
        self.service_account
            .as_ref()
            .filter(|(ns, n, _)| ns == namespace && n == name)
            .map(|(_, _, i)| i.clone())
    }

    /// Live PriorityClasses; the built-in `system-node-critical` /
    /// `system-cluster-critical` classes resolve even before they are
    /// bootstrapped into storage.
    fn get_priority_class(&self, name: &str) -> Option<PriorityClassInfo> {
        let stored = self
            .priority_classes
            .as_deref()
            .and_then(|pcs| pcs.iter().find(|p| p.name == name).cloned());
        stored.or_else(|| {
            rk_api_scheduling::validation::SYSTEM_PRIORITY_CLASSES
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(n, v)| PriorityClassInfo::new(*n, *v))
        })
    }

    /// The `globalDefault: true` class with the lowest value (upstream
    /// `getDefaultPriorityClass`).
    fn default_priority_class(&self) -> Option<PriorityClassInfo> {
        self.priority_classes
            .as_deref()?
            .iter()
            .filter(|p| p.global_default)
            .min_by_key(|p| p.value)
            .cloned()
    }

    fn get_limit_ranges(&self, _namespace: &str) -> Vec<LimitRange> {
        self.limit_ranges.clone()
    }

    fn get_pod(&self, namespace: &str, name: &str) -> Option<Pod> {
        self.pod
            .as_ref()
            .filter(|(ns, n, _)| ns == namespace && n == name)
            .map(|(_, _, p)| p.clone())
    }

    fn get_node(&self, name: &str) -> Option<Node> {
        self.node
            .as_ref()
            .filter(|n| n.metadata.name == name)
            .map(|n| (**n).clone())
    }
}

fn subresource(sub: &str) -> Option<Subresource> {
    if sub.is_empty() {
        None
    } else {
        sub.parse::<Subresource>().ok()
    }
}

impl<S: KvStore> ApiPipeline<S> {
    /// Whether any admission (built-in chain or plugin) is configured.
    pub(crate) fn admits(&self) -> bool {
        self.cfg.admission.is_some() || !self.admission_plugins.is_empty()
    }

    async fn snapshot(&self, ns: &str, obj: &AdmissionObject) -> ApiResult<Snapshot> {
        let mut snap = Snapshot::default();
        if !ns.is_empty() {
            if let Some(n) = self.lookup::<Namespace>("", ns).await? {
                snap.namespace = Some((ns.to_owned(), NamespaceState::from_namespace(&n)));
            }
        }
        let pod = obj.as_pod();
        if pod.is_some() || obj.as_priority_class().is_some() {
            let pcs = self.list_all::<PriorityClass>("").await?;
            snap.priority_classes = Some(pcs.iter().map(pc_info).collect());
        }
        if pod.is_some() || obj.as_pvc().is_some() {
            snap.limit_ranges = self.list_all::<LimitRange>(ns).await?;
        }
        if let Some(tr) = obj.as_token_request() {
            if let Some(bound) = tr.spec.bound_object_ref.as_deref() {
                if bound.kind == "Pod" && !bound.name.is_empty() && !ns.is_empty() {
                    if let Some(bound_pod) = self.lookup::<Pod>(ns, &bound.name).await? {
                        snap.pod = Some((ns.to_owned(), bound.name.clone(), bound_pod));
                    }
                }
            }
        }
        let Some(pod) = pod else {
            return Ok(snap);
        };
        if let Some(owner) = pod
            .metadata
            .owner_references
            .iter()
            .find(|o| o.kind == "Node" && !o.name.is_empty())
        {
            // Boxed: keeps every Pod write future (which awaits this
            // snapshot) small for the rare mirror-Pod lookup.
            snap.node = Box::pin(self.lookup::<Node>("", &owner.name))
                .await?
                .map(Box::new);
        }
        let sa = if pod.spec.service_account_name.is_empty() {
            "default"
        } else {
            pod.spec.service_account_name.as_str()
        };
        if let Some(a) = self.lookup::<ServiceAccount>(ns, sa).await? {
            snap.service_account = Some((
                ns.to_owned(),
                sa.to_owned(),
                ServiceAccountInfo::from_service_account(&a),
            ));
        }
        Ok(snap)
    }

    fn attributes(gvr: Gvr<'_>, a: &Admit<'_>, w: &WriteOpts<'_>) -> AdmissionAttributes {
        let gvr = GroupVersionResource::new(gvr.0, gvr.1, gvr.2);
        let mut attrs = AdmissionAttributes::new(gvr, a.op, w.identity.clone())
            .with_namespace(a.ns)
            .with_name(a.name)
            .with_dry_run(w.dry_run);
        if let Some(s) = subresource(a.sub) {
            attrs = attrs.with_subresource(s);
        }
        attrs
    }

    /// Mutating admission over an erased object of resource `def`.
    pub(crate) async fn admit_mutate_raw(
        &self,
        def: &ResourceDef,
        a: &Admit<'_>,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        self.admit_mutate_gvr((def.group, def.version, def.resource), a, obj, old, w)
            .await
    }

    /// Mutating admission over an erased object of resource `gvr` (built-in
    /// or custom).
    pub(crate) async fn admit_mutate_gvr(
        &self,
        gvr: Gvr<'_>,
        a: &Admit<'_>,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.admits() {
            return Ok(());
        }
        let attrs = Self::attributes(gvr, a, w);
        if let Some(chain) = self.cfg.admission {
            let snap = self.snapshot(a.ns, obj).await?;
            chain
                .admit_mutate(&attrs, obj, old, &snap)
                .map_err(|e| rejected(&e))?;
        }
        for p in &self.admission_plugins {
            p.admit(&attrs, obj, old).map_err(|e| rejected(&e))?;
        }
        Ok(())
    }

    /// Validating admission over an erased object of resource `def`.
    pub(crate) async fn admit_validate_raw(
        &self,
        def: &ResourceDef,
        a: &Admit<'_>,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        self.admit_validate_gvr((def.group, def.version, def.resource), a, obj, old, w)
            .await
    }

    /// Validating admission over an erased object of resource `gvr`
    /// (built-in or custom).
    pub(crate) async fn admit_validate_gvr(
        &self,
        gvr: Gvr<'_>,
        a: &Admit<'_>,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.admits() {
            return Ok(());
        }
        let attrs = Self::attributes(gvr, a, w);
        if let Some(chain) = self.cfg.admission {
            let snap = self.snapshot(a.ns, obj).await?;
            chain
                .admit_validate(&attrs, obj, old, &snap)
                .map_err(|e| rejected(&e))?;
        }
        for p in &self.admission_plugins {
            p.validate(&attrs, obj, old).map_err(|e| rejected(&e))?;
        }
        Ok(())
    }

    /// Mutating admission (before the REST strategy).
    pub(crate) async fn admit_mutate<K: ApiKind>(
        &self,
        a: &Admit<'_>,
        obj: &mut K,
        old: Option<&K>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.admits() {
            return Ok(());
        }
        let mut ao = obj.to_admission();
        let old = old.map(ApiKind::to_admission);
        self.admit_mutate_raw(K::DEF, a, &mut ao, old.as_ref(), w)
            .await?;
        obj.adopt_admission(ao);
        Ok(())
    }

    /// Validating admission (after the REST strategy).
    pub(crate) async fn admit_validate<K: ApiKind>(
        &self,
        a: &Admit<'_>,
        obj: &K,
        old: Option<&K>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.admits() {
            return Ok(());
        }
        let ao = obj.to_admission();
        let old = old.map(ApiKind::to_admission);
        self.admit_validate_raw(K::DEF, a, &ao, old.as_ref(), w)
            .await
    }

    /// DELETE admission (mutate + validate) for the stored object `obj`.
    pub(crate) async fn admit_delete<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        obj: &K,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.admits() {
            return Ok(());
        }
        let a = Admit {
            op: AdmissionOperation::Delete,
            ns,
            name,
            sub: "",
        };
        let old = obj.to_admission();
        let mut cur = old.clone();
        self.admit_mutate_raw(K::DEF, &a, &mut cur, Some(&old), w)
            .await?;
        self.admit_validate_raw(K::DEF, &a, &old, Some(&old), w)
            .await
    }

    /// CREATE admission of a `pods/<sub>` payload (`binding`, `eviction`).
    pub(crate) async fn admit_pod_subresource(
        &self,
        ns: &str,
        name: &str,
        sub: &str,
        obj: AdmissionObject,
        w: &WriteOpts<'_>,
    ) -> ApiResult<AdmissionObject> {
        if !self.admits() {
            return Ok(obj);
        }
        let a = Admit {
            op: AdmissionOperation::Create,
            ns,
            name,
            sub,
        };
        let mut obj = obj;
        self.admit_mutate_raw(&registry::PODS, &a, &mut obj, None, w)
            .await?;
        self.admit_validate_raw(&registry::PODS, &a, &obj, None, w)
            .await?;
        Ok(obj)
    }

    /// CREATE admission (mutating + validating) of a `serviceaccounts/token`
    /// (`TokenRequest`) subresource request.
    pub(crate) async fn admit_sa_token_request(
        &self,
        ns: &str,
        name: &str,
        tr: TokenRequest,
        w: &WriteOpts<'_>,
    ) -> ApiResult<TokenRequest> {
        if !self.admits() {
            return Ok(tr);
        }
        let a = Admit {
            op: AdmissionOperation::Create,
            ns,
            name,
            sub: "token",
        };
        let mut obj = AdmissionObject::token_request(tr);
        self.admit_mutate_raw(&registry::SERVICEACCOUNTS, &a, &mut obj, None, w)
            .await?;
        self.admit_validate_raw(&registry::SERVICEACCOUNTS, &a, &obj, None, w)
            .await?;
        match obj {
            AdmissionObject::TokenRequest(tr) => Ok(*tr),
            _ => Err(ApiError::internal(
                "serviceaccounts/token admission replaced the TokenRequest object",
            )),
        }
    }

    /// CREATE admission (mutating + validating) of a virtual auth/authz review
    /// object (`SelfSubjectReview`, `TokenReview`, `SelfSubjectAccessReview`,
    /// `SelfSubjectRulesReview`, `SubjectAccessReview`,
    /// `LocalSubjectAccessReview`). Passes the full decoded review object
    /// through both phases and returns the post-mutation admitted object.
    pub(crate) async fn admit_review_create(
        &self,
        group: &str,
        resource: &str,
        ns: &str,
        mut obj: AdmissionObject,
        w: &WriteOpts<'_>,
    ) -> ApiResult<AdmissionObject> {
        if !self.admits() {
            return Ok(obj);
        }
        let gvr = GroupVersionResource::new(group, "v1", resource);
        let attrs = AdmissionAttributes::new(gvr, AdmissionOperation::Create, w.identity.clone())
            .with_namespace(ns)
            .with_name(obj.metadata().name.as_str())
            .with_dry_run(w.dry_run);
        if let Some(chain) = self.cfg.admission {
            let snap = self.snapshot(ns, &obj).await?;
            chain
                .admit_mutate(&attrs, &mut obj, None, &snap)
                .map_err(|e| rejected(&e))?;
        }
        for p in &self.admission_plugins {
            p.admit(&attrs, &mut obj, None).map_err(|e| rejected(&e))?;
        }
        if let Some(chain) = self.cfg.admission {
            let snap = self.snapshot(ns, &obj).await?;
            chain
                .admit_validate(&attrs, &obj, None, &snap)
                .map_err(|e| rejected(&e))?;
        }
        for p in &self.admission_plugins {
            p.validate(&attrs, &obj, None).map_err(|e| rejected(&e))?;
        }
        Ok(obj)
    }
    /// subresource (upstream `ConnectResource`, `rest.go`): the decoded
    /// options object (`PodExecOptions` with its `command` / `container` /
    /// stream flags, `PodPortForwardOptions` with its `ports`, `*ProxyOptions`
    /// with its `path`, …) of the target `(namespace, name, subresource)` is
    /// handed to the chain and the plugins; the options a mutating plugin left
    /// behind are returned, and are what the request then uses.
    ///
    /// `canonicalize` runs on the mutated options **between** the mutating
    /// and the validating phase (and on the options themselves when no
    /// admission is configured): validating plugins and the backend always see
    /// the exact same canonical options (e.g. a proxied path whose `..`
    /// segments a mutator re-introduced is cleaned before it is validated).
    ///
    /// # Errors
    /// An admission rejection, options `canonicalize` refuses, or a mutating
    /// plugin that replaced the options with another kind (`500`).
    pub(crate) async fn admit_connect(
        &self,
        def: &ResourceDef,
        target: (&str, &str, &str),
        options: ConnectOptions,
        identity: &Identity,
        canonicalize: fn(&mut ConnectOptions) -> ApiResult<()>,
    ) -> ApiResult<ConnectOptions> {
        if !self.admits() {
            let mut options = options;
            canonicalize(&mut options)?;
            return Ok(options);
        }
        let (ns, name, sub) = target;
        let a = Admit {
            op: AdmissionOperation::Connect,
            ns,
            name,
            sub,
        };
        let w = WriteOpts::new(identity, false);
        let kind = options.kind();
        let meta = ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        };
        let mut obj = AdmissionObject::connect(meta, options);
        self.admit_mutate_raw(def, &a, &mut obj, None, &w).await?;
        if let Some(o) = obj.as_connect_mut() {
            canonicalize(o)?;
        }
        self.admit_validate_raw(def, &a, &obj, None, &w).await?;
        match obj {
            AdmissionObject::Connect(c) if c.options.kind() == kind => Ok(c.options),
            _ => Err(ApiError::internal(format!(
                "CONNECT admission replaced the {kind} object"
            ))),
        }
    }
}
