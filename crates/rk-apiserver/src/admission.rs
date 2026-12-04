//! Built-in admission (`rk_admission::AdmissionChain`) integration.
//!
//! The chain is synchronous; the cluster state it consults (namespace
//! phase, the pod's ServiceAccount, namespace LimitRanges for Pods **and**
//! PersistentVolumeClaims, PriorityClasses) is prefetched asynchronously
//! into a [`Snapshot`] before the call. Storage list / decode errors while
//! building the snapshot fail the request (they are never silently treated
//! as "no state").

use rk_admission::{
    AdmissionAttributes, AdmissionObject, AdmissionOperation, ClusterStateLookup, NamespaceState,
    PriorityClassInfo, ServiceAccountInfo,
};
use rk_api_core::{LimitRange, Namespace, ServiceAccount};
use rk_api_scheduling::PriorityClass;
use rk_client_api::{GroupVersionResource, Subresource};
use rk_store_api::KvStore;

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::{ApiPipeline, WriteOpts};
use crate::registry::{self, ResourceDef};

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
}

fn subresource(sub: &str) -> Option<Subresource> {
    if sub.is_empty() {
        None
    } else {
        sub.parse::<Subresource>().ok()
    }
}

impl<S: KvStore> ApiPipeline<S> {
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
        let Some(pod) = pod else {
            return Ok(snap);
        };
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

    fn attributes(def: &ResourceDef, a: &Admit<'_>, w: &WriteOpts<'_>) -> AdmissionAttributes {
        let gvr = GroupVersionResource::new(def.group, def.version, def.resource);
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
        let Some(chain) = self.cfg.admission else {
            return Ok(());
        };
        let snap = self.snapshot(a.ns, obj).await?;
        chain
            .admit_mutate(&Self::attributes(def, a, w), obj, old, &snap)
            .map(drop)
            .map_err(|e| ApiError::from_status(e.to_status()))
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
        let Some(chain) = self.cfg.admission else {
            return Ok(());
        };
        let snap = self.snapshot(a.ns, obj).await?;
        chain
            .admit_validate(&Self::attributes(def, a, w), obj, old, &snap)
            .map(drop)
            .map_err(|e| ApiError::from_status(e.to_status()))
    }

    /// Mutating admission (before the REST strategy).
    pub(crate) async fn admit_mutate<K: ApiKind>(
        &self,
        a: &Admit<'_>,
        obj: &mut K,
        old: Option<&K>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if self.cfg.admission.is_none() {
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
        if self.cfg.admission.is_none() {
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
        if self.cfg.admission.is_none() {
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
        if self.cfg.admission.is_none() {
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
}
