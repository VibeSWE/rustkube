//! `ResourceQuota` admission and atomic usage accounting.
//!
//! Upstream runs the `ResourceQuota` admission plugin last and charges a
//! write by CAS-updating `ResourceQuota.status.used` **before** the object
//! is persisted; the `resourcequota` controller later recounts to repair
//! usage lost to failed writes and to release deleted objects.
//!
//! Here every namespaced write of the pipeline is charged in the **same**
//! conditional `batch_txn` as the object itself ([`ApiPipeline::quota_charge`]
//! returns `Put` ops fenced on each quota's `mod_revision`): creates and
//! usage-increasing updates are checked against `status.hard` (`403
//! exceeded quota: …`), removals and terminal Pods release usage, and a
//! lost race (another writer moved a quota) fails the batch, re-reads the
//! quota and re-evaluates. Usage therefore never overshoots and never
//! leaks, without a recount controller. Writers of quota-bearing namespaces
//! are serialized by [`ApiPipeline::quota_lock`] (fairness only; the CAS
//! fence is what makes it safe across pipelines sharing a store).
//!
//! A `ResourceQuota` create or `spec` update recounts the namespace
//! ([`ApiPipeline::quota_recount`]): `status.hard = spec.hard` and
//! `status.used` summed over the stored Pods, Services, PVCs and counted
//! objects, so the quota is enforced from its first committed revision.
//! Custom resources (`count/<plural>.<group>`) are not charged.

use std::collections::BTreeSet;

use bytes::Bytes;
use rk_admission::plugins::resource_quota::{
    self, QuotaWrite, ResourceList, TrackedResource, count_usage,
};
use rk_admission::{AdmissionObject, BuiltinPlugin};
use rk_api_core::{PersistentVolumeClaim, Pod, ResourceQuota, Service};
use rk_api_meta::ObjectMeta;
use rk_store_api::{BatchOp, ExpectRev, KvEntry, KvStore};

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::{ApiPipeline, decode_stored, encode_stored, put_value, qr};
use crate::registry::{self, ResourceId};

/// The quota side ops of one write and the lock serializing it.
pub(crate) struct QuotaCharge<'a> {
    /// Conditional `Put`s of every charged quota (append to the write's
    /// batch).
    pub(crate) ops: Vec<BatchOp>,
    /// Held until the write committed (or failed).
    _guard: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl core::fmt::Debug for QuotaCharge<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuotaCharge")
            .field("ops", &self.ops.len())
            .finish_non_exhaustive()
    }
}

impl QuotaCharge<'_> {
    /// Nothing to charge.
    fn none() -> Self {
        Self {
            ops: Vec::new(),
            _guard: None,
        }
    }
}

/// One write to charge.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChargeReq<'a> {
    pub(crate) ns: &'a str,
    pub(crate) name: &'a str,
    /// Storage key of the written object (never also written as a quota).
    pub(crate) key: &'a str,
    /// Check increases against `hard` (main-resource creates / updates).
    pub(crate) enforce: bool,
    /// `dryRun`: evaluate (and reject), never write.
    pub(crate) dry_run: bool,
}

/// Whether usage of `K` can change on an update (everything else only
/// charges object counts, which updates never change).
fn usage_on_update<K: ApiKind>() -> bool {
    matches!(
        K::DEF.id,
        ResourceId::Pods | ResourceId::Services | ResourceId::PersistentVolumeClaims
    )
}

/// The admission view of `obj` that quota evaluation needs (counted kinds
/// only need their identity).
fn quota_view<K: ApiKind>(obj: &K) -> AdmissionObject {
    if usage_on_update::<K>() {
        obj.to_admission()
    } else {
        AdmissionObject::other(ObjectMeta::default())
    }
}

fn rejected(e: &rk_admission::AdmissionError) -> ApiError {
    ApiError::from_status(e.to_status())
}

impl<S: KvStore> ApiPipeline<S> {
    /// Whether the built-in `ResourceQuota` plugin is enabled.
    pub(crate) fn quota_enabled(&self) -> bool {
        self.cfg
            .admission
            .is_some_and(|c| c.config().is_enabled(BuiltinPlugin::ResourceQuota))
    }

    /// The stored quotas of `ns` (entries and decoded objects).
    async fn quota_entries(&self, ns: &str) -> ApiResult<Vec<(KvEntry, ResourceQuota)>> {
        let prefix = registry::RESOURCEQUOTAS.collection_prefix(ns);
        let (entries, _) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
        entries
            .into_iter()
            .map(|e| decode_stored::<ResourceQuota>(&e).map(|q| (e, q)))
            .collect()
    }

    /// Evaluates the write of `new` over `old` (`None` = created /
    /// removed) of a `K` against the quotas of `r.ns`: the conditional
    /// quota `Put`s to commit atomically with the object, or the `403`.
    pub(crate) async fn quota_charge<K: ApiKind>(
        &self,
        r: &ChargeReq<'_>,
        new: Option<&K>,
        old: Option<&K>,
    ) -> ApiResult<QuotaCharge<'_>> {
        if !self.quota_enabled() || r.ns.is_empty() || !K::DEF.namespaced {
            return Ok(QuotaCharge::none());
        }
        let update = new.is_some() && old.is_some();
        if update && !usage_on_update::<K>() {
            return Ok(QuotaCharge::none());
        }
        if self.quota_entries(r.ns).await?.is_empty() {
            return Ok(QuotaCharge::none());
        }
        let new_view = new.map(quota_view);
        let old_view = old.map(quota_view);
        if update {
            let usage = |o: Option<&AdmissionObject>| {
                o.map(|o| resource_quota::object_usage(K::DEF.group, K::DEF.resource, o))
            };
            if usage(new_view.as_ref()) == usage(old_view.as_ref()) {
                return Ok(QuotaCharge::none());
            }
        }
        let guard = self.quota_lock.lock().await;
        let quotas = self.quota_entries(r.ns).await?;
        let objs: Vec<ResourceQuota> = quotas.iter().map(|(_, q)| q.clone()).collect();
        let charged = resource_quota::charge(
            &objs,
            &QuotaWrite {
                group: K::DEF.group,
                resource: K::DEF.resource,
                name: r.name,
                new: new_view.as_ref(),
                old: old_view.as_ref(),
                enforce: r.enforce,
            },
        )
        .map_err(|e| rejected(&e))?;
        if r.dry_run || charged.is_empty() {
            return Ok(QuotaCharge::none());
        }
        let mut ops = Vec::with_capacity(charged.len());
        for (i, used) in charged {
            let Some((entry, q)) = quotas.get(i) else {
                continue;
            };
            if entry.key.as_ref() == r.key.as_bytes() {
                continue;
            }
            let mut q = q.clone();
            q.status.used = Some(used);
            ops.push(BatchOp {
                key: entry.key.clone(),
                op: put_value::<ResourceQuota>(encode_stored(&mut q)?),
                expect: ExpectRev::Exact(entry.mod_rev),
            });
        }
        Ok(QuotaCharge {
            ops,
            _guard: Some(guard),
        })
    }

    /// Recounts `q` (a `ResourceQuota` of `ns` about to be written under
    /// `key`): `status.hard = spec.hard`, `status.used` = the usage of
    /// every stored object the quota covers.
    pub(crate) async fn quota_recount(
        &self,
        ns: &str,
        key: &str,
        q: &mut ResourceQuota,
    ) -> ApiResult<()> {
        let hard = q.spec.hard.clone().unwrap_or_default();
        q.status.hard = (!hard.is_empty()).then(|| hard.clone());
        let mut used = resource_quota::zero_used(q);
        let mut tracked: Vec<TrackedResource> = Vec::new();
        for k in hard.keys() {
            let t = resource_quota::tracked_resource(k);
            if !tracked.contains(&t) {
                tracked.push(t);
            }
        }
        for t in tracked {
            match t {
                TrackedResource::Pods => {
                    for p in Box::pin(self.list_all::<Pod>(ns)).await? {
                        resource_quota::accumulate(
                            q,
                            "",
                            "pods",
                            &AdmissionObject::pod(p),
                            &mut used,
                        );
                    }
                }
                TrackedResource::Services => {
                    for s in Box::pin(self.list_all::<Service>(ns)).await? {
                        resource_quota::accumulate(
                            q,
                            "",
                            "services",
                            &AdmissionObject::service(s),
                            &mut used,
                        );
                    }
                }
                TrackedResource::PersistentVolumeClaims => {
                    for p in Box::pin(self.list_all::<PersistentVolumeClaim>(ns)).await? {
                        resource_quota::accumulate(
                            q,
                            "",
                            "persistentvolumeclaims",
                            &AdmissionObject::persistent_volume_claim(p),
                            &mut used,
                        );
                    }
                }
                TrackedResource::Count { group, resource } => {
                    let n = self.quota_count(ns, key, &group, &resource).await?;
                    add_counts(q, &hard, &group, &resource, n, &mut used);
                }
            }
        }
        q.status.used = Some(used);
        Ok(())
    }

    /// Number of stored `(group, resource)` objects of `ns`, counting the
    /// quota being created under `key` itself.
    async fn quota_count(
        &self,
        ns: &str,
        key: &str,
        group: &str,
        resource: &str,
    ) -> ApiResult<u64> {
        let Some(def) = registry::ALL
            .iter()
            .find(|d| d.group == group && d.resource == resource && d.namespaced)
        else {
            return Ok(0);
        };
        let mut keys: BTreeSet<Bytes> = BTreeSet::new();
        let (entries, rev) = self
            .list_entries(&def.collection_prefix(ns), None)
            .await
            .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
        keys.extend(entries.into_iter().map(|e| e.key));
        if let Some(legacy) = def.legacy_collection_prefix(ns) {
            let (entries, _) = self
                .list_entries(&legacy, Some(rev))
                .await
                .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
            keys.extend(entries.into_iter().map(|e| e.key));
        }
        if def.id == ResourceId::ResourceQuotas {
            keys.insert(Bytes::copy_from_slice(key.as_bytes()));
        }
        Ok(u64::try_from(keys.len()).unwrap_or(u64::MAX))
    }
}

/// Adds `n` objects of `(group, resource)` to `used` (masked to `hard`;
/// scoped quotas only cover Pods).
fn add_counts(
    q: &ResourceQuota,
    hard: &ResourceList,
    group: &str,
    resource: &str,
    n: u64,
    used: &mut ResourceList,
) {
    let scoped = !q.spec.scopes.is_empty()
        || q.spec
            .scope_selector
            .as_deref()
            .is_some_and(|s| !s.match_expressions.is_empty());
    if scoped || n == 0 {
        return;
    }
    let n = i64::try_from(n).unwrap_or(i64::MAX);
    for k in count_usage(group, resource).into_keys() {
        if hard.contains_key(&k) {
            used.insert(
                k,
                rk_api_meta::Quantity::new(n, rk_api_meta::Format::DecimalSI),
            );
        }
    }
}
