//! `ResourceQuota` admission and atomic usage accounting.
//!
//! Upstream runs the `ResourceQuota` admission plugin last and charges a
//! write by CAS-updating `ResourceQuota.status.used` **before** the object
//! is persisted; the `resourcequota` controller later recounts to repair
//! usage lost to failed writes and to release deleted objects.
//!
//! Here every namespaced write of the pipeline is charged in the **same**
//! conditional `batch_txn` as the object itself ([`ApiPipeline::quota_charge`]
//! / [`ApiPipeline::quota_charge_cr`] returns `Put` ops fenced on each
//! quota's `mod_revision` plus a compare-only `Check` on the namespace's
//! quota generation key): creates and usage-increasing updates are checked
//! against `status.hard` (`403 exceeded quota: …`), removals and terminal
//! Pods release usage, and a lost race (another writer moved a quota or
//! installed a new quota) fails the batch, re-reads and re-evaluates. Usage
//! therefore never overshoots and never leaks, without a recount controller.
//! Writers of quota-bearing namespaces are serialized by
//! [`ApiPipeline::quota_lock`] (fairness only; the CAS fence is what makes it
//! safe across pipelines sharing a store).
//!
//! A `ResourceQuota` create or `spec` update commits uninitialized while
//! bumping the namespace's quota generation key (fencing any concurrent
//! writer that saw an earlier quota set), then immediately recounts the
//! namespace ([`ApiPipeline::reconcile_quota_by_key`]) so `status.hard =
//! spec.hard` and `status.used` sums every stored Pod, Service, PVC, counted
//! built-in resource and namespaced custom resource (`count/<plural>.<group>`).
//! Pre-existing uninitialized quotas (e.g. after server restart/upgrade) are
//! reconciled both at startup ([`ApiPipeline::reconcile_uninitialized_quotas`])
//! and on demand before admitting any covered write.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use rk_admission::plugins::resource_quota::{
    self, QuotaWrite, ResourceList, TrackedResource, count_usage,
};
use rk_admission::{AdmissionObject, BuiltinPlugin};
use rk_api_core::{PersistentVolumeClaim, Pod, ResourceQuota, Service};
use rk_api_meta::ObjectMeta;
use rk_store_api::{BatchOp, ExpectRev, KvEntry, KvStore, Revision, WriteOp};

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::{
    ApiPipeline, MAX_RETRIES, decode_stored, encode_stored, put_value, qr, rv_string,
};
use crate::registry::{self, ResourceId};

/// Per-namespace quota generation fence key prefix (internal range, never
/// overlaps built-in or CRD prefixes).
const QUOTA_GEN_PREFIX: &str = "/registry/ranges/resourcequotas/";

fn quota_gen_key(ns: &str) -> String {
    format!("{QUOTA_GEN_PREFIX}{ns}")
}

/// Whether `q` has a non-empty `spec.hard` that has not yet been initialized
/// into `status.hard`.
fn needs_recount(q: &ResourceQuota) -> bool {
    q.spec.hard.as_ref().is_some_and(|h| !h.is_empty())
        && q.status.hard.as_ref().is_none_or(BTreeMap::is_empty)
}

/// The quota side ops of one write and the lock serializing it.
pub(crate) struct QuotaCharge<'a> {
    /// Conditional `Put`s of every charged quota and the namespace generation
    /// fence op (append to the write's batch).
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
    pub(crate) fn none() -> Self {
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
    /// Check increases against `hard`.
    pub(crate) enforce: bool,
    /// `dryRun`: evaluate (and reject), never write.
    pub(crate) dry_run: bool,
    /// Bump the namespace's quota generation key instead of checking it
    /// (`true` when installing or spec-updating a `ResourceQuota`).
    pub(crate) bump_gen: bool,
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

/// Staging decision for a `ResourceQuota` create or `spec` update.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct QuotaStage {
    /// Bump the namespace's quota generation key in the commit batch.
    pub(crate) bump_gen: bool,
    /// Immediately recount and initialize the quota after commit.
    pub(crate) needs_reconcile: bool,
}

impl<S: KvStore> ApiPipeline<S> {
    /// Whether the built-in `ResourceQuota` plugin is enabled.
    pub(crate) fn quota_enabled(&self) -> bool {
        self.cfg
            .admission
            .as_ref()
            .is_some_and(|c| c.config().is_enabled(BuiltinPlugin::ResourceQuota))
    }

    /// Prepares a `ResourceQuota` create or `spec` update (`old = None` on
    /// create): dry runs recount in memory; real writes clear `status.hard`
    /// and request a generation bump plus immediate post-commit recount.
    pub(crate) async fn stage_quota_write(
        &self,
        ns: &str,
        key: &str,
        q: &mut ResourceQuota,
        old: Option<&ResourceQuota>,
        dry_run: bool,
    ) -> ApiResult<QuotaStage> {
        let should_recount = match old {
            None => true,
            Some(oq) => oq.spec != q.spec || needs_recount(q),
        };
        if !should_recount {
            return Ok(QuotaStage::default());
        }
        if dry_run {
            Box::pin(self.quota_recount(ns, key, q)).await?;
            return Ok(QuotaStage::default());
        }
        if q.spec.hard.as_ref().is_some_and(|h| !h.is_empty()) {
            q.status.hard = None;
            q.status.used = None;
            Ok(QuotaStage {
                bump_gen: true,
                needs_reconcile: true,
            })
        } else {
            q.status.hard = None;
            q.status.used = Some(BTreeMap::new());
            Ok(QuotaStage {
                bump_gen: true,
                needs_reconcile: false,
            })
        }
    }

    /// The stored quotas of `ns` and the namespace's quota generation
    /// precondition, both read at one consistent MVCC snapshot revision.
    async fn quota_entries_and_gen(
        &self,
        ns: &str,
    ) -> ApiResult<(Vec<(KvEntry, ResourceQuota)>, ExpectRev)> {
        let prefix = registry::RESOURCEQUOTAS.collection_prefix(ns);
        let (entries, rev) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
        let gen_key = quota_gen_key(ns);
        let (gen_entry, _) = self
            .store
            .get(gen_key.as_bytes(), Some(rev))
            .await
            .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
        let gen_expect = gen_entry.map_or(ExpectRev::Absent, |e| ExpectRev::Exact(e.mod_rev));
        let quotas = entries
            .into_iter()
            .map(|e| decode_stored::<ResourceQuota>(&e).map(|q| (e, q)))
            .collect::<ApiResult<Vec<_>>>()?;
        Ok((quotas, gen_expect))
    }

    /// Evaluates the write of `new` over `old` (`None` = created /
    /// removed) of a built-in `K` against the quotas of `r.ns`: the
    /// conditional quota `Put`s and generation fence to commit atomically
    /// with the object, or the `403`.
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
        if update && !usage_on_update::<K>() && !r.bump_gen {
            return Ok(QuotaCharge::none());
        }
        let new_view = new.map(quota_view);
        let old_view = old.map(quota_view);
        self.quota_charge_raw(
            r,
            K::DEF.group,
            K::DEF.resource,
            new_view.as_ref(),
            old_view.as_ref(),
        )
        .await
    }

    /// Evaluates a create (`created = true`) or removal (`created = false`)
    /// of a namespaced custom resource `(group, resource)` against the
    /// quotas of `r.ns`.
    pub(crate) async fn quota_charge_cr(
        &self,
        r: &ChargeReq<'_>,
        group: &str,
        resource: &str,
        created: bool,
    ) -> ApiResult<QuotaCharge<'_>> {
        if !self.quota_enabled() || r.ns.is_empty() {
            return Ok(QuotaCharge::none());
        }
        let marker = AdmissionObject::other(ObjectMeta::default());
        let (new, old) = if created {
            (Some(&marker), None)
        } else {
            (None, Some(&marker))
        };
        self.quota_charge_raw(r, group, resource, new, old).await
    }

    async fn quota_charge_raw(
        &self,
        r: &ChargeReq<'_>,
        group: &str,
        resource: &str,
        new: Option<&AdmissionObject>,
        old: Option<&AdmissionObject>,
    ) -> ApiResult<QuotaCharge<'_>> {
        let update = new.is_some() && old.is_some();
        if update && !r.bump_gen {
            let new_u = new
                .map(|o| resource_quota::object_usage(group, resource, o))
                .transpose()
                .map_err(ApiError::bad_request)?;
            let old_u = old
                .map(|o| resource_quota::object_usage(group, resource, o))
                .transpose()
                .map_err(ApiError::bad_request)?;
            let same_scopes = match (new, old) {
                (Some(n), Some(o)) => resource_quota::same_quota_scopes(n, o),
                _ => true,
            };
            if new_u == old_u && same_scopes {
                return Ok(QuotaCharge::none());
            }
        }
        let (quotas, gen_expect) = self.quota_entries_and_gen(r.ns).await?;
        if quotas.is_empty() && !r.bump_gen {
            if r.dry_run {
                return Ok(QuotaCharge::none());
            }
            return Ok(QuotaCharge {
                ops: vec![BatchOp::check(
                    Bytes::copy_from_slice(quota_gen_key(r.ns).as_bytes()),
                    gen_expect,
                )],
                _guard: None,
            });
        }
        let guard = self.quota_lock.lock().await;
        let (quotas, gen_expect, objs) = Box::pin(self.prepare_quotas_for_charge(r)).await?;
        let charged = resource_quota::charge(
            &objs,
            &QuotaWrite {
                group,
                resource,
                name: r.name,
                new,
                old,
                enforce: r.enforce,
            },
        )
        .map_err(|e| rejected(&e))?;
        if r.dry_run {
            return Ok(QuotaCharge::none());
        }
        let ops = build_quota_ops(r, &quotas, charged, gen_expect)?;
        Ok(QuotaCharge {
            ops,
            _guard: Some(guard),
        })
    }

    async fn prepare_quotas_for_charge(
        &self,
        r: &ChargeReq<'_>,
    ) -> ApiResult<(Vec<(KvEntry, ResourceQuota)>, ExpectRev, Vec<ResourceQuota>)> {
        let (mut quotas, mut gen_expect) = self.quota_entries_and_gen(r.ns).await?;
        let has_uninit = quotas
            .iter()
            .any(|(e, q)| e.key.as_ref() != r.key.as_bytes() && needs_recount(q));
        if has_uninit && !r.dry_run {
            for (e, q) in &quotas {
                if e.key.as_ref() != r.key.as_bytes() && needs_recount(q) {
                    if let Ok(k) = core::str::from_utf8(&e.key) {
                        Box::pin(self.reconcile_quota_by_key_locked(r.ns, k)).await?;
                    }
                }
            }
            (quotas, gen_expect) = self.quota_entries_and_gen(r.ns).await?;
        }
        let mut objs = Vec::with_capacity(quotas.len());
        for (e, q) in &quotas {
            if r.dry_run && e.key.as_ref() != r.key.as_bytes() && needs_recount(q) {
                let mut q_copy = q.clone();
                if let Ok(k) = core::str::from_utf8(&e.key) {
                    Box::pin(self.quota_recount_at(r.ns, k, &mut q_copy, None)).await?;
                }
                objs.push(q_copy);
            } else {
                objs.push(q.clone());
            }
        }
        Ok((quotas, gen_expect, objs))
    }

    /// Initializes one stored uninitialized `ResourceQuota` (`needs_recount`)
    /// by recounting the namespace and CAS-updating it in storage. Returns
    /// the initialized `ResourceQuota` (with `resourceVersion` and `TypeMeta`
    /// stamped), or `None` if deleted concurrently.
    pub(crate) async fn reconcile_quota_by_key(
        &self,
        ns: &str,
        key: &str,
    ) -> ApiResult<Option<ResourceQuota>> {
        let _guard = self.quota_lock.lock().await;
        self.reconcile_quota_by_key_locked(ns, key).await
    }

    async fn reconcile_quota_by_key_locked(
        &self,
        ns: &str,
        key: &str,
    ) -> ApiResult<Option<ResourceQuota>> {
        for _ in 0..MAX_RETRIES {
            let (entry, at) = self
                .store
                .get(key.as_bytes(), None)
                .await
                .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
            let Some(entry) = entry else {
                return Ok(None);
            };
            let mut q = decode_stored::<ResourceQuota>(&entry)?;
            if !needs_recount(&q) {
                q.metadata.resource_version = rv_string(entry.mod_rev);
                q.stamp_type_meta();
                return Ok(Some(q));
            }
            Box::pin(self.quota_recount_at(ns, key, &mut q, Some(at))).await?;
            let encoded = encode_stored(&mut q)?;
            let name = q.metadata.name.clone();
            if let Some(rev) = self
                .write::<ResourceQuota>(
                    &name,
                    key,
                    ExpectRev::Exact(entry.mod_rev),
                    put_value::<ResourceQuota>(encoded),
                )
                .await?
            {
                q.metadata.resource_version = rv_string(rev);
                q.stamp_type_meta();
                return Ok(Some(q));
            }
        }
        Err(ApiError::conflict_modified(qr::<ResourceQuota>(), key))
    }

    /// Reconciles every stored `ResourceQuota` across all namespaces whose
    /// `spec.hard` is non-empty while `status.hard` is empty (e.g. quotas
    /// persisted before an upgrade or restart). Returns the count initialized.
    ///
    /// # Errors
    /// Propagates store, decode, or quota recount errors.
    pub async fn reconcile_uninitialized_quotas(&self) -> ApiResult<usize> {
        if !self.quota_enabled() {
            return Ok(0);
        }
        let (entries, _) = self
            .list_entries(registry::RESOURCEQUOTAS.prefix, None)
            .await
            .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
        let mut count = 0;
        for e in entries {
            let q = decode_stored::<ResourceQuota>(&e)?;
            if !needs_recount(&q) {
                continue;
            }
            let Ok(key) = core::str::from_utf8(&e.key) else {
                continue;
            };
            if self
                .reconcile_quota_by_key(&q.metadata.namespace, key)
                .await?
                .is_some()
            {
                count += 1;
            }
        }
        Ok(count)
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
        self.quota_recount_at(ns, key, q, None).await
    }

    async fn quota_recount_at(
        &self,
        ns: &str,
        key: &str,
        q: &mut ResourceQuota,
        at: Option<Revision>,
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
        let mut snap = at;
        for t in tracked {
            match t {
                TrackedResource::Pods => {
                    let (pods, rev) = Box::pin(self.list_all_at::<Pod>(ns, snap))
                        .await
                        .map_err(|e| ApiError::store(qr::<Pod>(), "", &e))?;
                    snap = Some(rev);
                    for p in pods? {
                        resource_quota::accumulate(
                            q,
                            "",
                            "pods",
                            &AdmissionObject::pod(p),
                            &mut used,
                        )
                        .map_err(ApiError::bad_request)?;
                    }
                }
                TrackedResource::Services => {
                    let (svcs, rev) = Box::pin(self.list_all_at::<Service>(ns, snap))
                        .await
                        .map_err(|e| ApiError::store(qr::<Service>(), "", &e))?;
                    snap = Some(rev);
                    for s in svcs? {
                        resource_quota::accumulate(
                            q,
                            "",
                            "services",
                            &AdmissionObject::service(s),
                            &mut used,
                        )
                        .map_err(ApiError::bad_request)?;
                    }
                }
                TrackedResource::PersistentVolumeClaims => {
                    let (pvcs, rev) = Box::pin(self.list_all_at::<PersistentVolumeClaim>(ns, snap))
                        .await
                        .map_err(|e| ApiError::store(qr::<PersistentVolumeClaim>(), "", &e))?;
                    snap = Some(rev);
                    for p in pvcs? {
                        resource_quota::accumulate(
                            q,
                            "",
                            "persistentvolumeclaims",
                            &AdmissionObject::persistent_volume_claim(p),
                            &mut used,
                        )
                        .map_err(ApiError::bad_request)?;
                    }
                }
                TrackedResource::Count { group, resource } => {
                    let (n, rev) = self.quota_count(ns, key, &group, &resource, snap).await?;
                    if let Some(r) = rev {
                        snap = Some(r);
                    }
                    add_counts(q, &hard, &group, &resource, n, &mut used);
                }
            }
        }
        q.status.used = Some(used);
        Ok(())
    }

    /// Number of stored `(group, resource)` objects of `ns` (built-in or
    /// namespaced custom resource), counting the quota being created under
    /// `key` itself.
    async fn quota_count(
        &self,
        ns: &str,
        key: &str,
        group: &str,
        resource: &str,
        at: Option<Revision>,
    ) -> ApiResult<(u64, Option<Revision>)> {
        if let Some(def) = registry::ALL
            .iter()
            .find(|d| d.group == group && d.resource == resource && d.namespaced)
        {
            let mut keys: BTreeSet<Bytes> = BTreeSet::new();
            let (entries, rev) = self
                .list_entries(&def.collection_prefix(ns), at)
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
            return Ok((u64::try_from(keys.len()).unwrap_or(u64::MAX), Some(rev)));
        }
        // Namespaced custom resource: `/registry/crds/<group>/<plural>/<ns>/`.
        if group.is_empty() || resource.is_empty() {
            return Ok((0, None));
        }
        let base = rk_crd::storage_prefix(group, resource);
        if !rk_crd::owns_prefix(&base, group, resource) {
            return Ok((0, None));
        }
        let prefix = format!("{base}{ns}/");
        let (entries, rev) = self
            .list_entries(&prefix, at)
            .await
            .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
        Ok((u64::try_from(entries.len()).unwrap_or(u64::MAX), Some(rev)))
    }
}

/// Builds the quota `Put` side ops plus the namespace generation fence op.
fn build_quota_ops(
    r: &ChargeReq<'_>,
    quotas: &[(KvEntry, ResourceQuota)],
    charged: Vec<(usize, ResourceList)>,
    gen_expect: ExpectRev,
) -> ApiResult<Vec<BatchOp>> {
    let mut ops = Vec::with_capacity(charged.len() + 1);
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
    let gen_key = Bytes::copy_from_slice(quota_gen_key(r.ns).as_bytes());
    if r.bump_gen {
        ops.push(BatchOp {
            key: gen_key,
            op: WriteOp::Put {
                value: Bytes::from_static(b"1"),
                ttl_secs: None,
                rv_offset: None,
            },
            expect: gen_expect,
        });
    } else {
        ops.push(BatchOp::check(gen_key, gen_expect));
    }
    Ok(ops)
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
