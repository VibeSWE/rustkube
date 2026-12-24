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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use rk_admission::plugins::resource_quota::{
    self, QuotaWrite, ResourceList, TrackedResource, count_usage,
};
use rk_admission::{AdmissionObject, BuiltinPlugin};
use rk_api_core::{PersistentVolumeClaim, Pod, ResourceQuota, Service};
use rk_api_meta::ObjectMeta;
use rk_api_meta::semantic::semantic_eq;
use rk_store_api::{BatchOp, ExpectRev, KvEntry, KvStore, Revision, WriteOp};

use crate::erased::DynApiObj;
use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::{
    ApiPipeline, MAX_RETRIES, UpdateMode, WatchedPrefixCache, decode_stored, encode_stored,
    put_value, qr, rv_string,
};
use crate::registry::{self, ResourceId};

/// Per-namespace quota generation fence key prefix (internal range, never
/// overlaps built-in or CRD prefixes).
const QUOTA_GEN_PREFIX: &str = "/registry/ranges/resourcequotas/";
/// All-namespaces `ResourceQuota` storage prefix.
const QUOTA_ALL_PREFIX: &str = "/registry/resourcequotas/";
/// Number of independent per-namespace quota lock stripes.
const QUOTA_LOCK_STRIPES: usize = 64;

/// Striped per-namespace lock table replacing the single global `quota_lock`
/// so concurrent writes in distinct namespaces do not serialize behind one
/// another, with zero heap allocation per namespace.
pub(crate) struct QuotaLocks {
    stripes: [tokio::sync::Mutex<()>; QUOTA_LOCK_STRIPES],
}

impl QuotaLocks {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            stripes: core::array::from_fn(|_| tokio::sync::Mutex::new(())),
        }
    }

    pub(crate) fn for_namespace(&self, ns: &str) -> &tokio::sync::Mutex<()> {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in ns.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        let idx = usize::try_from(h).unwrap_or(0) & (QUOTA_LOCK_STRIPES - 1);
        let [first, ..] = &self.stripes;
        self.stripes.get(idx).unwrap_or(first)
    }
}

/// Watch-backed index of namespaces that currently have at least one
/// `ResourceQuota` plus the latest `mod_rev` of each namespace's quota
/// generation fence key.
#[derive(Debug, Default)]
pub(crate) struct QuotaNsIndex {
    has_quota: HashSet<String>,
    gen_revs: HashMap<String, Revision>,
}

/// Watch-backed cache of [`QuotaNsIndex`].
pub(crate) struct QuotaPresenceCache<W> {
    inner: WatchedPrefixCache<W, QuotaNsIndex>,
}

impl<W> QuotaPresenceCache<W> {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            inner: WatchedPrefixCache::new(),
        }
    }
}

fn ns_from_quota_key(key: &[u8]) -> Option<&str> {
    let rest = core::str::from_utf8(key)
        .ok()?
        .strip_prefix(QUOTA_ALL_PREFIX)?;
    let (ns, _) = rest.split_once('/')?;
    (!ns.is_empty()).then_some(ns)
}

fn ns_from_gen_key(key: &[u8]) -> Option<&str> {
    let ns = core::str::from_utf8(key)
        .ok()?
        .strip_prefix(QUOTA_GEN_PREFIX)?;
    (!ns.is_empty()).then_some(ns)
}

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
    /// The write replaces or removes a Pod whose compute usage was released
    /// by time alone ([`resource_quota::pod_released_by_deadline`]): its
    /// delta sees nothing to release while `status.used` may still carry
    /// the pre-expiry charge. Once the write committed (and this charge —
    /// with its lock — was released by [`Self::finish`]), the caller runs
    /// [`ApiPipeline::recount_quota_usage`].
    pub(crate) recount_after: bool,
    /// Held until the write committed (or failed).
    _guard: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl core::fmt::Debug for QuotaCharge<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuotaCharge")
            .field("ops", &self.ops.len())
            .field("recount_after", &self.recount_after)
            .finish_non_exhaustive()
    }
}

impl QuotaCharge<'_> {
    /// Releases the charge (and its lock) once the write committed or
    /// failed; returns [`Self::recount_after`].
    pub(crate) fn finish(self) -> bool {
        self.recount_after
    }

    /// Nothing to charge.
    pub(crate) fn none() -> Self {
        Self {
            ops: Vec::new(),
            recount_after: false,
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

/// Whether usage of `def` can change on an update (everything else only
/// charges object counts, which updates never change).
const fn usage_on_update_def(def: &registry::ResourceDef) -> bool {
    matches!(
        def.id,
        ResourceId::Pods | ResourceId::Services | ResourceId::PersistentVolumeClaims
    )
}

/// Whether an update that does not remove the object is checked against
/// `status.hard`. Of the Pod writes (`podEvaluator.Handles`) that is a
/// resize, a change of the terminating scope, and a status update that
/// changes what DRA drivers grant beyond the spec. Any other only records
/// usage, so a Pod that predates a quota can still be labelled.
pub(crate) fn enforce_on_update(
    def: &registry::ResourceDef,
    mode: UpdateMode,
    new: &dyn DynApiObj,
    old: &dyn DynApiObj,
) -> bool {
    if !matches!(def.id, ResourceId::Pods) {
        return true;
    }
    let (Some(new), Some(old)) = (
        new.as_any().downcast_ref::<Pod>(),
        old.as_any().downcast_ref::<Pod>(),
    ) else {
        return false;
    };
    match mode {
        UpdateMode::Main => {
            resource_quota::pod_is_terminating(new) != resource_quota::pod_is_terminating(old)
        }
        UpdateMode::Resize => true,
        UpdateMode::Status => {
            let new = &new.status.extra_node_allocatable_resources;
            !new.is_empty() && !semantic_eq(new, &old.status.extra_node_allocatable_resources)
        }
        _ => false,
    }
}

/// The admission view of `obj` that quota evaluation needs (counted kinds
/// only need their identity).
fn quota_view_erased(
    def: &registry::ResourceDef,
    obj: &dyn crate::erased::DynApiObj,
) -> AdmissionObject {
    if usage_on_update_def(def) {
        obj.to_admission()
    } else {
        AdmissionObject::other(ObjectMeta::default())
    }
}

/// Whether `old` is a Pod whose compute usage was released by its deletion
/// deadline alone ([`resource_quota::pod_released_by_deadline`]).
fn released_by_deadline(old: Option<&AdmissionObject>, now: rk_api_meta::Time) -> bool {
    old.and_then(AdmissionObject::as_pod)
        .is_some_and(|p| resource_quota::pod_released_by_deadline(p, now))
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
    /// removed) of a built-in kind against the quotas of `r.ns`: the
    /// conditional quota `Put`s and generation fence to commit atomically
    /// with the object, or the `403`.
    pub(crate) async fn quota_charge_erased(
        &self,
        def: &'static registry::ResourceDef,
        r: &ChargeReq<'_>,
        new: Option<&dyn crate::erased::DynApiObj>,
        old: Option<&dyn crate::erased::DynApiObj>,
    ) -> ApiResult<QuotaCharge<'_>> {
        if !self.quota_enabled() || r.ns.is_empty() || !def.namespaced {
            return Ok(QuotaCharge::none());
        }
        let update = new.is_some() && old.is_some();
        if update && !usage_on_update_def(def) && !r.bump_gen {
            return Ok(QuotaCharge::none());
        }
        let new_view = new.map(|o| quota_view_erased(def, o));
        let old_view = old.map(|o| quota_view_erased(def, o));
        self.quota_charge_raw(
            r,
            def.group,
            def.resource,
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

    /// Returns the watch-backed [`QuotaNsIndex`], reloading from storage only
    /// when a `ResourceQuota` or quota generation key changed since the last
    /// check. Falls back to `None` if the store refuses prefix subscription.
    async fn quota_presence_index(&self) -> ApiResult<Option<Arc<QuotaNsIndex>>> {
        if let Some(hit) = self.quota_cache.inner.get_if_fresh(&*self.store) {
            return Ok(Some(hit));
        }
        let (quota_entries, rev) = self
            .list_entries(QUOTA_ALL_PREFIX, None)
            .await
            .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
        let (gen_entries, _) = self
            .list_entries(QUOTA_GEN_PREFIX, Some(rev))
            .await
            .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
        let mut idx = QuotaNsIndex::default();
        for e in &quota_entries {
            if let Some(ns) = ns_from_quota_key(&e.key) {
                idx.has_quota.insert(ns.to_owned());
            }
        }
        for e in &gen_entries {
            if let Some(ns) = ns_from_gen_key(&e.key) {
                idx.gen_revs.insert(ns.to_owned(), e.mod_rev);
            }
        }
        let arc = Arc::new(idx);
        let prefixes: [&[u8]; 2] = [QUOTA_ALL_PREFIX.as_bytes(), QUOTA_GEN_PREFIX.as_bytes()];
        if let Ok(cursor) = self.store.subscribe_prefixes(&prefixes, rev) {
            self.quota_cache.inner.set(cursor, Arc::clone(&arc));
        }
        Ok(Some(arc))
    }

    #[allow(clippy::too_many_lines)]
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
            // Effective usage (spec plus `status` allocated / actuated
            // resources, at `early`): a `/status` write changing allocations
            // is charged like a spec change. This shortcut never charges
            // anything, so a clock sampled before any quota read is safe
            // here (deadline expiry only ever releases usage: a later clock
            // cannot turn "unchanged" into a release that is owed).
            let early = self.now();
            let new_u = new
                .map(|o| resource_quota::object_usage(group, resource, o, early))
                .transpose()
                .map_err(ApiError::bad_request)?;
            let old_u = old
                .map(|o| resource_quota::object_usage(group, resource, o, early))
                .transpose()
                .map_err(ApiError::bad_request)?;
            let same_scopes = match (new, old) {
                (Some(n), Some(o)) => resource_quota::same_quota_scopes(n, o),
                _ => true,
            };
            if new_u == old_u && same_scopes {
                let mut none = QuotaCharge::none();
                none.recount_after = !r.dry_run && released_by_deadline(old, early);
                return Ok(none);
            }
        }
        // Fast path: check watch-backed quota presence cache without scanning
        // storage. When `r.ns` has 0 active quotas (the common case), skip the
        // per-namespace lock and return only the linearizable generation-key
        // fence so a concurrent `ResourceQuota` install still conflicts & retries.
        if !r.bump_gen {
            if let Some(idx) = self.quota_presence_index().await? {
                if !idx.has_quota.contains(r.ns) {
                    if r.dry_run {
                        return Ok(QuotaCharge::none());
                    }
                    let gen_expect = idx
                        .gen_revs
                        .get(r.ns)
                        .copied()
                        .map_or(ExpectRev::Absent, ExpectRev::Exact);
                    return Ok(QuotaCharge {
                        ops: vec![BatchOp::check(
                            Bytes::copy_from_slice(quota_gen_key(r.ns).as_bytes()),
                            gen_expect,
                        )],
                        recount_after: false,
                        _guard: None,
                    });
                }
            }
        }
        // Read the namespace's quotas BEFORE acquiring the per-namespace lock
        // stripe (so an awaited storage list never holds the lock across a
        // concurrent recount). Once the lock is acquired, reuse the fetched
        // snapshot with zero second scan whenever no concurrent write advanced
        // the store revision.
        let read_rev_before = self.store.current_revision();
        let (mut quotas, mut gen_expect, mut objs) =
            Box::pin(self.prepare_quotas_for_charge(r)).await?;
        let read_rev_after = self.store.current_revision();
        if quotas.is_empty() && !r.bump_gen {
            if r.dry_run {
                return Ok(QuotaCharge::none());
            }
            return Ok(QuotaCharge {
                ops: vec![BatchOp::check(
                    Bytes::copy_from_slice(quota_gen_key(r.ns).as_bytes()),
                    gen_expect,
                )],
                recount_after: false,
                _guard: None,
            });
        }
        let guard = self.quota_locks.for_namespace(r.ns).lock().await;
        if self.store.current_revision() != read_rev_after || read_rev_after != read_rev_before {
            (quotas, gen_expect, objs) = Box::pin(self.prepare_quotas_for_charge(r)).await?;
            if quotas.is_empty() && !r.bump_gen {
                drop(guard);
                if r.dry_run {
                    return Ok(QuotaCharge::none());
                }
                return Ok(QuotaCharge {
                    ops: vec![BatchOp::check(
                        Bytes::copy_from_slice(quota_gen_key(r.ns).as_bytes()),
                        gen_expect,
                    )],
                    recount_after: false,
                    _guard: None,
                });
            }
        }
        // Astra R4 P1 (Rule 3): the charge is evaluated at a clock sampled
        // only AFTER the fenced quota state was read. Every recount
        // reflected in that state (a deadline-expired terminating Pod
        // dropped from `status.used`) committed before the read, at a clock
        // no later than this one — so a Pod the recount already released is
        // released here too, and its release is never subtracted a second
        // time. A clock sampled before the read (e.g. while this write
        // waited for `quota_lock` behind that recount) would still see the
        // Pod charged and double-decrement `status.used`, and would also
        // suppress the follow-up recount ([`QuotaCharge::recount_after`]).
        // The commit is fenced on the `mod_revision`s read here, so a
        // recount committing after this read fails the batch and the write
        // re-evaluates.
        let mut w = QuotaWrite {
            group,
            resource,
            name: r.name,
            new,
            old,
            enforce: r.enforce,
            now: self.now(),
        };
        let charged = match resource_quota::charge(&objs, &w) {
            Ok(charged) => charged,
            Err(e) if r.enforce && e.to_status().code == 403 => {
                // Upstream's quota controller replenishes usage released by
                // time alone (Pods stuck terminating past their deletion
                // grace deadline, `QuotaV1Pod`): recount once at `now`
                // before rejecting. The recounted usage commits fenced on
                // each quota's `mod_revision`, which every covered write
                // moves, so it can never drop a concurrent charge.
                let Some(fresh) = Box::pin(self.replenished_quotas(r.ns, &quotas, &objs)).await?
                else {
                    return Err(rejected(&e));
                };
                // Same rule as above: evaluate at a clock no earlier than
                // the replenishing recount's, so a Pod it released is never
                // released twice.
                w.now = self.now();
                resource_quota::charge(&fresh, &w).map_err(|e| rejected(&e))?
            }
            Err(e) => return Err(rejected(&e)),
        };
        if r.dry_run {
            return Ok(QuotaCharge::none());
        }
        let ops = build_quota_ops(r, &quotas, charged, gen_expect)?;
        Ok(QuotaCharge {
            ops,
            recount_after: released_by_deadline(old, w.now),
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

    /// The initialized quotas `objs` (stored as `quotas`) recounted at the
    /// latest revision and the pipeline clock, or `None` when no recount
    /// changes any `status.used`.
    async fn replenished_quotas(
        &self,
        ns: &str,
        quotas: &[(KvEntry, ResourceQuota)],
        objs: &[ResourceQuota],
    ) -> ApiResult<Option<Vec<ResourceQuota>>> {
        let mut out = Vec::with_capacity(objs.len());
        let mut changed = false;
        for ((entry, _), q) in quotas.iter().zip(objs) {
            let mut fresh = q.clone();
            let initialized = q.status.hard.as_ref().is_some_and(|h| !h.is_empty());
            if let (true, Ok(key)) = (initialized, core::str::from_utf8(&entry.key)) {
                Box::pin(self.quota_recount_at(ns, key, &mut fresh, None)).await?;
                fresh.status.hard.clone_from(&q.status.hard);
                changed |= fresh.status.used != q.status.used;
            }
            out.push(fresh);
        }
        Ok(changed.then_some(out))
    }

    /// Authoritative recount of every initialized quota of `ns` after a
    /// committed write flagged [`QuotaCharge::recount_after`] (a Pod whose
    /// compute usage was released by its deletion deadline alone was
    /// rewritten or removed): `status.used` is set to the usage of the live
    /// objects at the pipeline clock, so `kubectl describe quota` never keeps
    /// reporting the expired Pod — without waiting for a `403`.
    ///
    /// Best effort and fail-safe: the write it follows already committed, and
    /// the stored usage it replaces can only be *higher* than the recount
    /// (deadline expiry only ever releases usage), so a failed recount leaves
    /// an over- (never under-) count that the next recount repairs. Each
    /// recounted quota commits fenced on the `mod_revision` read *before*
    /// the objects were listed (every charging write moves it), so it can
    /// never drop a concurrent charge; a lost race re-reads and recounts.
    ///
    /// No-op unless `needed` (the [`QuotaCharge::finish`] flag).
    ///
    /// The recount is owed by the committed write
    /// ([`crate::request_deadline::owed`]): a request past its deadline
    /// still runs it, and its quota writes start after the deadline.
    pub(crate) async fn recount_quota_usage(&self, ns: &str, needed: bool) {
        if !needed || !self.quota_enabled() || ns.is_empty() {
            return;
        }
        crate::request_deadline::owed(async {
            let _guard = self.quota_locks.for_namespace(ns).lock().await;
            for _ in 0..MAX_RETRIES {
                match Box::pin(self.recount_quota_usage_once(ns)).await {
                    Ok(false) => {}
                    // Done, or failed safe (usage stays over-counted, see above).
                    Ok(true) | Err(_) => return,
                }
            }
        })
        .await;
    }

    /// One fenced recount pass; `Ok(false)` when a quota moved concurrently.
    async fn recount_quota_usage_once(&self, ns: &str) -> ApiResult<bool> {
        let (quotas, _) = self.quota_entries_and_gen(ns).await?;
        if quotas.is_empty() {
            return Ok(true);
        }
        let objs: Vec<ResourceQuota> = quotas.iter().map(|(_, q)| q.clone()).collect();
        let Some(fresh) = Box::pin(self.replenished_quotas(ns, &quotas, &objs)).await? else {
            return Ok(true);
        };
        let mut done = true;
        for ((entry, stored), mut q) in quotas.iter().zip(fresh) {
            if q.status.used == stored.status.used {
                continue;
            }
            let Ok(key) = core::str::from_utf8(&entry.key) else {
                continue;
            };
            let encoded = encode_stored(&mut q)?;
            let name = q.metadata.name.clone();
            let wrote = self
                .write::<ResourceQuota>(
                    &name,
                    key,
                    ExpectRev::Exact(entry.mod_rev),
                    put_value::<ResourceQuota>(encoded),
                )
                .await?;
            done &= wrote.is_some();
        }
        Ok(done)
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
        let _guard = self.quota_locks.for_namespace(ns).lock().await;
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
        let now = self.now();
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
                            now,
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
                            now,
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
                            now,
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
    ///
    /// Objects are deduplicated by their logical identity (the name below
    /// the collection prefix), so a primary and a pre-upgrade legacy copy of
    /// one Event (`/registry/events/` and `/registry/events.k8s.io/events/`)
    /// count once, exactly like the live create / delete charges.
    async fn quota_count(
        &self,
        ns: &str,
        key: &str,
        group: &str,
        resource: &str,
        at: Option<Revision>,
    ) -> ApiResult<(u64, Option<Revision>)> {
        if let Some(def) = registry::served_namespaced_def(group, resource) {
            let mut keys: BTreeSet<Bytes> = BTreeSet::new();
            let primary = def.collection_prefix(ns);
            let (entries, rev) = self
                .list_entries(&primary, at)
                .await
                .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
            keys.extend(entries.iter().map(|e| logical_name(&e.key, &primary)));
            if let Some(legacy) = def.legacy_collection_prefix(ns) {
                let (entries, _) = self
                    .list_entries(&legacy, Some(rev))
                    .await
                    .map_err(|e| ApiError::store(qr::<ResourceQuota>(), "", &e))?;
                keys.extend(entries.iter().map(|e| logical_name(&e.key, &legacy)));
            }
            if def.id == ResourceId::ResourceQuotas {
                keys.insert(logical_name(key.as_bytes(), &primary));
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

/// The logical identity of a stored object under `prefix` (its name, or the
/// whole key when outside `prefix`).
fn logical_name(key: &[u8], prefix: &str) -> Bytes {
    Bytes::copy_from_slice(key.strip_prefix(prefix.as_bytes()).unwrap_or(key))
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
