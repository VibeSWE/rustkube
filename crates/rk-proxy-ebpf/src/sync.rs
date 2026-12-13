//! [`EbpfMapSync`]: budgeted, ordered `ProxyState -> BPF maps` diff engine.
//!
//! ## Update ordering (no transient drop AND safe at 100% map capacity)
//!
//! A sync converges the kernel maps from the mirrored current image to the
//! desired image while preserving the datapath invariant after **every single**
//! map operation (checked op-by-op by [`crate::InMemoryBpfMaps::with_audit`]):
//! each visible master entry (`backend_slot = 0`, `count = n`) has `service_id >= 1`,
//! slots `1..=n` with matching `service_id`, and every slot names an existing
//! `BackendKey { service_id, backend_id }` in `rk_backend`.
//!
//! 1. **Retire removed frontends first (P1-13):** delete removed masters (or
//!    masters whose `service_id` changed), their now-unreachable slots, and
//!    any obsolete backends no remaining master references — freeing capacity
//!    **before** inserting replacements so a valid replacement at 100% map
//!    capacity succeeds without `E2BIG` or detaching hybrid mode. If surviving
//!    frontends still hold obsolete entries that prevent inserting their own
//!    replacements at 100% capacity, only those retiring surviving frontends
//!    are temporarily retired to nftables to guarantee headroom.
//! 2. **Prepare** (invisible to programs): delete obsolete `rk_netns`
//!    entries and write explicit host denies, upsert new/changed backends,
//!    then slot entries.
//! 3. **Publish**: upsert master entries (the new `count` switches over
//!    atomically per frontend).
//! 4. **Final retire & prune (P1-12):** delete any remaining unreachable slots,
//!    delete remaining obsolete `BackendKey { service_id, backend_id }`
//!    entries **before** pruning `rk_affinity` (so any concurrent connect
//!    immediately misses `rk_backend` and never refreshes a removed backend),
//!    then prune stale `rk_affinity` entries.
//! 5. **Enable** (R2 P1-1): `rk_netns` allows are written last, so after
//!    [`EbpfMapSync::suspend_forward`] (which empties `rk_netns`) forward
//!    rewrites resume only once the new image fully converged.
//! 6. **Reconcile** (first sync and after any failed operation): the mirror
//!    is reloaded from the kernel maps first, adopting live `service_id` /
//!    `backend_id` assignments and pruning leftovers.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rk_proxy_model::{ProxyState, ServicePortId};

use crate::abi::{
    AffinityKey, AffinityVal, BackendKey, BackendVal, BpfPod, MapKind, NetnsKey, NetnsVal,
    SvcKeyV4, SvcKeyV6, SvcVal,
};
use crate::backend::BpfMapBackend;
use crate::desired::{EbpfConfig, FrontendKey, NetnsScope, SkipCounts, compile_frontends};
use crate::error::EbpfError;

/// Family-tagged `rk_svc_v{4,6}` key.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SvcKey {
    /// `rk_svc_v4`.
    V4(SvcKeyV4),
    /// `rk_svc_v6`.
    V6(SvcKeyV6),
}

impl SvcKey {
    /// Key of `frontend` at `slot` (`0` = master).
    #[must_use]
    pub fn of(frontend: &FrontendKey, slot: u16) -> Self {
        let dport = frontend.port.to_be_bytes();
        match frontend.ip {
            IpAddr::V4(v4) => Self::V4(SvcKeyV4 {
                address: v4.octets(),
                dport,
                proto: frontend.proto,
                pad0: 0,
                backend_slot: slot,
                pad1: 0,
            }),
            IpAddr::V6(v6) => Self::V6(SvcKeyV6 {
                address: v6.octets(),
                dport,
                proto: frontend.proto,
                pad0: 0,
                backend_slot: slot,
                pad1: 0,
            }),
        }
    }

    /// Target map.
    #[must_use]
    pub const fn map(&self) -> MapKind {
        match self {
            Self::V4(_) => MapKind::SvcV4,
            Self::V6(_) => MapKind::SvcV6,
        }
    }

    /// Backend slot (`0` = master).
    #[must_use]
    pub const fn slot(&self) -> u16 {
        match self {
            Self::V4(k) => k.backend_slot,
            Self::V6(k) => k.backend_slot,
        }
    }

    /// Frontend identity.
    #[must_use]
    pub fn frontend(&self) -> FrontendKey {
        match self {
            Self::V4(k) => FrontendKey {
                ip: IpAddr::from(k.address),
                port: u16::from_be_bytes(k.dport),
                proto: k.proto,
            },
            Self::V6(k) => FrontendKey {
                ip: IpAddr::from(k.address),
                port: u16::from_be_bytes(k.dport),
                proto: k.proto,
            },
        }
    }

    fn encode_stack(&self) -> ([u8; 24], usize) {
        match self {
            Self::V4(k) => {
                let mut buf = [0u8; 24];
                if let Some(dst) = buf.get_mut(..12) {
                    dst.copy_from_slice(&k.encode());
                }
                (buf, 12)
            }
            Self::V6(k) => (k.encode(), 24),
        }
    }

    fn decode(map: MapKind, bytes: &[u8]) -> Option<Self> {
        match map {
            MapKind::SvcV4 => SvcKeyV4::decode(bytes).map(Self::V4),
            MapKind::SvcV6 => SvcKeyV6::decode(bytes).map(Self::V6),
            _ => None,
        }
    }
}

/// Logical content of the userspace-owned maps.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MapImage {
    /// `rk_svc_v4` + `rk_svc_v6`.
    pub svc: BTreeMap<SvcKey, SvcVal>,
    /// `rk_backend`.
    pub backends: BTreeMap<BackendKey, BackendVal>,
    /// `rk_netns`.
    pub netns: BTreeMap<NetnsKey, NetnsVal>,
}

impl MapImage {
    /// Backend set each frontend load-balances to (slot order dropped).
    ///
    /// Only slots `1..=count` of each master count: exactly what the
    /// programs can select.
    #[must_use]
    pub fn frontend_backends(&self) -> BTreeMap<FrontendKey, BTreeSet<BackendVal>> {
        let mut out: BTreeMap<FrontendKey, BTreeSet<BackendVal>> = BTreeMap::new();
        for (k, master) in &self.svc {
            if k.slot() != 0 {
                continue;
            }
            let fe = k.frontend();
            let set = out.entry(fe).or_default();
            for slot in 1..=master.count {
                let backend = self.svc.get(&SvcKey::of(&fe, slot)).and_then(|v| {
                    self.backends.get(&BackendKey {
                        service_id: master.service_id,
                        backend_id: v.backend_id,
                    })
                });
                if let Some(b) = backend {
                    set.insert(*b);
                }
            }
        }
        out
    }

    /// Set of `BackendKey`s referenced by any currently visible master slot `1..=count`.
    fn referenced_backends(&self) -> BTreeSet<BackendKey> {
        let mut refs = BTreeSet::new();
        for (k, master) in &self.svc {
            if k.slot() != 0 {
                continue;
            }
            let fe = k.frontend();
            for slot in 1..=master.count {
                if let Some(sv) = self.svc.get(&SvcKey::of(&fe, slot)) {
                    refs.insert(BackendKey {
                        service_id: master.service_id,
                        backend_id: sv.backend_id,
                    });
                }
            }
        }
        refs
    }
}

/// Outcome of one [`EbpfMapSync::sync`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncReport {
    /// Frontends programmed.
    pub frontends: usize,
    /// Distinct `(service_id, backend)` entries programmed.
    pub backends: usize,
    /// Map updates issued.
    pub updates: usize,
    /// Map deletes issued (including pruning).
    pub deletes: usize,
    /// Frontends left to nftables because the map budget is exhausted.
    pub skipped_budget: usize,
    /// Frontends left to nftables by design (see [`SkipCounts`]).
    pub skipped: SkipCounts,
    /// Program-written `rk_affinity` entries pruned.
    pub pruned_affinity: usize,
    /// `true` when the mirror was reloaded from the kernel first.
    pub reconciled: bool,
}

/// Budget-admitted target image plus per-frontend metadata.
struct Plan {
    image: MapImage,
    layouts: BTreeMap<FrontendKey, Vec<u32>>,
    frontends: usize,
}

/// Ordered, budgeted socket-LB map synchroniser over a [`BpfMapBackend`].
#[derive(Debug)]
pub struct EbpfMapSync<B> {
    backend: B,
    cfg: EbpfConfig,
    /// What the kernel holds (updated only by successful operations).
    mirror: MapImage,
    /// Per-frontend slot layout of the last plan (stable slot placement).
    layouts: BTreeMap<FrontendKey, Vec<u32>>,
    /// Stable Service-port id per `ServicePortId`.
    service_ids: BTreeMap<ServicePortId, u32>,
    /// Adopted `FrontendKey -> service_id` from kernel reload (zero-churn restart).
    adopted_frontend_service_ids: BTreeMap<FrontendKey, u32>,
    next_service_id: u32,
    /// Stable backend id per `(service_id, BackendVal)`.
    backend_ids: BTreeMap<(u32, BackendVal), u32>,
    next_backend_id: u32,
    needs_reconcile: bool,
}

const fn cap(map: MapKind) -> usize {
    map.spec().max_entries as usize
}

impl<B: BpfMapBackend> EbpfMapSync<B> {
    /// Creates a synchroniser; the first [`Self::sync`] reconciles against
    /// whatever the maps already hold.
    #[must_use]
    pub fn new(backend: B, cfg: EbpfConfig) -> Self {
        Self {
            backend,
            cfg,
            mirror: MapImage::default(),
            layouts: BTreeMap::new(),
            service_ids: BTreeMap::new(),
            adopted_frontend_service_ids: BTreeMap::new(),
            next_service_id: 1,
            backend_ids: BTreeMap::new(),
            next_backend_id: 1,
            needs_reconcile: true,
        }
    }

    /// Borrows the map backend.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrows the map backend.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Consumes the synchroniser, returning the backend.
    #[must_use]
    pub fn into_backend(self) -> B {
        self.backend
    }

    /// The mirrored kernel image.
    #[must_use]
    pub fn mirror(&self) -> &MapImage {
        &self.mirror
    }

    /// Configuration.
    #[must_use]
    pub fn config(&self) -> &EbpfConfig {
        &self.cfg
    }

    /// `true` when the next sync reloads the mirror from the kernel.
    #[must_use]
    pub fn needs_reconcile(&self) -> bool {
        self.needs_reconcile
    }

    /// Converges the BPF maps to `state`.
    ///
    /// # Errors
    /// The first failed map operation. The mirror still reflects every
    /// operation that succeeded, and the next sync reconciles from the
    /// kernel first.
    pub fn sync(&mut self, state: &ProxyState) -> Result<SyncReport, EbpfError> {
        let mut report = SyncReport::default();
        if self.needs_reconcile {
            self.reload_mirror(&mut report)?;
            report.reconciled = true;
        }
        let (frontends, skipped) = compile_frontends(state, &self.cfg);
        report.skipped = skipped;
        let plan = self.plan(&frontends, &mut report);
        match self.apply(&plan, &mut report) {
            Ok(()) => {
                self.layouts = plan.layouts;
                self.needs_reconcile = false;
                report.frontends = plan.frontends;
                report.backends = self.mirror.backends.len();
                Ok(report)
            }
            Err(e) => {
                self.needs_reconcile = true;
                Err(e)
            }
        }
    }

    /// Populates `rk_netns` from `NetnsScope` (fail-closed when empty/unresolved).
    fn populate_netns(&self, image: &mut MapImage) {
        match &self.cfg.netns_scope {
            NetnsScope::Allowed(cookies) => {
                for &cookie in cookies {
                    if cookie == 0 {
                        continue;
                    }
                    if image.netns.len() >= cap(MapKind::Netns) {
                        break;
                    }
                    image
                        .netns
                        .insert(NetnsKey { cookie }, NetnsVal { allowed: 1 });
                }
            }
            NetnsScope::AllInCgroup => {
                image
                    .netns
                    .insert(NetnsKey { cookie: 0 }, NetnsVal { allowed: 1 });
            }
            // R2 P1-5: explicit host-netns denies plus the wildcard allow;
            // fail-closed (nothing programmed) while the host set is unresolved
            // or does not fit next to the wildcard.
            NetnsScope::PodNetns { host_netns_cookies } => {
                let hosts: BTreeSet<u64> = host_netns_cookies
                    .iter()
                    .copied()
                    .filter(|&c| c != 0)
                    .collect();
                if hosts.is_empty() || hosts.len() >= cap(MapKind::Netns) {
                    return;
                }
                for cookie in hosts {
                    image
                        .netns
                        .insert(NetnsKey { cookie }, NetnsVal { allowed: 0 });
                }
                image
                    .netns
                    .insert(NetnsKey { cookie: 0 }, NetnsVal { allowed: 1 });
            }
            NetnsScope::CurrentNetns => {}
        }
    }

    /// Disables every forward (`connect{4,6}`) rewrite without touching
    /// reverse (`getpeername{4,6}`) translation (R2 P1-1 / P1-4).
    ///
    /// Deletes every `rk_netns` entry first (the kill switch: from this point
    /// no socket is rewritten), then every master entry, so a later resume
    /// never re-exposes a stale frontend even for one instruction. The
    /// `rk_sk_revnat` socket storage and the attached `getpeername{4,6}`
    /// programs are untouched, so established sockets keep their Service
    /// `peer_addr()`. The next [`Self::sync`] reconciles from the kernel and
    /// re-publishes `rk_netns` allows only after every frontend converged.
    ///
    /// # Errors
    /// The first failed map operation (the caller must then detach the
    /// forward programs).
    pub fn suspend_forward(&mut self) -> Result<SyncReport, EbpfError> {
        let mut r = SyncReport::default();
        self.needs_reconcile = true;
        let mut netns: BTreeSet<Vec<u8>> = self.backend.keys(MapKind::Netns)?.into_iter().collect();
        netns.extend(self.mirror.netns.keys().map(|k| k.encode().to_vec()));
        for key in netns {
            self.backend.delete(MapKind::Netns, &key)?;
            r.deletes += 1;
        }
        self.mirror.netns.clear();
        for map in [MapKind::SvcV4, MapKind::SvcV6] {
            for key in self.backend.keys(map)? {
                if SvcKey::decode(map, &key).is_some_and(|k| k.slot() != 0) {
                    continue;
                }
                self.backend.delete(map, &key)?;
                r.deletes += 1;
                if let Some(k) = SvcKey::decode(map, &key) {
                    self.mirror.svc.remove(&k);
                }
            }
        }
        Ok(r)
    }

    /// R3 P1-1: withdraws, **before** nftables starts applying `target`,
    /// every published frontend whose forward rewrite `target` would retire
    /// or change, so no new connection is rewritten to a backend that a
    /// partially committed (multi-batch) nftables apply already retired.
    ///
    /// A frontend is withdrawn (its master entry deleted: the programs then
    /// miss and fall through to nftables) when `target` no longer admits it,
    /// selects a backend set that does not contain every currently visible
    /// backend, or changes its flags, affinity timeout or owning Service
    /// port. Frontends whose visible backends all survive keep serving. The
    /// next [`Self::sync`] (after a clean commit) re-publishes them. When the
    /// mirror is uncertain ([`Self::needs_reconcile`]) every forward rewrite
    /// is suspended instead ([`Self::suspend_forward`]).
    ///
    /// Returns the number of frontends withdrawn.
    ///
    /// # Errors
    /// The first failed map operation (the caller must then suspend or
    /// detach the forward programs).
    pub fn quiesce_retiring(&mut self, target: &ProxyState) -> Result<usize, EbpfError> {
        if self.needs_reconcile {
            let r = self.suspend_forward()?;
            return Ok(r.deletes);
        }
        let (frontends, _) = compile_frontends(target, &self.cfg);
        let wanted: BTreeMap<FrontendKey, &crate::desired::FrontendSpec> =
            frontends.iter().map(|f| (f.key, f)).collect();
        let visible = self.mirror.frontend_backends();
        let affected: Vec<SvcKey> = self
            .mirror
            .svc
            .iter()
            .filter(|(k, _)| k.slot() == 0)
            .filter(|(k, master)| {
                let fe = k.frontend();
                let Some(spec) = wanted.get(&fe) else {
                    return true;
                };
                let backends_survive = visible
                    .get(&fe)
                    .is_none_or(|old| old.iter().all(|b| spec.backends.binary_search(b).is_ok()));
                let same_service = self.service_ids.get(&spec.service) == Some(&master.service_id);
                !backends_survive
                    || !same_service
                    || spec.flags != master.flags
                    || spec.affinity_timeout_s != master.affinity_timeout_s
            })
            .map(|(k, _)| *k)
            .collect();
        let mut r = SyncReport::default();
        for k in &affected {
            self.del_svc(*k, &mut r)?;
        }
        Ok(affected.len())
    }

    /// Admits frontends under the map budget and allocates stable service/backend ids.
    #[allow(clippy::too_many_lines)] // budget admission + stable id retention belong together.
    fn plan(
        &mut self,
        frontends: &[crate::desired::FrontendSpec],
        report: &mut SyncReport,
    ) -> Plan {
        let mut image = MapImage::default();
        let mut layouts = BTreeMap::new();
        let mut planned_services: BTreeMap<ServicePortId, u32> = BTreeMap::new();
        let mut claimed_service_ids: BTreeSet<u32> = BTreeSet::new();
        let (mut svc_v4, mut svc_v6) = (0usize, 0usize);
        let mut admitted_frontends = 0usize;

        self.populate_netns(&mut image);

        for fe in frontends {
            let entries = fe.backends.len() + 1;
            let (used, limit) = match fe.key.ip {
                IpAddr::V4(_) => (&mut svc_v4, cap(MapKind::SvcV4)),
                IpAddr::V6(_) => (&mut svc_v6, cap(MapKind::SvcV6)),
            };
            let existing_sid = planned_services
                .get(&fe.service)
                .copied()
                .or_else(|| self.service_ids.get(&fe.service).copied());
            let new_backends = match existing_sid {
                Some(sid) => fe
                    .backends
                    .iter()
                    .filter(|b| {
                        self.backend_ids.get(&(sid, **b)).is_none_or(|id| {
                            !image.backends.contains_key(&BackendKey {
                                service_id: sid,
                                backend_id: *id,
                            })
                        })
                    })
                    .count(),
                None => fe.backends.len(),
            };
            let Ok(count) = u16::try_from(fe.backends.len()) else {
                report.skipped_budget += 1;
                continue;
            };
            if *used + entries > limit
                || image.backends.len() + new_backends > cap(MapKind::Backend)
            {
                report.skipped_budget += 1;
                continue;
            }
            *used += entries;
            admitted_frontends += 1;

            let sid = if let Some(&sid) = planned_services.get(&fe.service) {
                sid
            } else {
                let sid = self.alloc_service_id(&fe.service, &fe.key, &claimed_service_ids);
                planned_services.insert(fe.service.clone(), sid);
                claimed_service_ids.insert(sid);
                sid
            };

            let ids: Vec<u32> = fe
                .backends
                .iter()
                .map(|b| self.backend_id(sid, *b))
                .collect();
            for (b, id) in fe.backends.iter().zip(&ids) {
                image.backends.insert(
                    BackendKey {
                        service_id: sid,
                        backend_id: *id,
                    },
                    *b,
                );
            }
            let layout = place(self.layouts.get(&fe.key).map(Vec::as_slice), &ids);
            let master = SvcVal {
                backend_id: 0,
                count,
                flags: fe.flags,
                service_id: sid,
                affinity_timeout_s: fe.affinity_timeout_s,
            };
            image.svc.insert(SvcKey::of(&fe.key, 0), master);
            for (slot, id) in (1u16..).zip(&layout) {
                image.svc.insert(
                    SvcKey::of(&fe.key, slot),
                    SvcVal {
                        backend_id: *id,
                        ..master
                    },
                );
            }
            layouts.insert(fe.key, layout);
        }

        // Release allocations the plan no longer uses (ids still held by the
        // kernel stay reserved through `alloc_*`'s mirror check).
        self.service_ids
            .retain(|svc, _| planned_services.contains_key(svc));
        self.backend_ids.retain(|(sid, _), id| {
            image.backends.contains_key(&BackendKey {
                service_id: *sid,
                backend_id: *id,
            })
        });
        self.adopted_frontend_service_ids.clear();
        Plan {
            image,
            layouts,
            frontends: admitted_frontends,
        }
    }

    fn alloc_service_id(
        &mut self,
        svc: &ServicePortId,
        fe: &FrontendKey,
        claimed: &BTreeSet<u32>,
    ) -> u32 {
        if let Some(&id) = self.service_ids.get(svc) {
            return id;
        }
        if let Some(adopted) = self
            .adopted_frontend_service_ids
            .get(fe)
            .copied()
            .filter(|&a| {
                a != 0 && !claimed.contains(&a) && !self.service_ids.values().any(|&v| v == a)
            })
        {
            self.service_ids.insert(svc.clone(), adopted);
            return adopted;
        }
        let in_use: BTreeSet<u32> = self
            .service_ids
            .values()
            .copied()
            .chain(claimed.iter().copied())
            .collect();
        let mirror_sids: BTreeSet<u32> = self
            .mirror
            .svc
            .values()
            .map(|v| v.service_id)
            .chain(self.mirror.backends.keys().map(|k| k.service_id))
            .collect();
        let mut id = self.next_service_id.max(1);
        loop {
            if !in_use.contains(&id) && !mirror_sids.contains(&id) {
                break;
            }
            id = id.checked_add(1).unwrap_or(1);
        }
        self.next_service_id = id.checked_add(1).unwrap_or(1);
        self.service_ids.insert(svc.clone(), id);
        id
    }

    fn backend_id(&mut self, service_id: u32, b: BackendVal) -> u32 {
        if let Some(id) = self.backend_ids.get(&(service_id, b)) {
            return *id;
        }
        let in_use: BTreeSet<u32> = self
            .backend_ids
            .iter()
            .filter(|((sid, _), _)| *sid == service_id)
            .map(|(_, &id)| id)
            .collect();
        let mut id = self.next_backend_id.max(1);
        loop {
            let held = in_use.contains(&id)
                || self
                    .mirror
                    .backends
                    .get(&BackendKey {
                        service_id,
                        backend_id: id,
                    })
                    .is_some_and(|v| *v != b);
            if !held {
                break;
            }
            id = id.checked_add(1).unwrap_or(1);
        }
        self.next_backend_id = id.checked_add(1).unwrap_or(1);
        self.backend_ids.insert((service_id, b), id);
        id
    }

    /// Reloads the mirror (and the id allocators) from the kernel maps,
    /// deleting entries that do not even decode.
    fn reload_mirror(&mut self, report: &mut SyncReport) -> Result<(), EbpfError> {
        let mut image = MapImage::default();
        for map in [MapKind::SvcV4, MapKind::SvcV6] {
            for key in self.backend.keys(map)? {
                let mut val = [0u8; 16];
                if !self.backend.lookup(map, &key, &mut val)? {
                    continue;
                }
                match (SvcKey::decode(map, &key), SvcVal::decode(&val)) {
                    (Some(k), Some(v)) => {
                        image.svc.insert(k, v);
                    }
                    _ => {
                        self.backend.delete(map, &key)?;
                        report.deletes += 1;
                    }
                }
            }
        }
        for key in self.backend.keys(MapKind::Backend)? {
            let mut val = [0u8; 20];
            if !self.backend.lookup(MapKind::Backend, &key, &mut val)? {
                continue;
            }
            match (BackendKey::decode(&key), BackendVal::decode(&val)) {
                (Some(k), Some(v)) => {
                    image.backends.insert(k, v);
                }
                _ => {
                    self.backend.delete(MapKind::Backend, &key)?;
                    report.deletes += 1;
                }
            }
        }
        for key in self.backend.keys(MapKind::Netns)? {
            let mut val = [0u8; 4];
            if !self.backend.lookup(MapKind::Netns, &key, &mut val)? {
                continue;
            }
            match (NetnsKey::decode(&key), NetnsVal::decode(&val)) {
                (Some(k), Some(v)) => {
                    image.netns.insert(k, v);
                }
                _ => {
                    self.backend.delete(MapKind::Netns, &key)?;
                    report.deletes += 1;
                }
            }
        }

        // Adopt ids the kernel already uses (minimal churn on restart).
        self.backend_ids.clear();
        for (k, v) in &image.backends {
            self.backend_ids
                .entry((k.service_id, *v))
                .or_insert(k.backend_id);
        }
        self.service_ids.clear();
        self.adopted_frontend_service_ids.clear();
        self.layouts.clear();
        let mut slots: BTreeMap<FrontendKey, BTreeMap<u16, u32>> = BTreeMap::new();
        for (k, v) in &image.svc {
            let fe = k.frontend();
            if k.slot() == 0 && v.service_id != 0 {
                self.adopted_frontend_service_ids
                    .entry(fe)
                    .or_insert(v.service_id);
            } else if k.slot() != 0 {
                slots.entry(fe).or_default().insert(k.slot(), v.backend_id);
            }
        }
        for (fe, s) in slots {
            self.layouts.insert(fe, s.into_values().collect());
        }
        self.mirror = image;
        Ok(())
    }

    fn put_svc(&mut self, k: SvcKey, v: SvcVal, r: &mut SyncReport) -> Result<(), EbpfError> {
        let (buf, len) = k.encode_stack();
        let key_bytes = buf.get(..len).unwrap_or(&[]);
        self.backend.update(k.map(), key_bytes, &v.encode())?;
        self.mirror.svc.insert(k, v);
        r.updates += 1;
        Ok(())
    }

    fn del_svc(&mut self, k: SvcKey, r: &mut SyncReport) -> Result<(), EbpfError> {
        let (buf, len) = k.encode_stack();
        let key_bytes = buf.get(..len).unwrap_or(&[]);
        self.backend.delete(k.map(), key_bytes)?;
        self.mirror.svc.remove(&k);
        r.deletes += 1;
        Ok(())
    }

    fn del_unreferenced_obsolete_backends(
        &mut self,
        want: &MapImage,
        r: &mut SyncReport,
    ) -> Result<(), EbpfError> {
        let live_refs = self.mirror.referenced_backends();
        let stale: Vec<BackendKey> = self
            .mirror
            .backends
            .keys()
            .filter(|k| !want.backends.contains_key(k) && !live_refs.contains(k))
            .copied()
            .collect();
        for k in stale {
            self.backend.delete(MapKind::Backend, &k.encode())?;
            self.mirror.backends.remove(&k);
            r.deletes += 1;
        }
        Ok(())
    }

    fn has_headroom(&self, want: &MapImage) -> bool {
        let count_map =
            |img: &MapImage, map: MapKind| img.svc.keys().filter(|k| k.map() == map).count();
        let need_map = |map: MapKind| {
            want.svc
                .keys()
                .filter(|k| k.map() == map && !self.mirror.svc.contains_key(k))
                .count()
        };
        let need_be = want
            .backends
            .keys()
            .filter(|k| !self.mirror.backends.contains_key(k))
            .count();
        count_map(&self.mirror, MapKind::SvcV4) + need_map(MapKind::SvcV4) <= cap(MapKind::SvcV4)
            && count_map(&self.mirror, MapKind::SvcV6) + need_map(MapKind::SvcV6)
                <= cap(MapKind::SvcV6)
            && self.mirror.backends.len() + need_be <= cap(MapKind::Backend)
    }

    /// Phase 0a (P1-13): Retire removed frontends (or frontends reassigned to a
    /// different `service_id`) and their unreachable slots/backends BEFORE
    /// inserting replacements.
    fn retire_removed_frontends(
        &mut self,
        want: &MapImage,
        r: &mut SyncReport,
    ) -> Result<(), EbpfError> {
        let removed_masters: Vec<SvcKey> = self
            .mirror
            .svc
            .iter()
            .filter(|(k, v)| {
                k.slot() == 0 && want.svc.get(k).is_none_or(|n| n.service_id != v.service_id)
            })
            .map(|(k, _)| *k)
            .collect();
        for k in removed_masters {
            self.del_svc(k, r)?;
        }
        let unreachable_slots: Vec<SvcKey> = self
            .mirror
            .svc
            .keys()
            .filter(|k| {
                k.slot() != 0
                    && self
                        .mirror
                        .svc
                        .get(&SvcKey::of(&k.frontend(), 0))
                        .is_none_or(|m| k.slot() > m.count)
            })
            .copied()
            .collect();
        for k in unreachable_slots {
            self.del_svc(k, r)?;
        }
        self.del_unreferenced_obsolete_backends(want, r)
    }

    /// Phase 0b (P1-13): If maps are still at 100% capacity because surviving
    /// frontends hold obsolete slots/backends needed for their own replacements,
    /// temporarily retire only those retiring surviving frontends (nftables
    /// already committed the new state).
    fn ensure_headroom(&mut self, want: &MapImage, r: &mut SyncReport) -> Result<(), EbpfError> {
        if self.has_headroom(want) {
            return Ok(());
        }
        let retiring_survivors: Vec<SvcKey> = self
            .mirror
            .svc
            .iter()
            .filter(|(k, m)| {
                if k.slot() != 0 {
                    return false;
                }
                let fe = k.frontend();
                (1..=m.count).any(|slot| {
                    let sk = SvcKey::of(&fe, slot);
                    !want.svc.contains_key(&sk)
                        || self.mirror.svc.get(&sk).is_some_and(|sv| {
                            !want.backends.contains_key(&BackendKey {
                                service_id: m.service_id,
                                backend_id: sv.backend_id,
                            })
                        })
                })
            })
            .map(|(k, _)| *k)
            .collect();
        for mk in retiring_survivors {
            if self.has_headroom(want) {
                break;
            }
            let fe = mk.frontend();
            self.del_svc(mk, r)?;
            let fe_slots: Vec<SvcKey> = self
                .mirror
                .svc
                .keys()
                .filter(|k| k.slot() != 0 && k.frontend() == fe)
                .copied()
                .collect();
            for sk in fe_slots {
                self.del_svc(sk, r)?;
            }
            self.del_unreferenced_obsolete_backends(want, r)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // ordered phases read best together.
    fn apply(&mut self, plan: &Plan, r: &mut SyncReport) -> Result<(), EbpfError> {
        let want = &plan.image;

        // What retires: computed against the mirror BEFORE any mutation.
        let old_sets = self.mirror.frontend_backends();
        let new_sets = want.frontend_backends();
        let retiring = old_sets.iter().any(|(fe, old)| {
            new_sets
                .get(fe)
                .is_none_or(|new| old.iter().any(|b| !new.contains(b)))
        }) || self.mirror.svc.iter().any(|(k, v)| {
            k.slot() == 0
                && want.svc.get(k).is_some_and(|n| {
                    n.flags != v.flags
                        || n.affinity_timeout_s != v.affinity_timeout_s
                        || n.service_id != v.service_id
                })
        });

        self.retire_removed_frontends(want, r)?;
        self.ensure_headroom(want, r)?;

        // Phase 0c: `rk_netns` restrictions first: delete obsolete entries and
        // write explicit denies (`allowed == 0`) before anything else, so a
        // newly excluded netns never sees one more rewrite.
        let stale_netns: Vec<NetnsKey> = self
            .mirror
            .netns
            .keys()
            .filter(|k| !want.netns.contains_key(k))
            .copied()
            .collect();
        for k in stale_netns {
            self.backend.delete(MapKind::Netns, &k.encode())?;
            self.mirror.netns.remove(&k);
            r.deletes += 1;
        }
        self.put_netns(want, false, r)?;

        // Phase 1a: Prepare backends.
        for (k, v) in &want.backends {
            if self.mirror.backends.get(k) != Some(v) {
                self.backend
                    .update(MapKind::Backend, &k.encode(), &v.encode())?;
                self.mirror.backends.insert(*k, *v);
                r.updates += 1;
            }
        }
        // Phase 1b: Prepare slots.
        for (k, v) in &want.svc {
            if k.slot() != 0 && self.mirror.svc.get(k) != Some(v) {
                self.put_svc(*k, *v, r)?;
            }
        }
        // Phase 2: Publish masters.
        for (k, v) in &want.svc {
            if k.slot() == 0 && self.mirror.svc.get(k) != Some(v) {
                self.put_svc(*k, *v, r)?;
            }
        }

        // Phase 3a: Retire any remaining unreachable slots (e.g. from in-place shrink).
        let stale_slots: Vec<SvcKey> = self
            .mirror
            .svc
            .keys()
            .filter(|k| !want.svc.contains_key(k))
            .copied()
            .collect();
        for k in stale_slots {
            self.del_svc(k, r)?;
        }

        // Phase 3b (P1-12): Delete remaining obsolete backends BEFORE pruning
        // `rk_affinity` so any concurrent connect immediately misses
        // `rk_backend[(service_id, old_bid)]` and cannot refresh stale affinity.
        let stale_backends: Vec<BackendKey> = self
            .mirror
            .backends
            .keys()
            .filter(|k| !want.backends.contains_key(k))
            .copied()
            .collect();
        for k in stale_backends {
            self.backend.delete(MapKind::Backend, &k.encode())?;
            self.mirror.backends.remove(&k);
            r.deletes += 1;
        }

        // Phase 3c: Prune program-written `rk_affinity` entries pointing at
        // retired Service ports, frontends without ClientIP affinity, or
        // backends no longer in that Service port.
        if retiring || r.reconciled {
            self.prune_affinity(plan, r)?;
        }

        // Phase 4 (R2 P1-1): publish `rk_netns` allows LAST, so after a
        // suspend (empty `rk_netns`) no socket is rewritten until every
        // frontend, slot and backend above has converged.
        self.put_netns(want, true, r)
    }

    /// Writes the desired `rk_netns` entries that are denies (`allows ==
    /// false`) or allows (`allows == true`) and differ from the mirror.
    fn put_netns(
        &mut self,
        want: &MapImage,
        allows: bool,
        r: &mut SyncReport,
    ) -> Result<(), EbpfError> {
        for (k, v) in &want.netns {
            if (v.allowed != 0) == allows && self.mirror.netns.get(k) != Some(v) {
                self.backend
                    .update(MapKind::Netns, &k.encode(), &v.encode())?;
                self.mirror.netns.insert(*k, *v);
                r.updates += 1;
            }
        }
        Ok(())
    }

    /// Deletes `rk_affinity` entries of retired Service ports, of Service ports
    /// without ClientIP affinity, or naming a backend the Service port no
    /// longer load-balances to.
    fn prune_affinity(&mut self, plan: &Plan, r: &mut SyncReport) -> Result<(), EbpfError> {
        let mut live: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for (k, v) in &plan.image.svc {
            if v.flags & crate::abi::SVC_FLAG_AFFINITY == 0 {
                continue;
            }
            let ids = live.entry(v.service_id).or_default();
            if k.slot() != 0 {
                ids.insert(v.backend_id);
            }
        }
        for key in self.backend.keys(MapKind::Affinity)? {
            let mut val = [0u8; 16];
            let found = self.backend.lookup(MapKind::Affinity, &key, &mut val)?;
            let keep = found
                && AffinityKey::decode(&key)
                    .zip(AffinityVal::decode(&val))
                    .is_some_and(|(k, v)| {
                        live.get(&k.service_id)
                            .is_some_and(|ids| ids.contains(&v.backend_id))
                    });
            if !keep && self.backend.delete(MapKind::Affinity, &key)? {
                r.pruned_affinity += 1;
                r.deletes += 1;
            }
        }
        Ok(())
    }

    /// Detaches the forward `connect{4,6}` programs (nftables takes every new
    /// socket). Reverse `getpeername{4,6}` translation and every map are kept
    /// (R2 P1-4).
    pub fn detach(&mut self) {
        self.backend.detach();
    }
}

/// Stable slot placement: a backend keeps its previous slot when that slot
/// still exists (`<= new count`); new backends fill the gaps in order.
fn place(prev: Option<&[u32]>, ids: &[u32]) -> Vec<u32> {
    let n = ids.len();
    let wanted: BTreeSet<u32> = ids.iter().copied().collect();
    let mut layout: Vec<Option<u32>> = vec![None; n];
    let mut placed: BTreeSet<u32> = BTreeSet::new();
    if let Some(prev) = prev {
        for (slot, id) in layout.iter_mut().zip(prev) {
            if wanted.contains(id) && placed.insert(*id) {
                *slot = Some(*id);
            }
        }
    }
    let mut fresh = ids.iter().filter(|id| !placed.contains(id));
    for slot in &mut layout {
        if slot.is_none() {
            *slot = fresh.next().copied();
        }
    }
    layout.into_iter().flatten().collect()
}
