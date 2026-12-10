//! HA apiserver endpoint leases: upstream's lease endpoint reconciler
//! (`--endpoint-reconciler-type=lease`, `pkg/controlplane/reconcilers/lease.go`).
//!
//! Every HA voter with a reachable advertise address
//! ([`crate::config::ServerConfig::kubernetes_endpoint_ip`]):
//!
//! 1. renews ITS OWN lease record every [`MASTER_LEASE_RENEW_INTERVAL`]
//!    (upstream `--endpoint-reconciler` interval, 10 s) with a
//!    [`MASTER_LEASE_TTL`] storage TTL (upstream `MasterLeaseTTL`, 15 s);
//! 2. reconciles `Endpoints` and `EndpointSlice` `default/kubernetes` to the
//!    sorted union of the unexpired lease addresses, writing only on change
//!    (periodically, and at once when the lease set changes). Each address is
//!    published on the port its lease records: voters normally share one
//!    port (one subset, one slice — upstream's shape); voters on different
//!    ports get one `Endpoints` subset per port (ascending) and one slice per
//!    port, the common port keeping `kubernetes` and every other port its own
//!    `kubernetes-<port>` slice (deleted again when that port group goes away);
//! 3. on clean shutdown deletes its own lease and reconciles once
//!    (upstream `RemoveEndpoints`), so routing drops it immediately.
//!
//! The backend set never goes empty while a voter is alive: a voter only
//! reconciles right after its own renewal committed (so its own address is
//! in the union), and an empty union is never written (upstream refuses to
//! "erase all endpoints for the kubernetes service" too).
//!
//! # Storage choice
//! Lease records are raw storage keys `/registry/masterleases/<ip>`, exactly
//! where upstream keeps them, NOT user-visible API objects: they are
//! apiserver-internal liveness state that no client may forge or delete, and
//! the migration tooling already skips this prefix (K3s re-creates its own).
//! The replicated store supports per-key TTLs natively (the Event TTL path,
//! [`rk_store_api::WriteOp::Put`] `ttl_secs`): expiry is proposed by the Raft
//! leader on its MONOTONIC clock from the time it applied the last renewal and
//! replicated as an ordinary delete, so wall-clock skew between voters never
//! shortens or extends a lease. On a restart / snapshot install a lease gets
//! a full fresh TTL (never a premature expiry).
//!
//! As a backstop for a record the store never expires (e.g. one written
//! without a TTL), every reconciler also treats a record whose `mod_rev` it
//! has observed unchanged for longer than `TTL + STALE_GRACE` on ITS OWN
//! monotonic clock as expired, leaves it out, and deletes it with an exact
//! `mod_rev` precondition (never racing a concurrent renewal). That age is
//! measured from the first observation, which is never earlier than the
//! commit, so the backstop can only be later than the store TTL, never
//! earlier — again independent of wall clocks.
//!
//! # Durability / write load
//! Each voter adds ONE single-key put per renew interval to the replicated
//! store (3 voters: 0.3 Raft entries/s, each a normal quorum-`fdatasync`ed WAL
//! record of ~0.2 KiB, grouped with concurrent writes by group commit), plus
//! one replicated delete when a lease expires and `Endpoints`/`EndpointSlice`
//! updates only when the live set changes. Every write takes the unchanged
//! durable commit path; no durability or consistency guarantee is relaxed.
//! Single-node servers run none of this (their `Endpoints` stay exactly their
//! own address, reconciled at boot).
//!
//! # VXLAN VTEP records (F-209)
//! A voter whose overlay is up carries its VNI and port in its own lease
//! record ([`LEASE_ANNOTATION_VXLAN_VTEP`], from its [`VtepAdvert`]); the
//! reconciler publishes the records of the listed addresses as
//! [`crate::pod_overlay::ANNOTATION_VXLAN_VTEPS`] on the same
//! `Endpoints/default/kubernetes` it already writes (no new writer, no new
//! grant). A change of the wanted record renews at once. See
//! [`crate::pod_overlay::VtepAdvert`] for why workers need it.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_client_api::{RequestContext, RkClient, USER_AGENT_KUBE_APISERVER};
use rk_informer::ShutdownSignal;
use rk_store_api::{ExpectRev, KvEntry, KvStore, Revision, TxnRequest, TxnReturnFlags, WriteOp};

use crate::authz::bootstrap_identity;
use crate::bootstrap::{
    delete_stale_kubernetes_port_slices, ensure_kubernetes_endpoint_slice_for,
    ensure_kubernetes_endpoint_slice_named, ensure_kubernetes_endpoints_for,
    ensure_kubernetes_endpoints_grouped, kubernetes_port_slice_name,
};
use crate::error::{ServerError, err_storage};
use crate::pod_overlay::{
    LEASE_ANNOTATION_VXLAN_VTEP, VtepAdvert, VtepAdvertChanges, VtepRecord, format_vteps,
};

/// Storage prefix of the apiserver lease records (upstream `/masterleases/`
/// under the `/registry` storage prefix).
pub(crate) const MASTER_LEASE_PREFIX: &[u8] = b"/registry/masterleases/";
/// Storage TTL of one lease record (upstream `DefaultEndpointReconcilerTTL`).
pub(crate) const MASTER_LEASE_TTL: Duration = Duration::from_secs(15);
/// Renew + full reconcile period (upstream `DefaultEndpointReconcilerInterval`).
pub(crate) const MASTER_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);
/// Extra local-observation age beyond [`MASTER_LEASE_TTL`] before the
/// backstop treats an unchanged record as expired (see the module docs).
const STALE_GRACE: Duration = Duration::from_secs(5);
/// Bound on the shutdown lease removal + final reconcile (a voter that lost
/// quorum must still stop promptly; its lease then simply expires).
const REMOVE_TIMEOUT: Duration = Duration::from_secs(3);
/// Attempts per pass to publish a backend set (a lost race with another
/// voter writing the same set is a 409 that one re-read resolves).
const PUBLISH_ATTEMPTS: usize = 4;

const _: () = assert!(MASTER_LEASE_RENEW_INTERVAL.as_secs() < MASTER_LEASE_TTL.as_secs());

/// `u32` storage TTL of [`MASTER_LEASE_TTL`].
#[allow(clippy::cast_possible_truncation)]
const MASTER_LEASE_TTL_SECS: u32 = MASTER_LEASE_TTL.as_secs() as u32;

/// The live voters serving on one port: sorted, de-duplicated addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PortGroup {
    pub(crate) port: u16,
    pub(crate) ips: Vec<Ipv4Addr>,
}

/// The published backend set: every live voter, grouped by its serving port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Backends {
    /// One non-empty group per distinct port, ascending by port.
    pub(crate) groups: Vec<PortGroup>,
    /// The common port (most voters, ties to the lowest): its group keeps
    /// `EndpointSlice/default/kubernetes`.
    pub(crate) common_port: u16,
    /// The VXLAN VTEP records of the listed voters (F-209), sorted by
    /// address.
    pub(crate) vteps: Vec<(Ipv4Addr, VtepRecord)>,
}

impl Backends {
    /// Every published address, sorted.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn ips(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<Ipv4Addr> = self
            .groups
            .iter()
            .flat_map(|g| g.ips.iter().copied())
            .collect();
        ips.sort_unstable();
        ips
    }

    /// The published VTEP record of `ip` (`None`: none).
    fn vtep_of(&self, ip: Ipv4Addr) -> Option<VtepRecord> {
        self.vteps.iter().find(|v| v.0 == ip).map(|v| v.1)
    }

    /// Whether the voters serve on more than one port.
    #[must_use]
    pub(crate) fn mixed_ports(&self) -> bool {
        self.groups.len() > 1
    }
}

impl core::fmt::Display for Backends {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, g) in self.groups.iter().enumerate() {
            let sep = if i == 0 { "" } else { " " };
            write!(f, "{sep}{}:{:?}", g.port, g.ips)?;
        }
        Ok(())
    }
}

/// Storage key of `ip`'s lease record.
#[must_use]
pub(crate) fn lease_key(ip: Ipv4Addr) -> Bytes {
    let mut key = MASTER_LEASE_PREFIX.to_vec();
    key.extend_from_slice(ip.to_string().as_bytes());
    Bytes::from(key)
}

/// One live lease record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lease {
    pub(crate) ip: Ipv4Addr,
    pub(crate) port: u16,
    /// Its VXLAN VTEP record (F-209; `None`: no overlay up there).
    pub(crate) vtep: Option<VtepRecord>,
}

/// Lease record value: upstream's shape (an `Endpoints` with one address and
/// the apiserver port) so operators reading raw storage see the same thing,
/// plus the voter's VTEP record as an annotation while its overlay is up.
#[must_use]
fn lease_value(ip: Ipv4Addr, port: u16, vtep: Option<VtepRecord>) -> Bytes {
    let annotations = vtep.map_or_else(String::new, |r| {
        format!(
            r#","annotations":{{"{LEASE_ANNOTATION_VXLAN_VTEP}":"{}"}}"#,
            r.encode()
        )
    });
    Bytes::from(format!(
        r#"{{"kind":"Endpoints","apiVersion":"v1","metadata":{{"creationTimestamp":null{annotations}}},"subsets":[{{"addresses":[{{"ip":"{ip}"}}],"ports":[{{"port":{port},"protocol":"TCP"}}]}}]}}"#
    ))
}

/// A lease record: the address from the key, the port (and VTEP record) from
/// the value. `None` for a key or value this binary cannot read; an
/// unreadable VTEP record is no record (never trusted).
#[must_use]
fn parse_lease(entry: &KvEntry) -> Option<Lease> {
    let ip = core::str::from_utf8(entry.key.strip_prefix(MASTER_LEASE_PREFIX)?)
        .ok()?
        .parse::<Ipv4Addr>()
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&entry.value).ok()?;
    let port = value
        .pointer("/subsets/0/ports/0/port")?
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)?;
    let vtep = value
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(LEASE_ANNOTATION_VXLAN_VTEP))
        .and_then(serde_json::Value::as_str)
        .and_then(VtepRecord::parse);
    Some(Lease { ip, port, vtep })
}

/// The backend set for the live leases, or `None` when there is none (an
/// empty set is never published).
///
/// Every live voter is listed on the port its lease records (each address
/// has one lease, so one port). All voters normally share one port; if they
/// do not, every reconciler derives the same groups and the same common port
/// (the most common one, ties to the lowest) deterministically, so voters
/// never flap the objects and never route to a wrong port.
#[must_use]
pub(crate) fn desired_backends(live: &[Lease]) -> Option<Backends> {
    let mut by_port: BTreeMap<u16, Vec<Ipv4Addr>> = BTreeMap::new();
    for l in live {
        by_port.entry(l.port).or_default().push(l.ip);
    }
    let groups: Vec<PortGroup> = by_port
        .into_iter()
        .map(|(port, mut ips)| {
            ips.sort_unstable();
            ips.dedup();
            PortGroup { port, ips }
        })
        .collect();
    let common_port = groups
        .iter()
        .max_by(|a, b| a.ips.len().cmp(&b.ips.len()).then(b.port.cmp(&a.port)))?
        .port;
    // Every live voter is listed, so every record is published.
    let mut vteps: Vec<(Ipv4Addr, VtepRecord)> =
        live.iter().filter_map(|l| Some((l.ip, l.vtep?))).collect();
    vteps.sort_unstable();
    vteps.dedup_by_key(|v| v.0);
    Some(Backends {
        groups,
        common_port,
        vteps,
    })
}

/// Live leases and expired-but-undeleted records of one observation.
#[derive(Debug, Default)]
struct Observed {
    live: Vec<Lease>,
    stale: Vec<(Bytes, Revision)>,
}

/// Local-monotonic staleness backstop (see the module docs): remembers when
/// each record's current `mod_rev` was first observed.
#[derive(Debug, Default)]
struct LeaseTracker {
    seen: BTreeMap<Bytes, (Revision, Instant)>,
}

impl LeaseTracker {
    fn observe(&mut self, entries: &[KvEntry], now: Instant) -> Observed {
        let mut out = Observed::default();
        let mut next = BTreeMap::new();
        for e in entries {
            let first = match self.seen.get(&e.key) {
                Some(&(rev, at)) if rev == e.mod_rev => at,
                _ => now,
            };
            next.insert(e.key.clone(), (e.mod_rev, first));
            if now.saturating_duration_since(first) > MASTER_LEASE_TTL + STALE_GRACE {
                out.stale.push((e.key.clone(), e.mod_rev));
            } else if let Some(lease) = parse_lease(e) {
                out.live.push(lease);
            }
        }
        self.seen = next;
        out
    }
}

/// One voter's lease renewer + `default/kubernetes` backend reconciler.
pub(crate) struct ApiserverLeaseReconciler<S, C> {
    store: S,
    client: C,
    ctx: RequestContext,
    ip: Ipv4Addr,
    port: u16,
    tracker: LeaseTracker,
    published: Option<Backends>,
    /// This voter's VTEP advertisement (F-209; `None`: no overlay here).
    advert: Option<VtepAdvert>,
}

impl<S: KvStore, C: RkClient> ApiserverLeaseReconciler<S, C> {
    /// Reconciler publishing `ip:port` through `client` (the private
    /// `default/kubernetes` loopback) with lease records in `store`.
    pub(crate) fn new(store: S, client: C, ip: Ipv4Addr, port: u16) -> Self {
        Self {
            store,
            client,
            ctx: RequestContext::new(bootstrap_identity())
                .with_user_agent(USER_AGENT_KUBE_APISERVER),
            ip,
            port,
            tracker: LeaseTracker::default(),
            published: None,
            advert: None,
        }
    }

    /// Carries `advert`'s record in this voter's lease (F-209).
    #[must_use]
    pub(crate) fn with_advert(mut self, advert: Option<VtepAdvert>) -> Self {
        self.advert = advert;
        self
    }

    /// The VTEP record this voter's node network wants advertised.
    fn wanted_vtep(&self) -> Option<VtepRecord> {
        self.advert.as_ref().and_then(VtepAdvert::wanted)
    }

    /// Writes this voter's lease record with a fresh [`MASTER_LEASE_TTL`]
    /// (with the wanted VTEP record, which it returns).
    ///
    /// # Errors
    /// [`ServerError`] when the replicated write did not commit.
    pub(crate) async fn renew(&self) -> Result<Option<VtepRecord>, ServerError> {
        let vtep = self.wanted_vtep();
        let req = TxnRequest {
            key: lease_key(self.ip),
            expect: ExpectRev::Any,
            op: WriteOp::Put {
                value: lease_value(self.ip, self.port, vtep),
                ttl_secs: Some(MASTER_LEASE_TTL_SECS),
                rv_offset: None,
            },
            // Nothing reads the outcome: skip materializing prev / current.
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        };
        Box::pin(self.store.txn(req))
            .await
            .map(|_| vtep)
            .map_err(|e| err_storage(format!("renew apiserver lease {}: {e}", self.ip)))
    }

    /// [`Self::renew`], logging a failure: `Some(record)` once committed.
    async fn renew_logged(&self) -> Option<Option<VtepRecord>> {
        match self.renew().await {
            Ok(w) => Some(w),
            Err(e) => {
                crate::log::warn(
                    "apiserver-leases",
                    "renew_failed",
                    format!("error={}", crate::log::quote_value(&e.to_string())),
                );
                None
            }
        }
    }

    /// Lists the leases, garbage-collects expired records, and converges the
    /// `default/kubernetes` backends on the live set. With `force == false`
    /// the API objects are only touched when the set differs from the one
    /// this reconciler last published. Returns the live set (`None`: no live
    /// lease, nothing written).
    ///
    /// # Errors
    /// [`ServerError`] on a storage or API failure (retried by the caller).
    pub(crate) async fn reconcile_once(
        &mut self,
        now: Instant,
        force: bool,
    ) -> Result<Option<Backends>, ServerError> {
        let page = Box::pin(self.store.list_page(MASTER_LEASE_PREFIX, None, 0, None))
            .await
            .map_err(|e| err_storage(format!("list apiserver leases: {e}")))?;
        let observed = self.tracker.observe(&page.entries, now);
        for (key, rev) in observed.stale {
            // Exact `mod_rev`: a renewal committed meanwhile wins.
            let gc = Box::pin(self.store.txn(TxnRequest::delete(key.clone(), Some(rev))));
            if gc.await.is_ok() {
                crate::log::warn(
                    "apiserver-leases",
                    "expired_lease_deleted",
                    format!("key={}", String::from_utf8_lossy(&key)),
                );
            }
        }
        let Some(desired) = desired_backends(&observed.live) else {
            return Ok(None);
        };
        if !force && self.published.as_ref() == Some(&desired) {
            self.mark_published(&desired);
            return Ok(Some(desired));
        }
        // Every voter sees the same lease change and converges on the same set
        // at once, so losing a write race (409) is expected: re-read and
        // compare (usually a no-op now) a bounded number of times.
        let mut res = Ok(());
        for _ in 0..PUBLISH_ATTEMPTS {
            res = Box::pin(self.publish(&desired)).await;
            if res.is_ok() {
                break;
            }
        }
        res?;
        if self.published.as_ref() != Some(&desired) {
            crate::log::info(
                "apiserver-leases",
                "kubernetes_endpoints_published",
                format!(
                    "groups={desired} common_port={} vxlan_vteps={}",
                    desired.common_port,
                    crate::log::quote_value(&format_vteps(&desired.vteps))
                ),
            );
            if desired.mixed_ports() {
                // Once per change: discovery still lists every voter, but a
                // shared advertise port is the supported configuration.
                crate::log::warn(
                    "apiserver-leases",
                    "mixed_apiserver_ports",
                    format!(
                        "groups={desired} common_port={} (each voter is published on its own port; configure one port on every voter)",
                        desired.common_port
                    ),
                );
            }
        }
        self.mark_published(&desired);
        self.published = Some(desired.clone());
        Ok(Some(desired))
    }

    /// Tells this voter's [`VtepAdvert`] what `desired` (now published)
    /// carries for it.
    fn mark_published(&self, desired: &Backends) {
        if let Some(a) = &self.advert {
            a.mark_published(desired.vtep_of(self.ip));
        }
    }

    /// Converges `Endpoints` + `EndpointSlice`s of `default/kubernetes` on
    /// `desired` (each written only when it differs). Slices go per-port
    /// first, then `kubernetes`, then stale per-port deletes, so an address
    /// that changes slice is never in none.
    async fn publish(&self, desired: &Backends) -> Result<(), ServerError> {
        let groups: Vec<(u16, &[Ipv4Addr])> = desired
            .groups
            .iter()
            .map(|g| (g.port, g.ips.as_slice()))
            .collect();
        let vteps = format_vteps(&desired.vteps);
        Box::pin(ensure_kubernetes_endpoints_grouped(
            &self.client,
            &self.ctx,
            &groups,
            Some(&vteps),
        ))
        .await?;
        // A pending owned-slice finalization (`PendingFinalization`) is simply
        // retried on the next pass.
        let mut extra_ports = Vec::with_capacity(desired.groups.len());
        let mut common: &[Ipv4Addr] = &[];
        for g in &desired.groups {
            if g.port == desired.common_port {
                common = &g.ips;
                continue;
            }
            extra_ports.push(g.port);
            let _outcome = Box::pin(ensure_kubernetes_endpoint_slice_named(
                &self.client,
                &self.ctx,
                &kubernetes_port_slice_name(g.port),
                &g.ips,
                g.port,
            ))
            .await?;
        }
        let _outcome = Box::pin(ensure_kubernetes_endpoint_slice_for(
            &self.client,
            &self.ctx,
            common,
            desired.common_port,
        ))
        .await?;
        Box::pin(delete_stale_kubernetes_port_slices(
            &self.client,
            &self.ctx,
            &extra_ports,
        ))
        .await
    }

    /// Clean shutdown (upstream `RemoveEndpoints`): deletes this voter's lease
    /// and reconciles once, so the backends drop it without waiting for the
    /// TTL. The last live voter stays listed (never an empty set).
    ///
    /// # Errors
    /// [`ServerError`] on a storage or API failure.
    pub(crate) async fn remove(&mut self) -> Result<Option<Backends>, ServerError> {
        Box::pin(self.store.txn(TxnRequest::delete(lease_key(self.ip), None)))
            .await
            .map_err(|e| err_storage(format!("remove apiserver lease {}: {e}", self.ip)))?;
        self.reconcile_once(Instant::now(), true).await
    }
}

/// Waits for the next change under [`MASTER_LEASE_PREFIX`] (coalescing a
/// burst); never resolves without a watch. A broken watch is dropped and
/// re-subscribed by the caller on its next tick.
async fn next_lease_change<W: rk_store_api::WatchCursor>(watch: &mut Option<W>) {
    let Some(w) = watch.as_mut() else {
        return core::future::pending().await;
    };
    if w.next_event().await.is_err() {
        *watch = None;
        return;
    }
    loop {
        match w.try_next() {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(_) => {
                *watch = None;
                return;
            }
        }
    }
}

/// Waits for the next change of the voter's [`VtepAdvert`]; never without one.
async fn next_advert_change(changes: &mut Option<VtepAdvertChanges>) {
    match changes.as_mut() {
        Some(c) => c.changed().await,
        None => core::future::pending().await,
    }
}

/// F-209 on a single (non-HA) route-only server, which has no leases: keeps
/// its own VTEP record (from `advert`) in the
/// [`crate::pod_overlay::ANNOTATION_VXLAN_VTEPS`] annotation of the
/// `default/kubernetes` it published at boot (`ip:port`), on every change
/// and every [`MASTER_LEASE_RENEW_INTERVAL`] (a failed write is retried).
pub(crate) async fn run_single_vtep_publisher<C: RkClient>(
    client: C,
    ip: Ipv4Addr,
    port: u16,
    advert: VtepAdvert,
    mut shutdown: ShutdownSignal,
) {
    let ctx = RequestContext::new(bootstrap_identity()).with_user_agent(USER_AGENT_KUBE_APISERVER);
    let mut changes = Some(advert.subscribe());
    let ips = [ip];
    loop {
        let want = advert.wanted();
        let vteps = format_vteps(want.map(|r| (ip, r)).as_slice());
        let publish = ensure_kubernetes_endpoints_for(&client, &ctx, &ips, port, Some(&vteps));
        let res = tokio::select! {
            () = shutdown.cancelled() => break,
            r = Box::pin(publish) => r,
        };
        match res {
            Ok(()) => advert.mark_published(want),
            Err(e) => crate::log::warn(
                "apiserver-leases",
                "vxlan_vtep_publish_failed",
                format!("error={}", crate::log::quote_value(&e.to_string())),
            ),
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(MASTER_LEASE_RENEW_INTERVAL) => {}
            () = next_advert_change(&mut changes) => {}
        }
    }
}

/// Runs `reconciler` until `shutdown`, then removes its lease (bounded by
/// [`REMOVE_TIMEOUT`]). A changed VTEP record renews at once.
#[allow(clippy::cognitive_complexity)]
pub(crate) async fn run_apiserver_lease_reconciler<S, C>(
    mut reconciler: ApiserverLeaseReconciler<S, C>,
    mut shutdown: ShutdownSignal,
) where
    S: KvStore + 'static,
    S::Watch: 'static,
    C: RkClient,
{
    let mut watch: Option<S::Watch> = None;
    let mut changes = reconciler.advert.as_ref().map(VtepAdvert::subscribe);
    let mut next_tick = tokio::time::Instant::now();
    let mut renewed = false;
    // The VTEP record the last renewal attempt carried (a failed attempt is
    // retried by the next tick, never in a busy loop).
    let mut renewed_with: Option<Option<VtepRecord>> = None;
    loop {
        let force = tokio::time::Instant::now() >= next_tick;
        let want = reconciler.wanted_vtep();
        if force {
            next_tick = tokio::time::Instant::now() + MASTER_LEASE_RENEW_INTERVAL;
        }
        if force || renewed_with != Some(want) {
            let res = tokio::select! {
                () = shutdown.cancelled() => break,
                r = reconciler.renew_logged() => r,
            };
            renewed_with = Some(res.unwrap_or(want));
            renewed = res.is_some();
        }
        // (Re-)subscribe only on a tick: a watch that keeps failing at once
        // never turns this into a busy loop.
        if force && watch.is_none() {
            let rev = tokio::select! {
                () = shutdown.cancelled() => break,
                r = reconciler.store.read_index() => r,
            };
            watch = rev
                .and_then(|rev| reconciler.store.subscribe(MASTER_LEASE_PREFIX, rev))
                .ok();
        }
        // Only right after this voter's own renewal committed: its address is
        // then in the union, so the published set is never empty.
        if renewed {
            let res = tokio::select! {
                () = shutdown.cancelled() => break,
                r = reconciler.reconcile_once(Instant::now(), force) => r,
            };
            if let Err(e) = res {
                crate::log::warn(
                    "apiserver-leases",
                    "reconcile_failed",
                    format!("error={}", crate::log::quote_value(&e.to_string())),
                );
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep_until(next_tick) => {}
            () = next_lease_change(&mut watch) => {}
            () = next_advert_change(&mut changes) => {}
        }
    }
    match tokio::time::timeout(REMOVE_TIMEOUT, reconciler.remove()).await {
        Ok(Ok(_)) => crate::log::info(
            "apiserver-leases",
            "lease_removed",
            format!("ip={}", reconciler.ip),
        ),
        Ok(Err(e)) => crate::log::warn(
            "apiserver-leases",
            "lease_remove_failed",
            format!("error={}", crate::log::quote_value(&e.to_string())),
        ),
        Err(_elapsed) => crate::log::warn(
            "apiserver-leases",
            "lease_remove_timeout",
            format!("timeout_ms={}", REMOVE_TIMEOUT.as_millis()),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rk_apiserver::{ApiPipeline, LoopbackClient};
    use rk_client_api::{GetOptions, NamespaceScope};
    use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
    use rk_wal::{Geometry, MemStore};

    use super::*;
    use crate::authz::BootstrapPlan;
    use crate::bootstrap::{
        EndpointSliceObj, EndpointsObj, ServiceObj, bootstrap_cluster_with_outcome,
        publish_boot_endpoints, reconcile_kubernetes_service,
    };
    use crate::config::ServerConfig;

    /// Injected monotonic clock driving the store's TTL expiry.
    #[derive(Clone, Default)]
    struct TestClock(Arc<AtomicU64>);

    impl rk_store_api::Clock for TestClock {
        fn now_monotonic_ns(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
        fn now_wall_ns(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl TestClock {
        fn advance(&self, d: Duration) {
            let ns = u64::try_from(d.as_nanos()).unwrap();
            self.0.fetch_add(ns, Ordering::SeqCst);
        }
    }

    type Client = LoopbackClient<RaftStore>;
    type Voter = ApiserverLeaseReconciler<RaftStore, Client>;

    /// Server config of simulated voter `192.0.2.<last_octet>:6443`.
    fn voter_config(last_octet: u8) -> ServerConfig {
        let mut cfg = ServerConfig::for_tests("/tmp/rk-unused");
        cfg.disable_agent = true;
        cfg.bind_addr = std::net::SocketAddr::from((ip(last_octet), 6443));
        cfg
    }

    /// One replicated store shared by every simulated voter (each voter's
    /// view of the HA store is linearizable, so one store models them all),
    /// bootstrapped by voter `.11` (which published only itself).
    async fn cluster() -> (RaftStore, Client, TestClock) {
        let clock = TestClock::default();
        clock.advance(Duration::from_secs(1_000));
        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, _) = RaftStore::open_with_clock(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
            clock.clone(),
        )
        .unwrap();
        let client = LoopbackClient::new(Arc::new(ApiPipeline::new(store.clone())));
        Box::pin(bootstrap_cluster_with_outcome(
            &client,
            &store,
            &voter_config(11),
            6443,
            BootstrapPlan::Full,
        ))
        .await
        .unwrap();
        (store, client, clock)
    }

    fn ip(last_octet: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last_octet)
    }

    fn voter(store: &RaftStore, client: &Client, last_octet: u8) -> Voter {
        ApiserverLeaseReconciler::new(store.clone(), client.clone(), ip(last_octet), 6443)
    }

    async fn has_lease(store: &RaftStore, last_octet: u8) -> bool {
        let key = lease_key(ip(last_octet));
        store.get(&key, None).await.unwrap().0.is_some()
    }

    /// Published `Endpoints` addresses (asserted identical in the slice) and
    /// the `Endpoints` resourceVersion.
    async fn published(client: &Client) -> (Vec<String>, String) {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns(), "kubernetes", &get);
        let ep = ep.await.unwrap();
        let ep_ips: Vec<String> =
            ep.0.subsets
                .iter()
                .flat_map(|s| &s.addresses)
                .map(|a| a.ip.clone())
                .collect();
        let slice = client.get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes", &get);
        let slice = slice.await.unwrap().0.endpoints.unwrap_or_default();
        let slice_ips: Vec<String> = slice
            .into_iter()
            .flat_map(|e| e.addresses.unwrap_or_default())
            .collect();
        assert_eq!(ep_ips, slice_ips, "Endpoints and EndpointSlice disagree");
        (ep_ips, ep.0.metadata.resource_version)
    }

    async fn ips_of(client: &Client) -> Vec<String> {
        published(client).await.0
    }

    fn ips(octets: &[u8]) -> Vec<String> {
        octets.iter().map(|&o| ip(o).to_string()).collect()
    }

    async fn renew_and_reconcile<C: RkClient>(
        v: &mut ApiserverLeaseReconciler<RaftStore, C>,
    ) -> Option<Backends> {
        v.renew().await.unwrap();
        v.reconcile_once(Instant::now(), true).await.unwrap()
    }

    /// Voter `192.0.2.<last_octet>` serving on `port`, publishing through the
    /// production private loopback (its narrow authorizer included).
    fn voter_on(
        store: &RaftStore,
        last_octet: u8,
        port: u16,
    ) -> ApiserverLeaseReconciler<RaftStore, crate::audit::AuditingLoopback<RaftStore>> {
        let audit = Arc::new(crate::audit::AuditSink::new(64, None).unwrap());
        let alloc = voter_config(last_octet).service_alloc_config();
        let client = crate::server::kubernetes_service_endpoints_loopback(store, alloc, &audit);
        ApiserverLeaseReconciler::new(store.clone(), client, ip(last_octet), port)
    }

    /// `(port, addresses)` of every `Endpoints/default/kubernetes` subset, in
    /// stored order.
    async fn endpoint_groups(client: &Client) -> Vec<(i32, Vec<String>)> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns, "kubernetes", &get);
        let ep = ep.await.unwrap();
        ep.0.subsets
            .iter()
            .map(|s| {
                assert_eq!(s.ports.len(), 1, "one port per subset: {s:?}");
                assert_eq!(s.ports[0].name, "https");
                let ips = s.addresses.iter().map(|a| a.ip.clone()).collect();
                (s.ports[0].port, ips)
            })
            .collect()
    }

    /// `(name, port, addresses)` of every `kubernetes.io/service-name=kubernetes`
    /// slice, sorted by name.
    async fn slice_groups(client: &Client) -> Vec<(String, i32, Vec<String>)> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let opts = rk_client_api::ListOptions {
            label_selector: "kubernetes.io/service-name=kubernetes".to_owned(),
            ..rk_client_api::ListOptions::default()
        };
        let list = client.list_typed::<EndpointSliceObj>(&ctx, ns, &opts);
        let mut out: Vec<_> = list
            .await
            .unwrap()
            .items
            .into_iter()
            .map(|s| {
                let ports = s.0.ports.unwrap_or_default();
                assert_eq!(ports.len(), 1, "one port per slice: {ports:?}");
                assert_eq!(ports[0].name.as_deref(), Some("https"));
                let ips = s.0.endpoints.unwrap_or_default();
                let ips = ips
                    .into_iter()
                    .flat_map(|e| e.addresses.unwrap_or_default());
                (s.0.metadata.name, ports[0].port.unwrap(), ips.collect())
            })
            .collect();
        out.sort();
        out
    }

    /// `resourceVersion`s of `Endpoints/default/kubernetes` and of every slice
    /// of the Service (by name).
    async fn resource_versions(client: &Client) -> Vec<String> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns(), "kubernetes", &get);
        let mut out = vec![ep.await.unwrap().0.metadata.resource_version];
        let opts = rk_client_api::ListOptions {
            label_selector: "kubernetes.io/service-name=kubernetes".to_owned(),
            ..rk_client_api::ListOptions::default()
        };
        let list = client.list_typed::<EndpointSliceObj>(&ctx, ns(), &opts);
        let mut slices: Vec<_> = list
            .await
            .unwrap()
            .items
            .into_iter()
            .map(|s| s.0.metadata)
            .collect();
        slices.sort_by(|a, b| a.name.cmp(&b.name));
        out.extend(
            slices
                .into_iter()
                .map(|m| format!("{}={}", m.name, m.resource_version)),
        );
        out
    }

    #[tokio::test]
    async fn mixed_port_voters_are_all_published_grouped_by_their_real_port() {
        let (store, client, _clock) = cluster().await;
        let mut v1 = voter_on(&store, 11, 6443);
        let mut v2 = voter_on(&store, 12, 6443);
        let mut v3 = voter_on(&store, 13, 7443);
        for v in [&mut v3, &mut v2, &mut v1] {
            renew_and_reconcile(v).await;
        }
        // Every live voter is discoverable, each on the port it serves.
        let want_ep = vec![(6443, ips(&[11, 12])), (7443, ips(&[13]))];
        assert_eq!(endpoint_groups(&client).await, want_ep);
        let want_slices = vec![
            ("kubernetes".to_owned(), 6443, ips(&[11, 12])),
            ("kubernetes-7443".to_owned(), 7443, ips(&[13])),
        ];
        assert_eq!(slice_groups(&client).await, want_slices);
        // Every voter converges on the same objects without rewriting them.
        let rvs = resource_versions(&client).await;
        for v in [&mut v1, &mut v2, &mut v3] {
            renew_and_reconcile(v).await;
        }
        assert_eq!(resource_versions(&client).await, rvs);

        // The odd-port voter leaves: its per-port slice is deleted.
        v3.remove().await.unwrap();
        assert_eq!(endpoint_groups(&client).await, [(6443, ips(&[11, 12]))]);
        let only_common = vec![("kubernetes".to_owned(), 6443, ips(&[11, 12]))];
        assert_eq!(slice_groups(&client).await, only_common);

        // The majority moves to 7443: the `kubernetes` slice follows it, the
        // minority gets its own slice, and no stale port slice is left.
        for o in [13, 14, 15] {
            renew_and_reconcile(&mut voter_on(&store, o, 7443)).await;
        }
        let want_ep = vec![(6443, ips(&[11, 12])), (7443, ips(&[13, 14, 15]))];
        assert_eq!(endpoint_groups(&client).await, want_ep);
        let want_slices = vec![
            ("kubernetes".to_owned(), 7443, ips(&[13, 14, 15])),
            ("kubernetes-6443".to_owned(), 6443, ips(&[11, 12])),
        ];
        assert_eq!(slice_groups(&client).await, want_slices);
    }

    #[tokio::test]
    async fn uniform_port_publication_is_exactly_the_single_port_objects() {
        let (store, client, _clock) = cluster().await;
        for o in [13, 11, 12] {
            renew_and_reconcile(&mut voter_on(&store, o, 6443)).await;
        }
        let all = [ip(11), ip(12), ip(13)];
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns(), "kubernetes", &get);
        let ep = ep.await.unwrap().0;
        let want = crate::bootstrap::kubernetes_endpoints_for(&all, 6443).0;
        assert_eq!(ep.subsets, want.subsets);
        assert_eq!(ep.metadata.labels, want.metadata.labels);
        let slice = client.get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes", &get);
        let slice = slice.await.unwrap().0;
        let want = crate::bootstrap::kubernetes_endpoint_slice_for(&all, 6443).0;
        assert_eq!(slice.address_type, want.address_type);
        assert_eq!(slice.endpoints, want.endpoints);
        assert_eq!(slice.ports, want.ports);
        assert_eq!(slice.metadata.labels, want.metadata.labels);
        // ... and no other slice exists for the Service.
        let names: Vec<String> = slice_groups(&client)
            .await
            .into_iter()
            .map(|s| s.0)
            .collect();
        assert_eq!(names, ["kubernetes"]);
    }

    #[test]
    fn desired_backends_groups_every_voter_by_port_and_picks_the_common_port() {
        let g = |port, o: &[u8]| PortGroup {
            port,
            ips: o.iter().map(|&o| ip(o)).collect(),
        };
        let be = |groups, common_port| {
            Some(Backends {
                groups,
                common_port,
                vteps: Vec::new(),
            })
        };
        let l = |o, port| Lease {
            ip: ip(o),
            port,
            vtep: None,
        };
        assert_eq!(desired_backends(&[]), None);
        let dup = [l(3, 6443), l(1, 6443), l(3, 6443)];
        assert_eq!(desired_backends(&dup), be(vec![g(6443, &[1, 3])], 6443));
        // Every voter stays listed on its own port; the majority port is the
        // common one and a tie goes to the lowest port.
        let split = [l(3, 7443), l(1, 6443), l(2, 7443)];
        let want = vec![g(6443, &[1]), g(7443, &[2, 3])];
        assert_eq!(desired_backends(&split), be(want, 7443));
        let tie = desired_backends(&[l(3, 7443), l(1, 6443)]).unwrap();
        assert_eq!(tie, be(vec![g(6443, &[1]), g(7443, &[3])], 6443).unwrap());
        assert_eq!(tie.ips(), vec![ip(1), ip(3)]);
        assert!(tie.mixed_ports());
        assert_eq!(tie.to_string(), "6443:[192.0.2.1] 7443:[192.0.2.3]");
        // F-209: every listed voter's record is published, whatever its port.
        let r = VtepRecord { vni: 1, port: 8472 };
        let with = |o, port| Lease {
            vtep: Some(r),
            ..l(o, port)
        };
        let got = desired_backends(&[with(3, 7443), with(1, 6443), l(2, 7443)]).unwrap();
        assert_eq!(got.vteps, vec![(ip(1), r), (ip(3), r)]);
    }

    #[test]
    fn per_port_slice_names_round_trip_in_canonical_form_only() {
        use crate::bootstrap::kubernetes_port_slice_name as name;
        assert_eq!(name(7443), "kubernetes-7443");
        let port = crate::bootstrap::kubernetes_port_slice_port;
        assert_eq!(port("kubernetes-7443"), Some(7443));
        for bad in [
            "kubernetes",
            "kubernetes-",
            "kubernetes-07443",
            "kubernetes-x",
            "kubernetes-70000",
            "kube-1",
            "kubernetes-0",
        ] {
            assert_eq!(port(bad), None, "{bad}");
        }
        // The stale-slice `list` selector is exactly the owned slices' labels.
        let slice = crate::bootstrap::kubernetes_endpoint_slice_for(&[ip(1)], 6443).0;
        let want = slice.metadata.labels.unwrap();
        let sel: BTreeMap<String, String> = crate::bootstrap::KUBERNETES_OWNED_SLICES_SELECTOR
            .split(',')
            .map(|kv| kv.split_once('=').unwrap())
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        assert_eq!(sel, want);
    }

    #[test]
    fn lease_record_round_trips_and_rejects_foreign_keys() {
        let entry = |key: Bytes, value: Bytes| KvEntry {
            key,
            value,
            create_rev: Revision(1),
            mod_rev: Revision(1),
            version: 1,
        };
        let lease = |vtep| Lease {
            ip: ip(7),
            port: 6443,
            vtep,
        };
        let good = entry(lease_key(ip(7)), lease_value(ip(7), 6443, None));
        assert_eq!(parse_lease(&good), Some(lease(None)));
        let r = VtepRecord {
            vni: 4096,
            port: 8473,
        };
        let vtep = entry(lease_key(ip(7)), lease_value(ip(7), 6443, Some(r)));
        assert_eq!(parse_lease(&vtep), Some(lease(Some(r))));
        // An unreadable record is no record, never a guess.
        let junk = Bytes::from(
            String::from_utf8_lossy(&lease_value(ip(7), 6443, Some(r))).replace("4096:", "0:"),
        );
        assert_eq!(
            parse_lease(&entry(lease_key(ip(7)), junk)),
            Some(lease(None))
        );
        let bad_key = Bytes::from_static(b"/registry/masterleases/not-an-ip");
        let bad = entry(bad_key, lease_value(ip(7), 6443, None));
        assert_eq!(parse_lease(&bad), None);
        let bad_value = entry(lease_key(ip(7)), Bytes::from_static(b"{}"));
        assert_eq!(parse_lease(&bad_value), None);
    }

    #[tokio::test]
    async fn every_renewing_voter_is_published_and_unchanged_sets_are_not_rewritten() {
        let (store, client, _clock) = cluster().await;
        let mut voters = [11, 12, 13].map(|o| voter(&store, &client, o));
        for v in voters.iter_mut().rev() {
            renew_and_reconcile(v).await;
        }
        let (ep, rv) = published(&client).await;
        assert_eq!(ep, ips(&[11, 12, 13]));
        // Steady renewals of the same set never rewrite the objects.
        for v in &mut voters {
            renew_and_reconcile(v).await;
        }
        assert_eq!(published(&client).await.1, rv);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn voters_racing_on_the_same_change_all_converge_without_errors() {
        let (store, client, _clock) = cluster().await;
        let voters = [11, 12, 13].map(|o| voter(&store, &client, o));
        for v in &voters {
            v.renew().await.unwrap();
        }
        let mut tasks = tokio::task::JoinSet::new();
        for mut v in voters {
            tasks.spawn(async move { v.reconcile_once(Instant::now(), true).await });
        }
        while let Some(res) = tasks.join_next().await {
            assert_eq!(
                res.unwrap().unwrap().unwrap().ips(),
                vec![ip(11), ip(12), ip(13)]
            );
        }
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));
    }

    #[tokio::test]
    async fn a_voter_that_stops_renewing_is_dropped_after_the_ttl() {
        let (store, client, clock) = cluster().await;
        let [mut v1, mut v2, mut v3] = [11, 12, 13].map(|o| voter(&store, &client, o));
        for v in [&mut v1, &mut v2, &mut v3] {
            renew_and_reconcile(v).await;
        }
        // v3 dies; v1 and v2 keep renewing every interval. Inside v3's TTL it
        // stays listed.
        clock.advance(MASTER_LEASE_RENEW_INTERVAL);
        v1.renew().await.unwrap();
        renew_and_reconcile(&mut v2).await;
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));

        // Past v3's TTL the leader-driven sweep deletes its record only.
        clock.advance(MASTER_LEASE_TTL - MASTER_LEASE_RENEW_INTERVAL + Duration::from_secs(1));
        store.wake_ttl_sweep();
        let deadline = Instant::now() + Duration::from_secs(10);
        while has_lease(&store, 13).await {
            assert!(Instant::now() < deadline, "lease never expired");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(has_lease(&store, 11).await && has_lease(&store, 12).await);
        let set = v2.reconcile_once(Instant::now(), false).await.unwrap();
        assert_eq!(set.unwrap().ips(), vec![ip(11), ip(12)]);
        assert_eq!(ips_of(&client).await, ips(&[11, 12]));
    }

    #[tokio::test]
    async fn the_set_follows_a_voter_stopping_rejoining_and_a_new_voter() {
        let (store, client, _clock) = cluster().await;
        let [mut v1, mut v2, mut v3] = [11, 12, 13].map(|o| voter(&store, &client, o));
        for v in [&mut v1, &mut v2, &mut v3] {
            renew_and_reconcile(v).await;
        }
        v3.remove().await.unwrap();
        assert_eq!(ips_of(&client).await, ips(&[11, 12]));
        // v3 restarts: its first renewal + pass publishes it again.
        let mut v3 = voter(&store, &client, 13);
        renew_and_reconcile(&mut v3).await;
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));
        // A fourth voter joins; every voter converges on the same set.
        let mut v4 = voter(&store, &client, 14);
        renew_and_reconcile(&mut v4).await;
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13, 14]));
        let set = v1.reconcile_once(Instant::now(), false).await.unwrap();
        assert_eq!(set.unwrap().ips(), vec![ip(11), ip(12), ip(13), ip(14)]);
    }

    #[tokio::test]
    async fn clean_shutdown_removes_the_voter_at_once_but_never_empties_the_set() {
        let (store, client, _clock) = cluster().await;
        let [mut v1, mut v2] = [11, 12].map(|o| voter(&store, &client, o));
        renew_and_reconcile(&mut v1).await;
        renew_and_reconcile(&mut v2).await;
        assert_eq!(ips_of(&client).await, ips(&[11, 12]));

        v2.remove().await.unwrap();
        assert!(!has_lease(&store, 12).await);
        assert_eq!(ips_of(&client).await, ips(&[11]));
        // The last voter leaving keeps itself listed rather than erase routing.
        assert_eq!(v1.remove().await.unwrap(), None);
        assert_eq!(ips_of(&client).await, ips(&[11]));
    }

    #[tokio::test]
    async fn a_new_controller_manager_term_does_not_shrink_the_set_to_itself() {
        let (store, client, _clock) = cluster().await;
        for mut v in [11, 12, 13].map(|o| voter(&store, &client, o)) {
            renew_and_reconcile(&mut v).await;
        }
        // v2 takes the kube-controller-manager Lease: its term re-points the
        // Service at its listener port and touches nothing else.
        let cfg = voter_config(12);
        Box::pin(reconcile_kubernetes_service(&client, &cfg, 7443))
            .await
            .unwrap();
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let svc = client.get_typed::<ServiceObj>(&ctx, ns, "kubernetes", &get);
        let port = svc.await.unwrap().0.spec.ports[0].target_port.clone();
        assert_eq!(port, rk_api_meta::IntOrString::from_int(7443));
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));

        // A restarting HA voter's bootstrap only creates absent backends ...
        Box::pin(publish_boot_endpoints(
            &client,
            &ctx,
            true,
            Some(ip(13)),
            6443,
        ))
        .await
        .unwrap();
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));
        // ... while single-node keeps exactly its own address, as always.
        Box::pin(publish_boot_endpoints(
            &client,
            &ctx,
            false,
            Some(ip(13)),
            6443,
        ))
        .await
        .unwrap();
        assert_eq!(ips_of(&client).await, ips(&[13]));
    }

    #[tokio::test]
    async fn a_record_the_store_never_expires_is_dropped_and_collected() {
        let (store, client, _clock) = cluster().await;
        let mut v1 = voter(&store, &client, 11);
        // A lease-less record (no storage TTL) of a long-gone apiserver.
        let ghost = TxnRequest::put(lease_key(ip(99)), lease_value(ip(99), 6443, None));
        store.txn(ghost).await.unwrap();
        let t0 = Instant::now();
        v1.renew().await.unwrap();
        let first = v1.reconcile_once(t0, true).await.unwrap().unwrap();
        assert_eq!(first.ips(), vec![ip(11), ip(99)]);

        // v1 renews every interval; the ghost's mod_rev never moves.
        let later = t0 + MASTER_LEASE_TTL + STALE_GRACE + Duration::from_secs(1);
        v1.renew().await.unwrap();
        let set = v1.reconcile_once(later, true).await.unwrap().unwrap();
        assert_eq!(set.ips(), vec![ip(11)]);
        assert!(!has_lease(&store, 99).await);
        assert_eq!(ips_of(&client).await, ips(&[11]));
    }

    /// The published `Endpoints` VTEP annotation (`None`: absent).
    async fn vteps_of(client: &Client) -> Option<String> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns, "kubernetes", &get);
        let ep = ep.await.unwrap();
        let a = ep.0.metadata.annotations.unwrap_or_default();
        a.get(crate::pod_overlay::ANNOTATION_VXLAN_VTEPS).cloned()
    }

    #[tokio::test]
    async fn vtep_records_follow_the_advert_and_leave_with_the_lease() {
        let (store, client, clock) = cluster().await;
        let r = VtepRecord { vni: 1, port: 8472 };
        let a1 = VtepAdvert::new();
        let mut v1 = voter(&store, &client, 11).with_advert(Some(a1.clone()));
        let mut v2 = voter(&store, &client, 12);
        renew_and_reconcile(&mut v1).await;
        renew_and_reconcile(&mut v2).await;
        // Nothing wanted yet: no record, and that (first) state is published.
        assert_eq!(vteps_of(&client).await, None);
        assert_eq!(a1.published(), Some(None));
        // Wanted: published for v1 only, and kept by v2's passes.
        a1.set(Some(r));
        renew_and_reconcile(&mut v1).await;
        let one = Some("192.0.2.11=1:8472".to_owned());
        assert_eq!(vteps_of(&client).await, one);
        assert_eq!(a1.published(), Some(Some(r)));
        renew_and_reconcile(&mut v2).await;
        assert_eq!(vteps_of(&client).await, one);
        // Withdrawn: gone with v1's next renewal.
        a1.set(None);
        renew_and_reconcile(&mut v1).await;
        assert_eq!(vteps_of(&client).await, None);
        assert_eq!(a1.published(), Some(None));
        // Re-advertised, then v1 dies: its record leaves with its lease.
        a1.set(Some(r));
        renew_and_reconcile(&mut v1).await;
        assert_eq!(vteps_of(&client).await, one);
        clock.advance(MASTER_LEASE_RENEW_INTERVAL);
        v2.renew().await.unwrap();
        clock.advance(MASTER_LEASE_TTL - MASTER_LEASE_RENEW_INTERVAL + Duration::from_secs(1));
        store.wake_ttl_sweep();
        let deadline = Instant::now() + Duration::from_secs(10);
        while has_lease(&store, 11).await {
            assert!(Instant::now() < deadline, "lease never expired");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let set = v2.reconcile_once(Instant::now(), false).await.unwrap();
        assert_eq!(set.unwrap().ips(), vec![ip(12)]);
        assert_eq!(vteps_of(&client).await, None);
    }

    #[tokio::test]
    async fn a_single_server_publishes_its_own_record_and_withdraws_it() {
        let (_store, client, _clock) = cluster().await;
        let advert = VtepAdvert::new();
        let ctl = rk_informer::ShutdownController::new();
        let sig = ctl.signal();
        let task = tokio::spawn(run_single_vtep_publisher(
            client.clone(),
            ip(11),
            6443,
            advert.clone(),
            sig,
        ));
        let wait_for = |want: Option<Option<VtepRecord>>| {
            let advert = advert.clone();
            async move {
                let deadline = Instant::now() + Duration::from_secs(10);
                while advert.published() != want {
                    assert!(Instant::now() < deadline, "never published {want:?}");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        wait_for(Some(None)).await;
        assert_eq!(vteps_of(&client).await, None);
        let r = VtepRecord { vni: 1, port: 8472 };
        advert.set(Some(r));
        wait_for(Some(Some(r))).await;
        assert_eq!(
            vteps_of(&client).await.as_deref(),
            Some("192.0.2.11=1:8472")
        );
        assert_eq!(ips_of(&client).await, ips(&[11]));
        advert.set(None);
        wait_for(Some(None)).await;
        assert_eq!(vteps_of(&client).await, None);
        ctl.shutdown();
        task.await.unwrap();
    }
}
