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
//!    (periodically, and at once when the lease set changes);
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

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_client_api::{RequestContext, RkClient, USER_AGENT_KUBE_APISERVER};
use rk_informer::ShutdownSignal;
use rk_store_api::{ExpectRev, KvEntry, KvStore, Revision, TxnRequest, TxnReturnFlags, WriteOp};

use crate::authz::bootstrap_identity;
use crate::bootstrap::{ensure_kubernetes_endpoint_slice_for, ensure_kubernetes_endpoints_for};
use crate::error::{ServerError, err_storage};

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

/// The published backend set: sorted, de-duplicated addresses and their port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Backends {
    pub(crate) ips: Vec<Ipv4Addr>,
    pub(crate) port: u16,
}

/// Storage key of `ip`'s lease record.
#[must_use]
pub(crate) fn lease_key(ip: Ipv4Addr) -> Bytes {
    let mut key = MASTER_LEASE_PREFIX.to_vec();
    key.extend_from_slice(ip.to_string().as_bytes());
    Bytes::from(key)
}

/// Lease record value: upstream's shape (an `Endpoints` with one address and
/// the apiserver port) so operators reading raw storage see the same thing.
#[must_use]
fn lease_value(ip: Ipv4Addr, port: u16) -> Bytes {
    Bytes::from(format!(
        r#"{{"kind":"Endpoints","apiVersion":"v1","metadata":{{"creationTimestamp":null}},"subsets":[{{"addresses":[{{"ip":"{ip}"}}],"ports":[{{"port":{port},"protocol":"TCP"}}]}}]}}"#
    ))
}

/// `(ip, port)` of a lease record: the address from the key, the port from
/// the value. `None` for a key or value this binary cannot read.
#[must_use]
fn parse_lease(entry: &KvEntry) -> Option<(Ipv4Addr, u16)> {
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
    Some((ip, port))
}

/// The backend set for the live leases, or `None` when there is none (an
/// empty set is never published).
///
/// All voters normally share one port. If they do not, every reconciler picks
/// the same port deterministically (the most common one, ties to the lowest)
/// and lists only the addresses serving it, so voters never flap the object
/// between their own ports and never route to a wrong port.
#[must_use]
pub(crate) fn desired_backends(live: &[(Ipv4Addr, u16)]) -> Option<Backends> {
    let mut by_port: BTreeMap<u16, usize> = BTreeMap::new();
    for &(_, port) in live {
        *by_port.entry(port).or_default() += 1;
    }
    let (&port, _) = by_port
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))?;
    let mut ips: Vec<Ipv4Addr> = live
        .iter()
        .filter(|&&(_, p)| p == port)
        .map(|&(ip, _)| ip)
        .collect();
    ips.sort_unstable();
    ips.dedup();
    Some(Backends { ips, port })
}

/// Live leases and expired-but-undeleted records of one observation.
#[derive(Debug, Default)]
struct Observed {
    live: Vec<(Ipv4Addr, u16)>,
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
        }
    }

    /// Writes this voter's lease record with a fresh [`MASTER_LEASE_TTL`].
    ///
    /// # Errors
    /// [`ServerError`] when the replicated write did not commit.
    pub(crate) async fn renew(&self) -> Result<(), ServerError> {
        let req = TxnRequest {
            key: lease_key(self.ip),
            expect: ExpectRev::Any,
            op: WriteOp::Put {
                value: lease_value(self.ip, self.port),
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
            .map(drop)
            .map_err(|e| err_storage(format!("renew apiserver lease {}: {e}", self.ip)))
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
                format!("ips={:?} port={}", desired.ips, desired.port),
            );
        }
        self.published = Some(desired.clone());
        Ok(Some(desired))
    }

    /// Converges `Endpoints` + `EndpointSlice` `default/kubernetes` on `desired`
    /// (each written only when it differs).
    async fn publish(&self, desired: &Backends) -> Result<(), ServerError> {
        let (ips, port) = (desired.ips.as_slice(), desired.port);
        Box::pin(ensure_kubernetes_endpoints_for(
            &self.client,
            &self.ctx,
            ips,
            port,
        ))
        .await?;
        // A pending owned-slice finalization (`PendingFinalization`) is simply
        // retried on the next pass.
        let _outcome = Box::pin(ensure_kubernetes_endpoint_slice_for(
            &self.client,
            &self.ctx,
            ips,
            port,
        ))
        .await?;
        Ok(())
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

/// Runs `reconciler` until `shutdown`, then removes its lease (bounded by
/// [`REMOVE_TIMEOUT`]).
pub(crate) async fn run_apiserver_lease_reconciler<S, C>(
    mut reconciler: ApiserverLeaseReconciler<S, C>,
    mut shutdown: ShutdownSignal,
) where
    S: KvStore + 'static,
    S::Watch: 'static,
    C: RkClient,
{
    let mut watch: Option<S::Watch> = None;
    let mut next_tick = tokio::time::Instant::now();
    let mut renewed = false;
    loop {
        let force = tokio::time::Instant::now() >= next_tick;
        if force {
            next_tick = tokio::time::Instant::now() + MASTER_LEASE_RENEW_INTERVAL;
            let res = tokio::select! {
                () = shutdown.cancelled() => break,
                r = reconciler.renew() => r,
            };
            if let Err(e) = &res {
                crate::log::warn(
                    "apiserver-leases",
                    "renew_failed",
                    format!("error={}", crate::log::quote_value(&e.to_string())),
                );
            }
            renewed = res.is_ok();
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
    fn desired_backends_sorts_dedups_and_picks_one_port_deterministically() {
        let be = |o: &[u8], port| {
            Some(Backends {
                ips: o.iter().map(|&o| ip(o)).collect(),
                port,
            })
        };
        assert_eq!(desired_backends(&[]), None);
        let dup = [(ip(3), 6443), (ip(1), 6443), (ip(3), 6443)];
        assert_eq!(desired_backends(&dup), be(&[1, 3], 6443));
        // Majority port wins; a tie goes to the lowest port.
        let split = [(ip(3), 7443), (ip(1), 6443), (ip(2), 7443)];
        assert_eq!(desired_backends(&split), be(&[2, 3], 7443));
        assert_eq!(
            desired_backends(&[(ip(3), 7443), (ip(1), 6443)]),
            be(&[1], 6443)
        );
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
        let good = entry(lease_key(ip(7)), lease_value(ip(7), 6443));
        assert_eq!(parse_lease(&good), Some((ip(7), 6443)));
        let bad_key = Bytes::from_static(b"/registry/masterleases/not-an-ip");
        assert_eq!(parse_lease(&entry(bad_key, lease_value(ip(7), 6443))), None);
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
                res.unwrap().unwrap().unwrap().ips,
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
        assert_eq!(set.unwrap().ips, vec![ip(11), ip(12)]);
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
        assert_eq!(set.unwrap().ips, vec![ip(11), ip(12), ip(13), ip(14)]);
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
        let ghost = TxnRequest::put(lease_key(ip(99)), lease_value(ip(99), 6443));
        store.txn(ghost).await.unwrap();
        let t0 = Instant::now();
        v1.renew().await.unwrap();
        let first = v1.reconcile_once(t0, true).await.unwrap().unwrap();
        assert_eq!(first.ips, vec![ip(11), ip(99)]);

        // v1 renews every interval; the ghost's mod_rev never moves.
        let later = t0 + MASTER_LEASE_TTL + STALE_GRACE + Duration::from_secs(1);
        v1.renew().await.unwrap();
        let set = v1.reconcile_once(later, true).await.unwrap().unwrap();
        assert_eq!(set.ips, vec![ip(11)]);
        assert!(!has_lease(&store, 99).await);
        assert_eq!(ips_of(&client).await, ips(&[11]));
    }
}
