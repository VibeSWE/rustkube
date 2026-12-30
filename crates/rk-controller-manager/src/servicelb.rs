//! `service-lb-controller`: gives `type: LoadBalancer` Services an address
//! (`--lb-mode`, [`rk_lb::LbMode`]).
//!
//! Upstream ships no such controller (a cloud provider or an add-on such as
//! MetalLB fills `status.loadBalancer`); this one follows MetalLB's
//! controller for allocation and its layer-2 speaker for failover, so a
//! cluster can move between the two (same annotations, same event reasons).
//!
//! * **Which Services**: [`rk_lb::svc::class_is_ours`]. Before the first
//!   address is written the Service gets [`rk_lb::svc::FINALIZER`] and
//!   upstream's [`rk_lb::svc::FINALIZER_CLEANUP`]; they come off only
//!   together with the announcement annotation, after the status is cleared,
//!   so a deleted Service never leaves an address behind and an address is
//!   never handed out while an old Service still shows it.
//! * **`l2`**: addresses come from the pools through one in-memory
//!   [`Ipam`]. After a restart or a new leadership term it is rebuilt from
//!   the Services' own status before anything is assigned (oldest Service
//!   first), so a restart never moves an address. Each address gets one
//!   announcing node (sticky; a rendezvous hash picks a new one only when
//!   the current node fails), written to
//!   [`rk_lb::svc::ANNOTATION_ANNOUNCED_BY`]. A node counts as alive while
//!   its `kube-node-lease` Lease renews with a ready L2 speaker, timed on this process's
//!   own monotonic clock (no trust in the node's wall clock).
//! * **`node-ip`**: the addresses are the eligible nodes' own; one Service
//!   per `(protocol, port)` cluster-wide ([`PortBook`]).
//! * **`off`**: Services this controller served are released and their
//!   finalizer removed; nothing new is assigned.
//!
//! One worker: every decision reads and writes one allocator, and the
//! writes are ordered (metadata, then status on the way in; status, then
//! the finalizer on the way out).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use rk_api_coordination::Lease;
use rk_api_core::{LoadBalancerIngress, Node, Service};
use rk_api_discovery::EndpointSlice;
use rk_client_api::{RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_lb::announce::candidates;
use rk_lb::elect::choose;
use rk_lb::mode::DEFAULT_FAILOVER_TIMEOUT;
use rk_lb::nodeip::{self, NodeView, PortBook};
use rk_lb::svc::{self as lbsvc, ANNOTATION_ANNOUNCED_BY};
use rk_lb::{Ipam, LbMode, Liveness, PoolSet, PortKey, SvcKey};
// PERF-ALLOW(tokio-sync-lock): held across the Service writes of one reconcile, so allocation and its writes stay ordered.
use tokio::sync::Mutex;

use crate::endpointslice::SERVICE_NAME_LABEL;
use crate::resource::Kube;
use crate::util::{ControllerContext, object_ref};

type SvcObj = Kube<Service>;
type NodeObj = Kube<Node>;
type SliceObj = Kube<EndpointSlice>;
type LeaseObj = Kube<Lease>;

/// Controller name (event source component).
pub const CONTROLLER_NAME: &str = "service-lb-controller";
/// Cluster-scoped key of the periodic pass (node liveness, node changes).
pub const PASS_KEY: &str = "service-lb";
/// MetalLB's reason: an address was assigned.
pub const REASON_IP_ALLOCATED: &str = "IPAllocated";
/// MetalLB's reason: no address could be assigned.
pub const REASON_ALLOCATION_FAILED: &str = "AllocationFailed";
/// MetalLB's reason: a node now announces the address.
pub const REASON_NODE_ASSIGNED: &str = "nodeAssigned";
/// No node can announce an address (none alive, eligible and, for
/// `externalTrafficPolicy: Local`, running an endpoint).
pub const REASON_NO_ANNOUNCER: &str = "NoAnnouncer";
/// The Service's load-balancer settings cannot be read.
pub const REASON_INVALID: &str = "InvalidConfiguration";
/// The Service's addresses were released.
pub const REASON_RELEASED: &str = "LoadBalancerReleased";
/// How long a Service that got no address waits before trying again (an
/// address freed by another Service also retries it at once).
pub const RETRY_AFTER: Duration = Duration::from_secs(30);

/// `service-lb-controller` settings (the server's `--lb-*` flags).
#[derive(Clone, Debug)]
pub struct ServiceLbConfig {
    /// `--lb-mode`.
    pub mode: LbMode,
    /// `--lb-pool` (used by `l2`).
    pub pools: PoolSet,
    /// `--lb-failover-timeout`: how long a node's lease may stand still
    /// before its addresses move.
    pub failover_timeout: Duration,
    /// `node-ip`: ports no Service may take (the API server's own, the
    /// kubelet's, ...).
    pub reserved_ports: BTreeSet<PortKey>,
    /// `node-ip`: the NodePort range, which no Service may take either.
    pub node_port_range: Option<(u16, u16)>,
}

impl Default for ServiceLbConfig {
    fn default() -> Self {
        Self {
            mode: LbMode::Off,
            pools: PoolSet::default(),
            failover_timeout: DEFAULT_FAILOVER_TIMEOUT,
            reserved_ports: BTreeSet::new(),
            node_port_range: None,
        }
    }
}

/// Allocation state, rebuilt from the Services at every term start.
struct State {
    ipam: Ipam,
    ports: PortBook,
    liveness: Liveness,
    /// The announcing node of every held address (`l2`).
    announcers: BTreeMap<IpAddr, String>,
    /// Alive, eligible nodes at the last pass.
    last_candidates: BTreeSet<String>,
    /// Node views at the last pass (`node-ip`).
    last_nodes: Vec<NodeView>,
    /// Services waiting for an address.
    waiting: BTreeSet<SvcKey>,
}

type Me<C, S> = Arc<OnceLock<Weak<Controller<ObjectKey, ServiceLbController<C, S>>>>>;

/// `service-lb-controller` reconciler (keyed by Service, plus [`PASS_KEY`]).
pub struct ServiceLbController<C, S> {
    ctx: ControllerContext<C, S>,
    cfg: ServiceLbConfig,
    svcs: Lister<SvcObj>,
    nodes: Lister<NodeObj>,
    slices: Lister<SliceObj>,
    leases: Option<Lister<LeaseObj>>,
    state: Mutex<State>,
    /// Set at every term start: rebuild [`State`] before the next decision.
    reprime: Arc<AtomicBool>,
    me: Me<C, S>,
}

impl<C, S> core::fmt::Debug for ServiceLbController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceLbController")
            .field("mode", &self.cfg.mode)
            .finish_non_exhaustive()
    }
}

/// What one Service should look like.
struct Desired {
    ingress: Vec<IpAddr>,
    announced: BTreeMap<IpAddr, String>,
    failure: Option<(&'static str, String)>,
    /// Addresses whose announcer changed (other holders need the news).
    moved: Vec<IpAddr>,
}

impl<C, S> ServiceLbController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler. `leases` (the `kube-node-lease` Leases) is
    /// required in `l2` mode.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        cfg: ServiceLbConfig,
        svcs: &SharedIndexInformer<SvcObj>,
        nodes: &SharedIndexInformer<NodeObj>,
        slices: &SharedIndexInformer<SliceObj>,
        leases: Option<&SharedIndexInformer<LeaseObj>>,
    ) -> Self {
        let state = State {
            ipam: Ipam::new(cfg.pools.clone()),
            ports: port_book(&cfg),
            liveness: Liveness::new(cfg.failover_timeout),
            announcers: BTreeMap::new(),
            last_candidates: BTreeSet::new(),
            last_nodes: Vec::new(),
            waiting: BTreeSet::new(),
        };
        Self {
            ctx,
            svcs: svcs.lister(),
            nodes: nodes.lister(),
            slices: slices.lister(),
            leases: leases.map(SharedIndexInformer::lister),
            cfg,
            state: Mutex::new(state),
            reprime: Arc::new(AtomicBool::new(true)),
            me: Arc::new(OnceLock::new()),
        }
    }

    /// Hook for the start of every leadership term: the next decision first
    /// rebuilds the allocator from the Services (another leader may have
    /// assigned addresses in between).
    #[must_use]
    pub fn reprime_hook(&self) -> Arc<dyn Fn() + Send + Sync> {
        let flag = Arc::clone(&self.reprime);
        Arc::new(move || flag.store(true, Ordering::Release))
    }

    /// Builds the informer-wired [`Controller`] (one worker).
    pub fn into_controller(
        self,
        config: ControllerConfig,
        svcs: &SharedIndexInformer<SvcObj>,
        nodes: &SharedIndexInformer<NodeObj>,
        slices: &SharedIndexInformer<SliceObj>,
        leases: Option<&SharedIndexInformer<LeaseObj>>,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        let me = Arc::clone(&self.me);
        let mode = self.cfg.mode;
        let svc_lister = svcs.lister();
        let ctrl = Arc::new(Controller::new(
            self,
            config.with_max_concurrent_reconciles(1),
        )?);
        // Never fails: `me` is fresh.
        drop(me.set(Arc::downgrade(&ctrl)));
        ctrl.watch_informer(svcs, |ev: &InformerEvent<SvcObj>| {
            let s = ev.object();
            (lbsvc::class_is_ours(s) || lbsvc::is_owned(s))
                .then(|| ObjectKey::namespaced(&s.metadata.namespace, &s.metadata.name))
        });
        if mode != LbMode::Off {
            ctrl.watch_informer(nodes, |_: &InformerEvent<NodeObj>| {
                Some(ObjectKey::cluster(PASS_KEY))
            });
            if let Some(leases) = leases {
                ctrl.watch_informer(leases, |_: &InformerEvent<LeaseObj>| {
                    Some(ObjectKey::cluster(PASS_KEY))
                });
            }
            ctrl.watch_informer(slices, move |ev: &InformerEvent<SliceObj>| {
                let sl = ev.object();
                let name = sl.metadata.label(SERVICE_NAME_LABEL)?;
                let svc = svc_lister.get(&sl.metadata.namespace, name)?;
                (lbsvc::class_is_ours(&svc) && svc.spec.external_traffic_policy == "Local")
                    .then(|| ObjectKey::namespaced(&sl.metadata.namespace, name))
            });
        }
        Ok(ctrl)
    }

    fn enqueue(&self, keys: impl IntoIterator<Item = SvcKey>) {
        if let Some(ctrl) = self.me.get().and_then(Weak::upgrade) {
            for k in keys {
                ctrl.enqueue(ObjectKey::namespaced(&k.namespace, &k.name));
            }
        }
    }

    /// Rebuilds the allocator from the Services' status, oldest first, and
    /// assigns nothing.
    fn prime(&self, st: &mut State) {
        st.ipam = Ipam::new(self.cfg.pools.clone());
        st.ports = port_book(&self.cfg);
        st.announcers.clear();
        st.waiting.clear();
        let mut owned: Vec<Arc<SvcObj>> = self
            .svcs
            .list_all()
            .into_iter()
            .filter(|s| lbsvc::is_owned(s) && lbsvc::wants_addresses(s))
            .collect();
        owned.sort_by(|a, b| {
            (
                a.metadata.creation_timestamp,
                &a.metadata.namespace,
                &a.metadata.name,
            )
                .cmp(&(
                    b.metadata.creation_timestamp,
                    &b.metadata.namespace,
                    &b.metadata.name,
                ))
        });
        for s in owned {
            let shown = lbsvc::status_ips(&s);
            if shown.is_empty() {
                continue;
            }
            match self.cfg.mode {
                LbMode::L2 => {
                    let Ok(req) = lbsvc::request(&s) else {
                        continue;
                    };
                    let held = st.ipam.claim_existing(&req, &shown);
                    let named = announced_by(&s);
                    for ip in held {
                        if let Some(n) = named.get(&ip) {
                            st.announcers.entry(ip).or_insert_with(|| n.clone());
                        }
                    }
                }
                LbMode::NodeIp => {
                    if let Ok(ports) = lbsvc::ports(&s) {
                        // A conflict leaves the younger Service without
                        // ports; its own sync reports it.
                        drop(st.ports.claim(&lbsvc::key(&s), &ports));
                    }
                }
                LbMode::Off => {}
            }
        }
    }

    fn node_views(&self) -> Vec<NodeView> {
        let mut v: Vec<NodeView> = self
            .nodes
            .list_all()
            .iter()
            .map(|n| NodeView::of(n))
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    /// Nodes running a ready endpoint of `svc` (for `Local` policy).
    fn local_nodes(&self, svc: &Service) -> BTreeSet<String> {
        self.slices
            .list_namespace(&svc.metadata.namespace)
            .iter()
            .filter(|sl| sl.metadata.label(SERVICE_NAME_LABEL) == Some(svc.metadata.name.as_str()))
            .flat_map(|sl| sl.endpoints.iter().flatten())
            .filter(|e| e.conditions.ready != Some(false))
            .filter_map(|e| e.node_name.clone())
            .collect()
    }

    /// Only advancing leases with a ready speaker on an eligible node.
    fn announce_candidates(&self, st: &mut State, nodes: &[NodeView]) -> BTreeSet<String> {
        let now = Instant::now();
        if let Some(leases) = &self.leases {
            let mut seen = BTreeSet::new();
            for l in leases.list_all() {
                let Some(marker) = l.l2_speaker_renewal() else {
                    st.liveness.forget(&l.metadata.name);
                    continue;
                };
                st.liveness.observe(&l.metadata.name, marker, now);
                seen.insert(l.metadata.name.clone());
            }
            for gone in st.liveness.alive(now).difference(&seen) {
                st.liveness.forget(gone);
            }
        }
        let eligible: BTreeSet<String> = nodes
            .iter()
            .filter(|n| !n.excluded)
            .map(|n| n.name.clone())
            .collect();
        let alive = st.liveness.alive(now);
        candidates(&alive, &eligible, core::iter::empty())
    }

    /// The periodic pass: re-plans every Service when the set of nodes that
    /// can carry traffic changed.
    fn pass(&self, st: &mut State) -> ReconcileAction {
        if self.cfg.mode == LbMode::Off {
            return ReconcileAction::Done;
        }
        let nodes = self.node_views();
        let cands = self.announce_candidates(st, &nodes);
        let changed = match self.cfg.mode {
            LbMode::L2 => cands != st.last_candidates || nodes != st.last_nodes,
            _ => nodes != st.last_nodes,
        };
        st.last_candidates = cands;
        st.last_nodes = nodes;
        if changed {
            self.enqueue(
                self.svcs
                    .list_all()
                    .iter()
                    .filter(|s| lbsvc::class_is_ours(s) || lbsvc::is_owned(s))
                    .map(|s| lbsvc::key(s)),
            );
        }
        if self.cfg.mode != LbMode::L2 {
            return ReconcileAction::Done;
        }
        let wait = st
            .liveness
            .next_expiry(Instant::now())
            .unwrap_or(self.cfg.failover_timeout);
        ReconcileAction::RequeueAfter(wait.max(Duration::from_millis(100)))
    }

    /// Drops everything `key` holds; Services waiting for an address get
    /// another try when one was freed.
    fn forget(&self, st: &mut State, key: &SvcKey) {
        let freed = st.ipam.release(key);
        let had_ports = st.ports.ports_of(key).next().is_some();
        st.ports.release(key);
        st.waiting.remove(key);
        let State {
            ipam, announcers, ..
        } = &mut *st;
        announcers.retain(|ip, _| ipam.holders(*ip).next().is_some());
        if !freed.is_empty() || had_ports {
            let waiting = core::mem::take(&mut st.waiting);
            self.enqueue(waiting);
        }
    }

    /// Plans `svc` (allocating, or keeping its addresses).
    fn plan(&self, st: &mut State, svc: &Service) -> Desired {
        let key = lbsvc::key(svc);
        let mut d = Desired {
            ingress: Vec::new(),
            announced: BTreeMap::new(),
            failure: None,
            moved: Vec::new(),
        };
        match self.cfg.mode {
            LbMode::Off => {}
            LbMode::NodeIp => match lbsvc::ports(svc) {
                Err(m) => {
                    st.ports.release(&key);
                    d.failure = Some((REASON_INVALID, m));
                }
                Ok(ports) => match st.ports.claim(&key, &ports) {
                    Err(e) => d.failure = Some((REASON_ALLOCATION_FAILED, e.to_string())),
                    Ok(()) => {
                        let local = (svc.spec.external_traffic_policy == "Local")
                            .then(|| self.local_nodes(svc));
                        d.ingress = nodeip::ingress(
                            &self.node_views(),
                            lbsvc::family_policy(svc),
                            local.as_ref(),
                        );
                    }
                },
            },
            LbMode::L2 => {
                match lbsvc::request(svc) {
                    Err(m) => {
                        st.ipam.release(&key);
                        d.failure = Some((REASON_INVALID, m));
                    }
                    Ok(req) => match st.ipam.assign(&req, &lbsvc::status_ips(svc)) {
                        Ok(ips) => d.ingress = ips,
                        Err(e) => d.failure = Some((REASON_ALLOCATION_FAILED, e.to_string())),
                    },
                }
                let State {
                    ipam, announcers, ..
                } = &mut *st;
                announcers.retain(|ip, _| ipam.holders(*ip).next().is_some());
                self.plan_announcers(st, svc, &mut d);
            }
        }
        if d.failure.is_some() {
            st.waiting.insert(key);
        } else {
            st.waiting.remove(&key);
        }
        d
    }

    /// Picks (or keeps) the announcing node of each of `d.ingress`.
    fn plan_announcers(&self, st: &mut State, svc: &Service, d: &mut Desired) {
        let nodes = self.node_views();
        let base = self.announce_candidates(st, &nodes);
        let named = announced_by(svc);
        let key = lbsvc::key(svc);
        for ip in d.ingress.clone() {
            let local = |s: &Service| {
                (s.spec.external_traffic_policy == "Local").then(|| self.local_nodes(s))
            };
            let locals: Vec<Option<BTreeSet<String>>> = st
                .ipam
                .holders(ip)
                .map(|holder| {
                    if *holder == key {
                        local(svc)
                    } else {
                        // A holder missing from the cache is on its way out
                        // and narrows nothing.
                        self.svcs
                            .get(&holder.namespace, &holder.name)
                            .and_then(|s| local(&s))
                    }
                })
                .collect();
            let cands = candidates(&base, &base, locals.iter().map(Option::as_ref));
            let current = st.announcers.get(&ip).or_else(|| named.get(&ip)).cloned();
            match choose(ip, current.as_deref(), &cands) {
                Some(n) => {
                    if st.announcers.get(&ip) != Some(&n) {
                        st.announcers.insert(ip, n.clone());
                        d.moved.push(ip);
                    }
                    d.announced.insert(ip, n);
                }
                None => {
                    if st.announcers.remove(&ip).is_some() {
                        d.moved.push(ip);
                    }
                }
            }
        }
    }

    async fn sync(
        &self,
        st: &mut State,
        ns: &str,
        name: &str,
    ) -> Result<ReconcileAction, ControllerError> {
        let key = SvcKey::new(ns, name);
        let Some(svc) = self.svcs.get(ns, name) else {
            self.forget(st, &key);
            return Ok(ReconcileAction::Done);
        };
        if self.cfg.mode == LbMode::Off || !lbsvc::wants_addresses(&svc) {
            self.forget(st, &key);
            if lbsvc::is_owned(&svc) {
                self.cleanup(&svc).await?;
            }
            return Ok(ReconcileAction::Done);
        }
        let before = lbsvc::status_ips(&svc);
        let before_named = announced_by(&svc);
        let d = self.plan(st, &svc);
        let others: BTreeSet<SvcKey> = d
            .moved
            .iter()
            .flat_map(|ip| st.ipam.holders(*ip).cloned())
            .filter(|k| *k != key)
            .collect();
        let freed = before.iter().any(|ip| !d.ingress.contains(ip));
        self.write(&svc, &d).await?;
        self.enqueue(others);
        if freed {
            let waiting = core::mem::take(&mut st.waiting);
            self.enqueue(waiting.into_iter().filter(|k| *k != key));
        }
        self.report(&svc, &before, &before_named, &d);
        Ok(if d.failure.is_some() {
            ReconcileAction::RequeueAfter(RETRY_AFTER)
        } else {
            ReconcileAction::Done
        })
    }

    /// Writes the finalizers and announcement annotation, then the status.
    async fn write(&self, svc: &SvcObj, d: &Desired) -> Result<(), ControllerError> {
        let mut obj = svc.clone();
        let mut meta_changed = lbsvc::add_finalizers(&mut obj);
        let want = (!d.announced.is_empty()).then(|| lbsvc::format_announced_by(&d.announced));
        let have = obj
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(ANNOTATION_ANNOUNCED_BY))
            .cloned();
        if want != have {
            let ann = obj.metadata.annotations.get_or_insert_with(BTreeMap::new);
            match want {
                Some(v) => {
                    ann.insert(ANNOTATION_ANNOUNCED_BY.to_owned(), v);
                }
                None => {
                    ann.remove(ANNOTATION_ANNOUNCED_BY);
                }
            }
            meta_changed = true;
        }
        if meta_changed {
            obj = self
                .ctx
                .sink
                .update_typed(&self.ctx.request, &obj, &UpdateOptions::default())
                .await?;
        }
        let ingress = ingress_of(&d.ingress);
        if obj.status.load_balancer.ingress != ingress {
            obj.status.load_balancer.ingress = ingress;
            self.ctx
                .sink
                .update_status(&self.ctx.request, &obj, &UpdateOptions::default())
                .await?;
        }
        Ok(())
    }

    /// Clears the status, then removes the annotation and the finalizers.
    async fn cleanup(&self, svc: &SvcObj) -> Result<(), ControllerError> {
        let mut obj = svc.clone();
        let had = lbsvc::status_ips(&obj);
        if !obj.status.load_balancer.ingress.is_empty() {
            obj.status.load_balancer.ingress.clear();
            obj = self
                .ctx
                .sink
                .update_status(&self.ctx.request, &obj, &UpdateOptions::default())
                .await?;
        }
        if let Some(a) = obj.metadata.annotations.as_mut() {
            a.remove(ANNOTATION_ANNOUNCED_BY);
        }
        lbsvc::remove_finalizers(&mut obj);
        self.ctx
            .sink
            .update_typed(&self.ctx.request, &obj, &UpdateOptions::default())
            .await?;
        if !had.is_empty() {
            self.event(
                svc,
                "Normal",
                REASON_RELEASED,
                format!("Released IP {}", quoted(&had)),
            );
        }
        Ok(())
    }

    fn report(
        &self,
        svc: &SvcObj,
        before: &[IpAddr],
        before_named: &BTreeMap<IpAddr, String>,
        d: &Desired,
    ) {
        if let Some((reason, msg)) = &d.failure {
            self.event(svc, "Warning", reason, msg.clone());
        }
        if !d.ingress.is_empty() && d.ingress != before {
            let msg = format!("Assigned IP {}", quoted(&d.ingress));
            self.event(svc, "Normal", REASON_IP_ALLOCATED, msg);
        }
        if self.cfg.mode != LbMode::L2 {
            return;
        }
        for ip in &d.ingress {
            let was = before_named.get(ip);
            if let Some(n) = d.announced.get(ip) {
                if was != Some(n) {
                    let msg = format!("announcing {ip} from node {n:?} with protocol \"layer2\"");
                    self.event(svc, "Normal", REASON_NODE_ASSIGNED, msg);
                }
            } else if was.is_some() || !before.contains(ip) {
                let msg = format!(
                    "no node can announce {ip}: none is alive, not excluded from external load \
                     balancers and (externalTrafficPolicy: Local) running a ready endpoint; it \
                     is unreachable until one is"
                );
                self.event(svc, "Warning", REASON_NO_ANNOUNCER, msg);
            }
        }
    }

    fn event(&self, svc: &SvcObj, type_: &str, reason: &str, msg: String) {
        self.ctx.emit_event(
            CONTROLLER_NAME,
            object_ref::<Service>(svc),
            type_,
            reason,
            msg,
        );
    }
}

impl<C, S> Reconciler<ObjectKey> for ServiceLbController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        let mut st = self.state.lock().await;
        if self.reprime.swap(false, Ordering::AcqRel) {
            self.prime(&mut st);
        }
        if key.namespace().is_empty() {
            return Ok(if key.name() == PASS_KEY {
                self.pass(&mut st)
            } else {
                ReconcileAction::Done
            });
        }
        self.sync(&mut st, key.namespace(), key.name()).await
    }
}

fn port_book(cfg: &ServiceLbConfig) -> PortBook {
    PortBook::new(
        cfg.reserved_ports.clone(),
        cfg.node_port_range.into_iter().collect(),
    )
}

fn announced_by(svc: &Service) -> BTreeMap<IpAddr, String> {
    svc.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANNOTATION_ANNOUNCED_BY))
        .map(|v| lbsvc::parse_announced_by(v))
        .unwrap_or_default()
}

/// `status.loadBalancer.ingress` for `ips` (`ipMode: VIP`: kube-proxy
/// answers on the address itself).
#[must_use]
pub fn ingress_of(ips: &[IpAddr]) -> Vec<LoadBalancerIngress> {
    ips.iter()
        .map(|ip| LoadBalancerIngress {
            ip: ip.to_string(),
            ip_mode: Some("VIP".to_owned()),
            ..LoadBalancerIngress::default()
        })
        .collect()
}

/// MetalLB's `["a", "b"]` spelling.
fn quoted(ips: &[IpAddr]) -> String {
    let inner: Vec<String> = ips
        .iter()
        .map(|ip| format!("{:?}", ip.to_string()))
        .collect();
    format!("[{}]", inner.join(", "))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ingress_entries_are_vip_mode() {
        let ips: Vec<IpAddr> = vec!["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()];
        let ing = ingress_of(&ips);
        assert_eq!(ing.len(), 2);
        assert!(ing.iter().all(|i| i.ip_mode.as_deref() == Some("VIP")));
        assert_eq!(quoted(&ips), r#"["10.0.0.1", "fd00::1"]"#);
    }
}
