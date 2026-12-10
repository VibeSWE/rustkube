//! API servers without a Node on the VXLAN overlay (F-209).
//!
//! A route-only API server (an HA voter or a `--disable-agent` server, no
//! Node, no pods: [`super::route_only_config`]) runs the overlay device on
//! the address `default/kubernetes` publishes for it
//! ([`super::NodeNetworkConfig::underlay`], checked by
//! [`super::overlay::overlay_local`]) and routes every worker's pod CIDR
//! through it like any node. The workers cannot learn its vtep MAC from a
//! Node annotation. Instead they take an IPv4 address of `default/kubernetes`
//! (kept live by the apiserver lease reconciler, F-153b) as an API server
//! VTEP when no Node claims it, it is not their own, and it carries a VTEP
//! record ([`pod_overlay::VtepAdvert`]) with THEIR VNI and UDP port. Its MAC
//! is [`pod_overlay::vtep_mac`] of that address, and it gets the
//! neighbour, FDB and reply-path entries of an overlay peer. It gets no pod
//! route, since it has no pods.
//!
//! Without the reply path, a pod's answer to an API server request (webhook,
//! aggregated API, `pods/proxy`) leaves on the underlay with a pod source,
//! and a strict `rp_filter` on the API server drops it.
//!
//! The record fails safe. With the reply path, pod→API traffic (the
//! kubernetes Service DNATs to these addresses) goes through the tunnel
//! too, so an API server whose overlay is not up, or runs on another VNI or
//! port, would swallow it. Without a matching record the address gets no
//! entries (pod→API traffic stays on the underlay) and a deduped Warning
//! Event. An address that leaves `default/kubernetes` or loses its record
//! loses its entries on the next pass (diffed like any peer).

use std::net::Ipv4Addr;

use rk_api_core::Endpoints;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_controller_manager::Kube;

use super::{Applied, HostRoute, NodeNetworkConfig, Onlink, PeerNode, RTPROT_RUSTKUBE, on_link};
use crate::pod_overlay::{
    self, ANNOTATION_VXLAN_VTEP_PEERS, ANNOTATION_VXLAN_VTEPS, OverlayPeer, VtepRecord,
    parse_vtep_peers, parse_vteps, vtep_peers_all_overflowed,
};

/// One API server address `default/kubernetes` publishes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApiServer {
    /// Its address (the VTEP address when it runs the overlay).
    pub ip: Ipv4Addr,
    /// Its published VTEP record (`None`: no overlay up there).
    pub vtep: Option<VtepRecord>,
    /// F-248: whether it routes back to this node.
    pub routes_back: RoutesBack,
}

/// F-248: whether an API server publishes a return route to this node
/// ([`ANNOTATION_VXLAN_VTEP_PEERS`]).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RoutesBack {
    /// It publishes no list (an older binary): trusted on its record alone.
    #[default]
    Unlisted,
    /// Its list names this node's InternalIP.
    Yes,
    /// Its list (possibly empty) does not name it: not yet (it has not seen
    /// this node's VTEP annotation, or has no route to its pods).
    No,
    /// F-258 (RC8-02): its list did not fit the published annotation
    /// ([`crate::pod_overlay::PEERS_OVERFLOW`]): its return path to this
    /// node cannot be confirmed, so it stays on the underlay (like
    /// [`Self::No`], never trusted on its record alone).
    Unconfirmed,
}

/// Every IPv4 address `default/kubernetes` publishes (sorted, deduped), with
/// its [`ANNOTATION_VXLAN_VTEPS`] record. A record is trusted only for a
/// listed address; records of other addresses are ignored.
#[must_use]
pub fn published_api_servers(ep: &Endpoints) -> Vec<ApiServer> {
    published_api_servers_for(ep, None)
}

/// [`published_api_servers`] for the node whose InternalIP is `own`
/// (F-248: [`ApiServer::routes_back`]; `None`: unknown, never listed).
#[must_use]
pub(super) fn published_api_servers_for(ep: &Endpoints, own: Option<Ipv4Addr>) -> Vec<ApiServer> {
    let annotations = ep.metadata.annotations.as_ref();
    let records = annotations
        .and_then(|a| a.get(ANNOTATION_VXLAN_VTEPS))
        .map(|s| parse_vteps(s))
        .unwrap_or_default();
    let peers_value = annotations.and_then(|a| a.get(ANNOTATION_VXLAN_VTEP_PEERS));
    let all_overflowed = peers_value.is_some_and(|s| vtep_peers_all_overflowed(s));
    let peers = peers_value.map(|s| parse_vtep_peers(s)).unwrap_or_default();
    let routes_back = |ip: &Ipv4Addr| {
        if all_overflowed {
            return RoutesBack::Unconfirmed;
        }
        match peers.get(ip) {
            None => RoutesBack::Unlisted,
            Some(None) => RoutesBack::Unconfirmed,
            Some(Some(listed)) if own.is_some_and(|o| listed.contains(&o)) => RoutesBack::Yes,
            Some(Some(_)) => RoutesBack::No,
        }
    };
    let mut ips: Vec<Ipv4Addr> = ep
        .subsets
        .iter()
        .flat_map(|s| s.addresses.iter())
        .filter_map(|a| a.ip.parse().ok())
        .collect();
    ips.sort_unstable();
    ips.dedup();
    ips.into_iter()
        .map(|ip| ApiServer {
            ip,
            vtep: records.get(&ip).copied(),
            routes_back: routes_back(&ip),
        })
        .collect()
}

/// [`plan_api_servers`]: the overlay entries, and `(peer, message)`
/// problems for API servers kept on the underlay.
pub type ApiServerPlan = (Vec<OverlayPeer>, Vec<(String, String)>);

/// The overlay entries this node owes the API servers without a Node
/// (`api_servers`: [`published_api_servers`]). There are entries only on a
/// node with a Node of its own and a device up (`overlay`), for each address
/// that meets all of these:
/// * no Node claims it and it is not this node's;
/// * the backend sends it through the overlay (`vxlan`, or off-link in
///   `auto`);
/// * it advertises this node's own VNI and port;
/// * F-248: it routes back to this node ([`RoutesBack::Yes`], or
///   [`RoutesBack::Unlisted`] for an older binary). Until then it stays on
///   the underlay, without a problem: a voter that has not yet seen this
///   node's VTEP annotation has no route to its pods, and its replies to
///   pod -> API traffic through the overlay would be lost. F-258: so does a
///   voter whose list overflowed ([`RoutesBack::Unconfirmed`]; the voter
///   warns about it).
///
/// An address that passes the first two but has no record, or a different
/// one, is a problem and gets no entries.
#[must_use]
pub fn plan_api_servers(
    cfg: &NodeNetworkConfig,
    api_servers: &[ApiServer],
    peers: &[PeerNode],
    routes: &[HostRoute],
    overlay: Option<Onlink>,
) -> ApiServerPlan {
    let mut plan = ApiServerPlan::default();
    let Some(own) = overlay.filter(|_| !cfg.node_name.is_empty()) else {
        return plan;
    };
    let mine = VtepRecord::of(&cfg.vxlan);
    let candidates = api_servers
        .iter()
        .filter(|s| s.ip != own.src && !peers.iter().any(|p| p.internal_ip == Some(s.ip)))
        .filter(|s| {
            super::wants_overlay(cfg.backend, on_link(s.ip, routes, RTPROT_RUSTKUBE)) == Some(true)
        });
    for s in candidates {
        let ip = s.ip;
        let name = format!("api-server {ip}");
        let why = match s.vtep {
            Some(r)
                if r == mine
                    && matches!(s.routes_back, RoutesBack::No | RoutesBack::Unconfirmed) =>
            {
                continue;
            }
            Some(r) if r == mine => {
                plan.0.push(OverlayPeer {
                    dst: ip,
                    dst_len: 32,
                    node_ip: ip,
                    mac: pod_overlay::vtep_mac(ip),
                    name,
                });
                continue;
            }
            Some(r) => format!(
                "runs its VXLAN overlay on VNI {} UDP port {}, this node on VNI {} port {}",
                r.vni, r.port, mine.vni, mine.port
            ),
            None => "advertises no VXLAN overlay in default/kubernetes (not up yet, refused, or \
                     another backend there)"
                .to_owned(),
        };
        plan.1.push((
            name,
            format!(
                "default pod network: API server {ip} {why}: no overlay entries for it (pod to \
                 API traffic stays on the underlay), so its webhooks, aggregated APIs and \
                 pods/proxy may not reach pods on this node; give both the same --vxlan-vni and \
                 --vxlan-port"
            ),
        ));
    }
    plan
}

/// The VTEP record a route-only API server advertises after pass `a`
/// ([`pod_overlay::VtepAdvert`]): only when its device came up AND its
/// overlay entries and pod routes were installed without an error.
#[must_use]
pub(super) fn advert_record(cfg: &NodeNetworkConfig, a: &Applied) -> Option<VtepRecord> {
    (cfg.node_name.is_empty() && cfg.backend.uses_overlay() && a.overlay_ready)
        .then(|| VtepRecord::of(&cfg.vxlan))
}

/// F-248: the Nodes a route-only API server routes back to after pass `a`:
/// its routed peers while it advertises a record ([`advert_record`]),
/// none otherwise.
#[must_use]
pub(super) fn advert_peers(cfg: &NodeNetworkConfig, a: &Applied) -> Vec<Ipv4Addr> {
    if advert_record(cfg, a).is_some() {
        a.routed_peers.clone()
    } else {
        Vec::new()
    }
}

/// Hands pass `a`'s VTEP record and routed peers to this voter's
/// [`pod_overlay::VtepAdvert`] (F-209, F-248). The peers go first: a
/// shrunk set is never published after the record it belongs with.
///
/// A peer leaves the set when this voter removes its return route, which
/// it does once that Node is gone, withdrew its own VTEP annotation (its
/// overlay is down first), moved to another VNI / port (its entries for
/// this voter go too: the record no longer matches), or, under `auto`,
/// became on-link (it sees this voter on-link too); this voter's own
/// failure withdraws the record. Known residuals, recovered by the
/// worker's next pass and F-237's conntrack eviction: a Node deleted while
/// its agent runs (`kubectl delete node` before it re-registers) keeps
/// this voter's entries while the replies arrive on its underlay; and an
/// asymmetric on-link view under `auto` (different prefix lengths on the
/// two hosts) has this voter answer directly while the worker still sends
/// through the overlay. Either way a strict `rp_filter` drops the replies
/// until the worker's view catches up.
pub(super) fn advertise(cfg: &NodeNetworkConfig, a: &Applied) {
    if let Some(adv) = &cfg.advert {
        adv.set_peers(advert_peers(cfg, a));
        adv.set(advert_record(cfg, a));
    }
}

/// Reads [`published_api_servers_for`] (`own`: this node's InternalIP) for a node with a Node on an overlay
/// backend (`None`: not needed, or the read failed: keep what the last pass
/// used, so a transient error never removes a working reply path).
pub(super) async fn fetch_api_servers<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &NodeNetworkConfig,
    own: Option<Ipv4Addr>,
) -> Option<Vec<ApiServer>> {
    if cfg.node_name.is_empty() || !cfg.backend.uses_overlay() {
        return None;
    }
    let got = Box::pin(client.get_typed::<Kube<Endpoints>>(
        ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "kubernetes",
        &GetOptions::default(),
    ))
    .await;
    match got {
        Ok(ep) => Some(published_api_servers_for(&ep.0, own)),
        Err(e) if e.is_not_found() => Some(Vec::new()),
        Err(e) => {
            crate::log::warn(
                "node-network",
                "api_servers_unknown",
                format!(
                    "node={} error={}",
                    crate::log::quote_value(&cfg.node_name),
                    crate::log::quote_value(&e.to_string())
                ),
            );
            None
        }
    }
}

#[cfg(test)]
#[path = "api_servers_tests.rs"]
mod tests;
