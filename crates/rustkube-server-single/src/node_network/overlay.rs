//! The overlay half of the node network: per-peer overlay planning, the
//! blocking device / neighbour / FDB / reply-path passes, and publishing this
//! node's vtep MAC on its Node ([`crate::pod_overlay`]).

use std::net::Ipv4Addr;

use rk_client_api::{Bytes, NamespaceScope, PatchBody, PatchOptions, RequestContext, RkClient};
use rk_cni::overlay::MacAddr;
use rk_kubelet::api::NodeObj;

use super::{
    Applied, GatewayRoute, HostRoute, NodeNetworkConfig, OnLink, Onlink, PeerNode, PeerPlan,
    RTPROT_RUSTKUBE,
};
use crate::config::Ipv4Cidr;
use crate::log;
use crate::pod_overlay::{self, OverlayKernel, OverlayPeer, PodNetworkBackend};

/// Whether `backend` sends a peer whose InternalIP is `link` through the
/// overlay (`None`: neither way works).
pub(super) const fn wants_overlay(backend: PodNetworkBackend, link: OnLink) -> Option<bool> {
    match (backend, link) {
        (_, OnLink::Unreachable | OnLink::Local)
        | (PodNetworkBackend::HostGw, OnLink::Gateway(_)) => None,
        (PodNetworkBackend::HostGw | PodNetworkBackend::Auto, OnLink::Direct) => Some(false),
        (PodNetworkBackend::Vxlan, _) | (PodNetworkBackend::Auto, OnLink::Gateway(_)) => Some(true),
    }
}

/// Plans `p` through the overlay (or as pending / a problem).
pub(super) fn plan_overlay_peer(
    plan: &mut PeerPlan,
    p: &PeerNode,
    cidr: Ipv4Cidr,
    ip: Ipv4Addr,
    backend: PodNetworkBackend,
    overlay: Option<Onlink>,
) {
    let Some(o) = overlay else {
        plan.problems.push((
            p.name.clone(),
            format!(
                "default pod network: cannot reach peer node {}'s pods ({cidr}) through the \
                 {backend} overlay: this node has no overlay device (see the node-network vxlan \
                 errors)",
                p.name
            ),
        ));
        return;
    };
    let Some(mac) = p.vtep_mac.as_deref().and_then(pod_overlay::parse_mac) else {
        // Not up yet (or host-gw there): no broken route meanwhile.
        plan.pending.push(p.name.clone());
        return;
    };
    plan.routes.push(GatewayRoute {
        dst: cidr.addr,
        dst_len: cidr.prefix,
        via: ip,
        onlink: Some(o),
    });
    plan.overlay.push(OverlayPeer {
        dst: cidr.addr,
        dst_len: cidr.prefix,
        node_ip: ip,
        mac,
        name: p.name.clone(),
    });
}

/// This node's overlay address: its Node's IPv4 InternalIP, or for a
/// route-only API server (no Node) its explicit
/// [`NodeNetworkConfig::underlay`] (F-209), only when that is an address of
/// this host: a VIP, load balancer or NAT address is refused, never
/// replaced by a guess the workers would not know.
pub(super) fn overlay_local(
    cfg: &NodeNetworkConfig,
    peers: &[PeerNode],
    routes: &[HostRoute],
) -> Result<Ipv4Addr, String> {
    if cfg.node_name.is_empty() {
        let Some(ip) = cfg.underlay else {
            return Err(
                "vxlan: this API server publishes no IPv4 address in default/kubernetes \
                        (--advertise-host, else --bind-addr / --node-ip; the vxlan overlay is \
                        IPv4-only): overlay to workers disabled"
                    .to_owned(),
            );
        };
        if pod_overlay::underlay_index(ip, routes).is_none() {
            return Err(format!(
                "vxlan: {ip}, the address this API server publishes in default/kubernetes \
                 (--advertise-host), is not an address of this host (a VIP, load balancer or \
                 NAT address?): overlay to workers disabled; advertise this host's own address"
            ));
        }
        return Ok(ip);
    }
    peers
        .iter()
        .find(|p| p.name == cfg.node_name)
        .and_then(|p| p.internal_ip)
        .ok_or_else(|| {
            format!(
                "vxlan: Node {} has no IPv4 InternalIP yet: no overlay device",
                cfg.node_name
            )
        })
}

/// Ensures this node's overlay device (blocking); `None` when it has none.
pub(super) fn ensure_overlay(
    cfg: &NodeNetworkConfig,
    peers: &[PeerNode],
    routes: &[HostRoute],
    out: &mut Applied,
) -> Option<Onlink> {
    let local = match overlay_local(cfg, peers, routes) {
        Ok(ip) => ip,
        Err(e) => {
            out.errors.push(e);
            return None;
        }
    };
    let dev = pod_overlay::ensure_device(&cfg.vxlan, local, routes);
    out.errors.extend(dev.errors);
    if dev.created {
        out.changed += 1;
    }
    let oif = dev.index?;
    out.overlay_mtu = dev.mtu;
    out.vtep_mac = Some(pod_overlay::vtep_mac(local));
    Some(Onlink { oif, src: local })
}

/// Reconciles the overlay neighbours, FDB and reply path (blocking).
pub(super) fn apply_overlay_entries(
    cfg: &NodeNetworkConfig,
    own: Option<Ipv4Cidr>,
    overlay: Option<Onlink>,
    peers: &[OverlayPeer],
    routes: &[HostRoute],
    out: &mut Applied,
) {
    let (neighs, fdb, rules) = match pod_overlay::read_state() {
        Ok(state) => state,
        Err(e) => {
            out.errors.push(format!("vxlan: {e}"));
            return;
        }
    };
    let kernel = OverlayKernel {
        neighs: &neighs,
        fdb: &fdb,
        routes,
        rules: &rules,
    };
    let index = overlay.map(|o| o.oif);
    let own_pods = own.filter(|_| !cfg.node_name.is_empty());
    let d = pod_overlay::diff_overlay(peers, index, own_pods, &kernel, RTPROT_RUSTKUBE);
    let (n, errors) = pod_overlay::apply_diff(&d, index, RTPROT_RUSTKUBE);
    out.changed += n;
    out.errors.extend(errors);
}

/// What this node's Node shows: the published vtep MAC and backend.
pub type Published = (Option<String>, Option<String>);

/// The annotation patch this node owes, given what its Node shows and its
/// device's MAC this pass. `None`: up to date (or the overlay device failed:
/// annotations left as they are).
#[must_use]
pub fn vtep_annotation_patch(
    backend: PodNetworkBackend,
    published: &Published,
    mac: Option<MacAddr>,
) -> Option<String> {
    let (pub_mac, pub_backend) = published;
    if backend.uses_overlay() {
        let mac = mac?;
        let fresh = pub_mac.as_deref().and_then(pod_overlay::parse_mac) == Some(mac)
            && pub_backend.as_deref() == Some(backend.as_str());
        (!fresh).then(|| pod_overlay::annotation_patch(backend, Some(mac)))
    } else {
        (pub_mac.is_some() || pub_backend.is_some())
            .then(|| pod_overlay::annotation_patch(backend, None))
    }
}

/// Publishes (or withdraws) this node's vtep MAC on its Node.
pub(super) async fn publish_vtep<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &NodeNetworkConfig,
    published: &Published,
    mac: Option<MacAddr>,
) {
    let Some(patch) = vtep_annotation_patch(cfg.backend, published, mac) else {
        return;
    };
    let res = Box::pin(client.patch_typed::<NodeObj>(
        ctx,
        NamespaceScope::Cluster,
        &cfg.node_name,
        PatchBody::merge_patch(Bytes::from(patch)),
        &PatchOptions::default(),
    ))
    .await;
    match res {
        Ok(_) => log::info(
            "node-network",
            "vtep_published",
            format!(
                "node={} backend={} vtep_mac={}",
                log::quote_value(&cfg.node_name),
                cfg.backend,
                mac.map_or_else(|| "-".to_owned(), pod_overlay::format_mac)
            ),
        ),
        Err(e) => log::warn(
            "node-network",
            "vtep_publish_failed",
            format!(
                "node={} error={}",
                log::quote_value(&cfg.node_name),
                log::quote_value(&e.to_string())
            ),
        ),
    }
}
