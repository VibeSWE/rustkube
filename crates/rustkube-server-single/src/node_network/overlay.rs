//! The overlay half of the node network: per-peer overlay planning, the
//! blocking device / neighbour / FDB / reply-path passes, and publishing this
//! node's vtep MAC on its Node ([`crate::pod_overlay`]).

use std::borrow::Cow;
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
use crate::pod_overlay::{self, OverlayKernel, OverlayPeer, PodNetworkBackend, VxlanSettings};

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

/// Peers whose published VXLAN identity ([`pod_overlay::ANNOTATION_VXLAN`])
/// differs from this node's: planned without their vtep MAC (so never an
/// overlay route; a direct host-gw route in `auto` is unaffected), with the
/// problem to report when they needed the overlay ([`flag_mismatches`]).
/// A peer without the annotation (an older node) is taken as matching.
pub(super) fn vxlan_mismatches<'a>(
    cfg: &NodeNetworkConfig,
    peers: &'a [PeerNode],
) -> (Cow<'a, [PeerNode]>, Vec<(String, String)>) {
    if !cfg.backend.uses_overlay() {
        return (Cow::Borrowed(peers), Vec::new());
    }
    let ours = (cfg.vxlan.vni, cfg.vxlan.port);
    let bad: Vec<(String, String)> = peers
        .iter()
        .filter(|p| p.name != cfg.node_name)
        .filter_map(|p| {
            let theirs = p.vxlan.as_deref().and_then(pod_overlay::parse_vxlan_id)?;
            (theirs != ours).then(|| (p.name.clone(), mismatch_problem(&p.name, theirs, ours)))
        })
        .collect();
    if bad.is_empty() {
        return (Cow::Borrowed(peers), bad);
    }
    let planned = peers
        .iter()
        .map(|p| {
            let mut p = p.clone();
            if bad.iter().any(|(n, _)| *n == p.name) {
                p.vtep_mac = None;
            }
            p
        })
        .collect();
    (Cow::Owned(planned), bad)
}

/// The stable (deduplicated per peer) problem text of a VNI/port mismatch.
fn mismatch_problem(peer: &str, theirs: (u32, u16), ours: (u32, u16)) -> String {
    format!(
        "default pod network: peer node {peer} runs VXLAN VNI {} / UDP port {}, this node VNI {} \
         / UDP port {}: no overlay route to its pods (VXLAN packets between them would be \
         dropped); give every node the same --vxlan-vni / --vxlan-port (the control plane \
         publishes its own in kube-system/rustkube-node-config)",
        theirs.0, theirs.1, ours.0, ours.1
    )
}

/// Turns the mismatched peers the plan left pending (they needed the
/// overlay) into problems.
pub(super) fn flag_mismatches(out: &mut Applied, mismatched: Vec<(String, String)>) {
    for (name, msg) in mismatched {
        if let Some(i) = out.pending.iter().position(|p| *p == name) {
            out.pending.remove(i);
            out.problems.push((name, msg));
        }
    }
}

/// Ensures this node's overlay device (blocking); `None` when it has none.
pub(super) fn ensure_overlay(
    cfg: &NodeNetworkConfig,
    peers: &[PeerNode],
    routes: &[HostRoute],
    out: &mut Applied,
) -> Option<Onlink> {
    let own_ip = peers
        .iter()
        .find(|p| !cfg.node_name.is_empty() && p.name == cfg.node_name)
        .and_then(|p| p.internal_ip);
    let Some(local) = own_ip else {
        out.errors.push(if cfg.node_name.is_empty() {
            "vxlan: a route-only peer (--disable-agent) does not run the overlay yet: host-gw \
             routes only"
                .to_owned()
        } else {
            format!(
                "vxlan: Node {} has no IPv4 InternalIP yet: no overlay device",
                cfg.node_name
            )
        });
        return None;
    };
    record_device(
        out,
        pod_overlay::ensure_device(&cfg.vxlan, local, routes),
        local,
    )
}

/// Records one [`pod_overlay::ensure_device`] outcome for this node's
/// `local` address. A device that did not come up (refused for a port clash
/// or a foreign device, or its creation failed: no vxlan module, the
/// InternalIP not an address of this host...) is [`Applied::overlay_failed`]:
/// with `auto` the conflist is still written (F-197, [`super::conflist::pass_mtu`]).
pub(super) fn record_device(
    out: &mut Applied,
    dev: pod_overlay::DeviceOutcome,
    local: Ipv4Addr,
) -> Option<Onlink> {
    out.errors.extend(dev.errors);
    out.overlay_failed = dev.index.is_none();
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

/// What this node's Node shows: the published vtep MAC, backend and VXLAN
/// identity.
pub type Published = (Option<String>, Option<String>, Option<String>);

/// The annotation patch this node owes, given what its Node shows and its
/// device's MAC this pass. `None`: up to date (or the overlay device failed:
/// annotations left as they are).
#[must_use]
pub fn vtep_annotation_patch(
    backend: PodNetworkBackend,
    vxlan: &VxlanSettings,
    published: &Published,
    mac: Option<MacAddr>,
) -> Option<String> {
    let (pub_mac, pub_backend, pub_vxlan) = published;
    if backend.uses_overlay() {
        let mac = mac?;
        let fresh = pub_mac.as_deref().and_then(pod_overlay::parse_mac) == Some(mac)
            && pub_backend.as_deref() == Some(backend.as_str())
            && pub_vxlan.as_deref() == Some(pod_overlay::format_vxlan_id(vxlan).as_str());
        (!fresh).then(|| pod_overlay::annotation_patch(backend, vxlan, Some(mac)))
    } else {
        (pub_mac.is_some() || pub_backend.is_some() || pub_vxlan.is_some())
            .then(|| pod_overlay::annotation_patch(backend, vxlan, None))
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
    let Some(patch) = vtep_annotation_patch(cfg.backend, &cfg.vxlan, published, mac) else {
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
