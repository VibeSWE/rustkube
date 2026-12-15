//! The overlay half of the node network: per-peer overlay planning, the
//! blocking device / neighbour / FDB / reply-path passes, and publishing this
//! node's vtep MAC on its Node ([`crate::pod_overlay`]).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use rk_api_core::Event;
use rk_client_api::{
    Bytes, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RequestContext, ResourceObject,
    RkClient,
};
use rk_cni::overlay::MacAddr;
use rk_controller_manager::Kube;
use rk_kubelet::api::NodeObj;

use super::{
    Applied, GatewayRoute, HostRoute, NodeNetworkConfig, OnLink, Onlink, PeerNode, PeerPlan,
    REASON_POD_OVERLAY_DEVICE_NOT_OWNED, RTPROT_RUSTKUBE,
};
use crate::config::Ipv4Cidr;
use crate::log;
use crate::node_ipam::post_node_event;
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

/// Peers whose published VXLAN identity ([`pod_overlay::ANNOTATION_VXLAN`])
/// differs from this node's: planned without their vtep MAC (so never an
/// overlay route; a direct host-gw route in `auto` is unaffected), with the
/// problem to report when they needed the overlay ([`flag_mismatches`]).
/// A peer without the annotation (an older node) is taken as matching; a
/// malformed one (D 6/7 c) is a mismatch: its identity is unknown.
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
            let raw = p.vxlan.as_deref()?;
            let Some(theirs) = pod_overlay::parse_vxlan_id(raw) else {
                return Some((p.name.clone(), malformed_problem(&p.name, raw)));
            };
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
         dropped); give every node that runs the overlay, the control plane included, the \
         same --vxlan-vni / --vxlan-port",
        theirs.0, theirs.1, ours.0, ours.1
    )
}

#[cold]
#[inline(never)]
fn malformed_problem(peer: &str, raw: &str) -> String {
    format!(
        "default pod network: peer node {peer} publishes an invalid {} annotation {:?} (want \
         <vni>/<udp-port>): its VXLAN identity is unknown, so no overlay route to its pods; \
         restart its agent to republish it",
        pod_overlay::ANNOTATION_VXLAN,
        raw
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
    let local = match overlay_local(cfg, peers, routes) {
        Ok(ip) => ip,
        Err(e) => {
            out.errors.push(e);
            return None;
        }
    };
    record_device(
        out,
        pod_overlay::ensure_device(&cfg.vxlan, local, routes),
        &cfg.vxlan.device,
        local,
    )
}

/// Records one [`pod_overlay::ensure_device`] outcome for this node's
/// `device` on its `local` address. A device that did not come up (refused for a port clash
/// or a foreign device, or its creation failed: no vxlan module, the
/// InternalIP not an address of this host...) is [`Applied::overlay_failed`]:
/// with `auto` the conflist is still written (F-197, [`super::conflist::pass_mtu`]).
pub(super) fn record_device(
    out: &mut Applied,
    dev: pod_overlay::DeviceOutcome,
    device: &str,
    local: Ipv4Addr,
) -> Option<Onlink> {
    out.errors.extend(dev.errors);
    out.device_refused = dev.foreign.map(|m| (device.to_owned(), m));
    out.device_plan_refused = dev.refused;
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
    if let Some(own) = own_pods {
        evict_moved_flows(own, &reply_path_moves(&d));
    }
}

/// F-237: the peer IPs whose reply-path `/32` (pod-sourced traffic to them
/// through the overlay: Nodes' InternalIPs, and the API servers without a
/// Node, F-209) this pass installs, replaces or withdraws.
#[must_use]
pub(super) fn reply_path_moves(d: &pod_overlay::OverlayDiff) -> Vec<Ipv4Addr> {
    let withdrawn = d.reply_del.iter().filter(|(_, len)| *len == 32);
    let mut ips: Vec<Ipv4Addr> = d
        .reply_set
        .iter()
        .copied()
        .chain(withdrawn.map(|(ip, _)| *ip))
        .collect();
    ips.sort_unstable();
    ips.dedup();
    ips
}

/// F-237: a flow from this node's pods (`own`) whose replies come from one
/// of `moved` (directly, or behind a Service VIP's DNAT: the reply tuple
/// names the real peer). Its NAT was decided on its first packet, on the
/// path of that time: kept unmasqueraded through the overlay, or
/// masqueraded on the underlay. Once its route moves, that state sends
/// the pod's address out on the underlay (no way back) or the node's
/// address into the overlay (a strict `rp_filter` peer drops it): the flow
/// is stuck until conntrack forgets it.
#[must_use]
pub(super) fn moved_flow(
    e: &rk_proxy::rk_proxy_nft::CtEntry,
    own: Ipv4Cidr,
    moved: &[Ipv4Addr],
) -> bool {
    use std::net::IpAddr;
    let (IpAddr::V4(src), IpAddr::V4(peer)) = (e.orig.src_ip, e.reply.src_ip) else {
        return false;
    };
    own.contains_cidr(Ipv4Cidr {
        addr: src,
        prefix: 32,
    }) && moved.contains(&peer)
}

/// F-237: deletes the conntrack entries of [`moved_flow`] (blocking
/// netlink), so their next packet is NATed afresh on the new path: a TCP
/// connection carries on (picked up mid-stream) or is reset (behind the
/// `kubernetes` Service VIP it may be DNATed to another API server, which
/// answers with a RST), and its client reconnects.
/// Never fatal for the pass: a failure (no `nf_conntrack_netlink`...) is a
/// warning and those flows wait for their conntrack timeout.
fn evict_moved_flows(own: Ipv4Cidr, moved: &[Ipv4Addr]) {
    use rk_proxy::rk_proxy_nft::{NFPROTO_IPV4, NetlinkConntrackCleaner};
    if moved.is_empty() {
        return;
    }
    let peers = moved
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let res = NetlinkConntrackCleaner::open()
        .and_then(|mut ct| ct.evict_matching(NFPROTO_IPV4, |e| moved_flow(e, own, moved)));
    match res {
        Ok(0) => {}
        Ok(n) => log::info(
            "node-network",
            "overlay_flows_evicted",
            format!("peers={} flows={n}", log::quote_value(&peers)),
        ),
        // RC16FC-07-R10 (R9-4): a pass that did not see the whole table
        // (interrupted dump, deadline) is reported as such, never as clean.
        Err(e) if e.is_incomplete() => log::warn(
            "node-network",
            "overlay_flows_evict_incomplete",
            format!(
                "peers={} error={}",
                log::quote_value(&peers),
                log::quote_value(&e.to_string())
            ),
        ),
        Err(e) => log::warn(
            "node-network",
            "overlay_flows_evict_failed",
            format!(
                "peers={} error={}",
                log::quote_value(&peers),
                log::quote_value(&e.to_string())
            ),
        ),
    }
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

/// Dedup state of the F-226 Warning Events: at most one Event per refused
/// device (the reason is fixed); a refusal that clears and comes back bumps
/// that Event's `count` instead of posting another.
#[derive(Debug, Default)]
pub(super) struct DeviceRefusalEvents {
    /// The device refused on the last pass: nothing is posted while it
    /// stays refused.
    pub(super) active: Option<String>,
    /// Device -> (Event name, count) of the Events posted so far.
    pub(super) posted: BTreeMap<String, (String, i32)>,
}

/// Posts (or bumps) the Warning Event on Node `node` for a vxlan device
/// under our name that RustKube did not create (`refused`: device and the
/// refusal message, which carries the `ip link del` hint), so `kubectl
/// describe node` shows why the overlay is down. A failed post is retried
/// on the next pass; an Event that is gone (Events expire) is posted anew.
pub(super) async fn report_device_refusal<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &str,
    component: &str,
    refused: Option<(String, String)>,
    state: &mut DeviceRefusalEvents,
) {
    let Some((device, message)) = refused else {
        state.active = None;
        return;
    };
    if node.is_empty() || state.active.as_deref() == Some(device.as_str()) {
        return;
    }
    if let Some((name, count)) = state.posted.get(&device).cloned() {
        let next = count.saturating_add(1);
        if Box::pin(bump_node_event(client, ctx, &name, next, &message)).await {
            state.posted.insert(device.clone(), (name, next));
            state.active = Some(device);
            return;
        }
    }
    let posted = Box::pin(post_node_event(
        client,
        ctx,
        node,
        component,
        REASON_POD_OVERLAY_DEVICE_NOT_OWNED,
        message,
    ))
    .await;
    if let Some(name) = posted {
        state.posted.insert(device.clone(), (name, 1));
        state.active = Some(device);
    }
}

/// Merge-patches Event `name` (namespace `default`) to `count` and now
/// (the node's `events` patch right; no read needed). `false`: logged.
async fn bump_node_event<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
    count: i32,
    message: &str,
) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let at = rk_api_meta::Time::from_unix_seconds(i64::try_from(now.as_secs()).unwrap_or(i64::MAX));
    let patch = serde_json::json!({
        "count": count,
        "lastTimestamp": at.to_string(),
        "message": message,
    });
    let target = ObjectRef::new(
        Kube::<Event>::gvr(),
        NamespaceScope::Namespaced("default".to_owned()),
        name,
    );
    let res = Box::pin(client.patch(
        ctx,
        &target,
        PatchBody::merge_patch(Bytes::from(patch.to_string())),
        &PatchOptions::default(),
    ))
    .await;
    match res {
        Ok(_) => true,
        Err(e) => {
            log::warn(
                "node-network",
                "event_failed",
                format!(
                    "event={} reason={REASON_POD_OVERLAY_DEVICE_NOT_OWNED} error={}",
                    log::quote_value(name),
                    log::quote_value(&e.to_string())
                ),
            );
            false
        }
    }
}
