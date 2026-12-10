//! API servers without a Node on the VXLAN overlay (F-209).
//!
//! A route-only API server (an HA voter or a `--disable-agent` server, no
//! Node, no pods: [`super::route_only_config`]) runs the overlay device on
//! the address `default/kubernetes` publishes for it
//! ([`super::NodeNetworkConfig::underlay`], checked by
//! [`super::overlay::overlay_local`]) and routes every worker's pod CIDR
//! through it like any node. The workers cannot learn its vtep MAC from a
//! Node annotation, so they take every IPv4 address of `default/kubernetes`
//! (kept live by the apiserver lease reconciler, F-153b) that no Node claims
//! and that is not their own as an API server VTEP: its MAC is
//! [`pod_overlay::vtep_mac`] of that address, and it gets the neighbour, FDB
//! and reply-path entries of an overlay peer (no pod route: it has no pods).
//! Without the reply path a pod's answer to an API server request (webhook,
//! aggregated API, `pods/proxy`) leaves on the underlay with a pod source and
//! a strict `rp_filter` on the API server drops it. An address that leaves
//! `default/kubernetes` loses its entries on the next pass.
//!
//! Both ends must use the same VNI and UDP port: the API server's own
//! `--vxlan-*` flags, which the workers must match (until the cluster-wide
//! VXLAN settings in `kube-system/rustkube-node-config` make every worker
//! take them from the control plane).

use std::net::Ipv4Addr;

use rk_api_core::Endpoints;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_controller_manager::Kube;

use super::{HostRoute, NodeNetworkConfig, Onlink, PeerNode, RTPROT_RUSTKUBE, on_link};
use crate::pod_overlay::{self, OverlayPeer};

/// Every IPv4 address `default/kubernetes` publishes, sorted and deduped.
#[must_use]
pub fn published_api_servers(ep: &Endpoints) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = ep
        .subsets
        .iter()
        .flat_map(|s| s.addresses.iter())
        .filter_map(|a| a.ip.parse().ok())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The overlay entries this node owes the API servers without a Node
/// (`api_servers`: [`published_api_servers`]): only on a node with a Node of
/// its own and a device up (`overlay`), for each address no Node claims and
/// that is not this node's, when the backend sends it through the overlay
/// (`vxlan`, or off-link in `auto`).
#[must_use]
pub fn plan_api_servers(
    cfg: &NodeNetworkConfig,
    api_servers: &[Ipv4Addr],
    peers: &[PeerNode],
    routes: &[HostRoute],
    overlay: Option<Onlink>,
) -> Vec<OverlayPeer> {
    let Some(own) = overlay.filter(|_| !cfg.node_name.is_empty()) else {
        return Vec::new();
    };
    api_servers
        .iter()
        .filter(|&&ip| ip != own.src && !peers.iter().any(|p| p.internal_ip == Some(ip)))
        .filter(|&&ip| {
            super::wants_overlay(cfg.backend, on_link(ip, routes, RTPROT_RUSTKUBE)) == Some(true)
        })
        .map(|&ip| OverlayPeer {
            dst: ip,
            dst_len: 32,
            node_ip: ip,
            mac: pod_overlay::vtep_mac(ip),
            name: format!("api-server {ip}"),
        })
        .collect()
}

/// Reads [`published_api_servers`] for a node with a Node on an overlay
/// backend (`None`: not needed, or the read failed: keep what the last pass
/// used, so a transient error never removes a working reply path).
pub(super) async fn fetch_api_servers<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &NodeNetworkConfig,
) -> Option<Vec<Ipv4Addr>> {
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
        Ok(ep) => Some(published_api_servers(&ep.0)),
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
