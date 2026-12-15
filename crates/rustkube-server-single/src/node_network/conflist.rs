//! The node's default conflist for one [`super::apply`] pass
//! ([`crate::default_cni`], [`ConflistMode`]): written over the Node's
//! podCIDR with the pod MTU of the backend ([`PodMtu`]), or quiesced (ours
//! removed, F-141/F-158) while the range is invalid or that MTU is unknown.

use super::{ConflistMode, NodeNetworkConfig, PeerNode, own_block_problem, pinned_block_problem};
use crate::default_cni::{PodMtu, WriteOutcome, conf_dir, remove_owned, render, write_owned};
use crate::pod_overlay::PodNetworkBackend;

/// The pod MTU of this pass: with `vxlan` / `auto` the overlay device's
/// (`device_mtu`, `None` until it is up), but only where this node runs the
/// overlay (it needs [`NodeNetworkConfig::routes`]).
pub(super) fn pod_mtu(cfg: &NodeNetworkConfig, device_mtu: Option<u32>) -> PodMtu {
    let backend = if cfg.routes {
        cfg.backend
    } else {
        PodNetworkBackend::HostGw
    };
    PodMtu::for_backend(backend, device_mtu)
}

/// [`pod_mtu`] for one pass: with `auto`, an overlay device that `failed`
/// this pass (refused for a UDP port clash, [`crate::pod_overlay::port_clash`],
/// or not created: no vxlan module, ...) does not hold back the conflist
/// (F-197): peers on the same L2 keep host-gw at the default MTU, and each
/// peer that needs the overlay is reported, never routed. Pods started then
/// keep that MTU once a later pass brings the device up. `vxlan` stays
/// [`PodMtu::Pending`]: no pod starts without its overlay.
pub(super) fn pass_mtu(cfg: &NodeNetworkConfig, device_mtu: Option<u32>, failed: bool) -> PodMtu {
    match pod_mtu(cfg, device_mtu) {
        PodMtu::Pending if failed && cfg.backend == PodNetworkBackend::Auto => PodMtu::Default,
        mtu => mtu,
    }
}

/// D 5/7: the warning when `auto`'s overlay device comes up after the
/// conflist was written without it ([`pass_mtu`]'s F-197 fallback): the
/// conflist now carries the overlay MTU, but pods started meanwhile keep the
/// default one, so their large packets to overlay peers may be dropped until
/// they are recreated (never restarted automatically).
pub(super) fn mtu_raised(before: Option<PodMtu>, now: Option<PodMtu>) -> Option<String> {
    let (Some(PodMtu::Default), Some(PodMtu::Overlay(mtu))) = (before, now) else {
        return None;
    };
    Some(format!(
        "the pod overlay device came up after the default CNI config was written without it: new \
         pods get MTU {mtu}; pods started while it was down keep the host-gw MTU, so their large \
         packets to peers over the overlay may be dropped until they are recreated (not restarted \
         automatically)"
    ))
}

/// The default conflist step of one pass ([`ConflistMode`]): `None` when
/// nothing is reported (mode off, or no range yet and nothing to remove);
/// `true` when quiescing failed and must be retried soon.
///
/// A valid range is written at `mtu`, except [`PodMtu::Pending`] (the
/// overlay device is not up yet): then ours is removed exactly as for an
/// invalid range, so the kubelet reports `NetworkReady=false` and no pod
/// starts with an MTU the overlay cannot carry. Running pods keep theirs.
/// Blocking: filesystem.
pub(super) fn conflist_pass(
    cfg: &NodeNetworkConfig,
    own_cidr: &str,
    peers: &[PeerNode],
    mtu: PodMtu,
) -> (Option<Result<WriteOutcome, String>>, bool) {
    let problem = match &cfg.conflist {
        ConflistMode::Off => return (None, false),
        _ if own_cidr.is_empty() => {
            Some("this node has no spec.podCIDR (Node deleted or podCIDR cleared)".to_owned())
        }
        ConflistMode::Follow => own_block_problem(&cfg.node_name, own_cidr, cfg.pod_network, peers),
        ConflistMode::Pinned(claim) => pinned_block_problem(
            &cfg.node_name,
            own_cidr,
            claim.as_deref(),
            cfg.pod_network,
            peers,
        ),
    };
    let dir = conf_dir(&cfg.data_dir);
    let why = match problem {
        Some(why) => why,
        // F-158's quiesce, for a valid range without its pod MTU yet.
        None if mtu == PodMtu::Pending => {
            return match remove_owned(&dir) {
                Ok(_) => (Some(Ok(WriteOutcome::Withheld)), false),
                Err(e) => (
                    Some(Err(format!(
                        "the {} device is not up yet: removing the default CNI config failed \
                         (retrying): {e}",
                        cfg.vxlan.device
                    ))),
                    true,
                ),
            };
        }
        None => {
            let res = write_owned(&dir, &render(&cfg.data_dir, own_cidr, mtu.key()))
                .map_err(|e| e.to_string());
            return (Some(res), false);
        }
    };
    // F-141/F-158: quiesce new allocations until the range is valid again.
    match remove_owned(&dir) {
        Ok(true) => (
            Some(Err(format!(
                "{why}: default CNI config removed, no new pod starts here until it is fixed"
            ))),
            false,
        ),
        // A worker still waiting for its first podCIDR: nothing to report.
        Ok(false) if own_cidr.is_empty() && cfg.conflist == ConflistMode::Follow => (None, false),
        Ok(false) => (Some(Err(format!("{why}: no default CNI config"))), false),
        Err(e) => (
            Some(Err(format!(
                "{why}: removing the default CNI config failed (retrying): {e}"
            ))),
            true,
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::default_cni::FILE_NAME;
    use crate::node_ipam::{NodeCidrPolicy, parse_pod_cidr};
    use crate::node_network::Masquerade;
    use crate::pod_overlay::{VxlanSettings, overlay_mtu};

    const CIDR: &str = "10.244.1.0/24";

    fn cfg(data: &Path, backend: PodNetworkBackend, conflist: ConflistMode) -> NodeNetworkConfig {
        NodeNetworkConfig {
            node_name: "n1".to_owned(),
            data_dir: data.to_path_buf(),
            conflist,
            routes: true,
            masquerade: Masquerade::Off,
            pod_network: NodeCidrPolicy::new(
                parse_pod_cidr("10.244.0.0/16").unwrap_or_else(|| panic!("cidr")),
                24,
            )
            .ok(),
            component: "test",
            backend,
            vxlan: VxlanSettings::default(),
            add_gate: None,
            underlay: None,
            advert: None,
        }
    }

    /// One pass's reported outcome (asserting it needs no quiesce retry).
    fn pass(c: &NodeNetworkConfig, mtu: PodMtu) -> Option<Result<WriteOutcome, String>> {
        let (res, retry) = conflist_pass(c, CIDR, &[], mtu);
        assert!(!retry, "{res:?}");
        res
    }

    /// The ptp plugin's `mtu` in the written conflist (`None`: no key).
    fn written_mtu(cfg: &NodeNetworkConfig) -> Option<u64> {
        let raw = std::fs::read_to_string(conf_dir(&cfg.data_dir).join(FILE_NAME))
            .unwrap_or_else(|e| panic!("read: {e}"));
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_default();
        assert_eq!(v["plugins"][0]["type"], "ptp", "{raw}");
        v["plugins"][0]
            .get("mtu")
            .and_then(serde_json::Value::as_u64)
    }

    /// What the kubelet's `NetworkReady` probe sees in that dir
    /// (`rk_kubelet` `CniNetwork::ready` = a discoverable default network).
    fn network_ready(cfg: &NodeNetworkConfig) -> bool {
        rk_cni::config::discover_default_network(&conf_dir(&cfg.data_dir)).is_ok()
    }

    #[test]
    fn overlay_conflist_waits_for_the_device_and_the_node_stays_network_not_ready() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        // Workers follow their Node; the server's embedded node is pinned to
        // its startup claim (which `default_cni::effective` withheld).
        let modes = [
            ConflistMode::Follow,
            ConflistMode::Pinned(Some(CIDR.to_owned())),
        ];
        for backend in [PodNetworkBackend::Vxlan, PodNetworkBackend::Auto] {
            for mode in modes.clone() {
                let c = cfg(tmp.path(), backend, mode);
                // A host-gw-era config is there (e.g. a restart after a switch).
                let dir = conf_dir(&c.data_dir);
                assert!(write_owned(&dir, &render(&c.data_dir, CIDR, None)).is_ok());
                assert!(network_ready(&c));
                // No device yet: no config at all, so no pod starts at 1500.
                assert_eq!(pod_mtu(&c, None), PodMtu::Pending);
                assert_eq!(pass(&c, PodMtu::Pending), Some(Ok(WriteOutcome::Withheld)));
                assert!(!dir.join(FILE_NAME).exists());
                assert!(
                    !network_ready(&c),
                    "{backend:?}: NetworkReady before the device"
                );
                // Still none on a further pass without the device.
                assert_eq!(
                    pass(&c, pod_mtu(&c, None)),
                    Some(Ok(WriteOutcome::Withheld))
                );
                assert!(!network_ready(&c));
                // Device up: the config appears with its MTU.
                assert_eq!(pod_mtu(&c, Some(1450)), PodMtu::Overlay(1450));
                assert_eq!(
                    pass(&c, PodMtu::Overlay(1450)),
                    Some(Ok(WriteOutcome::Written))
                );
                assert!(network_ready(&c));
                assert_eq!(written_mtu(&c), Some(1450));
            }
        }
    }

    #[test]
    fn pod_mtu_takes_the_smaller_of_the_tailscale_clamp_and_the_underlay() {
        // The clamp (1280) is smaller than the underlay: it wins.
        assert_eq!(overlay_mtu("tailscale0", 1500), 1230);
        // The underlay is smaller than the clamp: it wins.
        assert_eq!(overlay_mtu("tailscale0", 1200), 1150);
        // Not tailscale0: no clamp.
        assert_eq!(overlay_mtu("eth0", 1500), 1450);
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let c = cfg(tmp.path(), PodNetworkBackend::Vxlan, ConflistMode::Follow);
        let mtu = pod_mtu(&c, Some(overlay_mtu("tailscale0", 1500)));
        assert_eq!(pass(&c, mtu), Some(Ok(WriteOutcome::Written)));
        assert_eq!(written_mtu(&c), Some(1230));
    }

    #[test]
    fn a_port_clash_holds_back_vxlan_pods_but_not_auto_ones() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let auto = cfg(tmp.path(), PodNetworkBackend::Auto, ConflistMode::Follow);
        assert_eq!(pass_mtu(&auto, None, true), PodMtu::Default);
        assert_eq!(pass_mtu(&auto, None, false), PodMtu::Pending, "not up yet");
        assert_eq!(pass_mtu(&auto, Some(1450), false), PodMtu::Overlay(1450));
        let vx = cfg(tmp.path(), PodNetworkBackend::Vxlan, ConflistMode::Follow);
        assert_eq!(pass_mtu(&vx, None, true), PodMtu::Pending);
        assert_eq!(
            pass(&auto, pass_mtu(&auto, None, true)),
            Some(Ok(WriteOutcome::Written))
        );
        assert!(network_ready(&auto));
        assert_eq!(written_mtu(&auto), None);
    }

    #[test]
    fn switching_vxlan_to_host_gw_rewrites_the_conflist_without_the_overlay_mtu() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let vx = cfg(tmp.path(), PodNetworkBackend::Vxlan, ConflistMode::Follow);
        assert_eq!(
            pass(&vx, pod_mtu(&vx, Some(1450))),
            Some(Ok(WriteOutcome::Written))
        );
        assert_eq!(written_mtu(&vx), Some(1450));
        let gw = cfg(tmp.path(), PodNetworkBackend::HostGw, ConflistMode::Follow);
        // host-gw never waits for (nor uses) a device MTU.
        assert_eq!(pod_mtu(&gw, Some(1450)), PodMtu::Default);
        assert_eq!(
            pass(&gw, pod_mtu(&gw, None)),
            Some(Ok(WriteOutcome::Written))
        );
        assert_eq!(written_mtu(&gw), None);
        assert_eq!(
            pass(&gw, pod_mtu(&gw, None)),
            Some(Ok(WriteOutcome::Unchanged))
        );
        // A node that does not run the overlay (no routes) is host-gw for its pods.
        let mut route_less = cfg(tmp.path(), PodNetworkBackend::Vxlan, ConflistMode::Follow);
        route_less.routes = false;
        assert_eq!(pod_mtu(&route_less, None), PodMtu::Default);
        // An invalid range still quiesces first, whatever the MTU.
        let lost = cfg(
            tmp.path(),
            PodNetworkBackend::Vxlan,
            ConflistMode::Pinned(None),
        );
        let (res, retry) = conflist_pass(&lost, CIDR, &[], PodMtu::Overlay(1450));
        assert!(!retry && matches!(res, Some(Err(_))), "{res:?}");
        assert!(!network_ready(&lost));
    }
}
