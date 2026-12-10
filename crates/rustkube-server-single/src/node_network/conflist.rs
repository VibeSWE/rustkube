//! The node's default conflist for one [`super::apply`] pass
//! ([`crate::default_cni`]): written over the Node's podCIDR with the pod
//! MTU of the backend ([`PodMtu`]), or withheld while that MTU is unknown.

use super::{NodeNetworkConfig, PeerNode, own_block_problem};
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

/// Writes the default conflist over `own_cidr` at `mtu`, or removes ours so
/// no new pod starts here until it can get a valid address (F-141: the
/// range is invalid) and an MTU the overlay carries ([`PodMtu::Pending`]:
/// the kubelet reports `NetworkReady=false` until the device is up). Running
/// pods keep theirs. Blocking: filesystem.
pub(super) fn write(
    cfg: &NodeNetworkConfig,
    own_cidr: &str,
    peers: &[PeerNode],
    mtu: PodMtu,
) -> Result<WriteOutcome, String> {
    let dir = conf_dir(&cfg.data_dir);
    if let Some(why) = own_block_problem(&cfg.node_name, own_cidr, cfg.pod_network, peers) {
        return Err(match remove_owned(&dir) {
            Ok(true) => {
                format!(
                    "{why}: default CNI config removed, no new pod starts here until it is fixed"
                )
            }
            Ok(false) => format!("{why}: no default CNI config"),
            Err(e) => format!("{why}: removing the default CNI config failed: {e}"),
        });
    }
    if mtu == PodMtu::Pending {
        return match remove_owned(&dir) {
            Ok(_) => Ok(WriteOutcome::Withheld),
            Err(e) => Err(format!(
                "the {} device is not up yet: removing the default CNI config failed: {e}",
                cfg.vxlan.device
            )),
        };
    }
    write_owned(&dir, &render(&cfg.data_dir, own_cidr, mtu.key())).map_err(|e| e.to_string())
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

    fn cfg(data: &Path, backend: PodNetworkBackend) -> NodeNetworkConfig {
        NodeNetworkConfig {
            node_name: "n1".to_owned(),
            data_dir: data.to_path_buf(),
            write_conflist: true,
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
        }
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
        for backend in [PodNetworkBackend::Vxlan, PodNetworkBackend::Auto] {
            let c = cfg(tmp.path(), backend);
            // A host-gw-era config is there (e.g. a restart after a switch).
            let dir = conf_dir(&c.data_dir);
            assert!(write_owned(&dir, &render(&c.data_dir, CIDR, None)).is_ok());
            assert!(network_ready(&c));
            // No device yet: no config at all, so no pod starts at 1500.
            assert_eq!(pod_mtu(&c, None), PodMtu::Pending);
            assert_eq!(
                write(&c, CIDR, &[], PodMtu::Pending),
                Ok(WriteOutcome::Withheld)
            );
            assert!(!dir.join(FILE_NAME).exists());
            assert!(
                !network_ready(&c),
                "{backend:?}: NetworkReady before the device"
            );
            // Still none on a further pass without the device.
            assert_eq!(
                write(&c, CIDR, &[], pod_mtu(&c, None)),
                Ok(WriteOutcome::Withheld)
            );
            assert!(!network_ready(&c));
            // Device up: the config appears with its MTU.
            assert_eq!(pod_mtu(&c, Some(1450)), PodMtu::Overlay(1450));
            assert_eq!(
                write(&c, CIDR, &[], PodMtu::Overlay(1450)),
                Ok(WriteOutcome::Written)
            );
            assert!(network_ready(&c));
            assert_eq!(written_mtu(&c), Some(1450));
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
        let c = cfg(tmp.path(), PodNetworkBackend::Vxlan);
        let mtu = pod_mtu(&c, Some(overlay_mtu("tailscale0", 1500)));
        assert_eq!(write(&c, CIDR, &[], mtu), Ok(WriteOutcome::Written));
        assert_eq!(written_mtu(&c), Some(1230));
    }

    #[test]
    fn switching_vxlan_to_host_gw_rewrites_the_conflist_without_the_overlay_mtu() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let vx = cfg(tmp.path(), PodNetworkBackend::Vxlan);
        assert_eq!(
            write(&vx, CIDR, &[], pod_mtu(&vx, Some(1450))),
            Ok(WriteOutcome::Written)
        );
        assert_eq!(written_mtu(&vx), Some(1450));
        let gw = cfg(tmp.path(), PodNetworkBackend::HostGw);
        // host-gw never waits for (nor uses) a device MTU.
        assert_eq!(pod_mtu(&gw, Some(1450)), PodMtu::Default);
        assert_eq!(
            write(&gw, CIDR, &[], pod_mtu(&gw, None)),
            Ok(WriteOutcome::Written)
        );
        assert_eq!(written_mtu(&gw), None);
        assert_eq!(
            write(&gw, CIDR, &[], pod_mtu(&gw, None)),
            Ok(WriteOutcome::Unchanged)
        );
        // A node that does not run the overlay (no routes) is host-gw for its pods.
        let mut route_less = cfg(tmp.path(), PodNetworkBackend::Vxlan);
        route_less.routes = false;
        assert_eq!(pod_mtu(&route_less, None), PodMtu::Default);
    }
}
