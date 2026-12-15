//! The blocking kernel side of the overlay: device, sysctl, neighbour / FDB /
//! reply-path reconciliation and teardown (netlink via `rk_cni::overlay`).

use std::net::Ipv4Addr;

use rk_cni::overlay::{AF_BRIDGE, KernelNeigh, KernelRule, NeighOp, OnlinkRoute, RuleOp};

use super::{
    AF_INET, DevicePlan, DeviceWant, OverlayDiff, OverlayKernel, PodNetworkBackend, REPLY_TABLE,
    VxlanSettings, clash_from_tables, diff_overlay, format_mac, is_owned_device, overlay_mtu,
    plan_device, underlay_index,
};
use crate::config::ServerConfig;
use crate::node_network::HostRoute;

/// Fails when this host cannot run the overlay on `settings.port`
/// ([`super::port_clash`]): links over netlink and `/proc/net/udp{,6}` of
/// this (the host) network namespace. Blocking.
///
/// # Errors
/// The clash with its fix (another `--vxlan-port`, or host-gw).
pub fn probe_port_clash(settings: &VxlanSettings) -> Result<(), String> {
    let links = rk_cni::overlay::list_links().map_err(|e| format!("vxlan: list links: {e}"))?;
    let tables: Vec<String> = ["/proc/net/udp", "/proc/net/udp6"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .collect();
    let tables: Vec<&str> = tables.iter().map(String::as_str).collect();
    clash_from_tables(settings, &links, &tables).map_or(Ok(()), |e| Err(format!("vxlan: {e}")))
}

/// The server's startup check: an embedded node that runs the `vxlan`
/// backend (agent join, the default network) refuses to start on a UDP
/// port clash. `auto` never refuses here: it reports the clash per peer
/// that needs the overlay, and host-gw peers keep working.
///
/// # Errors
/// [`crate::ServerError`] (`Config`) with the clash and its fix.
pub fn check_startup_port(cfg: &ServerConfig) -> Result<(), crate::ServerError> {
    if !startup_port_check_due(cfg, &crate::default_cni::plan(cfg)) {
        return Ok(());
    }
    probe_port_clash(&cfg.pod_overlay.vxlan)
        .map_err(|e| crate::ServerError::new(crate::ErrorKind::Config, e))
}

/// D 6/7 (b): whether [`check_startup_port`] probes, given the server's
/// default CNI `plan`: only an embedded node (agent join, not
/// `--disable-agent`) that writes the default network with `vxlan`.
#[must_use]
pub fn startup_port_check_due(cfg: &ServerConfig, plan: &crate::default_cni::Plan) -> bool {
    cfg.pod_overlay.backend == PodNetworkBackend::Vxlan
        && cfg.agent_join.is_some()
        && !cfg.disable_agent
        && matches!(plan, crate::default_cni::Plan::Write(_))
}

/// `net.ipv4.conf.<device>.rp_filter` path.
#[must_use]
pub fn rp_filter_path(device: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{device}/rp_filter")
}

/// Sets `rp_filter` of `device` to 2 (loose: the effective value is
/// `max(all, device)`, so it also wins over `all = 1`) and reads it back.
///
/// # Errors
/// A message when the sysctl cannot be written or does not read back as 2.
pub fn ensure_loose_rp_filter(device: &str) -> Result<(), String> {
    let path = rp_filter_path(device);
    let current = std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
    if current.trim() == "2" {
        return Ok(());
    }
    std::fs::write(&path, b"2\n").map_err(|e| format!("write {path}: {e}"))?;
    let back = std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
    if back.trim() == "2" {
        Ok(())
    } else {
        Err(format!(
            "{path} reads {:?} after writing 2: inner packets from peer hosts would be dropped",
            back.trim()
        ))
    }
}

/// What [`ensure_device`] did.
#[derive(Clone, Debug, Default)]
pub struct DeviceOutcome {
    /// The device index (`None`: no usable device this pass).
    pub index: Option<u32>,
    /// Its MTU (`plan_device` keeps a device only at the wanted MTU).
    pub mtu: Option<u32>,
    /// Created or recreated this pass.
    pub created: bool,
    /// Refused ([`DevicePlan::Refuse`]: not ours, or the UDP port is taken;
    /// or [`DevicePlan::RefuseForeign`]).
    pub refused: bool,
    /// Errors and warnings to report.
    pub errors: Vec<String>,
    /// F-226: the refusal of a vxlan device under our name that RustKube
    /// did not create ([`DevicePlan::RefuseForeign`]; also in `errors`).
    pub foreign: Option<String>,
}

/// Creates, adopts or recreates the overlay device for `local` (blocking).
#[must_use]
pub fn ensure_device(
    settings: &VxlanSettings,
    local: Ipv4Addr,
    routes: &[HostRoute],
) -> DeviceOutcome {
    let mut out = DeviceOutcome::default();
    let Some(underlay) = underlay_index(local, routes) else {
        out.errors.push(format!(
            "vxlan: the Node's InternalIP {local} is not an address of this host: no overlay \
             device (pass --node-ip with this host's address)"
        ));
        return out;
    };
    let links = match rk_cni::overlay::list_links() {
        Ok(l) => l,
        Err(e) => {
            out.errors.push(format!("vxlan: list links: {e}"));
            return out;
        }
    };
    let Some(under) = links.iter().find(|l| l.index == underlay) else {
        out.errors
            .push(format!("vxlan: underlay link {underlay} vanished"));
        return out;
    };
    let want = DeviceWant {
        settings,
        local,
        underlay_index: underlay,
        mtu: overlay_mtu(&under.name, under.mtu.unwrap_or(1500)),
    };
    let index = match plan_device(&want, &links) {
        DevicePlan::Keep(i) => i,
        DevicePlan::Refuse(msg) => {
            out.errors.push(format!("vxlan: {msg}"));
            out.refused = true;
            return out;
        }
        DevicePlan::RefuseForeign(msg) => {
            out.errors.push(format!("vxlan: {msg}"));
            out.foreign = Some(msg);
            out.refused = true;
            return out;
        }
        plan @ (DevicePlan::Create | DevicePlan::Recreate(_)) => {
            if let DevicePlan::Recreate(old) = plan {
                if let Err(e) = rk_cni::overlay::delete_link(old) {
                    out.errors
                        .push(format!("vxlan: delete stale {}: {e}", settings.device));
                    return out;
                }
            }
            if let Err(e) = rk_cni::overlay::create_vxlan(&want.spec()) {
                out.errors.push(format!(
                    "vxlan: create {} (VNI {}, UDP {}): {e}. Is the vxlan kernel module \
                     available? If another vxlan device shares UDP port {} (K3s Flannel's \
                     flannel.1?) with other socket options, pass another --vxlan-port (the same \
                     on every node), or --pod-network-backend host-gw",
                    settings.device, settings.vni, settings.port, settings.port
                ));
                return out;
            }
            out.created = true;
            match rk_cni::overlay::link_by_name(&settings.device) {
                Ok(Some(l)) => l.index,
                Ok(None) => {
                    out.errors
                        .push(format!("vxlan: {} vanished after create", settings.device));
                    return out;
                }
                Err(e) => {
                    out.errors
                        .push(format!("vxlan: look up {}: {e}", settings.device));
                    return out;
                }
            }
        }
    };
    if !links.iter().any(|l| l.index == index && l.is_up()) || out.created {
        if let Err(e) = rk_cni::overlay::set_link_up(index) {
            out.errors
                .push(format!("vxlan: set {} up: {e}", settings.device));
            return out;
        }
    }
    tune_device(settings, index, &mut out.errors);
    out.index = Some(index);
    out.mtu = Some(want.mtu);
    out
}

/// Turns tx checksum offload off and `rp_filter` loose on the device.
fn tune_device(settings: &VxlanSettings, index: u32, errors: &mut Vec<String>) {
    let feature = rk_cni::ethtool::TX_CHECKSUM_IP_GENERIC;
    match rk_cni::ethtool::feature_active(index, feature) {
        Ok(Some(false)) => {}
        Ok(None) => errors.push(format!(
            "vxlan: no ethtool netlink (kernel < 5.6): {feature} stays on for {} (ClusterIP \
             stalls are possible; the masquerade rule still skips the outer packets)",
            settings.device
        )),
        Ok(Some(true)) => match rk_cni::ethtool::set_features(index, &[(feature, false)]) {
            Ok(true) => {}
            Ok(false) => errors.push(format!(
                "vxlan: ethtool netlink vanished: {feature} stays on for {}",
                settings.device
            )),
            Err(e) => {
                errors.push(format!(
                    "vxlan: turn {feature} off on {}: {e}",
                    settings.device
                ));
            }
        },
        Err(e) => errors.push(format!("vxlan: read {feature} of {}: {e}", settings.device)),
    }
    if let Err(e) = ensure_loose_rp_filter(&settings.device) {
        errors.push(format!("vxlan: {e}"));
    }
}

/// Applies `diff` on device `index` (blocking); returns how many entries
/// changed and the errors.
#[must_use]
pub fn apply_diff(diff: &OverlayDiff, index: Option<u32>, protocol: u8) -> (usize, Vec<String>) {
    let mut changed = 0;
    let mut errors = Vec::new();
    let mut note = |res: Result<(), rk_cni::CniError>, what: String| match res {
        Ok(()) => changed += 1,
        Err(e) => errors.push(format!("{what}: {e}")),
    };
    for r in &diff.rule_del {
        note(
            rk_cni::overlay::apply_src_rule(RuleOp::Delete, r, protocol),
            format!("delete rule from {}/{}", r.src, r.src_len),
        );
    }
    for (dst, len) in &diff.reply_del {
        note(
            rk_cni::overlay::delete_ipv4_route(REPLY_TABLE, *dst, *len, protocol),
            format!("delete table {REPLY_TABLE} route {dst}/{len}"),
        );
    }
    if let Some(index) = index {
        for (ip, mac) in &diff.neigh_del {
            note(
                rk_cni::overlay::apply_neigh(NeighOp::Delete, index, *ip, *mac),
                format!("delete neighbour {ip}"),
            );
        }
        for (mac, ip) in &diff.fdb_del {
            note(
                rk_cni::overlay::apply_fdb(NeighOp::Delete, index, *mac, *ip),
                format!("delete fdb {} -> {ip}", format_mac(*mac)),
            );
        }
        // FDB and neighbour before the routes that use them.
        for (mac, ip) in &diff.fdb_set {
            note(
                rk_cni::overlay::apply_fdb(NeighOp::Replace, index, *mac, *ip),
                format!("fdb {} -> {ip}", format_mac(*mac)),
            );
        }
        for (ip, mac) in &diff.neigh_set {
            note(
                rk_cni::overlay::apply_neigh(NeighOp::Replace, index, *ip, *mac),
                format!("neighbour {ip} -> {}", format_mac(*mac)),
            );
        }
        for ip in &diff.reply_set {
            let route = OnlinkRoute {
                dst: *ip,
                dst_len: 32,
                gateway: *ip,
                oif: index,
                prefsrc: None,
                table: REPLY_TABLE,
            };
            note(
                rk_cni::overlay::replace_ipv4_onlink_route(&route, protocol),
                format!("table {REPLY_TABLE} route {ip}/32"),
            );
        }
    }
    if let Some(r) = &diff.rule_add {
        note(
            rk_cni::overlay::apply_src_rule(RuleOp::Add, r, protocol),
            format!("rule from {}/{} lookup {}", r.src, r.src_len, r.table),
        );
    }
    (changed, errors)
}

/// What [`read_state`] dumps: `AF_INET` neighbours, bridge FDB entries and
/// IPv4 policy rules.
pub type OverlayState = (Vec<KernelNeigh>, Vec<KernelNeigh>, Vec<KernelRule>);

/// Kernel state the overlay diff reads (blocking).
///
/// # Errors
/// A message when a dump fails.
pub fn read_state() -> Result<OverlayState, String> {
    let neighs =
        rk_cni::overlay::list_neighs(AF_INET).map_err(|e| format!("list neighbours: {e}"))?;
    let fdb = rk_cni::overlay::list_neighs(AF_BRIDGE).map_err(|e| format!("list fdb: {e}"))?;
    let rules = rk_cni::overlay::list_ipv4_rules().map_err(|e| format!("list rules: {e}"))?;
    Ok((neighs, fdb, rules))
}

/// Removes every overlay entry and the device (`--pod-network-backend
/// host-gw`, or a user CNI config): the reply rule and table, then the
/// device if it is ours ([`is_owned_device`]; its neighbours, FDB and onlink
/// routes go with it). Blocking; quiet when there is nothing to remove.
#[must_use]
pub fn teardown(
    settings: &VxlanSettings,
    routes: &[HostRoute],
    protocol: u8,
) -> (usize, Vec<String>) {
    let rules = match rk_cni::overlay::list_ipv4_rules() {
        Ok(r) => r,
        Err(e) => return (0, vec![format!("list rules: {e}")]),
    };
    let kernel = OverlayKernel {
        routes,
        rules: &rules,
        ..OverlayKernel::default()
    };
    let diff = diff_overlay(&[], None, None, &kernel, protocol);
    let (mut changed, mut errors) = apply_diff(&diff, None, protocol);
    match rk_cni::overlay::list_links() {
        Ok(links) => {
            if let Some(l) = links.iter().find(|l| is_owned_device(l, &settings.device)) {
                match rk_cni::overlay::delete_link(l.index) {
                    Ok(()) => changed += 1,
                    Err(e) => errors.push(format!("delete {}: {e}", settings.device)),
                }
            }
        }
        Err(e) => errors.push(format!("list links: {e}")),
    }
    (changed, errors)
}

#[cfg(test)]
mod tests {
    #[test]
    fn rp_filter_path_is_the_per_device_sysctl() {
        assert_eq!(
            super::rp_filter_path("rk.vxlan"),
            "/proc/sys/net/ipv4/conf/rk.vxlan/rp_filter"
        );
    }
}
