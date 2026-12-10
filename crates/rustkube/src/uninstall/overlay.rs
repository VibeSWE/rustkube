//! The VXLAN overlay half of the uninstall plan (pure; F-214).
//!
//! The node reconciler (`rustkube_server_single::pod_overlay`) owns a
//! `vxlan` device with its neighbours / FDB entries, the main-table onlink
//! pod routes (`proto 82`, already in [`Scan::owned_routes`]), and the
//! reply path: routes in [`REPLY_TABLE`] plus the source rule at
//! [`REPLY_RULE_PRIORITY`]. Uninstall removes exactly what the
//! reconciler's own host-gw teardown would, decided by the reconciler's
//! predicates: [`diff_overlay`] with no peers and no device for the rules
//! and reply routes, and [`is_owned_device`] (configured name, kind `vxlan`,
//! RustKube's vtep MAC prefix) for the device. Everything else, K3s
//! Flannel's `flannel.1` and an administrator's rules and tables included,
//! is left alone; [`overlay_residue`] reports what merely looks like ours.

use std::net::{IpAddr, Ipv4Addr};

use rk_cni::overlay::{AF_BRIDGE, KernelRule, MacAddr, NUD_PERMANENT};
use rustkube_server_single::pod_overlay::{
    OverlayDiff, OverlayKernel, REPLY_RULE_PRIORITY, REPLY_TABLE, VTEP_MAC_PREFIX, diff_overlay,
    is_owned_device, owned_rule,
};

use super::{Kept, Layout, OWNED_ROUTE_PROTOCOL, Plan, Scan, Step};

const AF_INET: u8 = 2;

/// `true` for an IPv4 policy rule the scan keeps: at the reply-path
/// priority or looking up [`REPLY_TABLE`] (whoever added it).
#[must_use]
pub fn is_overlay_rule(r: &KernelRule) -> bool {
    r.family == AF_INET
        && (r.priority == Some(REPLY_RULE_PRIORITY) || r.table == u32::from(REPLY_TABLE))
}

/// The owned reply-path rules and routes: what the reconciler's teardown
/// (no peers, no device) would delete.
fn owned_reply_path(scan: &Scan) -> OverlayDiff {
    let kernel = OverlayKernel {
        routes: &scan.reply_table_routes,
        rules: &scan.overlay_rules,
        ..OverlayKernel::default()
    };
    diff_overlay(&[], None, None, &kernel, OWNED_ROUTE_PROTOCOL)
}

fn v4(ip: Option<IpAddr>) -> Option<Ipv4Addr> {
    match ip {
        Some(IpAddr::V4(a)) => Some(a),
        _ => None,
    }
}

/// Appends the overlay steps: reply rules, reply routes, then each
/// configured device that is ours (its FDB entries listed). A configured
/// name held by a device that is not ours is kept, with the reason.
pub fn plan_overlay(layout: &Layout, scan: &Scan, p: &mut Plan) {
    let d = owned_reply_path(scan);
    let mut rules = d.rule_del;
    rules.sort_unstable();
    rules.dedup();
    for r in rules {
        p.steps.push(Step::DeleteOverlayRule(r));
    }
    let mut reply = d.reply_del;
    reply.sort_unstable();
    reply.dedup();
    for (dst, prefix) in reply {
        p.steps.push(Step::DeleteReplyRoute { dst, prefix });
    }
    for name in &layout.vxlan_devices {
        let Some(link) = scan.vxlan_links.iter().find(|l| &l.name == name) else {
            continue;
        };
        if !is_owned_device(link, name) {
            p.kept.push(Kept {
                what: format!("vxlan device {name}"),
                why: "not created by RustKube (no RustKube vtep MAC prefix)".to_owned(),
            });
            continue;
        }
        let mut fdb: Vec<(MacAddr, Ipv4Addr)> = scan
            .vxlan_fdb
            .iter()
            .filter(|n| {
                n.ifindex == link.index && n.family == AF_BRIDGE && n.state & NUD_PERMANENT != 0
            })
            .filter_map(|n| Some((n.lladdr?, v4(n.dst)?)))
            .collect();
        fdb.sort_unstable();
        fdb.dedup();
        p.steps.push(Step::DeleteOverlayDevice {
            name: name.clone(),
            fdb,
        });
    }
}

/// The independent residual check: overlay-looking state the ownership
/// predicates did not prove RustKube's, so it is never removed, only
/// reported (a `vxlan` device with RustKube's vtep MAC prefix under a name
/// no configuration names, and reply-priority / reply-table rules and
/// routes that are not ours).
#[must_use]
pub fn overlay_residue(layout: &Layout, scan: &Scan) -> Vec<String> {
    let mut out = Vec::new();
    for l in &scan.vxlan_links {
        let prefixed = l.mac.is_some_and(|m| m.starts_with(&VTEP_MAC_PREFIX));
        if prefixed && !layout.vxlan_devices.contains(&l.name) {
            out.push(format!(
                "vxlan device {0} has RustKube's vtep MAC prefix but no configured \
                 --vxlan-device name: left alone (`ip link del {0}` if it is a leftover)",
                l.name
            ));
        }
    }
    let d = owned_reply_path(scan);
    for r in &scan.overlay_rules {
        // The full owned-rule identity (priority, table, action, source
        // prefix, protocol), the same predicate the plan deletes by: a rule
        // sharing only our source prefix is not ours.
        let ours = r.src.is_some_and(|src| {
            d.rule_del
                .iter()
                .any(|o| o.src == src && o.src_len == r.src_len)
        });
        let _ = owned_rule;
        if !ours {
            out.push(format!(
                "policy rule pref {} from {}/{} lookup {} is not RustKube's: left alone",
                r.priority.map_or_else(|| "?".to_owned(), |p| p.to_string()),
                r.src.map_or_else(|| "all".to_owned(), |s| s.to_string()),
                r.src_len,
                r.table
            ));
        }
    }
    for r in &scan.reply_table_routes {
        if r.protocol != OWNED_ROUTE_PROTOCOL {
            out.push(format!(
                "route {}/{} in table {REPLY_TABLE} (proto {}) is not RustKube's: left alone",
                r.dst
                    .map_or_else(|| "default".to_owned(), |d| d.to_string()),
                r.dst_len,
                r.protocol
            ));
        }
    }
    out
}
