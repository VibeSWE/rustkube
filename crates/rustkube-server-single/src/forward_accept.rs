//! Pod traffic through a host FORWARD chain whose policy is DROP.
//!
//! With the default pod network ([`crate::default_cni`], ptp), a pod talking
//! to another pod on the same node (a busybox pod querying CoreDNS) goes
//! veth -> host -> veth through the **forward** hook, which neither INPUT
//! nor OUTPUT rules cover. Docker (and ufw / some firewalld setups) set the
//! iptables `filter` FORWARD policy to DROP, and a drop is final at a hook:
//! an accept in RustKube's own nftables table ([`crate::pod_masq`]) cannot
//! override another table's DROP. So on such a host pod DNS silently fails,
//! while it works on hosts (and nspawn nodes) whose FORWARD policy is ACCEPT.
//!
//! Like K3s / flannel, the server then adds accepts for the pod ranges to the
//! host's own FORWARD chain, through the `iptables` binary (so the rules land
//! in whichever backend, nft or legacy, Docker itself uses, and iptables-nft
//! tables are never edited behind iptables' back): a dedicated child chain
//! [`CHILD_CHAIN`] holding `-s <range> -j ACCEPT` and `-d <range> -j ACCEPT`,
//! jumped to from the top of FORWARD. It never touches Docker's chains, the
//! policy or any other rule, and it is idempotent (an unchanged chain is not
//! rewritten). The rules stay after the server stops, as K3s's do.
//!
//! A forward-hook chain with policy drop that iptables does not manage (a
//! native nftables ruleset such as `inet filter` from `/etc/nftables.conf`)
//! is reported, not edited ([`unfixable_drops`]), with the exact `nft`
//! commands that fix it.

use std::process::Command;

use rk_proxy::rk_proxy_nft::{AF_UNSPEC, ChainInfo, NF_INET_FORWARD, NetlinkNftBackend};

use crate::config::Ipv4Cidr;

/// The child chain (iptables `filter` table) that holds the pod accepts.
pub const CHILD_CHAIN: &str = "RUSTKUBE-FORWARD";
/// `iptables -w <secs>`: wait this long for the xtables lock.
const LOCK_WAIT_SECS: &str = "5";

/// What `iptables -S FORWARD` says about the pod ranges.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ForwardChain {
    /// `-P FORWARD DROP`.
    pub policy_drop: bool,
    /// An unconditional `-A FORWARD -j DROP` / `-j REJECT ...` rule.
    pub unconditional_drop: bool,
    /// `-A FORWARD -j RUSTKUBE-FORWARD` is there.
    pub jumps_to_child: bool,
    /// Ranges of plain `-A FORWARD -s <cidr> -j ACCEPT` rules.
    pub accept_src: Vec<Ipv4Cidr>,
    /// Ranges of plain `-A FORWARD -d <cidr> -j ACCEPT` rules.
    pub accept_dst: Vec<Ipv4Cidr>,
}

impl ForwardChain {
    /// Why forwarded pod traffic would be dropped, when it would.
    #[must_use]
    pub const fn blocking_reason(&self) -> Option<&'static str> {
        if self.policy_drop {
            Some("iptables FORWARD policy is DROP (Docker, ufw or firewalld set it)")
        } else if self.unconditional_drop {
            Some("iptables FORWARD ends in an unconditional DROP/REJECT rule")
        } else {
            None
        }
    }

    /// `true` when other accepts (e.g. flannel's) already cover every range
    /// in both directions.
    #[must_use]
    pub fn covers(&self, ranges: &[Ipv4Cidr]) -> bool {
        let has = |list: &[Ipv4Cidr], r: Ipv4Cidr| list.iter().any(|c| c.contains_cidr(r));
        ranges
            .iter()
            .all(|&r| has(&self.accept_src, r) && has(&self.accept_dst, r))
    }
}

/// Parses `iptables -S FORWARD` output.
#[must_use]
pub fn parse_forward(text: &str) -> ForwardChain {
    let mut out = ForwardChain::default();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        match t.as_slice() {
            ["-P", "FORWARD", policy] => out.policy_drop = *policy == "DROP",
            ["-A", "FORWARD", "-j", target] if *target == CHILD_CHAIN => {
                out.jumps_to_child = true;
            }
            ["-A", "FORWARD", "-j", "DROP"] | ["-A", "FORWARD", "-j", "REJECT", ..] => {
                out.unconditional_drop = true;
            }
            ["-A", "FORWARD", dir @ ("-s" | "-d"), net, "-j", "ACCEPT"] => {
                if let Ok(c) = net.parse::<Ipv4Cidr>() {
                    if *dir == "-s" {
                        out.accept_src.push(c);
                    } else {
                        out.accept_dst.push(c);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The `-A RUSTKUBE-FORWARD ...` rules for `ranges`, as `iptables -S` prints them.
#[must_use]
pub fn child_rules(ranges: &[Ipv4Cidr]) -> Vec<String> {
    ranges
        .iter()
        .flat_map(|r| {
            [
                format!("-A {CHILD_CHAIN} -s {r} -j ACCEPT"),
                format!("-A {CHILD_CHAIN} -d {r} -j ACCEPT"),
            ]
        })
        .collect()
}

/// What [`plan`] decided.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Plan {
    /// FORWARD does not drop pod traffic (or other accepts cover it) and
    /// [`CHILD_CHAIN`] does not exist: nothing to do.
    NotNeeded,
    /// [`CHILD_CHAIN`] is in place with exactly these ranges.
    Unchanged,
    /// Run these `iptables` argument lists (without the `-w` prefix), in order.
    Apply {
        /// Why (first install: the blocking reason; else a refresh).
        reason: &'static str,
        /// The commands.
        cmds: Vec<Vec<String>>,
    },
}

/// Decides what to do given `iptables -S FORWARD` (`forward`) and
/// `iptables -S RUSTKUBE-FORWARD` (`child`, `None` = no such chain).
/// Once the child chain exists it is kept current (ranges change as nodes
/// join) whatever the policy is now.
#[must_use]
pub fn plan(forward: &ForwardChain, child: Option<&str>, ranges: &[Ipv4Cidr]) -> Plan {
    if ranges.is_empty() {
        return Plan::NotNeeded;
    }
    let reason = match (child, forward.blocking_reason()) {
        (None, None) => return Plan::NotNeeded,
        (None, Some(_)) if forward.covers(ranges) => return Plan::NotNeeded,
        (None, Some(why)) => why,
        (Some(_), _) => "refresh pod ranges",
    };
    let want = child_rules(ranges);
    if let Some(text) = child {
        let have: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("-A "))
            .collect();
        if have == want && forward.jumps_to_child {
            return Plan::Unchanged;
        }
    }
    let s = |v: &[&str]| v.iter().map(|&a| a.to_owned()).collect::<Vec<_>>();
    let mut cmds = vec![if child.is_some() {
        s(&["-F", CHILD_CHAIN])
    } else {
        s(&["-N", CHILD_CHAIN])
    }];
    cmds.extend(
        want.iter()
            .map(|r| r.split_whitespace().map(str::to_owned).collect()),
    );
    if !forward.jumps_to_child {
        cmds.push(s(&["-I", "FORWARD", "1", "-j", CHILD_CHAIN]));
    }
    Plan::Apply { reason, cmds }
}

/// What [`ensure`] did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// No `iptables` binary: only [`unfixable_drops`] can report a drop.
    NoIptables,
    /// [`Plan::NotNeeded`].
    NotNeeded,
    /// [`Plan::Unchanged`].
    Unchanged,
    /// The accepts were (re)written for this reason.
    Applied(&'static str),
}

fn iptables(args: &[String]) -> std::io::Result<std::process::Output> {
    Command::new("iptables")
        .arg("-w")
        .arg(LOCK_WAIT_SECS)
        .args(args)
        .output()
}

fn iptables_s(chain: &str) -> std::io::Result<std::process::Output> {
    iptables(&["-S".to_owned(), chain.to_owned()])
}

/// Adds (or refreshes) the pod-range accepts in the host FORWARD chain when
/// it drops forwarded traffic ([`plan`]); blocking (runs `iptables`).
///
/// # Errors
/// The failing `iptables` command and its stderr.
pub fn ensure(ranges: &[Ipv4Cidr]) -> Result<Outcome, String> {
    let ranges = crate::pod_masq::normalize(ranges);
    let fwd = match iptables_s("FORWARD") {
        Ok(o) if o.status.success() => parse_forward(&String::from_utf8_lossy(&o.stdout)),
        Ok(o) => {
            return Err(format!(
                "iptables -S FORWARD: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Outcome::NoIptables),
        Err(e) => return Err(format!("iptables -S FORWARD: {e}")),
    };
    let child = iptables_s(CHILD_CHAIN)
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    match plan(&fwd, child.as_deref(), &ranges) {
        Plan::NotNeeded => Ok(Outcome::NotNeeded),
        Plan::Unchanged => Ok(Outcome::Unchanged),
        Plan::Apply { reason, cmds } => {
            for cmd in &cmds {
                let out = iptables(cmd).map_err(|e| format!("iptables {}: {e}", cmd.join(" ")))?;
                if !out.status.success() {
                    return Err(format!(
                        "iptables {}: {}",
                        cmd.join(" "),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
            }
            Ok(Outcome::Applied(reason))
        }
    }
}

/// `nft` family keyword of an `nfgen_family`.
#[must_use]
pub const fn family_name(family: u8) -> &'static str {
    match family {
        1 => "inet",
        2 => "ip",
        3 => "arp",
        5 => "netdev",
        7 => "bridge",
        10 => "ip6",
        _ => "unknown",
    }
}

/// Forward-hook base chains with policy drop that [`ensure`] cannot fix:
/// every one outside iptables' `ip filter` table (and `ip filter` too when
/// there is no `iptables` binary), described as `<family> <table> <chain>`.
#[must_use]
pub fn unfixable_drops(chains: &[ChainInfo], iptables_available: bool) -> Vec<String> {
    chains
        .iter()
        .filter(|c| c.drops_by_policy_on(NF_INET_FORWARD))
        .filter(|c| !(iptables_available && c.family == 2 && c.table == "filter"))
        .filter(|c| matches!(c.family, 1 | 2))
        .map(|c| format!("{} {} {}", family_name(c.family), c.table, c.name))
        .collect()
}

/// The fix for one [`unfixable_drops`] entry.
#[must_use]
pub fn manual_fix(chain: &str, ranges: &[Ipv4Cidr]) -> String {
    ranges
        .iter()
        .flat_map(|r| {
            [
                format!("nft insert rule {chain} ip saddr {r} accept"),
                format!("nft insert rule {chain} ip daddr {r} accept"),
            ]
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Reads every nftables chain (netlink; needs `CAP_NET_ADMIN`).
///
/// # Errors
/// The netlink error as text.
pub fn list_chains() -> Result<Vec<ChainInfo>, String> {
    let b = NetlinkNftBackend::open().map_err(|e| e.to_string())?;
    b.list_all_chains(AF_UNSPEC).map_err(|e| e.to_string())
}

/// What a FORWARD check found, for [`crate::diagnose::preflight`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ForwardProbe {
    /// Not checked (no `CAP_NET_ADMIN`, not an agent node, or the error path).
    #[default]
    NotProbed,
    /// Nothing drops forwarded pod traffic.
    Clear,
    /// iptables FORWARD drops it; the server adds [`CHILD_CHAIN`] at startup.
    IptablesDrop,
    /// A forward chain the server will not edit drops it.
    NftDrop,
}

/// Read-only probe for preflight (`iptables -S` + nftables chain dump).
#[must_use]
pub fn probe(ranges: &[Ipv4Cidr]) -> ForwardProbe {
    let ranges = crate::pod_masq::normalize(ranges);
    let fwd = iptables_s("FORWARD")
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_forward(&String::from_utf8_lossy(&o.stdout)));
    let nft_drop = list_chains().is_ok_and(|c| !unfixable_drops(&c, fwd.is_some()).is_empty());
    if nft_drop {
        ForwardProbe::NftDrop
    } else if fwd.is_some_and(|f| f.blocking_reason().is_some() && !f.covers(&ranges)) {
        ForwardProbe::IptablesDrop
    } else {
        ForwardProbe::Clear
    }
}

/// [`ensure`] + the nftables check, with one log line per outcome that
/// matters (blocking; called next to [`crate::pod_masq::ensure`]).
pub fn ensure_logged(ranges: &[Ipv4Cidr]) {
    let shown = crate::pod_masq::normalize(ranges)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let outcome = ensure(ranges);
    match &outcome {
        Ok(Outcome::Applied(reason)) => crate::log::info(
            "node-network",
            "forward_accept",
            format!(
                "outcome=applied chain={CHILD_CHAIN} ranges={shown} reason={} \
                 detail={}",
                crate::log::quote_value(reason),
                crate::log::quote_value(&format!(
                    "inserted `-j {CHILD_CHAIN}` at the top of the iptables FORWARD chain, \
                     accepting pod traffic to and from {shown}"
                )),
            ),
        ),
        Ok(_) => {}
        Err(e) => crate::log::warn(
            "node-network",
            "forward_accept_failed",
            format!(
                "error={} ranges={shown} detail={}",
                crate::log::quote_value(e),
                crate::log::quote_value(
                    "pod-to-pod traffic through this node may be dropped by the host FORWARD chain"
                ),
            ),
        ),
    }
    let iptables_ok = !matches!(outcome, Ok(Outcome::NoIptables));
    // The agent re-runs this every resync: report a chain it cannot fix once.
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if REPORTED.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    if let Ok(chains) = list_chains() {
        let normalized = crate::pod_masq::normalize(ranges);
        for chain in unfixable_drops(&chains, iptables_ok) {
            REPORTED.store(true, std::sync::atomic::Ordering::Relaxed);
            crate::log::warn(
                "node-network",
                "forward_drop",
                format!(
                    "chain={} ranges={shown} detail={} fix={}",
                    crate::log::quote_value(&chain),
                    crate::log::quote_value(
                        "this nftables forward chain drops by policy and is not managed by \
                         iptables, so RustKube does not edit it: pod-to-pod traffic through \
                         this node is dropped"
                    ),
                    crate::log::quote_value(&manual_fix(&chain, &normalized)),
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_proxy::rk_proxy_nft::{NF_ACCEPT, NF_DROP, NFPROTO_INET, NFPROTO_IPV4};

    fn cidr(s: &str) -> Ipv4Cidr {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    /// `iptables -S FORWARD` on a stock Docker 27 host.
    const DOCKER: &str =
        "-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n";

    #[test]
    fn docker_forward_drop_gets_a_child_chain_jumped_from_the_top() {
        let fwd = parse_forward(DOCKER);
        assert!(fwd.policy_drop && !fwd.jumps_to_child);
        let ranges = [cidr("10.244.0.0/16")];
        let Plan::Apply { reason, cmds } = plan(&fwd, None, &ranges) else {
            panic!("{:?}", plan(&fwd, None, &ranges));
        };
        assert!(reason.contains("policy is DROP"), "{reason}");
        let cmds: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            cmds,
            [
                "-N RUSTKUBE-FORWARD",
                "-A RUSTKUBE-FORWARD -s 10.244.0.0/16 -j ACCEPT",
                "-A RUSTKUBE-FORWARD -d 10.244.0.0/16 -j ACCEPT",
                "-I FORWARD 1 -j RUSTKUBE-FORWARD",
            ]
        );
    }

    #[test]
    fn second_run_is_a_no_op_and_new_ranges_refresh_only_the_child_chain() {
        let ranges = [cidr("10.244.0.0/24")];
        let after = format!("{DOCKER}-A FORWARD -j {CHILD_CHAIN}\n");
        let fwd = parse_forward(&after);
        assert!(fwd.jumps_to_child);
        let child = format!("-N {CHILD_CHAIN}\n{}\n", child_rules(&ranges).join("\n"));
        assert_eq!(plan(&fwd, Some(&child), &ranges), Plan::Unchanged);
        // A node joined: flush + refill, no second jump.
        let more = [cidr("10.244.0.0/24"), cidr("10.244.1.0/24")];
        let Plan::Apply { cmds, .. } = plan(&fwd, Some(&child), &more) else {
            panic!();
        };
        assert_eq!(cmds[0], ["-F", CHILD_CHAIN]);
        assert_eq!(cmds.len(), 1 + 4);
        assert!(!cmds.iter().any(|c| c.first().is_some_and(|a| a == "-I")));
        // Docker re-created FORWARD (our jump gone) but the chain is intact.
        let Plan::Apply { cmds, .. } = plan(&parse_forward(DOCKER), Some(&child), &ranges) else {
            panic!();
        };
        assert_eq!(
            cmds.last().map(|c| c.join(" ")).as_deref(),
            Some("-I FORWARD 1 -j RUSTKUBE-FORWARD")
        );
    }

    #[test]
    fn accept_policy_or_existing_accepts_need_nothing() {
        let ranges = [cidr("10.244.0.0/16")];
        let open = parse_forward("-P FORWARD ACCEPT\n-A FORWARD -j DOCKER-USER\n");
        assert_eq!(plan(&open, None, &ranges), Plan::NotNeeded);
        // flannel / K3s already accept a covering range both ways.
        let flannel = parse_forward(
            "-P FORWARD DROP\n-A FORWARD -s 10.244.0.0/16 -j ACCEPT\n-A FORWARD -d 10.244.0.0/16 -j ACCEPT\n",
        );
        assert!(flannel.covers(&ranges));
        assert_eq!(plan(&flannel, None, &ranges), Plan::NotNeeded);
        // Only one direction covered: still blocked.
        let half = parse_forward("-P FORWARD DROP\n-A FORWARD -s 10.0.0.0/8 -j ACCEPT\n");
        assert!(matches!(plan(&half, None, &ranges), Plan::Apply { .. }));
        assert_eq!(plan(&open, None, &[]), Plan::NotNeeded);
    }

    #[test]
    fn an_unconditional_reject_rule_is_blocking_too() {
        let fwd = parse_forward(
            "-P FORWARD ACCEPT\n-A FORWARD -j REJECT --reject-with icmp-host-prohibited\n",
        );
        assert!(!fwd.policy_drop && fwd.unconditional_drop);
        let Plan::Apply { reason, .. } = plan(&fwd, None, &[cidr("10.244.0.0/16")]) else {
            panic!();
        };
        assert!(reason.contains("unconditional"), "{reason}");
        // A conditional drop is not.
        let cond = parse_forward("-P FORWARD ACCEPT\n-A FORWARD -i docker0 -o docker0 -j DROP\n");
        assert_eq!(cond.blocking_reason(), None);
    }

    fn chain(family: u8, table: &str, name: &str, policy: u32) -> ChainInfo {
        ChainInfo {
            family,
            table: table.to_owned(),
            name: name.to_owned(),
            hooknum: Some(NF_INET_FORWARD),
            priority: Some(0),
            policy: Some(policy),
            chain_type: Some("filter".to_owned()),
        }
    }

    #[test]
    fn only_non_iptables_forward_drops_are_reported_with_an_nft_fix() {
        let chains = [
            chain(NFPROTO_IPV4, "filter", "FORWARD", NF_DROP),
            chain(NFPROTO_INET, "filter", "forward", NF_DROP),
            chain(NFPROTO_INET, "firewalld", "filter_FORWARD", NF_ACCEPT),
        ];
        assert_eq!(unfixable_drops(&chains, true), ["inet filter forward"]);
        // No iptables binary: Docker's iptables-nft chain cannot be fixed either.
        assert_eq!(
            unfixable_drops(&chains, false),
            ["ip filter FORWARD", "inet filter forward"]
        );
        assert_eq!(
            manual_fix("inet filter forward", &[cidr("10.244.0.0/16")]),
            "nft insert rule inet filter forward ip saddr 10.244.0.0/16 accept; \
             nft insert rule inet filter forward ip daddr 10.244.0.0/16 accept"
        );
    }
}
