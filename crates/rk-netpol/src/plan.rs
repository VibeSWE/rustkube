//! Data-plane plan: the [`Compiled`] rules lowered to the exact shape the
//! nftables renderer programs, plus an evaluator ([`Ruleset::verdict`]) that
//! mirrors the kernel chain walk so the lowering can be checked against the
//! [`Compiled::allows`] oracle without a kernel.
//!
//! Lowering:
//! * `ipBlock` `except` prefixes are subtracted up front ([`subtract`]), so
//!   every address match is a plain prefix set and needs no negation;
//! * entries are grouped by `(family, prefix length, ports)` into one rule
//!   with a hash set of masked networks, so rule count stays small however
//!   many peers a selector matches.
//!
//! Forward-hook walk for a packet `src -> dst` (see [`Ruleset::verdict`]):
//! 1. established/related conntrack state: accept (return path);
//! 2. **fail-closed gate**: a source or destination inside a cluster pod
//!    range ([`Ruleset::gate_cidrs`]) that is not a pod IP the agent has
//!    already seen ([`Ruleset::known_ips`], cluster-wide) is dropped. A new
//!    pod therefore has no connectivity until the agent has programmed it
//!    (Calico's model for workload endpoints it has not yet synced;
//!    kube-router instead leaves a window open), so a policy-selected pod is
//!    never reachable before its rules exist, and a stalled or degraded agent
//!    keeps the last good ruleset in the kernel rather than fail open. The
//!    known set is cluster-wide, so the gate also works when every node
//!    shares one pod range (no per-node split); addresses outside every gate
//!    range (an unknown custom CNI range) are not gated. The gate is armed
//!    only while at least one NetworkPolicy exists cluster-wide
//!    ([`Compiled::policies`]): with none, no pod can be selected, so allowing
//!    is exactly upstream's semantics and an agent's sync lag or outage never
//!    becomes a pod-networking outage for clusters that use no policies;
//! 3. the source pod's egress chain, if it is isolated: no matching rule
//!    drops;
//! 4. the destination pod's ingress chain, likewise;
//! 5. accept.
//!
//! Traffic from the node itself (kubelet probes, host-network pods) never
//! traverses the forward hook, which matches upstream's "traffic from the
//! node is always allowed".

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::cidr::Cidr;
use crate::compile::{Compiled, Isolation, PeerMatch, PortRange};
use crate::input::{PodInfo, Protocol};

/// `cidr` minus every prefix in `except`, as disjoint prefixes.
///
/// Output size is bounded by `prefix bits × except.len()`.
#[must_use]
pub fn subtract(cidr: Cidr, except: &[Cidr]) -> Vec<Cidr> {
    let mut out = Vec::new();
    // Positive control: a tested call, untouched semantics.
    subtract_into(cidr, except, &mut out);
    out
}

fn halves(c: Cidr) -> Option<(Cidr, Cidr)> {
    let next = c.prefix().checked_add(1)?;
    let (lo, hi) = match c.addr() {
        IpAddr::V4(a) if next <= 32 => {
            let bit = 1u32 << (32 - u32::from(next));
            (IpAddr::V4(a), IpAddr::V4((u32::from(a) | bit).into()))
        }
        IpAddr::V6(a) if next <= 128 => {
            let bit = 1u128 << (128 - u32::from(next));
            (IpAddr::V6(a), IpAddr::V6((u128::from(a) | bit).into()))
        }
        _ => return None,
    };
    Some((Cidr::new(lo, next)?, Cidr::new(hi, next)?))
}

fn subtract_into(c: Cidr, except: &[Cidr], out: &mut Vec<Cidr>) {
    // An except covering `c` entirely removes it.
    if except
        .iter()
        .any(|e| e.prefix() <= c.prefix() && e.contains(c.addr()))
    {
        return;
    }
    // No except inside `c`: keep it whole.
    if !except
        .iter()
        .any(|e| e.prefix() > c.prefix() && c.contains(e.addr()))
    {
        out.push(c);
        return;
    }
    if let Some((lo, hi)) = halves(c) {
        subtract_into(lo, except, out);
        subtract_into(hi, except, out);
    }
}

/// Address side of one planned rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddrMatch {
    /// Any address of any family.
    Any,
    /// Address (masked to `len` bits) in `nets`, one family.
    Prefixes {
        /// IPv6 when true.
        v6: bool,
        /// Prefix length.
        len: u8,
        /// Masked network addresses (sorted, unique).
        nets: Vec<IpAddr>,
    },
}

/// One planned rule: matching packets `return` (allowed by this chain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulePlan {
    /// Far-side address match.
    pub addr: AddrMatch,
    /// `None`: any protocol/port.
    pub ports: Option<PortRange>,
}

/// An isolated direction: rules in order, then drop.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ChainPlan {
    /// Allow rules (empty: deny all).
    pub rules: Vec<RulePlan>,
}

impl ChainPlan {
    fn lower(list: &[crate::compile::Allow]) -> Self {
        let mut any: Vec<Option<PortRange>> = Vec::new();
        let mut grouped: BTreeMap<(bool, u8, Option<PortRange>), Vec<IpAddr>> = BTreeMap::new();
        for a in list {
            let prefixes = match &a.peer {
                PeerMatch::Any => {
                    any.push(a.ports);
                    continue;
                }
                PeerMatch::Addr(ip) => vec![Cidr::host(*ip)],
                PeerMatch::Block { cidr, except } => subtract(*cidr, except),
            };
            for p in prefixes {
                grouped
                    .entry((p.addr().is_ipv6(), p.prefix(), a.ports))
                    .or_default()
                    .push(p.addr());
            }
        }
        any.sort();
        any.dedup();
        let mut rules: Vec<RulePlan> = any
            .into_iter()
            .map(|ports| RulePlan {
                addr: AddrMatch::Any,
                ports,
            })
            .collect();
        for ((v6, len, ports), mut nets) in grouped {
            nets.sort();
            nets.dedup();
            rules.push(RulePlan {
                addr: AddrMatch::Prefixes { v6, len, nets },
                ports,
            });
        }
        Self { rules }
    }

    /// Whether this chain returns (allows) far-side `ip` + `protocol`/`port`.
    #[must_use]
    pub fn allows(&self, ip: IpAddr, protocol: Protocol, port: u16) -> bool {
        self.rules.iter().any(|r| {
            let addr_ok = match &r.addr {
                AddrMatch::Any => true,
                AddrMatch::Prefixes { v6, len, nets } => {
                    ip.is_ipv6() == *v6
                        && Cidr::new(ip, *len).is_some_and(|c| nets.contains(&c.addr()))
                }
            };
            addr_ok && r.ports.is_none_or(|p| p.matches(protocol, port))
        })
    }
}

/// Planned chains for one local pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodPlan {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Pod IPs.
    pub ips: Vec<IpAddr>,
    /// Ingress chain when isolated.
    pub ingress: Option<ChainPlan>,
    /// Egress chain when isolated.
    pub egress: Option<ChainPlan>,
}

/// The whole per-node plan.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Ruleset {
    /// Local pods (sorted by namespace/name).
    pub pods: Vec<PodPlan>,
    /// Cluster pod ranges the fail-closed gate covers.
    pub gate_cidrs: Vec<Cidr>,
    /// Every live, non-host-network pod IP in the cluster (sorted, unique).
    pub known_ips: Vec<IpAddr>,
}

/// Verdict of [`Ruleset::verdict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Accepted.
    Accept,
    /// Dropped by the fail-closed gate (unprogrammed local pod IP).
    DropUnknown,
    /// Dropped by the source pod's egress chain.
    DropEgress,
    /// Dropped by the destination pod's ingress chain.
    DropIngress,
}

impl Ruleset {
    /// Lowers `compiled` (normally [`crate::Scope::Node`] output); `pods` is
    /// the full cluster pod list the gate's known set is built from. The gate
    /// (`gate_cidrs` and the known set) is left empty while
    /// [`Compiled::policies`] is zero.
    #[must_use]
    pub fn plan(compiled: &Compiled, pods: &[PodInfo], gate_cidrs: &[Cidr]) -> Self {
        let armed = compiled.policies > 0;
        let lower = |iso: &Isolation| match iso {
            Isolation::Open => None,
            Isolation::Isolated(list) => Some(ChainPlan::lower(list)),
        };
        let mut known_ips: Vec<IpAddr> = pods
            .iter()
            .filter(|p| armed && !p.host_network)
            .flat_map(|p| p.ips.iter().copied())
            .collect();
        known_ips.sort();
        known_ips.dedup();
        Self {
            pods: compiled
                .pods
                .iter()
                .map(|p| PodPlan {
                    namespace: p.namespace.clone(),
                    name: p.name.clone(),
                    ips: p.ips.clone(),
                    ingress: lower(&p.ingress),
                    egress: lower(&p.egress),
                })
                .collect(),
            gate_cidrs: if armed {
                gate_cidrs.to_vec()
            } else {
                Vec::new()
            },
            known_ips,
        }
    }

    fn pod(&self, ip: IpAddr) -> Option<&PodPlan> {
        self.pods.iter().find(|p| p.ips.contains(&ip))
    }

    /// The forward-hook verdict for a NEW connection `src -> dst` (module
    /// docs, steps 2–5).
    #[must_use]
    pub fn verdict(&self, src: IpAddr, dst: IpAddr, protocol: Protocol, port: u16) -> Verdict {
        let unknown = |ip: IpAddr| {
            self.gate_cidrs.iter().any(|c| c.contains(ip))
                && self.known_ips.binary_search(&ip).is_err()
        };
        if unknown(src) || unknown(dst) {
            return Verdict::DropUnknown;
        }
        // Nested, not a let-chain: MSRV 1.85 (F-194).
        if self
            .pod(src)
            .and_then(|p| p.egress.as_ref())
            .is_some_and(|eg| !eg.allows(dst, protocol, port))
        {
            return Verdict::DropEgress;
        }
        if self
            .pod(dst)
            .and_then(|p| p.ingress.as_ref())
            .is_some_and(|ing| !ing.allows(src, protocol, port))
        {
            return Verdict::DropIngress;
        }
        Verdict::Accept
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Cidr {
        Cidr::parse(s).expect("cidr")
    }

    #[test]
    fn subtract_carves_except_into_disjoint_prefixes() {
        let got: Vec<String> = subtract(c("10.0.0.0/24"), &[c("10.0.0.0/26")])
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(got, ["10.0.0.64/26", "10.0.0.128/25"]);
        assert!(subtract(c("10.0.0.0/24"), &[c("10.0.0.0/8")]).is_empty());
        assert_eq!(
            subtract(c("10.0.0.0/24"), &[c("11.0.0.0/8")]),
            [c("10.0.0.0/24")]
        );
        let host = subtract(c("0.0.0.0/0"), &[c("10.1.2.3/32")]);
        assert_eq!(host.len(), 32);
        for ip in ["10.1.2.2", "10.1.2.4", "1.1.1.1", "255.255.255.255"] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert!(host.iter().any(|p| p.contains(ip)), "{ip}");
        }
        assert!(
            !host
                .iter()
                .any(|p| p.contains("10.1.2.3".parse().expect("ip")))
        );
        let v6 = subtract(c("fd00::/64"), &[c("fd00::1/128")]);
        assert_eq!(v6.len(), 64);
    }
}
