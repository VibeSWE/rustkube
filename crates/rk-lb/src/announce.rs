//! What a node's speaker announces in `--lb-mode=l2`.
//!
//! The controller writes the decision on each Service
//! ([`crate::svc::ANNOTATION_ANNOUNCED_BY`]); a speaker announces exactly the
//! addresses that
//!
//! * the annotation gives to THIS node,
//! * the same Service shows in `status.loadBalancer.ingress`,
//! * belong to a configured pool, re-checked here, so that whoever can
//!   write a Service's status or annotations still cannot make a node
//!   answer ARP for an arbitrary address on the operator's network, and
//! * belong to a Service RustKube owns ([`crate::svc::is_owned`]) with a
//!   class it implements.
//!
//! The result is a set: an address shared by several Services is announced
//! once.

use std::collections::BTreeSet;
use std::net::IpAddr;

use rk_api_core::Service;

use crate::pool::PoolSet;
use crate::svc::{
    ANNOTATION_ANNOUNCED_BY, class_is_ours, is_owned, parse_announced_by, status_ips,
};

/// The addresses `node` announces for `svc`.
#[must_use]
pub fn targets_of(svc: &Service, node: &str, pools: &PoolSet) -> BTreeSet<IpAddr> {
    if !class_is_ours(svc) || !is_owned(svc) {
        return BTreeSet::new();
    }
    let Some(value) = svc
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANNOTATION_ANNOUNCED_BY))
    else {
        return BTreeSet::new();
    };
    let shown = status_ips(svc);
    parse_announced_by(value)
        .into_iter()
        .filter(|(ip, n)| n == node && shown.contains(ip) && pools.contains(*ip))
        .map(|(ip, _)| ip)
        .collect()
}

/// The addresses `node` announces across `services`.
#[must_use]
pub fn targets<'a, I>(services: I, node: &str, pools: &PoolSet) -> BTreeSet<IpAddr>
where
    I: IntoIterator<Item = &'a Service>,
{
    services
        .into_iter()
        .flat_map(|s| targets_of(s, node, pools))
        .collect()
}

/// The nodes that may announce an address: alive (lease advancing) and
/// eligible (not excluded from external load balancers), narrowed, for
/// each Service holding the address with `externalTrafficPolicy: Local`,
/// to the nodes running one of its ready endpoints (`None` entries are
/// `Cluster` holders, which accept any node). An empty result means the
/// address has no announcer and is unreachable until one appears.
#[must_use]
pub fn candidates<'a, I>(
    alive: &BTreeSet<String>,
    eligible: &BTreeSet<String>,
    local_endpoint_nodes: I,
) -> BTreeSet<String>
where
    I: IntoIterator<Item = Option<&'a BTreeSet<String>>>,
{
    let mut out: BTreeSet<String> = alive.intersection(eligible).cloned().collect();
    for set in local_endpoint_nodes.into_iter().flatten() {
        out.retain(|n| set.contains(n));
    }
    out
}
