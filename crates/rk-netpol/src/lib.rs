//! # `rk-netpol` — pure NetworkPolicy compiler
//!
//! Tier-1, zero-I/O, zero-async compiler from `networking.k8s.io/v1`
//! NetworkPolicies plus the current Pods and Namespaces to per-pod allow rules
//! ([`compile`]), and a reference verdict oracle ([`Compiled::allows`]) that the
//! nftables renderer is tested against.
//!
//! Enforcement is CNI-agnostic: pods are identified only by their pod IPs, so
//! ingress rules are enforced on the destination pod's node and egress rules on
//! the source pod's node ([`Scope::Node`]), over any CNI (Flannel VXLAN, bridge,
//! host-gw, ...). See [`compile`](mod@compile) for the exact upstream semantics.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod cidr;
pub mod compile;
pub mod input;
pub mod plan;

pub use cidr::Cidr;
pub use compile::{
    Allow, Compiled, Isolation, Issue, PeerMatch, PodRules, PortRange, Scope, compile,
};
pub use input::{NAMESPACE_NAME_LABEL, NamedPort, NamespaceInfo, PodInfo, Protocol};
pub use plan::{AddrMatch, ChainPlan, PodPlan, RulePlan, Ruleset, Verdict, subtract};
