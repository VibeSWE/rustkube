//! # `rk-netpol-nft` — nftables NetworkPolicy data plane
//!
//! Renders an [`rk_netpol::Ruleset`] into the private `inet rustkube_netpol`
//! table and applies it with [`NetpolApplier`] over any
//! [`rk_proxy_nft::NftBackend`] (the real netlink backend or the in-memory
//! fake), reusing `rk-proxy-nft`'s netlink codec and owner-marker scheme.
//!
//! Layout (`nft list table inet rustkube_netpol`):
//!
//! ```text
//! chain forward { type filter hook forward priority 0; policy accept;
//!   ct state established,related accept
//!   ip saddr & <pod range mask> == <pod range> ip saddr != @known4 counter drop  # fail-closed gate (only while a policy exists)
//!   ip daddr & <pod range mask> == <pod range> ip daddr != @known4 counter drop  # (cluster-wide pod IPs)
//!   ip saddr vmap @eg4      ip6 saddr vmap @eg6    # jump e<gen>-<k>: egress of the source pod
//!   ip daddr vmap @ing4     ip6 daddr vmap @ing6   # jump i<gen>-<k>: ingress of the destination pod
//! }
//! chain i<gen>-<k> {            # one per isolated local pod and direction
//!   ip saddr & <mask> @i<gen>-<k>-<r> meta l4proto tcp th dport 80-81 return
//!   ...
//!   counter drop
//! }
//! ```
//!
//! Only the forward hook is filtered: traffic from the node itself (kubelet
//! probes, host-network pods) uses the output hook and is always allowed, as
//! upstream requires. Same-node pod-to-pod traffic over a Linux bridge reaches
//! the forward hook only with `br_netfilter` and
//! `net.bridge.bridge-nf-call-iptables=1` (the host or CNI setup must enable
//! it; without it same-node bridged traffic bypasses enforcement).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod applier;
pub mod render;

pub use applier::{
    ERRNO_EMSGSIZE, NETPOL_OWNER_PREFIX, NetpolApplier, SyncReport, is_cutover_too_large,
};
pub use render::{
    CHAIN_FORWARD, CHAIN_INPUT, MAP_EGRESS, MAP_INGRESS, NETPOL_TABLE, Rendered, SET_KNOWN, render,
    render_for, stable_objects_for,
};
