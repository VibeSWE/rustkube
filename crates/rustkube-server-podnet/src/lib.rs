//! Host pod-network firewall helpers (`pod_masq` nftables masquerade,
//! `forward_accept` host `FORWARD` chain inspection/reconciliation and
//! `iptables_hint`, the kubelet's marker of the host's iptables backend),
//! split out of `rustkube-server-single` so they compile early in parallel
//! with `rk-apiserver`, `rk-kubelet`, and `rk-proxy`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod forward_accept;
pub mod iptables_hint;
pub mod pod_masq;
