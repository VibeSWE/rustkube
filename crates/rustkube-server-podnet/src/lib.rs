//! Host pod-network firewall helpers (`pod_masq` nftables masquerade and
//! `forward_accept` host `FORWARD` chain inspection/reconciliation), split out
//! of `rustkube-server-single` so they compile early in parallel with
//! `rk-apiserver`, `rk-kubelet`, and `rk-proxy`.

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
pub mod pod_masq;
