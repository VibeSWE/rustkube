//! Foundation of the `rustkube server` crates: the compact [`error::ServerError`]
//! (with its stable [`error::ErrorCode`]), durable directory creation
//! ([`fs`]) and the runtime-selection config types ([`runtime`]).
//!
//! Split out of `rustkube-server-single` so that leaf subsystems (the managed
//! runtime, the node streaming seam) can live in their own crates and compile
//! in parallel with `rk-apiserver`. It has no workspace dependencies on
//! purpose: keep it that way, or it lands back on the build's critical path.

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

pub mod cidr;
pub mod error;
pub mod fs;
pub mod log;
pub mod runtime;

pub use cidr::Ipv4Cidr;
