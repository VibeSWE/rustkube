//! `rk-lb` integration suite (one test binary).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod announce_props;
mod elect_props;
mod ipam_props;
mod liveness_props;
mod nodeip_props;
mod pool_props;
mod route_props;
mod wire_props;
