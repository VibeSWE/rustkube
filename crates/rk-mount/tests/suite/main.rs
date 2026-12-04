//! Consolidated `rk-mount` integration suite (one test binary).

#[path = "../common/mod.rs"]
mod common;

mod fsgroup;
mod mounts;
mod subpath_escape;
