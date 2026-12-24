//! Consolidated integration test suite for `rk-api-core` (`roundtrip` + `validation`).

#![allow(clippy::expect_used)]

#[path = "../support/fixtures.rs"]
pub mod fixtures;
#[path = "../support/wire.rs"]
pub mod wire;

mod core_rules_v138;
mod pod_resize_v138;
mod pod_resources_v138;
mod pod_status_v138;
mod pod_v138;
mod resource_rules_v138;
mod roundtrip;
mod validation;
