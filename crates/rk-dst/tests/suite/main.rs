//! Consolidated `rk-dst` integration, golden-oracle, DST, and property suite (one test binary).

#![allow(clippy::expect_used)]
mod compat_golden_oracle;
mod dst_lease_fencing;
mod dst_mvcc_cas;
mod dst_wal_crash;
mod dst_watch_conformance;
mod linearizability_apiserver;
mod prop_meta_soa;
