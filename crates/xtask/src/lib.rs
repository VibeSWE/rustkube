//! # `xtask` — RustKube workspace guardrails & automation
//!
//! Tier 3 workspace tooling enforcing architectural invariants from Track 10 and
//! ADRs 012, 020, and 024:
//! * [`dep_lint`]: enforces the strict 4-tier Cargo workspace DAG (zero `common`
//!   god-crate, Tier-2 storage isolation, Tier-0 zero-async-runtime purity, and
//!   ADR-020 dependency hygiene).
//! * [`ledger`]: parses and validates `conformance/ledger.toml` and enforces the
//!   monotonic pass-only CNCF conformance ratchet.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dep_lint;
pub mod ledger;
