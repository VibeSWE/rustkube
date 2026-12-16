//! `xtask` integration tests in one binary (AGENTS.md: 1–2 test binaries per
//! crate), so a test run links one ELF instead of one per file.

#![allow(clippy::expect_used)]
mod apigen_integration;
mod conformance_ratchet_integration;
mod guardrails_integration;
mod perf_lint_integration;
