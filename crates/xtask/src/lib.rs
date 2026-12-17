//! # `xtask` — RustKube workspace guardrails & automation
//!
//! Tier 3 workspace tooling enforcing architectural invariants from Track 10 and
//! ADRs 012, 020, and 024:
//! * [`doc_lint`]: enforces the strict no-markdown guardrail (only root
//!   `AGENTS.md`, root `README.md`, and `dashboard/` Pages content may be
//!   created or modified; historical `docs/**/*.md` files are frozen in place).
//! * [`dep_lint`]: enforces the strict 4-tier Cargo workspace DAG (zero `common`
//!   god-crate, Tier-2 storage isolation, Tier-0 zero-async-runtime purity,
//!   hot-vs-cold crate boundaries, and ADR-020 dependency hygiene).
//! * [`perf_lint`]: pure-Rust static performance guardrail scanner enforcing
//!   bounds-check elimination, hot-loop allocation/SipHash bans, and advisory
//!   cold-path, monomorphization, layout, contract, and lock hygiene warnings.
//! * [`ledger`]: parses and validates `conformance/ledger.toml` and enforces the
//!   monotonic pass-only CNCF conformance ratchet.
//! * [`apigen`]: offline Kubernetes API type + relocation-free descriptor-table
//!   generator from the checked-in schema IR, with a byte-exact staleness gate.
//! * [`conformance_ratchet`]: populates `conformance/ledger.toml` from upstream
//!   Kubernetes `e2e.test`, runs unmodified `e2e.test` / `sonobuoy` over native
//!   Protobuf (`application/vnd.kubernetes.protobuf`), evaluates ratchet
//!   regressions/promotions, and archives immutable run artifacts.
//! * [`served_surface`]: `regen-surface` — generated, conflict-free `missing`
//!   list of `tools/served-surface/surface.json` (prune-only regen, git merge
//!   driver, `--check`).
//! * [`migration_ledger`]: `migration-ledger` — reserved, collision-free IDs
//!   of numbered durable migrations (`migrations/ledger.toml`).
//! * [`harness_runner`]: `harness-check` — parallel native-Rust runner for
//!   Tier-1 Python/shell/JSON syntax, unit, and self-test suites.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod apigen;
pub mod conformance_ratchet;
pub mod dep_lint;
pub(crate) mod dep_lint_attrs;
pub mod doc_lint;
pub mod harness_runner;
pub mod ledger;
pub mod migration_ledger;
pub mod perf_lint;
pub mod perf_lint_baseline;
pub mod perf_lint_security;
pub mod served_surface;
