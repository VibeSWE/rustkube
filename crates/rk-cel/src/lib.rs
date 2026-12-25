//! # `rk-cel` — Tier-0 Hot Schema-Typed, KEP-2876 Cost-Budgeted Kubernetes CEL Engine
//!
//! Compiles and evaluates Kubernetes `x-kubernetes-validations` CEL rules directly over
//! [`rk_dyndoc::DynDoc`] (`ValueRef`) with zero JSON round-trip, zero async runtime,
//! zero `regex` / `serde_json` dependencies, and `#![forbid(unsafe_code)]` (Track 03 §2.5).
//!
//! ## Architecture
//! * [`schema`]: Schema-driven [`CelType`] tree, [`ObjectSchema`], OpenAPI v3 `DynDoc`
//!   converter, and [`CelSchemaView`] bridge trait.
//! * Lexer & bounded Pratt/precedence parser with compile-time expansion of all standard CEL
//!   macros (`has`, `all`, `exists`, `exists_one`, `filter`, `map`).
//! * Schema-aware static type checker with closed-schema field enforcement, `oldSelf`
//!   transition-rule detection (`optionalOldSelf`), and compile-time regex pre-compilation.
//! * KEP-2876 static worst-case cost estimator ([`CostEstimate`]) rejecting unbounded nested
//!   comprehensions at CRD compile time, paired with a deterministic runtime cost counter.
//! * Linear-time `O(n · m)` Thompson NFA regex engine ([`NfaRegex`]) — zero ReDoS, zero
//!   external `regex` crate dependency.
//! * Full Kubernetes CEL standard library: core conversions, string/regex/optional extensions,
//!   `quantity()` (via [`rk_api_meta::Quantity`]), `duration()` (via [`rk_api_meta::Duration`]),
//!   `timestamp()` (via [`rk_api_meta::Time`]), `url()`, `ip()`, `cidr()`, `lists`, `sets`,
//!   and `format.*` (via `rk_api_meta::validation`).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

mod ast;
mod authz;
mod celgo_cost;
pub mod cost;
pub mod diag;
pub mod error;
pub mod eval;
mod lexer;
mod parser;
pub mod program;
pub mod regex_nfa;
pub mod schema;
pub mod semver;
pub mod shard;
mod stdlib;
mod suggest;
pub mod typecheck;
pub mod value;

pub use authz::{AuthzCheck, AuthzDecision, CelAuthorizer};
pub use cost::{
    CostEstimate, DEFAULT_PER_CRD_COST_BUDGET, DEFAULT_PER_RULE_COST_BUDGET,
    DEFAULT_RUNTIME_COST_BUDGET, MAX_K8S_OBJECT_BYTES,
};
pub use diag::{CelDiagnostic, CelDiagnostics, check_diagnostics};
pub use error::{CelError, CelErrorKind};
pub use eval::{EvalContext, EvalOutcome, EvalScratch, ExtraVar};
pub use program::{
    CompileConfig, CompiledProgram, CompiledRuleSet, CompiledValidationRule, DEFAULT_MAX_AST_DEPTH,
    DEFAULT_MAX_AST_NODES, DEFAULT_MAX_EXPR_BYTES, ProgramCache, ProgramKey, RuleFailure,
    ValidationRuleSpec,
};
pub use regex_nfa::{MAX_REGEX_BYTES, MAX_REGEX_STATES, NfaRegex};
pub use schema::{
    CelListType, CelSchemaView, CelStringFormat, CelType, ListSchema, MapSchema, ObjectSchema,
    TYPE_NAME_BYTES_PER_UNIT, UNBOUNDED, escape_cel_ident, unescape_cel_ident,
};
pub use semver::SemVer;
pub use shard::{ShardField, ShardSelector};
pub use typecheck::CompileEnv;
pub use value::{CelTypeKind, EvalValue, FormatValidatorKind, ParsedCidr, ParsedUrl};
