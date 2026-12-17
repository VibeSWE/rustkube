//! # `rk-meta-soa` — Tier 0 data-oriented object metadata (ADR-015)
//!
//! * [`SymbolTable`]: epoch-swept `SymId(u32)` interner for namespaces, names and labels.
//! * [`HotMetaRow`]: exactly one 64-byte cache line of hot metadata per object
//!   (size and alignment are checked at compile time).
//! * [`HotMetaTable`]: flat row table with a sorted label arena, exact Kubernetes
//!   label-selector evaluation and a 64-bit label Bloom pre-filter with zero false
//!   negatives.
//!
//! Zero I/O, zero dependencies, zero `unsafe`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]

mod hash;
pub mod selector;
pub mod symbol;
pub mod table;
mod upstream_parse;

pub use selector::{
    LabelSelector, Op, Requirement, SelectorParseError, bloom_key_bit, bloom_may_match,
    bloom_pair_bits, label_bloom,
};
pub use symbol::{SymId, SymbolTable};
pub use table::{
    FLAG_COLD_TIER, FLAG_DELETED, FLAG_HAS_FINALIZERS, FLAG_TERMINATING, HotMetaRow, HotMetaTable,
    ObjectKey, ObjectMeta, SelectStats, pack_ref, unpack_ref,
};
pub use upstream_parse::label_parse_error;
