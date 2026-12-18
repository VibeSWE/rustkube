//! Tier-0 compiled Kubernetes `jsonpath`, `custom-columns`, and `--sort-by` engine.
//!
//! This crate is a strictly safe, zero-dependency, zero-async hot kernel:
//! * [`JsonPath`] compiles Kubernetes `jsonpath` templates into static-dispatch IR and
//!   evaluates them directly over [`kctl_dyndoc::DynDoc`] with a reusable [`QueryScratch`],
//! * [`CustomColumns`] compiles `-o custom-columns` specifications once and formats aligned
//!   rows directly into a [`kctl_dyndoc::ScratchBuf`],
//! * [`sort_list_indices`] orders list items with upstream-compatible key comparison.
//!
//! Warmed steady-state [`JsonPath::eval`] performs zero heap allocations.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod ast;
mod custom_columns;
mod error;
mod eval;
mod jsonpath;
mod parser;
mod sort;

pub use custom_columns::CustomColumns;
pub use error::{QueryError, QueryErrorKind};
pub use eval::QueryScratch;
pub use jsonpath::JsonPath;
/// Re-export of [`kctl_dyndoc::ScratchBuf`] for callers that evaluate queries in place.
pub use kctl_dyndoc::ScratchBuf;
pub use sort::{parse_quantity_millis, sort_list_indices};
