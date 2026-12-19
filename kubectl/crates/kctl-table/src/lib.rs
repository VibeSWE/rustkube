//! Tier-0 zero-allocation `kubectl` table formatting for `kctl`.
//!
//! This crate is a strictly safe, zero-external-dependency, zero-async hot
//! kernel providing:
//! * upstream-`kubectl` style table formatting with priority filtering,
//!   `-o wide`, `--no-headers`, `--show-labels`, `-A`, and `--show-kind`,
//! * `-o name` document list formatting,
//! * Kubernetes `HumanDuration` age formatting,
//! * `resource.Quantity` decimal SI / binary IEC parsing, canonical formatting
//!   and numeric comparison,
//! * reusable [`TableScratch`] buffers keeping steady-state formatting
//!   allocation-free.
//!
//! # Examples
//! ```
//! use kctl_dyndoc::ScratchBuf;
//! use kctl_table::{format_duration_human, format_quantity, parse_quantity};
//!
//! let mut out = ScratchBuf::new();
//! format_duration_human(192, &mut out);
//! assert_eq!(out.as_str(), "3m12s");
//!
//! out.reset();
//! let quantity = parse_quantity("1.5Gi").expect("valid quantity");
//! format_quantity(quantity, &mut out);
//! assert_eq!(out.as_str(), "1536Mi");
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod duration;
mod error;
mod fmt_util;
mod quantity;
mod table;

pub use duration::{format_duration_human, format_duration_human_signed};
pub use error::{TableError, TableErrorKind};
pub use quantity::{Quantity, format_quantity, parse_quantity};
pub use table::{
    TableFormatOptions, TableScratch, format_name_list, format_table, format_table_doc,
};
