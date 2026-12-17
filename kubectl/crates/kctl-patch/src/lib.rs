//! Tier-0 patch engine for `kctl`: RFC 6902 JSON Patch, RFC 7386 JSON Merge
//! Patch, Kubernetes Strategic Merge Patch, client-side three-way apply merge,
//! and Server-Side Apply `FieldsV1` helpers.
//!
//! This crate is strictly safe, zero-async, and allocates only standard
//! containers plus `kctl-dyndoc` arena documents. The hot path exposes reusable
//! [`kctl_dyndoc::ScratchBuf`] decoding and zero-allocation patch classification.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod error;
mod json_patch;
mod merge_patch;
mod pointer;
mod smp;
pub mod ssa;
mod three_way;
mod util;

pub use error::{PatchError, PatchErrorKind};
pub use json_patch::apply_json_patch;
pub use merge_patch::apply_merge_patch;
pub use pointer::{
    PatchOp, PointerSegments, classify_patch_op, parse_pointer, unescape_pointer_token_into,
};
pub use smp::{
    MergeRule, SmpFieldStrategy, SmpOutcome, SmpOverrides, SmpResolver, SmpSchemaLookup,
    apply_strategic_merge_patch, apply_strategic_merge_patch_outcome,
};
pub use ssa::{FieldSetDiff, diff_fields_v1, extract_fields_v1};
pub use three_way::{LAST_APPLIED_ANNOTATION, apply_three_way_merge, compute_three_way_patch};

/// Static patch dialect classification shared across `kctl` command paths.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum PatchType {
    /// RFC 6902 JSON Patch (array of operations).
    Json,
    /// RFC 7386 JSON Merge Patch.
    Merge,
    /// Kubernetes Strategic Merge Patch.
    StrategicMerge,
    /// Client-side or server-side apply field-management patch.
    Apply,
}

const _: () = assert!(core::mem::size_of::<PatchType>() <= 1);

impl PatchType {
    /// Returns the stable lowercase identifier for the patch dialect.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Merge => "merge",
            Self::StrategicMerge => "strategic",
            Self::Apply => "apply",
        }
    }
}
