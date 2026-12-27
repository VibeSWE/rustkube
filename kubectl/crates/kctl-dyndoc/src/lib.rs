//! Tier-0 generic dynamic document (`DynDoc`) and JSON kernel for `kctl`.
//!
//! This crate is a strictly safe, zero-dependency, zero-async hot kernel:
//! * flat arena values (`DynNode`, `NodeId`) with sorted object entries,
//! * contiguous UTF-8 string spans (`StrSpan`),
//! * iterative RFC 8259 JSON parser and canonical JSON encoder,
//! * reusable `ScratchBuf` and `ParseScratch` buffers that shrink above 64 KiB,
//! * direct arena builder (`DocBuilder`) for YAML/patch/kustomize transforms.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod doc;
mod error;
mod json;
mod scratch;

pub use doc::{DocBuilder, DynDoc, DynNode, NodeId, ObjectEntry, PathSegment, StrSpan};
pub use error::{Error, ErrorKind};
pub use json::{
    encode_json, encode_json_kubectl, encode_json_pretty, encode_json_pretty_with_scratch,
    encode_json_with_scratch, encode_node_json, encode_node_json_with_scratch, parse_json,
    parse_json_into,
};
pub use scratch::{ParseLimits, ParseScratch, SCRATCH_MAX_RETAIN_BYTES, ScratchBuf};
