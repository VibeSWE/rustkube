//! Tier-1 compact OpenAPI v3 schema index, SMP descriptors, validation, and `explain`.
//!
//! The crate is strictly safe, zero-external-dependency, and zero-async. It ships a
//! built-in offline Kubernetes schema registry with exact strategic merge patch
//! descriptors and Kustomize cross-resource name-reference metadata, can ingest live
//! OpenAPI v3 `components.schemas` JSON, and persists the registry in a compact
//! length-prefixed binary cache for fast disk loads.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod builtin;
mod error;
mod explain;
mod gvk;
mod openapi;
mod registry;
mod schema;
mod validate;

pub use error::{OpenApiError, OpenApiErrorKind};
pub use gvk::{Gvk, GvkRef};
pub use openapi::{CACHE_MAGIC, CACHE_VERSION};
pub use registry::SchemaRegistry;
pub use schema::{FieldDescriptor, NameRefSpec, PatchStrategy, SmpDescriptor};
pub use validate::{ValidationIssue, ValidationIssueKind};
