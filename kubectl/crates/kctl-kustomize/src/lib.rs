//! Tier-1 Day-1 native Kustomize v5 engine over `kctl-dyndoc`, `kctl-yaml`,
//! `kctl-patch`, and `kctl-openapi`.
//!
//! The engine supports resource accumulation from files, bases, and components,
//! ConfigMap/Secret generators with upstream content hashing, the standard
//! transformer pipeline (patches, namespace, prefixes/suffixes, labels,
//! annotations, replicas, images, replacements), cross-resource name reference
//! rewriting, legacy deterministic ordering, and fail-closed path restrictions.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod build;
mod error;
mod generator;
pub mod hash;
mod loader;
mod model;
mod patch;
mod replacement;
mod transform;
mod val;

pub use build::BuildOptions;
pub use error::{KustomizeError, KustomizeErrorKind};
pub use hash::encode_hash_into;
pub use loader::LoadRestrictions;

use std::path::Path;

use kctl_dyndoc::{DynDoc, ScratchBuf};
use kctl_yaml::encode_yaml_stream;

/// Builds the kustomization rooted at `dir` into parsed dynamic documents.
///
/// # Errors
/// Returns a cold boxed [`KustomizeError`] when the kustomization cannot be
/// loaded, violates load restrictions, contains a cycle, or a transformer
/// fails.
pub fn build(dir: &Path, options: BuildOptions) -> Result<Vec<DynDoc>, KustomizeError> {
    build::build_docs(dir, &options)
}

/// Builds the kustomization rooted at `dir` and emits canonical multi-document
/// YAML separated by `---` into `out` (which is cleared first).
///
/// # Errors
/// Returns a cold boxed [`KustomizeError`] on build or YAML encoding failures.
pub fn build_yaml(
    dir: &Path,
    options: BuildOptions,
    out: &mut ScratchBuf,
) -> Result<(), KustomizeError> {
    let docs = build(dir, options)?;
    out.reset();
    encode_yaml_stream(&docs, out).map_err(|error| {
        error::err_cold(
            KustomizeErrorKind::Yaml,
            format!("YAML encode failed: {error}"),
        )
    })
}
