//! Tier-0 bounded Kubernetes YAML 1.2 streaming parser and canonical emitter over `kctl-dyndoc`.
//!
//! The parser supports block and flow collections, compact sequence/mapping forms, single and
//! double quoted scalars, literal/folded block scalars with chomping and indentation indicators,
//! anchors/aliases with bounded amplification, YAML 1.1 merge keys (`<<`), explicit tags, and
//! Kubernetes-compatible YAML 1.1 scalar typing. The emitter writes deterministic 2-space
//! block YAML with sorted object keys and upstream `sigs.k8s.io/yaml`-style quoting.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod emit;
mod error;
mod key_order;
mod parser;
mod scalar;

pub use error::{YamlError, YamlErrorKind};

use kctl_dyndoc::{DynDoc, ScratchBuf};

/// Limits and policy knobs controlling bounded YAML parsing.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct YamlLimits {
    /// Maximum accepted input length in bytes.
    pub max_bytes: usize,
    /// Maximum container nesting depth (root containers count as depth 1).
    pub max_depth: usize,
    /// Maximum number of arena nodes created across a document.
    pub max_nodes: usize,
    /// Maximum alias (`*name`) occurrences resolved in a document.
    pub max_aliases: usize,
    /// Maximum cumulative node count materialized by alias expansion.
    pub max_alias_expansions: usize,
    /// Maximum number of non-empty documents accepted in a stream.
    pub max_docs: usize,
    /// When `true`, duplicate explicit mapping keys return [`YamlErrorKind::DuplicateKey`].
    pub reject_duplicate_keys: bool,
}

impl Default for YamlLimits {
    fn default() -> Self {
        Self {
            max_bytes: 16 * 1024 * 1024,
            max_depth: 128,
            max_nodes: 2_000_000,
            max_aliases: 64,
            max_alias_expansions: 65_536,
            max_docs: 1024,
            reject_duplicate_keys: false,
        }
    }
}

/// Parses a single YAML document into a fresh [`DynDoc`].
///
/// Empty or comment-only input yields a document containing a single `null` root. Input with
/// more than one non-empty `---`-separated document returns [`YamlErrorKind::MultipleDocuments`].
///
/// # Errors
/// Returns a cold boxed [`YamlError`] on malformed YAML or limit violations.
pub fn parse_yaml(input: &str, limits: YamlLimits) -> Result<DynDoc, YamlError> {
    parser::parse_single(input, limits)
}

/// Parses a multi-document YAML stream into fresh [`DynDoc`] values, skipping empty documents.
///
/// # Errors
/// Returns a cold boxed [`YamlError`] on malformed YAML or limit violations.
pub fn parse_yaml_stream(input: &str, limits: YamlLimits) -> Result<Vec<DynDoc>, YamlError> {
    parser::parse_stream(input, limits)
}

/// Encodes one document root as canonical Kubernetes YAML, appending to `out`.
///
/// # Errors
/// Returns a cold boxed [`YamlError`] for invalid arena identifiers, spans, or non-finite floats.
pub fn encode_yaml(doc: &DynDoc, out: &mut ScratchBuf) -> Result<(), YamlError> {
    emit::encode_impl(doc, doc.root(), out)
}

/// Encodes multiple documents separated by `---` lines, appending to `out`.
///
/// # Errors
/// Returns a cold boxed [`YamlError`] for invalid arena identifiers, spans, or non-finite floats.
pub fn encode_yaml_stream(docs: &[DynDoc], out: &mut ScratchBuf) -> Result<(), YamlError> {
    for (index, doc) in docs.iter().enumerate() {
        if index > 0 {
            out.push_str("---\n");
        }
        emit::encode_impl(doc, doc.root(), out)?;
    }
    Ok(())
}
