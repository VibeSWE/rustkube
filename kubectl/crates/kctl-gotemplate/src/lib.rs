//! Tier-1 upstream-compatible `-o go-template` and `go-template-file` evaluator over
//! [`kctl_dyndoc::DynDoc`].
//!
//! This crate is a strictly safe, zero-external-dependency, zero-async kernel:
//! * [`GoTemplate::parse`] compiles Go `text/template` source (raw text, comments,
//!   whitespace trimming, variables, pipelines, control flow, and named templates),
//! * [`GoTemplate::render`] evaluates the compiled program over a [`DynDoc`] with
//!   deterministic sorted object iteration and configurable safety limits.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod ast;
mod builtins;
mod error;
mod eval;
mod lexer;
mod parser;
mod value;

use std::collections::BTreeMap;

use kctl_dyndoc::{DynDoc, ScratchBuf};
use kctl_query as _;

use ast::Node;

pub use error::{TemplateError, TemplateErrorKind};
pub use eval::EvalOptions;

/// Compiled Go `text/template` program (including `kubectl` go-template extras).
#[derive(Clone, Debug)]
pub struct GoTemplate {
    root: Vec<Node>,
    templates: BTreeMap<String, Vec<Node>>,
}

impl GoTemplate {
    /// Parses and compiles a Go `text/template` source string.
    ///
    /// # Errors
    /// Returns a cold boxed [`TemplateError`] when the source is syntactically invalid,
    /// contains an unknown function, or exceeds the parser nesting limit.
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        parser::parse_template(source)
    }

    /// Renders the compiled template over `doc`, appending output bytes to `out`.
    ///
    /// # Errors
    /// Returns a cold boxed [`TemplateError`] on missing keys when
    /// [`EvalOptions::allow_missing_keys`] is `false`, type/argument errors, undefined
    /// templates, or configured depth/step/output limit violations.
    pub fn render(
        &self,
        doc: &DynDoc,
        opts: EvalOptions,
        out: &mut ScratchBuf,
    ) -> Result<(), TemplateError> {
        eval::render_template(self, doc, opts, out)
    }
}
