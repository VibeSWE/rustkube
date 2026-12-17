//! `kctl explain` command backed by the REST mapper and OpenAPI schema registry.

use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_dyndoc::ScratchBuf;
use kctl_openapi::GvkRef;

use crate::util::{usage_error, write_text};

/// Arguments for the `explain` command.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExplainArgs {
    /// Resource token optionally followed by dotted field segments
    /// (for example `deployment.spec.template`).
    pub resource: String,
    /// Optional explicit API version override (`apps/v1` or `v1`).
    pub api_version: Option<String>,
    /// Recursively render nested fields.
    pub recursive: bool,
}

/// Executes `explain` and writes upstream-style schema documentation to `out`.
///
/// # Errors
/// Returns a command error when the resource token or field path cannot be resolved or output
/// cannot be written.
pub fn run_explain(
    ctx: &CommandContext,
    args: &ExplainArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let raw = args.resource.trim();
    if raw.is_empty() {
        return Err(usage_error(
            "explain requires a resource and optional field path",
        ));
    }
    let mut parts = raw.split('.');
    let resource_token = parts.next().unwrap_or("").trim();
    let fields: Vec<&str> = parts.filter(|part| !part.is_empty()).collect();
    if resource_token.is_empty() {
        return Err(usage_error("explain requires a resource token"));
    }
    let resource = ctx.mapper().resolve(resource_token)?.clone();
    let (group, version) = match args
        .api_version
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(api_version) => match api_version.split_once('/') {
            Some((group, version)) => (group, version),
            None => (resource.group.as_str(), api_version),
        },
        None => (resource.group.as_str(), resource.version.as_str()),
    };
    let gvk = GvkRef::new(group, version, resource.kind.as_str());
    let mut buffer = ScratchBuf::new();
    ctx.schema()
        .explain(gvk, &fields, args.recursive, &mut buffer)?;
    write_text(out, buffer.as_str())
}
