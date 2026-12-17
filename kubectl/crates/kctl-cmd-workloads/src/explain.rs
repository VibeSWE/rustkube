//! `kctl explain` command backed by the REST mapper and OpenAPI schema registry.

use kctl_client::{openapi_v3_api_path, percent_encode_path_segment};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_discovery::ApiResource;
use kctl_dyndoc::ScratchBuf;
use kctl_openapi::{Gvk, GvkRef, SchemaRegistry};
use kctl_wire::MIME_JSON;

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
/// When the command context is online, the matching live OpenAPI v3 schema document is
/// fetched first; offline, not-found, or unusable responses fall back to the built-in
/// offline schema registry.
///
/// # Errors
/// Returns a command error when the resource token or field path cannot be resolved or output
/// cannot be written.
pub async fn run_explain_async(
    ctx: &CommandContext,
    args: &ExplainArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let (resource_token, fields) = parse_explain_args(&args.resource)?;
    let resource = ctx.resolve_resource(resource_token).await?;
    let gvk = gvk_for(&resource, args.api_version.as_deref());
    if let Some(client) = ctx.client() {
        let path = openapi_path(&gvk.group, &gvk.version);
        if let Ok(response) = client.raw_get(&path, MIME_JSON, None).await {
            if let Some(registry) = load_live_registry(ctx.schema(), response.body()) {
                if let Ok(buffer) =
                    explain_to_buffer(&registry, gvk.as_ref(), &fields, args.recursive)
                {
                    return write_text(out, buffer.as_str());
                }
            }
        }
    }
    let buffer = explain_to_buffer(ctx.schema(), gvk.as_ref(), &fields, args.recursive)?;
    write_text(out, buffer.as_str())
}

/// Executes `explain` synchronously against the built-in offline schema registry.
///
/// Kept temporarily for sync compatibility until callers migrate to [`run_explain_async`],
/// which performs refresh-aware resource resolution and live OpenAPI fetches on the caller's
/// runtime without spawning a worker thread.
///
/// # Errors
/// Returns a command error when the resource token or field path cannot be resolved or output
/// cannot be written.
pub fn run_explain(
    ctx: &CommandContext,
    args: &ExplainArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let (resource_token, fields) = parse_explain_args(&args.resource)?;
    let resource = ctx.mapper().resolve(resource_token)?.clone();
    let gvk = gvk_for(&resource, args.api_version.as_deref());
    let buffer = explain_to_buffer(ctx.schema(), gvk.as_ref(), &fields, args.recursive)?;
    write_text(out, buffer.as_str())
}

fn parse_explain_args(raw: &str) -> Result<(&str, Vec<&str>), CmdError> {
    let raw = raw.trim();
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
    Ok((resource_token, fields))
}

fn gvk_for(resource: &ApiResource, api_version: Option<&str>) -> Gvk {
    let (group, version) = match api_version.map(str::trim).filter(|value| !value.is_empty()) {
        Some(api_version) => match api_version.split_once('/') {
            Some((group, version)) => (group, version),
            None => (resource.group.as_str(), api_version),
        },
        None => (resource.group.as_str(), resource.version.as_str()),
    };
    Gvk::new(group, version, resource.kind.as_str())
}

fn openapi_path(group: &str, version: &str) -> String {
    if group.is_empty() {
        format!("/openapi/v3/api/{}", percent_encode_path_segment(version))
    } else {
        openapi_v3_api_path(group, version)
    }
}

fn explain_to_buffer(
    registry: &SchemaRegistry,
    gvk: GvkRef<'_>,
    fields: &[&str],
    recursive: bool,
) -> Result<ScratchBuf, CmdError> {
    let mut buffer = ScratchBuf::new();
    registry.explain(gvk, fields, recursive, &mut buffer)?;
    Ok(buffer)
}

fn load_live_registry(base: &SchemaRegistry, bytes: &[u8]) -> Option<SchemaRegistry> {
    let mut registry = base.clone();
    let loaded = registry.load_openapi_v3_json(bytes).ok()?;
    if loaded == 0 {
        return None;
    }
    Some(registry)
}
