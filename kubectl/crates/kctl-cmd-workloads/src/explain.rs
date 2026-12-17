//! `kctl explain` command backed by the REST mapper and OpenAPI schema registry.

use std::sync::mpsc;
use std::time::Duration;

use kctl_client::{KubeClient, openapi_v3_api_path, percent_encode_path_segment};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_dyndoc::ScratchBuf;
use kctl_openapi::{GvkRef, SchemaRegistry};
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
    let live_registry = ctx.client().and_then(|client| {
        let path = if group.is_empty() {
            format!("/openapi/v3/api/{}", percent_encode_path_segment(version))
        } else {
            openapi_v3_api_path(group, version)
        };
        let bytes = fetch_openapi_json(client, &path)?;
        load_live_registry(ctx.schema(), &bytes)
    });
    if let Some(registry) = &live_registry {
        let mut buffer = ScratchBuf::new();
        if registry
            .explain(gvk, &fields, args.recursive, &mut buffer)
            .is_ok()
        {
            return write_text(out, buffer.as_str());
        }
    }
    let mut buffer = ScratchBuf::new();
    ctx.schema()
        .explain(gvk, &fields, args.recursive, &mut buffer)?;
    write_text(out, buffer.as_str())
}

fn fetch_openapi_json(client: &KubeClient, path: &str) -> Option<Vec<u8>> {
    let client = client.clone();
    let path = path.to_owned();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let current_thread = matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::CurrentThread
        );
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("kctl-openapi-fetch".to_owned())
            .spawn(move || {
                let result = block_on_fetch(client, &path);
                drop(sender.send(result));
            })
            .ok()?;
        if current_thread {
            // Avoid permanently blocking a single-threaded runtime whose test server may
            // share the same executor; fall back to the offline registry on timeout.
            receiver.recv_timeout(Duration::from_secs(2)).ok().flatten()
        } else {
            receiver.recv().ok().flatten()
        }
    } else {
        block_on_fetch(client, &path)
    }
}

fn block_on_fetch(client: KubeClient, path: &str) -> Option<Vec<u8>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime.block_on(fetch_openapi_bytes(client, path.to_owned()))
}

async fn fetch_openapi_bytes(client: KubeClient, path: String) -> Option<Vec<u8>> {
    let response = client.raw_get(&path, MIME_JSON, None).await.ok()?;
    Some(response.body().to_vec())
}

fn load_live_registry(base: &SchemaRegistry, bytes: &[u8]) -> Option<SchemaRegistry> {
    let mut registry = base.clone();
    let loaded = registry.load_openapi_v3_json(bytes).ok()?;
    if loaded == 0 {
        return None;
    }
    Some(registry)
}
