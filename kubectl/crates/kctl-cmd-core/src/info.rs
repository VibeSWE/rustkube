//! `api-resources`, `api-versions`, and `version` informational commands.

use std::collections::BTreeMap;

use kctl_client::version_path;
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, ScratchBuf, encode_json_pretty};
use kctl_wire::MIME_JSON;
use kctl_yaml::encode_yaml;

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};

/// Output mode for `api-resources`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum ApiResourcesFormat {
    /// Aligned table with default columns.
    #[default]
    Table,
    /// Plain resource names (`resource` or `resource.group`).
    Name,
    /// Aligned table including extra columns such as verbs.
    Wide,
}

impl ApiResourcesFormat {
    /// Parses an output format value (`table`, `name`, or `wide`).
    ///
    /// # Errors
    /// Returns a usage error for unknown formats.
    pub fn parse(raw: &str) -> Result<Self, CmdError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "table" | "default" => Ok(Self::Table),
            "name" => Ok(Self::Name),
            "wide" => Ok(Self::Wide),
            other => Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid api-resources output `{other}`; expected name, table, or wide"),
            )),
        }
    }
}

/// Arguments for the `api-resources` command.
#[derive(Clone, Debug, Default)]
pub struct ApiResourcesArgs {
    /// Restrict output to namespaced (`Some(true)`) or cluster-scoped (`Some(false)`) resources;
    /// `None` returns both.
    pub namespaced: Option<bool>,
    /// Restrict output to one API group (empty matches the core group).
    pub api_group: Option<String>,
    /// Restrict output to resources supporting all specified verbs (`--verbs`).
    pub verbs: Vec<String>,
    /// Restrict output to resources belonging to all specified categories (`--categories`).
    pub categories: Vec<String>,
    /// Optional sort column (`name` or `kind`) (`--sort-by`).
    pub sort_by: Option<String>,
    /// Suppress the header row.
    pub no_headers: bool,
    /// Output format.
    pub output: ApiResourcesFormat,
    /// Use cached discovery instead of refreshing from the API server (`--cached`).
    pub cached: bool,
}

fn refresh_discovery_blocking(ctx: &CommandContext) -> bool {
    if ctx.client().is_none() {
        return false;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
            // A current-thread runtime cannot make progress while blocked on a new thread.
            return false;
        }
    }
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return false;
                };
                runtime.block_on(ctx.refresh_discovery())
            })
            .join()
            .unwrap_or(false)
    })
}

/// Arguments for the `version` command.
#[derive(Clone, Debug, Default)]
pub struct VersionArgs {
    /// Only print the client version without contacting the API server.
    pub client_only: bool,
    /// Structured output format (`json` or `yaml`).
    pub output: Option<String>,
}

fn write_output(out: &mut impl std::io::Write, text: &str) -> Result<(), CmdError> {
    out.write_all(text.as_bytes())
        .map_err(|error| err_cold(CmdErrorKind::Io, format!("failed to write output: {error}")))
}

fn format_aligned(headers: &[&str], rows: &[Vec<String>], no_headers: bool) -> String {
    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            let width = cell.chars().count();
            if let Some(slot) = widths.get_mut(index) {
                if width > *slot {
                    *slot = width;
                }
            }
        }
    }
    let mut text = String::new();
    if !no_headers {
        let header_cells: Vec<String> = headers.iter().map(|value| (*value).to_owned()).collect();
        text.push_str(&format_row(&header_cells, &widths));
        text.push('\n');
    }
    for row in rows {
        text.push_str(&format_row(row, &widths));
        text.push('\n');
    }
    text
}

fn format_row(cells: &[String], widths: &[usize]) -> String {
    let mut line = String::new();
    let last = cells.len().saturating_sub(1);
    for (index, cell) in cells.iter().enumerate() {
        line.push_str(cell);
        if index != last {
            let width = widths.get(index).copied().unwrap_or(0);
            let padding = width.saturating_sub(cell.chars().count()).saturating_add(3);
            for _ in 0..padding {
                line.push(' ');
            }
        }
    }
    line.trim_end().to_owned()
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ApiResourcesSort {
    Default,
    Name,
    Kind,
}

fn parse_api_resources_sort(raw: Option<&str>) -> Result<ApiResourcesSort, CmdError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(ApiResourcesSort::Default),
        Some("name") => Ok(ApiResourcesSort::Name),
        Some("kind") => Ok(ApiResourcesSort::Kind),
        Some(_) => Err(err_cold(
            CmdErrorKind::Usage,
            "--sort-by accepts only name or kind",
        )),
    }
}

fn select_resources<'a>(
    ctx: &'a CommandContext,
    args: &ApiResourcesArgs,
    sort: ApiResourcesSort,
) -> Vec<&'a ApiResource> {
    let group_filter = args.api_group.as_deref();
    let supports_all = |available: &[String], required: &[String]| {
        required
            .iter()
            .all(|value| value.is_empty() || available.contains(value))
    };
    let mut chosen: BTreeMap<(&'a str, &'a str), &'a ApiResource> = BTreeMap::new();
    for resource in ctx.mapper().list_resources() {
        if resource.verbs.is_empty() {
            continue;
        }
        if let Some(namespaced) = args.namespaced {
            if resource.is_namespaced() != namespaced {
                continue;
            }
        }
        if let Some(group) = group_filter {
            if resource.group != group {
                continue;
            }
        }
        if !supports_all(&resource.verbs, &args.verbs)
            || !supports_all(&resource.categories, &args.categories)
        {
            continue;
        }
        let key = (resource.group.as_str(), resource.resource.as_str());
        match chosen.get(&key) {
            Some(existing) => {
                if !existing.preferred && resource.preferred {
                    chosen.insert(key, resource);
                }
            }
            None => {
                chosen.insert(key, resource);
            }
        }
    }
    let mut resources: Vec<&'a ApiResource> = chosen.into_values().collect();
    match sort {
        ApiResourcesSort::Default => {}
        ApiResourcesSort::Name => resources.sort_by(|left, right| {
            left.resource
                .cmp(&right.resource)
                .then_with(|| left.group.cmp(&right.group))
                .then_with(|| left.version.cmp(&right.version))
                .then_with(|| left.kind.cmp(&right.kind))
        }),
        ApiResourcesSort::Kind => resources.sort_by(|left, right| {
            left.kind
                .cmp(&right.kind)
                .then_with(|| left.resource.cmp(&right.resource))
                .then_with(|| left.group.cmp(&right.group))
                .then_with(|| left.version.cmp(&right.version))
        }),
    }
    resources
}

/// Executes `api-resources` asynchronously, refreshing discovery unless `--cached` is set.
///
/// # Errors
/// Returns a command error for argument or I/O failures.
pub async fn run_api_resources_async(
    ctx: &CommandContext,
    args: &ApiResourcesArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let sort = parse_api_resources_sort(args.sort_by.as_deref())?;
    if !args.cached && ctx.client().is_some() {
        let _ = ctx.refresh_discovery().await;
    }
    render_api_resources(ctx, args, sort, out)
}

/// Executes `api-resources` and writes the formatted catalog to `out`.
///
/// Inside a current-thread Tokio runtime, call [`run_api_resources_async`] so discovery can be
/// refreshed without blocking the runtime.
///
/// # Errors
/// Returns a command error for argument or I/O failures.
pub fn run_api_resources(
    ctx: &CommandContext,
    args: &ApiResourcesArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let sort = parse_api_resources_sort(args.sort_by.as_deref())?;
    if !args.cached {
        let _ = refresh_discovery_blocking(ctx);
    }
    render_api_resources(ctx, args, sort, out)
}

fn render_api_resources(
    ctx: &CommandContext,
    args: &ApiResourcesArgs,
    sort: ApiResourcesSort,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let resources = select_resources(ctx, args, sort);
    if args.output == ApiResourcesFormat::Name {
        let mut text = String::new();
        for resource in resources {
            text.push_str(&resource.resource);
            if !resource.group.is_empty() {
                text.push('.');
                text.push_str(&resource.group);
            }
            text.push('\n');
        }
        return write_output(out, &text);
    }
    let wide = args.output == ApiResourcesFormat::Wide;
    let headers: Vec<&str> = if wide {
        vec![
            "NAME",
            "SHORTNAMES",
            "APIVERSION",
            "NAMESPACED",
            "KIND",
            "VERBS",
            "CATEGORIES",
        ]
    } else {
        vec!["NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND"]
    };
    let rows: Vec<Vec<String>> = resources
        .iter()
        .map(|resource| {
            let mut row = vec![
                resource.resource.clone(),
                resource.short_names.join(","),
                resource.api_version(),
                if resource.is_namespaced() {
                    "true".to_owned()
                } else {
                    "false".to_owned()
                },
                resource.kind.clone(),
            ];
            if wide {
                row.push(resource.verbs.join(","));
                row.push(resource.categories.join(","));
            }
            row
        })
        .collect();
    let text = format_aligned(&headers, &rows, args.no_headers);
    write_output(out, &text)
}

/// Executes `api-versions` and writes sorted group/version strings to `out`.
///
/// # Errors
/// Returns a command error for I/O failures.
pub fn run_api_versions(
    ctx: &CommandContext,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let _ = refresh_discovery_blocking(ctx);
    let mut text = String::new();
    for version in ctx.mapper().list_api_versions() {
        text.push_str(&version);
        text.push('\n');
    }
    write_output(out, &text)
}

/// Embedded Kustomize version reported by `kctl version`.
pub const KUSTOMIZE_VERSION: &str = "v5.8.1";

fn build_version_doc(server_version: Option<&DynDoc>) -> Result<DynDoc, CmdError> {
    let version = env!("CARGO_PKG_VERSION");
    let mut parts = version.split('.');
    let major = parts.next().unwrap_or("0");
    let minor = parts.next().unwrap_or("0");
    let mut doc = DynDoc::new_null();
    {
        let mut builder = doc.builder();
        let major_id = builder.push_str(major);
        let minor_id = builder.push_str(minor);
        let git_id = builder.push_str(&format!("v{version}"));
        let compiler_id = builder.push_str("rustc");
        let platform_id = builder.push_str(&format!(
            "{}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
        let client_version = builder.push_object(&[
            ("major", major_id),
            ("minor", minor_id),
            ("gitVersion", git_id),
            ("compiler", compiler_id),
            ("platform", platform_id),
        ])?;
        let kustomize_id = builder.push_str(KUSTOMIZE_VERSION);
        let root = if let Some(server) = server_version {
            let server_id = builder.copy_subtree(server, server.root());
            builder.push_object(&[
                ("clientVersion", client_version),
                ("kustomizeVersion", kustomize_id),
                ("serverVersion", server_id),
            ])?
        } else {
            builder.push_object(&[
                ("clientVersion", client_version),
                ("kustomizeVersion", kustomize_id),
            ])?
        };
        builder.set_root(root);
    }
    Ok(doc)
}

async fn fetch_server_version_doc(ctx: &CommandContext) -> Result<DynDoc, CmdError> {
    let client = ctx.require_client()?;
    let response = client.raw_get(version_path(), MIME_JSON, None).await?;
    response.json_doc().map_err(CmdError::from)
}

/// Executes `version` and writes client and (unless `--client`) server version lines to `out`.
///
/// # Errors
/// Returns a command error for client, API, decode, or I/O failures.
pub async fn run_version(
    ctx: &CommandContext,
    args: &VersionArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if let Some(raw_output) = &args.output {
        let format = raw_output.trim().to_ascii_lowercase();
        if format != "json" && format != "yaml" {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid version output format `{raw_output}`; expected json or yaml"),
            ));
        }
        let server_doc = if args.client_only {
            None
        } else {
            Some(fetch_server_version_doc(ctx).await?)
        };
        let doc = build_version_doc(server_doc.as_ref())?;
        let mut buffer = ScratchBuf::new();
        if format == "json" {
            encode_json_pretty(&doc, &mut buffer)?;
            buffer.push_byte(b'\n');
        } else {
            encode_yaml(&doc, &mut buffer)?;
            if !buffer.as_slice().ends_with(b"\n") {
                buffer.push_byte(b'\n');
            }
        }
        return write_output(out, buffer.as_str());
    }
    let mut text = format!(
        "Client Version: v{}\nKustomize Version: {KUSTOMIZE_VERSION}\n",
        env!("CARGO_PKG_VERSION")
    );
    if !args.client_only {
        let doc = fetch_server_version_doc(ctx).await?;
        let root = doc.root();
        let git_version = doc
            .get_field(root, "gitVersion")
            .and_then(|id| doc.as_str(id))
            .unwrap_or("");
        if git_version.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Decode,
                "server /version response is missing gitVersion",
            ));
        }
        text.push_str("Server Version: ");
        text.push_str(git_version);
        text.push('\n');
    }
    write_output(out, &text)
}
