//! `kctl get` command: resource listing, lookup, selectors, sorting, and watch streaming.

use std::path::PathBuf;

use kctl_client::{GetOptions, Gvr, KubeClient, ListOptions, WatchEventType, WatchOptions};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DocBuilder, DynDoc, NodeId, ScratchBuf};
use kctl_query::QueryScratch;
use kctl_table::{TableFormatOptions, TableScratch, format_table_doc};
use kctl_wire::{MIME_JSON, Table};

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    collect_all_source_docs_async, doc_kind, doc_name, doc_namespace, namespace_for,
    qualified_singular_name, require_doc_name, resolve_doc_resource_async, singular_name,
    split_list_items, write_status_line,
};
use crate::output::{OutputFormat, OutputOptions, compile_jsonpath, render_output_list};

/// Arguments for the `get` command.
#[derive(Clone, Debug)]
pub struct GetArgs {
    /// Resource type tokens (may be comma-separated and may use `resource/name` syntax).
    pub resources: Vec<String>,
    /// Object names to fetch for the requested resource(s).
    pub names: Vec<String>,
    /// Manifest file, directory, or `-` for stdin (`-f`).
    pub filename: Option<PathBuf>,
    /// Additional manifest source files passed via repeated `-f`.
    pub extra_filenames: Vec<PathBuf>,
    /// Recursively traverse directories passed to `filename` (`-R`).
    pub filename_recursive: bool,
    /// Kustomize directory to build and fetch objects from (`-k`).
    pub kustomize: Option<PathBuf>,
    /// Optional `--load-restrictor` value for `-k`.
    pub load_restrictor: Option<String>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// When `true`, list across all namespaces.
    pub all_namespaces: bool,
    /// Label selector expression.
    pub selector: Option<String>,
    /// Field selector expression.
    pub field_selector: Option<String>,
    /// Server-side chunk size for paginated listing.
    pub chunk_size: Option<u32>,
    /// Jsonpath expression used to sort results before rendering.
    pub sort_by: Option<String>,
    /// Optional subresource segment (`status`, `scale`, `log`, ...).
    pub subresource: Option<String>,
    /// When `true`, stream watch events after the initial result.
    pub watch: bool,
    /// When `true`, stream watch events without performing an initial list (`--watch-only`).
    pub watch_only: bool,
    /// Output rendering options.
    pub output: OutputOptions,
    /// Raw API path and query string (`--raw /api/v1`); bypasses resource rendering.
    pub raw: Option<String>,
    /// Skip objects that are not found instead of returning an error.
    pub ignore_not_found: bool,
    /// Preserve server-returned `metadata.managedFields` when rendering objects
    /// (`--show-managed-fields`).
    pub show_managed_fields: bool,
    /// Request server-side `Table` output for human-readable formats (`--server-print`).
    /// When `false`, regular JSON is fetched and tables are rendered client-side.
    pub server_print: bool,
}

impl Default for GetArgs {
    fn default() -> Self {
        Self {
            resources: Vec::new(),
            names: Vec::new(),
            filename: None,
            extra_filenames: Vec::new(),
            filename_recursive: false,
            kustomize: None,
            load_restrictor: None,
            namespace: None,
            all_namespaces: false,
            selector: None,
            field_selector: None,
            chunk_size: None,
            sort_by: None,
            subresource: None,
            watch: false,
            watch_only: false,
            output: OutputOptions::default(),
            raw: None,
            ignore_not_found: false,
            show_managed_fields: false,
            server_print: true,
        }
    }
}

struct ResourceRequest {
    resource: ApiResource,
    names: Vec<String>,
}

async fn parse_requests(
    ctx: &CommandContext,
    args: &GetArgs,
) -> Result<Vec<ResourceRequest>, CmdError> {
    let mut requests = Vec::new();
    for raw in &args.resources {
        for part in raw.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            let (resource_token, inline_name) = match token.split_once('/') {
                Some((resource, name)) if !resource.is_empty() && !name.is_empty() => {
                    (resource, Some(name.to_owned()))
                }
                _ => (token, None),
            };
            match ctx.resolve_resource(resource_token).await {
                Ok(resource) => {
                    let names = resolve_names(inline_name, &args.names);
                    requests.push(ResourceRequest { resource, names });
                }
                Err(resolve_err) => {
                    let expanded = ctx.mapper().expand_category(resource_token);
                    if expanded.is_empty() {
                        return Err(resolve_err);
                    }
                    for resource in expanded {
                        let names = resolve_names(inline_name.clone(), &args.names);
                        requests.push(ResourceRequest {
                            resource: resource.clone(),
                            names,
                        });
                    }
                }
            }
        }
    }
    if requests.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "you must specify the type of resource to get",
        ));
    }
    Ok(requests)
}

fn resolve_names(inline: Option<String>, explicit: &[String]) -> Vec<String> {
    match inline {
        Some(name) => vec![name],
        None => explicit.to_vec(),
    }
}

fn normalized_chunk_size(chunk_size: Option<u32>) -> Option<u32> {
    match chunk_size {
        None => Some(500),
        Some(0) => None,
        Some(value) => Some(value),
    }
}

fn table_result_is_empty(docs: &[DynDoc], table: Option<&Table>) -> bool {
    if !docs.is_empty() {
        return false;
    }
    table.is_none_or(|table| table.rows.is_empty())
}

fn is_structured_output(format: &OutputFormat) -> bool {
    matches!(
        format,
        OutputFormat::Json
            | OutputFormat::Yaml
            | OutputFormat::JsonPath(_)
            | OutputFormat::JsonPathAsJson(_)
            | OutputFormat::GoTemplate(_)
            | OutputFormat::GoTemplateFile(_)
            | OutputFormat::CustomColumns(_)
            | OutputFormat::CustomColumnsFile(_)
    )
}

const ITEM_METADATA_REWRITE_LIMIT: usize = 1000;

fn output_renders_item_metadata(format: &OutputFormat) -> bool {
    matches!(
        format,
        OutputFormat::Json
            | OutputFormat::Yaml
            | OutputFormat::JsonPath(_)
            | OutputFormat::JsonPathAsJson(_)
            | OutputFormat::GoTemplate(_)
    )
}

fn item_metadata_rewrite_enabled(format: &OutputFormat, item_count: usize) -> bool {
    match format {
        OutputFormat::Json | OutputFormat::Yaml | OutputFormat::JsonPathAsJson(_) => true,
        OutputFormat::JsonPath(expr) | OutputFormat::GoTemplate(expr) => {
            item_count <= ITEM_METADATA_REWRITE_LIMIT
                || expr.contains("apiVersion")
                || expr.contains("kind")
        }
        _ => false,
    }
}

fn item_has_nonempty_string_field(doc: &DynDoc, item: NodeId, key: &str) -> bool {
    doc.get_field(item, key)
        .and_then(|id| doc.as_str(id))
        .is_some_and(|value| !value.is_empty())
}

fn copy_item_with_metadata(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    item: NodeId,
    api_version: &str,
    kind: &str,
) -> Result<NodeId, CmdError> {
    let Some(entries) = doc.object(item) else {
        return Ok(builder.copy_subtree(doc, item));
    };
    let missing_api_version = !item_has_nonempty_string_field(doc, item, "apiVersion");
    let missing_kind = !item_has_nonempty_string_field(doc, item, "kind");
    let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entries.len() + 2);
    for entry in entries {
        let key = doc.entry_key(entry);
        let value = builder.copy_subtree(doc, entry.val);
        pairs.push((key, value));
    }
    if missing_api_version {
        let value = builder.push_str(api_version);
        pairs.push(("apiVersion", value));
    }
    if missing_kind {
        let value = builder.push_str(kind);
        pairs.push(("kind", value));
    }
    builder.push_object(&pairs).map_err(|error| {
        err_cold(
            CmdErrorKind::Decode,
            format!("failed to rebuild list item: {error}"),
        )
    })
}

/// Copies a `*List` document, filling missing `apiVersion`/`kind` on each `items[i]`
/// from the list envelope. Returns `None` when no rewrite is needed.
fn normalize_list_doc<'a>(
    doc: &'a DynDoc,
    format: &OutputFormat,
    fallback_api_version: Option<&'a str>,
    fallback_kind: Option<&'a str>,
) -> Result<Option<DynDoc>, CmdError> {
    if !output_renders_item_metadata(format) {
        return Ok(None);
    }
    let root = doc.root();
    let root_kind = doc.get_field(root, "kind").and_then(|id| doc.as_str(id));
    let root_api_version = doc
        .get_field(root, "apiVersion")
        .and_then(|id| doc.as_str(id))
        .filter(|value| !value.is_empty());
    let (api_version, kind) = match root_kind
        .and_then(|value| value.strip_suffix("List"))
        .filter(|value| !value.is_empty())
    {
        Some(item_kind) => {
            let Some(api_version) = root_api_version else {
                return Ok(None);
            };
            (api_version, item_kind)
        }
        None if root_kind == Some("List") => {
            let (Some(api_version), Some(kind)) = (fallback_api_version, fallback_kind) else {
                return Ok(None);
            };
            if api_version.is_empty() || kind.is_empty() {
                return Ok(None);
            }
            (api_version, kind)
        }
        None => return Ok(None),
    };
    let Some(items_id) = doc.get_field(root, "items") else {
        return Ok(None);
    };
    let Some(items) = doc.array(items_id) else {
        return Ok(None);
    };
    let Some(&first_item) = items.first() else {
        return Ok(None);
    };
    if item_has_nonempty_string_field(doc, first_item, "apiVersion")
        && item_has_nonempty_string_field(doc, first_item, "kind")
    {
        return Ok(None);
    }
    if !item_metadata_rewrite_enabled(format, items.len()) {
        return Ok(None);
    }
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let root_entries = doc.object(root).unwrap_or(&[]);
        let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(root_entries.len());
        for entry in root_entries {
            let key = doc.entry_key(entry);
            if key == "items" {
                let mut new_items = Vec::with_capacity(items.len());
                for &item in items {
                    new_items.push(copy_item_with_metadata(
                        &mut builder,
                        doc,
                        item,
                        api_version,
                        kind,
                    )?);
                }
                let items_node = builder.push_array(&new_items);
                pairs.push(("items", items_node));
            } else {
                let value = builder.copy_subtree(doc, entry.val);
                pairs.push((key, value));
            }
        }
        let new_root = builder.push_object(&pairs).map_err(|error| {
            err_cold(
                CmdErrorKind::Decode,
                format!("failed to rebuild list: {error}"),
            )
        })?;
        builder.set_root(new_root);
    }
    Ok(Some(out))
}

fn inject_item_metadata_if_missing(
    doc: &DynDoc,
    api_version: &str,
    kind: &str,
) -> Result<Option<DynDoc>, CmdError> {
    let root = doc.root();
    if doc.object(root).is_none() {
        return Ok(None);
    }
    if item_has_nonempty_string_field(doc, root, "apiVersion")
        && item_has_nonempty_string_field(doc, root, "kind")
    {
        return Ok(None);
    }
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let new_root = copy_item_with_metadata(&mut builder, doc, root, api_version, kind)?;
        builder.set_root(new_root);
    }
    Ok(Some(out))
}

fn inject_item_metadata_if_needed(
    docs: &mut [DynDoc],
    api_version: &str,
    kind: &str,
    format: &OutputFormat,
) -> Result<(), CmdError> {
    if !output_renders_item_metadata(format) || docs.is_empty() {
        return Ok(());
    }
    let Some(first) = docs.first() else {
        return Ok(());
    };
    let first_root = first.root();
    if item_has_nonempty_string_field(first, first_root, "apiVersion")
        && item_has_nonempty_string_field(first, first_root, "kind")
    {
        return Ok(());
    }
    if !item_metadata_rewrite_enabled(format, docs.len()) {
        return Ok(());
    }
    for doc in docs.iter_mut() {
        if let Some(rebuilt) = inject_item_metadata_if_missing(doc, api_version, kind)? {
            *doc = rebuilt;
        }
    }
    Ok(())
}

#[allow(clippy::print_stderr)]
fn emit_no_resources_found(namespace: Option<&str>) {
    match namespace {
        Some(namespace) => eprintln!("No resources found in {namespace} namespace."),
        None => eprintln!("No resources found"),
    }
}

enum OutputSink<'a, W: std::io::Write> {
    Direct(&'a mut W),
    Buffered(Vec<u8>),
}

impl<W: std::io::Write> std::io::Write for OutputSink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Direct(writer) => writer.write(buf),
            Self::Buffered(buffer) => buffer.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Direct(writer) => writer.flush(),
            Self::Buffered(_) => Ok(()),
        }
    }
}

/// Executes `get` against the connected API server and writes rendered output to `out`.
///
/// # Errors
/// Returns a command error for argument, resource-resolution, API, decode, rendering, or I/O
/// failures.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub async fn run_get(
    ctx: &CommandContext,
    args: &GetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if let Some(raw) = &args.raw {
        if !raw.starts_with('/') {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("--raw path must start with `/`: `{raw}`"),
            ));
        }
        let response = client.get_raw(raw).await?;
        if !response.body().is_empty() {
            out.write_all(response.body()).map_err(|error| {
                err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
            })?;
        }
        return Ok(());
    }
    if args.filename.is_some() || !args.extra_filenames.is_empty() || args.kustomize.is_some() {
        return run_get_from_sources(ctx, client, args, out).await;
    }
    let requests = parse_requests(ctx, args).await?;
    if args.all_namespaces
        && requests
            .iter()
            .any(|request| request.resource.is_namespaced() && !request.names.is_empty())
    {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "a resource cannot be retrieved by name across all namespaces",
        ));
    }
    if args.subresource.is_some() && requests.iter().any(|request| request.names.is_empty()) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "subresource can not be used with list requests",
        ));
    }
    let mut output = args.output.clone();
    if args.sort_by.is_some() {
        output.sort_by = args.sort_by.clone();
    }
    let multiple = requests.len() > 1;
    let show_all_namespaces = args.all_namespaces
        && requests
            .iter()
            .any(|request| request.resource.is_namespaced());
    if multiple && !args.watch && !args.watch_only && is_structured_output(&output.format) {
        let mut docs: Vec<DynDoc> = Vec::new();
        for request in requests {
            let resource = &request.resource;
            let gvr = resource.gvr();
            let namespace = if resource.is_namespaced() {
                if args.all_namespaces {
                    None
                } else {
                    Some(ctx.effective_namespace(args.namespace.as_deref()))
                }
            } else {
                None
            };
            if request.names.is_empty() {
                let opts = ListOptions {
                    label_selector: args.selector.clone(),
                    field_selector: args.field_selector.clone(),
                    chunk_size: normalized_chunk_size(args.chunk_size),
                    ..ListOptions::default()
                };
                let mut listed = client
                    .list_all_pages(&gvr, namespace.as_deref(), &opts)
                    .await?;
                inject_item_metadata_if_needed(
                    &mut listed,
                    &resource.api_version(),
                    &resource.kind,
                    &output.format,
                )?;
                docs.append(&mut listed);
            } else {
                for name in &request.names {
                    let opts = GetOptions {
                        subresource: args.subresource.clone(),
                        as_table: false,
                        accept: Some(MIME_JSON.to_owned()),
                        ..GetOptions::default()
                    };
                    let response = match client.get(&gvr, namespace.as_deref(), name, &opts).await {
                        Ok(response) => response,
                        Err(error)
                            if args.ignore_not_found
                                && error.kind() == kctl_client::ClientErrorKind::NotFound =>
                        {
                            continue;
                        }
                        Err(error) => return Err(CmdError::from(error)),
                    };
                    docs.push(response.json_doc()?);
                }
            }
        }
        return render_output_list(&docs, None, "", show_all_namespaces, true, &output, out);
    }
    let mut printed_table = false;
    for request in requests {
        let resource = &request.resource;
        let name_resource = qualified_singular_name(resource);
        let gvr = resource.gvr();
        let namespace = if resource.is_namespaced() {
            if args.all_namespaces {
                None
            } else {
                Some(ctx.effective_namespace(args.namespace.as_deref()))
            }
        } else {
            None
        };
        let show_namespace = args.all_namespaces && resource.is_namespaced();
        let mut request_output = output.clone();
        if multiple {
            request_output.show_kind = true;
            request_output.kind_prefix = Some(name_resource.clone());
        }
        let buffer_table = multiple && request_output.is_table() && !args.watch && !args.watch_only;
        let mut sink = if buffer_table {
            OutputSink::Buffered(Vec::new())
        } else {
            OutputSink::Direct(out)
        };
        if args.watch_only {
            watch_resource(
                client,
                resource,
                &gvr,
                namespace.as_deref(),
                args,
                &request_output,
                ctx.request_timeout_secs(),
                ctx.verbosity(),
                &mut sink,
            )
            .await?;
            continue;
        }
        let mut docs: Vec<DynDoc> = Vec::new();
        let mut table: Option<Table> = None;
        if request.names.is_empty() {
            if request_output.is_table() && request_output.sort_by.is_none() && args.server_print {
                let rendered = try_render_table_fast(
                    client,
                    &gvr,
                    namespace.as_deref(),
                    args,
                    show_namespace,
                    &request_output,
                    &mut table,
                    &mut docs,
                    &mut sink,
                )
                .await?;
                if !rendered {
                    if table_result_is_empty(&docs, table.as_ref()) {
                        if !args.ignore_not_found {
                            emit_no_resources_found(namespace.as_deref());
                        }
                    } else {
                        render_output_list(
                            &docs,
                            table.as_ref(),
                            &name_resource,
                            show_namespace,
                            true,
                            &request_output,
                            &mut sink,
                        )?;
                    }
                }
            } else if let OutputFormat::JsonPath(expr) = &request_output.format {
                if request_output.sort_by.is_none() {
                    let rendered = try_render_jsonpath_fast(
                        client,
                        resource,
                        &gvr,
                        namespace.as_deref(),
                        args,
                        expr,
                        &request_output.format,
                        &mut docs,
                        &mut sink,
                    )
                    .await?;
                    if !rendered {
                        render_output_list(
                            &docs,
                            table.as_ref(),
                            &name_resource,
                            show_namespace,
                            true,
                            &request_output,
                            &mut sink,
                        )?;
                    }
                } else {
                    let opts = ListOptions {
                        label_selector: args.selector.clone(),
                        field_selector: args.field_selector.clone(),
                        chunk_size: normalized_chunk_size(args.chunk_size),
                        ..ListOptions::default()
                    };
                    docs = client
                        .list_all_pages(&gvr, namespace.as_deref(), &opts)
                        .await?;
                    inject_item_metadata_if_needed(
                        &mut docs,
                        &resource.api_version(),
                        &resource.kind,
                        &request_output.format,
                    )?;
                    render_output_list(
                        &docs,
                        table.as_ref(),
                        &name_resource,
                        show_namespace,
                        true,
                        &request_output,
                        &mut sink,
                    )?;
                }
            } else if request_output.is_table() && args.server_print {
                fetch_table_list(
                    client,
                    &gvr,
                    namespace.as_deref(),
                    args,
                    &mut table,
                    &mut docs,
                )
                .await?;
                if table_result_is_empty(&docs, table.as_ref()) {
                    if !args.ignore_not_found {
                        emit_no_resources_found(namespace.as_deref());
                    }
                } else {
                    render_output_list(
                        &docs,
                        table.as_ref(),
                        &name_resource,
                        show_namespace,
                        true,
                        &request_output,
                        &mut sink,
                    )?;
                }
            } else {
                let opts = ListOptions {
                    label_selector: args.selector.clone(),
                    field_selector: args.field_selector.clone(),
                    chunk_size: normalized_chunk_size(args.chunk_size),
                    accept: Some(MIME_JSON.to_owned()),
                    ..ListOptions::default()
                };
                docs = client
                    .list_all_pages(&gvr, namespace.as_deref(), &opts)
                    .await?;
                inject_item_metadata_if_needed(
                    &mut docs,
                    &resource.api_version(),
                    &resource.kind,
                    &request_output.format,
                )?;
                if request_output.is_table() && docs.is_empty() {
                    if !args.ignore_not_found {
                        emit_no_resources_found(namespace.as_deref());
                    }
                } else {
                    render_output_list(
                        &docs,
                        table.as_ref(),
                        &name_resource,
                        show_namespace,
                        true,
                        &request_output,
                        &mut sink,
                    )?;
                }
            }
        } else {
            let table_request =
                request_output.is_table() && args.subresource.is_none() && args.server_print;
            for name in &request.names {
                let opts = GetOptions {
                    subresource: args.subresource.clone(),
                    as_table: table_request,
                    accept: if table_request {
                        None
                    } else {
                        Some(MIME_JSON.to_owned())
                    },
                    ..GetOptions::default()
                };
                let response = match client.get(&gvr, namespace.as_deref(), name, &opts).await {
                    Ok(response) => response,
                    Err(error)
                        if args.ignore_not_found
                            && error.kind() == kctl_client::ClientErrorKind::NotFound =>
                    {
                        continue;
                    }
                    Err(error) => return Err(CmdError::from(error)),
                };
                let doc = response.json_doc()?;
                if table_request && kctl_dyndoc_root_str(&doc, "kind") == Some("Table") {
                    let decoded = Table::from_doc(&doc)?;
                    match &mut table {
                        Some(existing) => existing.rows.extend(decoded.rows),
                        None => table = Some(decoded),
                    }
                } else {
                    docs.push(doc);
                }
            }
            render_output_list(
                &docs,
                table.as_ref(),
                &name_resource,
                show_namespace,
                false,
                &request_output,
                &mut sink,
            )?;
        }
        if args.watch || args.watch_only {
            watch_resource(
                client,
                resource,
                &gvr,
                namespace.as_deref(),
                args,
                &request_output,
                ctx.request_timeout_secs(),
                ctx.verbosity(),
                &mut sink,
            )
            .await?;
        }
        match sink {
            OutputSink::Direct(_) => {}
            OutputSink::Buffered(buffer) => {
                if !buffer.is_empty() {
                    if printed_table {
                        out.write_all(b"\n").map_err(|error| {
                            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
                        })?;
                    }
                    out.write_all(&buffer).map_err(|error| {
                        err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
                    })?;
                    printed_table = true;
                }
            }
        }
    }
    Ok(())
}

struct SourceTarget {
    name: String,
    namespace: Option<String>,
}

struct SourceGroup {
    resource: ApiResource,
    targets: Vec<SourceTarget>,
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn run_get_from_sources(
    ctx: &CommandContext,
    client: &KubeClient,
    args: &GetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let docs = collect_all_source_docs_async(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        args.kustomize.as_deref(),
        args.load_restrictor.as_deref(),
    )
    .await?;
    if (args.watch || args.watch_only) && docs.len() > 1 {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!(
                "watch is only supported on individual resources and resource collections - {} resources were found",
                docs.len()
            ),
        ));
    }
    let mut groups: Vec<SourceGroup> = Vec::new();
    let mut source_errors: Vec<CmdError> = Vec::new();
    for doc in &docs {
        if doc_kind(doc).map(str::trim).is_none_or(str::is_empty) {
            source_errors.push(err_cold(CmdErrorKind::Plain, "Object 'Kind' is missing"));
            continue;
        }
        let resource = match resolve_doc_resource_async(ctx, doc).await {
            Ok(resource) => resource,
            Err(error) => {
                source_errors.push(error);
                continue;
            }
        };
        let name = match require_doc_name(doc) {
            Ok(name) => name,
            Err(error) => {
                source_errors.push(error);
                continue;
            }
        };
        let namespace = namespace_for(
            &resource,
            args.namespace.as_deref(),
            args.all_namespaces,
            ctx.default_namespace(),
            doc_namespace(doc),
        );
        let target = SourceTarget { name, namespace };
        if let Some(group) = groups.iter_mut().find(|group| {
            group.resource.group == resource.group
                && group.resource.version == resource.version
                && group.resource.resource == resource.resource
        }) {
            group.targets.push(target);
        } else {
            groups.push(SourceGroup {
                resource,
                targets: vec![target],
            });
        }
    }
    let mut output = args.output.clone();
    if args.sort_by.is_some() {
        output.sort_by = args.sort_by.clone();
    }
    let multiple = groups.len() > 1;
    let mut printed_table = false;
    for group in groups {
        let gvr = group.resource.gvr();
        let mut request_output = output.clone();
        if multiple {
            request_output.show_kind = true;
            request_output.kind_prefix = Some(qualified_singular_name(&group.resource));
        }
        let buffer_table = multiple && request_output.is_table();
        let mut sink = if buffer_table {
            OutputSink::Buffered(Vec::new())
        } else {
            OutputSink::Direct(out)
        };
        if args.watch_only {
            if let Some(target) = group.targets.first() {
                watch_resource(
                    client,
                    &group.resource,
                    &gvr,
                    target.namespace.as_deref(),
                    args,
                    &request_output,
                    ctx.request_timeout_secs(),
                    ctx.verbosity(),
                    &mut sink,
                )
                .await?;
            }
            continue;
        }
        let table_request =
            request_output.is_table() && args.subresource.is_none() && args.server_print;
        let mut docs: Vec<DynDoc> = Vec::new();
        let mut table: Option<Table> = None;
        for target in &group.targets {
            let opts = GetOptions {
                subresource: args.subresource.clone(),
                as_table: table_request,
                accept: if table_request {
                    None
                } else {
                    Some(MIME_JSON.to_owned())
                },
                ..GetOptions::default()
            };
            let response = match client
                .get(&gvr, target.namespace.as_deref(), &target.name, &opts)
                .await
            {
                Ok(response) => response,
                Err(error)
                    if args.ignore_not_found
                        && error.kind() == kctl_client::ClientErrorKind::NotFound =>
                {
                    continue;
                }
                Err(error) => return Err(CmdError::from(error)),
            };
            let doc = response.json_doc()?;
            if table_request && kctl_dyndoc_root_str(&doc, "kind") == Some("Table") {
                let decoded = Table::from_doc(&doc)?;
                match &mut table {
                    Some(existing) => existing.rows.extend(decoded.rows),
                    None => table = Some(decoded),
                }
            } else {
                docs.push(doc);
            }
        }
        let name_resource = qualified_singular_name(&group.resource);
        let show_namespace = args.all_namespaces && group.resource.is_namespaced();
        render_output_list(
            &docs,
            table.as_ref(),
            &name_resource,
            show_namespace,
            false,
            &request_output,
            &mut sink,
        )?;
        if args.watch {
            if let Some(target) = group.targets.first() {
                watch_resource(
                    client,
                    &group.resource,
                    &gvr,
                    target.namespace.as_deref(),
                    args,
                    &request_output,
                    ctx.request_timeout_secs(),
                    ctx.verbosity(),
                    &mut sink,
                )
                .await?;
            }
        }
        match sink {
            OutputSink::Direct(_) => {}
            OutputSink::Buffered(buffer) => {
                if !buffer.is_empty() {
                    if printed_table {
                        out.write_all(b"\n").map_err(|error| {
                            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
                        })?;
                    }
                    out.write_all(&buffer).map_err(|error| {
                        err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
                    })?;
                    printed_table = true;
                }
            }
        }
    }
    if let Some(error) = CmdError::aggregate(source_errors) {
        return Err(error);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn try_render_table_fast(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    show_namespace: bool,
    output: &OutputOptions,
    table: &mut Option<Table>,
    docs: &mut Vec<DynDoc>,
    out: &mut impl std::io::Write,
) -> Result<bool, CmdError> {
    let first_opts = ListOptions {
        label_selector: args.selector.clone(),
        field_selector: args.field_selector.clone(),
        chunk_size: normalized_chunk_size(args.chunk_size),
        include_object: args.sort_by.as_ref().map(|_| "Object".to_owned()),
        as_table: true,
        ..ListOptions::default()
    };
    let response = client.list(gvr, namespace, &first_opts).await?;
    let doc = response.json_doc()?;
    let next = list_continue_token(&doc);
    if kctl_dyndoc_root_str(&doc, "kind") == Some("Table") {
        if next.is_none() {
            let rows_empty = doc
                .get_field(doc.root(), "rows")
                .and_then(|id| doc.array(id))
                .is_none_or(<[_]>::is_empty);
            if rows_empty {
                if !args.ignore_not_found {
                    emit_no_resources_found(namespace);
                }
                return Ok(true);
            }
            let table_opts = TableFormatOptions {
                wide: matches!(output.format, OutputFormat::Wide),
                no_headers: output.no_headers,
                show_labels: output.show_labels,
                show_kind: output.show_kind,
                all_namespaces: show_namespace,
                kind_prefix: output.kind_prefix.as_deref(),
            };
            let mut scratch = TableScratch::new();
            let mut buffer = ScratchBuf::new();
            format_table_doc(&doc, table_opts, &mut scratch, &mut buffer)?;
            out.write_all(buffer.as_slice()).map_err(|error| {
                err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
            })?;
            return Ok(true);
        }
        *table = Some(Table::from_doc(&doc)?);
        fetch_table_pages_from(client, gvr, namespace, args, next, table, docs).await?;
        return Ok(false);
    }
    docs.extend(split_list_items(&doc)?);
    if next.is_some() {
        fetch_table_pages_from(client, gvr, namespace, args, next, table, docs).await?;
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
async fn try_render_jsonpath_fast(
    client: &KubeClient,
    resource: &ApiResource,
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    expr: &str,
    format: &OutputFormat,
    docs: &mut Vec<DynDoc>,
    out: &mut impl std::io::Write,
) -> Result<bool, CmdError> {
    let fallback_api_version = resource.api_version();
    let fallback = (
        Some(fallback_api_version.as_str()),
        Some(resource.kind.as_str()),
    );
    let first_opts = ListOptions {
        label_selector: args.selector.clone(),
        field_selector: args.field_selector.clone(),
        chunk_size: normalized_chunk_size(args.chunk_size),
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let response = client.list(gvr, namespace, &first_opts).await?;
    let raw_doc = response.json_doc()?;
    let next = list_continue_token(&raw_doc);
    let normalized = normalize_list_doc(&raw_doc, format, fallback.0, fallback.1)?;
    let doc = normalized.as_ref().unwrap_or(&raw_doc);
    if next.is_none() {
        let compiled = compile_jsonpath(expr)?;
        let mut scratch = QueryScratch::new();
        let mut buffer = ScratchBuf::new();
        compiled.eval(doc, &mut scratch, &mut buffer)?;
        if !args.output.allow_missing_template_keys && buffer.as_slice().is_empty() {
            let trimmed = expr.trim();
            let trimmed = trimmed.strip_prefix('{').unwrap_or(trimmed);
            let trimmed = trimmed.strip_suffix('}').unwrap_or(trimmed);
            let key = trimmed.rsplit('.').next().unwrap_or(trimmed);
            return Err(err_cold(CmdErrorKind::Plain, format!("{key} is not found")));
        }
        out.write_all(buffer.as_slice()).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
        })?;
        return Ok(true);
    }
    docs.extend(split_list_items(doc)?);
    let mut continue_token = next;
    for _page in 1..10_000usize {
        let Some(token) = continue_token.take() else {
            return Ok(false);
        };
        let opts = ListOptions {
            label_selector: args.selector.clone(),
            field_selector: args.field_selector.clone(),
            chunk_size: normalized_chunk_size(args.chunk_size),
            continue_token: Some(token),
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        let page = client.list(gvr, namespace, &opts).await?;
        let page_doc = page.json_doc()?;
        let page_normalized = normalize_list_doc(&page_doc, format, fallback.0, fallback.1)?;
        let page_doc = page_normalized.as_ref().unwrap_or(&page_doc);
        docs.extend(split_list_items(page_doc)?);
        continue_token = list_continue_token(page_doc);
        if continue_token.is_none() {
            return Ok(false);
        }
    }
    Err(err_cold(
        CmdErrorKind::Decode,
        "list pagination exceeded maximum page count",
    ))
}

async fn fetch_table_list(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    table: &mut Option<Table>,
    docs: &mut Vec<DynDoc>,
) -> Result<(), CmdError> {
    fetch_table_pages_from(client, gvr, namespace, args, None, table, docs).await
}

async fn fetch_table_pages_from(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    initial_continue: Option<String>,
    table: &mut Option<Table>,
    docs: &mut Vec<DynDoc>,
) -> Result<(), CmdError> {
    let mut continue_token = initial_continue;
    for _page in 0..10_000usize {
        let opts = ListOptions {
            label_selector: args.selector.clone(),
            field_selector: args.field_selector.clone(),
            chunk_size: normalized_chunk_size(args.chunk_size),
            continue_token: continue_token.clone(),
            include_object: args.sort_by.as_ref().map(|_| "Object".to_owned()),
            as_table: true,
            ..ListOptions::default()
        };
        let response = client.list(gvr, namespace, &opts).await?;
        let doc = response.json_doc()?;
        if kctl_dyndoc_root_str(&doc, "kind") == Some("Table") {
            let decoded = Table::from_doc(&doc)?;
            continue_token.clone_from(&decoded.continue_token);
            match table {
                Some(existing) => existing.rows.extend(decoded.rows),
                None => *table = Some(decoded),
            }
        } else {
            let page_items = split_list_items(&doc)?;
            let next = list_continue_token(&doc);
            docs.extend(page_items);
            continue_token = next;
        }
        if continue_token.is_none() {
            return Ok(());
        }
    }
    Err(err_cold(
        CmdErrorKind::Decode,
        "list pagination exceeded maximum page count",
    ))
}

fn list_continue_token(doc: &DynDoc) -> Option<String> {
    let root = doc.root();
    let metadata = doc.get_field(root, "metadata")?;
    let token = doc.get_field(metadata, "continue")?;
    doc.as_str(token)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn kctl_dyndoc_root_str<'a>(doc: &'a DynDoc, key: &str) -> Option<&'a str> {
    let root = doc.root();
    doc.get_field(root, key).and_then(|id| doc.as_str(id))
}

#[allow(clippy::print_stderr)]
fn report_watch_timeout(verbosity: u8) {
    if verbosity >= 5 {
        eprintln!("I0000 00:00:00.000000       1 watch.go:1] context deadline exceeded");
    }
}

#[allow(clippy::too_many_arguments)]
async fn watch_resource(
    client: &KubeClient,
    resource: &ApiResource,
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    output: &OutputOptions,
    request_timeout_secs: Option<u64>,
    verbosity: u8,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let name_resource = qualified_singular_name(resource);
    let show_namespace = args.all_namespaces && resource.is_namespaced();
    let opts = WatchOptions {
        label_selector: args.selector.clone(),
        field_selector: args.field_selector.clone(),
        allow_watch_bookmarks: true,
        ..WatchOptions::default()
    };
    let deadline = request_timeout_secs
        .filter(|seconds| *seconds > 0)
        .map(|seconds| tokio::time::Instant::now() + std::time::Duration::from_secs(seconds));
    let mut stream = match client.watch(gvr, namespace, &opts).await {
        Ok(stream) => stream,
        Err(error) if error.kind() == kctl_client::ClientErrorKind::Timeout => {
            report_watch_timeout(verbosity);
            return Ok(());
        }
        Err(error) => return Err(CmdError::from(error)),
    };
    loop {
        let next = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, stream.next_event()).await {
                Ok(Ok(next)) => next,
                Ok(Err(error)) if error.kind() == kctl_client::ClientErrorKind::Timeout => {
                    report_watch_timeout(verbosity);
                    return Ok(());
                }
                Ok(Err(error)) => return Err(CmdError::from(error)),
                Err(_elapsed) => {
                    report_watch_timeout(verbosity);
                    return Ok(());
                }
            },
            None => match stream.next_event().await {
                Ok(next) => next,
                Err(error) if error.kind() == kctl_client::ClientErrorKind::Timeout => {
                    report_watch_timeout(verbosity);
                    return Ok(());
                }
                Err(error) => return Err(CmdError::from(error)),
            },
        };
        let Some(event) = next else {
            break;
        };
        if event.event_type == WatchEventType::Bookmark {
            continue;
        }
        if event.event_type == WatchEventType::Error {
            let status = event.status()?;
            return Err(err_cold(
                CmdErrorKind::Api,
                if status.message.is_empty() {
                    "watch stream reported an error event".to_owned()
                } else {
                    status.message
                },
            ));
        }
        let doc = event.json_doc()?;
        if output.is_table() && event.event_type == WatchEventType::Deleted {
            let kind = singular_name(resource);
            let name = doc_name(&doc).unwrap_or("");
            let line = format!("{kind}/{name} deleted");
            write_status_line(out, &line)?;
        } else {
            render_output_list(
                std::slice::from_ref(&doc),
                None,
                &name_resource,
                show_namespace,
                false,
                output,
                out,
            )?;
        }
    }
    Ok(())
}
