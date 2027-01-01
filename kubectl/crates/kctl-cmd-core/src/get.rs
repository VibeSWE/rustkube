//! `kctl get` command: resource listing, lookup, selectors, sorting, and watch streaming.

use std::path::PathBuf;

use kctl_client::client::PageResourceVersion;
use kctl_client::{GetOptions, Gvr, KubeClient, ListOptions, WatchEventType, WatchOptions};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DocBuilder, DynDoc, NodeId, ScratchBuf, encode_node_json};
use kctl_query::QueryScratch;
use kctl_table::{TableFormatOptions, TableScratch, format_table_doc};
use kctl_wire::{MIME_JSON, Table};

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    collect_all_source_docs_async, doc_kind, doc_namespace, is_one_source_file, namespace_for,
    qualified_singular_name, require_doc_name, resolve_doc_resource_async, split_list_items,
};
use crate::output::{
    OutputFormat, OutputOptions, TableStreamState, compile_jsonpath, is_table_doc,
    prepare_watch_output_format, render_output_list, render_watch_custom_columns_object,
    render_watch_event, render_watch_table_object, sort_docs_in_place,
};
use crate::resource_args::{ResourceArgs, parse_resource_args, resolve_type, resolve_types};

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
    /// When `true`, fetch initial state silently and stream subsequent watch events (`--watch-only`).
    pub watch_only: bool,
    /// When `true`, emit watch event objects when `--watch` or `--watch-only` is used
    /// (`--output-watch-events`). Existing objects are output as initial `ADDED` events.
    pub output_watch_events: bool,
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

impl GetArgs {
    // OmitManagedFieldsPrinter acts on the top-level object. A WatchEvent
    // envelope has no ObjectMeta, so its nested object is left intact.
    fn keep_managed_fields(&self) -> bool {
        self.show_managed_fields || self.output_watch_events
    }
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
            output_watch_events: false,
            output: OutputOptions::default(),
            raw: None,
            ignore_not_found: false,
            show_managed_fields: false,
            server_print: true,
        }
    }
}

/// One object to fetch by name.
struct Target {
    name: String,
    namespace: Option<String>,
}

/// Objects of one resource: the given ones, or the whole collection when there are none.
struct ResourceRequest {
    resource: ApiResource,
    /// Namespace of the collection; `None` for cluster-scoped resources and `-A`.
    namespace: Option<String>,
    targets: Vec<Target>,
}

fn same_resource(left: &ApiResource, right: &ApiResource) -> bool {
    left.group == right.group && left.version == right.version && left.resource == right.resource
}

fn has_selector(selector: Option<&str>) -> bool {
    selector.is_some_and(|value| !value.trim().is_empty())
}

/// Resolves the positional arguments; no object is requested before all of them are valid.
async fn parse_requests(
    ctx: &CommandContext,
    args: &GetArgs,
) -> Result<Vec<ResourceRequest>, CmdError> {
    let positionals: Vec<&str> = args
        .resources
        .iter()
        .chain(&args.names)
        .map(String::as_str)
        .collect();
    let parsed = parse_resource_args(&positionals)?;
    let selecting =
        has_selector(args.selector.as_deref()) || has_selector(args.field_selector.as_deref());
    let namespace = |resource: &ApiResource| {
        (resource.is_namespaced() && !args.all_namespaces)
            .then(|| ctx.effective_namespace(args.namespace.as_deref()))
    };
    let mut requests: Vec<ResourceRequest> = Vec::new();
    let mut add = |resource: ApiResource, name: Option<String>| -> Result<(), CmdError> {
        let namespace = namespace(&resource);
        let targets = match name {
            Some(_) if resource.is_namespaced() && args.all_namespaces => {
                return Err(CmdError::plain(
                    "a resource cannot be retrieved by name across all namespaces",
                ));
            }
            Some(name) => vec![Target {
                name,
                namespace: namespace.clone(),
            }],
            None => Vec::new(),
        };
        match requests.last_mut() {
            Some(last) if !targets.is_empty() && same_resource(&last.resource, &resource) => {
                last.targets.extend(targets);
            }
            _ => requests.push(ResourceRequest {
                resource,
                namespace,
                targets,
            }),
        }
        Ok(())
    };
    match parsed {
        ResourceArgs::Pairs(_) if selecting => {
            return Err(CmdError::plain(
                "selectors and the all flag cannot be used when passing resource/name arguments",
            ));
        }
        ResourceArgs::Pairs(pairs) => {
            let mut resolved: Vec<(String, ApiResource)> = Vec::new();
            for (token, _) in &pairs {
                if !resolved.iter().any(|(seen, _)| seen == token) {
                    resolved.push((token.clone(), resolve_type(ctx, token).await?));
                }
            }
            for (token, name) in pairs {
                if let Some((_, resource)) = resolved.iter().find(|(seen, _)| *seen == token) {
                    add(resource.clone(), Some(name))?;
                }
            }
        }
        ResourceArgs::Types { types, .. } if types.is_empty() => {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "you must specify the type of resource to get",
            ));
        }
        ResourceArgs::Types { names, .. } if selecting && !names.is_empty() => {
            return Err(CmdError::plain(
                "name cannot be provided when a selector is specified",
            ));
        }
        ResourceArgs::Types { types, names } => {
            let resources = resolve_types(ctx, &types).await?;
            if names.is_empty() {
                for resource in resources {
                    add(resource, None)?;
                }
            } else {
                let [resource] = resources.as_slice() else {
                    return Err(CmdError::plain("you must specify only one resource"));
                };
                for name in names {
                    add(resource.clone(), Some(name))?;
                }
            }
        }
    }
    Ok(requests)
}

fn normalized_chunk_size(chunk_size: Option<u32>) -> Option<u32> {
    match chunk_size {
        None => Some(500),
        Some(0) => None,
        Some(value) => Some(value),
    }
}

fn effective_chunk_size(args: &GetArgs) -> Option<u32> {
    if !args.watch && !args.watch_only && effective_sort_by(args).is_some() {
        return None;
    }
    normalized_chunk_size(args.chunk_size)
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
            | OutputFormat::JsonPathFile(_)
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
            | OutputFormat::JsonPathFile(_)
            | OutputFormat::JsonPathAsJson(_)
            | OutputFormat::GoTemplate(_)
            | OutputFormat::GoTemplateFile(_)
    )
}

fn item_metadata_rewrite_enabled(format: &OutputFormat, item_count: usize) -> bool {
    match format {
        OutputFormat::Json
        | OutputFormat::Yaml
        | OutputFormat::JsonPathAsJson(_)
        | OutputFormat::JsonPathFile(_)
        | OutputFormat::GoTemplateFile(_) => true,
        OutputFormat::JsonPath(expr) | OutputFormat::GoTemplate(expr) => {
            item_count <= ITEM_METADATA_REWRITE_LIMIT
                || expr.contains("apiVersion")
                || expr.contains("kind")
        }
        _ => false,
    }
}

fn item_has_managed_fields(doc: &DynDoc, item: NodeId) -> bool {
    doc.get_field(item, "metadata")
        .and_then(|metadata| doc.get_field(metadata, "managedFields"))
        .is_some()
}

fn copy_metadata_without_managed_fields(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    metadata_id: NodeId,
) -> Result<NodeId, CmdError> {
    let Some(entries) = doc.object(metadata_id) else {
        return Ok(builder.copy_subtree(doc, metadata_id));
    };
    let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entries.len());
    for entry in entries {
        let key = doc.entry_key(entry);
        if key != "managedFields" {
            pairs.push((key, builder.copy_subtree(doc, entry.val)));
        }
    }
    builder.push_object(&pairs).map_err(|error| {
        err_cold(
            CmdErrorKind::Decode,
            format!("failed to strip managedFields from metadata: {error}"),
        )
    })
}

fn copy_item_without_managed_fields(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    item: NodeId,
) -> Result<NodeId, CmdError> {
    if !item_has_managed_fields(doc, item) {
        return Ok(builder.copy_subtree(doc, item));
    }
    let Some(entries) = doc.object(item) else {
        return Ok(builder.copy_subtree(doc, item));
    };
    let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entries.len());
    for entry in entries {
        let key = doc.entry_key(entry);
        if key == "metadata" {
            let new_meta = copy_metadata_without_managed_fields(builder, doc, entry.val)?;
            pairs.push((key, new_meta));
        } else {
            pairs.push((key, builder.copy_subtree(doc, entry.val)));
        }
    }
    builder.push_object(&pairs).map_err(|error| {
        err_cold(
            CmdErrorKind::Decode,
            format!("failed to strip managedFields: {error}"),
        )
    })
}

fn strip_managed_fields_doc(doc: &DynDoc) -> Result<Option<DynDoc>, CmdError> {
    let root = doc.root();
    if let Some(items_id) = doc.get_field(root, "items") {
        if let Some(items) = doc.array(items_id) {
            let root_has = item_has_managed_fields(doc, root);
            let any_item_has = items.iter().any(|&item| item_has_managed_fields(doc, item));
            if !root_has && !any_item_has {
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
                            new_items.push(copy_item_without_managed_fields(
                                &mut builder,
                                doc,
                                item,
                            )?);
                        }
                        let items_node = builder.push_array(&new_items);
                        pairs.push(("items", items_node));
                    } else if key == "metadata" && root_has {
                        let new_meta =
                            copy_metadata_without_managed_fields(&mut builder, doc, entry.val)?;
                        pairs.push((key, new_meta));
                    } else {
                        pairs.push((key, builder.copy_subtree(doc, entry.val)));
                    }
                }
                let new_root = builder.push_object(&pairs).map_err(|error| {
                    err_cold(
                        CmdErrorKind::Decode,
                        format!("failed to rebuild list without managedFields: {error}"),
                    )
                })?;
                builder.set_root(new_root);
            }
            return Ok(Some(out));
        }
    }
    if !item_has_managed_fields(doc, root) {
        return Ok(None);
    }
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let new_root = copy_item_without_managed_fields(&mut builder, doc, root)?;
        builder.set_root(new_root);
    }
    Ok(Some(out))
}

fn omits_managed_fields_by_default(format: &OutputFormat) -> bool {
    matches!(format, OutputFormat::Json | OutputFormat::Yaml)
}

fn format_printer_name(format: &OutputFormat) -> String {
    match format {
        OutputFormat::Default => String::new(),
        OutputFormat::Wide => "wide".to_owned(),
        OutputFormat::Name => "name".to_owned(),
        OutputFormat::Json => "json".to_owned(),
        OutputFormat::Yaml => "yaml".to_owned(),
        OutputFormat::JsonPath(expr) => format!("jsonpath={expr}"),
        OutputFormat::JsonPathFile(path) => format!("jsonpath-file={}", path.display()),
        OutputFormat::JsonPathAsJson(expr) => format!("jsonpath-as-json={expr}"),
        OutputFormat::CustomColumns(spec) => format!("custom-columns={spec}"),
        OutputFormat::CustomColumnsFile(path) => format!("custom-columns-file={}", path.display()),
        OutputFormat::GoTemplate(source) => format!("go-template={source}"),
        OutputFormat::GoTemplateFile(path) => format!("go-template-file={}", path.display()),
    }
}

fn effective_sort_by(args: &GetArgs) -> Option<&str> {
    args.sort_by
        .as_deref()
        .filter(|expr| !expr.trim().is_empty())
        .or_else(|| {
            args.output
                .sort_by
                .as_deref()
                .filter(|expr| !expr.trim().is_empty())
        })
}

#[allow(clippy::print_stderr)]
fn warn_watch_sort_by(watch_only: bool) {
    if watch_only {
        eprintln!("warning: --watch-only requested, --sort-by will be ignored");
    } else {
        eprintln!(
            "warning: --watch requested, --sort-by will be ignored for watch events received"
        );
    }
}

fn validate_raw_get(args: &GetArgs) -> Result<(), CmdError> {
    if !args.resources.is_empty() || !args.names.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "arguments may not be passed when --raw is specified",
        ));
    }
    if !matches!(args.output.format, OutputFormat::Default) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "--raw and --output are mutually exclusive",
        ));
    }
    if args.watch || args.watch_only || has_selector(args.selector.as_deref()) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "--raw may not be specified with other flags that filter the server request or alter the output",
        ));
    }
    Ok(())
}

fn validate_get_output(output: &OutputOptions) -> Result<(), CmdError> {
    if output.show_labels && !output.is_table() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!(
                "--show-labels option cannot be used with {} printer",
                format_printer_name(&output.format)
            ),
        ));
    }
    if !output.label_columns.is_empty()
        && matches!(
            output.format,
            OutputFormat::CustomColumns(_) | OutputFormat::CustomColumnsFile(_)
        )
    {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!(
                "--label-columns option cannot be used with {} printer",
                format_printer_name(&output.format)
            ),
        ));
    }
    Ok(())
}

fn strip_managed_fields_if_needed(
    docs: &mut [DynDoc],
    show_managed_fields: bool,
    format: &OutputFormat,
) -> Result<(), CmdError> {
    if show_managed_fields || !omits_managed_fields_by_default(format) {
        return Ok(());
    }
    for doc in docs.iter_mut() {
        if let Some(stripped) = strip_managed_fields_doc(doc)? {
            *doc = stripped;
        }
    }
    Ok(())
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

fn first_table_row(doc: &DynDoc) -> Option<NodeId> {
    doc.get_field(doc.root(), "rows")
        .and_then(|rows| doc.array(rows))
        .and_then(|rows| rows.first().copied())
}

fn canonical_node_json(doc: &DynDoc, id: NodeId) -> Option<Vec<u8>> {
    let mut buf = ScratchBuf::new();
    encode_node_json(doc, id, &mut buf).ok()?;
    Some(buf.as_slice().to_vec())
}

/// Snapshot identity of the single object fetched before starting a named `--watch`.
///
/// Named watches start at `resourceVersion=0` (matching upstream `kubectl`), so the server emits a
/// synthetic initial `ADDED` event for the existing object. Recording the initial snapshot lets
/// `watch_resource` suppress only that duplicate `ADDED` event without hiding real changes,
/// whether the initial fetch and watch events are server `Table`s or plain objects.
struct InitialWatchedObject {
    resource_version: Option<String>,
    uid: Option<String>,
    raw_object_json: Option<Vec<u8>>,
    raw_row_json: Option<Vec<u8>>,
}

impl InitialWatchedObject {
    fn from_fetched_doc(doc: &DynDoc, is_table: bool) -> Self {
        if is_table {
            let row = first_table_row(doc);
            let row_obj = row
                .and_then(|row_id| doc.get_field(row_id, "object"))
                .filter(|&id| !doc.is_null(id));
            let row_rv = row_obj.and_then(|obj| metadata_str(doc, obj, "resourceVersion"));
            let resource_version = row_rv
                .or_else(|| list_resource_version(doc))
                .map(str::to_owned);
            let uid = row_obj
                .and_then(|obj| metadata_str(doc, obj, "uid"))
                .map(str::to_owned);
            let (raw_object_json, raw_row_json) = if resource_version.is_none() {
                (
                    row_obj.and_then(|obj| canonical_node_json(doc, obj)),
                    row.and_then(|row_id| canonical_node_json(doc, row_id)),
                )
            } else {
                (None, None)
            };
            Self {
                resource_version,
                uid,
                raw_object_json,
                raw_row_json,
            }
        } else {
            let root = doc.root();
            let resource_version = metadata_str(doc, root, "resourceVersion").map(str::to_owned);
            let uid = metadata_str(doc, root, "uid").map(str::to_owned);
            let raw_object_json = resource_version
                .is_none()
                .then(|| canonical_node_json(doc, root))
                .flatten();
            Self {
                resource_version,
                uid,
                raw_object_json,
                raw_row_json: None,
            }
        }
    }

    fn matches_watch_event(&self, event_doc: &DynDoc, event_is_table: bool) -> bool {
        let (event_uid, event_rv, event_obj, event_row) = if event_is_table {
            let Some(row) = first_table_row(event_doc) else {
                return false;
            };
            let row_obj = event_doc
                .get_field(row, "object")
                .filter(|&id| !event_doc.is_null(id));
            let uid = row_obj.and_then(|obj| metadata_str(event_doc, obj, "uid"));
            let rv = row_obj
                .and_then(|obj| metadata_str(event_doc, obj, "resourceVersion"))
                .or_else(|| list_resource_version(event_doc));
            (uid, rv, row_obj, Some(row))
        } else {
            let root = event_doc.root();
            (
                metadata_str(event_doc, root, "uid"),
                metadata_str(event_doc, root, "resourceVersion"),
                Some(root),
                None,
            )
        };
        if let (Some(initial_uid), Some(event_uid)) = (self.uid.as_deref(), event_uid) {
            if initial_uid != event_uid {
                return false;
            }
        }
        if let Some(initial_rv) = self.resource_version.as_deref() {
            return event_rv == Some(initial_rv);
        }
        if let (Some(initial_obj), Some(event_obj_id)) =
            (self.raw_object_json.as_deref(), event_obj)
        {
            if let Some(event_obj_json) = canonical_node_json(event_doc, event_obj_id) {
                return event_obj_json.as_slice() == initial_obj;
            }
        }
        if let (Some(initial_row), Some(event_row_id)) = (self.raw_row_json.as_deref(), event_row) {
            if let Some(event_row_json) = canonical_node_json(event_doc, event_row_id) {
                return event_row_json.as_slice() == initial_row;
            }
        }
        false
    }
}

/// Objects received for one resource, in the form the server sent them.
struct Fetched {
    resource: ApiResource,
    docs: Vec<DynDoc>,
    table: Option<Table>,
    last_watch_object: Option<InitialWatchedObject>,
}

impl Fetched {
    fn new(resource: ApiResource) -> Self {
        Self {
            resource,
            docs: Vec::new(),
            table: None,
            last_watch_object: None,
        }
    }

    fn add_table(&mut self, table: Table) {
        match &mut self.table {
            Some(existing) => {
                if existing.column_definitions.is_empty() && !table.column_definitions.is_empty() {
                    existing.column_definitions = table.column_definitions;
                }
                existing.continue_token = table.continue_token;
                existing.rows.extend(table.rows);
            }
            None => self.table = Some(table),
        }
    }

    fn is_empty(&self) -> bool {
        table_result_is_empty(&self.docs, self.table.as_ref())
    }

    /// Fetches one object by name. Returns `false` when it does not exist and that is ignored.
    async fn fetch_object(
        &mut self,
        client: &KubeClient,
        args: &GetArgs,
        target: &Target,
        as_table: bool,
    ) -> Result<bool, CmdError> {
        let mut extra_query = Vec::new();
        if as_table && effective_sort_by(args).is_some() {
            extra_query.push(("includeObject".to_owned(), "Object".to_owned()));
        }
        let opts = GetOptions {
            subresource: args.subresource.clone(),
            as_table,
            accept: (!as_table).then(|| MIME_JSON.to_owned()),
            extra_query,
            ..GetOptions::default()
        };
        let response = match client
            .get(
                &self.resource.gvr(),
                target.namespace.as_deref(),
                &target.name,
                &opts,
            )
            .await
        {
            Ok(response) => response,
            Err(error)
                if args.ignore_not_found
                    && error.kind() == kctl_client::ClientErrorKind::NotFound =>
            {
                return Ok(false);
            }
            Err(error) => return Err(CmdError::from(error)),
        };
        let doc = response.json_doc()?;
        let is_table = as_table && is_table_doc(&doc);
        if args.watch || args.watch_only {
            self.last_watch_object = Some(InitialWatchedObject::from_fetched_doc(&doc, is_table));
        }
        if is_table {
            self.add_table(Table::from_doc(&doc)?);
        } else {
            self.docs.push(doc);
        }
        Ok(true)
    }

    async fn fetch_collection(
        &mut self,
        client: &KubeClient,
        args: &GetArgs,
        namespace: Option<&str>,
        output: &OutputOptions,
    ) -> Result<(), CmdError> {
        let gvr = self.resource.gvr();
        if output.is_table() && args.server_print {
            let _ = fetch_table_list(
                client,
                &gvr,
                namespace,
                args,
                &mut self.table,
                &mut self.docs,
            )
            .await?;
            return Ok(());
        }
        let opts = ListOptions {
            label_selector: args.selector.clone(),
            field_selector: args.field_selector.clone(),
            chunk_size: effective_chunk_size(args),
            ..ListOptions::default()
        };
        self.docs = client.list_all_pages(&gvr, namespace, &opts).await?;
        inject_item_metadata_if_needed(
            &mut self.docs,
            &self.resource.api_version(),
            &self.resource.kind,
            &output.format,
        )
    }
}

/// Fetches everything that was asked for, prints what the server returned, then reports what
/// failed.
///
/// `errors` holds failures from before the first request.
async fn get_and_print(
    ctx: &CommandContext,
    client: &KubeClient,
    args: &GetArgs,
    requests: Vec<ResourceRequest>,
    mut errors: Vec<CmdError>,
    output: &OutputOptions,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    // Upstream's "single item implied": one name, or one file however many objects it holds.
    let one_item = if args.filename.is_some()
        || !args.extra_filenames.is_empty()
        || args.kustomize.is_some()
    {
        is_one_source_file(
            args.filename.as_deref(),
            &args.extra_filenames,
            args.filename_recursive,
            args.kustomize.as_deref(),
        )
    } else {
        matches!(requests.as_slice(), [request] if request.targets.len() == 1)
    };
    let as_table = output.is_table() && args.subresource.is_none() && args.server_print;
    let mut fetched: Vec<Fetched> = Vec::new();
    for request in requests {
        let mut group = Fetched::new(request.resource);
        let mut received = false;
        if request.targets.is_empty() {
            match group
                .fetch_collection(client, args, request.namespace.as_deref(), output)
                .await
            {
                Ok(()) => received = true,
                Err(error) => errors.push(error),
            }
        }
        for target in &request.targets {
            match group.fetch_object(client, args, target, as_table).await {
                Ok(found) => received |= found,
                Err(error) => errors.push(error),
            }
        }
        if !received {
            continue;
        }
        match fetched.last_mut() {
            Some(last) if same_resource(&last.resource, &group.resource) => {
                last.docs.append(&mut group.docs);
                if let Some(table) = group.table {
                    last.add_table(table);
                }
            }
            _ => fetched.push(group),
        }
    }
    let printed = if one_item && !errors.is_empty() && !output.is_table() {
        Ok(())
    } else if is_structured_output(&output.format) {
        if fetched.is_empty() && args.ignore_not_found {
            Ok(())
        } else {
            let mut docs: Vec<DynDoc> = fetched.into_iter().flat_map(|group| group.docs).collect();
            strip_managed_fields_if_needed(&mut docs, args.keep_managed_fields(), &output.format)?;
            let as_list = !one_item || docs.len() != 1;
            render_output_list(&docs, None, "", false, as_list, output, out)
        }
    } else {
        let quiet = args.ignore_not_found || !errors.is_empty();
        print_groups(ctx, args, &fetched, quiet, output, out)
    };
    if let Err(error) = printed {
        errors.push(error);
    }
    CmdError::aggregate(errors).map_or(Ok(()), Err)
}

/// Prints one table, or one run of names, per resource.
fn print_groups(
    ctx: &CommandContext,
    args: &GetArgs,
    groups: &[Fetched],
    quiet: bool,
    output: &OutputOptions,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let several_kinds = groups.iter().any(|group| {
        groups
            .first()
            .is_some_and(|first| !same_resource(&first.resource, &group.resource))
    });
    let mut printed = false;
    for group in groups.iter().filter(|group| !group.is_empty()) {
        let name_resource = qualified_singular_name(&group.resource);
        let mut group_output = output.clone();
        if several_kinds {
            group_output.show_kind = true;
            group_output.kind_prefix = Some(name_resource.clone());
        } else if group_output.show_kind && group_output.kind_prefix.is_none() {
            group_output.kind_prefix = Some(name_resource.clone());
        }
        let mut buffer: Vec<u8> = Vec::new();
        if printed && output.is_table() && !output.no_headers {
            buffer.push(b'\n');
        }
        render_output_list(
            &group.docs,
            group.table.as_ref(),
            &name_resource,
            args.all_namespaces && group.resource.is_namespaced(),
            false,
            &group_output,
            &mut buffer,
        )?;
        out.write_all(&buffer).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
        })?;
        printed = true;
    }
    if !printed && !quiet && output.is_table() {
        let namespaced =
            !args.all_namespaces && groups.iter().all(|group| group.resource.is_namespaced());
        let namespace = namespaced.then(|| ctx.effective_namespace(args.namespace.as_deref()));
        emit_no_resources_found(namespace.as_deref());
    }
    Ok(())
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
    validate_get_output(&args.output)?;
    if args.raw.is_some() {
        validate_raw_get(args)?;
    }
    if args.output_watch_events && !(args.watch || args.watch_only) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "--output-watch-events option can only be used with --watch or --watch-only",
        ));
    }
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
        return Box::pin(run_get_from_sources(ctx, client, args, out)).await;
    }
    let requests = parse_requests(ctx, args).await?;
    if args.subresource.is_some() && requests.iter().any(|request| request.targets.is_empty()) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "subresource can not be used with list requests",
        ));
    }
    let mut output = args.output.clone();
    output.sort_by = effective_sort_by(args).map(str::to_owned);
    let watching = args.watch || args.watch_only;
    if watching {
        let count: usize = requests.iter().map(|r| r.targets.len().max(1)).sum();
        if count > 1 {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!(
                    "watch is only supported on individual resources and resource collections - {count} resources were found"
                ),
            ));
        }
    }
    if watching && output.sort_by.is_some() {
        warn_watch_sort_by(args.watch_only);
    }
    let one_collection = matches!(requests.as_slice(), [request] if request.targets.is_empty());
    if !watching && !one_collection {
        return get_and_print(ctx, client, args, requests, Vec::new(), &output, out).await;
    }
    // A watch, or a single collection, which is printed while it is being received.
    let multiple = requests.len() > 1;
    for request in requests {
        let resource = &request.resource;
        let name_resource = qualified_singular_name(resource);
        let gvr = resource.gvr();
        let namespace = request.namespace;
        let show_namespace = args.all_namespaces && resource.is_namespaced();
        let mut request_output = output.clone();
        if multiple {
            request_output.show_kind = true;
            request_output.kind_prefix = Some(name_resource.clone());
        } else if request_output.show_kind && request_output.kind_prefix.is_none() {
            request_output.kind_prefix = Some(name_resource.clone());
        }
        let mut emitted_any = false;
        let mut table_state = TableStreamState::default();
        let mut docs: Vec<DynDoc> = Vec::new();
        let mut table: Option<Table> = None;
        let mut watch_rv: Option<String> = None;
        let mut initial_watched: Option<InitialWatchedObject> = None;
        if request.targets.is_empty() {
            if args.watch_only {
                if request_output.is_table() && args.server_print {
                    watch_rv = fetch_table_list(
                        client,
                        &gvr,
                        namespace.as_deref(),
                        args,
                        &mut table,
                        &mut docs,
                    )
                    .await?;
                    if let Some(table_ref) = table.as_ref() {
                        table_state.record_suppressed_table(table_ref);
                    }
                } else {
                    let opts = ListOptions {
                        label_selector: args.selector.clone(),
                        field_selector: args.field_selector.clone(),
                        chunk_size: effective_chunk_size(args),
                        accept: Some(MIME_JSON.to_owned()),
                        ..ListOptions::default()
                    };
                    let listed = client
                        .list_all_pages_with_meta(&gvr, namespace.as_deref(), &opts)
                        .await?;
                    watch_rv = listed.resource_version;
                }
            } else if request_output.is_table()
                && request_output.sort_by.is_none()
                && args.server_print
                && !args.output_watch_events
            {
                let (rendered, rv) = try_render_table_fast(
                    client,
                    &gvr,
                    namespace.as_deref(),
                    args,
                    show_namespace,
                    &request_output,
                    &mut table,
                    &mut docs,
                    &mut table_state,
                    out,
                )
                .await?;
                watch_rv = rv;
                if !rendered {
                    if let Some(table_ref) = table.as_ref() {
                        table_state.record_initial_table(table_ref);
                    }
                    if table_result_is_empty(&docs, table.as_ref()) {
                        if !args.ignore_not_found && !args.watch {
                            emit_no_resources_found(namespace.as_deref());
                        }
                    } else {
                        if table.is_none() {
                            table_state.record_initial_non_table(true);
                        }
                        render_output_list(
                            &docs,
                            table.as_ref(),
                            &name_resource,
                            show_namespace,
                            true,
                            &request_output,
                            out,
                        )?;
                    }
                }
            } else if let OutputFormat::JsonPath(expr) = &request_output.format
                && !args.output_watch_events
            {
                if request_output.sort_by.is_none() {
                    let (rendered, rv) = try_render_jsonpath_fast(
                        client,
                        resource,
                        &gvr,
                        namespace.as_deref(),
                        args,
                        expr,
                        &request_output.format,
                        &mut docs,
                        out,
                    )
                    .await?;
                    watch_rv = rv;
                    if !rendered {
                        strip_managed_fields_if_needed(
                            &mut docs,
                            args.keep_managed_fields(),
                            &request_output.format,
                        )?;
                        render_output_list(
                            &docs,
                            table.as_ref(),
                            &name_resource,
                            show_namespace,
                            true,
                            &request_output,
                            out,
                        )?;
                    }
                } else {
                    let opts = ListOptions {
                        label_selector: args.selector.clone(),
                        field_selector: args.field_selector.clone(),
                        chunk_size: effective_chunk_size(args),
                        ..ListOptions::default()
                    };
                    let listed = client
                        .list_all_pages_with_meta(&gvr, namespace.as_deref(), &opts)
                        .await?;
                    docs = listed.items;
                    watch_rv = listed.resource_version;
                    inject_item_metadata_if_needed(
                        &mut docs,
                        &resource.api_version(),
                        &resource.kind,
                        &request_output.format,
                    )?;
                    strip_managed_fields_if_needed(
                        &mut docs,
                        args.keep_managed_fields(),
                        &request_output.format,
                    )?;
                    render_output_list(
                        &docs,
                        table.as_ref(),
                        &name_resource,
                        show_namespace,
                        true,
                        &request_output,
                        out,
                    )?;
                }
            } else if request_output.is_table() && args.server_print {
                watch_rv = fetch_table_list(
                    client,
                    &gvr,
                    namespace.as_deref(),
                    args,
                    &mut table,
                    &mut docs,
                )
                .await?;
                if args.output_watch_events {
                    render_initial_watch_events(
                        &mut docs,
                        table.as_ref(),
                        &name_resource,
                        show_namespace,
                        &request_output,
                        &mut emitted_any,
                        &mut table_state,
                        out,
                    )?;
                } else {
                    if let Some(table_ref) = table.as_ref() {
                        table_state.record_initial_table(table_ref);
                    }
                    if table_result_is_empty(&docs, table.as_ref()) {
                        if !args.ignore_not_found && !args.watch {
                            emit_no_resources_found(namespace.as_deref());
                        }
                    } else {
                        if table.is_none() {
                            table_state.record_initial_non_table(true);
                        }
                        render_output_list(
                            &docs,
                            table.as_ref(),
                            &name_resource,
                            show_namespace,
                            true,
                            &request_output,
                            out,
                        )?;
                    }
                }
            } else {
                let opts = ListOptions {
                    label_selector: args.selector.clone(),
                    field_selector: args.field_selector.clone(),
                    chunk_size: effective_chunk_size(args),
                    accept: Some(MIME_JSON.to_owned()),
                    ..ListOptions::default()
                };
                let listed = client
                    .list_all_pages_with_meta(&gvr, namespace.as_deref(), &opts)
                    .await?;
                docs = listed.items;
                watch_rv = listed.resource_version;
                if watching {
                    prepare_watch_output_format(&mut request_output.format)?;
                }
                inject_item_metadata_if_needed(
                    &mut docs,
                    &resource.api_version(),
                    &resource.kind,
                    &request_output.format,
                )?;
                strip_managed_fields_if_needed(
                    &mut docs,
                    args.keep_managed_fields(),
                    &request_output.format,
                )?;
                if args.output_watch_events {
                    render_initial_watch_events(
                        &mut docs,
                        table.as_ref(),
                        &name_resource,
                        show_namespace,
                        &request_output,
                        &mut emitted_any,
                        &mut table_state,
                        out,
                    )?;
                } else if request_output.is_table() && docs.is_empty() {
                    if !args.ignore_not_found && !args.watch {
                        emit_no_resources_found(namespace.as_deref());
                    }
                } else if args.watch && request_output.is_custom_columns() && docs.is_empty() {
                    // Upstream `kubectl get --watch -o custom-columns*` iterates extracted list
                    // items, so an empty initial list emits nothing until the first watch event.
                } else {
                    if request_output.is_table() {
                        table_state.record_initial_non_table(!docs.is_empty());
                    }
                    render_output_list(
                        &docs,
                        table.as_ref(),
                        &name_resource,
                        show_namespace,
                        true,
                        &request_output,
                        out,
                    )?;
                    if !docs.is_empty() {
                        emitted_any = true;
                    }
                }
            }
        } else {
            let table_request =
                request_output.is_table() && args.subresource.is_none() && args.server_print;
            let mut fetched = Fetched::new(resource.clone());
            let mut found_any = false;
            for target in &request.targets {
                found_any |= fetched
                    .fetch_object(client, args, target, table_request)
                    .await?;
            }
            if !found_any {
                continue;
            }
            initial_watched = fetched.last_watch_object.take();
            if watching {
                // Upstream `kubectl` starts named watches from resourceVersion=0 (~now) rather than
                // the single object's resourceVersion, which may have fallen outside the watch window.
                watch_rv = Some("0".to_owned());
            }
            if args.watch_only {
                if request_output.is_table() {
                    if let Some(table_ref) = fetched.table.as_ref() {
                        table_state.record_suppressed_table(table_ref);
                    }
                }
            } else {
                if watching {
                    prepare_watch_output_format(&mut request_output.format)?;
                }
                strip_managed_fields_if_needed(
                    &mut fetched.docs,
                    args.keep_managed_fields(),
                    &request_output.format,
                )?;
                if args.output_watch_events {
                    render_initial_watch_events(
                        &mut fetched.docs,
                        fetched.table.as_ref(),
                        &name_resource,
                        show_namespace,
                        &request_output,
                        &mut emitted_any,
                        &mut table_state,
                        out,
                    )?;
                } else {
                    if request_output.is_table() {
                        if let Some(table_ref) = fetched.table.as_ref() {
                            table_state.record_initial_table(table_ref);
                        } else {
                            table_state.record_initial_non_table(!fetched.docs.is_empty());
                        }
                    }
                    render_output_list(
                        &fetched.docs,
                        fetched.table.as_ref(),
                        &name_resource,
                        show_namespace,
                        false,
                        &request_output,
                        out,
                    )?;
                    if !fetched.docs.is_empty() {
                        emitted_any = true;
                    }
                }
            }
        }
        if watching {
            watch_resource(
                client,
                resource,
                &gvr,
                namespace.as_deref(),
                request.targets.first(),
                watch_rv.as_deref(),
                initial_watched,
                args,
                &mut request_output,
                emitted_any,
                table_state,
                ctx.request_timeout_secs(),
                ctx.verbosity(),
                out,
            )
            .await?;
        }
    }
    Ok(())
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
    let mut groups: Vec<ResourceRequest> = Vec::new();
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
        let target = Target { name, namespace };
        if let Some(group) = groups
            .iter_mut()
            .find(|group| same_resource(&group.resource, &resource))
        {
            group.targets.push(target);
        } else {
            groups.push(ResourceRequest {
                resource,
                namespace: None,
                targets: vec![target],
            });
        }
    }
    let mut output = args.output.clone();
    output.sort_by = effective_sort_by(args).map(str::to_owned);
    if !args.watch && !args.watch_only {
        return get_and_print(ctx, client, args, groups, source_errors, &output, out).await;
    }
    // At most one object: more were refused above.
    for group in groups {
        let gvr = group.resource.gvr();
        let Some(target) = group.targets.first() else {
            continue;
        };
        let name_resource = qualified_singular_name(&group.resource);
        let mut group_output = output.clone();
        if group_output.show_kind && group_output.kind_prefix.is_none() {
            group_output.kind_prefix = Some(name_resource.clone());
        }
        let mut emitted_any = false;
        let mut table_state = TableStreamState::default();
        let show_namespace = args.all_namespaces && group.resource.is_namespaced();
        let table_request =
            group_output.is_table() && args.subresource.is_none() && args.server_print;
        let mut fetched = Fetched::new(group.resource.clone());
        let found = fetched
            .fetch_object(client, args, target, table_request)
            .await?;
        if !found {
            continue;
        }
        let initial_watched = fetched.last_watch_object.take();
        let watch_rv = Some("0");
        if args.watch_only {
            if group_output.is_table() {
                if let Some(table_ref) = fetched.table.as_ref() {
                    table_state.record_suppressed_table(table_ref);
                }
            }
        } else {
            prepare_watch_output_format(&mut group_output.format)?;
            strip_managed_fields_if_needed(
                &mut fetched.docs,
                args.keep_managed_fields(),
                &group_output.format,
            )?;
            if args.output_watch_events {
                render_initial_watch_events(
                    &mut fetched.docs,
                    fetched.table.as_ref(),
                    &name_resource,
                    show_namespace,
                    &group_output,
                    &mut emitted_any,
                    &mut table_state,
                    out,
                )?;
            } else {
                if group_output.is_table() {
                    if let Some(table_ref) = fetched.table.as_ref() {
                        table_state.record_initial_table(table_ref);
                    } else {
                        table_state.record_initial_non_table(!fetched.docs.is_empty());
                    }
                }
                render_output_list(
                    &fetched.docs,
                    fetched.table.as_ref(),
                    &name_resource,
                    show_namespace,
                    false,
                    &group_output,
                    out,
                )?;
                if !fetched.docs.is_empty() {
                    emitted_any = true;
                }
            }
        }
        watch_resource(
            client,
            &group.resource,
            &gvr,
            target.namespace.as_deref(),
            Some(target),
            watch_rv,
            initial_watched,
            args,
            &mut group_output,
            emitted_any,
            table_state,
            ctx.request_timeout_secs(),
            ctx.verbosity(),
            out,
        )
        .await?;
    }
    CmdError::aggregate(source_errors).map_or(Ok(()), Err)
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
    table_state: &mut TableStreamState,
    out: &mut impl std::io::Write,
) -> Result<(bool, Option<String>), CmdError> {
    let first_opts = ListOptions {
        label_selector: args.selector.clone(),
        field_selector: args.field_selector.clone(),
        chunk_size: effective_chunk_size(args),
        include_object: effective_sort_by(args).map(|_| "Object".to_owned()),
        as_table: true,
        ..ListOptions::default()
    };
    let response = client.list(gvr, namespace, &first_opts).await?;
    let doc = response.json_doc()?;
    let mut rv = PageResourceVersion::default();
    rv.observe(list_resource_version(&doc));
    let next = list_continue_token(&doc);
    if is_table_doc(&doc) {
        if next.is_none() {
            let rows_empty = doc
                .get_field(doc.root(), "rows")
                .and_then(|id| doc.array(id))
                .is_none_or(<[_]>::is_empty);
            if rows_empty {
                if args.watch {
                    table_state.record_table_doc(&doc, false);
                } else if !args.ignore_not_found {
                    emit_no_resources_found(namespace);
                }
                return Ok((true, rv.into_option()));
            }
            let wide = matches!(output.format, OutputFormat::Wide);
            let table_opts = TableFormatOptions {
                wide,
                no_headers: output.no_headers,
                show_labels: output.show_labels,
                show_kind: output.show_kind,
                all_namespaces: show_namespace,
                kind_prefix: output.kind_prefix.as_deref(),
                label_columns: (!output.label_columns.is_empty()).then_some(&output.label_columns),
            };
            let mut scratch = TableScratch::new();
            let mut buffer = ScratchBuf::new();
            format_table_doc(&doc, table_opts, &mut scratch, &mut buffer)?;
            out.write_all(buffer.as_slice()).map_err(|error| {
                err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
            })?;
            if args.watch {
                table_state.record_table_doc(&doc, true);
            }
            return Ok((true, rv.into_option()));
        }
        *table = Some(Table::from_doc(&doc)?);
        fetch_table_pages_from(client, gvr, namespace, args, next, table, docs, &mut rv).await?;
        return Ok((false, rv.into_option()));
    }
    docs.extend(split_list_items(&doc)?);
    if next.is_some() {
        fetch_table_pages_from(client, gvr, namespace, args, next, table, docs, &mut rv).await?;
    }
    Ok((false, rv.into_option()))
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
) -> Result<(bool, Option<String>), CmdError> {
    let fallback_api_version = resource.api_version();
    let fallback = (
        Some(fallback_api_version.as_str()),
        Some(resource.kind.as_str()),
    );
    let first_opts = ListOptions {
        label_selector: args.selector.clone(),
        field_selector: args.field_selector.clone(),
        chunk_size: effective_chunk_size(args),
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let response = client.list(gvr, namespace, &first_opts).await?;
    let raw_doc = response.json_doc()?;
    let mut rv = PageResourceVersion::default();
    rv.observe(list_resource_version(&raw_doc));
    let next = list_continue_token(&raw_doc);
    let normalized = normalize_list_doc(&raw_doc, format, fallback.0, fallback.1)?;
    let doc = normalized.as_ref().unwrap_or(&raw_doc);
    // A typed server list carries its own kind and resourceVersion. Only
    // item-only expressions can bypass kubectl's generic List envelope.
    if next.is_none() && expr.starts_with("{.items[") && !expr[1..].contains('{') {
        let compiled = compile_jsonpath(expr)?;
        let mut scratch = QueryScratch::new();
        let mut buffer = ScratchBuf::new();
        compiled.eval_with_missing_keys(
            doc,
            &mut scratch,
            &mut buffer,
            args.output.allow_missing_template_keys,
        )?;
        out.write_all(buffer.as_slice()).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
        })?;
        return Ok((true, rv.into_option()));
    }
    docs.extend(split_list_items(doc)?);
    let mut continue_token = next;
    for _page in 1..10_000usize {
        let Some(token) = continue_token.take() else {
            return Ok((false, rv.into_option()));
        };
        let opts = ListOptions {
            label_selector: args.selector.clone(),
            field_selector: args.field_selector.clone(),
            chunk_size: effective_chunk_size(args),
            continue_token: Some(token),
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        let page = client.list(gvr, namespace, &opts).await?;
        let page_doc = page.json_doc()?;
        rv.observe(list_resource_version(&page_doc));
        let page_normalized = normalize_list_doc(&page_doc, format, fallback.0, fallback.1)?;
        let page_doc = page_normalized.as_ref().unwrap_or(&page_doc);
        docs.extend(split_list_items(page_doc)?);
        continue_token = list_continue_token(page_doc);
        if continue_token.is_none() {
            return Ok((false, rv.into_option()));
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
) -> Result<Option<String>, CmdError> {
    let mut rv = PageResourceVersion::default();
    fetch_table_pages_from(client, gvr, namespace, args, None, table, docs, &mut rv).await?;
    Ok(rv.into_option())
}

#[allow(clippy::too_many_arguments)]
async fn fetch_table_pages_from(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    initial_continue: Option<String>,
    table: &mut Option<Table>,
    docs: &mut Vec<DynDoc>,
    rv: &mut PageResourceVersion,
) -> Result<(), CmdError> {
    let mut continue_token = initial_continue;
    for _page in 0..10_000usize {
        let opts = ListOptions {
            label_selector: args.selector.clone(),
            field_selector: args.field_selector.clone(),
            chunk_size: effective_chunk_size(args),
            continue_token: continue_token.clone(),
            include_object: effective_sort_by(args).map(|_| "Object".to_owned()),
            as_table: true,
            ..ListOptions::default()
        };
        let response = client.list(gvr, namespace, &opts).await?;
        let doc = response.json_doc()?;
        rv.observe(list_resource_version(&doc));
        if is_table_doc(&doc) {
            let decoded = Table::from_doc(&doc)?;
            continue_token.clone_from(&decoded.continue_token);
            match table {
                Some(existing) => {
                    if existing.column_definitions.is_empty()
                        && !decoded.column_definitions.is_empty()
                    {
                        existing.column_definitions = decoded.column_definitions;
                    }
                    existing.continue_token = decoded.continue_token;
                    existing.rows.extend(decoded.rows);
                }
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
    doc.get_field(root, "metadata")
        .and_then(|metadata| doc.get_field(metadata, "continue"))
        .or_else(|| doc.get_field(root, "continue"))
        .and_then(|token| doc.as_str(token))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn metadata_str<'a>(doc: &'a DynDoc, node: NodeId, key: &str) -> Option<&'a str> {
    doc.get_field(node, "metadata")
        .and_then(|metadata| doc.get_field(metadata, key))
        .and_then(|value| doc.as_str(value))
        .filter(|value| !value.is_empty())
}

fn list_resource_version(doc: &DynDoc) -> Option<&str> {
    let root = doc.root();
    metadata_str(doc, root, "resourceVersion")
        .or_else(|| {
            doc.get_field(root, "resourceVersion")
                .and_then(|value| doc.as_str(value))
        })
        .filter(|value| !value.is_empty())
}

#[allow(clippy::print_stderr)]
fn report_watch_timeout(verbosity: u8) {
    if verbosity >= 5 {
        eprintln!("I0000 00:00:00.000000       1 watch.go:1] context deadline exceeded");
    }
}

#[allow(clippy::too_many_arguments)]
fn render_initial_watch_events(
    docs: &mut Vec<DynDoc>,
    table: Option<&Table>,
    name_resource: &str,
    show_namespace: bool,
    output: &OutputOptions,
    emitted_any: &mut bool,
    table_state: &mut TableStreamState,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if output.is_table() {
        if let Some(table) = table {
            let empty = DynDoc::new_null();
            return render_watch_event(
                WatchEventType::Added,
                &empty,
                Some(table),
                name_resource,
                show_namespace,
                output,
                emitted_any,
                table_state,
                out,
            );
        }
    }
    if docs.len() > 1 {
        if let Some(expr) = output.sort_by.as_deref() {
            sort_docs_in_place(docs, expr)?;
        }
    }
    for doc in docs.iter() {
        render_watch_event(
            WatchEventType::Added,
            doc,
            None,
            name_resource,
            show_namespace,
            output,
            emitted_any,
            table_state,
            out,
        )?;
    }
    Ok(())
}

fn build_watch_options(
    target: Option<&Target>,
    resource_version: Option<&str>,
    args: &GetArgs,
    output: &OutputOptions,
) -> WatchOptions {
    let request_table = output.is_table() && args.subresource.is_none() && args.server_print;
    let mut extra_query = Vec::new();
    if request_table && effective_sort_by(args).is_some() {
        extra_query.push(("includeObject".to_owned(), "Object".to_owned()));
    }
    WatchOptions {
        resource_version: resource_version
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        label_selector: args.selector.clone(),
        // WatchSingle uses a collection watch restricted to the requested name.
        field_selector: target.map_or_else(
            || args.field_selector.clone(),
            |target| {
                let mut selector = String::from("metadata.name=");
                for ch in target.name.chars() {
                    if matches!(ch, '\\' | ',' | '=') {
                        selector.push('\\');
                    }
                    selector.push(ch);
                }
                Some(selector)
            },
        ),
        allow_watch_bookmarks: true,
        as_table: request_table,
        extra_query,
        ..WatchOptions::default()
    }
}

#[allow(clippy::too_many_arguments)]
async fn watch_resource(
    client: &KubeClient,
    resource: &ApiResource,
    gvr: &Gvr,
    namespace: Option<&str>,
    target: Option<&Target>,
    resource_version: Option<&str>,
    mut pending_initial_added: Option<InitialWatchedObject>,
    args: &GetArgs,
    output: &mut OutputOptions,
    mut emitted_any: bool,
    mut table_state: TableStreamState,
    request_timeout_secs: Option<u64>,
    verbosity: u8,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    prepare_watch_output_format(&mut output.format)?;
    let output: &OutputOptions = output;
    let name_resource = qualified_singular_name(resource);
    let show_namespace = args.all_namespaces && resource.is_namespaced();
    let opts = build_watch_options(target, resource_version, args, output);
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
        let mut doc = event.json_doc()?;
        let event_is_table = is_table_doc(&doc);
        if event_is_table {
            table_state.observe_columns_if_empty(&doc);
        }
        if let Some(initial) = pending_initial_added.take() {
            if event.event_type == WatchEventType::Added
                && initial.matches_watch_event(&doc, event_is_table)
            {
                continue;
            }
        }
        if !args.keep_managed_fields() && omits_managed_fields_by_default(&output.format) {
            if let Some(stripped) = strip_managed_fields_doc(&doc)? {
                doc = stripped;
            }
        }
        if args.output_watch_events {
            render_watch_event(
                event.event_type,
                &doc,
                None,
                &name_resource,
                show_namespace,
                output,
                &mut emitted_any,
                &mut table_state,
                out,
            )?;
        } else if output.is_table() {
            render_watch_table_object(&doc, show_namespace, output, &mut table_state, out)?;
        } else if output.is_custom_columns() {
            render_watch_custom_columns_object(
                &doc,
                &name_resource,
                show_namespace,
                output,
                &mut emitted_any,
                out,
            )?;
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
