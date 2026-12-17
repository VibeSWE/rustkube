//! `kctl get` command: resource listing, lookup, selectors, sorting, and watch streaming.

use kctl_client::{GetOptions, Gvr, KubeClient, ListOptions, WatchEventType, WatchOptions};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, ScratchBuf};
use kctl_query::{JsonPath, QueryScratch};
use kctl_table::{TableFormatOptions, TableScratch, format_table_doc};
use kctl_wire::{MIME_JSON, Table};

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{doc_name, singular_name, split_list_items, write_status_line};
use crate::output::{OutputFormat, OutputOptions, render_output_list};

/// Arguments for the `get` command.
#[derive(Clone, Debug, Default)]
pub struct GetArgs {
    /// Resource type tokens (may be comma-separated and may use `resource/name` syntax).
    pub resources: Vec<String>,
    /// Object names to fetch for the requested resource(s).
    pub names: Vec<String>,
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
    /// When `true`, stream watch events after the initial result.
    pub watch: bool,
    /// Output rendering options.
    pub output: OutputOptions,
}

struct ResourceRequest {
    resource: ApiResource,
    names: Vec<String>,
}

fn parse_requests(ctx: &CommandContext, args: &GetArgs) -> Result<Vec<ResourceRequest>, CmdError> {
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
            match ctx.mapper().resolve(resource_token) {
                Ok(resource) => {
                    let names = resolve_names(inline_name, &args.names);
                    requests.push(ResourceRequest {
                        resource: resource.clone(),
                        names,
                    });
                }
                Err(resolve_err) => {
                    let expanded = ctx.mapper().expand_category(resource_token);
                    if expanded.is_empty() {
                        return Err(CmdError::from(resolve_err));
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

/// Executes `get` against the connected API server and writes rendered output to `out`.
///
/// # Errors
/// Returns a command error for argument, resource-resolution, API, decode, rendering, or I/O
/// failures.
#[allow(clippy::too_many_lines)]
pub async fn run_get(
    ctx: &CommandContext,
    args: &GetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let requests = parse_requests(ctx, args)?;
    let mut output = args.output.clone();
    if args.sort_by.is_some() {
        output.sort_by = args.sort_by.clone();
    }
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
        let mut docs: Vec<DynDoc> = Vec::new();
        let mut table: Option<Table> = None;
        if request.names.is_empty() {
            if output.is_table() && output.sort_by.is_none() {
                let rendered = try_render_table_fast(
                    client,
                    &gvr,
                    namespace.as_deref(),
                    args,
                    &output,
                    &mut table,
                    &mut docs,
                    out,
                )
                .await?;
                if !rendered {
                    render_output_list(
                        &docs,
                        table.as_ref(),
                        &resource.resource,
                        args.all_namespaces,
                        true,
                        &output,
                        out,
                    )?;
                }
            } else if let OutputFormat::JsonPath(expr) = &output.format {
                if output.sort_by.is_none() {
                    let rendered = try_render_jsonpath_fast(
                        client,
                        &gvr,
                        namespace.as_deref(),
                        args,
                        expr,
                        &mut docs,
                        out,
                    )
                    .await?;
                    if !rendered {
                        render_output_list(
                            &docs,
                            table.as_ref(),
                            &resource.resource,
                            args.all_namespaces,
                            true,
                            &output,
                            out,
                        )?;
                    }
                } else {
                    let opts = ListOptions {
                        label_selector: args.selector.clone(),
                        field_selector: args.field_selector.clone(),
                        chunk_size: args.chunk_size,
                        ..ListOptions::default()
                    };
                    docs = client
                        .list_all_pages(&gvr, namespace.as_deref(), &opts)
                        .await?;
                    render_output_list(
                        &docs,
                        table.as_ref(),
                        &resource.resource,
                        args.all_namespaces,
                        true,
                        &output,
                        out,
                    )?;
                }
            } else if output.is_table() {
                fetch_table_list(
                    client,
                    &gvr,
                    namespace.as_deref(),
                    args,
                    &mut table,
                    &mut docs,
                )
                .await?;
                render_output_list(
                    &docs,
                    table.as_ref(),
                    &resource.resource,
                    args.all_namespaces,
                    true,
                    &output,
                    out,
                )?;
            } else {
                let opts = ListOptions {
                    label_selector: args.selector.clone(),
                    field_selector: args.field_selector.clone(),
                    chunk_size: args.chunk_size,
                    ..ListOptions::default()
                };
                docs = client
                    .list_all_pages(&gvr, namespace.as_deref(), &opts)
                    .await?;
                render_output_list(
                    &docs,
                    table.as_ref(),
                    &resource.resource,
                    args.all_namespaces,
                    true,
                    &output,
                    out,
                )?;
            }
        } else {
            for name in &request.names {
                let opts = GetOptions {
                    as_table: output.is_table(),
                    accept: if output.is_table() {
                        None
                    } else {
                        Some(MIME_JSON.to_owned())
                    },
                    ..GetOptions::default()
                };
                let response = client.get(&gvr, namespace.as_deref(), name, &opts).await?;
                let doc = response.json_doc()?;
                if output.is_table() && kctl_dyndoc_root_str(&doc, "kind") == Some("Table") {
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
                &resource.resource,
                args.all_namespaces,
                false,
                &output,
                out,
            )?;
        }
        if args.watch {
            watch_resource(
                client,
                resource,
                &gvr,
                namespace.as_deref(),
                args,
                &output,
                out,
            )
            .await?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn try_render_table_fast(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    output: &OutputOptions,
    table: &mut Option<Table>,
    docs: &mut Vec<DynDoc>,
    out: &mut impl std::io::Write,
) -> Result<bool, CmdError> {
    let first_opts = ListOptions {
        label_selector: args.selector.clone(),
        field_selector: args.field_selector.clone(),
        chunk_size: args.chunk_size,
        as_table: true,
        ..ListOptions::default()
    };
    let response = client.list(gvr, namespace, &first_opts).await?;
    let doc = response.json_doc()?;
    let next = list_continue_token(&doc);
    if kctl_dyndoc_root_str(&doc, "kind") == Some("Table") {
        if next.is_none() {
            let table_opts = TableFormatOptions {
                wide: matches!(output.format, OutputFormat::Wide),
                no_headers: output.no_headers,
                show_labels: output.show_labels,
                show_kind: output.show_kind,
                all_namespaces: args.all_namespaces,
                kind_prefix: None,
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
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    expr: &str,
    docs: &mut Vec<DynDoc>,
    out: &mut impl std::io::Write,
) -> Result<bool, CmdError> {
    let first_opts = ListOptions {
        label_selector: args.selector.clone(),
        field_selector: args.field_selector.clone(),
        chunk_size: args.chunk_size,
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let response = client.list(gvr, namespace, &first_opts).await?;
    let doc = response.json_doc()?;
    let next = list_continue_token(&doc);
    if next.is_none() {
        let compiled = JsonPath::compile(expr)?;
        let mut scratch = QueryScratch::new();
        let mut buffer = ScratchBuf::new();
        compiled.eval(&doc, &mut scratch, &mut buffer)?;
        out.write_all(buffer.as_slice()).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
        })?;
        return Ok(true);
    }
    docs.extend(split_list_items(&doc)?);
    let mut continue_token = next;
    for _page in 1..10_000usize {
        let Some(token) = continue_token.take() else {
            return Ok(false);
        };
        let opts = ListOptions {
            label_selector: args.selector.clone(),
            field_selector: args.field_selector.clone(),
            chunk_size: args.chunk_size,
            continue_token: Some(token),
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        let page = client.list(gvr, namespace, &opts).await?;
        let page_doc = page.json_doc()?;
        docs.extend(split_list_items(&page_doc)?);
        continue_token = list_continue_token(&page_doc);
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
            chunk_size: args.chunk_size,
            continue_token: continue_token.clone(),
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

#[allow(clippy::too_many_arguments)]
async fn watch_resource(
    client: &KubeClient,
    resource: &ApiResource,
    gvr: &Gvr,
    namespace: Option<&str>,
    args: &GetArgs,
    output: &OutputOptions,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let opts = WatchOptions {
        label_selector: args.selector.clone(),
        field_selector: args.field_selector.clone(),
        allow_watch_bookmarks: true,
        ..WatchOptions::default()
    };
    let mut stream = client.watch(gvr, namespace, &opts).await?;
    while let Some(event) = stream.next_event().await? {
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
                &resource.resource,
                args.all_namespaces,
                false,
                output,
                out,
            )?;
        }
    }
    Ok(())
}
