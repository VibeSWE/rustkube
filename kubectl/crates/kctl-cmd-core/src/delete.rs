//! `kctl delete` command for named resources, selectors, `--all`, and manifest sources.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use kctl_client::{DeleteOptions, GetOptions, KubeClient, ListOptions};
use kctl_discovery::ApiResource;
use kctl_dyndoc::DynDoc;
use kctl_wire::MIME_JSON;

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    DryRunMode, collect_all_source_docs_async, doc_kind, doc_name, doc_namespace, is_crd_resource,
    namespace_for, qualified_singular_name, require_doc_name, resolve_doc_resource_async,
    singular_name, write_status_line,
};
use crate::mutate::{LabelRequirement, labels_match_selector, parse_label_selector};
use crate::output::{OutputFormat, render_doc_output};
use crate::resource_args::{ResourceArgs, parse_resource_args, validate_name, validate_namespace};

/// Arguments for the `delete` command.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct DeleteArgs {
    /// Leading positional arguments: resource types (comma-separated) or `resource/name` pairs.
    ///
    /// `resources` followed by `names` is the command line's positional arguments, unmodified.
    pub resources: Vec<String>,
    /// Remaining positional arguments: object names for the requested resource(s).
    pub names: Vec<String>,
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Additional manifest source files passed via repeated `-f`.
    pub extra_filenames: Vec<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Kustomize directory to build and delete (`-k`).
    pub kustomize: Option<PathBuf>,
    /// Optional `--load-restrictor` value for `-k`.
    pub load_restrictor: Option<String>,
    /// Label selector expression; also filters the objects read from `filename` and `kustomize`.
    pub selector: Option<String>,
    /// Delete every resource matching the selector (or all objects of the type).
    pub all: bool,
    /// Ignore objects that are already absent.
    pub ignore_not_found: bool,
    /// Grace period in seconds.
    pub grace_period: Option<i64>,
    /// Force immediate deletion (grace period 0).
    pub force: bool,
    /// Cascade policy (`background`, `foreground`, or `orphan`).
    pub cascade: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// When `true`, delete across all namespaces.
    pub all_namespaces: bool,
    /// Optional Go-style delete timeout (`30s`, `1m`, `500ms`, `0s`).
    pub timeout: Option<String>,
    /// When `true` (upstream default), wait for deleted objects to be gone before returning.
    pub wait: bool,
    /// Output format override (`-o`/`--output`).
    pub output: Option<String>,
    /// Raw API path and query string (`--raw /api/v1/...`); bypasses resource rendering.
    pub raw: Option<String>,
    /// Delete immediately with a grace period of 1 second unless overridden (`--now`).
    pub now: bool,
    /// Prompt for confirmation before deleting resolved resources (`--interactive`).
    pub interactive: bool,
}

impl Default for DeleteArgs {
    fn default() -> Self {
        Self {
            resources: Vec::new(),
            names: Vec::new(),
            filename: None,
            extra_filenames: Vec::new(),
            filename_recursive: false,
            kustomize: None,
            load_restrictor: None,
            selector: None,
            all: false,
            ignore_not_found: false,
            grace_period: None,
            force: false,
            cascade: None,
            dry_run: DryRunMode::None,
            namespace: None,
            all_namespaces: false,
            timeout: None,
            wait: true,
            output: None,
            raw: None,
            now: false,
            interactive: false,
        }
    }
}

struct DeleteTarget {
    resource: ApiResource,
    namespace: Option<String>,
    name: String,
}

pub(crate) fn parse_cascade(value: Option<&str>) -> Result<Option<String>, CmdError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => match text.to_ascii_lowercase().as_str() {
            "background" => Ok(Some("Background".to_owned())),
            "foreground" => Ok(Some("Foreground".to_owned())),
            "orphan" => Ok(Some("Orphan".to_owned())),
            other => Err(err_cold(
                CmdErrorKind::Usage,
                format!(
                    "invalid cascade policy `{other}`; expected background, foreground, or orphan"
                ),
            )),
        },
    }
}

fn parse_delete_timeout(raw: &str) -> Result<Option<u32>, CmdError> {
    let duration = crate::wait::parse_duration(raw)?;
    if duration.is_zero() {
        return Ok(None);
    }
    let seconds = duration.as_secs().max(1);
    let timeout_seconds = u32::try_from(seconds).map_err(|_error| {
        err_cold(
            CmdErrorKind::Usage,
            format!("timeout `{raw}` is out of range"),
        )
    })?;
    Ok(Some(timeout_seconds))
}

/// Executes `delete` and writes one deletion status line per object to `out`.
///
/// # Errors
/// Returns a command error for argument, resolution, API, decode, or I/O failures.
pub async fn run_delete(
    ctx: &CommandContext,
    args: &DeleteArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if args.interactive {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        return run_delete_with_reader(ctx, args, out, &mut input).await;
    }
    let mut empty: &[u8] = &[];
    run_delete_with_reader(ctx, args, out, &mut empty).await
}

/// Executes `delete`, reading interactive confirmation from `input`.
///
/// # Errors
/// Returns a command error for argument, resolution, API, decode, or I/O failures.
#[allow(clippy::too_many_lines)]
pub async fn run_delete_with_reader(
    ctx: &CommandContext,
    args: &DeleteArgs,
    out: &mut impl std::io::Write,
    input: &mut impl BufRead,
) -> Result<(), CmdError> {
    if args.all && args.selector.is_some() {
        return Err(CmdError::usage(
            "cannot set --all and other filters at the same time",
        ));
    }
    if args.interactive && args.raw.is_some() {
        return Err(CmdError::usage("--interactive can not be used with --raw"));
    }
    let client = ctx.require_client()?;
    if let Some(raw) = args.raw.as_deref() {
        if !raw.starts_with('/') {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("--raw path must start with `/`: `{raw}`"),
            ));
        }
        let response = client.delete_raw(raw).await?;
        out.write_all(response.body()).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
        })?;
        return Ok(());
    }
    let output_format = match args.output.as_deref() {
        Some(raw) => Some(OutputFormat::parse(raw)?),
        None => None,
    };
    let delete_options = build_delete_options(args, output_format.as_ref())?;
    let (targets, mut source_errors) = collect_delete_targets(ctx, client, args).await?;
    // Whatever the source, one unusable target stops the command before the first delete.
    for target in &targets {
        match target.namespace.as_deref() {
            Some(namespace) => validate_namespace(namespace)?,
            None if target.resource.is_namespaced() => {
                return Err(CmdError::plain(
                    "an empty namespace may not be set when a resource name is provided",
                ));
            }
            None => {}
        }
        validate_name(&target.name)?;
    }
    if targets.is_empty()
        && source_errors.is_empty()
        && (args.interactive || args.selector.is_some())
    {
        return write_status_line(out, "No resources found");
    }
    if args.interactive && !targets.is_empty() && !confirm_delete(&targets, out, input)? {
        return write_status_line(out, "deletion is cancelled");
    }
    match execute_delete_targets(
        ctx,
        client,
        &targets,
        &delete_options,
        output_format.as_ref(),
        args,
        out,
    )
    .await
    {
        Ok(()) => {}
        Err(error) => {
            if source_errors.is_empty() {
                return Err(error);
            }
            source_errors.push(error);
        }
    }
    if let Some(error) = CmdError::aggregate(source_errors) {
        return Err(error);
    }
    Ok(())
}

fn build_delete_options(
    args: &DeleteArgs,
    output_format: Option<&OutputFormat>,
) -> Result<DeleteOptions, CmdError> {
    let propagation_policy = match parse_cascade(args.cascade.as_deref())? {
        Some(policy) => Some(policy),
        None => Some("Background".to_owned()),
    };
    let mut delete_options = DeleteOptions {
        dry_run: args.dry_run.api_value().map(str::to_owned),
        grace_period_seconds: args
            .grace_period
            .or_else(|| args.force.then_some(0))
            .or_else(|| args.now.then_some(1)),
        propagation_policy,
        accept: output_format.is_some().then(|| MIME_JSON.to_owned()),
        ..DeleteOptions::default()
    };
    if let Some(raw_timeout) = args.timeout.as_deref() {
        if let Some(timeout_seconds) = parse_delete_timeout(raw_timeout)? {
            delete_options
                .extra_query
                .push(("timeoutSeconds".to_owned(), timeout_seconds.to_string()));
        }
    }
    Ok(delete_options)
}

/// Resolves every argument to the objects to delete; nothing is deleted until all of them are valid.
async fn collect_delete_targets(
    ctx: &CommandContext,
    client: &KubeClient,
    args: &DeleteArgs,
) -> Result<(Vec<DeleteTarget>, Vec<CmdError>), CmdError> {
    let positionals: Vec<&str> = args
        .resources
        .iter()
        .chain(&args.names)
        .map(String::as_str)
        .collect();
    let parsed = parse_resource_args(&positionals)?;
    if args.filename.is_some() || !args.extra_filenames.is_empty() || args.kustomize.is_some() {
        if !positionals.is_empty() {
            return Err(CmdError::plain(match parsed {
                ResourceArgs::Pairs(_) => {
                    "resource/name arguments cannot be provided when a path is specified"
                }
                ResourceArgs::Types { .. } => {
                    "when paths, URLs, or stdin is provided as input, you may not specify \
                     resource arguments as well"
                }
            }));
        }
        return collect_manifest_targets(ctx, args).await;
    }
    // Like upstream, a blank selector is no selector: it must not select everything.
    let selector = args
        .selector
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let selecting = args.all || selector.is_some();
    let targets = match parsed {
        ResourceArgs::Pairs(_) if selecting => {
            return Err(CmdError::plain(
                "selectors and the all flag cannot be used when passing resource/name arguments",
            ));
        }
        ResourceArgs::Pairs(pairs) => collect_pair_targets(ctx, args, pairs).await?,
        ResourceArgs::Types { types, .. } if types.is_empty() => {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "you must specify the type of resource to delete",
            ));
        }
        ResourceArgs::Types { names, .. } if selecting && !names.is_empty() => {
            return Err(CmdError::plain(
                "name cannot be provided when a selector is specified",
            ));
        }
        ResourceArgs::Types { types, names } => {
            let resources = resolve_types(ctx, &types).await?;
            if selecting {
                collect_selected_targets(ctx, client, args, selector, &resources).await?
            } else if names.is_empty() {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "resource(s) were provided, but no name, --all, or -l selector was specified",
                ));
            } else {
                let [resource] = resources.as_slice() else {
                    return Err(CmdError::plain("you must specify only one resource"));
                };
                names
                    .into_iter()
                    .map(|name| named_target(ctx, args, resource, name))
                    .collect::<Result<_, _>>()?
            }
        }
    };
    Ok((targets, Vec::new()))
}

/// Resolves one type token exactly as written; the mapper alone would ignore padding.
async fn resolve_type(ctx: &CommandContext, token: &str) -> Result<ApiResource, CmdError> {
    if token.is_empty() || token.trim() != token {
        return Err(CmdError::plain(format!(
            "the server doesn't have a resource type {token:?}"
        )));
    }
    ctx.resolve_resource(token).await
}

/// Resolves type tokens, expanding categories such as `all`, to distinct resources.
async fn resolve_types(
    ctx: &CommandContext,
    tokens: &[String],
) -> Result<Vec<ApiResource>, CmdError> {
    let expand = |token: &String| -> Vec<ApiResource> {
        // The mapper ignores case in category names; upstream does not.
        ctx.mapper()
            .expand_category(token)
            .into_iter()
            .filter(|resource| resource.categories.contains(token))
            .cloned()
            .collect()
    };
    let mut out: Vec<ApiResource> = Vec::new();
    for token in tokens {
        let mut resolved = expand(token);
        if resolved.is_empty() {
            match resolve_type(ctx, token).await {
                Ok(resource) => resolved.push(resource),
                Err(error) => {
                    // The failed lookup may have refreshed discovery.
                    resolved = expand(token);
                    if resolved.is_empty() {
                        return Err(error);
                    }
                }
            }
        }
        for resource in resolved {
            if !out.iter().any(|seen| seen.gvr() == resource.gvr()) {
                out.push(resource);
            }
        }
    }
    Ok(out)
}

async fn collect_pair_targets(
    ctx: &CommandContext,
    args: &DeleteArgs,
    pairs: Vec<(String, String)>,
) -> Result<Vec<DeleteTarget>, CmdError> {
    let mut resolved: Vec<(String, ApiResource)> = Vec::new();
    let mut targets = Vec::with_capacity(pairs.len());
    for (token, name) in pairs {
        let known = resolved.iter().find(|(seen, _)| *seen == token);
        let resource = if let Some((_, resource)) = known {
            resource.clone()
        } else {
            let resource = resolve_type(ctx, &token).await?;
            resolved.push((token, resource.clone()));
            resource
        };
        targets.push(named_target(ctx, args, &resource, name)?);
    }
    Ok(targets)
}

fn named_target(
    ctx: &CommandContext,
    args: &DeleteArgs,
    resource: &ApiResource,
    name: String,
) -> Result<DeleteTarget, CmdError> {
    if resource.is_namespaced() && args.all_namespaces {
        return Err(CmdError::plain(
            "a resource cannot be retrieved by name across all namespaces",
        ));
    }
    Ok(DeleteTarget {
        resource: resource.clone(),
        namespace: request_namespace(ctx, args, resource),
        name,
    })
}

fn request_namespace(
    ctx: &CommandContext,
    args: &DeleteArgs,
    resource: &ApiResource,
) -> Option<String> {
    (resource.is_namespaced() && !args.all_namespaces)
        .then(|| ctx.effective_namespace(args.namespace.as_deref()))
}

/// Refuses a `metadata.namespace` that is not a string, such as an unquoted number.
///
/// Reading it as absent would delete the object of the same name in another namespace.
fn require_string_namespace(doc: &DynDoc) -> Result<(), CmdError> {
    let namespace = doc
        .get_field(doc.root(), "metadata")
        .and_then(|metadata| doc.get_field(metadata, "namespace"));
    match namespace {
        Some(value) if doc.as_str(value).is_none() && !doc.is_null(value) => Err(err_cold(
            CmdErrorKind::Decode,
            format!(
                "namespace of {} {:?} is not a string",
                doc_kind(doc).unwrap_or_default(),
                doc_name(doc).unwrap_or_default()
            ),
        )),
        _ => Ok(()),
    }
}

/// Refuses an object whose own namespace is not the one given with `-n`.
///
/// Like upstream, `-A` turns the namespace given with `-n` into an empty one, which matches no
/// namespaced object. Without `-n`, every object keeps its own namespace.
fn require_object_namespace(
    args: &DeleteArgs,
    resource: &ApiResource,
    doc: &DynDoc,
) -> Result<(), CmdError> {
    let Some(explicit) = args.namespace.as_deref().filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    let required = if args.all_namespaces { "" } else { explicit };
    match doc_namespace(doc) {
        Some(own) if resource.is_namespaced() && own != required => Err(CmdError::plain(format!(
            "the namespace from the provided object {own:?} does not match the namespace \
                 {required:?}. You must pass '--namespace={own}' to perform this operation."
        ))),
        _ => Ok(()),
    }
}

/// Parses the selector that filters manifest objects; a blank one filters nothing.
fn parse_manifest_selector(raw: Option<&str>) -> Result<Vec<LabelRequirement>, CmdError> {
    let raw = raw.unwrap_or_default();
    let requirements = parse_label_selector(raw)?;
    if requirements.iter().all(LabelRequirement::is_valid) {
        Ok(requirements)
    } else {
        Err(CmdError::plain(format!(
            "the provided selector {raw:?} is not valid"
        )))
    }
}

/// Reads an object's labels for matching a selector.
///
/// A label that is not a string is an error: skipping it would make `!=` and `!key` match, and
/// so delete, an object that upstream refuses to decode.
fn selector_labels(doc: &DynDoc) -> Result<BTreeMap<String, String>, CmdError> {
    let entries = doc
        .get_field(doc.root(), "metadata")
        .and_then(|metadata| doc.get_field(metadata, "labels"))
        .and_then(|labels| doc.object(labels))
        .unwrap_or_default();
    let mut labels = BTreeMap::new();
    for entry in entries {
        let key = doc.entry_key(entry);
        let value = match doc.as_str(entry.val) {
            Some(value) => value,
            None if doc.is_null(entry.val) => "",
            None => {
                return Err(err_cold(
                    CmdErrorKind::Decode,
                    format!(
                        "label {key:?} of {} {:?} is not a string",
                        doc_kind(doc).unwrap_or_default(),
                        doc_name(doc).unwrap_or_default()
                    ),
                ));
            }
        };
        labels.insert(key.to_owned(), value.to_owned());
    }
    Ok(labels)
}

async fn collect_manifest_targets(
    ctx: &CommandContext,
    args: &DeleteArgs,
) -> Result<(Vec<DeleteTarget>, Vec<CmdError>), CmdError> {
    let selector = parse_manifest_selector(args.selector.as_deref())?;
    let docs = match collect_all_source_docs_async(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        args.kustomize.as_deref(),
        args.load_restrictor.as_deref(),
    )
    .await
    {
        Ok(docs) => docs,
        Err(error) => return Ok((Vec::new(), vec![error])),
    };
    let mut targets = Vec::with_capacity(docs.len());
    let mut errors = Vec::new();
    for doc in docs {
        if doc_kind(&doc).map(str::trim).is_none_or(str::is_empty) {
            errors.push(err_cold(CmdErrorKind::Plain, "Object 'Kind' is missing"));
            continue;
        }
        require_string_namespace(&doc)?;
        let resource = match resolve_doc_resource_async(ctx, &doc).await {
            Ok(resource) => resource,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        if !selector.is_empty() {
            match selector_labels(&doc) {
                Ok(labels) if labels_match_selector(&labels, &selector) => {}
                Ok(_) => continue,
                Err(error) => {
                    errors.push(error);
                    continue;
                }
            }
        }
        let name = match require_doc_name(&doc) {
            Ok(name) => name,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        // One mismatch stops the command: the other objects are not deleted either.
        require_object_namespace(args, &resource, &doc)?;
        let namespace = if args.all_namespaces && resource.is_namespaced() {
            // `-A` leaves no default for an object that does not name its namespace.
            doc_namespace(&doc).map(str::to_owned)
        } else {
            namespace_for(
                &resource,
                args.namespace.as_deref(),
                false,
                ctx.default_namespace(),
                doc_namespace(&doc),
            )
        };
        targets.push(DeleteTarget {
            resource,
            namespace,
            name,
        });
    }
    Ok((targets, errors))
}

async fn collect_selected_targets(
    ctx: &CommandContext,
    client: &KubeClient,
    args: &DeleteArgs,
    selector: Option<&str>,
    resources: &[ApiResource],
) -> Result<Vec<DeleteTarget>, CmdError> {
    let list_options = ListOptions {
        label_selector: selector.map(str::to_owned),
        ..ListOptions::default()
    };
    for resource in resources {
        if let Some(namespace) = request_namespace(ctx, args, resource) {
            validate_namespace(&namespace)?;
        }
    }
    let mut targets = Vec::new();
    for resource in resources {
        let namespace = request_namespace(ctx, args, resource);
        let docs = client
            .list_all_pages(&resource.gvr(), namespace.as_deref(), &list_options)
            .await?;
        for doc in docs {
            let Some(name) = doc_name(&doc) else {
                continue;
            };
            require_object_namespace(args, resource, &doc)?;
            let item_ns = if resource.is_namespaced() {
                doc_namespace(&doc).or(namespace.as_deref())
            } else {
                None
            };
            targets.push(DeleteTarget {
                resource: resource.clone(),
                namespace: item_ns.map(str::to_owned),
                name: name.to_owned(),
            });
        }
    }
    Ok(targets)
}

fn confirm_delete(
    targets: &[DeleteTarget],
    out: &mut impl std::io::Write,
    input: &mut impl BufRead,
) -> Result<bool, CmdError> {
    let mut prompt = format!(
        "You are about to delete the following {} resource(s):\n",
        targets.len()
    );
    for target in targets {
        let prefix = qualified_singular_name(&target.resource);
        prompt.push_str(&prefix);
        prompt.push('/');
        prompt.push_str(&target.name);
        prompt.push('\n');
    }
    prompt.push_str("Do you want to continue? (y/N): ");
    out.write_all(prompt.as_bytes())
        .map_err(|error| err_cold(CmdErrorKind::Io, format!("failed to write output: {error}")))?;
    out.flush()
        .map_err(|error| err_cold(CmdErrorKind::Io, format!("failed to flush output: {error}")))?;
    let mut line = String::new();
    let read = input.read_line(&mut line).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read confirmation: {error}"),
        )
    })?;
    if read == 0 {
        return Ok(false);
    }
    let answer = line.split_whitespace().next().unwrap_or("");
    Ok(answer.eq_ignore_ascii_case("y"))
}

#[allow(clippy::too_many_arguments)]
async fn execute_delete_targets(
    ctx: &CommandContext,
    client: &KubeClient,
    targets: &[DeleteTarget],
    delete_options: &DeleteOptions,
    output_format: Option<&OutputFormat>,
    args: &DeleteArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let mut errors = Vec::new();
    let mut warned_cluster_scope = false;
    for target in targets {
        let result = delete_one(
            ctx,
            client,
            &target.resource,
            target.namespace.as_deref(),
            &target.name,
            delete_options,
            output_format,
            args,
            out,
            &mut warned_cluster_scope,
        )
        .await;
        if let Err(error) = result {
            errors.push(error);
        }
    }
    match CmdError::aggregate(errors) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[allow(clippy::too_many_arguments, clippy::print_stderr)]
async fn delete_one(
    ctx: &CommandContext,
    client: &KubeClient,
    resource: &ApiResource,
    namespace: Option<&str>,
    name: &str,
    delete_options: &DeleteOptions,
    output_format: Option<&OutputFormat>,
    args: &DeleteArgs,
    out: &mut impl std::io::Write,
    warned_cluster_scope: &mut bool,
) -> Result<(), CmdError> {
    if !resource.is_namespaced() && args.namespace.is_some() && !*warned_cluster_scope {
        *warned_cluster_scope = true;
        eprintln!(
            "Warning: deleting cluster-scoped resources, not scoped to the provided namespace"
        );
    }
    let suffix = args.dry_run.status_suffix();
    let mut rendered_doc: Option<DynDoc> = None;
    if args.dry_run != DryRunMode::Client {
        match client
            .delete(&resource.gvr(), namespace, name, delete_options)
            .await
        {
            Ok(response) => {
                if output_format.is_some() && !response.body().is_empty() {
                    rendered_doc = Some(response.json_doc()?);
                }
            }
            Err(error)
                if args.ignore_not_found
                    && error.kind() == kctl_client::ClientErrorKind::NotFound =>
            {
                return Ok(());
            }
            Err(error) => return Err(CmdError::from(error)),
        }
        if is_crd_resource(resource) {
            ctx.invalidate_discovery_cache();
        }
        if args.wait && args.dry_run == DryRunMode::None {
            let max_wait = match args.timeout.as_deref() {
                Some(raw) => {
                    let parsed = crate::wait::parse_duration(raw)?;
                    if parsed.is_zero() {
                        Duration::from_secs(60)
                    } else {
                        parsed
                    }
                }
                None => Duration::from_secs(60),
            };
            wait_until_deleted(client, resource, namespace, name, max_wait).await?;
        }
    } else if output_format.is_some() {
        let get_options = GetOptions {
            accept: Some(MIME_JSON.to_owned()),
            ..GetOptions::default()
        };
        match client
            .get(&resource.gvr(), namespace, name, &get_options)
            .await
        {
            Ok(response) => {
                rendered_doc = Some(response.json_doc()?);
            }
            Err(error)
                if args.ignore_not_found
                    && error.kind() == kctl_client::ClientErrorKind::NotFound =>
            {
                return Ok(());
            }
            Err(error) => return Err(CmdError::from(error)),
        }
    }
    if let Some(format) = output_format {
        if let Some(doc) = rendered_doc {
            render_doc_output(
                &doc,
                &qualified_singular_name(resource),
                format.clone(),
                out,
            )?;
        }
        return Ok(());
    }
    let line = format!(
        "{} \"{name}\" deleted{suffix}",
        qualified_singular_name(resource)
    );
    write_status_line(out, &line)
}

async fn wait_until_deleted(
    client: &KubeClient,
    resource: &ApiResource,
    namespace: Option<&str>,
    name: &str,
    timeout: Duration,
) -> Result<(), CmdError> {
    let deadline = Instant::now() + timeout;
    let gvr = resource.gvr();
    let opts = GetOptions {
        accept: Some(kctl_wire::MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    loop {
        match client.get(&gvr, namespace, name, &opts).await {
            Ok(_) => {}
            Err(error) if error.kind() == kctl_client::ClientErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => return Err(CmdError::from(error)),
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(err_cold(
                CmdErrorKind::Timeout,
                format!(
                    "timed out waiting for deletion of {}/{name}",
                    singular_name(resource)
                ),
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
    }
}
