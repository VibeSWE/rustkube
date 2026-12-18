//! `kctl debug`: ephemeral container injection and privileged node debug pods.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use http::Method;
use kctl_client::{CreateOptions, DeleteOptions, Gvr, percent_encode_path_segment};
use kctl_cmd_core::{CmdError, CommandContext};
use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId, ParseLimits, parse_json};
use kctl_stream::ResizeEvent;
use kctl_wire::MIME_JSON;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::Receiver;

use crate::exec::{AttachArgs, run_attach_with_resize, wait_for_container_running};
use crate::util::{cmd_error, get_json, push_json_string, write_text};
use crate::ws_transport::{RawHttpRequest, collect_body_limited, send_raw_http};

const DEFAULT_DEBUG_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

const MAX_DEBUG_ERROR_BODY: usize = 64 * 1024;
const DEFAULT_DEBUG_IMAGE: &str = "busybox:latest";
const DEFAULT_DEBUG_CONTAINER: &str = "debugger";

/// Security profile applied to the generated debug container and debug pod.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum DebugProfile {
    /// Legacy behavior compatible with historical `kubectl debug`.
    Legacy,
    /// Minimal security context with host namespaces for node debugging.
    #[default]
    General,
    /// Pod Security Standards baseline compliant.
    Baseline,
    /// Elevated network debugging capabilities.
    Netadmin,
    /// Pod Security Standards restricted compliant.
    Restricted,
    /// Privileged administration debugging.
    Sysadmin,
}

impl DebugProfile {
    /// Parses a debug profile name.
    ///
    /// # Errors
    /// Returns a usage error when the profile name is not recognized.
    pub fn parse(raw: &str) -> Result<Self, CmdError> {
        match raw.trim() {
            "legacy" => Ok(Self::Legacy),
            "general" => Ok(Self::General),
            "baseline" => Ok(Self::Baseline),
            "netadmin" => Ok(Self::Netadmin),
            "restricted" => Ok(Self::Restricted),
            "sysadmin" => Ok(Self::Sysadmin),
            other => Err(cmd_error(format!(
                "invalid debug profile `{other}`; expected legacy, general, baseline, netadmin, restricted, or sysadmin"
            ))),
        }
    }

    /// Returns the canonical profile name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::General => "general",
            Self::Baseline => "baseline",
            Self::Netadmin => "netadmin",
            Self::Restricted => "restricted",
            Self::Sysadmin => "sysadmin",
        }
    }
}

/// Arguments for the `debug` command.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct DebugArgs {
    /// Target pod (`pod/<name>` or bare pod) or node (`node/<name>`).
    pub target: String,
    /// Path to a local JSON/YAML pod manifest (`-f`).
    pub filename: Option<PathBuf>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Debug container image (`--image`).
    pub image: Option<String>,
    /// Existing container whose namespaces are shared (`--target`).
    pub target_container: Option<String>,
    /// Name for the ephemeral/debug container (`--container`).
    pub container: Option<String>,
    /// Environment variables as `KEY=VALUE` (`--env`).
    pub env: Vec<String>,
    /// Override command for the debug container (`--command` / args).
    pub command: Vec<String>,
    /// Debug security profile (`--profile`).
    pub profile: Option<String>,
    /// Create a copy of the target pod with this name (`--copy-to`).
    pub copy_to: Option<String>,
    /// Schedule a copied pod on the original pod's node (`--same-node`).
    pub same_node: bool,
    /// Enable process namespace sharing on a copied pod (`--share-processes`).
    pub share_processes: bool,
    /// Container image overrides as `container=image` (`--set-image`).
    pub set_image: Vec<String>,
    /// Delete the original pod after creating a copy (`--replace`).
    pub replace: bool,
    /// Allocate a stdin stream on the debug container (`--stdin`).
    pub stdin: bool,
    /// Allocate a TTY on the debug container (`--tty`).
    pub tty: bool,
    /// Attach to the debug container interactively (`--attach`).
    pub attach: bool,
    /// Suppress informational output (`--quiet`).
    pub quiet: bool,
    /// Path to a JSON/YAML partial container spec to customize the profile (`--custom`).
    pub custom_profile: Option<PathBuf>,
    /// Preserve the source pod's labels on a copied pod (`--keep-labels`).
    pub keep_labels: bool,
    /// Preserve the source pod's annotations on a copied pod (`--keep-annotations`).
    pub keep_annotations: bool,
    /// Preserve the source containers' liveness probes on a copied pod (`--keep-liveness`).
    pub keep_liveness: bool,
    /// Preserve the source containers' readiness probes on a copied pod (`--keep-readiness`).
    pub keep_readiness: bool,
    /// Preserve the source containers' startup probes on a copied pod (`--keep-startup`).
    pub keep_startup: bool,
    /// Preserve the source pod's init containers on a copied pod (`--keep-init-containers`).
    pub keep_init_containers: bool,
}

impl Default for DebugArgs {
    fn default() -> Self {
        Self {
            target: String::new(),
            filename: None,
            namespace: None,
            image: None,
            target_container: None,
            container: None,
            env: Vec::new(),
            command: Vec::new(),
            profile: None,
            copy_to: None,
            same_node: false,
            share_processes: true,
            set_image: Vec::new(),
            replace: false,
            stdin: false,
            tty: false,
            attach: false,
            quiet: false,
            custom_profile: None,
            keep_labels: false,
            keep_annotations: false,
            keep_liveness: false,
            keep_readiness: false,
            keep_startup: false,
            keep_init_containers: true,
        }
    }
}

/// Target container produced by `kctl debug` for optional interactive attachment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DebugTarget {
    /// Namespace of the pod containing the debug container.
    pub namespace: String,
    /// Name of the pod containing the debug container.
    pub pod_name: String,
    /// Name of the debug container.
    pub container_name: String,
    /// Whether the target is an ephemeral container on an existing pod.
    pub is_ephemeral: bool,
}

#[derive(Clone, Copy)]
struct DebugProfileSpec<'a> {
    profile: DebugProfile,
    custom: Option<&'a DynDoc>,
}

/// Executes `kctl debug` for a pod ephemeral container or a node debug pod.
///
/// # Errors
/// Returns a command error for argument, API, or output I/O failures.
pub async fn run_debug(
    ctx: &CommandContext,
    args: &DebugArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let _target = create_debug_target(ctx, args, out).await?;
    Ok(())
}

/// Executes `kctl debug` and optionally attaches to the created debug container.
///
/// Returns the attached container exit code when `args.attach` is `true`, or
/// `0` when attachment is not requested.
///
/// # Errors
/// Returns a command error for argument, API, wait, attach, or output I/O failures.
pub async fn run_debug_with_attach<R, W, E, Out>(
    ctx: &CommandContext,
    args: &DebugArgs,
    stdin: R,
    stdout: W,
    stderr: E,
    out: &mut Out,
    resize: Option<Receiver<ResizeEvent>>,
) -> Result<u8, CmdError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
    Out: std::io::Write,
{
    let target = create_debug_target(ctx, args, out).await?;
    if !args.attach {
        return Ok(0);
    }
    wait_for_container_running(
        ctx,
        &target.namespace,
        &target.pod_name,
        Some(&target.container_name),
        target.is_ephemeral,
        DEFAULT_DEBUG_WAIT_TIMEOUT,
    )
    .await?;
    if args.tty && !args.quiet {
        write_text(
            out,
            "If you don't see a command prompt, try pressing enter.\n",
        )?;
        out.flush()
            .map_err(|error| cmd_error(format!("failed to flush output: {error}")))?;
    }
    let attach_args = AttachArgs {
        pod: target.pod_name,
        namespace: Some(target.namespace),
        container: Some(target.container_name),
        stdin: args.stdin,
        stdout: true,
        stderr: !args.tty,
        tty: args.tty,
        quiet: args.quiet,
        pod_running_timeout_secs: None,
    };
    run_attach_with_resize(ctx, &attach_args, stdin, stdout, stderr, resize).await
}

async fn create_debug_target(
    ctx: &CommandContext,
    args: &DebugArgs,
    out: &mut impl std::io::Write,
) -> Result<DebugTarget, CmdError> {
    let client = ctx.require_client()?;
    let profile = match args.profile.as_deref() {
        Some(raw) => DebugProfile::parse(raw)?,
        None => DebugProfile::default(),
    };
    let custom = match args.custom_profile.as_deref() {
        Some(path) => Some(load_custom_profile(path)?),
        None => None,
    };
    let spec = DebugProfileSpec {
        profile,
        custom: custom.as_ref(),
    };
    let copy_to_requested = args
        .copy_to
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    if !copy_to_requested {
        if args.replace {
            return Err(cmd_error("--replace may only be used with --copy-to."));
        }
        if !args.set_image.is_empty() {
            return Err(cmd_error("--set-image may only be used with --copy-to."));
        }
    }
    if let Some(path) = args.filename.as_deref() {
        if !copy_to_requested {
            return Err(cmd_error("debug with -f/--filename requires --copy-to."));
        }
        let docs = kctl_cmd_core::manifest::collect_source_docs(Some(path), false, None, None)?;
        let source = docs.into_iter().next().ok_or_else(|| {
            cmd_error(format!(
                "debug manifest {} did not contain a pod document",
                path.display()
            ))
        })?;
        let meta = source.get_field(source.root(), "metadata");
        let source_name = meta
            .and_then(|id| source.get_field(id, "name"))
            .and_then(|id| source.as_str(id))
            .map_or("", str::trim);
        let copy_to = args
            .copy_to
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or_default();
        let source_name = if source_name.is_empty() {
            copy_to
        } else {
            source_name
        };
        let namespace = if let Some(ns) = args.namespace.as_deref() {
            ctx.effective_namespace(Some(ns))
        } else {
            let manifest_ns = meta
                .and_then(|id| source.get_field(id, "namespace"))
                .and_then(|id| source.as_str(id))
                .map(str::trim)
                .filter(|value| !value.is_empty());
            match manifest_ns {
                Some(ns) => ns.to_owned(),
                None => ctx.effective_namespace(None),
            }
        };
        return debug_pod_copy_from_source(
            client,
            args,
            &namespace,
            source_name,
            &source,
            copy_to,
            &spec,
            out,
        )
        .await;
    }
    let target = args.target.trim();
    if target.is_empty() {
        return Err(cmd_error("debug target must not be empty"));
    }
    if let Some(node) = target.strip_prefix("node/") {
        let node = node.trim();
        if node.is_empty() {
            return Err(cmd_error("node debug target must include a node name"));
        }
        return debug_node(ctx, client, args, node, &spec, out).await;
    }
    let pod = target.strip_prefix("pod/").unwrap_or(target);
    if pod.is_empty() || pod.contains('/') {
        return Err(cmd_error(format!("invalid debug target `{target}`")));
    }
    debug_pod_ephemeral(ctx, client, args, pod, &spec, out).await
}

async fn debug_pod_ephemeral(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    args: &DebugArgs,
    pod: &str,
    spec: &DebugProfileSpec<'_>,
    out: &mut impl std::io::Write,
) -> Result<DebugTarget, CmdError> {
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let container_name = debug_container_name(args);
    let image = debug_image(args);
    if let Some(copy_to) = args
        .copy_to
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return debug_pod_copy(client, args, &namespace, pod, copy_to, spec, out).await;
    }
    let mut container = build_container_doc(args, container_name, image, false, true, spec)?;
    if let Some(target) = args
        .target_container
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let target_patch = string_field_doc("targetContainerName", target)?;
        container = merge_docs(&container, &target_patch)?;
    }
    let pod_path = format!(
        "/api/v1/namespaces/{}/pods/{}",
        percent_encode_path_segment(&namespace),
        percent_encode_path_segment(pod)
    );
    let source_pod = match client.raw_get(&pod_path, MIME_JSON, None).await {
        Ok(resp) => resp.json_doc().ok(),
        Err(error) => return Err(CmdError::from(error)),
    };
    let has_existing_ephemeral = source_pod.as_ref().is_some_and(|doc| {
        doc.get_field(doc.root(), "spec")
            .and_then(|spec| doc.get_field(spec, "ephemeralContainers"))
            .and_then(|list| doc.array(list))
            .is_some()
    });
    if let Some(source) = source_pod.as_ref() {
        warn_if_non_root_pod(source, spec.profile, Some(&container));
    }
    let patch = wrap_ephemeral_json_patch(&container, has_existing_ephemeral)?;
    let path = format!("{pod_path}/ephemeralcontainers");
    let response = send_raw_http(
        client,
        RawHttpRequest {
            method: Method::PATCH,
            path_and_query: &path,
            headers: vec![
                (
                    "content-type".to_owned(),
                    "application/json-patch+json".to_owned(),
                ),
                ("accept".to_owned(), MIME_JSON.to_owned()),
            ],
            body: Some(patch),
        },
    )
    .await?;
    let status = response.status();
    let body = collect_body_limited(response.into_body(), MAX_DEBUG_ERROR_BODY).await?;
    if !status.is_success() {
        let detail = kctl_wire::Status::from_json(&body)
            .ok()
            .map(|parsed| parsed.message)
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "ephemeral container patch failed with HTTP {}: {}",
                    status.as_u16(),
                    String::from_utf8_lossy(&body)
                )
            });
        return Err(cmd_error(detail));
    }
    if !args.quiet {
        let line = format!(
            "Ephemeral container {container_name} added to pod/{pod} in namespace {namespace}\n"
        );
        write_text(out, &line)?;
        let _flushed = out.flush();
    }
    Ok(DebugTarget {
        namespace,
        pod_name: pod.to_owned(),
        container_name: container_name.to_owned(),
        is_ephemeral: true,
    })
}

async fn debug_pod_copy(
    client: &kctl_client::KubeClient,
    args: &DebugArgs,
    namespace: &str,
    pod: &str,
    copy_to: &str,
    spec: &DebugProfileSpec<'_>,
    out: &mut impl std::io::Write,
) -> Result<DebugTarget, CmdError> {
    let source = get_json(client, &Gvr::core("pods"), namespace, pod).await?;
    debug_pod_copy_from_source(client, args, namespace, pod, &source, copy_to, spec, out).await
}

#[allow(clippy::too_many_arguments)]
async fn debug_pod_copy_from_source(
    client: &kctl_client::KubeClient,
    args: &DebugArgs,
    namespace: &str,
    pod: &str,
    source: &DynDoc,
    copy_to: &str,
    spec: &DebugProfileSpec<'_>,
    out: &mut impl std::io::Write,
) -> Result<DebugTarget, CmdError> {
    let set_images = parse_set_images(&args.set_image)?;
    let requested_image = args
        .image
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let container_name = debug_container_name(args);
    let image = debug_image(args);
    let built_container = build_container_doc(args, container_name, image, false, true, spec)?;
    let explicit_container = args
        .container
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .is_some();
    let container_patch = if explicit_container {
        let mut remove: Vec<&str> = Vec::new();
        let mut nulls: Vec<&str> = Vec::new();
        if requested_image.is_none() {
            remove.push("image");
        }
        if !args.command.is_empty() {
            nulls.push("args");
        }
        if remove.is_empty() && nulls.is_empty() {
            Some(copy_node_doc(&built_container, built_container.root()))
        } else {
            Some(patch_with_field_changes(&built_container, &remove, &nulls)?)
        }
    } else {
        None
    };
    let debug_container = if requested_image.is_none() && !set_images.is_empty() {
        None
    } else {
        Some(built_container)
    };
    warn_if_non_root_pod(source, spec.profile, debug_container.as_ref());
    let request = CopyPodRequest {
        copy_to,
        debug_container: debug_container.as_ref(),
        container_patch: container_patch.as_ref(),
        same_node: args.same_node,
        share_processes: args.share_processes,
        set_images: &set_images,
        profile: spec.profile,
        args,
    };
    let copied = build_copied_pod(source, &request)?;
    let body = kctl_cmd_core::manifest::doc_to_json_bytes(&copied)?;
    let options = CreateOptions {
        content_type: Some(MIME_JSON.to_owned()),
        accept: Some(MIME_JSON.to_owned()),
        ..CreateOptions::default()
    };
    let response = client
        .create(&Gvr::core("pods"), Some(namespace), &body, &options)
        .await?;
    let _status = response.status;
    if args.replace && !pod.is_empty() {
        let delete_options = DeleteOptions {
            grace_period_seconds: Some(0),
            ..DeleteOptions::default()
        };
        let _deleted = client
            .delete(&Gvr::core("pods"), Some(namespace), pod, &delete_options)
            .await?;
    }
    if !args.quiet {
        let line = format!("Created debugging pod {namespace}/{copy_to} from pod/{pod}\n");
        write_text(out, &line)?;
    }
    let target_container = if explicit_container || debug_container.is_some() {
        container_name.to_owned()
    } else {
        first_pod_container_name(&copied)
            .unwrap_or(container_name)
            .to_owned()
    };
    Ok(DebugTarget {
        namespace: namespace.to_owned(),
        pod_name: copy_to.to_owned(),
        container_name: target_container,
        is_ephemeral: false,
    })
}

fn first_pod_container_name(doc: &DynDoc) -> Option<&str> {
    let spec = doc.get_field(doc.root(), "spec")?;
    let containers = doc.get_field(spec, "containers")?;
    let &first = doc.array(containers)?.first()?;
    container_name(doc, first).filter(|value| !value.is_empty())
}

fn debug_container_name(args: &DebugArgs) -> &str {
    args.container
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_DEBUG_CONTAINER)
}

fn debug_image(args: &DebugArgs) -> &str {
    args.image
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_DEBUG_IMAGE)
}

fn load_custom_profile(path: &Path) -> Result<DynDoc, CmdError> {
    let raw = fs::read_to_string(path).map_err(|error| {
        cmd_error(format!(
            "failed to read custom profile {}: {error}",
            path.display()
        ))
    })?;
    if raw.trim().is_empty() {
        return Err(cmd_error(format!(
            "custom profile {} must not be empty",
            path.display()
        )));
    }
    let docs = kctl_cmd_core::manifest::parse_docs_text(&raw).map_err(|error| {
        cmd_error(format!(
            "invalid custom profile {}: {}",
            path.display(),
            error.detail()
        ))
    })?;
    let Some(doc) = docs.first() else {
        return Err(cmd_error(format!(
            "custom profile {} did not contain a document",
            path.display()
        )));
    };
    extract_container_patch(doc)
}

fn extract_container_patch(doc: &DynDoc) -> Result<DynDoc, CmdError> {
    let root = doc.root();
    if doc.object(root).is_none() {
        return Err(cmd_error("custom profile must be a JSON/YAML object"));
    }
    if let Some(container_id) = doc.get_field(root, "container") {
        if doc.object(container_id).is_some() {
            return Ok(copy_node_doc(doc, container_id));
        }
    }
    if let Some(spec_id) = doc.get_field(root, "spec") {
        if doc.object(spec_id).is_some() {
            if let Some(containers_id) = doc.get_field(spec_id, "containers") {
                if let Some(items) = doc.array(containers_id) {
                    if let Some(&first) = items.first() {
                        if doc.object(first).is_some() {
                            return Ok(copy_node_doc(doc, first));
                        }
                    }
                }
            }
            if let Some(security_id) = doc.get_field(spec_id, "securityContext") {
                let mut out = DynDoc::new_null();
                {
                    let mut builder = out.builder();
                    let security = builder.copy_subtree(doc, security_id);
                    let wrapped = builder.push_object(&[("securityContext", security)])?;
                    builder.set_root(wrapped);
                }
                return Ok(out);
            }
        }
    }
    Ok(copy_node_doc(doc, root))
}

fn debug_container_uses_stdin(args: &DebugArgs) -> bool {
    args.stdin || args.attach
}

fn debug_container_uses_tty(args: &DebugArgs) -> bool {
    args.tty
}

const NON_ROOT_WARNING: &str = "Warning: Non-root user is configured for the entire target Pod, and some capabilities granted by debug profile may not work. Please consider using \"--custom\" with a custom profile that specifies \"securityContext.runAsUser: 0\".";

#[allow(clippy::print_stderr)]
fn warn_if_non_root_pod(source: &DynDoc, profile: DebugProfile, debug_container: Option<&DynDoc>) {
    if should_warn_non_root(source, profile, debug_container) {
        eprintln!("{NON_ROOT_WARNING}");
    }
}

fn should_warn_non_root(
    source: &DynDoc,
    profile: DebugProfile,
    debug_container: Option<&DynDoc>,
) -> bool {
    if !matches!(
        profile,
        DebugProfile::General | DebugProfile::Netadmin | DebugProfile::Sysadmin
    ) {
        return false;
    }
    let Some(spec_id) = source.get_field(source.root(), "spec") else {
        return false;
    };
    let Some(security_id) = source.get_field(spec_id, "securityContext") else {
        return false;
    };
    let run_as_non_root = source
        .get_field(security_id, "runAsNonRoot")
        .and_then(|id| source.as_bool(id))
        .unwrap_or(false);
    let positive_run_as_user = source
        .get_field(security_id, "runAsUser")
        .and_then(|id| source.as_i64(id))
        .is_some_and(|uid| uid > 0);
    if !run_as_non_root && !positive_run_as_user {
        return false;
    }
    let debug_root = match debug_container {
        Some(container) => container
            .get_field(container.root(), "securityContext")
            .and_then(|security| container.get_field(security, "runAsUser"))
            .and_then(|id| container.as_i64(id)),
        None => None,
    };
    debug_root != Some(0)
}

fn push_security_context(body: &mut String, profile: DebugProfile, pod_target: bool) {
    match profile {
        DebugProfile::Legacy | DebugProfile::Baseline => {}
        DebugProfile::General => {
            if pod_target {
                body.push_str(",\"securityContext\":{\"capabilities\":{\"add\":[\"SYS_PTRACE\"]}}");
            }
        }
        DebugProfile::Netadmin => {
            body.push_str(
                ",\"securityContext\":{\"capabilities\":{\"add\":[\"NET_ADMIN\",\"NET_RAW\"]}}",
            );
        }
        DebugProfile::Restricted => {
            body.push_str(
                ",\"securityContext\":{\"allowPrivilegeEscalation\":false,\
                 \"capabilities\":{\"drop\":[\"ALL\"]},\"runAsNonRoot\":true,\
                 \"seccompProfile\":{\"type\":\"RuntimeDefault\"}}",
            );
        }
        DebugProfile::Sysadmin => {
            body.push_str(",\"securityContext\":{\"privileged\":true}");
        }
    }
}

fn build_container_doc(
    args: &DebugArgs,
    container_name: &str,
    image: &str,
    mount_host: bool,
    pod_target: bool,
    spec: &DebugProfileSpec<'_>,
) -> Result<DynDoc, CmdError> {
    let mut body = String::from("{");
    body.push_str("\"name\":");
    push_json_string(&mut body, container_name);
    body.push_str(",\"image\":");
    push_json_string(&mut body, image);
    if debug_container_uses_stdin(args) {
        body.push_str(",\"stdin\":true");
    }
    if debug_container_uses_tty(args) {
        body.push_str(",\"tty\":true");
    }
    if !args.command.is_empty() {
        push_string_array(&mut body, "command", &args.command);
    }
    push_env(&mut body, &args.env);
    push_security_context(&mut body, spec.profile, pod_target);
    if mount_host {
        body.push_str(",\"volumeMounts\":[{\"name\":\"host-root\",\"mountPath\":\"/host\"}]");
    }
    body.push('}');
    let mut container = parse_json(body.as_bytes(), ParseLimits::default())
        .map_err(|error| cmd_error(format!("failed to build debug container: {error}")))?;
    if let Some(custom) = spec.custom {
        container = merge_docs(&container, custom)?;
    }
    let name_patch = string_field_doc("name", container_name)?;
    merge_docs(&container, &name_patch)
}

fn wrap_ephemeral_json_patch(container: &DynDoc, append: bool) -> Result<Vec<u8>, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let op = builder.push_str("add");
        let container_id = builder.copy_subtree(container, container.root());
        let (path, value) = if append {
            (
                builder.push_str("/spec/ephemeralContainers/-"),
                container_id,
            )
        } else {
            (
                builder.push_str("/spec/ephemeralContainers"),
                builder.push_array(&[container_id]),
            )
        };
        let entry = builder.push_object(&[("op", op), ("path", path), ("value", value)])?;
        let root = builder.push_array(&[entry]);
        builder.set_root(root);
    }
    kctl_cmd_core::manifest::doc_to_json_bytes(&out)
}

async fn debug_node(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    args: &DebugArgs,
    node: &str,
    spec: &DebugProfileSpec<'_>,
    out: &mut impl std::io::Write,
) -> Result<DebugTarget, CmdError> {
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let container_name = debug_container_name(args);
    let image = debug_image(args);
    let pod_name = node_debug_pod_name(node);
    let container = build_container_doc(
        args,
        container_name,
        image,
        node_mounts_host_root(spec.profile),
        false,
        spec,
    )?;
    let manifest = build_node_debug_pod_doc(&namespace, &pod_name, node, &container, spec.profile)?;
    let body = kctl_cmd_core::manifest::doc_to_json_bytes(&manifest)?;
    let options = CreateOptions {
        content_type: Some(MIME_JSON.to_owned()),
        accept: Some(MIME_JSON.to_owned()),
        ..CreateOptions::default()
    };
    let response = client
        .create(
            &Gvr::core("pods"),
            Some(namespace.as_str()),
            &body,
            &options,
        )
        .await?;
    let _status = response.status;
    if !args.quiet {
        let line = format!("Created debugging pod {namespace}/{pod_name} on node {node}\n");
        write_text(out, &line)?;
    }
    Ok(DebugTarget {
        namespace,
        pod_name,
        container_name: container_name.to_owned(),
        is_ephemeral: false,
    })
}

fn node_debug_pod_name(node: &str) -> String {
    let mut cleaned = String::new();
    for ch in node.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            cleaned.push(ch.to_ascii_lowercase());
        } else if !cleaned.ends_with('-') {
            cleaned.push('-');
        }
    }
    let trimmed = cleaned.trim_matches('-');
    let base = if trimmed.is_empty() { "node" } else { trimmed };
    let suffix = "-debug";
    let max_base = 63usize.saturating_sub(suffix.len());
    let truncated = base.get(..max_base).unwrap_or(base);
    format!("{}{suffix}", truncated.trim_end_matches('-'))
}

fn node_uses_host_namespaces(profile: DebugProfile) -> bool {
    matches!(
        profile,
        DebugProfile::Legacy
            | DebugProfile::General
            | DebugProfile::Netadmin
            | DebugProfile::Sysadmin
    )
}

fn node_mounts_host_root(profile: DebugProfile) -> bool {
    matches!(
        profile,
        DebugProfile::Legacy | DebugProfile::General | DebugProfile::Sysadmin
    )
}

fn build_node_debug_pod_doc(
    namespace: &str,
    pod_name: &str,
    node: &str,
    container: &DynDoc,
    profile: DebugProfile,
) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let pod_name_id = builder.push_str(pod_name);
        let namespace_id = builder.push_str(namespace);
        let metadata =
            builder.push_object(&[("name", pod_name_id), ("namespace", namespace_id)])?;
        let container_id = builder.copy_subtree(container, container.root());
        let containers = builder.push_array(&[container_id]);
        let node_id = builder.push_str(node);
        let restart_id = builder.push_str("Never");
        let mut spec_entries: Vec<(&str, NodeId)> = Vec::new();
        spec_entries.push(("nodeName", node_id));
        spec_entries.push(("restartPolicy", restart_id));
        spec_entries.push(("containers", containers));
        if node_uses_host_namespaces(profile) {
            spec_entries.push(("hostNetwork", builder.push_bool(true)));
            spec_entries.push(("hostPID", builder.push_bool(true)));
            spec_entries.push(("hostIPC", builder.push_bool(true)));
        }
        if node_mounts_host_root(profile) {
            let host_path = builder.push_str("/");
            let host_path_obj = builder.push_object(&[("path", host_path)])?;
            let volume_name = builder.push_str("host-root");
            let volume =
                builder.push_object(&[("name", volume_name), ("hostPath", host_path_obj)])?;
            let volumes = builder.push_array(&[volume]);
            spec_entries.push(("volumes", volumes));
        }
        let spec = builder.push_object(&spec_entries)?;
        let api_version = builder.push_str("v1");
        let kind = builder.push_str("Pod");
        let root = builder.push_object(&[
            ("apiVersion", api_version),
            ("kind", kind),
            ("metadata", metadata),
            ("spec", spec),
        ])?;
        builder.set_root(root);
    }
    Ok(out)
}

struct CopyPodRequest<'a> {
    copy_to: &'a str,
    debug_container: Option<&'a DynDoc>,
    container_patch: Option<&'a DynDoc>,
    same_node: bool,
    share_processes: bool,
    set_images: &'a [(String, String)],
    profile: DebugProfile,
    args: &'a DebugArgs,
}

impl CopyPodRequest<'_> {
    fn strip_labels(&self) -> bool {
        self.profile == DebugProfile::Legacy || !self.args.keep_labels
    }

    fn strip_annotations(&self) -> bool {
        self.profile != DebugProfile::Legacy && !self.args.keep_annotations
    }

    fn strip_probe(&self, field: &str) -> bool {
        if self.profile == DebugProfile::Legacy {
            return false;
        }
        match field {
            "livenessProbe" => !self.args.keep_liveness,
            "readinessProbe" => !self.args.keep_readiness,
            "startupProbe" => !self.args.keep_startup,
            _ => false,
        }
    }
}

fn build_copied_pod(source: &DynDoc, request: &CopyPodRequest<'_>) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let root = source.root();
        let mut root_entries: Vec<(&str, NodeId)> = Vec::new();
        let mut saw_metadata = false;
        let mut saw_spec = false;
        if let Some(entries) = source.object(root) {
            for entry in entries {
                let key = source.entry_key(entry);
                match key {
                    "status" => {}
                    "metadata" => {
                        saw_metadata = true;
                        let meta = build_copy_metadata(&mut builder, source, entry.val, request)?;
                        root_entries.push((key, meta));
                    }
                    "spec" => {
                        saw_spec = true;
                        let spec = build_copy_spec(&mut builder, source, entry.val, request)?;
                        root_entries.push((key, spec));
                    }
                    _ => root_entries.push((key, builder.copy_subtree(source, entry.val))),
                }
            }
        }
        if !saw_metadata {
            let name_id = builder.push_str(request.copy_to);
            let metadata = builder.push_object(&[("name", name_id)])?;
            root_entries.push(("metadata", metadata));
        }
        if !saw_spec {
            if let Some(debug_container) = request.debug_container {
                let container_id = builder.copy_subtree(debug_container, debug_container.root());
                let containers = builder.push_array(&[container_id]);
                let spec = builder.push_object(&[("containers", containers)])?;
                root_entries.push(("spec", spec));
            }
        }
        let root_id = builder.push_object(&root_entries)?;
        builder.set_root(root_id);
    }
    Ok(out)
}

fn build_copy_metadata(
    builder: &mut DocBuilder<'_>,
    source: &DynDoc,
    meta_id: NodeId,
    request: &CopyPodRequest<'_>,
) -> Result<NodeId, CmdError> {
    let mut entries: Vec<(&str, NodeId)> = Vec::new();
    if let Some(meta_entries) = source.object(meta_id) {
        for entry in meta_entries {
            let key = source.entry_key(entry);
            if matches!(
                key,
                "uid"
                    | "resourceVersion"
                    | "creationTimestamp"
                    | "managedFields"
                    | "selfLink"
                    | "generation"
                    | "name"
                    | "ownerReferences"
            ) {
                continue;
            }
            if key == "labels" && request.strip_labels() {
                continue;
            }
            if key == "annotations" && request.strip_annotations() {
                continue;
            }
            entries.push((key, builder.copy_subtree(source, entry.val)));
        }
    }
    let name_id = builder.push_str(request.copy_to);
    entries.push(("name", name_id));
    builder.push_object(&entries).map_err(CmdError::from)
}

fn build_copy_spec(
    builder: &mut DocBuilder<'_>,
    source: &DynDoc,
    spec_id: NodeId,
    request: &CopyPodRequest<'_>,
) -> Result<NodeId, CmdError> {
    let mut entries: Vec<(&str, NodeId)> = Vec::new();
    let mut saw_containers = false;
    let mut saw_share_processes = false;
    if let Some(spec_entries) = source.object(spec_id) {
        for entry in spec_entries {
            let key = source.entry_key(entry);
            match key {
                "nodeName" if !request.same_node => {}
                "ephemeralContainers" => {}
                "initContainers" => {
                    if request.profile != DebugProfile::Legacy && !request.args.keep_init_containers
                    {
                        continue;
                    }
                    entries.push((key, builder.copy_subtree(source, entry.val)));
                }
                "shareProcessNamespace" => {
                    saw_share_processes = true;
                    let value = if request.share_processes {
                        builder.push_bool(true)
                    } else {
                        builder.copy_subtree(source, entry.val)
                    };
                    entries.push((key, value));
                }
                "containers" => {
                    saw_containers = true;
                    let mut items: Vec<NodeId> = Vec::new();
                    let mut replaced_in_place = false;
                    let requested_existing = request
                        .args
                        .container
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty());
                    if let Some(existing) = source.array(entry.val) {
                        for &item in existing {
                            let name = container_name(source, item);
                            let image_override =
                                name.and_then(|name| image_override_for(name, request.set_images));
                            let matches_existing = !replaced_in_place
                                && requested_existing.is_some()
                                && requested_existing == name
                                && request.container_patch.is_some();
                            if matches_existing {
                                let copied =
                                    copied_container_doc(source, item, image_override, request)?;
                                let patched = if let Some(patch) = request.container_patch {
                                    merge_docs(&copied, patch)?
                                } else {
                                    copied
                                };
                                items.push(builder.copy_subtree(&patched, patched.root()));
                                replaced_in_place = true;
                            } else {
                                let copied = copy_container_for_copy(
                                    builder,
                                    source,
                                    item,
                                    image_override,
                                    request,
                                )?;
                                items.push(copied);
                            }
                        }
                    }
                    if !replaced_in_place {
                        if let Some(debug_container) = request.debug_container {
                            items.push(
                                builder.copy_subtree(debug_container, debug_container.root()),
                            );
                        }
                    }
                    let containers = builder.push_array(&items);
                    entries.push((key, containers));
                }
                _ => entries.push((key, builder.copy_subtree(source, entry.val))),
            }
        }
    }
    if !saw_containers {
        if let Some(debug_container) = request.debug_container {
            let container_id = builder.copy_subtree(debug_container, debug_container.root());
            let containers = builder.push_array(&[container_id]);
            entries.push(("containers", containers));
        }
    }
    if request.share_processes && !saw_share_processes {
        entries.push(("shareProcessNamespace", builder.push_bool(true)));
    }
    builder.push_object(&entries).map_err(CmdError::from)
}

fn parse_set_images(entries: &[String]) -> Result<Vec<(String, String)>, CmdError> {
    let mut parsed = Vec::with_capacity(entries.len());
    for raw in entries {
        let entry = raw.trim();
        let Some((name, image)) = entry.split_once('=') else {
            return Err(cmd_error(format!(
                "invalid --set-image entry `{entry}`; expected container=image"
            )));
        };
        let name = name.trim();
        let image = image.trim();
        if name.is_empty() || image.is_empty() {
            return Err(cmd_error(format!(
                "invalid --set-image entry `{entry}`; expected container=image"
            )));
        }
        parsed.push((name.to_owned(), image.to_owned()));
    }
    Ok(parsed)
}

fn image_override_for<'a>(name: &str, set_images: &'a [(String, String)]) -> Option<&'a str> {
    let mut wildcard = None;
    let mut exact = None;
    for (pattern, image) in set_images {
        if pattern == name {
            exact = Some(image.as_str());
        } else if pattern == "*" {
            wildcard = Some(image.as_str());
        }
    }
    exact.or(wildcard)
}

fn container_name(source: &DynDoc, container_id: NodeId) -> Option<&str> {
    source
        .get_field(container_id, "name")
        .and_then(|id| source.as_str(id))
}

fn copy_container_for_copy(
    builder: &mut DocBuilder<'_>,
    source: &DynDoc,
    container_id: NodeId,
    image_override: Option<&str>,
    request: &CopyPodRequest<'_>,
) -> Result<NodeId, CmdError> {
    let Some(entries) = source.object(container_id) else {
        return Ok(builder.copy_subtree(source, container_id));
    };
    let mut out_entries: Vec<(&str, NodeId)> = Vec::new();
    let mut saw_image = false;
    for entry in entries {
        let key = source.entry_key(entry);
        match (key, image_override) {
            ("image", Some(image)) => {
                saw_image = true;
                out_entries.push((key, builder.push_str(image)));
            }
            _ if request.strip_probe(key) => {}
            _ => out_entries.push((key, builder.copy_subtree(source, entry.val))),
        }
    }
    if !saw_image {
        if let Some(image) = image_override {
            out_entries.push(("image", builder.push_str(image)));
        }
    }
    builder.push_object(&out_entries).map_err(CmdError::from)
}

fn copied_container_doc(
    source: &DynDoc,
    container_id: NodeId,
    image_override: Option<&str>,
    request: &CopyPodRequest<'_>,
) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let copied =
            copy_container_for_copy(&mut builder, source, container_id, image_override, request)?;
        builder.set_root(copied);
    }
    Ok(out)
}

fn patch_with_field_changes(
    doc: &DynDoc,
    remove: &[&str],
    nulls: &[&str],
) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let mut entries: Vec<(&str, NodeId)> = Vec::new();
        if let Some(obj) = doc.object(doc.root()) {
            for entry in obj {
                let key = doc.entry_key(entry);
                if remove.contains(&key) || nulls.contains(&key) {
                    continue;
                }
                entries.push((key, builder.copy_subtree(doc, entry.val)));
            }
        }
        for &field in nulls {
            let null_id = builder.push_null();
            entries.push((field, null_id));
        }
        let root = builder.push_object(&entries)?;
        builder.set_root(root);
    }
    Ok(out)
}

fn copy_node_doc(src: &DynDoc, id: NodeId) -> DynDoc {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let copied = builder.copy_subtree(src, id);
        builder.set_root(copied);
    }
    out
}

fn string_field_doc(key: &str, value: &str) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let value_id = builder.push_str(value);
        let root = builder.push_object(&[(key, value_id)])?;
        builder.set_root(root);
    }
    Ok(out)
}

fn merge_docs(base: &DynDoc, patch: &DynDoc) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let root = merge_nodes(&mut builder, base, base.root(), patch, patch.root())?;
        builder.set_root(root);
    }
    Ok(out)
}

fn merge_nodes<'a>(
    builder: &mut DocBuilder<'_>,
    base: &'a DynDoc,
    base_id: NodeId,
    patch: &'a DynDoc,
    patch_id: NodeId,
) -> Result<NodeId, CmdError> {
    let both_objects = base.object(base_id).is_some() && patch.object(patch_id).is_some();
    if !both_objects {
        return Ok(match patch.node(patch_id).copied() {
            Some(DynNode::Null) => builder.push_null(),
            _ => builder.copy_subtree(patch, patch_id),
        });
    }
    let mut keys: Vec<&'a str> = Vec::new();
    if let Some(entries) = base.object(base_id) {
        for entry in entries {
            keys.push(base.entry_key(entry));
        }
    }
    if let Some(entries) = patch.object(patch_id) {
        for entry in entries {
            let key = patch.entry_key(entry);
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    keys.sort_unstable();
    let mut merged: Vec<(&'a str, NodeId)> = Vec::new();
    for key in keys {
        let base_val = base.get_field(base_id, key);
        let patch_val = patch.get_field(patch_id, key);
        match (base_val, patch_val) {
            (Some(base_node), Some(patch_node)) => {
                if matches!(patch.node(patch_node), Some(DynNode::Null)) {
                    continue;
                }
                let value = merge_nodes(builder, base, base_node, patch, patch_node)?;
                merged.push((key, value));
            }
            (None, Some(patch_node)) => {
                if matches!(patch.node(patch_node), Some(DynNode::Null)) {
                    continue;
                }
                let value = builder.copy_subtree(patch, patch_node);
                merged.push((key, value));
            }
            (Some(base_node), None) => {
                let value = builder.copy_subtree(base, base_node);
                merged.push((key, value));
            }
            (None, None) => {}
        }
    }
    builder.push_object(&merged).map_err(CmdError::from)
}

fn push_env(body: &mut String, env: &[String]) {
    if env.is_empty() {
        return;
    }
    body.push_str(",\"env\":[");
    for (index, item) in env.iter().enumerate() {
        if index > 0 {
            body.push(',');
        }
        let (key, value) = item.split_once('=').unwrap_or((item.as_str(), ""));
        body.push_str("{\"name\":");
        push_json_string(body, key);
        body.push_str(",\"value\":");
        push_json_string(body, value);
        body.push('}');
    }
    body.push(']');
}

fn push_string_array(out: &mut String, field: &str, values: &[String]) {
    out.push(',');
    push_json_string(out, field);
    out.push_str(":[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_json_string(out, value);
    }
    out.push(']');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_doc(raw: &str) -> DynDoc {
        parse_json(raw.as_bytes(), ParseLimits::default()).expect("valid json")
    }

    #[test]
    fn non_root_warning_triggers_for_capability_profiles() {
        let non_root = json_doc(r#"{"spec":{"securityContext":{"runAsNonRoot":true}}}"#);
        let uid_pod = json_doc(r#"{"spec":{"securityContext":{"runAsUser":1000}}}"#);
        let general = json_doc(r#"{"securityContext":{"capabilities":{"add":["SYS_PTRACE"]}}}"#);
        for profile in [
            DebugProfile::General,
            DebugProfile::Netadmin,
            DebugProfile::Sysadmin,
        ] {
            assert!(
                should_warn_non_root(&non_root, profile, Some(&general)),
                "{profile:?} should warn for runAsNonRoot"
            );
            assert!(
                should_warn_non_root(&uid_pod, profile, Some(&general)),
                "{profile:?} should warn for positive runAsUser"
            );
        }
    }

    #[test]
    fn non_root_warning_suppressed_by_profile_root_user_and_absent_config() {
        let non_root = json_doc(r#"{"spec":{"securityContext":{"runAsNonRoot":true}}}"#);
        let general = json_doc(r#"{"securityContext":{"capabilities":{"add":["SYS_PTRACE"]}}}"#);
        for profile in [
            DebugProfile::Legacy,
            DebugProfile::Baseline,
            DebugProfile::Restricted,
        ] {
            assert!(
                !should_warn_non_root(&non_root, profile, Some(&general)),
                "{profile:?} must not warn"
            );
        }
        let root_user = json_doc(r#"{"spec":{"securityContext":{"runAsUser":0}}}"#);
        assert!(!should_warn_non_root(
            &root_user,
            DebugProfile::General,
            Some(&general)
        ));
        let no_security = json_doc(r#"{"spec":{"containers":[]}}"#);
        assert!(!should_warn_non_root(
            &no_security,
            DebugProfile::General,
            Some(&general)
        ));
        let non_root_container = json_doc(r#"{"securityContext":{"runAsUser":1000}}"#);
        assert!(should_warn_non_root(
            &non_root,
            DebugProfile::General,
            Some(&non_root_container)
        ));
        let root_container = json_doc(r#"{"securityContext":{"runAsUser":0}}"#);
        assert!(!should_warn_non_root(
            &non_root,
            DebugProfile::General,
            Some(&root_container)
        ));
    }
}
