//! `kctl debug`: ephemeral container injection and privileged node debug pods.

use http::Method;
use kctl_client::{CreateOptions, Gvr, percent_encode_path_segment};
use kctl_cmd_core::{CmdError, CommandContext};
use kctl_wire::MIME_JSON;

use crate::util::{cmd_error, push_json_string, write_text};
use crate::ws_transport::{RawHttpRequest, collect_body_limited, send_raw_http};

const MAX_DEBUG_ERROR_BODY: usize = 64 * 1024;
const DEFAULT_DEBUG_IMAGE: &str = "busybox:latest";
const DEFAULT_DEBUG_CONTAINER: &str = "debugger";

/// Arguments for the `debug` command.
#[derive(Clone, Debug, Default)]
pub struct DebugArgs {
    /// Target pod (`pod/<name>` or bare pod) or node (`node/<name>`).
    pub target: String,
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
    let client = ctx.require_client()?;
    let target = args.target.trim();
    if target.is_empty() {
        return Err(cmd_error("debug target must not be empty"));
    }
    if let Some(node) = target.strip_prefix("node/") {
        let node = node.trim();
        if node.is_empty() {
            return Err(cmd_error("node debug target must include a node name"));
        }
        return debug_node(ctx, client, args, node, out).await;
    }
    let pod = target.strip_prefix("pod/").unwrap_or(target);
    if pod.is_empty() || pod.contains('/') {
        return Err(cmd_error(format!("invalid debug target `{target}`")));
    }
    debug_pod_ephemeral(ctx, client, args, pod, out).await
}

async fn debug_pod_ephemeral(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    args: &DebugArgs,
    pod: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let container_name = args
        .container
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(DEFAULT_DEBUG_CONTAINER);
    let image = args
        .image
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(DEFAULT_DEBUG_IMAGE);
    let patch = build_ephemeral_patch(args, container_name, image);
    let path = format!(
        "/api/v1/namespaces/{}/pods/{}/ephemeralcontainers",
        percent_encode_path_segment(&namespace),
        percent_encode_path_segment(pod)
    );
    let response = send_raw_http(
        client,
        RawHttpRequest {
            method: Method::PATCH,
            path_and_query: &path,
            headers: vec![
                (
                    "content-type".to_owned(),
                    "application/strategic-merge-patch+json".to_owned(),
                ),
                ("accept".to_owned(), MIME_JSON.to_owned()),
            ],
            body: Some(patch.into_bytes()),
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
    let line = format!(
        "Ephemeral container {container_name} added to pod/{pod} in namespace {namespace}\n"
    );
    write_text(out, &line)
}

fn build_ephemeral_patch(args: &DebugArgs, container_name: &str, image: &str) -> String {
    let mut body = String::from("{\"spec\":{\"ephemeralContainers\":[{");
    body.push_str("\"name\":");
    push_json_string(&mut body, container_name);
    body.push_str(",\"image\":");
    push_json_string(&mut body, image);
    if let Some(target) = args
        .target_container
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        body.push_str(",\"targetContainerName\":");
        push_json_string(&mut body, target);
    }
    if !args.command.is_empty() {
        push_string_array(&mut body, "command", &args.command);
    }
    if !args.env.is_empty() {
        body.push_str(",\"env\":[");
        for (index, item) in args.env.iter().enumerate() {
            if index > 0 {
                body.push(',');
            }
            let (key, value) = item.split_once('=').unwrap_or((item.as_str(), ""));
            body.push_str("{\"name\":");
            push_json_string(&mut body, key);
            body.push_str(",\"value\":");
            push_json_string(&mut body, value);
            body.push('}');
        }
        body.push(']');
    }
    body.push_str("}]}}");
    body
}

async fn debug_node(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    args: &DebugArgs,
    node: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let container_name = args
        .container
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(DEFAULT_DEBUG_CONTAINER);
    let image = args
        .image
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(DEFAULT_DEBUG_IMAGE);
    let pod_name = node_debug_pod_name(node);
    let manifest = build_node_debug_pod(args, &namespace, &pod_name, node, container_name, image);
    let options = CreateOptions {
        content_type: Some(MIME_JSON.to_owned()),
        accept: Some(MIME_JSON.to_owned()),
        ..CreateOptions::default()
    };
    let response = client
        .create(
            &Gvr::core("pods"),
            Some(namespace.as_str()),
            manifest.as_bytes(),
            &options,
        )
        .await?;
    let _status = response.status;
    let line = format!("Created debugging pod {namespace}/{pod_name} on node {node}\n");
    write_text(out, &line)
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

fn build_node_debug_pod(
    args: &DebugArgs,
    namespace: &str,
    pod_name: &str,
    node: &str,
    container_name: &str,
    image: &str,
) -> String {
    let mut body = String::from("{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":");
    push_json_string(&mut body, pod_name);
    body.push_str(",\"namespace\":");
    push_json_string(&mut body, namespace);
    body.push_str("},\"spec\":{\"nodeName\":");
    push_json_string(&mut body, node);
    body.push_str(
        ",\"restartPolicy\":\"Never\",\"hostNetwork\":true,\"hostPID\":true,\"hostIPC\":true,\"containers\":[{\"name\":",
    );
    push_json_string(&mut body, container_name);
    body.push_str(",\"image\":");
    push_json_string(&mut body, image);
    body.push_str(",\"stdin\":true,\"tty\":true,\"securityContext\":{\"privileged\":true}");
    if !args.command.is_empty() {
        push_string_array(&mut body, "command", &args.command);
    }
    if !args.env.is_empty() {
        body.push_str(",\"env\":[");
        for (index, item) in args.env.iter().enumerate() {
            if index > 0 {
                body.push(',');
            }
            let (key, value) = item.split_once('=').unwrap_or((item.as_str(), ""));
            body.push_str("{\"name\":");
            push_json_string(&mut body, key);
            body.push_str(",\"value\":");
            push_json_string(&mut body, value);
            body.push('}');
        }
        body.push(']');
    }
    body.push_str(
        ",\"volumeMounts\":[{\"name\":\"host-root\",\"mountPath\":\"/host\"}]}],\
         \"volumes\":[{\"name\":\"host-root\",\"hostPath\":{\"path\":\"/\"}}]}}",
    );
    body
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
