//! `kctl logs` command: pod, workload, multi-pod selector, and follow streaming.

use http::Method;
use kctl_client::{KubeClient, encode_query, join_path_query, percent_encode_path_segment};
use kctl_cmd_core::{CmdError, CommandContext};
use kctl_dyndoc::DynDoc;

use crate::util::{cmd_error, get_json, parse_since_seconds, path_node, resolve_pods, write_bytes};
use crate::ws_transport::{RawHttpRequest, collect_body_limited, send_raw_http};

const MAX_LOG_ERROR_BODY: usize = 64 * 1024;

/// Arguments for the `logs` command.
#[derive(Clone, Debug, Default)]
pub struct LogsArgs {
    /// Pod name or workload target (`deploy/<name>`, `sts/<name>`, `ds/<name>`, `job/<name>`, `svc/<name>`).
    pub target: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Container name (`-c` / `--container`).
    pub container: Option<String>,
    /// Stream logs from all containers in each pod (`--all-containers`).
    pub all_containers: bool,
    /// Follow log output (`-f` / `--follow`).
    pub follow: bool,
    /// Return logs from the previous terminated container (`-p` / `--previous`).
    pub previous: bool,
    /// Maximum number of trailing lines (`--tail`).
    pub tail: Option<i64>,
    /// Relative lookback duration such as `5s`, `2m`, or `1h` (`--since`).
    pub since: Option<String>,
    /// Absolute RFC 3339 start timestamp (`--since-time`).
    pub since_time: Option<String>,
    /// Include timestamps on each line (`--timestamps`).
    pub timestamps: bool,
    /// Prefix each line with `[pod/<pod>/<container>] ` (`--prefix`).
    pub prefix: bool,
    /// Label selector for multi-pod log aggregation (`-l` / `--selector`).
    pub selector: Option<String>,
    /// Maximum bytes returned per log stream (`--limit-bytes`).
    pub limit_bytes: Option<u64>,
}

/// Executes `kctl logs` and writes log output to `out`.
///
/// # Errors
/// Returns a command error for argument, resource-resolution, API, stream, or
/// output I/O failures.
pub async fn run_logs(
    ctx: &CommandContext,
    args: &LogsArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let pods = resolve_pods(
        ctx,
        client,
        &namespace,
        &args.target,
        args.selector.as_deref(),
    )
    .await?;
    if pods.is_empty() {
        return Err(cmd_error(format!(
            "no pods matched in namespace `{namespace}`"
        )));
    }
    let mut since_seconds = None;
    if let Some(since) = args.since.as_deref().filter(|value| !value.is_empty()) {
        since_seconds = Some(parse_since_seconds(since)?);
    }
    for pod in &pods {
        let containers = resolve_containers(client, &namespace, pod, args).await?;
        for container in &containers {
            fetch_log_stream(client, &namespace, pod, container, args, since_seconds, out).await?;
        }
    }
    Ok(())
}

async fn resolve_containers(
    client: &KubeClient,
    namespace: &str,
    pod: &str,
    args: &LogsArgs,
) -> Result<Vec<String>, CmdError> {
    if args.all_containers {
        let names = pod_container_names(client, namespace, pod).await?;
        if names.is_empty() {
            return Err(cmd_error(format!(
                "pod `{pod}` in namespace `{namespace}` has no containers"
            )));
        }
        return Ok(names);
    }
    if let Some(container) = args.container.as_deref().filter(|value| !value.is_empty()) {
        return Ok(vec![container.to_owned()]);
    }
    if args.prefix {
        if let Ok(names) = pod_container_names(client, namespace, pod).await {
            if names.len() == 1 {
                return Ok(names);
            }
            if names.len() > 1 {
                return Err(cmd_error(format!(
                    "pod `{pod}` has multiple containers; specify one with -c/--container or --all-containers"
                )));
            }
        }
    }
    Ok(vec![String::new()])
}

async fn pod_container_names(
    client: &KubeClient,
    namespace: &str,
    pod: &str,
) -> Result<Vec<String>, CmdError> {
    let doc = get_json(client, &kctl_client::Gvr::core("pods"), namespace, pod).await?;
    let mut names = Vec::new();
    collect_container_names(&doc, &mut names);
    Ok(names)
}

fn collect_container_names(doc: &DynDoc, names: &mut Vec<String>) {
    for section in ["containers", "initContainers", "ephemeralContainers"] {
        let Some(node) = path_node(doc, &["spec", section]) else {
            continue;
        };
        let Some(items) = doc.array(node) else {
            continue;
        };
        for &item in items {
            if let Some(name) = doc
                .get_field(item, "name")
                .and_then(|value| doc.as_str(value))
            {
                if !names.iter().any(|existing| existing == name) {
                    names.push(name.to_owned());
                }
            }
        }
    }
}

async fn fetch_log_stream(
    client: &KubeClient,
    namespace: &str,
    pod: &str,
    container: &str,
    args: &LogsArgs,
    since_seconds: Option<u64>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let path = format!(
        "/api/v1/namespaces/{}/pods/{}/log",
        percent_encode_path_segment(namespace),
        percent_encode_path_segment(pod)
    );
    let mut pairs: Vec<(&str, String)> = Vec::new();
    if !container.is_empty() {
        pairs.push(("container", container.to_owned()));
    }
    if args.follow {
        pairs.push(("follow", "true".to_owned()));
    }
    if args.previous {
        pairs.push(("previous", "true".to_owned()));
    }
    if let Some(tail) = args.tail.filter(|value| *value >= 0) {
        pairs.push(("tailLines", tail.to_string()));
    }
    if let Some(seconds) = since_seconds {
        pairs.push(("sinceSeconds", seconds.to_string()));
    }
    if let Some(since_time) = args.since_time.as_deref().filter(|value| !value.is_empty()) {
        pairs.push(("sinceTime", since_time.to_owned()));
    }
    if args.timestamps {
        pairs.push(("timestamps", "true".to_owned()));
    }
    if let Some(limit) = args.limit_bytes {
        pairs.push(("limitBytes", limit.to_string()));
    }
    let query = encode_query(&pairs);
    let path_and_query = join_path_query(&path, &query);
    let prefix = if args.prefix {
        Some(prefix_for(pod, container))
    } else {
        None
    };
    let mut at_line_start = true;
    if args.follow {
        let response = send_raw_http(
            client,
            RawHttpRequest {
                method: Method::GET,
                path_and_query: &path_and_query,
                headers: vec![("accept".to_owned(), "text/plain".to_owned())],
                body: None,
            },
        )
        .await?;
        stream_log_response(response, prefix.as_deref(), &mut at_line_start, out).await
    } else {
        let response = client.raw_get(&path_and_query, "text/plain", None).await?;
        write_log_bytes(response.body(), prefix.as_deref(), &mut at_line_start, out)
    }
}

fn prefix_for(pod: &str, container: &str) -> String {
    if container.is_empty() {
        format!("[pod/{pod}] ")
    } else {
        format!("[pod/{pod}/{container}] ")
    }
}

async fn stream_log_response(
    response: http::Response<hyper::body::Incoming>,
    prefix: Option<&str>,
    at_line_start: &mut bool,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    use http_body_util::BodyExt as _;
    let status = response.status();
    if !status.is_success() {
        let body = collect_body_limited(response.into_body(), MAX_LOG_ERROR_BODY).await?;
        let detail = kctl_wire::Status::from_json(&body)
            .ok()
            .map(|parsed| parsed.message)
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "log request failed with HTTP {}: {}",
                    status.as_u16(),
                    String::from_utf8_lossy(&body)
                )
            });
        return Err(cmd_error(detail));
    }
    let mut body = response.into_body();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| cmd_error(format!("log stream read failed: {error}")))?;
        if let Ok(data) = frame.into_data() {
            write_log_bytes(&data, prefix, at_line_start, out)?;
        }
    }
    Ok(())
}

fn write_log_bytes(
    bytes: &[u8],
    prefix: Option<&str>,
    at_line_start: &mut bool,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(prefix) = prefix else {
        return write_bytes(out, bytes);
    };
    for segment in bytes.split_inclusive(|byte| *byte == b'\n') {
        if *at_line_start && !segment.is_empty() {
            write_bytes(out, prefix.as_bytes())?;
        }
        write_bytes(out, segment)?;
        *at_line_start = segment.ends_with(b"\n");
    }
    Ok(())
}

/// Returns the pod name used in a `--prefix` line prefix, exposed for tests.
#[must_use]
pub fn format_prefix(pod: &str, container: &str) -> String {
    prefix_for(pod, container)
}
