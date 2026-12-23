//! `kctl exec` and `kctl attach`: WebSocket channel multiplexing with resize support.

use std::path::PathBuf;
use std::time::Duration;

use kctl_client::{
    Gvr, KubeClient, WatchOptions, WatchStream, encode_query, join_path_query, subresource_path,
};
use kctl_cmd_core::manifest::{collect_all_source_docs, doc_kind, doc_name, doc_namespace};
use kctl_cmd_core::{CmdError, CommandContext};
use kctl_dyndoc::{DynDoc, NodeId, ScratchBuf};
use kctl_stream::{
    ChannelId, ResizeEvent, SUBPROTOCOL_V5, decode_error_channel_exit_code,
    decode_error_channel_status,
};
use kctl_wire::{MIME_JSON, WatchEventType};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::Receiver;
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::select::{Select3, select3};
use crate::spdy_transport::{ChannelStream, open_spdy_exec_stream};
use crate::util::{cmd_error, get_json, path_str, resolve_single_pod};
use crate::ws_transport::{CHANNEL_UPGRADE_PROTOCOLS, try_upgrade_websocket};

const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Arguments for the `exec` command.
#[derive(Clone, Debug, Default)]
pub struct ExecArgs {
    /// Pod name.
    pub pod: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Manifest filename (`-f` / `--filename`).
    pub filename: Option<PathBuf>,
    /// Additional manifest filenames.
    pub extra_filenames: Vec<PathBuf>,
    /// Recursively load manifest directories (`-R` / `--recursive`).
    pub filename_recursive: bool,
    /// Container name (`-c` / `--container`).
    pub container: Option<String>,
    /// Command and arguments to execute in the container.
    pub command: Vec<String>,
    /// Attach standard input (`-i` / `--stdin`).
    pub stdin: bool,
    /// Attach standard output (`--stdout`).
    pub stdout: bool,
    /// Attach standard error (`--stderr`).
    pub stderr: bool,
    /// Allocate a pseudo-TTY (`-t` / `--tty`).
    pub tty: bool,
    /// Suppress non-essential status diagnostics (`--quiet`).
    pub quiet: bool,
    /// Optional timeout waiting for the target pod to be running (`--pod-running-timeout`).
    pub pod_running_timeout_secs: Option<u64>,
}

/// Arguments for the `attach` command.
#[derive(Clone, Debug, Default)]
pub struct AttachArgs {
    /// Pod name.
    pub pod: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Container name (`-c` / `--container`).
    pub container: Option<String>,
    /// Attach standard input (`-i` / `--stdin`).
    pub stdin: bool,
    /// Attach standard output (`--stdout`).
    pub stdout: bool,
    /// Attach standard error (`--stderr`).
    pub stderr: bool,
    /// Allocate a pseudo-TTY (`-t` / `--tty`).
    pub tty: bool,
    /// Suppress non-essential status diagnostics (`--quiet`).
    pub quiet: bool,
    /// Optional timeout waiting for the target pod to be running (`--pod-running-timeout`).
    pub pod_running_timeout_secs: Option<u64>,
}

struct SessionRequest {
    path_and_query: String,
    stdin: bool,
    stdout: bool,
    stderr: bool,
    tty: bool,
}

/// Runs `kctl exec`, returning the container process exit code.
///
/// # Errors
/// Returns a command error for argument, upgrade, stream, or I/O failures.
pub async fn run_exec<R, W, E>(
    ctx: &CommandContext,
    args: &ExecArgs,
    stdin: R,
    stdout: W,
    stderr: E,
) -> Result<u8, CmdError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    run_exec_with_resize(ctx, args, stdin, stdout, stderr, None).await
}

/// Runs `kctl exec` with an optional bounded terminal-resize event receiver.
///
/// # Errors
/// Returns a command error for argument, upgrade, stream, or I/O failures.
pub async fn run_exec_with_resize<R, W, E>(
    ctx: &CommandContext,
    args: &ExecArgs,
    stdin: R,
    stdout: W,
    stderr: E,
    resize: Option<Receiver<ResizeEvent>>,
) -> Result<u8, CmdError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let client = ctx.require_client()?;
    let (pod, namespace) = resolve_exec_target(ctx, client, args).await?;
    let effective_namespace = ctx.effective_namespace(namespace.as_deref());
    validate_exec_container(
        client,
        &effective_namespace,
        &pod,
        args.container.as_deref(),
    )
    .await?;
    let request = build_request(
        ctx,
        &pod,
        namespace.as_deref(),
        args.container.as_deref(),
        "exec",
        &args.command,
        args.stdin,
        args.stdout,
        args.stderr,
        args.tty,
    )?;
    if let Some(secs) = args.pod_running_timeout_secs.filter(|&secs| secs > 0) {
        wait_for_container_running(
            ctx,
            &effective_namespace,
            &pod,
            args.container.as_deref(),
            false,
            Duration::from_secs(secs),
        )
        .await?;
    }
    run_session(client, &request, stdin, stdout, stderr, resize).await
}

/// Returns the pod named by a bare name or by `TYPE/NAME`, such as `pod/web` or `deploy/web`.
async fn resolve_pod_target(
    ctx: &CommandContext,
    client: &KubeClient,
    namespace: Option<&str>,
    target: &str,
) -> Result<String, CmdError> {
    if target.contains('/') {
        resolve_single_pod(ctx, client, &ctx.effective_namespace(namespace), target).await
    } else {
        Ok(target.to_owned())
    }
}

async fn resolve_exec_target(
    ctx: &CommandContext,
    client: &KubeClient,
    args: &ExecArgs,
) -> Result<(String, Option<String>), CmdError> {
    let has_sources = args.filename.is_some() || !args.extra_filenames.is_empty();
    if !has_sources {
        let pod = resolve_pod_target(ctx, client, args.namespace.as_deref(), &args.pod).await?;
        return Ok((pod, args.namespace.clone()));
    }
    let docs = collect_all_source_docs(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )?;
    if docs.len() > 1 {
        return Err(cmd_error("cannot exec into multiple objects at a time"));
    }
    let Some(doc) = docs.first() else {
        return Err(cmd_error("exec -f requires at least one object"));
    };
    let kind = doc_kind(doc)
        .filter(|value| !value.is_empty())
        .unwrap_or("pod");
    let Some(name) = doc_name(doc) else {
        return Err(cmd_error("exec -f object is missing metadata.name"));
    };
    let namespace = args
        .namespace
        .clone()
        .or_else(|| doc_namespace(doc).map(str::to_owned));
    let target = format!("{kind}/{name}");
    let effective_namespace = ctx.effective_namespace(namespace.as_deref());
    let pod = resolve_single_pod(ctx, client, &effective_namespace, &target).await?;
    Ok((pod, namespace))
}

async fn validate_exec_container(
    client: &KubeClient,
    namespace: &str,
    pod: &str,
    requested: Option<&str>,
) -> Result<(), CmdError> {
    let Some(requested) = requested.filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    let Ok(doc) = get_json(client, &Gvr::core("pods"), namespace, pod).await else {
        return Ok(());
    };
    let names = pod_container_names(&doc);
    if names.is_empty() || names.iter().any(|name| name == requested) {
        return Ok(());
    }
    Err(cmd_error(format!(
        "container {requested} is not valid for pod {pod} out of: {}",
        names.join(", ")
    )))
}

fn pod_container_names(doc: &DynDoc) -> Vec<String> {
    let mut names = Vec::new();
    let Some(spec) = doc.get_field(doc.root(), "spec") else {
        return names;
    };
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        let Some(entries) = doc.get_field(spec, field).and_then(|list| doc.array(list)) else {
            continue;
        };
        for &entry in entries {
            if let Some(name) = container_name(doc, entry) {
                names.push(name);
            }
        }
    }
    names
}

fn container_name(doc: &DynDoc, entry: NodeId) -> Option<String> {
    let name = doc.get_field(entry, "name").and_then(|id| doc.as_str(id))?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// Runs `kctl attach`, returning the container process exit code.
///
/// # Errors
/// Returns a command error for argument, upgrade, stream, or I/O failures.
pub async fn run_attach<R, W, E>(
    ctx: &CommandContext,
    args: &AttachArgs,
    stdin: R,
    stdout: W,
    stderr: E,
) -> Result<u8, CmdError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    run_attach_with_resize(ctx, args, stdin, stdout, stderr, None).await
}

/// Runs `kctl attach` with an optional bounded terminal-resize event receiver.
///
/// # Errors
/// Returns a command error for argument, upgrade, stream, or I/O failures.
pub async fn run_attach_with_resize<R, W, E>(
    ctx: &CommandContext,
    args: &AttachArgs,
    stdin: R,
    stdout: W,
    stderr: E,
    resize: Option<Receiver<ResizeEvent>>,
) -> Result<u8, CmdError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let client = ctx.require_client()?;
    let pod = resolve_pod_target(ctx, client, args.namespace.as_deref(), &args.pod).await?;
    let request = build_request(
        ctx,
        &pod,
        args.namespace.as_deref(),
        args.container.as_deref(),
        "attach",
        &[],
        args.stdin,
        args.stdout,
        args.stderr,
        args.tty,
    )?;
    if let Some(secs) = args.pod_running_timeout_secs.filter(|&secs| secs > 0) {
        let effective_namespace = ctx.effective_namespace(args.namespace.as_deref());
        wait_for_container_running(
            ctx,
            &effective_namespace,
            &pod,
            args.container.as_deref(),
            false,
            Duration::from_secs(secs),
        )
        .await?;
    }
    run_session(client, &request, stdin, stdout, stderr, resize).await
}

#[allow(clippy::too_many_arguments)]
fn build_request(
    ctx: &CommandContext,
    pod: &str,
    namespace: Option<&str>,
    container: Option<&str>,
    subresource: &str,
    command: &[String],
    stdin: bool,
    stdout: bool,
    stderr: bool,
    tty: bool,
) -> Result<SessionRequest, CmdError> {
    if pod.trim().is_empty() {
        return Err(cmd_error("pod name must not be empty"));
    }
    if subresource == "exec" && command.is_empty() {
        return Err(cmd_error("exec requires a command to run"));
    }
    let ns = ctx.effective_namespace(namespace);
    let path = subresource_path(&Gvr::core("pods"), Some(&ns), pod, subresource)?;
    let mut pairs: Vec<(&str, String)> = Vec::new();
    if let Some(container) = container.filter(|value| !value.is_empty()) {
        pairs.push(("container", container.to_owned()));
    }
    for arg in command {
        pairs.push(("command", arg.clone()));
    }
    let effective_stderr = stderr && !tty;
    if stdin {
        pairs.push(("stdin", "true".to_owned()));
    }
    if stdout {
        pairs.push(("stdout", "true".to_owned()));
    }
    if effective_stderr {
        pairs.push(("stderr", "true".to_owned()));
    } else if tty {
        pairs.push(("stderr", "false".to_owned()));
    }
    if tty {
        pairs.push(("tty", "true".to_owned()));
    }
    let query = encode_query(&pairs);
    let path_and_query = join_path_query(&path, &query);
    Ok(SessionRequest {
        path_and_query,
        stdin,
        stdout,
        stderr: effective_stderr,
        tty,
    })
}

async fn open_session_stream(
    client: &KubeClient,
    request: &SessionRequest,
) -> Result<ChannelStream, CmdError> {
    match try_upgrade_websocket(client, &request.path_and_query, CHANNEL_UPGRADE_PROTOCOLS).await {
        Ok(websocket) => Ok(ChannelStream::WebSocket(websocket)),
        Err(error) if error.should_fallback_to_spdy() => {
            let spdy = open_spdy_exec_stream(
                client,
                &request.path_and_query,
                request.stdin,
                request.stdout,
                request.stderr,
                request.tty,
            )
            .await?;
            Ok(ChannelStream::Spdy(spdy))
        }
        Err(error) => Err(cmd_error(error.detail)),
    }
}

async fn run_session<R, W, E>(
    client: &KubeClient,
    request: &SessionRequest,
    mut stdin: R,
    mut stdout: W,
    mut stderr: E,
    mut resize: Option<Receiver<ResizeEvent>>,
) -> Result<u8, CmdError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let mut stream = open_session_stream(client, request).await?;
    let is_v5 = stream.negotiated_protocol() == Some(SUBPROTOCOL_V5);
    let mut out_buf = ScratchBuf::with_capacity(8192);
    let mut stdin_buf = vec![0u8; 8192];
    let mut stdin_open = request.stdin;
    let mut resize_open = resize.is_some() && request.tty;
    let mut exit_code: Option<u8> = None;
    loop {
        let read_future = async {
            if stdin_open {
                Some(stdin.read(&mut stdin_buf).await)
            } else {
                std::future::pending::<()>().await;
                None
            }
        };
        let resize_future = async {
            if resize_open {
                recv_resize(&mut resize).await
            } else {
                std::future::pending::<Option<ResizeEvent>>().await
            }
        };
        let selected = select3(stream.recv_into(&mut out_buf), read_future, resize_future).await;
        match selected {
            Select3::First(frame) => {
                let Some(channel) = frame? else {
                    break;
                };
                match channel {
                    ChannelId::Stdout => {
                        if request.stdout {
                            stdout
                                .write_all(out_buf.as_slice())
                                .await
                                .map_err(|error| {
                                    cmd_error(format!("failed to write stdout: {error}"))
                                })?;
                            stdout.flush().await.map_err(|error| {
                                cmd_error(format!("failed to flush stdout: {error}"))
                            })?;
                        }
                    }
                    ChannelId::Stderr => {
                        if request.stderr {
                            stderr
                                .write_all(out_buf.as_slice())
                                .await
                                .map_err(|error| {
                                    cmd_error(format!("failed to write stderr: {error}"))
                                })?;
                            stderr.flush().await.map_err(|error| {
                                cmd_error(format!("failed to flush stderr: {error}"))
                            })?;
                        }
                    }
                    ChannelId::Error => {
                        if let Some(code) =
                            handle_status_payload(out_buf.as_slice(), 1, &mut stderr).await?
                        {
                            exit_code = Some(code);
                            break;
                        }
                    }
                    ChannelId::Close => {
                        let payload = out_buf.as_slice();
                        if let Some(closed) = decode_v5_close_channel(payload) {
                            if closed == ChannelId::Stdin {
                                stdin_open = false;
                            }
                            continue;
                        }
                        if let Some(code) = handle_status_payload(payload, 0, &mut stderr).await? {
                            exit_code = Some(code);
                            break;
                        }
                    }
                    ChannelId::Stdin | ChannelId::Resize => {}
                }
            }
            Select3::Second(read) => {
                let Some(read) = read else {
                    continue;
                };
                match read {
                    Ok(0) => {
                        stdin_open = false;
                        send_stdin_eof(&mut stream, is_v5, request.tty).await?;
                    }
                    Ok(count) => {
                        let chunk = stdin_buf.get(..count).unwrap_or(&[]);
                        stream.send_channel(ChannelId::Stdin, chunk).await?;
                    }
                    Err(error) => {
                        return Err(cmd_error(format!("failed to read stdin: {error}")));
                    }
                }
            }
            Select3::Third(event) => match event {
                Some(resize_event) => stream.send_resize(resize_event).await?,
                None => resize_open = false,
            },
        }
    }
    stdout
        .flush()
        .await
        .map_err(|error| cmd_error(format!("failed to flush stdout: {error}")))?;
    stderr
        .flush()
        .await
        .map_err(|error| cmd_error(format!("failed to flush stderr: {error}")))?;
    Ok(exit_code.unwrap_or(0))
}

async fn send_stdin_eof(
    stream: &mut ChannelStream,
    is_v5: bool,
    tty: bool,
) -> Result<(), CmdError> {
    if tty {
        return Ok(());
    }
    if is_v5 {
        stream
            .send_channel(ChannelId::Close, &[ChannelId::Stdin.as_u8()])
            .await
    } else if stream.is_spdy() {
        stream.send_fin(ChannelId::Stdin).await
    } else {
        Ok(())
    }
}

fn decode_v5_close_channel(payload: &[u8]) -> Option<ChannelId> {
    match payload {
        [byte] => ChannelId::from_u8(*byte).ok(),
        _ => None,
    }
}

/// Waits until the target container in a pod reaches `running` or `terminated`.
///
/// Performs an initial pod `GET`, then watches the pod by `metadata.name`
/// until `timeout` expires, falling back to short-interval polling if the
/// watch stream returns EOF or is unavailable before the deadline.
///
/// # Errors
/// Returns a command error if the API request fails, the pod is deleted, or
/// the timeout expires before the container enters `running` or `terminated`
/// (including the last `state.waiting` reason/message when present).
pub async fn wait_for_container_running(
    ctx: &CommandContext,
    namespace: &str,
    pod_name: &str,
    container: Option<&str>,
    is_ephemeral: bool,
    timeout: Duration,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let deadline = Instant::now() + timeout;
    let mut tracker = WaitTracker {
        namespace,
        pod_name,
        container: container.filter(|value| !value.is_empty()),
        is_ephemeral,
        resource_version: None,
        last_reason: None,
    };
    if tracker.poll_once(client, deadline).await? {
        return Ok(());
    }
    loop {
        let remaining = remaining_until(deadline, &tracker)?;
        if tracker.watch_once(client, remaining, deadline).await? {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(tracker.timeout_error());
        }
        let wake = now
            .checked_add(WAIT_POLL_INTERVAL)
            .map_or(deadline, |tick| tick.min(deadline));
        sleep_until(wake).await;
        if Instant::now() >= deadline {
            return Err(tracker.timeout_error());
        }
        if tracker.poll_once(client, deadline).await? {
            return Ok(());
        }
    }
}

fn remaining_until(deadline: Instant, tracker: &WaitTracker<'_>) -> Result<Duration, CmdError> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(remaining) if !remaining.is_zero() => Ok(remaining),
        _ => Err(tracker.timeout_error()),
    }
}

struct WaitTracker<'a> {
    namespace: &'a str,
    pod_name: &'a str,
    container: Option<&'a str>,
    is_ephemeral: bool,
    resource_version: Option<String>,
    last_reason: Option<String>,
}

enum ContainerWaitState {
    Ready,
    Waiting(Option<String>),
}

impl WaitTracker<'_> {
    async fn poll_once(
        &mut self,
        client: &KubeClient,
        deadline: Instant,
    ) -> Result<bool, CmdError> {
        let doc = match timeout_at(
            deadline,
            get_json(client, &Gvr::core("pods"), self.namespace, self.pod_name),
        )
        .await
        {
            Ok(Ok(doc)) => doc,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(self.timeout_error()),
        };
        Ok(self.record_pod(&doc))
    }

    async fn watch_once(
        &mut self,
        client: &KubeClient,
        remaining: Duration,
        deadline: Instant,
    ) -> Result<bool, CmdError> {
        let timeout_secs = u32::try_from(remaining.as_secs().max(1)).unwrap_or(u32::MAX);
        let opts = WatchOptions {
            resource_version: self.resource_version.clone(),
            field_selector: Some(format!("metadata.name={}", self.pod_name)),
            timeout_seconds: Some(timeout_secs),
            accept: Some(MIME_JSON.to_owned()),
            ..WatchOptions::default()
        };
        let mut stream = match timeout_at(
            deadline,
            client.watch(&Gvr::core("pods"), Some(self.namespace), &opts),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => return Ok(false),
            Err(_) => return Err(self.timeout_error()),
        };
        self.consume_watch(&mut stream, deadline).await
    }

    async fn consume_watch(
        &mut self,
        stream: &mut WatchStream,
        deadline: Instant,
    ) -> Result<bool, CmdError> {
        loop {
            let event = match timeout_at(deadline, stream.next_event()).await {
                Ok(Ok(Some(event))) => event,
                Ok(Ok(None) | Err(_)) => return Ok(false),
                Err(_) => return Err(self.timeout_error()),
            };
            match event.event_type {
                WatchEventType::Bookmark => {
                    if let Ok(doc) = event.json_doc() {
                        self.update_resource_version(&doc);
                    }
                }
                WatchEventType::Error => {
                    self.resource_version = None;
                    return Ok(false);
                }
                WatchEventType::Deleted => {
                    return Err(cmd_error(format!(
                        "pod {} was deleted while waiting for container to be running",
                        self.pod_name
                    )));
                }
                WatchEventType::Added | WatchEventType::Modified => {
                    if let Ok(doc) = event.json_doc() {
                        if self.record_pod(&doc) {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }

    fn update_resource_version(&mut self, doc: &DynDoc) {
        if let Some(rv) = path_str(doc, &["metadata", "resourceVersion"]) {
            if !rv.is_empty() {
                self.resource_version = Some(rv.to_owned());
            }
        }
    }

    fn record_pod(&mut self, doc: &DynDoc) -> bool {
        self.update_resource_version(doc);
        match inspect_container_status(doc, self.container, self.is_ephemeral) {
            ContainerWaitState::Ready => true,
            ContainerWaitState::Waiting(reason) => {
                if reason.is_some() {
                    self.last_reason = reason;
                }
                false
            }
        }
    }

    fn timeout_error(&self) -> CmdError {
        let suffix = match self.last_reason.as_deref() {
            Some(reason) => format!(" ({reason})"),
            None => String::new(),
        };
        match self.container {
            Some(name) => cmd_error(format!(
                "timed out waiting for container {name} in pod {} to be running{suffix}",
                self.pod_name
            )),
            None => cmd_error(format!(
                "timed out waiting for container in pod {} to be running{suffix}",
                self.pod_name
            )),
        }
    }
}

fn inspect_container_status(
    doc: &DynDoc,
    container: Option<&str>,
    is_ephemeral: bool,
) -> ContainerWaitState {
    let field = if is_ephemeral {
        "ephemeralContainerStatuses"
    } else {
        "containerStatuses"
    };
    let Some(status) = doc.get_field(doc.root(), "status") else {
        return ContainerWaitState::Waiting(None);
    };
    let Some(entries) = doc.get_field(status, field).and_then(|id| doc.array(id)) else {
        return ContainerWaitState::Waiting(None);
    };
    let entry = match container {
        Some(target) => entries.iter().copied().find(|&id| {
            doc.get_field(id, "name").and_then(|name| doc.as_str(name)) == Some(target)
        }),
        None => entries.first().copied(),
    };
    let Some(state) = entry.and_then(|id| doc.get_field(id, "state")) else {
        return ContainerWaitState::Waiting(None);
    };
    let running = doc
        .get_field(state, "running")
        .and_then(|id| doc.object(id))
        .is_some();
    let terminated = doc
        .get_field(state, "terminated")
        .and_then(|id| doc.object(id))
        .is_some();
    if running || terminated {
        return ContainerWaitState::Ready;
    }
    ContainerWaitState::Waiting(waiting_detail(doc, state))
}

fn waiting_detail(doc: &DynDoc, state: NodeId) -> Option<String> {
    let waiting = doc.get_field(state, "waiting")?;
    let reason = doc
        .get_field(waiting, "reason")
        .and_then(|id| doc.as_str(id))
        .filter(|value| !value.is_empty());
    let message = doc
        .get_field(waiting, "message")
        .and_then(|id| doc.as_str(id))
        .filter(|value| !value.is_empty());
    match (reason, message) {
        (Some(reason), Some(message)) => Some(format!("{reason}: {message}")),
        (Some(reason), None) => Some(reason.to_owned()),
        (None, Some(message)) => Some(message.to_owned()),
        (None, None) => None,
    }
}

async fn recv_resize(resize: &mut Option<Receiver<ResizeEvent>>) -> Option<ResizeEvent> {
    match resize.as_mut() {
        Some(receiver) => receiver.recv().await,
        None => None,
    }
}

async fn handle_status_payload<E>(
    payload: &[u8],
    default_code: u8,
    stderr: &mut E,
) -> Result<Option<u8>, CmdError>
where
    E: AsyncWrite + Unpin,
{
    if payload.is_empty() {
        return Ok(Some(default_code));
    }
    match decode_error_channel_status(payload) {
        Ok(status) => {
            let failed = status.status.eq_ignore_ascii_case("Failure")
                || status.reason.eq_ignore_ascii_case("NonZeroExitCode")
                || (!status.reason.is_empty() && !status.reason.eq_ignore_ascii_case("Success"));
            if !failed {
                return Ok(Some(0));
            }
            let code = decode_error_channel_exit_code(payload)
                .ok()
                .flatten()
                .and_then(|raw| u8::try_from(raw).ok())
                .unwrap_or(1);
            if !status.message.is_empty() {
                let mut message = status.message;
                if !message.ends_with('\n') {
                    message.push('\n');
                }
                stderr
                    .write_all(message.as_bytes())
                    .await
                    .map_err(|error| cmd_error(format!("failed to write stderr: {error}")))?;
                stderr
                    .flush()
                    .await
                    .map_err(|error| cmd_error(format!("failed to flush stderr: {error}")))?;
            }
            Ok(Some(code))
        }
        Err(_) => {
            let mut message = String::from_utf8_lossy(payload).into_owned();
            if !message.ends_with('\n') {
                message.push('\n');
            }
            stderr
                .write_all(message.as_bytes())
                .await
                .map_err(|error| cmd_error(format!("failed to write stderr: {error}")))?;
            stderr
                .flush()
                .await
                .map_err(|error| cmd_error(format!("failed to flush stderr: {error}")))?;
            Ok(Some(1))
        }
    }
}
