//! `kctl exec` and `kctl attach`: WebSocket channel multiplexing with resize support.

use kctl_client::{KubeClient, encode_query, join_path_query, percent_encode_path_segment};
use kctl_cmd_core::{CmdError, CommandContext};
use kctl_dyndoc::ScratchBuf;
use kctl_stream::{
    ChannelId, ResizeEvent, SUBPROTOCOL_V5, decode_error_channel_exit_code,
    decode_error_channel_status,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::Receiver;

use crate::select::{Select3, select3};
use crate::spdy_transport::{ChannelStream, open_spdy_exec_stream};
use crate::util::cmd_error;
use crate::ws_transport::{CHANNEL_UPGRADE_PROTOCOLS, try_upgrade_websocket};

/// Arguments for the `exec` command.
#[derive(Clone, Debug, Default)]
pub struct ExecArgs {
    /// Pod name.
    pub pod: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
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
    let request = build_request(
        ctx,
        &args.pod,
        args.namespace.as_deref(),
        args.container.as_deref(),
        "exec",
        &args.command,
        args.stdin,
        args.stdout,
        args.stderr,
        args.tty,
    )?;
    run_session(client, &request, stdin, stdout, stderr, resize).await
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
    let request = build_request(
        ctx,
        &args.pod,
        args.namespace.as_deref(),
        args.container.as_deref(),
        "attach",
        &[],
        args.stdin,
        args.stdout,
        args.stderr,
        args.tty,
    )?;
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
    let path = format!(
        "/api/v1/namespaces/{}/pods/{}/{subresource}",
        percent_encode_path_segment(&ns),
        percent_encode_path_segment(pod)
    );
    let mut pairs: Vec<(&str, String)> = Vec::new();
    if let Some(container) = container.filter(|value| !value.is_empty()) {
        pairs.push(("container", container.to_owned()));
    }
    for arg in command {
        pairs.push(("command", arg.clone()));
    }
    if stdin {
        pairs.push(("stdin", "true".to_owned()));
    }
    if stdout {
        pairs.push(("stdout", "true".to_owned()));
    }
    if stderr {
        pairs.push(("stderr", "true".to_owned()));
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
        stderr,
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
                        if let Some(code) =
                            handle_status_payload(out_buf.as_slice(), 0, &mut stderr).await?
                        {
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
                        if is_v5 {
                            stream.send_channel(ChannelId::Close, &[]).await?;
                        } else if stream.is_spdy() {
                            stream.send_fin(ChannelId::Stdin).await?;
                        }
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
