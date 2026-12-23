//! `kctl port-forward`: local TCP listeners proxied over WebSocket portforward channels.

use std::sync::Arc;

use kctl_client::{Gvr, KubeClient, subresource_path};
use kctl_cmd_core::{CmdError, CommandContext};
use kctl_dyndoc::ScratchBuf;
use kctl_stream::{ChannelId, PORT_FORWARD_SUBPROTOCOLS, SUBPROTOCOL_V4};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};

use crate::select::{Select2, select2};
use crate::spdy_transport::{ChannelStream, open_spdy_port_forward_stream};
use crate::util::{cmd_error, resolve_single_pod, write_text};
use crate::ws_transport::try_upgrade_websocket;

const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const PORT_FORWARD_WS_SUBPROTOCOL_V1: &str = "v1.portforward.k8s.io";
const PORT_FORWARD_WS_PROTOCOLS: &[&str] = &[SUBPROTOCOL_V4, PORT_FORWARD_WS_SUBPROTOCOL_V1];

const _: () = assert!(PORT_FORWARD_SUBPROTOCOLS.len() >= 2);

/// Local-to-remote TCP port mapping for a port-forward session.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct PortMapping {
    /// Local port bound on the client (0 requests an ephemeral port).
    pub local_port: u16,
    /// Remote container port on the API server side.
    pub remote_port: u16,
}

const _: () = assert!(core::mem::size_of::<PortMapping>() <= 4);

/// Parses a port-forward specification (`8080:80`, `8080`, or `:80`).
///
/// An empty local component (or `:80`) binds an ephemeral local port; a bare
/// port maps the same local and remote port.
///
/// # Errors
/// Returns a command error when a port component is not a valid `u16`.
pub fn parse_port_mapping(spec: &str) -> Result<PortMapping, CmdError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(cmd_error("port mapping must not be empty"));
    }
    let (local_raw, remote_raw) = match trimmed.split_once(':') {
        Some((local, remote)) => (local.trim(), Some(remote.trim())),
        None => (trimmed, None),
    };
    let local_port = if local_raw.is_empty() {
        0
    } else {
        local_raw
            .parse::<u16>()
            .map_err(|_error| cmd_error(format!("invalid local port `{local_raw}`")))?
    };
    let remote_port = match remote_raw {
        Some("") | None => local_port,
        Some(remote) => remote
            .parse::<u16>()
            .map_err(|_error| cmd_error(format!("invalid remote port `{remote}`")))?,
    };
    Ok(PortMapping {
        local_port,
        remote_port,
    })
}

/// Arguments for the `port-forward` command.
#[derive(Clone, Debug)]
pub struct PortForwardArgs {
    /// Target pod, `pod/<name>`, `svc/<name>`, or `deploy/<name>`.
    pub target: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Local bind address (`--address`, defaults to `127.0.0.1`).
    pub address: String,
    /// Port specifications (`8080:80`, `8080`, `:80`).
    pub ports: Vec<String>,
}

impl Default for PortForwardArgs {
    fn default() -> Self {
        Self {
            target: String::new(),
            namespace: None,
            address: "127.0.0.1".to_owned(),
            ports: Vec::new(),
        }
    }
}

/// Starts local port-forward listeners and proxies connections until `shutdown`.
///
/// Writes one `Forwarding from <addr>:<local> -> <remote>` line per mapping to
/// `out` and returns the mappings with actual ephemeral local ports filled in.
///
/// # Errors
/// Returns a command error for argument, resolution, bind, upgrade, or I/O
/// failures.
pub async fn run_port_forward(
    ctx: &CommandContext,
    args: &PortForwardArgs,
    out: &mut impl std::io::Write,
    shutdown: Option<oneshot::Receiver<()>>,
) -> Result<Vec<PortMapping>, CmdError> {
    let client = ctx.require_client()?;
    if args.ports.is_empty() {
        return Err(cmd_error("at least one port mapping is required"));
    }
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let pod = resolve_single_pod(ctx, client, &namespace, &args.target).await?;
    // The path is only built for the first connection; refuse a bad one before listening.
    pod_port_forward_path(&namespace, &pod)?;
    let bind_host = {
        let trimmed = args.address.trim();
        if trimmed.is_empty() {
            "127.0.0.1"
        } else {
            trimmed
        }
    };
    let mut mappings = Vec::with_capacity(args.ports.len());
    let mut listeners = Vec::with_capacity(args.ports.len());
    for spec in &args.ports {
        let mapping = parse_port_mapping(spec)?;
        if mapping.remote_port == 0 {
            return Err(cmd_error(format!(
                "remote port for `{spec}` must be non-zero"
            )));
        }
        let listener = TcpListener::bind((bind_host, mapping.local_port))
            .await
            .map_err(|error| {
                cmd_error(format!(
                    "failed to bind {bind_host}:{}: {error}",
                    mapping.local_port
                ))
            })?;
        let local_addr = listener.local_addr().map_err(|error| {
            cmd_error(format!("failed to inspect local listener address: {error}"))
        })?;
        let actual = PortMapping {
            local_port: local_addr.port(),
            remote_port: mapping.remote_port,
        };
        let line = format!(
            "Forwarding from {}:{} -> {}\n",
            local_addr.ip(),
            actual.local_port,
            actual.remote_port
        );
        write_text(out, &line)?;
        mappings.push(actual);
        listeners.push((listener, actual.remote_port));
    }
    out.flush()
        .map_err(|error| cmd_error(format!("failed to flush output: {error}")))?;
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::with_capacity(listeners.len());
    for (listener, remote_port) in listeners {
        let task_client = client.clone();
        let task_namespace = namespace.clone();
        let task_pod = pod.clone();
        let task_semaphore = Arc::clone(&semaphore);
        let mut task_shutdown = shutdown_rx.clone();
        let task = tokio::spawn(async move {
            accept_loop(
                listener,
                task_client,
                task_namespace,
                task_pod,
                remote_port,
                task_semaphore,
                &mut task_shutdown,
            )
            .await;
        });
        tasks.push(task);
    }
    match shutdown {
        Some(receiver) => {
            drop(receiver.await);
        }
        None => {
            std::future::pending::<()>().await;
        }
    }
    let _sent = shutdown_tx.send(true).is_ok();
    for task in tasks {
        drop(task.await);
    }
    Ok(mappings)
}

async fn accept_loop(
    listener: TcpListener,
    client: KubeClient,
    namespace: String,
    pod: String,
    remote_port: u16,
    semaphore: Arc<Semaphore>,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        let shutdown_future = shutdown.changed();
        match select2(listener.accept(), shutdown_future).await {
            Select2::First(accepted) => {
                let Ok((stream, _peer)) = accepted else {
                    break;
                };
                let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                    break;
                };
                let task_client = client.clone();
                let task_namespace = namespace.clone();
                let task_pod = pod.clone();
                let task = tokio::spawn(async move {
                    drop(
                        proxy_connection(
                            stream,
                            task_client,
                            task_namespace,
                            task_pod,
                            remote_port,
                            permit,
                        )
                        .await,
                    );
                });
                drop(task);
            }
            Select2::Second(changed) => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

fn pod_port_forward_path(namespace: &str, pod: &str) -> Result<String, CmdError> {
    subresource_path(&Gvr::core("pods"), Some(namespace), pod, "portforward")
        .map_err(CmdError::from)
}

async fn proxy_connection(
    mut stream: TcpStream,
    client: KubeClient,
    namespace: String,
    pod: String,
    remote_port: u16,
    permit: OwnedSemaphorePermit,
) -> Result<(), CmdError> {
    let _permit = permit;
    let path = pod_port_forward_path(&namespace, &pod)?;
    let path_and_query = format!("{path}?ports={remote_port}");
    let mut websocket =
        match try_upgrade_websocket(&client, &path_and_query, PORT_FORWARD_WS_PROTOCOLS).await {
            Ok(websocket) => ChannelStream::WebSocket(websocket),
            Err(error) if error.should_fallback_to_spdy() => {
                let spdy =
                    open_spdy_port_forward_stream(&client, &path_and_query, remote_port).await?;
                ChannelStream::Spdy(spdy)
            }
            Err(error) => return Err(cmd_error(error.detail)),
        };
    let is_ws = matches!(websocket, ChannelStream::WebSocket(_));
    let port_preamble = remote_port.to_le_bytes();
    let mut data_ack_seen = !is_ws;
    let mut err_ack_seen = !is_ws;
    let mut ws_buf = ScratchBuf::with_capacity(8192);
    let mut tcp_buf = vec![0u8; 8192];
    loop {
        let read_future = stream.read(&mut tcp_buf);
        match select2(websocket.recv_into(&mut ws_buf), read_future).await {
            Select2::First(frame) => {
                let Some(channel) = frame? else {
                    break;
                };
                match channel {
                    ChannelId::Stdin => {
                        let data = strip_port_preamble(
                            ws_buf.as_slice(),
                            port_preamble,
                            &mut data_ack_seen,
                        );
                        if !data.is_empty() {
                            stream.write_all(data).await.map_err(|error| {
                                cmd_error(format!("port-forward TCP write failed: {error}"))
                            })?;
                        }
                    }
                    ChannelId::Stdout if is_ws => {
                        // In Kubernetes WebSocket portforward (`v4.channel.k8s.io`), channel 1 is
                        // the per-port error stream prefixed with the 2-byte LE port number.
                        let err_bytes = strip_port_preamble(
                            ws_buf.as_slice(),
                            port_preamble,
                            &mut err_ack_seen,
                        );
                        if !err_bytes.is_empty() {
                            break;
                        }
                    }
                    ChannelId::Stdout => {
                        stream.write_all(ws_buf.as_slice()).await.map_err(|error| {
                            cmd_error(format!("port-forward TCP write failed: {error}"))
                        })?;
                    }
                    ChannelId::Error | ChannelId::Close => break,
                    ChannelId::Stderr | ChannelId::Resize => {}
                }
            }
            Select2::Second(read) => match read {
                Ok(0) => break,
                Ok(count) => {
                    let chunk = tcp_buf.get(..count).unwrap_or(&[]);
                    websocket.send_channel(ChannelId::Stdin, chunk).await?;
                }
                Err(error) => {
                    return Err(cmd_error(format!("port-forward TCP read failed: {error}")));
                }
            },
        }
    }
    drop(stream.shutdown().await);
    Ok(())
}

/// Strips the initial 2-byte little-endian port acknowledgement frame emitted by Kubernetes
/// WebSocket port-forward streams (`v4.channel.k8s.io`).
fn strip_port_preamble<'a>(payload: &'a [u8], expected: [u8; 2], seen: &mut bool) -> &'a [u8] {
    if *seen {
        return payload;
    }
    *seen = true;
    payload.strip_prefix(&expected).unwrap_or(payload)
}
