//! Tier-2 streaming and interactive `kctl` commands.
//!
//! Provides `logs`, `exec`, `attach`, `port-forward`, `cp`, `debug`, and
//! `proxy`, plus the shared WebSocket and SPDY/3.1 channel upgrade transports
//! built on `kctl-client`'s kubeconfig-aware TLS connector.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod cp;
pub mod debug;
pub mod exec;
pub mod logs;
pub mod port_forward;
pub mod proxy;
mod select;
pub mod spdy_transport;
mod util;
pub mod ws_transport;

pub use cp::{CpArgs, CpSpec, run_cp};
pub use debug::{DebugArgs, DebugProfile, DebugTarget, run_debug, run_debug_with_attach};
pub use exec::{
    AttachArgs, ExecArgs, run_attach, run_attach_with_resize, run_exec, run_exec_with_resize,
    wait_for_container_running,
};
pub use kctl_stream::ResizeEvent;
pub use logs::LogsArgs;
pub use port_forward::{PortForwardArgs, PortMapping, parse_port_mapping, run_port_forward};
pub use proxy::{ProxyArgs, run_proxy};
pub use spdy_transport::{
    ChannelStream, SPDY_CHANNEL_PROTOCOL, SPDY_PORT_FORWARD_PROTOCOL, SPDY_UPGRADE_TOKEN,
    SpdyChannelStream, open_spdy_exec_stream, open_spdy_port_forward_stream,
};
pub use ws_transport::{CHANNEL_UPGRADE_PROTOCOLS, WsChannelStream, upgrade_websocket};

/// Executes `kctl logs` and writes log output to `out`.
pub use logs::run_logs;
