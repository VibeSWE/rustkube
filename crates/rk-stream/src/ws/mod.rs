//! WebSocket transports: RFC 6455 framing plus the Kubernetes `*.channel.k8s.io` channel
//! protocols and the `SPDY/3.1+portforward.k8s.io` tunnel.

pub mod channel;
pub mod frame;
pub mod handshake;
pub mod tunnel;

pub use channel::{
    ExecCodec, ExecWsConfig, ExecWsOptions, PortForwardCodec, PortForwardMsg, serve_exec,
    serve_exec_with_options,
};
pub use frame::{Message, WsCodec};
pub use handshake::PortForwardProtocol;
pub use tunnel::WsTunnel;
