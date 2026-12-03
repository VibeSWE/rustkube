//! Real SPDY/3.1 (`Upgrade: SPDY/3.1`), interoperable with Go `moby/spdystream` — the
//! library behind `kubectl exec/attach/port-forward`, client-go and the kubelet.
//!
//! * [`frame`]: sans-I/O control + data frame codec.
//! * [`headers`]: name/value blocks and the preset-dictionary zlib contexts.
//! * [`session`]: multiplexing, stream state machine, flow control.
//! * [`exec`] / [`portforward`]: Kubernetes stream conventions on top.

mod dictionary;
pub mod exec;
pub mod frame;
pub mod headers;
pub mod portforward;
pub mod session;

pub use headers::Headers;
pub use session::{Connection, SendFlowControl, Session, SessionConfig, SpdyStream};

/// `Upgrade` token for SPDY/3.1 streaming requests.
pub const UPGRADE_PROTOCOL: &str = "SPDY/3.1";
/// Request/response header carrying the negotiated stream protocol.
pub const STREAM_PROTOCOL_HEADER: &str = "X-Stream-Protocol-Version";
