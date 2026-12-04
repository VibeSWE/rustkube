//! Protocol-neutral exec/attach channel model (`ChannelSet`).
//!
//! Every client-facing transport — SPDY/3.1 streams keyed by the `streamType` header and
//! WebSocket `v1`–`v5.channel.k8s.io` messages keyed by a leading channel byte — is
//! translated into the same [`ChannelMsg`] vocabulary, so the API server can splice a
//! client connection onto a kubelet `NodeStreamer` without interpreting payloads.

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::{Error, Result};

/// Logical remotecommand channel. The discriminant is the WebSocket channel byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Channel {
    /// Client → container standard input.
    Stdin = 0,
    /// Container → client standard output.
    Stdout = 1,
    /// Container → client standard error (absent when `tty=true`).
    Stderr = 2,
    /// Server → client error / exit `Status` channel.
    Error = 3,
    /// Client → server terminal resize events (protocol v3+).
    Resize = 4,
}

/// WebSocket channel byte used by `v5.channel.k8s.io` to half-close another channel
/// (KEP-4006): the message `[255, ch]` closes channel `ch`.
pub const CLOSE_CHANNEL: u8 = 255;

impl Channel {
    /// All channels, in channel-byte order.
    pub const ALL: [Self; 5] = [
        Self::Stdin,
        Self::Stdout,
        Self::Stderr,
        Self::Error,
        Self::Resize,
    ];

    /// Channel for a WebSocket channel byte.
    pub fn from_u8(byte: u8) -> Option<Self> {
        Self::ALL.get(usize::from(byte)).copied()
    }

    /// SPDY `streamType` header value for this channel.
    pub fn stream_type(self) -> &'static str {
        match self {
            Self::Stdin => "stdin",
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Error => "error",
            Self::Resize => "resize",
        }
    }

    /// Channel for a SPDY `streamType` header value.
    pub fn from_stream_type(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|ch| ch.stream_type() == value)
    }

    /// `true` when data on this channel flows client → server.
    pub fn is_client_to_server(self) -> bool {
        matches!(self, Self::Stdin | Self::Resize)
    }
}

/// Remotecommand stream protocol version, shared by the SPDY `X-Stream-Protocol-Version`
/// upgrade header and the WebSocket `Sec-WebSocket-Protocol` subprotocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StreamProtocol {
    /// `channel.k8s.io`: stdin/stdout/stderr + plain-text error channel.
    V1,
    /// `v2.channel.k8s.io`: v1 framing; SPDY streams are created up-front.
    V2,
    /// `v3.channel.k8s.io`: adds the resize channel.
    V3,
    /// `v4.channel.k8s.io`: error channel carries a JSON `metav1.Status` (exit codes).
    V4,
    /// `v5.channel.k8s.io`: adds the `[255, ch]` CLOSE signal (KEP-4006 stdin half-close).
    V5,
}

impl StreamProtocol {
    /// WebSocket (`Sec-WebSocket-Protocol`) preference order, newest first: `v5`–`v1`.
    pub const WEBSOCKET_PREFERENCE: [Self; 5] = [Self::V5, Self::V4, Self::V3, Self::V2, Self::V1];

    /// SPDY (`X-Stream-Protocol-Version`) preference order, newest first: `v4`–`v1`.
    /// `v5.channel.k8s.io` exists only for WebSocket (its `[255, ch]` CLOSE signal has no
    /// SPDY meaning — SPDY half-closes with `FLAG_FIN`), so SPDY never offers it.
    pub const SPDY_PREFERENCE: [Self; 4] = [Self::V4, Self::V3, Self::V2, Self::V1];

    /// Alias of [`StreamProtocol::WEBSOCKET_PREFERENCE`].
    pub const PREFERENCE: [Self; 5] = Self::WEBSOCKET_PREFERENCE;

    /// Whether this version may be negotiated over SPDY (`v1`–`v4`).
    pub fn supports_spdy(self) -> bool {
        self <= Self::V4
    }

    /// Wire name.
    pub fn name(self) -> &'static str {
        match self {
            Self::V1 => "channel.k8s.io",
            Self::V2 => "v2.channel.k8s.io",
            Self::V3 => "v3.channel.k8s.io",
            Self::V4 => "v4.channel.k8s.io",
            Self::V5 => "v5.channel.k8s.io",
        }
    }

    /// Parse a wire name (`v1.channel.k8s.io` is accepted as an alias of `channel.k8s.io`).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim() {
            "channel.k8s.io" | "v1.channel.k8s.io" => Some(Self::V1),
            "v2.channel.k8s.io" => Some(Self::V2),
            "v3.channel.k8s.io" => Some(Self::V3),
            "v4.channel.k8s.io" => Some(Self::V4),
            "v5.channel.k8s.io" => Some(Self::V5),
            _ => None,
        }
    }

    /// Whether the resize channel exists.
    pub fn supports_resize(self) -> bool {
        self >= Self::V3
    }

    /// Whether the error channel carries a JSON `Status` (otherwise plain text).
    pub fn json_status(self) -> bool {
        self >= Self::V4
    }

    /// Whether the WebSocket `[255, ch]` CLOSE signal is defined.
    pub fn supports_close(self) -> bool {
        self >= Self::V5
    }
}

/// Server-side negotiation: the first client-offered protocol (in client order, as
/// upstream `httpstream.Handshake` / `wsstream` do) that the server supports.
///
/// `offered` yields raw header values; each may be a comma-separated list.
pub fn negotiate<'a>(
    offered: impl IntoIterator<Item = &'a str>,
    supported: &[StreamProtocol],
) -> Option<StreamProtocol> {
    offered
        .into_iter()
        .flat_map(|value| value.split(','))
        .filter_map(StreamProtocol::from_name)
        .find(|proto| supported.contains(proto))
}

/// Terminal dimensions, JSON-encoded on the resize channel as `{"Width":W,"Height":H}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSize {
    /// Columns.
    #[serde(rename = "Width")]
    pub width: u16,
    /// Rows.
    #[serde(rename = "Height")]
    pub height: u16,
}

impl TerminalSize {
    /// Encode as the upstream JSON object.
    pub fn to_json(self) -> Bytes {
        Bytes::from(format!(
            "{{\"Width\":{},\"Height\":{}}}",
            self.width, self.height
        ))
    }

    /// Decode one JSON object.
    pub fn from_json(payload: &[u8]) -> Result<Self> {
        // Error::Json intentionally omits serde details to keep Error compact, Clone, and wire-safe.
        #[allow(clippy::map_err_ignore)]
        serde_json::from_slice(payload).map_err(|_| Error::Json)
    }

    /// Decode a SPDY resize stream chunk: upstream writes a sequence of concatenated JSON
    /// objects (Go `json.Encoder`). Returns all complete objects and the number of bytes
    /// consumed; a trailing partial object is left for the next chunk.
    pub fn decode_stream(buf: &[u8]) -> Result<(Vec<Self>, usize)> {
        let mut out = Vec::new();
        let mut iter = serde_json::Deserializer::from_slice(buf).into_iter::<Self>();
        loop {
            let offset = iter.byte_offset();
            match iter.next() {
                None => return Ok((out, buf.len())),
                Some(Ok(size)) => out.push(size),
                Some(Err(err)) if err.is_eof() => return Ok((out, offset)),
                Some(Err(_)) => return Err(Error::Json),
            }
        }
    }
}

/// Exec/attach options carried in the request query (`stdin=1&stdout=1&stderr=1&tty=1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamOptions {
    /// Stdin channel requested.
    pub stdin: bool,
    /// Stdout channel requested.
    pub stdout: bool,
    /// Stderr channel requested (always false with a TTY).
    pub stderr: bool,
    /// Allocate a TTY (enables resize).
    pub tty: bool,
}

impl StreamOptions {
    /// Whether `channel` is part of the exchange (`error` always is; `resize` only with a TTY).
    pub fn expects(self, channel: Channel) -> bool {
        match channel {
            Channel::Stdin => self.stdin,
            Channel::Stdout => self.stdout,
            Channel::Stderr => self.stderr && !self.tty,
            Channel::Error => true,
            Channel::Resize => self.tty,
        }
    }
}

/// One protocol-neutral event on a [`ChannelSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelMsg {
    /// Payload bytes on `stdin`, `stdout` or `stderr`.
    Data(Channel, Bytes),
    /// Half-close of a channel (SPDY `FLAG_FIN`, WebSocket v5 `[255, ch]`).
    Close(Channel),
    /// Terminal resize.
    Resize(TerminalSize),
    /// Raw error-channel payload: a JSON `metav1.Status` for v4+, plain text before.
    Status(Bytes),
}

/// One side of a bounded, protocol-neutral duplex of [`ChannelMsg`]s.
///
/// Memory is bounded by `capacity` messages; adapters chunk payloads to at most their
/// frame size, so a slow consumer exerts backpressure instead of growing the heap.
#[derive(Debug)]
pub struct ChannelSet {
    /// Messages to the other side.
    pub tx: mpsc::Sender<ChannelMsg>,
    /// Messages from the other side.
    pub rx: mpsc::Receiver<ChannelMsg>,
}

impl ChannelSet {
    /// Create two connected sides, each direction bounded to `capacity` messages.
    /// A `capacity` of 0 is treated as 1.
    pub fn pair(capacity: usize) -> (Self, Self) {
        let capacity = capacity.max(1);
        let (a_tx, b_rx) = mpsc::channel(capacity);
        let (b_tx, a_rx) = mpsc::channel(capacity);
        (Self { tx: a_tx, rx: a_rx }, Self { tx: b_tx, rx: b_rx })
    }
}

/// Error-channel helpers: a JSON `metav1.Status` for v4+, plain text for v1–v3.
pub mod status {
    use super::*;

    /// Largest error-channel payload a client accumulates before giving up; a status is
    /// a few hundred bytes, so this only stops a hostile peer from exhausting memory.
    pub const MAX_STATUS_BYTES: usize = 64 * 1024;

    /// `Status` reported when the command exits 0.
    pub fn success() -> Bytes {
        Bytes::from_static(br#"{"metadata":{},"status":"Success"}"#)
    }

    /// `Status` reported when the command exits non-zero (`reason: NonZeroExitCode`,
    /// `details.causes[0] = {reason: ExitCode, message: "<code>"}`), as kubelet does.
    pub fn exit_code(code: i32) -> Bytes {
        Bytes::from(format!(
            "{{\"metadata\":{{}},\"status\":\"Failure\",\"message\":\"command terminated with non-zero exit code: {code}\",\"reason\":\"NonZeroExitCode\",\"details\":{{\"causes\":[{{\"reason\":\"ExitCode\",\"message\":\"{code}\"}}]}}}}"
        ))
    }

    /// A generic failure `Status` with `message` (JSON-escaped).
    pub fn failure(message: &str) -> Bytes {
        let msg = serde_json::to_string(message).unwrap_or_else(|_| String::from("\"\""));
        Bytes::from(format!(
            "{{\"metadata\":{{}},\"status\":\"Failure\",\"message\":{msg},\"reason\":\"InternalError\"}}"
        ))
    }

    #[derive(Deserialize)]
    struct Wire {
        status: Option<String>,
        message: Option<String>,
        reason: Option<String>,
        details: Option<Details>,
    }
    #[derive(Deserialize)]
    struct Details {
        #[serde(default)]
        causes: Vec<Cause>,
    }
    #[derive(Deserialize)]
    struct Cause {
        reason: Option<String>,
        message: Option<String>,
    }

    /// Outcome decoded from an error-channel `Status`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Outcome {
        /// `status: Success`.
        Success,
        /// `reason: NonZeroExitCode` with the given code.
        ExitCode(i32),
        /// Any other failure, with its message.
        Failure(String),
    }

    /// Decode an error-channel payload received under `protocol`: JSON `Status` for
    /// v4+, otherwise upstream's plain-text message (empty means success).
    pub fn parse_for(protocol: StreamProtocol, payload: &[u8]) -> Result<Outcome> {
        if protocol.json_status() {
            return parse(payload);
        }
        if payload.is_empty() {
            return Ok(Outcome::Success);
        }
        Ok(Outcome::Failure(
            String::from_utf8_lossy(payload).into_owned(),
        ))
    }

    /// The error-channel bytes to send for `status` (a JSON `Status`, as the backend
    /// produces it) under `protocol`, or `None` when nothing is sent.
    ///
    /// v4+ carry the JSON verbatim. v1–v3 carry upstream kubelet's plain text: nothing on
    /// success, the `Status` message otherwise. A payload that is not a JSON `Status` is
    /// taken to be text already.
    pub fn encode_for(protocol: StreamProtocol, status: &Bytes) -> Option<Bytes> {
        if protocol.json_status() {
            return Some(status.clone());
        }
        match serde_json::from_slice::<Wire>(status) {
            Ok(wire) if wire.status.as_deref() == Some("Success") => None,
            Ok(wire) => Some(Bytes::from(
                wire.message
                    .filter(|m| !m.is_empty())
                    .or(wire.reason)
                    .unwrap_or_else(|| String::from("command failed")),
            )),
            Err(_) if status.is_empty() => None,
            Err(_) => Some(status.clone()),
        }
    }

    /// Decode a v4+ error-channel payload.
    pub fn parse(payload: &[u8]) -> Result<Outcome> {
        // Error::Json intentionally omits serde details to keep Error compact, Clone, and wire-safe.
        #[allow(clippy::map_err_ignore)]
        let wire: Wire = serde_json::from_slice(payload).map_err(|_| Error::Json)?;
        if wire.status.as_deref() == Some("Success") {
            return Ok(Outcome::Success);
        }
        if wire.reason.as_deref() == Some("NonZeroExitCode") {
            let code = wire
                .details
                .iter()
                .flat_map(|d| d.causes.iter())
                .find(|c| c.reason.as_deref() == Some("ExitCode"))
                .and_then(|c| c.message.as_deref()?.parse().ok());
            if let Some(code) = code {
                return Ok(Outcome::ExitCode(code));
            }
        }
        Ok(Outcome::Failure(wire.message.unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_follows_client_order() {
        let all = StreamProtocol::PREFERENCE;
        assert_eq!(
            negotiate(["v5.channel.k8s.io, v4.channel.k8s.io"], &all),
            Some(StreamProtocol::V5)
        );
        assert_eq!(
            negotiate(["v4.channel.k8s.io", "v5.channel.k8s.io"], &all),
            Some(StreamProtocol::V4)
        );
        assert_eq!(
            negotiate(
                ["v5.channel.k8s.io,v4.channel.k8s.io"],
                &[StreamProtocol::V4, StreamProtocol::V3]
            ),
            Some(StreamProtocol::V4)
        );
        assert_eq!(
            negotiate(["base64.channel.k8s.io", "channel.k8s.io"], &all),
            Some(StreamProtocol::V1)
        );
        assert_eq!(
            negotiate(["v3.channel.k8s.io"], &[StreamProtocol::V5]),
            None
        );
        assert!(StreamProtocol::V3.supports_resize() && !StreamProtocol::V2.supports_resize());
        assert!(StreamProtocol::V4.json_status() && !StreamProtocol::V3.json_status());
        assert!(StreamProtocol::V5.supports_close() && !StreamProtocol::V4.supports_close());
    }

    #[test]
    fn terminal_size_json_round_trip_and_stream() {
        let size = TerminalSize {
            width: 120,
            height: 40,
        };
        assert_eq!(&size.to_json()[..], br#"{"Width":120,"Height":40}"#);
        assert_eq!(TerminalSize::from_json(&size.to_json()).unwrap(), size);
        let (sizes, used) = TerminalSize::decode_stream(
            b"{\"Width\":1,\"Height\":2}\n{\"Width\":3,\"Height\":4}\n{\"Wid",
        )
        .unwrap();
        assert_eq!(
            sizes,
            vec![
                TerminalSize {
                    width: 1,
                    height: 2
                },
                TerminalSize {
                    width: 3,
                    height: 4
                }
            ]
        );
        assert_eq!(used, 45, "trailing partial object is left unconsumed");
    }

    #[test]
    fn status_round_trip() {
        use status::Outcome;
        assert_eq!(status::parse(&status::success()).unwrap(), Outcome::Success);
        assert_eq!(
            status::parse(&status::exit_code(42)).unwrap(),
            Outcome::ExitCode(42)
        );
        assert_eq!(
            status::parse(&status::failure("boom \"x\"")).unwrap(),
            Outcome::Failure("boom \"x\"".into())
        );
    }

    #[test]
    fn plain_text_status_for_v1_to_v3() {
        use status::{Outcome, encode_for, parse_for};
        for proto in [StreamProtocol::V1, StreamProtocol::V2, StreamProtocol::V3] {
            assert_eq!(encode_for(proto, &status::success()), None);
            let text = encode_for(proto, &status::exit_code(7)).unwrap();
            assert_eq!(&text[..], b"command terminated with non-zero exit code: 7");
            assert_eq!(
                parse_for(proto, &text).unwrap(),
                Outcome::Failure("command terminated with non-zero exit code: 7".into())
            );
            assert_eq!(
                encode_for(proto, &Bytes::from_static(b"raw text")).unwrap(),
                Bytes::from_static(b"raw text")
            );
            assert_eq!(parse_for(proto, b"").unwrap(), Outcome::Success);
        }
        for proto in [StreamProtocol::V4, StreamProtocol::V5] {
            let json = status::exit_code(7);
            assert_eq!(encode_for(proto, &json), Some(json.clone()));
            assert_eq!(parse_for(proto, &json).unwrap(), Outcome::ExitCode(7));
        }
    }

    #[test]
    fn spdy_never_offers_v5() {
        assert!(!StreamProtocol::SPDY_PREFERENCE.contains(&StreamProtocol::V5));
        assert!(
            StreamProtocol::SPDY_PREFERENCE
                .iter()
                .all(|p| p.supports_spdy())
        );
        assert!(!StreamProtocol::V5.supports_spdy());
        assert_eq!(
            negotiate(
                ["v5.channel.k8s.io, v4.channel.k8s.io"],
                &StreamProtocol::SPDY_PREFERENCE
            ),
            Some(StreamProtocol::V4)
        );
        assert_eq!(StreamProtocol::WEBSOCKET_PREFERENCE[0], StreamProtocol::V5);
        // A zero-capacity pair does not panic.
        let _ = ChannelSet::pair(0);
    }

    #[test]
    fn options_and_channel_mapping() {
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: true,
            tty: true,
        };
        assert!(!opts.expects(Channel::Stderr) && opts.expects(Channel::Resize));
        for ch in Channel::ALL {
            assert_eq!(Channel::from_u8(ch as u8), Some(ch));
            assert_eq!(Channel::from_stream_type(ch.stream_type()), Some(ch));
        }
        assert_eq!(Channel::from_u8(CLOSE_CHANNEL), None);
    }
}
