//! Remotecommand (exec/attach) over SPDY/3.1: one SPDY stream per channel, identified
//! by the `streamtype` header, bridged to a protocol-neutral [`ChannelSet`].
//!
//! Only `v1`–`v4.channel.k8s.io` exist over SPDY ([`StreamProtocol::SPDY_PREFERENCE`]);
//! `v5` is WebSocket-only. The server accepts exactly the streams the request's
//! [`StreamOptions`] enable — an unrequested or duplicate `streamtype` is reset, also
//! when it arrives late, while [`ExecStreams::serve`] runs — and data flowing the wrong
//! way (client → server on stdout/stderr/error, server → client on stdin/resize) is
//! discarded, never surfaced or buffered. A peer resetting one stream only ends that
//! stream's pump; the other channels keep flowing.

use std::future::{Future, poll_fn};

use bytes::{Buf, BytesMut};
use tokio::sync::{mpsc, watch};

use super::frame::rst;
use super::headers::Headers;
use super::session::{Session, SpdyStream};
use crate::channel::{
    Channel, ChannelMsg, ChannelSet, StreamOptions, StreamProtocol, TerminalSize, status,
};
use crate::error::{Error, Result};
use crate::util::{join2, until_primary};

/// SPDY `streamtype` header (Go `v1.StreamType = "streamType"`, lowercased on the wire).
pub const STREAM_TYPE_HEADER: &str = "streamtype";

/// The per-channel SPDY streams of one exec/attach session.
#[derive(Debug, Default)]
pub struct ExecStreams {
    /// `streamType: stdin`
    pub stdin: Option<SpdyStream>,
    /// `streamType: stdout`
    pub stdout: Option<SpdyStream>,
    /// `streamType: stderr`
    pub stderr: Option<SpdyStream>,
    /// `streamType: error`
    pub error: Option<SpdyStream>,
    /// `streamType: resize` (v3+, TTY only)
    pub resize: Option<SpdyStream>,
    /// Negotiated protocol (`None` when assembled by hand: error payloads pass verbatim).
    protocol: Option<StreamProtocol>,
    /// Server side: the session the streams were accepted from, so [`ExecStreams::serve`]
    /// can refuse streams the client opens late.
    session: Option<Session>,
}

impl ExecStreams {
    fn slot(&mut self, channel: Channel) -> &mut Option<SpdyStream> {
        match channel {
            Channel::Stdin => &mut self.stdin,
            Channel::Stdout => &mut self.stdout,
            Channel::Stderr => &mut self.stderr,
            Channel::Error => &mut self.error,
            Channel::Resize => &mut self.resize,
        }
    }

    /// Whether `channel` is part of an exchange with `opts` under `protocol`.
    fn wanted(channel: Channel, opts: StreamOptions, protocol: StreamProtocol) -> bool {
        opts.expects(channel) && (channel != Channel::Resize || protocol.supports_resize())
    }

    fn complete(&mut self, opts: StreamOptions, protocol: StreamProtocol) -> bool {
        Channel::ALL
            .into_iter()
            .all(|ch| !Self::wanted(ch, opts, protocol) || self.slot(ch).is_some())
    }

    /// Negotiated protocol, when known.
    pub fn protocol(&self) -> Option<StreamProtocol> {
        self.protocol
    }

    /// Client side: create streams in client-go order (error, stdin, stdout, stderr,
    /// resize), each awaiting its `SYN_REPLY`. Fails with
    /// [`Error::UnsupportedProtocol`] for `v5` (WebSocket-only).
    pub async fn open(
        session: &Session,
        opts: StreamOptions,
        protocol: StreamProtocol,
    ) -> Result<Self> {
        if !protocol.supports_spdy() {
            return Err(Error::UnsupportedProtocol);
        }
        let mut streams = Self {
            protocol: Some(protocol),
            ..Self::default()
        };
        for ch in [
            Channel::Error,
            Channel::Stdin,
            Channel::Stdout,
            Channel::Stderr,
            Channel::Resize,
        ] {
            if Self::wanted(ch, opts, protocol) {
                let headers = Headers::new().with(STREAM_TYPE_HEADER, ch.stream_type());
                *streams.slot(ch) = Some(session.open_stream(headers, false).await?);
            }
        }
        Ok(streams)
    }

    /// Server side: accept and reply to streams until every channel `opts` requires is
    /// present. Streams with an unknown, unrequested (e.g. `stdin` when `opts.stdin` is
    /// false, `resize` without a TTY or before v3) or duplicate `streamtype` are reset
    /// with `PROTOCOL_ERROR`. Fails with [`Error::UnsupportedProtocol`] for `v5`.
    ///
    /// The returned streams keep a handle on `session`: [`ExecStreams::serve`] goes on
    /// accepting from it and resets every stream opened after this returns with
    /// `REFUSED_STREAM`, so the session must be dedicated to this exec exchange.
    pub async fn accept(
        session: &Session,
        opts: StreamOptions,
        protocol: StreamProtocol,
    ) -> Result<Self> {
        if !protocol.supports_spdy() {
            return Err(Error::UnsupportedProtocol);
        }
        let mut streams = Self {
            protocol: Some(protocol),
            session: Some(session.clone()),
            ..Self::default()
        };
        while !streams.complete(opts, protocol) {
            // PERF-ALLOW(unbounded-accept-loop): accepts <= 5 fixed SPDY exec channels on one already-accepted Session until complete() or ConnectionClosed.
            let stream = session.accept().await.ok_or(Error::ConnectionClosed)?;
            let channel = stream
                .headers()
                .get(STREAM_TYPE_HEADER)
                .and_then(Channel::from_stream_type)
                .filter(|&ch| Self::wanted(ch, opts, protocol));
            match channel {
                Some(ch) if streams.slot(ch).is_none() => {
                    stream.reply(&Headers::new(), false)?;
                    *streams.slot(ch) = Some(stream);
                }
                _ => stream.reset(rst::PROTOCOL_ERROR),
            }
        }
        Ok(streams)
    }

    /// Server-side pump: client stdin/resize → `set.tx`; `set.rx` stdout/stderr/status →
    /// client. Returns when `set.rx` ends (the backend finished), after FIN-closing every
    /// server→client stream. A `Status` message closes the error stream after writing
    /// (for v1–v3 it is rendered as upstream's plain-text message, see
    /// [`status::encode_for`]). Anything the client writes on stdout/stderr/error is
    /// discarded.
    ///
    /// For streams from [`ExecStreams::accept`], any stream the client opens while this
    /// runs (a late duplicate or unrequested `streamtype`) is reset at once with
    /// `REFUSED_STREAM` instead of waiting forever for a `SYN_REPLY`. Inbound pumps are
    /// independent: a reset of one stream (e.g. the client resetting stdout) never stops
    /// stdin or resize forwarding.
    pub async fn serve(self, set: ChannelSet) -> Result<()> {
        self.serve_inner(set, None).await
    }

    /// Like [`ExecStreams::serve`], delivering decoded [`TerminalSize`] resize events
    /// out-of-band on `resize_tx` so terminal resizes preempt backpressured stdin.
    pub async fn serve_with_resize(
        self,
        set: ChannelSet,
        resize_tx: watch::Sender<Option<TerminalSize>>,
    ) -> Result<()> {
        self.serve_inner(set, Some(resize_tx)).await
    }

    async fn serve_inner(
        self,
        set: ChannelSet,
        resize_tx: Option<watch::Sender<Option<TerminalSize>>>,
    ) -> Result<()> {
        let Self {
            stdin,
            stdout,
            stderr,
            error,
            resize,
            protocol,
            session,
        } = self;
        let ChannelSet { tx, mut rx } = set;
        let (stdout, stderr, error) = (stdout.as_ref(), stderr.as_ref(), error.as_ref());
        let outbound = async move {
            while let Some(msg) = rx.recv().await {
                match msg {
                    ChannelMsg::Data(Channel::Stdout, data) => send_opt(stdout, &data).await?,
                    ChannelMsg::Data(Channel::Stderr, data) => send_opt(stderr, &data).await?,
                    ChannelMsg::Status(payload) => {
                        let payload = match protocol {
                            Some(protocol) => status::encode_for(protocol, &payload),
                            None => Some(payload),
                        };
                        if let Some(payload) = payload {
                            send_opt(error, &payload).await?;
                        }
                        close_opt(error);
                    }
                    ChannelMsg::Close(ch) => close_opt(match ch {
                        Channel::Stdout => stdout,
                        Channel::Stderr => stderr,
                        Channel::Error => error,
                        _ => None,
                    }),
                    ChannelMsg::Data(..) | ChannelMsg::Resize(_) => {}
                }
            }
            for stream in [stdout, stderr, error] {
                close_opt(stream);
            }
            Ok(())
        };
        // Each inbound pump runs to its own end: one failing never cancels the others
        // (their outcomes are not reported anyway).
        let inbound = join2(
            Box::pin(join2(
                Box::pin(independent(pump_data_in(stdin, Channel::Stdin, tx.clone()))),
                Box::pin(independent(pump_resize_in(resize, tx, resize_tx))),
            )),
            Box::pin(join2(
                Box::pin(join2(
                    Box::pin(discard_in(stdout)),
                    Box::pin(join2(
                        Box::pin(discard_in(stderr)),
                        Box::pin(discard_in(error)),
                    )),
                )),
                Box::pin(refuse_late_streams(session)),
            )),
        );
        until_primary(Box::pin(outbound), inbound).await
    }

    /// Client-side pump: server stdout/stderr → `Data`, error stream (read to EOF, at
    /// most [`status::MAX_STATUS_BYTES`]) → one `Status`; `set.rx` stdin/close/resize →
    /// server. Returns when stdout, stderr and error have all ended. Anything the server
    /// writes on stdin/resize is discarded.
    ///
    /// The `Status` payload is raw: JSON for v4, plain text for v1–v3 (decode it with
    /// [`status::parse_for`]).
    pub async fn run_client(self, set: ChannelSet) -> Result<()> {
        let Self {
            stdin,
            stdout,
            stderr,
            mut error,
            resize,
            ..
        } = self;
        let ChannelSet { tx, mut rx } = set;
        let status_tx = tx.clone();
        let status = async move {
            let Some(stream) = error.as_mut() else {
                return Ok(());
            };
            let mut buf = BytesMut::new();
            while let Some(chunk) = stream.recv().await? {
                if buf.len() + chunk.len() > status::MAX_STATUS_BYTES {
                    stream.reset(rst::CANCEL);
                    return Err(Error::FrameTooLarge {
                        len: buf.len() + chunk.len(),
                        max: status::MAX_STATUS_BYTES,
                    });
                }
                buf.extend_from_slice(&chunk);
            }
            if !buf.is_empty() {
                // Local consumer may already have dropped the status receiver.
                drop(status_tx.send(ChannelMsg::Status(buf.freeze())).await);
            }
            Ok(())
        };
        let primary = join2(
            Box::pin(join2(
                Box::pin(pump_data_in(stdout, Channel::Stdout, tx.clone())),
                Box::pin(pump_data_in(stderr, Channel::Stderr, tx)),
            )),
            Box::pin(status),
        );
        let (stdin, resize) = (stdin.as_ref(), resize.as_ref());
        let outbound = async move {
            while let Some(msg) = rx.recv().await {
                match msg {
                    ChannelMsg::Data(Channel::Stdin, data) => send_opt(stdin, &data).await?,
                    ChannelMsg::Close(Channel::Stdin) => close_opt(stdin),
                    ChannelMsg::Resize(size) => {
                        // client-go writes with json.Encoder: object + '\n'.
                        let mut json = size.to_json().to_vec();
                        json.push(b'\n');
                        send_opt(resize, &json).await?;
                    }
                    _ => {}
                }
            }
            close_opt(stdin);
            Ok(())
        };
        let secondary = join2(
            Box::pin(outbound),
            Box::pin(join2(
                Box::pin(discard_in(stdin)),
                Box::pin(discard_in(resize)),
            )),
        );
        until_primary(primary, secondary).await
    }
}

async fn send_opt(stream: Option<&SpdyStream>, data: &[u8]) -> Result<()> {
    match stream {
        Some(stream) => stream.send(data).await,
        None => Ok(()),
    }
}

fn close_opt(stream: Option<&SpdyStream>) {
    if let Some(stream) = stream {
        // Best-effort FIN; stream or session may already be closed/reset.
        drop(stream.close());
    }
}

/// Read and drop whatever the peer sends on a stream that only flows the other way, so
/// it neither surfaces nor pins receive-window memory.
///
/// Ends with `Ok(())` at the peer's FIN *and* when the stream itself is reset or closed:
/// a stream-local reset (e.g. the client resetting stdout) must not cancel sibling pumps
/// such as stdin or resize. Only session-level failures are reported.
async fn discard_in(stream: Option<&SpdyStream>) -> Result<()> {
    let Some(stream) = stream else {
        return Ok(());
    };
    loop {
        match poll_fn(|cx| stream.poll_recv(cx)).await {
            Ok(Some(_)) => {}
            Ok(None) | Err(Error::StreamReset(_) | Error::StreamClosed) => return Ok(()),
            Err(err) => return Err(err),
        }
    }
}

/// Run `fut` to completion, swallowing its error so that it cannot short-circuit a
/// [`join2`] of sibling pumps.
async fn independent(fut: impl Future<Output = Result<()>>) -> Result<()> {
    // Intentionally swallow sibling pump errors so `join2` does not short-circuit.
    drop(fut.await);
    Ok(())
}

/// Keep accepting from an exec session after its streams are assembled, resetting every
/// late (duplicate or unrequested) stream with `REFUSED_STREAM` — otherwise the client
/// would wait forever for a `SYN_REPLY` and the stream would sit in the accept queue.
async fn refuse_late_streams(session: Option<Session>) -> Result<()> {
    let Some(session) = session else {
        return Ok(());
    };
    while let Some(stream) = session.accept().await {
        stream.reset(rst::REFUSED_STREAM);
    }
    Ok(())
}

/// Forward a stream's chunks as `Data(channel)` and its FIN as `Close(channel)`.
async fn pump_data_in(
    stream: Option<SpdyStream>,
    channel: Channel,
    tx: mpsc::Sender<ChannelMsg>,
) -> Result<()> {
    let Some(mut stream) = stream else {
        return Ok(());
    };
    while let Some(chunk) = stream.recv().await? {
        if tx.send(ChannelMsg::Data(channel, chunk)).await.is_err() {
            return Ok(());
        }
    }
    // Local consumer may already have dropped the channel receiver.
    drop(tx.send(ChannelMsg::Close(channel)).await);
    Ok(())
}

/// Decode the resize stream's concatenated JSON objects into `Resize` events.
async fn pump_resize_in(
    stream: Option<SpdyStream>,
    tx: mpsc::Sender<ChannelMsg>,
    resize_tx: Option<watch::Sender<Option<TerminalSize>>>,
) -> Result<()> {
    let Some(mut stream) = stream else {
        return Ok(());
    };
    let mut pending = BytesMut::new();
    while let Some(chunk) = stream.recv().await? {
        pending.extend_from_slice(&chunk);
        let (sizes, used) = TerminalSize::decode_stream(&pending)?;
        pending.advance(used);
        if pending.len() > 4096 {
            return Err(Error::Json);
        }
        for size in sizes {
            if let Some(ref rtx) = resize_tx {
                rtx.send_replace(Some(size));
            } else if tx.send(ChannelMsg::Resize(size)).await.is_err() {
                return Ok(());
            }
        }
    }
    Ok(())
}
