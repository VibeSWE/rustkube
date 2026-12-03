//! Remotecommand (exec/attach) over SPDY/3.1: one SPDY stream per channel, identified
//! by the `streamtype` header, bridged to a protocol-neutral [`ChannelSet`].

use bytes::BytesMut;
use tokio::sync::mpsc;

use super::headers::Headers;
use super::session::{Session, SpdyStream};
use crate::channel::{
    Channel, ChannelMsg, ChannelSet, StreamOptions, StreamProtocol, TerminalSize,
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

    fn complete(&mut self, opts: StreamOptions, protocol: StreamProtocol) -> bool {
        Channel::ALL.into_iter().all(|ch| {
            let wanted = opts.expects(ch) && (ch != Channel::Resize || protocol.supports_resize());
            !wanted || self.slot(ch).is_some()
        })
    }

    /// Client side: create streams in client-go order (error, stdin, stdout, stderr,
    /// resize), each awaiting its `SYN_REPLY`.
    pub async fn open(
        session: &Session,
        opts: StreamOptions,
        protocol: StreamProtocol,
    ) -> Result<Self> {
        let mut streams = Self::default();
        for ch in [
            Channel::Error,
            Channel::Stdin,
            Channel::Stdout,
            Channel::Stderr,
            Channel::Resize,
        ] {
            if opts.expects(ch) && (ch != Channel::Resize || protocol.supports_resize()) {
                let headers = Headers::new().with(STREAM_TYPE_HEADER, ch.stream_type());
                *streams.slot(ch) = Some(session.open_stream(headers, false).await?);
            }
        }
        Ok(streams)
    }

    /// Server side: accept and reply to streams until every channel `opts` requires is
    /// present. Streams with an unknown or duplicate `streamtype` are reset.
    pub async fn accept(
        session: &Session,
        opts: StreamOptions,
        protocol: StreamProtocol,
    ) -> Result<Self> {
        let mut streams = Self::default();
        while !streams.complete(opts, protocol) {
            let stream = session.accept().await.ok_or(Error::ConnectionClosed)?;
            let channel = stream
                .headers()
                .get(STREAM_TYPE_HEADER)
                .and_then(Channel::from_stream_type);
            match channel {
                Some(ch) if streams.slot(ch).is_none() => {
                    stream.reply(&Headers::new(), false)?;
                    *streams.slot(ch) = Some(stream);
                }
                _ => stream.reset(super::frame::rst::PROTOCOL_ERROR),
            }
        }
        Ok(streams)
    }

    /// Server-side pump: client stdin/resize → `set.tx`; `set.rx` stdout/stderr/status →
    /// client. Returns when `set.rx` ends (the backend finished), after FIN-closing every
    /// server→client stream. A `Status` message closes the error stream after writing.
    pub async fn serve(self, set: ChannelSet) -> Result<()> {
        let Self {
            stdin,
            stdout,
            stderr,
            error,
            resize,
        } = self;
        let ChannelSet { tx, mut rx } = set;
        let outbound = async move {
            while let Some(msg) = rx.recv().await {
                match msg {
                    ChannelMsg::Data(Channel::Stdout, data) => {
                        send_opt(stdout.as_ref(), &data).await?
                    }
                    ChannelMsg::Data(Channel::Stderr, data) => {
                        send_opt(stderr.as_ref(), &data).await?
                    }
                    ChannelMsg::Status(status) => {
                        send_opt(error.as_ref(), &status).await?;
                        close_opt(error.as_ref());
                    }
                    ChannelMsg::Close(ch) => close_opt(match ch {
                        Channel::Stdout => stdout.as_ref(),
                        Channel::Stderr => stderr.as_ref(),
                        Channel::Error => error.as_ref(),
                        _ => None,
                    }),
                    ChannelMsg::Data(..) | ChannelMsg::Resize(_) => {}
                }
            }
            for stream in [&stdout, &stderr, &error] {
                close_opt(stream.as_ref());
            }
            Ok(())
        };
        let inbound = join2(
            Box::pin(pump_data_in(stdin, Channel::Stdin, tx.clone())),
            Box::pin(pump_resize_in(resize, tx)),
        );
        until_primary(Box::pin(outbound), inbound).await
    }

    /// Client-side pump: server stdout/stderr → `Data`, error stream (read to EOF) →
    /// one `Status`; `set.rx` stdin/close/resize → server. Returns when stdout, stderr and
    /// error have all ended.
    pub async fn run_client(self, set: ChannelSet) -> Result<()> {
        let Self {
            stdin,
            stdout,
            stderr,
            mut error,
            resize,
        } = self;
        let ChannelSet { tx, mut rx } = set;
        let status_tx = tx.clone();
        let status = async move {
            let Some(stream) = error.as_mut() else {
                return Ok(());
            };
            let mut buf = BytesMut::new();
            while let Some(chunk) = stream.recv().await? {
                buf.extend_from_slice(&chunk);
            }
            if !buf.is_empty() {
                let _ = status_tx.send(ChannelMsg::Status(buf.freeze())).await;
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
        let outbound = async move {
            while let Some(msg) = rx.recv().await {
                match msg {
                    ChannelMsg::Data(Channel::Stdin, data) => {
                        send_opt(stdin.as_ref(), &data).await?
                    }
                    ChannelMsg::Close(Channel::Stdin) => close_opt(stdin.as_ref()),
                    ChannelMsg::Resize(size) => {
                        // client-go writes with json.Encoder: object + '\n'.
                        let mut json = size.to_json().to_vec();
                        json.push(b'\n');
                        send_opt(resize.as_ref(), &json).await?;
                    }
                    _ => {}
                }
            }
            close_opt(stdin.as_ref());
            Ok(())
        };
        until_primary(primary, Box::pin(outbound)).await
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
        let _ = stream.close();
    }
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
    let _ = tx.send(ChannelMsg::Close(channel)).await;
    Ok(())
}

/// Decode the resize stream's concatenated JSON objects into `Resize` events.
async fn pump_resize_in(stream: Option<SpdyStream>, tx: mpsc::Sender<ChannelMsg>) -> Result<()> {
    let Some(mut stream) = stream else {
        return Ok(());
    };
    let mut pending = BytesMut::new();
    while let Some(chunk) = stream.recv().await? {
        pending.extend_from_slice(&chunk);
        let (sizes, used) = TerminalSize::decode_stream(&pending)?;
        let _ = pending.split_to(used);
        if pending.len() > 4096 {
            return Err(Error::Json);
        }
        for size in sizes {
            if tx.send(ChannelMsg::Resize(size)).await.is_err() {
                return Ok(());
            }
        }
    }
    Ok(())
}
