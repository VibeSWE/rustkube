//! `portforward.k8s.io` over SPDY/3.1.
//!
//! Per forwarded connection the client opens two streams sharing a `requestid`:
//! an **error** stream (`streamtype: error`, client immediately half-closes it) and a
//! **data** stream (`streamtype: data`), both carrying `port`. The server pairs them by
//! `requestid`, dials the port, splices the data stream and writes any dial/copy error as
//! text on the error stream before closing it.

use std::collections::HashMap;

use super::exec::STREAM_TYPE_HEADER;
use super::frame::rst;
use super::headers::Headers;
use super::session::{Session, SpdyStream};
use crate::error::{Error, Result};

/// `X-Stream-Protocol-Version` for SPDY port-forward.
pub const PROTOCOL_V1: &str = "portforward.k8s.io";
/// `port` header.
pub const PORT_HEADER: &str = "port";
/// `requestid` header (Go `requestID`, lowercased on the wire).
pub const REQUEST_ID_HEADER: &str = "requestid";

/// Port-forward stream role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// `streamtype: data`
    Data,
    /// `streamtype: error`
    Error,
}

impl StreamKind {
    /// Header value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Error => "error",
        }
    }
}

/// Headers for one port-forward stream, as kubectl sends them. Fails if `request_id`
/// is not a valid header value (e.g. contains NUL).
pub fn stream_headers(kind: StreamKind, port: u16, request_id: &str) -> Result<Headers> {
    let mut headers = Headers::new()
        .with(STREAM_TYPE_HEADER, kind.as_str())
        .with(PORT_HEADER, &port.to_string());
    headers.insert(REQUEST_ID_HEADER, request_id)?;
    Ok(headers)
}

/// A paired (data, error) stream set for one forwarded connection.
#[derive(Debug)]
pub struct PortForwardStreams {
    /// Remote port.
    pub port: u16,
    /// Pairing key.
    pub request_id: String,
    /// Bidirectional byte stream to the port.
    pub data: SpdyStream,
    /// Server → client error text.
    pub error: SpdyStream,
}

/// Client side: open the error stream (and half-close it, like kubectl), then the data stream.
pub async fn open(session: &Session, port: u16, request_id: &str) -> Result<PortForwardStreams> {
    let error_headers = stream_headers(StreamKind::Error, port, request_id)?;
    let data_headers = stream_headers(StreamKind::Data, port, request_id)?;
    let error = session.open_stream(error_headers, false).await?;
    error.close()?;
    let data = session.open_stream(data_headers, false).await?;
    Ok(PortForwardStreams {
        port,
        request_id: request_id.to_owned(),
        data,
        error,
    })
}

#[derive(Debug, Default)]
struct Partial {
    port: u16,
    data: Option<SpdyStream>,
    error: Option<SpdyStream>,
}

/// Server side: pairs accepted streams into [`PortForwardStreams`].
///
/// Bounded: at most `max_pending` half-formed pairs are held; beyond that new streams are
/// refused. Every accepted stream is replied to immediately (client-go waits for the
/// `SYN_REPLY` before creating the next stream).
#[derive(Debug)]
pub struct PortForwardPairer {
    pending: HashMap<String, Partial>,
    max_pending: usize,
}

impl PortForwardPairer {
    /// New pairer holding at most `max_pending` incomplete pairs.
    pub fn new(max_pending: usize) -> Self {
        Self {
            pending: HashMap::new(),
            max_pending,
        }
    }

    /// Number of incomplete pairs.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Feed one accepted stream; returns a pair once both halves arrived. Invalid streams
    /// are reset and reported as errors (the session continues).
    pub fn push(&mut self, stream: SpdyStream) -> Result<Option<PortForwardStreams>> {
        let headers = stream.headers();
        let kind = match headers.get(STREAM_TYPE_HEADER) {
            Some("data") => StreamKind::Data,
            Some("error") => StreamKind::Error,
            _ => return reject(&stream, "port-forward stream with invalid streamtype"),
        };
        let Some(port) = headers
            .get(PORT_HEADER)
            .and_then(|p| p.trim().parse::<u16>().ok())
        else {
            return reject(&stream, "port-forward stream with invalid port");
        };
        let request_id = match headers.get(REQUEST_ID_HEADER) {
            Some(id) if !id.is_empty() => id.to_owned(),
            // Pre-requestID clients (kubelet's best-effort fallback): the error stream
            // precedes the data stream by one id step.
            _ => match kind {
                StreamKind::Error => stream.id().to_string(),
                StreamKind::Data => stream.id().saturating_sub(2).to_string(),
            },
        };
        if !self.pending.contains_key(&request_id) && self.pending.len() >= self.max_pending {
            stream.reset(rst::REFUSED_STREAM);
            return Err(Error::Protocol("too many pending port-forward requests"));
        }
        stream.reply(&Headers::new(), false)?;
        let entry = self
            .pending
            .entry(request_id.clone())
            .or_insert_with(|| Partial {
                port,
                ..Partial::default()
            });
        if entry.port != port {
            return reject(&stream, "port-forward pair disagrees on port");
        }
        let slot = match kind {
            StreamKind::Data => &mut entry.data,
            StreamKind::Error => &mut entry.error,
        };
        if slot.is_some() {
            return reject(&stream, "duplicate port-forward stream");
        }
        *slot = Some(stream);
        if entry.data.is_some() && entry.error.is_some() {
            let Some(Partial {
                port,
                data: Some(data),
                error: Some(error),
            }) = self.pending.remove(&request_id)
            else {
                return Err(Error::Protocol("port-forward pairing state"));
            };
            return Ok(Some(PortForwardStreams {
                port,
                request_id,
                data,
                error,
            }));
        }
        Ok(None)
    }
}

fn reject(stream: &SpdyStream, why: &'static str) -> Result<Option<PortForwardStreams>> {
    stream.reset(rst::PROTOCOL_ERROR);
    Err(Error::Protocol(why))
}
