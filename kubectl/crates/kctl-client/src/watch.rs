//! Streaming watch support over NDJSON and length-prefixed `k8s\0` protobuf frames.

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use kctl_dyndoc::{ParseLimits, parse_json};
use kctl_wire::watch::{JsonWatchDecoder, ProtoWatchDecoder};
use kctl_wire::{Status, WatchEventType, WireErrorKind, WireFormat};

use crate::error::{ClientError, ClientErrorKind, err_cold};

/// Options controlling a Kubernetes watch request.
#[derive(Clone, Debug)]
pub struct WatchOptions {
    /// Starting `resourceVersion` (`resourceVersion=`).
    pub resource_version: Option<String>,
    /// Label selector expression.
    pub label_selector: Option<String>,
    /// Field selector expression.
    pub field_selector: Option<String>,
    /// Request watch bookmarks (`allowWatchBookmarks=true`, default `true`).
    pub allow_watch_bookmarks: bool,
    /// Request KEP-3157 WatchList initial events (`sendInitialEvents=true`).
    pub send_initial_events: bool,
    /// Server-side watch timeout in seconds.
    pub timeout_seconds: Option<u32>,
    /// Request pretty-printed JSON.
    pub pretty: bool,
    /// Request a `meta.k8s.io/v1` `Table` response (JSON only).
    pub as_table: bool,
    /// Override `Accept` header.
    pub accept: Option<String>,
    /// Additional raw query parameters appended after standard options.
    pub extra_query: Vec<(String, String)>,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            resource_version: None,
            label_selector: None,
            field_selector: None,
            allow_watch_bookmarks: true,
            send_initial_events: false,
            timeout_seconds: None,
            pretty: false,
            as_table: false,
            accept: None,
            extra_query: Vec::new(),
        }
    }
}

/// One owned watch event decoded from a streaming response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchEvent {
    /// Event type (`ADDED`, `MODIFIED`, `DELETED`, `BOOKMARK`, `ERROR`).
    pub event_type: WatchEventType,
    /// Raw event object bytes (JSON object or protobuf `RawExtension.raw`).
    pub object: Bytes,
}

impl WatchEvent {
    /// Returns `true` for a Kubernetes `BOOKMARK` event.
    #[must_use]
    pub fn is_bookmark(&self) -> bool {
        self.event_type == WatchEventType::Bookmark
    }

    /// Returns `true` for the KEP-3157 bookmark marking the end of initial watch events.
    ///
    /// Kubernetes sets the `k8s.io/initial-events-end: "true"` annotation on this bookmark.
    #[must_use]
    pub fn is_initial_events_end(&self) -> bool {
        if !self.is_bookmark() {
            return false;
        }
        let payload = object_json_payload(&self.object);
        let Ok(doc) = parse_json(payload, ParseLimits::default()) else {
            return false;
        };
        let root = doc.root();
        let Some(metadata) = doc.get_field(root, "metadata") else {
            return false;
        };
        let Some(annotations) = doc.get_field(metadata, "annotations") else {
            return false;
        };
        let Some(value) = doc.get_field(annotations, "k8s.io/initial-events-end") else {
            return false;
        };
        doc.as_str(value) == Some("true")
    }

    /// Parses the object payload as JSON into a [`DynDoc`](kctl_dyndoc::DynDoc).
    ///
    /// # Errors
    /// Returns a [`ClientError`] when the payload is not valid JSON.
    pub fn json_doc(&self) -> Result<kctl_dyndoc::DynDoc, ClientError> {
        parse_json(object_json_payload(&self.object), ParseLimits::default())
            .map_err(ClientError::from)
    }

    /// Decodes the payload as a Kubernetes `Status` (for `ERROR` events).
    ///
    /// # Errors
    /// Returns a [`ClientError`] when the payload cannot be decoded as `Status`.
    pub fn status(&self) -> Result<Status, ClientError> {
        if self.object.starts_with(b"{") {
            return Status::from_json(&self.object).map_err(ClientError::from);
        }
        Status::from_protobuf(&self.object).map_err(ClientError::from)
    }
}

enum Decoder {
    Json(JsonWatchDecoder),
    Proto(ProtoWatchDecoder),
}

impl Decoder {
    fn next_frame(&mut self) -> Result<Option<(WatchEventType, &[u8])>, kctl_wire::WireError> {
        match self {
            Self::Json(decoder) => decoder
                .next_frame()
                .map(|frame| frame.map(|value| (value.event_type, value.object))),
            Self::Proto(decoder) => decoder
                .next_frame()
                .map(|frame| frame.map(|value| (value.event_type, value.object))),
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<(), kctl_wire::WireError> {
        match self {
            Self::Json(decoder) => decoder.feed(chunk),
            Self::Proto(decoder) => decoder.feed(chunk),
        }
    }

    fn finish(&mut self) -> Result<(), kctl_wire::WireError> {
        match self {
            Self::Json(decoder) => decoder.finish(),
            Self::Proto(decoder) => decoder.finish(),
        }
    }
}

/// Async stream of decoded Kubernetes watch events.
pub struct WatchStream {
    body: Incoming,
    decoder: Decoder,
    format: WireFormat,
    eof: bool,
    initial_events_completed: bool,
    last_resource_version: Option<String>,
}

impl std::fmt::Debug for WatchStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchStream")
            .field("format", &self.format)
            .field("eof", &self.eof)
            .field("initial_events_completed", &self.initial_events_completed)
            .finish()
    }
}

impl WatchStream {
    pub(crate) fn new(body: Incoming, format: WireFormat, max_frame_size: usize) -> Self {
        let decoder = match format {
            WireFormat::Json => {
                Decoder::Json(JsonWatchDecoder::with_max_frame_size(max_frame_size))
            }
            WireFormat::Protobuf => {
                Decoder::Proto(ProtoWatchDecoder::with_max_frame_size(max_frame_size))
            }
        };
        Self {
            body,
            decoder,
            format,
            eof: false,
            initial_events_completed: false,
            last_resource_version: None,
        }
    }

    /// Returns the negotiated watch wire format.
    #[must_use]
    pub const fn format(&self) -> WireFormat {
        self.format
    }

    /// Returns `true` once the KEP-3157 initial-events-end bookmark has been observed.
    #[must_use]
    pub const fn initial_events_completed(&self) -> bool {
        self.initial_events_completed
    }

    /// Returns the most recently observed object `resourceVersion`, when parsed.
    #[must_use]
    pub fn last_resource_version(&self) -> Option<&str> {
        self.last_resource_version.as_deref()
    }

    /// Reads the next watch event.
    ///
    /// Clean EOF returns `Ok(None)`. An in-stream `ERROR` event carrying a `Status` with
    /// code 410 (or reason `Expired`/`Gone`) is returned as a [`ClientErrorKind::Gone`] error.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for oversized/truncated frames, wire codec failures, body
    /// transport errors, or an expired watch (`410 Gone`).
    pub async fn next_event(&mut self) -> Result<Option<WatchEvent>, ClientError> {
        if self.eof {
            return Ok(None);
        }
        loop {
            let frame = self.next_frame()?;
            if let Some((event_type, bytes)) = frame {
                if let Some(version) = extract_resource_version(&bytes, self.format) {
                    self.last_resource_version = Some(version);
                }
                let event = WatchEvent {
                    event_type,
                    object: bytes,
                };
                if event.event_type == WatchEventType::Bookmark && event.is_initial_events_end() {
                    self.initial_events_completed = true;
                }
                if event.event_type == WatchEventType::Error {
                    if let Ok(status) = decode_watch_status(&event.object, self.format) {
                        if status.code == 410
                            || status.reason.eq_ignore_ascii_case("Gone")
                            || status.reason.eq_ignore_ascii_case("Expired")
                        {
                            return Err(ClientError::http_status(
                                ClientErrorKind::Gone,
                                410,
                                Some(status),
                                None,
                                "watch expired with 410 Gone".to_owned(),
                            ));
                        }
                    }
                }
                return Ok(Some(event));
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.decoder.feed(&data).map_err(map_wire_error)?;
                    }
                }
                Some(Err(err)) => {
                    return Err(err_cold(
                        ClientErrorKind::Http,
                        format!("watch stream body error: {err}"),
                    ));
                }
                None => {
                    self.decoder.finish().map_err(map_wire_error)?;
                    self.eof = true;
                    return Ok(None);
                }
            }
        }
    }

    fn next_frame(&mut self) -> Result<Option<(WatchEventType, Bytes)>, ClientError> {
        match self.decoder.next_frame() {
            Ok(Some((event_type, object))) => {
                Ok(Some((event_type, Bytes::copy_from_slice(object))))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(map_wire_error(err)),
        }
    }
}

fn object_json_payload(object: &[u8]) -> &[u8] {
    if object.starts_with(kctl_wire::K8S_MAGIC) {
        if let Ok(envelope) = kctl_wire::decode_k8s_envelope(object) {
            return envelope.raw;
        }
    }
    object
}

fn map_wire_error(err: kctl_wire::WireError) -> ClientError {
    match err.kind() {
        WireErrorKind::FrameTooLarge => {
            err_cold(ClientErrorKind::FrameTooLarge, err.detail().to_owned())
        }
        WireErrorKind::Truncated => err_cold(ClientErrorKind::Truncated, err.detail().to_owned()),
        _ => ClientError::from(err),
    }
}

fn decode_watch_status(object: &[u8], format: WireFormat) -> Result<Status, ClientError> {
    let primary = match format {
        WireFormat::Json => Status::from_json(object),
        WireFormat::Protobuf => Status::from_protobuf(object),
    };
    match primary {
        Ok(status) => Ok(status),
        Err(_) => {
            if object.starts_with(b"{") {
                Status::from_json(object).map_err(ClientError::from)
            } else {
                Status::from_protobuf(object).map_err(ClientError::from)
            }
        }
    }
}

fn extract_resource_version(object: &[u8], format: WireFormat) -> Option<String> {
    match format {
        WireFormat::Json => {
            let doc = parse_json(object, ParseLimits::default()).ok()?;
            let root = doc.root();
            let metadata = doc.get_field(root, "metadata")?;
            let version = doc.get_field(metadata, "resourceVersion")?;
            doc.as_str(version).map(str::to_owned)
        }
        WireFormat::Protobuf => {
            let envelope = kctl_wire::decode_k8s_envelope(object).ok()?;
            if envelope.raw.first() == Some(&b'{') {
                let doc = parse_json(envelope.raw, ParseLimits::default()).ok()?;
                let root = doc.root();
                let metadata = doc.get_field(root, "metadata")?;
                let version = doc.get_field(metadata, "resourceVersion")?;
                doc.as_str(version).map(str::to_owned)
            } else {
                None
            }
        }
    }
}
