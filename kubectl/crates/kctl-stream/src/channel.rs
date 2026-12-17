//! Kubernetes channel protocol constants, channel ids, resize frames, and
//! error-channel `Status` decoding.

use kctl_dyndoc::{DynDoc, ParseLimits, ScratchBuf, parse_json};
use kctl_wire::Status;

use crate::error::{StreamError, StreamErrorKind, err_cold};

/// Preferred Kubernetes remotecommand/exec channel subprotocols (newest first).
pub const CHANNEL_SUBPROTOCOLS: &[&str] = &[
    "v5.channel.k8s.io",
    "v4.channel.k8s.io",
    "v3.channel.k8s.io",
    "v2.channel.k8s.io",
    "channel.k8s.io",
];

/// Modern Kubernetes channel subprotocol (`v5.channel.k8s.io`).
pub const SUBPROTOCOL_V5: &str = "v5.channel.k8s.io";
/// Kubernetes channel subprotocol with error channel (`v4.channel.k8s.io`).
pub const SUBPROTOCOL_V4: &str = "v4.channel.k8s.io";
/// Kubernetes channel subprotocol with close channel (`v3.channel.k8s.io`).
pub const SUBPROTOCOL_V3: &str = "v3.channel.k8s.io";
/// Early Kubernetes channel subprotocol (`v2.channel.k8s.io`).
pub const SUBPROTOCOL_V2: &str = "v2.channel.k8s.io";
/// Legacy Kubernetes channel subprotocol (`channel.k8s.io`).
pub const SUBPROTOCOL_V1: &str = "channel.k8s.io";
/// Preferred Kubernetes port-forward subprotocols (newest first).
pub const PORT_FORWARD_SUBPROTOCOLS: &[&str] = &["v4.channel.k8s.io", "SPDY/3.1"];
/// SPDY/3.1 port-forward subprotocol token.
pub const SUBPROTOCOL_SPDY_3_1: &str = "SPDY/3.1";

/// Kubernetes channel multiplexing byte (v5 adds `Close = 255`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ChannelId {
    /// Container/process standard input (`0`).
    Stdin = 0,
    /// Standard output (`1`).
    Stdout = 1,
    /// Standard error (`2`).
    Stderr = 2,
    /// Error channel carrying a JSON `Status` or error text (`3`).
    Error = 3,
    /// Terminal resize channel (`4`).
    Resize = 4,
    /// v5 close channel carrying a JSON status payload (`255`).
    Close = 255,
}

const _: () = assert!(core::mem::size_of::<ChannelId>() <= 1);

impl ChannelId {
    /// Returns the wire channel byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a wire channel byte.
    ///
    /// # Errors
    /// Returns [`StreamErrorKind::InvalidChannel`] for unknown channel bytes.
    pub fn from_u8(byte: u8) -> Result<Self, StreamError> {
        match byte {
            0 => Ok(Self::Stdin),
            1 => Ok(Self::Stdout),
            2 => Ok(Self::Stderr),
            3 => Ok(Self::Error),
            4 => Ok(Self::Resize),
            255 => Ok(Self::Close),
            _ => Err(err_cold(
                StreamErrorKind::InvalidChannel,
                0,
                "unknown Kubernetes channel byte",
            )),
        }
    }
}

/// Terminal resize event carried on [`ChannelId::Resize`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct ResizeEvent {
    /// Terminal width in columns.
    pub width: u16,
    /// Terminal height in rows.
    pub height: u16,
}

const _: () = assert!(core::mem::size_of::<ResizeEvent>() <= 4);

/// Appends a v5 resize channel frame: `[4, b'{"Width":W,"Height":H}']`.
pub fn encode_resize_frame(event: ResizeEvent, out: &mut ScratchBuf) {
    out.push_byte(ChannelId::Resize.as_u8());
    out.push_bytes(br#"{"Width":"#);
    push_u16_decimal(event.width, out);
    out.push_bytes(br#","Height":"#);
    push_u16_decimal(event.height, out);
    out.push_byte(b'}');
}

/// Decodes a full resize channel frame (leading channel byte `4` plus JSON).
///
/// # Errors
/// Returns [`StreamErrorKind::InvalidChannel`] when the frame is not on the
/// resize channel, or [`StreamErrorKind::InvalidResize`] when its JSON lacks
/// valid `Width`/`Height` integer fields.
pub fn decode_resize_frame(frame: &[u8]) -> Result<ResizeEvent, StreamError> {
    let Some(&channel) = frame.first() else {
        return Err(err_cold(
            StreamErrorKind::Truncated,
            0,
            "empty resize channel frame",
        ));
    };
    if channel != ChannelId::Resize.as_u8() {
        return Err(err_cold(
            StreamErrorKind::InvalidChannel,
            0,
            "resize frame does not start with channel 4",
        ));
    }
    let payload = frame.get(1..).unwrap_or(&[]);
    let doc = parse_json_doc(payload, StreamErrorKind::InvalidResize)?;
    let width = doc_u16_field(&doc, "Width")?;
    let height = doc_u16_field(&doc, "Height")?;
    Ok(ResizeEvent { width, height })
}

/// Decodes an error-channel JSON payload into a Kubernetes [`Status`].
///
/// # Errors
/// Returns [`StreamErrorKind::InvalidJson`] or [`StreamErrorKind::InvalidStatus`]
/// when the payload is not a valid `Status` object.
pub fn decode_error_channel_status(payload: &[u8]) -> Result<Status, StreamError> {
    let doc = parse_json_doc(payload, StreamErrorKind::InvalidJson)?;
    Status::from_doc(&doc, doc.root()).map_err(|error| {
        err_cold(
            StreamErrorKind::InvalidStatus,
            0,
            format!("malformed Status payload: {}", error.detail()),
        )
    })
}

/// Extracts the container exit code from a `Status` payload's `details.causes`
/// entry whose `reason` is `"ExitCode"`.
///
/// # Errors
/// Returns [`StreamErrorKind::InvalidJson`] when the payload is not valid JSON.
pub fn decode_error_channel_exit_code(payload: &[u8]) -> Result<Option<i32>, StreamError> {
    let doc = parse_json_doc(payload, StreamErrorKind::InvalidJson)?;
    Ok(status_exit_code(&doc))
}

pub(crate) fn parse_json_doc(input: &[u8], kind: StreamErrorKind) -> Result<DynDoc, StreamError> {
    parse_json(input, ParseLimits::default()).map_err(|error| {
        err_cold(
            kind,
            0,
            format!("JSON decode failure ({}): {}", error.kind(), error.detail()),
        )
    })
}

fn status_exit_code(doc: &DynDoc) -> Option<i32> {
    let root = doc.root();
    let details = doc.get_field(root, "details")?;
    let causes = doc.get_field(details, "causes")?;
    for &cause in doc.array(causes)? {
        let Some(reason) = doc.get_field(cause, "reason") else {
            continue;
        };
        if doc.as_str(reason) != Some("ExitCode") {
            continue;
        }
        let message = doc.get_field(cause, "message")?;
        let text = doc.as_str(message)?;
        if let Ok(code) = text.trim().parse::<i32>() {
            return Some(code);
        }
    }
    None
}

fn doc_u16_field(doc: &DynDoc, key: &str) -> Result<u16, StreamError> {
    let root = doc.root();
    let Some(value) = doc.get_field(root, key) else {
        return Err(err_cold(
            StreamErrorKind::InvalidResize,
            0,
            "resize frame is missing a dimension field",
        ));
    };
    let Some(int) = doc.as_i64(value) else {
        return Err(err_cold(
            StreamErrorKind::InvalidResize,
            0,
            "resize dimension is not an integer",
        ));
    };
    u16::try_from(int).map_err(|_error| {
        err_cold(
            StreamErrorKind::InvalidResize,
            0,
            "resize dimension is outside u16 range",
        )
    })
}

fn push_u16_decimal(value: u16, out: &mut ScratchBuf) {
    let mut digits = [0u8; 5];
    let mut remaining = value;
    let mut len = 0usize;
    loop {
        let digit = u8::try_from(remaining % 10).unwrap_or(0);
        remaining /= 10;
        if let Some(slot) = digits.get_mut(len) {
            *slot = b'0'.saturating_add(digit);
            len = len.saturating_add(1);
        }
        if remaining == 0 {
            break;
        }
    }
    for slot in digits.iter().take(len).rev() {
        out.push_byte(*slot);
    }
}
