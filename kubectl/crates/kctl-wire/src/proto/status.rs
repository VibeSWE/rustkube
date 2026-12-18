//! `meta.k8s.io/v1` `Status` decoder for JSON and `k8s\0` protobuf.

use kctl_dyndoc::{DynDoc, NodeId};

use crate::error::WireError;
use crate::media::WireFormat;
use crate::proto::envelope::{K8sEnvelope, decode_k8s_envelope};
use crate::proto::json_util::{optional_i32, owned_field_str, parse_json_doc};
use crate::proto::require_wire;
use crate::proto::wire::{ProtoReader, WireType};

/// Decoded Kubernetes `meta.k8s.io/v1` `Status` object.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Status {
    /// `status` field (`Success` or `Failure`).
    pub status: String,
    /// Human-readable `message`.
    pub message: String,
    /// Machine-readable `reason`.
    pub reason: String,
    /// HTTP-style status `code` (0 when absent).
    pub code: i32,
    /// `retryAfterSeconds` advice, from the top level or `details`.
    pub retry_after_seconds: Option<i32>,
}

impl Status {
    /// Decodes a `Status` from JSON bytes.
    ///
    /// # Errors
    /// Returns a [`WireError`] on malformed JSON or schema violations.
    pub fn from_json(input: &[u8]) -> Result<Self, WireError> {
        let doc = parse_json_doc(input)?;
        Self::from_doc(&doc, doc.root())
    }

    /// Decodes a `Status` from a parsed [`DynDoc`] node.
    ///
    /// # Errors
    /// Returns a [`WireError`] when fields have unexpected types or ranges.
    pub fn from_doc(doc: &DynDoc, id: NodeId) -> Result<Self, WireError> {
        let status = owned_field_str(doc, id, "status");
        let message = owned_field_str(doc, id, "message");
        let reason = owned_field_str(doc, id, "reason");
        let code = optional_i32(doc, id, "code")?.unwrap_or(0);
        let mut retry_after_seconds = optional_i32(doc, id, "retryAfterSeconds")?;
        if retry_after_seconds.is_none() {
            if let Some(details) = doc.get_field(id, "details") {
                retry_after_seconds = optional_i32(doc, details, "retryAfterSeconds")?;
            }
        }
        Ok(Self {
            status,
            message,
            reason,
            code,
            retry_after_seconds,
        })
    }

    /// Decodes a `Status` from a `k8s\0` protobuf envelope or raw message.
    ///
    /// # Errors
    /// Returns a [`WireError`] on malformed protobuf fields.
    pub fn from_protobuf(input: &[u8]) -> Result<Self, WireError> {
        if input.starts_with(b"k8s\x00") {
            let envelope = decode_k8s_envelope(input)?;
            Self::from_envelope(&envelope)
        } else {
            Self::from_message(input)
        }
    }

    /// Decodes a `Status` whose protobuf payload is stored in an envelope.
    ///
    /// # Errors
    /// Returns a [`WireError`] on malformed protobuf fields.
    pub fn from_envelope(envelope: &K8sEnvelope<'_>) -> Result<Self, WireError> {
        Self::from_message(envelope.raw)
    }

    fn from_message(bytes: &[u8]) -> Result<Self, WireError> {
        let mut reader = ProtoReader::new(bytes);
        let mut status = Self::default();
        while let Some((field, wire)) = reader.next_field()? {
            match field {
                2 => {
                    require_wire(wire, WireType::LengthDelimited, reader.position())?;
                    reader.read_string()?.clone_into(&mut status.status);
                }
                3 => {
                    require_wire(wire, WireType::LengthDelimited, reader.position())?;
                    reader.read_string()?.clone_into(&mut status.message);
                }
                4 => {
                    require_wire(wire, WireType::LengthDelimited, reader.position())?;
                    reader.read_string()?.clone_into(&mut status.reason);
                }
                5 => {
                    require_wire(wire, WireType::LengthDelimited, reader.position())?;
                    let details = reader.read_bytes()?;
                    decode_status_details(details, &mut status)?;
                }
                6 => {
                    require_wire(wire, WireType::Varint, reader.position())?;
                    status.code = int32_from_varint(reader.read_varint()?);
                }
                7 => {
                    require_wire(wire, WireType::Varint, reader.position())?;
                    status.retry_after_seconds = Some(int32_from_varint(reader.read_varint()?));
                }
                _ => reader.skip_field(wire)?,
            }
        }
        Ok(status)
    }
}

fn decode_status_details(details: &[u8], status: &mut Status) -> Result<(), WireError> {
    let mut reader = ProtoReader::new(details);
    while let Some((field, wire)) = reader.next_field()? {
        if field == 6 {
            require_wire(wire, WireType::Varint, reader.position())?;
            status.retry_after_seconds = Some(int32_from_varint(reader.read_varint()?));
        } else {
            reader.skip_field(wire)?;
        }
    }
    Ok(())
}

fn int32_from_varint(raw: u64) -> i32 {
    let low = u32::try_from(raw & 0xffff_ffff).unwrap_or(0);
    i32::from_ne_bytes(low.to_ne_bytes())
}

/// Decodes a `Status` from JSON bytes.
///
/// # Errors
/// Returns a [`WireError`] on malformed JSON or schema violations.
pub fn decode_status_json(input: &[u8]) -> Result<Status, WireError> {
    Status::from_json(input)
}

/// Decodes a `Status` from `k8s\0` protobuf bytes (or a raw `Status` message).
///
/// # Errors
/// Returns a [`WireError`] on malformed protobuf fields.
pub fn decode_status_protobuf(input: &[u8]) -> Result<Status, WireError> {
    Status::from_protobuf(input)
}

/// Decodes a `Status` from an already-decoded [`K8sEnvelope`].
///
/// # Errors
/// Returns a [`WireError`] on malformed protobuf fields.
pub fn decode_status_envelope(envelope: &K8sEnvelope<'_>) -> Result<Status, WireError> {
    Status::from_envelope(envelope)
}

/// Decodes a `Status` using the selected [`WireFormat`].
///
/// # Errors
/// Returns a [`WireError`] on malformed input.
pub fn decode_status(input: &[u8], format: WireFormat) -> Result<Status, WireError> {
    match format {
        WireFormat::Json => decode_status_json(input),
        WireFormat::Protobuf => decode_status_protobuf(input),
    }
}
