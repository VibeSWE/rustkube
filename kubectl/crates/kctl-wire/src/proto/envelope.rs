//! Kubernetes `k8s\0` `runtime.Unknown` protobuf envelope codec.

use kctl_dyndoc::ScratchBuf;

use crate::error::{WireError, WireErrorKind, err_cold};
use crate::proto::require_wire;
use crate::proto::wire::{ProtoReader, ProtoWriter, WireType, varint_len};

/// Four-byte magic prefix wrapping Kubernetes protobuf responses.
pub const K8S_MAGIC: &[u8; 4] = b"k8s\x00";

/// Borrowed `TypeMeta` (`apiVersion`, `kind`) of a Kubernetes object.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct TypeMetaRef<'a> {
    /// `apiVersion` string (empty when absent).
    pub api_version: &'a str,
    /// `kind` string (empty when absent).
    pub kind: &'a str,
}

const _: () = assert!(core::mem::size_of::<TypeMetaRef<'static>>() <= 32);

/// Borrowed `TypeMeta` alias.
pub type TypeMeta<'a> = TypeMetaRef<'a>;

/// Decoded `k8s\0` `runtime.Unknown` envelope with zero-copy slices into the input.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct K8sEnvelope<'a> {
    /// Embedded `TypeMeta` (`apiVersion`, `kind`).
    pub type_meta: TypeMetaRef<'a>,
    /// Raw serialized object payload (field 2).
    pub raw: &'a [u8],
    /// `contentEncoding` (field 3), typically empty.
    pub content_encoding: &'a str,
    /// `contentType` (field 4), e.g. `application/json`.
    pub content_type: &'a str,
}

const _: () = assert!(core::mem::size_of::<K8sEnvelope<'static>>() <= 96);

/// Alias matching the protobuf `runtime.Unknown` message name.
pub type UnknownEnvelope<'a> = K8sEnvelope<'a>;

impl<'a> K8sEnvelope<'a> {
    /// Returns the embedded `apiVersion`.
    #[must_use]
    pub const fn api_version(&self) -> &'a str {
        self.type_meta.api_version
    }

    /// Returns the embedded `kind`.
    #[must_use]
    pub const fn kind(&self) -> &'a str {
        self.type_meta.kind
    }
}

/// Decodes a `TypeMeta` protobuf message (`1: apiVersion`, `2: kind`).
///
/// # Errors
/// Returns a [`WireError`] on malformed protobuf fields or non-UTF-8 strings.
pub fn decode_type_meta(bytes: &[u8]) -> Result<TypeMetaRef<'_>, WireError> {
    let mut reader = ProtoReader::new(bytes);
    let mut api_version = "";
    let mut kind = "";
    while let Some((field, wire)) = reader.next_field()? {
        match field {
            1 => {
                require_wire(wire, WireType::LengthDelimited, reader.position())?;
                api_version = reader.read_string()?;
            }
            2 => {
                require_wire(wire, WireType::LengthDelimited, reader.position())?;
                kind = reader.read_string()?;
            }
            _ => reader.skip_field(wire)?,
        }
    }
    Ok(TypeMetaRef { api_version, kind })
}

/// Decodes a `k8s\0` protobuf envelope, borrowing all slices from `bytes`.
///
/// # Errors
/// Returns [`WireErrorKind::InvalidMagic`] when the `k8s\0` prefix is absent, or
/// another [`WireError`] for malformed protobuf fields.
pub fn decode_k8s_envelope(bytes: &[u8]) -> Result<K8sEnvelope<'_>, WireError> {
    let body = bytes.strip_prefix(K8S_MAGIC.as_slice()).ok_or_else(|| {
        err_cold(
            WireErrorKind::InvalidMagic,
            0,
            "missing k8s protobuf magic prefix `k8s\\0`",
        )
    })?;
    let mut reader = ProtoReader::new(body);
    let mut envelope = K8sEnvelope::default();
    while let Some((field, wire)) = reader.next_field()? {
        match field {
            1 => {
                require_wire(wire, WireType::LengthDelimited, reader.position())?;
                let meta = reader.read_bytes()?;
                envelope.type_meta = decode_type_meta(meta)?;
            }
            2 => {
                require_wire(wire, WireType::LengthDelimited, reader.position())?;
                envelope.raw = reader.read_bytes()?;
            }
            3 => {
                require_wire(wire, WireType::LengthDelimited, reader.position())?;
                envelope.content_encoding = reader.read_string()?;
            }
            4 => {
                require_wire(wire, WireType::LengthDelimited, reader.position())?;
                envelope.content_type = reader.read_string()?;
            }
            _ => reader.skip_field(wire)?,
        }
    }
    Ok(envelope)
}

fn checked_len(len: usize) -> Result<usize, WireError> {
    u32::try_from(len).map(|_| len).map_err(|_err| {
        err_cold(
            WireErrorKind::FrameTooLarge,
            len,
            "envelope field too large",
        )
    })
}

fn length_delimited_size(len: usize) -> Result<usize, WireError> {
    let len_u64 = u64::try_from(len)
        .map_err(|_err| err_cold(WireErrorKind::FrameTooLarge, len, "field length overflow"))?;
    len.checked_add(1)
        .and_then(|value| value.checked_add(varint_len(len_u64)))
        .ok_or_else(|| err_cold(WireErrorKind::FrameTooLarge, len, "field length overflow"))
}

/// Encodes a `k8s\0` protobuf envelope, appending to `out` without clearing it.
///
/// # Errors
/// Returns [`WireErrorKind::FrameTooLarge`] when a field length exceeds `u32::MAX`.
pub fn encode_k8s_envelope(
    api_version: &str,
    kind: &str,
    raw: &[u8],
    content_type: &str,
    out: &mut ScratchBuf,
) -> Result<(), WireError> {
    let api_len = checked_len(api_version.len())?;
    let kind_len = checked_len(kind.len())?;
    let _raw_len = checked_len(raw.len())?;
    let _content_len = checked_len(content_type.len())?;
    let meta_len = length_delimited_size(api_len)?
        .checked_add(length_delimited_size(kind_len)?)
        .ok_or_else(|| err_cold(WireErrorKind::FrameTooLarge, 0, "TypeMeta length overflow"))?;
    let meta_len_u64 = u64::try_from(meta_len)
        .map_err(|_err| err_cold(WireErrorKind::FrameTooLarge, meta_len, "TypeMeta too large"))?;

    out.push_bytes(K8S_MAGIC);
    let mut writer = ProtoWriter::new(out);
    writer.write_tag(1, WireType::LengthDelimited);
    writer.write_varint(meta_len_u64);
    writer.write_string_field(1, api_version);
    writer.write_string_field(2, kind);
    writer.write_bytes_field(2, raw);
    if !content_type.is_empty() {
        writer.write_string_field(4, content_type);
    }
    Ok(())
}
