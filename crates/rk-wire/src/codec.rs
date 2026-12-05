//! Format dispatch: one entry point per direction keyed by [`WireFormat`].
//!
//! Byte-exact with upstream's serializers:
//!
//! * JSON (`json.Serializer`): compact output is `json.NewEncoder(w).Encode`
//!   (trailing `"\n"`); pretty output is `json.MarshalIndent(obj, "", "  ")`
//!   (no trailing newline).
//! * Protobuf (`protobuf.Serializer`): the `k8s\0` envelope
//!   ([`crate::protobuf::encode_protobuf`]).
//! * YAML / CBOR are recognised by negotiation but not served by this kernel:
//!   they fail with [`WireErrorKind::NotAcceptable`] (encode) or
//!   [`WireErrorKind::UnsupportedMediaType`] (decode).

use rk_api_meta::schema::Message;

use crate::error::{WireError, WireErrorKind, err};
use crate::json::{DecodeOptions, decode_json, encode_json, encode_json_pretty};
use crate::media::{MEDIA_TYPE_JSON, MEDIA_TYPE_PROTOBUF, WireFormat};
use crate::protobuf::{decode_protobuf, encode_protobuf};
use crate::scratch::ScratchBuf;

#[cold]
#[inline(never)]
fn unserved(format: WireFormat, decode: bool) -> WireError {
    let accepted = [MEDIA_TYPE_JSON, MEDIA_TYPE_PROTOBUF].join(", ");
    if decode {
        err(
            WireErrorKind::UnsupportedMediaType,
            format!(
                "the body of the request was in an unknown format - accepted media types include: {accepted}"
            ),
        )
    } else {
        err(
            WireErrorKind::NotAcceptable,
            format!(
                "{} is not served; only the following media types are accepted: {accepted}",
                format.media_type()
            ),
        )
    }
}

/// Serialises `m` in `format` into `out` (appending). `tmp` is the scratch
/// space for pretty JSON; it is reset before use.
pub fn encode<M: Message>(
    m: &M,
    format: WireFormat,
    pretty: bool,
    out: &mut Vec<u8>,
    tmp: &mut ScratchBuf,
) -> Result<(), WireError> {
    match format {
        WireFormat::Json if pretty => encode_json_pretty(m, out, tmp),
        WireFormat::Json => {
            encode_json(m, out)?;
            out.push(b'\n');
            Ok(())
        }
        WireFormat::Protobuf => encode_protobuf(m, out),
        WireFormat::Yaml | WireFormat::Cbor => Err(unserved(format, false)),
    }
}

/// Deserialises a request body of `format` into a new `M`. JSON field
/// diagnostics under [`crate::url::FieldValidation::Warn`] are appended to
/// `warnings` (protobuf has no unknown-field diagnostics, like upstream).
pub fn decode<M: Message>(
    raw: &[u8],
    format: WireFormat,
    opts: &DecodeOptions,
    warnings: &mut Vec<String>,
) -> Result<M, WireError> {
    match format {
        WireFormat::Json => decode_json(raw, opts, warnings),
        WireFormat::Protobuf => decode_protobuf(raw, opts),
        WireFormat::Yaml | WireFormat::Cbor => Err(unserved(format, true)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{Status, TypeMeta};

    #[test]
    fn dispatches_by_format() {
        let s = Status {
            type_meta: TypeMeta::new("v1", "Status"),
            code: 200,
            ..Status::default()
        };
        let mut tmp = ScratchBuf::new();
        let mut out = Vec::new();
        encode(&s, WireFormat::Json, false, &mut out, &mut tmp).unwrap();
        assert!(out.ends_with(b"}\n"));
        let mut w = Vec::new();
        let back: Status =
            decode(&out, WireFormat::Json, &DecodeOptions::default(), &mut w).unwrap();
        assert_eq!(back, s);
        out.clear();
        encode(&s, WireFormat::Json, true, &mut out, &mut tmp).unwrap();
        assert!(out.starts_with(b"{\n  \"kind\": \"Status\""));
        assert!(out.ends_with(b"}"));
        out.clear();
        encode(&s, WireFormat::Protobuf, false, &mut out, &mut tmp).unwrap();
        let back: Status = decode(
            &out,
            WireFormat::Protobuf,
            &DecodeOptions::default(),
            &mut w,
        )
        .unwrap();
        assert_eq!(back, s);
        let e = encode(&s, WireFormat::Yaml, false, &mut out, &mut tmp).unwrap_err();
        assert_eq!(e.http_status(), 406);
        let e =
            decode::<Status>(b"", WireFormat::Cbor, &DecodeOptions::default(), &mut w).unwrap_err();
        assert_eq!(e.http_status(), 415);
    }
}
