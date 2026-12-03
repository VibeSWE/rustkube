//! `application/vnd.kubernetes.protobuf`: 4-byte `k8s\0` magic + `runtime.Unknown`.
//!
//! ```text
//! Unknown { typeMeta(1): runtime.TypeMeta{ apiVersion(1), kind(2) },
//!           raw(2): <object body>, contentEncoding(3): "", contentType(4): "" }
//! ```
//! Exactly what `protobuf.Serializer.Encode` writes via `Unknown.NestedMarshalTo`; the body
//! is written straight into the envelope (no intermediate buffer).
//!
//! Decoding follows `protobuf.Serializer.Decode`: the generated `Unknown.Unmarshal` (wire
//! types checked per field, unknown fields of any wire type skipped, so newer envelopes with
//! extra fields still decode), `copyKindDefaults` from an optional default GVK, the
//! missing-kind / missing-version checks, then `Reset()` of the destination before the body
//! is unmarshalled into it.

use crate::model::{self, Object};
use crate::proto::{
    self, ProtoError, WT_LEN, expect, fields, put_varint, read_len, skip_field, varint_len,
};

/// The 4-byte protobuf content-type prefix.
pub const MAGIC: [u8; 4] = *b"k8s\0";

/// `runtime.TypeMeta` / `runtime.Unknown` fields recovered from an envelope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Envelope {
    /// Effective `apiVersion` (`GroupVersion.String()` of the parsed, defaulted GVK; what
    /// upstream's `SetGroupVersionKind` writes into the decoded object).
    pub api_version: String,
    /// Effective `kind` (after defaulting).
    pub kind: String,
    /// `contentEncoding`.
    pub content_encoding: String,
    /// `contentType`.
    pub content_type: String,
}

/// A default group/version/kind for envelopes whose `typeMeta` is (partly) empty — the
/// `gvk` argument of `Serializer.Decode`, or the target type's registered kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DefaultGvk<'a> {
    /// API group (`""` for core).
    pub group: &'a str,
    /// API version.
    pub version: &'a str,
    /// Kind.
    pub kind: &'a str,
}

fn ld(n: usize) -> usize {
    varint_len(n as u64) + n
}

/// Encodes `obj` as `k8s\0` + `runtime.Unknown`, appending to `out`.
pub fn encode(obj: &dyn Object, out: &mut Vec<u8>) {
    let tm = obj.type_meta();
    let tm_len = 2 + ld(tm.api_version.len()) + ld(tm.kind.len());
    out.extend_from_slice(&MAGIC);
    out.push(0x0a);
    put_varint(out, tm_len as u64);
    out.push(0x0a);
    put_varint(out, tm.api_version.len() as u64);
    out.extend_from_slice(tm.api_version.as_bytes());
    out.push(0x12);
    put_varint(out, tm.kind.len() as u64);
    out.extend_from_slice(tm.kind.as_bytes());
    out.push(0x12);
    proto::put_nested(out, |out| proto::write_message(obj.as_message(), out));
    out.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// `runtime.TypeMeta.Unmarshal` (merging into `api_version` / `kind`).
fn type_meta(v: &[u8], api_version: &mut String, kind: &mut String) -> Result<(), ProtoError> {
    fields(v, |tag, wt, j| {
        match tag {
            1 => {
                expect(wt, WT_LEN, tag)?;
                *api_version = lossy(read_len(v, j)?);
            }
            2 => {
                expect(wt, WT_LEN, tag)?;
                *kind = lossy(read_len(v, j)?);
            }
            _ => skip_field(v, j, wt, 0)?,
        }
        Ok(())
    })
}

/// `schema.ParseGroupVersion`; `None` is its error case (more than one `/`).
fn parse_group_version(gv: &str) -> Option<(&str, &str)> {
    if gv.is_empty() || gv == "/" {
        return Some(("", ""));
    }
    match gv.split_once('/') {
        None => Some(("", gv)),
        Some((g, v)) if !v.contains('/') => Some((g, v)),
        Some(_) => None,
    }
}

/// Splits an envelope into its metadata and the raw object body (no defaulting).
pub fn open(data: &[u8]) -> Result<(Envelope, &[u8]), ProtoError> {
    open_with_default(data, None)
}

/// [`open`] with upstream `copyKindDefaults`: an empty `kind` is taken from `default`, and
/// an empty version takes `default`'s group *and* version. Still fails with
/// [`ProtoError::MissingKind`] / [`ProtoError::MissingVersion`] when neither the envelope nor
/// the default provides them.
pub fn open_with_default<'d>(
    data: &'d [u8],
    default: Option<DefaultGvk<'_>>,
) -> Result<(Envelope, &'d [u8]), ProtoError> {
    let b = data.strip_prefix(&MAGIC).ok_or(ProtoError::Magic)?;
    if b.is_empty() {
        return Err(ProtoError::EmptyBody);
    }
    let (mut api_version, mut kind) = (String::new(), String::new());
    let (mut content_encoding, mut content_type) = (String::new(), String::new());
    let mut raw: &[u8] = &[];
    fields(b, |tag, wt, i| {
        match tag {
            1 => {
                expect(wt, WT_LEN, tag)?;
                type_meta(read_len(b, i)?, &mut api_version, &mut kind)?;
            }
            2 => {
                expect(wt, WT_LEN, tag)?;
                raw = read_len(b, i)?;
            }
            3 => {
                expect(wt, WT_LEN, tag)?;
                content_encoding = lossy(read_len(b, i)?);
            }
            4 => {
                expect(wt, WT_LEN, tag)?;
                content_type = lossy(read_len(b, i)?);
            }
            // Forward compatibility: skip by the field's actual wire type.
            _ => skip_field(b, i, wt, 0)?,
        }
        Ok(())
    })?;

    // `TypeMeta.GroupVersionKind()`: an unparsable apiVersion yields an empty group/version.
    let (mut group, mut version) = parse_group_version(&api_version).unwrap_or(("", ""));
    let mut kind: &str = &kind;
    if let Some(d) = default {
        if kind.is_empty() {
            kind = d.kind;
        }
        if version.is_empty() && !d.version.is_empty() {
            group = d.group;
            version = d.version;
        }
    }
    if kind.is_empty() {
        return Err(ProtoError::MissingKind);
    }
    if version.is_empty() {
        return Err(ProtoError::MissingVersion);
    }
    let api_version = if group.is_empty() {
        version.to_owned()
    } else {
        format!("{group}/{version}")
    };
    Ok((
        Envelope {
            api_version,
            kind: kind.to_owned(),
            content_encoding,
            content_type,
        },
        raw,
    ))
}

/// Decodes an envelope into `obj`: resets it (gogo `Reset()`, so fields of whatever `obj`
/// held before never leak into the result), unmarshals the body, then sets its `TypeMeta`
/// from the envelope, like upstream.
pub fn decode(data: &[u8], obj: &mut dyn Object) -> Result<Envelope, ProtoError> {
    decode_with_default(data, obj, None)
}

/// [`decode`] with GVK defaulting (see [`open_with_default`]).
pub fn decode_with_default(
    data: &[u8],
    obj: &mut dyn Object,
    default: Option<DefaultGvk<'_>>,
) -> Result<Envelope, ProtoError> {
    let (env, raw) = open_with_default(data, default)?;
    model::reset(obj.as_message_mut());
    proto::decode(raw, obj.as_message_mut())?;
    let tm = obj.type_meta_mut();
    tm.api_version.clone_from(&env.api_version);
    tm.kind.clone_from(&env.kind);
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generated::Pod;

    fn key(field: u64, wt: u64) -> Vec<u8> {
        let mut v = Vec::new();
        put_varint(&mut v, (field << 3) | wt);
        v
    }

    fn ld_field(field: u64, body: &[u8]) -> Vec<u8> {
        let mut v = key(field, 2);
        put_varint(&mut v, body.len() as u64);
        v.extend_from_slice(body);
        v
    }

    fn type_meta_bytes(api_version: &str, kind: &str) -> Vec<u8> {
        [
            ld_field(1, api_version.as_bytes()),
            ld_field(2, kind.as_bytes()),
        ]
        .concat()
    }

    fn envelope(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for p in parts {
            out.extend_from_slice(p);
        }
        out
    }

    fn pod_envelope(tm: &[u8], body: &[u8]) -> Vec<u8> {
        envelope(&[
            ld_field(1, tm),
            ld_field(2, body),
            ld_field(3, b""),
            ld_field(4, b""),
        ])
    }

    /// Regression (finding 6): legal protobuf extensions of `runtime.Unknown` (a varint
    /// field 5, fixed32/fixed64/groups) used to be rejected with `WireType`.
    #[test]
    fn unknown_envelope_fields_are_skipped_by_wire_type() {
        let tm = type_meta_bytes("v1", "Pod");
        let mut extra_varint = key(5, 0);
        put_varint(&mut extra_varint, 300);
        let fixed64 = [key(6, 1), vec![0; 8]].concat();
        let fixed32 = [key(7, 5), vec![0; 4]].concat();
        let group = [key(8, 3), key(1, 0), vec![1], key(8, 4)].concat();
        let mut tm_ext = tm.clone();
        tm_ext.extend_from_slice(&key(9, 0));
        tm_ext.push(7);
        let data = envelope(&[
            extra_varint,
            ld_field(1, &tm_ext),
            fixed64,
            ld_field(2, b""),
            fixed32,
            group,
            ld_field(3, b""),
            ld_field(4, b""),
        ]);
        let mut pod = Pod::default();
        let env = decode(&data, &mut pod).expect("extensions are skipped");
        assert_eq!((env.api_version.as_str(), env.kind.as_str()), ("v1", "Pod"));
        assert_eq!(pod.type_meta.kind, "Pod");
    }

    #[test]
    fn malformed_wire_types_and_tags_are_rejected() {
        let tm = type_meta_bytes("v1", "Pod");
        // Known outer field with the wrong wire type.
        let mut bad = key(2, 0);
        bad.push(1);
        let data = envelope(&[ld_field(1, &tm), bad]);
        assert_eq!(open(&data), Err(ProtoError::WireType(2)));
        // Inner TypeMeta field 1 as a varint.
        let mut inner = key(1, 0);
        inner.push(1);
        inner.extend_from_slice(&ld_field(2, b"Pod"));
        assert_eq!(
            open(&pod_envelope(&inner, b"")),
            Err(ProtoError::WireType(1))
        );
        // Inner TypeMeta field 2 as fixed32.
        let inner = [ld_field(1, b"v1"), key(2, 5), vec![0; 4]].concat();
        assert_eq!(
            open(&pod_envelope(&inner, b"")),
            Err(ProtoError::WireType(2))
        );
        // Tag 0, outer and inner.
        let data = envelope(&[ld_field(0, b""), ld_field(1, &tm)]);
        assert_eq!(open(&data), Err(ProtoError::IllegalTag));
        let inner = [ld_field(0, b"x"), tm.clone()].concat();
        assert_eq!(
            open(&pod_envelope(&inner, b"")),
            Err(ProtoError::IllegalTag)
        );
        // End-group without a group, and an illegal wire type.
        assert!(open(&envelope(&[key(9, 4), ld_field(1, &tm)])).is_err());
        assert!(open(&envelope(&[key(9, 6), ld_field(1, &tm)])).is_err());
        // Magic only.
        assert_eq!(open(b"k8s\0"), Err(ProtoError::EmptyBody));
    }

    #[test]
    fn gvk_defaulting_matches_copy_kind_defaults() {
        let core = DefaultGvk {
            group: "",
            version: "v1",
            kind: "Pod",
        };
        // Empty TypeMeta: everything from the default.
        let empty = pod_envelope(&[], b"");
        assert_eq!(open(&empty), Err(ProtoError::MissingKind));
        let mut pod = Pod::default();
        let env = decode_with_default(&empty, &mut pod, Some(core)).unwrap();
        assert_eq!((env.api_version.as_str(), env.kind.as_str()), ("v1", "Pod"));
        assert_eq!(
            (
                pod.type_meta.api_version.as_str(),
                pod.type_meta.kind.as_str()
            ),
            ("v1", "Pod")
        );
        // Kind present, version missing: group+version come from the default together.
        let apps = DefaultGvk {
            group: "apps",
            version: "v1",
            kind: "Deployment",
        };
        let data = pod_envelope(&type_meta_bytes("", "Pod"), b"");
        assert_eq!(open(&data), Err(ProtoError::MissingVersion));
        let (env, _) = open_with_default(&data, Some(apps)).unwrap();
        assert_eq!(
            (env.api_version.as_str(), env.kind.as_str()),
            ("apps/v1", "Pod")
        );
        // The envelope's own values win.
        let data = pod_envelope(&type_meta_bytes("batch/v2", "Job"), b"");
        let (env, _) = open_with_default(&data, Some(apps)).unwrap();
        assert_eq!(
            (env.api_version.as_str(), env.kind.as_str()),
            ("batch/v2", "Job")
        );
        // A default without a version cannot supply one.
        let no_version = DefaultGvk {
            group: "",
            version: "",
            kind: "Pod",
        };
        assert_eq!(
            open_with_default(&empty, Some(no_version)),
            Err(ProtoError::MissingVersion)
        );
        // `ParseGroupVersion`: "a/b/c" is an error (empty GV), "/v1" normalises to "v1",
        // "apps/" has no version.
        let data = pod_envelope(&type_meta_bytes("a/b/c", "Pod"), b"");
        assert_eq!(open(&data), Err(ProtoError::MissingVersion));
        let data = pod_envelope(&type_meta_bytes("/v1", "Pod"), b"");
        assert_eq!(open(&data).unwrap().0.api_version, "v1");
        let data = pod_envelope(&type_meta_bytes("apps/", "Pod"), b"");
        assert_eq!(open(&data), Err(ProtoError::MissingVersion));
    }
}
