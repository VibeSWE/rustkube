//! `ClusterTrustBundle` storage-version conversion (`certificates.k8s.io/v1beta1`
//! → `certificates.k8s.io/v1`).
//!
//! Upstream Kubernetes v1.37 (and K3s) stores `ClusterTrustBundle` objects at
//! `/registry/clustertrustbundles/<name>` using its configured storage version
//! `certificates.k8s.io/v1beta1`
//! (`k8s.io/kubernetes@v1.37.3/pkg/kubeapiserver/default_storage_factory_builder.go:84`),
//! while RustKube serves and stores `certificates.k8s.io/v1`.
//!
//! Upstream's conversion between `v1beta1` and `v1` is a 1:1 field copy
//! (`k8s.io/kubernetes@v1.37.3/pkg/apis/certificates/v1beta1/zz_generated.conversion.go:319-375`):
//! both versions carry `metadata` (`metav1.ObjectMeta`), `spec.signerName`, and
//! `spec.trustBundle`. Every metadata field (`uid`, `creationTimestamp`,
//! `labels`, `annotations`, `ownerReferences`, `managedFields`, etc.) and both
//! spec fields are preserved verbatim.
//!
//! Fail-closed guarantee: any unknown protobuf tag, unexpected `kind`,
//! non-empty `contentEncoding`, non-protobuf `contentType`, or unknown/duplicate
//! JSON field in the `v1beta1` envelope or payload is rejected with an
//! actionable error rather than silently dropped.

use rk_api_certificates::{
    API_VERSION as API_VERSION_V1, ClusterTrustBundle, ClusterTrustBundleSpec, certificates_v1beta1,
};
use rk_api_meta::TypeMeta;
use rk_apiserver::ApiKind;
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::Value;

/// Upstream Kubernetes v1.37 storage version for `ClusterTrustBundle`.
pub const API_VERSION_V1BETA1: &str = "certificates.k8s.io/v1beta1";

/// Expected Kubernetes `kind` for `ClusterTrustBundle`.
const KIND: &str = "ClusterTrustBundle";

/// Allowed explicit `contentType` in a `k8s\0` protobuf envelope (upstream
/// storage writes `""`; `RawSerializer` may set `application/vnd.kubernetes.protobuf`).
const PB_CONTENT_TYPE: &[u8] = b"application/vnd.kubernetes.protobuf";

/// Summary of one `ClusterTrustBundle` converted from `v1beta1` to `v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvertedBundle {
    /// `metadata.name`.
    pub name: String,
    /// `spec.signerName` (empty when the bundle is not tied to a signer).
    pub signer_name: String,
    /// Source storage version (`certificates.k8s.io/v1beta1`).
    pub from_version: String,
}

fn storage_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

fn strict_json_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Strict,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// Converts a `certificates.k8s.io/v1beta1` `ClusterTrustBundle` (protobuf
/// envelope or JSON) into the `certificates.k8s.io/v1` storage protobuf.
///
/// Returns `Ok(None)` when `raw` is not `certificates.k8s.io/v1beta1`, allowing
/// the caller to decode it with the `v1` storage codec as usual.
pub fn v1beta1_as_v1_storage(
    raw: &[u8],
) -> Result<Option<(ClusterTrustBundle, Vec<u8>, ConvertedBundle)>, String> {
    let v1beta1 = if raw.starts_with(b"k8s\0") {
        let u = rk_wire::parse_unknown(raw).map_err(|e| format!("protobuf envelope: {e}"))?;
        if u.api_version != API_VERSION_V1BETA1 {
            return Ok(None);
        }
        validate_pb_envelope_strict(raw)?;
        rk_wire::decode_protobuf::<certificates_v1beta1::ClusterTrustBundle>(raw, &storage_opts())
            .map_err(|e| format!("{API_VERSION_V1BETA1} {KIND} protobuf decode: {e}"))?
    } else if raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        let probe: Value = serde_json::from_slice(raw).map_err(|e| format!("JSON decode: {e}"))?;
        if probe.get("apiVersion").and_then(Value::as_str) != Some(API_VERSION_V1BETA1) {
            return Ok(None);
        }
        let kind = probe.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind != KIND {
            return Err(format!(
                "{API_VERSION_V1BETA1} JSON object has unexpected kind {kind:?}; expected {KIND:?}"
            ));
        }
        let mut warnings = Vec::new();
        rk_wire::decode_json::<certificates_v1beta1::ClusterTrustBundle>(
            raw,
            &strict_json_opts(),
            &mut warnings,
        )
        .map_err(|e| {
            format!(
                "{API_VERSION_V1BETA1} {KIND} contains fields v1 cannot represent or invalid JSON: {e}"
            )
        })?
    } else {
        return Ok(None);
    };

    let info = ConvertedBundle {
        name: v1beta1.metadata.name.clone(),
        signer_name: v1beta1.spec.signer_name.clone(),
        from_version: API_VERSION_V1BETA1.to_owned(),
    };

    let mut v1 = ClusterTrustBundle {
        type_meta: TypeMeta::new(API_VERSION_V1, KIND),
        metadata: v1beta1.metadata,
        spec: ClusterTrustBundleSpec {
            signer_name: v1beta1.spec.signer_name,
            trust_bundle: v1beta1.spec.trust_bundle,
        },
    };
    v1.metadata.resource_version.clear();
    v1.stamp_type_meta();

    let mut out = Vec::with_capacity(raw.len());
    v1.encode_for_storage(&mut out)
        .map_err(|e| format!("{API_VERSION_V1} {KIND} protobuf encode: {e}"))?;
    let back = ClusterTrustBundle::decode_from_storage(&out, &storage_opts())
        .map_err(|e| format!("converted {API_VERSION_V1} {KIND} does not decode: {e}"))?;
    Ok(Some((back, out, info)))
}

// ---------------------------------------------------------------- strict protobuf validator

const WT_VARINT: u8 = 0;
const WT_FIXED64: u8 = 1;
const WT_LEN: u8 = 2;
const WT_FIXED32: u8 = 5;

#[derive(Clone, Copy)]
enum PbVal<'a> {
    Varint,
    Fixed64,
    Bytes(&'a [u8]),
    Fixed32,
}

fn read_varint(b: &[u8], i: &mut usize) -> Result<u64, String> {
    let mut v = 0_u64;
    for shift in (0..64).step_by(7) {
        let Some(&byte) = b.get(*i) else {
            return Err("truncated protobuf varint".to_owned());
        };
        *i += 1;
        if shift == 63 && byte > 1 {
            return Err("protobuf varint overflows 64 bits".to_owned());
        }
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err("protobuf varint exceeds 10 bytes".to_owned())
}

fn next_field<'a>(b: &'a [u8], i: &mut usize) -> Result<(u32, PbVal<'a>), String> {
    let key = read_varint(b, i)?;
    let tag =
        u32::try_from(key >> 3).map_err(|e| format!("protobuf field tag overflows u32: {e}"))?;
    if tag == 0 {
        return Err("protobuf field tag 0 is invalid".to_owned());
    }
    let wt = u8::try_from(key & 7).unwrap_or(0xff);
    let val = match wt {
        WT_VARINT => {
            let _ = read_varint(b, i)?;
            PbVal::Varint
        }
        WT_FIXED64 => {
            let end = i
                .checked_add(8)
                .ok_or_else(|| "protobuf fixed64 offset overflow".to_owned())?;
            if b.get(*i..end).is_none() {
                return Err("truncated protobuf fixed64".to_owned());
            }
            *i = end;
            PbVal::Fixed64
        }
        WT_LEN => {
            let len = usize::try_from(read_varint(b, i)?)
                .map_err(|e| format!("protobuf length overflows usize: {e}"))?;
            let end = i
                .checked_add(len)
                .ok_or_else(|| "protobuf length offset overflow".to_owned())?;
            let slice = b
                .get(*i..end)
                .ok_or_else(|| "truncated protobuf length-delimited field".to_owned())?;
            *i = end;
            PbVal::Bytes(slice)
        }
        WT_FIXED32 => {
            let end = i
                .checked_add(4)
                .ok_or_else(|| "protobuf fixed32 offset overflow".to_owned())?;
            if b.get(*i..end).is_none() {
                return Err("truncated protobuf fixed32".to_owned());
            }
            *i = end;
            PbVal::Fixed32
        }
        _ => return Err(format!("unsupported protobuf wire type {wt} at tag {tag}")),
    };
    Ok((tag, val))
}

fn expect_bytes<'a>(val: PbVal<'a>, ctx: &str, tag: u32) -> Result<&'a [u8], String> {
    match val {
        PbVal::Bytes(s) => Ok(s),
        PbVal::Varint | PbVal::Fixed64 | PbVal::Fixed32 => Err(format!(
            "{API_VERSION_V1BETA1} {KIND}: {ctx} tag {tag} has unexpected wire type (expected length-delimited)"
        )),
    }
}

fn expect_varint(val: &PbVal<'_>, ctx: &str, tag: u32) -> Result<(), String> {
    match val {
        PbVal::Varint => Ok(()),
        PbVal::Bytes(_) | PbVal::Fixed64 | PbVal::Fixed32 => Err(format!(
            "{API_VERSION_V1BETA1} {KIND}: {ctx} tag {tag} has unexpected wire type (expected varint)"
        )),
    }
}

fn unsupported_tag(ctx: &str, tag: u32) -> String {
    format!(
        "{API_VERSION_V1BETA1} {KIND}: {ctx} contains unsupported protobuf field tag {tag} that {API_VERSION_V1} cannot represent"
    )
}

fn validate_pb_envelope_strict(raw: &[u8]) -> Result<(), String> {
    let Some(body) = raw.strip_prefix(b"k8s\0") else {
        return Err("missing k8s\\0 protobuf prefix".to_owned());
    };
    let mut kind: Option<&str> = None;
    let mut i = 0;
    while i < body.len() {
        let (tag, val) = next_field(body, &mut i)?;
        match tag {
            1 => {
                let tm = expect_bytes(val, "runtime.Unknown", 1)?;
                validate_type_meta(tm, &mut kind)?;
            }
            2 => {
                let obj = expect_bytes(val, "runtime.Unknown", 2)?;
                validate_ctb_body(obj)?;
            }
            3 => {
                let enc = expect_bytes(val, "runtime.Unknown", 3)?;
                if !enc.is_empty() {
                    return Err(format!(
                        "{API_VERSION_V1BETA1} {KIND}: unsupported contentEncoding {:?} in protobuf envelope",
                        String::from_utf8_lossy(enc)
                    ));
                }
            }
            4 => {
                let ct = expect_bytes(val, "runtime.Unknown", 4)?;
                if !ct.is_empty() && ct != PB_CONTENT_TYPE {
                    return Err(format!(
                        "{API_VERSION_V1BETA1} {KIND}: unsupported contentType {:?} in protobuf envelope",
                        String::from_utf8_lossy(ct)
                    ));
                }
            }
            _ => return Err(unsupported_tag("runtime.Unknown", tag)),
        }
    }
    match kind {
        Some(KIND) => Ok(()),
        other => Err(format!(
            "{API_VERSION_V1BETA1} protobuf envelope has unexpected kind {:?}; expected {KIND:?}",
            other.unwrap_or("")
        )),
    }
}

fn validate_type_meta<'a>(b: &'a [u8], kind: &mut Option<&'a str>) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1 => {
                let av = expect_bytes(val, "runtime.TypeMeta", 1)?;
                let _ = core::str::from_utf8(av)
                    .map_err(|e| format!("invalid UTF-8 in TypeMeta.apiVersion: {e}"))?;
            }
            2 => {
                let k = expect_bytes(val, "runtime.TypeMeta", 2)?;
                let ks = core::str::from_utf8(k)
                    .map_err(|e| format!("invalid UTF-8 in TypeMeta.kind: {e}"))?;
                *kind = Some(ks);
            }
            _ => return Err(unsupported_tag("runtime.TypeMeta", tag)),
        }
    }
    Ok(())
}

fn validate_ctb_body(b: &[u8]) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1 => validate_object_meta(expect_bytes(val, "ClusterTrustBundle", 1)?)?,
            2 => validate_ctb_spec(expect_bytes(val, "ClusterTrustBundle", 2)?)?,
            _ => return Err(unsupported_tag("ClusterTrustBundle", tag)),
        }
    }
    Ok(())
}

fn validate_ctb_spec(b: &[u8]) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1 | 2 => {
                let _ = expect_bytes(val, "ClusterTrustBundleSpec", tag)?;
            }
            _ => return Err(unsupported_tag("ClusterTrustBundleSpec", tag)),
        }
    }
    Ok(())
}

fn validate_object_meta(b: &[u8]) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1..=6 | 14 => {
                let _ = expect_bytes(val, "ObjectMeta", tag)?;
            }
            7 | 10 => expect_varint(&val, "ObjectMeta", tag)?,
            8 | 9 => validate_time(expect_bytes(val, "ObjectMeta", tag)?, "ObjectMeta.Time")?,
            11 | 12 => {
                validate_string_map_entry(expect_bytes(val, "ObjectMeta", tag)?, "ObjectMeta.map")?;
            }
            13 => validate_owner_ref(expect_bytes(val, "ObjectMeta", 13)?)?,
            17 => validate_managed_fields_entry(expect_bytes(val, "ObjectMeta", 17)?)?,
            _ => return Err(unsupported_tag("ObjectMeta", tag)),
        }
    }
    Ok(())
}

fn validate_time(b: &[u8], ctx: &str) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1 | 2 => expect_varint(&val, ctx, tag)?,
            _ => return Err(unsupported_tag(ctx, tag)),
        }
    }
    Ok(())
}

fn validate_string_map_entry(b: &[u8], ctx: &str) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1 | 2 => {
                let _ = expect_bytes(val, ctx, tag)?;
            }
            _ => return Err(unsupported_tag(ctx, tag)),
        }
    }
    Ok(())
}

fn validate_owner_ref(b: &[u8]) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1 | 3 | 4 | 5 => {
                let _ = expect_bytes(val, "OwnerReference", tag)?;
            }
            6 | 7 => expect_varint(&val, "OwnerReference", tag)?,
            _ => return Err(unsupported_tag("OwnerReference", tag)),
        }
    }
    Ok(())
}

fn validate_managed_fields_entry(b: &[u8]) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1..=3 | 6 | 8 => {
                let _ = expect_bytes(val, "ManagedFieldsEntry", tag)?;
            }
            4 => validate_time(
                expect_bytes(val, "ManagedFieldsEntry", 4)?,
                "ManagedFieldsEntry.time",
            )?,
            7 => validate_fields_v1(expect_bytes(val, "ManagedFieldsEntry", 7)?)?,
            _ => return Err(unsupported_tag("ManagedFieldsEntry", tag)),
        }
    }
    Ok(())
}

fn validate_fields_v1(b: &[u8]) -> Result<(), String> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i)?;
        match tag {
            1 => {
                let _ = expect_bytes(val, "FieldsV1", 1)?;
            }
            _ => return Err(unsupported_tag("FieldsV1", tag)),
        }
    }
    Ok(())
}
