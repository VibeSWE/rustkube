//! Response negotiation and `meta.k8s.io` partial-metadata encoding of
//! custom resource endpoints (JSON / YAML objects; protobuf only for
//! `PartialObjectMetadata[List]` and the typed `/scale` subresource).

use rk_api_meta::TypeMeta;
use rk_crd::table::TableListMeta;
use rk_wire::{
    EndpointKind, MetaVersion, Negotiated, NegotiationContext, ServedFormats, Target, WireFormat,
};
use serde_json::Value;

use super::object::stored_meta;
use super::rest::{CR_SERVED, encode_cr_value, partial};
use crate::error::{ApiError, ApiResult};
use crate::rest::encode_partial_list;

/// Output negotiation of a custom resource endpoint.
///
/// Upstream lists protobuf among a CR endpoint's output media types
/// (`apiextensions-apiserver@v0.37.3/pkg/apiserver/customresource_handler.go:891-936`):
/// a `meta.k8s.io` `PartialObjectMetadata[List]` transform is encoded by the
/// meta codecs (`endpoints/handlers/response.go` `targetEncodingForTransform`),
/// which serve protobuf, so a protobuf-only metadata client (controller-runtime
/// / client-go `metadata` with protobuf) works against CRDs. An `Unstructured`
/// CR itself has no protobuf encoding (`errNotMarshalable`, 406), and `Table`
/// is JSON-only here as for built-ins. So protobuf is selected only for a
/// partial-metadata transform; any other protobuf match is renegotiated
/// against the JSON/YAML formats, which is exactly the JSON-only outcome
/// (pass one stops at a clause no later than pass two, and picks the same
/// non-protobuf format there), so `protobuf, json` clients keep getting JSON.
pub(super) fn negotiate(accept: &str, endpoint: EndpointKind) -> ApiResult<Negotiated> {
    let text_served = if endpoint == EndpointKind::Watch {
        ServedFormats::JSON_ONLY
    } else {
        CR_SERVED
    };
    let ctx = |served| NegotiationContext {
        served,
        endpoint,
        tables: true,
    };
    let mut protobuf_object = false;
    if endpoint != EndpointKind::Other {
        let with_pb = ctx(text_served.with(WireFormat::Protobuf));
        if let Ok(n) = rk_wire::negotiate_output(accept, &with_pb) {
            if n.format != WireFormat::Protobuf
                || matches!(
                    n.target,
                    Target::PartialObjectMetadata | Target::PartialObjectMetadataList
                )
            {
                return Ok(n);
            }
            protobuf_object = n.target == Target::Object;
        }
    }
    rk_wire::negotiate_output(accept, &ctx(text_served)).map_err(|e| {
        if protobuf_object {
            not_protobuf_marshalable(endpoint)
        } else {
            ApiError::wire(&e)
        }
    })
}

/// Output negotiation of a CR `/scale` subresource: a typed
/// `autoscaling/v1.Scale`, served by a full codec factory upstream
/// (`customresource_handler.go:1016` `scaleScope.Serializer =
/// serializer.NewCodecFactory(...)`), so JSON, YAML and protobuf, like a
/// built-in `/scale`.
pub(super) fn negotiate_scale(accept: &str, endpoint: EndpointKind) -> ApiResult<Negotiated> {
    crate::rest::negotiate(accept, endpoint)
}

/// Upstream `protobuf.errNotMarshalable` for an `Unstructured` CR object or
/// list in a protobuf-only `Accept` (406).
#[cold]
#[inline(never)]
fn not_protobuf_marshalable(endpoint: EndpointKind) -> ApiError {
    let ty = if endpoint == EndpointKind::List {
        "*unstructured.UnstructuredList"
    } else {
        "*unstructured.Unstructured"
    };
    ApiError::not_acceptable(format!(
        "object {ty} does not implement the protobuf marshalling interface and cannot be encoded to a protobuf message"
    ))
}

/// Typed `meta.k8s.io` `PartialObjectMetadata` of a stored CR (for protobuf).
fn typed_partial(obj: &Value, mv: MetaVersion) -> ApiResult<rk_api_meta::PartialObjectMetadata> {
    Ok(rk_api_meta::PartialObjectMetadata {
        type_meta: TypeMeta::new(mv.api_version(), "PartialObjectMetadata"),
        metadata: stored_meta(obj)?,
    })
}

/// `PartialObjectMetadata` of `obj` in the negotiated format.
pub(super) fn encode_cr_partial(obj: &Value, n: Negotiated, pretty: bool) -> ApiResult<Vec<u8>> {
    if n.format != WireFormat::Protobuf {
        return encode_cr_value(
            &partial(obj, n.meta_version.api_version()),
            n.format,
            pretty,
        );
    }
    let p = typed_partial(obj, n.meta_version)?;
    let mut out = Vec::with_capacity(256);
    rk_wire::encode_partial_protobuf(&p, n.meta_version, &mut out)
        .map_err(|e| ApiError::wire(&e))?;
    Ok(out)
}

/// Protobuf `PartialObjectMetadataList` of `items`.
pub(super) fn encode_cr_partial_list_protobuf(
    meta: &TableListMeta,
    items: &[Value],
    mv: MetaVersion,
) -> ApiResult<Vec<u8>> {
    let items = if items.is_empty() {
        None
    } else {
        Some(
            items
                .iter()
                .map(|o| typed_partial(o, mv))
                .collect::<ApiResult<Vec<_>>>()?,
        )
    };
    let list = rk_api_meta::PartialObjectMetadataList {
        type_meta: TypeMeta::new(mv.api_version(), "PartialObjectMetadataList"),
        metadata: rk_api_meta::ListMeta {
            resource_version: meta.resource_version.clone(),
            continue_: meta.continue_.clone(),
            remaining_item_count: meta.remaining_item_count,
            shard_info: meta.shard_info.clone(),
            ..rk_api_meta::ListMeta::default()
        },
        items,
    };
    encode_partial_list(&list, WireFormat::Protobuf, mv)
}
