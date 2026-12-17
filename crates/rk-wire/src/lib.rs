//! `rk-wire`: the Tier-1 hot wire kernel of the RustKube apiserver.
//!
//! Everything between the socket bytes and the typed object model that is on
//! the per-request hot path, with zero `serde_json` / `prost` / `regex` /
//! `tokio`:
//!
//! * [`url`]: zero-alloc Kubernetes REST path + query parser
//!   (`RequestInfoFactory` + `metav1` option conversions, path-safety gates).
//! * [`media`]: RFC 7231 `Accept` / `Content-Type` negotiation with the
//!   apiserver's `as=Table` / `PartialObjectMetadata` transforms (406 / 415).
//! * [`json`] and [`protobuf`]: descriptor-driven, bidirectional codecs for
//!   every generated [`rk_api_meta::schema::Message`]; [`codec`] picks one by
//!   [`media::WireFormat`].
//! * [`watch`]: NDJSON and length-prefixed protobuf watch framing with
//!   incremental, split-tolerant decoders.
//! * [`partial`] and [`table`]: `PartialObjectMetadata(List)` projections and
//!   `meta.k8s.io/v1` `Table` generation with upstream kubectl columns.
//!
//! Steady-state encoding into a warmed [`ScratchBuf`] and URL / `Accept`
//! parsing perform zero heap allocations (`tests/alloc.rs`).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

pub mod codec;
pub mod error;
pub mod json;
pub mod media;
pub mod partial;
pub mod protobuf;
pub mod scratch;
pub mod splice;
pub mod table;
pub mod url;
pub mod watch;

pub use codec::{decode, encode};
pub use error::{WireError, WireErrorKind};
pub use json::{DecodeOptions, decode_json, decode_json_into, encode_json, encode_json_pretty};
pub use media::{
    EndpointKind, MetaVersion, Negotiated, NegotiationContext, PatchType, ServedFormats, Target,
    WireFormat, negotiate_input, negotiate_output, negotiate_patch,
};
pub use partial::{
    encode_partial_json, encode_partial_list_json, encode_partial_list_protobuf,
    encode_partial_protobuf, partial_list_tags, to_partial, to_partial_list,
};
pub use protobuf::{
    Unknown, decode_protobuf, decode_protobuf_body, decode_protobuf_metadata,
    decode_protobuf_metadata_tag, encode_protobuf, encode_protobuf_as, encode_protobuf_body,
    encode_protobuf_body_len, encode_protobuf_body_with_len, encode_protobuf_len,
    extract_protobuf_nested_str, parse_unknown, protobuf_len_field_size,
    write_protobuf_envelope_header, write_protobuf_envelope_trailer,
    write_protobuf_len_field_prefix,
};
pub use scratch::ScratchBuf;
pub use splice::{ProtoRvSpan, locate_protobuf_rv, protobuf_envelope_len};
pub use table::{
    Printer, TableOptions, default_table_for_list, default_table_for_object, table_for_list,
    table_for_object,
};
pub use url::{
    FieldValidation, IncludeObject, Method, NonResourcePath, PropagationPolicy, QueryOptions,
    RequestInfo, RequestKind, ResourceVersionMatch, UrlScratch, Verb, decode_path_allow_dots,
    non_resource_verb, parse_query, parse_query_for, parse_request, parse_request_allow_dots,
    parse_request_with_body, parse_request_with_body_allow_dots,
    parse_request_with_body_allow_dots_lenient, parse_request_with_body_lenient,
};
pub use watch::{
    EventType, JsonWatchDecoder, ProtoWatchDecoder, WatchFrame, parse_json_frame_slice,
    parse_proto_frame_slice, write_json_event, write_json_event_raw, write_proto_event,
    write_proto_event_raw,
};
