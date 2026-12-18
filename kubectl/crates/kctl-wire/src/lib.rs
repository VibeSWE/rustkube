//! Tier-0 native Kubernetes wire codecs for `kctl`.
//!
//! This crate is a strictly safe, zero-dependency (besides `kctl-dyndoc`),
//! zero-async hot kernel providing:
//! * RFC 7231 media-type parsing and response format selection,
//! * zero-dependency protobuf wire primitives (`ProtoReader` / `ProtoWriter`),
//! * zero-copy `k8s\0` `runtime.Unknown` envelope encode/decode,
//! * typed decoders for `Status`, `Table`, `PartialObjectMetadata` and lists,
//! * split-tolerant streaming NDJSON and protobuf watch decoders.
//!
//! # Examples
//! ```
//! use kctl_dyndoc::ScratchBuf;
//! use kctl_wire::{decode_k8s_envelope, encode_k8s_envelope};
//!
//! let mut buf = ScratchBuf::with_capacity(128);
//! encode_k8s_envelope("v1", "Pod", b"{\"kind\":\"Pod\"}", "application/json", &mut buf)
//!     .expect("encode");
//! let envelope = decode_k8s_envelope(buf.as_slice()).expect("decode");
//! assert_eq!(envelope.api_version(), "v1");
//! assert_eq!(envelope.kind(), "Pod");
//! assert_eq!(envelope.raw, b"{\"kind\":\"Pod\"}");
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod error;
pub mod media;
pub mod proto;
pub mod watch;

pub use error::{WireError, WireErrorKind};
pub use media::{
    ACCEPT_AGGREGATED_DISCOVERY_V2, ACCEPT_PROTO_OR_JSON, ACCEPT_TABLE_JSON, MIME_APPLY_YAML,
    MIME_JSON, MIME_JSON_PATCH, MIME_MERGE_PATCH, MIME_PROTOBUF, MIME_STRATEGIC_MERGE_PATCH,
    MIME_YAML, MediaType, MediaTypeList, WireFormat, parse_media_types, select_response_format,
};
pub use proto::{
    K8S_MAGIC, K8sEnvelope, ObjectMeta, PartialObjectMetadata, PartialObjectMetadataList,
    ProtoReader, ProtoWriter, Status, Table, TableCell, TableColumnDefinition, TableObject,
    TableRow, TypeMeta, TypeMetaRef, UnknownEnvelope, WireType, decode_k8s_envelope,
    decode_partial_object_metadata_json, decode_partial_object_metadata_list_json, decode_status,
    decode_status_envelope, decode_status_json, decode_status_protobuf, decode_table,
    decode_table_json, decode_type_meta, encode_k8s_envelope,
};
pub use watch::{
    DEFAULT_MAX_FRAME_SIZE, JsonWatchDecoder, ProtoWatchDecoder, WatchEventType, WatchFrameRef,
};
