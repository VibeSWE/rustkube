//! Kubernetes `k8s\0` protobuf wire primitives and typed decoders.
//!
//! Includes a zero-dependency protobuf reader/writer, `runtime.Unknown`
//! envelope encode/decode, and typed decoders for `Status`, `Table`,
//! `PartialObjectMetadata`, and `PartialObjectMetadataList`.

mod envelope;
mod json_util;
mod meta;
mod status;
mod table;
mod wire;

pub use envelope::{
    K8S_MAGIC, K8sEnvelope, TypeMeta, TypeMetaRef, UnknownEnvelope, decode_k8s_envelope,
    decode_type_meta, encode_k8s_envelope,
};
pub use meta::{
    ObjectMeta, PartialObjectMetadata, PartialObjectMetadataList,
    decode_partial_object_metadata_json, decode_partial_object_metadata_list_json,
};
pub use status::{
    Status, decode_status, decode_status_envelope, decode_status_json, decode_status_protobuf,
};
pub use table::{
    Table, TableCell, TableColumnDefinition, TableObject, TableRow, decode_table, decode_table_json,
};
pub use wire::{ProtoReader, ProtoWriter, WireType};

use crate::error::{WireError, WireErrorKind, err_cold};

pub(crate) fn require_wire(
    actual: WireType,
    expected: WireType,
    offset: usize,
) -> Result<(), WireError> {
    if actual == expected {
        Ok(())
    } else {
        Err(err_cold(
            WireErrorKind::InvalidWireType,
            offset,
            "protobuf field has an unexpected wire type",
        ))
    }
}
