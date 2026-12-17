//! `PartialObjectMetadata` and `PartialObjectMetadataList` JSON decoders.

use kctl_dyndoc::{DynDoc, NodeId};

use crate::error::WireError;
use crate::proto::json_util::{
    extract_string_pairs, field_i64, field_str, optional_field_str, owned_field_str,
    parse_json_doc, require_array, require_object,
};

/// Compact subset of `meta.k8s.io/v1` `ObjectMeta`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObjectMeta {
    /// Object `name`.
    pub name: String,
    /// `generateName` prefix.
    pub generate_name: String,
    /// Namespace (empty for cluster-scoped objects).
    pub namespace: String,
    /// Server-assigned `uid`.
    pub uid: String,
    /// `resourceVersion` for optimistic concurrency.
    pub resource_version: String,
    /// `generation` counter.
    pub generation: i64,
    /// RFC 3339 `creationTimestamp`.
    pub creation_timestamp: Option<String>,
    /// RFC 3339 `deletionTimestamp`.
    pub deletion_timestamp: Option<String>,
    /// Sorted label `(key, value)` pairs.
    pub labels: Vec<(String, String)>,
    /// Sorted annotation `(key, value)` pairs.
    pub annotations: Vec<(String, String)>,
}

impl ObjectMeta {
    /// Extracts object metadata from a `DynDoc` object node.
    ///
    /// # Errors
    /// Returns a [`WireError`] when the node or map fields are malformed.
    pub fn from_doc(doc: &DynDoc, id: NodeId) -> Result<Self, WireError> {
        require_object(doc, id)?;
        let labels = match doc.get_field(id, "labels") {
            Some(map) if !doc.is_null(map) => extract_string_pairs(doc, map)?,
            _ => Vec::new(),
        };
        let annotations = match doc.get_field(id, "annotations") {
            Some(map) if !doc.is_null(map) => extract_string_pairs(doc, map)?,
            _ => Vec::new(),
        };
        Ok(Self {
            name: owned_field_str(doc, id, "name"),
            generate_name: owned_field_str(doc, id, "generateName"),
            namespace: owned_field_str(doc, id, "namespace"),
            uid: owned_field_str(doc, id, "uid"),
            resource_version: owned_field_str(doc, id, "resourceVersion"),
            generation: field_i64(doc, id, "generation").unwrap_or(0),
            creation_timestamp: optional_field_str(doc, id, "creationTimestamp"),
            deletion_timestamp: optional_field_str(doc, id, "deletionTimestamp"),
            labels,
            annotations,
        })
    }
}

/// Decoded `meta.k8s.io/v1` `PartialObjectMetadata` object.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PartialObjectMetadata {
    /// Object `apiVersion`.
    pub api_version: String,
    /// Object `kind`.
    pub kind: String,
    /// Compact object metadata.
    pub metadata: ObjectMeta,
}

impl PartialObjectMetadata {
    /// Decodes `PartialObjectMetadata` from JSON bytes.
    ///
    /// # Errors
    /// Returns a [`WireError`] on malformed JSON or schema violations.
    pub fn from_json(input: &[u8]) -> Result<Self, WireError> {
        let doc = parse_json_doc(input)?;
        Self::from_doc(&doc, doc.root())
    }

    /// Extracts `PartialObjectMetadata` from a parsed [`DynDoc`] node.
    ///
    /// # Errors
    /// Returns a [`WireError`] when the node is not an object or metadata is malformed.
    pub fn from_doc(doc: &DynDoc, id: NodeId) -> Result<Self, WireError> {
        require_object(doc, id)?;
        let api_version = owned_field_str(doc, id, "apiVersion");
        let kind = owned_field_str(doc, id, "kind");
        let metadata = match doc.get_field(id, "metadata") {
            Some(meta) if !doc.is_null(meta) => ObjectMeta::from_doc(doc, meta)?,
            _ => ObjectMeta::default(),
        };
        Ok(Self {
            api_version,
            kind,
            metadata,
        })
    }
}

/// Decoded `meta.k8s.io/v1` `PartialObjectMetadataList`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PartialObjectMetadataList {
    /// List `apiVersion`.
    pub api_version: String,
    /// List `kind`.
    pub kind: String,
    /// List metadata `resourceVersion`.
    pub resource_version: String,
    /// List metadata `continue` token, when non-empty.
    pub continue_token: Option<String>,
    /// Decoded items.
    pub items: Vec<PartialObjectMetadata>,
}

impl PartialObjectMetadataList {
    /// Decodes a `PartialObjectMetadataList` from JSON bytes.
    ///
    /// # Errors
    /// Returns a [`WireError`] on malformed JSON or schema violations.
    pub fn from_json(input: &[u8]) -> Result<Self, WireError> {
        let doc = parse_json_doc(input)?;
        Self::from_doc(&doc, doc.root())
    }

    /// Extracts a `PartialObjectMetadataList` from a parsed [`DynDoc`] node.
    ///
    /// # Errors
    /// Returns a [`WireError`] when the node or items are malformed.
    pub fn from_doc(doc: &DynDoc, id: NodeId) -> Result<Self, WireError> {
        require_object(doc, id)?;
        let api_version = owned_field_str(doc, id, "apiVersion");
        let kind = owned_field_str(doc, id, "kind");
        let metadata_id = doc.get_field(id, "metadata");
        let resource_version = metadata_id
            .and_then(|meta| field_str(doc, meta, "resourceVersion"))
            .or_else(|| field_str(doc, id, "resourceVersion"))
            .unwrap_or("")
            .to_owned();
        let continue_token = metadata_id
            .and_then(|meta| field_str(doc, meta, "continue"))
            .or_else(|| field_str(doc, id, "continue"))
            .filter(|token| !token.is_empty())
            .map(str::to_owned);
        let mut items = Vec::new();
        if let Some(items_id) = doc.get_field(id, "items") {
            let array = require_array(doc, items_id)?;
            items.reserve(array.len());
            for &item in array {
                items.push(PartialObjectMetadata::from_doc(doc, item)?);
            }
        }
        Ok(Self {
            api_version,
            kind,
            resource_version,
            continue_token,
            items,
        })
    }
}

/// Decodes a `PartialObjectMetadata` from JSON bytes.
///
/// # Errors
/// Returns a [`WireError`] on malformed JSON or schema violations.
pub fn decode_partial_object_metadata_json(
    input: &[u8],
) -> Result<PartialObjectMetadata, WireError> {
    PartialObjectMetadata::from_json(input)
}

/// Decodes a `PartialObjectMetadataList` from JSON bytes.
///
/// # Errors
/// Returns a [`WireError`] on malformed JSON or schema violations.
pub fn decode_partial_object_metadata_list_json(
    input: &[u8],
) -> Result<PartialObjectMetadataList, WireError> {
    PartialObjectMetadataList::from_json(input)
}
