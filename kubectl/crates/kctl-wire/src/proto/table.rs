//! `meta.k8s.io/v1` `Table` JSON decoder into compact owned structs.

use kctl_dyndoc::{DynDoc, DynNode, NodeId};

use crate::error::{WireError, WireErrorKind, err_cold};
use crate::proto::json_util::{
    encode_node_string, field_str, owned_field_str, parse_json_doc, require_array, require_object,
};
use crate::proto::meta::PartialObjectMetadata;

/// Decoded `meta.k8s.io/v1` `Table` response.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    /// Table `apiVersion`.
    pub api_version: String,
    /// Table `kind`.
    pub kind: String,
    /// Resource version from list metadata (or top-level fallback).
    pub resource_version: String,
    /// Continue token from list metadata (or top-level fallback).
    pub continue_token: Option<String>,
    /// Column definitions in display order.
    pub column_definitions: Vec<TableColumnDefinition>,
    /// Table rows.
    pub rows: Vec<TableRow>,
}

/// One `columnDefinitions` entry from a `Table`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TableColumnDefinition {
    /// Column header name.
    pub name: String,
    /// Column value type (e.g. `string`, `integer`, `date`).
    pub type_: String,
    /// Optional format hint (e.g. `name`, `date-time`).
    pub format: String,
    /// Human-readable column description.
    pub description: String,
    /// Priority (`0` = default column, `> 0` = extended).
    pub priority: i32,
}

/// One cell value inside a `TableRow`.
#[derive(Clone, Debug, PartialEq)]
pub enum TableCell {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON integer.
    Int(i64),
    /// JSON floating-point number.
    Float(f64),
    /// JSON string.
    Str(String),
    /// Nested JSON array or object rendered as canonical JSON text.
    Json(String),
}

impl TableCell {
    /// Returns the string content when this cell is a [`TableCell::Str`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    fn from_node(doc: &DynDoc, id: NodeId) -> Result<Self, WireError> {
        match doc.node(id).copied() {
            Some(DynNode::Null) => Ok(Self::Null),
            Some(DynNode::Bool(value)) => Ok(Self::Bool(value)),
            Some(DynNode::Int(value)) => Ok(Self::Int(value)),
            Some(DynNode::Float(value)) => Ok(Self::Float(value)),
            Some(DynNode::Str(_)) => {
                let value = doc.as_str(id).ok_or_else(|| {
                    err_cold(
                        WireErrorKind::InvalidField,
                        id.index() as usize,
                        "invalid string span in Table cell",
                    )
                })?;
                Ok(Self::Str(value.to_owned()))
            }
            Some(DynNode::Array { .. } | DynNode::Object { .. }) => {
                Ok(Self::Json(encode_node_string(doc, id)?))
            }
            None => Err(err_cold(
                WireErrorKind::InvalidField,
                id.index() as usize,
                "invalid node id in Table cell",
            )),
        }
    }
}

/// The typed `object` attached to a `Table` row.
#[derive(Clone, Debug, PartialEq)]
pub struct TableObject {
    /// Canonical JSON bytes of the row object.
    pub raw: String,
    /// Decoded partial metadata of the row object.
    pub metadata: PartialObjectMetadata,
}

impl TableObject {
    fn from_node(doc: &DynDoc, id: NodeId) -> Result<Self, WireError> {
        require_object(doc, id)?;
        let metadata = PartialObjectMetadata::from_doc(doc, id)?;
        let raw = encode_node_string(doc, id)?;
        Ok(Self { raw, metadata })
    }
}

/// One row of a `Table`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TableRow {
    /// Cell values aligned with [`Table::column_definitions`].
    pub cells: Vec<TableCell>,
    /// Optional typed object metadata for this row.
    pub object: Option<TableObject>,
}

impl Table {
    /// Decodes a `Table` from JSON bytes.
    ///
    /// # Errors
    /// Returns a [`WireError`] on malformed JSON or schema violations.
    pub fn from_json(input: &[u8]) -> Result<Self, WireError> {
        let doc = parse_json_doc(input)?;
        Self::from_doc(&doc)
    }

    /// Extracts a `Table` from a parsed [`DynDoc`] root.
    ///
    /// # Errors
    /// Returns a [`WireError`] when required fields have unexpected types.
    pub fn from_doc(doc: &DynDoc) -> Result<Self, WireError> {
        let root = doc.root();
        require_object(doc, root)?;
        let api_version = owned_field_str(doc, root, "apiVersion");
        let kind = owned_field_str(doc, root, "kind");
        let metadata_id = doc.get_field(root, "metadata");
        let resource_version = metadata_id
            .and_then(|meta| field_str(doc, meta, "resourceVersion"))
            .or_else(|| field_str(doc, root, "resourceVersion"))
            .unwrap_or("")
            .to_owned();
        let continue_token = metadata_id
            .and_then(|meta| field_str(doc, meta, "continue"))
            .or_else(|| field_str(doc, root, "continue"))
            .filter(|token| !token.is_empty())
            .map(str::to_owned);
        let column_definitions = decode_columns(doc, root)?;
        let rows = decode_rows(doc, root)?;
        Ok(Self {
            api_version,
            kind,
            resource_version,
            continue_token,
            column_definitions,
            rows,
        })
    }
}

fn decode_columns(doc: &DynDoc, root: NodeId) -> Result<Vec<TableColumnDefinition>, WireError> {
    let Some(columns_id) = doc.get_field(root, "columnDefinitions") else {
        return Ok(Vec::new());
    };
    let columns = require_array(doc, columns_id)?;
    let mut out = Vec::with_capacity(columns.len());
    for &column in columns {
        require_object(doc, column)?;
        let priority_raw = doc
            .get_field(column, "priority")
            .and_then(|id| doc.as_i64(id))
            .unwrap_or(0);
        let priority = i32::try_from(priority_raw).map_err(|_err| {
            err_cold(
                WireErrorKind::InvalidField,
                column.index() as usize,
                "column priority out of i32 range",
            )
        })?;
        out.push(TableColumnDefinition {
            name: owned_field_str(doc, column, "name"),
            type_: owned_field_str(doc, column, "type"),
            format: owned_field_str(doc, column, "format"),
            description: owned_field_str(doc, column, "description"),
            priority,
        });
    }
    Ok(out)
}

fn decode_rows(doc: &DynDoc, root: NodeId) -> Result<Vec<TableRow>, WireError> {
    let Some(rows_id) = doc.get_field(root, "rows") else {
        return Ok(Vec::new());
    };
    let rows = require_array(doc, rows_id)?;
    let mut out = Vec::with_capacity(rows.len());
    for &row in rows {
        require_object(doc, row)?;
        let cells = match doc.get_field(row, "cells") {
            Some(cells_id) => {
                let cells_array = require_array(doc, cells_id)?;
                let mut decoded = Vec::with_capacity(cells_array.len());
                for &cell in cells_array {
                    decoded.push(TableCell::from_node(doc, cell)?);
                }
                decoded
            }
            None => Vec::new(),
        };
        let object = match doc.get_field(row, "object") {
            Some(object_id) if !doc.is_null(object_id) => {
                Some(TableObject::from_node(doc, object_id)?)
            }
            _ => None,
        };
        out.push(TableRow { cells, object });
    }
    Ok(out)
}

/// Decodes a `Table` from JSON bytes.
///
/// # Errors
/// Returns a [`WireError`] on malformed JSON or schema violations.
pub fn decode_table_json(input: &[u8]) -> Result<Table, WireError> {
    Table::from_json(input)
}

/// Alias for [`decode_table_json`].
///
/// # Errors
/// Returns a [`WireError`] on malformed JSON or schema violations.
pub fn decode_table(input: &[u8]) -> Result<Table, WireError> {
    Table::from_json(input)
}
