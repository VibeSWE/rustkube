//! Owned JSON-like value tree used internally by the Kustomize engine.

use std::collections::BTreeMap;

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId};

use crate::error::{KustomizeError, KustomizeErrorKind, err_cold};

/// Owned dynamic value with sorted object keys, convertible to and from [`DynDoc`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Val {
    /// JSON `null`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// IEEE-754 float.
    Float(f64),
    /// UTF-8 string.
    Str(String),
    /// Ordered array.
    Array(Vec<Val>),
    /// Sorted string-keyed map.
    Map(BTreeMap<String, Val>),
}

impl Val {
    /// Returns a map view when this value is an object.
    #[must_use]
    pub(crate) fn as_map(&self) -> Option<&BTreeMap<String, Val>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    /// Returns a mutable map view when this value is an object.
    #[must_use]
    pub(crate) fn as_map_mut(&mut self) -> Option<&mut BTreeMap<String, Val>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    /// Returns an array view when this value is an array.
    #[must_use]
    pub(crate) fn as_array(&self) -> Option<&[Val]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Returns a string view when this value is a string.
    #[must_use]
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    /// Returns an integer view when this value is an integer.
    #[must_use]
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }

    /// Returns a boolean view when this value is a boolean.
    #[must_use]
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Reads an object field by key.
    #[must_use]
    pub(crate) fn get(&self, key: &str) -> Option<&Val> {
        self.as_map().and_then(|map| map.get(key))
    }

    /// Reads a string field from an object.
    #[must_use]
    pub(crate) fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Self::as_str)
    }

    /// Reads a boolean field from an object.
    #[must_use]
    pub(crate) fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(Self::as_bool)
    }

    /// Reads an integer field from an object.
    #[must_use]
    pub(crate) fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(Self::as_i64)
    }

    /// Reads a string-list field from an object.
    #[must_use]
    pub(crate) fn get_str_list(&self, key: &str) -> Vec<String> {
        self.get(key)
            .and_then(Self::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Converts this value into a fresh [`DynDoc`].
    #[must_use]
    pub(crate) fn to_dyn_doc(&self) -> DynDoc {
        let mut doc = DynDoc::new_null();
        let root = {
            let mut builder = doc.builder();
            let root = builder.copy_val(self);
            builder.set_root(root);
            root
        };
        doc.root = root;
        doc
    }

    /// Converts a [`DynDoc`] root into an owned value tree.
    ///
    /// # Errors
    /// Returns [`KustomizeErrorKind::InvalidResource`] for invalid node identifiers.
    pub(crate) fn from_dyn_doc(doc: &DynDoc) -> Result<Self, KustomizeError> {
        Self::from_dyn_node(doc, doc.root())
    }

    /// Converts an arbitrary [`DynDoc`] node into an owned value tree.
    ///
    /// # Errors
    /// Returns [`KustomizeErrorKind::InvalidResource`] for invalid node identifiers.
    pub(crate) fn from_dyn_node(doc: &DynDoc, id: NodeId) -> Result<Self, KustomizeError> {
        let Some(node) = doc.node(id).copied() else {
            return Err(err_cold(
                KustomizeErrorKind::InvalidResource,
                "dangling document node reference",
            ));
        };
        match node {
            DynNode::Null => Ok(Self::Null),
            DynNode::Bool(value) => Ok(Self::Bool(value)),
            DynNode::Int(value) => Ok(Self::Int(value)),
            DynNode::Float(value) => Ok(Self::Float(value)),
            DynNode::Str(span) => doc
                .try_str_span(span)
                .map(|value| Self::Str(value.to_owned()))
                .ok_or_else(|| {
                    err_cold(KustomizeErrorKind::InvalidResource, "invalid string span")
                }),
            DynNode::Array { .. } => {
                let Some(items) = doc.array(id) else {
                    return Err(err_cold(
                        KustomizeErrorKind::InvalidResource,
                        "invalid array node",
                    ));
                };
                let mut out = Vec::with_capacity(items.len());
                for &item in items {
                    out.push(Self::from_dyn_node(doc, item)?);
                }
                Ok(Self::Array(out))
            }
            DynNode::Object { .. } => {
                let Some(entries) = doc.object(id) else {
                    return Err(err_cold(
                        KustomizeErrorKind::InvalidResource,
                        "invalid object node",
                    ));
                };
                let mut out = BTreeMap::new();
                for entry in entries {
                    let key = doc.entry_key(entry).to_owned();
                    let value = Self::from_dyn_node(doc, entry.val)?;
                    out.insert(key, value);
                }
                Ok(Self::Map(out))
            }
        }
    }
}

trait BuilderValExt {
    fn copy_val(&mut self, value: &Val) -> NodeId;
}

impl BuilderValExt for DocBuilder<'_> {
    fn copy_val(&mut self, value: &Val) -> NodeId {
        match value {
            Val::Null => self.push_null(),
            Val::Bool(flag) => self.push_bool(*flag),
            Val::Int(number) => self.push_i64(*number),
            Val::Float(number) => self.push_f64(*number),
            Val::Str(text) => self.push_str(text),
            Val::Array(items) => {
                let ids: Vec<NodeId> = items.iter().map(|item| self.copy_val(item)).collect();
                self.push_array(&ids)
            }
            Val::Map(map) => {
                let pairs: Vec<(&str, NodeId)> = map
                    .iter()
                    .map(|(key, value)| (key.as_str(), self.copy_val(value)))
                    .collect();
                match self.push_object(&pairs) {
                    Ok(id) => id,
                    Err(_) => self.push_null(),
                }
            }
        }
    }
}

/// Scalar-to-string conversion used for Kubernetes string maps.
#[must_use]
pub(crate) fn scalar_to_string(value: &Val) -> Option<String> {
    match value {
        Val::Str(text) => Some(text.clone()),
        Val::Int(number) => Some(number.to_string()),
        Val::Bool(flag) => Some(flag.to_string()),
        Val::Float(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Reads a `map<string,string>` field from an object.
#[must_use]
pub(crate) fn get_string_map(value: &Val, key: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(Val::Map(map)) = value.get(key) {
        for (entry_key, entry_value) in map {
            if let Some(text) = scalar_to_string(entry_value) {
                out.insert(entry_key.clone(), text);
            }
        }
    }
    out
}

/// Parses `group/version` or `version` into `(group, version)`.
#[must_use]
pub(crate) fn parse_api_version(api_version: &str) -> (String, String) {
    match api_version.split_once('/') {
        Some((group, version)) => (group.to_owned(), version.to_owned()),
        None => (String::new(), api_version.to_owned()),
    }
}
