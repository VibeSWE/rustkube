//! Small internal JSON value tree used to assemble and edit dynamic documents.

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub(crate) fn s(value: impl Into<String>) -> Self {
        Self::Str(value.into())
    }

    pub(crate) fn b(value: bool) -> Self {
        Self::Bool(value)
    }

    pub(crate) fn i(value: i64) -> Self {
        Self::Int(value)
    }

    pub(crate) fn arr(items: Vec<Self>) -> Self {
        Self::Array(items)
    }

    pub(crate) fn obj(pairs: Vec<(&str, Self)>) -> Self {
        Self::Object(
            pairs
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    pub(crate) fn obj_s(pairs: Vec<(String, Self)>) -> Self {
        Self::Object(pairs)
    }

    pub(crate) fn from_doc(doc: &DynDoc) -> Self {
        Self::from_node(doc, doc.root())
    }

    pub(crate) fn from_node(doc: &DynDoc, id: NodeId) -> Self {
        match doc.node(id) {
            Some(DynNode::Null) | None => Self::Null,
            Some(DynNode::Bool(flag)) => Self::Bool(*flag),
            Some(DynNode::Int(number)) => Self::Int(*number),
            Some(DynNode::Float(number)) => Self::Str(format_float(*number)),
            Some(DynNode::Str(span)) => Self::Str(doc.str_span(*span).to_owned()),
            Some(DynNode::Array { .. }) => Self::Array(
                doc.array(id)
                    .map(|nodes| {
                        nodes
                            .iter()
                            .map(|&node| Self::from_node(doc, node))
                            .collect()
                    })
                    .unwrap_or_default(),
            ),
            Some(DynNode::Object { .. }) => Self::Object(
                doc.object(id)
                    .map(|entries| {
                        entries
                            .iter()
                            .map(|entry| {
                                (
                                    doc.entry_key(entry).to_owned(),
                                    Self::from_node(doc, entry.val),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            ),
        }
    }

    pub(crate) fn to_doc(&self) -> Result<DynDoc, kctl_dyndoc::Error> {
        let mut doc = DynDoc::new_null();
        {
            let mut builder = doc.builder();
            let root = self.build(&mut builder)?;
            builder.set_root(root);
        }
        Ok(doc)
    }

    fn build(&self, builder: &mut DocBuilder<'_>) -> Result<NodeId, kctl_dyndoc::Error> {
        match self {
            Self::Null => Ok(builder.push_null()),
            Self::Bool(flag) => Ok(builder.push_bool(*flag)),
            Self::Int(number) => Ok(builder.push_i64(*number)),
            Self::Str(text) => Ok(builder.push_str(text)),
            Self::Array(items) => {
                let mut ids = Vec::with_capacity(items.len());
                for item in items {
                    ids.push(item.build(builder)?);
                }
                Ok(builder.push_array(&ids))
            }
            Self::Object(pairs) => {
                let mut built: Vec<(String, NodeId)> = Vec::with_capacity(pairs.len());
                for (key, item) in pairs {
                    built.push((key.clone(), item.build(builder)?));
                }
                let entries: Vec<(&str, NodeId)> =
                    built.iter().map(|(key, id)| (key.as_str(), *id)).collect();
                builder.push_object(&entries)
            }
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        let Self::Object(pairs) = self else {
            return None;
        };
        pairs
            .iter()
            .find(|(existing, _)| existing == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut Self> {
        let Self::Object(pairs) = self else {
            return None;
        };
        pairs
            .iter_mut()
            .find(|(existing, _)| existing == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn set(&mut self, key: &str, value: Self) {
        if let Self::Object(pairs) = self {
            if let Some((_, existing)) = pairs.iter_mut().find(|(existing, _)| existing == key) {
                *existing = value;
            } else {
                pairs.push((key.to_owned(), value));
            }
        }
    }

    pub(crate) fn remove(&mut self, key: &str) -> Option<Self> {
        let Self::Object(pairs) = self else {
            return None;
        };
        let index = pairs.iter().position(|(existing, _)| existing == key)?;
        Some(pairs.remove(index).1)
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_array_mut(&mut self) -> Option<&mut Vec<Self>> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Recursively removes object entries whose value is `null`.
    pub(crate) fn prune_nulls(&mut self) {
        match self {
            Self::Object(pairs) => {
                pairs.retain(|(_, value)| !matches!(value, Self::Null));
                for (_, value) in pairs {
                    value.prune_nulls();
                }
            }
            Self::Array(items) => {
                for item in items {
                    item.prune_nulls();
                }
            }
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::Str(_) => {}
        }
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Str(value.to_owned())
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Str(value)
    }
}

fn format_float(value: f64) -> String {
    if value.fract().abs() <= f64::EPSILON {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}
