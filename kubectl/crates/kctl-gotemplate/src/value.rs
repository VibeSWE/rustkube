//! Runtime values, resolution against the `DynDoc` arena, and Go-style formatting.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;

use kctl_dyndoc::{DynDoc, DynNode, NodeId};

use crate::builtins::Builtin;

/// Runtime value during template evaluation.
#[derive(Clone, Debug)]
pub(crate) enum Value<'a> {
    /// Missing map key or field when missing keys are tolerated.
    Missing,
    /// Explicit `nil` or JSON `null`.
    Nil,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer value.
    Int(i64),
    /// IEEE-754 floating-point value.
    Float(f64),
    /// UTF-8 string value, borrowed from the document or owned by a function result.
    Str(Cow<'a, str>),
    /// Reference to a node in the evaluated [`DynDoc`].
    Node(NodeId),
    /// Synthetic list produced by `slice` or a composite function result.
    List(Vec<Value<'a>>),
    /// Built-in function value usable by `call`.
    Func(Builtin),
}

/// A resolved view of a [`Value`] with document nodes flattened to scalars.
pub(crate) enum Resolved<'v> {
    /// Missing value sentinel.
    Missing,
    /// Nil or JSON `null`.
    Nil,
    /// Boolean scalar.
    Bool(bool),
    /// Integer scalar.
    Int(i64),
    /// Floating-point scalar.
    Float(f64),
    /// String scalar borrowed from the document or value.
    Str(Cow<'v, str>),
    /// Array node identifier.
    Array(NodeId),
    /// Object node identifier.
    Object(NodeId),
    /// Synthetic list value.
    List,
    /// Built-in function value.
    Func,
}

/// Resolves a value against `doc`, flattening [`Value::Node`] references.
pub(crate) fn resolve<'v>(doc: &'v DynDoc, value: &'v Value<'_>) -> Resolved<'v> {
    match value {
        Value::Missing => Resolved::Missing,
        Value::Nil => Resolved::Nil,
        Value::Bool(v) => Resolved::Bool(*v),
        Value::Int(v) => Resolved::Int(*v),
        Value::Float(v) => Resolved::Float(*v),
        Value::Str(cow) => Resolved::Str(Cow::Borrowed(cow.as_ref())),
        Value::Node(id) => resolve_node(doc, *id),
        Value::List(_) => Resolved::List,
        Value::Func(_) => Resolved::Func,
    }
}

fn resolve_node(doc: &DynDoc, id: NodeId) -> Resolved<'_> {
    match doc.node(id) {
        Some(DynNode::Null) => Resolved::Nil,
        Some(DynNode::Bool(v)) => Resolved::Bool(*v),
        Some(DynNode::Int(v)) => Resolved::Int(*v),
        Some(DynNode::Float(v)) => Resolved::Float(*v),
        Some(DynNode::Str(span)) => Resolved::Str(Cow::Borrowed(doc.str_span(*span))),
        Some(DynNode::Array { .. }) => Resolved::Array(id),
        Some(DynNode::Object { .. }) => Resolved::Object(id),
        None => Resolved::Missing,
    }
}

/// Returns Go `text/template` truthiness for a value.
pub(crate) fn is_truthy(doc: &DynDoc, value: &Value<'_>) -> bool {
    match resolve(doc, value) {
        Resolved::Missing | Resolved::Nil => false,
        Resolved::Bool(v) => v,
        Resolved::Int(v) => v != 0,
        Resolved::Float(v) => v.is_nan() || v > 0.0 || v < 0.0,
        Resolved::Str(v) => !v.is_empty(),
        Resolved::Array(id) => doc.array(id).is_some_and(|items| !items.is_empty()),
        Resolved::Object(id) => doc.object(id).is_some_and(|entries| !entries.is_empty()),
        Resolved::List => match value {
            Value::List(items) => !items.is_empty(),
            _ => false,
        },
        Resolved::Func => true,
    }
}

/// Returns the Go-style dynamic type name of a value.
pub(crate) fn type_name(doc: &DynDoc, value: &Value<'_>) -> &'static str {
    match resolve(doc, value) {
        Resolved::Missing | Resolved::Nil => "<nil>",
        Resolved::Bool(_) => "bool",
        Resolved::Int(_) => "int",
        Resolved::Float(_) => "float64",
        Resolved::Str(_) => "string",
        Resolved::Array(_) | Resolved::List => "[]interface {}",
        Resolved::Object(_) => "map[string]interface {}",
        Resolved::Func => "func()",
    }
}

/// Appends formatted output to a `String` without propagating the infallible write error.
pub(crate) fn push_args(out: &mut String, args: fmt::Arguments<'_>) {
    fmt::Write::write_fmt(out, args).unwrap_or(());
}

/// Formats a float using Go `%v`-style shortest representation.
pub(crate) fn format_float(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 {
            "+Inf".to_owned()
        } else {
            "-Inf".to_owned()
        };
    }
    let mut out = String::new();
    push_args(&mut out, format_args!("{value}"));
    out
}

/// Formats a value using Go `fmt.Sprint`-like output for nested containers.
pub(crate) fn format_go(doc: &DynDoc, value: &Value<'_>) -> String {
    let mut out = String::new();
    write_go(doc, value, &mut out);
    out
}

/// Appends Go `fmt.Sprint`-style text for `value` into `out`.
pub(crate) fn write_go(doc: &DynDoc, value: &Value<'_>, out: &mut String) {
    match value {
        Value::Missing | Value::Nil => out.push_str("<nil>"),
        Value::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        Value::Int(v) => push_args(out, format_args!("{v}")),
        Value::Float(v) => write_float(out, *v),
        Value::Str(v) => out.push_str(v.as_ref()),
        Value::Node(id) => write_node(doc, *id, out),
        Value::List(items) => write_list(doc, items, out),
        Value::Func(_) => out.push_str("0x0"),
    }
}

fn write_float(out: &mut String, value: f64) {
    if value.is_nan() {
        out.push_str("NaN");
    } else if value.is_infinite() {
        out.push_str(if value > 0.0 { "+Inf" } else { "-Inf" });
    } else {
        push_args(out, format_args!("{value}"));
    }
}

fn write_node(doc: &DynDoc, id: NodeId, out: &mut String) {
    match doc.node(id) {
        Some(DynNode::Null) | None => out.push_str("<nil>"),
        Some(DynNode::Bool(v)) => out.push_str(if *v { "true" } else { "false" }),
        Some(DynNode::Int(v)) => push_args(out, format_args!("{v}")),
        Some(DynNode::Float(v)) => write_float(out, *v),
        Some(DynNode::Str(span)) => out.push_str(doc.str_span(*span)),
        Some(DynNode::Array { .. }) => {
            let items = doc.array(id).unwrap_or(&[]);
            out.push('[');
            for (index, &item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(' ');
                }
                write_node(doc, item, out);
            }
            out.push(']');
        }
        Some(DynNode::Object { .. }) => {
            let entries = doc.object(id).unwrap_or(&[]);
            out.push_str("map[");
            for (index, entry) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(' ');
                }
                out.push_str(doc.entry_key(entry));
                out.push(':');
                write_node(doc, entry.val, out);
            }
            out.push(']');
        }
    }
}

fn write_list(doc: &DynDoc, items: &[Value<'_>], out: &mut String) {
    out.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        write_go(doc, item, out);
    }
    out.push(']');
}

/// Compares two values for ordering, returning `None` when they are not comparable.
pub(crate) fn compare_values(
    doc: &DynDoc,
    left: &Value<'_>,
    right: &Value<'_>,
) -> Option<Ordering> {
    let left = resolve(doc, left);
    let right = resolve(doc, right);
    match (left, right) {
        (Resolved::Int(a), Resolved::Int(b)) => Some(a.cmp(&b)),
        (Resolved::Float(a), Resolved::Float(b)) => a.partial_cmp(&b),
        (Resolved::Int(a), Resolved::Float(b)) => compare_int_float(a, b),
        (Resolved::Float(a), Resolved::Int(b)) => compare_int_float(b, a).map(Ordering::reverse),
        (Resolved::Str(a), Resolved::Str(b)) => Some(a.as_ref().cmp(b.as_ref())),
        _ => None,
    }
}

fn compare_int_float(integer: i64, float: f64) -> Option<Ordering> {
    if float.is_nan() {
        return None;
    }
    let converted = integer as f64;
    converted.partial_cmp(&float)
}

/// Tests value equality using Go template rules for basic scalar types.
pub(crate) fn values_equal(doc: &DynDoc, left: &Value<'_>, right: &Value<'_>) -> Option<bool> {
    let left = resolve(doc, left);
    let right = resolve(doc, right);
    match (left, right) {
        (Resolved::Int(a), Resolved::Int(b)) => Some(a == b),
        (Resolved::Bool(a), Resolved::Bool(b)) => Some(a == b),
        (Resolved::Str(a), Resolved::Str(b)) => Some(a.as_ref() == b.as_ref()),
        (Resolved::Float(a), Resolved::Float(b)) => {
            Some(a.partial_cmp(&b) == Some(Ordering::Equal))
        }
        (Resolved::Int(a), Resolved::Float(b)) | (Resolved::Float(b), Resolved::Int(a)) => {
            Some(compare_int_float(a, b) == Some(Ordering::Equal))
        }
        (Resolved::Missing | Resolved::Nil, Resolved::Missing | Resolved::Nil) => Some(true),
        (Resolved::Array(_) | Resolved::Object(_) | Resolved::List | Resolved::Func, _)
        | (_, Resolved::Array(_) | Resolved::Object(_) | Resolved::List | Resolved::Func) => None,
        _ => Some(false),
    }
}

/// Extracts a string value, returning `None` for non-string values.
pub(crate) fn as_str<'v>(doc: &'v DynDoc, value: &'v Value<'_>) -> Option<Cow<'v, str>> {
    match resolve(doc, value) {
        Resolved::Str(text) => Some(text),
        _ => None,
    }
}

/// Extracts a signed integer value, returning `None` for non-integer values.
pub(crate) fn as_int(doc: &DynDoc, value: &Value<'_>) -> Option<i64> {
    match resolve(doc, value) {
        Resolved::Int(v) => Some(v),
        _ => None,
    }
}
