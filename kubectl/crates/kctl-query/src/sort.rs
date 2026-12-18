//! `--sort-by` list ordering over compiled jsonpath keys.

use core::cmp::Ordering;
use std::borrow::Cow;

use kctl_dyndoc::{DynDoc, DynNode, NodeId};

use crate::error::{QueryError, QueryErrorKind, err_cold};
use crate::eval::QueryScratch;
use crate::parser::parse_path_expression_maybe_braced;

/// Evaluates `expr` once per list item and returns item indices in sorted order.
///
/// `list_node` may identify the array node directly (for example a List's `items` node) or
/// an object containing an `items` array. Values compare numerically when both are numbers,
/// lexicographically for strings, by boolean order for booleans, and missing/null values sort
/// last. Ties retain their original relative order.
///
/// # Errors
/// Returns a cold [`QueryError`] when `expr` is malformed, `list_node` is not a list, or
/// evaluation fails.
pub fn sort_list_indices(
    doc: &DynDoc,
    list_node: NodeId,
    expr: &str,
) -> Result<Vec<usize>, QueryError> {
    let normalized = normalize_sort_expr(expr);
    let path = parse_path_expression_maybe_braced(&normalized)?;
    let items = list_items(doc, list_node)?;
    let mut scratch = QueryScratch::new();
    let mut keys: Vec<Option<NodeId>> = Vec::with_capacity(items.len());
    for &item in items {
        path.eval_from(doc, item, &mut scratch, 0)?;
        let key = scratch.slot_mut(0)?.current.first().copied();
        keys.push(key);
    }
    let mut indices: Vec<usize> = (0..items.len()).collect();
    indices.sort_by(|&left, &right| {
        compare_keys(doc, &keys, left, right).then_with(|| left.cmp(&right))
    });
    Ok(indices)
}

fn needs_dot_prefix(expr: &str) -> bool {
    !expr.is_empty()
        && !expr
            .as_bytes()
            .first()
            .is_some_and(|byte| matches!(byte, b'.' | b'$' | b'@' | b'['))
}

fn normalize_sort_expr(src: &str) -> Cow<'_, str> {
    let trimmed = src.trim();
    if let Some(inner) = trimmed
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    {
        let inner = inner.trim();
        if needs_dot_prefix(inner) {
            return Cow::Owned(format!(".{inner}"));
        }
        return Cow::Borrowed(trimmed);
    }
    if needs_dot_prefix(trimmed) {
        return Cow::Owned(format!(".{trimmed}"));
    }
    Cow::Borrowed(trimmed)
}

fn list_items(doc: &DynDoc, list_node: NodeId) -> Result<&[NodeId], QueryError> {
    if let Some(items) = doc.array(list_node) {
        return Ok(items);
    }
    if let Some(items_id) = doc.get_field(list_node, "items") {
        if let Some(items) = doc.array(items_id) {
            return Ok(items);
        }
    }
    Err(err_cold(
        QueryErrorKind::InvalidNode,
        usize::try_from(list_node.index()).unwrap_or(0),
        "list node is not an array or an object with an `items` array",
    ))
}

fn compare_keys(doc: &DynDoc, keys: &[Option<NodeId>], left: usize, right: usize) -> Ordering {
    let left_key = keys.get(left).copied().flatten();
    let right_key = keys.get(right).copied().flatten();
    match (left_key, right_key) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => compare_nodes(doc, a, b),
    }
}

fn sort_rank(node: Option<&DynNode>) -> u8 {
    match node {
        Some(DynNode::Int(_) | DynNode::Float(_)) => 0,
        Some(DynNode::Str(_)) => 1,
        Some(DynNode::Bool(_)) => 2,
        Some(DynNode::Array { .. } | DynNode::Object { .. }) => 3,
        Some(DynNode::Null) | None => 4,
    }
}

fn compare_nodes(doc: &DynDoc, left: NodeId, right: NodeId) -> Ordering {
    let left_node = doc.node(left);
    let right_node = doc.node(right);
    let left_rank = sort_rank(left_node);
    let right_rank = sort_rank(right_node);
    if left_rank != right_rank {
        return left_rank.cmp(&right_rank);
    }
    match (left_node, right_node) {
        (Some(DynNode::Int(x)), Some(DynNode::Int(y))) => x.cmp(y),
        (Some(DynNode::Int(x)), Some(DynNode::Float(y))) => (*x as f64).total_cmp(y),
        (Some(DynNode::Float(x)), Some(DynNode::Int(y))) => x.total_cmp(&(*y as f64)),
        (Some(DynNode::Float(x)), Some(DynNode::Float(y))) => x.total_cmp(y),
        (Some(DynNode::Str(x)), Some(DynNode::Str(y))) => doc.str_span(*x).cmp(doc.str_span(*y)),
        (Some(DynNode::Bool(x)), Some(DynNode::Bool(y))) => x.cmp(y),
        _ => Ordering::Equal,
    }
}
