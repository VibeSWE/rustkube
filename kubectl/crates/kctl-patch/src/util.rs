//! Internal shared helpers for copying, comparison, and document construction.

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId};

use crate::error::{PatchError, PatchErrorKind, err_cold};

/// Maps a [`kctl_dyndoc::Error`] into a cold [`PatchError`].
pub(crate) fn map_dyndoc(err: &kctl_dyndoc::Error) -> PatchError {
    err_cold(PatchErrorKind::DynDoc, err.to_string())
}

/// Pushes a sorted object node, mapping builder errors.
pub(crate) fn push_object(
    builder: &mut DocBuilder<'_>,
    entries: &[(&str, NodeId)],
) -> Result<NodeId, PatchError> {
    builder.push_object(entries).map_err(|err| map_dyndoc(&err))
}

/// Builds a fresh document whose root is produced by `build`.
pub(crate) fn build_doc<F>(build: F) -> Result<DynDoc, PatchError>
where
    F: for<'a> FnOnce(&mut DocBuilder<'a>) -> Result<NodeId, PatchError>,
{
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let root = build(&mut builder)?;
        builder.set_root(root);
    }
    Ok(out)
}

/// Clones a complete document into a fresh arena.
pub(crate) fn clone_doc(src: &DynDoc) -> Result<DynDoc, PatchError> {
    build_doc(|builder| Ok(builder.copy_subtree(src, src.root())))
}

/// Structural equality between two nodes in two documents, including cross
/// integer/float numeric comparison by bit-equal `f64` value.
pub(crate) fn nodes_equal(a: &DynDoc, a_id: NodeId, b: &DynDoc, b_id: NodeId) -> bool {
    let mut stack = vec![(a_id, b_id)];
    while let Some((left_id, right_id)) = stack.pop() {
        let (Some(left), Some(right)) = (a.node(left_id), b.node(right_id)) else {
            return false;
        };
        match (*left, *right) {
            (DynNode::Null, DynNode::Null) => {}
            (DynNode::Bool(x), DynNode::Bool(y)) => {
                if x != y {
                    return false;
                }
            }
            (DynNode::Int(x), DynNode::Int(y)) => {
                if x != y {
                    return false;
                }
            }
            (DynNode::Float(x), DynNode::Float(y)) => {
                if x.to_bits() != y.to_bits() {
                    return false;
                }
            }
            (DynNode::Int(x), DynNode::Float(y)) => {
                if (x as f64).to_bits() != y.to_bits() {
                    return false;
                }
            }
            (DynNode::Float(x), DynNode::Int(y)) => {
                if x.to_bits() != (y as f64).to_bits() {
                    return false;
                }
            }
            (DynNode::Str(x), DynNode::Str(y)) => {
                if a.str_span(x) != b.str_span(y) {
                    return false;
                }
            }
            (DynNode::Array { .. }, DynNode::Array { .. }) => {
                let (Some(xs), Some(ys)) = (a.array(left_id), b.array(right_id)) else {
                    return false;
                };
                if xs.len() != ys.len() {
                    return false;
                }
                for (&x, &y) in xs.iter().zip(ys) {
                    stack.push((x, y));
                }
            }
            (DynNode::Object { .. }, DynNode::Object { .. }) => {
                let (Some(xs), Some(ys)) = (a.object(left_id), b.object(right_id)) else {
                    return false;
                };
                if xs.len() != ys.len() {
                    return false;
                }
                for (x, y) in xs.iter().zip(ys) {
                    if a.entry_key(x) != b.entry_key(y) {
                        return false;
                    }
                    stack.push((x.val, y.val));
                }
            }
            _ => return false,
        }
    }
    true
}

/// Returns the node at `id` or a cold invalid-node error.
pub(crate) fn require_node(doc: &DynDoc, id: NodeId) -> Result<DynNode, PatchError> {
    let Some(node) = doc.node(id).copied() else {
        return Err(err_cold(
            PatchErrorKind::InvalidNode,
            format!("node {} is out of bounds", id.index()),
        ));
    };
    Ok(node)
}
