//! Line-oriented YAML 1.2 parser with YAML 1.1 scalar compatibility.

#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::too_many_arguments,
    clippy::needless_pass_by_value
)]

use std::collections::{BTreeMap, BTreeSet};

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId, ObjectEntry, ParseLimits, parse_json};

use crate::YamlLimits;
use crate::error::{YamlError, YamlErrorKind, err_cold};
use crate::scalar::{
    ScalarValue, TagKind, classify_plain_scalar, parse_tag_bool, parse_tag_float, parse_tag_int,
    parse_tag_token,
};

const HARD_DEPTH_LIMIT: usize = 256;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct AnchorInfo {
    id: NodeId,
    node_count: usize,
}

#[derive(Clone, Debug, Default)]
struct Prelude {
    anchor: Option<String>,
    tag: Option<TagKind>,
}

fn merge_prelude(outer: Prelude, inner: Prelude) -> Prelude {
    Prelude {
        anchor: inner.anchor.or(outer.anchor),
        tag: inner.tag.or(outer.tag),
    }
}

#[derive(Clone, Debug)]
struct MapKey {
    text: String,
    merge: bool,
}

#[derive(Copy, Clone, Debug)]
struct Cursor {
    line: usize,
    col: usize,
}

enum AliasTask {
    Visit(NodeId),
    BuildArray { len: usize },
    BuildObject { start: usize, len: usize },
}

/// Parses a YAML stream into non-empty documents.
pub(crate) fn parse_stream(input: &str, limits: YamlLimits) -> Result<Vec<DynDoc>, YamlError> {
    if input.len() > limits.max_bytes {
        return Err(err_cold(
            YamlErrorKind::MaxBytesExceeded,
            1,
            1,
            format!(
                "input length {} exceeds limit {}",
                input.len(),
                limits.max_bytes
            ),
        ));
    }
    if u32::try_from(input.len()).is_err() {
        return Err(err_cold(
            YamlErrorKind::MaxBytesExceeded,
            1,
            1,
            "input exceeds 4 GiB span address space",
        ));
    }
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    if let Some(docs) = try_parse_concatenated_json(stripped, limits)? {
        return Ok(docs);
    }
    let mut lines: Vec<&str> = stripped
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    if stripped.ends_with('\n') {
        lines.pop();
    }
    let chunks = split_documents(&lines);
    let mut docs = Vec::new();
    for chunk in chunks {
        if !chunk.iter().any(|line| line_has_content(line)) {
            continue;
        }
        if docs.len() >= limits.max_docs {
            return Err(err_cold(
                YamlErrorKind::MaxDocsExceeded,
                1,
                1,
                format!("document count exceeds limit {}", limits.max_docs),
            ));
        }
        if let Some(doc) = parse_document(chunk, limits)? {
            docs.push(doc);
        }
    }
    Ok(docs)
}

fn try_parse_concatenated_json(
    input: &str,
    limits: YamlLimits,
) -> Result<Option<Vec<DynDoc>>, YamlError> {
    let bytes = input.as_bytes();
    let mut start = skip_json_whitespace(bytes, 0);
    let Some(&first) = bytes.get(start) else {
        return Ok(None);
    };
    if first != b'{' && first != b'[' {
        return Ok(None);
    }
    let mut slices: Vec<&[u8]> = Vec::new();
    while start < bytes.len() {
        let Some(end) = json_value_end(bytes, start) else {
            return Ok(None);
        };
        let Some(slice) = bytes.get(start..end) else {
            return Ok(None);
        };
        slices.push(slice);
        start = skip_json_whitespace(bytes, end);
        if let Some(&next) = bytes.get(start) {
            if next != b'{' && next != b'[' {
                return Ok(None);
            }
        }
    }
    if slices.is_empty() {
        return Ok(None);
    }
    if slices.len() > limits.max_docs {
        return Err(err_cold(
            YamlErrorKind::MaxDocsExceeded,
            1,
            1,
            format!("document count exceeds limit {}", limits.max_docs),
        ));
    }
    let parse_limits = ParseLimits {
        max_depth: limits.max_depth,
        max_bytes: limits.max_bytes,
        max_nodes: limits.max_nodes,
        reject_duplicate_keys: limits.reject_duplicate_keys,
    };
    let mut docs = Vec::with_capacity(slices.len());
    for slice in slices {
        match parse_json(slice, parse_limits) {
            Ok(doc) => docs.push(doc),
            Err(_) => return Ok(None),
        }
    }
    Ok(Some(docs))
}

fn skip_json_whitespace(bytes: &[u8], mut pos: usize) -> usize {
    while matches!(bytes.get(pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        pos += 1;
    }
    pos
}

fn json_value_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut pos = start;
    while let Some(&byte) = bytes.get(pos) {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => depth = depth.checked_add(1)?,
                b'}' | b']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(pos.saturating_add(1));
                    }
                }
                _ => {}
            }
        }
        pos = pos.saturating_add(1);
    }
    None
}

/// Parses a single YAML document (rejecting multiple non-empty documents).
pub(crate) fn parse_single(input: &str, limits: YamlLimits) -> Result<DynDoc, YamlError> {
    let mut docs = parse_stream(input, limits)?;
    match docs.len() {
        0 => Ok(DynDoc::new_null()),
        1 => Ok(docs.pop().unwrap_or_else(DynDoc::new_null)),
        count => Err(err_cold(
            YamlErrorKind::MultipleDocuments,
            1,
            1,
            format!("expected one YAML document, found {count}"),
        )),
    }
}

fn split_documents<'a>(lines: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut docs: Vec<Vec<&'a str>> = Vec::new();
    let mut current: Vec<&'a str> = Vec::new();
    for &line in lines {
        if let Some(rest) = line.strip_prefix("---") {
            let next = rest.chars().next();
            if next.is_none() || matches!(next, Some(' ' | '\t')) {
                if current.iter().any(|candidate| line_has_content(candidate)) {
                    docs.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
                let trimmed = rest.trim_start_matches([' ', '\t']);
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    current.push(trimmed);
                }
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix("...") {
            let next = rest.chars().next();
            if next.is_none() || matches!(next, Some(' ' | '\t')) {
                if current.iter().any(|candidate| line_has_content(candidate)) {
                    docs.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
                continue;
            }
        }
        current.push(line);
    }
    if current.iter().any(|candidate| line_has_content(candidate)) {
        docs.push(current);
    }
    docs
}

fn line_has_content(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    if line.starts_with('%') {
        return false;
    }
    true
}

fn parse_document(lines: Vec<&str>, limits: YamlLimits) -> Result<Option<DynDoc>, YamlError> {
    let mut parser = Parser {
        lines,
        line: 0,
        limits,
        doc: DynDoc::new_null(),
        anchors: BTreeMap::new(),
        aliases_used: 0,
        alias_expansions: 0,
    };
    let Some(first) = parser.next_content_line(0)? else {
        return Ok(None);
    };
    parser.line = first;
    let root = parser.parse_block_node(0, Prelude::default())?;
    if let Some(extra) = parser.next_content_line(parser.line)? {
        let column = parser.line_indent(extra)?.map_or(0, |(_, c)| c);
        return Err(parser.err(
            YamlErrorKind::InvalidSyntax,
            extra,
            column,
            "unexpected trailing content after document root",
        ));
    }
    parser.doc.root = root;
    Ok(Some(parser.doc))
}

struct Parser<'a> {
    lines: Vec<&'a str>,
    line: usize,
    limits: YamlLimits,
    doc: DynDoc,
    anchors: BTreeMap<String, AnchorInfo>,
    aliases_used: usize,
    alias_expansions: usize,
}

impl<'a> Parser<'a> {
    fn err(
        &self,
        kind: YamlErrorKind,
        line_idx: usize,
        col: usize,
        detail: impl Into<String>,
    ) -> YamlError {
        err_cold(
            kind,
            line_idx.saturating_add(1),
            col.saturating_add(1),
            detail,
        )
    }

    fn line_at(&self, idx: usize) -> Result<&'a str, YamlError> {
        self.lines.get(idx).copied().ok_or_else(|| {
            self.err(
                YamlErrorKind::UnexpectedEof,
                self.lines.len(),
                0,
                "unexpected end of input",
            )
        })
    }

    fn line_indent(&self, idx: usize) -> Result<Option<(usize, usize)>, YamlError> {
        let line = self.line_at(idx)?;
        let bytes = line.as_bytes();
        let mut index = 0usize;
        while bytes.get(index) == Some(&b' ') {
            index += 1;
        }
        if bytes.get(index) == Some(&b'\t') {
            let rest = line.get(index..).unwrap_or("");
            let trimmed = rest.trim_start_matches([' ', '\t']);
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return Ok(None);
            }
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                idx,
                index,
                "tab character is not allowed for block indentation",
            ));
        }
        let content = line.get(index..).unwrap_or("");
        if content.is_empty() || content.starts_with('#') {
            return Ok(None);
        }
        if index == 0 && content.starts_with('%') {
            return Ok(None);
        }
        Ok(Some((index, index)))
    }

    fn next_content_line(&self, from: usize) -> Result<Option<usize>, YamlError> {
        let mut idx = from;
        while idx < self.lines.len() {
            if self.line_indent(idx)?.is_some() {
                return Ok(Some(idx));
            }
            idx += 1;
        }
        Ok(None)
    }

    fn check_depth(&self, depth: usize, line_idx: usize, col: usize) -> Result<(), YamlError> {
        let effective = self.limits.max_depth.min(HARD_DEPTH_LIMIT);
        if depth >= effective {
            return Err(self.err(
                YamlErrorKind::MaxDepthExceeded,
                line_idx,
                col,
                format!("nesting depth exceeds limit {}", self.limits.max_depth),
            ));
        }
        Ok(())
    }

    fn ensure_node_budget(&self, add: usize, line_idx: usize, col: usize) -> Result<(), YamlError> {
        match self.doc.nodes.len().checked_add(add) {
            Some(total) if total <= self.limits.max_nodes => Ok(()),
            _ => Err(self.err(
                YamlErrorKind::MaxNodesExceeded,
                line_idx,
                col,
                format!("node count exceeds limit {}", self.limits.max_nodes),
            )),
        }
    }

    fn push_null_node(&mut self, line_idx: usize, col: usize) -> Result<NodeId, YamlError> {
        self.ensure_node_budget(1, line_idx, col)?;
        Ok(self.doc.builder().push_null())
    }

    fn push_bool_node(
        &mut self,
        value: bool,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        self.ensure_node_budget(1, line_idx, col)?;
        Ok(self.doc.builder().push_bool(value))
    }

    fn push_i64_node(
        &mut self,
        value: i64,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        self.ensure_node_budget(1, line_idx, col)?;
        Ok(self.doc.builder().push_i64(value))
    }

    fn push_f64_node(
        &mut self,
        value: f64,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        self.ensure_node_budget(1, line_idx, col)?;
        Ok(self.doc.builder().push_f64(value))
    }

    fn push_str_node(
        &mut self,
        value: &str,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        self.ensure_node_budget(1, line_idx, col)?;
        Ok(self.doc.builder().push_str(value))
    }

    fn push_array_node(
        &mut self,
        items: &[NodeId],
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        self.ensure_node_budget(1, line_idx, col)?;
        Ok(self.doc.builder().push_array(items))
    }

    fn make_scalar_node(
        &mut self,
        raw: &str,
        quoted: bool,
        tag: Option<TagKind>,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        match tag {
            Some(TagKind::Str) => self.push_str_node(raw, line_idx, col),
            Some(TagKind::Null) => self.push_null_node(line_idx, col),
            Some(TagKind::Bool) => {
                let Some(value) = parse_tag_bool(raw) else {
                    return Err(self.err(
                        YamlErrorKind::InvalidTag,
                        line_idx,
                        col,
                        "value is not a valid !!bool",
                    ));
                };
                self.push_bool_node(value, line_idx, col)
            }
            Some(TagKind::Int) => {
                let Some(value) = parse_tag_int(raw) else {
                    return Err(self.err(
                        YamlErrorKind::InvalidTag,
                        line_idx,
                        col,
                        "value is not a valid !!int",
                    ));
                };
                self.push_i64_node(value, line_idx, col)
            }
            Some(TagKind::Float) => {
                let Some(value) = parse_tag_float(raw) else {
                    return Err(self.err(
                        YamlErrorKind::InvalidTag,
                        line_idx,
                        col,
                        "value is not a valid !!float",
                    ));
                };
                self.push_f64_node(value, line_idx, col)
            }
            Some(TagKind::Map | TagKind::Seq) => Err(self.err(
                YamlErrorKind::InvalidTag,
                line_idx,
                col,
                "collection tag applied to a scalar",
            )),
            None if quoted => self.push_str_node(raw, line_idx, col),
            None => match classify_plain_scalar(raw) {
                ScalarValue::Null => self.push_null_node(line_idx, col),
                ScalarValue::Bool(value) => self.push_bool_node(value, line_idx, col),
                ScalarValue::Int(value) => self.push_i64_node(value, line_idx, col),
                ScalarValue::Float(value) => self.push_f64_node(value, line_idx, col),
                ScalarValue::Str => {
                    let owned = raw.to_owned();
                    self.push_str_node(&owned, line_idx, col)
                }
            },
        }
    }

    fn make_empty_scalar(
        &mut self,
        prelude: &Prelude,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        match prelude.tag {
            None | Some(TagKind::Null) => self.push_null_node(line_idx, col),
            Some(TagKind::Str) => self.push_str_node("", line_idx, col),
            Some(_) => Err(self.err(
                YamlErrorKind::InvalidTag,
                line_idx,
                col,
                "empty scalar cannot satisfy this tag",
            )),
        }
    }

    fn register_anchor(
        &mut self,
        prelude: &Prelude,
        id: NodeId,
        line_idx: usize,
        col: usize,
    ) -> Result<(), YamlError> {
        let Some(name) = prelude.anchor.as_deref() else {
            return Ok(());
        };
        let node_count = self.subtree_node_count(id, line_idx, col)?;
        self.anchors
            .insert(name.to_owned(), AnchorInfo { id, node_count });
        Ok(())
    }

    fn subtree_node_count(
        &self,
        id: NodeId,
        line_idx: usize,
        col: usize,
    ) -> Result<usize, YamlError> {
        let mut stack = vec![id];
        let mut count = 0usize;
        while let Some(current) = stack.pop() {
            let Some(node) = self.doc.node(current).copied() else {
                return Err(self.err(
                    YamlErrorKind::InvalidNode,
                    line_idx,
                    col,
                    format!("node id {} is out of bounds", current.index()),
                ));
            };
            count = count.saturating_add(1);
            match node {
                DynNode::Array { .. } => {
                    let Some(items) = self.doc.array(current) else {
                        return Err(self.err(
                            YamlErrorKind::InvalidNode,
                            line_idx,
                            col,
                            "array slice is out of bounds",
                        ));
                    };
                    for &child in items {
                        stack.push(child);
                    }
                }
                DynNode::Object { .. } => {
                    let Some(entries) = self.doc.object(current) else {
                        return Err(self.err(
                            YamlErrorKind::InvalidNode,
                            line_idx,
                            col,
                            "object slice is out of bounds",
                        ));
                    };
                    for entry in entries {
                        stack.push(entry.val);
                    }
                }
                _ => {}
            }
        }
        Ok(count)
    }

    fn finish_collection(
        &mut self,
        prelude: &Prelude,
        expected: TagKind,
        id: NodeId,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        if let Some(tag) = prelude.tag {
            if tag != expected {
                return Err(self.err(
                    YamlErrorKind::InvalidTag,
                    line_idx,
                    col,
                    "tag does not match collection node",
                ));
            }
        }
        self.register_anchor(prelude, id, line_idx, col)?;
        Ok(id)
    }

    fn resolve_alias(
        &mut self,
        name: &str,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        self.aliases_used = self.aliases_used.saturating_add(1);
        if self.aliases_used > self.limits.max_aliases {
            return Err(self.err(
                YamlErrorKind::MaxAliasesExceeded,
                line_idx,
                col,
                format!("alias count exceeds limit {}", self.limits.max_aliases),
            ));
        }
        let Some(info) = self.anchors.get(name).copied() else {
            return Err(self.err(
                YamlErrorKind::UndefinedAlias,
                line_idx,
                col,
                format!("alias `*{name}` references an undefined anchor"),
            ));
        };
        match self.alias_expansions.checked_add(info.node_count) {
            Some(total) if total <= self.limits.max_alias_expansions => {
                self.alias_expansions = total;
            }
            _ => {
                return Err(self.err(
                    YamlErrorKind::MaxAliasExpansionsExceeded,
                    line_idx,
                    col,
                    format!(
                        "alias expansion exceeds limit {}",
                        self.limits.max_alias_expansions
                    ),
                ));
            }
        }
        self.ensure_node_budget(info.node_count, line_idx, col)?;
        self.copy_subtree(info.id, line_idx, col)
    }

    fn copy_subtree(
        &mut self,
        source: NodeId,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        let mut tasks = vec![AliasTask::Visit(source)];
        let mut results: Vec<NodeId> = Vec::new();
        while let Some(task) = tasks.pop() {
            match task {
                AliasTask::Visit(current) => {
                    let Some(node) = self.doc.node(current).copied() else {
                        return Err(self.err(
                            YamlErrorKind::InvalidNode,
                            line_idx,
                            col,
                            "alias source node is out of bounds",
                        ));
                    };
                    match node {
                        DynNode::Null
                        | DynNode::Bool(_)
                        | DynNode::Int(_)
                        | DynNode::Float(_)
                        | DynNode::Str(_) => {
                            let id =
                                NodeId(u32::try_from(self.doc.nodes.len()).map_err(|_err| {
                                    self.err(
                                        YamlErrorKind::MaxNodesExceeded,
                                        line_idx,
                                        col,
                                        "node index exceeds u32 arena address space",
                                    )
                                })?);
                            self.doc.nodes.push(node);
                            results.push(id);
                        }
                        DynNode::Array { start, len } => {
                            let start_usize = usize::try_from(start).map_err(|_err| {
                                self.err(YamlErrorKind::InvalidNode, line_idx, col, "bad start")
                            })?;
                            let len_usize = usize::try_from(len).map_err(|_err| {
                                self.err(YamlErrorKind::InvalidNode, line_idx, col, "bad length")
                            })?;
                            let Some(end) = start_usize.checked_add(len_usize) else {
                                return Err(self.err(
                                    YamlErrorKind::InvalidNode,
                                    line_idx,
                                    col,
                                    "array slice overflow",
                                ));
                            };
                            if self.doc.items.get(start_usize..end).is_none() {
                                return Err(self.err(
                                    YamlErrorKind::InvalidNode,
                                    line_idx,
                                    col,
                                    "array slice is out of bounds",
                                ));
                            }
                            tasks.push(AliasTask::BuildArray { len: len_usize });
                            for offset in (0..len_usize).rev() {
                                let Some(&child) = self.doc.items.get(start_usize + offset) else {
                                    return Err(self.err(
                                        YamlErrorKind::InvalidNode,
                                        line_idx,
                                        col,
                                        "array item index is out of bounds",
                                    ));
                                };
                                tasks.push(AliasTask::Visit(child));
                            }
                        }
                        DynNode::Object { start, len } => {
                            let start_usize = usize::try_from(start).map_err(|_err| {
                                self.err(YamlErrorKind::InvalidNode, line_idx, col, "bad start")
                            })?;
                            let len_usize = usize::try_from(len).map_err(|_err| {
                                self.err(YamlErrorKind::InvalidNode, line_idx, col, "bad length")
                            })?;
                            let Some(end) = start_usize.checked_add(len_usize) else {
                                return Err(self.err(
                                    YamlErrorKind::InvalidNode,
                                    line_idx,
                                    col,
                                    "object slice overflow",
                                ));
                            };
                            if self.doc.entries.get(start_usize..end).is_none() {
                                return Err(self.err(
                                    YamlErrorKind::InvalidNode,
                                    line_idx,
                                    col,
                                    "object slice is out of bounds",
                                ));
                            }
                            tasks.push(AliasTask::BuildObject {
                                start: start_usize,
                                len: len_usize,
                            });
                            for offset in (0..len_usize).rev() {
                                let Some(entry) =
                                    self.doc.entries.get(start_usize + offset).copied()
                                else {
                                    return Err(self.err(
                                        YamlErrorKind::InvalidNode,
                                        line_idx,
                                        col,
                                        "object entry index is out of bounds",
                                    ));
                                };
                                tasks.push(AliasTask::Visit(entry.val));
                            }
                        }
                    }
                }
                AliasTask::BuildArray { len } => {
                    let Some(result_start) = results.len().checked_sub(len) else {
                        return Err(self.err(
                            YamlErrorKind::InvalidNode,
                            line_idx,
                            col,
                            "alias result stack underflow",
                        ));
                    };
                    let Some(ids) = results.get(result_start..) else {
                        return Err(self.err(
                            YamlErrorKind::InvalidNode,
                            line_idx,
                            col,
                            "alias result slice is invalid",
                        ));
                    };
                    let doc_start = u32::try_from(self.doc.items.len()).map_err(|_err| {
                        self.err(
                            YamlErrorKind::MaxNodesExceeded,
                            line_idx,
                            col,
                            "array item arena overflow",
                        )
                    })?;
                    let doc_len = u32::try_from(len).map_err(|_err| {
                        self.err(
                            YamlErrorKind::MaxNodesExceeded,
                            line_idx,
                            col,
                            "array item count overflow",
                        )
                    })?;
                    self.doc.items.extend_from_slice(ids);
                    let id = NodeId(u32::try_from(self.doc.nodes.len()).map_err(|_err| {
                        self.err(
                            YamlErrorKind::MaxNodesExceeded,
                            line_idx,
                            col,
                            "node index exceeds u32 arena address space",
                        )
                    })?);
                    self.doc.nodes.push(DynNode::Array {
                        start: doc_start,
                        len: doc_len,
                    });
                    results.truncate(result_start);
                    results.push(id);
                }
                AliasTask::BuildObject { start, len } => {
                    let Some(result_start) = results.len().checked_sub(len) else {
                        return Err(self.err(
                            YamlErrorKind::InvalidNode,
                            line_idx,
                            col,
                            "alias result stack underflow",
                        ));
                    };
                    let doc_start = u32::try_from(self.doc.entries.len()).map_err(|_err| {
                        self.err(
                            YamlErrorKind::MaxNodesExceeded,
                            line_idx,
                            col,
                            "object entry arena overflow",
                        )
                    })?;
                    for offset in 0..len {
                        let Some(entry) = self.doc.entries.get(start + offset).copied() else {
                            return Err(self.err(
                                YamlErrorKind::InvalidNode,
                                line_idx,
                                col,
                                "object entry index is out of bounds",
                            ));
                        };
                        let Some(&child) = results.get(result_start + offset) else {
                            return Err(self.err(
                                YamlErrorKind::InvalidNode,
                                line_idx,
                                col,
                                "alias result index is out of bounds",
                            ));
                        };
                        self.doc.entries.push(ObjectEntry {
                            key: entry.key,
                            val: child,
                        });
                    }
                    let doc_len = u32::try_from(len).map_err(|_err| {
                        self.err(
                            YamlErrorKind::MaxNodesExceeded,
                            line_idx,
                            col,
                            "object entry count overflow",
                        )
                    })?;
                    let id = NodeId(u32::try_from(self.doc.nodes.len()).map_err(|_err| {
                        self.err(
                            YamlErrorKind::MaxNodesExceeded,
                            line_idx,
                            col,
                            "node index exceeds u32 arena address space",
                        )
                    })?);
                    self.doc.nodes.push(DynNode::Object {
                        start: doc_start,
                        len: doc_len,
                    });
                    results.truncate(result_start);
                    results.push(id);
                }
            }
        }
        results.pop().ok_or_else(|| {
            self.err(
                YamlErrorKind::InvalidNode,
                line_idx,
                col,
                "alias copy produced no result",
            )
        })
    }

    fn parse_block_node(&mut self, depth: usize, outer: Prelude) -> Result<NodeId, YamlError> {
        let line_idx = self.line;
        let Some((indent, content_col)) = self.line_indent(line_idx)? else {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                0,
                "expected block node",
            ));
        };
        let line = self.line_at(line_idx)?;
        let content = line.get(content_col..).unwrap_or("");
        if is_sequence_entry(content) {
            let id = self.parse_sequence(indent, None, depth)?;
            return self.finish_collection(&outer, TagKind::Seq, id, line_idx, content_col);
        }
        if content.starts_with('{') || content.starts_with('[') {
            return self.parse_value_on_line(line_idx, content_col, indent, depth, false, outer);
        }
        if split_mapping_entry(content).is_some() {
            let id = self.parse_mapping(indent, None, depth)?;
            return self.finish_collection(&outer, TagKind::Map, id, line_idx, content_col);
        }
        self.parse_value_on_line(line_idx, content_col, indent, depth, false, outer)
    }

    fn parse_mapping(
        &mut self,
        map_indent: usize,
        first: Option<(usize, usize)>,
        depth: usize,
    ) -> Result<NodeId, YamlError> {
        let start_line = first.map_or(self.line, |(line_idx, _)| line_idx);
        let start_col = first.map_or(map_indent, |(_, col)| col);
        self.check_depth(depth, start_line, start_col)?;
        let value_depth = depth.saturating_add(1);
        let mut entries: Vec<(MapKey, NodeId)> = Vec::new();
        if let Some((line_idx, col)) = first {
            self.parse_mapping_entry(line_idx, col, map_indent, value_depth, &mut entries)?;
        }
        while let Some(line_idx) = self.next_content_line(self.line)? {
            let Some((indent, content_col)) = self.line_indent(line_idx)? else {
                break;
            };
            if indent != map_indent {
                break;
            }
            let line = self.line_at(line_idx)?;
            let content = line.get(content_col..).unwrap_or("");
            if is_sequence_entry(content) || split_mapping_entry(content).is_none() {
                break;
            }
            self.line = line_idx;
            self.parse_mapping_entry(line_idx, content_col, map_indent, value_depth, &mut entries)?;
        }
        self.build_object(entries, start_line, start_col)
    }

    fn parse_mapping_entry(
        &mut self,
        line_idx: usize,
        col: usize,
        map_indent: usize,
        value_depth: usize,
        entries: &mut Vec<(MapKey, NodeId)>,
    ) -> Result<(), YamlError> {
        let line = self.line_at(line_idx)?;
        let content = line.get(col..).unwrap_or("");
        let Some((key, rest_offset)) = split_mapping_entry(content) else {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                col,
                "expected a mapping entry",
            ));
        };
        let value_col = col.saturating_add(rest_offset);
        let value = self.parse_value_on_line(
            line_idx,
            value_col,
            map_indent,
            value_depth,
            true,
            Prelude::default(),
        )?;
        entries.push((key, value));
        Ok(())
    }

    fn parse_sequence(
        &mut self,
        seq_indent: usize,
        first: Option<(usize, usize)>,
        depth: usize,
    ) -> Result<NodeId, YamlError> {
        let start_line = first.map_or(self.line, |(line_idx, _)| line_idx);
        let start_col = first.map_or(seq_indent, |(_, col)| col);
        self.check_depth(depth, start_line, start_col)?;
        let item_depth = depth.saturating_add(1);
        let mut items: Vec<NodeId> = Vec::new();
        let mut inline_first = first;
        loop {
            let (line_idx, dash_col) = if let Some(pair) = inline_first.take() {
                pair
            } else {
                let Some(line_idx) = self.next_content_line(self.line)? else {
                    break;
                };
                let Some((indent, _)) = self.line_indent(line_idx)? else {
                    break;
                };
                if indent != seq_indent {
                    break;
                }
                let line = self.line_at(line_idx)?;
                let content = line.get(indent..).unwrap_or("");
                if !is_sequence_entry(content) {
                    break;
                }
                (line_idx, indent)
            };
            self.line = line_idx;
            let item = self.parse_sequence_item(line_idx, dash_col, seq_indent, item_depth)?;
            items.push(item);
        }
        self.push_array_node(&items, start_line, start_col)
    }

    fn parse_sequence_item(
        &mut self,
        line_idx: usize,
        dash_col: usize,
        seq_indent: usize,
        value_depth: usize,
    ) -> Result<NodeId, YamlError> {
        let line = self.line_at(line_idx)?;
        let bytes = line.as_bytes();
        let mut pos = dash_col.saturating_add(1);
        while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        if pos >= bytes.len() || bytes.get(pos) == Some(&b'#') {
            return self.parse_nested_or_empty(
                line_idx,
                seq_indent,
                value_depth,
                false,
                Prelude::default(),
                line_idx,
                pos,
            );
        }
        let mut prelude = self.consume_prelude_block(line_idx, &mut pos)?;
        while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        if pos >= bytes.len() || bytes.get(pos) == Some(&b'#') {
            prelude = merge_prelude(Prelude::default(), prelude);
            return self.parse_nested_or_empty(
                line_idx,
                seq_indent,
                value_depth,
                false,
                prelude,
                line_idx,
                pos,
            );
        }
        let content = line.get(pos..).unwrap_or("");
        if !content.starts_with('{')
            && !content.starts_with('[')
            && !content.starts_with('|')
            && !content.starts_with('>')
            && split_mapping_entry(content).is_some()
        {
            let id = self.parse_mapping(pos, Some((line_idx, pos)), value_depth)?;
            return self.finish_collection(&prelude, TagKind::Map, id, line_idx, pos);
        }
        if is_sequence_entry(content) && !content.starts_with('|') && !content.starts_with('>') {
            let id = self.parse_sequence(pos, Some((line_idx, pos)), value_depth)?;
            return self.finish_collection(&prelude, TagKind::Seq, id, line_idx, pos);
        }
        self.parse_value_after_prelude(line_idx, pos, seq_indent, value_depth, prelude)
    }

    fn parse_value_on_line(
        &mut self,
        line_idx: usize,
        col: usize,
        parent_indent: usize,
        depth: usize,
        allow_indentless_seq: bool,
        outer: Prelude,
    ) -> Result<NodeId, YamlError> {
        let line = self.line_at(line_idx)?;
        let bytes = line.as_bytes();
        let mut pos = col;
        while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        if pos >= bytes.len() || bytes.get(pos) == Some(&b'#') {
            return self.parse_nested_or_empty(
                line_idx,
                parent_indent,
                depth,
                allow_indentless_seq,
                outer,
                line_idx,
                pos,
            );
        }
        let inner = self.consume_prelude_block(line_idx, &mut pos)?;
        let prelude = merge_prelude(outer, inner);
        let line = self.line_at(line_idx)?;
        let bytes = line.as_bytes();
        while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        if pos >= bytes.len() || bytes.get(pos) == Some(&b'#') {
            return self.parse_nested_or_empty(
                line_idx,
                parent_indent,
                depth,
                allow_indentless_seq,
                prelude,
                line_idx,
                pos,
            );
        }
        self.parse_value_after_prelude(line_idx, pos, parent_indent, depth, prelude)
    }

    fn parse_nested_or_empty(
        &mut self,
        line_idx: usize,
        parent_indent: usize,
        depth: usize,
        allow_indentless_seq: bool,
        prelude: Prelude,
        _err_line: usize,
        err_col: usize,
    ) -> Result<NodeId, YamlError> {
        if let Some(next_idx) = self.next_content_line(line_idx.saturating_add(1))? {
            let Some((next_indent, next_col)) = self.line_indent(next_idx)? else {
                self.line = line_idx.saturating_add(1);
                let id = self.make_empty_scalar(&prelude, line_idx, err_col)?;
                self.register_anchor(&prelude, id, line_idx, err_col)?;
                return Ok(id);
            };
            let next_line = self.line_at(next_idx)?;
            let next_content = next_line.get(next_col..).unwrap_or("");
            let nested = next_indent > parent_indent
                || (allow_indentless_seq
                    && next_indent == parent_indent
                    && is_sequence_entry(next_content));
            if nested {
                self.line = next_idx;
                return self.parse_block_node(depth, prelude);
            }
        }
        self.line = line_idx.saturating_add(1);
        let id = self.make_empty_scalar(&prelude, line_idx, err_col)?;
        self.register_anchor(&prelude, id, line_idx, err_col)?;
        Ok(id)
    }

    fn parse_value_after_prelude(
        &mut self,
        line_idx: usize,
        pos: usize,
        parent_indent: usize,
        depth: usize,
        prelude: Prelude,
    ) -> Result<NodeId, YamlError> {
        let line = self.line_at(line_idx)?;
        let Some(&first) = line.as_bytes().get(pos) else {
            self.line = line_idx.saturating_add(1);
            return self.make_empty_scalar(&prelude, line_idx, pos);
        };
        match first {
            b'|' | b'>' => self.parse_block_scalar(line_idx, pos, parent_indent, prelude),
            b'[' | b'{' => {
                let mut cursor = Cursor {
                    line: line_idx,
                    col: pos,
                };
                let id = self.parse_flow_node(&mut cursor, depth, prelude)?;
                self.validate_line_tail(cursor.line, cursor.col)?;
                self.line = cursor.line.saturating_add(1);
                Ok(id)
            }
            b'"' => self.parse_quoted_value(line_idx, pos, depth, prelude, b'"'),
            b'\'' => self.parse_quoted_value(line_idx, pos, depth, prelude, b'\''),
            b'*' => self.parse_alias_value(line_idx, pos, prelude),
            _ => self.parse_plain_block_value(line_idx, pos, parent_indent, depth, prelude),
        }
    }

    fn parse_quoted_value(
        &mut self,
        line_idx: usize,
        pos: usize,
        _depth: usize,
        prelude: Prelude,
        quote: u8,
    ) -> Result<NodeId, YamlError> {
        let mut cursor = Cursor {
            line: line_idx,
            col: pos,
        };
        let raw = self.parse_quoted_cursor(&mut cursor, quote)?;
        self.validate_line_tail(cursor.line, cursor.col)?;
        let id = self.make_scalar_node(&raw, true, prelude.tag, line_idx, pos)?;
        self.register_anchor(&prelude, id, line_idx, pos)?;
        self.line = cursor.line.saturating_add(1);
        Ok(id)
    }

    fn parse_alias_value(
        &mut self,
        line_idx: usize,
        pos: usize,
        prelude: Prelude,
    ) -> Result<NodeId, YamlError> {
        let line = self.line_at(line_idx)?;
        let name = self.read_block_anchor_name(line, pos.saturating_add(1), line_idx)?;
        let end = pos.saturating_add(1).saturating_add(name.len());
        let rest = line.get(end..).unwrap_or("");
        let trimmed = rest.trim_start_matches([' ', '\t']);
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                end,
                "unexpected content after alias",
            ));
        }
        if prelude.tag.is_some() {
            return Err(self.err(
                YamlErrorKind::InvalidTag,
                line_idx,
                pos,
                "tag cannot be applied to an alias",
            ));
        }
        let id = self.resolve_alias(&name, line_idx, pos)?;
        self.register_anchor(&prelude, id, line_idx, pos)?;
        self.line = line_idx.saturating_add(1);
        Ok(id)
    }

    fn parse_plain_block_value(
        &mut self,
        line_idx: usize,
        pos: usize,
        parent_indent: usize,
        _depth: usize,
        prelude: Prelude,
    ) -> Result<NodeId, YamlError> {
        let line = self.line_at(line_idx)?;
        let first_raw = slice_without_comment(line, pos).trim_end_matches([' ', '\t']);
        let mut raw = first_raw.to_owned();
        let mut last_line = line_idx;
        let mut scan = line_idx.saturating_add(1);
        let mut pending_blank = 0usize;
        while scan < self.lines.len() {
            let candidate = self.line_at(scan)?;
            let trimmed = candidate.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                pending_blank = pending_blank.saturating_add(1);
                scan += 1;
                continue;
            }
            let Some((indent, content_col)) = self.line_indent(scan)? else {
                pending_blank = pending_blank.saturating_add(1);
                scan += 1;
                continue;
            };
            if indent <= parent_indent {
                break;
            }
            let content = self.line_at(scan)?;
            let piece = slice_without_comment(content, content_col).trim();
            if pending_blank > 0 {
                for _ in 0..pending_blank {
                    raw.push('\n');
                }
            } else {
                raw.push(' ');
            }
            raw.push_str(piece);
            pending_blank = 0;
            last_line = scan;
            scan += 1;
        }
        let id = self.make_scalar_node(&raw, false, prelude.tag, line_idx, pos)?;
        self.register_anchor(&prelude, id, line_idx, pos)?;
        self.line = last_line.saturating_add(1);
        Ok(id)
    }

    fn parse_block_scalar(
        &mut self,
        line_idx: usize,
        col: usize,
        parent_indent: usize,
        prelude: Prelude,
    ) -> Result<NodeId, YamlError> {
        let line = self.line_at(line_idx)?;
        let bytes = line.as_bytes();
        let Some(&indicator) = bytes.get(col) else {
            return Err(self.err(
                YamlErrorKind::UnexpectedEof,
                line_idx,
                col,
                "missing block scalar indicator",
            ));
        };
        let folded = indicator == b'>';
        let mut chomp = BlockChomp::Clip;
        let mut explicit_indent: Option<usize> = None;
        let mut pos = col.saturating_add(1);
        while let Some(&byte) = bytes.get(pos) {
            match byte {
                b'-' => {
                    chomp = BlockChomp::Strip;
                    pos += 1;
                }
                b'+' => {
                    chomp = BlockChomp::Keep;
                    pos += 1;
                }
                b'1'..=b'9' => {
                    let digit = usize::from(byte - b'0');
                    explicit_indent = Some(digit);
                    pos += 1;
                }
                b' ' | b'\t' | b'#' => break,
                _ => {
                    return Err(self.err(
                        YamlErrorKind::InvalidSyntax,
                        line_idx,
                        pos,
                        "invalid block scalar header",
                    ));
                }
            }
        }
        let rest = line.get(pos..).unwrap_or("");
        let trimmed = rest.trim_start_matches([' ', '\t']);
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                pos,
                "unexpected content after block scalar header",
            ));
        }
        let explicit_content_indent = explicit_indent.map(|n| parent_indent.saturating_add(n));
        let mut content_indent = explicit_content_indent;
        let mut content_lines: Vec<String> = Vec::new();
        let mut next = line_idx.saturating_add(1);
        while next < self.lines.len() {
            let candidate = self.line_at(next)?;
            if candidate.trim_matches([' ', '\t']).is_empty() {
                content_lines.push(String::new());
                next += 1;
                continue;
            }
            let bytes = candidate.as_bytes();
            let mut spaces = 0usize;
            while bytes.get(spaces) == Some(&b' ') {
                spaces += 1;
            }
            let indent = match content_indent {
                Some(expected) => {
                    if spaces < expected {
                        break;
                    }
                    expected
                }
                None => {
                    if spaces <= parent_indent {
                        break;
                    }
                    content_indent = Some(spaces);
                    spaces
                }
            };
            let content = candidate.get(indent..).unwrap_or("");
            content_lines.push(content.to_owned());
            next += 1;
        }
        self.line = next;
        let raw = if folded {
            fold_block_lines(&content_lines)
        } else {
            literal_block_lines(&content_lines)
        };
        let chomped = apply_chomp(raw, chomp);
        let id = self.make_scalar_node(&chomped, true, prelude.tag, line_idx, col)?;
        self.register_anchor(&prelude, id, line_idx, col)?;
        Ok(id)
    }

    fn consume_prelude_block(
        &mut self,
        line_idx: usize,
        col: &mut usize,
    ) -> Result<Prelude, YamlError> {
        let mut prelude = Prelude::default();
        loop {
            let line = self.line_at(line_idx)?;
            let bytes = line.as_bytes();
            while matches!(bytes.get(*col), Some(b' ' | b'\t')) {
                *col += 1;
            }
            match bytes.get(*col).copied() {
                Some(b'&') => {
                    *col += 1;
                    let name = self.read_block_anchor_name(line, *col, line_idx)?;
                    *col = (*col).saturating_add(name.len());
                    prelude.anchor = Some(name);
                }
                Some(b'!') => {
                    let start = *col;
                    *col += 1;
                    if bytes.get(*col) == Some(&b'<') {
                        *col += 1;
                        while let Some(&byte) = bytes.get(*col) {
                            *col += 1;
                            if byte == b'>' {
                                break;
                            }
                        }
                    } else {
                        while let Some(&byte) = bytes.get(*col) {
                            if matches!(
                                byte,
                                b' ' | b'\t' | b'#' | b',' | b'[' | b']' | b'{' | b'}'
                            ) {
                                break;
                            }
                            *col += 1;
                        }
                    }
                    let token = line.get(start..*col).unwrap_or("");
                    let Some(tag) = parse_tag_token(token) else {
                        return Err(self.err(
                            YamlErrorKind::InvalidTag,
                            line_idx,
                            start,
                            format!("unknown YAML tag `{token}`"),
                        ));
                    };
                    prelude.tag = Some(tag);
                }
                _ => break,
            }
        }
        Ok(prelude)
    }

    fn read_block_anchor_name(
        &self,
        line: &str,
        col: usize,
        line_idx: usize,
    ) -> Result<String, YamlError> {
        let bytes = line.as_bytes();
        let mut end = col;
        while let Some(&byte) = bytes.get(end) {
            if matches!(byte, b' ' | b'\t' | b'#' | b',' | b'[' | b']' | b'{' | b'}') {
                break;
            }
            end += 1;
        }
        let name = line.get(col..end).unwrap_or("");
        if name.is_empty() {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                col,
                "anchor or alias name must not be empty",
            ));
        }
        Ok(name.to_owned())
    }

    fn build_object(
        &mut self,
        entries: Vec<(MapKey, NodeId)>,
        line_idx: usize,
        col: usize,
    ) -> Result<NodeId, YamlError> {
        let mut explicit: BTreeMap<String, NodeId> = BTreeMap::new();
        let mut merges: Vec<NodeId> = Vec::new();
        for (key, value) in entries {
            if key.merge {
                self.collect_merge_sources(value, &mut merges, line_idx, col)?;
            } else {
                if explicit.contains_key(&key.text) && self.limits.reject_duplicate_keys {
                    return Err(self.err(
                        YamlErrorKind::DuplicateKey,
                        line_idx,
                        col,
                        format!("duplicate object key `{}`", key.text),
                    ));
                }
                explicit.insert(key.text, value);
            }
        }
        let mut merged: BTreeMap<String, NodeId> = BTreeMap::new();
        let mut seen_merged: BTreeSet<String> = BTreeSet::new();
        for source in merges {
            let Some(source_entries) = self.doc.object(source) else {
                return Err(self.err(
                    YamlErrorKind::InvalidSyntax,
                    line_idx,
                    col,
                    "merge key value must be a mapping or sequence of mappings",
                ));
            };
            let copied: Vec<(String, NodeId)> = source_entries
                .iter()
                .map(|entry| (self.doc.entry_key(entry).to_owned(), entry.val))
                .collect();
            for (key, value) in copied {
                if explicit.contains_key(&key) || seen_merged.contains(&key) {
                    continue;
                }
                seen_merged.insert(key.clone());
                merged.insert(key, value);
            }
        }
        let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(explicit.len() + merged.len());
        for (key, value) in &explicit {
            pairs.push((key.as_str(), *value));
        }
        for (key, value) in &merged {
            pairs.push((key.as_str(), *value));
        }
        self.ensure_node_budget(1, line_idx, col)?;
        let result = {
            let mut builder = DocBuilder::new(&mut self.doc);
            builder.push_object(&pairs)
        };
        match result {
            Ok(id) => Ok(id),
            Err(error) => Err(err_cold(
                if self.limits.reject_duplicate_keys {
                    YamlErrorKind::DuplicateKey
                } else {
                    YamlErrorKind::State
                },
                line_idx.saturating_add(1),
                col.saturating_add(1),
                error.to_string(),
            )),
        }
    }

    fn collect_merge_sources(
        &self,
        id: NodeId,
        out: &mut Vec<NodeId>,
        line_idx: usize,
        col: usize,
    ) -> Result<(), YamlError> {
        let Some(node) = self.doc.node(id).copied() else {
            return Err(self.err(
                YamlErrorKind::InvalidNode,
                line_idx,
                col,
                "merge source node is out of bounds",
            ));
        };
        match node {
            DynNode::Object { .. } => {
                out.push(id);
                Ok(())
            }
            DynNode::Null => Ok(()),
            DynNode::Array { .. } => {
                let Some(items) = self.doc.array(id) else {
                    return Err(self.err(
                        YamlErrorKind::InvalidNode,
                        line_idx,
                        col,
                        "merge array slice is out of bounds",
                    ));
                };
                let children: Vec<NodeId> = items.to_vec();
                for child in children {
                    self.collect_merge_sources(child, out, line_idx, col)?;
                }
                Ok(())
            }
            _ => Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                col,
                "merge key value must be a mapping or sequence of mappings",
            )),
        }
    }

    fn validate_line_tail(&self, line_idx: usize, col: usize) -> Result<(), YamlError> {
        let line = self.line_at(line_idx)?;
        let rest = line.get(col..).unwrap_or("");
        let trimmed = rest.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            Ok(())
        } else {
            Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                col,
                "unexpected trailing content",
            ))
        }
    }

    fn flow_skip_ws(&self, cur: &mut Cursor) {
        loop {
            if cur.line >= self.lines.len() {
                return;
            }
            let Some(line) = self.lines.get(cur.line).copied() else {
                return;
            };
            let bytes = line.as_bytes();
            while matches!(bytes.get(cur.col), Some(b' ' | b'\t')) {
                cur.col += 1;
            }
            if cur.col >= bytes.len() {
                cur.line += 1;
                cur.col = 0;
                continue;
            }
            if bytes.get(cur.col) == Some(&b'#') {
                cur.line += 1;
                cur.col = 0;
                continue;
            }
            return;
        }
    }

    fn flow_peek(&self, cur: &Cursor) -> Option<u8> {
        let line = self.lines.get(cur.line).copied()?;
        line.as_bytes().get(cur.col).copied()
    }

    fn consume_prelude_flow(&mut self, cur: &mut Cursor) -> Result<Prelude, YamlError> {
        let mut prelude = Prelude::default();
        loop {
            self.flow_skip_ws(cur);
            let line_idx = cur.line;
            let Some(byte) = self.flow_peek(cur) else {
                break;
            };
            match byte {
                b'&' => {
                    cur.col += 1;
                    let name = self.read_flow_token(cur, line_idx)?;
                    prelude.anchor = Some(name);
                }
                b'!' => {
                    let start_col = cur.col;
                    cur.col += 1;
                    let first = self.flow_peek(cur);
                    if first == Some(b'<') {
                        cur.col += 1;
                        loop {
                            let Some(byte) = self.flow_peek(cur) else {
                                return Err(self.err(
                                    YamlErrorKind::UnexpectedEof,
                                    cur.line,
                                    cur.col,
                                    "unterminated verbatim tag",
                                ));
                            };
                            cur.col += 1;
                            if byte == b'>' {
                                break;
                            }
                        }
                    } else {
                        while let Some(byte) = self.flow_peek(cur) {
                            if matches!(
                                byte,
                                b' ' | b'\t' | b'#' | b',' | b'[' | b']' | b'{' | b'}'
                            ) {
                                break;
                            }
                            cur.col += 1;
                        }
                    }
                    let line = self.line_at(line_idx)?;
                    let token = line.get(start_col..cur.col).unwrap_or("");
                    let Some(tag) = parse_tag_token(token) else {
                        return Err(self.err(
                            YamlErrorKind::InvalidTag,
                            line_idx,
                            start_col,
                            format!("unknown YAML tag `{token}`"),
                        ));
                    };
                    prelude.tag = Some(tag);
                }
                _ => break,
            }
        }
        Ok(prelude)
    }

    fn read_flow_token(&self, cur: &mut Cursor, line_idx: usize) -> Result<String, YamlError> {
        let line = self.line_at(line_idx)?;
        let bytes = line.as_bytes();
        let mut end = cur.col;
        while let Some(&byte) = bytes.get(end) {
            if matches!(byte, b' ' | b'\t' | b'#' | b',' | b'[' | b']' | b'{' | b'}') {
                break;
            }
            end += 1;
        }
        let token = line.get(cur.col..end).unwrap_or("");
        if token.is_empty() {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                cur.col,
                "anchor name must not be empty",
            ));
        }
        cur.col = end;
        Ok(token.to_owned())
    }

    fn parse_flow_node(
        &mut self,
        cur: &mut Cursor,
        depth: usize,
        outer: Prelude,
    ) -> Result<NodeId, YamlError> {
        let inner = self.consume_prelude_flow(cur)?;
        let prelude = merge_prelude(outer, inner);
        self.flow_skip_ws(cur);
        let line_idx = cur.line;
        let col = cur.col;
        let Some(byte) = self.flow_peek(cur) else {
            return Err(self.err(
                YamlErrorKind::UnexpectedEof,
                line_idx,
                col,
                "unexpected end of flow node",
            ));
        };
        match byte {
            b'[' => {
                let id = self.parse_flow_sequence(cur, depth)?;
                self.finish_collection(&prelude, TagKind::Seq, id, line_idx, col)
            }
            b'{' => {
                let id = self.parse_flow_mapping(cur, depth)?;
                self.finish_collection(&prelude, TagKind::Map, id, line_idx, col)
            }
            b'"' | b'\'' => {
                let raw = self.parse_quoted_cursor(cur, byte)?;
                let id = self.make_scalar_node(&raw, true, prelude.tag, line_idx, col)?;
                self.register_anchor(&prelude, id, line_idx, col)?;
                Ok(id)
            }
            b'*' => {
                cur.col += 1;
                let name = self.read_flow_token(cur, line_idx)?;
                if prelude.tag.is_some() {
                    return Err(self.err(
                        YamlErrorKind::InvalidTag,
                        line_idx,
                        col,
                        "tag cannot be applied to an alias",
                    ));
                }
                let id = self.resolve_alias(&name, line_idx, col)?;
                self.register_anchor(&prelude, id, line_idx, col)?;
                Ok(id)
            }
            b',' | b']' | b'}' => Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                col,
                "expected a flow value",
            )),
            _ => {
                let raw = self.parse_plain_flow_scalar(cur)?;
                let id = self.make_scalar_node(&raw, false, prelude.tag, line_idx, col)?;
                self.register_anchor(&prelude, id, line_idx, col)?;
                Ok(id)
            }
        }
    }

    fn parse_flow_sequence(&mut self, cur: &mut Cursor, depth: usize) -> Result<NodeId, YamlError> {
        let start_line = cur.line;
        let start_col = cur.col;
        self.check_depth(depth, start_line, start_col)?;
        cur.col += 1;
        let mut items: Vec<NodeId> = Vec::new();
        loop {
            self.flow_skip_ws(cur);
            let Some(byte) = self.flow_peek(cur) else {
                return Err(self.err(
                    YamlErrorKind::UnexpectedEof,
                    cur.line,
                    cur.col,
                    "unterminated flow sequence",
                ));
            };
            if byte == b']' {
                cur.col += 1;
                break;
            }
            let item = self.parse_flow_node(cur, depth.saturating_add(1), Prelude::default())?;
            items.push(item);
            self.flow_skip_ws(cur);
            match self.flow_peek(cur) {
                Some(b',') => {
                    cur.col += 1;
                }
                Some(b']') => {
                    cur.col += 1;
                    break;
                }
                Some(_) => {
                    return Err(self.err(
                        YamlErrorKind::InvalidSyntax,
                        cur.line,
                        cur.col,
                        "expected `,` or `]` in flow sequence",
                    ));
                }
                None => {
                    return Err(self.err(
                        YamlErrorKind::UnexpectedEof,
                        cur.line,
                        cur.col,
                        "unterminated flow sequence",
                    ));
                }
            }
        }
        self.push_array_node(&items, start_line, start_col)
    }

    fn parse_flow_mapping(&mut self, cur: &mut Cursor, depth: usize) -> Result<NodeId, YamlError> {
        let start_line = cur.line;
        let start_col = cur.col;
        self.check_depth(depth, start_line, start_col)?;
        cur.col += 1;
        let mut entries: Vec<(MapKey, NodeId)> = Vec::new();
        loop {
            self.flow_skip_ws(cur);
            let key_line = cur.line;
            let key_col = cur.col;
            let Some(byte) = self.flow_peek(cur) else {
                return Err(self.err(
                    YamlErrorKind::UnexpectedEof,
                    key_line,
                    key_col,
                    "unterminated flow mapping",
                ));
            };
            if byte == b'}' {
                cur.col += 1;
                break;
            }
            let key = self.parse_flow_key(cur)?;
            self.flow_skip_ws(cur);
            if self.flow_peek(cur) != Some(b':') {
                return Err(self.err(
                    YamlErrorKind::InvalidSyntax,
                    cur.line,
                    cur.col,
                    "expected `:` after flow mapping key",
                ));
            }
            cur.col += 1;
            self.flow_skip_ws(cur);
            let value = match self.flow_peek(cur) {
                Some(b',' | b'}') => self.push_null_node(cur.line, cur.col)?,
                _ => self.parse_flow_node(cur, depth.saturating_add(1), Prelude::default())?,
            };
            entries.push((key, value));
            self.flow_skip_ws(cur);
            match self.flow_peek(cur) {
                Some(b',') => {
                    cur.col += 1;
                }
                Some(b'}') => {
                    cur.col += 1;
                    break;
                }
                Some(_) => {
                    return Err(self.err(
                        YamlErrorKind::InvalidSyntax,
                        cur.line,
                        cur.col,
                        "expected `,` or `}` in flow mapping",
                    ));
                }
                None => {
                    return Err(self.err(
                        YamlErrorKind::UnexpectedEof,
                        cur.line,
                        cur.col,
                        "unterminated flow mapping",
                    ));
                }
            }
        }
        self.build_object(entries, start_line, start_col)
    }

    fn parse_flow_key(&mut self, cur: &mut Cursor) -> Result<MapKey, YamlError> {
        let line_idx = cur.line;
        let col = cur.col;
        let Some(byte) = self.flow_peek(cur) else {
            return Err(self.err(
                YamlErrorKind::UnexpectedEof,
                line_idx,
                col,
                "expected flow mapping key",
            ));
        };
        if byte == b'"' || byte == b'\'' {
            let decoded = self.parse_quoted_cursor(cur, byte)?;
            return Ok(MapKey {
                merge: false,
                text: decoded,
            });
        }
        let line = self.line_at(line_idx)?;
        let bytes = line.as_bytes();
        let mut end = cur.col;
        let mut prev_ws = true;
        while let Some(&current) = bytes.get(end) {
            if current == b':' || current == b',' || current == b'}' {
                break;
            }
            if current == b'#' && prev_ws {
                break;
            }
            prev_ws = matches!(current, b' ' | b'\t');
            end += 1;
        }
        let raw = line.get(cur.col..end).unwrap_or("");
        let trimmed = raw.trim_end_matches([' ', '\t']);
        if trimmed.is_empty() {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                col,
                "flow mapping key must not be empty",
            ));
        }
        cur.col = end;
        Ok(MapKey {
            merge: trimmed == "<<",
            text: trimmed.to_owned(),
        })
    }

    fn parse_plain_flow_scalar(&mut self, cur: &mut Cursor) -> Result<String, YamlError> {
        let line_idx = cur.line;
        let start_col = cur.col;
        let line = self.line_at(line_idx)?;
        let bytes = line.as_bytes();
        let mut end = start_col;
        let mut prev_ws = true;
        while let Some(&byte) = bytes.get(end) {
            if matches!(byte, b',' | b']' | b'}' | b'[' | b'{') {
                break;
            }
            if byte == b'#' && prev_ws {
                break;
            }
            if byte == b':' {
                let next = bytes.get(end.saturating_add(1)).copied();
                if matches!(
                    next,
                    None | Some(b' ' | b'\t' | b',' | b']' | b'}' | b'[' | b'{')
                ) {
                    break;
                }
            }
            prev_ws = matches!(byte, b' ' | b'\t');
            end += 1;
        }
        let raw = line.get(start_col..end).unwrap_or("");
        let trimmed = raw.trim_end_matches([' ', '\t']);
        if trimmed.is_empty() {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                line_idx,
                start_col,
                "expected flow scalar",
            ));
        }
        cur.col = end;
        Ok(trimmed.to_owned())
    }

    fn parse_quoted_cursor(&mut self, cur: &mut Cursor, quote: u8) -> Result<String, YamlError> {
        let start_line = cur.line;
        let start_col = cur.col;
        if self.flow_peek(cur) != Some(quote) {
            return Err(self.err(
                YamlErrorKind::InvalidSyntax,
                start_line,
                start_col,
                "expected quoted scalar",
            ));
        }
        cur.col += 1;
        let mut out = String::new();
        loop {
            if cur.line >= self.lines.len() {
                return Err(self.err(
                    YamlErrorKind::UnexpectedEof,
                    start_line,
                    start_col,
                    "unterminated quoted scalar",
                ));
            }
            let line = self.line_at(cur.line)?;
            let bytes = line.as_bytes();
            if cur.col >= bytes.len() {
                cur.line += 1;
                cur.col = 0;
                while out
                    .as_bytes()
                    .last()
                    .is_some_and(|b| matches!(b, b' ' | b'\t'))
                {
                    out.pop();
                }
                let mut breaks = 1usize;
                while let Some(next_line) = self.lines.get(cur.line).copied() {
                    if next_line.trim_matches([' ', '\t']).is_empty() {
                        breaks += 1;
                        cur.line += 1;
                        cur.col = 0;
                    } else {
                        break;
                    }
                }
                if breaks == 1 {
                    out.push(' ');
                } else {
                    for _ in 1..breaks {
                        out.push('\n');
                    }
                }
                if let Some(next_line) = self.lines.get(cur.line).copied() {
                    let next_bytes = next_line.as_bytes();
                    let mut skip = 0usize;
                    while matches!(next_bytes.get(skip), Some(b' ' | b'\t')) {
                        skip += 1;
                    }
                    cur.col = skip;
                }
                continue;
            }
            let Some(&byte) = bytes.get(cur.col) else {
                continue;
            };
            if byte == quote {
                if quote == b'\'' && bytes.get(cur.col.saturating_add(1)) == Some(&b'\'') {
                    out.push('\'');
                    cur.col += 2;
                    continue;
                }
                cur.col += 1;
                return Ok(out);
            }
            if quote == b'"' && byte == b'\\' {
                cur.col += 1;
                let next_line = self.line_at(cur.line)?;
                let next_bytes = next_line.as_bytes();
                if cur.col >= next_bytes.len() {
                    cur.line += 1;
                    cur.col = 0;
                    if let Some(following) = self.lines.get(cur.line).copied() {
                        let fb = following.as_bytes();
                        let mut skip = 0usize;
                        while matches!(fb.get(skip), Some(b' ' | b'\t')) {
                            skip += 1;
                        }
                        cur.col = skip;
                    }
                    continue;
                }
                let Some(&escape) = next_bytes.get(cur.col) else {
                    continue;
                };
                cur.col += 1;
                match escape {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'0' => out.push('\0'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'v' => out.push('\u{000b}'),
                    b'a' => out.push('\u{0007}'),
                    b'e' => out.push('\u{001b}'),
                    b' ' => out.push(' '),
                    b'N' => out.push('\u{0085}'),
                    b'_' => out.push('\u{00a0}'),
                    b'L' => out.push('\u{2028}'),
                    b'P' => out.push('\u{2029}'),
                    b'x' => {
                        let value = self.parse_hex_cursor(cur, 2)?;
                        let Some(ch) = char::from_u32(value) else {
                            return Err(self.err(
                                YamlErrorKind::InvalidUnicode,
                                cur.line,
                                cur.col,
                                "invalid \\x escape",
                            ));
                        };
                        out.push(ch);
                    }
                    b'u' => {
                        let value = self.parse_unicode_escape_cursor(cur)?;
                        out.push(value);
                    }
                    b'U' => {
                        let value = self.parse_hex_cursor(cur, 8)?;
                        let Some(ch) = char::from_u32(value) else {
                            return Err(self.err(
                                YamlErrorKind::InvalidUnicode,
                                cur.line,
                                cur.col,
                                "invalid \\U escape",
                            ));
                        };
                        out.push(ch);
                    }
                    _ => {
                        return Err(self.err(
                            YamlErrorKind::InvalidEscape,
                            cur.line,
                            cur.col,
                            format!("invalid escape byte 0x{escape:02x}"),
                        ));
                    }
                }
                continue;
            }
            if byte < 0x20 && byte != b'\t' {
                return Err(self.err(
                    YamlErrorKind::InvalidControlChar,
                    cur.line,
                    cur.col,
                    format!("unescaped control byte 0x{byte:02x} in string"),
                ));
            }
            let rest = line.get(cur.col..).ok_or_else(|| {
                self.err(
                    YamlErrorKind::InvalidUnicode,
                    cur.line,
                    cur.col,
                    "string slice is not on a UTF-8 boundary",
                )
            })?;
            let Some(ch) = rest.chars().next() else {
                cur.col += 1;
                continue;
            };
            out.push(ch);
            cur.col += ch.len_utf8();
        }
    }

    fn parse_hex_cursor(&mut self, cur: &mut Cursor, digits: usize) -> Result<u32, YamlError> {
        let line_idx = cur.line;
        let line = self.line_at(line_idx)?;
        let bytes = line.as_bytes();
        let mut value = 0u32;
        for _ in 0..digits {
            let Some(&byte) = bytes.get(cur.col) else {
                return Err(self.err(
                    YamlErrorKind::InvalidUnicode,
                    line_idx,
                    cur.col,
                    "truncated hexadecimal escape",
                ));
            };
            let Some(digit) = hex_value(byte) else {
                return Err(self.err(
                    YamlErrorKind::InvalidUnicode,
                    line_idx,
                    cur.col,
                    "invalid hexadecimal digit in escape",
                ));
            };
            value = (value << 4) | digit;
            cur.col += 1;
        }
        Ok(value)
    }

    fn parse_unicode_escape_cursor(&mut self, cur: &mut Cursor) -> Result<char, YamlError> {
        let line_idx = cur.line;
        let col = cur.col;
        let high = self.parse_hex_cursor(cur, 4)?;
        let scalar = if (0xD800..=0xDBFF).contains(&high) {
            let line = self.line_at(line_idx)?;
            let bytes = line.as_bytes();
            if bytes.get(cur.col) != Some(&b'\\')
                || bytes.get(cur.col.saturating_add(1)) != Some(&b'u')
            {
                return Err(self.err(
                    YamlErrorKind::InvalidUnicode,
                    line_idx,
                    col,
                    "high surrogate must be followed by a low surrogate escape",
                ));
            }
            cur.col += 2;
            let low = self.parse_hex_cursor(cur, 4)?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(self.err(
                    YamlErrorKind::InvalidUnicode,
                    line_idx,
                    cur.col,
                    "high surrogate followed by a non-low surrogate",
                ));
            }
            0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00)
        } else if (0xDC00..=0xDFFF).contains(&high) {
            return Err(self.err(
                YamlErrorKind::InvalidUnicode,
                line_idx,
                col,
                "unpaired low surrogate in unicode escape",
            ));
        } else {
            high
        };
        char::from_u32(scalar).ok_or_else(|| {
            self.err(
                YamlErrorKind::InvalidUnicode,
                line_idx,
                col,
                "unicode escape is not a valid scalar value",
            )
        })
    }
}

fn is_sequence_entry(content: &str) -> bool {
    let Some(rest) = content.strip_prefix('-') else {
        return false;
    };
    matches!(rest.chars().next(), None | Some(' ' | '\t'))
}

fn split_mapping_entry(content: &str) -> Option<(MapKey, usize)> {
    let bytes = content.as_bytes();
    let first = *bytes.first()?;
    if matches!(first, b'{' | b'[' | b'|' | b'>' | b'#' | b'-') {
        return None;
    }
    if first == b'"' || first == b'\'' {
        let quote = first;
        let mut index = 1usize;
        let mut decoded = String::new();
        while let Some(&byte) = bytes.get(index) {
            if byte == quote {
                if quote == b'\'' && bytes.get(index + 1) == Some(&b'\'') {
                    decoded.push('\'');
                    index += 2;
                    continue;
                }
                let end = index + 1;
                let mut rest = end;
                while matches!(bytes.get(rest), Some(b' ' | b'\t')) {
                    rest += 1;
                }
                if bytes.get(rest) == Some(&b':') {
                    let after = bytes.get(rest + 1).copied();
                    if after.is_none()
                        || matches!(after, Some(b' ' | b'\t' | b'#'))
                        || after == Some(b'\r')
                    {
                        return Some((
                            MapKey {
                                text: decoded,
                                merge: false,
                            },
                            rest + 1,
                        ));
                    }
                }
                return None;
            }
            if quote == b'"' && byte == b'\\' {
                let &escaped = bytes.get(index + 1)?;
                index += 2;
                match escaped {
                    b'n' => decoded.push('\n'),
                    b't' => decoded.push('\t'),
                    b'r' => decoded.push('\r'),
                    b'"' => decoded.push('"'),
                    b'\\' => decoded.push('\\'),
                    _ => decoded.push(char::from(escaped)),
                }
                continue;
            }
            let rest = content.get(index..)?;
            let ch = rest.chars().next()?;
            decoded.push(ch);
            index += ch.len_utf8();
        }
        return None;
    }
    let mut index = 0usize;
    let mut prev_ws = false;
    while let Some(&byte) = bytes.get(index) {
        if byte == b':' {
            let after = bytes.get(index + 1).copied();
            if after.is_none() || matches!(after, Some(b' ' | b'\t' | b'#')) {
                let raw = content.get(..index)?;
                let key = raw.trim_end_matches([' ', '\t']);
                if key.is_empty() {
                    return None;
                }
                return Some((
                    MapKey {
                        merge: key == "<<",
                        text: key.to_owned(),
                    },
                    index + 1,
                ));
            }
        }
        if byte == b'#' && prev_ws {
            return None;
        }
        prev_ws = matches!(byte, b' ' | b'\t');
        index += 1;
    }
    None
}

fn slice_without_comment(line: &str, start: usize) -> &str {
    let Some(slice) = line.get(start..) else {
        return "";
    };
    let bytes = slice.as_bytes();
    let mut prev_ws = false;
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'#' && prev_ws {
            return slice.get(..index).unwrap_or("");
        }
        prev_ws = matches!(byte, b' ' | b'\t');
        index += 1;
    }
    slice
}

fn hex_value(byte: u8) -> Option<u32> {
    match byte {
        b'0'..=b'9' => Some(u32::from(byte - b'0')),
        b'a'..=b'f' => Some(u32::from(byte - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(byte - b'A' + 10)),
        _ => None,
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum BlockChomp {
    Clip,
    Strip,
    Keep,
}

fn literal_block_lines(lines: &[String]) -> String {
    let mut out = String::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    if !lines.is_empty() {
        out.push('\n');
    }
    out
}

fn fold_block_lines(lines: &[String]) -> String {
    let mut end = lines.len();
    while end > 0 && lines.get(end - 1).is_some_and(String::is_empty) {
        end -= 1;
    }
    let trailing = lines.len().saturating_sub(end);
    let mut out = String::new();
    let mut pending_empty = 0usize;
    let mut started = false;
    let mut prev_more = false;
    for line in lines.get(..end).unwrap_or(&[]) {
        if line.is_empty() {
            pending_empty += 1;
            continue;
        }
        let more_indented = line.starts_with(' ') || line.starts_with('\t');
        if started {
            if pending_empty > 0 {
                for _ in 0..pending_empty {
                    out.push('\n');
                }
            } else if prev_more || more_indented {
                out.push('\n');
            } else {
                out.push(' ');
            }
        } else {
            for _ in 0..pending_empty {
                out.push('\n');
            }
            started = true;
        }
        out.push_str(line);
        prev_more = more_indented;
        pending_empty = 0;
    }
    if started {
        for _ in 0..=trailing {
            out.push('\n');
        }
    } else {
        for _ in 0..trailing {
            out.push('\n');
        }
    }
    out
}

fn apply_chomp(raw: String, chomp: BlockChomp) -> String {
    match chomp {
        BlockChomp::Keep => raw,
        BlockChomp::Strip => raw.trim_end_matches('\n').to_owned(),
        BlockChomp::Clip => {
            let trimmed = raw.trim_end_matches('\n');
            if trimmed.is_empty() {
                String::new()
            } else {
                let mut out = String::with_capacity(trimmed.len() + 1);
                out.push_str(trimmed);
                out.push('\n');
                out
            }
        }
    }
}
