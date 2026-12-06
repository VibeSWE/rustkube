//! Bounded, fail-closed YAML 1.1 decoder for `application/apply-patch+yaml`
//! bodies (`sigs.k8s.io/yaml.Unmarshal` into `map[string]interface{}`).
//!
//! Supported: one document (optional `---` / `...`), block mappings and
//! sequences (compact `- key: v` items, sequences at their key's
//! indentation), flow collections spanning lines (so every JSON body
//! parses), single- and multi-line plain / single- / double-quoted scalars,
//! literal `|` and folded `>` block scalars with chomping and indentation
//! indicators (preserving content whitespace beyond the detected
//! indentation), anchors `&` and bounded aliases `*` (with `go-yaml` v2
//! `allowedAliasRatio` + node / depth / expanded-byte caps), and comments.
//! Plain scalars resolve like `yaml.v2` into `interface{}` (`~`/`null`,
//! YAML 1.1 booleans `yes`/`no`/`on`/`off`/`y`/`n`, `ParseInt(s, 0, 64)`
//! integers, `yamlStyleFloat` floats; timestamps stay strings).
//!
//! Rejected (400, never silently misread): tags `!`, directives `%`,
//! complex keys `?`, merge keys `<<`, multiple documents, tab indentation,
//! `.inf`/`.nan`, cyclic or excessive aliasing, and input over the byte /
//! depth / node limits.
//!
//! Duplicate mapping keys keep the last value (non-strict decoding) and are
//! reported in [`YamlDoc::duplicates`] for `fieldValidation`, at most
//! [`YamlLimits::max_duplicates`] of them (none at all — not even allocated
//! — with a cap of `0`, i.e. `fieldValidation=Ignore`).

use std::collections::BTreeMap;

use crate::smd::Value;

/// Decoding bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YamlLimits {
    /// Maximum input bytes.
    pub max_bytes: usize,
    /// Maximum collection nesting depth.
    pub max_depth: usize,
    /// Maximum number of values (implicit `null`s included).
    pub max_nodes: usize,
    /// Maximum duplicate-key diagnostics retained (the JSON decoder's
    /// `MAX_FIELD_DIAGNOSTICS`); `0` records none.
    pub max_duplicates: usize,
}

/// Default [`YamlLimits::max_duplicates`] (`rk_wire`'s
/// `MAX_FIELD_DIAGNOSTICS`).
pub const MAX_DUPLICATE_DIAGNOSTICS: usize = 100;

impl Default for YamlLimits {
    fn default() -> Self {
        Self {
            max_bytes: 3 * 1024 * 1024,
            max_depth: 128,
            max_nodes: 1 << 20,
            max_duplicates: MAX_DUPLICATE_DIAGNOSTICS,
        }
    }
}

/// A repeated mapping key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Duplicate {
    /// 1-based line of the repeated key.
    pub line: usize,
    /// The key.
    pub key: String,
}

impl Duplicate {
    /// `yaml.v2` strict-mode message (`line N: key "k" already set in map`).
    #[must_use]
    pub fn message(&self) -> String {
        format!(
            "line {}: key {} already set in map",
            self.line,
            crate::gofmt::go_quote(&self.key)
        )
    }
}

/// A decoded document.
#[derive(Clone, Debug)]
pub struct YamlDoc {
    /// The value (`null` for an empty document).
    pub value: Value,
    /// Repeated keys (last value kept).
    pub duplicates: Vec<Duplicate>,
}

/// Decodes one YAML (or JSON) document.
pub fn parse(input: &[u8], limits: &YamlLimits) -> Result<YamlDoc, String> {
    if input.len() > limits.max_bytes {
        return Err(format!("yaml: input exceeds {} bytes", limits.max_bytes));
    }
    let src = core::str::from_utf8(input).map_err(|_e| "yaml: invalid UTF-8 input".to_owned())?;
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut p = Parser {
        s: src.as_bytes(),
        pos: 0,
        line: 1,
        line_start: 0,
        depth: 0,
        nodes: 0,
        alias_nodes: 0,
        expanded_bytes: 0,
        limits: *limits,
        dups: Vec::new(),
        anchors: BTreeMap::new(),
        active_anchors: Vec::new(),
    };
    let value = p.document()?;
    Ok(YamlDoc {
        value,
        duplicates: p.dups,
    })
}

/// `go.yaml.in/yaml/v2@v2.4.4/decode.go:324-348` alias-expansion ratio curve.
const ALIAS_RATIO_RANGE_LOW: usize = 400_000;
const ALIAS_RATIO_RANGE_HIGH: usize = 4_000_000;

fn allowed_alias_ratio(decode_count: usize) -> f64 {
    if decode_count <= ALIAS_RATIO_RANGE_LOW {
        0.99
    } else if decode_count >= ALIAS_RATIO_RANGE_HIGH {
        0.10
    } else {
        #[allow(clippy::cast_precision_loss)]
        let span = (ALIAS_RATIO_RANGE_HIGH - ALIAS_RATIO_RANGE_LOW) as f64;
        #[allow(clippy::cast_precision_loss)]
        let progress = (decode_count - ALIAS_RATIO_RANGE_LOW) as f64;
        0.99 - 0.89 * (progress / span)
    }
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    line: usize,
    line_start: usize,
    depth: usize,
    nodes: usize,
    alias_nodes: usize,
    expanded_bytes: usize,
    limits: YamlLimits,
    dups: Vec<Duplicate>,
    anchors: BTreeMap<String, Value>,
    active_anchors: Vec<String>,
}

const fn is_blank(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

const fn is_break(c: u8) -> bool {
    c == b'\n' || c == b'\r'
}

const fn is_flow_indicator(c: u8) -> bool {
    matches!(c, b',' | b'[' | b']' | b'{' | b'}')
}

impl Parser<'_> {
    #[cold]
    #[inline(never)]
    fn err(&self, msg: &str) -> String {
        format!("yaml: line {}: {msg}", self.line)
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn peek_at(&self, off: usize) -> Option<u8> {
        self.s.get(self.pos + off).copied()
    }

    fn col(&self) -> usize {
        self.pos - self.line_start
    }

    /// `c` followed by a blank, a break or the end of input.
    fn indicator_at(&self, off: usize) -> bool {
        self.peek_at(off + 1)
            .is_none_or(|n| is_blank(n) || is_break(n))
    }

    fn count_node(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > self.limits.max_nodes {
            return Err(self.err("document has too many nodes"));
        }
        Ok(())
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(self.err("exceeded max depth"));
        }
        Ok(())
    }

    fn newline(&mut self) {
        if self.peek() == Some(b'\r') {
            self.pos += 1;
        }
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        }
        self.line += 1;
        self.line_start = self.pos;
    }

    fn skip_blanks(&mut self) {
        while self.peek().is_some_and(is_blank) {
            self.pos += 1;
        }
    }

    fn comment_here(&self) -> bool {
        self.peek() == Some(b'#')
            && (self.pos == self.line_start
                || self.s.get(self.pos - 1).copied().is_some_and(is_blank))
    }

    fn skip_to_break(&mut self) {
        while self.peek().is_some_and(|c| !is_break(c)) {
            self.pos += 1;
        }
    }

    /// Moves to the first character of the next content line (skipping the
    /// rest of the current line, which must hold only blanks / a comment,
    /// blank lines and comment lines) and returns its indentation; `None`
    /// at the end of input.
    fn advance(&mut self) -> Result<Option<usize>, String> {
        loop {
            self.skip_blanks();
            match self.peek() {
                None => return Ok(None),
                Some(b'#') if self.comment_here() => self.skip_to_break(),
                Some(c) if is_break(c) => self.newline(),
                Some(_) => {
                    let prefix = self.s.get(self.line_start..self.pos).unwrap_or_default();
                    if prefix.iter().all(|&b| b == b' ') {
                        return Ok(Some(self.col()));
                    }
                    if prefix.iter().all(|&b| is_blank(b)) {
                        return Err(self.err("found character that cannot start any token"));
                    }
                    return Err(self.err("did not find expected key"));
                }
            }
        }
    }

    /// `true` when only blanks / a comment remain on this line.
    fn at_line_end(&mut self) -> bool {
        self.skip_blanks();
        match self.peek() {
            None => true,
            Some(c) if is_break(c) => true,
            Some(b'#') => self.comment_here(),
            Some(_) => false,
        }
    }

    fn document(&mut self) -> Result<Value, String> {
        let Some(_) = self.advance()? else {
            return Ok(Value::Null);
        };
        if self.peek() == Some(b'%') {
            return Err(self.err("directives are not supported"));
        }
        let explicit = self
            .s
            .get(self.pos..)
            .is_some_and(|r| r.starts_with(b"---"))
            && self.col() == 0
            && self.indicator_at(2);
        if explicit {
            self.pos += 3;
        }
        let v = if explicit {
            self.block_value(-1, true, false)?
        } else {
            self.node_here(-1, true)?
        };
        match self.advance()? {
            None => Ok(v),
            Some(0)
                if self
                    .s
                    .get(self.pos..)
                    .is_some_and(|r| r.starts_with(b"...")) =>
            {
                self.pos += 3;
                match self.advance()? {
                    None => Ok(v),
                    Some(_) => Err(self.err("multiple documents are not supported")),
                }
            }
            Some(0)
                if self
                    .s
                    .get(self.pos..)
                    .is_some_and(|r| r.starts_with(b"---")) =>
            {
                Err(self.err("multiple documents are not supported"))
            }
            Some(_) => Err(self.err("did not find expected <document start>")),
        }
    }

    /// The value after `key:` / `- ` / `---` (`parent` = indentation of the
    /// enclosing collection, `seq_ok`: a sequence may sit at `parent`,
    /// `compact`: an inline `key: v` starts a mapping, as in `- key: v`).
    fn block_value(&mut self, parent: isize, seq_ok: bool, compact: bool) -> Result<Value, String> {
        if !self.at_line_end() {
            return self.node_here(parent, compact);
        }
        let Some(ind) = self.advance()? else {
            self.count_node()?;
            return Ok(Value::Null);
        };
        let ind_i = isize::try_from(ind).unwrap_or(isize::MAX);
        if ind_i > parent {
            return self.node_here(parent, true);
        }
        if ind_i == parent && seq_ok && self.peek() == Some(b'-') && self.indicator_at(0) {
            return self.block_seq(ind);
        }
        self.count_node()?;
        Ok(Value::Null)
    }

    fn scan_anchor_name(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if is_blank(c) || is_break(c) || is_flow_indicator(c) {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err("did not find expected alphabetic or numeric character"));
        }
        self.slice(start, self.pos)
    }

    fn account_alias_value(&mut self, v: &Value, rel_depth: usize) -> Result<(), String> {
        if self.depth + rel_depth > self.limits.max_depth {
            return Err(self.err("exceeded max depth"));
        }
        self.count_node()?;
        self.alias_nodes += 1;
        #[allow(clippy::cast_precision_loss)]
        if self.alias_nodes > 100
            && self.nodes > 1000
            && (self.alias_nodes as f64) / (self.nodes as f64) > allowed_alias_ratio(self.nodes)
        {
            return Err(self.err("document contains excessive aliasing"));
        }
        let max_bytes = self
            .limits
            .max_bytes
            .saturating_mul(16)
            .max(4 * 1024 * 1024);
        match v {
            Value::Str(s) => {
                self.expanded_bytes = self.expanded_bytes.saturating_add(s.len());
                if self.expanded_bytes > max_bytes {
                    return Err(self.err("document contains excessive aliasing"));
                }
            }
            Value::List(items) => {
                if self.depth + rel_depth + 1 > self.limits.max_depth {
                    return Err(self.err("exceeded max depth"));
                }
                for item in items {
                    self.account_alias_value(item, rel_depth + 1)?;
                }
            }
            Value::Map(map) => {
                if self.depth + rel_depth + 1 > self.limits.max_depth {
                    return Err(self.err("exceeded max depth"));
                }
                for (k, val) in map {
                    self.expanded_bytes = self.expanded_bytes.saturating_add(k.len());
                    if self.expanded_bytes > max_bytes {
                        return Err(self.err("document contains excessive aliasing"));
                    }
                    self.account_alias_value(val, rel_depth + 1)?;
                }
            }
            Value::Null | Value::Bool(_) | Value::Int(_) | Value::Float(_) => {}
        }
        Ok(())
    }

    /// Expands `*name` (`go.yaml.in/yaml/v2@v2.4.4/decode.go:390-401`), enforcing
    /// self-reference detection, `allowedAliasRatio`, depth, node, and byte caps.
    fn expand_alias(&mut self, name: &str) -> Result<Value, String> {
        if self.active_anchors.iter().any(|a| a == name) {
            return Err(self.err(&format!("anchor '{name}' value contains itself")));
        }
        let Some(val) = self.anchors.get(name).cloned() else {
            return Err(self.err(&format!("unknown anchor '{name}' referenced")));
        };
        self.account_alias_value(&val, 0)?;
        Ok(val)
    }

    fn value_as_key(&self, v: &Value) -> Result<String, String> {
        match v {
            Value::Null => Ok("null".to_owned()),
            Value::Bool(b) => Ok(b.to_string()),
            Value::Int(i) => Ok(i.to_string()),
            Value::Float(f) => {
                let mut o = Vec::new();
                rk_api_meta::write_json_float(*f, &mut o);
                Ok(String::from_utf8_lossy(&o).into_owned())
            }
            Value::Str(s) => Ok(s.clone()),
            Value::List(_) | Value::Map(_) => {
                Err(self.err("collection aliases as mapping keys are not supported"))
            }
        }
    }

    /// A node starting at the cursor. `compact`: a `key:` here starts a
    /// block mapping at this column.
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn node_here(&mut self, parent: isize, compact: bool) -> Result<Value, String> {
        let col = self.col();
        match self.peek() {
            None => {
                self.count_node()?;
                Ok(Value::Null)
            }
            Some(b'-') if self.indicator_at(0) => {
                if compact {
                    self.block_seq(col)
                } else {
                    Err(self.err("block sequence entries are not allowed in this context"))
                }
            }
            Some(b'[' | b'{') => {
                let v = self.flow_value()?;
                self.skip_blanks();
                if self.peek() == Some(b':') {
                    return Err(self.err("flow collections as mapping keys are not supported"));
                }
                Ok(v)
            }
            Some(b'|' | b'>') => self.block_scalar(parent),
            Some(b'&') => {
                self.pos += 1;
                let name = self.scan_anchor_name()?;
                self.active_anchors.push(name.clone());
                let res = if self.at_line_end() {
                    self.block_value(parent, true, true)
                } else {
                    self.skip_blanks();
                    self.node_here(parent, compact)
                };
                self.active_anchors.pop();
                let v = res?;
                self.anchors.insert(name, v.clone());
                Ok(v)
            }
            Some(b'*') => {
                let line = self.line;
                self.pos += 1;
                let name = self.scan_anchor_name()?;
                let v = self.expand_alias(&name)?;
                self.skip_blanks();
                if self.peek() == Some(b':') && self.indicator_at(0) {
                    if !compact {
                        return Err(self.err("mapping values are not allowed in this context"));
                    }
                    self.pos += 1;
                    let key = self.value_as_key(&v)?;
                    return self.block_mapping(col, Some((key, line)));
                }
                Ok(v)
            }
            Some(b'!') => Err(self.err("tags are not supported")),
            Some(b'%') => Err(self.err("directives are not supported")),
            Some(b'?') if self.indicator_at(0) => Err(self.err("complex keys are not supported")),
            Some(b'@' | b'`') => Err(self.err("found character that cannot start any token")),
            Some(b'"' | b'\'') => {
                let line = self.line;
                let s = self.quoted()?;
                self.skip_blanks();
                if self.peek() == Some(b':') && self.indicator_at(0) {
                    if !compact {
                        return Err(self.err("mapping values are not allowed in this context"));
                    }
                    self.pos += 1;
                    return self.block_mapping(col, Some((s, line)));
                }
                self.count_node()?;
                Ok(Value::Str(s))
            }
            Some(b',' | b']' | b'}') => Err(self.err("did not find expected node content")),
            Some(_) => {
                let line = self.line;
                let (mut text, is_key) = self.plain_block()?;
                if is_key {
                    if !compact {
                        return Err(self.err("mapping values are not allowed in this context"));
                    }
                    let key = self.key_string(&text)?;
                    return self.block_mapping(col, Some((key, line)));
                }
                if self.peek().is_some_and(is_break) {
                    self.continue_plain_block(&mut text, parent)?;
                }
                self.count_node()?;
                resolve_plain(&text).map_err(|e| self.err(&e))
            }
        }
    }

    /// Folds continuation lines of a block plain scalar
    /// (`go.yaml.in/yaml/v2@v2.4.4/scannerc.go:2570-2710`).
    fn continue_plain_block(&mut self, out: &mut String, parent: isize) -> Result<(), String> {
        let min_col = usize::try_from((parent + 1).max(0)).unwrap_or(0);
        loop {
            let save = (self.pos, self.line, self.line_start);
            let mut leading_break = false;
            let mut trailing_breaks = 0_usize;
            while let Some(c) = self.peek() {
                if is_blank(c) {
                    if leading_break && self.col() < min_col && c == b'\t' {
                        return Err(self.err("found a tab character that violates indentation"));
                    }
                    self.pos += 1;
                } else if is_break(c) {
                    if !leading_break {
                        leading_break = true;
                    } else {
                        trailing_breaks += 1;
                    }
                    self.newline();
                } else {
                    break;
                }
            }
            if !leading_break
                || self.peek().is_none()
                || self.col() < min_col
                || self.peek() == Some(b'#')
                || self.at_document_marker()
            {
                (self.pos, self.line, self.line_start) = save;
                break;
            }
            let start = self.pos;
            let mut end = self.pos;
            while let Some(c) = self.peek() {
                if is_break(c) {
                    break;
                }
                if c == b':' && self.indicator_at(0) {
                    break;
                }
                if c == b'#' && self.comment_here() {
                    break;
                }
                self.pos += 1;
                if !is_blank(c) {
                    end = self.pos;
                }
            }
            if end == start {
                break;
            }
            if trailing_breaks == 0 {
                out.push(' ');
            } else {
                out.extend(core::iter::repeat_n('\n', trailing_breaks));
            }
            out.push_str(&self.slice(start, end)?);
            if !self.peek().is_some_and(is_break) {
                break;
            }
        }
        Ok(())
    }

    /// A plain scalar in block context; `true` when it is a mapping key
    /// (terminated by `:` + blank / break; the `:` is consumed).
    fn plain_block(&mut self) -> Result<(String, bool), String> {
        let start = self.pos;
        let mut end = self.pos;
        loop {
            match self.peek() {
                None => break,
                Some(c) if is_break(c) => break,
                Some(b':') if self.indicator_at(0) => {
                    let text = self.slice(start, end)?;
                    self.pos += 1;
                    return Ok((text, true));
                }
                Some(b'#') if self.comment_here() => break,
                Some(c) => {
                    self.pos += 1;
                    if !is_blank(c) {
                        end = self.pos;
                    }
                }
            }
        }
        Ok((self.slice(start, end)?, false))
    }

    fn slice(&self, a: usize, b: usize) -> Result<String, String> {
        self.s
            .get(a..b)
            .and_then(|r| core::str::from_utf8(r).ok())
            .map(str::to_owned)
            .ok_or_else(|| self.err("invalid UTF-8"))
    }

    /// The JSON key of a plain YAML key (resolved like `yamlToJSON`).
    fn key_string(&self, text: &str) -> Result<String, String> {
        if text == "<<" {
            return Err(self.err("merge keys are not supported"));
        }
        if text.starts_with(['&', '*', '!', '%', '@', '`', '[', '{']) {
            return Err(self.err("unsupported mapping key"));
        }
        Ok(match resolve_plain(text).map_err(|e| self.err(&e))? {
            Value::Null => "null".to_owned(),
            Value::Bool(b) => b.to_string(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => {
                let mut o = Vec::new();
                rk_api_meta::write_json_float(f, &mut o);
                String::from_utf8_lossy(&o).into_owned()
            }
            _ => text.to_owned(),
        })
    }

    fn insert(&mut self, m: &mut BTreeMap<String, Value>, key: String, line: usize, v: Value) {
        if self.dups.len() < self.limits.max_duplicates && m.contains_key(&key) {
            self.dups.push(Duplicate {
                line,
                key: key.clone(),
            });
        }
        m.insert(key, v);
    }

    /// `true` at a `---` / `...` document marker line (column 0).
    fn at_document_marker(&self) -> bool {
        self.col() == 0
            && self
                .s
                .get(self.pos..)
                .is_some_and(|r| r.starts_with(b"---") || r.starts_with(b"..."))
            && self.indicator_at(2)
    }

    /// A block mapping at column `indent` (its first key already read).
    fn block_mapping(
        &mut self,
        indent: usize,
        first: Option<(String, usize)>,
    ) -> Result<Value, String> {
        self.enter()?;
        self.count_node()?;
        let mut m = BTreeMap::new();
        let ind_i = isize::try_from(indent).unwrap_or(isize::MAX);
        let mut pending = first;
        loop {
            let (key, line) = match pending.take() {
                Some(k) => k,
                None => self.block_key()?,
            };
            let v = self.block_value(ind_i, true, false)?;
            self.insert(&mut m, key, line, v);
            match self.advance()? {
                None => break,
                // `...` / `---` ends the (root) mapping; the document
                // decides what may follow.
                Some(0) if self.at_document_marker() => break,
                Some(n) if n == indent => {
                    if self.peek() == Some(b'-') && self.indicator_at(0) {
                        return Err(self.err("did not find expected key"));
                    }
                }
                Some(n) if n < indent => break,
                Some(_) => return Err(self.err("mapping values are not allowed in this context")),
            }
        }
        self.depth -= 1;
        Ok(Value::Map(m))
    }

    /// A `key:` at the cursor.
    fn block_key(&mut self) -> Result<(String, usize), String> {
        let line = self.line;
        match self.peek() {
            Some(b'"' | b'\'') => {
                let k = self.quoted()?;
                self.skip_blanks();
                if self.peek() == Some(b':') && self.indicator_at(0) {
                    self.pos += 1;
                    Ok((k, line))
                } else {
                    Err(self.err("could not find expected ':'"))
                }
            }
            Some(b'&') => {
                self.pos += 1;
                let name = self.scan_anchor_name()?;
                self.skip_blanks();
                let (k, l) = self.block_key()?;
                self.anchors.insert(name, Value::Str(k.clone()));
                Ok((k, l))
            }
            Some(b'*') => {
                self.pos += 1;
                let name = self.scan_anchor_name()?;
                let v = self.expand_alias(&name)?;
                let k = self.value_as_key(&v)?;
                self.skip_blanks();
                if self.peek() == Some(b':') && self.indicator_at(0) {
                    self.pos += 1;
                    Ok((k, line))
                } else {
                    Err(self.err("could not find expected ':'"))
                }
            }
            Some(b'?') => Err(self.err("complex keys are not supported")),
            Some(b'!' | b'[' | b'{' | b'|' | b'>' | b'%' | b'@' | b'`') => {
                Err(self.err("did not find expected key"))
            }
            _ => match self.plain_block()? {
                (text, true) => Ok((self.key_string(&text)?, line)),
                (_, false) => Err(self.err("could not find expected ':'")),
            },
        }
    }

    /// A block sequence whose `-` entries sit at column `indent`.
    fn block_seq(&mut self, indent: usize) -> Result<Value, String> {
        self.enter()?;
        self.count_node()?;
        let ind_i = isize::try_from(indent).unwrap_or(isize::MAX);
        let mut items = Vec::new();
        loop {
            // At `-`.
            self.pos += 1;
            items.push(self.block_value(ind_i, false, true)?);
            match self.advance()? {
                Some(n) if n == indent && self.peek() == Some(b'-') && self.indicator_at(0) => {}
                Some(n) if n > indent => {
                    return Err(self.err("did not find expected '-' indicator"));
                }
                _ => break,
            }
        }
        self.depth -= 1;
        Ok(Value::List(items))
    }

    /// Eats block-scalar indentation spaces and blank lines, determining the
    /// indentation level if not yet known (`go.yaml.in/yaml/v2@v2.4.4/scannerc.go:2260-2311`).
    /// Once `indent > 0`, stops eating spaces at `col == indent` so any
    /// further spaces on the line remain scalar content (not blank lines).
    fn scan_block_scalar_breaks(
        &mut self,
        indent: &mut usize,
        parent: isize,
        trailing_breaks: &mut usize,
        end_mark: &mut (usize, usize, usize),
    ) -> Result<(), String> {
        *end_mark = (self.pos, self.line, self.line_start);
        let mut max_indent = 0_usize;
        loop {
            while (*indent == 0 || self.col() < *indent) && self.peek() == Some(b' ') {
                self.pos += 1;
            }
            if self.col() > max_indent {
                max_indent = self.col();
            }
            if (*indent == 0 || self.col() < *indent) && self.peek() == Some(b'\t') {
                return Err(
                    self.err("found a tab character where an indentation space is expected")
                );
            }
            if !self.peek().is_some_and(is_break) {
                break;
            }
            self.newline();
            *trailing_breaks += 1;
            *end_mark = (self.pos, self.line, self.line_start);
        }
        if *indent == 0 {
            let min_indent = usize::try_from((parent + 1).max(1)).unwrap_or(1);
            *indent = max_indent.max(min_indent);
        }
        Ok(())
    }

    /// `|` / `>` block scalar (header at the cursor), matching
    /// `go.yaml.in/yaml/v2@v2.4.4/scannerc.go:2170-2311`.
    fn block_scalar(&mut self, parent: isize) -> Result<Value, String> {
        self.count_node()?;
        let literal = self.peek() == Some(b'|');
        self.pos += 1;
        let mut chomp = 0_i8;
        let mut explicit: Option<usize> = None;
        for _ in 0..2 {
            match self.peek() {
                Some(b'+') => {
                    chomp = 1;
                    self.pos += 1;
                }
                Some(b'-') => {
                    chomp = -1;
                    self.pos += 1;
                }
                Some(d @ b'1'..=b'9') => {
                    explicit = Some(usize::from(d - b'0'));
                    self.pos += 1;
                }
                _ => break,
            }
        }
        if !self.at_line_end() {
            return Err(self.err("did not find expected comment or line break"));
        }
        self.skip_to_break();
        if !self.peek().is_some_and(is_break) {
            return Ok(Value::Str(String::new()));
        }
        self.newline();

        let base = usize::try_from(parent.max(0)).unwrap_or(0);
        let mut indent = explicit.map_or(0, |d| if parent >= 0 { base + d } else { d });
        let mut out = String::new();
        let mut leading_break = false;
        let mut trailing_breaks = 0_usize;
        let mut leading_blank = false;
        let mut end_mark = (self.pos, self.line, self.line_start);
        self.scan_block_scalar_breaks(&mut indent, parent, &mut trailing_breaks, &mut end_mark)?;

        while self.col() == indent && self.peek().is_some() {
            let trailing_blank = self.peek().is_some_and(is_blank);
            if !literal && !leading_blank && !trailing_blank && leading_break {
                if trailing_breaks == 0 {
                    out.push(' ');
                }
            } else if leading_break {
                out.push('\n');
            }
            leading_break = false;
            out.extend(core::iter::repeat_n('\n', trailing_breaks));
            trailing_breaks = 0;
            leading_blank = trailing_blank;

            let start = self.pos;
            self.skip_to_break();
            out.push_str(&self.slice(start, self.pos)?);

            if self.peek().is_some_and(is_break) {
                self.newline();
                leading_break = true;
            }
            self.scan_block_scalar_breaks(
                &mut indent,
                parent,
                &mut trailing_breaks,
                &mut end_mark,
            )?;
        }
        // Rewind to the start of the terminating line so the parent mapping
        // or sequence sees its true column.
        (self.pos, self.line, self.line_start) = end_mark;
        if chomp != -1 && leading_break {
            out.push('\n');
        }
        if chomp == 1 {
            out.extend(core::iter::repeat_n('\n', trailing_breaks));
        }
        Ok(Value::Str(out))
    }

    /// A single- or multi-line quoted scalar at the cursor
    /// (`go.yaml.in/yaml/v2@v2.4.4/scannerc.go:2314-2555`).
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn quoted(&mut self) -> Result<String, String> {
        let q = self.peek().unwrap_or(b'"');
        self.pos += 1;
        let mut out = String::new();
        loop {
            if self.at_document_marker() {
                return Err(self.err("found unexpected document indicator"));
            }
            let Some(c) = self.peek() else {
                return Err(self.err("found unexpected end of stream"));
            };
            if is_blank(c) || is_break(c) {
                let mut whitespaces = String::new();
                let mut leading_break = false;
                let mut trailing_breaks = 0_usize;
                while let Some(w) = self.peek() {
                    if is_blank(w) {
                        if !leading_break {
                            whitespaces.push(char::from(w));
                        }
                        self.pos += 1;
                    } else if is_break(w) {
                        if !leading_break {
                            whitespaces.clear();
                            leading_break = true;
                        } else {
                            trailing_breaks += 1;
                        }
                        self.newline();
                        if self.at_document_marker() {
                            return Err(self.err("found unexpected document indicator"));
                        }
                    } else {
                        break;
                    }
                }
                if leading_break {
                    if trailing_breaks == 0 {
                        out.push(' ');
                    } else {
                        out.extend(core::iter::repeat_n('\n', trailing_breaks));
                    }
                } else {
                    out.push_str(&whitespaces);
                }
                continue;
            }
            if q == b'\'' {
                if c == b'\'' {
                    if self.peek_at(1) == Some(b'\'') {
                        out.push('\'');
                        self.pos += 2;
                        continue;
                    }
                    self.pos += 1;
                    return Ok(out);
                }
            } else if c == b'"' {
                self.pos += 1;
                return Ok(out);
            } else if c == b'\\' {
                self.pos += 1;
                if self.peek().is_some_and(is_break) {
                    // Escaped line break in double-quoted scalar (`scannerc.go:2412`):
                    // consumes the break and any leading indentation blanks on the
                    // next line, folding extra blank lines as newlines.
                    self.newline();
                    let mut trailing_breaks = 0_usize;
                    while let Some(w) = self.peek() {
                        if is_blank(w) {
                            self.pos += 1;
                        } else if is_break(w) {
                            trailing_breaks += 1;
                            self.newline();
                            if self.at_document_marker() {
                                return Err(self.err("found unexpected document indicator"));
                            }
                        } else {
                            break;
                        }
                    }
                    out.extend(core::iter::repeat_n('\n', trailing_breaks));
                    continue;
                }
                self.escape(&mut out)?;
                continue;
            }
            let rest = self.s.get(self.pos..).unwrap_or_default();
            let len = utf8_len(c);
            let chunk = rest
                .get(..len)
                .and_then(|r| core::str::from_utf8(r).ok())
                .ok_or_else(|| self.err("invalid UTF-8"))?;
            out.push_str(chunk);
            self.pos += len;
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), String> {
        let Some(c) = self.peek() else {
            return Err(self.err("found unexpected end of stream"));
        };
        self.pos += 1;
        let ch = match c {
            b'0' => '\0',
            b'a' => '\u{7}',
            b'b' => '\u{8}',
            b't' | b'\t' => '\t',
            b'n' => '\n',
            b'v' => '\u{b}',
            b'f' => '\u{c}',
            b'r' => '\r',
            b'e' => '\u{1b}',
            b' ' => ' ',
            b'"' => '"',
            b'/' => '/',
            b'\\' => '\\',
            b'N' => '\u{85}',
            b'_' => '\u{a0}',
            b'L' => '\u{2028}',
            b'P' => '\u{2029}',
            b'x' => self.hex(2)?,
            b'u' => self.hex(4)?,
            b'U' => self.hex(8)?,
            _ => {
                return Err(
                    self.err("found unknown escape character while parsing a quoted scalar")
                );
            }
        };
        out.push(ch);
        Ok(())
    }

    fn hex(&mut self, n: usize) -> Result<char, String> {
        let digits = self
            .s
            .get(self.pos..self.pos + n)
            .and_then(|r| core::str::from_utf8(r).ok())
            .ok_or_else(|| self.err("did not find expected hexdecimal number"))?;
        let v = u32::from_str_radix(digits, 16)
            .map_err(|_e| self.err("did not find expected hexdecimal number"))?;
        self.pos += n;
        char::from_u32(v).ok_or_else(|| self.err("found invalid Unicode character escape code"))
    }

    /// Skips blanks, breaks and comments inside a flow collection.
    fn flow_ws(&mut self) {
        loop {
            self.skip_blanks();
            match self.peek() {
                Some(b'#') if self.comment_here() => self.skip_to_break(),
                Some(c) if is_break(c) => self.newline(),
                _ => return,
            }
        }
    }

    fn flow_seq(&mut self) -> Result<Value, String> {
        self.enter()?;
        self.count_node()?;
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.flow_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(self.flow_value()?);
            self.flow_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {}
                Some(b':') => {
                    return Err(self.err("flow mappings inside flow sequences are not supported"));
                }
                _ => return Err(self.err("did not find expected ',' or ']'")),
            }
        }
        self.depth -= 1;
        Ok(Value::List(items))
    }

    fn flow_map(&mut self) -> Result<Value, String> {
        self.enter()?;
        self.count_node()?;
        self.pos += 1;
        let mut m = BTreeMap::new();
        loop {
            self.flow_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let line = self.line;
            let (key, quoted) = match self.peek() {
                Some(b'"' | b'\'') => (self.quoted()?, true),
                Some(b'&') => {
                    self.pos += 1;
                    let name = self.scan_anchor_name()?;
                    self.flow_ws();
                    let k = match self.peek() {
                        Some(b'"' | b'\'') => self.quoted()?,
                        _ => {
                            let raw = self.plain_flow()?;
                            self.key_string(&raw)?
                        }
                    };
                    self.anchors.insert(name, Value::Str(k.clone()));
                    (k, true)
                }
                Some(b'*') => {
                    self.pos += 1;
                    let name = self.scan_anchor_name()?;
                    let v = self.expand_alias(&name)?;
                    (self.value_as_key(&v)?, true)
                }
                Some(b'[' | b'{') => {
                    return Err(self.err("flow collections as mapping keys are not supported"));
                }
                _ => (self.plain_flow()?, false),
            };
            let key = if quoted { key } else { self.key_string(&key)? };
            self.flow_ws();
            let v = if self.peek() == Some(b':') {
                self.pos += 1;
                self.flow_ws();
                if matches!(self.peek(), Some(b',' | b'}')) {
                    // `{a:}`: an implicit null is a node too.
                    self.count_node()?;
                    Value::Null
                } else {
                    self.flow_value()?
                }
            } else {
                self.count_node()?;
                Value::Null
            };
            self.insert(&mut m, key, line, v);
            self.flow_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {}
                _ => return Err(self.err("did not find expected ',' or '}'")),
            }
        }
        self.depth -= 1;
        Ok(Value::Map(m))
    }

    fn flow_value(&mut self) -> Result<Value, String> {
        self.flow_ws();
        match self.peek() {
            Some(b'[') => self.flow_seq(),
            Some(b'{') => self.flow_map(),
            Some(b'"' | b'\'') => {
                self.count_node()?;
                Ok(Value::Str(self.quoted()?))
            }
            Some(b'&') => {
                self.pos += 1;
                let name = self.scan_anchor_name()?;
                self.flow_ws();
                self.active_anchors.push(name.clone());
                let res = if matches!(self.peek(), Some(b',' | b']' | b'}') | None) {
                    self.count_node().map(|()| Value::Null)
                } else {
                    self.flow_value()
                };
                self.active_anchors.pop();
                let v = res?;
                self.anchors.insert(name, v.clone());
                Ok(v)
            }
            Some(b'*') => {
                self.pos += 1;
                let name = self.scan_anchor_name()?;
                self.expand_alias(&name)
            }
            Some(b'!') => Err(self.err("tags are not supported")),
            None => Err(self.err("found unexpected end of stream")),
            Some(_) => {
                self.count_node()?;
                let text = self.plain_flow()?;
                if text.is_empty() {
                    return Err(self.err("did not find expected node content"));
                }
                resolve_plain(&text).map_err(|e| self.err(&e))
            }
        }
    }

    /// A single- or multi-line plain scalar in flow context (ends at a flow
    /// indicator, `: `, a comment, or a document marker; folds line breaks per
    /// `go.yaml.in/yaml/v2@v2.4.4/scannerc.go:2570-2695`).
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn plain_flow(&mut self) -> Result<String, String> {
        let mut out = String::new();
        let mut first = true;
        loop {
            let save = (self.pos, self.line, self.line_start);
            let mut leading_break = false;
            let mut trailing_breaks = 0_usize;
            if !first {
                while let Some(c) = self.peek() {
                    if is_blank(c) {
                        self.pos += 1;
                    } else if is_break(c) {
                        if !leading_break {
                            leading_break = true;
                        } else {
                            trailing_breaks += 1;
                        }
                        self.newline();
                    } else {
                        break;
                    }
                }
                if !leading_break
                    || self.peek().is_none()
                    || self.peek().is_some_and(is_flow_indicator)
                    || self.peek() == Some(b'#')
                    || self.at_document_marker()
                    || (self.peek() == Some(b':')
                        && self
                            .peek_at(1)
                            .is_none_or(|n| is_blank(n) || is_break(n) || is_flow_indicator(n)))
                {
                    (self.pos, self.line, self.line_start) = save;
                    break;
                }
            }
            let start = self.pos;
            let mut end = self.pos;
            loop {
                match self.peek() {
                    None => break,
                    Some(c) if is_break(c) || is_flow_indicator(c) => break,
                    Some(b':')
                        if self
                            .peek_at(1)
                            .is_none_or(|n| is_blank(n) || is_break(n) || is_flow_indicator(n)) =>
                    {
                        break;
                    }
                    Some(b'#') if self.comment_here() => break,
                    Some(c) => {
                        self.pos += 1;
                        if !is_blank(c) {
                            end = self.pos;
                        }
                    }
                }
            }
            if end == start {
                if !first {
                    (self.pos, self.line, self.line_start) = save;
                }
                break;
            }
            if !first {
                if trailing_breaks == 0 {
                    out.push(' ');
                } else {
                    out.extend(core::iter::repeat_n('\n', trailing_breaks));
                }
            }
            out.push_str(&self.slice(start, end)?);
            first = false;
            if !self.peek().is_some_and(is_break) {
                break;
            }
        }
        Ok(out)
    }
}

const fn utf8_len(first: u8) -> usize {
    match first {
        0xf0..=0xff => 4,
        0xe0..=0xef => 3,
        0xc0..=0xdf => 2,
        _ => 1,
    }
}

/// `yamlStyleFloat`: `^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`.
fn yaml_style_float(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    let digits = |i: &mut usize| {
        let st = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i > st
    };
    if b.get(i) == Some(&b'.') {
        i += 1;
        if !digits(&mut i) {
            return false;
        }
    } else {
        if !digits(&mut i) {
            return false;
        }
        if b.get(i) == Some(&b'.') {
            i += 1;
            digits(&mut i);
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !digits(&mut i) {
            return false;
        }
    }
    i == b.len()
}

/// Go `strconv.ParseInt(s, 0, 64)` (sign, `0x` / `0o` / `0b` / leading-`0`
/// octal prefixes; `_` already removed).
fn go_parse_int(s: &str) -> Option<i128> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    let (radix, digits) =
        if let Some(r) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
            (16, r)
        } else if let Some(r) = body.strip_prefix("0o").or_else(|| body.strip_prefix("0O")) {
            (8, r)
        } else if let Some(r) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
            (2, r)
        } else if body.len() > 1 && body.starts_with('0') {
            (8, body.get(1..)?)
        } else {
            (10, body)
        };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let v = i128::from_str_radix(digits, radix).ok()?;
    Some(if neg { -v } else { v })
}

/// `yaml.v2` plain-scalar resolution into `interface{}`.
fn resolve_plain(s: &str) -> Result<Value, String> {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => return Ok(Value::Null),
        "y" | "Y" | "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
            return Ok(Value::Bool(true));
        }
        "n" | "N" | "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => {
            return Ok(Value::Bool(false));
        }
        ".nan" | ".NaN" | ".NAN" | ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF"
        | "-.inf" | "-.Inf" | "-.INF" => {
            return Err(format!("unsupported non-finite float {s:?}"));
        }
        _ => {}
    }
    let first = s.as_bytes().first().copied().unwrap_or(b'x');
    if !(first.is_ascii_digit() || matches!(first, b'+' | b'-' | b'.')) {
        return Ok(Value::Str(s.to_owned()));
    }
    let plain: String = s.chars().filter(|&c| c != '_').collect();
    if let Some(v) = go_parse_int(&plain) {
        if let Ok(i) = i64::try_from(v) {
            return Ok(Value::Int(i));
        }
        if let Ok(u) = u64::try_from(v) {
            #[allow(clippy::cast_precision_loss)]
            let f = u as f64;
            return Ok(Value::Float(f));
        }
    }
    if yaml_style_float(&plain) {
        if let Ok(f) = plain.parse::<f64>() {
            if f.is_finite() {
                return Ok(Value::Float(f));
            }
        }
    }
    Ok(Value::Str(s.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn y(s: &str) -> Value {
        parse(s.as_bytes(), &YamlLimits::default()).unwrap().value
    }

    fn json(s: &str) -> String {
        String::from_utf8(y(s).to_json()).unwrap()
    }

    #[test]
    fn block_documents() {
        let doc = "apiVersion: v1\nkind: ConfigMap   # comment\nmetadata:\n  name: cm\n  labels:\n    app: web\ndata:\n  a: \"1\"\n  b: 'it''s'\n";
        assert_eq!(
            json(doc),
            r#"{"apiVersion":"v1","data":{"a":"1","b":"it's"},"kind":"ConfigMap","metadata":{"labels":{"app":"web"},"name":"cm"}}"#
        );
        let pod = "---\nspec:\n  containers:\n  - name: app\n    image: nginx\n    ports:\n      - containerPort: 80\n    args: [a, \"b\", 3]\n  - name: side\n";
        assert_eq!(
            json(pod),
            r#"{"spec":{"containers":[{"args":["a","b",3],"image":"nginx","name":"app","ports":[{"containerPort":80}]},{"name":"side"}]}}"#
        );
    }

    #[test]
    fn scalars_resolve_like_yaml_v2() {
        assert_eq!(
            json(
                "a: yes\nb: off\nc: ~\nd: 0x1f\ne: 1.5\nf: 2021-01-01\ng: 010\nh: 1_000\ni: -3\nj:\n"
            ),
            r#"{"a":true,"b":false,"c":null,"d":31,"e":1.5,"f":"2021-01-01","g":8,"h":1000,"i":-3,"j":null}"#
        );
    }

    #[test]
    fn block_scalars() {
        assert_eq!(
            json("a: |\n  x\n  y\n\nb: >-\n  p\n  q\n\n  r\n"),
            r#"{"a":"x\ny\n","b":"p q\nr"}"#
        );
        assert_eq!(json("a: |+\n  x\n\nb: 1\n"), r#"{"a":"x\n\n","b":1}"#);
    }

    #[test]
    fn json_bodies_and_flow() {
        assert_eq!(
            json("{\n  \"a\": {\"b\": [1, 2.5, true, null, \"\\u00e9\"]},\n  \"c\": \"d\"\n}\n"),
            "{\"a\":{\"b\":[1,2.5,true,null,\"\u{e9}\"]},\"c\":\"d\"}"
        );
    }

    #[test]
    fn duplicates_are_reported() {
        let d = parse(b"a: 1\nb: 2\na: 3\n", &YamlLimits::default()).unwrap();
        assert_eq!(
            String::from_utf8(d.value.to_json()).unwrap(),
            r#"{"a":3,"b":2}"#
        );
        assert_eq!(
            d.duplicates[0].message(),
            "line 3: key \"a\" already set in map"
        );
    }

    #[test]
    fn unsafe_constructs_fail_closed() {
        let l = YamlLimits::default();
        for bad in [
            "a: !!str 1\n",
            "a: 1\n---\nb: 2\n",
            "? a\n: b\n",
            "<<: {a: 1}\n",
            "a:\n\t- 1\n",
            "a: .inf\n",
            "a: b: c\n",
        ] {
            assert!(parse(bad.as_bytes(), &l).is_err(), "{bad:?}");
        }
        let deep = "[".repeat(200);
        assert!(parse(deep.as_bytes(), &l).is_err());
        let small = YamlLimits {
            max_bytes: 4,
            ..YamlLimits::default()
        };
        assert!(parse(b"a: 12345", &small).is_err());
    }

    #[test]
    fn block_scalar_preserves_whitespace_beyond_indent() {
        // `go-yaml` v2 `scannerc.go:2270`: spaces beyond the detected content
        // indentation are preserved as scalar content, not dropped as blank lines.
        assert_eq!(
            json("script: |-\n    A\n      \n    B\n"),
            r#"{"script":"A\n  \nB"}"#
        );
        assert_eq!(
            json("script: >-\n    A\n      \n    B\n"),
            r#"{"script":"A\n  \nB"}"#
        );
        // Blank line with fewer spaces than content indent stays empty.
        assert_eq!(
            json("script: |-\n    A\n  \n    B\n"),
            r#"{"script":"A\n\nB"}"#
        );
        // Explicit indentation indicator preserves extra spaces too.
        assert_eq!(
            json("script: |2-\n  A\n    \n  B\n"),
            r#"{"script":"A\n  \nB"}"#
        );
    }

    #[test]
    fn anchors_and_aliases_work_and_bound_expansion() {
        // Flow anchors & aliases (Astra R2 repro).
        assert_eq!(
            json("{first: &value hello, second: *value}"),
            r#"{"first":"hello","second":"hello"}"#
        );
        // Block scalar, mapping, and sequence anchors & aliases.
        assert_eq!(
            json(
                "defaults: &def\n  replicas: 2\n  labels:\n    app: web\ncopy: *def\nlist: &l\n- a\n- b\nlist2: *l\n"
            ),
            r#"{"copy":{"labels":{"app":"web"},"replicas":2},"defaults":{"labels":{"app":"web"},"replicas":2},"list":["a","b"],"list2":["a","b"]}"#
        );
        // Unknown anchor fails closed.
        let l = YamlLimits::default();
        assert!(parse(b"a: *missing\n", &l).is_err());
        // Self-referential anchor fails closed.
        assert!(parse(b"a: &self\n  b: *self\n", &l).is_err());
        // Billion-laughs alias bomb trips `allowedAliasRatio` well before max_nodes.
        let bomb = concat!(
            "a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n",
            "b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n",
            "c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n",
            "d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n",
        );
        let err = parse(bomb.as_bytes(), &l).unwrap_err();
        assert!(err.contains("excessive aliasing"), "{err}");
    }

    #[test]
    fn multiline_plain_and_quoted_scalars_fold_like_go_yaml() {
        assert_eq!(
            json("a: hello\n  world\n\n  again\nb: 1\n"),
            r#"{"a":"hello world\nagain","b":1}"#
        );
        assert_eq!(
            json("{a: hello\n  world, b: 'one\n  two', c: \"three\n  four\"}"),
            r#"{"a":"hello world","b":"one two","c":"three four"}"#
        );
        // Escaped newline and escaped leading space in double-quoted scalars.
        assert_eq!(
            json("a: \"hello\\\n  world\"\nb: \"foo\n  \\ bar\"\n"),
            r#"{"a":"helloworld","b":"foo  bar"}"#
        );
        // Indented `key: val` after a plain scalar is still rejected.
        assert!(parse(b"a: hello\n  b: world\n", &YamlLimits::default()).is_err());
    }

    #[test]
    fn literal_block_at_eof_without_newline_is_clipped() {
        // Clip chomping keeps only a line break that is actually there.
        assert_eq!(json("a: |\n  hello"), r#"{"a":"hello"}"#);
        assert_eq!(json("a: |\n  hello\n"), r#"{"a":"hello\n"}"#);
        assert_eq!(json("a: |\n  x\n  y"), r#"{"a":"x\ny"}"#);
        assert_eq!(json("a: >\n  x\n  y"), r#"{"a":"x y"}"#);
        assert_eq!(json("a: |+\n  hello"), r#"{"a":"hello"}"#);
        assert_eq!(json("a: |-\n  hello\n"), r#"{"a":"hello"}"#);
    }

    #[test]
    fn document_end_marker_terminates_the_root_mapping() {
        assert_eq!(json("a: 1\nb: 2\n...\n"), r#"{"a":1,"b":2}"#);
        assert_eq!(json("---\na: 1\n...\n# trailing\n"), r#"{"a":1}"#);
        assert_eq!(json("a:\n  b: 1\n..."), r#"{"a":{"b":1}}"#);
        let l = YamlLimits::default();
        assert!(parse(b"a: 1\n...\nb: 2\n", &l).is_err());
        assert!(parse(b"a: 1\n---\nb: 2\n", &l).is_err());
        // `...x` is an ordinary key, not a marker.
        assert_eq!(json("a: 1\n...x: 2\n"), r#"{"...x":2,"a":1}"#);
    }

    #[test]
    fn implicit_nulls_count_against_max_nodes() {
        let one = YamlLimits {
            max_nodes: 1,
            ..YamlLimits::default()
        };
        assert!(parse(b"{a:}", &one).is_err());
        assert!(parse(b"{a}", &one).is_err());
        assert!(parse(b"{}", &one).is_ok());
        let two = YamlLimits {
            max_nodes: 2,
            ..YamlLimits::default()
        };
        assert_eq!(
            String::from_utf8(parse(b"{a:}", &two).unwrap().value.to_json()).unwrap(),
            r#"{"a":null}"#
        );
    }

    #[test]
    fn duplicate_diagnostics_are_capped_or_skipped() {
        let mut body = String::new();
        for _ in 0..(MAX_DUPLICATE_DIAGNOSTICS + 50) {
            body.push_str("a: 1\n");
        }
        let d = parse(body.as_bytes(), &YamlLimits::default()).unwrap();
        assert_eq!(d.duplicates.len(), MAX_DUPLICATE_DIAGNOSTICS);
        let ignore = YamlLimits {
            max_duplicates: 0,
            ..YamlLimits::default()
        };
        let d = parse(body.as_bytes(), &ignore).unwrap();
        assert!(d.duplicates.is_empty());
        assert_eq!(d.duplicates.capacity(), 0);
    }
}
