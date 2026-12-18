//! Evaluator for compiled Go `text/template` and `kubectl` go-template programs.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;

use kctl_dyndoc::{DynDoc, DynNode, NodeId, ObjectEntry, ScratchBuf};

use crate::GoTemplate;
use crate::ast::{Command, Literal, Node, Operand, Pipeline};
use crate::builtins::{self, Builtin};
use crate::error::{TemplateError, TemplateErrorKind, err_cold};
use crate::value::{
    self, Resolved, Value, as_int, as_str, compare_values, is_truthy, resolve, values_equal,
};

/// Evaluation policy and safety limits for [`GoTemplate::render`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EvalOptions {
    /// When `true`, missing keys render as `<no value>` and behave as empty/zero.
    ///
    /// When `false`, missing keys fail with [`TemplateErrorKind::MissingKey`].
    pub allow_missing_keys: bool,
    /// Maximum nesting depth of template invocations and control structures.
    pub max_depth: usize,
    /// Maximum number of bytes written to the output buffer.
    pub max_output_bytes: usize,
    /// Maximum number of evaluation steps (nodes, commands, calls, loop iterations).
    pub max_steps: usize,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            allow_missing_keys: true,
            max_depth: 128,
            max_output_bytes: 16 * 1024 * 1024,
            max_steps: 1_000_000,
        }
    }
}

pub(crate) fn render_template(
    template: &GoTemplate,
    doc: &DynDoc,
    opts: EvalOptions,
    out: &mut ScratchBuf,
) -> Result<(), TemplateError> {
    let mut evaluator = Evaluator {
        doc,
        templates: &template.templates,
        opts,
        out,
        steps: 0,
        depth: 0,
        vars: vec![Vec::new()],
        root_var: Value::Node(doc.root()),
        offset: 0,
    };
    let dot = Value::Node(doc.root());
    evaluator.exec_nodes(&template.root, &dot)?;
    Ok(())
}

enum Flow {
    Normal,
    Break,
    Continue,
}

struct Evaluator<'a> {
    doc: &'a DynDoc,
    templates: &'a BTreeMap<String, Vec<Node>>,
    opts: EvalOptions,
    out: &'a mut ScratchBuf,
    steps: usize,
    depth: usize,
    vars: Vec<Vec<(String, Value<'a>)>>,
    root_var: Value<'a>,
    offset: usize,
}

impl<'a> Evaluator<'a> {
    fn step(&mut self) -> Result<(), TemplateError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.opts.max_steps {
            return Err(err_cold(
                TemplateErrorKind::StepLimit,
                self.offset,
                format!("exceeded max steps {}", self.opts.max_steps),
            ));
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), TemplateError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > self.opts.max_depth {
            return Err(err_cold(
                TemplateErrorKind::DepthExceeded,
                self.offset,
                format!("exceeded max depth {}", self.opts.max_depth),
            ));
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn write_str(&mut self, text: &str) -> Result<(), TemplateError> {
        let new_len = self.out.len().saturating_add(text.len());
        if new_len > self.opts.max_output_bytes {
            return Err(err_cold(
                TemplateErrorKind::OutputLimit,
                self.offset,
                format!("output exceeds {}", self.opts.max_output_bytes),
            ));
        }
        self.out.push_str(text);
        Ok(())
    }

    fn exec_err(&self, detail: impl Into<String>) -> TemplateError {
        err_cold(TemplateErrorKind::Execution, self.offset, detail)
    }

    fn missing_key(&self, name: &str) -> Result<Value<'a>, TemplateError> {
        if self.opts.allow_missing_keys {
            Ok(Value::Missing)
        } else {
            Err(err_cold(
                TemplateErrorKind::MissingKey,
                self.offset,
                format!("missing key `{name}`"),
            ))
        }
    }

    fn push_scope(&mut self) {
        self.vars.push(Vec::new());
    }

    fn pop_scope(&mut self) {
        self.vars.pop();
    }

    fn declare_var(&mut self, name: &str, value: Value<'a>) {
        if let Some(scope) = self.vars.last_mut() {
            if let Some((_, slot)) = scope.iter_mut().find(|(existing, _)| existing == name) {
                *slot = value;
            } else {
                scope.push((name.to_owned(), value));
            }
        } else {
            self.vars.push(vec![(name.to_owned(), value)]);
        }
    }

    fn set_existing_var(&mut self, name: &str, value: Value<'a>) -> Result<(), TemplateError> {
        for scope in self.vars.iter_mut().rev() {
            if let Some((_, slot)) = scope.iter_mut().find(|(existing, _)| existing == name) {
                *slot = value;
                return Ok(());
            }
        }
        Err(err_cold(
            TemplateErrorKind::Execution,
            self.offset,
            format!("undefined variable `${name}`"),
        ))
    }

    fn lookup_var(&self, name: &str) -> Result<Value<'a>, TemplateError> {
        if name.is_empty() {
            return Ok(self.root_var.clone());
        }
        for scope in self.vars.iter().rev() {
            if let Some((_, value)) = scope.iter().rev().find(|(existing, _)| existing == name) {
                return Ok(value.clone());
            }
        }
        Err(err_cold(
            TemplateErrorKind::Execution,
            self.offset,
            format!("undefined variable `${name}`"),
        ))
    }

    fn exec_nodes(&mut self, nodes: &[Node], dot: &Value<'a>) -> Result<Flow, TemplateError> {
        for node in nodes {
            self.step()?;
            let flow = self.exec_node(node, dot)?;
            if !matches!(flow, Flow::Normal) {
                return Ok(flow);
            }
        }
        Ok(Flow::Normal)
    }

    fn exec_node(&mut self, node: &Node, dot: &Value<'a>) -> Result<Flow, TemplateError> {
        match node {
            Node::Text(text) => {
                self.write_str(text)?;
                Ok(Flow::Normal)
            }
            Node::Action { pipe, offset } => {
                self.offset = *offset;
                self.exec_action(pipe, dot)?;
                Ok(Flow::Normal)
            }
            Node::If {
                cond,
                then,
                else_,
                offset,
            } => {
                self.offset = *offset;
                self.enter_depth()?;
                self.push_scope();
                let result = self.exec_if_inner(cond, then, else_, dot);
                self.pop_scope();
                self.exit_depth();
                result
            }
            Node::With {
                pipe,
                then,
                else_,
                offset,
            } => {
                self.offset = *offset;
                self.enter_depth()?;
                self.push_scope();
                let result = self.exec_with_inner(pipe, then, else_, dot);
                self.pop_scope();
                self.exit_depth();
                result
            }
            Node::Range {
                pipe,
                body,
                else_,
                offset,
            } => {
                self.offset = *offset;
                self.enter_depth()?;
                self.push_scope();
                let result = self.exec_range_inner(pipe, body, else_, dot);
                self.pop_scope();
                self.exit_depth();
                result
            }
            Node::Template { name, pipe, offset } => {
                self.offset = *offset;
                self.exec_template_action(name, pipe.as_ref(), dot)?;
                Ok(Flow::Normal)
            }
            Node::Break { offset } => {
                self.offset = *offset;
                Ok(Flow::Break)
            }
            Node::Continue { offset } => {
                self.offset = *offset;
                Ok(Flow::Continue)
            }
        }
    }

    fn exec_action(&mut self, pipe: &Pipeline, dot: &Value<'a>) -> Result<(), TemplateError> {
        if pipe.decl.is_empty() {
            let value = self.eval_pipeline(pipe, dot)?;
            self.render_value(&value)
        } else {
            if pipe.decl.len() != 1 {
                return Err(self.exec_err("too many variables in pipeline"));
            }
            let value = self.eval_pipeline(pipe, dot)?;
            self.bind_decl(pipe, value)?;
            Ok(())
        }
    }

    fn bind_decl(&mut self, pipe: &Pipeline, value: Value<'a>) -> Result<(), TemplateError> {
        let Some(name) = pipe.decl.first() else {
            return Ok(());
        };
        if pipe.assign {
            self.set_existing_var(name, value)
        } else {
            self.declare_var(name, value);
            Ok(())
        }
    }

    fn exec_if_inner(
        &mut self,
        cond: &Pipeline,
        then: &[Node],
        else_: &[Node],
        dot: &Value<'a>,
    ) -> Result<Flow, TemplateError> {
        let value = self.eval_pipeline(cond, dot)?;
        self.bind_decl(cond, value.clone())?;
        if is_truthy(self.doc, &value) {
            self.exec_nodes(then, dot)
        } else {
            self.exec_nodes(else_, dot)
        }
    }

    fn exec_with_inner(
        &mut self,
        pipe: &Pipeline,
        then: &[Node],
        else_: &[Node],
        dot: &Value<'a>,
    ) -> Result<Flow, TemplateError> {
        let value = self.eval_pipeline(pipe, dot)?;
        self.bind_decl(pipe, value.clone())?;
        if is_truthy(self.doc, &value) {
            self.exec_nodes(then, &value)
        } else {
            self.exec_nodes(else_, dot)
        }
    }

    fn exec_range_inner(
        &mut self,
        pipe: &Pipeline,
        body: &[Node],
        else_: &[Node],
        dot: &Value<'a>,
    ) -> Result<Flow, TemplateError> {
        let collection = self.eval_pipeline(pipe, dot)?;
        let count = self.range_count(&collection)?;
        if count == 0 {
            let _ = self.exec_nodes(else_, dot)?;
            return Ok(Flow::Normal);
        }
        if pipe.decl.len() > 1 && self.is_integer_range(&collection) {
            return Err(self.exec_err("can't use integer range with more than one variable"));
        }
        for index in 0..count {
            self.step()?;
            let (key, val) = self.range_pair(&collection, index)?;
            self.bind_range_vars(pipe, &key, &val)?;
            self.push_scope();
            let outcome = self.exec_nodes(body, &val);
            self.pop_scope();
            match outcome? {
                Flow::Normal | Flow::Continue => {}
                Flow::Break => break,
            }
        }
        Ok(Flow::Normal)
    }

    fn is_integer_range(&self, collection: &Value<'a>) -> bool {
        match collection {
            Value::Int(_) => true,
            Value::Node(id) => matches!(self.doc.node(*id), Some(DynNode::Int(_))),
            _ => false,
        }
    }

    fn range_count(&self, collection: &Value<'a>) -> Result<usize, TemplateError> {
        match collection {
            Value::Node(id) => match self.doc.node(*id) {
                Some(DynNode::Array { .. }) => Ok(self.doc.array(*id).map_or(0, <[NodeId]>::len)),
                Some(DynNode::Object { .. }) => {
                    Ok(self.doc.object(*id).map_or(0, <[ObjectEntry]>::len))
                }
                Some(DynNode::Int(value)) => Ok(integer_range_count(*value)),
                Some(DynNode::Null) | None => Ok(0),
                Some(_) => Err(self.exec_err("range can't iterate over scalar value")),
            },
            Value::Int(value) => Ok(integer_range_count(*value)),
            Value::Missing | Value::Nil => Ok(0),
            Value::List(items) => Ok(items.len()),
            _ => Err(self.exec_err(format!(
                "range can't iterate over {}",
                value::type_name(self.doc, collection)
            ))),
        }
    }

    fn range_pair(
        &self,
        collection: &Value<'a>,
        index: usize,
    ) -> Result<(Value<'a>, Value<'a>), TemplateError> {
        let key = Value::Int(i64::try_from(index).unwrap_or(i64::MAX));
        match collection {
            Value::Node(id) => match self.doc.node(*id) {
                Some(DynNode::Array { .. }) => {
                    let item = self
                        .doc
                        .array(*id)
                        .and_then(|items| items.get(index))
                        .copied()
                        .ok_or_else(|| {
                            err_cold(TemplateErrorKind::State, self.offset, "range index")
                        })?;
                    Ok((key, Value::Node(item)))
                }
                Some(DynNode::Object { .. }) => {
                    let doc: &'a DynDoc = self.doc;
                    let entries = doc.object(*id).ok_or_else(|| {
                        err_cold(TemplateErrorKind::State, self.offset, "range object")
                    })?;
                    let entry = entries.get(index).ok_or_else(|| {
                        err_cold(TemplateErrorKind::State, self.offset, "range entry")
                    })?;
                    let text = doc.str_span(entry.key);
                    Ok((Value::Str(Cow::Borrowed(text)), Value::Node(entry.val)))
                }
                Some(DynNode::Int(_)) => Ok((key.clone(), key)),
                _ => Err(err_cold(
                    TemplateErrorKind::State,
                    self.offset,
                    "range source is not a container",
                )),
            },
            Value::List(items) => {
                let item = items
                    .get(index)
                    .cloned()
                    .ok_or_else(|| err_cold(TemplateErrorKind::State, self.offset, "range item"))?;
                Ok((key, item))
            }
            Value::Int(_) => Ok((key.clone(), key)),
            _ => Err(err_cold(
                TemplateErrorKind::State,
                self.offset,
                "range source is not a container",
            )),
        }
    }

    fn bind_range_vars(
        &mut self,
        pipe: &Pipeline,
        key: &Value<'a>,
        val: &Value<'a>,
    ) -> Result<(), TemplateError> {
        match pipe.decl.as_slice() {
            [] => Ok(()),
            [single] => self.bind_range_one(pipe.assign, single, val.clone()),
            [key_name, val_name] => {
                self.bind_range_one(pipe.assign, key_name, key.clone())?;
                self.bind_range_one(pipe.assign, val_name, val.clone())
            }
            _ => Err(self.exec_err("too many variables in range pipeline")),
        }
    }

    fn bind_range_one(
        &mut self,
        assign: bool,
        name: &str,
        value: Value<'a>,
    ) -> Result<(), TemplateError> {
        if assign {
            self.set_existing_var(name, value)
        } else {
            self.declare_var(name, value);
            Ok(())
        }
    }

    fn exec_template_action(
        &mut self,
        name: &str,
        pipe: Option<&Pipeline>,
        dot: &Value<'a>,
    ) -> Result<(), TemplateError> {
        let templates = self.templates;
        let Some(body) = templates.get(name) else {
            return Err(err_cold(
                TemplateErrorKind::UnknownTemplate,
                self.offset,
                format!("template `{name}` not defined"),
            ));
        };
        let arg = match pipe {
            Some(pipe) => self.eval_pipeline(pipe, dot)?,
            None => Value::Nil,
        };
        self.enter_depth()?;
        let saved_vars = std::mem::replace(&mut self.vars, vec![Vec::new()]);
        let saved_root = std::mem::replace(&mut self.root_var, arg.clone());
        let result = self.exec_nodes(body, &arg);
        self.vars = saved_vars;
        self.root_var = saved_root;
        self.exit_depth();
        result.map(|_| ())
    }

    fn eval_pipeline(
        &mut self,
        pipe: &Pipeline,
        dot: &Value<'a>,
    ) -> Result<Value<'a>, TemplateError> {
        self.offset = pipe.offset;
        let mut value = Value::Missing;
        for (index, command) in pipe.commands.iter().enumerate() {
            let piped = if index == 0 { None } else { Some(&value) };
            value = self.eval_command(command, dot, piped)?;
        }
        Ok(value)
    }

    fn eval_command(
        &mut self,
        command: &Command,
        dot: &Value<'a>,
        piped: Option<&Value<'a>>,
    ) -> Result<Value<'a>, TemplateError> {
        self.step()?;
        let Some(first) = command.args.first() else {
            return Err(self.exec_err("empty command"));
        };
        let rest = command.args.get(1..).unwrap_or(&[]);
        if let Operand::Func(builtin) = first {
            return match *builtin {
                Builtin::And | Builtin::Or => self.eval_and_or(*builtin, rest, dot, piped),
                _ => {
                    let args = self.eval_args(rest, dot, piped)?;
                    self.invoke_builtin(*builtin, &args)
                }
            };
        }
        let value = self.eval_operand(first, dot)?;
        if rest.is_empty() && piped.is_none() {
            return Ok(value);
        }
        let args = self.eval_args(rest, dot, piped)?;
        match value {
            Value::Func(builtin) => self.invoke_builtin(builtin, &args),
            _ => Err(self.exec_err("can't give argument to non-function")),
        }
    }

    fn eval_args(
        &mut self,
        operands: &[Operand],
        dot: &Value<'a>,
        piped: Option<&Value<'a>>,
    ) -> Result<Vec<Value<'a>>, TemplateError> {
        let capacity = operands.len() + usize::from(piped.is_some());
        let mut args = Vec::with_capacity(capacity);
        for operand in operands {
            args.push(self.eval_operand(operand, dot)?);
        }
        if let Some(value) = piped {
            args.push(value.clone());
        }
        Ok(args)
    }

    fn eval_and_or(
        &mut self,
        builtin: Builtin,
        operands: &[Operand],
        dot: &Value<'a>,
        piped: Option<&Value<'a>>,
    ) -> Result<Value<'a>, TemplateError> {
        let is_and = matches!(builtin, Builtin::And);
        let mut last = None;
        for operand in operands {
            self.step()?;
            let value = self.eval_operand(operand, dot)?;
            let truthy = is_truthy(self.doc, &value);
            if (is_and && !truthy) || (!is_and && truthy) {
                return Ok(value);
            }
            last = Some(value);
        }
        if let Some(value) = piped {
            let truthy = is_truthy(self.doc, value);
            if (is_and && !truthy) || (!is_and && truthy) {
                return Ok(value.clone());
            }
            last = Some(value.clone());
        }
        last.ok_or_else(|| {
            err_cold(
                TemplateErrorKind::Execution,
                self.offset,
                format!(
                    "wrong number of args for {}: want at least 1",
                    builtin.name()
                ),
            )
        })
    }

    fn eval_operand(
        &mut self,
        operand: &Operand,
        dot: &Value<'a>,
    ) -> Result<Value<'a>, TemplateError> {
        match operand {
            Operand::Dot => Ok(dot.clone()),
            Operand::Var(name) => self.lookup_var(name),
            Operand::Literal(literal) => Ok(literal_value(literal)),
            Operand::Func(builtin) => Ok(Value::Func(*builtin)),
            Operand::Paren(pipe) => self.eval_pipeline(pipe, dot),
            Operand::Field { .. } => self.eval_field_chain(operand, dot),
        }
    }

    fn eval_field_chain(
        &mut self,
        operand: &Operand,
        dot: &Value<'a>,
    ) -> Result<Value<'a>, TemplateError> {
        let mut names = Vec::new();
        let mut cursor = operand;
        while let Operand::Field { base, name } = cursor {
            names.push(name.as_str());
            cursor = base.as_ref();
        }
        names.reverse();
        let mut current = self.eval_operand(cursor, dot)?;
        for name in names {
            current = self.field_access(&current, name)?;
        }
        Ok(current)
    }

    fn field_access(&self, receiver: &Value<'a>, name: &str) -> Result<Value<'a>, TemplateError> {
        match receiver {
            Value::Missing | Value::Nil => Ok(Value::Missing),
            Value::Node(id) => match self.doc.node(*id).copied() {
                Some(DynNode::Null) => {
                    Err(self.exec_err(format!("nil pointer evaluating field `{name}`")))
                }
                Some(DynNode::Object { .. }) => match self.doc.get_field(*id, name) {
                    Some(child) => Ok(Value::Node(child)),
                    None => self.missing_key(name),
                },
                Some(_) => {
                    Err(self.exec_err(format!("can't evaluate field `{name}` in non-object value")))
                }
                None => Err(err_cold(
                    TemplateErrorKind::InvalidNode,
                    self.offset,
                    format!("invalid node id {}", id.index()),
                )),
            },
            _ => Err(self.exec_err(format!("can't evaluate field `{name}` on scalar value"))),
        }
    }

    fn render_value(&mut self, value: &Value<'a>) -> Result<(), TemplateError> {
        match value {
            Value::Missing | Value::Nil => self.write_str("<no value>"),
            Value::Node(id) => match self.doc.node(*id) {
                Some(DynNode::Null) | None => self.write_str("<no value>"),
                _ => {
                    let text = value::format_go(self.doc, value);
                    self.write_str(&text)
                }
            },
            _ => {
                let text = value::format_go(self.doc, value);
                self.write_str(&text)
            }
        }
    }

    fn invoke_builtin(
        &mut self,
        builtin: Builtin,
        args: &[Value<'a>],
    ) -> Result<Value<'a>, TemplateError> {
        self.step()?;
        match builtin {
            Builtin::Index | Builtin::Len | Builtin::Slice => {
                self.builtin_collection(builtin, args)
            }
            Builtin::Print
            | Builtin::Printf
            | Builtin::Println
            | Builtin::Js
            | Builtin::Html
            | Builtin::Urlquery
            | Builtin::Base64Decode
            | Builtin::Json => self.builtin_text(builtin, args),
            Builtin::And
            | Builtin::Or
            | Builtin::Not
            | Builtin::Eq
            | Builtin::Ne
            | Builtin::Lt
            | Builtin::Le
            | Builtin::Gt
            | Builtin::Ge => self.builtin_logic(builtin, args),
            Builtin::Call => self.builtin_call(args),
        }
    }

    fn arity_error(&self, builtin: Builtin, detail: &str) -> TemplateError {
        err_cold(
            TemplateErrorKind::Execution,
            self.offset,
            format!("wrong number of args for {}: {detail}", builtin.name()),
        )
    }

    fn builtin_collection(
        &mut self,
        builtin: Builtin,
        args: &[Value<'a>],
    ) -> Result<Value<'a>, TemplateError> {
        match builtin {
            Builtin::Index => self.builtin_index(args),
            Builtin::Len => self.builtin_len(args),
            _ => self.builtin_slice(args),
        }
    }

    fn builtin_index(&mut self, args: &[Value<'a>]) -> Result<Value<'a>, TemplateError> {
        let Some((first, indexes)) = args.split_first() else {
            return Err(self.arity_error(Builtin::Index, "want at least 1"));
        };
        let mut current = first.clone();
        for index in indexes {
            self.step()?;
            current = self.index_one(current, index)?;
        }
        Ok(current)
    }

    fn index_one(
        &mut self,
        current: Value<'a>,
        index: &Value<'a>,
    ) -> Result<Value<'a>, TemplateError> {
        match current {
            Value::Missing | Value::Nil => Err(self.exec_err("index of untyped nil")),
            Value::Node(id) => self.index_node(id, index),
            Value::List(items) => {
                let position = self.index_position(index)?;
                items
                    .get(position)
                    .cloned()
                    .ok_or_else(|| self.exec_err(format!("index {position} out of range")))
            }
            Value::Str(text) => {
                let position = self.index_position(index)?;
                text.as_bytes()
                    .get(position)
                    .map(|&byte| Value::Int(i64::from(byte)))
                    .ok_or_else(|| self.exec_err(format!("index {position} out of range")))
            }
            _ => Err(self.exec_err("can't index non-container value")),
        }
    }

    fn index_node(&mut self, id: NodeId, index: &Value<'a>) -> Result<Value<'a>, TemplateError> {
        match self.doc.node(id).copied() {
            Some(DynNode::Null) => Err(self.exec_err("index of untyped nil")),
            Some(DynNode::Object { .. }) => {
                let Some(key) = as_str(self.doc, index) else {
                    return Err(self.exec_err("object index must be a string"));
                };
                match self.doc.get_field(id, key.as_ref()) {
                    Some(child) => Ok(Value::Node(child)),
                    None => self.missing_key(key.as_ref()),
                }
            }
            Some(DynNode::Array { .. }) => {
                let position = self.index_position(index)?;
                self.doc
                    .array(id)
                    .and_then(|items| items.get(position))
                    .copied()
                    .map(Value::Node)
                    .ok_or_else(|| self.exec_err(format!("index {position} out of range")))
            }
            Some(DynNode::Str(span)) => {
                let position = self.index_position(index)?;
                self.doc
                    .str_span(span)
                    .as_bytes()
                    .get(position)
                    .map(|&byte| Value::Int(i64::from(byte)))
                    .ok_or_else(|| self.exec_err(format!("index {position} out of range")))
            }
            Some(_) => Err(self.exec_err("can't index scalar value")),
            None => Err(err_cold(
                TemplateErrorKind::InvalidNode,
                self.offset,
                format!("invalid node id {}", id.index()),
            )),
        }
    }

    fn index_position(&self, index: &Value<'a>) -> Result<usize, TemplateError> {
        let Some(raw) = as_int(self.doc, index) else {
            return Err(self.exec_err("index must be an integer"));
        };
        usize::try_from(raw).map_err(|_error| self.exec_err("index must be non-negative"))
    }

    fn builtin_len(&self, args: &[Value<'a>]) -> Result<Value<'a>, TemplateError> {
        let [value] = args else {
            return Err(self.arity_error(Builtin::Len, "want 1"));
        };
        let length = match resolve(self.doc, value) {
            Resolved::Str(text) => text.len(),
            Resolved::Array(id) => self.doc.array(id).map_or(0, <[NodeId]>::len),
            Resolved::Object(id) => self.doc.object(id).map_or(0, <[ObjectEntry]>::len),
            Resolved::List => match value {
                Value::List(items) => items.len(),
                _ => 0,
            },
            _ => return Err(self.exec_err("len of unsupported type")),
        };
        Ok(Value::Int(i64::try_from(length).unwrap_or(i64::MAX)))
    }

    fn builtin_slice(&mut self, args: &[Value<'a>]) -> Result<Value<'a>, TemplateError> {
        let Some((item, indexes)) = args.split_first() else {
            return Err(self.arity_error(Builtin::Slice, "want at least 1"));
        };
        if indexes.len() > 3 {
            return Err(self.arity_error(Builtin::Slice, "too many slice indexes"));
        }
        let mut bounds = Vec::with_capacity(indexes.len());
        for index in indexes {
            bounds.push(self.index_position(index)?);
        }
        match resolve(self.doc, item) {
            Resolved::Str(text) => {
                if bounds.len() > 2 {
                    return Err(
                        self.arity_error(Builtin::Slice, "too many slice indexes for string")
                    );
                }
                let start = bounds.first().copied().unwrap_or(0);
                let end = bounds.get(1).copied().unwrap_or(text.len());
                let sliced = text.get(start..end).ok_or_else(|| {
                    self.exec_err(format!("slice bounds [{start}:{end}] out of range"))
                })?;
                Ok(Value::Str(Cow::Owned(sliced.to_owned())))
            }
            Resolved::Array(id) => {
                let items = self.doc.array(id).unwrap_or(&[]);
                let (start, end) = slice_bounds(&bounds, items.len())
                    .ok_or_else(|| self.exec_err("slice bounds out of range"))?;
                let values = items
                    .get(start..end)
                    .unwrap_or(&[])
                    .iter()
                    .map(|&item| Value::Node(item))
                    .collect();
                Ok(Value::List(values))
            }
            Resolved::List => match item {
                Value::List(items) => {
                    let (start, end) = slice_bounds(&bounds, items.len())
                        .ok_or_else(|| self.exec_err("slice bounds out of range"))?;
                    let values = items.get(start..end).unwrap_or(&[]).to_vec();
                    Ok(Value::List(values))
                }
                _ => Err(self.exec_err("slice of unsupported value")),
            },
            _ => Err(self.exec_err("slice of unsupported value")),
        }
    }

    fn builtin_text(
        &self,
        builtin: Builtin,
        args: &[Value<'a>],
    ) -> Result<Value<'a>, TemplateError> {
        match builtin {
            Builtin::Print => Ok(Value::Str(Cow::Owned(builtins::join_print(self.doc, args)))),
            Builtin::Println => Ok(Value::Str(Cow::Owned(builtins::join_println(
                self.doc, args,
            )))),
            Builtin::Printf => self.builtin_printf(args),
            Builtin::Js => Ok(Value::Str(Cow::Owned(builtins::js_escape(
                &builtins::join_print(self.doc, args),
            )))),
            Builtin::Html => Ok(Value::Str(Cow::Owned(builtins::html_escape(
                &builtins::join_print(self.doc, args),
            )))),
            Builtin::Urlquery => Ok(Value::Str(Cow::Owned(builtins::url_query_escape(
                &builtins::join_print(self.doc, args),
            )))),
            Builtin::Base64Decode => self.builtin_base64decode(args),
            _ => self.builtin_json(args),
        }
    }

    fn builtin_printf(&self, args: &[Value<'a>]) -> Result<Value<'a>, TemplateError> {
        let [format, rest @ ..] = args else {
            return Err(self.arity_error(Builtin::Printf, "want at least 1"));
        };
        let Some(format_text) = as_str(self.doc, format) else {
            return Err(self.exec_err("printf format must be a string"));
        };
        let formatted = builtins::format_printf(self.doc, format_text.as_ref(), rest);
        Ok(Value::Str(Cow::Owned(formatted)))
    }

    fn builtin_base64decode(&self, args: &[Value<'a>]) -> Result<Value<'a>, TemplateError> {
        let [value] = args else {
            return Err(self.arity_error(Builtin::Base64Decode, "want 1"));
        };
        let Some(encoded) = as_str(self.doc, value) else {
            return Err(self.exec_err("base64decode argument must be a string"));
        };
        decode_base64(encoded.as_ref(), self.offset).map(|decoded| Value::Str(Cow::Owned(decoded)))
    }

    fn builtin_json(&self, args: &[Value<'a>]) -> Result<Value<'a>, TemplateError> {
        let [value] = args else {
            return Err(self.arity_error(Builtin::Json, "want 1"));
        };
        let encoded = builtins::json_encode_value(self.doc, value, self.offset)?;
        Ok(Value::Str(Cow::Owned(encoded)))
    }

    fn builtin_logic(
        &mut self,
        builtin: Builtin,
        args: &[Value<'a>],
    ) -> Result<Value<'a>, TemplateError> {
        match builtin {
            Builtin::And | Builtin::Or => self.builtin_logic_and_or(builtin, args),
            Builtin::Not => match args {
                [value] => Ok(Value::Bool(!is_truthy(self.doc, value))),
                _ => Err(self.arity_error(Builtin::Not, "want 1")),
            },
            _ => self.builtin_compare(builtin, args),
        }
    }

    fn builtin_logic_and_or(
        &self,
        builtin: Builtin,
        args: &[Value<'a>],
    ) -> Result<Value<'a>, TemplateError> {
        let is_and = matches!(builtin, Builtin::And);
        let Some(first) = args.first() else {
            return Err(self.arity_error(builtin, "want at least 1"));
        };
        let mut last = first.clone();
        for value in args {
            let truthy = is_truthy(self.doc, value);
            if (is_and && !truthy) || (!is_and && truthy) {
                return Ok(value.clone());
            }
            last = value.clone();
        }
        Ok(last)
    }

    fn builtin_compare(
        &self,
        builtin: Builtin,
        args: &[Value<'a>],
    ) -> Result<Value<'a>, TemplateError> {
        match builtin {
            Builtin::Eq => match args {
                [first, rest @ ..] if !rest.is_empty() => {
                    for other in rest {
                        match values_equal(self.doc, first, other) {
                            Some(true) => return Ok(Value::Bool(true)),
                            Some(false) => {}
                            None => return Err(self.exec_err("invalid type for comparison")),
                        }
                    }
                    Ok(Value::Bool(false))
                }
                _ => Err(self.arity_error(Builtin::Eq, "want at least 2")),
            },
            Builtin::Ne => match args {
                [left, right] => match values_equal(self.doc, left, right) {
                    Some(value) => Ok(Value::Bool(!value)),
                    None => Err(self.exec_err("invalid type for comparison")),
                },
                _ => Err(self.arity_error(Builtin::Ne, "want 2")),
            },
            _ => self.builtin_order(builtin, args),
        }
    }

    fn builtin_order(
        &self,
        builtin: Builtin,
        args: &[Value<'a>],
    ) -> Result<Value<'a>, TemplateError> {
        let [left, right] = args else {
            return Err(self.arity_error(builtin, "want 2"));
        };
        let Some(order) = compare_values(self.doc, left, right) else {
            return Err(self.exec_err("invalid types for ordered comparison"));
        };
        let result = match builtin {
            Builtin::Lt => order == Ordering::Less,
            Builtin::Le => order != Ordering::Greater,
            Builtin::Gt => order == Ordering::Greater,
            Builtin::Ge => order != Ordering::Less,
            _ => return Err(self.exec_err("invalid comparison operation")),
        };
        Ok(Value::Bool(result))
    }

    fn builtin_call(&mut self, args: &[Value<'a>]) -> Result<Value<'a>, TemplateError> {
        let Some((target, rest)) = args.split_first() else {
            return Err(self.arity_error(Builtin::Call, "want at least 1"));
        };
        let Value::Func(builtin) = target else {
            return Err(self.exec_err("can't call non-function"));
        };
        let builtin = *builtin;
        let rest_values = rest.to_vec();
        self.invoke_builtin(builtin, &rest_values)
    }
}

fn literal_value<'a>(literal: &Literal) -> Value<'a> {
    match literal {
        Literal::Str(text) => Value::Str(Cow::Owned(text.clone())),
        Literal::Int(value) => Value::Int(*value),
        Literal::Float(value) => Value::Float(*value),
        Literal::Bool(value) => Value::Bool(*value),
        Literal::Nil => Value::Nil,
    }
}

fn integer_range_count(value: i64) -> usize {
    if value <= 0 {
        0
    } else {
        usize::try_from(value).unwrap_or(usize::MAX)
    }
}

fn slice_bounds(bounds: &[usize], len: usize) -> Option<(usize, usize)> {
    let start = bounds.first().copied().unwrap_or(0);
    let end = bounds.get(1).copied().unwrap_or(len);
    if let Some(&max) = bounds.get(2) {
        if max > len || max < end {
            return None;
        }
    }
    if start > end || end > len {
        return None;
    }
    Some((start, end))
}

fn decode_base64(input: &str, offset: usize) -> Result<String, TemplateError> {
    builtins::base64_decode(input).map_err(|detail| {
        err_cold(
            TemplateErrorKind::Execution,
            offset,
            format!("base64decode: {detail}"),
        )
    })
}
