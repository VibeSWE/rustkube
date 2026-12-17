//! Recursive-descent parser for the Go `text/template` grammar subset.

use std::collections::BTreeMap;

use crate::GoTemplate;
use crate::ast::{Command, Literal, Node, Operand, Pipeline};
use crate::builtins::Builtin;
use crate::error::{TemplateError, TemplateErrorKind, err_cold};
use crate::lexer::{Item, TokKind, Token, lex_template};

const MAX_PARSE_DEPTH: usize = 128;

enum Stop {
    Eof,
    End { offset: usize },
    Else { tokens: Vec<Token>, offset: usize },
}

struct TemplateParser {
    items: Vec<Item>,
    index: usize,
    templates: BTreeMap<String, Vec<Node>>,
}

/// Parses template source into a compiled [`GoTemplate`].
pub(crate) fn parse_template(source: &str) -> Result<GoTemplate, TemplateError> {
    let items = lex_template(source)?;
    let mut parser = TemplateParser {
        items,
        index: 0,
        templates: BTreeMap::new(),
    };
    let (root, stop) = parser.parse_nodes(0, 0)?;
    match stop {
        Stop::Eof => Ok(GoTemplate {
            root,
            templates: parser.templates,
        }),
        Stop::End { offset } => Err(err_cold(
            TemplateErrorKind::Syntax,
            offset,
            "unexpected `{{end}}`",
        )),
        Stop::Else { offset, .. } => Err(err_cold(
            TemplateErrorKind::Syntax,
            offset,
            "unexpected `{{else}}`",
        )),
    }
}

fn first_ident(tokens: &[Token]) -> Option<&str> {
    match tokens.first().map(|token| &token.kind) {
        Some(TokKind::Ident(name)) => Some(name.as_str()),
        _ => None,
    }
}

fn is_ident(token: &Token, expected: &str) -> bool {
    matches!(&token.kind, TokKind::Ident(name) if name == expected)
}

impl TemplateParser {
    fn current_offset(&self) -> usize {
        match self.items.get(self.index) {
            Some(Item::Action { offset, .. }) => *offset,
            _ => 0,
        }
    }

    fn parse_nodes(
        &mut self,
        range_depth: usize,
        depth: usize,
    ) -> Result<(Vec<Node>, Stop), TemplateError> {
        if depth > MAX_PARSE_DEPTH {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                self.current_offset(),
                "template nesting too deep",
            ));
        }
        let mut nodes = Vec::new();
        while let Some(item) = self.items.get(self.index) {
            match item {
                Item::Text(text) => {
                    let text = text.clone();
                    if let Some(Node::Text(previous)) = nodes.last_mut() {
                        previous.push_str(&text);
                    } else {
                        nodes.push(Node::Text(text));
                    }
                    self.index += 1;
                }
                Item::Action { tokens, offset } => {
                    let tokens = tokens.clone();
                    let offset = *offset;
                    if let Some(stop) =
                        self.parse_action_item(&tokens, offset, range_depth, depth, &mut nodes)?
                    {
                        return Ok((nodes, stop));
                    }
                }
            }
        }
        Ok((nodes, Stop::Eof))
    }

    fn parse_action_item(
        &mut self,
        tokens: &[Token],
        offset: usize,
        range_depth: usize,
        depth: usize,
        nodes: &mut Vec<Node>,
    ) -> Result<Option<Stop>, TemplateError> {
        let keyword = first_ident(tokens).unwrap_or("");
        match keyword {
            "else" => Ok(Some(Stop::Else {
                tokens: tokens.to_vec(),
                offset,
            })),
            "end" => {
                validate_single(tokens, offset, "end")?;
                Ok(Some(Stop::End { offset }))
            }
            "break" => {
                validate_single(tokens, offset, "break")?;
                if range_depth == 0 {
                    return Err(err_cold(
                        TemplateErrorKind::Syntax,
                        offset,
                        "`break` outside `range`",
                    ));
                }
                self.index += 1;
                nodes.push(Node::Break { offset });
                Ok(None)
            }
            "continue" => {
                validate_single(tokens, offset, "continue")?;
                if range_depth == 0 {
                    return Err(err_cold(
                        TemplateErrorKind::Syntax,
                        offset,
                        "`continue` outside `range`",
                    ));
                }
                self.index += 1;
                nodes.push(Node::Continue { offset });
                Ok(None)
            }
            "define" => {
                self.parse_define(tokens, offset, depth)?;
                Ok(None)
            }
            "block" => {
                nodes.push(self.parse_block(tokens, offset, depth)?);
                Ok(None)
            }
            "template" => {
                nodes.push(self.parse_template_action(tokens, offset, depth)?);
                self.index += 1;
                Ok(None)
            }
            "if" => {
                let cond = parse_pipeline_slice(tokens, 1, true, 1, offset, depth)?;
                self.index += 1;
                let (then_nodes, else_nodes) = self.parse_control_bodies(range_depth, depth)?;
                nodes.push(Node::If {
                    cond,
                    then: then_nodes,
                    else_: else_nodes,
                    offset,
                });
                Ok(None)
            }
            "with" => {
                let pipe = parse_pipeline_slice(tokens, 1, true, 1, offset, depth)?;
                self.index += 1;
                let (then_nodes, else_nodes) = self.parse_control_bodies(range_depth, depth)?;
                nodes.push(Node::With {
                    pipe,
                    then: then_nodes,
                    else_: else_nodes,
                    offset,
                });
                Ok(None)
            }
            "range" => {
                let pipe = parse_pipeline_slice(tokens, 1, true, 2, offset, depth)?;
                self.index += 1;
                let (body, else_nodes) = self.parse_control_bodies(range_depth + 1, depth)?;
                nodes.push(Node::Range {
                    pipe,
                    body,
                    else_: else_nodes,
                    offset,
                });
                Ok(None)
            }
            _ => {
                let pipe = parse_pipeline_slice(tokens, 0, true, 1, offset, depth)?;
                self.index += 1;
                nodes.push(Node::Action { pipe, offset });
                Ok(None)
            }
        }
    }

    fn parse_control_bodies(
        &mut self,
        range_depth: usize,
        depth: usize,
    ) -> Result<(Vec<Node>, Vec<Node>), TemplateError> {
        let (then_nodes, stop) = self.parse_nodes(range_depth, depth + 1)?;
        match stop {
            Stop::End { .. } => {
                self.index += 1;
                Ok((then_nodes, Vec::new()))
            }
            Stop::Else { tokens, offset } => {
                self.index += 1;
                let else_nodes = self.parse_else_branch(&tokens, offset, range_depth, depth)?;
                Ok((then_nodes, else_nodes))
            }
            Stop::Eof => {
                let offset = self.current_offset();
                Err(err_cold(
                    TemplateErrorKind::Syntax,
                    offset,
                    "missing `{{end}}`",
                ))
            }
        }
    }

    fn parse_else_branch(
        &mut self,
        tokens: &[Token],
        offset: usize,
        range_depth: usize,
        depth: usize,
    ) -> Result<Vec<Node>, TemplateError> {
        match tokens {
            [only] if is_ident(only, "else") => {
                let (body, stop) = self.parse_nodes(range_depth, depth + 1)?;
                match stop {
                    Stop::End { .. } => {
                        self.index += 1;
                        Ok(body)
                    }
                    Stop::Eof => Err(err_cold(
                        TemplateErrorKind::Syntax,
                        offset,
                        "missing `{{end}}`",
                    )),
                    Stop::Else { offset, .. } => Err(err_cold(
                        TemplateErrorKind::Syntax,
                        offset,
                        "unexpected `{{else}}`",
                    )),
                }
            }
            [first, second, ..] if is_ident(first, "else") && is_ident(second, "if") => {
                let cond = parse_pipeline_slice(tokens, 2, true, 1, offset, depth)?;
                let (then_nodes, else_nodes) = self.parse_control_bodies(range_depth, depth)?;
                Ok(vec![Node::If {
                    cond,
                    then: then_nodes,
                    else_: else_nodes,
                    offset,
                }])
            }
            [first, second, ..] if is_ident(first, "else") && is_ident(second, "with") => {
                let pipe = parse_pipeline_slice(tokens, 2, true, 1, offset, depth)?;
                let (then_nodes, else_nodes) = self.parse_control_bodies(range_depth, depth)?;
                Ok(vec![Node::With {
                    pipe,
                    then: then_nodes,
                    else_: else_nodes,
                    offset,
                }])
            }
            _ => Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "unexpected tokens after `else`",
            )),
        }
    }

    fn parse_define(
        &mut self,
        tokens: &[Token],
        offset: usize,
        depth: usize,
    ) -> Result<(), TemplateError> {
        if tokens.len() != 2 {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "`define` expects a single string template name",
            ));
        }
        let name = expect_template_name(tokens, offset)?;
        self.index += 1;
        let (body, stop) = self.parse_nodes(0, depth + 1)?;
        consume_template_end(&stop, offset)?;
        self.index += 1;
        self.templates.insert(name, body);
        Ok(())
    }

    fn parse_block(
        &mut self,
        tokens: &[Token],
        offset: usize,
        depth: usize,
    ) -> Result<Node, TemplateError> {
        let name = expect_template_name(tokens, offset)?;
        let pipe = parse_optional_pipeline(tokens, 2, offset, depth)?;
        self.index += 1;
        let (body, stop) = self.parse_nodes(0, depth + 1)?;
        consume_template_end(&stop, offset)?;
        self.index += 1;
        self.templates.entry(name.clone()).or_insert(body);
        Ok(Node::Template { name, pipe, offset })
    }

    fn parse_template_action(
        &self,
        tokens: &[Token],
        offset: usize,
        depth: usize,
    ) -> Result<Node, TemplateError> {
        let name = expect_template_name(tokens, offset)?;
        let pipe = parse_optional_pipeline(tokens, 2, offset, depth)?;
        Ok(Node::Template { name, pipe, offset })
    }
}

fn consume_template_end(stop: &Stop, offset: usize) -> Result<(), TemplateError> {
    match stop {
        Stop::End { .. } => Ok(()),
        Stop::Eof => Err(err_cold(
            TemplateErrorKind::Syntax,
            offset,
            "missing `{{end}}`",
        )),
        Stop::Else { offset, .. } => Err(err_cold(
            TemplateErrorKind::Syntax,
            *offset,
            "unexpected `{{else}}` in template definition",
        )),
    }
}

fn validate_single(tokens: &[Token], offset: usize, keyword: &str) -> Result<(), TemplateError> {
    if tokens.len() == 1 {
        Ok(())
    } else {
        Err(err_cold(
            TemplateErrorKind::Syntax,
            offset,
            format!("unexpected tokens after `{keyword}`"),
        ))
    }
}

fn expect_template_name(tokens: &[Token], offset: usize) -> Result<String, TemplateError> {
    match tokens.get(1).map(|token| &token.kind) {
        Some(TokKind::Str(name)) if !name.is_empty() => Ok(name.clone()),
        _ => Err(err_cold(
            TemplateErrorKind::Syntax,
            offset,
            "template name must be a non-empty string literal",
        )),
    }
}

fn parse_optional_pipeline(
    tokens: &[Token],
    start: usize,
    offset: usize,
    depth: usize,
) -> Result<Option<Pipeline>, TemplateError> {
    if tokens.get(start).is_none() {
        return Ok(None);
    }
    parse_pipeline_slice(tokens, start, false, 0, offset, depth).map(Some)
}

fn parse_pipeline_slice(
    tokens: &[Token],
    start: usize,
    allow_decl: bool,
    max_decl: usize,
    offset: usize,
    depth: usize,
) -> Result<Pipeline, TemplateError> {
    if tokens.get(start).is_none() {
        return Err(err_cold(
            TemplateErrorKind::Syntax,
            offset,
            "missing pipeline expression",
        ));
    }
    let mut parser = ExprParser {
        tokens,
        pos: start,
        depth,
        action_offset: offset,
    };
    let pipeline = parser.parse_pipeline(allow_decl, max_decl)?;
    if let Some(token) = tokens.get(parser.pos) {
        return Err(err_cold(
            TemplateErrorKind::Syntax,
            token.offset,
            "unexpected token after pipeline",
        ));
    }
    Ok(pipeline)
}

struct ExprParser<'t> {
    tokens: &'t [Token],
    pos: usize,
    depth: usize,
    action_offset: usize,
}

impl<'t> ExprParser<'t> {
    fn parse_pipeline(
        &mut self,
        allow_decl: bool,
        max_decl: usize,
    ) -> Result<Pipeline, TemplateError> {
        let (decl, assign) = self.parse_decl(allow_decl, max_decl)?;
        let mut commands = Vec::new();
        loop {
            commands.push(self.parse_command()?);
            let Some(token) = self.tokens.get(self.pos) else {
                break;
            };
            if matches!(token.kind, TokKind::Pipe) {
                let pipe_offset = token.offset;
                self.pos += 1;
                if self.at_command_end() {
                    return Err(err_cold(
                        TemplateErrorKind::Syntax,
                        pipe_offset,
                        "missing command after `|`",
                    ));
                }
            } else {
                break;
            }
        }
        Ok(Pipeline {
            decl,
            assign,
            commands,
            offset: self.action_offset,
        })
    }

    fn parse_decl(
        &mut self,
        allow_decl: bool,
        max_decl: usize,
    ) -> Result<(Vec<String>, bool), TemplateError> {
        let Some(Token {
            kind: TokKind::Var(first),
            offset: first_offset,
            ..
        }) = self.tokens.get(self.pos)
        else {
            return Ok((Vec::new(), false));
        };
        let first = first.clone();
        let first_offset = *first_offset;
        let next = self.tokens.get(self.pos + 1).map(|token| &token.kind);
        let (names, assign, consumed) = match next {
            Some(TokKind::Declare) => (vec![first], false, 2),
            Some(TokKind::Assign) => (vec![first], true, 2),
            Some(TokKind::Comma) => {
                let Some(Token {
                    kind: TokKind::Var(second),
                    ..
                }) = self.tokens.get(self.pos + 2)
                else {
                    return Err(err_cold(
                        TemplateErrorKind::Syntax,
                        first_offset,
                        "expected variable name after `,`",
                    ));
                };
                let second = second.clone();
                let operator = self.tokens.get(self.pos + 3).map(|token| &token.kind);
                match operator {
                    Some(TokKind::Declare) => (vec![first, second], false, 4),
                    Some(TokKind::Assign) => (vec![first, second], true, 4),
                    _ => {
                        return Err(err_cold(
                            TemplateErrorKind::Syntax,
                            first_offset,
                            "expected `:=` or `=` after variable list",
                        ));
                    }
                }
            }
            _ => return Ok((Vec::new(), false)),
        };
        if !allow_decl {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                first_offset,
                "variable declaration is not allowed here",
            ));
        }
        if names.len() > max_decl {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                first_offset,
                "too many variables in declaration",
            ));
        }
        if names.iter().any(String::is_empty) {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                first_offset,
                "cannot declare or assign to `$`",
            ));
        }
        self.pos += consumed;
        Ok((names, assign))
    }

    fn at_command_end(&self) -> bool {
        matches!(
            self.tokens.get(self.pos).map(|token| &token.kind),
            None | Some(TokKind::Pipe | TokKind::RParen)
        )
    }

    fn parse_command(&mut self) -> Result<Command, TemplateError> {
        let offset = self
            .tokens
            .get(self.pos)
            .map_or(self.action_offset, |token| token.offset);
        let mut args = Vec::new();
        while !self.at_command_end() {
            args.push(self.parse_operand()?);
        }
        if args.is_empty() {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "missing value for command",
            ));
        }
        Ok(Command { args })
    }

    fn parse_operand(&mut self) -> Result<Operand, TemplateError> {
        let Some(token) = self.tokens.get(self.pos) else {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                self.action_offset,
                "unexpected end of action",
            ));
        };
        let offset = token.offset;
        let kind = token.kind.clone();
        self.pos += 1;
        let mut operand = match kind {
            TokKind::Dot => Operand::Dot,
            TokKind::Field(name) => Operand::Field {
                base: Box::new(Operand::Dot),
                name,
            },
            TokKind::Var(name) => Operand::Var(name),
            TokKind::Str(text) => Operand::Literal(Literal::Str(text)),
            TokKind::Int(value) => Operand::Literal(Literal::Int(value)),
            TokKind::Float(value) => Operand::Literal(Literal::Float(value)),
            TokKind::Ident(name) => parse_ident_operand(&name, offset)?,
            TokKind::LParen => {
                self.depth += 1;
                if self.depth > MAX_PARSE_DEPTH {
                    return Err(err_cold(
                        TemplateErrorKind::Syntax,
                        offset,
                        "template expression nesting too deep",
                    ));
                }
                let pipeline = self.parse_pipeline(false, 0)?;
                self.depth -= 1;
                match self.tokens.get(self.pos).map(|current| &current.kind) {
                    Some(TokKind::RParen) => {
                        self.pos += 1;
                        Operand::Paren(Box::new(pipeline))
                    }
                    _ => {
                        return Err(err_cold(
                            TemplateErrorKind::Syntax,
                            offset,
                            "missing closing `)`",
                        ));
                    }
                }
            }
            _ => {
                return Err(err_cold(
                    TemplateErrorKind::Syntax,
                    offset,
                    "unexpected token in operand",
                ));
            }
        };
        while let Some(name) = self.take_attached_field() {
            operand = Operand::Field {
                base: Box::new(operand),
                name,
            };
        }
        Ok(operand)
    }

    fn take_attached_field(&mut self) -> Option<String> {
        let next = match self.tokens.get(self.pos) {
            Some(Token {
                kind: TokKind::Field(name),
                space_before: false,
                ..
            }) => Some(name.clone()),
            _ => None,
        };
        if next.is_some() {
            self.pos += 1;
        }
        next
    }
}

fn parse_ident_operand(name: &str, offset: usize) -> Result<Operand, TemplateError> {
    match name {
        "true" => Ok(Operand::Literal(Literal::Bool(true))),
        "false" => Ok(Operand::Literal(Literal::Bool(false))),
        "nil" => Ok(Operand::Literal(Literal::Nil)),
        _ => match Builtin::from_name(name) {
            Some(builtin) => Ok(Operand::Func(builtin)),
            None => Err(err_cold(
                TemplateErrorKind::UnknownFunction,
                offset,
                format!("function `{name}` not defined"),
            )),
        },
    }
}
