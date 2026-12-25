//! `ListOptions.shardSelector` (KEP-5866, `ShardedListAndWatch`, on by default
//! since Kubernetes v1.38): a CEL *syntax* restricted to
//!
//! ```text
//! shardRange(object.metadata.uid, '0x0000000000000000', '0x8000000000000000')
//! shardRange(...) || shardRange(...)
//! ```
//!
//! Upstream parses the expression (macros off) and walks the AST, never
//! evaluating it (`staging/src/k8s.io/apiserver/pkg/sharding/parser.go`). An
//! object matches when the 64-bit FNV-1a hash of the selected field lies in one
//! of the half-open ranges (`staging/src/k8s.io/apimachinery/pkg/sharding`).

use std::fmt;

use crate::ast::{BinaryOp, Expr, ExprArena, ExprId, SELECT_OPTIONAL, SELECT_TEST_ONLY, UnaryOp};
use crate::error::{CelError, CelErrorKind, err_cold};
use crate::lexer::{TokenKind, tokenize};
use crate::parser::parse_expr;

/// cel-go `parser.expressionSizeCodePointLimit`.
const MAX_SHARD_SELECTOR_BYTES: usize = 100_000;
/// Nesting bound of one `||` operand; a flat chain is not nested.
const MAX_OPERAND_DEPTH: usize = 64;
const MAX_OPERAND_NODES: usize = 4096;

/// `2^64`, the only bound with 17 hex digits.
const HASH_SPACE: u128 = 1 << 64;
const HASH_SPACE_LITERAL: &str = "0x10000000000000000";

/// Metadata field a [`ShardSelector`] hashes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShardField {
    /// `object.metadata.uid`.
    Uid,
    /// `object.metadata.namespace`.
    Namespace,
}

impl ShardField {
    /// CEL path of the field.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Uid => "object.metadata.uid",
            Self::Namespace => "object.metadata.namespace",
        }
    }
}

/// Non-empty hash range, stored with an inclusive end so `2^64` fits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ShardRange {
    first: u64,
    last: u64,
}
const _: () = assert!(core::mem::size_of::<ShardRange>() <= 16);

/// A parsed, never empty `shardSelector`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShardSelector {
    field: ShardField,
    ranges: Box<[ShardRange]>,
}
const _: () = assert!(core::mem::size_of::<ShardSelector>() <= 24);

impl ShardSelector {
    /// Parses `raw` like upstream `sharding.Parse`.
    ///
    /// # Errors
    /// The upstream diagnostic, except that CEL syntax errors carry this
    /// crate's own parser message after `CEL parse error: `.
    pub fn parse(raw: &str) -> Result<Self, CelError> {
        let src = raw.trim();
        if src.is_empty() {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "empty shard selector is not allowed; omit the parameter for unfiltered lists",
            ));
        }
        // Syntax errors anywhere win over an unsupported operand before them.
        let operands = split_operands(src)?
            .into_iter()
            .map(|s| {
                parse_expr(
                    s,
                    MAX_SHARD_SELECTOR_BYTES,
                    MAX_OPERAND_DEPTH,
                    MAX_OPERAND_NODES,
                    false,
                )
                .map_err(|e| parse_err(&e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut found = Vec::with_capacity(operands.len());
        for arena in &operands {
            walk(arena, arena.root, &mut found)?;
        }
        let Some(&(field, _)) = found.first() else {
            return Err(invalid(format_args!("shard selector has no shardRange()")));
        };
        if let Some((other, _)) = found.iter().find(|(f, _)| *f != field) {
            return Err(invalid(format_args!(
                "all shard ranges must use the same field, got {:?} and {:?}",
                field.path(),
                other.path()
            )));
        }
        Ok(Self {
            field,
            ranges: found.into_iter().map(|(_, r)| r).collect(),
        })
    }

    /// The hashed field.
    #[must_use]
    pub const fn field(&self) -> ShardField {
        self.field
    }

    /// Whether an object whose [`Self::field`] is `value` is in this shard.
    #[must_use]
    pub fn matches(&self, value: &str) -> bool {
        let hash = shard_hash(value);
        self.ranges
            .iter()
            .any(|r| (r.first..=r.last).contains(&hash))
    }
}

/// The canonical expression upstream echoes in `metadata.shardInfo.selector`.
impl fmt::Display for ShardSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, r) in self.ranges.iter().enumerate() {
            if i > 0 {
                f.write_str(" || ")?;
            }
            let end = u128::from(r.last) + 1;
            write!(
                f,
                "shardRange({}, '{:#018x}', '{end:#018x}')",
                self.field.path(),
                r.first
            )?;
        }
        Ok(())
    }
}

/// `sharding.HashField`: 64-bit FNV-1a.
#[must_use]
pub fn shard_hash(value: &str) -> u64 {
    value.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cold]
#[inline(never)]
fn invalid(msg: fmt::Arguments<'_>) -> CelError {
    err_cold(CelErrorKind::InvalidArgument, &msg.to_string())
}

#[cold]
#[inline(never)]
fn parse_err(e: &CelError) -> CelError {
    invalid(format_args!("CEL parse error: {e}"))
}

/// Splits `src` at its top-level `||` tokens. cel-go balances long `||` chains,
/// so their length is not limited by the nesting depth; parsing the operands
/// one by one gives the same freedom without a deep tree.
fn split_operands(src: &str) -> Result<Vec<&str>, CelError> {
    let tokens = tokenize(src, MAX_SHARD_SELECTOR_BYTES).map_err(|e| parse_err(&e))?;
    let mut out = Vec::new();
    let (mut start, mut depth) = (0, 0_i64);
    for t in &tokens {
        match t.kind {
            TokenKind::LParen
            | TokenKind::LBracket
            | TokenKind::BracketQuestion
            | TokenKind::LBrace => depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => depth -= 1,
            TokenKind::Or if depth == 0 => {
                out.push(src.get(start..t.offset).unwrap_or_default());
                start = t.offset + 2;
            }
            _ => {}
        }
    }
    out.push(src.get(start..).unwrap_or_default());
    Ok(out)
}

/// `walkExpr`: `shardRange()` calls joined by `||`, left to right.
fn walk(
    arena: &ExprArena,
    id: ExprId,
    out: &mut Vec<(ShardField, ShardRange)>,
) -> Result<(), CelError> {
    match arena.node(id) {
        Some(Expr::Binary {
            op: BinaryOp::Or,
            lhs,
            rhs,
        }) => {
            walk(arena, lhs, out)?;
            walk(arena, rhs, out)
        }
        // Like upstream, a receiver (`x.shardRange(...)`) is not looked at.
        Some(Expr::Call {
            func,
            args_start,
            args_len,
            ..
        }) if arena.str_at(func) == "shardRange" => {
            out.push(shard_range(arena, arena.arg_slice(args_start, args_len))?);
            Ok(())
        }
        node => Err(unsupported_node(arena, node)),
    }
}

#[cold]
#[inline(never)]
fn unsupported_node(arena: &ExprArena, node: Option<Expr>) -> CelError {
    if let Some(func) = node.and_then(|n| function_name(arena, n)) {
        return invalid(format_args!(
            "unsupported function {func:?}; only shardRange() and || are allowed"
        ));
    }
    invalid(format_args!(
        "unexpected expression kind {}; expected shardRange() call or || operator",
        kind_of(arena, node)
    ))
}

/// `parseShardRangeCall`.
fn shard_range(arena: &ExprArena, args: &[ExprId]) -> Result<(ShardField, ShardRange), CelError> {
    let &[path, start, end] = args else {
        return Err(invalid(format_args!(
            "shardRange() requires exactly 3 arguments, got {}",
            args.len()
        )));
    };
    let path = field_path(arena, path)?;
    let field = match path.as_str() {
        "object.metadata.uid" => ShardField::Uid,
        "object.metadata.namespace" => ShardField::Namespace,
        _ => {
            return Err(invalid(format_args!(
                "unsupported field path {path:?}; supported: object.metadata.uid, object.metadata.namespace"
            )));
        }
    };
    let start = hex_bound(arena, start, "hexStart")?;
    let end = hex_bound(arena, end, "hexEnd")?;
    let bounds = (start < end)
        .then(|| Some((u64::try_from(start).ok()?, u64::try_from(end - 1).ok()?)))
        .flatten();
    match bounds {
        Some((first, last)) => Ok((field, ShardRange { first, last })),
        None => Err(invalid(format_args!(
            "shard range start {start:#018x} must be less than end {end:#018x}"
        ))),
    }
}

/// `extractFieldPath`: the dot-joined identifier / selection chain.
fn field_path(arena: &ExprArena, mut id: ExprId) -> Result<String, CelError> {
    let mut fields = Vec::new();
    loop {
        match arena.node(id) {
            Some(Expr::Ident(name)) => {
                fields.push(arena.str_at(name));
                fields.reverse();
                return Ok(fields.join("."));
            }
            Some(Expr::Select {
                operand,
                field,
                flags: 0,
            }) => {
                fields.push(arena.str_at(field));
                id = operand;
            }
            node => {
                return Err(invalid(format_args!(
                    "shardRange() first argument: expected field path (e.g. object.metadata.uid), got expression kind {}",
                    kind_of(arena, node)
                )));
            }
        }
    }
}

/// `extractHexLiteral`: `'0x'` and exactly 16 lowercase hex digits, or `2^64`.
fn hex_bound(arena: &ExprArena, id: ExprId, name: &str) -> Result<u128, CelError> {
    let node = arena.node(id);
    let Some(Expr::StringLit(idx)) = node else {
        return Err(match node.and_then(|n| literal_type(arena, n)) {
            Some(ty) => invalid(format_args!("{name} must be a string literal, got {ty}")),
            None => invalid(format_args!(
                "{name} must be a string literal (e.g. '0xff'), got expression kind {}",
                kind_of(arena, node)
            )),
        });
    };
    let s = arena.str_at(idx);
    let Some(hex) = s.strip_prefix("0x") else {
        return Err(invalid(format_args!(
            "{name} must have '0x' prefix, got {s:?}"
        )));
    };
    if hex.is_empty() {
        return Err(invalid(format_args!(
            "{name}: hex value is required after '0x'"
        )));
    }
    if hex.len() > 17 {
        return Err(invalid(format_args!(
            "{name}: hex value too long ({} chars, max 17): {hex:?}",
            hex.len()
        )));
    }
    let mut value = 0_u128;
    for c in hex.chars() {
        let digit = c.to_digit(16).filter(|_| !c.is_ascii_uppercase());
        let Some(digit) = digit else {
            return Err(invalid(format_args!(
                "{name}: invalid hex character {:?} in {s:?}",
                c.encode_utf8(&mut [0; 4])
            )));
        };
        value = (value << 4) | u128::from(digit);
    }
    match hex.len() {
        16 => Ok(value),
        17 if value == HASH_SPACE => Ok(value),
        17 => Err(invalid(format_args!(
            "{name}: 17-digit hex value must be '{HASH_SPACE_LITERAL}' (2^64), got {s:?}"
        ))),
        _ => Err(invalid(format_args!(
            "{name} must be a 0x-prefixed 16-digit hex value, got {s:?} (did you mean \"{value:#018x}\"?)"
        ))),
    }
}

/// Go type of a non-string literal's value (`%T`); cel-go folds `-1`.
fn literal_type(arena: &ExprArena, node: Expr) -> Option<&'static str> {
    match node {
        Expr::Null => Some("structpb.NullValue"),
        Expr::Bool(_) => Some("bool"),
        Expr::Int(_) => Some("int64"),
        Expr::Uint(_) => Some("uint64"),
        Expr::Double(_) => Some("float64"),
        Expr::BytesLit(_) => Some("[]uint8"),
        Expr::Unary {
            op: UnaryOp::Neg,
            operand,
        } => match arena.node(operand) {
            Some(Expr::Int(_)) => Some("int64"),
            Some(Expr::Double(_)) => Some("float64"),
            _ => None,
        },
        _ => None,
    }
}

/// cel-go's function name of a call node (operators included).
fn function_name(arena: &ExprArena, node: Expr) -> Option<&str> {
    Some(match node {
        Expr::Call { func, .. } => arena.str_at(func),
        Expr::Unary { .. } if literal_type(arena, node).is_some() => return None,
        Expr::Unary { op, .. } => match op {
            UnaryOp::Not => "!_",
            UnaryOp::Neg => "-_",
        },
        Expr::Binary { op, .. } => match op {
            BinaryOp::Or => "_||_",
            BinaryOp::And => "_&&_",
            BinaryOp::Eq => "_==_",
            BinaryOp::Ne => "_!=_",
            BinaryOp::Lt => "_<_",
            BinaryOp::Le => "_<=_",
            BinaryOp::Gt => "_>_",
            BinaryOp::Ge => "_>=_",
            BinaryOp::In => "@in",
            BinaryOp::Add => "_+_",
            BinaryOp::Sub => "_-_",
            BinaryOp::Mul => "_*_",
            BinaryOp::Div => "_/_",
            BinaryOp::Rem => "_%_",
        },
        Expr::Ternary { .. } => "_?_:_",
        Expr::Index { .. } => "_[_]",
        Expr::Select { flags, .. } if flags & SELECT_TEST_ONLY != 0 => "has",
        Expr::Select { flags, .. } if flags & SELECT_OPTIONAL != 0 => "_?._",
        _ => return None,
    })
}

/// cel-go's numeric `ast.ExprKind`, as `%v` prints it.
fn kind_of(arena: &ExprArena, node: Option<Expr>) -> u8 {
    const CALL: u8 = 1;
    let Some(node) = node else {
        return 0;
    };
    if function_name(arena, node).is_some() {
        return CALL;
    }
    match node {
        // Macros are off upstream, so an expanded one is a plain call there.
        Expr::Comprehension { .. } | Expr::Comprehension2(_) | Expr::Bind { .. } => CALL,
        Expr::Ident(_) => 3,
        Expr::List { .. } => 4,
        Expr::Map { .. } => 6,
        Expr::Select { .. } => 7,
        _ => 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID_LOW: &str =
        "shardRange(object.metadata.uid, '0x0000000000000000', '0x8000000000000000')";
    const UID_HIGH: &str =
        "shardRange(object.metadata.uid, '0x8000000000000000', '0x10000000000000000')";

    fn err(input: &str) -> String {
        ShardSelector::parse(input)
            .unwrap_err()
            .message()
            .to_owned()
    }

    fn parsed(input: &str) -> (ShardField, Vec<(u64, u64)>) {
        let s = ShardSelector::parse(input).unwrap();
        let ranges = s.ranges.iter().map(|r| (r.first, r.last)).collect();
        (s.field(), ranges)
    }

    /// Accepted cases of upstream `TestParse` (`pkg/sharding/parser_test.go`).
    #[test]
    fn parse_accepts_upstream_cases() {
        assert_eq!(parsed(UID_LOW), (ShardField::Uid, vec![(0, (1 << 63) - 1)]));
        assert_eq!(
            parsed("shardRange(object.metadata.uid, '0x0000000000000000', '0x10000000000000000')"),
            (ShardField::Uid, vec![(0, u64::MAX)])
        );
        assert_eq!(
            parsed(
                "shardRange(object.metadata.namespace, '0x00000000000000aa', '0x00000000000000ff')"
            ),
            (ShardField::Namespace, vec![(0xaa, 0xfe)])
        );
        assert_eq!(
            parsed(&format!("{UID_LOW} || {UID_HIGH}")),
            (
                ShardField::Uid,
                vec![(0, (1 << 63) - 1), (1 << 63, u64::MAX)]
            )
        );
        assert_eq!(
            parsed(
                "shardRange(object.metadata.uid, '0x0000000000000000', '0x0000000000000005') || shardRange(object.metadata.uid, '0x0000000000000005', '0x000000000000000a') || shardRange(object.metadata.uid, '0x000000000000000a', '0x000000000000000f')"
            ),
            (ShardField::Uid, vec![(0, 4), (5, 9), (10, 14)])
        );
        for spaced in [
            "shardRange(object.metadata.uid,'0x0000000000000000','0x8000000000000000')",
            "  shardRange( object.metadata.uid ,  '0x0000000000000000' ,  '0x8000000000000000' )  ",
            "(shardRange(object.metadata.uid, \"0x0000000000000000\", '0x8000000000000000'))",
        ] {
            assert_eq!(parsed(spaced), parsed(UID_LOW), "{spaced}");
        }
    }

    /// Rejected cases of upstream `TestParse`, with the texts of `parser.go`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn parse_rejects_upstream_cases() {
        let uid = |args: &str| format!("shardRange(object.metadata.uid, {args})");
        let half = "'0x8000000000000000'";
        for (input, want) in [
            (
                "  ".to_owned(),
                "empty shard selector is not allowed; omit the parameter for unfiltered lists",
            ),
            (
                uid(&format!("'0000000000000000', {half}")),
                "hexStart must have '0x' prefix, got \"0000000000000000\"",
            ),
            (
                uid("'0x0000000000000000', '8000000000000000'"),
                "hexEnd must have '0x' prefix, got \"8000000000000000\"",
            ),
            (
                uid(&format!("'0x', {half}")),
                "hexStart: hex value is required after '0x'",
            ),
            (
                "shardRange(object.metadata.name, '0x00', '0x80')".to_owned(),
                "unsupported field path \"object.metadata.name\"; supported: object.metadata.uid, object.metadata.namespace",
            ),
            (
                "shardRange(object.metadata.labels, '0x00', '0x80')".to_owned(),
                "unsupported field path \"object.metadata.labels\"; supported: object.metadata.uid, object.metadata.namespace",
            ),
            (
                "invalidFunc(object.metadata.uid, '0x00', '0x80')".to_owned(),
                "unsupported function \"invalidFunc\"; only shardRange() and || are allowed",
            ),
            (
                uid("'0x000000000000000000', '0x80'"),
                "hexStart: hex value too long (18 chars, max 17): \"000000000000000000\"",
            ),
            (
                uid("'0x0g', '0x80'"),
                "hexStart: invalid hex character \"g\" in \"0x0g\"",
            ),
            (
                uid("'0x000000000000000A', '0x80'"),
                "hexStart: invalid hex character \"A\" in \"0x000000000000000A\"",
            ),
            (
                format!("{UID_LOW} && {UID_HIGH}"),
                "unsupported function \"_&&_\"; only shardRange() and || are allowed",
            ),
            (uid("0, 8"), "hexStart must be a string literal, got int64"),
            (
                "object.metadata.uid > '0x0'".to_owned(),
                "unsupported function \"_>_\"; only shardRange() and || are allowed",
            ),
            (
                uid("'0x0'"),
                "shardRange() requires exactly 3 arguments, got 2",
            ),
            (
                uid("hex(0), '0x8'"),
                "hexStart must be a string literal (e.g. '0xff'), got expression kind 1",
            ),
            (
                format!(
                    "{UID_LOW} || shardRange(object.metadata.namespace, {half}, '0x10000000000000000')"
                ),
                "all shard ranges must use the same field, got \"object.metadata.uid\" and \"object.metadata.namespace\"",
            ),
            (
                uid(&format!("'0x0', {half}")),
                "hexStart must be a 0x-prefixed 16-digit hex value, got \"0x0\" (did you mean \"0x0000000000000000\"?)",
            ),
            (
                uid("'0x0000000000000000', '0xff'"),
                "hexEnd must be a 0x-prefixed 16-digit hex value, got \"0xff\" (did you mean \"0x00000000000000ff\"?)",
            ),
            (
                uid("'0x0000000000000000', '0x10000000000000001'"),
                "hexEnd: 17-digit hex value must be '0x10000000000000000' (2^64), got \"0x10000000000000001\"",
            ),
            (
                uid(&format!("{half}, {half}")),
                "shard range start 0x8000000000000000 must be less than end 0x8000000000000000",
            ),
            (
                uid("'0xffffffffffffffff', '0x0000000000000000'"),
                "shard range start 0xffffffffffffffff must be less than end 0x0000000000000000",
            ),
            (
                uid("'0x10000000000000000', '0x10000000000000000'"),
                "shard range start 0x10000000000000000 must be less than end 0x10000000000000000",
            ),
            (
                "object.metadata.uid".to_owned(),
                "unexpected expression kind 7; expected shardRange() call or || operator",
            ),
            (
                format!("shardRange('uid', {half}, {half})"),
                "shardRange() first argument: expected field path (e.g. object.metadata.uid), got expression kind 5",
            ),
        ] {
            assert_eq!(err(&input), want, "{input}");
        }
        // A syntax error wins over an unsupported operand before it.
        for input in ["foo() || ", "|| ", "shardRange(", "foo() || (", "a) || b"] {
            assert!(err(input).starts_with("CEL parse error: "), "{input}");
        }
    }

    /// Upstream `TestParseRoundTrip`.
    #[test]
    fn display_round_trips() {
        for input in [
            UID_LOW.to_owned(),
            UID_HIGH.to_owned(),
            "shardRange(object.metadata.uid, '0x0000000000000000', '0x10000000000000000')".into(),
            "shardRange(object.metadata.namespace, '0x00000000000000aa', '0x00000000000000ff')"
                .into(),
            format!("{UID_LOW} || {UID_HIGH}"),
        ] {
            assert_eq!(ShardSelector::parse(&input).unwrap().to_string(), input);
        }
    }

    /// `hash/fnv` `New64a` reference values.
    #[test]
    fn hash_is_fnv1a_64() {
        assert_eq!(shard_hash(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(shard_hash("a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(shard_hash("foobar"), 0x8594_4171_f739_67e8);
    }

    /// Upstream `TestNewShardRangeSelector`: every shard count partitions the
    /// hash space, each value matching exactly one shard.
    #[test]
    fn shards_partition_every_value() {
        for total in [1_u128, 2, 3, 4, 5, 7, 8, 10, 16] {
            let shards: Vec<_> = (0..total)
                .map(|i| {
                    let (start, end) = (HASH_SPACE * i / total, HASH_SPACE * (i + 1) / total);
                    ShardSelector::parse(&format!(
                        "shardRange(object.metadata.uid, '{start:#018x}', '{end:#018x}')"
                    ))
                    .unwrap()
                })
                .collect();
            for i in 0..64 {
                let uid = format!("uid-{i:04}");
                assert_eq!(
                    shards.iter().filter(|s| s.matches(&uid)).count(),
                    1,
                    "{total} shards, {uid}"
                );
            }
        }
        let hash = shard_hash("test-uid-123");
        let exact = |first, end| {
            ShardSelector::parse(&format!(
                "shardRange(object.metadata.uid, '{first:#018x}', '{end:#018x}')"
            ))
            .unwrap()
            .matches("test-uid-123")
        };
        assert!(exact(hash, hash + 1));
        assert!(!exact(hash - 1, hash), "the end is exclusive");
        assert!(!exact(hash + 1, hash + 2), "the start is inclusive");
    }

    /// The nesting limit does not bound the number of ranges.
    #[test]
    fn long_chains_parse() {
        let n = 1000_u64;
        let expr: Vec<_> = (0..n)
            .map(|i| {
                format!(
                    "shardRange(object.metadata.uid, '{i:#018x}', '{:#018x}')",
                    i + 1
                )
            })
            .collect();
        let s = ShardSelector::parse(&expr.join(" || ")).unwrap();
        assert_eq!(s.ranges.len(), 1000);
        let nested = format!("{}{UID_LOW}{}", "(".repeat(5000), ")".repeat(5000));
        assert!(err(&nested).starts_with("CEL parse error: "));
    }
}
