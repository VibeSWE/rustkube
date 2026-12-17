//! Name handling: the per-group `NAMES` blob (checked `u16` offsets) and Rust
//! identifier hygiene.

use super::ApigenError;

/// `(offset, len)` into a group's `NAMES` blob.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameRef {
    /// Byte offset.
    pub off: u16,
    /// Byte length (`0` = none).
    pub len: u16,
}

impl NameRef {
    /// The empty name.
    pub const NONE: Self = Self { off: 0, len: 0 };
}

/// Deduplicating byte blob of every string a group's tables reference.
///
/// A string already present anywhere in the blob (also as a substring of a
/// longer one) is reused, like the spike's oracle. Offsets and lengths are
/// `u16`; anything that does not fit aborts generation instead of truncating.
#[derive(Clone, Debug, Default)]
pub struct NameBlob {
    buf: String,
}

impl NameBlob {
    /// Interns `s`, returning its location.
    pub fn add(&mut self, group: &str, s: &str) -> Result<NameRef, ApigenError> {
        if s.is_empty() {
            return Ok(NameRef::NONE);
        }
        let off = match self.buf.find(s) {
            Some(off) => off,
            None => {
                let off = self.buf.len();
                self.buf.push_str(s);
                off
            }
        };
        let end = off + s.len();
        if end > usize::from(u16::MAX) {
            return Err(ApigenError::OffsetOverflow {
                group: group.to_owned(),
                table: "NAMES",
                value: end,
                max: usize::from(u16::MAX),
            });
        }
        // `end` fits in u16, so do `off` and `len`.
        Ok(NameRef {
            off: u16::try_from(off).unwrap_or(u16::MAX),
            len: u16::try_from(s.len()).unwrap_or(u16::MAX),
        })
    }

    /// The blob.
    pub fn as_str(&self) -> &str {
        &self.buf
    }

    /// Resolves `r` (empty string when out of range).
    pub fn get(&self, r: NameRef) -> &str {
        let (a, b) = (usize::from(r.off), usize::from(r.off) + usize::from(r.len));
        self.buf.get(a..b).unwrap_or("")
    }
}

/// Converts lowerCamel / UpperCamel to snake_case, keeping acronyms together
/// (`podIPs` -> `pod_ips`, `hostIPC` -> `host_ipc`), exactly like the spike.
pub fn snake(s: &str) -> String {
    let r: Vec<char> = s.chars().collect();
    let is_up = |c: char| c.is_ascii_uppercase();
    let is_lo = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let mut out = String::with_capacity(s.len() + 4);
    for (i, &c) in r.iter().enumerate() {
        if is_up(c) && i > 0 {
            let prev = r[i - 1];
            if is_lo(prev) {
                out.push('_');
            } else if is_up(prev) && r.get(i + 1).is_some_and(|&n| is_lo(n)) {
                let plural = r.get(i + 1) == Some(&'s') && r.get(i + 2).is_none_or(|&n| is_up(n));
                if !plural {
                    out.push('_');
                }
            }
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

const RUST_KEYWORDS: &[&str] = &[
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "crate",
    "do", "dyn", "else", "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl",
    "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref",
    "return", "self", "static", "struct", "super", "trait", "true", "try", "type", "typeof",
    "union", "unsafe", "unsized", "use", "virtual", "where", "while", "yield",
];

/// True for Rust keywords (strict, reserved and edition-2024 `gen`).
pub fn is_rust_keyword(s: &str) -> bool {
    RUST_KEYWORDS.contains(&s)
}

/// Rust field identifier for a JSON (or inline Go) name: snake_case, then a
/// trailing `_` for keywords. Returns the offending name when the result is
/// not a plain ASCII identifier (`_` alone is the wildcard pattern, not an
/// identifier).
pub fn rust_field_ident(name: &str) -> Result<String, String> {
    let s = snake(name);
    let valid = !s.is_empty()
        && s != "_"
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !s.starts_with(|c: char| c.is_ascii_digit());
    if !valid {
        return Err(name.to_owned());
    }
    if RUST_KEYWORDS.contains(&s.as_str()) {
        return Ok(format!("{s}_"));
    }
    Ok(s)
}

/// Type names that would shadow something the generated code names
/// unqualified (std prelude, the descriptor contract, `BTreeMap`).
const RESERVED_TYPE_NAMES: &[&str] = &[
    "BTreeMap",
    "Box",
    "Clone",
    "Debug",
    "Default",
    "DefaultEntry",
    "DefaultOp",
    "DefaultSource",
    "FieldDesc",
    "FieldVisitor",
    "FieldVisitorMut",
    "Kind",
    "KindEntry",
    "ListType",
    "MapType",
    "Message",
    "MessageDesc",
    "MsgId",
    "NameRef",
    "None",
    "Option",
    "PartialEq",
    "Result",
    "Schema",
    "Self",
    "Shape",
    "SmpMeta",
    "Some",
    "String",
    "Value",
    "ValueVisitor",
    "ValueVisitorMut",
    "Vec",
    "WellKnown",
];

/// True if a generated type may not use `name`.
pub fn is_reserved_type_name(name: &str) -> bool {
    RESERVED_TYPE_NAMES.contains(&name)
        || !name.starts_with(|c: char| c.is_ascii_uppercase())
        || !name.chars().all(|c| c.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snake_matches_spike() {
        for (i, o) in [
            ("podIPs", "pod_ips"),
            ("hostIPC", "host_ipc"),
            ("apiVersion", "api_version"),
            ("TypeMeta", "type_meta"),
            ("targetWWNs", "target_wwns"),
            ("fsGroup", "fs_group"),
            ("readOnlyRootFilesystem", "read_only_root_filesystem"),
            ("ip", "ip"),
            ("IPBlock", "ip_block"),
            ("CIDRs", "cidrs"),
        ] {
            assert_eq!(snake(i), o, "{i}");
        }
    }

    #[test]
    fn keywords_and_invalid_idents() {
        assert_eq!(rust_field_ident("type").as_deref(), Ok("type_"));
        assert_eq!(rust_field_ident("continue").as_deref(), Ok("continue_"));
        assert_eq!(rust_field_ident("ref").as_deref(), Ok("ref_"));
        assert!(rust_field_ident("x-kubernetes-foo").is_err());
        assert!(rust_field_ident("$ref").is_err());
        assert!(rust_field_ident("").is_err());
        assert!(rust_field_ident("_").is_err());
        assert_eq!(rust_field_ident("_x").as_deref(), Ok("_x"));
        assert!(is_rust_keyword("type") && is_rust_keyword("gen") && !is_rust_keyword("pod"));
        assert!(is_reserved_type_name("Option"));
        assert!(is_reserved_type_name("Kind"));
        assert!(!is_reserved_type_name("Pod"));
    }

    #[test]
    fn blob_dedups_and_bounds() {
        let mut b = NameBlob::default();
        let a = b.add("g", "metadata").ok();
        let c = b.add("g", "data").ok();
        assert_eq!(a, Some(NameRef { off: 0, len: 8 }));
        assert_eq!(c, Some(NameRef { off: 4, len: 4 }));
        assert_eq!(b.add("g", "").ok(), Some(NameRef::NONE));
        let big = "x".repeat(40_000);
        assert!(b.add("g", &big).is_ok());
        let other = "y".repeat(30_000);
        assert!(matches!(
            b.add("g", &other),
            Err(ApigenError::OffsetOverflow { table: "NAMES", .. })
        ));
    }
}
