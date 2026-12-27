//! YAML 1.1/Kubernetes-compatible scalar typing helpers (allocation-free).

/// Resolved scalar value produced from a plain YAML scalar.
#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) enum ScalarValue {
    /// YAML null (`null`, `Null`, `NULL`, `~`, or empty).
    Null,
    /// YAML boolean.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// IEEE-754 double-precision float.
    Float(f64),
    /// UTF-8 string.
    Str,
}

impl ScalarValue {
    /// Returns `true` when the resolved value is a string.
    pub(crate) fn is_str(self) -> bool {
        matches!(self, Self::Str)
    }
}

/// Explicit YAML tag kinds supported by the Kubernetes YAML subset.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum TagKind {
    /// `!!str`
    Str,
    /// `!!int`
    Int,
    /// `!!float`
    Float,
    /// `!!bool`
    Bool,
    /// `!!null`
    Null,
    /// `!!map`
    Map,
    /// `!!seq`
    Seq,
}

/// Parses a raw YAML tag token (for example `!!str` or `!<tag:yaml.org,2002:int>`).
pub(crate) fn parse_tag_token(token: &str) -> Option<TagKind> {
    let rest = if let Some(inner) = token.strip_prefix("!<").and_then(|s| s.strip_suffix('>')) {
        inner
    } else if let Some(shorthand) = token.strip_prefix("!!") {
        shorthand
    } else {
        token.strip_prefix('!')?
    };
    let suffix = rest.strip_prefix("tag:yaml.org,2002:").unwrap_or(rest);
    match suffix {
        "str" => Some(TagKind::Str),
        "int" => Some(TagKind::Int),
        "float" => Some(TagKind::Float),
        "bool" => Some(TagKind::Bool),
        "null" => Some(TagKind::Null),
        "map" => Some(TagKind::Map),
        "seq" => Some(TagKind::Seq),
        _ => None,
    }
}

/// Parses a YAML 1.1 boolean token.
pub(crate) fn parse_bool_token(s: &str) -> Option<bool> {
    match s {
        "true" | "True" | "TRUE" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" | "y" | "Y" => {
            Some(true)
        }
        "false" | "False" | "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" | "n" | "N" => {
            Some(false)
        }
        _ => None,
    }
}

/// Resolves a plain scalar according to YAML 1.1 / `sigs.k8s.io/yaml` rules.
pub(crate) fn classify_plain_scalar(s: &str) -> ScalarValue {
    if s.is_empty() || matches!(s, "~" | "null" | "Null" | "NULL") {
        return ScalarValue::Null;
    }
    if let Some(value) = parse_bool_token(s) {
        return ScalarValue::Bool(value);
    }
    match parse_yaml_int(s) {
        IntParse::Value(value) => return ScalarValue::Int(value),
        IntParse::Overflow(sign, magnitude) => {
            let float = (magnitude as f64) * sign;
            if float.is_finite() {
                return ScalarValue::Float(float);
            }
        }
        IntParse::NotInt => {}
    }
    if let Some(value) = parse_yaml_float(s) {
        return ScalarValue::Float(value);
    }
    ScalarValue::Str
}

/// Result of parsing a YAML integer literal.
#[derive(Copy, Clone, Debug)]
pub(crate) enum IntParse {
    /// Not a YAML integer token.
    NotInt,
    /// Fits in `i64`.
    Value(i64),
    /// Valid integer digits that overflow `i64`; carries sign as `-1.0`/`1.0` and magnitude.
    Overflow(f64, u128),
}

fn digit_value(byte: u8) -> Option<u32> {
    match byte {
        b'0'..=b'9' => Some(u32::from(byte - b'0')),
        b'a'..=b'f' => Some(u32::from(byte - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(byte - b'A' + 10)),
        _ => None,
    }
}

fn parse_radix_digits(rest: &str, radix: u32) -> Option<u128> {
    let bytes = rest.as_bytes();
    let mut value = 0u128;
    let mut any = false;
    for &byte in bytes {
        if byte == b'_' {
            continue;
        }
        let digit = digit_value(byte)?;
        if digit >= radix {
            return None;
        }
        value = value
            .checked_mul(u128::from(radix))?
            .checked_add(u128::from(digit))?;
        any = true;
    }
    if any { Some(value) } else { None }
}

/// Parses a YAML integer literal (decimal, hex, octal, binary, or legacy octal).
pub(crate) fn parse_yaml_int(s: &str) -> IntParse {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return IntParse::NotInt;
    };
    let (sign, signed_slice) = match first {
        b'+' => (1.0, s.get(1..).unwrap_or("")),
        b'-' => (-1.0, s.get(1..).unwrap_or("")),
        _ => (1.0, s),
    };
    if signed_slice.is_empty() {
        return IntParse::NotInt;
    }
    let lower = signed_slice.as_bytes();
    let (radix, digits) = if lower.starts_with(b"0x") || lower.starts_with(b"0X") {
        (16u32, signed_slice.get(2..).unwrap_or(""))
    } else if lower.starts_with(b"0o") || lower.starts_with(b"0O") {
        (8u32, signed_slice.get(2..).unwrap_or(""))
    } else if lower.starts_with(b"0b") || lower.starts_with(b"0B") {
        (2u32, signed_slice.get(2..).unwrap_or(""))
    } else {
        let mut digits_count = 0usize;
        let mut all_octal = true;
        for &byte in lower {
            if byte == b'_' {
                continue;
            }
            if !byte.is_ascii_digit() {
                return IntParse::NotInt;
            }
            digits_count += 1;
            if byte > b'7' {
                all_octal = false;
            }
        }
        if digits_count == 0 {
            return IntParse::NotInt;
        }
        // Legacy YAML 1.1 octal: a leading zero followed by at least one more digit.
        let legacy_octal = lower.first() == Some(&b'0') && digits_count > 1;
        if legacy_octal {
            if !all_octal {
                return IntParse::NotInt;
            }
            (8u32, signed_slice)
        } else {
            (10u32, signed_slice)
        }
    };
    let Some(value) = parse_radix_digits(digits, radix) else {
        return IntParse::NotInt;
    };
    if sign > 0.0 {
        if let Ok(parsed) = i64::try_from(value) {
            return IntParse::Value(parsed);
        }
    } else {
        let limit = (i64::MAX as u128).saturating_add(1);
        if value == limit {
            return IntParse::Value(i64::MIN);
        }
        if value < limit {
            let Ok(parsed) = i64::try_from(value) else {
                return IntParse::NotInt;
            };
            return IntParse::Value(-parsed);
        }
    }
    IntParse::Overflow(sign, value)
}

/// Parses a YAML float literal, including `.inf` and `.nan` variants.
pub(crate) fn parse_yaml_float(s: &str) -> Option<f64> {
    match s {
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Some(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return Some(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Some(f64::NAN),
        _ => {}
    }
    let bytes = s.as_bytes();
    let mut index = 0usize;
    if matches!(bytes.first(), Some(b'+' | b'-')) {
        index += 1;
    }
    let mut int_digits = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if byte.is_ascii_digit() {
            int_digits += 1;
            index += 1;
        } else if byte == b'_' {
            index += 1;
        } else {
            break;
        }
    }
    let mut has_dot = false;
    let mut frac_digits = 0usize;
    if bytes.get(index) == Some(&b'.') {
        has_dot = true;
        index += 1;
        while let Some(&byte) = bytes.get(index) {
            if byte.is_ascii_digit() {
                frac_digits += 1;
                index += 1;
            } else if byte == b'_' {
                index += 1;
            } else {
                break;
            }
        }
    }
    if int_digits == 0 && frac_digits == 0 {
        return None;
    }
    let mut has_exp = false;
    if let Some(&marker) = bytes.get(index) {
        if marker == b'e' || marker == b'E' {
            has_exp = true;
            index += 1;
            if matches!(bytes.get(index), Some(b'+' | b'-')) {
                index += 1;
            }
            let mut exp_digits = 0usize;
            while let Some(&byte) = bytes.get(index) {
                if byte == b'_' {
                    index += 1;
                } else if byte.is_ascii_digit() {
                    exp_digits += 1;
                    index += 1;
                } else {
                    break;
                }
            }
            if exp_digits == 0 {
                return None;
            }
        }
    }
    if index != bytes.len() || (!has_dot && !has_exp) {
        return None;
    }
    if !bytes.contains(&b'_') {
        return s.parse::<f64>().ok();
    }
    let mut normalized = [0u8; 128];
    let mut len = 0usize;
    for &byte in bytes {
        if byte == b'_' {
            continue;
        }
        if len >= normalized.len() {
            return None;
        }
        if let Some(slot) = normalized.get_mut(len) {
            *slot = byte;
        }
        len += 1;
    }
    let slice = normalized.get(..len)?;
    core::str::from_utf8(slice).ok()?.parse::<f64>().ok()
}

/// Returns `true` when a string token consists only of optional sign plus decimal digits.
pub(crate) fn is_digits_only_with_sign(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut index = 0usize;
    if matches!(bytes.first(), Some(b'+' | b'-')) {
        index = 1;
    }
    let rest = bytes.get(index..).unwrap_or(&[]);
    !rest.is_empty() && rest.iter().all(u8::is_ascii_digit)
}

/// Returns `true` when a decoded tag value can be coerced to `bool`.
pub(crate) fn parse_tag_bool(s: &str) -> Option<bool> {
    parse_bool_token(s.trim())
}

/// Returns `true` when a decoded tag value can be coerced to `i64`.
pub(crate) fn parse_tag_int(s: &str) -> Option<i64> {
    match parse_yaml_int(s.trim()) {
        IntParse::Value(value) => Some(value),
        _ => None,
    }
}

/// Returns `true` when a decoded tag value can be coerced to `f64`.
pub(crate) fn parse_tag_float(s: &str) -> Option<f64> {
    let trimmed = s.trim();
    if let IntParse::Value(value) = parse_yaml_int(trimmed) {
        return Some(value as f64);
    }
    parse_yaml_float(trimmed)
}

/// Returns `true` if `s` matches a YAML 1.1 base-60 sexagesimal number (e.g. `1:20`, `12:34:56.5`).
fn is_yaml_sexagesimal(s: &str) -> bool {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    if !body.contains(':') {
        return false;
    }
    let (int_part, frac_part) = match body.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (body, None),
    };
    if let Some(frac) = frac_part
        && (frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit() || b == b'_'))
    {
        return false;
    }
    let mut parts = int_part.split(':');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return false;
    }
    let mut saw_colon = false;
    for part in parts {
        saw_colon = true;
        let bytes = part.as_bytes();
        let valid_pair = match bytes {
            [d] => d.is_ascii_digit(),
            [tens, ones] => (b'0'..=b'5').contains(tens) && ones.is_ascii_digit(),
            _ => false,
        };
        if !valid_pair {
            return false;
        }
    }
    saw_colon
}

/// Returns `true` if upstream's YAML library reads `s` as a timestamp: `2026-1-2`,
/// `2026-1-2 3:4:5[.6]` or `2026-1-2T3:4:5[.6](Z|+07:00)`.
fn is_yaml_timestamp(s: &str) -> bool {
    /// Takes one or two digits that are at most `max`.
    fn number(text: &str, max: u32) -> Option<(u32, &str)> {
        let digits = text.bytes().take(2).take_while(u8::is_ascii_digit).count();
        let (number, rest) = text.split_at_checked(digits)?;
        let number = number.parse().ok().filter(|&number| number <= max)?;
        Some((number, rest))
    }
    fn parse(s: &str) -> Option<bool> {
        let (year, rest) = s.split_at_checked(4)?;
        if !year.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let year: u32 = year.parse().ok()?;
        let (month, rest) = number(rest.strip_prefix('-')?, 12)?;
        let (day, rest) = number(rest.strip_prefix('-')?, 31)?;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let last_day = match month {
            2 => 28 + u32::from(leap),
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        if month == 0 || day == 0 || day > last_day {
            return None;
        }
        if rest.is_empty() {
            return Some(true);
        }
        let zoned = rest.starts_with(['T', 't']);
        let (_, rest) = number(rest.strip_prefix(['T', 't', ' '])?, 23)?;
        let (_, rest) = number(rest.strip_prefix(':')?, 59)?;
        let (_, mut rest) = number(rest.strip_prefix(':')?, 59)?;
        if let Some(fraction) = rest.strip_prefix(['.', ',']) {
            rest = fraction.trim_start_matches(|ch: char| ch.is_ascii_digit());
            if rest.len() == fraction.len() {
                return None;
            }
        }
        if !zoned {
            return Some(rest.is_empty());
        }
        if rest == "Z" {
            return Some(true);
        }
        let zone = rest.strip_prefix(['+', '-'])?.as_bytes();
        Some(matches!(zone, [a, b, b':', c, d]
            if [a, b, c, d].iter().all(|digit| digit.is_ascii_digit())))
    }
    parse(s).unwrap_or(false)
}

/// Returns `true` if `value` is a string that would classify as a non-string plain scalar
/// under YAML 1.1 / `sigs.k8s.io/yaml` rules.
pub(crate) fn string_needs_quotes(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if !classify_plain_scalar(s).is_str() || is_digits_only_with_sign(s) {
        return true;
    }
    is_yaml_sexagesimal(s) || is_yaml_timestamp(s)
}
