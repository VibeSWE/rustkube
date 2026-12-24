//! Complete Kubernetes CEL standard library & extension functions:
//! * Core CEL functions & type conversions (`size`, `int`, `uint`, `double`, `string`, `bytes`, `bool`, `duration`, `timestamp`, `type`)
//! * String extensions (`startsWith`, `endsWith`, `contains`, `matches`, `lowerAscii`, `upperAscii`, `trim`, `split`, `join`, `replace`, `indexOf`, `lastIndexOf`, `substring`, `charAt`, `format`, `find`, `findAll`)
//! * Regex extensions (`regex.extract`, `regex.extractAll`, `regex.replace`) backed by linear-time [`NfaRegex`]
//! * Optional extensions (`optional.of`, `optional.ofNonZeroValue`, `optional.none`, `hasValue`, `value`, `or`, `orValue`)
//! * Kubernetes Quantity library (`quantity`, `isQuantity`, `isGreaterThan`, `isLessThan`, `compareTo`, `add`, `sub`, `asInteger`, `asApproximateFloat`, `isInteger`, `sign`) backed by [`rk_api_meta::Quantity`]
//! * Kubernetes URL library (`url`, `isURL`, `getScheme`, `getHost`, `getHostname`, `getPort`, `getEscapedPath`, `getQuery`)
//! * Kubernetes IP & CIDR library (`ip`, `isIP`, `ip.isCanonical`, `cidr`, `isCIDR`, `containsIP`, `containsCIDR`, `prefixLength`, `family`, `isCanonical`, `masked`, `ip`)
//! * Kubernetes Lists & Sets library (`lists.range`, `sets.contains`, `sets.equivalent`, `sets.intersects`, `isSorted`, `min`, `max`, `sum`, `distinct`, `flatten`, `reverse`, `slice`, `includes`)
//! * Kubernetes Format library (`format.dns1123Label`, `format.dns1123Subdomain`, `format.dns1035Label`, `format.qualifiedName`, `format.uuid`, `format.uri`, `format.date`, `format.datetime`, `format.named`, `.validate`)

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::hash::{BuildHasherDefault, Hasher};
use std::net::IpAddr;

use rk_api_meta::validation::{
    is_dns1035_label, is_dns1123_label, is_dns1123_subdomain, is_qualified_name,
    is_valid_label_value,
};
use rk_api_meta::{Duration, Format, Quantity, Time};
use rk_dyndoc::DynNode;

use crate::cost::{CostTracker, MAX_K8S_OBJECT_BYTES, MAX_LIST_RANGE_LEN};
use crate::error::{CelError, CelErrorKind, err_cold, err_msg1, err_oob};
use crate::eval::EvalScratch;
use crate::regex_nfa::{NfaRegex, NfaScratch};
use crate::schema::{CelType, FnvHasher};
use crate::semver::SemVer;
use crate::value::{
    CelValue, F64_2_POW_63, F64_2_POW_64, F64_NEG_2_POW_63, FormatValidatorKind, ParsedCidr,
    ParsedUrl, cel_cmp, cel_eq_metered, is_visible_object_entry, parse_strict_ip,
};

mod includes;

use self::includes::eval_includes;

pub(crate) const MAX_FLATTEN_DEPTH: i64 = 32;
#[allow(clippy::cast_possible_truncation)]
const MAX_STRING_OUTPUT_BYTES: usize = MAX_K8S_OBJECT_BYTES as usize;

/// Dispatches a global function call (`size(x)`, `quantity(s)`, `isIP(s)`, etc.).
pub(crate) fn eval_global<'a>(
    func: &str,
    args: &[CelValue<'a>],
    precompiled_re: Option<&NfaRegex>,
    scratch: &mut EvalScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    cost.charge(1)?;
    match func {
        "size" => eval_size(arg_req(args, 0, "size")?, cost),
        "matches" => {
            let s = req_str(args, 0, "matches")?;
            let pat = req_str(args, 1, "matches")?;
            eval_matches(s, pat, precompiled_re, &mut scratch.regex, cost)
        }
        "int" => conv_int(arg_req(args, 0, "int")?),
        "uint" => conv_uint(arg_req(args, 0, "uint")?),
        "double" => conv_double(arg_req(args, 0, "double")?),
        "string" => conv_string(arg_req(args, 0, "string")?, &scratch.bytes_buf),
        "bytes" => conv_bytes(arg_req(args, 0, "bytes")?, &scratch.bytes_buf),
        "bool" => conv_bool(arg_req(args, 0, "bool")?),
        "duration" => conv_duration(arg_req(args, 0, "duration")?),
        "timestamp" => conv_timestamp(arg_req(args, 0, "timestamp")?),
        "type" => Ok(CelValue::TypeVal(arg_req(args, 0, "type")?.type_kind())),
        "quantity" => {
            let s = req_str(args, 0, "quantity")?;
            let q = Quantity::parse(s)
                .map_err(|_err| err_msg1(CelErrorKind::InvalidArgument, "invalid quantity", s))?;
            Ok(CelValue::Quantity(q))
        }
        "isQuantity" => {
            let s = req_str(args, 0, "isQuantity")?;
            Ok(CelValue::Bool(Quantity::is_valid(s)))
        }
        "semver" => {
            let s = req_str(args, 0, "semver")?;
            let normalize = semver_normalize_flag(args)?;
            let parsed = if normalize {
                SemVer::parse_normalized(s)
            } else {
                SemVer::parse(s)
            };
            parsed
                .map(|v| CelValue::Semver(Box::new(v)))
                .ok_or_else(|| err_msg1(CelErrorKind::InvalidArgument, "invalid semver", s))
        }
        "isSemver" => {
            let s = req_str(args, 0, "isSemver")?;
            let normalize = semver_normalize_flag(args)?;
            Ok(CelValue::Bool(SemVer::is_valid(s, normalize)))
        }
        "isURL" => {
            let s = req_str(args, 0, "isURL")?;
            Ok(CelValue::Bool(parse_url(s).is_ok()))
        }
        "url" => {
            let s = req_str(args, 0, "url")?;
            Ok(CelValue::Url(Box::new(parse_url(s)?)))
        }
        "isIP" => {
            let s = req_str(args, 0, "isIP")?;
            Ok(CelValue::Bool(parse_strict_ip(s).is_ok()))
        }
        "ip" => {
            let s = req_str(args, 0, "ip")?;
            Ok(CelValue::Ip(parse_strict_ip(s)?))
        }
        "isCIDR" => {
            let s = req_str(args, 0, "isCIDR")?;
            Ok(CelValue::Bool(ParsedCidr::parse(s).is_ok()))
        }
        "cidr" => {
            let s = req_str(args, 0, "cidr")?;
            Ok(CelValue::Cidr(ParsedCidr::parse(s)?))
        }
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown function",
            func,
        )),
    }
}

/// Dispatches a namespace-qualified call (`lists.*`, `sets.*`, `format.*`, `optional.*`, `regex.*`, `ip.*`).
pub(crate) fn eval_namespaced<'a>(
    ns: &str,
    func: &str,
    args: &[CelValue<'a>],
    precompiled_re: Option<&NfaRegex>,
    scratch: &mut EvalScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    cost.charge(1)?;
    match (ns, func) {
        ("lists", "range") => {
            let n = req_i64(args, 0, "lists.range")?;
            if n <= 0 {
                return Ok(CelValue::List(Vec::new()));
            }
            let count_u64 = u64::try_from(n).unwrap_or(0);
            if count_u64 > MAX_LIST_RANGE_LEN {
                return Err(err_cold(
                    CelErrorKind::CostBudgetExceeded,
                    "lists.range argument exceeds safety bound",
                ));
            }
            let count = usize::try_from(n).unwrap_or(0);
            cost.charge(count_u64)?;
            let mut out = Vec::with_capacity(count);
            for i in 0..n {
                out.push(CelValue::Int(i));
            }
            Ok(CelValue::List(out))
        }
        ("sets", "contains") => {
            let a = arg_req(args, 0, "sets.contains")?;
            let b = arg_req(args, 1, "sets.contains")?;
            eval_sets_contains(a, b, &mut scratch.bytes_buf, cost)
        }
        ("sets", "equivalent") => {
            let a = arg_req(args, 0, "sets.equivalent")?;
            let b = arg_req(args, 1, "sets.equivalent")?;
            let ab = eval_sets_contains(a, b, &mut scratch.bytes_buf, cost)?;
            if ab.as_bool() != Some(true) {
                return Ok(CelValue::Bool(false));
            }
            eval_sets_contains(b, a, &mut scratch.bytes_buf, cost)
        }
        ("sets", "intersects") => {
            let a = arg_req(args, 0, "sets.intersects")?;
            let b = arg_req(args, 1, "sets.intersects")?;
            eval_sets_intersects(a, b, &mut scratch.bytes_buf, cost)
        }
        ("format", name) => eval_format_namespace(name, args),
        ("optional", "of") => {
            let v = arg_req(args, 0, "optional.of")?.clone();
            Ok(CelValue::Optional(Some(Box::new(v))))
        }
        ("optional", "ofNonZeroValue") => {
            let v = arg_req(args, 0, "optional.ofNonZeroValue")?;
            if v.is_zero_value() {
                Ok(CelValue::Optional(None))
            } else {
                Ok(CelValue::Optional(Some(Box::new(v.clone()))))
            }
        }
        ("optional", "none") => Ok(CelValue::Optional(None)),
        ("regex", "extract") => {
            let text = req_str(args, 0, "regex.extract")?;
            let pat = req_str(args, 1, "regex.extract")?;
            eval_regex_extract(text, pat, precompiled_re, &mut scratch.regex, cost)
        }
        ("regex", "extractAll") => {
            let text = req_str(args, 0, "regex.extractAll")?;
            let pat = req_str(args, 1, "regex.extractAll")?;
            eval_regex_extract_all(text, pat, precompiled_re, &mut scratch.regex, cost)
        }
        ("regex", "replace") => {
            let text = req_str(args, 0, "regex.replace")?;
            let pat = req_str(args, 1, "regex.replace")?;
            let repl = req_str(args, 2, "regex.replace")?;
            let limit = match args.get(3) {
                Some(CelValue::Int(i)) => *i,
                None => -1,
                _ => {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "regex.replace limit must be int",
                    ));
                }
            };
            eval_regex_replace(
                text,
                pat,
                repl,
                limit,
                precompiled_re,
                &mut scratch.regex,
                cost,
            )
        }
        ("ip", "isCanonical") => {
            let s = req_str(args, 0, "ip.isCanonical")?;
            let addr = parse_strict_ip(s)?;
            Ok(CelValue::Bool(is_canonical_ip_str(s, addr)))
        }
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown namespaced function",
            func,
        )),
    }
}

/// Dispatches a receiver method call (`recv.func(args...)`).
pub(crate) fn eval_method<'a>(
    recv: &CelValue<'a>,
    func: &str,
    args: &[CelValue<'a>],
    precompiled_re: Option<&NfaRegex>,
    scratch: &mut EvalScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    cost.charge(1)?;
    if func == "includes" {
        return eval_includes(recv, args, &mut scratch.bytes_buf, cost);
    }
    match recv {
        CelValue::Str(_) | CelValue::OwnedStr(_) => eval_string_method(
            recv.as_str().unwrap_or(""),
            func,
            args,
            precompiled_re,
            scratch,
            cost,
        ),
        CelValue::Bytes(_)
        | CelValue::OwnedBytes(_)
        | CelValue::ScratchBytes(_, _)
        | CelValue::Map(_)
            if func == "size" =>
        {
            eval_size(recv, cost)
        }
        CelValue::Optional(opt) => eval_optional_method(opt.as_deref(), func, args),
        CelValue::Quantity(q) => eval_quantity_method(q, func, args),
        CelValue::Semver(v) => eval_semver_method(v, func, args),
        CelValue::Url(u) => eval_url_method(u, func),
        CelValue::Ip(ip) => eval_ip_method(*ip, func),
        CelValue::Cidr(c) => eval_cidr_method(*c, func, args),
        CelValue::Format(kind) if func == "validate" => {
            let s = req_str(args, 0, "validate")?;
            eval_format_validate(*kind, s)
        }
        CelValue::Duration(d) => eval_duration_method(*d, func, args),
        CelValue::Timestamp(t) => eval_timestamp_method(*t, func, args),
        CelValue::List(_) | CelValue::DocRef(_, _) => {
            eval_collection_method(recv, func, args, &mut scratch.bytes_buf, cost)
        }
        _ => Err(err_msg1(
            CelErrorKind::TypeError,
            "unsupported method for receiver type",
            func,
        )),
    }
}

// ---------- Core Helpers ----------

fn arg_req<'a, 'b>(
    args: &'b [CelValue<'a>],
    idx: usize,
    func: &str,
) -> Result<&'b CelValue<'a>, CelError> {
    args.get(idx)
        .ok_or_else(|| err_msg1(CelErrorKind::TypeError, "missing argument for", func))
}

fn req_str<'a>(args: &'a [CelValue<'_>], idx: usize, func: &str) -> Result<&'a str, CelError> {
    arg_req(args, idx, func)?.as_str().ok_or_else(|| {
        err_msg1(
            CelErrorKind::TypeError,
            "expected string argument for",
            func,
        )
    })
}

fn req_i64(args: &[CelValue<'_>], idx: usize, func: &str) -> Result<i64, CelError> {
    match arg_req(args, idx, func)? {
        CelValue::Int(i) => Ok(*i),
        _ => Err(err_msg1(
            CelErrorKind::TypeError,
            "expected int argument for",
            func,
        )),
    }
}

fn eval_size<'a>(val: &CelValue<'a>, cost: &mut CostTracker) -> Result<CelValue<'a>, CelError> {
    let n = match val {
        CelValue::Str(s) => s.chars().count(),
        CelValue::OwnedStr(s) => s.chars().count(),
        CelValue::Bytes(b) => b.len(),
        CelValue::OwnedBytes(b) => b.len(),
        CelValue::ScratchBytes(_, len) => *len,
        CelValue::List(l) => l.len(),
        CelValue::Map(m) => m.len(),
        CelValue::DocRef(v, ty) => match v.raw() {
            DynNode::Array(_) => v.len(),
            DynNode::Object(_) => match ty {
                Some(CelType::Object(obj)) => {
                    let mut count = 0usize;
                    for (k, fv) in v.object_entries() {
                        cost.charge(1)?;
                        if is_visible_object_entry(obj, k, fv) {
                            count += 1;
                        }
                    }
                    count
                }
                _ => v.len(),
            },
            DynNode::String(_) => v.as_str().unwrap_or("").chars().count(),
            _ => {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "size() called on non-sized value",
                ));
            }
        },
        _ => {
            return Err(err_cold(
                CelErrorKind::TypeError,
                "size() called on non-sized value",
            ));
        }
    };
    let n_i64 = i64::try_from(n)
        .map_err(|_err| err_cold(CelErrorKind::IntegerOverflow, "size() exceeds i64::MAX"))?;
    Ok(CelValue::Int(n_i64))
}

// ---------- Type Conversions ----------

#[allow(clippy::cast_possible_truncation)]
fn conv_int<'a>(v: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match v {
        CelValue::Int(i) => Ok(CelValue::Int(*i)),
        CelValue::Uint(u) => i64::try_from(*u)
            .map(CelValue::Int)
            .map_err(|_err| err_cold(CelErrorKind::IntegerOverflow, "uint out of int range")),
        CelValue::Double(d) => {
            if !d.is_finite() || *d < F64_NEG_2_POW_63 || *d >= F64_2_POW_63 {
                return Err(err_cold(
                    CelErrorKind::IntegerOverflow,
                    "double out of int range",
                ));
            }
            Ok(CelValue::Int(d.trunc() as i64))
        }
        CelValue::Str(_) | CelValue::OwnedStr(_) => {
            let s = v.as_str().unwrap_or("");
            s.parse::<i64>()
                .map(CelValue::Int)
                .map_err(|_err| err_msg1(CelErrorKind::InvalidArgument, "cannot parse int", s))
        }
        CelValue::Timestamp(t) => Ok(CelValue::Int(t.unix_seconds())),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "cannot convert value to int",
        )),
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn conv_uint<'a>(v: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match v {
        CelValue::Uint(u) => Ok(CelValue::Uint(*u)),
        CelValue::Int(i) => u64::try_from(*i)
            .map(CelValue::Uint)
            .map_err(|_err| err_cold(CelErrorKind::IntegerOverflow, "negative int to uint")),
        CelValue::Double(d) => {
            if !d.is_finite() || *d < 0.0 || *d >= F64_2_POW_64 {
                return Err(err_cold(
                    CelErrorKind::IntegerOverflow,
                    "double out of uint range",
                ));
            }
            Ok(CelValue::Uint(d.trunc() as u64))
        }
        CelValue::Str(_) | CelValue::OwnedStr(_) => {
            let s = v.as_str().unwrap_or("");
            s.parse::<u64>()
                .map(CelValue::Uint)
                .map_err(|_err| err_msg1(CelErrorKind::InvalidArgument, "cannot parse uint", s))
        }
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "cannot convert value to uint",
        )),
    }
}

#[allow(clippy::cast_precision_loss)]
fn conv_double<'a>(v: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match v {
        CelValue::Double(d) => Ok(CelValue::Double(*d)),
        CelValue::Int(i) => Ok(CelValue::Double(*i as f64)),
        CelValue::Uint(u) => Ok(CelValue::Double(*u as f64)),
        CelValue::Str(_) | CelValue::OwnedStr(_) => {
            let s = v.as_str().unwrap_or("");
            let d: f64 = s.parse().map_err(|_err| {
                err_msg1(CelErrorKind::InvalidArgument, "cannot parse double", s)
            })?;
            Ok(CelValue::Double(d))
        }
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "cannot convert value to double",
        )),
    }
}

fn conv_string<'a>(v: &CelValue<'a>, scratch_bytes: &[u8]) -> Result<CelValue<'a>, CelError> {
    match v {
        CelValue::Str(s) => Ok(CelValue::Str(s)),
        CelValue::OwnedStr(s) => Ok(CelValue::OwnedStr(s.clone())),
        CelValue::Bool(b) => Ok(CelValue::Str(if *b { "true" } else { "false" })),
        CelValue::Int(i) => Ok(CelValue::OwnedStr(i.to_string())),
        CelValue::Uint(u) => Ok(CelValue::OwnedStr(u.to_string())),
        CelValue::Double(d) => Ok(CelValue::OwnedStr(d.to_string())),
        CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _) => {
            let b = v.as_bytes(scratch_bytes).unwrap_or(&[]);
            let s = std::str::from_utf8(b).map_err(|_err| {
                err_cold(CelErrorKind::InvalidArgument, "bytes are not valid UTF-8")
            })?;
            Ok(CelValue::OwnedStr(s.to_owned()))
        }
        CelValue::Duration(d) => Ok(CelValue::OwnedStr(d.to_string())),
        CelValue::Timestamp(t) => {
            let mut buf = Vec::with_capacity(32);
            t.write_rfc3339(&mut buf);
            let s = String::from_utf8(buf).unwrap_or_default();
            Ok(CelValue::OwnedStr(s))
        }
        CelValue::Quantity(q) => Ok(CelValue::OwnedStr(q.as_str().to_owned())),
        CelValue::Semver(v) => Ok(CelValue::OwnedStr(v.to_string())),
        CelValue::Url(u) => Ok(CelValue::OwnedStr(u.raw.clone())),
        CelValue::Ip(ip) => Ok(CelValue::OwnedStr(ip.to_string())),
        CelValue::Cidr(c) => Ok(CelValue::OwnedStr(c.to_string())),
        CelValue::TypeVal(t) => Ok(CelValue::Str(t.as_str())),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "cannot convert value to string",
        )),
    }
}

fn conv_bytes<'a>(v: &CelValue<'a>, scratch_bytes: &[u8]) -> Result<CelValue<'a>, CelError> {
    match v {
        CelValue::Bytes(b) => Ok(CelValue::Bytes(b)),
        CelValue::OwnedBytes(b) => Ok(CelValue::OwnedBytes(b.clone())),
        CelValue::ScratchBytes(start, len) => Ok(CelValue::ScratchBytes(*start, *len)),
        CelValue::Str(s) => Ok(CelValue::Bytes(s.as_bytes())),
        CelValue::OwnedStr(s) => Ok(CelValue::OwnedBytes(s.as_bytes().to_vec())),
        _ => {
            let _ = scratch_bytes;
            Err(err_cold(
                CelErrorKind::TypeError,
                "cannot convert value to bytes",
            ))
        }
    }
}

fn conv_bool<'a>(v: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match v {
        CelValue::Bool(b) => Ok(CelValue::Bool(*b)),
        CelValue::Str(_) | CelValue::OwnedStr(_) => match v.as_str().unwrap_or("") {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(CelValue::Bool(true)),
            "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(CelValue::Bool(false)),
            other => Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "cannot parse bool",
                other,
            )),
        },
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "cannot convert value to bool",
        )),
    }
}

fn conv_duration<'a>(v: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match v {
        CelValue::Duration(d) => Ok(CelValue::Duration(*d)),
        CelValue::Str(_) | CelValue::OwnedStr(_) => {
            let s = v.as_str().unwrap_or("");
            let d = Duration::parse(s)
                .map_err(|_err| err_msg1(CelErrorKind::InvalidArgument, "invalid duration", s))?;
            Ok(CelValue::Duration(d))
        }
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "duration() requires string or duration",
        )),
    }
}

fn conv_timestamp<'a>(v: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match v {
        CelValue::Timestamp(t) => Ok(CelValue::Timestamp(*t)),
        CelValue::Int(secs) => Ok(CelValue::Timestamp(Time::from_unix_seconds(*secs))),
        CelValue::Str(_) | CelValue::OwnedStr(_) => {
            let s = v.as_str().unwrap_or("");
            let t = Time::parse(s)
                .map_err(|_err| err_msg1(CelErrorKind::InvalidArgument, "invalid timestamp", s))?;
            Ok(CelValue::Timestamp(t))
        }
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "timestamp() requires RFC3339 string or int seconds",
        )),
    }
}

// ---------- String & Regex Extensions ----------

fn eval_matches<'a>(
    text: &str,
    pattern: &str,
    precompiled: Option<&NfaRegex>,
    re_scratch: &mut NfaScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let str_units = (text.len() as u64 / 10).max(1);
    let re_units = crate::cost::regex_pattern_cost(pattern.len() as u64);
    if let Some(re) = precompiled {
        cost.charge(str_units.saturating_mul(re_units))?;
        Ok(CelValue::Bool(re.is_match_with_scratch(text, re_scratch)))
    } else {
        let re = NfaRegex::compile(pattern)?;
        cost.charge(str_units.saturating_mul(re_units))?;
        Ok(CelValue::Bool(re.is_match_with_scratch(text, re_scratch)))
    }
}

fn eval_string_method<'a>(
    s: &str,
    func: &str,
    args: &[CelValue<'a>],
    precompiled_re: Option<&NfaRegex>,
    scratch: &mut EvalScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    match func {
        "size" => Ok(CelValue::Int(
            i64::try_from(s.chars().count()).unwrap_or(i64::MAX),
        )),
        "startsWith" => {
            let p = req_str(args, 0, "startsWith")?;
            cost.charge((p.len() as u64 / 10).max(1))?;
            Ok(CelValue::Bool(s.starts_with(p)))
        }
        "endsWith" => {
            let p = req_str(args, 0, "endsWith")?;
            cost.charge((p.len() as u64 / 10).max(1))?;
            Ok(CelValue::Bool(s.ends_with(p)))
        }
        "contains" => {
            let sub = req_str(args, 0, "contains")?;
            cost.charge((s.len() as u64 / 10).max(1))?;
            Ok(CelValue::Bool(s.contains(sub)))
        }
        "matches" => {
            let pat = req_str(args, 0, "matches")?;
            eval_matches(s, pat, precompiled_re, &mut scratch.regex, cost)
        }
        "lowerAscii" => {
            cost.charge((s.len() as u64 / 10).max(1))?;
            Ok(CelValue::OwnedStr(s.to_ascii_lowercase()))
        }
        "upperAscii" => {
            cost.charge((s.len() as u64 / 10).max(1))?;
            Ok(CelValue::OwnedStr(s.to_ascii_uppercase()))
        }
        "trim" => {
            cost.charge((s.len() as u64 / 10).max(1))?;
            Ok(CelValue::OwnedStr(s.trim().to_owned()))
        }
        "split" => eval_str_split(s, args, cost),
        "replace" => eval_str_replace(s, args, cost),
        "indexOf" => eval_str_index_of(s, args, false, cost),
        "lastIndexOf" => eval_str_index_of(s, args, true, cost),
        "substring" => eval_str_substring(s, args, cost),
        "charAt" => eval_str_char_at(s, args),
        "format" => eval_str_format(s, args, &mut scratch.bytes_buf, cost),
        "find" => {
            let pat = req_str(args, 0, "find")?;
            eval_str_find(s, pat, precompiled_re, &mut scratch.regex, cost)
        }
        "findAll" => {
            let pat = req_str(args, 0, "findAll")?;
            let limit = match args.get(1) {
                Some(CelValue::Int(i)) => *i,
                None => -1,
                _ => {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "findAll limit must be int",
                    ));
                }
            };
            eval_str_find_all(s, pat, limit, precompiled_re, &mut scratch.regex, cost)
        }
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown string method",
            func,
        )),
    }
}

fn eval_str_split<'a>(
    s: &str,
    args: &[CelValue<'a>],
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let sep = req_str(args, 0, "split")?;
    let limit = match args.get(1) {
        Some(CelValue::Int(i)) => *i,
        None => -1,
        _ => return Err(err_cold(CelErrorKind::TypeError, "split limit must be int")),
    };
    cost.charge((s.len() as u64 / 10).max(1))?;
    if limit == 0 {
        return Ok(CelValue::List(Vec::new()));
    }
    let parts: Vec<CelValue<'a>> = if limit < 0 {
        if sep.is_empty() {
            s.chars().map(char_to_cel_str).collect()
        } else {
            s.split(sep).map(str_to_cel_owned).collect()
        }
    } else {
        let lim = usize::try_from(limit).unwrap_or(0);
        if sep.is_empty() {
            split_chars_limit(s, lim)
        } else {
            s.splitn(lim, sep).map(str_to_cel_owned).collect()
        }
    };
    Ok(CelValue::List(parts))
}

fn char_to_cel_str<'a>(c: char) -> CelValue<'a> {
    let mut s = String::with_capacity(c.len_utf8());
    s.push(c);
    CelValue::OwnedStr(s)
}

fn str_to_cel_owned<'a>(s: &str) -> CelValue<'a> {
    CelValue::OwnedStr(s.to_owned())
}

fn split_chars_limit<'a>(s: &str, lim: usize) -> Vec<CelValue<'a>> {
    let mut out = Vec::new();
    let mut iter = s.char_indices();
    while out.len() + 1 < lim {
        let Some((_, ch)) = iter.next() else { break };
        out.push(char_to_cel_str(ch));
    }
    if let Some((idx, _)) = iter.next() {
        if let Some(rest) = s.get(idx..) {
            out.push(str_to_cel_owned(rest));
        }
    }
    out
}

fn eval_str_replace<'a>(
    s: &str,
    args: &[CelValue<'a>],
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let old = req_str(args, 0, "replace")?;
    let new = req_str(args, 1, "replace")?;
    let limit = match args.get(2) {
        Some(CelValue::Int(i)) => *i,
        None => -1,
        _ => {
            return Err(err_cold(
                CelErrorKind::TypeError,
                "replace limit must be int",
            ));
        }
    };
    if limit == 0 {
        cost.charge((s.len() as u64 / 10).max(1))?;
        if s.len() > MAX_STRING_OUTPUT_BYTES {
            return Err(err_cold(
                CelErrorKind::CostBudgetExceeded,
                "replace() output exceeds maximum string size",
            ));
        }
        return Ok(CelValue::OwnedStr(s.to_owned()));
    }
    let max_repls = if limit < 0 {
        usize::MAX
    } else {
        usize::try_from(limit).unwrap_or(0)
    };

    if old.is_empty() {
        let boundaries = s.chars().count().saturating_add(1);
        let actual_repls = boundaries.min(max_repls);
        let out_len = s
            .len()
            .saturating_add(actual_repls.saturating_mul(new.len()));
        cost.charge(((s.len() as u64).saturating_add(out_len as u64) / 10).max(1))?;
        if out_len > MAX_STRING_OUTPUT_BYTES {
            return Err(err_cold(
                CelErrorKind::CostBudgetExceeded,
                "replace() output exceeds maximum string size",
            ));
        }
        let mut out = String::with_capacity(out_len);
        let mut done = 0usize;
        if done < actual_repls {
            out.push_str(new);
            done += 1;
        }
        for ch in s.chars() {
            out.push(ch);
            if done < actual_repls {
                out.push_str(new);
                done += 1;
            }
        }
        return Ok(CelValue::OwnedStr(out));
    }

    // Count matches before allocating so unbounded expansions trip budget/size caps first.
    let actual_repls = s.match_indices(old).take(max_repls).count();
    let removed = actual_repls.saturating_mul(old.len());
    let added = actual_repls.saturating_mul(new.len());
    let out_len = s.len().saturating_sub(removed).saturating_add(added);
    cost.charge(((s.len() as u64).saturating_add(out_len as u64) / 10).max(1))?;
    if out_len > MAX_STRING_OUTPUT_BYTES {
        return Err(err_cold(
            CelErrorKind::CostBudgetExceeded,
            "replace() output exceeds maximum string size",
        ));
    }
    let mut out = String::with_capacity(out_len);
    let mut last_end = 0usize;
    for (start, matched) in s.match_indices(old).take(actual_repls) {
        if let Some(prefix) = s.get(last_end..start) {
            out.push_str(prefix);
        }
        out.push_str(new);
        last_end = start.saturating_add(matched.len());
    }
    if let Some(tail) = s.get(last_end..) {
        out.push_str(tail);
    }
    Ok(CelValue::OwnedStr(out))
}

fn eval_str_index_of<'a>(
    s: &str,
    args: &[CelValue<'a>],
    last: bool,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let needle = req_str(args, 0, "indexOf")?;
    let char_len = s.chars().count();
    let offset = match args.get(1) {
        Some(CelValue::Int(o)) => {
            if *o < 0 || usize::try_from(*o).unwrap_or(usize::MAX) > char_len {
                return Err(err_oob(*o, char_len));
            }
            usize::try_from(*o).unwrap_or(0)
        }
        None => {
            if last {
                char_len
            } else {
                0
            }
        }
        _ => return Err(err_cold(CelErrorKind::TypeError, "offset must be int")),
    };
    cost.charge((s.len() as u64 / 10).max(1))?;
    let byte_off = char_index_to_byte(s, offset);
    if !last {
        let Some(slice) = s.get(byte_off..) else {
            return Ok(CelValue::Int(-1));
        };
        if let Some(rel_b) = slice.find(needle) {
            let rel_chars = slice.get(..rel_b).map_or(0, |p| p.chars().count());
            let idx = i64::try_from(offset.saturating_add(rel_chars)).unwrap_or(-1);
            Ok(CelValue::Int(idx))
        } else {
            Ok(CelValue::Int(-1))
        }
    } else {
        let end_b = if needle.is_empty() {
            byte_off
        } else {
            byte_off.saturating_add(needle.len()).min(s.len())
        };
        let search_end = adjust_char_boundary_up(s, end_b);
        let Some(slice) = s.get(..search_end) else {
            return Ok(CelValue::Int(-1));
        };
        if let Some(found_b) = slice.rfind(needle) {
            let found_chars = s.get(..found_b).map_or(0, |p| p.chars().count());
            if found_chars <= offset {
                Ok(CelValue::Int(i64::try_from(found_chars).unwrap_or(-1)))
            } else {
                Ok(CelValue::Int(-1))
            }
        } else {
            Ok(CelValue::Int(-1))
        }
    }
}

fn eval_str_substring<'a>(
    s: &str,
    args: &[CelValue<'a>],
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let char_len = s.chars().count();
    let start_i = req_i64(args, 0, "substring")?;
    let end_i = match args.get(1) {
        Some(CelValue::Int(e)) => *e,
        None => i64::try_from(char_len).unwrap_or(i64::MAX),
        _ => {
            return Err(err_cold(
                CelErrorKind::TypeError,
                "substring end must be int",
            ));
        }
    };
    if start_i < 0 || end_i < start_i || usize::try_from(end_i).unwrap_or(usize::MAX) > char_len {
        return Err(err_oob(start_i, char_len));
    }
    let start = usize::try_from(start_i).unwrap_or(0);
    let end = usize::try_from(end_i).unwrap_or(char_len);
    cost.charge(((end - start) as u64 / 10).max(1))?;
    let b_start = char_index_to_byte(s, start);
    let b_end = char_index_to_byte(s, end);
    let sub = s.get(b_start..b_end).unwrap_or("");
    Ok(CelValue::OwnedStr(sub.to_owned()))
}

fn eval_str_char_at<'a>(s: &str, args: &[CelValue<'a>]) -> Result<CelValue<'a>, CelError> {
    let idx_i = req_i64(args, 0, "charAt")?;
    let char_len = s.chars().count();
    if idx_i < 0 || usize::try_from(idx_i).unwrap_or(usize::MAX) > char_len {
        return Err(err_oob(idx_i, char_len));
    }
    let idx = usize::try_from(idx_i).unwrap_or(0);
    if idx == char_len {
        return Ok(CelValue::Str(""));
    }
    let ch = s.chars().nth(idx).unwrap_or('\0');
    Ok(char_to_cel_str(ch))
}

fn eval_str_format<'a>(
    fmt_str: &str,
    args: &[CelValue<'a>],
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    cost.charge((fmt_str.len() as u64 / 10).max(1))?;
    let arg_list = collect_list_items(arg_req(args, 0, "format")?, scratch_bytes)?;
    let mut out = String::with_capacity(fmt_str.len());
    let mut chars = fmt_str.chars().peekable();
    let mut arg_idx = 0usize;

    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
            continue;
        }
        // Optional precision `.N`
        let mut prec: Option<usize> = None;
        if chars.peek() == Some(&'.') {
            chars.next();
            let mut p = 0usize;
            while let Some(&d) = chars.peek() {
                if let Some(dig) = d.to_digit(10) {
                    p = p.saturating_mul(10).saturating_add(dig as usize);
                    chars.next();
                } else {
                    break;
                }
            }
            prec = Some(p.min(20));
        }
        let Some(verb) = chars.next() else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "unterminated '%' format specifier",
            ));
        };
        let Some(val) = arg_list.get(arg_idx) else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "not enough arguments for format()",
            ));
        };
        arg_idx += 1;
        format_one_verb(&mut out, verb, prec, val, scratch_bytes)?;
    }

    if arg_idx != arg_list.len() {
        return Err(err_cold(
            CelErrorKind::InvalidArgument,
            "too many arguments for format()",
        ));
    }
    Ok(CelValue::OwnedStr(out))
}

fn format_one_verb(
    out: &mut String,
    verb: char,
    prec: Option<usize>,
    val: &CelValue<'_>,
    scratch_bytes: &[u8],
) -> Result<(), CelError> {
    let write_res = match verb {
        's' => {
            if let Some(s) = val.as_str() {
                out.push_str(s);
            } else {
                let s_val = conv_string(val, scratch_bytes)?;
                out.push_str(s_val.as_str().unwrap_or(""));
            }
            Ok(())
        }
        'd' => match val {
            CelValue::Int(i) => write!(out, "{i}"),
            CelValue::Uint(u) => write!(out, "{u}"),
            _ => {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "%d requires integer argument",
                ));
            }
        },
        'f' => {
            let d = match val {
                CelValue::Double(f) => *f,
                #[allow(clippy::cast_precision_loss)]
                CelValue::Int(i) => *i as f64,
                #[allow(clippy::cast_precision_loss)]
                CelValue::Uint(u) => *u as f64,
                _ => {
                    return Err(err_cold(
                        CelErrorKind::InvalidArgument,
                        "%f requires numeric argument",
                    ));
                }
            };
            let p = prec.unwrap_or(6);
            write!(out, "{d:.p$}")
        }
        'e' => {
            let d = match val {
                CelValue::Double(f) => *f,
                _ => {
                    return Err(err_cold(
                        CelErrorKind::InvalidArgument,
                        "%e requires double argument",
                    ));
                }
            };
            let p = prec.unwrap_or(6);
            write!(out, "{d:.p$e}")
        }
        'x' => match val {
            CelValue::Int(i) => write!(out, "{i:x}"),
            CelValue::Uint(u) => write!(out, "{u:x}"),
            _ => return Err(err_cold(CelErrorKind::InvalidArgument, "%x requires int")),
        },
        'X' => match val {
            CelValue::Int(i) => write!(out, "{i:X}"),
            CelValue::Uint(u) => write!(out, "{u:X}"),
            _ => return Err(err_cold(CelErrorKind::InvalidArgument, "%X requires int")),
        },
        'o' => match val {
            CelValue::Int(i) => write!(out, "{i:o}"),
            CelValue::Uint(u) => write!(out, "{u:o}"),
            _ => return Err(err_cold(CelErrorKind::InvalidArgument, "%o requires int")),
        },
        'b' => match val {
            CelValue::Int(i) => write!(out, "{i:b}"),
            CelValue::Uint(u) => write!(out, "{u:b}"),
            CelValue::Bool(b) => {
                out.push_str(if *b { "1" } else { "0" });
                Ok(())
            }
            _ => {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "%b requires int or bool",
                ));
            }
        },
        _ => {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "unsupported format verb",
            ));
        }
    };
    write_res.map_err(|_err| err_cold(CelErrorKind::RuntimeError, "string format write failed"))
}

fn eval_str_find<'a>(
    text: &str,
    pat: &str,
    precompiled: Option<&NfaRegex>,
    re_scratch: &mut NfaScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let owned_re;
    let re = match precompiled {
        Some(r) => r,
        None => {
            owned_re = NfaRegex::compile(pat)?;
            &owned_re
        }
    };
    if let Some(caps) =
        re.find_captures_from_metered_with_scratch(text, 0, Some(cost), re_scratch)?
    {
        if let Some(Some((s, e))) = caps.first().copied() {
            return Ok(CelValue::OwnedStr(text.get(s..e).unwrap_or("").to_owned()));
        }
    }
    Ok(CelValue::Str(""))
}

fn eval_str_find_all<'a>(
    text: &str,
    pat: &str,
    limit: i64,
    precompiled: Option<&NfaRegex>,
    re_scratch: &mut NfaScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    if limit == 0 {
        return Ok(CelValue::List(Vec::new()));
    }
    let owned_re;
    let re = match precompiled {
        Some(r) => r,
        None => {
            owned_re = NfaRegex::compile(pat)?;
            &owned_re
        }
    };
    let lim = if limit < 0 {
        usize::MAX
    } else {
        usize::try_from(limit).unwrap_or(0)
    };
    let all = re.find_all_captures_metered_with_scratch(text, lim, Some(cost), re_scratch)?;
    let mut out = Vec::with_capacity(all.len());
    for caps in all {
        if let Some(Some((s, e))) = caps.first().copied() {
            out.push(str_to_cel_owned(text.get(s..e).unwrap_or("")));
        }
    }
    Ok(CelValue::List(out))
}

fn eval_regex_extract<'a>(
    text: &str,
    pat: &str,
    precompiled: Option<&NfaRegex>,
    re_scratch: &mut NfaScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let owned_re;
    let re = match precompiled {
        Some(r) => r,
        None => {
            owned_re = NfaRegex::compile(pat)?;
            &owned_re
        }
    };
    let Some(caps) = re.find_captures_from_metered_with_scratch(text, 0, Some(cost), re_scratch)?
    else {
        return Ok(CelValue::Optional(None));
    };
    // CEL `regex.extract` returns group 1 if present, else full match group 0.
    let target = if caps.len() > 1 {
        caps.get(1).copied().flatten()
    } else {
        caps.first().copied().flatten()
    };
    match target {
        Some((s, e)) => Ok(CelValue::Optional(Some(Box::new(str_to_cel_owned(
            text.get(s..e).unwrap_or(""),
        ))))),
        None => Ok(CelValue::Optional(None)),
    }
}

fn eval_regex_extract_all<'a>(
    text: &str,
    pat: &str,
    precompiled: Option<&NfaRegex>,
    re_scratch: &mut NfaScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let owned_re;
    let re = match precompiled {
        Some(r) => r,
        None => {
            owned_re = NfaRegex::compile(pat)?;
            &owned_re
        }
    };
    let all =
        re.find_all_captures_metered_with_scratch(text, usize::MAX, Some(cost), re_scratch)?;
    let mut out = Vec::with_capacity(all.len());
    for caps in all {
        let target = if caps.len() > 1 {
            caps.get(1).copied().flatten()
        } else {
            caps.first().copied().flatten()
        };
        if let Some((s, e)) = target {
            out.push(str_to_cel_owned(text.get(s..e).unwrap_or("")));
        }
    }
    Ok(CelValue::List(out))
}

fn eval_regex_replace<'a>(
    text: &str,
    pat: &str,
    repl: &str,
    limit: i64,
    precompiled: Option<&NfaRegex>,
    re_scratch: &mut NfaScratch,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    if limit == 0 {
        cost.charge((text.len() as u64 / 10).max(1))?;
        if text.len() > MAX_STRING_OUTPUT_BYTES {
            return Err(err_cold(
                CelErrorKind::CostBudgetExceeded,
                "regex.replace() output exceeds maximum string size",
            ));
        }
        return Ok(CelValue::OwnedStr(text.to_owned()));
    }
    let owned_re;
    let re = match precompiled {
        Some(r) => r,
        None => {
            owned_re = NfaRegex::compile(pat)?;
            &owned_re
        }
    };
    let lim = if limit < 0 {
        usize::MAX
    } else {
        usize::try_from(limit).unwrap_or(0)
    };
    let matches = re.find_all_captures_metered_with_scratch(text, lim, Some(cost), re_scratch)?;
    if matches.is_empty() && text.len() > MAX_STRING_OUTPUT_BYTES {
        return Err(err_cold(
            CelErrorKind::CostBudgetExceeded,
            "regex.replace() output exceeds maximum string size",
        ));
    }
    // Cap initial reservation so oversized inputs cannot force an unbounded allocation
    // before `push_bounded_str` checks `MAX_STRING_OUTPUT_BYTES`.
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut last_end = 0usize;
    for caps in matches {
        let Some(Some((m_start, m_end))) = caps.first().copied() else {
            continue;
        };
        if let Some(prefix) = text.get(last_end..m_start) {
            push_bounded_str(&mut out, prefix, cost)?;
        }
        expand_regex_repl(&mut out, text, repl, &caps, cost)?;
        last_end = m_end;
    }
    if let Some(tail) = text.get(last_end..) {
        push_bounded_str(&mut out, tail, cost)?;
    }
    Ok(CelValue::OwnedStr(out))
}

fn push_bounded_str(out: &mut String, piece: &str, cost: &mut CostTracker) -> Result<(), CelError> {
    let next_len = out.len().saturating_add(piece.len());
    if next_len > MAX_STRING_OUTPUT_BYTES {
        return Err(err_cold(
            CelErrorKind::CostBudgetExceeded,
            "regex.replace() output exceeds maximum string size",
        ));
    }
    if !piece.is_empty() {
        cost.charge((piece.len() as u64 / 10).max(1))?;
        out.push_str(piece);
    }
    Ok(())
}

fn expand_regex_repl(
    out: &mut String,
    text: &str,
    repl: &str,
    caps: &[Option<(usize, usize)>],
    cost: &mut CostTracker,
) -> Result<(), CelError> {
    let mut chars = repl.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') | None => push_bounded_str(out, "\\", cost)?,
                Some(d) if d.is_ascii_digit() => {
                    let g = (d as u8 - b'0') as usize;
                    let piece = caps
                        .get(g)
                        .copied()
                        .flatten()
                        .and_then(|(s, e)| text.get(s..e))
                        .unwrap_or("");
                    if piece.is_empty() {
                        // Charge for every template piece / capture reference even if empty or missing.
                        cost.charge(1)?;
                    } else {
                        push_bounded_str(out, piece, cost)?;
                    }
                }
                Some(other) => {
                    let mut buf = [0u8; 8];
                    push_bounded_str(out, "\\", cost)?;
                    push_bounded_str(out, other.encode_utf8(&mut buf), cost)?;
                }
            }
        } else {
            let mut buf = [0u8; 4];
            push_bounded_str(out, c.encode_utf8(&mut buf), cost)?;
        }
    }
    Ok(())
}

fn char_index_to_byte(s: &str, char_idx: usize) -> usize {
    if char_idx == 0 {
        return 0;
    }
    s.char_indices().nth(char_idx).map_or(s.len(), |(b, _)| b)
}

fn adjust_char_boundary_up(s: &str, mut b: usize) -> usize {
    while b < s.len() && !s.is_char_boundary(b) {
        b += 1;
    }
    b
}

// ---------- Optional Methods ----------

fn eval_optional_method<'a>(
    opt: Option<&CelValue<'a>>,
    func: &str,
    args: &[CelValue<'a>],
) -> Result<CelValue<'a>, CelError> {
    match func {
        "hasValue" => Ok(CelValue::Bool(opt.is_some())),
        "value" => opt
            .cloned()
            .ok_or_else(|| err_cold(CelErrorKind::RuntimeError, "optional.none() has no value")),
        "orValue" => match opt {
            Some(v) => Ok(v.clone()),
            None => Ok(arg_req(args, 0, "orValue")?.clone()),
        },
        "or" => match opt {
            Some(v) => Ok(CelValue::Optional(Some(Box::new(v.clone())))),
            None => Ok(arg_req(args, 0, "or")?.clone()),
        },
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown optional method",
            func,
        )),
    }
}

// ---------- Kubernetes Semver Library ----------

/// Optional second `semver(s, normalize)` / `isSemver(s, normalize)` argument.
fn semver_normalize_flag(args: &[CelValue<'_>]) -> Result<bool, CelError> {
    match args.get(1) {
        None => Ok(false),
        Some(CelValue::Bool(b)) => Ok(*b),
        Some(_) => Err(err_cold(
            CelErrorKind::TypeError,
            "semver normalize argument must be bool",
        )),
    }
}

fn eval_semver_method<'a>(
    v: &SemVer,
    func: &str,
    args: &[CelValue<'a>],
) -> Result<CelValue<'a>, CelError> {
    let as_int = |n: u64| {
        i64::try_from(n)
            .map(CelValue::Int)
            .map_err(|_err| err_cold(CelErrorKind::IntegerOverflow, "semver field overflows int"))
    };
    match func {
        "major" => as_int(v.major()),
        "minor" => as_int(v.minor()),
        "patch" => as_int(v.patch()),
        "isGreaterThan" | "isLessThan" | "compareTo" => {
            let CelValue::Semver(other) = arg_req(args, 0, func)? else {
                return Err(err_msg1(
                    CelErrorKind::TypeError,
                    "expected semver argument for",
                    func,
                ));
            };
            let ord = v.precedence(other);
            Ok(match func {
                "isGreaterThan" => CelValue::Bool(ord == Ordering::Greater),
                "isLessThan" => CelValue::Bool(ord == Ordering::Less),
                _ => CelValue::Int(match ord {
                    Ordering::Less => -1,
                    Ordering::Equal => 0,
                    Ordering::Greater => 1,
                }),
            })
        }
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown semver method",
            func,
        )),
    }
}

// ---------- Kubernetes Quantity Library ----------

fn eval_quantity_method<'a>(
    q: &Quantity,
    func: &str,
    args: &[CelValue<'a>],
) -> Result<CelValue<'a>, CelError> {
    match func {
        "isGreaterThan" => {
            let other = req_quantity(args, 0, "isGreaterThan")?;
            Ok(CelValue::Bool(q.cmp(other) == Ordering::Greater))
        }
        "isLessThan" => {
            let other = req_quantity(args, 0, "isLessThan")?;
            Ok(CelValue::Bool(q.cmp(other) == Ordering::Less))
        }
        "compareTo" => {
            let other = req_quantity(args, 0, "compareTo")?;
            let c = match q.cmp(other) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CelValue::Int(c))
        }
        "add" => {
            let rhs = quantity_or_int(arg_req(args, 0, "add")?)?;
            let sum = q
                .checked_add(&rhs)
                .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "quantity add overflow"))?;
            Ok(CelValue::Quantity(sum))
        }
        "sub" => {
            let rhs = quantity_or_int(arg_req(args, 0, "sub")?)?;
            let diff = q
                .checked_sub(&rhs)
                .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "quantity sub overflow"))?;
            Ok(CelValue::Quantity(diff))
        }
        "asInteger" => {
            let v = quantity_exact_i64(q).ok_or_else(|| {
                err_cold(
                    CelErrorKind::InvalidArgument,
                    "cannot convert quantity to exact integer",
                )
            })?;
            Ok(CelValue::Int(v))
        }
        "asApproximateFloat" => {
            let f = quantity_approx_f64(q)?;
            Ok(CelValue::Double(f))
        }
        "isInteger" => Ok(CelValue::Bool(quantity_exact_i64(q).is_some())),
        "sign" => {
            let s = match q.cmp(&Quantity::default()) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CelValue::Int(s))
        }
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown quantity method",
            func,
        )),
    }
}

fn quantity_exact_i64(q: &Quantity) -> Option<i64> {
    let nanos = q.as_nanos_i128()?;
    if nanos % 1_000_000_000 != 0 {
        return None;
    }
    i64::try_from(nanos / 1_000_000_000).ok()
}

fn req_quantity<'a>(
    args: &'a [CelValue<'_>],
    idx: usize,
    func: &str,
) -> Result<&'a Quantity, CelError> {
    match arg_req(args, idx, func)? {
        CelValue::Quantity(q) => Ok(q),
        _ => Err(err_msg1(
            CelErrorKind::TypeError,
            "expected quantity argument for",
            func,
        )),
    }
}

fn quantity_or_int(val: &CelValue<'_>) -> Result<Quantity, CelError> {
    match val {
        CelValue::Quantity(q) => Ok(q.clone()),
        CelValue::Int(i) => Ok(Quantity::new(*i, Format::DecimalSI)),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "expected quantity or int operand",
        )),
    }
}

#[allow(clippy::cast_precision_loss)]
fn quantity_approx_f64(q: &Quantity) -> Result<f64, CelError> {
    if let Some(nanos) = q.as_nanos_i128() {
        return Ok((nanos as f64) / 1_000_000_000.0);
    }
    Err(err_cold(
        CelErrorKind::IntegerOverflow,
        "quantity exceeds approximate float range",
    ))
}

// ---------- Kubernetes URL Library ----------

/// Parses an RFC 3986 URL or absolute path matching Go's `net/url.ParseRequestURI` + `Parse`
/// semantics used by Kubernetes CEL `url()` / `isURL()`.
pub(crate) fn parse_url(raw: &str) -> Result<ParsedUrl, CelError> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ') {
        return Err(err_msg1(CelErrorKind::InvalidArgument, "invalid URL", raw));
    }
    // Strip optional `#fragment`
    let without_frag = raw.split_once('#').map_or(raw, |(before, _)| before);
    let (before_query, raw_query) = without_frag
        .split_once('?')
        .map_or((without_frag, ""), |(a, b)| (a, b));

    // Absolute path (e.g. `/path`, `/a/b?k=v`, `//host/path`) accepted by Go `url.ParseRequestURI`.
    if before_query.starts_with('/') {
        let (host, hostname, port, escaped_path) =
            if let Some(rest) = before_query.strip_prefix("//") {
                let auth_end = rest.find('/').unwrap_or(rest.len());
                let authority = rest.get(..auth_end).unwrap_or("");
                let path = rest.get(auth_end..).unwrap_or("");
                let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
                let (hn, pt) = split_host_port(host_port, raw)?;
                (host_port.to_owned(), hn, pt, path.to_owned())
            } else {
                (
                    String::new(),
                    String::new(),
                    String::new(),
                    before_query.to_owned(),
                )
            };
        return Ok(ParsedUrl {
            raw: raw.to_owned(),
            scheme: String::new(),
            host,
            hostname,
            port,
            escaped_path,
            raw_query: raw_query.to_owned(),
        });
    }

    // Scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) followed by ':'
    let Some((scheme_raw, after_scheme)) = before_query.split_once(':') else {
        return Err(err_msg1(
            CelErrorKind::InvalidArgument,
            "URL missing scheme",
            raw,
        ));
    };
    if !is_valid_scheme(scheme_raw) {
        return Err(err_msg1(
            CelErrorKind::InvalidArgument,
            "invalid URL scheme",
            raw,
        ));
    }
    let scheme = scheme_raw.to_ascii_lowercase();

    let (host, hostname, port, escaped_path) = if let Some(rest) = after_scheme.strip_prefix("//") {
        let auth_end = rest.find('/').unwrap_or(rest.len());
        let authority = rest.get(..auth_end).unwrap_or("");
        let path = rest.get(auth_end..).unwrap_or("");
        // Strip optional userinfo@
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
        let (hn, pt) = split_host_port(host_port, raw)?;
        (host_port.to_owned(), hn, pt, path.to_owned())
    } else {
        (
            String::new(),
            String::new(),
            String::new(),
            after_scheme.to_owned(),
        )
    };

    Ok(ParsedUrl {
        raw: raw.to_owned(),
        scheme,
        host,
        hostname,
        port,
        escaped_path,
        raw_query: raw_query.to_owned(),
    })
}

fn is_valid_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn split_host_port(hp: &str, raw: &str) -> Result<(String, String), CelError> {
    if let Some(after_open) = hp.strip_prefix('[') {
        let Some((ip6, rest)) = after_open.split_once(']') else {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "unclosed IPv6 host bracket in URL",
                raw,
            ));
        };
        if rest.is_empty() {
            return Ok((ip6.to_owned(), String::new()));
        }
        let Some(port) = rest.strip_prefix(':') else {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "invalid host port in URL",
                raw,
            ));
        };
        if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "non-numeric URL port",
                raw,
            ));
        }
        return Ok((ip6.to_owned(), port.to_owned()));
    }
    if let Some((host, port)) = hp.rsplit_once(':') {
        if host.contains(':') {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "invalid unbracketed IPv6 or multiple colons in URL host",
                raw,
            ));
        }
        if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "non-numeric URL port",
                raw,
            ));
        }
        Ok((host.to_owned(), port.to_owned()))
    } else {
        Ok((hp.to_owned(), String::new()))
    }
}

fn eval_url_method<'a>(u: &ParsedUrl, func: &str) -> Result<CelValue<'a>, CelError> {
    match func {
        "getScheme" => Ok(CelValue::OwnedStr(u.scheme.clone())),
        "getHost" => Ok(CelValue::OwnedStr(u.host.clone())),
        "getHostname" => Ok(CelValue::OwnedStr(u.hostname.clone())),
        "getPort" => Ok(CelValue::OwnedStr(u.port.clone())),
        "getEscapedPath" => Ok(CelValue::OwnedStr(u.escaped_path.clone())),
        "getQuery" => Ok(parse_url_query(&u.raw_query)),
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown URL method",
            func,
        )),
    }
}

fn parse_url_query<'a>(raw_query: &str) -> CelValue<'a> {
    if raw_query.is_empty() {
        return CelValue::Map(Vec::new());
    }
    let mut grouped: Vec<(String, Vec<CelValue<'a>>)> = Vec::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_query(k);
        let val = CelValue::OwnedStr(percent_decode_query(v));
        if let Some((_, list)) = grouped.iter_mut().find(|(ek, _)| ek == &key) {
            list.push(val);
        } else {
            // PERF-ALLOW(hot-loop-alloc): distinct query parameter bucket owns its Vec in returned CelValue::Map
            grouped.push((key, vec![val]));
        }
    }
    let map_entries = grouped
        .into_iter()
        .map(|(k, v)| (CelValue::OwnedStr(k), CelValue::List(v)))
        .collect();
    CelValue::Map(map_entries)
}

fn percent_decode_query(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'+' {
            out.push(b' ');
            i += 1;
        } else if b == b'%' {
            if let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) {
                if let (Some(d1), Some(d2)) = (hex_nibble(h1), hex_nibble(h2)) {
                    out.push((d1 << 4) | d2);
                    i += 3;
                    continue;
                }
            }
            out.push(b);
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------- Kubernetes IP & CIDR Library ----------

fn is_canonical_ip_str(raw: &str, addr: IpAddr) -> bool {
    addr.to_string() == raw
}

fn eval_ip_method<'a>(ip: IpAddr, func: &str) -> Result<CelValue<'a>, CelError> {
    match func {
        "family" => Ok(CelValue::Int(match ip {
            IpAddr::V4(_) => 4,
            IpAddr::V6(_) => 6,
        })),
        "isUnspecified" => Ok(CelValue::Bool(ip.is_unspecified())),
        "isLoopback" => Ok(CelValue::Bool(ip.is_loopback())),
        "isLinkLocalMulticast" => {
            let res = match ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    o[0] == 224 && o[1] == 0 && o[2] == 0
                }
                IpAddr::V6(v6) => {
                    let s = v6.segments();
                    (s[0] & 0xff0f) == 0xff02
                }
            };
            Ok(CelValue::Bool(res))
        }
        "isLinkLocalUnicast" => {
            let res = match ip {
                IpAddr::V4(v4) => v4.is_link_local(),
                IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
            };
            Ok(CelValue::Bool(res))
        }
        "isGlobalUnicast" => {
            let res = match ip {
                IpAddr::V4(v4) => {
                    !v4.is_unspecified()
                        && !v4.is_loopback()
                        && !v4.is_multicast()
                        && !v4.is_link_local()
                        && !v4.is_broadcast()
                }
                IpAddr::V6(v6) => {
                    !v6.is_unspecified()
                        && !v6.is_loopback()
                        && !v6.is_multicast()
                        && (v6.segments()[0] & 0xffc0) != 0xfe80
                }
            };
            Ok(CelValue::Bool(res))
        }
        "isCanonical" => Ok(CelValue::Bool(true)),
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown IP method",
            func,
        )),
    }
}

fn eval_cidr_method<'a>(
    c: ParsedCidr,
    func: &str,
    args: &[CelValue<'a>],
) -> Result<CelValue<'a>, CelError> {
    match func {
        "containsIP" => {
            let ip = match arg_req(args, 0, "containsIP")? {
                CelValue::Ip(ip) => *ip,
                CelValue::Str(_) | CelValue::OwnedStr(_) => {
                    parse_strict_ip(req_str(args, 0, "containsIP")?)?
                }
                _ => {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "containsIP expects IP or string",
                    ));
                }
            };
            Ok(CelValue::Bool(c.contains_ip(ip)))
        }
        "containsCIDR" => {
            let other = match arg_req(args, 0, "containsCIDR")? {
                CelValue::Cidr(other) => *other,
                CelValue::Str(_) | CelValue::OwnedStr(_) => {
                    ParsedCidr::parse(req_str(args, 0, "containsCIDR")?)?
                }
                _ => {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "containsCIDR expects CIDR or string",
                    ));
                }
            };
            Ok(CelValue::Bool(c.contains_cidr(other)))
        }
        "prefixLength" => Ok(CelValue::Int(i64::from(c.prefix_len()))),
        "family" => Ok(CelValue::Int(c.family())),
        "isCanonical" => Ok(CelValue::Bool(c.is_canonical())),
        "ip" => Ok(CelValue::Ip(c.addr())),
        "masked" => Ok(CelValue::Cidr(c.masked())),
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown CIDR method",
            func,
        )),
    }
}

// ---------- Kubernetes Lists & Sets Library ----------

/// Items of a list value: borrowed from a materialized `List` (no per-call deep clone),
/// projected into an owned `Vec` from a `DynDoc` array. Callers that consume the items
/// (`distinct`, `reverse`, `sort`) take `into_owned()`, which clones exactly as before.
fn collect_list_items<'v, 'a>(
    v: &'v CelValue<'a>,
    scratch_bytes: &mut Vec<u8>,
) -> Result<Cow<'v, [CelValue<'a>]>, CelError> {
    match v {
        CelValue::List(items) => Ok(Cow::Borrowed(items.as_slice())),
        CelValue::DocRef(d, ty) if matches!(d.raw(), DynNode::Array(_)) => {
            let elem_ty = match ty {
                Some(CelType::List(ls)) => Some(&ls.elem),
                _ => None,
            };
            let mut out = Vec::with_capacity(d.len());
            for elem in d.array_iter() {
                out.push(CelValue::from_doc_typed_scratch(
                    elem,
                    elem_ty,
                    scratch_bytes,
                )?);
            }
            Ok(Cow::Owned(out))
        }
        _ => Err(err_cold(CelErrorKind::TypeError, "expected list value")),
    }
}

fn eval_sets_contains<'a>(
    a: &CelValue<'a>,
    b: &CelValue<'a>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let list_a: &[CelValue<'a>] = &collect_list_items(a, scratch_bytes)?;
    let list_b: &[CelValue<'a>] = &collect_list_items(b, scratch_bytes)?;
    cost.charge(
        (list_a.len() as u64)
            .saturating_mul(list_b.len() as u64)
            .max(1),
    )?;
    for elem_b in list_b {
        let mut found = false;
        for elem_a in list_a {
            if cel_eq_metered(elem_a, elem_b, scratch_bytes, cost)? {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(CelValue::Bool(false));
        }
    }
    Ok(CelValue::Bool(true))
}

fn eval_sets_intersects<'a>(
    a: &CelValue<'a>,
    b: &CelValue<'a>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let list_a: &[CelValue<'a>] = &collect_list_items(a, scratch_bytes)?;
    let list_b: &[CelValue<'a>] = &collect_list_items(b, scratch_bytes)?;
    cost.charge(
        (list_a.len() as u64)
            .saturating_mul(list_b.len() as u64)
            .max(1),
    )?;
    for elem_a in list_a {
        for elem_b in list_b {
            if cel_eq_metered(elem_a, elem_b, scratch_bytes, cost)? {
                return Ok(CelValue::Bool(true));
            }
        }
    }
    Ok(CelValue::Bool(false))
}

fn eval_collection_method<'a>(
    recv: &CelValue<'a>,
    func: &str,
    args: &[CelValue<'a>],
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    if func == "size" {
        return eval_size(recv, cost);
    }
    if !matches!(
        func,
        "join"
            | "isSorted"
            | "min"
            | "max"
            | "sum"
            | "distinct"
            | "reverse"
            | "flatten"
            | "indexOf"
            | "lastIndexOf"
            | "slice"
            | "sort"
            | "@sortByAssociatedKeys"
    ) {
        return Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown list method",
            func,
        ));
    }
    let items = collect_list_items(recv, scratch_bytes)?;
    cost.charge((items.len() as u64).max(1))?;
    match func {
        "join" => eval_list_join(&items, args),
        "isSorted" => eval_list_is_sorted(&items, scratch_bytes),
        "min" | "max" => eval_list_minmax(&items, func == "max", scratch_bytes),
        "sum" => eval_list_sum(&items),
        "distinct" => eval_list_distinct(items.into_owned(), scratch_bytes, cost),
        "reverse" => {
            let mut out = items.into_owned();
            out.reverse();
            Ok(CelValue::List(out))
        }
        "flatten" => eval_list_flatten(&items, args, scratch_bytes, cost),
        "indexOf" | "lastIndexOf" => {
            eval_list_index_of(&items, args, func == "lastIndexOf", scratch_bytes, cost)
        }
        "slice" => eval_list_slice(&items, args),
        "sort" => eval_list_sort_by_keys(items.into_owned(), None, scratch_bytes, cost),
        "@sortByAssociatedKeys" => {
            let keys_val = arg_req(args, 0, "@sortByAssociatedKeys")?;
            let keys: &[CelValue<'a>] = &collect_list_items(keys_val, scratch_bytes)?;
            eval_list_sort_by_keys(items.into_owned(), Some(keys), scratch_bytes, cost)
        }
        _ => Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown list method",
            func,
        )),
    }
}

fn eval_list_join<'a>(
    items: &[CelValue<'a>],
    args: &[CelValue<'a>],
) -> Result<CelValue<'a>, CelError> {
    let sep = match args.first() {
        Some(v) => v
            .as_str()
            .ok_or_else(|| err_cold(CelErrorKind::TypeError, "join separator must be string"))?,
        None => "",
    };
    let mut out = String::new();
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        let s = item
            .as_str()
            .ok_or_else(|| err_cold(CelErrorKind::TypeError, "join requires list of strings"))?;
        out.push_str(s);
    }
    Ok(CelValue::OwnedStr(out))
}

fn eval_list_is_sorted<'a>(
    items: &[CelValue<'a>],
    scratch_bytes: &[u8],
) -> Result<CelValue<'a>, CelError> {
    for pair in items.windows(2) {
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1)) {
            if cel_cmp(a, b, scratch_bytes)? == Ordering::Greater {
                return Ok(CelValue::Bool(false));
            }
        }
    }
    Ok(CelValue::Bool(true))
}

fn eval_list_minmax<'a>(
    items: &[CelValue<'a>],
    is_max: bool,
    scratch_bytes: &[u8],
) -> Result<CelValue<'a>, CelError> {
    let Some(first) = items.first() else {
        return Err(err_cold(
            CelErrorKind::RuntimeError,
            "min/max on empty list",
        ));
    };
    let target = if is_max {
        Ordering::Greater
    } else {
        Ordering::Less
    };
    let mut best = first;
    for item in items.iter().skip(1) {
        if cel_cmp(item, best, scratch_bytes)? == target {
            best = item;
        }
    }
    Ok(best.clone())
}

fn eval_list_flatten<'a>(
    items: &[CelValue<'a>],
    args: &[CelValue<'a>],
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let depth = match args.first() {
        Some(CelValue::Int(d)) => {
            if *d < 0 {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "flatten depth must be non-negative",
                ));
            }
            (*d).min(MAX_FLATTEN_DEPTH)
        }
        None => 1,
        _ => {
            return Err(err_cold(
                CelErrorKind::TypeError,
                "flatten depth must be int",
            ));
        }
    };
    let mut out = Vec::new();
    flatten_into(items, depth, &mut out, scratch_bytes, cost)?;
    Ok(CelValue::List(out))
}

fn eval_list_index_of<'a>(
    items: &[CelValue<'a>],
    args: &[CelValue<'a>],
    last: bool,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let target = arg_req(args, 0, "indexOf")?;
    if last {
        for (i, item) in items.iter().enumerate().rev() {
            if cel_eq_metered(item, target, scratch_bytes, cost)? {
                return Ok(CelValue::Int(i64::try_from(i).unwrap_or(-1)));
            }
        }
    } else {
        for (i, item) in items.iter().enumerate() {
            if cel_eq_metered(item, target, scratch_bytes, cost)? {
                return Ok(CelValue::Int(i64::try_from(i).unwrap_or(-1)));
            }
        }
    }
    Ok(CelValue::Int(-1))
}

fn eval_list_slice<'a>(
    items: &[CelValue<'a>],
    args: &[CelValue<'a>],
) -> Result<CelValue<'a>, CelError> {
    let start_i = req_i64(args, 0, "slice")?;
    let end_i = req_i64(args, 1, "slice")?;
    let len = items.len();
    if start_i < 0 || end_i < start_i || usize::try_from(end_i).unwrap_or(usize::MAX) > len {
        return Err(err_oob(start_i, len));
    }
    let start = usize::try_from(start_i).unwrap_or(0);
    let end = usize::try_from(end_i).unwrap_or(len);
    let sub = items.get(start..end).unwrap_or(&[]).to_vec();
    Ok(CelValue::List(sub))
}

fn sortable_key_discriminant(v: &CelValue<'_>) -> Result<u8, CelError> {
    match v {
        CelValue::Bool(_) => Ok(0),
        CelValue::Int(_) => Ok(1),
        CelValue::Uint(_) => Ok(2),
        CelValue::Double(d) => {
            if d.is_nan() {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "values are not order-comparable",
                ));
            }
            Ok(3)
        }
        CelValue::Str(_) | CelValue::OwnedStr(_) => Ok(4),
        CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _) => Ok(5),
        CelValue::Duration(_) => Ok(6),
        CelValue::Timestamp(_) => Ok(7),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "list elements must be comparable",
        )),
    }
}

fn eval_list_sort_by_keys<'a>(
    items: Vec<CelValue<'a>>,
    keys_opt: Option<&[CelValue<'a>]>,
    scratch_bytes: &[u8],
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let keys_slice: &[CelValue<'a>] = match keys_opt {
        Some(keys) => {
            if items.len() != keys.len() {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "@sortByAssociatedKeys() list and key lengths must match",
                ));
            }
            keys
        }
        None => items.as_slice(),
    };
    let n = items.len();
    if n == 0 {
        return Ok(CelValue::List(items));
    }
    let Some(first_key) = keys_slice.first() else {
        return Ok(CelValue::List(items));
    };
    let first_tag = sortable_key_discriminant(first_key)?;
    for key in keys_slice.iter().skip(1) {
        if sortable_key_discriminant(key)? != first_tag {
            return Err(err_cold(
                CelErrorKind::TypeError,
                "list elements must have the same type",
            ));
        }
    }
    let n_u64 = n as u64;
    let cmp_budget = n_u64.saturating_mul(n_u64.saturating_sub(1)) / 2;
    if cmp_budget > 0 {
        cost.charge(cmp_budget)?;
    }
    let mut indices: Vec<usize> = (0..n).collect();
    indices.sort_by(|&a, &b| match (keys_slice.get(a), keys_slice.get(b)) {
        (Some(ka), Some(kb)) => cel_cmp(ka, kb, scratch_bytes).unwrap_or(Ordering::Equal),
        _ => Ordering::Equal,
    });
    let mut out = Vec::with_capacity(n);
    for idx in indices {
        if let Some(item) = items.get(idx) {
            out.push(item.clone());
        }
    }
    Ok(CelValue::List(out))
}

fn eval_list_sum<'a>(items: &[CelValue<'a>]) -> Result<CelValue<'a>, CelError> {
    let Some(first) = items.first() else {
        return Ok(CelValue::Int(0));
    };
    match first {
        CelValue::Int(v0) => {
            let mut acc = *v0;
            for v in items.iter().skip(1) {
                let CelValue::Int(x) = v else {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "sum() mixed numeric types",
                    ));
                };
                acc = acc
                    .checked_add(*x)
                    .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "sum() int overflow"))?;
            }
            Ok(CelValue::Int(acc))
        }
        CelValue::Uint(v0) => {
            let mut acc = *v0;
            for v in items.iter().skip(1) {
                let CelValue::Uint(x) = v else {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "sum() mixed numeric types",
                    ));
                };
                acc = acc.checked_add(*x).ok_or_else(|| {
                    err_cold(CelErrorKind::IntegerOverflow, "sum() uint overflow")
                })?;
            }
            Ok(CelValue::Uint(acc))
        }
        CelValue::Double(v0) => {
            let mut acc = *v0;
            for v in items.iter().skip(1) {
                let CelValue::Double(x) = v else {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "sum() mixed numeric types",
                    ));
                };
                acc += *x;
            }
            Ok(CelValue::Double(acc))
        }
        CelValue::Duration(v0) => {
            let mut acc = *v0;
            for v in items.iter().skip(1) {
                let CelValue::Duration(x) = v else {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "sum() mixed duration types",
                    ));
                };
                let nanos = acc
                    .as_nanos()
                    .checked_add(x.as_nanos())
                    .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "duration overflow"))?;
                acc = Duration::from_nanos(nanos);
            }
            Ok(CelValue::Duration(acc))
        }
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "sum() requires numeric or duration list",
        )),
    }
}

fn flatten_into<'a>(
    items: &[CelValue<'a>],
    depth: i64,
    out: &mut Vec<CelValue<'a>>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<(), CelError> {
    for item in items {
        cost.charge(1)?;
        if depth > 0 {
            match item {
                CelValue::List(sub) => {
                    flatten_into(sub, depth - 1, out, scratch_bytes, cost)?;
                    continue;
                }
                CelValue::DocRef(d, ty) if matches!(d.raw(), DynNode::Array(_)) => {
                    let elem_ty = match ty {
                        Some(CelType::List(ls)) => Some(&ls.elem),
                        _ => None,
                    };
                    // PERF-ALLOW(hot-loop-alloc): recursive flatten_into requires materialized child list for DocRef array
                    let mut sub: Vec<CelValue<'a>> = Vec::with_capacity(d.len());
                    for elem in d.array_iter() {
                        sub.push(CelValue::from_doc_typed_scratch(
                            elem,
                            elem_ty,
                            scratch_bytes,
                        )?);
                    }
                    flatten_into(&sub, depth - 1, out, scratch_bytes, cost)?;
                    continue;
                }
                _ => {}
            }
        }
        out.push(item.clone());
    }
    Ok(())
}

/// Identity hasher for pre-hashed 64-bit FNV-1a keys (avoids SipHash overhead in hot crate).
#[derive(Default)]
struct IdentityU64Hasher(u64);

impl Hasher for IdentityU64Hasher {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }

    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// Deduplicates a CEL list in `O(N)` for hashable scalars and `NaN` doubles (respecting
/// cross-type numeric equality `1 == 1u == 1.0`, and IEEE-754 `NaN != x` for all `x`), while
/// accurately metering every comparison performed on unhashable fallback values so `O(N²)`
/// cases trip [`CelErrorKind::CostBudgetExceeded`].
fn eval_list_distinct<'a>(
    items: Vec<CelValue<'a>>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let mut out: Vec<CelValue<'a>> = Vec::with_capacity(items.len());
    let mut buckets: HashMap<u64, Vec<usize>, BuildHasherDefault<IdentityU64Hasher>> =
        HashMap::with_hasher(BuildHasherDefault::default());
    let mut unhashable: Vec<usize> = Vec::new();

    for item in items {
        if matches!(&item, CelValue::Double(d) if d.is_nan()) {
            // IEEE-754 / CEL `NaN != x` for every `x` (including `NaN`), so `NaN` is always
            // distinct from every prior and future element in O(1) without scanning `unhashable`.
            cost.charge(1)?;
            out.push(item);
            continue;
        }
        if let Some(h) = canonical_scalar_hash(&item, scratch_bytes) {
            let bucket = buckets.entry(h).or_default();
            let mut dup = false;
            for &idx in bucket.iter() {
                cost.charge(1)?;
                if let Some(existing) = out.get(idx) {
                    if cel_eq_metered(existing, &item, scratch_bytes, cost)? {
                        dup = true;
                        break;
                    }
                }
            }
            if !dup {
                let new_idx = out.len();
                out.push(item);
                bucket.push(new_idx);
            }
        } else {
            let mut dup = false;
            for &idx in &unhashable {
                cost.charge(1)?;
                if let Some(existing) = out.get(idx) {
                    if cel_eq_metered(existing, &item, scratch_bytes, cost)? {
                        dup = true;
                        break;
                    }
                }
            }
            if !dup {
                let new_idx = out.len();
                out.push(item);
                unhashable.push(new_idx);
            }
        }
    }
    Ok(CelValue::List(out))
}

/// Computes a canonical FNV-1a hash for hashable scalar [`CelValue`]s such that any two
/// `cel_eq`-equal scalars (including cross-type `1 == 1u == 1.0`) produce the exact same hash.
/// Returns `None` for compound values (`List`, `Map`, `DocRef`, `Optional`) and `NaN`.
#[allow(clippy::cast_possible_truncation)]
fn canonical_scalar_hash(v: &CelValue<'_>, scratch_bytes: &[u8]) -> Option<u64> {
    let mut h = FnvHasher::new();
    match v {
        CelValue::Null => h.byte(0),
        CelValue::Bool(b) => {
            h.byte(1);
            h.byte(u8::from(*b));
        }
        CelValue::Int(i) => {
            hash_exact_int(&mut h, i128::from(*i));
        }
        CelValue::Uint(u) => {
            hash_exact_int(&mut h, i128::from(*u));
        }
        CelValue::Double(d) => {
            if d.is_nan() {
                return None;
            }
            if d.is_finite()
                && d.fract().partial_cmp(&0.0) == Some(Ordering::Equal)
                && *d >= F64_NEG_2_POW_63
                && *d < F64_2_POW_64
            {
                hash_exact_int(&mut h, *d as i128);
            } else {
                h.byte(3);
                let norm = if d.partial_cmp(&0.0) == Some(Ordering::Equal) {
                    0.0f64.to_bits()
                } else {
                    d.to_bits()
                };
                h.u64(norm);
            }
        }
        CelValue::Str(_) | CelValue::OwnedStr(_) => {
            h.byte(4);
            h.str(v.as_str().unwrap_or(""));
        }
        CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _) => {
            h.byte(5);
            let bytes = v.as_bytes(scratch_bytes).unwrap_or(&[]);
            h.u64(bytes.len() as u64);
            for &b in bytes {
                h.byte(b);
            }
        }
        CelValue::Duration(d) => {
            h.byte(6);
            for b in d.as_nanos().to_le_bytes() {
                h.byte(b);
            }
        }
        CelValue::Timestamp(t) => {
            h.byte(7);
            for b in t.unix_seconds().to_le_bytes() {
                h.byte(b);
            }
            for b in t.nanos().to_le_bytes() {
                h.byte(b);
            }
        }
        CelValue::Semver(sv) => {
            h.byte(20);
            h.u64(sv.major());
            h.u64(sv.minor());
            h.u64(sv.patch());
            h.str(sv.pre());
        }
        CelValue::Quantity(q) => {
            h.byte(8);
            let nanos = q.as_nanos_i128()?;
            for b in nanos.to_le_bytes() {
                h.byte(b);
            }
        }
        CelValue::Url(u) => {
            h.byte(9);
            h.str(&u.raw);
        }
        CelValue::Ip(ip) => {
            h.byte(10);
            hash_ip_addr(&mut h, *ip);
        }
        CelValue::Cidr(c) => {
            h.byte(11);
            h.byte(c.prefix_len());
            hash_ip_addr(&mut h, c.addr());
        }
        CelValue::TypeVal(t) => {
            h.byte(12);
            h.str(t.as_str());
        }
        CelValue::Format(f) => {
            h.byte(13);
            h.byte(*f as u8);
        }
        CelValue::DocRef(_, _) | CelValue::List(_) | CelValue::Map(_) | CelValue::Optional(_) => {
            return None;
        }
    }
    Some(h.finish())
}

fn hash_ip_addr(h: &mut FnvHasher, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            h.byte(4);
            for b in v4.octets() {
                h.byte(b);
            }
        }
        IpAddr::V6(v6) => {
            h.byte(6);
            for b in v6.octets() {
                h.byte(b);
            }
        }
    }
}

fn hash_exact_int(h: &mut FnvHasher, v: i128) {
    h.byte(2);
    for b in v.to_le_bytes() {
        h.byte(b);
    }
}

// ---------- Kubernetes Format Library ----------

fn eval_format_namespace<'a>(func: &str, args: &[CelValue<'a>]) -> Result<CelValue<'a>, CelError> {
    if func == "named" {
        let name = req_str(args, 0, "format.named")?;
        return Ok(match FormatValidatorKind::from_name(name) {
            Some(kind) => CelValue::Optional(Some(Box::new(CelValue::Format(kind)))),
            None => CelValue::Optional(None),
        });
    }
    let kind = match func {
        "dns1123Label" => FormatValidatorKind::Dns1123Label,
        "dns1123Subdomain" => FormatValidatorKind::Dns1123Subdomain,
        "dns1035Label" => FormatValidatorKind::Dns1035Label,
        "qualifiedName" => FormatValidatorKind::QualifiedName,
        "labelValue" => FormatValidatorKind::LabelValue,
        "uuid" => FormatValidatorKind::Uuid,
        "uri" => FormatValidatorKind::Uri,
        "date" => FormatValidatorKind::Date,
        "datetime" => FormatValidatorKind::DateTime,
        _ => {
            return Err(err_msg1(
                CelErrorKind::UnknownIdentifier,
                "unknown format validator",
                func,
            ));
        }
    };
    if args.is_empty() {
        Ok(CelValue::Format(kind))
    } else {
        let s = req_str(args, 0, func)?;
        let errs = run_format_validator(kind, s);
        Ok(CelValue::Bool(errs.is_empty()))
    }
}

fn eval_format_validate<'a>(kind: FormatValidatorKind, s: &str) -> Result<CelValue<'a>, CelError> {
    let errs = run_format_validator(kind, s);
    if errs.is_empty() {
        Ok(CelValue::Optional(None))
    } else {
        let list = errs.into_iter().map(CelValue::OwnedStr).collect();
        Ok(CelValue::Optional(Some(Box::new(CelValue::List(list)))))
    }
}

fn run_format_validator(kind: FormatValidatorKind, s: &str) -> Vec<String> {
    match kind {
        FormatValidatorKind::Dns1123Label => is_dns1123_label(s),
        FormatValidatorKind::Dns1123Subdomain => is_dns1123_subdomain(s),
        FormatValidatorKind::Dns1035Label => is_dns1035_label(s),
        FormatValidatorKind::QualifiedName => is_qualified_name(s),
        FormatValidatorKind::LabelValue => is_valid_label_value(s),
        FormatValidatorKind::Uuid => {
            if is_valid_uuid(s) {
                Vec::new()
            } else {
                vec!["must be a valid RFC 4122 UUID".to_owned()]
            }
        }
        FormatValidatorKind::Uri => {
            if parse_url(s).is_ok() {
                Vec::new()
            } else {
                vec!["must be a valid RFC 3986 URI".to_owned()]
            }
        }
        FormatValidatorKind::Date => {
            if is_valid_rfc3339_date(s) {
                Vec::new()
            } else {
                vec!["must be a valid RFC 3339 date (YYYY-MM-DD)".to_owned()]
            }
        }
        FormatValidatorKind::DateTime => {
            if Time::parse(s).is_ok() {
                Vec::new()
            } else {
                vec!["must be a valid RFC 3339 date-time".to_owned()]
            }
        }
    }
}

fn is_valid_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_valid_rfc3339_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return false;
    }
    let Some(y) = s.get(0..4).and_then(|p| p.parse::<u32>().ok()) else {
        return false;
    };
    let Some(m) = s.get(5..7).and_then(|p| p.parse::<u32>().ok()) else {
        return false;
    };
    let Some(d) = s.get(8..10).and_then(|p| p.parse::<u32>().ok()) else {
        return false;
    };
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_d).contains(&d)
}

// ---------- Duration & Timestamp Methods ----------

fn eval_duration_method<'a>(
    d: Duration,
    func: &str,
    args: &[CelValue<'a>],
) -> Result<CelValue<'a>, CelError> {
    if !args.is_empty() {
        return Err(err_msg1(
            CelErrorKind::TypeError,
            "duration accessor takes no arguments",
            func,
        ));
    }
    let ns = d.as_nanos();
    let v = match func {
        "getHours" => ns / 3_600_000_000_000,
        "getMinutes" => ns / 60_000_000_000,
        "getSeconds" => ns / 1_000_000_000,
        // CEL `Duration.getMilliseconds()` returns TOTAL milliseconds (matching `cel-go`).
        "getMilliseconds" => ns / 1_000_000,
        _ => {
            return Err(err_msg1(
                CelErrorKind::UnknownIdentifier,
                "unknown duration method",
                func,
            ));
        }
    };
    Ok(CelValue::Int(v))
}

fn eval_timestamp_method<'a>(
    t: Time,
    func: &str,
    args: &[CelValue<'a>],
) -> Result<CelValue<'a>, CelError> {
    let tz_offset_secs = match args.first() {
        None => 0i64,
        Some(v) => {
            let tz = v.as_str().ok_or_else(|| {
                err_msg1(
                    CelErrorKind::TypeError,
                    "timestamp timezone argument must be string",
                    func,
                )
            })?;
            parse_tz_offset_secs(tz)?
        }
    };
    let secs = t
        .unix_seconds()
        .checked_add(tz_offset_secs)
        .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "timestamp timezone overflow"))?;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let v = match func {
        "getFullYear" => y,
        // CEL `getMonth()` is 0-indexed (0..11).
        "getMonth" => i64::from(m) - 1,
        // CEL `getDayOfMonth()` is 0-indexed (0..30); `getDate()` is 1-indexed (1..31).
        "getDayOfMonth" => i64::from(d) - 1,
        "getDate" => i64::from(d),
        // 1970-01-01 was Thursday (4); Sunday = 0 .. Saturday = 6.
        "getDayOfWeek" => (days + 4).rem_euclid(7),
        "getDayOfYear" => days - days_from_civil(y, 1, 1),
        "getHours" => sod / 3600,
        "getMinutes" => (sod / 60) % 60,
        "getSeconds" => sod % 60,
        "getMilliseconds" => i64::from(t.nanos() / 1_000_000),
        _ => {
            return Err(err_msg1(
                CelErrorKind::UnknownIdentifier,
                "unknown timestamp method",
                func,
            ));
        }
    };
    Ok(CelValue::Int(v))
}

/// Parses a CEL timestamp timezone argument: `"UTC"`, `"Z"`, `"Etc/UTC"`, `"GMT"`, or
/// fixed offset `±HH:MM` (e.g. `"+05:30"`, `"-04:00"`). Rejects unknown/unhandled zones.
fn parse_tz_offset_secs(tz: &str) -> Result<i64, CelError> {
    if matches!(tz, "UTC" | "Z" | "Etc/UTC" | "GMT") {
        return Ok(0);
    }
    let bytes = tz.as_bytes();
    if bytes.len() == 6 && bytes.get(3) == Some(&b':') {
        let sign = match bytes.first() {
            Some(b'+') => 1i64,
            Some(b'-') => -1i64,
            _ => {
                return Err(err_msg1(
                    CelErrorKind::InvalidArgument,
                    "unsupported or invalid timezone",
                    tz,
                ));
            }
        };
        let hh = tz.get(1..3).and_then(|p| p.parse::<u32>().ok());
        let mm = tz.get(4..6).and_then(|p| p.parse::<u32>().ok());
        if let (Some(h), Some(m)) = (hh, mm) {
            if h <= 23 && m <= 59 {
                return Ok(sign * (i64::from(h) * 3600 + i64::from(m) * 60));
            }
        }
    }
    Err(err_msg1(
        CelErrorKind::InvalidArgument,
        "unsupported or invalid timezone",
        tz,
    ))
}

pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * i64::from(mp) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u32::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}
