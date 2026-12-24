//! Differential replay against real Go `k8s.io/apimachinery@v0.38.0`.
//!
//! `testdata/wellknown-v0.38.0.tsv` is produced by `oracle/main.go` (a fixed
//! seed, byte-for-byte deterministic; `go run . > ../testdata/...` from the
//! `oracle` directory regenerates it). Every line pins what upstream's
//! `metav1.Time`, `metav1.MicroTime`, `metav1.Duration`,
//! `resource.Quantity`, `intstr.IntOrString`, `metav1.FieldsV1`,
//! `runtime.RawExtension` and `interface{}` codecs did with one input; this
//! test asserts the Rust codecs agree on the JSON bytes, the protobuf bytes,
//! the decoded value and on acceptance vs. rejection.
//!
//! Field encoding: decimal integer, `x<hex>` (bytes), `!` (upstream error)
//! or `-` (not applicable). A line of exactly three fields ending in `!`
//! means upstream rejected the input; a `!` further right is an upstream
//! `MarshalJSON` error for an accepted input. JSON inputs are single values; upstream decodes
//! them as a struct field through `sigs.k8s.io/json`, so inputs that
//! `json.Valid` rejects never reach `UnmarshalJSON` and must fail
//! [`is_valid_json`] here.
//!
//! Besides the codecs, the corpus pins `apierrors` `Status` builders
//! (`status`, `invalid`), `schema.ParseGroupVersion` (`groupversion`) and
//! every range of runes `strconv.IsPrint` rejects (`noprint`).
//!
//! Known, intentional divergences (counted and printed, never silently
//! skipped):
//! * `Quantity::as_milli_i64` / `as_bytes_i64` return the exact
//!   away-from-zero value or `None`. Upstream `MilliValue()` / `Value()` wrap
//!   on `int64` overflow, and on the `inf.Dec` slow path compute *truncate
//!   toward zero, then +1 if inexact* (`scaledValue`), so a negative inexact
//!   value loses its sign: `"-1.1n"` (rounded to `-2n`) has `Value() == +1`
//!   upstream and `Some(-1)` here. Both columns are recorded; the exact one
//!   is asserted.
//! * `metav1.Duration` strings whose `uint64` accumulator wraps upstream
//!   (two `2^63 ns` terms sum to `0s` in Go) are rejected here.
//! * CBOR time tags 0/1 (re-rendered as RFC 3339 strings upstream) are
//!   rejected with an `unsupported CBOR` error.

#![allow(clippy::expect_used)]
// Comparison helpers take owned values for call-site brevity.
#![allow(clippy::needless_pass_by_value)]

use std::cmp::Ordering;
use std::collections::BTreeMap;

use rk_api_meta::{
    Any, Duration, ErrorKind, FieldsV1, Format, GroupResource, IntOrString, MicroTime, Quantity,
    RawExtension, Status, StatusCause, Time, TypeMeta, is_valid_json,
};

const GOLDEN: &str = include_str!("../testdata/wellknown-v0.38.0.tsv");

/// Failures are collected (up to a cap) so one run reports many mismatches.
#[derive(Default)]
struct Report {
    lines: BTreeMap<&'static str, usize>,
    failures: Vec<String>,
    notes: BTreeMap<&'static str, usize>,
}

impl Report {
    fn fail(&mut self, n: usize, kind: &str, msg: String) {
        if self.failures.len() < 60 {
            self.failures.push(format!("line {n} [{kind}]: {msg}"));
        } else if self.failures.len() == 60 {
            self.failures.push("... (more failures elided)".to_owned());
        }
    }

    fn note(&mut self, what: &'static str) {
        *self.notes.entry(what).or_default() += 1;
    }
}

fn hex(field: &str) -> Vec<u8> {
    let h = field.strip_prefix('x').expect("hex field");
    assert!(h.len().is_multiple_of(2), "odd hex {field}");
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// True when upstream rejected the input itself.
fn go_rejected(f: &[&str]) -> bool {
    f.len() == 3 && f[2] == "!"
}

fn int(field: &str) -> i64 {
    field.parse().expect("decimal field")
}

fn show(b: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(b))
}

fn json_of(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut v = Vec::new();
    f(&mut v);
    v
}

fn format_code(f: Format) -> &'static str {
    match f {
        Format::DecimalExponent => "0",
        Format::BinarySI => "1",
        Format::DecimalSI => "2",
    }
}

/// Compares `got` with an expected `x<hex>` field.
fn expect_bytes(r: &mut Report, n: usize, kind: &str, what: &str, got: &[u8], want: &str) {
    let want = hex(want);
    if got != want.as_slice() {
        r.fail(
            n,
            kind,
            format!("{what}: got {} want {}", show(got), show(&want)),
        );
    }
}

fn expect_eq<T: PartialEq + std::fmt::Debug>(
    r: &mut Report,
    n: usize,
    kind: &str,
    what: &str,
    got: T,
    want: T,
) {
    if got != want {
        r.fail(n, kind, format!("{what}: got {got:?} want {want:?}"));
    }
}

/// Shared prologue for JSON-input kinds: returns the raw token when upstream
/// accepted it, after checking rejection parity for the rest.
fn json_input<E: std::fmt::Debug>(
    r: &mut Report,
    n: usize,
    kind: &str,
    f: &[&str],
    read: impl FnOnce(&[u8]) -> Result<(), E>,
) -> bool {
    let raw = hex(f[1]);
    let go_ok = !go_rejected(f);
    if !is_valid_json(&raw) {
        if go_ok {
            r.fail(
                n,
                kind,
                format!("valid upstream, invalid here: {}", show(&raw)),
            );
        }
        return false;
    }
    let res = read(&raw);
    match (go_ok, &res) {
        (true, Err(e)) => r.fail(n, kind, format!("rejected {}: {e:?}", show(&raw))),
        (false, Ok(())) => r.fail(n, kind, format!("accepted {}", show(&raw))),
        _ => {}
    }
    go_ok && res.is_ok()
}

fn quantity(r: &mut Report, n: usize, f: &[&str]) {
    let input = hex(f[1]);
    let parsed = Quantity::parse_bytes(&input);
    let q = match (parsed, go_rejected(f)) {
        (Err(_), true) => return,
        (Err(e), false) => return r.fail(n, "qty", format!("rejected {}: {e:?}", show(&input))),
        (Ok(q), true) => return r.fail(n, "qty", format!("accepted {} as {q}", show(&input))),
        (Ok(q), false) => q,
    };
    expect_bytes(r, n, "qty", "String()", q.as_str().as_bytes(), f[2]);
    expect_eq(r, n, "qty", "Format", format_code(q.format()), f[3]);
    expect_eq(r, n, "qty", "IsZero", q.is_zero(), f[4] == "1");
    expect_bytes(r, n, "qty", "json", &json_of(|o| q.write_json(o)), f[5]);
    expect_bytes(r, n, "qty", "proto", &json_of(|o| q.write_proto(o)), f[6]);
    expect_eq(r, n, "qty", "String() round trip", f[11] != "0", true);
    for (got, exact, go, what) in [
        (q.as_milli_i64(), f[7], f[8], "MilliValue"),
        (q.as_bytes_i64(), f[9], f[10], "Value"),
    ] {
        let want = (exact != "-").then(|| int(exact));
        expect_eq(r, n, "qty", what, got, want);
        match (exact, go) {
            (_, "-") => {
                r.note("qty: Value()/MilliValue() not evaluated upstream (|exponent| > 200)");
            }
            ("-", _) => {
                r.note("qty: upstream Value()/MilliValue() wraps on int64 overflow (None here)");
            }
            (e, g) if e != g => {
                r.note("qty: upstream Value()/MilliValue() loses the sign of a negative big value");
            }
            _ => {}
        }
    }
}

fn quantity_json(r: &mut Report, n: usize, f: &[&str]) {
    let mut q = Quantity::default();
    if json_input(r, n, "qtyjson", f, |raw| q.read_json(raw)) {
        expect_bytes(r, n, "qtyjson", "String()", q.as_str().as_bytes(), f[2]);
        expect_bytes(r, n, "qtyjson", "json", &json_of(|o| q.write_json(o)), f[3]);
    }
}

/// `qtynull`: JSON `null` decoded over a freshly parsed value.
fn quantity_null(r: &mut Report, n: usize, f: &[&str]) {
    let mut q = Quantity::parse_bytes(&hex(f[1])).expect("golden input");
    q.read_json(b"null").expect("null");
    expect_bytes(r, n, "qtynull", "String()", q.as_str().as_bytes(), f[2]);
    expect_eq(r, n, "qtynull", "Format", format_code(q.format()), f[3]);
    expect_eq(r, n, "qtynull", "IsZero", q.is_zero(), f[4] == "1");
    expect_eq(
        r,
        n,
        "qtynull",
        "MilliValue",
        q.as_milli_i64(),
        Some(int(f[5])),
    );
    expect_eq(
        r,
        n,
        "qtynull",
        "Cmp(0)",
        q.cmp(&Quantity::default()),
        Ordering::Equal,
    );
    expect_bytes(r, n, "qtynull", "json", &json_of(|o| q.write_json(o)), f[6]);
    expect_bytes(
        r,
        n,
        "qtynull",
        "proto",
        &json_of(|o| q.write_proto(o)),
        f[7],
    );
}

fn quantity_proto(r: &mut Report, n: usize, f: &[&str]) {
    let body = hex(f[1]);
    let mut q = Quantity::default();
    match (q.read_proto(&body), go_rejected(f)) {
        (Err(_), true) => {}
        (Err(e), false) => r.fail(n, "qtyproto", format!("rejected {}: {e:?}", show(&body))),
        (Ok(()), true) => r.fail(n, "qtyproto", format!("accepted {}", show(&body))),
        (Ok(()), false) => {
            expect_bytes(r, n, "qtyproto", "String()", q.as_str().as_bytes(), f[2]);
            expect_bytes(
                r,
                n,
                "qtyproto",
                "json",
                &json_of(|o| q.write_json(o)),
                f[3],
            );
            expect_bytes(
                r,
                n,
                "qtyproto",
                "proto",
                &json_of(|o| q.write_proto(o)),
                f[4],
            );
        }
    }
}

fn quantity_arith(r: &mut Report, n: usize, f: &[&str]) {
    // The oracle adds operands read back from their canonical text, as every
    // stored or received quantity is.
    let read_back = |raw: &str| {
        let q = Quantity::parse_bytes(&hex(raw)).expect("golden operand");
        Quantity::parse(q.as_str()).expect("canonical text")
    };
    let (a, b) = (read_back(f[1]), read_back(f[2]));
    for (res, s, fmt, what) in [
        (a.checked_add(&b), f[3], f[4], "Add"),
        (a.checked_sub(&b), f[5], f[6], "Sub"),
    ] {
        match res {
            None => r.fail(n, "qtyarith", format!("{what}({a}, {b}) overflowed")),
            Some(v) => {
                expect_bytes(r, n, "qtyarith", what, v.as_str().as_bytes(), s);
                expect_eq(r, n, "qtyarith", what, format_code(v.format()), fmt);
            }
        }
    }
    let cmp = match a.cmp(&b) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    };
    expect_eq(r, n, "qtyarith", "Cmp", cmp, int(f[7]));
}

/// Time and MicroTime share one line shape: `secs nanos json proto`.
trait Instant: Default {
    fn from_unix(secs: i64, nanos: i64) -> Self;
    fn read_json(&mut self, raw: &[u8]) -> Result<(), rk_api_meta::Error>;
    fn read_proto(&mut self, body: &[u8]) -> Result<(), rk_api_meta::Error>;
    fn parts(&self) -> (i64, i64);
    fn json(&self) -> Vec<u8>;
    fn proto(&self) -> Vec<u8>;
}

macro_rules! instant {
    ($t:ty) => {
        impl Instant for $t {
            fn from_unix(secs: i64, nanos: i64) -> Self {
                <$t>::from_unix(secs, nanos)
            }
            fn read_json(&mut self, raw: &[u8]) -> Result<(), rk_api_meta::Error> {
                <$t>::read_json(self, raw)
            }
            fn read_proto(&mut self, body: &[u8]) -> Result<(), rk_api_meta::Error> {
                <$t>::read_proto(self, body)
            }
            fn parts(&self) -> (i64, i64) {
                (self.unix_seconds(), i64::from(self.nanos()))
            }
            fn json(&self) -> Vec<u8> {
                json_of(|o| self.write_json(o))
            }
            fn proto(&self) -> Vec<u8> {
                json_of(|o| self.write_proto(o))
            }
        }
    };
}

instant!(Time);
instant!(MicroTime);

fn check_instant<T: Instant>(r: &mut Report, n: usize, kind: &str, t: &T, f: &[&str]) {
    expect_eq(
        r,
        n,
        kind,
        "(Unix, Nanosecond)",
        t.parts(),
        (int(f[0]), int(f[1])),
    );
    expect_bytes(r, n, kind, "json", &t.json(), f[2]);
    expect_bytes(r, n, kind, "proto", &t.proto(), f[3]);
}

fn instant_line<T: Instant>(r: &mut Report, n: usize, kind: &'static str, f: &[&str]) {
    if kind.ends_with("json") {
        let mut t = T::default();
        if json_input(r, n, kind, f, |raw| t.read_json(raw)) {
            check_instant(r, n, kind, &t, &f[2..]);
        }
    } else if kind.ends_with("unix") {
        let t = T::from_unix(int(f[1]), int(f[2]));
        check_instant(r, n, kind, &t, &f[3..]);
    } else {
        let body = hex(f[1]);
        let mut t = T::default();
        match (t.read_proto(&body), go_rejected(f)) {
            (Err(_), true) => {}
            (Err(e), false) => r.fail(n, kind, format!("rejected {}: {e:?}", show(&body))),
            (Ok(()), true) => r.fail(n, kind, format!("accepted {}", show(&body))),
            (Ok(()), false) => check_instant(r, n, kind, &t, &f[2..]),
        }
    }
}

fn check_duration(r: &mut Report, n: usize, kind: &str, d: Duration, f: &[&str]) {
    expect_eq(r, n, kind, "ns", d.as_nanos(), int(f[0]));
    expect_bytes(r, n, kind, "json", &json_of(|o| d.write_json(o)), f[1]);
    expect_bytes(r, n, kind, "proto", &json_of(|o| d.write_proto(o)), f[2]);
}

/// JSON inputs whose `uint64` accumulator wraps upstream (accepted as `0s`
/// there) and that RustKube rejects instead.
const DURATION_WRAP_DIVERGENCE: &[&[u8]] = &[
    br#""9223372036854775808ns9223372036854775808ns""#,
    br#""-9223372036854775808ns9223372036854775808ns""#,
];

fn duration_line(r: &mut Report, n: usize, kind: &'static str, f: &[&str]) {
    match kind {
        "durjson" if DURATION_WRAP_DIVERGENCE.contains(&hex(f[1]).as_slice()) => {
            expect_eq(
                r,
                n,
                kind,
                "upstream ns (wrapped)",
                f.get(2).copied(),
                Some("0"),
            );
            let mut d = Duration::default();
            expect_eq(
                r,
                n,
                kind,
                "rejected",
                d.read_json(&hex(f[1])).is_err(),
                true,
            );
            r.note("duration: uint64 accumulator wraps upstream (rejected here)");
        }
        "durjson" => {
            let mut d = Duration::default();
            if json_input(r, n, kind, f, |raw| d.read_json(raw)) {
                check_duration(r, n, kind, d, &f[2..]);
            }
        }
        "durns" => {
            let d = Duration::from_nanos(int(f[1]));
            expect_bytes(r, n, kind, "json", &json_of(|o| d.write_json(o)), f[2]);
            expect_bytes(r, n, kind, "proto", &json_of(|o| d.write_proto(o)), f[3]);
        }
        _ => {
            let body = hex(f[1]);
            let mut d = Duration::default();
            match (d.read_proto(&body), go_rejected(f)) {
                (Err(_), true) => {}
                (Err(e), false) => r.fail(n, kind, format!("rejected {}: {e:?}", show(&body))),
                (Ok(()), true) => r.fail(n, kind, format!("accepted {}", show(&body))),
                (Ok(()), false) => check_duration(r, n, kind, d, &f[2..]),
            }
        }
    }
}

/// `Type IntVal StrVal json proto`: all three fields of upstream's struct
/// (inactive ones included) and both encodings must match.
fn check_intstr(r: &mut Report, n: usize, kind: &str, v: &IntOrString, f: &[&str]) {
    expect_eq(r, n, kind, "Type", v.type_code(), int(f[0]));
    expect_eq(r, n, kind, "IntVal", i64::from(v.int_val()), int(f[1]));
    expect_bytes(r, n, kind, "StrVal", v.str_val_bytes(), f[2]);
    let mut j = Vec::new();
    match (v.write_json(&mut j), f[3]) {
        (Err(_), "!") => {}
        (Err(e), _) => r.fail(n, kind, format!("MarshalJSON failed: {e:?}")),
        (Ok(()), "!") => r.fail(n, kind, format!("MarshalJSON succeeded: {}", show(&j))),
        (Ok(()), want) => expect_bytes(r, n, kind, "json", &j, want),
    }
    expect_bytes(r, n, kind, "proto", &json_of(|o| v.write_proto(o)), f[4]);
}

fn intstr_line(r: &mut Report, n: usize, kind: &'static str, f: &[&str]) {
    let mut v = IntOrString::default();
    if kind == "intstrjson" {
        if json_input(r, n, kind, f, |raw| v.read_json(raw)) {
            check_intstr(r, n, kind, &v, &f[2..]);
        }
        return;
    }
    if kind == "intstrseq" {
        let raws: Vec<Vec<u8>> = f[1].split(',').map(hex).collect();
        let errs: Vec<&str> = f[2].split(',').collect();
        for (raw, want_err) in raws.iter().zip(&errs) {
            assert!(
                is_valid_json(raw),
                "line {n}: sequence inputs are valid JSON"
            );
            let failed = v.read_json(raw).is_err();
            expect_eq(r, n, kind, "decode error", failed, *want_err == "1");
        }
        check_intstr(r, n, kind, &v, &f[3..]);
        return;
    }
    let body = hex(f[1]);
    match (v.read_proto(&body), go_rejected(f)) {
        (Err(_), true) => {}
        (Err(e), false) => r.fail(n, kind, format!("rejected {}: {e:?}", show(&body))),
        (Ok(()), true) => r.fail(n, kind, format!("accepted {}", show(&body))),
        (Ok(()), false) => check_intstr(r, n, kind, &v, &f[2..]),
    }
}

fn any_line(r: &mut Report, n: usize, f: &[&str]) {
    let mut v = Any::default();
    if json_input(r, n, "any", f, |raw| v.read_json(raw)) {
        expect_bytes(r, n, "any", "json", &json_of(|o| v.write_json(o)), f[2]);
    }
}

/// `anydepth N`: upstream decoded N nested arrays as a struct field, i.e. at
/// depth N + 1 of the enclosing document.
fn any_depth(r: &mut Report, n: usize, f: &[&str]) {
    let depth = usize::try_from(int(f[1])).expect("depth") + 1;
    let mut raw = vec![b'['; depth];
    raw.resize(depth * 2, b']');
    let ok = is_valid_json(&raw) && Any::from_json(&raw).is_ok_and(|a| a.as_json() == raw);
    expect_eq(r, n, "anydepth", "accepted", ok, f[2] == "=");
}

/// Shared shape of `FieldsV1` / `RawExtension` lines: `json proto`.
trait RawLike: Default {
    fn read_json(&mut self, raw: &[u8]) -> Result<(), rk_api_meta::Error>;
    fn read_proto(&mut self, body: &[u8]) -> Result<(), rk_api_meta::Error>;
    fn json(&self) -> Result<Vec<u8>, rk_api_meta::Error>;
    fn proto(&self) -> Vec<u8>;
}

macro_rules! raw_like {
    ($t:ty) => {
        impl RawLike for $t {
            fn read_json(&mut self, raw: &[u8]) -> Result<(), rk_api_meta::Error> {
                <$t>::read_json(self, raw)
            }
            fn read_proto(&mut self, body: &[u8]) -> Result<(), rk_api_meta::Error> {
                <$t>::read_proto(self, body)
            }
            fn json(&self) -> Result<Vec<u8>, rk_api_meta::Error> {
                let mut v = Vec::new();
                self.write_json(&mut v)?;
                Ok(v)
            }
            fn proto(&self) -> Vec<u8> {
                json_of(|o| self.write_proto(o))
            }
        }
    };
}

raw_like!(FieldsV1);
raw_like!(RawExtension);

fn check_raw<T: RawLike>(r: &mut Report, n: usize, kind: &'static str, v: &T, f: &[&str]) {
    match (v.json(), f[0]) {
        (Err(e), want)
            if want != "!"
                && e.kind() == ErrorKind::Cbor
                && e.detail().starts_with("unsupported CBOR") =>
        {
            r.note("raw: CBOR time tag (re-rendered upstream, rejected here)");
        }
        (Err(_), "!") => {}
        (Err(e), _) => r.fail(n, kind, format!("MarshalJSON failed: {e:?}")),
        (Ok(j), "!") => r.fail(n, kind, format!("MarshalJSON succeeded: {}", show(&j))),
        (Ok(j), want) => expect_bytes(r, n, kind, "json", &j, want),
    }
    expect_bytes(r, n, kind, "proto", &v.proto(), f[1]);
}

fn raw_line<T: RawLike>(r: &mut Report, n: usize, kind: &'static str, f: &[&str]) {
    let mut v = T::default();
    if kind.ends_with("json") {
        if json_input(r, n, kind, f, |raw| v.read_json(raw)) {
            check_raw(r, n, kind, &v, &f[2..]);
        }
        return;
    }
    let body = hex(f[1]);
    match (v.read_proto(&body), go_rejected(f)) {
        (Err(_), true) => {}
        (Err(e), false) => r.fail(n, kind, format!("rejected {}: {e:?}", show(&body))),
        (Ok(()), true) => r.fail(n, kind, format!("accepted {}", show(&body))),
        (Ok(()), false) => check_raw(r, n, kind, &v, &f[2..]),
    }
}

fn utf8(field: &str) -> String {
    String::from_utf8(hex(field)).expect("UTF-8 field")
}

/// `status <builder> group resource name arg code reason message dgroup dkind dname`.
fn status_line(r: &mut Report, n: usize, f: &[&str]) {
    let (group, resource, name, arg) = (utf8(f[2]), utf8(f[3]), utf8(f[4]), utf8(f[5]));
    let gr = GroupResource::new(&group, &resource);
    let s = match f[1] {
        "notfound" => Status::not_found(gr, &name),
        "alreadyexists" => Status::already_exists(gr, &name),
        "conflict" => Status::conflict(gr, &name, &arg),
        "forbidden" => Status::forbidden(gr, &name, &arg),
        "methodnotallowed" => Status::method_not_allowed(gr, &arg),
        other => {
            r.fail(n, "status", format!("unknown status builder {other:?}"));
            return;
        }
    };
    let kind = "status";
    expect_eq(r, n, kind, "code", i64::from(s.code), int(f[6]));
    expect_bytes(r, n, kind, "reason", s.reason.as_bytes(), f[7]);
    expect_bytes(r, n, kind, "message", s.message.as_bytes(), f[8]);
    let d = s.details.as_deref().cloned().unwrap_or_default();
    expect_bytes(r, n, kind, "details.group", d.group.as_bytes(), f[9]);
    expect_bytes(r, n, kind, "details.kind", d.kind.as_bytes(), f[10]);
    expect_bytes(r, n, kind, "details.name", d.name.as_bytes(), f[11]);
}

/// `invalid group kind name N (field reason message)×N code reason message`.
fn invalid_line(r: &mut Report, n: usize, f: &[&str]) {
    let count = usize::try_from(int(f[4])).expect("cause count");
    let causes: Vec<StatusCause> = (0..count)
        .map(|i| StatusCause {
            field: utf8(f[5 + 3 * i]),
            reason: utf8(f[6 + 3 * i]),
            message: utf8(f[7 + 3 * i]),
        })
        .collect();
    let tail = &f[5 + 3 * count..];
    let s = Status::unprocessable(&utf8(f[1]), &utf8(f[2]), &utf8(f[3]), causes);
    expect_eq(r, n, "invalid", "code", i64::from(s.code), int(tail[0]));
    expect_bytes(r, n, "invalid", "reason", s.reason.as_bytes(), tail[1]);
    expect_bytes(r, n, "invalid", "message", s.message.as_bytes(), tail[2]);
}

fn group_version_line(r: &mut Report, n: usize, f: &[&str]) {
    let t = TypeMeta::new(&utf8(f[1]), "X");
    let (g, v) = t.group_version();
    expect_bytes(r, n, "groupversion", "group", g.as_bytes(), f[2]);
    expect_bytes(r, n, "groupversion", "version", v.as_bytes(), f[3]);
}

/// Whether `Status` messages escape `c` (Go `%q` of a non-printable rune).
fn escaped(c: char) -> bool {
    let name = c.to_string();
    let plain = format!("pods \"{name}\" not found");
    Status::not_found(GroupResource::new("", "pods"), &name).message != plain
}

/// `noprint lo hi`: every rune in `lo..=hi` (surrogates aside) is escaped,
/// the runes just outside the range are not.
fn noprint_line(r: &mut Report, n: usize, f: &[&str]) {
    let (lo, hi) = (int(f[1]), int(f[2]));
    let at = |v: i64| u32::try_from(v).ok().and_then(char::from_u32);
    for v in [lo, hi, lo + (hi - lo) / 2] {
        if let Some(c) = at(v) {
            expect_eq(
                r,
                n,
                "noprint",
                &format!("U+{v:04X} escaped"),
                escaped(c),
                true,
            );
        }
    }
    for v in [lo - 1, hi + 1] {
        if let Some(c) = at(v).filter(|&c| c != '"' && c != '\\') {
            expect_eq(
                r,
                n,
                "noprint",
                &format!("U+{v:04X} kept"),
                escaped(c),
                false,
            );
        }
    }
}

#[test]
fn wellknown_codecs_match_apimachinery_v0_38_0() {
    let mut r = Report::default();
    for (i, line) in GOLDEN.lines().enumerate() {
        let n = i + 1;
        let f: Vec<&str> = line.split('\t').collect();
        let kind: &'static str = match f[0] {
            "qty" => "qty",
            "qtyjson" => "qtyjson",
            "qtyproto" => "qtyproto",
            "qtyarith" => "qtyarith",
            "timejson" => "timejson",
            "timeunix" => "timeunix",
            "timeproto" => "timeproto",
            "microjson" => "microjson",
            "microunix" => "microunix",
            "microproto" => "microproto",
            "durjson" => "durjson",
            "durns" => "durns",
            "durproto" => "durproto",
            "intstrjson" => "intstrjson",
            "intstrproto" => "intstrproto",
            "intstrseq" => "intstrseq",
            "qtynull" => "qtynull",
            "status" => "status",
            "invalid" => "invalid",
            "groupversion" => "groupversion",
            "noprint" => "noprint",
            "any" => "any",
            "anydepth" => "anydepth",
            "fieldsjson" => "fieldsjson",
            "fieldsproto" => "fieldsproto",
            "rawextjson" => "rawextjson",
            "rawextproto" => "rawextproto",
            other => panic!("line {n}: unknown kind {other:?}"),
        };
        *r.lines.entry(kind).or_default() += 1;
        match kind {
            "qty" => quantity(&mut r, n, &f),
            "qtyjson" => quantity_json(&mut r, n, &f),
            "qtyproto" => quantity_proto(&mut r, n, &f),
            "qtyarith" => quantity_arith(&mut r, n, &f),
            "timejson" | "timeunix" | "timeproto" => instant_line::<Time>(&mut r, n, kind, &f),
            "microjson" | "microunix" | "microproto" => {
                instant_line::<MicroTime>(&mut r, n, kind, &f);
            }
            "durjson" | "durns" | "durproto" => duration_line(&mut r, n, kind, &f),
            "intstrjson" | "intstrproto" | "intstrseq" => intstr_line(&mut r, n, kind, &f),
            "qtynull" => quantity_null(&mut r, n, &f),
            "status" => status_line(&mut r, n, &f),
            "invalid" => invalid_line(&mut r, n, &f),
            "groupversion" => group_version_line(&mut r, n, &f),
            "noprint" => noprint_line(&mut r, n, &f),
            "any" => any_line(&mut r, n, &f),
            "anydepth" => any_depth(&mut r, n, &f),
            "fieldsjson" | "fieldsproto" => raw_line::<FieldsV1>(&mut r, n, kind, &f),
            _ => raw_line::<RawExtension>(&mut r, n, kind, &f),
        }
    }
    let total: usize = r.lines.values().sum();
    println!("go differential (apimachinery v0.38.0): {total} cases");
    for (k, c) in &r.lines {
        println!("  {k:<12} {c}");
    }
    for (k, c) in &r.notes {
        println!("  note: {c} x {k}");
    }
    assert!(total > 10_000, "golden corpus unexpectedly small: {total}");
    assert!(
        r.failures.is_empty(),
        "{} mismatches vs Go v0.38.0:\n{}",
        r.failures.len(),
        r.failures.join("\n")
    );
}
