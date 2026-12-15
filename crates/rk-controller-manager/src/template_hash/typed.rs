//! Typed `dump.ForHash` render (G2): walks the generated `PodTemplateSpec`
//! through the apigen [`Message`] field visitor instead of encoding it to
//! wire JSON and re-parsing that into a `serde_json::Value` tree.
//!
//! The spew table ([`super::spew_table`]) and the generated `FIELDS` rows
//! are both emitted from the same apigen IR in Go declaration order, so spew
//! field `i` is visitor field `i` (checked for every reachable message by
//! `tests::typed_layout_matches_spew_table`; the field count is re-checked
//! here at run time).
//!
//! The output must equal [`super::render_wire`] byte for byte. Every value is
//! rendered exactly as the wire path renders its JSON form (the wire encoder
//! omits only zero values, and the wire path renders an absent member as the
//! zero value). Whenever that cannot be shown locally the walk returns
//! [`Bail`] and the caller re-renders through the wire path:
//!
//! * any `FieldsV1` (raw-byte queue, raw JSON that may fail to encode);
//! * a `Time` outside years 0001..=9999 (RFC 3339 round trip), or a `*Time`
//!   at the zero second (`null` vs `"0001-01-01T00:00:00Z"`);
//! * a `Quantity` whose text is not plain `[0-9A-Za-z+-.]` (it is written
//!   unescaped) or that is numerically zero but not `"0"` (`omitzero`);
//! * an `IntOrString` with an unknown type or non-UTF-8 string (encode error
//!   or lossy re-encoding);
//! * any storage shape the spew field does not describe.

use std::collections::BTreeMap;

use rk_api_core::PodTemplateSpec;
use rk_api_meta::WellKnownRef;
use rk_api_meta::schema::{FieldVisitor, Message, Value, ValueVisitor, WellKnown};
use rk_api_meta::wellknown::{GO_ZERO_TIME_SECS, IntOrString, Quantity, Time};

use super::{Field, Kind, Msg, NIL, Shape, SpewSink, quantity, spew_table};
use super::{write_i64, write_int_or_string, write_time_secs};

/// The typed walk cannot show its output equals the wire-JSON render.
#[derive(Debug)]
pub(super) struct Bail;

type Typed = Result<(), Bail>;

/// `9999-12-31T23:59:59Z`: the last second with a four-digit RFC 3339 year.
const MAX_RFC3339_SECS: i64 = 253_402_300_799;

/// Appends `dump.ForHash(*template)` to `out`. On [`Bail`], `out` holds a
/// partial render the caller must discard/truncate.
pub(super) fn render<W: SpewSink + ?Sized>(template: &PodTemplateSpec, out: &mut W) -> Typed {
    out.push_str("(v1.PodTemplateSpec)");
    write_msg(out, &spew_table::CORE_V1_POD_TEMPLATE_SPEC, template)
}

/// A struct value: `{Name:(type)value ...}`.
fn write_msg<M: Message, W: SpewSink + ?Sized>(out: &mut W, msg: &'static Msg, m: &M) -> Typed {
    if usize::from(M::FIELD_COUNT) != msg.fields.len() {
        return Err(Bail);
    }
    out.push_ascii(b'{');
    for (i, f) in msg.fields.iter().enumerate() {
        if i > 0 {
            out.push_ascii(b' ');
        }
        out.push_str(f.go);
        out.push_ascii(b':');
        out.push_ascii(b'(');
        out.push_str(f.go_type);
        out.push_ascii(b')');
        let idx = u8::try_from(i).map_err(|_e| Bail)?;
        let mut fr = FieldRender {
            out: &mut *out,
            field: f,
            res: Err(Bail),
        };
        if !m.visit_field(idx, &mut fr) {
            return Err(Bail);
        }
        fr.res?;
    }
    out.push_ascii(b'}');
    Ok(())
}

/// Renders the visited field as `field` describes it.
struct FieldRender<'o, W: SpewSink + ?Sized> {
    out: &'o mut W,
    field: &'static Field,
    res: Typed,
}

impl<W: SpewSink + ?Sized> FieldVisitor for FieldRender<'_, W> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        let f = self.field;
        self.res = if f.inline {
            // The wire path renders an embedded struct from the parent's
            // members, i.e. exactly as a plain struct value.
            match f.kind {
                Kind::Msg(_) => render_value(self.out, f.kind, Mode::Bare, value),
                _ => Err(Bail),
            }
        } else {
            let mode = match f.shape {
                Shape::Value => Mode::Bare,
                Shape::Ptr => Mode::Ptr,
                Shape::List => Mode::List,
                Shape::Map => Mode::Map,
            };
            render_value(self.out, f.kind, mode, value)
        };
    }
}

/// Where the visited value sits in its field's Go shape.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A plain value (struct field, list item, map value).
    Bare,
    /// The pointee of a non-nil `*T`.
    Pointee,
    /// A `*T` field (`Option<T>`).
    Ptr,
    /// A `[]T` field (`Vec<T>`, or nullable `Option<Vec<T>>`).
    List,
    /// The `Some` of a nullable list.
    ListInner,
    /// A `map[string]T` field (`BTreeMap`, or nullable `Option<BTreeMap>`).
    Map,
    /// The `Some` of a nullable map.
    MapInner,
}

fn render_value<T: Value, W: SpewSink + ?Sized>(
    out: &mut W,
    kind: Kind,
    mode: Mode,
    value: &T,
) -> Typed {
    let mut r = Render {
        out,
        kind,
        mode,
        res: Err(Bail),
    };
    value.accept(&mut r);
    r.res
}

/// One value of spew kind `kind`; any storage the kind and mode do not
/// expect leaves `res` at [`Bail`].
struct Render<'o, W: SpewSink + ?Sized> {
    out: &'o mut W,
    kind: Kind,
    mode: Mode,
    res: Typed,
}

impl<W: SpewSink + ?Sized> Render<'_, W> {
    fn bare(&self) -> bool {
        matches!(self.mode, Mode::Bare | Mode::Pointee)
    }

    fn int(&mut self, v: i64) {
        if self.bare() && matches!(self.kind, Kind::Int) {
            write_i64(self.out, v);
            self.res = Ok(());
        }
    }
}

impl<W: SpewSink + ?Sized> ValueVisitor for Render<'_, W> {
    fn bool(&mut self, v: bool) {
        if self.bare() && matches!(self.kind, Kind::Bool) {
            self.out.push_str(if v { "true" } else { "false" });
            self.res = Ok(());
        }
    }

    fn i32(&mut self, v: i32) {
        self.int(i64::from(v));
    }

    fn i64(&mut self, v: i64) {
        self.int(v);
    }

    fn u32(&mut self, _: u32) {}

    fn u64(&mut self, _: u64) {}

    fn f64(&mut self, _: f64) {}

    fn str(&mut self, v: &str) {
        if self.bare() && matches!(self.kind, Kind::Str) {
            self.out.push_str(v);
            self.res = Ok(());
        }
    }

    fn bytes(&mut self, _: &[u8]) {}

    fn well_known<K: WellKnown>(&mut self, v: &K) {
        if !self.bare() {
            return;
        }
        self.res = match (self.kind, WellKnownRef::of(v)) {
            (Kind::Quantity, Some(WellKnownRef::Quantity(q))) => write_quantity(self.out, q),
            (Kind::IntOrString, Some(WellKnownRef::IntOrString(x))) => {
                write_int_or_string_typed(self.out, x)
            }
            (Kind::Time, Some(WellKnownRef::Time(t))) => {
                write_time(self.out, t, self.mode == Mode::Pointee)
            }
            _ => Err(Bail),
        };
    }

    fn message<M: Message>(&mut self, v: &M) {
        if let (true, Kind::Msg(msg)) = (self.bare(), self.kind) {
            self.res = write_msg(self.out, msg, v);
        }
    }

    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        let inner = match self.mode {
            Mode::Ptr => Mode::Pointee,
            Mode::List => Mode::ListInner,
            Mode::Map => Mode::MapInner,
            Mode::Bare | Mode::Pointee | Mode::ListInner | Mode::MapInner => return,
        };
        self.res = match v {
            // Nil pointer / nil slice / nil map (absent on the wire).
            None => {
                self.out.push_str(NIL);
                Ok(())
            }
            Some(x) => render_value(self.out, self.kind, inner, x),
        };
    }

    fn list<T: Value + Default>(&mut self, items: &[T]) {
        if !matches!(self.mode, Mode::List | Mode::ListInner) {
            return;
        }
        // Protobuf decoding never yields an empty non-nil list.
        if items.is_empty() {
            self.out.push_str(NIL);
            self.res = Ok(());
            return;
        }
        self.out.push_ascii(b'[');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.out.push_ascii(b' ');
            }
            if let Err(b) = render_value(self.out, self.kind, Mode::Bare, item) {
                self.res = Err(b);
                return;
            }
        }
        self.out.push_ascii(b']');
        self.res = Ok(());
    }

    fn map<T: Value + Default>(&mut self, m: &BTreeMap<String, T>) {
        if !matches!(self.mode, Mode::Map | Mode::MapInner) {
            return;
        }
        // Protobuf decoding never yields an empty non-nil map.
        if m.is_empty() {
            self.out.push_str(NIL);
            self.res = Ok(());
            return;
        }
        // `BTreeMap<String, _>` iterates in byte order: the wire path's sort.
        self.out.push_str("map[");
        for (i, (k, val)) in m.iter().enumerate() {
            if i > 0 {
                self.out.push_ascii(b' ');
            }
            self.out.push_str(k);
            self.out.push_ascii(b':');
            if let Err(b) = render_value(self.out, self.kind, Mode::Bare, val) {
                self.res = Err(b);
                return;
            }
        }
        self.out.push_ascii(b']');
        self.res = Ok(());
    }
}

/// `Quantity::write_json` emits `"` + `as_str()` + `"` unescaped; the wire
/// path renders that text, or `"0"` when `omitzero` dropped a zero value.
fn write_quantity<W: SpewSink + ?Sized>(out: &mut W, q: &Quantity) -> Typed {
    let s = q.as_str();
    let plain = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !plain || (q.is_zero() && s != "0") {
        return Err(Bail);
    }
    quantity::write(out, s);
    Ok(())
}

/// `IntOrString::write_json`: a JSON number for `Int`, a JSON string for
/// `String` (exact for UTF-8 `StrVal`), an encode error otherwise.
fn write_int_or_string_typed<W: SpewSink + ?Sized>(out: &mut W, x: &IntOrString) -> Typed {
    match x.type_code() {
        0 => write_int_or_string(out, false, i64::from(x.int_val()), ""),
        1 => {
            let s = core::str::from_utf8(x.str_val_bytes()).map_err(|_e| Bail)?;
            write_int_or_string(out, true, 0, s);
        }
        _ => return Err(Bail),
    }
    Ok(())
}

/// `metav1.Time` as the wire path reads it back: JSON `null` (zero) or the
/// RFC 3339 seconds (`time.Unix(sec, 0)`).
fn write_time<W: SpewSink + ?Sized>(out: &mut W, t: &Time, pointee: bool) -> Typed {
    let secs = t.unix_seconds();
    if secs == GO_ZERO_TIME_SECS {
        // Zero (`null`) and sub-second-only (`"0001-01-01T00:00:00Z"`) both
        // read back as the zero time, but a pointer to them renders `<nil>`
        // in the first case and the zero struct in the second.
        if pointee {
            return Err(Bail);
        }
        write_time_secs(out, None);
        return Ok(());
    }
    if !(GO_ZERO_TIME_SECS..=MAX_RFC3339_SECS).contains(&secs) {
        return Err(Bail);
    }
    write_time_secs(out, Some(secs));
    Ok(())
}
