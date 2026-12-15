//! Byte-exact upstream `pod-template-hash` (`controller.ComputeHash`).
//!
//! Upstream (`pkg/controller/controller_utils.go:1395-1407` at v1.37.3):
//!
//! ```go
//! hasher := fnv.New32a()
//! hashutil.DeepHashObject(hasher, *template) // fmt.Fprintf(h, "%v", dump.ForHash(t))
//! if collisionCount != nil {
//!     b := make([]byte, 8)
//!     binary.LittleEndian.PutUint32(b, uint32(*collisionCount))
//!     hasher.Write(b)
//! }
//! return rand.SafeEncodeString(fmt.Sprint(hasher.Sum32()))
//! ```
//!
//! `dump.ForHash` (`k8s.io/utils/dump/dump.go`) is go-spew's `%#v` with
//! `{Indent: " ", SortKeys, DisableMethods, SpewKeys,
//! DisablePointerAddresses, DisableCapacities}`. [`render`] reproduces that
//! output (`go-spew/spew/format.go`) for the `v1.PodTemplateSpec` type tree:
//!
//! * struct fields print `Name:(gotype)value`, separated by one space;
//!   slice elements and map keys/values print without their type;
//! * nil pointers / slices / maps print `<nil>`; a non-nil pointer prints
//!   `(*T)` then the pointee; strings print raw (unquoted);
//! * map keys are sorted by their string form.
//!
//! The Go field order, Go field names and Go type strings come from the
//! checked-in apigen IR (`apigen/ir/v1.37.3`), compiled into
//! [`spew_table`] (regenerated and drift-checked by
//! `template_hash::tests::spew_table_is_generated_from_apigen_ir`).
//!
//! The rendered value is the one upstream's kube-controller-manager really
//! hashes: its informers decode **protobuf**, so empty lists and maps arrive
//! as `nil`, every non-pointer `resource.Quantity` is `ParseQuantity` of its
//! `String()` (an absent one becomes `"0"`), and timestamps are rebuilt by
//! `time.Unix(..).Local()`. The input is the template's wire JSON, which
//! carries exactly the information the protobuf form does.
//!
//! * `metav1.Time` (`time_proto.go:74`): `time.Unix(p.Seconds, 0).Local()`
//!   drops sub-second nanos (`wall = 0`) and points `loc` at the initialised
//!   UTC `time.Local` (`time/zoneinfo_unix.go:68`).
//! * `managedFields[].fieldsV1` (`apimachinery/pkg/apis/meta/v1/helpers.go:297`):
//!   upstream preserves the raw bytes verbatim from [`rk_api_meta::FieldsV1::raw`].
//!
//! [`render`] first walks the typed struct directly (`typed`, through the
//! apigen `Message` field visitor, no JSON round trip) and falls back to the
//! wire-JSON render (`render_wire`, also the test oracle) for any value the
//! typed walk cannot show renders identically.

mod quantity;
#[rustfmt::skip]
mod spew_table;
#[cfg(test)]
mod tests;
mod typed;

use std::collections::VecDeque;

use rk_api_core::PodTemplateSpec;
use rk_api_meta::{FieldsV1, ObjectMeta, Time};
use serde_json::{Map, Value};

use crate::util::safe_encode_u32;

/// Go container shape of a field (IR `type.shape`).
#[derive(Clone, Copy)]
enum Shape {
    /// Plain value.
    Value,
    /// `*T`.
    Ptr,
    /// `[]T`.
    List,
    /// `map[string]T`.
    Map,
}

/// Element kind of a field (IR `type.kind`).
#[derive(Clone, Copy)]
enum Kind {
    /// Any string kind (`string`, `types.UID`, `v1.Protocol`, ...).
    Str,
    /// `bool`.
    Bool,
    /// Any signed integer.
    Int,
    /// `resource.Quantity`.
    Quantity,
    /// `intstr.IntOrString`.
    IntOrString,
    /// `metav1.Time`.
    Time,
    /// `metav1.FieldsV1`.
    FieldsV1,
    /// A struct.
    Msg(&'static Msg),
}

/// One Go struct field.
struct Field {
    /// Go field name.
    go: &'static str,
    /// JSON name (`""` for inline fields).
    json: &'static str,
    /// `reflect.Type.String()` of the field.
    go_type: &'static str,
    shape: Shape,
    kind: Kind,
    /// Embedded `json:",inline"` struct.
    inline: bool,
}

/// One Go struct type.
struct Msg {
    /// Fields in Go declaration order.
    fields: &'static [Field],
}

const NIL: &str = "<nil>";

/// Output sink for [`render`] (`String`) and [`compute_hash`] (streaming
/// [`Fnv32a`], avoiding the intermediate dump buffer allocation).
pub(super) trait SpewSink {
    fn push_str(&mut self, s: &str);
    fn push_ascii(&mut self, b: u8);
}

impl SpewSink for String {
    #[inline]
    fn push_str(&mut self, s: &str) {
        Self::push_str(self, s);
    }

    #[inline]
    fn push_ascii(&mut self, b: u8) {
        debug_assert!(b.is_ascii());
        Self::push(self, char::from(b));
    }
}

/// Streaming FNV-1a 32-bit hasher (`hash/fnv.New32a`, identical to
/// [`crate::util::fnv32a`]).
#[derive(Clone, Copy)]
struct Fnv32a(u32);

impl Fnv32a {
    const OFFSET_BASIS: u32 = 0x811c_9dc5;
    const PRIME: u32 = 0x0100_0193;

    const fn new() -> Self {
        Self(Self::OFFSET_BASIS)
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h ^= u32::from(b);
            h = h.wrapping_mul(Self::PRIME);
        }
        self.0 = h;
    }

    #[inline]
    fn write_byte(&mut self, b: u8) {
        self.0 = (self.0 ^ u32::from(b)).wrapping_mul(Self::PRIME);
    }

    const fn finish(self) -> u32 {
        self.0
    }
}

impl SpewSink for Fnv32a {
    #[inline]
    fn push_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    #[inline]
    fn push_ascii(&mut self, b: u8) {
        self.write_byte(b);
    }
}

/// Appends `n` in decimal to `out` without allocating (the spew dump prints
/// every integer and every `[]uint8` element, so `to_string()` here was one
/// heap allocation per formatted value).
pub(super) fn write_u64<W: SpewSink + ?Sized>(out: &mut W, mut n: u64) {
    let mut buf = [0_u8; 20];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        let digit = u8::try_from(n % 10).unwrap_or(0);
        n /= 10;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + digit;
        }
        if n == 0 {
            break;
        }
    }
    if let Some(bytes) = buf.get(pos..) {
        if let Ok(s) = core::str::from_utf8(bytes) {
            out.push_str(s);
        }
    }
}

/// Appends `v` in decimal to `out` without allocating.
pub(super) fn write_i64<W: SpewSink + ?Sized>(out: &mut W, v: i64) {
    if v < 0 {
        out.push_ascii(b'-');
    }
    write_u64(out, v.unsigned_abs());
}

/// Upstream `controller.ComputeHash(template, collisionCount)`.
#[must_use]
pub fn compute_hash(template: &PodTemplateSpec, collision_count: Option<i32>) -> String {
    let mut hasher = Fnv32a::new();
    if typed::render(template, &mut hasher).is_err() {
        hasher = Fnv32a::new();
        render_wire(template, &mut hasher);
    }
    // `binary.LittleEndian.PutUint32(make([]byte, 8), uint32(cc))`.
    if let Some(c) = collision_count {
        let [b0, b1, b2, b3] = c.to_le_bytes();
        hasher.write_bytes(&[b0, b1, b2, b3, 0, 0, 0, 0]);
    }
    safe_encode_u32(hasher.finish())
}

/// Collects non-empty `FieldsV1::raw()` byte slices from `template` in exact
/// Go struct traversal order (`metadata.managedFields`, then
/// `spec.volumes[*].ephemeral.volumeClaimTemplate.metadata.managedFields`).
fn collect_fields_v1_raws(template: &PodTemplateSpec) -> VecDeque<&[u8]> {
    fn push_meta<'a>(meta: &'a ObjectMeta, out: &mut VecDeque<&'a [u8]>) {
        for entry in &meta.managed_fields {
            if let Some(raw) = entry
                .fields_v1
                .as_ref()
                .map(FieldsV1::raw)
                .filter(|r| !r.is_empty())
            {
                out.push_back(raw);
            }
        }
    }
    let mut out = VecDeque::new();
    push_meta(&template.metadata, &mut out);
    for vol in &template.spec.volumes {
        if let Some(vct) = vol
            .volume_source
            .ephemeral
            .as_deref()
            .and_then(|e| e.volume_claim_template.as_deref())
        {
            push_meta(&vct.metadata, &mut out);
        }
    }
    out
}

/// Appends upstream `dump.ForHash(*template)` for `template` to `out`.
pub fn render(template: &PodTemplateSpec, out: &mut String) {
    let start = out.len();
    if typed::render(template, out).is_err() {
        out.truncate(start);
        render_wire(template, out);
    }
}

/// [`render`] through the template's wire JSON: the fallback for values the
/// typed walk bails on, and the oracle its tests compare against.
fn render_wire<W: SpewSink + ?Sized>(template: &PodTemplateSpec, out: &mut W) {
    let mut wire = Vec::new();
    let value: Option<Value> = rk_wire::encode_json(template, &mut wire)
        .ok()
        .and_then(|()| serde_json::from_slice(&wire).ok());
    let mut fields_v1_raws = collect_fields_v1_raws(template);
    render_json(value.as_ref(), &mut fields_v1_raws, out);
}

/// [`render`] over the template's wire JSON and preserved `FieldsV1::raw()` bytes.
fn render_json<W: SpewSink + ?Sized>(
    template: Option<&Value>,
    fields_v1_raws: &mut VecDeque<&[u8]>,
    out: &mut W,
) {
    out.push_str("(v1.PodTemplateSpec)");
    write_struct(
        out,
        &spew_table::CORE_V1_POD_TEMPLATE_SPEC,
        template.and_then(Value::as_object),
        fields_v1_raws,
    );
}

fn write_struct<W: SpewSink + ?Sized>(
    out: &mut W,
    msg: &Msg,
    obj: Option<&Map<String, Value>>,
    fields_v1_raws: &mut VecDeque<&[u8]>,
) {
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
        if f.inline {
            // Embedded struct: its JSON members live in the parent object.
            if let Kind::Msg(m) = f.kind {
                write_struct(out, m, obj, fields_v1_raws);
            }
            continue;
        }
        let v = obj.and_then(|o| o.get(f.json)).filter(|v| !v.is_null());
        write_field(out, f, v, fields_v1_raws);
    }
    out.push_ascii(b'}');
}

/// The field's value after its `(type)` prefix.
fn write_field<W: SpewSink + ?Sized>(
    out: &mut W,
    f: &Field,
    v: Option<&Value>,
    fields_v1_raws: &mut VecDeque<&[u8]>,
) {
    match f.shape {
        Shape::Value => write_bare(out, f.kind, v, fields_v1_raws),
        Shape::Ptr => match v {
            None => out.push_str(NIL),
            Some(v) => write_bare(out, f.kind, Some(v), fields_v1_raws),
        },
        // Protobuf decoding never yields an empty non-nil list or map.
        Shape::List => match v.and_then(Value::as_array).filter(|a| !a.is_empty()) {
            None => out.push_str(NIL),
            Some(items) => {
                out.push_ascii(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_ascii(b' ');
                    }
                    write_bare(
                        out,
                        f.kind,
                        Some(item).filter(|v| !v.is_null()),
                        fields_v1_raws,
                    );
                }
                out.push_ascii(b']');
            }
        },
        Shape::Map => match v.and_then(Value::as_object).filter(|m| !m.is_empty()) {
            None => out.push_str(NIL),
            Some(map) => {
                // go-spew `SortKeys` order without a collect + sort:
                // `serde_json::Map` is a `BTreeMap<String, Value>`, which
                // iterates in ascending byte order of its keys, as long as
                // serde_json's `preserve_order` feature is OFF in the build
                // graph. `cargo xtask dep-lint` bans that feature workspace-
                // wide (`Adr020SerdeJsonPreserveOrder`) and
                // `tests::serde_json_map_iterates_in_byte_order` pins it.
                debug_assert!(keys_ascending(map), "serde_json preserve_order is on");
                out.push_str("map[");
                for (i, (k, val)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_ascii(b' ');
                    }
                    out.push_str(k);
                    out.push_ascii(b':');
                    write_bare(
                        out,
                        f.kind,
                        Some(val).filter(|v| !v.is_null()),
                        fields_v1_raws,
                    );
                }
                out.push_ascii(b']');
            }
        },
    }
}

/// `true` when `map` iterates in strictly ascending byte order of its keys
/// (go-spew's `SortKeys` order for `map[string]T`).
fn keys_ascending(map: &Map<String, Value>) -> bool {
    map.keys()
        .zip(map.keys().skip(1))
        .all(|(a, b)| a.as_bytes() < b.as_bytes())
}

/// A value without its type prefix (`None` = Go zero value).
fn write_bare<W: SpewSink + ?Sized>(
    out: &mut W,
    kind: Kind,
    v: Option<&Value>,
    fields_v1_raws: &mut VecDeque<&[u8]>,
) {
    match kind {
        Kind::Str => out.push_str(v.and_then(Value::as_str).unwrap_or_default()),
        Kind::Bool => out.push_str(if v.and_then(Value::as_bool).unwrap_or(false) {
            "true"
        } else {
            "false"
        }),
        Kind::Int => write_i64(out, v.and_then(Value::as_i64).unwrap_or(0)),
        Kind::Msg(m) => write_struct(out, m, v.and_then(Value::as_object), fields_v1_raws),
        // A non-pointer quantity always crosses protobuf as `String()`, which
        // is "0" for the zero value.
        Kind::Quantity => match v {
            Some(Value::String(s)) => quantity::write(out, s),
            Some(Value::Number(n)) => quantity::write(out, &n.to_string()),
            _ => quantity::write(out, "0"),
        },
        Kind::IntOrString => {
            let (is_str, int_val, str_val) = match v {
                Some(Value::String(s)) => (true, 0, s.as_str()),
                Some(n) => (false, n.as_i64().unwrap_or(0), ""),
                None => (false, 0, ""),
            };
            write_int_or_string(out, is_str, int_val, str_val);
        }
        Kind::Time => write_time(out, v.and_then(Value::as_str)),
        Kind::FieldsV1 => {
            out.push_str("{Raw:([]uint8)");
            let fallback;
            let raw_bytes: Option<&[u8]> = if let Some(raw) = fields_v1_raws.pop_front() {
                Some(raw)
            } else {
                fallback = v.and_then(|v| serde_json::to_vec(v).ok());
                fallback.as_deref()
            };
            match raw_bytes {
                None => out.push_str(NIL),
                Some(raw) => {
                    out.push_ascii(b'[');
                    for (i, b) in raw.iter().enumerate() {
                        if i > 0 {
                            out.push_ascii(b' ');
                        }
                        write_u64(out, u64::from(*b));
                    }
                    out.push_ascii(b']');
                }
            }
            out.push_ascii(b'}');
        }
    }
}

/// `intstr.IntOrString` as `{Type IntVal StrVal}` (`Type` 1 = String).
fn write_int_or_string<W: SpewSink + ?Sized>(
    out: &mut W,
    is_str: bool,
    int_val: i64,
    str_val: &str,
) {
    out.push_str("{Type:(intstr.Type)");
    out.push_str(if is_str { "1" } else { "0" });
    out.push_str(" IntVal:(int32)");
    write_i64(out, int_val);
    out.push_str(" StrVal:(string)");
    out.push_str(str_val);
    out.push_ascii(b'}');
}

/// `metav1.Time` as decoded from protobuf (`time_proto.go:74` `Unmarshal`):
/// the zero time for an absent value, else
/// `time.Unix(sec, int64(0)).Local()` = `{wall: 0, ext: sec + 62135596800,
/// loc: &localLoc}` where `localLoc` is initialised to UTC (`name: "UTC"`,
/// `time/zoneinfo_unix.go:68`).
fn write_time<W: SpewSink + ?Sized>(out: &mut W, rfc3339: Option<&str>) {
    let t = rfc3339
        .and_then(|s| Time::parse(s).ok())
        .filter(|t| !t.is_zero());
    write_time_secs(out, t.map(|t| t.unix_seconds()));
}

/// [`write_time`] from a non-zero time's Unix seconds (`None` = zero time).
fn write_time_secs<W: SpewSink + ?Sized>(out: &mut W, unix_secs: Option<i64>) {
    out.push_str("{Time:(time.Time){wall:(uint64)");
    match unix_secs {
        None => out.push_str("0 ext:(int64)0 loc:(*time.Location)<nil>}}"),
        Some(secs) => {
            out.push_str("0 ext:(int64)");
            write_i64(out, secs.saturating_add(62_135_596_800));
            out.push_str(
                " loc:(*time.Location){name:(string)UTC zone:([]time.zone)<nil> \
                 tx:([]time.zoneTrans)<nil> extend:(string) cacheStart:(int64)0 \
                 cacheEnd:(int64)0 cacheZone:(*time.zone)<nil>}}}",
            );
        }
    }
}
