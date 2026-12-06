//! RFC 7231 content negotiation (`k8s.io/apiserver/pkg/endpoints/handlers/negotiation`).
//!
//! * [`negotiate_output`]: `Accept` -> served [`WireFormat`] plus the
//!   `as=Table|PartialObjectMetadata|PartialObjectMetadataList;g=meta.k8s.io;v=v1`
//!   transform, `stream=watch` and `pretty=1` parameters, or a 406
//!   [`WireErrorKind::NotAcceptable`] listing the served media types.
//! * [`negotiate_input`]: request `Content-Type` -> [`WireFormat`], or a 415
//!   [`WireErrorKind::UnsupportedMediaType`].
//! * [`negotiate_patch`]: patch `Content-Type` -> [`PatchType`].
//!
//! Clause ordering follows `goautoneg.ParseAccept` (q descending, then
//! `type/subtype` > `type/*` > `*/*`), stable for ties so the header order
//! decides; served formats are tried in server preference order for every
//! clause like `NegotiateMediaTypeOptions`.
//!
//! Following RFC 7231 §5.3.2 each served media type takes its **effective
//! quality** from the most specific plain (non-`as=`) range that matches it
//! (`type/subtype` > `type/*` > `*/*`, header order among equals): with
//! `*/*;q=1, application/json;q=0.1` JSON is worth 0.1 and protobuf 1.0, so
//! protobuf wins. A range with `q=0` never matches, and because it governs
//! its media types it also excludes them from every less specific range
//! (`application/json;q=0, */*` never answers JSON) — including wildcard
//! `as=` transform clauses. Transform clauses (`as=` / `g=` / `v=`) describe
//! a different representation and carry their own quality, governed the same
//! way among clauses requesting the same transform
//! (`application/json;as=Table;g=meta.k8s.io;v=v1;q=0` excludes JSON from
//! `*/*;as=Table;g=meta.k8s.io;v=v1`). A clause whose parameters a format
//! cannot honour (`stream=unknown`, a disallowed transform) governs nothing,
//! so it never shadows a later usable clause. Negotiating a well-formed
//! header performs no heap allocation (at most [`MAX_ACCEPT_CLAUSES`] are
//! examined).
//!
//! Response `Content-Type`s follow upstream exactly: the serializer's base
//! media type (transforms such as `as=Table` are *not* echoed, like
//! `WriteObjectNegotiated`), plus `;stream=watch` for non-JSON watch streams
//! (`serveWatch`).

use crate::error::{WireError, WireErrorKind, err};

/// `application/json`.
pub const MEDIA_TYPE_JSON: &str = "application/json";
/// `application/yaml`.
pub const MEDIA_TYPE_YAML: &str = "application/yaml";
/// `application/vnd.kubernetes.protobuf`.
pub const MEDIA_TYPE_PROTOBUF: &str = "application/vnd.kubernetes.protobuf";
/// `application/cbor`.
pub const MEDIA_TYPE_CBOR: &str = "application/cbor";
/// `Content-Type` of a protobuf watch stream.
pub const MEDIA_TYPE_PROTOBUF_WATCH: &str = "application/vnd.kubernetes.protobuf;stream=watch";
/// `Content-Type` of a CBOR watch stream.
pub const MEDIA_TYPE_CBOR_WATCH: &str = "application/cbor;stream=watch";
/// `application/json-patch+json` (RFC 6902).
pub const MEDIA_TYPE_JSON_PATCH: &str = "application/json-patch+json";
/// `application/merge-patch+json` (RFC 7386).
pub const MEDIA_TYPE_MERGE_PATCH: &str = "application/merge-patch+json";
/// `application/strategic-merge-patch+json`.
pub const MEDIA_TYPE_STRATEGIC_MERGE_PATCH: &str = "application/strategic-merge-patch+json";
/// `application/apply-patch+yaml` (server-side apply).
pub const MEDIA_TYPE_APPLY_PATCH_YAML: &str = "application/apply-patch+yaml";
/// `application/apply-patch+cbor` (server-side apply, CBOR).
pub const MEDIA_TYPE_APPLY_PATCH_CBOR: &str = "application/apply-patch+cbor";

/// Maximum number of `Accept` clauses examined (later ones are ignored).
pub const MAX_ACCEPT_CLAUSES: usize = 32;

/// Maximum number of distinct `Content-Type` parameter names
/// [`negotiate_input`] accepts; more is a 415. Real `Content-Type` values
/// carry 0-5 parameters; the cap bounds duplicate detection to a fixed
/// stack table (no allocation, no quadratic rescan). Equal repeats of an
/// already-seen name do not consume a slot.
pub const MAX_MEDIA_PARAMS: usize = 32;

/// A serialization the apiserver can speak.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WireFormat {
    /// `application/json`.
    #[default]
    Json,
    /// `application/yaml` (recognized; served only when enabled).
    Yaml,
    /// `application/vnd.kubernetes.protobuf` (`k8s\0` envelope).
    Protobuf,
    /// `application/cbor` (recognized; served only when enabled).
    Cbor,
}

impl WireFormat {
    /// All formats in upstream server preference order.
    pub const ALL: [Self; 4] = [Self::Json, Self::Yaml, Self::Protobuf, Self::Cbor];

    /// The media type.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Json => MEDIA_TYPE_JSON,
            Self::Yaml => MEDIA_TYPE_YAML,
            Self::Protobuf => MEDIA_TYPE_PROTOBUF,
            Self::Cbor => MEDIA_TYPE_CBOR,
        }
    }

    const fn subtype(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Protobuf => "vnd.kubernetes.protobuf",
            Self::Cbor => "cbor",
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Json => 1,
            Self::Yaml => 2,
            Self::Protobuf => 4,
            Self::Cbor => 8,
        }
    }

    /// Whether watch streaming is defined for the format (YAML has no
    /// stream serializer upstream).
    #[must_use]
    pub const fn streams(self) -> bool {
        !matches!(self, Self::Yaml)
    }
}

/// The set of formats an endpoint serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServedFormats(u8);

const _: () = assert!(core::mem::size_of::<ServedFormats>() == 1);

impl ServedFormats {
    /// JSON and protobuf: what this kernel can encode and decode.
    pub const DEFAULT: Self = Self(1 | 4);
    /// JSON only (CRDs and other JSON-only endpoints).
    pub const JSON_ONLY: Self = Self(1);

    /// Adds `f`.
    #[must_use]
    pub const fn with(self, f: WireFormat) -> Self {
        Self(self.0 | f.bit())
    }

    /// Whether `f` is served.
    #[must_use]
    pub const fn contains(self, f: WireFormat) -> bool {
        self.0 & f.bit() != 0
    }

    /// Served formats in server preference order.
    pub fn iter(self) -> impl Iterator<Item = WireFormat> {
        WireFormat::ALL
            .into_iter()
            .filter(move |f| self.contains(*f))
    }

    #[cold]
    #[inline(never)]
    fn media_types(self) -> Vec<&'static str> {
        self.iter().map(WireFormat::media_type).collect()
    }
}

impl Default for ServedFormats {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Response object transformation requested through `as=`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Target {
    /// The object itself.
    #[default]
    Object,
    /// `as=Table`.
    Table,
    /// `as=PartialObjectMetadata`.
    PartialObjectMetadata,
    /// `as=PartialObjectMetadataList`.
    PartialObjectMetadataList,
}

impl Target {
    /// The `kind` of the transformed object (`""` for [`Target::Object`]).
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Object => "",
            Self::Table => "Table",
            Self::PartialObjectMetadata => "PartialObjectMetadata",
            Self::PartialObjectMetadataList => "PartialObjectMetadataList",
        }
    }
}

/// `meta.k8s.io` version of a transform target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MetaVersion {
    /// `meta.k8s.io/v1`.
    #[default]
    V1,
    /// `meta.k8s.io/v1beta1` (deprecated, still negotiable).
    V1Beta1,
}

impl MetaVersion {
    /// `apiVersion` string.
    #[must_use]
    pub const fn api_version(self) -> &'static str {
        match self {
            Self::V1 => "meta.k8s.io/v1",
            Self::V1Beta1 => "meta.k8s.io/v1beta1",
        }
    }

    const fn version(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V1Beta1 => "v1beta1",
        }
    }
}

/// The verb shape of the endpoint being negotiated (transform restrictions).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EndpointKind {
    /// Single-object read (`get`).
    #[default]
    Get,
    /// Collection read (`list`).
    List,
    /// Watch stream.
    Watch,
    /// Anything else (writes answer with the object; no transforms).
    Other,
}

/// Endpoint restrictions for [`negotiate_output`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NegotiationContext {
    /// Served formats.
    pub served: ServedFormats,
    /// Endpoint shape.
    pub endpoint: EndpointKind,
    /// Whether the resource has a table convertor (`as=Table`).
    pub tables: bool,
}

const _: () = assert!(core::mem::size_of::<NegotiationContext>() <= 4);

/// Outcome of output negotiation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Negotiated {
    /// Response serialization.
    pub format: WireFormat,
    /// Requested transformation.
    pub target: Target,
    /// `meta.k8s.io` version of the transformation.
    pub meta_version: MetaVersion,
    flags: u8,
}

const _: () = assert!(core::mem::size_of::<Negotiated>() <= 4);

const N_PRETTY: u8 = 1;
const N_STREAM: u8 = 2;
const N_WATCH: u8 = 4;

impl Negotiated {
    /// `pretty=1` media type parameter.
    #[must_use]
    pub const fn pretty(&self) -> bool {
        self.flags & N_PRETTY != 0
    }

    /// `stream=watch` media type parameter.
    #[must_use]
    pub const fn stream_watch(&self) -> bool {
        self.flags & N_STREAM != 0
    }

    /// Whether this negotiation is for a watch stream
    /// ([`EndpointKind::Watch`]).
    #[must_use]
    pub const fn watch(&self) -> bool {
        self.flags & N_WATCH != 0
    }

    /// The `meta.k8s.io` version string of the transform (`v1` / `v1beta1`).
    #[must_use]
    pub const fn meta_version_str(&self) -> &'static str {
        self.meta_version.version()
    }

    /// Response `Content-Type`, exactly as upstream writes it:
    ///
    /// * the serializer's base media type, even for `as=Table` /
    ///   `PartialObjectMetadata(List)` transforms (`WriteObjectNegotiated`
    ///   writes `serializer.MediaType`, so a Table answers `application/json`);
    /// * watch streams (`serveWatch`) append `;stream=watch` to every media
    ///   type except `application/json`
    ///   (`application/vnd.kubernetes.protobuf;stream=watch`).
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        match (self.watch(), self.format) {
            (true, WireFormat::Protobuf) => MEDIA_TYPE_PROTOBUF_WATCH,
            (true, WireFormat::Cbor) => MEDIA_TYPE_CBOR_WATCH,
            _ => self.format.media_type(),
        }
    }

    /// Appends [`Negotiated::content_type`].
    pub fn write_content_type(&self, out: &mut String) {
        out.push_str(self.content_type());
    }
}

/// One parsed `Accept` clause (byte range into the header).
#[derive(Clone, Copy, Default)]
struct Clause {
    start: u32,
    end: u32,
    q: u16,
    spec: u8,
    /// Carries `as=` / `g=` / `v=` transform parameters.
    xform: bool,
}

fn trim(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Splits `type/subtype` (lower-case comparisons happen later).
fn split_range(r: &str) -> Option<(&str, &str)> {
    let (t, s) = trim(r).split_once('/')?;
    let (t, s) = (trim(t), trim(s));
    (!t.is_empty() && !s.is_empty()).then_some((t, s))
}

/// RFC 7231 `qvalue` in thousandths; malformed values read as 0 like
/// `goautoneg` (`strconv.ParseFloat` failure).
fn parse_q(v: &str) -> u16 {
    let v = trim(v);
    let (int, frac) = v.split_once('.').unwrap_or((v, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    let mut milli: u16 = 0;
    for (i, b) in frac.bytes().enumerate() {
        let scale: u16 = match i {
            0 => 100,
            1 => 10,
            _ => 1,
        };
        milli += u16::from(b - b'0') * scale;
    }
    match int {
        "0" => milli,
        "1" if milli == 0 => 1000,
        _ => 0,
    }
}

/// Splits `s` on `sep` bytes **outside** RFC 9110 §5.6.4 quoted strings
/// (`"…"`, with `\X` quoted-pairs), zero-alloc.
fn split_unquoted(s: &str, sep: u8) -> impl Iterator<Item = &str> {
    let mut rest = Some(s);
    core::iter::from_fn(move || {
        let cur = rest?;
        let (mut quoted, mut escaped) = (false, false);
        let end = cur.bytes().position(|b| {
            if escaped {
                escaped = false;
            } else if quoted && b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = !quoted;
            } else if !quoted && b == sep {
                return true;
            }
            false
        });
        match end {
            Some(i) => {
                rest = cur.get(i + 1..);
                cur.get(..i)
            }
            None => {
                rest = None;
                Some(cur)
            }
        }
    })
}

/// An `Accept` parameter value (token or quoted-string body), compared
/// zero-alloc with RFC 9110 §5.6.4 quoted-pair decoding (`\X` -> `X`).
#[derive(Clone, Copy, Default)]
struct AcceptVal<'a> {
    raw: &'a str,
    quoted: bool,
}

impl<'a> AcceptVal<'a> {
    fn parse(v: &'a str) -> Self {
        let v = trim(v);
        match v.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
            Some(inner) => Self {
                raw: inner,
                quoted: true,
            },
            None => Self {
                raw: v,
                quoted: false,
            },
        }
    }

    const fn is_empty(self) -> bool {
        self.raw.is_empty()
    }

    fn bytes(self) -> impl Iterator<Item = u8> + Clone + 'a {
        let b = self.raw.as_bytes();
        let quoted = self.quoted;
        let mut i = 0;
        core::iter::from_fn(move || {
            let c = *b.get(i)?;
            i += 1;
            if quoted && c == b'\\' {
                if let Some(&n) = b.get(i) {
                    i += 1;
                    return Some(n);
                }
            }
            Some(c)
        })
    }

    fn eq_str(self, s: &str) -> bool {
        if !self.quoted {
            self.raw == s
        } else {
            self.bytes().eq(s.bytes())
        }
    }

    fn eq_val(self, other: Self) -> bool {
        if !self.quoted && !other.quoted {
            self.raw == other.raw
        } else {
            self.bytes().eq(other.bytes())
        }
    }
}

/// Media-range parameters of one clause on either side of `q` (RFC 9110
/// §12.5.1 removed RFC 7231's `accept-ext` cutoff), skipping `q` itself.
fn params(clause: &str) -> impl Iterator<Item = (&str, AcceptVal<'_>)> {
    split_unquoted(clause, b';')
        .skip(1)
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (trim(k), AcceptVal::parse(v))
        })
        .filter(|(k, _)| !k.eq_ignore_ascii_case("q"))
}

fn clause_q(clause: &str) -> u16 {
    split_unquoted(clause, b';')
        .skip(1)
        .find_map(|p| {
            let (k, v) = p.split_once('=')?;
            trim(k).eq_ignore_ascii_case("q").then(|| parse_q(v))
        })
        .unwrap_or(1000)
}

/// Parses up to [`MAX_ACCEPT_CLAUSES`] clauses and sorts them (stable).
fn parse_accept(header: &str, out: &mut [Clause; MAX_ACCEPT_CLAUSES]) -> usize {
    let mut n = 0;
    let mut at = 0_usize;
    for raw in split_unquoted(header, b',') {
        let start = at;
        at += raw.len() + 1;
        let range = split_unquoted(raw, b';').next().unwrap_or("");
        let Some((t, s)) = split_range(range) else {
            continue;
        };
        let spec = match (t == "*", s == "*") {
            (true, true) => 0,
            (false, true) => 1,
            (_, false) => 2,
        };
        let (Ok(start), Ok(end)) = (u32::try_from(start), u32::try_from(start + raw.len())) else {
            break;
        };
        let Some(slot) = out.get_mut(n) else {
            break;
        };
        *slot = Clause {
            start,
            end,
            q: clause_q(raw),
            spec,
            xform: params(raw).any(|(k, _)| {
                k.eq_ignore_ascii_case("as")
                    || k.eq_ignore_ascii_case("g")
                    || k.eq_ignore_ascii_case("v")
            }),
        };
        n += 1;
    }
    let used = out.get_mut(..n).unwrap_or_default();
    used.sort_by(|a, b| b.q.cmp(&a.q).then(b.spec.cmp(&a.spec)));
    n
}

fn clause_text(header: &str, c: Clause) -> &str {
    header
        .get(c.start as usize..c.end as usize)
        .unwrap_or_default()
}

fn range_matches(range: &str, f: WireFormat) -> bool {
    let Some((t, s)) = split_range(range) else {
        return false;
    };
    match (t, s) {
        ("*", "*") => true,
        (t, "*") => t.eq_ignore_ascii_case("application"),
        (t, s) => t.eq_ignore_ascii_case("application") && s.eq_ignore_ascii_case(f.subtype()),
    }
}

fn clause_range(header: &str, c: Clause) -> &str {
    split_unquoted(clause_text(header, c), b';')
        .next()
        .unwrap_or("")
}

/// The representation a transform clause requests: its (last) `as` / `g` /
/// `v` values plus whether it asks for `pretty=1` output (empty / `false`
/// for a plain clause), compared like [`accept_options`] reads them (with
/// RFC 9110 quoted-pair decoding). `pretty` is part of the identity, so
/// `...;as=Table;...;pretty=1;q=0` excludes only pretty Table output and
/// leaves an ordinary `...;as=Table;...` clause selectable.
#[derive(Clone, Copy, Default)]
struct XformId<'a> {
    as_: AcceptVal<'a>,
    g: AcceptVal<'a>,
    v: AcceptVal<'a>,
    pretty: bool,
}

impl PartialEq for XformId<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.pretty == other.pretty
            && self.as_.eq_val(other.as_)
            && self.g.eq_val(other.g)
            && self.v.eq_val(other.v)
    }
}

fn xform_id(text: &str) -> XformId<'_> {
    let mut id = XformId::default();
    for (k, v) in params(text) {
        if k.eq_ignore_ascii_case("as") {
            id.as_ = v;
        } else if k.eq_ignore_ascii_case("g") {
            id.g = v;
        } else if k.eq_ignore_ascii_case("v") {
            id.v = v;
        } else if k.eq_ignore_ascii_case("pretty") && v.eq_str("1") {
            id.pretty = true;
        }
    }
    id
}

/// The clause that sets `f`'s effective quality among the clauses requesting
/// the same representation as `like` (plain clauses for a plain `like`, the
/// same `as` / `g` / `v` transform and `pretty` choice for a transform
/// clause): the most specific matching range, the earliest in the header
/// among equals (RFC 7231 §5.3.2).
///
/// A clause whose parameters `f` cannot honour (`stream=unknown`, a
/// transform `f` / the endpoint does not allow) describes a representation
/// that does not exist, so it governs nothing: it neither shadows a later
/// usable fallback (`application/json;stream=unknown, application/json`)
/// nor, at `q=0`, excludes one.
fn governing(
    header: &str,
    clauses: &[Clause],
    f: WireFormat,
    like: Clause,
    ctx: NegotiationContext,
) -> Option<Clause> {
    let want = like.xform.then(|| xform_id(clause_text(header, like)));
    let mut best: Option<Clause> = None;
    for c in clauses.iter().filter(|c| c.xform == like.xform) {
        let text = clause_text(header, *c);
        if !range_matches(clause_range(header, *c), f)
            || want.is_some_and(|w| xform_id(text) != w)
            || accept_options(text, f, ctx).is_none()
        {
            continue;
        }
        if best.is_none_or(|b| c.spec > b.spec || (c.spec == b.spec && c.start < b.start)) {
            best = Some(*c);
        }
    }
    best
}

/// Whether matching clause `c` may select `f`: only when `c` governs `f`
/// among the clauses requesting the same representation (so
/// `application/json;as=Table;g=meta.k8s.io;v=v1;q=0` excludes JSON from a
/// wildcard `*/*;as=Table;...`), and, for a transform clause, unless a more
/// specific plain `q=0` range excludes `f`.
fn applies(
    header: &str,
    clauses: &[Clause],
    c: Clause,
    f: WireFormat,
    ctx: NegotiationContext,
) -> bool {
    if !governing(header, clauses, f, c, ctx).is_some_and(|g| g.start == c.start) {
        return false;
    }
    !c.xform
        || governing(header, clauses, f, Clause::default(), ctx)
            .is_none_or(|g| g.q > 0 || g.spec <= c.spec)
}

/// `acceptMediaTypeOptions` + `AllowsMediaTypeTransform` for one clause.
fn accept_options(text: &str, f: WireFormat, ctx: NegotiationContext) -> Option<Negotiated> {
    let mut out = Negotiated {
        format: f,
        ..Negotiated::default()
    };
    let (mut kind, mut group, mut version, mut convert) = (
        AcceptVal::default(),
        AcceptVal::default(),
        AcceptVal::default(),
        false,
    );
    for (k, v) in params(text) {
        if k.eq_ignore_ascii_case("as") {
            (kind, convert) = (v, true);
        } else if k.eq_ignore_ascii_case("g") {
            (group, convert) = (v, true);
        } else if k.eq_ignore_ascii_case("v") {
            (version, convert) = (v, true);
        } else if k.eq_ignore_ascii_case("stream") && !v.is_empty() {
            if !v.eq_str("watch") || !f.streams() {
                return None;
            }
            out.flags |= N_STREAM;
        } else if k.eq_ignore_ascii_case("sv") && !v.is_empty() {
            // `AllowsServerVersion` is `false` for every endpoint (matching
            // upstream `DefaultEndpointRestrictions`): any non-empty `sv`
            // rejects the clause without shadowing a later usable fallback.
            return None;
        } else if k.eq_ignore_ascii_case("pretty") && v.eq_str("1") {
            out.flags |= N_PRETTY;
        }
    }
    if convert {
        (out.target, out.meta_version) = transform(kind, group, version, f, ctx)?;
    }
    Some(out)
}

fn transform(
    kind: AcceptVal<'_>,
    group: AcceptVal<'_>,
    version: AcceptVal<'_>,
    f: WireFormat,
    ctx: NegotiationContext,
) -> Option<(Target, MetaVersion)> {
    if !group.eq_str("meta.k8s.io") {
        return None;
    }
    let mv = if version.eq_str("v1") {
        MetaVersion::V1
    } else if version.eq_str("v1beta1") {
        MetaVersion::V1Beta1
    } else {
        return None;
    };
    let target = match ctx.endpoint {
        EndpointKind::Get | EndpointKind::List | EndpointKind::Watch
            if kind.eq_str("Table")
                && ctx.tables
                && matches!(f, WireFormat::Json | WireFormat::Yaml) =>
        {
            Target::Table
        }
        // Upstream `NegotiateOutputMediaType` accepts both `PartialObjectMetadata`
        // and `PartialObjectMetadataList` on GET and LIST; response rendering
        // (`endpoints/handlers/response.go:418,438`) rejects the mismatch with
        // a 406 naming the Go object/list type.
        EndpointKind::Get | EndpointKind::List | EndpointKind::Watch
            if kind.eq_str("PartialObjectMetadata") =>
        {
            Target::PartialObjectMetadata
        }
        EndpointKind::Get | EndpointKind::List if kind.eq_str("PartialObjectMetadataList") => {
            Target::PartialObjectMetadataList
        }
        _ => return None,
    };
    Some((target, mv))
}

/// Negotiates the response format for an `Accept` header.
///
/// An empty header selects the first served format. Returns a 406
/// [`WireErrorKind::NotAcceptable`] (message listing the served media types,
/// exactly `negotiation.NewNotAcceptableError`) when nothing matches.
pub fn negotiate_output(accept: &str, ctx: &NegotiationContext) -> Result<Negotiated, WireError> {
    let watch = if matches!(ctx.endpoint, EndpointKind::Watch) {
        N_WATCH
    } else {
        0
    };
    if trim(accept).is_empty() {
        if let Some(format) = ctx.served.iter().next() {
            return Ok(Negotiated {
                format,
                flags: watch,
                ..Negotiated::default()
            });
        }
    }
    let mut buf = [Clause::default(); MAX_ACCEPT_CLAUSES];
    let n = parse_accept(accept, &mut buf);
    let clauses = buf.get(..n).unwrap_or_default();
    for c in clauses.iter().filter(|c| c.q > 0) {
        let text = clause_text(accept, *c);
        let range = clause_range(accept, *c);
        for f in ctx.served.iter() {
            if !range_matches(range, f) || !applies(accept, clauses, *c, f, *ctx) {
                continue;
            }
            if let Some(mut n) = accept_options(text, f, *ctx) {
                n.flags |= watch;
                return Ok(n);
            }
        }
    }
    Err(not_acceptable(ctx.served))
}

#[cold]
#[inline(never)]
fn not_acceptable(served: ServedFormats) -> WireError {
    err(
        WireErrorKind::NotAcceptable,
        format!(
            "only the following media types are accepted: {}",
            served.media_types().join(", ")
        ),
    )
}

#[cold]
#[inline(never)]
fn unsupported_media_type(accepted: &[&str]) -> WireError {
    err(
        WireErrorKind::UnsupportedMediaType,
        format!(
            "the body of the request was in an unknown format - accepted media types include: {}",
            accepted.join(", ")
        ),
    )
}

/// The media type of a `Content-Type` value (parameters dropped, trimmed).
fn base_media_type(content_type: &str) -> &str {
    trim(content_type.split(';').next().unwrap_or(""))
}

/// Go `mime` `tspecials`.
const fn is_tspecial(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')'
            | b'<'
            | b'>'
            | b'@'
            | b','
            | b';'
            | b':'
            | b'\\'
            | b'"'
            | b'/'
            | b'['
            | b']'
            | b'?'
            | b'='
    )
}

/// Go `mime` token byte (ASCII printable, not a `tspecial`).
const fn is_token_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f && !is_tspecial(b)
}

/// `mime.consumeToken`: the leading token and the remainder.
fn consume_token(s: &str) -> (&str, &str) {
    let n = s.bytes().position(|b| !is_token_byte(b)).unwrap_or(s.len());
    (s.get(..n).unwrap_or(""), s.get(n..).unwrap_or(""))
}

/// `mime.consumeValue`: a token or a quoted string (raw, escapes kept).
fn consume_value(v: &str) -> Option<(&str, &str)> {
    let Some(q) = v.strip_prefix('"') else {
        let (t, rest) = consume_token(v);
        return (!t.is_empty()).then_some((t, rest));
    };
    let b = q.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'"' => return Some((q.get(..i)?, q.get(i + 1..)?)),
            b'\\' if b.get(i + 1).is_some_and(|&n| is_tspecial(n)) => i += 2,
            b'\r' | b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

/// One `Content-Type` parameter value as `mime.consumeValue` yields it: a
/// token, or a quoted string's body with `\<tspecial>` escapes still raw.
#[derive(Clone, Copy)]
struct ParamValue<'a> {
    raw: &'a str,
    quoted: bool,
}

impl ParamValue<'_> {
    /// The decoded value bytes (`\<tspecial>` -> `<tspecial>`, any other
    /// backslash kept literally, like Go).
    fn bytes(self) -> impl Iterator<Item = u8> + Clone {
        let b = self.raw.as_bytes();
        let quoted = self.quoted;
        let mut i = 0;
        core::iter::from_fn(move || {
            let c = *b.get(i)?;
            i += 1;
            if quoted && c == b'\\' {
                if let Some(&n) = b.get(i).filter(|&&n| is_tspecial(n)) {
                    i += 1;
                    return Some(n);
                }
            }
            Some(c)
        })
    }

    /// Go compares the decoded values (`charset=utf-8` == `charset="utf-8"`).
    fn same(self, other: Self) -> bool {
        self.bytes().eq(other.bytes())
    }
}

/// `mime.consumeMediaParam`: `; key = value` -> `(key, value, rest)`.
fn consume_param(v: &str) -> Option<(&str, ParamValue<'_>, &str)> {
    let rest = v.trim_start().strip_prefix(';')?.trim_start();
    let (key, rest) = consume_token(rest);
    if key.is_empty() {
        return None;
    }
    let rest = rest.trim_start().strip_prefix('=')?.trim_start();
    let quoted = rest.starts_with('"');
    let (raw, rest) = consume_value(rest)?;
    Some((key, ParamValue { raw, quoted }, rest))
}

/// `mime.ParseMediaType` validation (zero-alloc): the trimmed base media
/// type, or `None` when the type or any parameter is malformed
/// (`application/json; charset`, `;;`, unterminated quotes) or a parameter
/// name repeats with a *different* value. Like Go (`mediatype.go:185`,
/// "Duplicate parameter names are incorrect, but we allow them if they are
/// equal"), names compare case-insensitively and values after unquoting, so
/// `charset=utf-8; charset="utf-8"` is accepted and `a=1; A=2` is not. Each
/// distinct name is remembered once in a fixed `[_; MAX_MEDIA_PARAMS]` stack
/// table, so every parameter costs at most [`MAX_MEDIA_PARAMS`] comparisons
/// (no allocation, no rescan of the header); more than [`MAX_MEDIA_PARAMS`]
/// distinct names is rejected. A single trailing `;` is allowed like Go.
fn parse_media_type(v: &str) -> Option<&str> {
    let (base, mut rest) = match v.find(';') {
        Some(i) => (v.get(..i)?, v.get(i..)?),
        None => (v, ""),
    };
    let base = base.trim();
    let (typ, after) = consume_token(base);
    if typ.is_empty() {
        return None;
    }
    if !after.is_empty() {
        let (sub, after) = consume_token(after.strip_prefix('/')?);
        if sub.is_empty() || !after.is_empty() {
            return None;
        }
    }
    let empty = ParamValue {
        raw: "",
        quoted: false,
    };
    let mut seen = [("", empty); MAX_MEDIA_PARAMS];
    let mut n = 0;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let Some((key, value, next)) = consume_param(rest) else {
            if rest.trim() == ";" {
                break;
            }
            return None;
        };
        let earlier = seen.get(..n).unwrap_or_default();
        match earlier.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            Some((_, v)) if !v.same(value) => return None,
            Some(_) => {}
            None => {
                *seen.get_mut(n)? = (key, value);
                n += 1;
            }
        }
        rest = next;
    }
    Some(base)
}

/// Negotiates the request body format from `Content-Type`
/// (`NegotiateInputSerializerForMediaType`): an empty header selects the
/// first served format; a value `mime.ParseMediaType` rejects (malformed
/// type or parameters, e.g. `application/json; charset`) or a type that is
/// not served is a 415 listing the served media types.
pub fn negotiate_input(content_type: &str, served: ServedFormats) -> Result<WireFormat, WireError> {
    if content_type.is_empty() {
        if let Some(f) = served.iter().next() {
            return Ok(f);
        }
    }
    let mt = parse_media_type(content_type).unwrap_or("");
    served
        .iter()
        .find(|f| !mt.is_empty() && f.media_type().eq_ignore_ascii_case(mt))
        .ok_or_else(|| unsupported_media_type(&served.media_types()))
}

/// A patch body type (`PATCH` `Content-Type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PatchType {
    /// `application/json-patch+json`.
    JsonPatch,
    /// `application/merge-patch+json`.
    MergePatch,
    /// `application/strategic-merge-patch+json` (built-in types only).
    StrategicMergePatch,
    /// `application/apply-patch+yaml`.
    ApplyYaml,
    /// `application/apply-patch+cbor`.
    ApplyCbor,
}

impl PatchType {
    /// The media type.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::JsonPatch => MEDIA_TYPE_JSON_PATCH,
            Self::MergePatch => MEDIA_TYPE_MERGE_PATCH,
            Self::StrategicMergePatch => MEDIA_TYPE_STRATEGIC_MERGE_PATCH,
            Self::ApplyYaml => MEDIA_TYPE_APPLY_PATCH_YAML,
            Self::ApplyCbor => MEDIA_TYPE_APPLY_PATCH_CBOR,
        }
    }
}

/// Negotiates a `PATCH` body type; `strategic` enables strategic merge patch
/// (built-in types), `cbor` enables apply-patch+cbor. Unknown types are a 415.
pub fn negotiate_patch(
    content_type: &str,
    strategic: bool,
    cbor: bool,
) -> Result<PatchType, WireError> {
    let mut allowed = [PatchType::JsonPatch; 5];
    let mut n = 0;
    for (p, on) in [
        (PatchType::JsonPatch, true),
        (PatchType::MergePatch, true),
        (PatchType::StrategicMergePatch, strategic),
        (PatchType::ApplyYaml, true),
        (PatchType::ApplyCbor, cbor),
    ] {
        if let (true, Some(slot)) = (on, allowed.get_mut(n)) {
            *slot = p;
            n += 1;
        }
    }
    let allowed = allowed.get(..n).unwrap_or_default();
    let mt = base_media_type(content_type);
    allowed
        .iter()
        .copied()
        .find(|p| p.media_type().eq_ignore_ascii_case(mt))
        .ok_or_else(|| {
            let names: Vec<&str> = allowed.iter().map(|p| p.media_type()).collect();
            unsupported_media_type(&names)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(endpoint: EndpointKind) -> NegotiationContext {
        NegotiationContext {
            served: ServedFormats::DEFAULT,
            endpoint,
            tables: true,
        }
    }

    #[test]
    fn picks_by_q_and_specificity() {
        let c = ctx(EndpointKind::Get);
        assert_eq!(negotiate_output("", &c).unwrap().format, WireFormat::Json);
        assert_eq!(
            negotiate_output("*/*", &c).unwrap().format,
            WireFormat::Json
        );
        let n = negotiate_output(
            "application/json;q=0.5, application/vnd.kubernetes.protobuf",
            &c,
        )
        .unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
        let n = negotiate_output("application/json;q=0, */*", &c).unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
        assert_eq!(
            negotiate_output("application/*;q=0.1, text/plain", &c)
                .unwrap()
                .format,
            WireFormat::Json
        );
        let e = negotiate_output("text/html, application/xml;q=0.9", &c).unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::NotAcceptable);
        assert_eq!(
            e.detail(),
            "only the following media types are accepted: application/json, application/vnd.kubernetes.protobuf"
        );
        assert!(negotiate_output("application/json;q=0", &c).is_err());
        assert_eq!(parse_q("0.123"), 123);
        assert_eq!(parse_q("1.000"), 1000);
        assert_eq!(parse_q("1.5"), 0);
        assert_eq!(parse_q("0.1234"), 0);
    }

    #[test]
    fn transforms() {
        let accept = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;v=v1beta1;g=meta.k8s.io,application/json";
        let n = negotiate_output(accept, &ctx(EndpointKind::List)).unwrap();
        assert_eq!(
            (n.format, n.target, n.meta_version),
            (WireFormat::Json, Target::Table, MetaVersion::V1)
        );
        let mut ct = String::new();
        n.write_content_type(&mut ct);
        assert_eq!(ct, "application/json");
        let n = negotiate_output(
            "application/vnd.kubernetes.protobuf;as=Table;v=v1;g=meta.k8s.io, application/json",
            &ctx(EndpointKind::List),
        )
        .unwrap();
        assert_eq!((n.format, n.target), (WireFormat::Json, Target::Object));
        let n = negotiate_output(
            "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json",
            &ctx(EndpointKind::List),
        )
        .unwrap();
        assert_eq!(
            (n.format, n.target),
            (WireFormat::Protobuf, Target::PartialObjectMetadataList)
        );
        let n = negotiate_output(
            "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1",
            &ctx(EndpointKind::Get),
        )
        .unwrap();
        assert_eq!(n.target, Target::PartialObjectMetadata);
        assert!(
            negotiate_output("application/json;as=Pod;g=;v=v1", &ctx(EndpointKind::Get)).is_err()
        );
        let n = negotiate_output(
            "application/json;stream=watch;pretty=1",
            &ctx(EndpointKind::Watch),
        )
        .unwrap();
        assert!(n.stream_watch() && n.pretty());
        assert!(
            negotiate_output("application/json;stream=bogus", &ctx(EndpointKind::Watch)).is_err()
        );
    }

    #[test]
    fn input_and_patch() {
        assert_eq!(
            negotiate_input("", ServedFormats::DEFAULT).unwrap(),
            WireFormat::Json
        );
        assert_eq!(
            negotiate_input(
                "application/vnd.kubernetes.protobuf",
                ServedFormats::DEFAULT
            )
            .unwrap(),
            WireFormat::Protobuf
        );
        assert_eq!(
            negotiate_input("application/json; charset=utf-8", ServedFormats::DEFAULT).unwrap(),
            WireFormat::Json
        );
        let e = negotiate_input("application/yaml", ServedFormats::DEFAULT).unwrap_err();
        assert_eq!(e.http_status(), 415);
        assert_eq!(
            e.detail(),
            "the body of the request was in an unknown format - accepted media types include: application/json, application/vnd.kubernetes.protobuf"
        );
        assert!(
            negotiate_input(
                "application/yaml",
                ServedFormats::DEFAULT.with(WireFormat::Yaml)
            )
            .is_ok()
        );
        assert_eq!(
            negotiate_patch("application/merge-patch+json", true, false).unwrap(),
            PatchType::MergePatch
        );
        assert!(negotiate_patch("application/strategic-merge-patch+json", false, false).is_err());
        assert!(negotiate_patch("application/apply-patch+cbor", true, false).is_err());
    }
    /// RFC 7231 §5.3.2: every media type is worth the quality of the most
    /// specific range that matches it, not of the first clause that does.
    #[test]
    fn effective_quality_is_per_media_type() {
        let c = ctx(EndpointKind::Get);
        // JSON = 0.1 (its exact range), protobuf = 1.0 (`*/*`): protobuf wins.
        let n = negotiate_output("*/*;q=1, application/json;q=0.1", &c).unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
        let n = negotiate_output("application/json;q=0.1, */*;q=1", &c).unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
        // `type/*` beats `*/*` for protobuf: 0.2 > JSON's 0.1.
        let n =
            negotiate_output("application/json;q=0.1, application/*;q=0.2, */*;q=0.9", &c).unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
        // JSON still answers at its own (lower) quality when it is all there is.
        let json_only = NegotiationContext {
            served: ServedFormats::JSON_ONLY,
            ..c
        };
        let n = negotiate_output("*/*;q=1, application/json;q=0.1", &json_only).unwrap();
        assert_eq!(n.format, WireFormat::Json);
        // Equal effective quality: server preference order (JSON first).
        assert_eq!(
            negotiate_output("*/*", &c).unwrap().format,
            WireFormat::Json
        );
        assert_eq!(
            negotiate_output("application/*, */*;q=0.5", &c)
                .unwrap()
                .format,
            WireFormat::Json
        );
    }

    /// Kubernetes / RFC 7231 `q=0`: "not acceptable", and it governs the
    /// media types it is the most specific range for.
    #[test]
    fn q_zero_excludes() {
        let c = ctx(EndpointKind::Get);
        let n = negotiate_output("application/json;q=0, */*", &c).unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
        let e = negotiate_output("application/*;q=0, */*", &c).unwrap_err();
        assert_eq!(e.http_status(), 406);
        // A wildcard `q=0` does not override a more specific acceptable range.
        let n = negotiate_output("*/*;q=0, application/json", &c).unwrap();
        assert_eq!(n.format, WireFormat::Json);
        assert!(negotiate_output("*/*;q=0, application/json;q=0", &c).is_err());
        // The exclusion also applies to wildcard transform clauses.
        let n = negotiate_output(
            "application/json;q=0, */*;as=Table;g=meta.k8s.io;v=v1, application/vnd.kubernetes.protobuf;q=0.5",
            &ctx(EndpointKind::List),
        )
        .unwrap();
        assert_eq!((n.format, n.target), (WireFormat::Protobuf, Target::Object));
    }

    #[test]
    fn response_content_types() {
        // Table / partial transforms answer with the base media type.
        let n = negotiate_output(
            "application/json;as=Table;v=v1;g=meta.k8s.io",
            &ctx(EndpointKind::List),
        )
        .unwrap();
        assert_eq!(n.target, Target::Table);
        assert_eq!(n.content_type(), "application/json");
        let mut ct = String::new();
        n.write_content_type(&mut ct);
        assert_eq!(ct, "application/json");
        let n = negotiate_output(
            "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1",
            &ctx(EndpointKind::List),
        )
        .unwrap();
        assert_eq!(n.content_type(), MEDIA_TYPE_PROTOBUF);
        // Watch: protobuf gets `;stream=watch`, JSON stays bare.
        let w = ctx(EndpointKind::Watch);
        for accept in [
            "application/vnd.kubernetes.protobuf;stream=watch",
            "application/vnd.kubernetes.protobuf",
        ] {
            let n = negotiate_output(accept, &w).unwrap();
            assert!(n.watch());
            assert_eq!(
                n.content_type(),
                "application/vnd.kubernetes.protobuf;stream=watch"
            );
        }
        for accept in ["application/json;stream=watch", ""] {
            let n = negotiate_output(accept, &w).unwrap();
            assert_eq!(n.content_type(), "application/json");
        }
        let n = negotiate_output(
            "application/vnd.kubernetes.protobuf",
            &ctx(EndpointKind::Get),
        )
        .unwrap();
        assert!(!n.watch());
        assert_eq!(n.content_type(), MEDIA_TYPE_PROTOBUF);
    }

    #[test]
    fn malformed_content_type_parameters_are_415() {
        for ct in [
            "application/json; charset",
            "application/json; charset=",
            "application/json;;",
            "application/json; =utf-8",
            "application/json; charset=\"utf-8",
            "application/json; a=1; A=2",
            "application/json; charset=utf-8; charset=UTF-8",
            "application/json; charset=utf-8; charset=\"utf-16\"",
            "application / json",
            "application/json/x",
            ";charset=utf-8",
            "  ",
        ] {
            let e = negotiate_input(ct, ServedFormats::DEFAULT).unwrap_err();
            assert_eq!(e.http_status(), 415, "{ct:?}");
        }
        for ct in [
            "application/json;",
            "application/json; charset=utf-8 ;",
            "application/json; charset=\"utf-8\"",
            "application/json;charset=utf-8;x=\"a\\\"b\"",
            // Go accepts repeated names with equal (unquoted) values.
            "application/json; charset=utf-8; charset=utf-8",
            "application/json; charset=utf-8; CHARSET=\"utf-8\"",
            "application/json; x=\"a\\\"b\"; x=\"a\\\"b\"",
            "APPLICATION/JSON",
            " application/json ",
        ] {
            assert_eq!(
                negotiate_input(ct, ServedFormats::DEFAULT).unwrap(),
                WireFormat::Json,
                "{ct:?}"
            );
        }
    }

    /// Duplicate detection covers every parameter up to the
    /// [`MAX_MEDIA_PARAMS`] cap: parameter #20 repeating #1 with another
    /// value is still a 415, an equal repeat is fine, and neither allocates.
    #[test]
    fn content_type_duplicates_are_checked_past_sixteen_params() {
        use std::fmt::Write as _;
        let mut ct = String::from("application/json");
        for i in 1..20 {
            write!(ct, "; p{i}=v{i}").unwrap();
        }
        let same = format!("{ct}; p1=v1");
        let conflicting = format!("{ct}; p1=other");
        let conflicting_quoted = format!("{ct}; P1=\"v1 \"");
        assert_eq!(
            negotiate_input(&same, ServedFormats::DEFAULT).unwrap(),
            WireFormat::Json
        );
        for ct in [&conflicting, &conflicting_quoted] {
            let e = negotiate_input(ct, ServedFormats::DEFAULT).unwrap_err();
            assert_eq!(e.http_status(), 415, "{ct}");
        }
        assert_eq!(parse_media_type(&same), Some("application/json"));
        assert_eq!(parse_media_type(&conflicting), None);
    }

    /// An `Accept` clause with parameters the format cannot honour
    /// (`stream=unknown`) is skipped instead of shadowing a later usable
    /// fallback for the same media type.
    #[test]
    fn unusable_clause_does_not_shadow_fallback() {
        let watch = ctx(EndpointKind::Watch);
        let n =
            negotiate_output("application/json;stream=unknown, application/json", &watch).unwrap();
        assert_eq!((n.format, n.stream_watch()), (WireFormat::Json, false));
        let n = negotiate_output(
            "application/json;stream=unknown, application/json;stream=watch",
            &watch,
        )
        .unwrap();
        assert_eq!((n.format, n.stream_watch()), (WireFormat::Json, true));
        // Still 406 when nothing usable remains.
        assert!(negotiate_output("application/json;stream=unknown", &watch).is_err());
        // A plain `q=0` exclusion still governs.
        let list = ctx(EndpointKind::List);
        let n = negotiate_output("application/json;q=0, */*", &list).unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
    }

    /// A transform-qualified `q=0` clause excludes that transform for its
    /// media type from less specific clauses requesting the same transform.
    #[test]
    fn transform_q0_excludes_wildcard_transform() {
        let list = ctx(EndpointKind::List);
        let e = negotiate_output(
            "application/json;as=Table;g=meta.k8s.io;v=v1;q=0, */*;as=Table;g=meta.k8s.io;v=v1",
            &list,
        )
        .unwrap_err();
        assert_eq!(e.http_status(), 406);
        // ...but not a plain fallback, nor a different transform.
        let n = negotiate_output(
            "application/json;as=Table;g=meta.k8s.io;v=v1;q=0, */*;as=Table;g=meta.k8s.io;v=v1, application/json;q=0.5",
            &list,
        )
        .unwrap();
        assert_eq!((n.format, n.target), (WireFormat::Json, Target::Object));
        let n = negotiate_output(
            "application/json;as=Table;g=meta.k8s.io;v=v1;q=0, */*;as=Table;g=meta.k8s.io;v=v1beta1",
            &list,
        )
        .unwrap();
        assert_eq!(
            (n.format, n.target, n.meta_version),
            (WireFormat::Json, Target::Table, MetaVersion::V1Beta1)
        );
        // Without the exclusion the wildcard transform answers JSON Table.
        let n = negotiate_output("*/*;as=Table;g=meta.k8s.io;v=v1", &list).unwrap();
        assert_eq!((n.format, n.target), (WireFormat::Json, Target::Table));
        // PartialObjectMetadataList: JSON (server-preferred) excluded, so the
        // wildcard transform falls through to protobuf.
        let n = negotiate_output(
            "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1;q=0, */*;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1",
            &list,
        )
        .unwrap();
        assert_eq!(
            (n.format, n.target),
            (WireFormat::Protobuf, Target::PartialObjectMetadataList)
        );
    }

    /// More than [`MAX_MEDIA_PARAMS`] distinct `Content-Type` parameters is
    /// a clean 415 (bounded work: one stack-table probe per parameter);
    /// exactly the cap is accepted, and equal repeats do not count toward
    /// it, so thousands of `charset=utf-8` repeats stay linear and accepted.
    #[test]
    fn content_type_parameter_count_is_capped() {
        use std::fmt::Write as _;
        let mut at_cap = String::from("application/json");
        for i in 0..MAX_MEDIA_PARAMS {
            write!(at_cap, "; p{i}=v{i}").unwrap();
        }
        assert_eq!(
            negotiate_input(&at_cap, ServedFormats::DEFAULT).unwrap(),
            WireFormat::Json
        );
        // #20 conflicting / identical still decided within the cap.
        assert_eq!(
            parse_media_type(&format!("{at_cap}; P19=\"v19\"")),
            Some("application/json")
        );
        assert_eq!(parse_media_type(&format!("{at_cap}; p19=x")), None);
        let over = format!("{at_cap}; p{MAX_MEDIA_PARAMS}=v");
        let e = negotiate_input(&over, ServedFormats::DEFAULT).unwrap_err();
        assert_eq!(e.http_status(), 415);
        assert_eq!(parse_media_type(&over), None);
        // 100,000 distinct parameters: rejected after the cap, not O(n^2).
        let mut huge = String::from("application/json");
        for i in 0..100_000 {
            write!(huge, ";p{i}=v").unwrap();
        }
        let started = std::time::Instant::now();
        assert_eq!(
            negotiate_input(&huge, ServedFormats::DEFAULT)
                .unwrap_err()
                .http_status(),
            415
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // Equal repeats share one slot.
        let repeats = format!("application/json{}", "; charset=utf-8".repeat(10_000));
        assert_eq!(
            negotiate_input(&repeats, ServedFormats::DEFAULT).unwrap(),
            WireFormat::Json
        );
    }

    /// `pretty` is part of a transform clause's identity: a `pretty=1;q=0`
    /// Table clause excludes only pretty Table output, not an ordinary
    /// Table clause for the same media type.
    #[test]
    fn pretty_q0_table_clause_does_not_exclude_plain_table() {
        let list = ctx(EndpointKind::List);
        let n = negotiate_output(
            "application/json;as=Table;g=meta.k8s.io;v=v1;pretty=1;q=0, application/json;as=Table;g=meta.k8s.io;v=v1",
            &list,
        )
        .unwrap();
        assert_eq!(
            (n.format, n.target, n.meta_version, n.pretty()),
            (WireFormat::Json, Target::Table, MetaVersion::V1, false)
        );
        // The mirror: a non-pretty `q=0` leaves the pretty Table selectable.
        let n = negotiate_output(
            "application/json;as=Table;g=meta.k8s.io;v=v1;q=0, application/json;as=Table;g=meta.k8s.io;v=v1;pretty=1",
            &list,
        )
        .unwrap();
        assert_eq!(
            (n.format, n.target, n.pretty()),
            (WireFormat::Json, Target::Table, true)
        );
        // A matching `pretty=1;q=0` still excludes a less specific pretty
        // Table clause.
        let e = negotiate_output(
            "application/json;as=Table;g=meta.k8s.io;v=v1;pretty=1;q=0, */*;as=Table;g=meta.k8s.io;v=v1;pretty=1",
            &list,
        )
        .unwrap_err();
        assert_eq!(e.http_status(), 406);
    }

    /// R4 P2-3 / P2-4 / P2-5: quoted semicolons/commas do not split Accept
    /// clauses or parameters, RFC 9110 quoted-pairs decode during parameter
    /// comparison, and any non-empty `sv` parameter rejects its clause
    /// without shadowing a later usable fallback.
    #[test]
    fn quoted_accept_params_quoted_pairs_and_sv_rejection() {
        let other = ctx(EndpointKind::Other);
        let list = ctx(EndpointKind::List);

        // P2-3: quoted semicolons and commas never split clauses or spoof q=0.
        let n = negotiate_output(r#"application/json;note="a;q=0;b""#, &other).unwrap();
        assert_eq!(n.format, WireFormat::Json);
        let n =
            negotiate_output(r#"application/json;note="x\";q=0;y";pretty="1""#, &other).unwrap();
        assert_eq!(n.format, WireFormat::Json);
        assert!(n.pretty());
        assert_eq!(
            negotiate_output(r#"text/html;note="a, application/json, b""#, &other)
                .unwrap_err()
                .http_status(),
            406
        );
        let n = negotiate_output(
            r#"text/html;note="a, application/json, b", application/json"#,
            &other,
        )
        .unwrap();
        assert_eq!(n.format, WireFormat::Json);

        // P2-4: RFC 9110 quoted-pairs (`\X` -> `X`) decode for parameter comparisons.
        let n = negotiate_output(
            r#"application/json;as="Tab\le";g="meta\.k8s\.io";v="v\1";pretty="\1""#,
            &list,
        )
        .unwrap();
        assert_eq!(
            (n.format, n.target, n.meta_version, n.pretty()),
            (WireFormat::Json, Target::Table, MetaVersion::V1, true)
        );
        // Quoted-pair exclusion matches unquoted transform in xform_id.
        let e = negotiate_output(
            r#"application/json;as="Tab\le";g=meta.k8s.io;v="v\1";q=0, */*;as=Table;g=meta.k8s.io;v=v1"#,
            &list,
        )
        .unwrap_err();
        assert_eq!(e.http_status(), 406);

        // P2-5: non-empty `sv` rejects the clause (406 alone, falls back if another clause is usable).
        assert_eq!(
            negotiate_output("application/json;sv=v9", &other)
                .unwrap_err()
                .http_status(),
            406
        );
        assert_eq!(
            negotiate_output(r#"application/json;sv="v\9""#, &other)
                .unwrap_err()
                .http_status(),
            406
        );
        let n = negotiate_output("application/json;sv=v9, application/json", &other).unwrap();
        assert_eq!(n.format, WireFormat::Json);
        let n = negotiate_output(
            "application/json;sv=v9, application/vnd.kubernetes.protobuf;q=0.5",
            &other,
        )
        .unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
        // Empty `sv` (unquoted or quoted) is allowed.
        assert_eq!(
            negotiate_output("application/json;sv=", &other)
                .unwrap()
                .format,
            WireFormat::Json
        );
        assert_eq!(
            negotiate_output(r#"application/json;sv="""#, &other)
                .unwrap()
                .format,
            WireFormat::Json
        );
    }

    /// R5 P2-5: RFC 9110 §12.5.1 inspects media parameters on BOTH sides of
    /// `q` (`sv`, `stream`, `pretty`, `as`/`g`/`v`).
    #[test]
    fn media_params_after_q_are_inspected() {
        let other = ctx(EndpointKind::Other);
        let list = ctx(EndpointKind::List);
        let watch = ctx(EndpointKind::Watch);

        // `sv` after `q` rejects the clause (406 alone, falls back cleanly).
        assert_eq!(
            negotiate_output("application/json;q=1;sv=v9", &other)
                .unwrap_err()
                .http_status(),
            406
        );
        assert_eq!(
            negotiate_output(r#"application/json;q=1;sv="v\9""#, &other)
                .unwrap_err()
                .http_status(),
            406
        );
        let n = negotiate_output(
            "application/json;q=1;sv=v9, application/vnd.kubernetes.protobuf;q=0.5",
            &other,
        )
        .unwrap();
        assert_eq!(n.format, WireFormat::Protobuf);
        let n =
            negotiate_output("application/json;q=1;sv=v9, application/json;q=0.5", &other).unwrap();
        assert_eq!(n.format, WireFormat::Json);

        // `pretty=1`, `as=Table;g=...;v=...`, and `stream=...` after `q` work.
        let n = negotiate_output("application/json;q=0.9;pretty=1", &other).unwrap();
        assert_eq!(n.format, WireFormat::Json);
        assert!(n.pretty());

        let n = negotiate_output(
            "application/json;q=0.9;as=Table;g=meta.k8s.io;v=v1;pretty=1",
            &list,
        )
        .unwrap();
        assert_eq!(
            (n.format, n.target, n.meta_version, n.pretty()),
            (WireFormat::Json, Target::Table, MetaVersion::V1, true)
        );
        // `q=0` placed BEFORE `as=Table;...` still excludes JSON Table.
        let e = negotiate_output(
            "application/json;q=0;as=Table;g=meta.k8s.io;v=v1, */*;as=Table;g=meta.k8s.io;v=v1",
            &list,
        )
        .unwrap_err();
        assert_eq!(e.http_status(), 406);

        // Invalid `stream` after `q` is rejected and falls back cleanly.
        let n = negotiate_output(
            "application/json;q=1;stream=bogus, application/json;q=0.5",
            &watch,
        )
        .unwrap();
        assert_eq!((n.format, n.stream_watch()), (WireFormat::Json, false));
    }
}
