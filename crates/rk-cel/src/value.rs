//! Runtime CEL value representations:
//! * [`CelValue<'a>`]: zero-copy borrowed runtime value referencing [`rk_dyndoc::ValueRef<'a>`]
//!   and string/byte slices directly with zero JSON round-trip.
//! * [`EvalValue`]: owned result value returned to callers after evaluation completes.
//! * Kubernetes extension value types: [`ParsedUrl`], [`ParsedCidr`], [`FormatValidatorKind`],
//!   and [`CelTypeKind`].

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rk_api_meta::{Duration, Quantity, Time};

use crate::semver::SemVer;
use rk_dyndoc::{DynNode, ValueRef};

use crate::cost::CostTracker;
use crate::error::{CelError, CelErrorKind, err_cold, err_msg1};
use crate::schema::{CelListType, CelType, ListSchema, ObjectSchema};

/// Returns `true` if raw JSON entry `(k, fv)` is visible under schema `obj`:
/// * Declared properties are visible unless `nullable: true` with explicit JSON `null`.
/// * Implicit embedded-resource fields (`apiVersion`, `kind`, `metadata`) are visible
///   when `x-kubernetes-embedded-resource: true`.
/// * Other keys are visible only when `additionalProperties` is declared (never for
///   `x-kubernetes-preserve-unknown-fields: true` alone).
#[inline]
pub(crate) fn is_visible_object_entry(obj: &ObjectSchema, k: &str, fv: ValueRef<'_>) -> bool {
    if let Some(ft) = obj.field(k) {
        // Only an explicit JSON `null` can hide a declared property: test that first.
        !(matches!(fv.raw(), DynNode::Null) && obj.is_declared_field_nullable(k, ft))
    } else if obj.is_embedded_resource() && ObjectSchema::embedded_resource_field_ref(k).is_some() {
        true
    } else {
        obj.additional_properties().is_some()
    }
}

/// Runtime `type(x)` identifier values supported in CEL.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum CelTypeKind {
    /// `null_type`
    Null,
    /// `bool`
    Bool,
    /// `int`
    Int,
    /// `uint`
    Uint,
    /// `double`
    Double,
    /// `string`
    String,
    /// `bytes`
    Bytes,
    /// `list`
    List,
    /// `map`
    Map,
    /// `type`
    Type,
    /// `google.protobuf.Duration`
    Duration,
    /// `google.protobuf.Timestamp`
    Timestamp,
    /// `kubernetes.Quantity`
    Quantity,
    /// `kubernetes.Semver`
    Semver,
    /// `kubernetes.URL`
    Url,
    /// `kubernetes.IP`
    Ip,
    /// `kubernetes.CIDR`
    Cidr,
    /// `kubernetes.Format`
    Format,
    /// `optional_type`
    Optional,
}

impl CelTypeKind {
    /// Canonical CEL type name string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Null => "null_type",
            Self::Bool => "bool",
            Self::Int => "int",
            Self::Uint => "uint",
            Self::Double => "double",
            Self::String => "string",
            Self::Bytes => "bytes",
            Self::List => "list",
            Self::Map => "map",
            Self::Type => "type",
            Self::Duration => "google.protobuf.Duration",
            Self::Timestamp => "google.protobuf.Timestamp",
            Self::Quantity => "kubernetes.Quantity",
            Self::Semver => "kubernetes.Semver",
            Self::Url => "kubernetes.URL",
            Self::Ip => "kubernetes.IP",
            Self::Cidr => "kubernetes.CIDR",
            Self::Format => "kubernetes.Format",
            Self::Optional => "optional_type",
        }
    }

    /// Parses a CEL type identifier name.
    #[must_use]
    pub fn from_ident(name: &str) -> Option<Self> {
        match name {
            "null_type" => Some(Self::Null),
            "bool" => Some(Self::Bool),
            "int" => Some(Self::Int),
            "uint" => Some(Self::Uint),
            "double" => Some(Self::Double),
            "string" => Some(Self::String),
            "bytes" => Some(Self::Bytes),
            "list" => Some(Self::List),
            "map" => Some(Self::Map),
            "type" => Some(Self::Type),
            _ => None,
        }
    }
}

/// Built-in Kubernetes CEL `format.*` validators.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FormatValidatorKind {
    /// `format.dns1123Label()`
    Dns1123Label,
    /// `format.dns1123Subdomain()`
    Dns1123Subdomain,
    /// `format.dns1035Label()`
    Dns1035Label,
    /// `format.qualifiedName()`
    QualifiedName,
    /// `format.labelValue()`
    LabelValue,
    /// `format.uuid()`
    Uuid,
    /// `format.uri()`
    Uri,
    /// `format.date()`
    Date,
    /// `format.datetime()`
    DateTime,
}

impl FormatValidatorKind {
    /// Looks up a Kubernetes format validator by its OpenAPI / CEL name (`format.named(name)`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "dns1123Label" => Some(Self::Dns1123Label),
            "dns1123Subdomain" => Some(Self::Dns1123Subdomain),
            "dns1035Label" => Some(Self::Dns1035Label),
            "qualifiedName" => Some(Self::QualifiedName),
            "labelValue" => Some(Self::LabelValue),
            "uuid" => Some(Self::Uuid),
            "uri" => Some(Self::Uri),
            "date" => Some(Self::Date),
            "date-time" | "datetime" => Some(Self::DateTime),
            _ => None,
        }
    }
}

/// Parsed RFC 3986 URL backing Kubernetes CEL `url(s)` / `isURL(s)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedUrl {
    /// Raw URL string.
    pub raw: String,
    /// Lowercased scheme (e.g., `"https"`).
    pub scheme: String,
    /// Authority `host[:port]` (e.g., `"example.com:8443"` or `"[::1]:8080"`).
    pub host: String,
    /// Hostname without port or IPv6 brackets.
    pub hostname: String,
    /// Port string (empty if omitted).
    pub port: String,
    /// Escaped path component.
    pub escaped_path: String,
    /// Raw query string (after `?`, before `#`).
    pub raw_query: String,
}

const _: () = assert!(core::mem::size_of::<ParsedUrl>() <= 192);

/// Parsed IPv4 or IPv6 CIDR block backing Kubernetes CEL `cidr(s)` / `isCIDR(s)`.
///
/// Fields are private so safe Rust callers cannot violate the prefix-length invariant
/// (`0..=32` for IPv4, `0..=128` for IPv6) or construct IPv4-mapped IPv6 CIDRs.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct ParsedCidr {
    /// Original IP address in the CIDR notation.
    addr: IpAddr,
    /// Prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    prefix_len: u8,
}

const _: () = assert!(core::mem::size_of::<ParsedCidr>() <= 24);

impl ParsedCidr {
    /// Constructs a validated [`ParsedCidr`], rejecting IPv4-mapped IPv6 addresses and
    /// out-of-range prefix lengths (`> 32` for IPv4, `> 128` for IPv6).
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, CelError> {
        if let IpAddr::V6(v6) = addr {
            if v6.to_ipv4_mapped().is_some() {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "IPv4-mapped IPv6 addresses are not allowed in CIDR",
                ));
            }
        }
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_bits {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "CIDR prefix length out of range",
            ));
        }
        Ok(Self { addr, prefix_len })
    }

    /// Original IP address stored in this CIDR.
    #[must_use]
    pub const fn addr(self) -> IpAddr {
        self.addr
    }

    /// Validated prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Parses a strict Go `net/netip.ParsePrefix`-compatible CIDR string.
    pub fn parse(s: &str) -> Result<Self, CelError> {
        let Some((ip_part, prefix_part)) = s.split_once('/') else {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "invalid CIDR (missing '/')",
                s,
            ));
        };
        if prefix_part.is_empty()
            || (prefix_part.len() > 1 && prefix_part.starts_with('0'))
            || !prefix_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "invalid CIDR prefix length",
                s,
            ));
        }
        let addr = parse_strict_ip(ip_part)?;
        let prefix_len: u8 = prefix_part
            .parse()
            .map_err(|_err| err_msg1(CelErrorKind::InvalidArgument, "invalid CIDR prefix", s))?;
        Self::new(addr, prefix_len)
    }

    /// Returns the masked network CIDR (host bits zeroed).
    #[must_use]
    pub fn masked(self) -> Self {
        let masked_addr = match self.addr {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u32 << 32u32.saturating_sub(u32::from(self.prefix_len))
                };
                IpAddr::V4(Ipv4Addr::from(bits & mask))
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u128 << 128u32.saturating_sub(u32::from(self.prefix_len))
                };
                IpAddr::V6(Ipv6Addr::from(bits & mask))
            }
        };
        Self {
            addr: masked_addr,
            prefix_len: self.prefix_len,
        }
    }

    /// Returns `true` if `self` has no host bits set (`self.addr == self.masked().addr`).
    #[must_use]
    pub fn is_canonical(self) -> bool {
        self.addr == self.masked().addr
    }

    /// Returns IP address family (`4` or `6`).
    #[must_use]
    pub const fn family(self) -> i64 {
        match self.addr {
            IpAddr::V4(_) => 4,
            IpAddr::V6(_) => 6,
        }
    }

    /// Returns `true` if `ip` belongs to this CIDR subnet.
    #[must_use]
    pub fn contains_ip(self, ip: IpAddr) -> bool {
        match (self.masked().addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u32 << 32u32.saturating_sub(u32::from(self.prefix_len))
                };
                (u32::from(cand) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u128 << 128u32.saturating_sub(u32::from(self.prefix_len))
                };
                (u128::from(cand) & mask) == u128::from(net)
            }
            _ => false,
        }
    }

    /// Returns `true` if `other` is completely contained within `self`.
    #[must_use]
    pub fn contains_cidr(self, other: Self) -> bool {
        self.family() == other.family()
            && self.prefix_len <= other.prefix_len
            && self.contains_ip(other.masked().addr)
    }
}

impl fmt::Display for ParsedCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// Strict Go `netip.ParseAddr` / RFC IP parser (rejects zones, IPv4 leading zeros, and IPv4-mapped IPv6).
pub(crate) fn parse_strict_ip(s: &str) -> Result<IpAddr, CelError> {
    if s.contains('%') {
        return Err(err_msg1(
            CelErrorKind::InvalidArgument,
            "IP address zones are not allowed",
            s,
        ));
    }
    let addr = s
        .parse::<IpAddr>()
        .map_err(|_err| err_msg1(CelErrorKind::InvalidArgument, "invalid IP address", s))?;
    if let IpAddr::V6(v6) = addr {
        if v6.to_ipv4_mapped().is_some() {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "IPv4-mapped IPv6 addresses are not allowed",
                s,
            ));
        }
    }
    Ok(addr)
}

/// Zero-copy runtime value used internally during evaluation directly over `&DynDoc`.
#[derive(Clone, Debug)]
pub(crate) enum CelValue<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Double(f64),
    Str(&'a str),
    OwnedStr(String),
    Bytes(&'a [u8]),
    OwnedBytes(Vec<u8>),
    /// Zero-allocation slice `(start, len)` into `EvalScratch::bytes_buf` (used for `format: byte`).
    ScratchBytes(usize, usize),
    /// Zero-copy pointer to an object or array node inside a `DynDoc`, paired with
    /// its optional compiled OpenAPI [`CelType`] for schema-preserving projection & equality.
    DocRef(ValueRef<'a>, Option<&'a CelType>),
    List(Vec<CelValue<'a>>),
    Map(Vec<(CelValue<'a>, CelValue<'a>)>),
    Duration(Duration),
    Timestamp(Time),
    Quantity(Quantity),
    Semver(Box<SemVer>),
    Url(Box<ParsedUrl>),
    Ip(IpAddr),
    Cidr(ParsedCidr),
    TypeVal(CelTypeKind),
    Format(FormatValidatorKind),
    Optional(Option<Box<CelValue<'a>>>),
}

impl<'a> CelValue<'a> {
    /// Projects a [`ValueRef<'a>`] into a zero-copy [`CelValue<'a>`] without allocating.
    #[inline]
    pub(crate) fn from_doc(v: ValueRef<'a>) -> Self {
        match v.raw() {
            DynNode::Null => Self::Null,
            DynNode::Bool(b) => Self::Bool(b),
            DynNode::Int(i) => Self::Int(i),
            DynNode::Uint(u) => Self::Uint(u),
            DynNode::Float(f) => Self::Double(f),
            DynNode::String(_) => Self::Str(v.as_str().unwrap_or("")),
            DynNode::Array(_) | DynNode::Object(_) => Self::DocRef(v, None),
        }
    }

    /// Projects a [`ValueRef<'a>`] against its compiled OpenAPI [`CelType`] so specialized
    /// schema formats (`date-time`, `date`, `duration`, `byte`, `number` int tokens) and
    /// list/object schemas are preserved at runtime with zero allocation on common types.
    pub(crate) fn from_doc_typed(
        v: ValueRef<'a>,
        schema: Option<&'a CelType>,
    ) -> Result<Self, CelError> {
        let Some(ty) = schema else {
            return Ok(Self::from_doc(v));
        };
        if matches!((v.raw(), ty), (DynNode::String(_), CelType::Bytes { .. })) {
            let s = v.as_str().unwrap_or("");
            return decode_base64_strict(s).map(Self::OwnedBytes);
        }
        let mut dummy = Vec::new();
        Self::from_doc_typed_scratch(v, Some(ty), &mut dummy)
    }

    /// Projects a [`ValueRef<'a>`] against its compiled OpenAPI [`CelType`], decoding
    /// `format: byte` base64 strings directly into the reusable `scratch_bytes` buffer so
    /// steady-state evaluation performs **zero heap allocations**.
    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn from_doc_typed_scratch(
        v: ValueRef<'a>,
        schema: Option<&'a CelType>,
        scratch_bytes: &mut Vec<u8>,
    ) -> Result<Self, CelError> {
        let Some(ty) = schema else {
            return Ok(Self::from_doc(v));
        };
        match v.raw() {
            DynNode::Null => Ok(Self::Null),
            DynNode::Bool(b) => Ok(Self::Bool(b)),
            DynNode::Int(i) => match ty {
                CelType::Double => Ok(Self::Double(i as f64)),
                _ => Ok(Self::Int(i)),
            },
            DynNode::Uint(u) => match ty {
                CelType::Double => Ok(Self::Double(u as f64)),
                CelType::Int => i64::try_from(u).map(Self::Int).map_err(|_err| {
                    err_cold(CelErrorKind::IntegerOverflow, "integer value overflows i64")
                }),
                _ => Ok(Self::Uint(u)),
            },
            DynNode::Float(f) => Ok(Self::Double(f)),
            DynNode::String(_) => {
                let s = v.as_str().unwrap_or("");
                match ty {
                    CelType::Timestamp => parse_openapi_timestamp(s).map(Self::Timestamp),
                    CelType::Duration => parse_openapi_duration(s).map(Self::Duration),
                    CelType::Quantity => rk_api_meta::Quantity::parse(s)
                        .map(Self::Quantity)
                        .map_err(|_err| {
                            err_cold(CelErrorKind::InvalidArgument, "invalid quantity")
                        }),
                    CelType::Semver => SemVer::parse(s)
                        .map(|v| Self::Semver(Box::new(v)))
                        .ok_or_else(|| err_cold(CelErrorKind::InvalidArgument, "invalid semver")),
                    CelType::Bytes { .. } => {
                        let start = scratch_bytes.len();
                        if let Err(e) = decode_base64_into(s, scratch_bytes) {
                            scratch_bytes.truncate(start);
                            return Err(e);
                        }
                        let len = scratch_bytes.len().saturating_sub(start);
                        if len == 0 {
                            Ok(Self::ScratchBytes(0, 0))
                        } else {
                            Ok(Self::ScratchBytes(start, len))
                        }
                    }
                    _ => Ok(Self::Str(s)),
                }
            }
            DynNode::Array(_) | DynNode::Object(_) => Ok(Self::DocRef(v, Some(ty))),
        }
    }

    #[inline]
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            Self::OwnedStr(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn as_bytes<'b>(&'b self, scratch_bytes: &'b [u8]) -> Option<&'b [u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            Self::OwnedBytes(b) => Some(b.as_slice()),
            Self::ScratchBytes(_, 0) => Some(&[]),
            Self::ScratchBytes(start, len) => scratch_bytes.get(*start..start.saturating_add(*len)),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn type_kind(&self) -> CelTypeKind {
        match self {
            Self::Null => CelTypeKind::Null,
            Self::Bool(_) => CelTypeKind::Bool,
            Self::Int(_) => CelTypeKind::Int,
            Self::Uint(_) => CelTypeKind::Uint,
            Self::Double(_) => CelTypeKind::Double,
            Self::Str(_) | Self::OwnedStr(_) => CelTypeKind::String,
            Self::Bytes(_) | Self::OwnedBytes(_) | Self::ScratchBytes(_, _) => CelTypeKind::Bytes,
            Self::DocRef(v, _) => match v.raw() {
                DynNode::Array(_) => CelTypeKind::List,
                DynNode::Object(_) => CelTypeKind::Map,
                DynNode::Null => CelTypeKind::Null,
                DynNode::Bool(_) => CelTypeKind::Bool,
                DynNode::Int(_) => CelTypeKind::Int,
                DynNode::Uint(_) => CelTypeKind::Uint,
                DynNode::Float(_) => CelTypeKind::Double,
                DynNode::String(_) => CelTypeKind::String,
            },
            Self::List(_) => CelTypeKind::List,
            Self::Map(_) => CelTypeKind::Map,
            Self::Duration(_) => CelTypeKind::Duration,
            Self::Timestamp(_) => CelTypeKind::Timestamp,
            Self::Quantity(_) => CelTypeKind::Quantity,
            Self::Semver(_) => CelTypeKind::Semver,
            Self::Url(_) => CelTypeKind::Url,
            Self::Ip(_) => CelTypeKind::Ip,
            Self::Cidr(_) => CelTypeKind::Cidr,
            Self::TypeVal(_) => CelTypeKind::Type,
            Self::Format(_) => CelTypeKind::Format,
            Self::Optional(_) => CelTypeKind::Optional,
        }
    }

    /// Returns `true` if this value is the CEL zero value for `optional.ofNonZeroValue`.
    pub(crate) fn is_zero_value(&self) -> bool {
        match self {
            Self::Null => true,
            Self::Bool(b) => !*b,
            Self::Int(i) => *i == 0,
            Self::Uint(u) => *u == 0,
            Self::Double(f) => f.partial_cmp(&0.0) == Some(Ordering::Equal),
            Self::Str(s) => s.is_empty(),
            Self::OwnedStr(s) => s.is_empty(),
            Self::Bytes(b) => b.is_empty(),
            Self::OwnedBytes(b) => b.is_empty(),
            Self::ScratchBytes(_, len) => *len == 0,
            Self::DocRef(v, _) => v.is_empty(),
            Self::List(l) => l.is_empty(),
            Self::Map(m) => m.is_empty(),
            Self::Duration(d) => d.is_zero(),
            Self::Timestamp(t) => t.is_zero(),
            Self::Quantity(q) => q.is_zero(),
            Self::Optional(o) => o.is_none(),
            _ => false,
        }
    }

    /// Converts this borrowed runtime value into an owned [`EvalValue`], copying any
    /// [`Self::ScratchBytes`] slice out of `scratch_bytes`.
    pub(crate) fn into_owned_with_scratch(self, scratch_bytes: &[u8]) -> EvalValue {
        match self {
            Self::Null => EvalValue::Null,
            Self::Bool(b) => EvalValue::Bool(b),
            Self::Int(i) => EvalValue::Int(i),
            Self::Uint(u) => EvalValue::Uint(u),
            Self::Double(d) => EvalValue::Double(d),
            Self::Str(s) => EvalValue::String(s.to_owned()),
            Self::OwnedStr(s) => EvalValue::String(s),
            Self::Bytes(b) => EvalValue::Bytes(b.to_vec()),
            Self::OwnedBytes(b) => EvalValue::Bytes(b),
            Self::ScratchBytes(_, 0) => EvalValue::Bytes(Vec::new()),
            Self::ScratchBytes(start, len) => EvalValue::Bytes(
                scratch_bytes
                    .get(start..start.saturating_add(len))
                    .unwrap_or(&[])
                    .to_vec(),
            ),
            Self::DocRef(v, ty) => doc_to_eval_value(v, ty),
            Self::List(items) => EvalValue::List(
                items
                    .into_iter()
                    .map(|x| x.into_owned_with_scratch(scratch_bytes))
                    .collect(),
            ),
            Self::Map(entries) => EvalValue::Map(
                entries
                    .into_iter()
                    .map(|(k, v)| {
                        (
                            k.into_owned_with_scratch(scratch_bytes),
                            v.into_owned_with_scratch(scratch_bytes),
                        )
                    })
                    .collect(),
            ),
            Self::Duration(d) => EvalValue::Duration(d),
            Self::Timestamp(t) => EvalValue::Timestamp(t),
            Self::Quantity(q) => EvalValue::Quantity(q),
            Self::Semver(v) => EvalValue::Semver(v),
            Self::Url(u) => EvalValue::Url(u),
            Self::Ip(ip) => EvalValue::Ip(ip),
            Self::Cidr(c) => EvalValue::Cidr(c),
            Self::TypeVal(t) => EvalValue::Type(t),
            Self::Format(f) => EvalValue::Format(f),
            Self::Optional(opt) => {
                EvalValue::Optional(opt.map(|v| Box::new(v.into_owned_with_scratch(scratch_bytes))))
            }
        }
    }
}

fn doc_to_eval_value(v: ValueRef<'_>, schema: Option<&CelType>) -> EvalValue {
    if let Ok(typed) = CelValue::from_doc_typed(v, schema) {
        if !matches!(typed, CelValue::DocRef(_, _)) {
            return typed.into_owned_with_scratch(&[]);
        }
    }
    match v.raw() {
        DynNode::Null => EvalValue::Null,
        DynNode::Bool(b) => EvalValue::Bool(b),
        DynNode::Int(i) => EvalValue::Int(i),
        DynNode::Uint(u) => EvalValue::Uint(u),
        DynNode::Float(f) => EvalValue::Double(f),
        DynNode::String(_) => EvalValue::String(v.as_str().unwrap_or("").to_owned()),
        DynNode::Array(_) => {
            let elem_ty = match schema {
                Some(CelType::List(ls)) => Some(&ls.elem),
                _ => None,
            };
            EvalValue::List(
                v.array_iter()
                    .map(|e| doc_to_eval_value(e, elem_ty))
                    .collect(),
            )
        }
        DynNode::Object(_) => EvalValue::Map(
            v.object_entries()
                .filter(|&(k, val)| match schema {
                    Some(CelType::Object(obj)) => is_visible_object_entry(obj, k, val),
                    _ => true,
                })
                .map(|(k, val)| {
                    let child_ty = match schema {
                        Some(CelType::Object(obj)) => obj.child_field_type(k),
                        Some(CelType::Map(ms)) => Some(&ms.value),
                        _ => None,
                    };
                    (
                        EvalValue::String(k.to_owned()),
                        doc_to_eval_value(val, child_ty),
                    )
                })
                .collect(),
        ),
    }
}

/// Owned CEL value returned by [`crate::CompiledProgram::eval`].
#[derive(Clone, Debug)]
pub enum EvalValue {
    /// `null`
    Null,
    /// `bool`
    Bool(bool),
    /// Signed 64-bit integer
    Int(i64),
    /// Unsigned 64-bit integer
    Uint(u64),
    /// IEEE-754 64-bit float
    Double(f64),
    /// UTF-8 string
    String(String),
    /// Raw byte vector
    Bytes(Vec<u8>),
    /// List of values
    List(Vec<EvalValue>),
    /// Map of `(key, value)` entries
    Map(Vec<(EvalValue, EvalValue)>),
    /// Kubernetes / protobuf `Duration`
    Duration(Duration),
    /// Kubernetes / protobuf `Timestamp`
    Timestamp(Time),
    /// Kubernetes `Quantity`
    Quantity(Quantity),
    /// Kubernetes CEL `Semver`
    Semver(Box<SemVer>),
    /// Parsed `URL`
    Url(Box<ParsedUrl>),
    /// Parsed `IP`
    Ip(IpAddr),
    /// Parsed `CIDR`
    Cidr(ParsedCidr),
    /// CEL `type` value
    Type(CelTypeKind),
    /// Kubernetes `Format` validator
    Format(FormatValidatorKind),
    /// Optional value
    Optional(Option<Box<EvalValue>>),
}

impl EvalValue {
    /// Returns the boolean value if this is [`EvalValue::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the signed integer value if this is [`EvalValue::Int`].
    #[must_use]
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// Returns the string slice if this is [`EvalValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

impl PartialEq for EvalValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Uint(a), Self::Uint(b)) => a == b,
            (Self::Double(a), Self::Double(b)) => a.partial_cmp(b) == Some(Ordering::Equal),
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::List(a), Self::List(b)) => a == b,
            (Self::Map(a), Self::Map(b)) => a == b,
            (Self::Duration(a), Self::Duration(b)) => a == b,
            (Self::Timestamp(a), Self::Timestamp(b)) => a == b,
            (Self::Quantity(a), Self::Quantity(b)) => a == b,
            (Self::Semver(a), Self::Semver(b)) => a == b,
            (Self::Url(a), Self::Url(b)) => a == b,
            (Self::Ip(a), Self::Ip(b)) => a == b,
            (Self::Cidr(a), Self::Cidr(b)) => a == b,
            (Self::Type(a), Self::Type(b)) => a == b,
            (Self::Format(a), Self::Format(b)) => a == b,
            (Self::Optional(a), Self::Optional(b)) => a == b,
            _ => false,
        }
    }
}

// ---------- CEL Cross-Type Numeric & Structural Equality / Ordering ----------

/// Exact IEEE-754 `2^63` (`9223372036854775808.0`).
pub(crate) const F64_2_POW_63: f64 = f64::from_bits(0x43e0_0000_0000_0000);
/// Exact IEEE-754 `-2^63` (`-9223372036854775808.0`).
pub(crate) const F64_NEG_2_POW_63: f64 = f64::from_bits(0xc3e0_0000_0000_0000);
/// Exact IEEE-754 `2^64` (`18446744073709551616.0`).
pub(crate) const F64_2_POW_64: f64 = f64::from_bits(0x43f0_0000_0000_0000);

/// Exact cross-type numeric comparison matching Kubernetes CEL `CrossTypeNumericComparisons`.
#[allow(clippy::cast_precision_loss)]
pub(crate) fn cmp_int_double(i: i64, d: f64) -> Option<Ordering> {
    if d.is_nan() {
        return None;
    }
    if d < F64_NEG_2_POW_63 {
        return Some(Ordering::Greater);
    }
    if d >= F64_2_POW_63 {
        return Some(Ordering::Less);
    }
    let trunc = d.trunc();
    #[allow(clippy::cast_possible_truncation)]
    let di = trunc as i64;
    match i.cmp(&di) {
        Ordering::Equal => 0.0f64.partial_cmp(&(d - trunc)),
        ord => Some(ord),
    }
}

/// Exact cross-type `u64` vs `f64` comparison.
#[allow(clippy::cast_precision_loss)]
pub(crate) fn cmp_uint_double(u: u64, d: f64) -> Option<Ordering> {
    if d.is_nan() {
        return None;
    }
    if d < 0.0 {
        return Some(Ordering::Greater);
    }
    if d >= F64_2_POW_64 {
        return Some(Ordering::Less);
    }
    let trunc = d.trunc();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let du = trunc as u64;
    match u.cmp(&du) {
        Ordering::Equal => 0.0f64.partial_cmp(&(d - trunc)),
        ord => Some(ord),
    }
}

/// Exact `i64` vs `u64` comparison.
pub(crate) fn cmp_int_uint(i: i64, u: u64) -> Ordering {
    if i < 0 {
        Ordering::Less
    } else {
        i.unsigned_abs().cmp(&u)
    }
}

/// Metered structural CEL equality (`==`), including cross-type numeric equality,
/// zero-copy `DocRef`, `ScratchBytes`, and deterministic cost charging on every
/// collection element comparison.
pub(crate) fn cel_eq_metered(
    a: &CelValue<'_>,
    b: &CelValue<'_>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    match (a, b) {
        (CelValue::Null, CelValue::Null) => Ok(true),
        (CelValue::Bool(x), CelValue::Bool(y)) => Ok(x == y),
        (CelValue::Int(x), CelValue::Int(y)) => Ok(x == y),
        (CelValue::Uint(x), CelValue::Uint(y)) => Ok(x == y),
        (CelValue::Double(x), CelValue::Double(y)) => Ok(x.partial_cmp(y) == Some(Ordering::Equal)),
        (CelValue::Int(x), CelValue::Uint(y)) => Ok(cmp_int_uint(*x, *y) == Ordering::Equal),
        (CelValue::Uint(x), CelValue::Int(y)) => Ok(cmp_int_uint(*y, *x) == Ordering::Equal),
        (CelValue::Int(x), CelValue::Double(y)) => {
            Ok(cmp_int_double(*x, *y) == Some(Ordering::Equal))
        }
        (CelValue::Double(x), CelValue::Int(y)) => {
            Ok(cmp_int_double(*y, *x) == Some(Ordering::Equal))
        }
        (CelValue::Uint(x), CelValue::Double(y)) => {
            Ok(cmp_uint_double(*x, *y) == Some(Ordering::Equal))
        }
        (CelValue::Double(x), CelValue::Uint(y)) => {
            Ok(cmp_uint_double(*y, *x) == Some(Ordering::Equal))
        }
        (CelValue::Str(_) | CelValue::OwnedStr(_), CelValue::Str(_) | CelValue::OwnedStr(_)) => {
            Ok(a.as_str() == b.as_str())
        }
        (
            CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _),
            CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _),
        ) => Ok(a.as_bytes(scratch_bytes) == b.as_bytes(scratch_bytes)),
        (CelValue::Duration(x), CelValue::Duration(y)) => Ok(x == y),
        (CelValue::Timestamp(x), CelValue::Timestamp(y)) => Ok(x == y),
        (CelValue::Quantity(x), CelValue::Quantity(y)) => Ok(x == y),
        (CelValue::Semver(x), CelValue::Semver(y)) => Ok(x == y),
        (CelValue::Url(x), CelValue::Url(y)) => Ok(x == y),
        (CelValue::Ip(x), CelValue::Ip(y)) => Ok(x == y),
        (CelValue::Cidr(x), CelValue::Cidr(y)) => Ok(x == y),
        (CelValue::TypeVal(x), CelValue::TypeVal(y)) => Ok(x == y),
        (CelValue::Format(x), CelValue::Format(y)) => Ok(x == y),
        (CelValue::Optional(x), CelValue::Optional(y)) => match (x, y) {
            (None, None) => Ok(true),
            (Some(xv), Some(yv)) => cel_eq_metered(xv, yv, scratch_bytes, cost),
            _ => Ok(false),
        },
        (CelValue::DocRef(va, ta), CelValue::DocRef(vb, tb)) => {
            doc_refs_eq_metered(*va, *ta, *vb, *tb, scratch_bytes, cost)
        }
        (CelValue::List(la), CelValue::List(lb)) => {
            if la.len() != lb.len() {
                return Ok(false);
            }
            for (x, y) in la.iter().zip(lb.iter()) {
                cost.charge(1)?;
                if !cel_eq_metered(x, y, scratch_bytes, cost)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (CelValue::List(la), CelValue::DocRef(vb, tb))
        | (CelValue::DocRef(vb, tb), CelValue::List(la)) => {
            list_and_doc_eq_metered(la, *vb, *tb, scratch_bytes, cost)
        }
        (CelValue::Map(ma), CelValue::Map(mb)) => maps_eq_metered(ma, mb, scratch_bytes, cost),
        (CelValue::Map(ma), CelValue::DocRef(vb, tb))
        | (CelValue::DocRef(vb, tb), CelValue::Map(ma)) => {
            map_and_doc_eq_metered(ma, *vb, *tb, scratch_bytes, cost)
        }
        _ => Ok(false),
    }
}

fn maps_eq_metered(
    ma: &[(CelValue<'_>, CelValue<'_>)],
    mb: &[(CelValue<'_>, CelValue<'_>)],
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    if ma.len() != mb.len() {
        return Ok(false);
    }
    for (ka, va) in ma {
        let mut found = None;
        for (kb, vb) in mb {
            cost.charge(1)?;
            if cel_eq_metered(ka, kb, scratch_bytes, cost)? {
                found = Some(vb);
                break;
            }
        }
        let Some(vb) = found else {
            return Ok(false);
        };
        if !cel_eq_metered(va, vb, scratch_bytes, cost)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn map_and_doc_eq_metered<'a>(
    ma: &[(CelValue<'a>, CelValue<'a>)],
    vb: ValueRef<'a>,
    tb: Option<&'a CelType>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    if !matches!(vb.raw(), DynNode::Object(_)) {
        return Ok(false);
    }
    let visible_len = match tb {
        Some(CelType::Object(obj)) => {
            let mut count = 0usize;
            for (k, fv) in vb.object_entries() {
                cost.charge(1)?;
                if is_visible_object_entry(obj, k, fv) {
                    count += 1;
                }
            }
            count
        }
        _ => vb.len(),
    };
    if visible_len != ma.len() {
        return Ok(false);
    }
    for (ka, va) in ma {
        cost.charge(1)?;
        let Some(k) = ka.as_str() else {
            return Ok(false);
        };
        let Some(raw_fv) = vb.field(k) else {
            return Ok(false);
        };
        if let Some(CelType::Object(obj)) = tb {
            if !is_visible_object_entry(obj, k, raw_fv) {
                return Ok(false);
            }
        }
        let child_ty = child_type_for_key(tb, k);
        let mark = scratch_bytes.len();
        let Ok(fv) = CelValue::from_doc_typed_scratch(raw_fv, child_ty, scratch_bytes) else {
            scratch_bytes.truncate(mark);
            return Ok(false);
        };
        let eq = cel_eq_metered(va, &fv, scratch_bytes, cost);
        scratch_bytes.truncate(mark);
        if !eq? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Schema-aware metered equality (`==` / `!=`) applying `x-kubernetes-list-type` (`set` / `map`)
/// semantics even when one or both operands are materialized [`CelValue::List`]s (e.g. after `+`),
/// while keeping left and right element schemas strictly separate so dynamic arrays never inherit
/// a typed object's field-pruning schema.
pub(crate) fn cel_eq_with_hint_metered(
    a: &CelValue<'_>,
    b: &CelValue<'_>,
    lhs_ty: Option<&CelType>,
    rhs_ty: Option<&CelType>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    if matches!(a, CelValue::Optional(_)) != matches!(b, CelValue::Optional(_)) {
        return Ok(false);
    }
    let la_schema = match lhs_ty {
        Some(CelType::List(ls)) => Some(ls.as_ref()),
        _ => None,
    };
    let lb_schema = match rhs_ty {
        Some(CelType::List(ls)) => Some(ls.as_ref()),
        _ => None,
    };
    let special_list = la_schema
        .filter(|ls| ls.list_type != CelListType::Atomic)
        .or_else(|| lb_schema.filter(|ls| ls.list_type != CelListType::Atomic));
    if let Some(ls) = special_list {
        if is_list_for_eq(a) && is_list_for_eq(b) {
            let elem_a = la_schema.map(|l| &l.elem);
            let elem_b = lb_schema.map(|l| &l.elem);
            let mark = scratch_bytes.len();
            let la = materialize_list_for_eq(a, elem_a, scratch_bytes, cost)?;
            let lb = materialize_list_for_eq(b, elem_b, scratch_bytes, cost)?;
            if let (Some(la), Some(lb)) = (la, lb) {
                let res = lists_eq_with_schema_metered(&la, &lb, ls, scratch_bytes, cost);
                scratch_bytes.truncate(mark);
                return res;
            }
            scratch_bytes.truncate(mark);
        }
    }
    cel_eq_metered(a, b, scratch_bytes, cost)
}

#[inline]
fn is_list_for_eq(v: &CelValue<'_>) -> bool {
    matches!(v, CelValue::List(_))
        || matches!(v, CelValue::DocRef(d, _) if matches!(d.raw(), DynNode::Array(_)))
}

fn materialize_list_for_eq<'a>(
    v: &CelValue<'a>,
    elem_ty: Option<&'a CelType>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<Option<Vec<CelValue<'a>>>, CelError> {
    match v {
        CelValue::List(items) => Ok(Some(items.clone())),
        CelValue::DocRef(d, ty) if matches!(d.raw(), DynNode::Array(_)) => {
            let et = match ty {
                Some(CelType::List(ls)) => Some(&ls.elem),
                Some(CelType::Dyn) => None,
                _ => elem_ty,
            };
            let mut out = Vec::with_capacity(d.len());
            for elem in d.array_iter() {
                cost.charge(1)?;
                out.push(
                    CelValue::from_doc_typed_scratch(elem, et, scratch_bytes)
                        .unwrap_or_else(|_| CelValue::from_doc(elem)),
                );
            }
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

#[inline]
fn is_visible_for_type(ty: Option<&CelType>, k: &str, fv: ValueRef<'_>) -> bool {
    match ty {
        Some(CelType::Object(obj)) => is_visible_object_entry(obj, k, fv),
        _ => true,
    }
}

#[inline]
fn child_type_for_key<'a>(ty: Option<&'a CelType>, k: &str) -> Option<&'a CelType> {
    match ty {
        Some(CelType::Object(obj)) => obj.child_field_type(k),
        Some(CelType::Map(ms)) => Some(&ms.value),
        _ => None,
    }
}

fn doc_refs_eq_metered<'a>(
    va: ValueRef<'a>,
    ta: Option<&'a CelType>,
    vb: ValueRef<'a>,
    tb: Option<&'a CelType>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    match (va.raw(), vb.raw()) {
        (DynNode::Array(_), DynNode::Array(_)) => {
            let la_schema = match ta {
                Some(CelType::List(ls)) => Some(ls.as_ref()),
                _ => None,
            };
            let lb_schema = match tb {
                Some(CelType::List(ls)) => Some(ls.as_ref()),
                _ => None,
            };
            if let Some(ls) = la_schema
                .filter(|ls| ls.list_type != CelListType::Atomic)
                .or_else(|| lb_schema.filter(|ls| ls.list_type != CelListType::Atomic))
                .or(la_schema)
                .or(lb_schema)
            {
                if va.len() != vb.len() {
                    return Ok(false);
                }
                let elem_a = la_schema.map(|l| &l.elem);
                let elem_b = lb_schema.map(|l| &l.elem);
                let mark = scratch_bytes.len();
                let mut la = Vec::with_capacity(va.len());
                for e in va.array_iter() {
                    cost.charge(1)?;
                    la.push(
                        CelValue::from_doc_typed_scratch(e, elem_a, scratch_bytes)
                            .unwrap_or_else(|_| CelValue::from_doc(e)),
                    );
                }
                let mut lb = Vec::with_capacity(vb.len());
                for e in vb.array_iter() {
                    cost.charge(1)?;
                    lb.push(
                        CelValue::from_doc_typed_scratch(e, elem_b, scratch_bytes)
                            .unwrap_or_else(|_| CelValue::from_doc(e)),
                    );
                }
                let res = lists_eq_with_schema_metered(&la, &lb, ls, scratch_bytes, cost);
                scratch_bytes.truncate(mark);
                return res;
            }
            cost.charge((va.len().min(vb.len()) as u64).max(1))?;
            Ok(va
                .doc()
                .subtree_eq_json_numeric(va.node_id(), vb.doc(), vb.node_id()))
        }
        (DynNode::Object(_), DynNode::Object(_)) => {
            if matches!(ta, Some(CelType::Object(_) | CelType::Map(_)))
                || matches!(tb, Some(CelType::Object(_) | CelType::Map(_)))
            {
                return objects_doc_eq_metered(va, ta, vb, tb, scratch_bytes, cost);
            }
            cost.charge((va.len().min(vb.len()) as u64).max(1))?;
            Ok(va
                .doc()
                .subtree_eq_json_numeric(va.node_id(), vb.doc(), vb.node_id()))
        }
        _ => Ok(va
            .doc()
            .subtree_eq_json_numeric(va.node_id(), vb.doc(), vb.node_id())),
    }
}

fn objects_doc_eq_metered<'a>(
    va: ValueRef<'a>,
    ta: Option<&'a CelType>,
    vb: ValueRef<'a>,
    tb: Option<&'a CelType>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    if !matches!(ta, Some(CelType::Object(_)))
        && !matches!(tb, Some(CelType::Object(_)))
        && (va.is_empty() || vb.is_empty())
    {
        return Ok(va.len() == vb.len());
    }
    let mut count_a = 0usize;
    for (k, fv) in va.object_entries() {
        cost.charge(1)?;
        if is_visible_for_type(ta, k, fv) {
            count_a += 1;
        }
    }
    let mut count_b = 0usize;
    for (k, fv) in vb.object_entries() {
        cost.charge(1)?;
        if is_visible_for_type(tb, k, fv) {
            count_b += 1;
        }
    }
    if count_a != count_b {
        return Ok(false);
    }
    for (k, fv_a) in va.object_entries() {
        cost.charge(1)?;
        if !is_visible_for_type(ta, k, fv_a) {
            continue;
        }
        let Some(fv_b) = vb.field(k) else {
            return Ok(false);
        };
        if !is_visible_for_type(tb, k, fv_b) {
            return Ok(false);
        }
        let child_ta = child_type_for_key(ta, k);
        let child_tb = child_type_for_key(tb, k);
        let mark = scratch_bytes.len();
        let ca = CelValue::from_doc_typed_scratch(fv_a, child_ta, scratch_bytes)
            .unwrap_or_else(|_| CelValue::from_doc(fv_a));
        let cb = CelValue::from_doc_typed_scratch(fv_b, child_tb, scratch_bytes)
            .unwrap_or_else(|_| CelValue::from_doc(fv_b));
        let eq = cel_eq_metered(&ca, &cb, scratch_bytes, cost);
        scratch_bytes.truncate(mark);
        if !eq? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn list_and_doc_eq_metered<'a>(
    la: &[CelValue<'a>],
    vb: ValueRef<'a>,
    tb: Option<&'a CelType>,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    if !matches!(vb.raw(), DynNode::Array(_)) || vb.len() != la.len() {
        return Ok(false);
    }
    if let Some(CelType::List(ls)) = tb {
        let mark = scratch_bytes.len();
        let mut lb = Vec::with_capacity(vb.len());
        for e in vb.array_iter() {
            cost.charge(1)?;
            lb.push(
                CelValue::from_doc_typed_scratch(e, Some(&ls.elem), scratch_bytes)
                    .unwrap_or_else(|_| CelValue::from_doc(e)),
            );
        }
        let res = lists_eq_with_schema_metered(la, &lb, ls, scratch_bytes, cost);
        scratch_bytes.truncate(mark);
        return res;
    }
    for (x, y) in la.iter().zip(vb.array_iter()) {
        cost.charge(1)?;
        if !cel_eq_metered(x, &CelValue::from_doc(y), scratch_bytes, cost)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn lists_eq_with_schema_metered(
    la: &[CelValue<'_>],
    lb: &[CelValue<'_>],
    ls: &ListSchema,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    if la.len() != lb.len() {
        return Ok(false);
    }
    match ls.list_type {
        CelListType::Atomic => {
            for (x, y) in la.iter().zip(lb.iter()) {
                cost.charge(1)?;
                if !cel_eq_metered(x, y, scratch_bytes, cost)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        CelListType::Set => {
            // Order-independent set equality (matching upstream `unstructuredSetList.Equal`),
            // charging every element comparison against `CostTracker`.
            for a in la {
                let mut found = false;
                for b in lb {
                    cost.charge(1)?;
                    if cel_eq_metered(a, b, scratch_bytes, cost)? {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Ok(false);
                }
            }
            for b in lb {
                let mut found = false;
                for a in la {
                    cost.charge(1)?;
                    if cel_eq_metered(a, b, scratch_bytes, cost)? {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        CelListType::Map => {
            let keys = ls.map_keys();
            if keys.is_empty() {
                for (x, y) in la.iter().zip(lb.iter()) {
                    cost.charge(1)?;
                    if !cel_eq_metered(x, y, scratch_bytes, cost)? {
                        return Ok(false);
                    }
                }
                return Ok(true);
            }
            // Order-independent equality keyed by `x-kubernetes-list-map-keys`,
            // charging every key check and element equality against `CostTracker`.
            for a in la {
                let mut matched = None;
                for b in lb {
                    cost.charge(1)?;
                    if map_list_keys_match_metered(a, b, keys, scratch_bytes, cost)? {
                        matched = Some(b);
                        break;
                    }
                }
                let Some(b) = matched else {
                    return Ok(false);
                };
                if !cel_eq_metered(a, b, scratch_bytes, cost)? {
                    return Ok(false);
                }
            }
            for b in lb {
                let mut matched = None;
                for a in la {
                    cost.charge(1)?;
                    if map_list_keys_match_metered(a, b, keys, scratch_bytes, cost)? {
                        matched = Some(a);
                        break;
                    }
                }
                let Some(a) = matched else {
                    return Ok(false);
                };
                if !cel_eq_metered(a, b, scratch_bytes, cost)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
}

/// Returns `true` if two map-list elements have identical values for all `map_keys`,
/// metering each key extraction/comparison against `CostTracker`.
pub(crate) fn map_list_keys_match_metered(
    a: &CelValue<'_>,
    b: &CelValue<'_>,
    keys: &[String],
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<bool, CelError> {
    for k in keys {
        cost.charge(1)?;
        let mark = scratch_bytes.len();
        let ka = extract_map_key_field(a, k, scratch_bytes, cost)?;
        let kb = extract_map_key_field(b, k, scratch_bytes, cost)?;
        let eq = match (ka, kb) {
            (Some(va), Some(vb)) => cel_eq_metered(&va, &vb, scratch_bytes, cost),
            _ => Ok(false),
        };
        scratch_bytes.truncate(mark);
        if !eq? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn extract_map_key_field<'a>(
    item: &CelValue<'a>,
    key: &str,
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<Option<CelValue<'a>>, CelError> {
    match item {
        CelValue::DocRef(v, ty) if matches!(v.raw(), DynNode::Object(_)) => {
            let Some(fv) = v.field(key) else {
                return Ok(None);
            };
            let child_ty = child_type_for_key(*ty, key);
            Ok(CelValue::from_doc_typed_scratch(fv, child_ty, scratch_bytes).ok())
        }
        CelValue::Map(entries) => {
            let needle = CelValue::Str(key);
            for (k, v) in entries {
                cost.charge(1)?;
                if cel_eq_metered(k, &needle, scratch_bytes, cost)? {
                    return Ok(Some(v.clone()));
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// Parses an OpenAPI `format: date-time` or `format: date` string into [`rk_api_meta::Time`].
pub(crate) fn parse_openapi_timestamp(s: &str) -> Result<Time, CelError> {
    if let Ok(t) = Time::parse(s) {
        return Ok(t);
    }
    if let Some((y, m, d)) = parse_rfc3339_date_parts(s) {
        let days = crate::stdlib::days_from_civil(i64::from(y), m, d);
        let secs = days.saturating_mul(86_400);
        return Ok(Time::from_unix_seconds(secs));
    }
    Err(err_msg1(
        CelErrorKind::InvalidArgument,
        "invalid OpenAPI timestamp/date value",
        s,
    ))
}

fn parse_rfc3339_date_parts(s: &str) -> Option<(u32, u32, u32)> {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    let y: u32 = s.get(0..4)?.parse().ok()?;
    let m: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) => 29,
        2 => 28,
        _ => return None,
    };
    if (1..=max_d).contains(&d) {
        Some((y, m, d))
    } else {
        None
    }
}

/// Parses an OpenAPI `format: duration` string (Go duration or ISO-8601 `P[nD]T[nH][nM][nS]`).
pub(crate) fn parse_openapi_duration(s: &str) -> Result<Duration, CelError> {
    if let Ok(d) = Duration::parse(s) {
        return Ok(d);
    }
    if let Some(d) = parse_iso8601_duration(s) {
        return Ok(d);
    }
    Err(err_msg1(
        CelErrorKind::InvalidArgument,
        "invalid OpenAPI duration value",
        s,
    ))
}

fn parse_iso8601_duration(s: &str) -> Option<Duration> {
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let mut rest = rest.strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }
    let mut in_time = false;
    let mut total_ns: i64 = 0;
    let mut saw_part = false;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('T') {
            if in_time {
                return None;
            }
            in_time = true;
            rest = r;
            continue;
        }
        let digit_end = rest
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(rest.len());
        if digit_end == 0 {
            return None;
        }
        let num: i64 = rest.get(..digit_end)?.parse().ok()?;
        let unit = rest.as_bytes().get(digit_end).copied()?;
        rest = rest.get(digit_end + 1..)?;
        let mult: i64 = match (in_time, unit) {
            (false, b'D') => 86_400_000_000_000,
            (true, b'H') => 3_600_000_000_000,
            (true, b'M') => 60_000_000_000,
            (true, b'S') => 1_000_000_000,
            _ => return None,
        };
        total_ns = total_ns.checked_add(num.checked_mul(mult)?)?;
        saw_part = true;
    }
    if !saw_part {
        return None;
    }
    if neg {
        total_ns = total_ns.checked_neg()?;
    }
    Some(Duration::from_nanos(total_ns))
}

/// Strict RFC 4648 base64 decoder for OpenAPI `format: byte` strings (zero external deps).
pub(crate) fn decode_base64_strict(s: &str) -> Result<Vec<u8>, CelError> {
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    decode_base64_into(s, &mut out)?;
    Ok(out)
}

/// Decodes an RFC 4648 base64 string directly into a reusable `out` buffer (zero heap
/// allocations once `out` has sufficient capacity).
pub(crate) fn decode_base64_into(s: &str, out: &mut Vec<u8>) -> Result<(), CelError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Ok(());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(err_msg1(
            CelErrorKind::InvalidArgument,
            "invalid base64 byte string",
            s,
        ));
    }
    out.reserve((bytes.len() / 4) * 3);
    let mut chunks = bytes.chunks_exact(4).peekable();
    while let Some(chunk) = chunks.next() {
        let is_last = chunks.peek().is_none();
        let (Some(&c0), Some(&c1), Some(&c2), Some(&c3)) =
            (chunk.first(), chunk.get(1), chunk.get(2), chunk.get(3))
        else {
            break;
        };
        let Some(v0) = b64_val(c0) else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "invalid base64 character",
            ));
        };
        let Some(v1) = b64_val(c1) else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "invalid base64 character",
            ));
        };
        out.push((v0 << 2) | (v1 >> 4));
        if c2 == b'=' {
            if !is_last || c3 != b'=' {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "invalid base64 padding",
                ));
            }
            break;
        }
        let Some(v2) = b64_val(c2) else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "invalid base64 character",
            ));
        };
        out.push((v1 << 4) | (v2 >> 2));
        if c3 == b'=' {
            if !is_last {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "invalid base64 padding",
                ));
            }
            break;
        }
        let Some(v3) = b64_val(c3) else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "invalid base64 character",
            ));
        };
        out.push((v2 << 6) | v3);
    }
    Ok(())
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Outcome of a relational operator (`<`, `<=`, `>`, `>=`): `None` with a NaN
/// operand, which orders before, after and equal to nothing (cel-go v0.33;
/// earlier releases failed with "NaN values cannot be ordered").
pub(crate) fn cel_rel(
    a: &CelValue<'_>,
    b: &CelValue<'_>,
    scratch_bytes: &[u8],
) -> Result<Option<Ordering>, CelError> {
    let nan = |v: &CelValue<'_>| matches!(v, CelValue::Double(d) if d.is_nan());
    if nan(a) || nan(b) {
        return Ok(None);
    }
    cel_cmp(a, b, scratch_bytes).map(Some)
}

/// Order of two CEL values of one orderable type.
pub(crate) fn cel_cmp(
    a: &CelValue<'_>,
    b: &CelValue<'_>,
    scratch_bytes: &[u8],
) -> Result<Ordering, CelError> {
    let ord = match (a, b) {
        (CelValue::Bool(x), CelValue::Bool(y)) => Some(x.cmp(y)),
        (CelValue::Int(x), CelValue::Int(y)) => Some(x.cmp(y)),
        (CelValue::Uint(x), CelValue::Uint(y)) => Some(x.cmp(y)),
        (CelValue::Double(x), CelValue::Double(y)) => x.partial_cmp(y),
        (CelValue::Int(x), CelValue::Uint(y)) => Some(cmp_int_uint(*x, *y)),
        (CelValue::Uint(x), CelValue::Int(y)) => Some(cmp_int_uint(*y, *x).reverse()),
        (CelValue::Int(x), CelValue::Double(y)) => cmp_int_double(*x, *y),
        (CelValue::Double(x), CelValue::Int(y)) => cmp_int_double(*y, *x).map(Ordering::reverse),
        (CelValue::Uint(x), CelValue::Double(y)) => cmp_uint_double(*x, *y),
        (CelValue::Double(x), CelValue::Uint(y)) => cmp_uint_double(*y, *x).map(Ordering::reverse),
        (CelValue::Str(_) | CelValue::OwnedStr(_), CelValue::Str(_) | CelValue::OwnedStr(_)) => {
            Some(a.as_str().unwrap_or("").cmp(b.as_str().unwrap_or("")))
        }
        (
            CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _),
            CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _),
        ) => Some(
            a.as_bytes(scratch_bytes)
                .unwrap_or(&[])
                .cmp(b.as_bytes(scratch_bytes).unwrap_or(&[])),
        ),
        (CelValue::Duration(x), CelValue::Duration(y)) => Some(x.cmp(y)),
        (CelValue::Timestamp(x), CelValue::Timestamp(y)) => Some(x.cmp(y)),
        (CelValue::Quantity(x), CelValue::Quantity(y)) => Some(x.cmp(y)),
        (CelValue::Semver(x), CelValue::Semver(y)) => Some(x.precedence(y)),
        _ => None,
    };
    ord.ok_or_else(|| err_cold(CelErrorKind::TypeError, "values are not order-comparable"))
}
