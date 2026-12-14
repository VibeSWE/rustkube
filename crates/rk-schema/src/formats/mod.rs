//! OpenAPI v3 `format` validation exactly as upstream v1.37.3 applies it to
//! custom resources (F-333).
//!
//! # Which formats upstream validates
//!
//! `k8s.io/apiextensions-apiserver/pkg/apiserver/validation/formats.go:33-82`
//! (`supportedVersionedFormats`) lists the string formats a CRD may use:
//! `bsonobjectid uri email hostname ipv4 ipv6 cidr mac uuid uuid3 uuid4 uuid5
//! isbn isbn10 isbn13 creditcard ssn hexcolor rgbcolor byte password date
//! duration datetime` (since 1.0) and `k8s-short-name k8s-long-name` (since
//! 1.34). `NewSchemaValidator` (`validation.go:96-118`) runs
//! `StripUnsupportedFormatsPostProcessorForVersion` (`formats.go:93-124`) over
//! every schema node first:
//!
//! * a node typed `string`, or untyped (an `x-kubernetes-int-or-string` union
//!   has two types and counts as untyped), keeps its format only when the name
//!   with every `-` removed is in that set (`formats.go:105`); the lookup is
//!   case-sensitive, so `date-time`, `datetime` and `d-a-t-e` count but `Date`
//!   does not;
//! * an `integer` node keeps only `int32`/`int64` and a `number` node only
//!   `float`/`double`. These are not hints: kube-openapi's numeric
//!   validator checks the value against the format's range
//!   (`validate/validator.go:76-88,150-151`, `IsValueValidAgainstRange`),
//!   so `int32` refuses `2147483648` and `float` refuses a value past
//!   float32 (apiextensions `validation_test.go:683-721`). RustKube does not
//!   check those ranges yet: a known gap tracked as its own parity row
//!   (F-333 audit2 R2-07), outside the string formats here;
//! * any other format is dropped: unknown and custom formats never reject a
//!   value.
//!
//! kube-openapi then validates a kept format only for a string value
//! (`pkg/validation/validate/formats.go:35-49`: `kind == reflect.String`), with
//! the checker that `strfmt.Default` registers under that name
//! (`pkg/validation/strfmt/default.go:149-206`, `date.go:25`, `time.go:26`,
//! `duration.go:29`, `bson.go:24`, `kubernetes-extensions.go:29-32`). A failure
//! reads `<path> in body must be of type <format as written>: "<value>"`.
//!
//! # Unknown formats on the CRD itself
//!
//! The CRD is accepted and keeps the format; create warns
//! `unrecognized format "<f>"` for every unsupported one and update only for a
//! newly introduced one (`registry/customresourcedefinition/strategy.go:126-197`,
//! `formats.go:126-155` `GetUnrecognizedFormats`). See [`is_unrecognized_format`].
//!
//! # Ratcheting
//!
//! CR updates go through the ratcheting validator (`validation.go:120-126`,
//! `CRDValidationRatcheting`, GA and locked on): a format error on a value
//! that is unchanged from the stored object is dropped. `rk-schema` already
//! ratchets every value error in `CompiledSchema::validate_update`, so format
//! errors follow the same rule.
//!
//! # Fidelity notes
//!
//! Each checker is a port of the Go code it names: the `govalidator`/`strfmt`
//! regular expressions and small parsers are in `text` (verbatim patterns
//! with Go's ASCII-only `\d`/`\s` spelled out); `net.ParseIP`,
//! `k8s.io/utils/net.ParseIPSloppy`/`ParseCIDRSloppy`, `net.ParseMAC` and
//! `url.ParseRequestURI` are in `net`; `net/mail.ParseAddress` is in `mail`.
//! `src/formats/tests.rs` checks them against a corpus labelled by upstream's
//! own validator. `hostname`'s `\p{L}`/`\p{S}` are Go 1.26's Unicode 15
//! tables (`unicode15`), not the `regex` crate's later ones.
//!
//! # Type decisions follow the kept format
//!
//! kube-openapi's type check reads the format left after stripping
//! (`validate/type.go:157-167`), and so does `rk-schema`: a `string` node
//! with a kept format accepts an array (upstream stores `[1]` there; no
//! string check applies to it), and an untyped node (no `type`, e.g.
//! `x-kubernetes-preserve-unknown-fields: true`) with a kept format rejects
//! a boolean, number or object as not of that format. A stripped format
//! changes neither. A format error is `FieldValueTypeInvalid`, as upstream's
//! `InvalidType` becomes `field.TypeInvalid` (`validation.go:221-226`).
//!
//! # Persisted values
//!
//! Format checks are admission checks: a CRD's `default`s are checked when
//! an API create or update admits them (every version of an update, its
//! unchanged ones too, as upstream's `ValidateDefaults`, F-320 audit2
//! R5-3), never when a stored CRD is compiled (cold load, refresh,
//! migration),
//! and migration moves stored custom resources with
//! `CompiledSchema::validate_persisted`, which skips them (F-333 audit2
//! A2-01/A2-02). Rollback note: this release admits values rc16 refused,
//! such as an `ipv4` default `"01.02.03.004"` (Go's sloppy parser allows
//! leading zeros, rc16's `Ipv4Addr` did not); rc16 compiles stored CRDs
//! with default validation, so it would stop serving a CRD whose default
//! only this release admits. Remove or fix such defaults before a downgrade.

mod mail;
mod net;
mod text;
mod unicode15;

/// Recognized OpenAPI v3 `format` values (upstream `supportedVersionedFormats`
/// plus the numeric formats).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FormatKind {
    /// `bsonobjectid`: 24 hex digits (12 bytes).
    BsonObjectId,
    /// `uri`: Go `url.ParseRequestURI`.
    Uri,
    /// `email`: Go `net/mail.ParseAddress`.
    Email,
    /// `hostname`: the strfmt RFC 1034 pattern plus length limits.
    Hostname,
    /// `ipv4`: `ParseIPSloppy` (leading zeros allowed) and a `.`.
    Ipv4,
    /// `ipv6`: Go `net.ParseIP` and a `:`.
    Ipv6,
    /// `cidr`: `ParseCIDRSloppy`.
    Cidr,
    /// `mac`: Go `net.ParseMAC`.
    Mac,
    /// `uuid`: any-version UUID, dashes optional, any case.
    Uuid,
    /// `uuid3`.
    Uuid3,
    /// `uuid4`.
    Uuid4,
    /// `uuid5`.
    Uuid5,
    /// `isbn`: ISBN-10 or ISBN-13.
    Isbn,
    /// `isbn10`.
    Isbn10,
    /// `isbn13`.
    Isbn13,
    /// `creditcard`: card-number pattern and Luhn checksum.
    CreditCard,
    /// `ssn`: US social security number pattern.
    Ssn,
    /// `hexcolor`: `#RGB` / `#RRGGBB`, `#` optional.
    HexColor,
    /// `rgbcolor`: `rgb(r, g, b)`.
    RgbColor,
    /// `byte`: standard padded base64.
    Byte,
    /// `password`: any string.
    Password,
    /// `date`: RFC 3339 full-date.
    Date,
    /// `duration`: Go `time.ParseDuration` or the strfmt unit fallback.
    Duration,
    /// `datetime` / `date-time`: strfmt `IsDateTime`.
    DateTime,
    /// `k8s-short-name`: an RFC 1123 label.
    K8sShortName,
    /// `k8s-long-name`: an RFC 1123 subdomain.
    K8sLongName,
    /// `int32`: upstream range-checks it on numbers (`validator.go:150-151`);
    /// RustKube does not yet (F-333 audit2 R2-07 parity gap).
    Int32,
    /// `int64`: upstream range-checks it on numbers (`validator.go:150-151`);
    /// RustKube does not yet (F-333 audit2 R2-07 parity gap).
    Int64,
    /// `float`: upstream range-checks it on numbers (`validator.go:150-151`);
    /// RustKube does not yet (F-333 audit2 R2-07 parity gap).
    Float,
    /// `double`: upstream range-checks it on numbers (`validator.go:150-151`);
    /// RustKube does not yet (F-333 audit2 R2-07 parity gap).
    Double,
    /// Unknown or custom format: ignored, as upstream strips it.
    Other,
}

impl FormatKind {
    /// Parses an OpenAPI v3 `format` the way upstream looks it up: the numeric
    /// formats by exact name, string formats with every `-` removed
    /// (`formats.go:105`), case-sensitively.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "int32" => return Self::Int32,
            "int64" => return Self::Int64,
            "float" => return Self::Float,
            "double" => return Self::Double,
            _ => {}
        }
        match s.replace('-', "").as_str() {
            "bsonobjectid" => Self::BsonObjectId,
            "uri" => Self::Uri,
            "email" => Self::Email,
            "hostname" => Self::Hostname,
            "ipv4" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            "cidr" => Self::Cidr,
            "mac" => Self::Mac,
            "uuid" => Self::Uuid,
            "uuid3" => Self::Uuid3,
            "uuid4" => Self::Uuid4,
            "uuid5" => Self::Uuid5,
            "isbn" => Self::Isbn,
            "isbn10" => Self::Isbn10,
            "isbn13" => Self::Isbn13,
            "creditcard" => Self::CreditCard,
            "ssn" => Self::Ssn,
            "hexcolor" => Self::HexColor,
            "rgbcolor" => Self::RgbColor,
            "byte" => Self::Byte,
            "password" => Self::Password,
            "date" => Self::Date,
            "duration" => Self::Duration,
            "datetime" => Self::DateTime,
            "k8sshortname" => Self::K8sShortName,
            "k8slongname" => Self::K8sLongName,
            _ => Self::Other,
        }
    }

    /// Whether upstream keeps this format on a `string`, untyped or
    /// int-or-string node (`formats.go:103-108`).
    #[must_use]
    pub const fn is_string_format(self) -> bool {
        !matches!(
            self,
            Self::Int32 | Self::Int64 | Self::Float | Self::Double | Self::Other
        )
    }

    /// Whether the string `s` passes this format's upstream checker. Formats
    /// upstream strips from string nodes (numeric formats, unknown names)
    /// accept every string.
    #[must_use]
    pub fn accepts(self, s: &str) -> bool {
        match self {
            Self::BsonObjectId => text::is_bson_object_id(s),
            Self::Uri => net::is_request_uri(s),
            Self::Email => mail::is_email(s),
            Self::Hostname => text::is_hostname(s),
            Self::Ipv4 => net::sloppy_parse_ip(s.as_bytes()) && s.contains('.'),
            Self::Ipv6 => net::std_parse_ip(s.as_bytes()) && s.contains(':'),
            Self::Cidr => net::sloppy_parse_cidr(s.as_bytes()),
            Self::Mac => net::is_mac(s.as_bytes()),
            Self::Uuid => text::is_uuid(s),
            Self::Uuid3 => text::is_uuid3(s),
            Self::Uuid4 => text::is_uuid4(s),
            Self::Uuid5 => text::is_uuid5(s),
            Self::Isbn => text::is_isbn10(s) || text::is_isbn13(s),
            Self::Isbn10 => text::is_isbn10(s),
            Self::Isbn13 => text::is_isbn13(s),
            Self::CreditCard => text::is_credit_card(s),
            Self::Ssn => text::is_ssn(s),
            Self::HexColor => text::is_hexcolor(s),
            Self::RgbColor => text::is_rgbcolor(s),
            Self::Byte => text::is_base64(s),
            Self::Date => text::is_date(s),
            Self::Duration => text::is_duration(s),
            Self::DateTime => text::is_date_time(s),
            Self::K8sShortName => text::is_short_name(s),
            Self::K8sLongName => text::is_long_name(s),
            Self::Password
            | Self::Int32
            | Self::Int64
            | Self::Float
            | Self::Double
            | Self::Other => true,
        }
    }
}

/// Upstream `GetUnrecognizedFormats` for one schema node (`formats.go:126-155`):
/// whether a CRD write warns `unrecognized format "<format>"`. `schema_type` is
/// the node's `type` (empty when absent, as for int-or-string).
#[must_use]
pub fn is_unrecognized_format(schema_type: &str, format: &str) -> bool {
    if format.is_empty() {
        return false;
    }
    match schema_type {
        "" | "string" => !FormatKind::parse(format).is_string_format(),
        "integer" => format != "int32" && format != "int64",
        "number" => format != "float" && format != "double",
        _ => true,
    }
}

#[cfg(test)]
mod tests;
