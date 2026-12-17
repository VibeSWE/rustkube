//! Kubernetes media types, RFC 7231 Accept parsing, and content-type selection.

use crate::error::{WireError, WireErrorKind, err_cold};

/// Standard Kubernetes JSON media type.
pub const MIME_JSON: &str = "application/json";
/// Kubernetes protobuf media type (`k8s\0` envelope format).
pub const MIME_PROTOBUF: &str = "application/vnd.kubernetes.protobuf";
/// YAML media type.
pub const MIME_YAML: &str = "application/yaml";
/// Server-side apply YAML media type.
pub const MIME_APPLY_YAML: &str = "application/apply-patch+yaml";
/// RFC 6902 JSON Patch media type.
pub const MIME_JSON_PATCH: &str = "application/json-patch+json";
/// RFC 7386 JSON Merge Patch media type.
pub const MIME_MERGE_PATCH: &str = "application/merge-patch+json";
/// Kubernetes strategic merge patch media type.
pub const MIME_STRATEGIC_MERGE_PATCH: &str = "application/strategic-merge-patch+json";
/// Accept value requesting `meta.k8s.io/v1` `Table` JSON responses.
pub const ACCEPT_TABLE_JSON: &str = "application/json;as=Table;g=meta.k8s.io;v=v1";
/// Accept value preferring Kubernetes protobuf and falling back to JSON.
pub const ACCEPT_PROTO_OR_JSON: &str = "application/vnd.kubernetes.protobuf,application/json";
/// Accept value requesting aggregated discovery v2 JSON.
pub const ACCEPT_AGGREGATED_DISCOVERY_V2: &str =
    "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList";

/// Serialization format selected for a Kubernetes response body.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum WireFormat {
    /// JSON (`application/json`).
    Json,
    /// Kubernetes `k8s\0` protobuf (`application/vnd.kubernetes.protobuf`).
    Protobuf,
}

impl WireFormat {
    /// Returns the canonical media type for this format.
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            Self::Json => MIME_JSON,
            Self::Protobuf => MIME_PROTOBUF,
        }
    }
}

/// Parsed media type with parameters extracted (borrowed from the input).
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct MediaType<'a> {
    /// Normalized-essence slice (`type/subtype`) without parameters.
    pub essence: &'a str,
    /// Media type name (the part before `/`).
    pub type_: &'a str,
    /// Media subtype (the part after `/`).
    pub subtype: &'a str,
    /// Value of the `as` parameter (e.g. `Table`).
    pub as_param: Option<&'a str>,
    /// Value of the `g` parameter (API group).
    pub group: Option<&'a str>,
    /// Value of the `v` parameter (API version).
    pub version: Option<&'a str>,
    /// Value of the `q` quality parameter, when present.
    pub quality: Option<f32>,
}

impl<'a> MediaType<'a> {
    /// Parses one media type (parameters are stripped into dedicated fields).
    ///
    /// # Errors
    /// Returns [`WireErrorKind::InvalidMediaType`] when the type/subtype or any
    /// parameter is malformed, or when `q` is outside `0.0..=1.0`.
    pub fn parse(input: &'a str) -> Result<Self, WireError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(err_cold(
                WireErrorKind::InvalidMediaType,
                input.len(),
                "empty media type",
            ));
        }
        let mut segments = split_params(trimmed);
        let essence_raw = segments.next().unwrap_or("").trim();
        let (type_, subtype) = essence_raw.split_once('/').ok_or_else(|| {
            err_cold(
                WireErrorKind::InvalidMediaType,
                input.len(),
                "media type must contain `/`",
            )
        })?;
        if !is_token(type_) || !is_token(subtype) {
            return Err(err_cold(
                WireErrorKind::InvalidMediaType,
                input.len(),
                "media type contains invalid token characters",
            ));
        }
        let mut parsed = Self {
            essence: essence_raw,
            type_,
            subtype,
            as_param: None,
            group: None,
            version: None,
            quality: None,
        };
        for segment in segments {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let (key, raw_value) = segment.split_once('=').ok_or_else(|| {
                err_cold(
                    WireErrorKind::InvalidMediaType,
                    input.len(),
                    "media type parameter is missing `=`",
                )
            })?;
            let key = key.trim();
            if !is_token(key) {
                return Err(err_cold(
                    WireErrorKind::InvalidMediaType,
                    input.len(),
                    "media type parameter name is invalid",
                ));
            }
            let value = unquote(raw_value.trim())?;
            if key.eq_ignore_ascii_case("as") {
                parsed.as_param = Some(value);
            } else if key.eq_ignore_ascii_case("g") {
                parsed.group = Some(value);
            } else if key.eq_ignore_ascii_case("v") {
                parsed.version = Some(value);
            } else if key.eq_ignore_ascii_case("q") {
                let q: f32 = value.parse().map_err(|_err| {
                    err_cold(
                        WireErrorKind::InvalidMediaType,
                        input.len(),
                        "invalid quality value",
                    )
                })?;
                if !q.is_finite() || !(0.0..=1.0).contains(&q) {
                    return Err(err_cold(
                        WireErrorKind::InvalidMediaType,
                        input.len(),
                        "quality value out of range 0.0..=1.0",
                    ));
                }
                parsed.quality = Some(q);
            }
        }
        Ok(parsed)
    }

    /// Parses a comma-separated media-type list (such as an `Accept` header).
    ///
    /// # Errors
    /// Returns a [`WireError`] if any member fails [`Self::parse`].
    pub fn parse_list(input: &'a str) -> Result<Vec<Self>, WireError> {
        parse_media_types(input).collect()
    }

    /// Returns `true` when this media type is `application/json`.
    #[must_use]
    pub fn is_json(&self) -> bool {
        self.essence.eq_ignore_ascii_case(MIME_JSON)
    }

    /// Returns `true` when this media type is Kubernetes protobuf.
    #[must_use]
    pub fn is_kubernetes_protobuf(&self) -> bool {
        self.essence.eq_ignore_ascii_case(MIME_PROTOBUF)
    }

    /// Returns `true` when the `as` parameter requests a `Table` response.
    #[must_use]
    pub fn is_table(&self) -> bool {
        self.as_param
            .is_some_and(|value| value.eq_ignore_ascii_case("Table"))
    }

    /// Returns the `as` parameter value, if present.
    #[must_use]
    pub fn as_kind(&self) -> Option<&'a str> {
        self.as_param
    }

    /// Returns the `g` (group) parameter value, if present.
    #[must_use]
    pub fn group(&self) -> Option<&'a str> {
        self.group
    }

    /// Returns the `v` (version) parameter value, if present.
    #[must_use]
    pub fn version(&self) -> Option<&'a str> {
        self.version
    }

    /// Returns the quality value (`1.0` when the `q` parameter is absent).
    #[must_use]
    pub fn quality_value(&self) -> f32 {
        self.quality.unwrap_or(1.0)
    }
}

/// Iterator over comma-separated media types, preserving original lifetimes.
#[derive(Clone, Debug)]
pub struct MediaTypeList<'a> {
    rest: &'a str,
}

impl<'a> Iterator for MediaTypeList<'a> {
    type Item = Result<MediaType<'a>, WireError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let trimmed = self.rest.trim_start();
            if trimmed.is_empty() {
                self.rest = "";
                return None;
            }
            let (member, rest) = split_next_member(trimmed);
            self.rest = rest;
            let member = member.trim();
            if member.is_empty() {
                continue;
            }
            return Some(MediaType::parse(member));
        }
    }
}

/// Parses a comma-separated list of media types lazily.
#[must_use]
pub fn parse_media_types(input: &str) -> MediaTypeList<'_> {
    MediaTypeList { rest: input }
}

/// Selects the response wire format from a `Content-Type` header value.
///
/// Parameters (such as `charset=utf-8`) are stripped before matching.
///
/// # Errors
/// Returns [`WireErrorKind::InvalidMediaType`] for malformed input and
/// [`WireErrorKind::UnsupportedFormat`] for well-formed but unknown media types.
pub fn select_response_format(content_type: &str) -> Result<WireFormat, WireError> {
    let media = MediaType::parse(content_type)?;
    if media.is_kubernetes_protobuf() {
        return Ok(WireFormat::Protobuf);
    }
    if media.is_json() || is_json_suffix(media.subtype) {
        return Ok(WireFormat::Json);
    }
    Err(err_cold(
        WireErrorKind::UnsupportedFormat,
        0,
        "unsupported response content type",
    ))
}

fn is_json_suffix(subtype: &str) -> bool {
    subtype
        .len()
        .checked_sub(5)
        .and_then(|split| subtype.get(split..))
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case("+json"))
}

fn is_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_token_byte)
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn unquote(value: &str) -> Result<&str, WireError> {
    let Some(body) = value.strip_prefix('"') else {
        if !is_token(value) {
            return Err(err_cold(
                WireErrorKind::InvalidMediaType,
                value.len(),
                "media type parameter value is invalid",
            ));
        }
        return Ok(value);
    };
    let Some(inner) = body.strip_suffix('"') else {
        return Err(err_cold(
            WireErrorKind::InvalidMediaType,
            value.len(),
            "unterminated quoted media type parameter",
        ));
    };
    Ok(inner)
}

fn split_params(input: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(input);
    core::iter::from_fn(move || {
        let current = rest?;
        let mut in_quotes = false;
        let mut escaped = false;
        let mut split_at = None;
        for (index, ch) in current.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' if in_quotes => escaped = true,
                '"' => in_quotes = !in_quotes,
                ';' if !in_quotes => {
                    split_at = Some(index);
                    break;
                }
                _ => {}
            }
        }
        match split_at {
            Some(index) => {
                let head = current.get(..index).unwrap_or("");
                rest = current.get(index.saturating_add(1)..);
                Some(head)
            }
            None => {
                rest = None;
                Some(current)
            }
        }
    })
}

fn split_next_member(input: &str) -> (&str, &str) {
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                let head = input.get(..index).unwrap_or(input);
                let tail = input.get(index.saturating_add(1)..).unwrap_or("");
                return (head, tail);
            }
            _ => {}
        }
    }
    (input, "")
}
