//! Kubernetes REST URL construction and RFC 3986 percent-encoding helpers.

use std::fmt;

use crate::error::{ClientError, ClientErrorKind, err_cold};

/// Group/Version/Resource identity used to build Kubernetes REST paths.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct Gvr {
    /// API group, or the empty string for the core (`v1`) group.
    pub group: String,
    /// API version (for example `v1` or `v1beta1`).
    pub version: String,
    /// Plural resource name (for example `pods`).
    pub resource: String,
}

impl Gvr {
    /// Creates a new GVR.
    #[must_use]
    pub fn new(
        group: impl Into<String>,
        version: impl Into<String>,
        resource: impl Into<String>,
    ) -> Self {
        Self {
            group: group.into(),
            version: version.into(),
            resource: resource.into(),
        }
    }

    /// Creates a core-group (`v1`) GVR.
    #[must_use]
    pub fn core(resource: impl Into<String>) -> Self {
        Self::new("", "v1", resource)
    }

    /// Returns `true` when this GVR belongs to the core group.
    #[must_use]
    pub fn is_core(&self) -> bool {
        self.group.is_empty()
    }
}

impl fmt::Display for Gvr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            write!(f, "{}/{}", self.version, self.resource)
        } else {
            write!(f, "{}/{}/{}", self.group, self.version, self.resource)
        }
    }
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        if is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            let high = byte >> 4;
            let low = byte & 0x0f;
            out.push('%');
            if let Some(&digit) = HEX.get(usize::from(high)) {
                out.push(char::from(digit));
            }
            if let Some(&digit) = HEX.get(usize::from(low)) {
                out.push(char::from(digit));
            }
        }
    }
    out
}

/// Percent-encodes a single RFC 3986 path segment.
///
/// Unreserved bytes (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) pass through unchanged and
/// every other byte is encoded as uppercase `%XX`.
#[must_use]
pub fn percent_encode_path_segment(input: &str) -> String {
    encode_component(input)
}

/// Percent-encodes a single RFC 3986 query component (including `%20` for spaces).
#[must_use]
pub fn percent_encode_query_component(input: &str) -> String {
    encode_component(input)
}

/// Encodes query parameter pairs into an RFC 3986 query string (without leading `?`).
///
/// Keys and values are percent-encoded; pairs are joined with `&`.
#[must_use]
pub fn encode_query(pairs: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        out.push_str(&encode_component(key));
        out.push('=');
        out.push_str(&encode_component(value));
    }
    out
}

/// Joins a path and an already-encoded query string.
#[must_use]
pub fn join_path_query(path: &str, query: &str) -> String {
    if query.is_empty() {
        path.to_owned()
    } else if path.contains('?') {
        format!("{path}&{query}")
    } else {
        format!("{path}?{query}")
    }
}

/// Returns the API discovery root path (`/api`).
#[must_use]
pub fn api_root() -> &'static str {
    "/api"
}

/// Returns the named-group discovery root path (`/apis`).
#[must_use]
pub fn apis_root() -> &'static str {
    "/apis"
}

/// Returns the OpenAPI v3 discovery root path (`/openapi/v3`).
#[must_use]
pub fn openapi_v3_path() -> &'static str {
    "/openapi/v3"
}

/// Returns the OpenAPI v3 document path for a group/version (`/openapi/v3/apis/{group}/{version}`).
#[must_use]
pub fn openapi_v3_api_path(group: &str, version: &str) -> String {
    format!(
        "/openapi/v3/apis/{}/{}",
        encode_component(group),
        encode_component(version)
    )
}

/// Returns the core API version discovery path (`/api/{version}`).
#[must_use]
pub fn core_version_path(version: &str) -> String {
    format!("/api/{}", encode_component(version))
}

/// Returns the named-group API version discovery path (`/apis/{group}/{version}`).
#[must_use]
pub fn group_version_path(group: &str, version: &str) -> String {
    format!(
        "/apis/{}/{}",
        encode_component(group),
        encode_component(version)
    )
}

/// Returns the server version path (`/version`).
#[must_use]
pub fn version_path() -> &'static str {
    "/version"
}

/// Returns the health endpoint path (`/healthz`).
#[must_use]
pub fn healthz_path() -> &'static str {
    "/healthz"
}

/// Returns the livez endpoint path (`/livez`).
#[must_use]
pub fn livez_path() -> &'static str {
    "/livez"
}

/// Returns the readyz endpoint path (`/readyz`).
#[must_use]
pub fn readyz_path() -> &'static str {
    "/readyz"
}

/// Returns the core version resource discovery path (`/api/v1` or `/api/v1/{resource}`).
#[must_use]
pub fn core_resource_path(version: &str, resource: &str) -> String {
    format!(
        "/api/{}/{}",
        encode_component(version),
        encode_component(resource)
    )
}

/// Returns the named-group resource discovery path (`/apis/{group}/{version}/{resource}`).
#[must_use]
pub fn group_resource_path(group: &str, version: &str, resource: &str) -> String {
    format!(
        "/apis/{}/{}/{}",
        encode_component(group),
        encode_component(version),
        encode_component(resource)
    )
}

/// Builds a Kubernetes REST path for a GVR, optional namespace, optional object name, and
/// optional subresource.
///
/// * Core resources use `/api/{version}`; named groups use `/apis/{group}/{version}`.
/// * A non-empty namespace adds `/namespaces/{namespace}`.
/// * A non-empty name adds `/{name}`; a non-empty subresource adds `/{subresource}`.
///
/// An empty name gives the collection path. Use [`item_path`] when one object is meant.
#[must_use]
pub fn resource_path(
    gvr: &Gvr,
    namespace: Option<&str>,
    name: Option<&str>,
    subresource: Option<&str>,
) -> String {
    let mut path = String::new();
    if gvr.group.is_empty() {
        path.push_str("/api/");
    } else {
        path.push_str("/apis/");
        path.push_str(&encode_component(&gvr.group));
        path.push('/');
    }
    path.push_str(&encode_component(&gvr.version));
    path.push('/');
    if let Some(ns) = namespace.filter(|value| !value.is_empty()) {
        path.push_str("namespaces/");
        path.push_str(&encode_component(ns));
        path.push('/');
    }
    path.push_str(&encode_component(&gvr.resource));
    if let Some(item) = name.filter(|value| !value.is_empty()) {
        path.push('/');
        path.push_str(&encode_component(item));
    }
    if let Some(sub) = subresource.filter(|value| !value.is_empty()) {
        path.push('/');
        path.push_str(&encode_component(sub));
    }
    path
}

/// Builds the collection path for a GVR and optional namespace.
#[must_use]
pub fn collection_path(gvr: &Gvr, namespace: Option<&str>) -> String {
    resource_path(gvr, namespace, None, None)
}

/// Builds the item path for a GVR, optional namespace, and object name.
///
/// # Errors
/// Returns [`ClientErrorKind::InvalidUrl`] for an empty name, which would address the whole
/// collection.
pub fn item_path(gvr: &Gvr, namespace: Option<&str>, name: &str) -> Result<String, ClientError> {
    require_name(name)?;
    Ok(resource_path(gvr, namespace, Some(name), None))
}

fn require_name(name: &str) -> Result<(), ClientError> {
    if name.is_empty() {
        return Err(err_cold(
            ClientErrorKind::InvalidUrl,
            "resource name may not be empty",
        ));
    }
    Ok(())
}

/// Builds the item path for a GVR, optional namespace, object name, and subresource.
///
/// # Errors
/// Returns [`ClientErrorKind::InvalidUrl`] for an empty name, which would turn the subresource
/// into an object name.
pub fn subresource_path(
    gvr: &Gvr,
    namespace: Option<&str>,
    name: &str,
    subresource: &str,
) -> Result<String, ClientError> {
    require_name(name)?;
    Ok(resource_path(gvr, namespace, Some(name), Some(subresource)))
}

/// Appends a query parameter to a path if the provided value is non-empty.
pub(crate) fn push_query_param<'a>(
    pairs: &mut Vec<(&'a str, String)>,
    key: &'a str,
    value: Option<&str>,
) {
    if let Some(value) = value.filter(|item| !item.is_empty()) {
        pairs.push((key, value.to_owned()));
    }
}
