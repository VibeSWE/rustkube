//! Resource addressing, subresources, content formats, patch types, and raw payloads.

use core::fmt;
use core::str::FromStr;

use bytes::Bytes;
use rk_api_meta::{GroupResource, ListMeta, Status, TypeMeta};

use crate::error::ClientError;

/// Canonical media type for Kubernetes Protobuf wire encoding (ADR-012 default).
pub const MEDIA_TYPE_PROTOBUF: &str = "application/vnd.kubernetes.protobuf";
/// Canonical media type for JSON wire encoding.
pub const MEDIA_TYPE_JSON: &str = "application/json";
/// Canonical media type for CBOR wire encoding (KEP-4222).
pub const MEDIA_TYPE_CBOR: &str = "application/cbor";
/// Canonical media type for Server-Side Apply YAML payloads.
pub const MEDIA_TYPE_APPLY_YAML: &str = "application/apply-patch+yaml";

/// Canonical media type for RFC 6902 JSON Patch.
pub const MEDIA_TYPE_JSON_PATCH: &str = "application/json-patch+json";
/// Canonical media type for RFC 7396 JSON Merge Patch.
pub const MEDIA_TYPE_MERGE_PATCH: &str = "application/merge-patch+json";
/// Canonical media type for Kubernetes Strategic Merge Patch.
pub const MEDIA_TYPE_STRATEGIC_MERGE_PATCH: &str = "application/strategic-merge-patch+json";

/// Validates a single non-empty Kubernetes API URL path segment, rejecting
/// path traversal (`.` / `..`), delimiters (`/` / `\`), query/fragment/percent
/// characters (`?` / `#` / `%`), whitespace, control characters, and non-ASCII bytes.
pub(crate) fn validate_path_segment(label: &str, value: &str) -> Result<(), ClientError> {
    if value.is_empty() {
        return Err(ClientError::invalid_argument(format!(
            "{label} must not be empty"
        )));
    }
    if value == "." || value == ".." {
        return Err(ClientError::invalid_argument(format!(
            "{label} must not be a path traversal segment ({value:?})"
        )));
    }
    for b in value.bytes() {
        if !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%')
        {
            return Err(ClientError::invalid_argument(format!(
                "{label} contains forbidden character 0x{b:02x}"
            )));
        }
    }
    Ok(())
}

/// Validates a subresource URL segment using Kubernetes lowercase DNS-label
/// syntax (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, 1..=63 bytes).
///
/// Explicitly rejects uppercase letters (e.g. `"Status"`), leading/trailing
/// hyphens (e.g. `"-status"`), underscores, `.`, `..`, `/`, `\`, `?`, `#`,
/// `%`, whitespace, and control characters.
pub(crate) fn validate_subresource_segment(segment: &str) -> Result<(), ClientError> {
    let bytes = segment.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return Err(ClientError::invalid_argument(
            "subresource name must not be empty",
        ));
    };
    if bytes.len() > 63 {
        return Err(ClientError::invalid_argument(format!(
            "invalid subresource segment {segment:?}: exceeds 63-byte DNS label limit"
        )));
    }
    if !(first.is_ascii_lowercase() || first.is_ascii_digit())
        || !(last.is_ascii_lowercase() || last.is_ascii_digit())
    {
        return Err(ClientError::invalid_argument(format!(
            "invalid subresource segment {segment:?}: must start and end with [a-z0-9]"
        )));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(ClientError::invalid_argument(format!(
                "invalid subresource segment {segment:?}: forbidden byte 0x{b:02x}"
            )));
        }
    }
    Ok(())
}

/// Builds a canonical Kubernetes REST API path from borrowed components without
/// cloning GVR or namespace strings.
fn build_api_path(
    gvr: &GroupVersionResource,
    namespace: &NamespaceScope,
    name: Option<&str>,
    subresource: Option<&Subresource>,
) -> Result<String, ClientError> {
    gvr.validate()?;
    namespace.validate()?;
    if let Some(name) = name {
        validate_path_segment("name", name)?;
    }
    let sub_str = match subresource {
        Some(sub) => {
            sub.validate()?;
            Some(sub.as_str())
        }
        None => None,
    };

    let prefix_len = if gvr.group.is_empty() {
        "/api/".len()
    } else {
        "/apis/".len() + gvr.group.len() + 1
    };
    let ns_len = namespace
        .as_deref()
        .map_or(0, |ns| "/namespaces/".len() + ns.len());
    let name_len = name.map_or(0, |n| 1 + n.len());
    let sub_len = sub_str.map_or(0, |s| 1 + s.len());
    let cap = prefix_len + gvr.version.len() + ns_len + 1 + gvr.resource.len() + name_len + sub_len;

    let mut path = String::with_capacity(cap);
    if gvr.group.is_empty() {
        path.push_str("/api/");
    } else {
        path.push_str("/apis/");
        path.push_str(&gvr.group);
        path.push('/');
    }
    path.push_str(&gvr.version);
    if let NamespaceScope::Namespaced(ns) = namespace {
        path.push_str("/namespaces/");
        path.push_str(ns);
    }
    path.push('/');
    path.push_str(&gvr.resource);
    if let Some(name) = name {
        path.push('/');
        path.push_str(name);
    }
    if let Some(sub) = sub_str {
        path.push('/');
        path.push_str(sub);
    }
    Ok(path)
}

/// Kubernetes Group/Version/Resource tuple identifying an API collection.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GroupVersionResource {
    /// API group (`""` for the legacy core `v1` group).
    pub group: String,
    /// API version (e.g. `"v1"`, `"v1beta1"`).
    pub version: String,
    /// Lowercase plural resource name (e.g. `"pods"`, `"deployments"`).
    pub resource: String,
}

impl GroupVersionResource {
    /// Constructs a [`GroupVersionResource`].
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

    /// Constructs a legacy core-group resource (`group = ""`).
    #[must_use]
    pub fn core(version: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::new(String::new(), version, resource)
    }

    /// Constructs a core `v1` resource (`group = ""`, `version = "v1"`).
    #[must_use]
    pub fn core_v1(resource: impl Into<String>) -> Self {
        Self::core("v1", resource)
    }

    /// `true` when this resource belongs to the legacy core group (`group == ""`).
    #[inline]
    #[must_use]
    pub fn is_core(&self) -> bool {
        self.group.is_empty()
    }

    /// Returns the `apiVersion` string (`"v1"` or `"<group>/<version>"`).
    #[must_use]
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.clone()
        } else {
            let mut out = String::with_capacity(self.group.len() + 1 + self.version.len());
            out.push_str(&self.group);
            out.push('/');
            out.push_str(&self.version);
            out
        }
    }

    /// Borrows `(group, resource)` as an [`rk_api_meta::GroupResource`].
    #[inline]
    #[must_use]
    pub fn group_resource(&self) -> GroupResource<'_> {
        GroupResource::new(&self.group, &self.resource)
    }

    /// Validates all path segments of this GVR against path injection.
    pub fn validate(&self) -> Result<(), ClientError> {
        if !self.group.is_empty() {
            validate_path_segment("group", &self.group)?;
        }
        validate_path_segment("version", &self.version)?;
        validate_path_segment("resource", &self.resource)?;
        Ok(())
    }
}

impl fmt::Display for GroupVersionResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            write!(f, "{}/{}", self.version, self.resource)
        } else {
            write!(f, "{}/{}/{}", self.group, self.version, self.resource)
        }
    }
}

/// Kubernetes Group/Version/Kind tuple identifying an object schema.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GroupVersionKind {
    /// API group (`""` for core `v1`).
    pub group: String,
    /// API version (e.g. `"v1"`).
    pub version: String,
    /// PascalCase Kind (e.g. `"Pod"`, `"Deployment"`).
    pub kind: String,
}

impl GroupVersionKind {
    /// Constructs a [`GroupVersionKind`].
    #[must_use]
    pub fn new(
        group: impl Into<String>,
        version: impl Into<String>,
        kind: impl Into<String>,
    ) -> Self {
        Self {
            group: group.into(),
            version: version.into(),
            kind: kind.into(),
        }
    }

    /// Constructs a core `v1` GVK (`group = ""`, `version = "v1"`).
    #[must_use]
    pub fn core_v1(kind: impl Into<String>) -> Self {
        Self::new(String::new(), "v1", kind)
    }

    /// Extracts a [`GroupVersionKind`] from [`rk_api_meta::TypeMeta`].
    #[must_use]
    pub fn from_type_meta(tm: &TypeMeta) -> Self {
        let (group, version) = tm.group_version();
        Self {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: tm.kind.clone(),
        }
    }

    /// Formats the `apiVersion` string (`"v1"` or `"<group>/<version>"`).
    #[must_use]
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.clone()
        } else {
            let mut out = String::with_capacity(self.group.len() + 1 + self.version.len());
            out.push_str(&self.group);
            out.push('/');
            out.push_str(&self.version);
            out
        }
    }

    /// Converts into [`rk_api_meta::TypeMeta`].
    #[must_use]
    pub fn to_type_meta(&self) -> TypeMeta {
        TypeMeta {
            kind: self.kind.clone(),
            api_version: self.api_version(),
        }
    }

    /// `true` when this kind belongs to the legacy core group (`group == ""`).
    #[inline]
    #[must_use]
    pub fn is_core(&self) -> bool {
        self.group.is_empty()
    }
}

impl fmt::Display for GroupVersionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            write!(f, "{}, Kind={}", self.version, self.kind)
        } else {
            write!(f, "{}/{}, Kind={}", self.group, self.version, self.kind)
        }
    }
}

/// Namespace scope for a collection or single-object target.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NamespaceScope {
    /// Cluster-scoped resource, or cross-namespace collection (`list`/`watch`).
    #[default]
    Cluster,
    /// Resource scoped to a specific Kubernetes namespace.
    Namespaced(String),
}

const _: () = assert!(core::mem::size_of::<NamespaceScope>() <= 24);

impl NamespaceScope {
    /// Cluster scope constructor.
    #[inline]
    #[must_use]
    pub const fn cluster() -> Self {
        Self::Cluster
    }

    /// Namespaced scope constructor.
    #[must_use]
    pub fn namespaced(namespace: impl Into<String>) -> Self {
        Self::Namespaced(namespace.into())
    }

    /// Borrows the namespace string when [`Self::Namespaced`].
    #[inline]
    #[must_use]
    pub fn as_deref(&self) -> Option<&str> {
        match self {
            Self::Cluster => None,
            Self::Namespaced(ns) => Some(ns.as_str()),
        }
    }

    /// `true` when [`Self::Cluster`].
    #[inline]
    #[must_use]
    pub const fn is_cluster(&self) -> bool {
        matches!(self, Self::Cluster)
    }

    /// `true` when [`Self::Namespaced`].
    #[inline]
    #[must_use]
    pub const fn is_namespaced(&self) -> bool {
        matches!(self, Self::Namespaced(_))
    }

    /// Validates the namespace segment when [`Self::Namespaced`].
    pub fn validate(&self) -> Result<(), ClientError> {
        match self {
            Self::Cluster => Ok(()),
            Self::Namespaced(ns) => validate_path_segment("namespace", ns),
        }
    }
}

/// Explicit typed Kubernetes subresource covering Phase 1–3 built-ins plus
/// custom/CRD subresources.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Subresource {
    /// `/status` — controller/kubelet status updates.
    Status,
    /// `/scale` — autoscaling/v1 scale subresource.
    Scale,
    /// `/binding` — scheduler pod-to-node binding (`pods/binding`).
    Binding,
    /// `/eviction` — PodDisruptionBudget-checked eviction (`pods/eviction`).
    Eviction,
    /// `/token` — bound ServiceAccount token issuance (`serviceaccounts/token`).
    Token,
    /// `/finalize` — namespace finalization (`namespaces/finalize`).
    Finalize,
    /// `/ephemeralcontainers` — debug container injection (`pods/ephemeralcontainers`).
    EphemeralContainers,
    /// `/resize` — in-place pod resource resize (`pods/resize`).
    Resize,
    /// Any other subresource path segment (e.g. `approval`, `proxy`, or custom).
    Custom(String),
}

const _: () = assert!(core::mem::size_of::<Subresource>() <= 24);

impl Subresource {
    /// Canonical lowercase wire path segment for this subresource.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Status => "status",
            Self::Scale => "scale",
            Self::Binding => "binding",
            Self::Eviction => "eviction",
            Self::Token => "token",
            Self::Finalize => "finalize",
            Self::EphemeralContainers => "ephemeralcontainers",
            Self::Resize => "resize",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Parses and canonicalizes a wire subresource path segment.
    ///
    /// Enforces lowercase DNS-label syntax (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`,
    /// 1..=63 bytes). Known built-in names map to their typed variants (for
    /// example `"scale"` -> [`Subresource::Scale`]); any other valid label maps
    /// to [`Subresource::Custom`].
    pub fn parse(segment: &str) -> Result<Self, ClientError> {
        validate_subresource_segment(segment)?;
        Ok(match segment {
            "status" => Self::Status,
            "scale" => Self::Scale,
            "binding" => Self::Binding,
            "eviction" => Self::Eviction,
            "token" => Self::Token,
            "finalize" => Self::Finalize,
            "ephemeralcontainers" => Self::EphemeralContainers,
            "resize" => Self::Resize,
            other => Self::Custom(other.to_owned()),
        })
    }

    /// Validated, canonical constructor for a subresource name.
    ///
    /// Enforces the same lowercase DNS-label syntax as [`Self::parse`] and
    /// canonicalizes built-in subresource names (`Subresource::custom("scale")
    /// == Ok(Subresource::Scale)`).
    pub fn custom(segment: &str) -> Result<Self, ClientError> {
        Self::parse(segment)
    }

    /// Validates this subresource (in particular [`Subresource::Custom`] values
    /// constructed directly without [`Subresource::parse`]).
    pub fn validate(&self) -> Result<(), ClientError> {
        match self {
            Self::Custom(s) => validate_subresource_segment(s),
            Self::Status
            | Self::Scale
            | Self::Binding
            | Self::Eviction
            | Self::Token
            | Self::Finalize
            | Self::EphemeralContainers
            | Self::Resize => Ok(()),
        }
    }
}

impl fmt::Display for Subresource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Subresource {
    type Err = ClientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Target for collection-scoped Kubernetes operations (`list`, `watch`, `create`,
/// `delete_collection`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CollectionRef {
    /// Resource Group/Version/Resource.
    pub gvr: GroupVersionResource,
    /// Target namespace, or [`NamespaceScope::Cluster`] for cluster-scoped /
    /// all-namespaces collections.
    pub namespace: NamespaceScope,
}

impl CollectionRef {
    /// Constructs a [`CollectionRef`].
    #[must_use]
    pub fn new(gvr: GroupVersionResource, namespace: NamespaceScope) -> Self {
        Self { gvr, namespace }
    }

    /// Constructs a cluster-scoped (or all-namespaces) [`CollectionRef`].
    #[must_use]
    pub fn cluster(gvr: GroupVersionResource) -> Self {
        Self::new(gvr, NamespaceScope::Cluster)
    }

    /// Constructs a namespaced [`CollectionRef`].
    #[must_use]
    pub fn namespaced(gvr: GroupVersionResource, namespace: impl Into<String>) -> Self {
        Self::new(gvr, NamespaceScope::Namespaced(namespace.into()))
    }

    /// Promotes this collection reference to a named [`ObjectRef`].
    #[must_use]
    pub fn object(&self, name: impl Into<String>) -> ObjectRef {
        ObjectRef {
            gvr: self.gvr.clone(),
            namespace: self.namespace.clone(),
            name: name.into(),
        }
    }

    /// Builds the canonical Kubernetes REST API path for this collection:
    /// * Core cluster: `/api/<version>/<resource>`
    /// * Core namespaced: `/api/<version>/namespaces/<ns>/<resource>`
    /// * Named group cluster: `/apis/<group>/<version>/<resource>`
    /// * Named group namespaced: `/apis/<group>/<version>/namespaces/<ns>/<resource>`
    pub fn api_path(&self) -> Result<String, ClientError> {
        build_api_path(&self.gvr, &self.namespace, None, None)
    }
}

/// Target for single-object Kubernetes operations (`get`, `update`, `patch`,
/// `delete`, and subresources).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ObjectRef {
    /// Resource Group/Version/Resource.
    pub gvr: GroupVersionResource,
    /// Namespace scope (`Cluster` for cluster-scoped resources).
    pub namespace: NamespaceScope,
    /// Object `metadata.name`.
    pub name: String,
}

impl ObjectRef {
    /// Constructs an [`ObjectRef`].
    #[must_use]
    pub fn new(
        gvr: GroupVersionResource,
        namespace: NamespaceScope,
        name: impl Into<String>,
    ) -> Self {
        Self {
            gvr,
            namespace,
            name: name.into(),
        }
    }

    /// Constructs a cluster-scoped [`ObjectRef`].
    #[must_use]
    pub fn cluster(gvr: GroupVersionResource, name: impl Into<String>) -> Self {
        Self::new(gvr, NamespaceScope::Cluster, name)
    }

    /// Constructs a namespaced [`ObjectRef`].
    #[must_use]
    pub fn namespaced(
        gvr: GroupVersionResource,
        namespace: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self::new(gvr, NamespaceScope::Namespaced(namespace.into()), name)
    }

    /// Returns the parent [`CollectionRef`] (same GVR and namespace scope).
    #[must_use]
    pub fn collection_ref(&self) -> CollectionRef {
        CollectionRef {
            gvr: self.gvr.clone(),
            namespace: self.namespace.clone(),
        }
    }

    /// Builds the canonical Kubernetes REST API path for this object (`.../<resource>/<name>`).
    pub fn api_path(&self) -> Result<String, ClientError> {
        build_api_path(&self.gvr, &self.namespace, Some(&self.name), None)
    }

    /// Builds the canonical Kubernetes REST API path for a subresource
    /// (`.../<resource>/<name>/<subresource>`).
    pub fn subresource_path(&self, subresource: &Subresource) -> Result<String, ClientError> {
        build_api_path(
            &self.gvr,
            &self.namespace,
            Some(&self.name),
            Some(subresource),
        )
    }
}

/// Wire encoding format for Kubernetes request and response bodies.
///
/// Defaults to [`ContentFormat::Protobuf`] per ADR-012. Patch-only media types
/// (including Server-Side Apply `application/apply-patch+yaml`) live on
/// [`PatchType`], not [`ContentFormat`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ContentFormat {
    /// Native Kubernetes `k8s\0` Protobuf envelope (`application/vnd.kubernetes.protobuf`).
    #[default]
    Protobuf,
    /// UTF-8 JSON (`application/json`).
    Json,
    /// CBOR (`application/cbor`).
    Cbor,
}

const _: () = assert!(core::mem::size_of::<ContentFormat>() == 1);

impl ContentFormat {
    /// Canonical HTTP `Content-Type` / `Accept` media type string.
    #[inline]
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Protobuf => MEDIA_TYPE_PROTOBUF,
            Self::Json => MEDIA_TYPE_JSON,
            Self::Cbor => MEDIA_TYPE_CBOR,
        }
    }

    /// Parses an HTTP `Content-Type` header value (ignoring optional `;param=...` suffixes).
    pub fn from_content_type(header: &str) -> Result<Self, ClientError> {
        let media = header.split(';').next().unwrap_or("").trim();
        if media.eq_ignore_ascii_case(MEDIA_TYPE_PROTOBUF) {
            Ok(Self::Protobuf)
        } else if media.eq_ignore_ascii_case(MEDIA_TYPE_JSON) {
            Ok(Self::Json)
        } else if media.eq_ignore_ascii_case(MEDIA_TYPE_CBOR) {
            Ok(Self::Cbor)
        } else {
            Err(ClientError::codec(format!(
                "unsupported content type {header:?}"
            )))
        }
    }
}

impl fmt::Display for ContentFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.content_type())
    }
}

impl FromStr for ContentFormat {
    type Err = ClientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_content_type(s)
    }
}

/// Kubernetes `PATCH` strategy media type.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum PatchType {
    /// RFC 6902 JSON Patch (`application/json-patch+json`).
    JsonPatch,
    /// RFC 7396 JSON Merge Patch (`application/merge-patch+json`).
    MergePatch,
    /// Kubernetes Strategic Merge Patch (`application/strategic-merge-patch+json`).
    StrategicMergePatch,
    /// Kubernetes Server-Side Apply (`application/apply-patch+yaml`).
    ServerSideApply,
}

const _: () = assert!(core::mem::size_of::<PatchType>() == 1);

impl PatchType {
    /// Canonical HTTP `Content-Type` header value for this patch strategy.
    #[inline]
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::JsonPatch => MEDIA_TYPE_JSON_PATCH,
            Self::MergePatch => MEDIA_TYPE_MERGE_PATCH,
            Self::StrategicMergePatch => MEDIA_TYPE_STRATEGIC_MERGE_PATCH,
            Self::ServerSideApply => MEDIA_TYPE_APPLY_YAML,
        }
    }

    /// Parses an HTTP `Content-Type` header value into a [`PatchType`].
    pub fn from_content_type(header: &str) -> Result<Self, ClientError> {
        let media = header.split(';').next().unwrap_or("").trim();
        if media.eq_ignore_ascii_case(MEDIA_TYPE_JSON_PATCH) {
            Ok(Self::JsonPatch)
        } else if media.eq_ignore_ascii_case(MEDIA_TYPE_MERGE_PATCH) {
            Ok(Self::MergePatch)
        } else if media.eq_ignore_ascii_case(MEDIA_TYPE_STRATEGIC_MERGE_PATCH) {
            Ok(Self::StrategicMergePatch)
        } else if media.eq_ignore_ascii_case(MEDIA_TYPE_APPLY_YAML) {
            Ok(Self::ServerSideApply)
        } else {
            Err(ClientError::codec(format!(
                "unsupported patch content type {header:?}"
            )))
        }
    }
}

impl fmt::Display for PatchType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.content_type())
    }
}

impl FromStr for PatchType {
    type Err = ClientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_content_type(s)
    }
}

/// Zero-copy encoded wire payload tagged with its [`ContentFormat`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EncodedBody {
    /// Wire format of `bytes`.
    pub format: ContentFormat,
    /// Opaque encoded bytes.
    pub bytes: Bytes,
}

const _: () = assert!(core::mem::size_of::<EncodedBody>() <= 40);

impl EncodedBody {
    /// Constructs an [`EncodedBody`].
    #[must_use]
    pub fn new(format: ContentFormat, bytes: impl Into<Bytes>) -> Self {
        Self {
            format,
            bytes: bytes.into(),
        }
    }

    /// Constructs a Protobuf-encoded body.
    #[must_use]
    pub fn protobuf(bytes: impl Into<Bytes>) -> Self {
        Self::new(ContentFormat::Protobuf, bytes)
    }

    /// Constructs a JSON-encoded body.
    #[must_use]
    pub fn json(bytes: impl Into<Bytes>) -> Self {
        Self::new(ContentFormat::Json, bytes)
    }

    /// Constructs a CBOR-encoded body.
    #[must_use]
    pub fn cbor(bytes: impl Into<Bytes>) -> Self {
        Self::new(ContentFormat::Cbor, bytes)
    }

    /// Encodes a Kubernetes [`Status`] payload in `format`.
    pub fn from_status(status: &Status, format: ContentFormat) -> Result<Self, ClientError> {
        crate::status_codec::encode_status(status, format)
    }

    /// Decodes this body as a Kubernetes [`Status`] payload.
    pub fn decode_status(&self) -> Result<Status, ClientError> {
        crate::status_codec::decode_status(self)
    }

    /// Returns the payload slice.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Payload length in bytes.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` when the payload has zero bytes.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Dynamic Kubernetes object payload returned by [`crate::RkClient`] verbs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RawObject {
    /// Wire-encoded object payload.
    pub body: EncodedBody,
    /// Optional out-of-band `metadata.resourceVersion` when known without parsing.
    pub resource_version: String,
}

const _: () = assert!(core::mem::size_of::<RawObject>() <= 64);

impl RawObject {
    /// Constructs a [`RawObject`] from format and bytes.
    #[must_use]
    pub fn new(format: ContentFormat, bytes: impl Into<Bytes>) -> Self {
        Self {
            body: EncodedBody::new(format, bytes),
            resource_version: String::new(),
        }
    }

    /// Wraps an existing [`EncodedBody`].
    #[must_use]
    pub fn from_body(body: EncodedBody) -> Self {
        Self {
            body,
            resource_version: String::new(),
        }
    }

    /// Attaches an out-of-band `resourceVersion`.
    #[must_use]
    pub fn with_resource_version(mut self, rv: impl Into<String>) -> Self {
        self.resource_version = rv.into();
        self
    }

    /// Wire format of the payload.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> ContentFormat {
        self.body.format
    }

    /// Borrows the raw payload bytes.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.body.as_slice()
    }

    /// Consumes this wrapper and returns the inner [`Bytes`].
    #[inline]
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.body.bytes
    }
}

/// Zero-copy patch payload tagged with its [`PatchType`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchBody {
    /// Kubernetes patch strategy.
    pub patch_type: PatchType,
    /// Raw patch document bytes.
    pub bytes: Bytes,
}

const _: () = assert!(core::mem::size_of::<PatchBody>() <= 40);

impl PatchBody {
    /// Constructs a [`PatchBody`].
    #[must_use]
    pub fn new(patch_type: PatchType, bytes: impl Into<Bytes>) -> Self {
        Self {
            patch_type,
            bytes: bytes.into(),
        }
    }

    /// RFC 6902 JSON Patch payload.
    #[must_use]
    pub fn json_patch(bytes: impl Into<Bytes>) -> Self {
        Self::new(PatchType::JsonPatch, bytes)
    }

    /// RFC 7396 JSON Merge Patch payload.
    #[must_use]
    pub fn merge_patch(bytes: impl Into<Bytes>) -> Self {
        Self::new(PatchType::MergePatch, bytes)
    }

    /// Kubernetes Strategic Merge Patch payload.
    #[must_use]
    pub fn strategic_merge_patch(bytes: impl Into<Bytes>) -> Self {
        Self::new(PatchType::StrategicMergePatch, bytes)
    }

    /// Kubernetes Server-Side Apply payload.
    #[must_use]
    pub fn server_side_apply(bytes: impl Into<Bytes>) -> Self {
        Self::new(PatchType::ServerSideApply, bytes)
    }
}

/// Paginated Kubernetes list response carrying [`ListMeta`] and items.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListResult<T> {
    /// List metadata (`resourceVersion`, `continue`, `remainingItemCount`).
    pub metadata: ListMeta,
    /// Returned items in server order.
    pub items: Vec<T>,
}

impl<T> ListResult<T> {
    /// Constructs a [`ListResult`].
    #[must_use]
    pub fn new(metadata: ListMeta, items: Vec<T>) -> Self {
        Self { metadata, items }
    }

    /// List snapshot `resourceVersion`.
    #[inline]
    #[must_use]
    pub fn resource_version(&self) -> &str {
        self.metadata.resource_version()
    }

    /// Pagination `continue` token (`""` when complete).
    #[inline]
    #[must_use]
    pub fn continue_token(&self) -> &str {
        self.metadata.continue_token()
    }

    /// Estimated remaining item count, if reported by the server.
    #[inline]
    #[must_use]
    pub fn remaining_item_count(&self) -> Option<i64> {
        self.metadata.remaining_item_count()
    }

    /// Number of items in this page.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// `true` when this page contains zero items.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Fallibly transforms every item while preserving [`ListMeta`].
    pub fn try_map_items<U, E>(
        self,
        mut f: impl FnMut(T) -> Result<U, E>,
    ) -> Result<ListResult<U>, E> {
        let mut out = Vec::with_capacity(self.items.len());
        for item in self.items {
            out.push(f(item)?);
        }
        Ok(ListResult {
            metadata: self.metadata,
            items: out,
        })
    }
}

/// Result of a single-object `DELETE` operation.
///
/// Upstream Kubernetes returns either an object payload or a `meta/v1.Status`:
/// * [`DeleteResult::Object`] may carry **either** a still-terminating object
///   (with `metadata.deletionTimestamp` / remaining finalizers) **or** an
///   already-deleted object snapshot returned synchronously by storage.
/// * [`DeleteResult::Status`] carries a `meta/v1.Status` response.
#[derive(Clone, Debug, PartialEq)]
pub enum DeleteResult<T> {
    /// Object returned by `DELETE`: either still terminating (with
    /// `metadata.deletionTimestamp` / finalizers) or an already-deleted
    /// object snapshot.
    Object(T),
    /// Deletion status (`Box`ed so `DeleteResult<RawObject>` stays compact).
    Status(Box<Status>),
}

const _: () = assert!(core::mem::size_of::<DeleteResult<RawObject>>() <= 72);

impl<T> DeleteResult<T> {
    /// Wraps a deletion [`Status`].
    #[must_use]
    pub fn status(status: Status) -> Self {
        Self::Status(Box::new(status))
    }

    /// Fallibly maps the [`Self::Object`] payload while leaving [`Self::Status`] unchanged.
    pub fn try_map_object<U, E>(
        self,
        f: impl FnOnce(T) -> Result<U, E>,
    ) -> Result<DeleteResult<U>, E> {
        match self {
            Self::Object(obj) => Ok(DeleteResult::Object(f(obj)?)),
            Self::Status(st) => Ok(DeleteResult::Status(st)),
        }
    }
}

/// Result of a collection `DELETE` (`delete_collection`) operation.
///
/// Upstream Kubernetes' generic registry returns a `List` of deleted (or
/// terminating) objects on `DELETE` of a collection, while some registries and
/// proxies return a `meta/v1.Status`. Both response shapes are preserved
/// losslessly.
#[derive(Clone, Debug, PartialEq)]
pub enum DeleteCollectionResult {
    /// Server returned a `meta/v1.Status` (`Box`ed so the enum stays compact).
    Status(Box<Status>),
    /// Server returned a `List` of deleted or terminating raw objects.
    List(ListResult<RawObject>),
}

const _: () = assert!(core::mem::size_of::<DeleteCollectionResult>() <= 128);

impl DeleteCollectionResult {
    /// Wraps a `meta/v1.Status` response.
    #[must_use]
    pub fn status(status: Status) -> Self {
        Self::Status(Box::new(status))
    }

    /// Wraps a `ListResult<RawObject>` response.
    #[must_use]
    pub fn list(list: ListResult<RawObject>) -> Self {
        Self::List(list)
    }

    /// Borrows the [`Status`] when [`Self::Status`].
    #[inline]
    #[must_use]
    pub fn as_status(&self) -> Option<&Status> {
        match self {
            Self::Status(s) => Some(s),
            Self::List(_) => None,
        }
    }

    /// Borrows the [`ListResult`] when [`Self::List`].
    #[inline]
    #[must_use]
    pub fn as_list(&self) -> Option<&ListResult<RawObject>> {
        match self {
            Self::List(l) => Some(l),
            Self::Status(_) => None,
        }
    }

    /// `true` when the response is a `List` or a `Success` [`Status`].
    #[inline]
    #[must_use]
    pub fn is_success(&self) -> bool {
        match self {
            Self::Status(s) => s.is_success(),
            Self::List(_) => true,
        }
    }
}
