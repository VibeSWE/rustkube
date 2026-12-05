//! OCI Image Spec v1.1 & Docker Manifest v2 types, media types, and platform selection.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::digest::Digest;
use crate::error::{Error, Result};

/// OCI Image Index v1 media type.
pub const MEDIA_TYPE_OCI_INDEX_V1: &str = "application/vnd.oci.image.index.v1+json";
/// Docker Distribution Manifest List v2 media type.
pub const MEDIA_TYPE_DOCKER_MANIFEST_LIST_V2: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";
/// OCI Image Manifest v1 media type.
pub const MEDIA_TYPE_OCI_MANIFEST_V1: &str = "application/vnd.oci.image.manifest.v1+json";
/// Docker Distribution Manifest v2 media type.
pub const MEDIA_TYPE_DOCKER_MANIFEST_V2: &str =
    "application/vnd.docker.distribution.manifest.v2+json";
/// OCI Image Config v1 media type.
pub const MEDIA_TYPE_OCI_CONFIG_V1: &str = "application/vnd.oci.image.config.v1+json";
/// Docker Container Image Config v1 media type.
pub const MEDIA_TYPE_DOCKER_CONFIG_V1: &str = "application/vnd.docker.container.image.v1+json";

/// OCI uncompressed tar layer media type.
pub const MEDIA_TYPE_OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
/// OCI gzip-compressed tar layer media type.
pub const MEDIA_TYPE_OCI_LAYER_TAR_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
/// OCI zstd-compressed tar layer media type.
pub const MEDIA_TYPE_OCI_LAYER_TAR_ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
/// Docker gzip-compressed tar layer media type.
pub const MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP: &str =
    "application/vnd.docker.image.rootfs.diff.tar.gzip";
/// Docker uncompressed tar layer media type.
pub const MEDIA_TYPE_DOCKER_LAYER_TAR: &str = "application/vnd.docker.image.rootfs.diff.tar";

/// HTTP `Accept` header listing all supported OCI & Docker manifest/index media types.
pub const MANIFEST_ACCEPT_HEADER: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

/// Maximum number of layers permitted in a single OCI/Docker image manifest
/// (DoS protection against pathological manifests with thousands of layers).
pub const MAX_MANIFEST_LAYERS: usize = 256;

/// Target execution platform (`os`, `architecture`, optional `variant`).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct Platform {
    /// Operating system (e.g. `"linux"`).
    pub os: String,
    /// CPU architecture in OCI naming (`"amd64"`, `"arm64"`, etc.).
    pub architecture: String,
    /// Optional architecture variant (e.g. `"v8"`, `"v7"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl Platform {
    /// Creates a Linux platform descriptor for the given OCI architecture string.
    #[must_use]
    pub fn linux(architecture: impl Into<String>) -> Self {
        Self {
            os: "linux".to_owned(),
            architecture: architecture.into(),
            variant: None,
        }
    }

    /// Creates a Linux `amd64` platform descriptor.
    #[must_use]
    pub fn linux_amd64() -> Self {
        Self::linux("amd64")
    }

    /// Creates a Linux `arm64` platform descriptor.
    #[must_use]
    pub fn linux_arm64() -> Self {
        Self::linux("arm64")
    }

    /// Returns the host Linux platform mapped to OCI architecture conventions.
    #[must_use]
    pub fn host_linux() -> Self {
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            "arm" => "arm",
            "riscv64" => "riscv64",
            "s390x" => "s390x",
            "powerpc64" => "ppc64le",
            other => other,
        };
        Self::linux(arch)
    }

    /// Returns `true` if `candidate` matches `self` on OS and architecture (ignoring variant).
    #[must_use]
    pub fn matches_os_arch(&self, candidate: &Self) -> bool {
        self.os.eq_ignore_ascii_case(&candidate.os)
            && self
                .architecture
                .eq_ignore_ascii_case(&candidate.architecture)
    }

    /// Returns `true` if `candidate` matches `self` including optional variant.
    #[must_use]
    pub fn matches_exact(&self, candidate: &Self) -> bool {
        if !self.matches_os_arch(candidate) {
            return false;
        }
        match (&self.variant, &candidate.variant) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            (None, None) => true,
            // Treat `arm64` with `variant: None` as exact match for `arm64/v8`.
            (None, Some(b)) if self.architecture.eq_ignore_ascii_case("arm64") => {
                b.eq_ignore_ascii_case("v8")
            }
            (Some(a), None) if self.architecture.eq_ignore_ascii_case("arm64") => {
                a.eq_ignore_ascii_case("v8")
            }
            _ => false,
        }
    }
}

/// OCI content descriptor referencing a manifest, config, or layer blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Descriptor {
    /// Content media type.
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// Canonical SHA-256 digest of the referenced content.
    pub digest: Digest,
    /// Byte length of the referenced content.
    pub size: u64,
    /// Optional platform metadata (present in Image Index / Manifest List entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    /// Optional arbitrary OCI annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl Descriptor {
    /// Returns `true` if this descriptor is a BuildKit/cosign attestation manifest
    /// rather than a runnable container image.
    #[must_use]
    pub fn is_attestation(&self) -> bool {
        if self
            .annotations
            .get("vnd.docker.reference.type")
            .is_some_and(|v| v == "attestation-manifest")
        {
            return true;
        }
        self.platform
            .as_ref()
            .is_some_and(|p| p.os.eq_ignore_ascii_case("unknown"))
    }
}

/// OCI Image Index v1 / Docker Manifest List v2.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageIndex {
    /// Schema version (must be 2).
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    /// Optional media type field.
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Child manifest descriptors.
    pub manifests: Vec<Descriptor>,
    /// Optional top-level annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl ImageIndex {
    /// Selects the best matching child manifest descriptor for `target`, skipping
    /// attestation manifests and `unknown/unknown` entries.
    pub fn select_platform(&self, target: &Platform) -> Result<&Descriptor> {
        let mut os_arch_fallback: Option<&Descriptor> = None;

        for desc in &self.manifests {
            if desc.is_attestation() {
                continue;
            }
            let Some(ref plat) = desc.platform else {
                continue;
            };
            if target.matches_exact(plat) {
                return Ok(desc);
            }
            if os_arch_fallback.is_none() && target.matches_os_arch(plat) {
                os_arch_fallback = Some(desc);
            }
        }

        os_arch_fallback.ok_or_else(|| {
            Error::platform_not_found(
                target.os.clone(),
                target.architecture.clone(),
                target.variant.clone(),
            )
        })
    }
}

/// OCI Image Manifest v1 / Docker Manifest v2.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageManifest {
    /// Schema version (must be 2).
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    /// Optional media type field.
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Image configuration blob descriptor.
    pub config: Descriptor,
    /// Ordered layer descriptors (base layer first, topmost layer last).
    pub layers: Vec<Descriptor>,
    /// Optional annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// Parsed top-level manifest response (either a multi-arch index or a single-arch manifest).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestDocument {
    /// Multi-architecture OCI Image Index or Docker Manifest List.
    Index(ImageIndex),
    /// Single-architecture OCI Image Manifest or Docker Manifest v2.
    Manifest(ImageManifest),
}

/// Supported layer compression encodings.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LayerCompression {
    /// Uncompressed `.tar`.
    None,
    /// Gzip-compressed `.tar.gz`.
    Gzip,
    /// Zstandard-compressed `.tar.zst`.
    Zstd,
}

/// Determines the [`LayerCompression`] from an OCI or Docker layer media type.
pub fn layer_compression_from_media_type(media_type: &str) -> Result<LayerCompression> {
    let base = media_type.split(';').next().unwrap_or(media_type).trim();
    match base {
        MEDIA_TYPE_OCI_LAYER_TAR | MEDIA_TYPE_DOCKER_LAYER_TAR => Ok(LayerCompression::None),
        MEDIA_TYPE_OCI_LAYER_TAR_GZIP | MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP => {
            Ok(LayerCompression::Gzip)
        }
        MEDIA_TYPE_OCI_LAYER_TAR_ZSTD => Ok(LayerCompression::Zstd),
        other if other.ends_with(".tar+gzip") || other.ends_with(".tar.gzip") => {
            Ok(LayerCompression::Gzip)
        }
        other if other.ends_with(".tar+zstd") => Ok(LayerCompression::Zstd),
        other if other.ends_with(".tar") => Ok(LayerCompression::None),
        other => Err(Error::unsupported_media_type(other)),
    }
}

/// Parses an OCI Image Index, Docker Manifest List, OCI Image Manifest, or Docker Manifest v2.
///
/// Uses `content_type` (stripping `; charset=...` parameters) when recognized,
/// and falls back to inspecting the JSON `mediaType` / `manifests` / `layers` fields
/// so registries that return `application/json` still parse safely.
pub fn parse_manifest_document(
    content_type: Option<&str>,
    bytes: &[u8],
) -> Result<ManifestDocument> {
    let ct_base = content_type.map_or("", |s| s.split(';').next().unwrap_or(s).trim());

    if ct_base.eq_ignore_ascii_case(MEDIA_TYPE_OCI_INDEX_V1)
        || ct_base.eq_ignore_ascii_case(MEDIA_TYPE_DOCKER_MANIFEST_LIST_V2)
    {
        return parse_index(bytes);
    }
    if ct_base.eq_ignore_ascii_case(MEDIA_TYPE_OCI_MANIFEST_V1)
        || ct_base.eq_ignore_ascii_case(MEDIA_TYPE_DOCKER_MANIFEST_V2)
    {
        return parse_single_manifest(bytes);
    }

    // Fallback: inspect JSON structure when Content-Type is generic (e.g. `application/json`).
    let val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|err| Error::invalid_manifest(format!("invalid JSON manifest: {err}")))?;
    let Some(obj) = val.as_object() else {
        return Err(Error::invalid_manifest(
            "manifest JSON root must be an object",
        ));
    };

    if let Some(mt) = obj.get("mediaType").and_then(serde_json::Value::as_str) {
        if mt == MEDIA_TYPE_OCI_INDEX_V1 || mt == MEDIA_TYPE_DOCKER_MANIFEST_LIST_V2 {
            return parse_index(bytes);
        }
        if mt == MEDIA_TYPE_OCI_MANIFEST_V1 || mt == MEDIA_TYPE_DOCKER_MANIFEST_V2 {
            return parse_single_manifest(bytes);
        }
    }

    if obj.contains_key("manifests") {
        parse_index(bytes)
    } else if obj.contains_key("layers") && obj.contains_key("config") {
        parse_single_manifest(bytes)
    } else {
        Err(Error::invalid_manifest(
            "JSON document is neither an OCI Image Index nor an OCI Image Manifest",
        ))
    }
}

fn parse_index(bytes: &[u8]) -> Result<ManifestDocument> {
    let index: ImageIndex = serde_json::from_slice(bytes)
        .map_err(|err| Error::invalid_manifest(format!("failed to parse image index: {err}")))?;
    if index.schema_version != 2 {
        return Err(Error::invalid_manifest(format!(
            "unsupported image index schemaVersion {}",
            index.schema_version
        )));
    }
    Ok(ManifestDocument::Index(index))
}

fn parse_single_manifest(bytes: &[u8]) -> Result<ManifestDocument> {
    let manifest: ImageManifest = serde_json::from_slice(bytes)
        .map_err(|err| Error::invalid_manifest(format!("failed to parse image manifest: {err}")))?;
    if manifest.schema_version != 2 {
        return Err(Error::invalid_manifest(format!(
            "unsupported image manifest schemaVersion {}",
            manifest.schema_version
        )));
    }
    if manifest.layers.len() > MAX_MANIFEST_LAYERS {
        return Err(Error::size_limit_exceeded(
            "OCI manifest layer count",
            MAX_MANIFEST_LAYERS as u64,
            manifest.layers.len() as u64,
        ));
    }
    Ok(ManifestDocument::Manifest(manifest))
}

/// OCI Image Configuration JSON (`application/vnd.oci.image.config.v1+json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageConfig {
    /// Target CPU architecture.
    #[serde(default)]
    pub architecture: String,
    /// Target OS.
    #[serde(default)]
    pub os: String,
    /// Optional CPU architecture variant (e.g. `"v8"`, `"v7"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// Optional container execution defaults.
    #[serde(default)]
    pub config: Option<ContainerConfig>,
    /// Uncompressed layer diff_ids ordered base-first.
    pub rootfs: RootFs,
}

impl ImageConfig {
    /// Returns `true` if this image configuration's `os` and `architecture`
    /// (and `variant`, when specified by both) match `target`.
    #[must_use]
    pub fn matches_platform(&self, target: &Platform) -> bool {
        let actual = Platform {
            os: self.os.clone(),
            architecture: self.architecture.clone(),
            variant: self.variant.clone(),
        };
        if !target.matches_os_arch(&actual) {
            return false;
        }
        if target.variant.is_some() && actual.variant.is_some() {
            target.matches_exact(&actual)
        } else {
            true
        }
    }
}

/// Container runtime configuration section inside [`ImageConfig`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContainerConfig {
    /// Default user (`uid`, `uid:gid`, or `user:group`).
    #[serde(rename = "User", default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Default environment variables (`KEY=VALUE`).
    #[serde(rename = "Env", default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<String>>,
    /// Default entrypoint argv.
    #[serde(
        rename = "Entrypoint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub entrypoint: Option<Vec<String>>,
    /// Default command argv.
    #[serde(rename = "Cmd", default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<Vec<String>>,
    /// Default working directory.
    #[serde(
        rename = "WorkingDir",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_dir: Option<String>,
    /// Image labels.
    #[serde(rename = "Labels", default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<BTreeMap<String, String>>,
    /// Default stop signal.
    #[serde(
        rename = "StopSignal",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub stop_signal: Option<String>,
}

/// OCI `rootfs` object containing ordered uncompressed layer `diff_ids`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RootFs {
    /// Must be `"layers"`.
    #[serde(rename = "type")]
    pub fs_type: String,
    /// Uncompressed tar SHA-256 digests, base layer first.
    pub diff_ids: Vec<Digest>,
}

/// Parses and validates an OCI [`ImageConfig`] JSON document.
pub fn parse_image_config(bytes: &[u8]) -> Result<ImageConfig> {
    let config: ImageConfig = serde_json::from_slice(bytes)
        .map_err(|err| Error::invalid_manifest(format!("failed to parse image config: {err}")))?;
    if config.rootfs.fs_type != "layers" {
        return Err(Error::invalid_manifest(format!(
            "unsupported image config rootfs.type `{}` (expected `layers`)",
            config.rootfs.fs_type
        )));
    }
    Ok(config)
}
