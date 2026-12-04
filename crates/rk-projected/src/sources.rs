//! Payload builders for `ConfigMap`, `Secret`, `downwardAPI`, bound
//! `serviceAccountToken` and `projected` volumes, matching upstream kubelet
//! `MakePayload` / `collectData` semantics.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::error::{Error, Result};
use crate::payload::{FileProjection, Payload, validate_item_path, validate_mode};

/// Default `defaultMode` for ConfigMap / Secret / downwardAPI / projected
/// volumes (`0644`).
pub const DEFAULT_MODE: u32 = 0o644;
/// Minimum `expirationSeconds` for a bound token (10 minutes).
pub const MIN_TOKEN_EXPIRATION_SECONDS: i64 = 600;
/// Maximum `expirationSeconds` for a bound token (`2^32`).
pub const MAX_TOKEN_EXPIRATION_SECONDS: i64 = 1 << 32;
/// Default `expirationSeconds` for a bound token (1 hour).
pub const DEFAULT_TOKEN_EXPIRATION_SECONDS: i64 = 3600;
/// Bound-token file mode when `fsUser` or `fsGroup` is set (upstream
/// `projected.go`): owner-only, the group bits come from `fsGroup`.
pub const TOKEN_OWNER_MODE: u32 = 0o600;

/// Upstream projected-volume token mode: [`TOKEN_OWNER_MODE`] (`0600`) when
/// either `fsUser` or `fsGroup` is set, otherwise `default_mode`.
#[must_use]
pub const fn token_file_mode(
    default_mode: u32,
    fs_user: Option<u32>,
    fs_group: Option<u32>,
) -> u32 {
    if fs_user.is_some() || fs_group.is_some() {
        TOKEN_OWNER_MODE
    } else {
        default_mode
    }
}

/// `items[]` entry: project `key` to `path` with an optional `mode`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyToPath {
    /// Key in the source object.
    pub key: String,
    /// Relative path inside the volume.
    pub path: String,
    /// Optional per-item mode (overrides `defaultMode`).
    pub mode: Option<u32>,
}

/// ConfigMap contents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigMapData {
    /// `data`.
    pub data: BTreeMap<String, String>,
    /// `binaryData`.
    pub binary_data: BTreeMap<String, Vec<u8>>,
}

/// Secret contents (already base64-decoded).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecretData {
    /// `data`.
    pub data: BTreeMap<String, Vec<u8>>,
}

/// A ConfigMap volume or projection source.
#[derive(Clone, Copy, Debug)]
pub struct ConfigMapProjection<'a> {
    /// Object name.
    pub name: &'a str,
    /// The object from the informer cache, `None` if not found.
    pub object: Option<&'a ConfigMapData>,
    /// `items` (empty = all keys).
    pub items: &'a [KeyToPath],
    /// `optional`.
    pub optional: bool,
}

/// A Secret volume or projection source.
#[derive(Clone, Copy, Debug)]
pub struct SecretProjection<'a> {
    /// Object name.
    pub name: &'a str,
    /// The object from the informer cache, `None` if not found.
    pub object: Option<&'a SecretData>,
    /// `items` (empty = all keys).
    pub items: &'a [KeyToPath],
    /// `optional`.
    pub optional: bool,
}

fn checked_file(
    path: &str,
    data: Vec<u8>,
    mode: u32,
    fs_user: Option<u32>,
) -> Result<(String, FileProjection)> {
    validate_item_path(path)?;
    validate_mode(path, mode)?;
    Ok((
        path.to_owned(),
        FileProjection {
            data,
            mode,
            fs_user,
        },
    ))
}

#[derive(Clone, Copy)]
struct Keyed<'a> {
    kind: &'static str,
    name: &'a str,
    items: &'a [KeyToPath],
    optional: bool,
    default_mode: u32,
    fs_user: Option<u32>,
}

fn keyed_payload<'a>(
    ctx: &Keyed<'_>,
    lookup: impl Fn(&str) -> Option<Vec<u8>>,
    all: impl Iterator<Item = (&'a str, Vec<u8>)>,
) -> Result<Payload> {
    let Keyed {
        kind,
        name,
        items,
        optional,
        default_mode,
        fs_user,
    } = *ctx;
    let mut payload = Payload::new();
    if items.is_empty() {
        for (key, data) in all {
            let (p, f) = checked_file(key, data, default_mode, fs_user)?;
            payload.insert(p, f);
        }
        return Ok(payload);
    }
    for item in items {
        let Some(data) = lookup(&item.key) else {
            if optional {
                continue;
            }
            return Err(Error::MissingKey {
                kind,
                name: name.to_owned(),
                key: item.key.clone(),
            });
        };
        let (p, f) = checked_file(&item.path, data, item.mode.unwrap_or(default_mode), fs_user)?;
        payload.insert(p, f);
    }
    Ok(payload)
}

/// Builds a ConfigMap payload (`data` then `binaryData`).
///
/// # Errors
/// [`Error::MissingObject`] / [`Error::MissingKey`] unless `optional`;
/// path / mode validation errors.
pub fn configmap_payload(
    src: &ConfigMapProjection<'_>,
    default_mode: u32,
    fs_user: Option<u32>,
) -> Result<Payload> {
    let Some(cm) = src.object else {
        if src.optional {
            return Ok(Payload::new());
        }
        return Err(Error::MissingObject {
            kind: "ConfigMap",
            name: src.name.to_owned(),
        });
    };
    let lookup = |k: &str| {
        cm.data
            .get(k)
            .map(|v| v.as_bytes().to_vec())
            .or_else(|| cm.binary_data.get(k).cloned())
    };
    let all = cm
        .data
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_bytes().to_vec()))
        .chain(cm.binary_data.iter().map(|(k, v)| (k.as_str(), v.clone())));
    let ctx = Keyed {
        kind: "ConfigMap",
        name: src.name,
        items: src.items,
        optional: src.optional,
        default_mode,
        fs_user,
    };
    keyed_payload(&ctx, lookup, all)
}

/// Builds a Secret payload.
///
/// # Errors
/// As [`configmap_payload`].
pub fn secret_payload(
    src: &SecretProjection<'_>,
    default_mode: u32,
    fs_user: Option<u32>,
) -> Result<Payload> {
    let Some(secret) = src.object else {
        if src.optional {
            return Ok(Payload::new());
        }
        return Err(Error::MissingObject {
            kind: "Secret",
            name: src.name.to_owned(),
        });
    };
    let lookup = |k: &str| secret.data.get(k).cloned();
    let all = secret.data.iter().map(|(k, v)| (k.as_str(), v.clone()));
    let ctx = Keyed {
        kind: "Secret",
        name: src.name,
        items: src.items,
        optional: src.optional,
        default_mode,
        fs_user,
    };
    keyed_payload(&ctx, lookup, all)
}

/// Pod metadata exposed through `downwardAPI` `fieldRef`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodMetadata {
    /// `metadata.name`.
    pub name: String,
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.labels`.
    pub labels: BTreeMap<String, String>,
    /// `metadata.annotations`.
    pub annotations: BTreeMap<String, String>,
}

/// The value source of one `downwardAPI` item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DownwardApiField {
    /// `fieldRef: metadata.name`.
    Name,
    /// `fieldRef: metadata.namespace`.
    Namespace,
    /// `fieldRef: metadata.uid`.
    Uid,
    /// `fieldRef: metadata.labels` (`key="value"` lines).
    Labels,
    /// `fieldRef: metadata.annotations` (`key="value"` lines).
    Annotations,
    /// A `resourceFieldRef` value already resolved by the caller against the
    /// container's limits/requests (e.g. `"500m"` → divisor-scaled `"1"`).
    Resolved(Vec<u8>),
}

/// One `downwardAPI.items[]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownwardApiItem {
    /// Relative path inside the volume.
    pub path: String,
    /// Value source.
    pub field: DownwardApiField,
    /// Optional per-item mode.
    pub mode: Option<u32>,
}

/// Go `strconv.Quote` (used by upstream `FormatMap` via `%q`).
#[must_use]
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{07}' => out.push_str("\\a"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0b}' => out.push_str("\\v"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                // `fmt::Write` on `String` is infallible.
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if c.is_control() => {
                // `fmt::Write` on `String` is infallible.
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Upstream `fieldpath.FormatMap`: sorted `key="value"` lines joined by
/// `\n` (no trailing newline).
#[must_use]
pub fn format_map(map: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(&go_quote(v));
    }
    out
}

/// Builds a `downwardAPI` payload.
///
/// # Errors
/// Path / mode validation errors.
pub fn downward_api_payload(
    items: &[DownwardApiItem],
    pod: &PodMetadata,
    default_mode: u32,
    fs_user: Option<u32>,
) -> Result<Payload> {
    let mut payload = Payload::new();
    for item in items {
        let data = match &item.field {
            DownwardApiField::Name => pod.name.clone().into_bytes(),
            DownwardApiField::Namespace => pod.namespace.clone().into_bytes(),
            DownwardApiField::Uid => pod.uid.clone().into_bytes(),
            DownwardApiField::Labels => format_map(&pod.labels).into_bytes(),
            DownwardApiField::Annotations => format_map(&pod.annotations).into_bytes(),
            DownwardApiField::Resolved(v) => v.clone(),
        };
        let (p, f) = checked_file(&item.path, data, item.mode.unwrap_or(default_mode), fs_user)?;
        payload.insert(p, f);
    }
    Ok(payload)
}

/// A bound `serviceAccountToken` projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceAccountTokenProjection {
    /// Relative path of the token file.
    pub path: String,
    /// `audience` (`None` = API server audiences).
    pub audience: Option<String>,
    /// `expirationSeconds`.
    pub expiration_seconds: i64,
}

impl ServiceAccountTokenProjection {
    /// Validates `expirationSeconds` (`[600, 2^32]`) and `path`.
    ///
    /// # Errors
    /// [`Error::InvalidTokenExpiration`] / [`Error::InvalidItemPath`].
    pub fn validate(&self) -> Result<()> {
        if !(MIN_TOKEN_EXPIRATION_SECONDS..=MAX_TOKEN_EXPIRATION_SECONDS)
            .contains(&self.expiration_seconds)
        {
            return Err(Error::InvalidTokenExpiration(self.expiration_seconds));
        }
        validate_item_path(&self.path)
    }
}

/// Builds the payload for one bound token (obtained by the caller via
/// `TokenRequest`).
///
/// This is the single place the upstream token-mode policy is applied: the
/// file mode is `mode_override` when the caller explicitly sets one,
/// otherwise [`token_file_mode`]`(default_mode, fs_user, fs_group)` —
/// [`TOKEN_OWNER_MODE`] (`0600`) whenever `fs_user` or `fs_group` is set.
/// `fs_user` / `fs_group` are the *effective* values (token-level override,
/// else volume-level). The file is owned by `fs_user`.
///
/// # Errors
/// As [`ServiceAccountTokenProjection::validate`].
pub fn token_payload(
    proj: &ServiceAccountTokenProjection,
    token: &[u8],
    default_mode: u32,
    mode_override: Option<u32>,
    fs_user: Option<u32>,
    fs_group: Option<u32>,
) -> Result<Payload> {
    proj.validate()?;
    let mode = mode_override.unwrap_or_else(|| token_file_mode(default_mode, fs_user, fs_group));
    let (p, f) = checked_file(&proj.path, token.to_vec(), mode, fs_user)?;
    Ok(Payload::from([(p, f)]))
}

/// One `projected.sources[]` entry.
#[derive(Clone, Copy, Debug)]
pub enum ProjectionSource<'a> {
    /// `configMap`.
    ConfigMap(ConfigMapProjection<'a>),
    /// `secret`.
    Secret(SecretProjection<'a>),
    /// `downwardAPI`.
    DownwardApi {
        /// `items`.
        items: &'a [DownwardApiItem],
        /// Pod metadata.
        pod: &'a PodMetadata,
    },
    /// `serviceAccountToken`.
    ServiceAccountToken {
        /// The projection.
        projection: &'a ServiceAccountTokenProjection,
        /// The token obtained via `TokenRequest`.
        token: &'a [u8],
        /// Owner override for the token file (uniform `runAsUser` across
        /// containers); `None` inherits the volume-level `fs_user` of
        /// [`projected_payload`].
        fs_user: Option<u32>,
        /// `fsGroup` override; `None` inherits the volume-level `fs_group`
        /// of [`projected_payload`]. With an effective `fs_user` or
        /// `fs_group` the token file mode is `0600` ([`token_file_mode`]);
        /// the group permissions are then added by
        /// [`crate::AtomicWriter::with_fs_group`] on each staged generation
        /// before it goes live.
        fs_group: Option<u32>,
    },
}

/// A merged projected payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProjectedPayload {
    /// Merged files.
    pub payload: Payload,
    /// Paths written by more than one source (last source wins, as in the
    /// kubelet; the API server normally rejects these up front).
    pub overridden: Vec<String>,
}

/// Merges `sources` in declaration order (later sources overwrite earlier
/// ones on path collision, exactly like the kubelet's projected
/// `collectData`). `default_mode` applies to items without a `mode` and to
/// tokens, except that a token with an *effective* `fsUser`/`fsGroup`
/// (token-level value, else the volume-level `fs_user` / `fs_group` passed
/// here) gets `0600` ([`token_payload`], upstream `projected.go`).
///
/// # Errors
/// Any per-source error.
pub fn projected_payload(
    sources: &[ProjectionSource<'_>],
    default_mode: u32,
    fs_user: Option<u32>,
    fs_group: Option<u32>,
) -> Result<ProjectedPayload> {
    let mut merged = ProjectedPayload::default();
    for source in sources {
        let part = match source {
            ProjectionSource::ConfigMap(cm) => configmap_payload(cm, default_mode, fs_user)?,
            ProjectionSource::Secret(s) => secret_payload(s, default_mode, fs_user)?,
            ProjectionSource::DownwardApi { items, pod } => {
                downward_api_payload(items, pod, default_mode, fs_user)?
            }
            ProjectionSource::ServiceAccountToken {
                projection,
                token,
                fs_user: token_fs_user,
                fs_group: token_fs_group,
            } => token_payload(
                projection,
                token,
                default_mode,
                None,
                token_fs_user.or(fs_user),
                token_fs_group.or(fs_group),
            )?,
        };
        for (path, file) in part {
            if merged.payload.insert(path.clone(), file).is_some() {
                merged.overridden.push(path);
            }
        }
    }
    Ok(merged)
}
