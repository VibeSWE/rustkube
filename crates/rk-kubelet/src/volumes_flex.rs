//! Non-attachable FlexVolume drivers for inline pod volumes and persistent volumes.
//!
//! Following upstream pkg/volume/flexvolume, replace '/' with '~' in the driver
//! directory and use the final path segment as the executable name. Probe with
//! `init` and reject attachable drivers (including the default when omitted).
//! Apply fsGroup on writable mounts if supported. A kubelet-owned marker under
//! `<pod>/flex-volumes/<volume>` lets resync adopt unchanged mounts and teardown
//! call the driver before generic cleanup.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_mount::FsGroupOptions;
use rk_mount::rustix::fs::{AtFlags, Mode, OFlags, openat, statat, unlinkat};
use rk_mount::rustix::io::Errno;
use rk_mount::rustix::mount::{MountPropagationFlags, mount_change};
use rk_projected::SecretData;

use crate::api::SecretObj;
use crate::csi_claim::{CsiSecrets, SecretRef};
use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes::{ClaimSource, VolumeKind};
use crate::volumes_local::{
    command_output_with_timeout, ensure_staging_dir, fs_group_policy, open_dir_at, pin_staging,
    proc_fd_path, read_marker_bytes, read_marker_names, remove_marker_file, valid_component,
    write_marker_bytes,
};

/// Kubelet-owned sibling of `<pod>/volumes` carrying one marker per mounted
/// FlexVolume of the pod (used to adopt unchanged mounts across resyncs and to
/// invoke `<exec> unmount <dir>` on pod teardown or spec drift).
pub(crate) const FLEX_MARKERS_DIR: &str = "flex-volumes";

/// Upper bound on a single FlexVolume driver callout (`init`/`mount`/`unmount`).
const FLEX_CALL_TIMEOUT: Duration = Duration::from_secs(60);

const STATUS_SUCCESS: &str = "Success";
const STATUS_NOT_SUPPORTED: &str = "Not supported";

/// A planned in-tree `flexVolume` (inline `spec.volumes[].flexVolume` or
/// PVC-backed `pv.spec.flexVolume`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlexVolume {
    /// Bound PV name (empty for inline `spec.volumes[].flexVolume` volumes).
    pub pv_name: String,
    /// `flexVolume.driver` (`vendor/driver` or `driver`).
    pub driver: String,
    /// `flexVolume.fsType` (empty if unspecified).
    pub fs_type: String,
    /// Effective read-only flag (`pv.spec.flexVolume.readOnly`,
    /// `pvc.readOnly`, or inline `flexVolume.readOnly`).
    pub read_only: bool,
    /// `flexVolume.options`.
    pub options: BTreeMap<String, String>,
    /// PV-level `secretRef` (inline volumes resolve secrets in `pod.namespace`).
    pub secret_ref: Option<SecretRef>,
    /// Resolved secret data, already standard-base64 encoded (`key -> base64`),
    /// redacted by [`CsiSecrets`]'s `Debug`.
    pub secrets: CsiSecrets,
    /// Why `secret_ref` could not be resolved (empty when unused or resolved).
    pub secrets_error: String,
    /// Pod metadata forwarded in `mount` options.
    pub pod_name: String,
    /// Pod namespace forwarded in `mount` options.
    pub pod_namespace: String,
    /// Pod UID forwarded in `mount` options.
    pub pod_uid: String,
    /// Pod `spec.serviceAccountName` forwarded in `mount` options.
    pub service_account_name: String,
    /// Pod `securityContext.fsGroup`.
    pub fs_group: Option<u32>,
    /// Pod `securityContext.fsGroupChangePolicy`.
    pub fs_group_change_policy: String,
}

/// Prepared/fingerprint half of one FlexVolume plan (computed before the pod
/// stripe lock).
#[derive(Clone, Copy, Debug)]
pub(crate) struct FlexPrepared {
    fingerprint: u64,
}

/// Setup context passed under the pod stripe lock.
#[derive(Clone, Copy)]
pub(crate) struct SetupCtx<'a> {
    pub(crate) parent: &'a File,
    pub(crate) volumes_dir: &'a Path,
    pub(crate) marker_dir: Option<&'a File>,
    pub(crate) volume_plugin_dir: &'a Path,
    pub(crate) name: &'a str,
}

/// Driver capabilities returned by `<exec> init` (upstream
/// `DriverCapabilities` + `defaultCapabilities()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DriverCapabilities {
    pub(crate) attach: bool,
    pub(crate) selinux_relabel: bool,
    pub(crate) supports_metrics: bool,
    pub(crate) fs_group: bool,
    pub(crate) requires_fs_resize: bool,
}

impl Default for DriverCapabilities {
    fn default() -> Self {
        Self {
            attach: true,
            selinux_relabel: true,
            supports_metrics: false,
            fs_group: true,
            requires_fs_resize: true,
        }
    }
}

/// Parsed response of a FlexVolume driver callout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DriverStatus {
    pub(crate) status: String,
    pub(crate) message: String,
    pub(crate) capabilities: DriverCapabilities,
}

/// Structured outcome of a FlexVolume driver invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DriverCallError {
    NotSupported,
    NotFound(String),
    Failed(String),
}

impl DriverCallError {
    fn into_volume_error(self, context: &str) -> Error {
        match self {
            Self::NotSupported => flex_err(format!("{context}: {STATUS_NOT_SUPPORTED}")),
            Self::NotFound(msg) | Self::Failed(msg) => flex_err(format!("{context}: {msg}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Marker {
    ready: bool,
    mounted_root: bool,
    driver: String,
    exec_path: String,
    fingerprint: u64,
}

impl Marker {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.driver.len() + self.exec_path.len() + 32);
        out.extend_from_slice(b"v1\0");
        out.extend_from_slice(if self.ready { b"1\0" } else { b"0\0" });
        out.extend_from_slice(if self.mounted_root { b"1\0" } else { b"0\0" });
        out.extend_from_slice(self.driver.as_bytes());
        out.push(0);
        out.extend_from_slice(self.exec_path.as_bytes());
        out.push(0);
        out.extend_from_slice(format!("{:x}", self.fingerprint).as_bytes());
        out.push(0);
        out
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut parts = bytes.split(|&b| b == 0);
        if parts.next()? != b"v1" {
            return None;
        }
        let ready = match parts.next()? {
            b"1" => true,
            b"0" => false,
            _ => return None,
        };
        let mounted_root = match parts.next()? {
            b"1" => true,
            b"0" => false,
            _ => return None,
        };
        let driver = String::from_utf8(parts.next()?.to_vec()).ok()?;
        let exec_path = String::from_utf8(parts.next()?.to_vec()).ok()?;
        let fingerprint =
            u64::from_str_radix(core::str::from_utf8(parts.next()?).ok()?, 16).ok()?;
        Some(Self {
            ready,
            mounted_root,
            driver,
            exec_path,
            fingerprint,
        })
    }
}

fn flex_err(what: impl Into<String>) -> Error {
    err(ErrorKind::Volume, what.into())
}

fn read_marker(dir: &File, name: &str) -> Result<Option<Marker>> {
    let Some(bytes) = read_marker_bytes(dir, name)? else {
        return Ok(None);
    };
    Marker::parse(&bytes)
        .map(Some)
        .ok_or_else(|| flex_err(format!("malformed FlexVolume marker {name:?}")))
}

fn write_marker(dir: &File, name: &str, marker: &Marker) -> Result<()> {
    write_marker_bytes(dir, name, &marker.encode())
}

/// Validates a FlexVolume driver name (`vendor/driver` or `driver`) and
/// returns `(escaped_dir_name, executable_name)`.
pub(crate) fn split_driver(driver: &str) -> Result<(String, String)> {
    if driver.is_empty()
        || driver.starts_with('/')
        || driver.ends_with('/')
        || driver.starts_with('.')
        || driver
            .bytes()
            .any(|b| b == 0 || b == b'~' || b == b'\r' || b == b'\n')
    {
        return Err(flex_err(format!("invalid FlexVolume driver {driver:?}")));
    }
    let mut last = "";
    for seg in driver.split('/') {
        if !valid_component(seg) {
            return Err(flex_err(format!("invalid FlexVolume driver {driver:?}")));
        }
        last = seg;
    }
    let escaped = driver.replace('/', "~");
    if !valid_component(&escaped) || !valid_component(last) {
        return Err(flex_err(format!("invalid FlexVolume driver {driver:?}")));
    }
    Ok((escaped, last.to_owned()))
}

/// Resolves the executable path `<volume_plugin_dir>/<escaped>/<exec>` for a
/// FlexVolume driver name.
pub(crate) fn driver_exec_path(volume_plugin_dir: &Path, driver: &str) -> Result<PathBuf> {
    if volume_plugin_dir.as_os_str().is_empty() {
        return Err(flex_err("FlexVolume plugin directory is not configured"));
    }
    let (escaped, exec_name) = split_driver(driver)?;
    Ok(volume_plugin_dir.join(escaped).join(exec_name))
}

/// Validates a FlexVolume plan against malformed or NUL-containing fields.
pub(crate) fn validate_flex(fv: &FlexVolume, name: &str) -> Result<()> {
    if !valid_component(name) {
        return Err(flex_err(format!("invalid FlexVolume name {name:?}")));
    }
    let _ = split_driver(&fv.driver)?;
    if fv.fs_type.contains('\0')
        || fv.pv_name.contains('\0')
        || fv.pod_name.contains('\0')
        || fv.pod_namespace.contains('\0')
        || fv.pod_uid.contains('\0')
        || fv.service_account_name.contains('\0')
    {
        return Err(flex_err(format!(
            "FlexVolume {name:?}: volume metadata must not contain NUL bytes"
        )));
    }
    for (k, v) in &fv.options {
        if k.contains('\0') || v.contains('\0') {
            return Err(flex_err(format!(
                "FlexVolume {name:?}: option {k:?} must not contain NUL bytes"
            )));
        }
    }
    for (k, v) in &fv.secrets.0 {
        if k.contains('\0') || v.contains('\0') {
            return Err(flex_err(format!(
                "FlexVolume {name:?}: secret key {k:?} must not contain NUL bytes"
            )));
        }
    }
    Ok(())
}

/// Standard (padded) base64 encoder matching Go `base64.StdEncoding`.
pub(crate) fn base64_std(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut chunks = data.chunks_exact(3);
    for c in &mut chunks {
        let [b0, b1, b2] = *c else { continue };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        for shift in [18u32, 12, 6, 0] {
            let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
            if let Some(&ch) = TABLE.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    match chunks.remainder() {
        [b0] => {
            let n = u32::from(*b0) << 16;
            for shift in [18u32, 12] {
                let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
                if let Some(&ch) = TABLE.get(idx) {
                    out.push(char::from(ch));
                }
            }
            out.push_str("==");
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            for shift in [18u32, 12, 6] {
                let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
                if let Some(&ch) = TABLE.get(idx) {
                    out.push(char::from(ch));
                }
            }
            out.push('=');
        }
        _ => {}
    }
    out
}

/// The [`ClaimSource`] of a `PersistentVolume` backed by `spec.flexVolume`.
pub(crate) fn flex_claim(
    pv_name: &str,
    pv: &v1::PersistentVolume,
    flex: &v1::FlexPersistentVolumeSource,
) -> ClaimSource {
    if pv.spec.volume_mode.as_deref() == Some("Block") {
        return ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name}: raw block (volumeMode: Block) FlexVolume volumes \
             are not supported"
        ));
    }
    ClaimSource::Flex(Box::new(FlexVolume {
        pv_name: pv_name.to_owned(),
        driver: flex.driver.clone(),
        fs_type: flex.fs_type.clone(),
        read_only: flex.read_only,
        options: flex.options.clone().unwrap_or_default(),
        secret_ref: flex.secret_ref.as_deref().map(SecretRef::of),
        ..FlexVolume::default()
    }))
}

fn secret_target<'a>(fv: &'a FlexVolume, claim_namespace: &'a str) -> Option<(&'a str, &'a str)> {
    let r = fv.secret_ref.as_ref()?;
    if r.name.is_empty() {
        return None;
    }
    let ns = if r.namespace.is_empty() {
        claim_namespace
    } else {
        r.namespace.as_str()
    };
    (!ns.is_empty()).then_some((ns, r.name.as_str()))
}

fn apply_secret_result(
    fv: &mut FlexVolume,
    ns: &str,
    name: &str,
    res: core::result::Result<SecretObj, rk_client_api::ClientError>,
) {
    match res {
        Ok(secret) => {
            let sd = crate::volumes::secret_data(secret.0);
            for (k, v) in sd.data {
                fv.secrets.0.insert(k, base64_std(&v));
            }
        }
        Err(e) if e.is_not_found() => {
            fv.secrets_error = format!("couldn't get secret {ns}/{name}: not found");
        }
        Err(e) => {
            fv.secrets_error = format!("couldn't get secret {ns}/{name}: {e}");
        }
    }
}

/// Resolves the optional `secretRef` of a `flexVolume` PersistentVolume
/// (matching upstream `pkg/volume/flexvolume/util.go:getSecretNameAndNamespace`).
pub(crate) async fn resolve<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    claim_namespace: &str,
    fv: &mut FlexVolume,
) {
    let Some((ns, name)) = secret_target(fv, claim_namespace) else {
        return;
    };
    let ns = ns.to_owned();
    let name = name.to_owned();
    let res = client
        .get_typed::<SecretObj>(
            ctx,
            NamespaceScope::Namespaced(ns.clone()),
            &name,
            &GetOptions::default(),
        )
        .await;
    apply_secret_result(fv, &ns, &name, res);
}

/// The optional Secret name referenced by an inline `spec.volumes[].flexVolume`.
pub(crate) fn inline_secret(src: &v1::FlexVolumeSource) -> Option<String> {
    src.secret_ref
        .as_deref()
        .map(|r| r.name.clone())
        .filter(|n| !n.is_empty())
}

fn fill_pod_meta(fv: &mut FlexVolume, pod: &v1::Pod, fs_group: Option<u32>, policy: String) {
    fv.pod_name.clone_from(&pod.metadata.name);
    fv.pod_namespace.clone_from(&pod.metadata.namespace);
    fv.pod_uid.clone_from(&pod.metadata.uid);
    fv.service_account_name
        .clone_from(&pod.spec.service_account_name);
    fv.fs_group = fs_group;
    fv.fs_group_change_policy = policy;
}

/// Plans a claim bound to a `flexVolume` PV after the upstream volume-mode check.
pub(crate) fn plan_claim(
    pod: &v1::Pod,
    name: &str,
    fv: &FlexVolume,
    claim_read_only: bool,
    fs_group: Option<u32>,
    fs_group_change_policy: String,
) -> Result<VolumeKind> {
    let source = format!("persistentvolume {}", fv.pv_name);
    crate::csi_claim::check_claim_volume_mode(pod, name, &source, false)?;
    let mut planned = fv.clone();
    planned.read_only |= claim_read_only;
    fill_pod_meta(&mut planned, pod, fs_group, fs_group_change_policy);
    validate_flex(&planned, name)?;
    Ok(VolumeKind::Flex(Box::new(planned)))
}

/// Plans an inline `spec.volumes[].flexVolume` volume after the upstream
/// volume-mode check.
pub(crate) fn plan_inline(
    pod: &v1::Pod,
    name: &str,
    flex: &v1::FlexVolumeSource,
    secrets: &BTreeMap<String, Option<SecretData>>,
    fs_group: Option<u32>,
    fs_group_change_policy: String,
) -> Result<VolumeKind> {
    let source = format!("flexVolume {name}");
    crate::csi_claim::check_claim_volume_mode(pod, name, &source, false)?;
    let mut planned = FlexVolume {
        driver: flex.driver.clone(),
        fs_type: flex.fs_type.clone(),
        read_only: flex.read_only,
        options: flex.options.clone().unwrap_or_default(),
        secret_ref: flex.secret_ref.as_deref().map(|r| SecretRef {
            namespace: pod.metadata.namespace.clone(),
            name: r.name.clone(),
        }),
        ..FlexVolume::default()
    };
    fill_pod_meta(&mut planned, pod, fs_group, fs_group_change_policy);
    if let Some(secret_name) = inline_secret(flex) {
        if let Some(Some(sd)) = secrets.get(&secret_name) {
            for (k, v) in &sd.data {
                planned.secrets.0.insert(k.clone(), base64_std(v));
            }
        } else {
            planned.secrets_error = format!(
                "couldn't get secret {}/{secret_name}: not found",
                pod.metadata.namespace
            );
        }
    }
    validate_flex(&planned, name)?;
    Ok(VolumeKind::Flex(Box::new(planned)))
}

struct Fnv(u64);
impl Fnv {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }
    fn write_len(&mut self, n: usize) {
        self.write(&u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes());
    }
    fn write_str(&mut self, s: &str) {
        self.write_len(s.len());
        self.write(s.as_bytes());
    }
}

/// Validates and fingerprints a FlexVolume plan before the stripe lock is taken.
pub(crate) fn prepare(_pod_uid: &str, name: &str, fv: &FlexVolume) -> Result<FlexPrepared> {
    validate_flex(fv, name)?;
    let mut fp = Fnv::new();
    fp.write(b"flex");
    for s in [
        fv.pv_name.as_str(),
        fv.driver.as_str(),
        fv.fs_type.as_str(),
        fv.pod_name.as_str(),
        fv.pod_namespace.as_str(),
        fv.pod_uid.as_str(),
        fv.service_account_name.as_str(),
        fv.fs_group_change_policy.as_str(),
        fv.secrets_error.as_str(),
    ] {
        fp.write_str(s);
    }
    fp.write(&[u8::from(fv.read_only)]);
    fp.write(&[u8::from(fv.fs_group.is_some())]);
    fp.write(&fv.fs_group.unwrap_or(0).to_le_bytes());
    fp.write_len(fv.options.len());
    for (k, v) in &fv.options {
        fp.write_str(k);
        fp.write_str(v);
    }
    fp.write_len(fv.secrets.0.len());
    for (k, v) in &fv.secrets.0 {
        fp.write_str(k);
        fp.write_str(v);
    }
    Ok(FlexPrepared { fingerprint: fp.0 })
}

/// Builds the `OptionsForDriver` map passed as JSON to `<exec> mount`
/// (upstream `pkg/volume/flexvolume/{driver-call,mounter}.go`).
#[must_use]
pub(crate) fn build_mount_options(fv: &FlexVolume, vol_name: &str) -> BTreeMap<String, String> {
    let mut opts = BTreeMap::new();
    opts.insert("kubernetes.io/fsType".to_owned(), fv.fs_type.clone());
    opts.insert(
        "kubernetes.io/readwrite".to_owned(),
        if fv.read_only { "ro" } else { "rw" }.to_owned(),
    );
    let pv_or_vol = if fv.pv_name.is_empty() {
        vol_name
    } else {
        fv.pv_name.as_str()
    };
    opts.insert(
        "kubernetes.io/pvOrVolumeName".to_owned(),
        pv_or_vol.to_owned(),
    );
    opts.insert("kubernetes.io/pod.name".to_owned(), fv.pod_name.clone());
    opts.insert(
        "kubernetes.io/pod.namespace".to_owned(),
        fv.pod_namespace.clone(),
    );
    opts.insert("kubernetes.io/pod.uid".to_owned(), fv.pod_uid.clone());
    opts.insert(
        "kubernetes.io/serviceAccount.name".to_owned(),
        fv.service_account_name.clone(),
    );
    if let Some(gid) = fv.fs_group {
        opts.insert(
            "kubernetes.io/mounterArgs.FsGroup".to_owned(),
            gid.to_string(),
        );
    }
    for (k, b64) in &fv.secrets.0 {
        opts.insert(format!("kubernetes.io/secret/{k}"), b64.clone());
    }
    // User-supplied options are applied last, matching upstream
    // `NewOptionsForDriver` (`driver-call.go:202-204`).
    for (k, v) in &fv.options {
        opts.insert(k.clone(), v.clone());
    }
    opts
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let code = c as u32;
                out.push_str("\\u00");
                let hi = usize::try_from((code >> 4) & 0xf).unwrap_or(0);
                let lo = usize::try_from(code & 0xf).unwrap_or(0);
                if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
                    out.push(char::from(h));
                    out.push(char::from(l));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Encodes a string map as compact RFC 8259 JSON (`{"k":"v",...}`).
#[must_use]
pub(crate) fn encode_json_string_map(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_string(&mut out, k);
        out.push(':');
        push_json_string(&mut out, v);
    }
    out.push('}');
    out
}

/// Minimal zero-dep RFC 8259 JSON parser for FlexVolume `DriverStatus` replies.
struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn expect(&mut self, want: u8) -> core::result::Result<(), String> {
        self.skip_ws();
        match self.next() {
            Some(b) if b == want => Ok(()),
            Some(b) => Err(format!(
                "expected '{}', found '{}'",
                char::from(want),
                char::from(b)
            )),
            None => Err(format!("unexpected EOF waiting for '{}'", char::from(want))),
        }
    }

    fn parse_hex4(&mut self) -> core::result::Result<u16, String> {
        let mut v = 0u16;
        for _ in 0..4 {
            let b = self
                .next()
                .ok_or_else(|| "truncated \\u escape".to_owned())?;
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a') + 10,
                b'A'..=b'F' => u16::from(b - b'A') + 10,
                _ => return Err("invalid hex digit in \\u escape".to_owned()),
            };
            v = (v << 4) | d;
        }
        Ok(v)
    }

    fn parse_string(&mut self) -> core::result::Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .next()
                        .ok_or_else(|| "truncated escape sequence".to_owned())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err("unpaired high surrogate".to_owned());
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate".to_owned());
                                }
                                let combined = 0x1_0000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| "invalid unicode escape".to_owned())?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(format!("invalid escape '\\{}'", char::from(esc))),
                    }
                }
                c if c < 0x20 => {
                    return Err("unescaped control character in JSON string".to_owned());
                }
                _ => {
                    // Rewind 1 byte and consume a full UTF-8 scalar.
                    self.pos = self.pos.saturating_sub(1);
                    let rest = self
                        .bytes
                        .get(self.pos..)
                        .ok_or_else(|| "invalid UTF-8 position".to_owned())?;
                    let s = core::str::from_utf8(rest)
                        .map_err(|e| format!("invalid UTF-8 in JSON string: {e}"))?;
                    let ch = s
                        .chars()
                        .next()
                        .ok_or_else(|| "truncated UTF-8 char".to_owned())?;
                    out.push(ch);
                    self.pos = self.pos.saturating_add(ch.len_utf8());
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn consume_lit(&mut self, lit: &[u8]) -> core::result::Result<(), String> {
        for &want in lit {
            if self.next() != Some(want) {
                return Err(format!(
                    "expected {}",
                    core::str::from_utf8(lit).unwrap_or("literal")
                ));
            }
        }
        Ok(())
    }

    fn parse_bool(&mut self) -> core::result::Result<bool, String> {
        self.skip_ws();
        match self.peek() {
            Some(b't') => {
                self.consume_lit(b"true")?;
                Ok(true)
            }
            Some(b'f') => {
                self.consume_lit(b"false")?;
                Ok(false)
            }
            _ => Err("expected boolean".to_owned()),
        }
    }

    fn skip_value(&mut self, depth: usize) -> core::result::Result<(), String> {
        if depth > 32 {
            return Err("JSON nesting too deep".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.next();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.next();
                    return Ok(());
                }
                loop {
                    let _ = self.parse_string()?;
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.next() {
                        Some(b',') => continue,
                        Some(b'}') => return Ok(()),
                        _ => return Err("expected ',' or '}' in object".to_owned()),
                    }
                }
            }
            Some(b'[') => {
                self.next();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.next();
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.next() {
                        Some(b',') => continue,
                        Some(b']') => return Ok(()),
                        _ => return Err("expected ',' or ']' in array".to_owned()),
                    }
                }
            }
            Some(b't') => self.consume_lit(b"true"),
            Some(b'f') => self.consume_lit(b"false"),
            Some(b'n') => self.consume_lit(b"null"),
            Some(b'-' | b'0'..=b'9') => {
                if self.peek() == Some(b'-') {
                    self.next();
                }
                let mut digits = false;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.next();
                    digits = true;
                }
                if !digits {
                    return Err("invalid JSON number".to_owned());
                }
                if self.peek() == Some(b'.') {
                    self.next();
                    let mut frac = false;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.next();
                        frac = true;
                    }
                    if !frac {
                        return Err("invalid JSON number fraction".to_owned());
                    }
                }
                if matches!(self.peek(), Some(b'e' | b'E')) {
                    self.next();
                    if matches!(self.peek(), Some(b'+' | b'-')) {
                        self.next();
                    }
                    let mut exp = false;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.next();
                        exp = true;
                    }
                    if !exp {
                        return Err("invalid JSON number exponent".to_owned());
                    }
                }
                Ok(())
            }
            _ => Err("unexpected token in JSON value".to_owned()),
        }
    }

    fn parse_capabilities(
        &mut self,
        caps: &mut DriverCapabilities,
    ) -> core::result::Result<(), String> {
        self.skip_ws();
        if self.peek() == Some(b'n') {
            return self.consume_lit(b"null");
        }
        self.expect(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.next();
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            self.expect(b':')?;
            if key.eq_ignore_ascii_case("attach") {
                caps.attach = self.parse_bool()?;
            } else if key.eq_ignore_ascii_case("selinuxRelabel") {
                caps.selinux_relabel = self.parse_bool()?;
            } else if key.eq_ignore_ascii_case("supportsMetrics") {
                caps.supports_metrics = self.parse_bool()?;
            } else if key.eq_ignore_ascii_case("fsGroup") {
                caps.fs_group = self.parse_bool()?;
            } else if key.eq_ignore_ascii_case("requiresFSResize") {
                caps.requires_fs_resize = self.parse_bool()?;
            } else {
                self.skip_value(1)?;
            }
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(()),
                _ => return Err("expected ',' or '}' in capabilities".to_owned()),
            }
        }
    }

    fn parse_status(&mut self) -> core::result::Result<DriverStatus, String> {
        let mut status = String::new();
        let mut message = String::new();
        let mut capabilities = DriverCapabilities::default();
        self.expect(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.next();
        } else {
            loop {
                let key = self.parse_string()?;
                self.expect(b':')?;
                self.skip_ws();
                if key.eq_ignore_ascii_case("status") {
                    if self.peek() == Some(b'n') {
                        self.consume_lit(b"null")?;
                    } else {
                        status = self.parse_string()?;
                    }
                } else if key.eq_ignore_ascii_case("message") {
                    if self.peek() == Some(b'n') {
                        self.consume_lit(b"null")?;
                    } else {
                        message = self.parse_string()?;
                    }
                } else if key.eq_ignore_ascii_case("capabilities") {
                    self.parse_capabilities(&mut capabilities)?;
                } else {
                    self.skip_value(1)?;
                }
                self.skip_ws();
                match self.next() {
                    Some(b',') => continue,
                    Some(b'}') => break,
                    _ => return Err("expected ',' or '}' in DriverStatus".to_owned()),
                }
            }
        }
        self.skip_ws();
        if self.peek().is_some() {
            return Err("trailing characters after JSON object".to_owned());
        }
        Ok(DriverStatus {
            status,
            message,
            capabilities,
        })
    }
}

/// Parses and validates a FlexVolume driver callout JSON response (upstream
/// `handleCmdResponse`).
pub(crate) fn handle_cmd_response(
    cmd: &str,
    output: &[u8],
) -> core::result::Result<DriverStatus, DriverCallError> {
    let mut parser = JsonParser::new(output);
    let ds = parser.parse_status().map_err(|e| {
        let raw = String::from_utf8_lossy(output);
        DriverCallError::Failed(format!(
            "failed to unmarshal output for command {cmd}: {e} (output: {:?})",
            raw.trim()
        ))
    })?;
    if ds.status == STATUS_NOT_SUPPORTED {
        return Err(DriverCallError::NotSupported);
    }
    if ds.status != STATUS_SUCCESS {
        return Err(DriverCallError::Failed(format!(
            "{cmd} command failed, status: {}, reason: {}",
            ds.status, ds.message
        )));
    }
    Ok(ds)
}

/// Driver execution and kernel mount side of FlexVolume setup/teardown,
/// statically dispatched for unit tests.
pub(crate) trait FlexRunner {
    fn is_mount_root(&self, parent: &File, dir: &OwnedFd) -> bool;
    fn run_driver(
        &self,
        exec_path: &Path,
        args: &[&str],
    ) -> core::result::Result<DriverStatus, DriverCallError>;
    fn make_private(&self, dir: &OwnedFd) -> Result<()>;
    fn detach(&self, dir: &OwnedFd) -> Result<()>;
    fn apply_fs_group(&self, dir: &OwnedFd, opts: &FsGroupOptions) -> Result<()>;
}

pub(crate) struct KernelFlexRunner;

impl FlexRunner for KernelFlexRunner {
    fn is_mount_root(&self, parent: &File, dir: &OwnedFd) -> bool {
        rk_mount::is_mount_root(parent, dir).unwrap_or(false)
    }

    fn run_driver(
        &self,
        exec_path: &Path,
        args: &[&str],
    ) -> core::result::Result<DriverStatus, DriverCallError> {
        let cmd_name = args.first().copied().unwrap_or("unknown");
        let mut cmd = Command::new(exec_path);
        cmd.args(args);
        let output = match command_output_with_timeout(&mut cmd, FLEX_CALL_TIMEOUT) {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(DriverCallError::NotFound(format!(
                    "FlexVolume driver executable {} not found",
                    exec_path.display()
                )));
            }
            Err(e) => {
                return Err(DriverCallError::Failed(format!(
                    "exec {} {cmd_name}: {e}",
                    exec_path.display()
                )));
            }
        };
        let parsed = handle_cmd_response(cmd_name, &output.stdout).or_else(|stdout_err| {
            if output.stderr.is_empty() {
                Err(stdout_err)
            } else {
                handle_cmd_response(cmd_name, &output.stderr).or(Err(stdout_err))
            }
        });
        if !output.status.success() {
            return match parsed {
                Ok(_) => Err(DriverCallError::Failed(format!(
                    "driver bug: {} exited with {} despite Success status",
                    exec_path.display(),
                    output.status
                ))),
                Err(e) => Err(e),
            };
        }
        parsed
    }

    fn make_private(&self, dir: &OwnedFd) -> Result<()> {
        mount_change(proc_fd_path(dir.as_fd()), MountPropagationFlags::PRIVATE)
            .map_err(|e| flex_err(format!("make FlexVolume mount private: {e}")))
    }

    fn detach(&self, dir: &OwnedFd) -> Result<()> {
        crate::image_volume::detach_fd(dir.as_fd())
            .map_err(|e| flex_err(format!("detach FlexVolume mount: {e}")))
    }

    fn apply_fs_group(&self, dir: &OwnedFd, opts: &FsGroupOptions) -> Result<()> {
        rk_mount::apply_fs_group(dir, opts)
            .map(|_| ())
            .map_err(|e| flex_err(format!("apply fsGroup {}: {e}", opts.gid)))
    }
}

fn ensure_and_pin_dir(parent: &File, name: &str) -> Result<OwnedFd> {
    match openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(Errno::NOENT) => {
            let _created = ensure_staging_dir(parent, name)?;
            pin_staging(parent, name)
        }
        Err(e) => Err(flex_err(format!(
            "open FlexVolume mountpoint {name:?}: {e}"
        ))),
    }
}

fn rollback_failure(rollback: Result<()>, cause: Error) -> Error {
    match rollback {
        Ok(()) => cause,
        Err(rb) => flex_err(format!("{cause}; rollback failed: {rb}")),
    }
}

fn cleanup_empty_dir(parent: &File, name: &str) {
    if unlinkat(parent, name, AtFlags::REMOVEDIR).is_err() {
        // Best-effort cleanup of an unused staging directory after a failed mount.
    }
}

fn call_unmount_best_effort<R: FlexRunner>(
    runner: &R,
    exec_path: &Path,
    target: &Path,
    fail_on_driver_error: bool,
) -> Result<()> {
    let target_str = target.to_string_lossy();
    match runner.run_driver(exec_path, &["unmount", target_str.as_ref()]) {
        Ok(_) | Err(DriverCallError::NotSupported | DriverCallError::NotFound(_)) => Ok(()),
        Err(e) if fail_on_driver_error => {
            Err(e.into_volume_error(&format!("FlexVolume unmount {}", target.display())))
        }
        Err(_) => Ok(()),
    }
}

fn can_adopt(old: Option<&Marker>, fingerprint: u64, already_mounted: bool) -> bool {
    old.is_some_and(|m| {
        m.ready && m.fingerprint == fingerprint && (!m.mounted_root || already_mounted)
    })
}

fn check_secrets(fv: &FlexVolume, name: &str) -> Result<()> {
    if !fv.secrets_error.is_empty() {
        return Err(flex_err(format!(
            "FlexVolume {name:?} ({}): {}",
            fv.driver, fv.secrets_error
        )));
    }
    Ok(())
}

fn make_marker(
    ready: bool,
    mounted_root: bool,
    fv: &FlexVolume,
    exec_path: &Path,
    fp: u64,
) -> Marker {
    Marker {
        ready,
        mounted_root,
        driver: fv.driver.clone(),
        exec_path: exec_path.to_string_lossy().into_owned(),
        fingerprint: fp,
    }
}

fn clear_stale_mount<R: FlexRunner>(
    ctx: SetupCtx<'_>,
    marker_dir: &File,
    old_marker: Option<&Marker>,
    already_mounted: bool,
    target: &Path,
    runner: &R,
) -> Result<()> {
    if old_marker.is_none() && !already_mounted {
        return Ok(());
    }
    if let Some(old) = old_marker {
        if !old.exec_path.is_empty() {
            call_unmount_best_effort(runner, Path::new(&old.exec_path), target, already_mounted)?;
        }
    }
    if let Ok(cur) = pin_staging(ctx.parent, ctx.name) {
        if runner.is_mount_root(ctx.parent, &cur) {
            runner.detach(&cur)?;
        }
    }
    remove_marker_file(marker_dir, ctx.name)
}

fn init_non_attachable<R: FlexRunner>(
    exec_path: &Path,
    driver: &str,
    runner: &R,
) -> Result<DriverCapabilities> {
    let init_status = runner
        .run_driver(exec_path, &["init"])
        .map_err(|e| e.into_volume_error(&format!("FlexVolume driver {driver:?} init")))?;
    if init_status.capabilities.attach {
        return Err(flex_err(format!(
            "FlexVolume driver {driver:?}: attachable FlexVolume drivers (capabilities.attach=true) \
             are not supported"
        )));
    }
    Ok(init_status.capabilities)
}

fn invoke_mount<R: FlexRunner>(
    ctx: SetupCtx<'_>,
    marker_dir: &File,
    fv: &FlexVolume,
    exec_path: &Path,
    target: &Path,
    runner: &R,
) -> Result<()> {
    let _created = ensure_staging_dir(ctx.parent, ctx.name)?;
    let options_json = encode_json_string_map(&build_mount_options(fv, ctx.name));
    let target_str = target.to_string_lossy();
    if let Err(e) = runner.run_driver(exec_path, &["mount", target_str.as_ref(), &options_json]) {
        let mut rb = Ok(());
        if let Ok(cur) = pin_staging(ctx.parent, ctx.name) {
            if runner.is_mount_root(ctx.parent, &cur) {
                rb = runner.detach(&cur);
            }
        }
        cleanup_empty_dir(ctx.parent, ctx.name);
        let rm = remove_marker_file(marker_dir, ctx.name);
        return Err(rollback_failure(
            rb.and(rm),
            e.into_volume_error(&format!("FlexVolume driver {:?} mount", fv.driver)),
        ));
    }
    Ok(())
}

fn maybe_apply_fs_group<R: FlexRunner>(
    ctx: SetupCtx<'_>,
    fv: &FlexVolume,
    caps: DriverCapabilities,
    runner: &R,
) {
    if fv.read_only || !caps.fs_group {
        return;
    }
    if let Some(gid) = fv.fs_group {
        if let Ok(dir_fd) = open_dir_at(ctx.parent, ctx.name) {
            let mut opts =
                FsGroupOptions::new(gid).with_policy(fs_group_policy(&fv.fs_group_change_policy));
            opts.read_only = fv.read_only;
            if runner.apply_fs_group(&dir_fd, &opts).is_err() {
                // Best-effort ownership change matching upstream mounter.go:99.
            }
        }
    }
}

fn finalize_mount<R: FlexRunner>(
    ctx: SetupCtx<'_>,
    marker_dir: &File,
    fv: &FlexVolume,
    caps: DriverCapabilities,
    exec_path: &Path,
    target: &Path,
    runner: &R,
) -> Result<(OwnedFd, bool)> {
    let mounted = match pin_staging(ctx.parent, ctx.name) {
        Ok(fd) => fd,
        Err(e) => {
            let unm = call_unmount_best_effort(runner, exec_path, target, false);
            return Err(rollback_failure(
                unm.and(remove_marker_file(marker_dir, ctx.name)),
                e,
            ));
        }
    };
    let is_mount = runner.is_mount_root(ctx.parent, &mounted);
    if is_mount {
        if let Err(e) = runner.make_private(&mounted) {
            let unm = call_unmount_best_effort(runner, exec_path, target, false);
            let det = if runner.is_mount_root(ctx.parent, &mounted) {
                runner.detach(&mounted)
            } else {
                Ok(())
            };
            return Err(rollback_failure(
                unm.and(det).and(remove_marker_file(marker_dir, ctx.name)),
                e,
            ));
        }
    }
    maybe_apply_fs_group(ctx, fv, caps, runner);
    Ok((mounted, is_mount))
}

fn setup_locked_with<R: FlexRunner>(
    ctx: SetupCtx<'_>,
    fv: &FlexVolume,
    prep: FlexPrepared,
    runner: &R,
) -> Result<Option<OwnedFd>> {
    validate_flex(fv, ctx.name)?;
    let marker_dir = ctx
        .marker_dir
        .ok_or_else(|| flex_err("FlexVolume marker directory missing"))?;
    let old_marker = read_marker(marker_dir, ctx.name)?;
    let staging = ensure_and_pin_dir(ctx.parent, ctx.name)?;
    let already_mounted = runner.is_mount_root(ctx.parent, &staging);
    if can_adopt(old_marker.as_ref(), prep.fingerprint, already_mounted) {
        return Ok(Some(staging));
    }
    check_secrets(fv, ctx.name)?;
    let target = ctx.volumes_dir.join(ctx.name);
    clear_stale_mount(
        ctx,
        marker_dir,
        old_marker.as_ref(),
        already_mounted,
        &target,
        runner,
    )?;
    drop(staging);

    let exec_path = driver_exec_path(ctx.volume_plugin_dir, &fv.driver)?;
    let caps = init_non_attachable(&exec_path, &fv.driver, runner)?;
    write_marker(
        marker_dir,
        ctx.name,
        &make_marker(false, false, fv, &exec_path, prep.fingerprint),
    )?;
    invoke_mount(ctx, marker_dir, fv, &exec_path, &target, runner)?;
    let (mounted, is_mount) =
        finalize_mount(ctx, marker_dir, fv, caps, &exec_path, &target, runner)?;
    write_marker(
        marker_dir,
        ctx.name,
        &make_marker(true, is_mount, fv, &exec_path, prep.fingerprint),
    )?;
    Ok(Some(mounted))
}

/// Sets up one non-attachable FlexVolume under the pod stripe lock.
pub(crate) fn setup_locked(
    ctx: SetupCtx<'_>,
    fv: &FlexVolume,
    prep: FlexPrepared,
) -> Result<Option<OwnedFd>> {
    setup_locked_with(ctx, fv, prep, &KernelFlexRunner)
}

fn teardown_pod_with<R: FlexRunner>(
    parent: Option<&File>,
    marker_dir: Option<&File>,
    volumes_dir: &Path,
    runner: &R,
) -> Result<()> {
    let Some(marker_dir) = marker_dir else {
        return Ok(());
    };
    for name in read_marker_names(marker_dir)? {
        let Some(marker) = read_marker(marker_dir, &name)? else {
            continue;
        };
        let target_exists = parent.is_some_and(|p| {
            !matches!(
                statat(p, name.as_str(), AtFlags::SYMLINK_NOFOLLOW),
                Err(Errno::NOENT)
            )
        });
        if target_exists && !marker.exec_path.is_empty() {
            let target = volumes_dir.join(&name);
            call_unmount_best_effort(runner, Path::new(&marker.exec_path), &target, true)?;
        }
        remove_marker_file(marker_dir, &name)?;
    }
    Ok(())
}

/// Invokes `<exec> unmount <dir>` for every recorded FlexVolume of a pod during
/// pod deletion, before the generic mount-detach / directory-removal pass.
pub(crate) fn teardown_pod(
    parent: Option<&File>,
    marker_dir: Option<&File>,
    volumes_dir: &Path,
) -> Result<()> {
    teardown_pod_with(parent, marker_dir, volumes_dir, &KernelFlexRunner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    fn sample_flex() -> FlexVolume {
        FlexVolume {
            pv_name: String::new(),
            driver: "k8s/dummy-test".to_owned(),
            fs_type: "ext4".to_owned(),
            read_only: false,
            options: BTreeMap::from([("optA".to_owned(), "valA".to_owned())]),
            secret_ref: None,
            secrets: CsiSecrets(BTreeMap::from([("pass".to_owned(), base64_std(b"s3cr3t"))])),
            secrets_error: String::new(),
            pod_name: "client".to_owned(),
            pod_namespace: "default".to_owned(),
            pod_uid: "uid-1".to_owned(),
            service_account_name: "default".to_owned(),
            fs_group: Some(2000),
            fs_group_change_policy: "Always".to_owned(),
        }
    }

    #[derive(Default)]
    struct FakeRunner {
        mounted: RefCell<bool>,
        calls: RefCell<Vec<(PathBuf, Vec<String>)>>,
        attach: bool,
        fs_group_cap: bool,
        mount_creates_kernel_mount: bool,
        fail_mount: bool,
        unmount_not_supported: bool,
        fs_group_applied: RefCell<Vec<u32>>,
        detached: RefCell<usize>,
        made_private: RefCell<usize>,
    }

    impl FakeRunner {
        fn non_attachable() -> Self {
            Self {
                attach: false,
                fs_group_cap: true,
                mount_creates_kernel_mount: true,
                ..Self::default()
            }
        }
    }

    impl FlexRunner for FakeRunner {
        fn is_mount_root(&self, _parent: &File, _dir: &OwnedFd) -> bool {
            *self.mounted.borrow()
        }

        fn run_driver(
            &self,
            exec_path: &Path,
            args: &[&str],
        ) -> core::result::Result<DriverStatus, DriverCallError> {
            self.calls.borrow_mut().push((
                exec_path.to_path_buf(),
                args.iter().map(|s| (*s).to_owned()).collect(),
            ));
            match args.first().copied() {
                Some("init") => Ok(DriverStatus {
                    status: STATUS_SUCCESS.to_owned(),
                    message: String::new(),
                    capabilities: DriverCapabilities {
                        attach: self.attach,
                        fs_group: self.fs_group_cap,
                        ..DriverCapabilities::default()
                    },
                }),
                Some("mount") => {
                    if self.fail_mount {
                        return Err(DriverCallError::Failed("mount failed".to_owned()));
                    }
                    if self.mount_creates_kernel_mount {
                        *self.mounted.borrow_mut() = true;
                    }
                    if let Some(dir) = args.get(1) {
                        fs::write(Path::new(dir).join("index.html"), "Hello from flexvolume!")
                            .unwrap();
                    }
                    Ok(DriverStatus {
                        status: STATUS_SUCCESS.to_owned(),
                        message: String::new(),
                        capabilities: DriverCapabilities::default(),
                    })
                }
                Some("unmount") => {
                    if self.unmount_not_supported {
                        return Err(DriverCallError::NotSupported);
                    }
                    *self.mounted.borrow_mut() = false;
                    if let Some(dir) = args.get(1) {
                        if fs::remove_file(Path::new(dir).join("index.html")).is_err() {
                            // Already removed or never written.
                        }
                    }
                    Ok(DriverStatus {
                        status: STATUS_SUCCESS.to_owned(),
                        message: String::new(),
                        capabilities: DriverCapabilities::default(),
                    })
                }
                _ => Err(DriverCallError::NotSupported),
            }
        }

        fn make_private(&self, _dir: &OwnedFd) -> Result<()> {
            *self.made_private.borrow_mut() += 1;
            Ok(())
        }

        fn detach(&self, _dir: &OwnedFd) -> Result<()> {
            *self.mounted.borrow_mut() = false;
            *self.detached.borrow_mut() += 1;
            Ok(())
        }

        fn apply_fs_group(&self, _dir: &OwnedFd, opts: &FsGroupOptions) -> Result<()> {
            self.fs_group_applied.borrow_mut().push(opts.gid);
            Ok(())
        }
    }

    #[test]
    fn split_driver_escapes_vendor_and_rejects_traversal() {
        assert_eq!(
            split_driver("k8s/dummy-flexvolume-1234").unwrap(),
            (
                "k8s~dummy-flexvolume-1234".to_owned(),
                "dummy-flexvolume-1234".to_owned()
            )
        );
        assert_eq!(
            split_driver("dummy").unwrap(),
            ("dummy".to_owned(), "dummy".to_owned())
        );
        for bad in [
            "",
            "/k8s/dummy",
            "k8s/dummy/",
            "k8s//dummy",
            "../evil",
            "k8s/../evil",
            ".hidden/driver",
            "k8s~dummy",
            "k8s/dum\0my",
        ] {
            assert!(split_driver(bad).is_err(), "driver {bad:?} must fail");
        }
    }

    #[test]
    fn handle_cmd_response_defaults_omitted_capabilities() {
        let dummy_init = br#"{"status":"Success","capabilities":{"attach":false}}"#;
        let ds = handle_cmd_response("init", dummy_init).unwrap();
        assert_eq!(ds.status, "Success");
        assert!(!ds.capabilities.attach);
        assert!(ds.capabilities.fs_group);
        assert!(ds.capabilities.selinux_relabel);
        assert!(!ds.capabilities.supports_metrics);
        assert!(ds.capabilities.requires_fs_resize);

        let no_caps = br#"{"status":"Success"}"#;
        let ds = handle_cmd_response("init", no_caps).unwrap();
        assert!(ds.capabilities.attach);

        assert_eq!(
            handle_cmd_response("mount", br#"{"status":"Not supported"}"#),
            Err(DriverCallError::NotSupported)
        );
        assert!(matches!(
            handle_cmd_response("mount", br#"{"status":"Failure","message":"boom"}"#),
            Err(DriverCallError::Failed(msg)) if msg.contains("boom")
        ));
    }

    #[test]
    fn mount_options_and_json_encoding_match_upstream() {
        let fv = sample_flex();
        let opts = build_mount_options(&fv, "flex-vol");
        assert_eq!(
            opts.get("kubernetes.io/fsType").map(String::as_str),
            Some("ext4")
        );
        assert_eq!(
            opts.get("kubernetes.io/readwrite").map(String::as_str),
            Some("rw")
        );
        assert_eq!(
            opts.get("kubernetes.io/pvOrVolumeName").map(String::as_str),
            Some("flex-vol")
        );
        assert_eq!(
            opts.get("kubernetes.io/pod.name").map(String::as_str),
            Some("client")
        );
        assert_eq!(
            opts.get("kubernetes.io/pod.namespace").map(String::as_str),
            Some("default")
        );
        assert_eq!(
            opts.get("kubernetes.io/pod.uid").map(String::as_str),
            Some("uid-1")
        );
        assert_eq!(
            opts.get("kubernetes.io/serviceAccount.name")
                .map(String::as_str),
            Some("default")
        );
        assert_eq!(
            opts.get("kubernetes.io/mounterArgs.FsGroup")
                .map(String::as_str),
            Some("2000")
        );
        assert_eq!(
            opts.get("kubernetes.io/secret/pass").map(String::as_str),
            Some("czNjcjN0")
        );
        assert_eq!(opts.get("optA").map(String::as_str), Some("valA"));

        let encoded =
            encode_json_string_map(&BTreeMap::from([("k".to_owned(), "a\"b\\c\nd".to_owned())]));
        assert_eq!(encoded, r#"{"k":"a\"b\\c\nd"}"#);
    }

    #[test]
    fn setup_adopt_and_teardown_lifecycle() {
        let td = tempfile::tempdir().unwrap();
        let volumes_dir = td.path().join("volumes");
        let markers_dir = td.path().join("flex-volumes");
        let plugin_dir = td.path().join("exec");
        fs::create_dir_all(&volumes_dir).unwrap();
        fs::create_dir_all(&markers_dir).unwrap();
        let parent = File::open(&volumes_dir).unwrap();
        let marker_f = File::open(&markers_dir).unwrap();

        let fv = sample_flex();
        let prep = prepare("uid-1", "flex-vol", &fv).unwrap();
        let runner = FakeRunner::non_attachable();

        // First setup runs init + mount + make_private + fsGroup.
        let fd = setup_locked_with(
            SetupCtx {
                parent: &parent,
                volumes_dir: &volumes_dir,
                marker_dir: Some(&marker_f),
                volume_plugin_dir: &plugin_dir,
                name: "flex-vol",
            },
            &fv,
            prep,
            &runner,
        )
        .unwrap();
        assert!(fd.is_some());
        assert_eq!(runner.calls.borrow().len(), 2);
        assert_eq!(*runner.made_private.borrow(), 1);
        assert_eq!(*runner.fs_group_applied.borrow(), vec![2000]);

        // Second setup with identical plan adopts without invoking driver.
        let fd2 = setup_locked_with(
            SetupCtx {
                parent: &parent,
                volumes_dir: &volumes_dir,
                marker_dir: Some(&marker_f),
                volume_plugin_dir: &plugin_dir,
                name: "flex-vol",
            },
            &fv,
            prep,
            &runner,
        )
        .unwrap();
        assert!(fd2.is_some());
        assert_eq!(runner.calls.borrow().len(), 2, "resync must adopt");

        // Teardown invokes driver unmount and removes the marker.
        teardown_pod_with(Some(&parent), Some(&marker_f), &volumes_dir, &runner).unwrap();
        assert_eq!(runner.calls.borrow().len(), 3);
        assert_eq!(
            runner
                .calls
                .borrow()
                .get(2)
                .and_then(|c| c.1.first())
                .map(String::as_str),
            Some("unmount")
        );
        assert!(read_marker(&marker_f, "flex-vol").unwrap().is_none());
    }

    #[test]
    fn attachable_driver_is_rejected_fail_closed() {
        let td = tempfile::tempdir().unwrap();
        let volumes_dir = td.path().join("volumes");
        let markers_dir = td.path().join("flex-volumes");
        let plugin_dir = td.path().join("exec");
        fs::create_dir_all(&volumes_dir).unwrap();
        fs::create_dir_all(&markers_dir).unwrap();
        let parent = File::open(&volumes_dir).unwrap();
        let marker_f = File::open(&markers_dir).unwrap();

        let fv = sample_flex();
        let prep = prepare("uid-1", "flex-vol", &fv).unwrap();
        let mut runner = FakeRunner::non_attachable();
        runner.attach = true;

        let err = setup_locked_with(
            SetupCtx {
                parent: &parent,
                volumes_dir: &volumes_dir,
                marker_dir: Some(&marker_f),
                volume_plugin_dir: &plugin_dir,
                name: "flex-vol",
            },
            &fv,
            prep,
            &runner,
        )
        .unwrap_err();
        assert!(err.to_string().contains("attachable"), "{err}");
        assert!(read_marker(&marker_f, "flex-vol").unwrap().is_none());
    }

    #[test]
    fn kernel_runner_executes_real_non_attachable_script_end_to_end() {
        let td = tempfile::tempdir().unwrap();
        let plugin_dir = td.path().join("exec");
        let driver_dir = plugin_dir.join("k8s~dummy-real");
        fs::create_dir_all(&driver_dir).unwrap();
        let script = driver_dir.join("dummy-real");
        let log_file = td.path().join("calls.log");
        // Mirrors upstream `test/e2e/testing-manifests/flexvolume/dummy`
        // without requiring root `mount -t tmpfs` in unprivileged unit tests.
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 op=$1\n\
                 echo \"$@\" >> \"{}\"\n\
                 if [ \"$op\" = \"init\" ]; then\n\
                   printf '{{\"status\":\"Success\",\"capabilities\":{{\"attach\":false}}}}'\n\
                   exit 0\n\
                 fi\n\
                 shift\n\
                 case \"$op\" in\n\
                   mount)\n\
                     mkdir -p \"$1\"\n\
                     printf 'Hello from flexvolume!' > \"$1/index.html\"\n\
                     printf '{{\"status\":\"Success\"}}'\n\
                     exit 0\n\
                     ;;\n\
                   unmount)\n\
                     rm -f \"$1/index.html\"\n\
                     printf '{{\"status\":\"Success\"}}'\n\
                     exit 0\n\
                     ;;\n\
                   *)\n\
                     printf '{{\"status\":\"Not supported\"}}'\n\
                     exit 0\n\
                     ;;\n\
                 esac\n",
                log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let volumes_dir = td.path().join("volumes");
        let markers_dir = td.path().join("flex-volumes");
        fs::create_dir_all(&volumes_dir).unwrap();
        fs::create_dir_all(&markers_dir).unwrap();
        let parent = File::open(&volumes_dir).unwrap();
        let marker_f = File::open(&markers_dir).unwrap();

        let mut fv = sample_flex();
        fv.driver = "k8s/dummy-real".to_owned();
        fv.fs_group = None;
        let prep = prepare("uid-1", "flex-vol", &fv).unwrap();

        setup_locked(
            SetupCtx {
                parent: &parent,
                volumes_dir: &volumes_dir,
                marker_dir: Some(&marker_f),
                volume_plugin_dir: &plugin_dir,
                name: "flex-vol",
            },
            &fv,
            prep,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(volumes_dir.join("flex-vol/index.html")).unwrap(),
            "Hello from flexvolume!"
        );

        // Resync adopts without invoking the script again.
        setup_locked(
            SetupCtx {
                parent: &parent,
                volumes_dir: &volumes_dir,
                marker_dir: Some(&marker_f),
                volume_plugin_dir: &plugin_dir,
                name: "flex-vol",
            },
            &fv,
            prep,
        )
        .unwrap();

        teardown_pod(Some(&parent), Some(&marker_f), &volumes_dir).unwrap();
        assert!(!volumes_dir.join("flex-vol/index.html").exists());
        let log = fs::read_to_string(&log_file).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 3, "init, mount, unmount only: {log}");
        assert_eq!(lines.first().copied(), Some("init"));
        assert!(lines.get(1).is_some_and(|l| l.starts_with("mount ")));
        assert!(lines.get(2).is_some_and(|l| l.starts_with("unmount ")));
    }

    fn write_dummy_driver(
        plugin_dir: &Path,
        driver_dir_name: &str,
        exec_name: &str,
        log_file: &Path,
    ) {
        let driver_dir = plugin_dir.join(driver_dir_name);
        fs::create_dir_all(&driver_dir).unwrap();
        let script = driver_dir.join(exec_name);
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 op=$1\n\
                 echo \"$@\" >> \"{}\"\n\
                 if [ \"$op\" = \"init\" ]; then\n\
                   printf '{{\"status\":\"Success\",\"capabilities\":{{\"attach\":false}}}}'\n\
                   exit 0\n\
                 fi\n\
                 shift\n\
                 case \"$op\" in\n\
                   mount)\n\
                     mkdir -p \"$1\"\n\
                     printf '%s' \"$2\" > \"$1/opts.json\"\n\
                     printf 'Hello from flexvolume!' > \"$1/index.html\"\n\
                     printf '{{\"status\":\"Success\"}}'\n\
                     exit 0\n\
                     ;;\n\
                   unmount)\n\
                     rm -f \"$1/index.html\" \"$1/opts.json\"\n\
                     printf '{{\"status\":\"Success\"}}'\n\
                     exit 0\n\
                     ;;\n\
                   *)\n\
                     printf '{{\"status\":\"Not supported\"}}'\n\
                     exit 0\n\
                     ;;\n\
                 esac\n",
                log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn inline_and_pvc_flex_pod() -> v1::Pod {
        v1::Pod {
            metadata: rk_api_meta::ObjectMeta {
                name: "flex-client".to_owned(),
                namespace: "flex-ns".to_owned(),
                uid: "pod-uid-flex-1".to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: v1::PodSpec {
                service_account_name: "default".to_owned(),
                containers: Some(vec![v1::Container {
                    name: "c".to_owned(),
                    volume_mounts: vec![
                        v1::VolumeMount {
                            name: "inline-vol".to_owned(),
                            mount_path: "/mnt/inline".to_owned(),
                            ..v1::VolumeMount::default()
                        },
                        v1::VolumeMount {
                            name: "pvc-vol".to_owned(),
                            mount_path: "/mnt/pvc".to_owned(),
                            ..v1::VolumeMount::default()
                        },
                    ],
                    ..v1::Container::default()
                }]),
                volumes: vec![
                    v1::Volume {
                        name: "inline-vol".to_owned(),
                        volume_source: v1::VolumeSource {
                            flex_volume: Some(Box::new(v1::FlexVolumeSource {
                                driver: "k8s/dummy-e2e".to_owned(),
                                read_only: true,
                                secret_ref: Some(Box::new(v1::LocalObjectReference {
                                    name: "flex-sec".to_owned(),
                                })),
                                options: Some(BTreeMap::from([(
                                    "custom".to_owned(),
                                    "yes".to_owned(),
                                )])),
                                ..v1::FlexVolumeSource::default()
                            })),
                            ..v1::VolumeSource::default()
                        },
                    },
                    v1::Volume {
                        name: "pvc-vol".to_owned(),
                        volume_source: v1::VolumeSource {
                            persistent_volume_claim: Some(Box::new(
                                v1::PersistentVolumeClaimVolumeSource {
                                    claim_name: "flex-pvc".to_owned(),
                                    read_only: false,
                                },
                            )),
                            ..v1::VolumeSource::default()
                        },
                    },
                ],
                ..v1::PodSpec::default()
            },
            ..v1::Pod::default()
        }
    }

    #[test]
    fn host_volume_manager_plans_mounts_and_tears_down_inline_and_pvc_flexvolumes() {
        use crate::volumes::{HostVolumeManager, VolumeManager as _, VolumeSources, plan_volumes};

        let td = tempfile::tempdir().unwrap();
        let kubelet_root = td.path().join("kubelet");
        let plugin_dir = td.path().join("volume-plugins");
        let calls_log = td.path().join("driver.log");
        write_dummy_driver(&plugin_dir, "k8s~dummy-e2e", "dummy-e2e", &calls_log);

        let pod = inline_and_pvc_flex_pod();

        let pv = v1::PersistentVolume {
            spec: v1::PersistentVolumeSpec {
                persistent_volume_source: v1::PersistentVolumeSource {
                    flex_volume: Some(Box::new(v1::FlexPersistentVolumeSource {
                        driver: "k8s/dummy-e2e".to_owned(),
                        fs_type: "ext4".to_owned(),
                        ..v1::FlexPersistentVolumeSource::default()
                    })),
                    ..v1::PersistentVolumeSource::default()
                },
                ..v1::PersistentVolumeSpec::default()
            },
            ..v1::PersistentVolume::default()
        };
        let claim_src = crate::volumes::claim_source("pv-flex-1", &pv);
        assert!(matches!(claim_src, ClaimSource::Flex(_)));

        let mut sources = VolumeSources::default();
        sources.secrets.insert(
            "flex-sec".to_owned(),
            Some(SecretData {
                data: BTreeMap::from([("token".to_owned(), b"abc123".to_vec())]),
            }),
        );
        sources.claims.insert("flex-pvc".to_owned(), claim_src);

        let plans = plan_volumes(&pod, &sources, &crate::downward::PodRuntimeFacts::default())
            .expect("plan flex volumes");
        assert_eq!(plans.len(), 2);

        let mgr = HostVolumeManager::new(&kubelet_root, false).with_volume_plugin_dir(&plugin_dir);
        let mounted = mgr.setup("pod-uid-flex-1", &plans).expect("setup flex");
        assert!(mounted.managed.contains("inline-vol"));
        assert!(mounted.kubelet_managed.contains("inline-vol"));
        assert!(mounted.read_only.contains("inline-vol"));
        assert!(!mounted.read_only.contains("pvc-vol"));
        assert!(mounted.handles.contains_key("inline-vol"));
        assert!(mounted.handles.contains_key("pvc-vol"));

        let inline_path = mounted.paths.get("inline-vol").expect("inline path");
        assert_eq!(
            fs::read_to_string(inline_path.join("index.html")).unwrap(),
            "Hello from flexvolume!"
        );
        let inline_opts = fs::read_to_string(inline_path.join("opts.json")).unwrap();
        assert!(
            inline_opts.contains(r#""kubernetes.io/readwrite":"ro""#),
            "{inline_opts}"
        );
        assert!(
            inline_opts.contains(r#""kubernetes.io/secret/token":"YWJjMTIz""#),
            "{inline_opts}"
        );
        assert!(inline_opts.contains(r#""custom":"yes""#), "{inline_opts}");

        let pvc_path = mounted.paths.get("pvc-vol").expect("pvc path");
        let pvc_opts = fs::read_to_string(pvc_path.join("opts.json")).unwrap();
        assert!(
            pvc_opts.contains(r#""kubernetes.io/pvOrVolumeName":"pv-flex-1""#),
            "{pvc_opts}"
        );
        assert!(
            pvc_opts.contains(r#""kubernetes.io/fsType":"ext4""#),
            "{pvc_opts}"
        );

        mgr.teardown("pod-uid-flex-1").expect("teardown flex");
        assert!(!kubelet_root.join("pods/pod-uid-flex-1").exists());
        let log = fs::read_to_string(&calls_log).unwrap();
        assert_eq!(
            log.lines().filter(|l| l.starts_with("unmount ")).count(),
            2,
            "both FlexVolumes must invoke driver unmount on teardown: {log}"
        );
    }
}
