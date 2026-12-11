//! Lexicographical CNI configuration discovery (`/etc/cni/net.d/*.{conflist,conf,json}`)
//! and capability-filtered plugin stdin serialization.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{CniError, CniErrorKind};
use crate::types::{CniResult, CniVersion, RuntimeConfigInput, ValidAttachment};

/// A single plugin entry inside a [`NetworkConfigList`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginConfig {
    /// Plugin executable name (`type` field, e.g., `"bridge"`, `"ptp"`, `"portmap"`).
    pub plugin_type: String,
    /// Declared plugin capabilities (`"capabilities": { "portMappings": true, ... }`).
    #[serde(default)]
    pub capabilities: BTreeMap<String, bool>,
    /// Complete JSON object for this plugin, preserving unknown fields verbatim.
    pub raw: Map<String, Value>,
}

impl PluginConfig {
    /// Parse a single plugin JSON object.
    pub fn from_json_object(obj: Map<String, Value>) -> Result<Self, CniError> {
        let plugin_type = obj
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CniError::invalid_config("plugin config missing non-empty 'type' field")
            })?
            .to_string();

        validate_plugin_type(&plugin_type)?;

        let mut capabilities = BTreeMap::new();
        if let Some(caps_val) = obj.get("capabilities") {
            let caps_obj = caps_val.as_object().ok_or_else(|| {
                CniError::invalid_config(format!(
                    "plugin '{plugin_type}' has non-object 'capabilities' field"
                ))
            })?;
            for (k, v) in caps_obj {
                let enabled = v.as_bool().ok_or_else(|| {
                    CniError::invalid_config(format!(
                        "plugin '{plugin_type}' capability '{k}' must be boolean"
                    ))
                })?;
                capabilities.insert(k.clone(), enabled);
            }
        }

        Ok(Self {
            plugin_type,
            capabilities,
            raw: obj,
        })
    }
}

/// Normalized CNI network configuration list (from `.conflist`, `.conf`, or `.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkConfigList {
    /// Selected CNI specification version (the highest offered one of
    /// [`CniVersion::SUPPORTED`]: 0.1.0 – 1.1.0, F-280).
    pub cni_version: String,
    /// Optional CNI 1.1.0 `cniVersions` array for multi-version negotiation with plugins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cni_versions: Vec<String>,
    /// Network name.
    pub name: String,
    /// When `true`, `CHECK` is skipped and treated as a no-op.
    #[serde(default)]
    pub disable_check: bool,
    /// When `true`, `GC` is skipped and treated as a no-op (CNI 1.1.0).
    #[serde(default)]
    pub disable_gc: bool,
    /// Optional CNI 1.1.0 hint indicating config is held only in memory.
    #[serde(default)]
    pub load_only_in_memory: bool,
    /// Ordered plugin chain (`ADD` runs forward, `DEL` runs in strict reverse order).
    pub plugins: Vec<PluginConfig>,
    /// Source file path if loaded from disk.
    ///
    /// In-memory diagnostics only: NEVER serialized into a journal record
    /// (a non-UTF-8 file name such as `b"10-\xff.conflist"` cannot be
    /// encoded as JSON, which would fail a fresh `ADD` before any plugin
    /// ran) and never read back from one — the journaled record already
    /// embeds the full effective plugin chain. Legacy records carrying the
    /// field still decode (it is ignored).
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
}

fn parse_config_versions(obj: &Map<String, Value>) -> Result<(String, Vec<String>), CniError> {
    let explicit_version = obj
        .get("cniVersion")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut cni_versions = Vec::new();
    if let Some(vers_val) = obj.get("cniVersions") {
        let arr = vers_val.as_array().ok_or_else(|| {
            CniError::invalid_config("CNI config 'cniVersions' must be an array of strings")
        })?;
        for item in arr {
            let s = item
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CniError::invalid_config(
                        "CNI config 'cniVersions' entries must be non-empty strings",
                    )
                })?;
            let _: CniVersion = s.parse()?;
            if !cni_versions.iter().any(|existing| existing == s) {
                cni_versions.push(s.to_string());
            }
        }
    }

    // Evaluate the union of `cniVersion` and `cniVersions` per the CNI spec so
    // backwards-compatible configs like `cniVersion: "0.4.0"` + `cniVersions: ["1.1.0"]`
    // select the highest supported version (F-280: every version upstream
    // `libcni` accepts, 0.1.0 – 1.1.0, so stock flannel's `0.3.1` loads).
    let mut offered_versions = Vec::new();
    if let Some(ver_str) = explicit_version {
        let _: CniVersion = ver_str.parse()?;
        offered_versions.push(ver_str);
    }
    for v in &cni_versions {
        if !offered_versions.iter().any(|existing| existing == v) {
            offered_versions.push(v.clone());
        }
    }

    if offered_versions.is_empty() {
        return Err(CniError::invalid_config(
            "CNI config missing 'cniVersion' or 'cniVersions'",
        ));
    }

    // When `cniVersions` was supplied alongside `cniVersion`, retain the full
    // union in `cni_versions` so negotiation can still pick `cniVersion` if a
    // plugin only supports it.
    if !cni_versions.is_empty() {
        for v in &offered_versions {
            if !cni_versions.iter().any(|existing| existing == v) {
                cni_versions.push(v.clone());
            }
        }
    }

    let mut best: Option<(CniVersion, String)> = None;
    for v_str in &offered_versions {
        let parsed: CniVersion = v_str.parse()?;
        if parsed.is_supported() {
            let replace = match &best {
                Some((cur, _)) => parsed > *cur,
                None => true,
            };
            if replace {
                best = Some((parsed, v_str.clone()));
            }
        }
    }
    let Some((_, cni_version)) = best else {
        return Err(CniError::new(CniErrorKind::UnsupportedVersion {
            required: CniVersion::SUPPORTED_TEXT.to_string(),
            found: offered_versions.join(", "),
        }));
    };

    Ok((cni_version, cni_versions))
}

impl NetworkConfigList {
    /// Parse a CNI `.conflist`, `.conf`, or `.json` string.
    ///
    /// If `is_conflist` is `true` or the JSON object contains a `"plugins"` array,
    /// it is parsed as a `NetworkConfigList`; otherwise it is parsed as a single
    /// `NetworkConfig` and normalized into a 1-plugin `NetworkConfigList`.
    pub fn from_json_str(raw: &str, is_conflist: bool) -> Result<Self, CniError> {
        let val: Value =
            serde_json::from_str(raw).map_err(|e| CniError::json("parse CNI network config", e))?;
        let obj = val
            .as_object()
            .ok_or_else(|| CniError::invalid_config("CNI config root must be a JSON object"))?;

        let (cni_version, cni_versions) = parse_config_versions(obj)?;

        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CniError::invalid_config("CNI config missing non-empty 'name'"))?
            .to_string();

        validate_network_name(&name)?;

        let disable_check = obj
            .get("disableCheck")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let disable_gc = obj
            .get("disableGC")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let load_only_in_memory = obj
            .get("loadOnlyInMemory")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let plugins = if is_conflist || obj.contains_key("plugins") {
            let arr = obj
                .get("plugins")
                .and_then(Value::as_array)
                .ok_or_else(|| CniError::invalid_config(".conflist missing 'plugins' array"))?;
            if arr.is_empty() {
                return Err(CniError::invalid_config(
                    ".conflist 'plugins' array must not be empty",
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let p_obj = item.as_object().ok_or_else(|| {
                    CniError::invalid_config(format!("plugins[{idx}] must be a JSON object"))
                })?;
                out.push(PluginConfig::from_json_object(p_obj.clone())?);
            }
            out
        } else {
            // Single plugin config (.conf / .json): normalize into a 1-plugin list.
            let mut plugin_obj = obj.clone();
            plugin_obj.remove("disableCheck");
            plugin_obj.remove("disableGC");
            plugin_obj.remove("loadOnlyInMemory");
            plugin_obj.remove("cniVersions");
            vec![PluginConfig::from_json_object(plugin_obj)?]
        };

        Ok(Self {
            cni_version,
            cni_versions,
            name,
            disable_check,
            disable_gc,
            load_only_in_memory,
            plugins,
            source_path: None,
        })
    }

    /// Return all supported ([`CniVersion::SUPPORTED`]) candidate versions from
    /// the union of `cniVersion` and `cniVersions`, sorted from highest to lowest.
    pub fn candidate_versions(&self) -> Result<Vec<CniVersion>, CniError> {
        let mut versions = Vec::new();
        for v in &self.cni_versions {
            let parsed: CniVersion = v.parse()?;
            if parsed.is_supported() && !versions.contains(&parsed) {
                versions.push(parsed);
            }
        }
        if !self.cni_version.trim().is_empty() {
            let primary = self.parsed_version()?;
            if primary.is_supported() && !versions.contains(&primary) {
                versions.push(primary);
            }
        }
        // Highest version first for negotiation.
        versions.sort_by(|a, b| b.cmp(a));
        Ok(versions)
    }

    /// Load a CNI configuration file from disk (`.conflist`, `.conf`, or `.json`).
    pub fn from_file(path: &Path) -> Result<Self, CniError> {
        let raw = fs::read_to_string(path)
            .map_err(|e| CniError::io(format!("read CNI config {}", path.display()), e))?;
        let is_conflist = path.extension().and_then(|e| e.to_str()) == Some("conflist");
        let mut cfg = Self::from_json_str(&raw, is_conflist)?;
        cfg.source_path = Some(path.to_path_buf());
        Ok(cfg)
    }

    /// Parse [`Self::cni_version`] into a [`CniVersion`].
    pub fn parsed_version(&self) -> Result<CniVersion, CniError> {
        self.cni_version.parse()
    }

    /// Build the exact stdin JSON bytes passed to `plugin` during an invocation.
    pub fn build_plugin_stdin(
        &self,
        plugin: &PluginConfig,
        prev_result: Option<&CniResult>,
        runtime_config: Option<&RuntimeConfigInput>,
        valid_attachments: Option<&[ValidAttachment]>,
    ) -> Result<Vec<u8>, CniError> {
        let mut obj = plugin.raw.clone();
        obj.insert(
            "cniVersion".to_string(),
            Value::String(self.cni_version.clone()),
        );
        obj.insert("name".to_string(), Value::String(self.name.clone()));

        // Strip configuration-only and stale runtime-injected keys before setting fresh ones.
        obj.remove("capabilities");
        obj.remove("cniVersions");
        obj.remove("prevResult");
        obj.remove("runtimeConfig");
        obj.remove("cni.dev/valid-attachments");
        obj.remove("cni.dev/attachments");

        if let Some(prev) = prev_result {
            obj.insert("prevResult".to_string(), prev.to_prev_result()?);
        }

        if let Some(rc) = runtime_config {
            let filtered = rc.filter_for_capabilities(&plugin.capabilities)?;
            if !filtered.is_empty() {
                obj.insert("runtimeConfig".to_string(), Value::Object(filtered));
            }
        }

        if let Some(attachments) = valid_attachments {
            let val = serde_json::to_value(attachments)
                .map_err(|e| CniError::json("serialize cni.dev/valid-attachments", e))?;
            obj.insert("cni.dev/valid-attachments".to_string(), val.clone());
            obj.insert("cni.dev/attachments".to_string(), val);
        }

        serde_json::to_vec(&Value::Object(obj))
            .map_err(|e| CniError::json("serialize plugin stdin JSON", e))
    }
}

/// Discover all valid CNI network configurations in `conf_dir` sorted in
/// strict lexicographical filename order (`.conflist`, `.conf`, `.json`).
///
/// Hidden files (starting with `.`), subdirectories, and files with other
/// extensions are ignored. A candidate that cannot be inspected or parsed
/// (dangling or looping symlink, unreadable, invalid JSON) is skipped, and
/// its error is returned only when no candidate is usable.
pub fn discover_network_configs(conf_dir: &Path) -> Result<Vec<NetworkConfigList>, CniError> {
    let candidates = sorted_config_candidates(conf_dir)?;
    let mut configs = Vec::new();
    let mut first_err: Option<CniError> = None;
    for (_, path) in candidates {
        match load_candidate(&path) {
            Ok(Some(cfg)) => configs.push(cfg),
            Ok(None) => {}
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    if configs.is_empty() {
        return Err(first_err.unwrap_or_else(|| no_network_config(conf_dir)));
    }
    Ok(configs)
}

/// Discover the default CNI network configuration from `conf_dir`: the first
/// valid `.conflist`, `.conf`, or `.json` file in lexicographical filename order.
///
/// Candidates are inspected lazily **in filename order**: once a valid one is
/// found, later candidates are never touched, so a broken later entry (e.g.
/// a `90-b.conflist` symlink loop, `ELOOP`) can never break a healthy
/// `10-a.conflist`.
pub fn discover_default_network(conf_dir: &Path) -> Result<NetworkConfigList, CniError> {
    let mut first_err: Option<CniError> = None;
    for (_, path) in sorted_config_candidates(conf_dir)? {
        match load_candidate(&path) {
            Ok(Some(cfg)) => return Ok(cfg),
            Ok(None) => {}
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    Err(first_err.unwrap_or_else(|| no_network_config(conf_dir)))
}

/// Fail-closed variant of [`discover_default_network`]: the default network
/// is the **first** candidate file in lexicographical filename order, and if
/// that file cannot be inspected, read or parsed the result is `Err` — never
/// a silent fall-through to a later, valid file.
///
/// Used where picking the wrong network leaks state, e.g. a teardown with no
/// journal record: if `10-a.conflist` is corrupt while `20-b.conflist` is
/// valid, running `DEL` on `20-b` and reporting success would leak `10-a`'s
/// IPAM allocation. Only a missing directory or one holding zero candidate
/// config files is [`CniErrorKind::NoNetworkConfigured`]; a dangling or
/// looping symlink, or a candidate vanishing between `readdir` and `open`,
/// is an I/O error (never "no network", never skipped).
pub fn discover_default_network_strict(conf_dir: &Path) -> Result<NetworkConfigList, CniError> {
    for (_, path) in sorted_config_candidates(conf_dir)? {
        // Follows symlinks: a dangling one is `NotFound`, a loop `ELOOP`,
        // both `Err` here.
        let meta = fs::metadata(&path)
            .map_err(|e| CniError::io(format!("stat CNI config {}", path.display()), e))?;
        if meta.is_dir() {
            // A directory is never a network config (nor IPAM state).
            continue;
        }
        if !meta.is_file() {
            return Err(CniError::invalid_config(format!(
                "CNI config candidate {} is not a regular file",
                path.display()
            )));
        }
        return NetworkConfigList::from_file(&path);
    }
    Err(CniError::new(CniErrorKind::NoNetworkConfigured {
        conf_dir: conf_dir.to_path_buf(),
    }))
}

/// `NoNetworkConfig` (candidates exist, none usable) — distinct from
/// [`CniErrorKind::NoNetworkConfigured`] (no candidates at all), which
/// [`sorted_config_candidates`] reports itself.
fn no_network_config(conf_dir: &Path) -> CniError {
    CniError::new(CniErrorKind::NoNetworkConfig {
        conf_dir: conf_dir.to_path_buf(),
    })
}

/// Lenient inspection of one candidate: `Ok(None)` for a directory (never a
/// config), `Ok(Some(_))` for a parsed regular file, `Err` otherwise.
fn load_candidate(path: &Path) -> Result<Option<NetworkConfigList>, CniError> {
    let meta = fs::metadata(path)
        .map_err(|e| CniError::io(format!("stat CNI config {}", path.display()), e))?;
    if meta.is_dir() {
        return Ok(None);
    }
    if !meta.is_file() {
        return Err(CniError::invalid_config(format!(
            "CNI config candidate {} is not a regular file",
            path.display()
        )));
    }
    NetworkConfigList::from_file(path).map(Some)
}

/// Candidate config file names of `conf_dir` (`.conflist`, `.conf`,
/// `.json`; hidden names skipped) sorted by the **raw filename bytes** —
/// **without** inspecting any candidate (callers `stat` / `open` them in
/// order).
///
/// Filenames are matched and ordered as raw Unix bytes
/// ([`OsStrExt::as_bytes`]), never via `to_str()`: a valid non-UTF-8 name
/// such as `b"10-\xff.conflist"` is a candidate like any other, so strict
/// teardown can never silently skip it and pick a later `20-b.conflist`.
///
/// A missing `conf_dir`, or one with zero candidate names, is
/// [`CniErrorKind::NoNetworkConfigured`]; any other directory read error
/// (e.g. `ENOTDIR`, `EACCES`) is `Err` as an I/O error.
fn sorted_config_candidates(conf_dir: &Path) -> Result<Vec<(OsString, PathBuf)>, CniError> {
    let not_configured = || {
        CniError::new(CniErrorKind::NoNetworkConfigured {
            conf_dir: conf_dir.to_path_buf(),
        })
    };
    let entries = match fs::read_dir(conf_dir) {
        Ok(it) => it,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(not_configured()),
        Err(e) => {
            return Err(CniError::io(
                format!("read CNI conf dir {}", conf_dir.display()),
                e,
            ));
        }
    };

    let mut candidate_paths = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| CniError::io(format!("iterate CNI conf dir {}", conf_dir.display()), e))?;
        let file_name = entry.file_name();
        if !is_config_candidate_name(file_name.as_bytes()) {
            continue;
        }
        let path = entry.path();
        candidate_paths.push((file_name, path));
    }
    if candidate_paths.is_empty() {
        return Err(not_configured());
    }

    // Strict lexicographical sort by raw filename bytes (fixing Rusternetes's
    // network-name sort bug).
    candidate_paths.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(candidate_paths)
}

/// `true` for a non-hidden filename ending in `.conflist`, `.conf` or
/// `.json` (with a non-empty stem), compared on raw bytes.
fn is_config_candidate_name(name: &[u8]) -> bool {
    if name.first() == Some(&b'.') {
        return false;
    }
    [b".conflist".as_slice(), b".conf", b".json"]
        .iter()
        .any(|ext| name.len() > ext.len() && name.ends_with(ext))
}

pub(crate) fn validate_plugin_type(plugin_type: &str) -> Result<(), CniError> {
    if plugin_type.is_empty()
        || plugin_type == "."
        || plugin_type == ".."
        || plugin_type.contains('/')
        || plugin_type.contains('\\')
        || plugin_type.contains('\0')
    {
        return Err(CniError::invalid_config(format!(
            "unsafe CNI plugin type '{plugin_type}'"
        )));
    }
    Ok(())
}

fn validate_network_name(name: &str) -> Result<(), CniError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(CniError::invalid_config(format!(
            "invalid CNI network name '{name}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PortMapping;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rk-cni-cfg-test-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn lexicographical_discovery_ignores_hidden_and_non_json() {
        let dir = temp_dir("lex");
        // Hidden file should be ignored even though `.00` sorts before `10`.
        fs::write(
            dir.join(".00-hidden.conflist"),
            r#"{"cniVersion":"1.0.0","name":"hidden","plugins":[{"type":"loopback"}]}"#,
        )
        .unwrap();
        // Non-JSON extension ignored.
        fs::write(dir.join("01-readme.txt"), "not a cni config").unwrap();
        // Subdirectory ignored.
        fs::create_dir_all(dir.join("02-subdir.conflist")).unwrap();
        // Valid configs: `10-zebra.conflist` must win over `20-alpha.conf` (filename order, NOT network name order!).
        fs::write(
            dir.join("20-alpha.conf"),
            r#"{"cniVersion":"1.0.0","name":"aaa-net","type":"loopback"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("10-zebra.conflist"),
            r#"{"cniVersion":"1.1.0","name":"zzz-net","plugins":[{"type":"bridge","bridge":"cni0","customField":42},{"type":"portmap","capabilities":{"portMappings":true}}]}"#,
        )
        .unwrap();

        let default_net = discover_default_network(&dir).unwrap();
        assert_eq!(default_net.name, "zzz-net");
        assert_eq!(default_net.cni_version, "1.1.0");
        assert_eq!(default_net.plugins.len(), 2);
        assert_eq!(
            default_net.plugins[0].raw.get("customField"),
            Some(&Value::from(42))
        );

        let all = discover_network_configs(&dir).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].name, "zzz-net");
        assert_eq!(all[1].name, "aaa-net");

        drop(fs::remove_dir_all(&dir));
    }

    /// R8 [P2-9]: a valid non-UTF-8 candidate filename is never silently
    /// dropped — strict discovery picks it (raw byte order) over a later
    /// `20-b.conflist`, and if it is broken strict discovery fails closed.
    #[test]
    fn r9_non_utf8_candidate_filename_is_never_skipped() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        let dir = temp_dir("non-utf8");
        let bad_name = OsStr::from_bytes(b"10-\xff.conflist");
        fs::write(
            dir.join(bad_name),
            r#"{"cniVersion":"1.0.0","name":"net-a","plugins":[{"type":"loopback"}]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("20-b.conflist"),
            r#"{"cniVersion":"1.0.0","name":"net-b","plugins":[{"type":"loopback"}]}"#,
        )
        .unwrap();
        // A non-UTF-8 name with a non-candidate suffix is still ignored.
        fs::write(dir.join(OsStr::from_bytes(b"05-\xfe.txt")), "x").unwrap();

        let candidates = sorted_config_candidates(&dir).unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].0.as_bytes(), b"10-\xff.conflist");
        assert_eq!(discover_default_network_strict(&dir).unwrap().name, "net-a");
        assert_eq!(discover_default_network(&dir).unwrap().name, "net-a");
        let all = discover_network_configs(&dir).unwrap();
        assert_eq!(
            all.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            ["net-a", "net-b"]
        );

        // Broken first (non-UTF-8) candidate ⇒ strict fails closed.
        fs::write(dir.join(bad_name), "{not json").unwrap();
        assert!(discover_default_network_strict(&dir).is_err());

        // Only a non-UTF-8 candidate ⇒ it is a candidate, not "no network".
        fs::remove_file(dir.join("20-b.conflist")).unwrap();
        let err = discover_default_network_strict(&dir).unwrap_err();
        assert!(
            !matches!(err.kind(), CniErrorKind::NoNetworkConfigured { .. }),
            "{err}"
        );

        assert!(is_config_candidate_name(b"a.json"));
        assert!(!is_config_candidate_name(b".json"));
        assert!(!is_config_candidate_name(b".hidden.conf"));
        assert!(!is_config_candidate_name(b"x.conflist.bak"));
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn build_stdin_injects_capabilities_prev_result_and_preserves_unknown_fields() {
        let raw = r#"{
            "cniVersion": "1.1.0",
            "name": "test-net",
            "plugins": [
                {
                    "type": "portmap",
                    "capabilities": { "portMappings": true },
                    "snat": true,
                    "x-custom": "keep-me"
                }
            ]
        }"#;
        let list = NetworkConfigList::from_json_str(raw, true).unwrap();
        let prev = CniResult {
            cni_version: "1.1.0".to_string(),
            ..Default::default()
        };
        let rc = RuntimeConfigInput {
            port_mappings: vec![PortMapping {
                host_port: 8080,
                container_port: 80,
                protocol: "tcp".to_string(),
                host_ip: String::new(),
            }],
            ips: vec!["10.88.0.5".to_string()],
            ..Default::default()
        };

        let bytes = list
            .build_plugin_stdin(
                &list.plugins[0],
                Some(&prev),
                Some(&rc),
                Some(&[ValidAttachment {
                    container_id: "cid-1".to_string(),
                    ifname: "eth0".to_string(),
                }]),
            )
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["cniVersion"], "1.1.0");
        assert_eq!(parsed["name"], "test-net");
        assert_eq!(parsed["x-custom"], "keep-me");
        assert!(
            parsed.get("capabilities").is_none(),
            "capabilities must be stripped from stdin"
        );
        assert!(parsed["prevResult"].is_object());
        assert!(parsed["runtimeConfig"]["portMappings"].is_array());
        assert!(parsed["runtimeConfig"].get("ips").is_none());
        assert!(parsed["cni.dev/valid-attachments"].is_array());
        assert!(parsed["cni.dev/attachments"].is_array());
    }

    #[test]
    fn parses_cni_versions_array_without_cni_version() {
        let raw = r#"{
            "cniVersions": ["0.4.0", "1.0.0", "1.1.0"],
            "name": "multi-ver",
            "plugins": [{ "type": "loopback" }]
        }"#;
        let list = NetworkConfigList::from_json_str(raw, true).unwrap();
        assert_eq!(list.cni_version, "1.1.0");
        assert_eq!(list.cni_versions, vec!["0.4.0", "1.0.0", "1.1.0"]);
        let cands = list.candidate_versions().unwrap();
        assert_eq!(
            cands,
            vec![CniVersion::V1_1_0, CniVersion::V1_0_0, CniVersion::V0_4_0]
        );

        let bytes = list
            .build_plugin_stdin(&list.plugins[0], None, None, None)
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["cniVersion"], "1.1.0");
        assert!(parsed.get("cniVersions").is_none());
    }

    #[test]
    fn accepts_combined_cni_version_0_4_with_cni_versions_1_1_union() {
        let raw = r#"{
            "cniVersion": "0.4.0",
            "cniVersions": ["1.1.0"],
            "name": "compat-net",
            "plugins": [{ "type": "loopback" }]
        }"#;
        let list = NetworkConfigList::from_json_str(raw, true).unwrap();
        assert_eq!(list.cni_version, "1.1.0");
        assert_eq!(
            list.candidate_versions().unwrap(),
            vec![CniVersion::V1_1_0, CniVersion::V0_4_0]
        );

        let bytes = list
            .build_plugin_stdin(&list.plugins[0], None, None, None)
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["cniVersion"], "1.1.0");
        assert!(parsed.get("cniVersions").is_none());

        // Combined cniVersion 1.0.0 + cniVersions [0.4.0, 1.1.0] selects 1.1.0 and retains 1.0.0.
        let both = r#"{
            "cniVersion": "1.0.0",
            "cniVersions": ["0.4.0", "1.1.0"],
            "name": "union-net",
            "plugins": [{ "type": "loopback" }]
        }"#;
        let both_list = NetworkConfigList::from_json_str(both, true).unwrap();
        assert_eq!(both_list.cni_version, "1.1.0");
        assert_eq!(
            both_list.candidate_versions().unwrap(),
            vec![CniVersion::V1_1_0, CniVersion::V1_0_0, CniVersion::V0_4_0]
        );

        // F-280: a union of 0.x versions runs at its highest one.
        let old = r#"{
            "cniVersion": "0.4.0",
            "cniVersions": ["0.3.1"],
            "name": "old-net",
            "plugins": [{ "type": "loopback" }]
        }"#;
        let old = NetworkConfigList::from_json_str(old, true).unwrap();
        assert_eq!(old.cni_version, "0.4.0");
        assert_eq!(
            old.candidate_versions().unwrap(),
            vec![CniVersion::V0_4_0, CniVersion::V0_3_1]
        );

        // A version upstream libcni does not know is still rejected.
        for v in ["0.5.0", "0.3.2", "1.2.0", "2.0.0"] {
            let unsupported = format!(
                r#"{{"cniVersion":"{v}","name":"new-net","plugins":[{{"type":"loopback"}}]}}"#
            );
            let err = NetworkConfigList::from_json_str(&unsupported, true).unwrap_err();
            assert!(
                matches!(err.kind(), CniErrorKind::UnsupportedVersion { .. }),
                "{v}: {err}"
            );
        }
    }

    /// F-280: stock 0.x configs (flannel's 0.3.1 conflist, bridge / host-local
    /// conflists at 0.3.0 and 0.4.0, and 0.1.0 / 0.2.0 single-plugin
    /// `.conf` files) load at their own version and are picked as the
    /// default network ahead of a later 1.x file. Before F-280 every one was
    /// rejected (`UnsupportedVersion`) and discovery fell through to
    /// `20-later.conflist`.
    #[test]
    fn f280_stock_0x_configs_load_and_are_selected() {
        let flannel = r#"{"name":"cbr0","cniVersion":"0.3.1","plugins":[{"type":"flannel","delegate":{"hairpinMode":true,"isDefaultGateway":true}},{"type":"portmap","capabilities":{"portMappings":true}}]}"#;
        let bridge = |v: &str| {
            format!(
                r#"{{"cniVersion":"{v}","name":"containerd-net","plugins":[{{"type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"promiscMode":true,"ipam":{{"type":"host-local","ranges":[[{{"subnet":"10.88.0.0/16"}}]],"routes":[{{"dst":"0.0.0.0/0"}}]}}}},{{"type":"portmap","capabilities":{{"portMappings":true}}}}]}}"#
            )
        };
        let single = |v: &str| {
            format!(
                r#"{{"cniVersion":"{v}","name":"mynet","type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"ipam":{{"type":"host-local","subnet":"10.22.0.0/16","routes":[{{"dst":"0.0.0.0/0"}}]}}}}"#
            )
        };
        let cases = [
            (
                "10-flannel.conflist",
                flannel.to_owned(),
                "0.3.1",
                "cbr0",
                2,
            ),
            (
                "10-bridge.conflist",
                bridge("0.3.0"),
                "0.3.0",
                "containerd-net",
                2,
            ),
            (
                "10-bridge.conflist",
                bridge("0.3.1"),
                "0.3.1",
                "containerd-net",
                2,
            ),
            (
                "10-bridge.conflist",
                bridge("0.4.0"),
                "0.4.0",
                "containerd-net",
                2,
            ),
            ("10-mynet.conf", single("0.2.0"), "0.2.0", "mynet", 1),
            ("10-mynet.conf", single("0.1.0"), "0.1.0", "mynet", 1),
        ];
        for (file, raw, version, name, plugins) in cases {
            let dir = temp_dir("f280");
            fs::write(dir.join(file), &raw).unwrap();
            fs::write(
                dir.join("20-later.conflist"),
                r#"{"cniVersion":"1.0.0","name":"later","plugins":[{"type":"loopback"}]}"#,
            )
            .unwrap();
            for got in [
                discover_default_network(&dir).unwrap(),
                discover_default_network_strict(&dir).unwrap(),
            ] {
                assert_eq!(
                    (
                        got.cni_version.as_str(),
                        got.name.as_str(),
                        got.plugins.len()
                    ),
                    (version, name, plugins),
                    "{file} at {version}"
                );
                assert_eq!(
                    got.candidate_versions().unwrap(),
                    vec![version.parse::<CniVersion>().unwrap()]
                );
                let stdin: Value = serde_json::from_slice(
                    &got.build_plugin_stdin(&got.plugins[0], None, None, None)
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(
                    stdin["cniVersion"], version,
                    "{file}: the plugin sees its version"
                );
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
