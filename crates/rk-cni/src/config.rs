//! Lexicographical CNI configuration discovery (`/etc/cni/net.d/*.{conflist,conf,json}`)
//! and capability-filtered plugin stdin serialization.

use std::collections::BTreeMap;
use std::fs;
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
            .ok_or_else(|| CniError::invalid_config("plugin config missing non-empty 'type' field"))?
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

        Ok(Self { plugin_type, capabilities, raw: obj })
    }
}

/// Normalized CNI network configuration list (from `.conflist`, `.conf`, or `.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkConfigList {
    /// CNI specification version (`"1.0.0"` or `"1.1.0"`).
    pub cni_version: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<PathBuf>,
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

        let cni_version = obj
            .get("cniVersion")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CniError::invalid_config("CNI config missing 'cniVersion'"))?
            .to_string();

        let parsed_ver: CniVersion = cni_version.parse()?;
        if !parsed_ver.is_cni_1x() {
            return Err(CniError::new(CniErrorKind::UnsupportedVersion {
                required: "1.0.0 or 1.1.0".to_string(),
                found: cni_version,
            }));
        }

        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CniError::invalid_config("CNI config missing non-empty 'name'"))?
            .to_string();

        validate_network_name(&name)?;

        let disable_check = obj.get("disableCheck").and_then(Value::as_bool).unwrap_or(false);
        let disable_gc = obj.get("disableGC").and_then(Value::as_bool).unwrap_or(false);
        let load_only_in_memory =
            obj.get("loadOnlyInMemory").and_then(Value::as_bool).unwrap_or(false);

        let plugins = if is_conflist || obj.contains_key("plugins") {
            let arr = obj
                .get("plugins")
                .and_then(Value::as_array)
                .ok_or_else(|| CniError::invalid_config(".conflist missing 'plugins' array"))?;
            if arr.is_empty() {
                return Err(CniError::invalid_config(".conflist 'plugins' array must not be empty"));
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
            vec![PluginConfig::from_json_object(plugin_obj)?]
        };

        Ok(Self {
            cni_version,
            name,
            disable_check,
            disable_gc,
            load_only_in_memory,
            plugins,
            source_path: None,
        })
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
        obj.insert("cniVersion".to_string(), Value::String(self.cni_version.clone()));
        obj.insert("name".to_string(), Value::String(self.name.clone()));

        // Strip any stale runtime-injected keys before setting fresh ones.
        obj.remove("prevResult");
        obj.remove("runtimeConfig");
        obj.remove("cni.dev/valid-attachments");

        if let Some(prev) = prev_result {
            let val = serde_json::to_value(prev)
                .map_err(|e| CniError::json("serialize prevResult", e))?;
            obj.insert("prevResult".to_string(), val);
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
            obj.insert("cni.dev/valid-attachments".to_string(), val);
        }

        serde_json::to_vec(&Value::Object(obj))
            .map_err(|e| CniError::json("serialize plugin stdin JSON", e))
    }
}

/// Discover all valid CNI network configurations in `conf_dir` sorted in
/// strict lexicographical filename order (`.conflist`, `.conf`, `.json`).
///
/// Hidden files (starting with `.`), subdirectories, and files with other
/// extensions are ignored.
pub fn discover_network_configs(conf_dir: &Path) -> Result<Vec<NetworkConfigList>, CniError> {
    let entries = fs::read_dir(conf_dir)
        .map_err(|e| CniError::io(format!("read CNI conf dir {}", conf_dir.display()), e))?;

    let mut candidate_paths = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| CniError::io(format!("iterate CNI conf dir {}", conf_dir.display()), e))?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str());
        if matches!(ext, Some("conflist" | "conf" | "json")) {
            candidate_paths.push((name_str.to_string(), path));
        }
    }

    // Strict lexicographical sort by filename (fixing Rusternetes's network-name sort bug).
    candidate_paths.sort_by(|a, b| a.0.cmp(&b.0));

    let mut configs = Vec::new();
    let mut first_err: Option<CniError> = None;

    for (_, path) in candidate_paths {
        match NetworkConfigList::from_file(&path) {
            Ok(cfg) => configs.push(cfg),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    if configs.is_empty() {
        if let Some(err) = first_err {
            return Err(err);
        }
        return Err(CniError::new(CniErrorKind::NoNetworkConfig {
            conf_dir: conf_dir.to_path_buf(),
        }));
    }

    Ok(configs)
}

/// Discover the default CNI network configuration from `conf_dir`: the first
/// valid `.conflist`, `.conf`, or `.json` file in lexicographical filename order.
pub fn discover_default_network(conf_dir: &Path) -> Result<NetworkConfigList, CniError> {
    let mut all = discover_network_configs(conf_dir)?;
    Ok(all.remove(0))
}

pub(crate) fn validate_plugin_type(plugin_type: &str) -> Result<(), CniError> {
    if plugin_type.is_empty()
        || plugin_type == "."
        || plugin_type == ".."
        || plugin_type.contains('/')
        || plugin_type.contains('\\')
        || plugin_type.contains('\0')
    {
        return Err(CniError::invalid_config(format!("unsafe CNI plugin type '{plugin_type}'")));
    }
    Ok(())
}

fn validate_network_name(name: &str) -> Result<(), CniError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(CniError::invalid_config(format!("invalid CNI network name '{name}'")));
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
        assert_eq!(default_net.plugins[0].raw.get("customField"), Some(&Value::from(42)));

        let all = discover_network_configs(&dir).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].name, "zzz-net");
        assert_eq!(all[1].name, "aaa-net");

        let _ = fs::remove_dir_all(&dir);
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
        let prev = CniResult { cni_version: "1.1.0".to_string(), ..Default::default() };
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

        let bytes = list.build_plugin_stdin(&list.plugins[0], Some(&prev), Some(&rc), None).unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["cniVersion"], "1.1.0");
        assert_eq!(parsed["name"], "test-net");
        assert_eq!(parsed["x-custom"], "keep-me");
        assert!(parsed["prevResult"].is_object());
        assert!(parsed["runtimeConfig"]["portMappings"].is_array());
        assert!(parsed["runtimeConfig"].get("ips").is_none());
    }
}
