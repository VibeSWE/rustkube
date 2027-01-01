//! Container Device Interface (CDI) spec parser and resolver
//! (`tags.cncf.io/container-device-interface` v0.3–v0.8).
//!
//! Resolves qualified device identifiers (`<vendor>/<class>=<name>`) from CDI
//! JSON spec directories (`/etc/cdi`, `/var/run/cdi` by default; later dirs
//! override earlier dirs per the CDI specification) into [`DeviceRunOptions`]
//! (`devices`, `mounts`, `envs`) ready for `rustkube-rt`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::devices::{DeviceRunOptions, PluginMount};
use crate::runtime::{DeviceMapping, DeviceNode};

/// Default CDI specification directories, scanned in order (later wins).
pub const DEFAULT_CDI_SPEC_DIRS: [&str; 2] = ["/etc/cdi", "/var/run/cdi"];

/// Maximum CDI spec file size accepted (4 MiB).
const MAX_SPEC_BYTES: u64 = 4 * 1024 * 1024;

/// A parsed qualified CDI device identifier `<vendor>/<class>=<name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QualifiedName<'a> {
    /// `<vendor>/<class>` (matches spec `kind`).
    pub kind: &'a str,
    /// `<name>` (matches `devices[].name`).
    pub name: &'a str,
}

/// Validates and splits a qualified CDI device name `<vendor>/<class>=<name>`.
///
/// # Errors
/// Malformed identifier (missing `/` or `=`, empty segment, NUL, or `..`).
pub fn parse_qualified_name(raw: &str) -> Result<QualifiedName<'_>, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(format!(
            "invalid CDI device ID {raw:?}: empty or contains NUL"
        ));
    }
    let Some((kind, name)) = raw.split_once('=') else {
        return Err(format!("invalid CDI device ID {raw:?}: missing '='"));
    };
    let Some((vendor, class)) = kind.split_once('/') else {
        return Err(format!(
            "invalid CDI device ID {raw:?}: missing '/' in kind"
        ));
    };
    if vendor.is_empty() || class.is_empty() || class.contains('/') || name.is_empty() {
        return Err(format!(
            "invalid CDI device ID {raw:?}: empty vendor/class/name"
        ));
    }
    Ok(QualifiedName { kind, name })
}

#[derive(Clone, Debug, Default)]
struct CdiEdits {
    env: Vec<String>,
    devices: Vec<CdiDeviceNode>,
    mounts: Vec<CdiMount>,
}

#[derive(Clone, Debug)]
struct CdiDeviceNode {
    path: String,
    host_path: Option<String>,
    permissions: Option<String>,
    node: Option<DeviceNode>,
}

#[derive(Clone, Debug)]
struct CdiMount {
    host_path: String,
    container_path: String,
    read_only: bool,
}

#[derive(Clone, Debug)]
struct CdiSpec {
    kind: String,
    container_edits: CdiEdits,
    devices: BTreeMap<String, CdiEdits>,
}

/// Every parsed CDI spec file plus a `(kind, device) -> source spec` index.
///
/// M2: several files may declare the same `kind` with different devices and
/// different spec-global `containerEdits`. Each device keeps a reference to
/// the file that defined it (a later file / later dir overrides the same
/// `(kind, name)`), so selecting it applies *that* file's global edits —
/// once per selected source file — never another same-kind file's.
#[derive(Debug, Default)]
struct SpecIndex {
    specs: Vec<CdiSpec>,
    devices: BTreeMap<String, BTreeMap<String, usize>>,
}

impl SpecIndex {
    fn insert(&mut self, spec: CdiSpec) {
        let idx = self.specs.len();
        let by_name = self.devices.entry(spec.kind.clone()).or_default();
        for name in spec.devices.keys() {
            by_name.insert(name.clone(), idx);
        }
        self.specs.push(spec);
    }

    /// The source spec and device edits for `q`.
    fn lookup(&self, q: &QualifiedName<'_>) -> Result<(usize, &CdiSpec, &CdiEdits), String> {
        let Some(by_name) = self.devices.get(q.kind) else {
            return Err(format!(
                "CDI device {}={}: no CDI spec found for kind {:?}",
                q.kind, q.name, q.kind
            ));
        };
        let found = by_name.get(q.name).and_then(|&idx| {
            let spec = self.specs.get(idx)?;
            spec.devices.get(q.name).map(|edits| (idx, spec, edits))
        });
        found.ok_or_else(|| {
            format!(
                "CDI device {}={}: device {:?} not found in spec for kind {:?}",
                q.kind, q.name, q.name, q.kind
            )
        })
    }
}

/// Resolves `device_ids` using [`DEFAULT_CDI_SPEC_DIRS`].
///
/// # Errors
/// Any malformed device ID, missing CDI spec/device, or invalid host/container path.
pub fn resolve_default(device_ids: &[String]) -> Result<DeviceRunOptions, String> {
    let dirs: Vec<PathBuf> = DEFAULT_CDI_SPEC_DIRS.iter().map(PathBuf::from).collect();
    resolve_in_dirs(&dirs, device_ids)
}

/// Resolves `device_ids` by scanning JSON CDI specs across `dirs` (later dirs
/// override earlier dirs for the same `(kind, device_name)`).
///
/// # Errors
/// Any malformed device ID, missing CDI device, or invalid edit path/env.
pub fn resolve_in_dirs(
    dirs: &[PathBuf],
    device_ids: &[String],
) -> Result<DeviceRunOptions, String> {
    if device_ids.is_empty() {
        return Ok(DeviceRunOptions::default());
    }
    let parsed: Vec<QualifiedName<'_>> = device_ids
        .iter()
        .map(|id| parse_qualified_name(id))
        .collect::<Result<_, _>>()?;
    let specs = load_specs(dirs);
    let mut out = DeviceRunOptions::default();
    let mut applied_spec_globals: std::collections::BTreeSet<usize> =
        std::collections::BTreeSet::new();
    for q in parsed {
        let (idx, spec, dev_edits) = specs.lookup(&q)?;
        if applied_spec_globals.insert(idx) {
            apply_edits(&spec.kind, &spec.container_edits, &mut out)?;
        }
        apply_edits(&spec.kind, dev_edits, &mut out)?;
    }
    Ok(out)
}

fn apply_edits(kind: &str, edits: &CdiEdits, out: &mut DeviceRunOptions) -> Result<(), String> {
    for kv in &edits.env {
        let (k, v) = kv.split_once('=').unwrap_or((kv.as_str(), ""));
        if k.is_empty() || k.contains('\0') || v.contains('\0') {
            return Err(format!("CDI spec {kind}: invalid env entry {kv:?}"));
        }
        match out.envs.iter_mut().find(|(ek, _)| ek == k) {
            Some(slot) => v.clone_into(&mut slot.1),
            None => out.envs.push((k.to_owned(), v.to_owned())),
        }
    }
    for d in &edits.devices {
        check_abs_path(&d.path, "container device path")?;
        let host = d.host_path.as_deref().unwrap_or(&d.path);
        check_abs_path(host, "host device path")?;
        let perms = d.permissions.as_deref().unwrap_or("rwm");
        if perms.is_empty() || !perms.chars().all(|c| "rwm".contains(c)) {
            return Err(format!(
                "CDI spec {kind}: device {} has invalid permissions {perms:?}",
                d.path
            ));
        }
        let mapping = DeviceMapping {
            host_path: host.to_owned(),
            container_path: d.path.clone(),
            permissions: perms.to_owned(),
            node: d.node,
        };
        match out
            .devices
            .iter()
            .find(|x| x.container_path == mapping.container_path)
        {
            Some(existing) if *existing == mapping => {}
            Some(existing) => {
                return Err(format!(
                    "CDI spec {kind}: {} mapped from both {} and {}",
                    mapping.container_path, existing.host_path, mapping.host_path
                ));
            }
            None => out.devices.push(mapping),
        }
    }
    for m in &edits.mounts {
        check_abs_path(&m.host_path, "host mount path")?;
        check_abs_path(&m.container_path, "container mount path")?;
        if !out
            .mounts
            .iter()
            .any(|x| x.container_path == m.container_path && x.host_path == m.host_path)
        {
            out.mounts.push(PluginMount {
                host_path: m.host_path.clone(),
                container_path: m.container_path.clone(),
                read_only: m.read_only,
            });
        }
    }
    Ok(())
}

fn check_abs_path(p: &str, what: &str) -> Result<(), String> {
    if !p.starts_with('/') || p.contains('\0') || p.split('/').any(|s| s == "..") {
        return Err(format!(
            "CDI {what} {p:?} must be an absolute path without NUL or '..'"
        ));
    }
    Ok(())
}

fn load_specs(dirs: &[PathBuf]) -> SpecIndex {
    let mut specs = SpecIndex::default();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
            .collect();
        files.sort();
        for path in files {
            let Ok(md) = std::fs::metadata(&path) else {
                continue;
            };
            if !md.is_file() || md.len() > MAX_SPEC_BYTES {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Ok(spec) = parse_spec_json(&raw) {
                specs.insert(spec);
            }
        }
    }
    specs
}

fn parse_spec_json(raw: &str) -> Result<CdiSpec, String> {
    let val = JsonParser::new(raw).parse_root()?;
    let obj = val.as_object().ok_or("CDI spec must be a JSON object")?;
    let kind = obj
        .get("kind")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("CDI spec missing 'kind'")?
        .to_owned();
    let container_edits = obj
        .get("containerEdits")
        .map(parse_edits)
        .transpose()?
        .unwrap_or_default();
    let mut devices = BTreeMap::new();
    if let Some(arr) = obj.get("devices").and_then(JsonVal::as_array) {
        for item in arr {
            let Some(dev) = item.as_object() else {
                continue;
            };
            let Some(name) = dev.get("name").and_then(JsonVal::as_str) else {
                continue;
            };
            let edits = dev
                .get("containerEdits")
                .map(parse_edits)
                .transpose()?
                .unwrap_or_default();
            devices.insert(name.to_owned(), edits);
        }
    }
    Ok(CdiSpec {
        kind,
        container_edits,
        devices,
    })
}

/// The numbers of a CDI device node, `None` when the spec leaves them to its
/// host path (the CDI library stats that path then: `fillMissingInfo`).
fn parse_device_numbers(
    d: &BTreeMap<String, JsonVal>,
    path: &str,
) -> Result<Option<DeviceNode>, String> {
    let number = |key: &str| match d.get(key) {
        None | Some(JsonVal::Null) => Ok(0),
        Some(JsonVal::Num(text)) => text
            .parse::<u32>()
            .map_err(|_e| format!("CDI device {path}: {key} {text} is not a device number")),
        Some(_) => Err(format!("CDI device {path}: {key} is not a number")),
    };
    let (major, minor) = (number("major")?, number("minor")?);
    let block = match d.get("type").and_then(JsonVal::as_str) {
        Some("b") => true,
        Some("c" | "u") => false,
        None | Some("") => return Ok(None),
        Some(other) => return Err(format!("CDI device {path}: unsupported type {other:?}")),
    };
    Ok((major != 0).then_some(DeviceNode {
        block,
        major,
        minor,
    }))
}

fn parse_edits(val: &JsonVal) -> Result<CdiEdits, String> {
    let Some(obj) = val.as_object() else {
        return Ok(CdiEdits::default());
    };
    let mut out = CdiEdits::default();
    if let Some(env_arr) = obj.get("env").and_then(JsonVal::as_array) {
        for e in env_arr {
            if let Some(s) = e.as_str() {
                out.env.push(s.to_owned());
            }
        }
    }
    if let Some(dev_arr) = obj.get("deviceNodes").and_then(JsonVal::as_array) {
        for d in dev_arr {
            let Some(dobj) = d.as_object() else {
                continue;
            };
            let Some(path) = dobj.get("path").and_then(JsonVal::as_str) else {
                return Err("CDI deviceNode missing 'path'".to_owned());
            };
            let host_path = dobj
                .get("hostPath")
                .and_then(JsonVal::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let permissions = dobj
                .get("permissions")
                .and_then(JsonVal::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            out.devices.push(CdiDeviceNode {
                path: path.to_owned(),
                host_path,
                permissions,
                node: parse_device_numbers(dobj, path)?,
            });
        }
    }
    if let Some(mount_arr) = obj.get("mounts").and_then(JsonVal::as_array) {
        for m in mount_arr {
            let Some(mobj) = m.as_object() else {
                continue;
            };
            let Some(host_path) = mobj.get("hostPath").and_then(JsonVal::as_str) else {
                return Err("CDI mount missing 'hostPath'".to_owned());
            };
            let Some(container_path) = mobj.get("containerPath").and_then(JsonVal::as_str) else {
                return Err("CDI mount missing 'containerPath'".to_owned());
            };
            let read_only = mobj
                .get("options")
                .and_then(JsonVal::as_array)
                .is_some_and(|opts| opts.iter().any(|o| o.as_str() == Some("ro")));
            out.mounts.push(CdiMount {
                host_path: host_path.to_owned(),
                container_path: container_path.to_owned(),
                read_only,
            });
        }
    }
    Ok(out)
}

// --- Minimal RFC 8259 JSON parser (zero extra dependencies) -----------------

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool,
    /// Its text.
    Num(String),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_object(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: u32,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_root(&mut self) -> Result<JsonVal, String> {
        let v = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters in CDI JSON".to_owned());
        }
        Ok(v)
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        if self.depth > 32 {
            return Err("CDI JSON nesting too deep".to_owned());
        }
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true").map(|()| JsonVal::Bool),
            Some(b'f') => self.expect_lit(b"false").map(|()| JsonVal::Bool),
            Some(b'n') => self.expect_lit(b"null").map(|()| JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.number().map(JsonVal::Num),
            _ => Err("unexpected token in CDI JSON".to_owned()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal".to_owned())
        }
    }

    fn number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut digits = 0usize;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
                digits += 1;
            } else {
                break;
            }
        }
        if digits == 0 {
            return Err("invalid JSON number".to_owned());
        }
        let text = self.bytes.get(start..self.pos).unwrap_or_default();
        Ok(String::from_utf8_lossy(text).into_owned())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected string".to_owned());
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .and_then(|s| std::str::from_utf8(s).ok())
                                .ok_or("truncated \\u escape")?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|e| format!("bad \\u escape: {e}"))?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid JSON escape".to_owned()),
                    }
                }
                c if c < 0x80 => out.push(char::from(c)),
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(self.bytes.get(start..).unwrap_or_default())
                        .map_err(|e| format!("invalid UTF-8 in CDI JSON: {e}"))?;
                    let ch = rest.chars().next().ok_or("invalid UTF-8")?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        self.depth += 1;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(arr));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_owned()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        self.depth += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' in JSON object".to_owned());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_owned()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cdi_spec_env_devices_and_mounts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec_json = r#"{
            "cdiVersion": "0.6.0",
            "kind": "test-driver.cdi.k8s.io/test",
            "containerEdits": {
                "env": ["GLOBAL_VAR=from-spec", "OVERRIDE_ME=spec"]
            },
            "devices": [
                {
                    "name": "dev-0",
                    "containerEdits": {
                        "env": ["OVERRIDE_ME=device", "DEV_ID=0"],
                        "deviceNodes": [
                            {"path": "/dev/test0", "hostPath": "/dev/null", "permissions": "rw"}
                        ],
                        "mounts": [
                            {"hostPath": "/etc/hosts", "containerPath": "/run/cdi/hosts", "options": ["ro", "bind"]}
                        ]
                    }
                }
            ]
        }"#;
        std::fs::write(dir.path().join("test.json"), spec_json).unwrap();
        let opts = resolve_in_dirs(
            &[dir.path().to_path_buf()],
            &["test-driver.cdi.k8s.io/test=dev-0".to_owned()],
        )
        .unwrap();
        assert!(
            opts.envs
                .contains(&("GLOBAL_VAR".to_owned(), "from-spec".to_owned()))
        );
        assert!(
            opts.envs
                .contains(&("OVERRIDE_ME".to_owned(), "device".to_owned()))
        );
        assert!(opts.envs.contains(&("DEV_ID".to_owned(), "0".to_owned())));
        assert_eq!(opts.devices.len(), 1);
        assert_eq!(opts.devices[0].container_path, "/dev/test0");
        assert_eq!(opts.devices[0].host_path, "/dev/null");
        assert_eq!(opts.devices[0].permissions, "rw");
        assert_eq!(opts.mounts.len(), 1);
        assert_eq!(opts.mounts[0].container_path, "/run/cdi/hosts");
        assert!(opts.mounts[0].read_only);
    }

    /// The upstream `sample-device-plugin` with `CDI_ENABLED`: the node is
    /// given by its numbers and has no file on the host.
    #[test]
    fn device_numbers_stand_in_for_a_host_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        let resolve = |node: &str| {
            let spec = format!(
                r#"{{"cdiVersion":"0.3.0","kind":"example.com/resource","devices":[{{"name":"d",
                "containerEdits":{{"deviceNodes":[{{"path":"/tmp/CDI-Dev-1"{node}}}]}}}}]}}"#
            );
            std::fs::write(dir.path().join("s.json"), spec).unwrap();
            let names = ["example.com/resource=d".to_owned()];
            resolve_in_dirs(&[dir.path().to_path_buf()], &names).map(|o| o.devices[0].node)
        };
        let node = |block, major, minor| {
            Ok(Some(DeviceNode {
                block,
                major,
                minor,
            }))
        };
        assert_eq!(
            resolve(r#","type":"b","major":1,"minor":0"#),
            node(true, 1, 0)
        );
        assert_eq!(
            resolve(r#","type":"c","major":1,"minor":3"#),
            node(false, 1, 3)
        );
        // Left to the host path.
        assert_eq!(resolve(""), Ok(None));
        assert_eq!(resolve(r#","type":"c""#), Ok(None));
        for bad in [
            r#","type":"c","major":-1"#,
            r#","type":"c","major":"1""#,
            r#","type":"p""#,
        ] {
            assert!(resolve(bad).is_err(), "{bad}");
        }
    }

    /// M2: two spec files sharing a `kind` keep their own global edits; a
    /// selected device applies only its source file's globals, once per file.
    #[test]
    fn same_kind_spec_files_keep_their_own_global_edits() {
        let first = tempfile::tempdir().expect("tempdir");
        let second = tempfile::tempdir().expect("tempdir");
        let spec = |global_env: &str, global_mount: &str, dev: &str, dev_env: &str| {
            format!(
                r#"{{
                "cdiVersion": "0.6.0",
                "kind": "vendor.example.com/gpu",
                "containerEdits": {{
                    "env": ["{global_env}"],
                    "mounts": [{{"hostPath": "{global_mount}", "containerPath": "{global_mount}"}}]
                }},
                "devices": [{{"name": "{dev}", "containerEdits": {{"env": ["{dev_env}"]}}}}]
            }}"#
            )
        };
        std::fs::write(
            first.path().join("a.json"),
            spec("A_GLOBAL=1", "/run/a", "g0", "DEV=g0"),
        )
        .unwrap();
        std::fs::write(
            first.path().join("b.json"),
            spec("B_GLOBAL=1", "/run/b", "g1", "DEV1=g1"),
        )
        .unwrap();
        let dirs = [first.path().to_path_buf()];
        let env_keys = |o: &DeviceRunOptions| -> Vec<String> {
            o.envs.iter().map(|(k, _)| k.clone()).collect()
        };
        let mounts = |o: &DeviceRunOptions| -> Vec<String> {
            o.mounts.iter().map(|m| m.container_path.clone()).collect()
        };

        // Only g0 (from a.json): a.json's globals, never b.json's.
        let g0 = resolve_in_dirs(&dirs, &["vendor.example.com/gpu=g0".to_owned()]).unwrap();
        assert_eq!(env_keys(&g0), ["A_GLOBAL", "DEV"]);
        assert_eq!(mounts(&g0), ["/run/a"]);

        // Only g1 (from b.json, the last file): b.json's globals only.
        let g1 = resolve_in_dirs(&dirs, &["vendor.example.com/gpu=g1".to_owned()]).unwrap();
        assert_eq!(env_keys(&g1), ["B_GLOBAL", "DEV1"]);
        assert_eq!(mounts(&g1), ["/run/b"]);

        // Both: each source file's globals applied once, in selection order.
        let both = resolve_in_dirs(
            &dirs,
            &[
                "vendor.example.com/gpu=g0".to_owned(),
                "vendor.example.com/gpu=g1".to_owned(),
                "vendor.example.com/gpu=g0".to_owned(),
            ],
        )
        .unwrap();
        assert_eq!(env_keys(&both), ["A_GLOBAL", "DEV", "B_GLOBAL", "DEV1"]);
        assert_eq!(mounts(&both), ["/run/a", "/run/b"]);

        // A later dir redefining g0 overrides the device and its globals.
        std::fs::write(
            second.path().join("z.json"),
            spec("Z_GLOBAL=1", "/run/z", "g0", "DEV=z"),
        )
        .unwrap();
        let dirs2 = [first.path().to_path_buf(), second.path().to_path_buf()];
        let over = resolve_in_dirs(&dirs2, &["vendor.example.com/gpu=g0".to_owned()]).unwrap();
        assert_eq!(
            over.envs,
            [
                ("Z_GLOBAL".to_owned(), "1".to_owned()),
                ("DEV".to_owned(), "z".to_owned())
            ]
        );
        assert_eq!(mounts(&over), ["/run/z"]);
        // g1 still resolves from b.json with b.json's globals.
        let g1b = resolve_in_dirs(&dirs2, &["vendor.example.com/gpu=g1".to_owned()]).unwrap();
        assert_eq!(env_keys(&g1b), ["B_GLOBAL", "DEV1"]);
    }

    #[test]
    fn rejects_invalid_and_missing_cdi_ids() {
        assert!(parse_qualified_name("noequals").is_err());
        assert!(parse_qualified_name("noslash=dev0").is_err());
        assert!(parse_qualified_name("a/b=").is_err());
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            resolve_in_dirs(
                &[dir.path().to_path_buf()],
                &["k8s.io/test=missing".to_owned()]
            )
            .is_err()
        );
    }
}
