//! The checked-in schema IR (`rustkube.apigen.ir/v1`) written by
//! `tools/apigen-ir` and read here, fully offline.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use super::{ApigenError, sha256};

/// IR schema identifier this generator understands.
pub const IR_SCHEMA: &str = "rustkube.apigen.ir/v1";

/// `index.json`: provenance and per-group digests.
#[derive(Clone, Debug, Deserialize)]
pub struct IrIndex {
    /// Must equal [`IR_SCHEMA`].
    pub schema: String,
    /// Kubernetes release, e.g. `v1.37.3`.
    pub kubernetes: String,
    /// Pinned Go modules the IR was reflected from.
    pub modules: Vec<IrModule>,
    /// Upstream OpenAPI v3 documents the IR was cross-checked against.
    pub openapi_v3: Vec<IrDigest>,
    /// Registry of hand-written (custom-marshaled) well-known types.
    pub well_known: Vec<IrWellKnown>,
    /// Group files, in generation order.
    pub groups: Vec<IrGroupRef>,
}

/// One pinned Go module.
#[derive(Clone, Debug, Deserialize)]
pub struct IrModule {
    /// Module path.
    pub path: String,
    /// Module version.
    pub version: String,
    /// go.sum `h1:` hash.
    pub sum: String,
}

/// File name + SHA-256.
#[derive(Clone, Debug, Deserialize)]
pub struct IrDigest {
    /// File name.
    pub file: String,
    /// Lower-case hex SHA-256.
    pub sha256: String,
}

/// A well-known type with a hand-written codec.
#[derive(Clone, Debug, Deserialize)]
pub struct IrWellKnown {
    /// IR kind (`time`, `quantity`, ...).
    pub kind: String,
    /// Go type.
    pub go: String,
    /// Protobuf message, if any.
    #[serde(default)]
    pub proto: String,
    /// JSON wire form.
    pub json: String,
    /// Detected custom marshaling methods.
    pub methods: Vec<String>,
}

/// Reference from the index to one group file.
#[derive(Clone, Debug, Deserialize)]
pub struct IrGroupRef {
    /// Group key, e.g. `core/v1`.
    pub key: String,
    /// File name in the IR directory.
    pub file: String,
    /// SHA-256 of the file bytes.
    pub sha256: String,
    /// Message count (informational).
    pub messages: usize,
    /// Field count (informational).
    pub fields: usize,
}

/// One API group version.
#[derive(Clone, Debug, Deserialize)]
pub struct IrGroup {
    /// Must equal [`IR_SCHEMA`].
    pub schema: String,
    /// Group key (`core/v1`).
    pub key: String,
    /// API group (`""` for legacy core).
    pub group: String,
    /// API version.
    pub version: String,
    /// Go import path.
    pub go_package: String,
    /// Protobuf package.
    #[serde(default)]
    pub proto_package: String,
    /// Messages sorted by name.
    pub messages: Vec<IrMsg>,
    /// Served kinds.
    pub kinds: Vec<IrKind>,
    /// Defaulting rules.
    pub defaults: Vec<IrDefault>,
}

/// One message (Go struct).
#[derive(Clone, Debug, Deserialize)]
pub struct IrMsg {
    /// Go type name.
    pub name: String,
    /// Embeds `TypeMeta` inline (top-level object).
    #[serde(default)]
    pub object: bool,
    /// No protobuf form.
    #[serde(default)]
    pub json_only: bool,
    /// Polymorphic JSON union encoding (`schema_or_bool`, `schema_or_array`,
    /// `schema_or_string_array` in `apiextensions/v1`).
    #[serde(default)]
    pub json_union: String,
    /// `+structType` marker.
    #[serde(default)]
    pub struct_type: String,
    /// Custom marshaling methods (must be empty).
    #[serde(default)]
    pub custom: Vec<String>,
    /// Fields in Go declaration order.
    pub fields: Vec<IrField>,
}

/// Field type: container shape plus element kind.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct IrType {
    /// `value | ptr | list | map | map_list`.
    pub shape: String,
    /// Element kind.
    pub kind: String,
    /// `<group key>.<Name>` for kind `msg`.
    #[serde(default)]
    pub msg: String,
}

/// One field.
#[derive(Clone, Debug, Deserialize)]
pub struct IrField {
    /// Go field name.
    pub go: String,
    /// JSON member name (empty for inline).
    #[serde(default)]
    pub json: String,
    /// Protobuf tag (0 = JSON-only).
    #[serde(default)]
    pub tag: u32,
    /// Protobuf field name.
    #[serde(default)]
    pub proto_name: String,
    /// Type.
    #[serde(rename = "type")]
    pub ty: IrType,
    /// Go type spelling (docs).
    pub go_type: String,
    /// `omitempty`.
    #[serde(default)]
    pub omit_empty: bool,
    /// `omitzero`.
    #[serde(default)]
    pub omit_zero: bool,
    /// Inline (flattened) struct.
    #[serde(default)]
    pub inline: bool,
    /// Go nil and empty are observably different (`Option<_>` storage).
    #[serde(default)]
    pub nullable: bool,
    /// The map value is a slice (`[]byte`, `[]string`): `null` and `""` /
    /// `[]` members differ (`Option<_>` value storage).
    #[serde(default)]
    pub nullable_value: bool,
    /// Named list wrapped in a `{ repeated items = 1 }` protobuf message.
    #[serde(default)]
    pub proto_wrapped: bool,
    /// `+optional`.
    #[serde(default)]
    pub optional: bool,
    /// `patchStrategy`.
    #[serde(default)]
    pub patch_strategy: String,
    /// `patchMergeKey`.
    #[serde(default)]
    pub patch_merge_key: String,
    /// `+listType`.
    #[serde(default)]
    pub list_type: String,
    /// `+listMapKey`s.
    #[serde(default)]
    pub list_map_keys: Vec<String>,
    /// `+mapType` / field-level `+structType`.
    #[serde(default)]
    pub map_type: String,
}

impl IrField {
    /// Name used by defaults to address the field (JSON name, Go name if inline).
    pub fn key(&self) -> &str {
        if self.inline { &self.go } else { &self.json }
    }
}

/// One served kind.
#[derive(Clone, Debug, Deserialize)]
pub struct IrKind {
    /// Kind.
    pub kind: String,
    /// Message ref.
    pub msg: String,
    /// List kind.
    #[serde(default)]
    pub list_kind: String,
    /// List message ref.
    #[serde(default)]
    pub list_msg: String,
    /// Resource plural.
    pub plural: String,
    /// Resource singular.
    pub singular: String,
    /// Namespace-scoped.
    pub namespaced: bool,
    /// Short names.
    pub short_names: Vec<String>,
    /// Categories.
    pub categories: Vec<String>,
    /// Subresources.
    pub subresources: Vec<String>,
}

/// One defaulting rule.
#[derive(Clone, Debug, Deserialize)]
pub struct IrDefault {
    /// Message ref.
    pub msg: String,
    /// Field key.
    pub field: String,
    /// Root object ref (empty = everywhere).
    #[serde(default)]
    pub root: String,
    /// Operation.
    pub op: String,
    /// JSON literal.
    #[serde(default)]
    pub value: String,
    /// `marker | set_defaults`.
    pub source: String,
    /// Upstream function.
    pub func: String,
    /// Computed rule name.
    #[serde(default)]
    pub rule: String,
    /// Feature-gate condition: comma-separated gate names, each optionally
    /// negated with `!` (`PodLevelResources,!PodLevelResourcesFixDefaulting`).
    #[serde(default)]
    pub gate: String,
}

/// The whole IR: index plus groups (in index order) and their file digests.
#[derive(Clone, Debug)]
pub struct Ir {
    /// `index.json`.
    pub index: IrIndex,
    /// SHA-256 of `index.json` bytes.
    pub index_sha256: String,
    /// Groups in generation order.
    pub groups: Vec<IrGroup>,
}

fn read(path: &Path) -> Result<Vec<u8>, ApigenError> {
    fs::read(path).map_err(|e| ApigenError::Io {
        path: path.display().to_string(),
        msg: e.to_string(),
    })
}

fn parse<T: for<'de> Deserialize<'de>>(path: &Path, bytes: &[u8]) -> Result<T, ApigenError> {
    serde_json::from_slice(bytes).map_err(|e| ApigenError::Json {
        path: path.display().to_string(),
        msg: e.to_string(),
    })
}

/// Validates an `index.json` group file name: one plain `*.json` file name
/// inside the IR directory (no separator, no `..`, not `index.json`).
pub fn safe_group_file(file: &str) -> Result<(), String> {
    let plain = !file.is_empty()
        && file != "."
        && file != ".."
        && !file.contains('/')
        && !file.contains('\\')
        && !file.chars().any(char::is_control);
    if !plain || !file.ends_with(".json") || file == "index.json" {
        return Err(format!(
            "group file {file:?} must be a plain `<name>.json` file name inside the IR \
             directory (not index.json)"
        ));
    }
    Ok(())
}

impl Ir {
    /// Loads `index.json` and every group file from the repository-relative
    /// IR directory `rel` under `root`, verifying each group's SHA-256
    /// against the index (a hand-edited or partially refreshed IR is
    /// rejected). Group file names must be plain file names, unique, and no
    /// path component (directory or file) may be a symlink.
    pub fn load(root: &Path, rel: &str) -> Result<Self, ApigenError> {
        let dir = root.join(rel);
        let index_rel = format!("{rel}/index.json");
        super::ensure_no_symlink(root, &index_rel)?;
        let index_path = dir.join("index.json");
        let index_bytes = read(&index_path)?;
        let index: IrIndex = parse(&index_path, &index_bytes)?;
        if index.schema != IR_SCHEMA {
            return Err(ApigenError::Ir(format!(
                "{}: schema {:?}, this generator reads {IR_SCHEMA:?}",
                index_path.display(),
                index.schema
            )));
        }
        let mut files = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut groups = Vec::with_capacity(index.groups.len());
        for g in &index.groups {
            safe_group_file(&g.file)
                .map_err(|m| ApigenError::Ir(format!("{}: {m}", index_path.display())))?;
            if !files.insert(g.file.as_str()) || !keys.insert(g.key.as_str()) {
                return Err(ApigenError::Ir(format!(
                    "{}: group {} / file {} listed twice",
                    index_path.display(),
                    g.key,
                    g.file
                )));
            }
            super::ensure_no_symlink(root, &format!("{rel}/{}", g.file))?;
            let path = dir.join(&g.file);
            let bytes = read(&path)?;
            let actual = sha256::hex(&bytes);
            if actual != g.sha256 {
                return Err(ApigenError::IrDigest {
                    file: path.display().to_string(),
                    expected: g.sha256.clone(),
                    actual,
                });
            }
            let group: IrGroup = parse(&path, &bytes)?;
            if group.schema != IR_SCHEMA || group.key != g.key {
                return Err(ApigenError::Ir(format!(
                    "{}: schema/key {:?}/{:?} does not match index entry {:?}",
                    path.display(),
                    group.schema,
                    group.key,
                    g.key
                )));
            }
            groups.push(group);
        }
        Ok(Self {
            index_sha256: sha256::hex(&index_bytes),
            index,
            groups,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::safe_group_file;

    #[test]
    fn group_file_names_are_confined() {
        assert!(safe_group_file("core_v1.json").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "index.json",
            "../x.json",
            "/etc/x.json",
            "a/b.json",
            "x.txt",
            "a\\b.json",
            "a\nb.json",
        ] {
            assert!(safe_group_file(bad).is_err(), "{bad:?} accepted");
        }
    }
}
