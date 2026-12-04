//! `apigen/manifest.json`: which IR to read and which crate (output
//! directory) each API group is generated into.

use std::fs;
use std::path::Path;

use serde::Deserialize;

use super::ApigenError;

/// Default manifest location, relative to the repository root.
pub const DEFAULT_MANIFEST: &str = "apigen/manifest.json";

/// Generator configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// IR directory, relative to the repository root.
    pub ir: String,
    /// Output crates, dependencies first.
    pub crates: Vec<CrateSpec>,
}

/// One generated crate (one output directory).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrateSpec {
    /// Cargo package name (`rk-api-meta`).
    pub name: String,
    /// Output directory owned by the generator, relative to the repository
    /// root. Files in it that the generator does not produce are removed on
    /// `apigen` and reported as unexpected by `apigen --check`.
    pub out_dir: String,
    /// Rust path of the generated module as seen from dependent crates
    /// (`rk_api_meta::generated`).
    pub rust_path: String,
    /// Emit the shared descriptor contract (`schema.rs`) into this crate.
    #[serde(default)]
    pub schema_module: bool,
    /// Rust path of the `schema` module from inside a group module.
    pub schema_path: String,
    /// Rust path of the hand-written well-known types (`Time`, `Quantity`,
    /// ...) from inside a group module.
    pub wellknown_path: String,
    /// Generated crates this one depends on.
    #[serde(default)]
    pub deps: Vec<String>,
    /// IR group keys generated into this crate, in IR order.
    pub groups: Vec<String>,
}

/// Normalises a repository-relative path and rejects anything that could
/// escape (or alias) the directory it is relative to.
///
/// Accepted: one or more plain components separated by `/` (`.` components
/// and repeated or trailing `/` are dropped, so `a/./b/` is `a/b`). Rejected:
/// empty or `.`-only paths, absolute paths, any `..` component, backslashes,
/// NUL and other control characters. The returned canonical form is what
/// duplicate / overlap checks compare.
pub fn safe_rel_path(what: &str, raw: &str) -> Result<String, String> {
    if raw.starts_with('/') {
        return Err(format!("{what} {raw:?} is absolute"));
    }
    if raw.chars().any(|c| c == '\\' || c.is_control()) {
        return Err(format!(
            "{what} {raw:?} contains a backslash or control character"
        ));
    }
    let mut parts = Vec::new();
    for c in raw.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(format!("{what} {raw:?} contains `..`")),
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        return Err(format!(
            "{what} {raw:?} names the repository root itself, not a directory inside it"
        ));
    }
    Ok(parts.join("/"))
}

/// Validates a manifest crate (Cargo package) name before it is used in any
/// path join (`--measure` writes `<measure dir>/<name>/Cargo.toml`).
///
/// Accepted: `^[a-z][a-z0-9_-]*$`, at most 64 bytes. Everything else is
/// rejected, in particular empty names, `/`, `\`, `..`, `.`, upper case,
/// whitespace and control characters, so a name is always exactly one plain
/// path component that cannot escape or alias its parent directory.
pub fn validate_crate_name(name: &str) -> Result<(), String> {
    const MAX: usize = 64;
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("crate name is empty".into());
    };
    if name.len() > MAX {
        return Err(format!("crate name {name:?} is longer than {MAX} bytes"));
    }
    if !first.is_ascii_lowercase() {
        return Err(format!(
            "crate name {name:?} must start with a lowercase ASCII letter"
        ));
    }
    if let Some(bad) = chars.find(|&c| !matches!(c, 'a'..='z' | '0'..='9' | '_' | '-')) {
        return Err(format!(
            "crate name {name:?} contains {bad:?}; only [a-z0-9_-] is allowed (no path \
             separators, `..` or control characters)"
        ));
    }
    Ok(())
}

/// True when `a` and `b` (canonical, see [`safe_rel_path`]) are equal or one
/// is an ancestor directory of the other.
pub fn paths_overlap(a: &str, b: &str) -> bool {
    let nested = |outer: &str, inner: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    nested(a, b) || nested(b, a)
}

impl Manifest {
    /// Reads and validates the manifest at `rel` below the repository `root`.
    ///
    /// `rel` must be a plain repository-relative path (see [`safe_rel_path`]),
    /// and neither the manifest nor any directory between `root` and it may
    /// be a symbolic link: a symlinked `apigen/manifest.json` could point the
    /// generator's output directories anywhere. The file must be a regular
    /// file.
    pub fn load(root: &Path, rel: &Path) -> Result<Self, ApigenError> {
        let rel_s = rel.to_str().ok_or_else(|| {
            ApigenError::Manifest(format!("manifest path {} is not UTF-8", rel.display()))
        })?;
        let rel_s = safe_rel_path("manifest path", rel_s).map_err(ApigenError::Manifest)?;
        let path = root.join(&rel_s);
        if !super::ensure_no_symlink(root, &rel_s)? {
            return Err(ApigenError::Io {
                path: path.display().to_string(),
                msg: "manifest not found".into(),
            });
        }
        let md = fs::symlink_metadata(&path).map_err(|e| ApigenError::Io {
            path: path.display().to_string(),
            msg: e.to_string(),
        })?;
        if md.file_type().is_symlink() {
            return Err(ApigenError::Symlink(rel_s));
        }
        if !md.is_file() {
            return Err(ApigenError::Manifest(format!(
                "{rel_s} is not a regular file"
            )));
        }
        Self::parse(
            &path,
            &fs::read(&path).map_err(|e| ApigenError::Io {
                path: path.display().to_string(),
                msg: e.to_string(),
            })?,
        )
    }

    /// Parses and validates manifest JSON (`path` is only used in errors).
    pub fn parse(path: &Path, bytes: &[u8]) -> Result<Self, ApigenError> {
        let m: Self = serde_json::from_slice(bytes).map_err(|e| ApigenError::Json {
            path: path.display().to_string(),
            msg: e.to_string(),
        })?;
        m.validate()?;
        Ok(m)
    }

    /// Canonical IR directory (validated).
    pub fn ir_dir(&self) -> Result<String, ApigenError> {
        safe_rel_path("ir", &self.ir).map_err(ApigenError::Manifest)
    }

    /// Structural checks that do not need the IR: safe, pairwise disjoint
    /// output directories (none equal to, inside or containing another or the
    /// IR directory), unique crate names and dependencies listed first.
    pub fn validate(&self) -> Result<(), ApigenError> {
        let bad = |msg: String| Err(ApigenError::Manifest(msg));
        let ir = self.ir_dir()?;
        if self.crates.iter().filter(|c| c.schema_module).count() != 1 {
            return bad("exactly one crate must set schema_module".into());
        }
        // Names first, before any of them reaches a path join.
        for c in &self.crates {
            validate_crate_name(&c.name).map_err(ApigenError::Manifest)?;
            for d in &c.deps {
                validate_crate_name(d)
                    .map_err(|e| ApigenError::Manifest(format!("{}: dependency: {e}", c.name)))?;
            }
        }
        let mut outs: Vec<(String, &str)> = Vec::with_capacity(self.crates.len());
        for (i, c) in self.crates.iter().enumerate() {
            let out = safe_rel_path(&format!("{}: out_dir", c.name), &c.out_dir)
                .map_err(ApigenError::Manifest)?;
            if paths_overlap(&out, &ir) {
                return bad(format!(
                    "{}: out_dir {out:?} overlaps the IR directory {ir:?}",
                    c.name
                ));
            }
            for (prev, name) in &outs {
                if paths_overlap(prev, &out) {
                    return bad(format!(
                        "crates {name} and {}: output directories {prev:?} and {out:?} are \
                         equal or nested (each crate must own a disjoint directory)",
                        c.name
                    ));
                }
            }
            outs.push((out, c.name.as_str()));
            for (j, other) in self.crates.iter().enumerate() {
                if i != j && other.name == c.name {
                    return bad(format!("crates {} and {} collide", c.name, other.name));
                }
            }
            for d in &c.deps {
                let Some(pos) = self.crates.iter().position(|o| &o.name == d) else {
                    return bad(format!("{}: unknown dependency {d}", c.name));
                };
                if pos >= i {
                    return bad(format!(
                        "{}: dependency {d} must be listed before it",
                        c.name
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, out_dir: &str) -> CrateSpec {
        CrateSpec {
            name: name.into(),
            out_dir: out_dir.into(),
            rust_path: format!("{}::generated", name.replace('-', "_")),
            schema_module: false,
            schema_path: "super::schema".into(),
            wellknown_path: "crate::wellknown".into(),
            deps: Vec::new(),
            groups: Vec::new(),
        }
    }

    fn manifest(dirs: &[&str]) -> Manifest {
        let mut crates: Vec<CrateSpec> = dirs
            .iter()
            .enumerate()
            .map(|(i, d)| spec(&format!("c{i}"), d))
            .collect();
        if let Some(c) = crates.first_mut() {
            c.schema_module = true;
        }
        Manifest {
            ir: "apigen/ir/v1".into(),
            crates,
        }
    }

    #[test]
    fn safe_rel_path_normalises_and_rejects() {
        assert_eq!(safe_rel_path("p", "a/./b/").as_deref(), Ok("a/b"));
        assert_eq!(safe_rel_path("p", "a//b").as_deref(), Ok("a/b"));
        for bad in [
            "", ".", "./", "/", "..", "../x", "a/../b", "a/..", "/abs", "a\\b", "a\nb", "././",
        ] {
            assert!(safe_rel_path("p", bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn crate_names_are_strict_cargo_identifiers() {
        for good in ["rk-api-meta", "a", "a_b", "a1-2"] {
            assert!(validate_crate_name(good).is_ok(), "{good:?} rejected");
        }
        for bad in [
            "",
            "../escape",
            "..",
            ".",
            "a/b",
            "a\\b",
            "/abs",
            "A",
            "1a",
            "-a",
            "_a",
            "a b",
            "a\nb",
            "a\0b",
            "a.b",
            "rk-api-\u{e9}",
        ] {
            assert!(validate_crate_name(bad).is_err(), "{bad:?} accepted");
        }
        assert!(validate_crate_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn rejects_invalid_crate_and_dependency_names() {
        for bad in ["../escape", "a/b", "..", ""] {
            let mut m = manifest(&["out"]);
            if let Some(c) = m.crates.first_mut() {
                c.name = bad.into();
            }
            let r = m.validate();
            assert!(
                matches!(&r, Err(ApigenError::Manifest(msg)) if msg.contains("crate name")),
                "{bad:?}: {r:?}"
            );
            let mut m = manifest(&["out", "out2"]);
            if let Some(c) = m.crates.get_mut(1) {
                c.deps = vec![bad.into()];
            }
            let r = m.validate();
            assert!(
                matches!(&r, Err(ApigenError::Manifest(msg)) if msg.contains("crate name")),
                "dep {bad:?}: {r:?}"
            );
        }
    }

    fn temp_root(label: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "apigen-manifest-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("apigen")).expect("mkdir");
        d
    }

    const MINIMAL: &str = r#"{"ir":"apigen/ir/v1","crates":[{"name":"rk-api-meta",
        "out_dir":"apigen/out/rk-api-meta","rust_path":"rk_api_meta::generated",
        "schema_module":true,"schema_path":"super::schema",
        "wellknown_path":"crate::wellknown","groups":[]}]}"#;

    #[test]
    fn load_reads_a_regular_manifest() {
        let root = temp_root("ok");
        fs::write(root.join("apigen/manifest.json"), MINIMAL).expect("write");
        let r = Manifest::load(&root, Path::new("apigen/manifest.json"));
        assert!(r.is_ok(), "{r:?}");
        for bad in ["../manifest.json", "/etc/passwd", ""] {
            let r = Manifest::load(&root, Path::new(bad));
            assert!(matches!(r, Err(ApigenError::Manifest(_))), "{bad:?}: {r:?}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_symlinked_manifest_and_parent() {
        use std::os::unix::fs::symlink;
        // apigen/manifest.json -> a manifest outside the repository.
        let root = temp_root("symfile");
        let outside = temp_root("symfile-target");
        let target = outside.join("apigen/manifest.json");
        fs::write(&target, MINIMAL).expect("write");
        symlink(&target, root.join("apigen/manifest.json")).expect("symlink");
        let r = Manifest::load(&root, Path::new("apigen/manifest.json"));
        assert!(
            matches!(&r, Err(ApigenError::Symlink(p)) if p == "apigen/manifest.json"),
            "{r:?}"
        );
        // apigen/ -> a directory outside the repository.
        let root2 = temp_root("symdir");
        fs::remove_dir_all(root2.join("apigen")).expect("rm");
        symlink(outside.join("apigen"), root2.join("apigen")).expect("symlink");
        let r = Manifest::load(&root2, Path::new("apigen/manifest.json"));
        assert!(
            matches!(&r, Err(ApigenError::Symlink(p)) if p == "apigen"),
            "{r:?}"
        );
        for d in [root, root2, outside] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn overlap_is_component_wise() {
        assert!(paths_overlap("a/b", "a/b"));
        assert!(paths_overlap("a", "a/b"));
        assert!(paths_overlap("a/b/c", "a/b"));
        assert!(!paths_overlap("a/b", "a/bc"));
        assert!(!paths_overlap("a/bc", "a/b"));
    }

    #[test]
    fn rejects_root_dot_and_escaping_out_dirs() {
        for bad in [".", "./", "", "..", "/tmp/x", "apigen/../..", "a/../../b"] {
            let r = manifest(&[bad]).validate();
            assert!(matches!(r, Err(ApigenError::Manifest(_))), "{bad:?}: {r:?}");
        }
    }

    #[test]
    fn rejects_duplicate_canonical_out_dirs() {
        for pair in [["a", "a/."], ["a", "a/"], ["a/b", "a//b"], ["a", "./a"]] {
            let r = manifest(&pair).validate();
            assert!(
                matches!(r, Err(ApigenError::Manifest(_))),
                "{pair:?}: {r:?}"
            );
        }
    }

    #[test]
    fn rejects_nested_out_dirs() {
        for pair in [
            ["apigen/out", "apigen/out/rk-api-core"],
            ["apigen/out/rk-api-core", "apigen/out"],
        ] {
            let r = manifest(&pair).validate();
            assert!(
                matches!(&r, Err(ApigenError::Manifest(m)) if m.contains("nested")),
                "{pair:?}: {r:?}"
            );
        }
        assert!(
            manifest(&["apigen/out/rk-api-core", "apigen/out/rk-api-core2"])
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn rejects_out_dir_overlapping_ir_and_bad_ir() {
        for out in ["apigen/ir", "apigen/ir/v1", "apigen/ir/v1/out", "apigen"] {
            let r = manifest(&[out]).validate();
            assert!(matches!(r, Err(ApigenError::Manifest(_))), "{out:?}: {r:?}");
        }
        for ir in ["", ".", "../ir", "/ir", "ir/../.."] {
            let mut m = manifest(&["out"]);
            m.ir = ir.into();
            assert!(m.validate().is_err(), "ir {ir:?} accepted");
        }
    }
}
