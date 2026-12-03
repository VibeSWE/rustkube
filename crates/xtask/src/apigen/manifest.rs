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
    /// Reads and validates the manifest.
    pub fn load(path: &Path) -> Result<Self, ApigenError> {
        let bytes = fs::read(path).map_err(|e| ApigenError::Io {
            path: path.display().to_string(),
            msg: e.to_string(),
        })?;
        let m: Self = serde_json::from_slice(&bytes).map_err(|e| ApigenError::Json {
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
