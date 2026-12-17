//! Crate-root lint attribute and exact-file `unsafe_code` allowlist checks for `dep-lint`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::dep_lint::{
    Package, RuleId, UNSAFE_CODE_SRC_ALLOWLIST, Violation, classify_tier,
    is_designated_hot_kernel_crate, is_shipped_crate, is_unsafe_code_file_allowlisted,
    is_unsafe_code_src_allowlisted,
};
use crate::perf_lint::{find_inner_lint_attrs, find_non_test_unsafe_allow_lines};

/// Checks exact-file `unsafe_code` allowlists across `src/**/*.rs` and `build.rs`,
/// plus required crate-root `#![deny(clippy::indexing_slicing)]` (all hot kernels)
/// and `#![forbid(unsafe_code)]` (all non-allowlisted shipped crates).
pub(crate) fn check_crate_unsafe_and_root_attrs(
    pkg: &Package,
    crate_dir: &Path,
    enforce_root_attrs: bool,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    let hits_by_file = collect_unsafe_allows(crate_dir)?;
    let mut seen_files: BTreeSet<String> = BTreeSet::new();

    for (rel_path, lines) in &hits_by_file {
        seen_files.insert(rel_path.clone());
        if !is_unsafe_code_file_allowlisted(&pkg.name, rel_path) {
            let locs: Vec<String> = lines.iter().map(|l| format!("{rel_path}:{l}")).collect();
            violations.push(Violation {
                rule: RuleId::UnsafeCodeNotAllowlisted,
                crate_name: pkg.name.clone(),
                message: format!(
                    "production code enables `unsafe_code` at {} without an exact-file entry in `dep_lint::UNSAFE_CODE_SRC_ALLOWLIST`",
                    locs.join(", ")
                ),
                path: Vec::new(),
            });
        }
    }

    for &(krate, allowed_rel, _reason) in UNSAFE_CODE_SRC_ALLOWLIST {
        if krate == pkg.name && !seen_files.contains(allowed_rel) {
            violations.push(Violation {
                rule: RuleId::UnsafeCodeNotAllowlisted,
                crate_name: pkg.name.clone(),
                message: format!(
                    "crate `{}` allowlists `{allowed_rel}` in `dep_lint::UNSAFE_CODE_SRC_ALLOWLIST` but that file no longer allows `unsafe_code`; remove the stale allowlist entry",
                    pkg.name
                ),
                path: Vec::new(),
            });
        }
    }

    if !enforce_root_attrs {
        return Ok(());
    }

    let roots = collect_crate_root_files(crate_dir)?;
    let is_hot = is_designated_hot_kernel_crate(&pkg.name);
    let tier = classify_tier(&pkg.name);
    let is_shipped = is_shipped_crate(&pkg.name, tier);
    let requires_deny_indexing = is_hot || is_shipped;
    let requires_forbid_unsafe = is_shipped && !is_unsafe_code_src_allowlisted(&pkg.name);

    if !requires_deny_indexing && !requires_forbid_unsafe {
        return Ok(());
    }

    for (rel_path, abs_path) in roots {
        let raw = fs::read_to_string(&abs_path)
            .map_err(|err| format!("failed to read `{}`: {err}", abs_path.display()))?;
        let (has_forbid_unsafe, has_deny_indexing) = find_inner_lint_attrs(&raw);
        if requires_deny_indexing && !has_deny_indexing {
            violations.push(Violation {
                rule: RuleId::HotCrateMissingIndexingDeny,
                crate_name: pkg.name.clone(),
                message: format!(
                    "shipped crate `{}` crate root `{rel_path}` must declare `#![deny(clippy::indexing_slicing)]`",
                    pkg.name
                ),
                path: Vec::new(),
            });
        }
        if requires_forbid_unsafe && !has_forbid_unsafe {
            violations.push(Violation {
                rule: RuleId::ShippedCrateMissingForbidUnsafe,
                crate_name: pkg.name.clone(),
                message: format!(
                    "non-allowlisted shipped crate `{}` crate root `{rel_path}` must declare `#![forbid(unsafe_code)]`",
                    pkg.name
                ),
                path: Vec::new(),
            });
        }
    }
    Ok(())
}

/// Scans `src/**/*.rs` and top-level `build.rs` for non-test `allow(unsafe_code)` /
/// `expect(unsafe_code)` attributes, returning a map from crate-relative path
/// (with `/` separators) to 1-based line numbers.
pub(crate) fn collect_unsafe_allows(
    crate_dir: &Path,
) -> Result<BTreeMap<String, Vec<usize>>, String> {
    let mut files = Vec::new();
    let src_dir = crate_dir.join("src");
    if src_dir.is_dir() {
        collect_rs_files_recursive(&src_dir, &mut files)?;
    }
    let build_rs = crate_dir.join("build.rs");
    if build_rs.is_file() {
        files.push(build_rs);
    }
    files.sort();

    let mut out = BTreeMap::new();
    for file in files {
        let raw = fs::read_to_string(&file)
            .map_err(|err| format!("failed to read `{}`: {err}", file.display()))?;
        let lines = find_non_test_unsafe_allow_lines(&raw);
        if !lines.is_empty() {
            let rel = file
                .strip_prefix(crate_dir)
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, lines);
        }
    }
    Ok(out)
}

fn collect_crate_root_files(crate_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut roots = Vec::new();
    for rel in ["src/lib.rs", "src/main.rs"] {
        let p = crate_dir.join(rel);
        if p.is_file() {
            roots.push((rel.to_owned(), p));
        }
    }
    let bin_dir = crate_dir.join("src").join("bin");
    if bin_dir.is_dir() {
        let entries = fs::read_dir(&bin_dir)
            .map_err(|err| format!("failed to read `{}`: {err}", bin_dir.display()))?;
        for entry in entries {
            let entry = entry
                .map_err(|err| format!("failed to read entry in `{}`: {err}", bin_dir.display()))?;
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let rel = path
                    .strip_prefix(crate_dir)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                roots.push((rel, path));
            }
        }
    }
    roots.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(roots)
}

fn collect_rs_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory `{}`: {err}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to read entry in `{}`: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files_recursive(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    use super::*;
    use crate::dep_lint::{
        CargoMetadata, CrateTier, DepKindInfo, NodeDep, Package, Resolve, ResolveNode, RuleId,
        check_metadata_with_hot_crates, is_shipped_crate,
    };

    #[test]
    fn hot_crate_cold_dep_checks_tier2_rk_scheduler_core() {
        let mut pkgs = Vec::new();
        let mut nodes = Vec::new();
        for (name, deps) in [("tokio", &[][..]), ("rk-scheduler-core", &["tokio"][..])] {
            let id = format!("{name} 0.1.0");
            pkgs.push(Package {
                id: id.clone(),
                name: name.to_owned(),
                dependencies: Vec::new(),
                features: BTreeMap::new(),
                manifest_path: None,
            });
            nodes.push(ResolveNode {
                id,
                dependencies: deps.iter().map(|d| format!("{d} 0.1.0")).collect(),
                deps: deps
                    .iter()
                    .map(|d| NodeDep {
                        pkg: format!("{d} 0.1.0"),
                        dep_kinds: vec![DepKindInfo { kind: None }],
                    })
                    .collect(),
                features: Vec::new(),
            });
        }
        let meta = CargoMetadata {
            packages: pkgs,
            workspace_members: vec!["rk-scheduler-core 0.1.0".to_owned()],
            resolve: Some(Resolve { nodes }),
            workspace_root: None,
        };
        let hot = BTreeSet::from(["rk-scheduler-core".to_owned()]);
        let rep = check_metadata_with_hot_crates(&meta, Some(&hot)).expect("check_metadata");
        assert!(
            rep.violations
                .iter()
                .any(|v| v.rule == RuleId::HotCrateColdDep && v.crate_name == "rk-scheduler-core"),
            "expected HotCrateColdDep on Tier-2 rk-scheduler-core, got {:?}",
            rep.violations
        );
    }

    #[test]
    fn is_shipped_crate_uses_explicit_phase0_allowlist() {
        assert!(!is_shipped_crate("rk-raft-spike", CrateTier::Tier1));
        assert!(!is_shipped_crate("rk-runtime-spike", CrateTier::Tier1));
        // Arbitrary `-spike` suffix MUST NOT bypass shipped-crate checks.
        assert!(is_shipped_crate("rk-evil-spike", CrateTier::Tier1));
    }

    #[test]
    fn unsafe_allowlist_requires_exact_file_and_scans_build_rs_and_root_attrs() {
        let dir =
            std::env::temp_dir().join(format!("rk-dep-lint-attrs-test-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));

        // 1. Allowlisted crate `rk-lb` adding unsafe in a second file + build.rs must fail.
        let lb_dir = dir.join("rk-lb");
        fs::create_dir_all(lb_dir.join("src")).unwrap();
        fs::write(lb_dir.join("src/sys.rs"), "#![allow(unsafe_code)]\n").unwrap();
        fs::write(
            lb_dir.join("src/other.rs"),
            "#[allow(unsafe_code)]\nfn x() {}\n",
        )
        .unwrap();
        fs::write(
            lb_dir.join("build.rs"),
            "#[allow(unsafe_code)]\nfn main() {}\n",
        )
        .unwrap();
        let lb_pkg = Package {
            id: "rk-lb 0.1.0".to_owned(),
            name: "rk-lb".to_owned(),
            dependencies: Vec::new(),
            features: BTreeMap::new(),
            manifest_path: None,
        };
        let mut violations = Vec::new();
        check_crate_unsafe_and_root_attrs(&lb_pkg, &lb_dir, true, &mut violations).unwrap();
        let msgs: Vec<&str> = violations.iter().map(|v| v.message.as_str()).collect();
        assert!(
            msgs.iter().any(|m| m.contains("src/other.rs")),
            "expected violation for non-allowlisted file src/other.rs: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m.contains("build.rs")),
            "expected violation for unsafe_code in build.rs: {msgs:?}"
        );

        // 2. Hot crate missing `#![deny(clippy::indexing_slicing)]` and `#![forbid(unsafe_code)]`
        //    (doc comment mentioning them must NOT satisfy the check).
        let hot_dir = dir.join("rk-meta-soa");
        fs::create_dir_all(hot_dir.join("src")).unwrap();
        fs::write(
            hot_dir.join("src/lib.rs"),
            "//! #![forbid(unsafe_code)]\n//! #![deny(clippy::indexing_slicing)]\npub fn f() {}\n",
        )
        .unwrap();
        let hot_pkg = Package {
            id: "rk-meta-soa 0.1.0".to_owned(),
            name: "rk-meta-soa".to_owned(),
            dependencies: Vec::new(),
            features: BTreeMap::new(),
            manifest_path: None,
        };
        let mut hot_v = Vec::new();
        check_crate_unsafe_and_root_attrs(&hot_pkg, &hot_dir, true, &mut hot_v).unwrap();
        assert!(
            hot_v
                .iter()
                .any(|v| v.rule == RuleId::HotCrateMissingIndexingDeny),
            "expected HotCrateMissingIndexingDeny: {hot_v:?}"
        );
        assert!(
            hot_v
                .iter()
                .any(|v| v.rule == RuleId::ShippedCrateMissingForbidUnsafe),
            "expected ShippedCrateMissingForbidUnsafe: {hot_v:?}"
        );

        // Adding real inner attributes makes it clean.
        fs::write(
            hot_dir.join("src/lib.rs"),
            "#![forbid(unsafe_code)]\n#![deny(clippy::indexing_slicing)]\npub fn f() {}\n",
        )
        .unwrap();
        let mut hot_clean = Vec::new();
        check_crate_unsafe_and_root_attrs(&hot_pkg, &hot_dir, true, &mut hot_clean).unwrap();
        assert!(hot_clean.is_empty(), "expected clean: {hot_clean:?}");

        drop(fs::remove_dir_all(&dir));
    }
}
