//! Secure filesystem loader for kustomization trees.

use std::fs;
use std::path::{Component, Path, PathBuf};

use kctl_yaml::{YamlLimits, parse_yaml, parse_yaml_stream};

use crate::error::{KustomizeError, KustomizeErrorKind, err_cold};
use crate::model::{Kustomization, Resource, parse_kustomization};
use crate::val::Val;

const KUSTOMIZATION_NAMES: [&str; 3] = ["kustomization.yaml", "kustomization.yml", "Kustomization"];

/// Load restrictions for file references during a build.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum LoadRestrictions {
    /// Reject any path that resolves outside the invocation root.
    #[default]
    RootOnly,
    /// Allow arbitrary filesystem paths.
    None,
}

const _: () = assert!(core::mem::size_of::<LoadRestrictions>() <= 1);

/// Filesystem loader bound to a canonical invocation root.
#[derive(Clone, Debug)]
pub(crate) struct Loader {
    root: PathBuf,
    restrictions: LoadRestrictions,
}

impl Loader {
    pub(crate) fn new(root: &Path, restrictions: LoadRestrictions) -> Result<Self, KustomizeError> {
        let canonical = fs::canonicalize(root).map_err(|error| {
            let kind = if error.kind() == std::io::ErrorKind::NotFound {
                KustomizeErrorKind::NotFound
            } else {
                KustomizeErrorKind::Io
            };
            err_cold(kind, format!("cannot access {}: {error}", root.display()))
        })?;
        if !canonical.is_dir() {
            return Err(err_cold(
                KustomizeErrorKind::NotFound,
                format!("{} is not a directory", root.display()),
            ));
        }
        Ok(Self {
            root: canonical,
            restrictions,
        })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn is_root_only(&self) -> bool {
        self.restrictions == LoadRestrictions::RootOnly
    }

    fn lexical_normalize(base: &Path, raw: &str) -> PathBuf {
        let joined = base.join(raw);
        let mut out = PathBuf::new();
        let mut normal_depth = 0usize;
        for component in joined.components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    if normal_depth > 0 {
                        let _ = out.pop();
                        normal_depth = normal_depth.saturating_sub(1);
                    } else if !out.has_root() {
                        out.push(Component::ParentDir.as_os_str());
                    }
                }
                Component::Normal(part) => {
                    out.push(part);
                    normal_depth = normal_depth.saturating_add(1);
                }
                other => out.push(other.as_os_str()),
            }
        }
        out
    }

    fn canonicalize_candidate(base_dir: &Path, raw: &str) -> Result<PathBuf, KustomizeError> {
        if raw.is_empty() || raw.as_bytes().contains(&0) {
            return Err(err_cold(
                KustomizeErrorKind::InvalidKustomization,
                "invalid empty or NUL path reference",
            ));
        }
        let candidate = base_dir.join(raw);
        fs::canonicalize(&candidate).map_err(|error| {
            let kind = if error.kind() == std::io::ErrorKind::NotFound {
                KustomizeErrorKind::NotFound
            } else {
                KustomizeErrorKind::Io
            };
            err_cold(kind, format!("cannot resolve `{raw}`: {error}"))
        })
    }

    /// Resolves a base/component directory path relative to `base_dir`.
    pub(crate) fn resolve_any(
        &self,
        base_dir: &Path,
        raw: &str,
    ) -> Result<PathBuf, KustomizeError> {
        Self::canonicalize_candidate(base_dir, raw)
    }

    /// Resolves a file path relative to `base_dir` and enforces load restrictions.
    pub(crate) fn resolve(&self, base_dir: &Path, raw: &str) -> Result<PathBuf, KustomizeError> {
        if raw.is_empty() {
            return Err(err_cold(
                KustomizeErrorKind::InvalidKustomization,
                "empty path reference",
            ));
        }
        let candidate = Self::lexical_normalize(base_dir, raw);
        if self.restrictions == LoadRestrictions::RootOnly && !candidate.starts_with(base_dir) {
            return Err(err_cold(
                KustomizeErrorKind::TraversalForbidden,
                format!("path `{raw}` is not in or below `{}`", base_dir.display()),
            ));
        }
        let canonical = Self::canonicalize_candidate(base_dir, raw)?;
        if self.restrictions == LoadRestrictions::RootOnly && !canonical.starts_with(base_dir) {
            return Err(err_cold(
                KustomizeErrorKind::TraversalForbidden,
                format!(
                    "resolved path `{}` is not in or below `{}`",
                    canonical.display(),
                    base_dir.display()
                ),
            ));
        }
        Ok(canonical)
    }

    fn read_text(&self, path: &Path) -> Result<String, KustomizeError> {
        fs::read_to_string(path).map_err(|error| {
            err_cold(
                KustomizeErrorKind::Io,
                format!("cannot read {}: {error}", path.display()),
            )
        })
    }

    /// Loads YAML resource documents from a manifest file.
    pub(crate) fn load_resources(&self, path: &Path) -> Result<Vec<Resource>, KustomizeError> {
        let text = self.read_text(path)?;
        let docs = parse_yaml_stream(&text, YamlLimits::default()).map_err(|error| {
            err_cold(
                KustomizeErrorKind::Yaml,
                format!("{}: {error}", path.display()),
            )
        })?;
        let mut resources = Vec::with_capacity(docs.len());
        for doc in &docs {
            let val = Val::from_dyn_doc(doc)?;
            if matches!(val, Val::Null) {
                continue;
            }
            resources.push(Resource::from_val(val)?);
        }
        Ok(resources)
    }

    /// Loads a single YAML document as a value.
    pub(crate) fn load_yaml_value(&self, path: &Path) -> Result<Val, KustomizeError> {
        let text = self.read_text(path)?;
        let doc = parse_yaml(&text, YamlLimits::default()).map_err(|error| {
            err_cold(
                KustomizeErrorKind::Yaml,
                format!("{}: {error}", path.display()),
            )
        })?;
        Val::from_dyn_doc(&doc)
    }

    /// Loads and parses the kustomization file in `dir`.
    pub(crate) fn load_kustomization(
        &self,
        dir: &Path,
    ) -> Result<(Kustomization, PathBuf), KustomizeError> {
        let mut found: Vec<PathBuf> = Vec::new();
        for name in KUSTOMIZATION_NAMES {
            let candidate = dir.join(name);
            if candidate.is_file() {
                found.push(candidate);
            }
        }
        if found.is_empty() {
            return Err(err_cold(
                KustomizeErrorKind::NotFound,
                format!("no kustomization file found in {}", dir.display()),
            ));
        }
        if found.len() > 1 {
            return Err(err_cold(
                KustomizeErrorKind::AmbiguousKustomization,
                format!("multiple kustomization files found in {}", dir.display()),
            ));
        }
        let Some(path) = found.first().cloned() else {
            return Err(err_cold(
                KustomizeErrorKind::NotFound,
                format!("no kustomization file found in {}", dir.display()),
            ));
        };
        let value = self.load_yaml_value(&path)?;
        let kustomization = parse_kustomization(&value)?;
        Ok((kustomization, path))
    }
}
