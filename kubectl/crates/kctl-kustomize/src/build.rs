//! Recursive kustomization accumulation pipeline.

use std::path::{Path, PathBuf};

use kctl_openapi::SchemaRegistry;

use crate::error::{KustomizeError, KustomizeErrorKind, err_cold};
use crate::generator::run_generators;
use crate::loader::{LoadRestrictions, Loader};
use crate::model::{Kustomization, Resource};
use crate::patch::{apply_legacy_json6902, apply_legacy_smp, apply_modern_patches};
use crate::replacement::apply_replacements;
use crate::transform::{
    apply_common_annotations, apply_hashes, apply_images, apply_labels, apply_name_affixes,
    apply_namespace, apply_replicas, fix_name_references, legacy_sort,
};
use crate::val::Val;

/// Options controlling a Kustomize build.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BuildOptions {
    /// Filesystem load restriction policy.
    pub load_restrictions: LoadRestrictions,
    /// Maximum recursive kustomization/component nesting depth.
    pub max_depth: usize,
    /// Maximum total number of resources produced by the build.
    pub max_resources: usize,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            load_restrictions: LoadRestrictions::RootOnly,
            max_depth: 64,
            max_resources: 10_000,
        }
    }
}

struct Builder {
    loader: Loader,
    registry: SchemaRegistry,
    max_depth: usize,
    max_resources: usize,
    stack: Vec<PathBuf>,
}

impl Builder {
    fn new(root: &Path, options: &BuildOptions) -> Result<Self, KustomizeError> {
        let loader = Loader::new(root, options.load_restrictions)?;
        Ok(Self {
            loader,
            registry: SchemaRegistry::builtin(),
            max_depth: options.max_depth,
            max_resources: options.max_resources,
            stack: Vec::new(),
        })
    }

    fn check_resource_limit(&self, resources: &[Resource]) -> Result<(), KustomizeError> {
        if resources.len() > self.max_resources {
            return Err(err_cold(
                KustomizeErrorKind::LimitExceeded,
                format!(
                    "resource count {} exceeds limit {}",
                    resources.len(),
                    self.max_resources
                ),
            ));
        }
        Ok(())
    }

    fn accumulate_path(
        &mut self,
        dir: &Path,
        raw: &str,
        resources: &mut Vec<Resource>,
        depth: usize,
    ) -> Result<(), KustomizeError> {
        let resolved = self.loader.resolve_any(dir, raw)?;
        let metadata = std::fs::metadata(&resolved).map_err(|error| {
            err_cold(
                KustomizeErrorKind::Io,
                format!("cannot stat {}: {error}", resolved.display()),
            )
        })?;
        if metadata.is_dir() {
            let mut sub = Vec::new();
            self.accumulate_directory(&resolved, &mut sub, false, depth.saturating_add(1))?;
            resources.append(&mut sub);
            self.check_resource_limit(resources)?;
        } else {
            if self.loader.is_root_only() && !resolved.starts_with(dir) {
                return Err(err_cold(
                    KustomizeErrorKind::TraversalForbidden,
                    format!("path `{raw}` is not in or below `{}`", dir.display()),
                ));
            }
            let mut loaded = self.loader.load_resources(&resolved)?;
            resources.append(&mut loaded);
            self.check_resource_limit(resources)?;
        }
        Ok(())
    }

    fn apply_transformers(
        &mut self,
        dir: &Path,
        kustomization: &Kustomization,
        resources: &mut Vec<Resource>,
    ) -> Result<(), KustomizeError> {
        if !kustomization.patches_strategic_merge.is_empty() {
            apply_legacy_smp(
                &self.loader,
                dir,
                &kustomization.patches_strategic_merge,
                resources,
                &self.registry,
            )?;
        }
        if !kustomization.patches.is_empty() {
            apply_modern_patches(
                &self.loader,
                dir,
                &kustomization.patches,
                resources,
                &self.registry,
            )?;
        }
        if let Some(namespace) = &kustomization.namespace {
            apply_namespace(resources, namespace);
        }
        apply_name_affixes(
            resources,
            &kustomization.name_prefix,
            &kustomization.name_suffix,
        );
        apply_labels(resources, kustomization);
        apply_common_annotations(resources, &kustomization.common_annotations);
        if !kustomization.patches_json6902.is_empty() {
            apply_legacy_json6902(
                &self.loader,
                dir,
                &kustomization.patches_json6902,
                resources,
            )?;
        }
        apply_replicas(resources, &kustomization.replicas)?;
        apply_images(resources, &kustomization.images);
        apply_replacements(resources, &kustomization.replacements)?;
        self.check_resource_limit(resources)
    }

    fn accumulate_directory(
        &mut self,
        dir: &Path,
        resources: &mut Vec<Resource>,
        is_component: bool,
        depth: usize,
    ) -> Result<(), KustomizeError> {
        if depth > self.max_depth {
            return Err(err_cold(
                KustomizeErrorKind::LimitExceeded,
                format!("recursion depth exceeds limit {}", self.max_depth),
            ));
        }
        if self.stack.iter().any(|visited| visited.starts_with(dir)) {
            return Err(err_cold(
                KustomizeErrorKind::Cycle,
                format!("cycle detected at {}", dir.display()),
            ));
        }
        let (kustomization, _file_path) = self.loader.load_kustomization(dir)?;
        if is_component && kustomization.kind != "Component" {
            return Err(err_cold(
                KustomizeErrorKind::InvalidKustomization,
                format!(
                    "expected kind Component for {} but got `{}`",
                    dir.display(),
                    kustomization.kind
                ),
            ));
        }
        if !is_component && kustomization.kind == "Component" {
            return Err(err_cold(
                KustomizeErrorKind::InvalidKustomization,
                format!("unexpected Component kind for {}", dir.display()),
            ));
        }
        self.stack.push(dir.to_path_buf());
        let result = (|| -> Result<(), KustomizeError> {
            let mut root_resources = Vec::new();
            let accumulator: &mut Vec<Resource> = if is_component {
                resources
            } else {
                &mut root_resources
            };
            let paths: Vec<String> = kustomization
                .resources
                .iter()
                .chain(kustomization.bases.iter())
                .cloned()
                .collect();
            for raw in &paths {
                self.accumulate_path(dir, raw, accumulator, depth)?;
            }
            run_generators(&self.loader, dir, &kustomization, accumulator)?;
            self.check_resource_limit(accumulator)?;
            for component in &kustomization.components {
                let resolved = self.loader.resolve_any(dir, component)?;
                let metadata = std::fs::metadata(&resolved).map_err(|error| {
                    err_cold(
                        KustomizeErrorKind::Io,
                        format!("cannot stat {}: {error}", resolved.display()),
                    )
                })?;
                if !metadata.is_dir() {
                    return Err(err_cold(
                        KustomizeErrorKind::InvalidKustomization,
                        format!("component {} must be a directory", resolved.display()),
                    ));
                }
                self.accumulate_directory(&resolved, accumulator, true, depth.saturating_add(1))?;
            }
            self.apply_transformers(dir, &kustomization, accumulator)?;
            if !is_component {
                resources.append(&mut root_resources);
            }
            Ok(())
        })();
        self.stack.pop();
        result
    }

    fn finish(
        mut self,
        options: &BuildOptions,
    ) -> Result<Vec<kctl_dyndoc::DynDoc>, KustomizeError> {
        let root = self.loader.root().to_path_buf();
        let mut resources = Vec::new();
        self.accumulate_directory(&root, &mut resources, false, 0)?;
        if resources.len() > options.max_resources {
            return Err(err_cold(
                KustomizeErrorKind::LimitExceeded,
                format!(
                    "resource count {} exceeds limit {}",
                    resources.len(),
                    options.max_resources
                ),
            ));
        }
        apply_hashes(&mut resources);
        fix_name_references(&mut resources, &self.registry);
        legacy_sort(&mut resources);
        let mut docs = Vec::with_capacity(resources.len());
        for resource in &resources {
            if matches!(resource.val, Val::Null) {
                continue;
            }
            docs.push(resource.val.to_dyn_doc());
        }
        Ok(docs)
    }
}

pub(crate) fn build_docs(
    dir: &Path,
    options: &BuildOptions,
) -> Result<Vec<kctl_dyndoc::DynDoc>, KustomizeError> {
    let builder = Builder::new(dir, options)?;
    builder.finish(options)
}
