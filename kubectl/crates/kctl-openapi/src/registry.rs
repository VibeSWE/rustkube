//! Schema registry index and lookup APIs.

use crate::error::{OpenApiError, OpenApiErrorKind, err_cold};
use crate::gvk::{Gvk, GvkRef};
use crate::schema::{
    FieldDescriptor, NameRefSpec, PatchStrategy, SchemaNode, SmpDescriptor, normalize_path,
    normalize_segments, path_segments,
};

#[derive(Clone, Debug)]
pub(crate) struct SchemaEntry {
    pub(crate) gvk: Gvk,
    pub(crate) root: SchemaNode,
}

#[derive(Clone, Debug)]
pub(crate) struct NameRefEntry {
    pub(crate) gvk: Gvk,
    pub(crate) spec: NameRefSpec,
}

/// Offline and dynamically ingested OpenAPI schema registry with SMP and Kustomize metadata.
#[derive(Clone, Debug, Default)]
pub struct SchemaRegistry {
    pub(crate) entries: Vec<SchemaEntry>,
    pub(crate) name_refs: Vec<NameRefEntry>,
}

impl SchemaRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the built-in offline Kubernetes schema and SMP descriptor registry.
    #[must_use]
    pub fn builtin() -> Self {
        crate::builtin::build_builtin()
    }

    /// Number of registered group/version/kind schemas.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no schemas are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over registered group/version/kind identities.
    pub fn gvks(&self) -> impl Iterator<Item = GvkRef<'_>> {
        self.entries.iter().map(|entry| entry.gvk.as_ref())
    }

    pub(crate) fn find_entry(&self, gvk: GvkRef<'_>) -> Option<&SchemaEntry> {
        self.entries
            .binary_search_by(|entry| entry.gvk.as_ref().cmp(&gvk))
            .ok()
            .and_then(|index| self.entries.get(index))
    }

    pub(crate) fn insert_schema(&mut self, gvk: Gvk, root: SchemaNode) {
        if let Ok(index) = self.entries.binary_search_by(|entry| entry.gvk.cmp(&gvk)) {
            if let Some(entry) = self.entries.get_mut(index) {
                entry.root = root;
                return;
            }
        }
        self.entries.push(SchemaEntry { gvk, root });
        self.entries.sort_by(|left, right| left.gvk.cmp(&right.gvk));
    }

    pub(crate) fn insert_name_ref(&mut self, source: Gvk, spec: NameRefSpec) {
        let entry = NameRefEntry { gvk: source, spec };
        self.name_refs.push(entry);
        self.name_refs.sort_by(|left, right| {
            left.gvk
                .cmp(&right.gvk)
                .then_with(|| left.spec.field_path.cmp(&right.spec.field_path))
        });
    }

    fn lookup_node(&self, gvk: GvkRef<'_>, field_path: &str) -> Option<&SchemaNode> {
        let entry = self.find_entry(gvk)?;
        let normalized = normalize_path(field_path);
        let segments = path_segments(&normalized);
        if let Some(node) = entry.root.lookup(&segments) {
            return Some(node);
        }
        let prefix = workload_pod_spec_prefix(gvk)?;
        if normalized.starts_with(prefix) || normalized == "spec" {
            return None;
        }
        let mut prefixed = path_segments(prefix);
        prefixed.extend(segments);
        entry.root.lookup(&prefixed)
    }

    /// Looks up a field descriptor by resource GVK and dotted field path.
    ///
    /// Array markers such as `[]` in the path are ignored.
    #[must_use]
    pub fn field(&self, gvk: GvkRef<'_>, field_path: &str) -> Option<&FieldDescriptor> {
        self.lookup_node(gvk, field_path)
            .map(|node| &node.descriptor)
    }

    /// Returns the SMP descriptor for a field, when it carries a patch strategy.
    #[must_use]
    pub fn smp(&self, gvk: GvkRef<'_>, field_path: &str) -> Option<SmpDescriptor<'_>> {
        let descriptor = self.field(gvk, field_path)?;
        let patch_strategy = descriptor.patch_strategy?;
        Some(SmpDescriptor {
            patch_strategy,
            patch_merge_key: descriptor.patch_merge_key.as_deref(),
        })
    }

    /// Returns the strategic merge patch strategy for a field.
    #[must_use]
    pub fn patch_strategy(&self, gvk: GvkRef<'_>, field_path: &str) -> Option<PatchStrategy> {
        self.field(gvk, field_path)
            .and_then(|descriptor| descriptor.patch_strategy)
    }

    /// Returns the strategic merge patch merge key for a field.
    #[must_use]
    pub fn patch_merge_key<'a>(&'a self, gvk: GvkRef<'_>, field_path: &str) -> Option<&'a str> {
        self.field(gvk, field_path)
            .and_then(|descriptor| descriptor.patch_merge_key.as_deref())
    }

    /// Looks up the cross-resource name reference descriptor for a field path.
    #[must_use]
    pub fn name_ref_spec(&self, gvk: GvkRef<'_>, field_path: &str) -> Option<&NameRefSpec> {
        let normalized = normalize_path(field_path);
        if let Some(spec) = self.find_name_ref(gvk, &normalized) {
            return Some(spec);
        }
        let prefix = workload_pod_spec_prefix(gvk)?;
        if normalized.starts_with(prefix) || normalized == "spec" {
            return None;
        }
        let mut prefixed = String::with_capacity(prefix.len() + 1 + normalized.len());
        prefixed.push_str(prefix);
        prefixed.push('.');
        prefixed.push_str(&normalized);
        self.find_name_ref(gvk, &prefixed)
    }

    fn find_name_ref(&self, gvk: GvkRef<'_>, normalized_path: &str) -> Option<&NameRefSpec> {
        self.name_refs
            .iter()
            .find(|entry| entry.gvk.as_ref() == gvk && entry.spec.field_path == normalized_path)
            .map(|entry| &entry.spec)
    }

    /// Looks up the target GVK referenced by a name-reference field.
    #[must_use]
    pub fn name_ref<'a>(&'a self, gvk: GvkRef<'_>, field_path: &str) -> Option<GvkRef<'a>> {
        self.name_ref_spec(gvk, field_path)
            .map(|spec| spec.target.as_ref())
    }

    /// Returns all name-reference descriptors attached to a resource GVK.
    pub fn name_refs<'a>(&'a self, gvk: GvkRef<'_>) -> impl Iterator<Item = &'a NameRefSpec> + 'a {
        let owned = gvk.to_owned_gvk();
        self.name_refs
            .iter()
            .filter(move |entry| entry.gvk == owned)
            .map(|entry| &entry.spec)
    }

    pub(crate) fn lookup_segments(
        &self,
        gvk: GvkRef<'_>,
        segments: &[String],
    ) -> Option<&SchemaNode> {
        let entry = self.find_entry(gvk)?;
        if let Some(node) = entry.root.lookup(segments) {
            return Some(node);
        }
        let prefix = workload_pod_spec_prefix(gvk)?;
        let mut prefixed = path_segments(prefix);
        prefixed.extend(segments.iter().cloned());
        entry.root.lookup(&prefixed)
    }

    pub(crate) fn require_entry(&self, gvk: GvkRef<'_>) -> Result<&SchemaEntry, OpenApiError> {
        self.find_entry(gvk).ok_or_else(|| {
            err_cold(
                OpenApiErrorKind::UnknownGvk,
                format!(
                    "unknown group/version/kind {}/{}/{}",
                    gvk.group, gvk.version, gvk.kind
                ),
            )
        })
    }
}

pub(crate) fn normalize_segments_for_lookup(path: &[&str]) -> Vec<String> {
    normalize_segments(path)
}

pub(crate) fn workload_pod_spec_prefix(gvk: GvkRef<'_>) -> Option<&'static str> {
    match (gvk.group, gvk.version, gvk.kind) {
        ("", "v1", "Pod") => Some("spec"),
        ("apps", "v1", "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet") => {
            Some("spec.template.spec")
        }
        ("batch", "v1", "Job") => Some("spec.template.spec"),
        ("batch", "v1", "CronJob") => Some("spec.jobTemplate.spec.template.spec"),
        _ => None,
    }
}
