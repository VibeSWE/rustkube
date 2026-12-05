//! Dynamic Kubernetes API discovery (`/api`, `/api/<v>`, `/apis`,
//! `/apis/<group>/<version>`), preferred-version deduplication, and GVR
//! filtering.

use std::collections::{BTreeMap, BTreeSet};

use rk_client_api::GroupVersionResource;
use serde_json::Value;

use crate::error::MirrorError;
use crate::source::ReadOnlySource;

/// Canonical GVR for `apiextensions.k8s.io/v1` `customresourcedefinitions`.
#[must_use]
pub fn crd_gvr() -> GroupVersionResource {
    GroupVersionResource::new(rk_crd::GROUP, "v1", "customresourcedefinitions")
}

/// Canonical GVR for core `v1` `namespaces`.
#[must_use]
pub fn namespace_gvr() -> GroupVersionResource {
    GroupVersionResource::core_v1("namespaces")
}

/// Default excluded API groups or GVRs (ephemeral, virtual, or aliased).
///
/// * `metrics.k8s.io`: ephemeral metrics API (non-stored).
/// * `events.k8s.io`: aliases core `v1/events` storage in Kubernetes/RustKube,
///   so excluding it prevents duplicate event replay thrash while `v1/events`
///   remains mirrored (or can itself be excluded via `--exclude-gvr`).
/// * `v1/componentstatuses`: deprecated virtual non-watchable endpoint.
/// * `v1/bindings`: virtual create-only subresource alias.
pub const DEFAULT_EXCLUDED_PATTERNS: &[&str] = &[
    "metrics.k8s.io",
    "events.k8s.io",
    "v1/componentstatuses",
    "v1/bindings",
];

/// Metadata for one discovered mirrorable Kubernetes resource collection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredResource {
    /// Group, version, and plural resource name.
    pub gvr: GroupVersionResource,
    /// Kind name (e.g. `"ConfigMap"`, `"Certificate"`).
    pub kind: String,
    /// Whether objects live in a namespace (`true`) or cluster scope (`false`).
    pub namespaced: bool,
    /// Whether `<resource>/status` is served with `update` support.
    pub has_status: bool,
    /// Whether `<resource>/finalize` is served (e.g. `namespaces/finalize`).
    pub has_finalize: bool,
}

impl DiscoveredResource {
    /// `true` when this resource is `apiextensions.k8s.io/v1/customresourcedefinitions`.
    #[must_use]
    pub fn is_crd(&self) -> bool {
        self.gvr.group == rk_crd::GROUP
            && self.gvr.version == "v1"
            && self.gvr.resource == "customresourcedefinitions"
    }

    /// `true` when this resource is core `v1/namespaces`.
    #[must_use]
    pub fn is_namespace(&self) -> bool {
        self.gvr.group.is_empty() && self.gvr.version == "v1" && self.gvr.resource == "namespaces"
    }
}

/// One `/apis/<group>/<version>` discovery document that could not be
/// fetched for a non-excluded group/version (P1-2): never silently dropped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveryFailure {
    /// `<group>/<version>` that failed.
    pub group_version: String,
    /// Diagnostic error message.
    pub reason: String,
}

/// `(group, resource)` identity of a mirrored collection — the single key
/// used for watchers so at most ONE writer exists per collection regardless
/// of version (P1-4).
pub type GroupResource = (String, String);

/// Result of running full cluster discovery on a Kubernetes API server.
#[derive(Clone, Debug, Default)]
pub struct DiscoverySnapshot {
    /// `apiextensions.k8s.io/v1/customresourcedefinitions` when served.
    pub crds: Option<DiscoveredResource>,
    /// `v1/namespaces` when served.
    pub namespaces: Option<DiscoveredResource>,
    /// All remaining mirrorable resources (cluster-scoped and namespaced,
    /// built-ins and custom resources), deduplicated by `(group, resource)`
    /// preferring each group's `preferredVersion` (custom resources are then
    /// re-pinned to their CRD's storage version by
    /// [`DiscoverySnapshot::apply_crd_version_policy`]).
    pub resources: Vec<DiscoveredResource>,
    /// Non-excluded group/versions whose discovery document failed.
    pub failures: Vec<DiscoveryFailure>,
}

impl DiscoverySnapshot {
    /// All discovered resources in phased order: CRDs, Namespaces, then the rest.
    #[must_use]
    pub fn all_phased(&self) -> Vec<DiscoveredResource> {
        let mut out = Vec::with_capacity(
            self.resources.len()
                + usize::from(self.crds.is_some())
                + usize::from(self.namespaces.is_some()),
        );
        if let Some(crd) = self.crds.as_ref() {
            out.push(crd.clone());
        }
        if let Some(ns) = self.namespaces.as_ref() {
            out.push(ns.clone());
        }
        out.extend(self.resources.iter().cloned());
        out
    }

    /// Re-pins every custom resource collection to the version selected by
    /// [`resource_from_crd_json`] (storage version when served), the ONE
    /// version policy used by bootstrap, live CRD events, 410 recovery, and
    /// the verifier (P1-4).
    pub fn apply_crd_version_policy(&mut self, crds: &[Value], filter: &DiscoveryFilter) {
        let mut by_gr: BTreeMap<GroupResource, DiscoveredResource> = BTreeMap::new();
        for crd in crds {
            if let Some(res) = resource_from_crd_json(crd) {
                by_gr.insert(group_resource(&res), res);
            }
        }
        let mut out = Vec::with_capacity(self.resources.len());
        for res in self.resources.drain(..) {
            match by_gr.get(&group_resource(&res)) {
                Some(pinned) if filter.is_excluded(&pinned.gvr) => {}
                Some(pinned) => out.push(pinned.clone()),
                None => out.push(res),
            }
        }
        out.sort_by(|a, b| {
            a.namespaced
                .cmp(&b.namespaced)
                .then_with(|| a.gvr.cmp(&b.gvr))
        });
        self.resources = out;
    }

    /// `(group, kind)` -> resource index used to resolve `ownerReferences`.
    #[must_use]
    pub fn kind_index(&self) -> BTreeMap<(String, String), DiscoveredResource> {
        self.all_phased()
            .into_iter()
            .filter(|r| !r.kind.is_empty())
            .map(|r| ((r.gvr.group.clone(), r.kind.clone()), r))
            .collect()
    }

    /// Set of served `(group, version, resource)` keys across all phases.
    #[must_use]
    pub fn gvr_set(&self) -> BTreeSet<GroupVersionResource> {
        self.all_phased().into_iter().map(|r| r.gvr).collect()
    }
}

/// Configurable GVR exclusion/inclusion filter for discovery.
#[derive(Clone, Debug)]
pub struct DiscoveryFilter {
    excludes: BTreeSet<String>,
    includes: BTreeSet<String>,
}

impl Default for DiscoveryFilter {
    fn default() -> Self {
        let excludes = DEFAULT_EXCLUDED_PATTERNS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        Self {
            excludes,
            includes: BTreeSet::new(),
        }
    }
}

impl DiscoveryFilter {
    /// Creates an empty filter with no default excludes.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            excludes: BTreeSet::new(),
            includes: BTreeSet::new(),
        }
    }

    /// Adds an exclusion pattern (`<group>`, `<group>/<version>`,
    /// `<group>/<version>/<resource>`, or `<version>/<resource>` for core).
    pub fn exclude(&mut self, pattern: impl Into<String>) {
        let p = normalize_pattern(&pattern.into());
        if !p.is_empty() {
            self.includes.remove(&p);
            self.excludes.insert(p);
        }
    }

    /// Explicitly includes a pattern (overriding any default or earlier exclude).
    pub fn include(&mut self, pattern: impl Into<String>) {
        let p = normalize_pattern(&pattern.into());
        if !p.is_empty() {
            self.excludes.remove(&p);
            self.includes.insert(p);
        }
    }

    /// Returns `true` when `gvr` should be excluded from mirroring.
    #[must_use]
    pub fn is_excluded(&self, gvr: &GroupVersionResource) -> bool {
        if self.matches_any(&self.includes, gvr) {
            return false;
        }
        self.matches_any(&self.excludes, gvr)
    }

    /// `true` when EVERY resource of `<group>/<version>` is excluded (the
    /// group or group/version is excluded and no include pattern reaches
    /// into it), so a discovery failure there is deliberately optional.
    #[must_use]
    pub fn excludes_group_version(&self, group: &str, version: &str) -> bool {
        let gv = format!("{group}/{version}");
        let group_prefix = format!("{group}/");
        let included = self
            .includes
            .iter()
            .any(|p| p == group || p.starts_with(&group_prefix));
        if included {
            return false;
        }
        self.excludes.contains(group) || self.excludes.contains(&gv)
    }

    fn matches_any(&self, patterns: &BTreeSet<String>, gvr: &GroupVersionResource) -> bool {
        let full = gvr.to_string();
        if patterns.contains(&full) {
            return true;
        }
        if !gvr.group.is_empty() {
            if patterns.contains(&gvr.group) {
                return true;
            }
            let gv = gvr.api_version();
            if patterns.contains(&gv) {
                return true;
            }
            let gr = format!("{}/{}", gvr.group, gvr.resource);
            if patterns.contains(&gr) {
                return true;
            }
        } else {
            let core_res = format!("{}/{}", gvr.version, gvr.resource);
            if patterns.contains(&core_res) || patterns.contains(&gvr.resource) {
                return true;
            }
        }
        false
    }
}

fn normalize_pattern(raw: &str) -> String {
    raw.trim().trim_matches('/').to_owned()
}

/// Discovers all mirrorable GVRs from a [`ReadOnlySource`] by walking `/api`,
/// `/api/<v>`, `/apis`, and `/apis/<group>/<version>`.
pub async fn discover_source(
    source: &ReadOnlySource,
    filter: &DiscoveryFilter,
) -> Result<DiscoverySnapshot, MirrorError> {
    let mut snapshot = DiscoverySnapshot::default();
    let mut seen_gr: BTreeSet<(String, String)> = BTreeSet::new();

    // 1. Core group (`/api` -> `/api/<version>`).
    let api_root = source.get_discovery_json("/api").await?;
    let core_versions = extract_string_array(&api_root, "versions");
    for version in core_versions {
        let path = format!("/api/{version}");
        let doc = source.get_discovery_json(&path).await?;
        ingest_resource_list("", &version, &doc, filter, &mut seen_gr, &mut snapshot);
    }

    // 2. Named groups (`/apis` -> `/apis/<group>/<version>`), visiting
    // `preferredVersion` first for every group so multi-version groups and CRDs
    // are mirrored once at their preferred version while resources present only
    // in a non-preferred version are still discovered.
    let apis_root = source.get_discovery_json("/apis").await?;
    if let Some(groups) = apis_root.get("groups").and_then(Value::as_array) {
        for group_val in groups {
            let Some(group_name) = group_val.get("name").and_then(Value::as_str) else {
                continue;
            };
            if group_name.is_empty() {
                continue;
            }
            let ordered_versions = ordered_group_versions(group_val);
            for version in ordered_versions {
                let path = format!("/apis/{group_name}/{version}");
                let doc = match source.get_discovery_json(&path).await {
                    Ok(doc) => doc,
                    Err(err) => {
                        // An unavailable group must not abort cluster discovery,
                        // but it is RECORDED (never silently dropped) unless the
                        // group/version is deliberately excluded.
                        if !filter.excludes_group_version(group_name, &version) {
                            snapshot.failures.push(DiscoveryFailure {
                                group_version: format!("{group_name}/{version}"),
                                reason: err.to_string(),
                            });
                        }
                        continue;
                    }
                };
                ingest_resource_list(
                    group_name,
                    &version,
                    &doc,
                    filter,
                    &mut seen_gr,
                    &mut snapshot,
                );
            }
        }
    }

    snapshot.resources.sort_by(|a, b| {
        a.namespaced
            .cmp(&b.namespaced)
            .then_with(|| a.gvr.cmp(&b.gvr))
    });
    Ok(snapshot)
}

/// Extracts ordered version names from an `APIGroup` JSON object with
/// `preferredVersion.version` first.
fn ordered_group_versions(group_val: &Value) -> Vec<String> {
    let mut versions = Vec::new();
    if let Some(pref) = group_val
        .get("preferredVersion")
        .and_then(|v| v.get("version"))
        .and_then(Value::as_str)
    {
        if !pref.is_empty() {
            versions.push(pref.to_owned());
        }
    }
    if let Some(arr) = group_val.get("versions").and_then(Value::as_array) {
        for entry in arr {
            if let Some(ver) = entry.get("version").and_then(Value::as_str) {
                if !ver.is_empty() && !versions.iter().any(|existing| existing == ver) {
                    versions.push(ver.to_owned());
                }
            }
        }
    }
    versions
}

fn extract_string_array(val: &Value, key: &str) -> Vec<String> {
    val.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn ingest_resource_list(
    group: &str,
    version: &str,
    doc: &Value,
    filter: &DiscoveryFilter,
    seen_gr: &mut BTreeSet<(String, String)>,
    snapshot: &mut DiscoverySnapshot,
) {
    let Some(resources) = doc.get("resources").and_then(Value::as_array) else {
        return;
    };

    // First pass: collect `/status` (updateable) and `/finalize` subresource flags.
    let mut status_parents: BTreeSet<String> = BTreeSet::new();
    let mut finalize_parents: BTreeSet<String> = BTreeSet::new();
    for entry in resources {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some((parent, sub)) = name.split_once('/') else {
            continue;
        };
        let verbs = extract_string_array(entry, "verbs");
        if sub == "status" && verbs.iter().any(|v| v == "update") {
            status_parents.insert(parent.to_owned());
        } else if sub == "finalize" && verbs.iter().any(|v| v == "update") {
            finalize_parents.insert(parent.to_owned());
        }
    }

    // Second pass: collect top-level listable & watchable resources.
    for entry in resources {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name.is_empty() || name.contains('/') {
            continue;
        }
        let verbs = extract_string_array(entry, "verbs");
        let can_list = verbs.iter().any(|v| v == "list");
        let can_watch = verbs.iter().any(|v| v == "watch");
        let can_write = verbs.iter().any(|v| v == "create" || v == "update");
        if !can_list || !can_watch || !can_write {
            continue;
        }

        let gvr = GroupVersionResource::new(group, version, name);
        let gr_key = (group.to_owned(), name.to_owned());

        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let namespaced = entry
            .get("namespaced")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let discovered = DiscoveredResource {
            gvr: gvr.clone(),
            kind,
            namespaced,
            has_status: status_parents.contains(name),
            has_finalize: finalize_parents.contains(name),
        };

        if discovered.is_crd() {
            if !filter.is_excluded(&gvr) && seen_gr.insert(gr_key) {
                snapshot.crds = Some(discovered);
            }
            continue;
        }
        if discovered.is_namespace() {
            if !filter.is_excluded(&gvr) && seen_gr.insert(gr_key) {
                snapshot.namespaces = Some(discovered);
            }
            continue;
        }
        if filter.is_excluded(&gvr) {
            continue;
        }
        if seen_gr.insert(gr_key) {
            snapshot.resources.push(discovered);
        }
    }
}

/// `(group, resource)` watcher key of `res`.
#[must_use]
pub fn group_resource(res: &DiscoveredResource) -> GroupResource {
    (res.gvr.group.clone(), res.gvr.resource.clone())
}

/// Derives the preferred mirrorable [`DiscoveredResource`] directly from a
/// `CustomResourceDefinition` JSON object (used when a CRD is added dynamically
/// during live watch).
#[must_use]
pub fn resource_from_crd_json(crd: &Value) -> Option<DiscoveredResource> {
    let spec = crd.get("spec")?;
    let group = spec.get("group").and_then(Value::as_str)?;
    let names = spec.get("names")?;
    let plural = names.get("plural").and_then(Value::as_str)?;
    let kind = names.get("kind").and_then(Value::as_str)?;
    let scope = spec.get("scope").and_then(Value::as_str)?;
    let namespaced = scope == "Namespaced";
    let versions = spec.get("versions").and_then(Value::as_array)?;

    // Prefer the storage+served version; otherwise first served version.
    let chosen = versions
        .iter()
        .find(|v| {
            v.get("served").and_then(Value::as_bool) == Some(true)
                && v.get("storage").and_then(Value::as_bool) == Some(true)
        })
        .or_else(|| {
            versions
                .iter()
                .find(|v| v.get("served").and_then(Value::as_bool) == Some(true))
        })?;

    let version = chosen.get("name").and_then(Value::as_str)?;
    if group.is_empty() || version.is_empty() || plural.is_empty() || kind.is_empty() {
        return None;
    }
    let has_status = chosen
        .get("subresources")
        .and_then(|s| s.get("status"))
        .is_some_and(|v| !v.is_null());

    Some(DiscoveredResource {
        gvr: GroupVersionResource::new(group, version, plural),
        kind: kind.to_owned(),
        namespaced,
        has_status,
        has_finalize: false,
    })
}

#[cfg(test)]
mod tests {
    use rk_client_api::GroupVersionResource;
    use serde_json::json;

    use crate::discovery::{
        DiscoveryFilter, DiscoverySnapshot, ingest_resource_list, resource_from_crd_json,
    };
    use std::collections::BTreeSet;

    #[test]
    fn filter_defaults_and_overrides() {
        let mut filter = DiscoveryFilter::default();
        let metrics = GroupVersionResource::new("metrics.k8s.io", "v1beta1", "pods");
        let events_v1 = GroupVersionResource::new("events.k8s.io", "v1", "events");
        let core_cm = GroupVersionResource::core_v1("configmaps");
        assert!(filter.is_excluded(&metrics));
        assert!(filter.is_excluded(&events_v1));
        assert!(!filter.is_excluded(&core_cm));

        filter.include("events.k8s.io");
        assert!(!filter.is_excluded(&events_v1));

        filter.exclude("v1/configmaps");
        assert!(filter.is_excluded(&core_cm));
    }

    #[test]
    fn preferred_version_wins_without_duplicate_resource() {
        let filter = DiscoveryFilter::default();
        let mut seen = BTreeSet::new();
        let mut snap = DiscoverySnapshot::default();
        let v1_doc = json!({
            "resources": [
                {"name": "certificates", "kind": "Certificate", "namespaced": true, "verbs": ["get", "list", "watch", "create", "update", "delete"]},
                {"name": "certificates/status", "kind": "Certificate", "namespaced": true, "verbs": ["get", "update"]}
            ]
        });
        let v1beta1_doc = json!({
            "resources": [
                {"name": "certificates", "kind": "Certificate", "namespaced": true, "verbs": ["get", "list", "watch", "create", "update", "delete"]},
                {"name": "legacycerts", "kind": "LegacyCert", "namespaced": true, "verbs": ["get", "list", "watch", "create", "update", "delete"]}
            ]
        });
        ingest_resource_list(
            "cert-manager.io",
            "v1",
            &v1_doc,
            &filter,
            &mut seen,
            &mut snap,
        );
        ingest_resource_list(
            "cert-manager.io",
            "v1beta1",
            &v1beta1_doc,
            &filter,
            &mut seen,
            &mut snap,
        );
        assert_eq!(snap.resources.len(), 2);
        let first = snap.resources.first().expect("first resource");
        let second = snap.resources.get(1).expect("second resource");
        assert_eq!(first.gvr.version, "v1");
        assert!(first.has_status);
        assert_eq!(second.gvr.resource, "legacycerts");
        assert_eq!(second.gvr.version, "v1beta1");
    }

    #[test]
    fn excluded_group_versions_are_optional() {
        let mut filter = DiscoveryFilter::default();
        assert!(filter.excludes_group_version("metrics.k8s.io", "v1beta1"));
        assert!(!filter.excludes_group_version("cert-manager.io", "v1"));
        filter.include("metrics.k8s.io/v1beta1/pods");
        assert!(!filter.excludes_group_version("metrics.k8s.io", "v1beta1"));
    }

    #[test]
    fn crd_version_policy_pins_storage_version() {
        let filter = DiscoveryFilter::default();
        let mut snap = DiscoverySnapshot::default();
        snap.resources.push(crate::discovery::DiscoveredResource {
            gvr: GroupVersionResource::new("example.io", "v1", "widgets"),
            kind: "Widget".to_owned(),
            namespaced: true,
            has_status: false,
            has_finalize: false,
        });
        let crd = json!({"spec": {"group": "example.io", "scope": "Namespaced",
        "names": {"plural": "widgets", "kind": "Widget"},
        "versions": [
            {"name": "v1", "served": true, "storage": false},
            {"name": "v1beta1", "served": true, "storage": true, "subresources": {"status": {}}}
        ]}});
        snap.apply_crd_version_policy(&[crd], &filter);
        assert_eq!(snap.resources.len(), 1);
        let only = snap.resources.first().expect("one resource");
        assert_eq!(only.gvr.version, "v1beta1");
        assert!(only.has_status);
    }

    #[test]
    fn resource_from_crd_prefers_storage_version() {
        let crd = json!({
            "spec": {
                "group": "example.io",
                "scope": "Namespaced",
                "names": {"plural": "widgets", "kind": "Widget"},
                "versions": [
                    {"name": "v1alpha1", "served": true, "storage": false},
                    {"name": "v1", "served": true, "storage": true, "subresources": {"status": {}}}
                ]
            }
        });
        let res = resource_from_crd_json(&crd).expect("crd resource");
        assert_eq!(
            res.gvr,
            GroupVersionResource::new("example.io", "v1", "widgets")
        );
        assert_eq!(res.kind, "Widget");
        assert!(res.namespaced);
        assert!(res.has_status);
    }
}
