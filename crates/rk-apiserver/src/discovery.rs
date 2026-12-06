//! Legacy discovery (`/api`, `/apis`, `/api/v1`, `/apis/{g}`,
//! `/apis/{g}/{v}`) rendered from a [`CatalogSnapshot`], `/version` and the
//! `/healthz` / `/livez` / `/readyz` health endpoints.
//!
//! KEP-3352 aggregated discovery (`apidiscovery.k8s.io/v2`) lives in
//! [`crate::aggregated`]; both are built from the same catalog so they never
//! disagree. Resource lists follow the upstream installer exactly: entries
//! sorted by name (subresources as `pods/status` right after their parent),
//! `storageVersionHash` / `categories` / `shortNames` on main resources
//! only, and `group` / `version` only on subresources whose kind lives in
//! another group (`deployments/scale` → `autoscaling/v1.Scale`,
//! `pods/eviction` → `policy/v1.Eviction`).

use std::sync::{Arc, LazyLock};

use rk_api_meta::{
    APIGroup, APIGroupList, APIResource, APIResourceList, APIVersions, GroupVersionForDiscovery,
    TypeMeta,
};

use crate::catalog::{ApiCatalog, CatalogSnapshot, GroupInfo, ResourceInfo};
use crate::error::{ApiError, ApiResult};

/// Kubernetes version this server implements.
pub const KUBE_VERSION: &str = "v1.37.3";

/// The built-in catalog snapshot (for the snapshot-less helpers below).
static BUILTIN: LazyLock<Arc<CatalogSnapshot>> = LazyLock::new(|| ApiCatalog::builtin().snapshot());

/// Legacy `APIResource`s of one catalog resource (main + subresources).
fn api_resources(r: &ResourceInfo, out: &mut Vec<APIResource>) {
    out.push(APIResource {
        name: r.resource.clone(),
        singular_name: r.singular.clone(),
        namespaced: r.namespaced,
        kind: r.kind.clone(),
        verbs: Some(r.verbs.clone()),
        short_names: r.short_names.clone(),
        categories: r.categories.clone(),
        storage_version_hash: r.storage_version_hash.clone(),
        ..APIResource::default()
    });
    for s in &r.subresources {
        let mut name = String::with_capacity(r.resource.len() + s.name.len() + 1);
        name.push_str(&r.resource);
        name.push('/');
        name.push_str(&s.name);
        out.push(APIResource {
            name,
            singular_name: String::new(),
            namespaced: r.namespaced,
            group: s.group.clone(),
            version: s.version.clone(),
            kind: s.kind.clone(),
            verbs: Some(s.verbs.clone()),
            ..APIResource::default()
        });
    }
}

/// `group/version` (`version` alone for the core group).
#[must_use]
pub fn group_version_string(group: &str, version: &str) -> String {
    if group.is_empty() {
        version.to_owned()
    } else {
        let mut s = String::with_capacity(group.len() + version.len() + 1);
        s.push_str(group);
        s.push('/');
        s.push_str(version);
        s
    }
}

/// `/api/v1` or `/apis/{group}/{version}` of `snap`.
pub fn resource_list_of(
    snap: &CatalogSnapshot,
    group: &str,
    version: &str,
) -> ApiResult<APIResourceList> {
    let v = snap
        .served_version(group, version)
        .ok_or_else(ApiError::route_not_found)?;
    let mut resources = Vec::with_capacity(v.resources.len() * 2);
    for r in &v.resources {
        api_resources(r, &mut resources);
    }
    resources.sort_by(|a, b| a.name.cmp(&b.name));
    // Upstream `APIVersionHandler` omits `apiVersion` for legacy core `/api/v1`
    // while setting `apiVersion: "v1"` for named groups `/apis/{g}/{v}`.
    let api_version = if group.is_empty() { "" } else { "v1" };
    Ok(APIResourceList {
        type_meta: TypeMeta::new(api_version, "APIResourceList"),
        group_version: group_version_string(group, version),
        resources: Some(resources),
    })
}

/// `/api/v1` or `/apis/{group}/{version}` of the built-in catalog.
pub fn resource_list(group: &str, version: &str) -> ApiResult<APIResourceList> {
    resource_list_of(&BUILTIN, group, version)
}

fn api_group(g: &GroupInfo) -> APIGroup {
    let versions: Vec<GroupVersionForDiscovery> = g
        .versions
        .iter()
        .map(|v| GroupVersionForDiscovery {
            group_version: group_version_string(&g.name, &v.version),
            version: v.version.clone(),
        })
        .collect();
    APIGroup {
        type_meta: TypeMeta::default(),
        name: g.name.clone(),
        preferred_version: versions.first().cloned().unwrap_or_default(),
        versions: Some(versions),
        ..APIGroup::default()
    }
}

/// `/apis` of `snap` (groups in priority order).
#[must_use]
pub fn group_list_of(snap: &CatalogSnapshot) -> APIGroupList {
    APIGroupList {
        type_meta: TypeMeta::new("v1", "APIGroupList"),
        groups: Some(
            snap.served_groups()
                .iter()
                .filter(|g| !g.name.is_empty())
                .map(api_group)
                .collect(),
        ),
    }
}

/// `/apis` of the built-in catalog.
#[must_use]
pub fn group_list() -> APIGroupList {
    group_list_of(&BUILTIN)
}

/// `/apis/{group}` of `snap`.
pub fn group_of(snap: &CatalogSnapshot, name: &str) -> ApiResult<APIGroup> {
    let g = snap
        .served_group(name)
        .filter(|g| !g.name.is_empty())
        .ok_or_else(ApiError::route_not_found)?;
    let mut out = api_group(g);
    out.type_meta = TypeMeta::new("v1", "APIGroup");
    Ok(out)
}

/// `/apis/{group}` of the built-in catalog.
pub fn group(name: &str) -> ApiResult<APIGroup> {
    group_of(&BUILTIN, name)
}

/// `/api` of `snap`.
#[must_use]
pub fn api_versions_of(snap: &CatalogSnapshot) -> APIVersions {
    // Upstream `LegacyRootAPIHandler` sets `kind: "APIVersions"` with empty
    // `apiVersion` (omitted in JSON).
    APIVersions {
        type_meta: TypeMeta::new("", "APIVersions"),
        versions: Some(
            snap.served_group("")
                .map(|g| g.versions.iter().map(|v| v.version.clone()).collect())
                .unwrap_or_default(),
        ),
        server_address_by_client_cidrs: None,
    }
}

/// `/api` of the built-in catalog.
#[must_use]
pub fn api_versions() -> APIVersions {
    api_versions_of(&BUILTIN)
}

/// `/version` body (`version.Info`).
#[must_use]
pub fn version_json() -> Vec<u8> {
    let platform = format!(
        "{}/{}",
        std::env::consts::OS,
        go_arch(std::env::consts::ARCH)
    );
    let v = serde_json::json!({
        "major": "1",
        "minor": "37",
        "emulationMajor": "1",
        "emulationMinor": "37",
        "minCompatibilityMajor": "1",
        "minCompatibilityMinor": "36",
        "gitVersion": KUBE_VERSION,
        "gitCommit": "rustkube",
        "gitTreeState": "clean",
        "buildDate": "1970-01-01T00:00:00Z",
        "goVersion": "rustc",
        "compiler": "rustc",
        "platform": platform,
    });
    let mut out = serde_json::to_vec_pretty(&v).unwrap_or_default();
    out.push(b'\n');
    out
}

fn go_arch(a: &str) -> &str {
    match a {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Which health endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// `/healthz`.
    Healthz,
    /// `/livez`.
    Livez,
    /// `/readyz`.
    Readyz,
}

impl Health {
    const fn name(self) -> &'static str {
        match self {
            Self::Healthz => "healthz",
            Self::Livez => "livez",
            Self::Readyz => "readyz",
        }
    }
}

/// Renders a health endpoint: `(http code, text body)`.
///
/// `sub` is the optional single-check path (`/livez/ping`), `ready` the
/// shutdown state (only `/readyz` reports it).
///
/// During a graceful drain (`ready == false`) `/readyz` answers exactly like
/// upstream's `shutdown` check: `500` with `[-]shutdown failed: reason
/// withheld` and `readyz check failed` (`/readyz/shutdown` alone is `500`
/// `internal server error: shutdown check failed`), while `/livez` and
/// `/healthz` keep answering `200 ok` so the process is not restarted
/// mid-drain.
#[must_use]
pub fn health(kind: Health, sub: &str, verbose: bool, ready: bool) -> (u16, String) {
    let mut checks: Vec<(&str, bool)> = vec![("ping", true), ("log", true), ("etcd", true)];
    if kind == Health::Readyz {
        checks.push(("informer-sync", true));
        checks.push(("shutdown", ready));
    }
    checks.push(("poststarthook/start-apiextensions-informers", true));
    if !sub.is_empty() {
        return match checks.iter().find(|(n, _)| *n == sub) {
            Some((_, true)) => (200, "ok".to_owned()),
            Some((n, false)) => (500, format!("internal server error: {n} check failed\n")),
            None => (404, "404 page not found\n".to_owned()),
        };
    }
    let failed = checks.iter().any(|(_, ok)| !ok);
    if !verbose && !failed {
        return (200, "ok".to_owned());
    }
    let mut body = String::new();
    for (n, ok) in &checks {
        if *ok {
            body.push_str("[+]");
            body.push_str(n);
            body.push_str(" ok\n");
        } else {
            body.push_str("[-]");
            body.push_str(n);
            body.push_str(" failed: reason withheld\n");
        }
    }
    body.push_str(kind.name());
    if failed {
        body.push_str(" check failed\n");
        (500, body)
    } else {
        body.push_str(" check passed\n");
        (200, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_documents() {
        let core = resource_list("", "v1").unwrap();
        let names: Vec<&str> = core
            .resources
            .as_deref()
            .unwrap()
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        for n in [
            "pods",
            "pods/binding",
            "pods/ephemeralcontainers",
            "pods/eviction",
            "pods/status",
            "namespaces/finalize",
        ] {
            assert!(names.contains(&n), "{n}");
        }
        assert!(resource_list("nope", "v1").is_err());
        assert_eq!(
            group("apps").unwrap().preferred_version.group_version,
            "apps/v1"
        );
        assert!(
            group_list()
                .groups
                .unwrap()
                .iter()
                .all(|g| !g.name.is_empty())
        );
        let apps = resource_list("apps", "v1").unwrap();
        let rs = apps.resources.unwrap();
        let names: Vec<&str> = rs.iter().map(|r| r.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        let scale = rs.iter().find(|r| r.name == "deployments/scale").unwrap();
        assert_eq!(
            (scale.group.as_str(), scale.kind.as_str()),
            ("autoscaling", "Scale")
        );
        let dep = rs.iter().find(|r| r.name == "deployments").unwrap();
        assert_eq!(dep.categories, ["all"]);
        assert_eq!(dep.storage_version_hash, "8aSe+NMegvE=");
        assert_eq!(group_list().groups.unwrap()[0].name, "apps");
        assert!(
            String::from_utf8(version_json())
                .unwrap()
                .contains("v1.37.3")
        );
    }

    #[test]
    fn health_bodies() {
        assert_eq!(
            health(Health::Livez, "", false, true),
            (200, "ok".to_owned())
        );
        let (c, b) = health(Health::Healthz, "", true, true);
        assert_eq!(c, 200);
        assert!(b.starts_with("[+]ping ok\n") && b.ends_with("healthz check passed\n"));
        let (c, b) = health(Health::Readyz, "", false, false);
        assert_eq!(c, 500);
        assert!(b.contains("[-]shutdown failed") && b.ends_with("readyz check failed\n"));
        assert_eq!(health(Health::Livez, "ping", false, true).0, 200);
        assert_eq!(health(Health::Livez, "nope", false, true).0, 404);
    }
}
