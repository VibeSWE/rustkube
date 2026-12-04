//! Aggregated-less legacy discovery (`/api`, `/apis`, `/api/v1`,
//! `/apis/{g}`, `/apis/{g}/{v}`), `/version` and the
//! `/healthz` / `/livez` / `/readyz` health endpoints.

use rk_api_meta::{
    APIGroup, APIGroupList, APIResource, APIResourceList, APIVersions, GroupVersionForDiscovery,
    TypeMeta,
};

use crate::error::{ApiError, ApiResult};
use crate::registry::{
    self, GROUPS, ResourceDef, SUB_BINDING, SUB_EVICTION, SUB_FINALIZE, SUB_SCALE, SUB_STATUS,
};

/// Kubernetes version this server implements.
pub const KUBE_VERSION: &str = "v1.37.3";

const CRUD_VERBS: [&str; 8] = [
    "create",
    "delete",
    "deletecollection",
    "get",
    "list",
    "patch",
    "update",
    "watch",
];

fn verbs(v: &[&str]) -> Option<Vec<String>> {
    Some(v.iter().map(|s| (*s).to_owned()).collect())
}

fn sub_resource(
    d: &ResourceDef,
    sub: &str,
    kind: &str,
    group: &str,
    version: &str,
    v: &[&str],
) -> APIResource {
    APIResource {
        name: format!("{}/{sub}", d.resource),
        singular_name: String::new(),
        namespaced: d.namespaced,
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        verbs: verbs(v),
        ..APIResource::default()
    }
}

fn resources_of(d: &ResourceDef) -> Vec<APIResource> {
    let mut out = vec![APIResource {
        name: d.resource.to_owned(),
        singular_name: d.singular.to_owned(),
        namespaced: d.namespaced,
        kind: d.kind.to_owned(),
        verbs: verbs(&CRUD_VERBS),
        short_names: d.short_names.iter().map(|s| (*s).to_owned()).collect(),
        ..APIResource::default()
    }];
    if d.has(SUB_BINDING) {
        out.push(sub_resource(d, "binding", "Binding", "", "", &["create"]));
    }
    if d.has(SUB_EVICTION) {
        out.push(sub_resource(
            d,
            "eviction",
            "Eviction",
            "policy",
            "v1",
            &["create"],
        ));
    }
    if d.has(SUB_FINALIZE) {
        out.push(sub_resource(d, "finalize", d.kind, "", "", &["update"]));
    }
    if d.has(SUB_SCALE) {
        out.push(sub_resource(
            d,
            "scale",
            "Scale",
            "autoscaling",
            "v1",
            &["get", "patch", "update"],
        ));
    }
    if d.has(SUB_STATUS) {
        out.push(sub_resource(
            d,
            "status",
            d.kind,
            "",
            "",
            &["get", "patch", "update"],
        ));
    }
    out
}

/// `/api/v1` or `/apis/{group}/{version}`.
pub fn resource_list(group: &str, version: &str) -> ApiResult<APIResourceList> {
    let resources: Vec<APIResource> = registry::in_group_version(group, version)
        .flat_map(resources_of)
        .collect();
    if resources.is_empty() {
        return Err(ApiError::route_not_found());
    }
    Ok(APIResourceList {
        type_meta: TypeMeta::new("v1", "APIResourceList"),
        group_version: if group.is_empty() {
            version.to_owned()
        } else {
            format!("{group}/{version}")
        },
        resources: Some(resources),
    })
}

fn group_of(name: &str, version: &str) -> APIGroup {
    let gv = GroupVersionForDiscovery {
        group_version: format!("{name}/{version}"),
        version: version.to_owned(),
    };
    APIGroup {
        type_meta: TypeMeta::default(),
        name: name.to_owned(),
        versions: Some(vec![gv.clone()]),
        preferred_version: gv,
        ..APIGroup::default()
    }
}

/// `/apis`.
#[must_use]
pub fn group_list() -> APIGroupList {
    APIGroupList {
        type_meta: TypeMeta::new("v1", "APIGroupList"),
        groups: Some(
            GROUPS
                .iter()
                .filter(|(g, _)| !g.is_empty())
                .map(|(g, v)| group_of(g, v))
                .collect(),
        ),
    }
}

/// `/apis/{group}`.
pub fn group(name: &str) -> ApiResult<APIGroup> {
    let (g, v) = GROUPS
        .iter()
        .find(|(g, _)| !g.is_empty() && *g == name)
        .ok_or_else(ApiError::route_not_found)?;
    let mut out = group_of(g, v);
    out.type_meta = TypeMeta::new("v1", "APIGroup");
    Ok(out)
}

/// `/api`.
#[must_use]
pub fn api_versions() -> APIVersions {
    APIVersions {
        type_meta: TypeMeta::new("v1", "APIVersions"),
        versions: Some(vec!["v1".to_owned()]),
        server_address_by_client_cidrs: None,
    }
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
