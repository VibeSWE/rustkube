use crate::catalog::ApiCatalog;
use rk_apiserver_openapi::meta;
use rk_apiserver_openapi::paths::{Scope, build_v2, build_v3, v3_keys};

#[test]
fn v2_paths() {
    let snap = ApiCatalog::builtin().snapshot();
    let meta = meta::load();
    let doc = build_v2(&snap, &Scope::all(&snap), &meta);
    let paths = &doc["paths"];
    let pods = &paths["/api/v1/namespaces/{namespace}/pods"];
    assert_eq!(pods["get"]["operationId"], "listCoreV1NamespacedPod");
    assert_eq!(pods["post"]["x-kubernetes-action"], "post");
    assert_eq!(
        pods["delete"]["operationId"],
        "deleteCoreV1CollectionNamespacedPod"
    );
    assert_eq!(
        paths["/api/v1/namespaces/{namespace}/pods/{name}/eviction"]["post"]["x-kubernetes-group-version-kind"]
            ["group"],
        "policy"
    );
    assert_eq!(
        paths["/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale"]["put"]["operationId"],
        "replaceAppsV1NamespacedDeploymentScale"
    );
    let binding = &paths["/api/v1/namespaces/{namespace}/pods/{name}/binding"]["post"];
    let names: Vec<_> = binding["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["body", "dryRun", "fieldManager", "fieldValidation"]);
    // Namespaces have no DELETECOLLECTION upstream.
    assert!(paths["/api/v1/namespaces"].get("delete").is_none());
    assert_eq!(
        paths["/api/v1/namespaces/{name}/finalize"]["put"]["operationId"],
        "replaceCoreV1NamespaceFinalize"
    );
    assert!(paths.get("/api/v1/pods").is_some());
    assert!(paths.get("/apis/rbac.authorization.k8s.io/").is_some());
    let defs = &doc["definitions"];
    assert!(defs.get("io.k8s.api.autoscaling.v1.Scale").is_some());
    assert_eq!(
        defs["io.k8s.api.policy.v1.Eviction"]["x-kubernetes-group-version-kind"][0]["kind"],
        "Eviction"
    );
    assert!(
        defs.get("io.k8s.apimachinery.pkg.apis.meta.v1.WatchEvent")
            .is_some()
    );
}

#[test]
fn v3_scopes() {
    let snap = ApiCatalog::builtin().snapshot();
    let keys = v3_keys(&snap);
    assert!(keys.contains(&"api/v1".to_owned()));
    assert!(keys.contains(&"apis/apps/v1".to_owned()));
    // Served GA `storagemigration.k8s.io/v1` has a scope; its unserved
    // beta does not.
    assert!(keys.contains(&"apis/storagemigration.k8s.io/v1".to_owned()));
    assert!(Scope::v3(&snap, "apis/storagemigration.k8s.io/v1").is_some());
    assert!(Scope::v3(&snap, "apis/storagemigration.k8s.io/v1beta1").is_none());
    let meta = meta::load();
    let doc = build_v3(&snap, &Scope::v3(&snap, "apis/apps/v1").unwrap(), &meta);
    assert_eq!(doc["openapi"], "3.0.0");
    assert!(doc["paths"].get("/apis/apps/v1/").is_some());
    assert!(
        doc["paths"]
            .get("/api/v1/namespaces/{namespace}/pods")
            .is_none()
    );
    let post = &doc["paths"]["/apis/apps/v1/namespaces/{namespace}/deployments"]["post"];
    assert_eq!(
        post["requestBody"]["content"]["*/*"]["schema"]["$ref"],
        "#/components/schemas/io.k8s.api.apps.v1.Deployment"
    );
    assert!(
        doc["components"]["schemas"]
            .get("io.k8s.api.apps.v1.Deployment")
            .is_some()
    );
    assert!(
        doc["components"]["schemas"]
            .get("io.k8s.api.core.v1.Pod")
            .is_none()
    );
}
