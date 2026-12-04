from __future__ import annotations

import re

from ..dsl import crd_steps, err_has, has, http, jp, jp_true, k, lacks, lines_eq

# GA group-versions served by default by every conformant 1.36-1.38 API server.
# Anything else (K3s' helm.cattle.io, metrics.k8s.io, beta APIs) is filtered out
# so the transcript compares like for like.
GA = [
    "admissionregistration.k8s.io/v1", "apiextensions.k8s.io/v1", "apiregistration.k8s.io/v1", "apps/v1",
    "authentication.k8s.io/v1", "authorization.k8s.io/v1", "autoscaling/v1", "autoscaling/v2", "batch/v1",
    "certificates.k8s.io/v1", "coordination.k8s.io/v1", "discovery.k8s.io/v1", "events.k8s.io/v1",
    "flowcontrol.apiserver.k8s.io/v1", "networking.k8s.io/v1", "node.k8s.io/v1", "policy/v1",
    "rbac.authorization.k8s.io/v1", "scheduling.k8s.io/v1", "storage.k8s.io/v1", "v1",
]
GA_GROUPS = sorted({gv.split("/")[0] for gv in GA if "/" in gv})
AGG_ACCEPT = "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
OPENAPI_V2_PB = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf"
OPENAPI_V2_PB_SERVED = "application/com.github.proto-openapi.spec.v2.v1.0+protobuf"  # what kube-apiserver answers with


def _version(d):
    return {
        "clientVersion": {k_: d["clientVersion"][k_] for k_ in ("major", "minor", "gitVersion")},
        "serverVersion": {"major": d["serverVersion"]["major"], "minor": re.sub(r"\D.*$", "", d["serverVersion"]["minor"]),
                          "gitVersion": re.sub(r"^(v\d+\.\d+)\..*$", r"\1.x", d["serverVersion"]["gitVersion"])},
    }


def _ga_lines(text: str) -> str:
    return "\n".join(ln for ln in text.splitlines() if ln.strip() in GA) + "\n"


def _apis_filter(d):
    if not isinstance(d, dict) or "groups" not in d:
        return d
    return {**d, "groups": [g for g in d["groups"] if g["name"] in GA_GROUPS]}


def _agg_filter(d):
    body = d.get("body") or {}
    items = body.get("items") if isinstance(body, dict) else None
    if items is None:
        return d
    kept = []
    for it in items:
        name = it.get("metadata", {}).get("name", "")
        if name and name not in GA_GROUPS:
            continue
        kept.append({"name": name, "versions": [v["version"] for v in it.get("versions", []) if f"{name + '/' if name else ''}{v['version']}" in GA]})
    return {**d, "body": {"kind": body.get("kind"), "apiVersion": body.get("apiVersion"), "groups": kept}}


def _openapi_paths(d):
    return sorted(p for p in d.get("paths", {}) if p == "api/v1" or any(p == f"apis/{gv}" for gv in GA))


def _openapi_v2(d):
    """The v2 document differs per server (CRDs, aggregated APIs): keep what the checks assert."""
    body = d.get("body") or {}
    if "openapi" in body:  # protobuf, decoded
        doc = body["openapi"]
        defs = doc.get("definitions", [])
        return {"status": d["status"], "headers": d["headers"], "swagger": doc.get("swagger"), "title": doc.get("title"),
                "has_configmap": "io.k8s.api.core.v1.ConfigMap" in defs, "decodeError": body.get("decodeError")}
    if not isinstance(body, dict):
        return {"status": d["status"], "headers": d["headers"], "body": body if d["status"] != 200 else "<non-json>"}
    return {"status": d["status"], "headers": d["headers"], "swagger": body.get("swagger"), "title": (body.get("info") or {}).get("title"),
            "has_configmap": "io.k8s.api.core.v1.ConfigMap" in (body.get("definitions") or {}),
            "configmap_get": "get" in ((body.get("paths") or {}).get("/api/v1/namespaces/{namespace}/configmaps/{name}") or {})}


def _configmap_schema(d):
    s = d["components"]["schemas"]["io.k8s.api.core.v1.ConfigMap"]
    return {"type": s.get("type"), "properties": sorted(s.get("properties", {})), "x-kubernetes-group-version-kind": s.get("x-kubernetes-group-version-kind")}


def steps():
    return [
        k("version-json", "version", "-o", "json", parse="json", filter=_version,
          checks=[jp("serverVersion.major", "1"), jp_true("clientVersion.gitVersion", lambda v: v.startswith("v1."), "client gitVersion v1.x")]),
        k("version-text", "version", compare="rc", checks=[has("Client Version:", "Server Version:")]),
        k("api-versions", "api-versions", filter=_ga_lines, checks=[has(*[gv + "\n" for gv in GA])]),
        k("api-resources-core", "api-resources", "--api-group=", "-o", "wide", checks=[has("configmaps", "cm", "pods", "po", "namespaces", "ns")]),
        k("api-resources-apps", "api-resources", "--api-group=apps", "-o", "name",
          checks=[has("controllerrevisions.apps", "daemonsets.apps", "deployments.apps", "replicasets.apps", "statefulsets.apps")]),
        k("api-resources-cluster-rbac", "api-resources", "--namespaced=false", "--api-group=rbac.authorization.k8s.io", "-o", "name",
          checks=[has("clusterrolebindings.rbac.authorization.k8s.io", "clusterroles.rbac.authorization.k8s.io"), lacks("roles.rbac.authorization.k8s.io\nrolebindings")]),
        k("api-resources-verbs", "api-resources", "--verbs=list,watch", "--api-group=batch", "-o", "wide", checks=[has("cronjobs", "jobs")]),
        k("api-resources-sorted", "api-resources", "--api-group=networking.k8s.io", "--sort-by=name"),
        k("explain-configmap", "explain", "configmap", checks=[has("ConfigMap", "data", "binaryData", "immutable")]),
        k("explain-field", "explain", "deployment.spec.strategy", checks=[has("rollingUpdate", "type")]),
        k("explain-recursive", "explain", "configmap", "--recursive", checks=[has("binaryData", "metadata")]),
        k("explain-api-version", "explain", "--api-version=autoscaling/v2", "horizontalpodautoscalers.spec.metrics", checks=[has("containerResource")]),
        k("explain-unknown", "explain", "nosuchkind", rc=1, checks=[err_has("nosuchkind")]),
        k("raw-api", "get", "--raw", "/api", parse="json", drop=["serverAddressByClientCIDRs"],
          checks=[jp("kind", "APIVersions"), jp("versions", ["v1"])]),
        k("raw-apis", "get", "--raw", "/apis", parse="json", filter=_apis_filter,
          checks=[jp("kind", "APIGroupList"), jp_true("groups", lambda gs: {g["name"] for g in gs} >= set(GA_GROUPS), "all GA groups served")]),
        k("raw-apis-apps", "get", "--raw", "/apis/apps", parse="json", checks=[jp("kind", "APIGroup"), jp("preferredVersion.groupVersion", "apps/v1")]),
        k("raw-apis-apps-v1", "get", "--raw", "/apis/apps/v1", parse="json",
          checks=[jp("kind", "APIResourceList"), jp_true("resources", lambda rs: any(r["name"] == "deployments/scale" for r in rs), "deployments/scale listed")]),
        k("raw-api-v1-resources", "get", "--raw", "/api/v1", parse="json",
          checks=[jp_true("resources", lambda rs: any(r["name"] == "pods/exec" for r in rs), "pods/exec listed")]),
        k("openapi-v3-index", "get", "--raw", "/openapi/v3", parse="json", filter=_openapi_paths,
          checks=[jp_true("paths", lambda p: "api/v1" in p and "apis/apps/v1" in p, "api/v1 and apis/apps/v1 published")]),
        k("openapi-v3-core", "get", "--raw", "/openapi/v3/api/v1", parse="json", filter=_configmap_schema,
          checks=[jp_true("components.schemas", lambda s: "io.k8s.api.core.v1.ConfigMap" in s, "ConfigMap schema present")]),
        http("aggregated-apis", "/apis", headers={"Accept": AGG_ACCEPT}, filter=_agg_filter,
             capture={"etag_apis": lambda r: r.headers["etag"]},
             checks=[jp("status", 200), jp("body.kind", "APIGroupDiscoveryList"), jp_true("headers", lambda h: "etag" in h, "ETag header present")]),
        http("aggregated-apis-304", "/apis", headers={"Accept": AGG_ACCEPT, "If-None-Match": "${etag_apis}"},
             checks=[jp("status", 304)]),
        http("aggregated-api", "/api", headers={"Accept": AGG_ACCEPT}, filter=_agg_filter,
             capture={"etag_api": lambda r: r.headers["etag"]},
             checks=[jp("status", 200), jp("body.kind", "APIGroupDiscoveryList")]),
        http("aggregated-api-304", "/api", headers={"Accept": AGG_ACCEPT, "If-None-Match": "${etag_api}"}, checks=[jp("status", 304)]),
        http("aggregated-api-stale-etag", "/api", headers={"Accept": AGG_ACCEPT, "If-None-Match": '"stale"'}, filter=_agg_filter,
             checks=[jp("status", 200)]),
        # kubectl's on-disk discovery cache (written from the aggregated-discovery responses) serves a --cached call offline.
        k("disco-cache-cold", "api-resources", "--cache-dir=${work}/disco", "--api-group=apps", "-o", "name", compare="rc"),
        k("disco-cache-warm", "api-resources", "--cached", "--cache-dir=${work}/disco", "--api-group=apps", "-o", "name", "-v=6", compare="stdout",
          checks=[has("deployments.apps\n"), lacks("/apis?timeout", where="err")]),
        # OpenAPI v2 (kubectl explain / validation fallback, client-go): JSON and protobuf, ETag revalidation.
        http("openapi-v2-json", "/openapi/v2", headers={"Accept": "application/json"}, timeout=60, filter=_openapi_v2,
             capture={"etag_v2": lambda r: r.headers["etag"]},
             checks=[jp("status", 200), jp("body.swagger", "2.0"), jp("body.info.title", "Kubernetes"),
                     jp_true("body.definitions", lambda dd: "io.k8s.api.core.v1.ConfigMap" in dd, "ConfigMap definition present"),
                     jp_true("headers", lambda h: "etag" in h, "ETag header present")]),
        http("openapi-v2-json-304", "/openapi/v2", headers={"Accept": "application/json", "If-None-Match": "${etag_v2}"}, filter=_openapi_v2,
             checks=[jp("status", 304)]),
        http("openapi-v2-protobuf", "/openapi/v2", headers={"Accept": OPENAPI_V2_PB}, timeout=60, filter=_openapi_v2,
             capture={"etag_v2pb": lambda r: r.headers["etag"]},
             checks=[jp("status", 200), jp("headers.content-type", OPENAPI_V2_PB_SERVED), jp("body.openapi.swagger", "2.0"),
                     jp("body.openapi.title", "Kubernetes"),
                     jp_true("body.openapi.definitions", lambda dd: "io.k8s.api.core.v1.ConfigMap" in dd, "ConfigMap definition decoded from protobuf")]),
        http("openapi-v2-protobuf-304", "/openapi/v2", headers={"Accept": OPENAPI_V2_PB, "If-None-Match": "${etag_v2pb}"}, filter=_openapi_v2,
             checks=[jp("status", 304)]),
        # A CRD created after the discovery cache was written: kubectl misses, invalidates the
        # cache, re-discovers and finds the new resource; the refreshed cache then serves it.
        k("disco-crd-miss-cached", "api-resources", "--cached", "--cache-dir=${work}/disco", "--api-group=${crdgroup}", "-o", "name",
          rc=None, checks=[lacks("skewwidgets")]),
        *crd_steps(),
        k("disco-crd-get-refreshes", "get", "skewwidgets.${crdgroup}", "--cache-dir=${work}/disco", "-o", "name", retry=30,
          checks=[lines_eq()]),
        k("disco-crd-cached-after-refresh", "api-resources", "--cached", "--cache-dir=${work}/disco", "--api-group=${crdgroup}", "-o", "name",
          checks=[lines_eq("skewwidgets.${crdgroup}")]),
        k("disco-crd-shortname", "get", "skw", "--cache-dir=${work}/disco", "-o", "name", checks=[lines_eq()]),
    ]
