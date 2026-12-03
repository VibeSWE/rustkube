from __future__ import annotations

from ..normalize import headless_table
from ..dsl import cm, crd_steps, deployment, err_has, has, http, jp, jp_absent, jp_len, jp_true, k, lines_eq, widget

TABLE = "application/json;as=Table;v=v1;g=meta.k8s.io"
POM = "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io"
POML = "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io"
PB = "application/vnd.kubernetes.protobuf"
CMS = "/api/v1/namespaces/${ns}/configmaps"
WIDGETS = "/apis/${crdgroup}/v1/namespaces/${ns}/skewwidgets"


def _cols(r, ctx):
    return True, "Table columns recorded"


def _proto_only(d):
    # Bytes length depends on RV/uid widths, so keep only the envelope.
    return {"status": d["status"], "headers": d["headers"], "magic": (d.get("body") or {}).get("magic")}


def _names_only(d):
    body = d.get("body") or {}
    return {"status": d["status"], "headers": d["headers"], "kind": body.get("kind"),
            "names": [i["metadata"]["name"] for i in body.get("items", [])]}


def _big():
    return cm("big", {"blob": "x" * 300_000}, labels={"size": "big"})


def steps():
    setup = [
        k("mk-cm", "create", "-f", "-", stdin=cm("t1", {"a": "1", "b": "2"}, labels={"tier": "web", "t": "yes"})),
        k("mk-cm2", "create", "-f", "-", stdin=cm("t2", {"c": "3"}, labels={"tier": "db", "t": "yes"})),
        k("mk-secret", "create", "secret", "generic", "ts1", "--from-literal=k=v"),
        k("mk-svc", "create", "service", "clusterip", "ts1", "--tcp=80:8080"),
        k("mk-svc-headless", "create", "service", "clusterip", "ts2", "--clusterip=None", "--tcp=80:8080"),
        k("mk-deploy", "create", "-f", "-", stdin=deployment("td1", replicas=0)),
        k("mk-sa", "create", "serviceaccount", "tsa"),
        k("mk-role", "create", "role", "tr", "--verb=get,list", "--resource=configmaps"),
        k("mk-rolebinding", "create", "rolebinding", "trb", "--role=tr", "--serviceaccount=${ns}:tsa", "--user=jane"),
        k("mk-widget", "create", "-f", "-", stdin=widget("tw1", color="blue", replicas=2)),
    ]
    printing = [
        k("table-cm", "get", "configmaps", "t1", "t2", checks=[has("NAME", "DATA", "AGE")]),
        k("table-cm-wide", "get", "configmaps", "-l", "t=yes", "-o", "wide"),
        k("table-cm-show-labels", "get", "configmaps", "-l", "t=yes", "--show-labels", checks=[has("LABELS", "t=yes,tier=web")]),
        k("table-cm-label-columns", "get", "configmaps", "-l", "t=yes", "-L", "tier", checks=[has("TIER", "web", "db")]),
        k("table-cm-no-headers", "get", "configmaps", "-l", "t=yes", "--no-headers", "--sort-by=.metadata.name", filter=headless_table),
        k("table-secret", "get", "secret", "ts1", checks=[has("TYPE", "Opaque")]),
        k("table-svc-wide", "get", "services", "ts1", "ts2", "-o", "wide", checks=[has("CLUSTER-IP", "None", "80/TCP", "SELECTOR")]),
        k("table-deploy-wide", "get", "deployment", "td1", "-o", "wide", checks=[has("READY", "UP-TO-DATE", "AVAILABLE", "CONTAINERS", "IMAGES", "SELECTOR")]),
        k("table-sa", "get", "serviceaccount", "tsa", checks=[has("NAME", "AGE")]),
        k("table-role", "get", "role", "tr", "-o", "wide", checks=[has("CREATED AT")]),
        k("table-rolebinding-wide", "get", "rolebinding", "trb", "-o", "wide", checks=[has("Role/tr", "jane", "${ns}/tsa")]),
        k("table-namespace", "get", "namespace", "${ns}", checks=[has("STATUS", "Active")]),
        k("table-crd-columns", "get", "skewwidgets.${crdgroup}", "tw1", checks=[has("COLOR", "REPLICAS", "PHASE", "blue")]),
        k("table-crd-shortname", "get", "skw", "-o", "name", checks=[lines_eq("skewwidget.${crdgroup}/tw1")]),
        k("table-multi-kind", "get", "configmap/t1", "secret/ts1", "service/ts1"),
        k("table-multi-kind-comma", "get", "configmaps,secrets", "-l", "t=yes"),
        k("table-negotiation-accept", "get", "configmap", "t1", "-v=8", compare="rc", checks=[err_has("as=Table")]),
    ]
    wire = [
        http("as-table-list", CMS + "?labelSelector=t%3Dyes", headers={"Accept": TABLE}, drop=["body.rows"],
             checks=[jp("body.kind", "Table"), jp("body.apiVersion", "meta.k8s.io/v1"),
                     jp_true("body.columnDefinitions", lambda c: [x["name"] for x in c] == ["Name", "Data", "Age"], "columns Name, Data, Age"),
                     jp_len("body.rows", 2), jp("body.rows[0].object.kind", "PartialObjectMetadata")]),
        http("as-table-include-none", CMS + "/t1?includeObject=None", headers={"Accept": TABLE},
             checks=[jp("body.kind", "Table"), jp_true("body.rows[0]", lambda r: not r.get("object"), "row carries no object"), jp("body.rows[0].cells[1]", 2)]),
        http("as-table-include-object", CMS + "/t1?includeObject=Object", headers={"Accept": TABLE},
             checks=[jp("body.rows[0].object.kind", "ConfigMap"), jp("body.rows[0].object.data.a", "1")]),
        http("as-table-crd", WIDGETS, headers={"Accept": TABLE},
             checks=[jp_true("body.columnDefinitions", lambda c: [x["name"] for x in c] == ["Name", "Color", "Replicas", "Phase", "Age"], "CRD printer columns")]),
        http("as-table-deployment-wide", "/apis/apps/v1/namespaces/${ns}/deployments/td1", headers={"Accept": TABLE}, drop=["body.rows"],
             checks=[jp_true("body.columnDefinitions", lambda c: "Containers" in [x["name"] for x in c], "wide columns present")]),
        http("as-pom-list", CMS + "?labelSelector=t%3Dyes", headers={"Accept": POML},
             checks=[jp("body.kind", "PartialObjectMetadataList"), jp("body.apiVersion", "meta.k8s.io/v1"), jp_len("body.items", 2), jp_absent("body.items[0].data")]),
        http("as-pom", CMS + "/t1", headers={"Accept": POM},
             checks=[jp("body.kind", "PartialObjectMetadata"), jp("body.metadata.name", "t1"), jp_absent("body.data")]),
        http("as-pom-crd", WIDGETS + "/tw1", headers={"Accept": POM}, checks=[jp("body.kind", "PartialObjectMetadata"), jp_absent("body.spec")]),
        http("protobuf-get", CMS + "/t1", headers={"Accept": PB}, filter=_proto_only,
             checks=[jp("status", 200), jp("headers.content-type", PB), jp("body.magic", "6b387300")]),
        http("protobuf-list", CMS, headers={"Accept": PB}, filter=_proto_only, checks=[jp("status", 200), jp("body.magic", "6b387300")]),
        http("protobuf-table-406", CMS, headers={"Accept": "application/vnd.kubernetes.protobuf;as=Table;v=v1;g=meta.k8s.io"}, filter=_proto_only, rc=1,
             checks=[jp("status", 406)]),
        http("protobuf-pom-list", CMS, headers={"Accept": "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io"},
             filter=_proto_only, checks=[jp("status", 200), jp("body.magic", "6b387300")]),
        http("protobuf-crd-fallback-json", WIDGETS + "/tw1", headers={"Accept": f"{PB}, application/json"},
             checks=[jp("status", 200), jp("headers.content-type", "application/json"), jp("body.spec.color", "blue")]),
        http("protobuf-crd-406", WIDGETS + "/tw1", headers={"Accept": PB}, rc=1, filter=_proto_only,
             checks=[jp("status", 406), jp("headers.content-type", PB)]),
        http("bogus-accept-406", CMS + "/t1", headers={"Accept": "application/x-bogus"}, rc=1, checks=[jp("status", 406), jp("body.reason", "NotAcceptable")]),
        http("json-wildcard-accept", CMS + "/t1", headers={"Accept": "*/*"}, checks=[jp("status", 200), jp("headers.content-type", "application/json")]),
        http("unsupported-media-type", CMS, method="POST", headers={"Content-Type": "application/x-bogus"}, body="{}", rc=1,
             checks=[jp("status", 415), jp("body.reason", "UnsupportedMediaType")]),
        k("mk-big", "create", "-f", "-", stdin=_big(), parse="none", compare="rc"),
        http("gzip-large-list", CMS + "?labelSelector=size%3Dbig", headers={"Accept-Encoding": "gzip", "Accept": "application/json"}, filter=_names_only,
             checks=[jp("headers.content-encoding", "gzip"), jp("body.items[0].metadata.name", "big")]),
        http("gzip-small-not-compressed", CMS + "/t1", headers={"Accept-Encoding": "gzip"},
             checks=[jp_true("headers", lambda h: "content-encoding" not in h, "small responses are not gzipped")]),
    ]
    return crd_steps() + setup + printing + wire

