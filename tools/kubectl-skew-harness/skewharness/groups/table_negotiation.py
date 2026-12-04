from __future__ import annotations

from ..dsl import (
    NODES,
    cap_jp,
    cm,
    crd_steps,
    ctr,
    deployment,
    err_has,
    has,
    http,
    jp,
    jp_absent,
    jp_len,
    jp_true,
    k,
    lines_eq,
    pod,
    wait_ready,
    widget,
)
from ..normalize import headless_table

TABLE = "application/json;as=Table;v=v1;g=meta.k8s.io"
POM = "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io"
POML = "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io"
PB = "application/vnd.kubernetes.protobuf"
CMS = "/api/v1/namespaces/${ns}/configmaps"
WIDGETS = "/apis/${crdgroup}/v1/namespaces/${ns}/skewwidgets"


def _cols(r, ctx):
    return True, "Table columns recorded"


def _proto_only(d):
    """The decoded protobuf body (envelope + object) is the evidence; byte
    lengths depend on RV/uid widths and are not kept."""
    body = d.get("body") or {}
    return {"status": d["status"], "headers": d["headers"], **{k_: v for k_, v in body.items() if k_ != "bytes"}}


def _pb_items(d):
    body = d.get("body") or {}
    obj = (body.get("unknown") or {}).get("object") or {}
    return {"status": d["status"], "headers": d["headers"], "magic": body.get("magic"),
            "envelope": {k_: v for k_, v in (body.get("unknown") or {}).items() if k_ != "object"},
            "kind": obj.get("kind"), "names": sorted(i.get("metadata", {}).get("name") for i in obj.get("items", []))}


def _columns(d):
    body = d.get("body") or {}
    return {"status": d["status"], "kind": body.get("kind"), "columns": [(c["name"], c["type"], c.get("format", ""), c.get("priority", 0))
                                                                          for c in body.get("columnDefinitions", [])],
            "rows": len(body.get("rows") or [])}


def _header_only(text):
    return text.split("\n", 1)[0] + "\n"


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
        # Protobuf is decoded, not just sniffed: k8s\0 magic + runtime.Unknown envelope + the object itself.
        http("protobuf-get", CMS + "/t1", headers={"Accept": PB}, filter=_proto_only,
             checks=[jp("status", 200), jp("headers.content-type", PB), jp("body.magic", "6b387300"),
                     jp("body.unknown.apiVersion", "v1"), jp("body.unknown.kind", "ConfigMap"), jp("body.unknown.contentType", ""),
                     jp("body.unknown.object.metadata.name", "t1"), jp("body.unknown.object.metadata.namespace", "${ns}"),
                     jp("body.unknown.object.metadata.labels", {"tier": "web", "t": "yes"}),
                     jp("body.unknown.object.data", {"a": "1", "b": "2"}), jp_absent("body.decodeError"), jp_absent("body.unknown.object._unknownFields"),
                     jp_true("body.unknown.object.metadata.uid", bool, "uid decoded"), jp_true("body.unknown.object.metadata.resourceVersion", bool, "resourceVersion decoded")]),
        http("protobuf-list", CMS + "?labelSelector=t%3Dyes", headers={"Accept": PB}, filter=_pb_items,
             checks=[jp("status", 200), jp("body.magic", "6b387300"), jp("body.unknown.kind", "ConfigMapList"),
                     jp_true("body.unknown.object.items", lambda it: sorted(i["metadata"]["name"] for i in it) == ["t1", "t2"], "items t1, t2 decoded")]),
        # Protobuf watch: length-prefixed frames, each a WatchEvent envelope around a protobuf object.
        http("protobuf-watch-start-rv", CMS + "?labelSelector=tier%3Dweb", capture={"rv_pbw": cap_jp("body.metadata.resourceVersion")}, compare="rc",
             checks=[jp("status", 200)]),
        k("protobuf-watch-change", "label", "configmap", "t1", "pbw=1", checks=[has("configmap/t1 labeled")]),
        http("protobuf-watch", CMS + "?watch=1&timeoutSeconds=2&labelSelector=tier%3Dweb&resourceVersion=${rv_pbw}", headers={"Accept": PB},
             timeout=20, rv="rank", filter=_proto_only,
             checks=[jp("status", 200), jp("headers.content-type", PB + ";stream=watch"), jp_len("body.events", 1),
                     jp("body.events[0].type", "MODIFIED"), jp("body.events[0].object.kind", "ConfigMap"),
                     jp("body.events[0].object.metadata.name", "t1"), jp("body.events[0].object.metadata.labels.pbw", "1"),
                     jp("body.events[0].object.data", {"a": "1", "b": "2"})]),
        http("protobuf-table-406", CMS, headers={"Accept": "application/vnd.kubernetes.protobuf;as=Table;v=v1;g=meta.k8s.io"}, filter=_proto_only, rc=1,
             checks=[jp("status", 406)]),
        http("protobuf-pom-list", CMS + "?labelSelector=t%3Dyes", headers={"Accept": "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io"},
             filter=_pb_items, checks=[jp("status", 200), jp("body.magic", "6b387300"), jp("body.unknown.apiVersion", "meta.k8s.io/v1"),
                                       jp("body.unknown.kind", "PartialObjectMetadataList"),
                                       jp_true("body.unknown.object.items", lambda it: sorted(i["metadata"]["name"] for i in it) == ["t1", "t2"], "metadata-only items t1, t2")]),
        http("protobuf-crd-fallback-json", WIDGETS + "/tw1", headers={"Accept": f"{PB}, application/json"},
             checks=[jp("status", 200), jp("headers.content-type", "application/json"), jp("body.spec.color", "blue")]),
        http("protobuf-crd-406", WIDGETS + "/tw1", headers={"Accept": PB}, rc=1, filter=_proto_only,
             checks=[jp("status", 406), jp("headers.content-type", PB), jp("body.unknown.kind", "Status"),
                     jp("body.unknown.object.code", 406), jp("body.unknown.object.reason", "NotAcceptable")]),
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
    nodes = [
        # Full cluster: Pod and Node printers (server-side Table columns and kubectl's rendering).
        k("mk-pod", "create", "-f", "-", requires=NODES, stdin=pod("tp1", ctr("c", "sleep", "3600"))),
        wait_ready("tp1-ready", "pod/tp1"),
        k("table-pod-wide", "get", "pod", "tp1", "-o", "wide", requires=NODES,
          checks=[has("NAME", "READY", "STATUS", "RESTARTS", "AGE", "IP", "NODE", "NOMINATED NODE", "READINESS GATES", "1/1", "Running")]),
        http("as-table-pods", "/api/v1/namespaces/${ns}/pods", headers={"Accept": TABLE}, requires=NODES, filter=_columns,
             checks=[jp_true("body.columnDefinitions", lambda c: [x["name"] for x in c] == ["Name", "Ready", "Status", "Restarts", "Age", "IP", "Node",
                                                                                         "Nominated Node", "Readiness Gates"], "Pod columns")]),
        # Node cells are host facts (OS image, kernel, runtime): only the header is compared.
        k("table-node-wide", "get", "nodes", "-o", "wide", requires=NODES, filter=_header_only,
          checks=[has("NAME", "STATUS", "ROLES", "AGE", "VERSION", "INTERNAL-IP", "EXTERNAL-IP", "OS-IMAGE", "KERNEL-VERSION", "CONTAINER-RUNTIME", "Ready")]),
        http("as-table-nodes", "/api/v1/nodes", headers={"Accept": TABLE}, requires=NODES, filter=_columns,
             checks=[jp_true("body.columnDefinitions", lambda c: [x["name"] for x in c][:5] == ["Name", "Status", "Roles", "Age", "Version"], "Node columns")]),
    ]
    return crd_steps() + setup + printing + wire + nodes

