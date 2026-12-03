"""Helm 3 (client-side 3-way merge) and Helm 4 (server-side apply) lifecycle.

The chart has no hooks (Phase 1 rule) and two Deployments + Services. Without
nodes the Deployments run 0 replicas so ``--wait`` exercises readiness logic
against controller-written status only; with nodes they run real pods.
"""

from __future__ import annotations

from ..dsl import (
    CTRL,
    NODES,
    cap_jp,
    err_has,
    has,
    helm,
    http,
    jp,
    jp_len,
    k,
    lines_eq,
    py,
)
from ..engine import Res
from .apply_client import _write

CHART = {
    "chart/Chart.yaml": "apiVersion: v2\nname: skew-app\nversion: 0.1.0\nappVersion: \"1.0\"\ndescription: kubectl-skew-harness test chart (no hooks)\n",
    "chart/values.yaml": "replicas: 0\nmessage: hello\nimage: registry.k8s.io/e2e-test-images/agnhost:2.67.0\n",
    "chart/templates/configmap.yaml": """apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-config
  labels:
    app.kubernetes.io/instance: {{ .Release.Name }}
data:
  message: {{ .Values.message | quote }}
""",
    "chart/templates/workloads.yaml": """{{- range $tier := list "web" "api" }}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ $.Release.Name }}-{{ $tier }}
  labels:
    app.kubernetes.io/instance: {{ $.Release.Name }}
    tier: {{ $tier }}
spec:
  replicas: {{ $.Values.replicas }}
  selector:
    matchLabels:
      app.kubernetes.io/instance: {{ $.Release.Name }}
      tier: {{ $tier }}
  template:
    metadata:
      labels:
        app.kubernetes.io/instance: {{ $.Release.Name }}
        tier: {{ $tier }}
      annotations:
        message: {{ $.Values.message | quote }}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
      - name: netexec
        image: {{ $.Values.image }}
        args: ["netexec", "--http-port=8080"]
        readinessProbe:
          httpGet: {path: /healthz, port: 8080}
          periodSeconds: 1
---
apiVersion: v1
kind: Service
metadata:
  name: {{ $.Release.Name }}-{{ $tier }}
  labels:
    app.kubernetes.io/instance: {{ $.Release.Name }}
spec:
  selector:
    app.kubernetes.io/instance: {{ $.Release.Name }}
    tier: {{ $tier }}
  ports:
  - port: 80
    targetPort: 8080
{{- end }}
""",
}


def _set_replicas(ctx) -> Res:
    ctx.vars["replicas"] = "1" if "nodes" in ctx.features else "0"
    ctx.vars["helm_major"] = ctx.slot
    return Res(0)


def _ssa_by_major(r: Res, ctx):
    ops = {m.get("manager"): m.get("operation") for m in (r.data or {}).get("metadata", {}).get("managedFields", [])}
    want = "Apply" if ctx.slot == "4" else "Update"
    return ops.get("helm") == want, f"helm field manager operation == {want} (helm {ctx.slot})"


def _history(statuses: list[str]):
    def f(r: Res, ctx):
        got = [h.get("status") for h in (r.data or [])]
        return got == statuses, f"history statuses == {statuses}" + ("" if got == statuses else f" (got {got})")
    return f


INSTANCE = "app.kubernetes.io/instance=rel"
DEPLOYMENTS = ["rel-api", "rel-web"]


def _readiness(d):
    """Per Deployment: name, desired / ready / available replicas (the evidence for `ready`)."""
    return sorted(({"name": i["metadata"]["name"], "replicas": i["spec"].get("replicas"),
                    "readyReplicas": i.get("status", {}).get("readyReplicas", 0),
                    "availableReplicas": i.get("status", {}).get("availableReplicas", 0)} for i in d.get("items", [])),
                  key=lambda x: x["name"])


def _all_ready(r: Res, ctx):
    got = _readiness(r.data or {})
    ok = [x["name"] for x in got] == DEPLOYMENTS and all(x["readyReplicas"] == 1 == x["replicas"] for x in got)
    return ok, f"Deployments {DEPLOYMENTS} each have 1/1 ready replicas"


def _dial(d):
    """agnhost netexec /dial: {"responses": [<hostname of the pod that answered>]}.
    Keep which Deployment answered (the pod hash suffix is per-run)."""
    body = d.get("body")
    if isinstance(body, str):
        try:
            import json
            body = json.loads(body)
        except ValueError:
            pass
    responses = body.get("responses") if isinstance(body, dict) else None
    reached = sorted({"-".join(str(x).split("-")[:2]) for x in responses or []})
    return {"status": d["status"], "reached": reached, "errors": (body or {}).get("errors") if isinstance(body, dict) else body}


def _reached(target: str):
    def f(r: Res, ctx):
        got = _dial(r.data or {})
        return got["status"] == 200 and got["reached"] == [target], f"pod -> Service {target} answered by a {target} pod"
    return f


def steps():
    wait = ["--wait", "--timeout=180s"]
    return [
        py("files", _write(CHART), compare="none", parse="none"),
        py("profile", _set_replicas, compare="none", parse="none"),
        helm("version", "version", "--template={{.Version}}", namespaced=False, compare="rc", checks=[has("v${helm_major}.")]),
        helm("lint", "lint", "${work}/chart", namespaced=False, checks=[has("1 chart(s) linted, 0 chart(s) failed")]),
        helm("template", "template", "rel", "${work}/chart", "--set", "replicas=${replicas}", "--set", "image=${img_agnhost}", checks=[has("name: rel-web", "name: rel-api", "kind: Service")]),
        helm("install", "install", "rel", "${work}/chart", "--set", "replicas=${replicas}", "--set", "image=${img_agnhost}", *wait, timeout=200, checks=[has("STATUS: deployed", "REVISION: 1")]),
        helm("list", "list", "-o", "json", parse="json",
             checks=[jp_len("", 1), jp("[0].name", "rel"), jp("[0].status", "deployed"), jp("[0].revision", "1"), jp("[0].chart", "skew-app-0.1.0")]),
        k("release-secret", "get", "secrets", "-l", "owner=helm,name=rel", "-o", "name", checks=[lines_eq("secret/sh.helm.release.v1.rel.v1")]),
        k("release-secret-type", "get", "secret", "sh.helm.release.v1.rel.v1", "-o", "jsonpath={.type}", checks=[lines_eq("helm.sh/release.v1")]),
        k("field-manager", "get", "deployment", "rel-web", "-o", "json", "--show-managed-fields", parse="json", checks=[_ssa_by_major],
          # Only helm's own entry: controller-written status entries are named after the controller
          # binary (kube-controller-manager upstream, k3s on K3s, rustkube on RustKube).
          filter=lambda d: [m for m in d["metadata"]["managedFields"] if m.get("manager") == "helm"]),
        k("services", "get", "services", "-l", INSTANCE, "-o", "name", checks=[lines_eq("service/rel-api", "service/rel-web")]),
        k("ready", "get", "deployments", "-l", INSTANCE, "-o", "json", parse="json", requires=NODES, filter=_readiness, checks=[_all_ready]),
        # The chart's pods talk to each other over the Services: web -> rel-api and api -> rel-web,
        # through the API server's pod proxy to agnhost netexec /dial (cluster DNS + Service VIP + endpoints).
        k("web-pod", "get", "pods", "-l", f"{INSTANCE},tier=web", "-o", "json", parse="json", requires=NODES, compare="rc",
          capture={"web_pod": cap_jp("items[0].metadata.name")}, checks=[jp_len("items", 1)]),
        k("api-pod", "get", "pods", "-l", f"{INSTANCE},tier=api", "-o", "json", parse="json", requires=NODES, compare="rc",
          capture={"api_pod": cap_jp("items[0].metadata.name")}, checks=[jp_len("items", 1)]),
        http("web-to-api-service", "/api/v1/namespaces/${ns}/pods/${web_pod}:8080/proxy/dial?request=hostname&protocol=http&host=rel-api&port=80&tries=1",
             requires=NODES, retry=60, timeout=20, filter=_dial, checks=[jp("status", 200), _reached("rel-api")]),
        http("api-to-web-service", "/api/v1/namespaces/${ns}/pods/${api_pod}:8080/proxy/dial?request=hostname&protocol=http&host=rel-web.${ns}.svc&port=80&tries=1",
             requires=NODES, retry=60, timeout=20, filter=_dial, checks=[jp("status", 200), _reached("rel-web")]),
        helm("upgrade", "upgrade", "rel", "${work}/chart", "--set", "replicas=${replicas}", "--set", "image=${img_agnhost}", "--set", "message=v2", *wait, timeout=200,
             checks=[has("STATUS: deployed", "REVISION: 2")]),
        k("upgrade-applied", "get", "configmap", "rel-config", "-o", "jsonpath={.data.message}", checks=[lines_eq("v2")]),
        helm("history", "history", "rel", "-o", "json", parse="json", checks=[_history(["superseded", "deployed"])]),
        helm("get-values", "get", "values", "rel", "-o", "json", parse="json", checks=[jp("message", "v2")]),
        helm("get-manifest", "get", "manifest", "rel", checks=[has("name: rel-web", 'message: "v2"')]),
        helm("rollback", "rollback", "rel", "1", *wait, timeout=200, checks=[has("Rollback was a success!")]),
        k("rollback-applied", "get", "configmap", "rel-config", "-o", "jsonpath={.data.message}", checks=[lines_eq("hello")]),
        helm("history-after-rollback", "history", "rel", "-o", "json", parse="json", checks=[_history(["superseded", "superseded", "deployed"])]),
        helm("status", "status", "rel", "-o", "json", parse="json", checks=[jp("info.status", "deployed"), jp("version", 3)],
             drop=["manifest", "chart", "config", "info.resources"]),
        k("release-secrets", "get", "secrets", "-l", "owner=helm,name=rel", "-o", "name",
          checks=[lines_eq("secret/sh.helm.release.v1.rel.v1", "secret/sh.helm.release.v1.rel.v2", "secret/sh.helm.release.v1.rel.v3")]),
        helm("install-duplicate", "install", "rel", "${work}/chart", rc=1, checks=[err_has("a name that is still in use")]),
        helm("uninstall", "uninstall", "rel", "--wait", "--timeout=120s", timeout=140, checks=[has('release "rel" uninstalled')]),
        k("no-release-secrets", "get", "secrets", "-l", "owner=helm,name=rel", "-o", "name", checks=[lines_eq()]),
        k("no-orphans", "get", "deployments,replicasets,pods,services,configmaps", "-l", INSTANCE, "-o", "name",
          requires=CTRL, retry=90, checks=[lines_eq()]),
        helm("list-empty", "list", "-o", "json", parse="json", checks=[jp_len("", 0)]),
    ]
