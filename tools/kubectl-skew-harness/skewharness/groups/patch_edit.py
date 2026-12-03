from __future__ import annotations

import sys
from pathlib import Path

from ..dsl import (
    cm,
    crd_steps,
    deployment,
    err_has,
    has,
    http,
    jp,
    jp_len,
    jp_true,
    k,
    lines_eq,
    py,
    widget,
)
from ..engine import Res

# KUBE_EDITOR helper. kubectl runs `$KUBE_EDITOR <file>`; with `-o json` the
# buffer is JSON so it can be edited without a YAML library.
#   edit.py set KEY VALUE         set data[KEY]=VALUE
#   edit.py invalid-then KEY VAL  1st call: write an invalid object (kubectl re-opens
#                                 the buffer with the error); 2nd call: set data[KEY]
#   edit.py stale-rv KEY VAL      set data[KEY] and a stale resourceVersion (409)
#   edit.py noop                  leave the buffer unchanged
EDITOR = r'''
import json, os, sys
mode, path = sys.argv[1], sys.argv[-1]
args = sys.argv[2:-1]
count_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "edit-count-" + mode)
n = int(open(count_file).read()) if os.path.exists(count_file) else 0
open(count_file, "w").write(str(n + 1))
if mode == "noop":
    sys.exit(0)
text = open(path).read()
body = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
obj = json.loads(body)
if mode == "invalid-then" and n == 0:
    obj["data"] = {"Bad Key!": "x"}
elif mode == "invalid-then":
    obj["data"] = {args[0]: args[1]}
else:
    obj.setdefault("data", {})[args[0]] = args[1]
if mode == "stale-rv":
    obj["metadata"]["resourceVersion"] = "1"
open(path, "w").write(json.dumps(obj, indent=2))
'''


def _write_editor(ctx) -> Res:
    p = Path(ctx.work) / "edit.py"
    p.write_text(EDITOR)
    ctx.vars["editor"] = f"{sys.executable} {p}"
    return Res(0)


def _edit_count(mode: str, n: int):
    def f(ctx) -> Res:
        p = Path(ctx.work) / f"edit-count-{mode}"
        got = int(p.read_text()) if p.exists() else 0
        return Res(0 if got == n else 1, f"editor invoked {got} time(s)\n")
    return f


def steps():
    containers = "spec.template.spec.containers"
    return crd_steps() + [
        py("editor", _write_editor, compare="none", parse="none"),
        k("mk-cm", "create", "-f", "-", stdin=cm("pc1", {"a": "1"})),
        k("mk-deploy", "create", "-f", "-", stdin=deployment("pd1", replicas=0)),
        k("mk-widget", "create", "-f", "-", stdin=widget("pw1")),
        # --type=merge|json|strategic
        k("patch-merge", "patch", "configmap", "pc1", "--type=merge", "-p", '{"data":{"b":"2"}}', "-o", "json", parse="json",
          checks=[jp("data", {"a": "1", "b": "2"})]),
        k("patch-merge-null-deletes", "patch", "configmap", "pc1", "--type=merge", "-p", '{"data":{"b":null}}', "-o", "json", parse="json",
          checks=[jp("data", {"a": "1"})]),
        k("patch-json", "patch", "configmap", "pc1", "--type=json", "-p",
          '[{"op":"add","path":"/data/c","value":"3"},{"op":"replace","path":"/data/a","value":"9"}]', "-o", "json", parse="json",
          checks=[jp("data", {"a": "9", "c": "3"})]),
        k("patch-json-remove", "patch", "configmap", "pc1", "--type=json", "-p", '[{"op":"remove","path":"/data/c"}]', "-o", "json", parse="json",
          checks=[jp("data", {"a": "9"})]),
        k("patch-json-test-fails", "patch", "configmap", "pc1", "--type=json", "-p", '[{"op":"test","path":"/data/a","value":"nope"}]', rc=1,
          checks=[err_has("The request is invalid")]),
        k("patch-json-bad-path", "patch", "configmap", "pc1", "--type=json", "-p", '[{"op":"remove","path":"/data/zzz"}]', rc=1),
        k("patch-strategic-add-container", "patch", "deployment", "pd1", "-p",
          '{"spec":{"template":{"spec":{"containers":[{"name":"sidecar","image":"registry.k8s.io/pause:3.9"}]}}}}', "-o", "json", parse="json",
          drop=["status"], checks=[jp_true(containers, lambda cs: [c["name"] for c in cs] == ["sidecar", "app"], "SMP merges by name (patch entries first)")]),
        k("patch-strategic-delete-directive", "patch", "deployment", "pd1", "--type=strategic", "-p",
          '{"spec":{"template":{"spec":{"containers":[{"name":"sidecar","$patch":"delete"}]}}}}', "-o", "json", parse="json",
          drop=["status"], checks=[jp_len(containers, 1)]),
        k("patch-merge-replaces-list", "patch", "deployment", "pd1", "--type=merge", "-p",
          '{"spec":{"template":{"spec":{"containers":[{"name":"only","image":"registry.k8s.io/pause:3.9"}]}}}}', "-o", "json", parse="json",
          drop=["status"], checks=[jp_len(containers, 1), jp(f"{containers}[0].name", "only")]),
        k("patch-strategic-crd-unsupported", "patch", "skewwidget.${crdgroup}", "pw1", "--type=strategic", "-p", '{"spec":{"color":"x"}}', rc=1,
          checks=[err_has("application/strategic-merge-patch+json is not supported")]),
        k("patch-crd-merge", "patch", "skewwidget.${crdgroup}", "pw1", "--type=merge", "-p", '{"spec":{"color":"green"}}', "-o", "json", parse="json",
          checks=[jp("spec.color", "green")]),
        # --subresource=status|scale
        k("patch-status", "patch", "skewwidget.${crdgroup}", "pw1", "--subresource=status", "--type=merge", "-p", '{"status":{"phase":"Ready"}}',
          "-o", "json", parse="json", checks=[jp("status.phase", "Ready")]),
        k("patch-status-ignores-spec", "patch", "skewwidget.${crdgroup}", "pw1", "--subresource=status", "--type=merge",
          "-p", '{"spec":{"color":"purple"},"status":{"phase":"Done"}}', "-o", "json", parse="json",
          checks=[jp("spec.color", "green"), jp("status.phase", "Done")]),
        k("patch-main-ignores-status", "patch", "skewwidget.${crdgroup}", "pw1", "--type=merge", "-p", '{"status":{"phase":"Nope"}}', "-o", "json", parse="json",
          checks=[jp("status.phase", "Done")]),
        k("patch-scale", "patch", "skewwidget.${crdgroup}", "pw1", "--subresource=scale", "--type=merge", "-p", '{"spec":{"replicas":3}}', "-o", "json", parse="json",
          checks=[jp("kind", "Scale"), jp("spec.replicas", 3)]),
        k("patch-scale-deployment", "patch", "deployment", "pd1", "--subresource=scale", "--type=merge", "-p", '{"spec":{"replicas":0}}', "-o", "json", parse="json",
          checks=[jp("kind", "Scale"), jp("apiVersion", "autoscaling/v1")]),
        k("get-status-subresource", "get", "skewwidget.${crdgroup}", "pw1", "--subresource=status", "-o", "json", parse="json", checks=[jp("status.phase", "Done")]),
        k("patch-dry-run", "patch", "configmap", "pc1", "--type=merge", "-p", '{"data":{"a":"dry"}}', "--dry-run=server", "-o", "json", parse="json",
          checks=[jp("data.a", "dry")]),
        k("patch-dry-run-not-persisted", "get", "configmap", "pc1", "-o", "jsonpath={.data.a}", checks=[lines_eq("9")]),
        k("patch-unknown-field-warns", "patch", "configmap", "pc1", "--type=merge", "-p", '{"bogus":1}', checks=[err_has('Warning: unknown field "bogus"')]),
        k("patch-no-change", "patch", "configmap", "pc1", "--type=merge", "-p", '{"data":{"a":"9"}}', checks=[has("configmap/pc1 patched (no change)")]),
        # label / annotate
        k("label", "label", "configmap", "pc1", "tier=web", checks=[has("configmap/pc1 labeled")]),
        k("label-no-overwrite", "label", "configmap", "pc1", "tier=db", rc=1, checks=[err_has("--overwrite is false")]),
        k("label-overwrite", "label", "configmap", "pc1", "tier=db", "--overwrite", checks=[has("configmap/pc1 labeled")]),
        k("label-list", "label", "configmap", "pc1", "--list", checks=[has("tier=db")]),
        k("label-remove", "label", "configmap", "pc1", "tier-", checks=[has("configmap/pc1 unlabeled")]),
        k("annotate", "annotate", "configmap", "pc1", "note=hello", checks=[has("configmap/pc1 annotated")]),
        k("annotate-overwrite", "annotate", "configmap", "pc1", "note=bye", "--overwrite", checks=[has("configmap/pc1 annotated")]),
        k("annotate-stale-rv", "annotate", "configmap", "pc1", "x=y", "--resource-version=1", rc=1, checks=[err_has("the object has been modified")]),
        k("annotate-remove", "annotate", "configmap", "pc1", "note-", checks=[has("configmap/pc1 annotated")]),
        # Raw HTTP optimistic concurrency: a stale metadata.resourceVersion is 409 Conflict on PUT and PATCH.
        http("raw-put-stale-rv-409", "/api/v1/namespaces/${ns}/configmaps/pc1", method="PUT", rc=1,
             body={"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "pc1", "resourceVersion": "1"}, "data": {"a": "stale"}},
             checks=[jp("status", 409), jp("body.kind", "Status"), jp("body.reason", "Conflict"), jp("body.code", 409),
                     jp("body.details.name", "pc1"), jp("body.details.kind", "configmaps"),
                     jp_true("body.message", lambda m: "the object has been modified" in m, "message says the object has been modified")]),
        http("raw-patch-stale-rv-409", "/api/v1/namespaces/${ns}/configmaps/pc1", method="PATCH", rc=1,
             headers={"Content-Type": "application/merge-patch+json"}, body={"metadata": {"resourceVersion": "1"}, "data": {"a": "stale"}},
             checks=[jp("status", 409), jp("body.reason", "Conflict"), jp("body.code", 409)]),
        k("raw-409-unchanged", "get", "configmap", "pc1", "-o", "jsonpath={.data.a}", checks=[lines_eq("9")]),
        k("label-selector-bulk", "label", "configmaps", "--all", "bulk=yes", "--overwrite", "--dry-run=server", compare="rc"),
        # kubectl set
        k("set-image", "set", "image", "deployment/pd1", "only=registry.k8s.io/pause:3.10", checks=[has("deployment.apps/pd1 image updated")]),
        k("set-env", "set", "env", "deployment/pd1", "FOO=bar", checks=[has("deployment.apps/pd1 env updated")]),
        k("set-env-list", "set", "env", "deployment/pd1", "--list", checks=[has("FOO=bar")]),
        k("set-resources", "set", "resources", "deployment/pd1", "-c=only", "--limits=cpu=200m,memory=64Mi",
          checks=[has("deployment.apps/pd1 resource requirements updated")]),
        k("set-verify", "get", "deployment", "pd1", "-o", "json", parse="json", drop=["status"],
          checks=[jp(f"{containers}[0].image", "registry.k8s.io/pause:3.10"), jp(f"{containers}[0].env", [{"name": "FOO", "value": "bar"}]),
                  jp(f"{containers}[0].resources.limits", {"cpu": "200m", "memory": "64Mi"})]),
        # kubectl edit
        k("edit", "edit", "configmap", "pc1", "-o", "json", env={"KUBE_EDITOR": "${editor} set a edited"}, parse="json", checks=[jp("data.a", "edited")]),
        k("edit-verify", "get", "configmap", "pc1", "-o", "jsonpath={.data.a}", checks=[lines_eq("edited")]),
        k("edit-noop", "edit", "configmap", "pc1", "-o", "json", env={"KUBE_EDITOR": "${editor} noop"}, checks=[err_has("Edit cancelled, no changes made.")]),
        k("edit-invalid-retry", "edit", "configmap", "pc1", "-o", "json", env={"KUBE_EDITOR": "${editor} invalid-then a retried"},
          parse="json", checks=[jp("data.a", "retried"), err_has('configmaps "pc1" is invalid')]),
        py("edit-invalid-reopened", _edit_count("invalid-then", 2), checks=[lambda r, c: (r.rc == 0, "editor re-opened once after the invalid save")]),
        k("edit-invalid-verify", "get", "configmap", "pc1", "-o", "jsonpath={.data.a}", checks=[lines_eq("retried")]),
        k("edit-conflict", "edit", "configmap", "pc1", "-o", "json", env={"KUBE_EDITOR": "${editor} stale-rv a conflicted"}, rc=1,
          checks=[err_has("the object has been modified")]),
        k("edit-conflict-unchanged", "get", "configmap", "pc1", "-o", "jsonpath={.data.a}", checks=[lines_eq("retried")]),
        k("edit-output-patch", "edit", "configmap", "pc1", "-o", "json", "--output-patch", env={"KUBE_EDITOR": "${editor} set z 26"},
          checks=[has('{"data":{"z":"26"}}')]),
        k("edit-subresource-status", "edit", "skewwidget.${crdgroup}", "pw1", "--subresource=status", "-o", "json",
          env={"KUBE_EDITOR": "${editor} noop"}, checks=[err_has("Edit cancelled")]),
    ]

