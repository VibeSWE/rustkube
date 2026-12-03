from __future__ import annotations

import json
from pathlib import Path

from ..dsl import cm, err_has, has, jp, jp_true, k, kustomize, lines_eq, py
from ..engine import Res

LAST_APPLIED = "metadata.annotations.kubectl\\.kubernetes\\.io/last-applied-configuration"

KUSTOMIZATION = """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namePrefix: k-
labels:
- pairs:
    app: kust
  includeSelectors: false
resources:
- base.json
configMapGenerator:
- name: gen
  literals:
  - color=blue
  - size=large
"""


def _write(files: dict[str, object]):
    def f(ctx) -> Res:
        for rel, content in files.items():
            p = Path(ctx.work) / rel
            if content is None:
                p.unlink(missing_ok=True)
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content if isinstance(content, str) else json.dumps(content, indent=2))
        return Res(0)
    return f


def steps():
    return [
        py("files", _write({
            "a1-v1.json": cm("a1", {"a": "1", "b": "2"}),
            "a1-v2.json": cm("a1", {"a": "1", "c": "3"}),
            "a1-v3.json": cm("a1", {"a": "changed", "c": "3"}),
            "new.json": cm("brand-new", {"n": "1"}),
            "bad.json": {**cm("bad"), "bogus": True},
            "unknown-kind.json": {"apiVersion": "v1", "kind": "NoSuchKind", "metadata": {"name": "x"}},
            "kust/kustomization.yaml": KUSTOMIZATION,
            "kust/base.json": cm("base", {"from": "kustomize"}),
            "prune/p1.json": cm("p1", labels={"prune": "yes"}),
            "prune/p2.json": cm("p2", labels={"prune": "yes"}),
        }), compare="none", parse="none"),
        k("apply-create", "apply", "-f", "${work}/a1-v1.json", checks=[has("configmap/a1 created")]),
        k("apply-annotation", "get", "configmap", "a1", "-o", "json", parse="json",
          checks=[jp_true(LAST_APPLIED, lambda v: json.loads(v)["data"] == {"a": "1", "b": "2"}, "last-applied-configuration recorded")]),
        k("apply-unchanged", "apply", "-f", "${work}/a1-v1.json", checks=[has("configmap/a1 unchanged")]),
        k("out-of-band-change", "patch", "configmap", "a1", "--type=merge", "-p", '{"data":{"oob":"kept"}}'),
        k("apply-3way", "apply", "-f", "${work}/a1-v2.json", checks=[has("configmap/a1 configured")]),
        k("apply-3way-verify", "get", "configmap", "a1", "-o", "json", parse="json",
          checks=[jp("data", {"a": "1", "c": "3", "oob": "kept"})]),
        k("view-last-applied", "apply", "view-last-applied", "configmap/a1", "-o", "json", parse="json", checks=[jp("data", {"a": "1", "c": "3"})]),
        k("diff-changed", "diff", "-f", "${work}/a1-v3.json", rc=1, checks=[has('-  a: "1"', "+  a: changed")]),
        k("diff-unchanged", "diff", "-f", "${work}/a1-v2.json", checks=[lines_eq()]),
        k("diff-new-object", "diff", "-f", "${work}/new.json", rc=1, checks=[has("+  name: brand-new")]),
        k("diff-error", "diff", "-f", "${work}/unknown-kind.json", rc=None, compare="full", checks=[lambda r, c: (r.rc not in (0, 1), "diff exits >1 on error")]),
        k("apply-dry-run-server", "apply", "-f", "${work}/a1-v3.json", "--dry-run=server", "-o", "json", parse="json", checks=[jp("data.a", "changed")]),
        k("apply-dry-run-not-persisted", "get", "configmap", "a1", "-o", "jsonpath={.data.a}", checks=[lines_eq("1")]),
        k("apply-strict-validation", "apply", "-f", "${work}/bad.json", rc=1, checks=[err_has('unknown field "bogus"')]),
        k("edit-last-applied", "apply", "set-last-applied", "-f", "${work}/a1-v3.json", checks=[has("configmap/a1 configured")]),
        k("set-last-applied-verify", "apply", "view-last-applied", "configmap/a1", "-o", "json", parse="json", checks=[jp("data.a", "changed")]),
        # kustomize: built-in -k, kubectl kustomize, and the standalone pinned binary piped to apply.
        k("kubectl-kustomize", "kustomize", "${work}/kust", namespaced=False, checks=[has("name: k-base", "name: k-gen-")]),
        k("apply-k", "apply", "-k", "${work}/kust", checks=[has("configmap/k-base created"), has("configmap/k-gen-")]),
        k("apply-k-verify", "get", "configmaps", "-l", "app=kust", "-o", "json", parse="json",
          checks=[jp_true("items", lambda it: sorted(i["metadata"]["name"][:6] for i in it) == ["k-base", "k-gen-"], "k-base and hashed k-gen-*")]),
        kustomize("standalone-build", "build", "${work}/kust", checks=[has("kind: ConfigMap", "name: k-base")]),
        k("standalone-apply", "apply", "-f", "-", stdin_from="standalone-build", checks=[has("configmap/k-base unchanged")]),
        k("delete-k", "delete", "-k", "${work}/kust", checks=[has('configmap "k-base" deleted')]),
        # --prune with an allowlist.
        k("prune-apply-both", "apply", "-f", "${work}/prune", "--prune", "-l", "prune=yes", "--prune-allowlist=core/v1/ConfigMap",
          checks=[has("configmap/p1 created", "configmap/p2 created")]),
        py("prune-remove-p2", _write({"prune/p2.json": None}), compare="none", parse="none"),
        k("prune-apply-one", "apply", "-f", "${work}/prune", "--prune", "-l", "prune=yes", "--prune-allowlist=core/v1/ConfigMap",
          checks=[has("configmap/p1 ", "configmap/p2 pruned")]),
        k("prune-verify", "get", "configmaps", "-l", "prune=yes", "-o", "name", checks=[lines_eq("configmap/p1")]),
        k("delete-f", "delete", "-f", "${work}/a1-v1.json", checks=[has('configmap "a1" deleted')]),
    ]

