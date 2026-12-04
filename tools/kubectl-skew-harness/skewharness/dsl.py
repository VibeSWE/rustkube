"""Small DSL for writing capability groups.

    k("get-cm", "get", "configmap", "cm1", "-o", "json", parse="json",
      checks=[jp("data.a", "1")])

Every check returns ``(ok, description)``; descriptions land in the transcript.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

from .engine import Res, Step

API = frozenset({"api"})
CTRL = frozenset({"api", "controllers"})
NODES = frozenset({"api", "controllers", "nodes"})


def k(id: str, *args: str, **kw) -> Step:
    return Step(id=id, kind="kubectl", args=list(args), **kw)


def helm(id: str, *args: str, **kw) -> Step:
    return Step(id=id, kind="helm", args=list(args), **kw)


def kustomize(id: str, *args: str, **kw) -> Step:
    return Step(id=id, kind="kustomize", args=list(args), namespaced=False, **kw)


def http(id: str, path: str, method: str = "GET", headers: dict | None = None, body: Any = None, **kw) -> Step:
    kw.setdefault("parse", "json")
    return Step(id=id, kind="http", http={"method": method, "path": path, "headers": headers or {}, "body": body}, **kw)


def py(id: str, fn: Callable, **kw) -> Step:
    return Step(id=id, kind="py", fn=fn, **kw)


def bg_start(id: str, *args: str, **kw) -> Step:
    kw.setdefault("compare", "none")
    return Step(id=id, kind="bg_start", args=list(args), **kw)


def bg_wait(id: str, proc: str, until: Callable[[str], bool], timeout: float = 30, **kw) -> Step:
    kw.setdefault("compare", "none")
    kw.setdefault("parse", "none")
    return Step(id=id, kind="bg_wait", args=[proc], until=until, timeout=timeout, **kw)


def bg_stop(id: str, proc: str, **kw) -> Step:
    kw.setdefault("rc", None)
    return Step(id=id, kind="bg_stop", args=[proc], timeout=kw.pop("timeout", 10), **kw)


# ---- JSON path ----------------------------------------------------------

_TOK = re.compile(r"\[(\*|-?\d+)\]|\.?((?:[^.\[\\]|\\.)+)")


def get_path(obj: Any, path: str) -> Any:
    """``a.b[0].c``, ``items[*].metadata.name`` (returns a list), ``\\.`` escapes."""
    cur: list[Any] = [obj]
    star = False
    for m in _TOK.finditer(path):
        idx, key = m.group(1), m.group(2)
        nxt = []
        for c in cur:
            if idx == "*":
                star = True
                nxt += list(c) if isinstance(c, list) else []
            elif idx is not None:
                if isinstance(c, list) and -len(c) <= int(idx) < len(c):
                    nxt.append(c[int(idx)])
            else:
                key = key.replace("\\.", ".")
                if isinstance(c, dict) and key in c:
                    nxt.append(c[key])
        cur = nxt
    if star:
        return cur
    if not cur:
        raise KeyError(path)
    return cur[0]


def _data(r: Res) -> Any:
    if r.data is None:
        raise ValueError("stdout is not JSON")
    return r.data


def _rec(ctx, v: Any) -> str:
    """How an expected value appears in a check description: captured server
    values as ``<var>``, then normalised (descriptions are diffed)."""
    return ctx.norm.scalar(json.dumps(ctx.expand(v, record=True)))


def _rec_s(ctx, s: str) -> str:
    return ctx.norm.scalar(ctx.expand(s, record=True))


def _mk(fn: Callable[[Res], bool], desc: str):
    def chk(r: Res, ctx) -> tuple[bool, str]:
        return fn(r), _rec_s(ctx, desc)
    chk.desc = desc  # type: ignore[attr-defined]
    return chk


def jp(path: str, expected: Any):
    def f(r: Res, ctx):
        exp = ctx.expand(expected)
        try:
            got = get_path(_data(r), path)
        except (KeyError, ValueError) as e:
            return False, f"{path} == {_rec(ctx, expected)} (missing: {e})"
        return got == exp, f"{path} == {_rec(ctx, expected)}" + ("" if got == exp else f" (got {ctx.norm.scalar(json.dumps(got))[:200]})")
    return f


def jp_has(path: str, item: Any):
    """Value at path (string or list) contains ``item``."""
    def f(r: Res, ctx):
        exp = ctx.expand(item)
        try:
            got = get_path(_data(r), path)
        except (KeyError, ValueError):
            return False, f"{path} contains {_rec(ctx, item)} (missing)"
        return exp in got, f"{path} contains {_rec(ctx, item)}"
    return f


def jp_absent(path: str):
    def f(r: Res, ctx):
        try:
            get_path(_data(r), path)
            return False, f"{path} absent (present)"
        except KeyError:
            return True, f"{path} absent"
    return f


def jp_len(path: str, n: int):
    def f(r: Res, ctx):
        try:
            got = get_path(_data(r), path)
        except (KeyError, ValueError):
            return False, f"len({path}) == {n} (missing)"
        return len(got) == n, f"len({path}) == {n}" + ("" if len(got) == n else f" (got {len(got)})")
    return f


def jp_true(path: str, pred: Callable[[Any], bool], desc: str):
    def f(r: Res, ctx):
        try:
            return bool(pred(get_path(_data(r), path))), desc
        except (KeyError, ValueError):
            return False, f"{desc} (missing {path})"
    return f


def has(*subs: str, where: str = "out"):
    def f(r: Res, ctx):
        text = r.out if where == "out" else r.err
        miss = [s for s in subs if ctx.expand(s) not in text]
        return not miss, f"{where} contains " + ", ".join(repr(_rec_s(ctx, s)) for s in subs)
    return f


def err_has(*subs: str):
    return has(*subs, where="err")


def lacks(*subs: str, where: str = "out"):
    def f(r: Res, ctx):
        text = r.out if where == "out" else r.err
        bad = [s for s in subs if ctx.expand(s) in text]
        return not bad, f"{where} lacks " + ", ".join(repr(_rec_s(ctx, s)) for s in subs)
    return f


def matches(regex: str, where: str = "out"):
    rx = re.compile(regex, re.MULTILINE)

    def f(r: Res, ctx):
        return bool(rx.search(r.out if where == "out" else r.err)), f"{where} =~ /{regex}/"
    return f


def lines_eq(*expected: str):
    def f(r: Res, ctx):
        got = [ln.strip() for ln in r.out.strip().splitlines()]
        exp = [ctx.expand(e) for e in expected]
        return got == exp, f"stdout lines == {[_rec_s(ctx, e) for e in expected]}" + ("" if got == exp else f" (got {[ctx.norm.scalar(g) for g in got][:20]})")
    return f


def pred(fn: Callable[[Res], bool], desc: str):
    return _mk(fn, desc)


def cap_jp(path: str) -> Callable[[Res], str]:
    return lambda r: get_path(_data(r), path)


def cap_re(regex: str, where: str = "out") -> Callable[[Res], str]:
    rx = re.compile(regex)

    def f(r: Res) -> str:
        m = rx.search(r.out if where == "out" else r.err)
        if not m:
            raise ValueError(f"/{regex}/ not found")
        return m.group(1)
    return f


def obj(kind: str, name: str, api: str = "v1", labels: dict | None = None, **rest) -> dict:
    meta: dict = {"name": name}
    if labels:
        meta["labels"] = labels
    return {"apiVersion": api, "kind": kind, "metadata": meta, **rest}


def cm(name: str, data: dict | None = None, labels: dict | None = None) -> dict:
    return obj("ConfigMap", name, labels=labels, data=data or {})


def deployment(name: str, image: str = "${img_pause}", replicas: int = 1, labels: dict | None = None, container: str = "app", **spec_extra) -> dict:
    sel = {"app": name}
    return obj("Deployment", name, api="apps/v1", labels=labels, spec={
        "replicas": replicas,
        "selector": {"matchLabels": sel},
        "template": {"metadata": {"labels": sel}, "spec": {"containers": [{"name": container, "image": image}], "terminationGracePeriodSeconds": 1}},
        **spec_extra,
    })


def crd(plural: str = "skewwidgets", kind: str = "SkewWidget", group: str = "${crdgroup}") -> dict:
    """A namespaced CRD with status + scale subresources and printer columns."""
    return {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        # The run-id label lets an interrupted run recognise (and only then delete) its own CRD.
        "metadata": {"name": f"{plural}.{group}", "labels": {"skew.rustkube.dev/run-id": "${run_id}"}},
        "spec": {
            "group": group,
            "scope": "Namespaced",
            "names": {"plural": plural, "singular": kind.lower(), "kind": kind, "listKind": f"{kind}List", "shortNames": ["skw"]},
            "versions": [{
                "name": "v1",
                "served": True,
                "storage": True,
                "subresources": {"status": {}, "scale": {"specReplicasPath": ".spec.replicas", "statusReplicasPath": ".status.replicas"}},
                "additionalPrinterColumns": [
                    {"name": "Color", "type": "string", "jsonPath": ".spec.color"},
                    {"name": "Replicas", "type": "integer", "jsonPath": ".spec.replicas"},
                    {"name": "Phase", "type": "string", "jsonPath": ".status.phase"},
                    {"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp"},
                ],
                "schema": {"openAPIV3Schema": {
                    "type": "object",
                    "properties": {
                        "spec": {"type": "object", "properties": {"color": {"type": "string"}, "replicas": {"type": "integer"}}},
                        "status": {"type": "object", "properties": {
                            "phase": {"type": "string"},
                            "replicas": {"type": "integer"},
                            "conditions": {"type": "array", "items": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}},
                        }},
                    },
                }},
            }],
        },
    }


def crd_steps(prefix: str = "crd") -> list[Step]:
    """Create the per-run CRD and wait until it is Established and served.

    The create returns the object so its uid is captured (``crd_uid``): cleanup
    deletes the CRD with that uid as a precondition, i.e. only the object this
    run created, never a cluster-wide CRD someone else owns."""
    return [
        k(f"{prefix}-create", "create", "-f", "-", "-o", "json", stdin=crd(), namespaced=False, parse="json",
          capture={"crd_uid": cap_jp("metadata.uid")}, drop=["status"],
          checks=[jp("metadata.name", "skewwidgets.${crdgroup}"), jp("spec.group", "${crdgroup}"),
                  jp("metadata.labels.skew\\.rustkube\\.dev/run-id", "${run_id}"), jp_true("metadata.uid", bool, "uid assigned")]),
        k(f"{prefix}-established", "wait", "--for=condition=Established", "crd/skewwidgets.${crdgroup}", "--timeout=60s",
          namespaced=False, checks=[has("condition met")], timeout=70),
        k(f"{prefix}-served", "get", "skewwidgets.${crdgroup}", "-o", "name", retry=30, compare="rc"),
    ]


def widget(name: str, color: str = "red", replicas: int = 1) -> dict:
    return {"apiVersion": "${crdgroup}/v1", "kind": "SkewWidget", "metadata": {"name": name}, "spec": {"color": color, "replicas": replicas}}


def ctr(name: str, *cmd: str, image: str = "${img_busybox}", **extra) -> dict:
    c: dict = {"name": name, "image": image, **extra}
    if cmd:
        c["command"] = list(cmd)
    return c


def pod(name: str, *containers: dict, labels: dict | None = None, **spec) -> dict:
    return obj("Pod", name, labels=labels or {"app": name},
               spec={"containers": list(containers), "terminationGracePeriodSeconds": 1, **spec})


def pending_pod(name: str) -> dict:
    """A pod no scheduler can place: identical (Pending, no node) in every profile."""
    return pod(name, ctr("c", "sleep", "3600"), nodeSelector={"skew.rustkube.dev/unschedulable": "true"})


def wait_ready(id: str, target: str, timeout: int = 180) -> Step:
    return k(id, "wait", "--for=condition=Ready", target, f"--timeout={timeout}s", requires=NODES, timeout=timeout + 10, compare="rc")
