from __future__ import annotations

import time

from ..dsl import (bg_start, bg_stop, bg_wait, cap_jp, cm, crd_steps, err_has, has, jp, jp_true, k, lines_eq, py, widget)
from ..engine import Res

WATCH = "/api/v1/namespaces/${ns}/configmaps?watch=1&timeoutSeconds=3"


def _types(expected: list[str]):
    def f(r: Res, ctx):
        got = [e.get("type") for e in (r.data or [])]
        return got == expected, f"event types == {expected}" + ("" if got == expected else f" (got {got})")
    return f


def _rv_increasing(r: Res, ctx):
    rvs = [int(e["object"]["metadata"]["resourceVersion"]) for e in (r.data or []) if e.get("type") != "ERROR"]
    return all(a < b for a, b in zip(rvs, rvs[1:])), "event resourceVersions strictly increase"


def _initial_events_end(r: Res, ctx):
    evs = r.data or []
    added = [e for e in evs if e.get("type") == "ADDED"]
    bm = [e for e in evs if e.get("type") == "BOOKMARK"
          and (e["object"].get("metadata", {}).get("annotations") or {}).get("k8s.io/initial-events-end") == "true"]
    ok = len(added) == 2 and len(bm) == 1 and evs.index(bm[0]) == 2
    return ok, "2 initial ADDED events then a BOOKMARK annotated k8s.io/initial-events-end=true"


def _drop_periodic_bookmarks(evs):
    return [e for e in evs if e.get("type") != "BOOKMARK"
            or (e["object"].get("metadata", {}).get("annotations") or {}).get("k8s.io/initial-events-end") == "true"]


def _sleep(seconds: float):
    def f(ctx):
        time.sleep(seconds)
        return Res(0)
    return f


def steps():
    return crd_steps() + [
        # kubectl get -w: ADDED / MODIFIED / DELETED delivered in order.
        bg_start("watch", "get", "configmaps", "-l", "w=1", "--watch", "--output-watch-events", "-o", "json"),
        py("watch-settle", _sleep(1.5), compare="none", parse="none"),
        k("w1-create", "create", "-f", "-", "-o", "name", stdin=cm("w1", {"x": "1"}, labels={"w": "1"}), checks=[lines_eq("configmap/w1")]),
        k("w1-patch", "patch", "configmap", "w1", "--type=merge", "-p", '{"data":{"x":"2"}}', checks=[has("configmap/w1 patched")]),
        k("w1-delete", "delete", "configmap", "w1", checks=[has('configmap "w1" deleted')]),
        bg_wait("watch-drained", "watch", until=lambda t: t.count('"type": "DELETED"') >= 1 or t.count('"type":"DELETED"') >= 1),
        bg_stop("watch-stop", "watch", parse="json-stream", rv="rank", checks=[_types(["ADDED", "MODIFIED", "DELETED"]), _rv_increasing]),
        # Watch resumes from a resourceVersion (raw watch, server closes after timeoutSeconds).
        k("w2-create", "create", "-f", "-", "-o", "json", parse="json", stdin=cm("w2", {"y": "0"}, labels={"w": "2"}),
          capture={"rv_w2": cap_jp("metadata.resourceVersion")}),
        k("w2-patch-1", "patch", "configmap", "w2", "--type=merge", "-p", '{"data":{"y":"1"}}'),
        k("w2-patch-2", "patch", "configmap", "w2", "--type=merge", "-p", '{"data":{"y":"2"}}'),
        k("w2-delete", "delete", "configmap", "w2"),
        k("watch-resume-rv", "get", "--raw", WATCH + "&labelSelector=w%3D2&resourceVersion=${rv_w2}", parse="json-stream", rv="rank", timeout=20,
          checks=[_types(["MODIFIED", "MODIFIED", "DELETED"]), _rv_increasing]),
        k("watch-resume-rv-0", "get", "--raw", WATCH + "&labelSelector=w%3D2&resourceVersion=0", parse="json-stream", timeout=20,
          checks=[_types([])]),
        # WatchList: initial ADDED events then the initial-events-end bookmark.
        k("w3-create", "create", "-f", "-", "-o", "name",
          stdin={"apiVersion": "v1", "kind": "List", "items": [cm("w3a", labels={"w": "3"}), cm("w3b", labels={"w": "3"})]}),
        k("watch-list", "get", "--raw", WATCH + "&labelSelector=w%3D3&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true",
          parse="json-stream", rv="rank", timeout=20, filter=_drop_periodic_bookmarks, checks=[_initial_events_end]),
        k("watch-bad-rv", "get", "--raw", WATCH + "&resourceVersion=notanumber", rc=1, timeout=20, checks=[err_has('Invalid value: "notanumber"')]),
        # kubectl wait --for=delete / condition / jsonpath.
        k("wd-create", "create", "configmap", "wd"),
        bg_start("wait-delete", "wait", "--for=delete", "configmap/wd", "--timeout=30s"),
        py("wait-delete-settle", _sleep(1.5), compare="none", parse="none"),
        k("wd-delete", "delete", "configmap", "wd"),
        bg_wait("wait-delete-done", "wait-delete", until=lambda t: "condition met" in t or "deleted" in t, timeout=35),
        bg_stop("wait-delete-result", "wait-delete", rc=0, checks=[has("configmap/wd condition met")]),
        k("wait-delete-absent", "wait", "--for=delete", "configmap/never-existed", "--timeout=5s", rc=None, compare="full"),
        k("wid-create", "create", "-f", "-", stdin=widget("wid1")),
        bg_start("wait-condition", "wait", "--for=condition=Ready", "skewwidget.${crdgroup}/wid1", "--timeout=30s"),
        py("wait-condition-settle", _sleep(1.5), compare="none", parse="none"),
        k("wid-ready", "patch", "skewwidget.${crdgroup}", "wid1", "--subresource=status", "--type=merge",
          "-p", '{"status":{"conditions":[{"type":"Ready","status":"True","reason":"Test"}]}}', checks=[has("patched")]),
        bg_wait("wait-condition-done", "wait-condition", until=lambda t: "condition met" in t, timeout=35),
        bg_stop("wait-condition-result", "wait-condition", rc=0, checks=[has("skewwidget.${crdgroup}/wid1 condition met")]),
        k("wait-condition-already", "wait", "--for=condition=Ready", "skewwidget.${crdgroup}/wid1", "--timeout=5s", checks=[has("condition met")]),
        k("wait-jsonpath", "wait", "--for=jsonpath={.spec.color}=red", "skewwidget.${crdgroup}/wid1", "--timeout=10s", checks=[has("condition met")]),
        k("wait-timeout", "wait", "--for=condition=Ready", "configmap/w3a", "--timeout=2s", rc=1, timeout=20,
          checks=[err_has("timed out waiting for the condition")]),
        k("wait-create", "wait", "--for=create", "configmap/w3b", "--timeout=5s", checks=[has("condition met")]),
    ]


_ = jp_true, jp  # re-exported for group authors
