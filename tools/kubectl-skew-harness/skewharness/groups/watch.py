from __future__ import annotations

import json
import re
import threading
import time

from ..dsl import (
    bg_start,
    bg_stop,
    bg_wait,
    cap_jp,
    cm,
    crd_steps,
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
from ..normalize import INITIAL_EVENTS_END

WATCH = "/api/v1/namespaces/${ns}/configmaps?watch=1&timeoutSeconds=3"


def _types(expected: list[str]):
    def f(r: Res, ctx):
        got = [e.get("type") for e in (r.data or [])]
        return got == expected, f"event types == {expected}" + ("" if got == expected else f" (got {got})")
    return f


def _rv_increasing(r: Res, ctx):
    rvs = [int(e["object"]["metadata"]["resourceVersion"]) for e in (r.data or []) if e.get("type") != "ERROR"]
    return all(a < b for a, b in zip(rvs, rvs[1:])), "event resourceVersions strictly increase"


def _is_end(e) -> bool:
    if not isinstance(e, dict) or e.get("type") != "BOOKMARK":
        return False
    obj = e.get("object")
    if not isinstance(obj, dict):
        return False
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        return False
    ann = meta.get("annotations")
    return isinstance(ann, dict) and ann.get(INITIAL_EVENTS_END) == "true"


def _event_name(e) -> str | None:
    if not isinstance(e, dict):
        return None
    obj = e.get("object")
    if not isinstance(obj, dict):
        return None
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        return None
    name = meta.get("name")
    return name if isinstance(name, str) else None


def _initial_events_end(r: Res, ctx):
    evs = r.data if isinstance(r.data, list) else []
    end_indices = [i for i, e in enumerate(evs) if _is_end(e)]
    if len(end_indices) != 1 or end_indices[0] != 2:
        ok = False
    else:
        before = evs[:2]
        after = evs[3:]
        before_names = [_event_name(e) for e in before if isinstance(e, dict) and e.get("type") == "ADDED"]
        ok = (
            len(before_names) == 2
            and set(before_names) == {"w3a", "w3b"}
            and all(isinstance(e, dict) and e.get("type") == "BOOKMARK" and not _is_end(e) for e in after)
        )
    return ok, "2 initial ADDED events then a BOOKMARK annotated k8s.io/initial-events-end=true"


def _bookmark_covers_initial(r: Res, ctx):
    """The end bookmark carries the snapshot RV: it may be newer than the last
    initial event (an unrelated write in between), never older."""
    evs = r.data if isinstance(r.data, list) else []
    try:
        end_indices = [i for i, e in enumerate(evs) if _is_end(e)]
        if len(end_indices) != 1:
            return False, "initial-events-end bookmark RV >= every initial ADDED RV"
        end_idx = end_indices[0]
        added = [int(e["object"]["metadata"]["resourceVersion"]) for e in evs[:end_idx] if isinstance(e, dict) and e.get("type") == "ADDED"]
        bm = int(evs[end_idx]["object"]["metadata"]["resourceVersion"])
    except (KeyError, ValueError, TypeError):
        return False, "initial-events-end bookmark RV >= every initial ADDED RV (unparseable RVs)"
    return bool(added) and bm >= max(added), "initial-events-end bookmark RV >= every initial ADDED RV"


WATCH_EVENT_TYPES = frozenset({"ADDED", "MODIFIED", "DELETED", "BOOKMARK", "ERROR"})


def is_watch_event(e) -> bool:
    """A Kubernetes ``metav1.WatchEvent``: ``type`` is one of the five event types
    and ``object`` is an object (an unrelated ConfigMap / Status is not one)."""
    return (isinstance(e, dict) and set(e) == {"type", "object"} and e.get("type") in WATCH_EVENT_TYPES
            and isinstance(e.get("object"), dict))


def parse_watch_body(raw: bytes | str) -> list[dict]:
    """Strictly parse a JSON watch response body: ``""`` (no events) or
    newline-delimited JSON where every document is a WatchEvent. Plain text,
    a non-WatchEvent document or trailing garbage raises ``ValueError``."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    if text == "":
        return []
    if not text.strip():
        raise ValueError("watch body is whitespace only")
    events = []
    dec = json.JSONDecoder()
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            if line == "" or line == "\r":
                continue
            raise ValueError(f"watch body line {n} is blank but not empty")
        obj, end = dec.raw_decode(line.strip())
        if end != len(line.strip()):
            raise ValueError(f"watch body line {n}: trailing data after a JSON document")
        if not is_watch_event(obj):
            raise ValueError(f"watch body line {n} is not a WatchEvent: {json.dumps(obj)[:80]}")
        events.append(obj)
    return events


def _strict_events(r: Res) -> list[dict] | None:
    """Events of an HTTP watch response, validated against the raw body when it is
    available (KubeClient responses); ``None`` when the payload is not a valid
    WatchEvent stream."""
    if r.raw is not None:
        try:
            return parse_watch_body(r.raw)
        except (ValueError, UnicodeDecodeError):
            return None
    d = r.data if isinstance(r.data, dict) else {}
    if isinstance(d.get("events"), list):  # protobuf watch, already decoded frame by frame
        evs = d["events"]
    elif "body" in d:
        body = d["body"]
        if body is None:
            return []
        if isinstance(body, dict) and set(body) == {"stream"} and isinstance(body["stream"], list):
            evs = body["stream"]
        elif isinstance(body, dict):
            evs = [body]
        else:
            return None  # plain text
    else:
        return None
    return evs if all(is_watch_event(e) for e in evs) else None


def _expired(r: Res, ctx):
    """A watch from a too-old RV: the server either rejects it with exactly one
    ERROR event (410 Expired), or, when it still holds the whole history since
    that RV (a fresh kube-apiserver whose watch cache never evicted an event
    replays its current state as ADDED events), streams that history. No w=4
    object exists yet, so the only valid history is an empty stream. Which of
    the two a server does depends on cache eviction / compaction timing, so the
    step compares rc + checks, not the stream.

    The body is validated strictly: an empty body, or exactly one WatchEvent
    ``{"type": "ERROR", "object": <Status 410 Expired>}``. Plain text or any
    other JSON (an unrelated ConfigMap, a bare Status) fails the step."""
    desc = "watch from a too-old RV: exactly one ERROR event 410 Expired, or (history still held) an empty replay"
    evs = _strict_events(r)
    if evs is None:
        return False, desc
    if evs == []:
        return True, desc
    o = evs[0]["object"] if len(evs) == 1 else {}
    expired = (len(evs) == 1 and evs[0]["type"] == "ERROR" and o.get("kind") == "Status" and o.get("code") == 410
               and o.get("reason") == "Expired")
    return expired, desc


def _watch_events(d):
    """HTTP watch response -> [{type, kind, name}] (single-event streams parse as one object)."""
    body = d.get("body")
    evs = body.get("stream") if isinstance(body, dict) and "stream" in body else ([body] if isinstance(body, dict) and body.get("type") else [])
    return {"status": d["status"], "events": evs}


def _expired_filter(d):
    out = _watch_events(d)
    # "too old resource version: 1 (12345)": the current RV is server state, keep the rest.
    for e in out["events"]:
        o = e.get("object") or {}
        if isinstance(o.get("message"), str):
            o["message"] = re.sub(r"\(\d+\)", "(<current-rv>)", o["message"])
    return out


def _bookmark_only(d):
    """allowWatchBookmarks on an idle watch: the server sends a BOOKMARK ~2s
    before timeoutSeconds. Repeated bookmarks are collapsed (timing)."""
    evs = _watch_events(d)["events"]
    types = []
    for e in evs:
        if not types or types[-1] != e.get("type"):
            types.append(e.get("type"))
    bm = next((e for e in evs if e.get("type") == "BOOKMARK"), None)
    shape = None
    if bm:
        o = bm["object"]
        shape = {"kind": o.get("kind"), "apiVersion": o.get("apiVersion"), "metadata_keys": sorted(o.get("metadata", {}))}
    return {"status": d["status"], "types": types, "bookmark": shape}


BOOKMARK_WATCH = "/api/v1/namespaces/${ns}/configmaps?watch=1&allowWatchBookmarks=true&timeoutSeconds=8&labelSelector=w%3D5&resourceVersion=${rv_bm}"


def _watch_with_unrelated_write(ctx) -> Res:
    """Idle (label-filtered) watch with allowWatchBookmarks: the server sends a
    BOOKMARK ~2s before timeoutSeconds carrying its current RV. An unrelated
    ConfigMap write during the watch advances that RV (no event matches the
    selector), so the bookmark is the only thing the client receives."""
    path = ctx.expand(BOOKMARK_WATCH)
    box: dict = {}

    def watch():
        try:
            box["res"] = ctx.client.request("GET", path, timeout=30)
        except Exception as e:  # noqa: BLE001 - reported below
            box["err"] = e
    t = threading.Thread(target=watch, daemon=True)
    t.start()
    time.sleep(1.5)
    ctx.run_kubectl("create", "configmap", "bm-unrelated", "--from-literal=x=1", check=True)
    t.join(40)
    if "res" not in box:
        return Res(1, "", f"watch did not complete: {box.get('err')!r}")
    return box["res"]


def _bookmark_checks(r: Res, ctx):
    evs = _strict_events(r) or []  # plain text / non-WatchEvent JSON: no events, the check fails
    bms = [e for e in evs if e.get("type") == "BOOKMARK"]
    start = int(ctx.vars.get("rv_bm", "0") or 0)
    ok = bool(bms) and len(bms) == len(evs) and all(int(b["object"]["metadata"]["resourceVersion"]) >= start for b in bms)
    return ok, "idle watch with allowWatchBookmarks gets only BOOKMARK events with RV >= the start RV"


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
        # Stopped by the harness: stderr is kill-timing noise ("context canceled"), not compared.
        bg_stop("watch-stop", "watch", parse="json-stream", rv="rank", compare="stdout", checks=[_types(["ADDED", "MODIFIED", "DELETED"]), _rv_increasing]),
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
          parse="json-stream", rv="rank", timeout=20, filter=_drop_periodic_bookmarks, checks=[_initial_events_end, _bookmark_covers_initial]),
        # A watch from a too-old RV fails with 410 Gone (an ERROR event, reason Expired) once the
        # server no longer holds that history; the client then relists and resumes from the list
        # RV without losing events.
        http("watch-expired-410", "/api/v1/namespaces/${ns}/configmaps?watch=1&resourceVersion=1&timeoutSeconds=5&labelSelector=w%3D4",
             timeout=20, filter=_expired_filter, compare="rc", checks=[jp("status", 200), _expired]),
        http("watch-relist", "/api/v1/namespaces/${ns}/configmaps?labelSelector=w%3D4", capture={"rv_relist": cap_jp("body.metadata.resourceVersion")},
             checks=[jp("status", 200), jp_len("body.items", 0)]),
        k("w4-create", "create", "-f", "-", "-o", "name", stdin=cm("w4", {"z": "1"}, labels={"w": "4"}), checks=[lines_eq("configmap/w4")]),
        k("watch-resume-after-relist", "get", "--raw", WATCH + "&labelSelector=w%3D4&resourceVersion=${rv_relist}", parse="json-stream", rv="rank",
          timeout=20, checks=[_types(["ADDED"]), jp("[0].object.metadata.name", "w4")]),
        # resourceVersionMatch=Exact serves the list at exactly the relist RV (w4 did not exist yet).
        http("list-rv-exact", "/api/v1/namespaces/${ns}/configmaps?labelSelector=w%3D4&resourceVersion=${rv_relist}&resourceVersionMatch=Exact",
             checks=[jp("status", 200), jp_len("body.items", 0), jp("body.metadata.resourceVersion", "${rv_relist}")]),
        http("list-rv-not-older-than", "/api/v1/namespaces/${ns}/configmaps?labelSelector=w%3D4&resourceVersion=${rv_relist}&resourceVersionMatch=NotOlderThan",
             checks=[jp("status", 200), jp_len("body.items", 1)]),
        # Plain watch bookmarks: an idle watch with allowWatchBookmarks=true gets a BOOKMARK before it times out.
        http("bookmark-start-rv", "/api/v1/namespaces/${ns}/configmaps?labelSelector=w%3D5", capture={"rv_bm": cap_jp("body.metadata.resourceVersion")},
             compare="rc", checks=[jp("status", 200)]),
        py("watch-bookmark", _watch_with_unrelated_write, timeout=60, filter=_bookmark_only, note="GET " + BOOKMARK_WATCH.replace("${rv_bm}", "<rv_bm>"),
           checks=[jp("status", 200), _bookmark_checks]),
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
