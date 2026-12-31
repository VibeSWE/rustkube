#!/usr/bin/env python3
"""Unit tests for `shadow_soak.py` (no cluster, no systemd, no network).

Run: ``python3 -m unittest discover -s tools/shadow-soak -p 'test_unit.py' -v``
and again with ``PYTHONOPTIMIZE=1`` (safety checks never use ``assert``).
Every cluster, systemd and ``/proc`` interaction goes through a fake
:class:`World`; the `rk-shadow-mirror` contract fixtures in ``fixtures/`` are
copied verbatim from ``crates/rk-shadow-mirror`` at the pinned commit and are
re-checked against the crate sources whenever those are reachable.
"""

from __future__ import annotations

import ast
import collections
import contextlib
import datetime
import errno
import http.server
import inspect
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
import urllib.parse
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import shadow_soak as ss  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


USAGE = read(os.path.join(FIXTURES, "rk-shadow-mirror-usage.txt"))
METRICS = read(os.path.join(FIXTURES, "rk-shadow-mirror-metrics.prom"))
DiskUsage = collections.namedtuple("DiskUsage", "total used free")

RK_VERSION = {"major": "1", "minor": "38", "gitVersion": "v1.38.0", "gitCommit": "rustkube",
              "compiler": "rustc", "goVersion": "rustc", "platform": "linux/amd64"}
K3S_VERSION = {"major": "1", "minor": "33", "gitVersion": "v1.33.4+k3s1",
               "gitCommit": "0123456789abcdef0123456789abcdef01234567", "compiler": "gc", "goVersion": "go1.24"}
MUTATING_KUBECTL = {"apply", "create", "delete", "patch", "replace", "edit", "scale", "label", "annotate",
                    "drain", "cordon", "uncordon", "taint", "rollout", "set", "run", "expose", "cp", "exec"}


def ss_reason(status: int) -> str:
    return {200: "OK", 204: "No Content", 206: "Partial Content", 301: "Moved Permanently", 302: "Found",
            303: "See Other", 307: "Temporary Redirect", 308: "Permanent Redirect", 403: "Forbidden",
            404: "Not Found", 500: "Internal Server Error", 503: "Service Unavailable"}.get(status, "Unknown")


def show_exec_start(unit_text: str) -> str:
    """`systemctl show -p ExecStart` of a unit file (independent of the
    harness parser): one `{ path=... ; argv[]=... ; ... }` per ExecStart=,
    `%%` specifiers resolved, `$$` kept (systemd expands it only at exec)."""
    joined = re.sub(r"\\\n[ \t]*", " ", unit_text)
    out = []
    for line in joined.splitlines():
        if line.startswith("ExecStart="):
            argv = [a.replace("%%", "%") for a in shlex.split(line[len("ExecStart="):])]
            out.append(f"{{ path={argv[0]} ; argv[]={' '.join(argv)} ; ignore_errors=no ; start_time=[n/a] ; "
                       "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }")
    return "\n".join(out)


def smaps_rollup(pss_kib: int) -> str:
    return (f"55d0c0000000-7ffd00000000 ---p 00000000 00:00 0                          [rollup]\n"
            f"Rss:              {pss_kib + 64} kB\nPss:              {pss_kib} kB\nPss_Anon:         {pss_kib} kB\n"
            "Private_Dirty:      1024 kB\n")


def metrics_text(**overrides: float) -> str:
    """The pinned exposition with selected values replaced."""
    out = []
    for line in METRICS.splitlines():
        name = line.split(" ", 1)[0]
        short = name.replace("rk_shadow_mirror_", "")
        if not line.startswith("#") and short in overrides:
            line = f"{name} {overrides[short]:g}"
        out.append(line)
    return "\n".join(out) + "\n"


class Cluster:
    def __init__(self, server: str, version: dict[str, str], uids: dict[str, str],
                 can_i: Optional[dict[str, bool]] = None) -> None:
        self.server = server
        self.version = version
        #: When set, `/version` returns this raw string verbatim (e.g. HTML).
        self.raw_version: Optional[str] = None
        self.uids = uids
        self.can_i: dict[str, Optional[bool]] = (
            dict(can_i) if can_i is not None else {v: v in ("get", "list", "watch")
                                                   for v in ("get", "list", "watch", *ss.SOURCE_FORBIDDEN_VERBS)}
        )
        self.readyz = (True, "ok")
        self._metrics_override: Optional[str] = None
        #: target write commits so far; every /metrics scrape sees 40 more
        #: (`commit_latency_ms` sets where they land in the histogram).
        self.commits = 0
        self.commit_step = 40
        self.commit_latency_ms = 20.0
        #: per-scrape [(latency_ms, commits), ...] overriding step/latency
        self.commit_mix: Optional[list[tuple[float, int]]] = None
        #: finite `le` bounds (RustKube's ladder carries the exact 0.25 SLO bound)
        self.commit_bounds = ["0.005", "0.025", "0.1", "0.25", "0.5", "1"]
        self.commit_buckets: dict[str, int] = {}
        self.items: dict[str, list[dict[str, Any]]] = {p: [] for p in ss.DEFAULT_QUIESCE_PATHS}
        self.rv = 100
        self.bump_on_list = False
        #: collection metadata.resourceVersion; `churn_on_list` advances ONLY it
        #: (a create+delete between two LISTs leaves the item set unchanged).
        self.collection_rv = 500
        self.churn_on_list = False
        self.omit_collection_rv = False
        #: `auth can-i --list` extras per namespace: (resource, urls, names, verbs) table cells.
        self.ns_rules: dict[str, list[tuple[str, str, str, str]]] = {}
        self.list_incomplete: set[str] = set()
        #: extra collections served whole (e.g. K3s ETCDSnapshotFile objects)
        self.raw_lists: dict[str, list[Any]] = {}
        self.list_fail: set[str] = set()
        self.namespaces_unlistable = False
        #: rules listing omits non-read cluster verbs (an authorizer that
        #: answers SubjectAccessReviews but cannot enumerate rules).
        self.list_hides_cluster_writes = False
        #: `auth can-i <verb> <res> --subresource=<sub>` answers, keyed (verb, res, sub).
        self.sub_can_i: dict[tuple[str, str, str], Optional[bool]] = {}
        #: emit the read grant as one `*.*` rule (covers nodes/proxy) instead
        #: of explicit resources.
        self.star_read_rule = False
        #: HTTP status (or status sequence for redirects/retries) kubectl logs
        #: for a `get --raw` path (default: 200 when served, else 404); `None`
        #: = no status line logged.
        self.http_status: dict[str, Any] = {}
        #: namespace LIST page size (`?limit=` is honoured down to this) and
        #: pagination faults: "cycle" repeats a token, "malformed" returns a
        #: non-string continue, "endless" never stops.
        self.ns_page_size = 2
        self.ns_page_fault = ""

    @property
    def metrics(self) -> str:
        if self._metrics_override is not None:
            return self._metrics_override
        return ("apiserver_storage_db_total_size_in_bytes{cluster=\"a\"} 1048576\n"
                "apiserver_storage_objects{resource=\"pods\"} 12\n" + self.commit_histogram_text())

    @metrics.setter
    def metrics(self, text: str) -> None:
        self._metrics_override = text

    def commit_histogram_text(self) -> str:
        """RustKube-shaped cumulative `etcd_request_duration_seconds` buckets:
        each scrape adds `commit_step` write commits at `commit_latency_ms`
        (plus an unrelated read series the harness must ignore)."""
        bounds = [*self.commit_bounds, "+Inf"]
        for latency_ms, n in self.commit_mix or [(self.commit_latency_ms, self.commit_step)]:
            for bound in bounds:
                if bound == "+Inf" or latency_ms / 1000.0 <= float(bound):
                    self.commit_buckets[bound] = self.commit_buckets.get(bound, 0) + n
            self.commits += n
        out = ["# TYPE etcd_request_duration_seconds histogram"]
        for bound in bounds:
            out.append('etcd_request_duration_seconds_bucket{operation="update",group="coordination.k8s.io",'
                       f'resource="leases",le="{bound}"}} {self.commit_buckets.get(bound, 0)}')
        out.append('etcd_request_duration_seconds_bucket{operation="get",group="",resource="pods",le="+Inf"} 999999')
        out.append('etcd_request_duration_seconds_count{operation="update",group="coordination.k8s.io",'
                   f'resource="leases"}} {self.commits}')
        return "\n".join(out) + "\n"

    def can_i_list(self, ns: str) -> tuple[int, str, str]:
        """`kubectl auth can-i --list` table, tabwriter-shaped like kubectl's."""
        if ns in self.list_fail:
            return 1, "", "Error from server (Forbidden): selfsubjectrulesreviews is forbidden"
        reads = [v for v in ("get", "list", "watch") if self.can_i.get(v)]
        writes = [v for v in ss.SOURCE_FORBIDDEN_VERBS if self.can_i.get(v) and not self.list_hides_cluster_writes]
        rows = [("Resources", "Non-Resource URLs", "Resource Names", "Verbs"),
                ("selfsubjectaccessreviews.authorization.k8s.io", "[]", "[]", "[create]"),
                ("selfsubjectrulesreviews.authorization.k8s.io", "[]", "[]", "[create]"),
                ("selfsubjectreviews.authentication.k8s.io", "[]", "[]", "[create]")]
        if reads and self.star_read_rule:
            rows.append(("*.*", "[]", "[]", f"[{' '.join(reads)}]"))
        elif reads:
            # A properly scoped read-only ServiceAccount: explicit resources
            # (plus harmless read subresources such as pods/log and scale).
            for res in ("namespaces", "configmaps", "services", "pods", "pods/log", "secrets", "nodes",
                        "deployments.apps", "deployments.apps/scale",
                        "customresourcedefinitions.apiextensions.k8s.io"):
                rows.append((res, "[]", "[]", f"[{' '.join(reads)}]"))
        if writes:
            rows.append(("*.*", "[]", "[]", f"[{' '.join(writes)}]"))
        rows += [("", "[/api/* /apis/* /version]", "[]", "[get]"), ("", "[/healthz /livez]", "[]", "[get head]")]
        rows += self.ns_rules.get(ns, [])
        widths = [max(len(r[i]) for r in rows) for i in range(3)]
        text = "".join("   ".join(c.ljust(widths[i]) for i, c in enumerate(r[:3])) + "   " + r[3] + "\n" for r in rows)
        err = ("warning: the list may be incomplete: webhook authorizer does not support user rule resolution\n"
               if ns in self.list_incomplete else "")
        return 0, text, err

    def collection(self, path: str, items: list[dict[str, Any]]) -> str:
        if self.churn_on_list:
            self.collection_rv += 1
        doc: dict[str, Any] = {"kind": "List", "apiVersion": "v1", "items": items}
        if not self.omit_collection_rv:
            doc["metadata"] = {"resourceVersion": str(self.collection_rv)}
        return json.dumps(doc)

    def namespaces_page(self, query: str) -> tuple[int, str, str]:
        q = urllib.parse.parse_qs(query)
        everything = [{"metadata": {"name": n, "uid": u, "resourceVersion": "7"}} for n, u in sorted(self.uids.items())]
        everything += self.items["/api/v1/namespaces"] + [{"metadata": {"name": "x", "namespace": "d", "uid": "u",
                                                                          "resourceVersion": str(self.rv)}}]
        limit = min(int(q.get("limit", ["0"])[0]) or len(everything), self.ns_page_size)
        token = q.get("continue", [""])[0]
        start = int(token.split("-")[1]) if token else 0
        page = everything[start:start + limit]
        nxt: Any = f"tok-{start + limit}" if start + limit < len(everything) else ""
        if self.ns_page_fault == "cycle" and nxt:
            nxt = "tok-0"
        elif self.ns_page_fault == "malformed" and nxt:
            nxt = {"token": nxt}
        elif self.ns_page_fault == "endless":
            nxt = f"tok-{start + 1}-endless"
            page = []
        md: dict[str, Any] = {"resourceVersion": str(self.collection_rv)}
        if nxt:
            md["continue"] = nxt
        return 0, json.dumps({"kind": "NamespaceList", "apiVersion": "v1", "metadata": md, "items": page}), ""

    def get_raw(self, path: str) -> tuple[int, str, str]:
        base, _, query = path.partition("?")
        if base in self.raw_lists:
            return 0, json.dumps({"kind": "List", "metadata": {}, "items": self.raw_lists[base]}), ""
        if base == "/api/v1/namespaces" and query:
            if self.namespaces_unlistable:
                return 1, "", "Error from server (Forbidden): namespaces is forbidden"
            return self.namespaces_page(query)
        if path == "/version":
            return 0, (self.raw_version if self.raw_version is not None else json.dumps(self.version)), ""
        if path == "/readyz":
            ok, body = self.readyz
            return (0, body, "") if ok else (1, "", body)
        if path == "/metrics":
            return 0, self.metrics, ""
        m = re.match(r"^/api/v1/namespaces/([a-z0-9-]+)$", path)
        if m:
            uid = self.uids.get(m.group(1))
            if uid is None:
                return 1, "", "Error from server (NotFound): namespaces not found"
            return 0, json.dumps({"metadata": {"name": m.group(1), "uid": uid}}), ""
        if path == "/api/v1/namespaces" and self.namespaces_unlistable:
            return 1, "", "Error from server (Forbidden): namespaces is forbidden"
        if path in self.items:
            if self.bump_on_list:
                self.rv += 1
            items = self.items[path] + [{"metadata": {"name": "x", "namespace": "d", "uid": "u",
                                                      "resourceVersion": str(self.rv)}}]
            if path == "/api/v1/namespaces":
                items = [{"metadata": {"name": n, "uid": u, "resourceVersion": "7"}}
                         for n, u in sorted(self.uids.items())] + items
            return 0, self.collection(path, items), ""
        return 1, "", "Error from server (NotFound): the server could not find the requested resource"


class World:
    """Fake subprocess/HTTP/proc/disk environment recording every call."""

    def __init__(self, tmp: str) -> None:
        self.tmp = tmp
        self.calls: list[list[str]] = []
        self.clusters: dict[tuple[str, str], Cluster] = {}
        self.http: dict[str, tuple[Optional[int], str]] = {}
        self.http_seq: dict[str, list[tuple[Optional[int], str]]] = {}
        self.help_text = USAGE
        self.verify_results: list[tuple[int, str]] = []
        self.unit = {"ActiveState": "active", "MainPID": "4242", "NRestarts": "0", "Id": "rk-shadow-mirror.service",
                     "DropInPaths": "", "NeedDaemonReload": "no"}
        #: SIGTERM blocked (signal mask) when each systemctl verb ran
        self.sigterm_blocked: list[tuple[str, bool]] = []
        #: systemd unit search path the harness sees (both scopes).
        self.unit_dirs = [os.path.join(tmp, "systemd-units")]
        self.tcp_open_result = False
        self.free = 500 * ss.GIB
        self.total = 1000 * ss.GIB
        self.execs: list[tuple[str, list[str]]] = []
        self.now = 1_800_000_000.0
        self.slept: list[float] = []
        self.proc_root = os.path.join(tmp, "proc")
        os.makedirs(self.proc_root)
        self.set_proc(4242, rss_kib=200 * 1024, fds=40, argv=["/opt/rk/bin/rk-shadow-mirror", "mirror"])
        self.out = io.StringIO()
        self.err = io.StringIO()
        #: extra Env members (co-resident voter seams: euid, $HOME, bind probe, load)
        self.env_extra: dict[str, Any] = {}

    def set_proc(self, pid: int, rss_kib: int, fds: int, argv: list[str], state: str = "S") -> None:
        d = os.path.join(self.proc_root, str(pid))
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(os.path.join(d, "fd"))
        with open(os.path.join(d, "status"), "w") as fh:
            fh.write(f"Name:\trk-shadow-mirro\nVmPeak:\t 999999 kB\nVmRSS:\t {rss_kib} kB\n")
        with open(os.path.join(d, "stat"), "w") as fh:
            fh.write(f"{pid} (rk-shadow-mirro) {state} 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
        for i in range(fds):
            open(os.path.join(d, "fd", str(i)), "w").close()
        with open(os.path.join(d, "cmdline"), "wb") as fh:
            fh.write(b"\0".join(a.encode() for a in argv) + b"\0")

    def drop_proc(self, pid: int) -> None:
        shutil.rmtree(os.path.join(self.proc_root, str(pid)), ignore_errors=True)

    # -- Env members
    def run(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        prog = os.path.basename(argv[0])
        if prog == "kubectl":
            kc = ctx = ""
            rest = []
            for a in argv[1:]:
                if a.startswith("--kubeconfig="):
                    kc = a.split("=", 1)[1]
                elif a.startswith("--context="):
                    ctx = a.split("=", 1)[1]
                elif a.startswith("--request-timeout=") or a == "-v=6":
                    pass
                else:
                    rest.append(a)
            cl = self.clusters.get((os.path.realpath(kc), ctx))
            if cl is None:
                return 1, "", f"no fake cluster for {kc!r} ctx {ctx!r}"
            if rest[:2] == ["get", "--raw"]:
                rc, out, err = cl.get_raw(rest[2])
                if "-v=6" not in argv:
                    return rc, out, err
                status = cl.http_status.get(rest[2].partition("?")[0], 200 if rc == 0 else 404)
                log = "I1205 00:00:00.000000   4242 loader.go:402] Config loaded from file:  x\n"
                if status is not None:
                    seq = list(status) if isinstance(status, (list, tuple)) else [status]
                    url = cl.server.rstrip("/") + rest[2] + ("&" if "?" in rest[2] else "?") + "timeout=30s"
                    for st_code in seq:
                        log += (f'I1205 00:00:00.000100   4242 round_trippers.go:632] "Response" verb="GET" '
                                f'url="{url}" status="{st_code} {ss_reason(st_code)}" milliseconds=3\n')
                return rc, out, log + err
            if rest[:2] == ["config", "view"]:
                return 0, json.dumps({"clusters": [{"name": "c", "cluster": {"server": cl.server}}]}), ""
            if rest[:3] == ["auth", "can-i", "--list"]:
                ns = rest[3].split("=", 1)[1] if len(rest) > 3 and rest[3].startswith("--namespace=") else ""
                return cl.can_i_list(ns)
            if rest[:2] == ["auth", "can-i"]:
                sub = next((a.split("=", 1)[1] for a in rest if a.startswith("--subresource=")), "")
                if sub:
                    ans = cl.sub_can_i.get((rest[2], rest[3], sub), False)
                else:
                    ans = cl.can_i.get(rest[2], False)
                if ans is None:
                    return 1, "", "Error from server (InternalError): subjectaccessreviews failed"
                return (0 if ans else 1), ("yes\n" if ans else "no\n"), ""
            return 1, "", "unsupported"
        if prog == "systemctl":
            if hasattr(signal, "pthread_sigmask"):
                verb = next((a for a in argv[1:] if not a.startswith("-")), "")
                blocked = signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, [])
                self.sigterm_blocked.append((verb, blocked))
            if "show" in argv:
                props = [a.split("=", 1)[1] for a in argv if a.startswith("--property=")]
                # a multi-valued property (two ExecStart= commands) prints one line per value
                return 0, "".join(f"{p}={v}\n" for p in props for v in str(self.unit.get(p, "")).split("\n")), ""
            if "stop" in argv:
                self.unit.update({"ActiveState": "inactive", "MainPID": "0"})
                self.drop_proc(4242)
                return 0, "", ""
            if "disable" in argv:
                return 0, "", ""
        if prog == "journalctl":
            return 0, "2026-12-05T00:00:00+0000 host rk-shadow-mirror[4242]: ok\n", ""
        if prog == "rk-shadow-mirror":
            if argv[1:] == ["--help"]:
                return 0, self.help_text, ""
            if argv[1:2] == ["verify"]:
                rc, out = self.verify_results.pop(0)
                return rc, out, ""
        return 127, "", f"unexpected command {argv!r}"

    def http_get(self, url: str, timeout: float, accept: str = "") -> tuple[Optional[int], str]:
        if self.http_seq.get(url):
            return self.http_seq[url].pop(0)
        return self.http.get(url, (None, "connection refused"))

    def env(self) -> ss.Env:
        return ss.Env(run=self.run, http_get=self.http_get, tcp_open=lambda h, p, t: self.tcp_open_result,
                      now=lambda: self.now, sleep=self.slept.append, proc_root=self.proc_root,
                      disk_usage=lambda p: DiskUsage(self.total, self.total - self.free, self.free),
                      execv=lambda path, argv: self.execs.append((path, list(argv))),
                      unit_dirs=lambda scope: list(self.unit_dirs), stdout=self.out, stderr=self.err,
                      **self.env_extra)

    def kubectl_subcommands(self) -> list[list[str]]:
        out = []
        for c in self.calls:
            if os.path.basename(c[0]) == "kubectl":
                out.append([a for a in c[1:] if not a.startswith("--kubeconfig=") and not a.startswith("--context=")
                            and not a.startswith("--request-timeout=") and a != "-v=6"])
        return out


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="shadow-soak-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.w = World(self.tmp)
        self.src_kc = self._file("src.kubeconfig", "apiVersion: v1\nkind: Config\n")
        self.tgt_kc = self._file("tgt.kubeconfig", "apiVersion: v1\nkind: Config\n")
        self.state = os.path.join(self.tmp, "state")
        os.makedirs(self.state)
        self.wal = os.path.join(self.tmp, "data", "store", "wal")
        os.makedirs(self.wal)
        self._file("data/store/wal/seg-0001.wal", "x" * 4096)
        #: three armed K3s-health watchdog state dirs (one per voter host)
        self.wd_dirs = [os.path.join(self.tmp, f"wd-{i}", "rk-shadow", "watchdog") for i in (1, 2, 3)]
        for d in self.wd_dirs:
            os.makedirs(d)
            with open(os.path.join(d, ss.WATCHDOG_BASELINE), "w") as fh:
                json.dump({"schema": ss.WATCHDOG_SCHEMA, "ts": 0, "k3s_nrestarts": 2}, fh)
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        self.bin = self._file("bin/rk-shadow-mirror", "#!/bin/sh\nexit 0\n", 0o755)
        self.src = Cluster("https://src.cluster.invalid:6443", K3S_VERSION,
                           {"kube-system": "uid-src-ks", "default": "uid-src-def", "kube-public": "uid-src-pub"})
        self.tgt = Cluster("https://tgt.cluster.invalid:6443", RK_VERSION,
                           {"kube-system": "uid-tgt-ks", "default": "uid-tgt-def"},
                           can_i={})
        self.w.clusters[(os.path.realpath(self.src_kc), "")] = self.src
        self.w.clusters[(os.path.realpath(self.tgt_kc), "")] = self.tgt
        self.metrics_url = f"http://{ss.DEFAULT_STATUS_ADDR}/metrics"
        self.readyz_url = f"http://{ss.DEFAULT_STATUS_ADDR}/readyz"
        self.w.http[self.metrics_url] = (200, METRICS)
        self.w.http[self.readyz_url] = (200, "ok\n")
        #: three control-plane voters serving their RustKube smaps_rollup
        self.cp_urls = {f"cp-{i}": f"http://cp-{i}.cluster.invalid:9100/smaps_rollup" for i in (1, 2, 3)}
        for url in self.cp_urls.values():
            # 3 x 28 MiB = 84 MiB: inside the COMBINED 384 MiB 3-node gate
            self.w.http[url] = (200, smaps_rollup(28 * 1024))
        self.ledger = os.path.join(self.state, "soak-ledger.jsonl")
        ss.write_identity_pin(self.state, self.live_identity(), self.w.now)
        # the locally installed, render-unit-generated mirror unit rollback authenticates
        self.unit_file = self.install_unit(ss.render_mirror_unit(ss.parse_args(["render-unit", *self.common()])))

    def install_unit(self, text: str, name: str = "rk-shadow-mirror.service") -> str:
        d = self.w.unit_dirs[0]
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o755)
        path = os.path.join(d, name)
        with open(path, "w") as fh:
            fh.write(text)
        os.chmod(path, 0o644)
        # what `systemctl daemon-reload` would now report for the loaded unit
        self.w.unit["FragmentPath"] = path
        self.w.unit["ExecStart"] = show_exec_start(text)
        return path

    def cp_args(self) -> list[str]:
        out = []
        for name, url in self.cp_urls.items():
            out += ["--control-plane-pss", f"{name}={url}"]
        return out

    def health_common(self) -> list[str]:
        return [*self.common(), *self.cp_args(), *self.wd_args()]

    @staticmethod
    def cluster_ident(cl: Cluster) -> dict[str, Any]:
        return {"endpoint": ss.normalize_endpoint(cl.server), "anchor_uids": dict(cl.uids)}

    def live_identity(self) -> dict[str, Any]:
        return {"source": self.cluster_ident(self.src), "target": self.cluster_ident(self.tgt)}

    def _file(self, rel: str, content: str, mode: int = 0o600) -> str:
        p = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(content)
        os.chmod(p, mode)
        return p

    def common(self) -> list[str]:
        return ["--source-kubeconfig", self.src_kc, "--target-kubeconfig", self.tgt_kc,
                "--mirror-bin", self.bin, "--state-dir", self.state]

    def wd_args(self) -> list[str]:
        return [a for d in self.wd_dirs for a in ("--watchdog-dir", d)]

    def beat(self, ts: Optional[float] = None) -> None:
        """Every watchdog heartbeat as of `ts` (default: now)."""
        for d in self.wd_dirs:
            with open(os.path.join(d, ss.WATCHDOG_HEARTBEAT), "w") as fh:
                json.dump({"schema": ss.WATCHDOG_SCHEMA, "ts": self.w.now if ts is None else ts}, fh)

    def run_main(self, argv: list[str]) -> tuple[int, str, str]:
        if getattr(self, "auto_beat", True) and hasattr(self, "wd_dirs"):
            self.beat()  # the watchdog timers keep ticking while the harness runs
        self.w.out = io.StringIO()
        self.w.err = io.StringIO()
        rc = ss.main(argv, self.w.env())
        return rc, self.w.out.getvalue(), self.w.err.getvalue()

    def assert_never_mutates_clusters(self) -> None:
        for sub in self.w.kubectl_subcommands():
            self.assertNotIn(sub[0], MUTATING_KUBECTL, sub)
            ss.ReadOnlyKubectl.check_allowed(sub)  # raises on anything non-read-only


# ---------------------------------------------------------------------------
# rk-shadow-mirror contract
# ---------------------------------------------------------------------------


def _crate_source(rel: str) -> Optional[str]:
    path = os.path.join(REPO, "crates", "rk-shadow-mirror", "src", rel)
    if os.path.isfile(path):
        return read(path)
    try:
        return subprocess.run(["git", "-C", REPO, "show", f"{ss.MIRROR_CONTRACT_COMMIT}:crates/rk-shadow-mirror/src/{rel}"],
                              capture_output=True, text=True, check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None


class ContractTests(Base):
    def test_usage_fixture_flags_equal_harness_flag_set(self) -> None:
        self.assertEqual(ss.parse_usage_flags(USAGE), set(ss.MIRROR_ALL_FLAGS))

    def test_fixture_matches_crate_usage_when_available(self) -> None:
        src = _crate_source("cli.rs")
        if src is None:
            self.skipTest("rk-shadow-mirror sources not reachable")
        m = re.search(r'pub const USAGE: &str = "\\\n(.*?)";\n', src, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), USAGE)
        parsed = set(re.findall(r'^\s+"(--[a-z-]+)"(?: \|[^=]*)? =>', src, re.M))
        parsed |= set(re.findall(r'"-h" \| "(--help)"', src))
        self.assertEqual(parsed, set(ss.MIRROR_ALL_FLAGS), "apply_flag() match arms drifted")
        self.assertIn('"mirror" | "run"', src)
        self.assertIn('"verify" =>', src)

    def test_metrics_match_crate_when_available(self) -> None:
        src = _crate_source("metrics.rs")
        if src is None:
            self.skipTest("rk-shadow-mirror sources not reachable")
        body = src[src.index("pub fn encode_prometheus"):src.index("fn write_counter")]
        pairs = re.findall(r'write_(counter|gauge)\(\s*&mut out,\s*"([a-z_]+)"', body)
        self.assertEqual([n for k, n in pairs if k == "counter"], list(ss.MIRROR_COUNTERS))
        self.assertEqual([n for k, n in pairs if k == "gauge"], list(ss.MIRROR_GAUGES))
        ready = src[src.index("pub fn is_ready"):src.index("pub(crate) fn attach_held_source")]
        for g in ss.READINESS_ZERO_GAUGES:
            self.assertIn(g.replace("rk_shadow_mirror_", "") + ".get() == 0", ready)
        self.assertIn('"/readyz"', src)
        self.assertIn("StatusCode::SERVICE_UNAVAILABLE", src)

    def test_anchor_namespaces_and_identity_match_crates_when_available(self) -> None:
        eng = _crate_source("engine.rs")
        if eng is None:
            self.skipTest("rk-shadow-mirror sources not reachable")
        m = re.search(r"IDENTITY_ANCHOR_NAMESPACES: \[&str; 3\] = \[(.*?)\];", eng)
        self.assertEqual(tuple(re.findall(r'"([^"]+)"', m.group(1))), ss.IDENTITY_ANCHOR_NAMESPACES)
        disc = os.path.join(REPO, "crates", "rk-apiserver", "src", "discovery.rs")
        if os.path.isfile(disc):
            text = read(disc)
            self.assertIn('"gitCommit": "rustkube"', text)
            self.assertIn('"compiler": "rustc"', text)

    def test_verify_incomplete_diff_kinds_match_crate_when_available(self) -> None:
        vrs = _crate_source("verify.rs")
        if vrs is None:
            self.skipTest("rk-shadow-mirror sources not reachable")
        self.assertIn("TargetGvrUnavailable", vrs)
        self.assertIn("SourceDiscoveryFailed", vrs)
        self.assertEqual(ss.VERIFY_INCOMPLETE_DIFF_KINDS, frozenset(("target_gvr_unavailable", "source_discovery_failed")))

    def test_metrics_fixture_parses_all_nineteen(self) -> None:
        values, problems = ss.mirror_metrics(ss.parse_prometheus(METRICS))
        self.assertEqual(problems, [])
        self.assertEqual(len(values), 19)
        self.assertEqual(values["rk_shadow_mirror_unhealthy_watchers"], 0)
        self.assertEqual(values["rk_shadow_mirror_bootstrap_complete"], 1)

    def test_prometheus_parser_labels_types_and_garbage(self) -> None:
        p = ss.parse_prometheus('# TYPE a counter\na{x="1",y="q\\"z"} 2\na{x="2"} 3 1700000000\nb 1e3\nnot a metric line here\n')
        self.assertEqual(p.value("a"), 5.0)
        self.assertEqual(p.value("b"), 1000.0)
        self.assertEqual(p.types["a"], "counter")
        self.assertEqual(p.bad_lines, 1)
        self.assertIsNone(p.value("missing"))

    def test_metrics_contract_detects_missing_and_wrong_type(self) -> None:
        text = METRICS.replace("# TYPE rk_shadow_mirror_errors_total counter", "# TYPE rk_shadow_mirror_errors_total gauge")
        text = "\n".join(l for l in text.splitlines() if not l.startswith("rk_shadow_mirror_held_objects"))
        _, problems = ss.mirror_metrics(ss.parse_prometheus(text))
        self.assertIn("missing rk_shadow_mirror_held_objects", problems)
        self.assertTrue(any("errors_total has TYPE gauge" in p for p in problems))


# ---------------------------------------------------------------------------
# read-only kubectl + endpoint normalization
# ---------------------------------------------------------------------------


class ReadOnlyKubectlTests(unittest.TestCase):
    def test_allowlist(self) -> None:
        ok = [["get", "--raw", "/version"], ["config", "view", "--minify", "-o", "json"],
              ["auth", "can-i", "create", "*.*", "--all-namespaces"], ["version"]]
        for args in ok:
            ss.ReadOnlyKubectl.check_allowed(args)
        bad = [["apply", "-f", "x.yaml"], ["delete", "ns", "default"], ["get", "pods"],
               ["get", "--raw", "relative"], ["get", "--raw", "/api/v1/pods?watch=true"],
               ["config", "view", "--raw"], ["config", "use-context", "x"], ["patch", "node", "n"],
               ["auth", "reconcile", "-f", "x"], ["create", "ns", "x"], []]
        for args in bad:
            with self.assertRaises(ss.SoakError, msg=args):
                ss.ReadOnlyKubectl.check_allowed(args)

    def test_normalize_endpoint_matches_rust_semantics(self) -> None:
        n = ss.normalize_endpoint
        self.assertEqual(n("https://LOCALHOST:6443/"), n("https://127.0.0.1:6443"))
        self.assertEqual(n("https://[::1]:6443"), "https://loopback:6443")
        self.assertEqual(n("https://example.invalid"), "https://example.invalid:443")
        self.assertEqual(n("http://example.invalid"), "http://example.invalid:80")
        self.assertNotEqual(n("https://a.invalid:6443"), n("https://b.invalid:6443"))
        self.assertNotEqual(n("https://a.invalid:6443"), n("https://a.invalid:6444"))

    def test_loopback_hostport(self) -> None:
        self.assertTrue(ss.is_loopback_hostport("127.0.0.1:9474"))
        self.assertTrue(ss.is_loopback_hostport("[::1]:9474"))
        self.assertFalse(ss.is_loopback_hostport("0.0.0.0:9474"))
        self.assertFalse(ss.is_loopback_hostport("198.51.100.3:9474"))
        self.assertFalse(ss.is_loopback_hostport("127.0.0.1"))


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------


class PreflightTests(Base):
    def preflight(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal, *extra])
        doc = json.loads(out) if out.strip() else {}
        self.assert_never_mutates_clusters()
        return rc, {c["name"]: c for c in doc.get("checks", [])}

    def test_happy_path(self) -> None:
        rc, checks = self.preflight()
        self.assertEqual(rc, 0, json.dumps(checks, indent=1))
        for name in ("distinct_kubeconfig", "distinct_endpoints", "distinct_cluster_uids", "target_is_rustkube",
                     "source_not_rustkube", "source_credentials_readonly", "source_credentials_can_read",
                     "mirror_binary", "mirror_flags_match", "state_dir_space", "target_wal_space",
                     "status_addr_loopback", "target_readyz", "harness_flags_known"):
            self.assertTrue(checks[name]["ok"], name)

    def test_refuses_same_kubeconfig_and_context(self) -> None:
        rc, out, _ = self.run_main(["preflight", "--source-kubeconfig", self.src_kc, "--target-kubeconfig",
                                    self.src_kc, "--mirror-bin", self.bin, "--state-dir", self.state])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["distinct_kubeconfig"]["ok"])
        self.assertNotIn("target_is_rustkube", checks, "must stop before touching identities")

    def test_refuses_same_endpoint_via_loopback_aliases(self) -> None:
        self.src.server = "https://localhost:6443/"
        self.tgt.server = "https://127.0.0.1:6443"
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["distinct_endpoints"]["ok"])

    def test_refuses_same_cluster_uid(self) -> None:
        self.tgt.uids["default"] = self.src.uids["default"]
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["distinct_cluster_uids"]["ok"])
        self.assertIn("same cluster", checks["distinct_cluster_uids"]["detail"])

    def test_refuses_unprovable_distinctness(self) -> None:
        self.tgt.uids = {}
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["distinct_cluster_uids"]["ok"])

    def test_refuses_non_rustkube_target(self) -> None:
        self.tgt.version = dict(K3S_VERSION)
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_is_rustkube"]["ok"])
        half = dict(RK_VERSION, gitCommit="deadbeef")
        self.tgt.version = half
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_is_rustkube"]["ok"], "compiler alone is not enough")

    def test_refuses_rustkube_source_swapped(self) -> None:
        self.src.version = dict(RK_VERSION)
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_not_rustkube"]["ok"])

    def test_refuses_writable_source_credentials_without_override(self) -> None:
        self.src.can_i["delete"] = True
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_credentials_readonly"]["ok"])
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
            self.run_main(["preflight", *self.common(), "--allow-writable-source-credentials"])
        self.assertEqual(cm.exception.code, 2, "the RBAC override no longer exists")

    def test_refuses_source_without_watch(self) -> None:
        self.src.can_i["watch"] = False
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_credentials_can_read"]["ok"])

    def test_refuses_world_readable_kubeconfig(self) -> None:
        os.chmod(self.src_kc, 0o644)
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_kubeconfig_file"]["ok"])

    def test_refuses_binary_missing_flag(self) -> None:
        self.w.help_text = USAGE.replace("--status-addr", "--status-address")
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertIn("--status-addr", checks["mirror_flags_match"]["detail"])

    def test_refuses_missing_binary_and_low_space(self) -> None:
        self.w.free = 1024
        rc, out, _ = self.run_main(["preflight", "--source-kubeconfig", self.src_kc, "--target-kubeconfig",
                                    self.tgt_kc, "--mirror-bin", "/nonexistent/rk-shadow-mirror",
                                    "--state-dir", self.state, "--target-wal-dir", self.wal])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["mirror_binary"]["ok"])
        self.assertFalse(checks["state_dir_space"]["ok"])
        self.assertFalse(checks["target_wal_space"]["ok"])

    def test_refuses_public_status_addr_and_root(self) -> None:
        rc, checks = self.preflight("--status-addr", "0.0.0.0:9474", "--run-as-user", "root")
        self.assertEqual(rc, 1)
        self.assertFalse(checks["status_addr_loopback"]["ok"])
        self.assertFalse(checks["run_as_non_root"]["ok"])

    def test_template_placeholders_refused(self) -> None:
        rc, out, _ = self.run_main(["preflight", "--config", os.path.join(HERE, "soak-config.template.json")])
        self.assertEqual(rc, 1)
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertFalse(checks["no_placeholders"]["ok"])
        self.assertEqual(self.w.kubectl_subcommands(), [], "no cluster contact with placeholder kubeconfigs")

    def test_missing_required_is_usage_error(self) -> None:
        rc, _, err = self.run_main(["preflight", "--target-kubeconfig", self.tgt_kc])
        self.assertEqual(rc, 2)
        self.assertIn("--source-kubeconfig", err)


# ---------------------------------------------------------------------------
# render-unit
# ---------------------------------------------------------------------------


def unit_exec_argv(unit: str) -> list[str]:
    m = re.search(r"^ExecStart=(.*?)(?=^\w+=)", unit, re.S | re.M)
    raw = m.group(1).replace("\\\n", " ")
    return [a.replace("%%", "%").replace("$$", "$") for a in shlex.split(raw)]


def rust_parse_args(args: list[str]) -> dict[str, Any]:
    """Python twin of cli.rs `parse_args`/`apply_flag` (raises on what Rust rejects)."""
    idx = 0
    mode = "continuous"
    out: dict[str, Any] = {"exclude": [], "include": [], "exclusive": False}
    if args and args[0] in ("mirror", "run"):
        idx = 1
    elif args and args[0] == "verify":
        mode, idx = "verify", 1
    while idx < len(args):
        flag, _, inline = args[idx].partition("=")
        if flag in ss.MIRROR_VALUE_FLAGS:
            if inline:
                val, idx = inline, idx + 1
            else:
                if idx + 1 >= len(args):
                    raise ValueError(f"{flag} requires a value")
                val, idx = args[idx + 1], idx + 2
            if flag == "--exclude-gvr":
                out["exclude"].append(val)
            elif flag == "--include-gvr":
                out["include"].append(val)
            else:
                out[flag] = val
        elif flag == "--exclusive-passive-target":
            out["exclusive"] = inline in ("", "true")
            idx += 1
        elif flag in ("--once", "--verify", "--json"):
            out[flag] = True
            idx += 1
        else:
            raise ValueError(f"unknown flag {flag!r}")
    for req in ("--source-kubeconfig", "--target-kubeconfig"):
        if req not in out:
            raise ValueError(f"missing {req}")
    out["mode"] = "once" if out.get("--once") else mode
    return out


class RenderHelpers(Base):
    def render(self, *extra: str) -> tuple[int, str, str]:
        return self.run_main(["render-unit", *self.common(), *extra])

    def exec_via_wrapper(self, unit: str) -> tuple[int, list[str]]:
        """Runs the unit's ExecStart (`start-verified ...`) against the fake
        world; returns (rc, the argv it exec'd or [])."""
        argv = unit_exec_argv(unit)
        self.assertEqual(argv[:3], ["/usr/bin/python3", os.path.abspath(ss.__file__), "start-verified"])
        before = len(self.w.execs)
        rc, _, _ = self.run_main(argv[2:])
        self.assert_never_mutates_clusters()
        execs = self.w.execs[before:]
        self.assertLessEqual(len(execs), 1)
        if execs:
            self.assertEqual(execs[0][0], execs[0][1][0])
        return rc, (execs[0][1] if execs else [])


class RenderUnitTests(RenderHelpers):
    def test_unit_flags_parse_with_rust_parser(self) -> None:
        self.w.clusters[(os.path.realpath(self.src_kc), "src-ctx")] = self.src
        rc, unit, _ = self.render("--exclude-gvr", "v1/secrets", "--exclude-gvr", "events.k8s.io",
                                  "--include-gvr", "apps", "--source-context", "src-ctx",
                                  "--exclusive-passive-target", "--max-concurrency", "8")
        self.assertEqual(rc, 0)
        self.assertNotIn(f"ExecStart={self.bin}", unit, "mirror must never be launched unverified")
        rc, argv = self.exec_via_wrapper(unit)
        self.assertEqual(rc, 0, self.w.err.getvalue())
        self.assertEqual(argv[0], self.bin)
        self.assertEqual(argv[1], "mirror")
        parsed = rust_parse_args(argv[1:])
        self.assertEqual(parsed["mode"], "continuous")
        self.assertEqual(parsed["--source-kubeconfig"], self.src_kc)
        self.assertEqual(parsed["--target-kubeconfig"], self.tgt_kc)
        self.assertEqual(parsed["--source-context"], "src-ctx")
        self.assertEqual(parsed["--status-addr"], "127.0.0.1:27443")
        self.assertEqual(parsed["--max-concurrency"], "8")
        self.assertEqual(parsed["--list-page-size"], "500")
        self.assertEqual(parsed["--reconcile-interval-secs"], "300")
        self.assertEqual(parsed["exclude"], ["v1/secrets", "events.k8s.io"])
        self.assertEqual(parsed["include"], ["apps"])
        self.assertTrue(parsed["exclusive"])
        self.assertNotIn("--once", parsed)
        self.assertNotIn("--verify", parsed)
        self.assertLessEqual({a for a in argv if a.startswith("--")}, ss.parse_usage_flags(USAGE))

    def test_isolation_flag_only_when_attested(self) -> None:
        rc, unit, err = self.render()
        self.assertEqual(rc, 0)
        self.assertNotIn("--exclusive-passive-target", unit_exec_argv(unit))
        self.assertIn("WITHOUT --exclusive-passive-target", err)

    def test_hardening_directives(self) -> None:
        _, unit, _ = self.render("--run-as-group", "rk-shadow")
        for directive in ("User=rk-shadow", "Group=rk-shadow", "ProtectSystem=strict", "PrivateTmp=yes",
                          "NoNewPrivileges=yes", "ProtectHome=read-only", "PrivateDevices=yes",
                          "MemoryMax=2G", "MemoryHigh=1536M", "LimitNOFILE=65536", "TasksMax=512",
                          "CapabilityBoundingSet=\n", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
                          "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM",
                          "RestartPreventExitStatus=2", "UMask=0077", "KillSignal=SIGTERM"):
            self.assertIn(directive, unit)
        self.assertNotRegex(unit, r"(?m)^User=root")

    def test_refusals(self) -> None:
        cases = [
            ("--run-as-user", "root"),
            ("--run-as-user", "0"),
            ("--status-addr", "0.0.0.0:9474"),
            ("--status-addr", "192.0.2.10:9474"),
            ("--memory-max", "lots"),
        ]
        for flag, value in cases:
            rc, _, err = self.render(flag, value)
            self.assertEqual(rc, 2, (flag, value, err))
        rc, _, err = self.run_main(["render-unit", "--source-kubeconfig", self.src_kc, "--target-kubeconfig",
                                    self.src_kc, "--mirror-bin", self.bin, "--state-dir", self.state])
        self.assertEqual(rc, 2)
        self.assertIn("identical", err)
        rc, _, err = self.run_main(["render-unit", "--source-kubeconfig", self.src_kc, "--target-kubeconfig",
                                    self.tgt_kc, "--mirror-bin", self.bin])
        self.assertEqual(rc, 2)
        self.assertIn("--state-dir", err, "the wrapper needs the identity pin location")
        rc, _, _ = self.run_main(["render-unit", "--source-kubeconfig", "rel.kc", "--target-kubeconfig",
                                  self.tgt_kc, "--mirror-bin", self.bin])
        self.assertEqual(rc, 2)
        rc, _, _ = self.render("--exclude-gvr", 'v1/"secrets"')
        self.assertEqual(rc, 2)

    def test_systemd_escaping(self) -> None:
        self.assertEqual(ss.systemd_quote("/a/b"), "/a/b")
        self.assertEqual(ss.systemd_quote("/a b/c%d$e"), '"/a b/c%%d$$e"')
        for bad in ('a"b', "a\\b", "a\nb", ""):
            with self.assertRaises(ss.SoakError):
                ss.systemd_quote(bad)

    def test_health_timer_units(self) -> None:
        unit_dir = os.path.join(self.tmp, "units")
        os.makedirs(unit_dir)
        cfg = self._file("cfg/soak.json", "{}")
        out = os.path.join(unit_dir, "rk-shadow-mirror.service")
        rc, _, _ = self.render("--out", out, "--health-timer-dir", unit_dir, "--soak-config-path", cfg)
        self.assertEqual(rc, 0)
        svc = read(os.path.join(unit_dir, "rk-shadow-soak-health.service"))
        timer = read(os.path.join(unit_dir, "rk-shadow-soak-health.timer"))
        self.assertIn("check-health", svc)
        self.assertIn(f"--config {cfg}", svc)
        self.assertIn(f"ReadWritePaths={self.state}", svc)
        self.assertIn("OnUnitActiveSec=5min", timer)
        self.assertTrue(os.path.isfile(out))


# ---------------------------------------------------------------------------
# check-health
# ---------------------------------------------------------------------------


class HealthHelpers(Base):
    def sample(self, *extra: str, advance: float = 300.0, **metric_overrides: float) -> tuple[int, dict[str, Any]]:
        self.w.now += advance
        if metric_overrides:
            self.w.http[self.metrics_url] = (200, metrics_text(**metric_overrides))
        rc, out, _ = self.run_main(["check-health", *self.health_common(), "--mirror-unit", "rk-shadow-mirror.service",
                                    "--target-wal-dir", self.wal, *extra])
        self.assert_never_mutates_clusters()
        return rc, json.loads(out)

    def prime(self, *extra: str, **metric_overrides: float) -> dict[str, Any]:
        """The FIRST check-health sample has no baseline commit histogram, so
        it can never be healthy (R5 P1-5); it seeds the next sample's window."""
        rc, rec = self.sample(*extra, **metric_overrides)
        self.assertEqual(rc, 1)
        self.assertFalse(rec["healthy"])
        self.assertIn("commit_window_invalid", self.slos(rec))
        self.assertIsNone(rec["derived"]["commit_p95_secs"])
        return rec

    def progress(self, i: int, **kw: float) -> dict[str, float]:
        base = {"source_gets_total": 1200 + i, "bookmarks_total": 300 + i, "updates_total": 4000 + i}
        base.update(kw)
        return base

    def slos(self, rec: dict[str, Any]) -> set[str]:
        return {v["slo"] for v in rec["violations"]}


class CheckHealthTests(HealthHelpers):
    def test_healthy_sample_appends_ledger(self) -> None:
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertTrue(rec["healthy"])
        self.assertEqual(rec["process"]["rss_bytes"], 200 * 1024 * 1024)
        self.assertEqual(rec["process"]["open_fds"], 40)
        self.assertEqual(rec["storage"]["wal_bytes"], 4096)
        self.assertEqual(rec["target"]["version"]["gitCommit"], "rustkube")
        self.assertEqual(rec["target"]["storage"]["apiserver_storage_db_total_size_in_bytes"], 1048576)
        ledger = ss.read_ledger(self.ledger)
        self.assertEqual(len(ledger.records), 2)
        self.assertEqual(oct(os.stat(self.ledger).st_mode & 0o777), "0o600")

    def test_unhealthy_watcher_violates(self) -> None:
        self.w.http[self.readyz_url] = (503, "not ready\n")
        rc, rec = self.sample(**self.progress(1, unhealthy_watchers=1))
        self.assertEqual(rc, 1)
        self.assertIn("unhealthy_watchers", self.slos(rec))
        self.assertIn("mirror_readyz", self.slos(rec))
        self.assertNotIn("mirror_readyz_metrics_inconsistent", self.slos(rec))

    def test_readyz_503_with_held_report(self) -> None:
        self.w.http[self.readyz_url] = (503, "not ready\nheld: v1/services default/x is held: address outside range\n")
        rc, rec = self.sample(**self.progress(1, held_objects=1))
        self.assertEqual(rc, 1)
        self.assertIn("mirror_readyz", self.slos(rec))
        self.assertIn("held_objects", self.slos(rec))
        self.assertIn("held: v1/services", rec["mirror"]["readyz_detail"])

    def test_readyz_metrics_inconsistency_after_recheck(self) -> None:
        self.w.http[self.readyz_url] = (503, "not ready\n")
        rc, rec = self.sample()
        self.assertIn("mirror_readyz_metrics_inconsistent", self.slos(rec))
        # A transition between the two scrapes is absorbed by the recheck.
        self.w.http_seq[self.readyz_url] = [(503, "not ready\n"), (200, "ok\n")]
        rc, rec = self.sample(**self.progress(2))
        self.assertNotIn("mirror_readyz_metrics_inconsistent", self.slos(rec))

    def test_unreachable_mirror(self) -> None:
        del self.w.http[self.metrics_url]
        del self.w.http[self.readyz_url]
        rc, rec = self.sample()
        self.assertEqual(rc, 1)
        self.assertTrue({"mirror_readyz", "mirror_metrics"} <= self.slos(rec))

    def test_bootstrap_incomplete_and_pending(self) -> None:
        self.w.http[self.readyz_url] = (503, "not ready\n")
        rc, rec = self.sample(bootstrap_complete=0, pending_gvrs=3)
        self.assertTrue({"mirror_bootstrap", "pending_gvrs"} <= self.slos(rec))

    def test_high_error_delta(self) -> None:
        self.sample(**self.progress(1, errors_total=3))
        rc, rec = self.sample(**self.progress(2, errors_total=4))
        self.assertEqual(rc, 0, rec["violations"])
        rc, rec = self.sample(**self.progress(3, errors_total=40))
        self.assertEqual(rc, 1)
        self.assertIn("error_rate", self.slos(rec))
        self.assertEqual(rec["derived"]["errors_delta"], 36)

    def test_restart_detected_from_counter_reset_and_nrestarts(self) -> None:
        self.sample(**self.progress(10))
        rc, rec = self.sample(**self.progress(0, source_gets_total=5, creates_total=1))
        self.assertIn("mirror_restarted", self.slos(rec))
        self.sample(**self.progress(20))
        self.w.unit["NRestarts"] = "1"
        rc, rec = self.sample(**self.progress(21))
        self.assertIn("mirror_restarted", self.slos(rec))

    def test_watch_stall(self) -> None:
        self.sample(**self.progress(1))
        for _ in range(6):
            rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rec["derived"]["watch_stall_secs"], 1800.0)
        self.assertEqual(rc, 0)
        rc, rec = self.sample(**self.progress(1))
        self.assertIn("watch_stall", self.slos(rec))
        rc, rec = self.sample(**self.progress(2))
        self.assertNotIn("watch_stall", self.slos(rec))

    def test_memory_leak_threshold(self) -> None:
        self.w.set_proc(4242, rss_kib=200 * 1024, fds=40, argv=["rk-shadow-mirror"])
        self.prime(**self.progress(-1))
        for i in range(12):
            self.w.set_proc(4242, rss_kib=200 * 1024, fds=40, argv=["rk-shadow-mirror"])
            rc, _ = self.sample(**self.progress(i))
            self.assertEqual(rc, 0)
        self.w.set_proc(4242, rss_kib=290 * 1024, fds=40, argv=["rk-shadow-mirror"])
        rc, rec = self.sample(**self.progress(13))
        self.assertEqual(rc, 0, "+45% stays under the 50% ratio")
        self.assertEqual(rec["derived"]["rss_baseline_bytes"], 200 * 1024 * 1024)
        self.w.set_proc(4242, rss_kib=400 * 1024, fds=40, argv=["rk-shadow-mirror"])
        rc, rec = self.sample(**self.progress(14))
        self.assertEqual(rc, 1)
        self.assertIn("rss_leak", self.slos(rec))

    def test_absolute_rss_and_fd_limits(self) -> None:
        self.w.set_proc(4242, rss_kib=3 * 1024 * 1024, fds=20, argv=["rk-shadow-mirror"])
        rc, rec = self.sample("--slo", "max_open_fds=10")
        self.assertTrue({"rss_max", "open_fds"} <= self.slos(rec))

    def test_rss_probe_required(self) -> None:
        self.w.unit["MainPID"] = "0"
        rc, rec = self.sample()
        self.assertIn("rss_unmonitored", self.slos(rec))
        rc, rec = self.sample("--slo", "require_rss_probe=false", **self.progress(5))
        self.assertNotIn("rss_unmonitored", self.slos(rec))

    def test_target_identity_rechecked_every_sample(self) -> None:
        self.tgt.version = dict(K3S_VERSION)
        rc, rec = self.sample()
        self.assertIn("target_identity", self.slos(rec))
        self.tgt.version = dict(RK_VERSION)
        self.tgt.readyz = (False, "[-]etcd failed")
        rc, rec = self.sample(**self.progress(2))
        self.assertIn("target_readyz", self.slos(rec))

    def test_wal_limits(self) -> None:
        rc, rec = self.sample("--slo", "max_wal_bytes=1000")
        self.assertIn("wal_size", self.slos(rec))
        self.w.free = 10
        rc, rec = self.sample(**self.progress(3))
        self.assertTrue({"wal_free", "state_free"} <= self.slos(rec))

    def test_drift_transient_vs_persistent_and_cadence(self) -> None:
        diff = lambda name: {"gvr": "v1/configmaps", "namespace": "d", "name": name,  # noqa: E731
                             "detail": {"kind": "content_mismatch", "paths": ["/data"]}}
        report = lambda *names: (1 if names else 0, json.dumps(  # noqa: E731
            {"checked_gvrs": 40, "checked_source_objects": 900, "checked_target_objects": 900,
             "diffs": [diff(n) for n in names]}))
        self.w.verify_results = [report("a", "b"), report("b", "c")]
        rc, rec = self.sample("--verify-drift")
        self.assertEqual(rec["drift"]["persistent_objects"], 1)
        self.assertEqual(rec["drift"]["transient_objects"], 1)
        self.assertIn("persistent_drift", self.slos(rec))
        self.assertEqual(self.w.slept, [60.0])
        verify_calls = [c for c in self.w.calls if c[0] == self.bin and c[1:2] == ["verify"]]
        self.assertEqual(len(verify_calls), 2)
        self.assertEqual(rust_parse_args(verify_calls[0][1:])["mode"], "verify")
        self.assertIn("--json", verify_calls[0])
        # transient-only drift is lag, not a violation
        self.w.verify_results = [report("x"), report("y")]
        rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0", **self.progress(4))
        self.assertEqual(rec["drift"]["persistent_objects"], 0)
        self.assertNotIn("persistent_drift", self.slos(rec))
        # cadence: a recent verify suppresses the next one
        rc, rec = self.sample("--verify-drift", **self.progress(5))
        self.assertIsNone(rec["drift"])
        self.assertEqual(self.w.verify_results, [])

    def test_verify_failure_is_violation(self) -> None:
        self.w.verify_results = [(2, "")]
        rc, rec = self.sample("--verify-drift")
        self.assertIn("drift_verify", self.slos(rec))
        self.w.verify_results = [(0, json.dumps({"checked_gvrs": 3, "checked_source_objects": 9,
                                                  "checked_target_objects": 9, "diffs": [{"gvr": "v1/x"}]}))]
        rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0", **self.progress(3))
        self.assertIn("drift_verify", self.slos(rec), "exit 0 with diffs is incoherent")

    def test_clock_regression(self) -> None:
        self.sample()
        rc, rec = self.sample(advance=-10, **self.progress(3))
        self.assertIn("clock_regression", self.slos(rec))

    def test_torn_ledger_tail_is_repaired_on_append(self) -> None:
        self.sample()
        with open(self.ledger, "ab") as fh:
            fh.write(b'{"schema": "rk-shadow-soak.ledger/v1", "ts": 1')
        self.assertTrue(ss.read_ledger(self.ledger).torn_tail)
        self.sample(**self.progress(3))
        ledger = ss.read_ledger(self.ledger)
        self.assertFalse(ledger.torn_tail)
        self.assertEqual(len(ledger.records), 2)
        self.assertEqual(ledger.malformed_lines, 1)


# ---------------------------------------------------------------------------
# soak-report
# ---------------------------------------------------------------------------


IDENT_A = {"source": {"endpoint": "https://src.cluster.invalid:6443", "anchor_uids": {"kube-system": "uid-src-ks"}},
           "target": {"endpoint": "https://tgt.cluster.invalid:6443", "anchor_uids": {"kube-system": "uid-tgt-ks"}}}
#: Same endpoints, rebuilt target (new anchor uids): a DIFFERENT target cluster.
IDENT_B = {"source": IDENT_A["source"],
           "target": {"endpoint": "https://tgt.cluster.invalid:6443", "anchor_uids": {"kube-system": "uid-tgt-NEW"}}}


#: Every `rk_shadow_mirror_*` value of the pinned exposition (a complete scrape).
FULL_MIRROR_METRICS = ss.mirror_metrics(ss.parse_prometheus(METRICS))[0]
DEFAULT_SLO_DIGEST = ss.slo_digest(ss.merge_slo(ss.DEFAULT_SLO, None))


def synth_watchdog() -> dict[str, Any]:
    """check-health's watchdog evidence for 3 armed, fresh, untripped voter
    watchdogs on 3 distinct hosts (the sign-off is derived from `sources`)."""
    return {"armed": 3, "fresh": 3, "tripped": [], "errors": [], "expected": ["node-1", "node-2", "node-3"],
            "sources": {f"node-{i}": {"dir": f"/home/op/rk-shadow/watchdog", "armed": True, "fresh": True,
                                      "heartbeat_age_secs": 12.0,
                                      "canonical": [f"machine-id:{i:032x}", "/home/op/rk-shadow/watchdog"]}
                        for i in (1, 2, 3)}}


def synth_record(ts: float, healthy: bool = True, errors: float = 3, rss: int = 200 * ss.MIB,
                 drift: Optional[int] = None, restart: bool = False, slo: str = "unhealthy_watchers",
                 identity: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """A ledger sample carrying COMPLETE sign-off evidence (what
    `check-health` writes for a healthy 3-voter control plane under load).
    Its RAW counters advance with `ts` (one mirror update and 40 target
    commits per minute), so adjacent samples form coherent windows."""
    k = int(ts // 60)
    metrics = dict(FULL_MIRROR_METRICS)
    metrics.update({"rk_shadow_mirror_errors_total": errors, "rk_shadow_mirror_pending_gvrs": 0,
                    "rk_shadow_mirror_held_objects": 0,
                    "rk_shadow_mirror_updates_total": FULL_MIRROR_METRICS["rk_shadow_mirror_updates_total"] + k,
                    "rk_shadow_mirror_unhealthy_watchers": 0 if healthy else 2})
    commits = 40 * k
    return {
        "schema": ss.LEDGER_SCHEMA, "ts": ts, "time": ss.iso(ts), "healthy": healthy,
        "identity": IDENT_A if identity is None else identity,
        "slo_digest": DEFAULT_SLO_DIGEST,
        "watchdog": synth_watchdog(),
        "violations": [] if healthy else [{"slo": slo, "detail": "x"}],
        "mirror": {"readyz_status": 200 if healthy else 503, "metrics": metrics},
        "process": {"rss_bytes": rss, "open_fds": 40},
        "storage": {"wal_bytes": 4096, "wal_source": "target_wal_dir", "state_free_bytes": 500 * ss.GIB},
        "target": {"version": {"compiler": "rustc", "gitCommit": "rustkube", "gitVersion": "v1.38.0"},
                   "readyz_ok": True,
                   "commit_hist": {"buckets": [["0.005", 0], ["0.025", commits], ["0.1", commits], ["0.25", commits],
                                               ["+Inf", commits]], "count": commits}},
        "control_plane": {"pss_bytes": {"cp-1": 28 * ss.MIB, "cp-2": 30 * ss.MIB, "cp-3": 29 * ss.MIB},
                          "pss_endpoints": {f"cp-{i}": f"http://cp-{i}.cluster.invalid:9100/smaps_rollup"
                                            for i in (1, 2, 3)}},
        "drift": ({"checked": True, "passes": 1, "checked_gvrs": 40, "checked_source_objects": 900,
                   "checked_target_objects": 900, "persistent_objects": 0, "transient_objects": drift}
                  if drift is not None else None),
        "derived": {"restart_detected": restart, "watch_stall_secs": 0.0, "target_write_stall_secs": 0.0,
                    "commit_window_writes": 40, "commit_p95_secs": 0.02, "mirror_writes_delta": 12},
    }


class ReportHelpers(Base):
    STEP = 600.0
    T0 = 1_790_000_000.0

    def write(self, recs: list[dict[str, Any]], extra: bytes = b"") -> None:
        with open(self.ledger, "wb") as fh:
            for r in recs:
                fh.write((json.dumps(r) + "\n").encode())
            fh.write(extra)

    def series(self, days: float, start: float = T0, **kw: Any) -> list[dict[str, Any]]:
        """`days` of samples from `start`, preceded by the baseline sample
        one STEP earlier that every first window is measured against (it
        cannot count itself: it has no predecessor)."""
        n = int(days * 86400 / self.STEP) + 1
        return [synth_record(start + i * self.STEP, drift=(1 if i % 6 == 0 else None), **kw) for i in range(-1, n)]

    def report(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, *extra])
        return rc, json.loads(out)


class SoakReportTests(ReportHelpers):
    def test_twenty_four_hour_pass(self) -> None:
        # 2026-12-07 decision: the default target (and floor) is 1 day / 24 h
        self.assertEqual(ss.DEFAULT_SLO["soak_target_days"], 1.0)
        self.assertEqual(ss.SOAK_TARGET_FLOOR_DAYS, 1.0)
        recs = self.series(1.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "PASS", rep["reasons"])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["soak_target_secs"], 24 * 3600)
        self.assertEqual(rep["current_healthy_streak_secs"], 24 * 3600)
        # only the baseline sample (no predecessor window) is not healthy time
        self.assertEqual(rep["healthy_secs"], rep["observed_secs"] - self.STEP)
        self.assertEqual(rep["soak_progress_pct"], 100.0)
        self.assertTrue(rep["drift"]["cadence_ok"])
        self.assertEqual(rep["drift"]["max_transient_objects"], 1)

    def test_in_progress_before_twenty_four_hours(self) -> None:
        recs = self.series(0.5)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 1
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (3, "IN_PROGRESS"))
        self.assertAlmostEqual(rep["soak_progress_pct"], 50.0, places=3)
        # 24 h minus one sample interval is still IN_PROGRESS
        recs = self.series(1.0 - self.STEP / 86400)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 1
        self.assertEqual(self.report()[1]["verdict"], "IN_PROGRESS")

    def test_longer_target_override_still_honoured(self) -> None:
        # raising the target above the 24 h default (e.g. the old 72 h) stays allowed
        recs = self.series(1.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 1
        rc, rep = self.report("--slo", "soak_target_days=3")
        self.assertEqual((rc, rep["verdict"]), (3, "IN_PROGRESS"))
        self.assertEqual(rep["soak_target_secs"], 72 * 3600)
        self.assertAlmostEqual(rep["soak_progress_pct"], 100 / 3, places=3)
        recs = self.series(3.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        rc, rep = self.report("--slo", "soak_target_days=3")
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["reasons"])

    def test_soak_target_floor_is_twenty_four_hours(self) -> None:
        for low in ("0.99", "0.5", "0.0001", "0", "-0.5", "-1", "-3"):
            with self.subTest(low=low):
                with self.assertRaises(ss.SoakError):
                    ss.merge_slo(ss.DEFAULT_SLO, None, [f"soak_target_days={low}"])
                with self.assertRaises(ss.SoakError):
                    ss.merge_slo(ss.DEFAULT_SLO, {"soak_target_days": float(low)})
        for ok, want in (("1", 1.0), ("1.0", 1.0), ("1.5", 1.5), ("3", 3.0), ("30", 30.0)):
            with self.subTest(ok=ok):
                self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, None, [f"soak_target_days={ok}"])["soak_target_days"], want)
                self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, {"soak_target_days": want})["soak_target_days"], want)
        # an integer config value of exactly the floor is accepted as well
        self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, {"soak_target_days": 1})["soak_target_days"], 1.0)
        recs = self.series(1.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        for low in ("0", "0.5"):
            with self.subTest(cli=low):
                rc, _, err = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state,
                                            "--slo", f"soak_target_days={low}"])
                self.assertEqual(rc, 2)
                self.assertIn("floor", err)
                self.assertIn("24 h", err)

    def test_unhealthy_snapshot_resets_streak_and_uptime(self) -> None:
        # 24 h target: the unhealthy sample lands 1 d into a 1.5 d ledger, so
        # the post-reset streak (~0.5 d) is short of the target
        recs = self.series(1.5)
        bad = 86400 // int(self.STEP)
        recs[bad] = synth_record(recs[bad]["ts"], healthy=False)
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertEqual(rep["current_healthy_streak_secs"], recs[-1]["ts"] - recs[bad + 1]["ts"])
        self.assertEqual(rep["healthy_secs"], rep["observed_secs"] - 2 * self.STEP)  # baseline + bad
        self.assertEqual(rep["violation_counts"], {"unhealthy_watchers": 1})
        self.assertEqual(rep["lag"]["max_unhealthy_watchers"], 2)

    def test_monitoring_gap_breaks_streak(self) -> None:
        # both streaks (0.75 d, then 0.5 d) are each short of the 24 h target
        recs = self.series(0.75) + self.series(0.5, start=self.T0 + 0.75 * 86400 + 3600)[1:]
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertEqual(rep["monitoring_gaps"], 1)
        self.assertEqual(rep["unknown_gap_secs"], 3600)
        self.assertEqual(rep["current_healthy_streak_secs"], 0.5 * 86400)
        self.assertEqual(rep["longest_healthy_streak_secs"], 0.75 * 86400)
        self.assertLess(rep["uptime_pct"], 100.0)

    def test_latest_unhealthy_fails(self) -> None:
        recs = self.series(31.0)
        recs[-1] = synth_record(recs[-1]["ts"], healthy=False, slo="persistent_drift")
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertIn("persistent_drift", rep["reasons"][0])

    def test_stale_ledger_fails_unless_allowed(self) -> None:
        recs = self.series(30.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 7200
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "FAIL")
        rc, rep = self.report("--allow-stale")
        self.assertEqual(rep["verdict"], "PASS")

    def test_error_delta_is_reset_aware_and_restarts_counted(self) -> None:
        recs = [synth_record(self.T0 + i * 300, errors=e) for i, e in enumerate([3, 5, 9, 1, 4])]
        recs[3]["derived"]["restart_detected"] = True
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        _, rep = self.report()
        self.assertEqual(rep["errors"]["errors_total_delta"], 2 + 4 + 1 + 3)
        self.assertEqual(rep["errors"]["restarts"], 1)

    def test_malformed_middle_line_fails_torn_tail_tolerated(self) -> None:
        recs = self.series(30.0)
        self.write(recs, extra=b'{"schema":"rk-shadow-soak.ledger/v1","ts":')
        self.w.now = recs[-1]["ts"]
        _, rep = self.report()
        self.assertEqual(rep["verdict"], "PASS")
        self.assertTrue(rep["torn_tail"])
        with open(self.ledger, "wb") as fh:
            for i, r in enumerate(recs):
                fh.write((json.dumps(r) + "\n").encode())
                if i == 5:
                    fh.write(b"garbage\n")
        _, rep = self.report()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertEqual(rep["malformed_lines"], 1)

    def test_drift_cadence_required_for_pass(self) -> None:
        recs = [synth_record(self.T0 + i * self.STEP) for i in range(int(30 * 86400 / self.STEP) + 1)]
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertFalse(rep["drift"]["cadence_ok"])
        rc, rep = self.report("--slo", "drift_verify_max_interval_secs=0")
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"), "drift coverage can never be switched off for sign-off")
        self.assertTrue(any("drift_verify_max_interval_secs=0" in r for r in rep["reasons"]))

    def test_empty_or_missing_ledger(self) -> None:
        rc, _, _ = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state])
        self.assertEqual(rc, 1)
        self.write([])
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))

    def test_report_out_written(self) -> None:
        recs = self.series(1.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        out = os.path.join(self.tmp, "report.json")
        self.report("--report-out", out)
        self.assertEqual(json.loads(read(out))["schema"], ss.REPORT_SCHEMA)


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------


class RollbackHelpers(Base):
    def rollback(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state,
                                    "--target-wal-dir", self.wal, *extra])
        return rc, json.loads(out)

    def setUp(self) -> None:
        super().setUp()
        with open(self.ledger, "w") as fh:
            fh.write(json.dumps(synth_record(1.0)) + "\n")

    def assert_source_untouched(self) -> None:
        for call in self.w.calls:
            joined = " ".join(call)
            self.assertNotIn(self.src_kc, joined)
            self.assertNotIn("src.cluster.invalid", joined)
        self.assert_never_mutates_clusters()


class RollbackTests(RollbackHelpers):
    def test_safe_rollback(self) -> None:
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 0, json.dumps(rep["steps"], indent=1))
        for name in ("systemctl_stop", "unit_inactive", "no_mirror_writer_processes", "status_port_closed",
                     "target_quiescent", "ledger_preserved", "wal_snapshot"):
            self.assertTrue(steps[name]["ok"], name)
        fdir = rep["forensics_dir"]
        self.assertTrue(fdir.startswith(os.path.join(self.state, "forensics", "rollback-")))
        for f in ("soak-ledger.jsonl", "journal.txt", "target-wal/seg-0001.wal", "rollback-report.json"):
            self.assertTrue(os.path.isfile(os.path.join(fdir, f)), f)
        self.assertEqual(rep["manifest"]["target-wal/seg-0001.wal"]["bytes"], 4096)
        self.assertEqual(read(os.path.join(fdir, "soak-ledger.jsonl")), read(self.ledger))
        self.assertEqual(self.w.slept, [20.0])
        stop = [c for c in self.w.calls if c[0] == "systemctl" and "stop" in c]
        self.assertEqual(stop, [["systemctl", "stop", "rk-shadow-mirror.service"]])
        self.assert_source_untouched()

    def test_rollback_never_accepts_source_kubeconfig(self) -> None:
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            ss.build_parser().parse_args(["rollback", "--source-kubeconfig", self.src_kc])
        cfg = self._file("cfg.json", json.dumps({"source_kubeconfig": self.src_kc, "target_kubeconfig": self.tgt_kc,
                                                 "state_dir": self.state}))
        ns = ss.parse_args(["rollback", "--config", cfg])
        self.assertFalse(hasattr(ns, "source_kubeconfig"))
        rc, _ = self.rollback("--config", cfg)
        self.assertEqual(rc, 0)
        self.assert_source_untouched()

    def test_fails_when_mutating_mirror_process_survives(self) -> None:
        self.w.set_proc(5151, rss_kib=1, fds=1, argv=["/usr/local/bin/rk-shadow-mirror", "--once",
                                                      "--source-kubeconfig", "a", "--target-kubeconfig", "b"])
        self.w.set_proc(5152, rss_kib=1, fds=1, argv=["/usr/local/bin/rk-shadow-mirror", "verify", "--json"])
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["no_mirror_writer_processes"]["ok"])
        self.assertIn("5151", steps["no_mirror_writer_processes"]["detail"])
        self.assertNotIn("5152", steps["no_mirror_writer_processes"]["detail"])
        self.assertTrue(os.path.isfile(os.path.join(rep["forensics_dir"], "soak-ledger.jsonl")),
                        "forensics are preserved even on failure")

    def test_fails_when_target_still_written(self) -> None:
        self.tgt.bump_on_list = True
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["target_quiescent"]["ok"])

    def test_fails_when_unit_does_not_stop_or_port_open(self) -> None:
        orig = self.w.run

        def stubborn(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:1] == ["systemctl"] and "stop" in argv:
                self.w.calls.append(argv)
                return 1, "", "Job failed"
            return orig(argv, timeout)

        self.w.run = stubborn  # type: ignore[method-assign]
        self.w.tcp_open_result = True
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["systemctl_stop"]["ok"])
        self.assertFalse(steps["unit_inactive"]["ok"])
        self.assertFalse(steps["status_port_closed"]["ok"])

    def test_dry_run_changes_nothing(self) -> None:
        rc, rep = self.rollback("--dry-run", "--disable", "--systemd-scope", "user")
        self.assertEqual(rc, 0)
        self.assertTrue(rep["dry_run"])
        self.assertEqual(self.w.calls, [])
        self.assertFalse(os.path.exists(os.path.join(self.state, "forensics")))
        self.assertIn("systemctl --user disable rk-shadow-mirror.service", rep["plan"])

    def test_never_overwrites_bundle_and_checks_space(self) -> None:
        rc, rep = self.rollback()
        self.assertEqual(rc, 0)
        self.w.unit.update({"ActiveState": "active", "MainPID": "4242"})
        rc, _, err = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state])
        self.assertEqual(rc, 1, "same timestamp must not reuse the bundle")
        self.assertIn("refusing to overwrite", err)
        self.w.now += 1
        self.w.free = 100
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["wal_snapshot"]["ok"])


# ---------------------------------------------------------------------------
# config, SLO parsing, optimize-mode safety
# ---------------------------------------------------------------------------


class ConfigAndOptimizeTests(Base):
    def test_config_keys_flags_override_and_typos_refused(self) -> None:
        cfg = self._file("c.json", json.dumps({"source_kubeconfig": self.src_kc, "target_kubeconfig": self.tgt_kc,
                                               "mirror_bin": self.bin, "max_concurrency": 4,
                                               "exclude_gvr": ["v1/secrets"], "_comment": "x",
                                               "slo": {"max_errors_per_hour": 5}}))
        ns = ss.parse_args(["render-unit", "--config", cfg, "--max-concurrency", "6"])
        self.assertEqual(ns.max_concurrency, 6)
        self.assertEqual(ns.exclude_gvr, ["v1/secrets"])
        self.assertEqual(ns.slo_config, {"max_errors_per_hour": 5})
        bad = self._file("bad.json", json.dumps({"source_kubeconfg": "x"}))
        rc, _, err = self.run_main(["render-unit", "--config", bad])
        self.assertEqual(rc, 2)
        self.assertIn("source_kubeconfg", err)

    def test_slo_validation(self) -> None:
        with self.assertRaises(ss.SoakError):
            ss.merge_slo(ss.DEFAULT_SLO, {"nope": 1})
        with self.assertRaises(ss.SoakError):
            ss.merge_slo(ss.DEFAULT_SLO, None, ["max_rss_bytes=-1"])
        with self.assertRaises(ss.SoakError):
            ss.merge_slo(ss.DEFAULT_SLO, None, ["require_rss_probe=1"])
        self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, None, ["max_errors_per_hour=2.5"])["max_errors_per_hour"], 2.5)

    def test_template_is_valid_config(self) -> None:
        ns = ss.parse_args(["check-health", "--config", os.path.join(HERE, "soak-config.template.json")])
        self.assertIn(ss.PLACEHOLDER_MARK, ns.source_kubeconfig)
        ss.merge_slo(ss.DEFAULT_SLO, ns.slo_config)

    def test_no_assert_statements_in_harness(self) -> None:
        tree = ast.parse(read(os.path.join(HERE, "shadow_soak.py")))
        asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(asserts, [], "safety checks must survive python -O")

    def test_refusals_hold_under_python_optimize(self) -> None:
        env = dict(os.environ, PYTHONOPTIMIZE="2")
        base = [sys.executable, os.path.join(HERE, "shadow_soak.py"), "render-unit", "--source-kubeconfig",
                self.src_kc, "--target-kubeconfig", self.tgt_kc, "--mirror-bin", self.bin, "--state-dir", self.state]
        root = subprocess.run(base + ["--run-as-user", "root"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(root.returncode, 2, root.stderr)
        public = subprocess.run(base + ["--status-addr", "0.0.0.0:1"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(public.returncode, 2, public.stderr)
        same = subprocess.run(base[:4] + [self.src_kc, "--target-kubeconfig", self.src_kc, "--mirror-bin", self.bin,
                                          "--state-dir", self.state],
                              capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(same.returncode, 2, same.stderr)
        ok = subprocess.run(base, capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        code = ("import sys; sys.path.insert(0, %r); import shadow_soak as s\n"
                "try:\n s.ReadOnlyKubectl.check_allowed(['delete','ns','x'])\nexcept s.SoakError:\n sys.exit(7)\n"
                "sys.exit(0)") % HERE
        guard = subprocess.run([sys.executable, "-c", code], env=env, timeout=60)
        self.assertEqual(guard.returncode, 7)

    def test_reports_optimize_mode(self) -> None:
        sys.stderr.write(f"[sys.flags.optimize={sys.flags.optimize}] ")



# ---------------------------------------------------------------------------
# Astra R1 P1 blockers (one class per blocker; each is also a mutant target)
# ---------------------------------------------------------------------------


class P1StartVerifiedTests(RenderHelpers):
    """P1-1: every mirror start/restart re-verifies before exec."""

    def render_ok(self, *extra: str) -> str:
        rc, unit, err = self.render(*extra)
        self.assertEqual(rc, 0, err)
        return unit

    def test_execstart_is_the_verified_wrapper(self) -> None:
        unit = self.render_ok()
        argv = unit_exec_argv(unit)
        self.assertEqual(argv[2], "start-verified")
        self.assertNotRegex(unit, r"(?m)^ExecStart=\S*rk-shadow-mirror")
        self.assertNotIn("ExecStartPost", unit)
        for flag in ("--source-kubeconfig", "--target-kubeconfig", "--mirror-bin", "--state-dir", "--status-addr"):
            self.assertIn(flag, argv)
        self.assertIn("RestartPreventExitStatus=2", unit)
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertEqual(rc, 0, self.w.err.getvalue())
        self.assertEqual(mirror, [self.bin] + ss.mirror_flag_args(ss.parse_args(["render-unit", *self.common()]), "mirror"))
        subs = self.w.kubectl_subcommands()
        self.assertIn(["get", "--raw", "/version"], subs, "RustKube version re-checked at start")
        self.assertTrue(any(s[:3] == ["auth", "can-i", "--list"] for s in subs), "source RBAC re-checked at start")

    def test_retargeted_kubeconfig_after_preflight_is_refused(self) -> None:
        unit = self.render_ok()
        # The target kubeconfig now reaches ANOTHER RustKube cluster (valid
        # /version, distinct from the source) - only the pin can catch it.
        other = Cluster("https://other-rk.cluster.invalid:6443", RK_VERSION,
                        {"kube-system": "uid-other-ks", "default": "uid-other-def"}, can_i={})
        self.w.clusters[(os.path.realpath(self.tgt_kc), "")] = other
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertEqual((rc, mirror), (2, []), "exit 2 = RestartPreventExitStatus, never exec")
        self.assertIn("identity_pin_match", self.w.err.getvalue())

    def test_source_identity_swap_refused(self) -> None:
        unit = self.render_ok()
        self.src.uids = {"kube-system": "uid-src-REBUILT"}
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertEqual((rc, mirror), (2, []))

    def test_target_not_rustkube_at_restart_refused(self) -> None:
        unit = self.render_ok()
        self.tgt.version = dict(K3S_VERSION)
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertNotEqual(rc, 0)
        self.assertEqual(mirror, [])

    def test_source_became_writable_at_restart_refused(self) -> None:
        unit = self.render_ok()
        self.src.ns_rules["default"] = [("configmaps", "[]", "[]", "[get list patch]")]
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertNotEqual(rc, 0)
        self.assertEqual(mirror, [])

    def test_missing_pin_refused_and_preflight_pins(self) -> None:
        unit = self.render_ok()
        os.unlink(ss.identity_pin_path(self.state))
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertEqual((rc, mirror), (2, []))
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal])
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["identity_pin"], ss.identity_pin_path(self.state))
        pin, _ = ss.read_identity_pin(self.state)
        self.assertEqual(ss.identity_key(pin), ss.identity_key(self.live_identity()))
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertEqual(rc, 0)
        self.assertEqual(mirror[:2], [self.bin, "mirror"])

    def test_failed_preflight_does_not_repin(self) -> None:
        pin_before = read(ss.identity_pin_path(self.state))
        self.w.clusters[(os.path.realpath(self.tgt_kc), "")] = Cluster(
            "https://other-rk.cluster.invalid:6443", RK_VERSION, {"kube-system": "uid-o"}, can_i={})
        self.src.can_i["patch"] = True
        rc, _, _ = self.run_main(["preflight", *self.common()])
        self.assertEqual(rc, 1)
        self.assertEqual(read(ss.identity_pin_path(self.state)), pin_before)

    def test_unreachable_cluster_is_retryable_failure(self) -> None:
        unit = self.render_ok()
        del self.w.clusters[(os.path.realpath(self.tgt_kc), "")]
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertEqual((rc, mirror), (1, []))


class P1SourceRbacTests(Base):
    """P1-2: effective (namespace-scoped) grants, fail-closed evaluation."""

    def preflight(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["preflight", *self.common(), *extra])
        self.assert_never_mutates_clusters()
        return rc, {c["name"]: c for c in json.loads(out)["checks"]}

    def test_happy_path_lists_every_namespace(self) -> None:
        rc, checks = self.preflight()
        self.assertEqual(rc, 0, checks)
        listed = sorted(s[3] for s in self.w.kubectl_subcommands() if s[:3] == ["auth", "can-i", "--list"])
        self.assertEqual(listed, sorted(f"--namespace={n}" for n in ("default", "kube-public", "kube-system", "x")))
        self.assertIn("4 namespaces", checks["source_credentials_readonly"]["detail"])

    def test_namespace_scoped_patch_refused_although_cluster_can_i_says_no(self) -> None:
        self.src.ns_rules["x"] = [("configmaps", "[]", "[]", "[get list patch]")]
        self.assertIs(ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.src_kc).can_i("patch")[0], False)
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        c = checks["source_credentials_readonly"]
        self.assertFalse(c["ok"])
        self.assertIn("x: ['patch'] on configmaps", c["detail"])

    def test_every_non_read_verb_refused(self) -> None:
        for resource, names, verb in (("secrets", "[]", "create"), ("deployments.apps", "[web]", "update"),
                                      ("pods", "[]", "delete"), ("pods", "[]", "deletecollection"),
                                      ("users", "[]", "impersonate"), ("roles.rbac.authorization.k8s.io", "[]", "bind"),
                                      ("clusterroles.rbac.authorization.k8s.io", "[]", "escalate"),
                                      ("*.*", "[]", "*"), ("leases.coordination.k8s.io", "[]", "use")):
            with self.subTest(verb=verb):
                self.src.ns_rules = {"default": [(resource, "[]", names, f"[get {verb}]")]}
                rc, checks = self.preflight()
                self.assertEqual(rc, 1)
                self.assertIn(verb, checks["source_credentials_readonly"]["detail"])

    def test_non_resource_write_refused(self) -> None:
        self.src.ns_rules = {"kube-system": [("", "[/logs/*]", "[]", "[get post]")]}
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertIn("post", checks["source_credentials_readonly"]["detail"])

    def test_cluster_wide_can_i_layer_catches_unlisted_grant(self) -> None:
        self.src.can_i["delete"] = True
        self.src.list_hides_cluster_writes = True
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertIn("'delete' on '*.*'", checks["source_credentials_readonly"]["detail"])

    def test_cluster_wide_star_verb_refused(self) -> None:
        self.src.can_i["*"] = True
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_credentials_readonly"]["ok"])

    def test_incomplete_or_failed_evaluation_fails_closed(self) -> None:
        for mutate in (lambda c: c.list_incomplete.add("default"), lambda c: c.list_fail.add("kube-public"),
                       lambda c: setattr(c, "namespaces_unlistable", True)):
            self.src.list_incomplete, self.src.list_fail, self.src.namespaces_unlistable = set(), set(), False
            mutate(self.src)
            rc, checks = self.preflight()
            self.assertEqual(rc, 1)
            self.assertFalse(checks["source_credentials_readonly"]["ok"])
            self.assertIn("cannot verify", checks["source_credentials_readonly"]["detail"])

    def test_can_i_list_parser(self) -> None:
        text = ("Resources                                       Non-Resource URLs   Resource Names   Verbs\n"
                "selfsubjectaccessreviews.authorization.k8s.io   []                  []               [create]\n"
                "configmaps                                      []                  [cm-a cm-b]      [get update]\n"
                "pods/log                                        []                  []               [get]\n"
                "                                                [/api/* /version]   []               [get]\n")
        rows, err = ss.parse_can_i_list(text)
        self.assertEqual(err, "")
        self.assertEqual(rows[1], ("configmaps", [], ["cm-a", "cm-b"], ["get", "update"]))
        self.assertEqual(rows[3], ("", ["/api/*", "/version"], [], ["get"]))
        self.assertEqual(ss.disallowed_verbs(*rows[0][:2], rows[0][3]), set())
        self.assertEqual(ss.disallowed_verbs(*rows[1][:2], rows[1][3]), {"update"})
        self.assertEqual(ss.disallowed_verbs("pods", [], ["create"]), {"create"}, "create only ok on self-reviews")
        for bad in ("", "garbage\n", text + "pods [] []\n", text + "   []   []   [get]\n",
                    text.replace("[get update]", "get update")):
            self.assertIsNone(ss.parse_can_i_list(bad)[0], bad)


class P1StrictBooleanConfigTests(Base):
    """P1-3: config switches must be JSON booleans."""

    def cfg(self, **kv: Any) -> str:
        base = {"source_kubeconfig": self.src_kc, "target_kubeconfig": self.tgt_kc, "mirror_bin": self.bin,
                "state_dir": self.state}
        base.update(kv)
        return self._file("strict.json", json.dumps(base))

    def test_truthy_non_booleans_refused(self) -> None:
        for key, cmd in (("exclusive_passive_target", "render-unit"), ("verify_drift", "check-health")):
            for val in ("false", "true", 0, 1, None, [], {}):
                with self.subTest(key=key, val=val):
                    rc, out, err = self.run_main([cmd, "--config", self.cfg(**{key: val})])
                    self.assertEqual(rc, 2, (key, val, out))
                    self.assertIn("JSON boolean", err)
                    self.assertEqual(self.w.calls, [], "refused before any probe")

    def test_string_false_never_emits_isolation_flag(self) -> None:
        rc, unit, _ = self.run_main(["render-unit", "--config", self.cfg(exclusive_passive_target="false")])
        self.assertEqual(rc, 2)
        self.assertNotIn("--exclusive-passive-target", unit)
        rc, unit, _ = self.run_main(["render-unit", "--config", self.cfg(exclusive_passive_target=False)])
        self.assertEqual(rc, 0)
        self.assertNotIn("--exclusive-passive-target", unit)
        rc, unit, _ = self.run_main(["render-unit", "--config", self.cfg(exclusive_passive_target=True)])
        self.assertEqual(rc, 0)
        self.assertIn("--exclusive-passive-target", unit_exec_argv(unit))

    def test_other_types_strict(self) -> None:
        for kv in ({"max_concurrency": "8"}, {"max_concurrency": True}, {"exclude_gvr": "v1/secrets"},
                   {"status_addr": 9474}, {"verify_every_secs": "60"}, {"systemd_scope": "global"}):
            rc, _, err = self.run_main(["check-health", "--config", self.cfg(**kv)])
            self.assertEqual(rc, 2, kv)
            self.assertIn("config key", err)
        bad_slo = self._file("slo.json", json.dumps({"slo": "strict"}))
        self.assertEqual(self.run_main(["soak-report", "--config", bad_slo])[0], 2)

    def test_namespace_level_guard(self) -> None:
        ns = ss.parse_args(["render-unit", *self.common()])
        ns.exclusive_passive_target = "false"
        with self.assertRaises(ss.SoakError):
            ss.mirror_flag_args(ns, "mirror")
        with self.assertRaises(ss.SoakError):
            ss.start_verified_argv(ns)


class P1HealthProbeTests(HealthHelpers):
    """P1-4 (systemctl probe), P1-5 (drift key), P1-6 (storage), P1-8 (identity)."""

    def records(self) -> list[dict[str, Any]]:
        return ss.read_ledger(self.ledger).records

    def test_systemctl_show_failure_is_recorded_unhealthy(self) -> None:
        orig = self.w.run

        def broken(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:1] == ["systemctl"] and "show" in argv:
                return 1, "", "Failed to connect to bus"
            return orig(argv, timeout)

        self.w.run = broken  # type: ignore[method-assign]
        rc, rec = self.sample()
        self.assertEqual(rc, 1)
        self.assertIn("mirror_unit_probe", self.slos(rec))
        self.assertIn("Failed to connect to bus", rec["process"]["unit_probe_error"])
        self.assertEqual(len(self.records()), 1, "the failed probe is IN the ledger")
        self.assertFalse(self.records()[0]["healthy"])

    def test_missing_or_invalid_mainpid_is_recorded_unhealthy(self) -> None:
        orig = self.w.run

        def no_mainpid(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:1] == ["systemctl"] and "show" in argv:
                return 0, "NRestarts=0\nActiveState=active\n", ""
            return orig(argv, timeout)

        self.w.run = no_mainpid  # type: ignore[method-assign]
        rc, rec = self.sample()
        self.assertIn("mirror_unit_probe", self.slos(rec))
        self.w.run = orig  # type: ignore[method-assign]
        for bad in ("", "²", "-1", "abc"):
            self.w.unit["MainPID"] = bad
            rc, rec = self.sample(**self.progress(len(self.records()) + 1))
            self.assertEqual(rc, 1, bad)
            self.assertIn("mirror_unit_probe", self.slos(rec), bad)
        self.assertEqual(len(self.records()), 5)

    def test_unexpected_probe_crash_still_appends(self) -> None:
        def boom(*_a: Any, **_k: Any) -> Any:
            raise RuntimeError("probe exploded")

        self.w.http_get = boom  # type: ignore[method-assign]
        rc, rec = self.sample()
        self.assertEqual(rc, 1)
        self.assertEqual(self.slos(rec), {"probe_exception"})
        self.assertEqual(len(self.records()), 1)

    def test_persistent_drift_keyed_by_object_not_kind(self) -> None:
        def report(kind: str) -> tuple[int, str]:
            return 1, json.dumps({"checked_gvrs": 1, "checked_source_objects": 1, "checked_target_objects": 1, "diffs": [
                {"gvr": "v1/configmaps", "namespace": "d", "name": "a", "detail": {"kind": kind}}]})

        self.w.verify_results = [report("missing"), report("content_mismatch")]
        rc, rec = self.sample("--verify-drift")
        self.assertEqual(rec["drift"]["persistent_objects"], 1)
        self.assertEqual(rec["drift"]["transient_objects"], 0)
        self.assertIn("persistent_drift", self.slos(rec))
        self.assertEqual(rec["drift"]["persistent_sample"], [
            {"object": "v1/configmaps|d|a", "pass1_kinds": ["missing"], "pass2_kinds": ["content_mismatch"]}])

    def test_wal_size_must_be_measurable(self) -> None:
        self.tgt.metrics = "apiserver_storage_objects{resource=\"pods\"} 12\n"
        rc, out, _ = self.run_main(["check-health", *self.health_common(), "--mirror-unit", "rk-shadow-mirror.service"])
        rec = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertIn("wal_unmonitored", self.slos(rec))
        self.assertIsNone(rec["storage"]["wal_bytes"])
        for bad in ("NaN", "-5", "+Inf"):
            self.w.now += 300
            self.tgt.metrics = f"apiserver_storage_db_total_size_in_bytes {bad}\n"
            rc, out, _ = self.run_main(["check-health", *self.health_common(), "--mirror-unit", "rk-shadow-mirror.service"])
            self.assertIn("wal_unmonitored", self.slos(json.loads(out)), bad)
        self.w.now += 300
        self.tgt.metrics = "apiserver_storage_db_total_size_in_bytes 2048\n"
        rc, out, _ = self.run_main(["check-health", *self.health_common(), "--mirror-unit", "rk-shadow-mirror.service"])
        rec = json.loads(out)
        self.assertNotIn("wal_unmonitored", self.slos(rec))
        self.assertEqual((rec["storage"]["wal_bytes"], rec["storage"]["wal_source"]),
                         (2048, "apiserver_storage_db_total_size_in_bytes"))
        self.w.now += 300
        self.tgt.metrics = ""
        rc, out, _ = self.run_main(["check-health", *self.health_common(), "--mirror-unit", "rk-shadow-mirror.service",
                                    "--slo", "require_wal_probe=false"])
        self.assertNotIn("wal_unmonitored", self.slos(json.loads(out)), "explicit opt-out only")

    def test_free_space_percent_and_statvfs_failure(self) -> None:
        self.w.total = 100_000 * ss.GIB  # 500 GiB free = 0.5%: bytes ok, percent not
        rc, rec = self.sample()
        self.assertEqual(rc, 1)
        self.assertTrue({"wal_free", "state_free"} <= self.slos(rec))
        self.assertIn("% free", " ".join(v["detail"] for v in rec["violations"]))
        self.w.total = 0
        rc, rec = self.sample(**self.progress(2))
        self.assertTrue({"wal_free", "state_free"} <= self.slos(rec))
        self.w.total = 1000 * ss.GIB
        rc, rec = self.sample(**self.progress(3))
        self.assertFalse({"wal_free", "state_free"} & self.slos(rec))

    def test_identity_recorded_and_bound_to_pin(self) -> None:
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual(ss.identity_key(rec["identity"]), ss.identity_key(self.live_identity()))
        self.tgt.uids = {"kube-system": "uid-tgt-REBUILT", "default": "uid-tgt-def"}
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 1)
        self.assertTrue({"cluster_identity_mismatch", "cluster_identity_changed"} <= self.slos(rec))
        os.unlink(ss.identity_pin_path(self.state))
        rc, rec = self.sample(**self.progress(3))
        self.assertIn("cluster_identity_unpinned", self.slos(rec))
        self.tgt.uids = {}
        rc, rec = self.sample(**self.progress(4))
        self.assertIn("cluster_identity_unknown", self.slos(rec))


class P1SoakReportTests(ReportHelpers):
    """P1-7 (future-dated samples) and P1-8 (identity-bound streak)."""

    def test_future_dated_ledger_fails(self) -> None:
        recs = self.series(30.0, start=self.T0)
        self.write(recs)
        self.w.now = self.T0  # every later sample is in the future
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertEqual(rep["future_samples"], len(recs) - 2)  # baseline and T0 are not future
        self.assertTrue(any("clock-skew" in r for r in rep["reasons"]))
        self.w.now = recs[-1]["ts"] - 30  # within the 60 s tolerance
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "PASS", rep["reasons"])
        self.w.now = recs[-1]["ts"] - 61
        self.assertEqual(self.report()[1]["verdict"], "FAIL")
        self.assertEqual(self.report("--slo", "max_clock_skew_secs=120")[1]["verdict"], "PASS")

    def test_identity_change_resets_streak(self) -> None:
        # A alone (1.5 d) would meet the 24 h target; B (0.5 d) restarts the clock
        recs = self.series(1.5)
        # B's first sample (its baseline) is measured against A's last: no window
        recs += [dict(r, identity=IDENT_B) for r in self.series(0.5, start=recs[-1]["ts"] + 2 * self.STEP)]
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertEqual(rep["identity_changes"], 1)
        self.assertEqual(rep["current_healthy_streak_secs"], 0.5 * 86400)
        self.assertEqual(rep["current_identity"], IDENT_B)
        # A's baseline window, the A->B change, and B's baseline window never count
        self.assertEqual(rep["healthy_secs"], rep["observed_secs"] - 3 * self.STEP)
        self.assertEqual(rep["evidence_rejections"], {"no_baseline": 1, "baseline_identity": 1})

    def test_samples_without_identity_never_count(self) -> None:
        recs = self.series(30.0)
        for r in recs:
            r["identity"] = {"source": None, "target": None}
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        # R5 P1-8: a latest sample without identity evidence is a FAIL, not progress
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertEqual(rep["current_healthy_streak_secs"], 0.0)


class P1RollbackTests(RollbackHelpers):
    """P1-9 (/proc visibility) and P1-10 (successful LISTs + collection RV)."""

    def steps(self, rep: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {s["name"]: s for s in rep["steps"]}

    def test_proc_enumeration_failure_fails_closed(self) -> None:
        bogus = self._file("not-a-proc-dir", "x")
        self.w.proc_root = bogus
        rc, rep = self.rollback()
        step = self.steps(rep)["no_mirror_writer_processes"]
        self.assertEqual(rc, 1)
        self.assertFalse(step["ok"])
        self.assertIn("cannot enumerate", step["detail"])

    def test_unreadable_cmdline_fails_closed(self) -> None:
        os.makedirs(os.path.join(self.w.proc_root, "777", "cmdline"))  # EISDIR
        rc, rep = self.rollback()
        step = self.steps(rep)["no_mirror_writer_processes"]
        self.assertEqual(rc, 1)
        self.assertFalse(step["ok"])
        self.assertIn("777", step["detail"])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root bypasses file modes")
    def test_eacces_cmdline_fails_closed(self) -> None:
        self.w.set_proc(778, rss_kib=1, fds=0, argv=["/sbin/init"])
        path = os.path.join(self.w.proc_root, "778", "cmdline")
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        rc, rep = self.rollback()
        self.assertEqual(rc, 1)
        self.assertIn("Permission denied", self.steps(rep)["no_mirror_writer_processes"]["detail"])

    def test_vanished_pids_are_skipped(self) -> None:
        os.makedirs(os.path.join(self.w.proc_root, "779"))  # no cmdline: ENOENT
        self._file(os.path.relpath(os.path.join(self.w.proc_root, "780"), self.tmp), "")  # ENOTDIR
        rc, rep = self.rollback()
        self.assertEqual(rc, 0, json.dumps(rep["steps"], indent=1))
        writers, errors = ss.find_mirror_writers(self.w.env())
        self.assertEqual((writers, errors), ([], []))

    def test_404_collection_fails_closed(self) -> None:
        del self.tgt.items["/apis/apps/v1/deployments"]
        rc, rep = self.rollback()
        step = self.steps(rep)["target_quiescent"]
        self.assertEqual(rc, 1)
        self.assertFalse(step["ok"])
        self.assertIn("LIST failed", step["detail"])

    def test_create_delete_between_lists_detected_by_collection_rv(self) -> None:
        self.tgt.churn_on_list = True
        rc, rep = self.rollback()
        self.assertEqual(rc, 1)
        self.assertFalse(self.steps(rep)["target_quiescent"]["ok"])

    def test_collection_without_resource_version_fails_closed(self) -> None:
        self.tgt.omit_collection_rv = True
        rc, rep = self.rollback()
        self.assertEqual(rc, 1)
        self.assertIn("resourceVersion", self.steps(rep)["target_quiescent"]["detail"])
        # Also when metadata is a dict with missing or empty resourceVersion
        kc = ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.tgt_kc)
        orig = self.tgt.collection
        for md in ({}, {"resourceVersion": ""}):
            self.tgt.collection = lambda p, items, m=md: json.dumps({"kind": "List", "items": items, "metadata": m})  # type: ignore[method-assign]
            fp, err = ss.target_fingerprint(kc, ["/api/v1/pods"])
            self.assertIsNone(fp, md)
            self.assertIn("resourceVersion", err)
        self.tgt.collection = orig  # type: ignore[method-assign]



# ---------------------------------------------------------------------------
# Astra R2 P1 blockers (one class per blocker; each is also a mutant target)
# ---------------------------------------------------------------------------


class R2StartupIdentityTests(RenderHelpers):
    """R2 P1-1: an unidentified source never passes the gate, and a definite
    cluster conflict exits 2 (`RestartPreventExitStatus=2`), not 1."""

    def unit(self) -> str:
        rc, unit, err = self.render()
        self.assertEqual(rc, 0, err)
        return unit

    def test_kubernetes_version_recognition(self) -> None:
        good = [K3S_VERSION, RK_VERSION,
                {"major": "1", "minor": "29+", "gitVersion": "v1.29.1-eks-508b6b3"},
                {"major": "1", "minor": "31", "gitVersion": "v1.31.0"}]
        for doc in good:
            self.assertTrue(ss.is_kubernetes_version(doc), doc)
        bad = [{}, None, [], "ok", {"gitVersion": "v1.33.4"}, {"major": "1", "minor": "33"},
               {"major": "1", "minor": "33", "gitVersion": ""}, {"major": "", "minor": "", "gitVersion": "v1.33.4"},
               {"major": "1", "minor": "34", "gitVersion": "v1.33.4"}, {"major": "2", "minor": "33", "gitVersion": "v1.33.4"},
               {"major": 1, "minor": 33, "gitVersion": "v1.33.4"}, {"major": "1", "minor": "33", "gitVersion": "1.33.4"},
               {"major": "1", "minor": "33", "gitVersion": "v1.33"}, {"major": "x", "minor": "33", "gitVersion": "v1.33.0"}]
        for doc in bad:
            self.assertFalse(ss.is_kubernetes_version(doc), doc)
        self.assertFalse(ss.is_rustkube_version({"compiler": "rustc", "gitCommit": "rustkube"}),
                         "RustKube markers without a version.Info are not a RustKube server")

    def test_unidentified_source_refused_and_never_execs(self) -> None:
        unit = self.unit()
        for doc in ({}, {"gitVersion": ""}, {"major": "1", "minor": "33"}, {"kind": "Status"}):
            with self.subTest(doc=doc):
                self.src.version = doc
                rc, mirror = self.exec_via_wrapper(unit)
                self.assertEqual((rc, mirror), (2, []), "unidentified source: never exec, never retry")
                self.assertIn("source_not_rustkube", self.w.err.getvalue())
                rc, out, _ = self.run_main(["preflight", *self.common()])
                checks = {c["name"]: c for c in json.loads(out)["checks"]}
                self.assertEqual(rc, 1)
                self.assertFalse(checks["source_not_rustkube"]["ok"])
                self.assertIn("recognizable Kubernetes", checks["source_not_rustkube"]["detail"])

    def test_target_redirected_to_source_exits_2(self) -> None:
        unit = self.unit()
        self.w.clusters[(os.path.realpath(self.tgt_kc), "")] = self.src  # same server URL
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertEqual((rc, mirror), (2, []))
        self.assertIn("distinct_endpoints", self.w.err.getvalue())
        # A different URL (alias / IP) reaching the same cluster: uid proof.
        alias = Cluster("https://alias.cluster.invalid:6443", RK_VERSION, dict(self.src.uids), can_i={})
        self.w.clusters[(os.path.realpath(self.tgt_kc), "")] = alias
        rc, mirror = self.exec_via_wrapper(unit)
        self.assertEqual((rc, mirror), (2, []))
        self.assertIn("same cluster", self.w.err.getvalue())

    def test_same_kubeconfig_exits_2(self) -> None:
        rc, _, err = self.run_main(["start-verified", "--source-kubeconfig", self.src_kc, "--target-kubeconfig",
                                    self.src_kc, "--mirror-bin", self.bin, "--state-dir", self.state])
        self.assertEqual(rc, 2, err)
        self.assertEqual(self.w.execs, [])

    def test_definite_safety_verdicts_exit_2_probe_failures_exit_1(self) -> None:
        unit = self.unit()
        self.tgt.version = dict(K3S_VERSION)
        self.assertEqual(self.exec_via_wrapper(unit), (2, []), "target is not RustKube")
        self.tgt.version = dict(RK_VERSION)
        self.src.ns_rules["default"] = [("configmaps", "[]", "[]", "[get patch]")]
        self.assertEqual(self.exec_via_wrapper(unit), (2, []), "writable source credentials")
        self.src.ns_rules = {}
        self.src.list_fail.add("default")
        self.assertEqual(self.exec_via_wrapper(unit), (1, []), "unverifiable RBAC is retryable")
        self.src.list_fail = set()
        self.w.help_text = USAGE.replace("--status-addr", "--status-address")
        self.assertEqual(self.exec_via_wrapper(unit), (2, []), "binary flag contract mismatch")
        self.w.help_text = USAGE
        self.assertEqual(self.exec_via_wrapper(unit)[0], 0)

    def test_fatal_flag_reported(self) -> None:
        self.src.version = {}
        rc, out, _ = self.run_main(["preflight", *self.common()])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertTrue(checks["source_not_rustkube"]["fatal"])
        self.assertNotIn("fatal", checks["distinct_endpoints"])


class R2SourceRbacTests(Base):
    """R2 P1-2: read verbs on dangerous subresources (also via `*`) fail the
    read-only gate; namespace enumeration follows/rejects `continue`."""

    def preflight(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["preflight", *self.common(), *extra])
        self.assert_never_mutates_clusters()
        return rc, {c["name"]: c for c in json.loads(out)["checks"]}

    def test_resource_cell_parsing_and_coverage(self) -> None:
        self.assertEqual(ss.split_rule_resource("deployments.apps/scale"), ("deployments", "apps", "scale"))
        self.assertEqual(ss.split_rule_resource("pods.*/exec"), ("pods", "*", "exec"))
        self.assertEqual(ss.split_rule_resource("*.*"), ("*", "*", ""))
        self.assertEqual(ss.split_rule_resource("nodes/proxy"), ("nodes", "", "proxy"))
        covered = {"nodes/proxy": ["nodes/proxy"], "*.*": None, "*": None, "*/proxy": None, "nodes/*": ["nodes/proxy"],
                   "nodes.*/proxy": ["nodes/proxy"], "pods/exec": ["pods/exec"], "pods/attach": ["pods/attach"],
                   "pods/portforward": ["pods/portforward"], "pods.*/exec": ["pods/exec"], "*/*": None,
                   "services/proxy": ["services/proxy"], "serviceaccounts/token": ["serviceaccounts/token"],
                   "pods/*": None, "*/exec": ["pods/exec"]}
        for cell, expect in covered.items():
            hits = ss.dangerous_coverage(cell)
            self.assertTrue(hits, cell)
            if expect is not None:
                self.assertEqual(hits, expect, cell)
        self.assertIn("nodes/proxy", ss.dangerous_coverage("*.*"))
        self.assertIn("nodes/proxy", ss.dangerous_coverage("*/proxy"))
        for cell in ("nodes", "pods", "pods/log", "nodes/status", "deployments.apps/scale", "*.apps",
                     "nodes.metrics.k8s.io", "secrets", "pods.metrics.k8s.io", "services", "nodes/stats"):
            self.assertEqual(ss.dangerous_coverage(cell), [], cell)
        self.assertEqual(ss.disallowed_verbs("nodes/proxy", [], ["get"]), {"get"})
        self.assertEqual(ss.disallowed_verbs("*.*", [], ["get", "list", "watch"]), {"get", "list", "watch"})
        self.assertEqual(ss.disallowed_verbs("pods/log", [], ["get"]), set())

    def test_star_read_grant_refused_because_it_covers_nodes_proxy(self) -> None:
        self.src.star_read_rule = True
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        c = checks["source_credentials_readonly"]
        self.assertFalse(c["ok"])
        self.assertIn("on *.*", c["detail"])
        self.assertIn("nodes/proxy", c["detail"])

    def test_every_dangerous_subresource_rule_refused(self) -> None:
        for cell, verbs in (("nodes/proxy", "[get]"), ("*/proxy", "[get list]"), ("nodes/*", "[get]"),
                            ("pods/exec", "[get]"), ("pods.*/exec", "[get]"), ("pods/attach", "[get]"),
                            ("pods/portforward", "[get]"), ("services/proxy", "[get]"), ("pods/proxy", "[get]"),
                            ("*", "[get]"), ("*.*", "[watch]"), ("serviceaccounts/token", "[get]"),
                            ("pods/ephemeralcontainers", "[get]")):
            with self.subTest(cell=cell):
                self.src.ns_rules = {"kube-system": [(cell, "[]", "[n1]", verbs)]}
                rc, checks = self.preflight()
                self.assertEqual(rc, 1)
                self.assertIn(f"on {cell}[n1]", checks["source_credentials_readonly"]["detail"])
                self.assertIn("covers", checks["source_credentials_readonly"]["detail"])

    def test_harmless_read_subresources_accepted(self) -> None:
        self.src.ns_rules = {"kube-system": [("pods/log", "[]", "[]", "[get]"), ("nodes/status", "[]", "[]", "[get]"),
                                             ("deployments.apps/scale", "[]", "[]", "[get list]")]}
        rc, checks = self.preflight()
        self.assertEqual(rc, 0, checks)

    def test_ssar_layer_catches_dangerous_grant_rules_listing_misses(self) -> None:
        self.src.sub_can_i[("get", "nodes", "proxy")] = True
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertIn("'get' on nodes/proxy", checks["source_credentials_readonly"]["detail"])
        self.src.sub_can_i = {("create", "pods", "exec"): None}
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertIn("cannot verify", checks["source_credentials_readonly"]["detail"])
        probes = {tuple(s[2:4] + [s[-1]]) for s in self.w.kubectl_subcommands()
                  if s[:2] == ["auth", "can-i"] and s[-1].startswith("--subresource=")}
        for _g, res, sub in ss.SOURCE_DANGEROUS_SUBRESOURCES:
            for verb in ss.SOURCE_DANGEROUS_PROBE_VERBS:
                self.assertIn((verb, res, f"--subresource={sub}"), probes)

    def test_required_reads_probed_on_explicit_resources(self) -> None:
        rc, checks = self.preflight()
        self.assertEqual(rc, 0, checks)
        probes = {(s[2], s[3]) for s in self.w.kubectl_subcommands()
                  if s[:2] == ["auth", "can-i"] and s[2] in ss.SOURCE_REQUIRED_VERBS}
        for res in ss.SOURCE_REQUIRED_READ_RESOURCES:
            for verb in ss.SOURCE_REQUIRED_VERBS:
                self.assertIn((verb, res), probes)
        self.assertNotIn(("get", "*.*"), probes, "a `*.*` read grant is exactly what the gate refuses")

    def test_namespace_enumeration_follows_continue(self) -> None:
        self.src.ns_page_size = 1
        rc, checks = self.preflight()
        self.assertEqual(rc, 0, checks)
        listed = sorted(s[3] for s in self.w.kubectl_subcommands() if s[:3] == ["auth", "can-i", "--list"])
        self.assertEqual(listed, sorted(f"--namespace={n}" for n in ("default", "kube-public", "kube-system", "x")))
        pages = [s[2] for s in self.w.kubectl_subcommands() if s[:2] == ["get", "--raw"]
                 and s[2].startswith("/api/v1/namespaces?")]
        self.assertEqual(len(pages), 4)
        self.assertIn("continue=tok-1", pages[1])
        self.assertTrue(all("limit=" in p for p in pages))

    def test_truncated_or_malformed_pagination_fails_closed(self) -> None:
        self.addCleanup(setattr, ss, "LIST_MAX_PAGES", ss.LIST_MAX_PAGES)
        ss.LIST_MAX_PAGES = 6
        for fault, needle in (("cycle", "cycle"), ("malformed", "malformed"), ("endless", "pages")):
            with self.subTest(fault=fault):
                self.src.ns_page_fault = fault
                rc, checks = self.preflight()
                self.assertEqual(rc, 1)
                self.assertIn("cannot list source namespaces", checks["source_credentials_readonly"]["detail"])
                self.assertIn(needle, checks["source_credentials_readonly"]["detail"])

    def test_list_all_items_rejects_bad_pages(self) -> None:
        kc = ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.src_kc)
        items, err = ss.list_all_items(kc, "/api/v1/namespaces")
        self.assertEqual((len(items), err), (4, ""))
        orig = self.src.namespaces_page
        for doc in ({"items": None}, {"items": [], "metadata": "x"}, {"items": [], "metadata": {"continue": 7}}):
            self.src.namespaces_page = lambda q, d=doc: (0, json.dumps(d), "")  # type: ignore[method-assign]
            self.assertIsNone(ss.list_all_items(kc, "/api/v1/namespaces")[0], doc)
        self.src.namespaces_page = orig  # type: ignore[method-assign]


class R2NumericStrictnessTests(HealthHelpers):
    """R2 P1-3: integer SLOs are JSON integers, float SLOs finite numbers;
    no bool/NaN/Inf reaches any SLO, flag, ledger field or metric."""

    def test_float_slo_rejects_non_finite(self) -> None:
        for raw in ("1e999", "-1e999", "NaN", "Infinity", "-Infinity", "true", "false", '"60"', "null", "[]", "-1"):
            with self.subTest(raw=raw), self.assertRaises(ss.SoakError):
                ss.merge_slo(ss.DEFAULT_SLO, None, [f"max_clock_skew_secs={raw}"])
        for val in (float("inf"), float("nan"), True, "60"):
            with self.subTest(val=val), self.assertRaises(ss.SoakError):
                ss.merge_slo(ss.DEFAULT_SLO, {"max_clock_skew_secs": val})
        self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, None, ["max_clock_skew_secs=60"])["max_clock_skew_secs"], 60)
        self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, None, ["max_clock_skew_secs=0.5"])["max_clock_skew_secs"], 0.5)

    def test_int_slo_requires_json_integer(self) -> None:
        for raw in ("1.5", "1e3", "1e999", "true", "NaN", '"10"', "-1"):
            with self.subTest(raw=raw), self.assertRaises(ss.SoakError):
                ss.merge_slo(ss.DEFAULT_SLO, None, [f"max_open_fds={raw}"])
        for val in (True, False, 2.0, float("inf")):
            with self.subTest(val=val), self.assertRaises(ss.SoakError):
                ss.merge_slo(ss.DEFAULT_SLO, {"max_persistent_drift_objects": val})
        self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, None, ["max_open_fds=10"])["max_open_fds"], 10)
        for key, base in ss.DEFAULT_SLO.items():
            self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, {key: base})[key], base, key)

    def test_infinite_clock_skew_cannot_hide_future_samples(self) -> None:
        recs = [synth_record(self.w.now + 86400 * i) for i in range(3)]
        with open(self.ledger, "w") as fh:
            fh.write("".join(json.dumps(r) + "\n" for r in recs))
        rc, _, err = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, "--slo", "max_clock_skew_secs=1e999"])
        self.assertEqual(rc, 2, err)
        cfg = self._file("inf.json", '{"state_dir": "%s", "slo": {"max_clock_skew_secs": 1e999}}' % self.state)
        rc, _, err = self.run_main(["soak-report", "--config", cfg])
        self.assertEqual(rc, 2, err)
        self.assertIn("max_clock_skew_secs", err)

    def test_numeric_flags_and_config_reject_non_finite(self) -> None:
        for argv in (["rollback", "--quiesce-secs", "inf"], ["rollback", "--quiesce-secs", "nan"],
                     ["check-health", "--http-timeout", "-1"], ["check-health", "--verify-every-secs", "inf"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as cm:
                ss.parse_args(argv)
            self.assertEqual(cm.exception.code, 2)
        cfg = self._file("v.json", '{"verify_every_secs": 1e999}')
        self.assertEqual(self.run_main(["check-health", "--config", cfg])[0], 2)
        cfg = self._file("q.json", '{"quiesce_secs": -5}')
        self.assertEqual(self.run_main(["rollback", "--config", cfg])[0], 2)

    def test_ledger_non_finite_or_bool_numbers_are_malformed(self) -> None:
        good = json.dumps(synth_record(1000.0))
        lines = [good,
                 good.replace('"ts": 1000.0', '"ts": true'),
                 good.replace('"ts": 1000.0', '"ts": NaN'),
                 good.replace('"ts": 1000.0', '"ts": 1e999'),
                 good.replace('"open_fds": 40', '"open_fds": Infinity'),
                 good.replace('"ts": 1000.0', '"ts": "1000"')]
        with open(self.ledger, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        ledger = ss.read_ledger(self.ledger)
        self.assertEqual((len(ledger.records), ledger.malformed_lines), (1, 5))

    def test_non_finite_mirror_metric_is_a_contract_violation(self) -> None:
        for bad in (float("nan"), float("inf"), -1.0):
            with self.subTest(bad=bad):
                rc, rec = self.sample(**self.progress(int(self.w.now) % 1000, unhealthy_watchers=bad))
                self.assertEqual(rc, 1)
                self.assertIn("mirror_metrics_contract", self.slos(rec))
                self.assertNotIn("rk_shadow_mirror_unhealthy_watchers", rec["mirror"]["metrics"])
        for bad in ("NaN", "+Inf"):
            self.tgt.metrics = f"apiserver_storage_db_total_size_in_bytes 5\napiserver_storage_objects {bad}\n"
            rc, rec = self.sample(**self.progress(int(self.w.now) % 1000))
            self.assertNotIn("apiserver_storage_objects", rec["target"]["storage"])
            self.assertTrue(ss.read_ledger(self.ledger).records[-1]["target"]["storage"])

    def test_damaged_prior_progress_ts_cannot_hide_a_stall(self) -> None:
        self.sample(**self.progress(1))
        recs = ss.read_ledger(self.ledger).records
        recs[-1]["derived"]["progress_ts"] = 1e15  # "future" progress from a damaged ledger
        with open(self.ledger, "w") as fh:
            fh.write(json.dumps(recs[-1]) + "\n")
        rc, rec = self.sample(advance=2000.0, **self.progress(1))
        self.assertIn("watch_stall", self.slos(rec))


class R2MainPidTests(HealthHelpers):
    """R2 P1-4: an active unit with MainPID=0 is never healthy."""

    def test_active_unit_without_main_pid_is_unhealthy_even_without_rss_probe(self) -> None:
        self.w.unit["MainPID"] = "0"
        rc, rec = self.sample("--slo", "require_rss_probe=false")
        self.assertEqual(rc, 1)
        self.assertEqual(self.slos(rec) - {"commit_window_invalid"}, {"mirror_unit_no_mainpid"})
        self.assertEqual(rec["process"]["main_pid"], 0)
        self.assertFalse(ss.read_ledger(self.ledger).records[-1]["healthy"])

    def test_no_process_source_is_unhealthy(self) -> None:
        self.w.now += 300
        rc, out, _ = self.run_main(["check-health", *self.health_common(), "--target-wal-dir", self.wal,
                                    "--slo", "require_rss_probe=false"])
        self.assertEqual(rc, 1)
        self.assertIn("mirror_process_unmonitored", self.slos(json.loads(out)))
        self.w.now += 300
        rc, out, _ = self.run_main(["check-health", *self.health_common(), "--target-wal-dir", self.wal,
                                    "--mirror-pid", "4242"])
        self.assertEqual(rc, 0, out)


class R2DriftTwoPassTests(HealthHelpers):
    """R2 P1-5: persistence is the intersection of two COMPLETE passes."""

    @staticmethod
    def report(*names: str) -> tuple[int, str]:
        return (1 if names else 0), json.dumps({"checked_gvrs": 3, "checked_source_objects": 9, "checked_target_objects": 9, "diffs": [
            {"gvr": "v1/configmaps", "namespace": "d", "name": n, "detail": {"kind": "content_mismatch"}}
            for n in names]})

    def verify_calls(self) -> int:
        return len([c for c in self.w.calls if c[0] == self.bin and c[1:2] == ["verify"]])

    def test_one_diff_under_threshold_still_runs_pass_two(self) -> None:
        self.w.verify_results = [self.report("a"), self.report()]
        rc, rec = self.sample("--verify-drift", "--slo", "max_persistent_drift_objects=1")
        self.assertEqual(self.verify_calls(), 2)
        self.assertEqual(self.w.slept, [60.0])
        self.assertEqual(rec["drift"]["passes"], 2)
        self.assertEqual((rec["drift"]["persistent_objects"], rec["drift"]["transient_objects"]), (0, 1))
        self.w.verify_results = [self.report("a"), self.report("a")]
        rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0", "--slo",
                              "max_persistent_drift_objects=1", **self.progress(2))
        self.assertEqual(rec["drift"]["persistent_objects"], 1)
        self.assertEqual(rec["drift"]["persistent_sample"][0]["pass2_kinds"], ["content_mismatch"])
        self.assertEqual(rc, 0, rec["violations"])

    def test_failed_second_pass_never_certifies(self) -> None:
        self.w.verify_results = [self.report("a"), (2, "")]
        rc, rec = self.sample("--verify-drift", "--slo", "max_persistent_drift_objects=1")
        self.assertEqual(rc, 1)
        self.assertIn("drift_verify", self.slos(rec))
        self.assertIs(rec["drift"]["checked"], False)
        self.assertNotIn("persistent_objects", rec["drift"])
        self.assertEqual(rec["drift"]["pass1_objects"], 1)

    def test_clean_first_pass_is_one_complete_pass(self) -> None:
        self.prime()
        self.w.verify_results = [self.report()]
        rc, rec = self.sample("--verify-drift", **self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual(self.verify_calls(), 1)
        self.assertEqual(self.w.slept, [])
        self.assertEqual((rec["drift"]["checked"], rec["drift"]["passes"], rec["drift"]["persistent_objects"]),
                         (True, 1, 0))


@unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root bypasses directory modes")
class R2WalMeasurementTests(HealthHelpers):
    """R2 P1-6: any traversal/stat error invalidates the WAL dir size."""

    def lock(self, path: str, mode: int) -> None:
        os.chmod(path, mode)
        self.addCleanup(os.chmod, path, 0o700)

    def populate_unreadable(self) -> None:
        sub = os.path.join(self.wal, "segments")
        os.makedirs(sub)
        self._file(os.path.relpath(os.path.join(sub, "seg-big"), self.tmp), "y" * 65536)
        self.lock(sub, 0)

    def test_unreadable_subdir_is_unmeasurable_never_metric_fallback(self) -> None:
        """R5 P1-10: a CONFIGURED --target-wal-dir is authoritative; the
        apiserver gauge never stands in for an unmeasurable directory."""
        self.prime()
        self.populate_unreadable()
        size, err = ss.dir_size(self.wal)
        self.assertIsNone(size)
        self.assertIn("segments", err)
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 1)
        self.assertTrue({"wal_dir_unmeasurable", "wal_unmonitored"} <= self.slos(rec))
        self.assertEqual((rec["storage"]["wal_bytes"], rec["storage"]["wal_source"]), (None, None))
        self.assertIn("segments", rec["storage"]["wal_dir_error"])
        self.tgt.metrics = "apiserver_storage_objects 3\n"
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 1)
        self.assertIn("wal_unmonitored", self.slos(rec))
        self.assertIsNone(rec["storage"]["wal_bytes"])

    def test_unreadable_top_dir_and_stat_failures(self) -> None:
        self.lock(self.wal, 0o300)  # writable+searchable, not listable
        self.assertIsNone(ss.dir_size(self.wal)[0])
        os.chmod(self.wal, 0o600)  # listable, entries not stat-able
        size, err = ss.dir_size(self.wal)
        self.assertIsNone(size)
        self.assertIn("seg-0001.wal", err)
        os.chmod(self.wal, 0o700)
        self.assertEqual(ss.dir_size(self.wal), (4096, ""))

    def test_preflight_and_rollback_refuse_unmeasurable_wal(self) -> None:
        self.populate_unreadable()
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_wal_size"]["ok"])
        with open(self.ledger, "w") as fh:
            fh.write(json.dumps(synth_record(1.0)) + "\n")
        rc, out, _ = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state,
                                    "--target-wal-dir", self.wal])
        steps = {s["name"]: s for s in json.loads(out)["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["wal_snapshot"]["ok"])


class R2WalStatMockTests(Base):
    """R2 P1-6 (also as root): an `lstat` failure invalidates the size."""

    def test_lstat_failure_invalidates(self) -> None:
        real = os.lstat

        def flaky(path: Any, *a: Any, **k: Any) -> Any:
            if str(path).endswith("seg-0001.wal"):
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, *a, **k)

        with unittest.mock.patch.object(ss.os, "lstat", flaky):
            size, err = ss.dir_size(self.wal)
        self.assertIsNone(size)
        self.assertIn("Permission denied", err)

    def test_walk_error_invalidates(self) -> None:
        def broken_walk(top: Any, onerror: Any = None, **_k: Any) -> Any:
            yield top, [], ["seg-0001.wal"]
            onerror(PermissionError(13, "Permission denied", os.path.join(top, "sub")))

        with unittest.mock.patch.object(ss.os, "walk", broken_walk):
            size, err = ss.dir_size(self.wal)
        self.assertIsNone(size)
        self.assertIn("sub", err)


class R2IdentityAnchorTests(ReportHelpers):
    """R2 P1-8: only endpoint + anchor-uid identities earn `PASS`."""

    def test_valid_cluster_identity(self) -> None:
        good = {"endpoint": "https://a.invalid:6443", "anchor_uids": {"kube-system": "u1", "default": "u2"}}
        self.assertTrue(ss.valid_cluster_identity(good))
        for bad in ({"endpoint": "https://a.invalid:6443"}, {"endpoint": "https://a.invalid:6443", "anchor_uids": {}},
                    {"endpoint": "https://a.invalid:6443", "anchor_uids": {"kube-system": ""}},
                    {"endpoint": "https://a.invalid:6443", "anchor_uids": {"kube-system": 7}},
                    {"endpoint": "https://a.invalid:6443", "anchor_uids": {"evil-ns": "u"}},
                    {"endpoint": "https://a.invalid:6443", "anchor_uids": ["u"]},
                    {"endpoint": "", "anchor_uids": {"kube-system": "u"}},
                    {"endpoint": "a.invalid", "anchor_uids": {"kube-system": "u"}},
                    {"endpoint": "https://a.invalid:6443", "anchor_uids": {"kube-system": "u"}, "x": 1},
                    {"anchor_uids": {"kube-system": "u"}}, None, "x", {}):
            self.assertFalse(ss.valid_cluster_identity(bad), bad)
            self.assertIsNone(ss.identity_key({"source": good, "target": bad}), bad)
            self.assertIsNone(ss.identity_key({"source": bad, "target": good}), bad)

    def test_endpoint_only_ledger_never_passes(self) -> None:
        recs = self.series(30.0, identity={"source": {"endpoint": "https://src.cluster.invalid:6443"},
                                           "target": {"endpoint": "https://tgt.cluster.invalid:6443"}})
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        rc, rep = self.report()
        self.assertNotEqual(rep["verdict"], "PASS")
        self.assertEqual(rep["healthy_snapshots"], 0)
        self.assertEqual(rep["current_healthy_streak_secs"], 0.0)
        self.write(self.series(30.0))
        self.assertEqual(self.report()[1]["verdict"], "PASS", "the anchored control ledger passes")

    def test_endpoint_only_pin_rejected(self) -> None:
        pin = {"schema": ss.IDENTITY_SCHEMA, "source": {"endpoint": "https://src.cluster.invalid:6443"},
               "target": {"endpoint": "https://tgt.cluster.invalid:6443"}}
        with open(ss.identity_pin_path(self.state), "w") as fh:
            json.dump(pin, fh)
        self.assertIsNone(ss.read_identity_pin(self.state)[0])
        with self.assertRaises(ss.SoakError):
            ss.write_identity_pin(self.state, {"source": pin["source"], "target": pin["target"]}, 0.0)


class R2HttpStatusTests(RollbackHelpers):
    """R2 P1-10: every raw GET must be observed as HTTP 200 exactly."""

    def steps(self, rep: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {s["name"]: s for s in rep["steps"]}

    def test_status_line_parser(self) -> None:
        structured = ('I1205 23:34:53.057028  523478 round_trippers.go:632] "Response" verb="GET" '
                      'url="https://h:6443/api/v1/pods?timeout=32s" status="206 Partial Content" milliseconds=0\n')
        legacy = ("I1205 23:34:53.057028  523478 round_trippers.go:553] GET "
                  "https://h:6443/prefix/api/v1/pods?timeout=32s 200 OK in 4 milliseconds\n")
        redirect = ('I1205 23:34:53.057000  523478 round_trippers.go:632] "Response" verb="GET" '
                    'url="https://h:6443/api/v1/pods?timeout=32s" status="302 Found" milliseconds=0\n')
        self.assertEqual(ss.kubectl_response_statuses(structured, "/api/v1/pods"), [206])
        self.assertEqual(ss.kubectl_response_statuses(legacy, "/api/v1/pods"), [200])
        self.assertEqual(ss.kubectl_response_statuses(legacy + structured, "/api/v1/pods"), [200, 206])
        self.assertEqual(ss.kubectl_response_statuses(redirect + legacy, "/api/v1/pods"), [302, 200])
        self.assertEqual(ss.kubectl_response_statuses(structured, "/api/v1/services"), [])
        self.assertEqual(ss.kubectl_response_statuses("", "/api/v1/pods"), [])
        self.assertEqual(ss.kubectl_response_statuses(legacy, "/api/v1/pods?limit=5"), [], "query must match")
        self.assertEqual(ss.strip_klog(structured + "error: boom\n"), "error: boom")

    def test_get_raw_accepts_only_200(self) -> None:
        kc = ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.tgt_kc)
        self.assertEqual(kc.get_raw("/version")[0], True)
        self.assertIn("-v=6", self.w.calls[-1])
        for status in (206, 204, 201, 299, 301, 304, None):
            with self.subTest(status=status):
                self.tgt.http_status["/version"] = status
                ok, detail = kc.get_raw("/version")
                self.assertFalse(ok)
                self.assertIn(str(status) if status is not None else "no HTTP response status", detail)
                self.assertFalse(kc.get_raw_json("/version")[0])

    def test_206_list_is_not_quiet_window_evidence(self) -> None:
        for status in (206, 204, None):
            with self.subTest(status=status):
                self.tgt.http_status = {"/api/v1/pods": status}
                for d in os.listdir(os.path.join(self.state, "forensics")) if os.path.isdir(
                        os.path.join(self.state, "forensics")) else []:
                    shutil.rmtree(os.path.join(self.state, "forensics", d))
                self.w.unit.update({"ActiveState": "active", "MainPID": "4242"})
                rc, rep = self.rollback()
                step = self.steps(rep)["target_quiescent"]
                self.assertEqual(rc, 1)
                self.assertFalse(step["ok"])
                self.assertIn("/api/v1/pods", step["detail"])
                self.w.now += 5

    def test_truncated_list_page_is_not_evidence(self) -> None:
        orig = self.tgt.collection

        def paged(path: str, items: list[dict[str, Any]]) -> str:
            doc = json.loads(orig(path, items))
            if path == "/api/v1/pods":
                doc["metadata"]["continue"] = "more"
            return json.dumps(doc)

        self.tgt.collection = paged  # type: ignore[method-assign]
        rc, rep = self.rollback()
        self.assertEqual(rc, 1)
        self.assertIn("truncated", self.steps(rep)["target_quiescent"]["detail"])

    def test_target_version_206_is_a_health_violation(self) -> None:
        self.tgt.http_status["/version"] = 206
        rc, out, _ = self.run_main(["check-health", *self.health_common(), "--mirror-unit", "rk-shadow-mirror.service",
                                    "--target-wal-dir", self.wal])
        self.assertIn("target_identity", {v["slo"] for v in json.loads(out)["violations"]})


@unittest.skipUnless(shutil.which("kubectl"), "kubectl not on PATH")
class R2LiveKubectlStatusTests(unittest.TestCase):
    """R2 P1-10 against the REAL kubectl binary and a loopback-only HTTP
    server (no cluster): kubectl exits 0 on 206/204, the harness refuses."""

    def setUp(self) -> None:
        import http.server

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/v1/redirect-self") and "done=1" not in self.path:
                    self.send_response(302)
                    self.send_header("Location", "/api/v1/redirect-self?done=1")
                    self.end_headers()
                    return
                if self.path.startswith("/api/v1/redirect-other"):
                    self.send_response(302)
                    self.send_header("Location", "/api/v1/configmaps")
                    self.end_headers()
                    return
                code = 206 if "partial" in self.path else 204 if "nocontent" in self.path else 200
                body = b"" if code == 204 else b'{"kind":"List","items":[],"metadata":{"resourceVersion":"5"}}'
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.tmp = tempfile.mkdtemp(prefix="shadow-soak-live-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.kc = os.path.join(self.tmp, "kubeconfig")
        with open(self.kc, "w") as fh:
            fh.write("apiVersion: v1\nkind: Config\nclusters: [{name: c, cluster: {server: 'http://127.0.0.1:%d'}}]\n"
                     "users: [{name: u, user: {token: t}}]\ncontexts: [{name: x, context: {cluster: c, user: u}}]\n"
                     "current-context: x\n" % self.server.server_address[1])
        os.chmod(self.kc, 0o600)

    def test_real_kubectl_status_is_enforced(self) -> None:
        kc = ss.ReadOnlyKubectl(ss.Env(), "kubectl", self.kc, timeout=10)
        ok, body = kc.get_raw("/api/v1/configmaps")
        if not ok and "no HTTP response status" in body:
            self.fail(f"kubectl -v=6 status line format not recognized: {body}")
        self.assertTrue(ok, body)
        ok, detail = kc.get_raw("/api/v1/partial")
        self.assertEqual((ok, "206" in detail), (False, True), detail)
        ok, detail = kc.get_raw("/api/v1/nocontent")
        self.assertEqual((ok, "204" in detail), (False, True), detail)
        ok, detail = kc.get_raw("/api/v1/redirect-self")
        self.assertEqual((ok, "302" in detail), (False, True), detail)
        ok, detail = kc.get_raw("/api/v1/redirect-other")
        self.assertEqual((ok, "302" in detail), (False, True), detail)
        self.assertEqual(ss.target_fingerprint(kc, ["/api/v1/partial"])[0], None)
        self.assertEqual(ss.target_fingerprint(kc, ["/api/v1/redirect-self"])[0], None)
        self.assertIsNotNone(ss.target_fingerprint(kc, ["/api/v1/configmaps"])[0])


# ---------------------------------------------------------------------------
# Astra R3 P1 blockers (one class per blocker; each is also a mutant target)
# ---------------------------------------------------------------------------


class R3PaginationTests(Base):
    """R3 P1-1: only absent or empty string metadata.continue is terminal
    (JSON null is malformed); terminal pages with remainingItemCount != 0 or
    non-int are rejected."""

    def test_null_and_malformed_continue_rejected(self) -> None:
        kc = ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.src_kc)
        for bad in (None, False, True, 0, 7, {}, []):
            with self.subTest(bad=bad):
                doc = {"items": [], "metadata": {"continue": bad}}
                self.src.namespaces_page = lambda q, d=doc: (0, json.dumps(d), "")  # type: ignore[method-assign]
                items, err = ss.list_all_items(kc, "/api/v1/namespaces")
                self.assertIsNone(items, bad)
                self.assertIn("malformed metadata.continue", err)
        for ok_md in ({}, {"continue": ""}):
            doc = {"items": [{"metadata": {"name": "default"}}], "metadata": ok_md}
            self.src.namespaces_page = lambda q, d=doc: (0, json.dumps(d), "")  # type: ignore[method-assign]
            items, err = ss.list_all_items(kc, "/api/v1/namespaces")
            self.assertEqual((len(items or []), err), (1, ""), ok_md)

    def test_terminal_remaining_item_count_rejected(self) -> None:
        kc = ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.src_kc)
        for bad in (1, 42, -1, None, True, False, 0.0, 1.5, "0", "5", {}, []):
            with self.subTest(bad=bad):
                doc = {"items": [], "metadata": {"remainingItemCount": bad}}
                self.src.namespaces_page = lambda q, d=doc: (0, json.dumps(d), "")  # type: ignore[method-assign]
                items, err = ss.list_all_items(kc, "/api/v1/namespaces")
                self.assertIsNone(items, bad)
                self.assertIn("remainingItemCount", err)
        # Terminal remainingItemCount == 0 is allowed, as is positive remainingItemCount on non-terminal pages.
        pages = [
            {"items": [{"metadata": {"name": "a"}}], "metadata": {"continue": "tok-1", "remainingItemCount": 1}},
            {"items": [{"metadata": {"name": "b"}}], "metadata": {"continue": "", "remainingItemCount": 0}},
        ]
        idx = {"i": 0}

        def two_pages(_q: str) -> tuple[int, str, str]:
            d = pages[idx["i"]]
            idx["i"] += 1
            return 0, json.dumps(d), ""

        self.src.namespaces_page = two_pages  # type: ignore[method-assign]
        items, err = ss.list_all_items(kc, "/api/v1/namespaces")
        self.assertEqual((len(items or []), err), (2, ""))

    def test_preflight_refuses_null_continue_and_nonzero_remaining(self) -> None:
        for md in ({"continue": None}, {"remainingItemCount": 3}, {"continue": "", "remainingItemCount": "0"}):
            with self.subTest(md=md):
                doc = {"items": [{"metadata": {"name": "default"}}], "metadata": md}
                self.src.namespaces_page = lambda q, d=doc: (0, json.dumps(d), "")  # type: ignore[method-assign]
                rc, out, _ = self.run_main(["preflight", *self.common()])
                checks = {c["name"]: c for c in json.loads(out)["checks"]}
                self.assertEqual(rc, 1)
                self.assertFalse(checks["source_credentials_readonly"]["ok"])

    def test_target_fingerprint_rejects_null_continue_and_remaining(self) -> None:
        kc = ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.tgt_kc)
        for extra_md in ({"continue": None}, {"remainingItemCount": 2}, {"remainingItemCount": None},
                         {"remainingItemCount": True}, {"remainingItemCount": "0"}):
            with self.subTest(extra_md=extra_md):
                orig = self.tgt.collection

                def bad_col(path: str, items: list[dict[str, Any]], em: dict[str, Any] = extra_md,
                            fn: Any = orig) -> str:
                    doc = json.loads(fn(path, items))
                    if path == "/api/v1/pods":
                        doc["metadata"].update(em)
                    return json.dumps(doc)

                self.tgt.collection = bad_col  # type: ignore[method-assign]
                fp, err = ss.target_fingerprint(kc, ["/api/v1/pods"])
                self.tgt.collection = orig  # type: ignore[method-assign]
                self.assertIsNone(fp, extra_md)
                self.assertTrue("continue" in err or "remainingItemCount" in err, err)


class R3HttpRedirectStatusTests(RollbackHelpers):
    """R3 P1-2: every observed HTTP status in sequence is checked; any 3xx
    redirect or non-200 status is refused even when followed by 200."""

    def test_redirect_or_non_200_followed_by_200_refused(self) -> None:
        kc = ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.tgt_kc)
        for seq in ([301, 200], [302, 200], [303, 200], [307, 200], [308, 200],
                    [200, 206], [206, 200], [503, 200], [302]):
            with self.subTest(seq=seq):
                self.tgt.http_status["/version"] = seq
                ok, detail = kc.get_raw("/version")
                self.assertFalse(ok, seq)
                self.assertIn(str(seq[0] if seq[0] != 200 else seq[1]), detail)
                if any(300 <= s < 400 for s in seq):
                    self.assertIn("redirect", detail.lower())
        self.tgt.http_status["/version"] = [200]
        self.assertTrue(kc.get_raw("/version")[0])

    def test_redirect_to_200_fails_preflight_and_rollback(self) -> None:
        self.tgt.http_status["/version"] = [302, 200]
        rc, out, _ = self.run_main(["preflight", *self.common()])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_is_rustkube"]["ok"])
        self.assertIn("302", checks["target_is_rustkube"]["detail"])
        self.tgt.http_status = {"/api/v1/pods": [302, 200]}
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["target_quiescent"]["ok"])
        self.assertIn("302", steps["target_quiescent"]["detail"])


class R3DriftCoverageTests(HealthHelpers):
    """R3 P1-3: target_gvr_unavailable and source_discovery_failed on EITHER
    pass 1 or pass 2 mean incomplete coverage (checked: false + drift_verify),
    never clearing pass-1 drift."""

    @staticmethod
    def diff_report(*diffs: dict[str, Any]) -> tuple[int, str]:
        return (1 if diffs else 0), json.dumps({"checked_gvrs": 3, "checked_source_objects": 9, "checked_target_objects": 9, "diffs": list(diffs)})

    def test_pass1_incomplete_coverage_never_certifies(self) -> None:
        for kind in ("target_gvr_unavailable", "source_discovery_failed"):
            with self.subTest(kind=kind):
                inc = {"gvr": "v1/configmaps", "namespace": "", "name": "",
                       "detail": {"kind": kind, "reason": "503 unavailable"}}
                # Even if pass 2 would be clean, pass 1 already lacked coverage.
                self.w.verify_results = [self.diff_report(inc), self.diff_report()]
                rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0",
                                      **self.progress(len(ss.read_ledger(self.ledger).records) + 1))
                self.assertEqual(rc, 1)
                self.assertIn("drift_verify", self.slos(rec))
                self.assertIs(rec["drift"]["checked"], False)
                self.assertNotIn("persistent_objects", rec["drift"])
                self.assertIn(kind, rec["drift"]["error"])

    def test_pass2_incomplete_coverage_never_clears_pass1_drift(self) -> None:
        real_drift = {"gvr": "v1/configmaps", "namespace": "d", "name": "a",
                      "detail": {"kind": "content_mismatch", "paths": ["/data"]}}
        for kind in ("target_gvr_unavailable", "source_discovery_failed"):
            with self.subTest(kind=kind):
                inc = {"gvr": "v1/configmaps", "namespace": "", "name": "",
                       "detail": {"kind": kind, "reason": "timeout"}}
                self.w.verify_results = [self.diff_report(real_drift), self.diff_report(inc)]
                rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0",
                                      **self.progress(len(ss.read_ledger(self.ledger).records) + 1))
                self.assertEqual(rc, 1)
                self.assertIn("drift_verify", self.slos(rec))
                self.assertNotIn("persistent_drift", self.slos(rec))
                self.assertIs(rec["drift"]["checked"], False)
                self.assertNotIn("persistent_objects", rec["drift"])
                self.assertEqual(rec["drift"]["pass1_objects"], 1)
                self.assertIn(kind, rec["drift"]["error"])


class R3RollbackIdentityPinTests(RollbackHelpers):
    """R3 P1-4: rollback always stops the local mirror unconditionally, then
    re-verifies live target endpoint + anchor UIDs against the preflight pin
    before certifying quiescence."""

    def steps(self, rep: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {s["name"]: s for s in rep["steps"]}

    def _reset_rollback(self) -> None:
        self.w.now += 5
        self.w.unit.update({"ActiveState": "active", "MainPID": "4242"})
        self.w.set_proc(4242, rss_kib=200 * 1024, fds=40, argv=["/opt/rk/bin/rk-shadow-mirror", "mirror"])
        self.w.calls.clear()

    def test_rollback_stops_mirror_unconditionally_and_refuses_pin_mismatches(self) -> None:
        # 1. Rebuilt target (same endpoint, different anchor UID)
        self.tgt.uids = {"kube-system": "uid-tgt-REBUILT", "default": "uid-tgt-def"}
        rc, rep = self.rollback()
        st = self.steps(rep)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        self.assertTrue(st["systemctl_stop"]["ok"], "mirror stop MUST remain unconditional")
        self.assertTrue(st["unit_inactive"]["ok"])
        self.assertTrue(st["ledger_preserved"]["ok"])
        self.assertFalse(st["target_identity_match"]["ok"])
        self.assertFalse(st["target_quiescent"]["ok"])
        self.assert_source_untouched()

        # 2. Different target endpoint (even with identical anchor UIDs)
        self._reset_rollback()
        self.tgt.uids = {"kube-system": "uid-tgt-ks", "default": "uid-tgt-def"}
        self.tgt.server = "https://other-tgt.cluster.invalid:6443"
        rc, rep = self.rollback()
        st = self.steps(rep)
        self.assertEqual(rc, 1)
        self.assertTrue(st["systemctl_stop"]["ok"])
        self.assertFalse(st["target_identity_match"]["ok"])
        self.assertFalse(st["target_quiescent"]["ok"])
        self.assert_source_untouched()

        # 3. Missing identity pin
        self._reset_rollback()
        self.tgt.server = "https://tgt.cluster.invalid:6443"
        os.unlink(ss.identity_pin_path(self.state))
        rc, rep = self.rollback()
        st = self.steps(rep)
        self.assertEqual(rc, 1)
        self.assertTrue(st["systemctl_stop"]["ok"])
        self.assertFalse(st["target_identity_match"]["ok"])
        self.assertFalse(st["target_quiescent"]["ok"])
        self.assert_source_untouched()

        # 4. Unreachable target identity (no anchors)
        self._reset_rollback()
        ss.write_identity_pin(self.state, self.live_identity(), self.w.now)
        self.tgt.uids = {}
        rc, rep = self.rollback()
        st = self.steps(rep)
        self.assertEqual(rc, 1)
        self.assertTrue(st["systemctl_stop"]["ok"])
        self.assertFalse(st["target_identity_match"]["ok"])
        self.assertFalse(st["target_quiescent"]["ok"])
        self.assert_source_untouched()


class R3MirrorPidLivenessTests(HealthHelpers):
    """R3 P1-5: explicit --mirror-pid mode always verifies the PID exists and
    is alive regardless of require_rss_probe."""

    def sample_pid(self, pid: int, *extra: str) -> tuple[int, dict[str, Any]]:
        self.w.now += 300
        i = len(ss.read_ledger(self.ledger).records) + 1
        self.w.http[self.metrics_url] = (200, metrics_text(**self.progress(i)))
        rc, out, _ = self.run_main(["check-health", *self.health_common(), "--target-wal-dir", self.wal,
                                    "--mirror-pid", str(pid), *extra])
        return rc, json.loads(out)

    def test_dead_invalid_and_zombie_pid_fail_even_with_require_rss_probe_false(self) -> None:
        # Missing PID
        rc, rec = self.sample_pid(999999, "--slo", "require_rss_probe=false")
        self.assertEqual(rc, 1)
        self.assertIn("mirror_pid_dead", self.slos(rec))
        self.assertIs(rec["process"]["pid_alive"], False)
        # Non-positive PIDs
        for bad_pid in (0, -5):
            rc, rec = self.sample_pid(bad_pid, "--slo", "require_rss_probe=false")
            self.assertEqual(rc, 1, bad_pid)
            self.assertIn("mirror_pid_dead", self.slos(rec), bad_pid)
        # Zombie / dead process state in /proc/<pid>/stat
        for state in ("Z", "X"):
            self.w.set_proc(4242, rss_kib=200 * 1024, fds=40, argv=["rk-shadow-mirror"], state=state)
            rc, rec = self.sample_pid(4242, "--slo", "require_rss_probe=false")
            self.assertEqual(rc, 1, state)
            self.assertIn("mirror_pid_dead", self.slos(rec), state)
        # Alive PID whose /proc/<pid>/status is absent still passes when require_rss_probe=false
        self.w.set_proc(4242, rss_kib=200 * 1024, fds=40, argv=["rk-shadow-mirror"], state="S")
        os.unlink(os.path.join(self.w.proc_root, "4242", "status"))
        rc, rec = self.sample_pid(4242, "--slo", "require_rss_probe=false")
        self.assertEqual(rc, 0, rec["violations"])
        self.assertIs(rec["process"]["pid_alive"], True)

    def test_check_pid_alive_kill_semantics(self) -> None:
        def raise_esrch(_pid: int, _sig: int) -> None:
            raise ProcessLookupError(3, "No such process")

        def raise_eperm(_pid: int, _sig: int) -> None:
            raise PermissionError(1, "Operation not permitted")

        env_esrch = ss.Env(proc_root=self.w.proc_root, kill=raise_esrch)
        self.assertFalse(ss.check_pid_alive(env_esrch, 4242)[0])
        # EPERM means the kernel confirms PID exists even if /proc/<pid> is hidden
        env_eperm = ss.Env(proc_root=self.w.proc_root, kill=raise_eperm)
        self.assertTrue(ss.check_pid_alive(env_eperm, 999999)[0])
        # Real current process on host OS
        self.assertTrue(ss.check_pid_alive(ss.Env(), os.getpid())[0])


class R3FatalExitClassificationTests(RenderHelpers):
    """R3 P1-6: definite safety/config failures return exit 2 (RestartPreventExitStatus=2)
    while transient probe failures return exit 1."""

    def unit(self) -> str:
        rc, unit, err = self.render()
        self.assertEqual(rc, 0, err)
        return unit

    def test_explicit_no_on_required_read_exits_2_transient_exits_1(self) -> None:
        unit = self.unit()
        self.src.can_i["watch"] = False
        self.assertEqual(self.exec_via_wrapper(unit), (2, []), "explicit no on watch -> exit 2")
        self.src.can_i["watch"] = None
        self.assertEqual(self.exec_via_wrapper(unit), (1, []), "transient SSAR error -> exit 1")
        self.src.can_i["watch"] = True
        self.assertEqual(self.exec_via_wrapper(unit)[0], 0)

    def test_disclosed_write_in_incomplete_review_exits_2_clean_incomplete_exits_1(self) -> None:
        unit = self.unit()
        # Incomplete review WITH no disclosed write -> transient/unverifiable -> exit 1
        self.src.list_incomplete.add("default")
        self.assertEqual(self.exec_via_wrapper(unit), (1, []), "clean incomplete review -> exit 1")
        # Incomplete review WITH a disclosed namespaced patch -> definite unsafe grant -> exit 2
        self.src.ns_rules["default"] = [("configmaps", "[]", "[]", "[get patch]")]
        self.assertEqual(self.exec_via_wrapper(unit), (2, []), "disclosed patch inside incomplete review -> exit 2")
        # Incomplete review WITH a disclosed dangerous subresource -> exit 2
        self.src.ns_rules["default"] = [("nodes/proxy", "[]", "[]", "[get]")]
        self.assertEqual(self.exec_via_wrapper(unit), (2, []), "disclosed nodes/proxy inside incomplete review -> exit 2")

    def test_http_200_non_json_or_html_version_exits_2_transient_exits_1(self) -> None:
        unit = self.unit()
        for body in ("<html><body>Sign in</body></html>", "plain text ok", "{not-json"):
            with self.subTest(side="target", body=body):
                self.tgt.raw_version = body
                self.assertEqual(self.exec_via_wrapper(unit), (2, []))
            with self.subTest(side="target-no-anchors", body=body):
                orig_uids = self.tgt.uids
                self.tgt.uids = {}
                self.assertEqual(self.exec_via_wrapper(unit), (2, []))
                self.tgt.uids = orig_uids
            self.tgt.raw_version = None
            with self.subTest(side="source", body=body):
                self.src.raw_version = body
                self.assertEqual(self.exec_via_wrapper(unit), (2, []))
            self.src.raw_version = None
        # Transient HTTP 500 on /version remains retryable (exit 1)
        self.tgt.http_status["/version"] = 500
        self.assertEqual(self.exec_via_wrapper(unit), (1, []))


class R3PreflightWalMetricTests(Base):
    """R3 P1-7: when require_wal_probe is true and target_wal_dir is unset,
    preflight verifies the target storage metric fallback is measurable."""

    def preflight(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["preflight", *self.common(), *extra])
        self.assert_never_mutates_clusters()
        return rc, {c["name"]: c for c in json.loads(out)["checks"]}

    def test_missing_or_invalid_storage_metric_fails_preflight(self) -> None:
        # Default cluster exposes apiserver_storage_db_total_size_in_bytes = 1048576
        rc, checks = self.preflight()
        self.assertEqual(rc, 0, checks)
        self.assertTrue(checks["target_wal_size"]["ok"])
        self.assertIn("apiserver_storage_db_total_size_in_bytes", checks["target_wal_size"]["detail"])
        # Missing metric
        self.tgt.metrics = "apiserver_storage_objects 12\n"
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_wal_size"]["ok"])
        # Non-finite or negative metric values
        for bad in ("NaN", "+Inf", "-5"):
            self.tgt.metrics = f"apiserver_storage_db_total_size_in_bytes {bad}\n"
            rc, checks = self.preflight()
            self.assertEqual(rc, 1, bad)
            self.assertFalse(checks["target_wal_size"]["ok"], bad)
        # /metrics unreachable or non-200
        self.tgt.metrics = "apiserver_storage_db_total_size_in_bytes 1024\n"
        self.tgt.http_status["/metrics"] = 206
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_wal_size"]["ok"])
        self.tgt.http_status.clear()
        # Metric exceeds max_wal_bytes
        self.tgt.metrics = "apiserver_storage_db_total_size_in_bytes 2048\n"
        rc, checks = self.preflight("--slo", "max_wal_bytes=1024")
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_wal_size"]["ok"])
        # Explicit opt-out require_wal_probe=false allows unset dir and absent metric
        self.tgt.metrics = ""
        rc, checks = self.preflight("--slo", "require_wal_probe=false")
        self.assertEqual(rc, 0, checks)
        self.assertNotIn("target_wal_size", checks)


class R3NumericOverflowTests(HealthHelpers):
    """R3 P1-8: OverflowError on huge integers (e.g. 10**309) and unrepresentable
    ledger timestamps/numbers are rejected/classified as malformed rather than crashing."""

    def test_huge_integers_rejected_without_overflow_crash(self) -> None:
        huge = 10 ** 309
        self.assertFalse(ss.is_finite_number(huge))
        self.assertFalse(ss.is_finite_number(-huge))
        self.assertFalse(ss.is_valid_timestamp(huge))
        self.assertFalse(ss.is_valid_timestamp(1e30))
        self.assertFalse(ss.is_valid_timestamp(-1e20))
        self.assertTrue(ss.is_valid_timestamp(1_800_000_000.0))
        huge_str = str(huge)
        for key in ("max_clock_skew_secs", "max_open_fds"):
            with self.subTest(key=key), self.assertRaises(ss.SoakError):
                ss.merge_slo(ss.DEFAULT_SLO, None, [f"{key}={huge_str}"])
            with self.subTest(key=key, dict_val=True), self.assertRaises(ss.SoakError):
                ss.merge_slo(ss.DEFAULT_SLO, {key: huge})
        cfg = self._file("huge.json", f'{{"verify_every_secs": {huge_str}}}')
        self.assertEqual(self.run_main(["check-health", "--config", cfg])[0], 2)
        cfg2 = self._file("huge_int.json", f'{{"max_concurrency": {huge_str}}}')
        self.assertEqual(self.run_main(["check-health", "--config", cfg2])[0], 2)

    def test_ledger_overflowing_numbers_and_timestamps_are_malformed_not_crash(self) -> None:
        huge_str = str(10 ** 309)
        base = self.prime(**self.progress(0))  # a REAL record: the next window's baseline
        ts = base["ts"]
        good = json.dumps(base)
        lines = [
            good,
            good.replace(f'"ts": {ts}', f'"ts": {huge_str}'),
            good.replace(f'"ts": {ts}', '"ts": 1e30'),
            good.replace(f'"ts": {ts}', '"ts": -1e20'),
            good.replace('"open_fds": 40', f'"open_fds": {huge_str}'),
            good.replace(f'"rss_bytes": {200 * ss.MIB}', f'"rss_bytes": {huge_str}'),
        ]
        with open(self.ledger, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        ledger = ss.read_ledger(self.ledger)
        self.assertEqual((len(ledger.records), ledger.malformed_lines), (1, 5))
        # check-health must NOT crash before append when prior ledger has unrepresentable lines
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        ledger2 = ss.read_ledger(self.ledger)
        self.assertEqual((len(ledger2.records), ledger2.malformed_lines), (2, 5))
        # soak-report must NOT crash with OverflowError; reports FAIL due to malformed lines
        rc_rep, out_rep, _ = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state])
        rep = json.loads(out_rep)
        self.assertEqual((rc_rep, rep["verdict"]), (1, "FAIL"))
        self.assertEqual(rep["malformed_lines"], 5)



# ---------------------------------------------------------------------------
# Astra R4 P1 blockers (one class per blocker; each is also a mutant target)
# ---------------------------------------------------------------------------


class R4RollbackUnitAuthTests(RollbackHelpers):
    """R4 P1-1: rollback authenticates the LOCAL unit file before any
    `systemctl` call; `k3s.service` and unverified units are never touched."""

    def systemctl_calls(self) -> list[list[str]]:
        return [c for c in self.w.calls if c and c[0] == "systemctl"]

    def refused(self, *extra: str) -> str:
        self.w.calls.clear()
        rc, out, err = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state,
                                      *extra])
        self.assertEqual(rc, 2, (extra, out, err))
        self.assertEqual(self.systemctl_calls(), [], "refused BEFORE any systemctl call")
        self.assertEqual(self.w.calls, [], "nothing at all runs for an unauthenticated unit")
        self.assertEqual(self.w.unit["ActiveState"], "active")
        self.assertFalse(os.path.exists(os.path.join(self.state, "forensics")))
        return err

    def test_k3s_and_non_shadow_names_refused_before_systemctl(self) -> None:
        genuine = read(self.unit_file)
        for name in ("k3s.service", "k3s-agent.service", "kubelet.service", "sshd.service",
                     "rk-shadow-mirror2.service", "rk-shadow-mirror@x.service", "x-rk-shadow-mirror.service"):
            with self.subTest(name=name):
                # even a byte-identical copy of the managed unit under that name
                self.install_unit(genuine, name)
                err = self.refused("--mirror-unit", name)
                self.assertIn("rollback only stops rk-shadow-mirror units", err)
                err = self.refused("--mirror-unit", name, "--dry-run")

    def test_unverified_shadow_named_unit_refused_before_systemctl(self) -> None:
        genuine = read(self.unit_file)
        k3s_unit = ("[Unit]\nDescription=Lightweight Kubernetes\n[Service]\nType=notify\n"
                    "ExecStart=/usr/local/bin/k3s server\n[Install]\nWantedBy=multi-user.target\n")
        variants = {
            "k3s-content": k3s_unit,
            "no-header": genuine.split("\n", 1)[1],
            "no-marker": genuine.replace(f"{ss.SHADOW_UNIT_MARKER_KEY}={ss.SHADOW_UNIT_MARKER_VALUE}\n", ""),
            "wrong-marker": genuine.replace(ss.SHADOW_UNIT_MARKER_VALUE, "rk-shadow-soak.unit/v0"),
            "two-markers": genuine.replace("[Unit]\n", f"[Unit]\n{ss.SHADOW_UNIT_MARKER_KEY}={ss.SHADOW_UNIT_MARKER_VALUE}\n"),
            "exec-k3s": re.sub(r"(?ms)^ExecStart=.*?(?=^KillSignal)", "ExecStart=/usr/local/bin/k3s server\n", genuine),
            "exec-not-start-verified": genuine.replace("start-verified", "check-health"),
            "exec-other-binary": genuine.replace(self.bin, "/usr/local/bin/k3s"),
            "second-execstart": genuine.replace("KillSignal=SIGTERM", "ExecStart=/usr/local/bin/k3s server\nKillSignal=SIGTERM"),
        }
        for label, text in variants.items():
            with self.subTest(variant=label):
                self.install_unit(text)
                err = self.refused()
                self.assertIn("cannot authenticate", err)
                self.refused("--dry-run")
        with self.subTest(variant="missing"):
            os.unlink(self.unit_file)
            self.assertIn("no unit file", self.refused())
        with self.subTest(variant="alias-symlink-to-k3s"):
            k3s_path = self.install_unit(k3s_unit, "k3s.service")
            os.symlink(k3s_path, self.unit_file)
            self.assertIn("alias", self.refused())
            os.unlink(self.unit_file)
        with self.subTest(variant="world-writable"):
            self.install_unit(genuine)
            os.chmod(self.unit_file, 0o666)
            self.assertIn("world-writable", self.refused())
            os.chmod(self.unit_file, 0o644)
        # control: the genuine render-unit output is authenticated and stopped
        self.install_unit(genuine)
        rc, rep = self.rollback()
        self.assertEqual(rc, 0, rep["steps"])
        self.assertTrue({s["name"]: s for s in rep["steps"]}["unit_authenticated"]["ok"])

    def test_loaded_unit_must_come_from_the_authenticated_file(self) -> None:
        for field, value in (("Id", "k3s.service"), ("FragmentPath", "/etc/systemd/system/k3s.service"),
                             ("FragmentPath", "")):
            with self.subTest(field=field, value=value):
                good = self.w.unit[field]
                self.w.unit[field] = value
                self.w.calls.clear()
                rc, _, err = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state])
                self.w.unit[field] = good
                self.assertEqual(rc, 2, err)
                self.assertFalse(any("stop" in c or "disable" in c for c in self.systemctl_calls()))
                self.assertEqual(self.w.unit["ActiveState"], "active")

    def test_authentication_precedes_stop(self) -> None:
        rc, rep = self.rollback("--disable")
        self.assertEqual(rc, 0, rep["steps"])
        calls = self.systemctl_calls()
        self.assertIn("--property=Id", calls[0], "first systemctl call is the read-only loaded-unit check")
        self.assertEqual(calls[1], ["systemctl", "stop", "rk-shadow-mirror.service"])
        self.assertEqual(calls[2], ["systemctl", "disable", "rk-shadow-mirror.service"])

    def test_render_unit_refuses_non_shadow_names_and_carries_marker(self) -> None:
        rc, _, err = self.run_main(["render-unit", *self.common(), "--mirror-unit", "k3s.service"])
        self.assertEqual(rc, 2, err)
        unit = read(self.unit_file)
        self.assertTrue(unit.startswith(ss.UNIT_HEADER + "\n"))
        self.assertIn(f"\n{ss.SHADOW_UNIT_MARKER_KEY}={ss.SHADOW_UNIT_MARKER_VALUE}\n", unit)
        self.assertEqual(ss.authenticate_shadow_unit(self.w.env(), "system", "rk-shadow-mirror.service")[0],
                         os.path.realpath(self.unit_file))


class R4SourceRbacNoBypassTests(RenderHelpers):
    """R4 P1-2: a confirmed write grant AND an incomplete/failed authorization
    review both fail closed; no bypass exists or reaches the unit."""

    def preflight_check(self) -> tuple[int, dict[str, Any]]:
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal])
        return rc, {c["name"]: c for c in json.loads(out)["checks"]}["source_credentials_readonly"]

    def test_write_grant_and_incomplete_review_never_pass(self) -> None:
        rc, unit, err = self.render()
        self.assertEqual(rc, 0, err)
        cases = {
            "write-grant": (lambda: self.src.ns_rules.update({"default": [("configmaps", "[]", "[]", "[get patch]")]}), 2),
            "incomplete-review": (lambda: self.src.list_incomplete.add("default"), 1),
            "failed-review": (lambda: self.src.list_fail.add("kube-public"), 1),
            "failed-ssar": (lambda: self.src.can_i.update({"delete": None}), 1),
        }
        for label, (mutate, start_rc) in cases.items():
            with self.subTest(case=label):
                self.src.ns_rules, self.src.list_incomplete, self.src.list_fail = {}, set(), set()
                self.src.can_i = {v: v in ("get", "list", "watch") for v in ("get", "list", "watch",
                                                                              *ss.SOURCE_FORBIDDEN_VERBS)}
                mutate()
                rc, check = self.preflight_check()
                self.assertEqual(rc, 1)
                self.assertFalse(check["ok"])
                self.assertNotIn("warning", check)
                self.assertEqual(self.exec_via_wrapper(unit), (start_rc, []), "never exec'd")

    def test_no_bypass_flag_anywhere(self) -> None:
        rc, unit, _ = self.render("--exclusive-passive-target")
        self.assertEqual(rc, 0)
        self.assertNotIn("allow-writable", unit)
        self.assertNotIn("allow_writable", unit)
        self.assertFalse([a for a in unit_exec_argv(unit) if a.startswith("--allow")])
        self.assertEqual(list(inspect.signature(ss.check_source_readonly).parameters), ["src"])
        for cmd in ("preflight", "start-verified", "render-unit"):
            cfg = self._file(f"{cmd}.json", json.dumps({"allow_writable_source_credentials": True}))
            rc, _, err = self.run_main([cmd, "--config", cfg, *self.common()])
            self.assertEqual(rc, 2, cmd)
            self.assertIn("unknown --config keys", err)
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                ss.build_parser().parse_args([cmd, *self.common(), "--allow-writable-source-credentials"])


class R4DriftCoverageCounterTests(HealthHelpers):
    """R4 P1-3: a verify pass must prove coverage (`checked_gvrs > 0`, integer counters)."""

    @staticmethod
    def report(diffs: Optional[list[dict[str, Any]]] = None, **counters: Any) -> tuple[int, str]:
        doc: dict[str, Any] = {"checked_gvrs": 3, "checked_source_objects": 9, "checked_target_objects": 9,
                               "diffs": diffs or []}
        for k, v in counters.items():
            if v is ...:
                doc.pop(k)
            else:
                doc[k] = v
        return (1 if diffs else 0), json.dumps(doc)

    def test_zero_or_invalid_counters_never_certify(self) -> None:
        for bad in ({"checked_gvrs": 0}, {"checked_gvrs": 0, "checked_source_objects": 0, "checked_target_objects": 0},
                    {"checked_gvrs": True}, {"checked_gvrs": 3.0}, {"checked_gvrs": "3"}, {"checked_gvrs": ...},
                    {"checked_source_objects": -1}, {"checked_target_objects": False},
                    {"checked_target_objects": ...}):
            with self.subTest(counters=bad):
                self.w.verify_results = [self.report(**bad)]
                rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0",
                                      **self.progress(len(ss.read_ledger(self.ledger).records) + 1))
                self.assertEqual(rc, 1)
                self.assertIn("drift_verify", self.slos(rec))
                self.assertIs(rec["drift"]["checked"], False)
        drift = [{"gvr": "v1/configmaps", "namespace": "d", "name": "a", "detail": {"kind": "content_mismatch"}}]
        self.w.verify_results = [self.report(drift), self.report(drift, checked_gvrs=0)]
        rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0", **self.progress(50))
        self.assertIs(rec["drift"]["checked"], False, "pass 2 is validated too")
        self.w.verify_results = [self.report()]
        rc, rec = self.sample("--verify-drift", "--verify-every-secs", "0", **self.progress(51))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual((rec["drift"]["checked"], rec["drift"]["checked_gvrs"]), (True, 3))

    def test_report_ignores_zero_coverage_drift_records(self) -> None:
        drift = {"checked": True, "passes": 1, "checked_gvrs": 0, "checked_source_objects": 9,
                 "checked_target_objects": 9, "persistent_objects": 0, "transient_objects": 0}
        self.assertFalse(ss.valid_drift_check(drift, ss.DEFAULT_SLO))
        self.assertTrue(ss.valid_drift_check(dict(drift, checked_gvrs=1), ss.DEFAULT_SLO))


class R4ReportEvidenceTests(ReportHelpers):
    """R4 P1-4: PASS needs complete non-null evidence, re-evaluated against
    the report's ACTIVE SLOs, plus real drift coverage."""

    def pass_ledger(self, mutate: Any = None, every: bool = True) -> tuple[int, dict[str, Any]]:
        recs = self.series(30.0)
        for i, r in enumerate(recs):
            if mutate is not None and (every or i == len(recs) - 1):
                mutate(r)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        return self.report()

    def test_control_full_evidence_passes(self) -> None:
        rc, rep = self.pass_ledger()
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["reasons"])
        self.assertGreater(rep["drift"]["verify_runs"], 0)

    def test_null_rss_wal_and_no_verify_runs_refused(self) -> None:
        mutations = {
            "null-rss": lambda r: r["process"].update(rss_bytes=None),
            "null-wal": lambda r: r["storage"].update(wal_bytes=None, wal_source=None),
            "zero-wal": lambda r: r["storage"].update(wal_bytes=0),
            "no-verify-runs": lambda r: r.update(drift=None),
            "null-everything": lambda r: r.update(process={}, storage={}, drift=None, control_plane={}),
            "missing-target-readyz": lambda r: r["target"].pop("readyz_ok"),
            "missing-mirror-metrics": lambda r: r["mirror"].update(metrics={}),
            "missing-slo-digest": lambda r: r.pop("slo_digest"),
        }
        for label, mutate in mutations.items():
            with self.subTest(case=label):
                rc, rep = self.pass_ledger(mutate)
                self.assertNotEqual(rep["verdict"], "PASS", label)
                self.assertNotEqual(rc, 0)
                if label == "no-verify-runs":
                    self.assertEqual(rep["drift"]["verify_runs"], 0)
                    self.assertFalse(rep["drift"]["cadence_ok"])
                else:
                    self.assertEqual(rep["current_healthy_streak_secs"], 0.0)

    def test_latest_sample_without_evidence_fails(self) -> None:
        rc, rep = self.pass_ledger(lambda r: r["process"].update(rss_bytes=None), every=False)
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("lacks sign-off evidence" in r and "rss" in r for r in rep["reasons"]))

    def test_samples_rejudged_under_active_slos(self) -> None:
        loose = ss.merge_slo(ss.DEFAULT_SLO, {"max_rss_bytes": 64 * ss.GIB})
        rc, rep = self.pass_ledger(lambda r: r.update(slo_digest=ss.slo_digest(loose)))
        self.assertNotEqual(rep["verdict"], "PASS", "collected under looser SLOs")
        self.assertIn("slo_digest", rep["evidence_rejections"])
        # a healthy-flagged sample whose RSS breaks the ACTIVE limit never counts
        rc, rep = self.pass_ledger(lambda r: r["process"].update(rss_bytes=3 * ss.GIB))
        self.assertNotEqual(rep["verdict"], "PASS")
        self.assertIn("rss", rep["evidence_rejections"])
        # report-only keys may differ without invalidating samples
        rc, rep = self.pass_ledger()
        self.assertEqual(self.report("--slo", "max_snapshot_gap_secs=1200")[1]["verdict"], "PASS")
        self.assertNotEqual(self.report("--slo", "max_open_fds=10")[1]["verdict"], "PASS")


class R4ControlPlaneGateTests(HealthHelpers):
    """R4 P1-5: sign-off needs target writes, a measured p95 commit latency
    <= 250 ms and 3-node control-plane PSS - source GETs/bookmarks are not enough."""

    def test_idle_target_with_live_source_watch(self) -> None:
        self.tgt.commit_step = 0
        self.sample(**self.progress(0))
        for i in range(1, 8):
            # source GETs/bookmarks keep moving, mirror writes and target commits do not
            rc, rec = self.sample(source_gets_total=2000 + i, bookmarks_total=500 + i)
        self.assertEqual(rc, 1)
        self.assertNotIn("watch_stall", self.slos(rec))
        self.assertTrue({"target_write_stall", "commit_p95_unmeasured"} <= self.slos(rec))
        self.assertEqual(rec["derived"]["commit_window_writes"], 0)

    def test_commit_latency_missing_or_over_slo(self) -> None:
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertLessEqual(rec["derived"]["commit_p95_secs"], 0.025)
        self.tgt.commit_latency_ms = 400.0
        rc, rec = self.sample(**self.progress(2))
        self.assertIn("commit_p95", self.slos(rec))
        self.assertGreater(rec["derived"]["commit_p95_secs"], 0.25)
        self.tgt.commit_latency_ms = 5000.0
        rc, rec = self.sample(**self.progress(3))
        self.assertIn("commit_p95", self.slos(rec), "p95 in the +Inf bucket is unbounded")
        self.assertIsNone(rec["derived"]["commit_p95_secs"])
        self.tgt.metrics = "apiserver_storage_db_total_size_in_bytes 1048576\n"
        rc, rec = self.sample(**self.progress(4))
        self.assertIn("commit_latency_unmonitored", self.slos(rec))
        with self.assertRaises(ss.SoakError):
            ss.merge_slo(ss.DEFAULT_SLO, {"max_commit_p95_secs": 0.5})

    def test_three_node_pss_required(self) -> None:
        cases = {
            "two-nodes": lambda: self.cp_urls.pop("cp-3"),
            "unreachable": lambda: self.w.http.pop(self.cp_urls["cp-2"]),
            "not-smaps": lambda: self.w.http.update({self.cp_urls["cp-1"]: (200, "VmRSS: 1 kB\n")}),
            "duplicate-url": lambda: self.cp_urls.update({"cp-3": self.cp_urls["cp-1"]}),
        }
        for label, mutate in cases.items():
            with self.subTest(case=label):
                saved_urls, saved_http = dict(self.cp_urls), dict(self.w.http)
                mutate()
                rc, rec = self.sample(**self.progress(len(ss.read_ledger(self.ledger).records) + 1))
                self.cp_urls, self.w.http = saved_urls, saved_http
                self.assertEqual(rc, 1, label)
                self.assertIn("control_plane_pss_unmonitored", self.slos(rec))
        # the COMBINED 3-voter PSS is gated (3 x 28 MiB = 84 MiB > a 50 MiB SLO)
        rc, rec = self.sample("--slo", f"max_control_plane_pss_bytes={50 * ss.MIB}", **self.progress(90))
        self.assertIn("control_plane_pss", self.slos(rec))
        rc, rec = self.sample(**self.progress(91))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual(rec["control_plane"]["pss_bytes"], {n: 28 * 1024 * 1024 for n in self.cp_urls})
        self.assertEqual(rec["control_plane"]["pss_total_bytes"], 3 * 28 * ss.MIB)

    def test_report_refuses_samples_missing_the_gate(self) -> None:
        rh = R4ReportEvidenceTests("test_control_full_evidence_passes")
        rh.setUp()
        self.addCleanup(rh.doCleanups)
        for label, mutate in {
            "idle": lambda r: r["derived"].update(commit_window_writes=0, commit_p95_secs=None),
            "no-p95": lambda r: r["derived"].pop("commit_p95_secs"),
            "slow-p95": lambda r: r["derived"].update(commit_p95_secs=0.3),
            "write-stall": lambda r: r["derived"].update(target_write_stall_secs=4000.0),
            "two-node-pss": lambda r: r["control_plane"]["pss_bytes"].pop("cp-3"),
            "null-pss": lambda r: r["control_plane"]["pss_bytes"].update({"cp-2": None}),
        }.items():
            with self.subTest(case=label):
                rc, rep = rh.pass_ledger(mutate)
                self.assertNotEqual(rep["verdict"], "PASS", label)


class R4WalZeroTests(HealthHelpers):
    """R4 P1-6: an unconfigured dir or an unpopulated 0 gauge is never a WAL size."""

    def empty_wal(self) -> None:
        os.unlink(os.path.join(self.wal, "seg-0001.wal"))

    def test_zero_wal_refused_in_health_preflight_and_template(self) -> None:
        self.empty_wal()
        self.tgt.metrics = "apiserver_storage_db_total_size_in_bytes 0\n" + self.tgt.commit_histogram_text()
        rc, rec = self.sample()
        self.assertIn("wal_unmonitored", self.slos(rec))
        self.assertIsNone(rec["storage"]["wal_bytes"])
        self.assertIn("0 bytes", rec["storage"]["wal_dir_error"])
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertIn("0 bytes", checks["target_wal_size"]["detail"])
        rc, out, _ = self.run_main(["preflight", *self.common()])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1, "no dir + an unpopulated 0 gauge")
        self.assertFalse(checks["target_wal_size"]["ok"])
        tmpl = json.loads(read(os.path.join(HERE, "soak-config.template.json")))
        self.assertIn(ss.PLACEHOLDER_MARK, tmpl["target_wal_dir"], "template must make the operator set it")
        # a populated WAL (dir or > 0 gauge) is a measurement
        self._file("data/store/wal/seg-0002.wal", "y" * 10)
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual((rec["storage"]["wal_bytes"], rec["storage"]["wal_source"]), (10, "target_wal_dir"))


class R4RollbackStopFirstTests(RollbackHelpers):
    """R4 P1-7: the authenticated unit is stopped BEFORE any forensic I/O;
    an interrupt or a full disk during forensics never leaves it running."""

    def stopped(self) -> bool:
        return self.w.unit["ActiveState"] == "inactive" and any(
            c[:2] == ["systemctl", "stop"] for c in self.w.calls)

    def test_stop_precedes_any_forensic_io(self) -> None:
        orig = self.w.run
        seen: dict[str, Any] = {}

        def spy(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:2] == ["systemctl", "stop"]:
                seen["forensics_existed"] = os.path.exists(os.path.join(self.state, "forensics"))
                seen["http_before"] = bool(seen.get("http"))
            return orig(argv, timeout)

        def http(url: str, timeout: float, accept: str = "") -> tuple[Optional[int], str]:
            seen["http"] = True
            return (None, "refused")

        self.w.run = spy  # type: ignore[method-assign]
        self.w.http_get = http  # type: ignore[method-assign]
        rc, rep = self.rollback()
        self.assertEqual(rc, 0, rep["steps"])
        self.assertEqual(seen["forensics_existed"], False)
        self.assertFalse(seen["http_before"], "no scrape before the stop")

    def test_disk_full_during_forensics_still_stopped(self) -> None:
        def enospc(*_a: Any, **_k: Any) -> Any:
            raise OSError(errno.ENOSPC, "No space left on device")

        for target in ("mkdir", "copy2", "write"):
            with self.subTest(failing=target):
                shutil.rmtree(os.path.join(self.state, "forensics"), ignore_errors=True)
                self.w.unit.update({"ActiveState": "active", "MainPID": "4242"})
                self.w.set_proc(4242, rss_kib=1, fds=1, argv=["/opt/rk/bin/rk-shadow-mirror", "mirror"])
                self.w.calls.clear()
                mod = ss.shutil if target == "copy2" else ss.os
                with unittest.mock.patch.object(mod, target, enospc):
                    rc, rep = self.rollback()
                self.assertEqual(rc, 1)
                self.assertTrue(self.stopped(), target)
                steps = {s["name"]: s for s in rep["steps"]}
                self.assertTrue(steps["systemctl_stop"]["ok"])
                self.assertTrue(steps["unit_inactive"]["ok"])
                self.assertIn("No space left", json.dumps(rep["steps"]) + json.dumps(rep.get("report_write_error")))
                self.w.now += 1

    def test_interrupt_during_forensics_after_stop(self) -> None:
        orig = self.w.run

        def interrupted(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:1] == ["journalctl"]:
                raise KeyboardInterrupt
            return orig(argv, timeout)

        self.w.run = interrupted  # type: ignore[method-assign]
        with self.assertRaises(KeyboardInterrupt):
            self.rollback()
        self.assertTrue(self.stopped())

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask"), "needs pthread_sigmask")
    def test_sigterm_during_stop_is_deferred_until_stop_returns(self) -> None:
        orig = self.w.run
        delivered: list[str] = []

        class Terminated(Exception):
            pass

        def on_term(_sig: int, _frame: Any) -> None:
            delivered.append(self.w.unit["ActiveState"])
            raise Terminated

        old = signal.signal(signal.SIGTERM, on_term)
        self.addCleanup(signal.signal, signal.SIGTERM, old)

        def stop_with_sigterm(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:2] == ["systemctl", "stop"]:
                os.kill(os.getpid(), signal.SIGTERM)  # arrives while `systemctl stop` runs
            return orig(argv, timeout)

        self.w.run = stop_with_sigterm  # type: ignore[method-assign]
        with self.assertRaises(Terminated):
            self.rollback()
        self.assertEqual(delivered, ["inactive"], "SIGTERM handled only after the stop completed")
        self.assertTrue(self.stopped())


class R4AtomicPublishTests(ReportHelpers):
    """R4 P1-8: every byte written (short writes looped), atomic publish,
    and a failed publish is a non-zero exit with a FAIL verdict."""

    def pass_ledger(self) -> None:
        recs = self.series(30.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60

    def test_short_writes_are_completed(self) -> None:
        self.pass_ledger()
        real = os.write
        sizes: list[int] = []

        def short(fd: int, data: Any) -> int:
            sizes.append(len(data))
            return real(fd, bytes(data[:7]))

        out = os.path.join(self.tmp, "report.json")
        with unittest.mock.patch.object(ss.os, "write", short):
            rc, stdout, _ = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, "--report-out", out])
        self.assertEqual(rc, 0)
        self.assertEqual(read(out), stdout, "the published file is the complete report")
        self.assertGreater(len(sizes), 10)
        fd = os.open(os.path.join(self.tmp, "zero"), os.O_WRONLY | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        with unittest.mock.patch.object(ss.os, "write", lambda _fd, _d: 0), self.assertRaises(OSError):
            ss.write_all(fd, b"abc")

    def test_failed_publish_cleans_up_and_exits_non_zero(self) -> None:
        self.pass_ledger()
        outdir = os.path.join(self.tmp, "published")
        os.makedirs(outdir)
        out = os.path.join(outdir, "report.json")
        with open(out, "w") as fh:
            fh.write("PREVIOUS REPORT\n")

        def enospc(_fd: int, _data: Any) -> int:
            raise OSError(errno.ENOSPC, "No space left on device")

        for label, patch in (("write", unittest.mock.patch.object(ss.os, "write", enospc)),
                             ("replace", unittest.mock.patch.object(ss.os, "replace", lambda *_a: enospc(0, b"")))):
            with self.subTest(failing=label):
                with patch:
                    rc, stdout, err = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, "--report-out", out])
                self.assertEqual(rc, 1)
                rep = json.loads(stdout)
                self.assertEqual(rep["verdict"], "FAIL", "verdict and exit status agree")
                self.assertTrue(any("cannot publish" in r for r in rep["reasons"]))
                self.assertEqual(read(out), "PREVIOUS REPORT\n", "destination untouched")
                self.assertEqual(sorted(os.listdir(outdir)), ["report.json"], "temp file removed")
        rc, stdout, _ = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, "--report-out", out])
        self.assertEqual((rc, read(out)), (0, stdout))


# ---------------------------------------------------------------------------
# Astra R5 P1 blockers (one class per blocker; each is also a mutant target)
# ---------------------------------------------------------------------------


def _show_exec(argv: list[str]) -> str:
    return (f"{{ path={argv[0]} ; argv[]={' '.join(argv)} ; ignore_errors=no ; start_time=[n/a] ; "
            "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }")


class R5RollbackLoadedUnitTests(RollbackHelpers):
    """R5 P1-1: the unit file is read through a pinned dir fd with O_NOFOLLOW
    and fstat-checked on THAT fd; systemd's loaded unit must have no drop-ins,
    no pending daemon-reload and EXACTLY the authenticated ExecStart."""

    def systemctl_calls(self) -> list[list[str]]:
        return [c for c in self.w.calls if c and c[0] == "systemctl"]

    def refused_before_stop(self, *extra: str) -> str:
        self.w.calls.clear()
        rc, out, err = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state,
                                      *extra])
        self.assertEqual(rc, 2, (extra, out, err))
        self.assertFalse([c for c in self.systemctl_calls() if "stop" in c or "disable" in c])
        self.assertEqual(self.w.unit["ActiveState"], "active")
        self.assertFalse(os.path.exists(os.path.join(self.state, "forensics")))
        return err

    def test_drop_ins_reload_and_execstart_mismatch_refused_before_stop(self) -> None:
        genuine = self.w.unit["ExecStart"]
        argv = ss.authenticate_shadow_unit(self.w.env(), "system", "rk-shadow-mirror.service").argv
        other_bin = [a if a != self.bin else "/opt/evil/rk-shadow-mirror" for a in argv]
        cases = {
            "drop-in": ("DropInPaths", "/etc/systemd/system/rk-shadow-mirror.service.d/override.conf", "DropInPaths"),
            "two-drop-ins": ("DropInPaths", "/run/a.conf /etc/b.conf", "DropInPaths"),
            "need-reload": ("NeedDaemonReload", "yes", "NeedDaemonReload"),
            "k3s-execstart": ("ExecStart", _show_exec(["/usr/local/bin/k3s", "server"]), "ExecStart"),
            "other-mirror-bin": ("ExecStart", _show_exec(other_bin), "ExecStart"),
            "two-execstarts": ("ExecStart", genuine + "\n" + genuine, "exactly one command"),
            "no-execstart": ("ExecStart", "", "exactly one command"),
        }
        for label, (field, value, needle) in cases.items():
            with self.subTest(case=label):
                good = self.w.unit[field]
                self.w.unit[field] = value
                try:
                    err = self.refused_before_stop()
                finally:
                    self.w.unit[field] = good
                self.assertIn(needle, err)
        rc, rep = self.rollback()  # control: the genuine loaded unit is stopped
        self.assertEqual(rc, 0, rep["steps"])

    def test_same_basename_symlink_refused(self) -> None:
        genuine = read(self.unit_file)
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.makedirs(elsewhere)
        real = os.path.join(elsewhere, "rk-shadow-mirror.service")
        with open(real, "w") as fh:
            fh.write(genuine)
        os.chmod(real, 0o644)
        os.unlink(self.unit_file)
        os.symlink(real, self.unit_file)
        self.w.unit["FragmentPath"] = real
        self.assertIn("symlink", self.refused_before_stop())
        self.assertEqual(self.systemctl_calls(), [], "refused before any systemctl call")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root owns everything")
    def test_group_writable_file_or_dir_refused(self) -> None:
        os.chmod(self.unit_file, 0o664)
        self.assertIn("group/world-writable", self.refused_before_stop())
        os.chmod(self.unit_file, 0o644)
        os.chmod(self.w.unit_dirs[0], 0o775)
        self.assertIn("unit directory", self.refused_before_stop())
        os.chmod(self.w.unit_dirs[0], 0o755)
        self.assertEqual(self.rollback()[0], 0)

    def test_content_is_read_from_the_checked_fd(self) -> None:
        """The bytes authenticated are the bytes of the fstat-checked inode:
        `_read_pinned_unit` reads from the descriptor it fstat'ed."""
        real_open = os.open
        flags_seen: list[int] = []

        def spy(path: Any, flags: int, *a: Any, **k: Any) -> int:
            if str(path).endswith(".service"):
                flags_seen.append(flags)
            return real_open(path, flags, *a, **k)

        with unittest.mock.patch.object(ss.os, "open", spy):
            auth = ss.authenticate_shadow_unit(self.w.env(), "system", "rk-shadow-mirror.service")
        self.assertEqual(auth.path, os.path.realpath(self.unit_file))
        self.assertTrue(flags_seen and all(f & os.O_NOFOLLOW for f in flags_seen), flags_seen)


class R5MirrorBinNameTests(RenderHelpers):
    """R5 P1-2: ONE executable-name rule for render-unit, start-verified,
    preflight and rollback - a renderable unit is always a rollback-able one."""

    def test_versioned_binary_name_refused_everywhere(self) -> None:
        bad = self._file("bin/rk-shadow-mirror-v1", "#!/bin/sh\nexit 0\n", 0o755)
        for path in (bad, "rk-shadow-mirror", "/opt/rk/rk-shadow-mirror.sh", "", None):
            with self.subTest(path=path):
                self.assertNotEqual(ss.validate_mirror_bin_name(path), "")
        self.assertEqual(ss.validate_mirror_bin_name(self.bin), "")
        args = ["--source-kubeconfig", self.src_kc, "--target-kubeconfig", self.tgt_kc, "--mirror-bin", bad,
                "--state-dir", self.state]
        rc, out, err = self.run_main(["render-unit", *args])
        self.assertEqual((rc, out), (2, ""), err)
        self.assertIn("named exactly", err)
        rc, out, err = self.run_main(["start-verified", *args])
        self.assertEqual(rc, 2, err)
        self.assertEqual(self.w.execs, [], "never execs a mis-named mirror")
        self.assertIn("named exactly", json.dumps(json.loads(out)["checks"]))
        rc, out, _ = self.run_main(["preflight", *args])
        self.assertNotEqual(rc, 0)
        self.assertIn("named exactly", out)
        # a hand-written unit naming it is never authenticated by rollback
        self.install_unit(read(self.unit_file).replace(self.bin, bad))
        self.w.calls.clear()
        rc, _, err = self.run_main(["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state])
        self.assertEqual(rc, 2, err)
        self.assertIn("named exactly", err)
        self.assertFalse([c for c in self.w.calls if c and c[0] == "systemctl"])


class R5RollbackStopUnconditionalTests(RollbackHelpers):
    """R5 P1-3: termination signals are deferred from BEFORE authentication
    through the stop; the stop never depends on the evidence directory."""

    def test_missing_state_dir_still_stops(self) -> None:
        shutil.rmtree(self.state)
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertTrue(steps["systemctl_stop"]["ok"])
        self.assertTrue(steps["unit_inactive"]["ok"])
        self.assertFalse(steps["evidence_storage"]["ok"])
        self.assertIn("mirror already stopped", steps["evidence_storage"]["detail"])
        self.assertIsNone(rep["forensics_dir"])
        self.assertEqual(self.w.unit["ActiveState"], "inactive")
        self.assertFalse(os.path.exists(self.state), "nothing re-created")

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask"), "needs pthread_sigmask")
    def test_signals_deferred_from_authentication_through_stop(self) -> None:
        real_auth = ss.authenticate_shadow_unit
        auth_blocked: list[bool] = []

        def spy(*a: Any, **k: Any) -> Any:
            auth_blocked.append(signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, []))
            return real_auth(*a, **k)

        with unittest.mock.patch.object(ss, "authenticate_shadow_unit", spy):
            rc, rep = self.rollback("--disable")
        self.assertEqual(rc, 0, rep["steps"])
        self.assertEqual(auth_blocked, [True], "authentication runs with SIGTERM deferred")
        self.assertEqual(self.w.sigterm_blocked[:3], [("show", True), ("stop", True), ("disable", True)])
        self.assertFalse(signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, []), "mask restored")


class R5CommitHistogramDeltaTests(HealthHelpers):
    """R5 P1-5: a window needs a coherent baseline; resets, impossible
    (non-cumulative) deltas and +Inf != _count are never a measurement."""

    @staticmethod
    def h(rows: list[tuple[str, int]], count: int) -> dict[str, Any]:
        return {"buckets": [[b, c] for b, c in rows], "count": count}

    def test_commit_window_is_strict(self) -> None:
        base = self.h([("0.1", 0), ("+Inf", 70)], 70)
        good = self.h([("0.1", 9), ("+Inf", 80)], 80)
        self.assertEqual(ss.commit_window(good, base)[0], 10)
        self.assertEqual(ss.commit_window(good, base)[2], "")
        cases = {
            "no-baseline": (good, None, "baseline"),
            "bad-baseline": (good, {"buckets": []}, "baseline"),
            "80-of-10": (self.h([("0.1", 80), ("+Inf", 80)], 80), base, "not cumulative"),
            "reset": (self.h([("0.1", 0), ("+Inf", 5)], 5), base, "reset"),
            "bucket-reset": (self.h([("0.1", 0), ("+Inf", 90)], 90), self.h([("0.1", 3), ("+Inf", 70)], 70), "reset"),
            "layout": (self.h([("0.25", 9), ("+Inf", 80)], 80), base, "layout"),
            # each snapshot must itself be coherent (+Inf == _count), so the
            # +Inf delta always equals the _count delta of a valid window
            "inf-ne-count": (self.h([("0.1", 9), ("+Inf", 80)], 81), base, "incoherent"),
            "non-cumulative-snapshot": (self.h([("0.1", 90), ("+Inf", 80)], 80), base, "cumulative"),
        }
        for label, (cur, prev, needle) in cases.items():
            with self.subTest(case=label):
                commits, p95, problem = ss.commit_window(cur, prev)
                self.assertIn(needle, problem)
                self.assertEqual((commits, p95), (0, None))

    def test_count_series_required(self) -> None:
        text = "".join(line + "\n" for line in self.tgt.commit_histogram_text().splitlines()
                       if "_count" not in line)
        hist, err = ss.commit_histogram(ss.parse_prometheus(text))
        self.assertIsNone(hist)
        self.assertIn("has no etcd_request_duration_seconds_count", err)

    def test_first_sample_and_target_reset_are_unhealthy(self) -> None:
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        self.tgt.commit_buckets, self.tgt.commits = {}, 0  # target restarted: cumulative counters reset
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 1)
        self.assertIn("commit_window_invalid", self.slos(rec))
        self.assertIsNone(rec["derived"]["commit_p95_secs"])


class R5ControlPlanePssHealthTests(HealthHelpers):
    """R5 P1-6: the gate is the COMBINED 3-node PSS <= 384 MiB (ADR-024; user
    decision 2026-12-08: 384 MiB combined; K3s uses about 2.2 GB; was 96 MiB),
    never per node; an override above 384 MiB is refused."""

    def serve(self, *kib: int) -> None:
        for url, k in zip(self.cp_urls.values(), kib):
            self.w.http[url] = (200, smaps_rollup(k))

    def test_combined_pss_gate(self) -> None:
        self.prime()
        rc, rec = self.sample(**self.progress(1))  # 3 x 28 MiB = 84 MiB
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual(rec["control_plane"]["pss_total_bytes"], 84 * ss.MIB)
        # exactly at the ceiling passes: 3 x 128 MiB == 384 MiB == 402_653_184 bytes
        self.serve(*(128 * 1024,) * 3)
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual(rec["control_plane"]["pss_total_bytes"], 402_653_184)
        # over the combined ceiling fails, including when EVERY node alone is far
        # below it (3 x 129 MiB = 387 MiB; the old 96 MiB gate's 3 x 64 MiB now passes)
        for i, kib in enumerate(((160 * 1024,) * 3, (915 * 1024, 28 * 1024, 28 * 1024), (129 * 1024,) * 3,
                                 (128 * 1024, 128 * 1024, 128 * 1024 + 1))):
            with self.subTest(kib=kib):
                self.serve(*kib)
                rc, rec = self.sample(**self.progress(3 + i))
                self.assertEqual(rc, 1)
                self.assertIn("control_plane_pss", self.slos(rec))
                self.assertEqual(rec["control_plane"]["pss_total_bytes"], sum(kib) * 1024)

    def test_ceiling_is_384_mib(self) -> None:
        self.assertEqual(ss.CONTROL_PLANE_PSS_CEILING_BYTES, 384 * ss.MIB)
        self.assertEqual(ss.CONTROL_PLANE_PSS_CEILING_BYTES, 402_653_184)
        self.assertEqual(ss.DEFAULT_SLO["max_control_plane_pss_bytes"], 402_653_184)
        self.assertEqual(ss.SLO_CEILINGS["max_control_plane_pss_bytes"], 402_653_184)
        tmpl = json.loads(read(os.path.join(HERE, "soak-config.template.json")))
        self.assertEqual(tmpl["slo"]["max_control_plane_pss_bytes"], 402_653_184)
        self.assertIn("may not exceed 402653184 (384 MiB", tmpl["_comment"])
        self.assertIn("user decision 2026-12-08: 384 MiB combined; K3s uses about 2.2 GB", tmpl["_comment"])

    def test_override_above_384_mib_refused(self) -> None:
        for raw in (f"{384 * ss.MIB + 1}", f"{385 * ss.MIB}", f"{915 * ss.MIB}", f"{2200 * 1000 * 1000}"):
            with self.subTest(raw=raw), self.assertRaises(ss.SoakError):
                ss.merge_slo(ss.DEFAULT_SLO, None, [f"max_control_plane_pss_bytes={raw}"])
        for ok in (384 * ss.MIB, 200 * ss.MIB, 96 * ss.MIB):  # tighter (or the old 96 MiB) stays allowed
            self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, None, [f"max_control_plane_pss_bytes={ok}"])
                             ["max_control_plane_pss_bytes"], ok)
        rc, _, err = self.run_main(["check-health", *self.health_common(), "--target-wal-dir", self.wal,
                                    "--slo", f"max_control_plane_pss_bytes={400 * ss.MIB}"])
        self.assertEqual(rc, 2, err)


class R5ControlPlanePssReportTests(ReportHelpers):
    """R5 P1-6 + P1-7 in soak-report: combined PSS re-checked and readings
    bound to 3 distinct canonical voter endpoints."""

    def report_with(self, mutate: Any) -> dict[str, Any]:
        recs = self.series(30.0)
        for r in recs:
            mutate(r["control_plane"])
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        return self.report()[1]

    def test_control_passes(self) -> None:
        rep = self.report_with(lambda cp: None)
        self.assertEqual(rep["verdict"], "PASS", rep["reasons"])
        self.assertEqual(rep["control_plane"]["max_combined_pss_bytes"], 87 * ss.MIB)
        self.assertEqual(rep["control_plane"]["combined_pss_limit_bytes"], 384 * ss.MIB)

    def test_combined_pss_at_384_mib_passes(self) -> None:
        rep = self.report_with(lambda cp: cp.update(pss_bytes={f"cp-{i}": 128 * ss.MIB for i in (1, 2, 3)}))
        self.assertEqual(rep["verdict"], "PASS", rep["reasons"])
        self.assertEqual(rep["control_plane"]["max_combined_pss_bytes"], 402_653_184)

    def test_combined_pss_over_384_mib_never_passes(self) -> None:
        for pss in ({"cp-1": 160 * ss.MIB, "cp-2": 160 * ss.MIB, "cp-3": 160 * ss.MIB},
                    {"cp-1": 129 * ss.MIB, "cp-2": 129 * ss.MIB, "cp-3": 129 * ss.MIB},
                    {"cp-1": 128 * ss.MIB, "cp-2": 128 * ss.MIB, "cp-3": 128 * ss.MIB + 1},
                    {"cp-1": 915 * ss.MIB, "cp-2": 28 * ss.MIB, "cp-3": 28 * ss.MIB}):
            with self.subTest(pss=pss):
                rep = self.report_with(lambda cp, pss=pss: cp.update(pss_bytes=dict(pss)))
                self.assertNotEqual(rep["verdict"], "PASS")
                self.assertIn("control_plane_pss_total", rep["evidence_rejections"])
        # a looser report SLO cannot raise the 384 MiB ceiling
        rc, _ = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, "--slo",
                               f"max_control_plane_pss_bytes={1024 * ss.MIB}"])[:2]
        self.assertEqual(rc, 2)

    def test_duplicate_or_missing_voter_endpoints_never_pass(self) -> None:
        dup = {f"cp-{i}": f"http://cp-1.cluster.invalid:9100/smaps_rollup#{i}" for i in (1, 2, 3)}
        loop = {"cp-1": "http://localhost:9100/x", "cp-2": "http://127.0.0.1:9100/x", "cp-3": "http://[::1]:9100/x"}
        for label, endpoints in (("fragments", dup), ("loopback", loop), ("missing", None),
                                 ("two", {"cp-1": "http://a:1/x", "cp-2": "http://b:1/x"})):
            with self.subTest(case=label):
                rep = self.report_with(lambda cp, e=endpoints: cp.update(pss_endpoints=e))
                self.assertNotEqual(rep["verdict"], "PASS")
                self.assertIn("control_plane_voters", rep["evidence_rejections"])


class R5CanonicalPssEndpointTests(HealthHelpers):
    """R5 P1-7: one endpoint spelled several ways is ONE voter."""

    def test_canonical_forms(self) -> None:
        c = ss.canonical_pss_url
        same = [
            ("http://cp-1.cluster.invalid:9100/smaps_rollup#a", "http://cp-1.cluster.invalid:9100/smaps_rollup#b"),
            ("http://localhost:9100/x", "http://127.0.0.1:9100/x"),
            ("http://127.0.0.1:9100/x", "http://[::1]:9100/x"),
            ("http://127.0.0.2:9100/x", "http://[::ffff:127.0.0.1]:9100/x"),
            ("http://cp-1.cluster.invalid/x", "http://cp-1.cluster.invalid:80/x"),
            ("https://cp-1.cluster.invalid/x", "https://cp-1.cluster.invalid:443/x"),
            ("HTTP://CP-1.Cluster.Invalid./a/./b/../x", "http://cp-1.cluster.invalid:80/a/x"),
            ("http://cp-1.cluster.invalid:9100/%73maps", "http://cp-1.cluster.invalid:9100/smaps"),
            ("http://cp-1.cluster.invalid:9100/x?b=2&a=1", "http://cp-1.cluster.invalid:9100/x?a=1&b=2"),
            ("http://[2001:DB8:0::1]:9100/x", "http://[2001:db8::1]:9100/x"),
        ]
        for a, b in same:
            with self.subTest(a=a, b=b):
                self.assertIsNotNone(c(a))
                self.assertEqual(c(a), c(b))
        for a, b in (("http://cp-1.cluster.invalid:9100/x", "http://cp-2.cluster.invalid:9100/x"),
                     ("http://cp-1.cluster.invalid:9100/x", "http://cp-1.cluster.invalid:9101/x"),
                     ("http://cp-1.cluster.invalid/x", "https://cp-1.cluster.invalid/x")):
            self.assertNotEqual(c(a), c(b))
        for bad in ("http://user:pw@cp-1.cluster.invalid/x", "ftp://cp-1/x", "http:///x", "http://cp-1:99999/x"):
            with self.subTest(bad=bad):
                self.assertIsNone(c(bad))

    def test_duplicate_effective_endpoints_refused(self) -> None:
        spellings = {
            "fragments": [f"cp-{i}=http://cp-1.cluster.invalid:9100/smaps_rollup#{i}" for i in (1, 2, 3)],
            "loopback": ["cp-1=http://localhost:9100/s", "cp-2=http://127.0.0.1:9100/s", "cp-3=http://[::1]:9100/s"],
            "default-port": ["cp-1=http://cp-1.cluster.invalid/s", "cp-2=http://cp-1.cluster.invalid:80/s",
                             "cp-3=http://cp-3.cluster.invalid/s"],
        }
        self.prime()
        for i, (label, specs) in enumerate(spellings.items()):
            with self.subTest(case=label):
                _, problems = ss.control_plane_sources(specs)
                self.assertTrue(any("distinct" in p for p in problems), problems)
                for spec in specs:  # every spelling is served: only the dedupe can refuse it
                    self.w.http[spec.split("=", 1)[1]] = (200, smaps_rollup(28 * 1024))
                args = [a for s in specs for a in ("--control-plane-pss", s)]
                self.w.now += 300
                self.w.http[self.metrics_url] = (200, metrics_text(**self.progress(1 + i)))
                rc, out, _ = self.run_main(["check-health", *self.common(), *args, "--mirror-unit",
                                            "rk-shadow-mirror.service", "--target-wal-dir", self.wal])
                rec = json.loads(out)
                self.assertEqual(rc, 1)
                self.assertIn("control_plane_pss_unmonitored", self.slos(rec))


class R5ReportRawEvidenceTests(ReportHelpers):
    """R5 P1-8: soak-report re-derives every window from RAW ledger
    measurements (mirror write counters, commit histogram, drift counters);
    stored `derived` values are never trusted; a latest sample without a
    valid identity is a FAIL."""

    def run_with(self, mutate: Any, last_only: bool = False) -> tuple[int, dict[str, Any]]:
        recs = self.series(30.0)
        for r in (recs[-1:] if last_only else recs):
            mutate(r)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        return self.report()

    def test_control_passes(self) -> None:
        rc, rep = self.run_with(lambda r: None)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["reasons"])

    def test_flat_raw_mirror_writes_never_pass(self) -> None:
        def flat(r: dict[str, Any]) -> None:
            r["mirror"]["metrics"]["rk_shadow_mirror_updates_total"] = 4000
        rc, rep = self.run_with(flat)
        self.assertNotEqual(rep["verdict"], "PASS")
        self.assertIn("mirror_writes_flat", rep["evidence_rejections"])

    def test_stripped_or_flat_commit_histogram_never_passes(self) -> None:
        flat = {"buckets": [["0.005", 0], ["0.025", 40], ["0.1", 40], ["0.25", 40], ["+Inf", 40]], "count": 40}

        def slow(r: dict[str, Any]) -> None:
            # every commit above the largest finite bound: an unbounded p95
            for row in r["target"]["commit_hist"]["buckets"][:-1]:
                row[1] = 0

        cases = {
            "stripped": (lambda r: r["target"].pop("commit_hist"), "commit_window_raw"),
            "flat": (lambda r: r["target"].update(commit_hist=json.loads(json.dumps(flat))), "target_commits_flat"),
            "slow": (slow, "commit_p95_raw"),
        }
        for label, (mutate, needle) in cases.items():
            with self.subTest(case=label):
                rc, rep = self.run_with(mutate)
                self.assertNotEqual(rep["verdict"], "PASS")
                self.assertIn(needle, rep["evidence_rejections"])

    def test_stripped_drift_counters_do_not_count(self) -> None:
        def strip(r: dict[str, Any]) -> None:
            if r["drift"] is not None:
                r["drift"] = {"checked": True, "checked_gvrs": 40, "persistent_objects": 0}
        rc, rep = self.run_with(strip)
        self.assertNotEqual(rep["verdict"], "PASS")
        self.assertFalse(rep["drift"]["cadence_ok"])

    def test_missing_or_corrupt_latest_identity_fails(self) -> None:
        for label, ident in (("missing", None), ("corrupt", {"source": "x"}), ("half", {"source": IDENT_A["source"]})):
            with self.subTest(case=label):
                rc, rep = self.run_with(lambda r, i=ident: r.update(identity=i), last_only=True)
                self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))


class R5DriftCadenceSuffixTests(ReportHelpers):
    """R5 P1-9: drift cadence is counted over the ledger SUFFIX of the current
    streak (by index), never by timestamp window."""

    def test_previous_identity_checks_never_certify_after_clock_regression(self) -> None:
        a = self.series(30.0)
        # B starts a day EARLIER (clock regression) and runs 31 days without ANY drift check:
        # A's checks are dated inside B's streak, but precede it in the ledger.
        b = [dict(r, identity=IDENT_B, drift=None) for r in self.series(31.0, start=self.T0 - 86400)]
        self.write(a + b)
        self.w.now = b[-1]["ts"]
        rc, rep = self.report()
        self.assertGreaterEqual(rep["current_healthy_streak_secs"], 30 * 86400)
        self.assertEqual(rep["current_identity"], IDENT_B)
        self.assertFalse(rep["drift"]["cadence_ok"])
        self.assertNotEqual(rep["verdict"], "PASS")
        # control: the same B ledger WITH its own checks passes cadence
        b2 = self.series(31.0, start=self.T0 - 86400)
        for r in b2:
            r["identity"] = IDENT_B
        self.write(a + b2)
        self.assertTrue(self.report()[1]["drift"]["cadence_ok"])


class R5WalDirTests(RollbackHelpers, HealthHelpers):
    """R5 P1-10: a configured --target-wal-dir must hold WAL bytes; the
    apiserver gauge never stands in for it; an empty WAL is never backed up."""

    def empty_wal(self) -> None:
        os.unlink(os.path.join(self.wal, "seg-0001.wal"))

    def test_empty_configured_dir_never_falls_back_to_gauge(self) -> None:
        self.prime()
        self.empty_wal()
        self._file("data/store/wal/seg-0002.wal", "")  # a 0-byte segment is not WAL bytes
        self.assertIn("apiserver_storage_db_total_size_in_bytes{cluster=\"a\"} 1048576", self.tgt.metrics)
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 1)
        self.assertIn("wal_dir_empty", self.slos(rec))
        self.assertEqual((rec["storage"]["wal_bytes"], rec["storage"]["wal_source"]), (None, None))
        self.assertFalse(ss.has_wal_bytes(self.wal))
        # a symlink has a non-zero link size but is not WAL content
        os.symlink(self.unit_file, os.path.join(self.wal, "seg-0003.wal"))
        self.assertGreater(ss.dir_size(self.wal)[0], 0)
        rc, rec = self.sample(**self.progress(2))
        self.assertIn("wal_dir_empty", self.slos(rec))
        self.assertIsNone(rec["storage"]["wal_bytes"])

    def test_rollback_refuses_empty_wal_backup(self) -> None:
        self.empty_wal()
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertTrue(steps["systemctl_stop"]["ok"])
        self.assertFalse(steps["wal_snapshot"]["ok"])
        self.assertIn("no WAL bytes", steps["wal_snapshot"]["detail"])
        self.assertFalse(os.path.exists(os.path.join(rep["forensics_dir"], "target-wal")))


class R6CanonicalWalSegmentTests(RollbackHelpers, HealthHelpers):
    """R6 P1-2: only a non-empty regular canonical rk-wal ring segment
    (``seg-NNNN.wal`` directly inside the dir) proves a populated WAL - in
    preflight, check-health and the rollback copy. Probe files and junk never do."""

    JUNK = {".rk-wal-probe-1234": 4096, "seg-000001": 4096, "seg-1.wal": 4096, "seg-0001.wal.tmp": 4096,
            "seg-00a1.wal": 4096, "seg-12345678901.wal": 4096, "seg-0001.WAL": 4096, "junk.wal": 4096,
            "seg-0002.wal": 0}

    def junk_only_wal(self) -> None:
        os.unlink(os.path.join(self.wal, "seg-0001.wal"))
        for name, size in self.JUNK.items():
            self._file(os.path.join("data", "store", "wal", name), "z" * size)
        nested = os.path.join(self.wal, "nested")
        os.makedirs(nested)
        self._file(os.path.join("data", "store", "wal", "nested", "seg-0005.wal"), "n" * 4096)
        os.symlink(os.path.join(nested, "seg-0005.wal"), os.path.join(self.wal, "seg-0003.wal"))
        self.assertGreater(ss.dir_size(self.wal)[0], 4096 * 8)

    def test_segment_name_mirrors_rk_wal_parse_segment_name(self) -> None:
        for name, slot in {"seg-0000.wal": 0, "seg-0001.wal": 1, "seg-9999.wal": 9999, "seg-10000.wal": 10000,
                           "seg-4294967295.wal": 2**32 - 1}.items():
            self.assertEqual(ss.wal_segment_slot(name), slot, name)
        for name in ("seg-000001", "seg-000001.wal", "seg-1.wal", "seg-001.wal", "seg-0001.wal.tmp",
                     "seg-00a1.wal", "seg-4294967296.wal", "seg-+001.wal", "seg- 001.wal", "seg-\u0661234.wal",
                     ".rk-wal-probe-1234", "xseg-0001.wal", "seg-0001.walx", "seg-.wal", "junk.wal"):
            self.assertIsNone(ss.wal_segment_slot(name), name)
        self.assertTrue(ss.has_wal_bytes(self.wal))

    def test_probe_and_junk_files_fail_preflight(self) -> None:
        self.junk_only_wal()
        self.assertFalse(ss.has_wal_bytes(self.wal))
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["target_wal_size"]["ok"])
        self.assertIn("canonical seg-NNNN.wal", checks["target_wal_size"]["detail"])
        # a real canonical segment beside the junk passes
        self._file("data/store/wal/seg-0007.wal", "w" * 4096)
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertTrue(checks["target_wal_size"]["ok"], checks["target_wal_size"])

    def test_probe_and_junk_files_fail_check_health(self) -> None:
        self.prime()
        self.junk_only_wal()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 1)
        self.assertIn("wal_dir_empty", self.slos(rec))
        self.assertEqual((rec["storage"]["wal_bytes"], rec["storage"]["wal_source"]), (None, None))
        self._file("data/store/wal/seg-0007.wal", "w" * 4096)
        rc, rec = self.sample(**self.progress(2))
        self.assertNotIn("wal_dir_empty", self.slos(rec))
        self.assertEqual(rec["storage"]["wal_source"], "target_wal_dir")

    def test_probe_and_junk_files_fail_rollback_snapshot(self) -> None:
        self.junk_only_wal()
        rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertTrue(steps["systemctl_stop"]["ok"])
        self.assertFalse(steps["wal_snapshot"]["ok"])
        self.assertIn("canonical seg-NNNN.wal", steps["wal_snapshot"]["detail"])
        self.assertFalse(os.path.exists(os.path.join(rep["forensics_dir"], "target-wal")))

    def test_rollback_copy_without_canonical_segment_fails(self) -> None:
        def junk_copy(src: str, dst: str, symlinks: bool = False, **_k: Any) -> str:
            os.makedirs(dst)
            with open(os.path.join(dst, ".rk-wal-probe-1"), "w") as fh:
                fh.write("p" * 8192)
            return dst

        with unittest.mock.patch.object(ss.shutil, "copytree", junk_copy):
            rc, rep = self.rollback()
        steps = {s["name"]: s for s in rep["steps"]}
        self.assertEqual(rc, 1)
        self.assertFalse(steps["wal_snapshot"]["ok"])
        self.assertIn("WAL copy holds no non-empty canonical", steps["wal_snapshot"]["detail"])


class _RedirectingStatusHandler(http.server.BaseHTTPRequestHandler):
    """Loopback test server: ``/smaps_rollup`` serves a real rollup,
    ``/direct/<v>/smaps_rollup`` serves one per voter, ``/<code>/<v>/...``
    answers ``<code>`` with ``Location: /smaps_rollup``."""

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        parts = self.path.strip("/").split("/")
        if parts == ["smaps_rollup"] or (len(parts) == 3 and parts[0] == "direct"):
            body = smaps_rollup(28 * 1024).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        code = int(parts[0]) if parts and parts[0].isdigit() else 404
        self.send_response(code)
        self.send_header("Location", "/smaps_rollup")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_a: Any) -> None:
        pass


class R6RedirectRefusalTests(HealthHelpers):
    """R6 P1-3: voter/metrics GETs never follow a redirect - 3 distinct PSS
    URLs 302-redirected to ONE /smaps_rollup are refused, never 3 voters."""

    def setUp(self) -> None:
        super().setUp()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectingStatusHandler)
        self.server.daemon_threads = True
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        fake = self.w.http_get

        def route(url: str, timeout: float, accept: str = "") -> tuple[Optional[int], str]:
            if url.startswith(self.base):
                return ss._default_http_get(url, timeout, accept)  # the REAL production GET
            return fake(url, timeout, accept)

        self.w.http_get = route  # type: ignore[method-assign]

    def use_cp(self, prefix: str) -> None:
        self.cp_urls = {f"cp-{i}": f"{self.base}/{prefix}/v{i}/smaps_rollup" for i in (1, 2, 3)}
        self.assertEqual(len({ss.canonical_pss_url(u) for u in self.cp_urls.values()}), 3)

    def test_real_302_from_three_urls_to_one_rollup_rejected(self) -> None:
        self.use_cp("direct")
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])  # the real non-redirecting GET reads 3 voters
        self.assertEqual(rec["control_plane"]["pss_total_bytes"], 84 * ss.MIB)
        self.use_cp("302")
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 1)
        self.assertFalse(rec["healthy"])
        self.assertIn("control_plane_pss_unmonitored", self.slos(rec))
        self.assertNotIn("pss_total_bytes", rec["control_plane"])
        self.assertEqual(rec["control_plane"]["pss_bytes"], {"cp-1": None, "cp-2": None, "cp-3": None})
        details = " ".join(v["detail"] for v in rec["violations"])
        self.assertIn("-> 302", details)

    def test_every_3xx_refused_by_default_get(self) -> None:
        st, body = ss._default_http_get(f"{self.base}/smaps_rollup", 5.0)
        self.assertEqual((st, ss.parse_smaps_pss(body)), (200, 28 * ss.MIB))
        for code in (300, 301, 302, 303, 304, 305, 307, 308):
            with self.subTest(code=code):
                st, body = ss._default_http_get(f"{self.base}/{code}/v1/smaps_rollup", 5.0)
                self.assertEqual(st, code)
                self.assertIsNone(ss.parse_smaps_pss(body))
                self.assertIn("refused", body)


class R6PublicationCommitPointTests(ReportHelpers):
    """R6 P1-4: os.replace -> directory fsync -> verdict emitted AND flushed
    is ONE signal-deferred commit point. A signal before the replace aborts
    (nothing published); one after it never yields a -15 exit with an empty
    stdout once PASS is on disk."""

    def setUp(self) -> None:
        super().setUp()
        recs = self.series(30.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        self.outdir = os.path.join(self.tmp, "published")
        os.makedirs(self.outdir)
        self.out = os.path.join(self.outdir, "report.json")

    def run_child(self, hook: str) -> subprocess.CompletedProcess[str]:
        """soak-report in a REAL child process (default SIGTERM disposition,
        piped block-buffered stdout); `hook` names the step that SIGTERMs it."""
        code = "\n".join([
            "import os, signal, sys",
            f"sys.path.insert(0, {HERE!r})",
            "import shadow_soak as ss",
            "real_fsync_dir, real_write_all = ss._fsync_dir, ss.write_all",
            "def term():",
            "    os.kill(os.getpid(), signal.SIGTERM)",
            "def fsync_dir(path):",
            "    term()  # arrives DURING the post-replace directory fsync",
            "    real_fsync_dir(path)",
            "def write_all(fd, data):",
            "    term()  # arrives BEFORE the replace",
            "    real_write_all(fd, data)",
            f"if {hook!r} == 'fsync':",
            "    ss._fsync_dir = fsync_dir",
            f"elif {hook!r} == 'write':",
            "    ss.write_all = write_all",
            f"env = ss.Env(now=lambda: {self.w.now!r})",
            f"sys.exit(ss.main(['soak-report', *{self.wd_args()!r}, '--state-dir', {self.state!r}, "
            f"'--report-out', {self.out!r}], env))",
        ])
        return subprocess.run([sys.executable, "-c", code], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=120, check=False)

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask") and hasattr(signal, "sigtimedwait"), "needs sigmask")
    def test_sigterm_during_post_replace_dir_fsync_keeps_verdict_and_exit_code(self) -> None:
        clean = self.run_child("none")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(json.loads(clean.stdout)["verdict"], "PASS")
        os.unlink(self.out)
        proc = self.run_child("fsync")
        self.assertEqual(proc.returncode, 0, f"a SIGTERM after the commit point never yields -15: {proc.stderr}")
        self.assertTrue(proc.stdout, "the committed verdict reached the piped stdout")
        self.assertEqual(json.loads(proc.stdout)["verdict"], "PASS")
        self.assertEqual(read(self.out), proc.stdout, "file on disk == emitted verdict")
        self.assertIn("arrived after", proc.stderr)
        self.assertEqual(sorted(os.listdir(self.outdir)), ["report.json"])

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask") and hasattr(signal, "sigpending"), "needs sigmask")
    def test_sigterm_before_replace_aborts_with_nothing_written(self) -> None:
        proc = self.run_child("write")
        self.assertEqual(proc.returncode, -signal.SIGTERM, proc.stderr)
        self.assertFalse(os.path.exists(self.out), "nothing published")
        self.assertEqual(os.listdir(self.outdir), [], "temp file removed")
        self.assertEqual(json.loads(proc.stdout)["verdict"], "FAIL", "the emitted verdict is the FAIL")

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask"), "needs sigmask")
    def test_verdict_flushed_with_signals_still_deferred(self) -> None:
        events: list[tuple[str, bool]] = []

        class Recorder(io.StringIO):
            def write(self, text: str) -> int:
                events.append(("write", signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, [])))
                return super().write(text)

            def flush(self) -> None:
                events.append(("flush", signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, [])))
                super().flush()

        rec = Recorder()
        env = self.w.env()
        env.stdout = rec
        rc = ss.main(["soak-report", *self.wd_args(), "--state-dir", self.state, "--report-out", self.out], env)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(rec.getvalue())["verdict"], "PASS")
        self.assertIn(("flush", True), events, "stdout flushed INSIDE the deferred commit point")
        self.assertLess(events.index(("write", True)), events.index(("flush", True)))
        self.assertFalse(signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, []), "mask restored")

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask") and hasattr(signal, "sigtimedwait"), "needs sigmask")
    def test_consume_only_takes_deferred_termination_signals(self) -> None:
        got: list[int] = []
        old = signal.signal(signal.SIGTERM, lambda s, _f: got.append(s))
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        with ss.signals_deferred():
            self.assertEqual(ss.consume_deferred_signals(), [])
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertEqual(ss.deferred_signals_pending(), [signal.SIGTERM])
            self.assertEqual(ss.consume_deferred_signals(), [signal.SIGTERM])
            self.assertEqual(ss.deferred_signals_pending(), [])
        self.assertEqual(got, [], "consumed, never delivered")


def split_hist(bounds: list[str], fast: int, slow: int, fast_s: float = 0.1, slow_s: float = 0.39) -> dict[str, Any]:
    """Cumulative commit histogram of `fast` commits at `fast_s` + `slow` at `slow_s`."""
    rows = [[b, (fast if fast_s <= float(b) else 0) + (slow if slow_s <= float(b) else 0)] for b in bounds]
    return {"buckets": [*rows, ["+Inf", fast + slow]], "count": fast + slow}


class R6ExactCommitSloTests(HealthHelpers):
    """R6 P1-1: the 250 ms commit SLO is signed off by an EXACT count in the
    exact ``le="0.25"`` bucket (>= 95 % of the window's commits), never by a
    p95 interpolated across a wider bucket."""

    RK_LADDER = ["0.005", "0.025", "0.05", "0.1", "0.2", "0.25", "0.4", "0.6", "0.8", "1"]
    OLD_LADDER = ["0.005", "0.025", "0.05", "0.1", "0.2", "0.4", "0.6", "0.8", "1"]

    @staticmethod
    def zero(h: dict[str, Any]) -> dict[str, Any]:
        return {"buckets": [[b, 0] for b, _ in h["buckets"]], "count": 0}

    def test_94_at_100ms_plus_6_at_390ms_fails(self) -> None:
        for ladder in (self.RK_LADDER, self.OLD_LADDER):
            with self.subTest(exact_bucket="0.25" in ladder):
                cur = split_hist(ladder, 94, 6)
                commits, p95, err = ss.commit_window(cur, self.zero(cur))
                self.assertEqual((commits, err), (100, ""))
                within, werr = ss.commit_slo_count(cur, self.zero(cur), 0.25)
                if "0.25" in ladder:
                    self.assertEqual((within, werr), (94, ""))
                    self.assertFalse(ss.p95_within_slo(commits, within), "6 % above 250 ms")
                else:
                    # interpolation inside 0.2..0.4 claims p95 ~= 0.233 s <= 0.25 s: never trusted
                    self.assertLessEqual(p95, 0.25)
                    self.assertIsNone(within)
                    self.assertIn("no exact le=0.25 bucket", werr)

    def test_exact_count_boundary(self) -> None:
        cur = split_hist(self.RK_LADDER, 95, 5)
        within, _ = ss.commit_slo_count(cur, self.zero(cur), 0.25)
        self.assertEqual(within, 95)
        self.assertTrue(ss.p95_within_slo(100, 95))
        self.assertFalse(ss.p95_within_slo(100, 94))
        self.assertTrue(ss.p95_within_slo(20, 19))
        self.assertFalse(ss.p95_within_slo(19, 18))
        for total, within in ((0, 0), (10, 11), (10, -1)):
            self.assertFalse(ss.p95_within_slo(total, within), (total, within))
        # a commit exactly AT 250 ms is within (le is inclusive)
        cur = split_hist(self.RK_LADDER, 0, 100, slow_s=0.25)
        self.assertEqual(ss.commit_slo_count(cur, self.zero(cur), 0.25)[0], 100)

    def test_check_health_94_6_split_violates(self) -> None:
        self.tgt.commit_bounds = list(self.RK_LADDER)
        self.tgt.commit_mix = [(100.0, 94), (390.0, 6)]
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 1)
        self.assertIn("commit_p95", self.slos(rec))
        self.assertEqual(rec["derived"]["commit_within_slo"], 94)
        self.tgt.commit_mix = [(100.0, 95), (390.0, 5)]
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 0, rec["violations"])

    def test_check_health_without_exact_bucket_violates(self) -> None:
        self.tgt.commit_bounds = list(self.OLD_LADDER)
        self.tgt.commit_mix = [(100.0, 94), (390.0, 6)]
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 1)
        self.assertIn("commit_slo_bucket_missing", self.slos(rec))
        self.assertLessEqual(rec["derived"]["commit_p95_secs"], 0.25, "interpolation alone would have passed")
        self.tgt.commit_mix = [(20.0, 40)]  # even an all-fast window cannot be counted exactly
        rc, rec = self.sample(**self.progress(2))
        self.assertIn("commit_slo_bucket_missing", self.slos(rec))


class R6ReportExactCommitSloTests(ReportHelpers):
    """R6 P1-1 in soak-report: the raw re-derivation uses the same exact count."""

    def run_with(self, hist: Any) -> tuple[int, dict[str, Any]]:
        recs = self.series(30.0)
        for r in recs:
            k = int(r["target"]["commit_hist"]["count"]) // 40
            r["target"]["commit_hist"] = hist(k)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        return self.report()

    def test_split_and_missing_bucket_rejected(self) -> None:
        ok_ladder = ["0.005", "0.025", "0.1", "0.25", "0.5"]
        rc, rep = self.run_with(lambda k: split_hist(ok_ladder, 95 * k, 5 * k))
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["reasons"])
        cases = {
            "94/6 split": lambda k: split_hist(ok_ladder, 94 * k, 6 * k),
            "no 0.25 bucket": lambda k: split_hist(["0.005", "0.025", "0.1", "0.2", "0.4"], 95 * k, 5 * k),
        }
        for label, hist in cases.items():
            with self.subTest(case=label):
                rc, rep = self.run_with(hist)
                self.assertNotEqual(rep["verdict"], "PASS")
                self.assertIn("commit_p95_raw", rep["evidence_rejections"])


class R6RollbackCommitPointTests(RollbackHelpers):
    """R6 P1-4 for the rollback report: a SIGTERM during the post-rename
    directory fsync is consumed after the commit point - the report stays
    published, stdout carries it, and the exit code is the report's."""

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask") and hasattr(signal, "sigtimedwait"), "needs sigmask")
    def test_sigterm_during_rollback_report_fsync_consumed(self) -> None:
        got: list[int] = []
        old = signal.signal(signal.SIGTERM, lambda s, _f: got.append(s))
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        real = ss._fsync_dir
        fired: list[str] = []

        def fsync_term(path: str) -> None:
            if not fired:
                fired.append(path)
                os.kill(os.getpid(), signal.SIGTERM)
            real(path)

        with unittest.mock.patch.object(ss, "_fsync_dir", fsync_term):
            rc, rep = self.rollback()
        self.assertEqual(rc, 0, json.dumps(rep["steps"], indent=1))
        self.assertTrue(fired)
        self.assertEqual(got, [], "consumed after the commit point, never delivered")
        published = os.path.join(rep["forensics_dir"], "rollback-report.json")
        self.assertEqual(json.loads(read(published))["ok"], True)


class WatchdogHelpers(Base):
    """A fake voter host for the K3s-health kill-switch watchdog: K3s unit
    state, load average and the user manager's rk-shadow-* units."""

    def setUp(self) -> None:
        super().setUp()
        self.whome = os.path.join(self.tmp, "whome")
        os.makedirs(self.whome)
        self.wdir = os.path.join(self.whome, "rk-shadow", "watchdog")
        self.nrestarts: Any = 2
        self.nrestarts_rc = 0
        self.k3s_active = "active"
        self.load: Any = (1.0, 1.0, 1.0)
        self.ncpu: Any = 4
        self.euid = 1000
        self.envvars: dict[str, str] = {}
        self.units = {"rk-shadow-node-1.service": "active", "rk-shadow-watchdog.timer": "active",
                      "rk-shadow-watchdog.service": "active", "rk-shadow-mirror.service": "active",
                      "rk-shadow-extra.service": "active"}
        self.wd_calls: list[list[str]] = []
        self.on_stop: Any = None
        self.stop_fail: set[str] = set()
        self.list_rc = 0
        self.absent_rc = 4
        self.manager_down = False
        #: K3s journal per `--since` window (secs) -> text; rc / stderr of journalctl
        self.journal: dict[int, str] = {}
        self.journal_rc = 0
        self.journal_err = ""
        self.w.env_extra = {"geteuid": lambda: self.euid, "getenv": self.envvars.get, "home": lambda: self.whome,
                            "loadavg": lambda: self.load, "cpu_count": lambda: self.ncpu}
        self._orig_run = self.w.run
        self.w.run = self.wd_run  # type: ignore[method-assign]

    def wd_run(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        if tuple(argv[:4]) == ss.K3S_JOURNAL_ARGV_PREFIX:
            self.wd_calls.append(list(argv))
            secs = int(argv[4][1:-1])
            self.assertEqual(argv, ss.k3s_journal_argv(secs))
            return self.journal_rc, self.journal.get(secs, "-- No entries --\n"), self.journal_err
        if argv[:1] != ["systemctl"]:
            return self._orig_run(argv, timeout)
        self.wd_calls.append(list(argv))
        if tuple(argv) == ss.K3S_NRESTARTS_ARGV:
            return self.nrestarts_rc, f"{self.nrestarts}\n", ("Failed to connect to bus" if self.nrestarts_rc else "")
        if tuple(argv) == ss.K3S_ACTIVE_ARGV:
            return (0 if self.k3s_active == "active" else 3), f"{self.k3s_active}\n", ""
        if argv[:3] == ["systemctl", "--user", "list-units"]:
            if self.list_rc:
                return self.list_rc, "", "Failed to list units: Connection timed out"
            return 0, "".join(f"{u} loaded {st} running x\n" for u, st in self.units.items()), ""
        if argv == ["systemctl", "--user", "show-environment"]:
            return (1, "", "Failed to connect to bus: No medium found") if self.manager_down else (0, "HOME=/x\n", "")
        if argv[:2] == ["systemctl", "--user"] and argv[3:4] == ["--"]:
            verb, unit = argv[2], argv[4]
            if verb == "stop":
                if self.on_stop:
                    self.on_stop(unit)
                if unit in self.stop_fail:
                    return 1, "", f"Failed to stop {unit}: Transport endpoint is not connected"
                if unit not in self.units:
                    return 5, "", f"Failed to stop {unit}: Unit {unit} not loaded."
                self.units[unit] = "inactive"
            if verb == "is-active":
                if unit not in self.units:  # systemd >= 262: a never-loaded unit exits 4
                    return self.absent_rc, "inactive\n", ""
                st = self.units[unit]
                return (0 if st == "active" else 3), st + "\n", ""
            return 0, "", ""
        return 1, "", f"unexpected {argv!r}"

    def wd(self, cmd: str, *extra: str) -> tuple[int, dict[str, Any], str]:
        rc, out, err = self.run_main([cmd, "--home", self.whome, *extra])
        return rc, (json.loads(out) if out.strip() else {}), err

    def arm(self) -> dict[str, Any]:
        rc, doc, err = self.wd("watchdog-arm")
        self.assertEqual(rc, 0, err + json.dumps(doc))
        return doc

    def tick(self) -> tuple[int, dict[str, Any]]:
        rc, doc, _ = self.wd("watchdog-tick", "--voter-unit", "rk-shadow-node-1.service")
        return rc, doc

    def stops(self) -> list[str]:
        return [c[4] for c in self.wd_calls if c[:3] == ["systemctl", "--user", "stop"]]

    def tripped(self) -> dict[str, Any]:
        return json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED)))


class WatchdogTickTests(WatchdogHelpers):
    """The 30 s K3s-health kill switch: 3 triggers, healthy no-op, durable
    reason, fail closed, user units only, never touching K3s itself."""

    def assert_k3s_read_only(self) -> None:
        for argv in self.wd_calls:
            if "k3s" in argv:
                self.assertIn(tuple(argv), (ss.K3S_NRESTARTS_ARGV, ss.K3S_ACTIVE_ARGV,
                                            tuple(ss.k3s_journal_argv(ss.K3S_JOURNAL_WINDOW_SECS)),
                                            tuple(ss.k3s_journal_argv(ss.K3S_JOURNAL_BASELINE_SECS))), argv)
            else:
                self.assertEqual(argv[:2], ["systemctl", "--user"], argv)
                if argv != ["systemctl", "--user", "show-environment"]:  # read-only manager probe
                    self.assertRegex(argv[-1], r"^rk-shadow-")

    def test_healthy_tick_is_a_noop_with_heartbeat(self) -> None:
        doc = self.arm()
        self.assertEqual((doc["baseline"]["k3s_nrestarts"], doc["kept"]), (2, False))
        self.load = (6.0, 1.0, 1.0)  # exactly 1.5 x 4 cores: not above the limit
        rc, doc = self.tick()
        self.assertEqual(rc, 0, doc)
        self.assertEqual(self.stops(), [])
        self.assertFalse(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED)))
        beat = json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_HEARTBEAT)))
        self.assertEqual((beat["ts"], beat["k3s_nrestarts"]), (self.w.now, 2))
        self.assertEqual(self.units["rk-shadow-node-1.service"], "active")
        self.assert_k3s_read_only()

    def check_trip(self, trigger: str) -> dict[str, Any]:
        rc, doc = self.tick()
        self.assertEqual(rc, 1, doc)
        rec = self.tripped()
        self.assertEqual(rec["trigger"], trigger, rec)
        self.assertEqual(oct(os.stat(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED)).st_mode & 0o777), "0o600")
        self.assertEqual(sorted(self.stops()), sorted(["rk-shadow-node-1.service", "rk-shadow-watchdog.timer",
                                                       "rk-shadow-mirror.service", "rk-shadow-extra.service",
                                                       *ss.HEALTH_UNITS]))
        self.assertNotIn("rk-shadow-watchdog.service", self.stops(), "never kills its own running tick")
        self.assertTrue(all(st == "inactive" for u, st in self.units.items() if u != "rk-shadow-watchdog.service"))
        self.assertTrue(doc["all_stopped"])
        result = json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_STOP_RESULT)))
        self.assertTrue(result["tripped"])
        self.assert_k3s_read_only()
        return rec

    def test_trigger_k3s_nrestarts_increased(self) -> None:
        self.arm()
        self.nrestarts = 3
        rec = self.check_trip("k3s_restarted")
        self.assertIn("2 at soak start -> 3", rec["triggers"][0]["detail"])

    def test_trigger_k3s_not_active(self) -> None:
        for state in ("activating", "failed", "inactive", "deactivating", ""):
            with self.subTest(state=state):
                self.tearDown_trip()
                self.arm()
                self.k3s_active = state
                self.check_trip("k3s_not_active")

    def tearDown_trip(self) -> None:
        for name in os.listdir(self.wdir) if os.path.isdir(self.wdir) else []:
            os.unlink(os.path.join(self.wdir, name))
        self.wd_calls.clear()
        self.k3s_active, self.nrestarts, self.load, self.ncpu = "active", 2, (1.0, 1.0, 1.0), 4
        for u in self.units:
            self.units[u] = "active"

    def test_trigger_host_load_above_one_and_a_half_times_nproc(self) -> None:
        self.arm()
        self.load = (6.01, 1.0, 1.0)
        rec = self.check_trip("host_overloaded")
        self.assertIn("1.5 x 4 cores", rec["triggers"][0]["detail"])

    def test_unreadable_state_fails_closed(self) -> None:
        cases = {"nrestarts unreadable": ("nrestarts_rc", 1, "k3s_nrestarts_unreadable"),
                 "nrestarts garbage": ("nrestarts", "n/a", "k3s_nrestarts_unreadable"),
                 "no loadavg": ("load", None, "host_load_unreadable"),
                 "no cpu count": ("ncpu", None, "host_load_unreadable")}
        for label, (attr, value, trigger) in cases.items():
            with self.subTest(label):
                self.tearDown_trip()
                self.nrestarts_rc = 0
                self.arm()
                setattr(self, attr, value)
                self.check_trip(trigger)
        self.tearDown_trip()
        self.check_trip("watchdog_baseline_missing")  # never armed: voters never run unguarded

    def test_first_reason_is_durable_and_kept(self) -> None:
        self.arm()
        self.nrestarts = 3
        self.check_trip("k3s_restarted")
        first = read(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED))
        for u in self.units:
            self.units[u] = "active"  # something restarted the units
        self.wd_calls.clear()
        self.nrestarts, self.load = 2, (99.0, 1.0, 1.0)
        rc, _ = self.tick()
        self.assertEqual(rc, 1)
        self.assertEqual(read(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED)), first, "first reason never overwritten")
        self.assertIn("rk-shadow-node-1.service", self.stops(), "a tripped switch keeps stopping the units")
        self.assertFalse([c for c in self.wd_calls if "k3s" in c], "no K3s probing once tripped")
        rc, doc, _ = self.wd("watchdog-arm")
        self.assertEqual(rc, 1, "a tripped switch is never silently re-armed")
        self.assertIn("already tripped", doc["reason"])

    def test_arm_refuses_unhealthy_k3s_and_keeps_soak_start_baseline(self) -> None:
        self.k3s_active = "activating"
        rc, doc, _ = self.wd("watchdog-arm")
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_BASELINE)))
        self.k3s_active = "active"
        self.arm()
        self.assertTrue(self.arm()["kept"], "re-deploy keeps the soak-start baseline")
        self.nrestarts = 5
        rc, doc, _ = self.wd("watchdog-arm")
        self.assertEqual(rc, 1, "K3s restarted since soak start: never re-baselined")

    def test_refuses_root_or_sudo(self) -> None:
        for euid, env in ((0, {}), (1000, {"SUDO_USER": "op"})):
            with self.subTest(euid=euid, env=env):
                self.euid = euid
                self.envvars.clear()
                self.envvars.update(env)
                for cmd in ("watchdog-arm", "watchdog-tick"):
                    rc, _, err = self.wd(cmd)
                    self.assertEqual(rc, 2, err)
        self.assertEqual(self.wd_calls, [])

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask") and hasattr(signal, "sigtimedwait"), "needs sigmask")
    def test_sigterm_during_trip_never_interrupts_record_or_teardown(self) -> None:
        got: list[int] = []
        old = signal.signal(signal.SIGTERM, lambda s, _f: got.append(s))
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        self.arm()
        self.nrestarts = 4
        real = ss.write_all
        sent: list[bool] = []

        def term_then_write(fd: int, data: bytes) -> None:
            if not sent:
                sent.append(True)
                os.kill(os.getpid(), signal.SIGTERM)  # arrives while the reason is being recorded
            real(fd, data)

        seen_during_stop: list[list[int]] = []
        self.on_stop = lambda unit: seen_during_stop.append(list(got))
        with unittest.mock.patch.object(ss, "write_all", term_then_write):
            self.check_trip("k3s_restarted")
        self.assertTrue(sent)
        self.assertTrue(seen_during_stop and all(s == [] for s in seen_during_stop), "teardown ran to completion")
        self.assertEqual(got, [], "consumed after the record + teardown, never mid-way")
        self.assertFalse(signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, []), "mask restored")

    def test_kill_switch_shell_and_python_stop_the_watchdog(self) -> None:
        node = ss.VoterNode("node-1", (), self.whome, os.path.join(self.whome, "rk-shadow", "node-1"), {})
        self.assertEqual(ss.kill_switch_units(node, "rk-shadow-mirror.service")[-2:],
                         ["rk-shadow-watchdog.timer", "rk-shadow-watchdog.service"])
        self.assertIn("watchdog", ss.VOTER_RESERVED_NODE_PREFIXES)


class WatchdogHealthTests(HealthHelpers):
    """check-health: a tripped, unarmed or silent watchdog is never healthy."""

    def test_tripped_unarmed_or_stale_watchdog_is_unhealthy(self) -> None:
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual((rec["watchdog"]["armed"], rec["watchdog"]["fresh"], rec["watchdog"]["tripped"]),
                         (3, 3, []))
        with open(os.path.join(self.wd_dirs[1], ss.WATCHDOG_TRIPPED), "w") as fh:
            json.dump({"trigger": "k3s_restarted", "triggers": [{"trigger": "k3s_restarted"}]}, fh)
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 1)
        self.assertIn("k3s_watchdog_tripped", self.slos(rec))
        self.assertIn("k3s_restarted", " ".join(v["detail"] for v in rec["violations"]))
        os.unlink(os.path.join(self.wd_dirs[1], ss.WATCHDOG_TRIPPED))
        os.unlink(os.path.join(self.wd_dirs[2], ss.WATCHDOG_BASELINE))
        rc, rec = self.sample(**self.progress(3))
        self.assertIn("k3s_watchdog_unmonitored", self.slos(rec))
        with open(os.path.join(self.wd_dirs[2], ss.WATCHDOG_BASELINE), "w") as fh:
            json.dump({"k3s_nrestarts": 0}, fh)
        self.auto_beat = False
        self.beat(self.w.now - 3600)
        rc, rec = self.sample(**self.progress(4))
        self.assertIn("k3s_watchdog_unmonitored", self.slos(rec))
        self.assertIn("heartbeat", " ".join(v["detail"] for v in rec["violations"]))
        rc, out, _ = self.run_main(["check-health", *self.common(), *self.cp_args(), "--target-wal-dir", self.wal])
        self.assertIn("k3s_watchdog_unmonitored", self.slos(json.loads(out)), "no watchdog source at all")

    def test_unreadable_trip_record_counts_as_tripped(self) -> None:
        self._file(os.path.relpath(os.path.join(self.wd_dirs[0], ss.WATCHDOG_TRIPPED), self.tmp), "{torn")
        rc, rec = self.sample(**self.progress(1))
        self.assertIn("k3s_watchdog_tripped", self.slos(rec))


class WatchdogReportTests(ReportHelpers):
    """soak-report: a trip in the ledger OR on any host now is a FAIL."""

    def setUp(self) -> None:
        super().setUp()
        self.recs = self.series(30.0)
        self.w.now = self.recs[-1]["ts"] + 60

    def test_trip_on_any_host_or_in_ledger_fails_sign_off(self) -> None:
        self.write(self.recs)
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["reasons"])
        with open(os.path.join(self.wd_dirs[2], ss.WATCHDOG_TRIPPED), "w") as fh:
            json.dump({"trigger": "host_overloaded"}, fh)
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("TRIPPED", " ".join(rep["reasons"]))
        os.unlink(os.path.join(self.wd_dirs[2], ss.WATCHDOG_TRIPPED))
        recs = json.loads(json.dumps(self.recs))
        recs[len(recs) // 2]["watchdog"]["tripped"] = ["node-2"]
        self.write(recs)
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "FAIL", "a trip earlier in the soak is never forgiven")
        self.assertIn("TRIPPED K3s-health kill switch", " ".join(rep["reasons"]))

    def test_unverifiable_watchdogs_fail_sign_off(self) -> None:
        self.write(self.recs)
        rc, out, _ = self.run_main(["soak-report", "--state-dir", self.state])
        rep = json.loads(out)
        self.assertEqual(rep["verdict"], "FAIL", "no watchdog source: unverifiable")
        os.unlink(os.path.join(self.wd_dirs[0], ss.WATCHDOG_BASELINE))
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("2/3 K3s watchdogs armed", " ".join(rep["reasons"]))
        with open(os.path.join(self.wd_dirs[0], ss.WATCHDOG_BASELINE), "w") as fh:
            json.dump({"k3s_nrestarts": 2}, fh)
        self.assertEqual(self.report()[1]["verdict"], "PASS")
        recs = json.loads(json.dumps(self.recs))
        for r in recs:
            r.pop("watchdog")  # samples taken without watchdog evidence never count
        self.write(recs)
        rc, rep = self.report()
        self.assertNotEqual(rep["verdict"], "PASS")
        self.assertIn("k3s_watchdog", rep["evidence_rejections"])


class R5AtomicPublisherTests(ReportHelpers):
    """R5 P1-11: one signal-deferred atomic publisher for the soak AND the
    rollback report; a pending signal aborts before replace; temp files are
    always removed; a post-rename failure retracts; stdout follows commit."""

    def setUp(self) -> None:
        super().setUp()
        recs = self.series(30.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        self.outdir = os.path.join(self.tmp, "published")
        os.makedirs(self.outdir)
        self.out = os.path.join(self.outdir, "report.json")
        with open(self.out, "w") as fh:
            fh.write("PREVIOUS REPORT\n")

    def publish(self) -> tuple[int, dict[str, Any]]:
        rc, stdout, _ = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, "--report-out", self.out])
        return rc, json.loads(stdout)

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask") and hasattr(signal, "sigpending"), "needs sigmask")
    def test_sigterm_mid_write_aborts_before_replace(self) -> None:
        got: list[int] = []
        old = signal.signal(signal.SIGTERM, lambda s, _f: got.append(s))
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        real = ss.write_all

        def term_then_write(fd: int, data: bytes) -> None:
            os.kill(os.getpid(), signal.SIGTERM)  # arrives mid-publication: stays pending
            self.assertEqual(got, [], "deferred while publishing")
            real(fd, data)

        with unittest.mock.patch.object(ss, "write_all", term_then_write):
            rc, rep = self.publish()
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertIn("pending", rep["report_out_error"])
        self.assertEqual(read(self.out), "PREVIOUS REPORT\n", "destination untouched")
        self.assertEqual(os.listdir(self.outdir), ["report.json"], "temp file removed")
        self.assertEqual(got, [signal.SIGTERM], "delivered once the publication is abandoned")

    @unittest.skipUnless(hasattr(signal, "pthread_sigmask") and hasattr(signal, "sigpending"), "needs sigmask")
    def test_publisher_itself_defers_and_aborts(self) -> None:
        """`publish_atomic` defers signals on its own (rollback and pin
        writers rely on it), whatever the caller does."""
        got: list[int] = []
        old = signal.signal(signal.SIGTERM, lambda s, _f: got.append(s))
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        real = ss.write_all

        def term_then_write(fd: int, data: bytes) -> None:
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertEqual(got, [], "deferred while publishing")
            real(fd, data)

        with unittest.mock.patch.object(ss, "write_all", term_then_write), \
                self.assertRaises(ss.PublishInterrupted):
            ss.publish_atomic(self.out, "NEW\n")
        self.assertEqual(got, [signal.SIGTERM])
        self.assertEqual(read(self.out), "PREVIOUS REPORT\n")
        self.assertEqual(os.listdir(self.outdir), ["report.json"])
        ss.publish_atomic(self.out, "NEW\n")
        self.assertEqual(read(self.out), "NEW\n")
        with self.assertRaises(FileExistsError):
            ss.publish_atomic(self.out, "CLOBBER\n", exclusive=True)
        self.assertEqual(read(self.out), "NEW\n")
        self.assertEqual(os.listdir(self.outdir), ["report.json"])

    def test_dir_fsync_failure_retracts(self) -> None:
        def eio(_p: str) -> None:
            raise OSError(errno.EIO, "Input/output error")

        with unittest.mock.patch.object(ss, "_fsync_dir", eio):
            rc, rep = self.publish()
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertEqual(os.listdir(self.outdir), [], "the unsynced verdict is retracted, no temp left")

    def test_stdout_only_after_durable_commit(self) -> None:
        real = ss.publish_atomic
        seen: list[str] = []

        def spy(path: str, content: str, **kw: Any) -> None:
            seen.append(self.w.out.getvalue())
            real(path, content, **kw)
            seen.append(self.w.out.getvalue())

        with unittest.mock.patch.object(ss, "publish_atomic", spy):
            rc, rep = self.publish()
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"))
        self.assertEqual(seen, ["", ""], "nothing printed until the publication returned")
        self.assertEqual(json.loads(read(self.out)), rep)


class R5RollbackReportPublishTests(RollbackHelpers):
    """R5 P1-11 for the rollback report: the same publisher, no-clobber."""

    def test_rollback_report_uses_the_atomic_publisher(self) -> None:
        real = ss.publish_atomic
        calls: list[tuple[str, dict[str, Any], str]] = []

        def spy(path: str, content: str, **kw: Any) -> None:
            calls.append((path, kw, self.w.out.getvalue()))
            real(path, content, **kw)

        with unittest.mock.patch.object(ss, "publish_atomic", spy):
            rc, rep = self.rollback()
        self.assertEqual(rc, 0, rep["steps"])
        self.assertEqual([(os.path.basename(p), kw, out) for p, kw, out in calls],
                         [("rollback-report.json", {"exclusive": True, "mode": 0o600}, "")])
        self.assertEqual(json.loads(read(os.path.join(rep["forensics_dir"], "rollback-report.json"))), rep)

    def test_report_write_failure_leaves_no_partial_file(self) -> None:
        def enospc(*_a: Any, **_k: Any) -> None:
            raise OSError(errno.ENOSPC, "No space left on device")

        with unittest.mock.patch.object(ss.os, "link", enospc):
            rc, rep = self.rollback()
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        self.assertIn("No space left", rep["report_write_error"])
        names = os.listdir(rep["forensics_dir"])
        self.assertNotIn("rollback-report.json", names)
        self.assertFalse([n for n in names if ".tmp." in n], names)


# ---------------------------------------------------------------------------
# 2026-12-06 decision: live shadow soak with 3 unprivileged user-mode
# voters co-resident with K3s (Guardrails 1-4). Hosts are RFC 2606 names.
# ---------------------------------------------------------------------------

K3S_PORTS = (6443, 2379, 2380, 10250, 10259, 10257, 8472, 51820, 51821)
REMOTE = {n: ["ssh", "-o", "BatchMode=yes", f"node-{n}.example.invalid"] for n in (2, 3)}
SERVER_BIN = "/opt/rk/bin/rustkube-server-single"
#: `rustkube-server-single --help` of the shipped `rustkube-server-ha` build:
#: copied verbatim from its `crates/rustkube-server-single/src/cli.rs` USAGE
#: (re-checked against that source whenever it carries the HA CLI).
SERVER_HELP = read(os.path.join(FIXTURES, "rustkube-server-ha-usage.txt"))
#: The pre-HA single-node binary's help: no --ha-cluster / --node-id /
#: --initial-cluster / --pki-dir / --raft-bind-addr.
LEGACY_SERVER_HELP = "".join(
    ln + "\n" for ln in SERVER_HELP.splitlines()
    if not re.match(r"^\s{2}--(?:ha-cluster|node-id|initial-cluster|pki-dir|raft-bind-addr)\b", ln))
SS_HEADER = "Netid State  Recv-Q Send-Q      Local Address:Port    Peer Address:Port Process\n"
#: K3s owns its own ports on the shared host: those never conflict with ours.
SS_CLEAN = SS_HEADER + (
    "udp   UNCONN 0      0           127.0.0.54:53           0.0.0.0:*\n"
    "udp   UNCONN 0      0              0.0.0.0:8472         0.0.0.0:*\n"
    "tcp   LISTEN 0      4096           0.0.0.0:6443         0.0.0.0:*\n"
    "tcp   LISTEN 0      4096         127.0.0.1:2379         0.0.0.0:*\n"
    "tcp   LISTEN 0      4096                 *:10250              *:*\n"
    "tcp   LISTEN 0      4096              [::]:22              [::]:*\n"
    "tcp   LISTEN 0      4096           0.0.0.0:16443        0.0.0.0:*\n"
    "tcp   LISTEN 0      4096           0.0.0.0:17001        0.0.0.0:*\n"
)


def iso_utc(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def snapshot_item(node: str, ts: float, name: Optional[str] = None, size: Any = "8388608", ready: Any = True,
                  created: Any = None) -> dict[str, Any]:
    return {"apiVersion": "k3s.cattle.io/v1", "kind": "ETCDSnapshotFile",
            "metadata": {"name": f"local-etcd-snapshot-{node}-{int(ts)}"},
            "spec": {"snapshotName": name or f"etcd-snapshot-{node}-{int(ts)}", "nodeName": node,
                     "location": f"file:///var/lib/rancher/k3s/server/db/snapshots/etcd-snapshot-{node}"},
            "status": {"creationTime": created if created is not None else iso_utc(ts), "readyToUse": ready,
                       "size": size}}


class _ClockSleeps(list):
    """``Env.sleep`` that also advances the fake clock (the staggered
    voter-deploy waits on ``Env.now``)."""

    def __init__(self, world: Any) -> None:
        super().__init__()
        self.world = world

    def append(self, secs: float) -> None:  # type: ignore[override]
        super().append(secs)
        self.world.now += secs


class VoterHelpers(Base):
    """A fake 3-host co-resident deployment: node-1 local, node-2/3 over ssh."""

    def setUp(self) -> None:
        super().setUp()
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        self.euid = 1000
        self.envvars: dict[str, str] = {}
        self.bindable: dict[int, tuple[bool, str]] = {}
        self.load: Optional[tuple[float, float, float]] = (0.2, 0.2, 0.2)
        self.w.env_extra = {"geteuid": lambda: self.euid, "getenv": self.envvars.get, "home": lambda: self.home,
                            "port_bindable": lambda p: self.bindable.get(p, (True, "bindable")),
                            "loadavg": lambda: self.load, "cpu_count": lambda: 4}
        self.hosts: dict[tuple[str, ...], dict[str, Any]] = {}
        #: each remote host's "/home/op" is its own real directory here
        self.rhomes = {n: os.path.join(self.tmp, f"rhome-{n}") for n in (2, 3)}
        for d in self.rhomes.values():
            os.makedirs(d)
        for prefix, home in (((), self.home), (tuple(REMOTE[2]), "/home/op"), (tuple(REMOTE[3]), "/home/op")):
            self.hosts[prefix] = {"uid": "1000", "home": home, "ss": SS_CLEAN, "ss_rc": 0, "help": SERVER_HELP,
                                  "units": {}, "listen": {}, "listen_addr": {}, "pids": {}, "stay_active": set(),
                                  "machine_id": f"machine-id:{len(self.hosts)}",
                                  "path_map": {} if not prefix else {"/home/op": self.rhomes[int(prefix[-1][5])]}}
        self.voter_calls: list[tuple[tuple[str, ...], list[str]]] = []
        self.snap_ages = {1: 3600.0, 2: 7200.0, 3: 0.0}
        self.snap_override: dict[int, Any] = {}
        self.probe_out: tuple[int, str, str] = (0, "[]", "")
        self._orig_run = self.w.run
        self.w.run = self.voter_run  # type: ignore[method-assign]
        self.w.slept = _ClockSleeps(self.w)
        self.launch_times: list[tuple[str, float]] = []
        #: per-host K3s journal: text, or a callable (window secs, fake now) -> text
        for host in self.hosts.values():
            host["k3s_journal"] = "-- No entries --\n"

    # -- fake hosts
    VOTER_PROGS = ("id", "printenv", "ss", "systemd-run", "mkdir", "rm")

    def run_helper(self, host: dict[str, Any], inner: list[str]) -> tuple[int, str, str]:
        """`<python> -I -c HOST_HELPERS_PY <op> ...` REALLY executed, as that
        host would: its $HOME, its paths (`path_map`: what this host's path
        is on the shared test filesystem), its machine identity."""
        def remap(path: str, table: dict[str, str]) -> str:
            for src, dst in table.items():
                if path == src or path.startswith(src + "/"):
                    return dst + path[len(src):]
            return path

        pmap = host["path_map"]
        op, args = inner[4], [remap(a, pmap) for a in inner[5:]]
        proc = subprocess.run([sys.executable, "-I", "-c", inner[3], op, *args], capture_output=True, text=True,
                              env={"HOME": remap(host["home"], pmap), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                              timeout=60)
        out = proc.stdout
        if op == "canon" and proc.returncode == 0:
            doc = json.loads(out)
            doc["host"] = host["machine_id"]
            doc["realpath"] = remap(doc["realpath"], {os.path.realpath(v): k for k, v in pmap.items()})
            out = json.dumps(doc)
        return proc.returncode, out, proc.stderr

    def voter_run(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        if argv[0] == "ssh":
            prefix, inner = tuple(argv[:-1]), shlex.split(argv[-1])
        elif argv[0] in self.VOTER_PROGS or argv[0] in (SERVER_BIN, ss.WATCHDOG_DEFAULT_PYTHON) or \
                (argv[:2] == ["systemctl", "--user"] and ("--" in argv or argv[2:] == ["show-environment"])) or \
                (os.path.basename(argv[0]) == "kubectl" and "etcdsnapshotfiles" in argv) or \
                tuple(argv[:4]) == ss.K3S_JOURNAL_ARGV_PREFIX:
            prefix, inner = (), list(argv)
        else:
            return self._orig_run(argv, timeout)
        self.voter_calls.append((prefix, inner))
        host = self.hosts.get(prefix)
        if host is None:
            return 255, "", "ssh: Could not resolve hostname"
        if os.path.basename(inner[0]) == "kubectl":
            return self.probe_out
        if tuple(inner[:4]) == ss.K3S_JOURNAL_ARGV_PREFIX:
            journal = host["k3s_journal"]
            secs = int(inner[4].lstrip("-").rstrip("s"))
            return 0, journal(secs, self.w.now) if callable(journal) else journal, ""
        if inner[:2] == ["cat", "--"] and len(inner) == 3:
            path = inner[2]
            for src, dst in host["path_map"].items():
                if path == src or path.startswith(src + "/"):
                    path = dst + path[len(src):]
                    break
            try:
                return 0, read(path), ""
            except FileNotFoundError:
                return 1, "", f"cat: {inner[2]}: No such file or directory"
            except OSError as exc:
                return 1, "", f"cat: {inner[2]}: {exc.strerror}"
        if inner[:3] == [ss.WATCHDOG_DEFAULT_PYTHON, "-I", "-c"]:
            return self.run_helper(host, inner)
        if inner == ["id", "-u"]:
            return 0, host["uid"] + "\n", ""
        if inner == ["printenv", "HOME"]:
            return 0, host["home"] + "\n", ""
        if inner == ["ss", "-ltnu"]:
            # `quorum_gate` (R9): like the shipped HA server, a voter binds its
            # HTTPS listener only once that many voters run (quorum-backed
            # encryption-marker check before the bind)
            quorate = len(self.running_voters()) >= getattr(self, "quorum_gate", 0)
            listen = "".join(f"tcp   LISTEN 0      4096           0.0.0.0:{port}        0.0.0.0:*\n"
                             for u, port in host["listen"].items() if host["units"].get(u) == "active" and quorate)
            return host["ss_rc"], host["ss"] + listen, ("ss: cannot open netlink" if host["ss_rc"] else "")
        if inner == ["ss", "-ltnup"]:
            # R10: the readiness probe sees the EXACT bind address and the
            # owning pid (`listen_as`: unit -> (addr, pid) overrides model a
            # wrong address / a foreign owner; `extra_listen`: extra rows)
            quorate = len(self.running_voters()) >= getattr(self, "quorum_gate", 0)
            rows = []
            for u, port in host["listen"].items():
                if host["units"].get(u) == "active" and quorate:
                    addr, pid = host.get("listen_as", {}).get(u, (host["listen_addr"][u], host["pids"][u]))
                    rows.append(f"tcp   LISTEN 0      4096   {addr}:{port}   0.0.0.0:*    "
                                f'users:(("rustkube-server",pid={pid},fd=9))\n')
            return (host["ss_rc"], host["ss"] + "".join(rows) + host.get("extra_listen", ""),
                    ("ss: cannot open netlink" if host["ss_rc"] else ""))
        if inner[:1] == [ss.WATCHDOG_DEFAULT_PYTHON] and inner[3:4] == ["watchdog-arm"]:
            rc = host.get("arm_rc", 0)
            return rc, json.dumps({"ok": rc == 0}), ("refusing to arm: K3s is not healthy" if rc else "")
        if inner[:1] == [SERVER_BIN] and inner[-1] == "--help":
            return host.get("help_rc", 0), host["help"], ""
        if inner[:2] == ["systemctl", "--user"]:
            verb, unit = inner[2], inner[-1]
            if host.get("manager_down"):
                return 1, "", "Failed to connect to bus: No medium found"
            if verb == "show-environment":
                return (1, "", "Failed to connect to bus") if host.get("showenv_fail") else (0, "HOME=/x\n", "")
            if verb == "list-units":
                if host.get("list_rc"):
                    return host["list_rc"], "", "Failed to list units: Connection timed out"
                return 0, "".join(f"{u} loaded {st} running x\n" for u, st in host["units"].items()), ""
            if verb == "is-active":
                if unit not in host["units"]:  # systemd >= 262: a never-loaded unit exits 4
                    return host.get("absent_rc", 4), "inactive\n", ""
                state = host["units"][unit]
                if unit in host.get("dies_after_poll", {}):
                    host["dies_after_poll"][unit] -= 1
                    if host["dies_after_poll"][unit] < 0:
                        host["units"][unit] = state = "failed"
                return (0 if state == "active" else 3), state + "\n", ""
            if verb == "stop":
                if unit in host.get("stop_fail", ()):
                    return 1, "", f"Failed to stop {unit}: Access denied"
                if unit not in host["units"]:
                    return 5, "", f"Failed to stop {unit}: Unit {unit} not loaded."
                if unit not in host["stay_active"]:
                    host["units"][unit] = "inactive"
                return 0, "", ""
            if verb == "reset-failed":
                return 0, "", ""
            if verb == "show" and inner[3:5] == ["--property=MainPID", "--"]:
                if host.get("show_rc"):
                    return host["show_rc"], "", "Failed to get properties: Connection timed out"
                live = host["units"].get(unit) == "active"
                return 0, f"MainPID={host['pids'].get(unit, 0) if live else 0}\n", ""
            return 1, "", "unsupported"
        if inner[0] == "systemd-run":
            unit = next(a.split("=", 1)[1] for a in inner if a.startswith("--unit="))
            kind = ".timer" if any(a.startswith("--on-active=") for a in inner) else ".service"
            if host.get(f"fail{kind}"):
                return 1, "", f"Failed to start transient {kind[1:]} unit: Unit {unit}{kind} already exists."
            if not host.get(f"dead{kind}"):
                host["units"][unit + kind] = "active"
            elif kind == ".service":  # accepted by systemd, then exits during initialization
                host["units"][unit + kind] = "failed"
            bind = next((inner[i + 1] for i, a in enumerate(inner[:-1]) if a == ss.VOTER_API_BIND_FLAG), None)
            if kind == ".service":
                self.launch_times.append((unit, self.w.now))
            host["pids"][unit + kind] = 4000 + 10 * len(self.voter_calls)
            if bind and not host.get("no_listen"):
                host["listen"][unit + kind] = int(bind.rpartition(":")[2])
                host["listen_addr"][unit + kind] = bind.rpartition(":")[0]
            return 0, f"Running {'timer as unit' if kind == '.timer' else 'as unit'}: {unit}{kind}\n", ""
        if inner[0] in ("mkdir", "rm"):
            return 0, "", ""
        return 127, "", f"unexpected voter command {inner!r}"

    # -- config
    def snap_file(self, n: int) -> str:
        path = os.path.join(self.tmp, f"snapshots-{n}.json")
        doc = self.snap_override.get(n)
        if doc is None:
            doc = {"kind": "ETCDSnapshotFileList", "items": [
                snapshot_item(f"k3s-{n}", self.w.now - self.snap_ages[n] - 21600),
                snapshot_item(f"k3s-{n}", self.w.now - self.snap_ages[n])]}
        with open(path, "w") as fh:
            fh.write(doc if isinstance(doc, str) else json.dumps(doc))
        return path

    def node_cfg(self, n: int) -> dict[str, Any]:
        return {"name": f"node-{n}", "exec_prefix": [] if n == 1 else list(REMOTE[n]),
                "peer_host": f"node-{n}.example.invalid",
                "home": self.home if n == 1 else "/home/op",
                "k3s_snapshot": {"kind": "json", "path": self.snap_file(n), "node_name": f"k3s-{n}"}}

    def voters(self, **over: Any) -> dict[str, Any]:
        cfg: dict[str, Any] = {"server_bin": SERVER_BIN, "server_subcommand": ["server"],
                               "nodes": [self.node_cfg(n) for n in (1, 2, 3)]}
        cfg.update(over)
        return cfg

    def plan(self, **over: Any) -> ss.VoterPlan:
        return ss.parse_voter_plan(self.voters(**over), ss.DEFAULT_STATUS_ADDR)

    def config(self, voters: Optional[dict[str, Any]] = None, **top: Any) -> str:
        doc = {"voters": voters if voters is not None else self.voters(), **top}
        return self._file(f"cfg-{len(os.listdir(self.tmp))}.json", json.dumps(doc))

    def voter_cmd(self, cmd: str, *extra: str, voters: Optional[dict[str, Any]] = None,
                  **top: Any) -> tuple[int, dict[str, Any], str]:
        rc, out, err = self.run_main([cmd, "--config", self.config(voters, **top), *extra])
        return rc, (json.loads(out) if out.strip() else {}), err

    def vchecks(self, doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {c["name"]: c for c in doc.get("checks", [])}

    def failed(self, doc: dict[str, Any]) -> set[str]:
        return {c["name"] for c in doc.get("checks", []) if not c["ok"]}

    def launches(self) -> list[tuple[tuple[str, ...], list[str]]]:
        """Voter launches (the watchdog timers: :meth:`wd_launches`)."""
        return [(p, a) for p, a in self.voter_calls if a[:1] == ["systemd-run"]
                and f"--unit={ss.WATCHDOG_UNIT}" not in a]

    def wd_launches(self) -> list[tuple[tuple[str, ...], list[str]]]:
        return [(p, a) for p, a in self.voter_calls if a[:1] == ["systemd-run"] and f"--unit={ss.WATCHDOG_UNIT}" in a]

    def running_voters(self) -> list[str]:
        return [u for h in self.hosts.values() for u, st in h["units"].items()
                if st == "active" and u.endswith(".service") and not u.startswith(ss.WATCHDOG_UNIT)]

    def all_argvs(self) -> list[list[str]]:
        return [list(c) for c in self.w.calls] + [list(p) + a for p, a in self.voter_calls]


class VoterPortGuardrailTests(VoterHelpers):
    """Guardrail 2: K3s port blocklist, defaults, live `ss -ltnu` + bind probe."""

    def test_blocklist_is_exactly_the_k3s_ports(self) -> None:
        self.assertEqual(ss.K3S_FORBIDDEN_PORTS, frozenset(K3S_PORTS))

    def test_every_k3s_port_rejected_for_api_raft_and_status(self) -> None:
        for port in K3S_PORTS:
            with self.subTest(port=port):
                self.assertIn("K3s", ss.port_problem("p", port))
                for key in ("api_port", "raft_port"):
                    with self.assertRaises(ss.SoakError):
                        ss.parse_voter_plan(self.voters(**{key: port}), ss.DEFAULT_STATUS_ADDR)
                with self.assertRaises(ss.SoakError):
                    ss.parse_voter_plan(self.voters(), f"127.0.0.1:{port}")
                rc, _, err = self.voter_cmd("voter-preflight", "--status-addr", f"127.0.0.1:{port}")
                self.assertEqual(rc, 2, err)
                rc, _, err = self.run_main(["render-unit", *self.common(), "--status-addr", f"127.0.0.1:{port}"])
                self.assertEqual(rc, 2, err)
        self.assertEqual(self.launches(), [])

    def test_mirror_gate_refuses_k3s_status_port(self) -> None:
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal,
                                    "--status-addr", "127.0.0.1:10250"])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["status_port_not_k3s"]["ok"])
        self.assertTrue(checks["status_port_not_k3s"]["fatal"])
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal])
        self.assertTrue({c["name"]: c for c in json.loads(out)["checks"]}["status_port_not_k3s"]["ok"])

    def test_config_time_launch_validation(self) -> None:
        """The composed launch argv is validated when the config is parsed,
        not only at deploy time (a K3s port or privileged word hidden in
        extra_args never yields a plan)."""
        for extra in (["--join=peer.example.invalid:6443"], ["--peer-url", "http://peer.example.invalid:2379"],
                      ["--x=[::]:10250"], ["sudo"], ["--note=k3s"]):
            with self.subTest(extra=extra), self.assertRaises(ss.SoakError):
                ss.parse_voter_plan(self.voters(extra_args=extra), ss.DEFAULT_STATUS_ADDR)
        self.assertEqual(ss.parse_voter_plan(self.voters(extra_args=["--log-level=info"]),
                                             ss.DEFAULT_STATUS_ADDR).extra_args, ("--log-level=info",))

    def test_default_ports_accepted_and_non_colliding(self) -> None:
        plan = self.plan()
        self.assertEqual(plan.ports, {"api": 26543, "raft": 27101, "mirror_status": 27443})
        self.assertEqual(ss.DEFAULT_STATUS_ADDR, "127.0.0.1:27443")
        self.assertEqual(ss.parse_args(["check-health"]).status_addr, "127.0.0.1:27443")
        self.assertEqual(ss.parse_args(["rollback"]).status_addr, "127.0.0.1:27443")
        for port in (26543, 27101, 27443):
            self.assertEqual(ss.port_problem("p", port), "")
        tmpl = json.loads(read(os.path.join(HERE, "soak-config.template.json")))
        self.assertEqual((tmpl["voters"]["api_port"], tmpl["voters"]["raft_port"], tmpl["status_addr"]),
                         (26543, 27101, "127.0.0.1:27443"))

    def test_template_voters_section(self) -> None:
        text = read(os.path.join(HERE, "soak-config.template.json"))
        tmpl = json.loads(text)
        self.assertEqual((tmpl["systemd_scope"], tmpl["slo"]["soak_target_days"]), ("user", 1))
        with self.assertRaises(ss.SoakError):
            ss.parse_voter_plan(tmpl["voters"], tmpl["status_addr"])
        filled = json.loads(text.replace("REPLACE_ME", "op"))
        plan = ss.parse_voter_plan(filled["voters"], filled["status_addr"])
        self.assertEqual(plan.ports, {"api": 26543, "raft": 27101, "mirror_status": 27443})
        self.assertEqual([n.unit for n in plan.nodes], ["rk-shadow-node-1", "rk-shadow-node-2", "rk-shadow-node-3"])
        self.assertEqual(plan.snapshot_max_age_secs, 21600)
        self.assertEqual([n.cpu_quota for n in plan.nodes], ["200%"] * 3)
        self.assertEqual(plan.fdatasync_flags, DEFAULT_FDATASYNC_FLAGS, "the template spells out the default rule")
        # no real host, domain or address in the committed template
        for word in re.findall(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text):
            self.assertTrue(word.endswith((".invalid", ".io", ".json", ".kubeconfig", ".service", ".sh", ".py",
                                           ".cattle.io")) or "REPLACE_ME" in word, word)
        self.assertFalse(re.search(r"\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)\d{1,3}(\.\d{1,3}){3}\b", text))

    def test_ports_distinct_integer_unprivileged(self) -> None:
        for over in ({"api_port": 27101}, {"raft_port": 27443}, {"api_port": 80}, {"raft_port": 70000},
                     {"api_port": True}, {"api_port": "26543"}, {"raft_port": 0}):
            with self.subTest(over=over), self.assertRaises(ss.SoakError):
                ss.parse_voter_plan(self.voters(**over), ss.DEFAULT_STATUS_ADDR)

    def test_parse_ss_listeners_any_address_family(self) -> None:
        got, err = ss.parse_ss_listeners(SS_HEADER + (
            "tcp LISTEN 0 4096 0.0.0.0:26543 0.0.0.0:*\n"
            "tcp LISTEN 0 4096 [::]:27101 [::]:*\n"
            "tcp LISTEN 0 4096 *:27443 *:*\n"
            "udp UNCONN 0 0 [fe80::1%eth0]:546 [::]:*\n"
            "udp UNCONN 0 0 127.0.0.1%lo:323 0.0.0.0:*\n"
            "tcp LISTEN 0 128 [::ffff:192.0.2.7]:9000 *:*\n"))
        self.assertEqual(err, "")
        self.assertEqual(sorted(got), [323, 546, 9000, 26543, 27101, 27443])
        self.assertEqual(ss.parse_ss_listeners(SS_HEADER), ({}, ""))
        for bad in ("", "tcp LISTEN 0 1 0.0.0.0:1 0.0.0.0:*\n", SS_HEADER + "tcp LISTEN 0 1 0.0.0.0:x 0.0.0.0:*\n",
                    SS_HEADER + "garbage\n", SS_HEADER + "raw UNCONN 0 0 0.0.0.0:1 0.0.0.0:*\n"):
            self.assertIsNone(ss.parse_ss_listeners(bad)[0], bad)

    def test_clean_hosts_pass_every_voter_check(self) -> None:
        rc, doc, err = self.voter_cmd("voter-preflight")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        self.assertEqual(self.failed(doc), set())
        names = set(self.vchecks(doc))
        for n in (1, 2, 3):
            for c in ("launch_argv", "non_root", "home", "ports_free_ss", "unit_not_running", "server_flags",
                      "k3s_snapshot_fresh"):
                self.assertIn(f"node-{n}:{c}", names)
        self.assertIn("node-1:ports_bindable", names)
        self.assertNotIn("node-2:ports_bindable", names, "bind probe only on this host")
        ss_hosts = [p for p, a in self.voter_calls if a == ["ss", "-ltnu"]]
        self.assertEqual(sorted(ss_hosts), sorted(self.hosts), "`ss -ltnu` on EVERY host")
        self.assertEqual(self.launches(), [], "voter-preflight never starts anything")

    def test_ss_conflict_v4_v6_wildcard_udp_scoped_fails_closed(self) -> None:
        rows = ("tcp LISTEN 0 4096 0.0.0.0:26543 0.0.0.0:*", "tcp LISTEN 0 4096 [::]:27101 [::]:*",
                "tcp LISTEN 0 4096 *:27443 *:*", "udp UNCONN 0 0 127.0.0.1:26543 0.0.0.0:*",
                "tcp LISTEN 0 128 [fe80::1%eth0]:27101 [::]:*", "tcp LISTEN 0 4096 192.0.2.7:27443 0.0.0.0:*",
                "udp UNCONN 0 0 [::]:27101 [::]:*")
        for host_n, prefix in ((1, ()), (3, tuple(REMOTE[3]))):
            for row in rows:
                with self.subTest(host=host_n, row=row):
                    self.voter_calls.clear()
                    self.hosts[prefix]["ss"] = SS_CLEAN + row + "\n"
                    rc, doc, _ = self.voter_cmd("voter-deploy")
                    self.assertEqual(rc, 1)
                    self.assertEqual(self.failed(doc), {f"node-{host_n}:ports_free_ss"})
                    self.assertIn("refusing", self.vchecks(doc)[f"node-{host_n}:ports_free_ss"]["detail"])
                    self.assertEqual(self.launches(), [], "nothing starts on an occupied port")
                    # the owner of the port is never touched
                    self.assertFalse([a for _, a in self.voter_calls if a[0] in ("kill", "fuser", "rm", "mkdir")
                                      or a[2:3] == ["stop"]])
            self.hosts[prefix]["ss"] = SS_CLEAN

    def test_ss_failure_or_unreadable_output_fails_closed(self) -> None:
        for case in ("rc", "rc-clean-output", "no-header", "garbage", "empty"):
            with self.subTest(case=case):
                host = self.hosts[tuple(REMOTE[2])]
                # a failed `ss` is never trusted, even when its stdout looks clean
                host["ss_rc"], host["ss"] = {"rc": (1, ""), "rc-clean-output": (1, SS_CLEAN), "no-header": (0, "tcp LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\n"),
                                             "garbage": (0, SS_HEADER + "%%% ??\n"), "empty": (0, "")}[case]
                rc, doc, _ = self.voter_cmd("voter-preflight")
                self.assertEqual(rc, 1)
                self.assertIn("node-2:ports_free_ss", self.failed(doc))
        self.hosts[tuple(REMOTE[2])]["ss_rc"] = 0
        del self.hosts[tuple(REMOTE[3])]  # unreachable host: ssh fails -> refused
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(rc, 1)
        self.assertIn("node-3:ports_free_ss", self.failed(doc))

    def test_live_bind_probe_on_local_host(self) -> None:
        self.bindable[27101] = (False, "bind tcp [0.0.0.0]:27101: [Errno 98] Address already in use")
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(self.failed(doc), {"node-1:ports_bindable"})
        self.assertEqual(self.launches(), [])

    def test_default_port_bindable_detects_a_real_listener(self) -> None:
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]
            ok, detail = ss._default_port_bindable(port)
            self.assertFalse(ok, detail)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0", 0))
            ok, detail = ss._default_port_bindable(sock.getsockname()[1])
            self.assertFalse(ok, detail)

    def test_coresident_preflight_probes_mirror_status_port(self) -> None:
        self.hosts[()]["ss"] = SS_CLEAN + "tcp LISTEN 0 4096 127.0.0.1:27443 0.0.0.0:*\n"
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal,
                                    "--config", self.config(systemd_scope="user")])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 1)
        self.assertFalse(checks["local:ports_free_ss"]["ok"])
        self.hosts[()]["ss"] = SS_CLEAN
        self.bindable[27443] = (False, "in use")
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal,
                                    "--config", self.config(systemd_scope="user")])
        self.assertEqual(rc, 1)
        self.assertFalse({c["name"]: c for c in json.loads(out)["checks"]}["local:ports_bindable"]["ok"])


class VoterLaunchGuardrailTests(VoterHelpers):
    """Guardrails 1+2: the exact capped user-unit launch, --disable-agent,
    non-root, never sudo / K3s / system scope."""

    INITIAL_CLUSTER = ("1=node-1.example.invalid:27101,2=node-2.example.invalid:27101,"
                       "3=node-3.example.invalid:27101")

    def expected_launch(self, n: int, home: str, quota: str = "200%") -> list[str]:
        """The shipped rustkube-server-ha HA voter CLI, flag for flag."""
        return ["systemd-run", "--user", f"--unit=rk-shadow-node-{n}", "-p", f"CPUQuota={quota}", "-p", "MemoryMax=2G",
                "--", "nice", "-n", "10", "ionice", "-c2", "-n7", SERVER_BIN, "server", "--ha-cluster",
                "--disable-agent", "--node-id", str(n), "--initial-cluster", self.INITIAL_CLUSTER,
                "--pki-dir", f"{home}/rk-shadow/pki", "--data-dir", f"{home}/rk-shadow/node-{n}",
                "--bind-addr", "0.0.0.0:26543", "--raft-bind-addr", "0.0.0.0:27101", "--no-metrics"]

    def expected_probed_launch(self, n: int, host: dict[str, Any], quota: str = "200%") -> list[str]:
        argv = self.expected_launch(n, host["home"], quota)
        if "  --device-plugin-dir " in host["help"]:
            argv.extend(["--device-plugin-dir", ""])
        return argv

    def test_launch_argv_is_exact(self) -> None:
        plan = self.plan()
        for node, n in zip(plan.nodes, (1, 2, 3)):
            argv = ss.voter_launch_argv(plan, node)
            self.assertEqual(argv, self.expected_launch(n, node.home))
            self.assertEqual(ss.voter_argv_problems(argv), [])
            self.assertTrue(ss.VOTER_UNIT_NAME.match(node.unit))

    def test_refused_watchdog_arm_starts_nothing_on_that_host(self) -> None:
        self.hosts[tuple(REMOTE[2])]["arm_rc"] = 1  # e.g. K3s not active there
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(doc["started"], ["node-1:rk-shadow-watchdog", "rk-shadow-node-1"])
        self.assertEqual([p for p, _ in self.launches()], [()], "no voter on the host whose watchdog refused")
        self.assertFalse(self.hosts[tuple(REMOTE[2])]["units"])
        # the sub-quorum voter already started is stopped (and proven inactive)
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1"])
        self.assertEqual(self.running_voters(), [])

    def test_watchdog_paths_validated(self) -> None:
        for key, bad in (("harness_path", "relative/shadow_soak.py"), ("harness_path", "/opt/x/other.py"),
                         ("harness_path", "/opt/a b/shadow_soak.py"), ("harness_path", "/opt/x/../shadow_soak.py"),
                         ("python", "python3"), ("python", "/usr/bin/sudo"), ("python", 3)):
            with self.subTest(key=key, bad=bad), self.assertRaises(ss.SoakError):
                ss.parse_voter_plan(self.voters(**{key: bad}), ss.DEFAULT_STATUS_ADDR)
        cfg = self.voters()
        cfg["nodes"][2]["harness_path"] = "/srv/rk/tools/shadow-soak/shadow_soak.py"
        plan = ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        self.assertEqual(ss.watchdog_arm_argv(plan, plan.nodes[2])[2], "/srv/rk/tools/shadow-soak/shadow_soak.py")
        cfg["nodes"][2]["harness_path"] = "/srv/rk/k3s"
        with self.assertRaises(ss.SoakError):
            ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        with self.assertRaises(ss.SoakError):
            ss.parse_voter_plan(self.voters(nodes=[dict(self.node_cfg(1), name="watchdog-1"), self.node_cfg(2),
                                                   self.node_cfg(3)]), ss.DEFAULT_STATUS_ADDR)

    def test_watchdog_fdatasync_rule_wired_to_arm_and_timer(self) -> None:
        plan = self.plan()
        for node in plan.nodes:
            self.assertEqual(ss.watchdog_arm_argv(plan, node)[-6:], DEFAULT_FDATASYNC_FLAGS)
            self.assertEqual(ss.watchdog_timer_argv(plan, node)[-6:], DEFAULT_FDATASYNC_FLAGS)
        plan = self.plan(watchdog_fdatasync_max_secs=5, watchdog_fdatasync_burst_count=2,
                         watchdog_fdatasync_burst_secs=2)
        want = ["--fdatasync-max-secs", "5.0", "--fdatasync-burst-count", "2", "--fdatasync-burst-secs", "2.0"]
        for node in plan.nodes:
            arm, timer = ss.watchdog_arm_argv(plan, node), ss.watchdog_timer_argv(plan, node)
            self.assertEqual((arm[-6:], timer[-6:]), (want, want))
            # ... and they parse back into exactly that rule on the host
            for argv in (arm, timer):
                ns = ss.parse_args(argv[argv.index(node.harness_path) + 1:])
                self.assertEqual(ss.resolve_fdatasync_rule(ns, None),
                                 {"max_secs": 5.0, "burst_count": 2, "burst_secs": 2.0})
        ns = ss.parse_args(["watchdog-tick"])
        self.assertEqual(ss.resolve_fdatasync_rule(ns, None), {"max_secs": 3.0, "burst_count": 3, "burst_secs": 1.0})
        self.assertEqual(self.plan(watchdog_fdatasync_burst_secs=0.25).fdatasync_flags[-1], "0.25")
        for key, bad in (("watchdog_fdatasync_max_secs", 0), ("watchdog_fdatasync_max_secs", "3"),
                         ("watchdog_fdatasync_max_secs", 0.5), ("watchdog_fdatasync_burst_count", 0),
                         ("watchdog_fdatasync_burst_count", 2.0), ("watchdog_fdatasync_burst_count", True),
                         ("watchdog_fdatasync_burst_secs", -1), ("watchdog_fdatasync_burst_secs", 4.0),
                         ("watchdog_fdatasync_bursts", 3)):
            with self.subTest(key=key, bad=bad), self.assertRaises(ss.SoakError):
                self.plan(**{key: bad})

    def test_per_voter_cpu_quota_override(self) -> None:
        """A 4-core host may tighten its voter to 150 %; 8+-core hosts keep
        the 200 % cap; a section-level default applies to unset nodes."""
        cfg = self.voters()
        cfg["nodes"][1]["cpu_quota"] = "150%"
        rc, doc, err = self.voter_cmd("voter-deploy", voters=cfg)
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        launches = self.launches()
        for (prefix, argv), n, quota in zip(launches, (1, 2, 3), ("200%", "150%", "200%")):
            self.assertEqual(argv, self.expected_probed_launch(n, self.hosts[prefix], quota))
            self.assertEqual(ss.voter_argv_problems(argv), [])
        cfg = self.voters(cpu_quota="150%")
        cfg["nodes"][2]["cpu_quota"] = "200%"
        plan = ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        self.assertEqual([n.cpu_quota for n in plan.nodes], ["150%", "150%", "200%"])
        self.assertEqual(ss.voter_launch_argv(plan, plan.nodes[0])[3:5], ["-p", "CPUQuota=150%"])
        self.assertEqual(ss.parse_voter_plan(self.voters(cpu_quota="100%"), ss.DEFAULT_STATUS_ADDR)
                         .nodes[0].cpu_quota, "100%")
        for bad in ("201%", "400%", "99%", "50%", "0%", "150", "1.5", "150 %", "15O%", 150, None, True, "%"):
            with self.subTest(bad=bad):
                with self.assertRaises(ss.SoakError):
                    ss.parse_voter_plan(self.voters(cpu_quota=bad), ss.DEFAULT_STATUS_ADDR)
                cfg = self.voters()
                cfg["nodes"][0]["cpu_quota"] = bad
                with self.assertRaises(ss.SoakError):
                    ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)

    def test_deploy_starts_exactly_the_capped_user_units(self) -> None:
        rc, doc, err = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        self.assertEqual(doc["started"], [u for n in (1, 2, 3) for u in (f"node-{n}:rk-shadow-watchdog",
                                                                          f"rk-shadow-node-{n}")])
        launches = self.launches()
        self.assertEqual([p for p, _ in launches], [(), tuple(REMOTE[2]), tuple(REMOTE[3])])
        for (prefix, argv), n in zip(launches, (1, 2, 3)):
            self.assertEqual(argv, self.expected_probed_launch(n, self.hosts[prefix]))
        mkdirs = [(p, a) for p, a in self.voter_calls if a[0] == "mkdir"]
        self.assertEqual(mkdirs[1], (tuple(REMOTE[2]), ["mkdir", "-p", "-m", "0700", "--", "/home/op/rk-shadow/node-2"]))
        order = [a[3] if a[0] == ss.WATCHDOG_DEFAULT_PYTHON else a[2] if a[0] == "systemd-run" else a[0]
                 for p, a in self.voter_calls if p == tuple(REMOTE[2])
                 and a[0] in ("mkdir", "systemd-run", ss.WATCHDOG_DEFAULT_PYTHON)]
        # data dir, THEN the K3s baseline, THEN its 10 s K3s-health watchdog timer, THEN the voter
        self.assertEqual(order, ["mkdir", "watchdog-arm", "--unit=rk-shadow-watchdog", "--unit=rk-shadow-node-2"])
        # ... and the timer is PROVEN active before the voter starts
        calls = [a for p, a in self.voter_calls if p == tuple(REMOTE[2])]
        i_timer = next(i for i, a in enumerate(calls) if a[:1] == ["systemd-run"] and "--unit=rk-shadow-watchdog" in a)
        i_voter = next(i for i, a in enumerate(calls) if a[:1] == ["systemd-run"] and "--unit=rk-shadow-node-2" in a)
        self.assertIn(["systemctl", "--user", "is-active", "--", "rk-shadow-watchdog.timer"], calls[i_timer:i_voter])
        harness = os.path.abspath(ss.__file__)
        for (prefix, argv), n in zip(self.wd_launches(), (1, 2, 3)):
            home = self.hosts[prefix]["home"]
            self.assertEqual(argv, ["systemd-run", "--user", "--unit=rk-shadow-watchdog", "--on-active=10s",
                                    "--on-unit-active=10s", "--timer-property=AccuracySec=1s", "--",
                                    ss.WATCHDOG_DEFAULT_PYTHON, "-I", harness, "watchdog-tick", "--home", home,
                                    "--voter-unit", f"rk-shadow-node-{n}.service", *DEFAULT_FDATASYNC_FLAGS])
        arms = [a for p, a in self.voter_calls if a[:1] == [ss.WATCHDOG_DEFAULT_PYTHON] and a[3:4] == ["watchdog-arm"]]
        self.assertEqual(len(arms), 3)
        for argv in arms:  # the arm refuses under exactly the rule its timer ticks with
            self.assertEqual(argv[-6:], DEFAULT_FDATASYNC_FLAGS)
        self.assertEqual(ss.node_argv(self.plan().nodes[1], ["printenv", "HOME"]),
                         [*REMOTE[2], "printenv HOME"])
        self.assertEqual(ss.node_argv(self.plan().nodes[1], ["rm", "-rf", "--", "/home/op/a b"]),
                         [*REMOTE[2], "rm -rf -- '/home/op/a b'"])
        self.assert_no_privileged_or_k3s_argv()

    def assert_no_privileged_or_k3s_argv(self) -> None:
        banned = {"sudo", "doas", "su", "pkexec", "run0", "k3s", "containerd", "ctr", "crictl", "iptables",
                  "ip6tables", "nft", "docker"}
        for argv in self.all_argvs():
            if len(argv) >= 6 and re.fullmatch(r"-[0-9]+s", argv[-2]) and \
                    argv[-6:] == ss.k3s_journal_argv(int(argv[-2][1:-1])):
                continue  # the READ-ONLY `journalctl -u k3s` of the staggered deploy gate
            words = {os.path.basename(w) for a in argv for w in re.split(r"[\s=;|&]+", a) if w}
            self.assertFalse(words & banned, argv)
            if argv[:1] == ["systemctl"] or "systemctl" in argv:
                self.assertIn("--user", argv)
            self.assertNotIn("--system", argv)

    def test_device_plugins_disabled_only_on_hosts_advertising_the_flag(self) -> None:
        old = "".join(line for line in SERVER_HELP.splitlines(True)
                      if not line.startswith("  --device-plugin-dir "))
        self.hosts[()]["help"] = old + "  --device-plugin-dir <PATH>   socket dir\n"
        self.hosts[tuple(REMOTE[2])]["help"] = old + "  --device-plugin-dir-other   see --device-plugin-dir\n"
        self.hosts[tuple(REMOTE[3])]["help"] = self.hosts[()]["help"]
        for mode in (("voter-preflight",), ("voter-deploy", "--dry-run"), ("voter-deploy",)):
            rc, doc, err = self.voter_cmd(*mode)
            self.assertEqual(rc, 0, err)
            for n in (1, 2, 3):
                argv = doc["launch"][f"node-{n}"]
                if n != 1:
                    argv = shlex.split(argv[-1])
                if n == 2:
                    self.assertNotIn("--device-plugin-dir", argv)
                else:
                    self.assertEqual(argv.count("--device-plugin-dir"), 1)
                    self.assertEqual(argv[argv.index("--device-plugin-dir") + 1], "")
                if mode == ("voter-deploy",):
                    self.assertEqual(self.launches()[n - 1][1], argv)
                else:
                    self.assertEqual(self.launches(), [])

    def test_device_plugin_probe_failure_prevents_every_launch(self) -> None:
        host = self.hosts[tuple(REMOTE[3])]
        for code, help_text in ((1, SERVER_HELP), (0, ""), (0, SERVER_HELP.split("  -h, --help")[0])):
            host.update(help_rc=code, help=help_text)
            rc, doc, _ = self.voter_cmd("voter-deploy")
            self.assertEqual((rc, self.failed(doc)), (1, {"node-3:server_flags"}))
            self.assertEqual(self.launches(), [])
            self.assertEqual(self.wd_launches(), [])

    def test_voter_device_plugin_dir_is_harness_owned(self) -> None:
        for args in (["--device-plugin-dir=/tmp"], ["--device-plugin-dir", "/tmp"]):
            with self.assertRaises(ss.SoakError):
                ss.parse_voter_plan(self.voters(extra_args=args), ss.DEFAULT_STATUS_ADDR)
            self.assertTrue(ss.voter_argv_problems(self.expected_launch(1, self.home) + args))

    def test_dry_run_and_failed_preflight_start_nothing(self) -> None:
        rc, doc, _ = self.voter_cmd("voter-deploy", "--dry-run")
        self.assertEqual((rc, doc["dry_run"], doc["started"]), (0, True, []))
        self.assertEqual(self.launches(), [])
        self.snap_ages[2] = 21601.0
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual((rc, doc["preflight_ok"]), (1, False))
        self.assertEqual(self.launches(), [])
        self.assertFalse([a for _, a in self.voter_calls if a[0] == "mkdir"])

    def test_running_unit_is_never_doubled(self) -> None:
        self.hosts[tuple(REMOTE[3])]["units"]["rk-shadow-node-3.service"] = "active"
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(self.failed(doc), {"node-3:unit_not_running"})
        self.assertEqual(self.launches(), [])

    def test_validator_rejects_every_unsafe_launch_shape(self) -> None:
        good = self.expected_launch(1, self.home)
        cut = good.index("--")

        def without(*drop: str) -> list[str]:
            return [a for a in good if a not in drop]

        cases = {
            "no --disable-agent": without("--disable-agent"),
            "system scope": ["systemd-run", "--system", *good[2:]],
            "no --user": [good[0], *good[2:]],
            "uid switch": [*good[:2], "--uid=0", *good[2:]],
            "cpu below one CPU": [a.replace("CPUQuota=200%", "CPUQuota=99%") for a in good],
            "cpu above cap": [a.replace("CPUQuota=200%", "CPUQuota=201%") for a in good],
            "cpu not a percent": [a.replace("CPUQuota=200%", "CPUQuota=2") for a in good],
            "cpu twice": [*good[:cut], "-p", "CPUQuota=150%", *good[cut:]],
            "cpu missing": [a for i, a in enumerate(good) if i not in (3, 4)],
            "memory below cap": [a.replace("MemoryMax=2G", "MemoryMax=1G") for a in good],
            "extra throttle": [*good[:cut], "-p", "CPUWeight=1", *good[cut:]],
            "memory high": [*good[:cut], "--property=MemoryHigh=512M", *good[cut:]],
            "no nice": [*good[:cut + 1], *good[cut + 7:]],
            "idle io class": [a.replace("-c2", "-c3") for a in good],
            "bad unit": [a.replace("--unit=rk-shadow-node-1", "--unit=k3s") for a in good],
            "uppercase unit": [a.replace("--unit=rk-shadow-node-1", "--unit=rk-shadow-Node") for a in good],
            "two units": [*good[:3], "--unit=rk-shadow-x", *good[3:]],
            "sudo": [*good[:cut + 1], "sudo", *good[cut + 1:]],
            "k3s binary": [a.replace(SERVER_BIN, "/usr/local/bin/k3s") for a in good],
            "relative binary": [a.replace(SERVER_BIN, "rustkube-server-single") for a in good],
            "spawn runtime": [*good, "--spawn-runtime"],
            "agent join": [*good, "--enable-agent-join"],
            "k3s port": [*good, "--advertise-addr", "0.0.0.0:6443"],
            "no separator": without("--"),
        }
        for label, argv in cases.items():
            with self.subTest(label):
                self.assertTrue(ss.voter_argv_problems(argv), label)
        self.assertIn("voter argv lacks --disable-agent (no kubelet, no proxy)",
                      ss.voter_argv_problems(cases["no --disable-agent"]))

    def test_config_refuses_privileged_k3s_or_harness_owned_values(self) -> None:
        bad_nodes = [
            {"exec_prefix": ["sudo", "-u", "op"]},
            {"exec_prefix": ["ssh", "node-2.example.invalid", "sudo"]},
            {"exec_prefix": ["ssh", "-o", "RemoteCommand=sudo -i", "node-2.example.invalid"]},
            {"exec_prefix": ["bash", "node-2.example.invalid"]},
            {"exec_prefix": ["ssh", "-o", "BatchMode=yes"] + ["-t"]},
            {"exec_prefix": "ssh node-2"},
            {"name": "mirror"}, {"name": "soak-health"}, {"name": "Node-2"}, {"name": "../x"}, {"name": ""},
            {"k3s_snapshot": {"kind": "cmd", "argv": ["sudo", "k3s", "etcd-snapshot", "ls", "-o", "json"]}},
            {"k3s_snapshot": {"kind": "cmd", "argv": ["kubectl", "delete", "etcdsnapshotfiles", "--all"]}},
            {"k3s_snapshot": {"kind": "cmd", "argv": ["ssh", "node-2.example.invalid", "k3s", "etcd-snapshot"]}},
            {"k3s_snapshot": {"kind": "api"}}, {"k3s_snapshot": {"kind": "dir", "path": "relative"}},
            {"k3s_snapshot": {"kind": "s3"}}, {"k3s_snapshot": None},
        ]
        for over in bad_nodes:
            with self.subTest(node=over):
                cfg = self.voters()
                cfg["nodes"][1].update(over)
                with self.assertRaises(ss.SoakError):
                    ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        for over in ({"server_bin": "/usr/local/bin/k3s"}, {"server_bin": "rustkube-server-single"},
                     {"extra_args": ["--data-dir=/var/lib/rancher/x"]}, {"extra_args": ["--disable-agent"]},
                     {"extra_args": ["--spawn-runtime"]}, {"extra_args": ["--metrics-bind-addr", "0.0.0.0:1"]},
                     {"extra_args": ["--bind-addr=0.0.0.0:1"]}, {"api_bind_flag": "--data-dir"},
                     {"raft_bind_flag": "--bind-addr"}, {"nodes": []}, {"surprise": 1},
                     {"server_bin": "/REPLACE_ME/bin/rustkube-server-single"},
                     {"nodes": [self.node_cfg(1), self.node_cfg(1), self.node_cfg(3)]}):
            with self.subTest(over=over), self.assertRaises(ss.SoakError):
                ss.parse_voter_plan(self.voters(**over), ss.DEFAULT_STATUS_ADDR)
        two_local = self.voters()
        two_local["nodes"][1]["exec_prefix"] = []
        with self.assertRaises(ss.SoakError):
            ss.parse_voter_plan(two_local, ss.DEFAULT_STATUS_ADDR)
        self.assertEqual(ss.parse_voter_plan(self.voters(extra_args=["--node-name=cp-1"]),
                                             ss.DEFAULT_STATUS_ADDR).extra_args, ("--node-name=cp-1",))

    def test_root_or_sudo_refused_locally_and_remotely(self) -> None:
        self.euid = 0
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(self.failed(doc), {"node-1:non_root"})
        self.assertTrue(self.vchecks(doc)["node-1:non_root"]["fatal"])
        self.euid = 1000
        self.envvars["SUDO_UID"] = "1000"
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(self.failed(doc), {"node-1:non_root"})
        del self.envvars["SUDO_UID"]
        self.hosts[tuple(REMOTE[2])]["uid"] = "0"
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual((rc, self.failed(doc)), (1, {"node-2:non_root"}))
        self.hosts[tuple(REMOTE[2])]["uid"] = "not-a-uid"
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(self.failed(doc), {"node-2:non_root"})
        self.assertEqual(self.launches(), [])

    def test_server_must_advertise_disable_agent(self) -> None:
        self.hosts[tuple(REMOTE[3])]["help"] = SERVER_HELP.replace("  --disable-agent", "  --enable-thing")
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(self.failed(doc), {"node-3:server_flags"})
        self.assertIn("--disable-agent", self.vchecks(doc)["node-3:server_flags"]["detail"])
        self.assertEqual(self.launches(), [])

    def test_coresident_preflight_requires_user_scope_and_non_root(self) -> None:
        base = ["preflight", *self.common(), "--target-wal-dir", self.wal]
        rc, out, _ = self.run_main([*base, "--config", self.config(systemd_scope="user")])
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(rc, 0, json.dumps(checks, indent=1))
        for name in ("coresident_user_scope", "coresident_non_root", "node-1:k3s_snapshot_fresh",
                     "node-3:k3s_snapshot_fresh", "local:ports_free_ss"):
            self.assertTrue(checks[name]["ok"], name)
        rc, out, _ = self.run_main([*base, "--config", self.config(systemd_scope="system")])
        self.assertEqual(rc, 1)
        self.assertFalse({c["name"]: c for c in json.loads(out)["checks"]}["coresident_user_scope"]["ok"])
        self.euid = 0
        rc, out, _ = self.run_main([*base, "--config", self.config(systemd_scope="user")])
        self.assertEqual(rc, 1)
        self.assertFalse({c["name"]: c for c in json.loads(out)["checks"]}["coresident_non_root"]["ok"])
        # without a `voters` section preflight is unchanged (no co-resident checks)
        self.euid = 1000
        rc, out, _ = self.run_main(base)
        self.assertNotIn("coresident_user_scope", {c["name"] for c in json.loads(out)["checks"]})


class VoterDataDirGuardrailTests(VoterHelpers):
    """Guardrail 2: data dirs strictly under $HOME/rk-shadow/."""

    def test_data_dir_rule(self) -> None:
        h = "/home/op"
        self.assertEqual(ss.voter_data_dir_problem("/home/op/rk-shadow/node-1", h), "")
        self.assertEqual(ss.voter_data_dir_problem("/home/op/rk-shadow/node-1/data", h), "")
        for bad in ("", None, "/", "/home/op", "/home/op/rk-shadow", "/home/op/rk-shadow/", "/home/op/rk-shadowx/a",
                    "/home/op/other/node-1", "/home/op/rk-shadow/../x", "/home/op/rk-shadow//node-1",
                    "rk-shadow/node-1", "/var/lib/rancher/k3s/rk", "/etc/rk-shadow/node-1",
                    "/home/op/rk-shadow/node\n1"):
            self.assertTrue(ss.voter_data_dir_problem(bad, h), bad)
        for bad_home in ("/", "", "relative", "/root", "/etc", "/var/lib/rancher/k3s", "/home/op/", "/home/../etc",
                         "/run/user/1000", "/usr/local"):
            self.assertTrue(ss.voter_data_dir_problem(f"{bad_home}/rk-shadow/n", bad_home), bad_home)

    def test_config_refuses_data_dir_outside_home_rk_shadow(self) -> None:
        for data_dir in ("/var/lib/rancher/k3s/server/db", "/", "/etc/rk", "/home/op/rk-shadow",
                         "/home/op/elsewhere/node-2", "/home/op/rk-shadow/../.ssh"):
            with self.subTest(data_dir=data_dir):
                cfg = self.voters()
                cfg["nodes"][1]["data_dir"] = data_dir
                with self.assertRaises(ss.SoakError):
                    ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
                rc, _, err = self.voter_cmd("voter-deploy", voters=cfg)
                self.assertEqual(rc, 2, err)
        cfg = self.voters()
        cfg["nodes"][1]["home"] = "/var/lib/rancher"
        with self.assertRaises(ss.SoakError):
            ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        self.assertEqual(self.launches(), [])

    def test_local_symlink_escape_and_home_mismatch_refused(self) -> None:
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        os.makedirs(os.path.join(self.home, "rk-shadow"))
        os.symlink(outside, os.path.join(self.home, "rk-shadow", "node-1"))
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual((rc, self.failed(doc)), (1, {"node-1:home"}))
        os.unlink(os.path.join(self.home, "rk-shadow", "node-1"))
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(rc, 0, self.failed(doc))
        self.hosts[tuple(REMOTE[2])]["home"] = "/home/someone-else"
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual((rc, self.failed(doc)), (1, {"node-2:home"}))
        self.hosts[tuple(REMOTE[2])]["home"] = "/home/op"
        cfg = self.voters()  # configured home = the real $HOME ...
        real_home, self.home = self.home, outside  # ... but this host's $HOME differs
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual((rc, self.failed(doc)), (1, {"node-1:home"}))
        self.home = real_home


class VoterSnapshotGuardrailTests(VoterHelpers):
    """Guardrail 3: every K3s server's newest scheduled etcd snapshot <= 6 h."""

    def snap_failed(self, doc: dict[str, Any]) -> set[str]:
        return {n for n in self.failed(doc) if n.endswith(":k3s_snapshot_fresh")}

    def test_six_hours_passes_six_hours_plus_one_second_fails_on_any_server(self) -> None:
        self.assertEqual(ss.K3S_SNAPSHOT_MAX_AGE_SECS, 21600)
        self.snap_ages = {1: 21600.0, 2: 21600.0, 3: 21600.0}
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual((rc, self.snap_failed(doc)), (0, set()), self.failed(doc))
        for n in (1, 2, 3):
            with self.subTest(server=n):
                self.snap_ages = {1: 0.0, 2: 60.0, 3: 3600.0}
                self.snap_ages[n] = 21601.0
                rc, doc, _ = self.voter_cmd("voter-preflight")
                self.assertEqual((rc, self.snap_failed(doc)), (1, {f"node-{n}:k3s_snapshot_fresh"}))
                self.assertIn("> 21600s", self.vchecks(doc)[f"node-{n}:k3s_snapshot_fresh"]["detail"])

    def test_missing_unreadable_empty_or_unusable_snapshots_fail_closed(self) -> None:
        now = self.w.now
        cases = {
            "missing file": None,
            "not json": "{not json",
            "no items": {"items": []},
            "zero size": {"items": [snapshot_item("k3s-2", now, size="0")]},
            "unknown size": {"items": [snapshot_item("k3s-2", now, size="12 parsecs")]},
            "not ready": {"items": [snapshot_item("k3s-2", now, ready=False)]},
            "errored": {"items": [dict(snapshot_item("k3s-2", now), status={
                "creationTime": iso_utc(now), "readyToUse": True, "size": "1", "error": {"message": "x"}})]},
            "on-demand only": {"items": [snapshot_item("k3s-2", now, name="on-demand-k3s-2-1")]},
            "other node only": {"items": [snapshot_item("k3s-1", now)]},
            # naive local time of a FRESH snapshot: only the missing zone makes it unusable
            "zone-less time": {"items": [snapshot_item(
                "k3s-2", now, created=datetime.datetime.fromtimestamp(now - 60).isoformat())]},
            "garbage time": {"items": [snapshot_item("k3s-2", now, created="yesterday")]},
            "future beyond skew": {"items": [snapshot_item("k3s-2", now - 3600),
                                             snapshot_item("k3s-2", now + 61)]},
            "not a list": {"items": {"a": 1}},
        }
        for label, doc in cases.items():
            with self.subTest(label):
                cfg = self.voters()
                if doc is None:
                    cfg["nodes"][1]["k3s_snapshot"]["path"] = os.path.join(self.tmp, "absent.json")
                else:
                    self.snap_override[2] = doc
                    cfg = self.voters()
                rc, out, _ = self.voter_cmd("voter-preflight", voters=cfg)
                self.assertEqual((rc, self.snap_failed(out)), (1, {"node-2:k3s_snapshot_fresh"}), label)
                self.snap_override.pop(2, None)
        self.snap_override[2] = {"items": [snapshot_item("k3s-2", now + 30)]}  # within 60 s skew
        rc, out, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(rc, 0, self.failed(out))

    def test_zone_less_timestamp_refused(self) -> None:
        naive = datetime.datetime.fromtimestamp(self.w.now - 60).isoformat()
        self.assertIsNone(ss._parse_snapshot_ts(naive))
        self.assertEqual(ss._parse_snapshot_ts(iso_utc(self.w.now - 60)), self.w.now - 60)

    def test_freshness_helper_bounds(self) -> None:
        now, prefix = 1_000_000.0, "etcd-snapshot-"
        e = lambda age, **kw: {"name": kw.get("name", "etcd-snapshot-a"), "created": now - age,  # noqa: E731
                               "size": kw.get("size", 5), "ready": kw.get("ready", True)}
        self.assertTrue(ss.snapshot_freshness([e(21600)], prefix, now, 21600, 60)[0])
        self.assertFalse(ss.snapshot_freshness([e(21600.5)], prefix, now, 21600, 60)[0])
        self.assertTrue(ss.snapshot_freshness([e(90000), e(10)], prefix, now, 21600, 60)[0], "newest counts")
        self.assertFalse(ss.snapshot_freshness([e(10, size=0), e(90000)], prefix, now, 21600, 60)[0])
        self.assertFalse(ss.snapshot_freshness([e(10, ready=False)], prefix, now, 21600, 60)[0])
        self.assertFalse(ss.snapshot_freshness([], prefix, now, 21600, 60)[0])
        self.assertFalse(ss.snapshot_freshness([e(-61)], prefix, now, 21600, 60)[0])
        self.assertTrue(ss.snapshot_freshness([e(-59)], prefix, now, 21600, 60)[0])

    def test_max_age_can_tighten_never_loosen(self) -> None:
        for bad in (21601, 86400, 0, -1, "6h", True):
            with self.subTest(bad=bad), self.assertRaises(ss.SoakError):
                ss.parse_voter_plan(self.voters(k3s_snapshot_max_age_secs=bad), ss.DEFAULT_STATUS_ADDR)
        self.snap_ages = {1: 3600.0, 2: 60.0, 3: 3601.0}
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=self.voters(k3s_snapshot_max_age_secs=3600))
        self.assertEqual(self.snap_failed(doc), {"node-3:k3s_snapshot_fresh"})

    def test_dir_probe_uses_regular_file_mtimes(self) -> None:
        d = os.path.join(self.tmp, "snapdir")
        os.makedirs(d)
        fresh = os.path.join(d, "etcd-snapshot-k3s-2-1790000000")
        with open(fresh, "wb") as fh:
            fh.write(b"\0" * 64)
        cfg = self.voters()
        cfg["nodes"][1]["k3s_snapshot"] = {"kind": "dir", "path": d}
        os.utime(fresh, (self.w.now - 600, self.w.now - 600))
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(rc, 0, self.failed(doc))
        os.utime(fresh, (self.w.now - 21601, self.w.now - 21601))
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(self.snap_failed(doc), {"node-2:k3s_snapshot_fresh"})
        # a symlink (here to a FRESH file outside the dir) or an empty file never counts
        outside = os.path.join(self.tmp, "etcd-snapshot-outside")
        with open(outside, "wb") as fh:
            fh.write(b"\0" * 64)
        os.utime(outside, (self.w.now - 60, self.w.now - 60))
        os.symlink(outside, os.path.join(d, "etcd-snapshot-link"))
        empty = os.path.join(d, "etcd-snapshot-empty")
        open(empty, "w").close()
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(self.snap_failed(doc), {"node-2:k3s_snapshot_fresh"})
        cfg["nodes"][1]["k3s_snapshot"]["path"] = os.path.join(self.tmp, "no-such-dir")
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(self.snap_failed(doc), {"node-2:k3s_snapshot_fresh"})

    def test_cmd_probe(self) -> None:
        cfg = self.voters()
        cfg["nodes"][2]["k3s_snapshot"] = {"kind": "cmd", "node_name": "k3s-3",
                                           "argv": ["/usr/local/bin/kubectl", f"--kubeconfig={self.src_kc}",
                                                    "get", "etcdsnapshotfiles", "-o", "json"]}
        self.probe_out = (0, json.dumps({"items": [snapshot_item("k3s-3", self.w.now - 60)]}), "")
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(rc, 0, self.failed(doc))
        self.probe_out = (1, "", "permission denied")
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(self.snap_failed(doc), {"node-3:k3s_snapshot_fresh"})
        self.probe_out = (0, "not json", "")
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(self.snap_failed(doc), {"node-3:k3s_snapshot_fresh"})

    def test_api_probe_reads_etcdsnapshotfiles_read_only(self) -> None:
        cfg = self.voters()
        for n in (1, 2, 3):
            cfg["nodes"][n - 1]["k3s_snapshot"] = {"kind": "api", "node_name": f"k3s-{n}"}
        self.src.raw_lists[ss.K3S_SNAPSHOT_API_PATH] = [snapshot_item(f"k3s-{n}", self.w.now - 600 * n)
                                                         for n in (1, 2, 3)]
        rc, doc, _ = self.voter_cmd("voter-preflight", "--source-kubeconfig", self.src_kc, voters=cfg)
        self.assertEqual(rc, 0, self.failed(doc))
        self.assert_never_mutates_clusters()
        self.src.raw_lists[ss.K3S_SNAPSHOT_API_PATH][1] = snapshot_item("k3s-2", self.w.now - 30000)
        rc, doc, _ = self.voter_cmd("voter-preflight", "--source-kubeconfig", self.src_kc, voters=cfg)
        self.assertEqual(self.snap_failed(doc), {"node-2:k3s_snapshot_fresh"})
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)  # no kubeconfig: fail closed
        self.assertEqual(len(self.snap_failed(doc)), 3)

    def test_coresident_mirror_preflight_refuses_stale_snapshot(self) -> None:
        self.snap_ages[1] = 21601.0
        rc, out, _ = self.run_main(["preflight", *self.common(), "--target-wal-dir", self.wal,
                                    "--config", self.config(systemd_scope="user")])
        doc = json.loads(out)
        self.assertEqual((rc, doc["ok"]), (1, False))
        self.assertEqual({c["name"] for c in doc["checks"] if not c["ok"]}, {"node-1:k3s_snapshot_fresh"})
        self.assertIsNone(doc["identity_pin"], "a failed preflight never re-pins")


class KillSwitchTests(VoterHelpers):
    """Guardrail 3: one-command kill switch, rk-shadow-* user units only."""

    def systemctl_calls(self) -> list[tuple[tuple[str, ...], list[str]]]:
        return [(p, a) for p, a in self.voter_calls if a[:1] == ["systemctl"]]

    def test_stops_and_resets_only_rk_shadow_user_units_on_every_host(self) -> None:
        for prefix in self.hosts:
            self.hosts[prefix]["units"]["rk-shadow-mirror.service"] = "active"
        self.hosts[tuple(REMOTE[2])]["units"]["rk-shadow-node-2.service"] = "active"
        rc, doc, err = self.voter_cmd("kill-switch")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        calls = self.systemctl_calls()
        self.assertTrue(calls)
        for prefix, argv in calls:
            self.assertEqual(argv[:2], ["systemctl", "--user"])
            if argv[2] == "show-environment":  # read-only user-manager probe
                self.assertEqual(argv, ["systemctl", "--user", "show-environment"])
                continue
            if argv[2] == "list-units":  # read-only discovery of rk-shadow-* only
                self.assertEqual(argv[-2:], ["--", "rk-shadow-*"])
                continue
            self.assertEqual(argv[3], "--")
            self.assertRegex(argv[4], ss.KILL_SWITCH_UNIT)
        for n, prefix in ((1, ()), (2, tuple(REMOTE[2])), (3, tuple(REMOTE[3]))):
            stopped = [a[4] for p, a in calls if p == prefix and a[2] == "stop"]
            self.assertEqual(stopped, [f"rk-shadow-node-{n}.service", "rk-shadow-mirror.service",
                                       "rk-shadow-soak-health.timer", "rk-shadow-soak-health.service",
                                       "rk-shadow-watchdog.timer", "rk-shadow-watchdog.service"])
            reset = [a[4] for p, a in calls if p == prefix and a[2] == "reset-failed"]
            self.assertEqual(reset, stopped)
            self.assertEqual(self.hosts[prefix]["units"].get(f"rk-shadow-node-{n}.service", "inactive"), "inactive")
        self.assertFalse(self.purge_calls(), "no --purge-data: data kept")
        self.assertFalse([c for c in self.w.calls if os.path.basename(c[0]) == "systemctl"])
        self.assertEqual(doc["purge_data"], False)

    def test_refuses_any_non_rk_shadow_unit(self) -> None:
        node = self.plan().nodes[0]
        for unit in ("k3s.service", "containerd.service", "rk-shadow-mirror", "rk-shadow-../x.service",
                     "rk-shadow-No de.service", "k3s-agent.service", "rk-shadow-.service", "sshd.service",
                     "rk-shadow-x/y.service", "rk-shadow-x.socket", "xrk-shadow-x.service"):
            with self.subTest(unit=unit):
                with self.assertRaises(ss.SoakError):
                    ss.user_systemctl(node, "stop", unit)
                with self.assertRaises(ss.SoakError):
                    ss.kill_switch_units(node, unit)
        with self.assertRaises(ss.SoakError):
            ss.user_systemctl(node, "disable", "rk-shadow-node-1.service")
        rc, _, err = self.voter_cmd("kill-switch", "--mirror-unit", "k3s.service")
        self.assertEqual(rc, 2, err)
        self.assertEqual(self.systemctl_calls(), [], "refused before ANY systemctl call")

    def test_unit_still_active_fails(self) -> None:
        host = self.hosts[tuple(REMOTE[3])]
        host["units"]["rk-shadow-node-3.service"] = "active"
        host["stay_active"].add("rk-shadow-node-3.service")
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 1)
        bad = {s["name"] for s in doc["steps"] if not s["ok"]}
        self.assertEqual(bad, {"node-3:inactive:rk-shadow-node-3.service", "node-3:purge"})
        purges = self.purge_calls()
        self.assertNotIn(tuple(REMOTE[3]), [p for p, _ in purges], "an active voter's data is never purged")
        self.assertEqual(len(purges), 2)

    def purge_calls(self) -> list[tuple[tuple[str, ...], list[str]]]:
        return [(p, a) for p, a in self.voter_calls if a[:3] == [ss.WATCHDOG_DEFAULT_PYTHON, "-I", "-c"]
                and a[4] == "purge"]

    def test_purge_only_on_request_only_under_home_rk_shadow(self) -> None:
        dirs = {1: os.path.join(self.home, "rk-shadow", "node-1"),
                2: os.path.join(self.rhomes[2], "rk-shadow", "node-2"),
                3: os.path.join(self.rhomes[3], "rk-shadow", "node-3")}
        for d in dirs.values():
            os.makedirs(os.path.join(d, "store"))
        keep = os.path.join(self.rhomes[2], "rk-shadow", "pki", "ca.crt")
        self._file(os.path.relpath(keep, self.tmp), "pki")
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 0, doc)
        purges = self.purge_calls()
        self.assertEqual([(p, a[5:]) for p, a in purges],
                         [((), [self.home, f"{self.home}/rk-shadow/node-1"]),
                          (tuple(REMOTE[2]), ["/home/op", "/home/op/rk-shadow/node-2"]),
                          (tuple(REMOTE[3]), ["/home/op", "/home/op/rk-shadow/node-3"])])
        self.assertTrue(all(a[3] == ss.HOST_HELPERS_PY for _, a in purges), "the ONE shared host-side purge")
        for d in dirs.values():
            self.assertFalse(os.path.exists(d), d)
        self.assertTrue(os.path.exists(keep), "only the voter data dir, never its siblings")
        # purge happens only after the node's units are proven stopped
        idx_stop = max(i for i, (p, a) in enumerate(self.voter_calls) if p == () and a[2:3] == ["is-active"])
        idx_rm = next(i for i, (p, a) in enumerate(self.voter_calls) if p == () and a[4:5] == ["purge"])
        self.assertLess(idx_stop, idx_rm)
        plan = self.plan()
        for bad in ("/", "", self.home, f"{self.home}/rk-shadow", "/var/lib/rancher/k3s", f"{self.home}/x"):
            node = ss.VoterNode("node-1", (), self.home, bad, {})
            with self.subTest(bad=bad), self.assertRaises(ss.SoakError):
                ss.purge_argv(plan, node)
        with self.assertRaises(ss.SoakError):
            ss.purge_argv(plan, ss.VoterNode("node-1", (), "/", "/rk-shadow/node-1", {}))

    def test_purge_refused_when_remote_home_differs(self) -> None:
        self.hosts[tuple(REMOTE[2])]["home"] = "/home/other"
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 1)
        self.assertEqual({s["name"] for s in doc["steps"] if not s["ok"]}, {"node-2:purge"})
        self.assertNotIn(tuple(REMOTE[2]), [p for p, a in self.purge_calls()])

    def test_kill_switch_refuses_root_or_sudo(self) -> None:
        self.euid = 0
        rc, _, err = self.voter_cmd("kill-switch")
        self.assertEqual(rc, 2, err)
        self.euid = 1000
        self.envvars["SUDO_USER"] = "op"
        rc, _, err = self.voter_cmd("kill-switch")
        self.assertEqual(rc, 2, err)
        self.assertEqual(self.voter_calls, [])

    def test_purge_is_never_a_config_key_and_dry_run_changes_nothing(self) -> None:
        rc, _, err = self.voter_cmd("kill-switch", purge_data=True)
        self.assertEqual(rc, 2, err)
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data", "--dry-run")
        self.assertEqual((rc, doc["dry_run"]), (0, True))
        self.assertEqual(self.voter_calls, [])


class KillSwitchShellTests(unittest.TestCase):
    """`kill-switch.sh`: same guardrails without Python, run against fake
    `systemctl` / `rm` on PATH (the fake rm only ever deletes inside the
    test directory)."""

    SCRIPT = os.path.join(HERE, "kill-switch.sh")

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="shadow-soak-ks-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "home")
        for d in ("rk-shadow/node-1/store", "rk-shadow/node-2/store", "keep", "escape"):
            os.makedirs(os.path.join(self.home, d))
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(self.tmp, "calls.log")
        self.script = self.SCRIPT
        self._exe("systemctl", f"""#!/bin/sh
printf '%s\\n' "systemctl $*" >> "{self.log}"
if [ -n "$MANAGER_DOWN" ]; then
  echo "Failed to connect to bus: No medium found" >&2
  exit 1
fi
case "$*" in
  *list-units*)
    if [ -n "$LIST_FAIL" ]; then echo "Failed to list units: Connection timed out" >&2; exit 1; fi
    printf '%s\\n' 'rk-shadow-node-1.service loaded active running voter' \\
      'k3s.service loaded active running Lightweight Kubernetes' \\
      'rk-shadow-mirror.service loaded failed failed mirror' \\
      '● rk-shadow-soak-health.timer loaded active waiting timer' \\
      'containerd.service loaded active running containerd'
    for u in $EXTRA_UNITS; do printf '%s loaded active running extra\\n' "$u"; done
    exit 0 ;;
  *show-environment*)
    if [ -n "$SHOWENV_FAIL" ]; then echo "Failed to connect to bus: No medium found" >&2; exit 1; fi
    echo "HOME=/x"
    exit 0 ;;
  *is-active*)
    for u in $STILL_ACTIVE; do case "$*" in *" $u") echo active; exit 0 ;; esac; done
    for u in $ACTIVATING; do case "$*" in *" $u") echo activating; exit 3 ;; esac; done
    for u in $ABSENT; do case "$*" in *" $u") echo inactive; exit "${{ABSENT_RC:-4}}" ;; esac; done
    echo inactive
    exit 3 ;;
  *" stop "*)
    for u in $STOP_FAIL; do case "$*" in *" $u") echo "Failed to stop $u: Access denied" >&2; exit 1 ;; esac; done
    exit 0 ;;
esac
exit 0
""")
        self._exe("rm", f"""#!/bin/sh
echo "rm $*" >> "{self.log}"
for a in "$@"; do last="$a"; done
case "$last" in
  "{self.tmp}"/*) exec /bin/rm "$@" ;;
esac
exit 0
""")
        self._exe("ssh", f"""#!/bin/sh
echo "ssh $*" >> "{self.log}"
exit 0
""")

    def _exe(self, name: str, body: str) -> None:
        path = os.path.join(self.bin, name)
        with open(path, "w") as fh:
            fh.write(body)
        os.chmod(path, 0o755)

    def run_ks(self, *args: str, **env_over: str) -> tuple[int, str, list[str]]:
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": self.home, "STILL_ACTIVE": "", "ACTIVATING": "",
               "STOP_FAIL": "", "LIST_FAIL": "", "MANAGER_DOWN": "", "ABSENT": "", "ABSENT_RC": "4",
               "SHOWENV_FAIL": "", "EXTRA_UNITS": ""}
        env.update(env_over)
        proc = subprocess.run(["bash", self.script, *args], capture_output=True, text=True, env=env, timeout=60)
        calls = read(self.log).splitlines() if os.path.exists(self.log) else []
        return proc.returncode, proc.stdout + proc.stderr, calls

    def test_bash_syntax_and_static_guards(self) -> None:
        for name in ("kill-switch.sh", "run.sh"):
            proc = subprocess.run(["bash", "-n", os.path.join(HERE, name)], capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(os.access(self.SCRIPT, os.X_OK))
        text = read(self.SCRIPT)
        rm_lines = [ln.strip() for ln in text.splitlines() if re.search(r"(^|[\s;&|(])rm\s", ln)]
        self.assertEqual(rm_lines, [], "never a pathname rm: the dir_fd remover only")
        self.assertIn('target="${root:?}/${n:?}"', text)
        self.assertIn('home_real=$(realpath -e -- "$HOME")', text)
        self.assertIn('root="${home_real:?}/rk-shadow"', text)
        self.assertIn(f"unit_re='{ss.KILL_SWITCH_UNIT_ERE}'", text)
        self.assertNotIn("2>/dev/null || true)", text, "unit discovery errors are never swallowed")
        self.assertIn("((EUID == 0))", text)
        code = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
        for word in ("sudo", "k3s", "containerd", "iptables", "nft", "docker", "--system"):
            self.assertFalse([ln for ln in code if re.search(rf"(^|[\s;&|(]){re.escape(word)}(\s|$)", ln)], word)

    def test_stops_only_rk_shadow_units_and_keeps_data(self) -> None:
        rc, out, calls = self.run_ks("node-1")
        self.assertEqual(rc, 0, out)
        stops = [c.split(" -- ")[1] for c in calls if c.startswith("systemctl --user stop")]
        self.assertEqual(stops, ["rk-shadow-node-1.service", "rk-shadow-mirror.service", "rk-shadow-soak-health.timer"])
        self.assertFalse([c for c in calls if "k3s" in c or "containerd" in c], calls)
        self.assertTrue(all("--user" in c for c in calls if c.startswith("systemctl")))
        self.assertFalse([c for c in calls if c.startswith("rm ")])
        self.assertTrue(os.path.isdir(os.path.join(self.home, "rk-shadow", "node-1", "store")))

    def test_purge_deletes_only_named_node_dirs(self) -> None:
        rc, out, calls = self.run_ks("--purge-data", "node-1")
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.home, "rk-shadow", "node-1")))
        for keep in ("rk-shadow/node-2/store", "keep", "escape"):
            self.assertTrue(os.path.isdir(os.path.join(self.home, keep)), keep)
        self.assertEqual([c for c in calls if c.startswith("rm ")], [], "dir_fd remover, never rm")
        self.assertIn(f"removed {os.path.realpath(self.home)}/rk-shadow/node-1", out)

    def test_purge_refusals(self) -> None:
        cases = [((("--purge-data", "../escape"),), {}, 2), ((("--purge-data", "mirror"),), {}, 2),
                 ((("--purge-data", "watchdog"),), {}, 2),
                 ((("--purge-data", "node-1"),), {"HOME": "/"}, 2), ((("--purge-data", "node-1"),), {"HOME": ""}, 2),
                 ((("--purge-data", "node-1"),), {"HOME": os.path.relpath(self.home)}, 2),
                 ((("--purge-data", "node-1"),), {"SUDO_UID": "1000"}, 2),
                 ((("--purge-data", "node-1"),), {"STILL_ACTIVE": "rk-shadow-node-1.service"}, 1)]
        for (args,), env_over, want in cases:
            with self.subTest(args=args, env=env_over):
                if os.path.exists(self.log):
                    os.unlink(self.log)
                rc, out, calls = self.run_ks(*args, **env_over)
                self.assertEqual(rc, want, out)
                self.assertFalse([c for c in calls if c.startswith("rm ")], calls)
                self.assertTrue(os.path.isdir(os.path.join(self.home, "rk-shadow", "node-1", "store")))
                self.assertTrue(os.path.isdir(os.path.join(self.home, "escape")))

    def test_unit_still_active_after_stop_fails(self) -> None:
        rc, out, calls = self.run_ks("node-1", STILL_ACTIVE="rk-shadow-mirror.service")
        self.assertEqual(rc, 1, out)
        self.assertIn("rk-shadow-mirror.service is STILL active", out)
        self.assertIn("stopped rk-shadow-node-1.service", out)
        self.assertFalse([c for c in calls if c.startswith("rm ")])

    def test_purge_never_follows_a_symlink(self) -> None:
        shutil.rmtree(os.path.join(self.home, "rk-shadow", "node-1"))
        os.symlink(os.path.join(self.home, "keep"), os.path.join(self.home, "rk-shadow", "node-1"))
        rc, out, calls = self.run_ks("--purge-data", "node-1")
        self.assertEqual(rc, 1, out)
        self.assertTrue(os.path.islink(os.path.join(self.home, "rk-shadow", "node-1")))
        self.assertFalse([c for c in calls if c.startswith("rm ")])

    def test_hosts_run_the_script_over_ssh_batch_mode(self) -> None:
        rc, out, calls = self.run_ks("--host", "node-2.example.invalid", "--host", "node-3.example.invalid",
                                     "--purge-data", "node-2")
        self.assertEqual(rc, 0, out)
        self.assertEqual([c for c in calls if c.startswith("ssh ")],
                         ["ssh -o BatchMode=yes -- node-2.example.invalid bash -s -- --purge-data node-2",
                          "ssh -o BatchMode=yes -- node-3.example.invalid bash -s -- --purge-data node-2"])
        self.assertFalse([c for c in calls if c.startswith(("systemctl", "rm "))], "nothing runs locally")
        rc, _, _ = self.run_ks("--host", "-oProxyCommand=x")
        self.assertEqual(rc, 2)


class ContentionReportingTests(VoterHelpers, HealthHelpers):
    """Guardrail 4: host load annotates a p95 breach; it never waives it."""

    def test_p95_breach_on_loaded_host_is_annotated_and_still_fails(self) -> None:
        self.prime()
        self.tgt.commit_latency_ms = 400.0
        self.load = (8.0, 6.0, 4.0)  # 2.0 per CPU on 4 CPUs
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 1)
        self.assertFalse(rec["healthy"])
        self.assertIn("commit_p95", self.slos(rec))
        self.assertEqual(rec["host"]["load_per_cpu"], 2.0)
        warn = rec["contention_warning"]
        self.assertEqual(warn["max_commit_p95_secs"], 0.25)
        self.assertGreater(warn["commit_p95_secs"], 0.25)
        self.assertIn("NOT waived", warn["detail"])

    def test_p95_breach_on_idle_host_has_no_contention_excuse(self) -> None:
        self.prime()
        self.tgt.commit_latency_ms = 400.0
        self.load = (1.0, 1.0, 1.0)  # 0.25 per CPU
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 1)
        self.assertIn("commit_p95", self.slos(rec))
        self.assertNotIn("contention_warning", rec)

    def test_loaded_host_within_slo_is_healthy_without_warning(self) -> None:
        self.prime()
        self.load = (16.0, 16.0, 16.0)
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertNotIn("contention_warning", rec)
        self.assertEqual(rec["host"]["loadavg"], [16.0, 16.0, 16.0])
        self.load = None
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertIn("error", rec["host"])

    def test_report_surfaces_contention_and_never_counts_it(self) -> None:
        recs = [synth_record(1_790_000_000.0 + i * 600, drift=(1 if i % 6 == 0 else None)) for i in range(-1, 20)]
        bad = dict(recs[10], healthy=False, violations=[{"slo": "commit_p95", "detail": "p95 0.4s > 0.25s"}],
                   contention_warning={"load_per_cpu": 2.0, "detail": "x"})
        forged = dict(recs[15], contention_warning={"load_per_cpu": 3.0, "detail": "y"})
        recs[10], recs[15] = bad, forged
        with open(self.ledger, "wb") as fh:
            for r in recs:
                fh.write((json.dumps(r) + "\n").encode())
        self.w.now = recs[-1]["ts"]
        rc, out, _ = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state])
        rep = json.loads(out)
        self.assertEqual(rep["contention"]["samples_with_warning"], 2)
        self.assertEqual(rep["contention"]["commit_p95_violations"], 1)
        self.assertEqual(rep["contention"]["latest_warning"]["load_per_cpu"], 3.0)
        self.assertEqual(rep["evidence_rejections"].get("contention_warning"), 1)
        self.assertEqual(rep["violation_counts"], {"commit_p95": 1})
        self.assertLess(rep["current_healthy_streak_secs"], 5 * 600)


# ---------------------------------------------------------------------------
# Astra R7 P1 blockers (shadow soak #3)
# ---------------------------------------------------------------------------


class R7HaVoterCliTests(VoterHelpers):
    """R7 P1 #1: the voter argv, --help gate, template and fixture all match
    the shipped `rustkube-server-ha` HA voter CLI exactly."""

    def test_fixture_is_the_shipped_usage(self) -> None:
        repo = os.environ.get("SHADOW_SOAK_REPO") or REPO
        src_path = os.path.join(repo, "crates", "rustkube-server-single", "src", "cli.rs")
        src = read(src_path) if os.path.exists(src_path) else ""
        if "--ha-cluster" not in src:
            self.skipTest("rustkube-server-ha CLI source not on this branch yet")
        start = src.index('pub const USAGE: &str = "\\\n') + len('pub const USAGE: &str = "\\\n')
        self.assertEqual(src[start:src.index('";\n', start)], SERVER_HELP)

    def test_every_required_flag_is_advertised_by_the_shipped_help(self) -> None:
        advertised = ss.parse_usage_flags(SERVER_HELP)
        self.assertEqual(set(ss.VOTER_REQUIRED_SERVER_FLAGS) - advertised, set())
        self.assertEqual(ss.VOTER_REQUIRED_SERVER_FLAGS,
                         ("--ha-cluster", "--disable-agent", "--node-id", "--initial-cluster", "--pki-dir",
                          "--data-dir", "--bind-addr", "--raft-bind-addr", "--no-metrics"))
        for flag in ss.VOTER_FORBIDDEN_SERVER_FLAGS:
            self.assertNotIn(flag, ss.VOTER_REQUIRED_SERVER_FLAGS)
        argv = ss.voter_server_argv(self.plan(), self.plan().nodes[1])
        self.assertEqual(argv[:2], [SERVER_BIN, "server"])
        flags = [a for a in argv[2:] if a.startswith("--")]
        self.assertEqual(flags, list(ss.VOTER_REQUIRED_SERVER_FLAGS), "exact shipped flag order")
        self.assertEqual(argv[argv.index("--node-id") + 1], "2")
        self.assertEqual(argv[argv.index("--initial-cluster") + 1], VoterLaunchGuardrailTests.INITIAL_CLUSTER)

    def test_preflight_refuses_when_any_required_flag_is_missing(self) -> None:
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(rc, 0, self.failed(doc))
        for flag in ss.VOTER_REQUIRED_SERVER_FLAGS:
            with self.subTest(flag=flag):
                self.hosts[tuple(REMOTE[3])]["help"] = "".join(
                    ln + "\n" for ln in SERVER_HELP.splitlines() if not re.match(rf"^\s{{2}}{re.escape(flag)}\b", ln))
                self.assertNotIn(flag, ss.parse_usage_flags(self.hosts[tuple(REMOTE[3])]["help"]))
                rc, doc, _ = self.voter_cmd("voter-deploy")
                self.assertEqual(rc, 1)
                self.assertEqual(self.failed(doc), {"node-3:server_flags"})
                self.assertIn(flag, self.vchecks(doc)["node-3:server_flags"]["detail"])
                self.assertIn("rustkube-server-ha", self.vchecks(doc)["node-3:server_flags"]["detail"])
                self.assertEqual(self.launches(), [])
        self.hosts[tuple(REMOTE[3])]["help"] = LEGACY_SERVER_HELP
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(self.failed(doc), {"node-3:server_flags"}, "a pre-HA binary is refused")

    def test_argv_validator_requires_every_ha_flag_once(self) -> None:
        plan = self.plan()
        good = ss.voter_launch_argv(plan, plan.nodes[0])
        self.assertEqual(ss.voter_argv_problems(good), [])
        for flag in ss.VOTER_REQUIRED_SERVER_FLAGS:
            with self.subTest(flag=flag):
                i = good.index(flag)
                takes_value = flag not in ("--ha-cluster", "--disable-agent", "--no-metrics")
                bad = good[:i] + good[i + 1 + takes_value:]
                self.assertTrue(ss.voter_argv_problems(bad))
                self.assertTrue(ss.voter_argv_problems(good + [flag] + (["x"] if takes_value else [])))
        cut = good.index("server")
        self.assertTrue(ss.voter_argv_problems(good[:cut] + ["serve"] + good[cut + 1:]))

    def test_config_refusals(self) -> None:
        for sub in (["serve"], [], ["server", "--ha-voter"]):
            with self.assertRaisesRegex(ss.SoakError, r"server_subcommand must be \['server'\]"):
                ss.parse_voter_plan(self.voters(server_subcommand=sub), ss.DEFAULT_STATUS_ADDR)
        for over in ({"server_subcommand": ["serve"]}, {"server_subcommand": []},
                     {"server_subcommand": ["server", "--ha-voter"]}, {"api_bind_flag": "--bind-addr"},
                     {"raft_bind_flag": "--raft-bind-addr"}, {"extra_args": ["--ha-voter"]},
                     {"extra_args": ["--node-id=7"]}, {"extra_args": ["--initial-cluster", "1=a:1"]},
                     {"extra_args": ["--pki-dir=/tmp/x"]}, {"extra_args": ["--ha-cluster"]},
                     {"extra_args": ["--single-node"]}, {"extra_args": ["--ephemeral"]}):
            with self.subTest(over=over), self.assertRaises(ss.SoakError):
                ss.parse_voter_plan(self.voters(**over), ss.DEFAULT_STATUS_ADDR)
        for over in ({"peer_host": None}, {"peer_host": "127.0.0.1"}, {"peer_host": "localhost"},
                     {"peer_host": "0.0.0.0"}, {"peer_host": "[::1]"}, {"peer_host": "a b"},
                     {"peer_host": "node-1.example.invalid"}, {"node_id": 1}, {"node_id": 0}, {"node_id": True},
                     {"node_id": "2"}, {"pki_dir": "/home/op/rk-shadow/node-2"},
                     {"pki_dir": "/home/op/rk-shadow/node-2/pki"}, {"pki_dir": "/home/op/rk-shadow/watchdog"},
                     {"pki_dir": "/home/op/pki"}, {"pki_dir": "/etc/rustkube/pki"}):
            with self.subTest(node=over):
                cfg = self.voters()
                cfg["nodes"][1].update(over)
                if over.get("peer_host", "") is None:
                    del cfg["nodes"][1]["peer_host"]
                with self.assertRaises(ss.SoakError):
                    ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        cfg = self.voters()
        for i, n in enumerate(cfg["nodes"]):
            n["node_id"] = 10 + i
        cfg["nodes"][2]["pki_dir"] = "/home/op/rk-shadow/cluster-pki"
        plan = ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        self.assertEqual(plan.initial_cluster, "10=node-1.example.invalid:27101,11=node-2.example.invalid:27101,"
                                               "12=node-3.example.invalid:27101")
        self.assertEqual(plan.nodes[2].pki_dir, "/home/op/rk-shadow/cluster-pki")

    def test_template_matches_the_shipped_cli(self) -> None:
        doc = json.loads(read(os.path.join(HERE, "soak-config.template.json")))
        voters = doc["voters"]
        self.assertNotIn("api_bind_flag", voters)
        self.assertNotIn("raft_bind_flag", voters)
        self.assertEqual(voters["server_subcommand"], ["server"])
        self.assertIn("rustkube-server-ha", voters["_comment"])
        for flag in ss.VOTER_REQUIRED_SERVER_FLAGS:
            self.assertIn(flag, voters["_comment"])
        for i, node in enumerate(voters["nodes"], 1):
            self.assertEqual(node["node_id"], i)
            self.assertIn("REPLACE_ME", node["peer_host"])
            self.assertTrue(node["pki_dir"].endswith("/rk-shadow/pki"))
        # a filled-in template parses into the exact shipped argv
        filled = json.loads(json.dumps(voters).replace("/home/REPLACE_ME/REPLACE_ME/tools", "/srv/rk/tools")
                            .replace("/home/REPLACE_ME", "/home/op").replace("/REPLACE_ME/bin", "/opt/rk/bin")
                            .replace("REPLACE_ME-", "x-"))
        plan = ss.parse_voter_plan(filled, ss.DEFAULT_STATUS_ADDR)
        self.assertEqual([a for a in ss.voter_server_argv(plan, plan.nodes[0]) if a.startswith("--")],
                         list(ss.VOTER_REQUIRED_SERVER_FLAGS))


class R7WatchdogLifecycleDeployTests(VoterHelpers):
    """R7 P1 #2a: the watchdog timer is started AND proven active before the
    voter; any failure leaves zero running voters."""

    def test_timer_start_failure_leaves_zero_running_voters(self) -> None:
        for mode in ("fail.timer", "dead.timer"):
            with self.subTest(mode=mode):
                for h in self.hosts.values():
                    h["units"].clear()
                    h.pop("fail.timer", None)
                    h.pop("dead.timer", None)
                self.voter_calls.clear()
                self.hosts[tuple(REMOTE[2])][mode] = True
                rc, doc, _ = self.voter_cmd("voter-deploy")
                self.assertEqual(rc, 1)
                self.assertEqual(self.running_voters(), [], "no voter ever runs unmonitored")
                self.assertEqual([p for p, _ in self.launches()], [()], "node-2/3 voters never launched")
                self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1"])
                self.assertFalse(any(s["ok"] for s in doc["steps"] if s["name"] == "node-2:watchdog_timer"))

    def test_first_host_timer_failure_starts_no_voter_at_all(self) -> None:
        self.hosts[()]["fail.timer"] = True
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(self.launches(), [])
        self.assertEqual(self.running_voters(), [])

    def test_voter_launch_failure_rolls_back_every_started_voter(self) -> None:
        self.hosts[tuple(REMOTE[3])]["fail.service"] = True
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1", "rk-shadow-node-2", "rk-shadow-node-3"])
        self.assertEqual(self.running_voters(), [])
        # every host that ran a voter still has its watchdog timer (kill-switch removes it)
        for prefix in ((), tuple(REMOTE[2]), tuple(REMOTE[3])):
            self.assertEqual(self.hosts[prefix]["units"].get("rk-shadow-watchdog.timer"), "active")

    def test_unstoppable_voter_on_rollback_is_reported(self) -> None:
        self.hosts[tuple(REMOTE[3])]["fail.timer"] = True
        self.hosts[()]["stay_active"].add("rk-shadow-node-1.service")
        rc, doc, err = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-2"])
        self.assertIn("node-1:rollback:inactive:rk-shadow-node-1.service",
                      {s["name"] for s in doc["steps"] if not s["ok"]})
        self.assertIn("kill-switch", err)

    def test_already_active_timer_is_kept_not_restarted(self) -> None:
        self.hosts[tuple(REMOTE[2])]["units"]["rk-shadow-watchdog.timer"] = "active"
        self.hosts[tuple(REMOTE[2])]["fail.timer"] = True  # a second systemd-run would fail
        rc, doc, err = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        self.assertEqual(len(self.wd_launches()), 2)


class R7WatchdogTripTeardownTests(WatchdogHelpers):
    """R7 P1 #2b: on a trip the record comes first, then every voter/mirror
    unit is stopped and PROVEN inactive; only then does the watchdog stop its
    own timer - otherwise it keeps it to retry in 10 s."""

    def test_failed_voter_stop_keeps_watchdog_timer_active(self) -> None:
        self.arm()
        self.nrestarts = 3
        self.stop_fail.add("rk-shadow-node-1.service")
        rc, doc = self.tick()
        self.assertEqual(rc, 1)
        self.assertTrue(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED)), "record first")
        self.assertNotIn("rk-shadow-watchdog.timer", self.stops())
        self.assertEqual(self.units["rk-shadow-watchdog.timer"], "active", "retries in 10 s")
        self.assertEqual((doc["watchdog_timer_kept"], doc["all_stopped"]), (True, False))
        self.assertEqual(self.units["rk-shadow-mirror.service"], "inactive", "everything else still stopped")
        # the next tick (the voter now stoppable) finishes the teardown
        self.stop_fail.clear()
        self.wd_calls.clear()
        rc, doc = self.tick()
        self.assertEqual(rc, 1)
        self.assertEqual(self.units["rk-shadow-node-1.service"], "inactive")
        self.assertEqual(self.units["rk-shadow-watchdog.timer"], "inactive")
        self.assertEqual(self.stops()[-1], "rk-shadow-watchdog.timer", "own timer strictly last")
        self.assertTrue(doc["all_stopped"])

    def test_still_active_or_unprovable_unit_keeps_timer(self) -> None:
        for label, setup in (("stays active", lambda: setattr(self, "on_stop", self._resurrect)),
                             ("list-units fails", lambda: setattr(self, "list_rc", 1))):
            with self.subTest(label):
                self.tearDown_reset()
                self.arm()
                self.nrestarts = 3
                setup()
                rc, doc = self.tick()
                self.assertEqual(rc, 1)
                self.assertNotIn("rk-shadow-watchdog.timer", self.stops())
                self.assertEqual(self.units["rk-shadow-watchdog.timer"], "active")
                self.assertTrue(doc["watchdog_timer_kept"])

    def _resurrect(self, unit: str) -> None:
        if unit == "rk-shadow-extra.service":
            self.stop_fail.add(unit)  # stop "succeeds" at the manager but the unit is still active

    def tearDown_reset(self) -> None:
        for name in os.listdir(self.wdir) if os.path.isdir(self.wdir) else []:
            os.unlink(os.path.join(self.wdir, name))
        self.wd_calls.clear()
        self.stop_fail.clear()
        self.on_stop, self.list_rc, self.nrestarts = None, 0, 2
        for u in self.units:
            self.units[u] = "active"

    def test_record_is_written_before_any_stop(self) -> None:
        self.arm()
        self.nrestarts = 3
        seen: list[bool] = []
        self.on_stop = lambda unit: seen.append(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED)))
        self.tick()
        self.assertTrue(seen and all(seen))


class R7KillSwitchFailClosedTests(VoterHelpers):
    """R7 P1 #3 (Python): an unreachable user manager, a failed stop or an
    unprovable state never lets --purge-data delete anything."""

    def test_confirmed_inactive_semantics(self) -> None:
        self.assertTrue(ss.confirmed_inactive(3, "inactive\n"))
        self.assertTrue(ss.confirmed_inactive(3, "failed\n"))
        self.assertTrue(ss.confirmed_inactive(4, "inactive\n"), "systemd 262: absent unit")
        for rc, out in ((0, "active\n"), (3, "activating\n"), (3, "deactivating\n"), (1, ""), (3, "unknown\n"),
                        (4, "active\n"), (4, "activating\n"), (0, "inactive\n"), (3, ""), (1, "inactive\n"),
                        (5, "inactive\n"), (2, "inactive\n")):
            self.assertFalse(ss.confirmed_inactive(rc, out), (rc, out))

    def _seed(self) -> dict[int, str]:
        dirs = {1: os.path.join(self.home, "rk-shadow", "node-1"),
                2: os.path.join(self.rhomes[2], "rk-shadow", "node-2"),
                3: os.path.join(self.rhomes[3], "rk-shadow", "node-3")}
        for d in dirs.values():
            self._file(os.path.relpath(os.path.join(d, "store", "wal"), self.tmp), "data")
        return dirs

    def test_unreachable_manager_or_failed_stop_purges_nothing_there(self) -> None:
        for label, key, value in (("manager down", "manager_down", True),
                                  ("stop fails", "stop_fail", {"rk-shadow-node-2.service"})):
            with self.subTest(label):
                self.hosts[tuple(REMOTE[2])].pop("manager_down", None)
                self.hosts[tuple(REMOTE[2])].pop("stop_fail", None)
                dirs = self._seed()
                self.hosts[tuple(REMOTE[2])][key] = value
                rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
                self.assertEqual(rc, 1)
                self.assertTrue(os.path.exists(os.path.join(dirs[2], "store", "wal")), "node-2 data kept")
                self.assertFalse(os.path.exists(dirs[1]))
                self.assertFalse(os.path.exists(dirs[3]))
                self.assertIn("node-2:purge", {s["name"] for s in doc["steps"] if not s["ok"]})

    def test_unknown_state_is_not_proof(self) -> None:
        dirs = self._seed()
        self.hosts[tuple(REMOTE[3])]["units"]["rk-shadow-mirror.service"] = "unknown"
        self.hosts[tuple(REMOTE[3])]["stay_active"].add("rk-shadow-mirror.service")
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 1)
        self.assertTrue(os.path.exists(dirs[3]))


class R7PurgePathEscapeTests(VoterHelpers):
    """R7 P1 #4 (Python): the host-side purge canonicalizes $HOME there and
    refuses any symlinked component / escape - the outside canary survives."""

    def outside_canary(self, rel: str) -> tuple[str, str]:
        outside = os.path.join(self.tmp, "outside")
        canary = os.path.join(outside, rel, "canary")
        self._file(os.path.relpath(canary, self.tmp), "precious")
        return outside, canary

    def test_symlinked_rk_shadow_ancestor_on_remote_voter_is_refused(self) -> None:
        outside, canary = self.outside_canary("node-2")
        os.symlink(outside, os.path.join(self.rhomes[2], "rk-shadow"))
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 1)
        step = {s["name"]: s for s in doc["steps"]}["node-2:purge"]
        self.assertFalse(step["ok"])
        self.assertIn("symlink", step["detail"])
        self.assertEqual(read(canary), "precious")

    def test_symlinked_deeper_ancestor_is_refused(self) -> None:
        outside, canary = self.outside_canary("node-3")
        os.makedirs(os.path.join(self.rhomes[3], "rk-shadow"))
        os.symlink(outside, os.path.join(self.rhomes[3], "rk-shadow", "nested"))
        cfg = self.voters()
        cfg["nodes"][2]["data_dir"] = "/home/op/rk-shadow/nested/node-3"
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data", voters=cfg)
        self.assertEqual(rc, 1)
        self.assertFalse({s["name"]: s for s in doc["steps"]}["node-3:purge"]["ok"])
        self.assertEqual(read(canary), "precious")

    def test_symlinked_leaf_and_local_ancestor_refused(self) -> None:
        outside, canary = self.outside_canary("node-1")
        os.symlink(outside, os.path.join(self.home, "rk-shadow"))
        os.makedirs(os.path.join(self.rhomes[2], "rk-shadow"))
        os.symlink(os.path.join(outside, "node-1"), os.path.join(self.rhomes[2], "rk-shadow", "node-2"))
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 1)
        bad = {s["name"] for s in doc["steps"] if not s["ok"]}
        self.assertEqual(bad, {"node-1:purge", "node-2:purge"})
        self.assertEqual(read(canary), "precious")

    def test_purge_plan_rules(self) -> None:
        home = os.path.join(self.tmp, "ph")
        os.makedirs(os.path.join(home, "rk-shadow", "n1", "store"))
        link_home = os.path.join(self.tmp, "ph-link")
        os.symlink(home, link_home)
        real_home = os.path.realpath(home)
        # $HOME itself may be a symlink: it is canonicalized first
        self.assertEqual(ss.purge_plan(link_home, link_home, f"{link_home}/rk-shadow/n1"),
                         (f"{real_home}/rk-shadow/n1", ""))
        self.assertEqual(ss.purge_plan(home, home, f"{home}/rk-shadow/absent")[0], "")
        for live, cfg_home, target in (("/", "/", "/rk-shadow/n1"), ("", home, f"{home}/rk-shadow/n1"),
                                       ("relative", home, f"{home}/rk-shadow/n1"),
                                       (home, "/home/other", "/home/other/rk-shadow/n1"),
                                       (home, home, f"{home}/rk-shadow"), (home, home, f"{home}/rk-shadow/"),
                                       (home, home, f"{home}/rk-shadow/../x"), (home, home, f"{home}/x/n1"),
                                       (home, home, f"{home}/rk-shadow//n1"), (home, home, f"{home}/rk-shadow/./n1")):
            with self.subTest(live=live, target=target):
                self.assertIsNone(ss.purge_plan(live, cfg_home, target)[0])


class R7KillSwitchShellSafetyTests(KillSwitchShellTests):
    """R7 P1 #3/#4/#7 (`kill-switch.sh`): systemd errors fail closed, the
    purge walks every component from the canonical $HOME, one unit rule."""

    def assert_nothing_purged(self, calls: list[str]) -> None:
        self.assertFalse([c for c in calls if c.startswith("rm ")], calls)
        self.assertTrue(os.path.isdir(os.path.join(self.home, "rk-shadow", "node-1", "store")))

    def test_systemd_errors_refuse_purge(self) -> None:
        for env_over in ({"MANAGER_DOWN": "1"}, {"LIST_FAIL": "1"}, {"STOP_FAIL": "rk-shadow-node-1.service"},
                         {"STOP_FAIL": "rk-shadow-mirror.service"}, {"ACTIVATING": "rk-shadow-soak-health.timer"}):
            with self.subTest(env=env_over):
                if os.path.exists(self.log):
                    os.unlink(self.log)
                rc, out, calls = self.run_ks("--purge-data", "node-1", **env_over)
                self.assertNotEqual(rc, 0, out)
                self.assertIn("refusing --purge-data", out)
                self.assert_nothing_purged(calls)

    def test_symlinked_ancestor_never_followed(self) -> None:
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(os.path.join(outside, "node-1"))
        canary = os.path.join(outside, "node-1", "canary")
        with open(canary, "w") as fh:
            fh.write("precious")
        os.rename(os.path.join(self.home, "rk-shadow"), os.path.join(self.tmp, "moved"))
        os.symlink(outside, os.path.join(self.home, "rk-shadow"))
        rc, out, calls = self.run_ks("--purge-data", "node-1")
        self.assertEqual(rc, 1, out)
        self.assertIn("symlink", out)
        self.assertFalse([c for c in calls if c.startswith("rm ")])
        self.assertEqual(read(canary), "precious")

    def test_symlinked_home_is_canonicalized(self) -> None:
        link = os.path.join(self.tmp, "home-link")
        os.symlink(self.home, link)
        rc, out, calls = self.run_ks("--purge-data", "node-1", HOME=link)
        self.assertEqual(rc, 0, out)
        real = os.path.join(os.path.realpath(self.home), "rk-shadow", "node-1")
        self.assertEqual([c for c in calls if c.startswith("rm ")], [])
        self.assertIn(f"removed {real}", out)
        self.assertFalse(os.path.exists(real))
        self.assertTrue(os.path.isdir(os.path.join(self.home, "rk-shadow", "node-2", "store")))

    def test_absent_target_is_not_an_error(self) -> None:
        rc, out, calls = self.run_ks("--purge-data", "node-9")
        self.assertEqual(rc, 0, out)
        self.assertIn("nothing to purge", out)
        self.assertFalse([c for c in calls if c.startswith("rm ")])


class R7SnapshotProbeTests(VoterHelpers):
    """R7 P1 #5: a remote voter's snapshot dir is inspected ON that host; a
    `cmd` probe is strictly a read-only `kubectl get etcdsnapshotfiles`."""

    def test_remote_dir_probe_runs_on_the_voter_host(self) -> None:
        path = "/var/lib/rancher/k3s/server/db/snapshots"
        local = os.path.join(self.tmp, "coordinator-snaps")
        remote = os.path.join(self.tmp, "node-2-snaps")
        for d in (local, remote):
            os.makedirs(d)
        fresh = os.path.join(local, "etcd-snapshot-k3s-2-1")
        with open(fresh, "wb") as fh:
            fh.write(b"\0" * 64)
        os.utime(fresh, (self.w.now - 60, self.w.now - 60))
        self.hosts[tuple(REMOTE[2])]["path_map"][path] = remote
        cfg = self.voters()
        cfg["nodes"][1]["k3s_snapshot"] = {"kind": "dir", "path": path}
        with unittest.mock.patch.object(ss, "snapshot_entries_from_dir",
                                        lambda p: ss._HOST["snapshot_dir_entries"](local)):  # coordinator: fresh
            rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
            self.assertEqual(self.failed(doc), {"node-2:k3s_snapshot_fresh"}, "the remote host has none")
            calls = [(p, a) for p, a in self.voter_calls if a[:3] == [ss.WATCHDOG_DEFAULT_PYTHON, "-I", "-c"]
                     and a[4] == "snapdir"]
            self.assertEqual([(p, a[5:]) for p, a in calls], [(tuple(REMOTE[2]), [path])])
            rfresh = os.path.join(remote, "etcd-snapshot-k3s-2-2")
            with open(rfresh, "wb") as fh:
                fh.write(b"\0" * 64)
            os.utime(rfresh, (self.w.now - 120, self.w.now - 120))
            os.unlink(fresh)  # the coordinator has none now; the voter host does
            rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
            self.assertEqual(rc, 0, self.failed(doc))

    def test_remote_helper_failure_or_garbage_fails_closed(self) -> None:
        cfg = self.voters()
        cfg["nodes"][2]["k3s_snapshot"] = {"kind": "dir", "path": "/no/such/snapshot/dir"}
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(self.failed(doc), {"node-3:k3s_snapshot_fresh"})
        node = ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR).nodes[2]
        for out in ("not json", "{}", '[{"name": 1}]', '[{"name": "x", "created": 1, "size": true, "ready": true}]'):
            with self.subTest(out=out):
                env = self.w.env()
                env.run = lambda argv, t, o=out: (0, o, "")
                self.assertIsNone(ss.remote_snapshot_dir_entries(env, "/usr/bin/python3", node, "/x")[0])

    BAD_CMDS = (["sudo", "kubectl", "get", "etcdsnapshotfiles", "-o", "json"],
                ["doas", "kubectl", "get", "etcdsnapshotfiles", "-o", "json"],
                ["/usr/local/bin/k3s", "etcd-snapshot", "ls", "-o", "json"],
                ["k3s", "kubectl", "get", "etcdsnapshotfiles", "-o", "json"],
                ["kubectl", "delete", "etcdsnapshotfiles", "--all"],
                ["kubectl", "delete", "etcdsnapshotfiles", "-o", "json"],
                ["kubectl", "patch", "etcdsnapshotfiles", "-o", "json"],
                ["kubectl", "get", "secrets", "-o", "json"],
                ["kubectl", "get", "etcdsnapshotfiles", "-o", "yaml"],
                ["kubectl", "get", "etcdsnapshotfiles", "-o", "json", "--raw=/api"],
                ["kubectl", "get", "etcdsnapshotfiles", "-o", "json", "-A"],
                ["kubectl", "--as=system:admin", "get", "etcdsnapshotfiles", "-o", "json"],
                ["kubectl", "--kubeconfig=/a", "--kubeconfig=/b", "get", "etcdsnapshotfiles", "-o", "json"],
                ["kubectl", "edit", "etcdsnapshotfiles"], ["kubectl", "get", "-o", "json"],
                ["/bin/sh", "-c", "kubectl get etcdsnapshotfiles -o json"], ["snapshot-probe"],
                ["relative/kubectl", "get", "etcdsnapshotfiles", "-o", "json"],
                ["/opt/x/../kubectl", "get", "etcdsnapshotfiles", "-o", "json"],
                ["kubectl", "--kubeconfig=/usr/bin/sudo", "get", "etcdsnapshotfiles", "-o", "json"], [])

    def test_non_read_only_cmd_rejected_at_config_and_before_execution(self) -> None:
        for argv in self.BAD_CMDS:
            with self.subTest(argv=argv):
                self.assertTrue(ss.snapshot_cmd_problem(argv))
                cfg = self.voters()
                # node_name present: ONLY the argv can be what is refused
                cfg["nodes"][2]["k3s_snapshot"] = {"kind": "cmd", "argv": argv, "node_name": "k3s-3"}
                with self.assertRaises(ss.SoakError):
                    ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
                # even a node that bypassed config validation never executes it
                node = ss.VoterNode("node-3", (), "/home/op", "/home/op/rk-shadow/node-3",
                                    {"kind": "cmd", "argv": argv, "node_name": "k3s-3"})
                ran: list[list[str]] = []
                env = self.w.env()
                env.run = lambda a, t: ran.append(a) or (0, "[]", "")
                entries, err = ss.snapshot_entries(env, argparse_ns(), node)
                self.assertIsNone(entries)
                self.assertIn("refusing snapshot probe", err)
                self.assertEqual(ran, [])
        for good in (["kubectl", "get", "etcdsnapshotfiles", "-o", "json"],
                     ["/usr/local/bin/kubectl", "--kubeconfig=/home/op/.kube/ro", "--context=k3s-ro",
                      "--request-timeout=30s", "get", "etcdsnapshotfiles.k3s.cattle.io", "--output=json"]):
            self.assertEqual(ss.snapshot_cmd_problem(good), "", good)


def argparse_ns(**kw: Any) -> Any:
    import argparse
    return argparse.Namespace(**kw)


class R7WatchdogSignOffTests(HealthHelpers):
    """R7 P1 #6 (check-health): sources are deduplicated by canonical
    (host, realpath); aliased dirs never count one heartbeat 3 times."""

    def test_symlinked_aliases_of_one_watchdog_are_unhealthy(self) -> None:
        self.prime()
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual(len({tuple(s["canonical"]) for s in rec["watchdog"]["sources"].values()}), 3)
        real = self.wd_dirs[0]
        aliases = [os.path.join(self.tmp, f"alias-{i}") for i in (1, 2)]
        for a in aliases:
            os.symlink(real, a)
        self.wd_dirs = [real, *aliases]
        rc, rec = self.sample(**self.progress(2))
        self.assertEqual(rc, 1)
        self.assertIn("k3s_watchdog_unmonitored", self.slos(rec))
        self.assertEqual(len(rec["watchdog"]["sources"]), 1)
        self.assertIn("SAME state dir", " ".join(rec["watchdog"]["errors"]))
        # a non-normalized spelling of the same dir is an alias too
        self.wd_dirs = [real, real + "/", os.path.join(real, "..", "watchdog")]
        rc, rec = self.sample(**self.progress(3))
        self.assertIn("k3s_watchdog_unmonitored", self.slos(rec))

    def test_watchdog_problems_derive_from_sources_only(self) -> None:
        good = synth_watchdog()
        self.assertEqual(ss.watchdog_problems(good, True), [])
        empty = dict(good, sources={})
        self.assertTrue(ss.watchdog_problems(empty, True), "aggregate 3/3 with no sources is never trusted")
        self.assertTrue(ss.watchdog_problems(empty, False))
        aliased = json.loads(json.dumps(good))
        aliased["sources"]["node-3"]["canonical"] = list(aliased["sources"]["node-1"]["canonical"])
        self.assertIn("node-3: aliases another watchdog source", " ".join(ss.watchdog_problems(aliased, False)))
        two = json.loads(json.dumps(good))
        del two["sources"]["node-2"]
        self.assertTrue(ss.watchdog_problems(two, False))
        renamed = json.loads(json.dumps(good))
        renamed["sources"]["dir:x"] = renamed["sources"].pop("node-2")
        self.assertTrue(ss.watchdog_problems(renamed, False), "an expected voter is missing")
        for field, value in (("armed", False), ("fresh", False), ("canonical", None), ("canonical", ["", "/x"]),
                             ("canonical", ["h", "relative"]), ("trip", {"trigger": "k3s_restarted"})):
            with self.subTest(field=field, value=value):
                bad = json.loads(json.dumps(good))
                bad["sources"]["node-2"][field] = value
                self.assertTrue(ss.watchdog_problems(bad, True))
        stale = json.loads(json.dumps(good))
        stale["sources"]["node-2"]["fresh"] = False
        self.assertEqual(ss.watchdog_problems(stale, False), [], "freshness only for live samples")


class R7WatchdogVoterSourcesTests(VoterHelpers):
    """R7 P1 #6: voter watchdog sources are canonicalized ON each host; two
    ssh aliases of one host sharing a state dir count once."""

    def evidence(self) -> dict[str, Any]:
        for n, home in ((1, self.home), (2, self.rhomes[2]), (3, self.rhomes[3])):
            d = os.path.join(home, "rk-shadow", "watchdog")
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, ss.WATCHDOG_BASELINE), "w") as fh:
                json.dump({"k3s_nrestarts": 1}, fh)
            with open(os.path.join(d, ss.WATCHDOG_HEARTBEAT), "w") as fh:
                json.dump({"ts": self.w.now}, fh)
        ns = argparse_ns(voters_config=self.voters(), status_addr=ss.DEFAULT_STATUS_ADDR, watchdog_dir=[])
        return ss.watchdog_evidence(self.w.env(), ns, True)

    def test_three_distinct_hosts_pass_and_aliased_host_fails(self) -> None:
        ev = self.evidence()
        self.assertEqual(ss.watchdog_problems(ev, True), [], ev)
        self.assertEqual(sorted(ev["sources"]), ["node-1", "node-2", "node-3"])
        # node-3's "host" is really node-2 (same machine identity, same dir)
        h3 = self.hosts[tuple(REMOTE[3])]
        h3["machine_id"] = self.hosts[tuple(REMOTE[2])]["machine_id"]
        h3["path_map"] = dict(self.hosts[tuple(REMOTE[2])]["path_map"])
        ev = self.evidence()
        self.assertTrue(ss.watchdog_problems(ev, True))
        self.assertNotIn("node-3", ev["sources"])
        self.assertIn("SAME state dir", " ".join(ev["errors"]))

    def test_uncanonicalizable_remote_source_fails_closed(self) -> None:
        self.hosts[tuple(REMOTE[2])]["machine_id"] = ""
        ev = self.evidence()
        self.assertTrue(ss.watchdog_problems(ev, True))
        self.assertNotIn("node-2", ev["sources"])


class R7WatchdogReportTests(ReportHelpers):
    """R7 P1 #6 (soak-report): the sign-off is derived from populated
    `sources`; empty or aliased sources never PASS."""

    def setUp(self) -> None:
        super().setUp()
        self.recs = self.series(30.0)
        self.w.now = self.recs[-1]["ts"] + 60

    def test_full_sources_pass(self) -> None:
        self.write(self.recs)
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["reasons"])

    def test_empty_or_aliased_sources_in_ledger_never_pass(self) -> None:
        for label in ("empty", "aliased"):
            with self.subTest(label):
                recs = json.loads(json.dumps(self.recs))
                for r in recs:
                    if label == "empty":
                        r["watchdog"]["sources"] = {}  # aggregate counters still claim 3/3
                    else:
                        src = r["watchdog"]["sources"]
                        src["node-2"]["canonical"] = list(src["node-1"]["canonical"])
                        src["node-3"]["canonical"] = list(src["node-1"]["canonical"])
                self.write(recs)
                rc, rep = self.report()
                self.assertNotEqual(rep["verdict"], "PASS")
                self.assertIn("k3s_watchdog", rep["evidence_rejections"])

    def test_aliased_watchdog_dirs_at_report_time_fail(self) -> None:
        self.write(self.recs)
        aliases = [os.path.join(self.tmp, f"alias-{i}") for i in (1, 2)]
        for a in aliases:
            os.symlink(self.wd_dirs[0], a)
        self.wd_dirs = [self.wd_dirs[0], *aliases]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("SAME state dir", " ".join(rep["reasons"]))


class R7UnitNameRuleTests(WatchdogHelpers):
    """R7 P1 #7: ONE unit-name rule - every name the renderer accepts is
    stopped by the watchdog/Python filter AND kill-switch.sh; every other
    name is refused at config validation."""

    ACCEPTED = ("rk-shadow-mirror.service", "rk-shadow-mirror-a.service", "rk-shadow-mirror-prod-2.service",
                "rk-shadow-mirror-0-1-x.service")
    #: R8 P1 #6: never RENDERED any more, but an EXISTING unit of that name
    #: (an older renderer's) is still rolled back / killed.
    RENDER_ONLY_REJECTED = ("rk-shadow-mirror-Prod.service", "rk-shadow-mirror-a_b.service",
                            "rk-shadow-mirror--a.service", "rk-shadow-mirror-A.service", "rk-shadow-mirror-A_B.service")
    REJECTED = ("rk-shadow-mirror_x.service", "rk-shadow-mirror-.service", "rk-shadow-mirror.timer", "k3s.service",
                "rk-shadow-mirror-a/b.service", "rk-shadow-mirror-a b.service")

    def bash_matches(self, name: str) -> bool:
        text = read(os.path.join(HERE, "kill-switch.sh"))
        line = next(ln for ln in text.splitlines() if ln.startswith("unit_re="))
        proc = subprocess.run(["bash", "-c", f'{line}\n[[ $1 =~ $unit_re ]]', "x", name], timeout=30)
        return proc.returncode == 0

    def test_one_shared_character_class(self) -> None:
        for rx in (ss.SHADOW_UNIT_NAME, ss.VOTER_UNIT_NAME):
            self.assertIn(f"[{ss.SHADOW_UNIT_CHARS}]", rx.pattern)
        for rx in (ss.KILL_SWITCH_UNIT, ss.MIRROR_STOP_UNIT_NAME):
            self.assertIn(f"[{ss.SHADOW_STOP_UNIT_CHARS}]", rx.pattern)
        self.assertNotIn("A-Z", ss.SHADOW_UNIT_NAME.pattern)
        self.assertNotIn("_", ss.SHADOW_UNIT_NAME.pattern)
        import random
        rng = random.Random(7)
        alphabet = "abcXYZ019_.-"
        for _ in range(3000):
            name = "rk-shadow-mirror" + "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 6))) + ".service"
            if ss.SHADOW_UNIT_NAME.match(name):  # every rendered name is stoppable by every teardown path
                self.assertTrue(ss.KILL_SWITCH_UNIT.match(name), name)
                self.assertTrue(ss.MIRROR_STOP_UNIT_NAME.match(name), name)
            if ss.MIRROR_STOP_UNIT_NAME.match(name):
                self.assertTrue(ss.KILL_SWITCH_UNIT.match(name), name)
            vname = "rk-shadow-" + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 6)))
            if ss.VOTER_UNIT_NAME.match(vname):
                self.assertTrue(ss.KILL_SWITCH_UNIT.match(vname + ".service"), vname)

    def test_accepted_names_are_rendered_and_stopped_by_both_kill_switches(self) -> None:
        for name in self.ACCEPTED:
            with self.subTest(name=name):
                rc, out, err = self.run_main(["render-unit", *self.common(), "--mirror-unit", name])
                self.assertEqual(rc, 0, err)
                self.assertTrue(self.bash_matches(name))
                node = ss.VoterNode("node-1", (), self.whome, os.path.join(self.whome, "rk-shadow", "node-1"), {})
                self.assertIn(name, ss.kill_switch_units(node, name))
                # the watchdog's stop filter stops it when the user manager lists it
                self.units = {name: "active", "rk-shadow-watchdog.timer": "active"}
                self.wd_calls.clear()
                for f in os.listdir(self.wdir) if os.path.isdir(self.wdir) else []:
                    os.unlink(os.path.join(self.wdir, f))
                self.tick()
                self.assertIn(name, self.stops())
                self.assertEqual(self.units[name], "inactive")

    def test_render_only_rejected_names_still_torn_down(self) -> None:
        for name in self.RENDER_ONLY_REJECTED:
            with self.subTest(name=name):
                self.assertFalse(ss.SHADOW_UNIT_NAME.match(name))
                rc, _, _ = self.run_main(["render-unit", *self.common(), "--mirror-unit", name])
                self.assertEqual(rc, 2, "never rendered")
                for cmd in (["check-health", *self.health_common()],
                            ["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state, "--dry-run"],
                            ["kill-switch"]):
                    self.assertEqual(ss.parse_args([*cmd, "--mirror-unit", name]).mirror_unit, name)
                self.assertTrue(self.bash_matches(name))
                self.assertTrue(ss.KILL_SWITCH_UNIT.match(name))

    def test_rejected_names_refused_at_config_validation(self) -> None:
        for name in self.REJECTED:
            with self.subTest(name=name):
                self.assertFalse(ss.SHADOW_UNIT_NAME.match(name))
                self.assertFalse(ss.MIRROR_STOP_UNIT_NAME.match(name))
                for cmd in (["render-unit", *self.common()], ["check-health", *self.health_common()],
                            ["rollback", "--target-kubeconfig", self.tgt_kc, "--state-dir", self.state, "--dry-run"],
                            ["kill-switch"]):
                    with self.assertRaises(ss.SoakError):
                        ss.parse_args([*cmd, "--mirror-unit", name])
                rc, _, _ = self.run_main(["render-unit", *self.common(), "--mirror-unit", name])
                self.assertEqual(rc, 2)
        with self.assertRaises(ss.SoakError):
            ss.parse_args(["watchdog-tick", "--voter-unit", "rk-shadow-Node_1.service"])
        self.assertEqual(self.wd_calls, [])


# ---------------------------------------------------------------------------
# Astra R8 P1 blockers (shadow soak #3)
# ---------------------------------------------------------------------------

#: Pin the commit that introduced the loopback registry help in the HA CLI.
HA_CLI_COMMIT = "543b6d78a6ca727bf8d0c718cfc1a5277e352b80"
USAGE_OPEN = 'pub const USAGE: &str = "\\\n'


def usage_from_cli_rs(src: str) -> str:
    start = src.index(USAGE_OPEN) + len(USAGE_OPEN)
    return src[start:src.index('";\n', start)]


MERGED_SERVER_HELP = read(os.path.join(FIXTURES, "rustkube-server-ha-merged-usage.txt"))


class R8HaUsageFixtureTests(unittest.TestCase):
    """R8 P1 #1: the fixture IS the merged rustkube-server-ha USAGE."""

    def shipped_cli_rs(self) -> str:
        try:
            repo = os.environ.get("SHADOW_SOAK_REPO") or REPO  # mutation copies point back at the real repo
            proc = subprocess.run(["git", "-C", repo, "show", f"{HA_CLI_COMMIT}:crates/rustkube-server-single/src/cli.rs"],
                                  capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.skipTest(f"git unavailable: {exc}")
        if proc.returncode != 0:
            self.skipTest(f"{HA_CLI_COMMIT} not in this object store")
        return proc.stdout

    def test_fixture_is_byte_identical_to_the_merged_ha_usage(self) -> None:
        usage = usage_from_cli_rs(self.shipped_cli_rs())
        self.assertIn("--ha-cluster", usage)
        self.assertEqual(len(usage.splitlines()), 256)
        self.assertEqual(MERGED_SERVER_HELP, usage)
        self.assertEqual(set(ss.VOTER_REQUIRED_SERVER_FLAGS) - ss.parse_usage_flags(usage), set())

    def test_r7_gate_logic_passes_on_the_merged_source(self) -> None:
        # the R7HaVoterCliTests gate, fed the merged commit's cli.rs instead of this branch's
        src = self.shipped_cli_rs()
        start = src.index('pub const USAGE: &str = "\\\n') + len('pub const USAGE: &str = "\\\n')
        self.assertEqual(src[start:src.index('";\n', start)], MERGED_SERVER_HELP)


class R8IsActiveExit4Tests(VoterHelpers):
    """R8 P1 #2 (Python): systemd 262 `is-active <absent>` = `inactive` + exit 4
    is proof of stopped - only while the user manager answers."""

    def test_semantics_and_manager_probe(self) -> None:
        self.assertTrue(ss.confirmed_inactive(4, "inactive\n"))
        self.assertTrue(ss.confirmed_inactive(4, "failed\n"))
        self.assertFalse(ss.confirmed_inactive(1, "inactive\n"))
        node = self.plan().nodes[1]
        self.assertEqual(ss.user_manager_argv(node), [*REMOTE[2], "systemctl --user show-environment"])

    def test_absent_units_exit_4_let_kill_switch_finish_and_purge(self) -> None:
        dirs = {1: os.path.join(self.home, "rk-shadow", "node-1"), 2: os.path.join(self.rhomes[2], "rk-shadow", "node-2")}
        for d in dirs.values():
            self._file(os.path.relpath(os.path.join(d, "store", "wal"), self.tmp), "data")
        rc, doc, err = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        inactive = [s for s in doc["steps"] if ":inactive:" in s["name"]]
        self.assertTrue(inactive and all(s["ok"] and "exited 4" in s["detail"] for s in inactive), inactive)
        for d in dirs.values():
            self.assertFalse(os.path.exists(d))

    def test_exit_4_from_an_unreachable_manager_fails_closed(self) -> None:
        d = os.path.join(self.rhomes[2], "rk-shadow", "node-2")
        self._file(os.path.relpath(os.path.join(d, "store", "wal"), self.tmp), "data")
        self.hosts[tuple(REMOTE[2])]["showenv_fail"] = True
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 1)
        bad = {s["name"] for s in doc["steps"] if not s["ok"]}
        self.assertIn("node-2:purge", bad)
        self.assertIn("node-2:inactive:rk-shadow-node-2.service", bad)
        self.assertTrue(os.path.isdir(d), "data kept")
        for rc4 in (1, 2, 5):
            with self.subTest(exit=rc4):
                self.hosts[tuple(REMOTE[2])].update(showenv_fail=False, absent_rc=rc4)
                rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
                self.assertEqual(rc, 1)
                self.assertTrue(os.path.isdir(d))


class R8WatchdogExit4Tests(WatchdogHelpers):
    """R8 P1 #2 (watchdog): absent mirror / unloaded transient voters exit 4
    and no longer keep the watchdog retrying forever."""

    def test_trip_with_absent_units_finishes_and_drops_own_timer(self) -> None:
        self.arm()
        self.units = {"rk-shadow-node-1.service": "active", "rk-shadow-watchdog.timer": "active",
                      "rk-shadow-watchdog.service": "active"}  # mirror + health units never loaded
        self.nrestarts = 3
        rc, doc = self.tick()
        self.assertEqual(rc, 1)
        self.assertTrue(doc["all_stopped"], doc)
        self.assertEqual(self.units["rk-shadow-watchdog.timer"], "inactive")
        self.assertEqual(self.stops()[-1], "rk-shadow-watchdog.timer")
        self.assertIn(["systemctl", "--user", "show-environment"], self.wd_calls)

    def test_exit_4_with_manager_unreachable_keeps_timer(self) -> None:
        self.arm()
        self.units = {"rk-shadow-node-1.service": "active", "rk-shadow-watchdog.timer": "active"}
        self.nrestarts = 3
        self.manager_down = True
        rc, doc = self.tick()
        self.assertEqual(rc, 1)
        self.assertEqual((doc["all_stopped"], doc["watchdog_timer_kept"]), (False, True))
        self.assertEqual(self.units["rk-shadow-watchdog.timer"], "active")
        self.assertNotIn("rk-shadow-watchdog.timer", self.stops())
        self.manager_down, self.absent_rc = False, 1  # exit 1 is never proof either
        self.wd_calls.clear()
        rc, doc = self.tick()
        self.assertEqual(self.units["rk-shadow-watchdog.timer"], "active")


class R8KillSwitchShellExit4Tests(KillSwitchShellTests):
    """R8 P1 #2 (`kill-switch.sh`): exit 4 + inactive = stopped when the user
    manager answers; exit 1 / unreachable manager still fail closed."""

    def test_absent_units_exit_4_purge(self) -> None:
        rc, out, calls = self.run_ks("--purge-data", "node-1",
                                     ABSENT="rk-shadow-node-1.service rk-shadow-mirror.service rk-shadow-soak-health.timer")
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.home, "rk-shadow", "node-1")))
        self.assertIn("systemctl --user show-environment", calls)

    def test_exit_4_unreachable_manager_or_exit_1_fail_closed(self) -> None:
        absent = "rk-shadow-node-1.service rk-shadow-mirror.service rk-shadow-soak-health.timer"
        for env_over in ({"SHOWENV_FAIL": "1"}, {"ABSENT_RC": "1"}, {"ABSENT_RC": "2"}):
            with self.subTest(env=env_over):
                rc, out, calls = self.run_ks("--purge-data", "node-1", ABSENT=absent, **env_over)
                self.assertEqual(rc, 1, out)
                self.assertIn("refusing --purge-data", out)
                self.assertTrue(os.path.isdir(os.path.join(self.home, "rk-shadow", "node-1", "store")))


class R8VoterStartupVerificationTests(VoterHelpers):
    """R8 P1 #3 (+ R9 #1/#2): `systemd-run` exit 0 only means the unit was
    ACCEPTED: after ALL voters are launched the whole set must come up
    (active + API port listening, stable) or every launched voter is rolled
    back and deploy fails."""

    def test_healthy_deploy_proves_every_voter_up(self) -> None:
        rc, doc, err = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        ups = {s["name"]: s for s in doc["steps"] if s["name"].endswith(":startup")}
        self.assertEqual(set(ups), {"node-1:startup", "node-2:startup", "node-3:startup", "voters:startup"})
        self.assertTrue(all(s["ok"] and "listening" in s["detail"] for s in ups.values()), ups)
        gates = [s for s in doc["steps"] if s["name"].endswith(":stagger_gate")]
        self.assertEqual([g["name"] for g in gates], ["node-1:stagger_gate", "node-2:stagger_gate",
                                                      "node-3:stagger_gate", "voters:stagger_gate"])
        self.assertTrue(all(g["ok"] for g in gates), gates)

    def test_voter_exiting_during_init_rolls_back_all_and_fails(self) -> None:
        self.hosts[tuple(REMOTE[2])]["dead.service"] = True  # systemd-run 0, then e.g. missing PKI
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertFalse(doc["ok"])
        # staggered: the gate before node-3 sees node-2 gone and never launches node-3
        step = {s["name"]: s for s in doc["steps"]}["node-3:stagger_gate"]
        self.assertFalse(step["ok"])
        self.assertIn("node-2 failed", step["detail"])
        self.assertIn("exited during startup", step["detail"])
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1", "rk-shadow-node-2"])
        self.assertEqual(self.running_voters(), [])
        self.assertEqual(len(self.launches()), 2, "no voter is launched after one failed")

    def test_voter_dying_after_first_poll_is_caught(self) -> None:
        self.hosts[tuple(REMOTE[3])]["dies_after_poll"] = {"rk-shadow-node-3.service": 1}
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        step = {s["name"]: s for s in doc["steps"]}["voters:stagger_gate"]
        self.assertFalse(step["ok"])
        self.assertIn("node-3 failed", step["detail"])
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1", "rk-shadow-node-2", "rk-shadow-node-3"])
        self.assertEqual(self.running_voters(), [])

    def test_active_but_never_listening_times_out_bounded(self) -> None:
        self.hosts[()]["no_listen"] = True
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        # with 2 voters launched both must listen: node-1 never does, the gate is bounded
        step = {s["name"]: s for s in doc["steps"]}["node-3:stagger_gate"]
        self.assertIn(f"gate not met within {ss.STAGGER_DEFAULT_MAX_WAIT_SECS}s", step["detail"])
        self.assertIn("rk-shadow-node-1.service active but", step["detail"])
        self.assertLessEqual(sum(self.w.slept), ss.STAGGER_MIN_SECS + ss.STAGGER_DEFAULT_MAX_WAIT_SECS
                             + 2 * ss.STAGGER_DEFAULT_POLL_SECS, "bounded")
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1", "rk-shadow-node-2"])
        self.assertEqual(self.running_voters(), [])

    def test_unprovable_state_fails_closed(self) -> None:
        orig = self.voter_run

        def flaky(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:1] == ["ssh"] and "is-active -- rk-shadow-node-2.service" in argv[-1] \
                    and self.hosts[tuple(REMOTE[2])]["units"].get("rk-shadow-node-2.service") == "active":
                return 1, "", "Failed to connect to bus"
            return orig(argv, timeout)
        self.w.run = flaky  # type: ignore[method-assign]
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertIn("unprovable", {s["name"]: s for s in doc["steps"]}["node-3:stagger_gate"]["detail"])
        self.assertEqual(doc["rolled_back"][:1], ["rk-shadow-node-1"])
        self.assertNotIn("rk-shadow-node-1.service", self.running_voters())


class R8PurgeDirFdTests(Base):
    """R8 P1 #4: the ONE TOCTOU-free remover (O_NOFOLLOW dir fds walked from
    `/`, unlink/rmdir by dir_fd) used by the Python purge AND kill-switch.sh."""

    def setUp(self) -> None:
        super().setUp()
        self.h = os.path.realpath(os.path.join(self.tmp, "phome"))
        for d in ("rk-shadow/n1/store/sub", "rk-shadow/n2/store"):
            os.makedirs(os.path.join(self.h, d))
        self._w(os.path.join(self.h, "rk-shadow/n1/store/sub/wal"), "x")
        self._w(os.path.join(self.h, "rk-shadow/n2/store/wal"), "keep")
        self.outside = os.path.join(self.tmp, "outside")
        os.makedirs(os.path.join(self.outside, "n1", "deep"))
        self.canary = os.path.join(self.outside, "n1", "canary")
        self._w(self.canary, "precious")
        self._w(os.path.join(self.outside, "n1", "deep", "c2"), "precious")

    @staticmethod
    def _w(path: str, text: str) -> None:
        with open(path, "w") as fh:
            fh.write(text)

    def assert_outside_intact(self) -> None:
        self.assertEqual(read(self.canary), "precious")
        self.assertEqual(read(os.path.join(self.outside, "n1", "deep", "c2")), "precious")
        self.assertEqual(read(os.path.join(self.h, "rk-shadow/n2/store/wal")), "keep")

    def test_legitimate_tree_is_removed(self) -> None:
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual(rc, 0, detail)
        self.assertFalse(os.path.lexists(os.path.join(self.h, "rk-shadow", "n1")))
        self.assert_outside_intact()
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual((rc, "nothing to purge" in detail), (0, True))

    def test_symlinked_ancestor_swapped_after_validation_is_refused(self) -> None:
        target = os.path.join(self.h, "rk-shadow", "n1")
        self.assertEqual(ss.purge_plan(self.h, self.h, target), (target, ""), "validated while genuine")
        os.rename(os.path.join(self.h, "rk-shadow"), os.path.join(self.tmp, "moved"))
        os.symlink(self.outside, os.path.join(self.h, "rk-shadow"))  # the race: swapped in after validation
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual(rc, 1, detail)
        self.assertIn("symlink", detail)
        self.assert_outside_intact_after_swap()

    def assert_outside_intact_after_swap(self) -> None:
        self.assertEqual(read(self.canary), "precious")
        self.assertEqual(read(os.path.join(self.outside, "n1", "deep", "c2")), "precious")

    def test_swap_between_validation_and_delete_inside_purge_is_refused(self) -> None:
        # the real race: purge() validates (purge_plan), then an attacker swaps
        # rk-shadow for a symlink BEFORE the deletion runs
        target = os.path.join(self.h, "rk-shadow", "n1")
        orig = ss._HOST["purge_plan"]

        def plan_then_swap(live_home: str, home: str, tgt: str) -> Any:
            res = orig(live_home, home, tgt)
            os.rename(os.path.join(self.h, "rk-shadow"), os.path.join(self.tmp, "moved"))
            os.symlink(self.outside, os.path.join(self.h, "rk-shadow"))
            return res
        ss._HOST["purge_plan"] = plan_then_swap
        try:
            rc, detail = ss._HOST["purge"](self.h, self.h, target)
        finally:
            ss._HOST["purge_plan"] = orig
        self.assertEqual(rc, 1, detail)
        self.assertIn("symlink", detail)
        self.assert_outside_intact_after_swap()
        self.assertTrue(os.path.isdir(os.path.join(self.tmp, "moved", "n1", "store", "sub")))

    def test_symlinked_home_component_is_refused(self) -> None:
        link_home = os.path.join(self.tmp, "home-link")
        os.symlink(self.h, link_home)
        rc, detail = ss.purge_tree_nofollow(link_home, ["rk-shadow", "n1"])
        self.assertEqual(rc, 1, detail)
        self.assertTrue(os.path.isdir(os.path.join(self.h, "rk-shadow", "n1", "store")))

    def test_symlinked_leaf_is_refused_not_followed(self) -> None:
        shutil.rmtree(os.path.join(self.h, "rk-shadow", "n1"))
        os.symlink(os.path.join(self.outside, "n1"), os.path.join(self.h, "rk-shadow", "n1"))
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual(rc, 1, detail)
        self.assertTrue(os.path.islink(os.path.join(self.h, "rk-shadow", "n1")))
        self.assert_outside_intact()

    def test_symlinks_inside_the_tree_are_unlinked_not_followed(self) -> None:
        store = os.path.join(self.h, "rk-shadow", "n1", "store")
        os.symlink(os.path.join(self.outside, "n1"), os.path.join(store, "dir-link"))
        os.symlink(self.canary, os.path.join(store, "sub", "file-link"))
        os.symlink("/", os.path.join(store, "root-link"))
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual(rc, 0, detail)
        self.assertFalse(os.path.lexists(os.path.join(self.h, "rk-shadow", "n1")))
        self.assert_outside_intact()
        self.assertTrue(os.path.isdir("/") and os.listdir(self.outside))

    def test_refuses_anything_not_strictly_inside_rk_shadow(self) -> None:
        for rel in (["rk-shadow"], ["other", "n1"], ["rk-shadow", ".."], ["rk-shadow", "..", "x"], ["rk-shadow", ""],
                    ["rk-shadow", "a/b"]):
            with self.subTest(rel=rel):
                self.assertEqual(ss.purge_tree_nofollow(self.h, rel)[0], 1)
        self.assertEqual(ss.purge_tree_nofollow("/", ["rk-shadow", "n1"])[0], 1)
        self.assertTrue(os.path.isdir(os.path.join(self.h, "rk-shadow", "n1", "store")))

    def test_full_purge_entry_and_cli(self) -> None:
        target = os.path.join(self.h, "rk-shadow", "n1")
        os.symlink(os.path.join(self.outside, "n1"), os.path.join(target, "store", "link"))
        proc = subprocess.run([sys.executable, "-I", "-c", ss.HOST_HELPERS_PY, "purge", self.h, target],
                              capture_output=True, text=True, env={"HOME": self.h}, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["ok"], True)
        self.assertFalse(os.path.lexists(target))
        self.assert_outside_intact()

    def test_no_pathname_rm_anywhere(self) -> None:
        for src in (ss.HOST_HELPERS_PY, ss.PURGE_HELPER_PY):
            self.assertNotIn('"rm"', src)
            self.assertNotIn("subprocess", src)
            self.assertIn("O_NOFOLLOW", src)
        self.assertIn(ss.PURGE_HELPER_PY, ss.HOST_HELPERS_PY)

    def test_kill_switch_sh_embeds_the_identical_remover(self) -> None:
        text = read(os.path.join(HERE, "kill-switch.sh"))
        opener = "IFS= read -r -d '' purge_py <<'PURGE_HELPER_PY' || true\n"
        start = text.index(opener) + len(opener)
        body = text[start:text.index("\nPURGE_HELPER_PY\n", start)]
        self.assertEqual(body, ss.PURGE_HELPER_PY.strip("\n"))
        self.assertIn('python3 -I -c "${purge_py}"', text)


class R8KillSwitchShellDirFdTests(KillSwitchShellTests):
    """R8 P1 #4 (`kill-switch.sh --purge-data`): the embedded dir_fd remover."""

    def test_symlinks_inside_tree_unlinked_outside_untouched(self) -> None:
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        canary = os.path.join(outside, "canary")
        with open(canary, "w") as fh:
            fh.write("precious")
        store = os.path.join(self.home, "rk-shadow", "node-1", "store")
        os.symlink(outside, os.path.join(store, "dir-link"))
        os.symlink(canary, os.path.join(store, "file-link"))
        rc, out, calls = self.run_ks("--purge-data", "node-1")
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.lexists(os.path.join(self.home, "rk-shadow", "node-1")))
        self.assertEqual(read(canary), "precious")
        self.assertTrue(os.path.isdir(os.path.join(self.home, "rk-shadow", "node-2", "store")))
        self.assertFalse([c for c in calls if c.startswith("rm ")])

    def test_symlinked_leaf_refused(self) -> None:
        shutil.rmtree(os.path.join(self.home, "rk-shadow", "node-1"))
        os.symlink(os.path.join(self.home, "keep"), os.path.join(self.home, "rk-shadow", "node-1"))
        with open(os.path.join(self.home, "keep", "canary"), "w") as fh:
            fh.write("precious")
        rc, out, _ = self.run_ks("--purge-data", "node-1")
        self.assertEqual(rc, 1, out)
        self.assertIn("refused", out)
        self.assertEqual(read(os.path.join(self.home, "keep", "canary")), "precious")


class R8SnapshotCmdNodeScopeTests(VoterHelpers):
    """R8 P1 #5: a `cmd` probe is node-scoped like `api`: node_name required,
    distinct per voter, only `spec.nodeName == node_name` items count."""

    CMD = ["kubectl", "get", "etcdsnapshotfiles", "-o", "json"]

    def test_cmd_without_node_name_rejected(self) -> None:
        self.assertIn("needs node_name", ss.snapshot_spec_problem({"kind": "cmd", "argv": self.CMD}))
        self.assertEqual(ss.snapshot_spec_problem({"kind": "cmd", "argv": self.CMD, "node_name": "k3s-3"}), "")
        cfg = self.voters()
        cfg["nodes"][2]["k3s_snapshot"] = {"kind": "cmd", "argv": self.CMD}
        with self.assertRaises(ss.SoakError):
            ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        # a node that bypassed config validation never runs the probe
        node = ss.VoterNode("node-3", (), "/home/op", "/home/op/rk-shadow/node-3", {"kind": "cmd", "argv": self.CMD})
        ran: list[list[str]] = []
        env = self.w.env()
        env.run = lambda a, t: ran.append(a) or (0, "[]", "")
        entries, err = ss.snapshot_entries(env, argparse_ns(), node)
        self.assertIsNone(entries)
        self.assertIn("needs node_name", err)
        self.assertEqual(ran, [])

    def test_node_names_must_be_distinct(self) -> None:
        cfg = self.voters()
        for n in (1, 2, 3):
            cfg["nodes"][n - 1]["k3s_snapshot"] = {"kind": "cmd", "argv": self.CMD, "node_name": "k3s-1"}
        with self.assertRaises(ss.SoakError) as cm:
            ss.parse_voter_plan(cfg, ss.DEFAULT_STATUS_ADDR)
        self.assertIn("distinct", str(cm.exception))

    def test_one_nodes_fresh_snapshot_never_passes_the_others(self) -> None:
        cfg = self.voters()
        for n in (1, 2, 3):
            cfg["nodes"][n - 1]["k3s_snapshot"] = {"kind": "cmd", "argv": self.CMD, "node_name": f"k3s-{n}"}
        self.probe_out = (0, json.dumps({"items": [snapshot_item("k3s-1", self.w.now - 60)]}), "")
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(rc, 1)
        snap = {c["name"]: c for c in doc["checks"] if c["name"].endswith(":k3s_snapshot_fresh")}
        self.assertTrue(snap["node-1:k3s_snapshot_fresh"]["ok"])
        self.assertFalse(snap["node-2:k3s_snapshot_fresh"]["ok"])
        self.assertFalse(snap["node-3:k3s_snapshot_fresh"]["ok"])
        self.probe_out = (0, json.dumps({"items": [snapshot_item(f"k3s-{n}", self.w.now - 60) for n in (1, 2, 3)]}), "")
        rc, doc, _ = self.voter_cmd("voter-preflight", voters=cfg)
        self.assertEqual(rc, 0, self.failed(doc))


class R8WideTeardownMatchTests(WatchdogHelpers):
    """R8 P1 #6: an EXISTING `rk-shadow-mirror-A_B.service` (R7-era name the
    strict renderer now refuses) is discovered and stopped by the watchdog
    trip, mirror rollback, Python kill-switch and kill-switch.sh."""

    LEGACY = "rk-shadow-mirror-A_B.service"

    def test_renderer_stays_strict(self) -> None:
        self.assertFalse(ss.SHADOW_UNIT_NAME.match(self.LEGACY))
        rc, _, _ = self.run_main(["render-unit", *self.common(), "--mirror-unit", self.LEGACY])
        self.assertEqual(rc, 2)
        self.assertTrue(ss.KILL_SWITCH_UNIT.match(self.LEGACY))
        self.assertTrue(ss.MIRROR_STOP_UNIT_NAME.match(self.LEGACY))

    def test_watchdog_trip_stops_legacy_mirror(self) -> None:
        self.arm()
        self.units[self.LEGACY] = "active"
        self.nrestarts = 3
        rc, doc = self.tick()
        self.assertEqual(rc, 1)
        self.assertIn(self.LEGACY, self.stops())
        self.assertEqual(self.units[self.LEGACY], "inactive")
        self.assertTrue(doc["all_stopped"])

    def test_kill_switch_sh_stops_legacy_mirror(self) -> None:
        ks = KillSwitchShellTests("test_bash_syntax_and_static_guards")
        ks.setUp()
        try:
            rc, out, calls = ks.run_ks("node-1", EXTRA_UNITS=self.LEGACY)
            self.assertEqual(rc, 0, out)
            self.assertIn(f"systemctl --user stop -- {self.LEGACY}", calls)
            self.assertIn(f"stopped {self.LEGACY}", out)
        finally:
            ks.doCleanups()


class R8LegacyMirrorRollbackTests(RollbackHelpers):
    LEGACY = "rk-shadow-mirror-A_B.service"

    def test_rollback_stops_legacy_mirror(self) -> None:
        self.install_unit(read(self.unit_file), self.LEGACY)
        self.w.unit["Id"] = self.LEGACY  # what systemd reports for the loaded legacy unit
        rc, rep = self.rollback("--mirror-unit", self.LEGACY)
        self.assertEqual(rc, 0, json.dumps(rep["steps"], indent=1))
        stop = [c for c in self.w.calls if c[0] == "systemctl" and "stop" in c]
        self.assertEqual(stop, [["systemctl", "stop", self.LEGACY]])


class R8LegacyMirrorKillSwitchTests(VoterHelpers):
    LEGACY = "rk-shadow-mirror-A_B.service"

    def test_python_kill_switch_discovers_and_stops_legacy_mirror(self) -> None:
        for prefix in self.hosts:
            self.hosts[prefix]["units"][self.LEGACY] = "active"
        rc, doc, err = self.voter_cmd("kill-switch")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        for prefix in self.hosts:
            self.assertEqual(self.hosts[prefix]["units"][self.LEGACY], "inactive")
        self.assertEqual(doc["discovered"], {f"node-{n}": [self.LEGACY] for n in (1, 2, 3)})
        stops = [a[4] for p, a in self.voter_calls if a[:3] == ["systemctl", "--user", "stop"] and p == ()]
        self.assertLess(stops.index(self.LEGACY), stops.index("rk-shadow-watchdog.timer"), "watchdog timer last")

    def test_discovery_failure_refuses_purge(self) -> None:
        d = os.path.join(self.rhomes[2], "rk-shadow", "node-2")
        self._file(os.path.relpath(os.path.join(d, "store", "wal"), self.tmp), "data")
        self.hosts[tuple(REMOTE[2])]["list_rc"] = 1
        rc, doc, _ = self.voter_cmd("kill-switch", "--purge-data")
        self.assertEqual(rc, 1)
        bad = {s["name"] for s in doc["steps"] if not s["ok"]}
        self.assertEqual(bad, {"node-2:list-units", "node-2:purge"})
        self.assertTrue(os.path.isdir(d))



# == Astra R9 blockers ======================================================


class StaggeredVoterDeployTests(VoterHelpers):
    """User decision 2026-12-08: voters start ONE at a time >= 5 min apart,
    each only after 2 min with no K3s etcd `took` >= 1 s on ANY host; a slow
    K3s apply during the deploy aborts it (every launched voter stopped)."""

    SLOW_FSYNC = ('Dec 08 07:32:16 node-a k3s[1234]: {"level":"warn","ts":"2026-12-08T07:32:16.4Z",'
                  '"caller":"wal/wal.go:848","msg":"slow fdatasync","took":"1.4s","expected-duration":"1s"}\n')
    SLOW_APPLY = ('Dec 08 07:32:17 node-a k3s[1234]: {"level":"warn","ts":"2026-12-07T10:00:02.000Z","caller":"txn/util.go:93","msg":"apply '
                  'request took too long","took":"1.250s","expected-duration":"100ms"}\n')

    def test_voters_start_one_at_a_time_after_quiet_windows(self) -> None:
        rc, doc, err = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        self.assertEqual([u for u, _ in self.launch_times], ["rk-shadow-node-1", "rk-shadow-node-2",
                                                             "rk-shadow-node-3"])
        times = [t for _, t in self.launch_times]
        self.assertTrue(all(b - a >= ss.STAGGER_MIN_SECS for a, b in zip(times, times[1:])), times)
        names = [st["name"] for st in doc["steps"]]
        for n in (1, 2, 3):  # gate -> arm -> watchdog timer -> voter, per host, in order
            seq = [f"node-{n}:stagger_gate", f"node-{n}:watchdog_arm", f"node-{n}:watchdog_timer",
                   f"node-{n}:launch"]
            self.assertEqual([names.index(x) for x in seq], sorted(names.index(x) for x in seq))
        self.assertLess(names.index("node-1:launch"), names.index("node-2:stagger_gate"))
        self.assertLess(names.index("node-3:launch"), names.index("voters:stagger_gate"))
        self.assertLess(names.index("voters:stagger_gate"), names.index("voters:startup"))
        # the end of deploy (= the mirror start) also waits >= stagger after the last voter
        self.assertGreaterEqual(self.w.now - times[-1], ss.STAGGER_MIN_SECS)
        # every gate read EVERY host's K3s journal over the quiet window
        reads = [p for p, a in self.voter_calls if a == ss.k3s_journal_argv(ss.STAGGER_MIN_QUIET_SECS)]
        self.assertEqual({p for p in reads}, set(self.hosts))

    def test_slow_k3s_on_any_host_delays_the_next_voter(self) -> None:
        quiet_at: list[float] = []

        def journal(secs: int, now: float) -> str:
            if not self.launch_times:
                return "-- No entries --\n"
            if not quiet_at:
                quiet_at.append(self.launch_times[0][1] + 900)
            return self.SLOW_FSYNC if now < quiet_at[0] else "-- No entries --\n"
        self.hosts[tuple(REMOTE[3])]["k3s_journal"] = journal  # node-3's host, before node-3 runs
        rc, doc, err = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        t1, t2 = self.launch_times[0][1], self.launch_times[1][1]
        self.assertGreaterEqual(t2, quiet_at[0], "voter 2 started while a K3s host logged a >= 1 s sync")
        self.assertGreater(t2 - t1, ss.STAGGER_MIN_SECS)

    def test_slow_apply_during_deploy_aborts_and_rolls_back(self) -> None:
        def journal(secs: int, now: float) -> str:
            return self.SLOW_APPLY if self.launch_times else "-- No entries --\n"
        self.hosts[tuple(REMOTE[2])]["k3s_journal"] = journal
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertFalse(doc["ok"])
        step = {s["name"]: s for s in doc["steps"]}["node-2:stagger_gate"]
        self.assertFalse(step["ok"])
        self.assertIn("ABORT: node-2's K3s logged 1 slow apply(s)", step["detail"])
        self.assertEqual([u for u, _ in self.launch_times], ["rk-shadow-node-1"])
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1"])
        self.assertEqual(self.running_voters(), [])

    def test_slow_apply_before_the_first_voter_only_waits(self) -> None:
        start = self.w.now

        def journal(secs: int, now: float) -> str:  # an older slow apply ages out of the window
            return self.SLOW_APPLY if now < start + 200 else "-- No entries --\n"
        self.hosts[()]["k3s_journal"] = journal
        rc, doc, err = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        self.assertGreaterEqual(self.launch_times[0][1], start + 200)

    def test_never_quiet_aborts_bounded_before_any_voter(self) -> None:
        self.hosts[()]["k3s_journal"] = self.SLOW_FSYNC
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        step = {s["name"]: s for s in doc["steps"]}["node-1:stagger_gate"]
        self.assertIn("gate not met within", step["detail"])
        self.assertIn("node-1: 1 K3s etcd `took` >= 1 s", step["detail"])
        self.assertEqual(self.launch_times, [])
        self.assertLessEqual(sum(self.w.slept), ss.STAGGER_DEFAULT_MAX_WAIT_SECS + ss.STAGGER_DEFAULT_POLL_SECS)

    def test_unreadable_journal_is_never_quiet(self) -> None:
        orig = self.voter_run

        def blind(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:4] == list(ss.K3S_JOURNAL_ARGV_PREFIX):
                return 0, "", "Hint: You are currently not seeing messages from other users and the system."
            return orig(argv, timeout)
        self.w.run = blind  # type: ignore[method-assign]
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertIn("cannot read the system journal",
                      {s["name"]: s for s in doc["steps"]}["node-1:stagger_gate"]["detail"])
        self.assertEqual(self.launch_times, [])

    def test_stagger_floors_are_enforced(self) -> None:
        for extra in (["--stagger-secs", "60"], ["--stagger-quiet-secs", "30"],
                      ["--stagger-max-wait-secs", "100"], ["--stagger-poll-secs", "0"]):
            with self.subTest(extra=extra):
                rc, doc, _ = self.voter_cmd("voter-deploy", *extra)
                self.assertEqual(rc, 1)
                self.assertFalse(self.vchecks(doc)["stagger"]["ok"])
                self.assertEqual(self.launch_times, [])


class MirrorPacingRenderTests(Base):
    """The mirror's first sync is paced (`--source-qps` / `--source-burst`)
    and its unit yields CPU and disk to K3s (Nice / IOSchedulingClass /
    CPUQuota)."""

    def render(self, *extra: str) -> tuple[int, str, str]:
        out = os.path.join(self.tmp, "unit.service")
        rc, stdout, err = self.run_main(["render-unit", "--mirror-bin", "/opt/rk/bin/rk-shadow-mirror",
                                         "--source-kubeconfig", "/etc/rk/src.yaml",
                                         "--target-kubeconfig", "/etc/rk/tgt.yaml", "--state-dir", "/var/lib/rk",
                                         "--run-as-user", "rkshadow", "--out", out, *extra])
        return rc, (read(out) if rc == 0 else stdout), err

    def test_source_qps_floor_is_accepted(self) -> None:
        rc, unit, err = self.render("--source-qps", "0.001")
        self.assertEqual(rc, 0, err)
        self.assertIn("--source-qps 0.001", unit)

    def test_source_rate_flags_reach_the_exec_line_and_wrapper(self) -> None:
        rc, unit, err = self.render("--source-qps", "5", "--source-burst", "10")
        self.assertEqual(rc, 0, err)
        self.assertIn("--source-qps 5.0 --source-burst 10", unit)
        self.assertRegex(unit, r"--source-qps \\\n    5\.0 \\\n    --source-burst \\\n    10")

    def test_unpaced_by_default_and_invalid_rates_refused(self) -> None:
        rc, unit, err = self.render()
        self.assertEqual(rc, 0, err)
        self.assertNotIn("--source-qps", unit)
        for extra in (["--source-burst", "5"], ["--source-qps", "0"], ["--source-qps", "nan"],
                      ["--source-qps", "1", "--source-burst", "0"], ["--source-qps", "20000"],
                      # F-054: below source.rs MIN_SOURCE_QPS (the mirror's pacer
                      # would otherwise panic on an interval past Duration::MAX).
                      ["--source-qps", "1e-20"], ["--source-qps", "5e-324"], ["--source-qps", "0.0009"]):
            with self.subTest(extra=extra):
                rc, _, _ = self.render(*extra)
                self.assertNotEqual(rc, 0)

    def test_unit_yields_cpu_and_io_to_k3s(self) -> None:
        rc, unit, err = self.render()
        self.assertEqual(rc, 0, err)
        for line in ("Nice=10", "IOSchedulingClass=idle", "CPUQuota=100%"):
            self.assertIn(f"\n{line}\n", unit)
        for extra in (["--nice", "-5"], ["--nice", "20"], ["--cpu-quota", "0%"], ["--cpu-quota", "500%"],
                      ["--cpu-quota", "50"], ["--io-scheduling-class", "realtime"]):
            with self.subTest(extra=extra):
                rc, _, _ = self.render(*extra)
                self.assertNotEqual(rc, 0)


class R9FreshQuorumDeployTests(VoterHelpers):
    """R9 #1/#2: an HA voter binds HTTPS only once a quorum runs, so EVERY
    voter is launched before any readiness wait; the WHOLE set is then
    verified (all active + listening, stable) and any voter failing at any
    point rolls back all of them (exit 1, ok=false)."""

    VOTERS = ["rk-shadow-node-1.service", "rk-shadow-node-2.service", "rk-shadow-node-3.service"]

    def voter_launch_idx(self) -> list[int]:
        return [i for i, (_, a) in enumerate(self.voter_calls)
                if a[:1] == ["systemd-run"] and f"--unit={ss.WATCHDOG_UNIT}" not in a]

    def test_fresh_three_voter_deploy_succeeds_with_quorum_gated_https(self) -> None:
        self.quorum_gate = 2
        rc, doc, err = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        self.assertTrue(doc["ok"])
        self.assertEqual(sorted(self.running_voters()), self.VOTERS)
        self.assertEqual(doc["rolled_back"], [])
        launches = self.voter_launch_idx()
        self.assertEqual(len(launches), 3)
        # staggered: voter 1 alone never listens (quorum gate 2) and the gate before
        # voter 2 must NOT wait for it to (that would deadlock); from 2 voters on it does
        steps = {s["name"]: s for s in doc["steps"]}
        self.assertTrue(steps["node-2:stagger_gate"]["ok"])
        self.assertIn("1 voter(s) healthy", steps["node-2:stagger_gate"]["detail"])
        self.assertTrue(steps["voters:startup"]["ok"])

    def test_per_voter_wait_deadlocks_under_the_quorum_gate(self) -> None:
        # the pre-R9 shape: wait for voter 1 alone before launching voter 2
        self.quorum_gate = 2
        plan = self.plan()
        n1 = plan.nodes[0]
        self.hosts[()]["units"][f"{n1.unit}.service"] = "active"
        self.hosts[()]["listen"][f"{n1.unit}.service"] = plan.api_port
        self.hosts[()]["listen_addr"][f"{n1.unit}.service"] = plan.bind_host
        self.hosts[()]["pids"][f"{n1.unit}.service"] = 4242
        ups = ss.verify_voters_started(self.w.env(), plan, [n1])
        self.assertFalse(ups[-1].ok)
        self.assertIn("not proven up", ups[0].detail)
        self.assertEqual(len(self.w.slept), ss.VOTER_STARTUP_POLLS - 1, "bounded")

    def test_voter_dying_after_its_first_poll_rolls_back_every_voter(self) -> None:
        for gate in (0, 2):
            with self.subTest(quorum_gate=gate):
                for h in self.hosts.values():
                    h["units"].clear()
                    h["listen"].clear()
                self.quorum_gate = gate
                # voter 1 passes its first readiness poll, then fails while 2/3 stabilize
                self.hosts[()]["dies_after_poll"] = {"rk-shadow-node-1.service": 1}
                rc, doc, _ = self.voter_cmd("voter-deploy")
                self.assertEqual(rc, 1)
                self.assertFalse(doc["ok"])
                steps = {s["name"]: s for s in doc["steps"]}
                self.assertFalse(steps["node-2:stagger_gate"]["ok"])
                self.assertIn("node-1 failed", steps["node-2:stagger_gate"]["detail"])
                self.assertIn("exited during startup", steps["node-2:stagger_gate"]["detail"])
                self.assertNotIn("voters:startup", steps)
                self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1"])
                self.assertEqual(self.running_voters(), [])

    def test_later_voter_dying_after_set_was_up_once_is_caught(self) -> None:
        # all three up in poll 1, voter 3 gone in poll 2: never ok=true
        self.hosts[tuple(REMOTE[3])]["dies_after_poll"] = {"rk-shadow-node-3.service": 0}
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1", "rk-shadow-node-2", "rk-shadow-node-3"])
        self.assertEqual(self.running_voters(), [])

    def test_launch_failure_rolls_back_before_any_readiness_wait(self) -> None:
        self.hosts[tuple(REMOTE[2])]["fail.service"] = True
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["rolled_back"], ["rk-shadow-node-1", "rk-shadow-node-2"])
        self.assertNotIn("voters:startup", {s["name"] for s in doc["steps"]})
        self.assertEqual(len(self.voter_launch_idx()), 2, "node-3 never launched after node-2's launch failed")
        self.assertEqual(self.running_voters(), [])


class R9PreflightManagerProbeTests(VoterHelpers):
    """R9 #3: `is-active` exit 4 + `inactive` is accepted by voter-preflight
    only while the user manager is PROVEN reachable (show-environment)."""

    def showenv_calls(self) -> list[tuple[str, ...]]:
        return [p for p, a in self.voter_calls if a == ["systemctl", "--user", "show-environment"]]

    def test_exit4_inactive_with_unreachable_manager_fails_preflight(self) -> None:
        self.hosts[tuple(REMOTE[2])]["showenv_fail"] = True
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(rc, 1)
        self.assertFalse(doc["ok"])
        self.assertEqual(self.failed(doc), {"node-2:unit_not_running"})
        self.assertIn("user manager unreachable", self.vchecks(doc)["node-2:unit_not_running"]["detail"])
        self.assertIn(tuple(REMOTE[2]), self.showenv_calls())
        rc, doc, _ = self.voter_cmd("voter-deploy")
        self.assertEqual(rc, 1)
        self.assertEqual(self.launches(), [])

    def test_exit4_inactive_with_reachable_manager_passes(self) -> None:
        rc, doc, err = self.voter_cmd("voter-preflight")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        for n in (1, 2, 3):
            c = self.vchecks(doc)[f"node-{n}:unit_not_running"]
            self.assertTrue(c["ok"])
            self.assertIn("exited 4", c["detail"])
        self.assertEqual(set(self.showenv_calls()), {(), tuple(REMOTE[2]), tuple(REMOTE[3])})

    def test_exit3_also_needs_the_manager(self) -> None:
        self.hosts[()]["absent_rc"] = 3
        self.hosts[()]["showenv_fail"] = True
        rc, doc, _ = self.voter_cmd("voter-preflight")
        self.assertEqual(rc, 1)
        self.assertEqual(self.failed(doc), {"node-1:unit_not_running"})


ESCAPED_UNIT = r"rk-shadow-mirror-qa\x20soak.service"


class R9EscapedUnitNameRuleTests(unittest.TestCase):
    """R9 #4: systemd-escape names (backslash-xHH escapes) are valid units and are
    in the stop class of BOTH kill switches; unsafe characters stay out."""

    def bash_matches(self, name: str) -> bool:
        text = read(os.path.join(HERE, "kill-switch.sh"))
        line = next(ln for ln in text.splitlines() if ln.startswith("unit_re="))
        proc = subprocess.run(["bash", "-c", f'{line}\n[[ $1 =~ $unit_re ]]', "x", name], timeout=30)
        return proc.returncode == 0

    def test_escaped_names_matched_unsafe_refused(self) -> None:
        for name in (ESCAPED_UNIT, r"rk-shadow-a\x2db.timer", r"rk-shadow-node\x2d1.service"):
            with self.subTest(name=name):
                self.assertTrue(ss.KILL_SWITCH_UNIT.match(name))
                self.assertTrue(self.bash_matches(name))
        self.assertTrue(ss.MIRROR_STOP_UNIT_NAME.match(ESCAPED_UNIT))
        for name in ("rk-shadow-a b.service", "rk-shadow-a/b.service", "rk-shadow-a\tb.service",
                     "rk-shadow-a\x00b.service", "rk-shadow-a\x1bb.service", "rk-shadow-a\nb.service",
                     "rk-shadow-a$b.service", "rk-shadow-a'b.service", "rk-shadow-a;b.service", "k3s.service"):
            with self.subTest(name=name):
                self.assertFalse(ss.KILL_SWITCH_UNIT.match(name))
                if "\x00" not in name:
                    self.assertFalse(self.bash_matches(name))

    def test_remote_stop_is_one_quoted_word(self) -> None:
        node = ss.VoterNode("node-2", tuple(REMOTE[2]), "/home/op", "/home/op/rk-shadow/node-2", {})
        argv = ss.user_systemctl(node, "stop", ESCAPED_UNIT)
        self.assertEqual(shlex.split(argv[-1]), ["systemctl", "--user", "stop", "--", ESCAPED_UNIT])


class R9EscapedUnitKillSwitchTests(R8LegacyMirrorKillSwitchTests):
    """R9 #4 (Python kill-switch): the escaped unit is discovered and stopped
    on every host (re-runs the R8 discovery tests with the escaped name)."""

    LEGACY = ESCAPED_UNIT

    def test_escaped_unit_never_left_running(self) -> None:
        for prefix in self.hosts:
            self.hosts[prefix]["units"][ESCAPED_UNIT] = "active"
        rc, doc, err = self.voter_cmd("kill-switch")
        self.assertEqual(rc, 0, json.dumps(doc, indent=1) + err)
        self.assertEqual([h["units"][ESCAPED_UNIT] for h in self.hosts.values()], ["inactive"] * 3)
        remote = [a for p, a in self.voter_calls if p == tuple(REMOTE[2]) and a[:3] == ["systemctl", "--user", "stop"]]
        self.assertIn(["systemctl", "--user", "stop", "--", ESCAPED_UNIT], remote)


class R9EscapedUnitWideTeardownTests(R8WideTeardownMatchTests):
    """R9 #4 (watchdog trip + kill-switch.sh): re-runs the R8 wide-teardown
    tests with the escaped unit name."""

    LEGACY = ESCAPED_UNIT


class R9KillSwitchShellEscapedTests(KillSwitchShellTests):
    """R9 #4 (kill-switch.sh): an escaped unit is read with `IFS= read -r`,
    stopped by its EXACT name and reported, never skipped."""

    def test_escaped_unit_stopped_by_exact_name(self) -> None:
        other = r"rk-shadow-node\x2d9.timer"
        rc, out, calls = self.run_ks("node-1", EXTRA_UNITS=f"{ESCAPED_UNIT} {other}")
        self.assertEqual(rc, 0, out)
        stops = [c.split(" -- ", 1)[1] for c in calls if c.startswith("systemctl --user stop")]
        self.assertIn(ESCAPED_UNIT, stops)
        self.assertIn(other, stops)
        self.assertIn(f"stopped {ESCAPED_UNIT}", out.splitlines())
        self.assertIn(f"systemctl --user is-active -- {ESCAPED_UNIT}", calls)

    def test_escaped_unit_still_active_fails(self) -> None:
        rc, out, _ = self.run_ks("node-1", EXTRA_UNITS=ESCAPED_UNIT, STILL_ACTIVE="rk-shadow-node-1.service")
        self.assertEqual(rc, 1, out)


def _userns_mount_ok() -> bool:
    if not sys.platform.startswith("linux") or shutil.which("unshare") is None or shutil.which("mount") is None:
        return False
    try:
        proc = subprocess.run(["unshare", "-rm", "true"], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


USERNS_MOUNT = _userns_mount_ok()


class R9PurgeMountTests(R8PurgeDirFdTests):
    """R9 #5: the shared remover never deletes through a mount: the target
    must share its parent's st_dev AND mnt_id (a same-filesystem bind mount
    has the same st_dev), no mount point may lie at/below it
    (/proc/self/mountinfo) and every subdirectory must be on the target's
    own mount (read-only pre-walk BEFORE any unlink). Unreadable mount ids
    / mountinfo refuse."""

    def setUp(self) -> None:
        super().setUp()
        self.target = os.path.join(self.h, "rk-shadow", "n1")
        # many files beside the subtrees: whatever order scandir yields, a
        # remover without the read-only pre-walk unlinks some before it
        # reaches a nested mount
        for i in range(16):
            self._w(os.path.join(self.target, f"f{i:02d}"), "x")
        for i in range(8):
            self._w(os.path.join(self.target, "store", f"g{i:02d}"), "x")

    def tree(self) -> list[tuple[str, tuple[str, ...], tuple[str, ...]]]:
        return [(d, tuple(sorted(ds)), tuple(sorted(fs))) for d, ds, fs in sorted(os.walk(self.target))]

    def patched(self, **over: Any) -> Any:
        saved = {k: ss._HOST[k] for k in over}
        ss._HOST.update(over)
        self.addCleanup(ss._HOST.update, saved)

    def fake_bind(self, path: str) -> None:
        """`path` reports another mount id (a bind mount of the SAME filesystem: same st_dev)."""
        orig = ss._HOST["_fd_mnt_id"]
        st = os.stat(path)

        def mnt_id(fd: int) -> int:
            fst = os.fstat(fd)
            return 999_999 if (fst.st_dev, fst.st_ino) == (st.st_dev, st.st_ino) else orig(fd)
        self.patched(_fd_mnt_id=mnt_id)

    def assert_refused_untouched(self, needle: str) -> None:
        before = self.tree()
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual(rc, 1, detail)
        self.assertIn(needle, detail)
        self.assertEqual(self.tree(), before, "zero files unlinked")
        self.assert_outside_intact()

    def test_real_mount_ids_read_from_fdinfo(self) -> None:
        a = os.open(self.h, os.O_RDONLY | os.O_DIRECTORY)
        b = os.open(self.target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.assertIsInstance(ss._HOST["_fd_mnt_id"](a), int)
            self.assertEqual(ss._HOST["_fd_mnt_id"](a), ss._HOST["_fd_mnt_id"](b))
        finally:
            os.close(a)
            os.close(b)

    def test_bind_mounted_target_same_st_dev_refused(self) -> None:
        self.fake_bind(self.target)
        self.assert_refused_untouched("mnt_id differs from its parent")

    def test_nested_same_fs_bind_mount_refused_before_any_unlink(self) -> None:
        self.fake_bind(os.path.join(self.target, "store", "sub"))
        self.assert_refused_untouched("spans another mount")

    def test_mount_point_below_target_in_mountinfo_refused(self) -> None:
        sub = os.path.join(self.target, "store", "sub").replace(" ", "\\040")
        mi = self._file("mountinfo", f"22 1 0:21 / / rw - ext4 /dev/root rw\n"
                                      f"36 22 0:21 /elsewhere {sub} rw,relatime - ext4 /dev/root rw\n")
        self.patched(_MOUNTINFO=mi)
        self.assert_refused_untouched("mount point(s) at or below")

    def test_mountinfo_octal_escapes_parsed(self) -> None:
        pts = ss._HOST["_mount_points"](b"1 0 0:1 / / rw - x y rw\n"
                                        b"2 1 0:1 / /a\\040b\\011c\\134d\\012e rw - x y rw\n\n")
        self.assertEqual(pts, ["/", "/a b\tc\\d\ne"])

    def test_unreadable_mount_id_fails_closed(self) -> None:
        self.patched(_FDINFO=os.path.join(self.tmp, "no-such-fdinfo", "%d"))
        self.assert_refused_untouched("cannot read the mount id")

    def test_unreadable_mountinfo_fails_closed(self) -> None:
        self.patched(_MOUNTINFO=os.path.join(self.tmp, "no-such-mountinfo"))
        self.assert_refused_untouched("cannot read")

    def run_in_mount_ns(self, setup: str, src: str = "") -> subprocess.CompletedProcess[str]:
        # real bind / tmpfs mounts in a private user+mount namespace, then the
        # shipped helper exactly as a voter host runs it
        script = setup + ' && exec "$1" -I -c "$2" purge "$3" "$4"'
        return subprocess.run(["unshare", "-rm", "sh", "-c", script, "sh", sys.executable, src or ss.HOST_HELPERS_PY,
                               self.h, self.target],
                              capture_output=True, text=True, timeout=60,
                              env={"HOME": self.h, "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                   "SRC": os.path.join(self.outside, "n1"), "T": self.target,
                                   "NESTED": os.path.join(self.target, "store", "sub")})

    @unittest.skipUnless(USERNS_MOUNT, "needs unprivileged user+mount namespaces (unshare -rm)")
    def test_real_bind_mounted_target_refused(self) -> None:
        before = self.tree()
        proc = self.run_in_mount_ns('mount --bind "$SRC" "$T"')
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("mnt_id differs", json.loads(proc.stdout)["detail"])
        self.assert_outside_intact()
        self.assertEqual(self.tree(), before)

    @unittest.skipUnless(USERNS_MOUNT, "needs unprivileged user+mount namespaces (unshare -rm)")
    def test_real_nested_bind_mount_refused(self) -> None:
        before = self.tree()
        proc = self.run_in_mount_ns('mount --bind "$SRC" "$NESTED"')
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("at or below", json.loads(proc.stdout)["detail"])
        # the mnt_id pre-walk alone (mountinfo check removed) refuses too
        src = ss.HOST_HELPERS_PY.replace("        mounted = _mounts_at_or_below(target)\n", "        mounted = []\n")
        self.assertNotEqual(src, ss.HOST_HELPERS_PY)
        proc = self.run_in_mount_ns('mount --bind "$SRC" "$NESTED"', src)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("spans another mount", json.loads(proc.stdout)["detail"])
        self.assert_outside_intact()
        self.assertEqual(self.tree(), before)

    @unittest.skipUnless(USERNS_MOUNT, "needs unprivileged user+mount namespaces (unshare -rm)")
    def test_real_tmpfs_target_refused(self) -> None:
        proc = self.run_in_mount_ns('mount -t tmpfs none "$T"')
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("st_dev differs from its parent", json.loads(proc.stdout)["detail"])
        self.assertTrue(os.path.isfile(os.path.join(self.target, "store", "sub", "wal")))

    @unittest.skipUnless(USERNS_MOUNT, "needs unprivileged user+mount namespaces (unshare -rm)")
    def test_real_namespace_plain_tree_still_purged(self) -> None:
        proc = self.run_in_mount_ns("true")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(os.path.lexists(self.target))
        self.assert_outside_intact()



def _userns_nested_ok() -> bool:
    # a bind mount made as namespace-root, then the script run as an
    # UNPRIVILEGED uid (nested user namespace) so kill-switch.sh's
    # EUID==0 refusal does not fire
    if not USERNS_MOUNT:
        return False
    try:
        proc = subprocess.run(["unshare", "-rm", "unshare", "--user", f"--map-user={os.getuid()}",
                               f"--map-group={os.getgid()}", "sh", "-c", "test \"$(id -u)\" != 0"],
                              capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


USERNS_NESTED = _userns_nested_ok()


class R10PurgeHomeMountTests(R8PurgeDirFdTests):
    """R10 BLOCKER #1: a bind-mounted ``$HOME/rk-shadow`` puts the target AND
    its parent on the SAME foreign mount (equal mnt_id), so a parent-only
    comparison accepts it and deletes into the bind source. The remover opens
    the trusted ``$HOME`` fd first and requires EVERY component below it
    (rk-shadow, intermediates, target) to share $HOME's st_dev AND mnt_id;
    /proc/self/mountinfo mount points between $HOME and the target refuse too."""

    def setUp(self) -> None:
        super().setUp()
        self.target = os.path.join(self.h, "rk-shadow", "n1")

    def tree(self) -> list[tuple[str, tuple[str, ...], tuple[str, ...]]]:
        return [(d, tuple(sorted(ds)), tuple(sorted(fs))) for d, ds, fs in sorted(os.walk(self.target))]

    def patched(self, **over: Any) -> Any:
        saved = {k: ss._HOST[k] for k in over}
        ss._HOST.update(over)
        self.addCleanup(ss._HOST.update, saved)

    def fake_bind_tree(self, root: str) -> None:
        """`root` AND everything below it report ONE foreign mount id: a
        same-filesystem bind mount of `root` (same st_dev)."""
        orig = ss._HOST["_fd_mnt_id"]
        inside = {(os.stat(d).st_dev, os.stat(d).st_ino) for d, _, _ in os.walk(root)}

        def mnt_id(fd: int) -> int:
            fst = os.fstat(fd)
            return 999_999 if (fst.st_dev, fst.st_ino) in inside else orig(fd)
        self.patched(_fd_mnt_id=mnt_id)

    def test_bind_mounted_rk_shadow_refused_by_home_mnt_id(self) -> None:
        self.fake_bind_tree(os.path.join(self.h, "rk-shadow"))
        before = self.tree()
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual(rc, 1, detail)
        self.assertIn("crosses a mount boundary below $HOME (mnt_id differs from $HOME", detail)
        self.assertIn("/rk-shadow", detail)
        self.assertEqual(self.tree(), before, "zero files unlinked")
        self.assert_outside_intact()

    def test_bind_mounted_intermediate_below_rk_shadow_refused(self) -> None:
        # deeper target: rk-shadow/n1/store; n1 (an intermediate) is the bind
        self.fake_bind_tree(self.target)
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1", "store"])
        self.assertEqual(rc, 1, detail)
        self.assertIn("rk-shadow/n1 crosses a mount boundary below $HOME", detail)
        self.assertTrue(os.path.isfile(os.path.join(self.target, "store", "sub", "wal")))

    def test_rk_shadow_mount_point_in_mountinfo_refused(self) -> None:
        rks = os.path.join(self.h, "rk-shadow").replace(" ", "\\040")
        mi = os.path.join(self.tmp, "mountinfo")
        self._w(mi, f"22 1 0:21 / / rw - ext4 /dev/root rw\n36 22 0:21 /elsewhere {rks} rw - ext4 /dev/root rw\n")
        self.patched(_MOUNTINFO=mi)
        before = self.tree()
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual(rc, 1, detail)
        self.assertIn("between $HOME and", detail)
        self.assertEqual(self.tree(), before)

    def test_home_itself_on_another_mount_is_fine(self) -> None:
        # only components BELOW $HOME are compared: $HOME may be its own mount
        orig = ss._HOST["_fd_mnt_id"]
        hst = os.stat(self.h)
        rks = os.path.join(self.h, "rk-shadow")
        inside = {(os.stat(d).st_dev, os.stat(d).st_ino) for d, _, _ in os.walk(self.h)}

        def mnt_id(fd: int) -> int:
            fst = os.fstat(fd)
            return 424_242 if (fst.st_dev, fst.st_ino) in inside else orig(fd)
        self.patched(_fd_mnt_id=mnt_id)
        self.assertTrue(os.path.isdir(rks) and hst.st_ino)
        rc, detail = ss.purge_tree_nofollow(self.h, ["rk-shadow", "n1"])
        self.assertEqual(rc, 0, detail)
        self.assertFalse(os.path.lexists(self.target))
        self.assert_outside_intact()

    def run_ns(self, setup: str, src: str = "") -> subprocess.CompletedProcess[str]:
        script = setup + ' && exec "$1" -I -c "$2" purge "$3" "$4"'
        return subprocess.run(["unshare", "-rm", "sh", "-c", script, "sh", sys.executable, src or ss.HOST_HELPERS_PY,
                               self.h, self.target],
                              capture_output=True, text=True, timeout=60,
                              env={"HOME": self.h, "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                   "SRC": self.outside, "RKS": os.path.join(self.h, "rk-shadow")})

    @unittest.skipUnless(USERNS_MOUNT, "needs unprivileged user+mount namespaces (unshare -rm)")
    def test_real_bind_mounted_rk_shadow_refused(self) -> None:
        # the bind source holds n1/ (canary + deep/c2): an unfixed remover
        # deletes them through $HOME/rk-shadow/n1
        proc = self.run_ns('mount --bind "$SRC" "$RKS"')
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("crosses a mount boundary below $HOME", json.loads(proc.stdout)["detail"])
        self.assert_outside_intact()
        # the mountinfo check alone (fd check neutered) refuses too
        src = ss.HOST_HELPERS_PY.replace("def _below_home_refusal(fd, path, home_dev, home_mnt):\n",
                                         "def _below_home_refusal(fd, path, home_dev, home_mnt):\n    return \"\"\n")
        self.assertNotEqual(src, ss.HOST_HELPERS_PY)
        proc = self.run_ns('mount --bind "$SRC" "$RKS"', src)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("between $HOME and", json.loads(proc.stdout)["detail"])
        self.assert_outside_intact()


class R10KillSwitchHomeMountTests(unittest.TestCase):
    """R10 BLOCKER #1 via the REAL ``kill-switch.sh --purge-data``: a
    bind-mounted ``$HOME/rk-shadow`` is refused and the bind source kept."""

    SCRIPT = KillSwitchShellTests.SCRIPT
    setUp = KillSwitchShellTests.setUp
    _exe = KillSwitchShellTests._exe

    @unittest.skipUnless(USERNS_NESTED, "needs nested unprivileged user+mount namespaces (unshare --map-user)")
    def test_real_bind_mounted_rk_shadow_refused_by_kill_switch(self) -> None:
        src = os.path.join(self.tmp, "bind-src")
        os.makedirs(os.path.join(src, "node-1", "deep"))
        canary = os.path.join(src, "node-1", "deep", "canary")
        with open(canary, "w") as fh:
            fh.write("precious")
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": self.home, "STILL_ACTIVE": "", "ACTIVATING": "",
               "STOP_FAIL": "", "LIST_FAIL": "", "MANAGER_DOWN": "", "ABSENT": "", "ABSENT_RC": "4",
               "SHOWENV_FAIL": "", "EXTRA_UNITS": "", "SRC": src, "RKS": os.path.join(self.home, "rk-shadow")}
        script = ('mount --bind "$SRC" "$RKS" && exec unshare --user --map-user="$2" --map-group="$3" '
                  'bash "$1" --purge-data node-1')
        proc = subprocess.run(["unshare", "-rm", "sh", "-c", script, "sh", self.SCRIPT, str(os.getuid()),
                               str(os.getgid())], capture_output=True, text=True, env=env, timeout=60)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 1, out)
        self.assertIn("crosses a mount boundary below $HOME", out)
        self.assertIn("purge of", out)
        self.assertEqual(read(canary), "precious", "bind source untouched")
        self.assertTrue(os.path.isdir(os.path.join(self.home, "rk-shadow", "node-1", "store")))



class R10VoterListenerOwnershipTests(VoterHelpers):
    """R10 BLOCKER #2: readiness needs a TCP listener on EXACTLY the voter's
    configured ``bind_host:api_port`` OWNED by the unit's MainPID. A listener
    on 127.0.0.2:PORT, a wildcard the voter was not configured with, or one
    owned by another process never proves a 127.0.0.1-configured voter up."""

    def poll_with(self, bind_host: str, addr: str, pid_delta: int = 0) -> tuple[str, str]:
        plan = self.plan(bind_host=bind_host)
        n1 = plan.nodes[0]
        unit = f"{n1.unit}.service"
        host = self.hosts[()]
        host["units"][unit] = "active"
        host["listen"][unit] = plan.api_port
        host["listen_addr"][unit] = bind_host
        host["pids"][unit] = 4242
        host["listen_as"] = {unit: (addr, 4242 + pid_delta)}
        return ss._voter_poll(self.w.env(), plan, n1)

    def test_exact_address_owned_by_main_pid_is_up(self) -> None:
        state, why = self.poll_with("127.0.0.1", "127.0.0.1")
        self.assertEqual(state, "up", why)
        self.assertIn("MainPID 4242", why)

    def test_listener_on_127_0_0_2_does_not_satisfy_127_0_0_1(self) -> None:
        state, why = self.poll_with("127.0.0.1", "127.0.0.2")
        self.assertEqual(state, "wait", why)
        self.assertIn("no listener on exactly 127.0.0.1:", why)

    def test_listener_owned_by_another_pid_does_not_satisfy(self) -> None:
        state, why = self.poll_with("127.0.0.1", "127.0.0.1", pid_delta=1)
        self.assertEqual(state, "wait", why)
        self.assertIn("owned by MainPID 4242", why)

    def test_unattributed_listener_does_not_satisfy(self) -> None:
        plan = self.plan(bind_host="127.0.0.1")
        n1 = plan.nodes[0]
        unit = f"{n1.unit}.service"
        self.hosts[()]["units"][unit] = "active"
        self.hosts[()]["pids"][unit] = 4242
        self.hosts[()]["extra_listen"] = f"tcp   LISTEN 0      4096   127.0.0.1:{plan.api_port}   0.0.0.0:*\n"
        state, why = ss._voter_poll(self.w.env(), plan, n1)
        self.assertEqual(state, "wait", why)

    def test_wildcards_match_only_when_configured(self) -> None:
        for bind_host, addr, want in (("127.0.0.1", "0.0.0.0", "wait"), ("127.0.0.1", "*", "wait"),
                                      ("127.0.0.1", "[::]", "wait"), ("0.0.0.0", "0.0.0.0", "up"),
                                      ("0.0.0.0", "*", "wait"), ("0.0.0.0", "127.0.0.1", "wait"),
                                      ("::", "[::]", "up"), ("::", "*", "up"), ("::", "0.0.0.0", "wait"),
                                      ("::1", "[::1]", "up"), ("::1", "[::1%lo]", "wait")):
            with self.subTest(bind_host=bind_host, addr=addr):
                self.assertEqual(self.poll_with(bind_host, addr)[0], want)

    def test_main_pid_unprovable_fails_closed(self) -> None:
        self.hosts[()]["show_rc"] = 1
        state, why = self.poll_with("127.0.0.1", "127.0.0.1")
        self.assertEqual(state, "fail", why)
        self.assertIn("MainPID unprovable", why)

    def test_active_without_main_pid_fails_closed(self) -> None:
        plan = self.plan(bind_host="127.0.0.1")
        n1 = plan.nodes[0]
        unit = f"{n1.unit}.service"
        host = self.hosts[()]
        host["units"][unit] = "active"
        host["listen"][unit] = plan.api_port
        host["listen_addr"][unit] = "127.0.0.1"
        host["pids"][unit] = 0
        state, why = ss._voter_poll(self.w.env(), plan, n1)
        self.assertEqual(state, "fail", why)
        self.assertIn("has no MainPID", why)

    def test_owner_field_parsed_strictly(self) -> None:
        rows, _ = ss.parse_ss_owned_listeners(
            SS_HEADER + 'tcp LISTEN 0 4096 127.0.0.1:26543 0.0.0.0:* users:(("a b",pid=7,fd=3),("c",pid=8,fd=4))\n'
            'tcp LISTEN 0 4096 127.0.0.1:26544 0.0.0.0:* users:(("x",pid=9,fd=1),("y",pid=7,fd=1)")\n'
            'tcp LISTEN 0 4096 127.0.0.1:26545 0.0.0.0:*\n')
        assert rows is not None
        self.assertEqual([(h, p, sorted(pids)) for _, h, p, pids in rows],
                         [("127.0.0.1", 26543, [7, 8]), ("127.0.0.1", 26544, []), ("127.0.0.1", 26545, [])])
        self.assertIsNone(ss.parse_ss_owned_listeners("garbage\n")[0])

    def test_voter_deploy_with_wrong_listener_rolls_back(self) -> None:
        # node-1's API port is held on 127.0.0.2 (same port), node-1 configured 127.0.0.1
        self.hosts[()]["listen_as"] = {"rk-shadow-node-1.service": ("127.0.0.2", 1)}
        rc, doc, err = self.voter_cmd("voter-deploy", voters=self.voters(bind_host="127.0.0.1"))
        self.assertEqual(rc, 1, json.dumps(doc, indent=1) + err)
        steps = {s["name"]: s for s in doc["steps"]}
        self.assertFalse(steps["node-3:stagger_gate"]["ok"])
        self.assertIn("no listener on exactly 127.0.0.1:", steps["node-3:stagger_gate"]["detail"])
        self.assertNotIn("voters:startup", steps)
        self.assertEqual(self.running_voters(), [])

    def test_bind_host_must_be_an_ip_literal(self) -> None:
        with self.assertRaisesRegex(ss.SoakError, "IP literal"):
            self.plan(bind_host="localhost")


class R10LocalCsiRejectionTests(VoterHelpers):
    """R10 D-7 belt-and-braces: a voter never carries ``--local-csi`` (bare
    or ``=value``) and the composed argv always carries ``--disable-agent``."""

    def test_local_csi_rejected_in_extra_args(self) -> None:
        for extra in (["--local-csi"], ["--local-csi=true"], ["--local-csi=false"]):
            with self.subTest(extra=extra):
                with self.assertRaisesRegex(ss.SoakError, "--local-csi"):
                    self.plan(extra_args=extra)

    def test_validator_rejects_local_csi_and_requires_disable_agent(self) -> None:
        plan = self.plan()
        argv = ss.voter_launch_argv(plan, plan.nodes[0])
        self.assertEqual(ss.voter_argv_problems(argv), [])
        self.assertIn(ss.VOTER_DISABLE_AGENT_FLAG, argv)
        for bad in ([*argv, "--local-csi"], [*argv, "--local-csi=1"]):
            self.assertTrue([p for p in ss.voter_argv_problems(bad) if "--local-csi" in p], bad)
        no_agent = [a for a in argv if a != ss.VOTER_DISABLE_AGENT_FLAG]
        self.assertTrue([p for p in ss.voter_argv_problems(no_agent) if ss.VOTER_DISABLE_AGENT_FLAG in p])


# -- Item #8: pre-emptive K3s etcd journal trigger + 10 s / 30 s startup cadence --
#: Realistic K3s journal lines (`journalctl -u k3s` short format; embedded
#: etcd logs zap JSON, K3s itself logrus / klog).
_J = "Dec 07 10:00:01 node-a k3s[1234]: "
K3S_CLEAN_JOURNAL = "".join(_J + ln + "\n" for ln in (
    'time="2026-12-07T10:00:00Z" level=info msg="COMPACT compactRev=123 targetCompactRev=456 currentRev=789"',
    'I1207 10:00:00.000000    1234 trace.go:236] Trace[1]: "Update" url:/api/v1/namespaces/kube-system/configmaps/x '
    '(07-Dec-2026 10:00:00.000) (total time: 512ms):',
    '{"level":"info","ts":"2026-12-07T10:00:00.5Z","caller":"mvcc/index.go:214","msg":"compact tree index",'
    '"revision":12345}',
    '{"level":"info","ts":"2026-12-07T10:00:00.6Z","caller":"mvcc/kvstore_compaction.go:66","msg":"finished '
    'scheduled compaction","compact-revision":12345,"took":"8.2ms","hash":1}',
    '{"level":"info","ts":"2026-12-07T10:00:00.7Z","caller":"etcdserver/server.go:1395","msg":"triggering snapshot",'
    '"local-member-id":"abc","local-member-applied-index":100001}',
))


def fdatasync_json(took: str) -> str:
    return (_J + '{"level":"warn","ts":"2026-12-07T10:00:01.123456Z","caller":"wal/wal.go:805","msg":"slow fdatasync",'
            f'"took":"{took}","expected-duration":"1s"}}\n')


#: The default `slow fdatasync` rule as deploy passes it to arm + tick.
DEFAULT_FDATASYNC_FLAGS = ["--fdatasync-max-secs", "3.0", "--fdatasync-burst-count", "3",
                           "--fdatasync-burst-secs", "1.0"]
#: `slow fdatasync` lines strictly ABOVE 1 s (the default burst threshold),
#: in every shape K3s/etcd emits; those >= 3 s also hit the single-event limit.
SLOW_FDATASYNC_OVER = {
    "json-seconds": (fdatasync_json("1.623331246s"), 1.623331246),
    "json-ms": (fdatasync_json("1250ms"), 1.25),
    "json-minutes": (fdatasync_json("1m0.2s"), 60.2),
    "json-just-above": (fdatasync_json("1.000001s"), 1.000001),
    "json-micros": (fdatasync_json("1000001µs"), 1.000001),
    "zap-console-ms": (_J + '2026-12-07T10:00:03.000Z\tWARN\twal/wal.go:805\tslow fdatasync\t'
                       '{"took": "1250ms", "expected-duration": "1s"}\n', 1.25),
    "logfmt-1m2s": (_J + 'time="2026-12-07T10:00:03Z" level=warning msg="slow fdatasync" took=1m2s '
                    'expected-duration=1s\n', 62.0),
    "text-took": (_J + "etcd: slow fdatasync took 2.65s, expected less than 1s\n", 2.65),
    "escaped-json": (_J + 'time="2026-12-07T10:00:03Z" level=warning msg="{\\"level\\":\\"warn\\",\\"msg\\":'
                     '\\"slow fdatasync\\",\\"took\\":\\"1.234567s\\",\\"expected-duration\\":\\"1s\\"}"\n',
                     1.234567),
}
#: `slow fdatasync` lines at or BELOW 1 s: never counted (burst is strictly > 1.0 s).
SLOW_FDATASYNC_NOT_OVER = {
    "400ms": fdatasync_json("400ms"), "0.95s": fdatasync_json("0.95s"), "exactly-1.0s": fdatasync_json("1.0s"),
    "exactly-1s": fdatasync_json("1s"), "exactly-1000ms": fdatasync_json("1000ms"),
    "999999us": fdatasync_json("999999us"),
    "text-1.0s": _J + "etcd: slow fdatasync took 1.0s\n",
}


def apply_slow_lines(n: int) -> str:
    return "".join(
        _J + '{"level":"warn","ts":"2026-12-07T10:00:02.000Z","caller":"etcdserver/util.go:170","msg":"apply request '
        f'took too long","took":"{150 + i}.5ms","expected-duration":"100ms","prefix":"read-only range ",'
        '"request":"key:\\"/registry/leases/kube-system/x\\" ","response":"range_response_count:1 size:500"}\n'
        for i in range(n))


class PreemptiveJournalParserTests(unittest.TestCase):
    """Item #8: the Go/etcd duration parser and the K3s journal scan."""

    def test_go_durations(self) -> None:
        cases = {"1.6s": "1.6", "2.65s": "2.65", "1250ms": "1.25", "1.234567s": "1.234567", "1m2s": "62",
                 "1m0.2s": "60.2", "1h": "3600", "800µs": "0.0008", "800μs": "0.0008", "800us": "0.0008",
                 "1500000ns": "0.0015", "0": "0", ".5s": "0.5", "1.s": "1", "-2s": "-2", "+3s": "3",
                 "1000.000001ms": "1.000000001"}
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(ss.parse_go_duration(text), ss.decimal.Decimal(want))
        for bad in ("", "1", "abc", "1x", "1x2s", "s", "1.6sec", "1 s", "--1s", "1s2"):
            with self.subTest(bad=bad):
                self.assertIsNone(ss.parse_go_duration(bad))

    def test_took_is_the_took_never_the_expected_duration(self) -> None:
        line = '{"msg":"slow fdatasync","expected-duration":"5s","took":"400ms"}'
        self.assertEqual(ss.etcd_took_secs(line), ss.decimal.Decimal("0.4"))
        self.assertEqual(ss.etcd_took_secs('"took" : "1.5s"'), ss.decimal.Decimal("1.5"))
        self.assertEqual(ss.etcd_took_secs("slow fdatasync took 1.6s."), ss.decimal.Decimal("1.6"))
        self.assertIsNone(ss.etcd_took_secs("slow fdatasync took 1.6sec"))

    def counts(self, scan: dict[str, Any]) -> tuple[Any, ...]:
        return (scan["slow_fdatasync"], scan["slow_fdatasync_at_or_over_max"],
                scan["slow_fdatasync_over_burst_secs"], scan["slow_fdatasync_unparsed"])

    def test_clean_journal_counts_nothing(self) -> None:
        scan = ss.scan_k3s_journal(K3S_CLEAN_JOURNAL)
        self.assertEqual(self.counts(scan), (0, 0, 0, 0))
        self.assertEqual(scan["apply_slow"], 0)
        self.assertIsNone(scan["slow_fdatasync_max_secs"])
        self.assertEqual(scan["fdatasync_rule"], {"max_secs": 3.0, "burst_count": 3, "burst_secs": 1.0})

    def test_over_one_second_in_every_format(self) -> None:
        for label, (line, secs) in SLOW_FDATASYNC_OVER.items():
            with self.subTest(label):
                scan = ss.scan_k3s_journal(K3S_CLEAN_JOURNAL + line)
                self.assertEqual(self.counts(scan), (1, int(secs >= 3.0), 1, 0), scan)
                self.assertAlmostEqual(scan["slow_fdatasync_max_secs"], secs, places=9)
                self.assertEqual(scan["fdatasync_excerpt"], [line.rstrip("\n")])

    def test_at_or_below_one_second_never_over(self) -> None:
        for label, line in SLOW_FDATASYNC_NOT_OVER.items():
            with self.subTest(label):
                scan = ss.scan_k3s_journal(K3S_CLEAN_JOURNAL + line)
                self.assertEqual(self.counts(scan), (1, 0, 0, 0), scan)
                self.assertEqual(scan["fdatasync_excerpt"], [])

    def test_unparsable_duration_is_counted_never_slow(self) -> None:
        scan = ss.scan_k3s_journal(_J + "etcd: slow fdatasync (duration unknown)\n")
        self.assertEqual(self.counts(scan), (1, 0, 0, 1))
        self.assertIsNone(ss.fdatasync_trip({**scan, "window_secs": 60}))

    def test_single_limit_is_at_or_over_and_burst_strictly_over(self) -> None:
        cases = {"2.99s": (0, 1), "3.0s": (1, 1), "3s": (1, 1), "3000ms": (1, 1), "2999999us": (0, 1),
                 "1.0s": (0, 0), "1000001us": (0, 1), "1.05s": (0, 1)}
        for took, want in cases.items():
            with self.subTest(took=took):
                scan = ss.scan_k3s_journal(fdatasync_json(took))
                self.assertEqual((scan["slow_fdatasync_at_or_over_max"], scan["slow_fdatasync_over_burst_secs"]),
                                 want)
        # the operator's decimal thresholds are exact, never the binary float above/below them
        # (float 0.1 is just above 0.1, float 0.3 just below 0.3)
        for rule, cases in (({"max_secs": 0.1, "burst_count": 1, "burst_secs": 0.1},
                             {"100ms": (1, 0), "99ms": (0, 0), "101ms": (1, 1)}),
                            ({"max_secs": 0.3, "burst_count": 1, "burst_secs": 0.3},
                             {"300ms": (1, 0), "299ms": (0, 0), "301ms": (1, 1)})):
            for took, want in cases.items():
                with self.subTest(rule=rule, took=took):
                    scan = ss.scan_k3s_journal(fdatasync_json(took), rule)
                    self.assertEqual((scan["slow_fdatasync_at_or_over_max"],
                                      scan["slow_fdatasync_over_burst_secs"]), want)

    def trip(self, durations: list[str], rule: Optional[dict[str, Any]] = None) -> Optional[str]:
        scan = ss.scan_k3s_journal(K3S_CLEAN_JOURNAL + "".join(fdatasync_json(d) for d in durations), rule)
        t = ss.fdatasync_trip({**scan, "window_secs": 60})
        return None if t is None else t["condition"]

    def test_default_rule_tolerates_ambient_syncs_and_trips_on_stalls(self) -> None:
        cases = {("1.9s",): None, ("1.9s", "1.9s"): None, ("1.5s", "1.3s"): None, ("2.99s",): None,
                 ("2.99s", "2.99s"): None, ("3.0s",): "single", ("3s",): "single", ("62s",): "single",
                 ("1.0s", "1.0s", "1.0s"): None, ("1s",) * 10: None, ("0.4s",) * 50: None,
                 ("1.05s",) * 3: "burst", ("1.01s",) * 3: "burst", ("1.5s",) * 3: "burst",
                 ("1.9s", "1.9s", "1.0s"): None, ("1.9s", "1.9s", "1.2s"): "burst",
                 ("3.0s", "1.5s", "1.5s"): "single+burst", ("2.99s", "1.5s", "1.5s"): "burst"}
        for durations, want in cases.items():
            with self.subTest(durations=durations):
                self.assertEqual(self.trip(list(durations)), want)

    def test_custom_rule(self) -> None:
        rule = {"max_secs": 5.0, "burst_count": 2, "burst_secs": 2.0}
        for durations, want in {("4.99s",): None, ("5s",): "single", ("2.5s",): None, ("2s", "2s"): None,
                                ("2.01s", "2.5s"): "burst", ("4.9s", "1.9s", "1.9s"): None}.items():
            with self.subTest(durations=durations):
                self.assertEqual(self.trip(list(durations), rule), want)
        strict = {"max_secs": 1.0, "burst_count": 1, "burst_secs": 1.0}  # the old "any > 1 s" rule
        self.assertEqual(self.trip(["1.01s"], strict), "single+burst")
        self.assertEqual(self.trip(["1.0s"], strict), "single")  # >= max_secs

    def test_trip_detail_names_rule_counts_condition_and_excerpt(self) -> None:
        scan = ss.scan_k3s_journal(fdatasync_json("1.5s") * 3 + fdatasync_json("0.4s"))
        t = ss.fdatasync_trip({**scan, "window_secs": 60})
        self.assertEqual((t["trigger"], t["condition"]), ("k3s_etcd_slow_fdatasync", "burst"))
        for part in ("[burst] in the last 60s", "0 single >= 3s", "3 > 1s (burst limit 3)", "4 total", "max 1.5s",
                     '"took":"1.5s"'):
            self.assertIn(part, t["detail"])
        self.assertEqual(len(scan["fdatasync_excerpt"]), 3)

    def test_rule_validation_fails_closed(self) -> None:
        good = {"max_secs": 3.0, "burst_count": 3, "burst_secs": 1.0}
        self.assertEqual(ss.fdatasync_rule_problem(good), "")
        self.assertEqual(ss.fdatasync_rule_problem({"max_secs": 5, "burst_count": 2, "burst_secs": 2}), "")
        self.assertEqual(ss.fdatasync_rule_problem({"max_secs": 2.0, "burst_count": 1, "burst_secs": 2.0}), "")
        self.assertEqual(ss.fdatasync_rule_problem({"max_secs": 60, "burst_count": 100, "burst_secs": 60}), "")
        bad = {"max_secs": (0, 0.0, -1.0, float("nan"), float("inf"), 60.01, None, True, "3"),
               "burst_count": (0, -1, 101, 2.0, True, None, "3"),
               "burst_secs": (0, 0.0, -0.5, float("nan"), float("inf"), 3.01, None, False, "1")}
        for key, values in bad.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    problem = ss.fdatasync_rule_problem({**good, key: value})
                    self.assertTrue(problem.startswith(f"--fdatasync-{key.replace('_', '-')} must be"), problem)
        for rule in (None, [], "x", {}):
            self.assertTrue(ss.fdatasync_rule_problem(rule))
        # an invalid rule counts nothing and TRIPS (fail closed)
        scan = ss.scan_k3s_journal(K3S_CLEAN_JOURNAL, {**good, "burst_secs": 5.0})
        self.assertEqual((scan["slow_fdatasync_at_or_over_max"], scan["slow_fdatasync_over_burst_secs"]), (None, None))
        t = ss.fdatasync_trip({**scan, "window_secs": 60})
        self.assertEqual((t["trigger"], t["condition"]), ("k3s_etcd_slow_fdatasync", "rule_invalid"))
        for counts in ({"slow_fdatasync_at_or_over_max": None, "slow_fdatasync_over_burst_secs": 0},
                       {"slow_fdatasync_at_or_over_max": 0, "slow_fdatasync_over_burst_secs": "2"}):
            with self.subTest(counts=counts):
                self.assertIsNotNone(ss.fdatasync_trip({"fdatasync_rule": good, **counts}))
        self.assertIsNone(ss.fdatasync_trip({"fdatasync_rule": good, "slow_fdatasync_at_or_over_max": 0,
                                             "slow_fdatasync_over_burst_secs": 2}))

    def test_apply_slow_counted_per_line_with_excerpt(self) -> None:
        scan = ss.scan_k3s_journal(K3S_CLEAN_JOURNAL + apply_slow_lines(31) + fdatasync_json("0.4s"))
        self.assertEqual((scan["apply_slow"], scan["slow_fdatasync"]), (31, 1))
        self.assertEqual(len(scan["apply_slow_excerpt"]), ss.WATCHDOG_JOURNAL_EXCERPT_LINES)
        self.assertIn("apply request took too long", scan["apply_slow_excerpt"][0])

    def test_apply_slow_limit_is_max_of_three_x_baseline_and_30(self) -> None:
        for rate, want in ((0, 30.0), (0.0, 30.0), (9, 30.0), (10, 30.0), (10.5, 31.5), (15, 45.0), (15.0, 45.0),
                           (None, 30.0), (-1, 30.0), (True, 30.0), (float("nan"), 30.0), ("15", 30.0)):
            with self.subTest(rate=rate):
                self.assertEqual(ss.apply_slow_limit({"k3s_apply_slow_per_min": rate}), want)
        self.assertEqual(ss.apply_slow_limit(None), 30.0)
        self.assertEqual(ss.apply_slow_limit({}), 30.0)

    def test_tick_cadence_decision(self) -> None:
        t0 = 1_000_000.0
        due = ss.watchdog_tick_due
        self.assertEqual(due(t0 + 10, t0, t0 + 5), (True, 10), "fast window: every firing")
        self.assertEqual(due(t0 + 899.9, t0, t0 + 899.8), (True, 10))
        self.assertEqual(due(t0 + 900, t0, t0 + 890), (False, 30), "15 min after the voter start: 30 s")
        self.assertEqual(due(t0 + 1000, t0, t0 + 975.1), (False, 30))
        self.assertEqual(due(t0 + 1000, t0, t0 + 975), (True, 30), "half a fast tick of timer jitter")
        self.assertEqual(due(t0 + 1000, t0, t0 + 1010), (True, 30), "future heartbeat: due")
        self.assertEqual(due(t0 + 1000, t0, None), (True, 30), "no heartbeat: due")
        self.assertEqual(due(t0 + 1000, None, t0 + 995), (True, 10), "unknown voter start: fast")
        self.assertEqual(due(t0 + 1000, "x", t0 + 995), (True, 10))
        self.assertEqual(due(t0, t0 + 5000, t0 - 1), (True, 10), "future voter start: fast")
        self.assertGreaterEqual(ss.WATCHDOG_STALE_SECS, 4 * ss.WATCHDOG_INTERVAL_SECS)
        self.assertEqual((ss.WATCHDOG_FAST_INTERVAL_SECS, ss.WATCHDOG_FAST_WINDOW_SECS, ss.WATCHDOG_INTERVAL_SECS),
                         (10, 900, 30))

    def test_journal_argv_is_read_only(self) -> None:
        self.assertEqual(ss.k3s_journal_argv(60), ["journalctl", "-u", "k3s", "--since", "-60s", "--no-pager"])
        self.assertNotIn("-q", ss.k3s_journal_argv(300), "the no-access notice must stay visible")


class PreemptiveJournalWatchdogTests(WatchdogHelpers):
    """Item #8 end to end: arm-time baseline, pre-emptive trips with a
    durable reason + every rk-shadow-* unit stopped, 10 s / 30 s cadence,
    fail-safe journal probe errors."""

    ALL_SHADOW_UNITS = sorted(["rk-shadow-node-1.service", "rk-shadow-watchdog.timer", "rk-shadow-mirror.service",
                               "rk-shadow-extra.service", *ss.HEALTH_UNITS])

    def reset(self) -> None:
        for name in os.listdir(self.wdir) if os.path.isdir(self.wdir) else []:
            os.unlink(os.path.join(self.wdir, name))
        self.wd_calls.clear()
        self.journal = {}
        self.journal_rc, self.journal_err, self.nrestarts = 0, "", 2
        for u in self.units:
            self.units[u] = "active"

    def assert_tripped(self, trigger: str) -> dict[str, Any]:
        rc, doc = self.tick()
        self.assertEqual(rc, 1, doc)
        rec = self.tripped()
        self.assertEqual(rec["trigger"], trigger, rec)
        self.assertEqual(sorted(self.stops()), self.ALL_SHADOW_UNITS)
        self.assertTrue(all(st == "inactive" for u, st in self.units.items() if u != "rk-shadow-watchdog.service"))
        self.assertTrue(doc["all_stopped"])
        self.assertTrue(json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_STOP_RESULT)))["tripped"])
        return rec

    def assert_healthy(self) -> dict[str, Any]:
        rc, doc = self.tick()
        self.assertEqual(rc, 0, doc)
        self.assertEqual(self.stops(), [])
        self.assertFalse(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED)))
        return json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_HEARTBEAT)))

    def journal_reads(self) -> list[list[str]]:
        return [c for c in self.wd_calls if c[:1] == ["journalctl"]]

    def test_clean_journal_is_healthy_and_probed_read_only(self) -> None:
        self.journal = {300: K3S_CLEAN_JOURNAL, 60: K3S_CLEAN_JOURNAL}
        doc = self.arm()
        self.assertEqual((doc["baseline"]["k3s_apply_slow_per_min"], doc["baseline"]["k3s_apply_slow_baseline"]),
                         (0.0, {"count": 0, "window_secs": 300}))
        beat = self.assert_healthy()
        self.assertEqual((beat["journal"]["ok"], beat["journal"]["slow_fdatasync"], beat["journal"]["apply_slow"],
                          beat["journal_failures"], beat["cadence_secs"]), (True, 0, 0, 0, 10))
        # the arm reads 300 s for the apply baseline AND 60 s for the fdatasync rule; a tick reads 60 s
        self.assertEqual(self.journal_reads(), [ss.k3s_journal_argv(300), ss.k3s_journal_argv(60),
                                                ss.k3s_journal_argv(60)])
        WatchdogTickTests.assert_k3s_read_only(self)  # type: ignore[arg-type]
        self.assertEqual(beat["journal"]["fdatasync_rule"], {"max_secs": 3.0, "burst_count": 3, "burst_secs": 1.0})
        self.assertEqual(json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_BASELINE)))["fdatasync_rule"],
                         {"max_secs": 3.0, "burst_count": 3, "burst_secs": 1.0})

    def tick_with(self, *extra: str) -> tuple[int, dict[str, Any]]:
        rc, doc, _ = self.wd("watchdog-tick", "--voter-unit", "rk-shadow-node-1.service", *extra)
        return rc, doc

    def test_burst_of_three_over_one_second_trips_in_every_format_with_durable_reason(self) -> None:
        for label, (line, secs) in SLOW_FDATASYNC_OVER.items():
            with self.subTest(label):
                self.reset()
                self.arm()
                self.journal[60] = K3S_CLEAN_JOURNAL + line * 3 + apply_slow_lines(2)
                rec = self.assert_tripped("k3s_etcd_slow_fdatasync")
                j = rec["journal"]
                single = 3 if secs >= 3.0 else 0
                self.assertEqual((j["ok"], j["window_secs"], j["slow_fdatasync"], j["slow_fdatasync_at_or_over_max"],
                                  j["slow_fdatasync_over_burst_secs"], j["apply_slow"]), (True, 60, 3, single, 3, 2))
                self.assertEqual(j["fdatasync_rule"], {"max_secs": 3.0, "burst_count": 3, "burst_secs": 1.0})
                self.assertAlmostEqual(j["slow_fdatasync_max_secs"], secs, places=9)
                self.assertEqual(j["fdatasync_excerpt"], [line.rstrip("\n")] * 3)
                trig = rec["triggers"][0]
                self.assertEqual(trig["condition"], "single+burst" if single else "burst")
                self.assertIn("in the last 60s", trig["detail"])
                self.assertIn("3 > 1s (burst limit 3)", trig["detail"])
                self.assertIn(line.rstrip("\n")[:100], trig["detail"])
                self.assertEqual(oct(os.stat(os.path.join(self.wdir, ss.WATCHDOG_TRIPPED)).st_mode & 0o777), "0o600")

    def test_single_ambient_fdatasync_under_three_seconds_never_trips(self) -> None:
        for label, (line, secs) in SLOW_FDATASYNC_OVER.items():
            with self.subTest(label):
                self.reset()
                self.arm()
                self.journal[60] = K3S_CLEAN_JOURNAL + line
                if secs >= 3.0:
                    rec = self.assert_tripped("k3s_etcd_slow_fdatasync")
                    self.assertEqual(rec["triggers"][0]["condition"], "single")
                    continue
                beat = self.assert_healthy()
                self.assertEqual((beat["journal"]["slow_fdatasync_at_or_over_max"],
                                  beat["journal"]["slow_fdatasync_over_burst_secs"]), (0, 1))

    def test_slow_fdatasync_at_or_below_one_second_never_trips(self) -> None:
        for label, line in SLOW_FDATASYNC_NOT_OVER.items():
            with self.subTest(label):
                self.reset()
                self.arm()
                self.journal[60] = K3S_CLEAN_JOURNAL + line * 5
                beat = self.assert_healthy()
                self.assertEqual((beat["journal"]["slow_fdatasync"], beat["journal"]["slow_fdatasync_at_or_over_max"],
                                  beat["journal"]["slow_fdatasync_over_burst_secs"]), (5, 0, 0))

    def test_default_rule_end_to_end(self) -> None:
        cases = {("1.9s",): None, ("1.9s", "1.9s"): None, ("2.99s",): None, ("3.0s",): "single",
                 ("1.0s", "1.0s", "1.0s"): None, ("1.05s", "1.05s", "1.05s"): "burst",
                 ("1.5s", "1.5s", "1.5s"): "burst"}
        for durations, want in cases.items():
            with self.subTest(durations=durations):
                self.reset()
                self.arm()
                self.journal[60] = K3S_CLEAN_JOURNAL + "".join(fdatasync_json(d) for d in durations)
                if want is None:
                    beat = self.assert_healthy()
                    self.assertEqual(beat["journal"]["slow_fdatasync"], len(durations))
                else:
                    self.assertEqual(self.assert_tripped("k3s_etcd_slow_fdatasync")["triggers"][0]["condition"], want)

    def test_custom_rule_on_tick_flags_overrides_the_persisted_rule(self) -> None:
        self.arm()  # persists the default rule
        custom = ("--fdatasync-max-secs", "5", "--fdatasync-burst-count", "2", "--fdatasync-burst-secs", "2")
        for durations, want in {("3.0s",): None, ("4.99s",): None, ("2s", "2s"): None, ("1.5s",) * 3: None,
                                ("5s",): "single", ("2.01s", "2.5s"): "burst"}.items():
            with self.subTest(durations=durations):
                for name in (ss.WATCHDOG_HEARTBEAT, ss.WATCHDOG_TRIPPED, ss.WATCHDOG_STOP_RESULT):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(os.path.join(self.wdir, name))
                self.wd_calls.clear()
                for u in self.units:
                    self.units[u] = "active"
                self.journal[60] = "".join(fdatasync_json(d) for d in durations)
                rc, doc = self.tick_with(*custom)
                if want is None:
                    self.assertEqual(rc, 0, doc)
                    self.assertEqual(doc["heartbeat"]["journal"]["fdatasync_rule"],
                                     {"max_secs": 5.0, "burst_count": 2, "burst_secs": 2.0})
                else:
                    self.assertEqual(rc, 1, doc)
                    rec = self.tripped()
                    self.assertEqual((rec["trigger"], rec["triggers"][0]["condition"]),
                                     ("k3s_etcd_slow_fdatasync", want))
                    self.assertEqual(rec["journal"]["fdatasync_rule"],
                                     {"max_secs": 5.0, "burst_count": 2, "burst_secs": 2.0})
        # one flag overrides just its own key
        for name in (ss.WATCHDOG_HEARTBEAT, ss.WATCHDOG_TRIPPED, ss.WATCHDOG_STOP_RESULT):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(self.wdir, name))
        self.journal[60] = fdatasync_json("1.5s") * 2
        rc, doc = self.tick_with("--fdatasync-burst-count", "2")
        self.assertEqual(rc, 1, doc)
        self.assertEqual(self.tripped()["journal"]["fdatasync_rule"],
                         {"max_secs": 3.0, "burst_count": 2, "burst_secs": 1.0})

    def test_custom_rule_on_arm_is_persisted_and_used_by_plain_ticks(self) -> None:
        custom = ("--fdatasync-max-secs", "5", "--fdatasync-burst-count", "2", "--fdatasync-burst-secs", "2")
        self.journal[60] = fdatasync_json("4s")  # the default rule would refuse; the custom one accepts
        rc, doc, err = self.wd("watchdog-arm", *custom)
        self.assertEqual(rc, 0, err + json.dumps(doc))
        want = {"max_secs": 5.0, "burst_count": 2, "burst_secs": 2.0}
        self.assertEqual((doc["fdatasync_rule"], doc["baseline"]["fdatasync_rule"]), (want, want))
        self.assertEqual(json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_BASELINE)))["fdatasync_rule"], want)
        self.assertEqual(self.assert_healthy()["journal"]["fdatasync_rule"], want)  # no tick flags: persisted rule
        self.journal[60] = fdatasync_json("2.5s") * 2
        self.assertEqual(self.assert_tripped("k3s_etcd_slow_fdatasync")["triggers"][0]["condition"], "burst")

    def test_rearm_with_other_flags_updates_only_the_rule_of_the_kept_baseline(self) -> None:
        self.journal[300] = apply_slow_lines(20)
        first = self.arm()["baseline"]
        rc, doc, err = self.wd("watchdog-arm", "--fdatasync-burst-count", "5")
        self.assertEqual(rc, 0, err)
        self.assertTrue(doc["kept"] and doc["fdatasync_rule_updated"])
        stored = json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_BASELINE)))
        self.assertEqual(stored, {**first, "fdatasync_rule": {"max_secs": 3.0, "burst_count": 5, "burst_secs": 1.0}})
        again = self.arm()  # no flags: the persisted rule stays
        self.assertNotIn("fdatasync_rule_updated", again)
        self.assertEqual(again["fdatasync_rule"]["burst_count"], 5)

    def write_baseline(self, doc: Any) -> None:
        with open(os.path.join(self.wdir, ss.WATCHDOG_BASELINE), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(doc))

    def test_legacy_baseline_without_rule_uses_defaults_and_corrupt_rule_fails_closed(self) -> None:
        self.arm()
        path = os.path.join(self.wdir, ss.WATCHDOG_BASELINE)
        base = json.loads(read(path))
        legacy = {k: v for k, v in base.items() if k != "fdatasync_rule"}
        legacy["fdatasync_max_secs"] = 1.0  # the old strict "> 1 s" rule's key is ignored
        self.write_baseline(legacy)
        self.journal[60] = fdatasync_json("1.9s") * 2
        self.assertEqual(self.assert_healthy()["journal"]["fdatasync_rule"],
                         {"max_secs": 3.0, "burst_count": 3, "burst_secs": 1.0})
        for corrupt in ({"max_secs": 3.0, "burst_count": 3}, "3.0", {"max_secs": 1.0, "burst_count": 3,
                                                                    "burst_secs": 2.0}):
            with self.subTest(corrupt=corrupt):
                for name in (ss.WATCHDOG_HEARTBEAT, ss.WATCHDOG_TRIPPED, ss.WATCHDOG_STOP_RESULT):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(os.path.join(self.wdir, name))
                for u in self.units:
                    self.units[u] = "active"
                self.wd_calls.clear()
                self.write_baseline({**base, "fdatasync_rule": corrupt})
                self.journal[60] = K3S_CLEAN_JOURNAL
                rec = self.assert_tripped("k3s_etcd_slow_fdatasync")
                self.assertEqual(rec["triggers"][0]["condition"], "rule_invalid")
                rc, _, err = self.wd("watchdog-arm")  # and the arm refuses to keep it
                self.assertNotEqual(rc, 0)

    def test_invalid_rule_flags(self) -> None:
        bad = (("--fdatasync-max-secs", "0"), ("--fdatasync-max-secs", "-1"), ("--fdatasync-max-secs", "nan"),
               ("--fdatasync-max-secs", "inf"), ("--fdatasync-max-secs", "61"), ("--fdatasync-max-secs", "0.5"),
               ("--fdatasync-burst-count", "0"), ("--fdatasync-burst-count", "101"),
               ("--fdatasync-burst-count", "-3"), ("--fdatasync-burst-secs", "0"),
               ("--fdatasync-burst-secs", "-1"), ("--fdatasync-burst-secs", "nan"), ("--fdatasync-burst-secs", "3.5"),
               ("--fdatasync-burst-secs=-inf",))
        for flags in bad:
            with self.subTest(flags=flags):
                self.reset()
                rc, doc, err = self.wd("watchdog-arm", *flags)
                self.assertEqual(rc, 2, err + json.dumps(doc))  # arm: refused outright, nothing recorded
                self.assertFalse(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_BASELINE)))
                self.assertEqual(self.journal_reads(), [])
        # a running tick never goes blind on a bad rule: it TRIPS (fail closed)
        for flags in bad:
            with self.subTest(tick=flags):
                self.reset()
                self.arm()
                self.journal[60] = K3S_CLEAN_JOURNAL
                rc, doc = self.tick_with(*flags)
                self.assertEqual(rc, 1, doc)
                self.assertEqual(self.tripped()["triggers"][0]["condition"], "rule_invalid")

    def test_arm_refuses_only_under_the_tick_rule_on_its_own_60s_window(self) -> None:
        # ambient K3s noise: ~0.7 isolated 1.3-1.9 s syncs a minute add up to 3+ over 300 s,
        # 2 in the last 60 s: arm (no tick would trip either)
        self.journal = {300: "".join(fdatasync_json(d) for d in ("1.3s", "1.9s", "1.5s", "1.7s")),
                        60: fdatasync_json("1.5s") + fdatasync_json("1.9s")}
        doc = self.arm()
        self.assertEqual(doc["journal"]["slow_fdatasync_over_burst_secs"], 4, "the 300 s read is baseline-only")
        self.assertIsNone(doc.get("fdatasync_trip"))
        self.assertEqual(doc["fdatasync_journal"]["window_secs"], 60)
        # even a past >= 3 s stall outside the last 60 s never refuses
        self.reset()
        self.journal = {300: fdatasync_json("4s"), 60: fdatasync_json("2.99s")}
        self.arm()
        for label, recent, cond in (("single >= 3s", fdatasync_json("3.0s"), "single"),
                                    ("3 > 1s", fdatasync_json("1.05s") * 3, "burst")):
            with self.subTest(label):
                self.reset()
                self.journal = {300: recent, 60: recent}
                rc, doc, _ = self.wd("watchdog-arm")
                self.assertEqual(rc, 1, doc)
                self.assertIn("refusing to arm (same rule as every tick)", doc["reason"])
                self.assertEqual(doc["fdatasync_trip"]["condition"], cond)
                self.assertFalse(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_BASELINE)))
        # a blind 60 s read refuses even when the 300 s baseline read worked
        self.reset()
        real_run = self.w.run

        def blind_60s(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if tuple(argv[:4]) == ss.K3S_JOURNAL_ARGV_PREFIX and argv[4] == "-60s":
                return 1, "", "Failed to open journal: Input/output error"
            return real_run(argv, timeout)

        self.w.run = blind_60s  # type: ignore[method-assign]
        try:
            rc, doc, _ = self.wd("watchdog-arm")
        finally:
            self.w.run = real_run  # type: ignore[method-assign]
        self.assertEqual(rc, 1, doc)
        self.assertIn("cannot read the K3s journal", doc["reason"])
        self.assertIn("Input/output error", doc["reason"])
        self.assertFalse(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_BASELINE)))
        # custom flags on the arm apply to its refusal too
        self.reset()
        self.journal = {60: fdatasync_json("2.5s") * 2}
        rc, doc, _ = self.wd("watchdog-arm", "--fdatasync-max-secs", "5", "--fdatasync-burst-count", "2",
                             "--fdatasync-burst-secs", "2")
        self.assertEqual((rc, doc["fdatasync_trip"]["condition"]), (1, "burst"))
        self.reset()
        self.journal = {60: fdatasync_json("4.5s")}
        rc, doc, _ = self.wd("watchdog-arm", "--fdatasync-max-secs", "5", "--fdatasync-burst-count", "2",
                             "--fdatasync-burst-secs", "2")
        self.assertEqual(rc, 0, doc)

    def check_apply_threshold(self, arm_lines: int, rate: float, limit: int) -> None:
        for n, trips in ((0, False), (limit - 1, False), (limit, False), (limit + 1, True), (limit + 20, True)):
            with self.subTest(arm_lines=arm_lines, n=n):
                self.reset()
                self.journal[300] = K3S_CLEAN_JOURNAL + apply_slow_lines(arm_lines)
                self.assertEqual(self.arm()["baseline"]["k3s_apply_slow_per_min"], rate)
                self.journal[60] = K3S_CLEAN_JOURNAL + apply_slow_lines(n)
                if not trips:
                    self.assertEqual(self.assert_healthy()["journal"]["apply_slow"], n)
                    continue
                rec = self.assert_tripped("k3s_etcd_apply_slow_burst")
                self.assertEqual(rec["journal"]["apply_slow"], n)
                self.assertIn(f"{n} 'apply request took too long' lines in the last 60s", rec["triggers"][0]["detail"])
                self.assertIn(f"= {limit}:", rec["triggers"][0]["detail"])
                self.assertIn("apply request took too long", rec["journal"]["apply_slow_excerpt"][0])

    def test_apply_slow_burst_low_baseline_threshold_30(self) -> None:
        self.check_apply_threshold(0, 0.0, 30)

    def test_apply_slow_burst_floor_wins_over_small_baseline(self) -> None:
        self.check_apply_threshold(45, 9.0, 30)  # 3 x 9/min = 27 < 30

    def test_apply_slow_burst_high_baseline_threshold_45(self) -> None:
        self.check_apply_threshold(75, 15.0, 45)  # 75 lines in the 300 s arm window = 15/min

    def test_both_preemptive_triggers_recorded(self) -> None:
        self.arm()
        self.journal[60] = apply_slow_lines(31) + fdatasync_json("3s")
        rec = self.assert_tripped("k3s_etcd_slow_fdatasync")
        self.assertEqual([t["trigger"] for t in rec["triggers"]],
                         ["k3s_etcd_slow_fdatasync", "k3s_etcd_apply_slow_burst"])

    def test_arm_baseline_window_configurable_and_kept_on_redeploy(self) -> None:
        self.journal[600] = apply_slow_lines(20)
        rc, doc, err = self.wd("watchdog-arm", "--journal-baseline-secs", "600")
        self.assertEqual(rc, 0, err)
        self.assertEqual(doc["baseline"]["k3s_apply_slow_per_min"], 2.0)
        self.journal[300] = apply_slow_lines(300)
        again = self.arm()
        self.assertTrue(again["kept"])
        self.assertEqual(again["baseline"]["k3s_apply_slow_per_min"], 2.0, "soak-start rate is never re-baselined")
        for bad in ("59", "3601"):
            rc, _, err = self.wd("watchdog-arm", "--journal-baseline-secs", bad)
            self.assertEqual(rc, 2, err)

    def test_arm_refuses_blind_journal_or_stalling_etcd_disk(self) -> None:
        cases = {"journalctl failed": (1, "Failed to open journal: Permission denied", {}),
                 "journalctl missing": (127, "[Errno 2] No such file or directory: 'journalctl'", {}),
                 "no system journal access": (0, "Hint: You are currently not seeing messages from other users and "
                                                 "the system.\n      Users in groups 'adm', 'systemd-journal' can see "
                                                 "all messages.\n", {}),
                 "slow fdatasync >= 3s": (0, "", {60: fdatasync_json("3s")}),
                 "3 slow fdatasync > 1s": (0, "", {60: fdatasync_json("1.5s") * 3})}
        for label, (jrc, jerr, text) in cases.items():
            with self.subTest(label):
                self.reset()
                self.journal_rc, self.journal_err, self.journal = jrc, jerr, dict(text)
                rc, doc, _ = self.wd("watchdog-arm")
                self.assertEqual(rc, 1, doc)
                self.assertIn("refusing to arm", doc["reason"])
                self.assertFalse(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_BASELINE)))
                self.assertFalse(os.path.exists(os.path.join(self.wdir, ss.WATCHDOG_VOTER_START)))
        self.reset()
        self.journal = {60: fdatasync_json("1.0s") * 3 + fdatasync_json("2.99s")}
        self.arm()  # 1.0 s is not above the burst threshold, 2.99 s below the single limit

    def test_fast_tick_every_10s_for_15_min_then_every_30s(self) -> None:
        t0 = self.w.now
        self.assertEqual(self.arm()["voter_start"]["voter_started_at"], t0)
        full: list[int] = []
        for i in range(1, 121):  # 20 min of 10 s timer firings
            self.w.now = t0 + 10 * i
            self.wd_calls.clear()
            rc, doc = self.tick()
            self.assertEqual(rc, 0, doc)
            if self.journal_reads():
                full.append(10 * i)
                beat = json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_HEARTBEAT)))
                self.assertEqual((beat["ts"], beat["cadence_secs"]), (self.w.now, 10 if 10 * i < 900 else 30))
            else:
                self.assertTrue(doc["skipped"], doc)
                self.assertEqual(self.wd_calls, [], "a skipped firing probes nothing")
                beat = json.loads(read(os.path.join(self.wdir, ss.WATCHDOG_HEARTBEAT)))
                self.assertLessEqual(self.w.now - beat["ts"], ss.WATCHDOG_STALE_SECS)
        self.assertEqual([t for t in full if t < 900], list(range(10, 900, 10)), "every 10 s for the first 15 min")
        self.assertEqual([t for t in full if t >= 900], list(range(920, 1201, 30)), "then every 30 s")

    def test_steady_phase_still_trips_within_30s_and_trip_restops_every_firing(self) -> None:
        t0 = self.w.now
        self.arm()
        self.w.now = t0 + 2000
        self.assert_healthy()
        self.journal[60] = fdatasync_json("3s")
        self.w.now = t0 + 2010
        rc, doc = self.tick()
        self.assertEqual((rc, doc.get("skipped")), (0, True))
        self.w.now = t0 + 2030
        self.assert_tripped("k3s_etcd_slow_fdatasync")
        for u in self.units:
            self.units[u] = "active"  # something restarted the units
        self.wd_calls.clear()
        self.w.now = t0 + 2040  # 10 s later: a tripped switch never skips
        rc, _ = self.tick()
        self.assertEqual(rc, 1)
        self.assertIn("rk-shadow-node-1.service", self.stops())

    def test_redeploy_rearm_reopens_the_fast_window(self) -> None:
        t0 = self.w.now
        self.arm()
        self.w.now = t0 + 2000
        self.assert_healthy()
        self.w.now = t0 + 2010
        self.assertTrue(self.tick()[1]["skipped"])
        doc = self.arm()  # re-deploy: baseline kept, voter (re)started now
        self.assertTrue(doc["kept"])
        self.assertEqual(doc["voter_start"]["voter_started_at"], t0 + 2010)
        self.wd_calls.clear()
        self.w.now = t0 + 2020
        beat = self.assert_healthy()
        self.assertEqual((beat["cadence_secs"], beat["voter_started_at"]), (10, t0 + 2010))
        self.assertTrue(self.journal_reads())

    def test_journal_probe_failures_fail_safe(self) -> None:
        failures = {"journalctl exit 1": (1, "Failed to open journal: Input/output error"),
                    "journalctl missing": (127, "[Errno 2] No such file or directory: 'journalctl'"),
                    "blind read": (0, "Hint: You are currently not seeing messages from other users and the system.")}
        for label, (jrc, jerr) in failures.items():
            with self.subTest(label):
                self.reset()
                self.arm()
                self.journal_rc, self.journal_err = jrc, jerr
                for n in range(1, ss.WATCHDOG_JOURNAL_MAX_FAILURES):
                    beat = self.assert_healthy()  # a transient failure never kills the soak ...
                    self.assertEqual((beat["journal_failures"], beat["journal"]["ok"]), (n, False))
                    self.assertTrue(beat["journal"]["error"])
                rec = self.assert_tripped("k3s_journal_unreadable")  # ... a blind trigger does
                self.assertIn(f"{ss.WATCHDOG_JOURNAL_MAX_FAILURES} consecutive", rec["triggers"][0]["detail"])

    def test_journal_success_resets_failures_and_other_checks_still_run(self) -> None:
        self.arm()
        self.journal_rc, self.journal_err = 1, "Failed to open journal"
        for _ in range(ss.WATCHDOG_JOURNAL_MAX_FAILURES - 1):
            self.assert_healthy()
        self.journal_rc, self.journal_err = 0, ""
        self.assertEqual(self.assert_healthy()["journal_failures"], 0)
        self.journal_rc, self.journal_err = 1, "Failed to open journal"
        self.assertEqual(self.assert_healthy()["journal_failures"], 1)
        self.nrestarts = 3  # the journal still failing never masks the existing K3s checks
        rec = self.assert_tripped("k3s_restarted")
        self.assertEqual((rec["journal"]["ok"], rec["journal"]["failures"]), (False, 2))


class RcSoakReportTests(ReportHelpers):
    """Policy 18: `soak-report --rc` verifies the soak's binaries against the
    release-candidate manifest and records only final verdicts."""

    def setUp(self) -> None:
        super().setUp()
        rc_dir = os.path.join(os.path.dirname(HERE), "release-candidate")
        if not os.path.isdir(rc_dir):  # a mutation_check.py copy lives outside the repo
            self.skipTest("tools/release-candidate not next to this harness")
        if rc_dir not in sys.path:
            sys.path.insert(0, rc_dir)
        from test_hooks import _make_rc_fixture  # noqa: PLC0415
        self.rc, self.bins = _make_rc_fixture(__import__("pathlib").Path(self.tmp) / "rcroot")
        self.results = self.rc.parent / "results.jsonl"

    def rc_args(self) -> list[str]:
        return ["--rc", str(self.rc), "--rc-bin-dir", str(self.bins)]

    def entries(self) -> list[dict[str, Any]]:
        return [json.loads(l) for l in self.results.read_text().splitlines()] if self.results.exists() else []

    def ledger_days(self, days: float) -> None:
        recs = self.series(days)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60

    def test_pass_recorded_and_counts(self) -> None:
        self.ledger_days(1.0)
        rc, rep = self.report(*self.rc_args())
        self.assertEqual((rc, rep["verdict"], rep["rc"]["rc_id"]), (0, "PASS", "rc1"))
        (e,) = self.entries()
        self.assertEqual((e["gate"], e["verdict"], e["counts_for_gate"]), ("shadow-soak", "PASS", True))
        self.assertEqual(e["verified_binaries"], ["rk-shadow-mirror", "rustkube-server-single"])

    def test_in_progress_not_recorded(self) -> None:
        self.ledger_days(0.5)
        rc, rep = self.report(*self.rc_args())
        self.assertEqual((rc, rep["verdict"]), (3, "IN_PROGRESS"))
        self.assertEqual(self.entries(), [])

    def test_fail_recorded_not_counting(self) -> None:
        self.write([])
        rc, rep = self.report(*self.rc_args())
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        (e,) = self.entries()
        self.assertEqual((e["verdict"], e["counts_for_gate"]), ("FAIL", False))

    def test_negative_swapped_mirror_binary_refuses_sign_off(self) -> None:
        self.ledger_days(1.0)
        (self.bins / "rk-shadow-mirror").write_bytes(b"#!/bin/sh\necho dev-build\n")
        rc, out, err = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, *self.rc_args()])
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("digest mismatch for rk-shadow-mirror", err)
        self.assertEqual(self.entries(), [])

    def _mirror_override(self) -> str:
        import hashlib  # noqa: PLC0415
        mirror = self.bins / "rk-shadow-mirror"
        mirror.write_bytes(b"#!/bin/sh\necho mirror-with-source-qps\n")
        return f"rk-shadow-mirror={hashlib.sha256(mirror.read_bytes()).hexdigest()}@{'c' * 40}"

    def test_declared_mirror_override_recorded_and_counts(self) -> None:
        self.ledger_days(1.0)
        spec = self._mirror_override()
        rc, rep = self.report(*self.rc_args(), "--harness-override", spec)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"))
        (e,) = self.entries()
        self.assertEqual(e["verified_binaries"], ["rustkube-server-single"])
        self.assertEqual(e["harness_overrides"]["rk-shadow-mirror"]["commit"], "c" * 40)
        self.assertTrue(e["counts_for_gate"])

    def test_negative_override_sha_must_match_staged_mirror(self) -> None:
        self.ledger_days(1.0)
        spec = self._mirror_override()
        (self.bins / "rk-shadow-mirror").write_bytes(b"#!/bin/sh\necho swapped-after-declare\n")
        rc, out, err = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state,
                                      *self.rc_args(), "--harness-override", spec])
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("!= declared", err)
        self.assertEqual(self.entries(), [])

    def test_negative_duplicate_override_refused(self) -> None:
        self.ledger_days(1.0)
        spec = self._mirror_override()
        rc, out, err = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, *self.rc_args(),
                                      "--harness-override", f"rk-shadow-mirror={'e' * 64}@{'c' * 40}",
                                      "--harness-override", spec])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("more than once", err)
        self.assertEqual(self.entries(), [])

    def test_negative_server_override_refused(self) -> None:
        import hashlib  # noqa: PLC0415
        self.ledger_days(1.0)
        srv = self.bins / "rustkube-server-single"
        srv.write_bytes(b"#!/bin/sh\necho patched-server\n")
        spec = f"rustkube-server-single={hashlib.sha256(srv.read_bytes()).hexdigest()}@{'c' * 40}"
        rc, out, err = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state,
                                      *self.rc_args(), "--harness-override", spec])
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("not allowed for gate 'shadow-soak'", err)
        self.assertEqual(self.entries(), [])

    def test_negative_rc_without_bin_dir_is_usage_error(self) -> None:
        self.ledger_days(1.0)
        rc, _, err = self.run_main(["soak-report", *self.wd_args(), "--state-dir", self.state, "--rc", str(self.rc)])
        self.assertEqual(rc, 2)
        self.assertIn("go together", err)


if __name__ == "__main__":
    unittest.main()
