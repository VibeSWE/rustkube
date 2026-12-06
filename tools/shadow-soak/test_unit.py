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
import errno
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

RK_VERSION = {"major": "1", "minor": "37", "gitVersion": "v1.37.3", "gitCommit": "rustkube",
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
        bounds = ["0.005", "0.025", "0.1", "0.25", "0.5", "1", "+Inf"]
        for bound in bounds:
            if bound == "+Inf" or self.commit_latency_ms / 1000.0 <= float(bound):
                self.commit_buckets[bound] = self.commit_buckets.get(bound, 0) + self.commit_step
        self.commits += self.commit_step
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
                      unit_dirs=lambda scope: list(self.unit_dirs), stdout=self.out, stderr=self.err)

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
        self._file("data/store/wal/seg-000001", "x" * 4096)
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
        self.metrics_url = "http://127.0.0.1:9474/metrics"
        self.readyz_url = "http://127.0.0.1:9474/readyz"
        self.w.http[self.metrics_url] = (200, METRICS)
        self.w.http[self.readyz_url] = (200, "ok\n")
        #: three control-plane voters serving their RustKube smaps_rollup
        self.cp_urls = {f"cp-{i}": f"http://cp-{i}.cluster.invalid:9100/smaps_rollup" for i in (1, 2, 3)}
        for url in self.cp_urls.values():
            # 3 x 28 MiB = 84 MiB: inside the COMBINED 96 MiB 3-node gate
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
        return [*self.common(), *self.cp_args()]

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

    def run_main(self, argv: list[str]) -> tuple[int, str, str]:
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

    def test_metrics_fixture_parses_all_eighteen(self) -> None:
        values, problems = ss.mirror_metrics(ss.parse_prometheus(METRICS))
        self.assertEqual(problems, [])
        self.assertEqual(len(values), 18)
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
        self.assertEqual(parsed["--status-addr"], "127.0.0.1:9474")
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
        "violations": [] if healthy else [{"slo": slo, "detail": "x"}],
        "mirror": {"readyz_status": 200 if healthy else 503, "metrics": metrics},
        "process": {"rss_bytes": rss, "open_fds": 40},
        "storage": {"wal_bytes": 4096, "wal_source": "target_wal_dir", "state_free_bytes": 500 * ss.GIB},
        "target": {"version": {"compiler": "rustc", "gitCommit": "rustkube", "gitVersion": "v1.37.3"},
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
        rc, out, _ = self.run_main(["soak-report", "--state-dir", self.state, *extra])
        return rc, json.loads(out)


class SoakReportTests(ReportHelpers):
    def test_thirty_day_pass(self) -> None:
        recs = self.series(30.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 60
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "PASS", rep["reasons"])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["current_healthy_streak_secs"], 30 * 86400)
        # only the baseline sample (no predecessor window) is not healthy time
        self.assertEqual(rep["healthy_secs"], rep["observed_secs"] - self.STEP)
        self.assertEqual(rep["soak_progress_pct"], 100.0)
        self.assertTrue(rep["drift"]["cadence_ok"])
        self.assertEqual(rep["drift"]["max_transient_objects"], 1)

    def test_in_progress_before_thirty_days(self) -> None:
        recs = self.series(10.0)
        self.write(recs)
        self.w.now = recs[-1]["ts"] + 1
        rc, rep = self.report()
        self.assertEqual((rc, rep["verdict"]), (3, "IN_PROGRESS"))
        self.assertAlmostEqual(rep["soak_progress_pct"], 100 / 3, places=3)

    def test_unhealthy_snapshot_resets_streak_and_uptime(self) -> None:
        recs = self.series(31.0)
        bad = 2 * 86400 // int(self.STEP)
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
        recs = self.series(20.0) + self.series(15.0, start=self.T0 + 20 * 86400 + 3600)[1:]
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertEqual(rep["monitoring_gaps"], 1)
        self.assertEqual(rep["unknown_gap_secs"], 3600)
        self.assertEqual(rep["current_healthy_streak_secs"], 15 * 86400)
        self.assertEqual(rep["longest_healthy_streak_secs"], 20 * 86400)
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
        rc, _, _ = self.run_main(["soak-report", "--state-dir", self.state])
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
        for f in ("soak-ledger.jsonl", "journal.txt", "target-wal/seg-000001", "rollback-report.json"):
            self.assertTrue(os.path.isfile(os.path.join(fdir, f)), f)
        self.assertEqual(rep["manifest"]["target-wal/seg-000001"]["bytes"], 4096)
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
        recs = self.series(20.0)
        # B's first sample (its baseline) is measured against A's last: no window
        recs += [dict(r, identity=IDENT_B) for r in self.series(15.0, start=recs[-1]["ts"] + 2 * self.STEP)]
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertEqual(rep["identity_changes"], 1)
        self.assertEqual(rep["current_healthy_streak_secs"], 15 * 86400)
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
        rc, _, err = self.run_main(["soak-report", "--state-dir", self.state, "--slo", "max_clock_skew_secs=1e999"])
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
        self.assertIn("seg-000001", err)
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
            if str(path).endswith("seg-000001"):
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, *a, **k)

        with unittest.mock.patch.object(ss.os, "lstat", flaky):
            size, err = ss.dir_size(self.wal)
        self.assertIsNone(size)
        self.assertIn("Permission denied", err)

    def test_walk_error_invalidates(self) -> None:
        def broken_walk(top: Any, onerror: Any = None, **_k: Any) -> Any:
            yield top, [], ["seg-000001"]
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
        rc_rep, out_rep, _ = self.run_main(["soak-report", "--state-dir", self.state])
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
        os.unlink(os.path.join(self.wal, "seg-000001"))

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
        self._file("data/store/wal/seg-000002", "y" * 10)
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
            rc, stdout, _ = self.run_main(["soak-report", "--state-dir", self.state, "--report-out", out])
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
                    rc, stdout, err = self.run_main(["soak-report", "--state-dir", self.state, "--report-out", out])
                self.assertEqual(rc, 1)
                rep = json.loads(stdout)
                self.assertEqual(rep["verdict"], "FAIL", "verdict and exit status agree")
                self.assertTrue(any("cannot publish" in r for r in rep["reasons"]))
                self.assertEqual(read(out), "PREVIOUS REPORT\n", "destination untouched")
                self.assertEqual(sorted(os.listdir(outdir)), ["report.json"], "temp file removed")
        rc, stdout, _ = self.run_main(["soak-report", "--state-dir", self.state, "--report-out", out])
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
    """R5 P1-6: the gate is the COMBINED 3-node PSS <= 96 MiB, never per node;
    an override above 96 MiB is refused."""

    def serve(self, *kib: int) -> None:
        for url, k in zip(self.cp_urls.values(), kib):
            self.w.http[url] = (200, smaps_rollup(k))

    def test_combined_pss_gate(self) -> None:
        self.prime()
        rc, rec = self.sample(**self.progress(1))  # 3 x 28 MiB = 84 MiB
        self.assertEqual(rc, 0, rec["violations"])
        self.assertEqual(rec["control_plane"]["pss_total_bytes"], 84 * ss.MIB)
        for i, kib in enumerate(((64 * 1024,) * 3, (915 * 1024, 28 * 1024, 28 * 1024), (33 * 1024,) * 3)):
            with self.subTest(kib=kib):
                self.serve(*kib)
                rc, rec = self.sample(**self.progress(2 + i))
                self.assertEqual(rc, 1)
                self.assertIn("control_plane_pss", self.slos(rec))
                self.assertEqual(rec["control_plane"]["pss_total_bytes"], sum(kib) * 1024)

    def test_override_above_96_mib_refused(self) -> None:
        for raw in (f"{96 * ss.MIB + 1}", f"{200 * ss.MIB}", f"{915 * ss.MIB}"):
            with self.subTest(raw=raw), self.assertRaises(ss.SoakError):
                ss.merge_slo(ss.DEFAULT_SLO, None, [f"max_control_plane_pss_bytes={raw}"])
        self.assertEqual(ss.merge_slo(ss.DEFAULT_SLO, None, [f"max_control_plane_pss_bytes={96 * ss.MIB}"])
                         ["max_control_plane_pss_bytes"], 96 * ss.MIB)
        rc, _, err = self.run_main(["check-health", *self.health_common(), "--target-wal-dir", self.wal,
                                    "--slo", f"max_control_plane_pss_bytes={200 * ss.MIB}"])
        self.assertEqual(rc, 2, err)
        tmpl = json.loads(read(os.path.join(HERE, "soak-config.template.json")))
        self.assertLessEqual(tmpl["slo"]["max_control_plane_pss_bytes"], 96 * ss.MIB)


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
        self.assertEqual(rep["control_plane"]["combined_pss_limit_bytes"], 96 * ss.MIB)

    def test_combined_pss_over_96_mib_never_passes(self) -> None:
        for pss in ({"cp-1": 64 * ss.MIB, "cp-2": 64 * ss.MIB, "cp-3": 64 * ss.MIB},
                    {"cp-1": 915 * ss.MIB, "cp-2": 28 * ss.MIB, "cp-3": 28 * ss.MIB}):
            with self.subTest(pss=pss):
                rep = self.report_with(lambda cp, pss=pss: cp.update(pss_bytes=dict(pss)))
                self.assertNotEqual(rep["verdict"], "PASS")
                self.assertIn("control_plane_pss_total", rep["evidence_rejections"])
        # a looser report SLO cannot raise the 96 MiB ceiling
        rc, _ = self.run_main(["soak-report", "--state-dir", self.state, "--slo",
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
        os.unlink(os.path.join(self.wal, "seg-000001"))

    def test_empty_configured_dir_never_falls_back_to_gauge(self) -> None:
        self.prime()
        self.empty_wal()
        self._file("data/store/wal/seg-000002", "")  # a 0-byte segment is not WAL bytes
        self.assertIn("apiserver_storage_db_total_size_in_bytes{cluster=\"a\"} 1048576", self.tgt.metrics)
        rc, rec = self.sample(**self.progress(1))
        self.assertEqual(rc, 1)
        self.assertIn("wal_dir_empty", self.slos(rec))
        self.assertEqual((rec["storage"]["wal_bytes"], rec["storage"]["wal_source"]), (None, None))
        self.assertFalse(ss.has_wal_bytes(self.wal))
        # a symlink has a non-zero link size but is not WAL content
        os.symlink(self.unit_file, os.path.join(self.wal, "seg-link"))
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
        rc, stdout, _ = self.run_main(["soak-report", "--state-dir", self.state, "--report-out", self.out])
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


if __name__ == "__main__":
    unittest.main()
