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
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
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
        self.uids = uids
        self.can_i = can_i if can_i is not None else {v: v in ("get", "list", "watch")
                                                     for v in ("get", "list", "watch", *ss.SOURCE_FORBIDDEN_VERBS)}
        self.readyz = (True, "ok")
        self.metrics = "apiserver_storage_db_total_size_in_bytes{cluster=\"a\"} 1048576\napiserver_storage_objects{resource=\"pods\"} 12\n"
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

    def can_i_list(self, ns: str) -> tuple[int, str, str]:
        """`kubectl auth can-i --list` table, tabwriter-shaped like kubectl's."""
        if ns in self.list_fail:
            return 1, "", "Error from server (Forbidden): selfsubjectrulesreviews is forbidden"
        star = [v for v in ("get", "list", "watch", *ss.SOURCE_FORBIDDEN_VERBS) if self.can_i.get(v)
                and (v in ss.SOURCE_READ_VERBS or not self.list_hides_cluster_writes)]
        rows = [("Resources", "Non-Resource URLs", "Resource Names", "Verbs"),
                ("selfsubjectaccessreviews.authorization.k8s.io", "[]", "[]", "[create]"),
                ("selfsubjectrulesreviews.authorization.k8s.io", "[]", "[]", "[create]"),
                ("selfsubjectreviews.authentication.k8s.io", "[]", "[]", "[create]")]
        if star:
            rows.append(("*.*", "[]", "[]", f"[{' '.join(star)}]"))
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

    def get_raw(self, path: str) -> tuple[int, str, str]:
        if path == "/version":
            return 0, json.dumps(self.version), ""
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
        self.unit = {"ActiveState": "active", "MainPID": "4242", "NRestarts": "0"}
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

    def set_proc(self, pid: int, rss_kib: int, fds: int, argv: list[str]) -> None:
        d = os.path.join(self.proc_root, str(pid))
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(os.path.join(d, "fd"))
        with open(os.path.join(d, "status"), "w") as fh:
            fh.write(f"Name:\trk-shadow-mirro\nVmPeak:\t 999999 kB\nVmRSS:\t {rss_kib} kB\n")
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
                elif a.startswith("--request-timeout="):
                    pass
                else:
                    rest.append(a)
            cl = self.clusters.get((os.path.realpath(kc), ctx))
            if cl is None:
                return 1, "", f"no fake cluster for {kc!r} ctx {ctx!r}"
            if rest[:2] == ["get", "--raw"]:
                return cl.get_raw(rest[2])
            if rest[:2] == ["config", "view"]:
                return 0, json.dumps({"clusters": [{"name": "c", "cluster": {"server": cl.server}}]}), ""
            if rest[:3] == ["auth", "can-i", "--list"]:
                ns = rest[3].split("=", 1)[1] if len(rest) > 3 and rest[3].startswith("--namespace=") else ""
                return cl.can_i_list(ns)
            if rest[:2] == ["auth", "can-i"]:
                ans = cl.can_i.get(rest[2], False)
                return (0 if ans else 1), ("yes\n" if ans else "no\n"), ""
            return 1, "", "unsupported"
        if prog == "systemctl":
            if "show" in argv:
                props = [a.split("=", 1)[1] for a in argv if a.startswith("--property=")]
                return 0, "".join(f"{p}={self.unit.get(p, '')}\n" for p in props), ""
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
                      stdout=self.out, stderr=self.err)

    def kubectl_subcommands(self) -> list[list[str]]:
        out = []
        for c in self.calls:
            if os.path.basename(c[0]) == "kubectl":
                out.append([a for a in c[1:] if not a.startswith("--kubeconfig=") and not a.startswith("--context=")
                            and not a.startswith("--request-timeout=")])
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
        self.ledger = os.path.join(self.state, "soak-ledger.jsonl")
        ss.write_identity_pin(self.state, self.live_identity(), self.w.now)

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

    def test_refuses_writable_source_credentials_unless_overridden(self) -> None:
        self.src.can_i["delete"] = True
        rc, checks = self.preflight()
        self.assertEqual(rc, 1)
        self.assertFalse(checks["source_credentials_readonly"]["ok"])
        rc, checks = self.preflight("--allow-writable-source-credentials")
        self.assertEqual(rc, 0)
        self.assertTrue(checks["source_credentials_readonly"].get("warning"))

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
        rc, out, _ = self.run_main(["check-health", *self.common(), "--mirror-unit", "rk-shadow-mirror.service",
                                    "--target-wal-dir", self.wal, *extra])
        self.assert_never_mutates_clusters()
        return rc, json.loads(out)

    def progress(self, i: int, **kw: float) -> dict[str, float]:
        base = {"source_gets_total": 1200 + i, "bookmarks_total": 300 + i}
        base.update(kw)
        return base

    def slos(self, rec: dict[str, Any]) -> set[str]:
        return {v["slo"] for v in rec["violations"]}


class CheckHealthTests(HealthHelpers):
    def test_healthy_sample_appends_ledger(self) -> None:
        rc, rec = self.sample()
        self.assertEqual(rc, 0, rec["violations"])
        self.assertTrue(rec["healthy"])
        self.assertEqual(rec["process"]["rss_bytes"], 200 * 1024 * 1024)
        self.assertEqual(rec["process"]["open_fds"], 40)
        self.assertEqual(rec["storage"]["wal_bytes"], 4096)
        self.assertEqual(rec["target"]["version"]["gitCommit"], "rustkube")
        self.assertEqual(rec["target"]["storage"]["apiserver_storage_db_total_size_in_bytes"], 1048576)
        ledger = ss.read_ledger(self.ledger)
        self.assertEqual(len(ledger.records), 1)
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
        self.w.verify_results = [(0, json.dumps({"diffs": [{"gvr": "v1/x"}]}))]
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


def synth_record(ts: float, healthy: bool = True, errors: float = 3, rss: int = 200 * ss.MIB,
                 drift: Optional[int] = None, restart: bool = False, slo: str = "unhealthy_watchers",
                 identity: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    return {
        "schema": ss.LEDGER_SCHEMA, "ts": ts, "time": ss.iso(ts), "healthy": healthy,
        "identity": IDENT_A if identity is None else identity,
        "violations": [] if healthy else [{"slo": slo, "detail": "x"}],
        "mirror": {"readyz_status": 200 if healthy else 503,
                   "metrics": {"rk_shadow_mirror_errors_total": errors, "rk_shadow_mirror_pending_gvrs": 0,
                               "rk_shadow_mirror_held_objects": 0,
                               "rk_shadow_mirror_unhealthy_watchers": 0 if healthy else 2}},
        "process": {"rss_bytes": rss, "open_fds": 40},
        "storage": {"wal_bytes": 4096},
        "target": {},
        "drift": {"checked": True, "persistent_objects": 0, "transient_objects": drift} if drift is not None else None,
        "derived": {"restart_detected": restart, "watch_stall_secs": 0.0},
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
        n = int(days * 86400 / self.STEP) + 1
        return [synth_record(start + i * self.STEP, drift=(1 if i % 6 == 0 else None), **kw) for i in range(n)]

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
        self.assertEqual(rep["uptime_pct"], 100.0)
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
        self.assertEqual(rep["healthy_secs"], rep["observed_secs"] - self.STEP)
        self.assertEqual(rep["violation_counts"], {"unhealthy_watchers": 1})
        self.assertEqual(rep["lag"]["max_unhealthy_watchers"], 2)

    def test_monitoring_gap_breaks_streak(self) -> None:
        recs = self.series(20.0) + self.series(15.0, start=self.T0 + 20 * 86400 + 3600)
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
        self.assertEqual(rep["verdict"], "PASS")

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
        for f in ("soak-ledger.jsonl", "pre-stop-metrics.prom", "pre-stop-readyz.txt", "journal.txt",
                  "target-wal/seg-000001", "rollback-report.json"):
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
        rc, checks = self.preflight("--allow-writable-source-credentials")
        self.assertEqual(rc, 0)
        self.assertTrue(checks["source_credentials_readonly"]["warning"])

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
        rc, checks = self.preflight("--allow-writable-source-credentials")
        self.assertEqual(rc, 0, "explicit override downgrades to a warning")
        self.assertTrue(checks["source_credentials_readonly"]["warning"])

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
        for key, cmd in (("exclusive_passive_target", "render-unit"), ("allow_writable_source_credentials", "preflight"),
                         ("allow_writable_source_credentials", "render-unit"), ("verify_drift", "check-health")):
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
        src = ss.ReadOnlyKubectl(self.w.env(), "kubectl", self.src_kc)
        with self.assertRaises(ss.SoakError):
            ss.check_source_readonly(src, "true")  # type: ignore[arg-type]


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
            return 1, json.dumps({"checked_gvrs": 1, "checked_source_objects": 1, "diffs": [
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
        rc, out, _ = self.run_main(["check-health", *self.common(), "--mirror-unit", "rk-shadow-mirror.service"])
        rec = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertIn("wal_unmonitored", self.slos(rec))
        self.assertIsNone(rec["storage"]["wal_bytes"])
        for bad in ("NaN", "-5", "+Inf"):
            self.w.now += 300
            self.tgt.metrics = f"apiserver_storage_db_total_size_in_bytes {bad}\n"
            rc, out, _ = self.run_main(["check-health", *self.common(), "--mirror-unit", "rk-shadow-mirror.service"])
            self.assertIn("wal_unmonitored", self.slos(json.loads(out)), bad)
        self.w.now += 300
        self.tgt.metrics = "apiserver_storage_db_total_size_in_bytes 2048\n"
        rc, out, _ = self.run_main(["check-health", *self.common(), "--mirror-unit", "rk-shadow-mirror.service"])
        rec = json.loads(out)
        self.assertNotIn("wal_unmonitored", self.slos(rec))
        self.assertEqual((rec["storage"]["wal_bytes"], rec["storage"]["wal_source"]),
                         (2048, "apiserver_storage_db_total_size_in_bytes"))
        self.w.now += 300
        self.tgt.metrics = ""
        rc, out, _ = self.run_main(["check-health", *self.common(), "--mirror-unit", "rk-shadow-mirror.service",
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
        rc, rec = self.sample()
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
        self.assertEqual(rep["future_samples"], len(recs) - 1)
        self.assertTrue(any("clock-skew" in r for r in rep["reasons"]))
        self.w.now = recs[-1]["ts"] - 30  # within the 60 s tolerance
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "PASS", rep["reasons"])
        self.w.now = recs[-1]["ts"] - 61
        self.assertEqual(self.report()[1]["verdict"], "FAIL")
        self.assertEqual(self.report("--slo", "max_clock_skew_secs=120")[1]["verdict"], "PASS")

    def test_identity_change_resets_streak(self) -> None:
        recs = self.series(20.0)
        recs += [dict(r, identity=IDENT_B) for r in self.series(15.0, start=recs[-1]["ts"] + self.STEP)]
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
        self.assertEqual(rep["identity_changes"], 1)
        self.assertEqual(rep["current_healthy_streak_secs"], 15 * 86400)
        self.assertEqual(rep["current_identity"], IDENT_B)
        self.assertEqual(rep["healthy_secs"], rep["observed_secs"] - self.STEP)

    def test_samples_without_identity_never_count(self) -> None:
        recs = self.series(30.0)
        for r in recs:
            r["identity"] = {"source": None, "target": None}
        self.write(recs)
        self.w.now = recs[-1]["ts"]
        rc, rep = self.report()
        self.assertEqual(rep["verdict"], "IN_PROGRESS")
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


if __name__ == "__main__":
    unittest.main()
