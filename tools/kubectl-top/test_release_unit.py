#!/usr/bin/env python3
"""Unit tests of `test_release_server.py` and `run.sh` that need no server,
no kubectl and no root: the pure helpers, `run.sh`'s stage validation
(`RK_TOP_STAGES=releas` must fail, not select nothing) and subprocess tests
of the release server's signal-safe lifecycle (SIGTERM during spawn, during
the run and during shutdown leave zero surviving children). They use
`unittest` assertions only, so they pass identically under `python3`,
`python3 -O` and `python3 -OO`:

    python3 -m unittest -v tools/kubectl-top/test_release_unit.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_release_server as rs  # noqa: E402

RUN_SH = HERE / "run.sh"


def py_flags() -> list[str]:
    """This interpreter's `-O` / `-OO` / `-B` for child Pythons."""
    flags = ["-" + "O" * sys.flags.optimize] if sys.flags.optimize else []
    if sys.flags.dont_write_bytecode:
        flags.append("-B")
    return flags


class Quantities(unittest.TestCase):
    def test_parse_quantity_nano(self) -> None:
        cases = {
            "250m": 250 * 10**6,
            "1": 10**9,
            "1.5": 15 * 10**8,
            "64Mi": 64 * 2**20 * 10**9,
            "1Gi": 2**30 * 10**9,
            "250000000n": 250 * 10**6,
            "2k": 2000 * 10**9,
            "0": 0,
        }
        for q, want in cases.items():
            self.assertEqual(rs.parse_quantity_nano(q), want, q)
        for bad in ("", "abc", "1Zi", "-1", "1.5.5"):
            with self.assertRaises(rs.CheckFailed, msg=bad):
                rs.parse_quantity_nano(bad)

    def test_cells(self) -> None:
        self.assertEqual(rs.cpu_cell_milli("250m"), 250)
        self.assertEqual(rs.cpu_cell_milli("2"), 2000)
        self.assertEqual(rs.mem_cell_bytes("40Mi"), 40 * rs.MI)
        self.assertEqual(rs.mem_cell_bytes("1Gi"), 1024 * rs.MI)
        for bad in ("", "1.5", "m", "-3m"):
            with self.assertRaises(rs.CheckFailed, msg=bad):
                rs.cpu_cell_milli(bad)
        for bad in ("12", "12M", "Mi"):
            with self.assertRaises(rs.CheckFailed, msg=bad):
                rs.mem_cell_bytes(bad)

    def test_close_enough(self) -> None:
        self.assertTrue(rs.close_enough(250, 240, 0.35, 30))
        self.assertTrue(rs.close_enough(0, 20, 0.35, 30))  # absolute floor
        self.assertTrue(rs.close_enough(130, 100, 0.35, 0))  # relative to the larger value
        self.assertFalse(rs.close_enough(250, 100, 0.35, 30))
        self.assertFalse(rs.close_enough(0, 100, 0.35, 30))

    def test_sorted_desc(self) -> None:
        self.assertTrue(rs.sorted_desc([3, 3, 1]))
        self.assertTrue(rs.sorted_desc([]))
        self.assertFalse(rs.sorted_desc([1, 2]))


class Cgroups(unittest.TestCase):
    def test_working_set_of_a_leaf_and_the_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "memory.current").write_text("1000\n")
            (d / "memory.stat").write_text("anon 10\nfile 20\ninactive_file 300\n")
            self.assertEqual(rs.cgroup_working_set(d), 700)
            (d / "memory.current").unlink()  # the root: no memory.current
            (d / "memory.stat").write_text("anon 500\nfile 300\ninactive_file 100\n")
            self.assertEqual(rs.cgroup_working_set(d), 700)
            (d / "memory.stat").write_text("anon 5\nfile 0\ninactive_file 100\n")
            self.assertEqual(rs.cgroup_working_set(d), 0)

    def test_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(rs.cgroup_working_set(Path(td)))
            self.assertIsNone(rs.cgroup_cpu_usec(Path(td)))

    def test_cpu_usec_and_rate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "cpu.stat").write_text("usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\n")
            self.assertEqual(rs.cgroup_cpu_usec(d), 123456)
            (d / "cpu.stat").write_text("user_usec 1\n")
            self.assertIsNone(rs.cgroup_cpu_usec(d))
        self.assertEqual(rs.rate_milli(0, 10.0, 2_000_000, 18.0), 250)
        with self.assertRaises(rs.CheckFailed):
            rs.rate_milli(0, 5.0, 1, 5.0)

    def test_proc_stat_busy(self) -> None:
        stat = "cpu  100 5 50 1000 30 2 3 7 0 0\ncpu0 1 1 1 1 1 1 1 1 0 0\n"
        self.assertEqual(rs.proc_stat_busy_usec(stat), (100 + 5 + 50 + 2 + 3 + 7) * 10_000)
        self.assertIsNone(rs.proc_stat_busy_usec("intr 1\n"))
        self.assertIsNone(rs.proc_stat_busy_usec("cpu  1 2 3\n"))

    def test_proc_cgroup_path(self) -> None:
        self.assertEqual(rs.proc_cgroup_path("0::/rk/pod-u1/ctr-c1-0\n"), "/rk/pod-u1/ctr-c1-0")
        self.assertEqual(rs.proc_cgroup_path("0::/\n"), "/")
        self.assertIsNone(rs.proc_cgroup_path("1:name=systemd:/x\n"))

    def test_marker_pids_and_cgroup(self) -> None:
        marker = rs.marker_of(rs.NS_A, "burn-0", "burner", "run1")
        self.assertEqual(marker, "rk-top.run1.top-a.burn-0.burner")
        with tempfile.TemporaryDirectory() as td:
            proc, root = Path(td) / "proc", Path(td) / "cg"

            def task(pid: int, argv: list[str], cg: str) -> None:
                d = proc / str(pid)
                d.mkdir(parents=True)
                (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
                (d / "cgroup").write_text(f"0::{cg}\n")

            script = rs.container_script(rs.Ctr("burner", 40, busy=True))
            task(10, ["/bin/busybox", "sh", "-c", script, marker], "/rk/pod-a/ctr-b-0")
            task(11, ["/bin/busybox", "sh", "-c", script, marker], "/rk/pod-a/ctr-b-0")  # $(...) subshell
            task(12, ["/bin/busybox", "sh", "-c", script, marker + "x"], "/rk/pod-b/ctr-c-0")
            task(13, ["/bin/busybox", "yes"], "/rk/pod-a/ctr-b-0")
            task(14, ["/usr/bin/grep", "sh", "-c", script, marker], "/elsewhere")
            (proc / "self").mkdir()
            self.assertEqual(rs.marker_pids(marker, proc), [10, 11])
            self.assertEqual(rs.marker_cgroup(marker, proc, root), root / "rk" / "pod-a" / "ctr-b-0")
            with self.assertRaises(rs.CheckFailed):
                rs.marker_cgroup("rk-top.absent", proc, root)
            task(15, ["/bin/busybox", "sh", "-c", script, marker], "/rk/pod-z/ctr-b-1")
            with self.assertRaises(rs.CheckFailed):  # two cgroups: ambiguous
                rs.marker_cgroup(marker, proc, root)

    def test_concurrent_runs_isolate_their_markers(self) -> None:
        """Two gates on one host at once: same workloads (namespace, pod,
        container), one `/proc`, one cgroup hierarchy. Distinct run IDs
        give distinct markers, and each run only matches inside its own
        cgroup base, so neither ever sees the other's container."""
        ids = {rs.new_run_id() for _ in range(64)}
        self.assertEqual(len(ids), 64)
        run_a, run_b = sorted(ids)[:2]
        self.assertNotEqual(rs.marker_of(rs.NS_A, "burn-0", "burner", run_a),
                            rs.marker_of(rs.NS_A, "burn-0", "burner", run_b))
        with tempfile.TemporaryDirectory() as td:
            proc, root = Path(td) / "proc", Path(td) / "cg"
            (proc / "self").mkdir(parents=True)
            script = rs.container_script(rs.Ctr("burner", 40, busy=True))
            base = {r: root / f"rk-kubectl-top-{r}" for r in (run_a, run_b)}
            pid = iter(range(100, 1000))

            def task(run: str, marker_run: str, leaf: str) -> None:
                d = proc / str(next(pid))
                d.mkdir()
                argv = ["/bin/busybox", "sh", "-c", script, rs.marker_of(rs.NS_A, "burn-0", "burner", marker_run)]
                (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
                (d / "cgroup").write_text(f"0::/{base[run].relative_to(root)}/rustkube/{leaf}\n")

            for run in (run_a, run_b):
                task(run, run, "pod-x/ctr-0")
                task(run, run, "pod-x/ctr-0")  # its `$(...)` subshell
            for run in (run_a, run_b):
                got = rs.marker_cgroup(rs.marker_of(rs.NS_A, "burn-0", "burner", run), proc, root, scope=base[run])
                self.assertEqual(got, base[run] / "rustkube" / "pod-x" / "ctr-0")
            # Even a process carrying run A's marker inside run B's cgroups
            # (an ID collision) is never matched by run A: the lookup is
            # scoped to A's own cgroup subtree.
            task(run_b, run_a, "pod-y/ctr-0")
            got = rs.marker_cgroup(rs.marker_of(rs.NS_A, "burn-0", "burner", run_a), proc, root, scope=base[run_a])
            self.assertEqual(got, base[run_a] / "rustkube" / "pod-x" / "ctr-0")
            with self.assertRaises(rs.CheckFailed):  # unscoped: ambiguous
                rs.marker_cgroup(rs.marker_of(rs.NS_A, "burn-0", "burner", run_a), proc, root)
            # A scope prefix that is only a string prefix never matches.
            with self.assertRaises(rs.CheckFailed):
                rs.marker_cgroup(rs.marker_of(rs.NS_A, "burn-0", "burner", run_b), proc, root,
                                 scope=root / "rk-kubectl-top")
        # The run's cgroup base and Gate scoping follow the run ID.
        node = rs.RealNode(Path(td), Path(td), Path(td), run_id=run_a)
        self.assertEqual(node.cg_base, rs.CGROUP_ROOT / f"rk-kubectl-top-{run_a}")
        self.assertEqual(node.server_cgroup.parent, node.cg_base)
        self.assertEqual(node.rt_cgroup_parent.parent, node.cg_base)


class Workloads(unittest.TestCase):
    IMAGE = "127.0.0.1:5000/rustkube/first-pod:v1"

    def test_pod_doc_has_native_sidecar_and_markers(self) -> None:
        spec = rs.PODS[(rs.NS_A, "sidecar-0")]
        doc = rs.pod_doc(rs.NS_A, "sidecar-0", spec, self.IMAGE, "run1")
        self.assertEqual(doc["metadata"], {"name": "sidecar-0", "namespace": rs.NS_A, "labels": spec["labels"]})
        self.assertFalse(doc["spec"]["automountServiceAccountToken"])
        (init,) = doc["spec"]["initContainers"]
        self.assertEqual((init["name"], init["restartPolicy"]), ("shipper", "Always"))
        self.assertEqual(init["command"][-1], rs.marker_of(rs.NS_A, "sidecar-0", "shipper", "run1"))
        self.assertEqual(init["command"][:3], [rs.BB, "sh", "-c"])
        self.assertIn("head -c 16777216", init["command"][3])
        (app,) = doc["spec"]["containers"]
        self.assertNotIn("restartPolicy", app)
        self.assertEqual(app["image"], self.IMAGE)
        burn = rs.pod_doc(rs.NS_A, "burn-0", rs.PODS[(rs.NS_A, "burn-0")], self.IMAGE, "run1")
        self.assertNotIn("initContainers", burn["spec"])
        self.assertEqual(burn["spec"]["containers"][0]["resources"]["limits"], {"cpu": "250m"})
        self.assertIn("while :; do :; done", burn["spec"]["containers"][0]["command"][3])
        idle = rs.pod_doc(rs.NS_B, "idle-0", rs.PODS[(rs.NS_B, "idle-0")], self.IMAGE, "run1")
        self.assertEqual(idle["spec"]["containers"][0]["command"][3], f":; while :; do {rs.BB} sleep 1; done")

    def test_metered_containers(self) -> None:
        self.assertEqual(rs.metered(rs.PODS[(rs.NS_A, "sidecar-0")]), ["app", "shipper"])
        self.assertEqual(rs.metered(rs.PODS[(rs.NS_A, "init-only-0")]), ["wait"])
        self.assertEqual(rs.metered(rs.PODS[(rs.NS_A, "burn-0")]), ["burner"])
        # Every pod covers the cases blocker 3 is about.
        self.assertTrue(any(c.sidecar for s in rs.PODS.values() for c in s["init"]))
        self.assertTrue(any(s.get("blocked") for s in rs.PODS.values()))

    def test_pod_started(self) -> None:
        spec = rs.PODS[(rs.NS_A, "sidecar-0")]
        run = {"running": {"startedAt": "x"}}
        pod = {"status": {"initContainerStatuses": [{"name": "shipper", "state": run}],
                          "containerStatuses": [{"name": "app", "state": {"waiting": {}}}]}}
        self.assertFalse(rs.pod_started(pod, spec))
        pod["status"]["containerStatuses"][0]["state"] = run
        self.assertTrue(rs.pod_started(pod, spec))
        blocked = rs.PODS[(rs.NS_A, "init-only-0")]
        self.assertTrue(rs.pod_started({"status": {"initContainerStatuses": [{"name": "wait", "state": run}]}}, blocked))
        self.assertFalse(rs.pod_started({}, blocked))

    def test_selectors(self) -> None:
        self.assertEqual(rs.pods_where(rs.NS_B), [(rs.NS_B, "idle-0")])
        self.assertEqual(rs.pods_where(labels={"tier": "frontend"}), [(rs.NS_A, "burn-0"), (rs.NS_A, "sidecar-0")])
        self.assertEqual(sorted(rs.pods_where(values={"app": {"db", "batch"}})), [(rs.NS_A, "init-only-0"), (rs.NS_B, "idle-0")])

    def test_rbac_docs_bind_the_right_subjects(self) -> None:
        docs = rs.rbac_docs()
        kinds = [d["kind"] for d in docs]
        self.assertEqual(kinds.count("ServiceAccount"), 3)
        crb = next(d for d in docs if d["kind"] == "ClusterRoleBinding")
        self.assertEqual(crb["subjects"][0]["name"], rs.CLUSTER_READER)
        rb = next(d for d in docs if d["kind"] == "RoleBinding")
        self.assertEqual((rb["metadata"]["namespace"], rb["subjects"][0]["name"]), (rs.NS_A, rs.NS_READER))
        self.assertFalse(any(rs.NOBODY == s.get("name") for d in docs for s in d.get("subjects", [])))


class RealRuntime(unittest.TestCase):
    def test_server_cmd_is_the_real_runtime(self) -> None:
        cmd = rs.server_cmd(Path("/b"), Path("/w"), Path("/run/rustkube"), Path("/sys/fs/cgroup/rk/rustkube"),
                            Path("/w/net.d"), Path("/w/cni"), "127.0.0.1:5000", 6443, 10260)
        self.assertEqual(cmd[:4], ["/b/rustkube-server-single", "server", "--single-node", "--spawn-runtime"])
        self.assertNotIn("--fake-runtime", cmd)
        self.assertIn("--enable-metrics-api", cmd)
        self.assertNotIn("--no-metrics-api", cmd)

        def flag(name: str) -> str:
            return cmd[cmd.index(name) + 1]

        self.assertEqual(flag("--rt-cgroup-parent"), "/sys/fs/cgroup/rk/rustkube")
        self.assertEqual(flag("--runtime-bin-dir"), "/b")
        self.assertEqual(flag("--runtime-socket"), "/run/rustkube/rt.sock")
        self.assertEqual(flag("--insecure-registry"), "127.0.0.1:5000")
        self.assertEqual(flag("--bind-addr"), "127.0.0.1:6443")
        self.assertEqual(flag("--node-name"), rs.NODE)

    def test_cni_conflist(self) -> None:
        doc = rs.cni_conflist(Path("/w/ipam"))
        (bridge,) = doc["plugins"]
        self.assertEqual((bridge["type"], bridge["bridge"]), ("bridge", rs.CNI_BRIDGE))
        self.assertEqual(bridge["ipam"]["ranges"], [[{"subnet": rs.CNI_SUBNET, "gateway": rs.CNI_GATEWAY}]])
        self.assertEqual(bridge["ipam"]["dataDir"], "/w/ipam")

    def test_without_privileges_it_is_never_green(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = rs.main(["--bin-dir", td])
        self.assertEqual(rc, rs.EXIT_SKIP)
        self.assertNotEqual(rc, 0)
        self.assertIn("NOT a pass", err.getvalue())
        if os.geteuid() != 0:
            self.assertIn("needs root", err.getvalue())


class Extension(unittest.TestCase):
    def test_extension_docs(self) -> None:
        (svc, eps), patch = rs.extension_docs(b"PEM")
        self.assertEqual((svc["metadata"]["name"], svc["metadata"]["namespace"]), (rs.EXT_SVC, rs.EXT_NS))
        self.assertNotIn("selector", svc["spec"])
        self.assertEqual(svc["spec"]["ports"][0]["targetPort"], rs.EXT_PORT)
        self.assertEqual(eps["metadata"]["labels"]["kubernetes.io/service-name"], rs.EXT_SVC)
        self.assertNotEqual(eps["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
                            "endpointslice-controller.k8s.io")
        self.assertEqual(eps["endpoints"][0]["addresses"], [rs.EXT_IP])
        self.assertEqual(eps["ports"][0]["port"], rs.EXT_PORT)
        self.assertEqual(patch["spec"]["service"], {"namespace": rs.EXT_NS, "name": rs.EXT_SVC, "port": 443})
        self.assertEqual(patch["spec"]["caBundle"], "UEVN")

    def test_extension_reply(self) -> None:
        code, doc = rs.extension_reply(rs.GV)
        self.assertEqual((code, doc["kind"]), (200, "APIResourceList"))
        self.assertEqual({r["name"] for r in doc["resources"]}, {"nodes", "pods"})
        code, doc = rs.extension_reply(f"{rs.GV}/nodes")
        self.assertEqual([i["metadata"]["name"] for i in doc["items"]], [rs.REMOTE_NODE])
        self.assertEqual(rs.extension_reply("/nope")[0], 404)


class Parsing(unittest.TestCase):
    def test_table_and_columns(self) -> None:
        out = "NAME          CPU(cores)   CPU(%)   MEMORY(bytes)   MEMORY(%)\nrk-top-node   37m          1%       812Mi           10%\n"
        header, rows = rs.table(out)
        self.assertEqual(rows, [["rk-top-node", "37m", "1%", "812Mi", "10%"]])
        self.assertEqual(rs.column(header, "CPU(%)", "CPU%"), 2)
        self.assertEqual(rs.column(["CPU%"], "CPU(%)", "CPU%"), 0)
        with self.assertRaises(rs.CheckFailed):
            rs.column(header, "NOPE")
        with self.assertRaises(rs.CheckFailed):
            rs.table("")
        self.assertEqual(rs.table("a b\n\nc d\n", headers=False), ([], [["a", "b"], ["c", "d"]]))

    def test_api_resources_verbs(self) -> None:
        old = "pods metrics.k8s.io/v1beta1 true PodMetrics [get list]".split()
        self.assertEqual(rs.api_resources_verbs(old, "PodMetrics"), ["get", "list"])
        new = "nodes metrics.k8s.io/v1beta1 false NodeMetrics list,get".split()
        self.assertEqual(rs.api_resources_verbs(new, "NodeMetrics"), ["get", "list"])
        for bad in (["pods", "get,list"], ["pods", "PodMetrics"], ["pods", "PodMetrics", "get,LIST!"]):
            with self.assertRaises(rs.CheckFailed, msg=bad):
                rs.api_resources_verbs(bad, "PodMetrics")

    def test_forbidden_status(self) -> None:
        self.assertEqual(rs.forbidden_status('{"kind":"Status","code":403}')["code"], 403)
        self.assertEqual(rs.forbidden_status("<html>"), {})
        self.assertEqual(rs.forbidden_status("[1]"), {})

    def test_mem_total(self) -> None:
        self.assertEqual(rs.mem_total_bytes("MemFree: 1 kB\nMemTotal:  2048 kB\n"), 2048 * 1024)
        self.assertIsNone(rs.mem_total_bytes("MemFree: 1 kB\n"))


class AlwaysOnChecks(unittest.TestCase):
    def test_expect_raises_under_any_optimization_level(self) -> None:
        with self.assertRaises(rs.CheckFailed):
            rs.expect(False, "boom")
        rs.expect(True)

    def test_gate_check_counts_failures(self) -> None:
        class K:
            slot = "1.37"

        gate = rs.Gate.__new__(rs.Gate)
        gate.k = K()
        gate.passed = gate.failed = 0
        gate.failures = []

        def bad() -> str:
            rs.expect(False, "nope")
            return "unreachable"

        with contextlib.redirect_stdout(io.StringIO()):
            gate.check("ok", lambda: "fine")
            gate.check("bad", bad)
        self.assertEqual((gate.passed, gate.failed), (1, 1))
        self.assertIn("nope", gate.failures[0])


class RunShStages(unittest.TestCase):
    """`run.sh` validates `RK_TOP_STAGES` before running anything (an invalid
    value never reaches a stage, so these never recurse into the gate)."""

    def run_sh(self, stages: str | None, print_only: bool = False) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("RK_TOP_")}
        if stages is not None:
            env["RK_TOP_STAGES"] = stages
        if print_only:
            env["RK_TOP_PRINT_STAGES"] = "1"
        return subprocess.run(["bash", str(RUN_SH)], env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=60)

    def test_misspelled_stage_fails(self) -> None:
        r = self.run_sh("releas")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("unknown stage 'releas'", r.stderr)
        self.assertEqual(r.stdout, "")

    def test_empty_and_blank_names_fail(self) -> None:
        for bad in ("", " ", ",", "unit,,release", ",unit", "unit,release,", "unit,relase"):
            r = self.run_sh(bad)
            self.assertEqual(r.returncode, 2, f"RK_TOP_STAGES={bad!r}: {r.stderr}")
            self.assertIn("ERROR", r.stderr)
            self.assertEqual(r.stdout, "", bad)

    def test_valid_selections(self) -> None:
        for stages, want in ((None, "unit,fixture,release"), ("release", "release"), ("unit release", "unit,release"),
                             (" unit , fixture\trelease ", "unit,fixture,release")):
            r = self.run_sh(stages, print_only=True)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, want), f"{stages!r}: {r.stderr}")


DRIVER = r'''
import json, os, signal, sys, threading, time
sys.path.insert(0, sys.argv[1])
import test_release_server as rs
from skewharness.util import Interrupted, SignalGuard, kill_children

scenario, workdir = sys.argv[2], sys.argv[3]
report = os.path.join(workdir, "report.json")
pidfile = os.path.join(workdir, "server.pids")
fake = ["bash", "-c", 'trap "sleep 2; exit 0" TERM; sleep 300 & echo "$$ $!" > "$0"; while :; do wait; done', pidfile]
state = {}

def write():
    with open(report, "w") as f:
        json.dump(state, f)

def wait_pidfile():
    end = time.monotonic() + 10
    while not (os.path.exists(pidfile) and os.path.getsize(pidfile)):
        if time.monotonic() > end:
            raise SystemExit("fake server never started")
        time.sleep(0.02)

def sigterm_later(*delays):
    def run():
        for d in delays:
            time.sleep(d)
            os.kill(os.getpid(), signal.SIGTERM)
    threading.Thread(target=run, daemon=True).start()

if scenario == "spawn":
    real = rs.subprocess.Popen
    def popen(*a, **kw):
        p = real(*a, **kw)
        state["pgid"] = p.pid
        write()
        os.kill(os.getpid(), signal.SIGTERM)  # between spawn and registration
        os.kill(os.getpid(), signal.SIGTERM)  # a second one is ignored
        return p
    rs.subprocess.Popen = popen

server = rs.ReleaseServer(fake, os.path.join(workdir, "server.log"), stop_timeout=20)
with SignalGuard() as guard:
    try:
        with server:
            state["pgid"] = server.proc.pid
            write()
            wait_pidfile()
            if scenario == "running":
                sigterm_later(0.1, 0.5)  # while serving, then again during shutdown
                time.sleep(30)
            elif scenario == "shutdown":
                sigterm_later(0.3, 0.3)  # both during the 2 s graceful stop
        state.update(rc=server.returncode, registered=server.proc is not None)
        write()
    except Interrupted as exc:
        with guard.deferred():
            kill_children()
        state.update(rc=server.returncode, registered=server.proc is not None, interrupted=exc.signum)
        write()
        sys.exit(exc.exit_code)
'''


class SignalSafety(unittest.TestCase):
    """The release server (here a stand-in that takes 2 s to stop gracefully
    and forks a long-lived worker) is spawned, registered, stopped and reaped
    under SIGTERM at each stage of its life, with no child surviving."""

    def scenario(self, name: str) -> tuple[int, dict, list[int]]:
        with tempfile.TemporaryDirectory() as td:
            drv = Path(td) / "driver.py"
            drv.write_text(DRIVER)
            r = subprocess.run([sys.executable, *py_flags(), str(drv), str(HERE), name, td],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
            report = json.loads((Path(td) / "report.json").read_text())
            pids_file = Path(td) / "server.pids"
            pids = [int(x) for x in pids_file.read_text().split()] if pids_file.is_file() else []
        self.assertIn("pgid", report, r.stderr)
        self.assert_gone(report["pgid"], pids, r.stderr)
        return r.returncode, report, pids

    def assert_gone(self, pgid: int, pids: list[int], why: str) -> None:
        end = time.monotonic() + 10
        while time.monotonic() < end:
            alive = [p for p in pids if self.exists(lambda: os.kill(p, 0))]
            if not alive and not self.exists(lambda: os.killpg(pgid, 0)):
                return
            time.sleep(0.05)
        self.fail(f"process group {pgid} / pids {pids} survived:\n{why}")

    @staticmethod
    def exists(probe) -> bool:
        try:
            probe()
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def test_clean_run(self) -> None:
        rc, report, pids = self.scenario("normal")
        self.assertEqual(rc, 0)
        self.assertEqual((report["rc"], report["registered"]), (0, False))
        self.assertEqual(len(pids), 2)

    def test_sigterm_during_spawn(self) -> None:
        rc, report, _ = self.scenario("spawn")
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertEqual(report["interrupted"], signal.SIGTERM)
        self.assertFalse(report["registered"])
        self.assertIsNotNone(report["rc"])

    def test_sigterm_while_running_and_again_during_shutdown(self) -> None:
        rc, report, pids = self.scenario("running")
        self.assertEqual(rc, 128 + signal.SIGTERM)
        # The second SIGTERM did not cut the graceful stop short: the
        # server's own TERM handler ran to completion (exit 0) and was reaped.
        self.assertEqual((report["rc"], report["registered"]), (0, False))
        self.assertEqual(len(pids), 2)

    def test_sigterms_during_shutdown(self) -> None:
        rc, report, pids = self.scenario("shutdown")
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertEqual((report["rc"], report["registered"]), (0, False))
        self.assertEqual(len(pids), 2)


LEADER = r'''
import signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)  # never stops gracefully
c = subprocess.Popen(["sleep", "300"], start_new_session=True)  # like rustkube-anchor
with open(sys.argv[1], "w") as f:
    f.write(str(c.pid))
time.sleep(300)
'''


class ForcedShutdown(unittest.TestCase):
    """A server that ignores SIGTERM is force-stopped: its child in a
    SEPARATE session / process group (the managed runtime's anchor and
    `rustkube-rt`) must die too — `killpg` of the server's group alone never
    reaches it."""

    def spawn(self, td: str, **kw) -> tuple[rs.ReleaseServer, int]:
        pidfile = Path(td) / "child.pid"
        server = rs.ReleaseServer([sys.executable, *py_flags(), "-c", LEADER, str(pidfile)],
                                  Path(td) / "server.log", stop_timeout=0.5, **kw)
        server.__enter__()
        end = time.monotonic() + 20
        while not (pidfile.is_file() and pidfile.read_text().strip()):
            self.assertLess(time.monotonic(), end, server.tail())
            time.sleep(0.02)
        child = int(pidfile.read_text())
        self.assertNotEqual(os.getpgid(child), os.getpgid(server.proc.pid))
        self.assertNotEqual(os.getsid(child), os.getsid(server.proc.pid))
        return server, child

    def assert_dead(self, pid: int) -> None:
        end = time.monotonic() + 10
        while rs.pid_alive(pid):
            self.assertLess(time.monotonic(), end, f"pid {pid} survived the forced shutdown")
            time.sleep(0.02)

    def test_forced_shutdown_kills_a_child_in_another_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            server, child = self.spawn(td)
            leader = server.proc.pid
            server.__exit__(None, None, None)
            self.assertIsNone(server.proc)
            self.assertEqual(server.returncode, -signal.SIGKILL)
            self.assert_dead(child)
            self.assertFalse(rs.pid_alive(leader))

    def test_cgroup_sweep_kills_every_listed_process(self) -> None:
        """The run-owned cgroup path (`cgroup.kill`, else each `cgroup.procs`
        PID of the whole subtree): here a stand-in hierarchy listing a
        `setsid` process two levels down."""
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / "cg"
            (cg / "rustkube" / "anchor").mkdir(parents=True)
            p = subprocess.Popen(["sleep", "300"], start_new_session=True)
            try:
                (cg / "cgroup.procs").write_text("")
                (cg / "rustkube" / "anchor" / "cgroup.procs").write_text(f"{p.pid}\n")
                self.assertEqual(rs.cgroup_tree_pids(cg), [p.pid])
                self.assertEqual(rs.kill_cgroup_tree(cg, timeout=10), [p.pid])
                self.assertEqual(p.wait(timeout=10), -signal.SIGKILL)
                self.assertEqual(rs.cgroup_tree_pids(cg), [])
                self.assertEqual((cg / "cgroup.kill").read_text(), "1")
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()


class CleanExitLeftover(unittest.TestCase):
    """Astra R3 (Rule 5): a server that exits 0 cleanly but leaves a worker
    in its OWN process group must not pass. The leftover is recorded in
    `swept` before cleanup's `killpg` would silently kill it, and is still
    killed so nothing leaks."""

    def test_same_group_worker_after_clean_exit_is_recorded_and_killed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pidfile = Path(td) / "worker.pid"
            fake = ["bash", "-c", 'trap "exit 0" TERM; sleep 300 & echo "$!" > "$0"; while :; do wait; done',
                    str(pidfile)]
            server = rs.ReleaseServer(fake, Path(td) / "server.log", stop_timeout=20)
            server.__enter__()
            try:
                end = time.monotonic() + 20
                while not (pidfile.is_file() and pidfile.read_text().strip()):
                    self.assertLess(time.monotonic(), end, server.tail())
                    time.sleep(0.02)
                worker, leader = int(pidfile.read_text()), server.proc.pid
                self.assertEqual(os.getpgid(worker), os.getpgid(leader))
            finally:
                server.__exit__(None, None, None)
            self.assertIsNone(server.proc)
            self.assertEqual(server.returncode, 0)  # the leader itself exited cleanly
            self.assertEqual(server.swept, [worker])  # ...but its worker was recorded
            end = time.monotonic() + 10
            while rs.pid_alive(worker):  # ...and still killed
                self.assertLess(time.monotonic(), end, f"worker {worker} leaked")
                time.sleep(0.02)
            # The gate's clean-exit verdict: a non-empty `swept` is a failure.
            self.assertTrue(server.returncode != 0 or server.swept)

    def test_run_leftover_pids_skips_leader_and_strangers(self) -> None:
        p = subprocess.Popen(["sleep", "300"], start_new_session=True)
        q = subprocess.Popen(["sleep", "300"], start_new_session=True)
        try:
            self.assertEqual(rs.run_leftover_pids(p.pid), [])
            self.assertEqual(rs.run_leftover_pids(os.getpid() + 10**7), [])
        finally:
            for x in (p, q):
                x.kill()
                x.wait()


if __name__ == "__main__":
    unittest.main()
