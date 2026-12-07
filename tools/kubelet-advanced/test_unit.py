#!/usr/bin/env python3
"""Offline unit tests for tools/kubelet-advanced/{test_kubelet_advanced.py,run.sh}.

Safe under `PYTHONOPTIMIZE=1` (no `assert` statements). Exercises verdict
semantics, check-table / Worker D plugin wiring, P2 failure discrimination,
probe barriers, and root-mode acquisition/cleanup logic in `run.sh` against
temporary directory trees.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from typing import Any
from unittest import mock

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
RUN_SH = TOOLS_DIR / "run.sh"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import test_kubelet_advanced as mod  # noqa: E402


EXPECTED_CHECK_NAMES = [
    "discovery/subresources",
    "sidecars/start-and-termination-order",
    "sidecars/termination-order-observed-on-real-processes",
    "resize/in-place-without-restart",
    "resize/cgroup-files-rewritten",
    "ephemeral/kubectl-debug",
    "ephemeral/kubectl-exec",
    "ephemeral/target-process-namespace",
    "userns/validation-and-fail-closed",
    "userns/id-mapped-pod",
    "composefs-erofs-image-mounts",
    "admission/node-allocatable",
    "eviction/memory-pressure-qos-order",
]


class _DummyCluster:
    def __init__(self, exec_rc: int = 0, exec_stdout: str = "", exec_stderr: str = "") -> None:
        self.exec_rc = exec_rc
        self.exec_stdout = exec_stdout
        self.exec_stderr = exec_stderr

    def kc(self, *argv: str, **_kw: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(list(argv), self.exec_rc, self.exec_stdout, self.exec_stderr)

    def diagnostics(self, namespace: str = "default") -> dict[str, object]:
        return {"namespace": namespace, "pods": []}


class TestVerdictAndCheckTable(unittest.TestCase):
    def test_check_table_preserves_all_existing_names(self) -> None:
        table = mod.build_check_table(real_plugins={})
        self.assertEqual([s.name for s in table], EXPECTED_CHECK_NAMES)

    def test_real_verdict_requires_every_check_and_clean_teardown(self) -> None:
        table = mod.build_check_table(real_plugins={})
        all_passed = [{"name": s.name, "status": "passed"} for s in table]
        clean_td = mod.evaluate_teardown(0, 0)
        self.assertTrue(clean_td["ok"])

        status, release_pass, counts = mod.compute_verdict("real", all_passed, table, clean_td)
        self.assertEqual(status, "PASS")
        self.assertTrue(release_pass)
        self.assertEqual(counts, {"passed": len(table), "failed": 0, "skipped": 0})

        # Any skipped check fails the release verdict.
        one_skipped = list(all_passed)
        one_skipped[-1] = {"name": table[-1].name, "status": "skipped", "reason": "skipped"}
        status, release_pass, _ = mod.compute_verdict("real", one_skipped, table, clean_td)
        self.assertEqual(status, "FAIL")
        self.assertFalse(release_pass)

        # Missing required check fails the release verdict.
        status, release_pass, _ = mod.compute_verdict("real", all_passed[:-1], table, clean_td)
        self.assertEqual(status, "FAIL")
        self.assertFalse(release_pass)

        # Non-zero exit of either server fails the release verdict.
        for a_rc, b_rc in ((1, 0), (0, -9), (None, 0), (0, 143)):
            bad_td = mod.evaluate_teardown(a_rc, b_rc)
            self.assertFalse(bad_td["ok"])
            status, release_pass, _ = mod.compute_verdict("real", all_passed, table, bad_td)
            self.assertEqual(status, "FAIL")
            self.assertFalse(release_pass)

    def test_fake_verdict_is_preflight_and_never_release_pass(self) -> None:
        table = mod.build_check_table(real_plugins={})
        results = [
            {"name": s.name, "status": "skipped" if s.needs_real else "passed"}
            for s in table
        ]
        clean_td = mod.evaluate_teardown(0, 0)
        status, release_pass, counts = mod.compute_verdict("fake", results, table, clean_td)
        self.assertEqual(status, "PREFLIGHT-PASS")
        self.assertFalse(release_pass)
        self.assertEqual(counts["failed"], 0)
        self.assertGreater(counts["skipped"], 0)

        # Teardown failure flips fake preflight to PREFLIGHT-FAIL.
        bad_td = mod.evaluate_teardown(0, 1)
        status, release_pass, _ = mod.compute_verdict("fake", results, table, bad_td)
        self.assertEqual(status, "PREFLIGHT-FAIL")
        self.assertFalse(release_pass)

        # Any failed non-real check flips fake preflight to PREFLIGHT-FAIL.
        broken = list(results)
        broken[0] = {"name": table[0].name, "status": "failed", "reason": "boom"}
        status, release_pass, _ = mod.compute_verdict("fake", broken, table, clean_td)
        self.assertEqual(status, "PREFLIGHT-FAIL")
        self.assertFalse(release_pass)

    def test_unwired_worker_d_checks_fail_in_real_and_skip_in_fake(self) -> None:
        table = {s.name: s for s in mod.build_check_table(real_plugins={})}
        for name in (
            "ephemeral/target-process-namespace",
            "userns/id-mapped-pod",
            "composefs-erofs-image-mounts",
        ):
            spec = table[name]
            self.assertTrue(spec.needs_real)
            self.assertTrue(spec.required)
            fake_ctx = mod.CheckContext(_DummyCluster(), "default", "fake", {}, {}, "not root")  # type: ignore[arg-type]
            fake_res = mod.execute_check(spec, fake_ctx)
            self.assertEqual(fake_res["status"], "skipped")
            self.assertEqual(fake_res["reason"], "not root")

            real_ctx = mod.CheckContext(_DummyCluster(), "default", "real", {}, {}, "")  # type: ignore[arg-type]
            real_res = mod.execute_check(spec, real_ctx)
            self.assertEqual(real_res["status"], "failed")
            self.assertIn("real_runtime_checks.py", real_res["reason"])
            self.assertIn("diagnostics", real_res)

    def test_worker_d_plugin_override_is_executed_in_real_mode(self) -> None:
        called: list[str] = []

        def fake_composefs(ctx: mod.CheckContext) -> dict[str, object]:
            called.append(ctx.mode)
            return {"fstype": "erofs"}

        table = {
            s.name: s
            for s in mod.build_check_table(
                real_plugins={"composefs-erofs-image-mounts": fake_composefs}
            )
        }
        ctx = mod.CheckContext(_DummyCluster(), "default", "real", {}, {})  # type: ignore[arg-type]
        res = mod.execute_check(table["composefs-erofs-image-mounts"], ctx)
        self.assertEqual(res["status"], "passed")
        self.assertEqual(res["detail"], {"fstype": "erofs"})
        self.assertEqual(called, ["real"])

    def test_load_real_runtime_checks_discovers_worker_d_module_and_wraps_errors(self) -> None:
        loaded = mod.load_real_runtime_checks()
        self.assertEqual(
            sorted(loaded.keys()),
            [
                "composefs-erofs-image-mounts",
                "ephemeral/target-process-namespace",
                "userns/id-mapped-pod",
            ],
        )
        import real_runtime_checks  # type: ignore[import-not-found]

        class _FailCluster(_DummyCluster):
            def __init__(self) -> None:
                super().__init__()
                self.args = type("A", (), {"image": "busybox:test"})()
                self.data = pathlib.Path("/tmp/data-a")
                self.run_dir = pathlib.Path("/tmp/run-a")

            def delete_and_wait(self, _name: str, timeout: float = 60.0, namespace: str = "default") -> None:
                raise real_runtime_checks.CheckFailed("simulated real check failure")

        wrapped = mod._wrap_real_runtime_check(
            real_runtime_checks.check_composefs_erofs_rootfs,
            real_runtime_checks.CheckFailed,
        )
        ctx = mod.CheckContext(_FailCluster(), "default", "real", {}, {})  # type: ignore[arg-type]
        res = mod.execute_check(mod.CheckSpec("composefs-erofs-image-mounts", "a", True, wrapped), ctx)
        self.assertEqual(res["status"], "failed")
        self.assertIn("simulated real check failure", res["reason"])
        self.assertIn("diagnostics", res)

    def test_ephemeral_exec_failure_names_node_proxy_dependency(self) -> None:
        cl = _DummyCluster(exec_rc=1, exec_stderr="Error from server (NotFound): pods/exec not found")
        ctx = mod.CheckContext(cl, "default", "real", {}, {"ephemeral_pod_name": "resize"})  # type: ignore[arg-type]
        with self.assertRaises(mod.CheckFailed) as cm:
            mod.check_ephemeral_exec(ctx)
        self.assertIn("rk-apiserver-node-proxy", str(cm.exception))


class TestHelpersAndBarriers(unittest.TestCase):
    def test_is_k8s_not_found_discriminates_errors(self) -> None:
        def cp(rc: int, err: str) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(["kubectl"], rc, "", err)

        self.assertTrue(mod.is_k8s_not_found(cp(1, 'Error from server (NotFound): pods "x" not found\n')))
        self.assertFalse(mod.is_k8s_not_found(cp(0, "")))
        self.assertFalse(mod.is_k8s_not_found(cp(1, "")))
        self.assertFalse(mod.is_k8s_not_found(cp(1, "The connection to the server 127.0.0.1:6443 was refused")))
        self.assertFalse(mod.is_k8s_not_found(cp(1, "Unable to connect to the server: EOF")))
        self.assertFalse(mod.is_k8s_not_found(cp(1, "Error from server (InternalError): boom")))
        self.assertFalse(mod.is_k8s_not_found(cp(1, "Error from server (Forbidden): denied")))
        self.assertFalse(mod.is_k8s_not_found(cp(1, "Error from server (Unauthorized): invalid token")))

    def test_parse_cpu_millis(self) -> None:
        self.assertEqual(mod.parse_cpu_millis("2"), 2000)
        self.assertEqual(mod.parse_cpu_millis("200m"), 200)
        self.assertEqual(mod.parse_cpu_millis("1.5"), 1500)
        self.assertEqual(mod.parse_cpu_millis("250000000n"), 250)

    def test_collect_binary_info_records_version_and_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_dir = pathlib.Path(td)
            srv = bin_dir / "rustkube-server-single"
            srv.write_text("#!/bin/sh\necho 'rustkube-server-single 0.1.0-test'\n", encoding="utf-8")
            srv.chmod(0o755)
            rt = bin_dir / "rustkube-rt"
            rt.write_bytes(b"rt-bytes")
            rt.chmod(0o755)
            info = mod.collect_binary_info(bin_dir, "real")
            self.assertEqual(info["version"], "rustkube-server-single 0.1.0-test")
            self.assertEqual(info["sha256"], hashlib.sha256(srv.read_bytes()).hexdigest())
            self.assertEqual(
                info["runtime_binaries"]["rustkube-rt"],
                hashlib.sha256(b"rt-bytes").hexdigest(),
            )

    def test_probe_barrier_server_gates_startup_and_prestop(self) -> None:
        srv = mod.ProbeBarrierServer()
        try:
            url_s1 = f"http://127.0.0.1:{srv.port}/s1-startup"
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(url_s1, timeout=5)
            self.assertEqual(cm.exception.code, 503)
            cm.exception.close()
            self.assertGreaterEqual(srv.hit_count("/s1-startup"), 1)

            srv.release("/s1-startup")
            with urllib.request.urlopen(url_s1, timeout=5) as resp:
                self.assertEqual(resp.status, 200)

            # /main-prestop blocks until released while /s2-prestop answers concurrently.
            done = threading.Event()

            def call_main_prestop() -> None:
                with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/main-prestop", timeout=5) as r:
                    if r.status == 200:
                        done.set()

            t = threading.Thread(target=call_main_prestop)
            t.start()
            srv.wait_hit("/main-prestop", timeout=5.0)
            self.assertFalse(done.is_set())
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/s2-prestop", timeout=5) as r2:
                self.assertEqual(r2.status, 200)
            srv.wait_hit("/s2-prestop", timeout=5.0)
            self.assertFalse(done.is_set())
            srv.release("/main-prestop")
            t.join(timeout=5.0)
            self.assertTrue(done.is_set())
        finally:
            srv.close()


class TestRunShAcquisitionAndTeardown(unittest.TestCase):
    def _run_bash(self, script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        full_env = os.environ.copy()
        if env:
            full_env.update(env)
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", f'source "{RUN_SH}"\n{script}'],
            capture_output=True,
            text=True,
            env=full_env,
            timeout=30,
            check=False,
        )

    def test_fetch_pinned_atomic_and_concurrent_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "payload.bin"
            payload = b"upstream-kubectl-binary-content\n" * 64
            src.write_bytes(payload)
            good_sha = hashlib.sha256(payload).hexdigest()
            bad_sha = "0" * 64
            cache = root / "cache"
            cache.mkdir()
            dest = cache / "kubectl-1.37"
            # Pre-existing sibling `$dest.tmp` (as another process might hold)
            # must never be overwritten or unlinked by `fetch_pinned`.
            other_tmp = cache / "kubectl-1.37.tmp"
            other_tmp.write_bytes(b"other-invocation-in-flight")

            # Launch 6 concurrent good downloads + 1 bad-checksum download.
            procs: list[subprocess.Popen[str]] = []
            for _ in range(6):
                p = subprocess.Popen(
                    [
                        "bash", "-euo", "pipefail", "-c",
                        f'source "{RUN_SH}"; trap outer_cleanup EXIT; '
                        f'fetch_pinned "file://{src}" "{good_sha}" "{dest}" 0755',
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                procs.append(p)
            bad_proc = subprocess.Popen(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'source "{RUN_SH}"; trap outer_cleanup EXIT; '
                    f'fetch_pinned "file://{src}" "{bad_sha}" "{cache / "bad-target"}" 0755',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for p in procs:
                _out, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, f"concurrent fetch_pinned failed: {err}")
            _bout, _berr = bad_proc.communicate(timeout=30)
            self.assertNotEqual(bad_proc.returncode, 0)

            self.assertEqual(dest.read_bytes(), payload)
            self.assertTrue(bool(dest.stat().st_mode & stat.S_IXUSR))
            self.assertEqual(other_tmp.read_bytes(), b"other-invocation-in-flight")
            # No per-invocation temp files left behind by either good or bad runs.
            leftovers = [p.name for p in cache.iterdir() if ".tmp." in p.name]
            self.assertEqual(leftovers, [])
            self.assertFalse((cache / "bad-target").exists())

    def test_cgroup_acquisition_and_teardown_only_removes_acquired_subtree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg_root = pathlib.Path(td) / "cgroup"
            cg_root.mkdir()
            sibling = cg_root / "rk-kubelet-advanced-existing"
            sibling.mkdir()
            sentinel = sibling / "keep.txt"
            sentinel.write_text("do-not-delete", encoding="utf-8")

            r = self._run_bash(
                f'''
                trap outer_cleanup EXIT
                acquire_cgroup_base "{cg_root}"
                mkdir -p "$CG_BASE/rustkube"
                echo "ACQUIRED=$CG_BASE"
                '''
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            acquired = [line.split("=", 1)[1] for line in r.stdout.splitlines() if line.startswith("ACQUIRED=")][0]
            self.assertNotEqual(pathlib.Path(acquired), sibling)
            self.assertFalse(pathlib.Path(acquired).exists(), "acquired cgroup must be removed on exit")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "do-not-delete")

    def test_cgroup_teardown_failure_fails_run_and_marks_report_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cg_root = root / "cgroup"
            cg_root.mkdir()
            report_path = root / "report.json"
            report_path.write_text(
                json.dumps({"mode": "real", "status": "PASS", "release_pass": True, "teardown": {"ok": True, "errors": []}}),
                encoding="utf-8",
            )
            # Leaving a regular file inside the acquired cgroup causes `rmdir` to fail.
            r = self._run_bash(
                f'''
                REPORT="{report_path}"
                trap outer_cleanup EXIT
                acquire_cgroup_base "{cg_root}"
                touch "$CG_BASE/harness/stuck-file"
                exit 0
                '''
            )
            self.assertNotEqual(r.returncode, 0, "teardown failure must fail the run even if main exited 0")
            updated = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(updated["status"], "FAIL")
            self.assertFalse(updated["release_pass"])
            self.assertFalse(updated["teardown"]["ok"])
            self.assertFalse(updated["teardown"]["host_cleanup_ok"])
            self.assertTrue(updated["teardown"]["errors"])

    def test_teardown_refuses_symlink_or_foreign_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cg_root = root / "cgroup"
            cg_root.mkdir()
            victim = root / "victim"
            victim.mkdir()
            (victim / "important").write_text("safe", encoding="utf-8")
            link = cg_root / "rk-kubelet-advanced-symlink"
            link.symlink_to(victim)

            r = self._run_bash(
                f'''
                CG_ROOT="{cg_root}"
                CG_ACQUIRED="{link}"
                teardown_cgroup_base
                '''
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual((victim / "important").read_text(encoding="utf-8"), "safe")

    def test_teardown_runs_on_sigterm_and_when_stderr_is_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cg_root = root / "cgroup"
            cg_root.mkdir()
            ready_file = root / "ready"
            tmp_dl = root / "inflight.tmp.12345"

            # 1) SIGTERM triggers teardown of acquired cgroup + in-flight download temp.
            proc = subprocess.Popen(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'''
                    source "{RUN_SH}"
                    trap 'on_signal 2' INT
                    trap 'on_signal 15' TERM
                    trap outer_cleanup EXIT
                    acquire_cgroup_base "{cg_root}"
                    : > "{tmp_dl}"
                    DOWNLOAD_TMPS+=("{tmp_dl}")
                    printf '%s\n' "$CG_BASE" > "{ready_file}"
                    while true; do sleep 0.1; done
                    ''',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 10.0
            while not ready_file.exists() or not ready_file.read_text(encoding="utf-8").strip():
                if time.monotonic() >= deadline:
                    proc.kill()
                    self.fail("timed out waiting for subshell to acquire resources")
                time.sleep(0.05)
            acquired = pathlib.Path(ready_file.read_text(encoding="utf-8").strip())
            self.assertTrue(acquired.exists())
            self.assertTrue(tmp_dl.exists())

            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=15)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(acquired.exists(), "SIGTERM must clean up acquired cgroup")
            self.assertFalse(tmp_dl.exists(), "SIGTERM must clean up in-flight temp download")

            # 2) Closed stderr (logging failure) must NOT abort teardown.
            r = self._run_bash(
                f'''
                trap outer_cleanup EXIT
                acquire_cgroup_base "{cg_root}"
                printf '%s\n' "$CG_BASE" > "{root / 'closed_stderr_cg'}"
                exec 2>&-
                exit 0
                '''
            )
            self.assertEqual(r.returncode, 0)
            cg_closed = pathlib.Path((root / "closed_stderr_cg").read_text(encoding="utf-8").strip())
            self.assertFalse(cg_closed.exists(), "teardown must succeed even with closed stderr")


class TestWorkDirTeardownAndComposeFsOpts(unittest.TestCase):
    def test_safe_cleanup_work_dir_preserves_tree_when_mounts_survive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            work = root / "rk-work"
            rw = work / "data-a" / "kubelet-rt" / "containers" / "c1" / "rw"
            rw.mkdir(parents=True)
            sentinel = rw / "keep.txt"
            sentinel.write_text("mounted", encoding="utf-8")

            # Synthetic /proc/mounts with a mount under `work` AND a sibling
            # prefix (`rk-work-other`) that must NOT match `work`.
            sibling = root / "rk-work-other" / "mnt"
            proc_mounts = root / "proc_mounts"
            proc_mounts.write_text(
                f"tmpfs {sibling} tmpfs rw 0 0\n"
                f"/dev/sda1 {rw} ext4 rw,relatime,idmapped 0 0\n",
                encoding="utf-8",
            )

            rmtree_called: list[pathlib.Path] = []
            errs = mod.safe_cleanup_work_dir(
                work,
                proc_mounts_path=proc_mounts,
                rmtree_fn=lambda p: rmtree_called.append(p),
            )
            self.assertEqual(rmtree_called, [], "shutil.rmtree must not run while mounts survive")
            self.assertEqual(len(errs), 1)
            self.assertIn(str(rw), errs[0])
            self.assertNotIn(str(sibling), errs[0])
            self.assertTrue(sentinel.exists(), "tree must be preserved when mounts remain")

            # Teardown error flips verdict to FAIL / PREFLIGHT-FAIL.
            table = mod.build_check_table(real_plugins={})
            all_passed = [{"name": s.name, "status": "passed"} for s in table]
            td_state = mod.evaluate_teardown(0, 0, extra_errors=errs)
            self.assertFalse(td_state["ok"])
            status, release_pass, _ = mod.compute_verdict("real", all_passed, table, td_state)
            self.assertEqual(status, "FAIL")
            self.assertFalse(release_pass)

    def test_safe_cleanup_work_dir_removes_clean_tree_and_catches_ebusy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proc_mounts = root / "proc_mounts"
            sibling = root / "rk-work-sibling" / "rw"
            proc_mounts.write_text(f"/dev/sda1 {sibling} ext4 rw 0 0\n", encoding="utf-8")

            # 1) Clean tree (only sibling mounted) is removed cleanly.
            work_clean = root / "rk-work"
            (work_clean / "sub").mkdir(parents=True)
            errs = mod.safe_cleanup_work_dir(work_clean, proc_mounts_path=proc_mounts)
            self.assertEqual(errs, [])
            self.assertFalse(work_clean.exists())

            # 2) EBUSY from rmtree is caught and reported rather than crashing.
            work_busy = root / "rk-work-busy"
            work_busy.mkdir()

            def raise_ebusy(_p: pathlib.Path) -> None:
                raise OSError(16, "Device or resource busy", str(work_busy))

            busy_errs = mod.safe_cleanup_work_dir(
                work_busy,
                proc_mounts_path=proc_mounts,
                rmtree_fn=raise_ebusy,
            )
            self.assertEqual(len(busy_errs), 1)
            self.assertIn("Device or resource busy", busy_errs[0])
            self.assertTrue(work_busy.exists())

    def test_composefs_overlay_opts_accepts_linux_6_8_plus_and_legacy(self) -> None:
        import real_runtime_checks  # type: ignore[import-not-found]

        linux_6_19 = [
            "rw",
            "seclabel",
            "nodev",
            "relatime",
            "lowerdir+=/var/tmp/x/state/containers/c0/erofs",
            "datadir+=/var/tmp/x/state/objects",
            "upperdir=/var/tmp/x/state/containers/c0/upper",
            "workdir=/var/tmp/x/state/containers/c0/work",
            "redirect_dir=on",
            "uuid=on",
            "metacopy=on",
        ]
        summary_new = real_runtime_checks.verify_composefs_overlay_opts(linux_6_19)
        self.assertIn("lowerdir+=", summary_new)
        self.assertIn("datadir+=", summary_new)

        legacy = [
            "rw",
            "nodev",
            "lowerdir=/var/tmp/x/containers/c0/erofs::/var/tmp/x/objects",
            "redirect_dir=on",
            "metacopy=on",
        ]
        summary_legacy = real_runtime_checks.verify_composefs_overlay_opts(legacy)
        self.assertIn("::", summary_legacy)

        for bad_opts in (
            ["rw", "nodev", "lowerdir+=/var/tmp/x/erofs", "redirect_dir=on", "metacopy=on"],
            ["rw", "nodev", "lowerdir=/var/tmp/x/layer0", "redirect_dir=on", "metacopy=on"],
            ["rw", "lowerdir+=/var/tmp/x/erofs", "datadir+=/var/tmp/x/objects", "redirect_dir=on", "metacopy=on"],
        ):
            with self.assertRaises(real_runtime_checks.CheckFailed):
                real_runtime_checks.verify_composefs_overlay_opts(bad_opts)


def _load_image_applets() -> frozenset[str]:
    """`APPLETS` symlinked into the hermetic gate image by `oci_registry.py build`."""
    path = TOOLS_DIR.parent / "first-pod-single-node" / "oci_registry.py"
    spec = importlib.util.spec_from_file_location("rk_oci_registry_for_lint", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return frozenset(m.APPLETS)


IMAGE_APPLETS = _load_image_applets()
# busybox ash builtins / keywords that never need an applet symlink.
_ASH_BUILTINS = frozenset(
    {"echo", "printf", "trap", "wait", "exit", "cd", "test", "[", "true", "false", ":", "read", "set", "export", "kill"}
)
_SH_KEYWORDS = frozenset({"do", "then", "else", "elif", "done", "fi", "!", "{", "}"})
_SH_SEPARATORS = frozenset({";", "&&", "||", "|", "&", "(", ")", ";;"})


def shell_command_words(script: str) -> list[str]:
    """First word of every simple command in a one-line `sh -c` script."""
    lex = shlex.shlex(script, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    words: list[str] = []
    expect_cmd, in_for_head = True, False
    for tok in lex:
        if tok in _SH_SEPARATORS:
            expect_cmd, in_for_head = True, False
        elif in_for_head or not expect_cmd or tok in _SH_KEYWORDS:
            continue
        elif tok == "for":
            in_for_head = True
        else:
            words.append(tok)
            expect_cmd = False
    return words


def unavailable_in_image(argv0: str) -> bool:
    """`True` if `argv0` would be `not found` inside the hermetic busybox image."""
    if argv0 in _ASH_BUILTINS or argv0 in IMAGE_APPLETS or argv0 == "/bin/busybox":
        return False
    return not (argv0.startswith("/bin/") and argv0[len("/bin/"):] in IMAGE_APPLETS)


def image_lint(argv: list[str]) -> list[str]:
    """Commands in a container argv (direct or via `sh -c`) the image lacks."""
    bad = [argv[0]] if argv and unavailable_in_image(argv[0]) else []
    for i, a in enumerate(argv[:-1]):
        if a == "-c" and i >= 1 and argv[i - 1] in ("sh", "/bin/sh"):
            bad += [w for w in shell_command_words(argv[i + 1]) if unavailable_in_image(w)]
    return bad


class _ImageEmulatingCtx:
    """Fake real-runtime ctx: records every container argv and rejects any
    command the hermetic gate image cannot run (as busybox `sh` would)."""

    namespace = "default"
    image = "busybox:local"

    def __init__(self, exec_out: dict[str, str], pods_dir: pathlib.Path) -> None:
        self.exec_out = exec_out
        self.pods_dir = pods_dir
        self.state_dir = pods_dir
        self.run_dir = pods_dir
        self.not_found: list[str] = []

    def _lint(self, argv: list[str]) -> None:
        self.not_found += image_lint(argv)

    def apply(self, manifest: dict[str, Any]) -> None:
        for c in manifest["spec"]["containers"]:
            self._lint(list(c.get("command", [])))

    def apply_rejected(self, _manifest: dict[str, Any]) -> str:
        return "spec.hostUsers: Forbidden: hostNetwork requires hostUsers"

    def delete_and_wait(self, _name: str, timeout: float = 60.0) -> None:
        return None

    def wait_ready(self, _name: str, timeout: float = 90.0) -> dict[str, Any]:
        return {"metadata": {"uid": "pod-uid-1"}}

    def pod(self, _name: str) -> dict[str, Any]:
        return {
            "status": {
                "containerStatuses": [{"name": "app", "restartCount": 0}],
                "ephemeralContainerStatuses": [{"name": "debugger", "state": {"running": {}}}],
            }
        }

    def events(self, reason: str | None = None) -> list[dict[str, Any]]:
        return []

    def kc(self, *args: str, **_kw: Any) -> subprocess.CompletedProcess[str]:
        argv = list(args[args.index("--") + 1:]) if "--" in args else []
        self._lint(argv)
        key = argv[-1] if argv else ""
        return subprocess.CompletedProcess(list(args), 0, self.exec_out.get(key, ""), "")


class TestRealProbesRunInHermeticImage(unittest.TestCase):
    """Regression: on rk-test-node-2 `userns/id-mapped-pod` died on
    `sh: stat: not found` and `ephemeral/target-process-namespace` saw empty
    `/proc/*/cmdline` because `tr` is not an applet of the gate image."""

    def test_linter_flags_applets_missing_from_image(self) -> None:
        self.assertEqual(
            image_lint(["/bin/busybox", "sh", "-c", "stat -c '%u' /w && chown 1:1 /w | tr a b; cat /x"]),
            ["stat", "chown", "tr"],
        )
        self.assertEqual(
            image_lint(["/bin/busybox", "sh", "-c", "for p in /proc/[0-9]*/x; do printf '%s' \"$p\"; done"]),
            [],
        )
        self.assertEqual(image_lint(["/bin/busybox", "sh", "-c", "/bin/busybox chown 1:1 /w"]), [])
        self.assertEqual(image_lint(["stat", "/w"]), ["stat"])

    def test_ephemeral_target_probe_uses_only_image_applets_and_sees_target(self) -> None:
        import real_runtime_checks as rrc  # type: ignore[import-not-found]

        dump = (
            "/bin/busybox\0sh\0-c\0trap 'exit 0' TERM\0\n"
            "/proc/1/cmdline:/bin/busybox\0sh\0-c\0trap 'exit 0' TERM\0\n"
            "/proc/7/cmdline:/bin/busybox\0sleep\0" "91827\0#rk-target-pid-marker-91827\0\n"
        )
        with tempfile.TemporaryDirectory() as td:
            ctx = _ImageEmulatingCtx({rrc.TARGET_PID_PROBE_SH: dump}, pathlib.Path(td))
            detail = rrc.check_ephemeral_target_pid_namespace(ctx)
        self.assertEqual(ctx.not_found, [], "probe uses commands absent from the gate image")
        self.assertTrue(all("\0" not in ln for ln in detail["proc_sample"]))
        self.assertIn("/proc/7/cmdline:/bin/busybox sleep 91827", "\n".join(detail["proc_sample"]))
        # Without the target's processes (own PID namespace), the check still fails.
        with tempfile.TemporaryDirectory() as td:
            ctx = _ImageEmulatingCtx({rrc.TARGET_PID_PROBE_SH: "/proc/1/cmdline:/bin/busybox\0sleep\0100000\0\n"}, pathlib.Path(td))
            with self.assertRaises(rrc.CheckFailed):
                rrc.check_ephemeral_target_pid_namespace(ctx)

    def test_userns_probe_uses_only_image_applets_and_parses_ls_ln(self) -> None:
        import real_runtime_checks as rrc  # type: ignore[import-not-found]

        status = "Name:\tcat\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n"
        out = {
            "/proc/self/uid_map": "         0     131072      65536\n",
            "/proc/self/gid_map": "         0     131072      65536\n",
            "/proc/self/status": status,
            rrc.USERNS_VOLUME_PROBE_SH: (
                "drwxrwxrwx    2 0        0               60 Dec  6 12:00 /work\n"
                "-rw-r--r--    1 1000     1000             9 Dec  6 12:00 /work/probe.txt\n"
            ),
        }
        with tempfile.TemporaryDirectory() as td:
            vol = pathlib.Path(td) / "pod-uid-1" / "volumes" / "work"
            vol.mkdir(parents=True)
            (vol / "probe.txt").write_text("idmap-ok\n", encoding="utf-8")
            ctx = _ImageEmulatingCtx(out, pathlib.Path(td))
            fake_st = os.stat_result((0o100644, 0, 0, 1, 1000, 1000, 9, 0, 0, 0))
            real_stat = os.stat
            with (
                mock.patch.object(rrc, "find_host_pid_for_marker", return_value=4242),
                mock.patch.object(rrc, "host_proc_uids", return_value=(131072, 131072, 131072, 131072)),
                mock.patch.object(
                    rrc.os, "stat", side_effect=lambda p, *a, **k: fake_st if str(p).endswith("probe.txt") else real_stat(p, *a, **k)
                ),
            ):
                detail = rrc.check_userns_idmapped_pod(ctx)
        self.assertEqual(ctx.not_found, [], "probe uses commands absent from the gate image")
        self.assertEqual((detail["host_start"], detail["host_file_uid"]), (131072, 1000))
        self.assertEqual(rrc.parse_ls_ln_owner(out[rrc.USERNS_VOLUME_PROBE_SH].splitlines()[1]), "1000:1000")
        with self.assertRaises(rrc.CheckFailed):
            rrc.parse_ls_ln_owner("ls: /work: No such file or directory")
        bad = dict(out, **{"/proc/self/status": "Uid:\t65534\t65534\t65534\t65534\nGid:\t0\t0\t0\t0\n"})
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(rrc.CheckFailed):
                rrc.check_userns_idmapped_pod(_ImageEmulatingCtx(bad, pathlib.Path(td)))


if __name__ == "__main__":
    unittest.main()
