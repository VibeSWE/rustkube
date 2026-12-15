#!/usr/bin/env python3
"""Offline tests of the F-087 venue driver (venue.py) and shell syntax of its scripts.

Explicit unittest asserts only (identical under python3 -O / -OO). Wired into
`tools/bench-vs-k3s-baseline/run.sh --self-test`.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import io
import json
import math
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("rk_bench_venue", HERE / "venue.py")
if _spec is None or _spec.loader is None:  # pragma: no cover
    raise ImportError("cannot load venue.py")
v = importlib.util.module_from_spec(_spec)
sys.modules["rk_bench_venue"] = v
_spec.loader.exec_module(v)

CA = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
_PK = b"PRIVATE" + b" KEY"  # dummy PEM fixture, split so secret scanners do not flag it
KEY = b"-----BEGIN EC " + _PK + b"-----\nMHc\n-----END EC " + _PK + b"-----\n"
SHA = "a" * 64
COMMIT = "b" * 40
GOOD_PARAMS = {"MODE": "three-rustkube", "DURATION": "30m", "INTERVAL": "30s", "PODS": "10", "RATE": "10",
               "WARMUP": "60", "SETTLE": "60", "IDLE_WINDOW": "60", "K3S_VERSION": "v1.37.2+k3s1",
               "VM_TYPE": "large", "TOOLS_COMMIT": COMMIT}


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


class WakeupBreakdown(unittest.TestCase):
    def test_breakdown_attributes_per_process_and_thread(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for pid, pcomm, tids in ((10, "rustkube-server", {11: "raft-tick", 12: "tokio-rt"}), (20, "rustkube", {21: "agent"})):
                (root / str(pid)).mkdir()
                (root / str(pid) / "comm").write_text(pcomm + "\n")
                for tid, tcomm in tids.items():
                    (root / str(pid) / "task" / str(tid)).mkdir(parents=True)
                    (root / str(pid) / "task" / str(tid) / "comm").write_text(tcomm + "\n")
            t0 = {11: 100, 12: 10, 21: 0}
            t1 = {11: 700, 12: 70, 21: 60}
            b = v.wakeup_breakdown({10, 20}, t0, t1, 60, proc=str(root), top=2)
        self.assertEqual(b["per_process_per_s"], {"rustkube": 1.0, "rustkube-server": 11.0})
        self.assertEqual(b["top_threads_per_s"], [["rustkube-server/raft-tick", 10.0], ["rustkube-server/tokio-rt", 1.0]])

    def test_breakdown_skips_threads_missing_from_either_sample(self) -> None:
        b = v.wakeup_breakdown(set(), {}, {}, 60, proc="/nonexistent")
        self.assertEqual(b, {"per_process_per_s": {}, "top_threads_per_s": []})


class Params(unittest.TestCase):
    def test_good_params(self) -> None:
        self.assertEqual(v.check_params(dict(GOOD_PARAMS)), [])

    def test_each_bad_param_is_rejected(self) -> None:
        for key, bad in (("MODE", "two-k3s"), ("DURATION", "4m"), ("DURATION", "30"), ("INTERVAL", "10m"),
                         ("INTERVAL", "2s"), ("PODS", "0"), ("PODS", "x"), ("RATE", "nan"), ("RATE", "51"),
                         ("WARMUP", "5"), ("IDLE_WINDOW", "1000"), ("K3S_VERSION", "v1.37.2"),
                         ("K3S_VERSION", "v1.37.2+k3s1;rm"), ("VM_TYPE", ""), ("TOOLS_COMMIT", "HEAD")):
            p = dict(GOOD_PARAMS, **{key: bad})
            self.assertTrue(v.check_params(p), f"{key}={bad!r} accepted")

    def test_server_env_is_one_plain_var_for_rustkube_only(self) -> None:
        self.assertEqual(v.check_params(dict(GOOD_PARAMS, SERVER_ENV="MALLOC_ARENA_MAX=2")), [])
        self.assertEqual(v.check_params(dict(GOOD_PARAMS, SERVER_ENV="")), [])
        for bad in ("malloc=2", "A=1 B=2", "A=$(id)", "A=1;rm", "=2", "A"):
            self.assertTrue(v.check_params(dict(GOOD_PARAMS, SERVER_ENV=bad)), f"SERVER_ENV={bad!r} accepted")
        k3s = dict(GOOD_PARAMS, MODE="three-k3s", SERVER_ENV="MALLOC_ARENA_MAX=2")
        self.assertTrue(any("RustKube modes only" in e for e in v.check_params(k3s)))

    def test_read_env(self) -> None:
        env = v.read_env("# c\nMODE=single-k3s\nK3S_VERSION=v1.37.2+k3s1\n\nEMPTY=''\n")
        self.assertEqual(env, {"MODE": "single-k3s", "K3S_VERSION": "v1.37.2+k3s1", "EMPTY": ""})
        for bad in ("mode=x\n", "NOEQ\n", "A=one two\n"):
            with self.assertRaises(v.VenueError):
                v.read_env(bad)

    def test_cli_check_params_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "params.env"
            p.write_text("".join(f"{k}={val}\n" for k, val in dict(GOOD_PARAMS, PODS="500").items()))
            with redirect_stderr(io.StringIO()):
                self.assertEqual(v.main(["check-params", str(p)]), 64)
            p.write_text("".join(f"{k}={val}\n" for k, val in GOOD_PARAMS.items()))
            self.assertEqual(v.main(["check-params", str(p)]), 0)


class K3sChecksum(unittest.TestCase):
    def test_release_urls_encode_plus(self) -> None:
        b, s = v.k3s_release_urls("v1.37.2+k3s1")
        self.assertEqual(b, "https://github.com/k3s-io/k3s/releases/download/v1.37.2%2Bk3s1/k3s")
        self.assertTrue(s.endswith("/v1.37.2%2Bk3s1/sha256sum-amd64.txt"))
        with self.assertRaises(v.VenueError):
            v.k3s_release_urls("v1.37.2+k3s1/../x")

    def test_parse_sha256sums(self) -> None:
        text = f"{'1' * 64}  k3s-airgap-images-amd64.tar\n{'2' * 64}  k3s\n"
        self.assertEqual(v.parse_sha256sums(text, "k3s"), "2" * 64)
        self.assertEqual(v.parse_sha256sums(f"{'3' * 64} *k3s\n", "k3s"), "3" * 64)

    def test_parse_sha256sums_fails_closed(self) -> None:
        for bad in (f"{'1' * 64}  k3s-arm64\n",                          # missing
                    f"{'1' * 64}  k3s\n{'2' * 64}  ./k3s\n",              # conflicting
                    "zzzz  k3s\n", f"{'1' * 64}\n"):                       # malformed
            with self.assertRaises(v.VenueError):
                v.parse_sha256sums(bad, "k3s")

    def test_verify_and_fetch_mismatch_deletes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "k3s"
            f.write_bytes(b"payload")
            good = hashlib.sha256(b"payload").hexdigest()
            self.assertEqual(v.verify_sha256(f, good), good)
            with self.assertRaises(v.VenueError):
                v.verify_sha256(f, "0" * 64)
            with self.assertRaises(v.VenueError):
                v.verify_sha256(f, "not-hex")
            orig = v.download
            try:
                v.download = lambda _u, dest: dest.write_bytes(b"tampered")
                with self.assertRaises(v.VenueError):
                    v.fetch_pinned("https://x/k3s", good, f)
                self.assertFalse(f.exists(), "a mismatching download must not stay on disk")
                v.download = lambda _u, dest: dest.write_bytes(b"payload")
                self.assertEqual(v.fetch_pinned("https://x/k3s", good, f), good)
            finally:
                v.download = orig
            with self.assertRaises(v.VenueError):
                v.download("http://plain/k3s", f)

    def test_pinned_kubectl_is_the_repo_pin(self) -> None:
        ver, url, sha = v.pinned_kubectl()
        self.assertTrue(ver.startswith("v1.37.") and url.startswith("https://dl.k8s.io/") and v.HEX64.match(sha))


class RcVerify(unittest.TestCase):
    def _with_hook(self, fn):  # type: ignore[no-untyped-def]
        class Hook:
            verify_rc = staticmethod(fn)
        orig = v._hook
        v._hook = lambda: Hook
        return orig

    def test_real_hook_missing_manifest_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(v.VenueError):
                v.rc_verify(Path(td) / "manifest.json", Path(td))

    def test_hook_error_partial_and_full(self) -> None:
        full = {"ok": True, "rc_id": "rc9", "commit": COMMIT, "branch": "b", "profile": "release",
                "manifest_sha256": SHA, "verified_binaries": list(v.RK_BINS),
                "binaries": {b: {"sha256": SHA, "size_bytes": 1} for b in v.RK_BINS}}

        def boom(*_a, **_k):  # type: ignore[no-untyped-def]
            raise RuntimeError("digest mismatch for rustkube")
        cases = ((boom, True), (lambda *_a, **_k: dict(full, verified_binaries=["rustkube"]), True),
                 (lambda *_a, **_k: full, False))
        for fn, should_fail in cases:
            orig = self._with_hook(fn)
            try:
                if should_fail:
                    with self.assertRaises(v.VenueError):
                        v.rc_verify(Path("m"), Path("b"))
                else:
                    self.assertEqual(v.rc_verify(Path("m"), Path("b"))["commit"], COMMIT)
            finally:
                v._hook = orig


class KubeconfigAndManifests(unittest.TestCase):
    K3S = ("apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: {ca}\n"
           "    server: https://127.0.0.1:6443\n  name: default\nusers:\n- name: default\n  user:\n"
           "    client-certificate-data: {crt}\n    client-key-data: {key}\n")

    def test_inline_kubeconfig(self) -> None:
        c = v.kubeconfig_creds(self.K3S.format(ca=b64(CA), crt=b64(CA), key=b64(KEY)), Path("/nonexistent"))
        self.assertEqual((c["server"], c["client-key"]), ("https://127.0.0.1:6443", KEY))

    def test_path_kubeconfig_and_write_creds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "ca.crt").write_bytes(CA); (d / "a.crt").write_bytes(CA); (d / "a.key").write_bytes(KEY)
            kc = d / "admin.kubeconfig"
            kc.write_text('clusters:\n- cluster:\n    server: "https://10.77.0.11:6443"\n    certificate-authority: ca.crt\n'
                          "users:\n- user:\n    client-certificate: a.crt\n    client-key: a.key\n")
            self.assertEqual(v.write_creds(kc, d / "creds"), "https://10.77.0.11:6443")
            self.assertEqual((d / "creds" / "key.pem").read_bytes(), KEY)
            self.assertEqual((d / "creds" / "key.pem").stat().st_mode & 0o777, 0o600)

    def test_kubeconfig_fails_closed(self) -> None:
        two = self.K3S.format(ca=b64(CA), crt=b64(CA), key=b64(KEY)) + "    server: https://10.0.0.9:6443\n"
        for bad in (two, self.K3S.format(ca=b64(b"junk"), crt=b64(CA), key=b64(KEY)),
                    self.K3S.format(ca=b64(CA), crt=b64(CA), key=b64(KEY)).replace("https://", "http://"),
                    self.K3S.format(ca=b64(CA), crt=b64(CA), key="!!notbase64")):
            with self.assertRaises((v.VenueError, ValueError)):
                v.kubeconfig_creds(bad, Path("/nonexistent"))

    def test_pods_manifest(self) -> None:
        m = v.pods_manifest("rkn2", 3)
        self.assertEqual(len(m["items"]), 3)
        self.assertEqual({p["spec"]["nodeName"] for p in m["items"]}, {"rkn2"})
        self.assertEqual(len({p["metadata"]["name"] for p in m["items"]}), 3)
        for node, n in (("RKN2", 3), ("rkn2;x", 3), ("rkn2", 0), ("rkn2", 101)):
            with self.assertRaises(v.VenueError):
                v.pods_manifest(node, n)

    def test_bootstrap_kubeconfig_and_cni(self) -> None:
        text = v.bootstrap_kubeconfig("https://10.77.0.11:6443", CA, "abc123.0123456789abcdef")
        self.assertIn("token: abc123.0123456789abcdef", text)
        for server, ca, tok in (("https://10.77.0.11:6443", CA, "short.x"), ("https://evil host:1", CA, "abc123.0123456789abcdef"),
                                ("https://10.77.0.11:6443", b"x", "abc123.0123456789abcdef")):
            with self.assertRaises(v.VenueError):
                v.bootstrap_kubeconfig(server, ca, tok)
        c = v.cni_conflist("10.244.2.0/24", "/var/lib/rkbench-cni/ipam")
        self.assertEqual(c["plugins"][0]["ipam"]["ranges"][0][0]["gateway"], "10.244.2.1")
        for bad in ("10.245.2.0/24", "10.244.2.0/16", "10.244.300.0/24"):
            with self.assertRaises(v.VenueError):
                v.cni_conflist(bad, "/x")


class Workload(unittest.TestCase):
    def test_parse_endpoint(self) -> None:
        self.assertEqual(v.parse_endpoint("rkn1=/m/rkn1/opt/rkbench/creds@https://10.77.0.11:6443"),
                         ("rkn1", Path("/m/rkn1/opt/rkbench/creds"), "https://10.77.0.11:6443"))
        for bad in ("rkn1=/c", "rkn1=@https://1.2.3.4:6443", "RK=/c@https://1.2.3.4:6443", "rkn1=/c@http://1.2.3.4:1",
                    "rkn1=/c@https://1.2.3.4"):
            with self.assertRaises(v.VenueError):
                v.parse_endpoint(bad)

    def test_verdict(self) -> None:
        ok = {"endpoint": "rkn1", "ok_ops": 4000, "failed_ops": 0, "cycles": 1000}
        self.assertEqual(v.workload_verdict(ok, 10.0, 100.0), [])
        self.assertTrue(v.workload_verdict(dict(ok, failed_ops=41), 10.0, 100.0), ">= 1% failures accepted")
        self.assertTrue(v.workload_verdict(dict(ok, cycles=899), 10.0, 100.0), "< 90% of the paced rate accepted")
        self.assertTrue(v.workload_verdict(dict(ok, ok_ops=0, cycles=0), 10.0, 100.0))
        self.assertTrue(v.workload_verdict(ok, 10.0, 0.0))


class IdleProbeParsers(unittest.TestCase):
    def test_machine_of_cgroup(self) -> None:
        self.assertEqual(v.machine_of_cgroup("0::/machine.slice/systemd-nspawn@rkn2.service/payload/system.slice/x.service\n"), "rkn2")
        self.assertIsNone(v.machine_of_cgroup("0::/system.slice/ssh.service\n"))
        self.assertIsNone(v.machine_of_cgroup("1:name=systemd:/machine.slice/systemd-nspawn@rkn2.service\n"))

    def test_sched_wakeups(self) -> None:
        self.assertEqual(v.parse_sched_wakeups("se.exec_start : 1.0\nnr_wakeups   :   42\n"), 42)
        self.assertEqual(v.parse_sched_wakeups("se.statistics.nr_wakeups : 7\n"), 7)
        self.assertIsNone(v.parse_sched_wakeups("nr_switches : 9\n"))
        self.assertIsNone(v.parse_sched_wakeups("nr_wakeups : n/a\n"))

    def test_strace_count(self) -> None:
        hdr = "% time     seconds  usecs/call     calls    errors syscall\n------ ----------- ----------- --------- --------- ----------------\n"
        five = hdr + "  0.00    0.000000           0         5           sched_yield\n------\n100.00    0.000000           0         5           total\n"
        self.assertEqual(v.parse_strace_count(five, False), 5)
        self.assertEqual(v.parse_strace_count(hdr + "100.00    0.000000           0         0           total\n", False), 0)
        # strace -c writes NO summary when the syscall never happened: 0 only with a kernel-verified attach
        self.assertEqual(v.parse_strace_count("", True), 0)
        for text, verified in (("", False), ("strace: attach: ptrace(PTRACE_SEIZE, 1): Operation not permitted\n", True),
                               (hdr, True), (hdr + "  0.00    0.0   0   x   sched_yield\n", True)):
            with self.assertRaises(v.VenueError):
                v.parse_strace_count(text, verified)

    def test_tracer_pid(self) -> None:
        self.assertEqual(v.tracer_pid("Name:\tx\nTracerPid:\t4242\nUid:\t0\n"), 4242)
        self.assertEqual(v.tracer_pid("TracerPid:\t0\n"), 0)
        self.assertIsNone(v.tracer_pid("Name:\tx\n"))

    def test_wakeup_delta(self) -> None:
        self.assertEqual(v.wakeup_delta({1: 10, 2: 5}, {1: 15, 2: 5, 3: 4}), (9, []))
        self.assertEqual(v.wakeup_delta({1: 10, 2: 5}, {1: 15}), (5, [2]))
        with self.assertRaises(v.VenueError):
            v.wakeup_delta({1: 10}, {1: 3})

    def test_bpf_attribution(self) -> None:
        maps = [{"id": 1, "bytes_memlock": 4096, "pids": [{"pid": 10, "comm": "rustkube"}]},
                {"id": 2, "bytes_memlock": 8192, "pids": [{"pid": 99, "comm": "systemd"}]}, {"id": 3, "bytes_memlock": 1},
                {"id": 4, "bytes_memlock": 512, "pinned": ["/sys/fs/bpf/x"]}]
        self.assertEqual(v.bpf_memlock_for_pids(maps, {10, 11}), {1: 4096, 4: 512})
        with self.assertRaises(v.VenueError):
            v.bpf_memlock_for_pids([{"id": 1, "pids": [{"pid": 10}]}], {10})
        with self.assertRaises(v.VenueError):
            v.bpf_memlock_for_pids({"not": "a list"}, {10})


def report(host: str, pss: float = 40 * v.MIB, target: str = "rustkube", approx: bool = False) -> dict:
    return {"target": {"detected": target}, "host": {"hostname": host},
            "summary": {"memory_process": {"pss_approximate": approx, "by_role": {"control_plane": {"pss_bytes": pss}}}}}


RC = {"commit": COMMIT, "binaries": {b: {"sha256": SHA, "size_bytes": 1} for b in v.RK_BINS}}
K3S_VERIFY = {"version": "v1.37.2+k3s1", "url": "https://x/k3s", "checksums_url": "https://x/s", "sha256": SHA}
FACTS = {"mode": "three-rustkube", "vm_type": "large", "cpu_model": "AMD EPYC", "vcpus": 8, "mem_total_bytes": 1 << 34,
         "kernel": "7.0.0-1018-gcp", "os": "Ubuntu 24.04", "arch": "x86_64", "dmi_product": "Google Compute Engine"}
BPF = {"bytes": 0, "map_count": 0, "bpftool_bytes": 0, "fdinfo_bytes": 0, "pinned_maps": 0, "pinned_other_objects": 0,
       "method": "bpftool v7.8.1 (...); no BPF maps loaded by the scope processes and none pinned: 0 is a measured value",
       "errors": []}
BREAKDOWN = {"per_process_per_s": {"rustkube": 1.0, "rustkube-server": 2.5}, "top_threads_per_s": [["rustkube-server/raft", 2.0]]}


def idle(target: str = "rustkube") -> dict:
    return {"target": target, "scope": v.SCOPE_DOC[target], "window_s": 60, "bpftool": {"available": True},
            "nodes": {m: {"idle_wakeups_per_s": 3.5, "sched_yield": 0, "bpf": dict(BPF), "breakdown": BREAKDOWN}
                      for m in ("rkn1", "rkn2", "rkn3")}}


class ThreeNodeFile(unittest.TestCase):
    def good(self, target: str = "rustkube") -> dict:
        sysv = RC if target == "rustkube" else K3S_VERIFY
        return v.build_three_node(target, sysv, idle(target), {m: report(m, target=target) for m in ("rkn1", "rkn2", "rkn3")},
                                  FACTS, 10, 60)

    def test_build_is_valid_for_both_targets(self) -> None:
        doc = self.good()
        self.assertEqual(v.validate_three_node(doc), [])
        self.assertEqual([n["node"] for n in doc["nodes"]], ["rkn1", "rkn2", "rkn3"])
        self.assertEqual(doc["nodes"][0]["pss_mib"], 40.0)
        self.assertEqual(doc["nodes"][0]["wakeup_breakdown"], BREAKDOWN)
        self.assertEqual(doc["workload"], {"pods_per_node": 10, "settle_s": 60, "idle_window_s": 60, "workload_stopped": True})
        self.assertEqual(doc["venue"]["vcpus"], 8)
        self.assertNotIn("not measured", json.dumps(doc).lower())
        self.assertEqual(set(doc["binaries"]), set(v.RK_BINS))
        k = self.good("k3s")
        self.assertEqual(v.validate_three_node(k), [])
        self.assertEqual((k["target"], k["commit"], k["k3s_version"], k["binaries"]), ("k3s", None, "v1.37.2+k3s1", {"k3s": SHA}))
        self.assertIn("k3s server", k["scope"])

    def test_build_fails_closed(self) -> None:
        good = {m: report(m) for m in ("rkn1", "rkn2", "rkn3")}
        bad_inputs = [
            dict(good, rkn2=report("rkn9")),                      # captured on another host
            dict(good, rkn2=report("rkn2", pss=0)),               # no control-plane PSS
            dict(good, rkn2=report("rkn2", approx=True)),         # approximate PSS
            dict(good, rkn2=report("rkn2", target="k3s")),        # not a RustKube capture
            {m: good[m] for m in ("rkn1", "rkn2")},               # a node missing
        ]
        for reps in bad_inputs:
            with self.assertRaises((v.VenueError, KeyError)):
                v.build_three_node("rustkube", RC, idle(), reps, FACTS, 10, 60)
        i = idle()
        i["nodes"]["rkn3"]["idle_wakeups_per_s"] = math.nan
        with self.assertRaises(v.VenueError):
            v.build_three_node("rustkube", RC, i, good, FACTS, 10, 60)
        with self.assertRaises(v.VenueError):  # a K3s idle probe cannot become a RustKube measurement
            v.build_three_node("rustkube", RC, idle("k3s"), good, FACTS, 10, 60)
        i = idle()
        i["nodes"]["rkn1"]["bpf"] = dict(BPF, method="bpftool unavailable on the VM: bpf_maps_mib reported as 0 (NOT measured)")
        with self.assertRaises(v.VenueError):
            v.build_three_node("rustkube", RC, i, good, FACTS, 10, 60)

    def test_validator_negatives(self) -> None:
        mutations = [
            lambda d: d.update(schema="rustkube.three-node-measurement/v1"),
            lambda d: d.update(target="kind"),
            lambda d: d.update(commit="abc"),
            lambda d: d.update(k3s_version="v1.37.2+k3s1"),
            lambda d: d["binaries"].update({"rustkube-server-single": "xyz"}),
            lambda d: d["binaries"].pop("rustkube-server-single"),
            lambda d: d.update(extra=1),
            lambda d: d.update(method=" "),
            lambda d: d.update(scope="every process"),
            lambda d: d["venue"].pop("kernel"),
            lambda d: d["venue"].update(vcpus="8"),
            lambda d: d["workload"].update(workload_stopped=False),
            lambda d: d["workload"].update(pods_per_node=0),
            lambda d: d["nodes"].pop(),
            lambda d: d["nodes"][1].update(node="rkn1"),
            lambda d: d["nodes"][0].update(pss_mib=0.0),
            lambda d: d["nodes"][0].update(bpf_maps_mib=-1.0),
            lambda d: d["nodes"][0].update(idle_wakeups_per_s=math.inf),
            lambda d: d["nodes"][0].update(sched_yield=True),
            lambda d: d["nodes"][0].update(sched_yield=1.5),
            lambda d: d["nodes"][0].pop("sched_yield"),
            lambda d: d["nodes"][0].pop("wakeup_breakdown"),
            lambda d: d["nodes"][0]["bpf"].update(method="bpftool unavailable: 0 (NOT measured)"),
            lambda d: d["nodes"][0]["bpf"].pop("method"),
        ]
        for i, mut in enumerate(mutations):
            d = self.good()
            mut(d)
            self.assertTrue(v.validate_three_node(d), f"mutation #{i} accepted")
        k = self.good("k3s")
        k["commit"] = COMMIT
        self.assertTrue(v.validate_three_node(k), "a K3s measurement must not claim a RustKube commit")
        self.assertTrue(v.validate_three_node([]))

    def test_cli_validate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "m.json"
            f.write_text(json.dumps(self.good()))
            self.assertEqual(v.main(["validate-three-node", str(f)]), 0)
            d = self.good()
            d["nodes"][2]["sched_yield"] = -1
            f.write_text(json.dumps(d))
            with redirect_stderr(io.StringIO()):
                self.assertEqual(v.main(["validate-three-node", str(f)]), 1)


def fake_proc(root: Path, procs: dict) -> None:
    """procs: {pid: (machine|None, comm, argv list, {fd: (link, fdinfo text)})}."""
    for pid, (machine, comm, argv, fds) in procs.items():
        d = root / str(pid)
        (d / "fd").mkdir(parents=True)
        (d / "fdinfo").mkdir()
        cg = f"/machine.slice/systemd-nspawn@{machine}.service/payload" if machine else "/system.slice/x.service"
        (d / "cgroup").write_text(f"0::{cg}\n")
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_text("\0".join(argv) + "\0")
        for fd, (link, info) in fds.items():
            (d / "fd" / str(fd)).symlink_to(link)
            (d / "fdinfo" / str(fd)).write_text(info)


def fdinfo(mid: int, mem: int) -> str:
    return f"pos:\t0\nflags:\t02000002\nmap_type:\t1\nmemlock:\t{mem}\nmap_id:\t{mid}\nfrozen:\t0\n"


class Scope(unittest.TestCase):
    def test_rustkube_scope_is_voter_plus_agent_only(self) -> None:
        r = lambda comm, *argv: v.scope_role("rustkube", comm, list(argv))  # noqa: E731
        self.assertEqual(r("rustkube-server", "/opt/rkbench/bin/rustkube-server-single", "server", "--ha-cluster"), "voter")
        self.assertEqual(r("rustkube", "/opt/rkbench/bin/rustkube", "agent", "--node-name", "rkn1"), "agent")
        self.assertEqual(r("rustkube", "/opt/rkbench/bin/rustkube", "server", "--ha-cluster"), "voter")  # single binary
        for comm, argv in (("rustkube-rt", ["/opt/rkbench/bin/rustkube-rt", "--anchor", "x"]),
                           ("rustkube", ["/opt/rkbench/bin/rustkube", "rt", "--anchor", "x"]),   # multicall runtime
                           ("rustkube-anchor", ["/opt/rkbench/bin/rustkube-anchor", "--socket", "x"]),
                           ("rustkube-launch", ["/opt/rkbench/bin/rustkube-launch"]),
                           ("rustkube-server", ["/opt/rkbench/bin/rustkube-server-single", "ha-pki"]),
                           ("pause", ["/pause"]), ("containerd-shim", ["containerd-shim-runc-v2"]), ("sshd", [])):
            self.assertIsNone(r(comm, *argv), f"{comm} {argv} must be outside the RustKube scope")

    def test_k3s_scope_is_the_server_process_only(self) -> None:
        r = lambda comm, *argv: v.scope_role("k3s", comm, list(argv))  # noqa: E731
        self.assertEqual(r("k3s-server", "/usr/local/bin/k3s", "server"), "server")
        self.assertEqual(r("k3s-server"), "server")                       # argv rewritten / hidden
        self.assertEqual(r("k3s", "/usr/local/bin/k3s", "server", "--cluster-init"), "server")
        for comm, argv in (("containerd", ["containerd", "-c", "/var/lib/rancher/k3s/agent/etc/containerd/config.toml"]),
                           ("containerd-shim", ["/var/lib/rancher/k3s/data/x/bin/containerd-shim-runc-v2", "-namespace"]),
                           ("pause", ["/pause"]), ("k3s", ["/usr/local/bin/k3s", "kubectl"]), ("k3s-agent", ["k3s", "agent"])):
            self.assertIsNone(r(comm, *argv), f"{comm} {argv} must be outside the K3s scope")
        with self.assertRaises(v.VenueError):
            v.scope_role("kind", "x", [])

    def test_machine_pids_and_check_scope(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_proc(root, {
                10: ("rkn1", "rustkube-server", ["/b/rustkube-server-single", "server"], {}),
                11: ("rkn1", "rustkube", ["/b/rustkube", "agent"], {}),
                12: ("rkn1", "rustkube-rt", ["/b/rustkube-rt"], {}),
                13: ("rkn1", "pause", ["/pause"], {}),
                20: (None, "rustkube", ["/b/rustkube", "agent"], {}),     # on the host, not in a node
            })
            found = v.machine_pids("rustkube", proc=str(root))
        self.assertEqual(set(found), {"rkn1"})
        self.assertEqual(found["rkn1"]["scope"], {10, 11})
        self.assertEqual(found["rkn1"]["roles"], {"voter": {10}, "agent": {11}})
        self.assertEqual(found["rkn1"]["all"], {10, 11, 12, 13})
        v.check_scope("rustkube", ["rkn1"], found)
        for bad, machines in ((found, ["rkn1", "rkn2"]),
                              ({"rkn1": dict(found["rkn1"], roles={"voter": {10}, "agent": set()})}, ["rkn1"]),
                              ({"rkn1": dict(found["rkn1"], roles={"voter": {10, 14}, "agent": {11}})}, ["rkn1"])):
            with self.assertRaises(v.VenueError):
                v.check_scope("rustkube", machines, bad)
        with self.assertRaises(v.VenueError):
            v.check_scope("k3s", ["rkn1"], {"rkn1": {"roles": {"server": set()}}})


class Bpftool(unittest.TestCase):
    def runner(self, table: dict):  # type: ignore[no-untyped-def]
        def run(argv, **_k):  # type: ignore[no-untyped-def]
            rc, out = table.get(argv[0], (127, ""))
            return subprocess.CompletedProcess(argv, rc, out, "")
        return run

    OK = (0, "bpftool v7.8.1\nusing libbpf v1.6\nfeatures: llvm, skeletons\n")

    def test_version_must_really_run(self) -> None:
        self.assertEqual(v.bpftool_version("/b", self.runner({"/b": self.OK})), "bpftool v7.8.1")
        # The Ubuntu wrapper without a kernel-matched binary exits non-zero (or prints a warning only).
        for res in ((2, "WARNING: bpftool not found for kernel 7.0.0-1018-gcp\n"), (0, "WARNING: bpftool not found\n"), (0, "")):
            self.assertIsNone(v.bpftool_version("/b", self.runner({"/b": res})))

        def boom(*_a, **_k):  # type: ignore[no-untyped-def]
            raise FileNotFoundError("/b")
        self.assertIsNone(v.bpftool_version("/b", boom))

    def test_locate_prefers_a_working_local_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            lt = d / "linux-tools-bpftool"
            lt.write_bytes(b"elf")
            run = self.runner({"/usr/sbin/bpftool": (2, "WARNING: bpftool not found\n"), str(lt): self.OK})
            info = v.locate_bpftool(False, d / "dl", run=run, which=lambda _n: "/usr/sbin/bpftool",
                                    globber=lambda g: [str(lt)] if g == v.BPFTOOL_GLOBS[0] else [])
            self.assertEqual((info["available"], info["source"], info["path"]), (True, "linux-tools-dir", str(lt)))
            self.assertEqual(info["sha256"], hashlib.sha256(b"elf").hexdigest())
            self.assertIn("does not run", info["attempts"][0])
            none = v.locate_bpftool(False, d / "dl", run=self.runner({}), which=lambda _n: None, globber=lambda _g: [])
            self.assertEqual(none["available"], False)

    def tgz(self, members: dict) -> bytes:
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode="w:gz") as tf:
            for name, data in members.items():
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        return bio.getvalue()

    def test_static_release_is_pinned_and_verified(self) -> None:
        self.assertTrue(v.BPFTOOL_URL.startswith("https://github.com/libbpf/bpftool/releases/download/v7.8.1/"))
        self.assertTrue(v.HEX64.match(v.BPFTOOL_SHA256))
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            payload = self.tgz({"bpftool": b"static-elf"})
            seen = []

            def fetch(url, sha, dest):  # type: ignore[no-untyped-def]
                seen.append((url, sha))
                dest.write_bytes(payload)
            run = self.runner({str(d / "bpftool"): self.OK})
            info = v.locate_bpftool(True, d, run=run, which=lambda _n: None, globber=lambda _g: [], fetch=fetch)
            self.assertEqual(seen, [(v.BPFTOOL_URL, v.BPFTOOL_SHA256)])
            self.assertEqual((info["available"], info["source"], info["tarball_sha256"]), (True, "static-github", v.BPFTOOL_SHA256))
            self.assertEqual(info["sha256"], hashlib.sha256(b"static-elf").hexdigest())
            # Static download is never attempted with --local-only.
            self.assertFalse(v.locate_bpftool(False, d, run=run, which=lambda _n: None, globber=lambda _g: [],
                                              fetch=fetch)["available"])
            self.assertEqual(len(seen), 1)

            def mismatch(url, sha, dest):  # type: ignore[no-untyped-def]
                v.verify_sha256(Path(__file__), sha)  # the real check: a different file never matches the pin
            with self.assertRaises(v.VenueError):  # sha256 mismatch fails closed, no fallback
                v.locate_bpftool(True, d, run=run, which=lambda _n: None, globber=lambda _g: [], fetch=mismatch)

            def offline(url, sha, dest):  # type: ignore[no-untyped-def]
                raise OSError("network unreachable")
            info = v.locate_bpftool(True, d, run=run, which=lambda _n: None, globber=lambda _g: [], fetch=offline)
            self.assertEqual(info["available"], False)  # -> method c

    def test_extract_needs_exactly_one_bpftool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            t = d / "t.tgz"
            t.write_bytes(self.tgz({"bpftool": b"x"}))
            self.assertEqual(v.extract_bpftool(t, d).read_bytes(), b"x")
            for members in ({"README": b"x"}, {"a/bpftool": b"x", "b/bpftool": b"y"}, {"bpftool": b""}):
                t.write_bytes(self.tgz(members))
                with self.assertRaises(v.VenueError):
                    v.extract_bpftool(t, d)


class BpfMaps(unittest.TestCase):
    def test_parse_fdinfo(self) -> None:
        self.assertEqual(v.parse_fdinfo_map(fdinfo(7, 4096)), (7, 4096))
        self.assertEqual(v.parse_fdinfo_map("pos:\t0\n"), (None, None))

    def test_fd_maps_scope_only_and_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_proc(root, {
                10: ("rkn1", "rustkube-server", ["x", "server"], {3: (v.BPF_MAP_LINK, fdinfo(7, 4096)),
                                                                   4: (v.BPF_MAP_LINK, fdinfo(7, 4096)),
                                                                   5: ("socket:[1]", "pos:\t0\n")}),
                11: ("rkn1", "rustkube", ["x", "agent"], {3: (v.BPF_MAP_LINK, fdinfo(8, 8192))}),
                12: ("rkn1", "rustkube-rt", ["x"], {3: (v.BPF_MAP_LINK, fdinfo(9, 1 << 20))}),
            })
            self.assertEqual(v.fd_bpf_maps({10, 11}, proc=str(root)), {7: 4096, 8: 8192})
            with self.assertRaises(v.VenueError):  # a scope process vanished
                v.fd_bpf_maps({10, 99}, proc=str(root))
            (root / "11" / "fdinfo" / "3").write_text("pos:\t0\n")  # bpf-map fd without memlock
            with self.assertRaises(v.VenueError):
                v.fd_bpf_maps({11}, proc=str(root))

    def test_pinned_maps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "bpf"
            (root / "sub").mkdir(parents=True)
            for f in ("m1", "sub/p1"):
                (root / f).write_text("")
            info = {str(root / "m1"): ("map", 5, 2048), str(root / "sub" / "p1"): ("other", None, None)}
            self.assertEqual(v.pinned_bpf_maps([str(root), str(root), "/nonexistent"], lambda p: info[p]), ({5: 2048}, 1))
            self.assertEqual(v.pinned_bpf_maps([str(Path(td) / "none")], lambda p: info[p]), ({}, 0))

            def denied(p):  # type: ignore[no-untyped-def]
                raise PermissionError(1, "EPERM")
            with self.assertRaises(v.VenueError):  # pinned objects exist but memlock is unobtainable: explicit failure
                v.pinned_bpf_maps([str(root)], denied)

    def measure(self, td: str, fds: dict, bpftool_maps, obj_get=None, pinned: bool = False):  # type: ignore[no-untyped-def]
        root = Path(td)
        fake_proc(root, {10: ("rkn1", "rustkube-server", ["x", "server"], fds)})
        bpffs = root / "bpffs"
        bpffs.mkdir()
        if pinned:
            (bpffs / "pin").write_text("")
        return v.bpf_node_measure({10}, [str(bpffs)], bpftool_maps, "bpftool v7.8.1 (static-github)", proc=str(root),
                                  obj_get=obj_get or (lambda _p: ("map", 9, 1024)))

    def test_bpftool_primary_with_fdinfo_cross_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = self.measure(td, {3: (v.BPF_MAP_LINK, fdinfo(7, 4096))},
                             [{"id": 7, "bytes_memlock": 4096, "pids": [{"pid": 10}]}], pinned=True)
        self.assertEqual((r["bytes"], r["bpftool_bytes"], r["fdinfo_bytes"], r["pinned_maps"]), (5120, 4096, 5120, 1))
        self.assertIn("cross-checked", r["method"])
        self.assertIn("max of both", r["method"])

    def test_method_c_without_bpftool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = self.measure(td, {3: (v.BPF_MAP_LINK, fdinfo(7, 4096))}, None)
        self.assertEqual((r["bytes"], r["map_count"], r["bpftool_bytes"]), (4096, 1, None))
        self.assertTrue(r["method"].startswith("method c"))
        self.assertNotIn("not measured", r["method"].lower())

    def test_zero_maps_is_a_measured_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = self.measure(td, {}, None)
        self.assertEqual(r["bytes"], 0)
        self.assertIn("no BPF maps loaded", r["method"])

    def test_bpftool_only_when_fdinfo_fails(self) -> None:
        def denied(p):  # type: ignore[no-untyped-def]
            raise PermissionError(1, "EPERM")
        with tempfile.TemporaryDirectory() as td:
            r = self.measure(td, {}, [{"id": 7, "bytes_memlock": 4096, "pids": [{"pid": 10}]}], obj_get=denied, pinned=True)
        self.assertEqual((r["bytes"], r["fdinfo_bytes"]), (4096, None))
        self.assertTrue(r["errors"])

    def test_both_methods_failing_fails_closed(self) -> None:
        def denied(p):  # type: ignore[no-untyped-def]
            raise PermissionError(1, "EPERM")
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(v.VenueError):
                self.measure(td, {}, None, obj_get=denied, pinned=True)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(v.VenueError):  # bpftool JSON unusable and fdinfo fails
                self.measure(td, {}, {"not": "a list"}, obj_get=denied, pinned=True)

    def test_no_not_measured_path_left(self) -> None:
        src = (HERE / "venue.py").read_text() + (HERE / "run-venue.sh").read_text()
        self.assertNotIn("NOT measured", src)


class RunVenueScript(unittest.TestCase):
    def setUp(self) -> None:
        self.text = (HERE / "run-venue.sh").read_text()

    def test_idle_probe_runs_for_both_three_node_systems(self) -> None:
        self.assertNotIn('if [ "$MODE" = three-rustkube ]', self.text)
        self.assertIn('venue idle-probe --target "$TARGET"', self.text)
        self.assertIn('three-node-file --target "$TARGET"', self.text)

    def test_serviceaccount_wait_precedes_pod_creation(self) -> None:
        sa = self.text.index('wait_for 120 "serviceaccount default/default" kc get serviceaccount default -n default')
        self.assertLess(sa, self.text.index("venue pods --node"))

    def test_bpftool_fallback_order(self) -> None:
        order = [self.text.index(s) for s in ("bpftool_locate --local-only", 'linux-tools-$(uname -r)" linux-tools-gcp',
                                              'BT_RC=0; bpftool_locate || BT_RC=$?')]
        self.assertEqual(order, sorted(order))

    def test_disk_facts_on_idle_venue_before_bring_up(self) -> None:
        df = self.text.index('run venue disk-facts --dir "$DISK_DIR"')
        self.assertLess(self.text.index("run venue facts --mode"), df)
        self.assertLess(df, self.text.index("# ------------------------------------------------------------------ bring-up"))
        self.assertIn('if three; then DISK_DIR=/var/lib/machines; else DISK_DIR=/var/lib; fi', self.text)
        self.assertIn('|| fail "disk facts / fsync baseline failed"', self.text)

    def test_three_node_run_stops_its_nodes_after_collecting_logs(self) -> None:
        fin = self.text[self.text.index("finish() {"):self.text.index("trap finish EXIT")]
        self.assertLess(fin.index("collect_logs"), fin.index('machinectl terminate "$m"'))
        self.assertLess(fin.index('machinectl terminate "$m"'), fin.index("tar -C /var/tmp"))


class NspawnSetupRerun(unittest.TestCase):
    TEXT = (HERE / "nspawn-setup.sh").read_text()

    def test_earlier_node_is_gone_before_its_root_is_replaced(self) -> None:
        t = self.TEXT
        order = [t.index(s) for s in ('machinectl terminate "$M"', 'machinectl show "$M" >/dev/null 2>&1 || break',
                                      'under=$(mounts_under "$R") || {',
                                      'umount -l "$t" || { echo "VENUE_BROKEN',
                                      'left=$(mounts_under "$R") || {', '[ -z "$left" ] || { echo "VENUE_BROKEN',
                                      'rm -rf --one-file-system "$R"',
                                      '[ ! -e "$R" ] || { echo "VENUE_BROKEN', 'cp -a "$B" "$R"')]
        self.assertEqual(order, sorted(order))
        self.assertNotIn('umount -l "$t" || true', t)

    def mounts_under(self, root: str, table: str, rc: int = 0) -> subprocess.CompletedProcess:
        t = self.TEXT
        fn = t[t.index("mounts_under() {"):t.index("\n}\n", t.index("mounts_under() {")) + 3]
        with tempfile.TemporaryDirectory() as td:
            Path(td, "table").write_text(table)
            fake = Path(td, "findmnt")
            fake.write_text(f"#!/bin/sh\ncat '{td}/table'\nexit {rc}\n")
            fake.chmod(0o755)
            script = f"set -euo pipefail\n{fn}\nout=$(mounts_under {shlex.quote(root)}) || exit 7\nprintf '%s' \"$out\""
            return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False,
                                  env={"PATH": f"{td}:/usr/bin:/bin"})

    def test_mounts_under_lists_root_and_children_deepest_first(self) -> None:
        r = self.mounts_under("/var/lib/machines/rkn1", "/\n/var/lib/machines/rkn1\n/var/lib/machines/rkn10/x\n"
                              "/var/lib/machines/rkn1/run/a\\x20b\n/var/lib/machines/rkn1/run\n/proc\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["/var/lib/machines/rkn1/run/a b", "/var/lib/machines/rkn1/run",
                                                 "/var/lib/machines/rkn1"])

    def test_mounts_under_none_and_findmnt_failure(self) -> None:
        r = self.mounts_under("/var/lib/machines/rkn1", "/\n/proc\n")
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        self.assertEqual(self.mounts_under("/var/lib/machines/rkn1", "", rc=1).returncode, 7)


class DiskFacts(unittest.TestCase):
    FIO_JSON = {"fio version": "fio-3.36", "jobs": [{
        "sync": {"lat_ns": {"min": 500000, "max": 9000000, "mean": 1200000.0,
                            "percentile": {"50.000000": 1100000, "99.000000": 4200000, "99.900000": 8000000}}},
        "write": {"iops": 812.34}}]}

    def fake_run(self, calls: list) -> object:
        fio = self.FIO_JSON

        def run(argv, capture_output=True, text=True, timeout=None):  # noqa: ARG001
            calls.append(argv)
            out, rc = "", 0
            if argv[0] == "findmnt":
                out = json.dumps({"filesystems": [{"source": "/dev/sda1", "fstype": "ext4",
                                                   "options": "rw,relatime", "target": "/"}]})
            elif argv[:2] == ["lsblk", "-nso"]:
                out = "sda1 part\nsda  disk\n"
            elif argv[0] == "lsblk":
                out = json.dumps({"blockdevices": [{"name": "sda", "type": "disk", "rota": False}]})
            elif argv[0].endswith("fio"):
                fio_dir = Path(argv[1].split("=", 1)[1])
                (fio_dir / "rkvenue-fsync.0.0").write_bytes(b"x")  # fio's own data file
                out = json.dumps(fio) if not getattr(self, "fio_fails", False) else ""
                rc = 1 if getattr(self, "fio_fails", False) else 0
            return subprocess.CompletedProcess(argv, rc, out, "")
        return run

    def test_fsync_probe_percentiles_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = v.fsync_probe(Path(td), writes=50, bs=512)
            self.assertEqual(list(Path(td).iterdir()), [])
        self.assertEqual((r["writes"], r["bs"]), (50, 512))
        self.assertTrue(0 <= r["p50_us"] <= r["p95_us"] <= r["p99_us"] <= r["max_us"])

    def test_pct_nearest_rank(self) -> None:
        vals = list(range(1, 101))
        self.assertEqual((v._pct(vals, 0.5), v._pct(vals, 0.99), v._pct(vals, 1.0)), (50, 99, 100))
        self.assertEqual(v._pct([7], 0.99), 7)

    def test_disk_facts_with_fio(self) -> None:
        calls: list = []
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as sysb:
            q = Path(sysb, "sda", "queue"); q.mkdir(parents=True)
            (q / "rotational").write_text("0\n"); (q / "scheduler").write_text("[mq-deadline] none\n")
            Path(sysb, "sda", "device").mkdir(); Path(sysb, "sda", "device", "model").write_text("Virtual Disk \n")
            d = v.disk_facts(Path(td), "/usr/bin/fio", run=self.fake_run(calls), sys_block=sysb)
        self.assertEqual(d["backing_disk"], "sda")
        self.assertEqual(d["mount"]["fstype"], "ext4")
        self.assertEqual(d["queue"]["rotational"], "0")
        self.assertEqual(d["queue"]["scheduler"], "[mq-deadline] none")
        self.assertEqual(d["queue"]["model"], "Virtual Disk")
        self.assertIsNone(d["queue"]["write_cache"])
        self.assertEqual(d["lsblk"]["blockdevices"][0]["name"], "sda")
        self.assertEqual(d["fio"]["fdatasync_p99_us"], 4200.0)
        self.assertEqual(d["fio"]["fdatasync_max_us"], 9000.0)
        self.assertEqual(d["fio"]["write_iops"], 812.3)
        fio_call = [c for c in calls if c[0].endswith("fio")][0]
        self.assertIn("--fdatasync=1", fio_call)
        self.assertIn("--bs=2300", fio_call)
        self.assertTrue(fio_call[1].startswith("--directory="))
        self.assertTrue(Path(fio_call[1].split("=", 1)[1]).name.startswith(".rkvenue-fio-"))
        self.assertEqual(d["fsync_probe"]["writes"], v.FSYNC_PROBE_WRITES)

    def test_fio_runs_in_a_private_dir_and_leaves_other_files_alone(self) -> None:
        for fails in (False, True):
            self.fio_fails = fails
            calls: list = []
            with tempfile.TemporaryDirectory() as td:
                for name in ("rkvenue-fsync-unrelated", "rkvenue-fsync.0.0", "keep"):
                    Path(td, name).write_text("sentinel")
                d = v.disk_facts(Path(td), "/usr/bin/fio", run=self.fake_run(calls))
                self.assertEqual(sorted(p.name for p in Path(td).iterdir()),
                                 ["keep", "rkvenue-fsync-unrelated", "rkvenue-fsync.0.0"])
                self.assertTrue(all(Path(td, n).read_text() == "sentinel" for n in ("keep", "rkvenue-fsync.0.0")))
            fio_dir = Path([c for c in calls if c[0].endswith("fio")][0][1].split("=", 1)[1])
            self.assertEqual(fio_dir.parent.name, Path(td).name)
            self.assertTrue(fio_dir.name.startswith(".rkvenue-fio-"))
            self.assertEqual("error" in d["fio"], fails)
        self.fio_fails = False

    def test_disk_facts_without_fio_and_tool_errors(self) -> None:
        def broken(argv, **_kw):
            return subprocess.CompletedProcess(argv, 1, "", "boom")
        with tempfile.TemporaryDirectory() as td:
            d = v.disk_facts(Path(td), None, run=broken)
        self.assertEqual(d["fio"], {"error": "fio not installed"})
        self.assertIn("error", d["lsblk"])
        self.assertIsNone(d["backing_disk"])
        self.assertIn("p99_us", d["fsync_probe"])  # the probe itself never depends on the tools

    def test_backing_disk_of_btrfs_subvolume_on_crypt(self) -> None:
        seen: list = []

        def run(argv, **_kw):
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, "dm-0      crypt\nnvme0n1   disk\nnvme0n1p2 part\n", "")
        self.assertEqual(v.backing_disk("/dev/mapper/root[/@]", run=run), "nvme0n1")
        self.assertNotIn("[", seen[0][-1])
        self.assertIsNone(v.backing_disk("tmpfs", run=lambda a, **k: subprocess.CompletedProcess(a, 32, "", "x")))

    def test_disk_facts_refuses_missing_dir(self) -> None:
        with self.assertRaises(v.VenueError):
            v.disk_facts(Path("/nonexistent/rkvenue-dir"), None)


class ShellSyntax(unittest.TestCase):
    def test_bash_n(self) -> None:
        for s in ("run-venue.sh", "nspawn-setup.sh", "orchestrate.sh"):
            r = subprocess.run(["bash", "-n", str(HERE / s)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"{s}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
