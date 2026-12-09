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
import subprocess
import sys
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
                {"id": 2, "bytes_memlock": 8192, "pids": [{"pid": 99, "comm": "systemd"}]}, {"id": 3, "bytes_memlock": 1}]
        self.assertEqual(v.bpf_memlock_for_pids(maps, {10, 11}), (4096, 1))
        with self.assertRaises(v.VenueError):
            v.bpf_memlock_for_pids([{"id": 1, "pids": [{"pid": 10}]}], {10})
        with self.assertRaises(v.VenueError):
            v.bpf_memlock_for_pids({"not": "a list"}, {10})


def report(host: str, pss: float = 40 * v.MIB, target: str = "rustkube", approx: bool = False) -> dict:
    return {"target": {"detected": target}, "host": {"hostname": host},
            "summary": {"memory_process": {"pss_approximate": approx, "by_role": {"control_plane": {"pss_bytes": pss}}}}}


RC = {"commit": COMMIT, "binaries": {b: {"sha256": SHA, "size_bytes": 1} for b in v.RK_BINS}}
IDLE = {"window_s": 60, "bpf_method": "bpftool unavailable on the VM: bpf_maps_mib reported as 0 (NOT measured)",
        "nodes": {m: {"idle_wakeups_per_s": 3.5, "sched_yield": 0, "bpf_maps_mib": 0.0} for m in ("rkn1", "rkn2", "rkn3")}}


class ThreeNodeFile(unittest.TestCase):
    def good(self) -> dict:
        return v.build_three_node(RC, IDLE, {m: report(m) for m in ("rkn1", "rkn2", "rkn3")})

    def test_build_is_valid(self) -> None:
        doc = self.good()
        self.assertEqual(v.validate_three_node(doc), [])
        self.assertEqual([n["node"] for n in doc["nodes"]], ["rkn1", "rkn2", "rkn3"])
        self.assertEqual(doc["nodes"][0]["pss_mib"], 40.0)
        self.assertIn("NOT measured", doc["method"])
        self.assertEqual(set(doc["binaries"]), set(v.RK_BINS))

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
                v.build_three_node(RC, IDLE, reps)
        idle = copy.deepcopy(IDLE)
        idle["nodes"]["rkn3"]["idle_wakeups_per_s"] = math.nan
        with self.assertRaises(v.VenueError):
            v.build_three_node(RC, idle, good)

    def test_validator_negatives(self) -> None:
        mutations = [
            lambda d: d.update(schema="rustkube.three-node-measurement/v2"),
            lambda d: d.update(commit="abc"),
            lambda d: d["binaries"].update({"rustkube-server-single": "xyz"}),
            lambda d: d["binaries"].pop("rustkube-server-single"),
            lambda d: d.update(extra=1),
            lambda d: d.update(method=" "),
            lambda d: d["nodes"].pop(),
            lambda d: d["nodes"][1].update(node="rkn1"),
            lambda d: d["nodes"][0].update(pss_mib=0.0),
            lambda d: d["nodes"][0].update(bpf_maps_mib=-1.0),
            lambda d: d["nodes"][0].update(idle_wakeups_per_s=math.inf),
            lambda d: d["nodes"][0].update(sched_yield=True),
            lambda d: d["nodes"][0].update(sched_yield=1.5),
            lambda d: d["nodes"][0].pop("sched_yield"),
        ]
        for i, mut in enumerate(mutations):
            d = self.good()
            mut(d)
            self.assertTrue(v.validate_three_node(d), f"mutation #{i} accepted")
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


class ShellSyntax(unittest.TestCase):
    def test_bash_n(self) -> None:
        for s in ("run-venue.sh", "nspawn-setup.sh", "orchestrate.sh"):
            r = subprocess.run(["bash", "-n", str(HERE / s)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"{s}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
