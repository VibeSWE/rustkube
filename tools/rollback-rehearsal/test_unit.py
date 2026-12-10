#!/usr/bin/env python3
"""Offline tests for rollback_rehearsal.py: a fake `kubectl` stands in for the
two clusters, so seed -> fence -> verify runs with no network. Checks raise
AssertionError explicitly (never `assert`), so the suite holds under -O."""

from __future__ import annotations

import base64
import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rollback_rehearsal as rr  # noqa: E402

RK_VERSION = {"gitVersion": "v1.37.3", "compiler": "rustc", "gitCommit": "rustkube"}
K3S_VERSION = {"gitVersion": "v1.37.3+k3s1", "compiler": "gc", "gitCommit": "abc"}
KINDS = {"Namespace": "namespace", "ConfigMap": "configmap", "Secret": "secret",
         "RehearsalRecord": rr.CRD_NAME, "ServiceAccount": "serviceaccount",
         "RoleBinding": "rolebinding", "PersistentVolumeClaim": "pvc", "Pod": "pod",
         "CustomResourceDefinition": "crd"}


class FakeCluster:
    """Objects keyed by (kind, ns, name); volumes keyed by PVC (ns, name)."""

    def __init__(self, version: dict[str, Any]) -> None:
        self.version = version
        self.objs: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.volumes: dict[tuple[str, str], bytes] = {}
        self.tokens: dict[str, str] = {}
        self.pod_logs: dict[tuple[str, str], str] = {}
        self.writer_corrupts = False

    def clone(self, version: dict[str, Any]) -> FakeCluster:
        """A rollback that carries everything over (the happy path)."""
        c = FakeCluster(version)
        c.objs = copy.deepcopy(self.objs)
        c.volumes = dict(self.volumes)
        c.tokens = dict(self.tokens)
        return c

    def __call__(self, argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        args = argv[3:]
        ok = lambda out: subprocess.CompletedProcess(argv, 0, out, "")  # noqa: E731
        if args[:2] == ["get", "--raw"]:
            return ok(json.dumps(self.version))
        if args[0] == "create" and args[1] == "token":
            tok = f"h.{uuid.uuid4().hex}.s"
            self.tokens[tok] = f"system:serviceaccount:{args[4]}:{args[2]}"
            return ok(tok + "\n")
        if args[0] == "create":
            return ok(json.dumps(self.create(json.loads(stdin or "{}"))))
        if args[0] == "get":
            ns = args[args.index("-n") + 1] if "-n" in args else ""
            obj = self.objs.get((args[1], ns, args[2]))
            if obj is None:
                return subprocess.CompletedProcess(argv, 1, "", "Error from server (NotFound)")
            return ok(json.dumps(obj))
        if args[0] == "logs":
            return ok(self.pod_logs[(args[2], args[3])])
        if args[0] == "delete":
            self.objs.pop(("pod", args[3], args[4]), None)
            return ok("")
        if args[0] == "wait":
            return ok("")
        raise AssertionError(f"unexpected kubectl {args}")

    def create(self, obj: dict[str, Any]) -> dict[str, Any]:
        kind = obj["kind"]
        if kind == "TokenReview":
            user = self.tokens.get(obj["spec"]["token"])
            return {**obj, "status": {"authenticated": user is not None,
                                      "user": {"username": user or ""}}}
        md = obj["metadata"]
        md["uid"] = str(uuid.uuid4())
        ns = md.get("namespace", "")
        if kind == "Secret":
            obj["data"] = {k: base64.b64encode(v.encode()).decode()
                           for k, v in obj.pop("stringData").items()}
        if kind == "PersistentVolumeClaim":
            obj["spec"]["volumeName"] = f"pv-{md['uid'][:8]}"
            obj["status"] = {"phase": "Bound"}
            self.objs[("pv", "", obj["spec"]["volumeName"])] = {
                "metadata": {"name": obj["spec"]["volumeName"]},
                "spec": {"csi": {"driver": "local.csi.rustkube.io", "volumeHandle": "h"}}}
        if kind == "Pod":
            self.run_pod(obj, ns)
        self.objs[(KINDS[kind], ns, md["name"])] = obj
        return obj

    def run_pod(self, obj: dict[str, Any], ns: str) -> None:
        spec = obj["spec"]
        key = (ns, spec["volumes"][0]["persistentVolumeClaim"]["claimName"])
        env = {e["name"]: e["value"] for e in spec["containers"][0]["env"]}
        if "RECORDS" in env:
            data = env["RECORDS"].encode()
            self.volumes[key] = self.volumes.get(key, b"") + data
            if self.writer_corrupts:
                self.volumes[key] += b"x"
        data = self.volumes.get(key, b"")
        obj["status"] = {"phase": "Succeeded"}
        self.pod_logs[(ns, obj["metadata"]["name"])] = f"{rr.sha256(data)}  /data/records.txt\n"


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


def must(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


class RehearsalTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())
        self.manifest = self.dir / "run.json"
        self.rk = FakeCluster(RK_VERSION)
        self.clock = Clock()

    def seeded(self) -> dict[str, Any]:
        m = rr.seed(rr.Kube("rk", self.rk), ["local-path", "seaweedfs"], self.manifest,
                    clock=self.clock, sleep=self.clock.sleep)
        rr.fence(self.manifest, now=lambda: 5000.0)
        return m

    def verify(self, k3s: FakeCluster, at: float = 5600.0) -> dict[str, Any]:
        return rr.verify(rr.Kube("k3s", k3s), self.manifest, now=lambda: at,
                         clock=self.clock, sleep=self.clock.sleep)

    def failed(self, report: dict[str, Any]) -> list[str]:
        return [v["check"] for v in report["verdicts"] if v["status"] != "PASS"]

    def test_full_rollback_passes_and_counts(self) -> None:
        m = self.seeded()
        must(len(m["objects"]) == 6 and len(m["volumes"]) == 2, f"seed recorded {m}")
        must(self.manifest.stat().st_mode & 0o077 == 0, "manifest must be private")
        must((self.dir / m["token_file"]).stat().st_mode & 0o077 == 0, "token must be private")
        r = self.verify(self.rk.clone(K3S_VERSION))
        must(r["result"] == "PASS" and r["rpo_zero"] and r["counts_for_gate"], f"{r}")
        must(r["rto_secs"] == 600.0, f"rto {r['rto_secs']}")

    def test_lost_object_fails_rpo(self) -> None:
        self.seeded()
        k3s = self.rk.clone(K3S_VERSION)
        k3s.objs.pop((rr.CRD_NAME, f"rr-{json.loads(self.manifest.read_text())['token']}",
                      "rr-record"))
        r = self.verify(k3s)
        must(not r["rpo_zero"] and not r["counts_for_gate"], f"{r}")
        must(any("rr-record" in c for c in self.failed(r)), f"{self.failed(r)}")

    def test_recreated_object_with_new_uid_fails(self) -> None:
        m = self.seeded()
        k3s = self.rk.clone(K3S_VERSION)
        k3s.objs[("configmap", m["namespace"], "rr-config")]["metadata"]["uid"] = "other"
        must(not self.verify(k3s)["rpo_zero"], "a new uid is not the acknowledged object")

    def test_changed_secret_payload_fails(self) -> None:
        m = self.seeded()
        k3s = self.rk.clone(K3S_VERSION)
        k3s.objs[("secret", m["namespace"], "rr-secret")]["data"]["payload"] = \
            base64.b64encode(b"stale").decode()
        must("object secret" in " ".join(self.failed(self.verify(k3s))), "secret change missed")

    def test_lost_volume_record_fails(self) -> None:
        m = self.seeded()
        k3s = self.rk.clone(K3S_VERSION)
        key = (m["namespace"], m["volumes"][1]["pvc"])
        k3s.volumes[key] = k3s.volumes[key][:-40]
        r = self.verify(k3s)
        must(self.failed(r) == ["records seaweedfs"], f"{self.failed(r)}")

    def test_token_rejected_on_k3s_fails(self) -> None:
        self.seeded()
        k3s = self.rk.clone(K3S_VERSION)
        k3s.tokens.clear()
        must(self.failed(self.verify(k3s)) == ["token minted on RustKube"], "token not checked")

    def test_rto_over_budget_fails_but_rpo_holds(self) -> None:
        self.seeded()
        r = self.verify(self.rk.clone(K3S_VERSION), at=5000.0 + rr.MAX_RTO_SECS + 1)
        must(r["rpo_zero"] and not r["counts_for_gate"] and self.failed(r) == ["rto"], f"{r}")

    def test_missing_fence_fails(self) -> None:
        rr.seed(rr.Kube("rk", self.rk), ["local-path"], self.manifest, clock=self.clock,
                sleep=self.clock.sleep)
        must(self.failed(self.verify(self.rk.clone(K3S_VERSION))) == ["rto"], "no fence passed")

    def test_wrong_clusters_do_not_count(self) -> None:
        self.seeded()
        r = self.verify(self.rk.clone(RK_VERSION))
        must(r["result"] == "PASS" and not r["counts_for_gate"], "verify on RustKube counted")
        must("verify target is not K3s" in r["gate_disqualifications"], f"{r}")

    def test_writer_mismatch_aborts_seed(self) -> None:
        self.rk.writer_corrupts = True
        with self.assertRaises(rr.CheckError):
            rr.seed(rr.Kube("rk", self.rk), ["local-path"], self.manifest, clock=self.clock,
                    sleep=self.clock.sleep)
        must(not self.manifest.exists(), "a failed seed must not leave a manifest")

    def test_tampered_token_file_refused(self) -> None:
        m = self.seeded()
        (self.dir / m["token_file"]).write_text("h.forged.s")
        with self.assertRaises(rr.CheckError):
            self.verify(self.rk.clone(K3S_VERSION))

    def test_double_fence_refused(self) -> None:
        self.seeded()
        with self.assertRaises(rr.CheckError):
            rr.fence(self.manifest)


class RcPinTest(unittest.TestCase):
    """Policy 18: seed --rc pins the run; verify --rc records into that RC only."""

    def setUp(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release-candidate"))
        from test_hooks import _make_rc_fixture  # noqa: PLC0415
        self.dir = Path(tempfile.mkdtemp())
        self.rc, self.bins = _make_rc_fixture(self.dir / "rc")
        self.rk = FakeCluster(RK_VERSION)
        self.clusters: dict[str, FakeCluster] = {"rk": self.rk}
        real = rr.Kube
        self.patch = mock.patch.object(rr, "Kube", lambda kc: real(kc, self.clusters[kc]))
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.manifest = self.dir / "run.json"

    def run_main(self, *args: str) -> int:
        with mock.patch("sys.stdout", new=io.StringIO()):
            return rr.main(list(args))

    def seed(self, *extra: str) -> int:
        return self.run_main("seed", "--kubeconfig", "rk", "--manifest", str(self.manifest),
                             "--storage-class", "local-path", *extra)

    def verify(self, rc: Path) -> int:
        self.clusters["k3s"] = self.rk.clone(K3S_VERSION)
        must(self.run_main("fence", "--manifest", str(self.manifest)) == 0, "fence failed")
        return self.run_main("verify", "--kubeconfig", "k3s", "--manifest", str(self.manifest),
                             "--rc", str(rc))

    def results(self) -> list[dict[str, Any]]:
        p = self.rc.parent / "results.jsonl"
        return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []

    def test_pinned_run_records_counting_pass(self) -> None:
        must(self.seed("--rc", str(self.rc), "--rc-bin-dir", str(self.bins)) == 0, "seed failed")
        must(json.loads(self.manifest.read_text())["rc"]["rc_id"] == "rc1", "rc not pinned")
        must(self.verify(self.rc) == 0, "verify failed")
        (e,) = self.results()
        must(e["gate"] == rr.RC_GATE and e["verdict"] == "PASS" and e["counts_for_gate"], f"{e}")
        must(e["verified_binaries"] == ["rustkube-server-single"], f"{e}")

    def test_negative_tampered_binary_refuses_seed(self) -> None:
        (self.bins / "rustkube-server-single").write_bytes(b"#!/bin/sh\necho thin-lto\n")
        must(self.seed("--rc", str(self.rc), "--rc-bin-dir", str(self.bins)) == 1, "tampered seed ran")
        must(not self.manifest.exists() and not self.rk.objs, "refused seed must write nothing")

    def test_negative_unpinned_seed_never_records(self) -> None:
        must(self.seed() == 0, "seed failed")
        must(self.verify(self.rc) == 1, "unpinned verify recorded")
        must(self.results() == [], "unpinned run must not reach the RC results")

    def test_negative_seed_pinned_to_other_rc_refused(self) -> None:
        must(self.seed("--rc", str(self.rc), "--rc-bin-dir", str(self.bins)) == 0, "seed failed")
        other, _ = _other_rc(self.dir / "rc2")
        must(self.verify(other) == 1, "verify recorded into a different RC")
        must(not (other.parent / "results.jsonl").exists(), "other RC got a result")

    def test_negative_rc_without_bin_dir_refused(self) -> None:
        must(self.seed("--rc", str(self.rc)) == 1, "--rc without --rc-bin-dir accepted")


def _other_rc(root: Path) -> tuple[Path, Path]:
    from test_hooks import _make_rc_fixture  # noqa: PLC0415
    rc, bins = _make_rc_fixture(root)
    m = json.loads(rc.read_text())
    m["commit"] = "b" * 40
    rc.write_text(json.dumps(m))
    return rc, bins


if __name__ == "__main__":
    unittest.main()
