#!/usr/bin/env python3
"""Isolated end-to-end disaster recovery rehearsal for 3 RustKube HA voters + K3s rollback.

Reuses the existing repository conventions:
- `tools/server-ha/test_server_ha.py` (HTTPS/mTLS, port allocation, process-group teardown)
- `tools/import-snapshot/fixture.py` (synthetic K3s etcd v3 bbolt snapshot + reader)
- `tools/k3s-rollback-roundtrip/run.sh` (`DISPOSABLE_K3S_VM=1`, export/verify/K3s reset flags)
- `tools/quickstart-gate/recovery.py` & PR #125 (`rustkube ctl snapshot save --kubeconfig --endpoint`)

Safety invariants:
- Strictly synthetic data, ephemeral PKI (`ha-pki`), ephemeral 32-byte KMS key (`0600`),
  private loopback kubeconfigs (`0600`), and a fresh disposable temp directory.
- Ambient `KUBECONFIG` / `KUBERNETES_MASTER` / `KUBECONTEXT` / `K3S_*` are scrubbed from
  every child process.
- Live K3s steps are REFUSED unless `--k3s-bin` is passed AND `DISPOSABLE_K3S_VM=1` is set
  explicitly; K3s `--data-dir` is verified to stay strictly inside the disposable work root.
- Never prints raw Secrets, KMS keys, SA tokens, or kubeconfig contents.
- Never counts an `export-precheck-only` run or skip as full proof (`counts_for_full_proof`
  is `true` ONLY when K3s actually booted, verified API + application data, and all checks
  and failure tests passed with clean shutdowns).
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import helpers as h  # noqa: E402

_ha_spec = importlib.util.spec_from_file_location("server_ha_gate", REPO_ROOT / "tools" / "server-ha" / "test_server_ha.py")
if _ha_spec is None or _ha_spec.loader is None:  # pragma: no cover
    raise ImportError("cannot load tools/server-ha/test_server_ha.py")
ha = importlib.util.module_from_spec(_ha_spec)
sys.modules["server_ha_gate"] = ha
_ha_spec.loader.exec_module(ha)

VOTER_IDS = (1, 2, 3)
LEASE_TIMINGS_MS = (3000, 2000, 500)
READY_TIMEOUT_S = 60.0
RECONCILE_TIMEOUT_S = 60.0
K3S_TIMEOUT_S = 120.0
CMD_TIMEOUT_S = 120.0
SIGTERM_GRACE_S = 20.0


def log(msg: str) -> None:
    print(f"[{h.GATE}] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Subprocess & cluster wrappers
# ---------------------------------------------------------------------------


class Runner:
    """Runs bounded subprocesses with scrubbed env and secret-redacted diagnostics."""

    def __init__(self, timeout_scale: float = 1.0) -> None:
        self.timeout_scale = timeout_scale
        self.secrets_to_hide: list[str] = []

    def hide(self, value: str) -> None:
        if value and len(value) >= 6:
            self.secrets_to_hide.append(value)

    def redact(self, text: str) -> str:
        return h.redact_secrets(text, self.secrets_to_hide)

    def run(
        self,
        argv: list[str],
        *,
        stdin: str | None = None,
        timeout: float = CMD_TIMEOUT_S,
        expected: int | None = 0,
        label: str = "",
    ) -> subprocess.CompletedProcess[str]:
        res = subprocess.run(
            argv,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout * self.timeout_scale,
            env=h.clean_subprocess_env(),
            check=False,
        )
        if expected is not None and res.returncode != expected:
            tag = label or " ".join(argv[:4])
            err = self.redact((res.stderr or res.stdout or "").strip())[-600:]
            raise h.RehearsalError(f"{tag}: exit {res.returncode}, expected {expected}: {err}")
        return res


class HaCluster:
    """Manages one 3-voter RustKube HA control plane on loopback."""

    def __init__(
        self,
        name: str,
        root: Path,
        server_bin: Path,
        pki_dir: Path,
        kms_key: Path,
        cluster_token: str,
        timeout_scale: float,
    ) -> None:
        self.name = name
        self.root = root
        self.server_bin = server_bin
        self.pki_dir = pki_dir
        self.kms_key = kms_key
        self.cluster_token = cluster_token
        self.timeout_scale = timeout_scale
        self.api_ports = {i: ha.free_port() for i in VOTER_IDS}
        self.raft_ports = {i: ha.free_port() for i in VOTER_IDS}
        self.data_dirs = {i: root / f"{name}-node-{i}" for i in VOTER_IDS}
        self.initial_cluster = ",".join(f"{i}=127.0.0.1:{self.raft_ports[i]}" for i in VOTER_IDS)
        self.procs: dict[int, subprocess.Popen[bytes]] = {}
        self.log_files: list[Any] = []
        self.kcs: dict[int, Path] = {}
        self.ssl_ctx = ha.build_ssl_context(pki_dir)
        self.stopped = False

    def seed_from(self, runner: Runner, rk_bin: Path, snap_path: Path) -> dict[str, Any]:
        dirs = ",".join(str(self.data_dirs[i]) for i in VOTER_IDS)
        res = runner.run(
            [
                str(rk_bin), "ctl", "snapshot", "restore", str(snap_path),
                "--ha-seed",
                "--data-dirs", dirs,
                "--initial-cluster", self.initial_cluster,
                "--cluster-token", self.cluster_token,
                "--kms-key-file", str(self.kms_key),
                "--unsafe-allow-volatile",
                "-o", "json",
            ],
            label=f"ha-seed {self.name}",
        )
        return json.loads(res.stdout)

    def start(self) -> tuple[int, list[int]]:
        lease_ms, renew_ms, retry_ms = LEASE_TIMINGS_MS
        env = h.clean_subprocess_env()
        for vid in VOTER_IDS:
            argv = [
                str(self.server_bin), "server", "--ha-cluster", "--disable-agent", "--no-metrics",
                "--wal-fdatasync", "--wal-segment-mib", "4", "--wal-slots", "4", "--allow-volatile-wal",
                "--leader-elect-lease-duration-ms", str(lease_ms),
                "--leader-elect-renew-deadline-ms", str(renew_ms),
                "--leader-elect-retry-period-ms", str(retry_ms),
                "--cluster-id", self.cluster_token,
                "--node-id", str(vid), "--node-name", f"{self.name}-cp-{vid}",
                "--initial-cluster", self.initial_cluster,
                "--bind-addr", f"127.0.0.1:{self.api_ports[vid]}",
                "--data-dir", str(self.data_dirs[vid]),
                "--pki-dir", str(self.pki_dir),
                "--kms-key-file", str(self.kms_key),
                "--service-account-issuer", h.DEFAULT_SA_ISSUER,
            ]
            lf = open(self.root / f"{self.name}-node-{vid}.log", "ab")
            self.log_files.append(lf)
            self.procs[vid] = subprocess.Popen(
                argv, stdout=lf, stderr=subprocess.STDOUT, env=env, start_new_session=True
            )

        deadline = time.monotonic() + READY_TIMEOUT_S * self.timeout_scale
        leader = 0
        while time.monotonic() < deadline:
            for vid, proc in self.procs.items():
                if proc.poll() is not None:
                    tail = self._tail(vid)
                    raise h.RehearsalError(f"{self.name} voter {vid} exited early (rc={proc.returncode}): {tail}")
            ready = [v for v in VOTER_IDS if self.readyz(v) == 200]
            leaders = [v for v in VOTER_IDS if (self.raft_status(v) or {}).get("role") == "leader"]
            if len(ready) == 3 and len(leaders) == 1:
                leader = leaders[0]
                break
            time.sleep(0.15)
        h.check(leader in VOTER_IDS, f"{self.name} did not converge within {READY_TIMEOUT_S * self.timeout_scale:.0f}s")
        base_kc = (self.data_dirs[1] / "admin.kubeconfig").read_text(encoding="utf-8")
        for vid in VOTER_IDS:
            p = self.root / f"{self.name}-voter-{vid}.kubeconfig"
            h.write_private(p, ha.rewrite_kubeconfig_server(base_kc, f"https://127.0.0.1:{self.api_ports[vid]}"))
            self.kcs[vid] = p
        followers = [v for v in VOTER_IDS if v != leader]
        return leader, followers

    def _tail(self, vid: int, lines: int = 30) -> str:
        p = self.root / f"{self.name}-node-{vid}.log"
        try:
            return "\n".join(p.read_text(errors="replace").splitlines()[-lines:])
        except OSError:
            return ""

    def readyz(self, vid: int) -> int:
        try:
            code, _, _ = ha.https_request(self.api_ports[vid], "GET", "/readyz", self.ssl_ctx, timeout=2.0)
            return code
        except OSError:
            return 0

    def raft_status(self, vid: int, timeout: float = 1.5) -> dict[str, Any] | None:
        try:
            code, _, raw = ha.https_request(self.api_ports[vid], "GET", "/raft/status", self.ssl_ctx, timeout=timeout)
        except OSError:
            return None
        if code != 200:
            return None
        try:
            st = json.loads(raw.decode("utf-8"))
        except ValueError:
            return None
        return st if isinstance(st, dict) else None

    def req(
        self,
        vid: int,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, Any] | None]:
        raw_body = json.dumps(body).encode("utf-8") if body is not None else None
        code, _, raw = ha.https_request(self.api_ports[vid], method, path, self.ssl_ctx, body=raw_body, timeout=timeout)
        if not raw:
            return code, None
        try:
            return code, json.loads(raw.decode("utf-8"))
        except ValueError:
            return code, None

    def get_json(self, vid: int, path: str) -> dict[str, Any] | None:
        code, obj = self.req(vid, "GET", path)
        if code == 404:
            return None
        h.check(code == 200 and isinstance(obj, dict), f"{self.name} v{vid} GET {path}: status={code}")
        return obj  # type: ignore[return-value]

    def create_json(self, vid: int, path: str, body: dict[str, Any], *, redact: bool = False) -> dict[str, Any]:
        code, obj = self.req(vid, "POST", path, body)
        detail = "" if redact else f" body={str(obj)[:300]}"
        h.check(code in (200, 201) and isinstance(obj, dict), f"{self.name} v{vid} POST {path}: status={code}{detail}")
        return obj  # type: ignore[return-value]

    def delete(self, vid: int, path: str) -> None:
        code, _ = self.req(vid, "DELETE", path)
        h.check(code in (200, 202, 204), f"{self.name} v{vid} DELETE {path}: status={code}")

    def list_revision(self, vid: int) -> int:
        obj = self.get_json(vid, "/api/v1/configmaps?limit=1")
        h.check(obj is not None, f"{self.name} v{vid} list configmaps returned 404")
        rv = h.parse_resource_version(obj)  # type: ignore[arg-type]
        h.check(rv is not None and rv > 0, f"{self.name} v{vid} missing list resourceVersion")
        return rv  # type: ignore[return-value]

    def token_review(self, vid: int, token: str) -> dict[str, Any]:
        code, obj = self.req(
            vid,
            "POST",
            "/apis/authentication.k8s.io/v1/tokenreviews",
            {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": {"token": token}},
        )
        h.check(code in (200, 201) and isinstance(obj, dict), f"{self.name} v{vid} TokenReview status={code}")
        return (obj or {}).get("status") or {}

    def stop(self) -> list[str]:
        if self.stopped:
            return []
        self.stopped = True
        records: dict[int, dict[str, Any]] = {}
        for vid, proc in sorted(self.procs.items()):
            records[vid] = ha.terminate_pgroup(proc, grace=SIGTERM_GRACE_S)
        for lf in self.log_files:
            try:
                lf.close()
            except OSError:
                pass
        self.log_files.clear()
        return [f"{self.name}: {msg}" for msg in ha.shutdown_failures(records)]

    def force_kill(self) -> None:
        for proc in self.procs.values():
            ha.kill_pgroup_sigkill(proc)
        for lf in self.log_files:
            try:
                lf.close()
            except OSError:
                pass
        self.log_files.clear()
        self.stopped = True


class DisposableK3s:
    """Manages an isolated disposable K3s server strictly inside `work_root`."""

    def __init__(
        self,
        k3s_bin: Path,
        work_root: Path,
        secrets_mode: str,
        timeout_scale: float,
    ) -> None:
        h.ensure_disposable_k3s_allowed(os.environ)
        self.k3s_bin = k3s_bin
        self.work_root = work_root
        self.data_dir = work_root / "k3s-data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        h.ensure_safe_k3s_data_dir(self.data_dir, work_root)
        self.kubeconfig = work_root / "k3s.kubeconfig"
        self.log_path = work_root / "k3s.log"
        self.port = ha.free_port()
        self.secrets_mode = secrets_mode
        self.timeout_scale = timeout_scale
        self.proc: subprocess.Popen[bytes] | None = None
        self.log_file: Any = None
        self.shutdown_issues: list[str] = []

    def _enc_args(self) -> list[str]:
        if self.secrets_mode == "identity":
            return []
        return ["--secrets-encryption", "--secrets-encryption-provider", self.secrets_mode]

    def _base_server_args(self, *, agent: bool = False) -> list[str]:
        node_args = [
            "--node-name", h.PV_NODE,
            "--node-taint", "rustkube.io/dr-reader=only:NoSchedule",
            "--pause-image", h.READER_IMAGE,
            f"--kubelet-arg=root-dir={self.data_dir / 'kubelet'}",
        ] if agent else ["--disable-agent"]
        return [
            str(self.k3s_bin), "server",
            "--data-dir", str(self.data_dir),
            "--https-listen-port", str(self.port),
            *node_args,
            "--disable", "traefik,servicelb,metrics-server,coredns,local-storage",
            *self._enc_args(),
        ]

    def kubectl(self, runner: Runner, *args: str, stdin: str | None = None, expected: int | None = 0) -> subprocess.CompletedProcess[str]:
        return runner.run(
            [str(self.k3s_bin), "kubectl", "--kubeconfig", str(self.kubeconfig), *args],
            stdin=stdin,
            expected=expected,
            label=f"k3s kubectl {' '.join(args[:3])}",
        )

    def start(self, runner: Runner, *, init: bool = False, extra_args: list[str] | None = None) -> None:
        if not init:
            # Load both the Pod sandbox and the application offline on the restored node.
            busybox = self.data_dir / "data/current/bin/busybox"
            h.check(busybox.is_file(), "K3s did not unpack its static BusyBox")
            image = h.make_reader_image(busybox.read_bytes(), os.uname().machine)
            h.write_private(self.data_dir / "agent/images/dr-reader.tar", image)
        argv = self._base_server_args(agent=not init) + ["--write-kubeconfig", str(self.kubeconfig)]
        if init:
            argv.append("--cluster-init")
        if extra_args:
            argv.extend(extra_args)
        self.log_file = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            argv,
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            env=h.clean_subprocess_env(),
            start_new_session=True,
        )
        deadline = time.monotonic() + K3S_TIMEOUT_S * self.timeout_scale
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                tail = "\n".join(self.log_path.read_text(errors="replace").splitlines()[-30:])
                raise h.RehearsalError(f"disposable K3s exited early (rc={self.proc.returncode}): {tail}")
            if self.kubeconfig.is_file() and self.kubeconfig.stat().st_size > 0:
                os.chmod(self.kubeconfig, 0o600)
                r1 = self.kubectl(runner, "get", "--raw=/readyz", expected=None)
                r2 = self.kubectl(runner, "get", "namespace", "default", expected=None) if r1.returncode == 0 else r1
                if r1.returncode == 0 and r2.returncode == 0:
                    return
            time.sleep(1.0)
        tail = "\n".join(self.log_path.read_text(errors="replace").splitlines()[-30:])
        raise h.RehearsalError(f"disposable K3s did not become ready: {tail}")

    def verify_mounted_volume(self, runner: Runner, digest: str) -> None:
        """Schedule a real Pod through the restored claim and compare its checksum."""
        pod = {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "dr-reader", "namespace": h.NS},
            "spec": {
                "restartPolicy": "Never", "automountServiceAccountToken": False,
                "terminationGracePeriodSeconds": 1,
                "tolerations": [{"key": "rustkube.io/dr-reader", "value": "only", "effect": "NoSchedule"}],
                "containers": [{
                    "name": "reader", "image": h.READER_IMAGE, "imagePullPolicy": "Never",
                    "command": ["/busybox", "sh", "-c", "/busybox sha256sum /data/records.txt > /dev/termination-log"],
                    "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                    "volumeMounts": [{"name": "records", "mountPath": "/data", "readOnly": True}],
                }],
                "volumes": [{"name": "records", "persistentVolumeClaim": {"claimName": h.PVC_NAME, "readOnly": True}}],
            },
        }
        target = ("pod", "dr-reader", "-n", h.NS)
        self.kubectl(runner, "create", "-f", "-", stdin=json.dumps(pod))
        try:
            deadline = time.monotonic() + K3S_TIMEOUT_S * self.timeout_scale
            while time.monotonic() < deadline:
                state = json.loads(self.kubectl(runner, "get", *target, "-o", "json").stdout)
                if state.get("status", {}).get("phase") in ("Succeeded", "Failed"):
                    h.verify_reader_pod(state, digest)
                    return
                time.sleep(1)
            reasons = self.kubectl(
                runner, "get", "events", "-n", h.NS, "--field-selector=involvedObject.name=dr-reader",
                "-o", "jsonpath={.items[*].reason}", expected=None,
            ).stdout
            raise h.RehearsalError(f"PVC reader timed out, events: {reasons[-300:]}")
        finally:
            self.kubectl(runner, "delete", *target, "--ignore-not-found", "--timeout=30s")

    def cluster_reset_restore(self, runner: Runner, export_db: Path) -> None:
        argv = self._base_server_args() + [
            "--cluster-reset",
            "--cluster-reset-restore-path", str(export_db),
        ]
        runner.run(argv, timeout=K3S_TIMEOUT_S, label="k3s cluster-reset restore")

    def save_etcd_snapshot(self, runner: Runner, name: str) -> Path:
        runner.run(
            [
                str(self.k3s_bin), "etcd-snapshot", "save",
                "--data-dir", str(self.data_dir),
                "--etcd-server", f"https://127.0.0.1:{self.port}",
                "--name", name,
                "--etcd-snapshot-compress=false",
            ],
            timeout=K3S_TIMEOUT_S,
            label=f"k3s etcd-snapshot save {name}",
        )
        snaps = sorted((self.data_dir / "server" / "db" / "snapshots").glob(f"{name}*"))
        h.check(bool(snaps), f"no K3s etcd snapshot produced for {name}")
        return snaps[-1]

    def stop(self) -> None:
        if self.proc is not None:
            # Let the supervisor stop its agent and containerd. Signalling its
            # entire group first can interrupt iptables during a policy sync.
            if self.proc.poll() is not None:
                self.shutdown_issues.append(f"K3s exited early: {self.proc.returncode}")
            else:
                self.proc.terminate()
                try:
                    rc = self.proc.wait(timeout=SIGTERM_GRACE_S)
                    if rc not in (0, -signal.SIGTERM):
                        self.shutdown_issues.append(f"K3s exited {rc} on SIGTERM")
                except subprocess.TimeoutExpired:
                    self.shutdown_issues.append("K3s timed out on SIGTERM")
                    ha.kill_pgroup_sigkill(self.proc)
            self.proc = None
        if self.log_file is not None:
            try:
                self.log_file.close()
            except OSError:
                pass
            self.log_file = None


# ---------------------------------------------------------------------------
# Concurrent writer thread
# ---------------------------------------------------------------------------


class BackgroundWriter:
    """Continuously creates synthetic ConfigMaps during the online follower snapshot."""

    def __init__(self, cluster: HaCluster, leader_vid: int, run_token: str) -> None:
        self.cluster = cluster
        self.leader_vid = leader_vid
        self.run_token = run_token
        self.stop_event = threading.Event()
        self.cut_started = threading.Event()
        self.lock = threading.Lock()
        self.writes: list[h.ConcurrentWrite] = []
        self.errors: list[str] = []
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, name="dr-bg-writer", daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        seq = 0
        while not self.stop_event.is_set() and seq < 200:
            seq += 1
            name = f"cw-{self.run_token}-{seq:04d}"
            val = f"v-{seq}-{secrets.token_hex(4)}"
            body = {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": name, "namespace": h.NS, "labels": {"rk-dr": "concurrent"}},
                "data": {"v": val},
            }
            try:
                code, obj = self.cluster.req(self.leader_vid, "POST", f"/api/v1/namespaces/{h.NS}/configmaps", body, timeout=5.0)
                if code in (200, 201) and isinstance(obj, dict):
                    rv = h.parse_resource_version(obj)
                    acked_before = not self.cut_started.is_set()
                    with self.lock:
                        self.writes.append(h.ConcurrentWrite(name, val, acked_before, rv))
                else:
                    with self.lock:
                        self.errors.append(f"{name}: status={code}")
            except OSError as exc:
                with self.lock:
                    self.errors.append(f"{name}: {exc}")
            time.sleep(0.05)

    def wait_some_writes(self, count: int = 3, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                if len(self.writes) >= count:
                    return
            time.sleep(0.05)
        raise h.RehearsalError(f"concurrent writer did not acknowledge {count} writes before timeout")

    def stop(self) -> list[h.ConcurrentWrite]:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=15.0)
            h.check(not self.thread.is_alive(), "concurrent writer did not stop")
        with self.lock:
            return list(self.writes)


# ---------------------------------------------------------------------------
# Rehearsal orchestration
# ---------------------------------------------------------------------------


def _unmount_under(work_root: Path) -> None:
    """Lazily unmounts only mounts strictly inside `work_root` (when running as root)."""
    if os.geteuid() != 0:
        return
    res = subprocess.run(
        ["findmnt", "--json", "--list", "-o", "TARGET"], capture_output=True, text=True, check=True, timeout=10,
    )
    root = work_root.resolve()
    targets = [Path(entry["target"]) for entry in json.loads(res.stdout)["filesystems"]]
    for target in sorted(targets, key=lambda p: len(p.parts), reverse=True):
        if root in target.parents:
            subprocess.run(["umount", "-l", "--", str(target)], capture_output=True, check=True, timeout=10)


def _crd_manifest() -> dict[str, Any]:
    return {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": h.CRD_NAME},
        "spec": {
            "group": h.CRD_GROUP,
            "scope": "Namespaced",
            "names": {"plural": h.CRD_PLURAL, "singular": "drrecord", "kind": "DrRecord", "listKind": "DrRecordList"},
            "versions": [
                {
                    "name": "v1",
                    "served": True,
                    "storage": True,
                    "schema": {
                        "openAPIV3Schema": {
                            "type": "object",
                            "properties": {
                                "spec": {
                                    "type": "object",
                                    "properties": {"marker": {"type": "string"}, "step": {"type": "integer"}},
                                }
                            },
                        }
                    },
                }
            ],
        },
    }


def _wait_reconciliation(
    cluster: HaCluster,
    leader: int,
    ca_pem_norm: str,
    stale_ca_norm: str | None,
    old_token_sha: str,
    runner: Runner,
    timeout_s: float,
) -> dict[str, Any]:
    """Waits beyond `/readyz` for leases, root CA propagation, and legacy SA token reissue."""
    deadline = time.monotonic() + timeout_s
    leases_ok = False
    ca_ok = False
    reissued_token: str | None = None
    reissued_sha: str | None = None
    last_reason = "not checked"

    while time.monotonic() < deadline:
        # 1. Controller-manager and scheduler Leases
        if not leases_ok:
            cm_l = cluster.get_json(leader, "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-controller-manager")
            sc_l = cluster.get_json(leader, "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-scheduler")
            cm_h = ((cm_l or {}).get("spec") or {}).get("holderIdentity")
            sc_h = ((sc_l or {}).get("spec") or {}).get("holderIdentity")
            if cm_h and sc_h:
                leases_ok = True
            else:
                last_reason = f"leases pending (cm={cm_h!r}, sched={sc_h!r})"

        # 2. Root CA propagation in default and team-dr
        if not ca_ok:
            cm_def = cluster.get_json(leader, "/api/v1/namespaces/default/configmaps/kube-root-ca.crt")
            cm_dr = cluster.get_json(leader, f"/api/v1/namespaces/{h.NS}/configmaps/kube-root-ca.crt")
            d1 = h.normalize_pem(((cm_def or {}).get("data") or {}).get("ca.crt", ""))
            d2 = h.normalize_pem(((cm_dr or {}).get("data") or {}).get("ca.crt", ""))
            if d1 == ca_pem_norm and d2 == ca_pem_norm and (stale_ca_norm is None or d1 != stale_ca_norm):
                ca_ok = True
            else:
                last_reason = f"kube-root-ca.crt mismatch (default_ok={d1 == ca_pem_norm}, dr_ok={d2 == ca_pem_norm})"

        # 3. Legacy SA token reissue
        if reissued_token is None:
            sec = cluster.get_json(leader, f"/api/v1/namespaces/{h.NS}/secrets/{h.LEGACY_SECRET}")
            tok_b64 = ((sec or {}).get("data") or {}).get("token", "")
            if tok_b64:
                tok = base64.b64decode(tok_b64).decode("utf-8", errors="strict")
                runner.hide(tok)
                tok_sha = h.sha256_bytes(tok)
                if tok_sha != old_token_sha:
                    reissued_token = tok
                    reissued_sha = tok_sha
                else:
                    last_reason = "legacy SA token still matches old pre-cutover token"
            else:
                last_reason = "legacy SA token not yet repopulated"

        if leases_ok and ca_ok and reissued_token is not None:
            break
        time.sleep(0.25)

    h.check(leases_ok and ca_ok and reissued_token is not None, f"controller reconciliation timed out: {last_reason}")
    tr = cluster.token_review(leader, reissued_token)  # type: ignore[arg-type]
    user = (tr.get("user") or {}).get("username")
    h.check(
        tr.get("authenticated") is True and user == f"system:serviceaccount:{h.NS}:{h.LEGACY_SA}",
        f"reissued legacy SA token failed TokenReview (authenticated={tr.get('authenticated')}, user={user!r})",
    )
    return {
        "leases_acquired": True,
        "root_ca_propagated": True,
        "legacy_token_reissued": True,
        "legacy_token_sha256": reissued_sha,
        "legacy_token_old_sha256": old_token_sha,
        "legacy_token_authenticated_as": user,
    }


def _check_raw_snapshot_encrypted(snap_path: Path, secret_values: list[str], runner: Runner, rk_bin: Path) -> dict[str, Any]:
    raw = snap_path.read_bytes()
    for s in secret_values:
        h.check(s.encode("utf-8") not in raw, "plaintext Secret sentinel found in raw RKSNAP bytes")
    st_res = runner.run([str(rk_bin), "ctl", "snapshot", "status", str(snap_path), "-o", "json"], label="snapshot status")
    info = json.loads(st_res.stdout)
    enc = info["header"]["encryption"]
    h.check(enc["encrypted_values"] >= 1, f"expected >=1 encrypted value in RKSNAP, got {enc}")
    h.check(enc["plaintext_secret_values"] == 0, f"expected 0 plaintext Secrets in RKSNAP, got {enc}")
    return info


def run_rehearsal(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    checks: list[h.CheckRecord] = []
    phases: dict[str, Any] = {}
    evidence: dict[str, Any] = {"run_token": secrets.token_hex(6)}
    run_token = evidence["run_token"]
    shutdown_issues: list[str] = []
    k3s_boot_executed = False
    volume_read_mode = "direct-host-file"

    def record(name: str, passed: bool, detail: str = "", category: str = "proof") -> None:
        checks.append(h.CheckRecord(name=name, passed=passed, detail=detail, category=category))
        log(f"{'PASS' if passed else 'FAIL'} [{category}] {name}" + (f": {detail}" if detail else ""))

    def phase_start(name: str) -> float:
        log(f"==> Phase: {name}")
        return time.monotonic()

    def phase_end(name: str, t0: float, extra: dict[str, Any] | None = None) -> None:
        phases[name] = {"seconds": round(time.monotonic() - t0, 3), **(extra or {})}

    bin_dir = Path(args.bin_dir or os.environ.get("RK_HA_DR_BIN_DIR") or (REPO_ROOT / "target" / "forge" / "debug"))
    rk_bin = bin_dir / "rustkube"
    server_bin = bin_dir / "rustkube-server-single"
    for b in (rk_bin, server_bin):
        h.check(b.is_file() and os.access(b, os.X_OK), f"missing executable binary: {b}")

    k3s_mode = h.validate_k3s_mode(
        k3s_bin=args.k3s_bin,
        require_k3s=args.require_k3s,
        allow_without_k3s=args.allow_without_k3s,
        env=os.environ,
    )
    evidence["binaries"] = {"rustkube": str(rk_bin), "rustkube_server_single": str(server_bin)}
    evidence["k3s_secrets_mode"] = args.k3s_secrets_mode
    runner = Runner(timeout_scale=args.timeout_scale)

    base_work = Path(args.work_dir) if args.work_dir else None
    if base_work is not None:
        base_work.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="rk-ha-dr-", dir=str(base_work) if base_work else None))
    os.chmod(work, 0o700)

    active_clusters: list[HaCluster] = []
    k3s: DisposableK3s | None = None
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _emergency_cleanup(_signum: int, _frame: Any) -> None:
        for c in active_clusters:
            c.force_kill()
        if k3s is not None:
            k3s.stop()
        raise SystemExit(128 + _signum)

    signal.signal(signal.SIGTERM, _emergency_cleanup)
    signal.signal(signal.SIGINT, _emergency_cleanup)

    error_msg: str | None = None
    try:
        # Ephemeral KMS key & HA PKI
        kms_key = work / "kms.key"
        wrong_kms_key = work / "wrong-kms.key"
        raw_kms = os.urandom(32)
        h.write_private(kms_key, raw_kms)
        h.write_private(wrong_kms_key, os.urandom(32))
        runner.hide(raw_kms.hex())

        pki_dir = work / "pki"
        runner.run(
            [str(server_bin), "ha-pki", "--out", str(pki_dir), "--voters", "1,2,3"],
            label="ha-pki",
        )
        ca_pem_norm = h.normalize_pem((pki_dir / "ca.crt").read_text(encoding="utf-8"))

        # ------------------------------------------------------------------
        # Phase 1: Synthetic K3s snapshot (or live disposable K3s pre-cutover)
        # ------------------------------------------------------------------
        t0 = phase_start("phase1-precutover-snapshot")
        pre_snap = work / "pre-cutover.db"
        boot_snap = pre_snap
        stale_ca_norm: str | None = None

        if k3s_mode == h.K3S_MODE_LIVE:
            h.check(args.k3s_secrets_mode == "identity", "live-k3s rehearsal currently supports --k3s-secrets-mode identity")
            k3s = DisposableK3s(Path(args.k3s_bin), work, args.k3s_secrets_mode, args.timeout_scale)
            k3s.start(runner, init=True)
            k3s.kubectl(runner, "create", "namespace", h.NS)
            k3s.kubectl(runner, "create", "configmap", "pre-cutover-cm", "-n", h.NS, "--from-literal=origin=k3s", f"--from-literal=run={run_token}")
            pre_sec_val = f"syn-pre-secret-{run_token}"
            runner.hide(pre_sec_val)
            k3s.kubectl(runner, "create", "secret", "generic", "pre-cutover-secret", "-n", h.NS, f"--from-literal=payload={pre_sec_val}")
            k3s.kubectl(runner, "create", "serviceaccount", h.LEGACY_SA, "-n", h.NS)
            legacy_sa_uid = k3s.kubectl(runner, "get", "sa", h.LEGACY_SA, "-n", h.NS, "-o", "jsonpath={.metadata.uid}").stdout.strip()
            legacy_manifest = json.dumps({
                "apiVersion": "v1",
                "kind": "Secret",
                "type": "kubernetes.io/service-account-token",
                "metadata": {
                    "name": h.LEGACY_SECRET,
                    "namespace": h.NS,
                    "annotations": {
                        "kubernetes.io/service-account.name": h.LEGACY_SA,
                        "kubernetes.io/service-account.uid": legacy_sa_uid,
                    },
                },
            })
            k3s.kubectl(runner, "apply", "-f", "-", stdin=legacy_manifest)
            # Wait for K3s token controller to populate legacy token
            old_tok = ""
            dl = time.monotonic() + 30.0 * args.timeout_scale
            while time.monotonic() < dl:
                r = k3s.kubectl(runner, "get", "secret", h.LEGACY_SECRET, "-n", h.NS, "-o", "jsonpath={.data.token}", expected=None)
                if r.returncode == 0 and r.stdout.strip():
                    old_tok = base64.b64decode(r.stdout.strip()).decode("utf-8")
                    break
                time.sleep(0.25)
            h.check(bool(old_tok), "K3s did not populate legacy SA token fixture")
            runner.hide(old_tok)
            pre_cm_uid = k3s.kubectl(runner, "get", "cm", "pre-cutover-cm", "-n", h.NS, "-o", "jsonpath={.metadata.uid}").stdout.strip()
            pre_sec_obj = json.loads(k3s.kubectl(runner, "get", "secret", "pre-cutover-secret", "-n", h.NS, "-o", "json").stdout)
            pre_sec_uid = pre_sec_obj["metadata"]["uid"]
            pre_sec_digest = h.payload_digest("secret", pre_sec_obj)
            old_tok_sha = h.sha256_bytes(old_tok)
            bootstrap_key: str | None = None
            pre_snap = k3s.save_etcd_snapshot(runner, "pre-cutover")
            boot_snap = pre_snap
            k3s.stop()
        else:
            snap_bytes, fx_meta = h.build_synthetic_k3s_snapshot(run_token)
            h.write_private(pre_snap, snap_bytes)
            runner.hide(fx_meta.pre_secret_value)
            runner.hide(fx_meta.old_legacy_token)
            pre_sec_val = fx_meta.pre_secret_value
            pre_cm_uid = fx_meta.pre_cm_uid
            pre_sec_uid = fx_meta.pre_secret_uid
            pre_sec_digest = fx_meta.pre_secret_digest
            old_tok_sha = fx_meta.old_legacy_token_sha256
            stale_ca_norm = h.normalize_pem(fx_meta.stale_ca_pem)
            bootstrap_key = fx_meta.bootstrap_key

        record("precutover-snapshot-created", True, f"mode={k3s_mode} bytes={pre_snap.stat().st_size}")

        # F1: import refuses populated legacy SA token without --reissue-legacy-sa-tokens (even with --skip-rejects)
        bad_import_dir = work / "import-refused"
        f1 = runner.run(
            [
                str(rk_bin), "migrate", "import-snapshot", str(pre_snap),
                "--data-dir", str(bad_import_dir),
                "--kms-key-file", str(kms_key),
                "--unsafe-allow-volatile",
                "--skip-rejects",
            ],
            expected=None,
            label="F1 import without --reissue-legacy-sa-tokens",
        )
        f1_ok = f1.returncode == 6 and not (bad_import_dir / "store").exists()
        record("F1-import-refuses-legacy-sa-token", f1_ok, f"rc={f1.returncode} store_absent={not (bad_import_dir / 'store').exists()}", category="failure-test")
        h.check(f1_ok, f"F1 expected exit 6 without store, got rc={f1.returncode}")

        # Import with --reissue-legacy-sa-tokens
        import_dir = work / "import-dir"
        imp_args = [
            str(rk_bin), "migrate", "import-snapshot", str(pre_snap),
            "--data-dir", str(import_dir),
            "--kms-key-file", str(kms_key),
            "--reissue-legacy-sa-tokens",
            "--unsafe-allow-volatile",
            "-o", "json",
        ]
        imp_res = runner.run(imp_args, label="import-snapshot")
        imp_report = json.loads(imp_res.stdout)
        h.check(imp_report.get("rejected") == 0, "K3s import rejected objects")
        reissued_list = imp_report.get("reissued_legacy_sa_tokens") or []
        h.check(f"{h.NS}/{h.LEGACY_SECRET}" in reissued_list, f"legacy token not in reissued list: {reissued_list}")
        record("import-snapshot-with-reissue", True, f"reissued={reissued_list}")
        phase_end("phase1-precutover-snapshot", t0, {"snapshot_bytes": pre_snap.stat().st_size})

        # ------------------------------------------------------------------
        # Phase 2: Save seed RKSNAP, negative HA-seed checks, boot Cluster A
        # ------------------------------------------------------------------
        t0 = phase_start("phase2-seed-and-reconcile-cluster-a")
        seed_snap = work / "seed.rksnap"
        runner.run(
            [
                str(rk_bin), "ctl", "snapshot", "save", str(seed_snap),
                "--data-dir", str(import_dir),
                "--from-checkpoint",
                "--unsafe-allow-volatile",
                "-o", "json",
            ],
            label="save seed rksnap",
        )
        runner.run([str(rk_bin), "ctl", "snapshot", "verify", str(seed_snap)], label="verify seed rksnap")
        _check_raw_snapshot_encrypted(seed_snap, [pre_sec_val], runner, rk_bin)

        # F2a/F2b: HA seed refuses missing KMS key and wrong KMS key
        for label, extra_kms in (("F2a-ha-seed-refuses-missing-kms", []), ("F2b-ha-seed-refuses-wrong-kms", ["--kms-key-file", str(wrong_kms_key)])):
            d = work / f"bad-{label}"
            r = runner.run(
                [
                    str(rk_bin), "ctl", "snapshot", "restore", str(seed_snap),
                    "--ha-seed", "--voter-id", "1", "--data-dir", str(d),
                    "--initial-cluster", "1=127.0.0.1:29001,2=127.0.0.1:29002,3=127.0.0.1:29003",
                    "--cluster-token", f"tok-{run_token}",
                    "--unsafe-allow-volatile",
                    *extra_kms,
                ],
                expected=None,
                label=label,
            )
            ok = r.returncode == 4 and not d.exists()
            record(label, ok, f"rc={r.returncode} dir_absent={not d.exists()}", category="failure-test")
            h.check(ok, f"{label}: expected exit 4 and absent dir, got rc={r.returncode}")

        # F3: seeded voter refuses mismatched --cluster-id token
        token_a = f"dr-a-{run_token}"
        mismatch_dir = work / "mismatch-voter"
        runner.run(
            [
                str(rk_bin), "ctl", "snapshot", "restore", str(seed_snap),
                "--ha-seed", "--voter-id", "1", "--data-dir", str(mismatch_dir),
                "--initial-cluster", "1=127.0.0.1:29011,2=127.0.0.1:29012,3=127.0.0.1:29013",
                "--cluster-token", token_a,
                "--kms-key-file", str(kms_key),
                "--unsafe-allow-volatile",
            ],
            label="F3 seed throwaway voter",
        )
        f3_api = ha.free_port()
        f3 = runner.run(
            [
                str(server_bin), "server", "--ha-cluster", "--disable-agent", "--no-metrics",
                "--allow-volatile-wal", "--cluster-id", f"wrong-{run_token}",
                "--node-id", "1", "--node-name", "mismatch-1",
                "--initial-cluster", "1=127.0.0.1:29011,2=127.0.0.1:29012,3=127.0.0.1:29013",
                "--bind-addr", f"127.0.0.1:{f3_api}",
                "--data-dir", str(mismatch_dir), "--pki-dir", str(pki_dir),
                "--kms-key-file", str(kms_key),
            ],
            expected=None,
            timeout=20.0,
            label="F3 mismatched cluster-id",
        )
        f3_ok = f3.returncode != 0 and "--cluster-id token" in (f3.stderr + f3.stdout)
        record("F3-voter-refuses-wrong-cluster-id", f3_ok, f"rc={f3.returncode}", category="failure-test")
        h.check(f3_ok, f"F3 expected refusal mentioning --cluster-id token, got rc={f3.returncode}")

        # Seed and boot Cluster A
        cluster_a = HaCluster("a", work, server_bin, pki_dir, kms_key, token_a, args.timeout_scale)
        active_clusters.append(cluster_a)
        cluster_a.seed_from(runner, rk_bin, seed_snap)
        leader_a, followers_a = cluster_a.start()
        follower_a = followers_a[0]
        record("cluster-a-booted", True, f"leader={leader_a} followers={followers_a}")

        # Wait for controller reconciliation BEYOND /readyz
        reconcile = _wait_reconciliation(
            cluster_a, leader_a, ca_pem_norm, stale_ca_norm, old_tok_sha, runner, RECONCILE_TIMEOUT_S * args.timeout_scale
        )
        record("cluster-a-controller-reconciliation", True, f"root_ca=ok legacy_token_reissued=ok user={reconcile['legacy_token_authenticated_as']}")

        # Verify pre-cutover objects on follower
        cm_pre_live = cluster_a.get_json(follower_a, f"/api/v1/namespaces/{h.NS}/configmaps/pre-cutover-cm")
        sec_pre_live = cluster_a.get_json(follower_a, f"/api/v1/namespaces/{h.NS}/secrets/pre-cutover-secret")
        h.check(cm_pre_live is not None and cm_pre_live["metadata"]["uid"] == pre_cm_uid, "pre-cutover-cm UID mismatch on Cluster A")
        h.check(sec_pre_live is not None and sec_pre_live["metadata"]["uid"] == pre_sec_uid, "pre-cutover-secret UID mismatch on Cluster A")
        h.check(h.payload_digest("secret", sec_pre_live) == pre_sec_digest, "pre-cutover-secret digest mismatch on Cluster A")  # type: ignore[arg-type]
        phase_end("phase2-seed-and-reconcile-cluster-a", t0, {"leader": leader_a, "reconciliation": reconcile})

        # ------------------------------------------------------------------
        # Phase 3: Repopulated legacy SA token blocks export, then retire
        # ------------------------------------------------------------------
        t0 = phase_start("phase3-legacy-token-blocks-export")
        blocked_snap = work / "with-legacy.rksnap"
        fence_legacy = cluster_a.list_revision(leader_a)
        bs_res = runner.run(
            [
                str(rk_bin), "ctl", "snapshot", "save", str(blocked_snap),
                "--kubeconfig", str(cluster_a.kcs[leader_a]),
                "--endpoint", f"https://127.0.0.1:{cluster_a.api_ports[follower_a]}",
                "--consistency", "linearizable",
                "--fence-rev", str(fence_legacy),
                "--timeout", "60",
                "-o", "json",
            ],
            label="online snapshot with legacy token",
        )
        bs_info = json.loads(bs_res.stdout)
        bs_rev = int(bs_info["header"]["head_rev"])
        blocked_out = work / "blocked-export.db"
        exp_blocked = runner.run(
            [
                str(rk_bin), "migrate", "export-snapshot", str(blocked_snap),
                "--fence-rev", str(bs_rev),
                "--out", str(blocked_out),
                "--kms-key-file", str(kms_key),
                "--target-provider", "identity",
                "--skip-rejects",
                "-o", "json",
            ],
            expected=None,
            label="export blocked by repopulated legacy SA token",
        )
        blocked_text = exp_blocked.stdout + exp_blocked.stderr
        blocked_ok = (
            exp_blocked.returncode == 6
            and "legacy ServiceAccount token Secret" in blocked_text
            and not blocked_out.exists()
        )
        record("legacy-sa-token-blocks-export", blocked_ok, f"rc={exp_blocked.returncode} out_absent={not blocked_out.exists()}")
        h.check(blocked_ok, f"expected export exit 6 for legacy SA token, got rc={exp_blocked.returncode}")

        # Retire the legacy SA token fixture
        cluster_a.delete(leader_a, f"/api/v1/namespaces/{h.NS}/secrets/{h.LEGACY_SECRET}")
        h.check(cluster_a.get_json(leader_a, f"/api/v1/namespaces/{h.NS}/secrets/{h.LEGACY_SECRET}") is None, "legacy SA token not deleted")
        record("legacy-sa-token-retired", True, f"deleted {h.NS}/{h.LEGACY_SECRET}")
        phase_end("phase3-legacy-token-blocks-export", t0)

        # ------------------------------------------------------------------
        # Phase 4: Writes, encrypted Secret, PV + separate backup, online cut
        # ------------------------------------------------------------------
        t0 = phase_start("phase4-writes-and-online-follower-snapshot")
        app_cm = cluster_a.create_json(
            leader_a,
            f"/api/v1/namespaces/{h.NS}/configmaps",
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "app-config", "namespace": h.NS}, "data": {"mode": "dr", "run": run_token}},
        )
        app_secret_val = f"syn-app-secret-{secrets.token_hex(16)}"
        runner.hide(app_secret_val)
        app_sec = cluster_a.create_json(
            leader_a,
            f"/api/v1/namespaces/{h.NS}/secrets",
            {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "app-secret", "namespace": h.NS}, "stringData": {"apiKey": app_secret_val}},
            redact=True,
        )
        app_sec_digest = h.payload_digest("secret", app_sec)

        # CRD + CR
        cluster_a.create_json(leader_a, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", _crd_manifest())
        dl = time.monotonic() + 20.0 * args.timeout_scale
        while time.monotonic() < dl:
            c, cr = cluster_a.req(
                leader_a,
                "POST",
                f"/apis/{h.CRD_GROUP}/v1/namespaces/{h.NS}/{h.CRD_PLURAL}",
                {"apiVersion": f"{h.CRD_GROUP}/v1", "kind": "DrRecord", "metadata": {"name": "rec-pre-cut", "namespace": h.NS}, "spec": {"marker": run_token, "step": 4}},
            )
            if c in (200, 201) and isinstance(cr, dict):
                app_cr = cr
                break
            time.sleep(0.2)
        else:
            raise h.RehearsalError("timed out creating DrRecord CR after CRD creation")

        # OwnerRef chain
        parent_cm = cluster_a.create_json(
            leader_a,
            f"/api/v1/namespaces/{h.NS}/configmaps",
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "owner-parent", "namespace": h.NS}, "data": {"role": "parent"}},
        )
        child_cm = cluster_a.create_json(
            leader_a,
            f"/api/v1/namespaces/{h.NS}/configmaps",
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "owner-child",
                    "namespace": h.NS,
                    "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "owner-parent", "uid": parent_cm["metadata"]["uid"]}],
                },
                "data": {"role": "child"},
            },
        )

        # Projected/bound SA token
        cluster_a.create_json(
            leader_a,
            f"/api/v1/namespaces/{h.NS}/serviceaccounts",
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": h.APP_SA, "namespace": h.NS}},
        )
        tr_resp = cluster_a.create_json(
            leader_a,
            f"/api/v1/namespaces/{h.NS}/serviceaccounts/{h.APP_SA}/token",
            {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": 3600}},
            redact=True,
        )
        app_sa_token = (tr_resp.get("status") or {}).get("token", "")
        h.check(app_sa_token.count(".") == 2, "TokenRequest did not return a JWT")
        runner.hide(app_sa_token)
        h.write_private(work / "dr-app.token", app_sa_token)

        # PV-backed app data + separate volume backup
        vol_dir = work / "vol-node" / "csi-local" / "volumes" / h.PV_NAME
        vol_dir.mkdir(parents=True, exist_ok=True)
        vol_payload = "".join(f"rec-{run_token}-{i:04d}-{h.sha256_bytes(f'{run_token}/{i}')[:16]}\n" for i in range(64))
        (vol_dir / "records.txt").write_text(vol_payload, encoding="utf-8")
        vol_archive = work / "vol-backup" / f"{h.PV_NAME}.tar"
        vol_manifest_path = work / "vol-backup" / f"{h.PV_NAME}.manifest.json"
        vol_manifest = h.backup_volume_dir(vol_dir, vol_archive, vol_manifest_path)

        pvc = cluster_a.create_json(
            leader_a,
            f"/api/v1/namespaces/{h.NS}/persistentvolumeclaims",
            {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": h.PVC_NAME, "namespace": h.NS},
                "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "local-path", "resources": {"requests": {"storage": "1Gi"}}, "volumeName": h.PV_NAME},
            },
        )
        pv = cluster_a.create_json(
            leader_a,
            "/api/v1/persistentvolumes",
            {
                "apiVersion": "v1",
                "kind": "PersistentVolume",
                "metadata": {"name": h.PV_NAME, "annotations": {"pv.kubernetes.io/provisioned-by": "local.csi.rustkube.io"}},
                "spec": {
                    "capacity": {"storage": "1Gi"},
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "local-path",
                    "persistentVolumeReclaimPolicy": "Delete",
                    "csi": {
                        "driver": "local.csi.rustkube.io",
                        "volumeHandle": h.PV_NAME,
                        "volumeAttributes": {
                            "local.csi.rustkube.io/path": str(vol_dir),
                            "local.csi.rustkube.io/origin": "provisioned",
                        },
                    },
                    "nodeAffinity": {
                        "required": {
                            "nodeSelectorTerms": [
                                {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": [h.PV_NODE]}]}
                            ]
                        }
                    },
                    "claimRef": {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "namespace": h.NS, "name": h.PVC_NAME, "uid": pvc["metadata"]["uid"]},
                },
            },
        )
        record("app-fixtures-and-volume-backup", True, f"vol_sha256={vol_manifest['archive_sha256'][:12]} files={vol_manifest['file_count']}")

        # F4: online snapshot with future --fence-rev refused (409 -> exit 4)
        fence_cut = cluster_a.list_revision(leader_a)
        future_snap = work / "future-fence.rksnap"
        f4 = runner.run(
            [
                str(rk_bin), "ctl", "snapshot", "save", str(future_snap),
                "--kubeconfig", str(cluster_a.kcs[leader_a]),
                "--endpoint", f"https://127.0.0.1:{cluster_a.api_ports[follower_a]}",
                "--consistency", "linearizable",
                "--fence-rev", str(fence_cut + 1_000_000),
                "--timeout", "30",
            ],
            expected=None,
            label="F4 online snapshot future fence",
        )
        f4_ok = f4.returncode == 4 and not future_snap.exists()
        record("F4-online-snapshot-refuses-future-fence", f4_ok, f"rc={f4.returncode} absent={not future_snap.exists()}", category="failure-test")
        h.check(f4_ok, f"F4 expected exit 4 and absent file, got rc={f4.returncode}")

        # Start concurrent writes on leader, capture linearizable online snapshot from FOLLOWER
        writer = BackgroundWriter(cluster_a, leader_a, run_token)
        writer.start()
        try:
            writer.wait_some_writes(count=3, timeout=10.0)
            writer.cut_started.set()
            online_snap = work / "online-cut.rksnap"
            snap_res = runner.run(
                [
                    str(rk_bin), "ctl", "snapshot", "save", str(online_snap),
                    "--kubeconfig", str(cluster_a.kcs[leader_a]),
                    "--endpoint", f"https://127.0.0.1:{cluster_a.api_ports[follower_a]}",
                    "--consistency", "linearizable",
                    "--fence-rev", str(fence_cut),
                    "--timeout", "60",
                    "-o", "json",
                ],
                label="online follower snapshot during writes",
            )
            # A fast snapshot can complete between writes. Keep the writer going
            # until we have a distinct acknowledged revision beyond the cut.
            with writer.lock:
                after_snapshot = len(writer.writes) + 1
            writer.wait_some_writes(count=after_snapshot, timeout=10.0)
        finally:
            concurrent_writes = writer.stop()

        h.check(not writer.errors, f"concurrent writes failed: {len(writer.errors)}")
        online_info = json.loads(snap_res.stdout)
        online_head_rev = int(online_info["header"]["head_rev"])
        h.check(any((w.resource_version or 0) > online_head_rev for w in concurrent_writes), "no writer revision after the snapshot")
        h.check(online_info.get("ok") is True, "online snapshot ok != true")
        h.check(online_info["header"]["source"] == "live", f"expected source=live, got {online_info['header']['source']}")
        h.check(online_head_rev >= fence_cut, f"head_rev {online_head_rev} < fence_cut {fence_cut}")
        h.check(stat.S_IMODE(online_snap.stat().st_mode) == 0o600, f"online snapshot mode not 0600: {oct(online_snap.stat().st_mode)}")
        runner.run([str(rk_bin), "ctl", "snapshot", "verify", str(online_snap)], label="verify online snapshot")
        _check_raw_snapshot_encrypted(online_snap, [pre_sec_val, app_secret_val], runner, rk_bin)
        record(
            "online-follower-snapshot-during-writes",
            True,
            f"follower={follower_a} fence={fence_cut} head_rev={online_head_rev} concurrent_writes={len(concurrent_writes)}",
        )

        # Write a post-cut sentinel on Cluster A (must NOT exist after restoring online_snap)
        cluster_a.create_json(
            leader_a,
            f"/api/v1/namespaces/{h.NS}/configmaps",
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "post-cut-only", "namespace": h.NS}, "data": {"after": "cut"}},
        )
        # Stop Cluster A cleanly
        shutdown_issues.extend(cluster_a.stop())
        phase_end(
            "phase4-writes-and-online-follower-snapshot",
            t0,
            {"fence_rev": fence_cut, "head_rev": online_head_rev, "concurrent_writes": len(concurrent_writes), "writer_errors": len(writer.errors)},
        )

        # ------------------------------------------------------------------
        # Phase 5: Restore into 3 fresh voters (Cluster B) + verify cut & volume
        # ------------------------------------------------------------------
        t0 = phase_start("phase5-restore-cluster-b-and-verify")
        # F5: corrupted RKSNAP refused on ha-seed
        corrupt_snap = work / "corrupt-online.rksnap"
        cb = bytearray(online_snap.read_bytes())
        cb[len(cb) // 2] ^= 0x01
        h.write_private(corrupt_snap, bytes(cb))
        f5_dir = work / "f5-corrupt-dir"
        f5 = runner.run(
            [
                str(rk_bin), "ctl", "snapshot", "restore", str(corrupt_snap),
                "--ha-seed", "--voter-id", "1", "--data-dir", str(f5_dir),
                "--initial-cluster", "1=127.0.0.1:29021,2=127.0.0.1:29022,3=127.0.0.1:29023",
                "--cluster-token", f"dr-b-{run_token}",
                "--kms-key-file", str(kms_key),
                "--unsafe-allow-volatile",
            ],
            expected=None,
            label="F5 corrupt snapshot restore",
        )
        f5_ok = f5.returncode == 3 and not f5_dir.exists()
        record("F5-ha-seed-refuses-corrupt-snapshot", f5_ok, f"rc={f5.returncode} absent={not f5_dir.exists()}", category="failure-test")
        h.check(f5_ok, f"F5 expected exit 3 and absent dir, got rc={f5.returncode}")

        # Simulate volume loss and restore from separate volume backup
        shutil.rmtree(vol_dir)
        h.check(not vol_dir.exists(), "failed to simulate volume loss")
        h.restore_volume_dir(vol_archive, vol_manifest_path, vol_dir)
        record("volume-restored-from-separate-backup", True, f"read_mode={volume_read_mode} sha256={vol_manifest['archive_sha256'][:12]}")

        token_b = f"dr-b-{run_token}"
        cluster_b = HaCluster("b", work, server_bin, pki_dir, kms_key, token_b, args.timeout_scale)
        active_clusters.append(cluster_b)
        cluster_b.seed_from(runner, rk_bin, online_snap)
        leader_b, followers_b = cluster_b.start()
        follower_b = followers_b[0]
        record("cluster-b-restored-and-booted", True, f"leader={leader_b} followers={followers_b}")

        # Verify committed data as of the cut via follower_b
        checks_b = [
            ("pre-cutover-cm", f"/api/v1/namespaces/{h.NS}/configmaps/pre-cutover-cm", pre_cm_uid, None),
            ("pre-cutover-secret", f"/api/v1/namespaces/{h.NS}/secrets/pre-cutover-secret", pre_sec_uid, pre_sec_digest),
            ("app-config", f"/api/v1/namespaces/{h.NS}/configmaps/app-config", app_cm["metadata"]["uid"], h.payload_digest("configmap", app_cm)),
            ("app-secret", f"/api/v1/namespaces/{h.NS}/secrets/app-secret", app_sec["metadata"]["uid"], app_sec_digest),
            ("rec-pre-cut", f"/apis/{h.CRD_GROUP}/v1/namespaces/{h.NS}/{h.CRD_PLURAL}/rec-pre-cut", app_cr["metadata"]["uid"], h.payload_digest("drrecord", app_cr)),
            ("owner-parent", f"/api/v1/namespaces/{h.NS}/configmaps/owner-parent", parent_cm["metadata"]["uid"], None),
            ("owner-child", f"/api/v1/namespaces/{h.NS}/configmaps/owner-child", child_cm["metadata"]["uid"], None),
            ("app-data-pvc", f"/api/v1/namespaces/{h.NS}/persistentvolumeclaims/{h.PVC_NAME}", pvc["metadata"]["uid"], None),
            ("app-data-pv", f"/api/v1/persistentvolumes/{h.PV_NAME}", pv["metadata"]["uid"], h.payload_digest("persistentvolume", pv)),
        ]
        for label, path, want_uid, want_dig in checks_b:
            obj = cluster_b.get_json(follower_b, path)
            h.check(obj is not None, f"Cluster B missing {label}")
            h.check(obj["metadata"]["uid"] == want_uid, f"Cluster B {label} UID mismatch")  # type: ignore[index]
            if want_dig is not None:
                kind = obj.get("kind", "")  # type: ignore[union-attr]
                h.check(h.payload_digest(kind, obj) == want_dig, f"Cluster B {label} digest mismatch")  # type: ignore[arg-type]

        # Post-cut sentinel & retired legacy token must be absent
        h.check(cluster_b.get_json(follower_b, f"/api/v1/namespaces/{h.NS}/configmaps/post-cut-only") is None, "post-cut-only leaked into Cluster B")
        h.check(cluster_b.get_json(follower_b, f"/api/v1/namespaces/{h.NS}/secrets/{h.LEGACY_SECRET}") is None, "retired legacy token leaked into Cluster B")

        # Concurrent write cut integrity
        cw_list = cluster_b.get_json(follower_b, f"/api/v1/namespaces/{h.NS}/configmaps?labelSelector=rk-dr%3Dconcurrent")
        observed_cw = {
            item["metadata"]["name"]: (item.get("data") or {}).get("v", "")
            for item in (cw_list or {}).get("items") or []
        }
        cut_res = h.verify_concurrent_cut(concurrent_writes, observed_cw, online_head_rev)
        h.check(cut_res["ok"], f"concurrent cut integrity failed: {cut_res}")
        record("cluster-b-cut-integrity", True, f"present={cut_res['present']} absent={cut_res['absent']} of {cut_res['total']}")

        # Minted SA token still authenticates on Cluster B (matching PKI/sa.key)
        tr_b = cluster_b.token_review(follower_b, app_sa_token)
        h.check(
            tr_b.get("authenticated") is True and (tr_b.get("user") or {}).get("username") == f"system:serviceaccount:{h.NS}:{h.APP_SA}",
            f"app SA token failed TokenReview on Cluster B: {tr_b}",
        )
        record("cluster-b-objects-and-token", True, f"verified={len(checks_b)} objects + SA token")
        phase_end("phase5-restore-cluster-b-and-verify", t0, {"leader": leader_b, "cut": cut_res})

        # ------------------------------------------------------------------
        # Phase 6: Fence final writes, export with K3s bootstrap, verify export
        # ------------------------------------------------------------------
        t0 = phase_start("phase6-fence-export-verify")
        final_cm = cluster_b.create_json(
            leader_b,
            f"/api/v1/namespaces/{h.NS}/configmaps",
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "final-before-rollback", "namespace": h.NS}, "data": {"stage": "cluster-b", "run": run_token}},
        )
        fence_start = time.monotonic()
        fence_final = cluster_b.list_revision(leader_b)
        final_snap = work / "final-fence.rksnap"
        fs_res = runner.run(
            [
                str(rk_bin), "ctl", "snapshot", "save", str(final_snap),
                "--kubeconfig", str(cluster_b.kcs[leader_b]),
                "--endpoint", f"https://127.0.0.1:{cluster_b.api_ports[follower_b]}",
                "--consistency", "linearizable",
                "--fence-rev", str(fence_final),
                "--timeout", "60",
                "-o", "json",
            ],
            label="final fenced online follower snapshot",
        )
        final_head_rev = int(json.loads(fs_res.stdout)["header"]["head_rev"])
        h.check(final_head_rev >= fence_final, f"final head_rev {final_head_rev} < fence_final {fence_final}")
        shutdown_issues.extend(cluster_b.stop())

        # F6/F7/F8: negative export-snapshot checks
        f6_out = work / "stale.db"
        f6 = runner.run(
            [
                str(rk_bin), "migrate", "export-snapshot", str(final_snap),
                "--fence-rev", str(final_head_rev + 1), "--out", str(f6_out),
                "--kms-key-file", str(kms_key), "--target-provider", "identity",
            ],
            expected=None,
            label="F6 stale fence export",
        )
        f6_ok = f6.returncode == 4 and not f6_out.exists()
        record("F6-export-refuses-stale-fence", f6_ok, f"rc={f6.returncode}", category="failure-test")
        h.check(f6_ok, f"F6 expected exit 4, got rc={f6.returncode}")

        f7_out = work / "no-kms.db"
        f7 = runner.run(
            [
                str(rk_bin), "migrate", "export-snapshot", str(final_snap),
                "--fence-rev", str(final_head_rev), "--out", str(f7_out),
                "--target-provider", "identity",
            ],
            expected=None,
            label="F7 export without KMS key",
        )
        f7_ok = f7.returncode == 6 and not f7_out.exists()
        record("F7-export-refuses-missing-kms", f7_ok, f"rc={f7.returncode}", category="failure-test")
        h.check(f7_ok, f"F7 expected exit 6, got rc={f7.returncode}")

        f8_out = work / "no-target.db"
        f8 = runner.run(
            [
                str(rk_bin), "migrate", "export-snapshot", str(final_snap),
                "--fence-rev", str(final_head_rev), "--out", str(f8_out),
                "--kms-key-file", str(kms_key),
            ],
            expected=None,
            label="F8 export without target provider",
        )
        f8_ok = f8.returncode == 6 and not f8_out.exists()
        record("F8-export-refuses-missing-target", f8_ok, f"rc={f8.returncode}", category="failure-test")
        h.check(f8_ok, f"F8 expected exit 6, got rc={f8.returncode}")

        # Clean export with K3s bootstrap
        export_db = work / "k3s-rollback.db"
        export_manifest = work / "k3s-rollback.db.manifest.json"
        exp_res = runner.run(
            [
                str(rk_bin), "migrate", "export-snapshot", str(final_snap),
                "--fence-rev", str(final_head_rev),
                "--out", str(export_db),
                "--kms-key-file", str(kms_key),
                "--target-provider", "identity",
                "--k3s-bootstrap-from", str(boot_snap),
                "-o", "json",
            ],
            label="clean export-snapshot with K3s bootstrap",
        )
        exp_report = json.loads(exp_res.stdout)
        h.check(export_db.is_symlink() and export_manifest.is_symlink(), "export pair is not symlinked into generation dir")
        h.check(exp_report.get("secrets_decrypted", 0) >= 1, f"expected >=1 decrypted secret: {exp_report}")
        vols = [v for v in exp_report.get("rollback_volumes") or [] if v.get("name") == h.PV_NAME]
        h.check(len(vols) == 1 and vols[0].get("kind") == "hostPath" and vols[0].get("path") == str(vol_dir), f"unexpected rollback_volumes: {exp_report.get('rollback_volumes')}")
        record("export-snapshot-clean", True, f"exported_keys={exp_report.get('exported_keys')} secrets_decrypted={exp_report.get('secrets_decrypted')}")

        # Verify export
        ver_res = runner.run([str(rk_bin), "migrate", "verify-export", str(export_db), "-o", "json"], label="verify-export")
        ver_report = json.loads(ver_res.stdout)
        record("verify-export-ok", True, f"verified={ver_report.get('ok', True)}")

        # F9: tampered / truncated export & manifest missing exported_keys -> exit 3
        tampered = work / "tampered-export.db"
        tb = bytearray(export_db.read_bytes())
        tb[-1] ^= 0x01
        h.write_private(tampered, bytes(tb))
        trunc = work / "trunc-export.db"
        h.write_private(trunc, export_db.read_bytes()[:-7])
        bad_m = json.loads(export_manifest.read_text(encoding="utf-8"))
        bad_m.pop("exported_keys", None)
        bad_m_path = work / "bad.manifest.json"
        h.write_private(bad_m_path, json.dumps(bad_m))
        f9_rcs = [
            runner.run([str(rk_bin), "migrate", "verify-export", str(tampered), "--manifest", str(export_manifest)], expected=None).returncode,
            runner.run([str(rk_bin), "migrate", "verify-export", str(trunc), "--manifest", str(export_manifest)], expected=None).returncode,
            runner.run([str(rk_bin), "migrate", "verify-export", str(export_db), "--manifest", str(bad_m_path)], expected=None).returncode,
        ]
        f9_ok = f9_rcs == [3, 3, 3]
        record("F9-verify-export-refuses-tamper-trunc-manifest", f9_ok, f"rcs={f9_rcs}", category="failure-test")
        h.check(f9_ok, f"F9 expected [3, 3, 3], got {f9_rcs}")
        phase_end("phase6-fence-export-verify", t0, {"fence_rev": fence_final, "head_rev": final_head_rev, "exported_keys": exp_report.get("exported_keys")})

        # ------------------------------------------------------------------
        # Phase 7: Boot isolated K3s (or offline bbolt precheck if unavailable)
        # ------------------------------------------------------------------
        t0 = phase_start("phase7-k3s-rollback")
        if k3s_mode == h.K3S_MODE_LIVE:
            h.check(k3s is not None, "K3s instance missing in live-k3s mode")
            sa_keys = work / "sa-keys.pem"
            p1 = runner.run(["openssl", "pkey", "-in", str(k3s.data_dir / "server" / "tls" / "service.key"), "-pubout"], label="extract k3s sa pubkey").stdout
            p2 = runner.run(["openssl", "pkey", "-in", str(pki_dir / "sa.key"), "-pubout"], label="extract rk sa pubkey").stdout
            h.write_private(sa_keys, p1 + p2)

            k3s.cluster_reset_restore(runner, export_db)
            k3s.start(runner, init=False, extra_args=[f"--kube-apiserver-arg=service-account-key-file={sa_keys}"])
            ver = json.loads(k3s.kubectl(runner, "get", "--raw=/version").stdout)
            h.check(h.is_k3s_version(ver), f"restored target is not K3s: {ver}")
            k3s_boot_executed = True

            k3s_checks = [
                ("configmap", "pre-cutover-cm", h.NS, pre_cm_uid, None),
                ("secret", "pre-cutover-secret", h.NS, pre_sec_uid, pre_sec_digest),
                ("configmap", "app-config", h.NS, app_cm["metadata"]["uid"], h.payload_digest("configmap", app_cm)),
                ("secret", "app-secret", h.NS, app_sec["metadata"]["uid"], app_sec_digest),
                (h.CRD_NAME, "rec-pre-cut", h.NS, app_cr["metadata"]["uid"], h.payload_digest("drrecord", app_cr)),
                ("configmap", "final-before-rollback", h.NS, final_cm["metadata"]["uid"], h.payload_digest("configmap", final_cm)),
                ("pvc", h.PVC_NAME, h.NS, pvc["metadata"]["uid"], None),
                ("pv", h.PV_NAME, None, pv["metadata"]["uid"], None),
            ]
            for kind, name, ns, want_uid, want_dig in k3s_checks:
                ns_args = ["-n", ns] if ns else []
                obj = json.loads(k3s.kubectl(runner, "get", kind, name, *ns_args, "-o", "json").stdout)
                h.check(obj["metadata"]["uid"] == want_uid, f"K3s {kind}/{name} UID mismatch")
                if want_dig is not None:
                    h.check(h.payload_digest(obj.get("kind", kind), obj) == want_dig, f"K3s {kind}/{name} digest mismatch")

            # Verify exported PV is Retain hostPath Directory pointing to vol_dir
            pv_k3s = json.loads(k3s.kubectl(runner, "get", "pv", h.PV_NAME, "-o", "json").stdout)
            h.check(pv_k3s["spec"].get("persistentVolumeReclaimPolicy") == "Retain", "K3s PV reclaim policy not Retain")
            h.check((pv_k3s["spec"].get("hostPath") or {}).get("path") == str(vol_dir), "K3s PV hostPath mismatch")
            h.check((pv_k3s["spec"].get("hostPath") or {}).get("type") == "Directory", "K3s PV hostPath type not Directory")
            for kind, name in (("cm", "post-cut-only"), ("secret", h.LEGACY_SECRET)):
                result = k3s.kubectl(runner, "get", kind, name, "-n", h.NS, "--ignore-not-found", "-o", "name")
                h.check(not result.stdout.strip(), f"{kind}/{name} appeared on K3s")

            # Verify RustKube-minted SA token on K3s
            who = runner.run(
                [
                    str(k3s.k3s_bin), "kubectl", "--kubeconfig=/dev/null",
                    f"--server=https://127.0.0.1:{k3s.port}",
                    f"--certificate-authority={k3s.data_dir / 'server' / 'tls' / 'server-ca.crt'}",
                    f"--token={app_sa_token}",
                    "auth", "whoami", "-o", "jsonpath={.status.userInfo.username}",
                ],
                label="k3s auth whoami",
            ).stdout.strip()
            h.check(who == f"system:serviceaccount:{h.NS}:{h.APP_SA}", f"K3s whoami mismatch: {who!r}")

            # Verify retained application volume data at exported path
            h.verify_volume_dir(Path(pv_k3s["spec"]["hostPath"]["path"]), vol_manifest)
            k3s.verify_mounted_volume(runner, vol_manifest["files"]["records.txt"])
            volume_read_mode = h.K3S_POD_READ
            record("k3s-pod-read-restored-pvc", True, f"node={h.PV_NODE} claim={h.PVC_NAME}")
            rto_s = round(time.monotonic() - fence_start, 3)
            record("k3s-live-rollback-verified", True, f"version={ver.get('gitVersion')} rto_s={rto_s} read_mode={volume_read_mode}")
            evidence["k3s_version"] = ver.get("gitVersion")
            evidence["rto_seconds"] = rto_s
            phase_end("phase7-k3s-rollback", t0, {"mode": k3s_mode, "rto_seconds": rto_s})
        else:
            # Offline bbolt inspection (explicitly NOT K3s boot)
            fx_mod = h.load_fixture_module()
            keys = fx_mod.read_etcd_keys(export_db.read_bytes())
            for want in (
                f"/registry/configmaps/{h.NS}/pre-cutover-cm".encode(),
                f"/registry/configmaps/{h.NS}/app-config".encode(),
                f"/registry/configmaps/{h.NS}/final-before-rollback".encode(),
                f"/registry/secrets/{h.NS}/app-secret".encode(),
                f"/registry/persistentvolumes/{h.PV_NAME}".encode(),
            ):
                h.check(want in keys, f"exported bbolt missing {want!r}")
            if bootstrap_key is not None:
                h.check(bootstrap_key.encode() in keys, f"exported bbolt missing bootstrap key {bootstrap_key!r}")
            h.check(f"/registry/configmaps/{h.NS}/post-cut-only".encode() not in keys, "post-cut-only in exported bbolt")
            h.check(f"/registry/secrets/{h.NS}/{h.LEGACY_SECRET}".encode() not in keys, "legacy token in exported bbolt")
            record("export-bbolt-offline-precheck", True, f"live_keys={len(keys)} (K3s boot NOT executed)")
            phase_end("phase7-k3s-rollback", t0, {"mode": k3s_mode, "k3s_boot_executed": False, "live_keys": len(keys)})

    except BaseException as exc:
        error_msg = runner.redact(f"{type(exc).__name__}: {exc}")
        log(f"ERROR: {error_msg}")
    finally:
        for c in active_clusters:
            shutdown_issues.extend(c.stop())
        if k3s is not None:
            k3s.stop()
            shutdown_issues.extend(k3s.shutdown_issues)
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
        try:
            if k3s is not None:
                _unmount_under(work)
            if not args.keep_work:
                shutil.rmtree(work)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            # Never walk a tree whose mounts could not be detached.
            shutdown_issues.append(f"work directory cleanup failed: {runner.redact(str(exc))}")
        if work.exists():
            log(f"preserving work dir: {work}")
            evidence["work_dir"] = str(work)

    return h.evaluate_report(
        checks=checks,
        k3s_rollback_mode=k3s_mode,
        k3s_boot_executed=k3s_boot_executed,
        volume_read_mode=volume_read_mode,
        shutdown_issues=shutdown_issues,
        allow_without_k3s=args.allow_without_k3s,
        phases=phases,
        evidence=evidence,
        error=error_msg,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Isolated 3-voter RustKube HA DR + K3s rollback rehearsal.")
    ap.add_argument("--bin-dir", help="Directory containing rustkube and rustkube-server-single binaries")
    ap.add_argument("--k3s-bin", help="Path to pinned K3s binary (requires DISPOSABLE_K3S_VM=1)")
    ap.add_argument("--require-k3s", action="store_true", help="Fail immediately unless live K3s boot can run")
    ap.add_argument("--allow-without-k3s", action="store_true", help="Exit 0 on export-precheck-only pass (still counts_for_full_proof=false)")
    ap.add_argument("--k3s-secrets-mode", choices=("identity",), default="identity", help="K3s secrets mode for live K3s runs")
    ap.add_argument("--work-dir", help="Parent directory for the disposable temp work directory")
    ap.add_argument("--report-out", type=Path, help="Write JSON evidence report here (mode 0600)")
    ap.add_argument("--keep-work", action="store_true", help="Preserve the disposable temp directory on exit")
    ap.add_argument("--timeout-scale", type=float, default=1.0, help="Multiplier for readiness/reconciliation timeouts")
    ap.add_argument("--self-test", action="store_true", help="Run offline unit tests only")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        import unittest

        suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_unit.py")
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return h.EXIT_OK if res.wasSuccessful() else h.EXIT_FAIL
    try:
        h.check(args.timeout_scale > 0, "--timeout-scale must be > 0")
        report, rc = run_rehearsal(args)
    except h.RehearsalError as exc:
        log(f"REFUSED/USAGE: {exc}")
        if args.report_out:
            report, _ = h.evaluate_report(
                checks=[],
                k3s_rollback_mode="refused",
                k3s_boot_executed=False,
                volume_read_mode="none",
                shutdown_issues=[],
                allow_without_k3s=False,
                error=str(exc),
            )
            try:
                h.write_private(args.report_out, json.dumps(report, indent=2, sort_keys=True))
            except OSError as write_exc:
                log(f"WARNING: failed to write refusal report to {args.report_out}: {write_exc}")
        return h.EXIT_USAGE
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.report_out:
        h.write_private(args.report_out, text)
    print(text)
    return rc


if __name__ == "__main__":
    sys.exit(main())
