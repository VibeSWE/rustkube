#!/usr/bin/env python3
"""Repeatable release gate for `rustkube-server-ha` (3-voter HA control plane).

Spawns three real `rustkube-server-single server --ha-cluster --disable-agent`
processes sharing `ha-pki` cluster PKI + Raft peer mTLS and an `rk-crypto-kms`
key file, then drives pinned `kubectl v1.37.3` (from
`tools/kubectl-skew-harness/versions.json`) through:

  1. Shared cluster PKI + `/readyz` == 200 across all 3 voters and single Raft leader.
  2. Follower write rejection (`503 ServiceUnavailable` + `Retry-After`).
  3. Leader CRUD (`ConfigMap`), encrypted `Secret` (`rk-crypto-kms`), CRD +
     Custom Resource (`with_crds()`), and zero local `Node` registration (`--disable-agent`).
  4. Linearizable follower reads via pinned `kubectl v1.37.3` on both followers.
  5. Zero plaintext secret bytes in any voter's on-disk HA WAL/checkpoints.
  6. Single active `kube-system/kube-controller-manager` and
     `kube-system/kube-scheduler` `Lease` holders.
  7. Leader `SIGKILL` failover (< 5.0s), zero lost committed objects, clean
     post-failover writes on the new leader, and Lease takeover.

Every check uses explicit `check()` (never bare `assert`) so `--self-test` and
live runs behave identically under `PYTHONOPTIMIZE=2`. All child processes run
in isolated process groups and are torn down unconditionally in `finally:`.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402

KUBECTL_SLOT = "1.37"
VOTER_IDS = (1, 2, 3)
FAILOVER_BUDGET_S = 5.0

WIDGET_CRD_YAML = """\
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.com
spec:
  group: example.com
  scope: Namespaced
  names:
    plural: widgets
    singular: widget
    kind: Widget
    shortNames: [wd]
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              color:
                type: string
              size:
                type: integer
                default: 5
"""

WIDGET_CR_YAML = """\
apiVersion: example.com/v1
kind: Widget
metadata:
  name: alpha
  namespace: default
spec:
  color: indigo
"""

WIDGET_CR_AFTER_YAML = """\
apiVersion: example.com/v1
kind: Widget
metadata:
  name: beta
  namespace: default
spec:
  color: amber
"""


class GateError(RuntimeError):
    """Raised when any release-gate invariant fails."""


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def scan_dir_for_bytes(root: Path, needle: bytes) -> Path | None:
    """Returns the first regular file under `root` containing `needle`, else None."""
    if not root.exists():
        return None
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = Path(dirpath) / name
            if not path.is_file() or path.is_symlink():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if needle in data:
                return path
    return None


def rewrite_kubeconfig_server(kubeconfig_yaml: str, new_server_url: str) -> str:
    """Replaces the `server:` URL line in an admin.kubeconfig YAML string."""
    out_lines: list[str] = []
    replaced = False
    for line in kubeconfig_yaml.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith("server:"):
            indent = line[: len(line) - len(stripped)]
            ending = "\n" if line.endswith("\n") else ""
            out_lines.append(f"{indent}server: {new_server_url}{ending}")
            replaced = True
        else:
            out_lines.append(line)
    check(replaced, "kubeconfig did not contain a `server:` entry")
    return "".join(out_lines)


def build_ssl_context(pki_dir: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(pki_dir / "ca.crt"))
    ctx.load_cert_chain(
        certfile=str(pki_dir / "admin.crt"),
        keyfile=str(pki_dir / "admin.key"),
    )
    return ctx


def https_request(
    port: int,
    method: str,
    path: str,
    ctx: ssl.SSLContext,
    body: bytes | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=timeout)
    try:
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def run_kubectl(
    kubectl_bin: Path,
    kubeconfig: Path,
    args: list[str],
    stdin_text: str | None = None,
    timeout: float = 20.0,
) -> subprocess.CompletedProcess[str]:
    cmd = [str(kubectl_bin), f"--kubeconfig={kubeconfig}", *args]
    return subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def terminate_pgroup(proc: subprocess.Popen[bytes], grace: float = 3.0) -> None:
    """Terminates a child's entire process group cleanly, escalating to SIGKILL."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.05)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


def kill_pgroup_sigkill(proc: subprocess.Popen[bytes]) -> None:
    """Immediately SIGKILLs a child process group and reaps it."""
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def resolve_server_binary(bin_dir: str | None) -> Path:
    base = bin_dir or os.environ.get("RK_SERVER_HA_BIN_DIR")
    if base:
        candidate = Path(base) / "rustkube-server-single"
    else:
        target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(REPO_ROOT / "target")))
        candidate = target_dir / "release" / "rustkube-server-single"
    check(candidate.is_file() and os.access(candidate, os.X_OK), f"missing executable binary: {candidate}")
    return candidate


def run_live_gate(args: argparse.Namespace) -> dict[str, Any]:
    binary = resolve_server_binary(args.bin_dir)
    kubectl_bin = skew_install.resolve(
        skew_install.default_cache_dir(),
        "kubectl",
        KUBECTL_SLOT,
        auto_install=not args.no_download,
    )

    procs: dict[int, subprocess.Popen[bytes]] = {}
    log_files: list[Any] = []
    report: dict[str, Any] = {
        "gate": "rustkube-server-ha",
        "kubectl": str(kubectl_bin),
        "binary": str(binary),
        "ok": False,
        "checks": {},
    }

    with tempfile.TemporaryDirectory(prefix="rk-server-ha-") as tmp:
        root = Path(tmp)
        pki_dir = root / "pki"
        kms_key = root / "kms.key"
        kms_key.write_bytes(os.urandom(32))
        os.chmod(kms_key, 0o600)

        pki_res = subprocess.run(
            [str(binary), "ha-pki", "--out", str(pki_dir), "--voters", "1,2,3"],
            capture_output=True,
            text=True,
            check=False,
        )
        check(pki_res.returncode == 0, f"ha-pki failed: {pki_res.stderr}")

        raft_ports = {i: free_port() for i in VOTER_IDS}
        api_ports = {i: free_port() for i in VOTER_IDS}
        data_dirs = {i: root / f"node-{i}" for i in VOTER_IDS}
        initial_cluster = ",".join(f"{i}=127.0.0.1:{raft_ports[i]}" for i in VOTER_IDS)

        try:
            for i in VOTER_IDS:
                log_path = root / f"node-{i}.log"
                lf = open(log_path, "wb")
                log_files.append(lf)
                cmd = [
                    str(binary),
                    "server",
                    "--ha-cluster",
                    "--disable-agent",
                    "--no-metrics",
                    "--wal-fdatasync",
                    "--wal-segment-mib",
                    "4",
                    "--wal-slots",
                    "4",
                    "--allow-volatile-wal",
                    "--raft-tick-ms",
                    "50",
                    "--leader-elect-lease-duration-ms",
                    "2000",
                    "--leader-elect-renew-deadline-ms",
                    "1500",
                    "--leader-elect-retry-period-ms",
                    "400",
                    "--node-id",
                    str(i),
                    "--node-name",
                    f"cp-{i}",
                    "--initial-cluster",
                    initial_cluster,
                    "--bind-addr",
                    f"127.0.0.1:{api_ports[i]}",
                    "--data-dir",
                    str(data_dirs[i]),
                    "--pki-dir",
                    str(pki_dir),
                    "--kms-key-file",
                    str(kms_key),
                ]
                procs[i] = subprocess.Popen(
                    cmd,
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )

            ssl_ctx = build_ssl_context(pki_dir)

            # 1. Wait for all 3 voters to reach /readyz == 200 and elect 1 Raft leader.
            deadline = time.monotonic() + 25.0
            leader_id = 0
            while time.monotonic() < deadline:
                ready = 0
                leaders: list[int] = []
                for i in VOTER_IDS:
                    try:
                        code, _, _ = https_request(api_ports[i], "GET", "/readyz", ssl_ctx, timeout=2.0)
                        if code == 200:
                            ready += 1
                        scode, _, sraw = https_request(api_ports[i], "GET", "/raft/status", ssl_ctx, timeout=2.0)
                        if scode == 200:
                            st = json.loads(sraw.decode())
                            if st.get("role") == "leader":
                                leaders.append(i)
                    except OSError:
                        pass
                if ready == 3 and len(leaders) == 1:
                    leader_id = leaders[0]
                    break
                time.sleep(0.1)
            check(leader_id in VOTER_IDS, "3-voter HA control plane did not elect 1 leader and reach /readyz")
            followers = [i for i in VOTER_IDS if i != leader_id]
            report["checks"]["initial_leader"] = leader_id

            # Build per-node kubeconfigs by rewriting node-1's shared admin.kubeconfig URL
            # (proves identical shared CA + admin cert work on every voter!).
            base_kc = (data_dirs[1] / "admin.kubeconfig").read_text()
            kcs: dict[int, Path] = {}
            for i in VOTER_IDS:
                p = root / f"voter-{i}.kubeconfig"
                p.write_text(rewrite_kubeconfig_server(base_kc, f"https://127.0.0.1:{api_ports[i]}"))
                os.chmod(p, 0o600)
                kcs[i] = p

            # 2. Verify `--disable-agent`: zero Nodes registered.
            nodes_res = run_kubectl(kubectl_bin, kcs[leader_id], ["get", "nodes", "-o", "json"])
            check(nodes_res.returncode == 0, f"kubectl get nodes failed: {nodes_res.stderr}")
            nodes_obj = json.loads(nodes_res.stdout)
            check(len(nodes_obj.get("items", [])) == 0, f"expected 0 nodes with --disable-agent, got {nodes_obj}")
            report["checks"]["disable_agent_zero_nodes"] = True

            # 3. Verify follower write returns retryable 503 + Retry-After.
            cm_payload = json.dumps({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "follower-probe", "namespace": "default"},
                "data": {"k": "v"},
            }).encode()
            fcode, fhdrs, fbody = https_request(
                api_ports[followers[0]],
                "POST",
                "/api/v1/namespaces/default/configmaps",
                ssl_ctx,
                body=cm_payload,
            )
            check(fcode == 503, f"expected 503 on follower write, got {fcode}: {fbody!r}")
            check("retry-after" in fhdrs, f"expected Retry-After header on follower 503: {fhdrs}")
            report["checks"]["follower_write_503_retry_after"] = True

            # 4. Leader CRUD + KMS-encrypted Secret + CRD + Custom Resource via pinned kubectl v1.37.3.
            cm_res = run_kubectl(
                kubectl_bin,
                kcs[leader_id],
                ["create", "configmap", "ha-gate-cm", "--from-literal=mode=ha"],
            )
            check(cm_res.returncode == 0, f"kubectl create configmap failed: {cm_res.stderr}")

            sentinel = "rk-server-ha-gate-secret-9988776655"
            sec_res = run_kubectl(
                kubectl_bin,
                kcs[leader_id],
                ["create", "secret", "generic", "ha-gate-secret", f"--from-literal=key={sentinel}"],
            )
            check(sec_res.returncode == 0, f"kubectl create secret failed: {sec_res.stderr}")

            crd_res = run_kubectl(
                kubectl_bin,
                kcs[leader_id],
                ["apply", "-f", "-"],
                stdin_text=WIDGET_CRD_YAML,
            )
            check(crd_res.returncode == 0, f"kubectl apply CRD failed: {crd_res.stderr}")

            cr_res = run_kubectl(
                kubectl_bin,
                kcs[leader_id],
                ["apply", "-f", "-"],
                stdin_text=WIDGET_CR_YAML,
            )
            check(cr_res.returncode == 0, f"kubectl apply Widget CR failed: {cr_res.stderr}")
            report["checks"]["leader_crud_crd_secret"] = True

            # 5. Linearizable reads on BOTH followers via pinned kubectl v1.37.3!
            for fid in followers:
                got_cm = run_kubectl(kubectl_bin, kcs[fid], ["get", "configmap", "ha-gate-cm", "-o", "json"])
                check(got_cm.returncode == 0, f"follower {fid} get cm failed: {got_cm.stderr}")
                check(json.loads(got_cm.stdout)["data"]["mode"] == "ha", f"follower {fid} stale cm")

                got_sec = run_kubectl(kubectl_bin, kcs[fid], ["get", "secret", "ha-gate-secret", "-o", "json"])
                check(got_sec.returncode == 0, f"follower {fid} get secret failed: {got_sec.stderr}")
                decoded = base64.b64decode(json.loads(got_sec.stdout)["data"]["key"]).decode()
                check(decoded == sentinel, f"follower {fid} secret mismatch")

                got_cr = run_kubectl(kubectl_bin, kcs[fid], ["get", "widget", "alpha", "-o", "json"])
                check(got_cr.returncode == 0, f"follower {fid} get widget failed: {got_cr.stderr}")
                cr_json = json.loads(got_cr.stdout)
                check(cr_json["spec"]["color"] == "indigo" and cr_json["spec"]["size"] == 5, f"follower {fid} widget mismatch")
            report["checks"]["follower_linearizable_reads"] = True

            # 6. Zero plaintext secret bytes in any voter's on-disk HA WAL/checkpoints.
            for i in VOTER_IDS:
                leaked = scan_dir_for_bytes(data_dirs[i] / "ha", sentinel.encode())
                check(leaked is None, f"voter {i} leaked plaintext secret on disk: {leaked}")
            report["checks"]["kms_zero_plaintext_on_disk"] = True

            # 7. Verify single active controller-manager & scheduler Lease holders.
            lease_deadline = time.monotonic() + 10.0
            cm_holder = ""
            sched_holder = ""
            while time.monotonic() < lease_deadline:
                r1 = run_kubectl(kubectl_bin, kcs[leader_id], ["get", "lease", "-n", "kube-system", "kube-controller-manager", "-o", "json"])
                r2 = run_kubectl(kubectl_bin, kcs[leader_id], ["get", "lease", "-n", "kube-system", "kube-scheduler", "-o", "json"])
                if r1.returncode == 0 and r2.returncode == 0:
                    cm_holder = json.loads(r1.stdout).get("spec", {}).get("holderIdentity", "")
                    sched_holder = json.loads(r2.stdout).get("spec", {}).get("holderIdentity", "")
                    if cm_holder and sched_holder:
                        break
                time.sleep(0.1)
            check(cm_holder.startswith(f"node-{leader_id}-"), f"unexpected controller-manager Lease holder: {cm_holder!r}")
            check(sched_holder.startswith(f"node-{leader_id}-"), f"unexpected scheduler Lease holder: {sched_holder!r}")
            report["checks"]["lease_holders_before"] = {"cm": cm_holder, "scheduler": sched_holder}

            # 8. Leader SIGKILL failover (< 5.0s)!
            t_kill = time.monotonic()
            kill_pgroup_sigkill(procs.pop(leader_id))

            new_leader_id = 0
            while time.monotonic() - t_kill < FAILOVER_BUDGET_S:
                for fid in followers:
                    try:
                        scode, _, sraw = https_request(api_ports[fid], "GET", "/raft/status", ssl_ctx, timeout=1.0)
                        if scode == 200 and json.loads(sraw.decode()).get("role") == "leader":
                            new_leader_id = fid
                            break
                    except OSError:
                        pass
                if new_leader_id:
                    break
                time.sleep(0.05)
            failover_s = round(time.monotonic() - t_kill, 3)
            check(new_leader_id in followers, f"no new Raft leader elected within {FAILOVER_BUDGET_S}s")
            check(failover_s < FAILOVER_BUDGET_S, f"failover took {failover_s}s >= {FAILOVER_BUDGET_S}s")
            remaining_follower = [fid for fid in followers if fid != new_leader_id][0]
            report["checks"]["sigkill_failover_s"] = failover_s
            report["checks"]["new_leader"] = new_leader_id

            # 9. Zero lost committed objects + clean post-failover writes + follower read.
            for resource_args in (
                ["get", "configmap", "ha-gate-cm"],
                ["get", "secret", "ha-gate-secret"],
                ["get", "widget", "alpha"],
            ):
                r = run_kubectl(kubectl_bin, kcs[new_leader_id], resource_args)
                check(r.returncode == 0, f"post-failover kubectl {' '.join(resource_args)} failed: {r.stderr}")

            post_cr = run_kubectl(
                kubectl_bin,
                kcs[new_leader_id],
                ["apply", "-f", "-"],
                stdin_text=WIDGET_CR_AFTER_YAML,
            )
            check(post_cr.returncode == 0, f"post-failover Widget apply failed: {post_cr.stderr}")

            follow_cr = run_kubectl(
                kubectl_bin,
                kcs[remaining_follower],
                ["get", "widget", "beta", "-o", "json"],
            )
            check(follow_cr.returncode == 0, f"post-failover follower read failed: {follow_cr.stderr}")
            check(json.loads(follow_cr.stdout)["spec"]["color"] == "amber", "post-failover follower widget mismatch")
            report["checks"]["post_failover_writes_and_reads"] = True

            # 10. Verify Lease takeover to new leader.
            takeover_deadline = time.monotonic() + 10.0
            cm_after = ""
            sched_after = ""
            while time.monotonic() < takeover_deadline:
                r1 = run_kubectl(kubectl_bin, kcs[new_leader_id], ["get", "lease", "-n", "kube-system", "kube-controller-manager", "-o", "json"])
                r2 = run_kubectl(kubectl_bin, kcs[new_leader_id], ["get", "lease", "-n", "kube-system", "kube-scheduler", "-o", "json"])
                if r1.returncode == 0 and r2.returncode == 0:
                    cm_after = json.loads(r1.stdout).get("spec", {}).get("holderIdentity", "")
                    sched_after = json.loads(r2.stdout).get("spec", {}).get("holderIdentity", "")
                    prefix = f"node-{new_leader_id}-"
                    if cm_after.startswith(prefix) and sched_after.startswith(prefix):
                        break
                time.sleep(0.1)
            check(cm_after.startswith(f"node-{new_leader_id}-"), f"cm Lease did not transition: {cm_after!r}")
            check(sched_after.startswith(f"node-{new_leader_id}-"), f"scheduler Lease did not transition: {sched_after!r}")
            report["checks"]["lease_holders_after"] = {"cm": cm_after, "scheduler": sched_after}
            report["ok"] = True
            return report
        finally:
            for proc in list(procs.values()):
                terminate_pgroup(proc)
            for lf in log_files:
                try:
                    lf.close()
                except OSError:
                    pass


def run_self_test() -> None:
    """Pure-Python self-test safe under `PYTHONOPTIMIZE=2` (no binaries or network)."""
    # 1. `check()` must still raise even under -O / -OO.
    raised = False
    try:
        check(False, "expected failure")
    except GateError:
        raised = True
    check(raised, "check(False) did not raise GateError")

    # 2. Kubeconfig server URL rewriting.
    sample = "apiVersion: v1\nclusters:\n- cluster:\n    server: https://127.0.0.1:6443\n"
    rewritten = rewrite_kubeconfig_server(sample, "https://127.0.0.1:19443")
    check("    server: https://127.0.0.1:19443\n" in rewritten, f"bad rewrite: {rewritten!r}")
    check("6443" not in rewritten, f"old port left behind: {rewritten!r}")

    # 3. On-disk plaintext leak scanner.
    with tempfile.TemporaryDirectory(prefix="rk-server-ha-selftest-") as tmp:
        d = Path(tmp)
        (d / "sub").mkdir()
        (d / "sub" / "clean.bin").write_bytes(b"k8s:enc:kms:v2:local-kms:\x00\x01\x02")
        check(scan_dir_for_bytes(d, b"supersecret") is None, "false positive in leak scanner")
        (d / "sub" / "leaked.wal").write_bytes(b"prefix-supersecret-suffix")
        found = scan_dir_for_bytes(d, b"supersecret")
        check(found == d / "sub" / "leaked.wal", f"leak scanner missed file: {found}")

    # 4. Pinned kubectl v1.37.3 manifest presence via skewharness.
    versions = skew_install.load_versions()
    v137 = versions["kubectl"][KUBECTL_SLOT]["version"]
    check(v137 == "v1.37.3", f"expected pinned kubectl v1.37.3, got {v137!r}")
    print("tools/server-ha self-test: OK (PYTHONOPTIMIZE-safe, pinned kubectl v1.37.3)")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="3-voter HA RustKube control-plane release gate")
    p.add_argument("--bin-dir", help="Directory containing rustkube-server-single")
    p.add_argument("--report-out", help="Write JSON report to this path")
    p.add_argument("--no-download", action="store_true", help="Fail if pinned kubectl is not cached")
    p.add_argument("--self-test", action="store_true", help="Run pure-Python self-test and exit")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    def _on_signal(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    args = parse_args(argv)
    if args.self_test:
        run_self_test()
        return 0
    report = run_live_gate(args)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.report_out:
        Path(args.report_out).write_text(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
