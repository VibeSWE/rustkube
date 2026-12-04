"""Ephemeral upstream control used to validate the suites.

``up`` starts pinned ``etcd`` + ``kube-apiserver`` (+ ``kube-controller-manager``
unless ``--no-controllers``) on loopback with fresh certificates and writes an
admin kubeconfig. The admin identity mirrors K3s (``CN=system:admin,
O=system:masters``), authorization is ``Node,RBAC`` and the service CIDR is
K3s' ``10.43.0.0/16``, so transcripts are comparable with a K3s run.

``k3s-up`` starts a single-node K3s server (embedded containerd + kubelet) for
the pod-lifecycle groups. ``up``, ``k3s-up`` and ``down`` all refuse to run
unless ``SKEW_HARNESS_SANDBOX=1`` so they are never used on a workstation or
the homelab by accident.

Each daemon's pid file records the pid, its kernel start time and argv[0];
``down`` signals a process group only when all three still match, so a reused
pid can never make it kill an unrelated process. ``up`` checks that its ports
are free, rolls back everything it started when a later daemon fails, and
checks the daemons it spawned are the ones that answered readiness. Every
spawned daemon is tracked in memory (Popen + pgid) *before* its pid file is
written, so a failed pid-file write or readiness check still rolls it back.
"""

from __future__ import annotations

import base64
import json
import os
import signal
import socket
import subprocess
import time
from pathlib import Path

from . import install
from .util import atomic_write_text, defer_signals


def _require_sandbox(action: str = "start") -> None:
    if os.environ.get("SKEW_HARNESS_SANDBOX") != "1":
        raise SystemExit(f"refusing to {action} a control plane outside a throwaway sandbox (set SKEW_HARNESS_SANDBOX=1 inside gboat)")


PROBE_TIMEOUT = 10  # seconds per readiness probe subprocess


def _port_free(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
        except OSError:
            return False
    return True


def _require_ports_free(ports: list[int]) -> None:
    busy = [p for p in ports if not _port_free(p)]
    if busy:
        raise SystemExit(f"ports {busy} are already in use on 127.0.0.1; is another control plane running? (control-plane down --dir ...)")


def _probe(cmd: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=PROBE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "probe timed out")


def _sh(*cmd: str, cwd: Path | None = None) -> None:
    subprocess.run(cmd, check=True, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _certs(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    o = "openssl"
    _sh(o, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=skew-harness-ca", "-keyout", "ca.key", "-out", "ca.crt", cwd=d)
    (d / "server.ext").write_text("subjectAltName=IP:127.0.0.1,IP:10.43.0.1,DNS:localhost,DNS:kubernetes,DNS:kubernetes.default.svc,DNS:kubernetes.default.svc.cluster.local\n"
                                  "extendedKeyUsage=serverAuth\n")
    (d / "client.ext").write_text("extendedKeyUsage=clientAuth\n")
    for name, subj, ext in [("server", "/CN=kube-apiserver", "server.ext"),
                            ("admin", "/O=system:masters/CN=system:admin", "client.ext"),
                            ("kcm", "/CN=system:kube-controller-manager", "client.ext")]:
        _sh(o, "req", "-newkey", "rsa:2048", "-nodes", "-subj", subj, "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=d)
        _sh(o, "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
            "-extfile", ext, "-out", f"{name}.crt", cwd=d)
    _sh(o, "genrsa", "-out", "sa.key", "2048", cwd=d)
    _sh(o, "rsa", "-in", "sa.key", "-pubout", "-out", "sa.pub", cwd=d)


def _kubeconfig(path: Path, pki: Path, user: str, port: int) -> None:
    b64 = lambda p: base64.b64encode((pki / p).read_bytes()).decode()
    cfg = {
        "apiVersion": "v1", "kind": "Config", "current-context": "skew-control",
        "clusters": [{"name": "skew-control", "cluster": {"server": f"https://127.0.0.1:{port}", "certificate-authority-data": b64("ca.crt")}}],
        "users": [{"name": user, "user": {"client-certificate-data": b64(f"{user}.crt"), "client-key-data": b64(f"{user}.key")}}],
        "contexts": [{"name": "skew-control", "context": {"cluster": "skew-control", "user": user}}],
    }
    path.write_text(json.dumps(cfg, indent=2))
    path.chmod(0o600)


def _proc_start_time(pid: int) -> str | None:
    """Kernel start time (clock ticks since boot, /proc/<pid>/stat field 22)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    return stat.rsplit(")", 1)[-1].split()[19]


def _proc_argv0(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[0].decode()
    except (OSError, IndexError, UnicodeDecodeError):
        return None


class Spawned:
    """In-memory handle of a daemon `up` started: kept *before* its pid file is
    written, so a failed pid-file write or readiness check can still roll it back."""

    def __init__(self, name: str, proc: subprocess.Popen, pgid: int):
        self.name, self.proc, self.pgid = name, proc, pgid


_STARTED: list[Spawned] = []


def _spawned(name: str) -> subprocess.Popen | None:
    return next((s.proc for s in _STARTED if s.name == name), None)


def _spawn(d: Path, name: str, cmd: list[str]) -> int:
    with open(d / f"{name}.log", "w") as log, defer_signals():
        p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        _STARTED.append(Spawned(name, p, p.pid))  # start_new_session: pgid == pid; tracked before anything can fail
    rec = {"pid": p.pid, "start_time": _proc_start_time(p.pid), "argv0": cmd[0]}
    atomic_write_text(d / f"{name}.pid", json.dumps(rec) + "\n")
    return p.pid


def rollback_started(d: Path | None = None, grace: float = 10) -> list[str]:
    """Terminate every daemon this process started (reverse order): SIGTERM its
    process group, SIGKILL after `grace`, reap it, and remove its pid file.
    Works from the in-memory handles, so it needs no (possibly unwritten) pid file."""
    stopped = []
    while _STARTED:
        s = _STARTED.pop()
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(s.pgid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                s.proc.wait(timeout=grace if sig == signal.SIGTERM else 10)
                if sig == signal.SIGTERM:
                    try:  # leader gone: sweep any worker left in its group
                        os.killpg(s.pgid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                break
            except subprocess.TimeoutExpired:
                continue
        if d is not None:
            pf = Path(d) / f"{s.name}.pid"
            if pf.is_file():
                pf.unlink()
        stopped.append(s.name)
    return stopped


def _check_alive(*names: str) -> None:
    dead = [f"{n} (exit {p.returncode})" for n in names if (p := _spawned(n)) is not None and p.poll() is not None]
    if dead:
        raise SystemExit(f"spawned daemon(s) exited: {', '.join(dead)}; something else may own their ports; see logs")


def _wait_ready(kubectl: Path, kubeconfig: Path, path: str, timeout: float = 120, owners: tuple[str, ...] = ()) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _check_alive(*owners)
        p = _probe([str(kubectl), f"--kubeconfig={kubeconfig}", "get", "--raw", path])
        if p.returncode == 0 and p.stdout.strip() == "ok":
            _check_alive(*owners)  # our daemon answered, not a stranger on the same port
            return
        time.sleep(1)
    raise SystemExit(f"control plane not ready ({path}); see logs")


def up(d: Path, cache: Path, controllers: bool = True, port: int = 6443) -> Path:
    _require_sandbox()
    d = d.resolve()
    d.mkdir(parents=True, exist_ok=True)
    down(d)
    _require_ports_free([2379, 2380, port] + ([10257] if controllers else []))
    _STARTED.clear()
    try:
        return _up(d, cache, controllers, port)
    except BaseException:
        print("control-plane up failed; rolling back the daemons it started", flush=True)
        rollback_started(d)
        down(d)
        raise


def _up(d: Path, cache: Path, controllers: bool, port: int) -> Path:
    pki = d / "pki"
    _certs(pki)
    etcd = install.resolve(cache, "etcd", "")
    apiserver = install.resolve(cache, "kube-apiserver", "")
    kubectl = install.resolve(cache, "kubectl", "1.37")
    _spawn(d, "etcd", [str(etcd), "--name=default", f"--data-dir={d / 'etcd-data'}",
                       "--listen-client-urls=http://127.0.0.1:2379", "--advertise-client-urls=http://127.0.0.1:2379",
                       "--listen-peer-urls=http://127.0.0.1:2380", "--initial-advertise-peer-urls=http://127.0.0.1:2380",
                       "--initial-cluster=default=http://127.0.0.1:2380", "--log-level=warn"])
    time.sleep(2)
    _check_alive("etcd")
    _spawn(d, "kube-apiserver", [
        str(apiserver), "--etcd-servers=http://127.0.0.1:2379", f"--secure-port={port}", "--bind-address=127.0.0.1",
        "--advertise-address=127.0.0.1", f"--tls-cert-file={pki / 'server.crt'}", f"--tls-private-key-file={pki / 'server.key'}",
        f"--client-ca-file={pki / 'ca.crt'}", "--service-account-issuer=https://kubernetes.default.svc.cluster.local",
        f"--service-account-key-file={pki / 'sa.pub'}", f"--service-account-signing-key-file={pki / 'sa.key'}",
        "--service-cluster-ip-range=10.43.0.0/16", "--authorization-mode=Node,RBAC", "--allow-privileged=true",
        "--profiling=false", f"--cert-dir={d / 'apiserver-certs'}",
        # Loopback-only server: the kubernetes Service endpoint reconciler rejects 127.0.0.1.
        "--endpoint-reconciler-type=none",
    ])
    admin = d / "admin.kubeconfig"
    _kubeconfig(admin, pki, "admin", port)
    _wait_ready(kubectl, admin, "/readyz", owners=("etcd", "kube-apiserver"))
    if controllers:
        kcm_kc = d / "kcm.kubeconfig"
        _kubeconfig(kcm_kc, pki, "kcm", port)
        kcm = install.resolve(cache, "kube-controller-manager", "")
        _spawn(d, "kube-controller-manager", [
            str(kcm), f"--kubeconfig={kcm_kc}", f"--authentication-kubeconfig={kcm_kc}", f"--authorization-kubeconfig={kcm_kc}",
            f"--service-account-private-key-file={pki / 'sa.key'}", f"--root-ca-file={pki / 'ca.crt'}",
            f"--cluster-signing-cert-file={pki / 'ca.crt'}", f"--cluster-signing-key-file={pki / 'ca.key'}",
            "--use-service-account-credentials=true", "--leader-elect=false", "--bind-address=127.0.0.1", "--secure-port=10257",
            "--controllers=*",
        ])
        # Ready once the namespace's default ServiceAccount appears.
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            _check_alive("etcd", "kube-apiserver", "kube-controller-manager")
            p = _probe([str(kubectl), f"--kubeconfig={admin}", "-n", "default", "get", "serviceaccount", "default"])
            if p.returncode == 0:
                break
            time.sleep(1)
        else:
            raise SystemExit("kube-controller-manager did not become ready")
    _check_alive("etcd", "kube-apiserver", "kube-controller-manager")
    return admin


def k3s_up(d: Path, cache: Path) -> Path:
    _require_sandbox()
    d = d.resolve()
    d.mkdir(parents=True, exist_ok=True)
    down(d)
    _require_ports_free([6443, 6444, 10250])
    _STARTED.clear()
    try:
        return _k3s_up(d, cache)
    except BaseException:
        print("k3s-up failed; rolling back", flush=True)
        rollback_started(d)
        down(d)
        raise


def _k3s_up(d: Path, cache: Path) -> Path:
    k3s = install.resolve(cache, "k3s", "")
    kubectl = install.resolve(cache, "kubectl", "1.37")
    kc = d / "k3s.kubeconfig"
    _spawn(d, "k3s", [str(k3s), "server", f"--data-dir={d / 'k3s-data'}", f"--write-kubeconfig={kc}", "--write-kubeconfig-mode=0600",
                      "--disable=traefik,servicelb,metrics-server,local-storage", "--node-name=skew-node"])
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline and not kc.exists():
        _check_alive("k3s")
        time.sleep(2)
    _wait_ready(kubectl, kc, "/readyz", timeout=240, owners=("k3s",))
    deadline = time.monotonic() + 240  # fresh budget for node readiness after the API is up
    while time.monotonic() < deadline:
        _check_alive("k3s")
        p = _probe([str(kubectl), f"--kubeconfig={kc}", "wait", "--for=condition=Ready", "node/skew-node", "--timeout=5s"])
        q = _probe([str(kubectl), f"--kubeconfig={kc}", "-n", "default", "get", "serviceaccount", "default"])
        if p.returncode == 0 and q.returncode == 0:
            return kc
        time.sleep(2)
    raise SystemExit("k3s node did not become Ready")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # A zombie still answers kill(0); treat it as gone.
    try:
        return Path(f"/proc/{pid}/stat").read_text().split(")")[-1].split()[0] != "Z"
    except OSError:
        return False


def read_pidfile(pf: Path) -> dict | None:
    try:
        rec = json.loads(pf.read_text())
    except (OSError, ValueError):
        return None  # legacy bare-pid files carry no identity: never trusted
    return rec if isinstance(rec, dict) and isinstance(rec.get("pid"), int) else None


def owns(rec: dict) -> bool:
    """The pid still names the process we started: same kernel start time, same
    argv[0], and it still leads its own process group (start_new_session)."""
    pid = rec["pid"]
    if _proc_start_time(pid) != rec.get("start_time") or rec.get("start_time") is None:
        return False
    if _proc_argv0(pid) != rec.get("argv0"):
        return False
    try:
        return os.getpgid(pid) == pid
    except ProcessLookupError:
        return False


def down(d: Path, grace: float = 30) -> None:
    """Stop in reverse start order and wait for each process group to exit
    (SIGKILL after `grace`), so ports are free for the next `up`. Only
    processes whose recorded identity still matches are signalled."""
    _require_sandbox("stop")
    d = Path(d)
    for name in ("k3s", "kube-controller-manager", "kube-apiserver", "etcd"):
        pf = d / f"{name}.pid"
        if not pf.is_file():
            continue  # absent (or not a regular file: never ours to remove)
        rec = read_pidfile(pf)
        if rec is None or not owns(rec):
            print(f"{name}: pid file {pf} does not match a process this harness started; not signalling anything", flush=True)
            pf.unlink()
            continue
        pid = rec["pid"]
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + grace
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.5)
        if _alive(pid) and owns(rec):
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        pf.unlink()
