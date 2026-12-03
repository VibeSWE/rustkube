"""Ephemeral upstream control used to validate the suites.

``up`` starts pinned ``etcd`` + ``kube-apiserver`` (+ ``kube-controller-manager``
unless ``--no-controllers``) on loopback with fresh certificates and writes an
admin kubeconfig. The admin identity mirrors K3s (``CN=system:admin,
O=system:masters``), authorization is ``Node,RBAC`` and the service CIDR is
K3s' ``10.43.0.0/16``, so transcripts are comparable with a K3s run.

``k3s-up`` starts a single-node K3s server (embedded containerd + kubelet) for
the pod-lifecycle groups. Both refuse to run unless ``SKEW_HARNESS_SANDBOX=1``
so they are never started on a workstation or the homelab by accident.
"""

from __future__ import annotations

import base64
import json
import os
import signal
import subprocess
import time
from pathlib import Path

from . import install


def _require_sandbox() -> None:
    if os.environ.get("SKEW_HARNESS_SANDBOX") != "1":
        raise SystemExit("refusing to start a control plane outside a throwaway sandbox (set SKEW_HARNESS_SANDBOX=1 inside gboat)")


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
    b64 = lambda p: base64.b64encode((pki / p).read_bytes()).decode()  # noqa: E731
    cfg = {
        "apiVersion": "v1", "kind": "Config", "current-context": "skew-control",
        "clusters": [{"name": "skew-control", "cluster": {"server": f"https://127.0.0.1:{port}", "certificate-authority-data": b64("ca.crt")}}],
        "users": [{"name": user, "user": {"client-certificate-data": b64(f"{user}.crt"), "client-key-data": b64(f"{user}.key")}}],
        "contexts": [{"name": "skew-control", "context": {"cluster": "skew-control", "user": user}}],
    }
    path.write_text(json.dumps(cfg, indent=2))
    path.chmod(0o600)


def _spawn(d: Path, name: str, cmd: list[str]) -> int:
    log = open(d / f"{name}.log", "w")
    p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    (d / f"{name}.pid").write_text(str(p.pid))
    return p.pid


def _wait_ready(kubectl: Path, kubeconfig: Path, path: str, timeout: float = 120) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        p = subprocess.run([str(kubectl), f"--kubeconfig={kubeconfig}", "get", "--raw", path], capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip() == "ok":
            return
        time.sleep(1)
    raise SystemExit(f"control plane not ready ({path}); see logs")


def up(d: Path, cache: Path, controllers: bool = True, port: int = 6443) -> Path:
    _require_sandbox()
    d = d.resolve()
    down(d)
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
    _wait_ready(kubectl, admin, "/readyz")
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
            p = subprocess.run([str(kubectl), f"--kubeconfig={admin}", "-n", "default", "get", "serviceaccount", "default"], capture_output=True)
            if p.returncode == 0:
                break
            time.sleep(1)
        else:
            raise SystemExit("kube-controller-manager did not become ready")
    return admin


def k3s_up(d: Path, cache: Path) -> Path:
    _require_sandbox()
    d = d.resolve()
    k3s = install.resolve(cache, "k3s", "")
    kubectl = install.resolve(cache, "kubectl", "1.37")
    kc = d / "k3s.kubeconfig"
    _spawn(d, "k3s", [str(k3s), "server", f"--data-dir={d / 'k3s-data'}", f"--write-kubeconfig={kc}", "--write-kubeconfig-mode=0600",
                      "--disable=traefik,servicelb,metrics-server,local-storage", "--node-name=skew-node"])
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline and not kc.exists():
        time.sleep(2)
    _wait_ready(kubectl, kc, "/readyz", timeout=240)
    while time.monotonic() < deadline:
        p = subprocess.run([str(kubectl), f"--kubeconfig={kc}", "wait", "--for=condition=Ready", "node/skew-node", "--timeout=5s"], capture_output=True)
        q = subprocess.run([str(kubectl), f"--kubeconfig={kc}", "-n", "default", "get", "serviceaccount", "default"], capture_output=True)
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


def down(d: Path, grace: float = 30) -> None:
    """Stop in reverse start order and wait for each process group to exit
    (SIGKILL after `grace`), so ports are free for the next `up`."""
    for name in ("k3s", "kube-controller-manager", "kube-apiserver", "etcd"):
        pf = d / f"{name}.pid"
        if not pf.exists():
            continue
        pid = int(pf.read_text())
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + grace
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.5)
        if _alive(pid):
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        pf.unlink()
