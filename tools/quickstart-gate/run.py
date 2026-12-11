#!/usr/bin/env python3
"""Quick-start gate: time from the README's commands to a Running pod with working cluster DNS.

Runs ON a fresh, disposable test VM as root (never on a host running K3s / containerd / etcd):

    sudo tools/quickstart-gate/run.py --rustkube ./rustkube --kubectl ./kubectl [--budget-secs 180]

What it does, exactly as a new user would:
  1. checks that README.md's quick-start block still says a bare `sudo rustkube server`
     (no extra flags), so the README and this gate cannot drift apart;
  2. starts `rustkube server` with NO flags and waits for its `next: export KUBECONFIG=…` line;
  3. waits for the Node to be Ready, runs a busybox pod that resolves
     `kubernetes.default.svc.cluster.local` through the cluster DNS, and waits for that;
  4. deletes the pod, sends SIGTERM and expects exit 0.
Prints one JSON summary line (timings in seconds); exit 0 pass, 1 fail, 77 skipped (not root).
The CNI plugins are expected from the distro package, as the README says (not installed here).
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import threading
import time

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
BEGIN = "<!-- quickstart:begin"
END = "<!-- quickstart:end"
SERVER_LINE = re.compile(r"^sudo\s+(?:\S*/)?rustkube\s+server\s*(?:#.*)?$")
NEXT_LINE = re.compile(r"^next: export KUBECONFIG=(\S+) && kubectl get nodes$")
DEFAULT_IMAGE = "registry.k8s.io/e2e-test-images/busybox:1.36.1-1"
DNS_OK = "QS-DNS-OK"
DATA_DIR = pathlib.Path("/var/lib/rustkube")
# Host guard: the gate refuses hosts that run (or ran) another Kubernetes.
FOREIGN_PATHS = ("/var/lib/rancher/k3s", "/etc/rancher/k3s", "/var/lib/etcd")
FOREIGN_COMMS = {"k3s-server", "k3s-agent", "k3s", "containerd", "etcd", "kubelet", "dockerd"}


def readme_commands(text: str) -> list[str]:
    """Shell lines inside the README's quick-start block (comments and blanks dropped)."""
    try:
        block = text.split(BEGIN, 1)[1].split(END, 1)[0]
    except IndexError:
        return []
    out = []
    for line in block.splitlines()[1:]:  # [0] is the rest of the begin-marker comment
        line = line.strip()
        if line and not line.startswith(("```", "#")):
            out.append(line)
    return out


def readme_problems(cmds: list[str]) -> list[str]:
    """Why the README quick start no longer matches what this gate runs."""
    if not cmds:
        return ["README.md has no quickstart block"]
    if not any(SERVER_LINE.match(c) for c in cmds):
        return [f"README quick start must contain a bare `sudo rustkube server`, found: {cmds}"]
    return []


def foreign_host(paths=FOREIGN_PATHS, proc: pathlib.Path = pathlib.Path("/proc")) -> list[str]:
    """Signs that this host runs another Kubernetes (the gate must never touch such a host)."""
    found = [p for p in paths if pathlib.Path(p).exists()]
    for comm in proc.glob("[0-9]*/comm"):
        try:
            name = comm.read_text().strip()
        except OSError:
            continue
        if name in FOREIGN_COMMS:
            found.append(f"process {name} (pid {comm.parent.name})")
    return found


def data_dir_is_fresh(d: pathlib.Path) -> bool:
    """Absent or empty. An empty directory (e.g. a freshly mounted state volume) holds no
    cluster state, so the README's bare `sudo rustkube server` starts a new cluster there."""
    return not d.exists() or (d.is_dir() and not any(d.iterdir()))


def reset_data_dir(d: pathlib.Path) -> None:
    """`--reset`: removes the directory's contents but keeps the directory itself, so a
    data dir that is a mount point (rmdir -> EBUSY) is cleared instead of failing."""
    if not d.is_dir() or d.is_symlink():
        subprocess.run(["rm", "-rf", "--one-file-system", str(d)], check=True)
        return
    for child in d.iterdir():
        subprocess.run(["rm", "-rf", "--one-file-system", str(child)], check=True)


def verdict(timings: dict[str, float], budget: float) -> tuple[bool, str]:
    """Pass when every phase finished and the total is within `budget` seconds."""
    for phase in ("server_ready", "node_ready", "pod_running", "dns_ok"):
        if phase not in timings:
            return False, f"phase {phase} never completed"
    total = timings["dns_ok"]
    if total > budget:
        return False, f"first pod with DNS took {total:.1f}s > budget {budget:.0f}s"
    return True, f"first pod with DNS in {total:.1f}s (budget {budget:.0f}s)"


def kubectl(kc: str, kubeconfig: str, *args: str, timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run([kc, "--kubeconfig", kubeconfig, *args], capture_output=True, text=True,
                          timeout=timeout, check=False)


def wait_for(pred, deadline: float, step: float = 0.5):
    """Calls `pred` until it returns a truthy value or `deadline` (monotonic) passes."""
    while time.monotonic() < deadline:
        v = pred()
        if v:
            return v
        time.sleep(step)
    return None


def node_ready(kc: str, kubeconfig: str) -> bool:
    r = kubectl(kc, kubeconfig, "get", "nodes", "-o", "json")
    if r.returncode != 0:
        return False
    items = json.loads(r.stdout).get("items", [])
    return bool(items) and all(
        any(c.get("type") == "Ready" and c.get("status") == "True"
            for c in n.get("status", {}).get("conditions", []))
        for n in items)


def pod_phase(kc: str, kubeconfig: str, name: str) -> str:
    r = kubectl(kc, kubeconfig, "get", "pod", name, "-o", "jsonpath={.status.phase}")
    return r.stdout.strip() if r.returncode == 0 else ""


# Run against the live server when the gate fails before DNS works (the server is
# stopped right after, so the workflow's own diagnostics step would be too late).
FAILURE_DUMP = (
    ("pods,endpointslices -A -o wide", ("get", "pods,endpointslices", "-A", "-o", "wide")),
    ("events -A", ("get", "events", "-A", "--sort-by=.lastTimestamp")),
    ("coredns logs", ("-n", "kube-system", "logs", "deployment/coredns", "--tail=100", "--all-containers")),
)


def dump_cluster(kc: str, kubeconfig: str, pod: str, out: pathlib.Path) -> None:
    """Writes the cluster state a DNS / pod failure needs to `out` (and stderr)."""
    cmds = [*FAILURE_DUMP, (f"pod {pod} logs", ("logs", pod)), (f"pod {pod}", ("describe", "pod", pod))]
    with out.open("w") as f:
        for title, args in cmds:
            try:
                r = kubectl(kc, kubeconfig, *args, timeout=20)
                body = r.stdout + r.stderr
            except subprocess.TimeoutExpired:
                body = "(timed out)\n"
            f.write(f"===== kubectl {title}\n{body}\n")
    sys.stderr.write(out.read_text())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rustkube", required=True, help="release rustkube binary")
    ap.add_argument("--kubectl", required=True, help="upstream kubectl binary")
    ap.add_argument("--budget-secs", type=float, default=180.0)
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    ap.add_argument("--work", default="/tmp/rk-quickstart-gate")
    ap.add_argument("--reset", action="store_true",
                    help=f"clear a non-empty {DATA_DIR} first (default: refuse a non-fresh host)")
    a = ap.parse_args()
    summary: dict = {"gate": "quickstart", "ok": False}

    def finish(ok: bool, msg: str, code: int | None = None) -> int:
        summary.update(ok=ok, message=msg)
        print(json.dumps(summary, sort_keys=True))
        return code if code is not None else (0 if ok else 1)

    problems = readme_problems(readme_commands((REPO / "README.md").read_text()))
    if problems:
        return finish(False, "; ".join(problems))
    if os.geteuid() != 0:
        return finish(False, "needs root (the README runs `sudo rustkube server`)", 77)
    foreign = foreign_host()
    if foreign:
        return finish(False, f"refusing a host with another Kubernetes: {foreign}")
    if not data_dir_is_fresh(DATA_DIR):
        if not a.reset:
            return finish(False, f"{DATA_DIR} is not empty: run on a fresh VM, or pass --reset to clear it")
        reset_data_dir(DATA_DIR)

    work = pathlib.Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    log = (work / "server.log").open("w")
    t0 = time.monotonic()
    timings: dict[str, float] = {}
    srv = subprocess.Popen([a.rustkube, "server"], stdout=subprocess.PIPE, stderr=log, text=True)
    kubeconfig = ""
    pod = "qs-dns"
    try:
        deadline = t0 + a.budget_secs * 2
        found: list[str] = []

        def pump():  # stdout reader thread: tees to the log and records the `next:` kubeconfig
            for line in srv.stdout:
                log.write(line)
                log.flush()
                m = NEXT_LINE.match(line.strip())
                if m and not found:
                    found.append(m.group(1))

        threading.Thread(target=pump, daemon=True).start()

        def saw_next():
            nonlocal kubeconfig
            if found:
                kubeconfig = found[0]
                return True
            if srv.poll() is not None:
                raise RuntimeError(f"server exited {srv.returncode} before ready (see {work}/server.log)")
            return False

        if not wait_for(saw_next, deadline, 0.1):
            return finish(False, "server never printed its `next:` line")
        timings["server_ready"] = time.monotonic() - t0
        if not wait_for(lambda: node_ready(a.kubectl, kubeconfig), deadline):
            return finish(False, "node never became Ready")
        timings["node_ready"] = time.monotonic() - t0
        script = (f"until nslookup kubernetes.default.svc.cluster.local; do sleep 1; done; "
                  f"echo {DNS_OK}; sleep 3600")
        r = kubectl(a.kubectl, kubeconfig, "run", pod, f"--image={a.image}", "--restart=Never",
                    "--", "sh", "-c", script)
        if r.returncode != 0:
            return finish(False, f"kubectl run failed: {r.stderr.strip()}")
        if not wait_for(lambda: pod_phase(a.kubectl, kubeconfig, pod) == "Running", deadline):
            return finish(False, f"pod never Running (phase {pod_phase(a.kubectl, kubeconfig, pod)!r})")
        timings["pod_running"] = time.monotonic() - t0
        if not wait_for(lambda: DNS_OK in kubectl(a.kubectl, kubeconfig, "logs", pod).stdout, deadline):
            return finish(False, "pod never resolved kubernetes.default through cluster DNS")
        timings["dns_ok"] = time.monotonic() - t0
        kubectl(a.kubectl, kubeconfig, "delete", "pod", pod, "--wait=true", timeout=120)
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        return finish(False, str(e))
    finally:
        summary["timings_secs"] = {k: round(v, 2) for k, v in timings.items()}
        if kubeconfig and "dns_ok" not in timings and srv.poll() is None:
            dump_cluster(a.kubectl, kubeconfig, pod, work / "cluster-state.txt")
        if srv.poll() is None:
            srv.send_signal(signal.SIGTERM)
            try:
                summary["server_exit"] = srv.wait(timeout=120)
            except subprocess.TimeoutExpired:
                srv.kill()
                summary["server_exit"] = "killed after 120s"
        log.close()
    if summary.get("server_exit") != 0:
        return finish(False, f"server did not stop cleanly: {summary.get('server_exit')}")
    ok, msg = verdict(timings, a.budget_secs)
    return finish(ok, msg)


if __name__ == "__main__":
    sys.exit(main())
