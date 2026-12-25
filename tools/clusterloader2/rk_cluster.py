#!/usr/bin/env python3
"""RustKube side of the clusterloader2 harness: one control plane plus N simulated nodes on loopback.

The control plane is ONE `rustkube server --ha-cluster --disable-agent` voter (the same single-voter
shape as the upstream baseline's one kind control plane with one etcd member). No WAL, fsync or
consistency flag is changed. The stock DNS add-on is disabled because a simulated runtime cannot
serve its network probes. Every simulated node is a real
`rustkube agent --fake-runtime` process (kubelet, node lease, status, pod lifecycle; only the
container runtime is in memory) that joins through TLS bootstrap with a bootstrap token, exactly as
tools/three-node-ha does with one agent. They are RustKube's answer to upstream kubemark hollow nodes.

    rk_cluster.py up      --bin-dir B --kubectl K --work W --nodes N   # leaves the cluster running
    rk_cluster.py down    --work W                                     # stops everything `up` started
    rk_cluster.py ceiling --bin-dir B --kubectl K --work W --step 25 --max-nodes 300 --report-out J

`up` writes W/kubeconfig (admin), W/scrape.json (Prometheus targets for cl2report.py prom-config),
W/state.json (pids) and W/cluster.json (join timings). `ceiling` adds agents step by step until a
step's agents are not all Ready within --ready-timeout, the runner's MemAvailable falls below
--min-avail-mib, or --max-nodes, and reports per step: Ready nodes, seconds to Ready, server and
agent RSS/CPU, a `GET nodes` latency and the host load. Exit 0 ok, 2 usage, 4 setup failure.
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import secrets
import selectors
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cl2report  # noqa: E402

TOKEN_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
NODE_PREFIX = "cl2-node-"
SERVER_NODE = "cl2-cp"
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


class SetupError(Exception):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise SetupError(msg)


def make_bootstrap_token(choice: Any = secrets.choice) -> str:
    """A fresh `<id>.<secret>` bootstrap token (`[a-z0-9]{6}.[a-z0-9]{16}`)."""
    tid = "".join(choice(TOKEN_ALPHABET) for _ in range(6))
    sec = "".join(choice(TOKEN_ALPHABET) for _ in range(16))
    return f"{tid}.{sec}"


def render_bootstrap_kubeconfig(server_url: str, ca_pem: bytes, token: str) -> str:
    check(re.fullmatch(r"[a-z0-9]{6}\.[a-z0-9]{16}", token) is not None, "invalid bootstrap token")
    check(b"BEGIN CERTIFICATE" in ca_pem, "CA bundle is not PEM")
    check("\n" not in server_url, "bad server URL")
    ca_b64 = base64.b64encode(ca_pem).decode()
    return (
        "apiVersion: v1\nkind: Config\nclusters:\n- name: rustkube\n  cluster:\n"
        f"    server: {server_url}\n    certificate-authority-data: {ca_b64}\n"
        "contexts:\n- name: bootstrap\n  context:\n    cluster: rustkube\n    user: tls-bootstrap\n"
        "current-context: bootstrap\nusers:\n- name: tls-bootstrap\n  user:\n"
        f"    token: {token}\n"
    )


def rewrite_kubeconfig_server(text: str, url: str) -> str:
    out, n = re.subn(r"(?m)^(\s*server:\s*).*$", lambda m: m.group(1) + url, text)
    check(n >= 1, "admin kubeconfig has no server: line")
    return out


def server_argv(binary: Path, api_port: int, raft_port: int, data_dir: Path, pki_dir: Path, token_file: Path) -> list[str]:
    """One voter with stock storage settings and only simulated workers."""
    return [
        str(binary), "server", "--ha-cluster", "--disable-agent", "--no-coredns",
        "--node-id", "1", "--node-name", SERVER_NODE,
        "--initial-cluster", f"1=127.0.0.1:{raft_port}",
        "--bind-addr", f"127.0.0.1:{api_port}",
        "--data-dir", str(data_dir), "--pki-dir", str(pki_dir),
        "--bootstrap-token-file", str(token_file),
    ]


def node_name(i: int) -> str:
    return f"{NODE_PREFIX}{i:04d}"


def agent_argv(binary: Path, i: int, data_dir: Path, bootstrap_kubeconfig: Path) -> list[str]:
    return [
        str(binary), "agent", "--bootstrap-kubeconfig", str(bootstrap_kubeconfig),
        "--node-name", node_name(i), "--node-ip", "127.0.0.1",
        "--data-dir", str(data_dir), "--fake-runtime",
    ]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def ready_nodes(nodes_json: dict[str, Any], prefix: str = NODE_PREFIX) -> tuple[int, int]:
    """(Ready, total) among nodes named `prefix*` in a NodeList."""
    total = ready = 0
    for n in nodes_json.get("items") or []:
        name = ((n or {}).get("metadata") or {}).get("name") or ""
        if not name.startswith(prefix):
            continue
        total += 1
        for c in ((n.get("status") or {}).get("conditions") or []):
            if c.get("type") == "Ready" and c.get("status") == "True":
                ready += 1
                break
    return ready, total


def process_start(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def proc_sample(pid: int) -> tuple[int, float] | None:
    """(RSS bytes, CPU seconds) of a live pid from /proc, or None."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        status = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return None
    fields = stat.rsplit(")", 1)[1].split()
    if fields[0] == "Z":
        return None
    cpu = (int(fields[11]) + int(fields[12])) / CLK_TCK
    m = re.search(r"^VmRSS:\s+(\d+)\s+kB", status, re.M)
    return (int(m.group(1)) * 1024 if m else 0), cpu


def mem_available_mib() -> int:
    m = re.search(r"^MemAvailable:\s+(\d+)\s+kB", Path("/proc/meminfo").read_text(), re.M)
    return int(m.group(1)) // 1024 if m else 0


class Cluster:
    def __init__(self, work: Path, binary: Path | None, kubectl: Path | None):
        self.work = work
        self.binary = binary
        self.kubectl = kubectl
        self.server_data_dir: Path | None = None
        self.state_path = work / "state.json"
        self.state: dict[str, Any] = {"server": None, "agents": {}}
        if self.state_path.exists():
            self.state = json.loads(self.state_path.read_text())

    def save(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=1))
        tmp.replace(self.state_path)

    def k(self, *args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(self.kubectl), "--kubeconfig", str(self.work / "kubeconfig"), *args],
                              capture_output=True, text=True, timeout=timeout, check=False)

    def spawn(self, argv: list[str], log: Path) -> int:
        with open(log, "ab") as lf:
            p = subprocess.Popen(argv, stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                 start_new_session=True)
        # Recheck the kernel start time at teardown. A stale work directory
        # must not signal a different process that has since reused this pid.
        self.state.setdefault("started", {})[str(p.pid)] = process_start(p.pid)
        return p.pid

    def start_server(self, ready_timeout: float) -> float:
        assert self.binary is not None
        w = self.work
        (w / "logs").mkdir(parents=True, exist_ok=True)
        token_file = w / "bootstrap-tokens"
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(f"# clusterloader2 harness\n{make_bootstrap_token()}\n")
        pki = subprocess.run([str(self.binary), "ha-pki", "--out", str(w / "pki"), "--voters", "1"],
                             capture_output=True, text=True, check=False)
        check(pki.returncode == 0, f"ha-pki failed: {pki.stderr.strip()[-400:]}")
        api, raft = free_port(), free_port()
        t0 = time.monotonic()
        data = self.server_data_dir or w / "server"
        pid = self.spawn(server_argv(self.binary, api, raft, data, w / "pki", token_file), w / "logs" / "server.log")
        self.state.update(server=pid, api_port=api, raft_port=raft, token_file=str(token_file))
        self.save()
        admin = data / "admin.kubeconfig"
        url = f"https://127.0.0.1:{api}"
        pki_dir = w / "pki"
        seconds = str(math.ceil(ready_timeout))
        ready = subprocess.run([
            "curl", "-fsS", "--retry-connrefused", "--retry", seconds,
            "--retry-delay", "1", "--retry-max-time", seconds, "--max-time", "5",
            "--cacert", pki_dir / "ca.crt", "--cert", pki_dir / "admin.crt",
            "--key", pki_dir / "admin.key", f"{url}/readyz",
        ], capture_output=True, text=True, timeout=ready_timeout + 6, check=False)
        check(ready.returncode == 0 and admin.exists() and proc_sample(pid) is not None,
              f"server not ready within {seconds}s (see logs/server.log): {ready.stderr[-300:]}")
        fd = os.open(w / "kubeconfig", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(rewrite_kubeconfig_server(admin.read_text(), url))
        return time.monotonic() - t0

    def write_scrape(self) -> None:
        """Prometheus targets: the API server's /metrics with the admin client certificate (the
        scheduler and controller-manager are in-process, so their metrics are on the same endpoint)."""
        r = self.k("config", "view", "--raw", "--flatten", "--minify", "-o", "json")
        check(r.returncode == 0, f"kubectl config view failed: {r.stderr.strip()}")
        try:
            files = cl2report.kubeconfig_certs(json.loads(r.stdout), self.work / "scrape-certs")
        except cl2report.UsageError as e:
            raise SetupError(str(e)) from e
        scrape = {"target": "rustkube", "jobs": [{
            "job": "apiserver", "scheme": "https", "targets": [f"127.0.0.1:{self.state['api_port']}"],
            "ca_file": files["ca_file"], "cert_file": files["cert_file"], "key_file": files["key_file"],
            "server_name": "127.0.0.1",
        }]}
        (self.work / "scrape.json").write_text(json.dumps(scrape, indent=1))

    def bootstrap_kubeconfig(self) -> Path:
        bk = self.work / "agent-bootstrap.kubeconfig"
        if not bk.exists():
            token = Path(self.state["token_file"]).read_text().split()[-1]
            fd = os.open(bk, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(render_bootstrap_kubeconfig(f"https://127.0.0.1:{self.state['api_port']}",
                                                    (self.work / "pki" / "ca.crt").read_bytes(), token))
        return bk

    def add_agents(self, first: int, count: int, batch: int, pause: float) -> None:
        assert self.binary is not None
        bk = self.bootstrap_kubeconfig()
        (self.work / "agents").mkdir(exist_ok=True)
        for i in range(first, first + count):
            pid = self.spawn(agent_argv(self.binary, i, self.work / "agents" / f"{i:04d}", bk),
                             self.work / "logs" / f"agent-{i:04d}.log")
            self.state["agents"][str(i)] = pid
            if (i - first + 1) % batch == 0:
                self.save()
                time.sleep(pause)
        self.save()

    def node_counts(self) -> tuple[int, int]:
        r = self.k("get", "nodes", "-o", "json", timeout=120)
        if r.returncode != 0:
            return 0, 0
        try:
            return ready_nodes(json.loads(r.stdout))
        except ValueError:
            return 0, 0

    def wait_ready(self, want: int, timeout: float, first: int = 0) -> tuple[bool, float, int]:
        t0 = time.monotonic()
        names = [f"node/{node_name(i)}" for i in range(first, want)]
        # Wait for the new batch, then verify the entire cluster in one list. `kubectl wait` also exits
        # early on an error, so go on until every node is Ready or the timeout has really passed.
        while True:
            left = timeout - (time.monotonic() - t0)
            try:
                r = self.k("wait", "--for=create", "--for=condition=Ready",
                           f"--timeout={max(1, math.ceil(left))}s", *names, timeout=max(1.0, left) + 5)
                error = r.stderr.strip() if r.returncode != 0 else ""
            except subprocess.TimeoutExpired:
                error = "kubectl wait did not exit in time"
            ready, _ = self.node_counts()
            secs = time.monotonic() - t0
            if ready >= want or secs >= timeout:
                return ready >= want, secs, ready
            print(f"kubectl wait ended after {secs:.1f}s with {ready}/{want} nodes Ready, waiting on: "
                  f"{error[-600:] or 'no error'}", file=sys.stderr, flush=True)
            time.sleep(1)

    def usage(self) -> dict[str, Any]:
        srv = proc_sample(int(self.state["server"])) if self.state.get("server") else None
        agents = [proc_sample(int(p)) for p in self.state["agents"].values()]
        live = [a for a in agents if a is not None]
        return {
            "server_rss_mib": round(srv[0] / 2**20, 1) if srv else None,
            "server_cpu_s": round(srv[1], 1) if srv else None,
            "agents_alive": len(live), "agents_started": len(agents),
            "agents_rss_mib_total": round(sum(a[0] for a in live) / 2**20, 1),
            "agent_rss_mib_max": round(max((a[0] for a in live), default=0) / 2**20, 1),
            "agents_cpu_s_total": round(sum(a[1] for a in live), 1),
            "mem_available_mib": mem_available_mib(),
            "loadavg_1m": float(Path("/proc/loadavg").read_text().split()[0]),
        }

    def list_nodes_latency(self) -> float:
        t0 = time.monotonic()
        result = self.k("get", "nodes", "-o", "name", timeout=120)
        check(result.returncode == 0, "GET nodes failed while measuring latency")
        return round(time.monotonic() - t0, 3)

    def down(self, grace: float = 20) -> dict[str, int]:
        pids = [int(p) for p in self.state.get("agents", {}).values()]
        if self.state.get("server"):
            pids.append(int(self.state["server"]))
        started = self.state.get("started", {})
        with selectors.DefaultSelector() as live:
            try:
                for pid in pids:
                    try:
                        fd = os.pidfd_open(pid)
                    except ProcessLookupError:
                        continue
                    if not started.get(str(pid)) or process_start(pid) != started[str(pid)]:
                        os.close(fd)
                        continue
                    live.register(fd, selectors.EVENT_READ)
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    for fd in live.get_map():
                        try:
                            signal.pidfd_send_signal(fd, sig)
                        except ProcessLookupError:
                            pass
                    deadline = time.monotonic() + grace
                    while live.get_map():
                        exited = live.select(max(0, deadline - time.monotonic()))
                        if not exited:
                            break
                        for key, _ in exited:
                            live.unregister(key.fd)
                            os.close(key.fd)
                left = len(live.get_map())
            finally:
                for fd in live.get_map():
                    os.close(fd)
        if not left:
            self.state_path.unlink(missing_ok=True)
        return {"stopped": len(pids) - left, "left": left}


def cmd_up(a: argparse.Namespace) -> int:
    a.work.mkdir(parents=True, exist_ok=True)
    c = Cluster(a.work, a.bin_dir / "rustkube", a.kubectl)
    c.server_data_dir = a.server_data_dir.resolve() if a.server_data_dir else None
    server_s = c.start_server(a.ready_timeout)
    c.write_scrape()
    t0 = time.monotonic()
    c.add_agents(0, a.nodes, a.batch, a.batch_pause)
    ok, secs, ready = c.wait_ready(a.nodes, a.ready_timeout)
    info = {"server_ready_s": round(server_s, 1), "nodes_wanted": a.nodes, "nodes_ready": ready,
            "runtime": "fake", "coredns": False,
            "nodes_ready_s": round(time.monotonic() - t0, 1), "usage_at_ready": c.usage()}
    (a.work / "cluster.json").write_text(json.dumps(info, indent=1))
    print(json.dumps(info))
    if not ok:
        print(f"only {ready}/{a.nodes} nodes Ready after {secs:.0f}s", file=sys.stderr)
        return 4
    return 0


def cmd_down(a: argparse.Namespace) -> int:
    report = Cluster(a.work, None, None).down()
    print(json.dumps(report))
    return 4 if report["left"] else 0


def cmd_ceiling(a: argparse.Namespace) -> int:
    a.work.mkdir(parents=True, exist_ok=True)
    c = Cluster(a.work, a.bin_dir / "rustkube", a.kubectl)
    c.server_data_dir = a.server_data_dir.resolve() if a.server_data_dir else None
    report: dict[str, Any] = {"step": a.step, "max_nodes": a.max_nodes, "ready_timeout_s": a.ready_timeout,
                              "min_avail_mib": a.min_avail_mib, "steps": [], "stop_reason": None}
    try:
        report["server_ready_s"] = round(c.start_server(a.ready_timeout), 1)
        n = 0
        while n < a.max_nodes:
            add = min(a.step, a.max_nodes - n)
            before = c.usage()
            t0 = time.monotonic()
            c.add_agents(n, add, a.batch, a.batch_pause)
            n += add
            ok, secs, ready = c.wait_ready(n, a.ready_timeout, first=n - add)
            time.sleep(a.settle)
            after = c.usage()
            wall = time.monotonic() - t0
            row = {"nodes": n, "ready": ready, "all_ready": ok, "ready_s": round(secs, 1),
                   "get_nodes_s": c.list_nodes_latency(),
                   "server_cpu_pct": round(100 * ((after["server_cpu_s"] or 0) - (before["server_cpu_s"] or 0)) / wall, 1),
                   **after}
            report["steps"].append(row)
            print(json.dumps(row), flush=True)
            if not ok:
                report["stop_reason"] = f"{n - ready} of {n} nodes not Ready within {a.ready_timeout}s"
                break
            if after["agents_alive"] < n:
                report["stop_reason"] = f"{n - after['agents_alive']} agent processes exited"
                break
            if after["mem_available_mib"] < a.min_avail_mib:
                report["stop_reason"] = f"MemAvailable {after['mem_available_mib']} MiB < {a.min_avail_mib}"
                break
        report["stop_reason"] = report["stop_reason"] or f"reached --max-nodes {a.max_nodes}"
        good = [s["nodes"] for s in report["steps"] if s["all_ready"]]
        report["ceiling_nodes"] = max(good, default=0)
    except SetupError as e:
        report["error"] = str(e)
    finally:
        report["down"] = c.down()
        if a.report_out:
            a.report_out.write_text(json.dumps(report, indent=1))
    print(json.dumps({k: report.get(k) for k in ("ceiling_nodes", "stop_reason", "error")}))
    return 4 if report.get("error") else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("up", "ceiling"):
        p = sub.add_parser(name)
        p.add_argument("--bin-dir", type=Path, required=True)
        p.add_argument("--kubectl", type=Path, required=True)
        p.add_argument("--work", type=Path, required=True)
        p.add_argument("--ready-timeout", type=float, default=600)
        p.add_argument("--batch", type=int, default=10, help="agents started back to back")
        p.add_argument("--batch-pause", type=float, default=1.0)
        p.add_argument("--server-data-dir", type=Path,
                       help="server --data-dir (default WORK/server), e.g. another disk for an A/B; the server refuses tmpfs")
        if name == "up":
            p.add_argument("--nodes", type=int, required=True)
        else:
            p.add_argument("--step", type=int, default=25)
            p.add_argument("--max-nodes", type=int, default=300)
            p.add_argument("--min-avail-mib", type=int, default=1500)
            p.add_argument("--settle", type=float, default=20, help="seconds after Ready before sampling")
            p.add_argument("--report-out", type=Path)
    p = sub.add_parser("down")
    p.add_argument("--work", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.cmd in ("up", "ceiling"):
        if not math.isfinite(a.ready_timeout) or a.ready_timeout <= 0 or a.batch <= 0 or not math.isfinite(a.batch_pause) or a.batch_pause < 0:
            ap.error("require positive --ready-timeout, --batch and non-negative --batch-pause")
        if a.cmd == "ceiling" and (a.step <= 0 or a.max_nodes <= 0 or not math.isfinite(a.settle) or a.settle < 0):
            ap.error("require positive --step, --max-nodes and non-negative --settle")
        if not (a.bin_dir / "rustkube").is_file():
            print(f"no rustkube binary in {a.bin_dir}", file=sys.stderr)
            return 2
        a.work = a.work.resolve()
    if a.cmd == "up" and not 1 <= a.nodes <= 2000:
        print("--nodes must be 1..2000", file=sys.stderr)
        return 2
    try:
        return {"up": cmd_up, "down": cmd_down, "ceiling": cmd_ceiling}[a.cmd](a)
    except (SetupError, OSError, subprocess.TimeoutExpired) as e:
        print(f"setup failed: {e}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
