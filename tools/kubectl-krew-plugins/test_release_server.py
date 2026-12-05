#!/usr/bin/env python3
"""Release-binary stage of `test-kubectl-krew-plugins`: `kubectl logs`, `kubectl logs -f`
and the log-following krew plugin `stern` against the SHIPPED `rustkube server
--single-node` binary, through the normal path
`kubectl -> apiserver (pods/log) -> kubelet endpoint (/containerLogs) -> LogFollower`.

Two modes share every check on what `kubectl` and `stern` print:

  * sandbox (default, unprivileged): `--fake-runtime`. The node has no real container,
    so the container's stdout is this gate: every line goes through `crilog_writer`,
    i.e. the runtime's own `rustkube_rt::crilog::CriLog` (naming, rotation, pruning), into
    the log path the kubelet gave the container. A container restart is a real one made
    by the kubelet: the pods carry a TCP liveness probe on a loopback port this gate
    listens on, and closing the listener makes the kubelet restart them.
  * real containers (`--node-local` as root, or `--ssh-host <host>` which stages this
    gate there and runs `--node-local` under sudo): `--spawn-runtime` with busybox
    containers that print numbered lines until the runtime has rotated their log
    (10 MiB) and then exit, so the kubelet restarts them.

What must hold (both modes):
  1. Discovery lists `pods/log`, and the Node publishes the kubelet port that is bound.
  2. `kubectl logs`, `--tail`, `--previous` return the container's lines.
  3. `kubectl logs -f` running across at least one log rotation prints every line of
     the attempt exactly once and in order, and ends cleanly (rc 0) when the container
     is restarted; a new `kubectl logs -f` follows the restarted attempt.
  4. `stern` running across the rotations and the restart prints, per container stream,
     every line exactly once and in order; `stern --no-follow` an ordered tail of it.

`--self-test` runs the pure checks (also run before every stage): a lost, duplicated or
reordered line MUST be reported.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_krew_plugins as kp  # noqa: E402
from test_krew_plugins import expect, expect_ok  # noqa: E402

NODE_NAME = "krew-release-node"
NS = "krew-release"
CONTAINER = "app"
STARTUP_TIMEOUT_S = 90.0
SANDBOX_BINS = ("rustkube", "examples/crilog_writer")
NODE_BINS = ("rustkube", "rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
# sandbox: small files so a short run crosses many rotations; nothing is pruned mid-test.
SANDBOX_MAX_LOG_BYTES = 4096
SANDBOX_MAX_LOG_FILES = 4096
# real containers: the runtime rotates at its default 10 MiB; one attempt writes ~21 MiB.
REAL_BURSTS = 60
REAL_LINES_PER_BURST = 1500
REAL_LINES = REAL_BURSTS * REAL_LINES_PER_BURST
REAL_ROTATE_BYTES = 10 * 1024 * 1024


def log(msg: str) -> None:
    print(f"==> [test-kubectl-krew-plugins/release] {msg}", file=sys.stderr, flush=True)


def lines_of(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln]


def seq_line(run: str, seq: int) -> str:
    return f"run={run} seq={seq:07d} {'x' * 60}"


def sequence_errors(got: list[str], want: list[str], what: str) -> list[str]:
    """`got` must be exactly `want`: complete, in order, nothing twice."""
    if got == want:
        return []
    at = next((i for i, (g, w) in enumerate(zip(got, want)) if g != w), min(len(got), len(want)))
    kind = "reordered" if sorted(got) == sorted(want) else "lost/duplicated/foreign"
    return [
        f"{what}: {kind} lines, first difference at line {at}: got {got[at:at + 2]!r} "
        f"want {want[at:at + 2]!r} ({len(got)} got, {len(want)} want)"
    ]


def tail_errors(got: list[str], want: list[str], what: str) -> list[str]:
    """`got` must be a non-empty ordered tail of `want` (what a reader that starts at the
    current log file, after earlier files were rotated away, can still see)."""
    if got and got == want[-len(got):]:
        return []
    return [f"{what}: not an ordered tail of the {len(want)} written lines: {len(got)} got, last {got[-2:]!r}"]


def runs_of(lines: list[str]) -> list[tuple[str, int, int]]:
    """Parse `run=<id> seq=<n> ...` lines into `(run, first_seq, last_seq)` per run, in
    order of appearance. Raises when a line is malformed, a run reappears, or the
    sequence inside a run is not consecutive (a lost, duplicated or reordered line)."""
    out: list[tuple[str, int, int]] = []
    for i, ln in enumerate(lines):
        parts = ln.split(" ")
        expect(
            len(parts) >= 2 and parts[0].startswith("run=") and parts[1].startswith("seq=") and parts[1][4:].isdigit(),
            f"line {i} is not a numbered line: {ln[:80]!r}",
        )
        run, seq = parts[0][4:], int(parts[1][4:])
        if out and out[-1][0] == run:
            expect(seq == out[-1][2] + 1, f"line {i}: run {run} jumps from seq {out[-1][2]} to {seq}")
            out[-1] = (run, out[-1][1], seq)
        else:
            expect(all(r != run for r, _, _ in out), f"line {i}: run {run} reappears after another run")
            out.append((run, seq, seq))
    return out


def self_test() -> int:
    want = [seq_line("a", i) for i in range(6)]
    expect(not sequence_errors(list(want), want, "same"), "identical output rejected")
    seeded = {
        "swapped": [want[0], want[2], want[1], *want[3:]],
        "lost": want[:3] + want[4:],
        "duplicated": want[:3] + want[2:],
        "truncated": want[:5],
        "foreign": [*want, "noise"],
    }
    for what, got in seeded.items():
        expect(sequence_errors(got, want, what), f"sequence check accepted {what} lines")
    expect("reordered" in sequence_errors(seeded["swapped"], want, "s")[0], "swap not reported as reordered")
    expect(not tail_errors(want[2:], want, "tail"), "ordered tail rejected")
    for what, got in {"empty": [], "gap": [want[2], want[4], want[5]], "swapped": [want[5], want[4]]}.items():
        expect(tail_errors(got, want, what), f"tail check accepted {what}")
    two = want + [seq_line("b", i) for i in range(3)]
    expect(runs_of(two) == [("a", 0, 5), ("b", 0, 2)], repr(runs_of(two)))
    for what, got in {
        "swapped": seeded["swapped"],
        "lost": seeded["lost"],
        "duplicated": seeded["duplicated"],
        "foreign": seeded["foreign"],
        "run reappears": [*two, want[5]],
    }.items():
        try:
            runs_of(got)
        except AssertionError:
            continue
        raise AssertionError(f"runs_of accepted {what} lines")
    # stern's per-stream comparison (shared with the harness gate) rejects reordered lines.
    kp._self_test_stern_order()
    print("test-kubectl-krew-plugins/release: self-test OK", flush=True)
    return 0


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ReleaseServer:
    """The shipped `rustkube server --single-node` binary as a child process."""

    def __init__(self, rustkube: Path, workdir: Path, extra: list[str], node_ip: str) -> None:
        self.data_dir = workdir / "data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.log_root = self.data_dir / "logs"
        self.kubelet_log_dir = self.log_root
        self.server_log = workdir / "server.log"
        self.api_port = free_port()
        self.cmd = [
            str(rustkube),
            "server",
            "--single-node",
            *extra,
            "--data-dir",
            str(self.data_dir),
            "--bind-addr",
            f"{'127.0.0.1' if node_ip == '127.0.0.1' else '0.0.0.0'}:{self.api_port}",
            "--advertise-host",
            "127.0.0.1",
            "--metrics-bind-addr",
            f"127.0.0.1:{free_port()}",
            "--node-name",
            NODE_NAME,
            "--node-ip",
            node_ip,
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ]
        self.proc: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> ReleaseServer:
        with open(self.server_log, "wb") as out, kp.defer_signals():
            self.proc = subprocess.Popen(
                self.cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True
            )
            kp.register_child(self.proc, pgid=self.proc.pid)
        return self

    def tail(self) -> str:
        return self.server_log.read_text(encoding="utf-8", errors="replace")[-3000:]

    def __exit__(self, *exc) -> None:
        p = self.proc
        if p is None:
            return
        with kp.defer_signals():
            try:
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
                    try:
                        p.wait(timeout=45)
                    except subprocess.TimeoutExpired:
                        kp.kill_process_group(p, signal.SIGKILL)
                        p.wait(timeout=10)
            finally:
                kp.unregister_child(p)
                self.proc = None


class LogWriter:
    """One container attempt's stdout in sandbox mode, written by `crilog_writer`."""

    def __init__(self, writer_bin: Path, log_root: Path, path: Path) -> None:
        self.path = path
        self.rotations = 0
        self.proc = subprocess.Popen(
            [str(writer_bin), str(log_root), str(path), str(SANDBOX_MAX_LOG_BYTES), str(SANDBOX_MAX_LOG_FILES)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def write(self, msgs: list[str]) -> None:
        for m in msgs:
            self.proc.stdin.write(m + "\n")
            self.proc.stdin.flush()
            ack = self.proc.stdout.readline()
            expect(ack.strip().isdigit(), f"crilog_writer for {self.path} stopped (rc={self.proc.poll()})")
            self.rotations = int(ack)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)


class Stage(kp.Gate):
    """Checks shared by both modes; `self.server` is a `ReleaseServer`."""

    def wait_ready(self) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT_S
        while True:
            p = self.server.proc
            expect(p is not None and p.poll() is None, f"rustkube server exited early:\n{self.server.tail()}")
            if self.server.kubeconfig.is_file() and self.server.kubeconfig.stat().st_size:
                res = self.kubectl("get", "--raw", "/readyz", timeout=10)
                if res.returncode == 0 and res.stdout.strip() == "ok":
                    return
            expect(time.monotonic() < deadline, f"server not ready after {STARTUP_TIMEOUT_S}s:\n{self.server.tail()}")
            time.sleep(0.25)

    def pod(self, name: str) -> dict:
        return self.get_json("pod", name, "-n", NS)

    def app_status(self, name: str) -> dict:
        for cs in self.pod(name).get("status", {}).get("containerStatuses", []):
            if cs["name"] == CONTAINER:
                return cs
        return {}

    def wait_for(self, desc: str, fn, timeout: float = 60.0):
        deadline = time.monotonic() + timeout
        while True:
            got = fn()
            if got:
                return got
            expect(time.monotonic() < deadline, f"timed out after {timeout:.0f}s waiting for {desc}:\n{self.server.tail()}")
            time.sleep(0.2)

    def wait_running(self, name: str, restarts: int = 0) -> dict:
        def running():
            cs = self.app_status(name)
            return cs if "running" in cs.get("state", {}) and cs.get("restartCount", 0) >= restarts else None

        return self.wait_for(f"{name}/{CONTAINER} running with restartCount >= {restarts}", running)

    def test_discovery(self) -> str:
        names = [r["name"] for r in json.loads(self.ok("get", "--raw", "/api/v1"))["resources"]]
        expect("pods/log" in names, f"pods/log is not in /api/v1 discovery: {sorted(n for n in names if '/' in n)}")
        node = self.get_json("node", NODE_NAME)
        port = node["status"]["daemonEndpoints"]["kubeletEndpoint"]["Port"]
        ip = next(a["address"] for a in node["status"]["addresses"] if a["type"] == "InternalIP")
        with socket.create_connection((ip, port), timeout=5):
            pass
        others = sorted(n for n in ("pods/exec", "pods/attach", "pods/portforward", "pods/proxy") if n in names)
        return f"pods/log in discovery; kubelet endpoint {ip}:{port} accepts connections; also advertised: {others or 'none'}"

    def logs(self, *args: str) -> list[str]:
        res = self.kubectl("logs", *args, "-n", NS, timeout=120)
        expect_ok(res, "kubectl logs " + " ".join(args))
        return lines_of(res.stdout)

    def stern_no_follow(self, want_by_pod: dict[str, list[str]]) -> None:
        res = self.kubectl("stern", "deployment/chatty", "-n", NS, "--color", "never", "--no-follow", timeout=180)
        expect_ok(res, "stern --no-follow")
        streams = kp.stern_streams(lines_of(res.stdout))
        expect(set(streams) == {(p, CONTAINER) for p in want_by_pod}, f"stern --no-follow streams {sorted(streams)}")
        for pod, want in want_by_pod.items():
            errs = tail_errors(streams[(pod, CONTAINER)], want, f"stern --no-follow {pod}")
            expect(not errs, errs)


class SandboxStage(Stage):
    """`--fake-runtime`: this gate is the containers' stdout (through `crilog_writer`)."""

    def __init__(self, *args, writer_bin: Path, **kw) -> None:
        super().__init__(*args, **kw)
        self.writer_bin = writer_bin
        self.writers: dict[tuple[str, int], LogWriter] = {}
        self.written: dict[tuple[str, int], list[str]] = {}
        self.probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.probe.bind(("127.0.0.1", 0))
        self.probe.listen(64)
        self.probe_port = self.probe.getsockname()[1]

    def close(self) -> None:
        for w in self.writers.values():
            w.close()
        self.probe.close()

    def emit(self, pod: dict, attempt: int, count: int) -> None:
        name = pod["metadata"]["name"]
        key = (name, attempt)
        if key not in self.writers:
            self.writers[key] = LogWriter(self.writer_bin, self.server.log_root, self.log_file(pod, CONTAINER, attempt))
            self.written[key] = []
        start = len(self.written[key])
        msgs = [seq_line(f"{name[-5:]}-{attempt}", start + i) for i in range(count)]
        self.writers[key].write(msgs)
        self.written[key].extend(msgs)

    def stern_want(self, pods: list[dict]) -> list[str]:
        return [
            f"{name} {CONTAINER} {m}"
            for name in (p["metadata"]["name"] for p in pods)
            for (n, _), msgs in sorted(self.written.items())
            if n == name
            for m in msgs
        ]

    def test_logs(self) -> str:
        self.ensure_ns(NS)
        dep = self.deployment(NS, "chatty", 2)
        spec = dep["spec"]["template"]["spec"]
        del spec["nodeName"]  # the scheduler places the pods on the single node
        spec["containers"][0]["livenessProbe"] = {
            "tcpSocket": {"host": "127.0.0.1", "port": self.probe_port},
            "initialDelaySeconds": 8,
            "periodSeconds": 1,
            "timeoutSeconds": 1,
            "failureThreshold": 1,
        }
        self.ok("create", "-f", "-", stdin=dep)
        pods = self.wait_pods(NS, "app=chatty", 2, timeout=60)
        a, b = pods
        an, bn = a["metadata"]["name"], b["metadata"]["name"]
        for p in pods:
            self.wait_running(p["metadata"]["name"])
            self.emit(p, 0, 5)
        expect(self.logs(an) == self.written[(an, 0)], "kubectl logs of the first lines")
        expect(self.logs(an, "--tail=2") == self.written[(an, 0)][-2:], "kubectl logs --tail=2")

        def stern_all():
            return lambda t: not kp.stern_order_mismatches(lines_of(t), self.stern_want(pods))

        with self.bg("stern", "stern", "deployment/chatty", "-n", NS, "--color", "never") as stern, self.bg(
            "logs-f", "logs", "-f", an, "-n", NS
        ) as follow:
            stern.wait_for(stern_all(), desc="stern: first lines of both pods", timeout=60)
            follow.wait_for(lambda t: lines_of(t) == self.written[(an, 0)], desc="logs -f: first lines")

            # Rotations during the active follow (bursts, so files rotate under the readers).
            for _ in range(12):
                self.emit(a, 0, 40)
                self.emit(b, 0, 25)
                time.sleep(0.05)
            rotations_a, rotations_b = self.writers[(an, 0)].rotations, self.writers[(bn, 0)].rotations
            expect(rotations_a >= 5 and rotations_b >= 3, f"too few rotations: {rotations_a}, {rotations_b}")
            follow.wait_for(lambda t: len(lines_of(t)) >= len(self.written[(an, 0)]), desc="logs -f: lines across rotations")
            stern.wait_for(stern_all(), desc="stern: lines across rotations", timeout=60)

            # Container restart by the kubelet (liveness failure) during the active follow.
            self.emit(a, 0, 3)
            self.emit(b, 0, 3)
            self.probe.close()
            for p in pods:
                self.wait_running(p["metadata"]["name"], restarts=1)
            self.probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.probe.bind(("127.0.0.1", self.probe_port))
            self.probe.listen(64)
            attempts = {n: self.app_status(n)["restartCount"] for n in (an, bn)}
            expect(all(v >= 1 for v in attempts.values()), f"restart counts {attempts}")

            rc = follow.wait_exit(30)
            expect(rc == 0, f"kubectl logs -f did not end cleanly on restart: rc={rc} stderr={follow.stderr()!r}")
            errs = sequence_errors(lines_of(follow.stdout()), self.written[(an, 0)], "kubectl logs -f across rotations + restart")
            expect(not errs, errs)

            # The restarted attempts log; a few lines first so stern's new tail starts on them.
            self.emit(a, attempts[an], 4)
            self.emit(b, attempts[bn], 4)
            stern.wait_for(stern_all(), desc="stern: first lines after the restart", timeout=60)
            with self.bg("logs-f-restarted", "logs", "-f", an, "-n", NS) as follow2:
                follow2.wait_for(lambda t: lines_of(t) == self.written[(an, attempts[an])], desc="logs -f: restarted attempt")
                for _ in range(6):
                    self.emit(a, attempts[an], 40)
                    self.emit(b, attempts[bn], 10)
                    time.sleep(0.05)
                expect(self.writers[(an, attempts[an])].rotations >= 3, "restarted attempt did not rotate")
                follow2.wait_for(
                    lambda t: len(lines_of(t)) >= len(self.written[(an, attempts[an])]), desc="logs -f: restarted attempt across rotations"
                )
                errs = sequence_errors(lines_of(follow2.stdout()), self.written[(an, attempts[an])], "kubectl logs -f of the restarted attempt")
                expect(not errs, errs)
            stern.wait_for(stern_all(), desc="stern: all lines", timeout=60)
            time.sleep(1.0)
            stern_lines = lines_of(stern.stdout())

        errs = kp.stern_order_mismatches(stern_lines, self.stern_want(pods))
        expect(not errs, "stern across rotations + restart:\n" + "\n".join(errs))
        errs = tail_errors(self.logs(an, "--previous"), self.written[(an, 0)], "kubectl logs --previous")
        expect(not errs, errs)
        errs = tail_errors(self.logs(an), self.written[(an, attempts[an])], "kubectl logs after the restart")
        expect(not errs, errs)
        self.stern_no_follow({n: self.written[(n, attempts[n])] for n in (an, bn)})
        total = sum(len(v) for v in self.written.values())
        return (
            f"{total} lines, {sum(w.rotations for w in self.writers.values())} rotations by the runtime's rotation code, "
            f"kubelet-made restarts {attempts}: kubectl logs -f ({len(self.written[(an, 0)])} + "
            f"{len(self.written[(an, attempts[an])])} lines) and stern ({len(stern_lines)} lines) complete, in order, no duplicates"
        )

    def run_all(self) -> bool:
        self.check("discovery", self.test_discovery)
        self.check("logs-follow-rotation-restart", self.test_logs)
        return self.failed == 0


class NodeStage(Stage):
    """`--spawn-runtime`: real busybox containers write, the runtime rotates, the kubelet
    restarts the container when it exits."""

    def __init__(self, *args, image: str, **kw) -> None:
        super().__init__(*args, **kw)
        self.image = image

    def rotated(self, pod: dict, attempt: int) -> list[str]:
        d = self.log_file(pod, CONTAINER, attempt).parent
        return sorted(p.name for p in d.iterdir() if p.name.startswith(f"{attempt}.log."))

    def test_logs(self) -> str:
        self.ensure_ns(NS)
        script = (
            "read up _ < /proc/uptime; i=0; "
            f"while [ $i -lt {REAL_BURSTS} ]; do "
            f'/bin/busybox awk -v r="$up" -v b=$i -v n={REAL_LINES_PER_BURST} '
            "'BEGIN { for (j = 0; j < n; j++) printf \"run=%s seq=%07d %0160d\\n\", r, b * n + j, 0 }'; "
            "i=$((i + 1)); /bin/busybox sleep 0.25; done; exit 3"
        )
        dep = self.deployment(NS, "chatty", 1)
        spec = dep["spec"]["template"]["spec"]
        del spec["nodeName"]
        spec["containers"][0].update(
            {"image": self.image, "imagePullPolicy": "IfNotPresent", "command": ["/bin/sh", "-c"], "args": [script]}
        )
        self.ok("create", "-f", "-", stdin=dep)
        pod = self.wait_pods(NS, "app=chatty", 1, timeout=120)[0]
        name = pod["metadata"]["name"]
        self.wait_running(name)
        with self.bg("stern", "stern", "deployment/chatty", "-n", NS, "--color", "never") as stern, self.bg(
            "logs-f", "logs", "-f", name, "-n", NS
        ) as follow:
            # Attempt 0 writes ~21 MiB (two rotations at 10 MiB), exits 3, and is restarted.
            rc = follow.wait_exit(300)
            expect(rc == 0, f"kubectl logs -f did not end cleanly on restart: rc={rc} stderr={follow.stderr()[-800:]!r}")
            first = runs_of(lines_of(follow.stdout()))
            expect(
                len(first) == 1 and first[0][1] == 0 and first[0][2] == REAL_LINES - 1,
                f"kubectl logs -f across rotation + exit: runs {first} (want one run, seq 0..{REAL_LINES - 1})",
            )
            rotated0 = self.rotated(pod, 0)
            expect(rotated0, "attempt 0 was never rotated by the runtime")
            self.wait_running(name, restarts=1)
            with self.bg("logs-f-restarted", "logs", "-f", name, "-n", NS) as follow2:
                self.wait_running(name, restarts=2)
                rc2 = follow2.wait_exit(120)
                expect(rc2 == 0, f"second kubectl logs -f rc={rc2} stderr={follow2.stderr()[-800:]!r}")
                second = runs_of(lines_of(follow2.stdout()))
                expect(
                    len(second) == 1 and second[0][0] != first[0][0] and second[0][2] == REAL_LINES - 1,
                    f"kubectl logs -f of the restarted attempt: runs {second}",
                )
            stern.wait_for(
                lambda t: f"run={second[0][0]} seq={REAL_LINES - 1:07d}" in t, desc="stern: last line of attempt 1", timeout=120
            )
            time.sleep(1.0)
            streams = kp.stern_streams(lines_of(stern.stdout()))
        expect(set(streams) == {(name, CONTAINER)}, f"stern streams {sorted(streams)}")
        seen = runs_of(streams[(name, CONTAINER)])
        # stern attaches per container: each attempt it attached to is one gap-free,
        # in-order run that ends with the attempt's last line (runs_of raised otherwise).
        expect(len(seen) >= 2 and seen[0][0] == first[0][0], f"stern runs {seen}")
        expect(seen[0][1] == 0 and all(last == REAL_LINES - 1 for _, _, last in seen[:2]), f"stern runs {seen}")
        prev = runs_of(self.logs(name, "--previous"))
        expect(len(prev) == 1 and prev[0][2] == REAL_LINES - 1, f"kubectl logs --previous: runs {prev}")
        return (
            f"real containers: attempt 0 ({REAL_LINES} lines, rotated files {rotated0}) and the restarted attempt followed "
            f"by kubectl logs -f completely, in order, no duplicates; stern runs {seen[:2]}"
        )

    def run_all(self) -> bool:
        self.check("discovery", self.test_discovery)
        self.check("logs-follow-rotation-restart", self.test_logs)
        return self.failed == 0


def tools(args: argparse.Namespace, workdir: Path) -> tuple[Path, str, kp.KrewInstall]:
    pins = json.loads(kp.PINS_FILE.read_text(encoding="utf-8"))
    slot = pins["kubectl_slot"]
    version = kp.skew_install.load_versions()["kubectl"][slot]["version"]
    kubectl = kp.skew_install.resolve(args.kubectl_cache_dir, "kubectl", slot)
    krew = kp.KrewInstall(pins, args.cache_dir, kubectl, workdir)
    krew.install()
    return kubectl, version, krew


def finish(stage: Stage, mode: str, t0: float) -> int:
    print(
        f"==> [test-kubectl-krew-plugins/release] summary ({mode}): {stage.passed} passed, {stage.failed} failed "
        f"({time.monotonic() - t0:.1f}s)",
        flush=True,
    )
    for f in stage.failures:
        print("  -", f, file=sys.stderr)
    return 0 if stage.failed == 0 and stage.passed > 0 else 1


def run_sandbox(args: argparse.Namespace) -> int:
    bin_dir = Path(args.bin_dir).resolve()
    for b in SANDBOX_BINS:
        expect((bin_dir / b).is_file(), f"missing {bin_dir / b} (build with run-release.sh)")
    t0 = time.monotonic()
    with kp.SignalGuard(), tempfile.TemporaryDirectory(prefix="rk-krew-release-") as td:
        workdir = Path(td)
        kubectl, version, krew = tools(args, workdir)
        extra = ["--fake-runtime", "--no-proxy"]
        with ReleaseServer(bin_dir / "rustkube", workdir, extra, "127.0.0.1") as server:
            stage = SandboxStage(server, kubectl, version, krew, workdir, writer_bin=bin_dir / "examples" / "crilog_writer")
            try:
                stage.wait_ready()
                log(f"release rustkube server --single-node {' '.join(extra)} ready (kubectl {version})")
                stage.run_all()
            finally:
                stage.close()
                if stage.failed or args.keep_workdir:
                    keep = Path(tempfile.mkdtemp(prefix="rk-krew-release-kept-"))
                    shutil.copy(server.server_log, keep / "server.log")
                    log(f"server log kept at {keep / 'server.log'}")
    return finish(stage, "sandbox: --fake-runtime, logs written by the runtime's rotation code", t0)


def run_node_local(args: argparse.Namespace) -> int:
    """Real containers on this node (root). Node setup (busybox image, registry, CNI) is
    the CoreDNS gate's."""
    sys.path.insert(0, str(kp.REPO_ROOT / "tools" / "coredns-stock"))
    import pathlib

    import test_coredns_stock as cd

    expect(os.geteuid() == 0, "--node-local requires root (containers, CNI, cgroups)")
    bin_dir = Path(args.bin_dir).resolve()
    for b in NODE_BINS:
        expect((bin_dir / b).is_file(), f"missing required binary {bin_dir / b}")
    busybox = Path(shutil.which("busybox") or "/usr/bin/busybox")
    expect(busybox.is_file(), f"missing static busybox binary at {busybox}")
    base = Path(args.work_dir).resolve()
    base.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="rk-krew-release-", dir=base))
    rt_run_dir = Path(f"/run/rkkr-{os.getpid()}")
    rt_run_dir.mkdir(mode=0o700)
    cg_parent = Path(f"/sys/fs/cgroup/rkkr-{os.getpid()}")
    cg_parent.mkdir()
    registry = None
    stage: Stage | None = None
    t0 = time.monotonic()
    try:
        with kp.SignalGuard():
            kubectl, version, krew = tools(args, workdir)
            cni_bin = cd.ensure_cni_plugins(pathlib.Path(workdir), pathlib.Path(args.cni_bin_dir) if args.cni_bin_dir else None)
            cni_conf, _ = cd.write_cni_config(pathlib.Path(workdir))
            cd.build_busybox_oci_layout(pathlib.Path(busybox), pathlib.Path(workdir / "busybox-oci"))
            registry, reg_port, _ = cd.start_local_oci_registry(pathlib.Path(workdir / "busybox-oci"))
            extra = [
                "--spawn-runtime",
                "--pod-cidr",
                cd.DEFAULT_POD_CIDR,
                "--runtime-socket",
                str(rt_run_dir / "rt.sock"),
                "--runtime-bin-dir",
                str(bin_dir),
                "--rt-cgroup-parent",
                str(cg_parent),
                "--cni-conf-dir",
                str(cni_conf),
                "--cni-bin-dir",
                str(cni_bin),
                "--insecure-registry",
                f"127.0.0.1:{reg_port}",
            ]
            with ReleaseServer(bin_dir / "rustkube", workdir, extra, cd.detect_host_ipv4()) as server:
                stage = NodeStage(server, kubectl, version, krew, workdir, image=f"127.0.0.1:{reg_port}/library/busybox:test")
                stage.wait_ready()
                log(f"release rustkube server --single-node --spawn-runtime ready (kubectl {version})")
                stage.run_all()
                if stage.failed:
                    print(server.tail(), file=sys.stderr)
    finally:
        if registry is not None:
            registry.shutdown()
            registry.server_close()
        for root, dirs, _ in os.walk(cg_parent, topdown=False):
            for d in dirs:
                with contextlib.suppress(OSError):
                    (Path(root) / d).rmdir()
        with contextlib.suppress(OSError):
            cg_parent.rmdir()
        shutil.rmtree(rt_run_dir, ignore_errors=True)
        if not args.keep_workdir:
            prefix = str(workdir) + "/"
            mounts = [ln.split(" ")[1] for ln in Path("/proc/mounts").read_text(encoding="utf-8").splitlines() if " " in ln]
            for mp in sorted({m for m in mounts if m.startswith(prefix)}, key=len, reverse=True):
                subprocess.run(["umount", "-l", mp], capture_output=True, check=False)
            shutil.rmtree(workdir, ignore_errors=True)
    expect(stage is not None, "stage did not start")
    return finish(stage, "real containers: --spawn-runtime", t0)


def run_remote(args: argparse.Namespace) -> int:
    """Stage the binaries and the gate's tools on `--ssh-host` (exclusive 0700 directory,
    as the CoreDNS gate does) and run `--node-local` there under sudo."""
    sys.path.insert(0, str(kp.REPO_ROOT / "tools" / "coredns-stock"))
    import test_coredns_stock as cd

    host = cd.validate_ssh_host(args.ssh_host)
    bin_dir = Path(args.bin_dir).resolve()
    for b in NODE_BINS:
        expect((bin_dir / b).is_file(), f"missing local binary {bin_dir / b}")
    ssh = cd.build_ssh_base_cmd(host, args.ssh_config or None)

    def ssh_run(cmd: str, check: bool = True, **kw) -> subprocess.CompletedProcess:
        res = subprocess.run([*ssh, cmd], capture_output=kw.pop("capture", True), text=True, check=False, **kw)
        expect(not check or res.returncode == 0, f"remote command failed (rc={res.returncode}): {cmd}\n{res.stderr}")
        return res

    stage_dir = cd.validate_run_dir_under_base(ssh_run(cd.remote_stage_script(args.work_dir)).stdout.strip(), args.work_dir)
    try:
        log(f"staging binaries and gate onto {host}:{stage_dir}")
        tool_dirs = ["tools/kubectl-krew-plugins", "tools/coredns-stock", "tools/kubectl-skew-harness"]
        tar = subprocess.Popen(
            ["tar", "-C", str(kp.REPO_ROOT), "--exclude=__pycache__", "-cf", "-", *tool_dirs], stdout=subprocess.PIPE
        )
        untar = subprocess.run([*ssh, f"tar -C {shlex.quote(stage_dir)} -xf -"], stdin=tar.stdout, check=False)
        expect(tar.wait() == 0 and untar.returncode == 0, "staging the gate's tools failed")
        tar = subprocess.Popen(["tar", "-C", str(bin_dir), "-cf", "-", *NODE_BINS], stdout=subprocess.PIPE)
        untar = subprocess.run([*ssh, f"tar -C {shlex.quote(stage_dir)}/bin -xf -"], stdin=tar.stdout, check=False)
        expect(tar.wait() == 0 and untar.returncode == 0, "staging the binaries failed")
        remote = [
            "sudo",
            "python3",
            f"{stage_dir}/tools/kubectl-krew-plugins/test_release_server.py",
            "--node-local",
            "--bin-dir",
            f"{stage_dir}/bin",
            "--work-dir",
            args.work_dir,
        ]
        if args.cni_bin_dir:
            remote += ["--cni-bin-dir", args.cni_bin_dir]
        if args.keep_workdir:
            remote.append("--keep-workdir")
        log(f"running the release stage on {host}")
        return ssh_run(" ".join(shlex.quote(x) for x in remote), check=False, capture=False).returncode
    finally:
        if not args.keep_workdir:
            ssh_run(f"sudo rm -rf -- {shlex.quote(stage_dir)}", check=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="test-kubectl-krew-plugins: release rustkube-server-single stage")
    ap.add_argument("--bin-dir", default="target/release", help="Directory with the release binaries")
    ap.add_argument("--node-local", action="store_true", help="Real containers on this node (requires root)")
    ap.add_argument("--ssh-host", default="", help="Run the real-container mode on this SSH host (never hardcoded)")
    ap.add_argument("--ssh-config", default="", help="Optional SSH config file (-F)")
    ap.add_argument("--work-dir", default="/tmp/rk-krew-release", help="Base work directory on the node")
    ap.add_argument("--cni-bin-dir", default="", help="Pre-installed CNI plugins directory on the node")
    ap.add_argument("--cache-dir", default=str(kp.default_cache_dir()), help="krew index/archive cache")
    ap.add_argument("--kubectl-cache-dir", default=str(kp.skew_install.default_cache_dir()), help="Pinned kubectl cache")
    ap.add_argument("--keep-workdir", action="store_true", help="Keep the work directory / server log")
    ap.add_argument("--self-test", action="store_true", help="Run the pure checks only")
    args = ap.parse_args(argv)
    if args.node_local and args.ssh_host:
        ap.error("--node-local and --ssh-host are mutually exclusive")
    args.cache_dir = Path(args.cache_dir).resolve()
    args.kubectl_cache_dir = Path(args.kubectl_cache_dir).resolve()
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return self_test()
    self_test()
    try:
        if args.ssh_host:
            return run_remote(args)
        if args.node_local:
            return run_node_local(args)
        return run_sandbox(args)
    except kp.Interrupted as exc:
        kp.kill_children()
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
