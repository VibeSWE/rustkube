#!/usr/bin/env python3
"""Release stage of the Phase-1 gate `test-kubectl-logs`: real unmodified pinned
`kubectl` v1.36 / v1.37 / v1.38 `logs` against the SHIPPED release
`rustkube-server-single` (see `rk_release.py` for the server, modes, teardown
and verdict rules), through
`kubectl -> apiserver pods/log -> kubelet /containerLogs -> CRI log files`.

Requirements, per pinned kubectl:

  logs-container            `-c alpha` / `-c beta` print exactly that container's lines
  logs-default-container    no `-c` on a 2-container pod: first container + upstream
                            `Defaulted container "alpha" out of: alpha, beta` notice
  logs-all-containers-prefix `--all-containers --prefix`: `[pod/multi/<c>] <line>`
  logs-tail                 `--tail=2` / `--tail=0`
  logs-limit-bytes          `--limit-bytes=6`
  logs-since                `--since` / `--since-time` (window before and after the lines)
  logs-timestamps           `--timestamps`: upstream RFC3339NanoFixed
                            (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ <line>`), monotonic,
                            within the run window, payload == plain lines
  logs-errors               missing pod / unknown container / `--previous` without
                            a terminated container: clean failure with upstream text
  logs-previous             after a kubelet-made restart: `--previous` is the old
                            attempt, plain logs the new one, `--previous --timestamps
                            --tail=1`; real mode also checks lastState exitCode 3
  logs-follow               `-f` prints the existing lines once and stays streaming
  logs-follow-rotation      (real only) `-f` across >= 1 runtime log rotation (10 MiB):
                            every one of 100000 lines exactly once, in order; a
                            regular non-empty `0.log.<YYYYMMDD-HHMMSS.nnnnnnnnn>`
                            (rustkube-rt `crilog::rotation_suffix`) exists, and the
                            stream carried the last record before AND the first
                            record after the rotation boundary, adjacently

In `--fake-runtime` every container attempt logs one line
(`rustkube fake runtime: started container <c> (attempt <n>) of pod <ns>/<pod>`)
and the restart is made by the kubelet (a TCP liveness probe on a loopback port
this gate closes); log rotation is NOT-VERIFIED there, so the verdict is at
best PREFLIGHT-PASS.

Usage:
  tools/kubectl-logs/logs_release.py --bin-dir target/release [--fake-runtime]
  tools/kubectl-logs/logs_release.py --node-local --bin-dir <dir>      (root)
  tools/kubectl-logs/logs_release.py --self-test
"""

from __future__ import annotations

import calendar
import contextlib
import os
import pathlib
import re
import stat
import signal
import socket
import sys
import threading
import time
from typing import Any, Sequence

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import rk_release as rk  # noqa: E402

GATE = "test-kubectl-logs"
NS = "rk-logs"
ROT_LINES = 100_000
ROT_PAD = "x" * 200
# `logs -f` must still be streaming this long after the existing lines arrived.
FOLLOW_SETTLE_S = 2.0
TS_LINE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{9})Z (.*)$")
FAKE_LINE_RE = re.compile(r"^rustkube fake runtime: started container (\S+) \(attempt (\d+)\) of pod (\S+)/(\S+)$")
# rustkube-rt `crilog::rotation_suffix` / `is_rotation_suffix`: `<live>.YYYYMMDD-HHMMSS.nnnnnnnnn`.
CRI_ROTATED_NAME_RE = re.compile(r"^(\d+)\.log\.(\d{8}-\d{6}\.\d{9})$")
CRI_RECORD_RE = re.compile(r"^(\S+) (stdout|stderr) ([PF]) (.*)$")
MULTI_CONTAINERS = ("alpha", "beta")
# Every row a slot must produce: (requirement, real_only).
REQUIREMENTS: tuple[tuple[str, bool], ...] = (
    ("logs-container", False),
    ("logs-default-container", False),
    ("logs-all-containers-prefix", False),
    ("logs-tail", False),
    ("logs-limit-bytes", False),
    ("logs-since", False),
    ("logs-timestamps", False),
    ("logs-errors", False),
    ("logs-previous", False),
    ("logs-follow", False),
    ("logs-follow-rotation", True),
)
MULTI_REAL = {"alpha": [f"alpha-{i}" for i in range(1, 6)], "beta": [f"beta-{i}" for i in range(1, 4)]}


# ---------------------------------------------------------------------------
# Pure judges (unit-tested, mutation-tested)
# ---------------------------------------------------------------------------


def lines_of(text: str) -> list[str]:
    return text.splitlines()


def judge_lines(got: str, want: Sequence[str], what: str) -> list[str]:
    g = lines_of(got)
    if g == list(want):
        return []
    if got and not got.endswith("\n"):
        return [f"{what}: output does not end with a newline: {got[-80:]!r}"]
    return [f"{what}: got {g[:8]!r}{'...' if len(g) > 8 else ''} ({len(g)} lines), want {list(want)[:8]!r} ({len(want)} lines)"]


def judge_follow(got: str, want: Sequence[str], what: str) -> list[str]:
    """Every wanted line exactly once, in order, nothing else."""
    g = lines_of(got)
    if g == list(want):
        return []
    index = {line: i for i, line in enumerate(want)}
    seen: set[str] = set()
    last = -1
    errs = []
    for n, line in enumerate(g):
        i = index.get(line)
        if i is None:
            errs.append(f"{what}: unexpected line #{n}: {line[:80]!r}")
        elif line in seen:
            errs.append(f"{what}: duplicated line #{n}: {line[:80]!r}")
        elif i < last:
            errs.append(f"{what}: out-of-order line #{n}: {line[:80]!r}")
        else:
            seen.add(line)
            last = i
        if len(errs) >= 5:
            break
    missing = [w for w in want if w not in seen]
    if missing:
        errs.append(f"{what}: {len(missing)} line(s) missing, first {missing[0][:80]!r}")
    return errs or [f"{what}: output differs ({len(g)} vs {len(want)} lines)"]


def parse_ts(ts_line: str) -> tuple[float, str] | None:
    m = TS_LINE_RE.match(ts_line)
    if m is None:
        return None
    y, mo, d, h, mi, s, nanos, payload = m.groups()
    secs = calendar.timegm((int(y), int(mo), int(d), int(h), int(mi), int(s), 0, 0, 0))
    return secs + int(nanos) / 1e9, payload


def judge_timestamps(got: str, want_payloads: Sequence[str], lo: float, hi: float, what: str) -> list[str]:
    """Upstream `--timestamps`: RFC3339NanoFixed UTC, one space, the line."""
    lines = lines_of(got)
    errs = []
    if len(lines) != len(want_payloads):
        return [f"{what}: {len(lines)} lines, want {len(want_payloads)}: {lines[:4]!r}"]
    prev = 0.0
    for line, want in zip(lines, want_payloads):
        p = parse_ts(line)
        if p is None:
            errs.append(f"{what}: not RFC3339NanoFixed (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ <line>`): {line[:90]!r}")
            continue
        t, payload = p
        if payload != want:
            errs.append(f"{what}: payload {payload[:60]!r}, want {want[:60]!r}")
        if not lo <= t <= hi:
            errs.append(f"{what}: timestamp {line[:30]!r} outside the run window")
        if t < prev:
            errs.append(f"{what}: timestamps go backwards at {line[:30]!r}")
        prev = t
    return errs


def judge_prefix(got: str, pod: str, per_container: dict[str, Sequence[str]]) -> list[str]:
    """`--all-containers --prefix`: kubectl's `sequentialConsumeRequest` ranges
    over a Go map, so the container ORDER is random; each container's lines
    must form one contiguous group, in order, with exact multiplicity."""
    what = "--all-containers --prefix"
    if got and not got.endswith("\n"):
        return [f"{what}: output does not end with a newline: {got[-80:]!r}"]
    groups: dict[str, list[str]] = {}
    order: list[str] = []
    errs = []
    for n, line in enumerate(lines_of(got)):
        m = re.match(rf"^\[pod/{re.escape(pod)}/([^\]]+)\] (.*)$", line)
        if m is None or m.group(1) not in per_container:
            errs.append(f"{what}: line #{n} lacks a `[pod/{pod}/<container>] ` prefix of a known container: {line[:80]!r}")
            continue
        c = m.group(1)
        if c in groups and order[-1] != c:
            errs.append(f"{what}: container {c} lines are not contiguous (line #{n})")
        if c not in groups:
            order.append(c)
        groups.setdefault(c, []).append(m.group(2))
    for c, want in per_container.items():
        got_c = groups.get(c, [])
        if got_c != list(want):
            errs.append(f"{what}: [{c}] got {got_c[:6]!r} ({len(got_c)} lines), want {list(want)[:6]!r} ({len(want)} lines)")
    return errs


def judge_clean_failure(rc: int, stderr: str, needle: str, what: str) -> list[str]:
    errs = []
    if not 0 < rc < 124:
        errs.append(f"{what}: expected a clean failure (0 < rc < 124), got rc={rc}")
    if needle not in stderr:
        errs.append(f"{what}: stderr lacks {needle!r}: {stderr[-300:]!r}")
    return errs


def fake_attempt(line: str, container: str, pod: str) -> int | None:
    m = FAKE_LINE_RE.match(line)
    if m is None or m.group(1) != container or m.group(3) != NS or m.group(4) != pod:
        return None
    return int(m.group(2))


def judge_baseline(mode: str, got: str, pod: str, container: str) -> list[str]:
    """What `kubectl logs <pod> -c <container>` must print in `mode`."""
    if mode == rk.MODE_REAL:
        if pod == "multi":
            return judge_lines(got, MULTI_REAL[container], f"logs {pod} -c {container}")
        return [f"no real-mode baseline for {pod}"]
    lines = lines_of(got)
    if len(lines) != 1 or fake_attempt(lines[0], container, pod) is None or not got.endswith("\n"):
        return [f"logs {pod} -c {container}: want one fake-runtime start line for {container}, got {got[:300]!r}"]
    return []


def judge_previous(mode: str, prev: str, cur: str, pod: str, container: str) -> list[str]:
    """`--previous` is the terminated attempt, plain logs the running one."""
    if mode == rk.MODE_REAL:
        p, c = lines_of(prev), lines_of(cur)
        m = re.fullmatch(r"attempt-(\d+)-a", p[0]) if len(p) == 2 else None
        if m is None or p[1] != f"attempt-{m.group(1)}-b":
            return [f"--previous: {p!r} is not one finished attempt"]
        n = int(m.group(1))
        if c[:2] != [f"attempt-{n + 1}-a", f"attempt-{n + 1}-b"] or len(c) != 2:
            return [f"current attempt after --previous attempt {n}: got {c!r}"]
        return []
    p, c = lines_of(prev), lines_of(cur)
    pa = fake_attempt(p[0], container, pod) if len(p) == 1 else None
    ca = fake_attempt(c[0], container, pod) if len(c) == 1 else None
    if pa is None or ca is None:
        return [f"--previous / current: want one fake start line each, got {p!r} / {c!r}"]
    if not pa < ca:
        return [f"--previous attempt {pa} is not older than the current attempt {ca}"]
    return []


def _regular_nonempty(path: pathlib.Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_size > 0


def container_log_dirs(log_root: pathlib.Path, pod: str, container: str) -> list[pathlib.Path]:
    return sorted(d for d in log_root.glob(f"{NS}_{pod}_*/{container}") if d.is_dir() and not d.is_symlink())


def rotated_files(log_root: pathlib.Path, pod: str, container: str, attempt: int = 0) -> list[pathlib.Path]:
    """Rotated CRI logs of `attempt`, oldest first: REGULAR, NON-EMPTY files
    named exactly `<attempt>.log.<YYYYMMDD-HHMMSS.nnnnnnnnn>` (rustkube-rt
    `crilog::is_rotation_of`); never a directory, symlink, `0.log.tmp`, ..."""
    out = []
    for d in container_log_dirs(log_root, pod, container):
        for f in d.iterdir():
            m = CRI_ROTATED_NAME_RE.match(f.name)
            if m and int(m.group(1)) == attempt and _regular_nonempty(f):
                out.append(f)
    return sorted(out, key=lambda f: CRI_ROTATED_NAME_RE.match(f.name).group(2))  # type: ignore[union-attr]


def cri_records(data: bytes) -> list[str]:
    """Log lines of a CRI log file (`<ts> <stream> <P|F> <content>`, partial
    `P` records joined); a malformed record raises."""
    out: list[str] = []
    partial = ""
    for n, raw in enumerate(data.split(b"\n")[:-1] if data.endswith(b"\n") else data.split(b"\n")):
        m = CRI_RECORD_RE.match(raw.decode("utf-8", "replace"))
        if m is None:
            raise rk.GateError(f"malformed CRI record #{n}: {raw[:100]!r}")
        partial += m.group(4)
        if m.group(3) == "F":
            out.append(partial)
            partial = ""
    return out


def judge_rotation(follow: str, log_root: pathlib.Path, pod: str, container: str, attempt: int = 0) -> list[str]:
    """The followed stream crossed a REAL rotation: a rotated file exists, and
    the last record of the newest rotated file (before the boundary) and the
    first record of the live `<attempt>.log` (after it) were both delivered,
    adjacently, in order."""
    what = "logs -f across rotation"
    rotated = rotated_files(log_root, pod, container, attempt)
    if not rotated:
        return [f"{what}: no regular non-empty `{attempt}.log.<YYYYMMDD-HHMMSS.nnnnnnnnn>` of {pod}/{container} under {log_root}"]
    live = rotated[-1].parent / f"{attempt}.log"
    if not _regular_nonempty(live):
        return [f"{what}: live {live} is missing or empty: no record was written after the last rotation"]
    try:
        before = cri_records(rotated[-1].read_bytes())
        after = cri_records(live.read_bytes())
    except (OSError, rk.GateError) as exc:
        return [f"{what}: {exc}"]
    if not before or not after:
        return [f"{what}: no complete record on one side of the boundary ({rotated[-1].name}: {len(before)}, {live.name}: {len(after)})"]
    lines = lines_of(follow)
    pre, post = before[-1], after[0]
    errs = []
    if lines.count(pre) != 1:
        errs.append(f"{what}: last pre-rotation record {pre[:60]!r} delivered {lines.count(pre)} times")
    if lines.count(post) != 1:
        errs.append(f"{what}: first post-rotation record {post[:60]!r} delivered {lines.count(post)} times")
    if not errs and lines.index(post) != lines.index(pre) + 1:
        errs.append(f"{what}: records around the boundary are not adjacent ({pre[:40]!r} @ {lines.index(pre)}, {post[:40]!r} @ {lines.index(post)})")
    return errs


def rot_lines() -> list[str]:
    return [f"rot-{i}-{ROT_PAD}" for i in range(ROT_LINES)] + ["rot-done"]


# ---------------------------------------------------------------------------
# Manifests
# ---------------------------------------------------------------------------


def pod(name: str, image: str, containers: list[dict[str, Any]], **spec: Any) -> dict[str, Any]:
    for c in containers:
        c.setdefault("image", image)
        c.setdefault("imagePullPolicy", "IfNotPresent")
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "labels": {"gate": "kubectl-logs"}},
        "spec": {"terminationGracePeriodSeconds": 1, "containers": containers, **spec},
    }


def sh(script: str) -> list[str]:
    return ["sh", "-c", script]


class LogsSuite(rk.Suite):
    gate = GATE
    namespace = NS

    @classmethod
    def required_rows(cls, slots: Sequence[str]) -> rk.RequiredRows:
        rows: rk.RequiredRows = {"setup": rk.ROW_PASS}
        for slot in slots:
            rows.update({f"[{slot}] {name}": rk.ROW_REAL_ONLY if real_only else rk.ROW_PASS for name, real_only in REQUIREMENTS})
        return rows

    def __init__(self, ctx: rk.Context) -> None:
        super().__init__(ctx)
        self.probe: socket.socket | None = None
        self.probe_port = 0
        self.baseline: dict[str, str] = {}
        self.lines_written_by = 0.0

    # -- setup -----------------------------------------------------------------

    def _listen(self, port: int = 0) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(64)
        self.probe, self.probe_port = s, s.getsockname()[1]

        def drain() -> None:  # accept + close every probe so the backlog never fills
            while True:
                try:
                    conn, _ = s.accept()
                except OSError:
                    return
                conn.close()

        rk.start_signal_blocked(threading.Thread(target=drain, daemon=True))

    def close_probe(self) -> None:
        if self.probe is not None:
            with contextlib.suppress(OSError):
                self.probe.shutdown(socket.SHUT_RDWR)  # wakes the blocked accept()
            self.probe.close()
            self.probe = None

    def setup(self, k: rk.Kubectl) -> None:
        img = self.ctx.image
        rk.ensure_namespace(k, NS)
        k.apply(pod("multi", img, [
            {"name": "alpha", "command": sh("for i in 1 2 3 4 5; do echo alpha-$i; done; exec sleep 3600")},
            {"name": "beta", "command": sh("for i in 1 2 3; do echo beta-$i; done; exec sleep 3600")},
        ]))  # fmt: skip
        if self.ctx.real:
            k.apply(pod("restarter", img, [{
                "name": "app",
                "command": sh(
                    "n=$(cat /data/n 2>/dev/null || echo 0); n=$((n+1)); echo $n > /data/n; "
                    "echo attempt-$n-a; echo attempt-$n-b; if [ $n -ge 2 ]; then exec sleep 3600; fi; exit 3"
                ),
                "volumeMounts": [{"name": "data", "mountPath": "/data"}],
            }], volumes=[{"name": "data", "emptyDir": {}}], restartPolicy="Always"))  # fmt: skip
        else:
            self._listen()
            k.apply(pod("restarter", img, [{
                "name": "app",
                "command": sh("exec sleep 3600"),
                "livenessProbe": {
                    "tcpSocket": {"host": "127.0.0.1", "port": self.probe_port},
                    "initialDelaySeconds": 2, "periodSeconds": 1, "timeoutSeconds": 1, "failureThreshold": 1,
                },
            }], restartPolicy="Always"))  # fmt: skip
        rk.wait_pod_running(k, NS, "multi", ["alpha", "beta"])
        self.lines_written_by = time.time()
        if self.ctx.real:
            p = rk.wait_pod_running(k, NS, "restarter", ["app"], timeout=180, min_restarts=1)
        else:
            rk.wait_pod_running(k, NS, "restarter", ["app"])
            # The kubelet restarts the container once its liveness probe fails.
            self.close_probe()
            p = rk.wait_pod_running(k, NS, "restarter", ["app"], timeout=90, min_restarts=1)
            self._listen(self.probe_port)
        self.restart_count = int(rk.container_status(p, "app").get("restartCount", 0))
        self.restarter_pod = p

    def close(self) -> None:
        self.close_probe()

    # -- per slot --------------------------------------------------------------

    def logs(self, k: rk.Kubectl, *args: str) -> rk.KResult:
        return k.run("logs", "-n", NS, *args, timeout=60)

    def run_slot(self, k: rk.Kubectl, g: rk.Gate) -> None:
        mode, s = self.ctx.mode, f"[{k.slot}]"

        def base(c: str) -> str:
            r = self.logs(k, "multi", "-c", c)
            rk.expect(r.rc == 0, f"logs multi -c {c}: {r.brief()}")
            errs = judge_baseline(mode, r.stdout, "multi", c)
            rk.expect(not errs, errs)
            self.baseline[c] = r.stdout
            return r.stdout

        def t_container() -> str:
            a, b = base("alpha"), base("beta")
            rk.expect(a != b, "alpha and beta logs are identical")
            return f"alpha {len(lines_of(a))} + beta {len(lines_of(b))} lines"

        g.check(f"{s} {REQUIREMENTS[0][0]}", t_container)
        if not {"alpha", "beta"} <= set(self.baseline):
            for name, _ in REQUIREMENTS[1:]:
                g.fail(f"{s} {name}", "no baseline logs (logs-container failed); not run")
            return
        alpha, beta = lines_of(self.baseline["alpha"]), lines_of(self.baseline["beta"])

        def t_default() -> str:
            r = self.logs(k, "multi")
            errs = judge_lines(r.stdout, alpha, "logs multi (default container)") if r.rc == 0 else [r.brief()]
            if 'Defaulted container "alpha" out of: alpha, beta' not in r.err:
                errs.append(f"missing upstream default-container notice: {r.err[-300:]!r}")
            rk.expect(not errs, errs)
            return "alpha + notice"

        def t_prefix() -> str:
            r = self.logs(k, "multi", "--all-containers", "--prefix")
            errs = judge_prefix(r.stdout, "multi", {"alpha": alpha, "beta": beta}) if r.rc == 0 else [r.brief()]
            rk.expect(not errs, errs)
            return "prefixed alpha + beta"

        def t_tail() -> str:
            r2, r0 = self.logs(k, "multi", "-c", "alpha", "--tail=2"), self.logs(k, "multi", "-c", "alpha", "--tail=0")
            errs = judge_lines(r2.stdout, alpha[-2:], "--tail=2") + judge_lines(r0.stdout, [], "--tail=0")
            errs += [f"rc {r.rc}" for r in (r2, r0) if r.rc != 0]
            rk.expect(not errs, errs)
            return "--tail=2, --tail=0"

        def t_limit() -> str:
            r = self.logs(k, "multi", "-c", "alpha", "--limit-bytes=6")
            want = self.baseline["alpha"].encode()[:6]
            rk.expect(r.rc == 0 and r.out == want, f"--limit-bytes=6: got {r.out!r}, want {want!r} ({r.brief()})")
            return f"{want!r}"

        def t_since() -> str:
            wait = self.lines_written_by + 5 - time.time()
            if wait > 0:
                time.sleep(wait)
            checks = [
                (["--since=1h"], alpha), (["--since=2s"], []),
                ([f"--since-time={rk.now_rfc3339(3600)}"], []), ([f"--since-time={rk.now_rfc3339(-3600)}"], alpha),
            ]  # fmt: skip
            errs = []
            for extra, want in checks:
                r = self.logs(k, "multi", "-c", "alpha", *extra)
                errs += [f"{extra}: {r.brief()}"] if r.rc != 0 else judge_lines(r.stdout, want, " ".join(extra))
            rk.expect(not errs, errs)
            return "--since 1h/2s, --since-time past/future"

        def t_timestamps() -> str:
            r = self.logs(k, "multi", "-c", "alpha", "--timestamps")
            rk.expect(r.rc == 0, r.brief())
            errs = judge_timestamps(r.stdout, alpha, self.ctx.started_wall - 60, time.time() + 5, "--timestamps")
            rk.expect(not errs, errs)
            return lines_of(r.stdout)[0][:31]

        def t_errors() -> str:
            errs = []
            r = self.logs(k, "nope")
            errs += judge_clean_failure(r.rc, r.err, 'pods "nope" not found', "missing pod")
            r = self.logs(k, "multi", "-c", "nope")
            errs += judge_clean_failure(r.rc, r.err, "container nope is not valid for pod multi", "unknown container")
            r = self.logs(k, "multi", "-c", "alpha", "--previous")
            errs += judge_clean_failure(r.rc, r.err, 'previous terminated container "alpha" in pod "multi" not found', "--previous none")
            rk.expect(not errs, errs)
            return "404 pod, 400 container, --previous none"

        def t_previous() -> str:
            prev = self.logs(k, "restarter", "-c", "app", "--previous")
            cur = self.logs(k, "restarter", "-c", "app")
            rk.expect(prev.rc == 0 and cur.rc == 0, f"{prev.brief()} / {cur.brief()}")
            errs = judge_previous(mode, prev.stdout, cur.stdout, "restarter", "app")
            pts = self.logs(k, "restarter", "-c", "app", "--previous", "--timestamps", "--tail=1")
            # The exit code first: matching stdout from a timed-out (124) or failed run is no evidence.
            if pts.rc != 0:
                errs.append(f"--previous --timestamps --tail=1 must exit 0: {pts.brief()}")
            else:
                errs += judge_timestamps(pts.stdout, lines_of(prev.stdout)[-1:], self.ctx.started_wall - 60, time.time() + 5, "--previous --timestamps --tail=1")
            if mode == rk.MODE_REAL:
                term = (rk.container_status(self.restarter_pod, "app").get("lastState") or {}).get("terminated") or {}
                if term.get("exitCode") != 3:
                    errs.append(f"lastState.terminated.exitCode {term.get('exitCode')!r}, want 3")
            rk.expect(not errs, errs)
            return f"previous {lines_of(prev.stdout)!r} -> current {lines_of(cur.stdout)!r}"

        def t_follow() -> str:
            f = k.bg("logs", "-f", "-n", NS, "multi", "-c", "alpha")
            try:
                f.wait_for(lambda t: len(lines_of(t)) >= len(alpha), "logs -f: existing lines", timeout=30)
                time.sleep(FOLLOW_SETTLE_S)
                rk.expect(f.alive(), f"logs -f exited on its own (rc={f.proc.returncode}): {f.stderr()[-300:]!r}")
            finally:
                f.stop(signal.SIGINT)
            errs = rk.bg_capture_errors(f, "logs -f") + judge_follow(f.stdout(), alpha, "logs -f")
            rk.expect(not errs, errs)
            return "streams, stays attached, no duplicates"

        def t_rotation() -> str:
            name = f"rotator-{k.slot.replace('.', '')}"
            k.apply(pod(name, self.ctx.image, [{"name": "rotator", "command": sh(
                "echo rot-ready; while [ ! -e /tmp/go ]; do sleep 1; done; i=0; "
                f"while [ $i -lt {ROT_LINES} ]; do echo \"rot-$i-{ROT_PAD}\"; i=$((i+1)); done; echo rot-done; exec sleep 3600"
            )}]))  # fmt: skip
            rk.wait_pod_running(k, NS, name, ["rotator"], timeout=180)
            f = k.bg("logs", "-f", "-n", NS, name, "-c", "rotator")
            try:
                f.wait_for(lambda t: t.startswith("rot-ready\n"), "logs -f attached", timeout=30)
                k.ok("exec", "-n", NS, name, "-c", "rotator", "--", "touch", "/tmp/go")
                f.wait_for(lambda t: t.endswith("rot-done\n"), "logs -f across rotation", timeout=300)
                time.sleep(FOLLOW_SETTLE_S / 2)  # a duplicate tail would arrive now
            finally:
                f.stop(signal.SIGINT)
            errs = rk.bg_capture_errors(f, "logs -f across rotation") + judge_follow(f.stdout(), ["rot-ready", *rot_lines()], "logs -f across rotation")
            errs += judge_rotation(f.stdout(), self.ctx.log_root, name, "rotator")
            rotated = rotated_files(self.ctx.log_root, name, "rotator")
            rk.expect(not errs, errs)
            k.run("delete", "pod", "-n", NS, name, "--wait=false")
            return f"{ROT_LINES + 2} lines once, in order, across {len(rotated)} rotation(s)"

        fns = {
            "logs-default-container": t_default, "logs-all-containers-prefix": t_prefix, "logs-tail": t_tail,
            "logs-limit-bytes": t_limit, "logs-since": t_since, "logs-timestamps": t_timestamps, "logs-errors": t_errors,
            "logs-previous": t_previous, "logs-follow": t_follow, "logs-follow-rotation": t_rotation,
        }  # fmt: skip
        for name, real_only in REQUIREMENTS[1:]:
            g.check(f"{s} {name}", fns[name], real_only=real_only, why="needs the real runtime's 10 MiB log rotation" if real_only else "")


def main(argv: list[str] | None = None) -> int:
    return rk.main_for(
        GATE, LogsSuite, "Release stage of test-kubectl-logs (shipped rustkube-server-single)",
        "/tmp/rk-kubectl-logs-release", HERE / "test_logs_release_unit.py", argv,
    )  # fmt: skip


if __name__ == "__main__":
    sys.exit(main())
