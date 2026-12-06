#!/usr/bin/env python3
"""Phase-2 test-gate `test-ha-chaos` (docs/build-graph/graph.yaml).

Boots THREE real release `rustkube-server-single server --ha-voter` processes on
localhost (each with its own `--data-dir`, `--wal-fdatasync` and `--node-id`) that
form one `rk-raft-store-ha` quorum over the mTLS peer transport. Every peer link
runs through a per-direction TCP proxy owned by this harness, so a partition is a
real dropped TCP connection under TLS.

A sequential client workload writes continuously (following the leader hint on
`503`, retrying the SAME idempotent key/value on an unknown `504` outcome) while
the scenarios inject faults:

  leader-kill      SIGKILL the leader mid-workload: re-election within the SLA,
                   zero acknowledged-write loss, writes continue on the new leader,
                   the killed voter restarts on its WAL and catches up.
  process-stall    SIGSTOP one follower for 2 s, then SIGCONT: quorum stays
                   available (p95 bound), zero loss, clean catch-up.
  leader-stall     SIGSTOP the leader for 2 s: the majority re-elects, writes
                   continue, the deposed leader rejoins as a follower.
  disk-stall       2 s WAL stall on a follower, then on the leader
                   (`--fault-wal-stall-file`): write
                   p95 stays <= `--stall-p95-ms` (default 250 ms, graph exit
                   criterion), zero loss, catch-up. A follower stall must not
                   move leadership; a leader stall that does is reported under
                   `findings` (`--strict-leader-disk-stall` makes it fatal).
  partition        isolate the leader (a minority of one): it never acknowledges a
                   write or serves a linearizable read, the majority elects a new
                   leader and keeps committing, and after heal all voters converge
                   with none of the minority's unacknowledged writes.

Throughout, a status observer asserts there are never two leaders in the same term
and the sequential writer asserts acknowledged revisions strictly increase
(real-time order == commit order) while follower linearizable reads never return a
value older than an already-acknowledged write.

Teardown (in `finally:`) SIGCONTs and kills every voter, stops the proxies and
removes the work dir. `--report-out` writes a structured JSON report.

`python3 -m unittest tools/ha-chaos/test_ha_chaos.py` runs the offline unit suite
in the sibling `test_unit.py` (see `load_tests`).
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import pathlib
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

GATE = "test-ha-chaos"
BIN_NAME = "rustkube-server-single"
VOTER_IDS = (1, 2, 3)
CLUSTER_TOKEN = "rk-ha-chaos"
ALL_SCENARIOS = ("leader-kill", "process-stall", "leader-stall", "disk-stall", "partition")


class GateError(Exception):
    """A gate assertion failed (never `assert`: the gate must hold under -O/-OO)."""


class SignalInterrupt(BaseException):
    """Raised by SIGTERM/SIGINT handlers so `finally:` teardown always runs."""

    def __init__(self, signum: int) -> None:
        self.signum = signum
        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = f"signal {signum}"
        super().__init__(f"interrupted by {name}")


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile (`pct` in 0..100); 0.0 for an empty list."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, min(len(ordered), int(-(-pct * len(ordered) // 100))))
    return ordered[rank - 1]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- HTTP


def http_call(port: int, method: str, path: str, body: bytes = b"", timeout: float = 10.0
              ) -> Optional[tuple[int, Any]]:
    """One request to a voter's loopback client API: `(status, json|None)`, or None on
    any transport error (refused, reset, timeout)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body if method == "PUT" else None,
                     headers={"Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read()
        try:
            data = json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            data = None
        return resp.status, data
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


# -------------------------------------------------------------------------- proxy


class Link:
    """One-directional TCP relay (voter i -> voter j's raft listener) that can drop."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self._blocked = threading.Event()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._socks: list[socket.socket] = []
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(64)
        self.port = int(self._srv.getsockname()[1])
        self.accepted = 0
        self.refused = 0
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._srv.accept()
            except OSError:
                return
            if self._stop.is_set() or self._blocked.is_set():
                self.refused += 1
                _close(client)
                continue
            try:
                upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=0.5)
                upstream.settimeout(None)
            except OSError:
                _close(client)
                continue
            self.accepted += 1
            with self._lock:
                self._socks.extend((client, upstream))
            for a, b in ((client, upstream), (upstream, client)):
                threading.Thread(target=_pump, args=(a, b), daemon=True).start()

    @property
    def blocked(self) -> bool:
        return self._blocked.is_set()

    def set_blocked(self, on: bool) -> None:
        if on:
            self._blocked.set()
            with self._lock:
                socks, self._socks = self._socks, []
            for s in socks:
                _close(s)
        else:
            self._blocked.clear()

    def close(self) -> None:
        self._stop.set()
        self.set_blocked(True)
        _close(self._srv)


def _close(s: socket.socket) -> None:
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        s.close()
    except OSError:
        pass


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    _close(src)
    _close(dst)


# ------------------------------------------------------------------------- voters


@dataclass
class Voter:
    node_id: int
    raft_port: int
    client_port: int
    data_dir: pathlib.Path
    log_path: pathlib.Path
    stall_file: pathlib.Path
    proc: Optional[subprocess.Popen[bytes]] = None
    pgid: Optional[int] = None
    stopped: bool = False

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None


def _voter_pgrp(v: Voter) -> Optional[int]:
    """Returns the voter's own process group id if it is separate from ours."""
    my_pgrp = os.getpgrp()
    if v.pgid is not None and v.pgid != my_pgrp:
        return v.pgid
    if v.proc is not None:
        try:
            pgid = os.getpgid(v.proc.pid)
        except OSError:
            return None
        if pgid == v.proc.pid and pgid != my_pgrp:
            return pgid
    return None


def _signal_voter(v: Voter, sig: signal.Signals) -> None:
    pgid = _voter_pgrp(v)
    if pgid is not None:
        try:
            os.killpg(pgid, sig)
        except OSError:
            pass
    if v.proc is not None:
        try:
            os.kill(v.proc.pid, sig)
        except OSError:
            pass


class Cluster:
    """Three voter processes behind a full mesh of per-direction proxies."""

    def __init__(self, binary: pathlib.Path, work: pathlib.Path, tick_ms: int = 100,
                 write_timeout_ms: int = 2000) -> None:
        self.binary = binary
        self.work = work
        self.tick_ms = tick_ms
        self.write_timeout_ms = write_timeout_ms
        self.pki = work / "pki"
        self.voters: dict[int, Voter] = {}
        for i in VOTER_IDS:
            self.voters[i] = Voter(
                node_id=i, raft_port=free_port(), client_port=free_port(),
                data_dir=work / f"node-{i}", log_path=work / f"node-{i}.log",
                stall_file=work / f"node-{i}.wal-stall")
        self.links: dict[tuple[int, int], Link] = {}

    # -- lifecycle
    def bootstrap(self) -> None:
        out = subprocess.run([str(self.binary), "ha-pki", "--out", str(self.pki),
                              "--voters", ",".join(str(i) for i in VOTER_IDS)],
                             capture_output=True, timeout=60, check=False)
        check(out.returncode == 0, f"ha-pki failed: {out.stderr.decode(errors='replace')}")
        for a in VOTER_IDS:
            for b in VOTER_IDS:
                if a != b:
                    self.links[(a, b)] = Link(self.voters[b].raft_port)
        for i in VOTER_IDS:
            self.start(i)

    def initial_cluster(self, me: int) -> str:
        parts = []
        for j in VOTER_IDS:
            port = self.voters[j].raft_port if j == me else self.links[(me, j)].port
            parts.append(f"{j}=127.0.0.1:{port}")
        return ",".join(parts)

    def argv(self, i: int) -> list[str]:
        v = self.voters[i]
        return [
            str(self.binary), "server", "--ha-voter", "--node-id", str(i),
            "--initial-cluster", self.initial_cluster(i),
            "--raft-bind-addr", f"127.0.0.1:{v.raft_port}",
            "--client-bind-addr", f"127.0.0.1:{v.client_port}",
            "--data-dir", str(v.data_dir), "--raft-tls-dir", str(self.pki),
            "--cluster-id", CLUSTER_TOKEN, "--wal-fdatasync",
            "--wal-segment-mib", "8", "--wal-slots", "8",
            "--raft-tick-ms", str(self.tick_ms), "--write-timeout-ms", str(self.write_timeout_ms),
            "--fault-wal-stall-file", str(v.stall_file),
        ]

    def start(self, i: int) -> None:
        v = self.voters[i]
        check(not v.alive, f"voter {i} already running")
        log = v.log_path.open("ab")
        try:
            v.proc = subprocess.Popen(self.argv(i), stdout=log, stderr=subprocess.STDOUT,
                                      stdin=subprocess.DEVNULL, start_new_session=True)
            v.pgid = v.proc.pid
        finally:
            log.close()
        v.stopped = False
        self.wait_healthy(i)

    def wait_healthy(self, i: int, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        v = self.voters[i]
        while time.monotonic() < deadline:
            check(v.alive, f"voter {i} exited: {self.tail_log(i)}")
            r = http_call(v.client_port, "GET", "/healthz", timeout=1.0)
            if r is not None and r[0] == 200:
                return
            time.sleep(0.05)
        raise GateError(f"voter {i} not healthy within {timeout}s: {self.tail_log(i)}")

    def tail_log(self, i: int, lines: int = 20) -> str:
        try:
            text = self.voters[i].log_path.read_text(errors="replace")
        except OSError:
            return "<no log>"
        return "\n".join(text.splitlines()[-lines:])

    def sigkill(self, i: int) -> None:
        v = self.voters[i]
        check(v.proc is not None, f"voter {i} not running")
        if v.proc is not None:
            pgid = _voter_pgrp(v)
            if pgid is not None:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                os.kill(v.proc.pid, signal.SIGKILL)
            v.proc.wait(timeout=10)
        v.proc = None
        v.pgid = None
        v.stopped = False

    def sigstop(self, i: int) -> None:
        v = self.voters[i]
        if v.proc is not None:
            os.kill(v.proc.pid, signal.SIGSTOP)
            v.stopped = True

    def sigcont(self, i: int) -> None:
        v = self.voters[i]
        if v.proc is not None:
            os.kill(v.proc.pid, signal.SIGCONT)
        v.stopped = False

    def isolate(self, i: int, on: bool) -> None:
        for (a, b), link in self.links.items():
            if i in (a, b):
                link.set_blocked(on)

    def teardown(self) -> None:
        active = [v for v in self.voters.values() if v.proc is not None or v.pgid is not None]
        for v in active:
            _signal_voter(v, signal.SIGCONT)
            _signal_voter(v, signal.SIGTERM)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if all(v.proc is None or v.proc.poll() is not None for v in active):
                break
            time.sleep(0.02)
        for v in active:
            if v.proc is not None and v.proc.poll() is None:
                _signal_voter(v, signal.SIGCONT)
                _signal_voter(v, signal.SIGKILL)
            if v.proc is not None:
                try:
                    v.proc.wait(timeout=10)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            pgid = _voter_pgrp(v)
            if pgid is not None:
                for sig in (signal.SIGCONT, signal.SIGKILL):
                    try:
                        os.killpg(pgid, sig)
                    except OSError:
                        pass
            v.proc = None
            v.pgid = None
            v.stopped = False
        for link in self.links.values():
            link.close()
        self.links.clear()

    # -- observation
    def status(self, i: int, timeout: float = 2.0) -> Optional[dict[str, Any]]:
        v = self.voters[i]
        if not v.alive or v.stopped:
            return None
        r = http_call(v.client_port, "GET", "/raft/status", timeout=timeout)
        if r is None or r[0] != 200 or not isinstance(r[1], dict):
            return None
        return r[1]

    def agreed_leader(self, among: list[int]) -> int:
        """The leader every voter in `among` agrees on (and who says so), else 0."""
        seen = []
        for i in among:
            st = self.status(i)
            if st is None:
                return 0
            seen.append(int(st.get("leader", 0)))
        if not seen or len(set(seen)) != 1 or seen[0] not in among:
            return 0
        st = self.status(seen[0])
        return seen[0] if st is not None and st.get("role") == "leader" else 0

    def wait_leader(self, among: list[int], timeout: float = 20.0,
                    exclude: Optional[int] = None) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            leader = self.agreed_leader(among)
            if leader and leader != exclude:
                return leader
            time.sleep(0.05)
        raise GateError(f"no agreed leader among {among} within {timeout}s: "
                        f"{[self.status(i) for i in among]}")

    def local_items(self, i: int, prefix: str) -> Optional[dict[str, str]]:
        r = http_call(self.voters[i].client_port, "GET",
                      f"/kv?prefix={prefix}&consistency=serializable", timeout=10.0)
        if r is None or r[0] != 200 or not isinstance(r[1], dict):
            return None
        items = r[1].get("items")
        return dict(items) if isinstance(items, dict) else None

    def wait_converged(self, prefix: str, expected: dict[str, str], timeout: float = 30.0,
                       allowed_extra: Optional[dict[str, str]] = None) -> float:
        """Waits until all voters hold the SAME state under `prefix`, containing every
        `expected` (acknowledged) key with its value and no other key except
        `allowed_extra` ones (writes whose outcome the client never learned)."""
        start = time.monotonic()
        views: list[Optional[dict[str, str]]] = []
        while time.monotonic() - start < timeout:
            views = [self.local_items(i, prefix) for i in VOTER_IDS]
            if converged(views, expected, allowed_extra or {}):
                return time.monotonic() - start
            time.sleep(0.1)
        counts = [None if v is None else len(v) for v in views]
        missing = {}
        for i, v in zip(VOTER_IDS, views):
            if v is not None:
                missing[i] = sorted(set(expected) - set(v))[:5]
        raise GateError(f"voters did not converge on {len(expected)} keys under {prefix!r} "
                        f"within {timeout}s: counts={counts} missing(sample)={missing}")


def converged(views: list[Optional[dict[str, str]]], expected: dict[str, str],
              allowed_extra: dict[str, str]) -> bool:
    """Identical views that hold every expected key/value and only allowed extras."""
    if not views or any(v is None for v in views):
        return False
    first = views[0]
    if first is None or any(v != first for v in views[1:]):
        return False
    for k, val in expected.items():
        if first.get(k) != val:
            return False
    return all(k in expected or allowed_extra.get(k) == val for k, val in first.items())


# ------------------------------------------------------------------------ workload


@dataclass
class WriteRecord:
    key: str
    value: str
    revision: int
    node: int
    started: float
    latency_ms: float
    attempts: int


@dataclass
class Workload:
    """Sequential, leader-following writer + stale-read probe on a background thread."""

    ports: dict[int, int]
    prefix: str
    write_deadline: float = 15.0
    probe_every: int = 5
    acked: list[WriteRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    stale_reads: list[str] = field(default_factory=list)
    uncertain: dict[str, str] = field(default_factory=dict)
    failures: list[tuple[float, int, Any, Any, float]] = field(default_factory=list)
    attempts_failed: int = 0
    probes_ok: int = 0
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: Optional[threading.Thread] = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    leader_hint: int = 0
    call: Callable[..., Optional[tuple[int, Any]]] = http_call

    _prober: Optional[threading.Thread] = None
    put_timeout: float = 4.0

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        if self.probe_every:
            self._prober = threading.Thread(target=self._probe_loop, daemon=True)
            self._prober.start()

    def stop(self) -> None:
        self._stop.set()
        for t in (self._thread, self._prober):
            if t is not None:
                t.join(timeout=self.write_deadline + 10)

    def snapshot(self) -> list[WriteRecord]:
        with self._lock:
            return list(self.acked)

    def acked_map(self) -> dict[str, str]:
        return {r.key: r.value for r in self.snapshot()}

    def _targets(self) -> list[int]:
        ids = sorted(self.ports)
        if self.leader_hint in self.ports:
            ids.remove(self.leader_hint)
            ids.insert(0, self.leader_hint)
        return ids

    def write_one(self, seq: int) -> Optional[WriteRecord]:
        """Writes `prefix/w-<seq>` until acknowledged (same key/value on every retry),
        or gives up after `write_deadline` (recorded as an error)."""
        key, value = f"{self.prefix}/w-{seq:06d}", f"v{seq}"
        started = time.monotonic()
        attempts = 0
        while not self._stop.is_set() or attempts == 0:
            for node in self._targets():
                if self._stop.is_set() and attempts > 0:
                    return None
                attempts += 1
                t_attempt = time.monotonic()
                r = self.call(self.ports[node], "PUT", f"/kv/{key}", value.encode(),
                              timeout=self.put_timeout)
                if r is not None and r[0] == 200 and isinstance(r[1], dict):
                    self.leader_hint = node
                    self.uncertain.pop(key, None)
                    return WriteRecord(key, value, int(r[1].get("revision", 0)), node, started,
                                       (time.monotonic() - started) * 1000.0, attempts)
                self.attempts_failed += 1
                if len(self.failures) < 500:
                    self.failures.append((t_attempt, node, None if r is None else r[0],
                                          None if r is None else r[1],
                                          round((time.monotonic() - t_attempt) * 1000.0, 1)))
                if r is None or r[0] != 503:
                    # 503 = definitely not applied; anything else may still commit.
                    self.uncertain[key] = value
                if r is not None and isinstance(r[1], dict):
                    hint = int(r[1].get("leader", 0) or 0)
                    if hint in self.ports and hint != node:
                        self.leader_hint = hint
                        break
            if time.monotonic() - started > self.write_deadline:
                self.errors.append(f"{key}: not acknowledged within {self.write_deadline}s")
                return None
            time.sleep(0.02)
        return None

    def probe(self, rec: WriteRecord) -> None:
        """Linearizable read of an acknowledged key on another voter: a `404` or
        malformed `200` is an immediate stale-read failure, and a valid `200` must
        never show an older value (transport/503/504 errors during faults are transient)."""
        others = [n for n in self.ports if n != rec.node]
        if not others:
            return
        node = random.choice(others)
        r = self.call(self.ports[node], "GET", f"/kv/{rec.key}", timeout=3.0)
        if r is None:
            return
        status, body = r
        if status == 404:
            with self._lock:
                self.stale_reads.append(
                    f"{rec.key}@{rec.revision} read on {node}: HTTP 404 {body!r}")
            return
        if status != 200:
            return
        if (not isinstance(body, dict)
                or "value" not in body
                or "mod_rev" not in body
                or not isinstance(body["mod_rev"], int)
                or isinstance(body["mod_rev"], bool)):
            with self._lock:
                self.stale_reads.append(
                    f"{rec.key}@{rec.revision} read on {node}: malformed 200 {body!r}")
            return
        if body["mod_rev"] < rec.revision or body["value"] != rec.value:
            with self._lock:
                self.stale_reads.append(f"{rec.key}@{rec.revision} read on {node}: {body}")
            return
        with self._lock:
            self.probes_ok += 1

    def _run(self) -> None:
        seq = 0
        while not self._stop.is_set():
            rec = self.write_one(seq)
            seq += 1
            if rec is None:
                continue
            with self._lock:
                if self.acked and rec.revision <= self.acked[-1].revision:
                    self.errors.append(
                        f"non-monotonic revision {rec.revision} after {self.acked[-1].revision}")
                self.acked.append(rec)

    def _probe_loop(self) -> None:
        """Off the writer thread (a stalled voter must never slow the writer down):
        reads back the newest acknowledged write on another voter."""
        last = 0
        while not self._stop.is_set():
            recs = self.snapshot()
            if recs and (self.probes_ok == 0 or len(recs) >= last + self.probe_every):
                last = len(recs)
                self.probe(recs[-1])
                if self.probes_ok == 0:
                    time.sleep(0.02)
            else:
                time.sleep(0.01)


def latencies_between(recs: list[WriteRecord], t0: float, t1: float) -> list[float]:
    """Latencies of the writes that STARTED or were in flight within `[t0, t1]`."""
    return [r.latency_ms for r in recs
            if r.started <= t1 and r.started + r.latency_ms / 1000.0 >= t0]


def acked_during(
    recs: list[WriteRecord],
    t0: float,
    t1: float,
    *,
    exclude_node: Optional[int] = None,
) -> list[WriteRecord]:
    """Writes acknowledged strictly inside `(t0, t1)` (optionally excluding a stalled voter)."""
    out: list[WriteRecord] = []
    for r in recs:
        finished = r.started + r.latency_ms / 1000.0
        if t0 < finished < t1 and (exclude_node is None or r.node != exclude_node):
            out.append(r)
    return out


def verify_workload(name: str, wl: Workload) -> None:
    check(not wl.errors, f"{name}: workload errors: {wl.errors[:5]}")
    check(not wl.stale_reads, f"{name}: stale linearizable reads: {wl.stale_reads[:5]}")
    if wl.probe_every and len(wl.ports) > 1:
        check(wl.probes_ok > 0,
              f"{name}: zero successful follower linearizable probes")


def verify_stall_progress(name: str, metrics: dict[str, Any]) -> None:
    check(metrics["writes_in_stall_window"] > 0,
          f"{name}: quorum wrote nothing during the stall")
    check(metrics["writes_acked_during_stall"] > 0,
          f"{name}: no write acknowledged strictly before the stall ended")


class LeaderObserver:
    """Polls every voter's status; records any term with two self-declared leaders."""

    def __init__(self, cluster: Cluster, period: float = 0.1) -> None:
        self.cluster = cluster
        self.period = period
        self.leaders_by_term: dict[int, set[int]] = {}
        self.samples = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)

    def record(self, node: int, st: dict[str, Any]) -> None:
        if st.get("role") == "leader":
            self.leaders_by_term.setdefault(int(st.get("term", 0)), set()).add(node)
        self.samples += 1

    def dual_leaders(self) -> dict[int, list[int]]:
        return {t: sorted(n) for t, n in self.leaders_by_term.items() if len(n) > 1}

    def _run(self) -> None:
        while not self._stop.is_set():
            for i in VOTER_IDS:
                st = self.cluster.status(i, timeout=1.0)
                if st is not None:
                    self.record(i, st)
            time.sleep(self.period)


# ------------------------------------------------------------------------ scenarios


@dataclass
class Ctx:
    cluster: Cluster
    args: argparse.Namespace
    acked_total: dict[str, str] = field(default_factory=dict)
    workloads: list[Workload] = field(default_factory=list)
    partial: dict[str, Any] = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)

    def uncertain(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for wl in self.workloads:
            out.update(wl.uncertain)
        return out


def run_with_workload(ctx: Ctx, name: str, fault: Callable[[Workload], dict[str, Any]]
                      ) -> tuple[Workload, dict[str, Any]]:
    c = ctx.cluster
    wl = Workload({i: v.client_port for i, v in c.voters.items()}, f"chaos/{name}")
    ctx.workloads.append(wl)
    wl.start()
    try:
        time.sleep(ctx.args.warmup_seconds)
        recs = wl.snapshot()
        check(len(recs) > 0, f"{name}: no write acknowledged during warm-up")
        if wl.probe_every and wl.probes_ok == 0:
            wl.probe(recs[-1])
        metrics = fault(wl)
        ctx.partial.update(metrics)
        time.sleep(ctx.args.settle_seconds)
    finally:
        wl.stop()
    verify_workload(name, wl)
    acked = wl.acked_map()
    metrics["acked_writes"] = len(acked)
    metrics["failed_attempts"] = wl.attempts_failed
    metrics["linearizable_probes"] = wl.probes_ok
    ctx.acked_total.update(acked)
    return wl, metrics


def scenario_leader_kill(ctx: Ctx) -> dict[str, Any]:
    c = ctx.cluster
    box: dict[str, Any] = {}

    def fault(wl: Workload) -> dict[str, Any]:
        # The victim is chosen at fault time: leadership may have moved during warm-up.
        old = c.wait_leader(list(VOTER_IDS))
        survivors = [i for i in VOTER_IDS if i != old]
        killed_at = time.monotonic()
        c.sigkill(old)
        new = c.wait_leader(survivors, timeout=ctx.args.failover_sla_seconds * 3, exclude=old)
        elected = time.monotonic() - killed_at
        deadline = time.monotonic() + ctx.args.failover_sla_seconds * 3
        first_ack = None
        while time.monotonic() < deadline:
            after = [r for r in wl.snapshot() if r.started >= killed_at]
            if after:
                first_ack = after[0].started + after[0].latency_ms / 1000.0 - killed_at
                break
            time.sleep(0.02)
        check(first_ack is not None, "leader-kill: no write acknowledged after the kill")
        box.update(old=old, new=new)
        return {"killed_leader": old, "new_leader": new,
                "election_seconds": round(elected, 3),
                "first_ack_after_kill_seconds": round(float(first_ack or 0.0), 3)}

    wl, m = run_with_workload(ctx, "leader-kill", fault)
    check(m["election_seconds"] <= ctx.args.failover_sla_seconds,
          f"leader-kill: re-election took {m['election_seconds']}s "
          f"(SLA {ctx.args.failover_sla_seconds}s)")
    check(m["first_ack_after_kill_seconds"] <= ctx.args.failover_sla_seconds,
          f"leader-kill: writes resumed after {m['first_ack_after_kill_seconds']}s "
          f"(SLA {ctx.args.failover_sla_seconds}s)")
    after_new = [r for r in wl.snapshot() if r.node == box["new"]]
    check(len(after_new) > 0, "leader-kill: no write acknowledged by the new leader")
    old = int(box["old"])
    c.start(old)
    m["rejoin_catchup_seconds"] = round(
        c.wait_converged("chaos/leader-kill/", wl.acked_map(), allowed_extra=wl.uncertain), 3)
    st = c.status(old)
    check(st is not None and st.get("role") == "follower",
          f"leader-kill: restarted voter did not rejoin as follower: {st}")
    return m


def _stall_metrics(
    wl: Workload,
    t0: float,
    t1: float,
    budget_ms: float,
    *,
    exclude_node: Optional[int] = None,
) -> dict[str, Any]:
    # Let a write that was in flight at the end of the window finish first.
    deadline = time.monotonic() + wl.write_deadline
    while time.monotonic() < deadline and not any(r.started > t1 for r in wl.snapshot()):
        time.sleep(0.02)
    recs = wl.snapshot()
    lat = latencies_between(recs, t0, t1)
    acked_in = acked_during(recs, t0, t1, exclude_node=exclude_node)
    p95 = percentile(lat, 95.0)
    base = [r.latency_ms for r in recs if r.started + r.latency_ms / 1000.0 < t0]
    near = [(round(r.started - t0, 3), round(r.latency_ms, 1), r.node, r.attempts)
            for r in recs if t0 - 1.0 <= r.started <= t1 + 1.0][:40]
    return {"writes_in_stall_window": len(lat), "writes_acked_during_stall": len(acked_in),
            "p95_ms": round(p95, 2),
            "baseline_p50_ms": round(percentile(base, 50.0), 2),
            "baseline_p95_ms": round(percentile(base, 95.0), 2), "baseline_writes": len(base),
            "timeline_near_window": near,
            "failed_attempts_near_window": [
                (round(t - t0, 3), n, st, body, ms) for (t, n, st, body, ms) in wl.failures
                if t0 - 1.0 <= t <= t1 + 1.0][:20],
            "failed_attempts_so_far": wl.attempts_failed,
            "p50_ms": round(percentile(lat, 50.0), 2),
            "max_ms": round(max(lat) if lat else 0.0, 2), "p95_budget_ms": budget_ms}


def _stall(ctx: Ctx, name: str, target: str, how: str) -> tuple[Workload, dict[str, Any]]:
    """Stalls one voter for `--stall-seconds` (`how`: `sigstop` or `wal`; `target`:
    `follower` or `leader`, resolved at fault time). Records whether leadership moved."""
    c = ctx.cluster

    def fault(wl: Workload) -> dict[str, Any]:
        leader = c.wait_leader(list(VOTER_IDS))
        victim = leader if target == "leader" else next(i for i in VOTER_IDS if i != leader)
        stall = c.voters[victim].stall_file
        t0 = time.monotonic()
        if how == "sigstop":
            c.sigstop(victim)
        else:
            stall.write_text("stall\n")
        held = None
        elected = None
        t1: Optional[float] = None
        try:
            if how == "sigstop" and target == "leader":
                others = [i for i in VOTER_IDS if i != victim]
                c.wait_leader(others, timeout=ctx.args.failover_sla_seconds * 3, exclude=victim)
                elected = round(time.monotonic() - t0, 3)
                # Require at least one write acknowledged by the surviving majority
                # strictly BEFORE resuming the SIGSTOPped leader.
                ack_deadline = t0 + ctx.args.failover_sla_seconds * 3
                while time.monotonic() < ack_deadline:
                    if acked_during(wl.snapshot(), t0, time.monotonic(), exclude_node=victim):
                        break
                    time.sleep(0.02)
            time.sleep(max(0.0, ctx.args.stall_seconds - (time.monotonic() - t0)))
            if how == "wal":
                st = c.status(victim)
                held = None if st is None else st.get("wal_stalls")
            t1 = time.monotonic()
        finally:
            if t1 is None:
                t1 = time.monotonic()
            if how == "sigstop":
                c.sigcont(victim)
            else:
                stall.unlink(missing_ok=True)
        excl = victim if (how == "sigstop" and target == "leader") else None
        m = _stall_metrics(wl, t0, t1, ctx.args.stall_p95_ms, exclude_node=excl)
        others = [i for i in VOTER_IDS if i != victim]
        m.update({"stalled_voter": victim, "stalled_role": target, "leader_before": leader,
                  "leader_after": c.agreed_leader(others) or c.agreed_leader(list(VOTER_IDS)),
                  "stall_seconds": round(t1 - t0, 3), "wal_stalls": held,
                  "election_seconds": elected})
        return m

    wl, m = run_with_workload(ctx, name, fault)
    verify_stall_progress(name, m)
    moved = m["leader_after"] != m["leader_before"]
    m["leadership_moved"] = moved
    if how == "wal" and target == "leader" and moved and not ctx.args.strict_leader_disk_stall:
        # Known rk-raft-store-ha behaviour (intermittent): a stalled LEADER WAL can make
        # the leader stop heartbeating until the followers re-elect. Reported, not fatal
        # (the graph criterion is p95 + zero loss); `--strict-leader-disk-stall` fails.
        ctx.findings.append(
            f"{name}: leadership moved {m['leader_before']} -> {m['leader_after']} during a "
            f"{ctx.args.stall_seconds}s leader WAL stall (max write {m['max_ms']}ms)")
    elif not (how == "sigstop" and target == "leader"):
        check(not moved,
              f"{name}: leadership moved {m['leader_before']} -> {m['leader_after']} "
              f"during a {target} stall")
    if not (how == "sigstop" and target == "leader"):
        check(m["p95_ms"] <= ctx.args.stall_p95_ms,
              f"{name}: p95 {m['p95_ms']}ms > {ctx.args.stall_p95_ms}ms during a "
              f"{ctx.args.stall_seconds}s {target} stall")
    if how == "wal":
        check(bool(m["wal_stalls"]), f"{name}: the stall hook never held a WAL write: {m}")
    m["catchup_seconds"] = round(
        c.wait_converged(f"chaos/{name}/", wl.acked_map(), allowed_extra=wl.uncertain), 3)
    victim = int(m["stalled_voter"])
    st = c.status(victim)
    if target == "leader" and how == "sigstop":
        check(st is not None and st.get("role") == "follower",
              f"{name}: deposed leader did not step down: {st}")
    return wl, m


def scenario_process_stall(ctx: Ctx) -> dict[str, Any]:
    return _stall(ctx, "process-stall", "follower", "sigstop")[1]


def scenario_leader_stall(ctx: Ctx) -> dict[str, Any]:
    """SIGSTOP of the LEADER for the stall window: the majority must re-elect within the
    failover SLA and keep committing; the deposed leader rejoins as a follower."""
    _, m = _stall(ctx, "leader-stall", "leader", "sigstop")
    new = m["leader_after"]
    check(bool(new) and new != m["stalled_voter"],
          f"leader-stall: the majority did not elect a new leader: {m}")
    check(m["election_seconds"] is not None
          and m["election_seconds"] <= ctx.args.failover_sla_seconds,
          f"leader-stall: re-election took {m['election_seconds']}s "
          f"(SLA {ctx.args.failover_sla_seconds}s)")
    return m


def scenario_disk_stall(ctx: Ctx) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for role in ("follower", "leader"):
        out[role] = _stall(ctx, f"disk-stall-{role}", role, "wal")[1]
    return out


def scenario_partition(ctx: Ctx) -> dict[str, Any]:
    c = ctx.cluster
    stale_keys: list[str] = []
    stale_results: list[Any] = []
    box: dict[str, int] = {}

    def fault(wl: Workload) -> dict[str, Any]:
        old = c.wait_leader(list(VOTER_IDS))
        majority = [i for i in VOTER_IDS if i != old]
        box["old"] = old
        t0 = time.monotonic()
        c.isolate(old, True)
        try:
            for n in range(ctx.args.stale_writes):
                key = f"chaos/partition/stale-{n:03d}"
                r = http_call(c.voters[old].client_port, "PUT", f"/kv/{key}", b"stale", timeout=10.0)
                stale_keys.append(key)
                stale_results.append(None if r is None else r[0])
                check(not (r is not None and r[0] == 200),
                      f"partition: isolated minority ACKNOWLEDGED {key}: {r}")
            lin = http_call(c.voters[old].client_port, "GET", "/kv/chaos/partition/w-000000",
                            timeout=10.0)
            check(not (lin is not None and lin[0] == 200),
                  f"partition: isolated minority served a linearizable read: {lin}")
            new = c.wait_leader(majority, timeout=ctx.args.failover_sla_seconds * 3, exclude=old)
            elected = time.monotonic() - t0
            during = len([r for r in wl.snapshot() if r.started >= t0 and r.node == new])
            deadline = time.monotonic() + ctx.args.failover_sla_seconds * 3
            while during == 0 and time.monotonic() < deadline:
                time.sleep(0.05)
                during = len([r for r in wl.snapshot() if r.started >= t0 and r.node == new])
            check(during > 0, "partition: the majority acknowledged no write")
            time.sleep(ctx.args.partition_seconds)
        finally:
            c.isolate(old, False)
        return {"isolated_leader": old, "majority_leader": new,
                "election_seconds": round(elected, 3), "stale_write_statuses": stale_results,
                "majority_writes_during_partition": len(
                    [r for r in wl.snapshot() if r.started >= t0 and r.node == new])}

    wl, m = run_with_workload(ctx, "partition", fault)
    expected = wl.acked_map()
    m["heal_converge_seconds"] = round(
        c.wait_converged("chaos/partition/w-", expected, allowed_extra=wl.uncertain), 3)
    for i in VOTER_IDS:
        items = c.local_items(i, "chaos/partition/stale-") or {}
        check(not items, f"partition: voter {i} holds unacknowledged minority writes: "
                         f"{sorted(items)[:5]}")
    st = c.status(box["old"])
    check(st is not None and st.get("role") == "follower",
          f"partition: healed old leader is not a follower: {st}")
    return m


SCENARIOS: dict[str, Callable[[Ctx], dict[str, Any]]] = {
    "leader-kill": scenario_leader_kill,
    "process-stall": scenario_process_stall,
    "leader-stall": scenario_leader_stall,
    "disk-stall": scenario_disk_stall,
    "partition": scenario_partition,
}


# --------------------------------------------------------------------------- main


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    p.add_argument("--bin-dir", type=pathlib.Path,
                   default=os.environ.get("RK_HA_CHAOS_BIN_DIR"),
                   help=f"directory holding the release {BIN_NAME}")
    p.add_argument("--work-dir", type=pathlib.Path, default=None)
    p.add_argument("--keep-work-dir", action="store_true")
    p.add_argument("--report-out", type=pathlib.Path, default=None)
    p.add_argument("--scenarios", default=",".join(ALL_SCENARIOS),
                   help="comma-separated subset of " + ",".join(ALL_SCENARIOS))
    p.add_argument("--failover-sla-seconds", type=float, default=5.0)
    p.add_argument("--stall-seconds", type=float, default=2.0)
    p.add_argument("--stall-p95-ms", type=float, default=250.0)
    p.add_argument("--warmup-seconds", type=float, default=1.5)
    p.add_argument("--settle-seconds", type=float, default=1.5)
    p.add_argument("--partition-seconds", type=float, default=2.0)
    p.add_argument("--stale-writes", type=int, default=3)
    p.add_argument("--strict-leader-disk-stall", action="store_true",
                   help="fail when a leader WAL stall moves leadership (default: report it)")
    p.add_argument("--raft-tick-ms", type=int, default=100)
    p.add_argument("--write-timeout-ms", type=int, default=2000)
    args = p.parse_args(argv)
    names = [s.strip() for s in str(args.scenarios).split(",") if s.strip()]
    unknown = [s for s in names if s not in SCENARIOS]
    if unknown or not names:
        p.error(f"unknown --scenarios {unknown}; choose from {','.join(ALL_SCENARIOS)}")
    args.scenario_list = names
    if args.bin_dir is None:
        p.error("--bin-dir (or RK_HA_CHAOS_BIN_DIR) is required")
    if args.stall_seconds <= 0 or args.failover_sla_seconds <= 0 or args.stale_writes < 1:
        p.error("--stall-seconds, --failover-sla-seconds and --stale-writes must be positive")
    return args


def verify_global(ctx: Ctx, observer: LeaderObserver) -> dict[str, Any]:
    c = ctx.cluster
    check(all(v.alive for v in c.voters.values()), "not every voter is running at the end")
    seconds = c.wait_converged("chaos/", ctx.acked_total, allowed_extra=ctx.uncertain())
    statuses = {i: c.status(i) for i in VOTER_IDS}
    revisions = {i: (s or {}).get("revision") for i, s in statuses.items()}
    check(len(set(revisions.values())) == 1, f"voters disagree on the revision: {revisions}")
    dual = observer.dual_leaders()
    check(not dual, f"two leaders in one term: {dual}")
    return {"acked_writes_total": len(ctx.acked_total), "lost_acked_writes": 0,
            "uncertain_unacked_writes": len(ctx.uncertain()),
            "final_converge_seconds": round(seconds, 3), "final_revisions": revisions,
            "status_samples": observer.samples,
            "terms_with_a_leader": len(observer.leaders_by_term), "dual_leader_terms": dual}


def run_gate(args: argparse.Namespace) -> dict[str, Any]:
    binary = pathlib.Path(args.bin_dir) / BIN_NAME
    check(binary.is_file() and os.access(binary, os.X_OK), f"{binary} is not an executable")
    work: Optional[pathlib.Path] = None
    cluster: Optional[Cluster] = None
    observer: Optional[LeaderObserver] = None
    ctx: Optional[Ctx] = None
    report: dict[str, Any] = {
        "gate": GATE, "binary": str(binary), "binary_sha256": sha256_file(binary),
        "work_dir": "", "voters": list(VOTER_IDS), "scenarios": [],
        "settings": {k: v for k, v in vars(args).items() if isinstance(v, (int, float, str, list))},
        "started_unix": time.time(), "passed": False,
    }
    started = time.monotonic()
    prev_sig: dict[int, Any] = {}
    is_main = threading.current_thread() is threading.main_thread()
    if is_main:
        def _on_signal(signum: int, _frame: Any) -> None:
            raise SignalInterrupt(signum)

        for sig in (signal.SIGTERM, signal.SIGINT):
            prev_sig[sig] = signal.getsignal(sig)
            signal.signal(sig, _on_signal)
    try:
        work = args.work_dir or pathlib.Path(tempfile.mkdtemp(prefix="rk-ha-chaos-"))
        work.mkdir(parents=True, exist_ok=True)
        report["work_dir"] = str(work)
        cluster = Cluster(binary, work, tick_ms=args.raft_tick_ms,
                          write_timeout_ms=args.write_timeout_ms)
        observer = LeaderObserver(cluster)
        ctx = Ctx(cluster, args)
        cluster.bootstrap()
        leader = cluster.wait_leader(list(VOTER_IDS))
        report["initial_leader"] = leader
        report["boot_seconds"] = round(time.monotonic() - started, 3)
        observer.start()
        for name in args.scenario_list:
            entry: dict[str, Any] = {"name": name, "passed": False}
            report["scenarios"].append(entry)
            ctx.partial = {}
            entry["partial_metrics"] = ctx.partial
            t = time.monotonic()
            print(f"[{GATE}] scenario {name} ...", flush=True)
            entry["metrics"] = SCENARIOS[name](ctx)
            entry.pop("partial_metrics", None)
            entry["seconds"] = round(time.monotonic() - t, 3)
            entry["passed"] = True
            print(f"[{GATE}] scenario {name} PASS {json.dumps(entry['metrics'])}", flush=True)
        observer.stop()
        report["summary"] = verify_global(ctx, observer)
        report["passed"] = True
    except GateError as e:
        report["error"] = str(e)
        if cluster is not None:
            for i in VOTER_IDS:
                report.setdefault("voter_log_tails", {})[str(i)] = cluster.tail_log(i)
    except SignalInterrupt as e:
        report["error"] = str(e)
        report["signal"] = e.signum
    finally:
        if is_main:
            for sig in prev_sig:
                signal.signal(sig, signal.SIG_IGN)
        try:
            if observer is not None:
                observer._stop.set()
            report["findings"] = ctx.findings if ctx is not None else []
            if cluster is not None:
                cluster.teardown()
            if observer is not None:
                observer.stop()
            report["duration_seconds"] = round(time.monotonic() - started, 3)
            if work is not None and not args.keep_work_dir and args.work_dir is None:
                try:
                    shutil.rmtree(work)
                except OSError as rm_err:
                    report["work_dir_removed"] = False
                    report["passed"] = False
                    msg = f"failed to remove temporary work dir {work}: {rm_err}"
                    report["error"] = (
                        f"{report['error']}; {msg}" if report.get("error") else msg
                    )
                else:
                    if work.exists():
                        report["work_dir_removed"] = False
                        report["passed"] = False
                        msg = f"temporary work dir {work} still exists after removal"
                        report["error"] = (
                            f"{report['error']}; {msg}" if report.get("error") else msg
                        )
                    else:
                        report["work_dir_removed"] = True
        finally:
            if is_main:
                for sig, handler in prev_sig.items():
                    signal.signal(sig, handler)
    return report


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    report = run_gate(args)
    text = json.dumps(report, indent=2, sort_keys=True, default=str)
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(text + "\n")
    print(text, flush=True)
    status = "PASS" if report["passed"] else f"FAIL: {report.get('error')}"
    print(f"[{GATE}] {status}", flush=True)
    if report["passed"]:
        return 0
    if "signal" in report:
        return 128 + int(report["signal"])
    return 1


def load_tests(loader: Any, standard_tests: Any, pattern: Any) -> Any:
    """`python3 -m unittest tools/ha-chaos/test_ha_chaos.py` runs `test_unit.py`."""
    here = str(pathlib.Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import test_unit  # noqa: PLC0415

    standard_tests.addTests(loader.loadTestsFromModule(test_unit))
    return standard_tests


if __name__ == "__main__":
    sys.exit(main())
