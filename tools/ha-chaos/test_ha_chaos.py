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
  leader-stall     SIGSTOP the leader for `leader_stall_window_seconds` =
                   max(`--stall-seconds`, `leader_stall_budget_seconds`) (5 s at the
                   default `--raft-tick-ms 100`): the majority re-elects within the
                   Raft-derived budget AND acknowledges a write inside that fixed
                   window (bounded probe writes go straight to the surviving voters;
                   the SIGCONT deadline is fixed before the SIGSTOP and never
                   extended), the deposed leader rejoins as a follower. The budget is
                   `2 * election_max + 1 s` (PreVote is silently dropped while the
                   peer still holds the stopped leader's lease, and a failed
                   PreCandidate waits a full randomized election timeout, as in
                   etcd-raft); `--failover-sla-seconds` stays the leader-kill SLA.
  disk-stall       2 s WAL stall on a follower, then on the leader
                   (`--fault-wal-stall-file`): write
                   p95 stays <= `--stall-p95-ms` (default 250 ms, graph exit
                   criterion; the first 2 s of a longer stall are also evaluated on
                   their own), zero loss, catch-up. A follower stall must not
                   move leadership; a leader stall that does is reported under
                   `findings` (`--strict-leader-disk-stall` makes it fatal).
  partition        isolate the leader (a minority of one): it never acknowledges a
                   write and never gives a definitive answer (`200`, `404`, ...) to a
                   linearizable read -- only `503`/`504`/transport error/timeout --,
                   the majority elects a new leader and keeps committing, and after
                   heal all voters converge with none of the minority's
                   unacknowledged writes.
  lease-fencing    `kube-scheduler` / `kube-controller-manager` Lease leader election
                   (two competing candidates each, client-go semantics: RV-guarded
                   `coordination.k8s.io/v1` acquire / renew / takeover through the
                   voters' `PUT /kv/<key>?if_mod_rev=<rv>`) across normal operation,
                   a Raft-leader SIGKILL, SIGSTOP stall and partition, a stalled
                   holder and a partitioned holder: two holders NEVER hold
                   overlapping active leases, a takeover only happens after
                   `leaseDurationSeconds` expiry, and the deposed holder's stale-RV
                   renewal is fenced with `409 Conflict`. Controller writes are fenced
                   on the writer's Lease token in ONE atomic store transaction
                   (`PUT /kv/<obj>?if_mod_rev=<rv>&fence_key=<lease>&fence_mod_rev=<token>`):
                   after every takeover the deposed holder's delayed write is
                   delivered BEFORE the new holder touches the protected object (its
                   object RV still matches) and MUST be rejected (`409`) on the stale
                   Lease token alone without touching the object; the new holder's
                   fenced write is accepted afterwards.

Throughout, a status observer asserts there are never two leaders in the same term
and the sequential writer asserts acknowledged revisions strictly increase
(real-time order == commit order) while follower linearizable reads never return a
value older than an already-acknowledged write. Any exception on a background
worker thread (writer, prober, observer, lease elector) fails the run.

The report distinguishes a diagnostic run from a gate run: `counts_for_gate` is
true only when the run passed, every scenario in `REQUIRED_GATE_SCENARIOS` ran and
passed, the stall / p95 / failover / partition settings are at least as strict as
the graph exit criteria, real-server evidence was collected, global verification
completed and teardown was clean; otherwise `gate_exclusions` lists why. A passing
run that does not count for the gate exits 3 unless `--diagnostic` is given.

Teardown (in `finally:`) SIGCONTs and kills every voter process group (the leader
stays unreaped until every group signal was sent, so its PGID cannot be recycled),
escalates to SIGKILL, and keeps the work dir (failing the run) when a voter cannot
be reaped. SIGTERM/SIGINT are deferred -- never ignored -- around child spawning and
during cleanup and report publication, then applied to the verdict (exit
`128 + signum`). `--report-out` is published atomically (same-directory
`O_CREAT|O_EXCL|O_NOFOLLOW` temp file, fsync, `os.replace`) for EVERY terminal
verdict, including argument and preflight failures; a provisional FAIL replaces a
stale report first (removed when even that cannot be written). The verdict has ONE
commit point (`publish_final`): signals before it fail the run, signals after it are
absorbed; a failed final publication is a FAIL on stdout and in the exit code, so the
file, stdout and the exit status always agree.

Final verification waits (bounded) for ordinary Raft catch-up of every key the suite
wrote (`chaos/` and `leases/`) and equal valid revisions on all three voters.

`python3 -m unittest tools/ha-chaos/test_ha_chaos.py` runs the offline unit suite
in the sibling `test_unit.py` (see `load_tests`).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import pathlib
import random
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Optional

GATE = "test-ha-chaos"
BIN_NAME = "rustkube-server-single"
VOTER_IDS = (1, 2, 3)
CLUSTER_TOKEN = "rk-ha-chaos"
ALL_SCENARIOS = ("leader-kill", "process-stall", "leader-stall", "disk-stall", "partition",
                 "lease-fencing")
# Scenarios that must ALL run and pass for a report to count for the gate.
REQUIRED_GATE_SCENARIOS = ("leader-kill", "process-stall", "disk-stall", "partition",
                           "lease-fencing")
# Graph exit criteria (`test-ha-chaos`, `three-node-ha`): settings looser than these
# make a run diagnostic-only.
GATE_MIN_STALL_SECONDS = 2.0
GATE_MAX_STALL_P95_MS = 250.0
GATE_MAX_FAILOVER_SLA_SECONDS = 5.0
GATE_MIN_PARTITION_SECONDS = 2.0
# Default `--raft-tick-ms`; a slower tick loosens the Raft-derived leader-stall budget,
# so a run with a larger tick is diagnostic-only.
DEFAULT_RAFT_TICK_MS = 100
GATE_MAX_RAFT_TICK_MS = DEFAULT_RAFT_TICK_MS
# Mirror of `NodeConfig::new` in `crates/rk-raft-store/src/ha/node.rs`: `election_ticks`
# is 10 and `randomize()` draws the election timeout from `[election_ticks,
# 2 * election_ticks)` ticks.
RAFT_ELECTION_TICKS = 10
# One request round trip / scheduling slack on top of two election timeouts.
LEADER_STALL_SLACK_SECONDS = 1.0
# Exit status of a run that passed but does not count for the gate (without --diagnostic).
EXIT_NOT_GATE_ELIGIBLE = 3
# Max lateness of a scheduled SIGCONT / WAL-stall release.
MAX_RESUME_LATENESS_SECONDS = 0.5



def election_max_seconds(raft_tick_ms: float,
                         election_ticks: int = RAFT_ELECTION_TICKS) -> float:
    """Upper bound of one randomized election timeout (`2 * election_ticks` ticks)."""
    return 2.0 * election_ticks * float(raft_tick_ms) / 1000.0


def leader_stall_budget_seconds(raft_tick_ms: float,
                                election_ticks: int = RAFT_ELECTION_TICKS) -> float:
    """Deadline for the majority to re-elect after a leader SIGSTOP:
    `2 * election_max + LEADER_STALL_SLACK_SECONDS` (5.0 s at `raft_tick_ms=100`).

    The first follower's election timeout fires up to `election_max` after the last
    heartbeat; its PreVote is silently dropped by the peer that still holds the
    stopped leader's lease (check-quorum), so the PreCandidate waits a second full
    randomized election timeout before retrying, plus one round trip -- upstream
    etcd-raft behaviour, NOT a harness tolerance."""
    return round(2.0 * election_max_seconds(raft_tick_ms, election_ticks)
                 + LEADER_STALL_SLACK_SECONDS, 3)


def leader_stall_window_seconds(stall_seconds: float, raft_tick_ms: float,
                                election_ticks: int = RAFT_ELECTION_TICKS) -> float:
    """How long the leader-stall holds SIGSTOP: never shorter than `--stall-seconds`
    nor than the derived budget, so the election AND a majority ack can land BEFORE
    the scheduled SIGCONT."""
    return max(float(stall_seconds), leader_stall_budget_seconds(raft_tick_ms, election_ticks))


LEASE_NAMES = ("kube-scheduler", "kube-controller-manager")
LEASE_NAMESPACE = "kube-system"
LEASE_KEY_PREFIX = f"leases/{LEASE_NAMESPACE}/"
# Every key prefix the suite writes (final catch-up verification covers all of them).
LEASE_ROOT_PREFIX = "leases/"
# The object a lease holder's controller writes under its fencing token.
FENCED_KEY_PREFIX = "chaos/lease-fencing/"


class GateError(Exception):
    """A gate assertion failed (never `assert`: the gate must hold under -O/-OO)."""


class SignalInterrupt(BaseException):
    """Raised by SIGTERM/SIGINT handlers so `finally:` teardown always runs."""

    def __init__(self, signum: int) -> None:
        self.signum = signum
        super().__init__(f"interrupted by {signal_name(signum)}")


def signal_name(signum: int) -> str:
    try:
        return signal.Signals(signum).name
    except ValueError:
        return f"signal {signum}"


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def _pos_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x > 0


def _nonneg_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _as_int(x: Any) -> int:
    """A leader hint as int (0 when absent or malformed: hints are advisory)."""
    return x if isinstance(x, int) and not isinstance(x, bool) else 0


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


def wait_for(pred: Callable[[], Any], timeout: float, msg: str, period: float = 0.02) -> Any:
    """Polls `pred` until truthy (returns its value) or raises `GateError(msg)`."""
    deadline = time.monotonic() + timeout
    while True:
        v = pred()
        if v:
            return v
        if time.monotonic() >= deadline:
            raise GateError(f"{msg} (within {timeout:.1f}s)")
        time.sleep(period)


# ------------------------------------------------------------------------- signals


class SignalCoordinator:
    """SIGTERM/SIGINT policy for the harness (main thread only).

    * normal: the handler raises `SignalInterrupt` so `finally:` teardown runs;
    * `deferred()` critical sections (child spawn -> ownership registration): the
      signal is recorded and raised when the outermost section exits, so a child is
      never created without being owned by teardown;
    * cleanup (`begin_cleanup()`): the signal is only recorded; it is applied to the
      verdict (`passed = False`, exit `128 + signum`) once cleanup and report
      publication finished;
    * frozen (`freeze()`, the single verdict COMMIT POINT -- see `publish_final`): the
      verdict is final; a later signal is ABSORBED (recorded in `absorbed`, reported
      on stderr) because the committed report, stdout and the exit code must agree.

    The handler stays installed throughout -- never `SIG_IGN`, which children would
    inherit across `exec`.
    """

    SIGNALS = (signal.SIGTERM, signal.SIGINT)

    def __init__(self) -> None:
        self.pending: Optional[int] = None
        self.delivered = False
        self.depth = 0
        self.cleanup = False
        self.frozen = False
        self.absorbed: list[int] = []
        self.installed = False
        self._prev: dict[int, Any] = {}

    def install(self) -> bool:
        if self.installed:
            return True
        if threading.current_thread() is not threading.main_thread():
            return False
        for sig in self.SIGNALS:
            self._prev[int(sig)] = signal.getsignal(sig)
            signal.signal(sig, self._handler)
        self.installed = True
        return True

    def restore(self) -> None:
        if not self.installed:
            return
        for sig, handler in self._prev.items():
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
        self._prev.clear()
        self.installed = False

    def _handler(self, signum: int, _frame: Any) -> None:
        if self.frozen:
            self.absorbed.append(signum)
            return
        if self.pending is None:
            self.pending = signum
        if self.depth == 0 and not self.cleanup and not self.delivered:
            self.delivered = True
            raise SignalInterrupt(signum)

    @contextlib.contextmanager
    def deferred(self) -> Iterator[None]:
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1
        if (self.depth == 0 and not self.cleanup and self.pending is not None
                and not self.delivered):
            self.delivered = True
            raise SignalInterrupt(self.pending)

    def begin_cleanup(self) -> None:
        self.cleanup = True

    def freeze(self) -> None:
        """The verdict commit point: from here on signals are absorbed, never applied."""
        self.cleanup = True
        self.frozen = True


@contextlib.contextmanager
def signals_blocked() -> Iterator[None]:
    """Blocks SIGTERM/SIGINT delivery to the main thread (best effort; a signal that
    arrives meanwhile is delivered on exit from the block)."""
    mask = getattr(signal, "pthread_sigmask", None)
    if mask is None or threading.current_thread() is not threading.main_thread():
        yield
        return
    old = mask(signal.SIG_BLOCK, SignalCoordinator.SIGNALS)
    try:
        yield
    finally:
        mask(signal.SIG_SETMASK, old)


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


def read_fenced(r: Optional[tuple[int, Any]]) -> bool:
    """An isolated minority's linearizable read is fenced only when it is refused with
    a retriable unavailability (`503`/`504`) or not answered (transport error /
    timeout). ANY other answer -- `200`, a stale `404`, any `2xx`/`3xx`/`4xx` -- is a
    definitive (possibly stale) read."""
    return r is None or r[0] in (503, 504)


def check_minority_read_fenced(what: str, r: Optional[tuple[int, Any]]) -> None:
    check(read_fenced(r),
          f"partition: isolated minority gave a definitive linearizable read for {what}: {r}")


# -------------------------------------------------------------------------- proxy


class Link:
    """One-directional TCP relay (voter i -> voter j's raft listener) that can drop."""

    def __init__(self, target_port: int,
                 before_register: Optional[Callable[[], None]] = None) -> None:
        self.target_port = target_port
        self._blocked = threading.Event()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._socks: list[socket.socket] = []
        # Test hook: runs between the upstream connect and the registration.
        self._before_register = before_register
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
            hook = self._before_register
            if hook is not None:
                hook()
            if not self._register(client, upstream):
                self.refused += 1
                _close(client)
                _close(upstream)
                continue
            self.accepted += 1
            for a, b in ((client, upstream), (upstream, client)):
                threading.Thread(target=_pump, args=(a, b), daemon=True).start()

    def _register(self, client: socket.socket, upstream: socket.socket) -> bool:
        """Re-checks `blocked` UNDER the registry lock: `set_blocked(True)` raises the
        flag before draining the registry under the same lock, so a pair is either
        drained by it or refused here -- never relayed across a partition."""
        with self._lock:
            if self._blocked.is_set() or self._stop.is_set():
                return False
            self._socks.extend((client, upstream))
            return True

    @property
    def blocked(self) -> bool:
        return self._blocked.is_set()

    def registered(self) -> int:
        with self._lock:
            return len(self._socks)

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
        # Never reaps: an exited group leader stays a zombie (PGID reserved) until
        # teardown / `sigkill` has signalled its whole group.
        return self.proc is not None and not _exited_unreaped(self.proc)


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
    # Group signals only while the leader is unreaped (its PGID cannot be recycled).
    if pgid is not None and (v.proc is None or v.proc.returncode is None):
        try:
            os.killpg(pgid, sig)
        except OSError:
            pass
    if v.proc is not None and v.proc.returncode is None:
        try:
            os.kill(v.proc.pid, sig)
        except OSError:
            pass


def _exited_unreaped(proc: subprocess.Popen[bytes]) -> bool:
    """Whether `proc` exited, WITHOUT reaping it (its PID/PGID stay reserved)."""
    if proc.returncode is not None:
        return True
    waitid = getattr(os, "waitid", None)
    if waitid is None:  # pragma: no cover - non-Linux fallback (reaps)
        return proc.poll() is not None
    try:
        info = waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return True
    return info is not None


def _reap(proc: subprocess.Popen[bytes], timeout: float) -> bool:
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    return True


class Cluster:
    """Three voter processes behind a full mesh of per-direction proxies."""

    def __init__(self, binary: pathlib.Path, work: pathlib.Path, tick_ms: int = 100,
                 write_timeout_ms: int = 2000,
                 signals: Optional[SignalCoordinator] = None) -> None:
        self.binary = binary
        self.work = work
        self.tick_ms = tick_ms
        self.write_timeout_ms = write_timeout_ms
        self.signals = signals if signals is not None else SignalCoordinator()
        self.pki = work / "pki"
        self.voters: dict[int, Voter] = {}
        for i in VOTER_IDS:
            self.voters[i] = Voter(
                node_id=i, raft_port=free_port(), client_port=free_port(),
                data_dir=work / f"node-{i}", log_path=work / f"node-{i}.log",
                # F-170: the release binary accepts the stall control only inside
                # the voter's data dir (outside its ha/ store).
                stall_file=work / f"node-{i}" / "fault-wal-stall")
        self.links: dict[tuple[int, int], Any] = {}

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
        argv = self.argv(i)
        log = v.log_path.open("ab")
        try:
            # SIGTERM/SIGINT landing between the fork and the ownership registration is
            # deferred until `v.proc` holds the child, so teardown always owns it.
            with self.signals.deferred():
                proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL, start_new_session=True)
                v.proc = proc
                v.pgid = proc.pid
                v.stopped = False
        finally:
            log.close()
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

    def teardown(self, reap_timeout: float = 10.0) -> list[str]:
        """Stops every owned voter process group; returns failures (empty = clean).

        Every group signal (SIGCONT/SIGTERM, then SIGCONT/SIGKILL) is sent while the
        group leader is still unreaped, so its PGID cannot be recycled under us. A
        voter that still cannot be reaped after a SIGKILL escalation keeps its
        ownership (`proc`/`pgid`) and is reported -- the caller must then fail the run
        and keep the work dir.
        """
        failures: list[str] = []
        active = [v for v in self.voters.values() if v.proc is not None or v.pgid is not None]
        for v in active:
            _signal_voter(v, signal.SIGCONT)
            _signal_voter(v, signal.SIGTERM)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if all(v.proc is None or _exited_unreaped(v.proc) for v in active):
                break
            time.sleep(0.02)
        for v in active:
            # Also kills grandchildren left in the group by an already-exited leader.
            _signal_voter(v, signal.SIGCONT)
            _signal_voter(v, signal.SIGKILL)
        for v in active:
            if v.proc is None:
                v.pgid = None
                v.stopped = False
                continue
            reaped = _reap(v.proc, reap_timeout)
            if not reaped:
                _signal_voter(v, signal.SIGKILL)
                reaped = _reap(v.proc, reap_timeout)
            if not reaped:
                failures.append(
                    f"voter {v.node_id} (pid {v.proc.pid}) was not reaped after SIGKILL; "
                    f"ownership and work dir retained")
                continue
            v.proc = None
            v.pgid = None
            v.stopped = False
        for link in self.links.values():
            link.close()
        self.links.clear()
        return failures

    # -- observation
    def status(self, i: int, timeout: float = 2.0) -> Optional[dict[str, Any]]:
        v = self.voters[i]
        if not v.alive or v.stopped:
            return None
        r = http_call(v.client_port, "GET", "/raft/status", timeout=timeout)
        if r is None or r[0] != 200 or not isinstance(r[1], dict):
            return None
        return r[1]

    def agreed_leader(self, among: list[int], timeout: float = 2.0) -> int:
        """The leader every voter in `among` agrees on (and who says so), else 0."""
        seen = []
        for i in among:
            st = self.status(i, timeout=timeout)
            if st is None:
                return 0
            seen.append(_as_int(st.get("leader", 0)))
        if not seen or len(set(seen)) != 1 or seen[0] not in among:
            return 0
        st = self.status(seen[0], timeout=timeout)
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


_ROLES = ("follower", "pre-candidate", "candidate", "leader")


def status_schema_ok(node: int, st: Any) -> bool:
    """A `/raft/status` answer carries the real server's schema (not a stand-in)."""
    if not isinstance(st, dict):
        return False
    return (st.get("id") == node and st.get("role") in _ROLES
            and all(_nonneg_int(st.get(k)) for k in ("term", "leader", "commit", "applied",
                                                       "revision", "wal_stalls"))
            and st.get("voters") == list(VOTER_IDS) and st.get("poisoned") is False
            and isinstance(st.get("membership_voters"), list))


def collect_server_evidence(cluster: Cluster, timeout: float = 5.0) -> dict[str, Any]:
    """Evidence that the voters are the real `rustkube-server-single --ha-voter`: the
    DER CA minted by `ha-pki` and the full `/raft/status` schema on every voter
    (polled briefly: `membership_voters` is absent while a status sample times out)."""
    try:
        raw = (cluster.pki / "ca.der").read_bytes()
    except OSError:
        raw = b""
    ca_ok = len(raw) >= 64 and raw[0] == 0x30 and raw[1] in (0x81, 0x82, 0x83)
    schemas = {str(i): False for i in VOTER_IDS}
    deadline = time.monotonic() + timeout
    while True:
        for i in VOTER_IDS:
            if not schemas[str(i)]:
                schemas[str(i)] = status_schema_ok(i, cluster.status(i))
        if all(schemas.values()) or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    return {"ca_der_bytes": len(raw), "ca_der_ok": ca_ok, "status_schema_ok": schemas,
            "ok": bool(ca_ok and all(schemas.values()))}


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
    worker_errors: list[str] = field(default_factory=list)
    uncertain: dict[str, str] = field(default_factory=dict)
    failures: list[tuple[float, int, Any, Any, float]] = field(default_factory=list)
    attempts_failed: int = 0
    probes_ok: int = 0
    # Acknowledged writes issued OUTSIDE the sequential writer (e.g. the leader-stall
    # majority probe): they must converge, but never enter the writer's monotonic /
    # latency series (they overlap it in real time).
    side_acked: list[WriteRecord] = field(default_factory=list)
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: Optional[threading.Thread] = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    leader_hint: int = 0
    call: Callable[..., Optional[tuple[int, Any]]] = http_call

    _prober: Optional[threading.Thread] = None
    put_timeout: float = 4.0

    def start(self) -> None:
        self._thread = threading.Thread(target=self._guard, args=("writer", self._run),
                                        daemon=True)
        self._thread.start()
        if self.probe_every:
            self._prober = threading.Thread(target=self._guard,
                                            args=("prober", self._probe_loop), daemon=True)
            self._prober.start()

    def stop(self) -> None:
        self._stop.set()
        for name, t in (("writer", self._thread), ("prober", self._prober)):
            if t is not None:
                t.join(timeout=self.write_deadline + 10)
                if t.is_alive():
                    self._worker_error(f"{name} thread did not stop")

    def _worker_error(self, msg: str) -> None:
        with self._lock:
            self.worker_errors.append(msg)

    def _guard(self, name: str, fn: Callable[[], None]) -> None:
        """Runs a worker loop; ANY exception or a premature exit is recorded so the
        scenario fails (a dead writer must never let `verify_workload` pass)."""
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - every worker death fails the gate
            self._worker_error(f"{name} thread died: {type(e).__name__}: {e}")
        finally:
            if not self._stop.is_set():
                self._worker_error(f"{name} thread stopped prematurely")

    def snapshot(self) -> list[WriteRecord]:
        with self._lock:
            return list(self.acked)

    def side_snapshot(self) -> list[WriteRecord]:
        with self._lock:
            return list(self.side_acked)

    def add_side_ack(self, rec: WriteRecord) -> None:
        with self._lock:
            self.side_acked.append(rec)
        self.uncertain.pop(rec.key, None)

    def acked_map(self) -> dict[str, str]:
        out = {r.key: r.value for r in self.snapshot()}
        out.update({r.key: r.value for r in self.side_snapshot()})
        return out

    def _targets(self) -> list[int]:
        ids = sorted(self.ports)
        if self.leader_hint in self.ports:
            ids.remove(self.leader_hint)
            ids.insert(0, self.leader_hint)
        return ids

    def write_one(self, seq: int) -> Optional[WriteRecord]:
        """Writes `prefix/w-<seq>` until acknowledged (same key/value on every retry),
        or gives up after `write_deadline` (recorded as an error). A `200` without a
        positive integer `revision` raises `ValueError` (protocol violation)."""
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
                if r is not None and r[0] == 200:
                    rev = r[1].get("revision") if isinstance(r[1], dict) else None
                    if not _pos_int(rev):
                        self.uncertain[key] = value
                        raise ValueError(f"{key}: malformed write ack from {node}: {r[1]!r}")
                    self.leader_hint = node
                    self.uncertain.pop(key, None)
                    return WriteRecord(key, value, int(rev), node, started,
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
                    hint = _as_int(r[1].get("leader", 0))
                    if hint in self.ports and hint != node:
                        self.leader_hint = hint
                        break
            if time.monotonic() - started > self.write_deadline:
                with self._lock:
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
    check(not wl.worker_errors, f"{name}: workload worker failed: {wl.worker_errors[:5]}")
    check(not wl.errors, f"{name}: workload errors: {wl.errors[:5]}")
    check(not wl.stale_reads, f"{name}: stale linearizable reads: {wl.stale_reads[:5]}")
    if wl.probe_every and len(wl.ports) > 1:
        check(wl.probes_ok > 0,
              f"{name}: zero successful follower linearizable probes")


def verify_stall_progress(name: str, metrics: dict[str, Any], *,
                          majority_probes: bool = False) -> None:
    """The quorum made progress during the stall: a write was in flight in the window
    and one was acknowledged strictly before it ended. With `majority_probes` (the
    leader-stall, whose sequential writer may sit on the SIGSTOPped leader through
    SIGCONT) the surviving majority's bounded probe acks inside the window count too;
    they never enter the writer's latency series."""
    probes = int(metrics["probe_writes_acked_during_stall"]) if majority_probes else 0
    check(metrics["writes_in_stall_window"] + probes > 0,
          f"{name}: quorum wrote nothing during the stall")
    check(metrics["writes_acked_during_stall"] + probes > 0,
          f"{name}: no write acknowledged strictly before the stall ended")


class LeaderObserver:
    """Polls every voter's status; records any term with two self-declared leaders."""

    def __init__(self, cluster: Any, period: float = 0.1) -> None:
        self.cluster = cluster
        self.period = period
        self.leaders_by_term: dict[int, set[int]] = {}
        self.samples = 0
        self.leader_samples = 0
        self.worker_errors: list[str] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._guard, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)
            if self._thread.is_alive():
                self.worker_errors.append("leader observer did not stop")

    def record(self, node: int, st: dict[str, Any]) -> None:
        term = st.get("term")
        if not _nonneg_int(term):
            raise ValueError(f"voter {node}: malformed term {term!r} in {st!r}")
        if st.get("role") == "leader":
            self.leaders_by_term.setdefault(int(term), set()).add(node)
            self.leader_samples += 1
        self.samples += 1

    def dual_leaders(self) -> dict[int, list[int]]:
        return {t: sorted(n) for t, n in self.leaders_by_term.items() if len(n) > 1}

    def _guard(self) -> None:
        try:
            self._run()
        except Exception as e:  # noqa: BLE001 - a dead observer fails the gate
            self.worker_errors.append(f"leader observer died: {type(e).__name__}: {e}")
        finally:
            if not self._stop.is_set():
                self.worker_errors.append("leader observer stopped prematurely")

    def _run(self) -> None:
        while not self._stop.is_set():
            for i in VOTER_IDS:
                st = self.cluster.status(i, timeout=1.0)
                if st is not None:
                    self.record(i, st)
            time.sleep(self.period)


# -------------------------------------------------------------------- lease election


def _rfc3339_micro(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1e6):06d}Z"


def lease_record(name: str, holder: str, duration: float, transitions: int,
                 acquire_unix: float, renew_unix: float) -> bytes:
    """A `coordination.k8s.io/v1` Lease object as stored by the voters."""
    return json.dumps({
        "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
        "metadata": {"name": name, "namespace": LEASE_NAMESPACE},
        "spec": {"holderIdentity": holder, "leaseDurationSeconds": int(duration),
                 "acquireTime": _rfc3339_micro(acquire_unix),
                 "renewTime": _rfc3339_micro(renew_unix), "leaseTransitions": transitions},
    }, sort_keys=True).encode()


def parse_lease(body: Any) -> tuple[str, int, int]:
    """`(holderIdentity, mod_rev, leaseTransitions)` of a `GET /kv/<lease>` answer;
    `ValueError` on anything malformed."""
    if not isinstance(body, dict) or not _pos_int(body.get("mod_rev")):
        raise ValueError(f"malformed lease read {body!r}")
    raw = body.get("value")
    if not isinstance(raw, str):
        raise ValueError(f"malformed lease value {raw!r}")
    rec = json.loads(raw)
    spec = rec.get("spec") if isinstance(rec, dict) else None
    if not isinstance(spec, dict) or not isinstance(spec.get("holderIdentity"), str):
        raise ValueError(f"malformed lease record {rec!r}")
    transitions = spec.get("leaseTransitions", 0)
    if not _nonneg_int(transitions):
        raise ValueError(f"malformed leaseTransitions {transitions!r}")
    return spec["holderIdentity"], int(body["mod_rev"]), int(transitions)


class LeaseElector:
    """One `kube-scheduler`/`kube-controller-manager` candidate (client-go
    `leaderelection` semantics against the voters' RV-guarded KV API).

    * acquire = create iff absent (`if_mod_rev=0`); renew = optimistic update on the
      cached RV of our own last write; takeover = update on the RV of the record we
      observed, only once `leaseDurationSeconds` elapsed since we first observed that
      RV (local monotonic clock, as client-go's `observedTime`);
    * a holder is ENTITLED to act from the ack of its acquire until
      `send time of its last successful renew + renewDeadline`; it steps down at that
      deadline or on a `409` (fenced). `intervals` records those entitlement windows,
      so the fencing proof is: windows of different candidates never overlap.

    `paused` models a SIGSTOPped / GC-paused candidate process.
    """

    def __init__(self, name: str, identity: str, ports: dict[int, int], *,
                 lease_duration: float, renew_deadline: float, retry_period: float,
                 request_timeout: float = 1.0,
                 call: Callable[..., Optional[tuple[int, Any]]] = http_call,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.name = name
        self.key = LEASE_KEY_PREFIX + name
        self.identity = identity
        self.lease_duration = float(lease_duration)
        self.renew_deadline = float(renew_deadline)
        self.retry_period = float(retry_period)
        self.request_timeout = float(request_timeout)
        self.call = call
        self.clock = clock
        self._lock = threading.RLock()
        self._ports = dict(ports)
        self.leader_hint = 0
        # Round-robin start for attempts without a leader hint: moved PAST a voter whose
        # guarded PUT had an unknown outcome, so a dead voter is never retried forever.
        self._rr = 0
        self.leading = False
        self.held_rev: Optional[int] = None
        self.last_held_rev: Optional[int] = None
        self.renew_sent_at: Optional[float] = None
        self.valid_until = 0.0
        self.acquire_unix = 0.0
        self.transitions = 0
        self.observed_rev: Optional[int] = None
        self.observed_holder: Optional[str] = None
        self.observed_at = 0.0
        self.intervals: list[list[Optional[float]]] = []
        self.writes: list[dict[str, Any]] = []
        self.takeovers: list[dict[str, Any]] = []
        self.unacked_writes: list[dict[str, Any]] = []
        self.stale_renews: list[dict[str, Any]] = []
        self.stepdowns: list[dict[str, Any]] = []
        self.conflicts = 0
        self.worker_errors: list[str] = []
        self.paused = threading.Event()
        # Held around every elector step: `quiesced()` waits out an in-flight renew.
        self._step_lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @contextlib.contextmanager
    def quiesced(self) -> Iterator[None]:
        """Pauses the candidate and waits out any in-flight step: inside, its Lease
        state -- and so its fencing token (the held Lease `mod_rev`) -- cannot change,
        so a controller write prepared and committed inside is never fenced by the
        holder's OWN renew. The previous `paused` state is restored on exit."""
        was_paused = self.paused.is_set()
        self.paused.set()
        try:
            with self._step_lock:
                yield
        finally:
            if not was_paused:
                self.paused.clear()

    # -- transport
    def set_ports(self, ports: dict[int, int]) -> None:
        with self._lock:
            self._ports = dict(ports)
            if self.leader_hint not in self._ports:
                self.leader_hint = 0

    def _order(self) -> tuple[dict[int, int], list[int]]:
        """The ports and the voter order of ONE attempt: the leader hint first, else
        the round-robin start."""
        with self._lock:
            ports = dict(self._ports)
            hint = self.leader_hint
            ids = sorted(ports)
            start = self._rr % len(ids) if ids else 0
        order = ids[start:] + ids[:start]
        if hint in ports:
            order.remove(hint)
            order.insert(0, hint)
        return ports, order

    def _rotate_past(self, node: int) -> None:
        with self._lock:
            if self.leader_hint == node:
                self.leader_hint = 0
            ids = sorted(self._ports)
            if node in ids:
                self._rr = (ids.index(node) + 1) % len(ids)

    def _send(self, method: str, path: str, body: bytes = b"") -> Optional[tuple[int, Any]]:
        """Leader-following request. A guarded PUT is re-sent elsewhere only after a
        definite `503` (never after an unknown `504`/transport outcome: that in-flight
        PUT ends the attempt); the NEXT independent attempt then starts past the voter
        that gave the unknown outcome (round-robin), so a dead voter can never pin a
        candidate. A GET moves on until a definitive `200`/`404`."""
        ports, order = self._order()
        tried: set[int] = set()
        last: Optional[tuple[int, Any]] = None
        idx = 0
        while idx < len(order):
            node = order[idx]
            idx += 1
            if node in tried:
                continue
            tried.add(node)
            r = self.call(ports[node], method, path, body, timeout=self.request_timeout)
            last = r
            if method == "PUT" and r is not None and r[0] in (200, 409):
                with self._lock:
                    self.leader_hint = node
                return r
            if method == "PUT" and (r is None or r[0] != 503):
                # Unknown outcome: never re-sent elsewhere within this attempt; the next
                # attempt re-discovers the leader starting PAST this (maybe dead) voter.
                self._rotate_past(node)
                return r
            if method != "PUT" and r is not None and r[0] in (200, 404, 409):
                return r
            nxt = _as_int(r[1].get("leader")) if r is not None and isinstance(r[1], dict) else 0
            if nxt in ports and nxt not in tried:
                order.insert(idx, nxt)
        return last

    def _put(self, if_mod_rev: int, transitions: int) -> Optional[tuple[int, Any]]:
        body = lease_record(self.name, self.identity, self.lease_duration, transitions,
                            self.acquire_unix, time.time())
        return self._send("PUT", f"/kv/{self.key}?if_mod_rev={if_mod_rev}", body)

    def read(self) -> Optional[tuple[str, int, int]]:
        """Linearizable read of the lease record (None when not definitively read)."""
        r = self._send("GET", f"/kv/{self.key}")
        if r is None or r[0] != 200:
            return None
        return parse_lease(r[1])

    # -- state machine
    def step(self) -> None:
        if self.leading and self.clock() >= self.valid_until:
            self._step_down(self.valid_until, "renew deadline passed")
        if self.leading:
            rev = self.held_rev
            sent = self.clock()
            r = self._put(int(rev or 0), self.transitions)
            self._settle(r, sent, "renew", prev_rev=rev)
            return
        r = self._send("GET", f"/kv/{self.key}")
        if r is None:
            return
        if r[0] == 404:
            self.transitions = 0
            self.acquire_unix = time.time()
            sent = self.clock()
            self._settle(self._put(0, 0), sent, "acquire", prev_rev=None)
            return
        if r[0] != 200:
            return
        holder, mod_rev, transitions = parse_lease(r[1])
        now = self.clock()
        with self._lock:
            if mod_rev != self.observed_rev:
                self.observed_rev, self.observed_holder, self.observed_at = mod_rev, holder, now
            observed_at = self.observed_at
        if holder == self.identity:
            # Our record still stands (e.g. a renew whose ack was lost): renew it.
            self.transitions = transitions
            sent = self.clock()
            self._settle(self._put(mod_rev, transitions), sent, "reacquire", prev_rev=mod_rev)
            return
        if now < observed_at + self.lease_duration:
            return
        self.transitions = transitions + 1
        self.acquire_unix = time.time()
        sent = self.clock()
        self._settle(self._put(mod_rev, self.transitions), sent, "takeover", prev_rev=mod_rev,
                     prev_holder=holder, observed_at=observed_at)

    def _settle(self, r: Optional[tuple[int, Any]], sent: float, kind: str, *,
                prev_rev: Optional[int], prev_holder: Optional[str] = None,
                observed_at: Optional[float] = None) -> bool:
        if r is not None and r[0] == 200:
            rev = r[1].get("revision") if isinstance(r[1], dict) else None
            if not _pos_int(rev):
                raise ValueError(f"{self.identity}: malformed {kind} ack {r[1]!r}")
            self._won(int(rev), sent, kind, prev_rev, prev_holder, observed_at)
            return True
        status = None if r is None else r[0]
        with self._lock:
            if status == 409:
                self.conflicts += 1
            else:
                self.unacked_writes.append({"kind": kind, "sent": sent, "status": status})
        if status == 409 and self.leading:
            self._step_down(min(self.clock(), self.valid_until), f"{kind} fenced with 409")
        return False

    def _won(self, rev: int, sent: float, kind: str, prev_rev: Optional[int],
             prev_holder: Optional[str], observed_at: Optional[float]) -> None:
        acked = self.clock()
        with self._lock:
            if self.leading and acked >= self.valid_until:
                # The renew was acknowledged only after our renew deadline: the
                # entitlement lapsed at `valid_until`; a fresh window opens below.
                self._step_down(self.valid_until, "renew acknowledged after the deadline")
            self.held_rev = rev
            self.last_held_rev = rev
            self.renew_sent_at = sent
            self.valid_until = sent + self.renew_deadline
            self.observed_rev, self.observed_holder, self.observed_at = rev, self.identity, acked
            self.writes.append({"kind": kind, "rev": rev, "prev_rev": prev_rev,
                                "sent": sent, "acked": acked})
            if kind == "takeover" and observed_at is not None:
                self.takeovers.append({
                    "identity": self.identity, "prev_holder": prev_holder,
                    "prev_rev": prev_rev, "rev": rev, "sent": sent, "acked": acked,
                    "observed_at": observed_at, "observed_gap_seconds": sent - observed_at})
            if not self.leading and acked < self.valid_until:
                self.leading = True
                self.intervals.append([acked, None])

    def _step_down(self, at: float, why: str) -> None:
        with self._lock:
            if not self.leading:
                return
            iv = self.intervals[-1]
            start = float(iv[0] or 0.0)
            iv[1] = max(start, at)
            self.leading = False
            self.held_rev = None
            self.stepdowns.append({"at": at, "why": why})

    def fencing_token(self) -> Optional[int]:
        """The fencing token of a CURRENT holder (its held Lease `mod_rev`), else None."""
        with self._lock:
            if self.leading and self.held_rev and self.clock() < self.valid_until:
                return int(self.held_rev)
            return None

    def stale_renew(self, timeout: float = 10.0) -> Optional[tuple[int, Any]]:
        """The deposed holder re-sends a renew guarded on its last held RV (what a
        resumed/healed holder's optimistic renew does); retried until definitive."""
        rev = self.last_held_rev
        check(rev is not None, f"{self.identity} never held {self.name}")
        deadline = time.monotonic() + timeout
        while True:
            r = self._put(int(rev or 0), self.transitions)
            if (r is not None and r[0] in (200, 409)) or time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        with self._lock:
            self.stale_renews.append({
                "identity": self.identity, "rev": rev, "status": None if r is None else r[0],
                "current_mod_rev": (r[1].get("mod_rev") if r is not None
                                    and isinstance(r[1], dict) else None)})
        return r

    # -- thread
    def start(self) -> None:
        self._thread = threading.Thread(target=self._guard, daemon=True)
        self._thread.start()

    def _guard(self) -> None:
        try:
            while not self._stop.is_set():
                with self._step_lock:
                    if not self.paused.is_set():
                        self.step()
                self._stop.wait(self.retry_period)
        except Exception as e:  # noqa: BLE001 - a dead elector fails the gate
            self.worker_errors.append(f"{self.identity}: {type(e).__name__}: {e}")
        finally:
            if not self._stop.is_set():
                self.worker_errors.append(f"{self.identity}: elector stopped prematurely")

    def stop(self) -> None:
        self._stop.set()
        self.paused.clear()
        if self._thread is not None:
            self._thread.join(timeout=self.request_timeout * 4 + self.retry_period + 5)
            if self._thread.is_alive():
                self.worker_errors.append(f"{self.identity}: elector did not stop")
        if self.leading:
            self._step_down(min(self.clock(), self.valid_until), "stopped")

    def closed_intervals(self, now: float) -> list[tuple[float, float]]:
        with self._lock:
            out = []
            for start, end in self.intervals:
                s = float(start or 0.0)
                e = end if end is not None else min(now, self.valid_until)
                out.append((s, max(s, float(e))))
            return out


def lease_holder(els: list[LeaseElector]) -> Optional[LeaseElector]:
    leading = [e for e in els if e.leading]
    return leading[0] if len(leading) == 1 else None


def lease_overlaps(intervals: list[tuple[str, float, float]]
                   ) -> list[tuple[str, float, float, str, float, float]]:
    """Pairs of entitlement windows of DIFFERENT holders that overlap in time."""
    out = []
    for i, (a, s1, e1) in enumerate(intervals):
        for b, s2, e2 in intervals[i + 1:]:
            if a != b and s1 < e2 and s2 < e1:
                out.append((a, s1, e1, b, s2, e2))
    return out


def verify_lease_fencing(leases: dict[str, list[LeaseElector]], lease_duration: float,
                         t_base: float, now: Optional[float] = None) -> dict[str, Any]:
    """The lease-fencing proof: per lease, the holders' entitlement windows never
    overlap, every takeover happened >= `leaseDurationSeconds` after the previous
    holder's last successful write (and after the taker first observed that RV), and
    no elector thread failed. Returns the proof with `violations`."""
    now = time.monotonic() if now is None else now
    violations: list[str] = []
    out: dict[str, Any] = {}
    for name, els in leases.items():
        ivs = sorted(((e.identity, s, en) for e in els for s, en in e.closed_intervals(now)),
                     key=lambda x: x[1])
        overlaps = lease_overlaps(ivs)
        for a, s1, e1, b, s2, e2 in overlaps:
            violations.append(
                f"{name}: overlapping active leases {a} [{s1 - t_base:.3f}, {e1 - t_base:.3f}] "
                f"and {b} [{s2 - t_base:.3f}, {e2 - t_base:.3f}]")
        writes_by_rev = {w["rev"]: (e.identity, w) for e in els for w in list(e.writes)}
        takeovers = []
        gaps: list[float] = []
        for e in els:
            for tk in list(e.takeovers):
                prev = writes_by_rev.get(tk["prev_rev"])
                true_gap = None if prev is None else tk["sent"] - prev[1]["sent"]
                if tk["observed_gap_seconds"] < lease_duration:
                    violations.append(
                        f"{name}: {e.identity} took over {tk['observed_gap_seconds']:.3f}s after "
                        f"observing RV {tk['prev_rev']} (< leaseDurationSeconds {lease_duration})")
                if true_gap is not None and true_gap < lease_duration:
                    violations.append(
                        f"{name}: {e.identity} took over {true_gap:.3f}s after {prev[0] if prev else '?'}"
                        f"'s last renew (< leaseDurationSeconds {lease_duration})")
                gap = true_gap if true_gap is not None else tk["observed_gap_seconds"]
                gaps.append(gap)
                takeovers.append({"by": e.identity, "from": tk["prev_holder"],
                                  "prev_rev": tk["prev_rev"], "rev": tk["rev"],
                                  "at": round(tk["sent"] - t_base, 3),
                                  "gap_since_prev_renew_seconds": None if true_gap is None
                                  else round(true_gap, 3),
                                  "gap_since_observed_seconds": round(
                                      tk["observed_gap_seconds"], 3)})
        for e in els:
            for err in list(e.worker_errors):
                violations.append(f"{name}: elector failed: {err}")
        if not ivs:
            violations.append(f"{name}: no candidate ever held the lease")
        out[name] = {
            "holders": sorted({i for i, _, _ in ivs}),
            "intervals": [[i, round(s - t_base, 3), round(en - t_base, 3)] for i, s, en in ivs],
            "overlaps": len(overlaps), "takeovers": takeovers,
            "min_takeover_gap_seconds": round(min(gaps), 3) if gaps else None,
            "conflicts_409": sum(e.conflicts for e in els),
            "unacked_writes": sum(len(e.unacked_writes) for e in els),
            "stepdowns": [{"identity": e.identity, "at": round(s["at"] - t_base, 3),
                           "why": s["why"]} for e in els for s in list(e.stepdowns)],
        }
    return {"leases": out, "violations": violations, "lease_duration_seconds": lease_duration,
            "clock": "single-process CLOCK_MONOTONIC"}


@dataclass
class FencedWrite:
    """A controller write prepared under a Lease fencing token: `token` is the Lease
    `mod_rev` the writer held, `if_mod_rev` the protected object's `mod_rev` it read
    while holding it (0 = absent). Committed as ONE atomic store transaction
    `PUT /kv/<key>?if_mod_rev=<if_mod_rev>&fence_key=<lease_key>&fence_mod_rev=<token>`
    (a compare-only check of the Lease `mod_rev` + the RV-guarded put), so a write
    prepared under a deposed holder's token is rejected (`409`) as soon as the Lease
    was taken over -- even while the protected object itself is unchanged."""

    lease: str
    identity: str
    key: str
    token: int
    if_mod_rev: int
    value: str
    lease_key: str = ""

    def path(self) -> str:
        lease_key = self.lease_key or LEASE_KEY_PREFIX + self.lease
        return (f"/kv/{self.key}?if_mod_rev={self.if_mod_rev}"
                f"&fence_key={lease_key}&fence_mod_rev={self.token}")


def _read_definitive(el: LeaseElector, key: str, timeout: float) -> tuple[int, Any]:
    deadline = time.monotonic() + timeout
    while True:
        r = el._send("GET", f"/kv/{key}")
        if r is not None and r[0] in (200, 404):
            return r
        if time.monotonic() >= deadline:
            raise GateError(f"lease-fencing: no definitive read of {key}: {r}")
        time.sleep(0.1)


def read_fenced_object(el: LeaseElector, key: str, timeout: float = 10.0
                       ) -> Optional[tuple[str, int, int]]:
    """`(raw value, mod_rev, stored fencing token)` of the protected object (None when
    absent); GateError when malformed."""
    status, body = _read_definitive(el, key, timeout)
    if status == 404:
        return None
    raw = body.get("value") if isinstance(body, dict) else None
    mod_rev = body.get("mod_rev") if isinstance(body, dict) else None
    try:
        rec = json.loads(raw) if isinstance(raw, str) else None
    except ValueError:
        rec = None
    token = rec.get("fencing_token") if isinstance(rec, dict) else None
    check(isinstance(raw, str) and _pos_int(mod_rev) and _pos_int(token),
          f"lease-fencing: malformed fenced object {key}: {body!r}")
    return str(raw), int(mod_rev), int(token)


def prepare_fenced_write(el: LeaseElector, key: str, payload: str,
                         timeout: float = 10.0) -> FencedWrite:
    """Prepares a controller write under `el`'s CURRENT fencing token: refuses when `el`
    holds no lease or a newer token already wrote the object."""
    token = el.fencing_token()
    check(token is not None,
          f"lease-fencing: {el.identity} holds no {el.name} lease (no fencing token)")
    cur = read_fenced_object(el, key, timeout)
    cur_rev, cur_token = (0, 0) if cur is None else (cur[1], cur[2])
    check(cur_token <= int(token or 0),
          f"lease-fencing: {el.identity}'s fencing token {token} is older than the "
          f"token {cur_token} that last wrote {key}")
    value = json.dumps({"lease": el.name, "holder": el.identity, "fencing_token": token,
                        "payload": payload, "nonce": secrets.token_hex(8)}, sort_keys=True)
    return FencedWrite(el.name, el.identity, key, int(token or 0), cur_rev, value,
                       LEASE_KEY_PREFIX + el.name)


def commit_fenced_write(el: LeaseElector, fw: FencedWrite, timeout: float = 10.0
                        ) -> tuple[Optional[int], Optional[int]]:
    """Sends the Lease-fenced PUT until definitive: `(200, revision)` or `(409, None)`;
    on the deadline `(last status or None, None)`. A `409` after an unknown outcome is
    resolved by reading the object back (the value carries a nonce)."""
    path = fw.path()
    deadline = time.monotonic() + timeout
    unknown = False
    while True:
        r = el._send("PUT", path, fw.value.encode())
        if r is not None and r[0] == 200:
            rev = r[1].get("revision") if isinstance(r[1], dict) else None
            check(_pos_int(rev), f"lease-fencing: malformed fenced-write ack {r[1]!r}")
            return 200, int(rev)
        if r is not None and r[0] == 409:
            if unknown:
                cur = read_fenced_object(el, fw.key, timeout)
                if cur is not None and cur[0] == fw.value:
                    return 200, cur[1]
            return 409, None
        if r is None or r[0] != 503:
            unknown = True
        if time.monotonic() >= deadline:
            return (None if r is None else r[0]), None
        time.sleep(0.1)


# ------------------------------------------------------------------------ scenarios


@dataclass
class Ctx:
    cluster: Cluster
    args: argparse.Namespace
    acked_total: dict[str, str] = field(default_factory=dict)
    workloads: list[Workload] = field(default_factory=list)
    partial: dict[str, Any] = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)
    lease_proof: dict[str, Any] = field(default_factory=dict)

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
    # The graph criterion is about the FIRST `GATE_MIN_STALL_SECONDS` of the stall: its
    # p95 is evaluated on its own, so fast writes later in a longer stall can never
    # dilute a failing two-second p95.
    t_req = min(t1, t0 + GATE_MIN_STALL_SECONDS)
    lat_req = latencies_between(recs, t0, t_req)
    acked_in = acked_during(recs, t0, t1, exclude_node=exclude_node)
    # Majority probe acks (leader-stall) are counted on their own: they overlap the
    # sequential writer in real time and never enter its latency series.
    probes_in = acked_during(wl.side_snapshot(), t0, t1, exclude_node=exclude_node)
    p95 = percentile(lat, 95.0)
    base = [r.latency_ms for r in recs if r.started + r.latency_ms / 1000.0 < t0]
    near = [(round(r.started - t0, 3), round(r.latency_ms, 1), r.node, r.attempts)
            for r in recs if t0 - 1.0 <= r.started <= t1 + 1.0][:40]
    return {"writes_in_stall_window": len(lat), "writes_acked_during_stall": len(acked_in),
            "probe_writes_acked_during_stall": len(probes_in),
            "p95_ms": round(p95, 2),
            "required_window_seconds": round(t_req - t0, 3),
            "writes_in_required_window": len(lat_req),
            "p95_required_window_ms": round(percentile(lat_req, 95.0), 2),
            "baseline_p50_ms": round(percentile(base, 50.0), 2),
            "baseline_p95_ms": round(percentile(base, 95.0), 2), "baseline_writes": len(base),
            "timeline_near_window": near,
            "failed_attempts_near_window": [
                (round(t - t0, 3), n, st, body, ms) for (t, n, st, body, ms) in wl.failures
                if t0 - 1.0 <= t <= t1 + 1.0][:20],
            "failed_attempts_so_far": wl.attempts_failed,
            "p50_ms": round(percentile(lat, 50.0), 2),
            "max_ms": round(max(lat) if lat else 0.0, 2), "p95_budget_ms": budget_ms}


STALL_PROBE_MAX_TIMEOUT = 0.5


def majority_probe_write(wl: Workload, node: int, seq: int, t0: float, resume_at: float
                         ) -> tuple[Optional[float], int]:
    """ONE bounded probe write sent DIRECTLY to surviving voter `node` (never through
    the sequential writer, which may sit up to `put_timeout` on the stopped leader).
    Returns `(ack_offset, leader_hint)`: `ack_offset` is the ack time relative to `t0`
    when it was acknowledged strictly before `resume_at` (else None). Every
    acknowledged probe must converge (`side_acked`); an unknown outcome is recorded as
    `uncertain`; a `503` is definitely not applied."""
    key, value = f"{wl.prefix}/stall-probe-{seq:04d}", f"p{seq}"
    sent = time.monotonic()
    timeout = max(0.05, min(STALL_PROBE_MAX_TIMEOUT, resume_at - sent))
    r = wl.call(wl.ports[node], "PUT", f"/kv/{key}", value.encode(), timeout=timeout)
    done = time.monotonic()
    if r is not None and r[0] == 200:
        rev = r[1].get("revision") if isinstance(r[1], dict) else None
        if not _pos_int(rev):
            wl.uncertain[key] = value
            raise GateError(f"leader-stall: malformed probe ack from {node}: {r[1]!r}")
        wl.add_side_ack(WriteRecord(key, value, int(rev), node, sent,
                                    (done - sent) * 1000.0, 1))
        return (round(done - t0, 3) if done < resume_at else None), node
    if r is None or r[0] != 503:
        wl.uncertain[key] = value
    hint = _as_int(r[1].get("leader", 0)) if r is not None and isinstance(r[1], dict) else 0
    return None, hint


def observe_leader_stall(c: Any, wl: Workload, victim: int, t0: float, resume_at: float
                         ) -> tuple[Optional[float], Optional[float]]:
    """Inside the FIXED stall window `[t0, resume_at)` only: seconds until the majority
    agreed on a new leader and until it acknowledged a write (`None` = not within the
    window). Never waits past `resume_at`.

    The majority ack does not depend on the sequential writer (whose in-flight PUT to
    the SIGSTOPped leader can block for up to `put_timeout` > the window): bounded probe
    writes go DIRECTLY to the surviving voters (the agreed new leader once known,
    following `503` leader hints, rotating otherwise)."""
    others = [i for i in VOTER_IDS if i != victim and i in wl.ports]
    elected: Optional[float] = None
    first_ack: Optional[float] = None
    target: Optional[int] = None
    seq = 0
    while True:
        now = time.monotonic()
        remaining = resume_at - now
        if remaining <= 0:
            break
        if elected is None:
            leader = c.agreed_leader(others, timeout=max(0.05, min(0.5, remaining)))
            if leader and leader != victim and time.monotonic() < resume_at:
                elected = round(time.monotonic() - t0, 3)
                target = leader
        if first_ack is None:
            end = min(time.monotonic(), resume_at)
            acks = (acked_during(wl.snapshot(), t0, end, exclude_node=victim)
                    + acked_during(wl.side_snapshot(), t0, end, exclude_node=victim))
            if acks:
                first_ack = round(min(r.started + r.latency_ms / 1000.0 for r in acks) - t0, 3)
        if first_ack is None and others and time.monotonic() < resume_at:
            node = target if target in others else others[seq % len(others)]
            ack, hint = majority_probe_write(wl, node, seq, t0, resume_at)
            seq += 1
            if ack is not None:
                first_ack = ack
            elif hint in others:
                target = hint
            elif target == node:
                target = None
        if elected is not None and first_ack is not None:
            break
        time.sleep(max(0.0, min(0.02, resume_at - time.monotonic())))
    return elected, first_ack


def _stall(ctx: Ctx, name: str, target: str, how: str,
           stall_seconds: Optional[float] = None) -> tuple[Workload, dict[str, Any]]:
    """Stalls one voter for exactly `stall_seconds` (default `--stall-seconds`; `how`:
    `sigstop` or `wal`; `target`: `follower` or `leader`, resolved at fault time). The
    release deadline `resume_at` is fixed BEFORE the fault is injected and never
    extended."""
    c = ctx.cluster
    stall_secs = float(ctx.args.stall_seconds if stall_seconds is None else stall_seconds)

    def fault(wl: Workload) -> dict[str, Any]:
        leader = c.wait_leader(list(VOTER_IDS))
        victim = leader if target == "leader" else next(i for i in VOTER_IDS if i != leader)
        stall = c.voters[victim].stall_file
        held = None
        elected: Optional[float] = None
        first_ack: Optional[float] = None
        t0 = time.monotonic()
        resume_at = t0 + stall_secs
        if how == "sigstop":
            c.sigstop(victim)
        else:
            stall.write_text("stall\n")
        t1: Optional[float] = None
        try:
            if how == "sigstop" and target == "leader":
                elected, first_ack = observe_leader_stall(c, wl, victim, t0, resume_at)
            if how == "wal":
                probe_at = resume_at - min(0.5, stall_secs / 4)
                time.sleep(max(0.0, probe_at - time.monotonic()))
                st = c.status(victim, timeout=max(0.05, resume_at - time.monotonic()))
                held = None if st is None else st.get("wal_stalls")
            time.sleep(max(0.0, resume_at - time.monotonic()))
        finally:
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
                  "stall_seconds": round(t1 - t0, 3), "scheduled_stall_seconds": stall_secs,
                  "resume_lateness_seconds": round(t1 - resume_at, 3), "wal_stalls": held,
                  "election_seconds": elected, "first_majority_ack_seconds": first_ack})
        return m

    wl, m = run_with_workload(ctx, name, fault)
    check(m["resume_lateness_seconds"] <= MAX_RESUME_LATENESS_SECONDS,
          f"{name}: stall released {m['resume_lateness_seconds']}s after its fixed deadline")
    verify_stall_progress(name, m, majority_probes=(how == "sigstop" and target == "leader"))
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
        verify_stall_p95(name, m, float(ctx.args.stall_p95_ms), float(ctx.args.stall_seconds),
                         target)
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


def verify_stall_p95(name: str, m: dict[str, Any], budget_ms: float,
                     stall_seconds: float, target: str) -> None:
    """Both the whole-stall p95 AND the required first-window p95 (the first
    `GATE_MIN_STALL_SECONDS`, evaluated independently) must stay within budget."""
    check(m["p95_ms"] <= budget_ms,
          f"{name}: p95 {m['p95_ms']}ms > {budget_ms}ms during a {stall_seconds}s "
          f"{target} stall")
    check(m["writes_in_required_window"] > 0,
          f"{name}: no write in the required first {m['required_window_seconds']}s "
          f"stall window")
    check(m["p95_required_window_ms"] <= budget_ms,
          f"{name}: p95 {m['p95_required_window_ms']}ms > {budget_ms}ms in the required "
          f"first {m['required_window_seconds']}s of a {stall_seconds}s {target} stall")


def scenario_process_stall(ctx: Ctx) -> dict[str, Any]:
    return _stall(ctx, "process-stall", "follower", "sigstop")[1]


def verify_leader_stall(m: dict[str, Any], budget_seconds: float,
                        window_seconds: float) -> None:
    """The election within the Raft-derived `budget_seconds` AND a majority write ack
    within the fixed SIGSTOP window `window_seconds` (>= the budget), both observed
    strictly BEFORE the scheduled SIGCONT (`observe_leader_stall` never records an
    event at or after it), and a new leader other than the stalled voter."""
    check(window_seconds >= budget_seconds,
          f"leader-stall: SIGSTOP window {window_seconds}s shorter than the Raft-derived "
          f"election budget {budget_seconds}s")
    sched = m.get("scheduled_stall_seconds")
    check(sched is None or float(sched) >= window_seconds,
          f"leader-stall: leader held stopped for {sched}s < required {window_seconds}s")
    new = m["leader_after"]
    check(bool(new) and new != m["stalled_voter"],
          f"leader-stall: the majority did not elect a new leader: {m}")
    check(m["election_seconds"] is not None and m["election_seconds"] <= budget_seconds,
          f"leader-stall: no re-election within the Raft-derived {budget_seconds}s budget "
          f"(election_seconds={m['election_seconds']})")
    check(m["first_majority_ack_seconds"] is not None
          and m["first_majority_ack_seconds"] <= window_seconds,
          f"leader-stall: no majority write acknowledged within the fixed {window_seconds}s "
          f"stall (first_majority_ack_seconds={m['first_majority_ack_seconds']})")


def scenario_leader_stall(ctx: Ctx) -> dict[str, Any]:
    """SIGSTOP of the LEADER for `leader_stall_window_seconds`: the majority must
    re-elect within `leader_stall_budget_seconds` (derived from `--raft-tick-ms`, NOT
    `--failover-sla-seconds`, which stays the leader-kill SLA) and acknowledge a write
    before the scheduled SIGCONT; the deposed leader rejoins as a follower."""
    tick = float(ctx.args.raft_tick_ms)
    budget = leader_stall_budget_seconds(tick)
    window = leader_stall_window_seconds(float(ctx.args.stall_seconds), tick)
    _, m = _stall(ctx, "leader-stall", "leader", "sigstop", stall_seconds=window)
    m.update({"raft_tick_ms": int(ctx.args.raft_tick_ms),
              "election_max_seconds": election_max_seconds(tick),
              "leader_stall_budget_seconds": budget,
              "leader_stall_window_seconds": window})
    verify_leader_stall(m, budget, window)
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
    minority_reads: list[Any] = []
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
            # An acknowledged warm-up key: neither 200 nor a stale 404 is acceptable.
            lin = http_call(c.voters[old].client_port, "GET", "/kv/chaos/partition/w-000000",
                            timeout=10.0)
            minority_reads.append(None if lin is None else lin[0])
            check_minority_read_fenced("acknowledged warm-up key chaos/partition/w-000000", lin)
            new = c.wait_leader(majority, timeout=ctx.args.failover_sla_seconds * 3, exclude=old)
            elected = time.monotonic() - t0

            def majority_acks() -> list[WriteRecord]:
                return [r for r in wl.snapshot() if r.started >= t0 and r.node == new]

            deadline = time.monotonic() + ctx.args.failover_sla_seconds * 3
            while not majority_acks() and time.monotonic() < deadline:
                time.sleep(0.05)
            acks = majority_acks()
            check(len(acks) > 0, "partition: the majority acknowledged no write")
            # A key the minority never saw: it must not answer 404 (or anything) for it.
            lin2 = http_call(c.voters[old].client_port, "GET", f"/kv/{acks[-1].key}",
                             timeout=10.0)
            minority_reads.append(None if lin2 is None else lin2[0])
            check_minority_read_fenced(f"majority-acknowledged key {acks[-1].key}", lin2)
            time.sleep(ctx.args.partition_seconds)
        finally:
            c.isolate(old, False)
        return {"isolated_leader": old, "majority_leader": new,
                "election_seconds": round(elected, 3), "stale_write_statuses": stale_results,
                "minority_linearizable_read_statuses": minority_reads,
                "majority_writes_during_partition": len(majority_acks())}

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


def _fenced_stale_renew(name: str, holder: LeaseElector, record: list[dict[str, Any]]) -> None:
    """The deposed holder's stale-RV renew MUST be rejected with 409 and leave the
    record with another holder."""
    r = holder.stale_renew()
    status = None if r is None else r[0]
    cur: Optional[tuple[str, int, int]] = None
    deadline = time.monotonic() + 10.0
    while cur is None and time.monotonic() < deadline:
        cur = holder.read()
        if cur is None:
            time.sleep(0.2)
    record.append({"lease": name, "identity": holder.identity, "rev": holder.last_held_rev,
                   "status": status, "holder_after": None if cur is None else cur[0]})
    check(status == 409,
          f"lease-fencing: stale-RV renew by deposed {holder.identity} on {name} "
          f"was not fenced with 409: {r}")
    check(cur is not None and cur[0] != holder.identity,
          f"lease-fencing: deposed {holder.identity} still holds {name} after its fenced "
          f"renew: {cur}")


def fenced_controller_write(ctx: Ctx, el: LeaseElector, phase: str,
                            record: list[dict[str, Any]]) -> tuple[FencedWrite, int]:
    """A controller write by the CURRENT holder under its fencing token: MUST be
    accepted. Prepared and committed with the holder quiesced (no renew of its own can
    move the token in between). The acknowledged value must converge on every voter."""
    key = FENCED_KEY_PREFIX + el.name
    with el.quiesced():
        fw = prepare_fenced_write(el, key, phase)
        status, rev = commit_fenced_write(el, fw)
    record.append({"lease": el.name, "identity": el.identity, "phase": phase,
                   "kind": "holder", "token": fw.token, "if_mod_rev": fw.if_mod_rev,
                   "status": status, "revision": rev})
    check(status == 200 and rev is not None,
          f"lease-fencing: fenced controller write by holder {el.identity} on {key} "
          f"(token {fw.token}, if_mod_rev {fw.if_mod_rev}) was not accepted: {status}")
    ctx.acked_total[key] = fw.value
    return fw, int(rev or 0)


def _lease_mod_rev(el: LeaseElector, timeout: float = 10.0) -> int:
    status, body = _read_definitive(el, LEASE_KEY_PREFIX + el.name, timeout)
    rev = body.get("mod_rev") if status == 200 and isinstance(body, dict) else None
    check(_pos_int(rev), f"lease-fencing: malformed Lease read of {el.name}: {status} {body!r}")
    return int(rev)


def delayed_stale_fenced_write(el: LeaseElector, delayed: FencedWrite, phase: str,
                               before: tuple[FencedWrite, int],
                               record: list[dict[str, Any]]) -> None:
    """The deposed holder's DELAYED controller write (prepared under its old fencing
    token before it lost the lease) is delivered AFTER the Lease takeover and BEFORE
    the new holder wrote the protected object: the object's `mod_rev` still equals the
    write's `if_mod_rev` (`before` = the last accepted fenced write), so ONLY the stale
    Lease token can reject it. It MUST be rejected with `409` and leave the object
    exactly as `before` left it."""
    prev_fw, prev_rev = before
    lease_rev = _lease_mod_rev(el)
    cur0 = read_fenced_object(el, delayed.key)
    check(delayed.token == el.last_held_rev,
          f"lease-fencing: {phase}: the delayed write of {el.identity} must carry its FINAL "
          f"Lease token {el.last_held_rev} (got {delayed.token}): only the takeover may "
          f"make it stale")
    check(lease_rev != delayed.token,
          f"lease-fencing: {phase}: the Lease of {el.name} was not taken over before the "
          f"deposed {el.identity}'s delayed write (mod_rev {lease_rev} == its token)")
    check(cur0 is not None and cur0[0] == prev_fw.value and cur0[1] == prev_rev
          and delayed.if_mod_rev == prev_rev,
          f"lease-fencing: {phase}: the delayed write of {el.identity} must race the new "
          f"holder's FIRST write (object {cur0}, if_mod_rev {delayed.if_mod_rev}, "
          f"expected mod_rev {prev_rev})")
    status, _ = commit_fenced_write(el, delayed)
    cur = read_fenced_object(el, delayed.key)
    record.append({"lease": el.name, "identity": el.identity, "phase": phase,
                   "kind": "stale", "token": delayed.token, "if_mod_rev": delayed.if_mod_rev,
                   "status": status, "lease_mod_rev_at_delivery": lease_rev,
                   "object_mod_rev_at_delivery": prev_rev,
                   "mod_rev_after": None if cur is None else cur[1]})
    check(status == 409,
          f"lease-fencing: delayed controller write of deposed {el.identity} on "
          f"{delayed.key} under stale token {delayed.token} (Lease now at {lease_rev}) was "
          f"not fenced with 409 before the new holder's first write: {status}")
    check(cur is not None and cur[0] == prev_fw.value and cur[1] == prev_rev,
          f"lease-fencing: the protected object {delayed.key} changed after the deposed "
          f"{el.identity}'s fenced write was rejected: {cur}")


def scenario_lease_fencing(ctx: Ctx) -> dict[str, Any]:
    """Scheduler / controller-manager Lease leader election on the live HA cluster:
    no overlapping active leases across normal operation, Raft-leader SIGKILL,
    SIGSTOP stall and partition, a stalled holder and a partitioned holder; takeover
    only after `leaseDurationSeconds`; deposed holders' stale-RV renews fenced (409).
    After every takeover the deposed holder's delayed controller write, prepared under
    its old Lease token, is delivered BEFORE the new holder's first write (object RV
    unchanged) and is rejected with `409` on the stale token alone without touching
    the protected key; the NEW holder's fenced write is accepted afterwards."""
    c = ctx.cluster
    a = ctx.args
    lease_s = float(a.lease_duration_seconds)
    ports = {i: v.client_port for i, v in c.voters.items()}
    leases = {n: [LeaseElector(n, f"{n}-{x}", ports, lease_duration=lease_s,
                               renew_deadline=a.lease_renew_deadline_seconds,
                               retry_period=a.lease_retry_period_seconds)
                  for x in ("a", "b")] for n in LEASE_NAMES}
    everyone = [e for els in leases.values() for e in els]
    proof = ctx.lease_proof
    proof.clear()
    proof["proved"] = False
    phases: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    fenced: list[dict[str, Any]] = []
    partition_unacked = 0
    hold_timeout = lease_s * 3 + float(a.failover_sla_seconds) * 2
    t_base = time.monotonic()
    all_ids = list(VOTER_IDS)

    def holder_of(n: str) -> LeaseElector:
        h = wait_for(lambda: lease_holder(leases[n]), hold_timeout,
                     f"lease-fencing: no single holder for {n}")
        return h  # type: ignore[no-any-return]

    def all_held() -> None:
        for n in LEASE_NAMES:
            holder_of(n)

    def mark(phase: str, t_start: float, **extra: Any) -> None:
        holders = {n: (h.identity if (h := lease_holder(els)) is not None else None)
                   for n, els in leases.items()}
        phases.append({"phase": phase, "start": round(t_start - t_base, 3),
                       "end": round(time.monotonic() - t_base, 3), "holders": holders, **extra})

    for e in everyone:
        e.start()
    try:
        t = time.monotonic()
        all_held()
        time.sleep(lease_s)
        mark("steady", t)

        t = time.monotonic()
        old = c.wait_leader(all_ids)
        c.sigkill(old)
        c.wait_leader([i for i in all_ids if i != old],
                      timeout=a.failover_sla_seconds * 3, exclude=old)
        all_held()
        c.start(old)
        c.wait_leader(all_ids)
        mark("raft-leader-kill", t, raft_leader=old)

        t = time.monotonic()
        leader = c.wait_leader(all_ids)
        resume_at = time.monotonic() + float(a.stall_seconds)
        c.sigstop(leader)
        try:
            time.sleep(max(0.0, resume_at - time.monotonic()))
        finally:
            c.sigcont(leader)
        late = round(time.monotonic() - resume_at, 3)
        check(late <= MAX_RESUME_LATENESS_SECONDS,
              f"lease-fencing: Raft-leader SIGCONT {late}s after its fixed deadline")
        c.wait_leader(all_ids)
        all_held()
        mark("raft-leader-stall", t, raft_leader=leader, resume_lateness_seconds=late)

        t = time.monotonic()
        leader = c.wait_leader(all_ids)
        c.isolate(leader, True)
        try:
            time.sleep(float(a.partition_seconds))
        finally:
            c.isolate(leader, False)
        c.wait_leader(all_ids)
        all_held()
        mark("raft-leader-partition", t, raft_leader=leader)

        # A stalled (SIGSTOP / GC-paused) holder: takeover only after expiry, then the
        # resumed holder steps down and its stale-RV renew is fenced.
        for n, els in leases.items():
            t = time.monotonic()
            # The partition above can leave a holder whose lease is about to lapse: stall
            # one that renewed since.
            holder = wait_for(
                lambda: h if (h := lease_holder(els)) is not None
                and (h.renew_sent_at or 0.0) > t else None,
                hold_timeout, f"lease-fencing: no holder of {n} renewed after the partition")
            contender = next(e for e in els if e is not holder)
            holder.paused.set()
            try:
                # The holder's last controller write, then the write it has in flight
                # (prepared under the same, FINAL token) when it stalls.
                with holder.quiesced():
                    own = fenced_controller_write(ctx, holder, f"holder-stall/{n}", fenced)
                    delayed = prepare_fenced_write(holder, FENCED_KEY_PREFIX + n,
                                                   f"holder-stall/{n}/delayed")
                wait_for(lambda: contender.leading, hold_timeout,
                         f"lease-fencing: {contender.identity} never took {n} over from the "
                         f"stalled {holder.identity}")
                # The paused holder's in-flight write lands right after the takeover,
                # before the new holder's first write: only the Lease token fences it.
                delayed_stale_fenced_write(holder, delayed, f"holder-stall/{n}", own, fenced)
            finally:
                holder.paused.clear()
            wait_for(lambda: not holder.leading,
                     float(a.lease_renew_deadline_seconds) + 4 * float(a.lease_retry_period_seconds)
                     + 5.0, f"lease-fencing: resumed {holder.identity} never stepped down")
            _fenced_stale_renew(n, holder, stale)
            fenced_controller_write(ctx, contender, f"holder-stall/{n}", fenced)
            mark(f"holder-stall/{n}", t, deposed=holder.identity, new_holder=contender.identity)

        # A partitioned holder: it reaches only the isolated Raft leader, the contender
        # only the majority. The minority never acknowledges its renews, the contender
        # takes over after expiry, and after heal the stale-RV renew is fenced.
        n = LEASE_NAMES[-1]
        t = time.monotonic()
        leader = c.wait_leader(all_ids)
        holder = holder_of(n)
        contender = next(e for e in leases[n] if e is not holder)
        majority = [i for i in all_ids if i != leader]
        holder.set_ports({leader: ports[leader]})
        contender.set_ports({i: ports[i] for i in majority})
        t_pin = time.monotonic()
        wait_for(lambda: holder.leading and (holder.renew_sent_at or 0.0) > t_pin,
                 lease_s * 2, f"lease-fencing: {holder.identity} never renewed {n} via the "
                              f"Raft leader")
        t_iso = time.monotonic()
        try:
            # Its last controller write and the in-flight one (same, FINAL token: no
            # renew lands before the partition) -- then the partition.
            with holder.quiesced():
                own = fenced_controller_write(ctx, holder, "holder-partition", fenced)
                delayed = prepare_fenced_write(holder, FENCED_KEY_PREFIX + n,
                                               "holder-partition/delayed")
                t_iso = time.monotonic()
                c.isolate(leader, True)
            wait_for(lambda: contender.leading, hold_timeout,
                     f"lease-fencing: {contender.identity} never took {n} over from the "
                     f"partitioned {holder.identity}")
            acked = [w for w in list(holder.writes) if w["sent"] >= t_iso]
            check(not acked, f"lease-fencing: the isolated minority acknowledged "
                             f"{len(acked)} lease write(s) of {holder.identity}: {acked[:3]}")
            partition_unacked = len([u for u in list(holder.unacked_writes)
                                     if u["sent"] >= t_iso])
        finally:
            c.isolate(leader, False)
            holder.set_ports(ports)
            contender.set_ports(ports)
        c.wait_leader(all_ids)
        # After heal, the partitioned holder's delayed write reaches the majority before
        # the new holder's first write: only the Lease token fences it.
        delayed_stale_fenced_write(holder, delayed, "holder-partition", own, fenced)
        wait_for(lambda: not holder.leading, float(a.lease_renew_deadline_seconds) + 5.0,
                 f"lease-fencing: partitioned {holder.identity} never stepped down")
        _fenced_stale_renew(n, holder, stale)
        fenced_controller_write(ctx, contender, "holder-partition", fenced)
        mark("holder-partition", t, raft_leader=leader, deposed=holder.identity,
             new_holder=contender.identity, partitioned_holder_unacked_writes=partition_unacked)
    finally:
        for e in everyone:
            e._stop.set()  # stop all candidates together (no takeover during shutdown)
        for e in everyone:
            e.stop()
        result = verify_lease_fencing(leases, lease_s, t_base)
        proof.update(result)
        proof.update({"phases": phases, "stale_renews": stale, "fenced_writes": fenced,
                      "renew_deadline_seconds": float(a.lease_renew_deadline_seconds),
                      "retry_period_seconds": float(a.lease_retry_period_seconds),
                      "partitioned_holder_unacked_writes": partition_unacked})
    check(not proof["violations"],
          f"lease-fencing: fencing violated: {proof['violations'][:5]}")
    for n in LEASE_NAMES:
        check(len(proof["leases"][n]["takeovers"]) > 0,
              f"lease-fencing: no takeover of {n} was exercised")
    check(len(stale) == len(LEASE_NAMES) + 1 and all(s["status"] == 409 for s in stale),
          f"lease-fencing: stale-RV renews not all fenced: {stale}")
    stale_fw = [f for f in fenced if f["kind"] == "stale"]
    new_fw = [f for f in fenced if f["kind"] == "holder"]
    check(len(stale_fw) == len(LEASE_NAMES) + 1 and all(f["status"] == 409 for f in stale_fw)
          and len(new_fw) == 2 * len(stale_fw) and all(f["status"] == 200 for f in new_fw),
          f"lease-fencing: fenced controller writes not proven after every takeover: {fenced}")
    proof["proved"] = True
    return {"phases": [p["phase"] for p in phases],
            "takeovers": {n: len(proof["leases"][n]["takeovers"]) for n in LEASE_NAMES},
            "min_takeover_gap_seconds": {n: proof["leases"][n]["min_takeover_gap_seconds"]
                                         for n in LEASE_NAMES},
            "overlapping_active_leases": sum(proof["leases"][n]["overlaps"]
                                             for n in LEASE_NAMES),
            "stale_renew_statuses": [s["status"] for s in stale],
            "fenced_write_statuses": [f["status"] for f in new_fw],
            "stale_fenced_write_statuses": [f["status"] for f in stale_fw],
            "partitioned_holder_unacked_writes": partition_unacked}


SCENARIOS: dict[str, Callable[[Ctx], dict[str, Any]]] = {
    "leader-kill": scenario_leader_kill,
    "process-stall": scenario_process_stall,
    "leader-stall": scenario_leader_stall,
    "disk-stall": scenario_disk_stall,
    "partition": scenario_partition,
    "lease-fencing": scenario_lease_fencing,
}


# --------------------------------------------------------------------------- main


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    # No abbreviations: `run.sh` must find `--report-out` / `--bin-dir` verbatim.
    p = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0],
                                allow_abbrev=False)
    p.add_argument("--bin-dir", type=pathlib.Path,
                   default=os.environ.get("RK_HA_CHAOS_BIN_DIR"),
                   help=f"directory holding the release {BIN_NAME}")
    p.add_argument("--work-dir", type=pathlib.Path, default=None)
    p.add_argument("--keep-work-dir", action="store_true")
    p.add_argument("--report-out", type=pathlib.Path, default=None)
    p.add_argument("--scenarios", default=",".join(ALL_SCENARIOS),
                   help="comma-separated subset of " + ",".join(ALL_SCENARIOS))
    p.add_argument("--diagnostic", action="store_true",
                   help="exit 0 for a passing run that does not count for the gate")
    p.add_argument("--failover-sla-seconds", type=float, default=5.0)
    p.add_argument("--stall-seconds", type=float, default=2.0)
    p.add_argument("--stall-p95-ms", type=float, default=250.0)
    p.add_argument("--warmup-seconds", type=float, default=1.5)
    p.add_argument("--settle-seconds", type=float, default=1.5)
    p.add_argument("--partition-seconds", type=float, default=2.0)
    p.add_argument("--stale-writes", type=int, default=3)
    p.add_argument("--strict-leader-disk-stall", action="store_true",
                   help="fail when a leader WAL stall moves leadership (default: report it)")
    p.add_argument("--raft-tick-ms", type=int, default=DEFAULT_RAFT_TICK_MS,
                   help="voter Raft tick; also derives the leader-stall election budget "
                        "(2 * election_max + 1 s)")
    p.add_argument("--write-timeout-ms", type=int, default=2000)
    p.add_argument("--lease-duration-seconds", type=int, default=4)
    p.add_argument("--lease-renew-deadline-seconds", type=float, default=3.0)
    p.add_argument("--lease-retry-period-seconds", type=float, default=0.5)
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
    if args.raft_tick_ms < 1:
        p.error("--raft-tick-ms must be positive")
    if not (0 < args.lease_retry_period_seconds < args.lease_renew_deadline_seconds
            < args.lease_duration_seconds):
        p.error("lease timings must satisfy 0 < retry-period < renew-deadline < "
                "lease-duration (client-go leader election)")
    return args


def final_catchup_problems(c: Any, ctx: Ctx) -> tuple[list[str], dict[int, Any]]:
    """One poll of the final catch-up condition over EVERY key the suite wrote: the
    `chaos/` views converged on the acknowledged writes (only uncertain extras), the
    `leases/` views identical on all voters and holding every elected Lease, and all
    three voters reporting the same valid revision. Returns `(problems, revisions)`."""
    problems: list[str] = []
    chaos = [c.local_items(i, "chaos/") for i in VOTER_IDS]
    if not converged(chaos, ctx.acked_total, ctx.uncertain()):
        counts = [None if v is None else len(v) for v in chaos]
        problems.append(f"chaos/ views not converged on {len(ctx.acked_total)} acknowledged "
                        f"keys: counts={counts}")
    leases = [c.local_items(i, LEASE_ROOT_PREFIX) for i in VOTER_IDS]
    lease_keys = {LEASE_KEY_PREFIX + n
                  for n in (ctx.lease_proof.get("leases") or {})}
    if (any(v is None for v in leases) or any(v != leases[0] for v in leases[1:])
            or not lease_keys <= set(leases[0] or {})):
        problems.append(f"{LEASE_ROOT_PREFIX} views not identical / missing "
                        f"{sorted(lease_keys)}: "
                        f"{[None if v is None else sorted(v) for v in leases]}")
    statuses = {i: c.status(i) for i in VOTER_IDS}
    revisions = {i: (s.get("revision") if isinstance(s, dict) else None)
                 for i, s in statuses.items()}
    missing = [i for i, s in statuses.items() if not isinstance(s, dict)]
    if missing:
        problems.append(f"final /raft/status missing from voters {missing}")
    bad = {i: r for i, r in revisions.items() if not _pos_int(r)}
    if bad:
        problems.append(f"voters reported no valid final revision: {bad}")
    elif len(set(revisions.values())) != 1:
        problems.append(f"voters disagree on the revision: {revisions}")
    return problems, revisions


def verify_global(ctx: Ctx, observer: LeaderObserver, timeout: float = 30.0,
                  poll: float = 0.1) -> dict[str, Any]:
    """Final verification. Ordinary Raft catch-up (a follower a few entries behind)
    is waited for -- up to `timeout` -- before declaring the voters diverged."""
    c = ctx.cluster
    check(all(v.alive for v in c.voters.values()), "not every voter is running at the end")
    start = time.monotonic()
    while True:
        problems, revisions = final_catchup_problems(c, ctx)
        if not problems:
            break
        if time.monotonic() - start >= timeout:
            raise GateError(f"voters did not catch up within {timeout}s: "
                            + "; ".join(problems))
        time.sleep(poll)
    seconds = time.monotonic() - start
    check(not observer.worker_errors, f"leader observer failed: {observer.worker_errors[:5]}")
    check(observer.samples > 0, "leader observer collected no status samples")
    check(observer.leader_samples > 0 and len(observer.leaders_by_term) > 0,
          "leader observer never observed a leader")
    check(all(t > 0 and n for t, n in observer.leaders_by_term.items()),
          f"leader observer saw a leader in term 0: {observer.leaders_by_term}")
    dual = observer.dual_leaders()
    check(not dual, f"two leaders in one term: {dual}")
    return {"acked_writes_total": len(ctx.acked_total), "lost_acked_writes": 0,
            "uncertain_unacked_writes": len(ctx.uncertain()),
            "final_converge_seconds": round(seconds, 3), "final_revisions": revisions,
            "status_samples": observer.samples, "leader_samples": observer.leader_samples,
            "terms_with_a_leader": len(observer.leaders_by_term), "dual_leader_terms": dual}


def add_error(report: dict[str, Any], msg: str) -> None:
    prev = report.get("error")
    report["error"] = f"{prev}; {msg}" if prev else msg


def new_report(args: Optional[argparse.Namespace]) -> dict[str, Any]:
    settings = ({k: v for k, v in vars(args).items() if isinstance(v, (int, float, str, list))}
                if args is not None else {})
    return {
        "gate": GATE, "binary": "", "binary_sha256": None, "work_dir": "",
        "voters": list(VOTER_IDS), "scenarios": [], "settings": settings,
        "required_scenarios": list(REQUIRED_GATE_SCENARIOS),
        "started_unix": time.time(), "passed": False, "counts_for_gate": False,
        "gate_exclusions": ["run did not complete"], "global_verified": False,
        "teardown_clean": None,
    }


def gate_eligibility(report: dict[str, Any],
                     args: Optional[argparse.Namespace]) -> tuple[bool, list[str]]:
    """Whether a report counts for the gate, and every reason it does not."""
    ex: list[str] = []
    if report.get("passed") is not True:
        ex.append("run did not pass")
    if report.get("interrupted_signal") is not None:
        ex.append(f"interrupted by {signal_name(int(report['interrupted_signal']))}")
    passed = {s.get("name") for s in report.get("scenarios", [])
              if isinstance(s, dict) and s.get("passed") is True}
    for name in REQUIRED_GATE_SCENARIOS:
        if name not in passed:
            ex.append(f"required scenario {name!r} did not run and pass")
    if args is None:
        ex.append("settings unknown")
    else:
        if float(args.stall_seconds) < GATE_MIN_STALL_SECONDS:
            ex.append(f"--stall-seconds {args.stall_seconds} < required "
                      f"{GATE_MIN_STALL_SECONDS}")
        if float(args.stall_p95_ms) > GATE_MAX_STALL_P95_MS:
            ex.append(f"--stall-p95-ms {args.stall_p95_ms} > required {GATE_MAX_STALL_P95_MS}")
        if float(args.failover_sla_seconds) > GATE_MAX_FAILOVER_SLA_SECONDS:
            ex.append(f"--failover-sla-seconds {args.failover_sla_seconds} > required "
                      f"{GATE_MAX_FAILOVER_SLA_SECONDS}")
        if float(args.partition_seconds) < GATE_MIN_PARTITION_SECONDS:
            ex.append(f"--partition-seconds {args.partition_seconds} < required "
                      f"{GATE_MIN_PARTITION_SECONDS}")
        if int(args.raft_tick_ms) > GATE_MAX_RAFT_TICK_MS:
            ex.append(f"--raft-tick-ms {args.raft_tick_ms} > required {GATE_MAX_RAFT_TICK_MS} "
                      f"(loosens the leader-stall budget to "
                      f"{leader_stall_budget_seconds(args.raft_tick_ms)}s > "
                      f"{leader_stall_budget_seconds(GATE_MAX_RAFT_TICK_MS)}s)")
    ev = report.get("server_evidence")
    if not (isinstance(ev, dict) and ev.get("ok") is True):
        ex.append("no real rustkube-server-single --ha-voter evidence (ca.der + /raft/status)")
    if report.get("global_verified") is not True:
        ex.append("global verification did not complete")
    lf = report.get("lease_fencing")
    if not (isinstance(lf, dict) and lf.get("proved") is True):
        ex.append("lease-fencing proof missing")
    if report.get("teardown_clean") is not True:
        ex.append("teardown was not clean")
    if report.get("work_dir_removed") is False:
        ex.append("temporary work dir was not removed")
    if report.get("report_published") is False:
        ex.append("the report could not be published")
    return (not ex), ex


def exit_criteria(report: dict[str, Any]) -> dict[str, bool]:
    passed = {s.get("name") for s in report.get("scenarios", [])
              if isinstance(s, dict) and s.get("passed") is True}
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    gv = report.get("global_verified") is True
    lf = report.get("lease_fencing")
    settings = report.get("settings", {})
    return {
        "any_single_node_kill_no_lost_acked_write": "leader-kill" in passed and gv,
        "disk_stall_2s_p95_le_250ms": ("disk-stall" in passed
                                       and float(settings.get("stall_seconds", 0))
                                       >= GATE_MIN_STALL_SECONDS
                                       and float(settings.get("stall_p95_ms", 1e9))
                                       <= GATE_MAX_STALL_P95_MS),
        "no_dual_leader_for_scheduler_controllers": (
            isinstance(lf, dict) and lf.get("proved") is True and gv
            and summary.get("dual_leader_terms") == {}),
    }


def exit_code_for(report: dict[str, Any], args: Optional[argparse.Namespace]) -> int:
    sig = report.get("interrupted_signal")
    if sig is not None:
        return 128 + int(sig)
    if report.get("passed") is not True:
        return 1
    if report.get("counts_for_gate") is True:
        return 0
    return 0 if (args is not None and args.diagnostic) else EXIT_NOT_GATE_ELIGIBLE


def finalize_verdict(report: dict[str, Any], args: Optional[argparse.Namespace],
                     signals: Optional[SignalCoordinator]) -> None:
    """Applies a pending (deferred) cancellation and derives the gate fields."""
    if signals is not None and signals.pending is not None:
        signum = int(signals.pending)
        report["interrupted_signal"] = signum
        report["signal"] = signum
        report["passed"] = False
        msg = f"interrupted by {signal_name(signum)}"
        if msg not in str(report.get("error") or ""):
            add_error(report, msg)
    eligible, excl = gate_eligibility(report, args)
    report["counts_for_gate"] = eligible
    report["gate_exclusions"] = excl
    report["exit_criteria"] = exit_criteria(report)
    report["exit_code"] = exit_code_for(report, args)
    report["verdict"] = ("gate-pass" if eligible
                         else "diagnostic-pass" if report.get("passed") is True else "fail")


def run_gate(args: argparse.Namespace,
             signals: Optional[SignalCoordinator] = None) -> dict[str, Any]:
    """Runs the gate and returns a FINAL report (never raises for gate/preflight
    failures or cancellation; cleanup always runs)."""
    own = signals is None
    sig = signals if signals is not None else SignalCoordinator()
    report = new_report(args)
    started = time.monotonic()
    state: dict[str, Any] = {}
    checks_passed = False
    try:
        try:
            _run_gate_body(args, sig, own, report, started, state)
            checks_passed = True
        except SignalInterrupt as e:  # raised inside one of the body's handlers
            add_error(report, str(e))
            report["signal"] = e.signum
        finally:
            while not sig.cleanup:
                try:
                    sig.begin_cleanup()
                except SignalInterrupt:
                    pass  # recorded as pending; applied by finalize_verdict below
            _cleanup(report, args, state.get("work"), state.get("cluster"),
                     state.get("observer"), state.get("ctx"), started)
        report["passed"] = bool(checks_passed and report.get("passed_checks") is True
                                and report.get("teardown_clean") is True
                                and report.get("work_dir_removed") is not False)
        report.pop("passed_checks", None)
        finalize_verdict(report, args, sig)
    finally:
        if own:
            sig.restore()
    return report


def _run_gate_body(args: argparse.Namespace, sig: SignalCoordinator, own: bool,
                   report: dict[str, Any], started: float, state: dict[str, Any]) -> None:
    """The gate proper; records failures in `report` (sets `passed_checks` only when
    every check passed) and the owned resources in `state` for `_cleanup`."""
    cluster: Optional[Cluster] = None
    if own:
        sig.install()
    try:
        binary = pathlib.Path(args.bin_dir) / BIN_NAME
        report["binary"] = str(binary)
        check(binary.is_file() and os.access(binary, os.X_OK),
              f"{binary} is not an executable")
        report["binary_sha256"] = sha256_file(binary)
        with sig.deferred():
            work = args.work_dir or pathlib.Path(tempfile.mkdtemp(prefix="rk-ha-chaos-"))
            state["work"] = work
        work.mkdir(parents=True, exist_ok=True)
        report["work_dir"] = str(work)
        cluster = Cluster(binary, work, tick_ms=args.raft_tick_ms,
                          write_timeout_ms=args.write_timeout_ms, signals=sig)
        state["cluster"] = cluster
        observer = LeaderObserver(cluster)
        state["observer"] = observer
        ctx = Ctx(cluster, args)
        state["ctx"] = ctx
        cluster.bootstrap()
        leader = cluster.wait_leader(list(VOTER_IDS))
        report["initial_leader"] = leader
        report["boot_seconds"] = round(time.monotonic() - started, 3)
        report["server_evidence"] = collect_server_evidence(cluster)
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
            print(f"[{GATE}] scenario {name} PASS {json.dumps(entry['metrics'])}",
                  flush=True)
        observer.stop()
        report["summary"] = verify_global(ctx, observer)
        report["global_verified"] = True
        report["passed_checks"] = True
    except GateError as e:
        add_error(report, str(e))
        if cluster is not None:
            for i in VOTER_IDS:
                report.setdefault("voter_log_tails", {})[str(i)] = cluster.tail_log(i)
    except SignalInterrupt as e:
        add_error(report, str(e))
        report["signal"] = e.signum
    except Exception as e:  # noqa: BLE001 - a harness bug must still publish a FAIL
        add_error(report, f"harness error: {type(e).__name__}: {e}")


def _cleanup(report: dict[str, Any], args: argparse.Namespace, work: Optional[pathlib.Path],
             cluster: Optional[Cluster], observer: Optional[LeaderObserver],
             ctx: Optional[Ctx], started: float) -> None:
    """Teardown with SIGTERM/SIGINT deferred (recorded, applied to the verdict after)."""
    try:
        if observer is not None:
            observer._stop.set()
        report["findings"] = ctx.findings if ctx is not None else []
        if ctx is not None and ctx.lease_proof:
            report["lease_fencing"] = ctx.lease_proof
        failures = cluster.teardown() if cluster is not None else []
        report["teardown_clean"] = not failures
        if failures:
            report["teardown_failures"] = failures
            add_error(report, "teardown failed: " + "; ".join(failures))
        if observer is not None:
            observer.stop()
    except Exception as e:  # noqa: BLE001 - cleanup failure fails the run
        report["teardown_clean"] = False
        add_error(report, f"teardown error: {type(e).__name__}: {e}")
    report["duration_seconds"] = round(time.monotonic() - started, 3)
    if work is None or args.keep_work_dir or args.work_dir is not None:
        return
    if report.get("teardown_clean") is not True:
        report["work_dir_removed"] = False
        add_error(report, f"temporary work dir {work} retained: voters were not all reaped")
        return
    try:
        shutil.rmtree(work)
    except OSError as rm_err:
        report["work_dir_removed"] = False
        add_error(report, f"failed to remove temporary work dir {work}: {rm_err}")
        return
    if work.exists():
        report["work_dir_removed"] = False
        add_error(report, f"temporary work dir {work} still exists after removal")
    else:
        report["work_dir_removed"] = True


# ------------------------------------------------------------------ report publication


def publish_report(path: pathlib.Path, text: str,
                   commit_gate: Optional[Callable[[], bool]] = None) -> bool:
    """Atomically publishes `text` at `path`: a unique same-directory temp file created
    with `O_CREAT|O_EXCL|O_NOFOLLOW`, fully written and fsynced, then ONE `os.replace`
    (a symlink at `path` is replaced, never followed) and a directory fsync. On any
    error BEFORE the rename the temp file is removed and `path` is left untouched. A
    failed directory open / fsync AFTER the rename (e.g. `EIO`) is raised too: the new
    `path` is then not known to be durable, so the caller must treat the publication
    as failed and withdraw `path` (`_publication_failed` / `publish_provisional`).

    The commit point -- `commit_gate()` (False aborts: temp removed, `path` untouched,
    returns False), `os.replace`, directory fsync -- runs with SIGTERM/SIGINT blocked,
    so no signal can land between the last verdict check and the durable rename."""
    path = pathlib.Path(path)
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_CLOEXEC", 0))
    tmp: Optional[pathlib.Path] = None
    fd = -1
    for _ in range(64):
        cand = parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(cand, flags, 0o644)
        except FileExistsError:
            continue
        tmp = cand
        break
    if tmp is None:
        raise FileExistsError(f"could not create a unique temp file next to {path}")
    try:
        try:
            view = memoryview(text.encode("utf-8"))
            while view:
                n = os.write(fd, view)
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        with signals_blocked():
            if commit_gate is not None and not commit_gate():
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                return False
            os.replace(tmp, path)
            tmp = None
            # Never suppressed: a report whose rename is not durable is not published.
            dfd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except BaseException:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        raise
    return True


def withdraw_report(path: Optional[pathlib.Path]) -> Optional[str]:
    """Fail closed: removes whatever is at `path` (a stale PASS must never survive a
    failed publication). Returns an error string when something is still there."""
    if path is None:
        return None
    try:
        os.unlink(path)
    except FileNotFoundError:
        return None
    except OSError as e:
        return f"could not remove stale {path}: {e}"
    return None


def _report_text(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, default=str) + "\n"


def report_out_from_argv(argv: list[str]) -> Optional[pathlib.Path]:
    pre = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    pre.add_argument("--report-out", type=pathlib.Path, default=None)
    try:
        ns, _ = pre.parse_known_args(argv)
    except SystemExit:
        return None
    return ns.report_out


def _publication_failed(report: dict[str, Any], args: Optional[argparse.Namespace],
                        signals: SignalCoordinator, out: pathlib.Path, err: BaseException
                        ) -> int:
    """The final report could not be committed: the verdict becomes FAIL (in the report
    dict that stdout prints and in the exit code) and any file at `out` is withdrawn."""
    signals.freeze()
    report["report_published"] = False
    report["passed"] = False
    add_error(report, f"could not publish {out}: {err}")
    left = withdraw_report(out)
    if left:
        add_error(report, left)
    finalize_verdict(report, args, signals)
    _stderr(f"[{GATE}] FAIL: could not publish {out}: {err}")
    return int(report["exit_code"])


def publish_final(report: dict[str, Any], args: Optional[argparse.Namespace],
                  signals: SignalCoordinator, out: Optional[pathlib.Path]) -> int:
    """Finalizes and COMMITS the verdict at ONE commit point.

    Contract: until the commit point a SIGTERM/SIGINT is applied to the verdict
    (`128 + signum`) and the report re-finalized; the commit point -- the last
    pending-signal check, `os.replace` and the directory fsync (or, without
    `--report-out`, the last check alone) -- runs with the signals blocked and freezes
    the coordinator, after which signals are ABSORBED (never change the verdict). The
    report dict is never modified after the commit, so the committed file, the stdout
    JSON / status line and the returned exit code always agree. A failed publication
    turns the verdict into FAIL (`_publication_failed`)."""
    while not signals.cleanup:
        try:
            signals.begin_cleanup()
        except SignalInterrupt:
            pass  # recorded as pending; applied below
    while True:
        seen = signals.pending
        finalize_verdict(report, args, signals)

        def gate() -> bool:
            if signals.pending != seen:
                return False  # a signal landed before the commit point: re-finalize
            signals.freeze()
            return True

        if out is None:
            with signals_blocked():
                committed = gate()
        else:
            try:
                committed = publish_report(out, _report_text(report), commit_gate=gate)
            except OSError as e:
                return _publication_failed(report, args, signals, out, e)
        if committed:
            return int(report["exit_code"])


def _silence_stream(name: str) -> None:
    """After a terminal write / flush error on `sys.<name>`, points its file descriptor
    at /dev/null so the data still buffered in it can never fail the interpreter's
    final flush (CPython exits with status 120 when flushing stdout / stderr fails at
    shutdown, contradicting the committed verdict). When the descriptor cannot be
    redirected the stream object is replaced by a /dev/null stream."""
    stream = getattr(sys, name, None)
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, stream.fileno())  # type: ignore[union-attr]
        finally:
            os.close(devnull)
        return
    except (OSError, ValueError, AttributeError):
        pass
    with contextlib.suppress(OSError, ValueError):
        setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))  # noqa: SIM115


def _emit(name: str, text: str) -> None:
    stream = getattr(sys, name, None)
    if stream is None:
        return
    try:
        stream.write(text)
        stream.flush()
    except OSError:  # EPIPE, ENOSPC (/dev/full), EIO, ...
        _silence_stream(name)
    except ValueError:  # closed stream: nothing buffered can be flushed later
        pass


def _stderr(msg: str) -> None:
    _emit("stderr", msg + "\n")


def emit_stdout(text: str) -> None:
    """Writes the final verdict to stdout. ANY terminal write / flush error -- a closed
    pipe (`EPIPE`), a full device (`ENOSPC`, e.g. /dev/full), `EIO` -- never changes
    the exit code: stdout is redirected to /dev/null (`_silence_stream`) so the
    interpreter's final flush cannot fail with status 120 after the commit."""
    _emit("stdout", text)


def status_line(report: dict[str, Any]) -> str:
    if report.get("passed") is True:
        status = ("PASS" if report.get("counts_for_gate") else
                  "PASS (diagnostic only, not gate-eligible: "
                  + "; ".join(report.get("gate_exclusions", [])) + ")")
    else:
        status = f"FAIL: {report.get('error')}"
    return f"[{GATE}] {status}\n"


def publish_provisional(args: argparse.Namespace) -> bool:
    """Replaces any stale `--report-out` with a provisional FAIL before anything runs, so
    a crash / SIGKILL of the harness can never leave an old PASS behind. Fails CLOSED:
    when the provisional report cannot be written (e.g. `ENOSPC`), the stale file is
    removed; False when the run must not start."""
    out = args.report_out
    if out is None:
        return True
    provisional = new_report(args)
    provisional.update({"status": "running", "verdict": "fail",
                        "error": "run in progress (provisional verdict)"})
    try:
        publish_report(out, _report_text(provisional))
        return True
    except OSError as e:
        left = withdraw_report(out)
        _stderr(f"[{GATE}] FAIL: cannot write --report-out {out}: {e}"
                + (f"; {left}" if left else "; stale report removed"))
        return False


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entry. Exit status, the committed `--report-out` file and the stdout verdict
    always agree (see `publish_final` for the single commit point)."""
    argv_list = list(sys.argv[1:] if argv is None else argv)
    sig = SignalCoordinator()
    try:
        return _main(argv_list, sig)
    finally:
        # The CLI (`argv is None`) keeps the absorbing handler until the interpreter
        # exits once the verdict is committed: a default SIGTERM disposition would kill
        # the process with a status that contradicts the committed verdict.
        if not (sig.frozen and argv is None):
            sig.restore()


def _main(argv_list: list[str], sig: SignalCoordinator) -> int:
    args: Optional[argparse.Namespace] = None
    report: Optional[dict[str, Any]] = None
    try:
        sig.install()
        try:
            args = parse_args(argv_list)
        except SystemExit as e:
            if e.code not in (0, None):
                out = report_out_from_argv(argv_list)
                if out is not None:
                    rep = new_report(None)
                    add_error(rep, "invalid command-line arguments")
                    publish_final(rep, None, sig, out)
            raise
        if not publish_provisional(args):
            return 1
        report = run_gate(args, sig)
        code = publish_final(report, args, sig, args.report_out)
    except SignalInterrupt as e:
        # Cancelled before `run_gate` owned anything: still publish the verdict.
        if sig.pending is None:
            sig.pending = e.signum
        report = new_report(args)
        add_error(report, str(e))
        out = args.report_out if args is not None else report_out_from_argv(argv_list)
        code = publish_final(report, args, sig, out)
    # Post-commit (the absorbing handler is still installed): `report` is frozen and
    # stdout prints exactly the committed verdict.
    emit_stdout(_report_text(report))
    emit_stdout(status_line(report))
    if sig.absorbed:
        _stderr(f"[{GATE}] note: {', '.join(signal_name(s) for s in sig.absorbed)} received "
                f"after the verdict was committed; absorbed (exit {code} stands)")
    return code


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
