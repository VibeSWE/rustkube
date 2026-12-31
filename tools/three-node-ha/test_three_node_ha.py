#!/usr/bin/env python3
"""Release gate `three-node-ha`: zero-downtime rolling restart / binary upgrade
of a 3-voter RustKube HA control plane with a joined worker, under continuous
real client load.

Topology (all from the SHIPPED release binaries):

  * three voters `rustkube-server-single server --ha-cluster --disable-agent`
    sharing `ha-pki` cluster PKI + Raft peer mTLS, an `rk-crypto-kms` key,
    a bootstrap-token file (agent join) and production Raft timing (default
    100 ms tick: 2 s minimum election timeout); controller/scheduler Leases at
    3000/2000/500 ms;
  * one worker `rustkube agent --fake-runtime --bootstrap-kubeconfig ...`
    joined through a FOLLOWER (its CSR, Node and Lease writes are forwarded
    to the Raft leader) — through the base leader in upgrade mode, whose base
    binary may predate write forwarding.

Load, running for the whole gate:

  * an HTTPS API prober (admin mTLS) that creates one labelled ConfigMap per
    iteration on a rotating voter and reads it back from ANOTHER voter
    (linearizable read-your-writes across voters);
  * a pinned `kubectl v1.37.4` prober doing the same through `kubectl create
    -f -` / `kubectl get -o json`;
  * a `/raft/status` monitor recording every (voter, term, role) sample.

A client operation is a write or a read with the retry behaviour of a normal
Kubernetes client behind a `/readyz`-health-checked load balancer: on a
connection error, `5xx` or timeout it retries (on the next in-rotation voter)
until `OP_BUDGET_S`; an ambiguous write answered `409` on retry is accepted
only if the stored object carries this operation's exact value. The gate's
"load balancer" view (`up`) drops a voter before it is stopped and re-adds it
only once its `/readyz` is `200` again.

Exit criteria (every one an explicit `check()`, identical under `python3 -O`):

  1. Discovery + kubectl on all 3 voters, the agent Node `Ready`, a single
     Raft leader.
  2. Rolling restart (or upgrade with `--upgrade-bin-dir`) of every voter,
     followers first and the leader last, each by SIGTERM: exit 0, a new
     leader in a higher term within `FAILOVER_BUDGET_S` (a leader running the
     binary under test logs its graceful hand-off BEFORE its listeners
     close), the restarted voter's `/readyz` gates its return until it
     rejoined and caught up; ZERO failed API or kubectl operations, at least
     one successful kubectl operation and a maximum gap between successful
     API operations below `FAILOVER_BUDGET_S` during the whole roll.
  3. Leader SIGKILL: a new leader within `FAILOVER_BUDGET_S` and client
     recovery (max gap between successful API operations) within
     `FAILOVER_BUDGET_S`; the killed voter restarts and rejoins.
  4. No split brain: no two voters ever reported `leader` for the same term,
     with `/raft/status` samples in both the roll and the SIGKILL windows.
     Integrity violations (an acknowledged write read back missing or with
     another value) fail the gate in EVERY phase, SIGKILL included.
  5. Object integrity on EVERY voter: each acknowledged ConfigMap exists with
     its acknowledged value, nothing unacknowledged appears except writes the
     gate recorded as ambiguous, and all voters return identical sets; the
     controller-manager and scheduler Leases have one holder agreed by all
     voters; the agent Node stayed `Ready` and its process alive.
  6. Clean SIGTERM teardown: every voter exits 0.

`--leader-kills N` (N >= 20) runs a failover-latency gate instead: three voters
under the HTTPS API prober, N leader SIGKILLs (the killed voter restarts and
rejoins before the next one), each failover timed up to
`KILL_MEASURE_TIMEOUT_S` with the survivors' raft election events recorded per
round; it fails unless every round elected a leader, p99 (nearest rank) failover
< `FAILOVER_BUDGET_S`, no integrity violation and no split brain (F-053).
"""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack
import importlib.util
import json
import math
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

_ha_spec = importlib.util.spec_from_file_location("server_ha_gate", REPO_ROOT / "tools" / "server-ha" / "test_server_ha.py")
if _ha_spec is None or _ha_spec.loader is None:  # pragma: no cover
    raise ImportError("cannot load tools/server-ha/test_server_ha.py")
ha = importlib.util.module_from_spec(_ha_spec)
sys.modules["server_ha_gate"] = ha
_ha_spec.loader.exec_module(ha)

GateError = ha.GateError
check = ha.check
free_port = ha.free_port
https_request = ha.https_request
build_ssl_context = ha.build_ssl_context
rewrite_kubeconfig_server = ha.rewrite_kubeconfig_server
kill_pgroup_sigkill = ha.kill_pgroup_sigkill
terminate_pgroup = ha.terminate_pgroup
shutdown_failures = ha.shutdown_failures
skew_install = ha.skew_install

GATE = "three-node-ha"
#: `--leader-kills N` records against its own required RC gate (policy 18, supervisor 2026-12-08).
LEADER_KILLS_GATE = "three-node-ha-leader-kills"
KUBECTL_SLOT = "1.37"
VOTER_IDS = (1, 2, 3)
WORKER_NODE = "rk-ha-worker"
WORKER_POD_CIDR = "10.244.9.0/24"
PROBE_LABEL = "rk-gate"
PROBE_LABEL_VALUE = "three-node-ha"
FAILOVER_BUDGET_S = 5.0
OP_BUDGET_S = 5.0
REQUEST_TIMEOUT_S = 3.0
READY_TIMEOUT_S = 60.0
SIGTERM_GRACE_S = 20.0
LB_DRAIN_S = 0.3
SETTLE_S = 1.5
LEASE_TIMINGS_MS = (3000, 2000, 500)
TOKEN_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
TRANSFER_MARKER = "leadership_transferred"


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested in test_unit.py)
# ---------------------------------------------------------------------------


def make_bootstrap_token(choice: Callable[[str], str] = secrets.choice) -> str:
    """A fresh `<id>.<secret>` bootstrap token (`[a-z0-9]{6}.[a-z0-9]{16}`)."""
    tid = "".join(choice(TOKEN_ALPHABET) for _ in range(6))
    sec = "".join(choice(TOKEN_ALPHABET) for _ in range(16))
    return f"{tid}.{sec}"


def valid_token(token: str) -> bool:
    tid, dot, sec = token.partition(".")
    ok = dot == "." and len(tid) == 6 and len(sec) == 16
    return ok and all(c in TOKEN_ALPHABET for c in tid + sec)


def render_bootstrap_kubeconfig(server_url: str, ca_pem: bytes, token: str) -> str:
    """Minimal kubeconfig with an embedded CA and a bootstrap token."""
    check(valid_token(token), "invalid bootstrap token format")
    check(b"BEGIN CERTIFICATE" in ca_pem, "CA bundle is not PEM")
    check("\n" not in server_url and "\r" not in server_url, f"invalid server URL {server_url!r}")
    ca_b64 = base64.b64encode(ca_pem).decode()
    return (
        "apiVersion: v1\nkind: Config\nclusters:\n- name: rustkube\n  cluster:\n"
        f"    server: {server_url}\n    certificate-authority-data: {ca_b64}\n"
        "contexts:\n- name: bootstrap\n  context:\n    cluster: rustkube\n    user: tls-bootstrap\n"
        "current-context: bootstrap\nusers:\n- name: tls-bootstrap\n  user:\n"
        f"    token: {token}\n"
    )


def validate_lease_timings(lease_ms: int, renew_ms: int, retry_ms: int) -> None:
    """Mirrors `HaClusterConfig::validate` so a bad constant fails offline."""
    check(lease_ms >= 1000 and lease_ms % 1000 == 0, "lease duration must be whole seconds >= 1 s")
    check(0 < renew_ms < lease_ms, "renew deadline must be in (0, lease)")
    check(0 < retry_ms and retry_ms * 6 < renew_ms * 5, "retry period * 1.2 must be < renew deadline")


def voter_argv(
    binary: Path,
    vid: int,
    api_ports: dict[int, int],
    raft_ports: dict[int, int],
    data_dir: Path,
    pki_dir: Path,
    kms_key: Path,
    token_file: Path,
) -> list[str]:
    lease_ms, renew_ms, retry_ms = LEASE_TIMINGS_MS
    initial_cluster = ",".join(f"{i}=127.0.0.1:{raft_ports[i]}" for i in sorted(raft_ports))
    return [
        str(binary), "server", "--ha-cluster", "--disable-agent", "--no-metrics",
        "--wal-fdatasync", "--wal-segment-mib", "4", "--wal-slots", "4", "--allow-volatile-wal",
        "--leader-elect-lease-duration-ms", str(lease_ms),
        "--leader-elect-renew-deadline-ms", str(renew_ms),
        "--leader-elect-retry-period-ms", str(retry_ms),
        "--node-id", str(vid), "--node-name", f"cp-{vid}",
        "--initial-cluster", initial_cluster,
        "--bind-addr", f"127.0.0.1:{api_ports[vid]}",
        "--data-dir", str(data_dir), "--pki-dir", str(pki_dir),
        "--kms-key-file", str(kms_key), "--bootstrap-token-file", str(token_file),
    ]


def agent_argv(binary: Path, data_dir: Path, bootstrap_kubeconfig: Path) -> list[str]:
    return [
        str(binary), "agent", "--bootstrap-kubeconfig", str(bootstrap_kubeconfig),
        "--node-name", WORKER_NODE, "--node-ip", "127.0.0.1", "--pod-cidr", WORKER_POD_CIDR,
        "--data-dir", str(data_dir), "--fake-runtime",
    ]


def rolling_order(voters: tuple[int, ...] | list[int], leader: int) -> list[int]:
    """Followers first (ascending), the current leader last: one leadership
    change per roll instead of up to three."""
    check(leader in voters, f"leader {leader} is not a voter of {voters}")
    return [v for v in sorted(voters) if v != leader] + [leader]


def probe_cm_manifest(name: str, value: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": "default", "labels": {PROBE_LABEL: PROBE_LABEL_VALUE}},
        "data": {"v": value},
    }


def cm_value(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    data = obj.get("data")
    if not isinstance(data, dict):
        return None
    v = data.get("v")
    return v if isinstance(v, str) else None


def parse_cm_list(obj: Any) -> dict[str, str | None]:
    """`ConfigMapList` JSON -> {name: data.v}."""
    check(isinstance(obj, dict) and isinstance(obj.get("items"), list), "not a ConfigMapList")
    out: dict[str, str | None] = {}
    for item in obj["items"]:
        name = ((item or {}).get("metadata") or {}).get("name")
        check(isinstance(name, str) and name not in out, f"bad or duplicate ConfigMap in list: {name!r}")
        out[name] = cm_value(item)
    return out


def integrity_diff(acked: dict[str, str], ambiguous: set[str], observed: dict[str, str | None]) -> dict[str, list[str]]:
    """Lost (`missing`), corrupted (`mismatched`) and phantom (`unexpected`)
    probe objects on one voter. An ambiguous write may or may not exist, but
    when it does it must still carry its one possible value (checked by the
    caller through `ambiguous_values`)."""
    missing = sorted(n for n in acked if n not in observed)
    mismatched = sorted(n for n, v in acked.items() if n in observed and observed[n] != v)
    unexpected = sorted(n for n in observed if n not in acked and n not in ambiguous)
    return {"missing": missing, "mismatched": mismatched, "unexpected": unexpected}


def max_gap(success_times: list[float], start: float, end: float) -> float:
    """Longest interval inside [start, end] without a successful operation."""
    if end <= start:
        return 0.0
    pts = sorted(t for t in success_times if start <= t <= end)
    prev = start
    gap = 0.0
    for t in pts:
        gap = max(gap, t - prev)
        prev = t
    return max(gap, end - prev)


def split_brain_terms(samples: list[tuple[float, int, int, str]]) -> dict[int, list[int]]:
    """Terms in which more than one voter reported `leader`."""
    leaders: dict[int, set[int]] = {}
    for _t, vid, term, role in samples:
        if role == "leader":
            leaders.setdefault(term, set()).add(vid)
    return {term: sorted(v) for term, v in sorted(leaders.items()) if len(v) > 1}


#: Failure kind suffix of an integrity violation (acknowledged write read back
#: missing or different).
STALE_READ = "stale-read"


@dataclass
class OpLog:
    """Thread-safe record of client operations."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    successes: list[float] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)
    retries: int = 0

    def ok(self, t: float) -> None:
        with self.lock:
            self.successes.append(t)

    def fail(self, t: float, kind: str, detail: str) -> None:
        with self.lock:
            # Rounding before window selection can hide a boundary failure.
            self.failures.append({"t": t, "kind": kind, "detail": detail[:300]})

    def retried(self) -> None:
        with self.lock:
            self.retries += 1

    def window(self, start: float, end: float) -> dict[str, Any]:
        with self.lock:
            succ = list(self.successes)
            fails = [dict(f, t=round(f["t"], 3)) for f in self.failures if start <= f["t"] <= end]
        # Integrity violations are always kept (the rest is a sample).
        stale = [f for f in fails if str(f["kind"]).endswith(STALE_READ)]
        other = [f for f in fails if not str(f["kind"]).endswith(STALE_READ)]
        return {
            "ok": sum(1 for t in succ if start <= t <= end),
            "failed": len(fails),
            "failures": stale + other[: max(0, 20 - len(stale))],
            "max_gap_s": round(max_gap(succ, start, end), 3),
        }


def conflict_readback(status: int, got: str | None, value: str) -> str:
    """Verdict on the read-back after a create answered `409` / `AlreadyExists`.

    Probe names are unique per operation and probes are never deleted, so the
    conflict proves the object exists: `"ok"` when it carries this operation's
    value, `STALE_READ` (an integrity violation) for a definitive `404` or a
    different value, `"unknown"` for anything non-definitive (retry)."""
    if status == 200:
        return "ok" if got == value else STALE_READ
    if status == 404:
        return STALE_READ
    return "unknown"


def integrity_violations(window: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Failures of a window that are integrity violations (an acknowledged write read
    back missing or with another value): never tolerated, in any phase."""
    if window is None:
        return []
    return [f for f in window["failures"] if str(f.get("kind", "")).endswith(STALE_READ)]

# ---------------------------------------------------------------------------
# Leader-kill loop (`--leader-kills N`): failover-latency distribution gate
# ---------------------------------------------------------------------------

#: Per-round measurement ceiling: a failover slower than the budget is still
#: timed (up to this) so the distribution, not just "failed", is reported.
KILL_MEASURE_TIMEOUT_S = 20.0
#: Fewest kills a `--leader-kills` run accepts: a p99 over fewer rounds is noise.
MIN_LEADER_KILLS = 20
#: Raft events kept per round in the report (election forensics): transitions and
#: slow WAL batches (a vote is sent only once durable).
ELECTION_EVENTS = ("pre_vote_started", "election_started", "leader_elected", "leader_changed", "wal_slow_persist")


def nearest_rank(values: list[float], q: float) -> float:
    """Nearest-rank percentile (`q` in (0, 1]): the smallest value with at least
    `q` of the samples at or below it. For n <= 100, p99 is the maximum."""
    check(bool(values), "percentile of an empty sample")
    check(0.0 < q <= 1.0, f"percentile {q} outside (0, 1]")
    xs = sorted(values)
    rank = max(1, math.ceil(q * len(xs) - 1e-9))
    return xs[min(rank, len(xs)) - 1]


def failover_summary(seconds: list[float]) -> dict[str, Any]:
    """p50 / p99 / max (and n) of per-kill failover times, in seconds."""
    return {
        "n": len(seconds),
        "p50": round(nearest_rank(seconds, 0.50), 3),
        "p99": round(nearest_rank(seconds, 0.99), 3),
        "max": round(max(seconds), 3),
    }


def leader_kill_problems(rounds: list[dict[str, Any]], wanted: int, budget: float = FAILOVER_BUDGET_S) -> list[str]:
    """Verdict of a leader-kill loop: every round elected a new leader, the run has
    `wanted` (>= MIN_LEADER_KILLS) rounds and p99 failover < `budget`."""
    problems: list[str] = []
    if wanted < MIN_LEADER_KILLS:
        problems.append(f"--leader-kills {wanted} < {MIN_LEADER_KILLS}: p99 would be noise")
    if len(rounds) != wanted:
        problems.append(f"ran {len(rounds)} of {wanted} leader kills")
    stuck = [r["round"] for r in rounds if r.get("failover_s") is None]
    if stuck:
        problems.append(f"no new leader within {KILL_MEASURE_TIMEOUT_S}s in rounds {stuck}")
    times = [float(r["failover_s"]) for r in rounds if r.get("failover_s") is not None]
    if times:
        s = failover_summary(times)
        if s["p99"] >= budget:
            problems.append(f"p99 failover {s['p99']}s >= budget {budget}s (p50 {s['p50']}s, max {s['max']}s, n={s['n']})")
    return problems


def parse_raft_events(text: str) -> list[dict[str, Any]]:
    """`component=raft` election transitions (and slow WAL batches) of a voter log, as
    compact dicts (`event`, `node_id`, `reason`, terms, `idle_ms`, `votes`, `fsync_ms`)."""
    out: list[dict[str, Any]] = []
    for line in text.splitlines():
        if "component=raft" not in line:
            continue
        kv = dict(tok.split("=", 1) for tok in line.split() if "=" in tok)
        if kv.get("event") not in ELECTION_EVENTS:
            continue
        ev: dict[str, Any] = {k: kv[k] for k in ("event", "reason", "votes", "hard_state") if k in kv}
        for k in ("node_id", "old_term", "new_term", "idle_ms", "elapsed_ms", "fsync_ms"):
            if k in kv and kv[k].isdigit():
                ev[k] = int(kv[k])
        out.append(ev)
    return out



def assess_window(
    name: str,
    api: dict[str, Any],
    kubectl: dict[str, Any] | None,
    require_zero_failures: bool,
    require_kubectl_ok: bool = False,
) -> list[str]:
    """Verdict for one phase window. Integrity violations always fail it (even where
    availability failures are tolerated, e.g. across a SIGKILL)."""
    problems: list[str] = []
    for label, w in (("API", api), ("kubectl", kubectl)):
        bad = integrity_violations(w)
        if bad:
            problems.append(f"{name}: {len(bad)} {label} integrity violations: {bad[:3]}")
    if api["ok"] == 0:
        problems.append(f"{name}: no successful API operation at all")
    if require_kubectl_ok and (kubectl is None or kubectl["ok"] == 0):
        problems.append(f"{name}: no successful kubectl operation at all")
    if api["max_gap_s"] >= FAILOVER_BUDGET_S:
        problems.append(f"{name}: API unavailable for {api['max_gap_s']}s (budget {FAILOVER_BUDGET_S}s)")
    if require_zero_failures and api["failed"]:
        problems.append(f"{name}: {api['failed']} failed API operations: {api['failures'][:3]}")
    if require_zero_failures and kubectl is not None and kubectl["failed"]:
        problems.append(f"{name}: {kubectl['failed']} failed kubectl operations: {kubectl['failures'][:3]}")
    return problems


def raft_sample_problems(samples: list[tuple[float, int, int, str]], windows: dict[str, tuple[float, float]]) -> list[str]:
    """The split-brain verdict is only as good as its samples: none at all, or none in
    a phase window, fails the gate."""
    if not samples:
        return ["raft monitor collected no samples (split-brain check blind)"]
    problems = []
    for name, (start, end) in windows.items():
        if not any(start <= t <= end for t, *_ in samples):
            problems.append(f"raft monitor collected no samples during {name}")
    return problems


def agent_join_target(voters: tuple[int, ...] | list[int], leader: int, upgrade: Path | None) -> int:
    """Where the agent joins: through a follower (its CSR / Node / Lease writes are
    forwarded) — except in upgrade mode, where the base binary may predate write
    forwarding, so it joins through the base leader."""
    if upgrade is not None:
        return leader
    return rolling_order(voters, leader)[0]


def transfer_expected(stopping_binary: str, base: Path, upgrade: Path | None) -> bool:
    """Whether a stopping leader must log a graceful leadership transfer: only when it
    runs the binary under test (the upgraded one in upgrade mode; a base binary may
    predate the hand-off)."""
    if upgrade is None:
        return stopping_binary == str(base)
    return stopping_binary == str(upgrade)


def kubectl_get_status(res: subprocess.CompletedProcess[str]) -> int:
    """HTTP-like status of a `kubectl get`: `200` on success, `404` for a
    definitive `NotFound`, else `0` (unknown)."""
    if res.returncode == 0:
        return 200
    if "NotFound" in (res.stderr or ""):
        return 404
    return 0


def ring_from(voters: list[int], start: int) -> list[int]:
    """`voters` rotated to begin at index `start % len`."""
    if not voters:
        return []
    k = start % len(voters)
    return voters[k:] + voters[:k]


# ---------------------------------------------------------------------------
# Live cluster plumbing
# ---------------------------------------------------------------------------


def place_voters(cluster: Cluster, disks: list[Path] | None, stack: ExitStack, report: dict[str, Any]) -> None:
    """Allocate private data directories on independently mounted voter filesystems."""
    if disks is None:
        return
    check(len(disks) == len(VOTER_IDS), "one filesystem per voter required")
    mounts = [disk.resolve(strict=True) for disk in disks]
    check(all(disk.is_dir() and disk.is_mount() for disk in mounts), "voter disks must be mount points")
    devices = [disk.stat().st_dev for disk in mounts]
    check(len(set(devices)) == len(mounts), "voter disks must be distinct filesystems")
    for vid, disk in zip(VOTER_IDS, mounts):
        private = stack.enter_context(tempfile.TemporaryDirectory(dir=disk, prefix="rk-voter-"))
        cluster.data_dirs[vid] = Path(private) / f"node-{vid}"
    report["voter_mounts"] = {str(i): str(m) for i, m in zip(VOTER_IDS, mounts)}


class Cluster:
    """Voters, the gate's load-balancer view (`up`) and the probers."""

    def __init__(self, root: Path, binary: Path, kubectl_bin: Path, upgrade_binary: Path | None) -> None:
        self.root = root
        self.binary = binary
        self.upgrade_binary = upgrade_binary
        self.kubectl_bin = kubectl_bin
        self.pki_dir = root / "pki"
        self.kms_key = root / "kms.key"
        self.token_file = root / "bootstrap-tokens"
        self.api_ports = {i: free_port() for i in VOTER_IDS}
        self.raft_ports = {i: free_port() for i in VOTER_IDS}
        self.data_dirs = {i: root / f"node-{i}" for i in VOTER_IDS}
        self.procs: dict[int, subprocess.Popen[bytes]] = {}
        self.spawned_with: dict[int, str] = {}
        self.agent: subprocess.Popen[bytes] | None = None
        self.log_files: list[Any] = []
        self.up: set[int] = set()
        self.up_lock = threading.Lock()
        self.stop = threading.Event()
        self.ssl_ctx: Any = None
        self.kcs: dict[int, Path] = {}
        self.acked: dict[str, str] = {}
        self.ambiguous: dict[str, str] = {}
        self.data_lock = threading.Lock()
        self.api_log = OpLog()
        self.kubectl_log = OpLog()
        self.samples: list[tuple[float, int, int, str]] = []
        self.threads: list[threading.Thread] = []

    # -- processes ---------------------------------------------------------

    def _logfile(self, name: str) -> Any:
        lf = open(self.root / f"{name}.log", "ab")
        self.log_files.append(lf)
        return lf

    def spawn_voter(self, vid: int, binary: Path) -> None:
        argv = voter_argv(binary, vid, self.api_ports, self.raft_ports, self.data_dirs[vid], self.pki_dir, self.kms_key, self.token_file)
        lf = self._logfile(f"node-{vid}")
        self.procs[vid] = subprocess.Popen(argv, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
        self.spawned_with[vid] = str(binary)

    def spawn_agent(self, agent_bin: Path, via: int) -> None:
        token = self.token_file.read_text().split()[-1]
        bk = self.root / "agent-bootstrap.kubeconfig"
        fd = os.open(bk, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(render_bootstrap_kubeconfig(f"https://127.0.0.1:{self.api_ports[via]}", (self.pki_dir / "ca.crt").read_bytes(), token))
        lf = self._logfile("agent")
        self.agent = subprocess.Popen(
            agent_argv(agent_bin, self.root / "agent", bk), stdout=lf, stderr=subprocess.STDOUT, start_new_session=True
        )

    def up_voters(self) -> list[int]:
        with self.up_lock:
            return sorted(self.up)

    def set_up(self, vid: int, is_up: bool) -> None:
        with self.up_lock:
            if is_up:
                self.up.add(vid)
            else:
                self.up.discard(vid)

    # -- raft status ---------------------------------------------------------

    def raft_status(self, vid: int, timeout: float = 1.0) -> dict[str, Any] | None:
        try:
            code, _, raw = https_request(self.api_ports[vid], "GET", "/raft/status", self.ssl_ctx, timeout=timeout)
        except OSError:
            return None
        if code != 200:
            return None
        try:
            st = json.loads(raw.decode())
        except ValueError:
            return None
        return st if isinstance(st, dict) else None

    def readyz(self, vid: int) -> int:
        try:
            code, _, _ = https_request(self.api_ports[vid], "GET", "/readyz", self.ssl_ctx, timeout=2.0)
            return code
        except OSError:
            return 0

    def leader_among(self, vids: list[int]) -> tuple[int, int]:
        """(leader id, term) reported by any of `vids`, or (0, 0)."""
        for vid in vids:
            st = self.raft_status(vid)
            if st and st.get("role") == "leader":
                return vid, int(st.get("term", 0))
        return 0, 0

    def wait_ready(self, vid: int, timeout: float = READY_TIMEOUT_S) -> float:
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            proc = self.procs.get(vid)
            check(proc is not None and proc.poll() is None, f"voter {vid} exited while starting (rc={proc.poll() if proc else None})")
            if self.readyz(vid) == 200:
                return round(time.monotonic() - t0, 3)
            time.sleep(0.1)
        raise GateError(f"voter {vid} /readyz not 200 within {timeout}s")

    def wait_new_leader(self, among: list[int], above_term: int, t0: float, timeout: float) -> tuple[int, int, float]:
        while time.monotonic() - t0 < timeout:
            for vid in among:
                st = self.raft_status(vid, timeout=0.5)
                if st and st.get("role") == "leader" and int(st.get("term", 0)) > above_term:
                    return vid, int(st["term"]), round(time.monotonic() - t0, 3)
            time.sleep(0.02)
        raise GateError(f"no new leader among {among} above term {above_term} within {timeout}s")

    # -- probers ---------------------------------------------------------------

    def _api(self, vid: int, method: str, path: str, body: bytes | None = None) -> tuple[int, bytes]:
        code, _, raw = https_request(self.api_ports[vid], method, path, self.ssl_ctx, body=body, timeout=REQUEST_TIMEOUT_S)
        return code, raw

    def _api_get_value(self, vid: int, name: str) -> tuple[int, str | None]:
        code, raw = self._api(vid, "GET", f"/api/v1/namespaces/default/configmaps/{name}")
        if code != 200:
            return code, None
        try:
            return code, cm_value(json.loads(raw.decode()))
        except ValueError:
            return code, None

    def _api_write(self, seq: int, name: str, value: str) -> bool:
        body = json.dumps(probe_cm_manifest(name, value)).encode()
        deadline = time.monotonic() + OP_BUDGET_S
        attempt = 0
        last = ""
        while time.monotonic() < deadline and not self.stop.is_set():
            ring = ring_from(self.up_voters(), seq + attempt)
            if not ring:
                time.sleep(0.05)
                continue
            vid = ring[0]
            attempt += 1
            try:
                code, raw = self._api(vid, "POST", "/api/v1/namespaces/default/configmaps", body)
            except OSError as e:
                code, raw = 0, str(e).encode()
            if code == 201:
                return True
            if code == 409:
                # Only an earlier ambiguous attempt of THIS op can have created it.
                try:
                    gcode, got = self._api_get_value(vid, name)
                except OSError as e:
                    gcode, got = 0, str(e)
                verdict = conflict_readback(gcode, got, value)
                if verdict == "ok":
                    return True
                if verdict == STALE_READ:
                    self.api_log.fail(time.monotonic(), f"api-{STALE_READ}", f"{name} on voter {vid}: 409 then GET {gcode} {got!r}")
                    return False
                last = f"409 and GET {gcode} {got!r}"
                self.api_log.retried()
                time.sleep(0.05)
                continue
            last = f"voter {vid}: {code} {raw[:160]!r}"
            if 400 <= code < 500 and code != 429:
                break
            self.api_log.retried()
            time.sleep(0.05)
        self.api_log.fail(time.monotonic(), "api-write", f"{name}: {last}")
        return False

    def _api_read(self, seq: int, name: str, value: str) -> bool:
        deadline = time.monotonic() + OP_BUDGET_S
        attempt = 0
        last = ""
        # A stop can arrive between the write ACK and the first read. Finish
        # that read within its normal budget before comparing voter state.
        while time.monotonic() < deadline:
            ring = ring_from(self.up_voters(), seq + 1 + attempt)
            if not ring:
                time.sleep(0.05)
                continue
            vid = ring[0]
            attempt += 1
            try:
                code, got = self._api_get_value(vid, name)
            except OSError as e:
                code, got = 0, str(e)
            if code == 200 and got == value:
                return True
            if code in (200, 404):
                # An acknowledged write that is missing or different is a
                # linearizability violation: never retried away.
                self.api_log.fail(time.monotonic(), f"api-{STALE_READ}", f"{name} on voter {vid}: {code} {got!r}")
                return False
            last = f"voter {vid}: {code} {got!r}"
            self.api_log.retried()
            time.sleep(0.05)
        self.api_log.fail(time.monotonic(), "api-read", f"{name}: {last}")
        return False

    def api_prober(self) -> None:
        seq = 0
        while not self.stop.is_set():
            seq += 1
            name = f"probe-api-{seq:06d}"
            value = f"api-{seq}-{secrets.token_hex(4)}"
            with self.data_lock:
                self.ambiguous[name] = value
            if not self._api_write(seq, name, value):
                continue
            with self.data_lock:
                self.ambiguous.pop(name, None)
                self.acked[name] = value
            self.api_log.ok(time.monotonic())
            if self._api_read(seq, name, value):
                self.api_log.ok(time.monotonic())
            time.sleep(0.03)

    def kubectl(self, vid: int, args: list[str], stdin_text: str | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        cmd = [str(self.kubectl_bin), f"--kubeconfig={self.kcs[vid]}", f"--request-timeout={int(REQUEST_TIMEOUT_S)}s", *args]
        try:
            return subprocess.run(cmd, input=stdin_text, text=True, capture_output=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as e:
            return subprocess.CompletedProcess(cmd, 124, "", f"timeout: {e}")

    def _kubectl_op(self, seq: int, kind: str, name: str, value: str, args: list[str], stdin_text: str | None) -> bool:
        deadline = time.monotonic() + OP_BUDGET_S
        attempt = 0
        last = ""
        # As for the API prober, drain the read after an acknowledged write.
        while time.monotonic() < deadline and (kind == "read" or not self.stop.is_set()):
            ring = ring_from(self.up_voters(), seq + attempt + (1 if kind == "read" else 0))
            if not ring:
                time.sleep(0.05)
                continue
            vid = ring[0]
            attempt += 1
            res = self.kubectl(vid, args, stdin_text)
            if res.returncode == 0:
                if kind == "write":
                    return True
                try:
                    got = cm_value(json.loads(res.stdout))
                except ValueError:
                    got = None
                if got == value:
                    return True
                self.kubectl_log.fail(time.monotonic(), f"kubectl-{STALE_READ}", f"{name} on voter {vid}: {got!r}")
                return False
            err = res.stderr.strip()
            if kind == "write" and "AlreadyExists" in err:
                get = self.kubectl(vid, ["get", "configmap", name, "-o", "json"])
                status = kubectl_get_status(get)
                try:
                    got = cm_value(json.loads(get.stdout)) if status == 200 else None
                except ValueError:
                    status, got = 0, None
                verdict = conflict_readback(status, got, value)
                if verdict == "ok":
                    return True
                if verdict == STALE_READ:
                    self.kubectl_log.fail(time.monotonic(), f"kubectl-{STALE_READ}", f"{name} on voter {vid}: AlreadyExists then {status} {got!r}")
                    return False
                last = f"AlreadyExists and get rc={get.returncode} {get.stderr.strip()[:160]}"
                self.kubectl_log.retried()
                time.sleep(0.1)
                continue
            if kind == "read" and "NotFound" in err:
                self.kubectl_log.fail(time.monotonic(), f"kubectl-{STALE_READ}", f"{name} on voter {vid}: NotFound")
                return False
            last = f"voter {vid}: rc={res.returncode} {err[:200]}"
            self.kubectl_log.retried()
            time.sleep(0.1)
        self.kubectl_log.fail(time.monotonic(), f"kubectl-{kind}", f"{name}: {last}")
        return False

    def kubectl_prober(self) -> None:
        seq = 0
        while not self.stop.is_set():
            seq += 1
            name = f"probe-kubectl-{seq:05d}"
            value = f"kubectl-{seq}-{secrets.token_hex(4)}"
            manifest = json.dumps(probe_cm_manifest(name, value))
            with self.data_lock:
                self.ambiguous[name] = value
            if not self._kubectl_op(seq, "write", name, value, ["create", "-f", "-"], manifest):
                continue
            with self.data_lock:
                self.ambiguous.pop(name, None)
                self.acked[name] = value
            self.kubectl_log.ok(time.monotonic())
            if self._kubectl_op(seq, "read", name, value, ["get", "configmap", name, "-o", "json"], None):
                self.kubectl_log.ok(time.monotonic())
            time.sleep(0.2)

    def raft_monitor(self) -> None:
        while not self.stop.is_set():
            for vid in VOTER_IDS:
                proc = self.procs.get(vid)
                if proc is None or proc.poll() is not None:
                    continue
                st = self.raft_status(vid, timeout=0.5)
                if st is not None:
                    self.samples.append((time.monotonic(), vid, int(st.get("term", 0)), str(st.get("role", ""))))
            time.sleep(0.05)

    def start_load(self) -> None:
        for target, name in ((self.api_prober, "api"), (self.kubectl_prober, "kubectl"), (self.raft_monitor, "raft")):
            t = threading.Thread(target=target, name=f"{GATE}-{name}", daemon=True)
            t.start()
            self.threads.append(t)

    def stop_load(self) -> None:
        self.stop.set()
        for t in self.threads:
            t.join(timeout=OP_BUDGET_S + 20.0)

    # -- teardown ---------------------------------------------------------------

    def close_logs(self) -> None:
        for lf in self.log_files:
            try:
                lf.close()
            except OSError:
                pass

    def log_tails(self, lines: int = 40) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for p in sorted(self.root.glob("*.log")):
            try:
                out[p.name] = p.read_text(errors="replace").splitlines()[-lines:]
            except OSError:
                pass
        return out


def node_ready(node: dict[str, Any]) -> bool:
    for c in (node.get("status") or {}).get("conditions") or []:
        if c.get("type") == "Ready":
            return c.get("status") == "True"
    return False


def count_log_marker(path: Path, marker: str) -> int:
    try:
        return path.read_text(errors="replace").count(marker)
    except OSError:
        return 0


def restart_voter(c: Cluster, vid: int, binary: Path) -> dict[str, Any]:
    """Graceful SIGTERM restart of one voter behind the gate's load balancer."""
    rec: dict[str, Any] = {"voter": vid, "binary_before": c.spawned_with.get(vid), "binary": str(binary)}
    others = [v for v in VOTER_IDS if v != vid]
    st = c.raft_status(vid) or {}
    was_leader = st.get("role") == "leader"
    old_term = int(st.get("term", 0))
    rec["was_leader"] = was_leader
    transfers_before = count_log_marker(c.root / f"node-{vid}.log", TRANSFER_MARKER)
    c.set_up(vid, False)
    time.sleep(LB_DRAIN_S)
    proc = c.procs[vid]
    check(proc.poll() is None, f"voter {vid} died before its restart (rc={proc.poll()})")
    t0 = time.monotonic()
    os.killpg(proc.pid, signal.SIGTERM)
    if was_leader:
        new_leader, new_term, handoff_s = c.wait_new_leader(others, old_term, t0, FAILOVER_BUDGET_S)
        rec["handoff"] = {"new_leader": new_leader, "term": new_term, "seconds": handoff_s}
    try:
        rc = proc.wait(timeout=SIGTERM_GRACE_S)
    except subprocess.TimeoutExpired:
        kill_pgroup_sigkill(proc)
        raise GateError(f"voter {vid} did not exit within {SIGTERM_GRACE_S}s of SIGTERM") from None
    rec["exit_code"] = rc
    rec["stop_s"] = round(time.monotonic() - t0, 3)
    check(rc == 0, f"voter {vid} exited {rc} on SIGTERM (expected 0)")
    if was_leader:
        # The stopping leader itself logged a completed transfer (it runs
        # before its listeners close), so the new leader was not elected
        # after an election timeout.
        transfers = count_log_marker(c.root / f"node-{vid}.log", TRANSFER_MARKER) - transfers_before
        rec["handoff"]["graceful_transfer_logged"] = transfers == 1
        rec["handoff"]["graceful_transfer_expected"] = transfer_expected(rec["binary_before"] or "", c.binary, c.upgrade_binary)
    c.spawn_voter(vid, binary)
    rec["ready_s"] = c.wait_ready(vid)
    st2 = c.raft_status(vid) or {}
    rec["rejoined"] = {"role": st2.get("role"), "term": st2.get("term"), "commit": st2.get("commit"), "applied": st2.get("applied")}
    check(int(st2.get("leader", 0) or 0) != 0, f"voter {vid} ready without a known leader: {st2}")
    c.set_up(vid, True)
    time.sleep(SETTLE_S)
    return rec


def fence_probes(c: Cluster) -> tuple[str, str]:
    """Order the final reads after the probes and any already-proposed writes.

    A client timeout does not cancel a Raft proposal. Require a new committed
    marker in every voter's list, without retrying stale or inconsistent reads.
    """
    check(not any(t.is_alive() for t in c.threads), "probe still running at integrity check")
    leader, _ = c.leader_among(list(VOTER_IDS))
    check(leader in VOTER_IDS, "no leader for integrity fence")
    name, value = "probe-fence", secrets.token_hex(16)
    result = c.kubectl(leader, ["create", "-f", "-", "-o", "json"],
                       json.dumps(probe_cm_manifest(name, value)), timeout=60.0)
    check(result.returncode == 0, "could not commit integrity fence")
    obj = json.loads(result.stdout)
    check(obj.get("metadata", {}).get("name") == name and cm_value(obj) == value,
          "wrong integrity fence returned")
    return name, value


def final_integrity(c: Cluster, report: dict[str, Any]) -> None:
    with c.data_lock:
        acked = dict(c.acked)
        ambiguous = dict(c.ambiguous)
    report["checks"]["acked_writes"] = len(acked)
    report["checks"]["ambiguous_writes"] = len(ambiguous)
    check(len(acked) > 0, "no acknowledged probe writes")
    fence, value = fence_probes(c)
    views: dict[int, dict[str, str | None]] = {}
    for vid in VOTER_IDS:
        res = c.kubectl(vid, ["get", "configmaps", "-n", "default", "-l", f"{PROBE_LABEL}={PROBE_LABEL_VALUE}", "-o", "json"], timeout=60.0)
        check(res.returncode == 0, f"voter {vid}: kubectl list probe ConfigMaps failed: {res.stderr}")
        observed = parse_cm_list(json.loads(res.stdout))
        check(observed.pop(fence, None) == value, f"voter {vid}: missing or corrupt integrity fence")
        diff = integrity_diff(acked, set(ambiguous), observed)
        bad_ambiguous = sorted(n for n, v in ambiguous.items() if n in observed and observed[n] != v)
        check(not diff["missing"], f"voter {vid}: LOST acknowledged writes: {diff['missing'][:10]}")
        check(not diff["mismatched"], f"voter {vid}: corrupted writes: {diff['mismatched'][:10]}")
        check(not diff["unexpected"], f"voter {vid}: phantom objects: {diff['unexpected'][:10]}")
        check(not bad_ambiguous, f"voter {vid}: ambiguous writes with a foreign value: {bad_ambiguous[:10]}")
        views[vid] = observed
    disagreement = sorted(set.union(*(set(view) for view in views.values()))
                          - set.intersection(*(set(view) for view in views.values())))
    check(views[1] == views[2] == views[3],
          f"voters disagree on the probe ConfigMap set: {disagreement[:10]}")
    report["checks"]["integrity_fence"] = True
    report["checks"]["integrity"] = {"objects_per_voter": len(views[1]), "identical_on_all_voters": True}

    for vid in VOTER_IDS:
        ar = c.kubectl(vid, ["api-resources", "-o", "name"], timeout=60.0)
        check(ar.returncode == 0, f"voter {vid}: kubectl api-resources failed: {ar.stderr}")
        names = set(ar.stdout.split())
        check({"configmaps", "leases.coordination.k8s.io", "nodes"} <= names, f"voter {vid}: discovery incomplete: {sorted(names)[:20]}")
        node = c.kubectl(vid, ["get", "node", WORKER_NODE, "-o", "json"])
        check(node.returncode == 0 and node_ready(json.loads(node.stdout)), f"voter {vid}: agent Node not Ready: {node.stderr or node.stdout[:300]}")
    report["checks"]["discovery_and_agent_on_all_voters"] = True

    leader, _term = c.leader_among(list(VOTER_IDS))
    check(leader in VOTER_IDS, "no Raft leader at the end of the gate")
    holders: dict[str, set[str]] = {"kube-controller-manager": set(), "kube-scheduler": set()}
    deadline = time.monotonic() + 15.0
    while True:
        for lease in holders:
            holders[lease] = set()
            for vid in VOTER_IDS:
                r = c.kubectl(vid, ["get", "lease", "-n", "kube-system", lease, "-o", "json"])
                h = json.loads(r.stdout).get("spec", {}).get("holderIdentity", "") if r.returncode == 0 else ""
                holders[lease].add(h)
        converged = all(len(v) == 1 and next(iter(v)).startswith(f"node-{leader}-") for v in holders.values())
        if converged or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    for lease, hs in holders.items():
        check(len(hs) == 1 and next(iter(hs)), f"Lease kube-system/{lease}: voters disagree or no holder: {sorted(hs)}")
        check(next(iter(hs)).startswith(f"node-{leader}-"), f"Lease kube-system/{lease} holder {sorted(hs)} is not the Raft leader node-{leader}")
    report["checks"]["lease_holders"] = {k: next(iter(v)) for k, v in holders.items()}
    check(c.agent is not None and c.agent.poll() is None, f"agent exited during the gate (rc={c.agent.poll() if c.agent else None})")


def _load_rc_hook() -> Any:
    import importlib.util
    hp = REPO_ROOT / "tools" / "release-candidate" / "hook.py"
    spec = importlib.util.spec_from_file_location("rk_rc_hook", hp)
    if spec is None or spec.loader is None:
        raise GateError(f"cannot load RC hook at {hp}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_live_gate(args: argparse.Namespace, report: dict[str, Any]) -> None:
    bin_dir = Path(args.bin_dir or os.environ.get("RK_THREE_NODE_HA_BIN_DIR") or REPO_ROOT / "target" / "release")
    binary = bin_dir / "rustkube-server-single"
    agent_bin = bin_dir / "rustkube"
    upgrade = Path(args.upgrade_bin_dir) / "rustkube-server-single" if args.upgrade_bin_dir else None
    if getattr(args, "rc", None):
        rc_hook = _load_rc_hook()
        try:
            if args.upgrade_bin_dir:
                rc_info = rc_hook.verify_rc(args.rc, Path(args.upgrade_bin_dir), ["rustkube-server-single"])
            else:
                rc_info = rc_hook.verify_rc(args.rc, bin_dir, ["rustkube-server-single", "rustkube"])
        except Exception as exc:
            raise GateError(f"RC manifest verification failed: {exc}") from exc
        report["rc"] = {k: rc_info[k] for k in ("rc_id", "commit", "branch", "profile", "manifest_sha256", "verified_binaries")}
    for b in (binary, agent_bin, *( [upgrade] if upgrade else [])):
        check(b.is_file() and os.access(b, os.X_OK), f"missing executable release binary: {b}")
    kubectl_bin = skew_install.resolve(skew_install.default_cache_dir(), "kubectl", KUBECTL_SLOT, auto_install=not args.no_download)
    report.update({"binary": str(binary), "upgrade_binary": str(upgrade) if upgrade else None, "kubectl": str(kubectl_bin)})
    validate_lease_timings(*LEASE_TIMINGS_MS)

    with ExitStack() as stack, tempfile.TemporaryDirectory(prefix="rk-three-node-ha-") as tmp:
        c = Cluster(Path(tmp), binary, kubectl_bin, upgrade)
        place_voters(c, args.voter_disks, stack, report)
        checks_passed = False
        shutdown: dict[int, dict[str, Any]] = {}
        try:
            c.kms_key.write_bytes(os.urandom(32))
            os.chmod(c.kms_key, 0o600)
            fd = os.open(c.token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(f"# {GATE}\n{make_bootstrap_token()}\n")
            pki = subprocess.run([str(binary), "ha-pki", "--out", str(c.pki_dir), "--voters", "1,2,3"], capture_output=True, text=True, check=False)
            check(pki.returncode == 0, f"ha-pki failed: {pki.stderr}")
            for vid in VOTER_IDS:
                c.spawn_voter(vid, binary)
            c.ssl_ctx = build_ssl_context(c.pki_dir)

            # 1. Converge: all /readyz 200, one leader.
            deadline = time.monotonic() + READY_TIMEOUT_S
            leader = 0
            while time.monotonic() < deadline:
                ready = [v for v in VOTER_IDS if c.readyz(v) == 200]
                leaders = [v for v in VOTER_IDS if (c.raft_status(v) or {}).get("role") == "leader"]
                if len(ready) == 3 and len(leaders) == 1:
                    leader = leaders[0]
                    break
                time.sleep(0.1)
            check(leader in VOTER_IDS, "3-voter HA control plane did not converge")
            report["checks"]["initial_leader"] = leader
            base_kc = (c.data_dirs[1] / "admin.kubeconfig").read_text()
            for vid in VOTER_IDS:
                p = c.root / f"voter-{vid}.kubeconfig"
                p.write_text(rewrite_kubeconfig_server(base_kc, f"https://127.0.0.1:{c.api_ports[vid]}"))
                os.chmod(p, 0o600)
                c.kcs[vid] = p
            for vid in VOTER_IDS:
                c.set_up(vid, True)

            # Agent joins through a FOLLOWER (CSR, Node and Lease writes are
            # forwarded), or through the base leader in upgrade mode.
            via = agent_join_target(VOTER_IDS, leader, upgrade)
            c.spawn_agent(agent_bin, via)
            node_deadline = time.monotonic() + 60.0
            while True:
                r = c.kubectl(leader, ["get", "node", WORKER_NODE, "-o", "json"])
                if r.returncode == 0 and node_ready(json.loads(r.stdout)):
                    break
                check(c.agent is not None and c.agent.poll() is None, "agent exited before its Node became Ready")
                check(time.monotonic() < node_deadline, f"agent Node {WORKER_NODE} not Ready within 60s: {r.stderr}")
                time.sleep(0.5)
            report["checks"]["agent_joined_via"] = {"voter": via, "follower": via != leader}

            # The monotonic clock includes guest uptime before probing began.
            load_start = time.monotonic()
            c.start_load()
            time.sleep(3.0)
            t_base = time.monotonic()
            report["checks"]["baseline"] = c.api_log.window(t_base - 3.0, t_base)

            # 2. Rolling restart / upgrade: followers first, leader last.
            roll: list[dict[str, Any]] = []
            t_roll = time.monotonic()
            for vid in rolling_order(VOTER_IDS, c.leader_among(list(VOTER_IDS))[0] or leader):
                log(f"rolling voter {vid}")
                roll.append(restart_voter(c, vid, upgrade or binary))
            t_roll_end = time.monotonic()
            api_roll = c.api_log.window(t_roll, t_roll_end)
            kubectl_roll = c.kubectl_log.window(t_roll, t_roll_end)
            report["checks"]["rolling"] = {"voters": roll, "api": api_roll, "kubectl": kubectl_roll}
            handoffs = [r["handoff"] for r in roll if "handoff" in r]
            check(len(handoffs) == 1, f"expected exactly one leader hand-off in the roll, got {handoffs}")
            check(handoffs[0]["seconds"] < FAILOVER_BUDGET_S, f"graceful hand-off took {handoffs[0]['seconds']}s")
            if handoffs[0]["graceful_transfer_expected"]:
                check(handoffs[0]["graceful_transfer_logged"], f"the stopping leader did not log `{TRANSFER_MARKER}` exactly once")
            problems = assess_window("rolling", api_roll, kubectl_roll, require_zero_failures=True, require_kubectl_ok=True)
            check(not problems, "; ".join(problems))

            # 3. Leader SIGKILL failover + client recovery.
            killed, term = c.leader_among(list(VOTER_IDS))
            check(killed in VOTER_IDS, "no leader before the SIGKILL phase")
            survivors = [v for v in VOTER_IDS if v != killed]
            t_kill = time.monotonic()
            kill_pgroup_sigkill(c.procs[killed])
            new_leader, new_term, failover_s = c.wait_new_leader(survivors, term, t_kill, FAILOVER_BUDGET_S)
            c.set_up(killed, False)
            time.sleep(FAILOVER_BUDGET_S)
            t_kill_end = time.monotonic()
            api_kill = c.api_log.window(t_kill, t_kill_end)
            kubectl_kill = c.kubectl_log.window(t_kill, t_kill_end)
            report["checks"]["sigkill"] = {
                "killed": killed, "new_leader": new_leader, "term": new_term, "failover_s": failover_s,
                "api": api_kill, "kubectl": kubectl_kill,
            }
            check(failover_s < FAILOVER_BUDGET_S, f"SIGKILL failover took {failover_s}s")
            problems = assess_window("sigkill", api_kill, kubectl_kill, require_zero_failures=False)
            check(not problems, "; ".join(problems))
            c.spawn_voter(killed, upgrade or binary)
            report["checks"]["sigkill"]["rejoin_ready_s"] = c.wait_ready(killed)
            c.set_up(killed, True)
            time.sleep(SETTLE_S)

            c.stop_load()
            t_end = time.monotonic()
            # Integrity over the WHOLE run (baseline, settles and rejoins included).
            whole = {"api": c.api_log.window(load_start, t_end), "kubectl": c.kubectl_log.window(load_start, t_end)}
            for label, w in whole.items():
                bad = integrity_violations(w)
                check(not bad, f"{len(bad)} {label} integrity violations during the gate: {bad[:5]}")
            # 4. Split brain (never vacuous: samples in every phase).
            report["checks"]["raft_samples"] = len(c.samples)
            sample_problems = raft_sample_problems(c.samples, {"rolling": (t_roll, t_roll_end), "sigkill": (t_kill, t_kill_end)})
            check(not sample_problems, "; ".join(sample_problems))
            sb = split_brain_terms(c.samples)
            check(not sb, f"SPLIT BRAIN: several leaders in one term: {sb}")
            # 5. Integrity, discovery, agent, Leases on every voter.
            final_integrity(c, report)
            report["checks"]["totals"] = {
                "api": whole["api"] | {"retries": c.api_log.retries},
                "kubectl": whole["kubectl"] | {"retries": c.kubectl_log.retries},
            }
            checks_passed = True
        finally:
            c.stop_load()
            if c.agent is not None:
                report["agent_shutdown"] = terminate_pgroup(c.agent, SIGTERM_GRACE_S)
            final_leader = c.leader_among([v for v in VOTER_IDS if v in c.procs and c.procs[v].poll() is None])[0] if c.ssl_ctx else 0
            for vid in sorted(c.procs, key=lambda v: 0 if v == final_leader else 1):
                shutdown[vid] = terminate_pgroup(c.procs[vid], SIGTERM_GRACE_S)
            report["shutdown"] = {str(k): v for k, v in sorted(shutdown.items())}
            c.close_logs()
            if not checks_passed:
                report["log_tails"] = c.log_tails()
        failures = shutdown_failures(shutdown)
        check(len(shutdown) == len(VOTER_IDS), f"expected {len(VOTER_IDS)} voters at teardown, got {sorted(shutdown)}")
        check(not failures, "unclean voter shutdown: " + "; ".join(failures))
        report["ok"] = True


def _log_offsets(c: Cluster) -> dict[int, int]:
    out: dict[int, int] = {}
    for vid in VOTER_IDS:
        try:
            out[vid] = (c.root / f"node-{vid}.log").stat().st_size
        except OSError:
            out[vid] = 0
    return out


def _log_since(c: Cluster, vid: int, offset: int) -> str:
    try:
        with open(c.root / f"node-{vid}.log", "rb") as f:
            f.seek(offset)
            return f.read().decode(errors="replace")
    except OSError:
        return ""


def run_leader_kills(args: argparse.Namespace, report: dict[str, Any]) -> None:
    """`--leader-kills N`: three voters under the HTTPS API prober; N times SIGKILL
    the leader, time the next leader of a higher term among the survivors (up to
    `KILL_MEASURE_TIMEOUT_S`), restart the killed voter and wait for it to rejoin.
    Fails unless every round elected a leader and p99 failover < FAILOVER_BUDGET_S;
    integrity and split-brain checks as in the main gate."""
    wanted = int(args.leader_kills)
    check(wanted >= MIN_LEADER_KILLS, f"--leader-kills must be >= {MIN_LEADER_KILLS}")
    bin_dir = Path(args.bin_dir or os.environ.get("RK_THREE_NODE_HA_BIN_DIR") or REPO_ROOT / "target" / "release")
    binary = bin_dir / "rustkube-server-single"
    if getattr(args, "rc", None):
        # Same RC binding as the main gate: the exact manifest server binary (an alias of the multicall exe on rc2+),
        # verified before anything runs, so the recorded verdict is tied to the artifact that was measured.
        try:
            rc_info = _load_rc_hook().verify_rc(args.rc, bin_dir, ["rustkube-server-single"])
        except Exception as exc:
            raise GateError(f"RC manifest verification failed: {exc}") from exc
        report["rc"] = {k: rc_info[k] for k in ("rc_id", "commit", "branch", "profile", "manifest_sha256", "verified_binaries")}
    check(binary.is_file() and os.access(binary, os.X_OK), f"missing executable release binary: {binary}")
    report.update({"mode": "leader-kills", "binary": str(binary), "budget_s": FAILOVER_BUDGET_S})
    rounds: list[dict[str, Any]] = []
    report["rounds"] = rounds
    with ExitStack() as stack, tempfile.TemporaryDirectory(prefix="rk-three-node-ha-kills-") as tmp:
        c = Cluster(Path(tmp), binary, binary, None)
        place_voters(c, args.voter_disks, stack, report)
        checks_passed = False
        try:
            c.kms_key.write_bytes(os.urandom(32))
            os.chmod(c.kms_key, 0o600)
            fd = os.open(c.token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(f"# {GATE}\n{make_bootstrap_token()}\n")
            pki = subprocess.run([str(binary), "ha-pki", "--out", str(c.pki_dir), "--voters", "1,2,3"], capture_output=True, text=True, check=False)
            check(pki.returncode == 0, f"ha-pki failed: {pki.stderr}")
            for vid in VOTER_IDS:
                c.spawn_voter(vid, binary)
            c.ssl_ctx = build_ssl_context(c.pki_dir)
            for vid in VOTER_IDS:
                c.wait_ready(vid)
                c.set_up(vid, True)
            load_start = time.monotonic()
            for target, name in ((c.api_prober, "api"), (c.raft_monitor, "raft")):
                t = threading.Thread(target=target, name=f"{GATE}-{name}", daemon=True)
                t.start()
                c.threads.append(t)
            time.sleep(2.0)
            for i in range(1, wanted + 1):
                deadline = time.monotonic() + READY_TIMEOUT_S
                killed, term = 0, 0
                while time.monotonic() < deadline:
                    killed, term = c.leader_among(list(VOTER_IDS))
                    if killed:
                        break
                    time.sleep(0.1)
                check(killed in VOTER_IDS, f"round {i}: no leader before the kill")
                survivors = [v for v in VOTER_IDS if v != killed]
                offsets = _log_offsets(c)
                # Vary the kill's phase against the heartbeat / election clocks.
                time.sleep(secrets.randbelow(300) / 1000.0)
                c.set_up(killed, False)
                t_kill = time.monotonic()
                kill_pgroup_sigkill(c.procs[killed])
                rec: dict[str, Any] = {"round": i, "killed": killed, "old_term": term}
                try:
                    new_leader, new_term, failover_s = c.wait_new_leader(survivors, term, t_kill, KILL_MEASURE_TIMEOUT_S)
                    rec.update({"new_leader": new_leader, "new_term": new_term, "failover_s": failover_s})
                except GateError:
                    rec["failover_s"] = None
                time.sleep(0.3)
                rec["events"] = {str(v): parse_raft_events(_log_since(c, v, offsets[v])) for v in survivors}
                rounds.append(rec)
                log(f"leader-kill {i}/{wanted}: killed {killed} term {term} -> {rec.get('new_leader')} term {rec.get('new_term')} in {rec['failover_s']}s")
                c.spawn_voter(killed, binary)
                rec["rejoin_ready_s"] = c.wait_ready(killed)
                c.set_up(killed, True)
                time.sleep(SETTLE_S)
            c.stop_load()
            times = [float(r["failover_s"]) for r in rounds if r.get("failover_s") is not None]
            if times:
                report["failover"] = failover_summary(times)
            whole = c.api_log.window(load_start, time.monotonic())
            report["api"] = whole | {"retries": c.api_log.retries}
            bad = integrity_violations(whole)
            check(not bad, f"{len(bad)} api integrity violations during the leader kills: {bad[:5]}")
            sb = split_brain_terms(c.samples)
            check(not sb, f"SPLIT BRAIN: several leaders in one term: {sb}")
            problems = leader_kill_problems(rounds, wanted)
            check(not problems, "; ".join(problems))
            checks_passed = True
        finally:
            c.stop_load()
            shutdown = {vid: terminate_pgroup(p, SIGTERM_GRACE_S) for vid, p in sorted(c.procs.items())}
            report["shutdown"] = {str(k): v for k, v in shutdown.items()}
            c.close_logs()
            if not checks_passed:
                report["log_tails"] = c.log_tails()
        report["ok"] = True


# ---------------------------------------------------------------------------
# Self-test + entry point
# ---------------------------------------------------------------------------


def run_self_test() -> None:
    validate_lease_timings(*LEASE_TIMINGS_MS)
    check(rolling_order((1, 2, 3), 2) == [1, 3, 2], "rolling order")
    check(max_gap([1.0, 2.0, 4.5], 0.0, 5.0) == 2.5, "max gap")
    check(split_brain_terms([(0.0, 1, 3, "leader"), (0.1, 2, 3, "leader")]) == {3: [1, 2]}, "split brain")
    check(split_brain_terms([(0.0, 1, 3, "leader"), (0.1, 2, 4, "leader")]) == {}, "no split brain")
    d = integrity_diff({"a": "1", "b": "2"}, {"c"}, {"a": "1", "b": "x", "c": "3", "d": "4"})
    check(d == {"missing": [], "mismatched": ["b"], "unexpected": ["d"]}, f"integrity diff {d}")
    check(valid_token(make_bootstrap_token()), "bootstrap token")
    log("self-test OK")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="3-voter RustKube HA rolling-upgrade / failover release gate")
    p.add_argument("--bin-dir", help="Directory with release rustkube-server-single + rustkube")
    p.add_argument("--voter-disks", type=Path, nargs=3, metavar="MOUNT",
                   help="Separate mounted filesystems for voters 1, 2 and 3. Use fresh private subdirectories.")
    p.add_argument("--upgrade-bin-dir", help="Roll every voter onto rustkube-server-single from this directory")
    p.add_argument("--report-out", help="Write the JSON report to this path")
    p.add_argument("--rc", help="Policy-18 RC manifest.json: verify staged binaries and record result")
    p.add_argument("--no-download", action="store_true", help="Fail if the pinned kubectl is not cached")
    p.add_argument("--self-test", action="store_true", help="Run the offline self-test and exit")
    p.add_argument(
        "--leader-kills",
        type=int,
        metavar="N",
        help=f"Instead of the gate: SIGKILL the leader N (>= {MIN_LEADER_KILLS}) times and require p99 failover < {FAILOVER_BUDGET_S}s",
    )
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
    report: dict[str, Any] = {"gate": GATE, "ok": False, "checks": {}}
    try:
        if args.leader_kills is not None:
            run_leader_kills(args, report)
        else:
            run_live_gate(args, report)
    except GateError as e:
        report["ok"] = False
        report["error"] = str(e)
    if getattr(args, "rc", None) and not report.get("rc") and report.get("ok"):
        # --rc was asked for but the run never bound to the manifest: never a silent unrecorded "PASS" (exit 0).
        report["ok"] = False
        report["error"] = "--rc given but the run did not verify the RC manifest binaries; nothing recorded"
    text = json.dumps(report, indent=2, sort_keys=True, default=str)
    if args.report_out:
        Path(args.report_out).write_text(text + "\n")
    if getattr(args, "rc", None) and report.get("rc"):
        try:
            _load_rc_hook().record_rc(
                args.rc,
                LEADER_KILLS_GATE if args.leader_kills is not None else GATE,
                "PASS" if report.get("ok") else "FAIL",
                str(args.report_out or "stdout"),
                counts_for_gate=bool(report.get("ok")),
                verified_binaries=report["rc"].get("verified_binaries"),
            )
        except Exception as exc:
            report["ok"] = False
            report["rc_record_error"] = str(exc)
            text = json.dumps(report, indent=2, sort_keys=True, default=str)
            if args.report_out:
                Path(args.report_out).write_text(text + "\n")
    print(text)
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
