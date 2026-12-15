#!/usr/bin/env python3
"""Mixed-version 3-voter quorum proof for `test-upgrade-rollback-format` (policy 20).

Three real release `rustkube-server-single server --ha-cluster --disable-agent` voters
share one Raft quorum. By default `--bin-dir-n` is a release WITHOUT large WAL frames (WAL
format v2 only). For a v3-capable N, including self-upgrades, use `--n-reads-v3`: in p1c
and p4 N must rejoin and serve every acknowledged write from v3 stores. `--bin-dir-n1`
supports large frames (a `> 1 MiB` log entry is written into a format-v3
segment, `crates/rk-wal/src/frame.rs` version contract). Every write the API
acknowledges (`201`) is recorded with a digest of its value; every verification reads it
back from a client (`GET` on every live voter, linearizable) and fails on any missing or
different value.

    p0  all N          fresh quorum, small writes
    p1  1x N+1         rolling upgrade of one follower: small writes through the N leader
                       and through the N+1 voter (forwarded)
    p1b downgrade      the N+1 voter goes back to N while no v3 segment exists: its sidecar
                       is still `"HL"` (F-050) and every acknowledged write is still served
                       (the safe rollback window)
    p1c large write    the voter returns to N+1; a `> 1 MiB` write through the N leader (may
                       be refused, never acknowledged-then-lost). If it left a v3 segment,
                       legacy N refuses the store without modifying it. A v3 reader must
                       serve all acknowledged writes before the voter goes back to N+1
    p2  2x N+1         the leader is N+1 with an N follower: small writes and a
                       `> 1 MiB` write. An N+1 leader that sees the N member lacks WAL v3
                       (`/raft/status` `wal_v3_missing`, F-022) must refuse it cleanly
                       (`503`, reason named) with no follower stopping; then the last
                       voter upgrades and the write commits into a v3 segment
    p3  leader loss    SIGKILL the N+1 leader; a surviving pair elects a leader (or the
                       stall is recorded), the killed voter restarts on N+1
    p4  downgrade      every voter restarts on N: a voter holding a v3 segment must
                       refuse to start (non-zero exit) and leave its store byte-identical,
                       or serve every acknowledged write (unless the refusals leave no
                       majority: N then stays unavailable); anything else is data loss
    p5  roll forward   every voter back on N+1: every acknowledged write is served

The report states `last_safe_rollback_point` and `counts_for_gate`, true only when the run
passed, both binaries differ, every phase ran, the mixed-quorum large write was safe (F-022:
clean refusal or every member v3-capable, no follower stopped), a v3 segment was observed after
leader loss and downgrade, the WAL was durable (no `--allow-volatile-wal`), and both N and
N+1 verify against their full-release RC manifests (`--rc-n`, `--rc-n1` or `RK_RC_MANIFEST`;
a mismatch refuses the run, and without both it is an iteration run whatever its verdict,
e.g. gate-profile CI builds). Feed it to
`test_upgrade_rollback.py --mixed-quorum-report` to lift the single-node disqualification.

N that already reads WAL v3 (F-149, `--n-reads-v3`, e.g. rc2 -> rc4 -> rc2): an N voter must
SERVE every acknowledged write from a v3 store instead of refusing it (p1c, p4), which crosses
the v3 record boundary in both directions with every acknowledged write checked. A pre-v3 N
(before large frames) is not a supported rolling-upgrade source: an N+1 follower of a pre-v3
leader replicates but never turns ready (its read barrier fails), so a pre-v3 cluster is
upgraded offline (stop every voter, start every voter on N+1); no pre-v3 HA release was ever
deployed.

Upgrade step (F-118/F-120, F-150): an N+1 that refuses a pre-rc3 HA store with no
`ha/rk-voter-id` gets it recorded once, while the voter is stopped, with
`rustkube ctl snapshot voter-id <dir> --voter-id N --cluster-token rustkube-ha` (the voters'
default `--cluster-id`) before its first N+1 boot, exactly as the upgrade note says; an N+1
without that command skips it.

    tools/upgrade-rollback-format/run.sh --mixed-quorum --bin-dir-n <N dir> --bin-dir-n1 <N+1 dir>
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
for extra in (HERE, REPO_ROOT / "tools" / "server-ha"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import format_inspect as fi  # noqa: E402
import test_server_ha as sh  # noqa: E402

RC_PY = REPO_ROOT / "tools" / "release-candidate" / "rc.py"

GATE = "test-upgrade-rollback-format"
SCOPE = "mixed-version-quorum"
VOTERS = (1, 2, 3)
NS = "default"
# One ConfigMap whose Raft entry is over the 1 MiB legacy frame cap and under the 1.5 MiB
# object limit, so N+1 must write it into a format-v3 segment: `data` stays under its own
# 1 MiB validation limit and an annotation (256 KiB limit) carries the rest.
LARGE_VALUE_BYTES = 1_000_000
LARGE_PAD_BYTES = 200_000
BIN_NAME = "rustkube-server-single"
REQUIRED_PHASES = ("p0", "p1", "p1b", "p1c", "p2", "p3", "p4", "p5")
# The voters' default `--cluster-id` token (they are started without one).
CLUSTER_TOKEN = "rustkube-ha"
_VOTER_ID_SUPPORT: dict[str, bool] = {}


def supports_voter_id(binary: pathlib.Path) -> bool:
    """Whether `binary` has `ctl snapshot voter-id` (F-118/F-120 and later; cached)."""
    real = os.path.realpath(binary)
    if real not in _VOTER_ID_SUPPORT:
        out = subprocess.run([real, "ctl", "snapshot", "--help"], capture_output=True, text=True,
                             timeout=30, check=False)
        _VOTER_ID_SUPPORT[real] = "voter-id <DATA_DIR>" in out.stdout + out.stderr
    return _VOTER_ID_SUPPORT[real]


def legacy_voter_id_argv(binary: pathlib.Path, data_dir: pathlib.Path, voter: int) -> list[str] | None:
    """F-150: the one-time upgrade step for a pre-rc3 store (replica state, no
    `ha/rk-voter-id`), run with the multicall `rustkube` behind `binary`; `None` when the
    store needs none."""
    ha = data_dir / "ha"
    if not (ha / "wal").is_dir() or (ha / "rk-voter-id").exists():
        return None
    return [os.path.realpath(binary), "ctl", "snapshot", "voter-id", str(data_dir),
            "--voter-id", str(voter), "--cluster-token", CLUSTER_TOKEN]


class GateError(RuntimeError):
    """A check of the proof failed."""


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def log(msg: str) -> None:
    print(f"[mixed-quorum {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def binary_identity(path: pathlib.Path) -> dict[str, str]:
    out = subprocess.run([str(path), "--version"], capture_output=True, text=True, timeout=30,
                         check=False)
    check(out.returncode == 0, f"{path} --version failed: {(out.stderr or out.stdout).strip()}")
    return {"path": str(path), "version": (out.stdout or out.stderr).strip(),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _rc_module() -> Any:
    spec = importlib.util.spec_from_file_location("rk_release_candidate", RC_PY)
    check(spec is not None and spec.loader is not None, f"cannot load {RC_PY}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rc_binding(manifest: pathlib.Path | None, bin_dir: pathlib.Path) -> dict[str, Any]:
    """Policy 18/19: bind one side's binaries to its release-candidate manifest.

    No manifest: an iteration build (`{"verified": False}`), never gate credit. A manifest
    whose full-release binaries do not match `bin_dir` (or does not pin `BIN_NAME`, the file
    the voters run) refuses the run, as the nightly harness does.
    """
    if manifest is None:
        return {"verified": False, "reason": "no RC manifest (iteration build)"}
    rc = _rc_module()
    try:
        got = rc.verify_bin_dir(manifest, bin_dir)
    except rc.RcError as e:
        raise GateError(f"{bin_dir} does not verify against RC manifest {manifest}: {e}") from e
    check(BIN_NAME in got.get("verified_binaries", []),
          f"RC manifest {manifest} does not pin {BIN_NAME}, the binary the voters run")
    return {"verified": True, "rc_id": got["rc_id"], "commit": got["commit"],
            "profile": got["profile"], "manifest_sha256": got["manifest_sha256"]}


def segment_versions(store: pathlib.Path) -> dict[str, int]:
    """WAL format version of every used segment header in `<store>/wal`."""
    out: dict[str, int] = {}
    wal = store / "wal"
    if not wal.is_dir():
        return out
    for path in sorted(wal.iterdir()):
        if not fi.SEGMENT_NAME.match(path.name):
            continue
        with path.open("rb") as f:
            block = f.read(fi.BLOCK)
        seg = fi.parse_segment_header(path.name, block)
        if seg is not None:
            out[path.name] = seg.version
    return out


def sidecar_format(store: pathlib.Path) -> dict[str, Any]:
    """The hard-state sidecar magic (`"HL"`, `"HK"` or `None`) of `<store>/checkpoints`
    and whether the design-C mark file exists. A pre-design-C binary refuses `"HK"`, so
    F-050 requires it never to appear before the voter's first v3 WAL segment."""
    ck = store / "checkpoints"
    name = f"{sh.CHECKPOINT_NAME_PREFIX}{sh.HARD_STATE_INDEX:020d}{sh.CHECKPOINT_SUFFIX}"
    path = ck / name
    magic = None
    if path.is_file():
        magic = sh.verify_hard_state_sidecar(path, path.read_bytes()).decode("ascii")
    return {"magic": magic, "mark_file": (ck / sh.MARK_FILE_NAME).is_file()}


def tree_digest(store: pathlib.Path) -> dict[str, str]:
    """Digest of every regular file under a voter's store (refused boots must not touch it)."""
    out: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(store):
        for name in files:
            p = pathlib.Path(dirpath) / name
            if p.is_file() and not p.is_symlink():
                out[str(p.relative_to(store))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def last_safe_rollback_point(pre_v3_rollback_ok: bool, downgrade: dict[str, Any]) -> str:
    """The rule the run established (or why it could not)."""
    if not pre_v3_rollback_ok:
        return "none established: rollback failed even before any v3 segment existed"
    refused = downgrade.get("refused", [])
    served = downgrade.get("served_all_acked", False)
    if refused and not served:
        return ("before the first > 1 MiB write: while every voter's WAL holds only format-v2 "
                "segments N serves every acknowledged write; once N+1 wrote a v3 segment, N "
                "refuses to start (fail-closed, store untouched) and only N+1 or later can "
                "serve that data dir")
    if served:
        return "any point: N served every acknowledged write after the v3 write"
    return "none established: downgrade outcome inconclusive"


def eligibility(report: dict[str, Any], *, volatile_wal: bool) -> tuple[bool, list[str]]:
    """`counts_for_gate` and the reasons it is false."""
    reasons: list[str] = []
    if report.get("result") != "PASS":
        reasons.append(f"result is {report.get('result')}, not PASS")
    bins = report.get("binaries", {})
    if bins.get("n", {}).get("sha256") == bins.get("n1", {}).get("sha256"):
        reasons.append("N and N+1 are the same binary: no mixed-version quorum")
    ran = report.get("phases_completed", [])
    missing = [p for p in REQUIRED_PHASES if p not in ran]
    if missing:
        reasons.append(f"phases not completed: {missing}")
    if report.get("mixed_large_write_safe") is not True:
        reasons.append("mixed-quorum large write not proven safe (F-022): no clean refusal, "
                       "or a follower stopped")
    if not report.get("v3_segment_observed"):
        reasons.append("no format-v3 WAL segment observed: the large write path was not exercised")
    if volatile_wal:
        reasons.append("allow-volatile-wal: durable filesystem check disabled")
    rcs = report.get("rc") if isinstance(report.get("rc"), dict) else {}
    for k, flag in (("n", "--rc-n"), ("n1", "--rc-n1")):
        b = rcs.get(k) if isinstance(rcs.get(k), dict) else {}
        if b.get("verified") is not True or b.get("profile") != "release":
            reasons.append(f"{k} binaries not verified against a release-profile RC manifest "
                           f"({flag}): iteration run")
    return not reasons, reasons


class Quorum:
    """Three voters; each (re)starts on either binary over its own data dir."""

    def __init__(self, bins: dict[str, pathlib.Path], work: pathlib.Path,
                 args: argparse.Namespace) -> None:
        self.bins = bins
        self.work = work
        self.args = args
        self.pki = work / "pki"
        self.raft = {i: sh.free_port() for i in VOTERS}
        self.api = {i: sh.free_port() for i in VOTERS}
        self.data = {i: work / f"node-{i}" for i in VOTERS}
        self.procs: dict[int, subprocess.Popen[bytes]] = {}
        self.version: dict[int, str] = {}
        self.boots = 0
        self.ctx: ssl.SSLContext | None = None
        self.host_ip = sh.host_ipv4() or "127.0.0.1"

    def bootstrap(self) -> None:
        out = subprocess.run([str(self.bins["n"]), "ha-pki", "--out", str(self.pki),
                              "--voters", ",".join(str(i) for i in VOTERS)],
                             capture_output=True, text=True, timeout=60, check=False)
        check(out.returncode == 0, f"ha-pki failed: {out.stderr}")
        self.ctx = sh.build_ssl_context(self.pki)

    def store(self, i: int) -> pathlib.Path:
        return self.data[i] / "ha"

    def argv(self, i: int, ver: str) -> list[str]:
        cluster = ",".join(f"{j}=127.0.0.1:{self.raft[j]}" for j in VOTERS)
        argv = [str(self.bins[ver]), "server", "--ha-cluster", "--disable-agent", "--no-metrics",
                "--wal-fdatasync", "--wal-segment-mib", "4", "--wal-slots", "8",
                "--raft-tick-ms", "50", "--leader-elect-lease-duration-ms", "2000",
                "--leader-elect-renew-deadline-ms", "1500", "--leader-elect-retry-period-ms", "400",
                "--node-id", str(i), "--node-name", f"cp-{i}", "--initial-cluster", cluster,
                "--bind-addr", f"0.0.0.0:{self.api[i]}", "--node-ip", self.host_ip,
                "--data-dir", str(self.data[i]), "--pki-dir", str(self.pki)]
        if self.args.allow_volatile_wal:
            argv.append("--allow-volatile-wal")
        return argv

    def start(self, i: int, ver: str) -> None:
        check(i not in self.procs, f"voter {i} already running")
        vid = legacy_voter_id_argv(self.bins[ver], self.data[i], i) if ver == "n1" else None
        if vid is not None and supports_voter_id(self.bins[ver]):
            out = subprocess.run(vid, capture_output=True, text=True, timeout=60, check=False)
            check(out.returncode == 0, f"voter {i}: ctl snapshot voter-id failed: {out.stderr}")
            log(f"voter {i}: pre-rc3 store, identity recorded (ctl snapshot voter-id)")
        self.boots += 1
        log_path = self.work / f"node-{i}.boot{self.boots}-{ver}.log"
        with log_path.open("wb") as lf:
            self.procs[i] = subprocess.Popen(self.argv(i, ver), stdout=lf, stderr=subprocess.STDOUT,
                                             stdin=subprocess.DEVNULL, start_new_session=True)
        self.version[i] = ver
        log(f"voter {i} started on {ver} (boot {self.boots})")

    def log_tail(self, i: int, lines: int = 15) -> str:
        logs = sorted(self.work.glob(f"node-{i}.boot*.log"), key=lambda p: p.stat().st_mtime)
        if not logs:
            return "<no log>"
        return "\n".join(logs[-1].read_text(errors="replace").splitlines()[-lines:])

    def alive(self, i: int) -> bool:
        p = self.procs.get(i)
        return p is not None and p.poll() is None

    def stop(self, i: int) -> dict[str, Any]:
        """SIGTERM; a clean stop is exit 0 within the grace period."""
        p = self.procs.pop(i)
        rec = sh.terminate_pgroup(p)
        log(f"voter {i} ({self.version.get(i)}) stopped: {rec}")
        return rec

    def stop_clean(self, i: int) -> None:
        rec = self.stop(i)
        check(not sh.shutdown_failures({i: rec}),
              f"voter {i} did not stop cleanly: {rec}\n{self.log_tail(i)}")

    def kill(self, i: int) -> None:
        sh.kill_pgroup_sigkill(self.procs.pop(i))
        log(f"voter {i} ({self.version.get(i)}) SIGKILLed")

    def teardown(self) -> None:
        for i in list(self.procs):
            sh.kill_pgroup_sigkill(self.procs.pop(i))

    # -- client
    def req(self, i: int, method: str, path: str, body: bytes | None = None,
            timeout: float = 10.0) -> tuple[int, bytes]:
        ctx = self.ctx
        check(ctx is not None, "PKI not bootstrapped")
        try:
            code, _h, raw = sh.https_request(self.api[i], method, path, ctx, body=body,
                                             timeout=timeout)
        except (OSError, ssl.SSLError) as e:
            return 0, str(e).encode()
        return code, raw

    def role(self, i: int) -> str:
        if not self.alive(i):
            return "down"
        code, raw = self.req(i, "GET", "/raft/status", timeout=2.0)
        if code != 200:
            return "unknown"
        try:
            return str(json.loads(raw).get("role", "unknown"))
        except ValueError:
            return "unknown"

    def wait_ready(self, among: list[int], timeout: float) -> int:
        """Every voter in `among` is `/readyz` 200 and exactly one of them leads; returns it."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for i in among:
                check(self.alive(i), f"voter {i} ({self.version.get(i)}) exited:\n{self.log_tail(i)}")
            ready = [i for i in among if self.req(i, "GET", "/readyz", timeout=2.0)[0] == 200]
            leaders = [i for i in among if self.role(i) == "leader"]
            if len(ready) == len(among) and len(leaders) == 1:
                return leaders[0]
            time.sleep(0.2)
        raise GateError(f"voters {among} not ready with one leader within {timeout}s: "
                        f"{ {i: self.role(i) for i in among} }")

    def raft_status(self, i: int) -> dict[str, Any]:
        code, raw = self.req(i, "GET", "/raft/status", timeout=2.0)
        try:
            st = json.loads(raw) if code == 200 else {}
        except ValueError:
            st = {}
        return st if isinstance(st, dict) else {}

    def leader(self) -> int:
        leaders = [i for i in self.procs if self.role(i) == "leader"]
        return leaders[0] if len(leaders) == 1 else 0


class Proof:
    def __init__(self, q: Quorum, report: dict[str, Any], args: argparse.Namespace) -> None:
        self.q = q
        self.report = report
        self.args = args
        self.acked: dict[str, str] = {}
        self.seq = 0
        self.last_body = b""

    def finding(self, fid: str, detail: str) -> None:
        """An availability observation; never a data-loss one (those fail the run)."""
        self.report["findings"].append({"id": fid, "detail": detail})
        log(f"FINDING {fid}: {detail}")

    def done(self, phase: str, **info: Any) -> None:
        self.report["phases_completed"].append(phase)
        self.report["phases"][phase] = {"versions": dict(self.q.version), **info}
        log(f"{phase} done: {info}")

    def write(self, via: int, value: str, tag: str, pad: str = "") -> int:
        """Creates one ConfigMap through voter `via`; records it only on `201`."""
        self.seq += 1
        name = f"mq-{tag}-{self.seq:04d}"
        meta: dict[str, Any] = {"name": name, "namespace": NS}
        if pad:
            meta["annotations"] = {"mq.rustkube.dev/pad": pad}
        body = json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta,
                           "data": {"v": value}}).encode()
        code, raw = self.q.req(via, "POST", f"/api/v1/namespaces/{NS}/configmaps", body,
                               timeout=30.0)
        self.last_body = raw
        if code == 201:
            self.acked[name] = digest(value)
        else:
            log(f"write {name} via {via} not acknowledged: {code} {raw[:200]!r}")
        return code

    def small(self, via: int, tag: str, n: int) -> None:
        for k in range(n):
            code = self.write(via, f"{tag}-{k}-{secrets.token_hex(8)}", tag)
            check(code == 201, f"small write {tag}-{k} via voter {via} failed: {code}")

    def verify(self, where: str, among: list[int]) -> None:
        """Every acknowledged write, read back from every voter in `among`."""
        for i in among:
            for name, want in self.acked.items():
                code, raw = self.q.req(i, "GET", f"/api/v1/namespaces/{NS}/configmaps/{name}",
                                       timeout=30.0)
                check(code == 200, f"{where}: acknowledged {name} not served by voter {i} "
                                   f"({self.q.version.get(i)}): {code} {raw[:200]!r}")
                got = json.loads(raw).get("data", {}).get("v", "")
                check(digest(got) == want, f"{where}: acknowledged {name} differs on voter {i}")
        log(f"{where}: {len(self.acked)} acknowledged writes verified on voters {among}")

    def follower(self, leader: int, ver: str | None = None) -> int:
        cands = [i for i in VOTERS if i != leader and (ver is None or self.q.version.get(i) == ver)]
        check(bool(cands), f"no follower on {ver} (leader {leader}, versions {self.q.version})")
        return cands[0]

    def refuses_on_n(self, i: int, timeout: float) -> dict[str, Any]:
        """Starts stopped voter `i` on N over a store N cannot read: it must exit non-zero
        within `timeout` and leave the store byte-identical."""
        q = self.q
        before = tree_digest(q.store(i))
        q.start(i, "n")
        try:
            rc = q.procs[i].wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            q.stop(i)
            raise GateError(f"voter {i} on N did not refuse its v3 store within {timeout}s:\n"
                            f"{q.log_tail(i)}") from None
        q.procs.pop(i)
        check(rc != 0, f"voter {i} on N exited 0 on a v3 store, not a refusal")
        check(tree_digest(q.store(i)) == before, f"N modified the store of voter {i} while refusing it")
        return {"exit_code": rc, "message": q.log_tail(i, 3)}

    def check_v3_on_n(self, i: int, timeout: float) -> dict[str, Any] | None:
        """Probe the stopped voter's v3 store under the expected N reader contract."""
        if not self.args.n_reads_v3:
            return self.refuses_on_n(i, timeout)
        self.q.start(i, "n")
        self.q.wait_ready(list(VOTERS), timeout)
        self.verify("p1c-n-on-v3", list(VOTERS))
        self.q.stop_clean(i)
        return None
    def restart(self, i: int, ver: str) -> None:
        self.q.stop_clean(i)
        self.q.start(i, ver)

    def run(self) -> None:
        q, t = self.q, self.args.ready_timeout
        large = secrets.token_urlsafe(LARGE_VALUE_BYTES)[:LARGE_VALUE_BYTES]
        pad = secrets.token_urlsafe(LARGE_PAD_BYTES)[:LARGE_PAD_BYTES]
        # p0: fresh quorum on N.
        for i in VOTERS:
            q.start(i, "n")
        leader = q.wait_ready(list(VOTERS), t)
        self.small(leader, "p0", 5)
        self.verify("p0", list(VOTERS))
        self.done("p0", leader=leader)

        # p1: one follower on N+1; small writes through both versions.
        f1 = self.follower(leader)
        self.restart(f1, "n1")
        leader = q.wait_ready(list(VOTERS), t)
        self.small(leader, "p1-leader", 3)
        self.small(f1, "p1-new", 3)
        self.verify("p1", list(VOTERS))
        self.done("p1", leader=leader, upgraded=f1)

        # p1b: back to all-N while no voter can hold a v3 segment yet.
        q.stop_clean(f1)
        vers = segment_versions(q.store(f1))
        side = sidecar_format(q.store(f1))
        check(all(v == fi.WAL_FORMAT_VERSION for v in vers.values()),
              f"p1b: voter {f1} wrote a non-v2 segment without any large write: {vers}")
        # F-050: the first sidecar a pre-design-C N refuses (`"HK"`) never precedes the
        # first WAL frame it refuses (a v3 segment).
        check(side["magic"] != "HK" and not side["mark_file"],
              f"p1b: voter {f1} published a design-C sidecar before any v3 segment: {side}")
        q.start(f1, "n")
        leader = q.wait_ready(list(VOTERS), t)
        self.verify("p1b", list(VOTERS))
        self.done("p1b", leader=leader, downgraded=f1, segment_versions=vers, sidecar=side)

        # p1c: the voter returns to N+1; a large write through the N leader.
        self.restart(f1, "n1")
        leader = q.wait_ready(list(VOTERS), t)
        large_p1 = self.write(leader, large, "p1-large", pad)
        self.verify("p1c", list(VOTERS))
        q.stop_clean(f1)
        vers = segment_versions(q.store(f1))
        side = sidecar_format(q.store(f1))
        refusal = None
        if fi.WAL_FORMAT_VERSION_LARGE in vers.values():
            check(large_p1 == 201,
                  f"p1c: voter {f1} wrote a v3 segment for an unacknowledged write: {large_p1}")
            refusal = self.check_v3_on_n(f1, t)
        else:
            check(side["magic"] != "HK" and not side["mark_file"],
                  f"p1c: voter {f1} published a design-C sidecar before any v3 segment: {side}")
        q.start(f1, "n1")
        leader = q.wait_ready(list(VOTERS), t)
        self.verify("p1c", list(VOTERS))
        self.done("p1c", leader=leader, large_write_status=large_p1, segment_versions=vers,
                  sidecar=side, n_refusal=refusal)

        # p2: two voters on N+1 and an N+1 leader with one N follower.
        # Keep the voter upgraded in p1c even if leadership moved during its restart.
        second = leader if leader != f1 else self.follower(leader, "n")
        self.restart(second, "n1")
        leader = q.wait_ready(list(VOTERS), t)
        old = next(i for i in VOTERS if q.version[i] == "n")
        for _ in range(3):
            if q.version[leader] == "n1":
                break
            self.restart(old, "n")
            leader = q.wait_ready(list(VOTERS), t)
        check(q.version[leader] == "n1", f"p2: no N+1 leader after 3 tries: {q.version}")
        self.small(leader, "p2", 3)
        # F-022: an N+1 leader that knows an N member cannot persist a WAL v3 entry
        # (`wal_v3_missing`) refuses the large write cleanly; one that predates the
        # advertisement (no field) replicates it and the N follower stops.
        missing = q.raft_status(leader).get("wal_v3_missing")
        large_p2 = self.write(leader, large, "p2-large", pad)
        gated = bool(missing)
        if gated:
            check(large_p2 == 503 and b"WAL format v3" in self.last_body,
                  f"p2: mixed-quorum > 1 MiB write not refused cleanly while {missing} lack WAL v3: "
                  f"{large_p2} {self.last_body[:300]!r}")
        else:
            check(large_p2 == 201,
                  f"p2: the > 1 MiB write on an N+1 leader was not acknowledged: {large_p2}")
        self.small(leader, "p2-after", 3)
        time.sleep(2.0)
        old_state = {"alive": q.alive(old), "role": q.role(old),
                     "readyz": q.req(old, "GET", "/readyz", timeout=2.0)[0],
                     "exit_code": None if q.alive(old) else q.procs[old].poll(),
                     "replica_shut_down": "raft replica is shut down" in q.log_tail(old, 400),
                     "log_tail": q.log_tail(old)}
        self.report["old_follower_after_large"] = old_state
        stopped = (old_state["replica_shut_down"] or old_state["readyz"] != 200
                   or not old_state["alive"])
        if missing is None:
            self.finding("old-follower-stops-after-large-entry",
                         f"N+1 predates the WAL v3 advertisement (F-022); N follower: {old_state}")
        else:
            check(not stopped, f"p2: F-022 regression, the N follower stopped: {old_state}")
        self.report["mixed_large_write_safe"] = missing is not None and not stopped
        self.verify("p2", [i for i in VOTERS if q.version[i] == "n1"])
        if gated:
            # Finish the rolling upgrade; the same write must now commit (WAL v3).
            self.restart(old, "n1")
            leader = q.wait_ready(list(VOTERS), t)
            large_p2 = self.write(leader, large, "p2-large-upgraded", pad)
            check(large_p2 == 201, f"p2: > 1 MiB write after the upgrade not acknowledged: {large_p2}")
            self.verify("p2-upgraded", list(VOTERS))
        self.done("p2", leader=leader, old_follower=old, wal_v3_missing=missing, gated=gated,
                  large_write_status=large_p2, old_follower_stopped=stopped)

        # p3: leader loss (with the N follower still in the quorum unless p2 upgraded it).
        q.kill(leader)
        survivors = [i for i in VOTERS if i != leader]
        stall = None
        try:
            new_leader = q.wait_ready([i for i in survivors if q.alive(i)] or survivors, t)
            self.small(new_leader, "p3", 3)
        except GateError as e:
            stall = str(e)
            new_leader = 0
            self.finding("leader-loss-unavailable-with-old-follower",
                         f"no leader among the N+1/N survivors {survivors} within {t}s: {e}")
        q.start(leader, "n1")
        if not q.alive(old):
            q.procs.pop(old, None)
            q.start(old, q.version[old])
        full = True
        try:
            after = q.wait_ready(list(VOTERS), t)
        except GateError as e:
            # The N voter cannot rejoin a log with a large entry; continue on the N+1 pair.
            full = False
            self.finding("old-voter-not-ready-after-large-entry", f"full quorum not restored: {e}")
            after = q.wait_ready([i for i in VOTERS if q.version[i] == "n1"], t)
        self.verify("p3", [i for i in VOTERS if q.version[i] == "n1" and q.alive(i)])
        self.done("p3", killed=leader, survivor_leader=new_leader, survivor_stall=stall,
                  leader_after_restart=after, full_quorum_restored=full)

        # p4: downgrade every voter to N.
        for i in list(q.procs):
            q.stop(i)
        versions = {i: segment_versions(q.store(i)) for i in VOTERS}
        self.report["segment_versions_before_downgrade"] = {str(i): v for i, v in versions.items()}
        v3_voters = [i for i, v in versions.items() if fi.WAL_FORMAT_VERSION_LARGE in v.values()]
        self.report["v3_segment_observed"] = bool(v3_voters)
        before = {i: tree_digest(q.store(i)) for i in VOTERS}
        for i in VOTERS:
            q.start(i, "n")
        deadline = time.monotonic() + t
        while time.monotonic() < deadline and any(q.alive(i) for i in v3_voters):
            if all(q.alive(i) for i in VOTERS) and q.leader():
                break
            time.sleep(0.5)
        refused = [i for i in VOTERS if not q.alive(i)]
        downgrade: dict[str, Any] = {"v3_voters": v3_voters, "refused": refused,
                                     "exit_codes": {}, "served_all_acked": False}
        for i in refused:
            rc = q.procs.pop(i).poll()
            downgrade["exit_codes"][str(i)] = rc
            check(rc not in (0, None), f"p4: voter {i} on N stopped with exit {rc}, not a refusal")
            check(tree_digest(q.store(i)) == before[i],
                  f"p4: N modified the store of voter {i} while refusing it")
            downgrade.setdefault("messages", {})[str(i)] = q.log_tail(i, 5)
        if self.args.n_reads_v3:
            check(bool(v3_voters), "p4: expected a v3 store after the large write")
            check(not refused, f"p4: v3-capable N refused voters {refused} although it reads WAL v3 (F-149)")
        unsafe = [i for i in v3_voters if i not in refused]
        live = [i for i in VOTERS if q.alive(i)]
        if unsafe and 2 * len(live) <= len(VOTERS):
            # A v3-capable pre-design-C N opens a `"HL"` v3 store but refuses `"HK"` ones
            # (F-050): the voters left cannot elect, so N stays unavailable (fail-closed).
            downgrade["no_quorum_on_n"] = live
            self.finding("downgrade-no-quorum",
                         f"N refused voters {refused}; {live} alone cannot form a quorum")
        elif unsafe:
            # N started on a v3 store: it must serve every acknowledged write.
            q.wait_ready(live, t)
            self.verify("p4", live)
            downgrade["served_all_acked"] = True
        for i in list(q.procs):
            q.stop(i)
        self.report["downgrade"] = downgrade
        self.done("p4", **downgrade)

        # p5: roll forward; every acknowledged write must be served.
        for i in VOTERS:
            q.start(i, "n1")
        leader = q.wait_ready(list(VOTERS), t)
        self.small(leader, "p5", 3)
        self.verify("p5", list(VOTERS))
        for i in list(q.procs):
            q.stop_clean(i)
        self.done("p5", leader=leader)
        self.report["last_safe_rollback_point"] = last_safe_rollback_point(True, downgrade)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bin-dir-n", type=pathlib.Path, required=True,
                   help="dir holding release N rustkube-server-single (no WAL v3, unless "
                        "--n-reads-v3)")
    p.add_argument("--n-reads-v3", action="store_true",
                   help="N already reads WAL v3 (F-149): require N to serve v3 stores, including "
                        "during self-upgrades")
    p.add_argument("--bin-dir-n1", type=pathlib.Path, required=True,
                   help="dir holding release N+1 rustkube-server-single (WAL v3)")
    p.add_argument("--work-root", type=pathlib.Path, default=None,
                   help="parent of the work dir (default: system temp; must be a durable fs)")
    p.add_argument("--ready-timeout", type=float, default=60.0)
    p.add_argument("--allow-volatile-wal", action="store_true",
                   help="pass --allow-volatile-wal (tmpfs work root; never counts for the gate)")
    p.add_argument("--rc-n1", type=pathlib.Path,
                   default=os.environ.get("RK_RC_MANIFEST") or None,
                   help="RC manifest.json for N+1 (default: $RK_RC_MANIFEST); without it, and "
                        "without --rc-n, the run is an iteration run (counts_for_gate=false)")
    p.add_argument("--rc-n", type=pathlib.Path,
                   default=os.environ.get("RK_RC_MANIFEST_N") or None,
                   help="RC manifest.json for N (default: $RK_RC_MANIFEST_N)")
    p.add_argument("--report-out", type=pathlib.Path, default=None)
    p.add_argument("--keep", action="store_true", help="keep the work dir")
    return p.parse_args(argv)


def run(args: argparse.Namespace) -> dict[str, Any]:
    bins = {"n": args.bin_dir_n / BIN_NAME, "n1": args.bin_dir_n1 / BIN_NAME}
    for k, b in bins.items():
        check(b.is_file() and os.access(b, os.X_OK), f"--bin-dir-{k}: no executable {b}")
    report: dict[str, Any] = {"gate": GATE, "scope": SCOPE, "result": "FAIL",
                              "counts_for_gate": False,
                              "binaries": {k: binary_identity(b) for k, b in bins.items()},
                              "phases_completed": [], "phases": {}, "v3_segment_observed": False,
                              "mixed_large_write_safe": False,
                              "n_reads_v3": bool(args.n_reads_v3),
                              "rc": {}, "findings": []}
    work = pathlib.Path(tempfile.mkdtemp(prefix="rk-mixed-quorum-", dir=args.work_root))
    q = Quorum(bins, work, args)
    proof = Proof(q, report, args)
    ok = False
    try:
        report["rc"] = {"n": rc_binding(args.rc_n, args.bin_dir_n),
                        "n1": rc_binding(args.rc_n1, args.bin_dir_n1)}
        q.bootstrap()
        proof.run()
        report["result"] = "PASS"
        ok = True
    except GateError as e:
        report["error"] = str(e)
        log(f"FAIL: {e}")
    finally:
        q.teardown()
        report["acknowledged_writes"] = len(proof.acked)
        counts, reasons = eligibility(report, volatile_wal=args.allow_volatile_wal)
        report["counts_for_gate"] = counts
        report["gate_disqualifications"] = reasons
        if ok and not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            report["work_dir"] = str(work)
    return report


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    signal.signal(signal.SIGTERM, lambda s, _f: sys.exit(128 + s))
    report = run(args)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.report_out is not None:
        tmp = args.report_out.with_suffix(".tmp")
        tmp.write_text(text + "\n", encoding="utf-8")
        os.replace(tmp, args.report_out)
    print(text)
    print(f"{report['result']} {GATE} [{SCOPE}] counts_for_gate={report['counts_for_gate']} "
          f"acked={report['acknowledged_writes']}")
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
