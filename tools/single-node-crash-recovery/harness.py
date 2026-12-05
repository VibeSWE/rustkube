#!/usr/bin/env python3
"""Host-side orchestrator for Phase-1 single-node crash & power-cut durability gate.

Drives a real `rustkube server --single-node` instance (durable NOCOW WAL,
rk-raft-store, and externally supervised rustkube-anchor/rustkube-rt pod runtime)
on a target Linux VM through:

  Phase A: N `kill -9` cycles (default 100) under active concurrent POST + PUT
           write load, verifying on every cycle: 0 lost acknowledged writes
           (full `data` map), 0 torn uncertain POST/PUT writes, monotonic
           resourceVersions, verified live in-flight writes at SIGKILL, exact
           `-SIGKILL` child exit status, advancing binary WAL index (+ btrfs
           `+C`), and genuine live pod re-adoption (0 restarts, strict cgroup
           `pod-<uid>/ctr-<id>` PID binding, identical PID / `/proc` starttime /
           containerID / startedAt / podIP, Pod Ready condition, HTTP 200, and
           fresh post-restart kubelet readiness probe hits).
  Phase B: M hard VM power-offs (default 10, via `limactl stop -f` + `start`)
           while the HOST drives concurrent POST + PUT HTTPS mTLS API writes
           over an SSH local port forward (`-L`), flushing every write intent
           to a host-side durable ledger BEFORE sending the request and
           atomically promoting to acknowledged ONLY on complete HTTP 200/201
           with valid resourceVersion. Verifies VM identity (`boot_id`) before
           every power cut, cold `boot_id` change, 0 lost acknowledged writes,
           exact full-map uncertain POST/PUT consistency, monotonic list RV,
           advancing WAL index, and clean persisted Pod recovery (Pod Ready
           condition + container ready + cgroup PID + HTTP 200).

All target host / VM / binary paths are parameterized via CLI flags or env vars.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

HARNESS_DIR = pathlib.Path(__file__).resolve().parent
NODE_AGENT_PATH = HARNESS_DIR / "node_agent.py"
REQUIRED_RUNTIME_BINS = ("rustkube-anchor", "rustkube-rt", "rustkube-launch")
RUN_DIR_PREFIX = "rk-crash-run-"

if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import node_agent  # noqa: E402


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    sys.stderr.write(f"[{ts}] [crash-harness] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# Input / safety validators (option-injection, run-dir scoping, CLI phases)
# ---------------------------------------------------------------------------


def validate_ssh_host(ssh_host: str) -> str:
    """Reject empty, whitespace/control-char, or leading-dash SSH host operands."""
    if not ssh_host:
        raise RuntimeError("SSH host must not be empty")
    if ssh_host.startswith("-"):
        raise RuntimeError(f"invalid --ssh-host {ssh_host!r}: must not start with '-' (SSH option injection guard)")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in ssh_host):
        raise RuntimeError(f"invalid --ssh-host {ssh_host!r}: contains whitespace or control characters")
    return ssh_host


def validate_lima_instance(instance: str) -> str:
    """Reject leading-dash or whitespace/control-char Lima instance names."""
    if not instance:
        return ""
    if instance.startswith("-"):
        raise RuntimeError(f"invalid --lima-instance {instance!r}: must not start with '-'")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in instance):
        raise RuntimeError(f"invalid --lima-instance {instance!r}: contains whitespace or control characters")
    return instance


def validate_run_dir_under_base(run_dir: str, base_dir: str) -> str:
    """Ensure remote run_dir is strictly a unique direct child beneath base_dir."""
    base_clean = base_dir.rstrip("/")
    run_clean = run_dir.rstrip("/")
    if not base_clean or base_clean == "/":
        raise RuntimeError(f"refusing unsafe --work-dir {base_dir!r}")
    if not run_clean or run_clean == base_clean:
        raise RuntimeError(f"run_dir {run_dir!r} must be strictly beneath {base_dir!r}")
    prefix = base_clean + "/" + RUN_DIR_PREFIX
    if not run_clean.startswith(prefix):
        raise RuntimeError(f"run_dir {run_dir!r} does not start with expected prefix {prefix!r}")
    rel = run_clean[len(base_clean) + 1 :]
    if "/" in rel or rel in (".", "..") or ".." in rel:
        raise RuntimeError(f"run_dir {run_dir!r} is not a single safe child beneath {base_dir!r}")
    return run_clean


def validate_cli_args(args: argparse.Namespace) -> None:
    """Validate phase counts and write targets before any remote operations."""
    if args.kill_cycles < 0:
        raise RuntimeError(f"--kill-cycles must be >= 0 (got {args.kill_cycles})")
    if args.powercut_cycles < 0:
        raise RuntimeError(f"--powercut-cycles must be >= 0 (got {args.powercut_cycles})")
    if args.local_smoke:
        if args.kill_cycles < 1:
            raise RuntimeError(f"--local-smoke requires --kill-cycles >= 1 (got {args.kill_cycles})")
        if args.writes_per_cycle < 1:
            raise RuntimeError(f"--writes-per-cycle must be >= 1 (got {args.writes_per_cycle})")
        return
    if args.kill_cycles + args.powercut_cycles <= 0:
        raise RuntimeError("at least one active phase is required (--kill-cycles > 0 or --powercut-cycles > 0)")
    if args.kill_cycles > 0 and args.writes_per_cycle < 1:
        raise RuntimeError(f"--writes-per-cycle must be >= 1 when --kill-cycles > 0 (got {args.writes_per_cycle})")
    if args.powercut_cycles > 0 and args.powercut_writes < 1:
        raise RuntimeError(
            f"--powercut-writes must be >= 1 when --powercut-cycles > 0 (got {args.powercut_writes})"
        )
    base_clean = args.work_dir.rstrip("/")
    if not base_clean or base_clean == "/" or not base_clean.startswith("/"):
        raise RuntimeError(f"--work-dir must be a non-root absolute path (got {args.work_dir!r})")


def pick_free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# ---------------------------------------------------------------------------
# Host-side durable ground-truth ledger (flushed + fsynced BEFORE every RPC)
# ---------------------------------------------------------------------------


class HostLedger:
    """Host-resident, fsync-backed write-intent & acknowledgement ledger for Phase B."""

    def __init__(self, journal_path: pathlib.Path) -> None:
        self.journal_path = journal_path
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.acked: dict[str, dict[str, Any]] = {}
        self.uncertain: dict[str, dict[str, Any]] = {}
        self.max_acked_rv: int = 0
        self.max_observed_list_rv: int = 0
        self.total_acked_ops: int = 0
        self.total_uncertain_ops: int = 0
        self.total_uncertain_puts: int = 0
        self.max_wal_index: int = 0

    def _append_fsync(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, separators=(",", ":")) + "\n"
        with open(self.journal_path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())

    def seed_from_phase_a(self, loaded: dict[str, Any]) -> None:
        with self._lock:
            raw_acked = loaded.get("acked") or {}
            normalized_acked: dict[str, dict[str, Any]] = {}
            for k, rec in raw_acked.items():
                normalized_acked[k] = {
                    "data": dict(rec["data"]),
                    "rv": int(rec["rv"]),
                    "cycle": int(rec.get("cycle") or 0),
                }
            self.acked.update(normalized_acked)
            self.max_acked_rv = max(self.max_acked_rv, int(loaded.get("max_acked_rv") or 0))
            self.max_observed_list_rv = max(
                self.max_observed_list_rv, int(loaded.get("max_observed_list_rv") or 0)
            )
            self.total_acked_ops = max(self.total_acked_ops, int(loaded.get("total_acked_ops") or 0))
            self.max_wal_index = max(self.max_wal_index, int(loaded.get("wal_max_index") or 0))
            self._append_fsync({
                "t": "seed",
                "acked": normalized_acked,
                "acked_count": len(self.acked),
                "max_acked_rv": self.max_acked_rv,
                "max_observed_list_rv": self.max_observed_list_rv,
                "total_acked_ops": self.total_acked_ops,
                "max_wal_index": self.max_wal_index,
            })

    def record_intent(
        self,
        key: str,
        op: str,
        old_data: dict[str, str] | None,
        new_data: dict[str, str],
        old_rv: int,
        cycle: int,
    ) -> None:
        """Durably record intended write on host BEFORE transmitting HTTP request."""
        entry = {
            "op": op,
            "old_data": dict(old_data) if old_data is not None else None,
            "new_data": dict(new_data),
            "old_rv": int(old_rv),
            "cycle": int(cycle),
        }
        with self._lock:
            self.uncertain[key] = entry
            self._append_fsync({"t": "intent", "key": key, **entry})

    def promote_acked(self, key: str, data: dict[str, str], rv: int, cycle: int) -> None:
        """Atomically promote a write to acknowledged AFTER valid HTTP 200/201 + RV."""
        rec = {"data": dict(data), "rv": int(rv), "cycle": int(cycle)}
        with self._lock:
            self.uncertain.pop(key, None)
            self.acked[key] = rec
            if rv > self.max_acked_rv:
                self.max_acked_rv = int(rv)
            self.total_acked_ops += 1
            self._append_fsync({"t": "ack", "key": key, **rec})

    def mark_disconnected(self, key: str, op: str) -> None:
        """Record telemetry when an in-flight request terminates without HTTP 200/201."""
        with self._lock:
            self.total_uncertain_ops += 1
            if op == "PUT":
                self.total_uncertain_puts += 1
            self._append_fsync({"t": "disconnect", "key": key, "op": op})

    def record_wal_index(self, wal_idx: int) -> None:
        """Durably advance the highest observed WAL index."""
        with self._lock:
            if wal_idx > self.max_wal_index:
                self.max_wal_index = int(wal_idx)
            self._append_fsync({"t": "wal", "max_wal_index": self.max_wal_index})

    def snapshot_for_verify(
        self,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], int, int]:
        with self._lock:
            return (
                dict(self.acked),
                dict(self.uncertain),
                self.max_acked_rv,
                self.max_observed_list_rv,
            )

    def reconcile_after_verify(
        self, observed_items: dict[str, dict[str, Any]], list_rv: int
    ) -> dict[str, int]:
        with self._lock:
            uncertain_keys = list(self.uncertain.keys())
            self.max_acked_rv, stats = node_agent.reconcile_uncertain_into_acked(
                self.acked, self.uncertain, observed_items, self.max_acked_rv
            )
            if list_rv > self.max_observed_list_rv:
                self.max_observed_list_rv = int(list_rv)
            promoted: dict[str, dict[str, Any]] = {}
            for k in uncertain_keys:
                if k in self.acked:
                    rec = self.acked[k]
                    promoted[k] = {
                        "data": dict(rec["data"]),
                        "rv": int(rec["rv"]),
                        "cycle": int(rec.get("cycle") or 0),
                    }
            self._append_fsync({
                "t": "reconcile",
                "list_rv": int(list_rv),
                "max_acked_rv": self.max_acked_rv,
                "max_observed_list_rv": self.max_observed_list_rv,
                "acked_count": len(self.acked),
                "promoted": promoted,
                "cleared_uncertain": uncertain_keys,
                "stats": stats,
            })
            return stats

    @classmethod
    def replay_journal(cls, journal_path: pathlib.Path) -> "HostLedger":
        """Replay a host-side JSONL journal to reconstruct exact live HostLedger state."""
        ledger = cls(journal_path)
        if not journal_path.is_file():
            return ledger
        for raw in journal_path.read_text(encoding="utf-8").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            ev = json.loads(raw)
            kind = ev.get("t")
            if kind == "seed":
                for k, rec in (ev.get("acked") or {}).items():
                    ledger.acked[k] = {
                        "data": dict(rec["data"]),
                        "rv": int(rec["rv"]),
                        "cycle": int(rec.get("cycle") or 0),
                    }
                ledger.max_acked_rv = max(ledger.max_acked_rv, int(ev.get("max_acked_rv") or 0))
                ledger.max_observed_list_rv = max(
                    ledger.max_observed_list_rv, int(ev.get("max_observed_list_rv") or 0)
                )
                ledger.total_acked_ops = max(ledger.total_acked_ops, int(ev.get("total_acked_ops") or 0))
                ledger.max_wal_index = max(ledger.max_wal_index, int(ev.get("max_wal_index") or 0))
            elif kind == "intent":
                ledger.uncertain[ev["key"]] = {
                    "op": ev["op"],
                    "old_data": dict(ev["old_data"]) if ev["old_data"] is not None else None,
                    "new_data": dict(ev["new_data"]),
                    "old_rv": int(ev["old_rv"]),
                    "cycle": int(ev["cycle"]),
                }
            elif kind == "ack":
                key = ev["key"]
                rv = int(ev["rv"])
                ledger.uncertain.pop(key, None)
                ledger.acked[key] = {"data": dict(ev["data"]), "rv": rv, "cycle": int(ev["cycle"])}
                if rv > ledger.max_acked_rv:
                    ledger.max_acked_rv = rv
                ledger.total_acked_ops += 1
            elif kind == "disconnect":
                ledger.total_uncertain_ops += 1
                if ev.get("op") == "PUT":
                    ledger.total_uncertain_puts += 1
            elif kind == "reconcile":
                for k, rec in (ev.get("promoted") or {}).items():
                    rv = int(rec["rv"])
                    ledger.acked[k] = {
                        "data": dict(rec["data"]),
                        "rv": rv,
                        "cycle": int(rec.get("cycle") or 0),
                    }
                    if rv > ledger.max_acked_rv:
                        ledger.max_acked_rv = rv
                ledger.uncertain.clear()
                ledger.max_acked_rv = max(ledger.max_acked_rv, int(ev.get("max_acked_rv") or 0))
                list_rv = int(ev.get("list_rv") or 0)
                ledger.max_observed_list_rv = max(
                    ledger.max_observed_list_rv,
                    int(ev.get("max_observed_list_rv") or 0),
                    list_rv,
                )
            elif kind == "wal":
                ledger.max_wal_index = max(ledger.max_wal_index, int(ev.get("max_wal_index") or 0))
        return ledger


# ---------------------------------------------------------------------------
# SSH / SCP / Lima power-cut driver (zero hardcoded hostnames or keys)
# ---------------------------------------------------------------------------


class RemoteRunner:
    """Thin SSH/SCP + power-cut driver with option-injection guards."""

    def __init__(self, ssh_host: str, lima_instance: str, limactl: str, ssh_config: str = "") -> None:
        self.ssh_host = validate_ssh_host(ssh_host)
        self.lima_instance = validate_lima_instance(lima_instance)
        self.limactl = limactl
        self.ssh_config = ssh_config
        self.last_stop_issued_at: float | None = None

    def _cfg_args(self) -> list[str]:
        return ["-F", self.ssh_config] if self.ssh_config else []

    def ssh_base(self, *, local_forward: tuple[int, int] | None = None) -> list[str]:
        cmd = [
            "ssh",
            *self._cfg_args(),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=5",
            "-o",
            "ServerAliveCountMax=3",
        ]
        if local_forward is not None:
            local_port, remote_port = local_forward
            cmd.extend([
                "-o",
                "ExitOnForwardFailure=yes",
                "-L",
                f"127.0.0.1:{local_port}:127.0.0.1:{remote_port}",
            ])
        cmd.extend(["--", self.ssh_host])
        return cmd

    def ssh(
        self, cmd: list[str] | str, *, timeout: float | None = None, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        remote_cmd = cmd if isinstance(cmd, str) else " ".join(shlex.quote(c) for c in cmd)
        full = [*self.ssh_base(), remote_cmd]
        return subprocess.run(full, text=True, capture_output=True, timeout=timeout, check=check)

    def ssh_stream(
        self,
        cmd: list[str],
        *,
        local_forward: tuple[int, int] | None = None,
        stdin_pipe: bool = False,
    ) -> subprocess.Popen[str]:
        remote_cmd = " ".join(shlex.quote(c) for c in cmd)
        full = [*self.ssh_base(local_forward=local_forward), remote_cmd]
        return subprocess.Popen(
            full,
            text=True,
            stdin=subprocess.PIPE if stdin_pipe else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=1,
        )

    def scp_to(self, local_paths: list[pathlib.Path], remote_dest: str) -> None:
        cmd = [
            "scp",
            *self._cfg_args(),
            "-q",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "--",
            *[str(p) for p in local_paths],
            f"{self.ssh_host}:{remote_dest}",
        ]
        subprocess.run(cmd, check=True)

    def scp_from(self, remote_path: str, local_dest: pathlib.Path) -> None:
        cmd = [
            "scp",
            *self._cfg_args(),
            "-q",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "--",
            f"{self.ssh_host}:{remote_path}",
            str(local_dest),
        ]
        subprocess.run(cmd, check=True)

    def read_remote_boot_id(self, timeout: float = 15.0) -> str:
        res = self.ssh(["cat", "/proc/sys/kernel/random/boot_id"], timeout=timeout, check=True)
        bid = res.stdout.strip()
        if not bid:
            raise RuntimeError(f"empty boot_id returned by SSH host {self.ssh_host!r}")
        return bid

    def read_lima_boot_id(self, timeout: float = 30.0) -> str:
        if not self.lima_instance:
            raise RuntimeError("--lima-instance is required to read Lima VM boot_id")
        res = subprocess.run(
            [self.limactl, "shell", self.lima_instance, "--", "cat", "/proc/sys/kernel/random/boot_id"],
            text=True,
            capture_output=True,
            timeout=timeout,
            check=True,
        )
        bid = res.stdout.strip()
        if not bid:
            raise RuntimeError(f"empty boot_id returned by Lima instance {self.lima_instance!r}")
        return bid

    def hard_power_cut_and_boot(
        self,
        ssh_timeout_s: float = 180.0,
        *,
        before_stop: Any = None,
    ) -> str:
        """Force-power-off the Lima QEMU VM (`stop -f`) and cold-boot it (`start`)."""
        if not self.lima_instance:
            raise RuntimeError("--lima-instance is required for hard power-cut cycles")
        log(f"HARD POWER CUT: {self.limactl} stop -f {self.lima_instance}")
        if before_stop is not None:
            before_stop()
        self.last_stop_issued_at = time.monotonic()
        subprocess.run([self.limactl, "stop", "-f", self.lima_instance], check=True, timeout=120)
        log(f"COLD BOOT: {self.limactl} start {self.lima_instance}")
        subprocess.run([self.limactl, "start", self.lima_instance], check=True, timeout=240)
        return self.wait_ssh_ready(timeout_s=ssh_timeout_s)

    def wait_ssh_ready(self, timeout_s: float = 180.0) -> str:
        deadline = time.monotonic() + timeout_s
        last_err = ""
        while time.monotonic() < deadline:
            try:
                res = self.ssh(["cat", "/proc/sys/kernel/random/boot_id"], timeout=15, check=False)
                if res.returncode == 0 and res.stdout.strip():
                    return res.stdout.strip()
                last_err = res.stderr.strip() or f"rc={res.returncode}"
            except Exception as e:
                last_err = str(e)
            time.sleep(1.0)
        raise RuntimeError(f"SSH to {self.ssh_host} did not recover within {timeout_s}s (last: {last_err})")


def verify_lima_ssh_identity(runner: RemoteRunner) -> str:
    """Fail closed if SSH target and Lima VM instance do not share the same kernel boot_id."""
    ssh_boot = runner.read_remote_boot_id()
    lima_boot = runner.read_lima_boot_id()
    if ssh_boot != lima_boot:
        raise RuntimeError(
            f"REFUSING destructive power cut: SSH target {runner.ssh_host!r} boot_id={ssh_boot!r} "
            f"does NOT match Lima instance {runner.lima_instance!r} boot_id={lima_boot!r}"
        )
    return ssh_boot


def collect_local_binaries(bin_dir: pathlib.Path, fake_runtime: bool) -> list[pathlib.Path]:
    bins: list[pathlib.Path] = []
    server = bin_dir / "rustkube-server-single"
    if not server.is_file():
        raise RuntimeError(f"missing required server binary {server}")
    bins.append(server)
    cli = bin_dir / "rustkube"
    if cli.is_file():
        bins.append(cli)
    if not fake_runtime:
        for name in REQUIRED_RUNTIME_BINS:
            p = bin_dir / name
            if not p.is_file():
                raise RuntimeError(f"missing required runtime binary {p}")
            bins.append(p)
    return bins


def parse_last_json_line(stdout: str) -> dict[str, Any]:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            return json.loads(line)
    raise RuntimeError(f"no JSON summary found in output:\n{stdout[-2000:]}")


def reap_process(proc: subprocess.Popen[Any] | None, *, send_stop: bool = False) -> int | None:
    if proc is None:
        return None
    if send_stop and proc.stdin is not None:
        try:
            proc.stdin.write("stop\n")
            proc.stdin.flush()
            proc.stdin.close()
        except OSError:
            pass
    if proc.poll() is None:
        if send_stop:
            try:
                return proc.wait(timeout=30.0)
            except subprocess.TimeoutExpired:
                pass
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            return proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                return proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                return None
    return proc.returncode


# ---------------------------------------------------------------------------
# Local smoke mode (--fake-runtime)
# ---------------------------------------------------------------------------


def run_local_smoke(args: argparse.Namespace) -> int:
    """Fast local smoke mode using --fake-runtime (no Lima VM or root needed)."""
    validate_cli_args(args)
    if not args.bin_dir:
        raise RuntimeError("--local-smoke requires --bin-dir pointing to built rustkube binaries")
    bin_dir = pathlib.Path(args.bin_dir).resolve()
    collect_local_binaries(bin_dir, fake_runtime=True)
    with tempfile.TemporaryDirectory(prefix="rk-crash-smoke-") as td:
        work_dir = pathlib.Path(td)
        cmd = [
            sys.executable,
            str(NODE_AGENT_PATH),
            "run-kill-cycles",
            "--work-dir",
            str(work_dir),
            "--bin-dir",
            str(bin_dir),
            "--mode",
            "none",
            "--fake-runtime",
            "--allow-volatile-wal",
            "--wal-fdatasync",
            "--wal-segment-mib",
            str(args.wal_segment_mib),
            "--wal-slots",
            str(args.wal_slots),
            "--kill-cycles",
            str(args.kill_cycles),
            "--writes-per-cycle",
            str(args.writes_per_cycle),
            "--api-port",
            str(args.api_port),
            "--metrics-port",
            str(args.metrics_port),
        ]
        res = subprocess.run(cmd, text=True, capture_output=True)
        if res.returncode != 0:
            sys.stderr.write(res.stderr)
            raise RuntimeError(f"local smoke failed (rc={res.returncode})")
        summary = parse_last_json_line(res.stdout)
        print(json.dumps({"mode": "local-smoke", "kill_phase": summary}, indent=2))
        return 0


# ---------------------------------------------------------------------------
# Phase B: Host-driven power-cut cycle over SSH local port forward (-L)
# ---------------------------------------------------------------------------


def run_powercut_cycle(
    runner: RemoteRunner,
    *,
    cycle: int,
    remote_work: str,
    remote_bin: str,
    host_ledger: HostLedger,
    host_tmp_dir: pathlib.Path,
    expected_pod_uid: str,
    args: argparse.Namespace,
    verify_only: bool,
    prior_cycle_wrote: bool,
    active_procs: list[subprocess.Popen[Any]],
    gate_timeout_s: float = 120.0,
    writer_join_timeout_s: float = 20.0,
    ssh_exit_timeout_s: float = 30.0,
) -> tuple[dict[str, Any], int]:
    """Execute one Phase B boot -> host verify -> (host POST+PUT storm + hard power cut).

    ALL API writes and ground-truth ledger recording happen on the HOST over an
    mTLS SSH local port forward (`-L`). Returns (cycle_info_dict, acks_before_cut).
    """
    local_port = pick_free_local_port()
    cmd = [
        "python3",
        f"{remote_work}/node_agent.py",
        "powercut-worker",
        "--work-dir",
        remote_work,
        "--bin-dir",
        remote_bin,
        "--mode",
        args.mode,
        "--api-port",
        str(args.api_port),
        "--metrics-port",
        str(args.metrics_port),
        "--reg-port",
        str(args.reg_port),
        "--wal-segment-mib",
        str(args.wal_segment_mib),
        "--wal-slots",
        str(args.wal_slots),
        "--cycle",
        str(cycle),
    ]
    if expected_pod_uid:
        cmd.extend(["--expected-pod-uid", expected_pod_uid])
    if args.cni_bin_dir:
        cmd.extend(["--cni-bin-dir", args.cni_bin_dir])
    if args.wal_fdatasync:
        cmd.append("--wal-fdatasync")

    proc = runner.ssh_stream(cmd, local_forward=(local_port, args.api_port), stdin_pipe=True)
    active_procs.append(proc)
    stderr_lines: list[str] = []
    ready_ev: dict[str, Any] | None = None
    eof_seen = False
    eof_at: float | None = None
    worker_error_seen = False
    shutdown_sentinel_seen = False
    ready_signal = threading.Event()
    worker_exited = threading.Event()
    power_cut_started = threading.Event()
    clean_stop_requested = threading.Event()
    stream_errors: list[str] = []
    ev_lock = threading.Lock()
    write_lock = threading.Lock()
    write_cond = threading.Condition(write_lock)

    def drain_stderr() -> None:
        if proc.stderr is None:
            return
        for line in proc.stderr:
            stderr_lines.append(line)
            if args.verbose:
                sys.stderr.write(f"  [vm] {line}")
                sys.stderr.flush()

    def drain_stdout() -> None:
        nonlocal ready_ev, eof_seen, eof_at, worker_error_seen, shutdown_sentinel_seen
        if proc.stdout is not None:
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ev_type = ev.get("event")
                if ev_type == "ready":
                    with ev_lock:
                        ready_ev = ev
                    ready_signal.set()
                elif ev_type == "error":
                    with ev_lock:
                        worker_error_seen = True
                        stream_errors.append(f"powercut-worker error event: {ev.get('error')!r}")
                    worker_exited.set()
                    ready_signal.set()
                    with write_cond:
                        write_cond.notify_all()
                elif ev_type == "shutdown":
                    unexpected_shutdown = False
                    with ev_lock:
                        if not clean_stop_requested.is_set():
                            shutdown_sentinel_seen = True
                            unexpected_shutdown = True
                            stream_errors.append(
                                "unexpected clean-shutdown sentinel from powercut-worker before clean stop"
                            )
                    if unexpected_shutdown:
                        worker_exited.set()
                        ready_signal.set()
                        with write_cond:
                            write_cond.notify_all()
        # EOF on powercut-worker stdout!
        eof_ts = time.monotonic()
        with ev_lock:
            eof_seen = True
            eof_at = eof_ts
            if not power_cut_started.is_set() and not clean_stop_requested.is_set():
                stream_errors.append("premature EOF from powercut-worker before power cut / clean stop")
        worker_exited.set()
        ready_signal.set()
        with write_cond:
            write_cond.notify_all()

    t_err = threading.Thread(target=drain_stderr, daemon=True)
    t_out = threading.Thread(target=drain_stdout, daemon=True)
    t_err.start()
    t_out.start()

    try:
        # 1. Wait for VM server + runtime + pod recovery and bridge readiness.
        if not ready_signal.wait(timeout=240.0):
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(f"powercut cycle {cycle}: timed out waiting for VM worker ready\n{tail}")

        with ev_lock:
            rec_copy = dict(ready_ev) if ready_ev is not None else None
            s_errs = list(stream_errors)
        if rec_copy is None or s_errs or worker_exited.is_set() or proc.poll() is not None:
            rc = reap_process(proc)
            t_out.join(timeout=5.0)
            t_err.join(timeout=5.0)
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(
                f"powercut cycle {cycle}: worker failed/exited prematurely (rc={rc}): {s_errs}\n{tail}"
            )

        # 2. Fetch admin.kubeconfig once onto host (0700 temp dir) and build host mTLS client.
        host_kubeconfig = host_tmp_dir / "admin.kubeconfig"
        host_tls_dir = host_tmp_dir / "tls"
        if not host_kubeconfig.is_file():
            runner.scp_from(f"{remote_work}/data/admin.kubeconfig", host_kubeconfig)
            os.chmod(host_kubeconfig, 0o600)
        client = node_agent.K8sClient.from_kubeconfig(
            host_kubeconfig,
            host_tls_dir,
            host_override="127.0.0.1",
            port_override=local_port,
        )

        # 3. Verify FULL host ledger + monotonic list RV + WAL progress + Pod Ready from the HOST!
        lst_st, lst = client.list_configmaps()
        if lst_st != 200:
            raise RuntimeError(f"powercut cycle {cycle}: host list_configmaps failed HTTP {lst_st}")
        list_rv = node_agent.parse_positive_int_rv(lst, f"powercut cycle {cycle} host list_configmaps")
        obs_map = {item["metadata"]["name"]: item for item in (lst.get("items") or [])}

        exp_acked, exp_uncertain, max_acked_rv, min_list_rv = host_ledger.snapshot_for_verify()
        errs = node_agent.verify_ledger_against_items(
            exp_acked,
            obs_map,
            list_rv,
            max_acked_rv,
            uncertain=exp_uncertain,
            min_list_rv=min_list_rv,
        )
        if errs:
            raise RuntimeError(f"powercut cycle {cycle}: host durability verification FAILED: {errs[:10]}")

        reconcile_stats = host_ledger.reconcile_after_verify(obs_map, list_rv)

        # P2-2: Verify WAL binary progress on any filesystem.
        wal_info = rec_copy.get("wal_nocow") or {}
        wal_idx = int(wal_info.get("max_index") or 0)
        if wal_idx < host_ledger.max_wal_index:
            raise RuntimeError(
                f"powercut cycle {cycle}: WAL max_index regressed ({wal_idx} < {host_ledger.max_wal_index})"
            )
        if prior_cycle_wrote and wal_idx <= host_ledger.max_wal_index:
            raise RuntimeError(
                f"powercut cycle {cycle}: WAL max_index did not advance after prior writes "
                f"(prev={host_ledger.max_wal_index}, now={wal_idx})"
            )
        host_ledger.record_wal_index(wal_idx)

        # P1-5: Explicitly verify Pod Ready condition + container readiness + UID from the host!
        pst, host_pod = client.get_pod(node_agent.POD_NAME)
        if pst != 200:
            raise RuntimeError(f"powercut cycle {cycle}: host GET pod failed HTTP {pst}")
        pod_uid = str((host_pod.get("metadata") or {}).get("uid") or "")
        pod_st = host_pod.get("status") or {}
        cs_list = pod_st.get("containerStatuses") or []
        if expected_pod_uid and pod_uid != expected_pod_uid:
            raise RuntimeError(f"powercut cycle {cycle}: pod UID mismatch ({expected_pod_uid} -> {pod_uid})")
        if pod_st.get("phase") != "Running":
            raise RuntimeError(f"powercut cycle {cycle}: pod not Running (phase={pod_st.get('phase')!r})")
        if not node_agent.pod_ready_condition(host_pod) or not rec_copy.get("pod_ready_condition"):
            raise RuntimeError(
                f"powercut cycle {cycle}: Pod Ready condition is not True (conditions={pod_st.get('conditions')!r})"
            )
        if not cs_list or cs_list[0].get("ready") is not True:
            raise RuntimeError(f"powercut cycle {cycle}: container not ready ({cs_list!r})")

        rec_copy["verified_keys"] = len(host_ledger.acked)
        rec_copy["observed_keys"] = len(obs_map)
        rec_copy["list_rv"] = list_rv
        rec_copy["reconcile_stats"] = reconcile_stats

        if verify_only:
            clean_stop_requested.set()
            rc = reap_process(proc, send_stop=True)
            t_out.join(timeout=10.0)
            t_err.join(timeout=10.0)
            if rc != 0:
                tail = "".join(stderr_lines[-40:])
                raise RuntimeError(f"powercut final verification worker exited non-zero (rc={rc})\n{tail}")
            return rec_copy, 0

        # Ensure rolling ConfigMaps exist (e.g. if --kill-cycles 0) and sync state from obs_map.
        rolling_state: dict[str, dict[str, Any]] = {}
        for idx, rname in enumerate(node_agent.ROLLING_KEYS):
            robj = obs_map.get(rname)
            if robj is None:
                rdata = node_agent.make_cm_data(f"pc-rolling-{idx}", 0, 0)
                host_ledger.record_intent(rname, "POST", None, rdata, 0, cycle)
                st_r, raw_r = client.create_configmap_raw(rname, rdata, 0)
                if st_r not in (200, 201):
                    raise RuntimeError(f"powercut cycle {cycle}: seed {rname} failed HTTP {st_r}")
                _obj_r, rv_r = node_agent.parse_acked_write_response(st_r, raw_r, f"seed {rname}")
                host_ledger.promote_acked(rname, rdata, rv_r, cycle)
                rolling_state[rname] = {"data": rdata, "rv": rv_r, "seq": 0}
            else:
                r_data = dict(robj["data"])
                r_rv = node_agent.parse_positive_int_rv(robj, f"powercut cycle {cycle} {rname}")
                r_seq = int(r_data.get("seq", "0")) if str(r_data.get("seq", "")).isdigit() else 0
                rolling_state[rname] = {"data": r_data, "rv": r_rv, "seq": r_seq}

        # P1-7: Confirm Lima VM identity matches this worker's boot_id before starting live writes / power cut!
        old_boot_id = str(rec_copy.get("boot_id") or "")
        lima_boot_now = runner.read_lima_boot_id()
        if not old_boot_id or lima_boot_now != old_boot_id:
            reap_process(proc, send_stop=True)
            raise RuntimeError(
                f"powercut cycle {cycle}: Lima boot_id {lima_boot_now!r} != worker boot_id {old_boot_id!r}"
            )

        # 4. Run HOST-SIDE concurrent POST + PUT writers directly over the mTLS SSH tunnel!
        stop_writers = threading.Event()
        abort_writers = threading.Event()
        acks_this_cycle = 0
        put_acks_this_cycle = 0
        in_flight_writes = 0
        put_in_flight_writes = 0
        cut_issued_at: float | None = None
        fatal_errors: list[str] = []
        seq_counter = [0]

        def _is_post_cut_uncertain(rpc_returned_at: float) -> bool:
            """Return True iff the RPC returned at/after limactl stop -f was armed."""
            return (
                power_cut_started.is_set()
                and cut_issued_at is not None
                and rpc_returned_at >= cut_issued_at
            )

        def _record_fatal(msg: str) -> None:
            with write_lock:
                fatal_errors.append(msg)
                abort_writers.set()
                stop_writers.set()
                write_cond.notify_all()

        def host_post_worker(worker_id: int) -> None:
            nonlocal acks_this_cycle, in_flight_writes
            try:
                last_rv = 0
                while not stop_writers.is_set() and not abort_writers.is_set():
                    with write_lock:
                        if fatal_errors or abort_writers.is_set() or worker_exited.is_set() or stop_writers.is_set():
                            return
                        seq = seq_counter[0]
                        seq_counter[0] += 1
                        cm_name = f"cm-p{cycle:02d}-{seq:05d}"
                        cm_data = node_agent.make_cm_data(f"pc-w{worker_id}", cycle, seq)
                    # Durably flush intent to host ledger BEFORE sending HTTP request!
                    host_ledger.record_intent(cm_name, "POST", None, cm_data, 0, cycle)
                    with write_lock:
                        if fatal_errors or abort_writers.is_set() or worker_exited.is_set() or stop_writers.is_set():
                            return
                        in_flight_writes += 1
                        write_cond.notify_all()

                    transport_exc: BaseException | None = None
                    st_code = 0
                    raw_body = b""
                    rpc_returned_at = 0.0
                    try:
                        st_code, raw_body = client.create_configmap_raw(cm_name, cm_data, cycle, timeout=10.0)
                    except node_agent.TRANSPORT_ERRORS as exc:
                        transport_exc = exc
                    finally:
                        rpc_returned_at = time.monotonic()
                        # Strictly decrement HTTP in-flight counter immediately on RPC return/error,
                        # BEFORE HostLedger fsync or ACK state updates!
                        with write_lock:
                            in_flight_writes -= 1
                            write_cond.notify_all()

                    if transport_exc is not None:
                        with write_lock:
                            if not _is_post_cut_uncertain(rpc_returned_at):
                                fatal_errors.append(
                                    f"powercut cycle {cycle}: POST {cm_name} transport error before power cut: {transport_exc}"
                                )
                                abort_writers.set()
                                stop_writers.set()
                                write_cond.notify_all()
                        host_ledger.mark_disconnected(cm_name, "POST")
                        break

                    if st_code in (200, 201):
                        # NEVER catch/downgrade malformed 200/201 to uncertain!
                        try:
                            _obj, rv = node_agent.parse_acked_write_response(
                                st_code, raw_body, f"powercut cycle {cycle} POST {cm_name}"
                            )
                        except node_agent.ProtocolViolationError as exc:
                            _record_fatal(str(exc))
                            return
                        if last_rv > 0 and rv <= last_rv:
                            _record_fatal(
                                f"powercut cycle {cycle}: sequential POST {cm_name} RV regressed ({rv} <= {last_rv})"
                            )
                            return
                        last_rv = rv
                        host_ledger.promote_acked(cm_name, cm_data, rv, cycle)
                        with write_lock:
                            acks_this_cycle += 1
                            write_cond.notify_all()
                    else:
                        with write_lock:
                            if not _is_post_cut_uncertain(rpc_returned_at):
                                fatal_errors.append(
                                    f"powercut cycle {cycle}: POST {cm_name} unexpected HTTP {st_code} before power cut: "
                                    f"{raw_body[:200]!r}"
                                )
                                abort_writers.set()
                                stop_writers.set()
                                write_cond.notify_all()
                        host_ledger.mark_disconnected(cm_name, "POST")
                        break
            except Exception as exc:
                _record_fatal(
                    f"powercut cycle {cycle}: host POST worker-{worker_id} unexpected {type(exc).__name__}: {exc}"
                )

        def host_put_worker(rname: str, worker_idx: int) -> None:
            nonlocal acks_this_cycle, put_acks_this_cycle, in_flight_writes, put_in_flight_writes
            try:
                while not stop_writers.is_set() and not abort_writers.is_set():
                    with write_lock:
                        if fatal_errors or abort_writers.is_set() or worker_exited.is_set() or stop_writers.is_set():
                            return
                        cur = rolling_state[rname]
                        old_data = dict(cur["data"])
                        old_rv = int(cur["rv"])
                        next_seq = int(cur["seq"]) + 1
                        cur["seq"] = next_seq
                        new_data = node_agent.make_cm_data(f"pc-rolling-{worker_idx}", cycle, next_seq)
                    # Flush PUT intent (old_data + new_data) to host ledger BEFORE RPC!
                    host_ledger.record_intent(rname, "PUT", old_data, new_data, old_rv, cycle)
                    with write_lock:
                        if fatal_errors or abort_writers.is_set() or worker_exited.is_set() or stop_writers.is_set():
                            return
                        in_flight_writes += 1
                        put_in_flight_writes += 1
                        write_cond.notify_all()

                    transport_exc: BaseException | None = None
                    st_code = 0
                    raw_body = b""
                    rpc_returned_at = 0.0
                    try:
                        st_code, raw_body = client.put_configmap_raw(
                            rname, new_data, cycle, rv=str(old_rv), timeout=10.0
                        )
                    except node_agent.TRANSPORT_ERRORS as exc:
                        transport_exc = exc
                    finally:
                        rpc_returned_at = time.monotonic()
                        # Strictly decrement HTTP in-flight counters immediately on RPC return/error,
                        # BEFORE HostLedger fsync or ACK state updates!
                        with write_lock:
                            in_flight_writes -= 1
                            put_in_flight_writes -= 1
                            write_cond.notify_all()

                    if transport_exc is not None:
                        with write_lock:
                            if not _is_post_cut_uncertain(rpc_returned_at):
                                fatal_errors.append(
                                    f"powercut cycle {cycle}: PUT {rname} transport error before power cut: {transport_exc}"
                                )
                                abort_writers.set()
                                stop_writers.set()
                                write_cond.notify_all()
                        host_ledger.mark_disconnected(rname, "PUT")
                        break

                    if st_code in (200, 201):
                        # NEVER downgrade malformed 200/201 to uncertain!
                        try:
                            _obj, new_rv = node_agent.parse_acked_write_response(
                                st_code, raw_body, f"powercut cycle {cycle} PUT {rname}"
                            )
                        except node_agent.ProtocolViolationError as exc:
                            _record_fatal(str(exc))
                            return
                        # Sequential PUT must strictly advance predecessor RV!
                        if new_rv <= old_rv:
                            _record_fatal(
                                f"powercut cycle {cycle}: sequential PUT {rname} RV regressed ({new_rv} <= {old_rv})"
                            )
                            return
                        host_ledger.promote_acked(rname, new_data, new_rv, cycle)
                        with write_lock:
                            rolling_state[rname]["data"] = new_data
                            rolling_state[rname]["rv"] = new_rv
                            acks_this_cycle += 1
                            put_acks_this_cycle += 1
                            write_cond.notify_all()
                    else:
                        with write_lock:
                            if not _is_post_cut_uncertain(rpc_returned_at):
                                fatal_errors.append(
                                    f"powercut cycle {cycle}: PUT {rname} unexpected HTTP {st_code} before power cut: "
                                    f"{raw_body[:200]!r}"
                                )
                                abort_writers.set()
                                stop_writers.set()
                                write_cond.notify_all()
                        host_ledger.mark_disconnected(rname, "PUT")
                        break
            except Exception as exc:
                _record_fatal(
                    f"powercut cycle {cycle}: host PUT worker-{worker_idx} ({rname}) unexpected "
                    f"{type(exc).__name__}: {exc}"
                )

        writers = [
            threading.Thread(target=host_post_worker, args=(0,), name="phase-b-post-0", daemon=True),
            threading.Thread(target=host_post_worker, args=(1,), name="phase-b-post-1", daemon=True),
            threading.Thread(
                target=host_put_worker,
                args=(node_agent.ROLLING_KEYS[0], 0),
                name=f"phase-b-put-0-{node_agent.ROLLING_KEYS[0]}",
                daemon=True,
            ),
            threading.Thread(
                target=host_put_worker,
                args=(node_agent.ROLLING_KEYS[1], 1),
                name=f"phase-b-put-1-{node_agent.ROLLING_KEYS[1]}",
                daemon=True,
            ),
        ]
        for w in writers:
            w.start()

        writers_joined = False
        stalled_writers: list[str] = []

        def _stop_and_join_writers() -> list[str]:
            nonlocal writers_joined, stalled_writers
            stop_writers.set()
            if writers_joined:
                return stalled_writers
            join_deadline = time.monotonic() + writer_join_timeout_s
            for w in writers:
                w.join(timeout=max(0.0, join_deadline - time.monotonic()))
            stalled_writers = [w.name for w in writers if w.is_alive()]
            writers_joined = True
            return stalled_writers

        try:
            # Wait until >= powercut_writes acks + >= 1 PUT ack + LIVE in_flight > 0 AND put_in_flight > 0!
            deadline = time.monotonic() + gate_timeout_s
            with write_cond:
                while (
                    not fatal_errors
                    and not abort_writers.is_set()
                    and not worker_exited.is_set()
                    and not (
                        acks_this_cycle >= args.powercut_writes
                        and put_acks_this_cycle >= 1
                        and in_flight_writes > 0
                        and put_in_flight_writes > 0
                    )
                ):
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    write_cond.wait(timeout=min(rem, 0.25))

                pre_cut_fatal = list(fatal_errors)
                in_flight_at_cut = in_flight_writes
                put_in_flight_at_cut = put_in_flight_writes
                acks_at_cut = acks_this_cycle
                put_acks_at_cut = put_acks_this_cycle
                with ev_lock:
                    s_errs = list(stream_errors)
                    pre_eof_seen = eof_seen
                    pre_worker_rc = proc.poll()
                    pre_worker_exited = worker_exited.is_set()

            if pre_cut_fatal or abort_writers.is_set() or s_errs or pre_eof_seen or pre_worker_exited or pre_worker_rc is not None:
                _stop_and_join_writers()
                rc = reap_process(proc)
                tail = "".join(stderr_lines[-40:])
                raise RuntimeError(
                    f"powercut cycle {cycle}: fatal failure before power cut (rc={rc}, eof_seen={pre_eof_seen}): "
                    f"fatal={pre_cut_fatal}, stream={s_errs}\n{tail}"
                )
            if (
                acks_at_cut < args.powercut_writes
                or put_acks_at_cut < 1
                or in_flight_at_cut <= 0
                or put_in_flight_at_cut <= 0
            ):
                _stop_and_join_writers()
                clean_stop_requested.set()
                reap_process(proc, send_stop=True)
                raise RuntimeError(
                    f"powercut cycle {cycle}: timed out waiting for live write storm "
                    f"(acks={acks_at_cut}/{args.powercut_writes}, put_acks={put_acks_at_cut}, "
                    f"in_flight={in_flight_at_cut}, put_in_flight={put_in_flight_at_cut})"
                )

            # 5. Log before final lock-verified trigger so no I/O sits between gate verification and power cut!
            log(
                f"powercut cycle {cycle}: verified={rec_copy['verified_keys']} keys, "
                f"pod_uid={rec_copy['pod_uid']}, rv={rec_copy['list_rv']}, "
                f"host_acks={acks_at_cut}+ (puts={put_acks_at_cut}+), "
                f"in_flight={in_flight_at_cut} (put_in_flight={put_in_flight_at_cut}) -> pulling VM power!"
            )

            def _verify_live_before_cut(phase_label: str, *, arm_power_cut: bool = False) -> None:
                nonlocal cut_issued_at, in_flight_at_cut, put_in_flight_at_cut, acks_at_cut, put_acks_at_cut
                with write_cond:
                    wait_dl = min(deadline, time.monotonic() + min(gate_timeout_s, 10.0))
                    while (
                        not fatal_errors
                        and not abort_writers.is_set()
                        and not worker_exited.is_set()
                        and not (in_flight_writes > 0 and put_in_flight_writes > 0)
                    ):
                        rem = wait_dl - time.monotonic()
                        if rem <= 0:
                            break
                        write_cond.wait(timeout=min(rem, 0.1))
                    if fatal_errors or abort_writers.is_set():
                        raise RuntimeError(
                            f"powercut cycle {cycle}: fatal failure {phase_label}: fatal={list(fatal_errors)}"
                        )
                    if in_flight_writes <= 0 or put_in_flight_writes <= 0:
                        raise RuntimeError(
                            f"powercut cycle {cycle}: no live PUT in flight {phase_label} "
                            f"(in_flight={in_flight_writes}, put_in_flight={put_in_flight_writes})"
                        )
                    in_flight_at_cut = in_flight_writes
                    put_in_flight_at_cut = put_in_flight_writes
                    acks_at_cut = acks_this_cycle
                    put_acks_at_cut = put_acks_this_cycle
                    with ev_lock:
                        cur_rc = proc.poll()
                        if eof_seen or stream_errors or worker_exited.is_set() or cur_rc is not None:
                            raise RuntimeError(
                                f"powercut cycle {cycle}: worker exited {phase_label} "
                                f"(eof_seen={eof_seen}, rc={cur_rc}, stream={list(stream_errors)})"
                            )
                        if arm_power_cut:
                            cut_issued_at = time.monotonic()
                            power_cut_started.set()

            # Preliminary gate: do NOT arm power_cut_started here; arm ONLY inside _before_stop!
            _verify_live_before_cut("immediately before power cut", arm_power_cut=False)

            def _before_stop() -> None:
                _verify_live_before_cut("immediately before limactl stop -f", arm_power_cut=True)

            runner.last_stop_issued_at = None
            new_boot_id = runner.hard_power_cut_and_boot(before_stop=_before_stop)
        finally:
            _stop_and_join_writers()

        if stalled_writers:
            raise RuntimeError(
                f"powercut cycle {cycle}: {len(stalled_writers)} writer thread(s) still alive after "
                f"{writer_join_timeout_s:.1f}s join deadline: {stalled_writers}"
            )

        # Wait for the worker SSH process to exit AND stdout EOF independently BEFORE cleanup
        # (outer `finally: reap_process(proc)`), so our own SIGTERM (-15) can never be accepted
        # as evidence of an abrupt power-cut disconnect.
        ssh_deadline = time.monotonic() + ssh_exit_timeout_s
        try:
            worker_rc = proc.wait(timeout=ssh_exit_timeout_s)
        except subprocess.TimeoutExpired:
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(
                f"powercut cycle {cycle}: powercut-worker SSH process did not exit independently within "
                f"{ssh_exit_timeout_s:.1f}s after limactl stop -f (still alive before cleanup)\n{tail}"
            )

        eof_timeout = max(min(1.0, ssh_exit_timeout_s), ssh_deadline - time.monotonic())
        t_out.join(timeout=eof_timeout)
        if t_out.is_alive():
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(
                f"powercut cycle {cycle}: powercut-worker SSH stdout did not reach EOF independently within "
                f"{ssh_exit_timeout_s:.1f}s after limactl stop -f (rc={worker_rc})\n{tail}"
            )
        t_err.join(timeout=min(5.0, max(0.1, ssh_deadline - time.monotonic())))

        with ev_lock:
            post_stream_errors = list(stream_errors)
            observed_eof_seen = eof_seen
            observed_eof_at = eof_at
            observed_worker_error = worker_error_seen
            observed_shutdown_sentinel = shutdown_sentinel_seen
        effective_cut_at = max(cut_issued_at or 0.0, getattr(runner, "last_stop_issued_at", 0.0) or 0.0)

        if observed_worker_error or observed_shutdown_sentinel:
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(
                f"powercut cycle {cycle}: powercut-worker emitted error/premature-shutdown "
                f"(rc={worker_rc}, errors={post_stream_errors})\n{tail}"
            )
        if not observed_eof_seen or observed_eof_at is None:
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(
                f"powercut cycle {cycle}: powercut-worker SSH stdout did not report EOF independently "
                f"(rc={worker_rc})\n{tail}"
            )
        if observed_eof_at < effective_cut_at:
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(
                f"powercut cycle {cycle}: powercut-worker SSH EOF occurred BEFORE limactl stop -f "
                f"(eof_at={observed_eof_at:.6f} < cut_issued_at={effective_cut_at:.6f}, rc={worker_rc})\n{tail}"
            )
        if post_stream_errors:
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(
                f"powercut cycle {cycle}: powercut-worker emitted error/premature-shutdown "
                f"(rc={worker_rc}, errors={post_stream_errors})\n{tail}"
            )
        if worker_rc is None or worker_rc == 0:
            tail = "".join(stderr_lines[-40:])
            raise RuntimeError(
                f"powercut cycle {cycle}: powercut-worker SSH exited cleanly (rc={worker_rc}) instead of "
                f"abrupt power-cut disconnect\n{tail}"
            )

        with write_lock:
            post_cut_fatal = list(fatal_errors)
            final_acks = acks_this_cycle
            final_put_acks = put_acks_this_cycle
        if post_cut_fatal:
            raise RuntimeError(f"powercut cycle {cycle}: fatal protocol/write error during cut: {post_cut_fatal[:5]}")

        if new_boot_id == old_boot_id:
            raise RuntimeError(f"powercut cycle {cycle}: boot_id did NOT change across power cut ({old_boot_id})")
        lima_boot_after = runner.read_lima_boot_id()
        if lima_boot_after != new_boot_id:
            raise RuntimeError(
                f"powercut cycle {cycle}: post-boot SSH boot_id {new_boot_id!r} != Lima boot_id {lima_boot_after!r}"
            )

        rec_copy["next_boot_id"] = new_boot_id
        rec_copy["in_flight_at_cut"] = in_flight_at_cut
        rec_copy["put_in_flight_at_cut"] = put_in_flight_at_cut
        rec_copy["put_acks_before_cut"] = final_put_acks
        rec_copy["uncertain_after_cut"] = len(host_ledger.uncertain)
        rec_copy["worker_rc_after_cut"] = worker_rc
        return rec_copy, final_acks
    finally:
        reap_process(proc)
        if proc in active_procs:
            active_procs.remove(proc)


# ---------------------------------------------------------------------------
# Remote orchestrator (Phase A + Phase B under unified cleanup scope)
# ---------------------------------------------------------------------------


def run_remote(args: argparse.Namespace) -> int:
    # Validate ALL local inputs, phase counts, SSH/Lima flags, and binaries BEFORE touching remote host!
    validate_cli_args(args)
    ssh_host = args.ssh_host or os.environ.get("RK_CRASH_SSH_HOST", "")
    ssh_config = args.ssh_config or os.environ.get("RK_CRASH_SSH_CONFIG", "")
    lima_instance = args.lima_instance or os.environ.get("RK_CRASH_LIMA_INSTANCE", "")
    limactl = args.limactl or os.environ.get("RK_CRASH_LIMACTL", "") or shutil.which("limactl") or "limactl"
    if not ssh_host:
        raise RuntimeError("pass --ssh-host <host> (or set RK_CRASH_SSH_HOST), or use --local-smoke")
    if args.powercut_cycles > 0 and not lima_instance:
        raise RuntimeError("pass --lima-instance <name> (or set RK_CRASH_LIMA_INSTANCE) when --powercut-cycles > 0")

    runner = RemoteRunner(ssh_host=ssh_host, lima_instance=lima_instance, limactl=limactl, ssh_config=ssh_config)
    local_bins: list[pathlib.Path] = []
    if args.bin_dir:
        local_bins = collect_local_binaries(pathlib.Path(args.bin_dir).resolve(), fake_runtime=False)

    # P1-7: Verify Lima VM identity matches SSH target BEFORE any remote setup or destructive actions!
    verified_boot_id = ""
    if args.powercut_cycles > 0:
        verified_boot_id = verify_lima_ssh_identity(runner)
        log(f"verified Lima instance {lima_instance!r} == SSH target {ssh_host!r} (boot_id={verified_boot_id})")

    remote_base = args.work_dir.rstrip("/")
    remote_run_dir = ""
    active_procs: list[subprocess.Popen[Any]] = []
    host_tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix="rk-crash-host-"))
    os.chmod(host_tmp_dir, 0o700)

    # P2-4: Unified try/finally wrapping remote run-dir creation, upload, prepare, Phase A, and Phase B!
    try:
        # P1-6: Never rm -rf the caller's --work-dir! Create a unique per-run subdirectory beneath it.
        log(f"connecting to {ssh_host} and creating unique run dir beneath {remote_base}")
        runner.ssh(["mkdir", "-p", "--", remote_base])
        mk_res = runner.ssh(["mktemp", "-d", f"{remote_base}/{RUN_DIR_PREFIX}XXXXXX"])
        remote_run_dir = validate_run_dir_under_base(mk_res.stdout.strip(), remote_base)
        remote_bin = (args.remote_bin_dir or f"{remote_run_dir}/bin").rstrip("/")
        runner.ssh(["mkdir", "-p", "--", remote_bin])
        runner.scp_to([NODE_AGENT_PATH], f"{remote_run_dir}/node_agent.py")

        if local_bins:
            log(f"uploading {len(local_bins)} binaries to {ssh_host}:{remote_bin}")
            runner.scp_to(local_bins, f"{remote_bin}/")
            runner.ssh(["chmod", "+x", "--", *[f"{remote_bin}/{b.name}" for b in local_bins]])

        prep_cmd = ["python3", f"{remote_run_dir}/node_agent.py", "prepare", "--work-dir", remote_run_dir]
        if args.busybox:
            prep_cmd.extend(["--busybox", args.busybox])
        if args.cni_bin_dir:
            prep_cmd.extend(["--cni-bin-dir", args.cni_bin_dir])
        prep_res = runner.ssh(prep_cmd, timeout=120, check=False)
        if prep_res.returncode != 0:
            raise RuntimeError(f"remote prepare failed:\n{prep_res.stderr}\n{prep_res.stdout}")
        prep_info = parse_last_json_line(prep_res.stdout)
        log(f"remote prepared: dir={remote_run_dir} fs={prep_info['fs_type']} boot_id={prep_info['boot_id']}")

        report: dict[str, Any] = {
            "remote_run_dir": remote_run_dir,
            "verified_initial_boot_id": verified_boot_id or prep_info["boot_id"],
            "prepare": prep_info,
            "kill_phase": None,
            "powercut_phase": None,
        }
        host_ledger = HostLedger(host_tmp_dir / "host-ledger.jsonl")
        expected_pod_uid = ""
        had_prior_writes = False

        # ---- Phase A: N kill -9 cycles ----
        if args.kill_cycles > 0:
            log(f"Phase A: running {args.kill_cycles} kill -9 cycles ({args.writes_per_cycle}+ POST/PUT writes/cycle)")
            kill_cmd = [
                "python3",
                f"{remote_run_dir}/node_agent.py",
                "run-kill-cycles",
                "--work-dir",
                remote_run_dir,
                "--bin-dir",
                remote_bin,
                "--mode",
                args.mode,
                "--api-port",
                str(args.api_port),
                "--metrics-port",
                str(args.metrics_port),
                "--reg-port",
                str(args.reg_port),
                "--wal-segment-mib",
                str(args.wal_segment_mib),
                "--wal-slots",
                str(args.wal_slots),
                "--kill-cycles",
                str(args.kill_cycles),
                "--writes-per-cycle",
                str(args.writes_per_cycle),
                "--ledger-out",
                f"{remote_run_dir}/kill-ledger.json",
            ]
            if args.cni_bin_dir:
                kill_cmd.extend(["--cni-bin-dir", args.cni_bin_dir])
            if args.wal_fdatasync:
                kill_cmd.append("--wal-fdatasync")

            kproc = runner.ssh_stream(kill_cmd)
            active_procs.append(kproc)
            k_stdout_lines: list[str] = []
            k_stderr_lines: list[str] = []

            def _read_kerr() -> None:
                if kproc.stderr is None:
                    return
                for line in kproc.stderr:
                    k_stderr_lines.append(line)
                    sys.stderr.write(f"  [vm] {line}")
                    sys.stderr.flush()

            def _read_kout() -> None:
                if kproc.stdout is None:
                    return
                for line in kproc.stdout:
                    k_stdout_lines.append(line)

            te = threading.Thread(target=_read_kerr, daemon=True)
            to = threading.Thread(target=_read_kout, daemon=True)
            te.start()
            to.start()
            try:
                rc = kproc.wait(timeout=args.kill_timeout)
            finally:
                reap_process(kproc)
                if kproc in active_procs:
                    active_procs.remove(kproc)
            te.join(timeout=10)
            to.join(timeout=10)
            if rc != 0:
                raise RuntimeError(f"Phase A kill -9 failed (rc={rc}):\n{''.join(k_stderr_lines[-50:])}")

            kill_summary = parse_last_json_line("".join(k_stdout_lines))
            report["kill_phase"] = kill_summary
            log(
                f"Phase A PASSED: {kill_summary['kill_cycles_passed']} kill -9 cycles, "
                f"{kill_summary['unique_acked_keys']} keys / {kill_summary['total_acked_ops']} acked ops, "
                f"min_in_flight={kill_summary['min_in_flight_at_kill']}, "
                f"uncertain_puts={kill_summary['total_uncertain_puts']}, "
                f"0 lost, pod pid={kill_summary['pod_pid']} restarts={kill_summary['pod_restart_count']}"
            )

            # Pull kill-phase ledger & kubeconfig onto host as ground truth for Phase B!
            tmp_ledger = host_tmp_dir / "kill-ledger.json"
            runner.scp_from(f"{remote_run_dir}/kill-ledger.json", tmp_ledger)
            loaded = json.loads(tmp_ledger.read_text())
            host_ledger.seed_from_phase_a(loaded)
            expected_pod_uid = str(kill_summary["pod_uid"])
            had_prior_writes = True

        # ---- Phase B: M hard QEMU power cuts (host-side API client & ledger) ----
        if args.powercut_cycles > 0:
            log(f"Phase B: running {args.powercut_cycles} hard QEMU power cuts ({args.powercut_writes}+ host writes/cut)")
            t_pc_start = time.monotonic()
            pc_events: list[dict[str, Any]] = []
            pc_total_new_acks = 0
            boot_ids_seen: list[str] = []

            for p in range(1, args.powercut_cycles + 1):
                rec, n_acks = run_powercut_cycle(
                    runner,
                    cycle=p,
                    remote_work=remote_run_dir,
                    remote_bin=remote_bin,
                    host_ledger=host_ledger,
                    host_tmp_dir=host_tmp_dir,
                    expected_pod_uid=expected_pod_uid,
                    args=args,
                    verify_only=False,
                    prior_cycle_wrote=(p > 1),
                    active_procs=active_procs,
                )
                if not expected_pod_uid:
                    expected_pod_uid = str(rec["pod_uid"])
                if not boot_ids_seen:
                    boot_ids_seen.append(str(rec["boot_id"]))
                boot_ids_seen.append(str(rec["next_boot_id"]))
                pc_total_new_acks += n_acks
                had_prior_writes = True
                pc_events.append({
                    "cycle": p,
                    "boot_id_before": rec["boot_id"],
                    "boot_id_after": rec["next_boot_id"],
                    "server_boot_ms": rec["server_boot_ms"],
                    "verified_prior_keys": rec["verified_keys"],
                    "new_acks_before_cut": n_acks,
                    "put_acks_before_cut": rec["put_acks_before_cut"],
                    "in_flight_at_cut": rec["in_flight_at_cut"],
                    "put_in_flight_at_cut": rec["put_in_flight_at_cut"],
                    "uncertain_after_cut": rec["uncertain_after_cut"],
                    "list_rv": rec["list_rv"],
                    "wal_max_index": (rec.get("wal_nocow") or {}).get("max_index", 0),
                    "pod_uid": rec["pod_uid"],
                    "pod_ip": rec["pod_ip"],
                    "pod_ready_condition": rec.get("pod_ready_condition", False),
                })
                log(
                    f"powercut {p}/{args.powercut_cycles} rebooted cleanly: "
                    f"boot_id {rec['boot_id'][:8]} -> {rec['next_boot_id'][:8]}, "
                    f"new_acks={n_acks}, in_flight={rec['in_flight_at_cut']}, "
                    f"host_ledger={len(host_ledger.acked)} keys"
                )

            # Final verification boot after the M-th power cut!
            log(f"Phase B final post-powercut verification ({len(host_ledger.acked)} acked + {len(host_ledger.uncertain)} uncertain)")
            final_rec, _ = run_powercut_cycle(
                runner,
                cycle=args.powercut_cycles + 1,
                remote_work=remote_run_dir,
                remote_bin=remote_bin,
                host_ledger=host_ledger,
                host_tmp_dir=host_tmp_dir,
                expected_pod_uid=expected_pod_uid,
                args=args,
                verify_only=True,
                prior_cycle_wrote=had_prior_writes,
                active_procs=active_procs,
            )
            if len(set(boot_ids_seen)) < args.powercut_cycles + 1:
                raise RuntimeError(
                    f"expected {args.powercut_cycles + 1} distinct boot_ids, saw {len(set(boot_ids_seen))}: {boot_ids_seen}"
                )

            report["powercut_phase"] = {
                "powercut_cycles_passed": args.powercut_cycles,
                "distinct_boot_ids": len(set(boot_ids_seen)),
                "new_acks_across_powercuts": pc_total_new_acks,
                "min_in_flight_at_cut": min((e["in_flight_at_cut"] for e in pc_events), default=0),
                "min_put_in_flight_at_cut": min((e["put_in_flight_at_cut"] for e in pc_events), default=0),
                "total_uncertain_ops": host_ledger.total_uncertain_ops,
                "total_uncertain_puts": host_ledger.total_uncertain_puts,
                "final_verified_keys": final_rec["verified_keys"],
                "final_list_rv": final_rec["list_rv"],
                "final_max_acked_rv": host_ledger.max_acked_rv,
                "final_wal_max_index": host_ledger.max_wal_index,
                "final_pod_uid": final_rec["pod_uid"],
                "final_pod_ip": final_rec["pod_ip"],
                "final_pod_ready_condition": final_rec.get("pod_ready_condition", False),
                "final_wal_nocow": final_rec["wal_nocow"],
                "final_checkpoint_files": final_rec.get("checkpoint_files", []),
                "lost_writes": 0,
                "elapsed_s": round(time.monotonic() - t_pc_start, 2),
                "cycles": pc_events,
            }
            log(
                f"Phase B PASSED: {args.powercut_cycles} hard power cuts, "
                f"{final_rec['verified_keys']} total keys verified (0 lost), "
                f"pod_uid={final_rec['pod_uid']} recovered Running+Ready+HTTP OK!"
            )

        if args.report_json:
            pathlib.Path(args.report_json).write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        return 0
    finally:
        # P2-4: Explicitly stop & reap all active workers BEFORE removing the unique remote run directory!
        for proc in list(active_procs):
            reap_process(proc, send_stop=True)
        active_procs.clear()
        if remote_run_dir and not args.keep_remote:
            run_token = pathlib.Path(remote_run_dir).name
            # Bracket first character so pkill -f never matches its own shell command line.
            pkill_pat = f"[{run_token[0]}]{run_token[1:]}"
            log(f"stopping any residual remote workers and cleaning up {remote_run_dir} on {ssh_host}")
            try:
                runner.ssh(["pkill", "-TERM", "-f", "--", pkill_pat], timeout=15, check=False)
                time.sleep(0.5)
                runner.ssh(["pkill", "-KILL", "-f", "--", pkill_pat], timeout=15, check=False)
            except Exception:
                pass
            try:
                runner.ssh(["rm", "-rf", "--", remote_run_dir], timeout=30, check=False)
            except Exception:
                pass
        shutil.rmtree(host_tmp_dir, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ssh-host", default="", help="SSH host alias/target (or RK_CRASH_SSH_HOST)")
    ap.add_argument("--ssh-config", default="", help="Optional SSH config file path (or RK_CRASH_SSH_CONFIG)")
    ap.add_argument(
        "--lima-instance", default="", help="Lima VM instance name for hard power cuts (or RK_CRASH_LIMA_INSTANCE)"
    )
    ap.add_argument("--limactl", default="", help="Path to limactl binary (default: PATH lookup or RK_CRASH_LIMACTL)")
    ap.add_argument("--bin-dir", default="", help="Local dir of compiled rustkube binaries to upload (or use locally)")
    ap.add_argument("--remote-bin-dir", default="", help="Remote dir holding rustkube binaries (default: <run-dir>/bin)")
    ap.add_argument(
        "--work-dir",
        default="/var/tmp/rk-crash-recovery",
        help="Persistent base directory on target host (unique run dir created beneath it)",
    )
    ap.add_argument("--busybox", default="", help="Path to static busybox on target host (default: PATH lookup)")
    ap.add_argument("--cni-bin-dir", default="", help="Explicit CNI plugin dir on target host (default: pinned v1.9.0)")
    ap.add_argument(
        "--mode", choices=("auto", "rootless", "root"), default="auto", help="Namespace isolation mode on target"
    )
    ap.add_argument("--kill-cycles", type=int, default=100, help="Number of kill -9 cycles (default: 100)")
    ap.add_argument(
        "--writes-per-cycle", type=int, default=8, help="Min acked ConfigMap writes per kill -9 cycle (default: 8)"
    )
    ap.add_argument("--kill-timeout", type=int, default=1800, help="Timeout in seconds for Phase A kill -9 cycles")
    ap.add_argument("--powercut-cycles", type=int, default=10, help="Number of hard QEMU power-cut cycles (default: 10)")
    ap.add_argument(
        "--powercut-writes", type=int, default=20, help="Min acked host ConfigMap writes before each hard power cut"
    )
    ap.add_argument("--api-port", type=int, default=6443, help="Single-node HTTPS API port")
    ap.add_argument("--metrics-port", type=int, default=10260, help="Single-node metrics HTTPS port")
    ap.add_argument("--reg-port", type=int, default=5000, help="Local hermetic OCI registry port")
    ap.add_argument("--wal-segment-mib", type=int, default=16, help="WAL segment size in MiB (default: 16)")
    ap.add_argument("--wal-slots", type=int, default=4, help="Number of WAL ring slots (default: 4)")
    ap.add_argument(
        "--wal-fdatasync", action="store_true", help="Force buffered fdatasync instead of WAL startup probe"
    )
    ap.add_argument("--keep-remote", action="store_true", help="Keep unique remote run directory after run")
    ap.add_argument("--report-json", default="", help="Write full telemetry report JSON to this path")
    ap.add_argument("--verbose", action="store_true", help="Stream VM worker stderr during power-cut cycles")
    ap.add_argument("--local-smoke", action="store_true", help="Run fast offline local smoke test (--fake-runtime)")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.local_smoke:
        return run_local_smoke(args)
    return run_remote(args)


if __name__ == "__main__":
    sys.exit(main())
