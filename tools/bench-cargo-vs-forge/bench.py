#!/usr/bin/env python3
"""Benchmark Cargo/LLVM vs Forge across build speed, binary size, and runtime workloads.

Measures both compilers on the exact same commit, Rust toolchain, host, and `-j`
parallelism, using isolated target directories and interleaved ABBA runtime rounds:

  1. Build speed & compiler resources (wall time, CPU time, peak aggregate RSS):
     - Release build: Cargo (`release` or `gate`) vs Forge native PGO (`z` or `mixed`),
       including Forge's per-pass breakdown (gen / train / use).
     - Optional dev/debug builds: cold debug build, leaf binary incremental rebuild
       (`crates/rustkube/src/main.rs`), and hot kernel incremental rebuild
       (`crates/rk-wire/src/lib.rs`).
  2. Binary size & ELF section breakdown:
     - Raw bytes, gzip-compressed, xz-compressed, dynamic libs, and `readelf -S`
       sections (`.text`, `.rodata`, `.data`, `.bss`, `.eh_frame`, `other`).
  3. Runtime throughput, latency, memory, and CPU (interleaved Cargo/Forge rounds):
     - Live API server mixed ConfigMap CRUD + List (trained workload) + cold-start
       `/readyz` latency, idle/mean/peak RSS, CPU time, ops/CPU-s, and time-series.
     - Live API server untrained workload: encrypted Secret CRUD (`rk-crypto-kms`),
       ConfigMap merge-patch (`rk-ssa`), and filtered large-payload LISTs (`rk-meta-soa`).
     - Offline `migrate import-snapshot --dry-run` transcode throughput + SHA-256 parity.
     - CLI cold-start (`features -o json`) and 3-voter X.509 PKI minting (`ha-pki`).

Writes structured JSON (`benchmark-results.json`), invokes `report.py` to generate
the standalone HTML report (`cargo-vs-forge-report.html`), and writes a Markdown
summary (`step-summary.md`) suitable for `$GITHUB_STEP_SUMMARY`.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import http.client
import importlib.util
import json
import lzma
import math
import os
import platform
import re
import resource
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:  # pragma: no cover
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested offline)


def safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


def pct_delta(forge_val: float, cargo_val: float) -> float | None:
    """Signed percentage difference of Forge relative to Cargo: (forge - cargo) / cargo * 100."""
    if not cargo_val:
        return None
    return round((forge_val - cargo_val) / cargo_val * 100.0, 2)


def speedup_ratio(cargo_val: float, forge_val: float) -> float | None:
    """Speedup factor where lower is better (e.g., build time, latency): cargo / forge."""
    if not forge_val:
        return None
    return round(cargo_val / forge_val, 3)


def downsample_series(points: list[dict[str, float]], max_points: int = 120) -> list[dict[str, float]]:
    """Keep time-series compact while preserving endpoints and local peaks."""
    if len(points) <= max_points or max_points < 2:
        return points
    out: list[dict[str, float]] = [points[0]]
    inner = points[1:-1]
    buckets = max_points - 2
    step = len(inner) / buckets
    for idx in range(buckets):
        lo = int(idx * step)
        hi = max(lo + 1, int((idx + 1) * step))
        chunk = inner[lo:hi]
        # Preserve the peak RSS point in each bucket so spikes remain visible.
        chosen = max(chunk, key=lambda p: p.get("rss_mib", 0.0))
        out.append(chosen)
    out.append(points[-1])
    return out


def parse_proc_status_memory(text: str) -> dict[str, int]:
    """Parse VmRSS, VmHWM, RssAnon, RssFile (in KiB) from /proc/<pid>/status."""
    wanted = ("VmRSS", "VmHWM", "RssAnon", "RssFile")
    found: dict[str, int] = {k: 0 for k in wanted}
    for line in text.splitlines():
        key, sep, rest = line.partition(":")
        if sep and key in found:
            parts = rest.strip().split()
            if parts and parts[0].isdigit():
                found[key] = int(parts[0])
    return found


def parse_proc_stat(text: str) -> dict[str, int] | None:
    """Parse pid, ppid, pgrp, utime, stime, starttime from /proc/<pid>/stat."""
    rparen = text.rfind(")")
    if rparen < 0:
        return None
    lparen = text.find("(")
    if lparen < 0:
        return None
    pid_str = text[:lparen].strip()
    if not pid_str.isdigit():
        return None
    fields = text[rparen + 2 :].split()
    # After "(comm) ", fields[0] is state (field 3).
    # ppid=4 (idx 1), pgrp=5 (idx 2), utime=14 (idx 11), stime=15 (idx 12), starttime=22 (idx 19).
    if len(fields) < 20:
        return None
    try:
        return {
            "pid": int(pid_str),
            "ppid": int(fields[1]),
            "pgrp": int(fields[2]),
            "utime": int(fields[11]),
            "stime": int(fields[12]),
            "starttime": int(fields[19]),
        }
    except ValueError:
        return None


_SECTION_RE = re.compile(
    r"^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)"
)


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CARGO_FINISHED_RE = re.compile(
    r"Finished\s+[^\n]*?\btarget\(s\)\s+in\s+(?:(?P<mins>\d+)m\s+)?(?P<secs>\d+(?:\.\d+)?)s"
)
_FORGE_STORE_RE = re.compile(
    r"forge:\s+(?P<hits>\d+)\s+units?\s+from\s+the\s+store,\s+(?P<compiled>\d+)\s+compiled"
    r"(?:\s+\((?P<added>\d+)\s+added\s+to\s+the\s+store\))?"
)


def parse_build_log(log_text: str) -> dict[str, Any]:
    """Extract Cargo's reported compile/link duration and Forge store stats from a build log."""
    clean = _ANSI_RE.sub("", log_text)
    out: dict[str, Any] = {}
    fin_matches = list(_CARGO_FINISHED_RE.finditer(clean))
    if fin_matches:
        m = fin_matches[-1]
        mins = int(m.group("mins")) if m.group("mins") else 0
        secs = float(m.group("secs"))
        out["cargo_finished_s"] = round(mins * 60.0 + secs, 3)
    store_matches = list(_FORGE_STORE_RE.finditer(clean))
    if store_matches:
        m = store_matches[-1]
        out["forge_store"] = {
            "hits": int(m.group("hits")),
            "compiled": int(m.group("compiled")),
            "added": int(m.group("added")) if m.group("added") is not None else 0,
        }
    return out


def attach_build_log_metrics(res: dict[str, Any], log_path: Path | None) -> dict[str, Any]:
    """Attach parsed Cargo finished time, wrapper overhead, and Forge store stats to a build result."""
    if log_path is None or not log_path.is_file():
        return res
    parsed = parse_build_log(log_path.read_text(errors="replace"))
    if "cargo_finished_s" in parsed:
        fin_s = parsed["cargo_finished_s"]
        res["cargo_finished_s"] = fin_s
        res["wrapper_overhead_s"] = round(max(0.0, float(res["wall_s"]) - fin_s), 3)
    if "forge_store" in parsed:
        res["forge_store"] = parsed["forge_store"]
    return res


def parse_readelf_all_sections(output: str) -> dict[str, int]:
    """Return exact ELF section byte sizes from `readelf -S -W` (sorted largest first)."""
    exact: dict[str, int] = {}
    for line in output.splitlines():
        m = _SECTION_RE.match(line)
        if not m:
            continue
        name, stype, size_hex = m.group(1), m.group(2), m.group(3)
        if stype == "NULL" or not name:
            continue
        size = int(size_hex, 16)
        if size <= 0:
            continue
        exact[name] = exact.get(name, 0) + size
    return dict(sorted(exact.items(), key=lambda kv: (-kv[1], kv[0])))


def parse_readelf_sections(output: str) -> dict[str, int]:
    """Aggregate ELF section sizes from `readelf -S -W` into clean buckets (with DWARF split)."""
    buckets = {
        ".text": 0,
        ".rodata": 0,
        ".data": 0,
        ".bss": 0,
        ".eh_frame": 0,
        ".debug_info": 0,
        ".debug_str": 0,
        ".debug_line": 0,
        ".debug_other": 0,
        ".symtab_strtab": 0,
        "other": 0,
    }
    for line in output.splitlines():
        m = _SECTION_RE.match(line)
        if not m:
            continue
        name, stype, size_hex = m.group(1), m.group(2), m.group(3)
        if stype == "NULL":
            continue
        size = int(size_hex, 16)
        if name == ".text" or name.startswith(".text."):
            buckets[".text"] += size
        elif name == ".rodata" or name.startswith(".rodata."):
            buckets[".rodata"] += size
        elif name in (".eh_frame", ".eh_frame_hdr", ".gcc_except_table"):
            buckets[".eh_frame"] += size
        elif name == ".bss" or name.startswith(".bss.") or name == ".tbss":
            buckets[".bss"] += size
        elif name in (".data", ".data.rel.ro", ".tdata", ".got", ".got.plt") or name.startswith(".data."):
            buckets[".data"] += size
        elif name in (".debug_info", ".zdebug_info"):
            buckets[".debug_info"] += size
        elif name in (".debug_str", ".debug_line_str", ".zdebug_str"):
            buckets[".debug_str"] += size
        elif name in (".debug_line", ".zdebug_line"):
            buckets[".debug_line"] += size
        elif name.startswith(".debug_") or name.startswith(".zdebug_"):
            buckets[".debug_other"] += size
        elif name in (".symtab", ".strtab"):
            buckets[".symtab_strtab"] += size
        elif stype != "NOBITS":
            buckets["other"] += size
    return buckets


def interleave_order(rounds: int) -> list[list[str]]:
    """ABBA round schedule so runner drift affects Cargo and Forge symmetrically."""
    return [["cargo", "forge"] if r % 2 == 0 else ["forge", "cargo"] for r in range(rounds)]


def aggregate_numeric(values: list[float]) -> dict[str, float]:
    if not values:
        return {"median": 0.0, "mean": 0.0, "min": 0.0, "max": 0.0}
    return {
        "median": round(statistics.median(values), 3),
        "mean": round(statistics.fmean(values), 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
    }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Linux /proc process-group resource monitor


class ProcMonitor:
    """Samples RSS, RssAnon, RssFile, VmHWM, and CPU % for a process group."""

    def __init__(self, root_pid: int, interval_s: float = 0.25, track_group: bool = True) -> None:
        self.root_pid = root_pid
        self.interval_s = interval_s
        self.track_group = track_group
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._clk_tck = float(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100.0
        self._start_t = time.monotonic()
        self._seen_cpu: dict[tuple[int, int], float] = {}
        self._last_total_cpu = 0.0
        self._last_sample_t = self._start_t
        self.samples: list[dict[str, float]] = []
        self.peak_rss_kib = 0
        self.peak_hwm_kib = 0
        self.rss_kib_samples: list[int] = []
        self.rss_anon_kib_samples: list[int] = []
        self.rss_file_kib_samples: list[int] = []
        self._is_linux = sys.platform.startswith("linux") and Path("/proc").is_dir()

    def _collect_pids(self) -> list[int]:
        if not self._is_linux:
            return []
        if not self.track_group:
            return [self.root_pid] if Path(f"/proc/{self.root_pid}").is_dir() else []
        root_stat_path = Path(f"/proc/{self.root_pid}/stat")
        try:
            root_stat = parse_proc_stat(root_stat_path.read_text(errors="replace"))
        except OSError:
            root_stat = None
        target_pgrp = root_stat["pgrp"] if root_stat else self.root_pid
        children_by_ppid: dict[int, list[int]] = {}
        in_group: set[int] = set()
        try:
            entries = os.listdir("/proc")
        except OSError:
            return []
        for name in entries:
            if not name.isdigit():
                continue
            pid = int(name)
            try:
                st = parse_proc_stat(Path(f"/proc/{pid}/stat").read_text(errors="replace"))
            except OSError:
                continue
            if st is None:
                continue
            children_by_ppid.setdefault(st["ppid"], []).append(pid)
            if pid == self.root_pid or st["pgrp"] == target_pgrp:
                in_group.add(pid)
        stack = [self.root_pid]
        while stack:
            cur = stack.pop()
            for child in children_by_ppid.get(cur, ()):
                if child not in in_group:
                    in_group.add(child)
                    stack.append(child)
        return sorted(in_group)

    def _sample_once(self) -> None:
        pids = self._collect_pids()
        if not pids:
            return
        now = time.monotonic()
        rss_kib = 0
        anon_kib = 0
        file_kib = 0
        for pid in pids:
            try:
                st_text = Path(f"/proc/{pid}/stat").read_text(errors="replace")
                st = parse_proc_stat(st_text)
                if st is not None:
                    cpu_s = (st["utime"] + st["stime"]) / self._clk_tck
                    key = (pid, st["starttime"])
                    if cpu_s > self._seen_cpu.get(key, 0.0):
                        self._seen_cpu[key] = cpu_s
                mem = parse_proc_status_memory(Path(f"/proc/{pid}/status").read_text(errors="replace"))
                rss_kib += mem["VmRSS"]
                anon_kib += mem["RssAnon"]
                file_kib += mem["RssFile"]
                if pid == self.root_pid and mem["VmHWM"] > self.peak_hwm_kib:
                    self.peak_hwm_kib = mem["VmHWM"]
            except OSError:
                continue
        total_cpu = sum(self._seen_cpu.values())
        dt_s = max(now - self._last_sample_t, 1e-6)
        cpu_pct = max(0.0, (total_cpu - self._last_total_cpu) / dt_s * 100.0)
        self._last_total_cpu = total_cpu
        self._last_sample_t = now
        if rss_kib > self.peak_rss_kib:
            self.peak_rss_kib = rss_kib
        self.rss_kib_samples.append(rss_kib)
        self.rss_anon_kib_samples.append(anon_kib)
        self.rss_file_kib_samples.append(file_kib)
        self.samples.append({
            "t": round(now - self._start_t, 2),
            "rss_mib": round(rss_kib / 1024.0, 2),
            "cpu_pct": round(cpu_pct, 1),
        })

    def _run(self) -> None:
        self._sample_once()
        while not self._stop.wait(self.interval_s):
            self._sample_once()
        self._sample_once()

    def start(self) -> None:
        self._start_t = time.monotonic()
        self._last_sample_t = self._start_t
        self._thread = threading.Thread(target=self._run, name=f"procmon-{self.root_pid}", daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        peak_kib = max(self.peak_rss_kib, self.peak_hwm_kib) if not self.track_group else self.peak_rss_kib
        return {
            "peak_rss_mib": round(peak_kib / 1024.0, 2),
            "peak_hwm_mib": round(self.peak_hwm_kib / 1024.0, 2),
            "mean_rss_mib": round(statistics.fmean(self.rss_kib_samples) / 1024.0, 2) if self.rss_kib_samples else 0.0,
            "mean_rss_anon_mib": round(statistics.fmean(self.rss_anon_kib_samples) / 1024.0, 2) if self.rss_anon_kib_samples else 0.0,
            "mean_rss_file_mib": round(statistics.fmean(self.rss_file_kib_samples) / 1024.0, 2) if self.rss_file_kib_samples else 0.0,
            "sampled_cpu_s": round(sum(self._seen_cpu.values()), 3),
            "series": downsample_series(self.samples, max_points=120),
        }


def read_pid_rss_mib(pid: int) -> float:
    try:
        mem = parse_proc_status_memory(Path(f"/proc/{pid}/status").read_text(errors="replace"))
        return round(mem["VmRSS"] / 1024.0, 2)
    except OSError:
        return 0.0


def run_monitored(
    cmd: list[str],
    *,
    env: dict[str, str],
    cwd: Path,
    log_path: Path | None = None,
    interval_s: float = 0.25,
) -> dict[str, Any]:
    """Execute a subprocess in its own process group while capturing wall, CPU, and RSS."""
    t0 = time.monotonic()
    r_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    stdout_dest: Any
    log_fp = None
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_fp = log_path.open("wb")
        stdout_dest = log_fp
    else:
        stdout_dest = subprocess.PIPE
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            env=env,
            stdout=stdout_dest,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        mon = ProcMonitor(proc.pid, interval_s=interval_s, track_group=True)
        mon.start()
        out_bytes = b""
        if log_fp is None:
            out_bytes, _ = proc.communicate()
        else:
            proc.wait()
        wall_s = time.monotonic() - t0
        mon_stats = mon.stop()
        r_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    finally:
        if log_fp is not None:
            log_fp.close()

    cpu_user = max(0.0, r_after.ru_utime - r_before.ru_utime)
    cpu_sys = max(0.0, r_after.ru_stime - r_before.ru_stime)
    cpu_total = cpu_user + cpu_sys
    # Fall back to /proc sampled CPU if RUSAGE_CHILDREN did not observe it.
    if cpu_total <= 0.0 and mon_stats["sampled_cpu_s"] > 0.0:
        cpu_total = mon_stats["sampled_cpu_s"]
    avg_cpu_pct = safe_div(cpu_total, wall_s) * 100.0
    if proc.returncode != 0:
        tail = ""
        if log_path is not None and log_path.is_file():
            tail = log_path.read_text(errors="replace")[-2400:]
        elif out_bytes:
            tail = out_bytes.decode(errors="replace")[-2400:]
        raise RuntimeError(f"command exited {proc.returncode}: {' '.join(cmd)}\n{tail}")
    return {
        "cmd": [str(c) for c in cmd],
        "wall_s": round(wall_s, 3),
        "cpu_s": round(cpu_total, 3),
        "cpu_user_s": round(cpu_user, 3),
        "cpu_sys_s": round(cpu_sys, 3),
        "avg_cpu_pct": round(avg_cpu_pct, 1),
        "peak_rss_mib": mon_stats["peak_rss_mib"],
        "mean_rss_mib": mon_stats["mean_rss_mib"],
        "series": mon_stats["series"],
        "stdout": out_bytes.decode(errors="replace") if log_fp is None else "",
    }


# ---------------------------------------------------------------------------
# Environment & binary analysis


def collect_environment(
    cargo_bin: str,
    forge_bin: Path,
    forge_backend: Path,
    forge_policy: str,
    cargo_profile: str,
    build_jobs: int,
) -> dict[str, Any]:
    def cmd_out(args: list[str]) -> str:
        try:
            return subprocess.check_output(args, cwd=str(REPO_ROOT), text=True, stderr=subprocess.STDOUT).strip()
        except (OSError, subprocess.CalledProcessError):
            return "unknown"

    cpu_model = platform.processor() or "unknown"
    mem_gib = 0.0
    if Path("/proc/cpuinfo").is_file():
        for line in Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    if Path("/proc/meminfo").is_file():
        for line in Path("/proc/meminfo").read_text(errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    mem_gib = round(int(parts[1]) / (1024 * 1024), 2)
                break

    rustc_bin = shutil.which("rustc") or "rustc"
    return {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cpu_model": cpu_model,
        "cpu_cores": os.cpu_count() or 1,
        "ram_gib": mem_gib,
        "git_sha": cmd_out(["git", "rev-parse", "HEAD"]),
        "git_short_sha": cmd_out(["git", "rev-parse", "--short=12", "HEAD"]),
        "git_branch": cmd_out(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "rustc_version": cmd_out([rustc_bin, "--version"]),
        "rustc_verbose": cmd_out([rustc_bin, "-vV"]),
        "cargo_version": cmd_out([cargo_bin, "--version"]),
        "forge_version": cmd_out([str(forge_bin), "--version"]),
        "forge_backend": str(forge_backend),
        "forge_policy": forge_policy,
        "cargo_release_profile": cargo_profile,
        "build_jobs": build_jobs,
        "github_repository": os.environ.get("GITHUB_REPOSITORY", ""),
        "github_run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "github_run_number": os.environ.get("GITHUB_RUN_NUMBER", ""),
        "github_actor": os.environ.get("GITHUB_ACTOR", ""),
    }


def analyze_binary(path: Path, *, readelf_log: Path | None = None) -> dict[str, Any]:
    raw_bytes = path.stat().st_size
    data = path.read_bytes()
    gz_bytes = len(gzip.compress(data, compresslevel=6))
    xz_bytes = len(lzma.compress(data, preset=6))
    sections: dict[str, int] = {
        ".text": 0, ".rodata": 0, ".data": 0, ".bss": 0, ".eh_frame": 0,
        ".debug_info": 0, ".debug_str": 0, ".debug_line": 0, ".debug_other": 0,
        ".symtab_strtab": 0, "other": 0,
    }
    exact_sections: dict[str, int] = {}
    readelf = shutil.which("readelf")
    if readelf:
        proc = subprocess.run([readelf, "-S", "-W", str(path)], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            if readelf_log is not None:
                readelf_log.parent.mkdir(parents=True, exist_ok=True)
                readelf_log.write_text(proc.stdout, encoding="utf-8")
            sections = parse_readelf_sections(proc.stdout)
            exact_sections = parse_readelf_all_sections(proc.stdout)
    dyn_libs: list[str] = []
    ldd = shutil.which("ldd")
    if ldd:
        proc = subprocess.run([ldd, str(path)], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                stripped = line.strip()
                if "=>" in stripped or stripped.startswith("/"):
                    dyn_libs.append(stripped.split()[0])
    return {
        "path": str(path),
        "sha256": sha256_file(path),
        "bytes": raw_bytes,
        "mib": round(raw_bytes / (1024 * 1024), 3),
        "gzip_bytes": gz_bytes,
        "gzip_mib": round(gz_bytes / (1024 * 1024), 3),
        "xz_bytes": xz_bytes,
        "xz_mib": round(xz_bytes / (1024 * 1024), 3),
        "sections_bytes": sections,
        "sections_mib": {k: round(v / (1024 * 1024), 3) for k, v in sections.items()},
        "sections_exact_bytes": exact_sections,
        "dynamic_lib_count": len(dyn_libs),
        "dynamic_libs": dyn_libs,
    }


# ---------------------------------------------------------------------------
# Build benchmarks


def make_clean_env(base: dict[str, str]) -> dict[str, str]:
    drop = {
        "CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI",
        "BUILDKITE", "CIRCLECI", "TRAVIS", "JENKINS_URL", "TF_BUILD",
        "CODEBUILD_BUILD_ID",
        "CARGO_TARGET_DIR", "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER",
        "FORGE_STORE", "FORGE_STORE_INCREMENTAL",
        "FORGE_PGO_GEN", "FORGE_PGO_USE", "FORGE_PGO_ATOMIC",
        "FORGE_OPT", "FORGE_LTO", "FORGE_LLVM", "FORGE_TIME", "FORGE_TIMINGS_LOG",
    }
    env = {k: v for k, v in base.items() if k not in drop and not k.startswith("FORGE_STORE_S3_")}
    return env


def make_forge_env(
    base: dict[str, str],
    *,
    forge_home: Path,
    forge_backend: Path,
    forge_version: str,
    forge_store: Path | None = None,
) -> dict[str, str]:
    env = make_clean_env(base)
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    env.update({
        "FORGE_HOME": str(forge_home),
        "FORGE_BACKEND": str(forge_backend),
        "FORGE_RUSTC": f"{sysroot}/bin/rustc",
        "FORGE_CARGO": f"{sysroot}/bin/cargo",
        "FORGE_OFFLINE": "1",
        "FORGE_NO_LLVM_FALLBACK": "1",
        "RUSTKUBE_FORGE_VERSION": forge_version,
    })
    if forge_store is not None:
        forge_store.mkdir(parents=True, exist_ok=True)
        env["FORGE_STORE"] = str(forge_store)
    return env


def run_build_benchmarks(
    args: argparse.Namespace,
    work_dir: Path,
    logs_dir: Path,
    cargo_bin: str,
    forge_home: Path,
    forge_bin: Path,
    forge_backend: Path,
    forge_version: str,
) -> tuple[dict[str, Any], Path, Path, Path | None, Path | None]:
    builds: dict[str, Any] = {}
    cargo_env = make_clean_env(os.environ)
    cargo_env["CARGO_INCREMENTAL"] = "0"

    # Pre-fetch crate sources outside timing so network never skews compile speed.
    print("==> Pre-fetching Cargo dependencies (--locked)...", flush=True)
    subprocess.run([cargo_bin, "fetch", "--locked"], cwd=str(REPO_ROOT), env=cargo_env, check=True)

    # 1. Release build: Cargo vs Forge native PGO
    cargo_rel_target = work_dir / "target-release-cargo"
    print(f"==> [Build] Cargo release (--profile {args.cargo_release_profile}, -j{args.build_jobs})...", flush=True)
    cargo_rel_cmd = [
        cargo_bin, "build", "--locked", "--profile", args.cargo_release_profile,
        "-p", "rustkube", "--bin", "rustkube", f"-j{args.build_jobs}",
        "--target-dir", str(cargo_rel_target),
    ]
    cargo_rel_log = logs_dir / "build-release-cargo.log"
    cargo_rel_res = attach_build_log_metrics(
        run_monitored(cargo_rel_cmd, env=cargo_env, cwd=REPO_ROOT, log_path=cargo_rel_log),
        cargo_rel_log,
    )
    cargo_rel_bin = cargo_rel_target / args.cargo_release_profile / "rustkube"
    if not cargo_rel_bin.is_file():
        raise RuntimeError(f"Expected Cargo release binary at {cargo_rel_bin}")

    forge_pgo_out = work_dir / "forge-pgo-run"
    forge_env = make_forge_env(
        os.environ, forge_home=forge_home, forge_backend=forge_backend, forge_version=forge_version
    )
    print(f"==> [Build] Forge release PGO (policy={args.forge_policy}, -j{args.build_jobs})...", flush=True)
    forge_rel_cmd = [
        sys.executable, "-B", str(REPO_ROOT / "tools" / "forge-pgo" / "forge_pgo.py"),
        args.forge_policy, "--forge", str(forge_bin), "--jobs", str(args.build_jobs),
        "--out", str(forge_pgo_out), "--no-publish",
    ]
    forge_rel_res = run_monitored(
        forge_rel_cmd, env=forge_env, cwd=REPO_ROOT, log_path=logs_dir / "build-release-forge.log"
    )
    forge_pgo_summary = json.loads((forge_pgo_out / "result.json").read_text())
    forge_rel_bin = forge_pgo_out / "build" / "release" / "rustkube"
    if not forge_rel_bin.is_file():
        raise RuntimeError(f"Expected Forge release binary at {forge_rel_bin}")

    # Copy release binaries to a clean bin dir so we can reclaim target disk space.
    bin_cargo_dir = work_dir / "bin" / "cargo"
    bin_forge_dir = work_dir / "bin" / "forge"
    bin_cargo_dir.mkdir(parents=True, exist_ok=True)
    bin_forge_dir.mkdir(parents=True, exist_ok=True)
    final_cargo_bin = bin_cargo_dir / "rustkube"
    final_forge_bin = bin_forge_dir / "rustkube"
    shutil.copy2(cargo_rel_bin, final_cargo_bin)
    shutil.copy2(forge_rel_bin, final_forge_bin)
    (bin_forge_dir / "rustkube.build.json").write_text(json.dumps(forge_pgo_summary, indent=2) + "\n")

    # Free heavy intermediate build artifacts before optional debug builds.
    shutil.rmtree(cargo_rel_target, ignore_errors=True)
    shutil.rmtree(forge_pgo_out / "build", ignore_errors=True)
    shutil.rmtree(forge_pgo_out / "instrumented", ignore_errors=True)

    forge_rel_res["phases"] = {
        "gen_s": round(forge_pgo_summary["gen"]["seconds"], 3),
        "train_import_s": round(forge_pgo_summary["import"]["seconds"], 3),
        "train_api_s": round(forge_pgo_summary["api"]["seconds"], 3),
        "use_s": round(forge_pgo_summary["use"]["seconds"], 3),
        "verify_s": round(forge_pgo_summary["verify"]["seconds"], 3),
        "whole_program_crates": forge_pgo_summary.get("whole_program_crates", 0),
        "pgo_functions": forge_pgo_summary.get("functions", 0),
        "pgo_hot": forge_pgo_summary.get("hot", 0),
        "pgo_cold": forge_pgo_summary.get("cold", 0),
    }

    builds["release"] = {
        "cargo": cargo_rel_res,
        "forge": forge_rel_res,
    }

    # 2. Optional Debug cold + incremental rebuild benchmarks
    cargo_dbg_bin: Path | None = None
    forge_dbg_bin: Path | None = None
    if args.include_debug_build:
        cargo_dbg_env = make_clean_env(os.environ)
        cargo_dbg_target = work_dir / "target-debug-cargo"
        forge_dbg_target = work_dir / "target-debug-forge"
        forge_dbg_store = work_dir / "forge-debug-store"
        forge_dbg_env = make_forge_env(
            os.environ,
            forge_home=forge_home,
            forge_backend=forge_backend,
            forge_version=forge_version,
            forge_store=forge_dbg_store,
        )

        print(f"==> [Build] Cargo debug cold (-j{args.build_jobs})...", flush=True)
        cargo_dbg_cmd = [
            cargo_bin, "build", "--locked", "-p", "rustkube", "--bin", "rustkube",
            f"-j{args.build_jobs}", "--target-dir", str(cargo_dbg_target),
        ]
        cargo_dbg_log = logs_dir / "build-debug-cold-cargo.log"
        cargo_dbg_cold = attach_build_log_metrics(
            run_monitored(cargo_dbg_cmd, env=cargo_dbg_env, cwd=REPO_ROOT, log_path=cargo_dbg_log),
            cargo_dbg_log,
        )

        print(f"==> [Build] Forge debug cold (-j{args.build_jobs})...", flush=True)
        forge_dbg_cmd = [
            str(forge_bin), "build", "--locked", "-p", "rustkube", "--bin", "rustkube",
            f"-j{args.build_jobs}", "--target-dir", str(forge_dbg_target), "--no-llvm-fallback",
        ]
        forge_dbg_log = logs_dir / "build-debug-cold-forge.log"
        forge_dbg_cold = attach_build_log_metrics(
            run_monitored(forge_dbg_cmd, env=forge_dbg_env, cwd=REPO_ROOT, log_path=forge_dbg_log),
            forge_dbg_log,
        )
        builds["debug_cold"] = {"cargo": cargo_dbg_cold, "forge": forge_dbg_cold}

        # Save debug binaries for size inspection before incremental edits.
        dbg_bin_dir = work_dir / "bin-debug"
        dbg_bin_dir.mkdir(parents=True, exist_ok=True)
        if (cargo_dbg_target / "debug" / "rustkube").is_file():
            cargo_dbg_bin = dbg_bin_dir / "rustkube-cargo-debug"
            shutil.copy2(cargo_dbg_target / "debug" / "rustkube", cargo_dbg_bin)
        if (forge_dbg_target / "debug" / "rustkube").is_file():
            forge_dbg_bin = dbg_bin_dir / "rustkube-forge-debug"
            shutil.copy2(forge_dbg_target / "debug" / "rustkube", forge_dbg_bin)

        # 2b. Incremental leaf binary rebuilds (Edit #1 post-cold + Edit #2 warm steady-state)
        main_rs = REPO_ROOT / "crates" / "rustkube" / "src" / "main.rs"
        orig_main = main_rs.read_bytes()
        try:
            main_rs.write_bytes(orig_main + b"\n// bench-cargo-vs-forge incremental nonce 1\n")
            time.sleep(0.05)
            print("==> [Build] Incremental rebuild edit #1 (leaf binary: rustkube)...", flush=True)
            c1_log = logs_dir / "build-inc-bin-cargo.log"
            f1_log = logs_dir / "build-inc-bin-forge.log"
            cargo_inc_bin = attach_build_log_metrics(
                run_monitored(cargo_dbg_cmd, env=cargo_dbg_env, cwd=REPO_ROOT, log_path=c1_log), c1_log
            )
            forge_inc_bin = attach_build_log_metrics(
                run_monitored(forge_dbg_cmd, env=forge_dbg_env, cwd=REPO_ROOT, log_path=f1_log), f1_log
            )
            builds["incremental_bin"] = {"cargo": cargo_inc_bin, "forge": forge_inc_bin}

            main_rs.write_bytes(orig_main + b"\n// bench-cargo-vs-forge incremental nonce 2\n")
            time.sleep(0.05)
            print("==> [Build] Incremental rebuild edit #2 warm (leaf binary: rustkube)...", flush=True)
            c2_log = logs_dir / "build-inc-bin-warm-cargo.log"
            f2_log = logs_dir / "build-inc-bin-warm-forge.log"
            cargo_inc_bin_warm = attach_build_log_metrics(
                run_monitored(cargo_dbg_cmd, env=cargo_dbg_env, cwd=REPO_ROOT, log_path=c2_log), c2_log
            )
            forge_inc_bin_warm = attach_build_log_metrics(
                run_monitored(forge_dbg_cmd, env=forge_dbg_env, cwd=REPO_ROOT, log_path=f2_log), f2_log
            )
            builds["incremental_bin_warm"] = {"cargo": cargo_inc_bin_warm, "forge": forge_inc_bin_warm}
        finally:
            main_rs.write_bytes(orig_main)

        # 2c. Incremental hot kernel crate rebuilds (Edit #1 + Edit #2 warm)
        wire_rs = REPO_ROOT / "crates" / "rk-wire" / "src" / "lib.rs"
        orig_wire = wire_rs.read_bytes()
        try:
            cargo_wire_cmd = [
                cargo_bin, "build", "--locked", "-p", "rk-wire", "--lib",
                f"-j{args.build_jobs}", "--target-dir", str(cargo_dbg_target),
            ]
            forge_wire_cmd = [
                str(forge_bin), "build", "--locked", "-p", "rk-wire", "--lib",
                f"-j{args.build_jobs}", "--target-dir", str(forge_dbg_target), "--no-llvm-fallback",
            ]
            wire_rs.write_bytes(orig_wire + b"\n// bench-cargo-vs-forge incremental nonce 1\n")
            time.sleep(0.05)
            print("==> [Build] Incremental rebuild edit #1 (hot kernel lib: rk-wire)...", flush=True)
            cl1_log = logs_dir / "build-inc-lib-cargo.log"
            fl1_log = logs_dir / "build-inc-lib-forge.log"
            cargo_inc_lib = attach_build_log_metrics(
                run_monitored(cargo_wire_cmd, env=cargo_dbg_env, cwd=REPO_ROOT, log_path=cl1_log), cl1_log
            )
            forge_inc_lib = attach_build_log_metrics(
                run_monitored(forge_wire_cmd, env=forge_dbg_env, cwd=REPO_ROOT, log_path=fl1_log), fl1_log
            )
            builds["incremental_hot_lib"] = {"cargo": cargo_inc_lib, "forge": forge_inc_lib}

            wire_rs.write_bytes(orig_wire + b"\n// bench-cargo-vs-forge incremental nonce 2\n")
            time.sleep(0.05)
            print("==> [Build] Incremental rebuild edit #2 warm (hot kernel lib: rk-wire)...", flush=True)
            cl2_log = logs_dir / "build-inc-lib-warm-cargo.log"
            fl2_log = logs_dir / "build-inc-lib-warm-forge.log"
            cargo_inc_lib_warm = attach_build_log_metrics(
                run_monitored(cargo_wire_cmd, env=cargo_dbg_env, cwd=REPO_ROOT, log_path=cl2_log), cl2_log
            )
            forge_inc_lib_warm = attach_build_log_metrics(
                run_monitored(forge_wire_cmd, env=forge_dbg_env, cwd=REPO_ROOT, log_path=fl2_log), fl2_log
            )
            builds["incremental_hot_lib_warm"] = {"cargo": cargo_inc_lib_warm, "forge": forge_inc_lib_warm}
        finally:
            wire_rs.write_bytes(orig_wire)

        shutil.rmtree(cargo_dbg_target, ignore_errors=True)
        shutil.rmtree(forge_dbg_target, ignore_errors=True)
        shutil.rmtree(forge_dbg_store, ignore_errors=True)

    return builds, final_cargo_bin, final_forge_bin, cargo_dbg_bin, forge_dbg_bin


# ---------------------------------------------------------------------------
# Runtime benchmarks


class BenchClient:
    """Keep-alive HTTPS client supporting custom Content-Type (for PATCH)."""

    def __init__(self, host: str, port: int, ctx: ssl.SSLContext) -> None:
        self.host = host
        self.port = port
        self.ctx = ctx
        self.conn: http.client.HTTPSConnection | None = None

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except OSError:
                pass
            self.conn = None

    def request(
        self,
        method: str,
        path: str,
        body: str | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, bytes, float]:
        started = time.perf_counter()
        for attempt in (0, 1):
            try:
                if self.conn is None:
                    self.conn = http.client.HTTPSConnection(
                        self.host, self.port, context=self.ctx, timeout=10.0
                    )
                headers = {"Accept": "application/json"}
                if body is not None:
                    headers["Content-Type"] = content_type
                self.conn.request(method, path, body=body, headers=headers)
                resp = self.conn.getresponse()
                raw = resp.read()
                return resp.status, raw, time.perf_counter() - started
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt or method != "GET":
                    raise
        raise RuntimeError("unreachable retry state")


class VerbSamples:
    def __init__(self, verbs: tuple[str, ...], lt: Any) -> None:
        self._lt = lt
        self._verbs = verbs
        self._lock = threading.Lock()
        self._lat: dict[str, list[float]] = {v: [] for v in verbs}
        self._errors: dict[str, int] = {v: 0 for v in verbs}

    def record(self, verb: str, seconds: float, status: int | None) -> None:
        with self._lock:
            self._lat[verb].append(seconds)
            if status is None or not 200 <= status < 300:
                self._errors[verb] += 1

    def snapshot(self, elapsed_s: float) -> dict[str, Any]:
        with self._lock:
            lat = {v: list(s) for v, s in self._lat.items()}
            errors = dict(self._errors)
        per_verb = {}
        for v in self._verbs:
            summary = self._lt.latency_summary(lat[v])
            summary["errors"] = errors[v]
            per_verb[v] = summary
        total = sum(len(s) for s in lat.values())
        failed = sum(errors.values())
        all_lat = [x for s in lat.values() for x in s]
        return {
            "ops": total,
            "errors": failed,
            "error_rate": round(failed / total, 6) if total else 1.0,
            "elapsed_s": round(elapsed_s, 3),
            "throughput_ops_s": round(total / elapsed_s, 2) if elapsed_s > 0 else 0.0,
            "overall": self._lt.latency_summary(all_lat),
            "per_verb": per_verb,
        }


def _boot_server(binary: Path, root: Path, lt: Any, ha: Any) -> tuple[subprocess.Popen[bytes], int, ssl.SSLContext, float, Path]:
    pki_dir = root / "pki"
    kms_key = root / "kms.key"
    kms_key.write_bytes(os.urandom(32))
    os.chmod(kms_key, 0o600)
    pki = subprocess.run(
        [str(binary), "ha-pki", "--out", str(pki_dir), "--voters", "1"],
        capture_output=True, text=True, check=False,
    )
    if pki.returncode != 0:
        raise RuntimeError(f"ha-pki failed: {pki.stderr}")
    api_port = ha.free_port()
    raft_port = ha.free_port()
    log_path = root / "server.log"
    argv = [
        str(binary), "server", "--ha-cluster", "--disable-agent", "--no-metrics",
        "--wal-fdatasync", "--allow-volatile-wal",
        "--node-id", "1", "--node-name", "bench-1",
        "--initial-cluster", f"1=127.0.0.1:{raft_port}",
        "--bind-addr", f"127.0.0.1:{api_port}",
        "--data-dir", str(root / "data"),
        "--pki-dir", str(pki_dir),
        "--kms-key-file", str(kms_key),
    ]
    ctx = ha.build_ssl_context(pki_dir)
    t0 = time.perf_counter()
    with log_path.open("wb") as log:
        proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    lt.wait_ready(api_port, ctx, proc, timeout=45.0)
    ready_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return proc, api_port, ctx, ready_ms, log_path


def _scrape_process_metrics(port: int, ctx: ssl.SSLContext, lt: Any, ha: Any) -> dict[str, Any]:
    status, _, raw = ha.https_request(port, "GET", "/metrics", ctx, timeout=10.0)
    if status != 200:
        return {"ok": False, "status": status}
    return lt.metrics_evidence(raw)


def run_api_trained_round(
    binary: Path, duration: float, concurrency: int, lt: Any, ha: Any
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rk-bench-api-") as tmp:
        root = Path(tmp)
        proc, api_port, ctx, ready_ms, _ = _boot_server(binary, root, lt, ha)
        try:
            idle_rss_mib = read_pid_rss_mib(proc.pid)
            pre_scrape = _scrape_process_metrics(api_port, ctx, lt, ha)
            pre_cpu = float(pre_scrape.get("process_cpu_seconds_total", 0.0))

            mon = ProcMonitor(proc.pid, interval_s=0.25, track_group=False)
            mon.start()
            worker_args = argparse.Namespace(concurrency=concurrency, duration=duration, list_every=5)
            snap, failures = lt.run_workers(worker_args, api_port, ctx)
            mon_stats = mon.stop()

            post_scrape = _scrape_process_metrics(api_port, ctx, lt, ha)
            post_cpu = float(post_scrape.get("process_cpu_seconds_total", 0.0))
            delta_cpu_s = round(max(0.0, post_cpu - pre_cpu), 3)
            if delta_cpu_s <= 0.0 and mon_stats["sampled_cpu_s"] > 0.0:
                delta_cpu_s = mon_stats["sampled_cpu_s"]
            end_rss_mib = round(float(post_scrape.get("process_resident_memory_bytes", 0.0)) / (1024 * 1024), 2)
            ops = snap["ops"]
            all_p99 = max((v["p99"] for v in snap["per_verb"].values()), default=0.0)
        finally:
            shutdown = ha.terminate_pgroup(proc)

        if failures:
            raise RuntimeError(f"api_load worker failures: {failures}")
        if shutdown["exit_code"] != 0 or shutdown["sigkill_escalation"]:
            raise RuntimeError(f"api_load server unclean shutdown: {shutdown}")

        return {
            "startup_ready_ms": ready_ms,
            "idle_rss_mib": idle_rss_mib,
            "end_rss_mib": end_rss_mib,
            "peak_rss_mib": max(mon_stats["peak_rss_mib"], end_rss_mib),
            "mean_rss_mib": mon_stats["mean_rss_mib"],
            "mean_rss_anon_mib": mon_stats["mean_rss_anon_mib"],
            "mean_rss_file_mib": mon_stats["mean_rss_file_mib"],
            "cpu_s": delta_cpu_s,
            "avg_cpu_pct": round(safe_div(delta_cpu_s, snap["elapsed_s"]) * 100.0, 1),
            "ops_per_cpu_s": round(safe_div(ops, delta_cpu_s), 2),
            "cpu_ms_per_1k_ops": round(safe_div(delta_cpu_s * 1000.0, ops / 1000.0), 2) if ops else 0.0,
            "throughput_ops_s": snap["throughput_ops_s"],
            "ops": ops,
            "errors": snap["errors"],
            "error_rate": snap["error_rate"],
            "worst_p99_ms": all_p99,
            "per_verb": snap["per_verb"],
            "series": mon_stats["series"],
        }


UNTRAINED_VERBS = ("secret_create", "secret_get", "secret_delete", "cm_patch", "cm_list", "secret_list")


def run_api_untrained_round(
    binary: Path, duration: float, concurrency: int, lt: Any, ha: Any
) -> dict[str, Any]:
    """Untrained workload: encrypted Secrets (rk-crypto-kms), merge-patch (rk-ssa), filtered 4KiB LISTs."""
    with tempfile.TemporaryDirectory(prefix="rk-bench-untrained-") as tmp:
        root = Path(tmp)
        proc, api_port, ctx, ready_ms, _ = _boot_server(binary, root, lt, ha)
        try:
            # Pre-populate 100 ConfigMaps (4 KiB payload each) + 60 encrypted Secrets.
            seed_client = BenchClient("127.0.0.1", api_port, ctx)
            payload_4k = ("rustkube-bench-payload-0123456789abcdef" * 105)[:4096]
            secret_b64 = base64.b64encode(("kms-secret-material-0123456789abcdef" * 16).encode()).decode()
            try:
                for i in range(100):
                    tier = "app" if i % 2 == 0 else "batch"
                    cm = json.dumps({
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {
                            "name": f"seed-cm-{i:03d}",
                            "namespace": "default",
                            "labels": {"bench": "untrained", "tier": tier, "shard": str(i % 10)},
                        },
                        "data": {"blob": payload_4k, "idx": str(i)},
                    })
                    st, _, _ = seed_client.request("POST", "/api/v1/namespaces/default/configmaps", cm)
                    if not 200 <= st < 300:
                        raise RuntimeError(f"seed ConfigMap {i} failed with HTTP {st}")
                for i in range(60):
                    sec = json.dumps({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {
                            "name": f"seed-sec-{i:03d}",
                            "namespace": "default",
                            "labels": {"bench": "untrained", "tier": "secret", "shard": str(i % 6)},
                        },
                        "type": "Opaque",
                        "data": {"token": secret_b64},
                    })
                    st, _, _ = seed_client.request("POST", "/api/v1/namespaces/default/secrets", sec)
                    if not 200 <= st < 300:
                        raise RuntimeError(f"seed Secret {i} failed with HTTP {st}")
            finally:
                seed_client.close()

            idle_rss_mib = read_pid_rss_mib(proc.pid)
            pre_scrape = _scrape_process_metrics(api_port, ctx, lt, ha)
            pre_cpu = float(pre_scrape.get("process_cpu_seconds_total", 0.0))

            samples = VerbSamples(UNTRAINED_VERBS, lt)
            stop = threading.Event()
            failures: list[str] = []
            flock = threading.Lock()

            def worker_fn(wid: int) -> None:
                client = BenchClient("127.0.0.1", api_port, ctx)
                sec_base = "/api/v1/namespaces/default/secrets"
                cm_base = "/api/v1/namespaces/default/configmaps"
                target_cm = f"{cm_base}/seed-cm-{wid % 100:03d}"

                def do(verb: str, method: str, path: str, body: str | None = None, ct: str = "application/json") -> None:
                    t = time.perf_counter()
                    try:
                        status, _, secs = client.request(method, path, body=body, content_type=ct)
                        samples.record(verb, secs, status)
                    except (http.client.HTTPException, OSError):
                        samples.record(verb, time.perf_counter() - t, None)

                i = 0
                try:
                    while not stop.is_set():
                        sname = f"u-sec-{wid}-{i}"
                        spath = f"{sec_base}/{sname}"
                        sbody = json.dumps({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": {
                                "name": sname,
                                "namespace": "default",
                                "labels": {"bench": "untrained", "worker": str(wid)},
                            },
                            "type": "Opaque",
                            "data": {"payload": secret_b64},
                        })
                        do("secret_create", "POST", sec_base, sbody)
                        do("secret_get", "GET", spath)
                        patch_body = json.dumps({"data": {"rev": f"{wid}-{i}"}})
                        do("cm_patch", "PATCH", target_cm, patch_body, "application/merge-patch+json")
                        if i % 3 == 0:
                            do("cm_list", "GET", f"{cm_base}?labelSelector=tier%3Dapp&limit=200")
                        if i % 4 == 0:
                            do("secret_list", "GET", f"{sec_base}?labelSelector=tier%3Dsecret&limit=100")
                        do("secret_delete", "DELETE", spath)
                        i += 1
                except Exception as exc:  # noqa: BLE001
                    with flock:
                        failures.append(f"untrained-{wid}: {exc}")
                    stop.set()
                finally:
                    client.close()

            mon = ProcMonitor(proc.pid, interval_s=0.25, track_group=False)
            mon.start()
            threads = [threading.Thread(target=worker_fn, args=(w,), daemon=True) for w in range(concurrency)]
            t_start = time.monotonic()
            for th in threads:
                th.start()
            stop.wait(duration)
            stop.set()
            for th in threads:
                th.join(timeout=15.0)
            elapsed_s = time.monotonic() - t_start
            mon_stats = mon.stop()

            snap = samples.snapshot(elapsed_s)
            post_scrape = _scrape_process_metrics(api_port, ctx, lt, ha)
            post_cpu = float(post_scrape.get("process_cpu_seconds_total", 0.0))
            delta_cpu_s = round(max(0.0, post_cpu - pre_cpu), 3)
            if delta_cpu_s <= 0.0 and mon_stats["sampled_cpu_s"] > 0.0:
                delta_cpu_s = mon_stats["sampled_cpu_s"]
            end_rss_mib = round(float(post_scrape.get("process_resident_memory_bytes", 0.0)) / (1024 * 1024), 2)
            ops = snap["ops"]
            worst_p99 = max((v["p99"] for v in snap["per_verb"].values()), default=0.0)
        finally:
            shutdown = ha.terminate_pgroup(proc)

        if failures:
            raise RuntimeError(f"api_untrained failures: {failures}")
        if shutdown["exit_code"] != 0 or shutdown["sigkill_escalation"]:
            raise RuntimeError(f"api_untrained server unclean shutdown: {shutdown}")

        return {
            "startup_ready_ms": ready_ms,
            "idle_rss_mib": idle_rss_mib,
            "end_rss_mib": end_rss_mib,
            "peak_rss_mib": max(mon_stats["peak_rss_mib"], end_rss_mib),
            "mean_rss_mib": mon_stats["mean_rss_mib"],
            "mean_rss_anon_mib": mon_stats["mean_rss_anon_mib"],
            "mean_rss_file_mib": mon_stats["mean_rss_file_mib"],
            "cpu_s": delta_cpu_s,
            "avg_cpu_pct": round(safe_div(delta_cpu_s, snap["elapsed_s"]) * 100.0, 1),
            "ops_per_cpu_s": round(safe_div(ops, delta_cpu_s), 2),
            "cpu_ms_per_1k_ops": round(safe_div(delta_cpu_s * 1000.0, ops / 1000.0), 2) if ops else 0.0,
            "throughput_ops_s": snap["throughput_ops_s"],
            "ops": ops,
            "errors": snap["errors"],
            "error_rate": snap["error_rate"],
            "worst_p99_ms": worst_p99,
            "per_verb": snap["per_verb"],
            "series": mon_stats["series"],
        }


def aggregate_api_rounds(round_list: list[dict[str, Any]], verbs: tuple[str, ...]) -> dict[str, Any]:
    """Summarize multiple ABBA rounds with medians and retain the median-throughput round's time-series."""
    med_tp = statistics.median([r["throughput_ops_s"] for r in round_list])
    rep = min(round_list, key=lambda r: abs(r["throughput_ops_s"] - med_tp))
    per_verb: dict[str, dict[str, Any]] = {}
    for v in verbs:
        per_verb[v] = {
            "count": int(round(statistics.fmean([r["per_verb"][v]["count"] for r in round_list]))),
            "errors": sum(r["per_verb"][v]["errors"] for r in round_list),
            "p50": round(statistics.median([r["per_verb"][v]["p50"] for r in round_list]), 3),
            "p95": round(statistics.median([r["per_verb"][v]["p95"] for r in round_list]), 3),
            "p99": round(statistics.median([r["per_verb"][v]["p99"] for r in round_list]), 3),
            "mean": round(statistics.median([r["per_verb"][v]["mean"] for r in round_list]), 3),
            "max": round(max(r["per_verb"][v]["max"] for r in round_list), 3),
        }
    return {
        "rounds": len(round_list),
        "throughput_ops_s": round(med_tp, 2),
        "throughput_mean_ops_s": round(statistics.fmean([r["throughput_ops_s"] for r in round_list]), 2),
        "throughput_rounds": [r["throughput_ops_s"] for r in round_list],
        "ops_total": sum(r["ops"] for r in round_list),
        "errors_total": sum(r["errors"] for r in round_list),
        "error_rate": round(safe_div(sum(r["errors"] for r in round_list), sum(r["ops"] for r in round_list)), 6),
        "worst_p99_ms": round(statistics.median([r["worst_p99_ms"] for r in round_list]), 3),
        "startup_ready_ms": round(statistics.median([r["startup_ready_ms"] for r in round_list]), 2),
        "idle_rss_mib": round(statistics.median([r["idle_rss_mib"] for r in round_list]), 2),
        "mean_rss_mib": round(statistics.median([r["mean_rss_mib"] for r in round_list]), 2),
        "peak_rss_mib": round(max(r["peak_rss_mib"] for r in round_list), 2),
        "mean_rss_anon_mib": round(statistics.median([r["mean_rss_anon_mib"] for r in round_list]), 2),
        "mean_rss_file_mib": round(statistics.median([r["mean_rss_file_mib"] for r in round_list]), 2),
        "cpu_s": round(statistics.median([r["cpu_s"] for r in round_list]), 3),
        "avg_cpu_pct": round(statistics.median([r["avg_cpu_pct"] for r in round_list]), 1),
        "ops_per_cpu_s": round(statistics.median([r["ops_per_cpu_s"] for r in round_list]), 2),
        "cpu_ms_per_1k_ops": round(statistics.median([r["cpu_ms_per_1k_ops"] for r in round_list]), 2),
        "per_verb": per_verb,
        "series": rep["series"],
    }


def generate_snapshot_fixture(path: Path, count: int) -> int:
    objects = []
    for i in range(1, count + 1):
        objects.append({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": f"bench-cm-{i:06d}",
                "namespace": "bench",
                "uid": f"d0000000-0000-4000-8000-{i:012d}",
                "resourceVersion": str(i),
                "labels": {"group": str(i % 17), "tier": "bench"},
            },
            "data": {"feature": str(i % 7), "config": "abcdef0123456789" * 16},
        })
    raw = json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}, separators=(",", ":"))
    path.write_text(raw, encoding="utf-8")
    return len(raw.encode("utf-8"))


def run_snapshot_import_bench(
    binaries: dict[str, Path], count: int, iterations: int, work_dir: Path
) -> dict[str, Any]:
    fixture = work_dir / "snapshot-fixture.json"
    fixture_bytes = generate_snapshot_fixture(fixture, count)
    env = make_clean_env(os.environ)
    raw_runs: dict[str, list[dict[str, Any]]] = {"cargo": [], "forge": []}
    checkpoints: dict[str, set[str]] = {"cargo": set(), "forge": set()}

    for round_order in interleave_order(iterations):
        for tool in round_order:
            with tempfile.TemporaryDirectory(prefix=f"rk-snap-{tool}-") as tmp:
                cmd = [
                    str(binaries[tool]), "migrate", "import-snapshot", str(fixture),
                    "--format", "bundle", "--data-dir", str(Path(tmp) / "data"),
                    "--dry-run", "-o", "json",
                ]
                res = run_monitored(cmd, env=env, cwd=REPO_ROOT, interval_s=0.05)
                payload = json.loads(res["stdout"])
                if not payload.get("ok") or payload.get("transcoded") != count or payload.get("rejected"):
                    raise RuntimeError(f"{tool} snapshot import failed: {payload}")
                checkpoints[tool].add(payload["checkpoint_sha256"])
                raw_runs[tool].append({
                    "wall_ms": round(res["wall_s"] * 1000.0, 2),
                    "cpu_s": res["cpu_s"],
                    "peak_rss_mib": res["peak_rss_mib"],
                    "objects_per_s": round(safe_div(count, res["wall_s"]), 1),
                    "mib_per_s": round(safe_div(fixture_bytes / (1024 * 1024), res["wall_s"]), 2),
                })

    parity_ok = len(checkpoints["cargo"]) == 1 and checkpoints["cargo"] == checkpoints["forge"]
    summary: dict[str, Any] = {
        "objects": count,
        "fixture_mib": round(fixture_bytes / (1024 * 1024), 2),
        "iterations": iterations,
        "checkpoint_parity_ok": parity_ok,
        "checkpoint_sha256": next(iter(checkpoints["cargo"])) if parity_ok else "MISMATCH",
    }
    for tool in ("cargo", "forge"):
        runs = raw_runs[tool]
        med_ms = statistics.median([r["wall_ms"] for r in runs])
        summary[tool] = {
            "wall_ms": aggregate_numeric([r["wall_ms"] for r in runs]),
            "objects_per_s": round(safe_div(count, med_ms / 1000.0), 1),
            "mib_per_s": round(safe_div(fixture_bytes / (1024 * 1024), med_ms / 1000.0), 2),
            "cpu_s": round(statistics.median([r["cpu_s"] for r in runs]), 3),
            "peak_rss_mib": round(max(r["peak_rss_mib"] for r in runs), 2),
        }
    return summary


def run_cli_ops_bench(binaries: dict[str, Path], cold_iters: int = 15, pki_iters: int = 5) -> dict[str, Any]:
    env = make_clean_env(os.environ)
    features_ms: dict[str, list[float]] = {"cargo": [], "forge": []}
    for order in interleave_order(cold_iters):
        for tool in order:
            t0 = time.perf_counter()
            proc = subprocess.run(
                [str(binaries[tool]), "features", "-o", "json"],
                env=env, capture_output=True, text=True, check=True,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            json.loads(proc.stdout)
            features_ms[tool].append(round(elapsed_ms, 2))

    pki_runs: dict[str, list[dict[str, float]]] = {"cargo": [], "forge": []}
    for order in interleave_order(pki_iters):
        for tool in order:
            with tempfile.TemporaryDirectory(prefix=f"rk-pki-{tool}-") as tmp:
                res = run_monitored(
                    [str(binaries[tool]), "ha-pki", "--out", str(Path(tmp) / "pki"), "--voters", "1,2,3"],
                    env=env, cwd=REPO_ROOT, interval_s=0.05,
                )
                pki_runs[tool].append({
                    "wall_ms": round(res["wall_s"] * 1000.0, 2),
                    "cpu_s": res["cpu_s"],
                    "peak_rss_mib": res["peak_rss_mib"],
                })

    return {
        "features_cold_start": {
            "iterations": cold_iters,
            "cargo": {"wall_ms": aggregate_numeric(features_ms["cargo"])},
            "forge": {"wall_ms": aggregate_numeric(features_ms["forge"])},
        },
        "ha_pki_3voter": {
            "iterations": pki_iters,
            "cargo": {
                "wall_ms": aggregate_numeric([r["wall_ms"] for r in pki_runs["cargo"]]),
                "cpu_s": round(statistics.median([r["cpu_s"] for r in pki_runs["cargo"]]), 3),
                "peak_rss_mib": round(max(r["peak_rss_mib"] for r in pki_runs["cargo"]), 2),
            },
            "forge": {
                "wall_ms": aggregate_numeric([r["wall_ms"] for r in pki_runs["forge"]]),
                "cpu_s": round(statistics.median([r["cpu_s"] for r in pki_runs["forge"]]), 3),
                "peak_rss_mib": round(max(r["peak_rss_mib"] for r in pki_runs["forge"]), 2),
            },
        },
    }


# ---------------------------------------------------------------------------
# CLI entry point


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Benchmark Cargo/LLVM vs Forge for RustKube.")
    p.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSON, HTML, and summary")
    p.add_argument("--forge-home", type=Path, default=Path(os.environ.get("FORGE_HOME", "")), help="Forge installation dir")
    p.add_argument("--forge-version", default=os.environ.get("FORGE_VERSION", "v0.2.2"))
    p.add_argument("--forge-policy", choices=("z", "mixed"), default="z")
    p.add_argument("--cargo-release-profile", choices=("release", "gate"), default="release")
    p.add_argument("--build-jobs", type=int, default=4)
    p.add_argument("--include-debug-build", action="store_true", help="Also benchmark debug cold & incremental builds")
    p.add_argument("--duration", type=float, default=30.0, help="Seconds per API load test round")
    p.add_argument("--concurrency", type=int, default=8, help="API load worker threads")
    p.add_argument("--rounds", type=int, default=2, help="Interleaved ABBA rounds for API workloads")
    p.add_argument("--import-objects", type=int, default=8192, help="ConfigMaps in snapshot import benchmark")
    p.add_argument("--import-iterations", type=int, default=3, help="Interleaved rounds for snapshot import")
    args = p.parse_args(argv)
    if args.build_jobs < 1:
        p.error("--build-jobs must be >= 1")
    if not math.isfinite(args.duration) or args.duration <= 0:
        p.error("--duration must be positive")
    if args.concurrency < 1 or args.rounds < 1:
        p.error("--concurrency and --rounds must be >= 1")
    if args.import_objects < 1 or args.import_iterations < 1:
        p.error("--import-objects and --import-iterations must be >= 1")
    return args


def resolve_forge_paths(forge_home: Path) -> tuple[Path, Path]:
    forge_bin = forge_home / "bin" / "forge"
    if not forge_bin.is_file():
        raise SystemExit(f"Forge binary not found at {forge_bin}. Set --forge-home or FORGE_HOME.")
    ext = "dylib" if sys.platform == "darwin" else "so"
    plugin = f"librustc_codegen_forge.{ext}"
    rustc_v = subprocess.check_output(["rustc", "-vV"], text=True)
    m = re.search(r"^release:\s*(\S+)", rustc_v, re.MULTILINE)
    release = m.group(1) if m else ""
    backend = forge_home / "backend" / release / plugin
    if not backend.is_file():
        backend = forge_home / "backend" / plugin
    if not backend.is_file():
        raise SystemExit(f"Forge backend {plugin} not found under {forge_home / 'backend'}")
    return forge_bin, backend


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = out_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    cargo_bin = shutil.which("cargo") or "cargo"
    forge_home = args.forge_home.resolve()
    forge_bin, forge_backend = resolve_forge_paths(forge_home)

    env_meta = collect_environment(
        cargo_bin, forge_bin, forge_backend, args.forge_policy, args.cargo_release_profile, args.build_jobs
    )

    lt = _load_module("rk_load_test", REPO_ROOT / "tools" / "load-test" / "load_test.py")
    ha = sys.modules["server_ha_gate"]

    with tempfile.TemporaryDirectory(prefix="rk-cargo-vs-forge-") as tmp:
        work_dir = Path(tmp)
        builds, cargo_bin_path, forge_bin_path, cargo_dbg_path, forge_dbg_path = run_build_benchmarks(
            args, work_dir, logs_dir, cargo_bin, forge_home, forge_bin, forge_backend, args.forge_version
        )

        print("==> [Size] Analyzing release binaries and ELF sections...", flush=True)
        binary_size: dict[str, Any] = {
            "release": {
                "cargo": analyze_binary(cargo_bin_path, readelf_log=logs_dir / "readelf-release-cargo.txt"),
                "forge": analyze_binary(forge_bin_path, readelf_log=logs_dir / "readelf-release-forge.txt"),
            }
        }
        if cargo_dbg_path and forge_dbg_path:
            binary_size["debug"] = {
                "cargo": analyze_binary(cargo_dbg_path, readelf_log=logs_dir / "readelf-debug-cargo.txt"),
                "forge": analyze_binary(forge_dbg_path, readelf_log=logs_dir / "readelf-debug-forge.txt"),
            }

        binaries = {"cargo": cargo_bin_path, "forge": forge_bin_path}

        # Runtime Suite A: Trained API Load Test (ConfigMap CRUD + List, ABBA rounds)
        trained_rounds: dict[str, list[dict[str, Any]]] = {"cargo": [], "forge": []}
        for r_idx, order in enumerate(interleave_order(args.rounds), start=1):
            for tool in order:
                print(
                    f"==> [Runtime: API CRUD] Round {r_idx}/{args.rounds} ({tool}, {args.duration:.0f}s, {args.concurrency} workers)...",
                    flush=True,
                )
                trained_rounds[tool].append(
                    run_api_trained_round(binaries[tool], args.duration, args.concurrency, lt, ha)
                )
        api_load = {
            "duration_s": args.duration,
            "concurrency": args.concurrency,
            "cargo": aggregate_api_rounds(trained_rounds["cargo"], lt.VERBS),
            "forge": aggregate_api_rounds(trained_rounds["forge"], lt.VERBS),
        }

        # Runtime Suite B: Untrained API Workload (Encrypted Secrets + Merge-Patch + 4KiB Filtered LISTs)
        untrained_rounds: dict[str, list[dict[str, Any]]] = {"cargo": [], "forge": []}
        for r_idx, order in enumerate(interleave_order(args.rounds), start=1):
            for tool in order:
                print(
                    f"==> [Runtime: API Untrained] Round {r_idx}/{args.rounds} ({tool}, {args.duration:.0f}s, {args.concurrency} workers)...",
                    flush=True,
                )
                untrained_rounds[tool].append(
                    run_api_untrained_round(binaries[tool], args.duration, args.concurrency, lt, ha)
                )
        api_untrained = {
            "duration_s": args.duration,
            "concurrency": args.concurrency,
            "cargo": aggregate_api_rounds(untrained_rounds["cargo"], UNTRAINED_VERBS),
            "forge": aggregate_api_rounds(untrained_rounds["forge"], UNTRAINED_VERBS),
        }

        # Runtime Suite C: Offline Snapshot Import / Transcode
        print(
            f"==> [Runtime: Snapshot Import] {args.import_objects} objects x {args.import_iterations} interleaved rounds...",
            flush=True,
        )
        snapshot_import = run_snapshot_import_bench(
            binaries, args.import_objects, args.import_iterations, work_dir
        )

        # Runtime Suite D: CLI Cold Start & 3-Voter Crypto PKI Generation
        print("==> [Runtime: CLI & Crypto PKI] Running cold-start and ha-pki benchmarks...", flush=True)
        cli_ops = run_cli_ops_bench(binaries)

    results = {
        "schema_version": 1,
        "environment": env_meta,
        "config": {
            "forge_policy": args.forge_policy,
            "cargo_release_profile": args.cargo_release_profile,
            "build_jobs": args.build_jobs,
            "include_debug_build": args.include_debug_build,
            "duration_s": args.duration,
            "concurrency": args.concurrency,
            "rounds": args.rounds,
            "import_objects": args.import_objects,
            "import_iterations": args.import_iterations,
        },
        "builds": builds,
        "binary_size": binary_size,
        "runtime": {
            "api_load": api_load,
            "api_untrained": api_untrained,
            "snapshot_import": snapshot_import,
            "cli_ops": cli_ops,
        },
    }

    json_path = out_dir / "benchmark-results.json"
    json_path.write_text(json.dumps(results, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"==> Wrote {json_path}", flush=True)

    # Render standalone HTML artifact and Markdown step summary.
    report_mod = _load_module("rk_bench_report", HERE / "report.py")
    html_path = out_dir / "cargo-vs-forge-report.html"
    md_path = out_dir / "step-summary.md"
    html_path.write_text(report_mod.render_html(results), encoding="utf-8")
    md_path.write_text(report_mod.render_markdown_summary(results), encoding="utf-8")
    print(f"==> Wrote {html_path} ({html_path.stat().st_size:,} bytes)", flush=True)
    print(f"==> Wrote {md_path}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
