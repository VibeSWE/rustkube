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
import random
import re
import resource
import shutil
import signal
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


def parse_proc_status_ctxt(text: str) -> dict[str, int]:
    """Parse voluntary/nonvoluntary context switches from /proc/<pid>/status."""
    wanted = ("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches")
    found: dict[str, int] = {k: 0 for k in wanted}
    for line in text.splitlines():
        key, sep, rest = line.partition(":")
        if sep and key in found:
            parts = rest.strip().split()
            if parts and parts[0].isdigit():
                found[key] = int(parts[0])
    return found


def parse_proc_io(text: str) -> dict[str, int]:
    """Parse syscall and byte counters from /proc/<pid>/io."""
    wanted = ("rchar", "wchar", "syscr", "syscw", "read_bytes", "write_bytes")
    found: dict[str, int] = {k: 0 for k in wanted}
    for line in text.splitlines():
        key, sep, rest = line.partition(":")
        if sep and key in found:
            val = rest.strip()
            if val.isdigit():
                found[key] = int(val)
    return found


def parse_proc_stat(text: str) -> dict[str, int] | None:
    """Parse pid, ppid, pgrp, minflt, majflt, utime, stime, starttime from /proc/<pid>/stat."""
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
    # ppid=4 (idx 1), pgrp=5 (idx 2), minflt=10 (idx 7), majflt=12 (idx 9),
    # utime=14 (idx 11), stime=15 (idx 12), starttime=22 (idx 19).
    if len(fields) < 20:
        return None
    try:
        return {
            "pid": int(pid_str),
            "ppid": int(fields[1]),
            "pgrp": int(fields[2]),
            "minflt": int(fields[7]),
            "majflt": int(fields[9]),
            "utime": int(fields[11]),
            "stime": int(fields[12]),
            "starttime": int(fields[19]),
        }
    except ValueError:
        return None


def read_proc_op_counters(pid: int) -> dict[str, int]:
    """Snapshot per-process kernel operation counters from /proc/<pid>/{stat,status,io}."""
    out: dict[str, int] = {
        "minflt": 0,
        "majflt": 0,
        "voluntary_ctxt_switches": 0,
        "nonvoluntary_ctxt_switches": 0,
        "rchar": 0,
        "wchar": 0,
        "syscr": 0,
        "syscw": 0,
        "read_bytes": 0,
        "write_bytes": 0,
    }
    if not (sys.platform.startswith("linux") and Path("/proc").is_dir()):
        return out
    try:
        st = parse_proc_stat(Path(f"/proc/{pid}/stat").read_text(errors="replace"))
        if st is not None:
            out["minflt"] = st["minflt"]
            out["majflt"] = st["majflt"]
    except OSError:
        pass
    try:
        out.update(parse_proc_status_ctxt(Path(f"/proc/{pid}/status").read_text(errors="replace")))
    except OSError:
        pass
    try:
        out.update(parse_proc_io(Path(f"/proc/{pid}/io").read_text(errors="replace")))
    except OSError:
        pass
    return out


def diff_proc_op_counters(pre: dict[str, int], post: dict[str, int], ops: int) -> dict[str, Any]:
    """Compute delta kernel/OS operation counters normalized per 1,000 workload ops."""
    minflt = max(0, post.get("minflt", 0) - pre.get("minflt", 0))
    majflt = max(0, post.get("majflt", 0) - pre.get("majflt", 0))
    vol = max(0, post.get("voluntary_ctxt_switches", 0) - pre.get("voluntary_ctxt_switches", 0))
    nonvol = max(0, post.get("nonvoluntary_ctxt_switches", 0) - pre.get("nonvoluntary_ctxt_switches", 0))
    ctxt = vol + nonvol
    syscr = max(0, post.get("syscr", 0) - pre.get("syscr", 0))
    syscw = max(0, post.get("syscw", 0) - pre.get("syscw", 0))
    syscalls = syscr + syscw
    rchar = max(0, post.get("rchar", 0) - pre.get("rchar", 0))
    wchar = max(0, post.get("wchar", 0) - pre.get("wchar", 0))
    read_bytes = max(0, post.get("read_bytes", 0) - pre.get("read_bytes", 0))
    write_bytes = max(0, post.get("write_bytes", 0) - pre.get("write_bytes", 0))
    k_ops = ops / 1000.0 if ops > 0 else 0.0
    return {
        "minflt": minflt,
        "majflt": majflt,
        "voluntary_ctxt_switches": vol,
        "nonvoluntary_ctxt_switches": nonvol,
        "ctxt_switches": ctxt,
        "syscr": syscr,
        "syscw": syscw,
        "syscalls": syscalls,
        "rchar": rchar,
        "wchar": wchar,
        "read_bytes": read_bytes,
        "write_bytes": write_bytes,
        "minflt_per_1k_ops": round(safe_div(minflt, k_ops), 2),
        "ctxt_switches_per_1k_ops": round(safe_div(ctxt, k_ops), 2),
        "syscalls_per_1k_ops": round(safe_div(syscalls, k_ops), 2),
        "io_kib_per_1k_ops": round(safe_div((rchar + wchar) / 1024.0, k_ops), 2),
    }


def parse_cachegrind_out(text: str) -> dict[str, Any]:
    """Parse Valgrind cachegrind --cachegrind-out-file `events:` and `summary:` lines."""
    events: list[str] = []
    summary_vals: list[int] = []
    for line in text.splitlines():
        if line.startswith("events:"):
            events = line.split(":", 1)[1].strip().split()
        elif line.startswith("summary:"):
            raw_vals = line.split(":", 1)[1].strip().split()
            summary_vals = [int(v) for v in raw_vals if v.isdigit()]
    if not events or len(events) != len(summary_vals):
        raise ValueError("cachegrind output missing matching events:/summary: lines")
    raw = dict(zip(events, summary_vals))
    ir = raw.get("Ir", 0)
    i1mr = raw.get("I1mr", 0)
    ilmr = raw.get("ILmr", 0)
    dr = raw.get("Dr", 0)
    d1mr = raw.get("D1mr", 0)
    dlmr = raw.get("DLmr", 0)
    dw = raw.get("Dw", 0)
    d1mw = raw.get("D1mw", 0)
    dlmw = raw.get("DLmw", 0)
    bc = raw.get("Bc", 0)
    bcm = raw.get("Bcm", 0)
    bi = raw.get("Bi", 0)
    bim = raw.get("Bim", 0)
    data_refs = dr + dw
    d1_misses = d1mr + d1mw
    branches = bc + bi
    branch_misses = bcm + bim
    return {
        "events": raw,
        "ir": ir,
        "i1mr": i1mr,
        "ilmr": ilmr,
        "dr": dr,
        "dw": dw,
        "data_refs": data_refs,
        "d1_misses": d1_misses,
        "dl_misses": dlmr + dlmw,
        "branches": branches,
        "branch_misses": branch_misses,
        "l1_i_miss_pct": round(safe_div(i1mr * 100.0, ir), 4),
        "l1_d_miss_pct": round(safe_div(d1_misses * 100.0, data_refs), 4),
        "branch_miss_pct": round(safe_div(branch_misses * 100.0, branches), 4),
    }


def _normalize_perf_event_name(raw_name: str) -> str:
    """Normalize Linux perf event names across standard and hybrid (cpu_core/cpu_atom) PMUs."""
    name = raw_name.strip()
    if "/" in name:
        parts = [p for p in name.split("/") if p]
        if len(parts) >= 2 and parts[0].startswith("cpu"):
            name = parts[1]
        elif parts:
            name = parts[0]
    if ":" in name:
        name = name.split(":", 1)[0]
    return name


def parse_perf_stat_csv(text: str) -> dict[str, Any]:
    """Parse `perf stat -x,` stderr output, summing hybrid PMU counters when present."""
    totals: dict[str, int] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        cols = stripped.split(",")
        if len(cols) < 3:
            continue
        raw_val = cols[0].strip()
        ev = _normalize_perf_event_name(cols[2])
        if not ev or not raw_val or raw_val.startswith("<"):
            continue
        try:
            val = int(round(float(raw_val)))
        except ValueError:
            continue
        totals[ev] = totals.get(ev, 0) + val

    instructions = totals.get("instructions", 0)
    cycles = totals.get("cycles", 0)
    branches = totals.get("branches", 0)
    branch_misses = totals.get("branch-misses", 0)
    l1_icache_misses = totals.get("L1-icache-load-misses", 0)
    return {
        "raw": totals,
        "instructions": instructions,
        "cycles": cycles,
        "ipc": round(safe_div(instructions, cycles), 3),
        "branches": branches,
        "branch_misses": branch_misses,
        "branch_miss_pct": round(safe_div(branch_misses * 100.0, branches), 4),
        "l1_icache_load_misses": l1_icache_misses,
        "l1_icache_misses_per_1k_inst": round(safe_div(l1_icache_misses * 1000.0, instructions), 4),
    }


def probe_cachegrind() -> dict[str, Any]:
    """Detect valgrind cachegrind availability and --cache-sim flag support."""
    vg = shutil.which("valgrind")
    if not vg:
        return {"available": False, "reason": "valgrind not installed on PATH"}
    try:
        ver = subprocess.run([vg, "--version"], capture_output=True, text=True, timeout=10, check=False)
        help_p = subprocess.run(
            [vg, "--tool=cachegrind", "--help"], capture_output=True, text=True, timeout=10, check=False
        )
    except OSError as exc:
        return {"available": False, "reason": str(exc)}
    if ver.returncode != 0:
        return {"available": False, "reason": (ver.stderr or ver.stdout).strip() or "valgrind --version failed"}
    return {
        "available": True,
        "binary": vg,
        "version": ver.stdout.strip(),
        "supports_cache_sim": "--cache-sim=" in (help_p.stdout + help_p.stderr),
    }


PERF_STAT_EVENTS = "instructions,cycles,branches,branch-misses,L1-icache-load-misses"


def probe_perf_stat() -> dict[str, Any]:
    """Check whether hardware PMU counters (instructions + cycles) are readable via `perf stat`."""
    perf_bin = shutil.which("perf")
    if not perf_bin:
        return {"available": False, "reason": "perf not installed on PATH"}
    try:
        proc = subprocess.run(
            [perf_bin, "stat", "-x,", "-e", PERF_STAT_EVENTS, "--", "true"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except OSError as exc:
        return {"available": False, "reason": str(exc)}
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        return {"available": False, "reason": msg[-1] if msg else f"perf exited {proc.returncode}"}
    parsed = parse_perf_stat_csv(proc.stderr)
    if parsed["instructions"] <= 0 or parsed["cycles"] <= 0:
        return {
            "available": False,
            "reason": "hardware PMU counters not supported or blocked by host hypervisor",
        }
    return {"available": True, "binary": perf_bin, "events": PERF_STAT_EVENTS}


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


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * p
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def interleave_order(rounds: int, tools: tuple[str, ...] | list[str] = ("cargo", "forge")) -> list[list[str]]:
    """Interleaved round schedule (ABBA for 2 tools, rotated/mirrored for 3+) to cancel runner drift."""
    seq = list(tools)
    n = len(seq)
    if n <= 2:
        return [seq if r % 2 == 0 else list(reversed(seq)) for r in range(rounds)]
    out: list[list[str]] = []
    for r in range(rounds):
        shift = (r // 2) % n
        rot = seq[shift:] + seq[:shift]
        out.append(rot if r % 2 == 0 else list(reversed(rot)))
    return out


def aggregate_numeric(values: list[float], *, n_boot: int = 1000) -> dict[str, Any]:
    if not values:
        return {"n": 0, "median": 0.0, "mean": 0.0, "min": 0.0, "max": 0.0, "iqr": 0.0, "ci95_low": 0.0, "ci95_high": 0.0, "samples": []}
    ordered = sorted(values)
    n = len(ordered)
    med = statistics.median(ordered)
    iqr = _percentile(ordered, 0.75) - _percentile(ordered, 0.25)
    if n >= 2 and n_boot > 0:
        rng = random.Random(0)
        boots = sorted(statistics.median(rng.choices(ordered, k=n)) for _ in range(n_boot))
        ci_lo = _percentile(boots, 0.025)
        ci_hi = _percentile(boots, 0.975)
    else:
        ci_lo = ci_hi = med
    return {
        "n": n,
        "median": round(med, 3),
        "mean": round(statistics.fmean(ordered), 3),
        "min": round(ordered[0], 3),
        "max": round(ordered[-1], 3),
        "iqr": round(iqr, 3),
        "ci95_low": round(ci_lo, 3),
        "ci95_high": round(ci_hi, 3),
        "samples": [round(v, 3) for v in values],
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
    t0 = time.perf_counter()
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
        wall_s = time.perf_counter() - t0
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
        "wall_s": round(wall_s, 6),
        "cpu_s": round(cpu_total, 6),
        "cpu_user_s": round(cpu_user, 3),
        "cpu_sys_s": round(cpu_sys, 3),
        "avg_cpu_pct": round(avg_cpu_pct, 1),
        "peak_rss_mib": mon_stats["peak_rss_mib"],
        "mean_rss_mib": mon_stats["mean_rss_mib"],
        "minflt": max(0, int(r_after.ru_minflt - r_before.ru_minflt)),
        "majflt": max(0, int(r_after.ru_majflt - r_before.ru_majflt)),
        "voluntary_ctxt_switches": max(0, int(r_after.ru_nvcsw - r_before.ru_nvcsw)),
        "nonvoluntary_ctxt_switches": max(0, int(r_after.ru_nivcsw - r_before.ru_nivcsw)),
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
        "forge_version": " · ".join(line.strip() for line in cmd_out([str(forge_bin), "--version"]).splitlines() if line.strip()),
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


def _append_rustflag(env: dict[str, str], flag: str) -> None:
    if "CARGO_ENCODED_RUSTFLAGS" in env and env["CARGO_ENCODED_RUSTFLAGS"]:
        env["CARGO_ENCODED_RUSTFLAGS"] = f"{env['CARGO_ENCODED_RUSTFLAGS']}\x1f{flag}"
    else:
        existing = env.get("RUSTFLAGS", "").strip()
        env["RUSTFLAGS"] = f"{existing} {flag}".strip() if existing else flag


def find_llvm_profdata() -> str:
    found = shutil.which("llvm-profdata")
    if found:
        return found
    try:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        rustc_v = subprocess.check_output(["rustc", "-vV"], text=True)
        m = re.search(r"^host:\s*(\S+)", rustc_v, re.MULTILINE)
        if m:
            candidate = Path(sysroot) / "lib" / "rustlib" / m.group(1) / "bin" / "llvm-profdata"
            if candidate.is_file():
                return str(candidate)
    except (OSError, subprocess.CalledProcessError):
        pass
    raise SystemExit("llvm-profdata not found. Install the rustup 'llvm-tools' component for --include-cargo-pgo.")


def resolve_cpu_pinning(enabled: bool) -> dict[str, Any]:
    if not enabled or not hasattr(os, "sched_getaffinity"):
        return {"enabled": False, "server_cpus": [], "client_cpus": []}
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 2:
        return {"enabled": False, "server_cpus": [], "client_cpus": []}
    half = len(cpus) // 2
    return {"enabled": True, "server_cpus": cpus[:half], "client_cpus": cpus[half:]}


def resolve_tmp_base(use_tmpfs: bool) -> str | None:
    if use_tmpfs and os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
        return "/dev/shm"
    return None


def _build_cargo_llvm_pgo(
    *,
    cargo_bin: str,
    profile: str,
    build_jobs: int,
    target_cpu: str,
    work_dir: Path,
    logs_dir: Path,
) -> tuple[dict[str, Any], Path]:
    profdata_bin = find_llvm_profdata()
    pgo_dir = work_dir / "cargo-pgo-run"
    prof_raw_dir = pgo_dir / "profiles"
    pgo_target = work_dir / "target-release-cargo-pgo"
    prof_raw_dir.mkdir(parents=True, exist_ok=True)
    merged = pgo_dir / "merged.profdata"

    gen_env = make_clean_env(os.environ)
    gen_env["CARGO_INCREMENTAL"] = "0"
    if target_cpu:
        _append_rustflag(gen_env, f"-Ctarget-cpu={target_cpu}")
    _append_rustflag(gen_env, f"-Cprofile-generate={prof_raw_dir}")
    gen_cmd = [
        cargo_bin, "build", "--locked", "--profile", profile,
        "-p", "rustkube", "--bin", "rustkube", f"-j{build_jobs}",
        "--config", f"profile.{profile}.strip=false",
        "--target-dir", str(pgo_target),
    ]
    print(f"==> [Build] Cargo LLVM PGO pass 1/gen (--profile {profile}, -j{build_jobs})...", flush=True)
    gen_log = logs_dir / "build-release-cargo-pgo-gen.log"
    gen_res = attach_build_log_metrics(
        run_monitored(gen_cmd, env=gen_env, cwd=REPO_ROOT, log_path=gen_log), gen_log
    )
    inst_bin = pgo_target / profile / "rustkube"
    if not inst_bin.is_file():
        raise RuntimeError(f"Expected instrumented Cargo binary at {inst_bin}")

    # Match tools/forge-pgo/forge_pgo.py's exact training workload (4096-obj dry import + 6s API load).
    fp_mod = _load_module("rk_forge_pgo_train", REPO_ROOT / "tools" / "forge-pgo" / "forge_pgo.py")
    sample = pgo_dir / "configmaps.json"
    fp_mod.fixture(sample)
    train_env = make_clean_env(os.environ)
    train_env.pop("LLVM_PROFILE_FILE", None)
    print("==> [Build] Cargo LLVM PGO training (import + 6s API)...", flush=True)
    t_imp = run_monitored(
        [str(inst_bin), "migrate", "import-snapshot", str(sample), "--format", "bundle",
         "--data-dir", str(pgo_dir / "scratch"), "--dry-run", "-o", "json"],
        env=train_env, cwd=REPO_ROOT,
    )
    snap = json.loads(t_imp["stdout"])
    if not snap.get("ok") or snap.get("transcoded") != 4096 or snap.get("rejected"):
        raise RuntimeError(f"Cargo PGO training import failed: {snap}")
    t_api = run_monitored(
        [sys.executable, "-B", str(REPO_ROOT / "tools" / "load-test" / "load_test.py"),
         "--bin-dir", str(inst_bin.parent), "--concurrency", "4", "--duration", "6",
         "--list-every", "3", "--max-error-rate", "0", "--report-out", str(pgo_dir / "training.json")],
        env=train_env, cwd=REPO_ROOT, log_path=logs_dir / "build-release-cargo-pgo-train-api.log",
    )
    api_report = json.loads((pgo_dir / "training.json").read_text())
    if not api_report.get("ok") or api_report["metrics"]["errors"]:
        raise RuntimeError(f"Cargo PGO training API failed: {api_report}")
    if not list(prof_raw_dir.glob("*.profraw")):
        raise RuntimeError(f"No .profraw files generated in {prof_raw_dir}")

    t_merge = run_monitored(
        [profdata_bin, "merge", "-o", str(merged), str(prof_raw_dir)],
        env=train_env, cwd=REPO_ROOT, log_path=logs_dir / "build-release-cargo-pgo-merge.log",
    )
    shutil.rmtree(prof_raw_dir, ignore_errors=True)
    shutil.rmtree(pgo_dir / "scratch", ignore_errors=True)

    use_env = make_clean_env(os.environ)
    use_env["CARGO_INCREMENTAL"] = "0"
    if target_cpu:
        _append_rustflag(use_env, f"-Ctarget-cpu={target_cpu}")
    _append_rustflag(use_env, f"-Cprofile-use={merged}")
    use_cmd = [
        cargo_bin, "build", "--locked", "--profile", profile,
        "-p", "rustkube", "--bin", "rustkube", f"-j{build_jobs}",
        "--target-dir", str(pgo_target),
    ]
    print(f"==> [Build] Cargo LLVM PGO pass 2/use (--profile {profile}, -j{build_jobs})...", flush=True)
    use_log = logs_dir / "build-release-cargo-pgo-use.log"
    use_res = attach_build_log_metrics(
        run_monitored(use_cmd, env=use_env, cwd=REPO_ROOT, log_path=use_log), use_log
    )
    pgo_bin = pgo_target / profile / "rustkube"
    if not pgo_bin.is_file():
        raise RuntimeError(f"Expected Cargo LLVM PGO binary at {pgo_bin}")

    out_dir = work_dir / "bin" / "cargo_pgo"
    out_dir.mkdir(parents=True, exist_ok=True)
    final_bin = out_dir / "rustkube"
    shutil.copy2(pgo_bin, final_bin)
    shutil.rmtree(pgo_target, ignore_errors=True)

    total_wall = gen_res["wall_s"] + t_imp["wall_s"] + t_api["wall_s"] + t_merge["wall_s"] + use_res["wall_s"]
    total_cpu = gen_res["cpu_s"] + t_imp["cpu_s"] + t_api["cpu_s"] + t_merge["cpu_s"] + use_res["cpu_s"]
    summary: dict[str, Any] = {
        "cmd": use_cmd,
        "wall_s": round(total_wall, 6),
        "cpu_s": round(total_cpu, 6),
        "peak_rss_mib": max(gen_res["peak_rss_mib"], use_res["peak_rss_mib"]),
        "phases": {
            "gen_s": round(gen_res["wall_s"], 3),
            "train_import_s": round(t_imp["wall_s"], 3),
            "train_api_s": round(t_api["wall_s"], 3),
            "merge_s": round(t_merge["wall_s"], 3),
            "use_s": round(use_res["wall_s"], 3),
        },
    }
    return summary, final_bin


def _run_repeated_incremental(
    *,
    label: str,
    src_path: Path,
    orig_bytes: bytes,
    cargo_cmd: list[str],
    forge_cmd: list[str],
    cargo_env: dict[str, str],
    forge_env: dict[str, str],
    logs_dir: Path,
    log_prefix: str,
    iterations: int,
) -> dict[str, dict[str, Any]]:
    samples: dict[str, list[dict[str, Any]]] = {"cargo": [], "forge": []}
    for i, order in enumerate(interleave_order(iterations), start=2):
        src_path.write_bytes(orig_bytes + f"\n// bench-cargo-vs-forge incremental nonce {i}\n".encode())
        time.sleep(0.05)
        for tool in order:
            log_p = logs_dir / f"{log_prefix}-{i}-{tool}.log"
            cmd = cargo_cmd if tool == "cargo" else forge_cmd
            env = cargo_env if tool == "cargo" else forge_env
            res = attach_build_log_metrics(run_monitored(cmd, env=env, cwd=REPO_ROOT, log_path=log_p), log_p)
            samples[tool].append(res)
    out: dict[str, dict[str, Any]] = {}
    for tool in ("cargo", "forge"):
        runs = samples[tool]
        walls = [r["wall_s"] for r in runs]
        med = statistics.median(walls)
        rep = dict(min(runs, key=lambda r: abs(r["wall_s"] - med)))
        rep["wall_s"] = round(med, 6)
        rep["wall_s_stats"] = aggregate_numeric(walls)
        rep["wall_s_samples"] = [round(w, 6) for w in walls]
        rep["iterations"] = iterations
        out[tool] = rep
    print(
        f"    {label} median ({iterations}x): cargo={out['cargo']['wall_s']:.3f}s forge={out['forge']['wall_s']:.3f}s",
        flush=True,
    )
    return out


def run_build_benchmarks(
    args: argparse.Namespace,
    work_dir: Path,
    logs_dir: Path,
    cargo_bin: str,
    forge_home: Path,
    forge_bin: Path,
    forge_backend: Path,
    forge_version: str,
) -> tuple[dict[str, Any], Path, Path, Path | None, Path | None, Path | None]:
    builds: dict[str, Any] = {}
    cargo_env = make_clean_env(os.environ)
    cargo_env["CARGO_INCREMENTAL"] = "0"
    if args.cargo_target_cpu:
        _append_rustflag(cargo_env, f"-Ctarget-cpu={args.cargo_target_cpu}")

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

    cargo_pgo_bin_path: Path | None = None
    if args.include_cargo_pgo:
        cargo_pgo_res, cargo_pgo_bin_path = _build_cargo_llvm_pgo(
            cargo_bin=cargo_bin,
            profile=args.cargo_release_profile,
            build_jobs=args.build_jobs,
            target_cpu=args.cargo_target_cpu,
            work_dir=work_dir,
            logs_dir=logs_dir,
        )
        builds["release"]["cargo_pgo"] = cargo_pgo_res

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

            print(
                f"==> [Build] Incremental rebuild warm ({args.incremental_iterations}x interleaved, leaf binary: rustkube)...",
                flush=True,
            )
            builds["incremental_bin_warm"] = _run_repeated_incremental(
                label="incremental_bin_warm",
                src_path=main_rs,
                orig_bytes=orig_main,
                cargo_cmd=cargo_dbg_cmd,
                forge_cmd=forge_dbg_cmd,
                cargo_env=cargo_dbg_env,
                forge_env=forge_dbg_env,
                logs_dir=logs_dir,
                log_prefix="build-inc-bin-warm",
                iterations=args.incremental_iterations,
            )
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

            print(
                f"==> [Build] Incremental rebuild warm ({args.incremental_iterations}x interleaved, hot kernel lib: rk-wire)...",
                flush=True,
            )
            builds["incremental_hot_lib_warm"] = _run_repeated_incremental(
                label="incremental_hot_lib_warm",
                src_path=wire_rs,
                orig_bytes=orig_wire,
                cargo_cmd=cargo_wire_cmd,
                forge_cmd=forge_wire_cmd,
                cargo_env=cargo_dbg_env,
                forge_env=forge_dbg_env,
                logs_dir=logs_dir,
                log_prefix="build-inc-lib-warm",
                iterations=args.incremental_iterations,
            )
        finally:
            wire_rs.write_bytes(orig_wire)

        shutil.rmtree(cargo_dbg_target, ignore_errors=True)
        shutil.rmtree(forge_dbg_target, ignore_errors=True)
        shutil.rmtree(forge_dbg_store, ignore_errors=True)

    return builds, final_cargo_bin, final_forge_bin, cargo_pgo_bin_path, cargo_dbg_bin, forge_dbg_bin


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


def _boot_server(
    binary: Path,
    root: Path,
    lt: Any,
    ha: Any,
    *,
    server_cpus: list[int] | None = None,
) -> tuple[subprocess.Popen[bytes], int, ssl.SSLContext, float, Path]:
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
    if server_cpus and hasattr(os, "sched_setaffinity"):
        try:
            os.sched_setaffinity(proc.pid, set(server_cpus))
        except OSError:
            pass
    lt.wait_ready(api_port, ctx, proc, timeout=45.0)
    ready_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return proc, api_port, ctx, ready_ms, log_path


def _scrape_process_metrics(port: int, ctx: ssl.SSLContext, lt: Any, ha: Any) -> dict[str, Any]:
    status, _, raw = ha.https_request(port, "GET", "/metrics", ctx, timeout=10.0)
    if status != 200:
        return {"ok": False, "status": status}
    return lt.metrics_evidence(raw)


class PerfStatAttach:
    """Attach `perf stat -p <pid>` during a live server load window when hardware PMUs are available."""

    def __init__(self, pid: int, perf_probe: dict[str, Any] | None) -> None:
        self._pid = pid
        self._probe = perf_probe
        self._proc: subprocess.Popen[str] | None = None

    def start(self) -> None:
        if not self._probe or not self._probe.get("available"):
            return
        try:
            self._proc = subprocess.Popen(
                [
                    str(self._probe["binary"]), "stat", "-x,", "-p", str(self._pid),
                    "-e", str(self._probe.get("events", PERF_STAT_EVENTS)),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
        except OSError:
            self._proc = None

    def stop(self, ops: int) -> dict[str, Any] | None:
        if self._proc is None:
            return None
        try:
            self._proc.send_signal(signal.SIGINT)
            _, stderr_text = self._proc.communicate(timeout=10.0)
        except (OSError, subprocess.TimeoutExpired):
            try:
                self._proc.kill()
                self._proc.wait(timeout=5.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
            return None
        parsed = parse_perf_stat_csv(stderr_text)
        if parsed["instructions"] <= 0:
            return None
        parsed["instructions_per_op"] = round(safe_div(parsed["instructions"], ops), 1)
        parsed["cycles_per_op"] = round(safe_div(parsed["cycles"], ops), 1)
        parsed["l1_icache_misses_per_1k_ops"] = round(safe_div(parsed["l1_icache_load_misses"], ops / 1000.0), 2) if ops else 0.0
        return parsed


def _with_client_affinity(client_cpus: list[int] | None, fn: Any) -> Any:
    if not client_cpus or not hasattr(os, "sched_getaffinity") or not hasattr(os, "sched_setaffinity"):
        return fn()
    orig = os.sched_getaffinity(0)
    try:
        os.sched_setaffinity(0, set(client_cpus))
    except OSError:
        return fn()
    try:
        return fn()
    finally:
        try:
            os.sched_setaffinity(0, orig)
        except OSError:
            pass


def run_api_trained_round(
    binary: Path,
    duration: float,
    concurrency: int,
    lt: Any,
    ha: Any,
    perf_probe: dict[str, Any] | None = None,
    *,
    warmup: float = 0.0,
    server_cpus: list[int] | None = None,
    client_cpus: list[int] | None = None,
    tmp_base: str | None = None,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rk-bench-api-", dir=tmp_base) as tmp:
        root = Path(tmp)
        proc, api_port, ctx, ready_ms, _ = _boot_server(binary, root, lt, ha, server_cpus=server_cpus)
        try:
            idle_rss_mib = read_pid_rss_mib(proc.pid)
            if warmup > 0.0:
                warm_args = argparse.Namespace(concurrency=concurrency, duration=warmup, list_every=5)
                _, warm_failures = _with_client_affinity(client_cpus, lambda: lt.run_workers(warm_args, api_port, ctx))
                if warm_failures:
                    raise RuntimeError(f"api_load warmup failures: {warm_failures}")
            pre_scrape = _scrape_process_metrics(api_port, ctx, lt, ha)
            pre_cpu = float(pre_scrape.get("process_cpu_seconds_total", 0.0))
            pre_ops = read_proc_op_counters(proc.pid)

            mon = ProcMonitor(proc.pid, interval_s=0.25, track_group=False)
            pmu_att = PerfStatAttach(proc.pid, perf_probe)
            mon.start()
            pmu_att.start()
            worker_args = argparse.Namespace(concurrency=concurrency, duration=duration, list_every=5)
            snap, failures = _with_client_affinity(client_cpus, lambda: lt.run_workers(worker_args, api_port, ctx))
            pmu_stats = pmu_att.stop(snap["ops"])
            mon_stats = mon.stop()

            post_ops = read_proc_op_counters(proc.pid)
            post_scrape = _scrape_process_metrics(api_port, ctx, lt, ha)
            post_cpu = float(post_scrape.get("process_cpu_seconds_total", 0.0))
            delta_cpu_s = round(max(0.0, post_cpu - pre_cpu), 3)
            if delta_cpu_s <= 0.0 and mon_stats["sampled_cpu_s"] > 0.0:
                delta_cpu_s = mon_stats["sampled_cpu_s"]
            end_rss_mib = round(float(post_scrape.get("process_resident_memory_bytes", 0.0)) / (1024 * 1024), 2)
            ops = snap["ops"]
            all_p99 = max((v["p99"] for v in snap["per_verb"].values()), default=0.0)
            os_ops = diff_proc_op_counters(pre_ops, post_ops, ops)
        finally:
            shutdown = ha.terminate_pgroup(proc)

        if failures:
            raise RuntimeError(f"api_load worker failures: {failures}")
        if shutdown["exit_code"] != 0 or shutdown["sigkill_escalation"]:
            raise RuntimeError(f"api_load server unclean shutdown: {shutdown}")

        result: dict[str, Any] = {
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
            "os_ops": os_ops,
            "per_verb": snap["per_verb"],
            "series": mon_stats["series"],
        }
        if pmu_stats is not None:
            result["pmu"] = pmu_stats
        return result


UNTRAINED_VERBS = ("secret_create", "secret_get", "secret_delete", "cm_patch", "cm_list", "secret_list")


def run_api_untrained_round(
    binary: Path,
    duration: float,
    concurrency: int,
    lt: Any,
    ha: Any,
    perf_probe: dict[str, Any] | None = None,
    *,
    warmup: float = 0.0,
    server_cpus: list[int] | None = None,
    client_cpus: list[int] | None = None,
    tmp_base: str | None = None,
) -> dict[str, Any]:
    """Untrained workload: encrypted Secrets (rk-crypto-kms), merge-patch (rk-ssa), filtered 4KiB LISTs."""
    with tempfile.TemporaryDirectory(prefix="rk-bench-untrained-", dir=tmp_base) as tmp:
        root = Path(tmp)
        proc, api_port, ctx, ready_ms, _ = _boot_server(binary, root, lt, ha, server_cpus=server_cpus)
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

            def _run_phase(phase_dur: float, prefix: str) -> tuple[dict[str, Any], list[str]]:
                phase_samples = VerbSamples(UNTRAINED_VERBS, lt)
                stop = threading.Event()
                phase_failures: list[str] = []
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
                            phase_samples.record(verb, secs, status)
                        except (http.client.HTTPException, OSError):
                            phase_samples.record(verb, time.perf_counter() - t, None)

                    i = 0
                    try:
                        while not stop.is_set():
                            sname = f"{prefix}-sec-{wid}-{i}"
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
                            phase_failures.append(f"untrained-{wid}: {exc}")
                        stop.set()
                    finally:
                        client.close()

                def _spawn() -> float:
                    threads = [threading.Thread(target=worker_fn, args=(w,), daemon=True) for w in range(concurrency)]
                    t_start = time.perf_counter()
                    for th in threads:
                        th.start()
                    stop.wait(phase_dur)
                    stop.set()
                    for th in threads:
                        th.join(timeout=15.0)
                    return time.perf_counter() - t_start

                elapsed_s = _with_client_affinity(client_cpus, _spawn)
                return phase_samples.snapshot(elapsed_s), phase_failures

            if warmup > 0.0:
                _, warm_failures = _run_phase(warmup, "uw")
                if warm_failures:
                    raise RuntimeError(f"api_untrained warmup failures: {warm_failures}")

            pre_scrape = _scrape_process_metrics(api_port, ctx, lt, ha)
            pre_cpu = float(pre_scrape.get("process_cpu_seconds_total", 0.0))
            pre_ops = read_proc_op_counters(proc.pid)

            mon = ProcMonitor(proc.pid, interval_s=0.25, track_group=False)
            pmu_att = PerfStatAttach(proc.pid, perf_probe)
            mon.start()
            pmu_att.start()
            snap, failures = _run_phase(duration, "u")
            pmu_stats = pmu_att.stop(snap["ops"])
            mon_stats = mon.stop()

            post_ops = read_proc_op_counters(proc.pid)
            post_scrape = _scrape_process_metrics(api_port, ctx, lt, ha)
            post_cpu = float(post_scrape.get("process_cpu_seconds_total", 0.0))
            delta_cpu_s = round(max(0.0, post_cpu - pre_cpu), 3)
            if delta_cpu_s <= 0.0 and mon_stats["sampled_cpu_s"] > 0.0:
                delta_cpu_s = mon_stats["sampled_cpu_s"]
            end_rss_mib = round(float(post_scrape.get("process_resident_memory_bytes", 0.0)) / (1024 * 1024), 2)
            ops = snap["ops"]
            worst_p99 = max((v["p99"] for v in snap["per_verb"].values()), default=0.0)
            os_ops = diff_proc_op_counters(pre_ops, post_ops, ops)
        finally:
            shutdown = ha.terminate_pgroup(proc)

        if failures:
            raise RuntimeError(f"api_untrained failures: {failures}")
        if shutdown["exit_code"] != 0 or shutdown["sigkill_escalation"]:
            raise RuntimeError(f"api_untrained server unclean shutdown: {shutdown}")

        result = {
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
            "os_ops": os_ops,
            "per_verb": snap["per_verb"],
            "series": mon_stats["series"],
        }
        if pmu_stats is not None:
            result["pmu"] = pmu_stats
        return result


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
    out: dict[str, Any] = {
        "rounds": len(round_list),
        "throughput_ops_s": round(med_tp, 2),
        "throughput_mean_ops_s": round(statistics.fmean([r["throughput_ops_s"] for r in round_list]), 2),
        "throughput_rounds": [r["throughput_ops_s"] for r in round_list],
        "worst_p99_rounds": [r["worst_p99_ms"] for r in round_list],
        "ops_per_cpu_rounds": [r["ops_per_cpu_s"] for r in round_list],
        "startup_ready_rounds": [r["startup_ready_ms"] for r in round_list],
        "peak_rss_rounds": [r["peak_rss_mib"] for r in round_list],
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
    os_rounds = [r["os_ops"] for r in round_list if isinstance(r.get("os_ops"), dict)]
    if os_rounds:
        out["os_ops"] = {
            "minflt_per_1k_ops": round(statistics.median([o["minflt_per_1k_ops"] for o in os_rounds]), 2),
            "ctxt_switches_per_1k_ops": round(statistics.median([o["ctxt_switches_per_1k_ops"] for o in os_rounds]), 2),
            "syscalls_per_1k_ops": round(statistics.median([o["syscalls_per_1k_ops"] for o in os_rounds]), 2),
            "io_kib_per_1k_ops": round(statistics.median([o["io_kib_per_1k_ops"] for o in os_rounds]), 2),
            "minflt": int(round(statistics.median([o["minflt"] for o in os_rounds]))),
            "majflt": int(round(statistics.median([o["majflt"] for o in os_rounds]))),
            "ctxt_switches": int(round(statistics.median([o["ctxt_switches"] for o in os_rounds]))),
            "syscalls": int(round(statistics.median([o["syscalls"] for o in os_rounds]))),
        }
    pmu_rounds = [r["pmu"] for r in round_list if isinstance(r.get("pmu"), dict)]
    if pmu_rounds:
        out["pmu"] = {
            "instructions_per_op": round(statistics.median([p["instructions_per_op"] for p in pmu_rounds]), 1),
            "cycles_per_op": round(statistics.median([p["cycles_per_op"] for p in pmu_rounds]), 1),
            "ipc": round(statistics.median([p["ipc"] for p in pmu_rounds]), 3),
            "branch_miss_pct": round(statistics.median([p["branch_miss_pct"] for p in pmu_rounds]), 4),
            "l1_icache_misses_per_1k_ops": round(statistics.median([p["l1_icache_misses_per_1k_ops"] for p in pmu_rounds]), 2),
        }
    return out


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
    binaries: dict[str, Path],
    count: int,
    iterations: int,
    work_dir: Path,
    *,
    tmp_base: str | None = None,
) -> dict[str, Any]:
    tools = tuple(binaries.keys())
    fixture = (Path(tmp_base) if tmp_base else work_dir) / f"rk-snapshot-fixture-{os.getpid()}.json"
    fixture_bytes = generate_snapshot_fixture(fixture, count)
    env = make_clean_env(os.environ)
    raw_runs: dict[str, list[dict[str, Any]]] = {t: [] for t in tools}
    checkpoints: dict[str, set[str]] = {t: set() for t in tools}

    try:
        for round_order in interleave_order(iterations, tools):
            for tool in round_order:
                with tempfile.TemporaryDirectory(prefix=f"rk-snap-{tool}-", dir=tmp_base) as tmp:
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
                        "wall_ms": round(res["wall_s"] * 1000.0, 3),
                        "cpu_s": res["cpu_s"],
                        "peak_rss_mib": res["peak_rss_mib"],
                        "minflt": res.get("minflt", 0),
                        "ctxt_switches": res.get("voluntary_ctxt_switches", 0) + res.get("nonvoluntary_ctxt_switches", 0),
                        "objects_per_s": round(safe_div(count, res["wall_s"]), 1),
                        "mib_per_s": round(safe_div(fixture_bytes / (1024 * 1024), res["wall_s"]), 2),
                    })
    finally:
        fixture.unlink(missing_ok=True)

    ref_set = checkpoints["cargo"]
    parity_ok = len(ref_set) == 1 and all(checkpoints[t] == ref_set for t in tools)
    summary: dict[str, Any] = {
        "objects": count,
        "fixture_mib": round(fixture_bytes / (1024 * 1024), 2),
        "iterations": iterations,
        "checkpoint_parity_ok": parity_ok,
        "checkpoint_sha256": next(iter(ref_set)) if parity_ok else "MISMATCH",
    }
    k_obj = count / 1000.0
    for tool in tools:
        runs = raw_runs[tool]
        med_ms = statistics.median([r["wall_ms"] for r in runs])
        med_minflt = statistics.median([r["minflt"] for r in runs])
        med_ctxt = statistics.median([r["ctxt_switches"] for r in runs])
        summary[tool] = {
            "wall_ms": aggregate_numeric([r["wall_ms"] for r in runs]),
            "objects_per_s": round(safe_div(count, med_ms / 1000.0), 1),
            "objects_per_s_samples": [r["objects_per_s"] for r in runs],
            "mib_per_s": round(safe_div(fixture_bytes / (1024 * 1024), med_ms / 1000.0), 2),
            "cpu_s": round(statistics.median([r["cpu_s"] for r in runs]), 3),
            "peak_rss_mib": round(max(r["peak_rss_mib"] for r in runs), 2),
            "minflt_per_1k_objects": round(safe_div(med_minflt, k_obj), 2),
            "ctxt_switches_per_1k_objects": round(safe_div(med_ctxt, k_obj), 2),
        }
    return summary


def run_cli_ops_bench(
    binaries: dict[str, Path],
    cold_iters: int = 15,
    pki_iters: int = 15,
    *,
    tmp_base: str | None = None,
) -> dict[str, Any]:
    tools = tuple(binaries.keys())
    env = make_clean_env(os.environ)
    features_ms: dict[str, list[float]] = {t: [] for t in tools}
    for order in interleave_order(cold_iters, tools):
        for tool in order:
            t0 = time.perf_counter()
            proc = subprocess.run(
                [str(binaries[tool]), "features", "-o", "json"],
                env=env, capture_output=True, text=True, check=True,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            json.loads(proc.stdout)
            features_ms[tool].append(round(elapsed_ms, 3))

    pki_runs: dict[str, list[dict[str, float]]] = {t: [] for t in tools}
    for order in interleave_order(pki_iters, tools):
        for tool in order:
            with tempfile.TemporaryDirectory(prefix=f"rk-pki-{tool}-", dir=tmp_base) as tmp:
                res = run_monitored(
                    [str(binaries[tool]), "ha-pki", "--out", str(Path(tmp) / "pki"), "--voters", "1,2,3"],
                    env=env, cwd=REPO_ROOT, interval_s=0.05,
                )
                pki_runs[tool].append({
                    "wall_ms": round(res["wall_s"] * 1000.0, 3),
                    "cpu_s": res["cpu_s"],
                    "peak_rss_mib": res["peak_rss_mib"],
                })

    cold_out: dict[str, Any] = {"iterations": cold_iters}
    pki_out: dict[str, Any] = {"iterations": pki_iters}
    for tool in tools:
        cold_out[tool] = {"wall_ms": aggregate_numeric(features_ms[tool])}
        pki_out[tool] = {
            "wall_ms": aggregate_numeric([r["wall_ms"] for r in pki_runs[tool]]),
            "cpu_s": round(statistics.median([r["cpu_s"] for r in pki_runs[tool]]), 6),
            "peak_rss_mib": round(max(r["peak_rss_mib"] for r in pki_runs[tool]), 2),
        }
    return {
        "features_cold_start": cold_out,
        "ha_pki_3voter": pki_out,
    }


def _run_cachegrind_cmd(
    cmd: list[str], *, cg_probe: dict[str, Any], out_file: Path, env: dict[str, str]
) -> tuple[dict[str, Any], str]:
    vg_cmd = [str(cg_probe["binary"]), "--tool=cachegrind", f"--cachegrind-out-file={out_file}"]
    if cg_probe.get("supports_cache_sim"):
        vg_cmd.append("--cache-sim=yes")
    vg_cmd.append("--branch-sim=yes")
    vg_cmd.extend(cmd)
    proc = subprocess.run(vg_cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"valgrind cachegrind failed ({proc.returncode}): {' '.join(vg_cmd)}\n{proc.stderr[-1500:]}")
    parsed = parse_cachegrind_out(out_file.read_text(errors="replace"))
    return parsed, proc.stdout


def _run_perf_stat_cmd(
    cmd: list[str], *, perf_probe: dict[str, Any], env: dict[str, str]
) -> tuple[dict[str, Any], str]:
    p_cmd = [
        str(perf_probe["binary"]), "stat", "-x,",
        "-e", str(perf_probe.get("events", PERF_STAT_EVENTS)),
        "--", *cmd,
    ]
    proc = subprocess.run(p_cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"perf stat failed ({proc.returncode}): {' '.join(p_cmd)}\n{proc.stderr[-1500:]}")
    return parse_perf_stat_csv(proc.stderr), proc.stdout


def run_instruction_counts_bench(
    binaries: dict[str, Path],
    work_dir: Path,
    logs_dir: Path,
    *,
    cachegrind_objects: int,
    import_objects: int,
    cg_probe: dict[str, Any],
    perf_probe: dict[str, Any],
) -> dict[str, Any]:
    """Measure deterministic instruction/cache/branch counts (cachegrind) and hardware PMU (perf stat)."""
    env = make_clean_env(os.environ)
    out: dict[str, Any] = {
        "cachegrind": {
            "available": bool(cg_probe.get("available")),
            "version": cg_probe.get("version", ""),
            "reason": cg_probe.get("reason", ""),
        },
        "perf_stat": {
            "available": bool(perf_probe.get("available")),
            "events": perf_probe.get("events", PERF_STAT_EVENTS),
            "reason": perf_probe.get("reason", ""),
        },
    }

    if cg_probe.get("available"):
        cg_fixture = work_dir / "cachegrind-snapshot-fixture.json"
        generate_snapshot_fixture(cg_fixture, cachegrind_objects)
        cg_snap: dict[str, Any] = {"objects": cachegrind_objects}
        cg_shas: dict[str, str] = {}
        tools = tuple(binaries.keys())
        for tool in tools:
            with tempfile.TemporaryDirectory(prefix=f"rk-cg-snap-{tool}-") as tmp:
                cg_out = logs_dir / f"cachegrind-snapshot-{tool}.out"
                cmd = [
                    str(binaries[tool]), "migrate", "import-snapshot", str(cg_fixture),
                    "--format", "bundle", "--data-dir", str(Path(tmp) / "data"),
                    "--dry-run", "-o", "json",
                ]
                print(f"==> [Instructions: Cachegrind] snapshot import ({cachegrind_objects} obj, {tool})...", flush=True)
                stats, stdout = _run_cachegrind_cmd(cmd, cg_probe=cg_probe, out_file=cg_out, env=env)
                payload = json.loads(stdout)
                if not payload.get("ok") or payload.get("transcoded") != cachegrind_objects:
                    raise RuntimeError(f"cachegrind {tool} snapshot import failed: {payload}")
                cg_shas[tool] = str(payload.get("checkpoint_sha256", ""))
                stats["ir_per_object"] = round(safe_div(stats["ir"], cachegrind_objects), 1)
                stats["i1mr_per_1k_objects"] = round(safe_div(stats["i1mr"], cachegrind_objects / 1000.0), 2)
                stats["data_refs_per_object"] = round(safe_div(stats["data_refs"], cachegrind_objects), 1)
                stats["branch_misses_per_object"] = round(safe_div(stats["branch_misses"], cachegrind_objects), 2)
                cg_snap[tool] = stats
        cg_ref = cg_shas.get("cargo", "")
        cg_snap["checkpoint_parity_ok"] = bool(cg_ref) and all(cg_shas.get(t) == cg_ref for t in tools)

        cg_pki: dict[str, Any] = {}
        tools = tuple(binaries.keys())
        for tool in tools:
            with tempfile.TemporaryDirectory(prefix=f"rk-cg-pki-{tool}-") as tmp:
                cg_out = logs_dir / f"cachegrind-ha-pki-{tool}.out"
                cmd = [str(binaries[tool]), "ha-pki", "--out", str(Path(tmp) / "pki"), "--voters", "1,2,3"]
                print(f"==> [Instructions: Cachegrind] 3-voter ha-pki ({tool})...", flush=True)
                stats, _ = _run_cachegrind_cmd(cmd, cg_probe=cg_probe, out_file=cg_out, env=env)
                cg_pki[tool] = stats

        out["cachegrind"]["snapshot_import"] = cg_snap
        out["cachegrind"]["ha_pki_3voter"] = cg_pki

    if perf_probe.get("available"):
        pf_fixture = work_dir / "snapshot-fixture.json"
        if not pf_fixture.is_file():
            generate_snapshot_fixture(pf_fixture, import_objects)
        pf_snap: dict[str, Any] = {"objects": import_objects}
        tools = tuple(binaries.keys())
        for tool in tools:
            with tempfile.TemporaryDirectory(prefix=f"rk-perf-snap-{tool}-") as tmp:
                cmd = [
                    str(binaries[tool]), "migrate", "import-snapshot", str(pf_fixture),
                    "--format", "bundle", "--data-dir", str(Path(tmp) / "data"),
                    "--dry-run", "-o", "json",
                ]
                print(f"==> [Instructions: perf stat] snapshot import ({import_objects} obj, {tool})...", flush=True)
                stats, stdout = _run_perf_stat_cmd(cmd, perf_probe=perf_probe, env=env)
                payload = json.loads(stdout)
                if not payload.get("ok") or payload.get("transcoded") != import_objects:
                    raise RuntimeError(f"perf stat {tool} snapshot import failed: {payload}")
                stats["instructions_per_object"] = round(safe_div(stats["instructions"], import_objects), 1)
                stats["cycles_per_object"] = round(safe_div(stats["cycles"], import_objects), 1)
                pf_snap[tool] = stats

        pf_pki: dict[str, Any] = {}
        tools = tuple(binaries.keys())
        for tool in tools:
            with tempfile.TemporaryDirectory(prefix=f"rk-perf-pki-{tool}-") as tmp:
                cmd = [str(binaries[tool]), "ha-pki", "--out", str(Path(tmp) / "pki"), "--voters", "1,2,3"]
                print(f"==> [Instructions: perf stat] 3-voter ha-pki ({tool})...", flush=True)
                stats, _ = _run_perf_stat_cmd(cmd, perf_probe=perf_probe, env=env)
                pf_pki[tool] = stats

        out["perf_stat"]["snapshot_import"] = pf_snap
        out["perf_stat"]["ha_pki_3voter"] = pf_pki

    return out


# ---------------------------------------------------------------------------
# CLI entry point


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Benchmark Cargo/LLVM vs Forge for RustKube.")
    p.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSON, HTML, and summary")
    p.add_argument("--forge-home", type=Path, default=Path(os.environ.get("FORGE_HOME", "")), help="Forge installation dir")
    p.add_argument("--forge-version", default=os.environ.get("FORGE_VERSION", "v0.2.3"))
    p.add_argument("--forge-policy", choices=("z", "mixed"), default="z")
    p.add_argument("--cargo-release-profile", choices=("release", "gate"), default="release")
    p.add_argument("--cargo-target-cpu", default="", help="Optional -Ctarget-cpu=... passed to Cargo release builds (e.g. x86-64-v2)")
    p.add_argument("--include-cargo-pgo", action="store_true", help="Also build & benchmark Cargo/LLVM PGO (3-way comparison)")
    p.add_argument("--build-jobs", type=int, default=4)
    p.add_argument("--include-debug-build", action="store_true", help="Also benchmark debug cold & incremental builds")
    p.add_argument("--incremental-iterations", type=int, default=5, help="Interleaved warm incremental rebuild iterations")
    p.add_argument("--duration", type=float, default=20.0, help="Seconds per API load test round")
    p.add_argument("--warmup", type=float, default=3.0, help="Warmup seconds before each API load test round")
    p.add_argument("--concurrency", type=int, default=8, help="API load worker threads")
    p.add_argument("--rounds", type=int, default=6, help="Interleaved ABBA rounds for API workloads")
    p.add_argument("--import-objects", type=int, default=8192, help="ConfigMaps in snapshot import benchmark")
    p.add_argument("--import-iterations", type=int, default=15, help="Interleaved rounds for snapshot import")
    p.add_argument("--pki-iterations", type=int, default=15, help="Interleaved rounds for 3-voter ha-pki benchmark")
    p.add_argument("--pin-cpus", action="store_true", help="Pin server and load generator to disjoint CPU halves on Linux")
    p.add_argument("--use-tmpfs", action="store_true", help="Place runtime temp/WAL directories under /dev/shm when writable")
    p.add_argument(
        "--include-instruction-counts", action="store_true",
        help="Collect deterministic cachegrind instruction/cache counts & hardware PMU counters when available",
    )
    p.add_argument("--cachegrind-objects", type=int, default=512, help="ConfigMaps in cachegrind snapshot import")
    args = p.parse_args(argv)
    if args.build_jobs < 1:
        p.error("--build-jobs must be >= 1")
    if not math.isfinite(args.duration) or args.duration <= 0:
        p.error("--duration must be positive")
    if not math.isfinite(args.warmup) or args.warmup < 0:
        p.error("--warmup must be >= 0")
    if args.concurrency < 1 or args.rounds < 1:
        p.error("--concurrency and --rounds must be >= 1")
    if args.incremental_iterations < 1 or args.pki_iterations < 1:
        p.error("--incremental-iterations and --pki-iterations must be >= 1")
    if args.import_objects < 1 or args.import_iterations < 1 or args.cachegrind_objects < 1:
        p.error("--import-objects, --import-iterations, and --cachegrind-objects must be >= 1")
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

    cg_probe = probe_cachegrind() if args.include_instruction_counts else {"available": False, "reason": "disabled via CLI"}
    perf_probe = probe_perf_stat() if args.include_instruction_counts else {"available": False, "reason": "disabled via CLI"}
    env_meta["cachegrind_available"] = bool(cg_probe.get("available"))
    env_meta["perf_pmu_available"] = bool(perf_probe.get("available"))

    lt = _load_module("rk_load_test", REPO_ROOT / "tools" / "load-test" / "load_test.py")
    ha = sys.modules["server_ha_gate"]

    cpu_pin = resolve_cpu_pinning(args.pin_cpus)
    tmp_base = resolve_tmp_base(args.use_tmpfs)
    server_cpus = cpu_pin["server_cpus"] if cpu_pin["enabled"] else None
    client_cpus = cpu_pin["client_cpus"] if cpu_pin["enabled"] else None
    if args.pin_cpus:
        print(f"==> CPU pinning: enabled={cpu_pin['enabled']} server={cpu_pin['server_cpus']} client={cpu_pin['client_cpus']}", flush=True)
    if args.use_tmpfs:
        print(f"==> Runtime tmpfs dir: {tmp_base or 'unavailable (using default tmp)'}", flush=True)

    with tempfile.TemporaryDirectory(prefix="rk-cargo-vs-forge-") as tmp:
        work_dir = Path(tmp)
        builds, cargo_bin_path, forge_bin_path, cargo_pgo_bin_path, cargo_dbg_path, forge_dbg_path = run_build_benchmarks(
            args, work_dir, logs_dir, cargo_bin, forge_home, forge_bin, forge_backend, args.forge_version
        )

        print("==> [Size] Analyzing release binaries and ELF sections...", flush=True)
        rel_sizes: dict[str, Any] = {
            "cargo": analyze_binary(cargo_bin_path, readelf_log=logs_dir / "readelf-release-cargo.txt"),
            "forge": analyze_binary(forge_bin_path, readelf_log=logs_dir / "readelf-release-forge.txt"),
        }
        if cargo_pgo_bin_path is not None:
            rel_sizes["cargo_pgo"] = analyze_binary(
                cargo_pgo_bin_path, readelf_log=logs_dir / "readelf-release-cargo-pgo.txt"
            )
        binary_size: dict[str, Any] = {"release": rel_sizes}
        if cargo_dbg_path and forge_dbg_path:
            binary_size["debug"] = {
                "cargo": analyze_binary(cargo_dbg_path, readelf_log=logs_dir / "readelf-debug-cargo.txt"),
                "forge": analyze_binary(forge_dbg_path, readelf_log=logs_dir / "readelf-debug-forge.txt"),
            }

        binaries: dict[str, Path] = {"cargo": cargo_bin_path}
        if cargo_pgo_bin_path is not None:
            binaries["cargo_pgo"] = cargo_pgo_bin_path
        binaries["forge"] = forge_bin_path
        tools = tuple(binaries.keys())

        # Runtime Suite A: Trained API Load Test (ConfigMap CRUD + List, interleaved rounds)
        trained_rounds: dict[str, list[dict[str, Any]]] = {t: [] for t in tools}
        for r_idx, order in enumerate(interleave_order(args.rounds, tools), start=1):
            for tool in order:
                print(
                    f"==> [Runtime: API CRUD] Round {r_idx}/{args.rounds} ({tool}, {args.warmup:.0f}s warm + {args.duration:.0f}s, {args.concurrency} workers)...",
                    flush=True,
                )
                trained_rounds[tool].append(
                    run_api_trained_round(
                        binaries[tool], args.duration, args.concurrency, lt, ha, perf_probe,
                        warmup=args.warmup, server_cpus=server_cpus, client_cpus=client_cpus, tmp_base=tmp_base,
                    )
                )
        api_load: dict[str, Any] = {"duration_s": args.duration, "warmup_s": args.warmup, "concurrency": args.concurrency}
        for tool in tools:
            api_load[tool] = aggregate_api_rounds(trained_rounds[tool], lt.VERBS)

        # Runtime Suite B: Untrained API Workload (Encrypted Secrets + Merge-Patch + 4KiB Filtered LISTs)
        untrained_rounds: dict[str, list[dict[str, Any]]] = {t: [] for t in tools}
        for r_idx, order in enumerate(interleave_order(args.rounds, tools), start=1):
            for tool in order:
                print(
                    f"==> [Runtime: API Untrained] Round {r_idx}/{args.rounds} ({tool}, {args.warmup:.0f}s warm + {args.duration:.0f}s, {args.concurrency} workers)...",
                    flush=True,
                )
                untrained_rounds[tool].append(
                    run_api_untrained_round(
                        binaries[tool], args.duration, args.concurrency, lt, ha, perf_probe,
                        warmup=args.warmup, server_cpus=server_cpus, client_cpus=client_cpus, tmp_base=tmp_base,
                    )
                )
        api_untrained: dict[str, Any] = {"duration_s": args.duration, "warmup_s": args.warmup, "concurrency": args.concurrency}
        for tool in tools:
            api_untrained[tool] = aggregate_api_rounds(untrained_rounds[tool], UNTRAINED_VERBS)

        # Runtime Suite C: Offline Snapshot Import / Transcode
        print(
            f"==> [Runtime: Snapshot Import] {args.import_objects} objects x {args.import_iterations} interleaved rounds...",
            flush=True,
        )
        snapshot_import = run_snapshot_import_bench(
            binaries, args.import_objects, args.import_iterations, work_dir, tmp_base=tmp_base
        )

        # Runtime Suite D: CLI Cold Start & 3-Voter Crypto PKI Generation
        print(
            f"==> [Runtime: CLI & Crypto PKI] Running cold-start and ha-pki ({args.pki_iterations}x) benchmarks...",
            flush=True,
        )
        cli_ops = run_cli_ops_bench(binaries, pki_iters=args.pki_iterations, tmp_base=tmp_base)

        # Runtime Suite E: Deterministic Instruction/Cache Counts & Hardware PMU Counters
        instruction_counts: dict[str, Any] | None = None
        if args.include_instruction_counts:
            instruction_counts = run_instruction_counts_bench(
                binaries,
                work_dir,
                logs_dir,
                cachegrind_objects=args.cachegrind_objects,
                import_objects=args.import_objects,
                cg_probe=cg_probe,
                perf_probe=perf_probe,
            )

    runtime_data: dict[str, Any] = {
        "api_load": api_load,
        "api_untrained": api_untrained,
        "snapshot_import": snapshot_import,
        "cli_ops": cli_ops,
    }
    if instruction_counts is not None:
        runtime_data["instruction_counts"] = instruction_counts

    results = {
        "schema_version": 1,
        "environment": env_meta,
        "config": {
            "forge_policy": args.forge_policy,
            "cargo_release_profile": args.cargo_release_profile,
            "cargo_target_cpu": args.cargo_target_cpu,
            "include_cargo_pgo": args.include_cargo_pgo,
            "build_jobs": args.build_jobs,
            "include_debug_build": args.include_debug_build,
            "incremental_iterations": args.incremental_iterations,
            "include_instruction_counts": args.include_instruction_counts,
            "cachegrind_objects": args.cachegrind_objects,
            "duration_s": args.duration,
            "warmup_s": args.warmup,
            "concurrency": args.concurrency,
            "rounds": args.rounds,
            "import_objects": args.import_objects,
            "import_iterations": args.import_iterations,
            "pki_iterations": args.pki_iterations,
            "cpu_pinning": cpu_pin,
            "use_tmpfs": bool(tmp_base),
        },
        "builds": builds,
        "binary_size": binary_size,
        "runtime": runtime_data,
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
