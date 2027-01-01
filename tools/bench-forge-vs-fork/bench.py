#!/usr/bin/env python3
"""Benchmark upstream Forge (0xtlt/forge) vs the RustKube fork (VibeSWE/forge)
on the exact same commit and runner.

Measures:
  1. Cold Forge native PGO release build wall time (gen/train/use/total) & peak RSS
  2. Stripped binary size (raw MiB, xz -6 MiB) and ELF section breakdown
  3. Cold start latency (`rustkube features -o json`)
  4. Interleaved offline snapshot import throughput (checkpoint-verified)
  5. Interleaved ABBA API CRUD+List load test (throughput, per-verb p99, server HWM)

Usage:
    python3 -B tools/bench-forge-vs-fork/bench.py \
        --upstream-home ~/.forge-upstream --upstream-version v0.3.0 \
        --fork-home ~/.forge-fork --fork-version v0.3.0-rk2 \
        --out-dir bench-fork-out
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
ELF_SECTIONS = (
    ".text", ".text.unlikely", ".rodata", ".eh_frame", ".eh_frame_hdr",
    ".rela.dyn", ".relr.dyn", ".data.rel.ro", ".data", ".bss",
)


def _load_report():
    spec = importlib.util.spec_from_file_location("bench_forge_vs_fork_report", HERE / "report.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def resolve_forge(home: Path) -> tuple[Path, Path]:
    forge_bin = home / "bin" / "forge"
    if not forge_bin.is_file():
        raise SystemExit(f"Forge binary missing: {forge_bin}")
    ext = "dylib" if sys.platform == "darwin" else "so"
    plugin = f"librustc_codegen_forge.{ext}"
    backend = home / "backend" / plugin
    if not backend.is_file():
        raise SystemExit(f"Forge backend missing: {backend}")
    return forge_bin, backend


def _parse_proc_status(text: str) -> tuple[int, int, int, int]:
    """Return (VmRSS, RssAnon, VmSwap, VmHWM) in KiB from /proc/<pid>/status."""
    rss = anon = swap = hwm = 0
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
        elif line.startswith("RssAnon:"):
            anon = int(line.split()[1])
        elif line.startswith("VmSwap:"):
            swap = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            hwm = int(line.split()[1])
    return rss, anon, swap, hwm


def _proc_label(cmdline: bytes) -> str:
    """Format /proc/<pid>/cmdline as `rustc:<crate>(<type>)` or basename(argv[0])."""
    parts = [p.decode("utf-8", errors="replace") for p in cmdline.split(b"\x00") if p]
    if not parts:
        return "unknown"
    base = os.path.basename(parts[0])
    if base == "rustc" or base.startswith("rustc-"):
        crate = ""
        crate_type = ""
        for i, arg in enumerate(parts):
            if arg == "--crate-name" and i + 1 < len(parts):
                crate = parts[i + 1]
            elif arg.startswith("--crate-name="):
                crate = arg.split("=", 1)[1]
            elif arg == "--crate-type" and i + 1 < len(parts):
                crate_type = parts[i + 1]
            elif arg.startswith("--crate-type="):
                crate_type = arg.split("=", 1)[1]
        if crate:
            return f"rustc:{crate}({crate_type})" if crate_type else f"rustc:{crate}"
    return base


def _sample_tree_rss(root_pid: int, stop_ev: threading.Event, out: dict[str, Any], interval: float = 0.1) -> None:
    t0 = time.perf_counter()
    peak_kb = 0
    peak_anon_kb = 0
    peak_swap_kb = 0
    peak_t_s = 0.0
    peak_procs: list[dict[str, Any]] = []
    max_hwm_kb = 0
    while not stop_ev.is_set():
        seen: set[int] = set()
        stack = [root_pid]
        total_kb = 0
        total_anon_kb = 0
        total_swap_kb = 0
        procs: list[tuple[int, int, int]] = []
        while stack and len(seen) < 256:
            pid = stack.pop()
            if pid in seen:
                continue
            seen.add(pid)
            try:
                with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="ignore") as f:
                    rss_kb, anon_kb, swap_kb, hwm_kb = _parse_proc_status(f.read())
                total_kb += rss_kb
                total_anon_kb += anon_kb
                total_swap_kb += swap_kb
                if hwm_kb > max_hwm_kb:
                    max_hwm_kb = hwm_kb
                procs.append((pid, rss_kb, anon_kb))
                for task in os.scandir(f"/proc/{pid}/task"):
                    try:
                        with open(os.path.join(task.path, "children"), "r", encoding="utf-8") as cf:
                            for tok in cf.read().split():
                                c = int(tok)
                                if c not in seen:
                                    stack.append(c)
                    except OSError:
                        pass
            except OSError:
                continue
        if total_anon_kb > peak_anon_kb:
            peak_anon_kb = total_anon_kb
        if total_swap_kb > peak_swap_kb:
            peak_swap_kb = total_swap_kb
        if total_kb > peak_kb:
            peak_kb = total_kb
            peak_t_s = time.perf_counter() - t0
            top = sorted(procs, key=lambda x: x[1], reverse=True)[:5]
            snap: list[dict[str, Any]] = []
            for pid, rss_kb, anon_kb in top:
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as cf:
                        lbl = _proc_label(cf.read())
                except OSError:
                    lbl = f"pid:{pid}"
                snap.append({
                    "pid": pid,
                    "label": lbl,
                    "rss_mib": round(rss_kb / 1024.0, 1),
                    "anon_mib": round(anon_kb / 1024.0, 1),
                })
            peak_procs = snap
        stop_ev.wait(interval)
    out["peak_rss_mib"] = round(peak_kb / 1024.0, 1)
    out["peak_rss_anon_mib"] = round(peak_anon_kb / 1024.0, 1)
    out["peak_swap_mib"] = round(peak_swap_kb / 1024.0, 1)
    out["peak_t_s"] = round(peak_t_s, 1)
    out["peak_procs"] = peak_procs
    out["max_single_proc_hwm_mib"] = round(max_hwm_kb / 1024.0, 1)


def _sample_marker_rss(marker: str, stop_ev: threading.Event, out: dict[str, Any]) -> None:
    peak_hwm_kb = 0
    needle = marker.encode("utf-8")
    while not stop_ev.is_set():
        try:
            for entry in os.scandir("/proc"):
                if not entry.name.isdigit():
                    continue
                try:
                    with open(f"/proc/{entry.name}/cmdline", "rb") as f:
                        cmd = f.read()
                    if needle not in cmd or b"rustkube" not in cmd:
                        continue
                    with open(f"/proc/{entry.name}/status", "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            if line.startswith("VmHWM:"):
                                peak_hwm_kb = max(peak_hwm_kb, int(line.split()[1]))
                                break
                except OSError:
                    continue
        except OSError:
            pass
        stop_ev.wait(0.05)
    out["hwm_mib"] = round(peak_hwm_kb / 1024.0, 2)


def run_build(
    label: str,
    forge_home: Path,
    forge_source: str,
    forge_version: str,
    policy: str,
    jobs: int,
    unwind_tables: str,
    work_dir: Path,
    logs_dir: Path,
    bin_dest: Path,
) -> dict[str, Any]:
    forge_bin, backend = resolve_forge(forge_home)
    out = work_dir / f"build-{label}"
    log_path = logs_dir / f"build-{label}.log"

    # Isolate FORGE_STORE so both builds are 100% cold without wiping the binary install.
    isolated_home = work_dir / f"home-{label}"
    isolated_home.mkdir(parents=True, exist_ok=True)
    for item in ("bin", "backend", "manifest.json", ".rustkube-forge", "LICENSE-APACHE", "LICENSE-MIT"):
        src = forge_home / item
        if src.exists():
            os.symlink(src, isolated_home / item)

    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("FORGE_STORE_S3_"):
            del env[k]
    env.update({
        "FORGE_HOME": str(isolated_home),
        "FORGE_BACKEND": str(backend),
        "FORGE_OFFLINE": "1",
        "FORGE_NO_LLVM_FALLBACK": "1",
        "FORGE_CARGO": str(Path(sysroot) / "bin" / "cargo"),
        "FORGE_RUSTC": str(Path(sysroot) / "bin" / "rustc"),
        "RUSTKUBE_FORGE_SOURCE": forge_source,
        "RUSTKUBE_FORGE_VERSION": forge_version,
        "RUSTKUBE_UNWIND_TABLES": unwind_tables,
    })

    cmd = [
        sys.executable, "-B", str(REPO_ROOT / "tools" / "forge-pgo" / "forge_pgo.py"),
        "--forge", str(forge_bin),
        "--jobs", str(jobs),
        "--out", str(out),
        "--no-publish",
        policy,
    ]
    print(f"==> [Build] {label} ({forge_source} {forge_version}, policy={policy}, -j{jobs}, unwind={unwind_tables})", flush=True)
    rss_out: dict[str, Any] = {}
    stop_ev = threading.Event()
    t0 = time.perf_counter()
    with open(log_path, "wb") as lf:
        proc = subprocess.Popen(cmd, cwd=REPO_ROOT, env=env, stdout=lf, stderr=subprocess.STDOUT)
        monitor = threading.Thread(target=_sample_tree_rss, args=(proc.pid, stop_ev, rss_out), daemon=True)
        monitor.start()
        try:
            rc = proc.wait()
        finally:
            stop_ev.set()
            monitor.join(timeout=2)
    wall_s = time.perf_counter() - t0
    label_logs = logs_dir / label
    for fname in ("timings.tsv", "gen.log", "use.log", "result.json"):
        src = out / fname
        if src.is_file():
            label_logs.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, label_logs / fname)
    if rc != 0:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        print(f"--- tail of {log_path} ---\n{tail}", file=sys.stderr, flush=True)
        raise RuntimeError(f"build {label} failed (rc={rc}); see {log_path}")

    summary = json.loads((out / "result.json").read_text(encoding="utf-8"))
    built = out / "build" / "release" / "rustkube"
    bin_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built, bin_dest)
    shutil.rmtree(out / "build", ignore_errors=True)
    shutil.rmtree(out / "instrumented", ignore_errors=True)
    shutil.rmtree(isolated_home / "store", ignore_errors=True)

    return {
        "source": forge_source,
        "version": forge_version,
        "unwind_tables": unwind_tables,
        "wall_s": round(wall_s, 2),
        "gen_s": round(summary["gen"]["seconds"], 2),
        "train_s": round(summary["import"]["seconds"] + summary["api"]["seconds"], 2),
        "use_s": round(summary["use"]["seconds"], 2),
        "verify_s": round(summary["verify"]["seconds"], 2),
        "peak_rss_mib": rss_out.get("peak_rss_mib", 0.0),
        "peak_rss_anon_mib": rss_out.get("peak_rss_anon_mib", 0.0),
        "peak_swap_mib": rss_out.get("peak_swap_mib", 0.0),
        "peak_t_s": rss_out.get("peak_t_s", 0.0),
        "peak_procs": rss_out.get("peak_procs", []),
        "max_single_proc_hwm_mib": rss_out.get("max_single_proc_hwm_mib", 0.0),
        "pgo_functions": summary.get("functions", 0),
        "pgo_hot": summary.get("hot", 0),
        "pgo_cold": summary.get("cold", 0),
    }


def analyze_binary(bin_path: Path, work_dir: Path) -> dict[str, Any]:
    raw_bytes = bin_path.stat().st_size
    xz_path = work_dir / f"{bin_path.name}.xz"
    xz_bytes = 0
    if shutil.which("xz"):
        with open(xz_path, "wb") as out_f:
            subprocess.run(["xz", "-6", "-c", str(bin_path)], check=True, stdout=out_f)
        xz_bytes = xz_path.stat().st_size
        xz_path.unlink(missing_ok=True)

    sections: dict[str, int] = {k: 0 for k in ELF_SECTIONS}
    if shutil.which("readelf"):
        out = subprocess.check_output(["readelf", "-SW", str(bin_path)], text=True)
        for line in out.splitlines():
            if "]" not in line:
                continue
            parts = line.split("]", 1)[1].split()
            if len(parts) >= 5 and parts[0] in sections:
                try:
                    sections[parts[0]] = int(parts[4], 16)
                except ValueError:
                    pass

    return {
        "raw_bytes": raw_bytes,
        "raw_mib": round(raw_bytes / (1024 * 1024), 3),
        "xz_bytes": xz_bytes,
        "xz_mib": round(xz_bytes / (1024 * 1024), 3) if xz_bytes else 0.0,
        "sections_bytes": sections,
    }


def make_fixture(path: Path, count: int) -> None:
    objs = []
    for i in range(1, count + 1):
        objs.append({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": f"settings-{i:05d}",
                "namespace": "demo",
                "uid": f"d0000000-0000-4000-8000-{i:012d}",
                "resourceVersion": str(i),
                "labels": {"group": str(i % 13)},
            },
            "data": {"feature": str(i % 7), "config": "abcdef0123456789" * 16},
        })
    path.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": objs}, separators=(",", ":")), encoding="utf-8")


def bench_cold_start(bin_path: Path, iters: int = 5) -> dict[str, float]:
    times = []
    for _ in range(iters):
        t0 = time.perf_counter()
        out = subprocess.check_output([str(bin_path), "features", "-o", "json"], text=True)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        json.loads(out)
        times.append(dt_ms)
    return {"median_ms": round(statistics.median(times), 2), "min_ms": round(min(times), 2)}


def bench_import_interleaved(bins: dict[str, Path], fixture: Path, count: int, rounds: int = 5) -> dict[str, Any]:
    names = list(bins.keys())
    samples: dict[str, list[float]] = {n: [] for n in names}
    ref_ck: str | None = None
    with tempfile.TemporaryDirectory(prefix="rk-imp-") as td_s:
        td = Path(td_s)
        idx = 0
        for r in range(-1, rounds):  # r == -1 is warmup
            order = names if r % 2 == 0 else list(reversed(names))
            for n in order:
                dd = td / f"d{idx}"
                idx += 1
                t0 = time.perf_counter()
                out = subprocess.check_output(
                    [str(bins[n]), "migrate", "import-snapshot", str(fixture),
                     "--format", "bundle", "--data-dir", str(dd), "--dry-run", "-o", "json"],
                    text=True,
                )
                elapsed = time.perf_counter() - t0
                j = json.loads(out)
                if not (j.get("ok") and j.get("transcoded") == count and not j.get("rejected")):
                    raise RuntimeError(f"import-snapshot failed for {n}: {j}")
                ck = str(j["checkpoint_sha256"])
                if ref_ck is None:
                    ref_ck = ck
                elif ck != ref_ck:
                    raise RuntimeError(f"checkpoint mismatch for {n}: {ck} != {ref_ck}")
                if r >= 0:
                    samples[n].append(elapsed)
    out_res: dict[str, Any] = {"objects": count, "rounds": rounds, "checkpoint_sha256": ref_ck}
    for n in names:
        med = statistics.median(samples[n])
        out_res[n] = {
            "median_ms": round(med * 1000.0, 2),
            "min_ms": round(min(samples[n]) * 1000.0, 2),
            "obj_s": round(count / med, 1),
        }
    return out_res


def resolve_api_tmpdir(use_tmpfs: bool) -> tuple[str | None, str]:
    if use_tmpfs and os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
        return "/dev/shm", "tmpfs (/dev/shm)"
    return None, "disk (/tmp)"


def bench_api_once(bin_path: Path, duration: int, concurrency: int, *, tmp_base: str | None = None) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rk-api-") as td_s:
        td = Path(td_s)
        bdir = td / "bin"
        bdir.mkdir()
        os.symlink(bin_path, bdir / "rustkube")
        rep = td / "rep.json"
        rss_out: dict[str, Any] = {}
        stop_ev = threading.Event()
        mon = threading.Thread(target=_sample_marker_rss, args=(td.name, stop_ev, rss_out), daemon=True)
        mon.start()
        run_env = os.environ.copy()
        if tmp_base:
            run_env["TMPDIR"] = tmp_base
        try:
            subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "tools" / "load-test" / "load_test.py"),
                 "--bin-dir", str(bdir), "--concurrency", str(concurrency),
                 "--duration", str(duration), "--list-every", "3",
                 "--max-error-rate", "0", "--report-out", str(rep)],
                env=run_env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
        finally:
            stop_ev.set()
            mon.join(timeout=2)
        j = json.loads(rep.read_text(encoding="utf-8"))
        m = j["metrics"]
        if not (j.get("ok") and m.get("errors") == 0 and j["checks"].get("clean_shutdown")):
            raise RuntimeError(f"load test failed for {bin_path}: {j}")
        pv = m.get("per_verb", {})
        return {
            "ops_s": round(float(m.get("throughput_ops_s", 0.0)), 1),
            "p99_get_ms": round(float(pv.get("get", {}).get("p99", 0.0)), 3),
            "p99_create_ms": round(float(pv.get("create", {}).get("p99", 0.0)), 3),
            "p99_list_ms": round(float(pv.get("list", {}).get("p99", 0.0)), 3),
            "p99_update_ms": round(float(pv.get("update", {}).get("p99", 0.0)), 3),
            "p99_delete_ms": round(float(pv.get("delete", {}).get("p99", 0.0)), 3),
            "hwm_mib": rss_out.get("hwm_mib", 0.0),
        }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--upstream-home", type=Path, required=True)
    p.add_argument("--upstream-version", default="v0.3.0")
    p.add_argument("--fork-home", type=Path, required=True)
    p.add_argument("--fork-version", default="v0.3.0-rk2" if (platform.system(), platform.machine()) == ("Linux", "x86_64") else "v0.3.0-rk1")
    p.add_argument("--fork-unwind-tables", choices=("0", "1"), default="0")
    p.add_argument("--forge-policy", choices=("z", "mixed"), default="z")
    p.add_argument("--build-jobs", type=int, default=4)
    p.add_argument("--duration", type=int, default=20)
    p.add_argument("--concurrency", type=int, default=8)
    p.add_argument("--rounds", type=int, default=6)
    p.add_argument("--no-tmpfs", action="store_true", help="Keep load_test.py WAL data on default /tmp instead of /dev/shm")
    p.add_argument("--import-objects", type=int, default=8192)
    p.add_argument("--out-dir", type=Path, required=True)
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = args.out_dir.resolve()
    logs_dir = out_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip()
    rustc_v = subprocess.check_output(["rustc", "-V"], text=True).strip()

    # Pre-fetch crate sources outside timing so FORGE_OFFLINE=1 never fails on a cold cache.
    print("==> Pre-fetching Cargo dependencies (--locked)...", flush=True)
    fetch_env = {k: v for k, v in os.environ.items() if k not in ("FORGE_OFFLINE", "CARGO_NET_OFFLINE")}
    subprocess.run([shutil.which("cargo") or "cargo", "fetch", "--locked"], cwd=REPO_ROOT, env=fetch_env, check=True)

    with tempfile.TemporaryDirectory(prefix="rk-forge-vs-fork-") as tmp:
        work = Path(tmp)
        up_bin = work / "bins" / "rustkube-upstream"
        fk_bin = work / "bins" / "rustkube-fork"

        builds = {
            "upstream": run_build(
                "upstream", args.upstream_home.resolve(), "upstream", args.upstream_version,
                args.forge_policy, args.build_jobs, "1", work, logs_dir, up_bin,
            ),
            "fork": run_build(
                "fork", args.fork_home.resolve(), "fork", args.fork_version,
                args.forge_policy, args.build_jobs, args.fork_unwind_tables, work, logs_dir, fk_bin,
            ),
        }

        sizes = {
            "upstream": analyze_binary(up_bin, work),
            "fork": analyze_binary(fk_bin, work),
        }

        cold_start = {
            "upstream": bench_cold_start(up_bin),
            "fork": bench_cold_start(fk_bin),
        }

        fixture = work / f"import-{args.import_objects}.json"
        make_fixture(fixture, args.import_objects)
        imp = bench_import_interleaved({"upstream": up_bin, "fork": fk_bin}, fixture, args.import_objects, rounds=5)

        tmp_base, api_storage = resolve_api_tmpdir(not args.no_tmpfs)
        print(f"==> [API] storage={api_storage}, rounds={args.rounds}, duration={args.duration}s, c={args.concurrency}", flush=True)
        api_runs: dict[str, list[dict[str, Any]]] = {"upstream": [], "fork": []}
        bins = {"upstream": up_bin, "fork": fk_bin}
        seq = 0
        for r in range(args.rounds):
            order = ("upstream", "fork") if r % 2 == 0 else ("fork", "upstream")
            for name in order:
                seq += 1
                print(f"==> [API] #{seq} (round {r + 1}/{args.rounds}) {name} ({args.duration}s, c={args.concurrency}, {api_storage})", flush=True)
                sample = bench_api_once(bins[name], args.duration, args.concurrency, tmp_base=tmp_base)
                sample["order"] = seq
                sample["round"] = r + 1
                api_runs[name].append(sample)

        api: dict[str, Any] = {
            "duration_s": args.duration,
            "concurrency": args.concurrency,
            "rounds": args.rounds,
            "storage": api_storage,
            "aggregation": "median",
        }
        for name in ("upstream", "fork"):
            rs = api_runs[name]
            api[name] = {
                "ops_s": round(statistics.median(x["ops_s"] for x in rs), 1),
                "p99_get_ms": round(statistics.median(x["p99_get_ms"] for x in rs), 3),
                "p99_create_ms": round(statistics.median(x["p99_create_ms"] for x in rs), 3),
                "p99_list_ms": round(statistics.median(x["p99_list_ms"] for x in rs), 3),
                "p99_update_ms": round(statistics.median(x["p99_update_ms"] for x in rs), 3),
                "p99_delete_ms": round(statistics.median(x["p99_delete_ms"] for x in rs), 3),
                "hwm_mib": round(max(x["hwm_mib"] for x in rs), 1),
                "runs": rs,
            }

    results = {
        "schema": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "commit": sha,
        "rustc": rustc_v,
        "platform": f"{platform.system()} {platform.machine()}",
        "policy": args.forge_policy,
        "build_jobs": args.build_jobs,
        "builds": builds,
        "size": sizes,
        "cold_start": cold_start,
        "import": imp,
        "api": api,
    }
    json_path = out_dir / "benchmark-results.json"
    json_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    rep = _load_report()
    rep.write_report(results, out_dir / "forge-vs-fork-report.html", out_dir / "step-summary.md")
    print(f"Wrote {out_dir / 'forge-vs-fork-report.html'} and {json_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
