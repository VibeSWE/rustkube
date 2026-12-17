#!/usr/bin/env python3
"""Offline differential benchmark harness for Go kubectl vs Rust kctl.

Usage:
    bench.py run --bin <kubectl-or-kctl> --out <report.json> [--iterations N] [--kustomize-dir DIR]
    bench.py diff <baseline.json> <candidate.json> [--json]

Stdlib-only, works unchanged against upstream Go kubectl and Rust kctl.
Every child benchmark runs with KUBECONFIG=/dev/null so no cluster or
kubeconfig state can affect measurements, and peak RSS is captured from
wait4(2) rusage per child process (KiB on Linux).
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import socket
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

SCHEMA_VERSION = 1
OFFLINE_KUBECONFIG = "/dev/null"
DEFAULT_ITERATIONS = 15


class BenchError(RuntimeError):
    """User-facing benchmark error."""


@dataclass
class ChildResult:
    exit_code: int
    elapsed_ms: float
    peak_rss_kib: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class Workload:
    name: str
    argv: tuple[str, ...]
    display_argv: tuple[str, ...]
    optional: bool = False


def percentile(values: Iterable[float], q: float) -> float:
    """Return the q-th percentile of *values* using linear interpolation (R-7).

    q must be in [0, 100]. The input is sorted without mutating the caller's
    sequence. Raises ValueError for an empty sample or an out-of-range q.
    """
    if not isinstance(q, (int, float)) or q < 0 or q > 100:
        raise ValueError("percentile q must be between 0 and 100")
    ordered = sorted(float(v) for v in values)
    if not ordered:
        raise ValueError("percentile requires at least one value")
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * float(q) / 100.0
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def offline_env() -> dict[str, str]:
    env = os.environ.copy()
    env["KUBECONFIG"] = OFFLINE_KUBECONFIG
    return env


def _status_to_exit_code(status: int) -> int:
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return 1


def run_child_measured(
    argv: Sequence[str],
    env: dict[str, str],
    cwd: str | os.PathLike[str] | None = None,
) -> ChildResult:
    """Run *argv* once and return wall time, exit code and per-child peak RSS.

    Uses fork/exec + wait4(2) so rusage.ru_maxrss belongs to exactly this
    child process (not the high-water mark of earlier children).
    """
    args = [str(a) for a in argv]
    stdout_file = tempfile.TemporaryFile()
    stderr_file = tempfile.TemporaryFile()
    try:
        start = time.perf_counter()
        pid = os.fork()
    except OSError as exc:
        stdout_file.close()
        stderr_file.close()
        raise BenchError(f"failed to fork for {args[0]!r}: {exc}") from exc

    if pid == 0:
        try:
            devnull = os.open(os.devnull, os.O_RDONLY)
            os.dup2(devnull, 0)
            os.dup2(stdout_file.fileno(), 1)
            os.dup2(stderr_file.fileno(), 2)
            if cwd is not None:
                os.chdir(cwd)
            os.execvpe(args[0], args, env)
        except BaseException as exc:  # noqa: BLE001 - child must always exit
            try:
                os.write(2, f"bench.py: failed to exec {args[0]!r}: {exc}\n".encode())
            except Exception:
                pass
            os._exit(127)

    try:
        _, status, rusage = os.wait4(pid, 0)
    except OSError as exc:
        stdout_file.close()
        stderr_file.close()
        raise BenchError(f"failed to wait for child {args[0]!r}: {exc}") from exc
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    stdout_file.seek(0)
    stderr_file.seek(0)
    stdout = stdout_file.read().decode("utf-8", "replace")
    stderr = stderr_file.read().decode("utf-8", "replace")
    stdout_file.close()
    stderr_file.close()

    rss_kib = int(rusage.ru_maxrss)
    if sys.platform == "darwin":
        # macOS reports ru_maxrss in bytes; normalize to KiB.
        rss_kib //= 1024

    return ChildResult(
        exit_code=_status_to_exit_code(status),
        elapsed_ms=elapsed_ms,
        peak_rss_kib=rss_kib,
        stdout=stdout,
        stderr=stderr,
    )


def _write_yaml(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def create_synthetic_kustomize_fixture(root: Path) -> Path:
    """Create a standalone multi-overlay Kustomize tree under *root*.

    The fixture has 20+ resources (24 ConfigMaps plus Namespace, Deployment and
    Service), ConfigMapGenerator entries, merged generators in an overlay, and
    both strategic-merge and JSON6902 patches. Returns the prod overlay path.
    """
    base = root / "base"
    items = base / "items"
    _write_yaml(
        base / "namespace.yaml",
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: bench\n",
    )
    _write_yaml(
        base / "deployment.yaml",
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: bench-app
  labels:
    app: bench-app
spec:
  replicas: 1
  selector:
    matchLabels:
      app: bench-app
  template:
    metadata:
      labels:
        app: bench-app
    spec:
      containers:
        - name: app
          image: ghcr.io/example/bench-app:1.0.0
          ports:
            - name: http
              containerPort: 8080
          env:
            - name: LOG_LEVEL
              value: info
""",
    )
    _write_yaml(
        base / "service.yaml",
        """apiVersion: v1
kind: Service
metadata:
  name: bench-svc
  labels:
    app: bench-app
spec:
  selector:
    app: bench-app
  ports:
    - name: http
      port: 80
      targetPort: 8080
""",
    )
    for index in range(1, 25):
        _write_yaml(
            items / f"item-{index:02d}.yaml",
            f"""apiVersion: v1
kind: ConfigMap
metadata:
  name: bench-item-{index:02d}
  labels:
    bench-item: "{index:02d}"
data:
  index: "{index:02d}"
  value: "synthetic-fixture-value-{index:02d}"
""",
        )
    resource_lines = [
        "  - namespace.yaml",
        "  - deployment.yaml",
        "  - service.yaml",
    ]
    resource_lines.extend(f"  - items/item-{index:02d}.yaml" for index in range(1, 25))
    _write_yaml(
        base / "kustomization.yaml",
        """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: bench
resources:
"""
        + "\n".join(resource_lines)
        + """
configMapGenerator:
  - name: app-config
    literals:
      - LOG_LEVEL=info
      - RETRIES=3
      - ENABLE_METRICS=true
      - MAX_CONNECTIONS=128
  - name: feature-flags
    literals:
      - beta=false
      - bulk_apply=true
      - streaming_logs=true
""",
    )

    staging = root / "overlays" / "staging"
    _write_yaml(
        staging / "kustomization.yaml",
        """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../../base
nameSuffix: -staging
replicas:
  - name: bench-app
    count: 2
patches:
  - target:
      kind: Service
      name: bench-svc
    patch: |-
      - op: replace
        path: /spec/ports/0/port
        value: 8080
""",
    )

    prod = root / "overlays" / "prod"
    _write_yaml(
        prod / "patch-deployment.yaml",
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: bench-app
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: PROD_MODE
              value: "true"
""",
    )
    _write_yaml(
        prod / "kustomization.yaml",
        """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../../base
nameSuffix: -prod
configMapGenerator:
  - name: app-config
    behavior: merge
    literals:
      - LOG_LEVEL=warn
replicas:
  - name: bench-app
    count: 5
patches:
  - path: patch-deployment.yaml
    target:
      kind: Deployment
      name: bench-app
  - target:
      kind: Service
      name: bench-svc
    patch: |-
      - op: replace
        path: /spec/ports/0/port
        value: 8443
""",
    )
    return prod


def _first_line(text: str, limit: int = 240) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:limit]
    return ""


def _unsupported_record(
    workload: Workload, result: ChildResult
) -> dict[str, Any]:
    detail = _first_line(result.stderr) or _first_line(result.stdout) or "non-zero exit"
    return {
        "supported": False,
        "command": list(workload.display_argv),
        "iterations": 0,
        "exit_code": result.exit_code,
        "min_ms": None,
        "p50_ms": None,
        "p95_ms": None,
        "peak_rss_kib": None,
        "error": detail,
    }


def _measure_workload(
    workload: Workload,
    env: dict[str, str],
    iterations: int,
) -> dict[str, Any]:
    probe = run_child_measured(workload.argv, env)
    if probe.exit_code != 0:
        if workload.optional:
            return _unsupported_record(workload, probe)
        detail = _first_line(probe.stderr) or _first_line(probe.stdout)
        raise BenchError(
            f"benchmark {workload.name!r} failed during probe "
            f"(exit {probe.exit_code}): {detail}"
        )

    samples_ms: list[float] = []
    peak_rss = 0
    for _ in range(iterations):
        result = run_child_measured(workload.argv, env)
        if result.exit_code != 0:
            if workload.optional:
                return _unsupported_record(workload, result)
            detail = _first_line(result.stderr) or _first_line(result.stdout)
            raise BenchError(
                f"benchmark {workload.name!r} failed "
                f"(exit {result.exit_code}): {detail}"
            )
        samples_ms.append(result.elapsed_ms)
        peak_rss = max(peak_rss, result.peak_rss_kib)

    return {
        "supported": True,
        "command": list(workload.display_argv),
        "iterations": iterations,
        "exit_code": 0,
        "min_ms": round(min(samples_ms), 3),
        "p50_ms": round(percentile(samples_ms, 50), 3),
        "p95_ms": round(percentile(samples_ms, 95), 3),
        "peak_rss_kib": peak_rss,
    }


def collect_binary_metadata(binary: str, env: dict[str, str]) -> dict[str, Any]:
    bin_path = Path(binary)
    if not bin_path.exists():
        raise BenchError(f"binary not found: {binary}")
    resolved = os.path.realpath(binary)
    if not os.path.isfile(resolved):
        raise BenchError(f"binary is not a regular file: {binary}")
    size_bytes = os.path.getsize(resolved)

    version = run_child_measured((binary, "version", "--client"), env)
    if version.exit_code != 0:
        detail = _first_line(version.stderr) or _first_line(version.stdout)
        raise BenchError(
            f"binary version probe failed (exit {version.exit_code}): {detail}"
        )
    return {
        "bin_path": binary,
        "resolved_realpath": resolved,
        "binary_size_bytes": int(size_bytes),
        "version_stdout": version.stdout.strip(),
    }


def build_workloads(binary: str, kustomize_dir: Path, fixture_kind: str) -> list[Workload]:
    kustomize_label = (
        "<kustomize-dir>" if fixture_kind == "external" else "<builtin-synthetic-fixture>"
    )
    return [
        Workload(
            name="cold_version_client",
            argv=(binary, "version", "--client"),
            display_argv=(binary, "version", "--client"),
        ),
        Workload(
            name="cold_help",
            argv=(binary, "--help"),
            display_argv=(binary, "--help"),
        ),
        Workload(
            name="cold_complete",
            argv=(binary, "__complete", "get"),
            display_argv=(binary, "__complete", "get"),
            optional=True,
        ),
        Workload(
            name="kustomize_build",
            argv=(binary, "kustomize", str(kustomize_dir)),
            display_argv=(binary, "kustomize", kustomize_label),
            optional=True,
        ),
    ]


def run_benchmarks(
    binary: str,
    iterations: int,
    kustomize_dir: str | None = None,
) -> dict[str, Any]:
    if iterations < 1:
        raise BenchError("--iterations must be >= 1")
    env = offline_env()
    binary_meta = collect_binary_metadata(binary, env)

    temp_root: tempfile.TemporaryDirectory[str] | None = None
    try:
        if kustomize_dir is not None:
            external = Path(kustomize_dir)
            if not external.is_dir():
                raise BenchError(f"--kustomize-dir is not a directory: {kustomize_dir}")
            fixture_path = external
            fixture_kind = "external"
        else:
            temp_root = tempfile.TemporaryDirectory(prefix="kctl-bench-kustomize-")
            fixture_path = create_synthetic_kustomize_fixture(Path(temp_root.name))
            fixture_kind = "synthetic"

        workloads = build_workloads(binary, fixture_path, fixture_kind)
        benchmarks: dict[str, Any] = {}
        for workload in workloads:
            benchmarks[workload.name] = _measure_workload(workload, env, iterations)
    finally:
        if temp_root is not None:
            temp_root.cleanup()

    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": socket.gethostname(),
        "binary": binary_meta,
        "benchmarks": benchmarks,
    }


def dumps_report(report: dict[str, Any]) -> str:
    """Serialize a report deterministically (sorted keys, fixed indentation)."""
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _safe_ratio(numerator: Any, denominator: Any) -> float | None:
    if numerator is None or denominator is None:
        return None
    try:
        num = float(numerator)
        den = float(denominator)
    except (TypeError, ValueError):
        return None
    if den == 0:
        return None
    value = num / den
    if value != value or value in (float("inf"), float("-inf")):
        return None
    return round(value, 4)


def _validate_report(doc: Any, label: str) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise BenchError(f"{label} report is not a JSON object")
    version = doc.get("schema_version")
    if version != SCHEMA_VERSION:
        raise BenchError(
            f"{label} report has unsupported schema_version {version!r} "
            f"(expected {SCHEMA_VERSION})"
        )
    if not isinstance(doc.get("binary"), dict) or not isinstance(doc.get("benchmarks"), dict):
        raise BenchError(f"{label} report is missing 'binary' or 'benchmarks'")
    return doc


def compute_diff(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    baseline = _validate_report(baseline, "baseline")
    candidate = _validate_report(candidate, "candidate")

    base_bin = baseline["binary"]
    cand_bin = candidate["binary"]
    base_bytes = base_bin.get("binary_size_bytes")
    cand_bytes = cand_bin.get("binary_size_bytes")

    base_benches = baseline["benchmarks"]
    cand_benches = candidate["benchmarks"]
    names = list(base_benches.keys())
    for name in cand_benches:
        if name not in names:
            names.append(name)

    benchmarks_diff: dict[str, Any] = {}
    for name in names:
        base_rec = base_benches.get(name) or {}
        cand_rec = cand_benches.get(name) or {}
        base_supported = bool(base_rec.get("supported"))
        cand_supported = bool(cand_rec.get("supported"))
        both_supported = base_supported and cand_supported

        base_p50 = base_rec.get("p50_ms")
        cand_p50 = cand_rec.get("p50_ms")
        base_rss = base_rec.get("peak_rss_kib")
        cand_rss = cand_rec.get("peak_rss_kib")

        if both_supported:
            status = "ok"
            speedup = _safe_ratio(base_p50, cand_p50)
            rss_ratio = _safe_ratio(base_rss, cand_rss)
        elif not base_supported and not cand_supported:
            status = "unsupported_both"
            speedup = None
            rss_ratio = None
        elif not cand_supported:
            status = "candidate_unsupported"
            speedup = None
            rss_ratio = None
        else:
            status = "baseline_unsupported"
            speedup = None
            rss_ratio = None

        benchmarks_diff[name] = {
            "status": status,
            "baseline_supported": base_supported,
            "candidate_supported": cand_supported,
            "baseline_p50_ms": base_p50 if base_supported else None,
            "candidate_p50_ms": cand_p50 if cand_supported else None,
            "speedup_ratio": speedup,
            "baseline_peak_rss_kib": base_rss if base_supported else None,
            "candidate_peak_rss_kib": cand_rss if cand_supported else None,
            "peak_rss_ratio": rss_ratio,
        }

    def _bin_summary(bin_doc: dict[str, Any]) -> dict[str, Any]:
        return {
            "bin_path": bin_doc.get("bin_path"),
            "resolved_realpath": bin_doc.get("resolved_realpath"),
            "binary_size_bytes": bin_doc.get("binary_size_bytes"),
            "version_stdout": bin_doc.get("version_stdout"),
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "baseline": _bin_summary(base_bin),
        "candidate": _bin_summary(cand_bin),
        "binary_size_ratio": _safe_ratio(base_bytes, cand_bytes),
        "benchmarks": benchmarks_diff,
    }


def _fmt_num(value: Any, digits: int = 2) -> str:
    if value is None:
        return "n/a"
    return f"{float(value):.{digits}f}"


def _fmt_int(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{int(value):,}"


def format_diff_table(diff: dict[str, Any]) -> str:
    lines: list[str] = []
    base = diff["baseline"]
    cand = diff["candidate"]
    lines.append("Binary summary (ratios are baseline / candidate):")
    lines.append(
        f"  baseline : {base.get('bin_path')} ({_fmt_int(base.get('binary_size_bytes'))} B)"
    )
    lines.append(
        f"  candidate: {cand.get('bin_path')} ({_fmt_int(cand.get('binary_size_bytes'))} B)"
    )
    size_ratio = diff.get("binary_size_ratio")
    size_ratio_text = "n/a" if size_ratio is None else f"{size_ratio:.3f}x"
    lines.append(f"  binary_size_ratio: {size_ratio_text}")
    lines.append("")
    header = (
        f"{'workload':<22} {'base_p50_ms':>12} {'cand_p50_ms':>12} "
        f"{'speedup':>9} {'base_rss_kib':>13} {'cand_rss_kib':>13} "
        f"{'rss_ratio':>10}  status"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for name, rec in diff["benchmarks"].items():
        speedup = rec.get("speedup_ratio")
        rss_ratio = rec.get("peak_rss_ratio")
        speedup_text = "n/a" if speedup is None else f"{speedup:.3f}x"
        rss_text = "n/a" if rss_ratio is None else f"{rss_ratio:.3f}x"
        lines.append(
            f"{name:<22} {_fmt_num(rec.get('baseline_p50_ms'), 3):>12} "
            f"{_fmt_num(rec.get('candidate_p50_ms'), 3):>12} "
            f"{speedup_text:>9} "
            f"{_fmt_int(rec.get('baseline_peak_rss_kib')):>13} "
            f"{_fmt_int(rec.get('candidate_peak_rss_kib')):>13} "
            f"{rss_text:>10}  {rec.get('status', 'n/a')}"
        )
    lines.append("")
    lines.append("speedup > 1x: candidate faster; RSS/size ratio > 1x: candidate smaller.")
    return "\n".join(lines)


def _load_json(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except OSError as exc:
        raise BenchError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BenchError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise BenchError(f"report in {path} is not a JSON object")
    return doc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench.py",
        description="Offline Go kubectl vs Rust kctl benchmark harness",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="run offline client benchmarks")
    run_parser.add_argument("--bin", required=True, help="path to kubectl or kctl binary")
    run_parser.add_argument("--out", required=True, help="output JSON report path")
    run_parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"measured iterations per workload (default {DEFAULT_ITERATIONS})",
    )
    run_parser.add_argument(
        "--kustomize-dir",
        default=None,
        help="external Kustomize root; defaults to built-in synthetic fixture",
    )

    diff_parser = sub.add_parser("diff", help="compare baseline and candidate reports")
    diff_parser.add_argument("baseline", help="baseline report JSON")
    diff_parser.add_argument("candidate", help="candidate report JSON")
    diff_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit machine-readable JSON instead of a table",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            report = run_benchmarks(args.bin, args.iterations, args.kustomize_dir)
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(dumps_report(report), encoding="utf-8")
            supported = sum(1 for b in report["benchmarks"].values() if b.get("supported"))
            unsupported = len(report["benchmarks"]) - supported
            print(
                f"Wrote benchmark report to {out_path} "
                f"({supported} supported, {unsupported} unsupported)"
            )
            return 0
        if args.command == "diff":
            baseline = _load_json(args.baseline)
            candidate = _load_json(args.candidate)
            diff = compute_diff(baseline, candidate)
            if args.as_json:
                print(json.dumps(diff, indent=2, sort_keys=True))
            else:
                print(format_diff_table(diff))
            return 0
    except BenchError as exc:
        print(f"bench.py: error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
