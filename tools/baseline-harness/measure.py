#!/usr/bin/env python3
"""RustKube / K3s Re-runnable Baseline Measurement Harness.

Captures apples-to-apples control-plane and node-plane efficiency metrics for both
K3s and RustKube into a strictly versioned JSON report (schema_version: 1):
  - Per-process PSS/RSS/Private_Dirty via /proc/<pid>/smaps_rollup (with status fallback)
  - Cgroup v2 memory.stat (anon, file, shmem, slab_unreclaimable, sock, pagetables) per ADR-024
  - Per-pod shim RAM (containerd-shim-runc-v2 vs rustkube-anchor/rustkube-rt 0-shim accounting)
  - API & etcd/store p50/p95/p99 latency from Prometheus /metrics histograms + optional probe
  - Allocation churn (Go go_memstats_alloc_bytes_total rate / RustKube allocator & RSS stats)
  - PLEG RPC rate (kubelet_pleg_relist_duration_seconds_count)
  - Kernel networking eBPF RAM (bpftool map show)
  - sched_yield count, idle CPU (% of 1 core), and wakeups/sec
  - 24h continuous sampling mode (--duration 24h --interval 60s) with O(1) memory summary
    aggregation, streaming JSONL output, and graceful SIGINT/SIGTERM checkpointing
  - Built-in --diff comparator (Markdown + JSON deltas + ADR-019/ADR-024 budget checks)
  - Multi-node --merge aggregator for 3-node HA cluster reports

Zero external dependencies: Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import math
import os
import pathlib
import platform
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

SCHEMA_VERSION = 1
HARNESS_VERSION = "1.0.0"

MIB = 1024 * 1024
KIB = 1024

# Per-pod shares whose per-interval median a continuous capture records in `timeseries_stats.<field>.p50`
# (the summary keeps it rounded to 2 decimals, the stats to 3; Astra R6 P1-1).
PAIRED_MEDIAN_FIELDS = ("per_pod_shim_pss_bytes", "per_pod_runtime_amortized_pss_bytes")
PAIRED_MEDIAN_TOL_BYTES = 0.011

WRITE_VERBS = frozenset({"POST", "PUT", "PATCH", "DELETE", "DELETECOLLECTION"})
READ_VERBS = frozenset({"GET", "LIST", "HEAD", "OPTIONS"})

K3S_CONTROL_NAMES = frozenset({"k3s", "k3s-server", "k3s-agent"})
RUSTKUBE_CONTROL_NAMES = frozenset(
    {
        "rustkube",
        "rustkube-server-single", "rustkube-server",  # shipped release binary (+ its 15-char /proc comm)
        "rk-apiserver",
        "rk-kubelet",
        "rk-scheduler",
        "rk-controller-manager",
        "rk-controller-m",
        "rk-proxy",
    }
)
RUSTKUBE_RUNTIME_NAMES = frozenset({"rustkube-anchor", "rustkube-rt", "rustkube-launch"})
CORE_GATE_ROLES = frozenset({"control_plane", "runtime_daemon", "pod_shim", "other"})
REQUIRED_CGROUP_V2_FIELDS = (
    "anon_bytes",
    "file_bytes",
    "shmem_bytes",
    "slab_unreclaimable_bytes",
    "sock_bytes",
    "pagetables_bytes",
)
AUX_SYSTEM_NAMES = frozenset(
    {"metrics-server", "local-path-provisioner", "local-path-prov"}
)


# ---------------------------------------------------------------------------
# Helpers: time, duration, JSON atomic write
# ---------------------------------------------------------------------------


def utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def parse_duration(spec: str) -> float:
    """Parse human durations like '0', '500ms', '2s', '60s', '5m', '24h', '1d', '1h30m'."""
    s = str(spec).strip().lower()
    if not s:
        raise ValueError("Empty duration string")
    if re.fullmatch(r"[0-9]+(\.[0-9]+)?", s):
        return float(s)
    units = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
    pos = 0
    total = 0.0
    for m in re.finditer(r"([0-9]+(?:\.[0-9]+)?)(ms|s|m|h|d)", s):
        if m.start() != pos:
            raise ValueError(f"Invalid duration syntax: {spec!r}")
        total += float(m.group(1)) * units[m.group(2)]
        pos = m.end()
    if pos != len(s):
        raise ValueError(f"Invalid duration syntax: {spec!r}")
    return total


def _fsync_dir(dir_path: pathlib.Path) -> None:
    """Best-effort fsync of a directory to make renames/creations durable."""
    try:
        dir_fd = os.open(str(dir_path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def atomic_write_json(path: pathlib.Path, data: Dict[str, Any], pretty: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    indent = 2 if pretty else None
    payload = json.dumps(data, indent=indent, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-baseline-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(path))
        _fsync_dir(path.parent)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@")
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "access_token",
        "token",
        "key",
        "secret",
        "password",
        "apikey",
        "api_key",
        "auth",
        "sig",
        "signature",
    }
)
_SENSITIVE_QUERY_SUFFIXES = (
    "_token",
    "-token",
    "_key",
    "-key",
    "_secret",
    "-secret",
    "_password",
    "-password",
)
_URL_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:[a-zA-Z0-9._-]*?(?:access_token|token|key|secret|password|apikey|api_key|auth|sig|signature))=)[^&#\s]+",
    re.IGNORECASE,
)


def _is_sensitive_query_key(key: str) -> bool:
    kl = key.strip().lower()
    if kl in _SENSITIVE_QUERY_KEYS:
        return True
    return any(kl.endswith(sfx) for sfx in _SENSITIVE_QUERY_SUFFIXES)


ALLOWED_URL_SCHEMES = frozenset({"http", "https"})


def validate_http_url(url: Optional[str]) -> Optional[str]:
    """Require strict http:// or https:// URL with a valid non-empty host. Returns error or None."""
    if not isinstance(url, str) or not url:
        return "empty URL"
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        return "URL contains whitespace or control characters"
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "malformed URL"
    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        return f"unsupported scheme {scheme!r} (only http:// and https:// are allowed)"
    host = parts.hostname
    if not host or not host.strip("."):
        return "URL is missing a valid host"
    try:
        port = parts.port
    except ValueError:
        return "URL has an invalid port"
    if port is not None and not (1 <= port <= 65535):
        return "URL port out of range"
    return None


def sanitize_url(url: Optional[str]) -> Optional[str]:
    """Strip user:pass@ userinfo and redact sensitive query credentials from a URL."""
    if url is None:
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        cleaned = _URL_USERINFO_RE.sub(r"\1", url)
        return _URL_SENSITIVE_QUERY_RE.sub(r"\1REDACTED", cleaned)

    changed = False
    netloc = parts.netloc
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = parts.port
        except ValueError:
            port = None
        netloc = f"{host}:{port}" if port is not None else host
        changed = True

    query = parts.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        redacted_pairs: List[Tuple[str, str]] = []
        query_changed = False
        for k, v in pairs:
            if _is_sensitive_query_key(k):
                redacted_pairs.append((k, "REDACTED"))
                query_changed = True
            else:
                redacted_pairs.append((k, v))
        if query_changed:
            query = urllib.parse.urlencode(redacted_pairs, doseq=True)
            changed = True

    if not changed:
        return url
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def sanitize_error_text(text: str, raw_url: Optional[str] = None) -> str:
    """Redact any URL credentials (userinfo and query secrets) from error or warning text."""
    out = str(text)
    if raw_url:
        clean = sanitize_url(raw_url) or ""
        if clean != raw_url:
            out = out.replace(raw_url, clean)
    out = _URL_USERINFO_RE.sub(r"\1", out)
    out = _URL_SENSITIVE_QUERY_RE.sub(r"\1REDACTED", out)
    return out


def safe_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def safe_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(val)
        if math.isnan(f) or math.isinf(f):
            return None
        return f
    except (TypeError, ValueError):
        return None


def round_opt(val: Optional[float], digits: int = 3) -> Optional[float]:
    if val is None:
        return None
    return round(float(val), digits)


# ---------------------------------------------------------------------------
# O(1)-memory Streaming Quantile & Summary Statistics
# ---------------------------------------------------------------------------


class StreamingStats:
    """Bounded-memory summary statistics (exact up to max_exact, then log-linear sketch).

    For standard 24h / 60s captures (1,440 samples), stays 100% exact. For ultra-high
    frequency captures (> 4,096 samples), compacts into a strictly bounded log-linear
    histogram (<= max_buckets occupied bins via power-of-2 rebinning, constant O(1) memory).
    """

    MAX_EXACT = 4096
    MAX_BUCKETS = 2048
    LOG_BASE = 1.005  # ~0.5% relative bucket width before coalescing
    MIN_POS = 1e-6

    def __init__(self, max_exact: int = MAX_EXACT, max_buckets: int = MAX_BUCKETS) -> None:
        self.max_exact = max_exact
        self.max_buckets = max(4, int(max_buckets))
        self.count: int = 0
        self.min_val: Optional[float] = None
        self.max_val: Optional[float] = None
        self._mean: float = 0.0
        self._exact: Optional[List[float]] = []
        self._bin_scale: int = 1
        self._neg_bins: Dict[int, int] = {}
        self._zero_count: int = 0
        self._pos_bins: Dict[int, int] = {}

    @property
    def bucket_count(self) -> int:
        return len(self._pos_bins) + len(self._neg_bins)

    def _bin_index(self, abs_val: float) -> int:
        if abs_val < self.MIN_POS:
            return 0
        raw_idx = int(math.floor(math.log(abs_val / self.MIN_POS) / math.log(self.LOG_BASE)))
        return (raw_idx // self._bin_scale) + 1

    def _bin_bounds(self, idx: int) -> Tuple[float, float]:
        if idx <= 0:
            return (0.0, self.MIN_POS)
        exp_lo = (idx - 1) * self._bin_scale
        exp_hi = idx * self._bin_scale
        try:
            lo = self.MIN_POS * (self.LOG_BASE ** exp_lo)
        except OverflowError:
            lo = sys.float_info.max
        try:
            hi = self.MIN_POS * (self.LOG_BASE ** exp_hi)
        except OverflowError:
            hi = sys.float_info.max
        return (lo, hi)

    def _coalesce_bins(self) -> None:
        """Double bin width (merge adjacent pairs) to keep total occupied bins <= max_buckets."""
        self._bin_scale *= 2
        new_pos: Dict[int, int] = {}
        for idx, c in self._pos_bins.items():
            nidx = 0 if idx <= 0 else ((idx - 1) // 2) + 1
            new_pos[nidx] = new_pos.get(nidx, 0) + c
        new_neg: Dict[int, int] = {}
        for idx, c in self._neg_bins.items():
            nidx = 0 if idx <= 0 else ((idx - 1) // 2) + 1
            new_neg[nidx] = new_neg.get(nidx, 0) + c
        self._pos_bins = new_pos
        self._neg_bins = new_neg

    def _enforce_bucket_cap(self) -> None:
        while self.bucket_count > self.max_buckets:
            prev_count = self.bucket_count
            self._coalesce_bins()
            # Safety guard in case of degenerate configuration
            if self._bin_scale > (1 << 30) and self.bucket_count >= prev_count:
                break

    def _add_to_bins(self, v: float) -> None:
        if v == 0.0:
            self._zero_count += 1
        elif v > 0.0:
            idx = self._bin_index(v)
            self._pos_bins[idx] = self._pos_bins.get(idx, 0) + 1
        else:
            idx = self._bin_index(-v)
            self._neg_bins[idx] = self._neg_bins.get(idx, 0) + 1
        if self.bucket_count > self.max_buckets:
            self._enforce_bucket_cap()

    def _compact(self) -> None:
        if self._exact is None:
            return
        for v in self._exact:
            self._add_to_bins(v)
        self._exact = None
        self._enforce_bucket_cap()

    def add(self, value: Optional[float]) -> None:
        v = safe_float(value)
        if v is None:
            return
        self.count += 1
        if self.min_val is None or v < self.min_val:
            self.min_val = v
        if self.max_val is None or v > self.max_val:
            self.max_val = v
        # Welford online mean
        self._mean += (v - self._mean) / self.count
        if self._exact is not None:
            self._exact.append(v)
            if len(self._exact) > self.max_exact:
                self._compact()
        else:
            self._add_to_bins(v)

    def quantile(self, q: float) -> Optional[float]:
        if self.count == 0:
            return None
        q = max(0.0, min(1.0, q))
        if self._exact is not None:
            ordered = sorted(self._exact)
            if len(ordered) == 1:
                return ordered[0]
            pos = q * (len(ordered) - 1)
            lo = int(math.floor(pos))
            hi = int(math.ceil(pos))
            if lo == hi:
                return ordered[lo]
            frac = pos - lo
            return ordered[lo] + (ordered[hi] - ordered[lo]) * frac

        target = q * self.count
        seen = 0
        # Negative bins from most negative (largest index) to least negative
        for idx in sorted(self._neg_bins.keys(), reverse=True):
            c = self._neg_bins[idx]
            if seen + c >= target:
                lo, hi = self._bin_bounds(idx)
                frac = (target - seen) / c if c else 0.5
                est = -hi + (hi - lo) * frac
                return max(self.min_val, min(self.max_val, est))  # type: ignore[arg-type]
            seen += c
        if seen + self._zero_count >= target and self._zero_count > 0:
            return 0.0
        seen += self._zero_count
        for idx in sorted(self._pos_bins.keys()):
            c = self._pos_bins[idx]
            if seen + c >= target:
                lo, hi = self._bin_bounds(idx)
                frac = (target - seen) / c if c else 0.5
                est = lo + (hi - lo) * frac
                return max(self.min_val, min(self.max_val, est))  # type: ignore[arg-type]
            seen += c
        return self.max_val

    def to_dict(self, digits: int = 3) -> Dict[str, Any]:
        if self.count == 0:
            return {
                "count": 0,
                "min": None,
                "p50": None,
                "p95": None,
                "p99": None,
                "max": None,
                "mean": None,
                "exact": True,
            }
        return {
            "count": self.count,
            "min": round_opt(self.min_val, digits),
            "p50": round_opt(self.quantile(0.50), digits),
            "p95": round_opt(self.quantile(0.95), digits),
            "p99": round_opt(self.quantile(0.99), digits),
            "max": round_opt(self.max_val, digits),
            "mean": round_opt(self._mean, digits),
            "exact": self._exact is not None,
        }


# ---------------------------------------------------------------------------
# Prometheus Text Exposition Parser & Histogram Quantiles
# ---------------------------------------------------------------------------

_PROM_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([+-]?(?:[0-9]*\.?[0-9]+(?:[eE][+-]?[0-9]+)?|[Ii][Nn][Ff]|[Nn][Aa][Nn]))(?:\s+[0-9.eE+-]+)?\s*$"
)
_PROM_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


@dataclasses.dataclass
class PromSample:
    name: str
    labels: Dict[str, str]
    value: float
    source: str = ""


SeriesKey = Tuple[str, str, Tuple[Tuple[str, str], ...]]


def _unescape_prom_label(val: str) -> str:
    return val.replace(r"\\", "\\").replace(r"\"", '"').replace(r"\n", "\n")


def parse_prometheus_text(text: str, source: str = "") -> Dict[str, List[PromSample]]:
    """Parse Prometheus text exposition format into {metric_name: [PromSample, ...]}."""
    metrics: Dict[str, List[PromSample]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _PROM_LINE_RE.match(line)
        if not m:
            continue
        name, label_str, val_str = m.group(1), m.group(2), m.group(3)
        low = val_str.lower()
        if low == "nan":
            continue
        try:
            val = float(val_str)
        except ValueError:
            continue
        labels: Dict[str, str] = {}
        if label_str:
            for lm in _PROM_LABEL_RE.finditer(label_str):
                labels[lm.group(1)] = _unescape_prom_label(lm.group(2))
        metrics.setdefault(name, []).append(
            PromSample(name=name, labels=labels, value=val, source=source)
        )
    return metrics


def _histogram_total(buckets: Dict[float, float]) -> float:
    """Return total observation count, falling back to max finite bucket if +Inf is missing or 0."""
    if not buckets:
        return 0.0
    finite_vals = [v for b, v in buckets.items() if not math.isinf(b) and v > 0.0]
    max_finite = max(finite_vals) if finite_vals else 0.0
    inf_val = buckets.get(math.inf)
    if inf_val is not None and inf_val > 0.0:
        return max(inf_val, max_finite)
    return max_finite


def extract_histogram_series(
    samples: Sequence[PromSample],
    predicate: Any = None,
) -> Dict[SeriesKey, Dict[float, float]]:
    """Group cumulative histogram _bucket samples by individual series (source, name, sorted labels excl. le)."""
    series: Dict[SeriesKey, Dict[float, float]] = {}
    for s in samples:
        if predicate is not None and not predicate(s.labels):
            continue
        le_str = s.labels.get("le")
        if le_str is None:
            continue
        try:
            bound = math.inf if le_str in ("+Inf", "Inf", "+inf", "inf") else float(le_str)
        except ValueError:
            continue
        lbl_key = tuple(sorted((k, v) for k, v in s.labels.items() if k != "le"))
        skey: SeriesKey = (s.source, s.name, lbl_key)
        bmap = series.setdefault(skey, {})
        bmap[bound] = bmap.get(bound, 0.0) + s.value
    return series


def aggregate_histogram_buckets(
    samples: Sequence[PromSample],
    predicate: Any = None,
) -> Dict[float, float]:
    """Sum cumulative histogram _bucket samples matching predicate into {upper_bound: count}."""
    buckets: Dict[float, float] = {}
    for s in samples:
        if predicate is not None and not predicate(s.labels):
            continue
        le_str = s.labels.get("le")
        if le_str is None:
            continue
        try:
            bound = math.inf if le_str in ("+Inf", "Inf", "+inf", "inf") else float(le_str)
        except ValueError:
            continue
        buckets[bound] = buckets.get(bound, 0.0) + s.value
    return buckets


def diff_histogram_buckets(
    prev: Dict[float, float], curr: Dict[float, float]
) -> Dict[float, float]:
    """Compute non-negative bucket delta between two single-series cumulative snapshots (reset-safe)."""
    if not curr:
        return {}
    if not prev:
        return dict(curr)
    prev_tot = _histogram_total(prev)
    curr_tot = _histogram_total(curr)
    if curr_tot < prev_tot or any(
        curr.get(b, 0.0) < prev.get(b, 0.0) for b in prev.keys() if b in curr
    ):
        # Process restarted / counter reset: treat curr as the delta since reset.
        return dict(curr)
    delta: Dict[float, float] = {}
    for b in set(prev.keys()) | set(curr.keys()):
        delta[b] = max(0.0, curr.get(b, 0.0) - prev.get(b, 0.0))
    return delta


def diff_histogram_series(
    prev_series: Dict[SeriesKey, Dict[float, float]],
    curr_series: Dict[SeriesKey, Dict[float, float]],
    prev_ok_endpoints: Optional[Set[str]] = None,
    curr_ok_endpoints: Optional[Set[str]] = None,
) -> Dict[float, float]:
    """Diff histograms per individual series BEFORE summing across series/endpoints.

    - If a single series resets (curr < prev), only that series uses `curr` as its delta.
    - If an endpoint failed at T0 (absent from prev_ok_endpoints) and recovered at T1,
      its lifetime cumulative counts are NOT replayed into the T0->T1 interval delta.
    """
    if not curr_series:
        return {}
    total_delta: Dict[float, float] = {}
    check_endpoints = prev_ok_endpoints is not None and curr_ok_endpoints is not None
    for skey, curr_b in curr_series.items():
        src = skey[0]
        if check_endpoints:
            assert prev_ok_endpoints is not None and curr_ok_endpoints is not None
            if src not in prev_ok_endpoints or src not in curr_ok_endpoints:
                continue
        prev_b = prev_series.get(skey)
        if prev_b is None:
            # New label series on an endpoint that was healthy at both T0 and T1
            series_delta = dict(curr_b)
        else:
            series_delta = diff_histogram_buckets(prev_b, curr_b)
        for b, c in series_delta.items():
            total_delta[b] = total_delta.get(b, 0.0) + c
    return total_delta


def extract_counter_series(
    parsed: Dict[str, List[PromSample]],
    names: Sequence[str],
    predicate: Any = None,
) -> Tuple[Dict[SeriesKey, float], Optional[str]]:
    """Extract individual counter series (source, name, sorted_labels) -> value."""
    for name in names:
        samples = parsed.get(name)
        if not samples:
            continue
        out: Dict[SeriesKey, float] = {}
        for s in samples:
            if predicate is not None and not predicate(s.labels):
                continue
            skey: SeriesKey = (s.source, s.name, tuple(sorted(s.labels.items())))
            out[skey] = out.get(skey, 0.0) + s.value
        if out:
            return out, name
    return {}, None


def diff_counter_series(
    prev_series: Dict[SeriesKey, float],
    curr_series: Dict[SeriesKey, float],
    prev_ok_endpoints: Optional[Set[str]] = None,
    curr_ok_endpoints: Optional[Set[str]] = None,
) -> Optional[float]:
    """Diff counters per individual series BEFORE summing across series/endpoints."""
    if not curr_series:
        return None
    check_endpoints = prev_ok_endpoints is not None and curr_ok_endpoints is not None
    total = 0.0
    matched_any = False
    for skey, curr_val in curr_series.items():
        src = skey[0]
        if check_endpoints:
            assert prev_ok_endpoints is not None and curr_ok_endpoints is not None
            if src not in prev_ok_endpoints or src not in curr_ok_endpoints:
                continue
        matched_any = True
        prev_val = prev_series.get(skey)
        if prev_val is None:
            total += max(0.0, curr_val)
        elif curr_val < prev_val:
            total += max(0.0, curr_val)
        else:
            total += curr_val - prev_val
    return total if matched_any else None


def add_histogram_buckets(
    acc: Dict[float, float], inc: Dict[float, float]
) -> Dict[float, float]:
    out = dict(acc)
    for b, c in inc.items():
        out[b] = out.get(b, 0.0) + c
    return out


# Like-for-like storage latency (bench tail investigation, rc17). The two systems fill
# etcd_request_duration_seconds with different populations: kube-apiserver (K3s) times EVERY etcd3
# client call (get, list, listWithCount, create, update, delete, ...), RustKube times only committed
# mutations (record_storage_commit: create, update, delete, txn). Reads are fast, so an all-operation
# percentile is not comparable across the two. latency.etcd_mutations keeps only the committed-mutation
# `operation` labels on BOTH sides; latency.etcd (all operations) is unchanged.
ETCD_MUTATION_OPS: Tuple[str, ...] = ("create", "update", "delete", "txn")


def etcd_op_of(skey: SeriesKey) -> str:
    """The `operation` label of one etcd histogram series ("" when absent)."""
    for k, v in skey[2]:
        if k == "operation":
            return v
    return ""


def etcd_op_buckets(
    prev_series: Optional[Dict[SeriesKey, Dict[float, float]]],
    curr_series: Dict[SeriesKey, Dict[float, float]],
    prev_ok: Optional[Set[str]] = None,
    curr_ok: Optional[Set[str]] = None,
) -> Dict[str, Dict[float, float]]:
    """Per-operation buckets: the per-series delta (prev_series given) or the cumulative counts."""
    by_op: Dict[str, Dict[SeriesKey, Dict[float, float]]] = {}
    for skey, b in curr_series.items():
        by_op.setdefault(etcd_op_of(skey), {})[skey] = b
    out: Dict[str, Dict[float, float]] = {}
    for op, sub in by_op.items():
        if prev_series is None:
            agg: Dict[float, float] = {}
            for b in sub.values():
                agg = add_histogram_buckets(agg, b)
            out[op] = agg
        else:
            prev_sub = {k: v for k, v in prev_series.items() if etcd_op_of(k) == op}
            out[op] = diff_histogram_series(prev_sub, sub, prev_ok, curr_ok)
    return out


def add_op_buckets(
    acc: Dict[str, Dict[float, float]], inc: Dict[str, Dict[float, float]]
) -> Dict[str, Dict[float, float]]:
    out = dict(acc)
    for op, b in inc.items():
        out[op] = add_histogram_buckets(out.get(op, {}), b)
    return out


def etcd_mutations_summary(
    by_op: Dict[str, Dict[float, float]],
    dt_sec: Optional[float],
    metric_name: Optional[str],
    window: str,
) -> Dict[str, Any]:
    """latency.etcd_mutations: the committed-mutation operations only, with the per-operation counts seen."""
    merged: Dict[float, float] = {}
    for op in ETCD_MUTATION_OPS:
        merged = add_histogram_buckets(merged, by_op.get(op, {}))
    es = summarize_histogram_ms(merged, dt_sec)
    avail = es["count"] > 0
    return {
        "available": avail,
        "reason": None if avail else "no committed-mutation operation label in the window",
        "window": window,
        "metric_name": metric_name,
        "ops_included": list(ETCD_MUTATION_OPS),
        "ops_seen": {op or "(none)": int(round(_histogram_total(b))) for op, b in sorted(by_op.items())},
        "p50_ms": es["p50_ms"],
        "p95_ms": es["p95_ms"],
        "p99_ms": es["p99_ms"],
        "count": es["count"],
        "rate_per_sec": es["rate_per_sec"],
    }


def etcd_mutations_unavailable(reason: Optional[str], window: str) -> Dict[str, Any]:
    return {"available": False, "reason": reason, "window": window, "metric_name": None,
            "ops_included": list(ETCD_MUTATION_OPS), "ops_seen": {}, "p50_ms": None, "p95_ms": None,
            "p99_ms": None, "count": None, "rate_per_sec": None}


def histogram_quantile_seconds(buckets: Dict[float, float], q: float) -> Optional[float]:
    """PromQL-compatible linear-interpolated histogram_quantile (returns seconds)."""
    if not buckets:
        return None
    finite_bounds = sorted(b for b in buckets.keys() if not math.isinf(b))
    total = _histogram_total(buckets)
    if total <= 0.0:
        return None

    # Enforce monotonic cumulative counts across finite bounds
    prev_c = 0.0
    ordered: List[Tuple[float, float]] = []
    for b in finite_bounds:
        c = max(prev_c, buckets.get(b, 0.0))
        ordered.append((b, c))
        prev_c = c
    total = max(total, prev_c)

    rank = q * total
    if not ordered:
        return None
    for i, (upper, count) in enumerate(ordered):
        if count >= rank:
            lower = 0.0 if i == 0 else ordered[i - 1][0]
            lower_count = 0.0 if i == 0 else ordered[i - 1][1]
            if count <= lower_count:
                return lower
            return lower + (upper - lower) * ((rank - lower_count) / (count - lower_count))
    # Fell into +Inf bucket: PromQL returns highest finite bucket upper bound
    return ordered[-1][0]


def summarize_histogram_ms(
    buckets: Dict[float, float], dt_sec: Optional[float] = None
) -> Dict[str, Any]:
    total = _histogram_total(buckets)
    if total <= 0.0:
        return {
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "count": 0,
            "rate_per_sec": 0.0 if (dt_sec and dt_sec > 0) else None,
        }
    p50 = histogram_quantile_seconds(buckets, 0.50)
    p95 = histogram_quantile_seconds(buckets, 0.95)
    p99 = histogram_quantile_seconds(buckets, 0.99)
    rate = (total / dt_sec) if (dt_sec and dt_sec > 0) else None
    return {
        "p50_ms": round_opt(p50 * 1000.0, 3) if p50 is not None else None,
        "p95_ms": round_opt(p95 * 1000.0, 3) if p95 is not None else None,
        "p99_ms": round_opt(p99 * 1000.0, 3) if p99 is not None else None,
        "count": int(round(total)),
        "rate_per_sec": round_opt(rate, 4),
    }


# ---------------------------------------------------------------------------
# Linux /proc & Cgroup v2 Readers
# ---------------------------------------------------------------------------


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def parse_proc_stat(content: str) -> Optional[Dict[str, Any]]:
    """Parse /proc/<pid>/stat safely even when comm contains spaces or parentheses."""
    try:
        lp = content.index("(")
        rp = content.rindex(")")
    except ValueError:
        return None
    comm = content[lp + 1 : rp]
    rest = content[rp + 2 :].split()
    if len(rest) < 20:
        return None
    try:
        return {
            "comm": comm,
            "state": rest[0],
            "ppid": int(rest[1]),
            "utime_ticks": int(rest[11]),
            "stime_ticks": int(rest[12]),
            "threads": int(rest[17]),
            "starttime_ticks": int(rest[19]),
        }
    except ValueError:
        return None


def parse_smaps_rollup(content: str) -> Dict[str, Optional[int]]:
    """Parse /proc/<pid>/smaps_rollup (values in kB -> exact bytes)."""
    key_map = {
        "Pss": "pss_bytes",
        "Pss_Anon": "pss_anon_bytes",
        "Pss_File": "pss_file_bytes",
        "Pss_Shmem": "pss_shmem_bytes",
        "Rss": "rss_bytes",
        "Private_Dirty": "private_dirty_bytes",
        "Private_Clean": "private_clean_bytes",
        "Shared_Dirty": "shared_dirty_bytes",
        "Shared_Clean": "shared_clean_bytes",
        "SwapPss": "swap_pss_bytes",
    }
    out: Dict[str, Optional[int]] = {v: None for v in key_map.values()}
    for line in content.splitlines():
        if ":" not in line:
            continue
        k, rest = line.split(":", 1)
        k = k.strip()
        if k in key_map:
            parts = rest.strip().split()
            if parts:
                try:
                    out[key_map[k]] = int(parts[0]) * KIB
                except ValueError:
                    pass
    return out


def parse_proc_status_memory(content: str) -> Dict[str, Optional[int]]:
    """Fallback memory reader from /proc/<pid>/status when smaps_rollup is inaccessible."""
    key_map = {
        "VmRSS": "rss_bytes",
        "RssAnon": "pss_anon_bytes",
        "RssFile": "pss_file_bytes",
        "RssShmem": "pss_shmem_bytes",
    }
    out: Dict[str, Optional[int]] = {
        "pss_bytes": None,
        "pss_anon_bytes": None,
        "pss_file_bytes": None,
        "pss_shmem_bytes": None,
        "rss_bytes": None,
        "private_dirty_bytes": None,
        "private_clean_bytes": None,
        "shared_dirty_bytes": None,
        "shared_clean_bytes": None,
        "swap_pss_bytes": None,
    }
    for line in content.splitlines():
        if ":" not in line:
            continue
        k, rest = line.split(":", 1)
        k = k.strip()
        if k in key_map:
            parts = rest.strip().split()
            if parts:
                try:
                    out[key_map[k]] = int(parts[0]) * KIB
                except ValueError:
                    pass
    # Approximate PSS with RSS only in fallback (flagged explicitly via source='status_fallback')
    out["pss_bytes"] = out["rss_bytes"]
    return out


def read_proc_memory(pid: int, proc_root: str) -> Tuple[Dict[str, Optional[int]], str, Optional[str]]:
    smaps_path = os.path.join(proc_root, str(pid), "smaps_rollup")
    try:
        with open(smaps_path, "r", encoding="utf-8", errors="replace") as fh:
            data = parse_smaps_rollup(fh.read())
        return data, "smaps_rollup", None
    except PermissionError:
        reason = "permission_denied_smaps_rollup"
    except FileNotFoundError:
        reason = "smaps_rollup_not_found"
    except OSError as exc:
        reason = f"smaps_rollup_error:{exc.errno}"

    status_text = _read_text(os.path.join(proc_root, str(pid), "status"))
    if status_text is not None:
        return parse_proc_status_memory(status_text), "status_fallback", reason
    return (
        {
            "pss_bytes": None,
            "pss_anon_bytes": None,
            "pss_file_bytes": None,
            "pss_shmem_bytes": None,
            "rss_bytes": None,
            "private_dirty_bytes": None,
            "private_clean_bytes": None,
            "shared_dirty_bytes": None,
            "shared_clean_bytes": None,
            "swap_pss_bytes": None,
        },
        "unavailable",
        reason,
    )


def _parse_status_switches(text: str) -> Tuple[int, int]:
    vol = 0
    nonvol = 0
    for line in text.splitlines():
        if line.startswith("voluntary_ctxt_switches:"):
            try:
                vol = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("nonvoluntary_ctxt_switches:"):
            try:
                nonvol = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
    return vol, nonvol


def _parse_sched_fields(text: str) -> Tuple[Optional[int], Optional[int]]:
    """Return (nr_yield, nr_wakeups) from /proc/<pid>/sched if exposed by kernel."""
    nr_yield: Optional[int] = None
    nr_wakeups: Optional[int] = None
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        if k in ("nr_yield", "se.statistics.nr_yield"):
            try:
                nr_yield = int(float(v.strip()))
            except ValueError:
                pass
        elif k in ("nr_wakeups", "se.statistics.nr_wakeups"):
            try:
                nr_wakeups = int(float(v.strip()))
            except ValueError:
                pass
    return nr_yield, nr_wakeups


def read_proc_scheduling(pid: int, proc_root: str) -> Dict[str, Optional[int]]:
    """Sum thread-level context switches and optional nr_yield/nr_wakeups across all tasks."""
    vol_total = 0
    nonvol_total = 0
    yield_total: Optional[int] = None
    wakeups_total: Optional[int] = None
    found_any_status = False

    task_dir = os.path.join(proc_root, str(pid), "task")
    tids: List[str] = []
    try:
        tids = [t for t in os.listdir(task_dir) if t.isdigit()]
    except OSError:
        tids = []

    if tids:
        for tid in tids:
            st = _read_text(os.path.join(task_dir, tid, "status"))
            if st is not None:
                found_any_status = True
                v, nv = _parse_status_switches(st)
                vol_total += v
                nonvol_total += nv
            sc = _read_text(os.path.join(task_dir, tid, "sched"))
            if sc is not None:
                ny, nw = _parse_sched_fields(sc)
                if ny is not None:
                    yield_total = (yield_total or 0) + ny
                if nw is not None:
                    wakeups_total = (wakeups_total or 0) + nw
    else:
        st = _read_text(os.path.join(proc_root, str(pid), "status"))
        if st is not None:
            found_any_status = True
            vol_total, nonvol_total = _parse_status_switches(st)
        sc = _read_text(os.path.join(proc_root, str(pid), "sched"))
        if sc is not None:
            yield_total, wakeups_total = _parse_sched_fields(sc)

    return {
        "voluntary_ctxt_switches": vol_total if found_any_status else None,
        "nonvoluntary_ctxt_switches": nonvol_total if found_any_status else None,
        "nr_yield": yield_total,
        "nr_wakeups": wakeups_total,
    }


def read_proc_cgroup_v2_path(pid: int, proc_root: str) -> Optional[str]:
    text = _read_text(os.path.join(proc_root, str(pid), "cgroup"))
    if not text:
        return None
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0" and parts[1] == "":
            return parts[2].strip() or "/"
    return None


def read_open_fds(pid: int, proc_root: str) -> Optional[int]:
    try:
        return len(os.listdir(os.path.join(proc_root, str(pid), "fd")))
    except OSError:
        return None


def read_cmdline(pid: int, proc_root: str) -> List[str]:
    path = os.path.join(proc_root, str(pid), "cmdline")
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return []
    if not raw:
        return []
    parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00")]
    while parts and parts[-1] == "":
        parts.pop()
    return parts


def classify_process(
    comm: str,
    argv: Sequence[str],
    target: str,
    custom_regex: Optional[re.Pattern[str]] = None,
) -> Optional[Tuple[str, str]]:
    """Return (inferred_target, role) if this process belongs to K3s/RustKube, else None."""
    exe = os.path.basename(argv[0]) if argv else comm
    cmdline_str = " ".join(argv) if argv else comm

    # Shared external add-ons (stock CoreDNS, metrics-server, local-path-provisioner)
    shared_role: Optional[str] = None
    if exe == "coredns" or comm == "coredns":
        shared_role = "dns"
    elif exe in AUX_SYSTEM_NAMES or comm in AUX_SYSTEM_NAMES:
        shared_role = "aux_system"

    # Identify K3s processes
    k3s_role: Optional[str] = None
    if exe in K3S_CONTROL_NAMES or comm in K3S_CONTROL_NAMES:
        k3s_role = "control_plane"
    elif exe == "containerd" or comm == "containerd":
        k3s_role = "runtime_daemon"
    elif exe.startswith("containerd-shim") or comm.startswith("containerd-shim"):
        k3s_role = "pod_shim"

    # Identify RustKube processes
    rk_role: Optional[str] = None
    # Runtime names first: under the single `rustkube` executable, rustkube-rt runs as
    # `<path>/rustkube __rt …` (argv[0] basename `rustkube`, a control-plane name) and is
    # identified by its comm `rustkube-rt`.
    if exe in RUSTKUBE_RUNTIME_NAMES or comm in RUSTKUBE_RUNTIME_NAMES:
        rk_role = "runtime_daemon"
    elif exe in RUSTKUBE_CONTROL_NAMES or comm in RUSTKUBE_CONTROL_NAMES:
        rk_role = "control_plane"
    elif exe == "rk-dns" or comm == "rk-dns":
        rk_role = "dns"
    elif exe.startswith("containerd-shim") or comm.startswith("containerd-shim"):
        # Still detect accidental shims when auditing rustkube
        rk_role = "pod_shim"

    if target == "k3s":
        if k3s_role is not None:
            return ("k3s", k3s_role)
        if shared_role is not None:
            return ("k3s", shared_role)
    elif target == "rustkube":
        if rk_role is not None:
            return ("rustkube", rk_role)
        if shared_role is not None:
            return ("rustkube", shared_role)
    else:  # auto
        if rk_role is not None and rk_role != "pod_shim":
            return ("rustkube", rk_role)
        if k3s_role is not None:
            return ("k3s", k3s_role)
        if shared_role is not None:
            return ("shared", shared_role)

    if custom_regex is not None and custom_regex.search(cmdline_str):
        inferred = target if target in ("k3s", "rustkube") else "unknown"
        role = "control_plane"
        low = cmdline_str.lower()
        if "shim" in low:
            role = "pod_shim"
        elif "anchor" in low or "rustkube-rt" in low or "containerd" in low:
            role = "runtime_daemon"
        elif "dns" in low:
            role = "dns"
        return (inferred, role)
    return None


def discover_processes(
    target: str,
    proc_root: str = "/proc",
    explicit_pids: Sequence[int] = (),
    process_regex: Optional[str] = None,
    exclude_pids: Sequence[int] = (),
) -> Tuple[str, List[Dict[str, Any]]]:
    """Scan proc_root and return (detected_target, process_records)."""
    excluded = set(exclude_pids)
    explicit_set = set(explicit_pids)
    compiled_re = re.compile(process_regex) if process_regex else None

    try:
        entries = [e for e in os.listdir(proc_root) if e.isdigit()]
    except OSError:
        return (target if target != "auto" else "unknown", [])

    candidates: List[Tuple[str, str, int, Dict[str, Any], str]] = []
    has_k3s = False
    has_rk = False

    for pid_str in entries:
        pid = int(pid_str)
        if pid in excluded:
            continue
        stat_text = _read_text(os.path.join(proc_root, pid_str, "stat"))
        if not stat_text:
            continue
        stat = parse_proc_stat(stat_text)
        if not stat:
            continue
        argv = read_cmdline(pid, proc_root)
        exe = os.path.basename(argv[0]) if argv else stat["comm"]
        match = classify_process(stat["comm"], argv, target, compiled_re)
        if match is None and pid in explicit_set:
            inferred = target if target in ("k3s", "rustkube") else "unknown"
            match = (inferred, "control_plane")
        if match is None:
            continue
        inferred_target, role = match
        if inferred_target == "k3s" and role in ("control_plane", "runtime_daemon"):
            has_k3s = True
        elif inferred_target == "rustkube" and role in ("control_plane", "runtime_daemon"):
            has_rk = True
        candidates.append((inferred_target, role, pid, stat, exe))

    if target in ("k3s", "rustkube"):
        detected = target
    else:
        if has_rk and not has_k3s:
            detected = "rustkube"
        elif has_k3s and not has_rk:
            detected = "k3s"
        elif has_rk and has_k3s:
            detected = "rustkube"
        else:
            # Check weaker signals (shims / rk-dns), ignoring shared external add-ons alone
            inferred_set = {c[0] for c in candidates if c[0] in ("k3s", "rustkube")}
            detected = next(iter(inferred_set)) if len(inferred_set) == 1 else "unknown"

    # When auto-detected, keep processes matching detected target + shared external add-ons
    # identically to explicit --target k3s / --target rustkube.
    records: List[Dict[str, Any]] = []
    for inferred_target, role, pid, stat, exe in candidates:
        if (
            target == "auto"
            and detected in ("k3s", "rustkube")
            and inferred_target not in (detected, "shared", "unknown")
            and pid not in explicit_set
        ):
            # Keep pod_shim check for rustkube too so accidental shims show up
            if not (detected == "rustkube" and role == "pod_shim"):
                continue

        mem, mem_source, mem_reason = read_proc_memory(pid, proc_root)
        sched = read_proc_scheduling(pid, proc_root)
        cg_path = read_proc_cgroup_v2_path(pid, proc_root)
        open_fds = read_open_fds(pid, proc_root)

        dns_kind: Optional[str] = None
        if role == "dns":
            dns_kind = "rk_dns" if (exe == "rk-dns" or stat["comm"] == "rk-dns") else "external_dns"

        records.append(
            {
                "pid": pid,
                "ppid": stat["ppid"],
                "starttime_ticks": stat["starttime_ticks"],
                "comm": stat["comm"],
                "role": role,
                "dns_kind": dns_kind,
                "threads": stat["threads"],
                "open_fds": open_fds,
                "cgroup_v2_path": cg_path,
                "utime_ticks": stat["utime_ticks"],
                "stime_ticks": stat["stime_ticks"],
                "memory_source": mem_source,
                "memory_fallback_reason": mem_reason,
                "memory": mem,
                "scheduling": sched,
            }
        )

    records.sort(key=lambda r: (r["role"], r["pid"]))
    return detected, records


def _is_descendant_cgroup(child: str, ancestor: str) -> bool:
    c = "/" + child.strip("/") if child.strip("/") else "/"
    a = "/" + ancestor.strip("/") if ancestor.strip("/") else "/"
    if c == a:
        return False
    if a == "/":
        return True
    return c.startswith(a + "/")


def read_cgroup_v2_metrics(
    discovered_rel_paths: Iterable[str],
    explicit_paths: Sequence[str] = (),
    cgroup_root: str = "/sys/fs/cgroup",
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Read ADR-024 memory.stat & memory.current for discovered/explicit cgroup v2 paths."""
    if not os.path.isdir(cgroup_root):
        return (
            {
                "available": False,
                "reason": f"cgroup_v2_root_not_found:{cgroup_root}",
                "cgroup_count": 0,
                "target_cgroup_count": 0,
                "cgroup_coverage_complete": False,
                "incomplete_cgroups": [],
                "memory_current_bytes": None,
                "working_set_bytes": None,
                "anon_bytes": None,
                "file_bytes": None,
                "shmem_bytes": None,
                "slab_unreclaimable_bytes": None,
                "slab_reclaimable_bytes": None,
                "sock_bytes": None,
                "pagetables_bytes": None,
                "kernel_bytes": None,
                "kernel_stack_bytes": None,
            },
            [],
        )

    # Check if cgroup v2 unified hierarchy is active
    controllers_file = os.path.join(cgroup_root, "cgroup.controllers")
    if not os.path.exists(controllers_file):
        # Allow synthetic test trees that place memory.stat directly inside subdirs
        pass

    norm_paths: List[str] = []
    seen: set[str] = set()
    for p in list(discovered_rel_paths) + list(explicit_paths):
        if not p:
            continue
        # Convert absolute paths under cgroup_root into relative cgroup paths
        if os.path.isabs(p) and p.startswith(cgroup_root):
            rel = p[len(cgroup_root) :]
            rel = "/" + rel.strip("/") if rel.strip("/") else "/"
        else:
            rel = "/" + p.strip("/") if p.strip("/") else "/"
        if rel not in seen:
            seen.add(rel)
            norm_paths.append(rel)

    if not norm_paths:
        return (
            {
                "available": False,
                "reason": "no_cgroup_v2_paths_discovered",
                "cgroup_count": 0,
                "target_cgroup_count": 0,
                "cgroup_coverage_complete": False,
                "incomplete_cgroups": [],
                "memory_current_bytes": None,
                "working_set_bytes": None,
                "anon_bytes": None,
                "file_bytes": None,
                "shmem_bytes": None,
                "slab_unreclaimable_bytes": None,
                "slab_reclaimable_bytes": None,
                "sock_bytes": None,
                "pagetables_bytes": None,
                "kernel_bytes": None,
                "kernel_stack_bytes": None,
            },
            [],
        )

    stat_keys = (
        "anon",
        "file",
        "shmem",
        "slab_unreclaimable",
        "slab_reclaimable",
        "sock",
        "pagetables",
        "kernel",
        "kernel_stack",
        "inactive_file",
        "active_file",
    )

    entries: List[Dict[str, Any]] = []
    for rel in sorted(norm_paths):
        fs_dir = cgroup_root if rel == "/" else os.path.join(cgroup_root, rel.lstrip("/"))
        stat_path = os.path.join(fs_dir, "memory.stat")
        curr_path = os.path.join(fs_dir, "memory.current")
        stat_text = _read_text(stat_path)
        curr_text = _read_text(curr_path)
        if stat_text is None and curr_text is None:
            entries.append(
                {
                    "path": rel,
                    "available": False,
                    "reason": f"unreadable:{stat_path}",
                    "included_in_aggregate": False,
                    "memory_stat_readable": False,
                    "missing_required_fields": list(REQUIRED_CGROUP_V2_FIELDS),
                    "complete_required_fields": False,
                }
            )
            continue

        parsed: Dict[str, Optional[int]] = {k: None for k in stat_keys}
        if stat_text is not None:
            for line in stat_text.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] in parsed:
                    try:
                        parsed[parts[0]] = int(parts[1])
                    except ValueError:
                        pass

        mem_current: Optional[int] = None
        if curr_text is not None:
            try:
                mem_current = int(curr_text.strip())
            except ValueError:
                pass

        working_set: Optional[int] = None
        if mem_current is not None and parsed["inactive_file"] is not None:
            working_set = max(0, mem_current - parsed["inactive_file"])
        elif mem_current is not None:
            working_set = mem_current

        entry: Dict[str, Any] = {
            "path": rel,
            "available": True,
            "reason": None if stat_text is not None else f"unreadable:{stat_path}",
            "included_in_aggregate": True,
            "memory_stat_readable": stat_text is not None,
            "memory_current_bytes": mem_current,
            "working_set_bytes": working_set,
            "anon_bytes": parsed["anon"],
            "file_bytes": parsed["file"],
            "shmem_bytes": parsed["shmem"],
            "slab_unreclaimable_bytes": parsed["slab_unreclaimable"],
            "slab_reclaimable_bytes": parsed["slab_reclaimable"],
            "sock_bytes": parsed["sock"],
            "pagetables_bytes": parsed["pagetables"],
            "kernel_bytes": parsed["kernel"],
            "kernel_stack_bytes": parsed["kernel_stack"],
            "inactive_file_bytes": parsed["inactive_file"],
            "active_file_bytes": parsed["active_file"],
        }
        missing_req = [f for f in REQUIRED_CGROUP_V2_FIELDS if entry.get(f) is None]
        entry["missing_required_fields"] = missing_req
        entry["complete_required_fields"] = (stat_text is not None) and (len(missing_req) == 0)
        entries.append(entry)

    all_paths = [e["path"] for e in entries]
    top_level_entries = [
        e for e in entries if not any(_is_descendant_cgroup(e["path"], other) for other in all_paths)
    ]
    incomplete_cgroups = [
        e["path"] for e in top_level_entries if not e.get("complete_required_fields")
    ]
    cgroup_coverage_complete = len(top_level_entries) > 0 and len(incomplete_cgroups) == 0

    avail = [e for e in entries if e["available"]]
    if not avail:
        return (
            {
                "available": False,
                "reason": "no_readable_cgroup_v2_memory_stat",
                "cgroup_count": 0,
                "target_cgroup_count": len(top_level_entries),
                "cgroup_coverage_complete": False,
                "incomplete_cgroups": incomplete_cgroups,
                "memory_current_bytes": None,
                "working_set_bytes": None,
                "anon_bytes": None,
                "file_bytes": None,
                "shmem_bytes": None,
                "slab_unreclaimable_bytes": None,
                "slab_reclaimable_bytes": None,
                "sock_bytes": None,
                "pagetables_bytes": None,
                "kernel_bytes": None,
                "kernel_stack_bytes": None,
            },
            entries,
        )

    # Exclude descendants when an ancestor cgroup is also present (cgroup v2 is hierarchical)
    avail_paths = [e["path"] for e in avail]
    for e in avail:
        if any(_is_descendant_cgroup(e["path"], other) for other in avail_paths):
            e["included_in_aggregate"] = False

    agg_entries = [e for e in avail if e["included_in_aggregate"]]

    def _sum_field(field: str) -> Optional[int]:
        vals = [e[field] for e in agg_entries if e.get(field) is not None]
        return sum(vals) if vals else None

    summary = {
        "available": True,
        "reason": (
            None
            if cgroup_coverage_complete
            else f"incomplete_cgroup_v2_coverage:{','.join(incomplete_cgroups)}"
        ),
        "cgroup_count": len(agg_entries),
        "target_cgroup_count": len(top_level_entries),
        "cgroup_coverage_complete": cgroup_coverage_complete,
        "incomplete_cgroups": incomplete_cgroups,
        "memory_current_bytes": _sum_field("memory_current_bytes"),
        "working_set_bytes": _sum_field("working_set_bytes"),
        "anon_bytes": _sum_field("anon_bytes"),
        "file_bytes": _sum_field("file_bytes"),
        "shmem_bytes": _sum_field("shmem_bytes"),
        "slab_unreclaimable_bytes": _sum_field("slab_unreclaimable_bytes"),
        "slab_reclaimable_bytes": _sum_field("slab_reclaimable_bytes"),
        "sock_bytes": _sum_field("sock_bytes"),
        "pagetables_bytes": _sum_field("pagetables_bytes"),
        "kernel_bytes": _sum_field("kernel_bytes"),
        "kernel_stack_bytes": _sum_field("kernel_stack_bytes"),
    }
    return summary, entries


# ---------------------------------------------------------------------------
# Optional Probes: bpftool, kubectl, binary version, HTTP /metrics & probe
# ---------------------------------------------------------------------------


def probe_bpftool(bpftool_bin: str = "bpftool", timeout: float = 5.0) -> Dict[str, Any]:
    """Capture kernel networking eBPF map RAM via `bpftool -j map show`."""
    exe = shutil.which(bpftool_bin)
    if not exe:
        return {
            "available": False,
            "reason": f"{bpftool_bin} not found in PATH",
            "map_count": None,
            "total_memlock_bytes": None,
            "exact_memlock_bytes": None,
            "estimated_bytes": None,
            "memlock_complete": False,
            "memlock_missing_maps": 0,
            "maps": [],
        }
    try:
        res = subprocess.run(
            [exe, "-j", "map", "show"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "available": False,
            "reason": f"bpftool_exec_failed:{exc}",
            "map_count": None,
            "total_memlock_bytes": None,
            "exact_memlock_bytes": None,
            "estimated_bytes": None,
            "memlock_complete": False,
            "memlock_missing_maps": 0,
            "maps": [],
        }

    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip().splitlines()
        msg = err[0] if err else f"exit_code_{res.returncode}"
        return {
            "available": False,
            "reason": f"bpftool_error:{msg}",
            "map_count": None,
            "total_memlock_bytes": None,
            "exact_memlock_bytes": None,
            "estimated_bytes": None,
            "memlock_complete": False,
            "memlock_missing_maps": 0,
            "maps": [],
        }

    try:
        raw_maps = json.loads(res.stdout or "[]")
        if not isinstance(raw_maps, list):
            raise ValueError("bpftool JSON output is not a list")
    except Exception as exc:
        return {
            "available": False,
            "reason": f"bpftool_json_parse_failed:{exc}",
            "map_count": None,
            "total_memlock_bytes": None,
            "exact_memlock_bytes": None,
            "estimated_bytes": None,
            "memlock_complete": False,
            "memlock_missing_maps": 0,
            "maps": [],
        }

    total_memlock_exact = 0
    effective_total = 0
    memlock_missing_maps = 0
    total_est = 0
    summaries: List[Dict[str, Any]] = []
    for m in raw_maps:
        if not isinstance(m, dict):
            continue
        ml_raw = m.get("bytes_memlock")
        ml_val: Optional[int] = None
        if ml_raw is not None and not isinstance(ml_raw, bool):
            try:
                ml_val = int(ml_raw)
            except (TypeError, ValueError):
                ml_val = None
        k_sz = max(0, safe_int(m.get("bytes_key"), 0))
        v_sz = max(0, safe_int(m.get("bytes_value"), 0))
        max_e = max(0, safe_int(m.get("max_entries"), 0))
        est = (k_sz + v_sz) * max_e
        total_est += est
        if ml_val is not None:
            ml_clean = max(0, ml_val)
            total_memlock_exact += ml_clean
            effective_total += ml_clean
        else:
            memlock_missing_maps += 1
            effective_total += est
        summaries.append(
            {
                "id": m.get("id"),
                "name": m.get("name"),
                "type": m.get("type"),
                "bytes_memlock": ml_val,
                "estimated_bytes": est,
                "max_entries": max_e,
            }
        )

    memlock_complete = memlock_missing_maps == 0
    summaries.sort(key=lambda x: (x["bytes_memlock"] or x["estimated_bytes"] or 0), reverse=True)
    return {
        "available": True,
        "reason": None if memlock_complete else f"memlock_missing_for_{memlock_missing_maps}_maps",
        "map_count": len(summaries),
        "total_memlock_bytes": effective_total,
        "exact_memlock_bytes": total_memlock_exact,
        "estimated_bytes": total_est,
        "memlock_complete": memlock_complete,
        "memlock_missing_maps": memlock_missing_maps,
        "maps": summaries[:32],
    }


def _kubectl_running_pods(
    base_cmd: Sequence[str], node_name: Optional[str], timeout: float
) -> Tuple[Optional[int], Optional[str], List[str]]:
    """Running pod count (node-scoped when `node_name` is valid). Returns (count, clean node name, reasons)."""
    reasons: List[str] = []
    running_pods: Optional[int] = None
    field_sel = "status.phase=Running"
    clean_node_name: Optional[str] = None
    if node_name:
        if any(ch.isspace() or ch in ",=" or ord(ch) < 32 for ch in node_name):
            reasons.append("invalid_node_name")
        else:
            clean_node_name = node_name
            field_sel += f",spec.nodeName={clean_node_name}"
    if not node_name or clean_node_name is not None:
        try:
            pres = subprocess.run(
                list(base_cmd) + ["get", "pods", "-A", f"--field-selector={field_sel}", "-o", "json"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if pres.returncode == 0 and pres.stdout.strip():
                pdoc = json.loads(pres.stdout)
                items = pdoc.get("items")
                if isinstance(items, list):
                    running_pods = len(items)
            else:
                reasons.append("kubectl_get_pods_failed")
        except Exception as exc:
            reasons.append(f"kubectl_pods_error:{type(exc).__name__}")
    return running_pods, clean_node_name, reasons


def probe_kubectl_node_pods(
    kubeconfig: Optional[str],
    node_name: Optional[str],
    enabled: bool = True,
    timeout: float = 4.0,
    kubectl_bin: str = "kubectl",
) -> Dict[str, Any]:
    """Per-interval node-scoped running pod count (Astra R4 P1-5).

    Continuous captures refresh this on EVERY snapshot so the per-pod denominator is paired with the
    memory observed in the same interval (a startup-only count goes stale when pods leave mid-run).
    """
    if not enabled or not node_name:
        return {"running_pods": None, "node_scoped": False, "reason": "disabled_or_unscoped"}
    exe = shutil.which(kubectl_bin)
    if not exe:
        return {"running_pods": None, "node_scoped": False, "reason": f"{kubectl_bin} not found in PATH"}
    base_cmd = [exe] + (["--kubeconfig", kubeconfig] if kubeconfig else [])
    running_pods, clean_node_name, reasons = _kubectl_running_pods(base_cmd, node_name, timeout)
    return {
        "running_pods": running_pods if clean_node_name else None,
        "node_scoped": bool(clean_node_name),
        "reason": "; ".join(reasons) or None,
    }


def probe_kubectl_metadata(
    kubeconfig: Optional[str] = None,
    node_name: Optional[str] = None,
    enabled: bool = True,
    timeout: float = 4.0,
    kubectl_bin: str = "kubectl",
) -> Dict[str, Any]:
    """Read-only kubectl probe for server version & running pod count (never mutates)."""
    if not enabled:
        return {
            "available": False,
            "reason": "disabled_by_flag",
            "server_version": None,
            "running_pods": None,
            "running_pods_scope": None,
            "node_scoped": bool(node_name),
        }
    exe = shutil.which(kubectl_bin)
    if not exe:
        return {
            "available": False,
            "reason": f"{kubectl_bin} not found in PATH",
            "server_version": None,
            "running_pods": None,
            "running_pods_scope": None,
            "node_scoped": bool(node_name),
        }
    base_cmd = [exe]
    if kubeconfig:
        base_cmd.extend(["--kubeconfig", kubeconfig])

    server_version: Optional[str] = None
    running_pods: Optional[int] = None
    reasons: List[str] = []

    try:
        vres = subprocess.run(
            base_cmd + ["version", "-o", "json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if vres.returncode == 0 and vres.stdout.strip():
            vdoc = json.loads(vres.stdout)
            sv = vdoc.get("serverVersion") or {}
            server_version = sv.get("gitVersion") or None
        else:
            reasons.append("kubectl_version_failed")
    except Exception as exc:
        reasons.append(f"kubectl_version_error:{type(exc).__name__}")

    running_pods, clean_node_name, pod_reasons = _kubectl_running_pods(base_cmd, node_name, timeout)
    reasons.extend(pod_reasons)

    avail = server_version is not None or running_pods is not None
    scope = (
        ("node" if clean_node_name else "cluster")
        if running_pods is not None
        else None
    )
    return {
        "available": avail,
        "reason": None if avail else ("; ".join(reasons) or "kubectl_unavailable"),
        "server_version": server_version,
        "running_pods": running_pods,
        "running_pods_scope": scope,
        "node_scoped": bool(clean_node_name),
    }


def probe_binary_version(detected_target: str) -> Optional[str]:
    """Read-only `<binary> --version` check for known k3s/rustkube binaries."""
    candidates = (
        ["k3s"]
        if detected_target == "k3s"
        else ["rustkube"]
        if detected_target == "rustkube"
        else []
    )
    for name in candidates:
        exe = shutil.which(name)
        if not exe:
            continue
        try:
            res = subprocess.run(
                [exe, "--version"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            if res.returncode == 0:
                first = (res.stdout or res.stderr or "").strip().splitlines()
                if first:
                    return first[0].strip()
        except Exception:
            continue
    return None


def _build_ssl_context(
    cacert: Optional[str],
    cert: Optional[str],
    key: Optional[str],
    insecure: bool,
) -> ssl.SSLContext:
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif cacert:
        ctx = ssl.create_default_context(cafile=cacert)
    else:
        ctx = ssl.create_default_context()
    if cert:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


class _RefuseRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow HTTP redirects on scrapes/probes (Astra R4 P1-6).

    Every sample is attributed to the configured (validated, local) URL; following a 3xx to another
    host would silently attribute remote measurements to this node and re-send the bearer token.
    """

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        try:
            fp.close()
        except Exception:
            pass
        raise urllib.error.HTTPError(req.full_url, code, f"redirect_refused:{code}", headers, None)


def _no_redirect_opener(ssl_ctx: ssl.SSLContext) -> urllib.request.OpenerDirector:
    """urllib opener that refuses redirects and ignores *_proxy environment variables (no indirection)."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl_ctx),
        _RefuseRedirectHandler(),
    )


def scrape_metrics_endpoints(
    urls: Sequence[str],
    token: Optional[str] = None,
    cacert: Optional[str] = None,
    cert: Optional[str] = None,
    key: Optional[str] = None,
    insecure: bool = False,
    timeout: float = 5.0,
) -> Tuple[Dict[str, List[PromSample]], List[Dict[str, Any]]]:
    """Scrape and merge Prometheus /metrics from one or more URLs."""
    merged: Dict[str, List[PromSample]] = {}
    statuses: List[Dict[str, Any]] = []
    if not urls:
        return merged, statuses

    try:
        ssl_ctx = _build_ssl_context(cacert, cert, key, insecure)
    except Exception as exc:
        err_msg = sanitize_error_text(f"ssl_context_error:{exc}")
        for url in urls:
            statuses.append(
                {
                    "url": sanitize_url(url),
                    "ok": False,
                    "status": None,
                    "scrape_ms": 0.0,
                    "metric_families": 0,
                    "error": err_msg,
                }
            )
        return merged, statuses

    headers = {"Accept": "text/plain; version=0.0.4; charset=utf-8"}
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    opener = _no_redirect_opener(ssl_ctx)

    seen_clean_counts: Dict[str, int] = {}
    for url in urls:
        clean_url = sanitize_url(url) or ""
        occ = seen_clean_counts.get(clean_url, 0)
        seen_clean_counts[clean_url] = occ + 1
        source_key = clean_url if occ == 0 else f"{clean_url}#{occ}"
        uerr = validate_http_url(url)
        if uerr is not None:
            statuses.append(
                {
                    "url": clean_url,
                    "source_key": source_key,
                    "ok": False,
                    "status": None,
                    "scrape_ms": 0.0,
                    "metric_families": 0,
                    "error": f"invalid_url:{uerr}",
                }
            )
            continue
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                parsed = parse_prometheus_text(body, source=source_key)
                for k, v in parsed.items():
                    merged.setdefault(k, []).extend(v)
                statuses.append(
                    {
                        "url": clean_url,
                        "source_key": source_key,
                        "ok": True,
                        "status": getattr(resp, "status", 200),
                        "scrape_ms": round(elapsed_ms, 2),
                        "metric_families": len(parsed),
                        "error": None,
                    }
                )
        except Exception as exc:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            statuses.append(
                {
                    "url": clean_url,
                    "source_key": source_key,
                    "ok": False,
                    "status": getattr(exc, "code", None),
                    "scrape_ms": round(elapsed_ms, 2),
                    "metric_families": 0,
                    "error": sanitize_error_text(str(exc), raw_url=url),
                }
            )
    return merged, statuses


def run_synthetic_probe(
    url: Optional[str],
    count: int = 5,
    token: Optional[str] = None,
    cacert: Optional[str] = None,
    cert: Optional[str] = None,
    key: Optional[str] = None,
    insecure: bool = False,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Run N lightweight HTTP GET latency probes against an API endpoint."""
    if not url:
        return {
            "available": False,
            "reason": "no --probe-url configured",
            "url": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "samples": 0,
            "errors": 0,
        }
    clean_url = sanitize_url(url)
    uerr = validate_http_url(url)
    if uerr is not None:
        return {
            "available": False,
            "reason": f"invalid_url:{uerr}",
            "url": clean_url,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "samples": 0,
            "errors": max(1, count),
        }
    try:
        ssl_ctx = _build_ssl_context(cacert, cert, key, insecure)
    except Exception as exc:
        return {
            "available": False,
            "reason": sanitize_error_text(f"ssl_context_error:{exc}", raw_url=url),
            "url": clean_url,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "samples": 0,
            "errors": max(1, count),
        }
    headers: Dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"

    latencies_ms: List[float] = []
    errors = 0
    redirect_refusals: List[str] = []
    opener = _no_redirect_opener(ssl_ctx)
    for _ in range(max(1, count)):
        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with opener.open(req, timeout=timeout) as resp:
                resp.read()
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if getattr(resp, "status", 200) >= 500:
                    errors += 1
                else:
                    latencies_ms.append(dt_ms)
        except Exception as exc:
            if isinstance(exc, urllib.error.HTTPError):
                if str(getattr(exc, "msg", "") or "").startswith("redirect_refused:"):
                    redirect_refusals.append(f"redirect_refused:{exc.code}")
                exc.close()
            errors += 1

    if not latencies_ms:
        # Keep the diagnostic (Astra R5): a refused 3xx is reported as `redirect_refused:<code>`, never
        # collapsed into the generic all-probes-failed summary (the redirect target is never recorded).
        return {
            "available": False,
            "reason": (
                f"{redirect_refusals[0]} ({len(redirect_refusals)}/{max(1, count)} probes)"
                if redirect_refusals
                else f"all_{count}_probes_failed"
            ),
            "url": clean_url,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "samples": 0,
            "errors": errors,
        }
    st = StreamingStats()
    for x in latencies_ms:
        st.add(x)
    return {
        "available": True,
        "reason": None,
        "url": clean_url,
        "p50_ms": round_opt(st.quantile(0.50), 3),
        "p95_ms": round_opt(st.quantile(0.95), 3),
        "p99_ms": round_opt(st.quantile(0.99), 3),
        "samples": len(latencies_ms),
        "errors": errors,
    }


def probe_sched_yield_perf(pids: Sequence[int], duration_sec: float = 1.0) -> Tuple[Optional[int], Optional[str]]:
    """Opt-in active sched_yield tracepoint counter using `perf stat`."""
    if not pids:
        return None, "no_target_pids"
    exe = shutil.which("perf")
    if not exe:
        return None, "perf not found in PATH"
    pid_csv = ",".join(str(p) for p in pids[:64])
    try:
        res = subprocess.run(
            [
                exe,
                "stat",
                "-x,",
                "-e",
                "syscalls:sys_enter_sched_yield",
                "-p",
                pid_csv,
                "--",
                "sleep",
                f"{max(0.2, duration_sec):.2f}",
            ],
            capture_output=True,
            text=True,
            timeout=max(5.0, duration_sec + 4.0),
            check=False,
        )
    except Exception as exc:
        return None, f"perf_exec_failed:{exc}"

    if res.returncode != 0:
        err = (res.stderr or "").strip().splitlines()
        return None, f"perf_error:{err[0] if err else res.returncode}"

    for line in (res.stderr or "").splitlines():
        parts = line.split(",")
        if len(parts) >= 3 and "sched_yield" in parts[2]:
            val_str = parts[0].strip()
            if val_str.isdigit():
                return int(val_str), None
            return None, f"perf_uncounted:{val_str}"
    return None, "perf_event_missing"


# ---------------------------------------------------------------------------
# Prometheus Metric Extraction (K3s + RustKube Canonical Names)
# ---------------------------------------------------------------------------


def _sum_metric(parsed: Dict[str, List[PromSample]], names: Sequence[str], predicate: Any = None) -> Tuple[Optional[float], Optional[str]]:
    for name in names:
        samples = parsed.get(name)
        if not samples:
            continue
        matched = [s.value for s in samples if predicate is None or predicate(s.labels)]
        if matched:
            return sum(matched), name
    return None, None


CRI_INVENTORY_OPS = frozenset(
    {
        "list_podsandbox",
        "list_containers",
        "podsandbox_status",
        "container_status",
        "list_sandbox",
        "list_container",
    }
)


_NODE_LABEL_KEYS = (
    "node",
    "node_name",
    "nodename",
    "kubernetes_io_hostname",
    "hostname",
    "host",
    "instance",
)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "0.0.0.0"})


def _normalize_host_token(val: Optional[str]) -> str:
    if not val:
        return ""
    s = val.strip().lower()
    if not s:
        return ""
    if s.startswith("["):
        end = s.find("]")
        if end > 1:
            return s[1:end]
    # Strip trailing :port on host:port or ipv4:port (not raw ipv6 with multiple colons)
    if s.count(":") == 1:
        host, maybe_port = s.rsplit(":", 1)
        if maybe_port.isdigit():
            return host
    return s


def _expand_local_node_names(local_node_names: Optional[Sequence[str]]) -> Set[str]:
    out: Set[str] = set()
    if not local_node_names:
        return out
    for raw in local_node_names:
        tok = _normalize_host_token(raw)
        if not tok:
            continue
        out.add(tok)
        if "." in tok and not all(part.isdigit() for part in tok.split(".")):
            out.add(tok.split(".", 1)[0])
    return out


def _is_local_host(host: str, local_set: Set[str]) -> bool:
    h = _normalize_host_token(host)
    if not h:
        return False
    if h in _LOOPBACK_HOSTS:
        return True
    if h in local_set:
        return True
    if "." in h and not all(part.isdigit() for part in h.split(".")):
        if h.split(".", 1)[0] in local_set:
            return True
    return False


def _source_url_host(source: str) -> Optional[str]:
    if not source:
        return None
    base = source.split("#", 1)[0]
    try:
        parts = urllib.parse.urlsplit(base)
    except ValueError:
        return None
    if (parts.scheme or "").lower() in ALLOWED_URL_SCHEMES and parts.hostname and parts.hostname.strip("."):
        return parts.hostname.lower()
    return None


def _sample_node_label(sample: PromSample) -> Optional[str]:
    for key in _NODE_LABEL_KEYS:
        val = sample.labels.get(key)
        if val:
            tok = _normalize_host_token(val)
            if tok:
                return tok
    return None


def _extract_local_running_pods(
    parsed: Dict[str, List[PromSample]],
    local_node_names: Optional[Sequence[str]] = None,
) -> Tuple[Optional[float], Optional[str]]:
    """Extract node-local kubelet_running_pods gauge, never summing remote nodes."""
    samples: Optional[List[PromSample]] = None
    for name in ("kubelet_running_pods", "rk_kubelet_running_pods"):
        cand = parsed.get(name)
        if cand:
            samples = cand
            break
    if not samples:
        return None, None

    explicit_local = _expand_local_node_names(local_node_names)
    effective_local = set(explicit_local)
    if not effective_local:
        try:
            effective_local = _expand_local_node_names([socket.gethostname()])
        except OSError:
            effective_local = set()

    labeled = [(s, _sample_node_label(s)) for s in samples]
    node_labels_present = [lbl for _, lbl in labeled if lbl is not None]

    if node_labels_present:
        distinct_nodes = set(node_labels_present)
        if not explicit_local and len(distinct_nodes) > 1:
            return None, "multi_node_ambiguous"
        matched: List[PromSample] = []
        matched_nodes: Set[str] = set()
        matched_sources: Set[str] = set()
        for s, lbl in labeled:
            if lbl is None:
                continue
            if not _is_local_host(lbl, effective_local):
                continue
            src_host = _source_url_host(s.source)
            if src_host is None:
                continue
            if lbl in _LOOPBACK_HOSTS and not _is_local_host(src_host, effective_local):
                continue
            matched.append(s)
            matched_nodes.add(lbl)
            matched_sources.add(s.source)
        if not matched:
            return None, "remote_node_label_mismatch"
        if len(matched_sources) > 1 or len(matched_nodes) > 1:
            return None, "multi_endpoint_ambiguous"
        return sum(s.value for s in matched), None

    # No node-identifying label on any sample: verify endpoint locality and uniqueness.
    by_source: Dict[str, List[PromSample]] = {}
    for s in samples:
        by_source.setdefault(s.source, []).append(s)

    if len(by_source) > 1:
        local_sources = [
            src
            for src in by_source
            if (_source_url_host(src) is not None and _is_local_host(_source_url_host(src) or "", effective_local))
        ]
        if len(local_sources) == 1:
            return sum(s.value for s in by_source[local_sources[0]]), None
        return None, "multi_endpoint_ambiguous"

    only_src = next(iter(by_source))
    src_host = _source_url_host(only_src)
    if src_host is None:
        return None, "unverified_metrics_endpoint"
    if not _is_local_host(src_host, effective_local):
        return None, "remote_metrics_endpoint"
    return sum(s.value for s in by_source[only_src]), None


def extract_raw_metrics(
    parsed: Dict[str, List[PromSample]],
    ok_endpoints: Optional[Set[str]] = None,
    local_node_names: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Extract raw cumulative counters/histograms/gauges and per-series maps from parsed Prometheus text."""
    # API request duration histograms (excluding long-lived WATCH streams per K8s SLOs)
    api_samples = parsed.get("apiserver_request_duration_seconds_bucket", [])
    api_all_pred = lambda lbl: lbl.get("verb", "").upper() != "WATCH"
    api_write_pred = lambda lbl: lbl.get("verb", "").upper() in WRITE_VERBS
    api_read_pred = lambda lbl: lbl.get("verb", "").upper() in READ_VERBS

    api_all = aggregate_histogram_buckets(api_samples, api_all_pred)
    api_writes = aggregate_histogram_buckets(api_samples, api_write_pred)
    api_reads = aggregate_histogram_buckets(api_samples, api_read_pred)

    api_all_series = extract_histogram_series(api_samples, api_all_pred)
    api_writes_series = extract_histogram_series(api_samples, api_write_pred)
    api_reads_series = extract_histogram_series(api_samples, api_read_pred)

    api_5xx_series, _ = extract_counter_series(
        parsed,
        ("apiserver_request_total",),
        lambda lbl: str(lbl.get("code", "")).startswith("5"),
    )
    api_5xx = sum(api_5xx_series.values()) if api_5xx_series else None

    # etcd / storage request duration (canonical etcd_request_duration_seconds first, then rk_store)
    etcd_metric_name: Optional[str] = None
    etcd_buckets: Dict[float, float] = {}
    etcd_series: Dict[SeriesKey, Dict[float, float]] = {}
    for cand in (
        "etcd_request_duration_seconds_bucket",
        "rk_store_request_duration_seconds_bucket",
    ):
        if cand in parsed:
            etcd_metric_name = cand[: -len("_bucket")]
            etcd_buckets = aggregate_histogram_buckets(parsed[cand])
            etcd_series = extract_histogram_series(parsed[cand])
            break

    wal_buckets: Dict[float, float] = {}
    wal_series: Dict[SeriesKey, Dict[float, float]] = {}
    for cand in (
        "etcd_disk_wal_fsync_duration_seconds_bucket",
        "rk_store_wal_fsync_duration_seconds_bucket",
    ):
        if cand in parsed:
            wal_buckets = aggregate_histogram_buckets(parsed[cand])
            wal_series = extract_histogram_series(parsed[cand])
            break

    # PLEG relist metrics & CRI inventory RPC counters
    pleg_buckets: Dict[float, float] = {}
    pleg_series: Dict[SeriesKey, Dict[float, float]] = {}
    if "kubelet_pleg_relist_duration_seconds_bucket" in parsed:
        pleg_buckets = aggregate_histogram_buckets(
            parsed["kubelet_pleg_relist_duration_seconds_bucket"]
        )
        pleg_series = extract_histogram_series(
            parsed["kubelet_pleg_relist_duration_seconds_bucket"]
        )

    pleg_count_series, pleg_metric_name = extract_counter_series(
        parsed,
        (
            "kubelet_pleg_relist_duration_seconds_count",
            "kubelet_pleg_relist_interval_seconds_count",
            "rk_kubelet_pleg_relist_total",
            "rk_kubelet_pleg_events_total",
        ),
    )
    pleg_count = sum(pleg_count_series.values()) if pleg_count_series else None

    cri_inventory_series, cri_inventory_metric_name = extract_counter_series(
        parsed,
        ("kubelet_runtime_operations_total", "rk_runtime_operations_total"),
        lambda lbl: (lbl.get("operation_type") or lbl.get("operation") or "").lower()
        in CRI_INVENTORY_OPS,
    )
    cri_inventory_count = sum(cri_inventory_series.values()) if cri_inventory_series else None

    # Allocation churn: Go runtime OR RustKube allocator metrics
    go_alloc_series, _ = extract_counter_series(parsed, ("go_memstats_alloc_bytes_total",))
    go_alloc_total = sum(go_alloc_series.values()) if go_alloc_series else None
    go_heap_inuse, _ = _sum_metric(parsed, ("go_memstats_heap_inuse_bytes",))
    go_heap_alloc, _ = _sum_metric(parsed, ("go_memstats_heap_alloc_bytes",))
    go_goroutines, _ = _sum_metric(parsed, ("go_goroutines",))
    go_gc_series, _ = extract_counter_series(parsed, ("go_gc_duration_seconds_count",))
    go_gc_count = sum(go_gc_series.values()) if go_gc_series else None

    rk_alloc_series, rk_alloc_name = extract_counter_series(
        parsed,
        (
            "rustkube_alloc_bytes_total",
            "rk_alloc_bytes_total",
            "process_alloc_bytes_total",
            "jemalloc_allocated_bytes_total",
            "mimalloc_allocated_bytes_total",
        ),
    )
    rk_alloc_total = sum(rk_alloc_series.values()) if rk_alloc_series else None
    rk_alloc_live, _ = _sum_metric(
        parsed,
        (
            "rustkube_alloc_live_bytes",
            "rk_alloc_live_bytes",
            "jemalloc_active_bytes",
            "mimalloc_active_bytes",
        ),
    )

    # Self-reported RustKube subsystem memory (rk-metrics: rustkube_memory_bytes{subsystem=...})
    rk_mem_samples = parsed.get("rustkube_memory_bytes", [])
    rk_memory_by_subsystem: Dict[str, int] = {}
    rk_memory_bytes_total: Optional[int] = None
    if rk_mem_samples:
        rk_memory_bytes_total = 0
        for s in rk_mem_samples:
            val_i = int(round(s.value))
            rk_memory_bytes_total += val_i
            subsys = (
                s.labels.get("subsystem")
                or s.labels.get("account")
                or s.labels.get("component")
                or "total"
            )
            rk_memory_by_subsystem[subsys] = rk_memory_by_subsystem.get(subsys, 0) + val_i

    # Pod count from kubelet metrics if present (strictly node-local; never sum remote nodes)
    running_pods_metric, running_pods_metric_rejected_reason = _extract_local_running_pods(
        parsed, local_node_names=local_node_names
    )

    # Optional sched_yield metric if exposed by RustKube
    sched_yield_series, _ = extract_counter_series(
        parsed, ("rk_sched_yield_total", "process_sched_yield_total")
    )
    sched_yield_metric = sum(sched_yield_series.values()) if sched_yield_series else None

    # Build info version from metrics if available
    metrics_version: Optional[str] = None
    for family in ("kubernetes_build_info", "rustkube_build_info", "k3s_build_info"):
        if family in parsed and parsed[family]:
            lbls = parsed[family][0].labels
            metrics_version = lbls.get("git_version") or lbls.get("gitVersion") or lbls.get("version")
            if metrics_version:
                break

    return {
        "ok_endpoints": set(ok_endpoints) if ok_endpoints is not None else None,
        "api_all_buckets": api_all,
        "api_writes_buckets": api_writes,
        "api_reads_buckets": api_reads,
        "api_all_series": api_all_series,
        "api_writes_series": api_writes_series,
        "api_reads_series": api_reads_series,
        "api_5xx_total": api_5xx,
        "api_5xx_series": api_5xx_series,
        "etcd_metric_name": etcd_metric_name,
        "etcd_buckets": etcd_buckets,
        "etcd_series": etcd_series,
        "wal_fsync_buckets": wal_buckets,
        "wal_fsync_series": wal_series,
        "pleg_metric_name": pleg_metric_name,
        "pleg_count": pleg_count,
        "pleg_count_series": pleg_count_series,
        "pleg_buckets": pleg_buckets,
        "pleg_series": pleg_series,
        "cri_inventory_metric_name": cri_inventory_metric_name,
        "cri_inventory_count": cri_inventory_count,
        "cri_inventory_series": cri_inventory_series,
        "go_alloc_total": go_alloc_total,
        "go_alloc_series": go_alloc_series,
        "go_heap_inuse": go_heap_inuse,
        "go_heap_alloc": go_heap_alloc,
        "go_goroutines": go_goroutines,
        "go_gc_count": go_gc_count,
        "go_gc_series": go_gc_series,
        "rk_alloc_total": rk_alloc_total,
        "rk_alloc_series": rk_alloc_series,
        "rk_alloc_name": rk_alloc_name,
        "rk_alloc_live": rk_alloc_live,
        "rk_memory_bytes_total": rk_memory_bytes_total,
        "rk_memory_by_subsystem": rk_memory_by_subsystem,
        "running_pods_metric": int(round(running_pods_metric)) if running_pods_metric is not None else None,
        "running_pods_metric_rejected_reason": running_pods_metric_rejected_reason,
        "sched_yield_metric": int(round(sched_yield_metric)) if sched_yield_metric is not None else None,
        "sched_yield_series": sched_yield_series,
        "metrics_version": metrics_version,
    }


# ---------------------------------------------------------------------------
# Sample Capture & Interval Delta Computation
# ---------------------------------------------------------------------------


def _counter_delta(prev: Optional[float], curr: Optional[float]) -> Optional[float]:
    if prev is None or curr is None:
        return None
    if curr < prev:
        # Counter reset across restart
        return max(0.0, curr)
    return curr - prev


def summarize_process_memory(processes: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    roles = ("control_plane", "runtime_daemon", "pod_shim", "dns", "aux_system", "other")
    by_role: Dict[str, Dict[str, Any]] = {}
    for role in roles:
        procs = [p for p in processes if p["role"] == role]
        by_role[role] = {
            "count": len(procs),
            "pss_bytes": sum((p["memory"].get("pss_bytes") or 0) for p in procs),
            "pss_anon_bytes": sum((p["memory"].get("pss_anon_bytes") or 0) for p in procs),
            "pss_file_bytes": sum((p["memory"].get("pss_file_bytes") or 0) for p in procs),
            "rss_bytes": sum((p["memory"].get("rss_bytes") or 0) for p in procs),
            "private_dirty_bytes": sum(
                (p["memory"].get("private_dirty_bytes") or 0) for p in procs
            ),
        }

    # Total plumbing includes control_plane + runtime_daemon + pod_shim + dns + aux_system + other
    total_pss = sum(v["pss_bytes"] for v in by_role.values())
    total_rss = sum(v["rss_bytes"] for v in by_role.values())
    total_anon = sum(v["pss_anon_bytes"] for v in by_role.values())
    total_file = sum(v["pss_file_bytes"] for v in by_role.values())
    total_priv_dirty = sum(v["private_dirty_bytes"] for v in by_role.values())

    # ADR-019 core plumbing excludes external stock DNS (coredns) and aux_system add-ons.
    # Integrated rk-dns is tracked separately (~76 MiB core / ~80.5 MiB with rk-dns).
    excl_dns_pss = total_pss - by_role["dns"]["pss_bytes"] - by_role["aux_system"]["pss_bytes"]
    excl_dns_rss = total_rss - by_role["dns"]["rss_bytes"] - by_role["aux_system"]["rss_bytes"]

    rk_dns_pss = sum(
        (p["memory"].get("pss_bytes") or 0)
        for p in processes
        if p["role"] == "dns"
        and (p.get("dns_kind") == "rk_dns" or p.get("comm") == "rk-dns")
    )
    external_dns_pss = max(0, by_role["dns"]["pss_bytes"] - rk_dns_pss)
    with_rk_dns_pss = excl_dns_pss + rk_dns_pss

    # ADR-019 core gate reliability: evaluate ONLY over processes included in the core gate
    # (excluding external stock CoreDNS and aux_system add-ons so their unreadable smaps_rollup
    # never fails RustKube's core PSS gate).
    core_procs = [p for p in processes if p.get("role") in CORE_GATE_ROLES]
    excluded_procs = [p for p in processes if p.get("role") not in CORE_GATE_ROLES]
    core_process_count = len(core_procs)
    smaps_rollup_processes = sum(
        1
        for p in core_procs
        if p.get("memory_source") == "smaps_rollup"
        and p["memory"].get("pss_bytes") is not None
    )
    pss_approximate_processes = sum(
        1 for p in core_procs if p.get("memory_source") == "status_fallback"
    )
    pss_missing_processes = sum(
        1
        for p in core_procs
        if p.get("memory_source") == "unavailable"
        or p["memory"].get("pss_bytes") is None
    )
    excluded_pss_approximate_processes = sum(
        1 for p in excluded_procs if p.get("memory_source") == "status_fallback"
    )
    excluded_pss_missing_processes = sum(
        1
        for p in excluded_procs
        if p.get("memory_source") == "unavailable"
        or p["memory"].get("pss_bytes") is None
    )

    return {
        "process_count": len(processes),
        "core_process_count": core_process_count,
        "smaps_rollup_processes": smaps_rollup_processes,
        "pss_approximate": pss_approximate_processes > 0,
        "pss_approximate_processes": pss_approximate_processes,
        "pss_missing_processes": pss_missing_processes,
        "excluded_pss_approximate_processes": excluded_pss_approximate_processes,
        "excluded_pss_missing_processes": excluded_pss_missing_processes,
        "total_plumbing_pss_bytes": total_pss,
        "total_plumbing_rss_bytes": total_rss,
        "total_plumbing_pss_anon_bytes": total_anon,
        "total_plumbing_pss_file_bytes": total_file,
        "total_plumbing_private_dirty_bytes": total_priv_dirty,
        "total_plumbing_excl_dns_pss_bytes": excl_dns_pss,
        "total_plumbing_excl_dns_rss_bytes": excl_dns_rss,
        "rk_dns_pss_bytes": rk_dns_pss,
        "external_dns_pss_bytes": external_dns_pss,
        "total_plumbing_with_rk_dns_pss_bytes": with_rk_dns_pss,
        "rustkube_memory_bytes": None,
        "rustkube_memory_by_subsystem": {},
        "by_role": by_role,
    }


def compute_shim_accounting(
    detected_target: str,
    mem_summary: Dict[str, Any],
    cli_pod_count: Optional[int],
    kubectl_pod_count: Optional[int],
    metrics_pod_count: Optional[int],
    kubectl_node_scoped: bool = False,
    pod_count_node_name: Optional[str] = None,
) -> Dict[str, Any]:
    shim = mem_summary["by_role"]["pod_shim"]
    rt = mem_summary["by_role"]["runtime_daemon"]
    shim_count = shim["count"]

    # Always prefer node-local pod counts for node-local shim PSS denominator;
    # NEVER divide node-local shim PSS by cluster-wide kubectl pod count.
    pod_count: Optional[int] = None
    pod_source: Optional[str] = None
    ignored_cluster_pods: Optional[int] = None
    if kubectl_pod_count is not None and not kubectl_node_scoped:
        ignored_cluster_pods = kubectl_pod_count

    if cli_pod_count is not None:
        pod_count = cli_pod_count
        pod_source = "cli_override"
    elif kubectl_pod_count is not None and kubectl_node_scoped:
        pod_count = kubectl_pod_count
        pod_source = "kubectl_node_scoped"
    elif metrics_pod_count is not None:
        pod_count = metrics_pod_count
        pod_source = "metrics_kubelet_running_pods"
    elif shim_count > 0:
        pod_count = shim_count
        pod_source = "shim_process_count"

    shim_pss = shim["pss_bytes"]
    shim_rss = shim["rss_bytes"]
    model = (
        "zero_shim"
        if (detected_target == "rustkube" and shim_count == 0 and shim_pss == 0 and shim_rss == 0)
        else "per_pod_shim"
    )

    per_pod_shim_pss: Optional[float]
    per_pod_shim_rss: Optional[float]
    if model == "zero_shim":
        per_pod_shim_pss = 0.0
        per_pod_shim_rss = 0.0
    elif pod_count and pod_count > 0:
        per_pod_shim_pss = round(shim_pss / pod_count, 2)
        per_pod_shim_rss = round(shim_rss / pod_count, 2)
    elif shim_count > 0:
        per_pod_shim_pss = round(shim_pss / shim_count, 2)
        per_pod_shim_rss = round(shim_rss / shim_count, 2)
    else:
        per_pod_shim_pss = 0.0 if (detected_target == "rustkube" and shim_pss == 0) else None
        per_pod_shim_rss = 0.0 if (detected_target == "rustkube" and shim_rss == 0) else None

    per_pod_rt_amortized = (
        round(rt["pss_bytes"] / pod_count, 2) if (pod_count and pod_count > 0) else None
    )

    return {
        "model": model,
        "pod_count": pod_count,
        "pod_count_source": pod_source,
        # `--node-name` that scoped the kubectl / kubelet_running_pods pod count (None = this host's
        # own hostname). Lets consumers prove a node-scoped pod count belongs to the measured host.
        "pod_count_node_name": pod_count_node_name,
        "ignored_cluster_pod_count": ignored_cluster_pods,
        "shim_process_count": shim_count,
        "shim_total_pss_bytes": shim["pss_bytes"],
        "shim_total_rss_bytes": shim["rss_bytes"],
        "shim_total_private_dirty_bytes": shim["private_dirty_bytes"],
        "per_pod_shim_pss_bytes": per_pod_shim_pss,
        "per_pod_shim_rss_bytes": per_pod_shim_rss,
        "runtime_daemon_process_count": rt["count"],
        "runtime_daemon_pss_bytes": rt["pss_bytes"],
        "runtime_daemon_rss_bytes": rt["rss_bytes"],
        "per_pod_runtime_amortized_pss_bytes": per_pod_rt_amortized,
    }


def compute_cpu_and_scheduling(
    prev_procs: Optional[Sequence[Dict[str, Any]]],
    curr_procs: Sequence[Dict[str, Any]],
    dt_sec: Optional[float],
    prev_metrics: Optional[Dict[str, Any]],
    curr_metrics: Dict[str, Any],
    perf_yield: Tuple[Optional[int], Optional[str]] = (None, None),
) -> Dict[str, Any]:
    clk_tck = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    total_threads = sum((p.get("threads") or 0) for p in curr_procs)
    fd_vals = [p["open_fds"] for p in curr_procs if p.get("open_fds") is not None]
    total_open_fds = sum(fd_vals) if fd_vals else None

    cpu_pct: Optional[float] = None
    vol_rate: Optional[float] = None
    nonvol_rate: Optional[float] = None
    wakeups_rate: Optional[float] = None
    wakeups_source: Optional[str] = None

    if prev_procs is not None and dt_sec and dt_sec > 0:
        prev_by_key = {(p["pid"], p["starttime_ticks"]): p for p in prev_procs}
        cpu_ticks_delta = 0
        vol_delta = 0
        nonvol_delta = 0
        wakeups_delta = 0
        have_switches = False
        have_nr_wakeups = False
        matched_any = False

        for p in curr_procs:
            key = (p["pid"], p["starttime_ticks"])
            prev = prev_by_key.get(key)
            if prev is None:
                continue
            matched_any = True
            du = max(0, p["utime_ticks"] - prev["utime_ticks"])
            ds = max(0, p["stime_ticks"] - prev["stime_ticks"])
            cpu_ticks_delta += du + ds
            c_vol = p["scheduling"].get("voluntary_ctxt_switches")
            p_vol = prev["scheduling"].get("voluntary_ctxt_switches")
            c_nv = p["scheduling"].get("nonvoluntary_ctxt_switches")
            p_nv = prev["scheduling"].get("nonvoluntary_ctxt_switches")
            c_wk = p["scheduling"].get("nr_wakeups")
            p_wk = prev["scheduling"].get("nr_wakeups")
            if c_vol is not None and p_vol is not None:
                have_switches = True
                vol_delta += max(0, c_vol - p_vol)
            if c_nv is not None and p_nv is not None:
                have_switches = True
                nonvol_delta += max(0, c_nv - p_nv)
            if c_wk is not None and p_wk is not None:
                have_nr_wakeups = True
                wakeups_delta += max(0, c_wk - p_wk)

        if matched_any:
            cpu_pct = round(((cpu_ticks_delta / clk_tck) / dt_sec) * 100.0, 4)
        if have_switches:
            vol_rate = round(vol_delta / dt_sec, 4)
            nonvol_rate = round(nonvol_delta / dt_sec, 4)
        if have_nr_wakeups:
            wakeups_rate = round(wakeups_delta / dt_sec, 4)
            wakeups_source = "proc_sched_nr_wakeups"
        elif have_switches:
            wakeups_rate = vol_rate
            wakeups_source = "voluntary_switches_proxy"

    # sched_yield resolution priority:
    # 1) /proc/<pid>/task/*/sched nr_yield
    # 2) Prometheus metric rk_sched_yield_total / process_sched_yield_total
    # 3) opt-in perf stat probe
    proc_yields = [
        p["scheduling"]["nr_yield"]
        for p in curr_procs
        if p["scheduling"].get("nr_yield") is not None
    ]
    sched_yield_count: Optional[int] = None
    sched_yield_rate: Optional[float] = None
    sched_yield_source: Optional[str] = None
    sched_yield_reason: Optional[str] = None

    if proc_yields:
        sched_yield_source = "proc_sched"
        if prev_procs is not None and dt_sec and dt_sec > 0:
            prev_by_key = {(p["pid"], p["starttime_ticks"]): p for p in prev_procs}
            delta_y = 0
            for p in curr_procs:
                cy = p["scheduling"].get("nr_yield")
                prev = prev_by_key.get((p["pid"], p["starttime_ticks"]))
                py = prev["scheduling"].get("nr_yield") if prev else None
                if cy is not None and py is not None:
                    delta_y += max(0, cy - py)
            sched_yield_count = delta_y
            sched_yield_rate = round(delta_y / dt_sec, 4)
        else:
            sched_yield_count = sum(proc_yields)
    elif curr_metrics.get("sched_yield_metric") is not None:
        sched_yield_source = "prometheus_metrics"
        cy = curr_metrics["sched_yield_metric"]
        if prev_metrics is not None and dt_sec and dt_sec > 0:
            if curr_metrics.get("sched_yield_series") is not None and prev_metrics.get("sched_yield_series") is not None:
                dy_f = diff_counter_series(
                    prev_metrics["sched_yield_series"],
                    curr_metrics["sched_yield_series"],
                    prev_metrics.get("ok_endpoints"),
                    curr_metrics.get("ok_endpoints"),
                )
            else:
                py = prev_metrics.get("sched_yield_metric")
                dy_f = _counter_delta(float(py), float(cy)) if py is not None else None
            if dy_f is not None:
                dy = int(round(dy_f))
                sched_yield_count = dy
                sched_yield_rate = round(dy / dt_sec, 4)
        else:
            sched_yield_count = cy
    elif perf_yield[0] is not None:
        sched_yield_source = "perf_stat"
        sched_yield_count = perf_yield[0]
        if dt_sec and dt_sec > 0:
            sched_yield_rate = round(perf_yield[0] / dt_sec, 4)
    else:
        sched_yield_reason = (
            perf_yield[1]
            or "kernel /proc/<pid>/sched does not expose nr_yield (enable CONFIG_SCHEDSTATS, expose rk_sched_yield_total, or pass --probe-sched-yield)"
        )

    return {
        "idle_cpu_percent_of_one_core": cpu_pct,
        "wakeups_per_sec": wakeups_rate,
        "wakeups_source": wakeups_source,
        "voluntary_ctxt_switches_per_sec": vol_rate,
        "nonvoluntary_ctxt_switches_per_sec": nonvol_rate,
        "sched_yield_count": sched_yield_count,
        "sched_yield_rate_per_sec": sched_yield_rate,
        "sched_yield_source": sched_yield_source,
        "sched_yield_reason": sched_yield_reason,
        "total_threads": total_threads,
        "total_open_fds": total_open_fds,
    }


def compute_latency_alloc_pleg(
    prev_raw: Optional[Dict[str, Any]],
    curr_raw: Dict[str, Any],
    prev_mem: Optional[Dict[str, Any]],
    curr_mem: Dict[str, Any],
    dt_sec: Optional[float],
    synthetic_probe: Dict[str, Any],
    metrics_configured: bool,
    metrics_errors: Sequence[str],
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    use_delta = prev_raw is not None and dt_sec is not None and dt_sec > 0
    window_label = "delta" if use_delta else "cumulative"
    no_metrics_reason = (
        "; ".join(metrics_errors)
        if metrics_errors
        else ("no --metrics-url configured" if not metrics_configured else "metric_not_present_in_scrape")
    )

    prev_ok = prev_raw.get("ok_endpoints") if prev_raw is not None else None
    curr_ok = curr_raw.get("ok_endpoints")
    # Detect endpoints that were unhealthy at T0 and recovered at T1 so we never replay
    # lifetime cumulative counters into an interval delta.
    recovered_endpoints = (
        bool(curr_ok - prev_ok)
        if (use_delta and prev_ok is not None and curr_ok is not None)
        else False
    )

    def _diff_hist(series_key: str, buckets_key: str) -> Dict[float, float]:
        if not use_delta:
            return curr_raw[buckets_key]
        assert prev_raw is not None
        if series_key in curr_raw and series_key in prev_raw:
            return diff_histogram_series(
                prev_raw[series_key],
                curr_raw[series_key],
                prev_ok,
                curr_ok,
            )
        return diff_histogram_buckets(prev_raw[buckets_key], curr_raw[buckets_key])

    def _diff_cnt(series_key: str, total_key: str) -> Optional[float]:
        if not use_delta:
            return curr_raw.get(total_key)
        assert prev_raw is not None
        if series_key in curr_raw and series_key in prev_raw:
            return diff_counter_series(
                prev_raw[series_key],
                curr_raw[series_key],
                prev_ok,
                curr_ok,
            )
        return _counter_delta(prev_raw.get(total_key), curr_raw.get(total_key))

    # --- API latency ---
    if curr_raw["api_all_buckets"]:
        b_all = _diff_hist("api_all_series", "api_all_buckets")
        b_writes = _diff_hist("api_writes_series", "api_writes_buckets")
        b_reads = _diff_hist("api_reads_series", "api_reads_buckets")
        api_window = window_label
        api_dt = dt_sec if use_delta else None
        if (
            use_delta
            and not recovered_endpoints
            and _histogram_total(b_all) <= 0.0
            and _histogram_total(curr_raw["api_all_buckets"]) > 0.0
        ):
            # No requests observed during short window: fall back to cumulative quantiles
            b_all = curr_raw["api_all_buckets"]
            b_writes = curr_raw["api_writes_buckets"]
            b_reads = curr_raw["api_reads_buckets"]
            api_window = "cumulative_fallback"
            api_dt = None

        err_5xx = _diff_cnt("api_5xx_series", "api_5xx_total")
        all_sum = summarize_histogram_ms(b_all, api_dt)
        writes_sum = summarize_histogram_ms(b_writes, api_dt)
        reads_sum = summarize_histogram_ms(b_reads, api_dt)
        if api_window == "cumulative_fallback":
            all_sum["rate_per_sec"] = 0.0
            writes_sum["rate_per_sec"] = 0.0
            reads_sum["rate_per_sec"] = 0.0
        api_lat = {
            "available": True,
            "reason": None,
            "window": api_window,
            "all": all_sum,
            "writes": writes_sum,
            "reads": reads_sum,
            "error_5xx_count": int(round(err_5xx)) if err_5xx is not None else None,
            "error_5xx_rate_per_sec": round_opt(err_5xx / dt_sec, 4)
            if (err_5xx is not None and use_delta and dt_sec)
            else None,
        }
    else:
        api_lat = {
            "available": False,
            "reason": no_metrics_reason,
            "window": window_label,
            "all": summarize_histogram_ms({}),
            "writes": summarize_histogram_ms({}),
            "reads": summarize_histogram_ms({}),
            "error_5xx_count": None,
            "error_5xx_rate_per_sec": None,
        }

    # --- etcd / store latency ---
    if curr_raw["etcd_buckets"]:
        b_etcd = _diff_hist("etcd_series", "etcd_buckets")
        b_wal = _diff_hist("wal_fsync_series", "wal_fsync_buckets")
        etcd_window = window_label
        etcd_dt = dt_sec if use_delta else None
        if (
            use_delta
            and not recovered_endpoints
            and _histogram_total(b_etcd) <= 0.0
            and _histogram_total(curr_raw["etcd_buckets"]) > 0.0
        ):
            b_etcd = curr_raw["etcd_buckets"]
            b_wal = curr_raw["wal_fsync_buckets"]
            etcd_window = "cumulative_fallback"
            etcd_dt = None
        es = summarize_histogram_ms(b_etcd, etcd_dt)
        if etcd_window == "cumulative_fallback":
            es["rate_per_sec"] = 0.0
        if use_delta and etcd_window != "cumulative_fallback":
            assert prev_raw is not None
            etcd_ops = etcd_op_buckets(prev_raw.get("etcd_series") or {}, curr_raw["etcd_series"], prev_ok, curr_ok)
        else:
            etcd_ops = etcd_op_buckets(None, curr_raw["etcd_series"])
        etcd_mut = etcd_mutations_summary(etcd_ops, etcd_dt, curr_raw["etcd_metric_name"], etcd_window)
        if etcd_window == "cumulative_fallback":
            etcd_mut["rate_per_sec"] = 0.0
        etcd_lat = {
            "available": True,
            "reason": None,
            "window": etcd_window,
            "metric_name": curr_raw["etcd_metric_name"],
            "p50_ms": es["p50_ms"],
            "p95_ms": es["p95_ms"],
            "p99_ms": es["p99_ms"],
            "count": es["count"],
            "rate_per_sec": es["rate_per_sec"],
            "wal_fsync": summarize_histogram_ms(b_wal, etcd_dt)
            if curr_raw["wal_fsync_buckets"]
            else None,
        }
    else:
        etcd_lat = {
            "available": False,
            "reason": no_metrics_reason,
            "window": window_label,
            "metric_name": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "count": None,
            "rate_per_sec": None,
            "wal_fsync": None,
        }
        etcd_mut = etcd_mutations_unavailable(no_metrics_reason, window_label)

    latency_obj = {
        "api": api_lat,
        "etcd": etcd_lat,
        "etcd_mutations": etcd_mut,
        "synthetic_probe": synthetic_probe,
    }

    # --- Alloc churn ---
    rss_delta_rate: Optional[float] = None
    pss_delta_rate: Optional[float] = None
    if prev_mem is not None and dt_sec and dt_sec > 0:
        rss_delta_rate = round(
            (curr_mem["total_plumbing_rss_bytes"] - prev_mem["total_plumbing_rss_bytes"]) / dt_sec,
            2,
        )
        pss_delta_rate = round(
            (curr_mem["total_plumbing_pss_bytes"] - prev_mem["total_plumbing_pss_bytes"]) / dt_sec,
            2,
        )

    rk_mem_total = curr_raw.get("rk_memory_bytes_total")
    rk_mem_subsys = dict(curr_raw.get("rk_memory_by_subsystem") or {})

    if curr_raw["go_alloc_total"] is not None:
        alloc_rate = None
        gc_rate = None
        if use_delta and dt_sec:
            da = _diff_cnt("go_alloc_series", "go_alloc_total")
            if da is not None:
                alloc_rate = round(da / dt_sec, 2)
            dg = _diff_cnt("go_gc_series", "go_gc_count")
            if dg is not None:
                gc_rate = round(dg / dt_sec, 4)
        alloc_obj = {
            "available": True,
            "reason": None if alloc_rate is not None else "single_instant_snapshot_no_rate_window",
            "source": "go_memstats",
            "alloc_bytes_per_sec": alloc_rate,
            "alloc_bytes_total": int(round(curr_raw["go_alloc_total"])),
            "heap_inuse_bytes": int(round(curr_raw["go_heap_inuse"]))
            if curr_raw["go_heap_inuse"] is not None
            else None,
            "heap_alloc_bytes": int(round(curr_raw["go_heap_alloc"]))
            if curr_raw["go_heap_alloc"] is not None
            else None,
            "goroutines": int(round(curr_raw["go_goroutines"]))
            if curr_raw["go_goroutines"] is not None
            else None,
            "gc_cycles_per_sec": gc_rate,
            "rss_delta_bytes_per_sec": rss_delta_rate,
            "pss_delta_bytes_per_sec": pss_delta_rate,
            "rustkube_memory_bytes": rk_mem_total,
            "rustkube_memory_by_subsystem": rk_mem_subsys,
        }
    elif curr_raw["rk_alloc_total"] is not None:
        alloc_rate = None
        if use_delta and dt_sec:
            da = _diff_cnt("rk_alloc_series", "rk_alloc_total")
            if da is not None:
                alloc_rate = round(da / dt_sec, 2)
        alloc_obj = {
            "available": True,
            "reason": None if alloc_rate is not None else "single_instant_snapshot_no_rate_window",
            "source": f"rustkube_metrics:{curr_raw['rk_alloc_name']}",
            "alloc_bytes_per_sec": alloc_rate,
            "alloc_bytes_total": int(round(curr_raw["rk_alloc_total"])),
            "heap_inuse_bytes": int(round(curr_raw["rk_alloc_live"]))
            if curr_raw["rk_alloc_live"] is not None
            else rk_mem_total,
            "heap_alloc_bytes": None,
            "goroutines": None,
            "gc_cycles_per_sec": 0.0,
            "rss_delta_bytes_per_sec": rss_delta_rate,
            "pss_delta_bytes_per_sec": pss_delta_rate,
            "rustkube_memory_bytes": rk_mem_total,
            "rustkube_memory_by_subsystem": rk_mem_subsys,
        }
    else:
        # Never report positive /proc RSS delta as allocation churn: RSS delta is resident
        # growth, not allocation rate, so keep alloc_bytes_per_sec=None and expose RSS/PSS
        # deltas strictly in their own diagnostic fields.
        alloc_obj = {
            "available": False,
            "reason": (
                "allocator_counter_absent_rss_delta_is_not_alloc_churn"
                if rss_delta_rate is not None
                else no_metrics_reason
            ),
            "source": "proc_rss_delta_only" if rss_delta_rate is not None else None,
            "alloc_bytes_per_sec": None,
            "alloc_bytes_total": None,
            "heap_inuse_bytes": rk_mem_total,
            "heap_alloc_bytes": None,
            "goroutines": None,
            "gc_cycles_per_sec": None,
            "rss_delta_bytes_per_sec": rss_delta_rate,
            "pss_delta_bytes_per_sec": pss_delta_rate,
            "rustkube_memory_bytes": rk_mem_total,
            "rustkube_memory_by_subsystem": rk_mem_subsys,
        }

    # --- PLEG RPC rate (clearly labeled: relist vs CRI inventory RPC) ---
    cri_rate: Optional[float] = None
    if curr_raw.get("cri_inventory_count") is not None and use_delta and dt_sec:
        dc = _diff_cnt("cri_inventory_series", "cri_inventory_count")
        if dc is not None:
            cri_rate = round(dc / dt_sec, 4)

    if curr_raw["pleg_count"] is not None:
        pleg_rate = None
        if use_delta and dt_sec:
            dp = _diff_cnt("pleg_count_series", "pleg_count")
            if dp is not None:
                pleg_rate = round(dp / dt_sec, 4)
        b_pleg = _diff_hist("pleg_series", "pleg_buckets") if curr_raw["pleg_buckets"] else {}
        ps = summarize_histogram_ms(b_pleg, dt_sec if use_delta else None) if b_pleg else {}
        pleg_mname = curr_raw["pleg_metric_name"]
        pleg_source = (
            "rustkube_event_pleg"
            if pleg_mname == "rk_kubelet_pleg_events_total"
            else "kubelet_pleg_relist"
        )
        pleg_obj = {
            "available": True,
            "reason": None if pleg_rate is not None else "single_instant_snapshot_no_rate_window",
            "source": pleg_source,
            "source_kind": "relist",
            "metric_name": pleg_mname,
            "relist_total": int(round(curr_raw["pleg_count"])),
            "relist_rate_per_sec": pleg_rate,
            "relist_p50_ms": ps.get("p50_ms"),
            "relist_p95_ms": ps.get("p95_ms"),
            "relist_p99_ms": ps.get("p99_ms"),
            "cri_inventory_rpc_rate_per_sec": cri_rate,
        }
    elif curr_raw.get("cri_inventory_count") is not None:
        pleg_obj = {
            "available": True,
            "reason": None if cri_rate is not None else "single_instant_snapshot_no_rate_window",
            "source": "cri_inventory_rpc",
            "source_kind": "cri_inventory_rpc",
            "metric_name": curr_raw.get("cri_inventory_metric_name"),
            "relist_total": int(round(curr_raw["cri_inventory_count"])),
            "relist_rate_per_sec": cri_rate,
            "relist_p50_ms": None,
            "relist_p95_ms": None,
            "relist_p99_ms": None,
            "cri_inventory_rpc_rate_per_sec": cri_rate,
        }
    else:
        pleg_obj = {
            "available": False,
            "reason": no_metrics_reason,
            "source": None,
            "source_kind": None,
            "metric_name": None,
            "relist_total": None,
            "relist_rate_per_sec": None,
            "relist_p50_ms": None,
            "relist_p95_ms": None,
            "relist_p99_ms": None,
            "cri_inventory_rpc_rate_per_sec": None,
        }

    return latency_obj, alloc_obj, pleg_obj


# ---------------------------------------------------------------------------
# ADR-019 / ADR-024 Budget Gate Evaluator
# ---------------------------------------------------------------------------

def _assess_core_pss_reliability(
    mem: Dict[str, Any],
    processes: Optional[Sequence[Dict[str, Any]]] = None,
) -> Tuple[bool, int, Optional[int], bool]:
    """Assess ADR-019 core PSS reliability from summary counters and stored process records.

    Returns (pss_approx, pss_missing, smaps_procs, pss_unreliable).
    Only inspects ADR-019 core gate processes (excluding dns/aux_system), and detects
    approximate/missing memory_source on older reports lacking summary provenance fields.
    """
    has_summary_provenance = (
        ("pss_approximate" in mem)
        or ("smaps_rollup_processes" in mem)
        or ("pss_missing_processes" in mem)
    )
    pss_approx = bool(mem.get("pss_approximate"))
    pss_missing = safe_int(mem.get("pss_missing_processes"), 0)
    smaps_procs: Optional[int] = (
        safe_int(mem.get("smaps_rollup_processes"), 0)
        if mem.get("smaps_rollup_processes") is not None
        else None
    )

    core_proc_records: List[Dict[str, Any]] = []
    if isinstance(processes, list):
        for p in processes:
            if not isinstance(p, dict):
                continue
            role = p.get("role")
            if role in ("dns", "aux_system"):
                continue
            core_proc_records.append(p)

    if core_proc_records:
        proc_approx = 0
        proc_missing = 0
        proc_smaps = 0
        for p in core_proc_records:
            msrc = p.get("memory_source")
            pmem = p.get("memory") if isinstance(p.get("memory"), dict) else {}
            has_pss = pmem.get("pss_bytes") is not None
            if msrc == "status_fallback":
                proc_approx += 1
            elif msrc == "smaps_rollup" and has_pss:
                proc_smaps += 1
            else:
                proc_missing += 1
        if proc_approx > 0:
            pss_approx = True
        pss_missing = max(pss_missing, proc_missing)
        if smaps_procs is None:
            smaps_procs = proc_smaps
        else:
            smaps_procs = min(smaps_procs, proc_smaps)

    provenance_unknown = (not has_summary_provenance) and (len(core_proc_records) == 0)
    pss_unreliable = (
        provenance_unknown
        or pss_approx
        or pss_missing > 0
        or (smaps_procs is not None and smaps_procs == 0)
    )
    return pss_approx, pss_missing, smaps_procs, pss_unreliable


def evaluate_budgets(report: Dict[str, Any], allow_skips: bool = False) -> Dict[str, Any]:
    """Evaluate ADR-019, ADR-024, overview.md & Track 10 efficiency budgets."""
    target = report.get("target") or {}
    detected = target.get("detected") or "unknown"
    node_count = max(1, int(target.get("node_count") or 1))
    node_role = target.get("node_role") or "single"
    s = report.get("summary") or {}
    mem = s.get("memory_process") or {}
    cg = s.get("memory_cgroup_v2") or {}
    shim = s.get("shim_accounting") or {}
    lat = s.get("latency") or {}
    alloc = s.get("alloc_churn") or {}
    pleg = s.get("pleg") or {}
    ebpf = s.get("ebpf_networking") or {}
    cpu = s.get("cpu_and_scheduling") or {}

    # Scale ADR-019 ceilings cleanly: 384 MiB for 3 nodes (128 MiB/node avg; user decision 2026-12-08)
    # ADR-019 targets: ~76 MiB core (29.0 leader + 2 * 23.5 followers) / ~80.5 MiB with rk-dns
    # (30.5 leader + 2 * 25.0 followers).
    plumbing_hard_mib = 128.0 * node_count
    if node_count >= 3 or node_role == "cluster":
        plumbing_core_target_mib = 76.0 * (node_count / 3.0)
        plumbing_with_rk_dns_target_mib = 80.5 * (node_count / 3.0)
        profile = "adr019_adr024_3node_ha"
    elif node_role == "leader":
        plumbing_core_target_mib = 29.0
        plumbing_with_rk_dns_target_mib = 30.5
        profile = "adr019_adr024_leader_node"
    elif node_role == "follower":
        plumbing_core_target_mib = 23.5
        plumbing_with_rk_dns_target_mib = 25.0
        profile = "adr019_adr024_follower_node"
    else:
        plumbing_core_target_mib = 29.0
        plumbing_with_rk_dns_target_mib = 30.5
        profile = "adr019_adr024_single_node"

    checks: List[Dict[str, Any]] = []

    def add_check(
        cid: str,
        adr: str,
        severity: str,
        metric: str,
        actual: Optional[float],
        limit: float,
        unit: str,
        op: str = "<=",
        skip_reason: Optional[str] = None,
        force_status: Optional[str] = None,
        force_detail: Optional[str] = None,
    ) -> None:
        if force_status is not None:
            checks.append(
                {
                    "id": cid,
                    "adr": adr,
                    "severity": severity,
                    "metric": metric,
                    "actual": round(actual, 4) if actual is not None else None,
                    "limit": round(limit, 4),
                    "op": op,
                    "unit": unit,
                    "status": force_status,
                    "detail": force_detail or skip_reason or "",
                }
            )
            return
        if actual is None:
            checks.append(
                {
                    "id": cid,
                    "adr": adr,
                    "severity": severity,
                    "metric": metric,
                    "actual": None,
                    "limit": round(limit, 4),
                    "op": op,
                    "unit": unit,
                    "status": "SKIP",
                    "detail": skip_reason or "metric unavailable",
                }
            )
            return
        if op == "<=":
            ok = actual <= limit
        elif op == "<":
            ok = actual < limit
        elif op == "==":
            ok = actual == limit
        elif op == ">=":
            ok = actual >= limit
        else:
            ok = actual <= limit
        checks.append(
            {
                "id": cid,
                "adr": adr,
                "severity": severity,
                "metric": metric,
                "actual": round(actual, 4),
                "limit": round(limit, 4),
                "op": op,
                "unit": unit,
                "status": "PASS" if ok else "FAIL",
                "detail": force_detail or f"{actual:.3f} {unit} {op} {limit:.3f} {unit}",
            }
        )

    # 0) Capture integrity: empty capture (process_count == 0 or core_process_count == 0)
    #    or unknown target is ALWAYS invalid and can never pass.
    process_count = safe_int(mem.get("process_count"), 0)
    core_process_count = (
        safe_int(mem.get("core_process_count"), 0)
        if mem.get("core_process_count") is not None
        else process_count
    )
    invalid_nodes = report.get("invalid_merged_nodes") or []
    invalid_reasons: List[str] = []
    if detected not in ("k3s", "rustkube"):
        invalid_reasons.append(f"detected target is {detected!r}")
    if process_count <= 0:
        invalid_reasons.append("process_count == 0 (no target processes matched)")
    elif core_process_count <= 0:
        invalid_reasons.append("core_process_count == 0 (only external dns/aux processes matched)")
    if invalid_nodes:
        invalid_reasons.append(f"invalid merged node reports: {', '.join(str(x) for x in invalid_nodes)}")
    capture_valid = len(invalid_reasons) == 0

    add_check(
        "capture_target_valid",
        "ADR-019 / ADR-024",
        "hard",
        "summary.memory_process.process_count",
        float(process_count),
        1.0,
        "procs",
        ">=",
        force_status="PASS" if capture_valid else "FAIL",
        force_detail=(
            f"detected={detected}, processes={process_count}"
            if capture_valid
            else f"invalid capture: {'; '.join(invalid_reasons)}"
        ),
    )

    # 1) ADR-019 core plumbing PSS (excludes external stock CoreDNS & aux_system consistently)
    core_pss = safe_float(mem.get("total_plumbing_excl_dns_pss_bytes"))
    if core_pss is None:
        core_pss = safe_float(mem.get("total_plumbing_pss_bytes"))
    core_pss_mib = (core_pss / MIB) if core_pss is not None else None

    pss_approx, pss_missing, smaps_procs, pss_unreliable = _assess_core_pss_reliability(
        mem, report.get("processes")
    )

    if not capture_valid:
        add_check(
            "adr019_plumbing_pss_hard_ceiling",
            "ADR-019 / ADR-024",
            "hard",
            "summary.memory_process.total_plumbing_excl_dns_pss_bytes",
            None,
            plumbing_hard_mib,
            "MiB",
            "<=",
            force_status="FAIL",
            force_detail=f"invalid capture ({'; '.join(invalid_reasons)}); 0-byte PSS cannot pass",
        )
        add_check(
            "adr019_plumbing_pss_target",
            "ADR-019",
            "target",
            "summary.memory_process.total_plumbing_excl_dns_pss_bytes",
            None,
            plumbing_core_target_mib,
            "MiB",
            "<=",
            force_status="FAIL",
            force_detail=f"invalid capture ({'; '.join(invalid_reasons)})",
        )
    elif pss_unreliable:
        add_check(
            "adr019_plumbing_pss_hard_ceiling",
            "ADR-019 / ADR-024",
            "hard",
            "summary.memory_process.total_plumbing_excl_dns_pss_bytes",
            core_pss_mib,
            plumbing_hard_mib,
            "MiB",
            "<=",
            force_status="FAIL",
            force_detail=(
                f"smaps_rollup incomplete (approximate={pss_approx}, missing_processes={pss_missing}, "
                f"smaps_rollup_processes={smaps_procs}); ADR-019 hard PSS gate requires exact smaps_rollup reads"
            ),
        )
        add_check(
            "adr019_plumbing_pss_target",
            "ADR-019",
            "target",
            "summary.memory_process.total_plumbing_excl_dns_pss_bytes",
            core_pss_mib,
            plumbing_core_target_mib,
            "MiB",
            "<=",
            force_status="FAIL",
            force_detail="smaps_rollup incomplete; approximate/missing PSS cannot pass target",
        )
    else:
        add_check(
            "adr019_plumbing_pss_hard_ceiling",
            "ADR-019 / ADR-024",
            "hard",
            "summary.memory_process.total_plumbing_excl_dns_pss_bytes",
            core_pss_mib,
            plumbing_hard_mib,
            "MiB",
            "<=",
        )
        add_check(
            "adr019_plumbing_pss_target",
            "ADR-019",
            "target",
            "summary.memory_process.total_plumbing_excl_dns_pss_bytes",
            core_pss_mib,
            plumbing_core_target_mib,
            "MiB",
            "<=",
        )

    rk_dns_pss = safe_float(mem.get("rk_dns_pss_bytes"))
    if capture_valid and not pss_unreliable and rk_dns_pss is not None and rk_dns_pss > 0.0:
        with_rk_dns = safe_float(mem.get("total_plumbing_with_rk_dns_pss_bytes"))
        if with_rk_dns is None and core_pss is not None:
            with_rk_dns = core_pss + rk_dns_pss
        add_check(
            "adr019_plumbing_with_rk_dns_pss_target",
            "ADR-019",
            "target",
            "summary.memory_process.total_plumbing_with_rk_dns_pss_bytes",
            (with_rk_dns / MIB) if with_rk_dns is not None else None,
            plumbing_with_rk_dns_target_mib,
            "MiB",
            "<=",
        )

    # 2) ADR-024 dual-layer cgroup v2 coverage check
    cg_missing_nodes = cg.get("missing_nodes") or []
    cg_incomplete = cg.get("incomplete_cgroups") or []
    cg_coverage_complete = cg.get("cgroup_coverage_complete")
    if not cg.get("available"):
        add_check(
            "adr024_cgroup_v2_coverage",
            "ADR-024",
            "hard",
            "summary.memory_cgroup_v2",
            None,
            float(len(REQUIRED_CGROUP_V2_FIELDS)),
            "fields",
            "==",
            skip_reason=cg.get("reason") or "cgroup v2 memory.stat unavailable",
        )
    elif cg_missing_nodes:
        add_check(
            "adr024_cgroup_v2_coverage",
            "ADR-024",
            "hard",
            "summary.memory_cgroup_v2",
            None,
            float(len(REQUIRED_CGROUP_V2_FIELDS)),
            "fields",
            "==",
            skip_reason=f"cgroup v2 memory.stat incomplete/unavailable on node(s): {', '.join(str(n) for n in cg_missing_nodes)}",
        )
    elif cg_coverage_complete is False or cg_incomplete:
        inc_desc = ", ".join(str(p) for p in cg_incomplete) if cg_incomplete else "unknown"
        add_check(
            "adr024_cgroup_v2_coverage",
            "ADR-024",
            "hard",
            "summary.memory_cgroup_v2",
            None,
            float(len(REQUIRED_CGROUP_V2_FIELDS)),
            "fields",
            "==",
            force_status="FAIL",
            force_detail=(
                f"incomplete cgroup v2 memory.stat coverage across deduplicated target cgroups: {inc_desc}"
            ),
        )
    else:
        missing_cg_fields = [f for f in REQUIRED_CGROUP_V2_FIELDS if cg.get(f) is None]
        present_cg_fields = len(REQUIRED_CGROUP_V2_FIELDS) - len(missing_cg_fields)
        if missing_cg_fields:
            add_check(
                "adr024_cgroup_v2_coverage",
                "ADR-024",
                "hard",
                "summary.memory_cgroup_v2",
                float(present_cg_fields),
                float(len(REQUIRED_CGROUP_V2_FIELDS)),
                "fields",
                "==",
                force_status="FAIL",
                force_detail=f"missing required cgroup v2 memory.stat fields: {', '.join(missing_cg_fields)}",
            )
        else:
            add_check(
                "adr024_cgroup_v2_coverage",
                "ADR-024",
                "hard",
                "summary.memory_cgroup_v2",
                float(present_cg_fields),
                float(len(REQUIRED_CGROUP_V2_FIELDS)),
                "fields",
                "==",
                force_status="PASS",
                force_detail=f"all {present_cg_fields}/{len(REQUIRED_CGROUP_V2_FIELDS)} required memory.stat fields captured",
            )

    cp_file = safe_float((mem.get("by_role") or {}).get("control_plane", {}).get("pss_file_bytes"))
    add_check(
        "adr016_warm_text_pss_file",
        "ADR-016 / ADR-024",
        "target",
        "summary.memory_process.by_role.control_plane.pss_file_bytes",
        (cp_file / MIB) if (cp_file is not None and capture_valid) else None,
        8.0 * node_count,
        "MiB",
        "<=",
        skip_reason="control_plane Pss_File unavailable",
    )

    per_pod_shim = safe_float(shim.get("per_pod_shim_pss_bytes"))
    add_check(
        "adr007_per_pod_shim_ram",
        "ADR-007 / Overview §1",
        "hard",
        "summary.shim_accounting.per_pod_shim_pss_bytes",
        (per_pod_shim / KIB) if (per_pod_shim is not None and capture_valid) else None,
        64.0,
        "KiB",
        "<=",
        skip_reason="no pods or shims measured",
    )

    # 3) ADR-024 eBPF kernel networking RAM: <= 2.0 MiB PER INDIVIDUAL NODE (never pooled!)
    per_node_ebpf = ebpf.get("per_node_memlock_bytes")
    if isinstance(per_node_ebpf, list) and per_node_ebpf:
        violators: List[str] = []
        missing_ebpf_nodes: List[str] = []
        incomplete_ebpf_nodes: List[str] = []
        measured_vals: List[float] = []
        for entry in per_node_ebpf:
            if not isinstance(entry, dict):
                continue
            hname = str(entry.get("hostname") or "?")
            val = safe_float(entry.get("total_memlock_bytes"))
            if not entry.get("available") or val is None:
                missing_ebpf_nodes.append(hname)
            else:
                mib_val = val / MIB
                measured_vals.append(mib_val)
                if mib_val > 2.0:
                    violators.append(f"{hname}={mib_val:.3f} MiB")
                if entry.get("memlock_complete") is False or safe_int(entry.get("memlock_missing_maps"), 0) > 0:
                    incomplete_ebpf_nodes.append(hname)
        max_mib = max(measured_vals) if measured_vals else None
        if violators:
            add_check(
                "adr024_ebpf_kernel_net_ram",
                "ADR-023 / ADR-024",
                "hard",
                "summary.ebpf_networking.max_node_memlock_bytes",
                max_mib,
                2.0,
                "MiB/node",
                "<=",
                force_status="FAIL",
                force_detail=f"per-node eBPF limit exceeded (> 2.0 MiB/node): {', '.join(violators)}",
            )
        elif missing_ebpf_nodes:
            add_check(
                "adr024_ebpf_kernel_net_ram",
                "ADR-023 / ADR-024",
                "hard",
                "summary.ebpf_networking.max_node_memlock_bytes",
                None,
                2.0,
                "MiB/node",
                "<=",
                skip_reason=f"bpftool unavailable on node(s): {', '.join(missing_ebpf_nodes)}",
            )
        elif incomplete_ebpf_nodes:
            add_check(
                "adr024_ebpf_kernel_net_ram",
                "ADR-023 / ADR-024",
                "hard",
                "summary.ebpf_networking.max_node_memlock_bytes",
                None,
                2.0,
                "MiB/node",
                "<=",
                skip_reason=f"bpftool bytes_memlock incomplete on node(s): {', '.join(incomplete_ebpf_nodes)}",
            )
        else:
            add_check(
                "adr024_ebpf_kernel_net_ram",
                "ADR-023 / ADR-024",
                "hard",
                "summary.ebpf_networking.max_node_memlock_bytes",
                max_mib,
                2.0,
                "MiB/node",
                "<=",
            )
    else:
        ebpf_mem = safe_float(ebpf.get("total_memlock_bytes"))
        ebpf_mib = (ebpf_mem / MIB) if ebpf_mem is not None else None
        ebpf_missing_maps = safe_int(ebpf.get("memlock_missing_maps"), 0)
        ebpf_incomplete = (ebpf.get("memlock_complete") is False) or (ebpf_missing_maps > 0)
        if ebpf_mib is not None and ebpf_mib > 2.0:
            add_check(
                "adr024_ebpf_kernel_net_ram",
                "ADR-023 / ADR-024",
                "hard",
                "summary.ebpf_networking.total_memlock_bytes",
                ebpf_mib,
                2.0,
                "MiB/node",
                "<=",
                force_status="FAIL",
                force_detail=(
                    f"{ebpf_mib:.3f} MiB/node > 2.000 MiB/node"
                    + (
                        f" (includes estimated bytes for {ebpf_missing_maps} map(s) without bytes_memlock)"
                        if ebpf_incomplete
                        else ""
                    )
                ),
            )
        elif ebpf.get("available") and ebpf_incomplete:
            add_check(
                "adr024_ebpf_kernel_net_ram",
                "ADR-023 / ADR-024",
                "hard",
                "summary.ebpf_networking.total_memlock_bytes",
                None,
                2.0,
                "MiB/node",
                "<=",
                skip_reason=(
                    f"incomplete bpftool bytes_memlock accounting ({ebpf_missing_maps} map(s) missing bytes_memlock); "
                    "cannot pass <= 2.0 MiB/node hard gate without full kernel memlock"
                ),
            )
        else:
            add_check(
                "adr024_ebpf_kernel_net_ram",
                "ADR-023 / ADR-024",
                "hard",
                "summary.ebpf_networking.total_memlock_bytes",
                ebpf_mib,
                2.0,
                "MiB/node",
                "<=",
                skip_reason=ebpf.get("reason") or "bpftool unavailable",
            )

    sy = safe_float(cpu.get("sched_yield_count"))
    sy_missing_nodes = cpu.get("sched_yield_missing_nodes") or []
    sy_all_measured = cpu.get("sched_yield_all_nodes_measured", True)
    sy_cov_frac = safe_float(cpu.get("sched_yield_coverage_fraction"))
    sy_cov_complete = cpu.get("sched_yield_coverage_complete")
    sy_incomplete = (sy_cov_complete is False) or (
        sy_cov_complete is None and sy_cov_frac is not None and sy_cov_frac < 1.0
    )
    if capture_valid and sy is not None and sy > 0.0:
        add_check(
            "adr024_sched_yield_zero",
            "ADR-024",
            "hard",
            "summary.cpu_and_scheduling.sched_yield_count",
            sy,
            0.0,
            "count",
            "==",
        )
    elif not sy_all_measured or sy_missing_nodes:
        add_check(
            "adr024_sched_yield_zero",
            "ADR-024",
            "hard",
            "summary.cpu_and_scheduling.sched_yield_count",
            None,
            0.0,
            "count",
            "==",
            skip_reason=(
                f"sched_yield unavailable/incomplete on node(s): {', '.join(str(n) for n in sy_missing_nodes)}"
                if sy_missing_nodes
                else (cpu.get("sched_yield_reason") or "sched_yield not measured on all nodes")
            ),
        )
    elif sy_incomplete:
        cov_pct = f"{sy_cov_frac * 100.0:.1f}%" if sy_cov_frac is not None else "partial"
        add_check(
            "adr024_sched_yield_zero",
            "ADR-024",
            "hard",
            "summary.cpu_and_scheduling.sched_yield_count",
            None,
            0.0,
            "count",
            "==",
            skip_reason=(
                f"incomplete sched_yield sampling coverage ({cov_pct} observed); "
                "zero-yield hard gate requires full-interval coverage"
            ),
        )
    else:
        add_check(
            "adr024_sched_yield_zero",
            "ADR-024",
            "hard",
            "summary.cpu_and_scheduling.sched_yield_count",
            sy if capture_valid else None,
            0.0,
            "count",
            "==",
            skip_reason=cpu.get("sched_yield_reason") or "sched_yield unavailable",
        )

    wakeups = safe_float(cpu.get("wakeups_per_sec"))
    wakeups_src = cpu.get("wakeups_source")
    wakeups_missing_nodes = cpu.get("wakeups_missing_nodes") or []
    wakeups_all_measured = cpu.get("wakeups_all_nodes_measured", True)
    if wakeups_src != "proc_sched_nr_wakeups" or not wakeups_all_measured or wakeups_missing_nodes:
        if wakeups_missing_nodes:
            wk_reason = (
                f"proc_sched_nr_wakeups unavailable on node(s): {', '.join(str(n) for n in wakeups_missing_nodes)}"
            )
        elif wakeups_src in ("voluntary_switches_proxy", "partial_proxy"):
            wk_reason = (
                "se.statistics.nr_wakeups unavailable; voluntary_switches_proxy is not gated as hard wakeups"
            )
        elif wakeups is not None and wakeups_src is None:
            wk_reason = (
                "wakeups_source missing/unverified (legacy report); hard gate requires wakeups_source == 'proc_sched_nr_wakeups'"
            )
        else:
            wk_reason = "requires rate window (>0s) and /proc/<pid>/task/*/sched nr_wakeups"
        add_check(
            "adr024_idle_wakeups_rate",
            "ADR-022 / ADR-024",
            "hard",
            "summary.cpu_and_scheduling.wakeups_per_sec",
            None,
            6.0 * node_count,
            "wakeups/s",
            "<",
            skip_reason=wk_reason,
        )
    else:
        add_check(
            "adr024_idle_wakeups_rate",
            "ADR-022 / ADR-024",
            "hard",
            "summary.cpu_and_scheduling.wakeups_per_sec",
            wakeups if capture_valid else None,
            6.0 * node_count,
            "wakeups/s",
            "<",
            skip_reason="requires rate window (>0s) and /proc/<pid>/task/*/sched nr_wakeups",
        )

    idle_cpu = safe_float(cpu.get("idle_cpu_percent_of_one_core"))
    idle_cpu_missing_nodes = cpu.get("idle_cpu_missing_nodes") or []
    idle_cpu_all_measured = cpu.get("idle_cpu_all_nodes_measured", True)
    if capture_valid and idle_cpu is not None and idle_cpu >= 3.0:
        add_check(
            "track10_idle_cpu_percent",
            "Track 10 §4",
            "hard",
            "summary.cpu_and_scheduling.idle_cpu_percent_of_one_core",
            idle_cpu,
            3.0,
            "% of 1 core",
            "<",
        )
    elif not idle_cpu_all_measured or idle_cpu_missing_nodes:
        add_check(
            "track10_idle_cpu_percent",
            "Track 10 §4",
            "hard",
            "summary.cpu_and_scheduling.idle_cpu_percent_of_one_core",
            None,
            3.0,
            "% of 1 core",
            "<",
            skip_reason=(
                f"idle CPU unavailable on node(s): {', '.join(str(n) for n in idle_cpu_missing_nodes)}"
                if idle_cpu_missing_nodes
                else "idle CPU not measured on all nodes"
            ),
        )
    else:
        add_check(
            "track10_idle_cpu_percent",
            "Track 10 §4",
            "hard",
            "summary.cpu_and_scheduling.idle_cpu_percent_of_one_core",
            idle_cpu if capture_valid else None,
            3.0,
            "% of 1 core",
            "<",
            skip_reason="requires rate window (>0s)",
        )

    alloc_src = alloc.get("source")
    alloc_bps = safe_float(alloc.get("alloc_bytes_per_sec"))
    if alloc_src in ("proc_rss_delta", "proc_rss_delta_only"):
        alloc_bps = None
    add_check(
        "overview_alloc_churn_v2_target",
        "Overview §1",
        "target",
        "summary.alloc_churn.alloc_bytes_per_sec",
        (alloc_bps / KIB) if alloc_bps is not None else None,
        100.0,
        "KiB/s",
        "<=",
        skip_reason=alloc.get("reason") or "real allocator counter unavailable",
    )

    pleg_rate = safe_float(pleg.get("relist_rate_per_sec"))
    add_check(
        "overview_pleg_steady_state",
        "Overview §1 / ADR-007",
        "hard",
        "summary.pleg.relist_rate_per_sec",
        pleg_rate,
        0.01,
        "RPC/s",
        "<=",
        skip_reason=pleg.get("reason") or "PLEG metric unavailable",
    )

    # Strictly require write observations for API write p95 gate; NEVER substitute all-request p95!
    api_obj = lat.get("api") or {}
    writes_obj = api_obj.get("writes") or {}
    writes_count = safe_int(writes_obj.get("count"), 0)
    api_write_p95 = safe_float(writes_obj.get("p95_ms")) if writes_count > 0 else None
    add_check(
        "overview_api_write_p95_normal",
        "Overview §1",
        "hard",
        "summary.latency.api.writes.p95_ms",
        api_write_p95,
        50.0,
        "ms",
        "<=",
        skip_reason=(
            "no API write observations captured"
            if api_obj.get("available")
            else (api_obj.get("reason") or "API latency histogram unavailable")
        ),
    )

    etcd_obj = lat.get("etcd") or {}
    etcd_p95 = safe_float(etcd_obj.get("p95_ms"))
    add_check(
        "overview_etcd_p95_normal",
        "Overview §1",
        "hard",
        "summary.latency.etcd.p95_ms",
        etcd_p95,
        50.0,
        "ms",
        "<=",
        skip_reason=etcd_obj.get("reason") or "etcd latency histogram unavailable",
    )

    failed_hard = sum(1 for c in checks if c["severity"] == "hard" and c["status"] == "FAIL")
    failed_target = sum(1 for c in checks if c["severity"] == "target" and c["status"] == "FAIL")
    hard_skipped = sum(1 for c in checks if c["severity"] == "hard" and c["status"] == "SKIP")
    target_skipped = sum(1 for c in checks if c["severity"] == "target" and c["status"] == "SKIP")
    skipped = hard_skipped + target_skipped
    passed_count = sum(1 for c in checks if c["status"] == "PASS")

    passed = (failed_hard == 0) and (allow_skips or hard_skipped == 0)

    return {
        "profile": profile,
        "passed": passed,
        "capture_valid": capture_valid,
        "allow_skips": allow_skips,
        "passed_gates": passed_count,
        "failed_hard_gates": failed_hard,
        "failed_target_gates": failed_target,
        "skipped_hard_gates": hard_skipped,
        "skipped_target_gates": target_skipped,
        "skipped_gates": skipped,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# Host Info
# ---------------------------------------------------------------------------


def collect_host_info(proc_root: str = "/proc", cgroup_root: str = "/sys/fs/cgroup") -> Dict[str, Any]:
    mem_total: Optional[int] = None
    meminfo = _read_text(os.path.join(proc_root, "meminfo"))
    if meminfo:
        for line in meminfo.splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    mem_total = int(parts[1]) * KIB
                break
    cg_ver = "v2" if os.path.exists(os.path.join(cgroup_root, "cgroup.controllers")) else "unknown"
    return {
        "hostname": socket.gethostname(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "mem_total_bytes": mem_total,
        "cgroup_version": cg_ver,
    }


# ---------------------------------------------------------------------------
# Capture Engine (Single-Shot & 24h Continuous Mode)
# ---------------------------------------------------------------------------


class HarnessRunner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.stop_requested = False
        self._metrics_token = self._load_token()
        self._exclude_pids = [os.getpid()]

    def _load_token(self) -> Optional[str]:
        if self.args.metrics_token:
            return self.args.metrics_token.strip()
        if self.args.metrics_token_file:
            text = _read_text(self.args.metrics_token_file)
            if text:
                return text.strip()
        return None

    def _install_signal_handlers(self) -> Tuple[Any, Any]:
        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)

        def _handle(signum: int, _frame: Any) -> None:
            self.stop_requested = True
            if signum == signal.SIGINT:
                # Restore SIG_DFL so a second Ctrl+C immediately terminates.
                signal.signal(signal.SIGINT, signal.SIG_DFL)

        signal.signal(signal.SIGINT, _handle)
        signal.signal(signal.SIGTERM, _handle)
        return prev_int, prev_term

    def _restore_signal_handlers(self, prev_int: Any, prev_term: Any) -> None:
        try:
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)
        except Exception:
            pass

    def _sleep_interruptible(self, seconds: float) -> None:
        deadline = time.monotonic() + max(0.0, seconds)
        while not self.stop_requested:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            time.sleep(min(0.25, rem))

    def _take_raw_snapshot(self) -> Dict[str, Any]:
        ts_wall = utc_now_iso()
        ts_mono = time.monotonic()
        detected, procs = discover_processes(
            target=self.args.target,
            proc_root=self.args.proc_root,
            explicit_pids=self.args.pid or [],
            process_regex=self.args.process_regex,
            exclude_pids=self._exclude_pids,
        )
        mem_summary = summarize_process_memory(procs)
        cg_paths = [
            p["cgroup_v2_path"]
            for p in procs
            if p.get("cgroup_v2_path")
            and (p.get("role") in CORE_GATE_ROLES or p.get("dns_kind") == "rk_dns")
        ]
        cg_summary, cg_entries = read_cgroup_v2_metrics(
            cg_paths,
            explicit_paths=self.args.cgroup_path or [],
            cgroup_root=self.args.cgroup_root,
        )
        parsed_metrics, raw_scrape_statuses = scrape_metrics_endpoints(
            self.args.metrics_url or [],
            token=self._metrics_token,
            cacert=self.args.metrics_cacert,
            cert=self.args.metrics_cert,
            key=self.args.metrics_key,
            insecure=self.args.insecure_skip_verify,
            timeout=self.args.probe_timeout,
        )
        ok_endpoints = {
            s.get("source_key", s["url"]) for s in raw_scrape_statuses if s.get("ok")
        }
        scrape_statuses = [
            {
                "url": s["url"],
                "ok": s["ok"],
                "status": s["status"],
                "scrape_ms": s["scrape_ms"],
                "metric_families": s["metric_families"],
                "error": s["error"],
            }
            for s in raw_scrape_statuses
        ]
        local_node_names: List[str] = []
        if self.args.node_name:
            local_node_names.append(self.args.node_name)
        try:
            local_node_names.append(socket.gethostname())
        except OSError:
            pass
        raw_metrics = extract_raw_metrics(
            parsed_metrics,
            ok_endpoints=ok_endpoints if self.args.metrics_url else None,
            local_node_names=local_node_names,
        )
        mem_summary["rustkube_memory_bytes"] = raw_metrics.get("rk_memory_bytes_total")
        mem_summary["rustkube_memory_by_subsystem"] = dict(
            raw_metrics.get("rk_memory_by_subsystem") or {}
        )
        ebpf = probe_bpftool(self.args.bpftool_bin, timeout=self.args.probe_timeout)
        syn = run_synthetic_probe(
            self.args.probe_url,
            count=self.args.probe_count,
            token=self._metrics_token,
            cacert=self.args.metrics_cacert,
            cert=self.args.metrics_cert,
            key=self.args.metrics_key,
            insecure=self.args.insecure_skip_verify,
            timeout=self.args.probe_timeout,
        )
        # Node-scoped pod count refreshed per snapshot (Astra R4 P1-5): never pair this interval's memory
        # with a pod count fetched once at startup.
        kubectl_pods = probe_kubectl_node_pods(
            self.args.kubeconfig,
            self.args.node_name,
            enabled=not self.args.no_kubectl,
            timeout=self.args.probe_timeout,
            kubectl_bin=getattr(self.args, "kubectl_bin", "kubectl"),
        )
        return {
            "ts_wall": ts_wall,
            "ts_mono": ts_mono,
            "detected_target": detected,
            "processes": procs,
            "mem_summary": mem_summary,
            "cgroup_summary": cg_summary,
            "cgroup_entries": cg_entries,
            "raw_metrics": raw_metrics,
            "scrape_statuses": scrape_statuses,
            "ebpf": ebpf,
            "synthetic_probe": syn,
            "kubectl_pods": kubectl_pods,
        }

    def _build_interval_sample(
        self,
        prev_snap: Optional[Dict[str, Any]],
        curr_snap: Dict[str, Any],
        kubectl_meta: Dict[str, Any],
        perf_yield: Tuple[Optional[int], Optional[str]] = (None, None),
    ) -> Dict[str, Any]:
        dt_sec = (
            (curr_snap["ts_mono"] - prev_snap["ts_mono"])
            if prev_snap is not None
            else None
        )
        # Pair memory and pod count from the SAME snapshot (Astra R4 P1-5). The startup kubectl_meta
        # count is used only for legacy snapshots that carry no per-interval count at all.
        interval_pods = curr_snap.get("kubectl_pods")
        if isinstance(interval_pods, dict):
            kubectl_pod_count = interval_pods.get("running_pods")
            kubectl_scoped = bool(interval_pods.get("node_scoped"))
            if kubectl_pod_count is None and not kubectl_scoped:
                # unscoped (no --node-name): keep the startup cluster-wide figure as ignored diagnostics only
                kubectl_pod_count = kubectl_meta.get("running_pods") if not kubectl_meta.get("node_scoped") else None
        else:
            kubectl_pod_count = kubectl_meta.get("running_pods")
            kubectl_scoped = bool(kubectl_meta.get("node_scoped"))
        shim = compute_shim_accounting(
            curr_snap["detected_target"],
            curr_snap["mem_summary"],
            cli_pod_count=self.args.pod_count,
            kubectl_pod_count=kubectl_pod_count,
            metrics_pod_count=curr_snap["raw_metrics"].get("running_pods_metric"),
            kubectl_node_scoped=kubectl_scoped,
            pod_count_node_name=self.args.node_name or None,
        )
        cpu = compute_cpu_and_scheduling(
            prev_snap["processes"] if prev_snap else None,
            curr_snap["processes"],
            dt_sec,
            prev_snap["raw_metrics"] if prev_snap else None,
            curr_snap["raw_metrics"],
            perf_yield=perf_yield,
        )
        metrics_errors = [
            f"{sanitize_url(s['url'])}: {sanitize_error_text(str(s['error']), s['url'])}"
            for s in curr_snap["scrape_statuses"]
            if not s["ok"]
        ]
        latency, alloc, pleg = compute_latency_alloc_pleg(
            prev_snap["raw_metrics"] if prev_snap else None,
            curr_snap["raw_metrics"],
            prev_snap["mem_summary"] if prev_snap else None,
            curr_snap["mem_summary"],
            dt_sec,
            curr_snap["synthetic_probe"],
            metrics_configured=bool(self.args.metrics_url),
            metrics_errors=metrics_errors,
        )
        return {
            "timestamp_utc": curr_snap["ts_wall"],
            "dt_sec": round_opt(dt_sec, 3),
            "detected_target": curr_snap["detected_target"],
            "memory_process": curr_snap["mem_summary"],
            "memory_cgroup_v2": curr_snap["cgroup_summary"],
            "shim_accounting": shim,
            "latency": latency,
            "alloc_churn": alloc,
            "pleg": pleg,
            "ebpf_networking": curr_snap["ebpf"],
            "cpu_and_scheduling": cpu,
            "metrics_scrapes": curr_snap["scrape_statuses"],
        }

    def run(self) -> Dict[str, Any]:
        prev_int, prev_term = self._install_signal_handlers()
        try:
            duration_sec = parse_duration(self.args.duration) if self.args.duration else 0.0
            interval_sec = parse_duration(self.args.interval) if self.args.interval else 60.0
            rate_window_sec = parse_duration(self.args.rate_window) if self.args.rate_window else 2.0

            host_info = collect_host_info(self.args.proc_root, self.args.cgroup_root)
            kubectl_meta = probe_kubectl_metadata(
                kubeconfig=self.args.kubeconfig,
                node_name=self.args.node_name,
                enabled=not self.args.no_kubectl,
                timeout=self.args.probe_timeout,
                kubectl_bin=getattr(self.args, "kubectl_bin", "kubectl"),
            )

            started_wall = utc_now_iso()
            started_mono = time.monotonic()

            if duration_sec <= 0.0:
                return self._run_single_shot(
                    started_wall, started_mono, rate_window_sec, host_info, kubectl_meta
                )
            return self._run_continuous(
                started_wall, started_mono, duration_sec, interval_sec, host_info, kubectl_meta
            )
        finally:
            self._restore_signal_handlers(prev_int, prev_term)

    def _resolve_version(
        self,
        detected_target: str,
        kubectl_meta: Dict[str, Any],
        raw_metrics: Dict[str, Any],
    ) -> Tuple[Optional[str], Optional[str]]:
        if kubectl_meta.get("server_version"):
            return kubectl_meta["server_version"], "kubectl"
        if raw_metrics.get("metrics_version"):
            return raw_metrics["metrics_version"], "metrics"
        bv = probe_binary_version(detected_target)
        if bv:
            return bv, "binary"
        return None, None

    def _run_single_shot(
        self,
        started_wall: str,
        started_mono: float,
        rate_window_sec: float,
        host_info: Dict[str, Any],
        kubectl_meta: Dict[str, Any],
    ) -> Dict[str, Any]:
        snap0 = self._take_raw_snapshot()
        perf_yield: Tuple[Optional[int], Optional[str]] = (None, None)

        if rate_window_sec > 0.0 and not self.stop_requested:
            if self.args.probe_sched_yield and snap0["processes"]:
                pids = [p["pid"] for p in snap0["processes"]]
                perf_yield = probe_sched_yield_perf(pids, duration_sec=rate_window_sec)
            else:
                self._sleep_interruptible(rate_window_sec)
            snap1 = self._take_raw_snapshot()
            sample = self._build_interval_sample(snap0, snap1, kubectl_meta, perf_yield=perf_yield)
            if (
                sample["cpu_and_scheduling"].get("sched_yield_source") == "perf_stat"
                and sample["cpu_and_scheduling"].get("sched_yield_count") is not None
            ):
                sample["cpu_and_scheduling"]["sched_yield_coverage_fraction"] = 1.0
                sample["cpu_and_scheduling"]["sched_yield_coverage_complete"] = True
            final_snap = snap1
        else:
            if self.args.probe_sched_yield and snap0["processes"]:
                pids = [p["pid"] for p in snap0["processes"]]
                perf_yield = probe_sched_yield_perf(pids, duration_sec=1.0)
            sample = self._build_interval_sample(None, snap0, kubectl_meta, perf_yield=perf_yield)
            if (
                sample["cpu_and_scheduling"].get("sched_yield_source") == "perf_stat"
                and sample["cpu_and_scheduling"].get("sched_yield_count") is not None
            ):
                sample["cpu_and_scheduling"]["sched_yield_coverage_fraction"] = 1.0
                sample["cpu_and_scheduling"]["sched_yield_coverage_complete"] = True
            final_snap = snap0

        ended_wall = utc_now_iso()
        actual_dur = time.monotonic() - started_mono
        version, version_src = self._resolve_version(
            final_snap["detected_target"], kubectl_meta, final_snap["raw_metrics"]
        )

        # Build single-point timeseries_stats for uniform schema across modes
        ts_trackers = _create_ts_trackers()
        _record_ts_sample(ts_trackers, sample)

        report = self._assemble_report(
            mode="single_shot",
            detected_target=final_snap["detected_target"],
            version=version,
            version_source=version_src,
            host_info=host_info,
            started_wall=started_wall,
            ended_wall=ended_wall,
            duration_requested=0.0,
            duration_actual=actual_dur,
            interval_sec=rate_window_sec,
            sample_count=1,
            interrupted=self.stop_requested,
            samples_jsonl_path=None,
            summary=_sample_to_summary(sample),
            timeseries_stats={k: v.to_dict() for k, v in ts_trackers.items()},
            processes=final_snap["processes"],
            cgroups=final_snap["cgroup_entries"],
            warnings=_collect_warnings(sample, kubectl_meta),
        )
        return report

    def _run_continuous(
        self,
        started_wall: str,
        started_mono: float,
        duration_sec: float,
        interval_sec: float,
        host_info: Dict[str, Any],
        kubectl_meta: Dict[str, Any],
    ) -> Dict[str, Any]:
        interval_sec = max(0.1, interval_sec)
        output_path = pathlib.Path(self.args.output) if self.args.output else None
        samples_path: Optional[pathlib.Path] = None
        if not self.args.no_samples_file:
            if self.args.samples_out:
                samples_path = pathlib.Path(self.args.samples_out)
            elif output_path is not None:
                samples_path = output_path.with_suffix(".samples.jsonl")
            else:
                samples_path = pathlib.Path(f"baseline-samples-{int(time.time())}.jsonl")
            samples_path.parent.mkdir(parents=True, exist_ok=True)

        ts_trackers = _create_ts_trackers()
        role_trackers = _create_role_trackers()
        # O(1) cumulative histogram delta accumulators across the full capture window
        acc_api_all: Dict[float, float] = {}
        acc_api_writes: Dict[float, float] = {}
        acc_api_reads: Dict[float, float] = {}
        acc_etcd: Dict[float, float] = {}
        acc_etcd_ops: Dict[str, Dict[float, float]] = {}
        acc_wal: Dict[float, float] = {}
        acc_pleg: Dict[float, float] = {}
        acc_api_5xx: float = 0.0
        acc_has_5xx = False
        acc_sched_yield: int = 0
        acc_has_sched_yield = False
        acc_sched_yield_src: Optional[str] = None
        acc_sched_yield_observed_sec: float = 0.0
        acc_sched_yield_missing_intervals: int = 0
        acc_window_dt: float = 0.0
        any_pss_approx = False
        max_pss_missing = 0
        min_smaps_procs: Optional[int] = None
        any_proxy_wakeups = False
        any_cg_incomplete = False
        all_incomplete_cgroups: List[str] = []
        any_ebpf_incomplete = False
        max_ebpf_missing_maps = 0

        # Baseline snapshot t=0 so every emitted sample has an exact interval delta
        prev_snap = self._take_raw_snapshot()
        last_snap = prev_snap
        last_sample: Optional[Dict[str, Any]] = None
        sample_count = 0
        deadline = started_mono + duration_sec
        tick = 1

        # Always truncate per run ("w") so reused --samples-out paths never concatenate old runs.
        jsonl_fh = (
            open(samples_path, "w", encoding="utf-8") if samples_path is not None else None
        )
        try:
            while not self.stop_requested:
                next_tick = started_mono + tick * interval_sec
                target_wake = min(next_tick, deadline)
                wait_for = target_wake - time.monotonic()

                perf_yield: Tuple[Optional[int], Optional[str]] = (None, None)
                perf_observed_sec = 0.0
                need_perf_yield = (
                    bool(self.args.probe_sched_yield)
                    and bool(prev_snap["processes"])
                    and not any(
                        p["scheduling"].get("nr_yield") is not None
                        for p in prev_snap["processes"]
                    )
                )

                if need_perf_yield:
                    # Cover the full interval so no unobserved gap remains inside the sampling window.
                    probe_dur = max(0.2, wait_for) if wait_for > 0 else 0.2
                    if self.stop_requested and sample_count > 0:
                        break
                    if not self.stop_requested:
                        pids = [p["pid"] for p in prev_snap["processes"]]
                        perf_t0 = time.monotonic()
                        perf_yield = probe_sched_yield_perf(pids, duration_sec=probe_dur)
                        perf_t1 = time.monotonic()
                        if perf_yield[0] is not None:
                            perf_observed_sec = max(0.0, perf_t1 - perf_t0)
                else:
                    if wait_for > 0:
                        self._sleep_interruptible(wait_for)
                    if self.stop_requested and sample_count > 0:
                        break

                curr_snap = self._take_raw_snapshot()
                sample = self._build_interval_sample(
                    prev_snap, curr_snap, kubectl_meta, perf_yield=perf_yield
                )
                dt = sample["dt_sec"] or 0.0
                acc_window_dt += dt

                prev_rm = prev_snap["raw_metrics"]
                curr_rm = curr_snap["raw_metrics"]
                prev_ok = prev_rm.get("ok_endpoints")
                curr_ok = curr_rm.get("ok_endpoints")

                # Accumulate per-series delta histograms across window (reset- & recovery-safe, O(1))
                acc_api_all = add_histogram_buckets(
                    acc_api_all,
                    diff_histogram_series(
                        prev_rm["api_all_series"], curr_rm["api_all_series"], prev_ok, curr_ok
                    ),
                )
                acc_api_writes = add_histogram_buckets(
                    acc_api_writes,
                    diff_histogram_series(
                        prev_rm["api_writes_series"], curr_rm["api_writes_series"], prev_ok, curr_ok
                    ),
                )
                acc_api_reads = add_histogram_buckets(
                    acc_api_reads,
                    diff_histogram_series(
                        prev_rm["api_reads_series"], curr_rm["api_reads_series"], prev_ok, curr_ok
                    ),
                )
                acc_etcd = add_histogram_buckets(
                    acc_etcd,
                    diff_histogram_series(
                        prev_rm["etcd_series"], curr_rm["etcd_series"], prev_ok, curr_ok
                    ),
                )
                acc_etcd_ops = add_op_buckets(
                    acc_etcd_ops,
                    etcd_op_buckets(prev_rm["etcd_series"], curr_rm["etcd_series"], prev_ok, curr_ok),
                )
                acc_wal = add_histogram_buckets(
                    acc_wal,
                    diff_histogram_series(
                        prev_rm["wal_fsync_series"], curr_rm["wal_fsync_series"], prev_ok, curr_ok
                    ),
                )
                acc_pleg = add_histogram_buckets(
                    acc_pleg,
                    diff_histogram_series(
                        prev_rm["pleg_series"], curr_rm["pleg_series"], prev_ok, curr_ok
                    ),
                )
                if sample["latency"]["api"]["error_5xx_count"] is not None:
                    acc_api_5xx += sample["latency"]["api"]["error_5xx_count"]
                    acc_has_5xx = True
                sy_sample = sample["cpu_and_scheduling"]["sched_yield_count"]
                sy_src_sample = sample["cpu_and_scheduling"]["sched_yield_source"]
                if sy_sample is not None:
                    acc_sched_yield += sy_sample
                    acc_has_sched_yield = True
                    acc_sched_yield_src = sy_src_sample
                    if sy_src_sample == "perf_stat":
                        acc_sched_yield_observed_sec += min(dt, perf_observed_sec) if dt > 0 else perf_observed_sec
                    else:
                        acc_sched_yield_observed_sec += dt
                else:
                    acc_sched_yield_missing_intervals += 1

                mp = sample["memory_process"]
                if mp.get("pss_approximate"):
                    any_pss_approx = True
                max_pss_missing = max(max_pss_missing, safe_int(mp.get("pss_missing_processes"), 0))
                sm_cnt = mp.get("smaps_rollup_processes")
                if sm_cnt is not None:
                    min_smaps_procs = (
                        safe_int(sm_cnt, 0)
                        if min_smaps_procs is None
                        else min(min_smaps_procs, safe_int(sm_cnt, 0))
                    )
                if sample["cpu_and_scheduling"].get("wakeups_source") == "voluntary_switches_proxy":
                    any_proxy_wakeups = True
                cg_s = sample["memory_cgroup_v2"]
                if cg_s.get("available") and cg_s.get("cgroup_coverage_complete") is False:
                    any_cg_incomplete = True
                    for pth in cg_s.get("incomplete_cgroups") or []:
                        if pth not in all_incomplete_cgroups:
                            all_incomplete_cgroups.append(pth)
                eb_s = sample["ebpf_networking"]
                if eb_s.get("available") and eb_s.get("memlock_complete") is False:
                    any_ebpf_incomplete = True
                    max_ebpf_missing_maps = max(
                        max_ebpf_missing_maps, safe_int(eb_s.get("memlock_missing_maps"), 0)
                    )

                _record_ts_sample(ts_trackers, sample)
                _record_role_sample(role_trackers, sample)
                sample_count += 1
                last_sample = sample
                last_snap = curr_snap
                prev_snap = curr_snap
                tick += 1

                if jsonl_fh is not None:
                    jsonl_fh.write(json.dumps(sample, separators=(",", ":")) + "\n")
                    jsonl_fh.flush()
                    os.fsync(jsonl_fh.fileno())

                # Periodic checkpoint
                if (
                    output_path is not None
                    and self.args.checkpoint_every > 0
                    and sample_count % self.args.checkpoint_every == 0
                ):
                    ckpt = self._build_continuous_report(
                        started_wall,
                        started_mono,
                        duration_sec,
                        interval_sec,
                        host_info,
                        kubectl_meta,
                        last_snap,
                        last_sample,
                        sample_count,
                        ts_trackers,
                        role_trackers,
                        samples_path,
                        acc_api_all,
                        acc_api_writes,
                        acc_api_reads,
                        acc_etcd,
                        acc_wal,
                        acc_pleg,
                        acc_api_5xx if acc_has_5xx else None,
                        acc_sched_yield if acc_has_sched_yield else None,
                        acc_sched_yield_src,
                        acc_window_dt,
                        acc_sched_yield_observed_sec=acc_sched_yield_observed_sec,
                        acc_sched_yield_missing_intervals=acc_sched_yield_missing_intervals,
                        acc_etcd_ops=acc_etcd_ops,
                        any_pss_approx=any_pss_approx,
                        max_pss_missing=max_pss_missing,
                        min_smaps_procs=min_smaps_procs,
                        any_proxy_wakeups=any_proxy_wakeups,
                        any_cg_incomplete=any_cg_incomplete,
                        all_incomplete_cgroups=all_incomplete_cgroups,
                        any_ebpf_incomplete=any_ebpf_incomplete,
                        max_ebpf_missing_maps=max_ebpf_missing_maps,
                        interrupted=False,
                    )
                    atomic_write_json(output_path, ckpt, pretty=self.args.pretty)

                if time.monotonic() >= deadline:
                    break

            # If interrupted before first interval elapsed, emit a 1-sample checkpoint
            # and persist it to JSONL BEFORE closing the stream.
            if last_sample is None:
                last_sample = self._build_interval_sample(None, prev_snap, kubectl_meta)
                mp = last_sample["memory_process"]
                if mp.get("pss_approximate"):
                    any_pss_approx = True
                max_pss_missing = max(max_pss_missing, safe_int(mp.get("pss_missing_processes"), 0))
                sm_cnt = mp.get("smaps_rollup_processes")
                if sm_cnt is not None:
                    min_smaps_procs = safe_int(sm_cnt, 0)
                if last_sample["cpu_and_scheduling"].get("wakeups_source") == "voluntary_switches_proxy":
                    any_proxy_wakeups = True
                cg_s = last_sample["memory_cgroup_v2"]
                if cg_s.get("available") and cg_s.get("cgroup_coverage_complete") is False:
                    any_cg_incomplete = True
                    for pth in cg_s.get("incomplete_cgroups") or []:
                        if pth not in all_incomplete_cgroups:
                            all_incomplete_cgroups.append(pth)
                eb_s = last_sample["ebpf_networking"]
                if eb_s.get("available") and eb_s.get("memlock_complete") is False:
                    any_ebpf_incomplete = True
                    max_ebpf_missing_maps = max(
                        max_ebpf_missing_maps, safe_int(eb_s.get("memlock_missing_maps"), 0)
                    )
                _record_ts_sample(ts_trackers, last_sample)
                _record_role_sample(role_trackers, last_sample)
                sample_count = 1
                if jsonl_fh is not None:
                    jsonl_fh.write(json.dumps(last_sample, separators=(",", ":")) + "\n")
                    jsonl_fh.flush()
                    os.fsync(jsonl_fh.fileno())
        finally:
            if jsonl_fh is not None:
                try:
                    jsonl_fh.flush()
                    os.fsync(jsonl_fh.fileno())
                except OSError:
                    pass
                jsonl_fh.close()
                if samples_path is not None:
                    _fsync_dir(samples_path.parent)

        report = self._build_continuous_report(
            started_wall,
            started_mono,
            duration_sec,
            interval_sec,
            host_info,
            kubectl_meta,
            last_snap,
            last_sample,
            sample_count,
            ts_trackers,
            role_trackers,
            samples_path,
            acc_api_all,
            acc_api_writes,
            acc_api_reads,
            acc_etcd,
            acc_wal,
            acc_pleg,
            acc_api_5xx if acc_has_5xx else None,
            acc_sched_yield if acc_has_sched_yield else None,
            acc_sched_yield_src,
            acc_window_dt,
            acc_sched_yield_observed_sec=acc_sched_yield_observed_sec,
            acc_sched_yield_missing_intervals=acc_sched_yield_missing_intervals,
            acc_etcd_ops=acc_etcd_ops,
            any_pss_approx=any_pss_approx,
            max_pss_missing=max_pss_missing,
            min_smaps_procs=min_smaps_procs,
            any_proxy_wakeups=any_proxy_wakeups,
            any_cg_incomplete=any_cg_incomplete,
            all_incomplete_cgroups=all_incomplete_cgroups,
            any_ebpf_incomplete=any_ebpf_incomplete,
            max_ebpf_missing_maps=max_ebpf_missing_maps,
            interrupted=self.stop_requested,
        )
        return report

    def _build_continuous_report(
        self,
        started_wall: str,
        started_mono: float,
        duration_sec: float,
        interval_sec: float,
        host_info: Dict[str, Any],
        kubectl_meta: Dict[str, Any],
        last_snap: Dict[str, Any],
        last_sample: Dict[str, Any],
        sample_count: int,
        ts_trackers: Dict[str, StreamingStats],
        role_trackers: Dict[str, Dict[str, StreamingStats]],
        samples_path: Optional[pathlib.Path],
        acc_api_all: Dict[float, float],
        acc_api_writes: Dict[float, float],
        acc_api_reads: Dict[float, float],
        acc_etcd: Dict[float, float],
        acc_wal: Dict[float, float],
        acc_pleg: Dict[float, float],
        acc_api_5xx: Optional[float],
        acc_sched_yield: Optional[int],
        acc_sched_yield_src: Optional[str],
        acc_window_dt: float,
        *,
        acc_sched_yield_observed_sec: float = 0.0,
        acc_sched_yield_missing_intervals: int = 0,
        acc_etcd_ops: Optional[Dict[str, Dict[float, float]]] = None,
        any_pss_approx: bool,
        max_pss_missing: int,
        min_smaps_procs: Optional[int],
        any_proxy_wakeups: bool,
        any_cg_incomplete: bool = False,
        all_incomplete_cgroups: Optional[Sequence[str]] = None,
        any_ebpf_incomplete: bool = False,
        max_ebpf_missing_maps: int = 0,
        interrupted: bool,
    ) -> Dict[str, Any]:
        version, version_src = self._resolve_version(
            last_snap["detected_target"], kubectl_meta, last_snap["raw_metrics"]
        )
        summary = _sample_to_summary(last_sample)

        # Replace steady-state summary gauges with medians (p50) consistently across
        # by_role and summary totals so by_role always sums cleanly to summary totals.
        def med(key: str) -> Optional[float]:
            return ts_trackers[key].quantile(0.50)

        mp = summary["memory_process"]
        by_role = mp["by_role"]
        role_mem_fields = (
            "pss_bytes",
            "pss_anon_bytes",
            "pss_file_bytes",
            "rss_bytes",
            "private_dirty_bytes",
        )
        for role, field_map in role_trackers.items():
            if role not in by_role:
                continue
            for field in role_mem_fields:
                mval = field_map[field].quantile(0.50)
                if mval is not None:
                    by_role[role][field] = int(round(mval))

        mp["total_plumbing_pss_bytes"] = sum(v["pss_bytes"] for v in by_role.values())
        mp["total_plumbing_rss_bytes"] = sum(v["rss_bytes"] for v in by_role.values())
        mp["total_plumbing_pss_anon_bytes"] = sum(v["pss_anon_bytes"] for v in by_role.values())
        mp["total_plumbing_pss_file_bytes"] = sum(v["pss_file_bytes"] for v in by_role.values())
        mp["total_plumbing_private_dirty_bytes"] = sum(
            v["private_dirty_bytes"] for v in by_role.values()
        )
        mp["total_plumbing_excl_dns_pss_bytes"] = (
            mp["total_plumbing_pss_bytes"]
            - by_role["dns"]["pss_bytes"]
            - by_role["aux_system"]["pss_bytes"]
        )
        mp["total_plumbing_excl_dns_rss_bytes"] = (
            mp["total_plumbing_rss_bytes"]
            - by_role["dns"]["rss_bytes"]
            - by_role["aux_system"]["rss_bytes"]
        )
        if med("rk_dns_pss_bytes") is not None:
            rk_dns_med = int(round(med("rk_dns_pss_bytes")))  # type: ignore[arg-type]
            mp["rk_dns_pss_bytes"] = min(rk_dns_med, by_role["dns"]["pss_bytes"])
            mp["external_dns_pss_bytes"] = max(0, by_role["dns"]["pss_bytes"] - mp["rk_dns_pss_bytes"])
            mp["total_plumbing_with_rk_dns_pss_bytes"] = (
                mp["total_plumbing_excl_dns_pss_bytes"] + mp["rk_dns_pss_bytes"]
            )
        if any_pss_approx:
            mp["pss_approximate"] = True
        mp["pss_missing_processes"] = max(
            safe_int(mp.get("pss_missing_processes"), 0), max_pss_missing
        )
        if min_smaps_procs is not None:
            mp["smaps_rollup_processes"] = min(
                safe_int(mp.get("smaps_rollup_processes"), min_smaps_procs), min_smaps_procs
            )

        # Keep shim_accounting consistent with median by_role values
        summary["shim_accounting"]["shim_total_pss_bytes"] = by_role["pod_shim"]["pss_bytes"]
        summary["shim_accounting"]["shim_total_rss_bytes"] = by_role["pod_shim"]["rss_bytes"]
        summary["shim_accounting"]["shim_total_private_dirty_bytes"] = by_role["pod_shim"][
            "private_dirty_bytes"
        ]
        summary["shim_accounting"]["runtime_daemon_pss_bytes"] = by_role["runtime_daemon"][
            "pss_bytes"
        ]
        summary["shim_accounting"]["runtime_daemon_rss_bytes"] = by_role["runtime_daemon"][
            "rss_bytes"
        ]
        if med("per_pod_shim_pss_bytes") is not None:
            summary["shim_accounting"]["per_pod_shim_pss_bytes"] = round_opt(
                med("per_pod_shim_pss_bytes"), 2
            )
        # Per-pod runtime share = median of per-interval (runtime PSS / that interval's pod count) ratios, so
        # the denominator is always the pod count observed alongside the memory (Astra R4 P1-5).
        if med("per_pod_runtime_amortized_pss_bytes") is not None:
            summary["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"] = round_opt(
                med("per_pod_runtime_amortized_pss_bytes"), 2
            )

        # Keep cgroup v2 & eBPF steady-state gauges aligned with medians
        cg = summary["memory_cgroup_v2"]
        if cg.get("available"):
            for ts_key, cg_field in (
                ("cgroup_anon_bytes", "anon_bytes"),
                ("cgroup_file_bytes", "file_bytes"),
                ("cgroup_shmem_bytes", "shmem_bytes"),
                ("cgroup_slab_unreclaimable_bytes", "slab_unreclaimable_bytes"),
                ("cgroup_sock_bytes", "sock_bytes"),
                ("cgroup_pagetables_bytes", "pagetables_bytes"),
            ):
                mval = med(ts_key)
                if mval is not None:
                    cg[cg_field] = int(round(mval))
        if any_cg_incomplete:
            cg["cgroup_coverage_complete"] = False
            cg["incomplete_cgroups"] = list(all_incomplete_cgroups or cg.get("incomplete_cgroups") or [])
        if summary["ebpf_networking"].get("available") and med("ebpf_memlock_bytes") is not None:
            summary["ebpf_networking"]["total_memlock_bytes"] = int(
                round(med("ebpf_memlock_bytes"))  # type: ignore[arg-type]
            )
        if any_ebpf_incomplete:
            summary["ebpf_networking"]["memlock_complete"] = False
            summary["ebpf_networking"]["memlock_missing_maps"] = max(
                safe_int(summary["ebpf_networking"].get("memlock_missing_maps"), 0),
                max_ebpf_missing_maps,
            )

        if med("alloc_bytes_per_sec") is not None:
            summary["alloc_churn"]["alloc_bytes_per_sec"] = round_opt(
                med("alloc_bytes_per_sec"), 2
            )
        if med("pleg_relist_rate_per_sec") is not None:
            summary["pleg"]["relist_rate_per_sec"] = round_opt(
                med("pleg_relist_rate_per_sec"), 4
            )
        if med("idle_cpu_percent_of_one_core") is not None:
            summary["cpu_and_scheduling"]["idle_cpu_percent_of_one_core"] = round_opt(
                med("idle_cpu_percent_of_one_core"), 4
            )
        if med("wakeups_per_sec") is not None:
            summary["cpu_and_scheduling"]["wakeups_per_sec"] = round_opt(
                med("wakeups_per_sec"), 4
            )
        if any_proxy_wakeups:
            summary["cpu_and_scheduling"]["wakeups_source"] = "voluntary_switches_proxy"

        if acc_sched_yield is not None:
            summary["cpu_and_scheduling"]["sched_yield_count"] = acc_sched_yield
            summary["cpu_and_scheduling"]["sched_yield_source"] = acc_sched_yield_src
            summary["cpu_and_scheduling"]["sched_yield_rate_per_sec"] = (
                round(acc_sched_yield / acc_window_dt, 4) if acc_window_dt > 0 else None
            )
            if acc_window_dt > 0:
                raw_cov = acc_sched_yield_observed_sec / acc_window_dt
                if acc_sched_yield_src == "perf_stat":
                    cov_complete = (acc_sched_yield_missing_intervals == 0) and (raw_cov >= 0.95)
                else:
                    cov_complete = acc_sched_yield_missing_intervals == 0
                cov_frac = round(min(1.0, raw_cov) if cov_complete else min(0.9999, raw_cov), 4)
            else:
                cov_complete = acc_sched_yield_missing_intervals == 0
                cov_frac = 1.0 if cov_complete else 0.0
            summary["cpu_and_scheduling"]["sched_yield_observed_sec"] = round(
                acc_sched_yield_observed_sec, 3
            )
            summary["cpu_and_scheduling"]["sched_yield_coverage_fraction"] = cov_frac
            summary["cpu_and_scheduling"]["sched_yield_coverage_complete"] = cov_complete

        # Full-window aggregated delta histograms for latency
        if acc_api_all:
            summary["latency"]["api"]["available"] = True
            summary["latency"]["api"]["window"] = "delta_window"
            summary["latency"]["api"]["all"] = summarize_histogram_ms(
                acc_api_all, acc_window_dt if acc_window_dt > 0 else None
            )
            summary["latency"]["api"]["writes"] = summarize_histogram_ms(
                acc_api_writes, acc_window_dt if acc_window_dt > 0 else None
            )
            summary["latency"]["api"]["reads"] = summarize_histogram_ms(
                acc_api_reads, acc_window_dt if acc_window_dt > 0 else None
            )
            if acc_api_5xx is not None:
                summary["latency"]["api"]["error_5xx_count"] = int(round(acc_api_5xx))
                summary["latency"]["api"]["error_5xx_rate_per_sec"] = (
                    round(acc_api_5xx / acc_window_dt, 4) if acc_window_dt > 0 else None
                )
        if acc_etcd:
            es = summarize_histogram_ms(acc_etcd, acc_window_dt if acc_window_dt > 0 else None)
            summary["latency"]["etcd"]["available"] = True
            summary["latency"]["etcd"]["window"] = "delta_window"
            summary["latency"]["etcd"]["p50_ms"] = es["p50_ms"]
            summary["latency"]["etcd"]["p95_ms"] = es["p95_ms"]
            summary["latency"]["etcd"]["p99_ms"] = es["p99_ms"]
            summary["latency"]["etcd"]["count"] = es["count"]
            summary["latency"]["etcd"]["rate_per_sec"] = es["rate_per_sec"]
            if acc_wal:
                summary["latency"]["etcd"]["wal_fsync"] = summarize_histogram_ms(
                    acc_wal, acc_window_dt if acc_window_dt > 0 else None
                )
            if acc_etcd_ops is not None:
                summary["latency"]["etcd_mutations"] = etcd_mutations_summary(
                    acc_etcd_ops,
                    acc_window_dt if acc_window_dt > 0 else None,
                    summary["latency"]["etcd"].get("metric_name"),
                    "delta_window",
                )
        if acc_pleg:
            ps = summarize_histogram_ms(acc_pleg, acc_window_dt if acc_window_dt > 0 else None)
            summary["pleg"]["relist_p50_ms"] = ps["p50_ms"]
            summary["pleg"]["relist_p95_ms"] = ps["p95_ms"]
            summary["pleg"]["relist_p99_ms"] = ps["p99_ms"]

        return self._assemble_report(
            mode="continuous",
            detected_target=last_snap["detected_target"],
            version=version,
            version_source=version_src,
            host_info=host_info,
            started_wall=started_wall,
            ended_wall=utc_now_iso(),
            duration_requested=duration_sec,
            duration_actual=time.monotonic() - started_mono,
            interval_sec=interval_sec,
            sample_count=sample_count,
            interrupted=interrupted,
            samples_jsonl_path=str(samples_path) if samples_path else None,
            summary=summary,
            timeseries_stats={k: v.to_dict() for k, v in ts_trackers.items()},
            processes=last_snap["processes"],
            cgroups=last_snap["cgroup_entries"],
            warnings=_collect_warnings(
                {
                    **last_sample,
                    "memory_process": mp,
                    "memory_cgroup_v2": cg,
                    "ebpf_networking": summary["ebpf_networking"],
                    "cpu_and_scheduling": summary["cpu_and_scheduling"],
                },
                kubectl_meta,
            ),
        )

    def _assemble_report(
        self,
        *,
        mode: str,
        detected_target: str,
        version: Optional[str],
        version_source: Optional[str],
        host_info: Dict[str, Any],
        started_wall: str,
        ended_wall: str,
        duration_requested: float,
        duration_actual: float,
        interval_sec: float,
        sample_count: int,
        interrupted: bool,
        samples_jsonl_path: Optional[str],
        summary: Dict[str, Any],
        timeseries_stats: Dict[str, Any],
        processes: Sequence[Dict[str, Any]],
        cgroups: Sequence[Dict[str, Any]],
        warnings: List[str],
    ) -> Dict[str, Any]:
        # Strip internal tick counters and NEVER serialize raw cmdline arguments
        # so K3s tokens, datastore passwords, or secret flags never leak into artifacts.
        clean_procs = [
            {
                "pid": p["pid"],
                "ppid": p["ppid"],
                "comm": p["comm"],
                "role": p["role"],
                "threads": p["threads"],
                "open_fds": p["open_fds"],
                "cgroup_v2_path": p["cgroup_v2_path"],
                "memory_source": p["memory_source"],
                "memory_fallback_reason": p["memory_fallback_reason"],
                "memory": p["memory"],
            }
            for p in processes
        ]
        report: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "harness_version": HARNESS_VERSION,
            "captured_at_utc": ended_wall,
            "mode": mode,
            "target": {
                "requested": self.args.target,
                "detected": detected_target,
                "version": version,
                "version_source": version_source,
                "node_role": self.args.node_role,
                "node_count": self.args.cluster_nodes,
            },
            "host": host_info,
            "capture": {
                "started_at_utc": started_wall,
                "ended_at_utc": ended_wall,
                "duration_requested_sec": round(duration_requested, 3),
                "duration_actual_sec": round(duration_actual, 3),
                "interval_sec": round(interval_sec, 3),
                "sample_count": sample_count,
                "interrupted": interrupted,
                "samples_jsonl_path": samples_jsonl_path,
            },
            "summary": summary,
            "timeseries_stats": timeseries_stats,
            "processes": clean_procs,
            "cgroups": list(cgroups),
            "warnings": warnings,
        }
        allow_skips = bool(getattr(self.args, "allow_skips", False))
        report["budget_checks"] = evaluate_budgets(report, allow_skips=allow_skips)
        return report


def _create_ts_trackers() -> Dict[str, StreamingStats]:
    keys = (
        "total_plumbing_pss_bytes",
        "total_plumbing_rss_bytes",
        "total_plumbing_pss_anon_bytes",
        "total_plumbing_pss_file_bytes",
        "total_plumbing_private_dirty_bytes",
        "total_plumbing_excl_dns_pss_bytes",
        "total_plumbing_excl_dns_rss_bytes",
        "rk_dns_pss_bytes",
        "per_pod_shim_pss_bytes",
        "per_pod_runtime_amortized_pss_bytes",
        "api_p50_ms",
        "api_p95_ms",
        "api_p99_ms",
        "etcd_p50_ms",
        "etcd_p95_ms",
        "etcd_p99_ms",
        "synthetic_probe_p95_ms",
        "alloc_bytes_per_sec",
        "pleg_relist_rate_per_sec",
        "idle_cpu_percent_of_one_core",
        "wakeups_per_sec",
        "cgroup_anon_bytes",
        "cgroup_file_bytes",
        "cgroup_shmem_bytes",
        "cgroup_slab_unreclaimable_bytes",
        "cgroup_sock_bytes",
        "cgroup_pagetables_bytes",
        "ebpf_memlock_bytes",
    )
    return {k: StreamingStats() for k in keys}


def _create_role_trackers() -> Dict[str, Dict[str, StreamingStats]]:
    roles = ("control_plane", "runtime_daemon", "pod_shim", "dns", "aux_system", "other")
    fields = ("pss_bytes", "pss_anon_bytes", "pss_file_bytes", "rss_bytes", "private_dirty_bytes")
    return {r: {f: StreamingStats() for f in fields} for r in roles}


def _record_role_sample(
    role_trackers: Dict[str, Dict[str, StreamingStats]], sample: Dict[str, Any]
) -> None:
    by_role = (sample.get("memory_process") or {}).get("by_role") or {}
    for role, field_map in role_trackers.items():
        rdata = by_role.get(role) or {}
        for field, st in field_map.items():
            st.add(rdata.get(field))


def _record_ts_sample(trackers: Dict[str, StreamingStats], sample: Dict[str, Any]) -> None:
    mp = sample["memory_process"]
    cg = sample["memory_cgroup_v2"]
    sh = sample["shim_accounting"]
    lat = sample["latency"]
    al = sample["alloc_churn"]
    pl = sample["pleg"]
    eb = sample["ebpf_networking"]
    cp = sample["cpu_and_scheduling"]

    trackers["total_plumbing_pss_bytes"].add(mp.get("total_plumbing_pss_bytes"))
    trackers["total_plumbing_rss_bytes"].add(mp.get("total_plumbing_rss_bytes"))
    trackers["total_plumbing_pss_anon_bytes"].add(mp.get("total_plumbing_pss_anon_bytes"))
    trackers["total_plumbing_pss_file_bytes"].add(mp.get("total_plumbing_pss_file_bytes"))
    trackers["total_plumbing_private_dirty_bytes"].add(mp.get("total_plumbing_private_dirty_bytes"))
    trackers["total_plumbing_excl_dns_pss_bytes"].add(mp.get("total_plumbing_excl_dns_pss_bytes"))
    trackers["total_plumbing_excl_dns_rss_bytes"].add(mp.get("total_plumbing_excl_dns_rss_bytes"))
    trackers["rk_dns_pss_bytes"].add(mp.get("rk_dns_pss_bytes"))
    trackers["per_pod_shim_pss_bytes"].add(sh.get("per_pod_shim_pss_bytes"))
    trackers["per_pod_runtime_amortized_pss_bytes"].add(sh.get("per_pod_runtime_amortized_pss_bytes"))

    api_all = (lat.get("api") or {}).get("all") or {}
    trackers["api_p50_ms"].add(api_all.get("p50_ms"))
    trackers["api_p95_ms"].add(api_all.get("p95_ms"))
    trackers["api_p99_ms"].add(api_all.get("p99_ms"))
    etcd = lat.get("etcd") or {}
    trackers["etcd_p50_ms"].add(etcd.get("p50_ms"))
    trackers["etcd_p95_ms"].add(etcd.get("p95_ms"))
    trackers["etcd_p99_ms"].add(etcd.get("p99_ms"))
    trackers["synthetic_probe_p95_ms"].add((lat.get("synthetic_probe") or {}).get("p95_ms"))

    trackers["alloc_bytes_per_sec"].add(al.get("alloc_bytes_per_sec"))
    trackers["pleg_relist_rate_per_sec"].add(pl.get("relist_rate_per_sec"))
    trackers["idle_cpu_percent_of_one_core"].add(cp.get("idle_cpu_percent_of_one_core"))
    trackers["wakeups_per_sec"].add(cp.get("wakeups_per_sec"))

    trackers["cgroup_anon_bytes"].add(cg.get("anon_bytes"))
    trackers["cgroup_file_bytes"].add(cg.get("file_bytes"))
    trackers["cgroup_shmem_bytes"].add(cg.get("shmem_bytes"))
    trackers["cgroup_slab_unreclaimable_bytes"].add(cg.get("slab_unreclaimable_bytes"))
    trackers["cgroup_sock_bytes"].add(cg.get("sock_bytes"))
    trackers["cgroup_pagetables_bytes"].add(cg.get("pagetables_bytes"))
    trackers["ebpf_memlock_bytes"].add(eb.get("total_memlock_bytes"))


def _sample_to_summary(sample: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "memory_process": json.loads(json.dumps(sample["memory_process"])),
        "memory_cgroup_v2": json.loads(json.dumps(sample["memory_cgroup_v2"])),
        "shim_accounting": json.loads(json.dumps(sample["shim_accounting"])),
        "latency": json.loads(json.dumps(sample["latency"])),
        "alloc_churn": json.loads(json.dumps(sample["alloc_churn"])),
        "pleg": json.loads(json.dumps(sample["pleg"])),
        "ebpf_networking": json.loads(json.dumps(sample["ebpf_networking"])),
        "cpu_and_scheduling": json.loads(json.dumps(sample["cpu_and_scheduling"])),
    }


def _collect_warnings(sample: Dict[str, Any], kubectl_meta: Dict[str, Any]) -> List[str]:
    warnings: List[str] = []
    mp = sample["memory_process"]
    if mp["process_count"] == 0:
        warnings.append("no target processes matched in /proc")
    elif mp.get("core_process_count") == 0:
        warnings.append("no core control_plane/runtime_daemon/pod_shim processes matched in /proc")
    if mp.get("pss_approximate"):
        n_approx = safe_int(mp.get("pss_approximate_processes"), 0)
        warnings.append(
            f"PSS is approximate: {n_approx} process(es) fell back to /proc/<pid>/status (smaps_rollup unavailable)"
        )
    if safe_int(mp.get("pss_missing_processes"), 0) > 0:
        warnings.append(
            f"PSS missing for {mp['pss_missing_processes']} process(es) (unreadable /proc/<pid>/smaps_rollup and status)"
        )
    if not sample["memory_cgroup_v2"]["available"]:
        warnings.append(f"cgroup_v2 unavailable: {sample['memory_cgroup_v2']['reason']}")
    elif sample["memory_cgroup_v2"].get("cgroup_coverage_complete") is False:
        inc_cgs = sample["memory_cgroup_v2"].get("incomplete_cgroups") or []
        warnings.append(
            f"cgroup_v2 coverage incomplete for target cgroup(s): {', '.join(str(p) for p in inc_cgs)}"
        )
    if not sample["ebpf_networking"]["available"]:
        warnings.append(f"ebpf_networking unavailable: {sample['ebpf_networking']['reason']}")
    elif sample["ebpf_networking"].get("memlock_complete") is False:
        warnings.append(
            f"ebpf_networking bytes_memlock incomplete ({sample['ebpf_networking'].get('memlock_missing_maps', 'some')} map(s) fell back to estimated bytes)"
        )
    if sample["cpu_and_scheduling"].get("wakeups_source") == "voluntary_switches_proxy":
        warnings.append(
            "wakeups_per_sec fell back to voluntary_ctxt_switches proxy (se.statistics.nr_wakeups unavailable)"
        )
    if sample["cpu_and_scheduling"].get("sched_yield_coverage_complete") is False:
        cov = sample["cpu_and_scheduling"].get("sched_yield_coverage_fraction")
        warnings.append(
            f"sched_yield sampling coverage incomplete (coverage_fraction={cov})"
        )
    if not kubectl_meta["available"] and kubectl_meta["reason"] != "disabled_by_flag":
        warnings.append(f"kubectl metadata unavailable: {kubectl_meta['reason']}")
    for sc in sample.get("metrics_scrapes") or []:
        if not sc["ok"]:
            clean_u = sanitize_url(sc.get("url"))
            clean_e = sanitize_error_text(str(sc.get("error")), sc.get("url"))
            warnings.append(f"metrics scrape failed ({clean_u}): {clean_e}")
    return warnings


# ---------------------------------------------------------------------------
# Multi-Node Cluster Merge (--merge)
# ---------------------------------------------------------------------------


def _merge_etcd_mutations(reports: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Worst-node merge of latency.etcd_mutations (absent on reports from an older harness)."""
    parts = [r["summary"]["latency"].get("etcd_mutations") or {} for r in reports]
    avail = any(p.get("available") for p in parts)

    def _nums(key: str) -> List[float]:
        return [float(p[key]) for p in parts if safe_float(p.get(key)) is not None]

    def _max_opt(key: str) -> Optional[float]:
        n = _nums(key)
        return max(n) if n else None

    def _sum_opt(key: str) -> Optional[float]:
        n = _nums(key)
        return sum(n) if n else None

    seen: Dict[str, int] = {}
    for p in parts:
        for op, n in (p.get("ops_seen") or {}).items():
            seen[op] = seen.get(op, 0) + int(n)
    return {
        "available": avail,
        "reason": None if avail else "unavailable_on_all_nodes",
        "window": "merged_worst_node",
        "metric_name": next((p.get("metric_name") for p in parts if p.get("metric_name")), None),
        "ops_included": list(ETCD_MUTATION_OPS),
        "ops_seen": dict(sorted(seen.items())),
        "p50_ms": round_opt(_max_opt("p50_ms"), 3),
        "p95_ms": round_opt(_max_opt("p95_ms"), 3),
        "p99_ms": round_opt(_max_opt("p99_ms"), 3),
        "count": None if _sum_opt("count") is None else int(round(_sum_opt("count") or 0.0)),
        "rate_per_sec": round_opt(_sum_opt("rate_per_sec"), 4),
    }


def merge_node_reports(
    reports: Sequence[Dict[str, Any]],
    allow_duplicate_nodes: bool = False,
    allow_skips: bool = False,
) -> Dict[str, Any]:
    """Merge per-node schema_version=1 reports into one cluster-wide report (e.g. 3-node HA)."""
    if not reports:
        raise ValueError("No reports provided to merge")
    for idx, r in enumerate(reports):
        if r.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(
                f"Report #{idx} has unsupported schema_version={r.get('schema_version')!r}"
            )
        if r.get("mode") == "merged_cluster":
            raise ValueError(
                f"Report #{idx} is already a merged_cluster report; pass individual per-node reports to --merge"
            )

    hostnames = [str((r.get("host") or {}).get("hostname") or "").strip() for r in reports]
    if not allow_duplicate_nodes:
        seen_hosts: Set[str] = set()
        dups: List[str] = []
        for idx, h in enumerate(hostnames):
            if not h:
                raise ValueError(
                    f"Report #{idx} is missing host.hostname; cannot verify unique node identities "
                    "(pass --allow-duplicate-nodes to override)"
                )
            if h in seen_hosts and h not in dups:
                dups.append(h)
            seen_hosts.add(h)
        if dups:
            raise ValueError(
                f"Duplicate node identities in --merge: {', '.join(dups)} "
                "(pass --allow-duplicate-nodes to override)"
            )

    def _sum_opt(vals: Iterable[Optional[float]]) -> Optional[float]:
        nums = [float(v) for v in vals if safe_float(v) is not None]
        return sum(nums) if nums else None

    def _max_opt(vals: Iterable[Optional[float]]) -> Optional[float]:
        nums = [float(v) for v in vals if safe_float(v) is not None]
        return max(nums) if nums else None

    def _int_sum(vals: Iterable[Optional[float]]) -> Optional[int]:
        s = _sum_opt(vals)
        return int(round(s)) if s is not None else None

    roles = ("control_plane", "runtime_daemon", "pod_shim", "dns", "aux_system", "other")
    by_role: Dict[str, Dict[str, Any]] = {}
    for role in roles:
        by_role[role] = {
            "count": sum(
                int((r["summary"]["memory_process"]["by_role"].get(role) or {}).get("count") or 0)
                for r in reports
            ),
            "pss_bytes": sum(
                int((r["summary"]["memory_process"]["by_role"].get(role) or {}).get("pss_bytes") or 0)
                for r in reports
            ),
            "pss_anon_bytes": sum(
                int((r["summary"]["memory_process"]["by_role"].get(role) or {}).get("pss_anon_bytes") or 0)
                for r in reports
            ),
            "pss_file_bytes": sum(
                int((r["summary"]["memory_process"]["by_role"].get(role) or {}).get("pss_file_bytes") or 0)
                for r in reports
            ),
            "rss_bytes": sum(
                int((r["summary"]["memory_process"]["by_role"].get(role) or {}).get("rss_bytes") or 0)
                for r in reports
            ),
            "private_dirty_bytes": sum(
                int((r["summary"]["memory_process"]["by_role"].get(role) or {}).get("private_dirty_bytes") or 0)
                for r in reports
            ),
        }

    total_pss = sum(r["summary"]["memory_process"]["total_plumbing_pss_bytes"] for r in reports)
    total_rss = sum(r["summary"]["memory_process"]["total_plumbing_rss_bytes"] for r in reports)
    excl_dns_pss = sum(
        r["summary"]["memory_process"].get(
            "total_plumbing_excl_dns_pss_bytes",
            r["summary"]["memory_process"]["total_plumbing_pss_bytes"],
        )
        for r in reports
    )
    excl_dns_rss = sum(
        r["summary"]["memory_process"].get(
            "total_plumbing_excl_dns_rss_bytes",
            r["summary"]["memory_process"]["total_plumbing_rss_bytes"],
        )
        for r in reports
    )
    rk_dns_pss = sum(
        safe_int(r["summary"]["memory_process"].get("rk_dns_pss_bytes"), 0) for r in reports
    )
    ext_dns_pss = sum(
        safe_int(r["summary"]["memory_process"].get("external_dns_pss_bytes"), 0) for r in reports
    )
    with_rk_dns_pss = sum(
        safe_int(
            r["summary"]["memory_process"].get("total_plumbing_with_rk_dns_pss_bytes"),
            r["summary"]["memory_process"].get("total_plumbing_excl_dns_pss_bytes", 0),
        )
        for r in reports
    )
    merged_rk_mem_subsys: Dict[str, int] = {}
    for r in reports:
        for k, v in (r["summary"]["memory_process"].get("rustkube_memory_by_subsystem") or {}).items():
            merged_rk_mem_subsys[k] = merged_rk_mem_subsys.get(k, 0) + safe_int(v, 0)

    node_pss_assessments = [
        _assess_core_pss_reliability(r["summary"]["memory_process"], r.get("processes"))
        for r in reports
    ]
    smaps_vals = [a[2] for a in node_pss_assessments if a[2] is not None]
    any_node_zero_smaps = any(a[2] == 0 for a in node_pss_assessments)
    any_node_pss_approx = any(a[0] for a in node_pss_assessments)
    any_node_pss_unreliable = any(a[3] for a in node_pss_assessments)
    total_pss_missing = sum(a[1] for a in node_pss_assessments)
    if any_node_pss_unreliable and not any_node_pss_approx and total_pss_missing == 0 and not any_node_zero_smaps:
        # Older node report lacked both summary provenance and process records -> mark smaps_rollup_processes=0
        any_node_zero_smaps = True

    mem_proc = {
        "process_count": sum(r["summary"]["memory_process"]["process_count"] for r in reports),
        "core_process_count": sum(
            safe_int(
                r["summary"]["memory_process"].get("core_process_count"),
                r["summary"]["memory_process"]["process_count"],
            )
            for r in reports
        ),
        "smaps_rollup_processes": (
            0 if any_node_zero_smaps else (sum(safe_int(x, 0) for x in smaps_vals) if smaps_vals else None)
        ),
        "pss_approximate": any_node_pss_approx,
        "pss_approximate_processes": sum(
            max(
                safe_int(r["summary"]["memory_process"].get("pss_approximate_processes"), 0),
                1 if node_pss_assessments[idx][0] else 0,
            )
            for idx, r in enumerate(reports)
        ),
        "pss_missing_processes": total_pss_missing,
        "total_plumbing_pss_bytes": total_pss,
        "total_plumbing_rss_bytes": total_rss,
        "total_plumbing_pss_anon_bytes": sum(r["summary"]["memory_process"]["total_plumbing_pss_anon_bytes"] for r in reports),
        "total_plumbing_pss_file_bytes": sum(r["summary"]["memory_process"]["total_plumbing_pss_file_bytes"] for r in reports),
        "total_plumbing_private_dirty_bytes": sum(r["summary"]["memory_process"]["total_plumbing_private_dirty_bytes"] for r in reports),
        "total_plumbing_excl_dns_pss_bytes": excl_dns_pss,
        "total_plumbing_excl_dns_rss_bytes": excl_dns_rss,
        "rk_dns_pss_bytes": rk_dns_pss,
        "external_dns_pss_bytes": ext_dns_pss,
        "total_plumbing_with_rk_dns_pss_bytes": with_rk_dns_pss,
        "rustkube_memory_bytes": _int_sum(
            r["summary"]["memory_process"].get("rustkube_memory_bytes") for r in reports
        ),
        "rustkube_memory_by_subsystem": merged_rk_mem_subsys,
        "by_role": by_role,
    }

    cg_avail = any(r["summary"]["memory_cgroup_v2"]["available"] for r in reports)
    cg_missing_nodes: List[str] = []
    for idx, r in enumerate(reports):
        rcg = r["summary"]["memory_cgroup_v2"]
        hname = hostnames[idx] or f"node-{idx}"
        if (
            not rcg.get("available")
            or rcg.get("cgroup_coverage_complete") is False
            or bool(rcg.get("incomplete_cgroups"))
            or any(rcg.get(f) is None for f in REQUIRED_CGROUP_V2_FIELDS)
        ):
            cg_missing_nodes.append(hname)
    cg_fields = (
        "memory_current_bytes",
        "working_set_bytes",
        "anon_bytes",
        "file_bytes",
        "shmem_bytes",
        "slab_unreclaimable_bytes",
        "slab_reclaimable_bytes",
        "sock_bytes",
        "pagetables_bytes",
        "kernel_bytes",
        "kernel_stack_bytes",
    )
    mem_cg: Dict[str, Any] = {
        "available": cg_avail,
        "all_nodes_available": len(cg_missing_nodes) == 0,
        "cgroup_coverage_complete": cg_avail and len(cg_missing_nodes) == 0,
        "missing_nodes": cg_missing_nodes,
        "reason": None if cg_avail else "cgroup_v2_unavailable_on_all_nodes",
        "cgroup_count": sum(r["summary"]["memory_cgroup_v2"].get("cgroup_count") or 0 for r in reports),
    }
    for f in cg_fields:
        mem_cg[f] = _int_sum(r["summary"]["memory_cgroup_v2"].get(f) for r in reports)

    pod_count = _int_sum(r["summary"]["shim_accounting"].get("pod_count") for r in reports)
    shim_count = sum(r["summary"]["shim_accounting"]["shim_process_count"] for r in reports)
    shim_pss = sum(r["summary"]["shim_accounting"]["shim_total_pss_bytes"] for r in reports)
    shim_rss = sum(r["summary"]["shim_accounting"]["shim_total_rss_bytes"] for r in reports)
    rt_pss = sum(r["summary"]["shim_accounting"]["runtime_daemon_pss_bytes"] for r in reports)
    rt_rss = sum(r["summary"]["shim_accounting"]["runtime_daemon_rss_bytes"] for r in reports)
    detected_targets = {r["target"]["detected"] for r in reports}
    detected = next(iter(detected_targets)) if len(detected_targets) == 1 else "mixed"
    model = (
        "zero_shim"
        if (detected == "rustkube" and shim_count == 0 and shim_pss == 0 and shim_rss == 0)
        else "per_pod_shim"
    )

    # Per-pod shares are PAIRED ratios (Astra R5 P1-1): each node's `per_pod_*` is the median of its own
    # per-interval (memory / that interval's pod count) ratios, so the cluster figure is the worst node's
    # paired ratio. Dividing the summed median memory by the summed final pod counts would pair memory
    # with an unrelated denominator (e.g. 3 x 2 MiB/pod reported as ~89 KiB/pod). A node without a finite
    # paired ratio makes the cluster figure unknown (None), never silently dropped from the aggregate.
    # A zero paired ratio next to positive memory on a node with pods is a contradiction (it would hide that
    # memory, Astra R3 P1-3): the ratio is unknown, never 0.
    ratio_memory = {
        "per_pod_shim_pss_bytes": "shim_total_pss_bytes",
        "per_pod_shim_rss_bytes": "shim_total_rss_bytes",
        "per_pod_runtime_amortized_pss_bytes": "runtime_daemon_pss_bytes",
    }

    def _node_ratio_evidence(r: Dict[str, Any], field: str) -> Tuple[Optional[float], Dict[str, Any]]:
        """(node's paired per-pod share or None, what the merge verified about it).

        The evidence (Astra R7 P1) persists the capture's recorded paired median and HOW the share was
        verified as paired, so a consumer of the merged archive can re-run the median consistency check
        without the per-node captures: `paired_by` is "recorded_median" (summary == recorded p50 within
        rounding), "single_snapshot" (non-continuous capture without a recorded median: paired by
        construction) or None (not verified: the share is unknown)."""
        ev: Dict[str, Any] = {"recorded_p50": None, "paired_by": None}
        sh = r["summary"]["shim_accounting"]
        val = sh.get(field)
        if isinstance(val, bool):
            return None, ev
        f = safe_float(val)
        if f is None or not math.isfinite(f) or f < 0.0:
            return None, ev
        mem = safe_float(sh.get(ratio_memory[field]))
        if f == 0.0 and (mem or 0.0) > 0.0 and (safe_float(sh.get("pod_count")) or 0.0) > 0.0:
            return None, ev
        if field in PAIRED_MEDIAN_FIELDS and (safe_float(sh.get("pod_count")) or 0.0) > 0.0:
            # Astra R6 P1-1: only a share that IS the node's recorded paired per-interval median counts as a
            # paired ratio. A continuous capture without that median (older harness: final-snapshot share
            # only) or whose summary contradicts it is unknown, never relabelled "worst_node_paired_ratio".
            ts = r.get("timeseries_stats") if isinstance(r.get("timeseries_stats"), dict) else {}
            entry = ts.get(field) if isinstance(ts.get(field), dict) else {}
            med = None if isinstance(entry.get("p50"), bool) else safe_float(entry.get("p50"))
            if med is None or not math.isfinite(med):
                if r.get("mode") == "continuous" or entry.get("p50") is not None:
                    return None, ev
                ev["paired_by"] = "single_snapshot"
            else:
                ev["recorded_p50"] = med
                if abs(f - med) > PAIRED_MEDIAN_TOL_BYTES:
                    return None, ev
                ev["paired_by"] = "recorded_median"
        return f, ev

    def _node_ratio(r: Dict[str, Any], field: str) -> Optional[float]:
        return _node_ratio_evidence(r, field)[0]

    def _paired_median_evidence(r: Dict[str, Any]) -> Dict[str, Any]:
        mode = r.get("mode")
        out: Dict[str, Any] = {"capture_mode": mode if isinstance(mode, str) else None}
        for field in PAIRED_MEDIAN_FIELDS:
            out[field] = _node_ratio_evidence(r, field)[1]
        return out

    node_per_pod = [
        {
            "node_index": idx,
            "pod_count": r["summary"]["shim_accounting"].get("pod_count"),
            "pod_count_source": r["summary"]["shim_accounting"].get("pod_count_source"),
            "per_pod_shim_pss_bytes": _node_ratio(r, "per_pod_shim_pss_bytes"),
            "per_pod_shim_rss_bytes": _node_ratio(r, "per_pod_shim_rss_bytes"),
            "per_pod_runtime_amortized_pss_bytes": _node_ratio(r, "per_pod_runtime_amortized_pss_bytes"),
            # Astra R7 P1: the per-node median evidence survives the merge, so an archived merged report
            # can be re-checked on its own; an archive without it must be judged from its source captures.
            "paired_median_evidence": _paired_median_evidence(r),
        }
        for idx, r in enumerate(reports)
    ]

    def _worst_paired(field: str) -> Optional[float]:
        vals = [n[field] for n in node_per_pod]
        if not vals or any(v is None for v in vals):
            return None
        return round(max(vals), 2)

    shim_acc = {
        "model": model,
        "pod_count": pod_count,
        "pod_count_source": "merged_nodes",
        # Per-node pod-count provenance survives the merge (consumers reject cli_override counts).
        "node_pod_count_sources": [r["summary"]["shim_accounting"].get("pod_count_source") for r in reports],
        "node_pod_count_node_names": [
            r["summary"]["shim_accounting"].get("pod_count_node_name") for r in reports
        ],
        # Whether each node capture RECORDED its pod-count node scope (Astra R5 P1-4): a legacy capture
        # without the field and a capture that recorded "no --node-name override" (null) must stay
        # distinguishable after the merge; a missing scope is never filled in from the hostname.
        "node_pod_count_node_name_recorded": [
            "pod_count_node_name" in r["summary"]["shim_accounting"] for r in reports
        ],
        "shim_process_count": shim_count,
        "shim_total_pss_bytes": shim_pss,
        "shim_total_rss_bytes": shim_rss,
        "shim_total_private_dirty_bytes": sum(
            r["summary"]["shim_accounting"].get("shim_total_private_dirty_bytes") or 0 for r in reports
        ),
        "per_pod_shim_pss_bytes": 0.0
        if (model == "zero_shim" and shim_pss == 0)
        else _worst_paired("per_pod_shim_pss_bytes"),
        "per_pod_shim_rss_bytes": 0.0
        if (model == "zero_shim" and shim_rss == 0)
        else _worst_paired("per_pod_shim_rss_bytes"),
        "runtime_daemon_process_count": sum(
            r["summary"]["shim_accounting"]["runtime_daemon_process_count"] for r in reports
        ),
        "runtime_daemon_pss_bytes": rt_pss,
        "runtime_daemon_rss_bytes": rt_rss,
        "per_pod_runtime_amortized_pss_bytes": _worst_paired("per_pod_runtime_amortized_pss_bytes"),
        "per_pod_aggregation": "worst_node_paired_ratio",
        # index-aligned with `merged_nodes` (no hostnames): consumers recompute the cluster figure from it
        "node_per_pod": node_per_pod,
    }

    # Conservative cluster latency = worst-node (max) p50/p95/p99 across nodes
    def _merge_lat_bucket(getter: Any) -> Dict[str, Any]:
        objs = [getter(r) for r in reports if getter(r)]
        return {
            "p50_ms": round_opt(_max_opt(o.get("p50_ms") for o in objs), 3),
            "p95_ms": round_opt(_max_opt(o.get("p95_ms") for o in objs), 3),
            "p99_ms": round_opt(_max_opt(o.get("p99_ms") for o in objs), 3),
            "count": _int_sum(o.get("count") for o in objs) or 0,
            "rate_per_sec": round_opt(_sum_opt(o.get("rate_per_sec") for o in objs), 4),
        }

    # Per-node API latency coverage (Astra R4 P1-3): the worst-node max / summed counts above lose which
    # nodes actually contributed, so record every node's own window, counts, rates and percentiles
    # (index-aligned with `merged_nodes`; no hostnames) for consumers to require full coverage.
    def _node_api_coverage(idx: int, r: Dict[str, Any]) -> Dict[str, Any]:
        api = (r.get("summary") or {}).get("latency", {}).get("api")
        api = api if isinstance(api, dict) else {}
        window = api.get("window")
        entry: Dict[str, Any] = {
            "node_index": idx,
            "available": api.get("available") is True,
            "window": window if isinstance(window, str) else None,
        }
        for fam in ("all", "writes", "reads"):
            fobj = api.get(fam) if isinstance(api.get(fam), dict) else {}
            entry[fam] = {k: fobj.get(k) for k in ("p50_ms", "p95_ms", "p99_ms", "count", "rate_per_sec")}
        return entry

    api_node_coverage = [_node_api_coverage(idx, r) for idx, r in enumerate(reports)]

    api_avail = any(r["summary"]["latency"]["api"]["available"] for r in reports)
    etcd_avail = any(r["summary"]["latency"]["etcd"]["available"] for r in reports)
    syn_avail = any(r["summary"]["latency"]["synthetic_probe"]["available"] for r in reports)
    latency = {
        "api": {
            "available": api_avail,
            "reason": None if api_avail else "unavailable_on_all_nodes",
            "window": "merged_worst_node",
            "all": _merge_lat_bucket(lambda r: r["summary"]["latency"]["api"]["all"]),
            "writes": _merge_lat_bucket(lambda r: r["summary"]["latency"]["api"]["writes"]),
            "reads": _merge_lat_bucket(lambda r: r["summary"]["latency"]["api"]["reads"]),
            "error_5xx_count": _int_sum(r["summary"]["latency"]["api"].get("error_5xx_count") for r in reports),
            "error_5xx_rate_per_sec": round_opt(
                _sum_opt(r["summary"]["latency"]["api"].get("error_5xx_rate_per_sec") for r in reports), 4
            ),
            "all_nodes_available": all(c["available"] for c in api_node_coverage),
            "node_coverage": api_node_coverage,
        },
        "etcd": {
            "available": etcd_avail,
            "reason": None if etcd_avail else "unavailable_on_all_nodes",
            "window": "merged_worst_node",
            "metric_name": next(
                (r["summary"]["latency"]["etcd"].get("metric_name") for r in reports if r["summary"]["latency"]["etcd"].get("metric_name")),
                None,
            ),
            "p50_ms": round_opt(_max_opt(r["summary"]["latency"]["etcd"].get("p50_ms") for r in reports), 3),
            "p95_ms": round_opt(_max_opt(r["summary"]["latency"]["etcd"].get("p95_ms") for r in reports), 3),
            "p99_ms": round_opt(_max_opt(r["summary"]["latency"]["etcd"].get("p99_ms") for r in reports), 3),
            "count": _int_sum(r["summary"]["latency"]["etcd"].get("count") for r in reports),
            "rate_per_sec": round_opt(_sum_opt(r["summary"]["latency"]["etcd"].get("rate_per_sec") for r in reports), 4),
            "wal_fsync": None,
        },
        "etcd_mutations": _merge_etcd_mutations(reports),
        "synthetic_probe": {
            "available": syn_avail,
            "reason": None if syn_avail else "unavailable_on_all_nodes",
            "url": None,
            "p50_ms": round_opt(_max_opt(r["summary"]["latency"]["synthetic_probe"].get("p50_ms") for r in reports), 3),
            "p95_ms": round_opt(_max_opt(r["summary"]["latency"]["synthetic_probe"].get("p95_ms") for r in reports), 3),
            "p99_ms": round_opt(_max_opt(r["summary"]["latency"]["synthetic_probe"].get("p99_ms") for r in reports), 3),
            "samples": _int_sum(r["summary"]["latency"]["synthetic_probe"].get("samples") for r in reports) or 0,
            "errors": _int_sum(r["summary"]["latency"]["synthetic_probe"].get("errors") for r in reports) or 0,
        },
    }

    real_alloc_avail = any(
        r["summary"]["alloc_churn"].get("available")
        and r["summary"]["alloc_churn"].get("source") not in ("proc_rss_delta", "proc_rss_delta_only")
        for r in reports
    )
    alloc = {
        "available": real_alloc_avail,
        "reason": None if real_alloc_avail else "allocator_counter_unavailable_on_all_nodes",
        "source": "merged_nodes" if real_alloc_avail else "proc_rss_delta_only",
        "alloc_bytes_per_sec": round_opt(
            _sum_opt(
                r["summary"]["alloc_churn"].get("alloc_bytes_per_sec")
                for r in reports
                if r["summary"]["alloc_churn"].get("source") not in ("proc_rss_delta", "proc_rss_delta_only")
            ),
            2,
        ),
        "alloc_bytes_total": _int_sum(r["summary"]["alloc_churn"].get("alloc_bytes_total") for r in reports),
        "heap_inuse_bytes": _int_sum(r["summary"]["alloc_churn"].get("heap_inuse_bytes") for r in reports),
        "heap_alloc_bytes": _int_sum(r["summary"]["alloc_churn"].get("heap_alloc_bytes") for r in reports),
        "goroutines": _int_sum(r["summary"]["alloc_churn"].get("goroutines") for r in reports),
        "gc_cycles_per_sec": round_opt(_sum_opt(r["summary"]["alloc_churn"].get("gc_cycles_per_sec") for r in reports), 4),
        "rss_delta_bytes_per_sec": round_opt(_sum_opt(r["summary"]["alloc_churn"].get("rss_delta_bytes_per_sec") for r in reports), 2),
        "pss_delta_bytes_per_sec": round_opt(_sum_opt(r["summary"]["alloc_churn"].get("pss_delta_bytes_per_sec") for r in reports), 2),
        "rustkube_memory_bytes": _int_sum(
            r["summary"]["alloc_churn"].get("rustkube_memory_bytes") for r in reports
        ),
        "rustkube_memory_by_subsystem": merged_rk_mem_subsys,
    }

    pleg = {
        "available": any(r["summary"]["pleg"]["available"] for r in reports),
        "reason": None,
        "source": next((r["summary"]["pleg"].get("source") for r in reports if r["summary"]["pleg"].get("source")), None),
        "source_kind": next((r["summary"]["pleg"].get("source_kind") for r in reports if r["summary"]["pleg"].get("source_kind")), None),
        "metric_name": next((r["summary"]["pleg"].get("metric_name") for r in reports if r["summary"]["pleg"].get("metric_name")), None),
        "relist_total": _int_sum(r["summary"]["pleg"].get("relist_total") for r in reports),
        "relist_rate_per_sec": round_opt(_sum_opt(r["summary"]["pleg"].get("relist_rate_per_sec") for r in reports), 4),
        "relist_p50_ms": round_opt(_max_opt(r["summary"]["pleg"].get("relist_p50_ms") for r in reports), 3),
        "relist_p95_ms": round_opt(_max_opt(r["summary"]["pleg"].get("relist_p95_ms") for r in reports), 3),
        "relist_p99_ms": round_opt(_max_opt(r["summary"]["pleg"].get("relist_p99_ms") for r in reports), 3),
        "cri_inventory_rpc_rate_per_sec": round_opt(
            _sum_opt(r["summary"]["pleg"].get("cri_inventory_rpc_rate_per_sec") for r in reports), 4
        ),
    }

    # Per-node eBPF map accounting so ADR-024 <= 2 MiB/node is enforced on EACH node individually
    per_node_ebpf: List[Dict[str, Any]] = []
    for idx, r in enumerate(reports):
        eb = r["summary"]["ebpf_networking"]
        per_node_ebpf.append(
            {
                "hostname": hostnames[idx] or f"node-{idx}",
                "available": bool(eb.get("available")),
                "total_memlock_bytes": eb.get("total_memlock_bytes"),
                "memlock_complete": eb.get("memlock_complete", True) if eb.get("available") else False,
                "memlock_missing_maps": safe_int(eb.get("memlock_missing_maps"), 0),
                "reason": eb.get("reason"),
            }
        )
    ebpf_avail = any(x["available"] for x in per_node_ebpf)
    max_node_ebpf = _max_opt(x["total_memlock_bytes"] for x in per_node_ebpf if x["available"])
    ebpf = {
        "available": ebpf_avail,
        "all_nodes_available": all(x["available"] for x in per_node_ebpf),
        "memlock_complete": ebpf_avail and all(x["available"] and x["memlock_complete"] for x in per_node_ebpf),
        "memlock_missing_maps": sum(x["memlock_missing_maps"] for x in per_node_ebpf),
        "reason": None if ebpf_avail else "bpftool_unavailable_on_all_nodes",
        "map_count": _int_sum(r["summary"]["ebpf_networking"].get("map_count") for r in reports),
        "total_memlock_bytes": _int_sum(r["summary"]["ebpf_networking"].get("total_memlock_bytes") for r in reports),
        "max_node_memlock_bytes": int(round(max_node_ebpf)) if max_node_ebpf is not None else None,
        "per_node_memlock_bytes": per_node_ebpf,
        "estimated_bytes": _int_sum(r["summary"]["ebpf_networking"].get("estimated_bytes") for r in reports),
        "maps": [],
    }

    # Propagate per-node coverage for hard CPU/scheduling gates so missing measurements
    # on ANY node are never silently masked into 0 skips / PASS.
    wakeups_missing_nodes: List[str] = []
    sched_yield_missing_nodes: List[str] = []
    idle_cpu_missing_nodes: List[str] = []
    any_proxy_wk = False
    any_real_wk = False
    for idx, r in enumerate(reports):
        rcpu = r["summary"]["cpu_and_scheduling"]
        hname = hostnames[idx] or f"node-{idx}"
        w_src = rcpu.get("wakeups_source")
        w_val = safe_float(rcpu.get("wakeups_per_sec"))
        if w_src in ("voluntary_switches_proxy", "partial_proxy"):
            any_proxy_wk = True
        if w_src == "proc_sched_nr_wakeups" and w_val is not None:
            any_real_wk = True
        else:
            wakeups_missing_nodes.append(hname)

        sy_val = safe_float(rcpu.get("sched_yield_count"))
        sy_cov = safe_float(rcpu.get("sched_yield_coverage_fraction"))
        sy_cov_complete = rcpu.get("sched_yield_coverage_complete")
        sy_node_incomplete = (sy_cov_complete is False) or (
            sy_cov_complete is None and sy_cov is not None and sy_cov < 1.0
        )
        if sy_val is None or sy_node_incomplete or rcpu.get("sched_yield_all_nodes_measured") is False:
            sched_yield_missing_nodes.append(hname)

        if safe_float(rcpu.get("idle_cpu_percent_of_one_core")) is None:
            idle_cpu_missing_nodes.append(hname)

    if any_proxy_wk:
        merged_wk_source: Optional[str] = "voluntary_switches_proxy"
    elif len(wakeups_missing_nodes) == 0 and any_real_wk:
        merged_wk_source = "proc_sched_nr_wakeups"
    elif any_real_wk:
        merged_wk_source = "partial_nodes"
    else:
        merged_wk_source = None

    any_sy = any(r["summary"]["cpu_and_scheduling"].get("sched_yield_count") is not None for r in reports)
    if not any_sy:
        merged_sy_reason: Optional[str] = "unavailable_on_all_nodes"
    elif sched_yield_missing_nodes:
        merged_sy_reason = (
            f"sched_yield unavailable/incomplete on node(s): {', '.join(sched_yield_missing_nodes)}"
        )
    else:
        merged_sy_reason = None

    cpu = {
        "idle_cpu_percent_of_one_core": round_opt(_sum_opt(r["summary"]["cpu_and_scheduling"].get("idle_cpu_percent_of_one_core") for r in reports), 4),
        "idle_cpu_all_nodes_measured": len(idle_cpu_missing_nodes) == 0,
        "idle_cpu_missing_nodes": idle_cpu_missing_nodes,
        "wakeups_per_sec": round_opt(_sum_opt(r["summary"]["cpu_and_scheduling"].get("wakeups_per_sec") for r in reports), 4),
        "wakeups_source": merged_wk_source,
        "wakeups_all_nodes_measured": len(wakeups_missing_nodes) == 0,
        "wakeups_missing_nodes": wakeups_missing_nodes,
        "voluntary_ctxt_switches_per_sec": round_opt(_sum_opt(r["summary"]["cpu_and_scheduling"].get("voluntary_ctxt_switches_per_sec") for r in reports), 4),
        "nonvoluntary_ctxt_switches_per_sec": round_opt(_sum_opt(r["summary"]["cpu_and_scheduling"].get("nonvoluntary_ctxt_switches_per_sec") for r in reports), 4),
        "sched_yield_count": _int_sum(r["summary"]["cpu_and_scheduling"].get("sched_yield_count") for r in reports),
        "sched_yield_rate_per_sec": round_opt(_sum_opt(r["summary"]["cpu_and_scheduling"].get("sched_yield_rate_per_sec") for r in reports), 4),
        "sched_yield_source": "merged_nodes" if any_sy else None,
        "sched_yield_reason": merged_sy_reason,
        "sched_yield_all_nodes_measured": len(sched_yield_missing_nodes) == 0,
        "sched_yield_missing_nodes": sched_yield_missing_nodes,
        "total_threads": sum(r["summary"]["cpu_and_scheduling"].get("total_threads") or 0 for r in reports),
        "total_open_fds": _int_sum(r["summary"]["cpu_and_scheduling"].get("total_open_fds") for r in reports),
    }

    invalid_merged_nodes: List[str] = []
    for idx, r in enumerate(reports):
        rmp = r["summary"]["memory_process"]
        rdet = (r.get("target") or {}).get("detected")
        rpc = safe_int(rmp.get("process_count"), 0)
        rcore = safe_int(rmp.get("core_process_count"), rpc)
        if rdet not in ("k3s", "rustkube") or rpc <= 0 or rcore <= 0:
            invalid_merged_nodes.append(hostnames[idx] or f"node-{idx}")

    # Always set merged node_count = len(reports) (never sum node_count across reports).
    total_nodes = len(reports)
    merged: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "harness_version": HARNESS_VERSION,
        "captured_at_utc": utc_now_iso(),
        "mode": "merged_cluster",
        "target": {
            "requested": detected,
            "detected": detected,
            "version": next((r["target"].get("version") for r in reports if r["target"].get("version")), None),
            "version_source": "merged_nodes",
            "node_role": "cluster",
            "node_count": total_nodes,
        },
        "host": {
            "hostname": ",".join(str(r["host"].get("hostname", "?")) for r in reports),
            "kernel": reports[0]["host"].get("kernel"),
            "arch": reports[0]["host"].get("arch"),
            "cpu_count": _int_sum(r["host"].get("cpu_count") for r in reports),
            "mem_total_bytes": _int_sum(r["host"].get("mem_total_bytes") for r in reports),
            "cgroup_version": reports[0]["host"].get("cgroup_version"),
        },
        "capture": {
            "started_at_utc": min(r["capture"]["started_at_utc"] for r in reports),
            "ended_at_utc": max(r["capture"]["ended_at_utc"] for r in reports),
            "duration_requested_sec": max(r["capture"]["duration_requested_sec"] for r in reports),
            "duration_actual_sec": max(r["capture"]["duration_actual_sec"] for r in reports),
            "interval_sec": max(r["capture"]["interval_sec"] for r in reports),
            "sample_count": sum(r["capture"]["sample_count"] for r in reports),
            "interrupted": any(r["capture"]["interrupted"] for r in reports),
            "samples_jsonl_path": None,
        },
        "summary": {
            "memory_process": mem_proc,
            "memory_cgroup_v2": mem_cg,
            "shim_accounting": shim_acc,
            "latency": latency,
            "alloc_churn": alloc,
            "pleg": pleg,
            "ebpf_networking": ebpf,
            "cpu_and_scheduling": cpu,
        },
        "timeseries_stats": {},
        "processes": [],
        "cgroups": [],
        "merged_nodes": [r["host"].get("hostname") for r in reports],
        "invalid_merged_nodes": invalid_merged_nodes,
        "warnings": [],
    }
    merged["budget_checks"] = evaluate_budgets(merged, allow_skips=allow_skips)
    return merged


# ---------------------------------------------------------------------------
# Diff Comparator (--diff report_a.json report_b.json)
# ---------------------------------------------------------------------------

DIFF_METRICS: List[Tuple[str, str, Tuple[str, ...], float, str]] = [
    # (label, metric_id, json_path_under_summary, divisor, unit)
    ("Core Plumbing PSS (excl. DNS/aux)", "total_plumbing_excl_dns_pss_mib", ("memory_process", "total_plumbing_excl_dns_pss_bytes"), MIB, "MiB"),
    ("Total Plumbing PSS", "total_plumbing_pss_mib", ("memory_process", "total_plumbing_pss_bytes"), MIB, "MiB"),
    ("Total Plumbing RSS", "total_plumbing_rss_mib", ("memory_process", "total_plumbing_rss_bytes"), MIB, "MiB"),
    ("Plumbing PSS_Anon", "total_plumbing_pss_anon_mib", ("memory_process", "total_plumbing_pss_anon_bytes"), MIB, "MiB"),
    ("Plumbing PSS_File (.text)", "total_plumbing_pss_file_mib", ("memory_process", "total_plumbing_pss_file_bytes"), MIB, "MiB"),
    ("Plumbing Private_Dirty", "total_plumbing_private_dirty_mib", ("memory_process", "total_plumbing_private_dirty_bytes"), MIB, "MiB"),
    ("Control Plane PSS", "control_plane_pss_mib", ("memory_process", "by_role", "control_plane", "pss_bytes"), MIB, "MiB"),
    ("Runtime Daemon PSS", "runtime_daemon_pss_mib", ("memory_process", "by_role", "runtime_daemon", "pss_bytes"), MIB, "MiB"),
    ("Pod Shim Total PSS", "pod_shim_total_pss_mib", ("shim_accounting", "shim_total_pss_bytes"), MIB, "MiB"),
    ("Pod Shim Count", "shim_process_count", ("shim_accounting", "shim_process_count"), 1.0, "procs"),
    ("Per-Pod Shim PSS", "per_pod_shim_pss_kib", ("shim_accounting", "per_pod_shim_pss_bytes"), KIB, "KiB/pod"),
    ("Cgroup v2 anon", "cgroup_anon_mib", ("memory_cgroup_v2", "anon_bytes"), MIB, "MiB"),
    ("Cgroup v2 file", "cgroup_file_mib", ("memory_cgroup_v2", "file_bytes"), MIB, "MiB"),
    ("Cgroup v2 shmem", "cgroup_shmem_mib", ("memory_cgroup_v2", "shmem_bytes"), MIB, "MiB"),
    ("Cgroup v2 slab_unreclaimable", "cgroup_slab_unreclaimable_mib", ("memory_cgroup_v2", "slab_unreclaimable_bytes"), MIB, "MiB"),
    ("Cgroup v2 sock", "cgroup_sock_kib", ("memory_cgroup_v2", "sock_bytes"), KIB, "KiB"),
    ("Cgroup v2 pagetables", "cgroup_pagetables_kib", ("memory_cgroup_v2", "pagetables_bytes"), KIB, "KiB"),
    ("eBPF Maps Memlock", "ebpf_memlock_kib", ("ebpf_networking", "total_memlock_bytes"), KIB, "KiB"),
    ("API Latency p50 (all)", "api_p50_ms", ("latency", "api", "all", "p50_ms"), 1.0, "ms"),
    ("API Latency p95 (all)", "api_p95_ms", ("latency", "api", "all", "p95_ms"), 1.0, "ms"),
    ("API Latency p99 (all)", "api_p99_ms", ("latency", "api", "all", "p99_ms"), 1.0, "ms"),
    ("API Write Latency p95", "api_write_p95_ms", ("latency", "api", "writes", "p95_ms"), 1.0, "ms"),
    ("etcd/Store Latency p50", "etcd_p50_ms", ("latency", "etcd", "p50_ms"), 1.0, "ms"),
    ("etcd/Store Latency p95", "etcd_p95_ms", ("latency", "etcd", "p95_ms"), 1.0, "ms"),
    ("etcd/Store Latency p99", "etcd_p99_ms", ("latency", "etcd", "p99_ms"), 1.0, "ms"),
    ("etcd/Store Mutation Latency p50", "etcd_mut_p50_ms", ("latency", "etcd_mutations", "p50_ms"), 1.0, "ms"),
    ("etcd/Store Mutation Latency p95", "etcd_mut_p95_ms", ("latency", "etcd_mutations", "p95_ms"), 1.0, "ms"),
    ("etcd/Store Mutation Latency p99", "etcd_mut_p99_ms", ("latency", "etcd_mutations", "p99_ms"), 1.0, "ms"),
    ("Alloc Churn Rate", "alloc_churn_kib_s", ("alloc_churn", "alloc_bytes_per_sec"), KIB, "KiB/s"),
    ("PLEG Relist Rate", "pleg_relist_rate_s", ("pleg", "relist_rate_per_sec"), 1.0, "RPC/s"),
    ("Idle CPU (% of 1 core)", "idle_cpu_pct", ("cpu_and_scheduling", "idle_cpu_percent_of_one_core"), 1.0, "%"),
    ("Wakeups / sec", "wakeups_per_sec", ("cpu_and_scheduling", "wakeups_per_sec"), 1.0, "/s"),
    ("sched_yield Count", "sched_yield_count", ("cpu_and_scheduling", "sched_yield_count"), 1.0, "count"),
]


def _nested_get(obj: Dict[str, Any], path: Sequence[str]) -> Optional[float]:
    cur: Any = obj
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return safe_float(cur)


def diff_reports(
    base: Dict[str, Any],
    candidate: Dict[str, Any],
    allow_skips: bool = False,
) -> Dict[str, Any]:
    """Compare two schema_version=1 baseline reports and evaluate ADR-019/ADR-024 gates."""
    for label, r in (("base", base), ("candidate", candidate)):
        if r.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(
                f"{label} report has unsupported schema_version={r.get('schema_version')!r} (expected {SCHEMA_VERSION})"
            )

    base_summary = base.get("summary") or {}
    cand_summary = candidate.get("summary") or {}
    rows: List[Dict[str, Any]] = []

    for label, mid, path, div, unit in DIFF_METRICS:
        b_raw = _nested_get(base_summary, path)
        c_raw = _nested_get(cand_summary, path)
        b_val = (b_raw / div) if b_raw is not None else None
        c_val = (c_raw / div) if c_raw is not None else None

        delta: Optional[float] = None
        delta_pct: Optional[float] = None
        direction = "n/a"

        if b_val is not None and c_val is not None:
            delta = c_val - b_val
            if b_val != 0.0:
                delta_pct = (delta / b_val) * 100.0
            elif c_val == 0.0:
                delta_pct = 0.0
            else:
                delta_pct = None
            if abs(delta) < 1e-9:
                direction = "unchanged"
            elif delta < 0:
                direction = "improved"
            else:
                direction = "regressed"

        rows.append(
            {
                "id": mid,
                "label": label,
                "unit": unit,
                "base": round_opt(b_val, 3),
                "candidate": round_opt(c_val, 3),
                "delta": round_opt(delta, 3),
                "delta_pct": round_opt(delta_pct, 2),
                "direction": direction,
            }
        )

    base_budgets = evaluate_budgets(base, allow_skips=allow_skips)
    cand_budgets = evaluate_budgets(candidate, allow_skips=allow_skips)
    base_by_id = {c["id"]: c for c in base_budgets["checks"]}
    budget_rows: List[Dict[str, Any]] = []
    for c in cand_budgets["checks"]:
        b = base_by_id.get(c["id"], {})
        budget_rows.append(
            {
                "id": c["id"],
                "adr": c["adr"],
                "severity": c["severity"],
                "limit": f"{c['op']} {c['limit']} {c['unit']}",
                "base_actual": b.get("actual"),
                "base_status": b.get("status", "SKIP"),
                "candidate_actual": c.get("actual"),
                "candidate_status": c["status"],
                "unit": c["unit"],
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "type": "baseline_diff",
        "generated_at_utc": utc_now_iso(),
        "base": {
            "target": base.get("target"),
            "host": base.get("host", {}).get("hostname"),
            "captured_at_utc": base.get("captured_at_utc"),
            "mode": base.get("mode"),
        },
        "candidate": {
            "target": candidate.get("target"),
            "host": candidate.get("host", {}).get("hostname"),
            "captured_at_utc": candidate.get("captured_at_utc"),
            "mode": candidate.get("mode"),
        },
        "metrics": rows,
        "budget_gates": {
            "base_passed": base_budgets["passed"],
            "candidate_passed": cand_budgets["passed"],
            "candidate_failed_hard_gates": cand_budgets["failed_hard_gates"],
            "candidate_failed_target_gates": cand_budgets["failed_target_gates"],
            "candidate_skipped_hard_gates": cand_budgets["skipped_hard_gates"],
            "candidate_skipped_gates": cand_budgets["skipped_gates"],
            "allow_skips": allow_skips,
            "profile": cand_budgets["profile"],
            "checks": budget_rows,
        },
    }


def format_diff_markdown(diff_obj: Dict[str, Any]) -> str:
    bt = diff_obj["base"]["target"] or {}
    ct = diff_obj["candidate"]["target"] or {}
    lines: List[str] = [
        "# Baseline Harness Diff Report",
        "",
        f"- **Base:** `{bt.get('detected', '?')}` ({bt.get('version') or 'version unknown'}, nodes={bt.get('node_count', 1)}, captured `{diff_obj['base']['captured_at_utc']}`)",
        f"- **Candidate:** `{ct.get('detected', '?')}` ({ct.get('version') or 'version unknown'}, nodes={ct.get('node_count', 1)}, captured `{diff_obj['candidate']['captured_at_utc']}`)",
        "",
        "## Metric Deltas (Candidate − Base)",
        "",
        "| Metric | Base | Candidate | Delta | Delta % | Unit | Verdict |",
        "| :--- | ---: | ---: | ---: | ---: | :--- | :--- |",
    ]

    def fmt(v: Optional[float]) -> str:
        return "n/a" if v is None else f"{v:.3f}"

    def fmt_signed(v: Optional[float], suffix: str = "") -> str:
        if v is None:
            return "n/a"
        sign = "+" if v > 0 else ""
        return f"{sign}{v:.3f}{suffix}" if suffix == "" else f"{sign}{v:.2f}{suffix}"

    for r in diff_obj["metrics"]:
        lines.append(
            f"| {r['label']} | {fmt(r['base'])} | {fmt(r['candidate'])} | "
            f"{fmt_signed(r['delta'])} | {fmt_signed(r['delta_pct'], '%')} | {r['unit']} | {r['direction']} |"
        )

    bg = diff_obj["budget_gates"]
    lines.extend(
        [
            "",
            f"## ADR-019 / ADR-024 Budget Gates (`{bg['profile']}`)",
            "",
            f"- **Base Hard Gates:** {'PASS' if bg['base_passed'] else 'FAIL'}",
            f"- **Candidate Hard Gates:** {'PASS' if bg['candidate_passed'] else 'FAIL'} "
            f"(hard failures: {bg['candidate_failed_hard_gates']}, hard skipped: {bg.get('candidate_skipped_hard_gates', 0)}, target failures: {bg['candidate_failed_target_gates']}, skipped: {bg['candidate_skipped_gates']})",
            "",
            "| Gate | ADR | Severity | Limit | Base | Candidate | Status |",
            "| :--- | :--- | :--- | :--- | ---: | ---: | :--- |",
        ]
    )
    for c in bg["checks"]:
        b_str = f"{c['base_actual']} ({c['base_status']})" if c["base_actual"] is not None else c["base_status"]
        c_str = f"{c['candidate_actual']} ({c['candidate_status']})" if c["candidate_actual"] is not None else c["candidate_status"]
        transition = f"{c['base_status']} -> {c['candidate_status']}"
        lines.append(
            f"| `{c['id']}` | {c['adr']} | {c['severity']} | {c['limit']} | {b_str} | {c_str} | **{transition}** |"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="measure.py",
        description="RustKube / K3s re-runnable baseline measurement harness (schema_version: 1).",
    )
    mode = p.add_argument_group("Modes")
    mode.add_argument(
        "--diff",
        nargs=2,
        metavar=("BASE_JSON", "CANDIDATE_JSON"),
        help="Compare two versioned baseline JSON reports and emit Markdown/JSON delta + ADR-019/ADR-024 verdicts.",
    )
    mode.add_argument(
        "--diff-format",
        choices=("markdown", "json", "both"),
        default="markdown",
        help="Output format for --diff (default: markdown).",
    )
    mode.add_argument(
        "--merge",
        nargs="+",
        metavar="REPORT_JSON",
        help="Merge multiple per-node baseline JSON reports into one cluster-wide report.",
    )
    mode.add_argument(
        "--allow-duplicate-nodes",
        action="store_true",
        help="Allow merging reports with duplicate hostnames in --merge mode.",
    )
    mode.add_argument(
        "--fail-on-budget",
        action="store_true",
        help="Exit with status 2 if any hard ADR-019/ADR-024 budget gate fails (or is skipped unless --allow-skips).",
    )
    mode.add_argument(
        "--allow-skips",
        action="store_true",
        help="Allow skipped hard budget gates without failing the overall verdict (for partial/unprivileged runs).",
    )

    tgt = p.add_argument_group("Target & Process Discovery")
    tgt.add_argument(
        "--target",
        choices=("auto", "k3s", "rustkube"),
        default="auto",
        help="Target system to measure (default: auto).",
    )
    tgt.add_argument(
        "--node-role",
        choices=("single", "leader", "follower", "cluster"),
        default="single",
        help="Node role for ADR-019 budget profile selection (default: single).",
    )
    tgt.add_argument(
        "--cluster-nodes",
        type=int,
        default=1,
        help="Number of nodes represented by this capture (default: 1).",
    )
    tgt.add_argument(
        "--pid",
        type=int,
        action="append",
        help="Explicit PID to include (repeatable).",
    )
    tgt.add_argument(
        "--process-regex",
        help="Additional regex matched against process cmdline.",
    )
    tgt.add_argument(
        "--cgroup-path",
        action="append",
        help="Explicit cgroup v2 path to sample (repeatable).",
    )
    tgt.add_argument(
        "--proc-root",
        default="/proc",
        help="Path to procfs root (default: /proc).",
    )
    tgt.add_argument(
        "--cgroup-root",
        default="/sys/fs/cgroup",
        help="Path to cgroup v2 mount root (default: /sys/fs/cgroup).",
    )

    probes = p.add_argument_group("Metrics & Optional Probes")
    probes.add_argument(
        "--metrics-url",
        action="append",
        help="Prometheus /metrics URL to scrape (repeatable for API server + kubelet).",
    )
    probes.add_argument("--metrics-token", help="Bearer token for /metrics and --probe-url.")
    probes.add_argument("--metrics-token-file", help="Path to Bearer token file.")
    probes.add_argument("--metrics-cacert", help="CA certificate path for HTTPS endpoints.")
    probes.add_argument("--metrics-cert", help="Client TLS certificate path.")
    probes.add_argument("--metrics-key", help="Client TLS private key path.")
    probes.add_argument(
        "--insecure-skip-verify",
        action="store_true",
        help="Skip TLS certificate verification when scraping self-signed local /metrics.",
    )
    probes.add_argument(
        "--probe-url",
        help="Optional synthetic HTTP GET latency probe URL (e.g. https://127.0.0.1:6443/healthz).",
    )
    probes.add_argument(
        "--probe-count",
        type=int,
        default=5,
        help="Number of synthetic HTTP probes per sample when --probe-url is set (default: 5).",
    )
    probes.add_argument(
        "--probe-timeout",
        type=float,
        default=5.0,
        help="HTTP and subprocess probe timeout in seconds (default: 5.0).",
    )
    probes.add_argument(
        "--pod-count",
        type=int,
        help="Explicit running pod count override for per-pod shim accounting.",
    )
    probes.add_argument("--kubeconfig", help="Optional kubeconfig path for read-only kubectl metadata.")
    probes.add_argument(
        "--kubectl-bin",
        default="kubectl",
        help="kubectl executable name or path (default: kubectl).",
    )
    probes.add_argument("--node-name", help="Filter kubectl pod count to a specific Kubernetes node name.")
    probes.add_argument(
        "--no-kubectl",
        action="store_true",
        help="Disable optional read-only kubectl version/pod-count probe.",
    )
    probes.add_argument(
        "--bpftool-bin",
        default="bpftool",
        help="bpftool executable name or path (default: bpftool).",
    )
    probes.add_argument(
        "--probe-sched-yield",
        action="store_true",
        help="Opt-in active perf stat probe for sched_yield when /proc/<pid>/sched lacks nr_yield.",
    )

    timing = p.add_argument_group("Timing & Output")
    timing.add_argument(
        "--duration",
        default="0",
        help="Total continuous capture duration (e.g. '24h', '10m', '30s'). Default '0' = single-shot.",
    )
    timing.add_argument(
        "--interval",
        default="60s",
        help="Sampling interval in continuous mode (e.g. '60s', '5s'). Default: 60s.",
    )
    timing.add_argument(
        "--rate-window",
        default="2s",
        help="Delta window in single-shot mode for CPU/alloc/PLEG/wakeups rates (default: 2s; '0' for instant).",
    )
    timing.add_argument(
        "--checkpoint-every",
        type=int,
        default=5,
        help="Write checkpoint summary to --output every N samples in continuous mode (default: 5).",
    )
    timing.add_argument(
        "-o",
        "--output",
        help="Write JSON output report to this path (default: stdout in single-shot).",
    )
    timing.add_argument(
        "--samples-out",
        help="Streaming JSONL sample file path for continuous mode.",
    )
    timing.add_argument(
        "--no-samples-file",
        action="store_true",
        help="Disable JSONL sample file in continuous mode.",
    )
    timing.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON instead of pretty-printed JSON.",
    )
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    args.pretty = not args.compact

    for u in args.metrics_url or []:
        uerr = validate_http_url(u)
        if uerr is not None:
            parser.error(f"--metrics-url invalid: {uerr}")
    if args.probe_url:
        uerr = validate_http_url(args.probe_url)
        if uerr is not None:
            parser.error(f"--probe-url invalid: {uerr}")

    # Mode 1: --diff
    if args.diff:
        base_path, cand_path = args.diff
        try:
            with open(base_path, "r", encoding="utf-8") as fh:
                base_doc = json.load(fh)
            with open(cand_path, "r", encoding="utf-8") as fh:
                cand_doc = json.load(fh)
            diff_obj = diff_reports(base_doc, cand_doc, allow_skips=args.allow_skips)
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

        md = format_diff_markdown(diff_obj)
        if args.diff_format == "markdown":
            if args.output:
                pathlib.Path(args.output).parent.mkdir(parents=True, exist_ok=True)
                pathlib.Path(args.output).write_text(md, encoding="utf-8")
            else:
                sys.stdout.write(md)
        elif args.diff_format == "json":
            if args.output:
                atomic_write_json(pathlib.Path(args.output), diff_obj, pretty=args.pretty)
            else:
                sys.stdout.write(json.dumps(diff_obj, indent=2 if args.pretty else None) + "\n")
        else:  # both
            sys.stdout.write(md)
            if args.output:
                atomic_write_json(pathlib.Path(args.output), diff_obj, pretty=args.pretty)

        if args.fail_on_budget and not diff_obj["budget_gates"]["candidate_passed"]:
            return 2
        return 0

    # Mode 2: --merge
    if args.merge:
        try:
            docs = []
            for p in args.merge:
                with open(p, "r", encoding="utf-8") as fh:
                    docs.append(json.load(fh))
            merged = merge_node_reports(
                docs,
                allow_duplicate_nodes=args.allow_duplicate_nodes,
                allow_skips=args.allow_skips,
            )
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        if args.output:
            atomic_write_json(pathlib.Path(args.output), merged, pretty=args.pretty)
        else:
            sys.stdout.write(json.dumps(merged, indent=2 if args.pretty else None) + "\n")
        if args.fail_on_budget and not merged["budget_checks"]["passed"]:
            return 2
        return 0

    # Mode 3: Capture (single-shot or continuous)
    runner = HarnessRunner(args)
    report = runner.run()
    if args.output:
        atomic_write_json(pathlib.Path(args.output), report, pretty=args.pretty)
    else:
        sys.stdout.write(json.dumps(report, indent=2 if args.pretty else None) + "\n")

    if args.fail_on_budget and not report["budget_checks"]["passed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
