#!/usr/bin/env python3
"""Phase-2 gate `test-kube-state-metrics`: stock kube-state-metrics lists and watches every resource.

Runs the UNMODIFIED upstream kube-state-metrics release pinned in
`versions.json` (multi-arch image index digest -> per-platform manifest ->
layer -> binary SHA-256; every hop is verified) against RustKube with ALL of
its default collectors enabled (no `--resources`, allow/deny lists,
namespace filters or sharding flags; the harness refuses such argv).
The verified bytes are loaded into a sealed exec memfd (`rk-ksm-bin`,
SHA-256 checked over exactly those bytes, re-verified before every launch);
the self-report and BOTH KSM launches exec `/proc/self/fd/<fd>` of it, never
a pathname that could be swapped after verification.

Target (exactly one):
  --bin-dir DIR      boot the shipped release `DIR/rustkube-server-single`
                     (`server --single-node --fake-runtime --no-proxy`,
                     loopback only, durable storage by default) and own it.
  --kubeconfig PATH  use an already running RustKube (single-cluster
                     kubeconfig, loopback unless --allow-non-loopback).

Either way `/version` must identify RustKube (`compiler == "rustc"` and
`gitCommit == "rustkube"`); any other target is refused before a single
object is written.

Phases:
  1. discovery: every default collector's resource is served.
  2. watch instance: KSM syncs all collectors (a successful watch for every
     resource type, zero errors), then the run creates one object per
     resource family in a run-unique namespace / `ksm-<id>-*` cluster names.
     Each object must appear in `/metrics` through the watch.
  3. live mutations (spec patches, CSR /approval, ConfigMap data, owned-node
     cordon/uncordon) must be reflected in `/metrics`.
  4. relist instance: a second KSM started after the mutations must list the
     same objects with the mutated values.
  5. deletions must drop the families from both instances.
  6. `/telemetry`: every collector holds a successful watch, and
     `kube_state_metrics_list_total{result="error"}` and
     `kube_state_metrics_watch_total{result="error"}` are 0 for EVERY resource
     (checked on every poll: a single error fails the gate), and the KSM logs
     carry no reflector list/watch failures.

The `--kubeconfig` file is parsed as a strict block-YAML subset (flow
collections, anchors, aliases, tags, block scalars, multi-docs, duplicate
keys, null keys and whitespace before a key's `:` are refused; unquoted
`null` / `~` are YAML null, so `current-context: null` is unset) and every
parsed mapping
is checked: proxy / exec / impersonation / basic-auth / tokenFile routing
options and unknown cluster/user/context keys are refused before connecting.
Credentials are resolved ONLY through `current-context` -> its `contexts`
entry -> the exactly-named `clusters` and `users` entries (missing or
ambiguous references are refused); other entries are never read. A server
URL with userinfo (`user:pass@`) is refused before connecting, and URLs are
redacted in every diagnostic and in the report. Client TLS
credentials are written only through the pinned work dir FD. Both KSM
instances read ONE immutable kubeconfig rendered from the exact target the
Python client validated (server URL, CA, client cert/key or token) and staged
in an anonymous kernel-sealed memfd (`F_SEAL_WRITE|SHRINK|GROW|SEAL`, seals
and content digest re-verified and the offset rewound at every launch): each
instance gets that FD (`pass_fds`, `--kubeconfig=/proc/self/fd/<fd>`), and
proxy env vars are stripped from KSM.

Teardown always runs in `finally:`: ambiguous creates are re-checked for a
bounded window (an object that materializes is deleted; one that never
shows up is reported in `unresolved_creates` and fails teardown, since
absence never proves an ambiguous POST did not commit), created objects are
deleted with UID preconditions (kubeconfig mode; namespaced objects and the
namespace before cluster-scoped ones, so a claim is gone before its volume is
awaited; a namespace in which reconciliation found a foreign or unresolved
object is NEVER deleted, so the namespace controller cannot cascade-delete
it, and teardown fails; a live UID after DELETE counts as "replaced" only if
it is a valid non-empty string), cordons are undone, KSM and the owned server
are stopped by process group (the leader stays unreaped until every group
signal is sent; a leader reaped behind our back, ECHILD, stops all further
group signals and fails the stop, and so does any group-kill error other
than ESRCH, e.g. EPERM), and the private work dir is removed through directory FDs (never
descending into another mount, by device and by mount ID; each rmdir proven
by `st_nlink == 0` on the still-open FD). A dirty teardown fails the gate
(a group leader reaped before teardown, too: its stragglers may be alive).
SIGTERM/SIGINT are DEFERRED by default: they raise only inside the one narrow
`_cancellable()` window around the main body, so they can never escape at the
entry of teardown, during it, during the final verdict, or during the atomic
publication of the JSON `--report-out` (temp + fsync, `os.replace`,
directory fsync; missing ancestors are created and fsynced with their
parents; the whole publication holds an exclusive `flock` on the destination
directory, so concurrent publishers are serialized). The commit itself runs with both signals blocked in the
kernel (`pthread_sigmask`): signals recorded or kernel-pending at the final
pre-commit check turn the report into an interrupted `error` (exit
128+signum); ones arriving after that check are drained and absorbed before
unblocking, and the CLI switches to SIG_IGN under the same kernel block, so
the published report and the exit code always agree. A report whose
directory fsync fails is retracted FIRST, before any diagnostic write
(replaced by an `error` report, else unlinked, and only while the
destination is still the inode we committed); a retraction that fails is surfaced as `retraction_failed` on
stderr and in the in-memory report. Release consumers MUST require exit code
0 alongside a `pass` / `prep-pass` report: a non-zero exit always wins.

Verdicts never rely on Python `assert`, so the gate behaves identically under
`python3 -O` / `-OO`.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import gzip
import hashlib
import http.client
import ipaddress
import json
import math
import os
import pathlib
import platform
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable, Iterator

HERE = pathlib.Path(__file__).resolve().parent
VERSIONS_PATH = HERE / "versions.json"
NODE_ID = "test-kube-state-metrics"
REPORT_SCHEMA = 1

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_ERROR = 2
EXIT_REFUSED = 3
VERDICT_PASS = "pass"
VERDICT_PREP_PASS = "prep-pass"
PREP_MISSING_CRITERIA = ("k3s-metrics-comparison", "24h-relist-observation")
VERDICT_EXIT = {
    VERDICT_PASS: EXIT_PASS,
    VERDICT_PREP_PASS: EXIT_PASS,
    "fail": EXIT_FAIL,
    "error": EXIT_ERROR,
    "refused": EXIT_REFUSED,
}
EXIT_SIGNAL_BASE = 128
RUN_LABEL_KEY = "rustkube.io/gate-run"
CLEAN_SIGTERM_RCS = (0, -int(signal.SIGTERM), 128 + int(signal.SIGTERM))
# Bounded re-check window for an ambiguous POST (lost response, 408/5xx, 2xx
# without a UID): teardown keeps re-reading the object path this long after the
# POST was issued so a late-materializing object is found and deleted. Absence
# at the end of the window is NOT proof the create never committed (an
# arbitrary server/transport may still apply it), so an ambiguous create that
# never materialized is reported in `unresolved_creates` and fails teardown.
CREATE_SETTLE_S = 75.0
# Kubeconfig keys that would route or authenticate client-go differently from
# the harness' own client: refused before anything is written.
UNSUPPORTED_KUBECONFIG_KEYS = (
    "proxy-url",
    "tls-server-name",
    "exec",
    "auth-provider",
    "tokenFile",
    "username",
    "password",
    "as",
    "as-uid",
    "as-groups",
    "as-user-extra",
)
# Environment client-go would consult for routing (the harness' client never does).
KSM_STRIPPED_ENV = frozenset({"KUBECONFIG", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"})
# Anonymous sealed memfd both KSM instances read their kubeconfig from.
KSM_KUBECONFIG_MEMFD_NAME = "rk-ksm-kubeconfig"
# Anonymous sealed exec memfd holding the verified stock KSM binary (both launches exec it).
KSM_EXEC_MEMFD_NAME = "rk-ksm-bin"
_MFD_EXEC = 0x10
# `fcntl.F_ADD_SEALS` / `F_GET_SEALS` / `F_SEAL_*` only exist on CPython >= 3.13: fall back to the
# stable Linux ABI values (F_LINUX_SPECIFIC_BASE 1024 + 9 / + 10) so 3.12 seals exactly the same way.
_F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
_MEMFD_REQUIRED_SEALS = (
    getattr(fcntl, "F_SEAL_WRITE", 0x8) | getattr(fcntl, "F_SEAL_SHRINK", 0x2)
    | getattr(fcntl, "F_SEAL_GROW", 0x4) | getattr(fcntl, "F_SEAL_SEAL", 0x1)
)
_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

WORKDIR_PREFIX = "rk-ksm-"
SERVER_BIN = "rustkube-server-single"
DEFAULT_NODE_NAME = "rk-ksm-node"
# Pod template image under the reserved `.example` TLD: never pulled from a real host.
POD_IMAGE = "registry.example/ksm-gate/pause:1.0"
FAKE_RENEW_TIME = "2026-01-02T03:04:05.000000Z"

# Flags that would disable, filter or shard collectors: the gate needs the
# stock default collector set, so building such an argv is refused.
FORBIDDEN_KSM_FLAGS = (
    "--resources",
    "--metric-allowlist",
    "--metric-denylist",
    "--metric-opt-in-list",
    "--namespaces",
    "--namespaces-denylist",
    "--shard",
    "--total-shards",
    "--pod",
    "--pod-namespace",
    "--node",
    "--custom-resource-state-only",
    "--custom-resource-state-config",
    "--custom-resource-state-config-file",
    "--config",
)

TELEMETRY_LIST = "kube_state_metrics_list_total"
TELEMETRY_WATCH = "kube_state_metrics_watch_total"
TELEMETRY_BUILD_INFO = "kube_state_metrics_build_info"

# Lines in KSM's own log that mean a reflector list/watch failed.
KSM_LOG_ERROR_PATTERNS = (
    re.compile(r"Failed to watch", re.IGNORECASE),
    re.compile(r"Failed to list", re.IGNORECASE),
    re.compile(r"reflector\.go.*(error|fail)", re.IGNORECASE),
    re.compile(r"Unhandled Error", re.IGNORECASE),
    re.compile(r"x509: ", re.IGNORECASE),
    re.compile(r"\b(Unauthorized|forbidden)\b"),
)

INDEX_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    )
)
MANIFEST_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
MANIFEST_MAX_BYTES = 1 << 20
BINARY_MAX_BYTES = 256 << 20
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# Errors and logging
# ---------------------------------------------------------------------------


class GateError(Exception):
    """Environment / setup problem (exit 2)."""


class VerificationError(GateError):
    """The target failed a gate check (exit 1)."""


class TargetRefusedError(GateError):
    """The target is not RustKube or not allowed (exit 3)."""


class ExpositionError(ValueError):
    """Malformed Prometheus text exposition."""


class InterruptedBySignal(BaseException):
    """Process received SIGTERM/SIGINT; routes cancellation through teardown."""

    def __init__(self, signum: int) -> None:
        self.signum = signum
        try:
            self.signame = signal.Signals(signum).name
        except ValueError:
            self.signame = f"SIG{signum}"
        super().__init__(f"interrupted by {self.signame} ({signum})")


def check(condition: bool, message: str) -> None:
    """Runtime verdict that survives `python3 -O` (unlike `assert`)."""
    if not condition:
        raise VerificationError(message)


def log(msg: str) -> None:
    """Diagnostic-only stderr line: a closed / broken stderr never aborts the caller (retraction, verdict)."""
    try:
        print(f"[{NODE_ID}] {msg}", file=sys.stderr, flush=True)
    except (OSError, ValueError, AttributeError):
        _neutralize_stderr()


def _neutralize_stderr() -> None:
    """Point a broken stderr at /dev/null so CPython's exit-time flush cannot turn exit 0 into 120.

    The failed write leaves its bytes in the stream's buffer; `dup2(/dev/null, fd)` lets that
    final flush succeed harmlessly, and `sys.stderr` is swapped for a /dev/null stream.
    """
    broken = sys.stderr
    try:
        fd = broken.fileno()
    except (OSError, ValueError, AttributeError):
        fd = -1
    try:
        devnull = os.open(os.devnull, os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return
    try:
        if fd >= 0:
            os.dup2(devnull, fd)
    except OSError:
        pass
    finally:
        os.close(devnull)
    try:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115 - lives until exit
    except OSError:
        pass


# ---------------------------------------------------------------------------
# versions.json
# ---------------------------------------------------------------------------


def load_versions(path: pathlib.Path = VERSIONS_PATH) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GateError(f"cannot load {path}: {exc}") from exc
    validate_versions(data)
    return data


def validate_versions(data: Any) -> None:
    if not isinstance(data, dict) or not isinstance(data.get("kube-state-metrics"), dict):
        raise GateError("versions.json: missing `kube-state-metrics` object")
    pin = data["kube-state-metrics"]
    version = pin.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"v\d+\.\d+\.\d+", version):
        raise GateError(f"versions.json: bad version {version!r}")
    if not SHA256_DIGEST_RE.match(str(pin.get("index_digest", ""))):
        raise GateError("versions.json: index_digest must be sha256:<64 hex>")
    for key in ("registry", "repository", "binary_member"):
        if not isinstance(pin.get(key), str) or not pin[key]:
            raise GateError(f"versions.json: missing {key}")
    if not pin["registry"].startswith("https://"):
        raise GateError("versions.json: registry must be https")
    platforms = pin.get("platforms")
    if not isinstance(platforms, dict) or not platforms:
        raise GateError("versions.json: platforms missing")
    for plat, entry in platforms.items():
        if not isinstance(entry, dict) or not SHA256_DIGEST_RE.match(str(entry.get("manifest_digest", ""))):
            raise GateError(f"versions.json: {plat}: bad manifest_digest")
        if "binary_sha256" in entry:
            if not SHA256_HEX_RE.match(str(entry["binary_sha256"])):
                raise GateError(f"versions.json: {plat}: bad binary_sha256")
            if not SHA256_DIGEST_RE.match(str(entry.get("layer_digest", ""))):
                raise GateError(f"versions.json: {plat}: bad layer_digest")
            for key in ("layer_size", "binary_size"):
                if not isinstance(entry.get(key), int) or entry[key] <= 0:
                    raise GateError(f"versions.json: {plat}: bad {key}")
    resources = pin.get("default_resources")
    if not isinstance(resources, dict) or not resources:
        raise GateError("versions.json: default_resources missing")
    identity = data.get("rustkube_identity")
    if identity != {"compiler": "rustc", "gitCommit": "rustkube"}:
        raise GateError("versions.json: rustkube_identity must be compiler=rustc, gitCommit=rustkube")


def host_platform(system: str | None = None, machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    if system != "linux":
        raise GateError(f"unsupported OS {system!r}: the pinned kube-state-metrics binaries are linux-only")
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if arch is None:
        raise GateError(f"unsupported architecture {machine!r} (pinned binaries: amd64, arm64)")
    return f"linux/{arch}"


# ---------------------------------------------------------------------------
# Prometheus text exposition (0.0.4) parsing
# ---------------------------------------------------------------------------

_METRIC_NAME_RE = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*")
_LABEL_NAME_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
_NUMBER_RE = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")
_SPECIAL_VALUES = {"+Inf": math.inf, "Inf": math.inf, "-Inf": -math.inf, "NaN": math.nan}
_ESCAPES = {"n": "\n", "\\": "\\", '"': '"'}


@dataclasses.dataclass(frozen=True)
class Sample:
    name: str
    labels: tuple[tuple[str, str], ...]
    value: float

    def label(self, key: str, default: str | None = None) -> str | None:
        for k, v in self.labels:
            if k == key:
                return v
        return default

    def matches(self, name: str, want: Iterable[tuple[str, str]]) -> bool:
        if self.name != name:
            return False
        have = dict(self.labels)
        return all(have.get(k) == v for k, v in want)


@dataclasses.dataclass
class Exposition:
    types: dict[str, str]
    samples: list[Sample]

    def family(self, name: str) -> list[Sample]:
        return [s for s in self.samples if s.name == name]

    def find(self, name: str, want: Iterable[tuple[str, str]]) -> list[Sample]:
        want = tuple(want)
        return [s for s in self.samples if s.matches(name, want)]

    def names(self) -> set[str]:
        return {s.name for s in self.samples}


def _parse_value(token: str, lineno: int) -> float:
    if token in _SPECIAL_VALUES:
        return _SPECIAL_VALUES[token]
    if not _NUMBER_RE.fullmatch(token):
        raise ExpositionError(f"line {lineno}: bad sample value {token!r}")
    return float(token)


def _parse_sample_line(line: str, lineno: int) -> Sample:
    m = _METRIC_NAME_RE.match(line)
    if not m:
        raise ExpositionError(f"line {lineno}: bad metric name in {line[:80]!r}")
    name = m.group(0)
    pos = m.end()
    n = len(line)
    labels: list[tuple[str, str]] = []
    seen: set[str] = set()
    if pos < n and line[pos] == "{":
        pos += 1
        while True:
            while pos < n and line[pos] in " \t":
                pos += 1
            if pos >= n:
                raise ExpositionError(f"line {lineno}: unterminated label set")
            if line[pos] == "}":
                pos += 1
                break
            lm = _LABEL_NAME_RE.match(line, pos)
            if not lm:
                raise ExpositionError(f"line {lineno}: bad label name at column {pos}")
            lname = lm.group(0)
            pos = lm.end()
            while pos < n and line[pos] in " \t":
                pos += 1
            if pos >= n or line[pos] != "=":
                raise ExpositionError(f"line {lineno}: expected '=' after label {lname!r}")
            pos += 1
            while pos < n and line[pos] in " \t":
                pos += 1
            if pos >= n or line[pos] != '"':
                raise ExpositionError(f"line {lineno}: expected '\"' for label {lname!r}")
            pos += 1
            buf: list[str] = []
            while True:
                if pos >= n:
                    raise ExpositionError(f"line {lineno}: unterminated value of label {lname!r}")
                ch = line[pos]
                if ch == "\\":
                    if pos + 1 >= n or line[pos + 1] not in _ESCAPES:
                        raise ExpositionError(f"line {lineno}: bad escape in label {lname!r}")
                    buf.append(_ESCAPES[line[pos + 1]])
                    pos += 2
                    continue
                if ch == '"':
                    pos += 1
                    break
                buf.append(ch)
                pos += 1
            if lname in seen:
                raise ExpositionError(f"line {lineno}: duplicate label {lname!r}")
            seen.add(lname)
            labels.append((lname, "".join(buf)))
            while pos < n and line[pos] in " \t":
                pos += 1
            if pos < n and line[pos] == ",":
                pos += 1
                continue
            if pos < n and line[pos] == "}":
                pos += 1
                break
            raise ExpositionError(f"line {lineno}: expected ',' or '}}' after label {lname!r}")
    rest = line[pos:]
    if not rest or rest[0] not in " \t":
        raise ExpositionError(f"line {lineno}: missing sample value")
    fields = rest.split()
    if len(fields) not in (1, 2):
        raise ExpositionError(f"line {lineno}: trailing garbage after sample value")
    value = _parse_value(fields[0], lineno)
    if len(fields) == 2 and not re.fullmatch(r"-?\d+", fields[1]):
        raise ExpositionError(f"line {lineno}: bad timestamp {fields[1]!r}")
    return Sample(name, tuple(sorted(labels)), value)


def parse_exposition(text: str) -> Exposition:
    types: dict[str, str] = {}
    samples: list[Sample] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            parts = line.split(None, 3)
            if len(parts) >= 2 and parts[1] == "TYPE":
                if len(parts) != 4:
                    raise ExpositionError(f"line {lineno}: malformed TYPE comment")
                types[parts[2]] = parts[3].strip()
            continue
        samples.append(_parse_sample_line(line, lineno))
    return Exposition(types, samples)


# ---------------------------------------------------------------------------
# /telemetry analysis (reflector list/watch outcomes)
# ---------------------------------------------------------------------------


def _zero_counters() -> dict[str, float]:
    return {"list_success": 0.0, "list_error": 0.0, "watch_success": 0.0, "watch_error": 0.0}


def analyze_telemetry(expo: Exposition, expected_types: dict[str, str]) -> dict[str, Any]:
    """Per-resource list/watch outcomes and every problem found.

    `expected_types` maps collector name -> telemetry `resource` label.

    errors:  any `result="error"` sample != 0 for ANY resource (also ones not
             in `expected_types`; NaN/negative count too) and malformed samples.
    pending: expected collectors without `watch_total{result="success"}`.

    A synced informer always holds a successful watch. Whether it also
    counted a successful LIST depends on client-go: with streaming WatchList
    (the default for the pinned release) the initial state arrives through
    the watch (`sendInitialEvents`) and `list_total` only moves when a LIST
    is made, e.g. as the fallback after a failed watch. `sync_mode` records
    which path each collector took.
    """
    counters: dict[str, dict[str, float]] = {}
    errors: list[str] = []
    pending: list[str] = []
    if not expo.family(TELEMETRY_WATCH):
        pending.append(f"telemetry family {TELEMETRY_WATCH} not exposed yet")
    for family, kind in ((TELEMETRY_LIST, "list"), (TELEMETRY_WATCH, "watch")):
        for s in expo.family(family):
            resource = s.label("resource")
            result = s.label("result")
            if resource is None or result not in ("success", "error"):
                errors.append(f"malformed {family} sample labels {dict(s.labels)}")
                continue
            counters.setdefault(resource, _zero_counters())[f"{kind}_{result}"] += s.value
    for resource, c in sorted(counters.items()):
        for kind in ("list", "watch"):
            bad = c[f"{kind}_error"]
            if bad != 0:
                errors.append(
                    f'{resource}: kube_state_metrics_{kind}_total{{result="error"}} = {bad:g} (want 0)'
                )
    sync_mode: dict[str, str] = {}
    for name, typ in sorted(expected_types.items()):
        c = counters.get(typ, _zero_counters())
        if not c["watch_success"] >= 1:
            pending.append(f"{name} ({typ}): no successful watch")
        else:
            sync_mode[name] = "list+watch" if c["list_success"] >= 1 else "watch-list"
    unexpected = sorted(set(counters) - set(expected_types.values()))
    return {
        "resources": {k: counters[k] for k in sorted(counters)},
        "sync_mode": sync_mode,
        "errors": errors,
        "pending": pending,
        "unexpected_resources": unexpected,
    }


def build_info_version(expo: Exposition) -> str | None:
    for s in expo.family(TELEMETRY_BUILD_INFO):
        v = s.label("version")
        if v:
            return v
    return None


def scan_ksm_log_lines(lines: Iterable[str], limit: int = 20) -> list[str]:
    hits: list[str] = []
    for line in lines:
        if any(p.search(line) for p in KSM_LOG_ERROR_PATTERNS):
            hits.append(line.strip()[:400])
            if len(hits) >= limit:
                break
    return hits


def scan_ksm_log(text: str, limit: int = 20) -> list[str]:
    return scan_ksm_log_lines(text.splitlines(), limit=limit)


def scan_ksm_log_file(path: pathlib.Path, limit: int = 20) -> list[str]:
    """Stream the entire KSM log from byte 0; never truncate and never swallow I/O errors."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return scan_ksm_log_lines(fh, limit=limit)
    except OSError as exc:
        raise VerificationError(f"cannot read kube-state-metrics log {path}: {exc}") from exc


def parse_ksm_help_default_resources(help_text: str) -> list[str]:
    m = re.search(r'--resources\b[^\n]*?Defaults to "([^"]*)"', help_text)
    if not m:
        raise GateError("cannot find the default --resources list in `kube-state-metrics --help`")
    return [r for r in m.group(1).split(",") if r]


# ---------------------------------------------------------------------------
# kube-state-metrics argv
# ---------------------------------------------------------------------------


def build_ksm_argv(binary: str, kubeconfig: str, port: int, telemetry_port: int) -> list[str]:
    argv = [
        binary,
        f"--kubeconfig={kubeconfig}",
        "--host=127.0.0.1",
        f"--port={port}",
        "--telemetry-host=127.0.0.1",
        f"--telemetry-port={telemetry_port}",
    ]
    validate_ksm_argv(argv)
    return argv


def build_ksm_env(environ: dict[str, str] | Any) -> dict[str, str]:
    """KSM's environment minus KUBECONFIG and every proxy variable client-go would honor.

    The harness' own API client never uses an env proxy, so KSM must not either:
    both reach exactly the server URL pinned in the materialized kubeconfig.
    """
    return {k: v for k, v in environ.items() if k.upper() not in KSM_STRIPPED_ENV}


def validate_ksm_argv(argv: list[str]) -> None:
    """Refuse any flag that disables, filters or shards default collectors."""
    for arg in argv[1:]:
        flag = arg.split("=", 1)[0]
        if flag in FORBIDDEN_KSM_FLAGS:
            raise GateError(f"refusing kube-state-metrics flag {flag}: every default collector must stay enabled")


# ---------------------------------------------------------------------------
# Resource catalog, seed plan, expectations
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ResourceInfo:
    api_version: str
    namespaced: bool
    # KSM label that carries the object name.
    name_label: str
    # Families that must carry a sample for every seeded object.
    families: tuple[str, ...]


RESOURCES: dict[str, ResourceInfo] = {
    "certificatesigningrequests": ResourceInfo(
        "certificates.k8s.io/v1", False, "certificatesigningrequest",
        ("kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition"),
    ),
    "configmaps": ResourceInfo("v1", True, "configmap", ("kube_configmap_info", "kube_configmap_metadata_resource_version")),
    "cronjobs": ResourceInfo("batch/v1", True, "cronjob", ("kube_cronjob_info", "kube_cronjob_spec_suspend")),
    "daemonsets": ResourceInfo(
        "apps/v1", True, "daemonset", ("kube_daemonset_created", "kube_daemonset_status_desired_number_scheduled")
    ),
    "deployments": ResourceInfo(
        "apps/v1", True, "deployment", ("kube_deployment_spec_replicas", "kube_deployment_status_replicas")
    ),
    "endpointslices": ResourceInfo("discovery.k8s.io/v1", True, "endpointslice", ("kube_endpointslice_info",)),
    "horizontalpodautoscalers": ResourceInfo(
        "autoscaling/v2", True, "horizontalpodautoscaler",
        ("kube_horizontalpodautoscaler_info", "kube_horizontalpodautoscaler_spec_max_replicas"),
    ),
    "ingresses": ResourceInfo("networking.k8s.io/v1", True, "ingress", ("kube_ingress_info",)),
    "jobs": ResourceInfo("batch/v1", True, "job_name", ("kube_job_info", "kube_job_spec_parallelism")),
    "leases": ResourceInfo("coordination.k8s.io/v1", True, "lease", ("kube_lease_owner",)),
    "limitranges": ResourceInfo("v1", True, "limitrange", ("kube_limitrange", "kube_limitrange_created")),
    "mutatingadmissionpolicies": ResourceInfo(
        "admissionregistration.k8s.io/v1", False, "mutatingadmissionpolicy", ("kube_mutatingadmissionpolicy_info",)
    ),
    "mutatingadmissionpolicybindings": ResourceInfo(
        "admissionregistration.k8s.io/v1", False, "mutatingadmissionpolicybinding",
        ("kube_mutatingadmissionpolicybinding_info",),
    ),
    "mutatingwebhookconfigurations": ResourceInfo(
        "admissionregistration.k8s.io/v1", False, "mutatingwebhookconfiguration",
        ("kube_mutatingwebhookconfiguration_info",),
    ),
    "namespaces": ResourceInfo("v1", False, "namespace", ("kube_namespace_status_phase", "kube_namespace_created")),
    "networkpolicies": ResourceInfo("networking.k8s.io/v1", True, "networkpolicy", ("kube_networkpolicy_created",)),
    "nodes": ResourceInfo("v1", False, "node", ("kube_node_info", "kube_node_spec_unschedulable")),
    "persistentvolumeclaims": ResourceInfo("v1", True, "persistentvolumeclaim", ("kube_persistentvolumeclaim_info",)),
    "persistentvolumes": ResourceInfo("v1", False, "persistentvolume", ("kube_persistentvolume_info",)),
    "poddisruptionbudgets": ResourceInfo(
        "policy/v1", True, "poddisruptionbudget", ("kube_poddisruptionbudget_status_current_healthy",)
    ),
    "pods": ResourceInfo("v1", True, "pod", ("kube_pod_info",)),
    "replicasets": ResourceInfo("apps/v1", True, "replicaset", ("kube_replicaset_spec_replicas",)),
    "replicationcontrollers": ResourceInfo(
        "v1", True, "replicationcontroller", ("kube_replicationcontroller_spec_replicas",)
    ),
    "resourcequotas": ResourceInfo("v1", True, "resourcequota", ("kube_resourcequota", "kube_resourcequota_created")),
    "secrets": ResourceInfo("v1", True, "secret", ("kube_secret_info",)),
    "services": ResourceInfo("v1", True, "service", ("kube_service_info",)),
    "statefulsets": ResourceInfo(
        "apps/v1", True, "statefulset", ("kube_statefulset_replicas", "kube_statefulset_status_replicas")
    ),
    "storageclasses": ResourceInfo("storage.k8s.io/v1", False, "storageclass", ("kube_storageclass_info",)),
    "validatingadmissionpolicies": ResourceInfo(
        "admissionregistration.k8s.io/v1", False, "validatingadmissionpolicy", ("kube_validatingadmissionpolicy_info",)
    ),
    "validatingadmissionpolicybindings": ResourceInfo(
        "admissionregistration.k8s.io/v1", False, "validatingadmissionpolicybinding",
        ("kube_validatingadmissionpolicybinding_info",),
    ),
    "validatingwebhookconfigurations": ResourceInfo(
        "admissionregistration.k8s.io/v1", False, "validatingwebhookconfiguration",
        ("kube_validatingwebhookconfiguration_info",),
    ),
    "volumeattachments": ResourceInfo("storage.k8s.io/v1", False, "volumeattachment", ("kube_volumeattachment_info",)),
}


def collection_path(resource: str, namespace: str | None = None) -> str:
    info = RESOURCES[resource]
    base = f"/apis/{info.api_version}" if "/" in info.api_version else f"/api/{info.api_version}"
    if info.namespaced:
        if not namespace:
            raise GateError(f"{resource} is namespaced: namespace required")
        return f"{base}/namespaces/{namespace}/{resource}"
    return f"{base}/{resource}"


def object_path(resource: str, name: str, namespace: str | None = None, subresource: str | None = None) -> str:
    path = f"{collection_path(resource, namespace)}/{urllib.parse.quote(name, safe='')}"
    return f"{path}/{subresource}" if subresource else path


def object_labels(resource: str, name: str, namespace: str | None) -> tuple[tuple[str, str], ...]:
    info = RESOURCES[resource]
    labels = [(info.name_label, name)]
    if info.namespaced and namespace:
        labels.append(("namespace", namespace))
    return tuple(sorted(labels))


@dataclasses.dataclass(frozen=True)
class Expectation:
    resource: str
    family: str
    labels: tuple[tuple[str, str], ...]
    # Exact value the sample must have; None = any value (presence only).
    value: float | None = None

    @property
    def key(self) -> tuple[str, tuple[tuple[str, str], ...]]:
        return (self.family, self.labels)

    def describe(self) -> str:
        sel = ",".join(f'{k}="{v}"' for k, v in self.labels)
        want = "" if self.value is None else f" == {self.value:g}"
        return f"{self.family}{{{sel}}}{want}"


def unmet_expectations(expo: Exposition, expectations: Iterable[Expectation]) -> list[str]:
    """Descriptions of expectations with no matching sample / wrong value."""
    unmet: list[str] = []
    for exp in expectations:
        samples = expo.find(exp.family, exp.labels)
        if not samples:
            unmet.append(f"missing {exp.describe()}")
        elif exp.value is not None and not any(s.value == exp.value for s in samples):
            got = ",".join(f"{s.value:g}" for s in samples)
            unmet.append(f"{exp.describe()} (got {got})")
    return unmet


def present_expectations(expo: Exposition, expectations: Iterable[Expectation]) -> list[str]:
    """Descriptions of expectations that still have a matching sample."""
    return [f"still present {e.describe()}" for e in expectations if expo.find(e.family, e.labels)]


@dataclasses.dataclass(frozen=True)
class RunNames:
    namespace: str
    prefix: str

    @classmethod
    def generate(cls, token: str | None = None) -> "RunNames":
        token = token or secrets.token_hex(3)
        if not re.fullmatch(r"[0-9a-z]{1,12}", token):
            raise GateError(f"bad run token {token!r}")
        return cls(namespace=f"ksm-e2e-{token}", prefix=f"ksm-{token}")


@dataclasses.dataclass
class SeedObject:
    resource: str
    name: str
    namespace: str | None
    body: dict[str, Any]
    status_body: dict[str, Any] | None = None

    @property
    def labels(self) -> tuple[tuple[str, str], ...]:
        return object_labels(self.resource, self.name, self.namespace)


def _meta(
    name: str,
    namespace: str | None,
    run_prefix: str,
    labels: dict[str, str] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "name": name,
        "labels": {"rustkube.io/gate": "ksm", RUN_LABEL_KEY: run_prefix, **(labels or {})},
    }
    if namespace:
        meta["namespace"] = namespace
    return meta


def _pod_template(app: str, restart_policy: str | None = None) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "containers": [
            {
                "name": "app",
                "image": POD_IMAGE,
                "resources": {
                    "requests": {"cpu": "10m", "memory": "16Mi"},
                    "limits": {"cpu": "50m", "memory": "32Mi"},
                },
            }
        ]
    }
    if restart_policy:
        spec["restartPolicy"] = restart_policy
    return {"metadata": {"labels": {"app": app}}, "spec": spec}


def build_seed_plan(run: RunNames, node_name: str, csr_pem: str) -> list[SeedObject]:
    """One object per default collector family (nodes are observed, not created)."""
    ns = run.namespace
    p = run.prefix
    web = {"app": "web"}
    gadget_rules = [
        {
            "operations": ["CREATE"],
            "apiGroups": ["ksm.example.com"],
            "apiVersions": ["v1"],
            "resources": ["gadgets"],
            "scope": "Namespaced",
        }
    ]
    run_ns_selector = {
        "matchLabels": {
            "kubernetes.io/metadata.name": ns,
            RUN_LABEL_KEY: p,
        }
    }
    svc_ref = {"service": {"namespace": ns, "name": "web", "path": "/validate", "port": 443}}
    plan: list[tuple[str, str, bool, dict[str, Any]]] = [
        ("namespaces", ns, False, {"apiVersion": "v1", "kind": "Namespace"}),
        ("configmaps", "app-config", True, {"apiVersion": "v1", "kind": "ConfigMap", "data": {"mode": "seed"}}),
        (
            "secrets",
            "app-secret",
            True,
            {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "data": {"k": base64.b64encode(b"ksm").decode()}},
        ),
        (
            "services",
            "web",
            True,
            {
                "apiVersion": "v1",
                "kind": "Service",
                "spec": {
                    "clusterIP": "None",
                    "selector": web,
                    "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
                },
            },
        ),
        (
            "endpointslices",
            "web-manual",
            True,
            {
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {"labels": {"kubernetes.io/service-name": "web-manual"}},
                "addressType": "IPv4",
                "endpoints": [
                    {"addresses": ["10.244.0.250"], "conditions": {"ready": True, "serving": True, "terminating": False}}
                ],
                "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
            },
        ),
        (
            "deployments",
            "web",
            True,
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "spec": {"replicas": 2, "selector": {"matchLabels": web}, "template": _pod_template("web")},
            },
        ),
        (
            "replicasets",
            "standalone",
            True,
            {
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "standalone"}},
                    "template": _pod_template("standalone"),
                },
            },
        ),
        (
            "statefulsets",
            "db",
            True,
            {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "spec": {
                    "replicas": 1,
                    "serviceName": "web",
                    "selector": {"matchLabels": {"app": "db"}},
                    "template": _pod_template("db"),
                },
            },
        ),
        (
            "daemonsets",
            "agent",
            True,
            {
                "apiVersion": "apps/v1",
                "kind": "DaemonSet",
                "spec": {"selector": {"matchLabels": {"app": "agent"}}, "template": _pod_template("agent")},
            },
        ),
        (
            "replicationcontrollers",
            "legacy",
            True,
            {
                "apiVersion": "v1",
                "kind": "ReplicationController",
                "spec": {"replicas": 1, "selector": {"app": "legacy"}, "template": _pod_template("legacy")},
            },
        ),
        (
            "pods",
            "solo",
            True,
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"labels": {"app": "solo"}}, **_pod_template("solo")},
        ),
        (
            "jobs",
            "migrate",
            True,
            {
                "apiVersion": "batch/v1",
                "kind": "Job",
                "spec": {
                    "completions": 1,
                    "parallelism": 1,
                    "activeDeadlineSeconds": 600,
                    "template": _pod_template("migrate", "Never"),
                },
            },
        ),
        (
            "cronjobs",
            "nightly",
            True,
            {
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "spec": {
                    "schedule": "0 3 * * *",
                    "suspend": False,
                    "jobTemplate": {"spec": {"template": _pod_template("nightly", "Never")}},
                },
            },
        ),
        (
            "ingresses",
            "web",
            True,
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "Ingress",
                "spec": {
                    "ingressClassName": "ksm-gate",
                    "rules": [
                        {
                            "host": "web.ksm.example",
                            "http": {
                                "paths": [
                                    {
                                        "path": "/",
                                        "pathType": "Prefix",
                                        "backend": {"service": {"name": "web", "port": {"number": 80}}},
                                    }
                                ]
                            },
                        }
                    ],
                },
            },
        ),
        (
            "networkpolicies",
            "deny-all",
            True,
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
            },
        ),
        (
            "storageclasses",
            f"{p}-sc",
            False,
            {
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "provisioner": "local.csi.rustkube.io",
                "reclaimPolicy": "Delete",
                "volumeBindingMode": "WaitForFirstConsumer",
            },
        ),
        (
            "persistentvolumes",
            f"{p}-pv",
            False,
            {
                "apiVersion": "v1",
                "kind": "PersistentVolume",
                "spec": {
                    "capacity": {"storage": "1Gi"},
                    "accessModes": ["ReadWriteOnce"],
                    "persistentVolumeReclaimPolicy": "Retain",
                    "storageClassName": f"{p}-sc",
                    "hostPath": {"path": f"/srv/{p}-pv"},
                    "claimRef": {"kind": "PersistentVolumeClaim", "namespace": ns, "name": "data"},
                },
            },
        ),
        (
            "persistentvolumeclaims",
            "data",
            True,
            {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": f"{p}-sc",
                    "volumeName": f"{p}-pv",
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            },
        ),
        (
            "volumeattachments",
            f"{p}-va",
            False,
            {
                "apiVersion": "storage.k8s.io/v1",
                "kind": "VolumeAttachment",
                "spec": {
                    "attacher": "local.csi.rustkube.io",
                    "nodeName": node_name,
                    "source": {"persistentVolumeName": f"{p}-pv"},
                },
            },
        ),
        (
            "poddisruptionbudgets",
            "web-pdb",
            True,
            {
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "spec": {"minAvailable": 1, "selector": {"matchLabels": web}},
            },
        ),
        (
            "resourcequotas",
            "compute",
            True,
            {"apiVersion": "v1", "kind": "ResourceQuota", "spec": {"hard": {"pods": "50", "requests.cpu": "4"}}},
        ),
        (
            "limitranges",
            "limits",
            True,
            {
                "apiVersion": "v1",
                "kind": "LimitRange",
                "spec": {
                    "limits": [
                        {
                            "type": "Container",
                            "default": {"cpu": "50m"},
                            "defaultRequest": {"cpu": "10m"},
                            "max": {"cpu": "2"},
                        }
                    ]
                },
            },
        ),
        (
            "horizontalpodautoscalers",
            "web",
            True,
            {
                "apiVersion": "autoscaling/v2",
                "kind": "HorizontalPodAutoscaler",
                "spec": {
                    "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
                    "minReplicas": 2,
                    "maxReplicas": 6,
                    "metrics": [
                        {
                            "type": "Resource",
                            "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": 70}},
                        }
                    ],
                },
            },
        ),
        (
            "leases",
            "leader",
            True,
            {
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "spec": {
                    "holderIdentity": "solo",
                    "leaseDurationSeconds": 15,
                    "acquireTime": FAKE_RENEW_TIME,
                    "renewTime": FAKE_RENEW_TIME,
                },
            },
        ),
        (
            "certificatesigningrequests",
            f"{p}-csr",
            False,
            {
                "apiVersion": "certificates.k8s.io/v1",
                "kind": "CertificateSigningRequest",
                "spec": {
                    "request": base64.b64encode(csr_pem.encode("ascii")).decode("ascii"),
                    "signerName": "example.com/ksm-gate",
                    "usages": ["client auth"],
                },
            },
        ),
        (
            "validatingwebhookconfigurations",
            f"{p}-vwc",
            False,
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "webhooks": [
                    {
                        "name": "vgadget.ksm.example.com",
                        "clientConfig": svc_ref,
                        "rules": gadget_rules,
                        "namespaceSelector": run_ns_selector,
                        "sideEffects": "None",
                        "admissionReviewVersions": ["v1"],
                        "failurePolicy": "Ignore",
                    }
                ],
            },
        ),
        (
            "mutatingwebhookconfigurations",
            f"{p}-mwc",
            False,
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingWebhookConfiguration",
                "webhooks": [
                    {
                        "name": "mgadget.ksm.example.com",
                        "clientConfig": svc_ref,
                        "rules": gadget_rules,
                        "namespaceSelector": run_ns_selector,
                        "sideEffects": "None",
                        "admissionReviewVersions": ["v1"],
                        "failurePolicy": "Ignore",
                    }
                ],
            },
        ),
        (
            "validatingadmissionpolicies",
            f"{p}-vap",
            False,
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicy",
                "spec": {
                    "matchConstraints": {
                        "namespaceSelector": run_ns_selector,
                        "resourceRules": gadget_rules,
                    },
                    "validations": [{"expression": "object.metadata.name != 'forbidden'"}],
                },
            },
        ),
        (
            "validatingadmissionpolicybindings",
            f"{p}-vapb",
            False,
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicyBinding",
                "spec": {
                    "policyName": f"{p}-vap",
                    "validationActions": ["Deny"],
                    "matchResources": {"namespaceSelector": run_ns_selector},
                },
            },
        ),
        (
            "mutatingadmissionpolicies",
            f"{p}-map",
            False,
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingAdmissionPolicy",
                "spec": {
                    "matchConstraints": {
                        "namespaceSelector": run_ns_selector,
                        "resourceRules": gadget_rules,
                    },
                    "reinvocationPolicy": "Never",
                    "mutations": [
                        {
                            "patchType": "ApplyConfiguration",
                            "applyConfiguration": {
                                "expression": 'Object{metadata: Object.metadata{labels: {"seen": "true"}}}'
                            },
                        }
                    ],
                },
            },
        ),
        (
            "mutatingadmissionpolicybindings",
            f"{p}-mapb",
            False,
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingAdmissionPolicyBinding",
                "spec": {
                    "policyName": f"{p}-map",
                    "matchResources": {"namespaceSelector": run_ns_selector},
                },
            },
        ),
    ]
    # Stock KSM v2.20.0 only emits `kube_resourcequota` samples once status.hard / status.used
    # are populated (otherwise only `kube_resourcequota_created` is emitted). The seeded
    # status.used is only a bootstrap: a live ResourceQuota controller recomputes it from the
    # run namespace's real pods, so its value is checked live (`_quota_used_probe`).
    seed_status: dict[str, dict[str, Any]] = {
        "resourcequotas": {
            "hard": {"pods": "50", "requests.cpu": "4"},
            "used": {"pods": "1", "requests.cpu": "10m"},
        }
    }
    objects: list[SeedObject] = []
    for resource, name, namespaced, body in plan:
        if RESOURCES[resource].namespaced != namespaced:
            raise GateError(f"seed plan scope mismatch for {resource}")
        namespace = ns if namespaced else None
        body = json.loads(json.dumps(body))
        extra_meta = body.pop("metadata", {})
        meta = _meta(name, namespace, p, extra_meta.get("labels"))
        body["metadata"] = meta
        status_body = json.loads(json.dumps(seed_status[resource])) if resource in seed_status else None
        objects.append(SeedObject(resource, name, namespace, body, status_body=status_body))
    return objects


# Initial values asserted right after seeding (family -> value) per resource.
SEED_VALUES: dict[tuple[str, str], float] = {
    ("deployments", "kube_deployment_spec_replicas"): 2,
    ("statefulsets", "kube_statefulset_replicas"): 1,
    ("horizontalpodautoscalers", "kube_horizontalpodautoscaler_spec_max_replicas"): 6,
    ("jobs", "kube_job_spec_parallelism"): 1,
    ("cronjobs", "kube_cronjob_spec_suspend"): 0,
}


def build_seed_expectations(plan: list[SeedObject], node_name: str) -> list[Expectation]:
    out: list[Expectation] = []
    for obj in plan:
        info = RESOURCES[obj.resource]
        for family in info.families:
            labels = obj.labels
            value = SEED_VALUES.get((obj.resource, family))
            if obj.resource == "namespaces" and family == "kube_namespace_status_phase":
                labels = tuple(sorted(labels + (("phase", "Active"),)))
                value = 1
            if obj.resource == "certificatesigningrequests" and family == "kube_certificatesigningrequest_condition":
                labels = tuple(sorted(labels + (("condition", "approved"),)))
                value = 0
            if obj.resource == "resourcequotas" and family == "kube_resourcequota":
                out.append(
                    Expectation(
                        obj.resource,
                        family,
                        tuple(sorted(labels + (("resource", "pods"), ("type", "hard")))),
                        50,
                    )
                )
                # Value checked against the live API status.used.pods by `_quota_used_probe`.
                out.append(
                    Expectation(
                        obj.resource,
                        family,
                        tuple(sorted(labels + (("resource", "pods"), ("type", "used")))),
                    )
                )
                continue
            out.append(Expectation(obj.resource, family, labels, value))
    for family in RESOURCES["nodes"].families:
        out.append(Expectation("nodes", family, object_labels("nodes", node_name, None)))
    covered = {e.resource for e in out}
    missing = sorted(set(RESOURCES) - covered)
    if missing:
        raise GateError(f"seed plan does not cover collectors: {missing}")
    return out


@dataclasses.dataclass
class Mutation:
    name: str
    resource: str
    obj_name: str
    namespace: str | None
    # "merge-patch" (patch below) or "approve" (CSR /approval subresource).
    action: str
    patch: dict[str, Any] | None
    # Expectation that must hold afterwards (replaces the one with the same key).
    expect: Expectation | None = None
    # Family whose value must differ from its pre-mutation snapshot.
    expect_changed: tuple[str, tuple[tuple[str, str], ...]] | None = None


def build_mutations(run: RunNames, node_name: str, owned: bool) -> list[Mutation]:
    ns = run.namespace
    p = run.prefix

    def exp(resource: str, name: str, family: str, value: float, extra: tuple[tuple[str, str], ...] = ()) -> Expectation:
        namespace = ns if RESOURCES[resource].namespaced else None
        labels = tuple(sorted(object_labels(resource, name, namespace) + extra))
        return Expectation(resource, family, labels, value)

    muts = [
        Mutation(
            "scale deployment 2->3", "deployments", "web", ns, "merge-patch", {"spec": {"replicas": 3}},
            exp("deployments", "web", "kube_deployment_spec_replicas", 3),
        ),
        Mutation(
            "scale statefulset 1->2", "statefulsets", "db", ns, "merge-patch", {"spec": {"replicas": 2}},
            exp("statefulsets", "db", "kube_statefulset_replicas", 2),
        ),
        Mutation(
            "hpa maxReplicas 6->7", "horizontalpodautoscalers", "web", ns, "merge-patch", {"spec": {"maxReplicas": 7}},
            exp("horizontalpodautoscalers", "web", "kube_horizontalpodautoscaler_spec_max_replicas", 7),
        ),
        Mutation(
            "job parallelism 1->2", "jobs", "migrate", ns, "merge-patch", {"spec": {"parallelism": 2}},
            exp("jobs", "migrate", "kube_job_spec_parallelism", 2),
        ),
        Mutation(
            "suspend cronjob", "cronjobs", "nightly", ns, "merge-patch", {"spec": {"suspend": True}},
            exp("cronjobs", "nightly", "kube_cronjob_spec_suspend", 1),
        ),
        Mutation(
            "configmap data update", "configmaps", "app-config", ns, "merge-patch", {"data": {"mode": "mutated"}},
            expect_changed=(
                "kube_configmap_metadata_resource_version",
                object_labels("configmaps", "app-config", ns),
            ),
        ),
        Mutation(
            "approve csr", "certificatesigningrequests", f"{p}-csr", None, "approve", None,
            exp("certificatesigningrequests", f"{p}-csr", "kube_certificatesigningrequest_condition", 1,
                (("condition", "approved"),)),
        ),
    ]
    if owned:
        # Node objects are only mutated on a server this run owns.
        muts += [
            Mutation(
                "cordon node", "nodes", node_name, None, "merge-patch", {"spec": {"unschedulable": True}},
                exp("nodes", node_name, "kube_node_spec_unschedulable", 1),
            ),
            Mutation(
                "uncordon node", "nodes", node_name, None, "merge-patch", {"spec": {"unschedulable": None}},
                exp("nodes", node_name, "kube_node_spec_unschedulable", 0),
            ),
        ]
    return muts


DELETED_RESOURCES = ("configmaps", "secrets", "storageclasses", "certificatesigningrequests",
                     "validatingwebhookconfigurations")


def expectation_of(exp: Expectation, obj: SeedObject) -> bool:
    """True if `exp` describes a family sample of seeded object `obj`."""
    return exp.resource == obj.resource and set(obj.labels) <= set(exp.labels)


def build_deletions(plan: list[SeedObject]) -> list[SeedObject]:
    """Objects deleted in the delete phase (their families must vanish).

    Only leaf objects: nothing else in the plan references them in a way that
    blocks deletion (the PV references the StorageClass by name only).
    """
    return [o for o in plan if o.resource in DELETED_RESOURCES]


# ---------------------------------------------------------------------------
# kubeconfig / identity / API client
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class KubeconfigInfo:
    server: str
    host: str
    port: int
    ca_pem: bytes | None
    client_cert_pem: bytes | None
    client_key_pem: bytes | None
    token: str | None
    insecure: bool
    base_path: str = ""


def _url_authority(url: str) -> str:
    """The raw authority of `url` (between `//` and the next `/`, `?` or `#`), no parsing involved."""
    _, sep, rest = url.partition("//")
    if not sep:
        return ""
    return re.split(r"[/?#]", rest, maxsplit=1)[0]


def url_has_userinfo(url: str) -> bool:
    """True if `url` carries `user[:password]@` in its authority (credentials that must never be reported)."""
    if "@" in _url_authority(url):
        return True
    try:
        parts = urllib.parse.urlsplit(url)
        return parts.username is not None or parts.password is not None
    except ValueError:
        return True  # unparseable: treat as possibly carrying credentials


def redact_url(url: Any) -> str:
    """`url` with any userinfo replaced by `***` (for diagnostics; never echoes credentials)."""
    text = str(url)
    auth = _url_authority(text)
    if "@" not in auth:
        return text
    head, _, rest = text.partition("//")
    return f"{head}//***@{auth.rsplit('@', 1)[1]}{rest[len(auth):]}"


def _normalize_base_path(raw: str) -> str:
    cleaned = raw.rstrip("/")
    if not cleaned:
        return ""
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned


# Strict block-YAML subset accepted for `--kubeconfig` (what kubectl, k3s and
# RustKube emit): block mappings and sequences of single-line plain or quoted
# scalars. Everything client-go would read but a line scan could misread is
# refused: flow collections (`{as: admin}`), anchors/aliases, tags, block
# scalars, multi-document streams, merge keys, tabs and duplicate keys.
_YAML_PLAIN_FORBIDDEN_START = frozenset("{}[]&*!|>%@`,#?'\"")
_YAML_DQ_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "n": "\n", "t": "\t"}
# The only flow collections accepted: kubectl writes `preferences: {}`.
_YAML_EMPTY_FLOW = {"{}": {}, "[]": []}
# Plain (unquoted) scalars a YAML parser reads as null (YAML 1.1 / 1.2 core schema): `null` here is
# None, never the string "null" (a quoted "null" / '~' stays a string).
_YAML_NULL_PLAIN = frozenset({"null", "Null", "NULL", "~"})
# Keys a kubeconfig `cluster` / `user` / `context` body and a `clusters` / `users` /
# `contexts` list entry may carry (anything else is refused).
KUBECONFIG_ALLOWED_KEYS = {
    "cluster": frozenset({"server", "certificate-authority", "certificate-authority-data",
                          "insecure-skip-tls-verify", "disable-compression", "extensions"}),
    "user": frozenset({"client-certificate", "client-certificate-data", "client-key", "client-key-data", "token"}),
    "context": frozenset({"cluster", "user", "namespace", "extensions"}),
    "clusters": frozenset({"name", "cluster"}),
    "users": frozenset({"name", "user"}),
    "contexts": frozenset({"name", "context"}),
}


@dataclasses.dataclass
class _YamlTok:
    lineno: int
    col: int
    seq: bool  # a `- ` sequence entry marker (its content, if any, is the next token)
    key: str | None = None
    value: Any = None
    has_value: bool = False


def _yaml_error(lineno: int, msg: str) -> GateError:
    """Line number + a FIXED syntax category only: never the raw line / scalar / key text.

    An offending line can carry credentials (`server:https://user:secret@host` with the space
    after `:` missing), and this message reaches stderr and the JSON report.
    """
    return GateError(
        f"kubeconfig line {lineno}: {msg}: only plain block-style YAML is accepted "
        "(no flow collections, anchors, aliases, tags, block scalars, tabs or duplicate keys)"
    )


def _yaml_quoted(text: str, lineno: int) -> tuple[str, str]:
    """Parse a single-line quoted scalar at the start of `text`; returns `(value, rest)`."""
    quote = text[0]
    out: list[str] = []
    i = 1
    while i < len(text):
        ch = text[i]
        if quote == "'" and ch == "'":
            if text[i + 1:i + 2] == "'":
                out.append("'")
                i += 2
                continue
            return "".join(out), text[i + 1:]
        if quote == '"' and ch == "\\":
            esc = text[i + 1:i + 2]
            if esc not in _YAML_DQ_ESCAPES:
                raise _yaml_error(lineno, "unsupported escape in a double-quoted scalar")
            out.append(_YAML_DQ_ESCAPES[esc])
            i += 2
            continue
        if quote == '"' and ch == '"':
            return "".join(out), text[i + 1:]
        out.append(ch)
        i += 1
    raise _yaml_error(lineno, "unterminated or multi-line quoted scalar")


def _yaml_trailing(rest: str, lineno: int) -> None:
    stripped = rest.strip(" ")
    if stripped and not (stripped.startswith("#") and (rest[:1] == " " or not rest)):
        raise _yaml_error(lineno, "unexpected text after a quoted scalar")


def _yaml_scalar(text: str, lineno: int) -> Any:
    """A single-line value: quoted, plain, or exactly `{}` / `[]`."""
    if text[:1] in ("'", '"'):
        value, rest = _yaml_quoted(text, lineno)
        _yaml_trailing(rest, lineno)
        return value
    cut = text.find(" #")
    plain = (text if cut < 0 else text[:cut]).rstrip(" ")
    if plain in _YAML_EMPTY_FLOW:
        return type(_YAML_EMPTY_FLOW[plain])()
    if plain[:1] in _YAML_PLAIN_FORBIDDEN_START:
        raise _yaml_error(lineno, "unsupported YAML syntax (flow collection, anchor, alias, tag or block scalar)")
    if plain.startswith("- ") or plain == "-" or ": " in plain or plain.endswith(":"):
        raise _yaml_error(lineno, "unsupported nested value")
    if plain in _YAML_NULL_PLAIN:
        return None
    return plain


def _yaml_tokens(text: str) -> list[_YamlTok]:
    toks: list[_YamlTok] = []
    for lineno, raw in enumerate(text.split("\n"), start=1):
        line = raw[:-1] if raw.endswith("\r") else raw
        if "\t" in line or "\r" in line:
            raise _yaml_error(lineno, "tab or carriage return")
        body = line.lstrip(" ")
        if not body or body.startswith("#"):
            continue
        col = len(line) - len(body)
        if col == 0 and (body.startswith("---") or body.startswith("...") or body.startswith("%")):
            raise _yaml_error(lineno, "multi-document streams and directives are not supported")
        if body == "-" or body.startswith("- "):
            toks.append(_YamlTok(lineno, col, True))
            rest = body[1:].lstrip(" ")
            if not rest or rest.startswith("#"):
                raise _yaml_error(lineno, "empty or multi-line sequence entries are not supported")
            col += len(body) - len(rest)
            body = rest
            if body == "-" or body.startswith("- "):
                raise _yaml_error(lineno, "nested sequences are not supported")
        if body[:1] in ("'", '"'):
            key, after = _yaml_quoted(body, lineno)
            if not (after == ":" or after.startswith(": ")):
                # A quoted scalar sequence entry.
                if not toks or not toks[-1].seq or toks[-1].lineno != lineno:
                    raise _yaml_error(lineno, "a bare scalar is not a mapping entry")
                _yaml_trailing(after, lineno)
                toks[-1].value, toks[-1].has_value = key, True
                continue
            rest = after[1:]
        else:
            m = re.match(r"([^:#]*?):(?: |$)", body)
            if m is None:
                if not toks or not toks[-1].seq or toks[-1].lineno != lineno:
                    raise _yaml_error(lineno, "not a `key: value` line")
                toks[-1].value, toks[-1].has_value = _yaml_scalar(body, lineno), True
                continue
            key = m.group(1)
            if key != key.rstrip(" "):
                # YAML drops the trailing spaces (`as : admin` IS the key `as`): refuse instead of
                # letting `as ` / `token ` slip past the duplicate, denylist and allowlist checks.
                raise _yaml_error(lineno, "whitespace before ':' in a mapping key")
            if not key or key[:1] in _YAML_PLAIN_FORBIDDEN_START or key == "<<" or key.startswith("- "):
                raise _yaml_error(lineno, "unsupported mapping key")
            if key in _YAML_NULL_PLAIN:
                raise _yaml_error(lineno, "null mapping key")
            rest = body[m.end():]
        rest = rest.lstrip(" ")
        tok = _YamlTok(lineno, col, False, key=key)
        if rest and not rest.startswith("#"):
            tok.value, tok.has_value = _yaml_scalar(rest, lineno), True
        toks.append(tok)
    return toks


def _yaml_parse_block(toks: list[_YamlTok], i: int, parent_col: int) -> tuple[Any, int]:
    """Value of a `key:` with nothing inline: a nested mapping, a sequence, or null."""
    if i >= len(toks):
        return None, i
    tok = toks[i]
    if tok.seq and tok.col >= parent_col:
        return _yaml_parse_seq(toks, i, tok.col)
    if not tok.seq and tok.col > parent_col:
        return _yaml_parse_map(toks, i, tok.col)
    return None, i


def _yaml_parse_map(toks: list[_YamlTok], i: int, col: int) -> tuple[dict[str, Any], int]:
    out: dict[str, Any] = {}
    while i < len(toks) and toks[i].col == col and not toks[i].seq:
        tok = toks[i]
        key = tok.key or ""
        if key in out:
            raise _yaml_error(tok.lineno, "duplicate mapping key")
        if tok.has_value:
            out[key] = tok.value
            i += 1
        else:
            out[key], i = _yaml_parse_block(toks, i + 1, col)
    if i < len(toks) and toks[i].col > col:
        raise _yaml_error(toks[i].lineno, "unexpected indentation")
    return out, i


def _yaml_parse_seq(toks: list[_YamlTok], i: int, col: int) -> tuple[list[Any], int]:
    out: list[Any] = []
    while i < len(toks) and toks[i].col == col and toks[i].seq:
        tok = toks[i]
        if tok.has_value:
            out.append(tok.value)
            i += 1
            continue
        if i + 1 >= len(toks) or toks[i + 1].seq or toks[i + 1].lineno != tok.lineno:
            raise _yaml_error(tok.lineno, "empty sequence entry")
        item, i = _yaml_parse_map(toks, i + 1, toks[i + 1].col)
        out.append(item)
    if i < len(toks) and toks[i].col > col:
        raise _yaml_error(toks[i].lineno, "unexpected indentation")
    return out, i


def parse_kubeconfig_yaml(text: str) -> Any:
    """Parse the strict block-YAML subset above into dicts / lists / str (refusing everything else)."""
    toks = _yaml_tokens(text)
    if not toks:
        return {}
    if toks[0].seq:
        doc, i = _yaml_parse_seq(toks, 0, toks[0].col)
    else:
        doc, i = _yaml_parse_map(toks, 0, toks[0].col)
    if i != len(toks):
        raise _yaml_error(toks[i].lineno, "inconsistent indentation")
    return doc


def _kc_dicts(node: Any, parent_key: str | None = None) -> Iterator[tuple[str | None, dict[str, Any]]]:
    """Every mapping in the parsed kubeconfig (at ANY depth) with the key it is the value of."""
    if isinstance(node, dict):
        yield parent_key, node
        for k, v in node.items():
            yield from _kc_dicts(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from _kc_dicts(v, parent_key)


def _kc_scalar(body: dict[str, Any], key: str, where: str) -> str | None:
    """`body[key]` of ONE resolved mapping: a string, or None when absent / null."""
    v = body.get(key)
    if v is None:
        return None
    if not isinstance(v, str):
        raise GateError(f"kubeconfig {where}.{key} must be a scalar, got {type(v).__name__}")
    return v


def _kc_ref(body: dict[str, Any], key: str, where: str) -> str:
    ref = _kc_scalar(body, key, where)
    if not ref:
        raise GateError(f"kubeconfig {where} has no `{key}` reference: credentials cannot be resolved")
    return ref


def _kc_named(doc: dict[str, Any], list_key: str, name: str, body_key: str) -> dict[str, Any]:
    """The `body_key` mapping of the ONE `list_key` entry named exactly `name` (missing/ambiguous refused)."""
    entries = doc.get(list_key)
    if not isinstance(entries, list):
        raise GateError(f"kubeconfig has no `{list_key}` list: cannot resolve {name!r}")
    names: list[str] = []
    for entry in entries:
        entry_name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(entry_name, str) or not entry_name:
            raise GateError(f"kubeconfig `{list_key}` entries must be mappings with a non-empty `name`")
        names.append(entry_name)
    matches = [e for e in entries if e["name"] == name]
    if not matches:
        raise GateError(f"kubeconfig {list_key} has no entry named {name!r} (unresolved reference)")
    if len(matches) > 1 or len(set(names)) != len(names):
        raise GateError(f"kubeconfig {list_key} has duplicate entry names {sorted(names)} (ambiguous reference)")
    entry = matches[0]
    if body_key not in entry:
        raise GateError(f"kubeconfig {list_key} entry {name!r} has no `{body_key}` mapping")
    body = entry[body_key]
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise GateError(f"kubeconfig {list_key} entry {name!r}: `{body_key}` must be a mapping")
    return body


def resolve_kubeconfig_target(doc: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """`(cluster, user)` bodies selected by `current-context` (exact names; nothing else is ever read)."""
    if not isinstance(doc, dict):
        raise GateError("kubeconfig is not a mapping")
    current = doc.get("current-context")
    if not isinstance(current, str) or not current:
        raise GateError("kubeconfig has no current-context: the target cluster and user cannot be resolved")
    context = _kc_named(doc, "contexts", current, "context")
    cluster = _kc_named(doc, "clusters", _kc_ref(context, "cluster", f"context {current!r}"), "cluster")
    user = _kc_named(doc, "users", _kc_ref(context, "user", f"context {current!r}"), "user")
    return cluster, user


def kubeconfig_unsupported_keys(doc: Any) -> list[str]:
    """Routing/auth keys in ANY parsed mapping, plus unknown keys of every cluster/user/context entry."""
    found: list[str] = []
    for parent, d in _kc_dicts(doc):
        found.extend(k for k in d if k in UNSUPPORTED_KUBECONFIG_KEYS)
        allowed = KUBECONFIG_ALLOWED_KEYS.get(parent or "")
        if allowed is not None:
            found.extend(f"{parent}.{k}" for k in d if k not in allowed and k not in UNSUPPORTED_KUBECONFIG_KEYS)
    return sorted(set(found))


def parse_kubeconfig_text(text: str, base_dir: pathlib.Path) -> KubeconfigInfo:
    """Parse (strictly) and validate a kubeconfig BEFORE anything connects with it.

    Server / CA / insecure come ONLY from the cluster, and client cert / key /
    token ONLY from the user, that `current-context` names: credentials on any
    other (inactive) entry are never used.
    """
    doc = parse_kubeconfig_yaml(text)
    unsupported = kubeconfig_unsupported_keys(doc)
    if unsupported:
        raise GateError(
            f"kubeconfig uses unsupported routing/auth options {unsupported}: kube-state-metrics (client-go) and "
            "the harness client would reach the cluster differently; pass a plain single-cluster kubeconfig"
        )
    cluster, user = resolve_kubeconfig_target(doc)
    server = _kc_scalar(cluster, "server", "cluster")
    if not server:
        raise GateError("kubeconfig has no cluster server URL")
    try:
        parts = urllib.parse.urlsplit(server)
    except ValueError as exc:
        raise GateError(f"kubeconfig server URL {redact_url(server)!r} is malformed") from exc
    if url_has_userinfo(server):
        # Checked FIRST: the URL (and so its credentials) never reaches a connection, the report,
        # the KSM kubeconfig or any diagnostic.
        raise GateError(f"kubeconfig server URL must not carry userinfo (credentials) in its authority, "
                        f"got {redact_url(server)!r}")
    if parts.scheme != "https" or not parts.hostname:
        raise GateError(f"kubeconfig server must be an https URL, got {redact_url(server)!r}")
    if parts.query or parts.fragment:
        raise GateError(f"kubeconfig server URL must not have a query or fragment, got {redact_url(server)!r}")
    try:
        port = parts.port or 443
    except ValueError as exc:
        raise GateError(f"kubeconfig server URL {redact_url(server)!r} has an invalid port") from exc
    base_path = _normalize_base_path(parts.path)

    def blob(body: dict[str, Any], where: str, data_key: str, file_key: str) -> bytes | None:
        data = _kc_scalar(body, data_key, where)
        if data:
            try:
                return base64.b64decode(data, validate=True)
            except ValueError as exc:
                raise GateError(f"kubeconfig {data_key} is not base64") from exc
        ref = _kc_scalar(body, file_key, where)
        if ref:
            path = pathlib.Path(ref)
            if not path.is_absolute():
                path = base_dir / path
            try:
                return path.read_bytes()
            except OSError as exc:
                raise GateError(f"kubeconfig {file_key} {path}: {exc}") from exc
        return None

    insecure = (_kc_scalar(cluster, "insecure-skip-tls-verify", "cluster") or "false").lower() == "true"
    return KubeconfigInfo(
        server=server,
        host=parts.hostname,
        port=port,
        ca_pem=blob(cluster, "cluster", "certificate-authority-data", "certificate-authority"),
        client_cert_pem=blob(user, "user", "client-certificate-data", "client-certificate"),
        client_key_pem=blob(user, "user", "client-key-data", "client-key"),
        token=_kc_scalar(user, "token", "user") or None,
        insecure=insecure,
        base_path=base_path,
    )


def is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def verify_rustkube_identity(version_obj: Any, expected: dict[str, str]) -> dict[str, Any]:
    """Refuse any target whose `/version` is not RustKube's."""
    if not isinstance(version_obj, dict):
        raise TargetRefusedError(f"refusing target: /version is not a JSON object ({type(version_obj).__name__})")
    for key, want in sorted(expected.items()):
        got = version_obj.get(key)
        if got != want:
            raise TargetRefusedError(f"refusing non-RustKube target: /version {key}={got!r}, want {want!r}")
    return {k: version_obj.get(k) for k in ("gitVersion", "gitCommit", "compiler", "platform")}


def _load_client_cert_pinned(ctx: ssl.SSLContext, target: Any, cert: bytes, key: bytes) -> None:
    """Load the client cert/key through files created ONLY via the pinned work dir FD.

    Each file is created `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW` relative to the
    pinned directory FD (never through the work dir pathname), read back by
    OpenSSL through `/proc/self/fd/<fd>` of that exact open file, and unlinked
    (if its entry is still that inode) right after loading.
    """
    if not isinstance(target, PinnedWorkdir):
        raise GateError(f"work dir {target!r} is not pinned: refusing to write TLS credentials by pathname")
    dfd, owned = _open_pinned_dir(target)
    made: list[tuple[str, int]] = []
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        for name, data in (("tls-client.crt", cert), ("tls-client.key", key)):
            fd = os.open(name, flags, 0o600, dir_fd=dfd)
            made.append((name, fd))
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        try:
            ctx.load_cert_chain(certfile=f"/proc/self/fd/{made[0][1]}", keyfile=f"/proc/self/fd/{made[1][1]}")
        except (OSError, ssl.SSLError) as exc:
            raise GateError(f"cannot load the kubeconfig client certificate through its pinned FD: {exc}") from exc
    finally:
        for name, fd in made:
            try:
                fst = os.fstat(fd)
                lst = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if (lst.st_dev, lst.st_ino) == (fst.st_dev, fst.st_ino):
                    os.unlink(name, dir_fd=dfd)
            except OSError:
                pass
            os.close(fd)
        if owned:
            os.close(dfd)


def build_ssl_context(info: KubeconfigInfo, tls_dir: Any) -> ssl.SSLContext:
    """TLS context for the harness client; `tls_dir` is the PINNED work dir (credentials go via its FD)."""
    if info.insecure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif info.ca_pem:
        ctx = ssl.create_default_context(cadata=info.ca_pem.decode("ascii", errors="strict"))
    else:
        ctx = ssl.create_default_context()
    if info.client_cert_pem or info.client_key_pem:
        if not (info.client_cert_pem and info.client_key_pem):
            raise GateError("kubeconfig has a client certificate without its key (or vice versa)")
        _load_client_cert_pinned(ctx, tls_dir, info.client_cert_pem, info.client_key_pem)
    return ctx


def render_pinned_kubeconfig(info: KubeconfigInfo) -> bytes:
    """Single-cluster kubeconfig (JSON is valid YAML) carrying exactly the validated target.

    Server URL, CA / insecure flag, client cert/key and token are materialized
    inline, so client-go can neither re-resolve a context nor read other files.
    """
    name = "rk-ksm-pinned"
    if not isinstance(info.server, str) or url_has_userinfo(info.server):
        raise GateError(f"refusing to hand kube-state-metrics a server URL with userinfo: {redact_url(info.server)!r}")
    cluster: dict[str, Any] = {"server": info.server}
    if info.insecure:
        cluster["insecure-skip-tls-verify"] = True
    elif info.ca_pem:
        cluster["certificate-authority-data"] = base64.b64encode(info.ca_pem).decode("ascii")
    user: dict[str, Any] = {}
    if info.client_cert_pem or info.client_key_pem:
        if not (info.client_cert_pem and info.client_key_pem):
            raise GateError("kubeconfig has a client certificate without its key (or vice versa)")
        user["client-certificate-data"] = base64.b64encode(info.client_cert_pem).decode("ascii")
        user["client-key-data"] = base64.b64encode(info.client_key_pem).decode("ascii")
    if info.token:
        user["token"] = info.token
    doc = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{"name": name, "cluster": cluster}],
        "users": [{"name": name, "user": user}],
        "contexts": [{"name": name, "context": {"cluster": name, "user": name}}],
        "current-context": name,
        "preferences": {},
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


@dataclasses.dataclass
class SealedMemfd:
    """Bytes in an anonymous memfd sealed against ANY change (write, shrink, grow, re-seal).

    Unlike a file (even an open, pinned one), its bytes cannot be rewritten in
    place by anyone, including the file owner: `F_SEAL_WRITE` makes every
    write / writable mmap fail, and `F_SEAL_SEAL` forbids removing seals.
    """

    fd: int
    size: int
    sha256: str

    WHAT = "sealed memfd"
    MEMFD_NAME = "rk-ksm-sealed"

    def proc_path(self) -> str:
        return f"/proc/self/fd/{self.fd}"

    def describe(self) -> str:
        return f"memfd:{self.MEMFD_NAME} (sealed, {self.size} bytes, sha256:{self.sha256})"

    def verify(self) -> None:
        """Fail closed unless the FD is still the fully sealed memfd holding exactly the staged bytes."""
        try:
            st = os.fstat(self.fd)
            seals = fcntl.fcntl(self.fd, _F_GET_SEALS)
            data = os.pread(self.fd, self.size + 1, 0)
        except OSError as exc:
            raise GateError(f"{self.WHAT} FD {self.fd} is unusable: {exc}") from exc
        if not stat.S_ISREG(st.st_mode) or st.st_size != self.size:
            raise GateError(f"{self.WHAT} FD {self.fd} is not the staged {self.size}-byte memfd")
        if seals & _MEMFD_REQUIRED_SEALS != _MEMFD_REQUIRED_SEALS:
            raise GateError(f"{self.WHAT} FD {self.fd} is not sealed (seals {seals:#x}, want {_MEMFD_REQUIRED_SEALS:#x})")
        if len(data) != self.size or hashlib.sha256(data).hexdigest() != self.sha256:
            raise GateError(f"{self.WHAT} FD {self.fd} content does not match its staged digest")

    def rewind(self) -> None:
        os.lseek(self.fd, 0, os.SEEK_SET)

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1


@dataclasses.dataclass
class SealedKubeconfig(SealedMemfd):
    """The KSM kubeconfig, sealed in a memfd that both KSM instances read via `/proc/self/fd/<fd>`."""

    WHAT = "sealed kubeconfig"
    MEMFD_NAME = KSM_KUBECONFIG_MEMFD_NAME


@dataclasses.dataclass
class SealedExecutable(SealedMemfd):
    """The verified stock KSM executable, sealed in a memfd and exec'd ONLY through it.

    Both KSM launches (and the version / help self-report) `execve`
    `/proc/self/fd/<fd>` of this inherited memfd, never a pathname: replacing
    or rewriting the on-disk copy (or the whole work dir) after verification
    cannot change what runs. Seals and SHA-256 are re-verified before each
    launch.
    """

    source: str = ""

    WHAT = "sealed kube-state-metrics executable"
    MEMFD_NAME = KSM_EXEC_MEMFD_NAME

    def __str__(self) -> str:
        return f"{self.describe()} from {self.source}"


def _sealed_memfd(name: str, data: bytes, *, executable: bool = False) -> int:
    """`memfd_create(MFD_CLOEXEC|MFD_ALLOW_SEALING[|MFD_EXEC])` holding `data`, sealed; returns the FD."""
    memfd_create = getattr(os, "memfd_create", None)
    if memfd_create is None:
        raise GateError(f"sealing {name} needs Linux memfd_create")
    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    if executable:
        try:
            fd = memfd_create(name, flags | getattr(os, "MFD_EXEC", _MFD_EXEC))
        except OSError as exc:
            if exc.errno != errno.EINVAL:  # kernels before 6.3 know no MFD_EXEC (and are exec-able anyway)
                raise
            fd = memfd_create(name, flags)
    else:
        fd = memfd_create(name, flags)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.lseek(fd, 0, os.SEEK_SET)
        if executable:
            os.fchmod(fd, 0o500)
        fcntl.fcntl(fd, _F_ADD_SEALS, _MEMFD_REQUIRED_SEALS)
    except BaseException:
        os.close(fd)
        raise
    return fd


def seal_kubeconfig_bytes(data: bytes) -> SealedKubeconfig:
    """Stage `data` into a `memfd_create(MFD_CLOEXEC|MFD_ALLOW_SEALING)` and seal it (verified)."""
    fd = _sealed_memfd(KSM_KUBECONFIG_MEMFD_NAME, data)
    try:
        sealed = SealedKubeconfig(fd, len(data), hashlib.sha256(data).hexdigest())
        sealed.verify()
    except BaseException:
        os.close(fd)
        raise
    return sealed


def seal_verified_executable(
    path: pathlib.Path,
    expected_sha256: str,
    *,
    on_sealed: Callable[[SealedExecutable], None] | None = None,
) -> SealedExecutable:
    """Load the run-owned binary copy into a sealed exec memfd and verify THOSE bytes against the pin.

    The digest is computed over exactly the bytes written into the memfd (and
    re-verified from the sealed memfd), so whatever happens to `path` later,
    only the pinned stock binary can ever be executed.
    """
    try:
        src = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise GateError(f"cannot open verified binary {path}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(src).st_mode):
            raise GateError(f"verified binary {path} is not a regular file")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(src, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > BINARY_MAX_BYTES:
                raise GateError(f"{path}: exceeds {BINARY_MAX_BYTES} bytes")
            chunks.append(chunk)
    finally:
        os.close(src)
    data = b"".join(chunks)
    got = hashlib.sha256(data).hexdigest()
    if got != expected_sha256:
        raise GateError(f"{path}: sha256 {got} != pinned {expected_sha256} (refusing to seal it for execution)")
    # Reading + hashing above stay cancellable; ONLY the memfd creation and its hand-off to the
    # caller's teardown state (`on_sealed`) are deferred, so a signal can never orphan the FD.
    fd = -1
    registered = False
    try:
        with _defer_signals():
            fd = _sealed_memfd(KSM_EXEC_MEMFD_NAME, data, executable=True)
            sealed = SealedExecutable(fd, len(data), got, source=str(path))
            sealed.verify()
            if on_sealed is not None:
                on_sealed(sealed)
                registered = True
    except BaseException:
        if fd >= 0 and not registered:
            os.close(fd)
        raise
    return sealed


def materialize_pinned_kubeconfig(info: Any) -> SealedKubeconfig:
    """Render the validated target and stage it in ONE sealed memfd that both KSM instances read.

    Each instance gets that FD (`pass_fds`, `--kubeconfig=/proc/self/fd/<fd>`);
    nothing is written to any directory, so there is no file to rewrite or
    replace between the watch and the relist launches.
    """
    if info is None:
        raise GateError("API client carries no validated kubeconfig target")
    return seal_kubeconfig_bytes(render_pinned_kubeconfig(info))


class KubeApi:
    """Zero-dependency HTTPS client (mTLS or bearer token)."""

    def __init__(
        self,
        host: str,
        port: int,
        ctx: ssl.SSLContext,
        token: str | None = None,
        base_path: str = "",
        kubeconfig_info: KubeconfigInfo | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.ctx = ctx
        self.token = token
        self.base_path = _normalize_base_path(base_path)
        # The exact validated target; KSM gets a kubeconfig materialized from it.
        self.kubeconfig_info = kubeconfig_info

    def full_path(self, path: str) -> str:
        rel = path if path.startswith("/") else "/" + path
        return f"{self.base_path}{rel}"

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        content_type: str = "application/json",
        timeout: float = 15.0,
    ) -> tuple[int, Any]:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
        try:
            headers = {"Accept": "application/json", "User-Agent": "rustkube-ksm-gate"}
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            payload = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = content_type
            conn.request(method, self.full_path(path), body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        if not raw:
            return status, None
        try:
            return status, json.loads(raw.decode("utf-8"))
        except ValueError:
            return status, raw.decode("utf-8", errors="replace")


def api_message(data: Any) -> str:
    if isinstance(data, dict):
        return str(data.get("message") or data.get("reason") or data)[:300]
    return str(data)[:300]


def check_discovery(api: Any) -> dict[str, Any]:
    """Every default collector's resource must be listed by API discovery."""
    by_gv: dict[str, list[str]] = {}
    for name, info in RESOURCES.items():
        by_gv.setdefault(info.api_version, []).append(name)
    served: list[str] = []
    missing: list[str] = []
    for gv, names in sorted(by_gv.items()):
        path = f"/apis/{gv}" if "/" in gv else f"/api/{gv}"
        status, data = api.request("GET", path)
        listed: set[str] = set()
        if status == 200 and isinstance(data, dict):
            listed = {r.get("name") for r in data.get("resources", []) if isinstance(r, dict)}
        for name in sorted(names):
            (served if name in listed else missing).append(f"{gv}/{name}")
    return {"served": served, "missing": missing}


# ---------------------------------------------------------------------------
# Processes, ports, work dir
# ---------------------------------------------------------------------------


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pick_free_ports(count: int) -> list[int]:
    ports: list[int] = []
    while len(ports) < count:
        port = pick_free_port()
        if port not in ports:
            ports.append(port)
    return ports


# SIGTERM / SIGINT guard. While `_install_signal_handlers` is active, both
# signals are DEFERRED (only recorded) by default; they raise
# InterruptedBySignal ONLY inside the one explicit `_cancellable()` window
# around the run's main body (and never inside a nested `_defer_signals()`).
# So nothing can raise at `finally:` entry, during teardown, the verdict or
# publication, and the handler closes the window itself when it raises.
_GUARDED_SIGNALS = frozenset({signal.SIGTERM, signal.SIGINT})
_SIGNAL_DEFER_DEPTH = 0
_CANCEL_WINDOW = False
_PENDING_SIGNAL: int | None = None
# Set once a SIGTERM/SIGINT was raised as InterruptedBySignal: every later one
# is only recorded (pending) and applied to the report by teardown.
_SIGNAL_RAISED = False


def _raise_if_cancellable() -> None:
    """Raise the recorded signal now iff the cancellable window is open and nothing defers it."""
    global _PENDING_SIGNAL, _SIGNAL_RAISED, _CANCEL_WINDOW
    if _CANCEL_WINDOW and _SIGNAL_DEFER_DEPTH == 0 and not _SIGNAL_RAISED and _PENDING_SIGNAL is not None:
        sig = _PENDING_SIGNAL
        _PENDING_SIGNAL = None
        _SIGNAL_RAISED = True
        _CANCEL_WINDOW = False
        raise InterruptedBySignal(sig)


def _signal_handler(signum: int, _frame: Any) -> None:
    global _PENDING_SIGNAL
    if _PENDING_SIGNAL is None:
        _PENDING_SIGNAL = signum
    _raise_if_cancellable()


class _Cancellable:
    """The ONLY window in which a SIGTERM/SIGINT raises (wrap exactly the run's main body).

    Entering raises a signal recorded before the window opened; leaving closes
    the window before any `except` / `finally` of the caller runs.
    """

    def __enter__(self) -> "_Cancellable":
        global _CANCEL_WINDOW
        _CANCEL_WINDOW = True
        _raise_if_cancellable()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        global _CANCEL_WINDOW
        _CANCEL_WINDOW = False
        return False


def _cancellable() -> _Cancellable:
    return _Cancellable()


@contextlib.contextmanager
def _defer_signals() -> Iterator[None]:
    """Hold a signal back across Popen + handle registration (raised right after, if cancellable).

    An in-process guard, not the kernel signal mask, so spawned children never
    inherit a blocked SIGTERM/SIGINT mask.
    """
    global _SIGNAL_DEFER_DEPTH
    _SIGNAL_DEFER_DEPTH += 1
    try:
        yield
    finally:
        _SIGNAL_DEFER_DEPTH -= 1
    _raise_if_cancellable()


@contextlib.contextmanager
def _kernel_signals_blocked() -> Iterator[None]:
    """Block SIGTERM/SIGINT in the kernel (this thread) for a tiny NON-spawning critical section.

    `pthread_sigmask` runs any already-tripped Python handler when it returns,
    so every signal delivered before the block is recorded (`_PENDING_SIGNAL`);
    every later one stays kernel-pending until `_consume_blocked_signals()`.
    Never spawn a child inside: it would inherit the blocked mask.
    """
    old = signal.pthread_sigmask(signal.SIG_BLOCK, _GUARDED_SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def _consume_blocked_signals() -> list[int]:
    """Drain (accept without delivery) every kernel-pending SIGTERM/SIGINT; call only while blocked."""
    got: list[int] = []
    while True:
        pending = signal.sigpending() & _GUARDED_SIGNALS
        if not pending:
            return got
        info = signal.sigtimedwait(pending, 0)
        if info is None:
            return got
        got.append(int(info.si_signo))


@contextlib.contextmanager
def _install_signal_handlers(*, absorb_late: bool = False) -> Iterator[None]:
    """Route SIGTERM and SIGINT through the deferred-by-default guard so teardown always runs.

    The run's report is finalized AND published inside this context, so a
    signal is either applied to the published report or absorbed. On exit the
    handlers switch (with both signals blocked in the kernel, so none can slip
    in between) to SIG_IGN with `absorb_late=True` (the CLI: nothing can land
    between publication and process exit and make the exit code disagree with
    the report) or back to the previous ones; signals pending at that point
    are drained and absorbed.
    """
    global _PENDING_SIGNAL, _SIGNAL_RAISED, _CANCEL_WINDOW, _SIGNAL_DEFER_DEPTH
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    _PENDING_SIGNAL = None
    _SIGNAL_RAISED = False
    _CANCEL_WINDOW = False
    _SIGNAL_DEFER_DEPTH = 0
    prev_term = signal.getsignal(signal.SIGTERM)
    prev_int = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)
    try:
        yield
    finally:
        # Still deferred here (no cancellable window is open): swap the disposition atomically.
        _CANCEL_WINDOW = False
        absorbed: list[int] = []
        with _kernel_signals_blocked():
            if absorb_late:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                signal.signal(signal.SIGINT, signal.SIG_IGN)
            else:
                signal.signal(signal.SIGTERM, prev_term)
                signal.signal(signal.SIGINT, prev_int)
            absorbed = _consume_blocked_signals()
            late = _take_pending_signal()
            if late is not None:
                absorbed.append(late)
            _SIGNAL_RAISED = False
        for sig in absorbed:
            log(f"signal {sig} after the report was published: absorbed (report and exit code agree)")


def _take_pending_signal() -> int | None:
    """Atomically consume a SIGTERM/SIGINT that was deferred (e.g. during teardown).

    The read and the clear run with both signals blocked in the kernel, so no
    handler can record a signal between them that the clear would discard: one
    arriving meanwhile stays kernel-pending and is recorded (`_PENDING_SIGNAL`)
    as soon as the mask is restored (or drained by a caller that is itself
    blocked), for the next check (publication) to apply.
    """
    global _PENDING_SIGNAL
    with _kernel_signals_blocked():
        sig = _PENDING_SIGNAL
        _PENDING_SIGNAL = None
    return sig


def _peek_leader(proc: subprocess.Popen[Any]) -> tuple[bool, int | None]:
    """`(exited, returncode)` of a child WITHOUT reaping it (`waitid(WNOWAIT)`).

    An exited-but-unreaped leader is a zombie that still pins its PID and
    therefore its process-group ID, so `killpg(proc.pid, ...)` stays safe.
    `(True, None)` means it was reaped behind our back: its PGID may be reused.
    """
    if proc.returncode is not None:
        return True, proc.returncode
    try:
        res = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return True, None
    if res is None or res.si_pid == 0:
        return False, None
    rc = res.si_status if res.si_code == os.CLD_EXITED else -res.si_status
    return True, rc


LEADER_RUNNING = "running"
LEADER_EXITED_UNREAPED = "exited_unreaped"
LEADER_LOST = "lost_child"


def _leader_state(proc: subprocess.Popen[Any]) -> str:
    """`LEADER_RUNNING`, `LEADER_EXITED_UNREAPED` (zombie: PGID still pinned) or `LEADER_LOST`.

    `LEADER_LOST` means the leader was reaped (by `Popen` or behind our back,
    `ECHILD`): its PID / PGID may already belong to someone else.
    """
    exited, rc = _peek_leader(proc)
    if not exited:
        return LEADER_RUNNING
    if proc.returncode is not None or rc is None:
        return LEADER_LOST
    return LEADER_EXITED_UNREAPED


def _wait_leader_exit(proc: subprocess.Popen[Any], timeout_s: float) -> str:
    """Wait up to `timeout_s` for the leader to exit, leaving it unreaped (3-state result)."""
    deadline = time.monotonic() + timeout_s
    while True:
        state = _leader_state(proc)
        if state != LEADER_RUNNING:
            return state
        if time.monotonic() >= deadline:
            return LEADER_RUNNING
        time.sleep(0.02)


def _lost_leader(out: dict[str, Any], when: str) -> dict[str, Any]:
    out.update(
        stopped=False,
        lost_child=True,
        graceful=False,
        returncode=None,
        ok=False,
        error=f"group leader was reaped behind our back (ECHILD) {when}: no further group signal is sent to a "
              "possibly reused PGID; stragglers may survive",
    )
    return out


def _reap_leader(proc: subprocess.Popen[Any]) -> int | None:
    """Final step only: reap the (already exited) leader so `returncode` is set."""
    try:
        return proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        return None


def stop_process_group(
    proc: subprocess.Popen[Any] | None,
    grace_s: float = 10.0,
    *,
    require_alive: bool = False,
    require_graceful: bool = True,
) -> dict[str, Any]:
    """SIGTERM the process group, SIGKILL after `grace_s`; reaps the leader LAST.

    The group leader is never reaped (`poll()`/`wait()`) before every group
    signal (SIGTERM, SIGKILL, straggler SIGKILL) has been sent: a reaped
    leader frees its PID, so `killpg(proc.pid, ...)` could hit an unrelated
    group. A leader already reaped elsewhere is never signalled (`ok=False`).

    When `require_alive=True`, a process that already exited before SIGTERM
    fails the shutdown check (`ok=False`). If the leader is found reaped
    (`ECHILD`, or by `Popen`) before teardown, after SIGTERM or after SIGKILL,
    no further group signal is sent and the stop fails (`stopped=False`,
    `lost_child=True`): its stragglers may survive, so the work dir is kept.
    When `require_graceful=True`
    (default), a forced SIGKILL fallback or non-clean SIGTERM exit code also
    fails the shutdown check (`ok=False`) even after reaping (`stopped=True`).
    """
    if proc is None:
        return {"stopped": True, "ok": True, "note": "never started"}
    out: dict[str, Any] = {"pid": proc.pid}
    initial = _leader_state(proc)
    if initial == LEADER_LOST:
        # Same failure path as a leader lost after SIGTERM/SIGKILL: the group was never signalled,
        # so descendants may still be alive -> NOT stopped (teardown fails, work dir preserved).
        _lost_leader(out, "before teardown (refusing to signal a possibly reused PGID)")
        out.update(already_exited=True, group_signalled=False, returncode=proc.returncode)
        return out
    if initial == LEADER_EXITED_UNREAPED:
        # Unreaped zombie leader: its PGID is still pinned, so stragglers can be killed safely.
        zombie_kill_error = _kill_group_stragglers(proc.pid)
        rc = _reap_leader(proc)
        out.update(stopped=True, already_exited=True, returncode=rc, graceful=False)
        if zombie_kill_error is not None:
            return _group_kill_failed(out, zombie_kill_error)
        if require_alive or rc != 0:
            out["ok"] = False
            out["error"] = f"process already exited before shutdown (rc={rc})"
        else:
            out["ok"] = True
        return out
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    after_term = _wait_leader_exit(proc, grace_s)
    if after_term == LEADER_LOST:
        return _lost_leader(out, "after SIGTERM")
    if after_term == LEADER_EXITED_UNREAPED:
        out["signal"] = "SIGTERM"
        out["graceful"] = True
    else:
        sigkill_error = _kill_group_stragglers(proc.pid)
        if sigkill_error is not None:
            out.update(signal="SIGKILL", graceful=False, returncode=None)
            return _group_kill_failed(out, sigkill_error)
        after_kill = _wait_leader_exit(proc, 10)
        if after_kill == LEADER_LOST:
            return _lost_leader(out, "after SIGKILL")
        if after_kill == LEADER_RUNNING:
            out.update(
                stopped=False,
                signal="SIGKILL",
                graceful=False,
                returncode=None,
                ok=False,
                error="process survived SIGKILL",
            )
            return out
        out["signal"] = "SIGKILL"
        out["graceful"] = False
    straggler_kill_error = _kill_group_stragglers(proc.pid)
    rc = _reap_leader(proc)
    out.update(stopped=True, returncode=rc)
    if straggler_kill_error is not None:
        return _group_kill_failed(out, straggler_kill_error)
    if out["signal"] == "SIGKILL":
        out["ok"] = not require_graceful
        if require_graceful:
            out["error"] = f"process ignored SIGTERM; forced SIGKILL (rc={rc})"
    elif rc not in CLEAN_SIGTERM_RCS:
        out["ok"] = not require_graceful
        out["graceful"] = False
        if require_graceful:
            out["error"] = f"process exited uncleanly on SIGTERM (rc={rc})"
    else:
        out["ok"] = True
    return out


def _kill_group_stragglers(pgid: int) -> str | None:
    """SIGKILL every member left in the group; returns why that failed, or None.

    Only `ESRCH` (no member left) counts as done. `EPERM` or any other error
    means surviving members may never have been signalled: the caller reports
    the group as NOT stopped (teardown fails and the work dir is kept).
    """
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        return None
    except OSError as exc:
        return f"killpg({pgid}, SIGKILL) failed: {exc}"
    return None


def _group_kill_failed(out: dict[str, Any], why: str) -> dict[str, Any]:
    out.update(stopped=False, ok=False, group_kill_failed=True,
               error=f"{why}: surviving group members may not have been signalled")
    return out


@dataclasses.dataclass(frozen=True)
class PinnedWorkdir:
    path: pathlib.Path
    parent_path: pathlib.Path
    parent_dev: int
    parent_ino: int
    dev: int
    ino: int
    # O_DIRECTORY|O_NOFOLLOW FD of the dir opened at creation (-1: reopen + verify).
    fd: int = -1


_MOUNT_OCTAL_RE = re.compile(rb"\\([0-7]{3})")


def _unescape_mount_bytes(raw: bytes) -> bytes:
    return _MOUNT_OCTAL_RE.sub(lambda m: bytes([int(m.group(1), 8)]), raw)


def has_mount_under(
    target: pathlib.Path,
    mounts_path: pathlib.Path = pathlib.Path("/proc/self/mounts"),
) -> bool:
    """Return True if any mountpoint in `mounts_path` is at or below `target`.

    Reads raw bytes and splits strictly on LF (`b"\\n"`), never `splitlines()`.
    """
    raw = mounts_path.read_bytes()
    target_bytes = os.fsencode(target).rstrip(b"/") or b"/"
    prefix = b"/" if target_bytes == b"/" else target_bytes + b"/"
    for line in raw.split(b"\n"):
        if not line:
            continue
        fields = line.split(b" ")
        if len(fields) < 2:
            continue
        mnt = _unescape_mount_bytes(fields[1]).rstrip(b"/") or b"/"
        if mnt == target_bytes or mnt.startswith(prefix):
            return True
    return False


def make_workdir(base: str | None) -> PinnedWorkdir:
    """Create the private 0700 `rk-ksm-*` work dir relative to an opened parent FD.

    The returned pin keeps an `O_DIRECTORY|O_NOFOLLOW` FD of the created dir;
    writes (`write_pinned_file`) and removal (`remove_workdir`) go through it.
    """
    base_dir = pathlib.Path(base or tempfile.gettempdir())
    base_dir.mkdir(parents=True, exist_ok=True)
    parent = base_dir.resolve()
    try:
        pfd = os.open(parent, _DIR_OPEN_FLAGS)
    except OSError as exc:
        raise GateError(f"work base {parent} is not a real directory: {exc}") from exc
    try:
        parent_st = os.fstat(pfd)
        if not stat.S_ISDIR(parent_st.st_mode):
            raise GateError(f"work base {parent} is not a real directory")
        name = ""
        for _ in range(32):
            candidate = f"{WORKDIR_PREFIX}{secrets.token_hex(8)}"
            try:
                os.mkdir(candidate, 0o700, dir_fd=pfd)
            except FileExistsError:
                continue
            name = candidate
            break
        if not name:
            raise GateError(f"cannot create a unique {WORKDIR_PREFIX}* dir in {parent}")
        fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=pfd)
        try:
            os.fchmod(fd, 0o700)
            st = os.fstat(fd)
            lst = os.stat(name, dir_fd=pfd, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode) or (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino):
                raise GateError(f"created work dir {parent / name} changed under us")
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(pfd)
    return PinnedWorkdir(
        path=parent / name,
        parent_path=parent,
        parent_dev=parent_st.st_dev,
        parent_ino=parent_st.st_ino,
        dev=st.st_dev,
        ino=st.st_ino,
        fd=fd,
    )


def close_workdir_pin(target: Any) -> None:
    if isinstance(target, PinnedWorkdir) and target.fd >= 0:
        try:
            os.close(target.fd)
        except OSError:
            pass


def _open_pinned_dir(target: PinnedWorkdir) -> tuple[int, bool]:
    """`(fd, owned)` of the pinned work dir, verified against its creation-time dev/ino."""
    if target.fd >= 0:
        cur = os.fstat(target.fd)
        if (cur.st_dev, cur.st_ino) != (target.dev, target.ino):
            raise GateError(f"work dir FD for {target.path} no longer matches its pinned dev/ino")
        return target.fd, False
    fd = os.open(target.path, _DIR_OPEN_FLAGS)
    cur = os.fstat(fd)
    if (cur.st_dev, cur.st_ino) != (target.dev, target.ino):
        os.close(fd)
        raise GateError(f"work dir {target.path} was replaced since creation")
    return fd, True


def _write_pinned(target: PinnedWorkdir, name: str, data: bytes, mode: int) -> os.stat_result:
    """Create `name` exclusively via the pinned dir FD; returns the written inode's `fstat`."""
    if "/" in name or name in ("", ".", ".."):
        raise GateError(f"bad pinned file name {name!r}")
    dfd, owned = _open_pinned_dir(target)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(name, flags, 0o600, dir_fd=dfd)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
            os.fchmod(fh.fileno(), mode)
            return os.fstat(fh.fileno())
    finally:
        if owned:
            os.close(dfd)


def write_pinned_file(target: PinnedWorkdir, name: str, data: bytes, mode: int = 0o400) -> pathlib.Path:
    """Create `name` exclusively inside the pinned work dir via its FD (never via a path walk)."""
    _write_pinned(target, name, data, mode)
    return target.path / name


FDINFO_DIR = "/proc/self/fdinfo"


def _fd_mount_id(fd: int) -> int:
    """Mount ID of the open FD (`/proc/self/fdinfo/<fd>` `mnt_id:`); fails closed with OSError."""
    with open(f"{FDINFO_DIR}/{fd}", "rb") as fh:
        raw = fh.read()
    for line in raw.split(b"\n"):
        if line.startswith(b"mnt_id:"):
            val = line[len(b"mnt_id:"):].strip()
            if val.isdigit():
                return int(val)
    raise OSError(errno.ENOTSUP, f"no mnt_id for fd {fd} in {FDINFO_DIR}")


def _rmtree_contents_fd(dfd: int, dev: int, mnt_id: int | None = None) -> None:
    """Remove everything inside the directory open at `dfd`, strictly via `dir_fd`.

    Never follows symlinks, never crosses onto another device, and never
    descends into a subdirectory whose OPENED FD sits on another mount (a
    same-filesystem bind mount shares `st_dev`, so the FD's mount ID from
    `/proc/self/fdinfo` is compared, failing closed if unreadable). Each
    subdirectory's dev/ino is re-verified after opening, and after its
    `rmdir` the still-open FD must report `st_nlink == 0` (the pinned inode
    itself, not a swapped-in empty replacement, was removed).
    """
    if mnt_id is None:
        mnt_id = _fd_mount_id(dfd)
    for name in os.listdir(dfd):
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            if st.st_dev != dev:
                raise OSError(errno.EXDEV, f"refusing to cross a mountpoint at {name!r}")
            sub = os.open(name, _DIR_OPEN_FLAGS, dir_fd=dfd)
            try:
                sst = os.fstat(sub)
                if (sst.st_dev, sst.st_ino) != (st.st_dev, st.st_ino):
                    raise OSError(errno.ESTALE, f"{name!r} was replaced during removal")
                if _fd_mount_id(sub) != mnt_id:
                    raise OSError(errno.EXDEV, f"refusing to descend into a (bind) mount at {name!r}")
                _rmtree_contents_fd(sub, dev, mnt_id)
                os.rmdir(name, dir_fd=dfd)
                if os.fstat(sub).st_nlink != 0:
                    raise OSError(errno.ESTALE, f"{name!r} was swapped before rmdir: the pinned dir is still linked")
            finally:
                os.close(sub)
        else:
            os.unlink(name, dir_fd=dfd)


def remove_workdir(
    target: PinnedWorkdir | None,
    *,
    mounts_path: pathlib.Path = pathlib.Path("/proc/self/mounts"),
) -> dict[str, Any]:
    """Remove the pinned work dir through directory FDs (never a path-based rmtree).

    The parent is opened and checked against its pinned dev/ino, the work dir
    is opened `O_NOFOLLOW` relative to it and checked against its creation-time
    dev/ino and parent containment (`..`), mounts are scanned, the contents are
    unlinked via `dir_fd` without crossing devices or mounts (mount ID of every
    opened subdirectory FD vs the work dir's, fail closed), and the (now empty)
    entry is only unlinked from the parent if it is still the pinned directory;
    `removed=True` additionally requires `st_nlink == 0` on the pinned FD.
    """
    if target is None:
        return {"removed": True, "ok": True, "note": "never created"}
    if not isinstance(target, PinnedWorkdir):
        return {"removed": False, "ok": False, "error": f"refusing to remove unpinned work dir {target!r}"}
    path = target.path
    if not path.name.startswith(WORKDIR_PREFIX) or path.parent != target.parent_path:
        return {"removed": False, "ok": False, "error": f"refusing to remove {path}: not a {WORKDIR_PREFIX}* dir"}
    name = path.name

    def refuse(msg: str) -> dict[str, Any]:
        return {"removed": False, "ok": False, "path": str(path), "error": msg}

    try:
        pfd = os.open(target.parent_path, _DIR_OPEN_FLAGS)
    except OSError as exc:
        return refuse(f"work dir parent {target.parent_path} is no longer a directory: {exc}")
    wfd = -1
    try:
        pst = os.fstat(pfd)
        if (pst.st_dev, pst.st_ino) != (target.parent_dev, target.parent_ino):
            return refuse(f"work dir parent {target.parent_path} changed identity (dev/ino)")
        try:
            wfd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=pfd)
        except OSError as exc:
            return refuse(f"refusing to remove {path}: symlink, non-directory or missing ({exc})")
        st = os.fstat(wfd)
        if (st.st_dev, st.st_ino) != (target.dev, target.ino):
            return refuse(f"refusing to remove {path}: dev/ino replaced since creation")
        up = os.stat("..", dir_fd=wfd, follow_symlinks=False)
        if (up.st_dev, up.st_ino) != (pst.st_dev, pst.st_ino):
            return refuse(f"refusing to remove {path}: no longer contained in {target.parent_path}")
        try:
            if has_mount_under(path, mounts_path=mounts_path):
                return refuse(f"refusing to remove {path}: active mount under work dir")
        except OSError as exc:
            return refuse(f"cannot inspect {mounts_path}: {exc}")
        try:
            wmnt = _fd_mount_id(wfd)
        except OSError as exc:
            return refuse(f"refusing to remove {path}: cannot read its mount ID ({exc})")
        try:
            _rmtree_contents_fd(wfd, target.dev, wmnt)
        except OSError as exc:
            return refuse(f"rmtree {path} failed: {exc}")
        try:
            final = os.stat(name, dir_fd=pfd, follow_symlinks=False)
        except OSError as exc:
            return refuse(f"work dir entry {path} vanished during removal: {exc}")
        if (final.st_dev, final.st_ino) != (target.dev, target.ino):
            return refuse(f"refusing to unlink {path}: entry was replaced during removal")
        try:
            os.rmdir(name, dir_fd=pfd)
        except OSError as exc:
            return refuse(f"rmtree {path} failed: {exc}")
        if os.fstat(wfd).st_nlink != 0:
            return refuse(f"refusing to report {path} removed: the pinned dir is still linked (entry swapped before rmdir)")
        try:
            os.stat(name, dir_fd=pfd, follow_symlinks=False)
        except FileNotFoundError:
            close_workdir_pin(target)
            return {"removed": True, "ok": True, "path": str(path)}
        return refuse(f"work dir {path} still exists after rmtree")
    finally:
        if wfd >= 0:
            os.close(wfd)
        os.close(pfd)


def _create_exclusive_file(
    parent: pathlib.Path,
    prefix: str,
    suffix: str = "",
    mode: int = 0o600,
) -> tuple[pathlib.Path, int]:
    """Create a fresh file exclusively without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(32):
        candidate = parent / f"{prefix}{secrets.token_hex(12)}{suffix}"
        try:
            fd = os.open(candidate, flags, mode)
            return candidate, fd
        except FileExistsError:
            continue
    raise GateError(f"failed to create exclusive temp file in {parent}")


def read_tail(path: pathlib.Path, max_bytes: int = 256 * 1024) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# kube-state-metrics acquisition (digest-verified OCI pull of the stock image)
# ---------------------------------------------------------------------------


class HttpFetcher:
    """Plain HTTPS GETs against the public upstream registry."""

    def get_bytes(self, url: str, accept: str, max_bytes: int) -> bytes:
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "rustkube-ksm-gate"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise GateError(f"{url}: response exceeds {max_bytes} bytes")
        return data

    def get_to_file(self, url: str, dest: pathlib.Path, max_bytes: int) -> tuple[str, int]:
        req = urllib.request.Request(url, headers={"User-Agent": "rustkube-ksm-gate"})
        h = hashlib.sha256()
        size = 0
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(dest, flags, 0o600)
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(req, timeout=120) as resp:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise GateError(f"{url}: blob exceeds {max_bytes} bytes")
                h.update(chunk)
                out.write(chunk)
        return h.hexdigest(), size


def _verify_digest(data: bytes, digest: str, what: str) -> None:
    got = "sha256:" + hashlib.sha256(data).hexdigest()
    if got != digest:
        raise GateError(f"{what}: digest {got} != pinned {digest}")


def oci_fetch_binary(pin: dict[str, Any], plat: str, dest: pathlib.Path, fetcher: Any) -> None:
    """Pull the pinned binary out of the stock image, verifying every hop."""
    entry = pin["platforms"].get(plat)
    if not entry or "binary_sha256" not in entry:
        raise GateError(f"no pinned kube-state-metrics binary for {plat}")
    base = f"{pin['registry'].rstrip('/')}/v2/{pin['repository']}"

    def fetch(url: str, accept: str) -> bytes:
        try:
            return fetcher.get_bytes(url, accept, MANIFEST_MAX_BYTES)
        except OSError as exc:
            raise GateError(f"fetch {url}: {exc}") from exc

    index_raw = fetch(f"{base}/manifests/{pin['index_digest']}", INDEX_ACCEPT)
    _verify_digest(index_raw, pin["index_digest"], "image index")
    index = json.loads(index_raw)
    want_os, want_arch = plat.split("/")[:2]
    matches = [m for m in index.get("manifests", []) if m.get("digest") == entry["manifest_digest"]]
    if len(matches) != 1:
        raise GateError(f"image index does not list the pinned {plat} manifest {entry['manifest_digest']}")
    mplat = matches[0].get("platform", {})
    if mplat.get("os") != want_os or mplat.get("architecture") != want_arch:
        raise GateError(f"pinned {plat} manifest is for {mplat.get('os')}/{mplat.get('architecture')}")
    manifest_raw = fetch(f"{base}/manifests/{entry['manifest_digest']}", MANIFEST_ACCEPT)
    _verify_digest(manifest_raw, entry["manifest_digest"], f"{plat} manifest")
    manifest = json.loads(manifest_raw)
    layers = [l.get("digest") for l in manifest.get("layers", [])]
    if entry["layer_digest"] not in layers:
        raise GateError(f"{plat} manifest does not contain the pinned layer {entry['layer_digest']}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = pathlib.Path(tempfile.mkdtemp(prefix=".ksm-stage-", dir=str(dest.parent)))
    os.chmod(stage_dir, 0o700)
    layer_tmp = stage_dir / f"layer-{secrets.token_hex(12)}.tgz"
    bin_tmp: pathlib.Path | None = None
    try:
        blob_url = f"{base}/blobs/{entry['layer_digest']}"
        try:
            sha, size = fetcher.get_to_file(blob_url, layer_tmp, entry["layer_size"])
        except OSError as exc:
            raise GateError(f"fetch {blob_url}: {exc}") from exc
        if f"sha256:{sha}" != entry["layer_digest"] or size != entry["layer_size"]:
            raise GateError(f"{plat} layer: digest sha256:{sha} size {size} != pinned {entry['layer_digest']}")
        member = pin["binary_member"].lstrip("/")
        found = False
        got_sha = ""
        with tarfile.open(layer_tmp, mode="r:gz") as tar:
            for info in tar:
                if info.name.lstrip("./") != member:
                    continue
                if not info.isreg():
                    raise GateError(f"{plat} layer: {member} is not a regular file")
                if info.size > BINARY_MAX_BYTES:
                    raise GateError(f"{plat} layer: {member} too large")
                src = tar.extractfile(info)
                if src is None:
                    raise GateError(f"{plat} layer: cannot read {member}")
                bin_tmp, fd = _create_exclusive_file(dest.parent, f".{dest.name}-", ".tmp", mode=0o700)
                h = hashlib.sha256()
                total = 0
                with src, os.fdopen(fd, "wb") as out:
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > BINARY_MAX_BYTES:
                            raise GateError(f"{plat} layer: {member} exceeds {BINARY_MAX_BYTES} bytes")
                        h.update(chunk)
                        out.write(chunk)
                    out.flush()
                    os.fsync(out.fileno())
                got_sha = h.hexdigest()
                found = True
                break
        if not found or bin_tmp is None:
            raise GateError(f"{plat} layer has no {member}")
        if got_sha != entry["binary_sha256"]:
            raise GateError(f"{plat} binary sha256 {got_sha} != pinned {entry['binary_sha256']}")
        os.chmod(bin_tmp, 0o755)
        os.replace(bin_tmp, dest)
        bin_tmp = None
    finally:
        if bin_tmp is not None:
            try:
                bin_tmp.unlink()
            except FileNotFoundError:
                pass
        shutil.rmtree(stage_dir, ignore_errors=True)


def stage_verified_binary(
    src: pathlib.Path,
    expected_sha256: str,
    run_bin_dir: pathlib.Path,
    *,
    name: str = "kube-state-metrics",
    follow_src_symlink: bool = False,
) -> tuple[pathlib.Path, str]:
    """Copy a candidate binary into a private 0700 run-owned dir and hash that copy.

    Returns `(run_owned_path, sha256_hex)`. Raises `GateError` on missing/non-regular
    source or digest mismatch (and unlinks the staged copy on any failure).
    """
    run_bin_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(run_bin_dir, 0o700)
    dir_st = os.lstat(run_bin_dir)
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise GateError(f"run binary dir {run_bin_dir} is not a real directory")
    read_flags = os.O_RDONLY | (0 if follow_src_symlink else getattr(os, "O_NOFOLLOW", 0))
    try:
        src_fd = os.open(src, read_flags)
    except OSError as exc:
        raise GateError(f"cannot open {src}: {exc}") from exc
    staged: pathlib.Path | None = None
    try:
        src_st = os.fstat(src_fd)
        if not stat.S_ISREG(src_st.st_mode):
            raise GateError(f"{src} is not a regular file")
        staged, dst_fd = _create_exclusive_file(run_bin_dir, f"{name}-", "", mode=0o700)
        h = hashlib.sha256()
        total = 0
        with os.fdopen(src_fd, "rb") as inp, os.fdopen(dst_fd, "wb") as out:
            src_fd = -1
            while True:
                chunk = inp.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > BINARY_MAX_BYTES:
                    raise GateError(f"{src}: exceeds {BINARY_MAX_BYTES} bytes")
                h.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
            os.fchmod(out.fileno(), 0o500)
        got = h.hexdigest()
        # Re-hash the exact run-owned copy without following symlinks.
        verify_fd = os.open(staged, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            vh = hashlib.sha256()
            with os.fdopen(verify_fd, "rb") as vfh:
                for chunk in iter(lambda: vfh.read(1 << 20), b""):
                    vh.update(chunk)
            verified = vh.hexdigest()
        except BaseException:
            raise
        if verified != got or verified != expected_sha256:
            raise GateError(f"{src}: sha256 {verified} != pinned {expected_sha256}")
        result = staged
        staged = None
        return result, verified
    finally:
        if src_fd >= 0:
            os.close(src_fd)
        if staged is not None:
            try:
                staged.unlink()
            except FileNotFoundError:
                pass


def default_cache_dir() -> pathlib.Path:
    env = os.environ.get("RK_KSM_CACHE_DIR")
    if env:
        return pathlib.Path(env)
    xdg = os.environ.get("XDG_CACHE_HOME") or str(pathlib.Path.home() / ".cache")
    return pathlib.Path(xdg) / "rustkube" / "kube-state-metrics"


def acquire_ksm_binary(
    versions: dict[str, Any],
    plat: str,
    *,
    explicit: str | None,
    cache_dir: pathlib.Path,
    offline: bool,
    fetcher: Any,
    run_dir: pathlib.Path,
) -> tuple[pathlib.Path, dict[str, Any]]:
    pin = versions["kube-state-metrics"]
    entry = pin["platforms"].get(plat) or {}
    want = entry.get("binary_sha256")
    if not want:
        raise GateError(f"no pinned kube-state-metrics {pin['version']} binary for {plat}")
    info = {"version": pin["version"], "platform": plat, "index_digest": pin["index_digest"], "sha256": want}
    if explicit:
        src = pathlib.Path(explicit)
        if not src.exists():
            raise GateError(f"--ksm-bin {src} does not exist")
        try:
            run_copy, _ = stage_verified_binary(
                src, want, run_dir, name=pin["binary_member"], follow_src_symlink=True
            )
        except GateError as exc:
            raise GateError(f"--ksm-bin {src.resolve()}: {exc}") from exc
        return run_copy, {**info, "source": "--ksm-bin", "path": str(run_copy), "source_path": str(src.resolve())}
    cached = cache_dir / pin["version"] / plat.replace("/", "-") / pin["binary_member"]
    try:
        cst = os.lstat(cached)
    except FileNotFoundError:
        cst = None
    if cst is not None:
        if stat.S_ISLNK(cst.st_mode):
            cached.unlink()
        elif stat.S_ISREG(cst.st_mode):
            try:
                run_copy, _ = stage_verified_binary(
                    cached, want, run_dir, name=pin["binary_member"], follow_src_symlink=False
                )
                return run_copy, {**info, "source": "cache", "path": str(run_copy), "cache_path": str(cached)}
            except GateError:
                cached.unlink(missing_ok=True)
    if offline:
        raise GateError(f"--offline and no verified cached binary at {cached}")
    log(f"pulling stock kube-state-metrics {pin['version']} ({plat}) from {pin['image']}@{pin['index_digest']}")
    oci_fetch_binary(pin, plat, cached, fetcher)
    run_copy, _ = stage_verified_binary(
        cached, want, run_dir, name=pin["binary_member"], follow_src_symlink=False
    )
    return run_copy, {**info, "source": "registry", "path": str(run_copy), "cache_path": str(cached)}


# ---------------------------------------------------------------------------
# Owned rustkube-server-single
# ---------------------------------------------------------------------------


def build_server_argv(
    server_bin: str,
    data_dir: str,
    kubeconfig: str,
    api_port: int,
    metrics_port: int,
    node_name: str,
    storage: str,
) -> list[str]:
    argv = [
        server_bin,
        "server",
        "--single-node",
        "--fake-runtime",
        "--no-proxy",
        f"--data-dir={data_dir}",
        f"--bind-addr=127.0.0.1:{api_port}",
        f"--metrics-bind-addr=127.0.0.1:{metrics_port}",
        f"--advertise-host=127.0.0.1",
        f"--kubeconfig={kubeconfig}",
        f"--node-name={node_name}",
        "--node-ip=127.0.0.1",
    ]
    if storage == "ephemeral":
        argv.append("--ephemeral")
    elif storage == "durable":
        argv += ["--wal-segment-mib=16", "--wal-slots=4", "--allow-volatile-wal"]
    else:
        raise GateError(f"unknown storage mode {storage!r}")
    return argv


@dataclasses.dataclass
class OwnedServer:
    proc: subprocess.Popen[bytes]
    log_path: pathlib.Path
    kubeconfig: pathlib.Path
    argv: list[str]


def start_owned_server(
    bin_dir: str,
    workdir: pathlib.Path,
    node_name: str,
    storage: str,
    timeout_s: float,
    *,
    on_spawn: Callable[[OwnedServer], None] | None = None,
) -> OwnedServer:
    server_bin = pathlib.Path(bin_dir).resolve() / SERVER_BIN
    if not server_bin.is_file() or not os.access(server_bin, os.X_OK):
        raise GateError(f"{server_bin} is missing or not executable (build: tools/lib/build-rk.sh --default-profile gate, which prints the bin dir)")
    data_dir = workdir / "server-data"
    kubeconfig = workdir / "admin.kubeconfig"
    log_path = workdir / "server.log"
    api_port, metrics_port = pick_free_ports(2)
    argv = build_server_argv(str(server_bin), str(data_dir), str(kubeconfig), api_port, metrics_port,
                             node_name, storage)
    log(f"starting {SERVER_BIN} (storage={storage}) on 127.0.0.1:{api_port}")
    registered = False
    with open(log_path, "ab") as log_fh:
        with _defer_signals():
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT,
                                    start_new_session=True)
            server = OwnedServer(proc, log_path, kubeconfig, argv)
            if on_spawn is not None:
                on_spawn(server)
                registered = True
    try:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            exited, rc = _peek_leader(proc)  # never reap here: teardown signals the group first
            if exited:
                raise VerificationError(
                    f"{SERVER_BIN} exited rc={rc} before writing its kubeconfig:\n{read_tail(log_path, 4096)}"
                )
            try:
                text = kubeconfig.read_text(encoding="utf-8")
            except OSError:
                text = ""
            if "server:" in text and "client-key-data" in text:
                return server
            time.sleep(0.2)
        raise VerificationError(
            f"{SERVER_BIN} wrote no kubeconfig within {timeout_s:.0f}s:\n{read_tail(log_path, 4096)}"
        )
    except BaseException:
        if not registered:
            stop_process_group(proc, require_graceful=False)
        raise


# ---------------------------------------------------------------------------
# kube-state-metrics process
# ---------------------------------------------------------------------------

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class KsmProcess:
    def __init__(self, label: str, proc: subprocess.Popen[bytes], port: int, telemetry_port: int,
                 log_path: pathlib.Path) -> None:
        self.label = label
        self.proc = proc
        self.metrics_url = f"http://127.0.0.1:{port}/metrics"
        self.telemetry_url = f"http://127.0.0.1:{telemetry_port}/metrics"
        self.log_path = log_path

    def alive(self) -> bool:
        # Non-reaping liveness check: the leader must stay unreaped until teardown signalled its group.
        return not _peek_leader(self.proc)[0]

    def _get(self, url: str) -> str:
        # Loopback scrape: never through an HTTP(S)_PROXY from the environment.
        with _NO_PROXY_OPENER.open(url, timeout=15) as resp:
            if resp.status != 200:
                raise GateError(f"{url}: HTTP {resp.status}")
            raw = resp.read()
            if resp.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            return raw.decode("utf-8", errors="replace")

    def scrape_metrics(self) -> str:
        return self._get(self.metrics_url)

    def scrape_telemetry(self) -> str:
        return self._get(self.telemetry_url)

    def log_text(self) -> str:
        return read_tail(self.log_path, 4096)

    def scan_log(self, limit: int = 20) -> list[str]:
        return scan_ksm_log_file(self.log_path, limit=limit)

    def stop(self) -> dict[str, Any]:
        return stop_process_group(self.proc, grace_s=10.0, require_alive=False, require_graceful=True)


def start_ksm_process(
    binary: SealedExecutable,
    kubeconfig: SealedKubeconfig,
    workdir: pathlib.Path,
    label: str,
    timeout_s: float,
    *,
    on_spawn: Callable[[KsmProcess], None] | None = None,
) -> KsmProcess:
    """Exec the sealed KSM memfd (`/proc/self/fd/<exec fd>`) reading the sealed kubeconfig via its inherited FD.

    Nothing is resolved by pathname: both the executable and the kubeconfig
    are inherited memfds whose seals and SHA-256 are re-verified right here,
    before every launch.
    """
    if not isinstance(binary, SealedExecutable):
        raise GateError(f"kube-state-metrics executable {binary!r} is not the sealed, verified exec memfd")
    if not isinstance(kubeconfig, SealedKubeconfig):
        raise GateError(f"kube-state-metrics kubeconfig {kubeconfig!r} is not the sealed kubeconfig memfd")
    binary.verify()
    kubeconfig.verify()
    kubeconfig.rewind()
    port, tport = pick_free_ports(2)
    argv = build_ksm_argv(binary.proc_path(), kubeconfig.proc_path(), port, tport)
    log_path = workdir / f"ksm-{label}.log"
    env = build_ksm_env(os.environ)
    registered = False
    with open(log_path, "ab") as log_fh:
        with _defer_signals():
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT,
                                    start_new_session=True, env=env, pass_fds=(kubeconfig.fd, binary.fd))
            ksm = KsmProcess(label, proc, port, tport, log_path)
            if on_spawn is not None:
                on_spawn(ksm)
                registered = True
    try:
        deadline = time.monotonic() + timeout_s
        last = ""
        while time.monotonic() < deadline:
            if not ksm.alive():
                raise VerificationError(
                    f"kube-state-metrics ({label}) exited rc={_peek_leader(proc)[1]}:\n{read_tail(log_path, 4096)}"
                )
            try:
                ksm.scrape_telemetry()
                ksm.scrape_metrics()
                return ksm
            except (OSError, GateError, http.client.HTTPException) as exc:
                last = str(exc)
            time.sleep(0.2)
        raise VerificationError(f"kube-state-metrics ({label}) never served /metrics and /telemetry: {last}")
    except BaseException:
        if not registered:
            stop_process_group(proc, require_graceful=False)
        raise


# ---------------------------------------------------------------------------
# Dependencies (real; unit tests swap in fakes)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class GateConfig:
    bin_dir: str | None = None
    kubeconfig: str | None = None
    ksm_bin: str | None = None
    cache_dir: str | None = None
    offline: bool = False
    work_base: str | None = None
    keep_workdir: bool = False
    storage: str = "durable"
    node_name: str = DEFAULT_NODE_NAME
    allow_non_loopback: bool = False
    startup_timeout: float = 300.0
    sync_timeout: float = 90.0
    converge_timeout: float = 90.0
    poll_interval: float = 0.5
    run_token: str | None = None
    create_settle_timeout: float = CREATE_SETTLE_S


class RealDeps:
    def __init__(self) -> None:
        self._sleep = time.sleep
        self.fetcher = HttpFetcher()

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            self._sleep(seconds)

    def monotonic(self) -> float:
        return time.monotonic()

    def ensure_ksm_binary(
        self,
        cfg: GateConfig,
        versions: dict[str, Any],
        workdir: pathlib.Path,
        *,
        on_sealed: Callable[[SealedExecutable], None] | None = None,
    ) -> tuple[SealedExecutable, dict[str, Any]]:
        """The pinned binary, verified AND sealed in an exec memfd (every later exec goes through it).

        Pull / copy / hashing stay cancellable; `on_sealed` registers the memfd for teardown
        inside the deferred seal step.
        """
        cache = pathlib.Path(cfg.cache_dir) if cfg.cache_dir else default_cache_dir()
        path, info = acquire_ksm_binary(
            versions,
            host_platform(),
            explicit=cfg.ksm_bin,
            cache_dir=cache,
            offline=cfg.offline,
            fetcher=self.fetcher,
            run_dir=workdir / "bin",
        )
        sealed = seal_verified_executable(path, info["sha256"], on_sealed=on_sealed)
        return sealed, {**info, "exec": sealed.describe()}

    def ksm_self_report(self, binary: SealedExecutable) -> dict[str, Any]:
        if not isinstance(binary, SealedExecutable):
            raise GateError(f"kube-state-metrics executable {binary!r} is not the sealed, verified exec memfd")

        def run(args: list[str]) -> str:
            binary.verify()
            try:
                cp = subprocess.run([binary.proc_path(), *args], stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=30, check=False, pass_fds=(binary.fd,))
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise GateError(f"cannot run {binary} {' '.join(args)}: {exc}") from exc
            return (cp.stdout + cp.stderr).decode("utf-8", errors="replace")

        return {"version_text": run(["version"]), "help_text": run(["--help"])}

    def make_workdir(self, cfg: GateConfig) -> PinnedWorkdir:
        return make_workdir(cfg.work_base)

    def remove_workdir(self, pin: PinnedWorkdir | None) -> dict[str, Any]:
        return remove_workdir(pin)

    def start_server(
        self,
        cfg: GateConfig,
        workdir: pathlib.Path,
        *,
        on_spawn: Callable[[OwnedServer], None] | None = None,
    ) -> OwnedServer:
        if not cfg.bin_dir:
            raise GateError("start_server without --bin-dir")
        return start_owned_server(
            cfg.bin_dir,
            workdir,
            cfg.node_name,
            cfg.storage,
            cfg.startup_timeout,
            on_spawn=on_spawn,
        )

    def stop_server(self, server: OwnedServer) -> dict[str, Any]:
        return stop_process_group(server.proc, grace_s=20.0, require_alive=True, require_graceful=True)

    def server_alive(self, server: OwnedServer) -> bool:
        return not _peek_leader(server.proc)[0]

    def server_log(self, server: OwnedServer) -> str:
        return read_tail(server.log_path, 4096)

    def connect(self, kubeconfig: pathlib.Path, workdir: Any, cfg: GateConfig) -> KubeApi:
        """`workdir` is the PINNED work dir: client TLS credentials are only written through its FD."""
        try:
            text = kubeconfig.read_text(encoding="utf-8")
        except OSError as exc:
            raise GateError(f"cannot read kubeconfig {kubeconfig}: {exc}") from exc
        info = parse_kubeconfig_text(text, kubeconfig.parent)
        if not is_loopback_host(info.host) and not cfg.allow_non_loopback:
            raise TargetRefusedError(
                f"refusing non-loopback API server {info.host!r} (pass --allow-non-loopback for a throwaway sandbox)"
            )
        ctx = build_ssl_context(info, workdir)
        return KubeApi(info.host, info.port, ctx, info.token, base_path=info.base_path, kubeconfig_info=info)

    def make_csr_pem(self, workdir: pathlib.Path, common_name: str) -> str:
        openssl = shutil.which("openssl")
        if not openssl:
            raise GateError("openssl is required to generate the CertificateSigningRequest seed")
        # The throwaway CSR key is never written anywhere (no pathname write into the work dir).
        keyout = os.devnull
        cp = subprocess.run(
            [openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", keyout, "-subj", f"/CN={common_name}", "-outform", "PEM"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
        )
        pem = cp.stdout.decode("ascii", errors="replace")
        if cp.returncode != 0 or "BEGIN CERTIFICATE REQUEST" not in pem:
            raise GateError(f"openssl req failed: {cp.stderr.decode(errors='replace')[:300]}")
        return pem

    def start_ksm(
        self,
        binary: SealedExecutable,
        kubeconfig: SealedKubeconfig,
        workdir: pathlib.Path,
        label: str,
        cfg: GateConfig,
        *,
        on_spawn: Callable[[KsmProcess], None] | None = None,
    ) -> KsmProcess:
        return start_ksm_process(binary, kubeconfig, workdir, label, cfg.startup_timeout, on_spawn=on_spawn)


# ---------------------------------------------------------------------------
# Gate orchestration
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class CreatedObject:
    resource: str
    name: str
    namespace: str | None
    uid: str


@dataclasses.dataclass
class CreateIntent:
    resource: str
    name: str
    namespace: str | None
    owner_label: tuple[str, str]
    # Monotonic time the POST was issued: a 404 only proves "never created"
    # once `create_settle_timeout` has passed since then.
    issued_at: float = 0.0


@dataclasses.dataclass
class RunState:
    workdir_pin: PinnedWorkdir | None = None
    workdir: pathlib.Path | None = None
    server: Any = None
    api: Any = None
    ksms: list[Any] = dataclasses.field(default_factory=list)
    pending_creates: list[CreateIntent] = dataclasses.field(default_factory=list)
    created: list[CreatedObject] = dataclasses.field(default_factory=list)
    cordoned_node: str | None = None
    owned: bool = False
    ksm_kubeconfig: Any = None
    ksm_executable: Any = None
    # Namespace -> why it must NOT be deleted (foreign / unresolved objects inside: no cascade).
    preserved_namespaces: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    protocol_errors: list[str] = dataclasses.field(default_factory=list)


def new_report(cfg: GateConfig) -> dict[str, Any]:
    return {
        "node": NODE_ID,
        "schema": REPORT_SCHEMA,
        "verdict": "error",
        "counts_for_gate": False,
        "missing_criteria": list(PREP_MISSING_CRITERIA),
        "criteria": {
            "all_default_collectors_synced": False,
            "k3s_metrics_comparison": False,
            "relist_24h_observation": False,
        },
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "config": {
            "mode": "owned-server" if cfg.bin_dir else "kubeconfig",
            "bin_dir": cfg.bin_dir,
            "kubeconfig": cfg.kubeconfig,
            "storage": cfg.storage if cfg.bin_dir else None,
        },
        "ksm": {},
        "target": {},
        "phases": [],
        "telemetry": {},
        "mutations": [],
        "log_findings": {},
        "errors": [],
        "teardown": {},
    }


def _finalize_success_verdict(report: dict[str, Any]) -> None:
    """Emit full `pass` only when all graph exit criteria are actually proven."""
    criteria = report.get("criteria") or {}
    missing: list[str] = []
    if not criteria.get("k3s_metrics_comparison"):
        missing.append("k3s-metrics-comparison")
    if not criteria.get("relist_24h_observation"):
        missing.append("24h-relist-observation")
    report["missing_criteria"] = missing
    if criteria.get("all_default_collectors_synced") and not missing:
        report["verdict"] = VERDICT_PASS
        report["counts_for_gate"] = True
    else:
        report["verdict"] = VERDICT_PREP_PASS
        report["counts_for_gate"] = False


class _Phase:
    def __init__(self, report: dict[str, Any], deps: Any, name: str) -> None:
        self.report = report
        self.deps = deps
        self.entry: dict[str, Any] = {"name": name, "ok": False}

    def __enter__(self) -> dict[str, Any]:
        self.t0 = self.deps.monotonic()
        log(f"phase: {self.entry['name']}")
        self.report["phases"].append(self.entry)
        return self.entry

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.entry["duration_s"] = round(self.deps.monotonic() - self.t0, 3)
        self.entry["ok"] = exc_type is None
        if exc is not None:
            self.entry["error"] = str(exc)[:2000]
        return False


def _scrape(ksm: Any, which: str) -> Exposition:
    text = ksm.scrape_metrics() if which == "metrics" else ksm.scrape_telemetry()
    try:
        return parse_exposition(text)
    except ExpositionError as exc:
        raise VerificationError(f"kube-state-metrics ({ksm.label}) served malformed /{which}: {exc}") from exc


def _poll(
    deps: Any,
    cfg: GateConfig,
    ksms: list[Any],
    desc: str,
    timeout_s: float,
    probe: Callable[[Any], list[str]],
    expected_types: dict[str, str],
) -> None:
    """Poll until `probe(ksm)` is empty for every instance.

    Every iteration first checks /telemetry of every instance: a single
    list/watch error, or a dead process, fails immediately.
    """
    deadline = deps.monotonic() + timeout_s
    pending: dict[str, list[str]] = {}
    while True:
        pending = {}
        for ksm in ksms:
            if not ksm.alive():
                raise VerificationError(f"kube-state-metrics ({ksm.label}) died while {desc}:\n{ksm.log_text()[-4000:]}")
            try:
                tele = analyze_telemetry(_scrape(ksm, "telemetry"), expected_types)
                if tele["errors"]:
                    raise VerificationError(
                        f"kube-state-metrics ({ksm.label}) reflector errors while {desc}: " + "; ".join(tele["errors"])
                    )
                left = probe(ksm)
            except (OSError, http.client.HTTPException) as exc:
                left = [f"scrape failed: {exc}"]
            if left:
                pending[ksm.label] = left
        if not pending:
            return
        if deps.monotonic() >= deadline:
            detail = "; ".join(f"[{k}] " + ", ".join(v[:25]) + (f" (+{len(v) - 25} more)" if len(v) > 25 else "")
                               for k, v in sorted(pending.items()))
            raise VerificationError(f"timed out after {timeout_s:.0f}s {desc}: {detail}")
        deps.sleep(cfg.poll_interval)


def _snapshot_probe(
    present: Iterable[Expectation] = (),
    absent: Iterable[Expectation] = (),
) -> Callable[[Any], list[str]]:
    present_list = list(present)
    absent_list = list(absent)

    def probe(ksm: Any) -> list[str]:
        expo = _scrape(ksm, "metrics")
        problems = present_expectations(expo, absent_list)
        problems.extend(unmet_expectations(expo, present_list))
        return problems

    return probe


def _expect_probe(expectations: list[Expectation], absent: bool = False) -> Callable[[Any], list[str]]:
    if absent:
        return _snapshot_probe(absent=expectations)
    return _snapshot_probe(present=expectations)


def _quota_used_probe(api: Any, obj: SeedObject) -> Callable[[Any], list[str]]:
    """KSM's `kube_resourcequota{resource="pods",type="used"}` for the seeded quota must
    equal the API server's live `status.used.pods`, which must be >= 1.

    The ResourceQuota controller owns status.used: on a cluster running it, the
    seeded bootstrap value is overwritten with the real count of the run
    namespace's pods (seeded workloads keep creating them), so no static value
    is truthful. Each poll re-reads the quota and requires KSM to agree with it.
    """
    labels = tuple(sorted(obj.labels + (("resource", "pods"), ("type", "used"))))
    path = object_path(obj.resource, obj.name, obj.namespace)

    def probe(ksm: Any) -> list[str]:
        status, data = api.request("GET", path)
        if not _ok(status) or not isinstance(data, dict):
            return [f"GET {path}: HTTP {status}: {api_message(data)}"]
        raw = ((data.get("status") or {}).get("used") or {}).get("pods")
        try:
            live = float(str(raw))
        except ValueError:
            return [f"{obj.resource}/{obj.name} live status.used.pods {raw!r} is not a number"]
        if not (math.isfinite(live) and live >= 1):
            return [f"{obj.resource}/{obj.name} live status.used.pods {raw!r} < 1"]
        return unmet_expectations(_scrape(ksm, "metrics"), [Expectation(obj.resource, "kube_resourcequota", labels, live)])

    return probe


def _all_probes(*probes: Callable[[Any], list[str]]) -> Callable[[Any], list[str]]:
    def probe(ksm: Any) -> list[str]:
        return [problem for p in probes for problem in p(ksm)]

    return probe


def _sync_probe(expected_types: dict[str, str]) -> Callable[[Any], list[str]]:
    def probe(ksm: Any) -> list[str]:
        return analyze_telemetry(_scrape(ksm, "telemetry"), expected_types)["pending"]

    return probe


def _ok(status: int) -> bool:
    return 200 <= status < 300


def _find_created(state: RunState, resource: str, name: str, namespace: str | None) -> CreatedObject | None:
    return next(
        (c for c in state.created if c.resource == resource and c.name == name and c.namespace == namespace),
        None,
    )


def _record_created(state: RunState, resource: str, name: str, namespace: str | None, uid: str) -> CreatedObject:
    existing = _find_created(state, resource, name, namespace)
    if existing is not None:
        return existing
    rec = CreatedObject(resource, name, namespace, uid)
    state.created.append(rec)
    return rec


# Only seeing OUR object (run label + valid UID) resolves an ambiguous create.
INTENT_RESOLVED = ("discovered_owned",)


def valid_uid(uid: Any) -> bool:
    """A server-assigned `metadata.uid`: a non-empty string (never a number, mapping, or empty)."""
    return isinstance(uid, str) and bool(uid)


def _reconcile_intent(
    api: Any,
    state: RunState,
    intent: CreateIntent,
    *,
    now: float | None = None,
    settle_s: float | None = None,
) -> dict[str, Any]:
    """Reconcile an ambiguous POST via GET using our run-unique ownership label.

    Only seeing OUR object resolves the intent: run label AND a valid
    non-empty `metadata.uid` -> recorded for UID-preconditioned deletion. An
    object WITHOUT our run label is foreign: left untouched, but the intent
    stays pending (the foreign object may vanish before our outstanding POST
    commits). A 404 never resolves it (absence does not prove an ambiguous
    create will not commit), and our run label without a valid UID stays
    unresolved too.
    `now` / `settle_s` are accepted for the caller's bookkeeping only.
    """
    path = object_path(intent.resource, intent.name, intent.namespace)
    status, data = api.request("GET", path)
    if status == 404:
        return {"ok": False, "status": 404, "outcome": "absent_unproven",
                "error": f"{intent.resource}/{intent.name} absent, but its ambiguous POST got no server-side answer: "
                         "absence does not prove it was never created"}
    if _ok(status) and isinstance(data, dict):
        meta = data.get("metadata")
        labels = meta.get("labels") if isinstance(meta, dict) else None
        if not isinstance(meta, dict) or not isinstance(labels, (dict, type(None))):
            return {"ok": False, "status": status, "outcome": "ownership_unknown",
                    "error": f"{intent.resource}/{intent.name}: malformed metadata, ownership unknown"}
        key, want_val = intent.owner_label
        uid = meta.get("uid")
        if (labels or {}).get(key) == want_val:
            if valid_uid(uid):
                _record_created(state, intent.resource, intent.name, intent.namespace, uid)
                if intent in state.pending_creates:
                    state.pending_creates.remove(intent)
                return {"ok": True, "status": status, "outcome": "discovered_owned", "uid": uid}
            return {"ok": False, "status": status, "outcome": "owned_without_uid",
                    "error": f"{intent.resource}/{intent.name} carries our run label but no valid metadata.uid: "
                             "ownership unresolved"}
        return {"ok": False, "status": status, "outcome": "foreign_object_present",
                "error": f"{intent.resource}/{intent.name} exists WITHOUT our run label (left untouched): our "
                         "ambiguous POST may still commit once it is gone, so the intent stays unresolved"}
    return {"ok": False, "status": status, "error": f"reconcile GET {path} failed: HTTP {status}: {api_message(data)}"}


def _update_status(api: Any, state: RunState, obj: SeedObject, cur_obj: dict[str, Any], status_body: dict[str, Any]) -> dict[str, Any]:
    """Populate a resource's `/status` subresource bound to recorded UID and resourceVersion."""
    rec = _find_created(state, obj.resource, obj.name, obj.namespace)
    if rec is None:
        raise VerificationError(f"status update {obj.resource}/{obj.name}: not owned by this run")
    cur_meta = cur_obj.get("metadata") or {}
    cur_uid = cur_meta.get("uid")
    cur_rv = cur_meta.get("resourceVersion")
    if cur_uid != rec.uid:
        raise VerificationError(
            f"status update {obj.resource}/{obj.name}: UID mismatch (got {cur_uid!r}, want {rec.uid!r})"
        )
    if not cur_rv:
        raise VerificationError(f"status update {obj.resource}/{obj.name}: missing metadata.resourceVersion")
    payload = json.loads(json.dumps(cur_obj))
    payload["status"] = json.loads(json.dumps(status_body))
    path = object_path(obj.resource, obj.name, obj.namespace, "status")
    status, data = api.request("PUT", path, payload)
    if not _ok(status) or not isinstance(data, dict):
        raise VerificationError(f"status update {obj.resource}/{obj.name}: PUT /status HTTP {status}: {api_message(data)}")
    got_uid = (data.get("metadata") or {}).get("uid")
    if got_uid != rec.uid:
        raise VerificationError(
            f"status update {obj.resource}/{obj.name}: response UID mismatch (got {got_uid!r}, want {rec.uid!r})"
        )
    return data


def _create(
    api: Any,
    state: RunState,
    obj: SeedObject,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    labels = (obj.body.get("metadata") or {}).get("labels") or {}
    owner_val = labels.get(RUN_LABEL_KEY)
    if not isinstance(owner_val, str) or not owner_val:
        raise GateError(f"create {obj.resource}/{obj.name}: missing ownership label {RUN_LABEL_KEY}")
    intent = CreateIntent(obj.resource, obj.name, obj.namespace, (RUN_LABEL_KEY, owner_val), issued_at=clock())
    state.pending_creates.append(intent)
    try:
        status, data = api.request("POST", collection_path(obj.resource, obj.namespace), obj.body)
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        # Ambiguous transport/timeout error: reconcile so committed objects are always tracked.
        try:
            _reconcile_intent(api, state, intent)
        except Exception:  # noqa: BLE001 - teardown will retry reconciliation
            pass
        raise VerificationError(f"create {obj.resource}/{obj.name}: transport error: {exc}") from exc
    if not _ok(status) or not isinstance(data, dict):
        # Definite client rejections (4xx other than 408) mean the server did not commit our object;
        # ambiguous responses (408, 5xx, or 2xx with non-JSON body) stay pending for reconciliation.
        if 400 <= status < 500 and status != 408:
            if intent in state.pending_creates:
                state.pending_creates.remove(intent)
            if status == 409:
                # AlreadyExists: a foreign object holds our name (inside the run namespace, if namespaced).
                _preserve_namespace(state, obj.namespace, f"{obj.resource}/{obj.name}: foreign object (POST 409)")
        else:
            try:
                _reconcile_intent(api, state, intent)
            except Exception:  # noqa: BLE001 - teardown will retry reconciliation
                pass
        raise VerificationError(f"create {obj.resource}/{obj.name}: HTTP {status}: {api_message(data)}")
    meta = data.get("metadata")
    uid = meta.get("uid") if isinstance(meta, dict) else None
    if not valid_uid(uid):
        # Committed, but with no usable UID: the intent stays pending (teardown settles it by GET with
        # the same strict check) and the malformed response is a protocol error.
        msg = f"create {obj.resource}/{obj.name}: protocol error: 2xx response metadata.uid {uid!r} is not a non-empty string"
        state.protocol_errors.append(msg)
        raise VerificationError(msg)
    _record_created(state, obj.resource, obj.name, obj.namespace, uid)
    if intent in state.pending_creates:
        state.pending_creates.remove(intent)
    if obj.status_body is not None:
        data = _update_status(api, state, obj, data, obj.status_body)
    return data


def _apply_mutation(api: Any, state: RunState, mut: Mutation) -> dict[str, Any]:
    path = object_path(mut.resource, mut.obj_name, mut.namespace)
    if mut.resource == "nodes":
        if not state.owned:
            raise TargetRefusedError(f"{mut.name}: refusing to mutate node {mut.obj_name!r} on a non-owned cluster")
        gstatus, cur = api.request("GET", path)
        if not _ok(gstatus) or not isinstance(cur, dict):
            raise VerificationError(f"{mut.name}: GET HTTP {gstatus}: {api_message(cur)}")
        cur_meta = cur.get("metadata") or {}
        cur_uid = cur_meta.get("uid")
        cur_rv = cur_meta.get("resourceVersion")
        if not cur_uid or not cur_rv:
            raise VerificationError(f"{mut.name}: node {mut.obj_name} missing uid or resourceVersion")
        patch_body = json.loads(json.dumps(mut.patch or {}))
        patch_meta = dict(patch_body.get("metadata") or {})
        patch_meta["uid"] = cur_uid
        patch_meta["resourceVersion"] = cur_rv
        patch_body["metadata"] = patch_meta
        status, data = api.request("PATCH", path, patch_body, content_type="application/merge-patch+json")
        if not _ok(status) or not isinstance(data, dict):
            raise VerificationError(f"{mut.name}: PATCH HTTP {status}: {api_message(data)}")
        unschedulable = bool((mut.patch or {}).get("spec", {}).get("unschedulable"))
        state.cordoned_node = mut.obj_name if unschedulable else None
        return data

    rec = _find_created(state, mut.resource, mut.obj_name, mut.namespace)
    if rec is None:
        raise VerificationError(f"{mut.name}: refusing to mutate {mut.resource}/{mut.obj_name}: not created by this run")
    gstatus, cur = api.request("GET", path)
    if not _ok(gstatus) or not isinstance(cur, dict):
        raise VerificationError(f"{mut.name}: GET HTTP {gstatus}: {api_message(cur)}")
    cur_meta = cur.get("metadata") or {}
    cur_uid = cur_meta.get("uid")
    cur_rv = cur_meta.get("resourceVersion")
    if cur_uid != rec.uid:
        raise VerificationError(
            f"{mut.name}: refusing to mutate {mut.resource}/{mut.obj_name}: "
            f"UID mismatch (got {cur_uid!r}, expected {rec.uid!r})"
        )
    if not cur_rv:
        raise VerificationError(f"{mut.name}: {mut.resource}/{mut.obj_name} has no metadata.resourceVersion")

    if mut.action == "merge-patch":
        patch_body = json.loads(json.dumps(mut.patch or {}))
        patch_meta = dict(patch_body.get("metadata") or {})
        patch_meta["uid"] = rec.uid
        patch_meta["resourceVersion"] = cur_rv
        patch_body["metadata"] = patch_meta
        status, data = api.request("PATCH", path, patch_body, content_type="application/merge-patch+json")
        if not _ok(status) or not isinstance(data, dict):
            raise VerificationError(f"{mut.name}: PATCH HTTP {status}: {api_message(data)}")
        got_uid = (data.get("metadata") or {}).get("uid")
        if got_uid != rec.uid:
            raise VerificationError(f"{mut.name}: response UID mismatch (got {got_uid!r}, expected {rec.uid!r})")
        return data

    if mut.action == "approve":
        cur.setdefault("status", {})["conditions"] = [
            {"type": "Approved", "status": "True", "reason": "KSMGate", "message": "approved by the ksm gate"}
        ]
        status, data = api.request("PUT", f"{path}/approval", cur)
        if not _ok(status) or not isinstance(data, dict):
            raise VerificationError(f"{mut.name}: PUT /approval HTTP {status}: {api_message(data)}")
        got_uid = (data.get("metadata") or {}).get("uid")
        if got_uid != rec.uid:
            raise VerificationError(f"{mut.name}: approval response UID mismatch (got {got_uid!r}, expected {rec.uid!r})")
        return data

    raise GateError(f"unknown mutation action {mut.action!r}")


def _malformed_live_uid(rec: CreatedObject, status: int, uid: Any) -> dict[str, Any]:
    """Fail closed: a GET whose metadata.uid is not a non-empty string never certifies a deletion."""
    return {
        "ok": False,
        "status": status,
        "confirmed": None,
        "protocol_error": True,
        "error": (f"protocol error: GET {rec.resource}/{rec.name} after DELETE (HTTP {status}) returned "
                  f"metadata.uid {uid!r}, not a non-empty string: deletion of UID {rec.uid} NOT confirmed"),
    }


def _delete_and_confirm(
    api: Any,
    deps: Any,
    rec: CreatedObject,
    timeout_s: float,
    poll_interval: float,
) -> dict[str, Any]:
    """Delete an object by UID precondition and confirm via GET that the UID is gone.

    Never treats HTTP 202 Accepted or every 409 Conflict as completed cleanup:
    - On 2xx (including 202), polls GET until 404 or a different UID appears.
    - On 409, inspects GET: only treats as already-replaced if the live UID
      differs from `rec.uid`; retries if the same UID is still present.
    - "Replaced" needs a VALID live UID (`valid_uid`): a malformed one (number,
      list, empty, missing) proves nothing and fails closed (`ok=False`,
      `protocol_error`) on both the 409 and the 2xx path.
    """
    path = object_path(rec.resource, rec.name, rec.namespace)
    opts = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": rec.uid}}
    deadline = deps.monotonic() + timeout_s
    last_status: int | None = None
    while True:
        status, data = api.request("DELETE", path, opts)
        last_status = status
        if status == 404:
            return {"ok": True, "status": 404, "confirmed": "not_found"}
        if status == 409:
            gstatus, gdata = api.request("GET", path)
            if gstatus == 404:
                return {"ok": True, "status": 404, "confirmed": "not_found_after_409"}
            if _ok(gstatus) and isinstance(gdata, dict):
                gmeta = gdata.get("metadata")
                cur_uid = gmeta.get("uid") if isinstance(gmeta, dict) else None
                if not valid_uid(cur_uid):
                    return _malformed_live_uid(rec, 409, cur_uid)
                if cur_uid != rec.uid:
                    return {
                        "ok": True,
                        "status": 409,
                        "confirmed": "uid_replaced",
                        "note": "UID changed: not ours, left alone",
                    }
            if deps.monotonic() >= deadline:
                return {
                    "ok": False,
                    "status": 409,
                    "error": f"DELETE {rec.resource}/{rec.name} returned 409 while UID {rec.uid} still active",
                }
            deps.sleep(poll_interval)
            continue
        if _ok(status):
            while True:
                gstatus, gdata = api.request("GET", path)
                if gstatus == 404:
                    return {"ok": True, "status": status, "confirmed": "gone"}
                if _ok(gstatus) and isinstance(gdata, dict):
                    lmeta = gdata.get("metadata")
                    live_uid = lmeta.get("uid") if isinstance(lmeta, dict) else None
                    if not valid_uid(live_uid):
                        return _malformed_live_uid(rec, status, live_uid)
                    if live_uid != rec.uid:
                        return {"ok": True, "status": status, "confirmed": "uid_replaced"}
                if deps.monotonic() >= deadline:
                    return {
                        "ok": False,
                        "status": last_status,
                        "error": (
                            f"DELETE {rec.resource}/{rec.name} returned HTTP {status} "
                            f"but UID {rec.uid} still exists after {timeout_s:.0f}s"
                        ),
                    }
                deps.sleep(poll_interval)
        return {"ok": False, "status": status, "error": api_message(data)}


def _settle_intent(api: Any, deps: Any, cfg: GateConfig, state: RunState, intent: CreateIntent) -> dict[str, Any]:
    """Re-check an ambiguous create until it resolves or its bounded window passes.

    Resolves ONLY when OUR object shows up (recorded for UID-preconditioned
    deletion). Re-checks continue until `create_settle_timeout` after the
    POST so a late commit is caught; still absent, a foreign object in its
    place (left untouched), GET errors, or our label without a UID at the end
    is reported unresolved: the POST never got a server-side answer, so the
    run never certifies that it did not create the object.
    """
    settle = cfg.create_settle_timeout
    deadline = intent.issued_at + settle
    checks = 0
    last: dict[str, Any] = {}
    while True:
        now = deps.monotonic()
        checks += 1
        try:
            last = _reconcile_intent(api, state, intent, now=now, settle_s=settle)
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            last = {"ok": False, "outcome": "check_failed", "error": f"reconcile GET failed: {exc}"}
        if last.get("outcome") in INTENT_RESOLVED:
            return {**last, "ok": True, "checks": checks}
        if now >= deadline:
            return {
                "ok": False,
                "outcome": "unresolved",
                "checks": checks,
                "settle_s": settle,
                "last_outcome": last.get("outcome"),
                "error": (
                    f"ambiguous create of {intent.resource}/{intent.name} unresolved after {settle:.0f}s "
                    f"({last.get('error') or last.get('outcome')}): it may exist on the cluster"
                ),
            }
        deps.sleep(cfg.poll_interval)


def teardown_delete_order(created: list[CreatedObject]) -> list[CreatedObject]:
    """Dependency order for deleting run-owned objects.

    Namespaced objects first (a PVC must be gone before its bound PV can drop
    `kubernetes.io/pv-protection`), then the namespace (cascade), then the other
    cluster-scoped objects; each group in reverse creation order.
    """
    namespaced = [c for c in reversed(created) if c.namespace is not None]
    namespaces = [c for c in reversed(created) if c.namespace is None and c.resource == "namespaces"]
    cluster = [c for c in reversed(created) if c.namespace is None and c.resource != "namespaces"]
    return namespaced + namespaces + cluster


def _delete(api: Any, deps: Any, cfg: GateConfig, state: RunState, obj: SeedObject) -> None:
    rec = _find_created(state, obj.resource, obj.name, obj.namespace)
    if rec is None:
        raise GateError(f"delete {obj.resource}/{obj.name}: not created by this run")
    res = _delete_and_confirm(api, deps, rec, cfg.converge_timeout, cfg.poll_interval)
    if res.get("protocol_error"):
        state.protocol_errors.append(str(res.get("error")))
    if not res.get("ok"):
        detail = res.get("error") or f"HTTP {res.get('status')}"
        raise VerificationError(f"delete {obj.resource}/{obj.name}: {detail}")
    if rec.namespace is not None and res.get("confirmed") == "uid_replaced":
        # Another client recreated it: deleting the namespace later would cascade onto THEIR object.
        _preserve_namespace(state, rec.namespace, f"{rec.resource}/{rec.name}: foreign object (UID replaced)")
    state.created.remove(rec)


def _snapshot_value(ksm: Any, family: str, labels: tuple[tuple[str, str], ...]) -> float | None:
    samples = _scrape(ksm, "metrics").find(family, labels)
    return samples[0].value if samples else None


def _run_phases(cfg: GateConfig, deps: Any, report: dict[str, Any], state: RunState) -> None:
    versions = load_versions()
    pin = versions["kube-state-metrics"]
    expected_types: dict[str, str] = dict(pin["default_resources"])
    if set(expected_types) != set(RESOURCES):
        raise GateError(
            "versions.json default_resources and the harness catalog disagree: "
            f"only-pinned={sorted(set(expected_types) - set(RESOURCES))} "
            f"only-harness={sorted(set(RESOURCES) - set(expected_types))}"
        )

    # Creation AND registration are one deferred step: a SIGTERM right after the mkdir is raised
    # only once teardown can see (and remove) the new work dir.
    with _defer_signals():
        state.workdir_pin = deps.make_workdir(cfg)
        state.workdir = state.workdir_pin.path if isinstance(state.workdir_pin, PinnedWorkdir) else state.workdir_pin

    with _Phase(report, deps, "kube-state-metrics binary") as ph:
        # Registry pull / copy / hashing stay cancellable; the sealed exec memfd is registered for
        # teardown (closed there) inside the one deferred seal step.
        binary, ksm_info = deps.ensure_ksm_binary(
            cfg, versions, state.workdir, on_sealed=lambda sealed: setattr(state, "ksm_executable", sealed)
        )
        state.ksm_executable = binary
        selfrep = deps.ksm_self_report(binary)
        first = selfrep["version_text"].strip().splitlines()[:1]
        ksm_info["version_line"] = first[0] if first else ""
        check(pin["version"] in ksm_info["version_line"],
              f"{binary} reports {ksm_info['version_line']!r}, want {pin['version']}")
        defaults = parse_ksm_help_default_resources(selfrep["help_text"])
        check(sorted(defaults) == sorted(expected_types),
              f"stock default collectors {sorted(defaults)} != pinned {sorted(expected_types)}")
        ksm_info["default_collectors"] = len(defaults)
        report["ksm"] = ksm_info
        ph["detail"] = f"{ksm_info['version_line']} via {ksm_info['source']}"

    with _Phase(report, deps, "target") as ph:
        if cfg.bin_dir:
            state.owned = True
            state.server = deps.start_server(
                cfg,
                state.workdir,
                on_spawn=lambda s: setattr(state, "server", s),
            )
            kubeconfig = pathlib.Path(state.server.kubeconfig)
        else:
            kubeconfig = pathlib.Path(cfg.kubeconfig or "")
        state.api = deps.connect(kubeconfig, state.workdir_pin, cfg)
        api = state.api
        deadline = deps.monotonic() + cfg.startup_timeout
        last = ""
        while True:
            if state.server is not None and not deps.server_alive(state.server):
                raise VerificationError(f"{SERVER_BIN} exited during startup:\n{deps.server_log(state.server)}")
            try:
                status, data = api.request("GET", "/version", timeout=5)
                if status == 200:
                    break
                last = f"HTTP {status}"
            except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                last = str(exc)
            if deps.monotonic() >= deadline:
                raise VerificationError(f"API server not reachable within {cfg.startup_timeout:.0f}s: {last}")
            deps.sleep(cfg.poll_interval)
        report["target"]["identity"] = verify_rustkube_identity(data, versions["rustkube_identity"])
        report["target"]["mode"] = "owned-server" if state.owned else "kubeconfig"
        # One immutable kubeconfig, materialized from the exact target the client
        # above validated, is the only one either KSM instance ever reads.
        target_info = getattr(api, "kubeconfig_info", None)
        ksm_kubeconfig = materialize_pinned_kubeconfig(target_info)
        state.ksm_kubeconfig = ksm_kubeconfig
        server_url = getattr(target_info, "server", None)
        report["target"]["server"] = redact_url(server_url) if server_url is not None else None
        report["target"]["ksm_kubeconfig"] = ksm_kubeconfig.describe()
        report["target"]["ksm_kubeconfig_sha256"] = ksm_kubeconfig.sha256
        ph["detail"] = f"RustKube {report['target']['identity'].get('gitVersion')}"

        # Node to observe (and, on an owned server, to cordon/uncordon).
        node_name = ""
        while True:
            status, nodes = api.request("GET", "/api/v1/nodes")
            items = nodes.get("items", []) if _ok(status) and isinstance(nodes, dict) else []
            names = [((n.get("metadata") or {}).get("name") or "") for n in items if isinstance(n, dict)]
            if state.owned and cfg.node_name in names:
                node_name = cfg.node_name
            elif not state.owned and names:
                node_name = sorted(names)[0]
            if node_name:
                break
            if deps.monotonic() >= deadline:
                raise VerificationError(f"no Node registered within {cfg.startup_timeout:.0f}s (have {names})")
            deps.sleep(cfg.poll_interval)
        report["target"]["node"] = node_name

    with _Phase(report, deps, "discovery") as ph:
        disc = check_discovery(api)
        report["discovery"] = disc
        ph["detail"] = f"{len(disc['served'])}/{len(RESOURCES)} collector resources served"
        check(not disc["missing"], f"resources of default collectors not served: {disc['missing']}")

    run = RunNames.generate(cfg.run_token)
    report["run"] = {"namespace": run.namespace, "prefix": run.prefix}
    csr_pem = deps.make_csr_pem(state.workdir, f"{run.prefix}-csr")
    plan = build_seed_plan(run, node_name, csr_pem)
    current: dict[Any, Expectation] = {e.key: e for e in build_seed_expectations(plan, node_name)}
    quota_used = _quota_used_probe(api, next(o for o in plan if o.resource == "resourcequotas"))
    kubeconfig_for_ksm = ksm_kubeconfig

    def _register_ksm(ksm: Any) -> None:
        if ksm not in state.ksms:
            state.ksms.append(ksm)

    with _Phase(report, deps, "watch instance: initial sync") as ph:
        ksm_watch = deps.start_ksm(binary, kubeconfig_for_ksm, state.workdir, "watch", cfg, on_spawn=_register_ksm)
        _register_ksm(ksm_watch)
        _poll(deps, cfg, [ksm_watch], "waiting for the initial list+watch of every collector", cfg.sync_timeout,
              _sync_probe(expected_types), expected_types)
        bi = build_info_version(_scrape(ksm_watch, "telemetry"))
        if bi is not None:
            check(bi == pin["version"], f"kube_state_metrics_build_info version {bi!r} != {pin['version']}")
        modes = analyze_telemetry(_scrape(ksm_watch, "telemetry"), expected_types)["sync_mode"]
        ph["detail"] = f"{len(modes)} collectors synced ({', '.join(sorted(set(modes.values())))})"

    with _Phase(report, deps, "seed (create) via watch") as ph:
        for obj in plan:
            _create(api, state, obj, deps.monotonic)
        _poll(deps, cfg, [ksm_watch], "waiting for created objects in /metrics", cfg.converge_timeout,
              _all_probes(_expect_probe(list(current.values())), quota_used), expected_types)
        ph["detail"] = f"{len(plan)} objects, {len(current)} family samples"

    with _Phase(report, deps, "mutations via watch") as ph:
        for mut in build_mutations(run, node_name, state.owned):
            entry: dict[str, Any] = {"name": mut.name, "ok": False}
            report["mutations"].append(entry)
            before = None
            if mut.expect_changed:
                before = _snapshot_value(ksm_watch, *mut.expect_changed)
                check(before is not None, f"{mut.name}: no pre-mutation sample of {mut.expect_changed[0]}")
            updated_obj = _apply_mutation(api, state, mut)
            if mut.expect is not None:
                current[mut.expect.key] = mut.expect
                _poll(deps, cfg, [ksm_watch], f"waiting for '{mut.name}'", cfg.converge_timeout,
                      _expect_probe([mut.expect]), expected_types)
                entry["expect"] = mut.expect.describe()
            if mut.expect_changed:
                fam, labels = mut.expect_changed
                rv_raw = (updated_obj.get("metadata") or {}).get("resourceVersion")
                check(
                    isinstance(rv_raw, str) and bool(rv_raw),
                    f"{mut.name}: mutated response missing metadata.resourceVersion",
                )
                try:
                    rv_val = float(rv_raw)
                except ValueError as exc:
                    raise VerificationError(
                        f"{mut.name}: non-numeric metadata.resourceVersion {rv_raw!r}"
                    ) from exc
                check(
                    math.isfinite(rv_val) and rv_val != before,
                    f"{mut.name}: resourceVersion {rv_raw!r} did not advance from {before!r}",
                )
                rv_exp = Expectation(mut.resource, fam, labels, rv_val)
                current[rv_exp.key] = rv_exp
                _poll(
                    deps,
                    cfg,
                    [ksm_watch],
                    f"waiting for '{mut.name}' (exact rv={rv_raw})",
                    cfg.converge_timeout,
                    _expect_probe([rv_exp]),
                    expected_types,
                )
                entry["resource_version"] = rv_raw
                entry["expect"] = rv_exp.describe()
            entry["ok"] = True
        ph["detail"] = f"{len(report['mutations'])} mutations observed"

    with _Phase(report, deps, "relist instance") as ph:
        ksm_relist = deps.start_ksm(binary, kubeconfig_for_ksm, state.workdir, "relist", cfg, on_spawn=_register_ksm)
        _register_ksm(ksm_relist)
        both = [ksm_watch, ksm_relist]
        _poll(deps, cfg, [ksm_relist], "waiting for the relist instance to sync", cfg.sync_timeout,
              _sync_probe(expected_types), expected_types)
        _poll(deps, cfg, both, "comparing listed objects (mutated values)", cfg.converge_timeout,
              _all_probes(_expect_probe(list(current.values())), quota_used), expected_types)
        ph["detail"] = f"{len(current)} family samples listed with mutated values"

    with _Phase(report, deps, "delete via watch") as ph:
        deletions = build_deletions(plan)
        gone: list[Expectation] = []
        for obj in deletions:
            _delete(api, deps, cfg, state, obj)
            gone += [current.pop(k) for k in list(current) if expectation_of(current[k], obj)]
        _poll(
            deps,
            cfg,
            both,
            "waiting for deleted objects to leave /metrics while surviving objects remain",
            cfg.converge_timeout,
            _snapshot_probe(present=list(current.values()), absent=gone),
            expected_types,
        )
        ph["detail"] = f"{len(deletions)} objects deleted, {len(gone)} family samples dropped"

    with _Phase(report, deps, "telemetry and logs") as ph:
        for ksm in both:
            tele = analyze_telemetry(_scrape(ksm, "telemetry"), expected_types)
            report["telemetry"][ksm.label] = tele
            check(not tele["errors"], f"[{ksm.label}] reflector errors: {tele['errors']}")
            check(not tele["pending"], f"[{ksm.label}] collectors without a successful watch: {tele['pending']}")
            try:
                findings = ksm.scan_log()
            except OSError as exc:
                raise VerificationError(f"[{ksm.label}] cannot read kube-state-metrics log: {exc}") from exc
            report["log_findings"][ksm.label] = findings
            check(not findings, f"[{ksm.label}] kube-state-metrics logged list/watch failures: {findings[:5]}")
        report["criteria"]["all_default_collectors_synced"] = True
        ph["detail"] = "0 list errors, 0 watch errors across all collectors"


def _preserve_namespace(state: RunState, namespace: str | None, why: str) -> None:
    """Never delete `namespace`: reconciliation found a foreign or unresolved object inside it."""
    if namespace is not None:
        state.preserved_namespaces.setdefault(namespace, []).append(why)


def teardown(cfg: GateConfig, deps: Any, state: RunState) -> dict[str, Any]:
    """Best-effort, ordered teardown; every step is recorded."""
    out: dict[str, Any] = {"ok": True, "steps": []}

    def step(name: str, fn: Callable[[], Any]) -> dict[str, Any]:
        rec: dict[str, Any] = {"name": name}
        try:
            res = fn()
            if isinstance(res, dict):
                rec.update(res)
            ok = rec.get("ok", rec.get("stopped", rec.get("removed", True)))
        except Exception as exc:  # noqa: BLE001 - teardown must continue
            rec["error"] = f"{type(exc).__name__}: {exc}"
            ok = False
        rec["ok"] = bool(ok)
        if not ok:
            out["ok"] = False
        out["steps"].append(rec)
        return rec

    any_proc_stop_failed = False
    for ksm in reversed(state.ksms):
        rec = step(f"stop kube-state-metrics ({ksm.label})", ksm.stop)
        if not rec.get("stopped", False):
            any_proc_stop_failed = True

    server_up = state.server is not None and deps.server_alive(state.server)
    api_usable = state.api is not None and (not state.owned or server_up)

    if state.cordoned_node and api_usable:
        node = state.cordoned_node

        def uncordon() -> dict[str, Any]:
            gstatus, cur = state.api.request("GET", object_path("nodes", node))
            patch_body: dict[str, Any] = {"spec": {"unschedulable": None}}
            if _ok(gstatus) and isinstance(cur, dict):
                meta = cur.get("metadata") or {}
                if meta.get("uid") and meta.get("resourceVersion"):
                    patch_body["metadata"] = {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"]}
            status, _ = state.api.request(
                "PATCH",
                object_path("nodes", node),
                patch_body,
                content_type="application/merge-patch+json",
            )
            return {"ok": _ok(status), "status": status}

        step(f"uncordon node {node}", uncordon)

    if state.pending_creates and api_usable and not state.owned:
        for intent in list(state.pending_creates):
            rec = step(
                f"reconcile {intent.resource}/{intent.name}",
                lambda intent=intent: _settle_intent(state.api, deps, cfg, state, intent),
            )
            if not rec["ok"]:
                out.setdefault("unresolved_creates", []).append(
                    {"resource": intent.resource, "name": intent.name, "namespace": intent.namespace}
                )
                _preserve_namespace(state, intent.namespace,
                                    f"{intent.resource}/{intent.name}: {rec.get('last_outcome') or 'unresolved'}")
    elif state.pending_creates and not state.owned and not api_usable:
        step(
            "reconcile pending creates",
            lambda: {"ok": False, "error": f"{len(state.pending_creates)} create intents could not be reconciled"},
        )
        out["unresolved_creates"] = [
            {"resource": i.resource, "name": i.name, "namespace": i.namespace} for i in state.pending_creates
        ]

    if state.created and api_usable and not state.owned:
        # Namespaced objects (claims!), then the namespace, then cluster-scoped objects (volumes).
        for rec in teardown_delete_order(state.created):
            if rec.resource == "namespaces" and rec.name in state.preserved_namespaces:
                # Deleting it would make the namespace controller cascade-delete the foreign /
                # unresolved objects inside: keep it, and fail teardown (never certified clean).
                why = state.preserved_namespaces[rec.name]
                step(f"delete {rec.resource}/{rec.name}", lambda rec=rec, why=why: {
                    "ok": False, "skipped": True, "preserved": True, "contents": list(why),
                    "error": (f"namespace {rec.name} preserved: it holds foreign or unresolved objects {why}; "
                              "deleting it would cascade-delete them"),
                })
                out.setdefault("preserved_namespaces", []).append({"namespace": rec.name, "contents": list(why)})
                continue
            res = step(
                f"delete {rec.resource}/{rec.name}",
                lambda rec=rec: _delete_and_confirm(
                    state.api, deps, rec, cfg.converge_timeout, cfg.poll_interval
                ),
            )
            if res.get("protocol_error"):
                state.protocol_errors.append(str(res.get("error")))
            if rec.namespace is not None and res.get("confirmed") == "uid_replaced":
                # A foreign object now sits at our name inside the run namespace.
                _preserve_namespace(state, rec.namespace, f"{rec.resource}/{rec.name}: foreign object (UID replaced)")
            elif rec.namespace is not None and not res.get("ok"):
                # Deletion of OUR UID unconfirmed (timeout, malformed live UID, error): whatever sits at
                # that name is of unknown ownership, so the namespace must not cascade onto it.
                _preserve_namespace(state, rec.namespace,
                                    f"{rec.resource}/{rec.name}: ownership unconfirmed (delete not confirmed)")
    elif state.created and state.owned:
        out["steps"].append({"name": "delete seeded objects", "ok": True,
                             "note": "owned server: objects go away with its data dir"})

    if state.server is not None:
        alive_before_stop = deps.server_alive(state.server)

        def _stop_owned_server() -> dict[str, Any]:
            res = deps.stop_server(state.server)
            if not isinstance(res, dict):
                res = {"stopped": bool(res)}
            if not alive_before_stop:
                res = dict(res)
                res["already_exited"] = True
                res["ok"] = False
                res.setdefault("error", f"{SERVER_BIN} already exited before shutdown")
            elif res.get("signal") == "SIGKILL" or res.get("graceful") is False:
                res = dict(res)
                res["ok"] = False
                res.setdefault("error", f"{SERVER_BIN} required forced SIGKILL")
            return res

        rec = step(f"stop {SERVER_BIN}", _stop_owned_server)
        if not rec.get("stopped", False):
            any_proc_stop_failed = True

    if state.ksm_kubeconfig is not None:
        state.ksm_kubeconfig.close()
    if isinstance(state.ksm_executable, SealedMemfd):
        state.ksm_executable.close()
    if cfg.keep_workdir and state.workdir is not None:
        close_workdir_pin(state.workdir_pin)
        out["steps"].append({"name": "keep work dir", "ok": True, "path": str(state.workdir)})
    elif any_proc_stop_failed and state.workdir_pin is not None:
        step(
            "remove work dir",
            lambda: {
                "ok": False,
                "removed": False,
                "skipped": True,
                "path": str(state.workdir),
                "error": "refusing to remove work dir because a child process failed to stop",
            },
        )
    else:
        step("remove work dir", lambda: deps.remove_workdir(state.workdir_pin))
    return out


def apply_interrupt(report: dict[str, Any], signum: int, during: str) -> None:
    """Record a SIGTERM/SIGINT: verdict `error` whatever it was, never counted, exit 128+signum."""
    try:
        name = signal.Signals(signum).name
    except ValueError:
        name = f"SIG{signum}"
    first = not report.get("interrupted")
    report["interrupted"] = True
    report.setdefault("interrupted_signals", []).append({"signal": name, "signum": signum, "during": during})
    if first:
        report["interrupted_signal"] = name
        report["signal"] = name
        report["exit_code"] = EXIT_SIGNAL_BASE + signum
    report["verdict"] = "error"
    report["counts_for_gate"] = False
    report["errors"].append(f"interrupted by {name} ({signum}) during {during}")


def report_exit_code(report: dict[str, Any]) -> int:
    """The process exit code a (final) report stands for."""
    if report.get("interrupted"):
        return int(report.get("exit_code") or EXIT_SIGNAL_BASE + int(signal.SIGTERM))
    return VERDICT_EXIT.get(report.get("verdict", "error"), EXIT_ERROR)


def run_gate(
    cfg: GateConfig,
    deps: Any = None,
    *,
    publish: Callable[[dict[str, Any]], None] | None = None,
    absorb_late_signals: bool = False,
) -> dict[str, Any]:
    """Run the gate; teardown, the final verdict AND `publish(report)` all run with signals deferred.

    SIGTERM/SIGINT raise only inside the `_cancellable()` window around the
    phases. Everything after it (the `except` clauses, `finally:` entry,
    teardown, verdict, publication) is deferred: a signal recorded before the
    report's commit point is applied to it unconditionally (`apply_interrupt`;
    `write_report` re-checks with both signals blocked in the kernel right
    before its atomic `os.replace`), one arriving after the commit is absorbed,
    so the published report and `report_exit_code(report)` always agree.
    """
    deps = deps or RealDeps()
    report = new_report(cfg)
    state = RunState()
    t0 = deps.monotonic()
    with _install_signal_handlers(absorb_late=absorb_late_signals):
        try:
            with _cancellable():
                _run_phases(cfg, deps, report, state)
                _finalize_success_verdict(report)
        except (KeyboardInterrupt, InterruptedBySignal) as exc:
            report["verdict"] = "error"
            apply_interrupt(report, getattr(exc, "signum", int(signal.SIGINT)), "run")
        except TargetRefusedError as exc:
            report["verdict"] = "refused"
            report["counts_for_gate"] = False
            report["errors"].append(str(exc))
        except VerificationError as exc:
            report["verdict"] = "fail"
            report["counts_for_gate"] = False
            report["errors"].append(str(exc))
        except GateError as exc:
            report["verdict"] = "error"
            report["counts_for_gate"] = False
            report["errors"].append(str(exc))
        except Exception as exc:  # noqa: BLE001 - recorded, never swallowed silently
            report["verdict"] = "error"
            report["counts_for_gate"] = False
            report["errors"].append(f"{type(exc).__name__}: {exc}")
        finally:
            # Deferred (outside the cancellable window): cleanup always completes and a pending
            # signal is applied to the report before it is published, never dropped.
            report["teardown"] = teardown(cfg, deps, state)
            if state.protocol_errors:
                report["protocol_errors"] = list(state.protocol_errors)
            if not report["teardown"]["ok"]:
                report["errors"].append("teardown was not clean")
                if report["verdict"] in (VERDICT_PASS, VERDICT_PREP_PASS):
                    report["verdict"] = "fail"
            if report["verdict"] != VERDICT_PASS:
                report["counts_for_gate"] = False
            report["duration_s"] = round(deps.monotonic() - t0, 3)
            sig = _take_pending_signal()
            if sig is not None:
                apply_interrupt(report, sig, "teardown")
            if publish is not None:
                publish(report)
            late = _take_pending_signal()
            if late is not None:
                log(f"signal {late} after the report was published: absorbed (report and exit code agree)")
    return report


def _check_report_dest(dfd: int, name: str, dest: pathlib.Path) -> None:
    try:
        st = os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise GateError(f"refusing to write report to symlink {dest}")
    if not stat.S_ISREG(st.st_mode):
        raise GateError(f"refusing to write report to non-regular path {dest}")


def _stage_report(dfd: int, name: str, payload: bytes) -> tuple[str, tuple[int, int]]:
    """Write `payload` to a fresh exclusive temp file in the open dir (fsynced); returns `(name, (dev, ino))`."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    for _ in range(32):
        tmp = f".{name}.{secrets.token_hex(12)}.tmp"
        try:
            fd = os.open(tmp, flags, 0o600, dir_fd=dfd)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
                st = os.fstat(fh.fileno())
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dfd)
            raise
        return tmp, (st.st_dev, st.st_ino)
    raise GateError(f"failed to create an exclusive report temp file for {name}")


def _report_payload(report: dict[str, Any]) -> bytes:
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")


class ReportPublicationError(GateError):
    """The report was committed but is not durable; `retraction` says what is left on disk."""

    def __init__(self, message: str, retraction: dict[str, Any]) -> None:
        super().__init__(message)
        self.retraction = retraction


def _dest_is_ours(dfd: int, name: str, committed: tuple[int, int]) -> bool:
    """True iff the destination entry is still the very inode WE committed (never another writer's report)."""
    try:
        cur = os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
        return False
    return (cur.st_dev, cur.st_ino) == committed


def _retract_report(dfd: int, name: str, report: dict[str, Any], why: str,
                    committed: tuple[int, int]) -> dict[str, Any]:
    """After a failed directory fsync: replace OUR published report with an `error` one, else unlink it.

    Runs under the destination lock (`write_report`), and only ever touches
    the destination while its `(st_dev, st_ino)` is still the inode we
    committed: if another writer replaced (or removed) it, that report is left
    untouched (`foreign=True`, `ok=False`). Nothing is suppressed: `ok` is True
    only if our passing report is no longer visible (`replaced` or
    `unlinked`) AND that change was made durable (directory fsync); every
    failure is listed in `errors`.
    """
    failed = json.loads(json.dumps(report))
    failed.update(verdict="error", counts_for_gate=False, exit_code=EXIT_ERROR, report_publication_error=why)
    failed.setdefault("errors", []).append(f"report publication failed: {why}")
    out: dict[str, Any] = {"ok": False, "replaced": False, "unlinked": False, "durable": False, "foreign": False,
                           "errors": []}
    if not _dest_is_ours(dfd, name, committed):
        out["foreign"] = True
        out["errors"].append("the destination no longer holds the report we committed (another writer replaced "
                             "or removed it): left untouched, NOT retracted")
        return out
    try:
        tmp, _ = _stage_report(dfd, name, _report_payload(failed))
        if not _dest_is_ours(dfd, name, committed):
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dfd)
            out["foreign"] = True
            raise GateError("the destination was replaced by another writer during the retraction: left untouched")
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        out["replaced"] = True
    except (OSError, GateError) as exc:
        out["errors"].append(f"replacing it with an error report failed: {exc}")
        try:
            if out["foreign"] or not _dest_is_ours(dfd, name, committed):
                out["foreign"] = True
                raise GateError("not unlinking another writer's report")
            os.unlink(name, dir_fd=dfd)
            out["unlinked"] = True
        except (OSError, GateError) as uexc:
            out["errors"].append(f"unlinking it failed: {uexc}")
    if out["replaced"] or out["unlinked"]:
        try:
            os.fsync(dfd)
            out["durable"] = True
        except OSError as exc:
            out["errors"].append(f"directory fsync after the retraction failed: {exc}")
    out["ok"] = (out["replaced"] or out["unlinked"]) and out["durable"]
    return out


def _open_report_dir(parent: pathlib.Path) -> tuple[int, list[str]]:
    """`(dir FD, newly created dirs)` for the report directory, creating missing ancestors durably.

    The deepest existing ancestor is opened as before; each missing component
    is then created relative to its parent FD, re-opened `O_DIRECTORY |
    O_NOFOLLOW` (a symlink swapped in is refused), and both the new directory
    and its parent are fsynced before descending: a crash can never lose a
    newly created ancestor entry (and the report beneath it) after exit 0.
    """
    follow_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    missing: list[str] = []
    base = parent
    while True:
        try:
            dfd = os.open(base, follow_flags)
            break
        except FileNotFoundError:
            if base.name in ("", ".", "..") or base.parent == base:
                raise
            missing.append(base.name)
            base = base.parent
    created: list[str] = []
    try:
        cur = base
        for comp in reversed(missing):
            try:
                os.mkdir(comp, 0o755, dir_fd=dfd)
            except FileExistsError:
                pass  # raced: still re-opened without following symlinks, and fsynced below
            sub = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=dfd)
            try:
                os.fsync(sub)
                os.fsync(dfd)
            except BaseException:
                os.close(sub)
                raise
            os.close(dfd)
            dfd = sub
            cur = cur / comp
            created.append(str(cur))
    except BaseException:
        os.close(dfd)
        raise
    return dfd, created


def write_report(report: dict[str, Any], path: str) -> dict[str, Any]:
    """Atomically publish the report: exclusive temp + fsync, `os.replace`, then fsync the directory.

    All steps are anchored to one open FD of the destination directory
    (missing ancestors are created and fsynced together with their parents,
    `_open_report_dir`), and the whole publication, from staging through any
    retraction, holds an exclusive `flock` on that directory FD: two
    publishers to one destination are serialized, so one can never retract
    the other's report. The commit section (destination `lstat`, final
    pending-signal check, `os.replace`, directory fsync) runs with
    SIGTERM/SIGINT blocked in the kernel and spawns nothing: a signal recorded
    or kernel-pending at the final check is applied to the report, which is
    re-staged (unblocked) and re-checked; one arriving after the check is
    drained and absorbed before unblocking (`absorbed_signals`). If the
    directory fsync fails, the published file is retracted FIRST
    (`_retract_report`, only while the destination is still our committed
    inode), before any diagnostic write, and `ReportPublicationError`
    (carrying the retraction outcome) is raised: the CLI then exits 2, and
    since a failed retraction may leave a stale report visible, consumers
    must require exit code 0 alongside the report.
    """
    dest = pathlib.Path(path)
    name = dest.name
    dfd, created_dirs = _open_report_dir(dest.parent)
    meta: dict[str, Any] = {"committed": False, "absorbed_signals": [], "created_dirs": created_dirs}
    try:
        fcntl.flock(dfd, fcntl.LOCK_EX)
        _check_report_dest(dfd, name, dest)
        fsync_error: OSError | None = None
        committed = (-1, -1)
        while True:
            tmp, staged = _stage_report(dfd, name, _report_payload(report))
            sigs: list[int] = []
            try:
                with _kernel_signals_blocked():
                    _check_report_dest(dfd, name, dest)
                    pending = _take_pending_signal()
                    sigs = ([pending] if pending is not None else []) + _consume_blocked_signals()
                    if not sigs:
                        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
                        meta["committed"] = True
                        committed = staged
                        try:
                            os.fsync(dfd)
                        except OSError as exc:
                            fsync_error = exc
                        meta["absorbed_signals"] = _consume_blocked_signals()
            except BaseException:
                if not meta["committed"]:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp, dir_fd=dfd)
                raise
            if sigs:
                for sig in sigs:
                    apply_interrupt(report, sig, "report publication")
                os.unlink(tmp, dir_fd=dfd)
                continue
            break
        failure: ReportPublicationError | None = None
        if fsync_error is not None:
            # Durability failure handled FIRST: retract before any (fallible) diagnostic write.
            why = f"fsync of {dest.parent} failed after replace: {fsync_error}"
            retraction = _retract_report(dfd, name, report, why, committed)
            meta["retraction"] = retraction
            state = "retracted" if retraction["ok"] else "RETRACTION FAILED (" + "; ".join(retraction["errors"]) + ")"
            failure = ReportPublicationError(f"report {dest} not durable: directory fsync failed: {fsync_error}; {state}",
                                             retraction)
        for sig in meta["absorbed_signals"]:
            log(f"signal {sig} after the report commit: absorbed (report and exit code agree)")
        if failure is not None:
            raise failure from fsync_error
    finally:
        os.close(dfd)
    return meta


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("--bin-dir", help=f"dir with the release {SERVER_BIN} (booted with --fake-runtime)")
    target.add_argument("--kubeconfig", help="kubeconfig of an already running RustKube (single cluster)")
    p.add_argument("--fake-runtime", action="store_true",
                   help="accepted for clarity: --bin-dir always boots the server with --fake-runtime")
    p.add_argument("--storage", choices=("durable", "ephemeral"), default="durable",
                   help="owned server storage (durable = shipped default RaftStore + small WAL)")
    p.add_argument("--node-name", default=DEFAULT_NODE_NAME, help="node name of the owned server")
    p.add_argument("--ksm-bin", help="pre-fetched kube-state-metrics binary (must match the pinned SHA-256)")
    p.add_argument("--cache-dir", help="binary cache (default: $RK_KSM_CACHE_DIR or $XDG_CACHE_HOME/rustkube/...)")
    p.add_argument("--offline", action="store_true", help="never pull from the registry")
    p.add_argument("--work-base", help="parent of the private rk-ksm-* work dir (default: $TMPDIR)")
    p.add_argument("--keep-workdir", action="store_true", help="keep the work dir (logs) after the run")
    p.add_argument("--allow-non-loopback", action="store_true",
                   help="allow a non-loopback API server in --kubeconfig mode (throwaway sandboxes only)")
    p.add_argument("--startup-timeout", type=float, default=300.0,
                   help="server boot / API reachability (durable storage runs a WAL startup probe)")
    p.add_argument("--sync-timeout", type=float, default=90.0)
    p.add_argument("--converge-timeout", type=float, default=90.0)
    p.add_argument("--report-out", help="write the JSON report here")
    return p.parse_args(argv)


def config_from_args(args: argparse.Namespace) -> GateConfig:
    for name in ("startup_timeout", "sync_timeout", "converge_timeout"):
        if not getattr(args, name) > 0:
            raise GateError(f"--{name.replace('_', '-')} must be > 0")
    return GateConfig(
        bin_dir=args.bin_dir,
        kubeconfig=args.kubeconfig,
        ksm_bin=args.ksm_bin,
        cache_dir=args.cache_dir,
        offline=args.offline,
        work_base=args.work_base,
        keep_workdir=args.keep_workdir,
        storage=args.storage,
        node_name=args.node_name,
        allow_non_loopback=args.allow_non_loopback,
        startup_timeout=args.startup_timeout,
        sync_timeout=args.sync_timeout,
        converge_timeout=args.converge_timeout,
    )


def publish_report(report: dict[str, Any], path: str) -> str | None:
    """`write_report`; a failure is returned AND recorded in the in-memory report.

    Sets `publication_error`, and after a failed directory fsync also
    `retraction` (what `_retract_report` did) and `retraction_failed` (a stale
    report may still be visible: only the non-zero exit code is authoritative).
    """
    try:
        write_report(report, path)
    except (GateError, OSError) as exc:
        report["publication_error"] = str(exc)
        retraction = getattr(exc, "retraction", None)
        if retraction is not None:
            report["retraction"] = retraction
            report["retraction_failed"] = not retraction["ok"]
        return str(exc)
    return None


def main(argv: list[str] | None = None, deps: Any = None, *, absorb_late_signals: bool = False) -> int:
    """CLI entry; exit 0 only for a published `pass` / `prep-pass` (consumers MUST check it with the report)."""
    args = parse_args(argv)
    try:
        cfg = config_from_args(args)
    except GateError as exc:
        log(f"error: {exc}")
        return EXIT_ERROR
    publish_errors: list[str] = []

    def publish(rep: dict[str, Any]) -> None:
        if args.report_out:
            err = publish_report(rep, args.report_out)
            if err is not None:
                publish_errors.append(err)

    report = run_gate(cfg, deps, publish=publish, absorb_late_signals=absorb_late_signals)
    if publish_errors:
        log(f"error: publication_error: failed to write report {args.report_out}: {publish_errors[0]}")
        if report.get("retraction_failed"):
            log(f"error: retraction_failed: {args.report_out} may still show a stale report; it is NOT valid: "
                f"exit code {EXIT_ERROR} wins (consumers must require exit code 0 alongside the report)")
        return EXIT_ERROR
    for err in report["errors"]:
        log(f"error: {err}")
    extra = ""
    if report["verdict"] == VERDICT_PREP_PASS:
        missing = ", ".join(report.get("missing_criteria") or [])
        extra = f" (counts_for_gate=false; missing: {missing})"
    if report.get("interrupted"):
        extra += f" (interrupted by {report.get('interrupted_signal')}; counts_for_gate=false)"
    log(f"verdict: {report['verdict'].upper()}{extra} in {report['duration_s']:.1f}s")
    return report_exit_code(report)


if __name__ == "__main__":
    sys.exit(main(absorb_late_signals=True))
