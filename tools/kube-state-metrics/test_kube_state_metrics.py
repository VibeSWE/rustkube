#!/usr/bin/env python3
"""Phase-2 gate `test-kube-state-metrics`: stock kube-state-metrics lists and watches every resource.

Runs the UNMODIFIED upstream kube-state-metrics release pinned in
`versions.json` (multi-arch image index digest -> per-platform manifest ->
layer -> binary SHA-256; every hop is verified) against RustKube with ALL of
its default collectors enabled (no `--resources`, allow/deny lists,
namespace filters or sharding flags; the harness refuses such argv).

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

Teardown always runs in `finally:`: created objects are deleted with UID
preconditions (kubeconfig mode), cordons are undone, KSM and the owned server
are stopped by process group, and the private work dir is removed. A dirty
teardown fails the gate. A JSON report goes to `--report-out`.

Verdicts never rely on Python `assert`, so the gate behaves identically under
`python3 -O` / `-OO`.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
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
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable

HERE = pathlib.Path(__file__).resolve().parent
VERSIONS_PATH = HERE / "versions.json"
NODE_ID = "test-kube-state-metrics"
REPORT_SCHEMA = 1

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_ERROR = 2
EXIT_REFUSED = 3
VERDICT_EXIT = {"pass": EXIT_PASS, "fail": EXIT_FAIL, "error": EXIT_ERROR, "refused": EXIT_REFUSED}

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


def check(condition: bool, message: str) -> None:
    """Runtime verdict that survives `python3 -O` (unlike `assert`)."""
    if not condition:
        raise VerificationError(message)


def log(msg: str) -> None:
    print(f"[{NODE_ID}] {msg}", file=sys.stderr, flush=True)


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


def scan_ksm_log(text: str, limit: int = 20) -> list[str]:
    hits: list[str] = []
    for line in text.splitlines():
        if any(p.search(line) for p in KSM_LOG_ERROR_PATTERNS):
            hits.append(line.strip()[:400])
            if len(hits) >= limit:
                break
    return hits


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

    @property
    def labels(self) -> tuple[tuple[str, str], ...]:
        return object_labels(self.resource, self.name, self.namespace)


def _meta(name: str, namespace: str | None, labels: dict[str, str] | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name, "labels": {"rustkube.io/gate": "ksm", **(labels or {})}}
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
        }
    ]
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
                    "matchConstraints": {"resourceRules": gadget_rules},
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
                "spec": {"policyName": f"{p}-vap", "validationActions": ["Deny"]},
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
                    "matchConstraints": {"resourceRules": gadget_rules},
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
                "spec": {"policyName": f"{p}-map"},
            },
        ),
    ]
    objects: list[SeedObject] = []
    for resource, name, namespaced, body in plan:
        if RESOURCES[resource].namespaced != namespaced:
            raise GateError(f"seed plan scope mismatch for {resource}")
        namespace = ns if namespaced else None
        body = json.loads(json.dumps(body))
        extra_meta = body.pop("metadata", {})
        meta = _meta(name, namespace, extra_meta.get("labels"))
        body["metadata"] = meta
        objects.append(SeedObject(resource, name, namespace, body))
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


def _kc_values(text: str, key: str) -> list[str]:
    pat = re.compile(
        rf"""(?m)^[ \t-]*["']?{re.escape(key)}["']?[ \t]*:[ \t]*["']?([^"'\s,}}]+)["']?"""
    )
    return pat.findall(text)


def _kc_single(text: str, key: str) -> str | None:
    vals = _kc_values(text, key)
    if len(set(vals)) > 1:
        raise GateError(f"kubeconfig has several `{key}` values: pass a single-cluster, single-user kubeconfig")
    return vals[0] if vals else None


def parse_kubeconfig_text(text: str, base_dir: pathlib.Path) -> KubeconfigInfo:
    server = _kc_single(text, "server")
    if not server:
        raise GateError("kubeconfig has no cluster server URL")
    parts = urllib.parse.urlsplit(server)
    if parts.scheme != "https" or not parts.hostname:
        raise GateError(f"kubeconfig server must be an https URL, got {server!r}")
    port = parts.port or 443

    def blob(data_key: str, file_key: str) -> bytes | None:
        data = _kc_single(text, data_key)
        if data:
            try:
                return base64.b64decode(data, validate=True)
            except ValueError as exc:
                raise GateError(f"kubeconfig {data_key} is not base64") from exc
        ref = _kc_single(text, file_key)
        if ref:
            path = pathlib.Path(ref)
            if not path.is_absolute():
                path = base_dir / path
            try:
                return path.read_bytes()
            except OSError as exc:
                raise GateError(f"kubeconfig {file_key} {path}: {exc}") from exc
        return None

    insecure = (_kc_single(text, "insecure-skip-tls-verify") or "false").lower() == "true"
    return KubeconfigInfo(
        server=server,
        host=parts.hostname,
        port=port,
        ca_pem=blob("certificate-authority-data", "certificate-authority"),
        client_cert_pem=blob("client-certificate-data", "client-certificate"),
        client_key_pem=blob("client-key-data", "client-key"),
        token=_kc_single(text, "token"),
        insecure=insecure,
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


def build_ssl_context(info: KubeconfigInfo, tls_dir: pathlib.Path) -> ssl.SSLContext:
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
        tls_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        cert = tls_dir / "client.crt"
        key = tls_dir / "client.key"
        for path, data in ((cert, info.client_cert_pem), (key, info.client_key_pem)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return ctx


class KubeApi:
    """Zero-dependency HTTPS client (mTLS or bearer token)."""

    def __init__(self, host: str, port: int, ctx: ssl.SSLContext, token: str | None = None) -> None:
        self.host = host
        self.port = port
        self.ctx = ctx
        self.token = token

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
            conn.request(method, path, body=payload, headers=headers)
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


def stop_process_group(proc: subprocess.Popen[Any] | None, grace_s: float = 10.0) -> dict[str, Any]:
    """SIGTERM the process group, SIGKILL after `grace_s`; always reaps."""
    if proc is None:
        return {"stopped": True, "note": "never started"}
    out: dict[str, Any] = {"pid": proc.pid}
    if proc.poll() is not None:
        out.update(stopped=True, already_exited=True, returncode=proc.returncode)
        _kill_group_quietly(proc.pid)
        return out
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=grace_s)
        out["signal"] = "SIGTERM"
    except subprocess.TimeoutExpired:
        _kill_group_quietly(proc.pid)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            out.update(stopped=False, signal="SIGKILL", returncode=None)
            return out
        out["signal"] = "SIGKILL"
    _kill_group_quietly(proc.pid)
    out.update(stopped=True, returncode=proc.returncode)
    return out


def _kill_group_quietly(pgid: int) -> None:
    """Reap stragglers left in the group (children of the leader)."""
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def make_workdir(base: str | None) -> pathlib.Path:
    base_dir = pathlib.Path(base or tempfile.gettempdir())
    base_dir.mkdir(parents=True, exist_ok=True)
    path = pathlib.Path(tempfile.mkdtemp(prefix=WORKDIR_PREFIX, dir=str(base_dir)))
    os.chmod(path, 0o700)
    return path


def remove_workdir(path: pathlib.Path | None) -> dict[str, Any]:
    if path is None:
        return {"removed": True, "note": "never created"}
    if not path.name.startswith(WORKDIR_PREFIX):
        return {"removed": False, "error": f"refusing to remove {path}: not a {WORKDIR_PREFIX}* dir"}
    shutil.rmtree(path, ignore_errors=True)
    return {"removed": not path.exists(), "path": str(path)}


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
        with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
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
    layer_tmp = dest.parent / f".layer-{os.getpid()}.tgz"
    bin_tmp = dest.parent / f".{dest.name}-{os.getpid()}.tmp"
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
                with src, open(bin_tmp, "wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)
                found = True
                break
        if not found:
            raise GateError(f"{plat} layer has no {member}")
        got = sha256_file(bin_tmp)
        if got != entry["binary_sha256"]:
            raise GateError(f"{plat} binary sha256 {got} != pinned {entry['binary_sha256']}")
        os.chmod(bin_tmp, 0o755)
        os.replace(bin_tmp, dest)
    finally:
        for tmp in (layer_tmp, bin_tmp):
            try:
                tmp.unlink()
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
) -> tuple[pathlib.Path, dict[str, Any]]:
    pin = versions["kube-state-metrics"]
    entry = pin["platforms"].get(plat) or {}
    want = entry.get("binary_sha256")
    if not want:
        raise GateError(f"no pinned kube-state-metrics {pin['version']} binary for {plat}")
    info = {"version": pin["version"], "platform": plat, "index_digest": pin["index_digest"], "sha256": want}
    if explicit:
        path = pathlib.Path(explicit).resolve()
        if not path.is_file():
            raise GateError(f"--ksm-bin {path} does not exist")
        got = sha256_file(path)
        if got != want:
            raise GateError(f"--ksm-bin {path}: sha256 {got} != pinned stock {pin['version']} {plat} binary {want}")
        return path, {**info, "source": "--ksm-bin", "path": str(path)}
    cached = cache_dir / pin["version"] / plat.replace("/", "-") / pin["binary_member"]
    if cached.is_file():
        if sha256_file(cached) == want:
            return cached, {**info, "source": "cache", "path": str(cached)}
        cached.unlink()
    if offline:
        raise GateError(f"--offline and no verified cached binary at {cached}")
    log(f"pulling stock kube-state-metrics {pin['version']} ({plat}) from {pin['image']}@{pin['index_digest']}")
    oci_fetch_binary(pin, plat, cached, fetcher)
    return cached, {**info, "source": "registry", "path": str(cached)}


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


def start_owned_server(bin_dir: str, workdir: pathlib.Path, node_name: str, storage: str,
                       timeout_s: float) -> OwnedServer:
    server_bin = pathlib.Path(bin_dir).resolve() / SERVER_BIN
    if not server_bin.is_file() or not os.access(server_bin, os.X_OK):
        raise GateError(f"{server_bin} is missing or not executable (build: cargo build --release -p {SERVER_BIN})")
    data_dir = workdir / "server-data"
    kubeconfig = workdir / "admin.kubeconfig"
    log_path = workdir / "server.log"
    api_port, metrics_port = pick_free_ports(2)
    argv = build_server_argv(str(server_bin), str(data_dir), str(kubeconfig), api_port, metrics_port,
                             node_name, storage)
    log(f"starting {SERVER_BIN} (storage={storage}) on 127.0.0.1:{api_port}")
    with open(log_path, "ab") as log_fh:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT,
                                start_new_session=True)
    server = OwnedServer(proc, log_path, kubeconfig, argv)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise VerificationError(
                f"{SERVER_BIN} exited rc={proc.returncode} before writing its kubeconfig:\n{read_tail(log_path, 4096)}"
            )
        try:
            text = kubeconfig.read_text(encoding="utf-8")
        except OSError:
            text = ""
        if "server:" in text and "client-key-data" in text:
            return server
        time.sleep(0.2)
    stop_process_group(proc)
    raise VerificationError(f"{SERVER_BIN} wrote no kubeconfig within {timeout_s:.0f}s:\n{read_tail(log_path, 4096)}")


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
        return self.proc.poll() is None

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
        return read_tail(self.log_path)

    def stop(self) -> dict[str, Any]:
        return stop_process_group(self.proc, grace_s=10.0)


def start_ksm_process(binary: pathlib.Path, kubeconfig: pathlib.Path, workdir: pathlib.Path, label: str,
                      timeout_s: float) -> KsmProcess:
    port, tport = pick_free_ports(2)
    argv = build_ksm_argv(str(binary), str(kubeconfig), port, tport)
    log_path = workdir / f"ksm-{label}.log"
    env = {k: v for k, v in os.environ.items() if k not in ("KUBECONFIG",)}
    with open(log_path, "ab") as log_fh:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT,
                                start_new_session=True, env=env)
    ksm = KsmProcess(label, proc, port, tport, log_path)
    deadline = time.monotonic() + timeout_s
    last = ""
    while time.monotonic() < deadline:
        if not ksm.alive():
            raise VerificationError(
                f"kube-state-metrics ({label}) exited rc={proc.returncode}:\n{read_tail(log_path, 4096)}"
            )
        try:
            ksm.scrape_telemetry()
            ksm.scrape_metrics()
            return ksm
        except (OSError, GateError, http.client.HTTPException) as exc:
            last = str(exc)
        time.sleep(0.2)
    stop_process_group(proc)
    raise VerificationError(f"kube-state-metrics ({label}) never served /metrics and /telemetry: {last}")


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


class RealDeps:
    def __init__(self) -> None:
        self._sleep = time.sleep
        self.fetcher = HttpFetcher()

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            self._sleep(seconds)

    def monotonic(self) -> float:
        return time.monotonic()

    def ensure_ksm_binary(self, cfg: GateConfig, versions: dict[str, Any]) -> tuple[pathlib.Path, dict[str, Any]]:
        cache = pathlib.Path(cfg.cache_dir) if cfg.cache_dir else default_cache_dir()
        return acquire_ksm_binary(versions, host_platform(), explicit=cfg.ksm_bin, cache_dir=cache,
                                  offline=cfg.offline, fetcher=self.fetcher)

    def ksm_self_report(self, binary: pathlib.Path) -> dict[str, Any]:
        def run(args: list[str]) -> str:
            try:
                cp = subprocess.run([str(binary), *args], stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=30, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise GateError(f"cannot run {binary} {' '.join(args)}: {exc}") from exc
            return (cp.stdout + cp.stderr).decode("utf-8", errors="replace")

        return {"version_text": run(["version"]), "help_text": run(["--help"])}

    def make_workdir(self, cfg: GateConfig) -> pathlib.Path:
        return make_workdir(cfg.work_base)

    def remove_workdir(self, path: pathlib.Path | None) -> dict[str, Any]:
        return remove_workdir(path)

    def start_server(self, cfg: GateConfig, workdir: pathlib.Path) -> OwnedServer:
        if not cfg.bin_dir:
            raise GateError("start_server without --bin-dir")
        return start_owned_server(cfg.bin_dir, workdir, cfg.node_name, cfg.storage, cfg.startup_timeout)

    def stop_server(self, server: OwnedServer) -> dict[str, Any]:
        return stop_process_group(server.proc, grace_s=20.0)

    def server_alive(self, server: OwnedServer) -> bool:
        return server.proc.poll() is None

    def server_log(self, server: OwnedServer) -> str:
        return read_tail(server.log_path, 4096)

    def connect(self, kubeconfig: pathlib.Path, workdir: pathlib.Path, cfg: GateConfig) -> KubeApi:
        try:
            text = kubeconfig.read_text(encoding="utf-8")
        except OSError as exc:
            raise GateError(f"cannot read kubeconfig {kubeconfig}: {exc}") from exc
        info = parse_kubeconfig_text(text, kubeconfig.parent)
        if not is_loopback_host(info.host) and not cfg.allow_non_loopback:
            raise TargetRefusedError(
                f"refusing non-loopback API server {info.host!r} (pass --allow-non-loopback for a throwaway sandbox)"
            )
        ctx = build_ssl_context(info, workdir / "tls")
        return KubeApi(info.host, info.port, ctx, info.token)

    def make_csr_pem(self, workdir: pathlib.Path, common_name: str) -> str:
        openssl = shutil.which("openssl")
        if not openssl:
            raise GateError("openssl is required to generate the CertificateSigningRequest seed")
        key = workdir / "csr.key"
        try:
            cp = subprocess.run(
                [openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                 "-keyout", str(key), "-subj", f"/CN={common_name}", "-outform", "PEM"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
            )
        finally:
            try:
                key.unlink()
            except FileNotFoundError:
                pass
        pem = cp.stdout.decode("ascii", errors="replace")
        if cp.returncode != 0 or "BEGIN CERTIFICATE REQUEST" not in pem:
            raise GateError(f"openssl req failed: {cp.stderr.decode(errors='replace')[:300]}")
        return pem

    def start_ksm(self, binary: pathlib.Path, kubeconfig: pathlib.Path, workdir: pathlib.Path, label: str,
                  cfg: GateConfig) -> KsmProcess:
        return start_ksm_process(binary, kubeconfig, workdir, label, cfg.startup_timeout)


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
class RunState:
    workdir: pathlib.Path | None = None
    server: Any = None
    api: Any = None
    ksms: list[Any] = dataclasses.field(default_factory=list)
    created: list[CreatedObject] = dataclasses.field(default_factory=list)
    cordoned_node: str | None = None
    owned: bool = False


def new_report(cfg: GateConfig) -> dict[str, Any]:
    return {
        "node": NODE_ID,
        "schema": REPORT_SCHEMA,
        "verdict": "error",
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


def _expect_probe(expectations: list[Expectation], absent: bool = False) -> Callable[[Any], list[str]]:
    def probe(ksm: Any) -> list[str]:
        expo = _scrape(ksm, "metrics")
        return present_expectations(expo, expectations) if absent else unmet_expectations(expo, expectations)

    return probe


def _sync_probe(expected_types: dict[str, str]) -> Callable[[Any], list[str]]:
    def probe(ksm: Any) -> list[str]:
        return analyze_telemetry(_scrape(ksm, "telemetry"), expected_types)["pending"]

    return probe


def _ok(status: int) -> bool:
    return 200 <= status < 300


def _create(api: Any, state: RunState, obj: SeedObject) -> None:
    status, data = api.request("POST", collection_path(obj.resource, obj.namespace), obj.body)
    if not _ok(status) or not isinstance(data, dict):
        raise VerificationError(f"create {obj.resource}/{obj.name}: HTTP {status}: {api_message(data)}")
    uid = (data.get("metadata") or {}).get("uid")
    if not uid:
        raise VerificationError(f"create {obj.resource}/{obj.name}: response has no metadata.uid")
    state.created.append(CreatedObject(obj.resource, obj.name, obj.namespace, uid))


def _apply_mutation(api: Any, state: RunState, mut: Mutation) -> None:
    if mut.action == "merge-patch":
        status, data = api.request("PATCH", object_path(mut.resource, mut.obj_name, mut.namespace), mut.patch,
                                   content_type="application/merge-patch+json")
        if not _ok(status):
            raise VerificationError(f"{mut.name}: PATCH HTTP {status}: {api_message(data)}")
        if mut.resource == "nodes":
            unschedulable = bool((mut.patch or {}).get("spec", {}).get("unschedulable"))
            state.cordoned_node = mut.obj_name if unschedulable else None
        return
    if mut.action == "approve":
        path = object_path(mut.resource, mut.obj_name, mut.namespace)
        status, obj = api.request("GET", path)
        if not _ok(status) or not isinstance(obj, dict):
            raise VerificationError(f"{mut.name}: GET HTTP {status}: {api_message(obj)}")
        obj.setdefault("status", {})["conditions"] = [
            {"type": "Approved", "status": "True", "reason": "KSMGate", "message": "approved by the ksm gate"}
        ]
        status, data = api.request("PUT", f"{path}/approval", obj)
        if not _ok(status):
            raise VerificationError(f"{mut.name}: PUT /approval HTTP {status}: {api_message(data)}")
        return
    raise GateError(f"unknown mutation action {mut.action!r}")


def _delete(api: Any, state: RunState, obj: SeedObject) -> None:
    rec = next((c for c in state.created if c.resource == obj.resource and c.name == obj.name
                and c.namespace == obj.namespace), None)
    if rec is None:
        raise GateError(f"delete {obj.resource}/{obj.name}: not created by this run")
    status, data = api.request("DELETE", object_path(obj.resource, obj.name, obj.namespace),
                               {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": rec.uid}})
    if not _ok(status):
        raise VerificationError(f"delete {obj.resource}/{obj.name}: HTTP {status}: {api_message(data)}")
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

    with _Phase(report, deps, "kube-state-metrics binary") as ph:
        binary, ksm_info = deps.ensure_ksm_binary(cfg, versions)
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

    state.workdir = deps.make_workdir(cfg)

    with _Phase(report, deps, "target") as ph:
        if cfg.bin_dir:
            state.owned = True
            state.server = deps.start_server(cfg, state.workdir)
            kubeconfig = pathlib.Path(state.server.kubeconfig)
        else:
            kubeconfig = pathlib.Path(cfg.kubeconfig or "")
        state.api = deps.connect(kubeconfig, state.workdir, cfg)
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
    kubeconfig_for_ksm = pathlib.Path(state.server.kubeconfig) if state.owned else pathlib.Path(cfg.kubeconfig or "")

    with _Phase(report, deps, "watch instance: initial sync") as ph:
        ksm_watch = deps.start_ksm(binary, kubeconfig_for_ksm, state.workdir, "watch", cfg)
        state.ksms.append(ksm_watch)
        _poll(deps, cfg, [ksm_watch], "waiting for the initial list+watch of every collector", cfg.sync_timeout,
              _sync_probe(expected_types), expected_types)
        bi = build_info_version(_scrape(ksm_watch, "telemetry"))
        if bi is not None:
            check(bi == pin["version"], f"kube_state_metrics_build_info version {bi!r} != {pin['version']}")
        modes = analyze_telemetry(_scrape(ksm_watch, "telemetry"), expected_types)["sync_mode"]
        ph["detail"] = f"{len(modes)} collectors synced ({', '.join(sorted(set(modes.values())))})"

    with _Phase(report, deps, "seed (create) via watch") as ph:
        for obj in plan:
            _create(api, state, obj)
        _poll(deps, cfg, [ksm_watch], "waiting for created objects in /metrics", cfg.converge_timeout,
              _expect_probe(list(current.values())), expected_types)
        ph["detail"] = f"{len(plan)} objects, {len(current)} family samples"

    with _Phase(report, deps, "mutations via watch") as ph:
        for mut in build_mutations(run, node_name, state.owned):
            entry: dict[str, Any] = {"name": mut.name, "ok": False}
            report["mutations"].append(entry)
            before = None
            if mut.expect_changed:
                before = _snapshot_value(ksm_watch, *mut.expect_changed)
                check(before is not None, f"{mut.name}: no pre-mutation sample of {mut.expect_changed[0]}")
            _apply_mutation(api, state, mut)
            if mut.expect is not None:
                current[mut.expect.key] = mut.expect
                _poll(deps, cfg, [ksm_watch], f"waiting for '{mut.name}'", cfg.converge_timeout,
                      _expect_probe([mut.expect]), expected_types)
                entry["expect"] = mut.expect.describe()
            if mut.expect_changed:
                fam, labels = mut.expect_changed

                def changed(ksm: Any, fam: str = fam, labels: Any = labels, before: Any = before) -> list[str]:
                    now = _snapshot_value(ksm, fam, labels)
                    return [] if now is not None and now != before else [f"{fam} still {before}"]

                _poll(deps, cfg, [ksm_watch], f"waiting for '{mut.name}'", cfg.converge_timeout, changed,
                      expected_types)
                entry["expect"] = f"{fam} changed from {before}"
            entry["ok"] = True
        ph["detail"] = f"{len(report['mutations'])} mutations observed"

    with _Phase(report, deps, "relist instance") as ph:
        ksm_relist = deps.start_ksm(binary, kubeconfig_for_ksm, state.workdir, "relist", cfg)
        state.ksms.append(ksm_relist)
        both = [ksm_watch, ksm_relist]
        _poll(deps, cfg, [ksm_relist], "waiting for the relist instance to sync", cfg.sync_timeout,
              _sync_probe(expected_types), expected_types)
        _poll(deps, cfg, both, "comparing listed objects (mutated values)", cfg.converge_timeout,
              _expect_probe(list(current.values())), expected_types)
        ph["detail"] = f"{len(current)} family samples listed with mutated values"

    with _Phase(report, deps, "delete via watch") as ph:
        deletions = build_deletions(plan)
        gone: list[Expectation] = []
        for obj in deletions:
            _delete(api, state, obj)
            gone += [current.pop(k) for k in list(current) if expectation_of(current[k], obj)]
        _poll(deps, cfg, both, "waiting for deleted objects to leave /metrics", cfg.converge_timeout,
              _expect_probe(gone, absent=True), expected_types)
        _poll(deps, cfg, both, "re-checking surviving objects", cfg.converge_timeout,
              _expect_probe(list(current.values())), expected_types)
        ph["detail"] = f"{len(deletions)} objects deleted, {len(gone)} family samples dropped"

    with _Phase(report, deps, "telemetry and logs") as ph:
        for ksm in both:
            tele = analyze_telemetry(_scrape(ksm, "telemetry"), expected_types)
            report["telemetry"][ksm.label] = tele
            check(not tele["errors"], f"[{ksm.label}] reflector errors: {tele['errors']}")
            check(not tele["pending"], f"[{ksm.label}] collectors without a successful watch: {tele['pending']}")
            findings = scan_ksm_log(ksm.log_text())
            report["log_findings"][ksm.label] = findings
            check(not findings, f"[{ksm.label}] kube-state-metrics logged list/watch failures: {findings[:5]}")
        ph["detail"] = "0 list errors, 0 watch errors across all collectors"


def teardown(cfg: GateConfig, deps: Any, state: RunState) -> dict[str, Any]:
    """Best-effort, ordered teardown; every step is recorded."""
    out: dict[str, Any] = {"ok": True, "steps": []}

    def step(name: str, fn: Callable[[], Any]) -> None:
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

    for ksm in reversed(state.ksms):
        step(f"stop kube-state-metrics ({ksm.label})", ksm.stop)

    server_up = state.server is not None and deps.server_alive(state.server)
    api_usable = state.api is not None and (not state.owned or server_up)

    if state.cordoned_node and api_usable:
        node = state.cordoned_node

        def uncordon() -> dict[str, Any]:
            status, data = state.api.request("PATCH", object_path("nodes", node), {"spec": {"unschedulable": None}},
                                             content_type="application/merge-patch+json")
            return {"ok": _ok(status), "status": status}

        step(f"uncordon node {node}", uncordon)

    if state.created and api_usable and not state.owned:
        # Cluster-scoped objects one by one, then the namespace (cascades).
        for rec in [c for c in reversed(state.created) if c.namespace is None]:
            def delete(rec: CreatedObject = rec) -> dict[str, Any]:
                status, data = state.api.request(
                    "DELETE", object_path(rec.resource, rec.name, rec.namespace),
                    {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": rec.uid}},
                )
                if status == 409:
                    return {"ok": True, "status": status, "note": "UID changed: not ours, left alone"}
                return {"ok": _ok(status) or status == 404, "status": status}

            step(f"delete {rec.resource}/{rec.name}", delete)
    elif state.created and state.owned:
        out["steps"].append({"name": "delete seeded objects", "ok": True,
                             "note": "owned server: objects go away with its data dir"})

    if state.server is not None:
        step(f"stop {SERVER_BIN}", lambda: deps.stop_server(state.server))

    if cfg.keep_workdir and state.workdir is not None:
        out["steps"].append({"name": "keep work dir", "ok": True, "path": str(state.workdir)})
    else:
        step("remove work dir", lambda: deps.remove_workdir(state.workdir))
    return out


def run_gate(cfg: GateConfig, deps: Any = None) -> dict[str, Any]:
    deps = deps or RealDeps()
    report = new_report(cfg)
    state = RunState()
    t0 = deps.monotonic()
    try:
        _run_phases(cfg, deps, report, state)
        report["verdict"] = "pass"
    except TargetRefusedError as exc:
        report["verdict"] = "refused"
        report["errors"].append(str(exc))
    except VerificationError as exc:
        report["verdict"] = "fail"
        report["errors"].append(str(exc))
    except GateError as exc:
        report["verdict"] = "error"
        report["errors"].append(str(exc))
    except Exception as exc:  # noqa: BLE001 - recorded, never swallowed silently
        report["verdict"] = "error"
        report["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        report["teardown"] = teardown(cfg, deps, state)
        if not report["teardown"]["ok"]:
            report["errors"].append("teardown was not clean")
            if report["verdict"] == "pass":
                report["verdict"] = "fail"
        report["duration_s"] = round(deps.monotonic() - t0, 3)
    return report


def write_report(report: dict[str, Any], path: str) -> None:
    dest = pathlib.Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, dest)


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


def main(argv: list[str] | None = None, deps: Any = None) -> int:
    args = parse_args(argv)
    try:
        cfg = config_from_args(args)
    except GateError as exc:
        log(f"error: {exc}")
        return EXIT_ERROR
    report = run_gate(cfg, deps)
    if args.report_out:
        write_report(report, args.report_out)
    for err in report["errors"]:
        log(f"error: {err}")
    log(f"verdict: {report['verdict'].upper()} in {report['duration_s']:.1f}s")
    return VERDICT_EXIT.get(report["verdict"], EXIT_ERROR)


if __name__ == "__main__":
    sys.exit(main())
