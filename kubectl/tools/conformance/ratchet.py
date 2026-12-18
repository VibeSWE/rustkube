#!/usr/bin/env python3
"""Differential & conformance ratchet harness for the independent Rust `kctl` kubectl.

Python 3 standard-library only.

Subcommands:
  run --kctl PATH [--go-kubectl PATH] [--ledger PATH] [--report OUT.json] [--promote]
      Runs the complete offline/stateful differential suite against `kctl` (plus a
      drop-in `kubectl` symlink check) and enforces the monotonic pass-only ledger.
  check --ledger PATH --report REPORT.json
      Pure offline ledger/schema/ratchet verification of a saved JSON report.
  ingest-junit --junit PATH --ledger PATH [--promote]
      Parses upstream Ginkgo/kubernetes JUnit XML and applies the same monotonic
      pass-only ratchet to the conformance ledger.
  live-e2e --kctl PATH --kubeconfig PATH [--namespace-prefix kctl-e2e]
           [--go-kubectl PATH] [--junit-out JUNIT.xml] [--report OUT.json]
      Runs a black-box live-cluster E2E suite in isolated temporary namespaces
      over both default protobuf negotiation and JSON, optionally cross-checks
      live state with upstream Go kubectl, and writes JUnit XML + JSON reports.

Ledger schema v1:
  schema_version = 1
  kubernetes_version = "v1.37.2"
  kustomize_version = "v5.8.1"
  [[tests]]
  id = "..."
  status = "pass" | "pending"
  track = "..."

A test marked `status = "pass"` that fails or is missing from a report is a
regression and makes the process exit non-zero.  `--promote` only ever moves
`pending` entries to `pass` and writes the ledger deterministically.
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as _datetime
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = 1
LEDGER_STATUSES = {"pass", "pending"}
REPORT_STATUSES = {"pass", "fail", "skipped", "pending"}
KUBERNETES_VERSION = "v1.37.2"
KUSTOMIZE_VERSION = "v5.8.1"

HERE = Path(__file__).resolve().parent
KUBECTL_ROOT = HERE.parents[1]
REPO_ROOT = HERE.parents[2]
DEFAULT_LEDGER = HERE / "ledger.toml"
DEFAULT_KCTL = KUBECTL_ROOT / "target" / "forge" / "release" / "kctl"
DEFAULT_GO_KUBECTL = "/usr/local/bin/kubectl"
GOLDEN_ROOT = KUBECTL_ROOT / "tests" / "golden"

KUSTOMIZE_CASES = [
    ("01-basic-resources", "kustomize/01-basic-resources/input", True, "kustomize/01-basic-resources/expected.yaml"),
    ("02-overlays-transform", "kustomize/02-overlays-transform/input/overlays/prod", True, "kustomize/02-overlays-transform/expected.yaml"),
    ("03-generators-hash", "kustomize/03-generators-hash/input/overlays/prod", True, "kustomize/03-generators-hash/expected.yaml"),
    ("04-patches-smp-json6902", "kustomize/04-patches-smp-json6902/input", True, "kustomize/04-patches-smp-json6902/expected.yaml"),
    ("05-components-replacements", "kustomize/05-components-replacements/input", True, "kustomize/05-components-replacements/expected.yaml"),
    ("06-negative-traversal", "kustomize/06-negative-traversal/input", False, "kustomize/06-negative-traversal/expected_error.json"),
    ("07-negative-cycle", "kustomize/07-negative-cycle/input", False, "kustomize/07-negative-cycle/expected_error.json"),
]

LEDGER_TRACKS = {
    "kustomize": "differential-kustomize",
    "cli": "differential-cli",
    "e2e": "e2e-apiserver",
}


class ConformanceError(Exception):
    """Raised for harness/schema/CLI errors."""


class TestFailure(AssertionError):
    """Raised when an individual conformance test assertion fails."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _cap(value: str, limit: int = 4000) -> str:
    return value if len(value) <= limit else value[:limit] + "\n...[truncated]"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise TestFailure(message)


def _toml_quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_value(value: Any) -> str:
    if isinstance(value, str):
        return _toml_quote(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        inner = ", ".join(f"{_toml_key(str(k))} = {_toml_value(v)}" for k, v in value.items())
        return "{ " + inner + " }"
    raise ConformanceError(f"unsupported TOML value type: {type(value).__name__}")


def _toml_key(key: str) -> str:
    if key and all(ch.isalnum() or ch in "_-" for ch in key):
        return key
    return _toml_quote(key)


# ---------------------------------------------------------------------------
# Ledger model, validation, deterministic serialization, ratchet evaluation
# ---------------------------------------------------------------------------


def load_ledger(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConformanceError(f"cannot read ledger {path}: {exc}") from exc
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConformanceError(f"invalid TOML in ledger {path}: {exc}") from exc
    validate_ledger(data, str(path))
    return data


def validate_ledger(data: Any, label: str) -> None:
    if not isinstance(data, dict):
        raise ConformanceError(f"{label}: top-level TOML value must be a table")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ConformanceError(
            f"{label}: schema_version must be {SCHEMA_VERSION}, got {data.get('schema_version')!r}"
        )
    for pin in ("kubernetes_version", "kustomize_version"):
        if pin in data and (not isinstance(data[pin], str) or not data[pin].strip()):
            raise ConformanceError(f"{label}: {pin} must be a non-empty string")
    tests = data.get("tests")
    if not isinstance(tests, list):
        raise ConformanceError(f"{label}: missing [[tests]] array")
    seen: set[str] = set()
    for index, entry in enumerate(tests):
        if not isinstance(entry, dict):
            raise ConformanceError(f"{label}: tests[{index}] must be a table")
        test_id = entry.get("id")
        if not isinstance(test_id, str) or not test_id.strip():
            raise ConformanceError(f"{label}: tests[{index}] is missing a non-empty string id")
        if test_id in seen:
            raise ConformanceError(f"{label}: duplicate test id {test_id!r}")
        seen.add(test_id)
        status = entry.get("status")
        if status not in LEDGER_STATUSES:
            raise ConformanceError(
                f"{label}: test {test_id!r} has invalid status {status!r}; "
                f"expected one of {sorted(LEDGER_STATUSES)}"
            )


def serialize_ledger(data: dict[str, Any]) -> str:
    """Serialize a validated ledger deterministically (stable comments + field order)."""
    lines = [
        "# kctl differential & conformance ratchet ledger (gate-upstream-e2e)",
        "# Schema v1 monotonic pass-only ratchet: once a test has status = \"pass\",",
        "# any failing, skipped, or missing result is a regression (non-zero exit).",
        "# Update only with: ratchet.py run --promote or ratchet.py ingest-junit --promote",
        f"schema_version = {SCHEMA_VERSION}",
    ]
    # Stable top-level scalar keys first, then any remaining non-table keys.
    preferred = ["kubernetes_version", "kustomize_version"]
    emitted = {"schema_version", "tests"}
    for key in preferred:
        if key in data:
            lines.append(f"{_toml_key(key)} = {_toml_value(data[key])}")
            emitted.add(key)
    for key in data:
        if key in emitted or key == "tests":
            continue
        value = data[key]
        if isinstance(value, (dict, list)) and not isinstance(value, list):
            continue
        lines.append(f"{_toml_key(key)} = {_toml_value(value)}")
        emitted.add(key)
    lines.append("")
    for entry in data["tests"]:
        lines.append("[[tests]]")
        # Preserve id, status ordering then any extra fields in original order.
        ordered_keys: list[str] = []
        for key in ("id", "status"):
            if key in entry:
                ordered_keys.append(key)
        for key in entry:
            if key not in ordered_keys:
                ordered_keys.append(key)
        for key in ordered_keys:
            lines.append(f"{_toml_key(key)} = {_toml_value(entry[key])}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def write_ledger(path: Path, data: dict[str, Any]) -> None:
    validate_ledger(data, str(path))
    text = serialize_ledger(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def make_ledger(tests: list[tuple[str, str]], *, kubernetes_version: str = KUBERNETES_VERSION,
                kustomize_version: str = KUSTOMIZE_VERSION) -> dict[str, Any]:
    entries = []
    for test_id, track_key in tests:
        entries.append({
            "id": test_id,
            "status": "pending",
            "track": LEDGER_TRACKS.get(track_key, track_key),
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "kubernetes_version": kubernetes_version,
        "kustomize_version": kustomize_version,
        "tests": entries,
    }


def validate_report(report: Any, label: str) -> None:
    if not isinstance(report, dict):
        raise ConformanceError(f"{label}: report top-level value must be an object")
    if report.get("schema_version") != SCHEMA_VERSION:
        raise ConformanceError(
            f"{label}: report schema_version must be {SCHEMA_VERSION}, got "
            f"{report.get('schema_version')!r}"
        )
    tests = report.get("tests")
    if not isinstance(tests, list):
        raise ConformanceError(f"{label}: report is missing tests array")
    seen: set[str] = set()
    for index, entry in enumerate(tests):
        if not isinstance(entry, dict):
            raise ConformanceError(f"{label}: tests[{index}] must be an object")
        test_id = entry.get("id")
        if not isinstance(test_id, str) or not test_id.strip():
            raise ConformanceError(f"{label}: tests[{index}] is missing id")
        if test_id in seen:
            raise ConformanceError(f"{label}: duplicate report test id {test_id!r}")
        seen.add(test_id)
        status = entry.get("status")
        if status not in REPORT_STATUSES:
            raise ConformanceError(
                f"{label}: test {test_id!r} has invalid report status {status!r}; "
                f"expected one of {sorted(REPORT_STATUSES)}"
            )


def summarize_report(tests: list[dict[str, Any]]) -> dict[str, int]:
    summary = {"total": len(tests), "pass": 0, "fail": 0, "skipped": 0, "pending": 0}
    for entry in tests:
        status = entry.get("status", "pending")
        if status in summary:
            summary[status] += 1
    return summary


def evaluate_ratchet(ledger: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """Compare a report against the ledger's monotonic pass-only baseline."""
    report_by_id = {entry["id"]: entry for entry in report["tests"]}
    regressions: list[dict[str, str]] = []
    newly_passing: list[str] = []
    tested = 0
    passed = 0
    for entry in ledger["tests"]:
        test_id = entry["id"]
        result = report_by_id.get(test_id)
        if result is not None:
            tested += 1
            if result.get("status") == "pass":
                passed += 1
        if entry["status"] == "pass":
            if result is None:
                regressions.append({
                    "id": test_id,
                    "reason": "missing from report (ledger status=pass)",
                })
            elif result.get("status") != "pass":
                detail = result.get("message") or ""
                reason = f"ledger status=pass but report status={result.get('status')}"
                if detail:
                    reason += f": {detail.splitlines()[0][:300]}"
                regressions.append({"id": test_id, "reason": reason})
        elif entry["status"] == "pending" and result is not None and result.get("status") == "pass":
            newly_passing.append(test_id)
    return {
        "regressions": regressions,
        "newly_passing": sorted(newly_passing),
        "ledger_tests": len(ledger["tests"]),
        "ledger_passed_tests": passed,
        "ledger_tested_tests": tested,
    }


def promote_ledger(ledger: dict[str, Any], newly_passing: list[str]) -> int:
    promote_set = set(newly_passing)
    flipped = 0
    for entry in ledger["tests"]:
        if entry["id"] in promote_set and entry["status"] == "pending":
            entry["status"] = "pass"
            flipped += 1
    return flipped


def print_evaluation(evaluation: dict[str, Any], report: dict[str, Any], *, prefix: str = "conformance") -> None:
    summary = report.get("summary") or summarize_report(report["tests"])
    print(
        f"{prefix}: report {summary.get('pass', 0)} pass / {summary.get('fail', 0)} fail / "
        f"{summary.get('skipped', 0)} skipped / {summary.get('total', len(report['tests']))} total; "
        f"ledger {evaluation['ledger_passed_tests']}/{evaluation['ledger_tests']} passing tests covered"
    )
    print(
        f"{prefix}: pending -> pass candidates: {len(evaluation['newly_passing'])}"
        + (f" ({', '.join(evaluation['newly_passing'])})" if evaluation["newly_passing"] else "")
    )
    regressions = evaluation["regressions"]
    if regressions:
        print(f"{prefix}: REGRESSION REPORT ({len(regressions)} regression(s)):", file=sys.stderr)
        for item in regressions:
            print(f"  REGRESSION {item['id']}: {item['reason']}", file=sys.stderr)
    else:
        print(f"{prefix}: OK: 0 pass regressions")


def failure_report(report: dict[str, Any]) -> list[str]:
    return [entry["id"] for entry in report["tests"] if entry.get("status") != "pass"]


# ---------------------------------------------------------------------------
# Pure-Python stateful mock Kubernetes API server
# ---------------------------------------------------------------------------

CORE_API_RESOURCES = {
    "kind": "APIResourceList",
    "apiVersion": "v1",
    "groupVersion": "v1",
    "resources": [
        {"name": "namespaces", "singularName": "namespace", "namespaced": False,
         "kind": "Namespace", "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
         "shortNames": ["ns"]},
        {"name": "pods", "singularName": "pod", "namespaced": True,
         "kind": "Pod", "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
         "shortNames": ["po"], "categories": ["all"]},
        {"name": "configmaps", "singularName": "configmap", "namespaced": True,
         "kind": "ConfigMap", "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
         "shortNames": ["cm"]},
        {"name": "secrets", "singularName": "secret", "namespaced": True,
         "kind": "Secret", "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"]},
        {"name": "services", "singularName": "service", "namespaced": True,
         "kind": "Service", "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
         "shortNames": ["svc"], "categories": ["all"]},
        {"name": "serviceaccounts", "singularName": "serviceaccount", "namespaced": True,
         "kind": "ServiceAccount", "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
         "shortNames": ["sa"]},
    ],
}

APPS_API_RESOURCES = {
    "kind": "APIResourceList",
    "apiVersion": "v1",
    "groupVersion": "apps/v1",
    "resources": [
        {"name": "deployments", "singularName": "deployment", "namespaced": True,
         "kind": "Deployment", "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
         "shortNames": ["deploy"], "categories": ["all"]},
    ],
}

AUTHORIZATION_API_RESOURCES = {
    "kind": "APIResourceList",
    "apiVersion": "v1",
    "groupVersion": "authorization.k8s.io/v1",
    "resources": [
        {"name": "localsubjectaccessreviews", "singularName": "localsubjectaccessreview",
         "namespaced": True, "kind": "LocalSubjectAccessReview",
         "verbs": ["create"]},
        {"name": "selfsubjectaccessreviews", "singularName": "selfsubjectaccessreview",
         "namespaced": False, "kind": "SelfSubjectAccessReview",
         "verbs": ["create"]},
        {"name": "selfsubjectrulesreviews", "singularName": "selfsubjectrulesreview",
         "namespaced": False, "kind": "SelfSubjectRulesReview",
         "verbs": ["create"]},
        {"name": "subjectaccessreviews", "singularName": "subjectaccessreview",
         "namespaced": False, "kind": "SubjectAccessReview",
         "verbs": ["create"]},
    ],
}

METRICS_API_RESOURCES = {
    "kind": "APIResourceList",
    "apiVersion": "v1",
    "groupVersion": "metrics.k8s.io/v1beta1",
    "resources": [
        {"name": "nodes", "singularName": "", "namespaced": False, "kind": "NodeMetrics",
         "verbs": ["get", "list"]},
        {"name": "pods", "singularName": "", "namespaced": True, "kind": "PodMetrics",
         "verbs": ["get", "list"]},
    ],
}

API_VERSIONS_JSON = {
    "kind": "APIVersions",
    "versions": ["v1"],
    "serverAddressByClientCIDRs": [],
}

API_GROUPS_JSON = {
    "kind": "APIGroupList",
    "apiVersion": "v1",
    "groups": [
        {
            "name": "apps",
            "versions": [{"groupVersion": "apps/v1", "version": "v1"}],
            "preferredVersion": {"groupVersion": "apps/v1", "version": "v1"},
        },
        {
            "name": "authorization.k8s.io",
            "versions": [{"groupVersion": "authorization.k8s.io/v1", "version": "v1"}],
            "preferredVersion": {"groupVersion": "authorization.k8s.io/v1", "version": "v1"},
        },
        {
            "name": "metrics.k8s.io",
            "versions": [{"groupVersion": "metrics.k8s.io/v1beta1", "version": "v1beta1"}],
            "preferredVersion": {"groupVersion": "metrics.k8s.io/v1beta1", "version": "v1beta1"},
        },
    ],
}

VERSION_JSON = {
    "major": "1",
    "minor": "37",
    "gitVersion": KUBERNETES_VERSION,
    "gitCommit": "conformance-mock",
    "gitTreeState": "clean",
    "buildDate": "2026-01-01T00:00:00Z",
    "goVersion": "go1.24.0",
    "compiler": "gc",
    "platform": "linux/amd64",
}


def _status_body(code: int, reason: str, message: str) -> dict[str, Any]:
    return {
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": message,
        "reason": reason,
        "code": code,
    }


def _parse_resource_route(path: str) -> dict[str, Any] | None:
    parts = [urllib.parse.unquote(part) for part in path.strip("/").split("/") if part]
    if not parts:
        return None
    if parts[0] == "api":
        if len(parts) < 2:
            return None
        group, version, rest = "", parts[1], parts[2:]
    elif parts[0] == "apis":
        if len(parts) < 3:
            return None
        group, version, rest = parts[1], parts[2], parts[3:]
    else:
        return None
    if not rest:
        return None
    if rest[0] == "namespaces" and len(rest) >= 3:
        namespace: str | None = rest[1]
        resource = rest[2]
        tail = rest[3:]
    else:
        namespace = None
        resource = rest[0]
        tail = rest[1:]
    name = tail[0] if tail else None
    subresource = tail[1] if len(tail) > 1 else None
    return {
        "group": group,
        "version": version,
        "resource": resource,
        "namespace": namespace,
        "name": name,
        "subresource": subresource,
    }


KIND_BY_RESOURCE = {
    "namespaces": "Namespace",
    "pods": "Pod",
    "configmaps": "ConfigMap",
    "secrets": "Secret",
    "services": "Service",
    "serviceaccounts": "ServiceAccount",
    "deployments": "Deployment",
    "subjectaccessreviews": "SubjectAccessReview",
    "selfsubjectaccessreviews": "SelfSubjectAccessReview",
    "selfsubjectrulesreviews": "SelfSubjectRulesReview",
    "localsubjectaccessreviews": "LocalSubjectAccessReview",
}

SINGULAR_BY_RESOURCE = {
    "namespaces": "namespaces",
    "pods": "pods",
    "configmaps": "configmaps",
    "secrets": "secrets",
    "services": "services",
    "serviceaccounts": "serviceaccounts",
    "deployments": "deployments",
}


def _generic_merge_patch(base: Any, patch: Any) -> Any:
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    if not isinstance(base, dict):
        base = {}
    result = copy.deepcopy(base)
    for key, value in patch.items():
        if value is None:
            result.pop(key, None)
        elif isinstance(value, dict):
            result[key] = _generic_merge_patch(result.get(key, {}), value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _strategic_merge_patch(base: Any, patch: Any) -> Any:
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    if not isinstance(base, dict):
        base = {}
    result = copy.deepcopy(base)
    for key, value in patch.items():
        if value is None:
            result.pop(key, None)
        elif isinstance(value, dict):
            result[key] = _strategic_merge_patch(result.get(key, {}), value)
        elif isinstance(value, list):
            existing = result.get(key)
            if (
                isinstance(existing, list)
                and all(isinstance(item, dict) and "name" in item for item in existing)
                and all(isinstance(item, dict) and "name" in item for item in value)
            ):
                merged: list[Any] = copy.deepcopy(existing)
                index_by_name = {
                    item.get("name"): idx for idx, item in enumerate(merged)
                    if isinstance(item, dict)
                }
                for patch_item in value:
                    name = patch_item.get("name")
                    if name in index_by_name:
                        merged[index_by_name[name]] = _strategic_merge_patch(
                            merged[index_by_name[name]], patch_item
                        )
                    else:
                        index_by_name[name] = len(merged)
                        merged.append(copy.deepcopy(patch_item))
                result[key] = merged
            else:
                result[key] = copy.deepcopy(value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _json_pointer_tokens(pointer: str) -> list[str]:
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise ConformanceError(f"invalid JSON patch path {pointer!r}")
    return [part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/")]


def _apply_json_patch(base: Any, patch: Any) -> Any:
    if not isinstance(patch, list):
        raise ConformanceError("JSON patch body must be an array")
    document = copy.deepcopy(base)
    for operation in patch:
        if not isinstance(operation, dict):
            raise ConformanceError("JSON patch operation must be an object")
        op = operation.get("op")
        path = operation.get("path", "")
        tokens = _json_pointer_tokens(str(path))
        if op == "test":
            current = _json_pointer_get(document, tokens)
            if current != operation.get("value"):
                raise ConformanceError(f"JSON patch test failed at {path}")
            continue
        if op in ("add", "replace"):
            value = copy.deepcopy(operation.get("value"))
            if not tokens:
                document = value
                continue
            parent = _json_pointer_get(document, tokens[:-1])
            key = tokens[-1]
            if isinstance(parent, dict):
                parent[key] = value
            elif isinstance(parent, list):
                if key == "-":
                    parent.append(value)
                else:
                    idx = int(key)
                    if op == "add":
                        parent.insert(idx, value)
                    else:
                        parent[idx] = value
            else:
                raise ConformanceError(f"cannot {op} JSON patch path {path}")
            continue
        if op == "remove":
            if not tokens:
                raise ConformanceError("cannot remove JSON document root")
            parent = _json_pointer_get(document, tokens[:-1])
            key = tokens[-1]
            if isinstance(parent, dict):
                if key not in parent:
                    raise ConformanceError(f"JSON patch remove missing key {path}")
                del parent[key]
            elif isinstance(parent, list):
                parent.pop(int(key))
            else:
                raise ConformanceError(f"cannot remove JSON patch path {path}")
            continue
        raise ConformanceError(f"unsupported JSON patch op {op!r}")
    return document


def _json_pointer_get(document: Any, tokens: list[str]) -> Any:
    current = document
    for token in tokens:
        if isinstance(current, dict):
            if token not in current:
                raise ConformanceError(f"JSON patch path segment {token!r} not found")
            current = current[token]
        elif isinstance(current, list):
            current = current[int(token)]
        else:
            raise ConformanceError(f"JSON patch path segment {token!r} not traversable")
    return current


def _labels_match(obj: dict[str, Any], selector: str) -> bool:
    if not selector:
        return True
    labels = ((obj.get("metadata") or {}).get("labels") or {})
    for term in selector.split(","):
        term = term.strip()
        if not term:
            continue
        if "!=" in term:
            key, value = term.split("!=", 1)
            if str(labels.get(key.strip())) == value.strip():
                return False
        else:
            key, sep, value = term.partition("=")
            if sep:
                if str(labels.get(key.strip())) != value.strip():
                    return False
            elif key.strip() not in labels:
                return False
    return True


def _field_path(obj: dict[str, Any], path: str) -> Any:
    current: Any = obj
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _fields_match(obj: dict[str, Any], selector: str) -> bool:
    if not selector:
        return True
    for term in selector.split(","):
        term = term.strip()
        if not term:
            continue
        key, sep, value = term.partition("=")
        if not sep:
            continue
        actual = _field_path(obj, key.strip())
        if str(actual) != value.strip():
            return False
    return True


def _pod_ready(obj: dict[str, Any]) -> bool:
    status = obj.get("status") or {}
    for condition in status.get("conditions") or []:
        if (
            isinstance(condition, dict)
            and condition.get("type") == "Ready"
            and condition.get("status") == "True"
        ):
            return True
    return False


def _table_response(resource: str, objects: list[dict[str, Any]]) -> dict[str, Any]:
    def column(name: str, fmt: str = "", priority: int = 0) -> dict[str, Any]:
        return {
            "name": name,
            "type": "string",
            "format": fmt,
            "description": "",
            "priority": priority,
        }

    if resource == "pods":
        columns = [
            column("Name", "name", 0),
            column("Ready", "", 0),
            column("Status", "", 0),
            column("Restarts", "", 0),
            column("Age", "", 0),
            column("Node", "", 1),
        ]
    elif resource == "deployments":
        columns = [
            column("Name", "name", 0),
            column("Ready", "", 0),
            column("Up-to-date", "", 0),
            column("Available", "", 0),
            column("Age", "", 0),
        ]
    elif resource in ("configmaps", "secrets"):
        columns = [column("Name", "name", 0), column("Data", "", 0), column("Age", "", 0)]
    else:
        columns = [column("Name", "name", 0), column("Age", "", 0)]

    rows = []
    for obj in objects:
        meta = obj.get("metadata") or {}
        name = str(meta.get("name", ""))
        status = obj.get("status") or {}
        if resource == "pods":
            ready = "1/1" if _pod_ready(obj) else "0/1"
            phase = status.get("phase") or "Pending"
            restarts = sum(
                int(item.get("restartCount", 0) or 0)
                for item in status.get("containerStatuses") or []
                if isinstance(item, dict)
            )
            node = (obj.get("spec") or {}).get("nodeName") or "<none>"
            cells = [name, ready, str(phase), str(restarts), "1m", str(node)]
        elif resource == "deployments":
            desired = (obj.get("spec") or {}).get("replicas", 1)
            ready_replicas = status.get("readyReplicas", 0)
            cells = [name, f"{ready_replicas}/{desired}", str(desired), str(ready_replicas), "1m"]
        elif resource in ("configmaps", "secrets"):
            cells = [name, str(len(obj.get("data") or {})), "1m"]
        elif resource == "namespaces":
            cells = [name, "Active", "1m"]
        else:
            cells = [name, "1m"]
        rows.append({"cells": [str(cell) for cell in cells], "object": copy.deepcopy(obj)})
    return {
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "metadata": {"resourceVersion": "1"},
        "columnDefinitions": columns,
        "rows": rows,
    }


class MockState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.store: dict[tuple[str, str, str, str | None, str], dict[str, Any]] = {}
        self.resource_version = 1
        self.requests: list[tuple[str, str]] = []
        self.request_headers: list[tuple[str, str, str]] = []

    def _next_rv(self) -> str:
        self.resource_version += 1
        return str(self.resource_version)

    def seed(self, api_version: str, kind: str, resource: str, namespace: str | None,
             name: str, obj: dict[str, Any]) -> None:
        if "/" in api_version:
            group, version = api_version.split("/", 1)
        else:
            group, version = "", api_version
        with self.lock:
            rv = self._next_rv()
            doc = copy.deepcopy(obj)
            doc["apiVersion"] = api_version
            doc["kind"] = kind
            meta = doc.setdefault("metadata", {})
            meta["name"] = name
            if namespace is not None:
                meta["namespace"] = namespace
            elif "namespace" in meta:
                meta.pop("namespace", None)
            meta.setdefault("uid", f"uid-{rv}")
            meta.setdefault("creationTimestamp", "2026-01-01T00:00:00Z")
            meta["resourceVersion"] = rv
            self.store[(group, version, resource, namespace, name)] = doc

    def get(self, key: tuple[str, str, str, str | None, str]) -> dict[str, Any] | None:
        obj = self.store.get(key)
        return copy.deepcopy(obj) if obj is not None else None

    def put(self, key: tuple[str, str, str, str | None, str], obj: dict[str, Any]) -> None:
        self.store[key] = copy.deepcopy(obj)

    def matching(self, group: str, version: str, resource: str,
                 namespace: str | None) -> list[dict[str, Any]]:
        items = [
            copy.deepcopy(value)
            for key, value in self.store.items()
            if key[0] == group
            and key[1] == version
            and key[2] == resource
            and (namespace is None or key[3] == namespace)
        ]
        items.sort(key=lambda obj: str((obj.get("metadata") or {}).get("name", "")))
        return items


class MockServer:
    def __init__(self) -> None:
        self.state = MockState()
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.port: int | None = None

    @property
    def base_url(self) -> str:
        if self.port is None:
            raise ConformanceError("mock server has not been started")
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        app = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
                return

            def _read_body(self) -> bytes:
                transfer_encoding = (self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in transfer_encoding:
                    chunks: list[bytes] = []
                    while True:
                        line = self.rfile.readline().strip()
                        if not line:
                            break
                        size_text = line.split(b";", 1)[0].strip()
                        try:
                            size = int(size_text, 16)
                        except ValueError:
                            break
                        if size == 0:
                            # consume trailing CRLF / trailers
                            self.rfile.readline()
                            break
                        chunks.append(self.rfile.read(size))
                        self.rfile.read(2)
                    return b"".join(chunks)
                length_header = self.headers.get("Content-Length")
                try:
                    length = int(length_header) if length_header else 0
                except ValueError:
                    length = 0
                return self.rfile.read(length) if length > 0 else b""

            def _dispatch(self, method: str) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                body = self._read_body()
                try:
                    status, content_type, payload = app.handle_request(
                        method,
                        parsed.path,
                        query,
                        dict(self.headers),
                        body,
                    )
                except Exception as exc:  # pragma: no cover - defensive boundary
                    payload_obj = _status_body(500, "InternalError", f"mock apiserver error: {exc}")
                    status, content_type, payload = 500, "application/json", json.dumps(payload_obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if method != "HEAD":
                    try:
                        self.wfile.write(payload)
                    except BrokenPipeError:
                        pass

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch("GET")

            def do_HEAD(self) -> None:  # noqa: N802
                self._dispatch("HEAD")

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch("POST")

            def do_PUT(self) -> None:  # noqa: N802
                self._dispatch("PUT")

            def do_PATCH(self) -> None:  # noqa: N802
                self._dispatch("PATCH")

            def do_DELETE(self) -> None:  # noqa: N802
                self._dispatch("DELETE")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = int(self.httpd.server_address[1])
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="mock-k8s-apiserver", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None

    # -- request dispatch -------------------------------------------------

    def _json_response(self, payload: Any, status: int = 200,
                       content_type: str = "application/json") -> tuple[int, str, bytes]:
        return status, content_type, json.dumps(payload, separators=(",", ":")).encode("utf-8")

    def _error(self, status: int, reason: str, message: str) -> tuple[int, str, bytes]:
        return self._json_response(_status_body(status, reason, message), status=status)

    def handle_request(self, method: str, path: str, query: dict[str, list[str]],
                       headers: dict[str, str], body: bytes) -> tuple[int, str, bytes]:
        lower_headers = {key.lower(): value for key, value in headers.items()}
        if method == "GET":
            with self.state.lock:
                self.state.requests.append((method, path))
        else:
            with self.state.lock:
                self.state.requests.append((method, path))
        with self.state.lock:
            self.state.request_headers.append(
                (method, path, lower_headers.get("accept", ""))
            )
        normalized_path = path.rstrip("/") or "/"
        if method in ("GET", "HEAD"):
            discovery = self._discovery(normalized_path)
            if discovery is not None:
                return self._json_response(discovery)
            if normalized_path == "/version":
                return self._json_response(VERSION_JSON)
            if normalized_path.startswith("/openapi"):
                return self._error(404, "NotFound", "openapi not served by conformance mock")
        route = _parse_resource_route(normalized_path)
        if route is None:
            return self._error(404, "NotFound", f"no route for {path}")
        group = route["group"]
        if group == "authorization.k8s.io":
            if method == "POST" and route["resource"].endswith("reviews"):
                return self._handle_authorization(route, body)
            if method == "GET" and route["name"] is None:
                return self._json_response({"apiVersion": "authorization.k8s.io/v1", "kind": "List", "items": []})
            return self._error(404, "NotFound", f"{path} not found")
        if group == "metrics.k8s.io":
            return self._handle_metrics(method, route)
        return self._handle_resource(method, route, query, lower_headers, body)

    def _discovery(self, path: str) -> dict[str, Any] | None:
        if path == "/api":
            return API_VERSIONS_JSON
        if path == "/apis":
            return API_GROUPS_JSON
        if path == "/api/v1":
            return CORE_API_RESOURCES
        if path == "/apis/apps/v1":
            return APPS_API_RESOURCES
        if path == "/apis/authorization.k8s.io/v1":
            return AUTHORIZATION_API_RESOURCES
        if path == "/apis/metrics.k8s.io/v1beta1":
            return METRICS_API_RESOURCES
        return None

    def _handle_authorization(self, route: dict[str, Any], body: bytes) -> tuple[int, str, bytes]:
        doc = self._parse_json_body(body)
        if not isinstance(doc, dict):
            doc = {}
        resource = route["resource"]
        kind = KIND_BY_RESOURCE.get(resource, "SubjectAccessReview")
        doc["apiVersion"] = "authorization.k8s.io/v1"
        doc["kind"] = kind
        doc.setdefault("metadata", {})
        if resource == "selfsubjectrulesreviews":
            doc["status"] = {"resourceRules": [], "nonResourceRules": [], "incomplete": False}
        else:
            doc["status"] = {"allowed": True, "reason": "allowed by conformance mock"}
        return self._json_response(doc, status=201)

    def _handle_metrics(self, method: str, route: dict[str, Any]) -> tuple[int, str, bytes]:
        resource = route["resource"]
        if method != "GET":
            return self._error(405, "MethodNotAllowed", "metrics mock is read-only")
        if resource == "pods":
            with self.state.lock:
                pods = self.state.matching("", "v1", "pods", route["namespace"])
            if route["name"] is not None:
                pods = [p for p in pods if (p.get("metadata") or {}).get("name") == route["name"]]
                if not pods:
                    return self._error(404, "NotFound", f"pod metrics {route['name']} not found")
                item = {
                    "apiVersion": "metrics.k8s.io/v1beta1",
                    "kind": "PodMetrics",
                    "metadata": {
                        "name": route["name"],
                        "namespace": route["namespace"] or "default",
                    },
                    "timestamp": "2026-01-01T00:00:00Z",
                    "window": "1m",
                    "containers": [{"name": "web", "usage": {"cpu": "1m", "memory": "8Mi"}}],
                }
                return self._json_response(item)
            items = [
                {
                    "apiVersion": "metrics.k8s.io/v1beta1",
                    "kind": "PodMetrics",
                    "metadata": {
                        "name": (pod.get("metadata") or {}).get("name", ""),
                        "namespace": (pod.get("metadata") or {}).get("namespace", route["namespace"] or "default"),
                    },
                    "timestamp": "2026-01-01T00:00:00Z",
                    "window": "1m",
                    "containers": [{"name": "web", "usage": {"cpu": "1m", "memory": "8Mi"}}],
                }
                for pod in pods
            ]
            return self._json_response({
                "apiVersion": "metrics.k8s.io/v1beta1",
                "kind": "PodMetricsList",
                "metadata": {},
                "items": items,
            })
        if resource == "nodes":
            items = [{
                "apiVersion": "metrics.k8s.io/v1beta1",
                "kind": "NodeMetrics",
                "metadata": {"name": "node-1"},
                "timestamp": "2026-01-01T00:00:00Z",
                "window": "1m",
                "usage": {"cpu": "10m", "memory": "32Mi"},
            }]
            if route["name"] is not None:
                return self._json_response(items[0])
            return self._json_response({
                "apiVersion": "metrics.k8s.io/v1beta1",
                "kind": "NodeMetricsList",
                "metadata": {},
                "items": items,
            })
        return self._error(404, "NotFound", f"metrics resource {resource} not found")

    def _parse_json_body(self, body: bytes) -> Any:
        if not body:
            return {}
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConformanceError(f"invalid JSON body: {exc}") from exc

    def _normalize_object(self, doc: dict[str, Any], route: dict[str, Any],
                          name: str, rv: str, existing: dict[str, Any] | None) -> dict[str, Any]:
        doc = copy.deepcopy(doc)
        group = route["group"]
        version = route["version"]
        resource = route["resource"]
        if "apiVersion" not in doc:
            doc["apiVersion"] = version if not group else f"{group}/{version}"
        if "kind" not in doc:
            doc["kind"] = KIND_BY_RESOURCE.get(resource, resource.rstrip("s").title())
        meta = doc.get("metadata")
        if not isinstance(meta, dict):
            meta = {}
        meta["name"] = name
        if route["namespace"] is not None:
            meta["namespace"] = route["namespace"]
        elif route["resource"] != "namespaces" and "namespace" in meta:
            meta.pop("namespace", None)
        if existing is not None:
            existing_meta = existing.get("metadata") or {}
            if "uid" not in meta and "uid" in existing_meta:
                meta["uid"] = existing_meta["uid"]
            if "creationTimestamp" not in meta and "creationTimestamp" in existing_meta:
                meta["creationTimestamp"] = existing_meta["creationTimestamp"]
        meta.setdefault("uid", f"uid-{rv}")
        meta.setdefault("creationTimestamp", "2026-01-01T00:00:00Z")
        meta["resourceVersion"] = rv
        doc["metadata"] = meta
        return doc

    def _handle_resource(self, method: str, route: dict[str, Any],
                         query: dict[str, list[str]], headers: dict[str, str],
                         body: bytes) -> tuple[int, str, bytes]:
        group = route["group"]
        version = route["version"]
        resource = route["resource"]
        namespace = route["namespace"]
        name = route["name"]
        subresource = route["subresource"]
        content_type = headers.get("content-type", "")
        accept = headers.get("accept", "")
        dry_run = bool(query.get("dryRun"))
        watch = (query.get("watch") or [""])[0].lower() == "true"
        if subresource:
            # Minimal status subresource support: treat as item patch/get of the parent.
            pass
        with self.state.lock:
            if method == "GET":
                if name is None:
                    objects = self.state.matching(group, version, resource, namespace)
                    label_selector = (query.get("labelSelector") or [""])[0]
                    field_selector = (query.get("fieldSelector") or [""])[0]
                    objects = [
                        obj for obj in objects
                        if _labels_match(obj, label_selector) and _fields_match(obj, field_selector)
                    ]
                    if watch:
                        lines = [
                            json.dumps({"type": "ADDED", "object": obj}, separators=(",", ":"))
                            for obj in objects
                        ]
                        payload = (("\n".join(lines) + "\n") if lines else "").encode("utf-8")
                        return 200, "application/json", payload
                    if "table" in accept.lower():
                        return self._json_response(_table_response(resource, objects))
                    return self._json_response({
                        "apiVersion": f"{group}/{version}" if group else version,
                        "kind": "List",
                        "metadata": {"resourceVersion": str(self.state.resource_version)},
                        "items": objects,
                    })
                key = (group, version, resource, namespace, name)
                obj = self.state.get(key)
                if obj is None:
                    return self._error(404, "NotFound", f'{resource} "{name}" not found')
                if "table" in accept.lower() and not subresource:
                    return self._json_response(_table_response(resource, [obj]))
                return self._json_response(obj)

            if method == "POST":
                if name is not None:
                    return self._error(405, "MethodNotAllowed", "POST not allowed on a named resource")
                try:
                    doc = self._parse_json_body(body)
                except ConformanceError as exc:
                    return self._error(400, "BadRequest", str(exc))
                if not isinstance(doc, dict):
                    return self._error(400, "BadRequest", "object body must be a JSON object")
                meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
                object_name = str(meta.get("name") or "")
                if not object_name:
                    return self._error(422, "Invalid", "metadata.name is required")
                key = (group, version, resource, namespace, object_name)
                existing = self.state.get(key)
                if existing is not None:
                    return self._error(409, "AlreadyExists", f'{resource} "{object_name}" already exists')
                rv = self.state._next_rv()
                normalized = self._normalize_object(doc, route, object_name, rv, None)
                if not dry_run:
                    self.state.put(key, normalized)
                    self.state.resource_version = int(rv)
                return self._json_response(normalized, status=201)

            if method == "PUT":
                if name is None:
                    return self._error(400, "BadRequest", "PUT requires an object name")
                key = (group, version, resource, namespace, name)
                existing = self.state.get(key)
                if existing is None:
                    return self._error(404, "NotFound", f'{resource} "{name}" not found')
                try:
                    doc = self._parse_json_body(body)
                except ConformanceError as exc:
                    return self._error(400, "BadRequest", str(exc))
                if not isinstance(doc, dict):
                    return self._error(400, "BadRequest", "object body must be a JSON object")
                rv = self.state._next_rv()
                normalized = self._normalize_object(doc, route, name, rv, existing)
                if not dry_run:
                    self.state.put(key, normalized)
                return self._json_response(normalized)

            if method == "PATCH":
                if name is None:
                    return self._error(400, "BadRequest", "PATCH requires an object name")
                key = (group, version, resource, namespace, name)
                existing = self.state.get(key)
                try:
                    patch_doc = self._parse_json_body(body)
                except ConformanceError as exc:
                    return self._error(400, "BadRequest", str(exc))
                lowered_ct = content_type.lower()
                if "apply-patch" in lowered_ct:
                    base = existing if existing is not None else {}
                    merged = _generic_merge_patch(base, patch_doc)
                elif "strategic-merge-patch" in lowered_ct:
                    if existing is None:
                        return self._error(404, "NotFound", f'{resource} "{name}" not found')
                    merged = _strategic_merge_patch(existing, patch_doc)
                elif "merge-patch" in lowered_ct:
                    if existing is None:
                        return self._error(404, "NotFound", f'{resource} "{name}" not found')
                    merged = _generic_merge_patch(existing, patch_doc)
                elif "json-patch" in lowered_ct:
                    if existing is None:
                        return self._error(404, "NotFound", f'{resource} "{name}" not found')
                    try:
                        merged = _apply_json_patch(existing, patch_doc)
                    except (ConformanceError, ValueError) as exc:
                        return self._error(422, "Invalid", str(exc))
                else:
                    # Default to strategic merge for upstream kubectl compatibility.
                    if existing is None:
                        return self._error(404, "NotFound", f'{resource} "{name}" not found')
                    merged = _strategic_merge_patch(existing, patch_doc)
                if not isinstance(merged, dict):
                    return self._error(422, "Invalid", "patch result must be an object")
                rv = self.state._next_rv()
                normalized = self._normalize_object(merged, route, name, rv, existing)
                if not dry_run:
                    self.state.put(key, normalized)
                return self._json_response(normalized)

            if method == "DELETE":
                if name is None:
                    return self._error(400, "BadRequest", "DELETE requires an object name")
                key = (group, version, resource, namespace, name)
                existing = self.state.get(key)
                if existing is None:
                    return self._error(404, "NotFound", f'{resource} "{name}" not found')
                if not dry_run:
                    self.state.store.pop(key, None)
                return self._json_response({
                    "kind": "Status",
                    "apiVersion": "v1",
                    "metadata": {},
                    "status": "Success",
                    "details": {"name": name, "kind": resource},
                })

        return self._error(405, "MethodNotAllowed", f"{method} not allowed")


# ---------------------------------------------------------------------------
# Subprocess execution helpers
# ---------------------------------------------------------------------------


class CmdResult:
    def __init__(self, argv: list[str], returncode: int, stdout: bytes, stderr: bytes) -> None:
        self.argv = argv
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr

    @property
    def out(self) -> str:
        return _text(self.stdout)

    @property
    def err(self) -> str:
        return _text(self.stderr)

    def ok(self) -> bool:
        return self.returncode == 0

    def describe(self) -> str:
        cmd = " ".join(self.argv)
        snippet = self.err.strip() or self.out.strip()
        if len(snippet) > 500:
            snippet = snippet[:500] + "..."
        return f"`{cmd}` exited {self.returncode}: {snippet}"


def run_cmd(argv: list[str], *, timeout: float = 30.0, env: dict[str, str] | None = None,
            cwd: Path | None = None) -> CmdResult:
    str_argv = [str(part) for part in argv]
    try:
        proc = subprocess.run(
            str_argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
            check=False,
        )
    except FileNotFoundError as exc:
        raise TestFailure(f"command not found: {str_argv[0]}: {exc}") from exc
    except OSError as exc:
        raise TestFailure(f"failed to execute {str_argv[0]}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise TestFailure(f"command timed out after {timeout}s: {' '.join(str_argv)}") from exc
    return CmdResult(str_argv, proc.returncode, proc.stdout or b"", proc.stderr or b"")


def expect_ok(result: CmdResult, what: str) -> CmdResult:
    _require(result.returncode == 0, f"{what} failed: {result.describe()}")
    return result


# ---------------------------------------------------------------------------
# Suite context + test implementations
# ---------------------------------------------------------------------------


class SuiteContext:
    def __init__(self, kctl: Path, go_kubectl: Path, golden_root: Path, tmpdir: Path,
                 server: MockServer) -> None:
        self.kctl = Path(kctl).resolve()
        self.go_kubectl = Path(go_kubectl)
        self.golden_root = golden_root
        self.tmpdir = tmpdir
        self.server = server
        self.kubeconfig = tmpdir / "kubeconfig.yaml"
        self.cache_dir = tmpdir / "kctl-cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.plugin_dir = tmpdir / "plugin-bin"
        self.plugin_dir.mkdir(parents=True, exist_ok=True)
        self.symlink_dir = tmpdir / "symlink-bin"
        self.symlink_dir.mkdir(parents=True, exist_ok=True)
        self.kubectl_symlink = self.symlink_dir / "kubectl"
        try:
            if self.kubectl_symlink.exists() or self.kubectl_symlink.is_symlink():
                self.kubectl_symlink.unlink()
            self.kubectl_symlink.symlink_to(self.kctl)
        except OSError as exc:
            raise ConformanceError(f"cannot create kubectl symlink: {exc}") from exc
        self.kubeconfig.write_text(self._kubeconfig_text(), encoding="utf-8")
        # temp PATH plugin script used by the plugin discovery test; upstream Go
        # kubectl maps underscores to hyphens (`kubectl-conformance_echo` ->
        # `kubectl conformance-echo`), matching kctl's plugin normalization.
        plugin = self.plugin_dir / "kubectl-conformance_echo"
        plugin.write_text(
            "#!/bin/sh\n"
            "printf 'plugin-args:%s\\n' \"$*\"\n"
            "printf 'plugin-env-kubeconfig:%s\\n' \"${KUBECONFIG:-}\"\n"
            "exit 7\n",
            encoding="utf-8",
        )
        plugin.chmod(0o755)
        self.base_env = os.environ.copy()
        self.base_env["KUBECONFIG"] = str(self.kubeconfig)
        self.base_env["NO_COLOR"] = "1"
        self.path_with_plugin = str(self.plugin_dir) + os.pathsep + self.base_env.get("PATH", "")

    def _kubeconfig_text(self) -> str:
        return (
            "apiVersion: v1\n"
            "kind: Config\n"
            "current-context: conformance\n"
            "clusters:\n"
            "- name: conformance\n"
            "  cluster:\n"
            f"    server: {self.server.base_url}\n"
            "contexts:\n"
            "- name: conformance\n"
            "  context:\n"
            "    cluster: conformance\n"
            "    user: conformance\n"
            "    namespace: default\n"
            "- name: alternate\n"
            "  context:\n"
            "    cluster: conformance\n"
            "    user: alternate-user\n"
            "    namespace: default\n"
            "users:\n"
            "- name: conformance\n"
            "  user:\n"
            "    token: conformance-token\n"
            "- name: alternate-user\n"
            "  user:\n"
            "    token: alternate-token\n"
        )

    def kctl_raw(self, args: list[str], *, env: dict[str, str] | None = None,
                 timeout: float = 30.0) -> CmdResult:
        return run_cmd([str(self.kctl), *args], env=env or self.base_env, timeout=timeout)

    def kctl_e2e(self, args: list[str], *, timeout: float = 30.0) -> CmdResult:
        return run_cmd(
            [str(self.kctl), "--kubeconfig", str(self.kubeconfig),
             "--cache-dir", str(self.cache_dir), *args],
            env=self.base_env,
            timeout=timeout,
        )

    def go_e2e(self, args: list[str], *, timeout: float = 30.0) -> CmdResult:
        return run_cmd(
            [str(self.go_kubectl), "--kubeconfig", str(self.kubeconfig), *args],
            env=self.base_env,
            timeout=timeout,
        )

    def kustomize_path(self, rel: str) -> Path:
        return self.golden_root / rel


def _seed_default_objects(ctx: SuiteContext) -> None:
    state = ctx.server.state
    state.seed("v1", "Namespace", "namespaces", None, "default", {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": "default", "labels": {"kubernetes.io/metadata.name": "default"}},
        "status": {"phase": "Active"},
    })
    state.seed("v1", "Pod", "pods", "default", "pod-a", {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "pod-a", "namespace": "default",
                     "labels": {"app": "api", "tier": "frontend"}},
        "spec": {"nodeName": "node-2",
                 "containers": [{"name": "api", "image": "nginx:1.27"}]},
        "status": {"phase": "Pending",
                   "conditions": [{"type": "Ready", "status": "False"}],
                   "containerStatuses": [{"name": "api", "restartCount": 0}]},
    })
    state.seed("v1", "Pod", "pods", "default", "pod-b", {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "pod-b", "namespace": "default",
                     "labels": {"app": "web", "tier": "frontend"}},
        "spec": {"nodeName": "node-1",
                 "containers": [{"name": "web", "image": "nginx:1.27"}]},
        "status": {"phase": "Running",
                   "conditions": [{"type": "Ready", "status": "True"}],
                   "containerStatuses": [{"name": "web", "restartCount": 2}]},
    })


def _last_completion_directive(stdout: str) -> str | None:
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith(":") and stripped[1:].isdigit():
            return stripped[1:]
    return None


def _kustomize_case_test(ctx: SuiteContext, name: str, build_rel: str, expect_success: bool,
                         expected_rel: str) -> Callable[[], None]:
    def test() -> None:
        build_path = ctx.kustomize_path(build_rel)
        expected_path = ctx.kustomize_path(expected_rel)
        kctl = ctx.kctl_raw(["kustomize", str(build_path)])
        go = run_cmd([str(ctx.go_kubectl), "kustomize", str(build_path)], env=ctx.base_env)
        if expect_success:
            expect_ok(kctl, f"kctl kustomize {name}")
            expect_ok(go, f"go kubectl kustomize {name}")
            _require(expected_path.is_file(), f"missing golden expected file {expected_path}")
            expected = expected_path.read_bytes()
            _require(
                kctl.stdout == go.stdout,
                f"{name}: kctl stdout differs byte-for-byte from live Go kubectl kustomize "
                f"(kctl={len(kctl.stdout)} bytes, go={len(go.stdout)} bytes)",
            )
            _require(
                kctl.stdout == expected,
                f"{name}: kctl stdout differs byte-for-byte from golden expected.yaml "
                f"(kctl={len(kctl.stdout)} bytes, expected={len(expected)} bytes)",
            )
            _require(kctl.stderr == b"", f"{name}: kctl emitted stderr on success: {kctl.err.strip()}")
        else:
            _require(
                kctl.returncode != 0,
                f"{name}: kctl must fail closed with non-zero exit, got 0 (stdout={kctl.out[:200]!r})",
            )
            _require(
                go.returncode != 0,
                f"{name}: live Go kubectl unexpectedly succeeded (exit 0); golden corpus/upstream mismatch",
            )
            _require(kctl.stdout == b"", f"{name}: failing kctl kustomize must not print stdout: {kctl.out[:200]!r}")
            _require(bool(kctl.stderr.strip()), f"{name}: failing kctl kustomize must report a diagnostic on stderr")
    return test


def _cli_version_client(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_raw(["version", "--client"]), "kctl version --client")
    _require("Client Version:" in kctl.out, f"kctl version --client missing Client Version: {kctl.out!r}")
    go = expect_ok(run_cmd([str(ctx.go_kubectl), "version", "--client"], env=ctx.base_env), "go version --client")
    _require("Client Version:" in go.out, f"go version --client missing Client Version: {go.out!r}")


def _cli_help(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_raw(["--help"]), "kctl --help")
    for command in ("get", "apply", "kustomize", "delete", "version", "config", "completion", "plugin"):
        _require(command in kctl.out, f"kctl --help missing command {command!r}")
    go = expect_ok(run_cmd([str(ctx.go_kubectl), "--help"], env=ctx.base_env), "go --help")
    for command in ("get", "apply", "delete"):
        _require(command in go.out, f"go kubectl --help missing command {command!r}")


def _cli_complete_get(ctx: SuiteContext) -> None:
    kctl = ctx.kctl_raw(["__complete", "get", ""])
    _require(kctl.returncode == 0, f"kctl __complete get '' failed: {kctl.describe()}")
    directive = _last_completion_directive(kctl.out)
    _require(directive in {"4", "0"}, f"kctl __complete get '' missing Cobra :4/:0 directive: {kctl.out[-500:]!r}")
    candidates = {
        line.split("\t", 1)[0].strip()
        for line in kctl.out.splitlines()
        if line and not line.startswith(":")
    }
    for resource in ("pods", "configmaps", "namespaces", "secrets", "services", "deployments"):
        _require(resource in candidates, f"kctl __complete get '' did not suggest {resource!r}; candidates={sorted(candidates)[:20]}")
    go = run_cmd([str(ctx.go_kubectl), "__complete", "get", ""], env=ctx.base_env)
    _require(go.returncode == 0, f"go kubectl __complete get '' failed: {go.describe()}")
    go_directive = _last_completion_directive(go.out)
    _require(go_directive in {"4", "0"}, f"go __complete get '' missing Cobra :4/:0 directive: {go.out[-500:]!r}")


def _cli_completion_shell(ctx: SuiteContext, shell: str) -> None:
    kctl = expect_ok(ctx.kctl_raw(["completion", shell]), f"kctl completion {shell}")
    _require(bool(kctl.out.strip()), f"kctl completion {shell} produced empty output")
    markers = {
        "bash": ("completion", "_kctl"),
        "zsh": ("#compdef", "kctl"),
        "fish": ("complete", "kctl"),
        "powershell": ("Register-ArgumentCompleter", "kctl"),
    }
    for marker in markers[shell]:
        _require(marker.lower() in kctl.out.lower(), f"kctl completion {shell} missing marker {marker!r}")
    go = expect_ok(run_cmd([str(ctx.go_kubectl), "completion", shell], env=ctx.base_env),
                   f"go completion {shell}")
    _require(bool(go.out.strip()), f"go completion {shell} produced empty output")


def _cli_completion_bash(ctx: SuiteContext) -> None:
    _cli_completion_shell(ctx, "bash")


def _cli_completion_zsh(ctx: SuiteContext) -> None:
    _cli_completion_shell(ctx, "zsh")


def _cli_completion_fish(ctx: SuiteContext) -> None:
    _cli_completion_shell(ctx, "fish")


def _cli_completion_powershell(ctx: SuiteContext) -> None:
    _cli_completion_shell(ctx, "powershell")


def _cli_plugin_discovery(ctx: SuiteContext) -> None:
    env = copy.deepcopy(ctx.base_env)
    env["PATH"] = ctx.path_with_plugin
    kctl = run_cmd([str(ctx.kctl), "conformance-echo", "alpha", "--beta"], env=env)
    _require(kctl.returncode == 7, f"kctl plugin exit code not propagated (want 7): {kctl.describe()}")
    _require("plugin-args:alpha --beta" in kctl.out, f"kctl plugin args mismatch: {kctl.out!r}")
    listing = expect_ok(run_cmd([str(ctx.kctl), "plugin", "list", "--name-only"], env=env),
                        "kctl plugin list --name-only")
    _require("kubectl-conformance_echo" in listing.out, f"kctl plugin list missing plugin: {listing.out!r}")
    go = run_cmd([str(ctx.go_kubectl), "conformance-echo", "alpha", "--beta"], env=env)
    _require(go.returncode == 7,
             f"go kubectl plugin exit code not propagated (want 7): {go.describe()}")
    _require("plugin-args:alpha --beta" in go.out,
             f"go kubectl plugin discovery output mismatch (exit {go.returncode}): {go.describe()}")


def _cli_symlink(ctx: SuiteContext) -> None:
    symlink = str(ctx.kubectl_symlink)
    version = expect_ok(run_cmd([symlink, "version", "--client"], env=ctx.base_env), "symlink kubectl version --client")
    _require("Client Version:" in version.out, f"symlink kubectl version output: {version.out!r}")
    help_result = expect_ok(run_cmd([symlink, "--help"], env=ctx.base_env), "symlink kubectl --help")
    _require("kubectl" in help_result.out and "get" in help_result.out,
             f"symlink kubectl --help does not look like kubectl: {help_result.out[:300]!r}")
    completion = expect_ok(run_cmd([symlink, "completion", "bash"], env=ctx.base_env), "symlink kubectl completion bash")
    _require("kubectl" in completion.out and "complete" in completion.out.lower(),
             "symlink kubectl completion bash did not use invoked kubectl name")
    complete = expect_ok(run_cmd([symlink, "__complete", "get", ""], env=ctx.base_env), "symlink kubectl __complete get")
    _require(_last_completion_directive(complete.out) in {"4", "0"},
             f"symlink kubectl __complete missing Cobra directive: {complete.out[-200:]!r}")
    golden_case = ctx.kustomize_path("kustomize/01-basic-resources/input")
    expected = ctx.kustomize_path("kustomize/01-basic-resources/expected.yaml").read_bytes()
    symlink_kustomize = expect_ok(run_cmd([symlink, "kustomize", str(golden_case)], env=ctx.base_env),
                                  "symlink kubectl kustomize")
    _require(symlink_kustomize.stdout == expected, "symlink kubectl kustomize output differs from golden")
    go = expect_ok(run_cmd([str(ctx.go_kubectl), "kustomize", str(golden_case)], env=ctx.base_env),
                   "go kubectl kustomize")
    _require(symlink_kustomize.stdout == go.stdout, "symlink kubectl kustomize differs from Go kubectl")


def _e2e_api_versions(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["api-versions"]), "kctl api-versions")
    kctl_lines = sorted(line.strip() for line in kctl.out.splitlines() if line.strip())
    for version in ("v1", "apps/v1", "authorization.k8s.io/v1", "metrics.k8s.io/v1beta1"):
        _require(version in kctl_lines, f"kctl api-versions missing {version!r}: {kctl_lines}")
    go = expect_ok(ctx.go_e2e(["api-versions"]), "go kubectl api-versions")
    go_lines = sorted(line.strip() for line in go.out.splitlines() if line.strip())
    _require(kctl_lines == go_lines, f"api-versions differential mismatch: kctl={kctl_lines}, go={go_lines}")


def _e2e_api_resources(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["api-resources"]), "kctl api-resources")
    for token in ("NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND",
                  "pods", "configmaps", "namespaces", "deployments"):
        _require(token in kctl.out, f"kctl api-resources missing {token!r}: {kctl.out[:500]!r}")
    kctl_names = expect_ok(ctx.kctl_e2e(["api-resources", "-o", "name"]), "kctl api-resources -o name")
    kctl_lines = sorted(line.strip() for line in kctl_names.out.splitlines() if line.strip())
    for expected_name in ("pods", "configmaps", "namespaces", "deployments.apps"):
        _require(expected_name in kctl_lines,
                 f"kctl api-resources -o name missing {expected_name!r}: {kctl_lines}")
    go = expect_ok(ctx.go_e2e(["api-resources", "-o", "name"]), "go kubectl api-resources -o name")
    go_lines = sorted(line.strip() for line in go.out.splitlines() if line.strip())
    _require(kctl_lines == go_lines, f"api-resources -o name differential mismatch: kctl={kctl_lines}, go={go_lines}")


def _server_version_line(text: str) -> str | None:
    for line in text.splitlines():
        if line.strip().startswith("Server Version:"):
            return line.strip()
    return None


def _e2e_version(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["version"]), "kctl version")
    _require("Client Version:" in kctl.out, f"kctl version missing Client Version: {kctl.out!r}")
    _require(_server_version_line(kctl.out) == f"Server Version: {KUBERNETES_VERSION}",
             f"kctl server version mismatch: {kctl.out!r}")
    go = expect_ok(ctx.go_e2e(["version"]), "go kubectl version")
    _require(_server_version_line(go.out) == _server_version_line(kctl.out),
             f"version differential mismatch: kctl={kctl.out!r}, go={go.out!r}")


def _e2e_apply_kustomize_03(ctx: SuiteContext) -> None:
    overlay = ctx.kustomize_path("kustomize/03-generators-hash/input/overlays/prod")
    result = expect_ok(ctx.kctl_e2e(["apply", "-k", str(overlay)]), "kctl apply -k golden 03")
    for expected_line in (
        "configmap/app-config-772thmfk8t created",
        "secret/app-secret-mtbbb5ct57 created",
        "deployment/app created",
    ):
        _require(expected_line in result.out, f"apply -k status missing {expected_line!r}: {result.out!r}")
    state = ctx.server.state
    with state.lock:
        cm = state.get(("", "v1", "configmaps", "default", "app-config-772thmfk8t"))
        secret = state.get(("", "v1", "secrets", "default", "app-secret-mtbbb5ct57"))
        deployment = state.get(("apps", "v1", "deployments", "default", "app"))
    _require(cm is not None, "apply -k did not store ConfigMap app-config-772thmfk8t on the server")
    _require(secret is not None, "apply -k did not store Secret app-secret-mtbbb5ct57 on the server")
    _require(deployment is not None, "apply -k did not store Deployment app on the server")
    assert cm is not None and secret is not None and deployment is not None
    cm_data = cm.get("data") or {}
    _require(cm_data.get("API_BASE_URL") == "https://api.golden.invalid",
             f"stored ConfigMap data.API_BASE_URL mismatch: {cm_data!r}")
    _require(cm_data.get("SHARED_KEY") == "from-overlay-literal",
             f"stored ConfigMap data.SHARED_KEY mismatch: {cm_data!r}")
    _require(cm.get("kind") == "ConfigMap", f"stored ConfigMap kind mismatch: {cm.get('kind')!r}")
    _require(secret.get("kind") == "Secret" and secret.get("type") == "Opaque",
             f"stored Secret kind/type mismatch: kind={secret.get('kind')!r} type={secret.get('type')!r}")
    secret_data = secret.get("data") or {}
    _require("TOKEN" in secret_data, f"stored Secret missing data.TOKEN: {secret_data!r}")
    deployment_text = json.dumps(deployment)
    for ref in ("app-config-772thmfk8t", "app-secret-mtbbb5ct57"):
        _require(ref in deployment_text, f"stored Deployment missing generated reference {ref!r}")
    containers = ((deployment.get("spec") or {}).get("template") or {}).get("spec", {}).get("containers") or []
    _require(bool(containers), f"stored Deployment missing containers: {deployment!r}")


def _parse_pod_list_json(text: str) -> list[dict[str, Any]]:
    doc = json.loads(text)
    items = doc.get("items") if isinstance(doc, dict) else None
    _require(isinstance(items, list), f"JSON output is not a Kubernetes List: {text[:300]!r}")
    summary = []
    for item in items:
        meta = item.get("metadata") or {}
        status = item.get("status") or {}
        summary.append({
            "name": meta.get("name"),
            "namespace": meta.get("namespace"),
            "labels": meta.get("labels") or {},
            "phase": status.get("phase"),
        })
    summary.sort(key=lambda entry: str(entry["name"]))
    return summary


def _e2e_get_table(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["get", "pods"]), "kctl get pods")
    for header in ("NAME", "READY", "STATUS", "RESTARTS", "AGE"):
        _require(header in kctl.out, f"kctl get pods table missing header {header!r}: {kctl.out!r}")
    _require("pod-a" in kctl.out and "pod-b" in kctl.out, f"kctl get pods missing pods: {kctl.out!r}")
    _require("NODE" not in kctl.out, f"kctl default table should omit wide NODE column: {kctl.out!r}")
    go = expect_ok(ctx.go_e2e(["get", "pods"]), "go kubectl get pods")
    for header in ("NAME", "READY", "STATUS", "RESTARTS", "AGE"):
        _require(header in go.out, f"go get pods table missing header {header!r}: {go.out!r}")
    _require("pod-a" in go.out and "pod-b" in go.out, f"go get pods missing pods: {go.out!r}")


def _e2e_get_wide(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["get", "pods", "-o", "wide"]), "kctl get pods -o wide")
    for header in ("NAME", "READY", "STATUS", "RESTARTS", "AGE", "NODE"):
        _require(header in kctl.out, f"kctl get pods wide missing header {header!r}: {kctl.out!r}")
    _require("node-1" in kctl.out and "node-2" in kctl.out,
             f"kctl get pods wide missing node columns: {kctl.out!r}")
    go = expect_ok(ctx.go_e2e(["get", "pods", "-o", "wide"]), "go get pods -o wide")
    _require("NODE" in go.out and "node-1" in go.out and "node-2" in go.out,
             f"go get pods wide missing NODE data: {go.out!r}")


def _e2e_get_name(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["get", "pods", "-o", "name"]), "kctl get pods -o name")
    go = expect_ok(ctx.go_e2e(["get", "pods", "-o", "name"]), "go get pods -o name")

    def names(text: str) -> list[str]:
        result = []
        for line in text.splitlines():
            token = line.strip()
            if token:
                # Accept singular/plural resource prefixes (pod/ vs pods/) while
                # comparing the object names semantically.
                result.append(token.split("/", 1)[-1])
        return sorted(result)

    _require(names(kctl.out) == ["pod-a", "pod-b"], f"kctl get pods -o name mismatch: {kctl.out!r}")
    _require(names(kctl.out) == names(go.out),
             f"get -o name differential mismatch: kctl={kctl.out!r}, go={go.out!r}")


def _e2e_get_json(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["get", "pods", "-o", "json"]), "kctl get pods -o json")
    go = expect_ok(ctx.go_e2e(["get", "pods", "-o", "json"]), "go get pods -o json")
    kctl_items = _parse_pod_list_json(kctl.out)
    go_items = _parse_pod_list_json(go.out)
    _require(kctl_items == go_items,
             f"get -o json differential mismatch: kctl={kctl_items}, go={go_items}")
    _require([entry["name"] for entry in kctl_items] == ["pod-a", "pod-b"],
             f"kctl get pods -o json items mismatch: {kctl_items}")


def _e2e_get_yaml(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["get", "pods", "-o", "yaml"]), "kctl get pods -o yaml")
    for token in ("kind: List", "name: pod-a", "name: pod-b", "phase: Running", "phase: Pending"):
        _require(token in kctl.out, f"kctl get pods -o yaml missing {token!r}: {kctl.out[:500]!r}")
    go = expect_ok(ctx.go_e2e(["get", "pods", "-o", "yaml"]), "go get pods -o yaml")
    for token in ("pod-a", "pod-b", "Running", "Pending"):
        _require(token in go.out, f"go get pods -o yaml missing {token!r}: {go.out[:500]!r}")


def _e2e_get_jsonpath(ctx: SuiteContext) -> None:
    kctl = expect_ok(
        ctx.kctl_e2e([
            "get", "pods", "-o", "jsonpath={.items[*].metadata.name}",
            "--sort-by", ".metadata.name",
        ]),
        "kctl get pods jsonpath",
    )
    _require(kctl.out.split() == ["pod-a", "pod-b"], f"kctl jsonpath output mismatch: {kctl.out!r}")
    go = expect_ok(
        ctx.go_e2e([
            "get", "pods", "-o", "jsonpath={.items[*].metadata.name}",
            "--sort-by=.metadata.name",
        ]),
        "go get pods jsonpath",
    )
    _require(go.out.split() == kctl.out.split(),
             f"jsonpath differential mismatch: kctl={kctl.out!r}, go={go.out!r}")


def _e2e_get_custom_columns(ctx: SuiteContext) -> None:
    spec = "NAME:.metadata.name,PHASE:.status.phase"
    kctl = expect_ok(
        ctx.kctl_e2e(["get", "pods", "-o", f"custom-columns={spec}"]),
        "kctl get pods custom-columns",
    )
    _require("NAME" in kctl.out and "PHASE" in kctl.out, f"kctl custom-columns missing headers: {kctl.out!r}")
    _require("pod-a" in kctl.out and "Pending" in kctl.out and "pod-b" in kctl.out and "Running" in kctl.out,
             f"kctl custom-columns missing values: {kctl.out!r}")
    go = expect_ok(
        ctx.go_e2e(["get", "pods", "-o", f"custom-columns={spec}"]),
        "go get pods custom-columns",
    )
    _require("pod-a" in go.out and "Pending" in go.out and "pod-b" in go.out and "Running" in go.out,
             f"go custom-columns missing values: {go.out!r}")


def _e2e_get_go_template(ctx: SuiteContext) -> None:
    template = "{{range .items}}{{.metadata.name}}:{{.status.phase}} {{end}}"
    kctl = expect_ok(
        ctx.kctl_e2e(["get", "pods", "-o", f"go-template={template}"]),
        "kctl get pods go-template",
    )
    _require(set(kctl.out.split()) == {"pod-a:Pending", "pod-b:Running"},
             f"kctl go-template output mismatch: {kctl.out!r}")
    go = expect_ok(
        ctx.go_e2e(["get", "pods", "-o", f"go-template={template}"]),
        "go get pods go-template",
    )
    _require(set(go.out.split()) == set(kctl.out.split()),
             f"go-template differential mismatch: kctl={kctl.out!r}, go={go.out!r}")


def _e2e_get_sort_by(ctx: SuiteContext) -> None:
    kctl = expect_ok(
        ctx.kctl_e2e([
            "get", "pods", "-o", "jsonpath={.items[*].metadata.name}",
            "--sort-by=.metadata.name",
        ]),
        "kctl get pods --sort-by",
    )
    _require(kctl.out.split() == ["pod-a", "pod-b"], f"kctl --sort-by order mismatch: {kctl.out!r}")
    go = expect_ok(
        ctx.go_e2e([
            "get", "pods", "-o", "jsonpath={.items[*].metadata.name}",
            "--sort-by=.metadata.name",
        ]),
        "go get pods --sort-by",
    )
    _require(go.out.split() == kctl.out.split(),
             f"--sort-by differential mismatch: kctl={kctl.out!r}, go={go.out!r}")


def _e2e_diff_clean(ctx: SuiteContext) -> None:
    overlay = ctx.kustomize_path("kustomize/03-generators-hash/input/overlays/prod")
    kctl = ctx.kctl_e2e(["diff", "-k", str(overlay)])
    _require(kctl.returncode == 0, f"kctl diff -k clean exited {kctl.returncode}: {kctl.describe()}")
    _require(kctl.stdout == b"", f"kctl diff -k clean should emit no diff output: {kctl.out[:500]!r}")


def _e2e_diff_modified(ctx: SuiteContext) -> None:
    source = ctx.kustomize_path("kustomize/03-generators-hash/input")
    copy_root = ctx.tmpdir / "diff-modified-case"
    if copy_root.exists():
        shutil.rmtree(copy_root)
    shutil.copytree(source, copy_root)
    deployment_path = copy_root / "base" / "deployment.yaml"
    original = deployment_path.read_text(encoding="utf-8")
    _require("replicas: 1" in original, "golden 03 deployment fixture missing replicas: 1")
    deployment_path.write_text(original.replace("replicas: 1", "replicas: 3", 1), encoding="utf-8")
    overlay = copy_root / "overlays" / "prod"
    kctl = ctx.kctl_e2e(["diff", "-k", str(overlay)])
    _require(kctl.returncode == 1, f"kctl diff -k modified must exit 1, got {kctl.returncode}: {kctl.describe()}")
    _require("--- live" in kctl.out and "+++ merged" in kctl.out and "@@" in kctl.out,
             f"kctl diff -k modified missing unified diff headers: {kctl.out[:600]!r}")
    _require(any(line.startswith("-") and "replicas: 1" in line for line in kctl.out.splitlines()),
             f"kctl diff -k modified missing deletion hunk: {kctl.out[:600]!r}")
    _require(any(line.startswith("+") and "replicas: 3" in line for line in kctl.out.splitlines()),
             f"kctl diff -k modified missing addition hunk: {kctl.out[:600]!r}")


def _e2e_patch(ctx: SuiteContext) -> None:
    kctl = expect_ok(
        ctx.kctl_e2e([
            "patch", "pod", "pod-a", "--type", "merge",
            "-p", '{"metadata":{"labels":{"tier":"backend"}}}',
        ]),
        "kctl patch pod/pod-a",
    )
    _require("pod/pod-a patched" in kctl.out, f"kctl patch output mismatch: {kctl.out!r}")
    with ctx.server.state.lock:
        pod = ctx.server.state.get(("", "v1", "pods", "default", "pod-a"))
    _require(pod is not None, "patch removed pod-a from server")
    assert pod is not None
    labels = ((pod.get("metadata") or {}).get("labels") or {})
    _require(labels.get("tier") == "backend" and labels.get("app") == "api",
             f"patch did not merge labels correctly on server: {labels!r}")
    go_read = expect_ok(
        ctx.go_e2e(["get", "pod", "pod-a", "-o", "jsonpath={.metadata.labels.tier}"]),
        "go kubectl read patched label",
    )
    _require(go_read.out.strip() == "backend",
             f"go kubectl could not observe kctl patch result: {go_read.out!r}")


def _e2e_label(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["label", "pod", "pod-a", "team=core"]), "kctl label pod/pod-a")
    _require("pod/pod-a labeled" in kctl.out, f"kctl label output mismatch: {kctl.out!r}")
    with ctx.server.state.lock:
        pod = ctx.server.state.get(("", "v1", "pods", "default", "pod-a"))
    _require(pod is not None, "label removed pod-a from server")
    assert pod is not None
    labels = ((pod.get("metadata") or {}).get("labels") or {})
    _require(labels.get("team") == "core", f"label did not persist team=core: {labels!r}")


def _e2e_annotate(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["annotate", "pod", "pod-a", "owner=platform"]),
                     "kctl annotate pod/pod-a")
    _require("pod/pod-a annotated" in kctl.out, f"kctl annotate output mismatch: {kctl.out!r}")
    with ctx.server.state.lock:
        pod = ctx.server.state.get(("", "v1", "pods", "default", "pod-a"))
    _require(pod is not None, "annotate removed pod-a from server")
    assert pod is not None
    annotations = ((pod.get("metadata") or {}).get("annotations") or {})
    _require(annotations.get("owner") == "platform",
             f"annotate did not persist owner=platform: {annotations!r}")


def _e2e_create_namespace(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["create", "namespace", "conformance-ns"]),
                     "kctl create namespace conformance-ns")
    _require("namespace/conformance-ns created" in kctl.out, f"create namespace output mismatch: {kctl.out!r}")
    with ctx.server.state.lock:
        ns = ctx.server.state.get(("", "v1", "namespaces", None, "conformance-ns"))
    _require(ns is not None and ns.get("kind") == "Namespace",
             f"created Namespace not stored on server: {ns!r}")


def _e2e_create_configmap(ctx: SuiteContext) -> None:
    kctl = expect_ok(
        ctx.kctl_e2e(["create", "configmap", "conformance-cm", "--from-literal=key=value"]),
        "kctl create configmap conformance-cm",
    )
    _require("configmap/conformance-cm created" in kctl.out, f"create configmap output mismatch: {kctl.out!r}")
    with ctx.server.state.lock:
        cm = ctx.server.state.get(("", "v1", "configmaps", "default", "conformance-cm"))
    _require(cm is not None, "created ConfigMap not stored on server")
    assert cm is not None
    _require((cm.get("data") or {}).get("key") == "value", f"created ConfigMap data mismatch: {cm.get('data')!r}")
    go = expect_ok(
        ctx.go_e2e(["get", "configmap", "conformance-cm", "-o", "jsonpath={.data.key}"]),
        "go kubectl get created configmap",
    )
    _require(go.out.strip() == "value", f"go kubectl observed wrong configmap value: {go.out!r}")


def _e2e_create_secret(ctx: SuiteContext) -> None:
    kctl = expect_ok(
        ctx.kctl_e2e(["create", "secret", "generic", "conformance-secret", "--from-literal=token=abc"]),
        "kctl create secret generic conformance-secret",
    )
    _require("secret/conformance-secret created" in kctl.out, f"create secret output mismatch: {kctl.out!r}")
    with ctx.server.state.lock:
        secret = ctx.server.state.get(("", "v1", "secrets", "default", "conformance-secret"))
    _require(secret is not None, "created Secret not stored on server")
    assert secret is not None
    _require(secret.get("type") == "Opaque", f"created Secret type mismatch: {secret.get('type')!r}")
    data = secret.get("data") or {}
    if "token" in data:
        try:
            decoded = base64.b64decode(str(data["token"])).decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            raise TestFailure(f"created Secret data.token is not base64: {data!r}: {exc}") from exc
        _require(decoded == "abc", f"created Secret decoded token mismatch: {decoded!r}")
    else:
        string_data = secret.get("stringData") or {}
        _require(string_data.get("token") == "abc", f"created Secret missing token data: {secret!r}")


def _e2e_delete_ignore_not_found(ctx: SuiteContext) -> None:
    deleted = expect_ok(ctx.kctl_e2e(["delete", "configmap", "conformance-cm"]),
                        "kctl delete configmap conformance-cm")
    _require("configmap" in deleted.out and "conformance-cm" in deleted.out,
             f"delete output missing object reference: {deleted.out!r}")
    with ctx.server.state.lock:
        cm = ctx.server.state.get(("", "v1", "configmaps", "default", "conformance-cm"))
    _require(cm is None, "delete did not remove conformance-cm from server")
    ignored = expect_ok(ctx.kctl_e2e(["delete", "configmap", "conformance-cm", "--ignore-not-found"]),
                        "kctl delete --ignore-not-found on missing configmap")
    _require(ignored.returncode == 0, f"delete --ignore-not-found returned {ignored.returncode}")
    missing = ctx.kctl_e2e(["delete", "configmap", "does-not-exist"])
    _require(missing.returncode != 0,
             f"delete of missing object without --ignore-not-found should fail closed: {missing.describe()}")


def _e2e_wait(ctx: SuiteContext) -> None:
    ready = expect_ok(
        ctx.kctl_e2e(["wait", "pod/pod-b", "--for=condition=Ready", "--timeout=5s"], timeout=10.0),
        "kctl wait pod/pod-b Ready",
    )
    _require(ready.returncode == 0, f"kctl wait Ready returned {ready.returncode}")
    not_ready = ctx.kctl_e2e(["wait", "pod/pod-a", "--for=condition=Ready", "--timeout=300ms"],
                             timeout=5.0)
    _require(not_ready.returncode != 0,
             f"kctl wait on not-ready pod should time out non-zero: {not_ready.describe()}")


def _e2e_config_get_contexts(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["config", "get-contexts"]), "kctl config get-contexts")
    for token in ("CURRENT", "NAME", "CLUSTER", "AUTHINFO", "NAMESPACE",
                  "conformance", "alternate", "*"):
        _require(token in kctl.out, f"kctl config get-contexts missing {token!r}: {kctl.out!r}")
    go = expect_ok(ctx.go_e2e(["config", "get-contexts"]), "go kubectl config get-contexts")
    for token in ("conformance", "alternate"):
        _require(token in go.out, f"go config get-contexts missing {token!r}: {go.out!r}")


def _e2e_config_current_context(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["config", "current-context"]), "kctl config current-context")
    _require(kctl.out.strip() == "conformance", f"kctl current-context mismatch: {kctl.out!r}")
    go = expect_ok(ctx.go_e2e(["config", "current-context"]), "go kubectl config current-context")
    _require(go.out.strip() == kctl.out.strip(),
             f"current-context differential mismatch: kctl={kctl.out!r}, go={go.out!r}")


def _e2e_config_use_context(ctx: SuiteContext) -> None:
    expect_ok(ctx.kctl_e2e(["config", "use-context", "alternate"]), "kctl config use-context alternate")
    current = expect_ok(ctx.kctl_e2e(["config", "current-context"]), "kctl current-context after use-context")
    _require(current.out.strip() == "alternate", f"kctl use-context did not switch: {current.out!r}")
    go_current = expect_ok(ctx.go_e2e(["config", "current-context"]), "go current-context after kctl use-context")
    _require(go_current.out.strip() == "alternate",
             f"go kubectl did not observe kctl use-context switch: {go_current.out!r}")
    expect_ok(ctx.go_e2e(["config", "use-context", "conformance"]), "go kubectl config use-context conformance")
    restored = expect_ok(ctx.kctl_e2e(["config", "current-context"]), "kctl current-context after go use-context")
    _require(restored.out.strip() == "conformance",
             f"kctl did not observe go config use-context switch: {restored.out!r}")


def _e2e_config_view(ctx: SuiteContext) -> None:
    kctl = expect_ok(ctx.kctl_e2e(["config", "view"]), "kctl config view")
    for token in ("contexts", "conformance", "cluster", "server:", ctx.server.base_url):
        _require(token in kctl.out, f"kctl config view missing {token!r}: {kctl.out[:600]!r}")
    go = expect_ok(ctx.go_e2e(["config", "view"]), "go kubectl config view")
    for token in ("contexts", "conformance", ctx.server.base_url):
        _require(token in go.out, f"go config view missing {token!r}: {go.out[:600]!r}")


def test_catalog() -> list[tuple[str, str, Callable[[SuiteContext], None] | tuple[Any, ...]]]:
    """Return ordered (id, track, test/args) catalog. Tests share one mock apiserver."""
    entries: list[tuple[str, str, Any]] = []
    for name, build_rel, expect_success, expected_rel in KUSTOMIZE_CASES:
        entries.append((f"kustomize/{name}", "kustomize",
                        ("kustomize", name, build_rel, expect_success, expected_rel)))
    entries.extend([
        ("cli/version-client", "cli", _cli_version_client),
        ("cli/help", "cli", _cli_help),
        ("cli/complete-get", "cli", _cli_complete_get),
        ("cli/completion-bash", "cli", _cli_completion_bash),
        ("cli/completion-zsh", "cli", _cli_completion_zsh),
        ("cli/completion-fish", "cli", _cli_completion_fish),
        ("cli/completion-powershell", "cli", _cli_completion_powershell),
        ("cli/plugin-discovery-exit-code", "cli", _cli_plugin_discovery),
        ("cli/symlink-kubectl", "cli", _cli_symlink),
        ("e2e/api-versions", "e2e", _e2e_api_versions),
        ("e2e/api-resources", "e2e", _e2e_api_resources),
        ("e2e/version", "e2e", _e2e_version),
        ("e2e/apply-kustomize-03", "e2e", _e2e_apply_kustomize_03),
        ("e2e/get-table", "e2e", _e2e_get_table),
        ("e2e/get-wide", "e2e", _e2e_get_wide),
        ("e2e/get-name", "e2e", _e2e_get_name),
        ("e2e/get-json", "e2e", _e2e_get_json),
        ("e2e/get-yaml", "e2e", _e2e_get_yaml),
        ("e2e/get-jsonpath", "e2e", _e2e_get_jsonpath),
        ("e2e/get-custom-columns", "e2e", _e2e_get_custom_columns),
        ("e2e/get-go-template", "e2e", _e2e_get_go_template),
        ("e2e/get-sort-by", "e2e", _e2e_get_sort_by),
        ("e2e/diff-clean", "e2e", _e2e_diff_clean),
        ("e2e/diff-modified", "e2e", _e2e_diff_modified),
        ("e2e/patch", "e2e", _e2e_patch),
        ("e2e/label", "e2e", _e2e_label),
        ("e2e/annotate", "e2e", _e2e_annotate),
        ("e2e/create-namespace", "e2e", _e2e_create_namespace),
        ("e2e/create-configmap", "e2e", _e2e_create_configmap),
        ("e2e/create-secret", "e2e", _e2e_create_secret),
        ("e2e/delete-ignore-not-found", "e2e", _e2e_delete_ignore_not_found),
        ("e2e/wait", "e2e", _e2e_wait),
        ("e2e/config-get-contexts", "e2e", _e2e_config_get_contexts),
        ("e2e/config-current-context", "e2e", _e2e_config_current_context),
        ("e2e/config-use-context", "e2e", _e2e_config_use_context),
        ("e2e/config-view", "e2e", _e2e_config_view),
    ])
    return entries


def all_test_ids() -> list[str]:
    return [entry[0] for entry in test_catalog()]


def _invoke_catalog_entry(ctx: SuiteContext, action: Any) -> None:
    if isinstance(action, tuple) and action and action[0] == "kustomize":
        _, name, build_rel, expect_success, expected_rel = action
        _kustomize_case_test(ctx, name, build_rel, expect_success, expected_rel)()
    elif callable(action):
        action(ctx)
    else:
        raise ConformanceError(f"invalid test action: {action!r}")


def run_suite(kctl: Path, go_kubectl: Path, golden_root: Path = GOLDEN_ROOT) -> dict[str, Any]:
    if not golden_root.is_dir():
        raise ConformanceError(f"golden corpus directory not found: {golden_root}")
    server = MockServer()
    server.start()
    tmpdir = Path(tempfile.mkdtemp(prefix="kctl-conformance-"))
    ctx = SuiteContext(kctl, go_kubectl, golden_root, tmpdir, server)
    _seed_default_objects(ctx)
    tests: list[dict[str, Any]] = []
    try:
        for test_id, track_key, action in test_catalog():
            started = time.monotonic()
            status = "pass"
            message = ""
            try:
                _invoke_catalog_entry(ctx, action)
            except TestFailure as exc:
                status = "fail"
                message = _cap(str(exc))
            except Exception as exc:  # noqa: BLE001 - harness boundary: record unexpected test error
                status = "fail"
                message = _cap(f"unexpected test error: {type(exc).__name__}: {exc}")
            duration_ms = round((time.monotonic() - started) * 1000.0, 3)
            tests.append({
                "id": test_id,
                "status": status,
                "track": LEDGER_TRACKS.get(track_key, track_key),
                "duration_ms": duration_ms,
                "message": message,
            })
    finally:
        server.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)
    tests.sort(key=lambda entry: entry["id"])
    report = {
        "schema_version": SCHEMA_VERSION,
        "suite": "gate-upstream-e2e",
        "kubernetes_version": KUBERNETES_VERSION,
        "kustomize_version": KUSTOMIZE_VERSION,
        "kctl": str(kctl),
        "go_kubectl": str(go_kubectl),
        "summary": summarize_report(tests),
        "tests": tests,
    }
    return report


# ---------------------------------------------------------------------------
# JUnit ingestion
# ---------------------------------------------------------------------------


def _normalize_junit_name(name: str) -> str:
    stripped = name.strip()
    while stripped.startswith("[It]"):
        stripped = stripped[4:].lstrip()
    return stripped


def parse_junit_xml(path: Path) -> dict[str, Any]:
    try:
        tree = ET.parse(path)
    except OSError as exc:
        raise ConformanceError(f"cannot read JUnit XML {path}: {exc}") from exc
    except ET.ParseError as exc:
        raise ConformanceError(f"invalid JUnit XML {path}: {exc}") from exc
    root = tree.getroot()
    aggregated: dict[str, dict[str, Any]] = {}

    def severity(status: str) -> int:
        return {"fail": 3, "skipped": 2, "pass": 1}.get(status, 0)

    for case in root.iter("testcase"):
        raw_name = (case.get("name") or "").strip()
        if not raw_name:
            continue
        test_id = _normalize_junit_name(raw_name)
        if not test_id:
            continue
        status_attr = (case.get("status") or "").strip().lower()
        failure = case.find("failure")
        error = case.find("error")
        skipped = case.find("skipped")
        if failure is not None or error is not None or status_attr in {
            "failed", "failure", "error", "errored", "interrupted", "aborted",
        }:
            status = "fail"
            node = failure if failure is not None else error
        elif skipped is not None or status_attr in {"skipped", "pending", "disabled"}:
            status = "skipped"
            node = skipped
        else:
            status = "pass"
            node = None
        message = ""
        if node is not None:
            message = (node.get("message") or "") + "\n" + (node.text or "")
        elif status != "pass":
            message = status_attr
        message = message.strip()
        if status == "pass" and status_attr not in ("", "passed", "pass", "success"):
            # Unknown explicit statuses are not safe to ratchet as passing.
            status = "fail"
            message = f"unknown JUnit testcase status {status_attr!r}"
        entry = {"id": test_id, "status": status, "message": _cap(message)}
        previous = aggregated.get(test_id)
        if previous is None or severity(status) > severity(previous["status"]):
            aggregated[test_id] = entry
    tests = sorted(aggregated.values(), key=lambda entry: entry["id"])
    return {
        "schema_version": SCHEMA_VERSION,
        "source": "junit",
        "junit": str(path),
        "summary": summarize_report(tests),
        "tests": tests,
    }


# ---------------------------------------------------------------------------
# Live-cluster E2E suite, JSON wire proxy, and JUnit output
# ---------------------------------------------------------------------------


class LiveTestSkipped(Exception):
    """Raised when a live-E2E test is intentionally skipped."""


LIVE_WIRE_MODES = ("protobuf", "json")
LIVE_APPLIED_CM = "app-config-772thmfk8t"
LIVE_APPLIED_SECRET = "app-secret-mtbbb5ct57"
LIVE_APPLIED_DEPLOY = "app"
LIVE_GOLDEN_OVERLAY = "kustomize/03-generators-hash/input/overlays/prod"
LIVE_RESOURCES = (
    ("configmap", LIVE_APPLIED_CM),
    ("secret", LIVE_APPLIED_SECRET),
    ("deployment", LIVE_APPLIED_DEPLOY),
)


def _dns_label(*parts: str, max_len: int = 63) -> str:
    raw = "-".join(parts).lower()
    cleaned = "".join(
        ch if (ch.isascii() and (ch.isalnum() or ch == "-")) else "-"
        for ch in raw
    )
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    cleaned = cleaned.strip("-")
    return cleaned[:max_len].rstrip("-") or "kctl-e2e"


def _yaml_scalar_field(text: str, key: str) -> str | None:
    match = re.search(rf"(?m)^\s*{re.escape(key)}:\s*(.*?)\s*$", text)
    if not match:
        return None
    value = match.group(1).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        value = value[1:-1]
    return value or None


def _resolve_kubeconfig_upstream(
    kctl: Path, kubeconfig: Path, env: dict[str, str], material_dir: Path
) -> dict[str, Any]:
    """Resolve active server/TLS/auth material from kubeconfig for the JSON wire proxy."""
    view = run_cmd(
        [str(kctl), "--kubeconfig", str(kubeconfig), "config", "view", "--minify", "--raw"],
        env=env,
    )
    if view.ok() and view.out.strip():
        text = view.out
    else:
        try:
            text = kubeconfig.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConformanceError(f"cannot read kubeconfig {kubeconfig}: {exc}") from exc
    server = _yaml_scalar_field(text, "server")
    if not server:
        raise ConformanceError(f"kubeconfig {kubeconfig} has no active cluster server")
    parsed = urllib.parse.urlsplit(server)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConformanceError(f"unsupported cluster server URL: {server!r}")
    material_dir.mkdir(parents=True, exist_ok=True)

    def materialize(prefix: str) -> str | None:
        data = _yaml_scalar_field(text, f"{prefix}-data")
        if data:
            target = material_dir / f"{prefix}.pem"
            try:
                target.write_bytes(base64.b64decode(data))
            except (ValueError, OSError) as exc:
                raise ConformanceError(f"invalid {prefix}-data in kubeconfig: {exc}") from exc
            return str(target)
        path = _yaml_scalar_field(text, prefix)
        if path:
            candidate = Path(path)
            if not candidate.is_absolute():
                candidate = kubeconfig.parent / candidate
            return str(candidate)
        return None

    insecure = (_yaml_scalar_field(text, "insecure-skip-tls-verify") or "").lower() == "true"
    return {
        "scheme": parsed.scheme,
        "host": parsed.hostname,
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "insecure": insecure,
        "ca_file": materialize("certificate-authority"),
        "client_cert": materialize("client-certificate"),
        "client_key": materialize("client-key"),
    }


class JsonForceProxy:
    """Local HTTP reverse proxy that strips protobuf from Accept so kctl uses JSON."""

    def __init__(self, upstream: dict[str, Any]) -> None:
        self.upstream = upstream
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.port: int | None = None
        self.rewritten = 0
        self.lock = threading.Lock()

    @property
    def base_url(self) -> str:
        if self.port is None:
            raise ConformanceError("JSON wire proxy has not been started")
        return f"http://127.0.0.1:{self.port}"

    def _rewrite_accept(self, value: str) -> str:
        kept: list[str] = []
        for part in value.split(","):
            token = part.strip()
            if not token:
                continue
            if "kubernetes.protobuf" in token.lower():
                with self.lock:
                    self.rewritten += 1
                continue
            kept.append(token)
        return ",".join(kept) if kept else "application/json"

    def _forward(
        self, method: str, path: str, headers: Any, body: bytes
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        up = self.upstream
        if up["scheme"] == "https":
            if up["insecure"]:
                context = ssl._create_unverified_context()
            else:
                context = ssl.create_default_context(cafile=up.get("ca_file"))
            if up.get("client_cert") and up.get("client_key"):
                context.load_cert_chain(up["client_cert"], up["client_key"])
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                up["host"], up["port"], timeout=60, context=context
            )
        else:
            conn = http.client.HTTPConnection(up["host"], up["port"], timeout=60)
        forwarded: dict[str, str] = {}
        for name, value in headers.items():
            lower = name.lower()
            if lower in {
                "host", "content-length", "connection", "proxy-connection",
                "transfer-encoding", "te", "trailer", "upgrade",
            }:
                continue
            if lower == "accept":
                forwarded["Accept"] = self._rewrite_accept(value)
                continue
            forwarded[name] = value
        if "Accept" not in forwarded:
            forwarded["Accept"] = "application/json"
        body_arg = body if (body or method in ("POST", "PUT", "PATCH")) else None
        try:
            conn.request(method, path, body=body_arg, headers=forwarded)
            response = conn.getresponse()
            payload = response.read()
            return response.status, response.getheaders(), payload
        finally:
            conn.close()

    def start(self) -> None:
        app = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
                return

            def _read_body(self) -> bytes:
                te = (self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in te:
                    chunks: list[bytes] = []
                    while True:
                        line = self.rfile.readline().strip()
                        if not line:
                            break
                        size_text = line.split(b";", 1)[0].strip()
                        try:
                            size = int(size_text, 16)
                        except ValueError:
                            break
                        if size == 0:
                            self.rfile.readline()
                            break
                        chunks.append(self.rfile.read(size))
                        self.rfile.read(2)
                    return b"".join(chunks)
                length_header = self.headers.get("Content-Length")
                try:
                    length = int(length_header) if length_header else 0
                except ValueError:
                    length = 0
                return self.rfile.read(length) if length > 0 else b""

            def _dispatch(self, method: str) -> None:
                body = self._read_body()
                try:
                    status, headers, payload = app._forward(
                        method, self.path, self.headers, body
                    )
                except Exception as exc:  # noqa: BLE001 - proxy must answer fail-closed
                    status = 502
                    headers = [("Content-Type", "application/json")]
                    payload = json.dumps(
                        _status_body(502, "BadGateway", f"json wire proxy error: {exc}")
                    ).encode("utf-8")
                self.send_response(status)
                for name, value in headers:
                    if name.lower() in {
                        "transfer-encoding", "content-length", "connection",
                        "keep-alive", "proxy-connection", "te", "trailer", "upgrade",
                    }:
                        continue
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if method != "HEAD":
                    try:
                        self.wfile.write(payload)
                    except BrokenPipeError:
                        pass

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch("GET")

            def do_HEAD(self) -> None:  # noqa: N802
                self._dispatch("HEAD")

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch("POST")

            def do_PUT(self) -> None:  # noqa: N802
                self._dispatch("PUT")

            def do_PATCH(self) -> None:  # noqa: N802
                self._dispatch("PATCH")

            def do_DELETE(self) -> None:  # noqa: N802
                self._dispatch("DELETE")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = int(self.httpd.server_address[1])
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, name="kctl-json-wire-proxy", daemon=True
        )
        self.thread.start()

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None


class LiveE2EContext:
    def __init__(
        self,
        kctl: Path,
        kubeconfig: Path,
        golden_root: Path,
        tmpdir: Path,
        wire_mode: str,
        namespace: str,
        proxy: JsonForceProxy | None = None,
        go_kubectl: Path | None = None,
    ) -> None:
        self.kctl = Path(kctl).resolve()
        self.kubeconfig = Path(kubeconfig).resolve()
        self.golden_root = golden_root
        self.tmpdir = tmpdir
        self.wire_mode = wire_mode
        self.namespace = namespace
        self.proxy = proxy
        self.go_kubectl = go_kubectl
        self.cache_dir = tmpdir / f"cache-{wire_mode}"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.symlink_dir = tmpdir / f"bin-{wire_mode}"
        self.symlink_dir.mkdir(parents=True, exist_ok=True)
        self.kubectl_symlink = self.symlink_dir / "kubectl"
        try:
            if self.kubectl_symlink.exists() or self.kubectl_symlink.is_symlink():
                self.kubectl_symlink.unlink()
            self.kubectl_symlink.symlink_to(self.kctl)
        except OSError as exc:
            raise ConformanceError(f"cannot create kubectl symlink: {exc}") from exc
        self.base_env = os.environ.copy()
        self.base_env["NO_COLOR"] = "1"

    def kctl_cmd(self, args: list[str], *, timeout: float = 60.0) -> CmdResult:
        argv = [
            str(self.kubectl_symlink),
            "--kubeconfig", str(self.kubeconfig),
            "--cache-dir", str(self.cache_dir),
        ]
        if self.proxy is not None:
            argv.extend(["--server", self.proxy.base_url])
        argv.extend(args)
        return run_cmd(argv, env=self.base_env, timeout=timeout)

    def go_cmd(self, args: list[str], *, timeout: float = 60.0) -> CmdResult:
        if self.go_kubectl is None:
            raise LiveTestSkipped("upstream Go kubectl not configured")
        return run_cmd(
            [str(self.go_kubectl), "--kubeconfig", str(self.kubeconfig), *args],
            env=self.base_env,
            timeout=timeout,
        )

    @property
    def probe_namespace(self) -> str:
        return _dns_label(self.namespace, "probe")

    def overlay_path(self) -> Path:
        return self.golden_root / LIVE_GOLDEN_OVERLAY


def _live_json_names(text: str) -> list[str]:
    doc = json.loads(text)
    if isinstance(doc, dict) and isinstance(doc.get("items"), list):
        items = doc["items"]
    elif isinstance(doc, dict):
        items = [doc]
    else:
        raise TestFailure(f"JSON output is not a Kubernetes object/List: {text[:300]!r}")
    names: list[str] = []
    for item in items:
        if isinstance(item, dict):
            name = (item.get("metadata") or {}).get("name")
            if name:
                names.append(str(name))
    return sorted(names)


def _live_version(ctx: LiveE2EContext) -> None:
    res = expect_ok(ctx.kctl_cmd(["version"]), "live kctl version")
    _require("Client Version:" in res.out, f"version output missing Client Version: {res.out!r}")
    server_line = _server_version_line(res.out)
    _require(
        server_line is not None and server_line.split(":", 1)[1].strip() != "",
        f"version output missing Server Version: {res.out!r}",
    )


def _live_api_versions(ctx: LiveE2EContext) -> None:
    res = expect_ok(ctx.kctl_cmd(["api-versions"]), "live kctl api-versions")
    versions = {line.strip() for line in res.out.splitlines() if line.strip()}
    _require("v1" in versions and "apps/v1" in versions,
             f"api-versions missing core/apps groups: {sorted(versions)[:20]}")


def _live_api_resources(ctx: LiveE2EContext) -> None:
    res = expect_ok(ctx.kctl_cmd(["api-resources"]), "live kctl api-resources")
    for token in ("NAME", "APIVERSION", "KIND", "configmaps", "secrets", "deployments"):
        _require(token in res.out, f"api-resources missing {token!r}: {res.out[:400]!r}")
    names = expect_ok(
        ctx.kctl_cmd(["api-resources", "-o", "name"]), "live kctl api-resources -o name"
    )
    listed = {line.strip() for line in names.out.splitlines() if line.strip()}
    for expected in ("configmaps", "secrets", "namespaces", "deployments.apps"):
        _require(expected in listed, f"api-resources -o name missing {expected!r}: {sorted(listed)[:30]}")


def _live_create_namespace(ctx: LiveE2EContext) -> None:
    probe = ctx.probe_namespace
    res = expect_ok(ctx.kctl_cmd(["create", "namespace", probe]), "live create namespace")
    _require("created" in res.out and probe in res.out,
             f"create namespace output mismatch: {res.out!r}")
    got = expect_ok(
        ctx.kctl_cmd(["get", "namespace", probe, "-o", "name"]), "live get created namespace"
    )
    _require(probe in got.out, f"created namespace not readable: {got.out!r}")


def _live_apply_kustomize_03(ctx: LiveE2EContext) -> None:
    overlay = ctx.overlay_path()
    res = expect_ok(
        ctx.kctl_cmd(["apply", "-k", str(overlay), "-n", ctx.namespace]),
        "live kctl apply -k golden 03",
    )
    for expected in (
        f"configmap/{LIVE_APPLIED_CM} created",
        f"secret/{LIVE_APPLIED_SECRET} created",
        f"deployment/{LIVE_APPLIED_DEPLOY} created",
    ):
        _require(expected in res.out, f"apply -k output missing {expected!r}: {res.out!r}")
    cm_key = expect_ok(
        ctx.kctl_cmd([
            "get", "configmap", LIVE_APPLIED_CM, "-n", ctx.namespace,
            "-o", "jsonpath={.data.SHARED_KEY}",
        ]),
        "live get applied configmap",
    )
    _require(cm_key.out.strip() == "from-overlay-literal",
             f"applied ConfigMap SHARED_KEY mismatch: {cm_key.out!r}")
    secret_type = expect_ok(
        ctx.kctl_cmd([
            "get", "secret", LIVE_APPLIED_SECRET, "-n", ctx.namespace,
            "-o", "jsonpath={.type}",
        ]),
        "live get applied secret",
    )
    _require(secret_type.out.strip() == "Opaque",
             f"applied Secret type mismatch: {secret_type.out!r}")
    deploy = expect_ok(
        ctx.kctl_cmd(["get", "deployment", LIVE_APPLIED_DEPLOY, "-n", ctx.namespace, "-o", "json"]),
        "live get applied deployment",
    )
    for ref in (LIVE_APPLIED_CM, LIVE_APPLIED_SECRET, "nginx:1.27.0"):
        _require(ref in deploy.out, f"applied Deployment missing {ref!r}: {deploy.out[:400]!r}")


def _live_get_table(ctx: LiveE2EContext) -> None:
    for resource, name in LIVE_RESOURCES:
        res = expect_ok(
            ctx.kctl_cmd(["get", resource, "-n", ctx.namespace, "-o", "table"]),
            f"live get {resource} -o table",
        )
        _require("NAME" in res.out and name in res.out,
                 f"get {resource} -o table missing name/header: {res.out!r}")


def _live_get_wide(ctx: LiveE2EContext) -> None:
    for resource, name in LIVE_RESOURCES:
        res = expect_ok(
            ctx.kctl_cmd(["get", resource, "-n", ctx.namespace, "-o", "wide"]),
            f"live get {resource} -o wide",
        )
        _require("NAME" in res.out and name in res.out,
                 f"get {resource} -o wide missing name/header: {res.out!r}")


def _live_get_json(ctx: LiveE2EContext) -> None:
    for resource, name in LIVE_RESOURCES:
        res = expect_ok(
            ctx.kctl_cmd(["get", resource, "-n", ctx.namespace, "-o", "json"]),
            f"live get {resource} -o json",
        )
        _require(_live_json_names(res.out) == [name],
                 f"get {resource} -o json names mismatch: {res.out[:400]!r}")


def _live_get_yaml(ctx: LiveE2EContext) -> None:
    for resource, name in LIVE_RESOURCES:
        res = expect_ok(
            ctx.kctl_cmd(["get", resource, "-n", ctx.namespace, "-o", "yaml"]),
            f"live get {resource} -o yaml",
        )
        _require("kind:" in res.out and name in res.out,
                 f"get {resource} -o yaml missing kind/name: {res.out[:400]!r}")


def _live_get_name(ctx: LiveE2EContext) -> None:
    for resource, name in LIVE_RESOURCES:
        res = expect_ok(
            ctx.kctl_cmd(["get", resource, "-n", ctx.namespace, "-o", "name"]),
            f"live get {resource} -o name",
        )
        names = {line.strip().split("/", 1)[-1] for line in res.out.splitlines() if line.strip()}
        _require(name in names, f"get {resource} -o name missing {name!r}: {res.out!r}")


def _live_get_jsonpath(ctx: LiveE2EContext) -> None:
    for resource, name in LIVE_RESOURCES:
        res = expect_ok(
            ctx.kctl_cmd([
                "get", resource, "-n", ctx.namespace,
                "-o", "jsonpath={.items[*].metadata.name}",
            ]),
            f"live get {resource} jsonpath",
        )
        _require(name in res.out.split(), f"get {resource} jsonpath missing {name!r}: {res.out!r}")


def _live_get_custom_columns(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd([
            "get", "deployment", "-n", ctx.namespace,
            "-o", "custom-columns=NAME:.metadata.name,REPLICAS:.spec.replicas",
        ]),
        "live get deployment custom-columns",
    )
    _require("NAME" in res.out and "REPLICAS" in res.out,
             f"custom-columns missing headers: {res.out!r}")
    _require(LIVE_APPLIED_DEPLOY in res.out and "1" in res.out.split(),
             f"custom-columns missing deployment values: {res.out!r}")


def _live_get_go_template(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd([
            "get", "deployment", "-n", ctx.namespace,
            "-o", "go-template={{range .items}}{{.metadata.name}}:{{.spec.replicas}} {{end}}",
        ]),
        "live get deployment go-template",
    )
    _require(f"{LIVE_APPLIED_DEPLOY}:1" in res.out,
             f"go-template output mismatch: {res.out!r}")


def _live_get_sort_by(ctx: LiveE2EContext) -> None:
    extras = ("live-sort-b", "live-sort-a")
    try:
        for name in extras:
            expect_ok(
                ctx.kctl_cmd([
                    "create", "configmap", name, "-n", ctx.namespace,
                    "--from-literal=sort=1",
                ]),
                f"live create sorting configmap {name}",
            )
        res = expect_ok(
            ctx.kctl_cmd([
                "get", "configmap", "-n", ctx.namespace,
                "-o", "jsonpath={.items[*].metadata.name}",
                "--sort-by=.metadata.name",
            ]),
            "live get configmaps --sort-by",
        )
        names = res.out.split()
        _require(names == sorted(names), f"--sort-by output not sorted: {names}")
        _require(all(name in names for name in extras),
                 f"--sort-by output missing probe configmaps: {names}")
    finally:
        for name in extras:
            ctx.kctl_cmd([
                "delete", "configmap", name, "-n", ctx.namespace, "--ignore-not-found",
            ])


def _live_diff_clean(ctx: LiveE2EContext) -> None:
    res = ctx.kctl_cmd(["diff", "-k", str(ctx.overlay_path()), "-n", ctx.namespace])
    _require(res.returncode == 0, f"diff -k clean exited {res.returncode}: {res.describe()}")
    _require(res.stdout == b"", f"diff -k clean emitted diff output: {res.out[:500]!r}")


def _live_diff_modified(ctx: LiveE2EContext) -> None:
    source = ctx.overlay_path().parent.parent
    copy_root = ctx.tmpdir / f"diff-modified-{ctx.wire_mode}"
    if copy_root.exists():
        shutil.rmtree(copy_root)
    shutil.copytree(source, copy_root)
    deployment_path = copy_root / "base" / "deployment.yaml"
    original = deployment_path.read_text(encoding="utf-8")
    _require("replicas: 1" in original, "golden 03 deployment fixture missing replicas: 1")
    deployment_path.write_text(
        original.replace("replicas: 1", "replicas: 3", 1), encoding="utf-8"
    )
    overlay = copy_root / "overlays" / "prod"
    res = ctx.kctl_cmd(["diff", "-k", str(overlay), "-n", ctx.namespace])
    _require(res.returncode == 1,
             f"diff -k modified must exit 1, got {res.returncode}: {res.describe()}")
    _require("--- live" in res.out and "+++ merged" in res.out and "@@" in res.out,
             f"diff -k modified missing unified headers: {res.out[:600]!r}")
    _require(any(line.startswith("-") and "replicas: 1" in line for line in res.out.splitlines()),
             f"diff -k modified missing replicas: 1 hunk: {res.out[:600]!r}")
    _require(any(line.startswith("+") and "replicas: 3" in line for line in res.out.splitlines()),
             f"diff -k modified missing replicas: 3 hunk: {res.out[:600]!r}")


def _live_describe_deploy(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd(["describe", "deployment/app", "-n", ctx.namespace]),
        "live describe deployment/app",
    )
    for token in ("Name:", LIVE_APPLIED_DEPLOY, "Replicas", "nginx:1.27.0"):
        _require(token in res.out, f"describe deployment missing {token!r}: {res.out[:800]!r}")


def _live_explain(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd(["explain", "deployment.spec.replicas"]),
        "live explain deployment.spec.replicas",
    )
    _require(bool(res.out.strip()) and "replicas" in res.out.lower(),
             f"explain output missing replicas schema: {res.out[:400]!r}")


def _live_scale_deploy(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd(["scale", "deployment/app", "--replicas=2", "-n", ctx.namespace]),
        "live scale deployment/app",
    )
    _require("scaled" in res.out, f"scale output mismatch: {res.out!r}")
    replicas = expect_ok(
        ctx.kctl_cmd([
            "get", "deployment/app", "-n", ctx.namespace, "-o", "jsonpath={.spec.replicas}",
        ]),
        "live get scaled replicas",
    )
    _require(replicas.out.strip() == "2", f"scaled replicas mismatch: {replicas.out!r}")


def _live_patch_deploy(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd([
            "patch", "deployment", LIVE_APPLIED_DEPLOY, "--type", "merge",
            "-p", '{"metadata":{"labels":{"patched":"true"}}}',
            "-n", ctx.namespace,
        ]),
        "live patch deployment",
    )
    _require("patched" in res.out, f"patch output mismatch: {res.out!r}")
    value = expect_ok(
        ctx.kctl_cmd([
            "get", "deployment", LIVE_APPLIED_DEPLOY, "-n", ctx.namespace,
            "-o", "jsonpath={.metadata.labels.patched}",
        ]),
        "live get patched label",
    )
    _require(value.out.strip() == "true", f"patch did not persist label: {value.out!r}")


def _live_label_deploy(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd([
            "label", "deployment", LIVE_APPLIED_DEPLOY, "tier=web", "-n", ctx.namespace,
        ]),
        "live label deployment",
    )
    _require("labeled" in res.out, f"label output mismatch: {res.out!r}")
    value = expect_ok(
        ctx.kctl_cmd([
            "get", "deployment", LIVE_APPLIED_DEPLOY, "-n", ctx.namespace,
            "-o", "jsonpath={.metadata.labels.tier}",
        ]),
        "live get label tier",
    )
    _require(value.out.strip() == "web", f"label did not persist tier=web: {value.out!r}")


def _live_annotate_deploy(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd([
            "annotate", "deployment", LIVE_APPLIED_DEPLOY, "owner=platform",
            "-n", ctx.namespace,
        ]),
        "live annotate deployment",
    )
    _require("annotated" in res.out, f"annotate output mismatch: {res.out!r}")
    value = expect_ok(
        ctx.kctl_cmd([
            "get", "deployment", LIVE_APPLIED_DEPLOY, "-n", ctx.namespace,
            "-o", "jsonpath={.metadata.annotations.owner}",
        ]),
        "live get annotation owner",
    )
    _require(value.out.strip() == "platform",
             f"annotate did not persist owner=platform: {value.out!r}")


def _live_rollout_pause(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd(["rollout", "pause", "deployment/app", "-n", ctx.namespace]),
        "live rollout pause",
    )
    _require("paused" in res.out, f"rollout pause output mismatch: {res.out!r}")
    paused = expect_ok(
        ctx.kctl_cmd([
            "get", "deployment/app", "-n", ctx.namespace, "-o", "jsonpath={.spec.paused}",
        ]),
        "live get paused",
    )
    _require(paused.out.strip() == "true", f"rollout pause did not set paused=true: {paused.out!r}")


def _live_rollout_resume(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd(["rollout", "resume", "deployment/app", "-n", ctx.namespace]),
        "live rollout resume",
    )
    _require("resumed" in res.out, f"rollout resume output mismatch: {res.out!r}")
    paused = expect_ok(
        ctx.kctl_cmd([
            "get", "deployment/app", "-n", ctx.namespace, "-o", "jsonpath={.spec.paused}",
        ]),
        "live get resumed",
    )
    # Upstream kube-apiserver omits spec.paused (omitempty) when false.
    _require(paused.out.strip() in ("", "false"),
             f"rollout resume did not clear paused: {paused.out!r}")


def _live_rollout_restart(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd(["rollout", "restart", "deployment/app", "-n", ctx.namespace]),
        "live rollout restart",
    )
    _require("restarted" in res.out, f"rollout restart output mismatch: {res.out!r}")
    doc = expect_ok(
        ctx.kctl_cmd(["get", "deployment/app", "-n", ctx.namespace, "-o", "json"]),
        "live get restarted deployment",
    )
    parsed = json.loads(doc.out)
    annotations = (
        (((parsed.get("spec") or {}).get("template") or {}).get("metadata") or {})
        .get("annotations") or {}
    )
    key = "kubectl.kubernetes.io/restartedAt"
    _require(isinstance(annotations, dict) and bool(annotations.get(key)),
             f"rollout restart did not set {key}: {annotations!r}")


def _live_auth_can_i(ctx: LiveE2EContext) -> None:
    res = expect_ok(
        ctx.kctl_cmd(["auth", "can-i", "list", "pods", "-n", ctx.namespace]),
        "live auth can-i list pods",
    )
    _require(res.out.strip().lower() in {"yes", "no"},
             f"auth can-i output mismatch: {res.out!r}")


def _live_interop_go_kubectl(ctx: LiveE2EContext) -> None:
    if ctx.go_kubectl is None:
        raise LiveTestSkipped("no --go-kubectl provided")
    if not (ctx.go_kubectl.is_file() and os.access(ctx.go_kubectl, os.X_OK)):
        raise LiveTestSkipped(f"upstream Go kubectl not executable at {ctx.go_kubectl}")
    checks = [
        ("configmap", LIVE_APPLIED_CM, ".data.SHARED_KEY", "from-overlay-literal"),
        ("secret", LIVE_APPLIED_SECRET, ".type", "Opaque"),
        ("deployment", LIVE_APPLIED_DEPLOY, ".spec.replicas", "2"),
        ("deployment", LIVE_APPLIED_DEPLOY, ".metadata.labels.patched", "true"),
        ("deployment", LIVE_APPLIED_DEPLOY, ".metadata.labels.tier", "web"),
        ("deployment", LIVE_APPLIED_DEPLOY, ".metadata.annotations.owner", "platform"),
        ("deployment", LIVE_APPLIED_DEPLOY,
         ".spec.template.spec.containers[0].image", "nginx:1.27.0"),
    ]
    for resource, name, expr, expected in checks:
        go = expect_ok(
            ctx.go_cmd([
                "get", resource, name, "-n", ctx.namespace,
                "-o", f"jsonpath={{{expr}}}",
            ]),
            f"go kubectl get {resource}/{name} {expr}",
        )
        _require(go.out.strip() == expected,
                 f"go kubectl observed {resource}/{name} {expr}={go.out.strip()!r}, "
                 f"expected {expected!r} (kctl applied state mismatch)")

        kctl = expect_ok(
            ctx.kctl_cmd([
                "get", resource, name, "-n", ctx.namespace,
                "-o", f"jsonpath={{{expr}}}",
            ]),
            f"kctl get {resource}/{name} {expr}",
        )
        _require(kctl.out.strip() == go.out.strip(),
                 f"kctl/go state mismatch for {resource}/{name} {expr}: "
                 f"kctl={kctl.out.strip()!r} go={go.out.strip()!r}")


def _live_delete_ignore_not_found(ctx: LiveE2EContext) -> None:
    for resource, name in (("configmap", LIVE_APPLIED_CM), ("secret", LIVE_APPLIED_SECRET)):
        deleted = expect_ok(
            ctx.kctl_cmd(["delete", resource, name, "-n", ctx.namespace]),
            f"live delete {resource}/{name}",
        )
        _require("deleted" in deleted.out and name in deleted.out,
                 f"delete output mismatch: {deleted.out!r}")
        gone = ctx.kctl_cmd(["get", resource, name, "-n", ctx.namespace])
        _require(gone.returncode != 0,
                 f"deleted {resource}/{name} still readable: {gone.out!r}")
        ignored = ctx.kctl_cmd([
            "delete", resource, name, "-n", ctx.namespace, "--ignore-not-found",
        ])
        _require(ignored.returncode == 0,
                 f"delete --ignore-not-found failed: {ignored.describe()}")
        missing = ctx.kctl_cmd(["delete", resource, name, "-n", ctx.namespace])
        _require(missing.returncode != 0,
                 f"delete of missing {resource}/{name} must fail without --ignore-not-found")


def _live_delete_namespace(ctx: LiveE2EContext) -> None:
    _delete_namespace_and_wait(ctx, ctx.probe_namespace, timeout=60.0, required_output=True)


def _delete_namespace_and_wait(
    ctx: LiveE2EContext,
    namespace: str,
    *,
    timeout: float,
    required_output: bool,
) -> None:
    deleted = ctx.kctl_cmd(
        ["delete", "namespace", namespace, "--ignore-not-found"], timeout=30.0
    )
    if required_output:
        expect_ok(deleted, f"delete namespace {namespace}")
        _require("deleted" in deleted.out and namespace in deleted.out,
                 f"delete namespace output mismatch: {deleted.out!r}")
    deadline = time.monotonic() + timeout
    while True:
        check = ctx.kctl_cmd(
            ["get", "namespace", namespace, "-o", "name"], timeout=30.0
        )
        if check.returncode != 0:
            return
        if time.monotonic() >= deadline:
            raise TestFailure(
                f"namespace {namespace} still present after delete: {check.out!r}"
            )
        time.sleep(0.25)


def live_e2e_catalog() -> list[tuple[str, Callable[[LiveE2EContext], None]]]:
    return [
        ("version", _live_version),
        ("api-versions", _live_api_versions),
        ("api-resources", _live_api_resources),
        ("create-namespace", _live_create_namespace),
        ("apply-kustomize-03", _live_apply_kustomize_03),
        ("get-table", _live_get_table),
        ("get-wide", _live_get_wide),
        ("get-json", _live_get_json),
        ("get-yaml", _live_get_yaml),
        ("get-name", _live_get_name),
        ("get-jsonpath", _live_get_jsonpath),
        ("get-custom-columns", _live_get_custom_columns),
        ("get-go-template", _live_get_go_template),
        ("get-sort-by", _live_get_sort_by),
        ("diff-clean", _live_diff_clean),
        ("diff-modified", _live_diff_modified),
        ("describe-deploy", _live_describe_deploy),
        ("explain-deployment", _live_explain),
        ("scale-deploy", _live_scale_deploy),
        ("patch-deploy", _live_patch_deploy),
        ("label-deploy", _live_label_deploy),
        ("annotate-deploy", _live_annotate_deploy),
        ("rollout-pause", _live_rollout_pause),
        ("rollout-resume", _live_rollout_resume),
        ("rollout-restart", _live_rollout_restart),
        ("auth-can-i", _live_auth_can_i),
        ("interop-go-kubectl", _live_interop_go_kubectl),
        ("delete-ignore-not-found", _live_delete_ignore_not_found),
        ("delete-namespace", _live_delete_namespace),
    ]


def run_live_e2e(
    kctl: Path,
    kubeconfig: Path,
    *,
    namespace_prefix: str = "kctl-e2e",
    go_kubectl: Path | None = None,
    golden_root: Path = GOLDEN_ROOT,
) -> dict[str, Any]:
    kctl = Path(kctl)
    kubeconfig = Path(kubeconfig)
    if not kctl.is_file():
        raise ConformanceError(f"kctl binary not found: {kctl}")
    if not kubeconfig.is_file():
        raise ConformanceError(f"kubeconfig not found: {kubeconfig}")
    if go_kubectl is not None:
        go_kubectl = Path(go_kubectl)
        if not (go_kubectl.is_file() and os.access(go_kubectl, os.X_OK)):
            raise ConformanceError(f"go kubectl not executable: {go_kubectl}")
    if not golden_root.is_dir():
        raise ConformanceError(f"golden corpus directory not found: {golden_root}")

    tmpdir = Path(tempfile.mkdtemp(prefix="kctl-live-e2e-"))
    proxies: list[JsonForceProxy] = []
    cleanup_targets: list[tuple[LiveE2EContext, str]] = []
    tests: list[dict[str, Any]] = []
    try:
        upstream: dict[str, Any] | None = None
        base_prefix = _dns_label(namespace_prefix)[:40].rstrip("-") or "kctl-e2e"
        for wire in LIVE_WIRE_MODES:
            token = os.urandom(4).hex()
            tag = "pb" if wire == "protobuf" else "js"
            namespace = _dns_label(f"{base_prefix}-{token}-{tag}")
            proxy: JsonForceProxy | None = None
            if wire == "json":
                if upstream is None:
                    env = os.environ.copy()
                    env["NO_COLOR"] = "1"
                    upstream = _resolve_kubeconfig_upstream(
                        kctl, kubeconfig, env, tmpdir / "proxy-material"
                    )
                proxy = JsonForceProxy(upstream)
                proxy.start()
                proxies.append(proxy)
            ctx = LiveE2EContext(
                kctl, kubeconfig, golden_root, tmpdir, wire, namespace,
                proxy=proxy, go_kubectl=go_kubectl,
            )
            cleanup_targets.append((ctx, namespace))
            created = ctx.kctl_cmd(["create", "namespace", namespace], timeout=60.0)
            if created.returncode != 0:
                raise ConformanceError(
                    f"failed to create isolated namespace {namespace}: {created.describe()}"
                )
            for name, test_fn in live_e2e_catalog():
                started = time.monotonic()
                status = "pass"
                message = ""
                try:
                    test_fn(ctx)
                except LiveTestSkipped as exc:
                    status = "skipped"
                    message = str(exc)
                except TestFailure as exc:
                    status = "fail"
                    message = _cap(str(exc))
                except Exception as exc:  # noqa: BLE001 - harness boundary
                    status = "fail"
                    message = _cap(f"unexpected test error: {type(exc).__name__}: {exc}")
                duration_ms = round((time.monotonic() - started) * 1000.0, 3)
                tests.append({
                    "id": f"live-e2e/{wire}/{name}",
                    "status": status,
                    "track": "live-e2e",
                    "wire": wire,
                    "namespace": namespace,
                    "duration_ms": duration_ms,
                    "message": message,
                })
    finally:
        for ctx, namespace in reversed(cleanup_targets):
            try:
                _delete_namespace_and_wait(
                    ctx, namespace, timeout=90.0, required_output=False
                )
            except Exception as exc:  # noqa: BLE001 - cleanup best effort but reported
                print(
                    f"live-e2e warning: failed to delete namespace {namespace}: {exc}",
                    file=sys.stderr,
                )
        for proxy in reversed(proxies):
            proxy.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)

    tests.sort(key=lambda entry: entry["id"])
    return {
        "schema_version": SCHEMA_VERSION,
        "suite": "kctl-live-e2e",
        "kctl": str(kctl),
        "kubeconfig": str(kubeconfig),
        "namespace_prefix": namespace_prefix,
        "go_kubectl": str(go_kubectl) if go_kubectl is not None else None,
        "wire_modes": list(LIVE_WIRE_MODES),
        "summary": summarize_report(tests),
        "tests": tests,
    }


def write_junit_xml(
    report: dict[str, Any], path: Path, suite_name: str = "kctl-live-e2e"
) -> None:
    tests = report.get("tests") or []
    failures = sum(1 for entry in tests if entry.get("status") == "fail")
    skipped = sum(1 for entry in tests if entry.get("status") == "skipped")
    total_time = sum(float(entry.get("duration_ms", 0.0)) for entry in tests) / 1000.0
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", {
        "name": suite_name,
        "tests": str(len(tests)),
        "failures": str(failures),
        "errors": "0",
        "skipped": str(skipped),
        "time": f"{total_time:.3f}",
    })
    for entry in tests:
        status = entry.get("status", "pending")
        status_attr = "failed" if status == "fail" else ("skipped" if status == "skipped" else "passed")
        case = ET.SubElement(suite, "testcase", {
            "classname": suite_name,
            "name": str(entry["id"]),
            "time": f"{float(entry.get('duration_ms', 0.0)) / 1000.0:.3f}",
            "status": status_attr,
        })
        if status == "fail":
            message = str(entry.get("message") or "failed")
            first_line = message.splitlines()[0][:300] if message.splitlines() else message[:300]
            failure = ET.SubElement(case, "failure", {"message": first_line})
            failure.text = message
        elif status == "skipped":
            ET.SubElement(case, "skipped", {"message": str(entry.get("message") or "skipped")})
    ET.indent(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------


def write_report_if_requested(report: dict[str, Any], path: str | None) -> None:
    if not path:
        return
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def cmd_run(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger)
    ledger = load_ledger(ledger_path)
    kctl_path = Path(args.kctl)
    go_path = Path(args.go_kubectl)
    golden_root = Path(args.golden_root) if args.golden_root else GOLDEN_ROOT
    report = run_suite(kctl_path, go_path, golden_root)
    report["newly_passing"] = []
    evaluation = evaluate_ratchet(ledger, report)
    report["newly_passing"] = evaluation["newly_passing"]
    report["regressions"] = [item["id"] for item in evaluation["regressions"]]
    write_report_if_requested(report, args.report)
    print_evaluation(evaluation, report)
    if evaluation["regressions"]:
        return 1
    if args.promote:
        flipped = promote_ledger(ledger, evaluation["newly_passing"])
        write_ledger(ledger_path, ledger)
        if flipped:
            print(f"conformance: promoted {flipped} pending test(s) to pass in {ledger_path}")
        else:
            print(f"conformance: ledger unchanged (0 new passes) at {ledger_path}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    ledger = load_ledger(Path(args.ledger))
    try:
        raw_report = Path(args.report).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConformanceError(f"cannot read report {args.report}: {exc}") from exc
    try:
        report = json.loads(raw_report)
    except json.JSONDecodeError as exc:
        raise ConformanceError(f"invalid JSON report {args.report}: {exc}") from exc
    validate_report(report, str(args.report))
    evaluation = evaluate_ratchet(ledger, report)
    print_evaluation(evaluation, report, prefix="conformance check")
    return 1 if evaluation["regressions"] else 0


def cmd_ingest_junit(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger)
    ledger = load_ledger(ledger_path)
    report = parse_junit_xml(Path(args.junit))
    evaluation = evaluate_ratchet(ledger, report)
    report["newly_passing"] = evaluation["newly_passing"]
    report["regressions"] = [item["id"] for item in evaluation["regressions"]]
    write_report_if_requested(report, args.report)
    print_evaluation(evaluation, report, prefix="conformance junit")
    if evaluation["regressions"]:
        return 1
    if args.promote:
        flipped = promote_ledger(ledger, evaluation["newly_passing"])
        write_ledger(ledger_path, ledger)
        if flipped:
            print(f"conformance junit: promoted {flipped} pending test(s) to pass in {ledger_path}")
        else:
            print(f"conformance junit: ledger unchanged (0 new passes) at {ledger_path}")
    return 0


def cmd_live_e2e(args: argparse.Namespace) -> int:
    report = run_live_e2e(
        Path(args.kctl),
        Path(args.kubeconfig),
        namespace_prefix=args.namespace_prefix,
        go_kubectl=Path(args.go_kubectl) if args.go_kubectl else None,
    )
    if args.junit_out:
        write_junit_xml(report, Path(args.junit_out))
    write_report_if_requested(report, args.report)
    summary = report["summary"]
    print(
        f"live-e2e: {summary['pass']} pass / {summary['fail']} fail / "
        f"{summary['skipped']} skipped / {summary['total']} total"
    )
    failing = [entry for entry in report["tests"] if entry["status"] == "fail"]
    if failing:
        print(f"live-e2e: FAILURES ({len(failing)}):", file=sys.stderr)
        for entry in failing:
            print(f"  FAIL {entry['id']}: {entry['message']}", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ratchet.py",
        description="Differential & conformance monotonic pass-only ratchet harness for kctl.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="run the differential/E2E suite against kctl")
    run_parser.add_argument("--kctl", default=str(DEFAULT_KCTL),
                            help="path to compiled kctl binary (default: kubectl/target/forge/release/kctl)")
    run_parser.add_argument("--go-kubectl", default=DEFAULT_GO_KUBECTL,
                            help="path to upstream Go kubectl for differential comparison")
    run_parser.add_argument("--ledger", default=str(DEFAULT_LEDGER),
                            help="path to monotonic conformance ledger TOML")
    run_parser.add_argument("--report", default=None,
                            help="optional path to write JSON conformance report")
    run_parser.add_argument("--promote", action="store_true",
                            help="promote newly passing pending ledger entries to pass")
    run_parser.add_argument("--golden-root", default=None,
                            help=argparse.SUPPRESS)
    run_parser.set_defaults(func=cmd_run)

    check_parser = subparsers.add_parser("check", help="offline ledger/report ratchet check")
    check_parser.add_argument("--ledger", required=True, help="path to ledger TOML")
    check_parser.add_argument("--report", required=True, help="path to saved JSON report")
    check_parser.set_defaults(func=cmd_check)

    junit_parser = subparsers.add_parser("ingest-junit", help="ingest upstream JUnit XML into ratchet")
    junit_parser.add_argument("--junit", required=True, help="path to JUnit XML results")
    junit_parser.add_argument("--ledger", required=True, help="path to ledger TOML")
    junit_parser.add_argument("--promote", action="store_true",
                              help="promote newly passing pending ledger entries to pass")
    junit_parser.add_argument("--report", default=None,
                              help="optional path to write JSON report for check")
    junit_parser.set_defaults(func=cmd_ingest_junit)

    live_parser = subparsers.add_parser(
        "live-e2e",
        help="run black-box live-cluster E2E suite (protobuf + JSON) with JUnit output",
    )
    live_parser.add_argument("--kctl", default=str(DEFAULT_KCTL),
                             help="path to compiled kctl binary")
    live_parser.add_argument("--kubeconfig", required=True,
                             help="kubeconfig path for the target live cluster")
    live_parser.add_argument("--namespace-prefix", default="kctl-e2e",
                             help="prefix for fresh isolated temporary namespaces")
    live_parser.add_argument("--go-kubectl", default=None,
                             help="optional upstream Go kubectl for live interop cross-checks "
                                  "(e.g. /usr/local/bin/kubectl)")
    live_parser.add_argument("--junit-out", default=None,
                             help="optional path to write JUnit XML results")
    live_parser.add_argument("--report", default=None,
                             help="optional path to write JSON conformance report")
    live_parser.set_defaults(func=cmd_live_e2e)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ConformanceError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
