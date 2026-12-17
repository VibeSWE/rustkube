#!/usr/bin/env python3
"""Verify the golden corpus: manifest checksums, Kustomize replay, vector schemas.

Python 3 stdlib-only. Exits 0 only when every manifest checksum matches, every
Kustomize golden output (positive bytes and normalized negative errors) is
reproduced by upstream `/usr/local/bin/kubectl kustomize`, and all JSON vector
files pass schema/coverage validation.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import record

GOLDEN_ROOT = record.GOLDEN_ROOT


def add_error(errors: list[str], message: str) -> None:
    """Append a validation error."""
    errors.append(message)


def sha256_file(path: Path) -> str:
    """Return lowercase SHA-256 digest of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path, errors: list[str]) -> object | None:
    """Load a JSON file, recording an error on failure."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        add_error(errors, f"missing JSON file: {path.relative_to(GOLDEN_ROOT)}")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        add_error(errors, f"invalid JSON {path.relative_to(GOLDEN_ROOT)}: {exc}")
    return None


def first_difference(expected: bytes, actual: bytes) -> str:
    """Describe the first byte difference between two byte strings."""
    limit = min(len(expected), len(actual))
    for index in range(limit):
        if expected[index] != actual[index]:
            start = max(0, index - 20)
            end = index + 40
            return (
                f"first difference at byte {index}: "
                f"expected {expected[start:end]!r}, got {actual[start:end]!r}"
            )
    if len(expected) != len(actual):
        return f"length mismatch: expected {len(expected)} bytes, got {len(actual)} bytes"
    return "byte sequences differ"


def walk_values(value: object):
    """Yield every value in a nested JSON-compatible structure."""
    yield value
    if isinstance(value, dict):
        for item in value.values():
            yield from walk_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_values(item)


def contains_scalar(value: object, predicate) -> bool:
    """Return True if any nested scalar satisfies predicate."""
    return any(predicate(item) for item in walk_values(value))


def validate_manifest(errors: list[str]) -> dict | None:
    """Validate manifest schema, file checksum coverage and case index."""
    manifest_path = GOLDEN_ROOT / "manifest.json"
    payload = load_json(manifest_path, errors)
    if payload is None:
        return None
    if not isinstance(payload, dict):
        add_error(errors, "manifest.json: top-level value must be an object")
        return None

    if payload.get("schema_version") != 1:
        add_error(errors, "manifest.json: schema_version must be 1")

    upstream = payload.get("upstream")
    if not isinstance(upstream, dict):
        add_error(errors, "manifest.json: upstream must be an object")
    else:
        for key in ("kubectl_version", "kustomize_version"):
            value = upstream.get(key)
            if not isinstance(value, str) or not value.strip():
                add_error(errors, f"manifest.json: upstream.{key} must be a non-empty string")

    files = payload.get("files")
    if not isinstance(files, dict) or not files:
        add_error(errors, "manifest.json: files must be a non-empty object")
        files = {}

    for rel, digest in files.items():
        if not isinstance(rel, str) or not rel:
            add_error(errors, "manifest.json: files contains non-string path")
            continue
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            add_error(errors, f"manifest.json: unsafe path in files: {rel!r}")
            continue
        if not isinstance(digest, str) or len(digest) != 64 or any(
            ch not in "0123456789abcdef" for ch in digest
        ):
            add_error(errors, f"manifest.json: invalid sha256 for {rel}")
            continue
        target = GOLDEN_ROOT / rel
        if not target.is_file():
            add_error(errors, f"manifest.json: missing file listed in manifest: {rel}")
            continue
        actual_digest = sha256_file(target)
        if actual_digest != digest:
            add_error(
                errors,
                f"manifest checksum mismatch for {rel}: "
                f"recorded {digest}, actual {actual_digest}",
            )

    actual_files = {rel for _, rel in record.iter_golden_files()}
    manifest_files = set(files.keys())
    for rel in sorted(actual_files - manifest_files):
        add_error(errors, f"unmanifested golden file present: {rel}")
    for rel in sorted(manifest_files - actual_files):
        add_error(errors, f"manifest lists file that no longer exists: {rel}")

    cases = payload.get("kustomize_cases")
    if not isinstance(cases, list):
        add_error(errors, "manifest.json: kustomize_cases must be a list")
        return payload

    expected_names = [str(spec["name"]) for spec in record.KUSTOMIZE_CASES]
    seen_names: set[str] = set()
    for entry in cases:
        if not isinstance(entry, dict):
            add_error(errors, "manifest.json: kustomize_cases entry must be an object")
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            add_error(errors, "manifest.json: kustomize_cases entry missing name")
            continue
        if name in seen_names:
            add_error(errors, f"manifest.json: duplicate kustomize case {name}")
        seen_names.add(name)
        spec = next((s for s in record.KUSTOMIZE_CASES if s["name"] == name), None)
        if spec is None:
            add_error(errors, f"manifest.json: unexpected kustomize case {name}")
            continue
        if entry.get("build_path") != spec["build_path"]:
            add_error(errors, f"manifest.json: build_path mismatch for {name}")
        if entry.get("expect_success") is not bool(spec["expect_success"]):
            add_error(errors, f"manifest.json: expect_success mismatch for {name}")
        expected_suffix = "expected.yaml" if spec["expect_success"] else "expected_error.json"
        expected_file = f"kustomize/{name}/{expected_suffix}"
        if entry.get("expected_file") != expected_file:
            add_error(errors, f"manifest.json: expected_file mismatch for {name}")
            continue
        expected_path = GOLDEN_ROOT / expected_file
        if not expected_path.is_file():
            add_error(errors, f"manifest.json: missing recorded output {expected_file}")
        elif entry.get("sha256") != sha256_file(expected_path):
            add_error(errors, f"manifest.json: recorded output sha256 mismatch for {name}")

    if set(expected_names) != seen_names:
        missing = sorted(set(expected_names) - seen_names)
        extra = sorted(seen_names - set(expected_names))
        add_error(
            errors,
            f"manifest.json: kustomize_cases coverage mismatch missing={missing} extra={extra}",
        )
    return payload


def verify_upstream_versions(manifest: dict, errors: list[str]) -> None:
    """Verify current upstream versions exactly match the manifest pins."""
    try:
        current = record.get_upstream_info()
    except Exception as exc:  # noqa: BLE001 - validation boundary
        add_error(errors, f"cannot query upstream kubectl version: {exc}")
        return
    upstream = manifest.get("upstream")
    if not isinstance(upstream, dict):
        return
    for key in ("kubectl_version", "kustomize_version"):
        recorded = upstream.get(key)
        if current.get(key) != recorded:
            add_error(
                errors,
                f"upstream {key} mismatch: manifest={recorded!r}, current={current.get(key)!r}",
            )


def verify_kustomize_replay(errors: list[str]) -> int:
    """Replay every Kustomize case and compare byte-for-byte with recorded goldens."""
    kustomize_root = GOLDEN_ROOT / "kustomize"
    expected_dirs = sorted(str(spec["name"]) for spec in record.KUSTOMIZE_CASES)
    if kustomize_root.is_dir():
        actual_dirs = sorted(p.name for p in kustomize_root.iterdir() if p.is_dir())
        if actual_dirs != expected_dirs:
            add_error(
                errors,
                f"kustomize case directory mismatch: expected={expected_dirs} actual={actual_dirs}",
            )
    else:
        add_error(errors, "missing kustomize directory")
        return 0

    verified = 0
    for spec in record.KUSTOMIZE_CASES:
        name = str(spec["name"])
        build_path = GOLDEN_ROOT / str(spec["build_path"])
        case_root = kustomize_root / name
        try:
            proc = record.run_kustomize(build_path)
        except Exception as exc:  # noqa: BLE001 - validation boundary
            add_error(errors, f"{name}: unable to run upstream kubectl kustomize: {exc}")
            continue

        if spec["expect_success"]:
            expected_path = case_root / "expected.yaml"
            stale_error = case_root / "expected_error.json"
            if proc.returncode != 0:
                add_error(
                    errors,
                    f"{name}: upstream failed with exit {proc.returncode}: "
                    f"{record.normalize_text(proc.stderr).strip()}",
                )
                continue
            if proc.stderr:
                add_error(
                    errors,
                    f"{name}: upstream emitted stderr on success: "
                    f"{record.normalize_text(proc.stderr).strip()}",
                )
            if not expected_path.is_file():
                add_error(errors, f"{name}: missing expected.yaml")
                continue
            expected_bytes = expected_path.read_bytes()
            if proc.stdout != expected_bytes:
                add_error(
                    errors,
                    f"{name}: expected.yaml mismatch: {first_difference(expected_bytes, proc.stdout)}",
                )
                continue
            if stale_error.exists():
                add_error(errors, f"{name}: stale expected_error.json present")
            verified += 1
        else:
            expected_path = case_root / "expected_error.json"
            stale_yaml = case_root / "expected.yaml"
            if proc.returncode == 0:
                add_error(errors, f"{name}: upstream unexpectedly succeeded")
                continue
            if not expected_path.is_file():
                add_error(errors, f"{name}: missing expected_error.json")
                continue
            expected_bytes = expected_path.read_bytes()
            error_record = record.build_expected_error(name, build_path, proc)
            actual_bytes = record.serialize_error_record(error_record)
            if expected_bytes != actual_bytes:
                add_error(
                    errors,
                    f"{name}: expected_error.json mismatch: "
                    f"{first_difference(expected_bytes, actual_bytes)}",
                )
                continue
            try:
                parsed_error = json.loads(expected_bytes)
                if not isinstance(parsed_error.get("stderr"), str) or not parsed_error["stderr"].strip():
                    add_error(errors, f"{name}: expected_error.json stderr must be non-empty")
                    continue
                if parsed_error.get("exit_code") in (0, None):
                    add_error(errors, f"{name}: expected_error.json exit_code must be non-zero")
                    continue
            except (json.JSONDecodeError, AttributeError) as exc:
                add_error(errors, f"{name}: invalid expected_error.json: {exc}")
                continue
            if stale_yaml.exists():
                add_error(errors, f"{name}: stale expected.yaml present")
            verified += 1
    return verified


def validate_yaml_vectors(errors: list[str]) -> int:
    """Validate yaml/cases.json schema and required feature coverage."""
    path = GOLDEN_ROOT / "yaml" / "cases.json"
    data = load_json(path, errors)
    if not isinstance(data, dict):
        return 0
    if data.get("schema_version") != 1:
        add_error(errors, "yaml/cases.json: schema_version must be 1")
    if not isinstance(data.get("source"), str) or not data["source"].strip():
        add_error(errors, "yaml/cases.json: source must be non-empty string")
    cases = data.get("cases")
    if not isinstance(cases, list) or len(cases) < 5:
        add_error(errors, "yaml/cases.json: cases must be a list with at least 5 entries")
        return 0

    seen: set[str] = set()
    categories: set[str] = set()
    for index, case in enumerate(cases):
        prefix = f"yaml/cases.json[{index}]"
        if not isinstance(case, dict):
            add_error(errors, f"{prefix}: case must be an object")
            continue
        name = case.get("name")
        if not isinstance(name, str) or not name:
            add_error(errors, f"{prefix}: name must be non-empty string")
        elif name in seen:
            add_error(errors, f"{prefix}: duplicate case name {name}")
        else:
            seen.add(name)
        category = case.get("category")
        if not isinstance(category, str) or not category:
            add_error(errors, f"{prefix}: category must be non-empty string")
        else:
            categories.add(category)
        yaml_text = case.get("yaml")
        if not isinstance(yaml_text, str) or not yaml_text.strip():
            add_error(errors, f"{prefix}: yaml must be non-empty string")
            yaml_text = ""
        expect_error = case.get("expect_error")
        if not isinstance(expect_error, bool):
            add_error(errors, f"{prefix}: expect_error must be boolean")
            continue

        if expect_error:
            if "expected_documents" in case:
                add_error(errors, f"{prefix}: error case must not include expected_documents")
            if "&" not in yaml_text or "*" not in yaml_text:
                add_error(errors, f"{prefix}: billion-laughs vector must contain anchors and aliases")
            contract = case.get("error_contract")
            if not isinstance(contract, str) or not contract:
                add_error(errors, f"{prefix}: error_contract must be non-empty string")
            limits = case.get("limits")
            if not isinstance(limits, dict) or not all(
                isinstance(limits.get(key), int) and limits[key] > 0
                for key in ("max_aliases", "max_depth", "max_document_bytes")
            ):
                add_error(errors, f"{prefix}: limits must define positive bounds")
            continue

        docs = case.get("expected_documents")
        if not isinstance(docs, list) or not docs or not all(isinstance(d, dict) for d in docs):
            add_error(errors, f"{prefix}: expected_documents must be non-empty object list")
            continue
        if category == "multi-doc":
            if len(docs) < 2 or yaml_text.count("---") < 2:
                add_error(errors, f"{prefix}: multi-doc case must contain at least two documents")
        elif category == "anchors-aliases":
            if "&" not in yaml_text or "*" not in yaml_text:
                add_error(errors, f"{prefix}: anchors-aliases case must exercise & and *")
            if not contains_scalar(docs, lambda v: isinstance(v, str) and "anchors-resolve" in v):
                add_error(errors, f"{prefix}: anchors-aliases expected output missing resolved value")
        elif category == "merge-keys":
            if "<<" not in yaml_text or "*" not in yaml_text:
                add_error(errors, f"{prefix}: merge-keys case must exercise << and alias")
            if not contains_scalar(docs, lambda v: isinstance(v, str) and v == "override"):
                add_error(errors, f"{prefix}: merge-keys expected output missing override value")
        elif category == "scalar-typing":
            if not contains_scalar(docs, lambda v: type(v) is str and v == "on"):
                add_error(errors, f"{prefix}: scalar-typing missing quoted string 'on'")
            if not contains_scalar(docs, lambda v: type(v) is str and v == "0123"):
                add_error(errors, f"{prefix}: scalar-typing missing quoted string '0123'")
            if not contains_scalar(docs, lambda v: type(v) is bool and v is True):
                add_error(errors, f"{prefix}: scalar-typing missing boolean true")
            if not contains_scalar(docs, lambda v: v is None):
                add_error(errors, f"{prefix}: scalar-typing missing null")
            if not contains_scalar(docs, lambda v: type(v) is int and v == 83):
                add_error(errors, f"{prefix}: scalar-typing missing YAML 1.1 octal 83")

    required = {"multi-doc", "anchors-aliases", "merge-keys", "scalar-typing", "billion-laughs"}
    missing = sorted(required - categories)
    if missing:
        add_error(errors, f"yaml/cases.json: missing required categories {missing}")
    return len(cases)


def validate_patch_vectors(errors: list[str]) -> int:
    """Validate patch/cases.json schema and required patch-mode coverage."""
    path = GOLDEN_ROOT / "patch" / "cases.json"
    data = load_json(path, errors)
    if not isinstance(data, dict):
        return 0
    if data.get("schema_version") != 1:
        add_error(errors, "patch/cases.json: schema_version must be 1")
    if not isinstance(data.get("source"), str) or not data["source"].strip():
        add_error(errors, "patch/cases.json: source must be non-empty string")
    if data.get("last_applied_annotation") != "kubectl.kubernetes.io/last-applied-configuration":
        add_error(errors, "patch/cases.json: last_applied_annotation is not the Kubernetes key")
    cases = data.get("cases")
    if not isinstance(cases, list) or len(cases) < 6:
        add_error(errors, "patch/cases.json: cases must be a list with at least 6 entries")
        return 0

    allowed_ops = {"add", "remove", "replace", "move", "copy", "test"}
    allowed_kinds = {"rfc6902", "rfc7386", "strategic-merge", "three-way-merge"}
    kinds: set[str] = set()
    seen: set[str] = set()
    saw_delete = False
    saw_replace = False
    saw_container_merge = False
    three_way_count = 0

    def scan_strategic(value: object) -> None:
        nonlocal saw_delete, saw_replace, saw_container_merge
        if isinstance(value, dict):
            directive = value.get("$patch")
            if directive == "delete":
                saw_delete = True
            elif directive == "replace":
                saw_replace = True
            containers = value.get("containers")
            if isinstance(containers, list) and any(
                isinstance(item, dict) and isinstance(item.get("name"), str)
                for item in containers
            ):
                saw_container_merge = True
            for item in value.values():
                scan_strategic(item)
        elif isinstance(value, list):
            for item in value:
                scan_strategic(item)

    for index, case in enumerate(cases):
        prefix = f"patch/cases.json[{index}]"
        if not isinstance(case, dict):
            add_error(errors, f"{prefix}: case must be an object")
            continue
        name = case.get("name")
        if not isinstance(name, str) or not name:
            add_error(errors, f"{prefix}: name must be non-empty string")
        elif name in seen:
            add_error(errors, f"{prefix}: duplicate case name {name}")
        else:
            seen.add(name)
        kind = case.get("kind")
        if not isinstance(kind, str) or kind not in allowed_kinds:
            add_error(errors, f"{prefix}: invalid kind {kind!r}")
            continue
        kinds.add(kind)
        if not isinstance(case.get("expected"), (dict, list)):
            add_error(errors, f"{prefix}: expected must be object or list")

        if kind == "rfc6902":
            if not isinstance(case.get("input"), dict):
                add_error(errors, f"{prefix}: input must be object")
            if not isinstance(case.get("expected"), dict):
                add_error(errors, f"{prefix}: expected must be object")
            ops = case.get("patch")
            if not isinstance(ops, list) or not ops:
                add_error(errors, f"{prefix}: patch must be non-empty operation list")
                continue
            for op_index, op in enumerate(ops):
                op_prefix = f"{prefix}.patch[{op_index}]"
                if not isinstance(op, dict):
                    add_error(errors, f"{op_prefix}: operation must be object")
                    continue
                op_name = op.get("op")
                if op_name not in allowed_ops:
                    add_error(errors, f"{op_prefix}: invalid op {op_name!r}")
                    continue
                path_value = op.get("path")
                if not isinstance(path_value, str) or not path_value.startswith("/"):
                    add_error(errors, f"{op_prefix}: path must be JSON pointer")
                if op_name in {"add", "replace", "test"} and "value" not in op:
                    add_error(errors, f"{op_prefix}: {op_name} requires value")
                if op_name in {"move", "copy"}:
                    from_value = op.get("from")
                    if not isinstance(from_value, str) or not from_value.startswith("/"):
                        add_error(errors, f"{op_prefix}: {op_name} requires JSON pointer from")
            if case.get("input") == case.get("expected"):
                add_error(errors, f"{prefix}: patch should transform input")
        elif kind == "rfc7386":
            for key in ("input", "patch", "expected"):
                if not isinstance(case.get(key), dict):
                    add_error(errors, f"{prefix}: {key} must be object")
            if case.get("input") == case.get("expected"):
                add_error(errors, f"{prefix}: patch should transform input")
        elif kind == "strategic-merge":
            for key in ("input", "patch", "expected"):
                if not isinstance(case.get(key), dict):
                    add_error(errors, f"{prefix}: {key} must be object")
            scan_strategic(case.get("patch"))
            if case.get("input") == case.get("expected"):
                add_error(errors, f"{prefix}: patch should transform input")
        elif kind == "three-way-merge":
            three_way_count += 1
            for key in ("last_applied", "current", "modified", "expected"):
                if not isinstance(case.get(key), dict):
                    add_error(errors, f"{prefix}: {key} must be object")
            if case.get("current") == case.get("expected"):
                add_error(errors, f"{prefix}: three-way merge should alter live object")

    missing_kinds = sorted(
        {"rfc6902", "rfc7386", "strategic-merge", "three-way-merge"} - kinds
    )
    if missing_kinds:
        add_error(errors, f"patch/cases.json: missing patch kinds {missing_kinds}")
    if not saw_delete:
        add_error(errors, "patch/cases.json: missing $patch: delete vector")
    if not saw_replace:
        add_error(errors, "patch/cases.json: missing $patch: replace vector")
    if not saw_container_merge:
        add_error(errors, "patch/cases.json: missing container merge-by-name vector")
    if three_way_count < 2:
        add_error(errors, "patch/cases.json: expected at least two three-way merge vectors")
    return len(cases)


def validate_query_vectors(errors: list[str]) -> int:
    """Validate query/cases.json fixtures, expressions and feature coverage."""
    path = GOLDEN_ROOT / "query" / "cases.json"
    data = load_json(path, errors)
    if not isinstance(data, dict):
        return 0
    if data.get("schema_version") != 1:
        add_error(errors, "query/cases.json: schema_version must be 1")
    if not isinstance(data.get("source"), str) or not data["source"].strip():
        add_error(errors, "query/cases.json: source must be non-empty string")

    fixtures = data.get("fixtures")
    if not isinstance(fixtures, dict) or not fixtures:
        add_error(errors, "query/cases.json: fixtures must be non-empty object")
        fixtures = {}
    for fixture_name, fixture in fixtures.items():
        prefix = f"query/cases.json:fixture[{fixture_name}]"
        if not isinstance(fixture, dict):
            add_error(errors, f"{prefix}: fixture must be object")
            continue
        if not isinstance(fixture.get("apiVersion"), str) or not isinstance(fixture.get("kind"), str):
            add_error(errors, f"{prefix}: fixture must have apiVersion and kind")
        if fixture.get("kind") == "List":
            items = fixture.get("items")
            if not isinstance(items, list) or not items or not all(
                isinstance(item, dict) for item in items
            ):
                add_error(errors, f"{prefix}: List fixture must have non-empty items array")

    cases = data.get("cases")
    if not isinstance(cases, list) or len(cases) < 10:
        add_error(errors, "query/cases.json: cases must be a list with at least 10 entries")
        return 0

    features = {
        "jsonpath_names": False,
        "jsonpath_range": False,
        "jsonpath_escaped_dots": False,
        "jsonpath_filter": False,
        "jsonpath_recursive": False,
        "custom_columns": False,
        "sort_by": False,
        "go_template": False,
    }
    seen: set[str] = set()
    for index, case in enumerate(cases):
        prefix = f"query/cases.json[{index}]"
        if not isinstance(case, dict):
            add_error(errors, f"{prefix}: case must be an object")
            continue
        name = case.get("name")
        if not isinstance(name, str) or not name:
            add_error(errors, f"{prefix}: name must be non-empty string")
        elif name in seen:
            add_error(errors, f"{prefix}: duplicate case name {name}")
        else:
            seen.add(name)
        fixture_name = case.get("fixture")
        if fixture_name not in fixtures:
            add_error(errors, f"{prefix}: unknown fixture {fixture_name!r}")
        mode = case.get("mode")
        if mode not in {"jsonpath", "custom-columns", "go-template"}:
            add_error(errors, f"{prefix}: invalid mode {mode!r}")
        if not isinstance(case.get("expected"), str):
            add_error(errors, f"{prefix}: expected must be a string")

        if mode == "jsonpath":
            expression = case.get("expression")
            if not isinstance(expression, str) or not (
                expression.startswith("{") and expression.endswith("}")
            ):
                add_error(errors, f"{prefix}: jsonpath expression must be a {...} string")
            else:
                if "items[*].metadata.name" in expression:
                    features["jsonpath_names"] = True
                if "{range " in expression:
                    features["jsonpath_range"] = True
                if "\\." in expression:
                    features["jsonpath_escaped_dots"] = True
                if "[?(@" in expression:
                    features["jsonpath_filter"] = True
                if ".." in expression:
                    features["jsonpath_recursive"] = True
        elif mode == "custom-columns":
            columns = case.get("columns")
            if not isinstance(columns, str) or not columns:
                add_error(errors, f"{prefix}: columns must be non-empty string")
            else:
                for column in columns.split(","):
                    if ":" not in column:
                        add_error(errors, f"{prefix}: invalid custom-columns entry {column!r}")
                        break
                    header, path_value = column.split(":", 1)
                    if not header.strip() or not path_value.strip():
                        add_error(errors, f"{prefix}: invalid custom-columns entry {column!r}")
                        break
                features["custom_columns"] = True
            if not isinstance(case.get("no_headers"), bool):
                add_error(errors, f"{prefix}: no_headers must be boolean")
        elif mode == "go-template":
            template = case.get("template")
            if not isinstance(template, str) or "{{" not in template or "}}" not in template:
                add_error(errors, f"{prefix}: go-template template must contain actions")
            features["go_template"] = True

        if "sort_by" in case:
            sort_by = case.get("sort_by")
            if not isinstance(sort_by, str) or not sort_by.startswith("."):
                add_error(errors, f"{prefix}: sort_by must be a JSONPath starting with '.'")
            fixture = fixtures.get(fixture_name)
            if isinstance(fixture, dict) and fixture.get("kind") != "List":
                add_error(errors, f"{prefix}: sort_by requires a List fixture")
            features["sort_by"] = True

    missing_features = sorted(name for name, present in features.items() if not present)
    if missing_features:
        add_error(errors, f"query/cases.json: missing required features {missing_features}")
    return len(cases)


def validate_kubeconfig_vectors(errors: list[str]) -> None:
    """Validate kubeconfig merge fixtures, schema and synthetic credential hygiene."""
    kube_dir = GOLDEN_ROOT / "kubeconfig"
    a_path = kube_dir / "a.yaml"
    b_path = kube_dir / "b.yaml"
    merged_path = kube_dir / "expected_merged.json"
    for path in (a_path, b_path, merged_path):
        if not path.is_file():
            add_error(errors, f"missing kubeconfig fixture: {path.name}")

    a_text = a_path.read_text(encoding="utf-8") if a_path.is_file() else ""
    b_text = b_path.read_text(encoding="utf-8") if b_path.is_file() else ""
    for label, text in (("a.yaml", a_text), ("b.yaml", b_text)):
        for marker in ("apiVersion: v1", "kind: Config", "clusters:", "users:", "contexts:"):
            if marker not in text:
                add_error(errors, f"kubeconfig/{label}: missing {marker!r}")
        for line in text.splitlines():
            if line.strip().startswith("token:"):
                if "FAKE-TEST-ONLY" not in line:
                    add_error(errors, f"kubeconfig/{label}: non-synthetic token line")
    if "FAKE-TEST-ONLY-TOKEN-A" not in a_text:
        add_error(errors, "kubeconfig/a.yaml: missing synthetic token A")
    if "FAKE-TEST-ONLY-TOKEN-B-SHOULD-NOT-WIN" not in b_text:
        add_error(errors, "kubeconfig/b.yaml: missing synthetic precedence token B")

    merged = load_json(merged_path, errors)
    if not isinstance(merged, dict):
        return
    if merged.get("apiVersion") != "v1" or merged.get("kind") != "Config":
        add_error(errors, "kubeconfig/expected_merged.json: apiVersion/kind invalid")

    def named_entries(key: str, payload_key: str) -> dict[str, dict]:
        entries = merged.get(key)
        result: dict[str, dict] = {}
        if not isinstance(entries, list) or not entries:
            add_error(errors, f"kubeconfig/expected_merged.json: {key} must be non-empty list")
            return result
        for entry in entries:
            if not isinstance(entry, dict):
                add_error(errors, f"kubeconfig/expected_merged.json: {key} entry must be object")
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                add_error(errors, f"kubeconfig/expected_merged.json: {key} entry missing name")
                continue
            if name in result:
                add_error(errors, f"kubeconfig/expected_merged.json: duplicate {key} name {name}")
            body = entry.get(payload_key)
            if not isinstance(body, dict):
                add_error(
                    errors,
                    f"kubeconfig/expected_merged.json: {key}[{name}].{payload_key} must be object",
                )
                continue
            result[name] = body
        return result

    clusters = named_entries("clusters", "cluster")
    users = named_entries("users", "user")
    contexts = named_entries("contexts", "context")

    current_context = merged.get("current-context")
    if not isinstance(current_context, str) or current_context not in contexts:
        add_error(errors, "kubeconfig/expected_merged.json: current-context is not a known context")

    for context_name, context in contexts.items():
        if context.get("cluster") not in clusters:
            add_error(errors, f"kubeconfig/expected_merged.json: context {context_name} cluster missing")
        if context.get("user") not in users:
            add_error(errors, f"kubeconfig/expected_merged.json: context {context_name} user missing")

    for user_name, user in users.items():
        token = user.get("token")
        if token is not None and (not isinstance(token, str) or not token.startswith("FAKE-TEST-ONLY")):
            add_error(errors, f"kubeconfig/expected_merged.json: user {user_name} token not synthetic")
    for cluster_name, cluster in clusters.items():
        ca_data = cluster.get("certificate-authority-data")
        if ca_data is not None:
            if not isinstance(ca_data, str):
                add_error(errors, f"kubeconfig/expected_merged.json: cluster {cluster_name} CA not string")
            else:
                try:
                    decoded = base64.b64decode(ca_data, validate=True)
                except Exception:  # noqa: BLE001 - validation boundary
                    add_error(
                        errors,
                        f"kubeconfig/expected_merged.json: cluster {cluster_name} CA not base64",
                    )
                else:
                    if b"FAKE-TEST-ONLY" not in decoded:
                        add_error(
                            errors,
                            f"kubeconfig/expected_merged.json: cluster {cluster_name} CA not synthetic",
                        )

    if "shared" not in clusters or clusters["shared"].get("server") != "https://shared-a.golden.invalid:6443":
        add_error(errors, "kubeconfig/expected_merged.json: shared cluster did not prefer a.yaml")
    if "shared-user" not in users or users["shared-user"].get("token") != "FAKE-TEST-ONLY-TOKEN-A":
        add_error(errors, "kubeconfig/expected_merged.json: shared-user did not prefer a.yaml")
    if merged.get("current-context") != "ctx-a":
        add_error(errors, "kubeconfig/expected_merged.json: current-context did not prefer a.yaml")
    if "shared-ctx" not in contexts or contexts["shared-ctx"].get("namespace") != "a-namespace":
        add_error(errors, "kubeconfig/expected_merged.json: shared-ctx did not prefer a.yaml")
    for required_name, bucket in (("cluster-b", clusters), ("user-b", users), ("ctx-b", contexts)):
        if required_name not in bucket:
            add_error(errors, f"kubeconfig/expected_merged.json: missing b-only entry {required_name}")

    serialized = json.dumps(merged)
    if "SHOULD-NOT-WIN" in serialized:
        add_error(errors, "kubeconfig/expected_merged.json: losing b.yaml token leaked into merge")
    if "shared-b.golden.invalid" in serialized:
        add_error(errors, "kubeconfig/expected_merged.json: losing b.yaml cluster leaked into merge")

    if a_path.is_file() and b_path.is_file():
        env = record.clean_env()
        env["KUBECONFIG"] = f"{a_path}:{b_path}"
        proc = subprocess.run(
            [
                record.KUBECTL,
                "config",
                "view",
                "--merge",
                "--flatten",
                "--raw",
                "-o",
                "json",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            add_error(
                errors,
                f"upstream kubectl config view failed: "
                f"{proc.stderr.decode('utf-8', errors='replace').strip()}",
            )
        else:
            try:
                upstream_merged = json.loads(proc.stdout.decode("utf-8"))
            except json.JSONDecodeError as exc:
                add_error(errors, f"upstream config view emitted invalid JSON: {exc}")
            else:
                if upstream_merged != merged:
                    add_error(
                        errors,
                        "kubeconfig/expected_merged.json does not match upstream "
                        "kubectl config view --merge",
                    )


def validate_no_real_secrets(errors: list[str]) -> None:
    """Scan data fixtures for obviously real credential/certificate material."""
    forbidden = (
        "-----BEGIN",
        "PRIVATE KEY-----",
        "AKIA",
        "ghp_",
        "eyJhbGciOiJIUzI1NiI",
    )
    for dirname in ("kustomize", "kubeconfig", "yaml", "patch", "query"):
        base = GOLDEN_ROOT / dirname
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix in {".pyc", ".pyo"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = path.relative_to(GOLDEN_ROOT).as_posix()
            for needle in forbidden:
                if needle in text:
                    add_error(errors, f"secret scan: forbidden pattern {needle!r} in {rel}")


def main() -> int:
    """Run all golden corpus verification checks and return process status."""
    errors: list[str] = []
    manifest = validate_manifest(errors)
    if manifest is not None:
        verify_upstream_versions(manifest, errors)
    replay_count = verify_kustomize_replay(errors)
    yaml_count = validate_yaml_vectors(errors)
    patch_count = validate_patch_vectors(errors)
    query_count = validate_query_vectors(errors)
    validate_kubeconfig_vectors(errors)
    validate_no_real_secrets(errors)

    if errors:
        print(f"verify_corpus: FAILED ({len(errors)} error(s))", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    assert manifest is not None
    upstream = manifest["upstream"]
    print(f"verify_corpus: manifest checksums OK ({len(manifest['files'])} files)")
    print(
        f"verify_corpus: upstream pinned kubectl {upstream['kubectl_version']} / "
        f"kustomize {upstream['kustomize_version']}"
    )
    print(
        f"verify_corpus: kustomize replay OK ({replay_count}/{len(record.KUSTOMIZE_CASES)} "
        "cases byte-for-byte)"
    )
    print(f"verify_corpus: yaml vectors schema OK ({yaml_count} cases)")
    print(f"verify_corpus: patch vectors schema OK ({patch_count} cases)")
    print(f"verify_corpus: query vectors schema OK ({query_count} cases)")
    print("verify_corpus: kubeconfig merge fixture OK")
    print("verify_corpus: OK")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - CLI boundary reports cleanly
        print(f"verify_corpus: FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
