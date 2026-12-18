#!/usr/bin/env python3
"""Record upstream kubectl/kustomize golden outputs and manifest checksums.

This script is intentionally Python 3 stdlib-only. It runs the local upstream
`/usr/local/bin/kubectl kustomize` with `KUBECONFIG=/dev/null` for every
Kustomize case, records `expected.yaml` (positive cases) or normalized
`expected_error.json` (negative cases), and writes `manifest.json` containing
the upstream kubectl/kustomize version strings plus SHA-256 checksums for every
file in the golden corpus.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

GOLDEN_ROOT = Path(__file__).resolve().parent
KUBECTL = os.environ.get("GOLDEN_KUBECTL", "/usr/local/bin/kubectl")

# Each Kustomize case builds either its `input/` directory or an overlay root.
# Negative cases must fail closed under the default LoadRestrictionsRootOnly.
KUSTOMIZE_CASES = [
    {
        "name": "01-basic-resources",
        "build_path": "kustomize/01-basic-resources/input",
        "expect_success": True,
    },
    {
        "name": "02-overlays-transform",
        "build_path": "kustomize/02-overlays-transform/input/overlays/prod",
        "expect_success": True,
    },
    {
        "name": "03-generators-hash",
        "build_path": "kustomize/03-generators-hash/input/overlays/prod",
        "expect_success": True,
    },
    {
        "name": "04-patches-smp-json6902",
        "build_path": "kustomize/04-patches-smp-json6902/input",
        "expect_success": True,
    },
    {
        "name": "05-components-replacements",
        "build_path": "kustomize/05-components-replacements/input",
        "expect_success": True,
    },
    {
        "name": "06-negative-traversal",
        "build_path": "kustomize/06-negative-traversal/input",
        "expect_success": False,
    },
    {
        "name": "07-negative-cycle",
        "build_path": "kustomize/07-negative-cycle/input",
        "expect_success": False,
    },
]


def clean_env() -> dict[str, str]:
    """Return a deterministic offline environment for upstream kubectl."""
    env = os.environ.copy()
    env["KUBECONFIG"] = "/dev/null"
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Return the lowercase SHA-256 hex digest of a file."""
    return sha256_bytes(path.read_bytes())


def normalize_text(data: bytes) -> str:
    """Decode upstream output and normalize checkout-dependent absolute paths."""
    text = data.decode("utf-8", errors="replace")
    root = str(GOLDEN_ROOT)
    text = text.replace(root, "<GOLDEN_ROOT>")
    return text


def run_kustomize(build_path: Path) -> subprocess.CompletedProcess[bytes]:
    """Run upstream `kubectl kustomize` offline against a build directory."""
    kubectl = Path(KUBECTL)
    if not kubectl.is_file() or not os.access(kubectl, os.X_OK):
        raise RuntimeError(f"upstream kubectl is not executable: {KUBECTL}")
    return subprocess.run(
        [KUBECTL, "kustomize", str(build_path.resolve())],
        env=clean_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=60,
    )


def build_expected_error(
    case_name: str,
    build_path: Path,
    proc: subprocess.CompletedProcess[bytes],
) -> dict[str, object]:
    """Build the deterministic normalized negative-case error record."""
    return {
        "case": case_name,
        "build_path": build_path.relative_to(GOLDEN_ROOT).as_posix(),
        "exit_code": proc.returncode,
        "stdout": normalize_text(proc.stdout),
        "stderr": normalize_text(proc.stderr),
    }


def serialize_error_record(record: dict[str, object]) -> bytes:
    """Serialize a negative-case error record canonically."""
    return (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")


def get_upstream_info() -> dict[str, str]:
    """Query the exact upstream kubectl and embedded kustomize versions."""
    proc = subprocess.run(
        [KUBECTL, "version", "--client", "-o", "json"],
        env=clean_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"unable to query upstream kubectl version: "
            f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    payload = json.loads(proc.stdout.decode("utf-8"))
    client = payload.get("clientVersion") or {}
    info = {
        "kubectl_version": str(client.get("gitVersion", "")),
        "kustomize_version": str(payload.get("kustomizeVersion", "")),
        "kubectl_git_commit": str(client.get("gitCommit", "")),
        "kubectl_go_version": str(client.get("goVersion", "")),
        "kubectl_platform": str(client.get("platform", "")),
        "kubectl_binary": KUBECTL,
    }
    if not info["kubectl_version"] or not info["kustomize_version"]:
        raise RuntimeError(f"incomplete upstream version payload: {payload!r}")
    return info


def iter_golden_files():
    """Yield `(path, relative_posix_path)` for every manifest-covered file."""
    for path in sorted(GOLDEN_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(GOLDEN_ROOT)
        if rel.as_posix() == "manifest.json":
            continue
        if "__pycache__" in rel.parts:
            continue
        if path.suffix in {".pyc", ".pyo"} or path.name == ".DS_Store":
            continue
        yield path, rel.as_posix()


def record() -> int:
    """Record every Kustomize case, regenerate manifest.json, and return status."""
    errors: list[str] = []
    case_manifest: list[dict[str, object]] = []

    for spec in KUSTOMIZE_CASES:
        name = str(spec["name"])
        rel_build = str(spec["build_path"])
        expect_success = bool(spec["expect_success"])
        case_root = GOLDEN_ROOT / "kustomize" / name
        build_path = GOLDEN_ROOT / rel_build
        expected_yaml = case_root / "expected.yaml"
        expected_error = case_root / "expected_error.json"

        if not build_path.is_dir():
            errors.append(f"{name}: missing build directory {rel_build}")
            continue
        proc = run_kustomize(build_path)

        if expect_success:
            if proc.returncode != 0:
                stderr = normalize_text(proc.stderr).strip()
                errors.append(f"{name}: expected success, got exit {proc.returncode}: {stderr}")
                continue
            if proc.stderr:
                errors.append(
                    f"{name}: unexpected stderr on success: {normalize_text(proc.stderr).strip()}"
                )
                continue
            expected_yaml.write_bytes(proc.stdout)
            if expected_error.exists():
                expected_error.unlink()
            expected_file = f"kustomize/{name}/expected.yaml"
        else:
            if proc.returncode == 0:
                errors.append(f"{name}: expected failure, but upstream succeeded")
                continue
            error_record = build_expected_error(name, build_path, proc)
            expected_error.write_bytes(serialize_error_record(error_record))
            if expected_yaml.exists():
                expected_yaml.unlink()
            expected_file = f"kustomize/{name}/expected_error.json"

        case_manifest.append(
            {
                "name": name,
                "build_path": rel_build,
                "expect_success": expect_success,
                "expected_file": expected_file,
                "sha256": sha256_file(GOLDEN_ROOT / expected_file),
            }
        )

    if errors:
        print(f"record: FAILED ({len(errors)} error(s))", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    upstream = get_upstream_info()
    files = {
        rel: sha256_file(path)
        for path, rel in iter_golden_files()
    }
    manifest = {
        "schema_version": 1,
        "generated_by": "kubectl/tests/golden/record.py",
        "upstream": upstream,
        "file_count": len(files),
        "kustomize_cases": case_manifest,
        "files": files,
    }
    (GOLDEN_ROOT / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    print(
        f"record: upstream kubectl {upstream['kubectl_version']} / "
        f"kustomize {upstream['kustomize_version']}"
    )
    for entry in case_manifest:
        kind = "expected.yaml" if entry["expect_success"] else "expected_error.json"
        print(f"record: {entry['name']} -> {kind} sha256={entry['sha256']}")
    print(f"record: hashed {len(files)} golden files -> manifest.json")
    return 0


def main() -> int:
    """Entry point."""
    try:
        return record()
    except Exception as exc:  # noqa: BLE001 - CLI boundary reports cleanly
        print(f"record: FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
