#!/usr/bin/env python3
"""Minimal import helper so qualifying gate harnesses can wire `--rc <manifest>`."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
from typing import Any

_RC_PATH = Path(__file__).resolve().parent / "rc.py"
_RC_MOD: Any = None


def _rc() -> Any:
    global _RC_MOD
    if _RC_MOD is None:
        spec = importlib.util.spec_from_file_location("rk_release_candidate", _RC_PATH)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load release-candidate module at {_RC_PATH}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _RC_MOD = mod
    return _RC_MOD


def verify_rc(
    rc_manifest: str | Path,
    bin_dir: str | Path | None = None,
    required_binaries: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Validate an RC manifest and (when `bin_dir` is given) verify binary SHA-256 digests."""
    m = _rc()
    rc_path = Path(rc_manifest)
    if bin_dir is not None:
        return m.verify_bin_dir(rc_path, Path(bin_dir), required_binaries=required_binaries)
    manifest, manifest_sha = m.load_manifest(rc_path)
    return {
        "ok": True,
        "rc_id": manifest["rc_id"],
        "commit": manifest["commit"],
        "branch": manifest["branch"],
        "profile": manifest["profile"],
        "manifest_sha256": manifest_sha,
        "verified_binaries": [],
    }


def record_rc(
    rc_manifest: str | Path,
    gate: str,
    verdict: str,
    log_ref: str,
    *,
    counts_for_gate: bool | None = None,
    verified_binaries: list[str] | None = None,
    notes: str | None = None,
    harness_overrides: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Append one gate result entry to the RC manifest's results.jsonl."""
    m = _rc()
    return m.record_gate_result(
        Path(rc_manifest),
        gate,
        verdict,
        log_ref,
        counts_for_gate=counts_for_gate,
        verified_binaries=verified_binaries,
        notes=notes,
        harness_overrides=harness_overrides,
    )


def harness_override(gate: str, spec: str, bin_dir: str | Path) -> dict[str, dict[str, str]]:
    """Parse and check a declared `<bin>=<sha256>@<commit>` override for `gate`, and prove the
    staged binary in `bin_dir` really has that sha256. Raises on any mismatch."""
    m = _rc()
    name, rec = m.parse_harness_override(spec)
    m.check_harness_overrides(gate, {name: rec}, None)
    p = Path(bin_dir) / name
    if not os.access(p, os.X_OK):
        raise m.RcError(f"override binary missing or not executable: {p}")
    actual, _ = m.sha256_file(p)
    if actual != rec["sha256"]:
        raise m.RcError(f"override binary {name} sha256 {actual} != declared {rec['sha256']}")
    return {name: rec}
