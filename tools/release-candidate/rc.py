#!/usr/bin/env python3
"""RustKube Policy-18 release-candidate manifest tooling (`cut`, `verify`, `record`, `status`,
`record-conformance`).

Every cutover-path result must be recorded against ONE release-candidate
manifest pinned to a commit on `t3/wave5-batch` (never `main`) built with the
full Cargo `release` profile (`lto = "fat"`, `codegen-units = 1`).

Manifests and gate results live in a private cache directory outside the repo
(default `~/.cache/rk-rc/<rc-id>/{manifest.json,results.jsonl}`, mode 0700/0600).
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_BRANCH = "t3/wave5-batch"
DEFAULT_RC_ROOT = Path.home() / ".cache" / "rk-rc"
DEFAULT_GBOAT_IMAGE = "rustkube-dev-v10-h"
DEFAULT_GBOAT_ALERT_HOURLY = "0.222"

# Every shipped RustKube binary included in a release-candidate manifest.
# Single executable (UX stack part 1, 24389d9d; supervisor 2026-12-09): the node ships ONE `rustkube` file whose
# role comes from argv[0]. rk-shadow-mirror is soak harness tooling, pinned so the shadow-soak gate can verify it.
SHIPPED_BINARIES: tuple[tuple[str, str, str], ...] = (
    ("rustkube", "rustkube", "rustkube"),
    ("rk-shadow-mirror", "rk-shadow-mirror", "rk-shadow-mirror"),
)
# Historical binary names: argv[0] aliases of the multicall `rustkube` (rustkube::multicall::Role). A manifest that
# declares them (`multicall_aliases`) lets a gate stage <alias> as a symlink to `rustkube`, or as a byte-identical copy
# (tools that dereference symlinks), and still verify against the ONE pinned digest.
MULTICALL_EXE = "rustkube"
MULTICALL_ALIASES: tuple[str, ...] = ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")

RC_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
VALID_VERDICTS = ("PASS", "FAIL", "INCOMPLETE")
VALID_BUILDERS = ("colab", "gboat", "pre-built")

# Policy-18 cutover gates. `status` exits 0 only when every one has enough
# counting PASS results recorded against the SAME manifest (fail-closed).
#   gate id -> (results.jsonl gate id to count, PASS entries required)
CUTOVER_GATES: dict[str, tuple[str, int]] = {
    "conformance-70": ("conformance-70-run", 2),
    "conformance-100": ("conformance-100-run", 2),
    "three-node-ha": ("three-node-ha", 1),
    # Supervisor 2026-12-08 (F-053 re-proof): the >= 20 leader-SIGKILL p99 < 5 s
    # failover run is its own required gate, not an alternative way to pass HA.
    "three-node-ha-leader-kills": ("three-node-ha-leader-kills", 1),
    "shadow-soak": ("shadow-soak", 1),
    "test-crash-powerloss": ("test-crash-powerloss", 1),
    "rollback-rehearsal": ("rollback-rehearsal", 1),
    "test-bench-vs-k3s-baseline": ("test-bench-vs-k3s-baseline", 1),
    "test-release-artifact-qualify": ("test-release-artifact-qualify", 1),
    "security-storage-review": ("security-storage-review", 1),
    # Supervisor 2026-12-09 (F-104/F-148): the 462 pair runs agents with explicit
    # --cni-conf-dir/--cluster-dns/--node-ip, so it never exercises the default
    # worker network. One PASS of .github/workflows/multinode-quickstart.yml on the
    # RC bytes (RC mode: reproduced build, sha256 == manifest) is required too.
    "default-cni-smoke": ("multinode-quickstart", 1),
}
# Gates that exercise no binary (a review of the RC source). Every other gate
# can only count when it verified at least one staged binary's digest.
BINARYLESS_GATES = frozenset({"security-storage-review"})
# Policy-18 ruling (supervisor, 2026-12-08): the ONLY declared exception to
# "manifest binaries only". A gate listed here may run the named harness-tooling
# binary from another full-release build, declared as <sha256>@<commit> and
# shown by `status`. Shipped cutover binaries (the server above all) never.
HARNESS_OVERRIDE_ALLOWED: dict[str, frozenset[str]] = {
    "shadow-soak": frozenset({"rk-shadow-mirror"}),
}
CONFORMANCE_TOTAL = 462
DEFAULT_FINDINGS = Path.home() / ".cache" / "rk-review-backlog" / "FINDINGS.tsv"
FINDING_ID_RE = re.compile(r"^F-[0-9]+$")
WORKSPACE_EVIDENCE_SCHEMA = 1
CONFORMANCE_MIN_70 = 324

REPO_ROOT = Path(__file__).resolve().parents[2]


class RcError(Exception):
    """Fail-closed validation or verification failure."""


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> tuple[str, int]:
    """Stream-hash a regular non-symlink file, returning (hex_sha256, size_bytes)."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RcError(f"refusing non-regular file: {path}")
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    if total <= 0:
        raise RcError(f"refusing empty file: {path}")
    return h.hexdigest(), total


def canonical_manifest_sha256(manifest: dict[str, Any]) -> str:
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_cargo_release_profile(cargo_toml: str) -> dict[str, Any]:
    """Parse `[profile.release]` from Cargo.toml and enforce fat LTO + cgu=1."""
    in_section = False
    kv: dict[str, str] = {}
    for raw_line in cargo_toml.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            header = line[1:-1].strip()
            in_section = header == "profile.release"
            continue
        if in_section and "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    if not kv:
        raise RcError("Cargo.toml missing [profile.release] section")

    def unquote(val: str | None) -> str:
        if val is None:
            return ""
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            return val[1:-1]
        return val

    lto = unquote(kv.get("lto"))
    cgu_raw = kv.get("codegen-units")
    try:
        cgu = int(cgu_raw) if cgu_raw is not None else -1
    except ValueError as exc:
        raise RcError(f"invalid [profile.release].codegen-units: {cgu_raw!r}") from exc

    if lto != "fat":
        raise RcError(f"[profile.release].lto must be 'fat' for cutover RCs (got {lto!r})")
    if cgu != 1:
        raise RcError(f"[profile.release].codegen-units must be 1 for cutover RCs (got {cgu!r})")

    out: dict[str, Any] = {"lto": lto, "codegen_units": cgu}
    for toml_key, json_key in (("opt-level", "opt_level"), ("panic", "panic"), ("strip", "strip")):
        if toml_key in kv:
            out[json_key] = unquote(kv[toml_key])
    return out


def validate_manifest(manifest: Any) -> dict[str, Any]:
    """Validate a release-candidate manifest fail-closed (Policy 18)."""
    if not isinstance(manifest, dict):
        raise RcError("manifest must be a JSON object")
    if manifest.get("schema") != SCHEMA_VERSION:
        raise RcError(f"unsupported manifest schema: {manifest.get('schema')!r}")
    rc_id = manifest.get("rc_id")
    if not isinstance(rc_id, str) or not RC_ID_RE.match(rc_id):
        raise RcError(f"invalid rc_id: {rc_id!r}")
    commit = manifest.get("commit")
    if not isinstance(commit, str) or not COMMIT_RE.match(commit):
        raise RcError(f"invalid 40-hex commit: {commit!r}")
    branch = manifest.get("branch")
    if not isinstance(branch, str) or not branch or branch == "main":
        raise RcError(f"invalid RC branch (must not be 'main'): {branch!r}")
    builder = manifest.get("builder")
    if builder not in VALID_BUILDERS:
        raise RcError(f"invalid builder: {builder!r}")
    if manifest.get("profile") != "release":
        raise RcError(f"RC manifest must use full 'release' profile (got {manifest.get('profile')!r})")
    cp = manifest.get("cargo_profile")
    if not isinstance(cp, dict) or cp.get("lto") != "fat" or cp.get("codegen_units") != 1:
        raise RcError(f"RC manifest must require fat LTO + codegen_units=1 (got {cp!r})")
    bins = manifest.get("binaries")
    if not isinstance(bins, dict) or not bins:
        raise RcError("RC manifest has no binaries")
    for name, rec in bins.items():
        if not isinstance(name, str) or not name or "/" in name or "\\" in name or name in (".", ".."):
            raise RcError(f"invalid binary name in manifest: {name!r}")
        if not isinstance(rec, dict):
            raise RcError(f"binary record for {name!r} must be an object")
        sha = rec.get("sha256")
        sz = rec.get("size_bytes")
        if not isinstance(sha, str) or not SHA256_RE.match(sha):
            raise RcError(f"invalid sha256 for {name!r}: {sha!r}")
        if not isinstance(sz, int) or isinstance(sz, bool) or sz <= 0:
            raise RcError(f"invalid size_bytes for {name!r}: {sz!r}")
        if not isinstance(rec.get("package"), str) or not rec["package"]:
            raise RcError(f"missing package for {name!r}")
        if not isinstance(rec.get("bin"), str) or not rec["bin"]:
            raise RcError(f"missing bin for {name!r}")
    rf = manifest.get("results_file")
    if not isinstance(rf, str) or not rf:
        raise RcError("manifest missing results_file")
    aliases = manifest.get("multicall_aliases")
    if aliases is not None:
        if not isinstance(aliases, list) or not aliases or not all(isinstance(a, str) for a in aliases) \
                or sorted(set(aliases)) != sorted(aliases) or not set(aliases) <= set(MULTICALL_ALIASES):
            raise RcError(f"invalid multicall_aliases: {aliases!r}")
        if MULTICALL_EXE not in bins or set(aliases) & set(bins):
            raise RcError("multicall_aliases need the `rustkube` binary and must not also be pinned files")
    ws = manifest.get("workspace_tests")
    if ws is not None:
        if not isinstance(ws, dict) or ws.get("commit") != commit or not isinstance(ws.get("runner_euid"), int) \
                or ws.get("runner_euid") == 0 or not SHA256_RE.match(str(ws.get("junit_sha256", ""))):
            raise RcError("invalid workspace_tests block (commit/runner_euid/junit_sha256)")
    return manifest


def load_manifest(rc_path: Path) -> tuple[dict[str, Any], str]:
    """Load, validate, and hash a release-candidate manifest file."""
    path = Path(rc_path)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise RcError(f"cannot stat RC manifest {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RcError(f"RC manifest must be a regular non-symlink file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RcError(f"cannot parse RC manifest {path}: {exc}") from exc
    manifest = validate_manifest(data)
    return manifest, canonical_manifest_sha256(manifest)


def verify_bin_dir(
    rc_path: Path,
    bin_dir: Path,
    required_binaries: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Verify staged binaries in `bin_dir` match `rc_path` SHA-256 + full-release manifest.

    Raises RcError on any missing binary, non-executable file, size mismatch, or
    SHA-256 mismatch. Safe to import from qualifying gate harnesses (`--rc`).
    """
    manifest, manifest_sha = load_manifest(rc_path)
    bdir = Path(bin_dir)
    if not bdir.is_dir():
        raise RcError(f"binary directory does not exist: {bdir}")

    bins_map: dict[str, dict[str, Any]] = manifest["binaries"]
    targets = list(required_binaries) if required_binaries else sorted(bins_map.keys())
    if not required_binaries:
        # Fail closed: an alias name PRESENT in the dir is part of what a gate may run, so it must verify too
        # (a tampered regular file under `rustkube-server-single` must not hide behind a clean `rustkube`).
        targets += [a for a in sorted(manifest.get("multicall_aliases") or ())
                    if (bdir / a).is_symlink() or (bdir / a).exists()]
    if not targets:
        raise RcError("no binaries selected for verification")

    errors: list[str] = []
    verified: dict[str, dict[str, Any]] = {}
    aliases = set(manifest.get("multicall_aliases") or ())
    alias_of: dict[str, str] = {}
    for name in targets:
        via = None
        if name not in bins_map and name in aliases:
            via = MULTICALL_EXE
        elif name not in bins_map:
            errors.append(f"binary {name!r} is not listed in RC manifest {manifest['rc_id']!r}")
            continue
        expected = bins_map[via or name]
        p = bdir / name
        if not p.exists():
            errors.append(f"missing binary: {p}")
            continue
        try:
            st = os.lstat(p)
        except OSError as exc:
            errors.append(f"cannot stat {p}: {exc}")
            continue
        if via is not None and stat.S_ISLNK(st.st_mode):
            # Only `<alias> -> rustkube` in the same directory: never a link that could point anywhere else.
            if os.readlink(p) != MULTICALL_EXE:
                errors.append(f"alias {p} must be a symlink to exactly {MULTICALL_EXE!r} (got {os.readlink(p)!r})")
                continue
            p = bdir / MULTICALL_EXE
            try:
                st = os.lstat(p)
            except OSError as exc:
                errors.append(f"alias {name} target missing: {exc}")
                continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            errors.append(f"binary must be a regular non-symlink file: {p}")
            continue
        if not os.access(p, os.X_OK):
            errors.append(f"binary is not executable: {p}")
            continue
        try:
            actual_sha, actual_sz = sha256_file(p)
        except RcError as exc:
            errors.append(str(exc))
            continue
        if actual_sha != expected["sha256"] or actual_sz != expected["size_bytes"]:
            errors.append(
                f"digest mismatch for {name}: expected {expected['sha256']} ({expected['size_bytes']} B), "
                f"got {actual_sha} ({actual_sz} B)"
            )
            continue
        verified[name] = {"sha256": actual_sha, "size_bytes": actual_sz}
        if via is not None:
            verified[name]["alias_of"] = via
            alias_of[name] = via

    if errors:
        raise RcError("; ".join(errors))

    return {
        "ok": True,
        "rc_id": manifest["rc_id"],
        "commit": manifest["commit"],
        "branch": manifest["branch"],
        "profile": manifest["profile"],
        "manifest_sha256": manifest_sha,
        "verified_binaries": sorted(verified.keys()),
        "binaries": verified,
        "aliases": alias_of,
    }


def make_alias_links(bin_dir: Path) -> list[str]:
    """Create `<alias> -> rustkube` symlinks next to the multicall exe (replacing stale alias entries)."""
    made = []
    for alias in MULTICALL_ALIASES:
        p = Path(bin_dir) / alias
        if p.is_symlink() or p.exists():
            p.unlink()
        os.symlink(MULTICALL_EXE, p)
        made.append(alias)
    return made


def stage_bins(rc_path: Path, out_dir: Path, names: list[str] | None = None) -> dict[str, Any]:
    """Stage an RC's verified binaries (copied from <rc dir>/bin) plus alias symlinks into out_dir for a gate."""
    manifest, _ = load_manifest(rc_path)
    src = Path(rc_path).parent / "bin"
    files = sorted(manifest["binaries"]) if not names else sorted(set(names) & set(manifest["binaries"]))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for n in files:
        shutil.copy2(src / n, out / n)
    if "multicall_aliases" in manifest:
        make_alias_links(out)
    targets = files + sorted(manifest.get("multicall_aliases") or ())
    return verify_bin_dir(rc_path, out, targets)


def resolve_results_path(rc_path: Path, manifest: dict[str, Any]) -> Path:
    rf = Path(manifest["results_file"])
    return rf if rf.is_absolute() else (Path(rc_path).resolve().parent / rf)


def parse_harness_override(spec: str) -> tuple[str, dict[str, str]]:
    """Parse `<binary>=<sha256>@<commit>` (40-hex commit)."""
    name, eq, rest = spec.partition("=")
    sha, at, commit = rest.partition("@")
    if not eq or not at or not name:
        raise RcError(f"--harness-override must be <binary>=<sha256>@<commit>: {spec!r}")
    return name.strip(), {"sha256": sha.strip(), "commit": commit.strip()}


def collect_harness_overrides(specs: list[str]) -> dict[str, dict[str, str]] | None:
    """Parse repeated `--harness-override` flags; a second declaration for one binary is refused."""
    out: dict[str, dict[str, str]] = {}
    for spec in specs:
        name, rec = parse_harness_override(spec)
        if name in out:
            raise RcError(f"duplicate --harness-override for {name!r}: declare each binary once")
        out[name] = rec
    return out or None


def check_harness_overrides(gate: str, overrides: dict[str, Any] | None,
                            verified_binaries: list[str] | None) -> None:
    """Fail closed unless every override is allowed for `gate` and well-formed."""
    if not overrides:
        return
    allowed = HARNESS_OVERRIDE_ALLOWED.get(gate, frozenset())
    if not isinstance(overrides, dict):
        raise RcError("harness_overrides must be an object")
    for name, rec in overrides.items():
        if name not in allowed:
            raise RcError(f"harness override of {name!r} is not allowed for gate {gate!r} "
                          f"(allowed: {sorted(allowed) or 'none'})")
        if not isinstance(rec, dict) or not SHA256_RE.match(str(rec.get("sha256", ""))) \
                or not COMMIT_RE.match(str(rec.get("commit", ""))):
            raise RcError(f"harness override for {name!r} needs a 64-hex sha256 and a 40-hex commit")
        if verified_binaries and name in verified_binaries:
            raise RcError(f"{name!r} cannot be both manifest-verified and overridden")


def record_gate_result(
    rc_path: Path,
    gate: str,
    verdict: str,
    log_ref: str,
    *,
    counts_for_gate: bool | None = None,
    verified_binaries: list[str] | None = None,
    notes: str | None = None,
    conformance_run_id: str | None = None,
    date_utc: str | None = None,
    harness_overrides: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Append one gate result entry to the RC manifest's results JSONL file."""
    manifest, manifest_sha = load_manifest(rc_path)
    check_harness_overrides(gate.strip(), harness_overrides, verified_binaries)
    if not gate or not gate.strip():
        raise RcError("gate id must be non-empty")
    if verdict not in VALID_VERDICTS:
        raise RcError(f"invalid verdict {verdict!r} (expected one of {VALID_VERDICTS})")
    if not log_ref or not log_ref.strip():
        raise RcError("log_ref must be non-empty")

    cfg = (verdict == "PASS") if counts_for_gate is None else bool(counts_for_gate)
    if verdict != "PASS":
        cfg = False
    if cfg and not verified_binaries and gate.strip() not in BINARYLESS_GATES:
        # Fail closed: a result that never checked a binary digest cannot be
        # attributed to this RC's build.
        cfg = False
        notes = (notes + "; " if notes else "") + "counts_for_gate=false: no staged binary verified"

    entry: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "rc_id": manifest["rc_id"],
        "manifest_sha256": manifest_sha,
        "commit": manifest["commit"],
        "gate": gate.strip(),
        "date_utc": date_utc or utc_now_iso(),
        "verdict": verdict,
        "counts_for_gate": cfg,
        "log_ref": log_ref.strip(),
    }
    if conformance_run_id:
        entry["conformance_run_id"] = conformance_run_id
    if verified_binaries:
        entry["verified_binaries"] = sorted(set(verified_binaries))
    if notes:
        entry["notes"] = notes
    if harness_overrides:
        entry["harness_overrides"] = {k: dict(v) for k, v in sorted(harness_overrides.items())}

    _append_results_line(resolve_results_path(rc_path, manifest), entry)
    return entry


def _append_results_line(results_path: Path, entry: dict[str, Any]) -> None:
    results_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(results_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
        os.write(fd, line)
        os.fsync(fd)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def atomic_write_json(path: Path, obj: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def git_rev_parse(repo: Path, rev: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{rev}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RcError(f"git cannot resolve commit {rev!r} in {repo}: {res.stderr.strip()}")
    sha = res.stdout.strip()
    if not COMMIT_RE.match(sha):
        raise RcError(f"unexpected git rev-parse output: {sha!r}")
    return sha


def git_show_file(repo: Path, commit: str, rel_path: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), "show", f"{commit}:{rel_path}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RcError(f"git cannot read {commit}:{rel_path}: {res.stderr.strip()}")
    return res.stdout


def build_via_colab(commit: str, stage_bin_dir: Path, binaries: tuple[tuple[str, str, str], ...]) -> None:
    """Build every shipped binary with `rk-colab-job` using full `--release`."""
    stage_bin_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["RK_COLAB_LANE"] = "cutover"
    env["RK_COLAB_PROFILE"] = "release"
    env["RK_COLAB_QUIET"] = "1"
    for name, pkg, bin_name in binaries:
        if name == "rustkube-server-single":
            cmd = ["rk-colab-job", commit, "release-server"]
        else:
            cmd = ["rk-colab-job", commit, "release-bin", pkg, bin_name]
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RcError(f"rk-colab-job failed for {name} (rc={res.returncode}): {res.stderr.strip()[-400:]}")
        last_line = next((ln for ln in reversed(res.stdout.splitlines()) if ln.strip().startswith("{")), "")
        if not last_line:
            raise RcError(f"rk-colab-job produced no JSON summary for {name}")
        meta = json.loads(last_line)
        if meta.get("profile", "release") != "release":
            raise RcError(f"rk-colab-job built unexpected profile {meta.get('profile')!r} for {name}")
        out_dir = Path(meta.get("out_dir") or "")
        src = out_dir / "bin" / name
        if not src.is_file():
            raise RcError(f"rk-colab-job output binary missing: {src}")
        shutil.copy2(src, stage_bin_dir / name)
        os.chmod(stage_bin_dir / name, 0o755)


def build_via_gboat(
    repo: Path,
    commit: str,
    rc_id: str,
    stage_bin_dir: Path,
    binaries: tuple[tuple[str, str, str], ...],
) -> None:
    """Build every shipped binary with `cargo build --release --locked` on one gboat large."""
    stage_bin_dir.mkdir(parents=True, exist_ok=True)
    chk = subprocess.run(
        ["gboat", "usage", "--alert-hourly", DEFAULT_GBOAT_ALERT_HOURLY],
        capture_output=True,
        text=True,
        check=False,
    )
    if chk.returncode != 0:
        raise RcError(f"gboat hourly burn guard tripped: {(chk.stdout + chk.stderr).strip()}")

    with tempfile.TemporaryDirectory(prefix=f"rk-rc-{rc_id}-") as tmp_str:
        tmp = Path(tmp_str)
        src_dir = tmp / f"src-{commit[:8]}"
        src_dir.mkdir()
        arch = subprocess.Popen(["git", "-C", str(repo), "archive", commit], stdout=subprocess.PIPE)
        unt = subprocess.run(["tar", "-x", "-C", str(src_dir)], stdin=arch.stdout, check=False)
        if arch.stdout is not None:
            arch.stdout.close()
        if arch.wait() != 0 or unt.returncode != 0:
            raise RcError("failed to archive commit for gboat build")

        pkg_flags: list[str] = []
        bin_names: list[str] = []
        for name, pkg, bin_name in binaries:
            pkg_flags.extend(["-p", pkg, "--bin", bin_name])
            bin_names.append(name)

        build_sh = tmp / "build-rc.sh"
        build_sh.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            '[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"\n'
            'export PATH="$HOME/.cargo/bin:$PATH"\n'
            f"export CARGO_TARGET_DIR=/home/user/target-rc-{commit[:8]}\n"
            f"cd /home/user/rustkube-rc-{commit[:8]}\n"
            f"cargo build --release --locked {' '.join(pkg_flags)}\n"
            f"rm -rf /tmp/out-rc-{commit[:8]} && mkdir -p /tmp/out-rc-{commit[:8]}/bin\n"
            f"for b in {' '.join(bin_names)}; do\n"
            f'  cp "$CARGO_TARGET_DIR/release/$b" "/tmp/out-rc-{commit[:8]}/bin/$b"\n'
            "done\n"
            f"tar -cJf /tmp/rkrc-{commit[:8]}.tar.xz -C /tmp/out-rc-{commit[:8]} bin\n",
            encoding="utf-8",
        )

        new_log = tmp / "new.log"
        sbx = ""
        try:
            res = subprocess.run(
                [
                    "gboat",
                    "new",
                    "--type",
                    "large",
                    "--from",
                    DEFAULT_GBOAT_IMAGE,
                    "--no-snapshots",
                    "--ttl",
                    "3600",
                    "--name",
                    f"verifier-rc-{rc_id}",
                    "--wait",
                    "--wait-timeout",
                    "300",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            combined = res.stdout + "\n" + res.stderr
            new_log.write_text(combined, encoding="utf-8")
            m = re.search(r"bx_[a-z0-9]+", combined)
            if m:
                sbx = m.group(0)
            if res.returncode != 0 or not sbx:
                raise RcError(f"gboat new failed: {combined.strip()[-400:]}")
            subprocess.run(["gboat", "push", sbx, str(src_dir), "--to", f"/home/user/rustkube-rc-{commit[:8]}"], check=True)
            subprocess.run(["gboat", "write", sbx, "/tmp/build-rc.sh", str(build_sh)], check=True)
            subprocess.run(["gboat", "ssh", sbx, "--ttl", "2400", "--", "bash", "/tmp/build-rc.sh"], check=True)
            tarball = tmp / f"rkrc-{commit[:8]}.tar.xz"
            subprocess.run(["gboat", "scp", f"{sbx}:/tmp/rkrc-{commit[:8]}.tar.xz", str(tarball)], check=True)
            subprocess.run(["tar", "-xJf", str(tarball), "-C", str(tmp)], check=True)
            for name in bin_names:
                shutil.copy2(tmp / "bin" / name, stage_bin_dir / name)
                os.chmod(stage_bin_dir / name, 0o755)
        except subprocess.CalledProcessError as exc:
            raise RcError(f"gboat build step failed (rc={exc.returncode})") from exc
        finally:
            if sbx:
                subprocess.run(["gboat", "rm", sbx], capture_output=True, check=False)


def cmd_cut(args: argparse.Namespace) -> int:
    if not RC_ID_RE.match(args.rc_id):
        raise RcError(f"invalid --rc-id: {args.rc_id!r}")
    if args.branch == "main" or not args.branch:
        raise RcError(f"--branch must not be 'main' (Policy 18; default {DEFAULT_BRANCH!r})")

    repo = Path(args.repo).resolve()
    commit = git_rev_parse(repo, args.commit)
    cargo_toml = git_show_file(repo, commit, "Cargo.toml")
    cargo_profile = parse_cargo_release_profile(cargo_toml)
    # rc2+ cut criterion (supervisor 2026-12-08, F-083): a NON-ROOT full-workspace
    # nextest green on this exact commit, apart from registered owned reds.
    # Checked before any build so a red candidate costs nothing.
    ws_tests: dict[str, Any] | None = None
    if args.workspace_evidence:
        ws_tests = workspace_evidence(Path(args.workspace_evidence), commit,
                                      Path(args.known_reds) if args.known_reds else None,
                                      Path(args.findings))
    elif not args.from_bin_dir:
        raise RcError("a real cut needs --workspace-evidence <dir> from tools/release-candidate/workspace-test.sh "
                      "(non-root full-workspace nextest on the candidate commit)")

    out_root = Path(args.out_dir).expanduser().resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    os.chmod(out_root, 0o700)
    rc_dir = out_root / args.rc_id
    manifest_path = rc_dir / "manifest.json"
    if manifest_path.exists() and not args.force:
        raise RcError(f"RC manifest already exists (refusing overwrite without --force): {manifest_path}")
    rc_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(rc_dir, 0o700)

    selected = SHIPPED_BINARIES
    if args.binaries:
        want = {b.strip() for b in args.binaries.split(",") if b.strip()}
        known = {b[0]: b for b in SHIPPED_BINARIES}
        unknown = sorted(want - set(known))
        if unknown:
            raise RcError(f"unknown shipped binary name(s): {unknown}")
        selected = tuple(known[b] for b in sorted(want))

    stage_bin_dir = rc_dir / "bin"
    if args.from_bin_dir:
        src_dir = Path(args.from_bin_dir).resolve()
        builder = "pre-built"
        if args.copy_bins:
            stage_bin_dir.mkdir(parents=True, exist_ok=True)
            for name, _, _ in selected:
                src = src_dir / name
                if not src.exists():
                    raise RcError(f"missing binary in --from-bin-dir: {src}")
                shutil.copy2(src, stage_bin_dir / name)
            hash_dir = stage_bin_dir
        else:
            hash_dir = src_dir
    elif args.builder == "colab":
        builder = "colab"
        build_via_colab(commit, stage_bin_dir, selected)
        hash_dir = stage_bin_dir
    elif args.builder == "gboat":
        builder = "gboat"
        build_via_gboat(repo, commit, args.rc_id, stage_bin_dir, selected)
        hash_dir = stage_bin_dir
    else:
        raise RcError(f"unsupported --builder: {args.builder!r}")

    binaries_meta: dict[str, dict[str, Any]] = {}
    for name, pkg, bin_name in selected:
        p = hash_dir / name
        if not p.exists():
            raise RcError(f"missing built binary: {p}")
        if not os.access(p, os.X_OK):
            raise RcError(f"built binary is not executable: {p}")
        digest, size_bytes = sha256_file(p)
        binaries_meta[name] = {
            "package": pkg,
            "bin": bin_name,
            "sha256": digest,
            "size_bytes": size_bytes,
        }

    manifest: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "rc_id": args.rc_id,
        "commit": commit,
        "branch": args.branch,
        "created_at": utc_now_iso(),
        "builder": builder,
        "profile": "release",
        "cargo_profile": cargo_profile,
        "binaries": binaries_meta,
        "results_file": "results.jsonl",
    }
    if ws_tests is not None:
        manifest["workspace_tests"] = ws_tests
    if MULTICALL_EXE in binaries_meta:
        manifest["multicall_aliases"] = list(MULTICALL_ALIASES)
    validate_manifest(manifest)
    atomic_write_json(manifest_path, manifest, mode=0o600)

    if hash_dir == stage_bin_dir and "multicall_aliases" in manifest:
        make_alias_links(stage_bin_dir)

    results_path = rc_dir / "results.jsonl"
    if not results_path.exists():
        fd = os.open(results_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)

    summary = {
        "ok": True,
        "rc_id": args.rc_id,
        "commit": commit,
        "branch": args.branch,
        "builder": builder,
        "manifest": str(manifest_path),
        "manifest_sha256": canonical_manifest_sha256(manifest),
        "results_file": str(results_path),
        "binaries": binaries_meta,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _junit_cases(junit: Path) -> tuple[list[str], list[str]]:
    """(all test ids, failed test ids) from a nextest JUnit file; id = `<classname>::<name>`."""
    import xml.etree.ElementTree as ET  # noqa: PLC0415

    try:
        root = ET.parse(junit).getroot()
    except (OSError, ET.ParseError) as exc:
        raise RcError(f"cannot parse workspace JUnit {junit}: {exc}") from exc
    tests: list[str] = []
    failed: list[str] = []
    for tc in root.iter("testcase"):
        tid = f"{tc.get('classname', '')}::{tc.get('name', '')}"
        tests.append(tid)
        if tc.find("failure") is not None or tc.find("error") is not None:
            failed.append(tid)
    return tests, failed


def _load_known_reds(path: Path) -> dict[str, str]:
    """`<test id>\t<F-id>` lines (`#` comments allowed) -> {test id: F-id}."""
    out: dict[str, str] = {}
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2 or not FINDING_ID_RE.match(parts[1].strip()):
            raise RcError(f"{path}:{n}: expected '<test id>\\t<F-id>'")
        out[parts[0].strip()] = parts[1].strip()
    return out


def _load_findings(path: Path) -> dict[str, dict[str, str]]:
    rows = path.read_text(encoding="utf-8").splitlines()
    if not rows:
        raise RcError(f"empty findings register: {path}")
    head = rows[0].split("\t")
    return {f[0]: dict(zip(head, f)) for f in (r.split("\t") for r in rows[1:]) if f and FINDING_ID_RE.match(f[0])}


def workspace_evidence(evidence_dir: Path, commit: str, known_reds: Path | None,
                       findings: Path) -> dict[str, Any]:
    """Validate a `workspace-test.sh` run for `commit` (fail-closed) and summarize it for the manifest.

    Requires: provenance for exactly `commit`, a non-root runner (euid != 0), a
    complete nextest exit, the JUnit file whose sha256 the provenance names, and
    every failing test listed in `known_reds` against an OPEN finding that has
    an owner in the findings register.
    """
    ed = Path(evidence_dir)
    prov_p, junit_p = ed / "provenance.json", ed / "junit.xml"
    for p in (prov_p, junit_p):
        if not p.is_file() or p.is_symlink():
            raise RcError(f"workspace evidence is missing {p.name}: {ed}")
    try:
        prov = json.loads(prov_p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RcError(f"cannot parse {prov_p}: {exc}") from exc
    if prov.get("schema") != WORKSPACE_EVIDENCE_SCHEMA:
        raise RcError(f"unsupported workspace evidence schema {prov.get('schema')!r}")
    if prov.get("commit") != commit:
        raise RcError(f"workspace tests ran on {prov.get('commit')!r}, not the candidate {commit}")
    euid = prov.get("euid")
    if not isinstance(euid, int) or isinstance(euid, bool) or euid == 0:
        raise RcError(f"workspace tests must run as a NON-ROOT user (euid {euid!r})")
    if prov.get("complete") is not True:
        raise RcError("workspace test run did not complete (build failure, timeout or abort)")
    junit_sha, _ = sha256_file(junit_p)
    if prov.get("junit_sha256") != junit_sha:
        raise RcError("junit.xml does not match the provenance sha256")
    tests, failed = _junit_cases(junit_p)
    if not tests:
        raise RcError("workspace JUnit has no test cases")
    reds = _load_known_reds(known_reds) if known_reds else {}
    register = _load_findings(findings) if (reds and failed) else {}
    allowed: list[dict[str, str]] = []
    problems: list[str] = []
    for tid in sorted(set(failed)):
        fid = reds.get(tid)
        if fid is None:
            problems.append(f"unregistered red: {tid}")
            continue
        row = register.get(fid)
        if row is None:
            problems.append(f"{tid}: {fid} is not in {findings}")
        elif not (row.get("owner") or "").strip():
            problems.append(f"{tid}: {fid} has no owner")
        elif (row.get("status") or "").upper().startswith("CLOSED"):
            problems.append(f"{tid}: {fid} is CLOSED but the test still fails")
        else:
            allowed.append({"test": tid, "finding": fid, "owner": row["owner"].strip()})
    if problems:
        raise RcError("workspace tests are not green: " + "; ".join(problems[:20])
                      + (f" (+{len(problems) - 20} more)" if len(problems) > 20 else ""))
    return {
        "commit": commit,
        "runner_euid": euid,
        "junit_sha256": junit_sha,
        "tests": len(tests),
        "failed": len(set(failed)),
        "allowed_reds": allowed,
        "finished_utc": str(prov.get("finished_utc", "")),
    }


def read_results(rc_path: Path) -> tuple[dict[str, Any], str, list[dict[str, Any]], list[str]]:
    """Load the manifest and every results.jsonl entry, plus reasons for any rejected line."""
    manifest, manifest_sha = load_manifest(rc_path)
    results_path = resolve_results_path(rc_path, manifest)
    entries: list[dict[str, Any]] = []
    rejected: list[str] = []
    if not results_path.exists():
        return manifest, manifest_sha, entries, rejected
    st = os.lstat(results_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RcError(f"results file must be a regular non-symlink file: {results_path}")
    for n, line in enumerate(results_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            rejected.append(f"line {n}: not JSON")
            continue
        if not isinstance(e, dict):
            rejected.append(f"line {n}: not an object")
            continue
        bad = [k for k, want in (("rc_id", manifest["rc_id"]), ("commit", manifest["commit"]),
                                 ("manifest_sha256", manifest_sha)) if e.get(k) != want]
        if bad:
            rejected.append(f"line {n} ({e.get('gate')}): {', '.join(bad)} differ from the manifest")
            continue
        e["_line"] = n
        entries.append(e)
    return manifest, manifest_sha, entries, rejected


def entry_id(e: dict[str, Any]) -> str:
    """Stable id of one results line (what a waiver names): 16 hex of sha256 over its line number in the
    append-only results file plus its canonical JSON, so two identical FAIL lines get distinct ids."""
    body = {k: v for k, v in e.items() if k != "_line"}
    text = f"{e.get('_line')}:" + json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def is_waiver(e: dict[str, Any]) -> bool:
    return e.get("kind") == "waiver"


def record_waiver(rc_path: Path, fail_id: str, reason: str, by: str, *, date_utc: str | None = None) -> dict[str, Any]:
    """Append a supervisor waiver for ONE recorded FAIL (fail-closed status otherwise blocks on it)."""
    manifest, manifest_sha, entries, _ = read_results(rc_path)
    fails = {entry_id(e): e for e in entries if not is_waiver(e) and e.get("verdict") == "FAIL"}
    if fail_id not in fails:
        raise RcError(f"no recorded FAIL with id {fail_id!r} on {manifest['rc_id']} (see `status` fails)")
    if any(is_waiver(e) and e.get("waives") == fail_id for e in entries):
        raise RcError(f"FAIL {fail_id} is already waived")
    if len(reason.strip()) < 20:
        raise RcError("a waiver needs a reason of at least 20 characters")
    if not by.strip():
        raise RcError("a waiver needs --by (who decided it)")
    entry = {
        "schema": SCHEMA_VERSION,
        "kind": "waiver",
        "rc_id": manifest["rc_id"],
        "manifest_sha256": manifest_sha,
        "commit": manifest["commit"],
        "gate": fails[fail_id]["gate"],
        "waives": fail_id,
        "reason": reason.strip(),
        "waived_by": by.strip(),
        "date_utc": date_utc or utc_now_iso(),
    }
    _append_results_line(resolve_results_path(rc_path, manifest), entry)
    return entry


def entry_counts(e: dict[str, Any]) -> bool:
    """A results entry counts only as a PASS with counts_for_gate and (unless binary-free) verified binaries."""
    if e.get("verdict") != "PASS" or e.get("counts_for_gate") is not True:
        return False
    vb = e.get("verified_binaries")
    if e.get("harness_overrides") is not None:
        try:  # a hand-edited line cannot smuggle in an override the tool would refuse
            check_harness_overrides(str(e.get("gate")), e["harness_overrides"], vb)
        except RcError:
            return False
    return e.get("gate") in BINARYLESS_GATES or (isinstance(vb, list) and len(vb) > 0)


def _distinct_conformance_passes(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Count a run once per threshold even when the recorder retries or evidence moves."""
    seen_ids: set[str] = set()
    seen_refs: set[str] = set()
    distinct = []
    for e in entries:
        ref = e.get("log_ref")
        run_id = e.get("conformance_run_id")
        if not isinstance(ref, str) or not ref.strip():
            continue
        if run_id is not None and (not isinstance(run_id, str) or not run_id.strip()):
            continue
        # Older results have only the log reference. Retain all rows, including
        # duplicates, for provenance and the independent unwaived-FAIL check.
        if ref not in seen_refs and run_id not in seen_ids:
            distinct.append(e)
        seen_refs.add(ref)
        if run_id:
            seen_ids.add(run_id)
    return distinct


def rc_status(rc_path: Path) -> dict[str, Any]:
    """Fold results.jsonl into a per-cutover-gate qualification verdict (fail-closed)."""
    manifest, manifest_sha, all_entries, rejected = read_results(rc_path)
    entries = [e for e in all_entries if not is_waiver(e)]
    # Fail-closed (supervisor 2026-12-08): every FAIL recorded on the RC, on any
    # gate, blocks until a waiver names it. No PASS before or after erases it.
    # INCOMPLETE (preemption, harness gap) is shown but does not block.
    waivers = {e.get("waives"): e for e in all_entries if is_waiver(e)}
    fails = [{"id": entry_id(e), "gate": e.get("gate"), "log_ref": e.get("log_ref"), "date_utc": e.get("date_utc"),
              "waived": entry_id(e) in waivers,
              "waiver_reason": (waivers.get(entry_id(e)) or {}).get("reason")}
             for e in entries if e.get("verdict") == "FAIL"]
    unwaived = [f for f in fails if not f["waived"]]
    gates: dict[str, Any] = {}
    for gate, (source, need) in CUTOVER_GATES.items():
        mine = [e for e in entries if e.get("gate") == source]
        counting = [e for e in mine if entry_counts(e)]
        if source in ("conformance-70-run", "conformance-100-run"):
            counting = _distinct_conformance_passes(counting)
        latest = mine[-1] if mine else None
        gate_unwaived = [f["id"] for f in unwaived if f["gate"] == source]
        gates[gate] = {
            "qualified": len(counting) >= need and not gate_unwaived,
            "unwaived_fails": gate_unwaived,
            "counting_passes": len(counting),
            "required_passes": need,
            "runs": len(mine),
            "latest_verdict": latest.get("verdict") if latest else None,
            "latest_log_ref": latest.get("log_ref") if latest else None,
            "non_pass_runs": sum(1 for e in mine if e.get("verdict") != "PASS"),
            "harness_overrides": sorted({f"{n}={o.get('sha256')}@{o.get('commit')}"
                                         for e in counting for n, o in (e.get("harness_overrides") or {}).items()}),
        }
    other = sorted({str(e.get("gate")) for e in entries} - {src for src, _ in CUTOVER_GATES.values()})
    missing = [g for g, v in gates.items() if not v["qualified"]]
    blockers = list(rejected)
    blockers += [f"unwaived FAIL {f['id']} on {f['gate']} ({f['log_ref']}): rerun cannot erase it; "
                 f"needs `rc.py waive` by the supervisor" for f in unwaived]
    if "workspace_tests" not in manifest:
        blockers.append("manifest has no non-root full-workspace test evidence (cut --workspace-evidence)")
    if manifest["builder"] == "pre-built":
        # `cut --from-bin-dir` hashes whatever it is given: no evidence the
        # binaries were built from `commit` with the fat-LTO release profile.
        blockers.append("builder is pre-built: no build provenance; cut with --builder colab|gboat")
    return {
        "ok": not missing and not blockers,
        "blockers": blockers,
        "rc_id": manifest["rc_id"],
        "commit": manifest["commit"],
        "branch": manifest["branch"],
        "manifest_sha256": manifest_sha,
        "qualifies_for_cutover": not missing and not blockers,
        "missing_gates": missing,
        "rejected_result_lines": rejected,
        "gates": gates,
        "informative_gates": other,
        "fails": fails,
    }


def _read_sums(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and SHA256_RE.match(parts[0]):
            out[parts[1].lstrip("*").rsplit("/", 1)[-1]] = parts[0]
    return out


def _conformance_spec_ids() -> set[str]:
    """Use the same suite as the nightly analyzer, independent of the submitted rows."""
    import tomllib

    try:
        with (REPO_ROOT / "conformance/ledger.toml").open("rb") as f:
            tests = tomllib.load(f)["tests"]
        ids = {test["id"] for test in tests}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RcError(f"cannot read conformance spec IDs from ledger.toml: {exc}") from exc
    if (len(tests) != CONFORMANCE_TOTAL or len(ids) != CONFORMANCE_TOTAL
            or not all(isinstance(sid, str) and sid.strip() for sid in ids)):
        raise RcError(f"expected {CONFORMANCE_TOTAL} distinct conformance specs in ledger.toml")
    return ids


def conformance_verdicts(rc_path: Path, run_dir: Path) -> dict[str, Any]:
    """Judge one nightly-conformance run directory against an RC manifest.

    Binds the run to the RC through the run's own SHA256SUMS (every listed
    shipped binary must match the manifest, and rustkube-server-single must be
    listed) and META `SHA=` (must equal the RC commit). Fail-closed per policy
    19: a spec with no disposition (`notrun`) makes the run INCOMPLETE.
    """
    manifest, _ = load_manifest(rc_path)
    rd = Path(run_dir)
    meta_p, res_p, sums_p = rd / "META", rd / "results.json", rd / "SHA256SUMS"
    for p in (meta_p, res_p, sums_p):
        if not p.is_file():
            raise RcError(f"conformance run is missing {p.name}: {rd}")
    meta = dict(l.split("=", 1) for l in meta_p.read_text(encoding="utf-8").splitlines() if "=" in l)
    if meta.get("SHA") != manifest["commit"]:
        raise RcError(f"conformance run commit {meta.get('SHA')!r} is not RC commit {manifest['commit']}")
    sums = _read_sums(sums_p)
    if "rustkube-server-single" not in sums and not (manifest.get("multicall_aliases") and MULTICALL_EXE in sums):
        raise RcError("conformance SHA256SUMS does not list the server (rustkube-server-single, or the multicall rustkube)")
    aliases = set(manifest.get("multicall_aliases") or ())
    verified: list[str] = []
    for name, sha in sorted(sums.items()):
        rec = manifest["binaries"].get(name)
        if rec is None and name in aliases:
            rec = manifest["binaries"][MULTICALL_EXE]  # an alias hashes to the one multicall file
        if rec is None:
            raise RcError(f"conformance binary {name!r} is not in RC manifest {manifest['rc_id']!r}")
        if rec["sha256"] != sha:
            raise RcError(f"conformance binary {name} sha256 {sha} != RC {rec['sha256']} (not the RC build)")
        verified.append(name)
    rows = json.loads(res_p.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or not rows:
        raise RcError("conformance results.json has no rows")
    status = Counter(str(r.get("status")) for r in rows if isinstance(r, dict))
    total = sum(status.values())
    diff_p = rd / "diff.txt"
    regressions = (sum(1 for l in diff_p.read_text(encoding="utf-8").splitlines() if l.startswith("REGRESSION\t"))
                   if diff_p.is_file() else None)
    complete = meta.get("MODE") == "full" and meta.get("STATUS") == "complete"
    reasons: list[str] = []
    if not complete:
        reasons.append(f"run is MODE={meta.get('MODE')} STATUS={meta.get('STATUS')}, not full/complete")
    if meta.get("INCOMPLETE_SLICES", "").strip():
        reasons.append("run reports incomplete slices")
    if len(rows) != CONFORMANCE_TOTAL or total != len(rows):
        reasons.append(f"{total} valid rows out of {len(rows)}, expected {CONFORMANCE_TOTAL}")
    expected = _conformance_spec_ids()
    ids = Counter(r["id"] for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str))
    if set(ids) != expected or any(n != 1 for n in ids.values()):
        reasons.append(f"spec IDs: {len(expected - ids.keys())} missing, {len(ids.keys() - expected)} unexpected, "
                       f"{sum(n - 1 for n in ids.values())} duplicate")
    known = {"passed", "failed", "skipped", "timing-parallel", "multinode", "vacuous",
             "notrun", "interrupted", "unscheduled"}
    if status.keys() - known:
        reasons.append("missing or unknown spec disposition")
    if status.get("notrun"):
        reasons.append(f"{status['notrun']} spec(s) without a disposition (notrun)")
    if status.get("interrupted"):
        reasons.append(f"{status['interrupted']} spec(s) interrupted (suite/slice did not finish)")
    if status.get("unscheduled"):
        reasons.append(f"{status['unscheduled']} spec(s) outside the run's scope (unscheduled)")
    v70 = v100 = "INCOMPLETE" if reasons else ""
    if not reasons:
        ok70 = regressions == 0 and status.get("passed", 0) >= CONFORMANCE_MIN_70
        v70 = "PASS" if ok70 else "FAIL"
        v100 = "PASS" if status.get("passed", 0) == CONFORMANCE_TOTAL else "FAIL"
    # Two-node nightlies supply a unique RUN_ID. Older runs use the
    # measured results (including per-spec times), independent of directory.
    run_id = meta.get("RUN_ID", "").strip()
    if not run_id:
        # Reformatting results or changing spec order does not make another run.
        evidence = "\n".join(sorted(json.dumps(row, sort_keys=True) for row in rows)).encode()
        run_id = "sha256:" + hashlib.sha256(evidence).hexdigest()
    return {"conformance_run_id": run_id, "conformance-70-run": v70, "conformance-100-run": v100, "verified_binaries": verified,
            "passed": status.get("passed", 0), "total": total, "regressions": regressions,
            "statuses": dict(status), "reasons": reasons}


def cmd_status(args: argparse.Namespace) -> int:
    result = rc_status(Path(args.rc))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["qualifies_for_cutover"] else 3


def cmd_record_conformance(args: argparse.Namespace) -> int:
    v = conformance_verdicts(Path(args.rc), Path(args.run_dir))
    note = f"{v['passed']}/{v['total']} passed, regressions={v['regressions']}"
    if v["reasons"]:
        note += "; " + "; ".join(v["reasons"])
    # Supervisor ruling 2026-12-08: conformance-70 records every run; conformance-100 records only a
    # full 462/462 PASS, so an expected 460/462 run never writes a blocking conformance-100 FAIL.
    gates = ["conformance-70-run"] + (["conformance-100-run"] if v["conformance-100-run"] == "PASS" else [])
    entries = [record_gate_result(Path(args.rc), gate, v[gate], str(args.run_dir),
                                  verified_binaries=v["verified_binaries"], notes=note[:500],
                                  conformance_run_id=v["conformance_run_id"])
               for gate in gates]
    skipped = [] if "conformance-100-run" in gates else [{"gate": "conformance-100-run", "verdict": v["conformance-100-run"],
                                                           "why": "recorded only on a full 462/462 pass"}]
    print(json.dumps({"ok": True, "verdicts": v, "recorded": entries, "not_recorded": skipped},
                     indent=2, sort_keys=True))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    req = [b.strip() for b in args.binaries.split(",") if b.strip()] if args.binaries else None
    if args.commit:
        manifest, _ = load_manifest(Path(args.rc))
        if manifest["commit"] != args.commit:
            raise RcError(f"RC manifest commit {manifest['commit']} is not the commit under test {args.commit}")
    result = verify_bin_dir(Path(args.rc), Path(args.bin_dir), required_binaries=req)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_stage(args: argparse.Namespace) -> int:
    names = [b.strip() for b in args.binaries.split(",") if b.strip()] if args.binaries else None
    print(json.dumps(stage_bins(Path(args.rc), Path(args.out), names), indent=2, sort_keys=True))
    return 0


def cmd_waive(args: argparse.Namespace) -> int:
    entry = record_waiver(Path(args.rc), args.fail_id, args.reason, args.by)
    print(json.dumps(entry, indent=2, sort_keys=True))
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    vb = [b.strip() for b in args.verified_binaries.split(",") if b.strip()] if args.verified_binaries else None
    entry = record_gate_result(
        Path(args.rc),
        args.gate,
        args.verdict,
        args.log_ref,
        counts_for_gate=args.counts_for_gate,
        verified_binaries=vb,
        notes=args.notes,
        harness_overrides=collect_harness_overrides(args.harness_override),
    )
    print(json.dumps(entry, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tools/release-candidate/run.sh",
        description="Policy-18 RustKube release-candidate manifest tool (cut / verify / record).",
    )
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("cut", help="Build (or pin) full-release binaries and write a private RC manifest")
    c.add_argument("--rc-id", required=True, help="Release candidate identifier (e.g. rc1)")
    c.add_argument("--commit", default=DEFAULT_BRANCH, help=f"Git revision to cut (default: {DEFAULT_BRANCH})")
    c.add_argument("--branch", default=DEFAULT_BRANCH, help=f"Branch name recorded in manifest (default: {DEFAULT_BRANCH}; never 'main')")
    c.add_argument("--repo", default=str(REPO_ROOT), help="Path to local RustKube git repo")
    c.add_argument("--builder", choices=("colab", "gboat"), default="colab", help="Remote full-release builder (default: colab)")
    c.add_argument("--from-bin-dir", default=None, help="Hash pre-built full-release binaries from this dir instead of building")
    c.add_argument("--copy-bins", action="store_true", help="With --from-bin-dir, copy binaries into <out-dir>/<rc-id>/bin")
    c.add_argument("--binaries", default=None, help="Comma-separated subset of shipped binaries (default: all 6)")
    c.add_argument("--out-dir", default=str(DEFAULT_RC_ROOT), help=f"Private RC cache root (default: {DEFAULT_RC_ROOT})")
    c.add_argument("--force", action="store_true", help="Overwrite an existing manifest for the same --rc-id")
    c.add_argument("--workspace-evidence", default=None,
                   help="dir from workspace-test.sh (provenance.json + junit.xml); required unless --from-bin-dir")
    c.add_argument("--known-reds", default=None, help="TSV '<test id>\\t<F-id>' of registered, owned reds")
    c.add_argument("--findings", default=str(DEFAULT_FINDINGS), help=f"findings register (default {DEFAULT_FINDINGS})")

    v = sub.add_parser("verify", help="Verify staged binaries against an RC manifest (fail-closed)")
    v.add_argument("--rc", required=True, help="Path to RC manifest.json")
    v.add_argument("--bin-dir", required=True, help="Directory holding staged binaries to verify")
    v.add_argument("--binaries", default=None, help="Comma-separated subset of manifest binaries to verify (default: all)")
    v.add_argument("--commit", default=None, help="Also require the RC manifest commit to equal this full sha")

    r = sub.add_parser("record", help="Append a gate result to the RC manifest's results.jsonl")
    r.add_argument("--rc", required=True, help="Path to RC manifest.json")
    r.add_argument("--gate", required=True, help="Gate identifier (e.g. three-node-ha)")
    r.add_argument("--verdict", required=True, choices=VALID_VERDICTS, help="Gate verdict")
    r.add_argument("--log-ref", required=True, help="Log or report reference for the gate run")
    r.add_argument("--counts-for-gate", action=argparse.BooleanOptionalAction, default=None, help="Override counts_for_gate (always false if verdict != PASS)")
    r.add_argument("--verified-binaries", default=None, help="Comma-separated list of verified binaries")
    r.add_argument("--notes", default=None, help="Optional short sanitized note")
    r.add_argument("--harness-override", action="append", default=[], metavar="BIN=SHA256@COMMIT",
                   help="declared non-manifest harness binary; only rk-shadow-mirror on gate shadow-soak")

    s = sub.add_parser("status", help="Per-cutover-gate qualification of an RC (exit 0 only if every gate qualifies)")
    s.add_argument("--rc", required=True, help="Path to RC manifest.json")

    rcf = sub.add_parser("record-conformance",
                         help="Record a nightly-conformance run dir as conformance-70-run / conformance-100-run")
    rcf.add_argument("--rc", required=True, help="Path to RC manifest.json")
    rcf.add_argument("--run-dir", required=True, help="nightly/<date>-<sha8> dir (META, results.json, SHA256SUMS)")

    st = sub.add_parser("stage", help="Copy an RC's pinned binaries + multicall alias symlinks into a gate bin dir, verified")
    st.add_argument("--rc", required=True, help="Path to RC manifest.json (binaries come from <rc dir>/bin)")
    st.add_argument("--out", required=True, help="Destination bin dir")
    st.add_argument("--binaries", help="Comma-separated pinned files to copy (default: all); aliases always added")

    w = sub.add_parser("waive", help="Supervisor only: waive ONE recorded FAIL (by its `status` fails[].id) with a reason")
    w.add_argument("--rc", required=True, help="Path to RC manifest.json")
    w.add_argument("--fail-id", required=True, help="16-hex id of the FAIL entry, from `status` fails[]")
    w.add_argument("--reason", required=True, help="Why this FAIL does not block cutover (>= 20 chars)")
    w.add_argument("--by", required=True, help="Who decided the waiver (the supervisor)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "cut":
            return cmd_cut(args)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "record":
            return cmd_record(args)
        if args.command == "status":
            return cmd_status(args)
        if args.command == "record-conformance":
            return cmd_record_conformance(args)
        if args.command == "stage":
            return cmd_stage(args)
        if args.command == "waive":
            return cmd_waive(args)
        raise RcError(f"unknown command: {args.command!r}")
    except RcError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
