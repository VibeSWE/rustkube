#!/usr/bin/env python3
"""Produce the qualifiable release artifact + digest-bound evidence for a CUT release candidate.

Runs AFTER `tools/release-candidate/rc.py cut`, from the RC's existing binaries (never rebuilds)
and the RC's own gate outputs, so `qualify_artifact.py --rc` can reach `counts_for_gate: true`.
Every subcommand takes `--rc ~/.cache/rk-rc/<rc>/manifest.json` (validated by rc.py).

  package     --repo R [--bin-dir D] --out-dir O
      Verifies D (default: <rc dir>/bin) against the manifest (sha256 + size), then writes:
      O/rustkube-<rc>.tar.gz   deterministic tarball: ONE top dir `rustkube-<rc>/` holding every
                               manifest binary (mode 0755) and SHA256SUMS (0644); entries in byte
                               order, GNU/ustar headers (no pax records), uid/gid 0, empty
                               uname/gname, mtime = RC commit time; gzip mtime 0, no file name.
                               Multicall RC (manifest `multicall_aliases`): ONE `rustkube` exe plus
                               each declared alias as a symlink `<alias> -> rustkube` (same dir; the
                               only link the qualifier accepts). Aliases are not files: they are NOT
                               in SHA256SUMS, so artifact_digest covers the real files only.
      O/SHA256SUMS             qualify_artifact.render_manifest() of {binary: sha256} (the same
                               bytes as inside the tarball).
      O/rustkube-<rc>.cdx.json CycloneDX 1.5 JSON SBOM: every manifest binary with its SHA-256,
                               plus every `[[package]]` of `git show <commit>:Cargo.lock` (name,
                               version, purl, cargo source, SHA-256 checksum when present).
                               metadata.properties binds rustkube:commit / rustkube:rc_id /
                               rustkube:cargo_lock_sha256 / rustkube:artifact_digest.
      O/package.json           summary (artifact_digest, tarball/SBOM sha256, commit, rc_id).
  conformance --run-dir D --out F   nightly conformance run dir (META, results.json, SHA256SUMS),
                                    judged by rc.conformance_verdicts(): META SHA must be the RC
                                    commit and every listed binary must match the manifest.
                                    result=pass only for a full/complete 462/462 run.
  chaos       --report R --out F    tools/crash-powerloss `--report-out` JSON. Its recorded
                                    rustkube-server-single sha256 (and its `rc` block, when
                                    present) must match the RC. result=pass only when the report
                                    says outcome=PASS, passed=true, counts_for_gate=true.
  three-node  --measurement M --baseline-measurement K --out F
                                    M (target rustkube) and K (target k3s) are the
                                    `three-node-measurement.json` files of a `three-rustkube` and a
                                    `three-k3s` run of tools/bench-vs-k3s-baseline/venue (F-087). M must
                                    be bound to the RC. K must come from the same venue (vm_type,
                                    cpu_model, vcpus, kernel) with the same pods/node, settle and idle
                                    window, workload stopped; otherwise refused. Nodes are paired by
                                    sorted node name. result is pass only when qualify_artifact's own
                                    budgets hold: per node RustKube idle wakeups/s <= K3s (F-095 rc2
                                    hard gate), sched_yield == 0, BPF <= 2 MiB/node, PSS sum <= 384 MiB.
                                    The ADR-024 `< 6/s` goal is reported (`adr_goal_6_per_s_met`).

artifact_digest (identical to qualify_artifact's definition for this tarball):
    sha256( render_manifest({name: sha256 for every binary in the RC manifest}) )
i.e. the sha256 of the shipped SHA256SUMS bytes.

three-node measurement input (schema `rustkube.three-node-measurement/v2`, venue.py validate_three_node):
    {"schema": "rustkube.three-node-measurement/v2", "target": "rustkube" | "k3s",
     "commit": "<40-hex RC commit>" | null (k3s), "k3s_version": null | "vX.Y.Z+k3sN",
     "binaries": {"rustkube-server-single" | "k3s": "<sha256 the nodes ran>", ...},
     "venue": {"vm_type", "cpu_model", "vcpus", "kernel", ...}, "scope": "<F-095 scope>",
     "workload": {"pods_per_node", "settle_s", "idle_window_s", "workload_stopped": true},
     "bpftool": {...}, "captured_at": "...", "method": "...",
     "nodes": [{"node", "pss_mib", "bpf_maps_mib", "bpf": {"method", ...}, "idle_wakeups_per_s",
                "wakeup_breakdown": {"per_process_per_s", "top_threads_per_s"}, "sched_yield"}, x3]}

Evidence docs are `rustkube.release-evidence/v1`, carry rc_id/commit/manifest_sha256 and the
sha256 of every source file read. Never emits "result": "pass" unless the source says pass.
Exit codes: 0 written (result pass), 1 written but result is NOT pass, 2 refused (bad input,
digest/commit mismatch, usage) and nothing written. Pure stdlib; no `assert` statements.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import uuid
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import qualify_artifact as qa  # noqa: E402

REPO_ROOT = pathlib.Path(os.environ.get("RK_QUALIFY_REPO_ROOT") or HERE.parent.parent)
GENERATOR = "tools/release-artifact-qualify/package_rc.py"
SERVER = qa.SERVER_BINARY
CRASH_REPORT_SCHEMA = "rustkube.io/crash-powerloss-report/v1"
CRASH_NODE = "test-crash-powerloss"
MEASUREMENT_SCHEMA = "rustkube.three-node-measurement/v2"
# Same-venue proof between the RustKube measurement and its K3s baseline (F-095): facts that must be equal.
VENUE_MATCH_KEYS = ("vm_type", "cpu_model", "vcpus", "kernel")
WORKLOAD_MATCH_KEYS = ("pods_per_node", "settle_s", "idle_window_s")
INPUT_MAX_BYTES = qa.EVIDENCE_MAX_BYTES
_HEX64 = re.compile(r"[0-9a-f]{64}")


class PackageError(Exception):
    """Refused input (exit 2): nothing is written."""


def _rc_mod() -> Any:
    rc_py = REPO_ROOT / "tools" / "release-candidate" / "rc.py"
    spec = importlib.util.spec_from_file_location("rk_release_candidate", rc_py)
    if spec is None or spec.loader is None:
        raise PackageError(f"cannot load release-candidate module at {rc_py}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_rc(rc_path: pathlib.Path) -> tuple[dict[str, Any], str]:
    rc = _rc_mod()
    try:
        manifest, msha = rc.load_manifest(rc_path)
    except rc.RcError as e:
        raise PackageError(f"RC manifest: {e}") from e
    # A multicall RC (`multicall_aliases`, rc.py validated) ships ONE `rustkube` exe; rc1-style RCs the 5 binaries.
    required = [qa.MULTICALL_EXE] if manifest.get("multicall_aliases") else [s.name for s in qa.REQUIRED_BINARIES]
    missing = [n for n in required if n not in manifest["binaries"]]
    if missing:
        raise PackageError(f"RC {manifest['rc_id']} lacks required release binaries {missing}")
    return manifest, msha


def rc_sha256(manifest: dict[str, Any], name: str) -> str | None:
    """The RC digest of `name`: a pinned binary, or a declared multicall alias (= the one `rustkube` file)."""
    rec = manifest["binaries"].get(name)
    if rec is None and name in (manifest.get("multicall_aliases") or ()):
        rec = manifest["binaries"].get(qa.MULTICALL_EXE)
    return rec["sha256"] if rec is not None else None


def binary_digests(manifest: dict[str, Any]) -> dict[str, str]:
    return {n: rec["sha256"] for n, rec in manifest["binaries"].items()}


def artifact_digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(qa.render_manifest(binary_digests(manifest)).encode()).hexdigest()


def _read_capped(path: pathlib.Path, cap: int = INPUT_MAX_BYTES) -> bytes:
    try:
        return qa._read_input_file(path, cap)
    except OSError as e:
        raise PackageError(f"cannot read {path}: {e}") from e


def _load_json(path: pathlib.Path) -> tuple[Any, bytes]:
    raw = _read_capped(path)
    try:
        return json.loads(raw.decode("utf-8")), raw
    except (UnicodeDecodeError, ValueError) as e:
        raise PackageError(f"{path}: not JSON: {e}") from e


def _git(repo: pathlib.Path, *args: str) -> bytes:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if r.returncode != 0:
        raise PackageError(f"git {' '.join(args)} failed in {repo}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


# ---------------------------------------------------------------------------
# Tarball + SBOM
# ---------------------------------------------------------------------------


def read_rc_binaries(rc_path: pathlib.Path, manifest: dict[str, Any], bin_dir: pathlib.Path) -> dict[str, bytes]:
    """Every manifest binary's bytes, each re-verified (sha256 + size) against the manifest."""
    rc = _rc_mod()
    try:
        rc.verify_bin_dir(rc_path, bin_dir)
    except rc.RcError as e:
        raise PackageError(f"bin dir does not match RC: {e}") from e
    out: dict[str, bytes] = {}
    for name, rec in sorted(manifest["binaries"].items()):
        data = _read_capped(bin_dir / name, qa.TARBALL_MAX_BYTES)
        if hashlib.sha256(data).hexdigest() != rec["sha256"] or len(data) != rec["size_bytes"]:
            raise PackageError(f"{name} changed while packaging (sha256/size no longer match the RC manifest)")
        out[name] = data
    return out


def build_tarball(rc_id: str, payload: dict[str, bytes], mtime: int,
                  aliases: tuple[str, ...] | list[str] = ()) -> tuple[bytes, str]:
    """(gzip bytes, SHA256SUMS text): byte-identical output for identical inputs.

    Multicall RCs: each declared alias ships as a symlink `<alias> -> rustkube` in the same directory (the only
    link qualify_artifact's strict extraction accepts). Aliases are not files, so SHA256SUMS (and artifact_digest)
    list only real files, exactly like rc.py's manifest."""
    sums = qa.render_manifest({n: hashlib.sha256(d).hexdigest() for n, d in payload.items()})
    top = f"rustkube-{rc_id}"
    files = {**payload, qa.MANIFEST_NAME: sums.encode()}
    if aliases and qa.MULTICALL_EXE not in payload:
        raise PackageError(f"multicall aliases {list(aliases)} need the {qa.MULTICALL_EXE} binary")
    links = {a: qa.MULTICALL_EXE for a in aliases}

    def info(name: str, kind: bytes, mode: int, size: int) -> tarfile.TarInfo:
        ti = tarfile.TarInfo(name)
        ti.type, ti.mode, ti.size, ti.mtime = kind, mode, size, mtime
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = ""
        return ti

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tf:
        tf.addfile(info(top, tarfile.DIRTYPE, 0o755, 0))
        for name in sorted({**files, **links}, key=lambda n: n.encode()):
            if name in links:
                ti = info(f"{top}/{name}", tarfile.SYMTYPE, 0o777, 0)
                ti.linkname = links[name]
                tf.addfile(ti)
                continue
            data = files[name]
            mode = 0o644 if name == qa.MANIFEST_NAME else 0o755
            tf.addfile(info(f"{top}/{name}", tarfile.REGTYPE, mode, len(data)), io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz, mtime=0, compresslevel=9) as g:
        g.write(raw.getvalue())
    return gz.getvalue(), sums


def parse_cargo_lock(text: str) -> list[dict[str, str]]:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise PackageError(f"Cargo.lock is not TOML: {e}") from e
    pkgs = doc.get("package")
    if not isinstance(pkgs, list) or not pkgs:
        raise PackageError("Cargo.lock has no [[package]] entries")
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for p in pkgs:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not isinstance(p.get("version"), str):
            raise PackageError(f"Cargo.lock package without name/version: {p!r}")
        ent = {"name": p["name"], "version": p["version"]}
        for k in ("source", "checksum"):
            if k in p:
                if not isinstance(p[k], str) or not p[k]:
                    raise PackageError(f"Cargo.lock {p['name']} {p['version']}: invalid {k} {p[k]!r}")
                ent[k] = p[k]
        if "checksum" in ent and not _HEX64.fullmatch(ent["checksum"]):
            raise PackageError(f"Cargo.lock {p['name']} {p['version']}: checksum is not 64 lowercase hex")
        key = (ent["name"], ent["version"], ent.get("source", ""))
        if key in seen:
            raise PackageError(f"Cargo.lock lists {key} twice")
        seen.add(key)
        out.append(ent)
    return sorted(out, key=lambda e: (e["name"], e["version"], e.get("source", "")))


def build_sbom(manifest: dict[str, Any], lock_text: str, commit_time: int) -> dict[str, Any]:
    commit, rc_id = manifest["commit"], manifest["rc_id"]
    digests = binary_digests(manifest)
    digest = artifact_digest(manifest)
    crates = parse_cargo_lock(lock_text)
    clash = sorted({c["name"] for c in crates if "checksum" in c} & set(digests))
    if clash:
        # qualify_artifact matches SBOM hashes by name: a crate checksum under a binary's name
        # would make that binary's declared SHA-256 ambiguous.
        raise PackageError(f"registry crate(s) {clash} share a shipped binary's name; SBOM would be ambiguous")
    components: list[dict[str, Any]] = [
        {"type": "application", "bom-ref": f"bin:{n}", "name": n, "version": rc_id,
         "hashes": [{"alg": "SHA-256", "content": d}]}
        for n, d in sorted(digests.items())
    ]
    for c in crates:
        purl = f"pkg:cargo/{c['name']}@{c['version']}"
        comp: dict[str, Any] = {"type": "library", "bom-ref": f"crate:{c['name']}@{c['version']}:{c.get('source', 'path')}",
                                "name": c["name"], "version": c["version"], "purl": purl}
        if "checksum" in c:
            comp["hashes"] = [{"alg": "SHA-256", "content": c["checksum"]}]
        if "source" in c:
            comp["properties"] = [{"name": "cargo:source", "value": c["source"]}]
        components.append(comp)
    when = dt.datetime.fromtimestamp(commit_time, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'rustkube-sbom:{commit}:{digest}')}",
        "version": 1,
        "metadata": {
            "timestamp": when,
            "tools": {"components": [{"type": "application", "name": GENERATOR}]},
            "component": {"type": "application", "bom-ref": "rustkube-release", "name": "rustkube", "version": rc_id},
            "properties": [
                {"name": qa.SBOM_COMMIT_PROPERTY, "value": commit},
                {"name": "rustkube:rc_id", "value": rc_id},
                {"name": "rustkube:cargo_lock_sha256", "value": hashlib.sha256(lock_text.encode()).hexdigest()},
                {"name": "rustkube:artifact_digest", "value": digest},
            ],
        },
        "components": components,
    }


def _write_atomic(path: pathlib.Path, data: bytes) -> None:
    if path.is_symlink():
        raise PackageError(f"refusing to write through symlink {path}")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        pathlib.Path(tmp).unlink(missing_ok=True)
        raise


def _json_bytes(doc: Any) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def cmd_package(ns: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    manifest, msha = load_rc(ns.rc)
    commit, rc_id = manifest["commit"], manifest["rc_id"]
    bin_dir = ns.bin_dir if ns.bin_dir is not None else ns.rc.parent / "bin"
    payload = read_rc_binaries(ns.rc, manifest, bin_dir)
    resolved = _git(ns.repo, "rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
    if resolved != commit:
        raise PackageError(f"repo resolves RC commit to {resolved!r}, not {commit}")
    commit_time = int(_git(ns.repo, "show", "-s", "--format=%ct", commit).decode().strip())
    try:
        lock_text = _git(ns.repo, "show", f"{commit}:Cargo.lock").decode("utf-8")
    except UnicodeDecodeError as e:
        raise PackageError(f"Cargo.lock at {commit} is not UTF-8: {e}") from e
    tar_bytes, sums = build_tarball(rc_id, payload, commit_time, sorted(manifest.get("multicall_aliases") or ()))
    digest = hashlib.sha256(sums.encode()).hexdigest()
    if digest != artifact_digest(manifest):
        raise PackageError("SHA256SUMS digest differs from the RC manifest digest (internal error)")
    sbom = build_sbom(manifest, lock_text, commit_time)
    # Self-check with the gate's own validators: the SBOM must pass qualify_artifact as produced.
    _fmt, problems = qa.verify_sbom(sbom, {n: hashlib.sha256(d).hexdigest() for n, d in payload.items()})
    if problems or qa.sbom_declared_commits(sbom) != [commit]:
        raise PackageError(f"generated SBOM fails qualify_artifact validation: {problems}")
    out = ns.out_dir
    out.mkdir(parents=True, exist_ok=True)
    tar_path, sbom_path = out / f"rustkube-{rc_id}.tar.gz", out / f"rustkube-{rc_id}.cdx.json"
    sbom_bytes = _json_bytes(sbom)
    summary = {
        "ok": True, "rc_id": rc_id, "commit": commit, "manifest_sha256": msha, "artifact_digest": digest,
        "tarball": str(tar_path), "tarball_sha256": hashlib.sha256(tar_bytes).hexdigest(),
        "sbom": str(sbom_path), "sbom_sha256": hashlib.sha256(sbom_bytes).hexdigest(), "sbom_format": "cyclonedx-1.5",
        "binaries": binary_digests(manifest), "cargo_packages": len(sbom["components"]) - len(payload),
        "multicall_aliases": sorted(manifest.get("multicall_aliases") or ()),
    }
    _write_atomic(tar_path, tar_bytes)
    _write_atomic(out / qa.MANIFEST_NAME, sums.encode())
    _write_atomic(sbom_path, sbom_bytes)
    _write_atomic(out / "package.json", _json_bytes(summary))
    return 0, summary


# ---------------------------------------------------------------------------
# Evidence emitters
# ---------------------------------------------------------------------------


def evidence_base(kind: str, manifest: dict[str, Any], msha: str, sources: dict[str, bytes]) -> dict[str, Any]:
    return {
        "schema": qa.EVIDENCE_SCHEMA,
        "kind": kind,
        "artifact_digest": artifact_digest(manifest),
        "rc_id": manifest["rc_id"],
        "commit": manifest["commit"],
        "manifest_sha256": msha,
        "generated_by": GENERATOR,
        "sources": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(sources.items())},
    }


def emit_conformance(rc_path: pathlib.Path, run_dir: pathlib.Path) -> dict[str, Any]:
    manifest, msha = load_rc(rc_path)
    rc = _rc_mod()
    try:
        v = rc.conformance_verdicts(rc_path, run_dir)
    except (rc.RcError, OSError, ValueError) as e:
        raise PackageError(f"conformance run {run_dir} is not bound to this RC: {e}") from e
    sources = {n: _read_capped(run_dir / n) for n in ("META", "results.json", "SHA256SUMS")}
    doc = evidence_base("conformance", manifest, msha, sources)
    passed, total = int(v["passed"]), int(v["total"])
    ok = v["conformance-100-run"] == "PASS" and passed == total and not v["reasons"]
    doc.update(result="pass" if ok else "fail", passed=passed, failed=total - passed, total=total,
               regressions=v["regressions"], reasons=v["reasons"], verified_binaries=v["verified_binaries"],
               conformance_70=v["conformance-70-run"], conformance_100=v["conformance-100-run"])
    return doc


def emit_chaos(rc_path: pathlib.Path, report_path: pathlib.Path) -> dict[str, Any]:
    manifest, msha = load_rc(rc_path)
    rep, raw = _load_json(report_path)
    if not isinstance(rep, dict) or rep.get("schema") != CRASH_REPORT_SCHEMA or rep.get("node") != CRASH_NODE:
        raise PackageError(f"{report_path} is not a {CRASH_REPORT_SCHEMA} report of {CRASH_NODE}")
    want = rc_sha256(manifest, SERVER)  # multicall: the server alias is the one rustkube exe
    got = rep["binary"].get("sha256") if isinstance(rep.get("binary"), dict) else None
    if got != want:
        raise PackageError(f"chaos report ran {SERVER} sha256 {got!r}, not the RC's {want}")
    rcb = rep.get("rc")
    if rcb is not None:
        bad = [k for k, w in (("rc_id", manifest["rc_id"]), ("commit", manifest["commit"]), ("manifest_sha256", msha))
               if not isinstance(rcb, dict) or rcb.get(k) != w]
        if bad:
            raise PackageError(f"chaos report rc block differs from the RC manifest in {bad}")
    scen = rep.get("scenarios")
    if not isinstance(scen, dict):
        raise PackageError("chaos report has no scenarios object")
    passed = sum(1 for s in scen.values() if isinstance(s, dict) and s.get("passed") is True)
    failed = len(scen) - passed
    ec = rep.get("exit_criteria") if isinstance(rep.get("exit_criteria"), dict) else {}
    ok = (rep.get("outcome") == "PASS" and rep.get("passed") is True and rep.get("counts_for_gate") is True
          and not rep.get("error") and passed > 0 and failed == 0)
    doc = evidence_base("chaos", manifest, msha, {"crash_powerloss_report": raw})
    doc.update(result="pass" if ok else "fail", passed=passed, failed=failed, outcome=rep.get("outcome"),
               gate_gaps=rep.get("gate_gaps"), rc_bound=rcb is not None, server_sha256=got,
               **{k: ec.get(k) for k in ("injected_crashes", "lost_acknowledged_writes", "durability_violations")})
    return doc


def _measurement_nodes(m: dict[str, Any], label: str) -> list[dict[str, Any]]:
    """The 3 nodes of a measurement, sorted by node name, every gate field checked."""
    nodes = m.get("nodes")
    if not isinstance(nodes, list) or len(nodes) != qa.THREE_NODE_COUNT:
        raise PackageError(f"{label} must have exactly {qa.THREE_NODE_COUNT} nodes")
    clean: list[dict[str, Any]] = []
    for i, n in enumerate(nodes):
        if not isinstance(n, dict) or not isinstance(n.get("node"), str) or not n["node"]:
            raise PackageError(f"{label} node {i}: missing node name")
        vals = [qa._finite_number(n.get(k)) for k in ("pss_mib", "bpf_maps_mib", "idle_wakeups_per_s")]
        sy = qa._nonneg_int(n.get("sched_yield"))
        if any(v is None or v < 0 for v in vals) or sy is None:
            raise PackageError(f"{label} node {i} ({n['node']}): missing/invalid measurement")
        bpf = n.get("bpf") if isinstance(n.get("bpf"), dict) else {}
        method = bpf.get("method")
        if not isinstance(method, str) or not method.strip() or "not measured" in method.lower():
            raise PackageError(f"{label} node {i} ({n['node']}): BPF maps not measured (method {method!r})")
        wb = n.get("wakeup_breakdown")
        if not isinstance(wb, dict) or not isinstance(wb.get("per_process_per_s"), dict):
            raise PackageError(f"{label} node {i} ({n['node']}): no per-process wakeup_breakdown")
        clean.append({"node": n["node"], "pss_mib": n["pss_mib"], "bpf_maps_mib": n["bpf_maps_mib"],
                      "bpf_method": method, "idle_wakeups_per_s": n["idle_wakeups_per_s"], "sched_yield": sy,
                      "wakeup_breakdown": wb})
    if len({n["node"] for n in clean}) != qa.THREE_NODE_COUNT:
        raise PackageError(f"{label} node names must be distinct")
    return sorted(clean, key=lambda n: n["node"])


def _load_measurement(path: pathlib.Path, target: str) -> tuple[dict[str, Any], bytes]:
    m, raw = _load_json(path)
    if not isinstance(m, dict) or m.get("schema") != MEASUREMENT_SCHEMA:
        raise PackageError(f"{path} is not {MEASUREMENT_SCHEMA}")
    if m.get("target") != target:
        raise PackageError(f"{path} is a {m.get('target')!r} measurement, not {target!r}")
    for k in ("venue", "workload"):
        if not isinstance(m.get(k), dict):
            raise PackageError(f"{path} has no {k} object")
    if m["workload"].get("workload_stopped") is not True:
        raise PackageError(f"{path}: the idle probe did not run with the workload stopped")
    return m, raw


def emit_three_node(rc_path: pathlib.Path, measurement_path: pathlib.Path,
                    baseline_path: pathlib.Path) -> dict[str, Any]:
    manifest, msha = load_rc(rc_path)
    m, raw = _load_measurement(measurement_path, "rustkube")
    if m.get("commit") != manifest["commit"]:
        raise PackageError(f"measurement commit {m.get('commit')!r} is not RC commit {manifest['commit']}")
    bins = m.get("binaries")
    if not isinstance(bins, dict) or SERVER not in bins:
        raise PackageError(f"measurement must record the {SERVER} sha256 it ran under 'binaries'")
    for name, sha in sorted(bins.items()):
        if rc_sha256(manifest, name) != sha:  # an alias name (multicall RC) must be the rustkube digest
            raise PackageError(f"measurement binary {name} sha256 {sha!r} is not the RC build")
    k, kraw = _load_measurement(baseline_path, "k3s")
    kbins = k.get("binaries")
    if not isinstance(kbins, dict) or not isinstance(kbins.get("k3s"), str) or not _HEX64.fullmatch(kbins["k3s"]):
        raise PackageError("baseline measurement must record the k3s binary sha256")
    # Same venue + same idle workload, or the RK <= K3s comparison means nothing.
    for key in VENUE_MATCH_KEYS:
        if m["venue"].get(key) != k["venue"].get(key):
            raise PackageError(f"baseline is from a different venue: {key} {k['venue'].get(key)!r} != "
                               f"{m['venue'].get(key)!r}")
    if not m["venue"].get("vm_type") or not m["venue"].get("vcpus"):
        raise PackageError("measurement venue lacks vm_type/vcpus")
    for key in WORKLOAD_MATCH_KEYS:
        if m["workload"].get(key) != k["workload"].get(key):
            raise PackageError(f"baseline idle workload differs: {key} {k['workload'].get(key)!r} != "
                               f"{m['workload'].get(key)!r}")
    rk_nodes = _measurement_nodes(m, "measurement")
    k3s_nodes = _measurement_nodes(k, "baseline measurement")
    clean: list[dict[str, Any]] = []
    for rn, kn in zip(rk_nodes, k3s_nodes):  # paired by sorted node name (index i <-> index i)
        clean.append({**rn, "k3s_node": kn["node"], "k3s_idle_wakeups_per_s": kn["idle_wakeups_per_s"],
                      "k3s_wakeup_breakdown": kn["wakeup_breakdown"], "k3s_sched_yield": kn["sched_yield"],
                      "k3s_bpf_maps_mib": kn["bpf_maps_mib"], "k3s_bpf_method": kn["bpf_method"], "k3s_pss_mib": kn["pss_mib"],
                      "adr_goal_6_per_s_met": rn["idle_wakeups_per_s"] < qa.MAX_IDLE_WAKEUPS_PER_S})
    doc = evidence_base("three-node-efficiency", manifest, msha, {"measurement": raw, "baseline_measurement": kraw})
    doc["nodes"] = clean
    problems = qa.verify_evidence("three-node-efficiency", doc, doc["artifact_digest"])
    doc.update(result="fail" if problems else "pass", budget_problems=[d for _c, d in problems],
               captured_at=m.get("captured_at"), method=m.get("method"),
               baseline={"k3s_version": k.get("k3s_version"), "k3s_sha256": kbins["k3s"],
                         "captured_at": k.get("captured_at"), "method": k.get("method"), "scope": k.get("scope")},
               venue={key: m["venue"].get(key) for key in VENUE_MATCH_KEYS},
               workload={key: m["workload"].get(key) for key in WORKLOAD_MATCH_KEYS},
               idle_wakeups_gate={"rule": "per node: rustkube idle_wakeups_per_s <= k3s_idle_wakeups_per_s (hard)",
                                  "pairing": "nodes paired by sorted node name (index i <-> index i)",
                                  "rustkube_scope": m.get("scope"), "k3s_scope": k.get("scope"),
                                  "adr_goal_per_s": qa.MAX_IDLE_WAKEUPS_PER_S,
                                  "adr_goal_6_per_s_met": all(n["adr_goal_6_per_s_met"] for n in clean),
                                  "adr_goal_blocks": False},
               notes=[qa.IDLE_WAKEUPS_RULING])
    return doc


def _emit(ns: argparse.Namespace, fn: Any, src: pathlib.Path) -> tuple[int, dict[str, Any]]:
    doc = fn(ns.rc, src, ns.baseline) if ns.cmd == "three-node" else fn(ns.rc, src)
    _write_atomic(ns.out, _json_bytes(doc))
    summary = {"ok": doc["result"] == "pass", "kind": doc["kind"], "result": doc["result"], "out": str(ns.out),
               "artifact_digest": doc["artifact_digest"]}
    return (0 if doc["result"] == "pass" else 1), summary


def build_parser() -> argparse.ArgumentParser:
    # No __doc__ here: it is None under python -OO.
    ap = argparse.ArgumentParser(prog="package_rc.py", description="Produce the qualifiable release artifact + "
                                 "digest-bound evidence for a cut release candidate (no rebuild).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("package", help="deterministic tarball + SHA256SUMS + CycloneDX SBOM for an RC")
    p.add_argument("--repo", type=pathlib.Path, default=REPO_ROOT, help="git repo holding the RC commit")
    p.add_argument("--bin-dir", type=pathlib.Path, help="RC binaries (default: <rc dir>/bin)")
    p.add_argument("--out-dir", type=pathlib.Path, required=True)
    for name, flag, hlp in (("conformance", "--run-dir", "nightly conformance run dir"),
                            ("chaos", "--report", "crash-powerloss --report-out JSON"),
                            ("three-node", "--measurement", f"{MEASUREMENT_SCHEMA} JSON (target rustkube)")):
        e = sub.add_parser(name, help=f"emit {name} evidence from a {hlp}")
        e.add_argument(flag, dest="src", type=pathlib.Path, required=True, help=hlp)
        if name == "three-node":
            e.add_argument("--baseline-measurement", dest="baseline", type=pathlib.Path, required=True,
                           help=f"{MEASUREMENT_SCHEMA} JSON (target k3s) from the same F-087 venue")
        e.add_argument("--out", type=pathlib.Path, required=True)
    for s in sub.choices.values():
        s.add_argument("--rc", type=pathlib.Path, required=True, help="RC manifest.json")
    return ap


def main(argv: list[str] | None = None) -> int:
    ns = build_parser().parse_args(argv)
    try:
        if ns.cmd == "package":
            code, summary = cmd_package(ns)
        else:
            fn = {"conformance": emit_conformance, "chaos": emit_chaos, "three-node": emit_three_node}[ns.cmd]
            code, summary = _emit(ns, fn, ns.src)
    except PackageError as e:
        sys.stderr.write(json.dumps({"ok": False, "error": str(e)}) + "\n")
        return 2
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
