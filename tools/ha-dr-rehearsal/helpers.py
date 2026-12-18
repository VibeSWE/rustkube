"""Pure helpers for the isolated 3-voter HA DR + K3s rollback rehearsal.

Everything here is free of subprocesses, network calls, and RustKube binaries so
`test_unit.py` exercises all contracts deterministically under `PYTHONOPTIMIZE=2`.
Never uses bare `assert`.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

SCHEMA = "rk-ha-dr-rehearsal/1"
GATE = "ha-dr-rehearsal"

# Exit codes matching tools/ha-chaos and docs/recovery conventions.
EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_PARTIAL_NO_K3S = 3

K3S_MODE_LIVE = "live-k3s"
K3S_MODE_PRECHECK = "export-precheck-only"
K3S_POD_READ = "k3s-pod-pvc"
READER_IMAGE = "registry.invalid/rustkube/dr-reader:v1"
DEFAULT_K3S_VERSION = "v1.37.2+k3s1"

NS = "team-dr"
LEGACY_SA = "legacy-app"
LEGACY_SECRET = "legacy-app-token"
APP_SA = "dr-app"
CRD_GROUP = "rehearsal.rustkube.io"
CRD_PLURAL = "drrecords"
CRD_NAME = f"{CRD_PLURAL}.{CRD_GROUP}"
PV_NAME = "app-data-pv"
PVC_NAME = "app-data-pvc"
PV_NODE = "dr-node-1"
DEFAULT_SA_ISSUER = "https://kubernetes.default.svc.cluster.local"

PENDING_K3S_STEPS = (
    "k3s-cluster-reset",
    "k3s-boot",
    "k3s-api-verify",
    "k3s-token-verify",
    "k3s-volume-read-verify",
)

FORBIDDEN_K3S_PREFIXES = (
    "/var/lib/rancher/k3s",
    "/etc/rancher/k3s",
    "/run/k3s",
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_FIXTURE_MOD: Any = None


class RehearsalError(RuntimeError):
    """Raised when a rehearsal invariant or safety guard fails."""


def check(cond: object, msg: str) -> None:
    """Explicit invariant check (active under `python3 -O` / `-OO`)."""
    if not cond:
        raise RehearsalError(msg)


def load_fixture_module() -> Any:
    """Lazily loads `tools/import-snapshot/fixture.py` without polluting `sys.path`."""
    global _FIXTURE_MOD
    if _FIXTURE_MOD is None:
        path = REPO_ROOT / "tools" / "import-snapshot" / "fixture.py"
        spec = importlib.util.spec_from_file_location("rk_import_fixture", path)
        check(spec is not None and spec.loader is not None, f"cannot load {path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules["rk_import_fixture"] = mod
        spec.loader.exec_module(mod)
        _FIXTURE_MOD = mod
    return _FIXTURE_MOD


def sha256_bytes(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_private(path: Path, data: bytes | str, mode: int = 0o600) -> None:
    """Atomically writes `data` to `path` with restricted file permissions."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def normalize_pem(pem: str) -> str:
    return "\n".join(line.strip() for line in pem.strip().splitlines() if line.strip())


def redact_secrets(text: str, secrets_to_hide: Iterable[str]) -> str:
    """Replaces any known secret string (and base64 form) with `<redacted>`."""
    out = text
    for s in secrets_to_hide:
        if not s or len(s) < 6:
            continue
        out = out.replace(s, "<redacted>")
        b64 = base64.b64encode(s.encode("utf-8")).decode("ascii")
        if len(b64) >= 8:
            out = out.replace(b64, "<redacted-b64>")
    return out


def payload_digest(kind: str, obj: Mapping[str, Any]) -> str:
    """Returns a stable SHA-256 digest of a Kubernetes object's logical payload.

    Secret payloads are decoded before hashing so digests can be compared without
    ever printing or storing raw secret values.
    """
    k = kind.lower()
    if k == "configmap":
        body: Any = obj.get("data") or {}
    elif k == "secret":
        raw_data = obj.get("data") or {}
        body = {
            key: base64.b64decode(val).hex() if isinstance(val, str) else ""
            for key, val in raw_data.items()
        }
    elif k in ("drrecord", CRD_NAME, CRD_PLURAL):
        body = obj.get("spec") or {}
    elif k == "persistentvolumeclaim":
        spec = obj.get("spec") or {}
        body = {"volumeName": spec.get("volumeName"), "storageClassName": spec.get("storageClassName")}
    elif k == "persistentvolume":
        spec = obj.get("spec") or {}
        claim = spec.get("claimRef") or {}
        body = {
            "claimRef": {
                "namespace": claim.get("namespace"),
                "name": claim.get("name"),
                "uid": claim.get("uid"),
            }
        }
    else:
        body = {}
    return sha256_bytes(json.dumps(body, sort_keys=True, separators=(",", ":")))


# ---------------------------------------------------------------------------
# Safety guards
# ---------------------------------------------------------------------------


def clean_subprocess_env(base_env: Mapping[str, str] | None = None, *, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Returns an isolated environment stripped of ambient kubeconfig/context variables."""
    src = os.environ if base_env is None else base_env
    env = {
        k: v
        for k, v in src.items()
        if k not in ("KUBECONFIG", "KUBERNETES_MASTER", "KUBECONTEXT")
        and not k.startswith(("K3S_", "KUBERNETES_SERVICE_"))
    }
    if extra:
        env.update(extra)
    return env


def ensure_disposable_k3s_allowed(env: Mapping[str, str]) -> None:
    """Refuses to start real K3s unless `DISPOSABLE_K3S_VM=1` is explicitly set."""
    if env.get("DISPOSABLE_K3S_VM") != "1":
        raise RehearsalError(
            "REFUSED: live K3s steps require DISPOSABLE_K3S_VM=1 on an isolated "
            "disposable test VM or CI runner (never a workstation or live cluster)"
        )


def ensure_safe_k3s_data_dir(k3s_data: Path, work_root: Path) -> Path:
    """Ensures `k3s_data` resolves strictly inside `work_root` and never touches host K3s paths."""
    root_real = work_root.resolve()
    data_real = k3s_data.resolve()
    for bad in FORBIDDEN_K3S_PREFIXES:
        bad_real = Path(bad).resolve()
        if data_real == bad_real or bad_real in data_real.parents:
            raise RehearsalError(f"REFUSED: K3s data dir {data_real} targets host path {bad}")
    if data_real == root_real or root_real not in data_real.parents:
        raise RehearsalError(f"REFUSED: K3s data dir {data_real} escapes disposable work root {root_real}")
    return data_real


def validate_k3s_mode(
    *,
    k3s_bin: str | None,
    require_k3s: bool,
    allow_without_k3s: bool,
    env: Mapping[str, str],
) -> str:
    """Resolves whether K3s runs live or only as export precheck, failing closed on unsafe inputs."""
    if require_k3s and allow_without_k3s:
        raise RehearsalError("--require-k3s and --allow-without-k3s are mutually exclusive")
    if k3s_bin:
        ensure_disposable_k3s_allowed(env)
        p = Path(k3s_bin)
        check(not p.is_dir(), f"K3s binary path is a directory, not an executable file: {p}")
        check(p.is_file() and os.access(p, os.X_OK), f"K3s binary is not executable: {p}")
        return K3S_MODE_LIVE
    if require_k3s:
        raise RehearsalError("--require-k3s requires --k3s-bin and DISPOSABLE_K3S_VM=1")
    return K3S_MODE_PRECHECK


# ---------------------------------------------------------------------------
# Synthetic K3s etcd v3 snapshot fixture (reusing tools/import-snapshot/fixture.py)
# ---------------------------------------------------------------------------


def make_synthetic_jwt(kid: str, subject: str, nonce: str) -> str:
    """Constructs an unsigned synthetic 3-segment JWT for pre-cutover fixtures only."""
    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    hdr = json.dumps({"alg": "ES256", "kid": kid}, separators=(",", ":")).encode()
    pay = json.dumps({"sub": subject, "iss": "https://synthetic-k3s.invalid", "jti": nonce}, separators=(",", ":")).encode()
    sig = f"synthetic-sig-{nonce}".encode()
    return f"{b64u(hdr)}.{b64u(pay)}.{b64u(sig)}"


@dataclass(frozen=True)
class SyntheticFixtureMeta:
    """Expected identifiers and digests for the synthetic K3s pre-cutover snapshot."""

    pre_cm_uid: str
    pre_secret_uid: str
    pre_secret_digest: str
    pre_secret_value: str
    legacy_sa_uid: str
    legacy_secret_uid: str
    old_legacy_token: str
    old_legacy_token_sha256: str
    stale_ca_pem: str
    bootstrap_key: str


def build_synthetic_k3s_snapshot(run_token: str) -> tuple[bytes, SyntheticFixtureMeta]:
    """Builds a synthetic K3s etcd v3 bbolt snapshot with SHA-256 trailer.

    Includes:
    - `default` and `team-dr` namespaces
    - a stale foreign `kube-root-ca.crt` ConfigMap (to prove root CA controller propagation)
    - `pre-cutover-cm` ConfigMap and `pre-cutover-secret` Secret (plaintext in source snapshot)
    - `legacy-app` ServiceAccount + populated `kubernetes.io/service-account-token` Secret
      (to prove import refusal without `--reissue-legacy-sa-tokens`, reissue on HA boot,
      and export refusal until retired)
    - a synthetic `/bootstrap/<hash>` key so `--k3s-bootstrap-from` is exercised
    """
    fx_mod = load_fixture_module()
    fx = fx_mod.Fixture(crds=[])

    # Keep consistent_index/compaction invariants cleanly ahead of events.
    fx.rev = fx_mod.COMPACTED + 1

    stale_ca = "-----BEGIN CERTIFICATE-----\nSYNTHETIC-STALE-K3S-CA-NOT-A-REAL-CERT\n-----END CERTIFICATE-----\n"
    pre_secret_val = f"syn-pre-secret-{run_token}"
    pre_secret_b64 = base64.b64encode(pre_secret_val.encode()).decode("ascii")
    old_token = make_synthetic_jwt("k3s-source", f"system:serviceaccount:{NS}:{LEGACY_SA}", run_token)

    def _ns(name: str, n: int) -> dict[str, Any]:
        return {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": fx_mod.meta(name, n, labels={"rehearsal.rustkube.io/run": run_token}),
            "spec": {"finalizers": ["kubernetes"]},
            "status": {"phase": "Active"},
        }

    fx.store_obj("/registry/namespaces/default", "namespaces", _ns("default", 101), pb=True)
    fx.store_obj(f"/registry/namespaces/{NS}", "namespaces", _ns(NS, 102), pb=True)

    # Stale root CA ConfigMap in both namespaces.
    for idx, ns_name in enumerate(("default", NS), start=110):
        cm_ca = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": fx_mod.meta("kube-root-ca.crt", idx, ns=ns_name),
            "data": {"ca.crt": stale_ca},
        }
        fx.store_obj(f"/registry/configmaps/{ns_name}/kube-root-ca.crt", "configmaps", cm_ca, pb=True, rv_stable=False)

    pre_cm_uid = fx_mod.uid(201)
    pre_cm = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": fx_mod.meta("pre-cutover-cm", 201, ns=NS, labels={"origin": "synthetic-k3s"}),
        "data": {"origin": "synthetic-k3s", "run": run_token},
    }
    fx.store_obj(f"/registry/configmaps/{NS}/pre-cutover-cm", "configmaps", pre_cm, pb=True)

    pre_sec_uid = fx_mod.uid(202)
    pre_sec = {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": fx_mod.meta("pre-cutover-secret", 202, ns=NS, labels={"origin": "synthetic-k3s"}),
        "data": {"payload": pre_secret_b64},
    }
    fx.store_obj(f"/registry/secrets/{NS}/pre-cutover-secret", "secrets", pre_sec, pb=True)

    legacy_sa_uid = fx_mod.uid(203)
    legacy_sa = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": fx_mod.meta(LEGACY_SA, 203, ns=NS, labels={"origin": "synthetic-k3s"}),
    }
    fx.store_obj(f"/registry/serviceaccounts/{NS}/{LEGACY_SA}", "serviceaccounts", legacy_sa, pb=True)

    legacy_sec_uid = fx_mod.uid(204)
    legacy_sec = {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/service-account-token",
        "metadata": {
            **fx_mod.meta(LEGACY_SECRET, 204, ns=NS, labels={"origin": "synthetic-k3s"}),
            "annotations": {
                "kubernetes.io/service-account.name": LEGACY_SA,
                "kubernetes.io/service-account.uid": legacy_sa_uid,
            },
        },
        "data": {
            "namespace": base64.b64encode(NS.encode()).decode("ascii"),
            "token": base64.b64encode(old_token.encode()).decode("ascii"),
        },
    }
    fx.store_obj(f"/registry/secrets/{NS}/{LEGACY_SECRET}", "secrets", legacy_sec, pb=True, rv_stable=False)

    # Synthetic K3s bootstrap key copied verbatim by `--k3s-bootstrap-from`.
    bootstrap_key = f"/bootstrap/synthetic-{run_token}"
    fx.put(bootstrap_key, json.dumps({"synthetic": True, "run": run_token}).encode("utf-8"))

    snap_bytes = fx_mod.etcd_snapshot(fx)
    meta = SyntheticFixtureMeta(
        pre_cm_uid=pre_cm_uid,
        pre_secret_uid=pre_sec_uid,
        pre_secret_digest=payload_digest("secret", pre_sec),
        pre_secret_value=pre_secret_val,
        legacy_sa_uid=legacy_sa_uid,
        legacy_secret_uid=legacy_sec_uid,
        old_legacy_token=old_token,
        old_legacy_token_sha256=sha256_bytes(old_token),
        stale_ca_pem=stale_ca,
        bootstrap_key=bootstrap_key,
    )
    return snap_bytes, meta


# ---------------------------------------------------------------------------
# Separate volume backup & restore
# ---------------------------------------------------------------------------


def backup_volume_dir(src_dir: Path, archive_path: Path, manifest_path: Path) -> dict[str, Any]:
    """Creates a tar backup and SHA-256 file manifest of a PV data directory."""
    check(src_dir.is_dir(), f"volume dir does not exist: {src_dir}")
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    files: dict[str, str] = {}
    with tarfile.open(archive_path, "w") as tf:
        for p in sorted(src_dir.rglob("*")):
            rel = p.relative_to(src_dir).as_posix()
            check(not p.is_symlink(), f"refusing symlink in synthetic volume dir: {rel}")
            tf.add(p, arcname=rel, recursive=False)
            if p.is_file():
                files[rel] = sha256_file(p)
    os.chmod(archive_path, 0o600)
    manifest = {
        "volume": src_dir.name,
        "archive_sha256": sha256_file(archive_path),
        "file_count": len(files),
        "files": files,
    }
    write_private(manifest_path, json.dumps(manifest, indent=2, sort_keys=True))
    return manifest


def restore_volume_dir(archive_path: Path, manifest_path: Path, dest_dir: Path) -> dict[str, Any]:
    """Verifies archive SHA-256, extracts safely into `dest_dir`, and verifies every file digest."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    got_archive = sha256_file(archive_path)
    check(
        got_archive == manifest.get("archive_sha256"),
        f"volume backup archive sha256 mismatch: got {got_archive}, want {manifest.get('archive_sha256')}",
    )
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_real = dest_dir.resolve()
    with tarfile.open(archive_path, "r") as tf:
        for member in tf.getmembers():
            check(not member.issym() and not member.islnk(), f"refusing link in volume archive: {member.name}")
            check(not member.name.startswith("/") and ".." not in Path(member.name).parts, f"unsafe tar path: {member.name}")
            target = (dest_real / member.name).resolve()
            check(target == dest_real or dest_real in target.parents, f"tar entry escapes destination: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                check(extracted is not None, f"cannot extract {member.name}")
                with extracted, open(target, "wb") as out:
                    shutil.copyfileobj(extracted, out)
    verify_volume_dir(dest_dir, manifest)
    return manifest


def verify_volume_dir(vol_dir: Path, manifest: Mapping[str, Any]) -> None:
    """Checks that `vol_dir` contains every file in `manifest` with matching SHA-256."""
    expected: Mapping[str, str] = manifest.get("files") or {}
    actual: dict[str, str] = {}
    for p in sorted(vol_dir.rglob("*")):
        check(not p.is_symlink(), f"unexpected symlink in volume dir: {p.name}")
        if p.is_file():
            actual[p.relative_to(vol_dir).as_posix()] = sha256_file(p)
    missing = sorted(k for k in expected if k not in actual)
    extra = sorted(k for k in actual if k not in expected)
    mismatched = sorted(k for k in expected if k in actual and actual[k] != expected[k])
    check(not missing and not extra and not mismatched, f"volume digest mismatch: missing={missing} extra={extra} mismatched={mismatched}")


def make_reader_image(busybox: bytes, machine: str) -> bytes:
    """Build a Docker archive from K3s's static BusyBox, with no registry dependency.

    K3s imports this archive before starting the kubelet. The sandbox runs sleep
    by default and the reader Pod overrides the entrypoint to hash its PVC.
    """
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine)
    check(arch and busybox, f"missing BusyBox or unsupported guest architecture: {machine}")

    def archive(files: Mapping[str, bytes]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name == "busybox" else 0o644
                tar.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    layer = archive({"busybox": busybox})
    config = json.dumps({
        "architecture": arch, "os": "linux",
        "config": {"Entrypoint": ["/busybox", "sleep", "3600"]},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{sha256_bytes(layer)}"]},
    }).encode()
    name = f"{sha256_bytes(config)}.json"
    manifest = [{"Config": name, "RepoTags": [READER_IMAGE], "Layers": ["layer.tar"]}]
    return archive({"manifest.json": json.dumps(manifest).encode(), name: config, "layer.tar": layer})


def verify_reader_pod(pod: Mapping[str, Any], digest: str) -> None:
    """Only a successful container on the storage node can attest to the PVC bytes."""
    status = pod.get("status") or {}
    check(status.get("phase") == "Succeeded", "PVC reader Pod did not succeed")
    check((pod.get("spec") or {}).get("nodeName") == PV_NODE, "PVC reader ran on the wrong node")
    readers = [c for c in status.get("containerStatuses", []) if c["name"] == "reader"]
    check(len(readers) == 1, "missing PVC reader container status")
    result = readers[0].get("state", {}).get("terminated", {})
    check(result.get("exitCode") == 0, "PVC reader did not exit successfully")
    check(result.get("message", "").split() == [digest, "/data/records.txt"], "mounted PVC digest mismatch")


# ---------------------------------------------------------------------------
# Concurrent-write cut integrity classifier
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ConcurrentWrite:
    name: str
    value: str
    acked_before_cut: bool
    resource_version: int | None = None


def verify_concurrent_cut(
    writes: Iterable[ConcurrentWrite],
    observed: Mapping[str, str],
    snapshot_head_rev: int,
) -> dict[str, Any]:
    """Verifies point-in-time cut integrity for concurrent writes against `snapshot_head_rev`.

    Rules:
    - Any write acknowledged strictly before the online snapshot began (or with
      `resource_version <= snapshot_head_rev`) MUST be present with its exact value.
    - Any write whose `resource_version > snapshot_head_rev` MUST be absent.
    - Writes overlapping the cut window without an RV comparison may be present
      or absent, but if present MUST carry their exact value.
    """
    missing: list[str] = []
    unexpected: list[str] = []
    mismatched: list[str] = []
    present_count = 0
    absent_count = 0
    total = 0

    for w in writes:
        total += 1
        got = observed.get(w.name)
        must_exist = w.acked_before_cut or (w.resource_version is not None and w.resource_version <= snapshot_head_rev)
        must_not_exist = w.resource_version is not None and w.resource_version > snapshot_head_rev
        if got is not None:
            present_count += 1
            if got != w.value:
                mismatched.append(w.name)
            if must_not_exist:
                unexpected.append(w.name)
        else:
            absent_count += 1
            if must_exist:
                missing.append(w.name)

    return {
        "total": total,
        "present": present_count,
        "absent": absent_count,
        "missing": sorted(missing),
        "unexpected": sorted(unexpected),
        "mismatched": sorted(mismatched),
        "ok": not missing and not unexpected and not mismatched,
    }


# ---------------------------------------------------------------------------
# Report builder & gating verdict
# ---------------------------------------------------------------------------


@dataclass
class CheckRecord:
    name: str
    passed: bool
    detail: str = ""
    category: str = "proof"  # "proof" | "failure-test"

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "status": "PASS" if self.passed else "FAIL", "category": self.category, "detail": self.detail}


def evaluate_report(
    *,
    checks: list[CheckRecord],
    k3s_rollback_mode: str,
    k3s_boot_executed: bool,
    volume_read_mode: str,
    shutdown_issues: list[str],
    allow_without_k3s: bool,
    phases: Mapping[str, Any] | None = None,
    evidence: Mapping[str, Any] | None = None,
    error: str | None = None,
) -> tuple[dict[str, Any], int]:
    """Computes the final machine-readable verdict and process exit code.

    Never counts a skip or `export-precheck-only` run as full proof.
    """
    failed_checks = [c.name for c in checks if not c.passed]
    all_executed_passed = (error is None) and (not failed_checks) and (not shutdown_issues)

    disqualifications: list[str] = []
    pending_steps: list[str] = []
    if k3s_rollback_mode != K3S_MODE_LIVE or not k3s_boot_executed:
        pending_steps.extend(PENDING_K3S_STEPS)
        disqualifications.append("K3s rollback boot not executed")
    elif volume_read_mode != K3S_POD_READ:
        pending_steps.append("k3s-volume-read-verify")
        disqualifications.append("no successful Pod read from the restored PVC")
        all_executed_passed = False
    if error is not None:
        disqualifications.append(f"error: {error}")
    if failed_checks:
        disqualifications.append(f"failed checks: {', '.join(failed_checks)}")
    if shutdown_issues:
        disqualifications.append(f"unclean shutdown: {'; '.join(shutdown_issues)}")
    if not checks:
        disqualifications.append("no checks executed")

    counts_for_full_proof = bool(checks) and all_executed_passed and (k3s_rollback_mode == K3S_MODE_LIVE) and k3s_boot_executed

    if not all_executed_passed or not checks:
        outcome = "fail"
        exit_code = EXIT_FAIL
    elif counts_for_full_proof:
        outcome = "pass"
        exit_code = EXIT_OK
    else:
        outcome = "partial-pass-no-k3s"
        exit_code = EXIT_OK if allow_without_k3s else EXIT_PARTIAL_NO_K3S

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "gate": GATE,
        "outcome": outcome,
        "all_executed_passed": all_executed_passed,
        "counts_for_full_proof": counts_for_full_proof,
        "k3s_rollback_mode": k3s_rollback_mode,
        "k3s_boot_executed": k3s_boot_executed,
        "volume_read_mode": volume_read_mode,
        "pending_steps": pending_steps,
        "disqualifications": disqualifications,
        "checks_passed": sum(1 for c in checks if c.passed),
        "checks_failed": len(failed_checks),
        "checks_total": len(checks),
        "checks": [c.to_dict() for c in checks],
        "shutdown_issues": list(shutdown_issues),
        "phases": dict(phases or {}),
        "evidence": dict(evidence or {}),
    }
    if error is not None:
        report["error"] = error
    return report, exit_code


# ---------------------------------------------------------------------------
# Version / URL helpers
# ---------------------------------------------------------------------------


_RV_RE = re.compile(r"^[0-9]+$")


def parse_resource_version(obj: Mapping[str, Any]) -> int | None:
    rv = (obj.get("metadata") or {}).get("resourceVersion")
    if isinstance(rv, str) and _RV_RE.match(rv):
        return int(rv)
    if isinstance(rv, int) and rv >= 0:
        return rv
    return None


def is_k3s_version(version_obj: Mapping[str, Any]) -> bool:
    return "+k3s" in str(version_obj.get("gitVersion", ""))
