#!/usr/bin/env python3
"""Cutover-rehearsal rollback check (`ops-cutover-rehearsal`, policy 20).

Proves, from a client, that a rollback from RustKube to K3s loses no
acknowledged write (RPO 0) and finishes within the RTO budget (15 min, from
the writer fence to the last verification passing).

    seed    against RustKube after cutover: creates identifiable API objects
            (ConfigMap, Secret, a custom resource, ServiceAccount, RoleBinding,
            a minted ServiceAccount token) and, per `--storage-class`, a PVC
            whose writer Pod appends random app records, syncs and exits. Every
            write is acknowledged before `seed` returns, and recorded with its
            uid and a SHA-256 in the manifest (mode 0600; the token sits in a
            sibling 0600 file).
    fence   run the moment the writer fence starts: stamps `fence_at`.
    verify  against K3s after the rollback: every object exists with the same
            uid and payload digest, every PVC is Bound with the same uid and a
            reader Pod reads byte-identical records, the minted token passes a
            TokenReview as its ServiceAccount, and now - fence_at <= --max-rto.

`counts_for_gate` needs seed on RustKube, verify on K3s, every verdict PASS.
The rollback itself (fence, snapshot, export, K3s cluster-reset restore) is the
operator's runbook and is not driven from here. Use only against the disposable
rehearsal clusters: production use is part of the cutover and needs an
explicit go.

Policy 18: `seed --rc <manifest.json> --rc-bin-dir <dir>` verifies the staged
RustKube binaries against the release-candidate manifest and pins the RC into
the run manifest; `verify --rc <manifest.json>` then appends the verdict to that
RC's results (gate `rollback-rehearsal`). A verify whose seed was not pinned to
the same RC manifest is refused.

Offline unit tests: `tools/rollback-rehearsal/run.sh --self-test`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

SCHEMA = "rk-rollback-rehearsal/1"
LABEL = "rehearsal.rustkube.io/run"
CRD_GROUP = "rehearsal.rustkube.io"
CRD_NAME = f"rehearsalrecords.{CRD_GROUP}"
SA = "rr-writer"
RECORDS = 256
MAX_RTO_SECS = 15 * 60
BUSYBOX = ("docker.io/library/busybox:1.37.0@sha256:"
           "a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec")
RUSTKUBE_IDENTITY = {"compiler": "rustc", "gitCommit": "rustkube"}
POD_TIMEOUT_SECS = 300.0
RC_GATE = "rollback-rehearsal"
RC_BINARIES = ("rustkube-server-single",)


class CheckError(Exception):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckError(msg)


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def log(msg: str) -> None:
    print(f"[rollback-rehearsal] {msg}", file=sys.stderr, flush=True)


Runner = Callable[[list[str], str | None], subprocess.CompletedProcess[str]]


def run_cmd(argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=120,
                          check=False)


class Kube:
    """`kubectl` bound to one kubeconfig; every call fails loudly."""

    def __init__(self, kubeconfig: str, runner: Runner = run_cmd) -> None:
        self.kubeconfig = kubeconfig
        self.runner = runner

    def raw(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        return self.runner(["kubectl", "--kubeconfig", self.kubeconfig, *args], stdin)

    def out(self, *args: str, stdin: str | None = None) -> str:
        r = self.raw(*args, stdin=stdin)
        check(r.returncode == 0, f"kubectl {' '.join(args[:4])}: rc={r.returncode} {r.stderr.strip()[:400]}")
        return r.stdout

    def json(self, *args: str, stdin: str | None = None) -> dict[str, Any]:
        return json.loads(self.out(*args, "-o", "json", stdin=stdin))

    def create(self, obj: dict[str, Any]) -> dict[str, Any]:
        return self.json("create", "-f", "-", stdin=json.dumps(obj))

    def get(self, kind: str, name: str, ns: str | None = None) -> dict[str, Any] | None:
        args = ["get", kind, name, *(["-n", ns] if ns else [])]
        r = self.raw(*args, "-o", "json")
        if r.returncode != 0 and "NotFound" in r.stderr:
            return None
        check(r.returncode == 0, f"kubectl get {kind} {name}: {r.stderr.strip()[:400]}")
        return json.loads(r.stdout)

    def version(self) -> dict[str, Any]:
        return json.loads(self.out("get", "--raw", "/version"))


def is_rustkube(version: dict[str, Any]) -> bool:
    return all(version.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())


def is_k3s(version: dict[str, Any]) -> bool:
    return "+k3s" in str(version.get("gitVersion", ""))


# Payload digests: what each kind must carry back unchanged.
def payload(kind: str, obj: dict[str, Any]) -> str:
    if kind == "configmap":
        body: Any = obj.get("data", {})
    elif kind == "secret":
        body = {k: base64.b64decode(v).decode() for k, v in obj.get("data", {}).items()}
    elif kind == CRD_NAME:
        body = obj.get("spec", {})
    elif kind == "rolebinding":
        body = {"roleRef": obj.get("roleRef"), "subjects": obj.get("subjects")}
    else:  # serviceaccount, persistentvolumeclaim: identity is the uid
        body = {}
    return sha256(json.dumps(body, sort_keys=True, separators=(",", ":")))


def meta(name: str, ns: str, token: str) -> dict[str, Any]:
    return {"name": name, "namespace": ns, "labels": {LABEL: token}}


def crd() -> dict[str, Any]:
    return {
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": CRD_NAME},
        "spec": {"group": CRD_GROUP, "scope": "Namespaced",
                 "names": {"plural": "rehearsalrecords", "singular": "rehearsalrecord",
                           "kind": "RehearsalRecord"},
                 "versions": [{"name": "v1", "served": True, "storage": True, "schema": {
                     "openAPIV3Schema": {"type": "object", "properties": {"spec": {
                         "type": "object", "x-kubernetes-preserve-unknown-fields": True}}}}}]},
    }


def records_text(token: str, salt: str, n: int = RECORDS) -> str:
    return "".join(f"{token} {i:05d} {sha256(f'{salt}/{i}')}\n" for i in range(n))


def pod(name: str, ns: str, token: str, pvc: str, script: str, env: dict[str, str]) -> dict[str, Any]:
    return {
        "apiVersion": "v1", "kind": "Pod", "metadata": meta(name, ns, token),
        "spec": {"restartPolicy": "Never", "serviceAccountName": SA,
                 "automountServiceAccountToken": False,
                 "containers": [{"name": "c", "image": BUSYBOX, "command": ["sh", "-c", script],
                                 "env": [{"name": k, "value": v} for k, v in env.items()],
                                 "volumeMounts": [{"name": "d", "mountPath": "/data"}]}],
                 "volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": pvc}}]},
    }


WRITER = 'printf "%s" "$RECORDS" >> /data/records.txt && sync && sha256sum /data/records.txt'
READER = "sha256sum /data/records.txt"


def run_pod(kube: Kube, spec: dict[str, Any], clock: Callable[[], float] = time.monotonic,
            sleep: Callable[[float], None] = time.sleep) -> str:
    """Creates `spec`, waits for Succeeded, returns the sha256 it printed; deletes it."""
    name, ns = spec["metadata"]["name"], spec["metadata"]["namespace"]
    kube.create(spec)
    deadline = clock() + POD_TIMEOUT_SECS
    phase = ""
    while clock() < deadline:
        phase = ((kube.get("pod", name, ns) or {}).get("status") or {}).get("phase", "")
        if phase in ("Succeeded", "Failed"):
            break
        sleep(2.0)
    logs = kube.out("logs", "-n", ns, name)
    kube.out("delete", "pod", "-n", ns, name, "--wait=true")
    check(phase == "Succeeded", f"pod {ns}/{name} ended {phase or 'not finished'}: {logs[-300:]}")
    words = logs.split()
    check(bool(words) and len(words[0]) == 64, f"pod {ns}/{name} printed no sha256: {logs[-300:]}")
    return words[0]


def seed(kube: Kube, storage_classes: list[str], manifest: Path, token: str | None = None,
         clock: Callable[[], float] = time.monotonic,
         sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    version = kube.version()
    token = token or secrets.token_hex(4)
    ns = f"rr-{token}"
    m: dict[str, Any] = {"schema": SCHEMA, "token": token, "namespace": ns,
                         "seeded_on_rustkube": is_rustkube(version), "seed_version": version,
                         "objects": [], "volumes": [], "fence_at": None}

    def note(kind: str, obj: dict[str, Any]) -> None:
        md = obj["metadata"]
        m["objects"].append({"kind": kind, "name": md["name"], "namespace": md.get("namespace"),
                             "uid": md["uid"], "digest": payload(kind, obj)})

    note("namespace", kube.create({"apiVersion": "v1", "kind": "Namespace",
                                   "metadata": {"name": ns, "labels": {LABEL: token}}}))
    if kube.get("crd", CRD_NAME) is None:
        kube.create(crd())
        kube.out("wait", "--for=condition=Established", f"crd/{CRD_NAME}", "--timeout=60s")
    note("configmap", kube.create({"apiVersion": "v1", "kind": "ConfigMap",
                                   "metadata": meta("rr-config", ns, token),
                                   "data": {"payload": secrets.token_hex(64)}}))
    note("secret", kube.create({"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                                "metadata": meta("rr-secret", ns, token),
                                "stringData": {"payload": secrets.token_hex(64)}}))
    note(CRD_NAME, kube.create({"apiVersion": f"{CRD_GROUP}/v1", "kind": "RehearsalRecord",
                                "metadata": meta("rr-record", ns, token),
                                "spec": {"payload": secrets.token_hex(64), "n": 7}}))
    note("serviceaccount", kube.create({"apiVersion": "v1", "kind": "ServiceAccount",
                                        "metadata": meta(SA, ns, token)}))
    note("rolebinding", kube.create({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
        "metadata": meta("rr-view", ns, token),
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"},
        "subjects": [{"kind": "ServiceAccount", "name": SA, "namespace": ns}]}))
    sa_token = kube.out("create", "token", SA, "-n", ns, "--duration=24h").strip()
    check(sa_token.count(".") == 2, "kubectl create token did not return a JWT")
    tok_file = manifest.with_suffix(".token")
    write_private(tok_file, sa_token)
    m["token_file"] = tok_file.name
    m["token_sha256"] = sha256(sa_token)
    for i, sc in enumerate(storage_classes):
        pvc_name = f"rr-data-{i}"
        pvc = kube.create({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                           "metadata": meta(pvc_name, ns, token),
                           "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": sc,
                                    "resources": {"requests": {"storage": "64Mi"}}}})
        text = records_text(token, secrets.token_hex(16))
        got = run_pod(kube, pod(f"rr-writer-{i}", ns, token, pvc_name, WRITER, {"RECORDS": text}),
                      clock, sleep)
        check(got == sha256(text), f"writer on {sc}: sha256 {got} != {sha256(text)}")
        bound = kube.get("pvc", pvc_name, ns) or {}
        pv_name = (bound.get("spec") or {}).get("volumeName", "")
        pv = kube.get("pv", pv_name) if pv_name else None
        src = (pv or {}).get("spec", {})
        m["volumes"].append({
            "storage_class": sc, "pvc": pvc_name, "pvc_uid": pvc["metadata"]["uid"],
            "pv": pv_name, "records": RECORDS, "sha256": got,
            "driver": (src.get("csi") or {}).get("driver") or ("local" if "local" in src else
                                                              "hostPath" if "hostPath" in src else ""),
            "volume_handle": (src.get("csi") or {}).get("volumeHandle", "")})
    write_private(manifest, json.dumps(m, indent=2, sort_keys=True))
    log(f"seeded {len(m['objects'])} objects and {len(m['volumes'])} volumes in {ns}")
    return m


def write_private(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load(manifest: Path) -> dict[str, Any]:
    m = json.loads(manifest.read_text())
    check(m.get("schema") == SCHEMA, f"{manifest}: not a {SCHEMA} manifest")
    return m


def fence(manifest: Path, now: Callable[[], float] = time.time) -> float:
    m = load(manifest)
    check(m.get("fence_at") is None, "fence already stamped; seed a fresh run")
    m["fence_at"] = now()
    write_private(manifest, json.dumps(m, indent=2, sort_keys=True))
    return m["fence_at"]


def verify(kube: Kube, manifest: Path, max_rto: float = MAX_RTO_SECS,
           now: Callable[[], float] = time.time, clock: Callable[[], float] = time.monotonic,
           sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    m = load(manifest)
    ns = m["namespace"]
    version = kube.version()
    verdicts: list[dict[str, Any]] = []

    def verdict(name: str, ok: bool, detail: str = "") -> None:
        verdicts.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
        if not ok:
            log(f"FAIL {name}: {detail}")

    for o in m["objects"]:
        live = kube.get(o["kind"], o["name"], o["namespace"])
        what = f"{o['kind']} {o['namespace'] or ''}/{o['name']}"
        if live is None:
            verdict(f"object {what}", False, "missing after rollback")
            continue
        uid = live["metadata"].get("uid")
        dig = payload(o["kind"], live)
        verdict(f"object {what}", uid == o["uid"] and dig == o["digest"],
                f"uid {uid} (want {o['uid']}), payload {'same' if dig == o['digest'] else 'differs'}")
    for i, v in enumerate(m["volumes"]):
        live = kube.get("pvc", v["pvc"], ns) or {}
        uid = (live.get("metadata") or {}).get("uid")
        phase = (live.get("status") or {}).get("phase")
        ok = uid == v["pvc_uid"] and phase == "Bound"
        verdict(f"pvc {v['storage_class']}", ok, f"uid {uid} (want {v['pvc_uid']}), phase {phase}")
        if not ok:
            continue
        try:
            got = run_pod(kube, pod(f"rr-reader-{i}", ns, m["token"], v["pvc"], READER, {}),
                          clock, sleep)
            verdict(f"records {v['storage_class']}", got == v["sha256"],
                    f"{v['records']} records sha256 {got} (want {v['sha256']})")
        except CheckError as e:
            verdict(f"records {v['storage_class']}", False, str(e))
    sa_token = (manifest.parent / m["token_file"]).read_text().strip()
    check(sha256(sa_token) == m["token_sha256"], "token file does not match the manifest")
    review = kube.create({"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
                          "spec": {"token": sa_token}}).get("status") or {}
    user = (review.get("user") or {}).get("username")
    verdict("token minted on RustKube", review.get("authenticated") is True
            and user == f"system:serviceaccount:{ns}:{SA}", f"authenticated as {user}")
    fence_at = m.get("fence_at")
    rto = now() - fence_at if isinstance(fence_at, (int, float)) else None
    verdict("rto", rto is not None and 0 <= rto <= max_rto,
            "no fence stamp" if rto is None else f"{rto:.0f}s from fence (budget {max_rto:.0f}s)")
    rpo_ok = all(v["status"] == "PASS" for v in verdicts if v["check"] != "rto")
    passed = all(v["status"] == "PASS" for v in verdicts)
    reasons = [r for r, bad in (("seed did not run on RustKube", not m.get("seeded_on_rustkube")),
                                ("verify target is not K3s", not is_k3s(version)),
                                ("a verdict failed", not passed)) if bad]
    report = {"schema": SCHEMA, "result": "PASS" if passed else "FAIL", "namespace": ns,
              "rpo_zero": rpo_ok, "rto_secs": rto, "max_rto_secs": max_rto,
              "verdicts": verdicts, "verify_version": version,
              "counts_for_gate": not reasons, "gate_disqualifications": reasons}
    log(f"{report['result']}: rpo_zero={rpo_ok} rto={rto} counts_for_gate={not reasons}")
    return report


def _rc_hook() -> Any:
    import importlib.util
    hp = Path(__file__).resolve().parents[1] / "release-candidate" / "hook.py"
    spec = importlib.util.spec_from_file_location("rk_rc_hook", hp)
    check(spec is not None and spec.loader is not None, f"cannot load RC hook at {hp}")
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def rc_pin(rc: Path, bin_dir: Path) -> dict[str, Any]:
    """Verify the staged RustKube binaries against the RC manifest (raises on mismatch)."""
    try:
        info = _rc_hook().verify_rc(rc, bin_dir, list(RC_BINARIES))
    except Exception as e:  # noqa: BLE001 - any RC failure refuses the run
        raise CheckError(f"RC manifest verification failed: {e}") from None
    return {k: info[k] for k in ("rc_id", "commit", "manifest_sha256", "verified_binaries")}


def rc_record(rc: Path, manifest: Path, report: dict[str, Any], log_ref: str) -> dict[str, Any]:
    """Append the verify verdict to the RC results; refuses a seed pinned to another (or no) RC."""
    pinned = load(manifest).get("rc")
    check(isinstance(pinned, dict), "seed was not pinned to an RC (rerun seed with --rc/--rc-bin-dir)")
    try:
        current = _rc_hook().verify_rc(rc)
    except Exception as e:  # noqa: BLE001
        raise CheckError(f"RC manifest verification failed: {e}") from None
    check(pinned.get("manifest_sha256") == current["manifest_sha256"],
          f"seed was pinned to RC {pinned.get('rc_id')} manifest {str(pinned.get('manifest_sha256'))[:12]}, "
          f"not {current['rc_id']} {current['manifest_sha256'][:12]}")
    return _rc_hook().record_rc(rc, RC_GATE, report["result"], log_ref,
                                counts_for_gate=bool(report["counts_for_gate"]),
                                verified_binaries=pinned.get("verified_binaries"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seed")
    s.add_argument("--kubeconfig", required=True)
    s.add_argument("--manifest", required=True, type=Path)
    s.add_argument("--storage-class", action="append", required=True,
                   help="repeat: e.g. the local-path class and the SeaweedFS class")
    s.add_argument("--rc", type=Path, help="Policy-18 RC manifest.json to pin this run to")
    s.add_argument("--rc-bin-dir", type=Path, help="staged binaries the RustKube cluster runs (with --rc)")
    f = sub.add_parser("fence")
    f.add_argument("--manifest", required=True, type=Path)
    v = sub.add_parser("verify")
    v.add_argument("--kubeconfig", required=True)
    v.add_argument("--manifest", required=True, type=Path)
    v.add_argument("--max-rto", type=float, default=MAX_RTO_SECS)
    v.add_argument("--report-out", type=Path)
    v.add_argument("--rc", type=Path, help="Policy-18 RC manifest.json: record the verdict (seed must be pinned)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "seed":
            check(not a.manifest.exists(), f"{a.manifest} exists; one manifest per run")
            check((a.rc is None) == (a.rc_bin_dir is None), "--rc and --rc-bin-dir go together")
            pin = rc_pin(a.rc, a.rc_bin_dir) if a.rc else None
            seed(Kube(a.kubeconfig), a.storage_class, a.manifest)
            if pin:
                m = load(a.manifest)
                m["rc"] = pin
                write_private(a.manifest, json.dumps(m, indent=2, sort_keys=True))
                log(f"pinned to {pin['rc_id']} ({pin['commit'][:12]})")
            return 0
        if a.cmd == "fence":
            log(f"fence stamped at {fence(a.manifest):.0f}")
            return 0
        report = verify(Kube(a.kubeconfig), a.manifest, a.max_rto)
        text = json.dumps(report, indent=2, sort_keys=True)
        if a.report_out:
            write_private(a.report_out, text)
        print(text)
        if a.rc:
            rc_record(a.rc, a.manifest, report, str(a.report_out or a.manifest))
        return 0 if report["counts_for_gate"] else 1
    except (CheckError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as e:
        log(f"FAIL: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
