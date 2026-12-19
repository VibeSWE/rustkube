#!/usr/bin/env python3
"""Phase-2 graph node `tool-import-snapshot`: `rustkube migrate import-snapshot` and
the 28-CRD synthetic replay gate (docs/build-graph/graph.yaml).

Exit criteria: all 28 CRDs and every object import cleanly; the dry-run report lists
zero rejects; re-import is idempotent. Proven against the shipped release binaries:

  1. `fixture.py` generates one synthetic K3s write history (28 CRDs, their custom
     resources with updates / deletes / owner references / old-version objects, and
     core / apps / networking / rbac / scheduling / coordination / flow control objects plus the
     non-portable keys every K3s datastore holds) as an etcd v3 snapshot, a kine
     SQLite `state.db` + `state.db-wal`, and a JSON bundle.
  2. `rustkube migrate import-snapshot --dry-run` of all three sources: zero rejects,
     every CRD / object accounted for, and the etcd and kine reports carry the same
     checkpoint SHA-256; a corrupted variant (one schema-invalid custom resource)
     fails closed (exit 6) and names the key.
  3. Import into a fresh data dir; a second import is refused (exit 4); `--force`
     re-import yields the byte-identical checkpoint (idempotent); the kine import
     yields the same bytes as the etcd import.
  4. Boot the release `rustkube-server-single` directly on the imported data dir and
     verify with pinned real `kubectl` v1.37.3: every CRD Established and served in
     discovery at every served version (preferred version, scope, short names,
     categories, status / scale subresources); every custom resource and built-in
     object readable with its uid, labels, annotations, owner references, spec and
     status preserved and `resourceVersion` = 10^12 + source revision; deleted
     objects stay deleted; old-version objects read at every served version;
     schema validation, the status and scale subresources, ClusterIP / NodePort
     reservations and the garbage collector all honour the imported state; fresh
     CRUD (CRs, built-ins, a new CRD) works and lands after the imported revisions;
     a restart preserves everything: the exact `(namespace, name, uid)` set of every
     imported resource after the restart equals the set recorded before the GC check
     minus exactly the deleted owner and its dependent (nothing else lost, nothing
     deleted reappears).
  5. Boot the release `rustkube-server-single` on the JSON-bundle import as well and
     read every CRD, custom resource and built-in object back through `kubectl`.

Runtime verdicts never rely on Python `assert` (safe under `PYTHONOPTIMIZE=1`).
`--self-test` checks the fixture generator and this gate's helpers without any
RustKube binary.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "kubectl-skew-harness"))

import fixture  # noqa: E402
from fixture import INITIAL_REVISION, Fixture, check  # noqa: E402

KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"
NODE_NAME = "rk-import-node"
EXIT_REFUSED = 4
EXIT_REJECTED = 6


class GateError(fixture.FixtureError):
    """A gate verdict failed."""


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [import-snapshot] {msg}\n")
    sys.stderr.flush()


def expect(cond: object, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def rv(source_rev: int) -> str:
    """The resourceVersion an imported source revision is served at."""
    return str(INITIAL_REVISION + source_rev)


def subset_diff(want: Any, got: Any, path: str = "") -> str | None:
    """`None` when every field of `want` is in `got` with an equal value (lists
    element-wise, same length); else the first differing path."""
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return f"{path or '.'}: want object, got {got!r}"
        for k, v in want.items():
            if k not in got:
                return f"{path}.{k}: missing"
            d = subset_diff(v, got[k], f"{path}.{k}")
            if d:
                return d
        return None
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return f"{path}: want {want!r}, got {got!r}"
        for i, (w, g) in enumerate(zip(want, got)):
            d = subset_diff(w, g, f"{path}[{i}]")
            if d:
                return d
        return None
    if isinstance(want, bool) or isinstance(got, bool):
        return None if want is got else f"{path}: want {want!r}, got {got!r}"
    if isinstance(want, (int, float)) and isinstance(got, (int, float)):
        return None if want == got else f"{path}: want {want!r}, got {got!r}"
    return None if want == got else f"{path}: want {want!r}, got {got!r}"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def is_volatile(path: Path) -> bool:
    out = subprocess.run(["stat", "-f", "-c", "%T", str(path)], capture_output=True, text=True, check=False)
    return out.stdout.strip() in ("tmpfs", "ramfs")


# --------------------------------------------------------------------------- importer


class Importer:
    def __init__(self, binary: Path, volatile: bool) -> None:
        self.binary = binary
        self.volatile = volatile

    def run(self, src: Path, data_dir: Path, *flags: str) -> tuple[int, dict[str, Any]]:
        cmd = [str(self.binary), "migrate", "import-snapshot", str(src), "--data-dir", str(data_dir), "-o", "json", *flags]
        if self.volatile:
            cmd.append("--unsafe-allow-volatile")
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
        try:
            report = json.loads(res.stdout) if res.stdout.strip() else {}
        except json.JSONDecodeError as e:
            raise GateError(f"{' '.join(cmd)}: stdout is not JSON ({e}): {res.stdout[:500]!r} stderr={res.stderr[-800:]!r}") from e
        return res.returncode, report


def expected_counts(fx: Fixture) -> tuple[int, int]:
    custom = sum(1 for (res, _, _) in fx.expected if res.split(".", 1)[-1].endswith("import.rk.test"))
    return custom, len(fx.expected) - custom


def check_report(name: str, rc: int, rep: dict[str, Any], fx: Fixture, *, bundle: bool) -> None:
    expect(rc == 0, f"{name}: exit {rc}: {json.dumps(rep.get('rejects') or rep)[:2000]}")
    expect(rep.get("ok") is True, f"{name}: ok != true")
    expect(rep.get("rejected") == 0 and rep.get("rejects") == [], f"{name}: rejects {rep.get('rejects')}")
    expect(rep.get("crds") == fixture.CRD_COUNT, f"{name}: crds {rep.get('crds')} != 28")
    expect(sorted(rep.get("crd_names", [])) == sorted(c.name for c in fx.crds), f"{name}: crd_names differ")
    custom, builtin = expected_counts(fx)
    expect(rep.get("custom_resources") == custom, f"{name}: custom_resources {rep.get('custom_resources')} != {custom}")
    want_builtins = builtin + fixture.CRD_COUNT  # plan.rs counts CRDs in builtin_objects
    expect(rep.get("builtin_objects") == want_builtins, f"{name}: builtin_objects {rep.get('builtin_objects')} != {want_builtins}")
    expect(rep.get("reservations") == 3, f"{name}: reservations {rep.get('reservations')} != 3 (2 ClusterIPs + 1 NodePort)")
    baseline_records = rep.get("import_baseline_records")
    expect(
        isinstance(baseline_records, int) and baseline_records >= 4,
        f"{name}: import_baseline_records {baseline_records!r} < 4 (4 RBAC objects in fixture)",
    )
    # + bootstrap marker + rollback import-baseline records + baseline-complete marker
    # + secrets-encryption marker (import_kms::seal_plan)
    total = fixture.CRD_COUNT + custom + builtin + 3 + 1 + baseline_records + 1 + 1
    expect(rep.get("store_keys") == total, f"{name}: store_keys {rep.get('store_keys')} != {total}")
    if not bundle:
        skipped = sorted(i["key"] for i in rep.get("skipped_keys", []))
        expect(skipped == fx.skipped_keys, f"{name}: skipped {skipped} != {fx.skipped_keys}")
        expect(rep.get("source_head_rev") == fx.head, f"{name}: source_head_rev {rep.get('source_head_rev')} != {fx.head}")
        expect(rep.get("revision_offset") == INITIAL_REVISION, f"{name}: revision_offset {rep.get('revision_offset')}")
        expect(rep.get("head_rev") == INITIAL_REVISION + fx.head, f"{name}: head_rev {rep.get('head_rev')}")
        expect(rep.get("compacted_rev") == INITIAL_REVISION + fixture.COMPACTED, f"{name}: compacted_rev {rep.get('compacted_rev')}")
    sha = rep.get("checkpoint_sha256", "")
    expect(isinstance(sha, str) and len(sha) == 64, f"{name}: checkpoint_sha256 {sha!r}")


def checkpoint_bytes(data_dir: Path) -> bytes:
    files = sorted((data_dir / "store" / "checkpoints").glob("*.chk"))
    expect(len(files) == 1, f"{data_dir}: want one checkpoint, got {files}")
    return files[0].read_bytes()


def checkpoint_sqlite_copy(src: Path, dst_dir: Path) -> Path:
    """Operator workflow (RC16FA-03-E): copy state.db + state.db-wal together and checkpoint."""
    shutil.rmtree(dst_dir, ignore_errors=True)
    dst_dir.mkdir(parents=True)
    dst = dst_dir / src.name
    shutil.copyfile(src, dst)
    wal = Path(str(src) + "-wal")
    if wal.exists():
        shutil.copyfile(wal, Path(str(dst) + "-wal"))
    con = sqlite3.connect(str(dst), isolation_level=None)
    try:
        res = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        expect(res is not None and res[0] == 0, f"sqlite wal_checkpoint failed: {res}")
    finally:
        con.close()
    return dst


def run_imports(imp: Importer, fx: Fixture, srcs: dict[str, Path], bad: Path, work: Path) -> tuple[Path, str]:
    # RC16FA-03-D / RC16FA-03-E: an uncheckpointed state.db-wal sidecar must be refused.
    dd_wal = work / "dry-sqlite-wal"
    rc, rep = imp.run(srcs["sqlite"], dd_wal, "--dry-run")
    expect(rc == EXIT_REFUSED and not dd_wal.exists(), f"uncheckpointed sqlite WAL: exit {rc}, want {EXIT_REFUSED}")
    log("PASS uncheckpointed kine state.db-wal is refused (exit 4) and writes nothing")

    # Follow the documented operator workflow: copy state.db + state.db-wal and checkpoint the copy.
    sqlite_clean = checkpoint_sqlite_copy(srcs["sqlite"], work / "sqlite-checkpointed")
    run_srcs = {"etcd": srcs["etcd"], "sqlite": sqlite_clean, "bundle": srcs["bundle"]}

    shas: dict[str, str] = {}
    for fmt, src in run_srcs.items():
        dd = work / f"dry-{fmt}"
        rc, rep = imp.run(src, dd, "--dry-run")
        check_report(f"dry-run {fmt}", rc, rep, fx, bundle=fmt == "bundle")
        expect(rep.get("dry_run") is True and rep.get("format") == ("sqlite" if fmt == "sqlite" else fmt), f"dry-run {fmt}: report {rep.get('format')}")
        expect(not dd.exists(), f"dry-run {fmt} created {dd}")
        shas[fmt] = rep["checkpoint_sha256"]
        log(f"PASS dry-run {fmt}: 28 CRDs, {rep['custom_resources']} CRs, {rep['builtin_objects']} built-ins, 0 rejects, sha {shas[fmt][:16]}")
    expect(shas["etcd"] == shas["sqlite"], f"etcd and kine dry-runs differ: {shas}")

    rc, rep = imp.run(bad, work / "dry-bad", "--dry-run")
    expect(rc == EXIT_REJECTED, f"reject variant: exit {rc}, want {EXIT_REJECTED}")
    keys = sorted(r["key"] for r in rep.get("rejects", []))
    expect(keys == sorted(fixture_reject_keys()), f"reject variant: rejects {keys}")
    rc, rep = imp.run(bad, work / "data-bad")
    expect(rc == EXIT_REJECTED and not (work / "data-bad").exists(), "reject variant import must fail closed and write nothing")
    log("PASS a schema-invalid custom resource fails closed (exit 6) and is listed")

    data = work / "data"
    rc, rep = imp.run(run_srcs["etcd"], data)
    check_report("import etcd", rc, rep, fx, bundle=False)
    expect(rep.get("checkpoint_sha256") == shas["etcd"], "import sha != dry-run sha")
    expect(rep.get("replaced_store") in (None, ""), f"fresh import replaced {rep.get('replaced_store')}")
    first = checkpoint_bytes(data)
    rc, rep = imp.run(run_srcs["etcd"], data)
    expect(rc == EXIT_REFUSED, f"re-import without --force: exit {rc}, want {EXIT_REFUSED}")
    expect(checkpoint_bytes(data) == first, "refused re-import changed the store")
    rc, rep = imp.run(run_srcs["etcd"], data, "--force")
    expect(rc == EXIT_REFUSED, f"re-import --force over live store: exit {rc}, want {EXIT_REFUSED}")
    expect(checkpoint_bytes(data) == first, "refused --force re-import changed the store")
    rc, rep = imp.run(run_srcs["etcd"], work / "data-repeat")
    check_report("repeat import etcd", rc, rep, fx, bundle=False)
    expect(checkpoint_bytes(work / "data-repeat") == first, "repeat etcd import is not byte-identical")
    log("PASS import, refused overwrite (with and without --force, exit 4), byte-identical repeat import")

    rc, rep = imp.run(run_srcs["sqlite"], work / "data-kine")
    check_report("import kine", rc, rep, fx, bundle=False)
    expect(checkpoint_bytes(work / "data-kine") == first, "kine import differs from the etcd import")
    rc, rep = imp.run(run_srcs["bundle"], work / "data-bundle")
    check_report("import bundle", rc, rep, fx, bundle=True)
    log("PASS checkpointed kine state.db import is byte-identical to the etcd import; bundle imports")
    return data, shas["etcd"]


def fixture_reject_keys() -> list[str]:
    return fixture.build(with_rejects=True).reject_keys


# --------------------------------------------------------------------------- server


class Server:
    def __init__(self, binary: Path, data: Path, volatile: bool) -> None:
        self.binary = binary
        self.data = data
        self.volatile = volatile
        self.proc: subprocess.Popen[bytes] | None = None
        self.log_path = data.parent / f"server-{data.name}.log"

    def start(self, timeout: float) -> None:
        port, mport = free_port(), free_port()
        cmd = [
            str(self.binary), "server", "--single-node", "--fake-runtime", "--no-proxy",
            "--data-dir", str(self.data), "--bind-addr", f"127.0.0.1:{port}",
            "--advertise-host", "127.0.0.1", "--metrics-bind-addr", f"127.0.0.1:{mport}",
            "--node-name", NODE_NAME, "--wal-fdatasync",
        ]
        if self.volatile:
            cmd.append("--allow-volatile-wal")
        with open(self.log_path, "ab") as lf:
            self.proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
        self.kubeconfig = self.data / "admin.kubeconfig"
        deadline = time.monotonic() + timeout
        last = "not started"
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise GateError(f"server exited during startup (rc={self.proc.returncode}); log tail:\n{self.tail()}")
            if self.kubeconfig.is_file():
                res = subprocess.run(
                    [str(KUBECTL), "--kubeconfig", str(self.kubeconfig), "get", "--raw", "/readyz"],
                    capture_output=True, text=True, timeout=10, check=False,
                )
                if res.returncode == 0 and res.stdout.strip() == "ok":
                    return
                last = (res.stdout + res.stderr).strip()[-300:]
            time.sleep(0.25)
        raise GateError(f"server not ready within {timeout}s (last: {last}); log tail:\n{self.tail()}")

    def tail(self, n: int = 60) -> str:
        try:
            return "\n".join(self.log_path.read_text(errors="replace").splitlines()[-n:])
        except OSError:
            return ""

    def stop(self) -> None:
        p = self.proc
        if p is None:
            return
        self.proc = None
        if p.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGTERM)
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGKILL)
                p.wait(timeout=10)


KUBECTL: Path = Path("kubectl")


class Kubectl:
    def __init__(self, kubeconfig: Path, work: Path) -> None:
        self.base = [str(KUBECTL), "--kubeconfig", str(kubeconfig), "--cache-dir", str(work / "kube-cache")]
        self.work = work

    def raw(self, *args: str, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        return subprocess.run([*self.base, *args], input=stdin, capture_output=True, text=True, timeout=timeout, check=False)

    def ok(self, *args: str, stdin: str | None = None) -> str:
        res = self.raw(*args, stdin=stdin)
        expect(res.returncode == 0, f"kubectl {' '.join(args)} failed ({res.returncode}): {res.stderr.strip()[-800:]}")
        return res.stdout

    def json(self, *args: str) -> Any:
        return json.loads(self.ok(*args, "-o", "json"))

    def get_raw(self, path: str) -> Any:
        return json.loads(self.ok("get", "--raw", path))

    def fails(self, *args: str, stdin: str | None = None, want: str = "") -> str:
        res = self.raw(*args, stdin=stdin)
        expect(res.returncode != 0, f"kubectl {' '.join(args)} unexpectedly succeeded: {res.stdout[-300:]}")
        expect(want.lower() in res.stderr.lower(), f"kubectl {' '.join(args)}: want {want!r} in error, got {res.stderr.strip()[-500:]}")
        return res.stderr


def wait_until(what: str, fn: Any, timeout: float = 60) -> Any:
    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            v = fn()
            if v:
                return v
        except (GateError, json.JSONDecodeError, subprocess.TimeoutExpired) as e:
            last = e
        time.sleep(0.5)
    raise GateError(f"timed out after {timeout}s waiting for {what} (last: {last})")


# --------------------------------------------------------------------------- verification


def verify_crds(k: Kubectl, fx: Fixture) -> None:
    def established() -> bool:
        items = {o["metadata"]["name"]: o for o in k.json("get", "crd")["items"]}
        for c in fx.crds:
            o = items.get(c.name)
            expect(o is not None, f"CRD {c.name} missing")
            conds = {x["type"]: x["status"] for x in o.get("status", {}).get("conditions", [])}
            if conds.get("Established") != "True" or conds.get("NamesAccepted") != "True":
                return False
        return True

    wait_until("all 28 CRDs Established", established)
    items = {o["metadata"]["name"]: o for o in k.json("get", "crd")["items"]}
    for c in fx.crds:
        o, want = items[c.name], fixture.crd_object(c)
        expect(o["metadata"]["uid"] == want["metadata"]["uid"], f"CRD {c.name}: uid {o['metadata']['uid']}")
        d = subset_diff(want["metadata"]["labels"], o["metadata"].get("labels", {}))
        expect(d is None, f"CRD {c.name} labels: {d}")
        d = subset_diff(want["spec"], o["spec"])
        expect(d is None, f"CRD {c.name} spec: {d}")
        expect(o["status"].get("storedVersions") == [c.storage], f"CRD {c.name}: storedVersions {o['status'].get('storedVersions')}")
    log("PASS 28/28 CRDs Established + NamesAccepted with uids, labels, specs and storedVersions preserved")

    groups = {g["name"]: g for g in k.get_raw("/apis")["groups"]}
    for c in fx.crds:
        g = groups.get(c.group)
        expect(g is not None, f"/apis lacks group {c.group}")
        served = {v["version"] for v in g["versions"]}
        want_served = {v for cc in fx.crds if cc.group == c.group for v in cc.served}
        expect(served == want_served, f"{c.group}: served versions {served} != {want_served}")
        for ver in c.served:
            rl = k.get_raw(f"/apis/{c.group}/{ver}")
            res = {r["name"]: r for r in rl["resources"]}
            r = res.get(c.plural)
            expect(r is not None, f"discovery {c.group}/{ver} lacks {c.plural}")
            expect(r["kind"] == c.kind and r["namespaced"] == c.namespaced, f"{c.name}@{ver}: kind/scope {r}")
            expect(r.get("shortNames") == [f"ims{c.index:02d}"], f"{c.name}@{ver}: shortNames {r.get('shortNames')}")
            expect("imported" in r.get("categories", []), f"{c.name}@{ver}: categories {r.get('categories')}")
            expect(("{}/status".format(c.plural) in res) == c.status, f"{c.name}@{ver}: status subresource")
            expect(("{}/scale".format(c.plural) in res) == c.scale, f"{c.name}@{ver}: scale subresource")
        for ver in {"v1", "v1beta1", "v1alpha1"} - set(c.served):
            res = k.raw("get", "--raw", f"/apis/{c.group}/{ver}/{'namespaces/team-a/' if c.namespaced else ''}{c.plural}")
            expect(res.returncode != 0, f"{c.name}: unserved version {ver} is served")
    pref = {c.group: max((cc.preferred for cc in fx.crds if cc.group == c.group), key=lambda v: {"v1": 2, "v1beta1": 1, "v1alpha1": 0}[v]) for c in fx.crds}
    for grp, want in pref.items():
        expect(groups[grp]["preferredVersion"]["version"] == want, f"{grp}: preferredVersion {groups[grp]['preferredVersion']}")
    names = k.ok("api-resources", "--categories=imported", "-o", "name").split()
    expect(len(names) == fixture.CRD_COUNT, f"api-resources --categories=imported: {len(names)} != 28")
    log("PASS discovery: 7 groups, every served version, scope, short names, categories, status/scale subresources")


def check_object(label: str, ex: fixture.Expected, got: dict[str, Any], custom: bool) -> None:
    m, wm = got["metadata"], ex.obj["metadata"]
    expect(m.get("uid") == wm["uid"], f"{label}: uid {m.get('uid')} != {wm['uid']}")
    for f in ("labels", "annotations", "ownerReferences"):
        if f in wm:
            expect(m.get(f) == wm[f] if custom else subset_diff(wm[f], m.get(f)) is None, f"{label}: {f} {m.get(f)} != {wm[f]}")
    expect(m.get("creationTimestamp") == wm["creationTimestamp"], f"{label}: creationTimestamp {m.get('creationTimestamp')}")
    if custom:
        expect(m.get("generation") == wm["generation"], f"{label}: generation {m.get('generation')} != {wm['generation']}")
        expect(got.get("spec") == ex.obj["spec"], f"{label}: spec {got.get('spec')} != {ex.obj['spec']}")
        expect(got.get("status") == ex.obj.get("status"), f"{label}: status {got.get('status')} != {ex.obj.get('status')}")
    else:
        for f in ("spec", "data", "type", "rules", "roleRef", "subjects", "value", "description", "automountServiceAccountToken"):
            if f in ex.obj and not (f == "spec" and ex.obj["kind"] == "Namespace"):
                d = subset_diff(ex.obj[f], got.get(f), f)
                expect(d is None, f"{label}: {d}")
        if ex.rv_stable and "status" in ex.obj:
            d = subset_diff(ex.obj["status"], got.get("status"), "status")
            expect(d is None, f"{label}: {d}")
    if ex.rv_stable:
        expect(m.get("resourceVersion") == rv(ex.mod_rev), f"{label}: resourceVersion {m.get('resourceVersion')} != {rv(ex.mod_rev)}")
    else:
        expect(int(m.get("resourceVersion", "0")) >= int(rv(ex.mod_rev)), f"{label}: resourceVersion went backwards")


def verify_objects(k: Kubectl, fx: Fixture) -> None:
    by_res: dict[str, list[fixture.Expected]] = {}
    for ex in fx.expected.values():
        by_res.setdefault(ex.resource, []).append(ex)
    deleted = {}
    for res, ns, name in fx.deleted:
        deleted.setdefault(res, set()).add((ns, name))
    crds = {c.name: c for c in fx.crds}
    n = 0
    for res, exs in sorted(by_res.items()):
        listed = k.json("get", res, "-A")["items"]
        got = {(o["metadata"].get("namespace", ""), o["metadata"]["name"]): o for o in listed}
        c = crds.get(res)
        for ex in exs:
            o = got.get((ex.namespace, ex.name))
            expect(o is not None, f"{res} {ex.namespace}/{ex.name} missing after import")
            check_object(f"{res} {ex.namespace}/{ex.name}", ex, o, custom=c is not None)
            n += 1
        for key in deleted.get(res, ()):
            expect(key not in got, f"{res} {key}: deleted in the source but served")
        if c is not None:
            expect(len(got) == len(exs), f"{res}: {len(got)} objects served, want {len(exs)}")
            expect(all(o["apiVersion"] == f"{c.group}/{c.preferred}" for o in listed), f"{res}: list not at {c.preferred}")
            for ex in exs:
                for ver in c.served:
                    path = f"/apis/{c.group}/{ver}/" + (f"namespaces/{ex.namespace}/" if c.namespaced else "") + f"{c.plural}/{ex.name}"
                    o = k.get_raw(path)
                    expect(o["apiVersion"] == f"{c.group}/{ver}", f"{path}: apiVersion {o['apiVersion']}")
                    expect(o["metadata"]["uid"] == ex.obj["metadata"]["uid"] and o.get("spec") == ex.obj["spec"], f"{path}: content differs")
    for res, keys in deleted.items():
        for ns, name in keys:
            k.fails("get", res, *(["-n", ns] if ns else []), name, want="not found")
    log(f"PASS {n} imported objects readable with uid/labels/annotations/ownerRefs/spec/status and RVs preserved; {len(fx.deleted)} deleted stay deleted; every served version reads")


def first(fx: Fixture, pred: Any) -> fixture.CrdSpec:
    c = next((c for c in fx.crds if pred(c)), None)
    expect(c is not None, "fixture lacks a matching CRD")
    return c


def cr_path(c: fixture.CrdSpec, ns: str, name: str, ver: str | None = None) -> str:
    return f"/apis/{c.group}/{ver or c.preferred}/" + (f"namespaces/{ns}/" if c.namespaced else "") + f"{c.plural}/{name}"


def verify_behaviour(k: Kubectl, fx: Fixture) -> tuple[Idents, Idents]:
    """Returns the exact pre-GC identities and the owner + dependent the GC check
    deleted (see `verify_restart`)."""
    head = INITIAL_REVISION + fx.head
    # Schema validation still enforced on imported CRDs.
    c = fx.crds[0]
    bad = fixture.cr_object(c, "team-a", "bad", 5, c.preferred)
    bad["spec"]["size"] = "huge"
    k.fails("create", "-f", "-", stdin=json.dumps(bad), want="spec.size")
    bad["spec"]["size"] = 1
    bad["spec"]["color"] = "purple"
    k.fails("create", "-f", "-", stdin=json.dumps(bad), want="spec.color")
    log("PASS imported structural schemas reject invalid custom resources")

    # Scale subresource (with label selector) on an imported object.
    c = first(fx, lambda c: c.scale and c.selector and c.namespaced)
    ex = fx.expected[(c.name, "team-a", f"{c.kind.lower()}-0")]
    sc = k.get_raw(cr_path(c, "team-a", ex.name) + "/scale")
    expect(sc["spec"]["replicas"] == ex.obj["spec"]["replicas"], f"scale spec.replicas {sc['spec']}")
    expect(sc["status"].get("replicas") == ex.obj["status"]["replicas"], f"scale status {sc['status']}")
    expect(sc["status"].get("selector") == ex.obj["status"]["selector"], f"scale selector {sc['status']}")
    k.ok("scale", c.name, "-n", "team-a", ex.name, "--replicas=7")
    o = k.json("get", c.name, "-n", "team-a", ex.name)
    expect(o["spec"]["replicas"] == 7 and int(o["metadata"]["resourceVersion"]) > head, f"after scale: {o['spec']}, rv {o['metadata']['resourceVersion']}")
    log("PASS scale subresource reads imported spec/status/selector and scales")

    # Status subresource: status writes keep generation, spec writes bump it.
    c = first(fx, lambda c: c.status and c.namespaced and not c.scale)
    ex = fx.expected[(c.name, "team-a", f"{c.kind.lower()}-0")]
    k.ok("patch", c.name, "-n", "team-a", ex.name, "--subresource=status", "--type=merge", "-p", '{"status":{"phase":"Patched"}}')
    o = k.json("get", c.name, "-n", "team-a", ex.name)
    expect(o["status"]["phase"] == "Patched" and o["metadata"]["generation"] == 2 and o["spec"] == ex.obj["spec"], f"status patch: {o}")
    k.ok("patch", c.name, "-n", "team-a", ex.name, "--type=merge", "-p", '{"spec":{"size":3},"status":{"phase":"Ignored"}}')
    o = k.json("get", c.name, "-n", "team-a", ex.name)
    expect(o["metadata"]["generation"] == 3 and o["status"]["phase"] == "Patched" and o["spec"]["size"] == 3, f"spec patch: {o['metadata']}, {o['status']}")
    log("PASS status subresource on imported objects (generation semantics intact)")

    # Allocator reservations synthesized from imported Services.
    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "steal-ip", "namespace": "team-b"},
           "spec": {"clusterIP": fx.service_ip, "ports": [{"port": 80}]}}
    k.fails("create", "-f", "-", stdin=json.dumps(svc), want="allocated")
    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "steal-port", "namespace": "team-b"},
           "spec": {"type": "NodePort", "ports": [{"port": 80, "nodePort": fx.node_port}]}}
    k.fails("create", "-f", "-", stdin=json.dumps(svc), want="allocated")
    log("PASS imported ClusterIP and NodePort stay reserved")

    # Fresh CRUD after the import: every write lands after the imported head.
    for c in (fx.crds[1], first(fx, lambda c: not c.namespaced), first(fx, lambda c: c.storage == "v1beta1")):
        o = fixture.cr_object(c, "team-b", "fresh", 7, c.preferred)
        del o["metadata"]["uid"], o["metadata"]["creationTimestamp"]
        nsflag = ["-n", "team-b"] if c.namespaced else []
        o = json.loads(k.ok("create", "-f", "-", "-o", "json", stdin=json.dumps(o)))
        expect(int(o["metadata"]["resourceVersion"]) > head, f"{c.name} fresh rv {o['metadata']['resourceVersion']} <= {head}")
        k.ok("patch", c.name, *nsflag, "fresh", "--type=merge", "-p", '{"spec":{"color":"blue"}}')
        expect(k.json("get", c.name, *nsflag, "fresh")["spec"]["color"] == "blue", f"{c.name}: update lost")
        k.ok("delete", c.name, *nsflag, "fresh", "--wait=true")
        k.fails("get", c.name, *nsflag, "fresh", want="not found")
    k.ok("create", "configmap", "fresh", "-n", "team-a", "--from-literal=a=b")
    cm = k.json("get", "configmap", "-n", "team-a", "fresh")
    expect(cm["data"] == {"a": "b"} and int(cm["metadata"]["resourceVersion"]) > head, f"fresh configmap {cm}")
    k.ok("create", "namespace", "fresh-ns")
    k.ok("create", "deployment", "fresh", "-n", "fresh-ns", "--image=registry.example/x:1", "--replicas=0")
    k.ok("delete", "deployment", "fresh", "-n", "fresh-ns")
    crd = fixture.crd_object(fixture.CrdSpec(99, "fresh.import.rk.test", "Novelty", "novelties", True,
                                             [{"name": "v1", "served": True, "storage": True}], "v1",
                                             True, False, False, False, False, False, False))
    for f in ("uid", "creationTimestamp"):
        del crd["metadata"][f]
    del crd["status"]
    k.ok("create", "-f", "-", stdin=json.dumps(crd))
    k.ok("wait", "--for=condition=Established", "crd/novelties.fresh.import.rk.test", "--timeout=30s")
    wait_until("novelties served", lambda: k.raw("get", "novelties").returncode == 0, 30)
    k.ok("delete", "crd", "novelties.fresh.import.rk.test", "--wait=true")
    log("PASS fresh CRUD (CRs at v1/v1beta1 storage, cluster scope, built-ins, a new CRD) lands after the imported head")

    # Garbage collector honours imported owner uids.
    c = first(fx, lambda c: c.namespaced and (c.name, "team-a", f"{c.kind.lower()}-1") in fx.expected
              and "ownerReferences" in fx.expected[(c.name, "team-a", f"{c.kind.lower()}-1")].obj["metadata"])
    owner, dep = f"{c.kind.lower()}-0", f"{c.kind.lower()}-1"
    pre = live_idents(k, fx)
    d = ident_diff(expected_idents(fx), pre)
    expect(d is None, f"before the GC check, imported objects differ from the source: {d}")
    removed: Idents = {c.name: set()}
    for name in (owner, dep):
        m = k.json("get", c.name, "-n", "team-a", name)["metadata"]
        removed[c.name].add((m["namespace"], m["name"], m["uid"]))
    expect(removed[c.name] <= pre[c.name] and len(removed[c.name]) == 2, f"GC subjects {removed} not among {c.name}")
    k.ok("delete", c.name, "-n", "team-a", owner, "--cascade=background")
    wait_until(f"GC of {dep} after its imported owner {owner} is deleted",
               lambda: "not found" in k.raw("get", c.name, "-n", "team-a", dep).stderr.lower(), 60)
    d = ident_diff(after_removal(pre, removed), live_idents(k, fx))
    expect(d is None, f"after the GC check: {d}")
    log("PASS garbage collector collects exactly the dependent of a deleted imported owner (uid match); nothing else changed")
    return pre, removed


Ident = tuple[str, str, str]  # (namespace, name, uid)
Idents = dict[str, set[Ident]]  # per kubectl resource


def imported(fx: Fixture) -> list[fixture.Expected]:
    """Every imported object: the 28 CRD definitions and everything in `fx.expected`."""
    return fixture.crd_expected(fx) + list(fx.expected.values())


def imported_names(fx: Fixture) -> dict[str, set[tuple[str, str]]]:
    out: dict[str, set[tuple[str, str]]] = {}
    for ex in imported(fx):
        out.setdefault(ex.resource, set()).add((ex.namespace, ex.name))
    return out


def expected_idents(fx: Fixture) -> Idents:
    """The exact `(namespace, name, uid)` set of every imported object, the CRD
    definitions included (`customresourcedefinitions.apiextensions.k8s.io`)."""
    out: Idents = {}
    for ex in imported(fx):
        out.setdefault(ex.resource, set()).add((ex.namespace, ex.name, ex.obj["metadata"]["uid"]))
    return out


def idents_of(items: list[dict[str, Any]], names: set[tuple[str, str]] | None) -> set[Ident]:
    """`(namespace, name, uid)` of listed objects; with `names`, only those objects
    (a built-in resource where controllers may add objects of their own, e.g.
    `kube-root-ca.crt`), every object otherwise (an imported CRD's resource)."""
    ids = {(o["metadata"].get("namespace", ""), o["metadata"]["name"], o["metadata"].get("uid", "")) for o in items}
    return ids if names is None else {i for i in ids if (i[0], i[1]) in names}


def live_idents(k: Kubectl, fx: Fixture) -> Idents:
    """The live identities of every imported resource; the CRD definitions are
    filtered to the imported names (a test may create a fresh one)."""
    crds = {c.name for c in fx.crds}
    out: Idents = {}
    for res, names in sorted(imported_names(fx).items()):
        out[res] = idents_of(k.json("get", res, "-A")["items"], None if res in crds else names)
    return out


def after_removal(pre: Idents, removed: Idents) -> Idents:
    return {res: ids - removed.get(res, set()) for res, ids in pre.items()}


def ident_diff(want: Idents, got: Idents) -> str | None:
    """`None` when both hold exactly the same identities per resource."""
    for res in sorted(set(want) | set(got)):
        w, g = want.get(res, set()), got.get(res, set())
        if w != g:
            return f"{res}: missing {sorted(w - g)}, unexpected {sorted(g - w)}"
    return None


def restart_verdict(pre: Idents, removed: Idents, after: Idents) -> str | None:
    """Exactly the GC-deleted owner and dependent are gone; every other imported
    `(namespace, name, uid)` survived unchanged; nothing deleted reappears."""
    for res, ids in removed.items():
        if not ids or not ids <= pre.get(res, set()):
            return f"{res}: removed {sorted(ids)} not recorded before the GC check"
    return ident_diff(after_removal(pre, removed), after)


def verify_restart(k: Kubectl, fx: Fixture, pre: Idents, removed: Idents) -> None:
    cm = k.json("get", "configmap", "-n", "team-a", "fresh")
    expect(cm["data"] == {"a": "b"}, "fresh configmap lost across restart")
    stable = next(ex for ex in fx.expected.values() if ex.rv_stable and ex.resource == "secrets")
    o = k.json("get", "secret", "-n", stable.namespace, stable.name)
    expect(o["metadata"]["resourceVersion"] == rv(stable.mod_rev) and o["metadata"]["uid"] == stable.obj["metadata"]["uid"], "imported secret changed across restart")
    d = restart_verdict(pre, removed, live_idents(k, fx))
    expect(d is None, f"after restart: {d}")
    n = sum(len(v) for v in pre.values())
    log(f"PASS restart preserves imported and fresh state: {n - 2} imported identities exact, the GC-deleted owner + dependent stay deleted")


def verify_bundle_server(server_bin: Path, data: Path, volatile: bool, fx: Fixture, timeout: float, work: Path) -> None:
    """Boots the shipped server on the JSON-bundle import and reads it back."""
    server = Server(server_bin, data, volatile)
    try:
        server.start(timeout)
        log("server ready on the bundle-imported data dir")
        k = Kubectl(server.kubeconfig, work)
        verify_crds(k, fx)
        verify_objects(k, fx)
        d = ident_diff(expected_idents(fx), live_idents(k, fx))
        expect(d is None, f"bundle import: {d}")
    except GateError:
        log("bundle server log tail:\n" + server.tail())
        raise
    finally:
        server.stop()
    log("PASS the JSON-bundle import boots in the shipped server: every CRD, custom resource and built-in object reads back via kubectl")


# --------------------------------------------------------------------------- gate


def run_gate(args: argparse.Namespace) -> int:
    global KUBECTL
    t0 = time.monotonic()
    bin_dir = Path(args.bin_dir).resolve() if args.bin_dir else None
    rustkube = Path(args.rustkube or (bin_dir / "rustkube" if bin_dir else "")).resolve()
    server_bin = Path(args.server or (bin_dir / "rustkube-server-single" if bin_dir else "")).resolve()
    for b in (rustkube, server_bin):
        expect(b.is_file() and os.access(b, os.X_OK), f"binary {b} not found (--bin-dir / --rustkube / --server)")
    if args.kubectl:
        KUBECTL = Path(args.kubectl).resolve()
    else:
        from skewharness import install as skew_install

        KUBECTL = skew_install.resolve(Path(args.cache_dir or skew_install.default_cache_dir()), "kubectl", KUBECTL_SLOT)
    ver = json.loads(subprocess.run([str(KUBECTL), "version", "--client", "-o", "json"], capture_output=True, text=True, check=True).stdout)
    expect(ver["clientVersion"]["gitVersion"] == KUBECTL_VERSION, f"kubectl is {ver['clientVersion']['gitVersion']}, want {KUBECTL_VERSION}")

    base = Path(args.work_dir).resolve() if args.work_dir else None
    work = Path(tempfile.mkdtemp(prefix="rk-import-snapshot-", dir=base))
    volatile = args.allow_volatile or is_volatile(work)
    log(f"work dir {work} (volatile={volatile}); rustkube={rustkube}; server={server_bin}; kubectl {KUBECTL_VERSION}")
    server: Server | None = None
    ok = False
    try:
        fx = fixture.build()
        srcs = fixture.write_all(fx, work / "src")
        bad_fx = fixture.build(with_rejects=True)
        bad = work / "src-bad" / "etcd-snapshot.db"
        bad.parent.mkdir()
        bad.write_bytes(fixture.etcd_snapshot(bad_fx))
        log(f"fixture: 28 CRDs, {len(fx.expected)} objects, {len(fx.events)} writes, head rev {fx.head}")

        data, sha = run_imports(Importer(rustkube, volatile), fx, srcs, bad, work)

        server = Server(server_bin, data, volatile)
        server.start(args.startup_timeout)
        log("server ready on the imported data dir")
        k = Kubectl(server.kubeconfig, work)
        verify_crds(k, fx)
        verify_objects(k, fx)
        pre, removed = verify_behaviour(k, fx)
        server.stop()
        server.start(args.startup_timeout)
        verify_restart(k, fx, pre, removed)
        server.stop()
        server = None
        verify_bundle_server(server_bin, work / "data-bundle", volatile, fx, args.startup_timeout, work)
        ok = True
        print(json.dumps({
            "gate": "tool-import-snapshot", "ok": True, "kubectl": KUBECTL_VERSION, "crds": fixture.CRD_COUNT,
            "objects": len(fx.expected), "source_writes": len(fx.events), "source_head_rev": fx.head,
            "checkpoint_sha256": sha, "seconds": round(time.monotonic() - t0, 1),
        }))
        return 0
    except (GateError, fixture.FixtureError) as e:
        log(f"FAIL {e}")
        if server is not None:
            log("server log tail:\n" + server.tail())
        return 1
    finally:
        if server is not None:
            server.stop()
        if ok and not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            log(f"kept {work}")


# --------------------------------------------------------------------------- self-test


def self_test() -> int:
    fx = fixture.build()
    expect(len(fx.crds) == 28, "28 CRDs")
    expect(("flowschemas.flowcontrol.apiserver.k8s.io", "", "imported") in fx.expected,
           "FlowSchema must round-trip as a built-in")
    custom, builtin = expected_counts(fx)
    expect(custom > 28 * 2 - 1 and builtin >= 15, f"object counts {custom}/{builtin}")
    expect(len(fx.deleted) >= 5 and len(fx.gap_revs) == 1, "deletes and gaps")
    expect(sum(1 for e in fx.expected.values() if "ownerReferences" in e.obj["metadata"]) >= 5, "owner references")
    storage = {c.name: c.storage for c in fx.crds}
    old = [e for e in fx.expected.values() if e.resource in storage and e.obj["apiVersion"].split("/")[1] != storage[e.resource]]
    expect(len(old) >= 10, f"objects at a non-storage version: {len(old)}")
    expect(fixture.etcd_snapshot(fixture.build()) == fixture.etcd_snapshot(fx), "deterministic fixture")
    bad = fixture.build(with_rejects=True)
    expect(len(bad.reject_keys) == 1 and bad.head == fx.head + 1, "reject variant")

    # Every value decodes as JSON or carries the protobuf envelope.
    pb = 0
    for e in fx.events:
        if e.value is None or e.key in fx.skipped_keys:
            continue
        if e.value.startswith(b"k8s\x00"):
            pb += 1
            expect(e.value[4] == 0x0A, f"{e.key}: envelope field 1")
        else:
            json.loads(e.value)
    expect(pb >= 6, f"protobuf objects {pb}")
    for c in fx.crds:
        o = fixture.crd_object(c)
        expect(o["status"]["storedVersions"] == [c.storage] and sum(v["storage"] for v in o["spec"]["versions"]) == 1, f"{c.name} storage")

    with tempfile.TemporaryDirectory(prefix="rk-import-selftest-") as td:
        out = Path(td)
        paths = fixture.write_all(fx, out / "src")
        live = fixture.read_etcd_keys(paths["etcd"].read_bytes())
        final: dict[str, tuple[int, int, int]] = {}
        for e, prev in fixture.replay(fx.events):
            if e.value is None:
                final.pop(e.key, None)
            else:
                final[e.key] = (e.rev if prev is None else prev[0], e.rev, 1 if prev is None else prev[2] + 1)
        expect({k.decode(): v for k, v in live.items()} == final, "etcd snapshot != replayed history")
        expect(len(final) == 28 + len(fx.expected) + len(fx.skipped_keys), f"live keys {len(final)}")
        for ex in fx.expected.values():
            hits = [k for k, v in final.items() if v[1] == ex.mod_rev]
            expect(len(hits) == 1, f"{ex.name}: mod_rev {ex.mod_rev} not live")
        db = paths["etcd"].read_bytes()
        expect(hashlib.sha256(db[:-32]).digest() == db[-32:], "etcd SHA-256 trailer")

        # kine: the tail lives only in the WAL; sqlite itself agrees on the final state.
        full_rows = 0
        for name, with_wal in (("full", True), ("nowal", False)):
            d = out / name
            d.mkdir()
            shutil.copyfile(paths["sqlite"], d / "state.db")
            if with_wal:
                shutil.copyfile(str(paths["sqlite"]) + "-wal", d / "state.db-wal")
            con = sqlite3.connect(str(d / "state.db"))
            try:
                n = con.execute("SELECT COUNT(*) FROM kine").fetchone()[0]
                if with_wal:
                    rows = con.execute(
                        "SELECT name, MAX(id) FROM kine WHERE name != 'compact_rev_key' AND name NOT LIKE 'gap-%' GROUP BY name"
                    ).fetchall()
                    latest = {r[0]: r[1] for r in rows}
                    alive = {nm for nm, i in latest.items()
                             if con.execute("SELECT deleted FROM kine WHERE id = ?", (i,)).fetchone()[0] == 0}
                    expect(alive == set(final), "kine final state != replayed history")
                    expect(n == len(fx.events) + 1 + len(fx.gap_revs), f"kine rows {n}")
                    full_rows = n
                else:
                    expect(n == full_rows - 12, f"rows outside the WAL: {n}")
            finally:
                con.close()

        docs = [json.loads(line) for line in paths["bundle"].read_text().splitlines() if line.strip()]
        items = [i for d in docs for i in d["items"]]
        expect(len(items) == 28 + len(fx.expected), f"bundle items {len(items)}")
        bundle_crds = {(i["metadata"]["name"], i["metadata"]["uid"]) for i in items if i["kind"] == "CustomResourceDefinition"}
        expect(bundle_crds == {(ex.name, ex.obj["metadata"]["uid"]) for ex in fixture.crd_expected(fx)}, "bundle CRD uids")
        expect(all(i["metadata"].get("resourceVersion", "").isdigit() for i in items), "bundle resourceVersions")

    # Gate helpers.
    expect(rv(5) == "1000000000005" and len(rv(fx.head)) == 13, "rv mapping")
    expect(subset_diff({"a": {"b": [1, {"c": 2}]}}, {"a": {"b": [1, {"c": 2, "d": 3}], "x": 1}}) is None, "subset ok")
    expect(subset_diff({"a": 1}, {"a": 2}) == ".a: want 1, got 2", "subset diff")
    expect(subset_diff({"a": [1]}, {"a": [1, 2]}) is not None, "subset list length")
    expect(subset_diff({"a": True}, {"a": 1}) is not None, "subset bool vs int")
    expect(subset_diff({"a": 2}, {"a": 2.0}) is None, "subset int vs float")
    expect(subset_diff({"a": 1}, {}) == ".a: missing", "subset missing")
    try:
        expect(False, "x")
        raise SystemExit("expect() did not raise")
    except GateError:
        pass
    self_test_restart_verdict(fx)
    print(json.dumps({"self_test": "ok", "crds": 28, "objects": len(fx.expected),
                      "identities": len(imported(fx)), "writes": len(fx.events),
                      "optimize": sys.flags.optimize}))
    return 0


def self_test_restart_verdict(fx: Fixture) -> None:
    """The restart gate fails on any unrelated loss or any reappearance."""
    pre = expected_idents(fx)
    crd_res = fixture.CRD_RESOURCE
    # Every imported object is covered: the 28 CRD definitions and all of fx.expected.
    total = sum(len(ids) for ids in pre.values())
    expect(total == fixture.CRD_COUNT + len(fx.expected) == len(imported(fx)), f"identity set covers {total} objects")
    expect(pre.get(crd_res) == {("", c.name, fixture.crd_object(c)["metadata"]["uid"]) for c in fx.crds},
           "identity set holds every CRD definition with its source uid")
    expect(set(imported_names(fx)[crd_res]) == {("", c.name) for c in fx.crds}, "live CRD listing covers every imported CRD")
    c = next(c for c in fx.crds if c.namespaced and (c.name, "team-a", f"{c.kind.lower()}-1") in fx.expected
             and "ownerReferences" in fx.expected[(c.name, "team-a", f"{c.kind.lower()}-1")].obj["metadata"])
    owner = next(i for i in pre[c.name] if i[1] == f"{c.kind.lower()}-0")
    dep = next(i for i in pre[c.name] if i[1] == f"{c.kind.lower()}-1")
    removed: Idents = {c.name: {owner, dep}}
    good = after_removal(pre, removed)
    expect(restart_verdict(pre, removed, good) is None, "exact survivors must pass")
    expect(len(good[c.name]) == len(pre[c.name]) - 2, "two removed")

    def variant(res: str, change: Any) -> Idents:
        v = {r: set(ids) for r, ids in good.items()}
        change(v[res])
        return v

    # Losing ANY unrelated object fails (the old `want - 2` count rule let two go).
    other_crd = next(r for r in pre if r != c.name and r.endswith("import.rk.test") and pre[r])
    for res in (c.name, other_crd, "configmaps", "secrets", "namespaces", crd_res):
        victim = sorted(good[res])[0]
        d = restart_verdict(pre, removed, variant(res, lambda ids, v=victim: ids.discard(v)))
        expect(d is not None and "missing" in d, f"unrelated loss in {res} passed: {d}")
    two_lost = variant(other_crd, lambda ids: [ids.discard(i) for i in sorted(ids)[:2]])
    expect(len(two_lost[other_crd]) == len(pre[other_crd]) - 2, "two unrelated lost")
    expect(restart_verdict(pre, removed, two_lost) is not None, "two unrelated losses passed")
    # The deleted owner / dependent reappearing fails, also under a new uid.
    for back in (owner, dep, (owner[0], owner[1], "new-uid")):
        d = restart_verdict(pre, removed, variant(c.name, lambda ids, b=back: ids.add(b)))
        expect(d is not None and "unexpected" in d, f"reappearance of {back} passed: {d}")
    # A survivor whose uid changed (recreated) fails.
    victim = sorted(good["configmaps"])[0]
    swapped = variant("configmaps", lambda ids: (ids.discard(victim), ids.add((victim[0], victim[1], "other"))))
    expect(restart_verdict(pre, removed, swapped) is not None, "uid change passed")
    # A CRD definition whose uid changed (recreated) fails, alongside the GC removal.
    crd = next(i for i in sorted(good[crd_res]) if i[1] == c.name)
    recreated = variant(crd_res, lambda ids: (ids.discard(crd), ids.add((crd[0], crd[1], "recreated-uid"))))
    d = restart_verdict(pre, removed, recreated)
    expect(d is not None and d.startswith(crd_res) and "recreated-uid" in d, f"CRD definition uid change passed: {d}")
    for other in sorted(good[crd_res]):
        d = restart_verdict(pre, removed, variant(crd_res, lambda ids, o=other: (ids.discard(o), ids.add((o[0], o[1], "new")))))
        expect(d is not None and d.startswith(crd_res), f"uid change of CRD {other[1]} passed: {d}")
    # A deleted (missing) CRD definition fails, and so does losing them all.
    d = restart_verdict(pre, removed, variant(crd_res, lambda ids: ids.discard(crd)))
    expect(d is not None and d.startswith(crd_res) and "missing" in d, f"deleted CRD definition passed: {d}")
    no_crds = {r: set(ids) for r, ids in good.items() if r != crd_res}
    expect(restart_verdict(pre, removed, no_crds) is not None, "missing CRD definitions passed")
    # A removed identity that was never recorded is refused.
    expect(restart_verdict(pre, {c.name: {("team-a", "ghost", "u")}}, good) is not None, "unrecorded removal passed")
    # Listing filters: an imported CRD's resource keeps every object; a built-in only the imported ones.
    items = [{"metadata": {"namespace": "team-a", "name": "settings-0", "uid": "u0"}},
             {"metadata": {"namespace": "team-a", "name": "kube-root-ca.crt", "uid": "u1"}}]
    expect(idents_of(items, None) == {("team-a", "settings-0", "u0"), ("team-a", "kube-root-ca.crt", "u1")}, "CRD listing")
    expect(idents_of(items, {("team-a", "settings-0")}) == {("team-a", "settings-0", "u0")}, "built-in listing")
    cluster = [{"metadata": {"name": "n1", "uid": "u2"}}]
    expect(idents_of(cluster, None) == {("", "n1", "u2")}, "cluster-scoped listing")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--self-test", action="store_true", help="check the fixture generator and helpers (no binaries)")
    ap.add_argument("--bin-dir", help="directory with release `rustkube` and `rustkube-server-single`")
    ap.add_argument("--rustkube", help="path to the release `rustkube` binary")
    ap.add_argument("--server", help="path to the release `rustkube-server-single` binary")
    ap.add_argument("--kubectl", help="kubectl v1.37.3 binary (default: the pinned skew-harness cache)")
    ap.add_argument("--cache-dir", help="pinned binary cache directory")
    ap.add_argument("--work-dir", help="parent of the run's temporary directory")
    ap.add_argument("--allow-volatile", action="store_true", help="tmpfs work dir (auto-detected)")
    ap.add_argument("--startup-timeout", type=float, default=120.0)
    ap.add_argument("--keep", action="store_true", help="keep the work dir")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        return run_gate(args)
    except (GateError, fixture.FixtureError) as e:
        log(f"FAIL {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
