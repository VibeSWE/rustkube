"""Command-line entry point: install | list | run | diff | control-plane."""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import controlplane, install
from .diffing import DiffError, diff_dirs, known_client_ids
from .engine import PROFILES, Ctx, cleanup_bg, run_step
from .groups import GROUPS, Group
from .kube import KubeClient
from .normalize import Normalizer
from .util import atomic_write_text, kill_children

HARNESS = "kubectl-skew-harness/1"
LABEL = "skew.rustkube.dev/harness"
RUN_ID_LABEL = "skew.rustkube.dev/run-id"
PROTECTED_NS = {"default", "kube-system", "kube-public", "kube-node-lease"}
EXIT_SKIP = 3


# ---- signals ------------------------------------------------------------------------

class Interrupted(BaseException):
    """Raised in the main thread by SIGTERM / SIGINT (BaseException so that no
    step-level ``except Exception`` swallows it)."""

    def __init__(self, signum: int):
        super().__init__(signal.Signals(signum).name)
        self.signum = signum

    @property
    def exit_code(self) -> int:
        return 128 + self.signum  # 143 for SIGTERM, 130 for SIGINT


class SignalGuard:
    """SIGTERM/SIGINT -> ``Interrupted`` once. Inside ``deferred()`` (cleanup) the
    signal is held back and raised when the block ends, so cleanup of
    run-owned objects is never cut short; further signals are ignored."""

    SIGNALS = (signal.SIGTERM, signal.SIGINT)

    def __init__(self) -> None:
        self.received: int | None = None
        self._depth = 0
        self._raised = False
        self._old: dict = {}

    def _handler(self, signum, frame):
        if self.received is None:
            self.received = signum
        if self._raised or self._depth:
            print(f"kubectl-skew-harness: {signal.Signals(signum).name} received, cleaning up ...", file=sys.stderr)
            return
        self._raised = True
        raise Interrupted(signum)

    def __enter__(self) -> SignalGuard:
        for s in self.SIGNALS:
            self._old[s] = signal.signal(s, self._handler)
        return self

    def __exit__(self, *exc) -> None:
        for s, h in self._old.items():
            signal.signal(s, h)

    @contextmanager
    def deferred(self):
        self._depth += 1
        try:
            yield
        finally:
            self._depth -= 1
            if not self._depth and self.received is not None and not self._raised:
                self._raised = True
                raise Interrupted(self.received)


# ---- run ownership ---------------------------------------------------------------------

class RunOwner:
    """Cluster objects created by *this* run. Cleanup deletes nothing else: every
    delete carries a UID precondition and namespaces must also carry this run's
    ``skew.rustkube.dev/run-id`` label."""

    def __init__(self, client, run_id: str | None = None):
        self.client = client
        self.run_id = run_id or uuid.uuid4().hex
        self.namespaces: dict[str, str] = {}  # name -> uid
        self.crds: dict[str, str] = {}  # name -> uid
        self.errors: list[str] = []

    @staticmethod
    def _delete_options(uid: str) -> bytes:
        return json.dumps({"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background",
                           "preconditions": {"uid": uid}}).encode()

    def _status(self, r) -> int:
        return (r.data or {}).get("status", 0)

    def create_namespace(self, ns: str) -> tuple[int, dict]:
        body = {"apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": ns, "labels": {LABEL: "true", RUN_ID_LABEL: self.run_id}}}
        r = self.client.request("POST", "/api/v1/namespaces", body=json.dumps(body).encode())
        st = self._status(r)
        obj = (r.data or {}).get("body") or {}
        if st == 201 and isinstance(obj, dict):
            self.namespaces[ns] = obj["metadata"]["uid"]
        return st, obj

    def get_namespace(self, ns: str) -> tuple[int, dict]:
        r = self.client.request("GET", f"/api/v1/namespaces/{quote(ns)}")
        body = (r.data or {}).get("body")
        return self._status(r), body if isinstance(body, dict) else {}

    def _get_crd(self, name: str) -> tuple[int, dict]:
        r = self.client.request("GET", f"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{quote(name)}")
        body = (r.data or {}).get("body")
        return self._status(r), body if isinstance(body, dict) else {}

    def adopt_crd(self, name: str, uid: str | None) -> list[str]:
        """Register a CRD by the uid its create returned. Without one (create
        interrupted / output lost) it is adopted only if it carries this run's
        run-id label, with the uid read back from the server. A failed lookup
        (anything but 200 / 404) is a cleanup error, never "nothing to do"."""
        if uid:
            self.crds[name] = uid
            return []
        st, body = self._get_crd(name)
        if st == 404:
            return []
        if st != 200:
            return [f"crd {name}: ownership lookup returned HTTP {st}; cannot tell whether this run created it"]
        meta = body.get("metadata") or {}
        if (meta.get("labels") or {}).get(RUN_ID_LABEL) == self.run_id and meta.get("uid"):
            self.crds[name] = meta["uid"]
        return []

    def adopt_namespace(self, ns: str) -> list[str]:
        """A namespace whose create response was lost (interrupt) is ours only if
        it carries this run's run-id label. A failed lookup is a cleanup error."""
        if ns in self.namespaces:
            return []
        st, obj = self.get_namespace(ns)
        if st == 404:
            return []
        if st != 200:
            return [f"namespace {ns}: ownership lookup returned HTTP {st}; cannot tell whether this run created it"]
        meta = obj.get("metadata") or {}
        if (meta.get("labels") or {}).get(RUN_ID_LABEL) == self.run_id and meta.get("uid"):
            self.namespaces[ns] = meta["uid"]
        return []

    def delete_crd(self, name: str) -> list[str]:
        """Delete a CRD this run created. Even with the uid recorded at create
        time the live object must still carry this run's run-id label (and that
        uid) before the uid-preconditioned DELETE is sent."""
        uid = self.crds.pop(name, None)
        if uid is None:
            return []  # not created by this run: never touched
        st, body = self._get_crd(name)
        if st == 404:
            return []
        if st != 200:
            return [f"crd {name}: get returned HTTP {st}"]
        meta = body.get("metadata") or {}
        if meta.get("uid") != uid or (meta.get("labels") or {}).get(RUN_ID_LABEL) != self.run_id:
            return [f"crd {name}: uid/run-id label no longer match this run; left alone"]
        r = self.client.request("DELETE", f"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{quote(name)}", body=self._delete_options(uid))
        st = self._status(r)
        if st in (200, 202, 404):
            return []
        if st == 409:
            return [f"crd {name}: uid precondition failed (no longer the object this run created); left alone"]
        return [f"crd {name}: delete returned HTTP {st}: {_msg(r)}"]

    def delete_namespace(self, ns: str) -> list[str]:
        uid = self.namespaces.pop(ns, None)
        if uid is None:
            return []
        st, obj = self.get_namespace(ns)
        if st == 404:
            return []
        if st != 200:
            return [f"namespace {ns}: get returned HTTP {st}"]
        meta = obj.get("metadata") or {}
        if meta.get("uid") != uid or (meta.get("labels") or {}).get(RUN_ID_LABEL) != self.run_id:
            return [f"namespace {ns}: uid/run-id label no longer match this run; left alone"]
        r = self.client.request("DELETE", f"/api/v1/namespaces/{quote(ns)}", body=self._delete_options(uid))
        st = self._status(r)
        if st in (200, 202, 404):
            return []
        if st == 409:
            return [f"namespace {ns}: uid precondition failed; left alone"]
        return [f"namespace {ns}: delete returned HTTP {st}: {_msg(r)}"]

    def cleanup_all(self, keep_namespaces: bool = False) -> list[str]:
        errs: list[str] = []
        for name in list(self.crds):
            errs += self._safe(self.delete_crd, name)
        if not keep_namespaces:
            for ns in list(self.namespaces):
                errs += self._safe(self.delete_namespace, ns)
        self.errors += errs
        return errs

    @staticmethod
    def _safe(fn, arg) -> list[str]:
        try:
            return fn(arg)
        except Exception as e:  # noqa: BLE001 - reported, never swallowed silently
            return [f"{arg}: cleanup raised {type(e).__name__}: {e}"]


def _msg(r) -> str:
    body = (r.data or {}).get("body")
    if isinstance(body, dict):
        return str(body.get("message", ""))[:200]
    return str(body)[:200]


# ---- helpers ----------------------------------------------------------------------------

def base_env(home: Path) -> dict:
    """Isolated environment for harness-internal kubectl calls (no inherited
    KUBECONFIG / HTTPS_PROXY / kubectl plugins)."""
    home.mkdir(parents=True, exist_ok=True)
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LANG": "C.UTF-8"}


def _kubectl(kubectl: Path, kubeconfig: Path, *args: str, env: dict, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([str(kubectl), f"--kubeconfig={kubeconfig}", *args], input=stdin, capture_output=True, text=True,
                              timeout=timeout, env=env)
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(e.cmd, 124, "", f"timed out after {timeout}s")


def _is_local(server: str) -> bool:
    host = urlsplit(server).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_target(client, confirm_context: str | None) -> None:
    """Refuse anything that is not plainly this machine unless the operator
    names the context: a non-loopback server, or any proxy-url (a loopback
    address behind a proxy / tunnel can be anywhere)."""
    reasons = []
    if not _is_local(client.server):
        reasons.append(f"server {client.server} is not loopback")
    if getattr(client, "proxy_url", ""):
        reasons.append(f"the kubeconfig routes through proxy-url {client.proxy_url}")
    if reasons and confirm_context != client.context:
        raise SystemExit(f"{' and '.join(reasons)}; re-run with --confirm-context {client.context!r} "
                         f"once you have go-ahead to create scratch namespaces there")


def _ns_name(prefix: str, group: Group, slot: str) -> str:
    name = f"{prefix}-{group.short}-{slot.replace('.', '')}"
    if len(name) > 63:
        raise SystemExit(f"namespace {name!r} too long; use a shorter --namespace prefix")
    return name


class PrepareError(Exception):
    pass


def prepare_namespace(owner: RunOwner, ns: str, features: frozenset, kubectl: Path, kc: Path, env: dict,
                      keep_namespaces: bool = False, reclaim_stale: bool = False) -> None:
    st, obj = owner.get_namespace(ns)
    if st == 200:
        meta = obj.get("metadata") or {}
        labels = meta.get("labels") or {}
        if labels.get(LABEL) != "true":
            raise PrepareError(f"namespace {ns} exists and was not created by this harness; refusing to touch it")
        if keep_namespaces or not reclaim_stale:
            raise PrepareError(f"namespace {ns} already exists (harness run {labels.get(RUN_ID_LABEL, '?')}, possibly still running); "
                               "delete it yourself or pass --reclaim-stale-namespaces (not with --keep-namespaces)")
        # Explicitly reclaiming a stale harness namespace: delete exactly the object we looked at.
        stale = RunOwner(owner.client, labels.get(RUN_ID_LABEL, "?"))
        stale.namespaces[ns] = meta["uid"]
        errs = stale.delete_namespace(ns)
        if errs:
            raise PrepareError("; ".join(errs))
        deadline = time.monotonic() + (180 if "controllers" in features else 0)
        while owner.get_namespace(ns)[0] == 200:
            if time.monotonic() >= deadline:
                raise PrepareError(f"namespace {ns} is still terminating (no namespace controller?); pick another --namespace prefix")
            time.sleep(1)
    elif st != 404:
        raise PrepareError(f"cannot read namespace {ns}: HTTP {st}")
    st, obj = owner.create_namespace(ns)
    if st != 201:
        raise PrepareError(f"cannot create namespace {ns}: HTTP {st} {obj.get('message', '') if isinstance(obj, dict) else obj}")
    # Pods need the default ServiceAccount; the SA controller creates it, a bare API server does not.
    deadline = time.monotonic() + (30 if "controllers" in features else 0)
    while _kubectl(kubectl, kc, "-n", ns, "get", "serviceaccount", "default", env=env).returncode != 0:
        if time.monotonic() >= deadline:
            p = _kubectl(kubectl, kc, "-n", ns, "create", "serviceaccount", "default", env=env)
            if p.returncode != 0 and "AlreadyExists" not in p.stderr:
                raise PrepareError(f"cannot create default ServiceAccount in {ns}: {p.stderr.strip()}")
            break
        time.sleep(0.5)


def _server_facts(kubectl: Path, kc: Path, env: dict) -> dict:
    facts: dict = {}
    v = _kubectl(kubectl, kc, "version", "-o", "json", env=env)
    if v.returncode == 0:
        sv = json.loads(v.stdout).get("serverVersion", {})
        facts["serverVersion"] = sv.get("gitVersion")
    nodes = _kubectl(kubectl, kc, "get", "nodes", "-o", "json", env=env)
    facts["nodes"] = []
    if nodes.returncode == 0:
        for n in json.loads(nodes.stdout).get("items", []):
            facts["nodes"].append({"name": n["metadata"]["name"], "addresses": [a["address"] for a in n.get("status", {}).get("addresses", [])]})
    return facts


# ---- run ------------------------------------------------------------------------

def _print_step(group: Group, tool: str, slot: str, rec: dict, verbose: bool) -> None:
    if not (verbose or rec["status"] == "fail"):
        return
    mark = {"pass": "ok  ", "fail": "FAIL", "skip": "skip"}[rec["status"]]
    print(f"    [{mark}] {group.name}/{tool}-{slot} {rec['id']}", file=sys.stderr)
    if rec["status"] == "fail":
        for c in rec.get("checks", []):
            if not c["ok"]:
                print(f"           - {c['check']} {c.get('detail', '')}", file=sys.stderr)
        if rec.get("stderr"):
            print("           stderr: " + str(rec["stderr"]).strip()[:400].replace("\n", "\n                   "), file=sys.stderr)


def run_group(group: Group, slot: str, args, bins: dict, kc: Path, client, facts: dict, versions: dict, out_dir: Path,
              owner: RunOwner, guard: SignalGuard) -> dict:
    features = PROFILES[args.profile]
    if group.client == "helm":
        tool, version, minor = "helm", versions["helm"][slot]["version"], int(args.helm_kubectl.split(".")[1])
        kubectl_slot = args.helm_kubectl
    else:
        tool, version, minor = "kubectl", versions["kubectl"][slot]["version"], int(slot.split(".")[1])
        kubectl_slot = slot
    ns = _ns_name(args.namespace, group, slot)
    crdgroup = f"{group.short}{slot.replace('.', '')}.{args.namespace}.skew.rustkube.dev"
    crd_name = f"skewwidgets.{crdgroup}"
    work = Path(tempfile.mkdtemp(prefix=f"{group.short}-{slot}-", dir=args.workdir))
    norm = Normalizer([(crdgroup, "<crdgroup>"), (ns, "<ns>"), (client.server, "<server>"), (str(work), "<work>"), (str(kc), "<kubeconfig>")]
                      + [(n["name"], f"<node:{i + 1}>") for i, n in enumerate(facts.get("nodes", []))])
    ctx = Ctx(group=group.name, tool=tool, slot=slot, version=version, minor=minor, features=features, ns=ns, work=work,
              kubeconfig=kc, bins={"kubectl": bins[f"kubectl@{kubectl_slot}"], "helm": bins.get(f"helm@{slot}") if tool == "helm" else None,
                                   "kustomize": bins.get("kustomize@5")},
              norm=norm, client=client, images=args.images, verbose=args.verbose)
    norm.add_replacement(owner.run_id, "<run-id>")
    ctx.vars.update({"ns": ns, "work": str(work), "kver": kubectl_slot, "crdgroup": crdgroup, "server": client.server,
                     "run_id": owner.run_id, **{f"img_{k}": v for k, v in args.images.items()}})
    t0 = time.monotonic()
    records: list[dict] = []
    prep_error = None
    cleanup_errors: list[str] = []
    try:
        try:
            prepare_namespace(owner, ns, features, ctx.bins["kubectl"], kc, ctx.env(),
                              keep_namespaces=args.keep_namespaces, reclaim_stale=args.reclaim_stale_namespaces)
        except PrepareError as e:
            prep_error = str(e)
        if prep_error is None:
            for step in group.build():
                step.requires = step.requires | group.requires
                rec = run_step(step, ctx)
                records.append(rec)
                _print_step(group, tool, slot, rec, args.verbose)
                if args.fail_fast and rec["status"] == "fail":
                    break
    finally:
        with guard.deferred():
            cleanup_bg(ctx)
            kill_children()
            if group.uses_crd:
                cleanup_errors += owner._safe(lambda n: owner.adopt_crd(n, ctx.vars.get("crd_uid")), crd_name)
                cleanup_errors += owner._safe(owner.delete_crd, crd_name)
            cleanup_errors += owner._safe(owner.adopt_namespace, ns)
            if not args.keep_namespaces:
                cleanup_errors += owner._safe(owner.delete_namespace, ns)
            owner.errors += cleanup_errors
            for e in cleanup_errors:
                print(f"    [CLEANUP] {group.name}/{tool}-{slot}: {e}", file=sys.stderr)
            if not args.keep_workdir:
                shutil.rmtree(work, ignore_errors=True)
    if prep_error:
        print(f"    [FAIL] {group.name}/{tool}-{slot}: {prep_error}", file=sys.stderr)
    counts = {s: sum(1 for r in records if r["status"] == s) for s in ("pass", "fail", "skip")}
    if prep_error:
        counts["fail"] += 1
    # The transcript is written only after cleanup ran, so a cleanup failure (a
    # namespace DELETE answering 503, a CRD that no longer looks like ours...)
    # fails the transcript itself and a standalone `run.py diff` sees it too.
    status = "FAIL" if counts["fail"] or cleanup_errors else ("SKIP" if counts["pass"] == 0 else "PASS")
    client_id = f"{tool}-{slot}"
    transcript = {
        "harness": HARNESS, "group": group.name, "graph_node": group.node, "client": {"tool": tool, "slot": slot, "version": version},
        "kubectl_for_aux": versions["kubectl"][kubectl_slot]["version"], "profile": args.profile, "features": sorted(features),
        "namespace": "<ns>", "status": status, "counts": counts, "steps": records,
    }
    if prep_error:
        transcript["error"] = norm.scalar(prep_error)
    if cleanup_errors:
        transcript["cleanup_errors"] = [norm.scalar(e) for e in cleanup_errors]
    atomic_write_text(out_dir / group.name / f"{client_id}.json", json.dumps(transcript, indent=1, sort_keys=False) + "\n")
    out = {"group": group.name, "graph_node": group.node, "client": client_id, "version": version, "status": status,
           **counts, "seconds": round(time.monotonic() - t0, 1)}
    if cleanup_errors:
        out["cleanup_errors"] = cleanup_errors
    return out


def overall_status(results: list[dict], allow_skip: bool = False, interrupted: bool = False, golden_failed: bool = False) -> str:
    """``golden_failed``: the ``--expected`` diff reported a difference that is not
    attributed to any result row (a missing golden counterpart, an unexpected or
    stale transcript in the output dir, a diff error). It always fails the run."""
    if interrupted:
        return "INTERRUPTED"
    if golden_failed:
        return "FAIL"
    if not results:
        return "SKIP"
    if any(r["status"] == "FAIL" or r.get("golden_diffs") or r.get("cleanup_errors") for r in results):
        return "FAIL"
    if any(r["status"] == "SKIP" for r in results) and not allow_skip:
        return "SKIP"
    return "PASS"


def exit_code(overall: str) -> int:
    return {"PASS": 0, "SKIP": EXIT_SKIP}.get(overall, 1)


def execute_plan(plan: list[tuple[Group, str]], args, bins: dict, kc: Path, client, facts: dict, versions: dict, out_dir: Path,
                 owner: RunOwner, guard: SignalGuard) -> tuple[list[dict], Interrupted | None]:
    results: list[dict] = []
    try:
        for g, slot in plan:
            print(f"  running {g.name} with {g.client}-{slot} ...", file=sys.stderr)
            results.append(run_group(g, slot, args, bins, kc, client, facts, versions, out_dir, owner, guard))
    except Interrupted as e:
        with guard.deferred():
            kill_children()
            errs = owner.cleanup_all(keep_namespaces=args.keep_namespaces)
            for err in errs:
                print(f"    [CLEANUP] {err}", file=sys.stderr)
        print(f"kubectl-skew-harness: interrupted by {signal.Signals(e.signum).name}; run-owned objects cleaned up", file=sys.stderr)
        return results, e
    return results, None


def cmd_run(args) -> int:
    versions = install.load_versions()
    kc = Path(args.kubeconfig).resolve()
    if args.all:
        names = list(GROUPS)
    elif args.group:
        names = [g for spec in args.group for g in spec.split(",") if g]
    else:
        raise SystemExit("select groups with --group NAME[,NAME] or --all")
    unknown = [n for n in names if n not in GROUPS]
    if unknown:
        raise SystemExit(f"unknown group(s) {unknown}; known: {', '.join(GROUPS)}")
    if args.namespace in PROTECTED_NS or args.namespace.startswith("kube-"):
        raise SystemExit(f"--namespace {args.namespace!r} is a system namespace; use a scratch prefix")
    kubectl_slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    helm_slots = args.helm.split(",") if args.helm else list(versions["helm"])
    for kind, slots in (("kubectl", kubectl_slots), ("helm", helm_slots)):
        bad = [s for s in slots if s not in versions[kind]]
        if bad:
            raise SystemExit(f"unknown {kind} slot(s) {bad}; pinned: {', '.join(versions[kind])}")
    args.images = {**{k: v for k, v in versions["images"].items() if k != "comment"}, **dict(i.split("=", 1) for i in args.image)}
    cache = Path(args.cache_dir)
    bins = {f"kubectl@{s}": install.resolve(cache, "kubectl", s) for s in set(kubectl_slots) | {args.helm_kubectl}}
    bins["kustomize@5"] = install.resolve(cache, "kustomize", "5")
    if "helm" in names:
        bins.update({f"helm@{s}": install.resolve(cache, "helm", s) for s in helm_slots})
    aux = bins[f"kubectl@{args.helm_kubectl}"]
    args.workdir = Path(args.workdir or tempfile.mkdtemp(prefix="skew-harness-"))
    args.workdir.mkdir(parents=True, exist_ok=True)
    env = base_env(args.workdir / "home")
    client = KubeClient(aux, kc, args.workdir, env=env)
    check_target(client, args.confirm_context)
    facts = _server_facts(aux, kc, env)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    started = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    owner = RunOwner(client)
    print(f"kubectl-skew-harness: server={client.server} ({facts.get('serverVersion')}) profile={args.profile} "
          f"namespaces={args.namespace}-* groups={','.join(names)} run-id={owner.run_id}", file=sys.stderr)
    plan = [(GROUPS[n], slot) for n in names for slot in (helm_slots if GROUPS[n].client == "helm" else kubectl_slots)]
    with SignalGuard() as guard:
        results, interrupted = execute_plan(plan, args, bins, kc, client, facts, versions, out_dir, owner, guard)
        try:
            overall = _finish(args, names, results, interrupted, owner, facts, client, versions, kubectl_slots, helm_slots,
                              started, out_dir, guard)
        except Interrupted as e:  # a signal while writing the summary: it is written, just report the signal
            return e.exit_code
    if interrupted is not None:
        return interrupted.exit_code
    if overall == "SKIP":
        print("kubectl-skew-harness: nothing runnable for the selected profile (all steps skipped); "
              "pass --allow-skip to accept that", file=sys.stderr)
    return exit_code(overall)


def _finish(args, names, results, interrupted, owner, facts, client, versions, kubectl_slots, helm_slots, started, out_dir, guard) -> str:
    with guard.deferred():
        diffs: dict = {}
        unattributed: dict[str, int] = {}
        if args.expected and not interrupted:
            try:
                diffs = diff_dirs(Path(args.expected), out_dir, names, [r["client"] for r in results] or None, known_groups=GROUPS,
                                  known_clients=known_client_ids(versions))
            except DiffError as e:
                diffs = {f"{r['group']}/{r['client']}": [f"diff error: {e}"] for r in results} or {"<diff>": [f"diff error: {e}"]}
            ran = set()
            for r in results:
                key = f"{r['group']}/{r['client']}"
                ran.add(key)
                r["golden_diffs"] = len(diffs.get(key, ["(no golden)"]))
            # Any difference the diff reports fails the run, including transcripts
            # no result row owns (missing golden counterparts, unexpected / stale
            # transcripts in --out): `run --expected` and `run.py diff` must agree.
            unattributed = {k: len(v) for k, v in diffs.items() if v and k not in ran}
        overall = overall_status(results, allow_skip=args.allow_skip, interrupted=interrupted is not None,
                                 golden_failed=bool(unattributed))
        summary = {
            "harness": HARNESS, "run_id": owner.run_id, "started": started, "profile": args.profile,
            "server": {"version": facts.get("serverVersion"), "context": client.context},
            "clients": {"kubectl": {s: versions["kubectl"][s]["version"] for s in kubectl_slots}, "helm": {s: versions["helm"][s]["version"] for s in helm_slots}},
            "results": results,
            "overall": overall,
        }
        if interrupted is not None:
            summary["interrupted_by"] = signal.Signals(interrupted.signum).name
        if unattributed:
            summary["golden_diffs_unattributed"] = unattributed
        if owner.errors:
            summary["cleanup_errors"] = owner.errors
        atomic_write_text(out_dir / "summary.json", json.dumps(summary, indent=2) + "\n")
        if diffs:
            atomic_write_text(out_dir / "golden-diff.json", json.dumps(diffs, indent=1) + "\n")
        print(render_table(summary))
        if args.json:
            print(json.dumps(summary, indent=2))
    return overall


def render_table(summary: dict) -> str:
    rows = [("GROUP", "CLIENT", "VERSION", "PASS", "FAIL", "SKIP", "SECS", "GOLDEN", "STATUS")]
    for r in summary["results"]:
        golden = "-" if "golden_diffs" not in r else ("same" if r["golden_diffs"] == 0 else f"{r['golden_diffs']} diff")
        rows.append((r["group"], r["client"], r["version"], str(r["pass"]), str(r["fail"]), str(r["skip"]), str(r["seconds"]), golden, r["status"]))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in rows]
    for key, n in sorted((summary.get("golden_diffs_unattributed") or {}).items()):
        lines.append(f"golden diff outside this run's results: {key}: {n} difference(s)")
    if summary.get("cleanup_errors"):
        lines.append(f"cleanup errors: {len(summary['cleanup_errors'])}")
    lines.append(f"overall: {summary['overall']}  (profile {summary['profile']}, server {summary['server']['version']})")
    return "\n".join(lines)


# ---- other commands ---------------------------------------------------------------

def cmd_install(args) -> int:
    got = install.install(Path(args.cache_dir), control_plane=args.control_plane, k3s=args.k3s)
    for key, path in got.items():
        print(f"{key:32} {path}")
    return 0


def cmd_list(args) -> int:
    for g in GROUPS.values():
        steps = g.build()
        by = {p: sum(1 for s in steps if (s.requires | g.requires) <= f) for p, f in PROFILES.items()}
        print(f"{g.name:22} -> {g.node:36} steps={len(steps):3}  runnable: apiserver={by['apiserver']:3} "
              f"control-plane={by['control-plane']:3} full-cluster={by['full-cluster']:3}  [{g.client}]")
    return 0


EXIT_DIFF = 1  # transcripts differ (incl. missing / unexpected transcripts, trailing newlines)
EXIT_DIFF_ERROR = 2  # invalid comparison: bad args, missing/empty baseline, unknown group/client


def cmd_diff(args) -> int:
    """Exit 0: identical; 1: differences; 2: the comparison itself is invalid."""
    groups = [g for spec in (args.group or []) for g in spec.split(",") if g]
    clients = [c for spec in (args.client or []) for c in spec.split(",") if c]
    try:
        diffs = diff_dirs(Path(args.expected), Path(args.actual), groups or None, clients or None, known_groups=GROUPS,
                          known_clients=known_client_ids(install.load_versions()))
    except DiffError as e:
        print(f"diff error: {e}", file=sys.stderr)
        return EXIT_DIFF_ERROR
    bad = 0
    total = 0
    for key, lines in diffs.items():
        print(f"{key}: {'same' if not lines else str(len(lines)) + ' difference(s)'}")
        for ln in lines[: args.max_lines]:
            print("   " + ln)
        bad += bool(lines)
        total += len(lines)
    print(f"compared {len(diffs)} transcript(s): {total} difference(s) in {bad} transcript(s)")
    return EXIT_DIFF if bad else 0


def cmd_control_plane(args) -> int:
    d = Path(args.dir)
    if args.action == "up":
        print(controlplane.up(d, Path(args.cache_dir), controllers=not args.no_controllers))
    elif args.action == "k3s-up":
        print(controlplane.k3s_up(d, Path(args.cache_dir)))
    else:
        controlplane.down(d)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="run.py", description="Pinned client-tool compatibility harness for RustKube")
    ap.add_argument("--cache-dir", default=str(install.default_cache_dir()), help="binary cache (default: %(default)s)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("install", help="download + verify pinned kubectl/helm/kustomize (and control-plane) binaries")
    p.add_argument("--control-plane", action="store_true", help="also kube-apiserver, kube-controller-manager, etcd")
    p.add_argument("--k3s", action="store_true", help="also the K3s binary (ephemeral sandbox full-cluster control)")
    p.set_defaults(fn=cmd_install)

    p = sub.add_parser("list", help="list capability groups")
    p.set_defaults(fn=cmd_list)

    p = sub.add_parser("run", help="run capability groups against a cluster")
    p.add_argument("--kubeconfig", required=True)
    p.add_argument("--namespace", required=True, help="scratch namespace prefix; the harness creates <prefix>-<group>-<client> namespaces")
    p.add_argument("--group", action="append", default=[], help="group name (repeatable or comma separated)")
    p.add_argument("--all", action="store_true", help="run every group")
    p.add_argument("--profile", choices=sorted(PROFILES), default="control-plane",
                   help="cluster features: apiserver (API only), control-plane (+controllers), full-cluster (+nodes)")
    p.add_argument("--kubectl", help="comma separated kubectl minors (default: all pinned)")
    p.add_argument("--helm", help="comma separated helm majors (default: all pinned)")
    p.add_argument("--helm-kubectl", default="1.37", help="kubectl used for helm-group assertions")
    p.add_argument("--out", default="skew-results", help="transcripts + summary.json directory")
    p.add_argument("--expected", help="golden transcript dir to diff against (fails on differences)")
    p.add_argument("--image", action="append", default=[], help="override an image, NAME=REF")
    p.add_argument("--confirm-context", help="required when the API server is not on loopback or the kubeconfig sets proxy-url")
    p.add_argument("--workdir", help="scratch dir for manifests/editor files (default: temp)")
    p.add_argument("--keep-namespaces", action="store_true", help="leave this run's namespaces in place (never reclaims existing ones)")
    p.add_argument("--reclaim-stale-namespaces", action="store_true",
                   help="delete a pre-existing harness-labelled namespace of the same name (left by an earlier run) before starting")
    p.add_argument("--keep-workdir", action="store_true")
    p.add_argument("--allow-skip", action="store_true", help="exit 0 even when a selected group had nothing runnable (all steps skipped)")
    p.add_argument("--fail-fast", action="store_true")
    p.add_argument("--json", action="store_true", help="also print summary.json to stdout")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("diff", help="diff two transcript directories (expected vs actual)",
                       description="Exit codes: 0 identical; 1 differences (step/check/rc/payload, trailing newline, missing or "
                                   "unexpected transcript); 2 invalid comparison (bad arguments, missing or empty baseline/actual "
                                   "directory, unknown group or client, nothing to compare).")
    p.add_argument("expected")
    p.add_argument("actual")
    p.add_argument("--group", action="append", help="only these groups (repeatable or comma separated)")
    p.add_argument("--client", action="append", help="only these clients, e.g. kubectl-1.37, helm-4 (repeatable or comma separated)")
    p.add_argument("--max-lines", type=int, default=40)
    p.set_defaults(fn=cmd_diff)

    p = sub.add_parser("control-plane", help="ephemeral upstream control (sandbox only)")
    p.add_argument("action", choices=["up", "k3s-up", "down"])
    p.add_argument("--dir", required=True)
    p.add_argument("--no-controllers", action="store_true", help="API server + etcd only (profile 'apiserver')")
    p.set_defaults(fn=cmd_control_plane)

    args = ap.parse_args(argv)
    return args.fn(args)
