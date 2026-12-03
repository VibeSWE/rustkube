"""Command-line entry point: install | list | run | diff | control-plane."""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import controlplane, install
from .diffing import diff_dirs
from .engine import PROFILES, Ctx, cleanup_bg, run_step
from .groups import GROUPS, Group
from .kube import KubeClient
from .normalize import Normalizer

HARNESS = "kubectl-skew-harness/1"
LABEL = "skew.rustkube.dev/harness"
PROTECTED_NS = {"default", "kube-system", "kube-public", "kube-node-lease"}


# ---- helpers ----------------------------------------------------------------

def _kubectl(kubectl: Path, kubeconfig: Path, *args: str, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run([str(kubectl), f"--kubeconfig={kubeconfig}", *args], input=stdin, capture_output=True, text=True, timeout=timeout)


def _is_local(server: str) -> bool:
    host = urlsplit(server).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _ns_name(prefix: str, group: Group, slot: str) -> str:
    name = f"{prefix}-{group.short}-{slot.replace('.', '')}"
    if len(name) > 63:
        raise SystemExit(f"namespace {name!r} too long; use a shorter --namespace prefix")
    return name


def _prepare_namespace(kubectl: Path, kc: Path, ns: str, features: frozenset) -> None:
    got = _kubectl(kubectl, kc, "get", "namespace", ns, "-o", "json")
    if got.returncode == 0:
        labels = json.loads(got.stdout).get("metadata", {}).get("labels") or {}
        if labels.get(LABEL) != "true":
            raise SystemExit(f"namespace {ns} exists and was not created by this harness; refusing to touch it")
        _kubectl(kubectl, kc, "delete", "namespace", ns, "--wait=false")
        deadline = time.monotonic() + (180 if "controllers" in features else 0)
        while time.monotonic() < deadline:
            if _kubectl(kubectl, kc, "get", "namespace", ns).returncode != 0:
                break
            time.sleep(1)
        else:
            if _kubectl(kubectl, kc, "get", "namespace", ns).returncode == 0:
                raise SystemExit(f"namespace {ns} is still terminating (no namespace controller?); pick another --namespace prefix")
    manifest = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": {LABEL: "true"}}}
    p = _kubectl(kubectl, kc, "create", "-f", "-", stdin=json.dumps(manifest))
    if p.returncode != 0:
        raise SystemExit(f"cannot create namespace {ns}: {p.stderr.strip()}")
    # Pods need the default ServiceAccount; the SA controller creates it, a bare API server does not.
    deadline = time.monotonic() + (30 if "controllers" in features else 0)
    while _kubectl(kubectl, kc, "-n", ns, "get", "serviceaccount", "default").returncode != 0:
        if time.monotonic() >= deadline:
            _kubectl(kubectl, kc, "-n", ns, "create", "serviceaccount", "default")
            break
        time.sleep(0.5)


def _server_facts(kubectl: Path, kc: Path) -> dict:
    facts: dict = {}
    v = _kubectl(kubectl, kc, "version", "-o", "json")
    if v.returncode == 0:
        sv = json.loads(v.stdout).get("serverVersion", {})
        facts["serverVersion"] = sv.get("gitVersion")
    nodes = _kubectl(kubectl, kc, "get", "nodes", "-o", "json")
    facts["nodes"] = []
    if nodes.returncode == 0:
        for n in json.loads(nodes.stdout).get("items", []):
            facts["nodes"].append({"name": n["metadata"]["name"], "addresses": [a["address"] for a in n.get("status", {}).get("addresses", [])]})
    return facts


# ---- run ------------------------------------------------------------------------

def run_group(group: Group, slot: str, args, bins: dict, kc: Path, client: KubeClient, facts: dict, versions: dict, out_dir: Path) -> dict:
    features = PROFILES[args.profile]
    if group.client == "helm":
        tool, version, minor = "helm", versions["helm"][slot]["version"], int(args.helm_kubectl.split(".")[1])
        kubectl_slot = args.helm_kubectl
    else:
        tool, version, minor = "kubectl", versions["kubectl"][slot]["version"], int(slot.split(".")[1])
        kubectl_slot = slot
    ns = _ns_name(args.namespace, group, slot)
    crdgroup = f"{group.short}{slot.replace('.', '')}.{args.namespace}.skew.rustkube.dev"
    work = Path(tempfile.mkdtemp(prefix=f"{group.short}-{slot}-", dir=args.workdir))
    norm = Normalizer([(crdgroup, "<crdgroup>"), (ns, "<ns>"), (client.server, "<server>"), (str(work), "<work>"), (str(kc), "<kubeconfig>")]
                      + [(n["name"], f"<node:{i + 1}>") for i, n in enumerate(facts.get("nodes", []))])
    ctx = Ctx(group=group.name, tool=tool, slot=slot, version=version, minor=minor, features=features, ns=ns, work=work,
              kubeconfig=kc, bins={"kubectl": bins[f"kubectl@{kubectl_slot}"], "helm": bins.get(f"helm@{slot}") if tool == "helm" else None,
                                   "kustomize": bins["kustomize@5"]},
              norm=norm, client=client, images=args.images, verbose=args.verbose)
    ctx.vars.update({"ns": ns, "work": str(work), "kver": kubectl_slot, "crdgroup": crdgroup, "server": client.server,
                     **{f"img_{k}": v for k, v in args.images.items()}})
    t0 = time.monotonic()
    _prepare_namespace(bins[f"kubectl@{kubectl_slot}"], kc, ns, features)
    records = []
    try:
        for step in group.build():
            step.requires = step.requires | group.requires
            rec = run_step(step, ctx)
            records.append(rec)
            if args.verbose or rec["status"] == "fail":
                mark = {"pass": "ok  ", "fail": "FAIL", "skip": "skip"}[rec["status"]]
                print(f"    [{mark}] {group.name}/{tool}-{slot} {rec['id']}", file=sys.stderr)
                if rec["status"] == "fail":
                    for c in rec.get("checks", []):
                        if not c["ok"]:
                            print(f"           - {c['check']} {c.get('detail', '')}", file=sys.stderr)
                    if rec.get("stderr"):
                        print("           stderr: " + str(rec["stderr"]).strip()[:400].replace("\n", "\n                   "), file=sys.stderr)
            if args.fail_fast and rec["status"] == "fail":
                break
    finally:
        cleanup_bg(ctx)
        if group.uses_crd:
            _kubectl(ctx.bins["kubectl"], kc, "delete", "crd", f"skewwidgets.{crdgroup}", "--ignore-not-found", "--wait=false")
        if not args.keep_namespaces:
            _kubectl(ctx.bins["kubectl"], kc, "delete", "namespace", ns, "--wait=false", "--ignore-not-found")
        if not args.keep_workdir:
            shutil.rmtree(work, ignore_errors=True)
    counts = {s: sum(1 for r in records if r["status"] == s) for s in ("pass", "fail", "skip")}
    status = "FAIL" if counts["fail"] else ("SKIP" if counts["pass"] == 0 else "PASS")
    client_id = f"{tool}-{slot}"
    transcript = {
        "harness": HARNESS, "group": group.name, "graph_node": group.node, "client": {"tool": tool, "slot": slot, "version": version},
        "kubectl_for_aux": versions["kubectl"][kubectl_slot]["version"], "profile": args.profile, "features": sorted(features),
        "namespace": "<ns>", "status": status, "counts": counts, "steps": records,
    }
    (out_dir / group.name).mkdir(parents=True, exist_ok=True)
    (out_dir / group.name / f"{client_id}.json").write_text(json.dumps(transcript, indent=1, sort_keys=False) + "\n")
    return {"group": group.name, "graph_node": group.node, "client": client_id, "version": version, "status": status,
            **counts, "seconds": round(time.monotonic() - t0, 1)}


def cmd_run(args) -> int:
    versions = install.load_versions()
    kc = Path(args.kubeconfig).resolve()
    if args.all:
        names = list(GROUPS)
    elif args.group:
        names = [g for spec in args.group for g in spec.split(",")]
    else:
        raise SystemExit("select groups with --group NAME[,NAME] or --all")
    unknown = [n for n in names if n not in GROUPS]
    if unknown:
        raise SystemExit(f"unknown group(s) {unknown}; known: {', '.join(GROUPS)}")
    if args.namespace in PROTECTED_NS or args.namespace.startswith("kube-"):
        raise SystemExit(f"--namespace {args.namespace!r} is a system namespace; use a scratch prefix")
    kubectl_slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    helm_slots = args.helm.split(",") if args.helm else list(versions["helm"])
    args.images = {**{k: v for k, v in versions["images"].items() if k != "comment"}, **dict(i.split("=", 1) for i in args.image)}
    cache = Path(args.cache_dir)
    bins = {f"kubectl@{s}": install.resolve(cache, "kubectl", s) for s in set(kubectl_slots) | {args.helm_kubectl}}
    bins["kustomize@5"] = install.resolve(cache, "kustomize", "5")
    if "helm" in names:
        bins.update({f"helm@{s}": install.resolve(cache, "helm", s) for s in helm_slots})
    aux = bins[f"kubectl@{args.helm_kubectl}"]
    args.workdir = Path(args.workdir or tempfile.mkdtemp(prefix="skew-harness-"))
    args.workdir.mkdir(parents=True, exist_ok=True)
    client = KubeClient(aux, kc, args.workdir)
    if not _is_local(client.server) and args.confirm_context != client.context:
        raise SystemExit(f"server {client.server} is not loopback; re-run with --confirm-context {client.context!r} "
                         f"once you have go-ahead to create '{args.namespace}-*' namespaces there")
    facts = _server_facts(aux, kc)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    print(f"kubectl-skew-harness: server={client.server} ({facts.get('serverVersion')}) profile={args.profile} "
          f"namespaces={args.namespace}-* groups={','.join(names)}", file=sys.stderr)
    results = []
    for name in names:
        g = GROUPS[name]
        for slot in (helm_slots if g.client == "helm" else kubectl_slots):
            print(f"  running {name} with {g.client}-{slot} ...", file=sys.stderr)
            results.append(run_group(g, slot, args, bins, kc, client, facts, versions, out_dir))
    diffs = {}
    if args.expected:
        diffs = diff_dirs(Path(args.expected), out_dir, names)
        for r in results:
            r["golden_diffs"] = len(diffs.get(f"{r['group']}/{r['client']}", ["(no golden)"]))
    summary = {
        "harness": HARNESS, "started": started, "profile": args.profile, "server": {"version": facts.get("serverVersion"), "context": client.context},
        "clients": {"kubectl": {s: versions["kubectl"][s]["version"] for s in kubectl_slots}, "helm": {s: versions["helm"][s]["version"] for s in helm_slots}},
        "results": results,
        "overall": "FAIL" if any(r["status"] == "FAIL" for r in results) or any(r.get("golden_diffs") for r in results) else "PASS",
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    if diffs:
        (out_dir / "golden-diff.json").write_text(json.dumps(diffs, indent=1) + "\n")
    print(render_table(summary))
    if args.json:
        print(json.dumps(summary, indent=2))
    return 0 if summary["overall"] == "PASS" else 1


def render_table(summary: dict) -> str:
    rows = [("GROUP", "CLIENT", "VERSION", "PASS", "FAIL", "SKIP", "SECS", "GOLDEN", "STATUS")]
    for r in summary["results"]:
        golden = "-" if "golden_diffs" not in r else ("same" if r["golden_diffs"] == 0 else f"{r['golden_diffs']} diff")
        rows.append((r["group"], r["client"], r["version"], str(r["pass"]), str(r["fail"]), str(r["skip"]), str(r["seconds"]), golden, r["status"]))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in rows]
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


def cmd_diff(args) -> int:
    diffs = diff_dirs(Path(args.expected), Path(args.actual), args.group or None)
    bad = 0
    for key, lines in diffs.items():
        print(f"{key}: {'same' if not lines else str(len(lines)) + ' difference(s)'}")
        for ln in lines[: args.max_lines]:
            print("   " + ln)
        bad += bool(lines)
    return 1 if bad else 0


def cmd_control_plane(args) -> int:
    d = Path(args.dir)
    d.mkdir(parents=True, exist_ok=True)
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
    p.add_argument("--confirm-context", help="required when the API server is not on loopback")
    p.add_argument("--workdir", help="scratch dir for manifests/editor files (default: temp)")
    p.add_argument("--keep-namespaces", action="store_true")
    p.add_argument("--keep-workdir", action="store_true")
    p.add_argument("--fail-fast", action="store_true")
    p.add_argument("--json", action="store_true", help="also print summary.json to stdout")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("diff", help="diff two transcript directories (expected vs actual)")
    p.add_argument("expected")
    p.add_argument("actual")
    p.add_argument("--group", action="append")
    p.add_argument("--max-lines", type=int, default=40)
    p.set_defaults(fn=cmd_diff)

    p = sub.add_parser("control-plane", help="ephemeral upstream control (sandbox only)")
    p.add_argument("action", choices=["up", "k3s-up", "down"])
    p.add_argument("--dir", required=True)
    p.add_argument("--no-controllers", action="store_true", help="API server + etcd only (profile 'apiserver')")
    p.set_defaults(fn=cmd_control_plane)

    args = ap.parse_args(argv)
    return args.fn(args)
