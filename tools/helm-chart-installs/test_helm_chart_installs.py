#!/usr/bin/env python3
"""Phase-1 milestone gate `helm-chart-installs` (docs/build-graph/graph.yaml):
"Helm installs, upgrades, rolls back and uninstalls a multi-pod chart".

UNMODIFIED upstream Helm binaries (one 3.x: client-side 3-way merge; one 4.x:
server-side apply by default; both pinned by version + SHA-256 in
`tools/kubectl-skew-harness/versions.json` and fetched like the kubectl gates
fetch kubectl) drive the repository's own chart `chart/` (two Deployments +
Services, ConfigMap, Secret, ServiceAccount + Role + RoleBinding, no hooks)
against the RELEASE single-node server. Helm only ever gets the flags it would
get against upstream Kubernetes.

Per Helm version, in fresh namespaces, the driver first RECORDS evidence
(every command with exit code, output and wall-clock times; API snapshots)
and then judges it with pure `check_*` functions:

  EC1 release Secrets stored and listed: `sh.helm.release.v1.<name>.v<N>`
      (type `helm.sh/release.v1`) exists, `kubectl get secret -l owner=helm`
      lists it, and `helm list|status|history|get manifest` agree with its
      decoded payload.
  EC2 `--wait` observes readiness: `install --wait` returns only once every
      Deployment is Available (pod Ready times <= helm's return time, the
      wait lasted at least the chart's readiness delay), and an install whose
      readiness is impossible fails with the timeout. With real containers
      the frontend is Ready only while it reaches the backend through its
      Service DNS name, and the fetched payload is read back from the pod.
  EC3 uninstall leaves no orphans: `uninstall --wait` removes every object
      of the release, ReplicaSets and Pods go through garbage collection,
      release Secrets are kept with `--keep-history` and purged without it.

plus upgrade (new ReplicaSet, old one scaled down, ConfigMap changed,
revision 2, out-of-band fields the chart does not own preserved; Helm 3 sends
`Update`, Helm 4 sends `Apply` and gets upstream's conflict for a field owned
by another manager) and rollback (revision 1's content as revision 3).

Modes:
  --node-local     the gate: root on a Linux node, `--spawn-runtime` with real
                   containers, CNI and stock CoreDNS (cluster DNS).
  --ssh-host HOST  stages the binaries and this harness on HOST and runs
                   `--node-local` there through sudo.
  --fake-runtime   unprivileged pre-flight of everything that does not need a
                   real pod network (`rustkube server --fake-runtime`); it
                   reports `PREFLIGHT-PASS`, never `PASS`.

Runtime verdicts never rely on Python `assert` (safe under PYTHONOPTIMIZE=1).
"""

from __future__ import annotations

import argparse
import base64
import calendar
import gzip
import hashlib
import http.client
import importlib.util
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
from typing import Any, Callable

HERE = pathlib.Path(__file__).resolve().parent
TOOLS = HERE.parent
CHART_DIR = HERE / "chart"
COREDNS_GATE = TOOLS / "coredns-stock" / "test_coredns_stock.py"
SKEW_INSTALL = TOOLS / "kubectl-skew-harness" / "skewharness" / "install.py"
SKEW_VERSIONS = TOOLS / "kubectl-skew-harness" / "versions.json"

GATE = "helm-chart-installs"
HELM_SLOTS = ("3", "4")
KUBECTL_SLOT = "1.37"
RELEASE = "demo"
WAIT_RELEASE = "demo-wait"
CHART_NAME = "rk-two-tier"
FIELD_MANAGER_OOB = "oob-editor"
OOB_ANNOTATION = "example.com/out-of-band"
OOB_VALUE = "kept"
OOB_CM_KEY = "out-of-band"
OOB_HISTORY_LIMIT = 7
RELEASE_SECRET_TYPE = "helm.sh/release.v1"
IMAGE_REPOS = ("registry.k8s.io/e2e-test-images/busybox",)
TIMEOUT_TEXT = "context deadline exceeded"
# Upstream apiserver SSA conflict text (k8s.io/apiserver fieldmanager conflict error).
CONFLICT_TEXT = f'Apply failed with 1 conflict: conflict with "{FIELD_MANAGER_OOB}" using v1: .data.message'
MODE_REAL = "real"
MODE_FAKE = "fake-runtime"
RUN_DIR_PREFIX = "rk-helm-run-"
NODE_NAME = "rk-helm-node"
INSTALL_TIMEOUT_S = 180
# Real mode: pods get source NAT for off-node traffic (see `Cluster` bring-up).
POD_EGRESS_MASQUERADE = True
# Bytes of `kubectl get events` kept in the report when `helm install --wait` fails.
EVENTS_TAIL_BYTES = 6000
WAIT_FAIL_TIMEOUT_S = 20
SETTLE_TIMEOUT_S = 90.0
REMOTE_CACHE_DIR = "/var/cache/rustkube-helm-chart-installs"

# Namespaced resources the chart creates, directly or through controllers.
RESOURCES: dict[str, str] = {
    "deployments": "/apis/apps/v1/namespaces/{ns}/deployments",
    "replicasets": "/apis/apps/v1/namespaces/{ns}/replicasets",
    "pods": "/api/v1/namespaces/{ns}/pods",
    "services": "/api/v1/namespaces/{ns}/services",
    "endpoints": "/api/v1/namespaces/{ns}/endpoints",
    "endpointslices": "/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices",
    "configmaps": "/api/v1/namespaces/{ns}/configmaps",
    "secrets": "/api/v1/namespaces/{ns}/secrets",
    "serviceaccounts": "/api/v1/namespaces/{ns}/serviceaccounts",
    "roles": "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles",
    "rolebindings": "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings",
}
# Objects every namespace holds without any chart (never "leftovers").
NAMESPACE_DEFAULTS = {("configmaps", "kube-root-ca.crt"), ("serviceaccounts", "default")}


def load_module(name: str, path: pathlib.Path) -> Any:
    """Import a sibling gate's module from its file (no `sys.path` changes,
    so equally named `test_unit.py` files never shadow each other)."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


# Shared bring-up helpers of the CoreDNS gate (server start, CNI, CoreDNS
# manifests, mTLS API client) and the pinned-binary installer of the kubectl gates.
cds = load_module("rk_gate_coredns_stock", COREDNS_GATE)
pins = load_module("rk_gate_skew_install", SKEW_INSTALL)

VerificationError = cds.VerificationError


def check(condition: bool, message: str) -> None:
    """Runtime check replacement for `assert` (PYTHONOPTIMIZE=1 safe)."""
    if not condition:
        raise VerificationError(message)


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [{GATE}] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# Chart inputs (values.yaml is plain nested `key: value` YAML)
# ---------------------------------------------------------------------------


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the subset of YAML `chart/values.yaml` uses: nested maps by
    2-space indentation with scalar leaves (`{}` is an empty map). Anything
    else (lists, block scalars, tabs) is rejected instead of guessed."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]
    for lineno, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw:
            raise VerificationError(f"values.yaml:{lineno}: tab character")
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        m = re.match(r"^([A-Za-z0-9_.\-/]+):(?:\s+(.*))?$", line.strip())
        if m is None or line.strip().startswith("- "):
            raise VerificationError(f"values.yaml:{lineno}: unsupported syntax {raw!r}")
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if not stack:
            raise VerificationError(f"values.yaml:{lineno}: bad indentation")
        key, val = m.group(1), (m.group(2) or "").strip()
        if val.startswith("#"):
            val = ""
        elif val.startswith(('"', "'")):
            quoted = re.fullmatch(rf"({val[0]}[^{val[0]}\\]*{val[0]})(\s+#.*)?", val)
            if quoted is None:
                raise VerificationError(f"values.yaml:{lineno}: unsupported quoted value {val!r}")
            val = quoted.group(1)
        else:
            val = re.sub(r"\s+#.*$", "", val)
        parent = stack[-1][1]
        if val == "":
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        elif val == "{}":
            parent[key] = {}
        elif val in (">", "|", ">-", "|-") or val.startswith(("[", "{", "&", "*")):
            raise VerificationError(f"values.yaml:{lineno}: unsupported value {val!r}")
        elif len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            parent[key] = val[1:-1]
        elif val in ("true", "false"):
            parent[key] = val == "true"
        elif re.fullmatch(r"-?\d+", val):
            parent[key] = int(val)
        else:
            parent[key] = val
    return root


def validate_pinned_image(image: str) -> tuple[str, str]:
    """`repo[:tag]@sha256:<64 hex>` of an allow-listed public repository."""
    if not isinstance(image, str) or "@sha256:" not in image:
        raise VerificationError(f"chart image must be digest-pinned with '@sha256:<64-hex>' (got {image!r})")
    repo_tag, digest_hex = image.rsplit("@sha256:", 1)
    if len(digest_hex) != 64 or not all(c in "0123456789abcdef" for c in digest_hex):
        raise VerificationError(f"chart image has an invalid sha256 digest {digest_hex!r}")
    last = repo_tag.rsplit("/", 1)[-1]
    repo = repo_tag.rsplit(":", 1)[0] if ":" in last else repo_tag
    if repo not in IMAGE_REPOS:
        raise VerificationError(f"chart image repository {repo!r} is not one of {IMAGE_REPOS}")
    return repo_tag, f"sha256:{digest_hex}"


def chart_inputs(chart_dir: pathlib.Path = CHART_DIR) -> dict[str, Any]:
    """Facts of the chart the checks depend on, read from the chart itself."""
    values = parse_simple_yaml((chart_dir / "values.yaml").read_text(encoding="utf-8"))
    meta = parse_simple_yaml(
        "\n".join(
            ln
            for ln in (chart_dir / "Chart.yaml").read_text(encoding="utf-8").splitlines()
            if re.match(r"^(name|version|appVersion|apiVersion|type):", ln)
        )
    )
    validate_pinned_image(values.get("image", ""))
    templates = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted((chart_dir / "templates").iterdir()) if p.is_file()
    )
    check("helm.sh/hook" not in templates, "the chart must not contain hooks (Phase-1 rule)")
    check(re.search(r"^kind:\s*(Job|CronJob)\b", templates, re.M) is None, "the chart must not contain Jobs")
    startup = values["backend"]["startupDelaySeconds"]
    initial = values["probe"]["initialDelaySeconds"]
    check(isinstance(startup, int) and startup >= 3, "backend.startupDelaySeconds must be a measurable delay (>= 3)")
    check(isinstance(initial, int) and initial >= 2, "probe.initialDelaySeconds must be a measurable delay (>= 2)")
    return {
        "name": meta["name"],
        "version": str(meta["version"]),
        "image": values["image"],
        "message": values["message"],
        "startup_delay_s": startup,
        "probe_initial_delay_s": initial,
        "replicas": dict(values["replicas"]),
        "frontend_port": values["frontend"]["port"],
    }


def min_wait_seconds(chart: dict[str, Any], mode: str) -> int:
    """Lower bound of a truthful `install --wait`: with real containers the
    backend only listens after its start-up delay; the fake runtime answers
    exec probes at once, so there only the probe's initial delay binds."""
    return int(chart["startup_delay_s"] if mode == MODE_REAL else chart["probe_initial_delay_s"])


# ---------------------------------------------------------------------------
# Evidence helpers (pure)
# ---------------------------------------------------------------------------


class MissingEvidence(VerificationError):
    """A check needed evidence the run did not record."""


def need(obj: Any, *path: Any) -> Any:
    """`obj[path...]`, or `MissingEvidence` naming the missing step."""
    cur = obj
    for i, key in enumerate(path):
        try:
            cur = cur[key]
        except (KeyError, IndexError, TypeError) as exc:
            raise MissingEvidence(f"no recorded evidence for {'.'.join(str(p) for p in path[: i + 1])}") from exc
    if cur is None:
        raise MissingEvidence(f"recorded evidence {'.'.join(str(p) for p in path)} is empty")
    return cur


def parse_k8s_time(value: Any) -> float:
    """RFC 3339 timestamp of an API object -> epoch seconds."""
    if not isinstance(value, str):
        raise VerificationError(f"not a timestamp: {value!r}")
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z", value)
    if m is None:
        raise VerificationError(f"unsupported timestamp {value!r}")
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0)


def decode_release(secret: dict[str, Any]) -> dict[str, Any]:
    """Decode a Helm release Secret: `data.release` is base64 (Secret
    encoding) of base64 (Helm) of a gzip-compressed JSON release record."""
    raw = need(secret, "data", "release")
    try:
        inner = base64.b64decode(base64.b64decode(raw, validate=True), validate=True)
        if inner[:3] == b"\x1f\x8b\x08":
            inner = gzip.decompress(inner)
        rel = json.loads(inner.decode("utf-8"))
    except (ValueError, OSError) as exc:
        raise VerificationError(f"release Secret payload does not decode: {exc}") from exc
    if not isinstance(rel, dict):
        raise VerificationError("release Secret payload is not a JSON object")
    return rel


def release_secret_name(release: str, revision: int) -> str:
    return f"sh.helm.release.v1.{release}.v{revision}"


def by_name(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {i.get("metadata", {}).get("name", ""): i for i in items}


def condition(obj: dict[str, Any], ctype: str) -> dict[str, Any]:
    for c in obj.get("status", {}).get("conditions") or []:
        if c.get("type") == ctype:
            return c
    return {}


def owned_by(obj: dict[str, Any], owner: dict[str, Any]) -> bool:
    uid = owner.get("metadata", {}).get("uid")
    return any(ref.get("uid") == uid for ref in obj.get("metadata", {}).get("ownerReferences") or [])


def deployment_unavailable_reasons(dep: dict[str, Any]) -> list[str]:
    """Why a Deployment is not fully rolled out and Available ([] when it is)."""
    name = dep.get("metadata", {}).get("name")
    spec_replicas = dep.get("spec", {}).get("replicas")
    st = dep.get("status", {})
    out = []
    if not isinstance(spec_replicas, int) or spec_replicas < 1:
        out.append(f"deployment {name}: spec.replicas={spec_replicas!r}")
        return out
    if st.get("observedGeneration", 0) < dep.get("metadata", {}).get("generation", 1):
        out.append(f"deployment {name}: status is stale (observedGeneration {st.get('observedGeneration')})")
    if condition(dep, "Available").get("status") != "True":
        out.append(f"deployment {name}: condition Available is {condition(dep, 'Available').get('status')!r}")
    for field in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"):
        if st.get(field, 0) != spec_replicas:
            out.append(f"deployment {name}: status.{field}={st.get(field, 0)} want {spec_replicas}")
    return out


def release_deployments(release: str) -> list[str]:
    return [f"{release}-backend", f"{release}-frontend"]


def chart_objects(release: str) -> dict[str, list[str]]:
    """Every object one release of the chart creates directly."""
    return {
        "serviceaccounts": [f"{release}-app"],
        "roles": [f"{release}-config-reader"],
        "rolebindings": [f"{release}-config-reader"],
        "configmaps": [f"{release}-config"],
        "secrets": [f"{release}-token"],
        "services": release_deployments(release),
        "deployments": release_deployments(release),
    }


def current_pods(snap: dict[str, Any], dep_name: str) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """(deployment, its ReplicaSets, pods of the ReplicaSets with replicas > 0)."""
    objs = need(snap, "objects")
    dep = by_name(need(objs, "deployments")).get(dep_name)
    if dep is None:
        raise VerificationError(f"deployment {dep_name} is missing")
    rsets = [rs for rs in need(objs, "replicasets") if owned_by(rs, dep)]
    active = [rs for rs in rsets if rs.get("spec", {}).get("replicas", 0) > 0]
    pods = [p for p in need(objs, "pods") if any(owned_by(p, rs) for rs in active)]
    return dep, rsets, pods


def leftovers(snap: dict[str, Any], keep_release_secrets: bool = False) -> list[str]:
    """Everything in a namespace snapshot besides the namespace defaults
    (and, with `keep_release_secrets`, Helm's own release Secrets)."""
    out: list[str] = []
    errors = snap.get("errors") or {}
    for kind in RESOURCES:
        if kind in errors:
            out.append(f"{kind}: could not be listed ({errors[kind]})")
            continue
        for obj in need(snap, "objects", kind):
            meta = obj.get("metadata", {})
            name = meta.get("name", "")
            if (kind, name) in NAMESPACE_DEFAULTS:
                continue
            if kind == "secrets" and keep_release_secrets and obj.get("type") == RELEASE_SECRET_TYPE:
                continue
            flag = " (terminating)" if meta.get("deletionTimestamp") else ""
            out.append(f"{kind}/{name}{flag}")
    return sorted(out)


def helm_field_operations(obj: dict[str, Any]) -> list[str]:
    return sorted(
        {m.get("operation", "") for m in obj.get("metadata", {}).get("managedFields") or [] if m.get("manager") == "helm"}
    )


def manager_owns(obj: dict[str, Any], manager: str, operation: str, *field_path: str) -> bool:
    """Whether `manager`'s managedFields entry of `operation` owns `field_path`."""
    for m in obj.get("metadata", {}).get("managedFields") or []:
        if m.get("manager") != manager or m.get("operation") != operation or m.get("subresource"):
            continue
        cur: Any = m.get("fieldsV1") or {}
        for seg in field_path:
            cur = cur.get(seg) if isinstance(cur, dict) else None
            if cur is None:
                break
        else:
            return True
    return False


def cmd_ok(cmd: dict[str, Any]) -> bool:
    return cmd.get("rc") == 0 and not cmd.get("timed_out")


def describe_cmd(cmd: dict[str, Any]) -> str:
    tail = (cmd.get("stderr") or cmd.get("stdout") or "").strip()[-400:]
    return f"`{' '.join(cmd.get('display') or [])}` rc={cmd.get('rc')} timed_out={bool(cmd.get('timed_out'))}: {tail}"


def history_statuses(cmd: dict[str, Any]) -> list[str]:
    return [h.get("status") for h in need(cmd, "json")]


# ---------------------------------------------------------------------------
# Checks over recorded evidence (pure; one list of failures each)
# ---------------------------------------------------------------------------


def check_helm_version(ev: dict[str, Any]) -> list[str]:
    want = need(ev, "helm", "version")
    got = need(ev, "helm_version", "stdout").strip()
    out = []
    if got != want:
        out.append(f"helm reports version {got!r}, pinned {want!r}")
    if not want.startswith(f"v{need(ev, 'helm', 'slot')}."):
        out.append(f"pinned helm {want} is not a {ev['helm']['slot']}.x release")
    return out


def check_install_wait(ev: dict[str, Any]) -> list[str]:
    """EC2: `install --wait` returned only after every Deployment was Available."""
    ins = need(ev, "install")
    cmd = need(ins, "cmd")
    out = []
    if not cmd_ok(cmd):
        return [f"helm install --wait failed: {describe_cmd(cmd)}"]
    if "--wait" not in need(cmd, "argv"):
        out.append("the recorded install did not pass --wait")
    if "STATUS: deployed" not in cmd.get("stdout", ""):
        out.append("helm install did not print STATUS: deployed")
    returned = need(cmd, "t_end")
    min_wait = need(ins, "min_wait_s")
    if need(cmd, "duration_s") < min_wait:
        out.append(
            f"helm install --wait returned after {cmd['duration_s']:.2f}s, before the chart's readiness delay of {min_wait}s"
        )
    snap = need(ins, "at_return")
    if snap.get("errors"):
        out.append(f"snapshot at helm's return is incomplete: {snap['errors']}")
    for name in release_deployments(need(ev, "release")):
        dep, _, pods = current_pods(snap, name)
        out += [f"at helm's return, {r}" for r in deployment_unavailable_reasons(dep)]
        if len(pods) != dep.get("spec", {}).get("replicas"):
            out.append(f"at helm's return, deployment {name} has {len(pods)} pods, want {dep.get('spec', {}).get('replicas')}")
        for pod in pods:
            pname = pod["metadata"]["name"]
            ready = condition(pod, "Ready")
            if ready.get("status") != "True":
                out.append(f"at helm's return, pod {pname} is not Ready")
                continue
            ready_at = parse_k8s_time(ready.get("lastTransitionTime"))
            if ready_at > returned:
                out.append(
                    f"helm install --wait returned at {returned:.3f}, before pod {pname} became Ready at {ready_at:.0f}"
                )
            took = ready_at - parse_k8s_time(pod["metadata"].get("creationTimestamp"))
            # Both API timestamps are truncated to whole seconds: allow one second.
            if took < min_wait - 1:
                out.append(f"pod {pname} was Ready {took:.0f}s after creation: readiness took no measurable time")
    # While helm was waiting, the Deployments existed and were not yet Available.
    if not any(s.get("present") and not all(s.get("available", {}).values()) for s in need(ins, "samples")):
        out.append("no sample taken during the wait saw the Deployments present but unavailable (nothing to wait for)")
    return out


def check_wait_timeout(ev: dict[str, Any]) -> list[str]:
    """EC2: when readiness is impossible `--wait` fails with the timeout."""
    wt = need(ev, "wait_timeout")
    cmd = need(wt, "cmd")
    timeout_s = need(wt, "timeout_s")
    out = []
    if cmd.get("timed_out"):
        return [f"helm install --wait hung past its own --timeout: {describe_cmd(cmd)}"]
    if cmd.get("rc") == 0:
        out.append("helm install --wait succeeded although readiness is impossible")
    if TIMEOUT_TEXT not in (cmd.get("stderr") or ""):
        out.append(f"helm did not report the timeout ({TIMEOUT_TEXT!r}): {describe_cmd(cmd)}")
    if need(cmd, "duration_s") < timeout_s - 0.5:
        out.append(f"helm gave up after {cmd['duration_s']:.2f}s, before its --timeout of {timeout_s}s")
    snap = need(wt, "at_return")
    deps = by_name(need(snap, "objects", "deployments"))
    names = release_deployments(need(wt, "release"))
    if any(n not in deps for n in names):
        out.append(f"the timed-out install did not create its Deployments {names}")
    elif not any(deployment_unavailable_reasons(deps[n]) for n in names):
        out.append("every Deployment was Available although --wait timed out (the control is vacuous)")
    if need(wt, "status", "json", "info", "status") != "failed":
        out.append(f"release status after the timeout is {wt['status']['json']['info']['status']!r}, want 'failed'")
    un = need(wt, "uninstall")
    if not cmd_ok(un):
        out.append(f"helm uninstall --wait of the failed release failed: {describe_cmd(un)}")
    left = leftovers(need(wt, "final"))
    if left:
        out.append(f"uninstall of the failed release left objects behind: {left}")
    return out


def check_release_secret(ev: dict[str, Any]) -> list[str]:
    """EC1: the release Secret is stored, listed, and agrees with helm's view."""
    rs = need(ev, "release_secret")
    release, ns = need(ev, "release"), need(ev, "namespace")
    name = release_secret_name(release, 1)
    listing = need(rs, "kubectl_owner_helm")
    if not cmd_ok(listing):
        return [f"kubectl get secret -l owner=helm failed: {describe_cmd(listing)}"]
    items = need(listing, "json", "items")
    names = [i.get("metadata", {}).get("name") for i in items]
    if names != [name]:
        return [f"kubectl get secret -l owner=helm lists {names}, want [{name!r}]"]
    secret = items[0]
    out = []
    if secret.get("type") != RELEASE_SECRET_TYPE:
        out.append(f"release Secret type is {secret.get('type')!r}, want {RELEASE_SECRET_TYPE!r}")
    labels = secret.get("metadata", {}).get("labels") or {}
    for key, want in (("owner", "helm"), ("name", release), ("status", "deployed"), ("version", "1")):
        if labels.get(key) != want:
            out.append(f"release Secret label {key}={labels.get(key)!r}, want {want!r}")
    rel = decode_release(secret)
    chart = need(ev, "chart")
    facts = {
        "name": (rel.get("name"), release),
        "namespace": (rel.get("namespace"), ns),
        "version": (rel.get("version"), 1),
        "info.status": (rel.get("info", {}).get("status"), "deployed"),
        "chart.metadata.name": (rel.get("chart", {}).get("metadata", {}).get("name"), chart["name"]),
        "chart.metadata.version": (rel.get("chart", {}).get("metadata", {}).get("version"), chart["version"]),
    }
    for key, (got, want) in facts.items():
        if got != want:
            out.append(f"release Secret payload {key}={got!r}, want {want!r}")
    if rel.get("hooks"):
        out.append("release Secret payload carries hooks (the chart must have none)")
    chart_ref = f"{chart['name']}-{chart['version']}"
    lst = need(rs, "helm_list", "json")
    if [(r.get("name"), r.get("namespace"), str(r.get("revision")), r.get("status"), r.get("chart")) for r in lst] != [
        (release, ns, "1", "deployed", chart_ref)
    ]:
        out.append(f"helm list disagrees with the release Secret: {lst}")
    status = need(rs, "helm_status", "json")
    if (status.get("name"), status.get("version"), status.get("info", {}).get("status")) != (release, 1, "deployed"):
        out.append("helm status disagrees with the release Secret")
    if status.get("info", {}).get("last_deployed") != rel.get("info", {}).get("last_deployed"):
        out.append("helm status last_deployed differs from the release Secret payload")
    hist = need(rs, "helm_history", "json")
    if [(h.get("revision"), h.get("status"), h.get("chart")) for h in hist] != [(1, "deployed", chart_ref)]:
        out.append(f"helm history disagrees with the release Secret: {hist}")
    manifest = need(rs, "helm_get_manifest", "stdout")
    if manifest.strip() != (rel.get("manifest") or "").strip() or not manifest.strip():
        out.append("helm get manifest differs from the manifest stored in the release Secret")
    for kind in ("Deployment", "Service", "ConfigMap", "Secret", "ServiceAccount", "Role", "RoleBinding"):
        if re.search(rf"^kind: {kind}$", manifest, re.M) is None:
            out.append(f"stored manifest has no {kind}")
    return out


def check_apply_method(ev: dict[str, Any]) -> list[str]:
    """Helm 3 writes with `Update` (client-side 3-way merge), Helm 4 with `Apply` (SSA)."""
    slot = need(ev, "helm", "slot")
    want = "Apply" if slot == "4" else "Update"
    out = []
    recorded = decode_release(need(ev, "release_secret", "kubectl_owner_helm", "json", "items", 0)).get("apply_method")
    if (slot == "4" and recorded != "ssa") or (slot == "3" and recorded not in (None, "", "csa")):
        out.append(f"the release record says apply_method={recorded!r}")
    for label, snap in (("install", need(ev, "install", "at_return")), ("upgrade", need(ev, "upgrade", "settled"))):
        for kind, names in chart_objects(need(ev, "release")).items():
            objs = by_name(need(snap, "objects", kind))
            for name in names:
                if name not in objs:
                    out.append(f"after {label}: {kind}/{name} is missing")
                    continue
                ops = helm_field_operations(objs[name])
                if ops != [want]:
                    out.append(f"after {label}: {kind}/{name} helm field manager operations {ops}, want ['{want}']")
    return out


def check_upgrade(ev: dict[str, Any]) -> list[str]:
    """`upgrade --wait` rolls the Deployments, changes the ConfigMap, adds revision 2."""
    up = need(ev, "upgrade")
    cmd = need(up, "cmd")
    if not cmd_ok(cmd):
        return [f"helm upgrade --wait failed: {describe_cmd(cmd)}"]
    release = need(ev, "release")
    out = []
    for name in release_deployments(release):
        dep, _, _ = current_pods(need(up, "at_return"), name)
        out += [f"at helm upgrade's return, {r}" for r in deployment_unavailable_reasons(dep)]
    if not need(up, "settle", "ok"):
        out.append(f"old ReplicaSets were not scaled down within {up['settle'].get('timeout_s')}s")
    before, after = need(ev, "install", "at_return"), need(up, "settled")
    cm = by_name(need(after, "objects", "configmaps")).get(f"{release}-config", {})
    if cm.get("data", {}).get("message") != need(up, "message"):
        out.append(f"ConfigMap message is {cm.get('data', {}).get('message')!r}, want {up['message']!r}")
    for name in release_deployments(release):
        old_dep, old_rsets, _ = current_pods(before, name)
        dep, rsets, pods = current_pods(after, name)
        old_names = {rs["metadata"]["name"] for rs in old_rsets}
        new = [rs for rs in rsets if rs["metadata"]["name"] not in old_names]
        old = [rs for rs in rsets if rs["metadata"]["name"] in old_names]
        replicas = dep.get("spec", {}).get("replicas")
        if len(new) != 1 or len(old) != 1:
            out.append(f"deployment {name}: want 1 new + 1 old ReplicaSet, got {sorted(r['metadata']['name'] for r in rsets)}")
            continue
        if new[0].get("spec", {}).get("replicas") != replicas or new[0].get("status", {}).get("readyReplicas", 0) != replicas:
            out.append(f"deployment {name}: new ReplicaSet {new[0]['metadata']['name']} is not at {replicas} ready replicas")
        if old[0].get("spec", {}).get("replicas") != 0 or old[0].get("status", {}).get("replicas", 0) != 0:
            out.append(f"deployment {name}: old ReplicaSet {old[0]['metadata']['name']} was not scaled down to 0")
        if dep["metadata"].get("annotations", {}).get("deployment.kubernetes.io/revision") != "2":
            out.append(f"deployment {name}: revision annotation is not 2")
        if dep["spec"]["template"] == old_dep["spec"]["template"]:
            out.append(f"deployment {name}: pod template did not change")
        out += deployment_unavailable_reasons(dep)
        stray = [p["metadata"]["name"] for p in need(after, "objects", "pods") if owned_by(p, old[0])]
        if stray or len(pods) != replicas:
            out.append(f"deployment {name}: pods after the rollout: {len(pods)} current, old ones left: {stray}")
    if history_statuses(need(up, "history")) != ["superseded", "deployed"]:
        out.append(f"helm history after upgrade: {history_statuses(up['history'])}, want ['superseded', 'deployed']")
    if need(up, "status", "json", "version") != 2:
        out.append(f"helm status reports revision {up['status']['json']['version']}, want 2")
    labels = {
        s["metadata"]["name"]: (s["metadata"].get("labels") or {}).get("status")
        for s in need(after, "objects", "secrets")
        if s.get("type") == RELEASE_SECRET_TYPE
    }
    want = {release_secret_name(release, 1): "superseded", release_secret_name(release, 2): "deployed"}
    if labels != want:
        out.append(f"release Secrets after upgrade: {labels}, want {want}")
    return out


def out_of_band_missing(snap: dict[str, Any], release: str) -> list[str]:
    cm = by_name(need(snap, "objects", "configmaps")).get(f"{release}-config", {})
    dep = by_name(need(snap, "objects", "deployments")).get(f"{release}-backend", {})
    out = []
    if cm.get("data", {}).get(OOB_CM_KEY) != OOB_VALUE:
        out.append(f"ConfigMap key {OOB_CM_KEY!r} set out of band is gone")
    if dep.get("metadata", {}).get("annotations", {}).get(OOB_ANNOTATION) != OOB_VALUE:
        out.append(f"Deployment annotation {OOB_ANNOTATION!r} set out of band is gone")
    if dep.get("spec", {}).get("revisionHistoryLimit") != OOB_HISTORY_LIMIT:
        out.append(
            f"Deployment spec.revisionHistoryLimit set out of band to {OOB_HISTORY_LIMIT} is now "
            f"{dep.get('spec', {}).get('revisionHistoryLimit')!r}"
        )
    return out


def check_out_of_band(ev: dict[str, Any]) -> list[str]:
    """Fields the chart does not own, changed by kubectl before the upgrade,
    survive it (Helm 3: 3-way merge; Helm 4: SSA field ownership) and the rollback."""
    out = []
    for cmd in need(ev, "out_of_band", "cmds"):
        if not cmd_ok(cmd):
            out.append(f"out-of-band change failed: {describe_cmd(cmd)}")
    if out_of_band_missing(need(ev, "out_of_band", "applied"), need(ev, "release")):
        out.append("the out-of-band changes were not visible before the upgrade")
    out += [f"after upgrade: {m}" for m in out_of_band_missing(need(ev, "upgrade", "settled"), ev["release"])]
    out += [f"after rollback: {m}" for m in out_of_band_missing(need(ev, "rollback", "settled"), ev["release"])]
    return out


def check_conflict(ev: dict[str, Any]) -> list[str]:
    """Helm 4 only: a chart field owned by another manager makes the SSA
    upgrade fail with upstream's conflict, and `--force-conflicts` takes it over."""
    cf = need(ev, "conflict")
    release = need(ev, "release")
    out = []
    if not cmd_ok(need(cf, "hijack")):
        return [f"out-of-band change of data.message failed: {describe_cmd(cf['hijack'])}"]
    cmd = need(cf, "cmd")
    if cmd.get("rc") in (0, None):
        out.append(f"helm upgrade did not fail on the conflicting owner: {describe_cmd(cmd)}")
    if CONFLICT_TEXT not in (cmd.get("stderr") or ""):
        out.append(f"helm upgrade did not report upstream's conflict ({CONFLICT_TEXT!r}): {describe_cmd(cmd)}")
    cm = by_name(need(cf, "after_conflict", "objects", "configmaps")).get(f"{release}-config", {})
    if cm.get("data", {}).get("message") != need(cf, "hijacked_value"):
        out.append(f"the refused upgrade still changed data.message to {cm.get('data', {}).get('message')!r}")
    if not manager_owns(cm, FIELD_MANAGER_OOB, "Update", "f:data", "f:message"):
        out.append(f"{FIELD_MANAGER_OOB!r} does not own data.message after its out-of-band change")
    if history_statuses(need(cf, "history"))[-1:] != ["failed"]:
        out.append(f"helm history after the conflict ends with {history_statuses(cf['history'])[-1:]}, want ['failed']")
    forced = need(cf, "forced")
    if not cmd_ok(forced):
        out.append(f"helm upgrade --force-conflicts failed: {describe_cmd(forced)}")
    cm2 = by_name(need(cf, "after_forced", "objects", "configmaps")).get(f"{release}-config", {})
    if cm2.get("data", {}).get("message") != need(cf, "forced_value"):
        out.append(f"after --force-conflicts data.message is {cm2.get('data', {}).get('message')!r}")
    if not manager_owns(cm2, "helm", "Apply", "f:data", "f:message"):
        out.append("after --force-conflicts helm (Apply) does not own data.message")
    if manager_owns(cm2, FIELD_MANAGER_OOB, "Update", "f:data", "f:message"):
        out.append(f"after --force-conflicts {FIELD_MANAGER_OOB!r} still owns data.message")
    return out


def check_rollback(ev: dict[str, Any]) -> list[str]:
    """`rollback 1` brings revision 1's content back as revision 3."""
    rb = need(ev, "rollback")
    cmd = need(rb, "cmd")
    if not cmd_ok(cmd):
        return [f"helm rollback failed: {describe_cmd(cmd)}"]
    release = need(ev, "release")
    out = []
    if not need(rb, "settle", "ok"):
        out.append(f"the rollback did not settle within {rb['settle'].get('timeout_s')}s")
    hist = need(rb, "history", "json")
    if [h.get("status") for h in hist] != ["superseded", "superseded", "deployed"]:
        out.append(f"helm history after rollback: {[h.get('status') for h in hist]}")
    elif hist[2].get("revision") != 3 or hist[2].get("description") != "Rollback to 1":
        out.append(f"revision 3 is not the rollback to 1: {hist[2]}")
    m1, m3 = need(rb, "manifest_1", "stdout"), need(rb, "manifest_3", "stdout")
    if not m1.strip() or m1 != m3:
        out.append("helm get manifest --revision 3 differs from revision 1")
    if m1 == need(rb, "manifest_2", "stdout"):
        out.append("revision 2's manifest equals revision 1's (the upgrade changed nothing)")
    first, after = need(ev, "install", "at_return"), need(rb, "settled")
    cm = by_name(need(after, "objects", "configmaps")).get(f"{release}-config", {})
    if cm.get("data", {}).get("message") != need(ev, "chart", "message"):
        out.append(f"ConfigMap message after rollback is {cm.get('data', {}).get('message')!r}")
    for name in release_deployments(release):
        dep1, rsets1, _ = current_pods(first, name)
        dep, rsets, pods = current_pods(after, name)
        if dep["spec"]["template"] != dep1["spec"]["template"]:
            out.append(f"deployment {name}: pod template after rollback differs from revision 1")
        active = sorted(rs["metadata"]["name"] for rs in rsets if rs.get("spec", {}).get("replicas", 0) > 0)
        if active != sorted(rs["metadata"]["name"] for rs in rsets1):
            out.append(f"deployment {name}: active ReplicaSets {active} are not revision 1's")
        if dep["metadata"].get("annotations", {}).get("deployment.kubernetes.io/revision") != "3":
            out.append(f"deployment {name}: revision annotation is not 3")
        out += deployment_unavailable_reasons(dep)
        if len(pods) != dep.get("spec", {}).get("replicas") or any(condition(p, "Ready").get("status") != "True" for p in pods):
            out.append(f"deployment {name}: pods are not all Ready after rollback")
    secrets = by_name(need(after, "objects", "secrets"))
    s3 = secrets.get(release_secret_name(release, 3), {})
    if s3.get("type") != RELEASE_SECRET_TYPE or (s3.get("metadata", {}).get("labels") or {}).get("status") != "deployed":
        out.append("release Secret of revision 3 is missing or not 'deployed'")
    return out


def check_uninstall(ev: dict[str, Any]) -> list[str]:
    """EC3: uninstall removes everything (GC included); history is kept only on request."""
    un = need(ev, "uninstall")
    release = need(ev, "release")
    keep = need(un, "keep_history")
    out = []
    if not cmd_ok(need(keep, "cmd")):
        return [f"helm uninstall --wait --keep-history failed: {describe_cmd(keep['cmd'])}"]
    if "--wait" not in keep["cmd"]["argv"] or "--keep-history" not in keep["cmd"]["argv"]:
        out.append("the recorded uninstall did not pass --wait --keep-history")
    before = need(un, "before")
    owned = [k for k in ("replicasets", "pods") if not need(before, "objects", k)]
    if owned:
        out.append(f"nothing to garbage-collect before uninstall (no {owned}): the check would be vacuous")
    if not need(keep, "settle", "ok"):
        out.append(f"objects were still present {keep['settle'].get('timeout_s')}s after uninstall --wait")
    left = leftovers(need(keep, "final"), keep_release_secrets=True)
    if left:
        out.append(f"uninstall left objects behind: {left}")
    kept = {
        s["metadata"]["name"]: (s["metadata"].get("labels") or {}).get("status")
        for s in need(keep, "final", "objects", "secrets")
        if s.get("type") == RELEASE_SECRET_TYPE
    }
    revisions = len(need(un, "history_before", "json"))
    want_names = sorted(release_secret_name(release, n) for n in range(1, revisions + 1))
    if sorted(kept) != want_names:
        out.append(f"--keep-history kept release Secrets {sorted(kept)}, want {want_names}")
    elif kept[release_secret_name(release, revisions)] != "uninstalled":
        out.append(f"latest release Secret status is {kept[release_secret_name(release, revisions)]!r}, want 'uninstalled'")
    if need(keep, "status", "json", "info", "status") != "uninstalled":
        out.append("helm status after --keep-history is not 'uninstalled'")
    if history_statuses(need(keep, "history"))[-1:] != ["uninstalled"]:
        out.append("helm history after --keep-history does not end with 'uninstalled'")
    if [r.get("name") for r in need(keep, "list_uninstalled", "json")] != [release]:
        out.append("helm list --uninstalled does not show the release")
    purge = need(un, "purge")
    if not cmd_ok(need(purge, "cmd")):
        out.append(f"helm uninstall (purge) failed: {describe_cmd(purge['cmd'])}")
    listing = need(purge, "kubectl_owner_helm")
    if not cmd_ok(listing) or need(listing, "json", "items"):
        out.append("release Secrets are still listed by kubectl get secret -l owner=helm after the purge")
    if need(purge, "status").get("rc") == 0 or "not found" not in (purge["status"].get("stderr") or ""):
        out.append("helm status still finds the release after the purge")
    if need(purge, "list", "json") or need(purge, "list_uninstalled", "json"):
        out.append("helm list still shows the release after the purge")
    left = leftovers(need(purge, "final"))
    if left:
        out.append(f"the namespace is not empty after uninstall: {left}")
    return out


def check_cross_pod(ev: dict[str, Any]) -> list[str]:
    """EC2 (real containers only): the Ready frontend really fetched the
    backend's payload through the backend Service DNS name."""
    if need(ev, "mode") != MODE_REAL:
        raise VerificationError("cross-pod traffic can only be judged with real containers")
    out = []
    for stage, want in need(ev, "cross_pod", "expected").items():
        got = need(ev, "cross_pod", "observed").get(stage) or {}
        if got.get("status") != 200 or (got.get("body") or "").strip() != want:
            out.append(f"{stage}: frontend served {got!r} for the backend payload, want {want!r}")
        if not got.get("backend_endpoint_ready"):
            out.append(f"{stage}: the backend Service has no ready EndpointSlice endpoint for the backend pod")
    if set(need(ev, "cross_pod", "expected")) != {"install", "upgrade", "rollback"}:
        out.append("cross-pod payload was not recorded after install, upgrade and rollback")
    return out


# (id, exit criterion or None, helm slots, modes, function)
CHECKS: tuple[tuple[str, str | None, tuple[str, ...], tuple[str, ...], Callable[[dict[str, Any]], list[str]]], ...] = (
    ("helm-version-pinned", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_helm_version),
    ("install-wait-observes-readiness", "EC2", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_install_wait),
    ("cross-pod-service-traffic", "EC2", HELM_SLOTS, (MODE_REAL,), check_cross_pod),
    ("wait-fails-with-timeout", "EC2", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_wait_timeout),
    ("release-secret-stored-and-listed", "EC1", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_release_secret),
    ("apply-method", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_apply_method),
    ("upgrade-rolls-deployments", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_upgrade),
    ("out-of-band-fields-preserved", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_out_of_band),
    ("rollback-restores-revision-1", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_rollback),
    ("ssa-conflict-like-upstream", None, ("4",), (MODE_REAL, MODE_FAKE), check_conflict),
    ("uninstall-leaves-no-orphans", "EC3", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_uninstall),
)
EXIT_CRITERIA = {
    "EC1": "release Secrets stored and listed",
    "EC2": "--wait observes readiness",
    "EC3": "uninstall leaves no orphans (GC)",
}


def evaluate(ev: dict[str, Any]) -> list[dict[str, Any]]:
    """Run every check that applies to this Helm version and mode. Missing or
    malformed evidence is a failure of the check, never a pass or a crash."""
    slot, mode = ev.get("helm", {}).get("slot"), ev.get("mode")
    if slot not in HELM_SLOTS or mode not in (MODE_REAL, MODE_FAKE):
        return [{"id": "evidence-identified", "exit_criterion": None, "ok": False, "failures": [f"unknown helm slot {slot!r} or mode {mode!r}"]}]
    results = []
    for cid, criterion, slots, modes, fn in CHECKS:
        if slot not in slots:
            continue
        if mode not in modes:
            results.append({"id": cid, "exit_criterion": criterion, "ok": None, "skipped": f"not observable in mode {mode!r}"})
            continue
        try:
            failures = list(fn(ev))
        except VerificationError as exc:
            failures = [str(exc)]
        except (KeyError, IndexError, TypeError, AttributeError, ValueError) as exc:
            failures = [f"malformed evidence: {type(exc).__name__}: {exc}"]
        results.append({"id": cid, "exit_criterion": criterion, "ok": not failures, "failures": failures})
    if ev.get("aborted"):
        results.append({"id": "run-completed", "exit_criterion": None, "ok": False, "failures": [str(ev["aborted"])]})
    return results


def summarize(per_helm: dict[str, dict[str, Any]], mode: str, teardown_failures: list[str]) -> dict[str, Any]:
    """Overall verdict. `PASS` needs every check of every pinned Helm version
    in real mode; the fake-runtime pre-flight can only reach `PREFLIGHT-PASS`."""
    failed = []
    criteria: dict[str, dict[str, Any]] = {k: {"title": v, "helm": {}} for k, v in EXIT_CRITERIA.items()}
    for slot in HELM_SLOTS:
        entry = per_helm.get(slot)
        if entry is None:
            failed.append(f"helm {slot}: not run")
            continue
        if not any(res["ok"] is True for res in entry["checks"]):
            failed.append(f"helm {slot}: no check passed")
        for res in entry["checks"]:
            if res["ok"] is False:
                failed.append(f"helm {slot}: {res['id']}: {'; '.join(res['failures'])}")
        for crit in criteria:
            verdicts = [res["ok"] for res in entry["checks"] if res.get("exit_criterion") == crit]
            # False if any check failed; True only if every check ran and passed;
            # None when a check was skipped (fake-runtime pre-flight) or none ran.
            criteria[crit]["helm"][slot] = False if False in verdicts else (True if verdicts and None not in verdicts else None)
    failed += [f"teardown: {t}" for t in teardown_failures]
    if mode not in (MODE_REAL, MODE_FAKE):
        failed.append(f"unknown mode {mode!r}")
    if failed:
        status = "FAIL"
    elif mode == MODE_REAL:
        status = "PASS"
    else:
        status = "PREFLIGHT-PASS"
    return {"status": status, "failures": failed, "exit_criteria": criteria}


def summarize_object(kind: str, obj: dict[str, Any]) -> dict[str, Any]:
    """The facts of one API object the checks look at (for the report)."""
    meta, spec, status = obj.get("metadata", {}), obj.get("spec", {}), obj.get("status", {})
    out: dict[str, Any] = {"name": meta.get("name")}
    if meta.get("deletionTimestamp"):
        out["terminating"] = True
    managers = sorted({f"{m.get('manager', '')}:{m.get('operation', '')}" for m in meta.get("managedFields") or []})
    if managers:
        out["managers"] = managers
    owners = [f"{r.get('kind')}/{r.get('name')}" for r in meta.get("ownerReferences") or []]
    if owners:
        out["owners"] = owners
    if kind == "deployments":
        out.update(
            replicas=spec.get("replicas"),
            status={k: status.get(k, 0) for k in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas")},
            available=condition(obj, "Available").get("status"),
            revision=(meta.get("annotations") or {}).get("deployment.kubernetes.io/revision"),
            annotations=sorted(meta.get("annotations") or {}),
            revisionHistoryLimit=spec.get("revisionHistoryLimit"),
        )
    elif kind == "replicasets":
        out.update(replicas=spec.get("replicas"), status_replicas=status.get("replicas", 0), ready=status.get("readyReplicas", 0))
    elif kind == "pods":
        ready = condition(obj, "Ready")
        out.update(
            phase=status.get("phase"), created=meta.get("creationTimestamp"), ready=ready.get("status"),
            ready_since=ready.get("lastTransitionTime"), pod_ip=status.get("podIP"),
        )  # fmt: skip
    elif kind == "configmaps":
        out["data"] = obj.get("data")
    elif kind == "secrets":
        out.update(type=obj.get("type"), release_status=(meta.get("labels") or {}).get("status"))
    elif kind == "services":
        out["cluster_ip"] = spec.get("clusterIP")
    elif kind == "endpointslices":
        out["endpoints"] = [
            {"addresses": ep.get("addresses"), "ready": (ep.get("conditions") or {}).get("ready")} for ep in obj.get("endpoints") or []
        ]
    return out


def compact(value: Any) -> Any:
    """Report form of recorded evidence: API snapshots become per-object
    summaries and command outputs are truncated (the full evidence is written
    by `--evidence-out`)."""
    if isinstance(value, list):
        return [compact(v) for v in value]
    if not isinstance(value, dict):
        return value
    if "objects" in value and "namespace" in value:  # an API snapshot
        return {
            **{k: v for k, v in value.items() if k != "objects"},
            "objects": {kind: [summarize_object(kind, o) for o in objs] for kind, objs in value["objects"].items()},
        }
    if "argv" in value and "rc" in value:  # a recorded command
        out = {k: v for k, v in value.items() if k not in ("argv", "json", "stdout", "stderr")}
        for stream in ("stdout", "stderr"):
            text = value.get(stream) or ""
            out[stream] = text if len(text) <= 1500 else f"{text[:700]}\n... [{len(text) - 1400} chars omitted] ...\n{text[-700:]}"
        return out
    return {k: compact(v) for k, v in value.items()}


# ---------------------------------------------------------------------------
# Recording (commands, API snapshots, samplers)
# ---------------------------------------------------------------------------


class Recorder:
    """Runs helm/kubectl with a fixed environment and records every call."""

    def __init__(self, env: dict[str, str], cwd: pathlib.Path, bins: dict[str, pathlib.Path]) -> None:
        self.env = env
        self.cwd = cwd
        self.bins = bins
        self.commands: list[dict[str, Any]] = []

    def run(self, step: str, tool: str, args: list[str], timeout: float = 60.0, parse_json: bool = False) -> dict[str, Any]:
        argv = [str(self.bins[tool]), *args]
        rec: dict[str, Any] = {"step": step, "tool": tool, "argv": argv, "display": [tool, *args]}
        t0, m0 = time.time(), time.monotonic()
        try:
            proc = subprocess.run(
                argv, env=self.env, cwd=self.cwd, capture_output=True, text=True, timeout=timeout, check=False,
                stdin=subprocess.DEVNULL,
            )
            rec.update(rc=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
        except subprocess.TimeoutExpired as exc:
            rec.update(
                rc=None,
                timed_out=True,
                stdout=exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                stderr=exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
            )
        rec.update(t_start=t0, t_end=time.time(), duration_s=round(time.monotonic() - m0, 3))
        if parse_json and rec.get("rc") == 0:
            try:
                rec["json"] = json.loads(rec["stdout"])
            except ValueError:
                rec["json"] = None
        self.commands.append(rec)
        log(f"  {step}: {' '.join(rec['display'])} -> rc={rec['rc']} ({rec['duration_s']}s)")
        return rec


def snapshot(kube: Any, ns: str) -> dict[str, Any]:
    """List every chart-related resource of `ns` (managedFields included)."""
    snap: dict[str, Any] = {"t": time.time(), "namespace": ns, "objects": {}, "errors": {}}
    for kind, path in RESOURCES.items():
        try:
            status, data = kube.get(path.format(ns=ns))
        except (OSError, http.client.HTTPException) as exc:
            snap["errors"][kind] = f"{type(exc).__name__}: {exc}"
            continue
        if status == 200 and isinstance(data, dict) and isinstance(data.get("items"), list):
            snap["objects"][kind] = [strip_release_payload(o) for o in data["items"]]
        else:
            snap["errors"][kind] = f"HTTP {status}"
    return snap


def strip_release_payload(obj: dict[str, Any]) -> dict[str, Any]:
    """Snapshots keep a release Secret's identity, not its (large) payload;
    the payload is recorded once, by `kubectl get secret -l owner=helm`."""
    if obj.get("type") != RELEASE_SECRET_TYPE or "data" not in obj:
        return obj
    return {**obj, "data": {k: f"<{len(v)} base64 chars omitted>" for k, v in (obj.get("data") or {}).items()}}


def poll(fn: Callable[[], Any], ok: Callable[[Any], bool], timeout_s: float, interval_s: float = 0.25) -> tuple[Any, dict[str, Any]]:
    """Poll `fn` until `ok(value)`; returns the last value and how it went."""
    start = time.monotonic()
    while True:
        value = fn()
        good = ok(value)
        elapsed = time.monotonic() - start
        if good or elapsed >= timeout_s:
            return value, {"ok": bool(good), "elapsed_s": round(elapsed, 3), "timeout_s": timeout_s}
        time.sleep(interval_s)


class AvailabilitySampler:
    """Samples Deployment availability of a namespace while helm is waiting."""

    def __init__(self, kube: Any, ns: str, names: list[str], interval_s: float = 0.2) -> None:
        self.kube, self.ns, self.names, self.interval_s = kube, ns, names, interval_s
        self.samples: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._start = time.monotonic()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            sample: dict[str, Any] = {"t_s": round(time.monotonic() - self._start, 3), "present": False, "available": {}}
            try:
                status, data = self.kube.get(RESOURCES["deployments"].format(ns=self.ns), timeout=5.0)
                deps = by_name(data.get("items") or []) if status == 200 and isinstance(data, dict) else {}
                sample["present"] = all(name in deps for name in self.names)
                for name in self.names:
                    sample["available"][name] = name in deps and not deployment_unavailable_reasons(deps[name])
            except Exception as exc:  # noqa: BLE001 - a failed sample is recorded, not fatal
                sample["error"] = f"{type(exc).__name__}: {exc}"
            self.samples.append(sample)
            self._stop.wait(self.interval_s)

    def __enter__(self) -> "AvailabilitySampler":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._stop.set()
        self._thread.join(timeout=10.0)


def http_get_text(host: str, port: int, path: str, timeout: float = 3.0) -> dict[str, Any]:
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return {"status": resp.status, "body": resp.read(4096).decode("utf-8", "replace")}
        finally:
            conn.close()
    except (OSError, http.client.HTTPException) as exc:
        return {"status": None, "error": f"{type(exc).__name__}: {exc}"}


# ---------------------------------------------------------------------------
# The Helm lifecycle (records evidence; verdicts are made by `evaluate`)
# ---------------------------------------------------------------------------


class Abort(Exception):
    """A step failed in a way that makes the following steps meaningless."""


class Lifecycle:
    def __init__(self, slot: str, pin: dict[str, Any], rec: Recorder, kube: Any, mode: str, chart: dict[str, Any], chart_dir: pathlib.Path) -> None:
        self.slot, self.rec, self.kube, self.mode, self.chart, self.chart_dir = slot, rec, kube, mode, chart, chart_dir
        self.ns = f"hci-helm{slot}"
        self.wait_ns = f"hci-helm{slot}-wait"
        self.tool = f"helm{slot}"
        self.ev: dict[str, Any] = {
            "helm": {"slot": slot, **pin},
            "mode": mode,
            "namespace": self.ns,
            "release": RELEASE,
            "chart": {k: chart[k] for k in ("name", "version", "message", "image")},
        }

    def helm(self, step: str, *args: str, ns: str | None = None, timeout: float = 60.0, parse_json: bool = False) -> dict[str, Any]:
        return self.rec.run(f"helm{self.slot}/{step}", self.tool, [*args, "--namespace", ns or self.ns], timeout, parse_json)

    def kubectl(self, step: str, *args: str, ns: str | None = None, parse_json: bool = False) -> dict[str, Any]:
        return self.rec.run(f"helm{self.slot}/{step}", "kubectl", [*args, "--namespace", ns or self.ns], 60.0, parse_json)

    def must(self, cmd: dict[str, Any], what: str) -> dict[str, Any]:
        if not cmd_ok(cmd):
            raise Abort(f"{what} failed: {describe_cmd(cmd)}")
        return cmd

    def rollout_settled(self, snap: dict[str, Any]) -> bool:
        """Every Deployment Available and no pod left on a scaled-down ReplicaSet."""
        if snap.get("errors"):
            return False
        try:
            for name in release_deployments(RELEASE):
                dep, rsets, pods = current_pods(snap, name)
                if deployment_unavailable_reasons(dep) or len(pods) != dep["spec"]["replicas"]:
                    return False
                idle = [rs for rs in rsets if rs.get("spec", {}).get("replicas", 0) == 0]
                if any(rs.get("status", {}).get("replicas", 0) != 0 for rs in idle):
                    return False
                if any(owned_by(p, rs) for p in snap["objects"]["pods"] for rs in idle):
                    return False
        except VerificationError:
            return False
        return True

    def cross_pod(self, stage: str, snap: dict[str, Any], want: str) -> None:
        """Real mode: read the payload the frontend's readiness probe fetched
        through the backend Service, straight from the frontend pod."""
        if self.mode != MODE_REAL:
            return
        cp = self.ev.setdefault("cross_pod", {"expected": {}, "observed": {}})
        cp["expected"][stage] = want
        observed: dict[str, Any] = {"status": None}
        try:
            _, _, fpods = current_pods(snap, f"{RELEASE}-frontend")
            _, _, bpods = current_pods(snap, f"{RELEASE}-backend")
            backend_ips = {p.get("status", {}).get("podIP") for p in bpods}
            ready_ips = {
                addr
                for sl in snap["objects"]["endpointslices"]
                if (sl["metadata"].get("labels") or {}).get("kubernetes.io/service-name") == f"{RELEASE}-backend"
                for ep in sl.get("endpoints") or []
                if (ep.get("conditions") or {}).get("ready") is True
                for addr in ep.get("addresses") or []
            }
            ip = fpods[0]["status"]["podIP"]
            got, _ = poll(
                lambda: http_get_text(ip, int(self.chart["frontend_port"]), "/backend-message"),
                lambda r: r.get("status") == 200 and (r.get("body") or "").strip() == want,
                10.0,
                0.5,
            )
            observed = {**got, "frontend_pod_ip": ip, "backend_endpoint_ready": bool(backend_ips) and backend_ips <= ready_ips}
        except (VerificationError, KeyError, IndexError) as exc:
            observed["error"] = f"{type(exc).__name__}: {exc}"
        cp["observed"][stage] = observed

    # -- steps ---------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        try:
            self.step_version()
            self.step_install()
            self.step_release_secret()
            self.step_upgrade()
            self.step_rollback()
            if self.slot == "4":
                self.step_conflict()
            self.step_uninstall()
            self.step_wait_timeout()
        except Abort as exc:
            log(f"helm {self.slot}: ABORTED: {exc}")
            self.ev["aborted"] = str(exc)
        return self.ev

    def step_version(self) -> None:
        self.ev["helm_version"] = self.rec.run(f"helm{self.slot}/version", self.tool, ["version", "--template", "{{.Version}}"])

    def step_install(self) -> None:
        self.must(self.rec.run(f"helm{self.slot}/create-namespace", "kubectl", ["create", "namespace", self.ns]), "namespace creation")
        with AvailabilitySampler(self.kube, self.ns, release_deployments(RELEASE)) as sampler:
            cmd = self.helm("install", "install", RELEASE, str(self.chart_dir), "--wait", "--timeout", f"{INSTALL_TIMEOUT_S}s", timeout=INSTALL_TIMEOUT_S + 60)
            at_return = snapshot(self.kube, self.ns)
        self.ev["install"] = {
            "cmd": cmd,
            "min_wait_s": min_wait_seconds(self.chart, self.mode),
            "at_return": at_return,
            "samples": sampler.samples,
        }
        if not cmd_ok(cmd):
            # Keep what explains a failed wait (probe failures, image pulls) in the report.
            events = self.kubectl("install-failure-events", "get", "events", "--sort-by=.lastTimestamp")
            self.ev["install"]["events_on_failure"] = (events.get("stdout") or "")[-EVENTS_TAIL_BYTES:]
            log("events after the failed install:\n" + self.ev["install"]["events_on_failure"])
        self.must(cmd, "helm install --wait")
        self.cross_pod("install", at_return, self.chart["message"])

    def step_release_secret(self) -> None:
        self.ev["release_secret"] = {
            "kubectl_owner_helm": self.kubectl("secret-owner-helm", "get", "secret", "-l", "owner=helm", "-o", "json", parse_json=True),
            "helm_list": self.helm("list", "list", "-o", "json", parse_json=True),
            "helm_status": self.helm("status", "status", RELEASE, "-o", "json", parse_json=True),
            "helm_history": self.helm("history", "history", RELEASE, "-o", "json", parse_json=True),
            "helm_get_manifest": self.helm("get-manifest", "get", "manifest", RELEASE),
        }

    def step_upgrade(self) -> None:
        fm = f"--field-manager={FIELD_MANAGER_OOB}"
        cmds = [
            self.kubectl("oob-configmap", "patch", "configmap", f"{RELEASE}-config", fm, "--type", "merge", "-p", json.dumps({"data": {OOB_CM_KEY: OOB_VALUE}})),
            self.kubectl("oob-annotate", "annotate", "deployment", f"{RELEASE}-backend", fm, f"{OOB_ANNOTATION}={OOB_VALUE}"),
            self.kubectl("oob-history-limit", "patch", "deployment", f"{RELEASE}-backend", fm, "--type", "merge", "-p", json.dumps({"spec": {"revisionHistoryLimit": OOB_HISTORY_LIMIT}})),
        ]
        self.ev["out_of_band"] = {"cmds": cmds, "applied": snapshot(self.kube, self.ns)}
        message = "v2"
        cmd = self.helm("upgrade", "upgrade", RELEASE, str(self.chart_dir), "--wait", "--timeout", f"{INSTALL_TIMEOUT_S}s", "--set", f"message={message}", timeout=INSTALL_TIMEOUT_S + 60)
        at_return = snapshot(self.kube, self.ns)
        settled, settle = poll(lambda: snapshot(self.kube, self.ns), self.rollout_settled, SETTLE_TIMEOUT_S)
        self.ev["upgrade"] = {
            "cmd": cmd,
            "message": message,
            "at_return": at_return,
            "settled": settled,
            "settle": settle,
            "history": self.helm("history-after-upgrade", "history", RELEASE, "-o", "json", parse_json=True),
            "status": self.helm("status-after-upgrade", "status", RELEASE, "-o", "json", parse_json=True),
        }
        self.must(cmd, "helm upgrade --wait")
        self.cross_pod("upgrade", settled, message)

    def step_rollback(self) -> None:
        cmd = self.helm("rollback", "rollback", RELEASE, "1", "--wait", "--timeout", f"{INSTALL_TIMEOUT_S}s", timeout=INSTALL_TIMEOUT_S + 60)
        settled, settle = poll(lambda: snapshot(self.kube, self.ns), self.rollout_settled, SETTLE_TIMEOUT_S)
        self.ev["rollback"] = {
            "cmd": cmd,
            "settled": settled,
            "settle": settle,
            "history": self.helm("history-after-rollback", "history", RELEASE, "-o", "json", parse_json=True),
            **{
                f"manifest_{n}": self.helm(f"get-manifest-rev{n}", "get", "manifest", RELEASE, "--revision", str(n))
                for n in (1, 2, 3)
            },
        }
        self.must(cmd, "helm rollback")
        self.cross_pod("rollback", settled, self.chart["message"])

    def step_conflict(self) -> None:
        hijacked, forced_value = "hijacked", "v4"
        hijack = self.kubectl("conflict-hijack", "patch", "configmap", f"{RELEASE}-config", f"--field-manager={FIELD_MANAGER_OOB}", "--type", "merge", "-p", json.dumps({"data": {"message": hijacked}}))
        args = ["upgrade", RELEASE, str(self.chart_dir), "--wait", "--timeout", f"{INSTALL_TIMEOUT_S}s", "--set", f"message={forced_value}"]
        cmd = self.helm("conflict-upgrade", *args, timeout=INSTALL_TIMEOUT_S + 60)
        after_conflict = snapshot(self.kube, self.ns)
        history = self.helm("history-after-conflict", "history", RELEASE, "-o", "json", parse_json=True)
        forced = self.helm("conflict-forced-upgrade", *args, "--force-conflicts", timeout=INSTALL_TIMEOUT_S + 60)
        after_forced, settle = poll(lambda: snapshot(self.kube, self.ns), self.rollout_settled, SETTLE_TIMEOUT_S)
        self.ev["conflict"] = {
            "hijack": hijack,
            "hijacked_value": hijacked,
            "cmd": cmd,
            "after_conflict": after_conflict,
            "history": history,
            "forced": forced,
            "forced_value": forced_value,
            "after_forced": after_forced,
            "settle": settle,
        }
        self.must(forced, "helm upgrade --force-conflicts")

    def namespace_clean(self, keep_release_secrets: bool) -> Callable[[dict[str, Any]], bool]:
        return lambda snap: not snap.get("errors") and not leftovers(snap, keep_release_secrets=keep_release_secrets)

    def step_uninstall(self) -> None:
        un: dict[str, Any] = {
            "before": snapshot(self.kube, self.ns),
            "history_before": self.helm("history-before-uninstall", "history", RELEASE, "-o", "json", parse_json=True),
        }
        self.ev["uninstall"] = un
        cmd = self.helm("uninstall-keep-history", "uninstall", RELEASE, "--wait", "--timeout", "120s", "--keep-history", timeout=180)
        at_return = snapshot(self.kube, self.ns)
        final, settle = poll(lambda: snapshot(self.kube, self.ns), self.namespace_clean(True), SETTLE_TIMEOUT_S)
        un["keep_history"] = {
            "cmd": cmd,
            "at_return": at_return,
            "final": final,
            "settle": settle,
            "status": self.helm("status-uninstalled", "status", RELEASE, "-o", "json", parse_json=True),
            "history": self.helm("history-uninstalled", "history", RELEASE, "-o", "json", parse_json=True),
            "list_uninstalled": self.helm("list-uninstalled", "list", "--uninstalled", "-o", "json", parse_json=True),
        }
        self.must(cmd, "helm uninstall --wait --keep-history")
        purge = self.helm("uninstall-purge", "uninstall", RELEASE, "--wait", "--timeout", "120s", timeout=180)
        final2, settle2 = poll(lambda: snapshot(self.kube, self.ns), self.namespace_clean(False), SETTLE_TIMEOUT_S)
        un["purge"] = {
            "cmd": purge,
            "final": final2,
            "settle": settle2,
            "kubectl_owner_helm": self.kubectl("secret-owner-helm-after-purge", "get", "secret", "-l", "owner=helm", "-o", "json", parse_json=True),
            "status": self.helm("status-after-purge", "status", RELEASE),
            "list": self.helm("list-after-purge", "list", "-o", "json", parse_json=True),
            "list_uninstalled": self.helm("list-uninstalled-after-purge", "list", "--uninstalled", "-o", "json", parse_json=True),
        }

    def step_wait_timeout(self) -> None:
        """Readiness made impossible by a chart value: with real containers the
        backend never listens (its probe and the frontend's can never succeed);
        the fake runtime answers every exec probe, so there the pods are made
        unschedulable instead."""
        if self.mode == MODE_REAL:
            variant, extra = "backend-never-listens", ["--set", "backend.serve=false"]
        else:
            variant, extra = "unschedulable", ["--set-string", r"nodeSelector.rustkube\.io/no-such-node=true"]
        ns = self.wait_ns
        self.must(self.rec.run(f"helm{self.slot}/create-wait-namespace", "kubectl", ["create", "namespace", ns]), "namespace creation")
        cmd = self.helm("install-impossible", "install", WAIT_RELEASE, str(self.chart_dir), "--wait", "--timeout", f"{WAIT_FAIL_TIMEOUT_S}s", *extra, ns=ns, timeout=WAIT_FAIL_TIMEOUT_S + 60)
        wt: dict[str, Any] = {
            "variant": variant,
            "namespace": ns,
            "release": WAIT_RELEASE,
            "timeout_s": WAIT_FAIL_TIMEOUT_S,
            "cmd": cmd,
            "at_return": snapshot(self.kube, ns),
            "status": self.helm("status-impossible", "status", WAIT_RELEASE, "-o", "json", ns=ns, parse_json=True),
        }
        self.ev["wait_timeout"] = wt
        wt["uninstall"] = self.helm("uninstall-impossible", "uninstall", WAIT_RELEASE, "--wait", "--timeout", "120s", ns=ns, timeout=180)
        wt["final"], wt["settle"] = poll(lambda: snapshot(self.kube, ns), self.namespace_clean(False), SETTLE_TIMEOUT_S)


# ---------------------------------------------------------------------------
# Pinned clients
# ---------------------------------------------------------------------------


def resolve_clients(cache: pathlib.Path) -> tuple[dict[str, pathlib.Path], dict[str, dict[str, Any]]]:
    """Fetch (or re-verify from the cache) the pinned helm 3.x / 4.x and
    kubectl binaries exactly as the kubectl gates do (SHA-256 checked)."""
    versions = pins.load_versions(SKEW_VERSIONS)
    plat = pins.host_platform()
    bins: dict[str, pathlib.Path] = {"kubectl": pins.resolve(cache, "kubectl", KUBECTL_SLOT)}
    meta: dict[str, dict[str, Any]] = {}
    for slot in HELM_SLOTS:
        spec = versions["helm"][slot]
        art = spec["artifacts"].get(plat)
        check(art is not None, f"no pinned helm {slot} artifact for {plat}")
        bins[f"helm{slot}"] = pins.resolve(cache, "helm", slot)
        meta[slot] = {
            "version": spec["version"],
            "url": art["url"],
            "archive_sha256": art["sha256"],
            "binary_sha256": pins.sha256_file(bins[f"helm{slot}"]),
        }
    return bins, meta


# ---------------------------------------------------------------------------
# Clusters under test
# ---------------------------------------------------------------------------


def validate_run_dir_under_base(run_dir: str, base_dir: str) -> str:
    """`run_dir` must be one fresh `RUN_DIR_PREFIX*` child of `base_dir`."""
    base_clean, run_clean = base_dir.rstrip("/"), run_dir.rstrip("/")
    if not base_clean or not base_clean.startswith("/"):
        raise VerificationError(f"refusing unsafe --work-dir {base_dir!r}")
    prefix = base_clean + "/" + RUN_DIR_PREFIX
    rel = run_clean[len(base_clean) + 1 :]
    if not run_clean.startswith(prefix) or "/" in rel or ".." in rel:
        raise VerificationError(f"run dir {run_dir!r} is not a single {RUN_DIR_PREFIX}* child of {base_dir!r}")
    return run_clean


def stop_server(proc: subprocess.Popen[Any] | None, teardown: dict[str, Any]) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=60)
            teardown["server_exit"] = "sigterm"
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
            teardown["server_exit"] = "killed"
    else:
        teardown["server_exit"] = "exited-early"
    teardown["server_rc"] = proc.returncode


def wait_api_ready(proc: subprocess.Popen[Any], kubeconfig: pathlib.Path, tls_dir: pathlib.Path, server_log: pathlib.Path) -> Any:
    def ready() -> Any:
        if proc.poll() is not None:
            tail = server_log.read_text(encoding="utf-8", errors="replace")[-3000:]
            raise cds.FatalVerificationError(f"rustkube exited prematurely (rc={proc.returncode}):\n{tail}")
        if not kubeconfig.is_file() or kubeconfig.stat().st_size == 0:
            return None
        cli = cds.KubeClient(kubeconfig, tls_dir)
        return cli if cli.get("/readyz", timeout=3.0)[0] == 200 else None

    return cds.wait_until("/readyz == 200", 60.0, 0.25, ready)


class Cluster:
    """A started single-node server: `kube` (API client), `kubeconfig`, and
    after `stop()` the `teardown` record plus `teardown_failures()`."""

    mode = ""

    def __init__(self, args: argparse.Namespace, run_dir: pathlib.Path) -> None:
        self.args, self.run_dir = args, run_dir
        self.bin_dir = pathlib.Path(args.bin_dir).resolve()
        self.data_dir = run_dir / "data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.server_log = run_dir / "server.log"
        self.proc: subprocess.Popen[Any] | None = None
        self.kube: Any = None
        self.teardown: dict[str, Any] = {}
        self.info: dict[str, Any] = {}

    def spawn(self, bind_host: str, extra: list[str]) -> None:
        api_port, metrics_port = cds.pick_free_port(), cds.pick_free_port()
        cmd = [
            str(self.bin_dir / "rustkube"), "server", "--single-node",
            "--data-dir", str(self.data_dir),
            "--bind-addr", f"{bind_host}:{api_port}",
            "--advertise-host", "127.0.0.1",
            "--metrics-bind-addr", f"127.0.0.1:{metrics_port}",
            "--node-name", NODE_NAME,
            "--cluster-domain", self.args.cluster_domain,
            "--wal-fdatasync", "--allow-volatile-wal",
            *extra,
        ]  # fmt: skip
        self.info["server_argv"] = cmd[1:]
        log(f"starting {' '.join(cmd)}")
        with open(self.server_log, "wb") as fh:
            self.proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.kube = wait_api_ready(self.proc, self.kubeconfig, self.run_dir / "tls", self.server_log)
        status, version = self.kube.get("/version")
        self.info["server_version"] = version if status == 200 else None
        log("apiserver /readyz = 200")

    def teardown_failures(self) -> list[str]:
        out = []
        if self.teardown.get("server_exit") != "sigterm" or self.teardown.get("server_rc") != 0:
            out.append(f"rustkube server did not shut down cleanly on SIGTERM: {self.teardown}")
        return out


class FakeRuntimeCluster(Cluster):
    """Unprivileged pre-flight: the release server with `--fake-runtime`
    (in-memory container runtime and pod network, no service proxy)."""

    mode = MODE_FAKE

    def start(self) -> None:
        for b in ("rustkube", "rustkube-server-single"):
            check((self.bin_dir / b).is_file(), f"missing required binary {self.bin_dir / b}")
        self.spawn("127.0.0.1", ["--fake-runtime", "--no-proxy"])

    def stop(self) -> None:
        stop_server(self.proc, self.teardown)


class RealCluster(Cluster):
    """The gate: `--spawn-runtime` with real containers, CNI (ptp), rk-proxy
    and stock CoreDNS as cluster DNS — the CoreDNS gate's bring-up."""

    mode = MODE_REAL

    def __init__(self, args: argparse.Namespace, run_dir: pathlib.Path) -> None:
        super().__init__(args, run_dir)
        self.rt_run_dir = pathlib.Path(f"/run/rkhc-{os.getpid()}")
        self.cg_parent = pathlib.Path(f"/sys/fs/cgroup/rkhc-{os.getpid()}")
        self.ip_fwd_path = pathlib.Path("/proc/sys/net/ipv4/ip_forward")
        self.prev_ip_fwd: str | None = None

    def start(self) -> None:
        check(os.geteuid() == 0, "--node-local requires root (CAP_NET_ADMIN + mount/cgroup)")
        for b in cds.REQUIRED_BINS:
            check((self.bin_dir / b).is_file(), f"missing required binary {self.bin_dir / b}")
        # This run must own the proxy table it later verifies is torn down.
        check(
            not cds.nft_table_exists(),
            f"nftables table {' '.join(cds.PROXY_NFT_TABLE)} already exists before this run (not ours; refusing)",
        )
        self.rt_run_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(self.rt_run_dir, 0o700)
        self.cg_parent.mkdir(parents=True, exist_ok=True)
        prev = self.ip_fwd_path.read_text(encoding="utf-8").strip()
        if prev != "1":
            self.ip_fwd_path.write_text("1\n", encoding="utf-8")
            self.prev_ip_fwd = prev
        cni_bin_dir = cds.ensure_cni_plugins(self.run_dir, pathlib.Path(self.args.cni_bin_dir) if self.args.cni_bin_dir else None)
        # Pods need off-node egress here: the frontend resolves the backend's
        # full Service name, which the resolver first expands with the node's
        # own search domains; CoreDNS must be able to forward those to the
        # upstream resolver and get NXDOMAIN back, or every lookup stalls past
        # the readiness probe's timeout.
        cni_conf_dir, _ = cds.write_cni_config(self.run_dir, ip_masq=POD_EGRESS_MASQUERADE)
        host_ipv4 = cds.detect_host_ipv4()
        # Pods reach the API server through the `kubernetes` Service: listen on every address.
        self.spawn("0.0.0.0", [
            "--spawn-runtime",
            "--node-ip", host_ipv4,
            "--pod-cidr", cds.DEFAULT_POD_CIDR,
            "--cluster-dns", self.args.cluster_dns,
            "--runtime-socket", str(self.rt_run_dir / "rt.sock"),
            "--runtime-bin-dir", str(self.bin_dir),
            "--rt-cgroup-parent", str(self.cg_parent),
            "--cni-conf-dir", str(cni_conf_dir),
            "--cni-bin-dir", str(cni_bin_dir),
        ])  # fmt: skip
        kube = self.kube
        cds.wait_until(
            "kube-system/kube-root-ca.crt ConfigMap", 20.0, 0.25,
            lambda: kube.get("/api/v1/namespaces/kube-system/configmaps/kube-root-ca.crt")[0] == 200,
        )
        check(cds.nft_table_exists(), f"rk-proxy nftables table {' '.join(cds.PROXY_NFT_TABLE)} missing")
        log(f"deploying stock CoreDNS ({self.args.coredns_image}) as cluster DNS {self.args.cluster_dns}")
        for path, obj in cds.build_coredns_manifests(
            coredns_image=self.args.coredns_image, cluster_dns=self.args.cluster_dns, cluster_domain=self.args.cluster_domain
        ):
            kube.create_or_ok(path, obj)

        def coredns_ready() -> Any:
            status, data = kube.get("/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices")
            if status != 200 or not isinstance(data, dict):
                return None
            for sl in data.get("items") or []:
                if (sl.get("metadata", {}).get("labels") or {}).get("kubernetes.io/service-name") != "kube-dns":
                    continue
                ready = [a for ep in sl.get("endpoints") or [] if (ep.get("conditions") or {}).get("ready") is True for a in ep.get("addresses") or []]
                if ready:
                    return ready
            return None

        self.info["coredns"] = {
            "image": self.args.coredns_image,
            "ready_endpoints": cds.wait_until("CoreDNS Ready behind the kube-dns Service", 180.0, 0.5, coredns_ready),
        }
        log(f"cluster DNS ready: kube-dns -> {self.info['coredns']['ready_endpoints']}")

    def stop(self) -> None:
        started = self.proc is not None
        stop_server(self.proc, self.teardown)
        # The server must remove its own proxy table on SIGTERM (never the harness).
        if started:
            cds.record_nft_teardown(self.teardown)
        if self.prev_ip_fwd is not None:
            try:
                self.ip_fwd_path.write_text(f"{self.prev_ip_fwd}\n", encoding="utf-8")
            except OSError:
                pass
        if self.cg_parent.is_dir():
            for root, dirs, _ in os.walk(self.cg_parent, topdown=False):
                for d in dirs:
                    try:
                        (pathlib.Path(root) / d).rmdir()
                    except OSError:
                        pass
            try:
                self.cg_parent.rmdir()
            except OSError:
                self.teardown["cgroup_left_behind"] = str(self.cg_parent)
        shutil.rmtree(self.rt_run_dir, ignore_errors=True)
        # Unmount pod mounts strictly beneath run_dir (deepest first) before it is removed.
        prefix = str(self.run_dir) + "/"
        try:
            mounts = [ln.split(" ")[1] for ln in pathlib.Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines() if len(ln.split(" ")) >= 2]
            for mp in sorted({m for m in mounts if m.startswith(prefix)}, key=len, reverse=True):
                subprocess.run(["umount", "-l", mp], capture_output=True, check=False)
        except OSError:
            pass

    def teardown_failures(self) -> list[str]:
        out = super().teardown_failures()
        if self.teardown.get("nft_table_removed_by_server") is not True:
            out.append(f"rustkube server left nftables table {' '.join(cds.PROXY_NFT_TABLE)} behind (or it could not be inspected): {self.teardown}")
        return out


# ---------------------------------------------------------------------------
# Local run (node-local gate or fake-runtime pre-flight)
# ---------------------------------------------------------------------------


def client_env(run_dir: pathlib.Path, kubeconfig: pathlib.Path) -> dict[str, str]:
    """Environment of helm/kubectl: an isolated HOME and Helm dirs, the
    server's admin kubeconfig, and nothing that changes Helm's behaviour."""
    home = run_dir / "home"
    home.mkdir(parents=True, exist_ok=True)
    return {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": str(home),
        "KUBECONFIG": str(kubeconfig),
        "HELM_CACHE_HOME": str(home / ".helm-cache"),
        "HELM_CONFIG_HOME": str(home / ".helm-config"),
        "HELM_DATA_HOME": str(home / ".helm-data"),
        "LC_ALL": "C",
        "TZ": "UTC",
    }


def run_local(args: argparse.Namespace) -> dict[str, Any]:
    chart = chart_inputs(CHART_DIR)
    base_work = pathlib.Path(args.work_dir).resolve()
    base_work.mkdir(parents=True, exist_ok=True)
    run_dir = base_work / f"{RUN_DIR_PREFIX}{int(time.time())}-{os.getpid()}"
    validate_run_dir_under_base(str(run_dir), str(base_work))
    run_dir.mkdir(mode=0o755)  # like the CoreDNS gate: pod mounts live beneath it (data/ itself is 0700)
    cache = pathlib.Path(args.cache_dir) if args.cache_dir else pins.default_cache_dir()
    bins, helm_meta = resolve_clients(cache)
    cluster: Cluster = FakeRuntimeCluster(args, run_dir) if args.fake_runtime else RealCluster(args, run_dir)
    report: dict[str, Any] = {
        "gate": GATE,
        "mode": cluster.mode,
        "chart": chart,
        "kubectl": pins.load_versions(SKEW_VERSIONS)["kubectl"][KUBECTL_SLOT]["version"],
        "helm": {},
    }
    slots = [s for s in HELM_SLOTS if s in args.helm.split(",")]
    full_evidence: dict[str, Any] = {}
    try:
        cluster.start()
        rec = Recorder(client_env(run_dir, cluster.kubeconfig), run_dir, bins)
        for slot in slots:
            log(f"=== Helm {slot}.x ({helm_meta[slot]['version']}) ===")
            ev = Lifecycle(slot, helm_meta[slot], rec, cluster.kube, cluster.mode, chart, CHART_DIR).run()
            checks = evaluate(ev)
            for res in checks:
                verdict = "SKIP" if res["ok"] is None else ("PASS" if res["ok"] else "FAIL")
                log(f"  [{verdict}] helm {slot}: {res['id']}" + ("" if res["ok"] is not False else f": {'; '.join(res['failures'])}"))
            report["helm"][slot] = {**helm_meta[slot], "checks": checks, "evidence": compact(ev)}
            full_evidence[slot] = ev
    finally:
        log("tearing down the single-node server")
        cluster.stop()
        report["server"] = cluster.info
        report["teardown"] = cluster.teardown
        if args.keep_workdir:
            log(f"kept work dir {run_dir}")
        else:
            shutil.rmtree(run_dir, ignore_errors=True)
            try:
                base_work.rmdir()
            except OSError:
                pass
    report.update(summarize(report["helm"], cluster.mode, cluster.teardown_failures()))
    if args.evidence_out:
        pathlib.Path(args.evidence_out).write_text(json.dumps(full_evidence) + "\n", encoding="utf-8")
    return report


# ---------------------------------------------------------------------------
# Remote run over SSH (stages binaries + this harness, runs --node-local via sudo)
# ---------------------------------------------------------------------------


def stage_members() -> list[pathlib.Path]:
    """Repository files the node needs, relative to `tools/`."""
    files = [
        HERE / "run.sh",
        HERE / "test_helm_chart_installs.py",
        HERE / "test_unit.py",
        COREDNS_GATE,
        SKEW_VERSIONS,
        SKEW_INSTALL,
        SKEW_INSTALL.parent / "__init__.py",
    ]
    files += sorted(p for p in CHART_DIR.rglob("*") if p.is_file())
    return files


def build_stage_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path in stage_members():
            info = tf.gettarinfo(str(path), arcname=str(pathlib.PurePosixPath("tools") / path.relative_to(TOOLS).as_posix()))
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o700 if path.suffix in (".py", ".sh") else 0o600
            with open(path, "rb") as fh:
                tf.addfile(info, fh)
    return buf.getvalue()


def remote_stage_script(parent: str) -> str:
    """Shell snippet (run as the SSH user) creating an exclusive 0700 staging
    dir under `parent`, which must be a real directory owned by that user and
    not group/world-writable (nobody else may swap what `sudo python3` runs)."""
    q = shlex.quote(parent.rstrip("/"))
    return (
        "set -eu; umask 077; "
        f"p={q}; "
        'mkdir -p -m 0700 -- "$p"; '
        'if [ -L "$p" ] || [ ! -d "$p" ]; then echo "stage parent is not a real directory" >&2; exit 3; fi; '
        'if [ "$(stat -c %u -- "$p")" != "$(id -u)" ]; then echo "stage parent not owned by $(id -un)" >&2; exit 3; fi; '
        'm=$(stat -c %a -- "$p"); if [ $(( 0$m & 022 )) -ne 0 ]; then echo "stage parent is group/world-writable ($m)" >&2; exit 3; fi; '
        f'd=$(mktemp -d -- "$p/{RUN_DIR_PREFIX}stage-XXXXXXXXXX"); chmod 0700 -- "$d"; '
        'mkdir -m 0700 -- "$d/bin"; printf "%s\\n" "$d"'
    )


def remote_argv(args: argparse.Namespace, stage_dir: str) -> list[str]:
    argv = [
        "sudo", "python3", f"{stage_dir}/tools/{HERE.name}/test_helm_chart_installs.py",
        "--node-local",
        "--bin-dir", f"{stage_dir}/bin",
        "--work-dir", args.work_dir,
        "--cache-dir", args.cache_dir or REMOTE_CACHE_DIR,
        "--coredns-image", args.coredns_image,
        "--cluster-dns", args.cluster_dns,
        "--cluster-domain", args.cluster_domain,
        "--helm", args.helm,
    ]  # fmt: skip
    if args.cni_bin_dir:
        argv += ["--cni-bin-dir", args.cni_bin_dir]
    if args.keep_workdir:
        argv.append("--keep-workdir")
    return argv


def run_remote(args: argparse.Namespace) -> dict[str, Any]:
    ssh_host = cds.validate_ssh_host(args.ssh_host)
    bin_dir = pathlib.Path(args.bin_dir).resolve()
    for b in cds.REQUIRED_BINS:
        check((bin_dir / b).is_file(), f"missing local binary {bin_dir / b}")
    ssh_cmd = cds.build_ssh_base_cmd(ssh_host, args.ssh_config)
    stage_dir = ""

    def ssh_run(remote_cmd: str, data: bytes | None = None, must: bool = True) -> subprocess.CompletedProcess[bytes]:
        proc = subprocess.run([*ssh_cmd, remote_cmd], input=data, capture_output=True, check=False)
        if must and proc.returncode != 0:
            raise VerificationError(f"remote command failed (rc={proc.returncode}): {remote_cmd}\n{proc.stderr.decode('utf-8', 'replace')[-2000:]}")
        return proc

    try:
        out = ssh_run(remote_stage_script(args.work_dir)).stdout.decode("utf-8").strip()
        stage_dir = validate_run_dir_under_base(out, args.work_dir)
        log(f"staging binaries, chart and harness onto {ssh_host}:{stage_dir} (exclusive 0700)")
        ssh_run(f"tar -xzf - -C {shlex.quote(stage_dir)}", data=build_stage_tar())
        scp = ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
        if args.ssh_config:
            scp += ["-F", args.ssh_config]
        proc = subprocess.run([*scp, *[str(bin_dir / b) for b in cds.REQUIRED_BINS], f"{ssh_host}:{stage_dir}/bin/"], capture_output=True, text=True, check=False)
        check(proc.returncode == 0, f"scp binaries failed: {proc.stderr}")
        ssh_run(f"chmod 0700 {shlex.quote(stage_dir)}/bin/*")
        log(f"executing {GATE} on {ssh_host}")
        run_proc = subprocess.run(
            [*ssh_cmd, " ".join(shlex.quote(x) for x in remote_argv(args, stage_dir))],
            stdout=subprocess.PIPE, stderr=sys.stderr, text=True, check=False,
        )  # fmt: skip
        try:
            report = json.loads(run_proc.stdout)
        except ValueError as exc:
            raise VerificationError(f"remote {GATE} produced no JSON report (rc={run_proc.returncode})") from exc
        check(isinstance(report, dict) and "status" in report, f"remote {GATE} report is malformed")
        return report
    finally:
        if stage_dir and not args.keep_workdir:
            ssh_run(f"sudo rm -rf -- {shlex.quote(stage_dir)}", must=False)
            ssh_run(f"rmdir -- {shlex.quote(args.work_dir.rstrip('/'))} 2>/dev/null || true", must=False)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=f"Phase-1 milestone gate `{GATE}`: Helm 3.x and 4.x against single-node RustKube.")
    p.add_argument("--ssh-host", default="", help="Remote SSH host alias or target (parameterized; never hardcoded)")
    p.add_argument("--ssh-config", default="", help="Optional SSH config file path (-F)")
    p.add_argument("--node-local", action="store_true", help="Run the gate on this Linux node (requires root)")
    p.add_argument("--fake-runtime", action="store_true", help="Unprivileged pre-flight against `rustkube server --fake-runtime` (never a PASS)")
    p.add_argument("--bin-dir", default="target/release", help="Directory containing the release rustkube* binaries")
    p.add_argument("--work-dir", default="/tmp/rk-helm-chart-installs", help="Base work directory on the node")
    p.add_argument("--cache-dir", default="", help="Pinned client binary cache (default: the kubectl gates' cache)")
    p.add_argument("--cni-bin-dir", default="", help="Optional pre-installed CNI plugins directory")
    p.add_argument("--coredns-image", default=cds.DEFAULT_COREDNS_IMAGE, help="Digest-pinned upstream CoreDNS image")
    p.add_argument("--cluster-dns", default=cds.DEFAULT_CLUSTER_DNS, help="kube-dns Service ClusterIP")
    p.add_argument("--cluster-domain", default=cds.DEFAULT_CLUSTER_DOMAIN, help="Cluster DNS domain suffix")
    p.add_argument("--helm", default=",".join(HELM_SLOTS), help="Comma separated Helm majors to run (a PASS needs all pinned ones)")
    p.add_argument("--keep-workdir", action="store_true", help="Preserve the work directory after exit")
    p.add_argument("--report-out", default="", help="Optional path to write the JSON report")
    p.add_argument("--evidence-out", default="", help="Optional path for the full recorded evidence (local runs)")
    return p.parse_args(argv)


def validate_cli_args(args: argparse.Namespace) -> None:
    modes = [bool(args.ssh_host), args.node_local, args.fake_runtime]
    check(sum(modes) == 1, "exactly one of --ssh-host <host>, --node-local or --fake-runtime is required")
    check(
        bool(args.work_dir) and args.work_dir.startswith("/") and args.work_dir.rstrip("/") != "",
        f"--work-dir must be a non-root absolute path (got {args.work_dir!r})",
    )
    slots = args.helm.split(",")
    check(bool(slots) and all(s in HELM_SLOTS for s in slots) and len(set(slots)) == len(slots), f"--helm must list distinct majors out of {HELM_SLOTS}")
    check(args.cluster_domain == cds.DEFAULT_CLUSTER_DOMAIN, "the chart's default clusterDomain is cluster.local; --cluster-domain must match it")
    if not args.fake_runtime:
        cds.validate_coredns_image(args.coredns_image)
    if args.ssh_host:
        cds.validate_ssh_host(args.ssh_host)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    validate_cli_args(args)
    # SIGTERM unwinds like Ctrl-C, so the server and its node state are torn down.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    report = run_remote(args) if args.ssh_host else run_local(args)
    encoded = json.dumps(report, indent=1)
    if args.report_out:
        pathlib.Path(args.report_out).write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    for failure in report.get("failures") or []:
        log(f"FAIL: {failure}")
    log(f"{GATE}: {report.get('status')} (mode={report.get('mode')})")
    return 0 if report.get("status") in ("PASS", "PREFLIGHT-PASS") else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as exc:
        log(f"FAIL: {exc}")
        raise SystemExit(1)
