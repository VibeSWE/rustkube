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
  EC2 `--wait` observes readiness: for `install`, `upgrade` and `rollback`
      a watch opened before the command shows the requested revision rolled
      out before Helm recorded it as deployed (see `analyze_rollout` for the
      exact ordering that is proven), and an install whose readiness is
      impossible (running containers, failing readiness probe) fails with
      the timeout. With real containers the frontend is Ready only while it
      reaches the backend through its Service: the address it connected to
      is the backend ClusterIP and the fetched payload is read back.
  EC3 uninstall leaves no orphans: `uninstall --wait` of a healthy deployed
      release removes every object of the release, ReplicaSets and Pods go
      through garbage collection, release Secrets are kept with
      `--keep-history` and purged without it.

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

Node state: everything a run creates on the node is acquired exclusively,
journalled in a `Ledger` and removed by `run_teardown`, which touches nothing
else (see `Ledger` for the exact list of paths).

Runtime verdicts never rely on Python `assert` (safe under PYTHONOPTIMIZE=1).
"""

from __future__ import annotations

import argparse
import base64
import calendar
import errno
import fcntl
import gzip
import hashlib
import http.client
import importlib.util
import io
import json
import os
import pathlib
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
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
PLAIN_RELEASE = "demo-plain"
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
DEFAULT_WORK_DIR = "/tmp/rk-helm-chart-installs"
DEFAULT_SSH_STAGE_PARENT = "/tmp"
# Real mode: runtime socket directory and cgroup parent, `<prefix><random>`
# (never derived from the PID), created under these parents.
NODE_DIR_PREFIX = "rkhc-"
NODE_LOCK_NAME = "rk-helm-chart-installs.lock"
RECOVERY_NOTE_PREFIX = "rk-helm-chart-installs-recovery-"
STAGE_XATTR_NAME = "user.rk_helm_stage"
STAGE_IDENTITY_RE = re.compile(r"\d+:\d+:\d+:-?\d+:[0-9a-f]{2,256}")
NODE_NAME = "rk-helm-node"
INSTALL_TIMEOUT_S = 180
# Kinds watched around every `--wait` command (one watch stream each).
WATCH_KINDS = ("deployments", "replicasets", "pods", "secrets")
# Workload streams that must each prove MVCC RV progress through `deployed_rv`
# (via a watch BOOKMARK or later event) before watches close or EC2 passes.
WORKLOAD_WATCH_KINDS = ("deployments", "replicasets", "pods")
WATCH_FENCE_ANNOTATION = "rustkube.io/watch-fence"
FIELD_MANAGER_WATCH_FENCE = "rk-watch-fence"
# A watch that ends on its own is resumed from the last resourceVersion seen.
WATCH_MAX_RECONNECTS = 5
# After helm exits the watches stay open until the roll-out and helm's
# `deployed` record were both received, at most this long (so a roll-out that
# completes AFTER helm returned is recorded, and reported as such).
WATCH_LINGER_S = 15.0
# Client-clock rule of `analyze_rollout`: how much later than the reaped helm
# process the roll-out event may be RECEIVED (watch delivery + thread wake-up).
WATCH_DELIVERY_TOLERANCE_S = 0.25
# The three `--wait` operations and the Helm revision each one produces.
WAIT_OPS = {"install": 1, "upgrade": 2, "rollback": 3}
CHECKSUM_ANNOTATION = "checksum/config"
REVISION_ANNOTATION = "deployment.kubernetes.io/revision"
# Real mode: pods get source NAT for off-node traffic (see `Cluster` bring-up).
POD_EGRESS_MASQUERADE = True
# Bytes of `kubectl get events` kept in the report when `helm install --wait` fails.
EVENTS_TAIL_BYTES = 6000
WAIT_FAIL_TIMEOUT_S = 20
WAIT_VARIANT_REAL = "backend-never-listens"
WAIT_VARIANT_FAKE = "unschedulable"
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
    """Progress line on stderr. Never raises: a closed, absent (`None`) or
    broken stderr (the SSH connection went away) must not stop the run, let
    alone its teardown."""
    stream = sys.stderr
    if stream is None:
        return
    try:
        stream.write(f"[{time.strftime('%H:%M:%S')}] [{GATE}] {msg}\n")
        stream.flush()
    except (OSError, ValueError, AttributeError):
        pass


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
    replicas = dict(values["replicas"])
    for tier in ("backend", "frontend"):
        r = replicas.get(tier)
        check(isinstance(r, int) and r >= 1, f"replicas.{tier} must be a positive integer (got {r!r})")
    return {
        "name": meta["name"],
        "version": str(meta["version"]),
        "image": values["image"],
        "message": values["message"],
        "startup_delay_s": startup,
        "probe_initial_delay_s": initial,
        "replicas": replicas,
        "frontend_port": values["frontend"]["port"],
        "backend_port": values["backend"]["port"],
        "token": values["token"],
        "cluster_domain": values["clusterDomain"],
    }


def config_checksum(message: str, token: str) -> str:
    """The chart's `checksum/config` pod-template annotation for these values
    (`printf "%s/%s" .Values.message .Values.token | sha256sum`): it names the
    pod template a Helm revision asks for."""
    return hashlib.sha256(f"{message}/{token}".encode("utf-8")).hexdigest()


def backend_host(release: str, namespace: str, cluster_domain: str) -> str:
    """The backend's ABSOLUTE Service DNS name (trailing dot: resolved as it
    stands, never expanded with the pod's or the node's search domains)."""
    return f"{release}-backend.{namespace}.svc.{cluster_domain}."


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
# `--wait` ordering: analysis of the watch evidence (pure)
# ---------------------------------------------------------------------------


def rollout_expectation(release: str, chart: dict[str, Any], op: str, message: str) -> dict[str, Any]:
    """What one `--wait` operation asks for: the pod template (by its
    `checksum/config` annotation), the Deployment revision, and the release
    Secret Helm marks `deployed` once its wait has returned."""
    revision = WAIT_OPS[op]
    return {
        "op": op,
        "deployments": release_deployments(release),
        "checksum": config_checksum(message, need(chart, "token")),
        "revision": revision,
        "record": release_secret_name(release, revision),
    }


def expectation_from_evidence(ev: dict[str, Any], op: str) -> dict[str, Any]:
    chart = need(ev, "chart")
    message = need(ev, "upgrade", "message") if op == "upgrade" else need(chart, "message")
    return rollout_expectation(need(ev, "release"), chart, op, message)


def template_checksum(obj: dict[str, Any]) -> Any:
    return (((obj.get("spec") or {}).get("template") or {}).get("metadata") or {}).get("annotations", {}).get(CHECKSUM_ANNOTATION)


def requested_rollout_gaps(
    dep: dict[str, Any], rsets: list[dict[str, Any]], pods: list[dict[str, Any]], expect: dict[str, Any]
) -> tuple[list[str], dict[str, Any]]:
    """Why `dep` is not (yet) the complete roll-out of the requested revision
    ([] when it is), plus the facts that identify the revision.

    Complete means, all in one store state: the Deployment carries the
    requested pod template; the controller has seen that spec
    (`status.observedGeneration >= metadata.generation`) and numbered it
    (`deployment.kubernetes.io/revision`); `updatedReplicas` equals
    `spec.replicas`, `readyReplicas` and `availableReplicas` are at least
    that, and condition `Available` is True; the one ReplicaSet with the
    requested template (the "new" ReplicaSet, identified by its
    `pod-template-hash`) has every replica ready and available; and that many
    of its Pods are Ready and not terminating. Pods of older ReplicaSets may
    still exist: their removal is the later settle poll's business."""
    meta, spec, status = dep.get("metadata") or {}, dep.get("spec") or {}, dep.get("status") or {}
    name = meta.get("name")
    checksum = template_checksum(dep)
    facts: dict[str, Any] = {
        "requested": checksum == expect["checksum"],
        "generation": meta.get("generation"),
        "observed_generation": status.get("observedGeneration"),
        "revision": (meta.get("annotations") or {}).get(REVISION_ANNOTATION),
        "replicas": spec.get("replicas"),
        "updated": status.get("updatedReplicas", 0),
        "ready": status.get("readyReplicas", 0),
        "available": status.get("availableReplicas", 0),
        "available_condition": condition(dep, "Available").get("status"),
        "available_since": condition(dep, "Available").get("lastTransitionTime"),
    }
    if not facts["requested"]:
        return [f"deployment {name}: pod template is not the requested one ({CHECKSUM_ANNOTATION}={str(checksum)[:12]!r})"], facts
    gaps: list[str] = []
    want = facts["replicas"]
    if not isinstance(want, int) or want < 1:
        return [f"deployment {name}: spec.replicas={want!r}"], facts
    gen, seen = facts["generation"], facts["observed_generation"]
    if not isinstance(gen, int) or not isinstance(seen, int) or seen < gen:
        gaps.append(f"deployment {name}: status.observedGeneration={seen!r} is behind metadata.generation={gen!r}")
    if facts["revision"] != str(expect["revision"]):
        gaps.append(f"deployment {name}: {REVISION_ANNOTATION}={facts['revision']!r}, want {str(expect['revision'])!r}")
    if facts["updated"] != want:
        gaps.append(f"deployment {name}: status.updatedReplicas={facts['updated']} want {want}")
    for key, field in (("ready", "readyReplicas"), ("available", "availableReplicas")):
        if not isinstance(facts[key], int) or facts[key] < want:
            gaps.append(f"deployment {name}: status.{field}={facts[key]} want {want}")
    if facts["available_condition"] != "True":
        gaps.append(f"deployment {name}: condition Available is {facts['available_condition']!r}")
    new = [
        rs
        for rs in rsets
        if owned_by(rs, dep) and template_checksum(rs) == expect["checksum"] and not (rs.get("metadata") or {}).get("deletionTimestamp")
    ]
    if len(new) != 1:
        gaps.append(f"deployment {name}: {len(new)} ReplicaSets carry the requested pod template, want 1")
        return gaps, facts
    rs = new[0]
    rs_meta, rs_status = rs.get("metadata") or {}, rs.get("status") or {}
    facts["new_replicaset"] = rs_meta.get("name")
    facts["pod_template_hash"] = (rs_meta.get("labels") or {}).get("pod-template-hash")
    if not facts["pod_template_hash"] or not str(facts["new_replicaset"]).endswith(f"-{facts['pod_template_hash']}"):
        gaps.append(f"replicaset {facts['new_replicaset']}: no pod-template-hash label matching its name ({facts['pod_template_hash']!r})")
    if (rs.get("spec") or {}).get("replicas") != want or rs_status.get("readyReplicas", 0) != want or rs_status.get("availableReplicas", 0) != want:
        gaps.append(
            f"replicaset {facts['new_replicaset']}: spec.replicas={(rs.get('spec') or {}).get('replicas')} "
            f"readyReplicas={rs_status.get('readyReplicas', 0)} availableReplicas={rs_status.get('availableReplicas', 0)}, want {want}"
        )
    ready = [
        p
        for p in pods
        if owned_by(p, rs) and not (p.get("metadata") or {}).get("deletionTimestamp") and condition(p, "Ready").get("status") == "True"
    ]
    facts["ready_pods"] = {p["metadata"]["name"]: condition(p, "Ready").get("lastTransitionTime") for p in ready}
    if len(ready) < want:
        gaps.append(f"replicaset {facts['new_replicaset']}: {len(ready)} Ready pods, want {want}")
    return gaps, facts


def replay_rollout(rollout: dict[str, Any], expect: dict[str, Any]) -> dict[str, Any]:
    """Replay a recorded watch in SERVER order (resourceVersion; arrival order
    within one revision) and note, per Deployment, the first event at which
    the requested pod template was present (`requested`) and the first at
    which its roll-out was complete (`ready`), and the first event at which
    Helm's release Secret said `deployed` (`record.deployed`)."""
    problems: list[str] = []
    streams = need(rollout, "streams")
    stream_progress: dict[str, int] = {}
    for kind in WATCH_KINDS:
        st = streams.get(kind) or {}
        if not isinstance(st.get("list_rv"), str) or not st["list_rv"].isdigit():
            problems.append(f"watch {kind}: no initial list ({st.get('error') or 'resourceVersion ' + repr(st.get('list_rv'))})")
        else:
            stream_progress[kind] = int(st["list_rv"])
            if st.get("error"):
                problems.append(f"watch {kind}: {st['error']}")
    ordered: list[tuple[int, int, dict[str, Any]]] = []
    last: dict[str, int] = {}
    for idx, event in enumerate(need(rollout, "events")):
        kind, rv, etype = event.get("kind"), event.get("rv"), event.get("type")
        if kind not in WATCH_KINDS or etype not in ("ADDED", "MODIFIED", "DELETED", "BOOKMARK") or not (isinstance(rv, str) and rv.isdigit()):
            problems.append(f"watch event #{idx} is malformed (kind={kind!r} type={etype!r} resourceVersion={rv!r})")
            continue
        rv_i = int(rv)
        if rv_i < last.get(kind, 0):
            problems.append(f"watch {kind}: resourceVersion went backwards ({rv} after {last[kind]})")
        last[kind] = rv_i
        if rv_i > stream_progress.get(kind, -1):
            stream_progress[kind] = rv_i
        if etype != "BOOKMARK":
            ordered.append((rv_i, idx, event))
    ordered.sort(key=lambda item: (item[0], item[1]))
    state: dict[str, dict[str, dict[str, Any]]] = {kind: {} for kind in WATCH_KINDS}

    def key(obj: dict[str, Any]) -> str:
        meta = obj.get("metadata") or {}
        return str(meta.get("uid") or meta.get("name"))

    for kind in WATCH_KINDS:
        for obj in need(rollout, "baseline").get(kind) or []:
            state[kind][key(obj)] = obj
    track: dict[str, dict[str, Any]] = {
        name: {"requested": None, "waited": False, "complete": False, "ready": None, "gaps": ["the Deployment does not exist"], "facts": {}}
        for name in expect["deployments"]
    }
    record: dict[str, Any] = {"name": expect["record"], "statuses": [], "deployed": None}
    common_ready: dict[str, Any] | None = None

    def observe(point: dict[str, Any] | None) -> None:
        nonlocal common_ready
        deps = by_name(list(state["deployments"].values()))
        for name, tr in track.items():
            dep = deps.get(name)
            if dep is None:
                tr["complete"] = False
                tr["ready"] = None
                tr["gaps"] = ["the Deployment does not exist"]
                tr["facts"] = {}
                continue
            gaps, facts = requested_rollout_gaps(dep, list(state["replicasets"].values()), list(state["pods"].values()), expect)
            tr["gaps"], tr["facts"] = gaps, facts
            if not facts["requested"]:
                tr["complete"] = False
                tr["ready"] = None
                continue
            if point is None:
                tr["requested"] = {"baseline": True}
                if not gaps:
                    tr["complete"] = True
                    tr["ready"] = {"baseline": True}
                continue
            if tr["requested"] is None:
                tr["requested"] = point
            if gaps:
                tr["waited"] = True
                tr["complete"] = False
                tr["ready"] = None
            else:
                if not tr["complete"]:
                    tr["complete"] = True
                    tr["ready"] = point
        if track and all(tr["complete"] for tr in track.values()):
            if common_ready is None:
                common_ready = point if point is not None else {"baseline": True}
        else:
            common_ready = None
        secret = by_name(list(state["secrets"].values())).get(expect["record"])
        status = ((secret or {}).get("metadata") or {}).get("labels", {}).get("status") if secret else None
        if status is not None and (not record["statuses"] or record["statuses"][-1] != status):
            record["statuses"].append(status)
        if status == "deployed" and record["deployed"] is None:
            record["deployed"] = point if point is not None else {"baseline": True}

    observe(None)
    for rv, _, event in ordered:
        # Once the release Secret was written as `deployed` AND all workloads
        # were simultaneously complete through that revision, later events
        # belong to post-deploy settling; if not yet complete at `deployed`,
        # keep replaying so late completion is diagnosed as an early return.
        if record["deployed"] is not None and not record["deployed"].get("baseline") and rv > int(record["deployed"]["rv"]) and common_ready is not None:
            break
        obj = event.get("object") or {}
        if event["type"] == "DELETED":
            state[event["kind"]].pop(key(obj), None)
        else:
            state[event["kind"]][key(obj)] = obj
        observe({"rv": str(rv), "t_mono": event.get("t_mono"), "t_wall": event.get("t_wall")})
    return {
        "problems": problems,
        "track": track,
        "record": record,
        "common_ready": common_ready,
        "events": len(ordered),
        "stream_progress": stream_progress,
    }


def workload_streams_progressed(replay: dict[str, Any]) -> bool:
    """Whether every workload watch stream (`deployments`, `replicasets`,
    `pods`) has observed a watch event or BOOKMARK at or past the release
    Secret's `deployed` resourceVersion."""
    deployed = replay["record"]["deployed"]
    if deployed is None or deployed.get("baseline"):
        return False
    deployed_rv = int(deployed["rv"])
    progress = replay.get("stream_progress") or {}
    return all(progress.get(kind, -1) >= deployed_rv for kind in WORKLOAD_WATCH_KINDS)


def rollout_observed(rollout: dict[str, Any], expect: dict[str, Any]) -> bool:
    """Whether the watch has already seen a common complete roll-out, Helm's
    `deployed` record, and MVCC progress through `deployed_rv` on every
    workload watch stream (`deployments`, `replicasets`, `pods`)."""
    try:
        replay = replay_rollout(rollout, expect)
    except (VerificationError, KeyError, TypeError, AttributeError, ValueError):
        return False
    return (
        replay["record"]["deployed"] is not None
        and replay["common_ready"] is not None
        and all(tr["ready"] is not None for tr in replay["track"].values())
        and workload_streams_progressed(replay)
    )


def analyze_rollout(rollout: dict[str, Any], cmd: dict[str, Any], expect: dict[str, Any]) -> dict[str, Any]:
    """EC2 for one `--wait` command (`install`, `upgrade` or `rollback`):
    `{"failures": [...], "facts": {...}}` over its recorded watch.

    OBSERVER. Before the command starts the harness lists the namespace's
    Deployments, ReplicaSets, Pods and Secrets and opens one watch per kind
    from that list's resourceVersion; the watches are closed only after the
    command has exited. Each event is stored with the object's
    resourceVersion and with this process's `time.monotonic()` at receipt.
    RustKube's resourceVersion is ONE store-wide MVCC revision shared by all
    kinds (`rk-store-api::Revision`, like an etcd revision), so sorting the
    four streams by it reproduces the order in which the server committed
    the writes; `replay_rollout` rebuilds the namespace state after each one.

    REQUESTED REVISION. The pod template the command asks for is named by
    its `checksum/config` annotation (`config_checksum` of the message the
    command sets). `requested_rollout_gaps` defines "rolled out" for it:
    generation observed, the Deployment revision number, updated / ready /
    available replica counts, condition `Available`, and the new ReplicaSet
    (reported with its `pod-template-hash`) with all its Pods Ready.

    PROVEN ORDER (server revisions only, no clock, no tolerance):

        rv(template applied)  <  rv(roll-out complete)  <  rv(release Secret `status=deployed`)

    for every Deployment of the release. Helm stores `status=deployed` in
    `sh.helm.release.v1.<release>.v<N>` only after its wait has returned,
    and a process cannot write after it has exited. So the strict order
    proves that the server had committed the complete roll-out of the
    requested revision before Helm's wait returned, hence no later than the
    command's exit. Equal revisions prove nothing and fail. The roll-out must
    also have been incomplete in at least one state after the template was
    applied (there was something to wait for), and neither the template nor
    the `deployed` record may predate the watch.

    CLOCK RULES (corroboration; server and harness run on the same node):
      * client clock: the event completing the roll-out must have been
        RECEIVED no later than `WATCH_DELIVERY_TOLERANCE_S` after the harness
        reaped the command (`m_end`, same monotonic clock). The tolerance
        only absorbs watch delivery and thread wake-up. A slow observer can
        turn a pass into a failure, never a failure into a pass: the order
        itself comes from the revisions above.
      * server timestamps: `Available.lastTransitionTime` and the new Pods'
        `Ready.lastTransitionTime` must not be later than the command's
        wall-clock exit `t_end`. The server truncates them to whole seconds
        (never later than the real transition), so no tolerance is given and
        an early return of a second or more is caught by this rule alone.
    """
    failures: list[str] = []
    m_start, m_end, t_end = need(cmd, "m_start"), need(cmd, "m_end"), need(cmd, "t_end")
    replay = replay_rollout(rollout, expect)
    failures += replay["problems"]
    streams = need(rollout, "streams")
    for kind in WATCH_KINDS:
        opened = (streams.get(kind) or {}).get("opened_mono")
        if not isinstance(opened, (int, float)) or opened > m_start:
            failures.append(f"watch {kind}: the stream was not open before the command started")
    record = replay["record"]
    revision = expect["revision"]
    deployed = record["deployed"]
    common_ready = replay["common_ready"]
    facts: dict[str, Any] = {
        "op": expect["op"],
        "requested_checksum": expect["checksum"],
        "record": {"name": record["name"], "statuses": record["statuses"], "deployed_rv": (deployed or {}).get("rv")},
        "common_ready_rv": (common_ready or {}).get("rv"),
        "stream_progress": {k: str(v) for k, v in replay["stream_progress"].items()},
        "watch_events": replay["events"],
        "deployments": {},
    }
    if deployed is None:
        failures.append(f"release Secret {record['name']} was never observed with status 'deployed' (statuses seen: {record['statuses']})")
    elif deployed.get("baseline"):
        failures.append(f"release Secret {record['name']} was already 'deployed' before the command started")
        deployed = None
    if deployed is not None:
        deployed_rv = int(deployed["rv"])
        for kind in WORKLOAD_WATCH_KINDS:
            prog = replay["stream_progress"].get(kind)
            if prog is None or prog < deployed_rv:
                failures.append(
                    f"watch {kind}: stream progress resourceVersion {prog} did not reach release Secret 'deployed' "
                    f"resourceVersion {deployed_rv} (an earlier readiness loss could still be undelivered)"
                )
    for name, tr in replay["track"].items():
        ready, requested = tr["ready"], tr["requested"]
        info: dict[str, Any] = {k: v for k, v in tr["facts"].items() if k != "requested"}
        facts["deployments"][name] = info
        if requested is None:
            failures.append(f"deployment {name}: the requested pod template was never applied ({'; '.join(tr['gaps'])})")
            continue
        if requested.get("baseline"):
            failures.append(f"deployment {name}: the requested pod template was already there before the command started (nothing was requested)")
            continue
        info["requested_rv"] = requested["rv"]
        if ready is None:
            failures.append(f"deployment {name}: revision {revision} was not rolled out when the watch stopped: {'; '.join(tr['gaps'])}")
            continue
        info.update(ready_rv=ready["rv"], waited_s=round(ready["t_mono"] - requested["t_mono"], 3), ready_before_exit_s=round(m_end - ready["t_mono"], 3))
        if not tr["waited"]:
            failures.append(f"deployment {name}: revision {revision} was rolled out by the very write that requested it (nothing to wait for)")
        if not int(requested["rv"]) < int(ready["rv"]):
            failures.append(
                f"deployment {name}: revision {revision} was ready at resourceVersion {ready['rv']}, "
                f"not strictly after its template was requested at resourceVersion {requested['rv']}"
            )
        if deployed is not None and not int(ready["rv"]) < int(deployed["rv"]):
            failures.append(
                f"deployment {name}: helm recorded revision {revision} as deployed at resourceVersion {deployed['rv']}, "
                f"before its roll-out was complete at resourceVersion {ready['rv']} (--wait returned early)"
            )
        if ready["t_mono"] - m_end > WATCH_DELIVERY_TOLERANCE_S:
            failures.append(
                f"deployment {name}: the roll-out of revision {revision} was first observed {ready['t_mono'] - m_end:.3f}s "
                f"after helm exited (tolerance {WATCH_DELIVERY_TOLERANCE_S}s)"
            )
        stamps = {"condition Available": info.get("available_since"), **{f"pod {p} Ready": at for p, at in (info.get("ready_pods") or {}).items()}}
        for what, stamp in stamps.items():
            try:
                late = parse_k8s_time(stamp) > t_end
            except VerificationError as exc:
                failures.append(f"deployment {name}: {what} has no usable lastTransitionTime ({exc})")
                continue
            if late:
                failures.append(f"deployment {name}: {what} since {stamp}, after helm exited at {ts_utc(t_end)}")
    if common_ready is None:
        failures.append(
            f"revision {revision}: deployments {list(replay['track'])} were not simultaneously complete through release Secret 'deployed'"
        )
    elif common_ready.get("baseline"):
        failures.append(f"revision {revision}: deployments were already complete before the command started")
    elif deployed is not None and not int(common_ready["rv"]) < int(deployed["rv"]):
        failures.append(
            f"revision {revision}: deployments reached a common complete state at resourceVersion {common_ready['rv']}, "
            f"not before helm recorded status 'deployed' at resourceVersion {deployed['rv']} (--wait returned early)"
        )
    return {"failures": failures, "facts": facts}


def ts_utc(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(epoch)) + f"{epoch % 1:.3f}"[1:] + "Z"


def check_waited_command(ev: dict[str, Any], op: str) -> list[str]:
    """The parts of EC2 common to `install`, `upgrade` and `rollback`."""
    step = need(ev, op)
    cmd = need(step, "cmd")
    if not cmd_ok(cmd):
        return [f"helm {op} --wait failed: {describe_cmd(cmd)}"]
    out = []
    if "--wait" not in need(cmd, "argv"):
        out.append(f"the recorded {op} did not pass --wait")
    min_wait = need(step, "min_wait_s")
    if need(cmd, "duration_s") < min_wait:
        out.append(f"helm {op} --wait returned after {cmd['duration_s']:.2f}s, before the chart's readiness delay of {min_wait}s")
    return out + analyze_rollout(need(step, "rollout"), cmd, expectation_from_evidence(ev, op))["failures"]


def wait_ordering_facts(ev: dict[str, Any]) -> dict[str, Any]:
    """Per `--wait` operation, the facts `analyze_rollout` derived (report)."""
    out: dict[str, Any] = {}
    for op in WAIT_OPS:
        try:
            out[op] = analyze_rollout(need(ev, op, "rollout"), need(ev, op, "cmd"), expectation_from_evidence(ev, op))["facts"]
        except (VerificationError, KeyError, IndexError, TypeError, AttributeError, ValueError) as exc:
            out[op] = {"unavailable": f"{type(exc).__name__}: {exc}"}
    return out


# ---------------------------------------------------------------------------
# Checks over recorded evidence (pure; one list of failures each)
# ---------------------------------------------------------------------------


def check_helm_version(ev: dict[str, Any]) -> list[str]:
    want = need(ev, "helm", "version")
    if not cmd_ok(need(ev, "helm_version")):
        return [f"helm version failed: {describe_cmd(ev['helm_version'])}"]
    got = need(ev, "helm_version", "stdout").strip()
    out = []
    if got != want:
        out.append(f"helm reports version {got!r}, pinned {want!r}")
    if not want.startswith(f"v{need(ev, 'helm', 'slot')}."):
        out.append(f"pinned helm {want} is not a {ev['helm']['slot']}.x release")
    return out


def check_install_wait(ev: dict[str, Any]) -> list[str]:
    """EC2: `install --wait` returned only after the release was rolled out
    (`analyze_rollout`), which took at least the chart's readiness delay."""
    out = check_waited_command(ev, "install")
    ins = need(ev, "install")
    cmd = need(ins, "cmd")
    if not cmd_ok(cmd):
        return out
    if "STATUS: deployed" not in cmd.get("stdout", ""):
        out.append("helm install did not print STATUS: deployed")
    returned = need(cmd, "t_end")
    min_wait = need(ins, "min_wait_s")
    # A second, independent read: the namespace as listed right after helm exited.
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
    return out


def check_upgrade_wait(ev: dict[str, Any]) -> list[str]:
    """EC2: `upgrade --wait` returned only after revision 2 was rolled out."""
    return check_waited_command(ev, "upgrade")


def check_rollback_wait(ev: dict[str, Any]) -> list[str]:
    """EC2: `rollback --wait` returned only after revision 3 (revision 1's
    content) was rolled out."""
    return check_waited_command(ev, "rollback")


def container_running(pod: dict[str, Any]) -> bool:
    """Every container of the pod has a started, running process."""
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    wanted = len((pod.get("spec") or {}).get("containers") or []) or 1
    return (
        (pod.get("status") or {}).get("phase") == "Running"
        and len(statuses) >= wanted
        and all(isinstance((c.get("state") or {}).get("running"), dict) for c in statuses)
    )


def probe_failure_events(events: list[dict[str, Any]], pod: dict[str, Any]) -> list[str]:
    """Messages of the `Unhealthy` readiness-probe events recorded for `pod`."""
    meta = pod.get("metadata") or {}
    out = []
    for event in events:
        ref = event.get("involvedObject") or event.get("regarding") or {}
        message = event.get("message") or event.get("note") or ""
        if ref.get("kind") != "Pod" or ref.get("name") != meta.get("name") or ref.get("uid") not in (None, meta.get("uid")):
            continue
        if event.get("reason") == "Unhealthy" and message.startswith("Readiness probe failed"):
            out.append(message)
    return out


def check_wait_timeout(ev: dict[str, Any]) -> list[str]:
    """EC2: when readiness is impossible `--wait` fails with the timeout.

    With real containers the control is only valid if the READINESS PROBE is
    what kept the release from becoming ready: both workloads must have a
    running container, the backend's readiness probe must be recorded as
    failing (`Unhealthy` event), and NEITHER Deployment may be Available. A
    pod that was never scheduled, or whose image never started, would time
    out as well and proves nothing about probes. (The fake runtime answers
    every exec probe, so the pre-flight makes the pods unschedulable and
    requires exactly that.)"""
    wt = need(ev, "wait_timeout")
    cmd = need(wt, "cmd")
    timeout_s = need(wt, "timeout_s")
    variant = need(wt, "variant")
    out = []
    if cmd.get("timed_out"):
        return [f"helm install --wait hung past its own --timeout: {describe_cmd(cmd)}"]
    if cmd.get("rc") == 0:
        out.append("helm install --wait succeeded although readiness is impossible")
    if TIMEOUT_TEXT not in (cmd.get("stderr") or ""):
        out.append(f"helm did not report the timeout ({TIMEOUT_TEXT!r}): {describe_cmd(cmd)}")
    if need(cmd, "duration_s") < timeout_s - 0.5:
        out.append(f"helm gave up after {cmd['duration_s']:.2f}s, before its --timeout of {timeout_s}s")
    want_variant = WAIT_VARIANT_REAL if need(ev, "mode") == MODE_REAL else WAIT_VARIANT_FAKE
    if variant != want_variant:
        out.append(f"the impossible-readiness control ran variant {variant!r}, want {want_variant!r} in mode {ev['mode']!r}")
    snap = need(wt, "at_return")
    if snap.get("errors"):
        out.append(f"snapshot at the timeout is incomplete: {snap['errors']}")
    deps = by_name(need(snap, "objects", "deployments"))
    names = release_deployments(need(wt, "release"))
    if any(n not in deps for n in names):
        out.append(f"the timed-out install did not create its Deployments {names}")
    else:
        for name in names:
            tier = "backend" if name.endswith("-backend") else "frontend"
            want_replicas = need(ev, "chart", "replicas", tier)
            if not isinstance(want_replicas, int) or want_replicas < 1:
                out.append(f"chart replicas.{tier} is {want_replicas!r}, want a positive integer")
                continue
            dep, _, pods = current_pods(snap, name)
            status = dep.get("status") or {}
            if condition(dep, "Available").get("status") == "True" or status.get("availableReplicas", 0) or status.get("readyReplicas", 0):
                out.append(f"deployment {name} was Available at the timeout although its readiness is impossible")
            spec_replicas = dep.get("spec", {}).get("replicas")
            if spec_replicas != want_replicas:
                out.append(f"deployment {name} had spec.replicas={spec_replicas!r} at the timeout, want {want_replicas}")
            if len(pods) != want_replicas:
                out.append(f"deployment {name} had {len(pods)} pods at the timeout, want {want_replicas}: the timeout was not caused by readiness")
                continue
            for pod in pods:
                pname = pod["metadata"]["name"]
                ready_status = condition(pod, "Ready").get("status")
                if ready_status == "True":
                    out.append(f"pod {pname} was Ready at the timeout")
                elif variant == WAIT_VARIANT_REAL and ready_status != "False":
                    out.append(f"pod {pname} has Ready condition {ready_status!r} at the timeout, want 'False'")
                if variant == WAIT_VARIANT_REAL and not container_running(pod):
                    out.append(
                        f"pod {pname} had no running container at the timeout (phase {(pod.get('status') or {}).get('phase')!r}): "
                        "the timeout was not caused by the readiness probe"
                    )
                if variant == WAIT_VARIANT_FAKE and ((pod.get("spec") or {}).get("nodeName") or (pod.get("status") or {}).get("phase") != "Pending"):
                    out.append(f"pod {pname} was scheduled although its nodeSelector matches no node")
            if variant == WAIT_VARIANT_REAL and name.endswith("-backend"):
                listing = need(wt, "events")
                if not cmd_ok(listing):
                    out.append(f"kubectl get events failed at the timeout: {describe_cmd(listing)}")
                else:
                    items = need(listing, "json", "items")
                    for pod in pods:
                        if not probe_failure_events(items, pod):
                            out.append(f"no `Unhealthy` (Readiness probe failed) event was recorded for backend pod {pod['metadata']['name']}")
    if not cmd_ok(need(wt, "status")):
        out.append(f"helm status after the timeout failed: {describe_cmd(wt['status'])}")
    elif need(wt, "status", "json", "info", "status") != "failed":
        out.append(f"release status after the timeout is {wt['status']['json']['info']['status']!r}, want 'failed'")
    un = need(wt, "uninstall")
    if not cmd_ok(un):
        out.append(f"helm uninstall --wait of the failed release failed: {describe_cmd(un)}")
    if not need(wt, "settle", "ok"):
        out.append(f"objects of the failed release were still present {wt['settle'].get('timeout_s')}s after uninstall --wait")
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
    if not cmd_ok(need(rs, "helm_list")):
        out.append(f"helm list failed: {describe_cmd(rs['helm_list'])}")
    else:
        lst = need(rs, "helm_list", "json")
        if [(r.get("name"), r.get("namespace"), str(r.get("revision")), r.get("status"), r.get("chart")) for r in lst] != [
            (release, ns, "1", "deployed", chart_ref)
        ]:
            out.append(f"helm list disagrees with the release Secret: {lst}")
    if not cmd_ok(need(rs, "helm_status")):
        out.append(f"helm status failed: {describe_cmd(rs['helm_status'])}")
    else:
        status = need(rs, "helm_status", "json")
        if (status.get("name"), status.get("version"), status.get("info", {}).get("status")) != (release, 1, "deployed"):
            out.append("helm status disagrees with the release Secret")
        if status.get("info", {}).get("last_deployed") != rel.get("info", {}).get("last_deployed"):
            out.append("helm status last_deployed differs from the release Secret payload")
    if not cmd_ok(need(rs, "helm_history")):
        out.append(f"helm history failed: {describe_cmd(rs['helm_history'])}")
    else:
        hist = need(rs, "helm_history", "json")
        if [(h.get("revision"), h.get("status"), h.get("chart")) for h in hist] != [(1, "deployed", chart_ref)]:
            out.append(f"helm history disagrees with the release Secret: {hist}")
    if not cmd_ok(need(rs, "helm_get_manifest")):
        out.append(f"helm get manifest failed: {describe_cmd(rs['helm_get_manifest'])}")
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
    listing = need(ev, "release_secret", "kubectl_owner_helm")
    if not cmd_ok(listing):
        return [f"kubectl get secret -l owner=helm failed: {describe_cmd(listing)}"]
    recorded = decode_release(need(listing, "json", "items", 0)).get("apply_method")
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
    """`upgrade` rolls the Deployments, changes the ConfigMap, adds revision 2
    (after the settle poll: old ReplicaSets scaled down, old Pods collected;
    that the roll-out was complete at helm's exit is `check_upgrade_wait`)."""
    up = need(ev, "upgrade")
    cmd = need(up, "cmd")
    if not cmd_ok(cmd):
        return [f"helm upgrade --wait failed: {describe_cmd(cmd)}"]
    release = need(ev, "release")
    out = []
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
    if not cmd_ok(need(up, "history")):
        out.append(f"helm history after upgrade failed: {describe_cmd(up['history'])}")
    elif history_statuses(up["history"]) != ["superseded", "deployed"]:
        out.append(f"helm history after upgrade: {history_statuses(up['history'])}, want ['superseded', 'deployed']")
    if not cmd_ok(need(up, "status")):
        out.append(f"helm status after upgrade failed: {describe_cmd(up['status'])}")
    elif need(up, "status", "json", "version") != 2:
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
    oob_cmds = need(ev, "out_of_band", "cmds")
    if not isinstance(oob_cmds, list) or len(oob_cmds) < 3:
        out.append("out-of-band edit commands were not recorded")
    for cmd in oob_cmds:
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
    if not cmd_ok(need(cf, "history")):
        out.append(f"helm history after the conflict failed: {describe_cmd(cf['history'])}")
    elif history_statuses(cf["history"])[-1:] != ["failed"]:
        out.append(f"helm history after the conflict ends with {history_statuses(cf['history'])[-1:]}, want ['failed']")
    forced = need(cf, "forced")
    if not cmd_ok(forced):
        out.append(f"helm upgrade --force-conflicts failed: {describe_cmd(forced)}")
    if not need(cf, "settle", "ok"):
        out.append(f"forced upgrade did not settle within {cf['settle'].get('timeout_s')}s")
    cm2 = by_name(need(cf, "after_forced", "objects", "configmaps")).get(f"{release}-config", {})
    if cm2.get("data", {}).get("message") != need(cf, "forced_value"):
        out.append(f"after --force-conflicts data.message is {cm2.get('data', {}).get('message')!r}")
    if not manager_owns(cm2, "helm", "Apply", "f:data", "f:message"):
        out.append("after --force-conflicts helm (Apply) does not own data.message")
    if manager_owns(cm2, FIELD_MANAGER_OOB, "Update", "f:data", "f:message"):
        out.append(f"after --force-conflicts {FIELD_MANAGER_OOB!r} still owns data.message")
    return out


def manifest_message(manifest: str) -> list[str]:
    """Values of the ConfigMap's `message` key in a rendered chart manifest."""
    return re.findall(r'^  message: "?([^"\n]*)"?$', manifest, re.M)


def stored_manifest_failures(rb: dict[str, Any], message_1: str, message_2: str) -> list[str]:
    """Revisions 1, 2 and 3 as `helm get manifest --revision N` returns them:
    every read must SUCCEED with a non-empty manifest before anything is
    compared (a failed read prints nothing, and nothing differs from
    everything); revision 2 carries the upgraded value, revisions 1 and 3
    the original one, and revision 3 equals revision 1."""
    out = []
    texts: dict[int, str] = {}
    for n in (1, 2, 3):
        cmd = need(rb, f"manifest_{n}")
        text = cmd.get("stdout") or ""
        if not cmd_ok(cmd):
            out.append(f"helm get manifest --revision {n} failed: {describe_cmd(cmd)}")
        elif not text.strip() or re.search(r"^kind: Deployment$", text, re.M) is None:
            out.append(f"helm get manifest --revision {n} returned no chart manifest")
        else:
            texts[n] = text
    if len(texts) != 3:
        return out
    for n, want in ((1, message_1), (2, message_2), (3, message_1)):
        got = manifest_message(texts[n])
        if got != [want]:
            out.append(f"revision {n}'s manifest has ConfigMap message {got}, want [{want!r}]")
    if texts[1] != texts[3]:
        out.append("helm get manifest --revision 3 differs from revision 1")
    if texts[1] == texts[2]:
        out.append("revision 2's manifest equals revision 1's (the upgrade changed nothing)")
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
    if not cmd_ok(need(rb, "history")):
        out.append(f"helm history after rollback failed: {describe_cmd(rb['history'])}")
    else:
        hist = need(rb, "history", "json")
        if [h.get("status") for h in hist] != ["superseded", "superseded", "deployed"]:
            out.append(f"helm history after rollback: {[h.get('status') for h in hist]}")
        elif hist[2].get("revision") != 3 or hist[2].get("description") != "Rollback to 1":
            out.append(f"revision 3 is not the rollback to 1: {hist[2]}")
    out += stored_manifest_failures(rb, need(ev, "chart", "message"), need(ev, "upgrade", "message"))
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


def owned_workload_gaps(snap: dict[str, Any], release: str) -> list[str]:
    """What is missing for `snap` to show a healthy release whose uninstall
    exercises garbage collection: every Deployment rolled out, owning a
    ReplicaSet that owns Ready Pods ([] when nothing is missing)."""
    out = []
    if snap.get("errors"):
        out.append(f"snapshot is incomplete: {snap['errors']}")
    for name in release_deployments(release):
        dep, rsets, pods = current_pods(snap, name)
        out += deployment_unavailable_reasons(dep)
        if not rsets:
            out.append(f"deployment {name} owns no ReplicaSet (nothing to garbage-collect)")
        if not pods or any(condition(p, "Ready").get("status") != "True" for p in pods):
            out.append(f"deployment {name} has no Ready pods owned through its ReplicaSet (nothing to garbage-collect)")
    return out


def release_not_found(cmd: dict[str, Any]) -> bool:
    """`helm status` failed BECAUSE the release does not exist (any other
    failure, an unreachable server for one, is not evidence of that)."""
    return cmd.get("rc") == 1 and not cmd.get("timed_out") and "Error: release: not found" in (cmd.get("stderr") or "")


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
    out += [f"before uninstall --keep-history: {m}" for m in owned_workload_gaps(need(un, "before"), release)]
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
    hist_before = need(un, "history_before")
    if not cmd_ok(hist_before):
        out.append(f"helm history before uninstall failed: {describe_cmd(hist_before)}")
    else:
        revisions = len(need(hist_before, "json"))
        if revisions < 3:
            out.append(f"helm history before uninstall has {revisions} revisions, want at least 3")
        else:
            want_names = sorted(release_secret_name(release, n) for n in range(1, revisions + 1))
            if sorted(kept) != want_names:
                out.append(f"--keep-history kept release Secrets {sorted(kept)}, want {want_names}")
            elif kept[release_secret_name(release, revisions)] != "uninstalled":
                out.append(f"latest release Secret status is {kept[release_secret_name(release, revisions)]!r}, want 'uninstalled'")
    if not cmd_ok(need(keep, "status")):
        out.append(f"helm status after --keep-history failed: {describe_cmd(keep['status'])}")
    elif need(keep, "status", "json", "info", "status") != "uninstalled":
        out.append("helm status after --keep-history is not 'uninstalled'")
    if not cmd_ok(need(keep, "history")):
        out.append(f"helm history after --keep-history failed: {describe_cmd(keep['history'])}")
    elif history_statuses(keep["history"])[-1:] != ["uninstalled"]:
        out.append("helm history after --keep-history does not end with 'uninstalled'")
    if not cmd_ok(need(keep, "list_uninstalled")):
        out.append(f"helm list --uninstalled after --keep-history failed: {describe_cmd(keep['list_uninstalled'])}")
    elif [r.get("name") for r in need(keep, "list_uninstalled", "json")] != [release]:
        out.append("helm list --uninstalled does not show the release")
    purge = need(un, "purge")
    if not cmd_ok(need(purge, "cmd")):
        out.append(f"helm uninstall (purge) failed: {describe_cmd(purge['cmd'])}")
    if not need(purge, "settle", "ok"):
        out.append(f"objects were still present {purge['settle'].get('timeout_s')}s after uninstall purge")
    listing = need(purge, "kubectl_owner_helm")
    if not cmd_ok(listing) or need(listing, "json", "items"):
        out.append("release Secrets are still listed by kubectl get secret -l owner=helm after the purge")
    if not release_not_found(need(purge, "status")):
        out.append(f"helm status does not say the release is gone after the purge: {describe_cmd(purge['status'])}")
    for key in ("list", "list_uninstalled"):
        lcmd = need(purge, key)
        if not cmd_ok(lcmd):
            out.append(f"helm {key} after the purge failed: {describe_cmd(lcmd)}")
        elif need(lcmd, "json") != []:
            out.append("helm list still shows the release after the purge")
    left = leftovers(need(purge, "final"))
    if left:
        out.append(f"the namespace is not empty after uninstall: {left}")
    return out


def check_plain_uninstall(ev: dict[str, Any]) -> list[str]:
    """EC3: plain `helm uninstall --wait` of a DEPLOYED, healthy release (a
    fresh one, with its ReplicaSets and Ready Pods shown to exist) leaves
    nothing in the namespace: no chart object, ReplicaSet or Pod, and no
    release Secret."""
    pu = need(ev, "plain_uninstall")
    release = need(pu, "release")
    install = need(pu, "install")
    if not cmd_ok(install):
        return [f"helm install --wait of the release to uninstall failed: {describe_cmd(install)}"]
    out = [f"before uninstall: {m}" for m in owned_workload_gaps(need(pu, "before"), release)]
    before = need(pu, "before")
    for kind, names in chart_objects(release).items():
        have = by_name(need(before, "objects", kind))
        out += [f"before uninstall: {kind}/{n} is missing" for n in names if n not in have]
    statuses = {
        s["metadata"]["name"]: (s["metadata"].get("labels") or {}).get("status")
        for s in need(before, "objects", "secrets")
        if s.get("type") == RELEASE_SECRET_TYPE
    }
    if statuses != {release_secret_name(release, 1): "deployed"}:
        out.append(f"before uninstall the release was not deployed at revision 1: {statuses}")
    if not cmd_ok(need(pu, "status_before")):
        out.append(f"helm status before uninstall failed: {describe_cmd(pu['status_before'])}")
    elif need(pu, "status_before", "json", "info", "status") != "deployed":
        out.append(f"helm status before uninstall is {pu['status_before']['json']['info']['status']!r}, want 'deployed'")
    cmd = need(pu, "cmd")
    if not cmd_ok(cmd):
        return out + [f"helm uninstall --wait failed: {describe_cmd(cmd)}"]
    if "--wait" not in need(cmd, "argv") or "--keep-history" in cmd["argv"]:
        out.append("the recorded uninstall was not a plain `uninstall --wait`")
    if not need(pu, "settle", "ok"):
        out.append(f"objects were still present {pu['settle'].get('timeout_s')}s after uninstall --wait")
    left = leftovers(need(pu, "final"))
    if left:
        out.append(f"the namespace is not empty after uninstall: {left}")
    listing = need(pu, "kubectl_owner_helm")
    if not cmd_ok(listing) or need(listing, "json", "items"):
        out.append("release Secrets are still listed by kubectl get secret -l owner=helm after uninstall")
    if not release_not_found(need(pu, "status")):
        out.append(f"helm status does not say the release is gone after uninstall: {describe_cmd(pu['status'])}")
    for key in ("list", "list_uninstalled"):
        lcmd = need(pu, key)
        if not cmd_ok(lcmd):
            out.append(f"helm {key} after uninstall failed: {describe_cmd(lcmd)}")
        elif need(lcmd, "json") != []:
            out.append("helm list still shows the release after uninstall")
    return out


def parse_wget_connect(text: str) -> dict[str, Any] | None:
    """The address BusyBox `wget` connected to, from its own progress output
    (`Connecting to <host[:port]> (<ip>:<port>)`; the last line wins: it is
    the attempt that produced the saved file)."""
    found = re.findall(r"^Connecting to (\S+) \((\d{1,3}(?:\.\d{1,3}){3}):(\d+)\)\s*$", text or "", re.M)
    if not found:
        return None
    host, ip, port = found[-1]
    return {"host": host, "ip": ip, "port": int(port)}


def parse_backend_probe(text: str) -> dict[str, Any] | None:
    """Parse the frontend's atomic `/backend-probe` record bundling wget's
    peer connect output and the fetched payload from ONE successful fetch."""
    if not isinstance(text, str):
        return None
    m = re.fullmatch(r"===CONNECT===\n(.*?)\n===PAYLOAD===\n(.*)", text, re.S)
    if m is None:
        return None
    connect_raw, payload_raw = m.group(1), m.group(2)
    return {"connect_raw": connect_raw, "connect": parse_wget_connect(connect_raw), "payload": payload_raw.strip()}


def check_cross_pod(ev: dict[str, Any]) -> list[str]:
    """EC2 (real containers only): the Ready frontend fetched the backend's
    payload THROUGH THE BACKEND SERVICE. The frontend's probe bundles both
    wget's peer connect record and the fetched payload from ONE successful
    invocation into one atomically renamed file (`/backend-probe`), read in
    ONE HTTP request; the address it connected to must be the Service's
    `spec.clusterIP` (not a pod IP that DNS might have handed out behind a
    broken proxy), reached under the absolute Service DNS name."""
    if need(ev, "mode") != MODE_REAL:
        raise VerificationError("cross-pod traffic can only be judged with real containers")
    want_host = backend_host(need(ev, "release"), need(ev, "namespace"), need(ev, "chart", "cluster_domain"))
    stage_snaps = {"install": ("install", "at_return"), "upgrade": ("upgrade", "settled"), "rollback": ("rollback", "settled")}
    out = []
    for stage, want in need(ev, "cross_pod", "expected").items():
        got = need(ev, "cross_pod", "observed").get(stage) or {}
        parsed = parse_backend_probe(got.get("body") or "") if got.get("status") == 200 else None
        if parsed is None:
            out.append(f"{stage}: frontend did not serve a valid atomic probe record ({got.get('status')!r} {str(got.get('body'))[:120]!r})")
        elif parsed["payload"] != want:
            out.append(f"{stage}: frontend served {got.get('status')!r} {parsed['payload']!r} for the backend payload, want {want!r}")
        if not got.get("backend_endpoint_ready"):
            out.append(f"{stage}: the backend Service has no ready EndpointSlice endpoint for the backend pod")
        service = got.get("backend_service") or {}
        cluster_ip, port = service.get("cluster_ip"), service.get("port")
        used = parsed["connect"] if parsed is not None else None
        if not isinstance(cluster_ip, str) or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", cluster_ip) is None:
            out.append(f"{stage}: the backend Service has no ClusterIP ({cluster_ip!r})")
        elif used is None:
            out.append(f"{stage}: the frontend did not record the address its fetch connected to ({got.get('status')!r} {str(got.get('body'))[:120]!r})")
        else:
            if stage in stage_snaps:
                snap_svc = by_name((ev.get(stage_snaps[stage][0]) or {}).get(stage_snaps[stage][1], {}).get("objects", {}).get("services") or {}).get(
                    f"{ev['release']}-backend"
                )
                snap_ip = ((snap_svc or {}).get("spec") or {}).get("clusterIP")
                if snap_ip and snap_ip != cluster_ip:
                    out.append(f"{stage}: recorded Service ClusterIP {cluster_ip!r} differs from snapshot spec.clusterIP {snap_ip!r}")
            if used["ip"] != cluster_ip or used["port"] != port:
                out.append(
                    f"{stage}: the frontend's fetch connected to {used['ip']}:{used['port']}, "
                    f"not to the backend Service ClusterIP {cluster_ip}:{port}"
                )
            backend_pod_ips = got.get("backend_pod_ips") or []
            if not backend_pod_ips:
                out.append(f"{stage}: no backend pod IP was recorded to rule out a direct pod connection")
            elif used["ip"] in backend_pod_ips:
                out.append(f"{stage}: the frontend's fetch connected to the backend pod IP {used['ip']} directly")
            host = need(got, "backend_host")
            if host != want_host or not host.endswith(".") or used["host"] not in (want_host, f"{want_host}:{port}"):
                out.append(f"{stage}: the frontend connected to {used['host']!r}, want the absolute Service name {want_host!r}")
    if set(need(ev, "cross_pod", "expected")) != {"install", "upgrade", "rollback"}:
        out.append("cross-pod payload was not recorded after install, upgrade and rollback")
    return out


# (id, exit criterion or None, helm slots, modes, function)
CHECKS: tuple[tuple[str, str | None, tuple[str, ...], tuple[str, ...], Callable[[dict[str, Any]], list[str]]], ...] = (
    ("helm-version-pinned", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_helm_version),
    ("install-wait-observes-readiness", "EC2", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_install_wait),
    ("upgrade-wait-observes-readiness", "EC2", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_upgrade_wait),
    ("rollback-wait-observes-readiness", "EC2", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_rollback_wait),
    ("cross-pod-service-traffic", "EC2", HELM_SLOTS, (MODE_REAL,), check_cross_pod),
    ("wait-fails-with-timeout", "EC2", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_wait_timeout),
    ("release-secret-stored-and-listed", "EC1", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_release_secret),
    ("apply-method", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_apply_method),
    ("upgrade-rolls-deployments", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_upgrade),
    ("out-of-band-fields-preserved", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_out_of_band),
    ("rollback-restores-revision-1", None, HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_rollback),
    ("ssa-conflict-like-upstream", None, ("4",), (MODE_REAL, MODE_FAKE), check_conflict),
    ("uninstall-leaves-no-orphans", "EC3", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_uninstall),
    ("plain-uninstall-leaves-no-orphans", "EC3", HELM_SLOTS, (MODE_REAL, MODE_FAKE), check_plain_uninstall),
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
            uid=meta.get("uid"),
            phase=status.get("phase"),
            created=meta.get("creationTimestamp"),
            ready=ready.get("status"),
            ready_since=ready.get("lastTransitionTime"),
            pod_ip=status.get("podIP"),
            containers=[
                {
                    "name": cs.get("name"),
                    "ready": cs.get("ready"),
                    "state": sorted((cs.get("state") or {}).keys()),
                    "running": isinstance((cs.get("state") or {}).get("running"), dict),
                }
                for cs in (status.get("containerStatuses") or [])
            ],
        )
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


def summarize_watch_object(kind: str, obj: dict[str, Any]) -> dict[str, Any]:
    """One line of a watch timeline: the facts `requested_rollout_gaps` reads."""
    meta, spec, status = obj.get("metadata") or {}, obj.get("spec") or {}, obj.get("status") or {}
    out: dict[str, Any] = {"name": meta.get("name")}
    if meta.get("deletionTimestamp"):
        out["terminating"] = True
    if kind in ("deployments", "replicasets"):
        out.update(
            checksum=str(template_checksum(obj) or "")[:12], revision=(meta.get("annotations") or {}).get(REVISION_ANNOTATION),
            spec_replicas=spec.get("replicas"), ready=status.get("readyReplicas", 0), available=status.get("availableReplicas", 0),
        )  # fmt: skip
    if kind == "deployments":
        out.update(
            generation=meta.get("generation"), observed=status.get("observedGeneration"), updated=status.get("updatedReplicas", 0),
            available_condition=condition(obj, "Available").get("status"), available_since=condition(obj, "Available").get("lastTransitionTime"),
        )  # fmt: skip
    elif kind == "replicasets":
        out["pod_template_hash"] = (meta.get("labels") or {}).get("pod-template-hash")
    elif kind == "pods":
        ready = condition(obj, "Ready")
        out.update(phase=status.get("phase"), ready=ready.get("status"), ready_since=ready.get("lastTransitionTime"), owners=[r.get("name") for r in meta.get("ownerReferences") or []])
    elif kind == "secrets":
        out.update(type=obj.get("type"), release_status=(meta.get("labels") or {}).get("status"))
    return out


def compact_rollout(rollout: dict[str, Any]) -> dict[str, Any]:
    """Report form of a recorded watch: per event its kind, type,
    resourceVersion, receipt time relative to the watch's start, and the
    object's summary (server order)."""
    t0 = rollout.get("t0_mono") or 0.0

    def order(event: dict[str, Any]) -> tuple[int, float]:
        rv = event.get("rv")
        return (int(rv) if isinstance(rv, str) and rv.isdigit() else 0, event.get("t_mono") or 0.0)

    return {
        "namespace": rollout.get("namespace"),
        "streams": {
            kind: {k: (round(v - t0, 4) if k.endswith("_mono") and isinstance(v, (int, float)) else v) for k, v in st.items()}
            for kind, st in (rollout.get("streams") or {}).items()
        },
        "baseline": {kind: [summarize_watch_object(kind, o) for o in objs] for kind, objs in (rollout.get("baseline") or {}).items()},
        "timeline": [
            (
                {"rv": e.get("rv"), "t_s": round((e.get("t_mono") or 0.0) - t0, 4), "kind": e.get("kind"), "type": "BOOKMARK"}
                if e.get("type") == "BOOKMARK"
                else {
                    "rv": e.get("rv"), "t_s": round((e.get("t_mono") or 0.0) - t0, 4), "kind": e.get("kind"), "type": e.get("type"),
                    **summarize_watch_object(str(e.get("kind")), e.get("object") or {}),
                }
            )
            for e in sorted(rollout.get("events") or [], key=order)
        ],  # fmt: skip
    }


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
    if "baseline" in value and "streams" in value and "events" in value:  # a recorded watch
        return compact_rollout(value)
    if "argv" in value and "rc" in value:  # a recorded command
        out = {k: v for k, v in value.items() if k not in ("argv", "json", "stdout", "stderr")}
        for stream in ("stdout", "stderr"):
            text = value.get(stream) or ""
            out[stream] = text if len(text) <= 1500 else f"{text[:700]}\n... [{len(text) - 1400} chars omitted] ...\n{text[-700:]}"
        parsed_json = value.get("json")
        if isinstance(parsed_json, dict) and isinstance(parsed_json.get("items"), list):
            items = parsed_json["items"]
            if any(isinstance(e, dict) and ("involvedObject" in e or "regarding" in e) and "reason" in e for e in items):
                out["events"] = [
                    {
                        "kind": (e.get("involvedObject") or e.get("regarding") or {}).get("kind"),
                        "name": (e.get("involvedObject") or e.get("regarding") or {}).get("name"),
                        "uid": (e.get("involvedObject") or e.get("regarding") or {}).get("uid"),
                        "reason": e.get("reason"),
                        "message": e.get("message") or e.get("note") or "",
                    }
                    for e in items
                    if isinstance(e, dict)
                ]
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
        # `m_*`: this process's monotonic clock, the one watch events are
        # stamped with; `m_end` is read as soon as the child has been reaped.
        t0, m0 = time.time(), time.monotonic()
        try:
            proc = subprocess.run(
                argv, env=self.env, cwd=self.cwd, capture_output=True, text=True, timeout=timeout, check=False,
                stdin=subprocess.DEVNULL,
            )
            m1, t1 = time.monotonic(), time.time()
            rec.update(rc=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
        except subprocess.TimeoutExpired as exc:
            m1, t1 = time.monotonic(), time.time()
            rec.update(
                rc=None,
                timed_out=True,
                stdout=exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                stderr=exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
            )
        rec.update(t_start=t0, t_end=t1, m_start=m0, m_end=m1, duration_s=round(m1 - m0, 3))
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


def slim_watch_object(kind: str, obj: dict[str, Any]) -> dict[str, Any]:
    """What a watch event keeps of its object: identity, owners, labels and
    annotations, the pod template's metadata, and the whole status (no
    managedFields, no Secret payload, no container specs)."""
    meta = {k: v for k, v in (obj.get("metadata") or {}).items() if k != "managedFields"}
    spec = obj.get("spec") or {}
    out: dict[str, Any] = {"metadata": meta}
    if kind == "secrets":
        out["type"] = obj.get("type")
        return out
    if kind == "pods":
        out["spec"] = {"nodeName": spec.get("nodeName")}
    else:
        out["spec"] = {"replicas": spec.get("replicas"), "template": {"metadata": (spec.get("template") or {}).get("metadata") or {}}}
    out["status"] = obj.get("status") or {}
    return out


def open_watch(kube: Any, path: str, timeout: float = 10.0) -> tuple[Any, Any]:
    """Open one watch stream on its own connection: `(connection, response)`.
    The response headers are in (the server has registered the watch) when
    this returns; reads then block until an event arrives."""
    conn = http.client.HTTPSConnection(kube.host, kube.port, context=kube.ctx, timeout=timeout)
    conn.request("GET", path, headers={"Accept": "application/json"})
    resp = conn.getresponse()
    if resp.status != 200:
        body = resp.read(300).decode("utf-8", "replace")
        conn.close()
        raise VerificationError(f"watch {path}: HTTP {resp.status}: {body}")
    if conn.sock is not None:
        conn.sock.settimeout(None)
    return conn, resp


def patch_merge(kube: Any, path: str, body: dict[str, Any], timeout: float = 5.0) -> tuple[int, Any]:
    """Send an RFC 7386 `application/merge-patch+json` PATCH over `kube`."""
    if hasattr(kube, "patch"):
        return kube.patch(path, body, timeout=timeout)
    conn = http.client.HTTPSConnection(kube.host, kube.port, context=kube.ctx, timeout=timeout)
    try:
        payload = json.dumps(body).encode("utf-8")
        conn.request(
            "PATCH",
            path,
            body=payload,
            headers={"Accept": "application/json", "Content-Type": "application/merge-patch+json"},
        )
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    if not raw:
        return status, None
    try:
        return status, json.loads(raw.decode("utf-8"))
    except ValueError:
        return status, raw.decode("utf-8", errors="replace")


class RolloutWatch:
    """The observer of `analyze_rollout`: lists, then watches from the list's
    resourceVersion with `allowWatchBookmarks=true`, every kind of
    `WATCH_KINDS` in one namespace (a stream and a reader thread per kind).
    `start()` returns once every stream is open; `stop()` closes them. A
    reader only ever appends events (including `BOOKMARK` progress), stamped
    on receipt with this process's monotonic clock."""

    def __init__(self, kube: Any, ns: str) -> None:
        self.kube, self.ns = kube, ns
        self.t0_mono = time.monotonic()
        self.baseline: dict[str, list[dict[str, Any]]] = {kind: [] for kind in WATCH_KINDS}
        self.streams: dict[str, dict[str, Any]] = {kind: {} for kind in WATCH_KINDS}
        self._events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._conns: dict[str, Any] = {}
        self._threads: list[threading.Thread] = []

    def _open(self, kind: str, rv: str) -> None:
        path = RESOURCES[kind].format(ns=self.ns)
        self._conns[kind] = open_watch(self.kube, f"{path}?watch=1&allowWatchBookmarks=true&resourceVersion={rv}")

    def _close(self, kind: str) -> None:
        pair = self._conns.get(kind)
        if pair is None:
            return
        conn = pair[0]
        try:
            # Unblocks a reader parked in `readline()` (plain socket shutdown:
            # the TLS object stays the reader thread's alone).
            if conn.sock is not None:
                socket.socket.shutdown(conn.sock, socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass

    def start(self) -> "RolloutWatch":
        for kind in WATCH_KINDS:
            st = self.streams[kind]
            try:
                status, data = self.kube.get(RESOURCES[kind].format(ns=self.ns))
                if status != 200 or not isinstance(data, dict) or not isinstance(data.get("items"), list):
                    raise VerificationError(f"list HTTP {status}")
                st["list_rv"] = str((data.get("metadata") or {}).get("resourceVersion"))
                if st["list_rv"].isdigit():
                    st["progress_rv"] = st["list_rv"]
                self.baseline[kind] = [slim_watch_object(kind, o) for o in data["items"]]
                self._open(kind, st["list_rv"])
                st["opened_mono"] = time.monotonic()
            except (OSError, http.client.HTTPException, VerificationError) as exc:
                st["error"] = f"could not start: {type(exc).__name__}: {exc}"
                continue
            thread = threading.Thread(target=self._pump, args=(kind,), daemon=True, name=f"watch-{kind}")
            thread.start()
            self._threads.append(thread)
        return self

    def _pump(self, kind: str) -> None:
        st = self.streams[kind]
        last_rv = st["list_rv"]
        while True:
            try:
                line = self._conns[kind][1].readline()
            except (OSError, http.client.HTTPException, ValueError):
                line = b""
            received = time.monotonic(), time.time()
            if self._stop.is_set():
                with self._lock:
                    st["end"] = "stopped"
                break
            if not line:
                # Ended without being asked to: resume from the last
                # resourceVersion seen, as a client-go reflector would.
                with self._lock:
                    st["reconnects"] = st.get("reconnects", 0) + 1
                    reconnects = st["reconnects"]
                if reconnects > WATCH_MAX_RECONNECTS:
                    with self._lock:
                        st["error"] = f"stream ended {reconnects} times"
                    break
                try:
                    self._conns[kind][0].close()
                    self._open(kind, last_rv)
                except (OSError, http.client.HTTPException, VerificationError) as exc:
                    with self._lock:
                        st["error"] = f"could not resume after resourceVersion {last_rv}: {type(exc).__name__}: {exc}"
                    break
                continue
            try:
                event = json.loads(line)
                etype, obj = event["type"], event["object"]
            except (ValueError, KeyError, TypeError):
                with self._lock:
                    st["error"] = f"undecodable watch line {line[:120]!r}"
                break
            if etype == "BOOKMARK":
                bm_rv = str((obj.get("metadata") or {}).get("resourceVersion")) if isinstance(obj, dict) else ""
                if not bm_rv.isdigit():
                    with self._lock:
                        st["error"] = f"bookmark without numeric resourceVersion: {json.dumps(obj)[:200]}"
                    break
                last_rv = bm_rv
                with self._lock:
                    st["bookmark_rv"] = bm_rv
                    st["progress_rv"] = bm_rv
                    self._events.append(
                        {
                            "kind": kind,
                            "type": "BOOKMARK",
                            "rv": bm_rv,
                            "t_mono": received[0],
                            "t_wall": received[1],
                            "object": {"metadata": {"resourceVersion": bm_rv}},
                        }
                    )
                continue
            if etype not in ("ADDED", "MODIFIED", "DELETED") or not isinstance(obj, dict):
                with self._lock:
                    st["error"] = f"watch sent {etype}: {json.dumps(obj)[:300]}"
                break
            last_rv = str((obj.get("metadata") or {}).get("resourceVersion"))
            with self._lock:
                if last_rv.isdigit():
                    st["progress_rv"] = last_rv
                self._events.append(
                    {"kind": kind, "type": etype, "rv": last_rv, "t_mono": received[0], "t_wall": received[1], "object": slim_watch_object(kind, obj)}
                )
        with self._lock:
            st["ended_mono"] = time.monotonic()

    def wait_for(self, done: Callable[[dict[str, Any]], bool], timeout_s: float, interval_s: float = 0.05) -> bool:
        deadline = time.monotonic() + timeout_s
        while True:
            if done(self.evidence()):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(interval_s)

    def stop(self) -> None:
        self._stop.set()
        for _ in range(3):
            for kind in list(self._conns):
                self._close(kind)
            for thread in self._threads:
                thread.join(timeout=2.0)
            if not any(thread.is_alive() for thread in self._threads):
                break
        for pair in self._conns.values():
            try:
                pair[0].close()
            except (OSError, ValueError):
                pass
        with self._lock:
            for kind, st in self.streams.items():
                if "opened_mono" in st and "end" not in st and "error" not in st:
                    st["error"] = "the reader did not stop"

    def evidence(self) -> dict[str, Any]:
        with self._lock:
            events = list(self._events)
            streams = {k: dict(v) for k, v in self.streams.items()}
        return {"namespace": self.ns, "t0_mono": self.t0_mono, "baseline": self.baseline, "streams": streams, "events": events}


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
    def __init__(
        self, slot: str, pin: dict[str, Any], rec: Recorder, kube: Any, mode: str, chart: dict[str, Any], chart_dir: pathlib.Path,
        watch_factory: Callable[[Any, str], Any] = RolloutWatch,
    ) -> None:  # fmt: skip
        self.slot, self.rec, self.kube, self.mode, self.chart, self.chart_dir = slot, rec, kube, mode, chart, chart_dir
        self.watch_factory = watch_factory
        self.ns = f"hci-helm{slot}"
        self.wait_ns = f"hci-helm{slot}-wait"
        self.plain_ns = f"hci-helm{slot}-plain"
        self.tool = f"helm{slot}"
        self.ev: dict[str, Any] = {
            "helm": {"slot": slot, **pin},
            "mode": mode,
            "namespace": self.ns,
            "release": RELEASE,
            "chart": {k: chart[k] for k in ("name", "version", "message", "image", "token", "cluster_domain", "replicas")},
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

    def _fence_target_names(self, snap: dict[str, Any], kind: str) -> list[str]:
        """Non-terminating object names of `kind` in `snap`, preferring active
        release objects so a harmless metadata annotation fence advances the
        open watch stream past `deployed_rv` without waiting for a 60s tick."""
        names: list[str] = []
        seen: set[str] = set()

        def add(item: dict[str, Any]) -> None:
            meta = item.get("metadata") or {}
            name = meta.get("name")
            if isinstance(name, str) and name and not meta.get("deletionTimestamp") and name not in seen:
                seen.add(name)
                names.append(name)

        for dep_name in release_deployments(RELEASE):
            try:
                dep, rsets, pods = current_pods(snap, dep_name)
            except (VerificationError, KeyError, TypeError):
                continue
            if kind == "deployments":
                add(dep)
            elif kind == "replicasets":
                for rs in rsets:
                    if (rs.get("spec") or {}).get("replicas", 0) > 0:
                        add(rs)
            elif kind == "pods":
                for p in pods:
                    add(p)
        for item in (snap.get("objects") or {}).get(kind) or []:
            if isinstance(item, dict):
                add(item)
        return names

    def _fence_workload_streams(
        self, snap: dict[str, Any], op: str, deployed_rv: int, kinds: list[str], attempt: int
    ) -> None:
        """Advance lagging workload watch streams past `deployed_rv` with one
        harmless metadata annotation merge-patch per kind under a dedicated
        fieldManager so any pending earlier events (`<= deployed_rv`) MUST be
        delivered on each open stream before watches close."""
        body = {"metadata": {"annotations": {WATCH_FENCE_ANNOTATION: f"{op}-{deployed_rv}-{attempt}"}}}
        for kind in kinds:
            candidates = self._fence_target_names(snap, kind)
            if not candidates:
                try:
                    status, data = self.kube.get(RESOURCES[kind].format(ns=self.ns))
                    if status == 200 and isinstance(data, dict):
                        candidates = [
                            str((o.get("metadata") or {}).get("name"))
                            for o in data.get("items") or []
                            if isinstance(o, dict)
                            and (o.get("metadata") or {}).get("name")
                            and not (o.get("metadata") or {}).get("deletionTimestamp")
                        ]
                except (OSError, http.client.HTTPException, VerificationError, AttributeError):
                    continue
            base = RESOURCES[kind].format(ns=self.ns)
            for name in candidates:
                try:
                    status, _ = patch_merge(self.kube, f"{base}/{name}?fieldManager={FIELD_MANAGER_WATCH_FENCE}", body)
                except (OSError, http.client.HTTPException, VerificationError, AttributeError):
                    break
                if status in (200, 201):
                    break

    def waited(self, op: str, message: str, *args: str) -> dict[str, Any]:
        """Run one `--wait` command with the roll-out watch around it: the
        watch is open before the command starts and closed after it exited
        (and, when it succeeded, after the roll-out, helm's `deployed` record,
        and MVCC progress through `deployed_rv` on every workload watch stream
        were all received, or `WATCH_LINGER_S` passed)."""
        expect = rollout_expectation(RELEASE, self.chart, op, message)
        watch = self.watch_factory(self.kube, self.ns)
        watch.start()
        try:
            cmd = self.helm(op, *args, "--wait", "--timeout", f"{INSTALL_TIMEOUT_S}s", timeout=INSTALL_TIMEOUT_S + 60)
            at_return = snapshot(self.kube, self.ns)
            lingered = False
            if cmd_ok(cmd):
                last_fence = 0.0
                attempt = 0

                def check_and_fence(rollout: dict[str, Any]) -> bool:
                    nonlocal last_fence, attempt
                    try:
                        replay = replay_rollout(rollout, expect)
                    except (VerificationError, KeyError, TypeError, AttributeError, ValueError):
                        return False
                    deployed = replay["record"]["deployed"]
                    if deployed is None or deployed.get("baseline"):
                        return False
                    if (
                        replay["common_ready"] is not None
                        and all(tr["ready"] is not None for tr in replay["track"].values())
                        and workload_streams_progressed(replay)
                    ):
                        return True
                    now = time.monotonic()
                    if attempt < 3 and (attempt == 0 or now - last_fence >= 2.0):
                        deployed_rv = int(deployed["rv"])
                        progress = replay.get("stream_progress") or {}
                        lagging = [k for k in WORKLOAD_WATCH_KINDS if progress.get(k, -1) < deployed_rv]
                        if lagging:
                            attempt += 1
                            last_fence = now
                            self._fence_workload_streams(at_return, op, deployed_rv, lagging, attempt)
                    return False

                lingered = watch.wait_for(check_and_fence, WATCH_LINGER_S)
        finally:
            watch.stop()
        return {
            "cmd": cmd,
            "min_wait_s": min_wait_seconds(self.chart, self.mode),
            "at_return": at_return,
            "rollout": watch.evidence(),
            "rollout_seen_before_watch_closed": bool(lingered),
        }

    def failure_events(self, step: str, ns: str | None = None) -> str:
        """What explains a failed wait (probe failures, image pulls), for the report."""
        events = self.kubectl(step, "get", "events", "--sort-by=.lastTimestamp", ns=ns)
        tail = (events.get("stdout") or "")[-EVENTS_TAIL_BYTES:]
        log(f"events after the failed {step}:\n{tail}")
        return tail

    def cross_pod(self, stage: str, snap: dict[str, Any], want: str) -> None:
        """Real mode: read, in ONE HTTP request to the frontend pod, the
        atomically bundled probe record (`/backend-probe`) containing both
        wget's peer connect record and the fetched payload from one successful
        invocation, next to the backend Service's ClusterIP and pod IPs."""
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
            service = by_name(snap["objects"]["services"]).get(f"{RELEASE}-backend", {})
            ip = fpods[0]["status"]["podIP"]
            port = int(self.chart["frontend_port"])

            def probe_ready(r: dict[str, Any]) -> bool:
                if r.get("status") != 200:
                    return False
                parsed = parse_backend_probe(r.get("body") or "")
                return parsed is not None and parsed["payload"] == want

            got, _ = poll(
                lambda: http_get_text(ip, port, "/backend-probe"),
                probe_ready,
                10.0,
                0.5,
            )
            observed = {
                **got,
                "frontend_pod_ip": ip,
                "backend_service": {"cluster_ip": (service.get("spec") or {}).get("clusterIP"), "port": int(self.chart["backend_port"])},
                "backend_pod_ips": sorted(str(a) for a in backend_ips),
                "backend_host": backend_host(RELEASE, self.ns, self.chart["cluster_domain"]),
                "backend_endpoint_ready": bool(backend_ips) and backend_ips <= ready_ips,
            }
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
            self.step_plain_uninstall()
            self.step_wait_timeout()
        except Abort as exc:
            log(f"helm {self.slot}: ABORTED: {exc}")
            self.ev["aborted"] = str(exc)
        return self.ev

    def step_version(self) -> None:
        self.ev["helm_version"] = self.rec.run(f"helm{self.slot}/version", self.tool, ["version", "--template", "{{.Version}}"])

    def step_install(self) -> None:
        self.must(self.rec.run(f"helm{self.slot}/create-namespace", "kubectl", ["create", "namespace", self.ns]), "namespace creation")
        ins = self.waited("install", self.chart["message"], "install", RELEASE, str(self.chart_dir))
        self.ev["install"] = ins
        if not cmd_ok(ins["cmd"]):
            ins["events_on_failure"] = self.failure_events("install-failure-events")
        self.must(ins["cmd"], "helm install --wait")
        self.cross_pod("install", ins["at_return"], self.chart["message"])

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
        up = self.waited("upgrade", message, "upgrade", RELEASE, str(self.chart_dir), "--set", f"message={message}")
        # Old ReplicaSets scaled down and their Pods collected: bounded poll.
        settled, settle = poll(lambda: snapshot(self.kube, self.ns), self.rollout_settled, SETTLE_TIMEOUT_S)
        self.ev["upgrade"] = {
            **up,
            "message": message,
            "settled": settled,
            "settle": settle,
            "history": self.helm("history-after-upgrade", "history", RELEASE, "-o", "json", parse_json=True),
            "status": self.helm("status-after-upgrade", "status", RELEASE, "-o", "json", parse_json=True),
        }
        if not cmd_ok(up["cmd"]):
            self.ev["upgrade"]["events_on_failure"] = self.failure_events("upgrade-failure-events")
        self.must(up["cmd"], "helm upgrade --wait")
        self.cross_pod("upgrade", settled, message)

    def step_rollback(self) -> None:
        rb = self.waited("rollback", self.chart["message"], "rollback", RELEASE, "1")
        settled, settle = poll(lambda: snapshot(self.kube, self.ns), self.rollout_settled, SETTLE_TIMEOUT_S)
        self.ev["rollback"] = {
            **rb,
            "settled": settled,
            "settle": settle,
            "history": self.helm("history-after-rollback", "history", RELEASE, "-o", "json", parse_json=True),
            **{
                f"manifest_{n}": self.helm(f"get-manifest-rev{n}", "get", "manifest", RELEASE, "--revision", str(n))
                for n in (1, 2, 3)
            },
        }
        if not cmd_ok(rb["cmd"]):
            self.ev["rollback"]["events_on_failure"] = self.failure_events("rollback-failure-events")
        self.must(rb["cmd"], "helm rollback")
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

    def step_plain_uninstall(self) -> None:
        """A fresh, healthy release in its own namespace, then plain
        `helm uninstall --wait` (no `--keep-history`): the one uninstall that
        starts from a deployed release with live Pods."""
        ns = self.plain_ns
        self.must(self.rec.run(f"helm{self.slot}/create-plain-namespace", "kubectl", ["create", "namespace", ns]), "namespace creation")
        install = self.helm("plain-install", "install", PLAIN_RELEASE, str(self.chart_dir), "--wait", "--timeout", f"{INSTALL_TIMEOUT_S}s", ns=ns, timeout=INSTALL_TIMEOUT_S + 60)
        pu: dict[str, Any] = {"namespace": ns, "release": PLAIN_RELEASE, "install": install}
        self.ev["plain_uninstall"] = pu
        if not cmd_ok(install):
            pu["events_on_failure"] = self.failure_events("plain-install-failure-events", ns=ns)
        self.must(install, "helm install --wait (release for the plain uninstall)")
        pu["before"] = snapshot(self.kube, ns)
        pu["status_before"] = self.helm("plain-status-before", "status", PLAIN_RELEASE, "-o", "json", ns=ns, parse_json=True)
        pu["cmd"] = self.helm("plain-uninstall", "uninstall", PLAIN_RELEASE, "--wait", "--timeout", "120s", ns=ns, timeout=180)
        pu["at_return"] = snapshot(self.kube, ns)
        pu["final"], pu["settle"] = poll(lambda: snapshot(self.kube, ns), self.namespace_clean(False), SETTLE_TIMEOUT_S)
        pu["kubectl_owner_helm"] = self.kubectl("plain-secret-owner-helm", "get", "secret", "-l", "owner=helm", "-o", "json", ns=ns, parse_json=True)
        pu["status"] = self.helm("plain-status-after", "status", PLAIN_RELEASE, ns=ns)
        pu["list"] = self.helm("plain-list-after", "list", "-o", "json", ns=ns, parse_json=True)
        pu["list_uninstalled"] = self.helm("plain-list-uninstalled-after", "list", "--uninstalled", "-o", "json", ns=ns, parse_json=True)

    def step_wait_timeout(self) -> None:
        """Readiness made impossible by a chart value: with real containers the
        backend never listens (its probe and the frontend's can never succeed);
        the fake runtime answers every exec probe, so there the pods are made
        unschedulable instead. The snapshot and the events at the timeout show
        which of the two actually kept the release from becoming ready."""
        if self.mode == MODE_REAL:
            variant, extra = WAIT_VARIANT_REAL, ["--set", "backend.serve=false"]
        else:
            variant, extra = WAIT_VARIANT_FAKE, ["--set-string", r"nodeSelector.rustkube\.io/no-such-node=true"]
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
            "events": self.kubectl("events-impossible", "get", "events", "-o", "json", ns=ns, parse_json=True),
            "status": self.helm("status-impossible", "status", WAIT_RELEASE, "-o", "json", ns=ns, parse_json=True),
        }
        self.ev["wait_timeout"] = wt
        wt["uninstall"] = self.helm("uninstall-impossible", "uninstall", WAIT_RELEASE, "--wait", "--timeout", "120s", ns=ns, timeout=180)
        wt["final"], wt["settle"] = poll(lambda: snapshot(self.kube, ns), self.namespace_clean(False), SETTLE_TIMEOUT_S)


# ---------------------------------------------------------------------------
# Pinned clients
# ---------------------------------------------------------------------------


def _cache_writable_trusted(cache: pathlib.Path, trusted_uids: frozenset[int], anchor: str = "/") -> bool:
    """Whether `cache` (or its deepest existing ancestor when it does not yet
    exist) is trusted for privileged writes."""
    cur = pathlib.Path(os.path.normpath(str(cache)))
    if cur.exists() or cur.is_symlink():
        return not untrusted_reasons(str(cur), trusted_uids, anchor, sticky_ok=False)
    parent = cur.parent
    while not parent.exists() and not parent.is_symlink() and parent != parent.parent:
        parent = parent.parent
    return not untrusted_reasons(str(parent), trusted_uids, anchor, sticky_ok=True)


def _stage_verified_client(
    cache: pathlib.Path,
    stage_dir: pathlib.Path,
    tool_key: str,
    pin: Any,
    trusted_uids: frozenset[int],
    anchor: str = "/",
) -> tuple[pathlib.Path, str]:
    """Copy a pinned client artifact into private 0700 `stage_dir`, verify its
    SHA-256 against `pin.sha256` THERE (never trusting the cache path at exec
    time), and return `(staged_binary_path, binary_sha256)`."""
    cache_dest = pins.pin_path(cache, pin)
    cache_src = pins.archive_path(cache_dest) if pin.member else cache_dest
    staged_dest = stage_dir / tool_key
    staged_arc = stage_dir / f"{tool_key}.archive"
    target = staged_arc if pin.member else staged_dest
    cache_trusted = _cache_writable_trusted(cache, trusted_uids, anchor)

    def copy_and_check(src: pathlib.Path) -> bool:
        if not src.is_file():
            return False
        shutil.copyfile(src, target)
        os.chmod(target, 0o600 if pin.member else 0o700)
        return pins.sha256_file(target) == pin.sha256

    verified = copy_and_check(cache_src)
    if not verified:
        src_untrusted = (not cache_trusted) or bool(
            cache_src.parent.exists() and untrusted_reasons(str(cache_src.parent), trusted_uids, anchor, sticky_ok=False)
        )
        if cache_src.exists() and src_untrusted:
            target.unlink(missing_ok=True)
            raise VerificationError(f"{tool_key} {pin.version} in untrusted cache {cache} failed SHA-256 verification")
        # Never write into an external cache directory on a miss: download
        # straight into a private 0700 staging directory inside `stage_dir`.
        dl_cache = stage_dir / f".dl-{tool_key}"
        os.mkdir(dl_cache, 0o700)
        try:
            dl_dest = pins.install_pin(dl_cache, pin, log=lambda m: log(m))
            dl_src = pins.archive_path(dl_dest) if pin.member else dl_dest
            verified = copy_and_check(dl_src)
        finally:
            shutil.rmtree(dl_cache, ignore_errors=True)
    if not verified:
        target.unlink(missing_ok=True)
        raise VerificationError(f"{tool_key} {pin.version}: staged copy SHA-256 does not match pinned {pin.sha256}")

    if pin.member:
        try:
            with tarfile.open(staged_arc, "r:*") as tf:
                member = tf.getmember(pin.member)
                check(member.isfile(), f"{tool_key} {pin.version}: archive member {pin.member!r} is not a regular file")
                src_fh = tf.extractfile(member)
                check(src_fh is not None, f"{tool_key} {pin.version}: could not read archive member {pin.member!r}")
                with open(staged_dest, "wb") as out_fh:
                    shutil.copyfileobj(src_fh, out_fh, 1 << 20)  # type: ignore[arg-type]
            os.chmod(staged_dest, 0o700)
            bin_sha = pins.sha256_file(staged_dest)
            member_sha = pins._member_sha256(staged_arc, pin.member)
            check(member_sha is not None and bin_sha == member_sha, f"{tool_key} {pin.version}: extracted binary SHA-256 mismatch")
        finally:
            staged_arc.unlink(missing_ok=True)
    else:
        os.chmod(staged_dest, 0o700)
        bin_sha = pins.sha256_file(staged_dest)
        check(bin_sha == pin.sha256, f"{tool_key} {pin.version}: staged binary SHA-256 mismatch")

    st = os.lstat(staged_dest)
    check(
        stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
        f"{tool_key}: staged executable {staged_dest} failed ownership/mode check",
    )
    return staged_dest, bin_sha


def resolve_clients(
    cache: pathlib.Path,
    stage_dir: pathlib.Path,
    trusted_uids: frozenset[int] | None = None,
    anchor: str = "/",
) -> tuple[dict[str, pathlib.Path], dict[str, dict[str, Any]]]:
    """Fetch (or read from the cache) the pinned helm 3.x / 4.x and kubectl
    artifacts, copy them into private 0700 `stage_dir`, and verify their
    SHA-256 digests on the private staged copies before execution."""
    uids = trusted_uids if trusted_uids is not None else invoking_uids()
    reasons = untrusted_reasons(str(stage_dir.parent), uids, anchor)
    check(not reasons, f"refusing to stage clients under {stage_dir.parent}: {'; '.join(reasons)}")
    os.mkdir(stage_dir, 0o700)
    os.chmod(stage_dir, 0o700)
    versions = pins.load_versions(SKEW_VERSIONS)
    plat = pins.host_platform()
    k_spec = versions["kubectl"][KUBECTL_SLOT]
    k_art = k_spec["artifacts"].get(plat)
    check(k_art is not None, f"no pinned kubectl {KUBECTL_SLOT} artifact for {plat}")
    k_pin = pins.Pin("kubectl", KUBECTL_SLOT, k_spec["version"], k_art["url"], k_art["sha256"], k_art.get("member"), "kubectl")
    k_bin, _ = _stage_verified_client(cache, stage_dir, "kubectl", k_pin, uids, anchor)
    bins: dict[str, pathlib.Path] = {"kubectl": k_bin}
    meta: dict[str, dict[str, Any]] = {}
    for slot in HELM_SLOTS:
        spec = versions["helm"][slot]
        art = spec["artifacts"].get(plat)
        check(art is not None, f"no pinned helm {slot} artifact for {plat}")
        h_pin = pins.Pin("helm", slot, spec["version"], art["url"], art["sha256"], art.get("member"), "helm")
        h_bin, h_sha = _stage_verified_client(cache, stage_dir, f"helm{slot}", h_pin, uids, anchor)
        bins[f"helm{slot}"] = h_bin
        meta[slot] = {
            "version": spec["version"],
            "url": art["url"],
            "archive_sha256": art["sha256"],
            "binary_sha256": h_sha,
        }
    return bins, meta


# ---------------------------------------------------------------------------
# Node state: trusted parents, exclusive acquisition, journalled teardown
# ---------------------------------------------------------------------------

GUARDED_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
_ACTIVE_GUARD: "SignalGuard | None" = None


class SignalGuard:
    """SIGTERM, SIGHUP and SIGINT unwind the run as `SystemExit(128 + n)`, so
    its `finally` blocks tear the node state down. That happens AT MOST ONCE:
    after the first such signal, and from the moment teardown begins
    (`hush()`), further signals are only counted. Teardown can therefore
    never be interrupted, nor skipped by a signal that arrives while the
    `finally` block is being entered. SIGPIPE stays ignored: a write to a
    closed pipe is an `OSError` at the write, which `log()` swallows.

    Critical sections (`signals_deferred`) defer the Python unwind in-process
    rather than blocking the OS signal mask (`pthread_sigmask`), so child
    processes such as `rustkube` NEVER inherit blocked SIGTERM/SIGINT/SIGHUP."""

    def __init__(self) -> None:
        self.fired: int | None = None
        self.quiet = False
        self.ignored: list[int] = []
        self._defer_depth = 0
        self._pending: int | None = None

    def install(self) -> "SignalGuard":
        global _ACTIVE_GUARD
        _ACTIVE_GUARD = self
        for signum in GUARDED_SIGNALS:
            signal.signal(signum, self.handle)
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        return self

    def handle(self, signum: int, _frame: Any = None) -> None:
        if self.fired is not None or self.quiet:
            self.ignored.append(signum)
            return
        if self._defer_depth > 0:
            if self._pending is None:
                self._pending = signum
            else:
                self.ignored.append(signum)
            return
        self.fired = signum
        raise SystemExit(128 + signum)

    def hush(self) -> None:
        self.quiet = True
        self._pending = None


class signals_deferred:
    """Defer `SignalGuard`'s unwind while a resource is created AND journalled,
    so the two cannot be separated by a signal without ever altering the OS
    signal mask inherited by child processes."""

    def __init__(self, guard: SignalGuard | None = None) -> None:
        self._guard = guard

    def __enter__(self) -> None:
        self._target = self._guard if self._guard is not None else _ACTIVE_GUARD
        if self._target is not None:
            self._target._defer_depth += 1

    def __exit__(self, exc_type: Any, _exc: Any, _tb: Any) -> None:
        target = self._target
        if target is None:
            return
        target._defer_depth = max(0, target._defer_depth - 1)
        if target._defer_depth == 0 and target._pending is not None and exc_type is None:
            signum, target._pending = target._pending, None
            if target.fired is None and not target.quiet:
                target.fired = signum
                raise SystemExit(128 + signum)


def run_guarded(body: Callable[[], Any], teardown: Callable[[], None], guard: SignalGuard) -> Any:
    """`body()`, then ALWAYS `teardown()`, exactly once. `guard` raises for
    one signal at most, so whichever `finally` that single exception lands
    in, the outer one still runs `teardown()` to its end."""
    try:
        try:
            return body()
        finally:
            guard.hush()
    finally:
        guard.hush()
        teardown()


def run_teardown(steps: list[tuple[str, Callable[[], str | None]]]) -> list[str]:
    """Attempt EVERY teardown step whatever the earlier ones did: a step
    returns `None` once it has VERIFIED its own result, or what went wrong;
    an exception of any kind (a closed stderr, a failed command, a signal)
    counts as that step's failure and never stops the following steps."""
    failures: list[str] = []
    for name, step in steps:
        try:
            problem = step()
        except BaseException as exc:  # noqa: BLE001 - nothing may stop the remaining steps
            problem = f"{type(exc).__name__}: {exc}"
        if problem:
            failures.append(f"{name}: {problem}")
        try:
            log(f"teardown: {name}: {problem or 'ok'}")
        except BaseException:  # noqa: BLE001 - logging must never abort remaining teardown steps
            pass
    return failures


def invoking_uids() -> frozenset[int]:
    """Whose directories this run may build on: root's, the effective user's
    and, under sudo, those of the user who invoked it."""
    uids = {0, os.geteuid()}
    sudo_uid = os.environ.get("SUDO_UID", "")
    if os.geteuid() == 0 and sudo_uid.isdigit():
        uids.add(int(sudo_uid))
    return frozenset(uids)


def untrusted_reasons(path: str, trusted_uids: frozenset[int], anchor: str = "/", sticky_ok: bool = False) -> list[str]:
    """Why `path` cannot be trusted as a place to create (and later remove)
    directories ([] when it can).

    `path` must be a normalized absolute path, and EVERY component from
    `anchor` (`/` outside tests) down to `path` itself must be a real
    directory (never a symbolic link) owned by one of `trusted_uids` and not
    writable by group or others: nobody else can then replace any component
    between this check and its use. One exception, the classic `/tmp`: a
    root-owned directory with the sticky bit may be group/world-writable when
    it is an ANCESTOR, because nobody but the owner can rename or remove the
    (trusted-owner) entry checked next. `path` itself gets that exception
    only with `sticky_ok`, which is for one use: creating a single new entry
    with an exclusive `mkdir`."""
    if not path.startswith("/") or os.path.normpath(path) != path:
        return [f"{path!r} is not a normalized absolute path"]
    if path != anchor and not path.startswith(anchor.rstrip("/") + "/"):
        return [f"{path!r} is not beneath {anchor!r}"]
    out: list[str] = []
    current = anchor
    rest = [part for part in path[len(anchor) :].split("/") if part]
    while True:
        try:
            st = os.lstat(current)
        except OSError as exc:
            return out + [f"{current}: {exc.strerror}"]
        if stat.S_ISLNK(st.st_mode):
            return out + [f"{current} is a symbolic link"]
        if not stat.S_ISDIR(st.st_mode):
            return out + [f"{current} is not a directory"]
        if st.st_uid not in trusted_uids:
            out.append(f"{current} is owned by uid {st.st_uid}, not by root or the invoking user")
        if st.st_mode & 0o022:
            sticky_root = bool(st.st_mode & stat.S_ISVTX) and st.st_uid == 0
            if not sticky_root or (current == path and not sticky_ok):
                out.append(f"{current} is group/world-writable (mode {stat.S_IMODE(st.st_mode):o})")
        if not rest:
            return out
        current = os.path.join(current, rest.pop(0))


def unescape_mount_path(field: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def mounts_beneath(path: str, mountinfo: str) -> list[str]:
    """Mount points strictly beneath `path` (deepest first), from the text of
    `/proc/self/mountinfo`."""
    prefix = path.rstrip("/") + "/"
    points = set()
    for line in mountinfo.splitlines():
        fields = line.split(" ")
        if len(fields) >= 5 and unescape_mount_path(fields[4]).startswith(prefix):
            points.add(unescape_mount_path(fields[4]))
    return sorted(points, key=lambda p: (-len(p), p))


class Ledger:
    """Journal of the node state THIS invocation acquired. Teardown undoes
    exactly these entries and nothing else: no path is ever derived from a
    PID or a name pattern, so a refused start-up, a stale directory of an
    earlier run or a reused PID can never make it touch anything foreign.

    What a `--node-local` run (root) may create, and removes again:
      <work-dir>                        only its last component and only when
                                        missing (0700); removed with `rmdir`,
                                        and only if this run created it and
                                        `--work-dir` was not given
      <work-dir>/rk-helm-run-XXXXXXXX/  `mkdtemp` (0700); removed recursively
                                        unless `--keep-workdir`, never while a
                                        mount is left beneath it
      /run/rkhc-XXXXXXXX/               `mkdtemp` (0700); runtime socket dir
      /sys/fs/cgroup/rkhc-XXXXXXXX/     `mkdtemp`; removed with `rmdir` only
      /run/rk-helm-chart-installs.lock  per-node exclusive flock (0600), held
                                        from precheck through verified teardown
      /run/rk-helm-chart-installs-recovery-XXXXXXXX.txt
                                        this journal (0600), see below
    It sets `/proc/sys/net/ipv4/ip_forward` to 1 (restored and read back),
    starts the rustkube server (stopped), lazily unmounts mount points
    strictly beneath its own work directory, and never deletes the server's
    nftables table (the server must). The pinned-client cache and
    `/var/cache/rustkube-cni` are caches: created when missing, never removed.

    Every directory is created exclusively under a parent that passes
    `untrusted_reasons`, and remembered with its device and inode: a path
    that no longer names that very directory is not touched.

    RECOVERY NOTE. Each entry is written to the journal file BEFORE the state
    it describes is used, with the command that undoes it. An entry is
    struck only after teardown has verified that it is gone; the file is
    deleted when no entry is left. If it still exists after a run (teardown
    failed, or the process was killed), it lists what is still running or
    changed on the node and how to undo it, and its path is in the report."""

    def __init__(self, note_dir: pathlib.Path, trusted_uids: frozenset[int], anchor: str = "/") -> None:
        self.note_dir, self.trusted_uids, self.anchor = note_dir, trusted_uids, anchor
        self.items: list[dict[str, Any]] = []
        self.note_path: pathlib.Path | None = None
        self._fd: int | None = None

    def note_text(self) -> str:
        lines = [
            f"# {GATE}: node state acquired by pid {os.getpid()} (journal of a run in progress).",
            "# The run deletes this file once it has verified its own clean-up. If the file is",
            "# still here and that process is gone, undo the entries below from top to bottom.",
        ]
        for item in reversed(self.items):
            lines += [f"what: {item['what']}", f"undo: {item['undo']}"]
        return "\n".join(lines) + "\n"

    def _write(self) -> None:
        if self._fd is None:
            if not self.items:
                return
            reasons = untrusted_reasons(str(self.note_dir), self.trusted_uids, self.anchor)
            check(not reasons, f"cannot keep a recovery note in {self.note_dir}: {'; '.join(reasons)}")
            self._fd, name = tempfile.mkstemp(prefix=RECOVERY_NOTE_PREFIX, suffix=".txt", dir=str(self.note_dir))
            self.note_path = pathlib.Path(name)
        data = self.note_text().encode("utf-8")
        os.ftruncate(self._fd, 0)
        os.pwrite(self._fd, data, 0)
        os.fsync(self._fd)

    def add(self, kind: str, what: str, undo: str, **data: Any) -> dict[str, Any]:
        """Journal one acquisition (call it BEFORE the state is put to use)."""
        item = {"kind": kind, "what": what, "undo": undo, **data}
        self.items.append(item)
        try:
            self._write()
        except BaseException:
            self.items.remove(item)
            raise
        return item

    def done(self, item: dict[str, Any] | None) -> None:
        """Strike an entry whose state teardown has verified to be gone."""
        if item is None:
            return
        self.items = [i for i in self.items if i is not item]
        self._write()

    def acquire_dir(self, parent: pathlib.Path, prefix: str, mode: int | None, what: str, kind: str = "dir") -> pathlib.Path:
        """A fresh directory `parent/<prefix><random>`, created exclusively
        (`mkdtemp`) under a trusted parent, journalled with device and inode."""
        reasons = untrusted_reasons(str(parent), self.trusted_uids, self.anchor)
        check(not reasons, f"refusing to create the {what} under {parent}: {'; '.join(reasons)}")
        with signals_deferred():
            path = pathlib.Path(tempfile.mkdtemp(prefix=prefix, dir=str(parent)))
            st = os.lstat(path)
            undo = f"rmdir {shlex.quote(str(path))}/*/ {shlex.quote(str(path))}" if kind == "cgroup" else f"rm -rf --one-file-system -- {shlex.quote(str(path))}"
            try:
                self.add(kind, f"{what} {path}", undo, path=str(path), dev=st.st_dev, ino=st.st_ino)
            except BaseException:
                os.rmdir(path)
                raise
        if mode is not None:
            os.chmod(path, mode)
        return path

    def item_for(self, path: pathlib.Path | None) -> dict[str, Any] | None:
        return next((i for i in self.items if path is not None and i.get("path") == str(path)), None)

    def finish(self) -> str | None:
        """Delete the journal when nothing is left; otherwise keep it as the
        recovery note and say what it holds."""
        if self._fd is None:
            return None
        if self.items:
            self._write()
            os.close(self._fd)
            self._fd = None
            return f"left behind: {'; '.join(i['what'] for i in self.items)} (recovery note: {self.note_path})"
        os.close(self._fd)
        self._fd = None
        os.unlink(str(self.note_path))
        self.note_path = None
        return None


def acquired_dir_state(item: dict[str, Any]) -> str:
    """`same` when `item`'s path still names the directory this run created
    (device and inode), `gone` when nothing is there, else `replaced`."""
    try:
        st = os.lstat(item["path"])
    except FileNotFoundError:
        return "gone"
    if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (item["dev"], item["ino"]):
        return "replaced"
    return "same"


def remove_acquired_tree(item: dict[str, Any], mountinfo: Callable[[], str]) -> str | None:
    """Remove a directory this run acquired, recursively; `None` once it is
    verified gone. Never follows a replaced path, and never descends into a
    mount: with one left beneath it nothing is removed at all."""
    path = item["path"]
    state = acquired_dir_state(item)
    if state == "gone":
        return None
    if state == "replaced":
        return f"{path} is no longer the directory this run created (not touched)"
    mounted = mounts_beneath(path, mountinfo())
    if mounted:
        return f"{len(mounted)} mount(s) are left beneath {path}, which is therefore not removed: {mounted[:5]}"
    for _ in range(3):
        shutil.rmtree(path, ignore_errors=True)
        if not os.path.lexists(path):
            return None
        time.sleep(0.3)
    return f"could not remove {path}"


def remove_acquired_cgroup(item: dict[str, Any], timeout_s: float = 5.0) -> str | None:
    """Remove a cgroup this run acquired with `rmdir` only, children first
    (a cgroup with live processes refuses, and nothing in it is unlinked)."""
    path = item["path"]
    state = acquired_dir_state(item)
    if state == "gone":
        return None
    if state == "replaced":
        return f"{path} is no longer the cgroup this run created (not touched)"
    deadline = time.monotonic() + timeout_s
    while True:
        for root, dirs, _ in os.walk(path, topdown=False):
            for name in dirs:
                try:
                    os.rmdir(os.path.join(root, name))
                except OSError:
                    pass
        try:
            os.rmdir(path)
            return None
        except FileNotFoundError:
            return None
        except OSError as exc:
            if time.monotonic() >= deadline:
                return f"cgroup {path} could not be removed ({exc.strerror}): processes may still be running in it"
        time.sleep(0.2)


def acquire_node_lock(
    run_parent: pathlib.Path,
    trusted_uids: frozenset[int],
    anchor: str = "/",
    lock_uids: frozenset[int] = frozenset({0}),
) -> tuple[int, pathlib.Path]:
    """Acquire an exclusive, non-blocking, root-owned per-node flock under
    `run_parent` BEFORE checking or mutating node-global network state.
    Held through verified teardown; never unlinked on release."""
    reasons = untrusted_reasons(str(run_parent), trusted_uids, anchor)
    check(not reasons, f"refusing to acquire per-node lock under {run_parent}: {'; '.join(reasons)}")
    lock_path = run_parent / NODE_LOCK_NAME
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        raise VerificationError(f"could not open per-node lock {lock_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode), f"per-node lock {lock_path} is not a regular file")
        check(st.st_uid in lock_uids, f"per-node lock {lock_path} is owned by untrusted uid {st.st_uid}")
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                raise VerificationError(
                    f"another {GATE} real run is already active on this node (could not acquire {lock_path})"
                ) from exc
            raise VerificationError(f"could not flock {lock_path}: {exc}") from exc
        os.ftruncate(fd, 0)
        os.pwrite(fd, f"{os.getpid()}\n".encode("utf-8"), 0)
        return fd, lock_path
    except BaseException:
        os.close(fd)
        raise


class Node:
    """Where node-global state lives. Tests point these at a temporary tree."""

    def __init__(
        self,
        run_parent: str = "/run",
        cgroup_root: str = "/sys/fs/cgroup",
        ip_forward: str = "/proc/sys/net/ipv4/ip_forward",
        mountinfo: str = "/proc/self/mountinfo",
        anchor: str = "/",
        note_dir: str | None = None,
        lock_uids: frozenset[int] = frozenset({0}),
    ) -> None:
        self.run_parent, self.cgroup_root = pathlib.Path(run_parent), pathlib.Path(cgroup_root)
        self.ip_forward, self.mountinfo_path = pathlib.Path(ip_forward), pathlib.Path(mountinfo)
        self.anchor = anchor
        self.note_dir = pathlib.Path(note_dir) if note_dir else None
        self.lock_uids = lock_uids

    def mountinfo(self) -> str:
        return self.mountinfo_path.read_text(encoding="utf-8", errors="replace")

    def umount(self, mount_point: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["umount", "-l", mount_point], capture_output=True, text=True, check=False)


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
            teardown["server_exit"] = "killed"
            proc.kill()
            proc.wait(timeout=10)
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


# -- cluster DNS (stock CoreDNS, applied with the pinned kubectl) ------------

KUBE_DNS_SELECTOR = {"k8s-app": "kube-dns"}


def coredns_fixture_list(image: str, cluster_dns: str, cluster_domain: str) -> dict[str, Any]:
    """The CoreDNS gate's own fixtures (ServiceAccount, RBAC, ConfigMap,
    Deployment, `kube-dns` Service) as one `v1 List` for `kubectl create -f`."""
    manifests = cds.build_coredns_manifests(coredns_image=image, cluster_dns=cluster_dns, cluster_domain=cluster_domain)
    return {"apiVersion": "v1", "kind": "List", "items": [obj for _, obj in manifests]}


def fixture_key(obj: dict[str, Any]) -> str:
    meta = obj.get("metadata") or {}
    return "/".join(str(part) for part in (obj.get("kind"), meta.get("namespace") or "-", meta.get("name")))


def parse_kubectl_objects(stdout: str) -> list[dict[str, Any]]:
    """Objects of a `kubectl ... -o json` (nothing, one object, a List, or a
    stream of JSON objects)."""
    text = stdout.strip()
    if not text:
        return []
    dec = json.JSONDecoder()
    pos = 0
    docs: list[Any] = []
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        try:
            doc, pos = dec.raw_decode(text, pos)
        except ValueError as exc:
            raise VerificationError(f"kubectl printed no JSON: {exc}") from exc
        docs.append(doc)
    out: list[dict[str, Any]] = []
    for doc in docs:
        if isinstance(doc, dict) and isinstance(doc.get("items"), list):
            out.extend(doc["items"])
        elif isinstance(doc, dict) and doc.get("kind"):
            out.append(doc)
        else:
            raise VerificationError(f"unexpected kubectl JSON output: {stdout[:200]!r}")
    return out


def cluster_dns_state(kube: Any) -> dict[str, Any]:
    """What `cluster_dns_gaps` judges, read from the API (`None` / [] when a read fails)."""

    def one(path: str) -> Any:
        status, data = kube.get(path)
        return data if status == 200 and isinstance(data, dict) else None

    def many(path: str) -> list[dict[str, Any]]:
        data = one(path)
        return list(data.get("items") or []) if data else []

    return {
        "deployment": one("/apis/apps/v1/namespaces/kube-system/deployments/coredns"),
        "service": one("/api/v1/namespaces/kube-system/services/kube-dns"),
        "replicasets": many("/apis/apps/v1/namespaces/kube-system/replicasets"),
        "pods": many("/api/v1/namespaces/kube-system/pods"),
        "endpointslices": many("/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices"),
    }


def cluster_dns_gaps(state: dict[str, Any], created: dict[str, str], image: str, cluster_dns: str, require_ready: bool) -> list[str]:
    """Why cluster DNS is not (yet) the stock CoreDNS THIS run created ([]
    when it is). Identity first: the Deployment and the `kube-dns` Service
    carry the UIDs `kubectl create` returned, the Deployment's only container
    is the digest-pinned image, the Service has the requested ClusterIP,
    selector and DNS ports, and every Pod the Service selects belongs to that
    Deployment. With `require_ready` (real containers) also: the Deployment
    is rolled out, each Pod is Ready and RUNS the pinned digest (container
    status `image` carries the pinned digest and `imageID` a digest of the
    CoreDNS repository), and the Service's EndpointSlices are owned by it and
    list exactly those Pods' addresses, all ready."""
    out: list[str] = []
    dep, svc = state.get("deployment") or {}, state.get("service") or {}
    digest = image.rsplit("@", 1)[-1]
    if not dep or dep.get("metadata", {}).get("uid") != created.get("Deployment/kube-system/coredns"):
        out.append(f"Deployment kube-system/coredns is not the object this run created (uid {dep.get('metadata', {}).get('uid')!r})")
    images = [c.get("image") for c in ((dep.get("spec") or {}).get("template", {}).get("spec") or {}).get("containers") or []]
    if images != [image]:
        out.append(f"Deployment kube-system/coredns runs {images}, want only {image!r}")
    if not svc or svc.get("metadata", {}).get("uid") != created.get("Service/kube-system/kube-dns"):
        out.append(f"Service kube-system/kube-dns is not the object this run created (uid {svc.get('metadata', {}).get('uid')!r})")
    spec = svc.get("spec") or {}
    if spec.get("clusterIP") != cluster_dns:
        out.append(f"Service kube-dns has clusterIP {spec.get('clusterIP')!r}, want {cluster_dns!r}")
    if spec.get("selector") != KUBE_DNS_SELECTOR:
        out.append(f"Service kube-dns selects {spec.get('selector')!r}, want {KUBE_DNS_SELECTOR!r}")
    ports = {(p.get("protocol", "TCP"), p.get("port")) for p in spec.get("ports") or []}
    if not {("UDP", 53), ("TCP", 53)} <= ports:
        out.append(f"Service kube-dns does not serve DNS on 53/UDP and 53/TCP: {sorted(ports, key=str)}")
    rsets = [rs for rs in state.get("replicasets") or [] if dep and owned_by(rs, dep)]
    live = [p for p in state.get("pods") or [] if not p.get("metadata", {}).get("deletionTimestamp")]
    pods = [p for p in live if any(owned_by(p, rs) for rs in rsets)]
    uids = {p["metadata"].get("uid") for p in pods}
    foreign = sorted(
        p["metadata"].get("name", "")
        for p in live
        if KUBE_DNS_SELECTOR.items() <= (p["metadata"].get("labels") or {}).items() and p["metadata"].get("uid") not in uids
    )
    if foreign:
        out.append(f"pods {foreign} match the kube-dns Service selector but do not belong to the Deployment this run created")
    if not pods:
        out.append("the CoreDNS Deployment has no pod yet")
    for pod in pods:
        got = [c.get("image") for c in (pod.get("spec") or {}).get("containers") or []]
        if got != [image]:
            out.append(f"pod {pod['metadata'].get('name')} was created with {got}, want only {image!r}")
    if not require_ready:
        return out
    out += deployment_unavailable_reasons(dep) if dep else []
    for pod in pods:
        name = pod["metadata"].get("name")
        statuses = (pod.get("status") or {}).get("containerStatuses") or []
        if condition(pod, "Ready").get("status") != "True" or not container_running(pod) or not all(c.get("ready") for c in statuses):
            out.append(f"pod {name} is not Ready with a running container")
            continue
        for cs in statuses:
            if f"@{digest}" not in (cs.get("image") or ""):
                out.append(f"pod {name} runs image {cs.get('image')!r}, not the pinned digest {digest}")
            if re.fullmatch(rf"{re.escape(cds.COREDNS_REPO)}@sha256:[0-9a-f]{{64}}", cs.get("imageID") or "") is None:
                out.append(f"pod {name} reports imageID {cs.get('imageID')!r}, not a digest of {cds.COREDNS_REPO}")
    slices = [sl for sl in state.get("endpointslices") or [] if (sl.get("metadata", {}).get("labels") or {}).get("kubernetes.io/service-name") == "kube-dns"]
    if not slices or any(not owned_by(sl, svc) for sl in slices):
        out.append("the kube-dns EndpointSlices are missing or not owned by the Service this run created")
    endpoints = [ep for sl in slices for ep in sl.get("endpoints") or []]
    listed = {a for ep in endpoints for a in ep.get("addresses") or []}
    ready = {a for ep in endpoints if (ep.get("conditions") or {}).get("ready") is True for a in ep.get("addresses") or []}
    pod_ips = {(p.get("status") or {}).get("podIP") for p in pods}
    if not pod_ips or None in pod_ips or listed != pod_ips or ready != pod_ips:
        out.append(f"kube-dns endpoints {sorted(listed)} (ready: {sorted(ready)}) are not exactly the CoreDNS pods {sorted(str(a) for a in pod_ips)}")
    return out


def setup_cluster_dns(
    rec: Any, kube: Any, run_dir: pathlib.Path, image: str, cluster_dns: str, cluster_domain: str, require_ready: bool, timeout_s: float
) -> dict[str, Any]:
    """Deploy stock CoreDNS as cluster DNS with the pinned `kubectl` and
    verify, before Helm starts, that the DNS behind `kube-dns` is exactly
    that deployment (`cluster_dns_gaps`).

    `kubectl get -f` must first find NONE of the fixtures (anything already
    there was not made by this run: refuse), and `kubectl create -f` — which
    never adopts or updates an existing object — must create all of them."""
    fixtures = coredns_fixture_list(image, cluster_dns, cluster_domain)
    wanted = [fixture_key(obj) for obj in fixtures["items"]]
    path = run_dir / "coredns-fixtures.json"
    path.write_text(json.dumps(fixtures, indent=1) + "\n", encoding="utf-8")
    before = rec.run("cluster-dns/preexisting", "kubectl", ["get", "-f", str(path), "--ignore-not-found", "-o", "json"])
    check(cmd_ok(before), f"kubectl get of the CoreDNS fixtures failed: {describe_cmd(before)}")
    existing = [fixture_key(obj) for obj in parse_kubectl_objects(before["stdout"])]
    check(not existing, f"unexpected pre-existing cluster DNS object(s) {existing}: not created by this run (refusing)")
    create = rec.run("cluster-dns/create", "kubectl", ["create", "-f", str(path), "-o", "json"])
    check(cmd_ok(create), f"kubectl create of the CoreDNS fixtures failed: {describe_cmd(create)}")
    created = {fixture_key(obj): str(obj.get("metadata", {}).get("uid") or "") for obj in parse_kubectl_objects(create["stdout"])}
    missing = [key for key in wanted if not created.get(key)]
    check(not missing, f"kubectl create did not create {missing}")

    def judge() -> tuple[list[str], dict[str, Any]]:
        state = cluster_dns_state(kube)
        return cluster_dns_gaps(state, created, image, cluster_dns, require_ready), state

    (gaps, state), how = poll(judge, lambda result: not result[0], timeout_s, 0.5)
    dep = state.get("deployment") or {}
    rsets = [rs for rs in state.get("replicasets") or [] if dep and owned_by(rs, dep)]
    info = {
        "image": image,
        "applied_with": "kubectl create -f",
        "created": created,
        "readiness_verified": require_ready,
        "waited_s": how["elapsed_s"],
        "service_cluster_ip": ((state.get("service") or {}).get("spec") or {}).get("clusterIP"),
        "pods": [
            {
                "name": p["metadata"].get("name"),
                "pod_ip": (p.get("status") or {}).get("podIP"),
                "containers": [{k: cs.get(k) for k in ("name", "image", "imageID", "ready")} for cs in (p.get("status") or {}).get("containerStatuses") or []],
            }
            for p in state.get("pods") or []
            if any(owned_by(p, rs) for rs in rsets)
        ],
    }
    if gaps:
        events = rec.run("cluster-dns/failure-events", "kubectl", ["get", "events", "--namespace", "kube-system", "--sort-by=.lastTimestamp"])
        raise VerificationError(
            f"cluster DNS is not the stock CoreDNS this run created after {how['elapsed_s']}s: {'; '.join(gaps)}\n"
            f"kube-system events:\n{(events.get('stdout') or '')[-EVENTS_TAIL_BYTES:]}"
        )
    return info


class Cluster:
    """A single-node server under test: `kube` (API client), `kubeconfig`,
    and `teardown_steps()` undoing exactly what `ledger` says it acquired."""

    mode = ""
    dns_ready = False
    dns_timeout_s = 30.0

    def __init__(self, args: argparse.Namespace, run_dir: pathlib.Path, ledger: Ledger, node: Node, teardown: dict[str, Any]) -> None:
        self.args, self.run_dir, self.ledger, self.node, self.teardown = args, run_dir, ledger, node, teardown
        self.bin_dir = pathlib.Path(args.bin_dir).resolve()
        self.data_dir = run_dir / "data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.server_log = run_dir / "server.log"
        self.proc: subprocess.Popen[Any] | None = None
        self.server_item: dict[str, Any] | None = None
        self.kube: Any = None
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
        with open(self.server_log, "wb") as fh, signals_deferred():
            self.proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            pid = self.proc.pid
            try:
                self.server_item = self.ledger.add(
                    "process", f"rustkube server, pid {pid} ({self.bin_dir / 'rustkube'} server --single-node)",
                    f"kill -TERM {pid}; sleep 60; kill -KILL {pid}", pid=pid,
                )  # fmt: skip
            except BaseException:
                self.proc.kill()
                raise
        self.kube = wait_api_ready(self.proc, self.kubeconfig, self.run_dir / "tls", self.server_log)
        status, version = self.kube.get("/version")
        self.info["server_version"] = version if status == 200 else None
        log("apiserver /readyz = 200")

    def setup_dns(self, rec: Any) -> None:
        """Cluster DNS through the pinned kubectl. The fake runtime cannot run
        CoreDNS, so the pre-flight takes the same path up to (not including)
        readiness: fixtures created by this run, identity, pinned image."""
        log(f"deploying stock CoreDNS ({self.args.coredns_image}) as cluster DNS {self.args.cluster_dns} with kubectl")
        self.info["cluster_dns"] = setup_cluster_dns(
            rec, self.kube, self.run_dir, self.args.coredns_image, self.args.cluster_dns, self.args.cluster_domain,
            self.dns_ready, self.dns_timeout_s,
        )  # fmt: skip
        log(f"cluster DNS: {self.info['cluster_dns']['pods']}")

    def stop_server_step(self) -> str | None:
        if self.proc is None:
            return None
        stop_server(self.proc, self.teardown)
        if self.proc.poll() is None:
            return f"rustkube server pid {self.proc.pid} is still running"
        self.ledger.done(self.server_item)
        if self.teardown.get("server_exit") != "sigterm" or self.teardown.get("server_rc") != 0:
            return f"rustkube server did not shut down cleanly on SIGTERM (exit {self.teardown.get('server_exit')!r}, rc {self.teardown.get('server_rc')!r})"
        return None

    def teardown_steps(self) -> list[tuple[str, Callable[[], str | None]]]:
        return [("rustkube server", self.stop_server_step)]

    def post_teardown_steps(self) -> list[tuple[str, Callable[[], str | None]]]:
        return []


class FakeRuntimeCluster(Cluster):
    """Unprivileged pre-flight: the release server with `--fake-runtime`
    (in-memory container runtime and pod network, no service proxy)."""

    mode = MODE_FAKE

    def start(self) -> None:
        for b in ("rustkube", "rustkube-server-single"):
            check((self.bin_dir / b).is_file(), f"missing required binary {self.bin_dir / b}")
        self.spawn("127.0.0.1", ["--fake-runtime", "--no-proxy"])


class RealCluster(Cluster):
    """The gate: `--spawn-runtime` with real containers, CNI (ptp), rk-proxy
    and stock CoreDNS as cluster DNS — the CoreDNS gate's bring-up."""

    mode = MODE_REAL
    dns_ready = True
    dns_timeout_s = 180.0

    def __init__(self, args: argparse.Namespace, run_dir: pathlib.Path, ledger: Ledger, node: Node, teardown: dict[str, Any]) -> None:
        super().__init__(args, run_dir, ledger, node, teardown)
        self.lock_fd: int | None = None
        self.lock_path: pathlib.Path | None = None
        self.rt_run_dir: pathlib.Path | None = None
        self.cg_parent: pathlib.Path | None = None
        self.ip_forward_initial: str | None = None
        self.ip_forward_item: dict[str, Any] | None = None
        self.nft_item: dict[str, Any] | None = None

    def start(self) -> None:
        check(os.geteuid() == 0, "--node-local requires root (CAP_NET_ADMIN + mount/cgroup)")
        for b in cds.REQUIRED_BINS:
            check((self.bin_dir / b).is_file(), f"missing required binary {self.bin_dir / b}")
        # Acquire the per-node lock BEFORE inspecting or mutating node-global
        # network state (nftables, ip_forward, proxy) so two real runs can
        # never race; held until the very end of verified teardown.
        self.lock_fd, self.lock_path = acquire_node_lock(
            self.node.run_parent, self.ledger.trusted_uids, self.node.anchor, self.node.lock_uids
        )
        self.teardown["node_lock"] = str(self.lock_path)
        # This run must own the proxy table it later verifies is torn down:
        # checked before anything node-global is acquired.
        table = " ".join(cds.PROXY_NFT_TABLE)
        check(not cds.nft_table_exists(), f"nftables table {table} already exists before this run (not ours; refusing)")
        self.rt_run_dir = self.ledger.acquire_dir(self.node.run_parent, NODE_DIR_PREFIX, 0o700, "runtime socket directory")
        self.cg_parent = self.ledger.acquire_dir(self.node.cgroup_root, NODE_DIR_PREFIX, None, "cgroup", kind="cgroup")
        previous = self.node.ip_forward.read_text(encoding="utf-8").strip()
        self.ip_forward_initial = previous
        self.teardown["ip_forward_initial"] = previous
        if previous != "1":
            with signals_deferred():
                self.ip_forward_item = self.ledger.add(
                    "sysctl", f"net.ipv4.ip_forward set to 1 (was {previous})",
                    f"echo {shlex.quote(previous)} > {shlex.quote(str(self.node.ip_forward))}", previous=previous,
                )  # fmt: skip
                self.node.ip_forward.write_text("1\n", encoding="utf-8")
        cni_bin_dir = cds.ensure_cni_plugins(self.run_dir, pathlib.Path(self.args.cni_bin_dir) if self.args.cni_bin_dir else None)
        # Source NAT for off-node traffic of the pods (CoreDNS forwards
        # non-cluster names to the node's upstream resolver, which has no
        # route back to the pod subnet). The chart's own probe does not need
        # it: it resolves an absolute name that cluster DNS answers itself.
        cni_conf_dir, _ = cds.write_cni_config(self.run_dir, ip_masq=POD_EGRESS_MASQUERADE)
        host_ipv4 = cds.detect_host_ipv4()
        self.nft_item = self.ledger.add(
            "nft-table", f"nftables table {table} (created by the rustkube server, which removes it on SIGTERM; this harness never deletes it)",
            f"nft delete table {table}",
        )  # fmt: skip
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
        check(cds.nft_table_exists(), f"rk-proxy nftables table {table} missing")

    # -- teardown steps: each one verifies its own result ---------------------

    def nft_step(self) -> str | None:
        if self.nft_item is None:
            return None
        cds.record_nft_teardown(self.teardown)
        if self.teardown.get("nft_table_removed_by_server") is True:
            self.ledger.done(self.nft_item)
            return None
        return (
            f"rustkube server left nftables table {' '.join(cds.PROXY_NFT_TABLE)} behind "
            f"(or it could not be inspected: {self.teardown.get('nft_inspection_error')})"
        )

    def ip_forward_step(self) -> str | None:
        item = self.ip_forward_item
        initial = item["previous"] if item is not None else self.ip_forward_initial
        if initial is None:
            return None
        self.teardown["ip_forward_initial"] = initial
        if item is not None:
            self.node.ip_forward.write_text(f"{initial}\n", encoding="utf-8")
            now = self.node.ip_forward.read_text(encoding="utf-8").strip()
            self.teardown["ip_forward_final"] = now
            self.teardown["ip_forward_restored_to"] = now
            if now != initial:
                return f"net.ipv4.ip_forward is {now!r} after restoring {initial!r}"
            self.ledger.done(item)
            return None
        # Started at `initial` (e.g. "1") and harness did not write it: still
        # read back at teardown on every run and fail if it drifted.
        now = self.node.ip_forward.read_text(encoding="utf-8").strip()
        if now == initial:
            self.teardown["ip_forward_final"] = now
            return None
        drifted = self.ledger.add(
            "sysctl",
            f"net.ipv4.ip_forward drifted from {initial} to {now} during run",
            f"echo {shlex.quote(initial)} > {shlex.quote(str(self.node.ip_forward))}",
            previous=initial,
        )
        try:
            self.node.ip_forward.write_text(f"{initial}\n", encoding="utf-8")
            after = self.node.ip_forward.read_text(encoding="utf-8").strip()
        except OSError as exc:
            self.teardown["ip_forward_final"] = now
            return f"net.ipv4.ip_forward drifted from {initial!r} to {now!r} and could not be restored: {exc}"
        self.teardown["ip_forward_final"] = after
        self.teardown["ip_forward_restored_to"] = after
        if after != initial:
            return f"net.ipv4.ip_forward drifted from {initial!r} to {now!r} and is {after!r} after restoring {initial!r}"
        self.ledger.done(drifted)
        return f"net.ipv4.ip_forward changed from {initial!r} to {now!r} during the run (restored to {after!r})"

    def cgroup_step(self) -> str | None:
        item = self.ledger.item_for(self.cg_parent)
        if item is None:
            return None
        problem = remove_acquired_cgroup(item)
        if problem is None:
            self.ledger.done(item)
        return problem

    def rt_dir_step(self) -> str | None:
        item = self.ledger.item_for(self.rt_run_dir)
        if item is None:
            return None
        problem = remove_acquired_tree(item, self.node.mountinfo)
        if problem is None:
            self.ledger.done(item)
        return problem

    def unmount_step(self) -> str | None:
        """Unmount what the pods left mounted strictly beneath this run's work
        directory (deepest first), verifying the acquired device and inode
        BEFORE enumerating or unmounting any descendants."""
        item = self.ledger.item_for(self.run_dir)
        if item is None:
            return None
        state = acquired_dir_state(item)
        if state == "gone":
            return None
        if state == "replaced":
            return f"{item['path']} is no longer the work directory this run created (not unmounting)"
        mounted = mounts_beneath(str(self.run_dir), self.node.mountinfo())
        errors = []
        for mount_point in mounted:
            if acquired_dir_state(item) != "same":
                return f"{item['path']} is no longer the work directory this run created (stopped unmounting)"
            proc = self.node.umount(mount_point)
            if proc.returncode != 0:
                errors.append(f"umount -l {mount_point}: {(proc.stderr or '').strip()}")
        self.teardown["unmounted"] = len(mounted)
        if acquired_dir_state(item) != "same":
            return f"{item['path']} is no longer the work directory this run created (cannot verify unmounts)"
        left = mounts_beneath(str(self.run_dir), self.node.mountinfo())
        if left:
            self.ledger.add(
                "mounts",
                f"{len(left)} mount(s) left beneath {self.run_dir}: {left[:5]}",
                "; ".join(f"umount -l {shlex.quote(m)}" for m in left),
            )
            return f"{len(left)} mount(s) could not be unmounted: {left[:5]} {errors[:3]}"
        return None

    def release_lock_step(self) -> str | None:
        if self.lock_fd is None:
            return None
        fd, self.lock_fd = self.lock_fd, None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        return None

    def teardown_steps(self) -> list[tuple[str, Callable[[], str | None]]]:
        return [
            ("rustkube server", self.stop_server_step),
            ("nftables table", self.nft_step),
            ("net.ipv4.ip_forward", self.ip_forward_step),
            ("cgroup", self.cgroup_step),
            ("runtime socket directory", self.rt_dir_step),
            ("pod mounts", self.unmount_step),
        ]

    def post_teardown_steps(self) -> list[tuple[str, Callable[[], str | None]]]:
        return [("node lock", self.release_lock_step)]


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


class LocalRun:
    """One local invocation: what it acquires on the node (`acquire`, then
    the cluster's own acquisitions) and the steps that undo exactly that."""

    def __init__(self, args: argparse.Namespace, node: Node | None = None, trusted_uids: frozenset[int] | None = None) -> None:
        self.args = args
        self.node = node or Node()
        self.trusted_uids = trusted_uids if trusted_uids is not None else invoking_uids()
        self.base = pathlib.Path(args.work_dir)
        self.base_created = False
        self.base_identity: dict[str, Any] | None = None
        self.base_item: dict[str, Any] | None = None
        self.ledger: Ledger | None = None
        self.run_dir: pathlib.Path | None = None
        self.cluster: Cluster | None = None
        self.teardown: dict[str, Any] = {}

    def acquire(self) -> pathlib.Path:
        """The base work directory (trusted, or created as one new entry of a
        trusted parent) and, inside it, this run's fresh 0700 work directory."""
        base, anchor = self.base, self.node.anchor
        reasons = untrusted_reasons(str(base.parent), self.trusted_uids, anchor, sticky_ok=True)
        check(not reasons, f"--work-dir {base}: its parent cannot be trusted: {'; '.join(reasons)}")
        with signals_deferred():
            try:
                os.mkdir(base, 0o700)
                os.chmod(base, 0o700)
                st = os.lstat(base)
                self.base_created = True
                self.base_identity = {"path": str(base), "dev": st.st_dev, "ino": st.st_ino}
            except FileExistsError:
                pass
        reasons = untrusted_reasons(str(base), self.trusted_uids, anchor)
        check(not reasons, f"--work-dir {base} cannot be trusted: {'; '.join(reasons)}")
        # The journal lives where only root writes (/run); an unprivileged
        # pre-flight keeps it in its own base directory.
        note_dir = self.node.note_dir or (self.node.run_parent if os.geteuid() == 0 else base)
        self.ledger = Ledger(note_dir, self.trusted_uids, anchor)
        if self.base_created and not self.args.work_dir_explicit and self.base_identity is not None and note_dir != base:
            self.base_item = self.ledger.add(
                "base-dir",
                f"base directory {base}",
                f"rmdir -- {shlex.quote(str(base))}",
                path=str(base),
                dev=self.base_identity["dev"],
                ino=self.base_identity["ino"],
            )
        self.run_dir = self.ledger.acquire_dir(base, RUN_DIR_PREFIX, 0o700, "work directory")
        return self.run_dir

    def make_cluster(self) -> Cluster:
        check(self.ledger is not None and self.run_dir is not None, "the work directory was not acquired")
        kind = FakeRuntimeCluster if self.args.fake_runtime else RealCluster
        self.cluster = kind(self.args, self.run_dir, self.ledger, self.node, self.teardown)  # type: ignore[arg-type]
        return self.cluster

    def run_dir_step(self) -> str | None:
        item = self.ledger.item_for(self.run_dir) if self.ledger else None
        if item is None:
            return None
        if self.args.keep_workdir:
            self.teardown["kept_workdir"] = item["path"]
            self.ledger.done(item)  # type: ignore[union-attr]
            return None
        problem = remove_acquired_tree(item, self.node.mountinfo)
        if problem is None:
            self.ledger.done(item)  # type: ignore[union-attr]
        return problem

    def note_step(self) -> str | None:
        if self.ledger is None:
            return None
        problem = self.ledger.finish()
        if problem:
            self.teardown["left_behind"] = [item["what"] for item in self.ledger.items]
            self.teardown["recovery_note"] = str(self.ledger.note_path)
        return problem

    def base_step(self) -> str | None:
        """The base directory is the caller's whenever `--work-dir` named it
        or it existed already: then it is left alone. One this run created for
        the default path is removed with `rmdir` only after rechecking its
        acquired `(dev, ino)` and verifying removal; unexpected failures
        propagate into the verdict and keep a recovery record."""
        if not self.base_created or self.args.work_dir_explicit:
            return None
        if self.args.keep_workdir:
            self.teardown["base_dir_kept"] = str(self.base)
            if self.ledger is not None:
                self.ledger.done(self.base_item)
            return None
        state = acquired_dir_state(self.base_identity) if self.base_identity is not None else "gone"
        if state == "gone":
            if self.ledger is not None:
                self.ledger.done(self.base_item)
            return None
        if state == "replaced":
            self.teardown["base_dir_kept"] = str(self.base)
            return f"{self.base} is no longer the base directory this run created (not touched)"
        try:
            os.rmdir(self.base)
        except FileNotFoundError:
            if self.ledger is not None:
                self.ledger.done(self.base_item)
            return None
        except OSError as exc:
            self.teardown["base_dir_kept"] = str(self.base)
            if self.ledger is not None and self.ledger.note_dir == self.base:
                self.teardown.setdefault("left_behind", []).append(f"base directory {self.base}")
            return f"could not remove base directory {self.base}: {exc.strerror or exc}"
        if os.path.lexists(self.base):
            self.teardown["base_dir_kept"] = str(self.base)
            return f"base directory {self.base} still exists after rmdir"
        if self.ledger is not None:
            self.ledger.done(self.base_item)
        return None

    def steps(self) -> list[tuple[str, Callable[[], str | None]]]:
        cluster_steps = self.cluster.teardown_steps() if self.cluster is not None else []
        post_steps = self.cluster.post_teardown_steps() if self.cluster is not None else []
        if self.ledger is not None and self.ledger.note_dir != self.base:
            return [*cluster_steps, ("work directory", self.run_dir_step), ("base directory", self.base_step), ("recovery note", self.note_step), *post_steps]
        return [*cluster_steps, ("work directory", self.run_dir_step), ("recovery note", self.note_step), ("base directory", self.base_step), *post_steps]


def run_local(args: argparse.Namespace, node: Node | None = None, guard: SignalGuard | None = None) -> dict[str, Any]:
    chart = chart_inputs(CHART_DIR)
    mode = MODE_FAKE if args.fake_runtime else MODE_REAL
    run = LocalRun(args, node)
    report: dict[str, Any] = {
        "gate": GATE,
        "mode": mode,
        "chart": chart,
        "kubectl": pins.load_versions(SKEW_VERSIONS)["kubectl"][KUBECTL_SLOT]["version"],
        "helm": {},
    }
    slots = [s for s in HELM_SLOTS if s in args.helm.split(",")]
    full_evidence: dict[str, Any] = {}
    aborted: list[str] = []
    teardown_failures: list[str] = []

    def body() -> None:
        try:
            run_dir = run.acquire()
            cache = pathlib.Path(args.cache_dir) if args.cache_dir else pins.default_cache_dir()
            bins, helm_meta = resolve_clients(cache, run_dir / "clients", run.trusted_uids, run.node.anchor)
            cluster = run.make_cluster()
            cluster.start()  # type: ignore[attr-defined]
            rec = Recorder(client_env(run_dir, cluster.kubeconfig), run_dir, bins)
            cluster.setup_dns(rec)
            for slot in slots:
                log(f"=== Helm {slot}.x ({helm_meta[slot]['version']}) ===")
                ev = Lifecycle(slot, helm_meta[slot], rec, cluster.kube, mode, chart, CHART_DIR).run()
                checks = evaluate(ev)
                for res in checks:
                    verdict = "SKIP" if res["ok"] is None else ("PASS" if res["ok"] else "FAIL")
                    log(f"  [{verdict}] helm {slot}: {res['id']}" + ("" if res["ok"] is not False else f": {'; '.join(res['failures'])}"))
                report["helm"][slot] = {**helm_meta[slot], "checks": checks, "wait_ordering": wait_ordering_facts(ev), "evidence": compact(ev)}
                full_evidence[slot] = ev
        except VerificationError as exc:
            aborted.append(str(exc))
            log(f"FAIL: {exc}")

    def teardown() -> None:
        try:
            log("tearing down: only what this run acquired")
        finally:
            teardown_failures.extend(run_teardown(run.steps()))
        for failure in teardown_failures:
            log(f"TEARDOWN FAILED: {failure}")

    run_guarded(body, teardown, guard or SignalGuard())
    report["server"] = run.cluster.info if run.cluster is not None else {}
    report["teardown"] = run.teardown
    report.update(summarize(report["helm"], mode, teardown_failures))
    if aborted:
        report["status"] = "FAIL"
        report["failures"] = [f"run aborted: {reason}" for reason in aborted] + report["failures"]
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


def build_stage_tar(bin_dir: pathlib.Path | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path in stage_members():
            info = tf.gettarinfo(str(path), arcname=str(pathlib.PurePosixPath("tools") / path.relative_to(TOOLS).as_posix()))
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o700 if path.suffix in (".py", ".sh") else 0o600
            with open(path, "rb") as fh:
                tf.addfile(info, fh)
        if bin_dir is not None:
            for b in cds.REQUIRED_BINS:
                bpath = bin_dir / b
                with open(bpath, "rb") as fh:
                    st = os.fstat(fh.fileno())
                    check(stat.S_ISREG(st.st_mode), f"local binary {bpath} is not a regular file")
                    info = tarfile.TarInfo(name=f"bin/{b}")
                    info.type = tarfile.REGTYPE
                    info.size = st.st_size
                    info.mtime = int(st.st_mtime)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mode = 0o700
                    tf.addfile(info, fh)
    return buf.getvalue()


def make_stage_name() -> str:
    """Deterministic per-run stage directory name known to the caller before
    invoking `remote_stage_script`."""
    return f"{RUN_DIR_PREFIX}stage-{secrets.token_hex(12)}"


def make_stage_token() -> str:
    """Per-run unguessable 128-bit marker token written inside the stage
    directory so cleanup and undo only ever remove this invocation's stage."""
    return secrets.token_hex(16)


def _validate_stage_parent(parent: str) -> str:
    clean = parent.rstrip("/")
    if not clean.startswith("/") or os.path.normpath(clean) != clean or any(ch in clean for ch in "\r\n\0"):
        raise VerificationError(f"refusing unsafe --work-dir {parent!r}")
    return clean


def _validate_stage_name(stage_name: str) -> str:
    if re.fullmatch(rf"{re.escape(RUN_DIR_PREFIX)}stage-[0-9A-Za-z_-]+", stage_name) is None:
        raise VerificationError(f"invalid stage directory name {stage_name!r}")
    return stage_name


def _validate_stage_token(token: str) -> str:
    if re.fullmatch(r"[0-9a-fA-F]{16,128}", token) is None:
        raise VerificationError(f"invalid stage token {token!r}")
    return token


_REMOTE_STAGE_PY = textwrap.dedent(
    r"""
    import ctypes, errno, os, stat, sys

    parent_dir, stage_name, stage_token, xattr_name_arg, create_flag = sys.argv[1:6]
    xattr_name = xattr_name_arg.encode("ascii")
    create_parent = create_flag == "1"
    DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    AT_EMPTY_PATH = 0x1000
    RENAME_NOREPLACE = 1
    me = os.geteuid()
    os.umask(0o077)


    class FileHandle(ctypes.Structure):
        _fields_ = [
            ("handle_bytes", ctypes.c_uint),
            ("handle_type", ctypes.c_int),
            ("f_handle", ctypes.c_ubyte * 128),
        ]


    _libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(_libc, "name_to_handle_at") or not hasattr(_libc, "renameat2"):
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    _name_to_handle_at = _libc.name_to_handle_at
    _name_to_handle_at.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.POINTER(FileHandle),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
    ]
    _name_to_handle_at.restype = ctypes.c_int
    _renameat2 = _libc.renameat2
    _renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    _renameat2.restype = ctypes.c_int


    def renameat2_noreplace(old_dir_fd, old_name, new_dir_fd, new_name):
        ctypes.set_errno(0)
        rc = _renameat2(old_dir_fd, os.fsencode(old_name), new_dir_fd, os.fsencode(new_name), RENAME_NOREPLACE)
        if rc != 0:
            err = ctypes.get_errno() or errno.EIO
            raise OSError(err, os.strerror(err), old_name, None, new_name)


    def fail(msg):
        sys.stderr.write(msg + "\n")
        sys.exit(1)


    def fdinfo_mnt_id(fd):
        try:
            with open("/proc/self/fdinfo/%d" % (fd,), "r", encoding="ascii") as fh:
                for line in fh:
                    if line.startswith("mnt_id:"):
                        return int(line.split(":", 1)[1].strip())
        except (OSError, ValueError):
            return None
        return None


    def fd_identity(fd):
        fh = FileHandle()
        fh.handle_bytes = 128
        mnt_id = ctypes.c_int(0)
        ctypes.set_errno(0)
        rc = _name_to_handle_at(fd, b"", ctypes.byref(fh), ctypes.byref(mnt_id), AT_EMPTY_PATH)
        if rc != 0:
            err = ctypes.get_errno() or errno.EOPNOTSUPP
            raise OSError(err, "name_to_handle_at failed: %s" % (os.strerror(err),))
        if fh.handle_bytes <= 0 or fh.handle_bytes > 128:
            raise OSError(errno.EIO, "invalid file handle length %d" % (fh.handle_bytes,))
        mid = int(mnt_id.value)
        proc_mid = fdinfo_mnt_id(fd)
        if proc_mid is not None and proc_mid != mid:
            raise OSError(errno.EXDEV, "mount id mismatch (%d != %d)" % (mid, proc_mid))
        handle_str = "%d:%s" % (int(fh.handle_type), bytes(fh.f_handle[:fh.handle_bytes]).hex())
        return mid, handle_str


    def fd_mnt_id(fd):
        fh = FileHandle()
        fh.handle_bytes = 128
        mnt_id = ctypes.c_int(0)
        ctypes.set_errno(0)
        rc = _name_to_handle_at(fd, b"", ctypes.byref(fh), ctypes.byref(mnt_id), AT_EMPTY_PATH)
        if rc == 0:
            mid = int(mnt_id.value)
            proc_mid = fdinfo_mnt_id(fd)
            if proc_mid is not None and proc_mid != mid:
                raise OSError(errno.EXDEV, "mount id mismatch (%d != %d)" % (mid, proc_mid))
            return mid
        err = ctypes.get_errno()
        if err == errno.EOPNOTSUPP:
            proc_mid = fdinfo_mnt_id(fd)
            if proc_mid is not None:
                return proc_mid
        raise OSError(err or errno.EOPNOTSUPP, "unable to verify mount id: %s" % (os.strerror(err) if err else "unsupported",))


    def make_id(st, mnt_id, handle_str):
        return "%d:%d:%d:%s" % (st.st_dev, st.st_ino, mnt_id, handle_str)


    def check_dir_trust(st, label):
        if not stat.S_ISDIR(st.st_mode):
            fail("stage path component %s is not a real directory" % (label,))
        if st.st_uid not in (0, me):
            fail("stage path component %s is owned by uid %d" % (label, st.st_uid))
        if st.st_mode & 0o022:
            if st.st_uid != 0 or not (st.st_mode & stat.S_ISVTX):
                fail("stage path component %s is group/world-writable (%o)" % (label, stat.S_IMODE(st.st_mode)))


    def walk_parent_from_root(path, allow_create):
        parts = [c for c in path.split("/") if c]
        if not path.startswith("/") or not parts or os.path.normpath(path) != path:
            fail("unsafe parent_dir %r" % (path,))
        cur_fd = os.open("/", DIR_FLAGS)
        try:
            check_dir_trust(os.fstat(cur_fd), "/")
            cur_path = ""
            for idx, comp in enumerate(parts):
                is_last = idx == len(parts) - 1
                next_path = cur_path + "/" + comp
                try:
                    nxt_fd = os.open(comp, DIR_FLAGS, dir_fd=cur_fd)
                except FileNotFoundError:
                    if is_last and allow_create:
                        try:
                            os.mkdir(comp, 0o700, dir_fd=cur_fd)
                        except FileExistsError:
                            pass
                        nxt_fd = os.open(comp, DIR_FLAGS, dir_fd=cur_fd)
                    else:
                        fail("stage path component %s does not exist" % (next_path,))
                except OSError as exc:
                    fail("stage path component %s is not a real directory: %s" % (next_path, exc.strerror or exc))
                try:
                    check_dir_trust(os.fstat(nxt_fd), next_path)
                except BaseException:
                    os.close(nxt_fd)
                    raise
                os.close(cur_fd)
                cur_fd = nxt_fd
                cur_path = next_path
            res = cur_fd
            cur_fd = None
            return res
        finally:
            if cur_fd is not None:
                os.close(cur_fd)


    def rollback_verified_stage(pfd, sfd, sname, sst, smnt_id, shandle, expected_bytes):
        try:
            if os.getxattr(sfd, xattr_name) != expected_bytes:
                return
        except OSError:
            return
        expected_sid = make_id(sst, smnt_id, shandle)
        seq_counter = [0]

        def purge(cur_fd, depth):
            if depth > 64:
                raise OSError(errno.ELOOP, "nesting too deep")
            entries = sorted(os.listdir(cur_fd))
            existing = set(entries)
            for entry in entries:
                est = os.stat(entry, dir_fd=cur_fd, follow_symlinks=False)
                if est.st_dev != sst.st_dev:
                    raise OSError(errno.EXDEV, "refusing cross-device removal")
                if stat.S_ISDIR(est.st_mode):
                    sub_fd = os.open(entry, DIR_FLAGS, dir_fd=cur_fd)
                    try:
                        sub_st = os.fstat(sub_fd)
                        if sub_st.st_dev != sst.st_dev:
                            raise OSError(errno.EXDEV, "refusing cross-device removal")
                        if fd_mnt_id(sub_fd) != smnt_id:
                            raise OSError(errno.EXDEV, "refusing cross-mount removal")
                        sub_mid, sub_hdl = fd_identity(sub_fd)
                        if sub_mid != smnt_id:
                            raise OSError(errno.EXDEV, "refusing cross-mount removal")
                        sub_id = make_id(sub_st, sub_mid, sub_hdl)
                        purge(sub_fd, depth + 1)
                        if os.listdir(sub_fd) != []:
                            raise OSError(errno.ENOTEMPTY, "subdir not empty after purge")
                        while True:
                            seq = seq_counter[0]
                            seq_counter[0] += 1
                            qname = ".rk-rm-%s-%d" % (stage_token[:12], seq)
                            if qname not in existing:
                                break
                        existing.add(qname)
                        renameat2_noreplace(cur_fd, entry, cur_fd, qname)
                        q_ok = False
                        q_fd = None
                        try:
                            q_fd = os.open(qname, DIR_FLAGS, dir_fd=cur_fd)
                            q_st = os.fstat(q_fd)
                            q_mid = fd_mnt_id(q_fd)
                            q_id_mid, q_hdl = fd_identity(q_fd)
                            if (
                                q_st.st_dev == sst.st_dev
                                and q_mid == smnt_id
                                and q_id_mid == smnt_id
                                and make_id(q_st, q_id_mid, q_hdl) == sub_id
                                and os.listdir(q_fd) == []
                            ):
                                q_ok = True
                        except OSError:
                            q_ok = False
                        finally:
                            if q_fd is not None:
                                os.close(q_fd)
                        if not q_ok:
                            try:
                                renameat2_noreplace(cur_fd, qname, cur_fd, entry)
                            except OSError:
                                pass
                            raise OSError(errno.EINVAL, "concurrent replacement detected before removal; replacement preserved")
                        os.rmdir(qname, dir_fd=cur_fd)
                        if os.fstat(sub_fd).st_nlink != 0:
                            raise OSError(errno.EBUSY, "subdir survived rmdir")
                    finally:
                        os.close(sub_fd)
                else:
                    os.unlink(entry, dir_fd=cur_fd)

        purge(sfd, 0)
        if os.listdir(sfd) != []:
            return
        if os.getxattr(sfd, xattr_name) != expected_bytes:
            return
        qstage = ".rk-helm-rm-%s" % (stage_token[:16],)
        renameat2_noreplace(pfd, sname, pfd, qstage)
        q_ok = False
        q_fd = None
        try:
            q_fd = os.open(qstage, DIR_FLAGS, dir_fd=pfd)
            q_st = os.fstat(q_fd)
            q_mid = fd_mnt_id(q_fd)
            q_id_mid, q_hdl = fd_identity(q_fd)
            if (
                q_st.st_dev == sst.st_dev
                and q_mid == smnt_id
                and q_id_mid == smnt_id
                and make_id(q_st, q_id_mid, q_hdl) == expected_sid
                and os.getxattr(q_fd, xattr_name) == expected_bytes
                and os.listdir(q_fd) == []
            ):
                q_ok = True
        except OSError:
            q_ok = False
        finally:
            if q_fd is not None:
                os.close(q_fd)
        if not q_ok:
            try:
                renameat2_noreplace(pfd, qstage, pfd, sname)
            except OSError:
                pass
            return
        os.rmdir(qstage, dir_fd=pfd)


    parent_fd = None
    parent_st = None
    parent_mnt_id = None
    stage_fd = None
    stage_st = None
    stage_mnt_id = None
    stage_handle = None
    stage_id = None
    stage_mount_verified = False
    xattr_bytes = None
    xattr_written = False
    printed = False

    try:
        parent_fd = walk_parent_from_root(parent_dir, create_parent)
        parent_st = os.fstat(parent_fd)
        parent_mnt_id, parent_handle = fd_identity(parent_fd)
        parent_id = make_id(parent_st, parent_mnt_id, parent_handle)

        os.mkdir(stage_name, 0o700, dir_fd=parent_fd)
        stage_fd = os.open(stage_name, DIR_FLAGS, dir_fd=parent_fd)
        stage_st = os.fstat(stage_fd)
        if stage_st.st_dev != parent_st.st_dev:
            fail("stage dir crosses filesystem mount (dev %d != %d; not touched)" % (stage_st.st_dev, parent_st.st_dev))
        try:
            stage_mnt_check = fd_mnt_id(stage_fd)
        except OSError as exc:
            fail("stage dir crosses filesystem mount: %s (not touched)" % (exc.strerror or exc))
        if stage_mnt_check != parent_mnt_id:
            fail("stage dir crosses filesystem mount (mnt_id %d != %d; not touched)" % (stage_mnt_check, parent_mnt_id))
        stage_mnt_id, stage_handle = fd_identity(stage_fd)
        if stage_mnt_id != parent_mnt_id:
            fail("stage dir crosses filesystem mount (mnt_id %d != %d; not touched)" % (stage_mnt_id, parent_mnt_id))
        if stage_st.st_uid != me:
            fail("stage dir owned by uid %d (expected %d)" % (stage_st.st_uid, me))
        if (stage_st.st_mode & 0o077) != 0:
            fail("stage dir mode is %o (group/world perms disallowed)" % (stat.S_IMODE(stage_st.st_mode),))
        stage_mount_verified = True
        os.fchmod(stage_fd, 0o700)
        stage_st = os.fstat(stage_fd)
        if stage_st.st_dev != parent_st.st_dev or fd_mnt_id(stage_fd) != parent_mnt_id:
            fail("stage dir crossed filesystem mount during staging")
        if (stage_st.st_mode & 0o7777) != 0o700:
            fail("stage dir mode is %o (expected 700)" % (stage_st.st_mode & 0o7777,))
        if os.listdir(stage_fd) != []:
            fail("newly created stage dir is not empty")

        stage_id = make_id(stage_st, stage_mnt_id, stage_handle)
        xattr_bytes = ("%s %s %s" % (stage_token, parent_id, stage_id)).encode("ascii")
        try:
            os.setxattr(stage_fd, xattr_name, xattr_bytes)
        except OSError as exc:
            if exc.errno in (errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP)):
                fail(
                    "staging filesystem at %s does not support user.* extended attributes (%s: %s; "
                    "tmpfs requires Linux 6.6+): pass --work-dir <dir> on a filesystem with user.* xattr support (e.g. ext4/btrfs/xfs)"
                    % (parent_dir, xattr_name_arg, exc.strerror or exc)
                )
            raise
        if os.getxattr(stage_fd, xattr_name) != xattr_bytes:
            fail("stage xattr marker failed creation verification")
        xattr_written = True

        os.mkdir("bin", 0o700, dir_fd=stage_fd)
        bin_fd = os.open("bin", DIR_FLAGS, dir_fd=stage_fd)
        try:
            bst = os.fstat(bin_fd)
            if bst.st_dev != stage_st.st_dev or fd_mnt_id(bin_fd) != stage_mnt_id:
                fail("stage bin dir crosses filesystem mount")
            if bst.st_uid != me or (bst.st_mode & 0o077) != 0:
                fail("stage bin dir failed creation verification")
            if (bst.st_mode & 0o7777) != 0o700:
                os.fchmod(bin_fd, 0o700)
                bst = os.fstat(bin_fd)
            if (bst.st_mode & 0o7777) != 0o700 or bst.st_dev != stage_st.st_dev or fd_mnt_id(bin_fd) != stage_mnt_id:
                fail("stage bin dir failed creation verification")
        finally:
            os.close(bin_fd)

        # Fresh FD-pinned re-walk from `/` right before printing stdout handoff
        # so a concurrent rename/swap of `parent_dir` or `stage_name` fails closed.
        verify_pfd = walk_parent_from_root(parent_dir, False)
        try:
            vp_st = os.fstat(verify_pfd)
            vp_mnt_id, vp_handle = fd_identity(verify_pfd)
            if (vp_st.st_dev, vp_st.st_ino) != (parent_st.st_dev, parent_st.st_ino) or (vp_mnt_id, vp_handle) != (parent_mnt_id, parent_handle):
                fail("parent dir identity changed during staging")
            try:
                verify_sfd = os.open(stage_name, DIR_FLAGS, dir_fd=verify_pfd)
            except OSError as exc:
                fail("stage dir %s disappeared during staging: %s" % (parent_dir + "/" + stage_name, exc.strerror or exc))
            try:
                vs_st = os.fstat(verify_sfd)
                vs_mnt_id, vs_handle = fd_identity(verify_sfd)
                if (vs_st.st_dev, vs_st.st_ino) != (stage_st.st_dev, stage_st.st_ino) or (vs_mnt_id, vs_handle) != (stage_mnt_id, stage_handle):
                    fail("stage dir identity changed during staging")
                if os.getxattr(verify_sfd, xattr_name) != xattr_bytes:
                    fail("stage dir xattr marker changed during staging")
            finally:
                os.close(verify_sfd)
        finally:
            os.close(verify_pfd)

        chk_parent = os.fstat(parent_fd)
        chk_pmnt, chk_phdl = fd_identity(parent_fd)
        if (chk_parent.st_dev, chk_parent.st_ino) != (parent_st.st_dev, parent_st.st_ino) or (chk_pmnt, chk_phdl) != (parent_mnt_id, parent_handle):
            fail("parent dir identity changed during staging")

        stage_path = parent_dir + "/" + stage_name
        sys.stdout.write("%s %s %s\n" % (stage_path, stage_id, parent_id))
        sys.stdout.flush()
        printed = True
    except SystemExit:
        raise
    except BaseException as exc:
        sys.stderr.write("remote staging failed: %s\n" % (exc,))
        sys.exit(1)
    finally:
        if not printed and parent_fd is not None and stage_fd is not None and stage_st is not None:
            try:
                if xattr_written and xattr_bytes is not None and stage_mnt_id is not None and stage_handle is not None:
                    rollback_verified_stage(parent_fd, stage_fd, stage_name, stage_st, stage_mnt_id, stage_handle, xattr_bytes)
                elif (
                    stage_mount_verified
                    and parent_st is not None
                    and parent_mnt_id is not None
                    and stage_mnt_id == parent_mnt_id
                    and stage_handle is not None
                    and stage_st.st_dev == parent_st.st_dev
                    and stage_st.st_uid == me
                    and (stage_st.st_mode & 0o077) == 0
                    and os.listdir(stage_fd) == []
                ):
                    exp_sid = make_id(stage_st, stage_mnt_id, stage_handle)
                    qstage = ".rk-helm-rm-%s" % (stage_token[:16],)
                    renameat2_noreplace(parent_fd, stage_name, parent_fd, qstage)
                    q_ok = False
                    q_fd = None
                    try:
                        q_fd = os.open(qstage, DIR_FLAGS, dir_fd=parent_fd)
                        q_st = os.fstat(q_fd)
                        q_mid = fd_mnt_id(q_fd)
                        q_id_mid, q_hdl = fd_identity(q_fd)
                        if (
                            q_st.st_dev == parent_st.st_dev
                            and q_mid == parent_mnt_id
                            and q_id_mid == parent_mnt_id
                            and make_id(q_st, q_id_mid, q_hdl) == exp_sid
                            and os.listdir(q_fd) == []
                        ):
                            q_ok = True
                    except OSError:
                        q_ok = False
                    finally:
                        if q_fd is not None:
                            os.close(q_fd)
                    if q_ok:
                        os.rmdir(qstage, dir_fd=parent_fd)
                    else:
                        try:
                            renameat2_noreplace(parent_fd, qstage, parent_fd, stage_name)
                        except OSError:
                            pass
            except BaseException:
                pass
        if stage_fd is not None:
            os.close(stage_fd)
        if parent_fd is not None:
            os.close(parent_fd)
    """
)


_REMOTE_EXTRACT_PY = textwrap.dedent(
    r"""
    import ctypes, errno, os, stat, sys, tarfile

    parent_dir, stage_name, stage_token, xattr_name_arg, exp_parent_id, exp_stage_id = sys.argv[1:7]
    xattr_name = xattr_name_arg.encode("ascii")
    DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    AT_EMPTY_PATH = 0x1000
    me = os.geteuid()
    os.umask(0o077)


    class FileHandle(ctypes.Structure):
        _fields_ = [
            ("handle_bytes", ctypes.c_uint),
            ("handle_type", ctypes.c_int),
            ("f_handle", ctypes.c_ubyte * 128),
        ]


    _libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(_libc, "name_to_handle_at"):
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    _name_to_handle_at = _libc.name_to_handle_at
    _name_to_handle_at.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.POINTER(FileHandle),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
    ]
    _name_to_handle_at.restype = ctypes.c_int


    def fail(msg):
        sys.stderr.write(msg + "\n")
        sys.exit(1)


    def fdinfo_mnt_id(fd):
        try:
            with open("/proc/self/fdinfo/%d" % (fd,), "r", encoding="ascii") as fh:
                for line in fh:
                    if line.startswith("mnt_id:"):
                        return int(line.split(":", 1)[1].strip())
        except (OSError, ValueError):
            return None
        return None


    def fd_identity(fd):
        fh = FileHandle()
        fh.handle_bytes = 128
        mnt_id = ctypes.c_int(0)
        ctypes.set_errno(0)
        rc = _name_to_handle_at(fd, b"", ctypes.byref(fh), ctypes.byref(mnt_id), AT_EMPTY_PATH)
        if rc != 0:
            err = ctypes.get_errno() or errno.EOPNOTSUPP
            raise OSError(err, "name_to_handle_at failed: %s" % (os.strerror(err),))
        if fh.handle_bytes <= 0 or fh.handle_bytes > 128:
            raise OSError(errno.EIO, "invalid file handle length %d" % (fh.handle_bytes,))
        mid = int(mnt_id.value)
        proc_mid = fdinfo_mnt_id(fd)
        if proc_mid is not None and proc_mid != mid:
            raise OSError(errno.EXDEV, "mount id mismatch (%d != %d)" % (mid, proc_mid))
        handle_str = "%d:%s" % (int(fh.handle_type), bytes(fh.f_handle[:fh.handle_bytes]).hex())
        return mid, handle_str


    def fd_mnt_id(fd):
        fh = FileHandle()
        fh.handle_bytes = 128
        mnt_id = ctypes.c_int(0)
        ctypes.set_errno(0)
        rc = _name_to_handle_at(fd, b"", ctypes.byref(fh), ctypes.byref(mnt_id), AT_EMPTY_PATH)
        if rc == 0:
            mid = int(mnt_id.value)
            proc_mid = fdinfo_mnt_id(fd)
            if proc_mid is not None and proc_mid != mid:
                raise OSError(errno.EXDEV, "mount id mismatch (%d != %d)" % (mid, proc_mid))
            return mid
        err = ctypes.get_errno()
        if err == errno.EOPNOTSUPP:
            proc_mid = fdinfo_mnt_id(fd)
            if proc_mid is not None:
                return proc_mid
        raise OSError(err or errno.EOPNOTSUPP, "unable to verify mount id: %s" % (os.strerror(err) if err else "unsupported",))


    def make_id(st, mnt_id, handle_str):
        return "%d:%d:%d:%s" % (st.st_dev, st.st_ino, mnt_id, handle_str)


    def check_dir_trust(st, label):
        if not stat.S_ISDIR(st.st_mode):
            fail("stage path component %s is not a real directory" % (label,))
        if st.st_uid not in (0, me):
            fail("stage path component %s is owned by uid %d" % (label, st.st_uid))
        if st.st_mode & 0o022:
            if st.st_uid != 0 or not (st.st_mode & stat.S_ISVTX):
                fail("stage path component %s is group/world-writable (%o)" % (label, stat.S_IMODE(st.st_mode)))


    def walk_parent_from_root(path):
        parts = [c for c in path.split("/") if c]
        if not path.startswith("/") or not parts or os.path.normpath(path) != path:
            fail("unsafe parent_dir %r" % (path,))
        cur_fd = os.open("/", DIR_FLAGS)
        try:
            check_dir_trust(os.fstat(cur_fd), "/")
            cur_path = ""
            for comp in parts:
                next_path = cur_path + "/" + comp
                try:
                    nxt_fd = os.open(comp, DIR_FLAGS, dir_fd=cur_fd)
                except OSError as exc:
                    fail("stage path component %s is not a real directory: %s" % (next_path, exc.strerror or exc))
                try:
                    check_dir_trust(os.fstat(nxt_fd), next_path)
                except BaseException:
                    os.close(nxt_fd)
                    raise
                os.close(cur_fd)
                cur_fd = nxt_fd
                cur_path = next_path
            res = cur_fd
            cur_fd = None
            return res
        finally:
            if cur_fd is not None:
                os.close(cur_fd)


    def ensure_dir_chain(root_fd, comps, root_dev, root_mnt_id):
        cur_fd = os.dup(root_fd)
        try:
            for comp in comps:
                try:
                    os.mkdir(comp, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                nxt_fd = os.open(comp, DIR_FLAGS, dir_fd=cur_fd)
                try:
                    nst = os.fstat(nxt_fd)
                    if nst.st_dev != root_dev or fd_mnt_id(nxt_fd) != root_mnt_id:
                        fail("upload subdir %s crosses filesystem mount" % (comp,))
                    if nst.st_uid != me or (nst.st_mode & 0o077) != 0:
                        fail("upload subdir %s has unsafe ownership/mode" % (comp,))
                    if (nst.st_mode & 0o7777) != 0o700:
                        os.fchmod(nxt_fd, 0o700)
                        nst = os.fstat(nxt_fd)
                        if (nst.st_mode & 0o7777) != 0o700:
                            fail("upload subdir %s failed mode enforcement" % (comp,))
                except BaseException:
                    os.close(nxt_fd)
                    raise
                os.close(cur_fd)
                cur_fd = nxt_fd
            res = cur_fd
            cur_fd = None
            return res
        finally:
            if cur_fd is not None:
                os.close(cur_fd)


    def extract_stage_tar(stage_fd, stage_st, stage_mnt_id):
        count = 0
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz") as tf:
            for member in tf:
                if not (member.isfile() or member.isdir()):
                    fail("refusing non-regular tar member %r (type=%r)" % (member.name, member.type))
                raw_name = member.name
                if not raw_name or "\0" in raw_name or "\\" in raw_name or raw_name.startswith("/"):
                    fail("refusing unsafe tar member path %r" % (raw_name,))
                trimmed = raw_name.rstrip("/") if member.isdir() else raw_name
                if not trimmed:
                    fail("refusing unsafe tar member path %r" % (raw_name,))
                comps = trimmed.split("/")
                if any(c in ("", ".", "..") for c in comps):
                    fail("refusing unsafe tar member path %r" % (raw_name,))
                if member.isdir():
                    dfd = ensure_dir_chain(stage_fd, comps, stage_st.st_dev, stage_mnt_id)
                    os.close(dfd)
                    continue
                parent_comps = comps[:-1]
                leaf = comps[-1]
                dfd = ensure_dir_chain(stage_fd, parent_comps, stage_st.st_dev, stage_mnt_id)
                try:
                    fmode = 0o700 if (member.mode & 0o100) else 0o600
                    out_fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, fmode, dir_fd=dfd)
                    try:
                        fst = os.fstat(out_fd)
                        if not stat.S_ISREG(fst.st_mode) or fst.st_dev != stage_st.st_dev or fst.st_uid != me:
                            fail("extracted file %r failed fstat verification" % (raw_name,))
                        os.fchmod(out_fd, fmode)
                        src = tf.extractfile(member)
                        if src is None:
                            fail("missing data stream for tar member %r" % (raw_name,))
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            view = memoryview(chunk)
                            off = 0
                            while off < len(view):
                                off += os.write(out_fd, view[off:])
                    finally:
                        os.close(out_fd)
                    count += 1
                finally:
                    os.close(dfd)
        if count == 0:
            fail("tar stream contained no regular files")


    parent_fd = None
    stage_fd = None
    stage_path = parent_dir + "/" + stage_name
    try:
        parent_fd = walk_parent_from_root(parent_dir)
        parent_st = os.fstat(parent_fd)
        parent_mnt_id, parent_handle = fd_identity(parent_fd)
        parent_id = make_id(parent_st, parent_mnt_id, parent_handle)
        if parent_id != exp_parent_id:
            fail("work dir %s identity changed before upload (%s != %s; not touched)" % (parent_dir, parent_id, exp_parent_id))

        try:
            stage_fd = os.open(stage_name, DIR_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            fail("stage dir %s unavailable for upload: %s" % (stage_path, exc.strerror or exc))

        stage_st = os.fstat(stage_fd)
        if stage_st.st_dev != parent_st.st_dev or fd_mnt_id(stage_fd) != parent_mnt_id:
            fail("stage dir %s crosses filesystem mount before upload (not touched)" % (stage_path,))
        stage_mnt_id, stage_handle = fd_identity(stage_fd)
        if stage_mnt_id != parent_mnt_id:
            fail("stage dir %s crosses filesystem mount before upload (not touched)" % (stage_path,))
        stage_id = make_id(stage_st, stage_mnt_id, stage_handle)
        if stage_id != exp_stage_id:
            fail("stage dir %s identity changed before upload (%s != %s; not touched)" % (stage_path, stage_id, exp_stage_id))
        if stage_st.st_uid != me:
            fail("stage dir %s owned by uid %d (expected %d; not touched)" % (stage_path, stage_st.st_uid, me))
        if (stage_st.st_mode & 0o7777) != 0o700:
            fail("stage dir %s mode is %o (expected 700; not touched)" % (stage_path, stage_st.st_mode & 0o7777))

        expected_xattr = ("%s %s %s" % (stage_token, parent_id, stage_id)).encode("ascii")
        try:
            got_xattr = os.getxattr(stage_fd, xattr_name)
        except OSError as exc:
            fail("stage dir %s missing verified xattr marker before upload: %s" % (stage_path, exc.strerror or exc))
        if got_xattr != expected_xattr:
            fail("stage dir %s xattr marker mismatch before upload (not touched)" % (stage_path,))

        os.fchdir(stage_fd)
        extract_stage_tar(stage_fd, stage_st, stage_mnt_id)

        post_st = os.fstat(stage_fd)
        post_mnt_id, post_handle = fd_identity(stage_fd)
        if (
            (post_st.st_dev, post_st.st_ino) != (stage_st.st_dev, stage_st.st_ino)
            or (post_mnt_id, post_handle) != (stage_mnt_id, stage_handle)
            or post_st.st_uid != me
            or (post_st.st_mode & 0o7777) != 0o700
            or post_st.st_nlink < 2
            or os.getxattr(stage_fd, xattr_name) != expected_xattr
        ):
            fail("stage dir %s identity/state changed during upload" % (stage_path,))
    except SystemExit:
        raise
    except BaseException as exc:
        sys.stderr.write("remote staging upload failed: %s\n" % (exc,))
        sys.exit(1)
    finally:
        if stage_fd is not None:
            os.close(stage_fd)
        if parent_fd is not None:
            os.close(parent_fd)
    """
)


_REMOTE_EXEC_PY = textwrap.dedent(
    r"""
    import ctypes, errno, os, stat, sys, types

    if "--" not in sys.argv[1:]:
        sys.stderr.write("remote exec launcher: missing '--' separator\n")
        sys.exit(1)
    sep_idx = sys.argv.index("--", 1)
    hdr = sys.argv[1:sep_idx]
    child_argv = sys.argv[sep_idx + 1:]
    if len(hdr) != 8:
        sys.stderr.write("remote exec launcher: invalid header arg count %d\n" % (len(hdr),))
        sys.exit(1)
    parent_dir, stage_name, stage_token, xattr_name_arg, exp_uid_arg, exp_parent_id, exp_stage_id, rel_script = hdr
    xattr_name = xattr_name_arg.encode("ascii")
    DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    AT_EMPTY_PATH = 0x1000
    os.umask(0o077)


    class FileHandle(ctypes.Structure):
        _fields_ = [
            ("handle_bytes", ctypes.c_uint),
            ("handle_type", ctypes.c_int),
            ("f_handle", ctypes.c_ubyte * 128),
        ]


    _libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(_libc, "name_to_handle_at"):
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    _name_to_handle_at = _libc.name_to_handle_at
    _name_to_handle_at.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.POINTER(FileHandle),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
    ]
    _name_to_handle_at.restype = ctypes.c_int


    def fail(msg):
        sys.stderr.write(msg + "\n")
        sys.exit(1)


    def fdinfo_mnt_id(fd):
        try:
            with open("/proc/self/fdinfo/%d" % (fd,), "r", encoding="ascii") as fh:
                for line in fh:
                    if line.startswith("mnt_id:"):
                        return int(line.split(":", 1)[1].strip())
        except (OSError, ValueError):
            return None
        return None


    def fd_identity(fd):
        fh = FileHandle()
        fh.handle_bytes = 128
        mnt_id = ctypes.c_int(0)
        ctypes.set_errno(0)
        rc = _name_to_handle_at(fd, b"", ctypes.byref(fh), ctypes.byref(mnt_id), AT_EMPTY_PATH)
        if rc != 0:
            err = ctypes.get_errno() or errno.EOPNOTSUPP
            raise OSError(err, "name_to_handle_at failed: %s" % (os.strerror(err),))
        if fh.handle_bytes <= 0 or fh.handle_bytes > 128:
            raise OSError(errno.EIO, "invalid file handle length %d" % (fh.handle_bytes,))
        mid = int(mnt_id.value)
        proc_mid = fdinfo_mnt_id(fd)
        if proc_mid is not None and proc_mid != mid:
            raise OSError(errno.EXDEV, "mount id mismatch (%d != %d)" % (mid, proc_mid))
        handle_str = "%d:%s" % (int(fh.handle_type), bytes(fh.f_handle[:fh.handle_bytes]).hex())
        return mid, handle_str


    def fd_mnt_id(fd):
        fh = FileHandle()
        fh.handle_bytes = 128
        mnt_id = ctypes.c_int(0)
        ctypes.set_errno(0)
        rc = _name_to_handle_at(fd, b"", ctypes.byref(fh), ctypes.byref(mnt_id), AT_EMPTY_PATH)
        if rc == 0:
            mid = int(mnt_id.value)
            proc_mid = fdinfo_mnt_id(fd)
            if proc_mid is not None and proc_mid != mid:
                raise OSError(errno.EXDEV, "mount id mismatch (%d != %d)" % (mid, proc_mid))
            return mid
        err = ctypes.get_errno()
        if err == errno.EOPNOTSUPP:
            proc_mid = fdinfo_mnt_id(fd)
            if proc_mid is not None:
                return proc_mid
        raise OSError(err or errno.EOPNOTSUPP, "unable to verify mount id: %s" % (os.strerror(err) if err else "unsupported",))


    def make_id(st, mnt_id, handle_str):
        return "%d:%d:%d:%s" % (st.st_dev, st.st_ino, mnt_id, handle_str)


    try:
        expected_uid = os.geteuid() if exp_uid_arg == "" else int(exp_uid_arg)
    except ValueError:
        fail("invalid expected_uid %r" % (exp_uid_arg,))
    if expected_uid < 0:
        fail("invalid expected_uid %d" % (expected_uid,))


    def check_dir_trust(st, label):
        if not stat.S_ISDIR(st.st_mode):
            fail("stage path component %s is not a real directory" % (label,))
        if st.st_uid not in (0, expected_uid):
            fail("stage path component %s is owned by uid %d" % (label, st.st_uid))
        if st.st_mode & 0o022:
            if st.st_uid != 0 or not (st.st_mode & stat.S_ISVTX):
                fail("stage path component %s is group/world-writable (%o)" % (label, stat.S_IMODE(st.st_mode)))


    def walk_parent_from_root(path):
        parts = [c for c in path.split("/") if c]
        if not path.startswith("/") or not parts or os.path.normpath(path) != path:
            fail("unsafe parent_dir %r" % (path,))
        cur_fd = os.open("/", DIR_FLAGS)
        try:
            check_dir_trust(os.fstat(cur_fd), "/")
            cur_path = ""
            for comp in parts:
                next_path = cur_path + "/" + comp
                try:
                    nxt_fd = os.open(comp, DIR_FLAGS, dir_fd=cur_fd)
                except OSError as exc:
                    fail("stage path component %s is not a real directory: %s" % (next_path, exc.strerror or exc))
                try:
                    check_dir_trust(os.fstat(nxt_fd), next_path)
                except BaseException:
                    os.close(nxt_fd)
                    raise
                os.close(cur_fd)
                cur_fd = nxt_fd
                cur_path = next_path
            res = cur_fd
            cur_fd = None
            return res
        finally:
            if cur_fd is not None:
                os.close(cur_fd)


    def check_stage_inner_dir(fd, label, root_dev, root_mnt_id):
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            fail("stage inner path %s is not a real directory" % (label,))
        if st.st_dev != root_dev or fd_mnt_id(fd) != root_mnt_id:
            fail("stage inner path %s crosses filesystem mount" % (label,))
        if st.st_uid != expected_uid:
            fail("stage inner path %s owned by uid %d (expected %d)" % (label, st.st_uid, expected_uid))
        if (st.st_mode & 0o022) != 0:
            fail("stage inner path %s is group/world-writable (%o)" % (label, stat.S_IMODE(st.st_mode)))


    parent_fd = None
    stage_fd = None
    script_fd = None
    script_bytes = None
    script_path = None
    stage_path = parent_dir + "/" + stage_name
    try:
        if not rel_script or "\0" in rel_script or "\\" in rel_script or rel_script.startswith("/"):
            fail("unsafe relative script path %r" % (rel_script,))
        rel_comps = rel_script.split("/")
        if any(c in ("", ".", "..") for c in rel_comps):
            fail("unsafe relative script path %r" % (rel_script,))

        parent_fd = walk_parent_from_root(parent_dir)
        parent_st = os.fstat(parent_fd)
        parent_mnt_id, parent_handle = fd_identity(parent_fd)
        parent_id = make_id(parent_st, parent_mnt_id, parent_handle)
        if parent_id != exp_parent_id:
            fail("work dir %s identity changed before exec (%s != %s; refusing launch)" % (parent_dir, parent_id, exp_parent_id))

        try:
            stage_fd = os.open(stage_name, DIR_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            fail("stage dir %s unavailable before exec: %s" % (stage_path, exc.strerror or exc))

        stage_st = os.fstat(stage_fd)
        if stage_st.st_dev != parent_st.st_dev or fd_mnt_id(stage_fd) != parent_mnt_id:
            fail("stage dir %s crosses filesystem mount before exec (refusing launch)" % (stage_path,))
        stage_mnt_id, stage_handle = fd_identity(stage_fd)
        if stage_mnt_id != parent_mnt_id:
            fail("stage dir %s crosses filesystem mount before exec (refusing launch)" % (stage_path,))
        stage_id = make_id(stage_st, stage_mnt_id, stage_handle)
        if stage_id != exp_stage_id:
            fail("stage dir %s identity changed before exec (%s != %s; refusing launch)" % (stage_path, stage_id, exp_stage_id))
        if stage_st.st_uid != expected_uid:
            fail("stage dir %s owned by uid %d (expected %d; refusing launch)" % (stage_path, stage_st.st_uid, expected_uid))
        if (stage_st.st_mode & 0o7777) != 0o700:
            fail("stage dir %s mode is %o (expected 700; refusing launch)" % (stage_path, stage_st.st_mode & 0o7777))

        expected_xattr = ("%s %s %s" % (stage_token, parent_id, stage_id)).encode("ascii")
        try:
            got_xattr = os.getxattr(stage_fd, xattr_name)
        except OSError as exc:
            fail("stage dir %s missing verified xattr marker before exec: %s" % (stage_path, exc.strerror or exc))
        if got_xattr != expected_xattr:
            fail("stage dir %s xattr marker mismatch before exec (refusing launch)" % (stage_path,))

        # Verify `./bin` directory inside stage_fd before handing control to the harness.
        try:
            bin_fd = os.open("bin", DIR_FLAGS, dir_fd=stage_fd)
        except OSError as exc:
            fail("stage bin dir unavailable before exec: %s" % (exc.strerror or exc))
        try:
            check_stage_inner_dir(bin_fd, "bin", stage_st.st_dev, stage_mnt_id)
        finally:
            os.close(bin_fd)

        # Walk intermediate directories and open target script strictly via dir_fd + O_NOFOLLOW.
        cur_fd = os.dup(stage_fd)
        try:
            walked = ""
            for comp in rel_comps[:-1]:
                walked = comp if not walked else walked + "/" + comp
                try:
                    nxt_fd = os.open(comp, DIR_FLAGS, dir_fd=cur_fd)
                except OSError as exc:
                    fail("stage script dir %s unavailable: %s" % (walked, exc.strerror or exc))
                try:
                    check_stage_inner_dir(nxt_fd, walked, stage_st.st_dev, stage_mnt_id)
                except BaseException:
                    os.close(nxt_fd)
                    raise
                os.close(cur_fd)
                cur_fd = nxt_fd
            leaf = rel_comps[-1]
            try:
                script_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                fail("stage script %s unavailable: %s" % (rel_script, exc.strerror or exc))
        finally:
            os.close(cur_fd)

        fst = os.fstat(script_fd)
        if not stat.S_ISREG(fst.st_mode):
            fail("stage script %s is not a regular file" % (rel_script,))
        if fst.st_dev != stage_st.st_dev or fd_mnt_id(script_fd) != stage_mnt_id:
            fail("stage script %s crosses filesystem mount" % (rel_script,))
        if fst.st_uid != expected_uid:
            fail("stage script %s owned by uid %d (expected %d)" % (rel_script, fst.st_uid, expected_uid))
        if (fst.st_mode & 0o022) != 0:
            fail("stage script %s is group/world-writable (%o)" % (rel_script, stat.S_IMODE(fst.st_mode)))

        chunks = []
        while True:
            buf = os.read(script_fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        script_bytes = b"".join(chunks)

        os.fchdir(stage_fd)
        post_st = os.fstat(stage_fd)
        post_mnt_id, post_handle = fd_identity(stage_fd)
        if (
            (post_st.st_dev, post_st.st_ino) != (stage_st.st_dev, stage_st.st_ino)
            or (post_mnt_id, post_handle) != (stage_mnt_id, stage_handle)
            or os.getxattr(stage_fd, xattr_name) != expected_xattr
        ):
            fail("stage dir %s identity changed during exec preparation" % (stage_path,))
        script_path = os.path.abspath(rel_script)
    except SystemExit:
        raise
    except BaseException as exc:
        sys.stderr.write("remote exec launch failed: %s\n" % (exc,))
        sys.exit(1)
    finally:
        if script_fd is not None:
            os.close(script_fd)
        if stage_fd is not None:
            os.close(stage_fd)
        if parent_fd is not None:
            os.close(parent_fd)

    main_mod = types.ModuleType("__main__")
    main_mod.__file__ = script_path
    main_mod.__package__ = None
    main_mod.__cached__ = None
    sys.modules["__main__"] = main_mod
    sys.argv = [script_path] + child_argv
    script_dir = os.path.dirname(script_path)
    if sys.path and sys.path[0] == "":
        sys.path[0] = script_dir
    else:
        sys.path.insert(0, script_dir)
    exec(compile(script_bytes, script_path, "exec"), main_mod.__dict__)
    """
)


_REMOTE_CLEANUP_PY = textwrap.dedent(
    r"""
    import ctypes, errno, os, stat, sys

    parent_dir, stage_name, stage_token, xattr_name_arg, exp_uid_arg, exp_parent_id, exp_stage_id = sys.argv[1:8]
    xattr_name = xattr_name_arg.encode("ascii")
    DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    AT_EMPTY_PATH = 0x1000
    RENAME_NOREPLACE = 1
    os.umask(0o077)


    class FileHandle(ctypes.Structure):
        _fields_ = [
            ("handle_bytes", ctypes.c_uint),
            ("handle_type", ctypes.c_int),
            ("f_handle", ctypes.c_ubyte * 128),
        ]


    _libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(_libc, "name_to_handle_at") or not hasattr(_libc, "renameat2"):
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    _name_to_handle_at = _libc.name_to_handle_at
    _name_to_handle_at.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.POINTER(FileHandle),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
    ]
    _name_to_handle_at.restype = ctypes.c_int
    _renameat2 = _libc.renameat2
    _renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    _renameat2.restype = ctypes.c_int


    def renameat2_noreplace(old_dir_fd, old_name, new_dir_fd, new_name):
        ctypes.set_errno(0)
        rc = _renameat2(old_dir_fd, os.fsencode(old_name), new_dir_fd, os.fsencode(new_name), RENAME_NOREPLACE)
        if rc != 0:
            err = ctypes.get_errno() or errno.EIO
            raise OSError(err, os.strerror(err), old_name, None, new_name)


    def fail(msg):
        sys.stderr.write(msg + "\n")
        sys.exit(1)


    def fdinfo_mnt_id(fd):
        try:
            with open("/proc/self/fdinfo/%d" % (fd,), "r", encoding="ascii") as fh:
                for line in fh:
                    if line.startswith("mnt_id:"):
                        return int(line.split(":", 1)[1].strip())
        except (OSError, ValueError):
            return None
        return None


    def fd_identity(fd):
        fh = FileHandle()
        fh.handle_bytes = 128
        mnt_id = ctypes.c_int(0)
        ctypes.set_errno(0)
        rc = _name_to_handle_at(fd, b"", ctypes.byref(fh), ctypes.byref(mnt_id), AT_EMPTY_PATH)
        if rc != 0:
            err = ctypes.get_errno() or errno.EOPNOTSUPP
            raise OSError(err, "name_to_handle_at failed: %s" % (os.strerror(err),))
        if fh.handle_bytes <= 0 or fh.handle_bytes > 128:
            raise OSError(errno.EIO, "invalid file handle length %d" % (fh.handle_bytes,))
        mid = int(mnt_id.value)
        proc_mid = fdinfo_mnt_id(fd)
        if proc_mid is not None and proc_mid != mid:
            raise OSError(errno.EXDEV, "mount id mismatch (%d != %d)" % (mid, proc_mid))
        handle_str = "%d:%s" % (int(fh.handle_type), bytes(fh.f_handle[:fh.handle_bytes]).hex())
        return mid, handle_str


    def fd_mnt_id(fd):
        fh = FileHandle()
        fh.handle_bytes = 128
        mnt_id = ctypes.c_int(0)
        ctypes.set_errno(0)
        rc = _name_to_handle_at(fd, b"", ctypes.byref(fh), ctypes.byref(mnt_id), AT_EMPTY_PATH)
        if rc == 0:
            mid = int(mnt_id.value)
            proc_mid = fdinfo_mnt_id(fd)
            if proc_mid is not None and proc_mid != mid:
                raise OSError(errno.EXDEV, "mount id mismatch (%d != %d)" % (mid, proc_mid))
            return mid
        err = ctypes.get_errno()
        if err == errno.EOPNOTSUPP:
            proc_mid = fdinfo_mnt_id(fd)
            if proc_mid is not None:
                return proc_mid
        raise OSError(err or errno.EOPNOTSUPP, "unable to verify mount id: %s" % (os.strerror(err) if err else "unsupported",))


    def make_id(st, mnt_id, handle_str):
        return "%d:%d:%d:%s" % (st.st_dev, st.st_ino, mnt_id, handle_str)


    try:
        expected_uid = os.geteuid() if exp_uid_arg == "" else int(exp_uid_arg)
    except ValueError:
        fail("invalid expected_uid %r" % (exp_uid_arg,))
    if expected_uid < 0:
        fail("invalid expected_uid %d" % (expected_uid,))


    def check_dir_trust(st, label):
        if not stat.S_ISDIR(st.st_mode):
            fail("stage path component %s is not a real directory (not touched)" % (label,))
        if st.st_uid not in (0, expected_uid):
            fail("stage path component %s is owned by uid %d (not touched)" % (label, st.st_uid))
        if st.st_mode & 0o022:
            if st.st_uid != 0 or not (st.st_mode & stat.S_ISVTX):
                fail("stage path component %s is group/world-writable (%o; not touched)" % (label, stat.S_IMODE(st.st_mode)))


    parent_fd = None
    stage_fd = None
    stage_path = parent_dir + "/" + stage_name

    try:
        parts = [c for c in parent_dir.split("/") if c]
        if not parent_dir.startswith("/") or not parts or os.path.normpath(parent_dir) != parent_dir:
            fail("unsafe parent_dir %r (not touched)" % (parent_dir,))

        cur_fd = os.open("/", DIR_FLAGS)
        try:
            check_dir_trust(os.fstat(cur_fd), "/")
            cur_path = ""
            for comp in parts:
                next_path = cur_path + "/" + comp
                try:
                    nxt_fd = os.open(comp, DIR_FLAGS, dir_fd=cur_fd)
                except FileNotFoundError:
                    fail("work dir %s is missing; cannot confirm cleanup of %s" % (next_path, stage_path))
                except OSError as exc:
                    fail("stage path component %s is not a real directory: %s (not touched)" % (next_path, exc.strerror or exc))
                try:
                    check_dir_trust(os.fstat(nxt_fd), next_path)
                except BaseException:
                    os.close(nxt_fd)
                    raise
                os.close(cur_fd)
                cur_fd = nxt_fd
                cur_path = next_path
            parent_fd = cur_fd
            cur_fd = None
        finally:
            if cur_fd is not None:
                os.close(cur_fd)

        parent_st = os.fstat(parent_fd)
        parent_mnt_id, parent_handle = fd_identity(parent_fd)
        parent_id = make_id(parent_st, parent_mnt_id, parent_handle)
        if exp_parent_id and parent_id != exp_parent_id:
            fail("work dir %s identity changed (%s != %s; not touched)" % (parent_dir, parent_id, exp_parent_id))

        stage_quarantine = ".rk-helm-rm-%s" % (stage_token[:16],)
        already_quarantined = False
        try:
            stage_fd = os.open(stage_name, DIR_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError:
            try:
                stage_fd = os.open(stage_quarantine, DIR_FLAGS, dir_fd=parent_fd)
            except FileNotFoundError:
                extra = " (expected identity %s)" % (exp_stage_id,) if exp_stage_id else ""
                fail("stage dir %s missing; cannot confirm cleanup%s" % (stage_path, extra))
            except OSError as exc:
                fail("quarantined stage dir %s/%s is not a real directory: %s (not touched)" % (parent_dir, stage_quarantine, exc.strerror or exc))
            already_quarantined = True
        except OSError as exc:
            fail("stage dir %s is not a real directory: %s (not touched)" % (stage_path, exc.strerror or exc))

        stage_st = os.fstat(stage_fd)
        if stage_st.st_dev != parent_st.st_dev:
            fail("stage dir %s crosses filesystem mount (dev %d != %d; not touched)" % (stage_path, stage_st.st_dev, parent_st.st_dev))
        try:
            stage_mnt_check = fd_mnt_id(stage_fd)
        except OSError as exc:
            fail("stage dir %s crosses filesystem mount: %s (not touched)" % (stage_path, exc.strerror or exc))
        if stage_mnt_check != parent_mnt_id:
            fail("stage dir %s crosses filesystem mount (mnt_id %d != %d; not touched)" % (stage_path, stage_mnt_check, parent_mnt_id))
        stage_mnt_id, stage_handle = fd_identity(stage_fd)
        if stage_mnt_id != parent_mnt_id:
            fail("stage dir %s crosses filesystem mount (mnt_id %d != %d; not touched)" % (stage_path, stage_mnt_id, parent_mnt_id))
        stage_id = make_id(stage_st, stage_mnt_id, stage_handle)
        if stage_st.st_uid != expected_uid:
            fail("stage dir %s is owned by uid %d (expected %d; not touched)" % (stage_path, stage_st.st_uid, expected_uid))
        if (stage_st.st_mode & 0o077) != 0:
            fail("stage dir %s has unsafe permissions (%o; not touched)" % (stage_path, stat.S_IMODE(stage_st.st_mode)))
        if exp_stage_id and stage_id != exp_stage_id:
            fail("stage dir %s identity changed (%s != %s; not touched)" % (stage_path, stage_id, exp_stage_id))

        expected_xattr = ("%s %s %s" % (stage_token, parent_id, stage_id)).encode("ascii")
        try:
            got_xattr = os.getxattr(stage_fd, xattr_name)
        except OSError as exc:
            fail("stage dir %s is missing verified xattr marker %s: %s (not touched)" % (stage_path, xattr_name_arg, exc.strerror or exc))
        if got_xattr != expected_xattr:
            fail("stage dir %s xattr marker token/identity mismatch (not touched)" % (stage_path,))

        root_dev = parent_st.st_dev
        root_mnt_id = parent_mnt_id
        seq_counter = [0]


        def purge(cur_fd, rel_prefix, depth):
            if depth > 128:
                fail("stage dir %s nesting exceeds limit at %s" % (stage_path, rel_prefix))
            entries = sorted(os.listdir(cur_fd))
            existing = set(entries)
            for entry in entries:
                rel = entry if not rel_prefix else rel_prefix + "/" + entry
                est = os.stat(entry, dir_fd=cur_fd, follow_symlinks=False)
                if est.st_dev != root_dev:
                    fail("refusing to cross filesystem mount at %s/%s (dev %d != %d)" % (stage_path, rel, est.st_dev, root_dev))
                if stat.S_ISDIR(est.st_mode):
                    sub_fd = os.open(entry, DIR_FLAGS, dir_fd=cur_fd)
                    try:
                        sub_st = os.fstat(sub_fd)
                        if sub_st.st_dev != root_dev:
                            fail("refusing to cross filesystem mount at %s/%s (dev %d != %d)" % (stage_path, rel, sub_st.st_dev, root_dev))
                        try:
                            sub_mnt_id = fd_mnt_id(sub_fd)
                        except OSError as exc:
                            fail("refusing to cross filesystem mount at %s/%s: %s" % (stage_path, rel, exc.strerror or exc))
                        if sub_mnt_id != root_mnt_id:
                            fail("refusing to cross filesystem mount at %s/%s (mnt_id %d != %d)" % (stage_path, rel, sub_mnt_id, root_mnt_id))
                        sub_id_mnt, sub_handle = fd_identity(sub_fd)
                        if sub_id_mnt != root_mnt_id:
                            fail("refusing to cross filesystem mount at %s/%s (mnt_id %d != %d)" % (stage_path, rel, sub_id_mnt, root_mnt_id))
                        sub_id = make_id(sub_st, sub_id_mnt, sub_handle)

                        purge(sub_fd, rel, depth + 1)
                        rem_sub = os.listdir(sub_fd)
                        if rem_sub != []:
                            fail("subdir %s/%s still has unexpected entries after purge: %r" % (stage_path, rel, rem_sub))

                        while True:
                            seq = seq_counter[0]
                            seq_counter[0] += 1
                            qname = ".rk-rm-%s-%d" % (stage_token[:12], seq)
                            if qname not in existing:
                                break
                        existing.add(qname)

                        try:
                            renameat2_noreplace(cur_fd, entry, cur_fd, qname)
                        except OSError as exc:
                            fail("failed to quarantine subdir %s/%s before removal: %s" % (stage_path, rel, exc.strerror or exc))

                        q_ok = False
                        q_fd = None
                        try:
                            q_fd = os.open(qname, DIR_FLAGS, dir_fd=cur_fd)
                            q_st = os.fstat(q_fd)
                            q_mid = fd_mnt_id(q_fd)
                            q_id_mnt, q_handle = fd_identity(q_fd)
                            if (
                                q_st.st_dev == root_dev
                                and q_mid == root_mnt_id
                                and q_id_mnt == root_mnt_id
                                and make_id(q_st, q_id_mnt, q_handle) == sub_id
                                and os.listdir(q_fd) == []
                            ):
                                q_ok = True
                        except OSError:
                            q_ok = False
                        finally:
                            if q_fd is not None:
                                os.close(q_fd)

                        if not q_ok:
                            try:
                                renameat2_noreplace(cur_fd, qname, cur_fd, entry)
                            except OSError as exc:
                                fail("subdir %s/%s: concurrent replacement detected before removal (restore failed: %s)" % (stage_path, rel, exc.strerror or exc))
                            fail("subdir %s/%s: concurrent replacement detected before removal; replacement preserved" % (stage_path, rel))

                        try:
                            os.rmdir(qname, dir_fd=cur_fd)
                        except OSError as exc:
                            fail("failed to rmdir quarantined subdir %s/%s: %s" % (stage_path, rel, exc.strerror or exc))
                        post_sub = os.fstat(sub_fd)
                        if post_sub.st_nlink != 0:
                            fail("subdir %s/%s survived rmdir (concurrent rename detected; st_nlink=%d)" % (stage_path, rel, post_sub.st_nlink))
                    finally:
                        os.close(sub_fd)
                else:
                    os.unlink(entry, dir_fd=cur_fd)


        purge(stage_fd, "", 0)

        rem = os.listdir(stage_fd)
        if rem != []:
            fail("stage dir %s still has unexpected entries after purge: %r" % (stage_path, rem))
        try:
            got_xattr_pre = os.getxattr(stage_fd, xattr_name)
        except OSError as exc:
            fail("stage dir %s lost verified xattr marker %s before rmdir: %s" % (stage_path, xattr_name_arg, exc.strerror or exc))
        if got_xattr_pre != expected_xattr:
            fail("stage dir %s xattr marker changed before final rmdir" % (stage_path,))

        chk_parent = os.fstat(parent_fd)
        chk_pmnt, chk_phdl = fd_identity(parent_fd)
        if (chk_parent.st_dev, chk_parent.st_ino) != (parent_st.st_dev, parent_st.st_ino) or (chk_pmnt, chk_phdl) != (parent_mnt_id, parent_handle):
            fail("work dir %s identity changed before final rmdir" % (parent_dir,))

        if not already_quarantined:
            try:
                renameat2_noreplace(parent_fd, stage_name, parent_fd, stage_quarantine)
            except OSError as exc:
                fail("failed to quarantine stage dir %s before removal: %s" % (stage_path, exc.strerror or exc))

        q_ok = False
        q_fd = None
        try:
            q_fd = os.open(stage_quarantine, DIR_FLAGS, dir_fd=parent_fd)
            q_st = os.fstat(q_fd)
            q_mid = fd_mnt_id(q_fd)
            q_id_mnt, q_handle = fd_identity(q_fd)
            if (
                q_st.st_dev == root_dev
                and q_mid == root_mnt_id
                and q_id_mnt == root_mnt_id
                and make_id(q_st, q_id_mnt, q_handle) == stage_id
                and os.getxattr(q_fd, xattr_name) == expected_xattr
                and os.listdir(q_fd) == []
            ):
                q_ok = True
        except OSError:
            q_ok = False
        finally:
            if q_fd is not None:
                os.close(q_fd)

        if not q_ok:
            if not already_quarantined:
                try:
                    renameat2_noreplace(parent_fd, stage_quarantine, parent_fd, stage_name)
                except OSError as exc:
                    fail("stage dir %s: concurrent replacement detected before removal (restore failed: %s)" % (stage_path, exc.strerror or exc))
            fail("stage dir %s: concurrent replacement detected before removal; replacement preserved" % (stage_path,))

        # Keep `stage_fd` open across `os.rmdir` on the isolated quarantine name
        # and verify `st_nlink == 0` immediately afterward.
        try:
            os.rmdir(stage_quarantine, dir_fd=parent_fd)
        except OSError as exc:
            fail("failed to rmdir stage dir %s: %s" % (stage_path, exc.strerror or exc))

        post_st = os.fstat(stage_fd)
        if post_st.st_nlink != 0:
            fail("stage dir %s survived rmdir (concurrent rename detected; st_nlink=%d)" % (stage_path, post_st.st_nlink))

        try:
            os.stat(stage_quarantine, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            fail("quarantined stage dir %s/%s still exists after removal" % (parent_dir, stage_quarantine))
        if not already_quarantined:
            try:
                os.stat(stage_name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                fail("stage dir %s still exists after removal" % (stage_path,))
    except SystemExit:
        raise
    except BaseException as exc:
        sys.stderr.write("remote staging cleanup failed: %s\n" % (exc,))
        sys.exit(1)
    finally:
        if stage_fd is not None:
            os.close(stage_fd)
        if parent_fd is not None:
            os.close(parent_fd)
    """
)


def _single_line_python_code(src: str) -> str:
    """Wrap a multi-line Python script into a single-line `exec(...)` snippet
    with zero embedded newlines so SSH commands and recovery-note `undo:` lines
    stay strictly single-line while remaining plain-text auditable."""
    return f"exec({json.dumps(src, ensure_ascii=True)})"


def remote_stage_script(
    parent: str,
    stage_name: str | None = None,
    stage_token: str | None = None,
    work_dir_explicit: bool = False,
) -> str:
    """FD-pinned Python 3 command (run as the SSH user) that walks every
    ancestor of `parent` from `/` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`,
    verifies trust (owned by root or SSH user, not group/world-writable unless
    root-owned sticky like `/tmp`), atomically creates one exclusive `0700`
    staging directory `parent/stage_name` (clearing any inherited setgid bit
    via `fchmod`), binds kernel `name_to_handle_at` (`mnt_id` + `f_handle` with
    `i_generation`) identities for both parent and stage into the
    `STAGE_XATTR_NAME` (`user.rk_helm_stage`) extended attribute directly on
    `stage_fd`, creates `bin/` (`0700`), re-walks `parent` from `/` right before
    printing stdout, and prints `<stage_path> <stage_id> <parent_id>`.

    When `work_dir_explicit=True` and the final component of `parent` does not
    exist yet, it is created `0700` via `dir_fd` — and SSH staging NEVER claims
    ownership to `rmdir` any parent directory."""
    clean = _validate_stage_parent(parent)
    sname = _validate_stage_name(make_stage_name() if stage_name is None else stage_name)
    validate_run_dir_under_base(f"{clean}/{sname}", clean)
    tok = _validate_stage_token(make_stage_token() if stage_token is None else stage_token)
    return (
        f"PYTHONDONTWRITEBYTECODE=1 python3 -B -c {shlex.quote(_single_line_python_code(_REMOTE_STAGE_PY))} "
        f"{shlex.quote(clean)} {shlex.quote(sname)} {shlex.quote(tok)} "
        f"{shlex.quote(STAGE_XATTR_NAME)} {'1' if work_dir_explicit else '0'}"
    )


def parse_stage_output(out: str, work_dir: str, expected_stage_dir: str | None = None) -> dict[str, Any]:
    """`<stage_path> <stage_id> <parent_id>` of `remote_stage_script` ->
    verified staging metadata, where each identity is
    `<st_dev>:<st_ino>:<mnt_id>:<handle_type>:<f_handle_hex>` from
    `name_to_handle_at`. Parses the two identities from the right
    (`rsplit(" ", 2)`) so paths containing spaces parse cleanly."""
    line = out.rstrip("\r\n")
    if not line or "\n" in line or "\r" in line:
        raise VerificationError(f"unexpected output of the remote staging script: {out!r}")
    parts = line.rsplit(" ", 2)
    if len(parts) != 3:
        raise VerificationError(f"unexpected output of the remote staging script: {out!r}")
    stage_dir, stage_id, parent_id = parts
    if not stage_dir:
        raise VerificationError(f"unexpected output of the remote staging script: {out!r}")
    if STAGE_IDENTITY_RE.fullmatch(stage_id) is None or STAGE_IDENTITY_RE.fullmatch(parent_id) is None:
        raise VerificationError(f"invalid kernel identity in remote staging output: {out!r}")
    validated_stage_dir = validate_run_dir_under_base(stage_dir, work_dir)
    if expected_stage_dir is not None and validated_stage_dir != expected_stage_dir:
        raise VerificationError(
            f"remote staging script returned unexpected stage dir {validated_stage_dir!r} (expected {expected_stage_dir!r})"
        )
    return {
        "stage_dir": validated_stage_dir,
        "stage_id": stage_id,
        "parent_id": parent_id,
    }


def remote_cleanup_script(
    parent_dir: str,
    stage_name: str,
    stage_token: str,
    expected_uid: int | None = None,
    expected_parent_id: str | None = None,
    expected_stage_id: str | None = None,
    use_sudo: bool = True,
) -> str:
    """Unified FD-pinned Python 3 command for normal teardown, fallback
    recovery, and recorded `undo`.

    Walks `parent_dir` from `/` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`,
    verifies ancestor trust, kernel `name_to_handle_at` (`mnt_id` + `f_handle`
    with `i_generation`) identities, stage ownership/mode, and ALWAYS verifies
    the `STAGE_XATTR_NAME` (`user.rk_helm_stage`) extended attribute directly on
    `stage_fd` BEFORE deleting any file. Recursively removes entries inside
    `stage_fd` verifying BOTH `st_dev` and `mnt_id` before descending into any
    subdirectory, keeps `stage_fd` open across `os.rmdir(stage_name, dir_fd=parent_fd)`,
    and requires `os.fstat(stage_fd).st_nlink == 0` afterward. Never removes
    `parent_dir`."""
    clean_parent = _validate_stage_parent(parent_dir)
    sname = _validate_stage_name(stage_name)
    validate_run_dir_under_base(f"{clean_parent}/{sname}", clean_parent)
    tok = _validate_stage_token(stage_token)
    if expected_uid is not None:
        check(
            isinstance(expected_uid, int) and not isinstance(expected_uid, bool) and expected_uid >= 0,
            f"invalid expected_uid {expected_uid!r}",
        )
    if expected_parent_id is not None:
        check(STAGE_IDENTITY_RE.fullmatch(expected_parent_id) is not None, f"invalid parent identity {expected_parent_id!r}")
    if expected_stage_id is not None:
        check(STAGE_IDENTITY_RE.fullmatch(expected_stage_id) is not None, f"invalid stage identity {expected_stage_id!r}")
    qcode = shlex.quote(_single_line_python_code(_REMOTE_CLEANUP_PY))
    qparent = shlex.quote(clean_parent)
    qsname = shlex.quote(sname)
    qtok = shlex.quote(tok)
    qxattr = shlex.quote(STAGE_XATTR_NAME)
    qpid = shlex.quote(expected_parent_id or "")
    qsid = shlex.quote(expected_stage_id or "")
    if use_sudo:
        if expected_uid is None:
            return (
                "u=$(id -u) && [ -n \"$u\" ] || exit 1; "
                f"sudo env PYTHONDONTWRITEBYTECODE=1 python3 -B -c {qcode} "
                f'{qparent} {qsname} {qtok} {qxattr} "$u" {qpid} {qsid}'
            )
        return (
            f"sudo env PYTHONDONTWRITEBYTECODE=1 python3 -B -c {qcode} "
            f"{qparent} {qsname} {qtok} {qxattr} {shlex.quote(str(expected_uid))} {qpid} {qsid}"
        )
    uid_arg = str(expected_uid) if expected_uid is not None else ""
    return (
        f"PYTHONDONTWRITEBYTECODE=1 python3 -B -c {qcode} "
        f"{qparent} {qsname} {qtok} {qxattr} {shlex.quote(uid_arg)} {qpid} {qsid}"
    )


def remote_cleanup_undo_command(ssh_cmd: list[str], cleanup_script: str) -> str:
    """Shell-safe recovery command using the exact same SSH options/config and
    FD-pinned token-verified cleanup script as automatic cleanup."""
    return " ".join(shlex.quote(part) for part in [*ssh_cmd, cleanup_script])


def write_remote_recovery_note(record: dict[str, Any]) -> str:
    """Write a local 0600 recovery record when remote staging cleanup fails."""
    stage_meta = f" (id={record['stage_id']})" if record.get("stage_id") else ""
    lines = [
        f"# {GATE}: remote staging cleanup failed on {record['host']} (pid {os.getpid()}).",
        f"host: {record['host']}",
        f"stage_dir: {record['stage_dir']}{stage_meta}",
    ]
    if record.get("stage_token"):
        lines.append(f"stage_token: {record['stage_token']}")
    if record.get("parent_dir"):
        parent_meta = f" (id={record['parent_id']})" if record.get("parent_id") else ""
        lines.append(f"parent_dir: {record['parent_dir']}{parent_meta}")
    lines.append(f"error: {record['error']}")
    for cmd_str in record.get("undo") or []:
        lines.append(f"undo: {cmd_str}")
    fd, path = tempfile.mkstemp(prefix=RECOVERY_NOTE_PREFIX, suffix=".txt")
    try:
        os.fchmod(fd, 0o600)
        os.pwrite(fd, ("\n".join(lines) + "\n").encode("utf-8"), 0)
        os.fsync(fd)
    finally:
        os.close(fd)
    return path


def remote_extract_script(
    parent_dir: str,
    stage_name: str,
    stage_token: str,
    expected_parent_id: str,
    expected_stage_id: str,
) -> str:
    """FD-pinned Python 3 command (run as the SSH user) that walks `parent_dir`
    from `/` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, verifies `parent_id`,
    `stage_id`, `stage_mnt_id == parent_mnt_id`, ownership, `0700` mode, and
    the `STAGE_XATTR_NAME` xattr on `stage_fd`, calls `os.fchdir(stage_fd)`,
    and extracts the gzipped tar stream from stdin strictly relative to the
    pinned `stage_fd` (rejecting symlinks, hardlinks, absolute/`..` paths)."""
    clean_parent = _validate_stage_parent(parent_dir)
    sname = _validate_stage_name(stage_name)
    validate_run_dir_under_base(f"{clean_parent}/{sname}", clean_parent)
    tok = _validate_stage_token(stage_token)
    check(STAGE_IDENTITY_RE.fullmatch(expected_parent_id) is not None, f"invalid parent identity {expected_parent_id!r}")
    check(STAGE_IDENTITY_RE.fullmatch(expected_stage_id) is not None, f"invalid stage identity {expected_stage_id!r}")
    qcode = shlex.quote(_single_line_python_code(_REMOTE_EXTRACT_PY))
    return (
        f"PYTHONDONTWRITEBYTECODE=1 python3 -B -c {qcode} "
        f"{shlex.quote(clean_parent)} {shlex.quote(sname)} {shlex.quote(tok)} "
        f"{shlex.quote(STAGE_XATTR_NAME)} {shlex.quote(expected_parent_id)} {shlex.quote(expected_stage_id)}"
    )


def remote_argv(args: argparse.Namespace) -> list[str]:
    """Node-local harness arguments passed to the FD-pinned remote launcher
    (with `--bin-dir ./bin` relative to the verified `stage_fd` cwd)."""
    argv = [
        "--node-local",
        "--bin-dir", "./bin",
        "--cache-dir", args.cache_dir or REMOTE_CACHE_DIR,
        "--coredns-image", args.coredns_image,
        "--cluster-dns", args.cluster_dns,
        "--cluster-domain", args.cluster_domain,
        "--helm", args.helm,
    ]  # fmt: skip
    if args.work_dir_explicit:
        argv += ["--work-dir", args.work_dir]
    if args.cni_bin_dir:
        argv += ["--cni-bin-dir", args.cni_bin_dir]
    if args.keep_workdir:
        argv.append("--keep-workdir")
    return argv


def remote_exec_script(
    args: argparse.Namespace,
    parent_dir: str,
    stage_name: str,
    stage_token: str,
    expected_parent_id: str,
    expected_stage_id: str,
    expected_uid: int | None = None,
    use_sudo: bool = True,
    rel_script: str | None = None,
) -> str:
    """FD-pinned privileged Python 3 launcher (run under `sudo -n`) that walks
    `parent_dir` from `/` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, verifies
    `parent_id`, `stage_id`, `stage_mnt_id == parent_mnt_id`, ownership, `0700`
    mode, and `STAGE_XATTR_NAME` xattr on `stage_fd`, opens the harness script
    strictly via `dir_fd` + `O_NOFOLLOW` verifying every intermediate dir, calls
    `os.fchdir(stage_fd)`, and executes the pinned script bytes with
    `--bin-dir ./bin`."""
    clean_parent = _validate_stage_parent(parent_dir)
    sname = _validate_stage_name(stage_name)
    validate_run_dir_under_base(f"{clean_parent}/{sname}", clean_parent)
    tok = _validate_stage_token(stage_token)
    if expected_uid is not None:
        check(
            isinstance(expected_uid, int) and not isinstance(expected_uid, bool) and expected_uid >= 0,
            f"invalid expected_uid {expected_uid!r}",
        )
    check(STAGE_IDENTITY_RE.fullmatch(expected_parent_id) is not None, f"invalid parent identity {expected_parent_id!r}")
    check(STAGE_IDENTITY_RE.fullmatch(expected_stage_id) is not None, f"invalid stage identity {expected_stage_id!r}")
    target_rel = f"tools/{HERE.name}/test_helm_chart_installs.py" if rel_script is None else rel_script
    check(
        bool(target_rel)
        and not target_rel.startswith("/")
        and "\\" not in target_rel
        and "\0" not in target_rel
        and all(c not in ("", ".", "..") for c in target_rel.split("/")),
        f"invalid relative script path {target_rel!r}",
    )
    qcode = shlex.quote(_single_line_python_code(_REMOTE_EXEC_PY))
    qparent = shlex.quote(clean_parent)
    qsname = shlex.quote(sname)
    qtok = shlex.quote(tok)
    qxattr = shlex.quote(STAGE_XATTR_NAME)
    qpid = shlex.quote(expected_parent_id)
    qsid = shlex.quote(expected_stage_id)
    qrel = shlex.quote(target_rel)
    qchild = " ".join(shlex.quote(x) for x in remote_argv(args))
    if use_sudo:
        if expected_uid is None:
            return (
                "u=$(id -u) && [ -n \"$u\" ] || exit 1; "
                f"sudo -n env PYTHONDONTWRITEBYTECODE=1 python3 -B -c {qcode} "
                f'{qparent} {qsname} {qtok} {qxattr} "$u" {qpid} {qsid} {qrel} -- {qchild}'
            )
        return (
            f"sudo -n env PYTHONDONTWRITEBYTECODE=1 python3 -B -c {qcode} "
            f"{qparent} {qsname} {qtok} {qxattr} {shlex.quote(str(expected_uid))} {qpid} {qsid} {qrel} -- {qchild}"
        )
    uid_arg = str(expected_uid) if expected_uid is not None else ""
    return (
        f"PYTHONDONTWRITEBYTECODE=1 python3 -B -c {qcode} "
        f"{qparent} {qsname} {qtok} {qxattr} {shlex.quote(uid_arg)} {qpid} {qsid} {qrel} -- {qchild}"
    )


def remote_report(returncode: int, stdout: str) -> dict[str, Any]:
    """The node's JSON report. A verdict the node did not also signal with
    its exit status is not taken at its word."""
    try:
        report = json.loads(stdout)
    except ValueError as exc:
        raise VerificationError(f"remote {GATE} produced no JSON report (rc={returncode})") from exc
    check(isinstance(report, dict) and "status" in report, f"remote {GATE} report is malformed")
    if (returncode == 0) != (report["status"] == "PASS"):
        report["failures"] = [f"remote exit status {returncode} contradicts reported status {report['status']!r}", *(report.get("failures") or [])]
        report["status"] = "FAIL"
    return report


def run_remote(args: argparse.Namespace) -> dict[str, Any]:
    ssh_host = cds.validate_ssh_host(args.ssh_host)
    bin_dir = pathlib.Path(args.bin_dir).resolve()
    for b in cds.REQUIRED_BINS:
        check((bin_dir / b).is_file(), f"missing local binary {bin_dir / b}")
    ssh_cmd = cds.build_ssh_base_cmd(ssh_host, args.ssh_config)
    stage_parent = _validate_stage_parent(args.work_dir if args.work_dir_explicit else DEFAULT_SSH_STAGE_PARENT)
    stage_name = make_stage_name()
    stage_token = make_stage_token()
    expected_stage_dir = validate_run_dir_under_base(f"{stage_parent}/{stage_name}", stage_parent)
    staging_attempted = False
    remote_sudo_attempted = False
    stage_info: dict[str, Any] | None = None
    report: dict[str, Any] | None = None
    cleanup_failures: list[str] = []
    cleanup_record: dict[str, Any] | None = None
    run_exc: VerificationError | None = None

    def ssh_run(remote_cmd: str, data: bytes | None = None, must: bool = True) -> subprocess.CompletedProcess[bytes]:
        try:
            proc = subprocess.run([*ssh_cmd, remote_cmd], input=data, capture_output=True, check=False)
        except OSError as exc:
            if must:
                raise VerificationError(f"failed to invoke ssh: {exc}") from exc
            return subprocess.CompletedProcess([*ssh_cmd, remote_cmd], 1, b"", f"failed to invoke ssh: {exc}\n".encode("utf-8"))
        if must and proc.returncode != 0:
            raise VerificationError(f"remote command failed (rc={proc.returncode}): {remote_cmd}\n{proc.stderr.decode('utf-8', 'replace')[-2000:]}")
        return proc

    try:
        stage_script = remote_stage_script(
            stage_parent,
            stage_name=stage_name,
            stage_token=stage_token,
            work_dir_explicit=args.work_dir_explicit,
        )
        staging_attempted = True
        out = ssh_run(stage_script).stdout.decode("utf-8", "replace")
        stage_info = parse_stage_output(out, stage_parent, expected_stage_dir=expected_stage_dir)
        stage_dir = stage_info["stage_dir"]
        log(f"staging binaries, chart and harness onto {ssh_host}:{stage_dir} (exclusive 0700)")
        extract_cmd = remote_extract_script(
            stage_parent,
            stage_name,
            stage_token,
            expected_parent_id=stage_info["parent_id"],
            expected_stage_id=stage_info["stage_id"],
        )
        ssh_run(extract_cmd, data=build_stage_tar(bin_dir))
        log(f"executing {GATE} on {ssh_host}")
        remote_sudo_attempted = True
        exec_cmd = remote_exec_script(
            args,
            stage_parent,
            stage_name,
            stage_token,
            expected_parent_id=stage_info["parent_id"],
            expected_stage_id=stage_info["stage_id"],
        )
        run_proc = subprocess.run(
            [*ssh_cmd, exec_cmd],
            stdout=subprocess.PIPE, stderr=sys.stderr, text=True, check=False,
        )  # fmt: skip
        report = remote_report(run_proc.returncode, run_proc.stdout)
    except VerificationError as exc:
        run_exc = exc
    finally:
        # Single-level FD-pinned cleanup: removes ONLY this invocation's
        # marker-verified `stage_name` inside `stage_parent` (never any parent).
        if not args.keep_workdir and staging_attempted:
            expected_parent_id = stage_info["parent_id"] if stage_info is not None else None
            expected_stage_id = stage_info["stage_id"] if stage_info is not None else None
            stage_dir = stage_info["stage_dir"] if stage_info is not None else expected_stage_dir
            use_sudo = bool(stage_info is not None and remote_sudo_attempted)
            cleanup_cmd = remote_cleanup_script(
                stage_parent,
                stage_name,
                stage_token,
                expected_parent_id=expected_parent_id,
                expected_stage_id=expected_stage_id,
                use_sudo=use_sudo,
            )
            cproc = ssh_run(cleanup_cmd, must=False)
            if cproc.returncode != 0:
                detail = (cproc.stderr or cproc.stdout).decode("utf-8", "replace").strip() or f"cleanup exited rc={cproc.returncode}"
                undo = [remote_cleanup_undo_command(ssh_cmd, cleanup_cmd)]
                cleanup_record = {
                    "ok": False,
                    "host": ssh_host,
                    "stage_dir": stage_dir,
                    "stage_id": expected_stage_id,
                    "stage_token": stage_token,
                    "parent_dir": stage_parent,
                    "parent_id": expected_parent_id,
                    "error": detail,
                    "undo": undo,
                }
                cleanup_record["recovery_note"] = write_remote_recovery_note(cleanup_record)
                msg = f"remote staging cleanup failed on {ssh_host}: {detail} (recovery note: {cleanup_record['recovery_note']})"
                cleanup_failures.append(msg)
                log(f"TEARDOWN FAILED: {msg}")
            else:
                cleanup_record = {
                    "ok": True,
                    "stage_dir": stage_dir,
                    "stage_id": expected_stage_id,
                    "stage_token": stage_token,
                    "parent_dir": stage_parent,
                    "parent_id": expected_parent_id,
                }
    if run_exc is not None:
        if cleanup_failures:
            raise VerificationError(f"{run_exc}; {'; '.join(cleanup_failures)}") from run_exc
        raise run_exc
    if report is None:
        raise VerificationError("remote run produced no report")
    if cleanup_record is not None:
        report.setdefault("teardown", {})["remote_staging_cleanup"] = cleanup_record
    if cleanup_failures:
        report["status"] = "FAIL"
        report["failures"] = [*cleanup_failures, *(report.get("failures") or [])]
    return report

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
    p.add_argument(
        "--work-dir", default=None,
        help=f"Base work directory on the node (default {DEFAULT_WORK_DIR}); one given here is never removed",
    )  # fmt: skip
    p.add_argument("--cache-dir", default="", help="Pinned client binary cache (default: the kubectl gates' cache)")
    p.add_argument("--cni-bin-dir", default="", help="Optional pre-installed CNI plugins directory")
    p.add_argument("--coredns-image", default=cds.DEFAULT_COREDNS_IMAGE, help="Digest-pinned upstream CoreDNS image")
    p.add_argument("--cluster-dns", default=cds.DEFAULT_CLUSTER_DNS, help="kube-dns Service ClusterIP")
    p.add_argument("--cluster-domain", default=cds.DEFAULT_CLUSTER_DOMAIN, help="Cluster DNS domain suffix")
    p.add_argument("--helm", default=",".join(HELM_SLOTS), help="Comma separated Helm majors to run (a PASS needs all pinned ones)")
    p.add_argument("--keep-workdir", action="store_true", help="Preserve the work directory after exit")
    p.add_argument("--report-out", default="", help="Optional path to write the JSON report")
    p.add_argument("--evidence-out", default="", help="Optional path for the full recorded evidence (local runs)")
    args = p.parse_args(argv)
    args.work_dir_explicit = args.work_dir is not None
    if args.work_dir is None:
        args.work_dir = DEFAULT_WORK_DIR
    return args


def validate_cli_args(args: argparse.Namespace) -> None:
    modes = [bool(args.ssh_host), args.node_local, args.fake_runtime]
    check(sum(modes) == 1, "exactly one of --ssh-host <host>, --node-local or --fake-runtime is required")
    check(
        bool(args.work_dir)
        and args.work_dir.startswith("/")
        and args.work_dir != "/"
        and os.path.normpath(args.work_dir) == args.work_dir
        and not any(ch in args.work_dir for ch in "\r\n\0"),
        f"--work-dir must be a normalized absolute path other than / (got {args.work_dir!r})",
    )
    slots = args.helm.split(",")
    check(bool(slots) and all(s in HELM_SLOTS for s in slots) and len(set(slots)) == len(slots), f"--helm must list distinct majors out of {HELM_SLOTS}")
    check(args.cluster_domain == cds.DEFAULT_CLUSTER_DOMAIN, "the chart's default clusterDomain is cluster.local; --cluster-domain must match it")
    cds.validate_coredns_image(args.coredns_image)
    if args.ssh_host:
        cds.validate_ssh_host(args.ssh_host)


def emit_report(text: str) -> None:
    """The report on stdout. A reader that went away (or closed fd 1) must not
    turn a finished run into a crash (the verdict is also in `--report-out`
    and the exit status)."""
    stream = sys.stdout
    if stream is None:
        return
    try:
        stream.write(text + "\n")
        stream.flush()
    except (OSError, ValueError, AttributeError):
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
        except (OSError, ValueError, AttributeError):
            pass


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    validate_cli_args(args)
    # SIGTERM / SIGHUP / SIGINT unwind once, so the server and the node state
    # are torn down; nothing can interrupt the teardown itself.
    guard = SignalGuard().install()
    report = run_remote(args) if args.ssh_host else run_local(args, guard=guard)
    encoded = json.dumps(report, indent=1)
    if args.report_out:
        pathlib.Path(args.report_out).write_text(encoded + "\n", encoding="utf-8")
    emit_report(encoded)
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
