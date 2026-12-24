#!/usr/bin/env python3
"""Phase-2 test-gate `test-metrics-server-apiservice` (docs/build-graph/graph.yaml):
"Stock metrics-server through APIService aggregation".

Exit criteria (graph.yaml) and how this harness proves each one:
  * "APIService Available=True" -- check 1: `APIService/v1beta1.metrics.k8s.io`
    (carrying this run's ownership token, `spec.service` = kube-system/
    metrics-server, i.e. OUR deployment and not a local built-in) reaches
    condition `Available=True`.
  * "kubectl top nodes/pods served via the aggregated path" -- check 2:
    pinned kubectl v1.37.3 `top nodes` / `top pods -A` succeed with positive
    CPU and memory (every Ready node; metrics-server's own pod), cross-checked
    against raw `metrics.k8s.io/v1beta1` lists; check 4 then proves the path
    really is the aggregated one: scaling metrics-server to 0 flips the
    APIService to `Available=False` and the same request becomes `503`
    (nothing local answers in its place); scaling back restores both.
  * "native endpoint yields and resumes cleanly" -- when the server exposes
    its built-in metrics API (an automanaged local `v1beta1.metrics.k8s.io`
    with no `spec.service`), the harness snapshots it (privately, in memory:
    never serialized), takes it over with the stock APIService (yield: check
    4's `503` shows no local fallback), and teardown restores exactly the
    fields it took over (spec, the stock labels, the run label/annotation;
    unrelated concurrent label/annotation edits survive, 409s are retried
    after re-verifying ownership) and requires the ORIGINAL UID, the exact
    pre-run spec, no run label/annotation, `Available=True` and `200` again
    (resume). Without a built-in the criterion is `not-exercised`, which
    FAILs under `--require-native-yield` and never counts for the gate.

Gate eligibility: `counts_for_gate: true` requires ALL of: verdict PASS with
zero failures (gate checks, cluster teardown AND host teardown), a RustKube
server without `--allow-control`, the pinned image (no `--image` override),
the native criterion `proven` (native NodeMetricsList / PodMetricsList bodies
validated before the takeover and after the restore, not just HTTP 200),
front-proxy identity forwarding `proven` from the shipped server's own audit
log (below), exclusive run-owned isolation (`--node-local`; a shared cluster
keeps the gate namespace, see Ownership), and no SIGINT/SIGTERM
cancellation. Every reason a report does not count (every failure included)
is listed in `gate_ineligible_reasons`.

Identity forwarding evidence (`--audit-log`, automatic with `--node-local`):
the shipped server's audit log (`rustkube-server-single` `audit.rs` schema,
validated key-for-key) records, for every access-review `create`, the
reviewed subject and `allowed` (`accessReview`). For the allowed scoped probe
metrics-server's own ServiceAccount must have reviewed EXACTLY the scoped
identity on that target (allowed) before the front end audited the request
`allow`/`200`; for every denied scoped probe the front end must have audited
the real identity `deny`/`403` with nothing forwarded. A review naming any
other identity (a privileged or dropped forwarded user) FAILs.

Additional checks:
  * pre-flight: `kube-system/extension-apiserver-authentication` exists with
    a valid PEM CA bundle in `client-ca-file` and `requestheader-client-ca-file`
    (structurally parsed DER, CA basicConstraints, not expired) and JSON-list
    `requestheader-{allowed-names,username-headers,group-headers,
    extra-headers-prefix}` (non-empty username/group headers); the bootstrap
    `extension-apiserver-authentication-reader` Role and
    `system:auth-delegator` ClusterRole exist.
  * check 2 also requires the raw `PodMetricsList` to carry the live
    metrics-server pod itself (namespace + a name from the `k8s-app=
    metrics-server` pod list) with positive CPU and memory; check 4 requires
    BOTH `/nodes` and `/pods` to answer `503` at 0 replicas and `200` again
    at 1 replica.
  * check 3, front-proxy authn/authz with identity-scoped RBAC: a
    ServiceAccount bound cluster-wide to the stock
    `system:aggregated-metrics-reader` ClusterRole gets `200`; a second
    ServiceAccount authorized ONLY for `pods.metrics.k8s.io` in kube-system
    (a RoleBinding there) gets `200` with metrics-server's own pod for
    kube-system and `403` naming ITS identity for cluster-wide pods, nodes
    and its own namespace; every probe is cross-checked against the
    delegated `SubjectAccessReview` decision for that exact identity (the
    question metrics-server's delegated authorizer asks for the forwarded
    `X-Remote-User`/`X-Remote-Group`). A forwarding layer that hands the
    backend no identity fails the 200 probes; one that hands it a single
    privileged identity while the front end does not authorize fails the
    scoped 403 probes. An unbound ServiceAccount gets `403`; anonymous is
    never `200`.
  * check 5, ownership-scoped teardown (always, in `finally`; SIGINT/SIGTERM
    are converted into an orderly cancellation that still runs it).

Ownership: every object is created by this run (`POST`, atomic: a concurrent
or pre-existing object is `409`) and stamped with a random 24-hex
`rk-metrics-server-run-id` label + annotation; the probe ServiceAccounts live
in a per-run namespace `rk-metrics-server-gate-<run id>`. Each create (and the
native takeover) is recorded as pending BEFORE it is sent, and a lost or
failed response is reconciled by reading the object back (run token + UID),
so a committed write is always torn down or restored. Pre-flight REFUSES
(deleting nothing) when any of the stock objects, a `k8s-app=metrics-server`
pod, or a non-native `v1beta1.metrics.k8s.io` APIService already exists.
Every mutating call is pinned to the UID + resourceVersion observed together
with the run token (`/scale` PUT body, `DeleteOptions.preconditions`); a
`409` re-reads and re-verifies ownership before any retry. A namespace
DELETE cascades and no precondition can prove the namespace empty at that
instant, so the gate namespace is cascade-deleted ONLY with exclusive
run-owned isolation (`--node-local`) and only after an every-served-version
discovery scan finds nothing foreign; on a shared cluster it is never
cascade-deleted (only this run's individually pinned objects are deleted; the
namespace is kept and the run does not count). Teardown then verifies that
nothing is left.

Modes (exactly one):
  --kubeconfig PATH  an existing RustKube cluster. The server must identify as
                     RustKube (`/version` gitCommit == "rustkube" AND compiler
                     == "rustc"); anything else is refused unless
                     `--allow-control` (a baseline run, `counts_for_gate:
                     false`).
  --node-local       boots the shipped release `rustkube server --single-node
                     --spawn-runtime --allow-insecure-apiservice-tls
                     --enable-metrics-api` (stock metrics-server's APIService
                     sets `insecureSkipTLSVerify: true`, which the server
                     dials only when opted in; its built-in metrics API is
                     the default, passed explicitly; `--no-metrics-api` here
                     starts it with `--no-metrics-api` instead) from
                     `--bin-dir` (root, Linux; CNI /
                     nftables helpers shared with tools/coredns-stock/) and
                     runs the same gate against its admin kubeconfig. Its
                     whole process group is stopped and verified gone before
                     runtime state is removed; directory trees are removed
                     only after their pinned (st_dev, st_ino) still matches
                     and the raw-bytes mount table shows nothing mounted
                     beneath them (fail-closed).

Runtime verdicts never rely on Python `assert` or on docstrings (safe under
-O / -OO). Nothing here names a host, address, key or path of any machine;
bearer tokens, kubeconfig references and filesystem paths are redacted from
the report (kubectl argv AND stderr), and evidence is serialized through an
explicit allowlist. `--report-out` refuses symlinks and is written 0600 via
O_EXCL|O_NOFOLLOW temp file + atomic rename. Exit status: 0 PASS, 1 FAIL,
2 usage error.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import calendar
import contextlib
import copy
import dataclasses
import fractions
import hashlib
import http.client
import importlib.util
import json
import os
import pathlib
import platform
import re
import secrets
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Protocol

HERE = pathlib.Path(__file__).resolve().parent
TOOLS = HERE.parent
REPO_ROOT = TOOLS.parent
VERSIONS_FILE = HERE / "versions.json"
SKEW_VERSIONS = TOOLS / "kubectl-skew-harness" / "versions.json"
COREDNS_GATE = TOOLS / "coredns-stock" / "test_coredns_stock.py"

GATE = "test-metrics-server-apiservice"
DESCRIPTION = "Phase-2 gate test-metrics-server-apiservice: stock metrics-server through APIService aggregation."
K8S_VERSION = "v1.38.0"
RUSTKUBE_GIT_COMMIT = "rustkube"
RUSTKUBE_COMPILER = "rustc"
RUSTKUBE_MINOR = "38"

MS_REPO = "registry.k8s.io/metrics-server/metrics-server"
MS_NS = "kube-system"
MS_NAME = "metrics-server"
MS_SA_USER = f"system:serviceaccount:{MS_NS}:{MS_NAME}"
MS_SELECTOR = "k8s-app%3Dmetrics-server"
APISERVICE = "v1beta1.metrics.k8s.io"
APISERVICE_PATH = f"/apis/apiregistration.k8s.io/v1/apiservices/{APISERVICE}"
METRICS_GV = "/apis/metrics.k8s.io/v1beta1"
SERVICE_PATH = f"/api/v1/namespaces/{MS_NS}/services/{MS_NAME}"
DEPLOY_PATH = f"/apis/apps/v1/namespaces/{MS_NS}/deployments/{MS_NAME}"
SCALE_PATH = f"{DEPLOY_PATH}/scale"
MS_PODS_PATH = f"/api/v1/namespaces/{MS_NS}/pods?labelSelector={MS_SELECTOR}"

GATE_NS_PREFIX = "rk-metrics-server-gate-"
READER_SA = "metrics-reader"
DENIED_SA = "metrics-denied"
SCOPED_SA = "metrics-scoped"
SAR_PATH = "/apis/authorization.k8s.io/v1/subjectaccessreviews"
#: Objects controllers create in every namespace (core v1 only); anything else
#: in the gate namespace that does not carry this run's token is foreign.
NS_CONTROLLER_OBJECTS = frozenset({("serviceaccounts", "default"), ("configmaps", "kube-root-ca.crt")})
DISCOVERY_MAX_PAGES = 20
#: Bounded retries for UID+resourceVersion-pinned writes: controllers keep
#: bumping Deployment / APIService status, so a 409 is routine.
WRITE_RETRIES = 8
MOUNTINFO = pathlib.Path("/proc/self/mountinfo")
FDINFO_DIR = pathlib.Path("/proc/self/fdinfo")
AGGREGATED_READER_ROLE = "system:aggregated-metrics-reader"

RUN_ID_KEY = "rk-metrics-server-run-id"
RUN_ID_RE = re.compile(r"^[0-9a-f]{24}$")
AUTOMANAGED_LABEL = "kube-aggregator.kubernetes.io/automanaged"
AUTOMANAGED_VALUES = frozenset({"onstart", "true"})

AUTH_CM_PATH = "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication"
AUTH_CA_KEYS = ("client-ca-file", "requestheader-client-ca-file")
AUTH_LIST_KEYS = (
    "requestheader-allowed-names",
    "requestheader-username-headers",
    "requestheader-group-headers",
    "requestheader-extra-headers-prefix",
)
AUTH_NONEMPTY_LIST_KEYS = ("requestheader-username-headers", "requestheader-group-headers")
PREREQ_RBAC = (
    "/apis/rbac.authorization.k8s.io/v1/namespaces/kube-system/roles/extension-apiserver-authentication-reader",
    "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:auth-delegator",
)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_RE = re.compile(r"^(?P<repo>[a-z0-9.-]+(?::[0-9]+)?/[a-z0-9._/-]+):(?P<tag>v[0-9]+\.[0-9]+\.[0-9]+)@sha256:(?P<digest>[0-9a-f]{64})$")
REQUIRED_BINS = ("rustkube", "rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
NODE_NAME = "rk-metrics-server-node"
NODE_RUN_PREFIX = "rk-msa-run-"
DEFAULT_POD_CIDR = "10.244.0.0/16"
DEFAULT_CNI_BRIDGE = "rkms0"
DEFAULT_WORK_BASE = "/tmp/rk-metrics-server-apiservice"
TOKEN_TTL_S = 600
OUTPUT_TAIL = 4096


def gate_ns(run_id: str) -> str:
    """Per-run probe namespace: never shared with another run."""
    return GATE_NS_PREFIX + run_id


def reader_crb(run_id: str) -> str:
    return f"{gate_ns(run_id)}:metrics-reader"


def scoped_rb(run_id: str) -> str:
    return f"{gate_ns(run_id)}:metrics-scoped"


class GateError(RuntimeError):
    """A verification failure (never raised via `assert`)."""


def check(condition: bool, message: str) -> None:
    if not condition:
        raise GateError(message)


class Interrupted(BaseException):
    """SIGINT/SIGTERM turned into an exception so every `finally` (cluster
    teardown, node-local shutdown) runs. A BaseException: `except Exception`
    never swallows it."""

    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum

    @property
    def name(self) -> str:
        return signal_name(self.signum)


def signal_name(signum: int) -> str:
    try:
        return signal.Signals(signum).name
    except ValueError:
        return f"signal {signum}"


class SignalState:
    """While armed, SIGINT/SIGTERM raise `Interrupted`; inside `deferred()`
    (teardown, host cleanup) they are only recorded so cleanup is never cut
    short. Every received signal still fails the run."""

    def __init__(self) -> None:
        self.received: list[int] = []
        self.depth = 0

    def reset(self) -> None:
        self.received.clear()
        self.depth = 0

    def handler(self, signum: int, _frame: Any = None) -> None:
        self.received.append(signum)
        if self.depth == 0:
            raise Interrupted(signum)

    def deferred(self) -> "_Deferral":
        return _Deferral(self)

    def enter(self) -> None:
        """Start deferring (nestable)."""
        self.depth += 1

    def leave(self) -> None:
        """Stop deferring one level. A signal that arrives once the depth is
        back at 0 raises at once; one recorded meanwhile is raised by
        `check_pending`."""
        self.depth -= 1

    def enter_final(self) -> None:
        """Start deferring for good from a `finally`: a signal that lands
        before the depth is raised (and so raises `Interrupted` here) is
        already recorded in `received`; retry until deferral is held, so
        cleanup that follows can never be skipped."""
        while True:
            try:
                self.enter()
                return
            except Interrupted:
                continue

    def check_pending(self) -> None:
        """Raise `Interrupted` if a signal arrived while deferred and we are
        back at depth 0."""
        if self.received and self.depth == 0:
            raise Interrupted(self.received[0])

    def install(self) -> dict[int, Any]:
        previous = {}
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, self.handler)
        return previous


class _Deferral:
    def __init__(self, state: SignalState) -> None:
        self.state = state

    def __enter__(self) -> None:
        self.state.enter()

    def __exit__(self, *exc: Any) -> None:
        self.state.leave()


SIGNALS = SignalState()


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", file=sys.stderr, flush=True)


def tail(text: str, limit: int = OUTPUT_TAIL) -> str:
    return text if len(text) <= limit else "...[truncated]...\n" + text[-limit:]


# ---------------------------------------------------------------------------
# Pins
# ---------------------------------------------------------------------------


def load_json(path: pathlib.Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    check(isinstance(doc, dict), f"{path}: top level is not an object")
    return doc


def validate_image(image: str, version: str | None = None) -> dict[str, str]:
    """`registry.k8s.io/metrics-server/metrics-server:<vX.Y.Z>@sha256:<64 hex>`
    exactly (strict repository equality, no look-alikes, digest mandatory)."""
    m = IMAGE_RE.match(image or "")
    check(m is not None, f"metrics-server image must be {MS_REPO}:<vX.Y.Z>@sha256:<64-hex> (got {image!r})")
    repo = m.group("repo")  # type: ignore[union-attr]
    check(repo == MS_REPO, f"metrics-server image must be unmodified upstream {MS_REPO} (got {repo!r})")
    tag = m.group("tag")  # type: ignore[union-attr]
    if version is not None:
        check(tag == version, f"metrics-server image tag {tag} does not match the pinned release {version}")
    return {"repo": repo, "tag": tag, "digest": "sha256:" + m.group("digest")}  # type: ignore[union-attr]


def metrics_server_pin(versions: dict[str, Any]) -> dict[str, Any]:
    spec = versions.get("metrics_server")
    check(isinstance(spec, dict), "versions.json: missing metrics_server section")
    version = spec.get("version")
    check(isinstance(version, str) and bool(re.match(r"^v[0-9]+\.[0-9]+\.[0-9]+$", version)), "versions.json: bad metrics_server version")
    parts = validate_image(spec.get("image") or "", version)
    comp = spec.get("components_yaml") or {}
    check(isinstance(comp.get("sha256"), str) and bool(SHA256_RE.match(comp["sha256"])), "versions.json: components_yaml.sha256 is not a SHA-256")
    check(str(comp.get("url", "")).startswith("https://") and f"/{version}/" in str(comp.get("url")), "versions.json: components_yaml.url must be the https release asset of the pinned version")
    rendered = rendered_objects_sha256(f"{MS_REPO}:{version}")
    check(comp.get("rendered_objects_sha256") == rendered, f"rendered stock objects drifted from the pinned components.yaml render ({rendered})")
    plats = spec.get("platforms") or {}
    for plat in ("linux/amd64", "linux/arm64/v8"):
        dig = plats.get(plat)
        check(isinstance(dig, str) and dig.startswith("sha256:") and bool(SHA256_RE.match(dig[7:])), f"versions.json: missing per-platform digest for {plat}")
    return {"version": version, "image": spec["image"], "digest": parts["digest"], "components_yaml_sha256": comp["sha256"], "rendered_objects_sha256": rendered}


def rendered_objects_sha256(image: str) -> str:
    canon = json.dumps(stock_objects(image), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


@dataclasses.dataclass(frozen=True)
class ToolPin:
    name: str
    version: str
    url: str
    sha256: str


def host_platform() -> str:
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    return f"{platform.system().lower()}/{arch}"


def kubectl_pin(versions: dict[str, Any], skew: dict[str, Any], plat: str) -> ToolPin:
    ref = versions.get("kubectl") or {}
    slot = ref.get("slot")
    spec = (skew.get("kubectl") or {}).get(slot)
    check(isinstance(spec, dict), f"kubectl slot {slot!r} missing from the kubectl-skew-harness pins")
    check(spec.get("version") == ref.get("version"), f"kubectl pin drift: skew pins {spec.get('version')}, gate wants {ref.get('version')}")
    art = (spec.get("artifacts") or {}).get(plat)
    check(isinstance(art, dict), f"no pinned kubectl {slot} artifact for {plat}")
    url, sha = art.get("url"), art.get("sha256")
    check(isinstance(url, str) and url.startswith("https://"), "kubectl pin url must be https")
    check(isinstance(sha, str) and bool(SHA256_RE.match(sha)), "kubectl pin sha256 is not a SHA-256")
    return ToolPin("kubectl", spec["version"], url, sha)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def default_fetch(url: str, dest: pathlib.Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "rustkube-gate-harness"})
    with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "xb") as out:
        shutil.copyfileobj(resp, out, 1 << 20)


def ensure_private_dir(path: pathlib.Path) -> pathlib.Path:
    """Create `path` 0700 if missing; refuse a symlink, a non-directory, a
    foreign owner, or group/world write access."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(path)
    check(not stat.S_ISLNK(st.st_mode), f"{path} is a symlink")
    check(stat.S_ISDIR(st.st_mode), f"{path} is not a directory")
    uids = {os.geteuid(), 0}
    check(st.st_uid in uids, f"{path} is owned by untrusted uid {st.st_uid}")
    check(stat.S_IMODE(st.st_mode) & 0o022 == 0, f"{path} is group/world-writable")
    return path


def stage_kubectl(
    cache_dir: pathlib.Path,
    stage_dir: pathlib.Path,
    pin: ToolPin,
    fetch: Callable[[str, pathlib.Path], None] = default_fetch,
) -> pathlib.Path:
    """Download (once, into the cache) and stage the pinned kubectl into the
    private `stage_dir`; the STAGED copy is re-hashed against the pin and is
    the only thing ever executed."""
    ensure_private_dir(cache_dir)
    cached = cache_dir / f"kubectl-{pin.version}-{pin.sha256[:16]}"
    if not (cached.is_file() and not cached.is_symlink() and sha256_file(cached) == pin.sha256):
        tmp_dir = make_pinned_tempdir(".dl-", cache_dir)
        try:
            tmp = tmp_dir.path / "kubectl"
            log(f"downloading kubectl {pin.version}")
            fetch(pin.url, tmp)
            got = sha256_file(tmp)
            check(got == pin.sha256, f"kubectl download SHA-256 {got} != pinned {pin.sha256}")
            os.chmod(tmp, 0o600)
            os.replace(tmp, cached)
        finally:
            for err in safe_rmtree(tmp_dir):
                log(f"download temp dir kept: {redact_text(err)}")
    staged = stage_dir / "kubectl"
    shutil.copyfile(cached, staged)
    got = sha256_file(staged)
    if got != pin.sha256:
        staged.unlink(missing_ok=True)
        raise GateError(f"staged kubectl SHA-256 {got} != pinned {pin.sha256}")
    os.chmod(staged, 0o700)
    return staged


def default_cache_dir() -> pathlib.Path:
    if os.geteuid() == 0:
        return pathlib.Path("/var/cache/rustkube-metrics-server-apiservice")
    base = os.environ.get("XDG_CACHE_HOME") or str(pathlib.Path.home() / ".cache")
    return pathlib.Path(base) / "rustkube" / "metrics-server-apiservice"


# ---------------------------------------------------------------------------
# Commands (kubectl) and the HTTPS API client
# ---------------------------------------------------------------------------


def _kill_group(proc: subprocess.Popen[Any]) -> None:
    pgid = proc.pid
    for sig, drain_s in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(pgid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            continue
        deadline = time.monotonic() + drain_s
        while process_group_alive(pgid) and time.monotonic() < deadline:
            time.sleep(0.02)
        if not process_group_alive(pgid):
            return


def _reap(proc: subprocess.Popen[Any]) -> None:
    """Collect a killed child and close its pipes (bounded)."""
    with contextlib.suppress(Exception):
        proc.communicate(timeout=5.0)
    with contextlib.suppress(Exception):
        proc.wait(timeout=5.0)


def run_cmd(argv: list[str], env: dict[str, str], timeout: float) -> dict[str, Any]:
    """Run `argv` in its own process group; the group is killed and reaped on
    timeout or interruption.

    Signal deferral is held across `Popen` AND the entry into the `try` that
    owns the child: it is released only INSIDE that `try` (flag first, then
    depth, so a signal at any instant either is recorded and re-raised by
    `check_pending` there, or raises there), and re-held while the group is
    killed and reaped. A SIGINT/SIGTERM at the launch transition can
    therefore never strand a launched child."""
    started = time.monotonic()
    SIGNALS.enter()
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True, start_new_session=True
        )
    except BaseException:
        SIGNALS.leave()
        raise
    deferring = True
    timed_out = False
    try:
        deferring = False
        SIGNALS.leave()
        SIGNALS.check_pending()
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        with SIGNALS.deferred():
            _kill_group(proc)
            out, err = proc.communicate()
    except BaseException:
        with SIGNALS.deferred():
            _kill_group(proc)
            _reap(proc)
        raise
    finally:
        if deferring:
            SIGNALS.leave()
    return {"args": argv[1:], "rc": proc.returncode, "stdout": out or "", "stderr": err or "", "timed_out": timed_out, "duration_s": round(time.monotonic() - started, 3)}


def cmd_ok(res: dict[str, Any]) -> bool:
    return res.get("rc") == 0 and not res.get("timed_out")


#: Literal strings (SA tokens, the kubeconfig path, the work dir) that must
#: never reach the report; filled at run time by `register_sensitive`.
SENSITIVE: set[str] = set()
_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bbearer\s+[^\s\"']+"), "Bearer <redacted>"),
    (re.compile(r"(?i)(authorization:\s*)[^\r\n]+"), r"\1<redacted>"),
    (re.compile(r"(--(?:token|kubeconfig|client-key|client-certificate|certificate-authority|password|username))(=|\s+)\S+"), r"\1\2<redacted>"),
    (re.compile(r"\bKUBECONFIG=\S+"), "KUBECONFIG=<redacted>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "<redacted-jwt>"),
    (re.compile(r"(?<![\w/:.~-])~/[^\s\"'`,;()\[\]{}<>|]*"), "<path>"),
    # Filesystem paths; Kubernetes API paths (/api/..., /apis/...) stay.
    (re.compile(r"(?<![\w/:.~-])/(?!apis?/|apis?\b)[^\s\"'`,;()\[\]{}<>|]+"), "<path>"),
)


def register_sensitive(*values: Any) -> None:
    for v in values:
        if isinstance(v, str) and len(v) >= 4:
            SENSITIVE.add(v)


def redact_text(text: str) -> str:
    """Remove secrets, kubeconfig references and filesystem paths from free
    text (kubectl stderr, error messages)."""
    out = str(text)
    for s in sorted(SENSITIVE, key=len, reverse=True):
        out = out.replace(s, "<redacted>")
    for rx, repl in _REDACTIONS:
        out = rx.sub(repl, out)
    return out


def redact_obj(obj: Any) -> Any:
    """`redact_text` applied to every string (keys included) of a JSON-like
    value."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {redact_text(str(k)): redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    return obj


def redact_args(args: list[str]) -> list[str]:
    out = list(args)
    for i, a in enumerate(out[:-1]):
        if a in ("--kubeconfig", "--token"):
            out[i + 1] = "<redacted>"
    return [redact_text(a) for a in out if not a.startswith("--token=")]


def cmd_record(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "args": redact_args(list(res.get("args") or [])),
        "rc": res.get("rc"),
        "timed_out": bool(res.get("timed_out")),
        "stderr_tail": tail(redact_text(res.get("stderr") or ""), 600),
    }


@dataclasses.dataclass
class Kubectl:
    binary: pathlib.Path
    kubeconfig: pathlib.Path

    def env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("KUBE")}
        env["KUBECONFIG"] = str(self.kubeconfig)
        return env

    def run(self, args: list[str], timeout: float = 60.0) -> dict[str, Any]:
        return run_cmd([str(self.binary), "--kubeconfig", str(self.kubeconfig), *args], self.env(), timeout)

    def top(self, args: list[str]) -> dict[str, Any]:
        return self.run(["top", *args], timeout=60.0)


class Api(Protocol):
    def request(self, method: str, path: str, body: Any = None) -> tuple[int, Any]: ...

    def with_token(self, token: str) -> "Api": ...

    def anonymous(self) -> "Api": ...


class HttpApi:
    """Minimal HTTPS client for exact status codes. Credentials come from the
    flattened kubeconfig (CA + client cert or bearer token); SA probes use
    `with_token` (no client cert) and `anonymous` (no credentials)."""

    def __init__(
        self,
        server: str,
        ca_pem: str | None,
        insecure: bool,
        cert_file: str | None = None,
        key_file: str | None = None,
        token: str | None = None,
        timeout: float = 20.0,
    ) -> None:
        parts = urllib.parse.urlsplit(server)
        check(parts.scheme == "https" and bool(parts.hostname), "kubeconfig server must be an https:// URL")
        self.server = server
        self.host = parts.hostname or ""
        self.port = parts.port or 443
        self.base = parts.path.rstrip("/")
        self.ca_pem = ca_pem
        self.insecure = insecure
        self.cert_file = cert_file
        self.key_file = key_file
        self.token = token
        self.timeout = timeout
        ctx = ssl.create_default_context(cadata=ca_pem) if ca_pem else ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if cert_file:
            ctx.load_cert_chain(cert_file, key_file)
        self.ctx = ctx

    def _clone(self, token: str | None) -> "HttpApi":
        return HttpApi(self.server, self.ca_pem, self.insecure, None, None, token, self.timeout)

    def with_token(self, token: str) -> "HttpApi":
        return self._clone(token)

    def anonymous(self) -> "HttpApi":
        return self._clone(None)

    def headers(self, has_body: bool) -> dict[str, str]:
        h = {"Accept": "application/json", "User-Agent": "rustkube-gate-harness"}
        if has_body:
            h["Content-Type"] = "application/json"
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def request(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=self.timeout)
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        try:
            conn.request(method, self.base + path, body=payload, headers=self.headers(payload is not None))
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        except (OSError, http.client.HTTPException) as exc:
            return 0, f"transport error: {exc}"
        finally:
            conn.close()
        if not raw:
            return status, None
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, raw.decode("utf-8", errors="replace")


def api_from_kubeconfig_doc(doc: Any, creds_dir: pathlib.Path) -> HttpApi:
    """Build the admin client from `kubectl config view --raw --minify
    --flatten -o json`. Client cert/key bytes go to 0600 files inside the
    private `creds_dir` (removed by the caller's `finally`)."""
    check(isinstance(doc, dict), "kubeconfig view is not an object")
    clusters = doc.get("clusters") or []
    users = doc.get("users") or []
    check(len(clusters) == 1 and len(users) == 1, "minified kubeconfig must hold exactly one cluster and one user")
    cluster = clusters[0].get("cluster") or {}
    user = users[0].get("user") or {}
    for unsupported in ("exec", "auth-provider", "username", "password", "tokenFile"):
        check(unsupported not in user, f"kubeconfig user credential `{unsupported}` is not supported (use a client-cert or token kubeconfig)")
    server = cluster.get("server") or ""
    ca_pem = None
    if cluster.get("certificate-authority-data"):
        try:
            ca_pem = base64.b64decode(cluster["certificate-authority-data"], validate=True).decode("ascii")
        except (binascii.Error, UnicodeDecodeError):
            raise GateError("kubeconfig certificate-authority-data is not base64 PEM") from None
    insecure = bool(cluster.get("insecure-skip-tls-verify"))
    check(ca_pem is not None or insecure, "kubeconfig has no certificate-authority-data (flattened) and is not insecure-skip-tls-verify")
    cert_file = key_file = None
    if user.get("client-certificate-data"):
        check(bool(user.get("client-key-data")), "kubeconfig has a client certificate but no client key")
        ensure_private_dir(creds_dir)
        cert_path, key_path = creds_dir / "client.crt", creds_dir / "client.key"
        for p, key in ((cert_path, "client-certificate-data"), (key_path, "client-key-data")):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(base64.b64decode(user[key]))
        cert_file, key_file = str(cert_path), str(key_path)
    token = user.get("token")
    check(cert_file is not None or bool(token), "kubeconfig user has neither a client certificate nor a token")
    return HttpApi(server, ca_pem, insecure, cert_file, key_file, token)


# ---------------------------------------------------------------------------
# Pure helpers: identity, quantities, PEM/DER, APIService state, top tables
# ---------------------------------------------------------------------------


def classify_server(version_doc: Any) -> dict[str, Any]:
    check(isinstance(version_doc, dict), "/version did not return an object")
    is_rustkube = version_doc.get("gitCommit") == RUSTKUBE_GIT_COMMIT and version_doc.get("compiler") == RUSTKUBE_COMPILER
    keep = ("major", "minor", "gitVersion", "gitCommit", "compiler", "platform")
    return {"identity": "rustkube" if is_rustkube else "control", "serverVersion": {k: version_doc.get(k) for k in keep}}


def verify_server_identity(version_doc: Any, allow_control: bool) -> dict[str, Any]:
    """RustKube iff gitCommit == "rustkube" AND compiler == "rustc"; anything
    else is refused unless `allow_control` (then `counts_for_gate: false`)."""
    info = classify_server(version_doc)
    sv = info["serverVersion"]
    if info["identity"] != "rustkube":
        check(
            allow_control,
            f"refusing to run against a non-RustKube control plane (gitCommit={sv.get('gitCommit')!r}, "
            f"compiler={sv.get('compiler')!r}); pass --allow-control only for a baseline comparison",
        )
        info["counts_for_gate"] = False
        return info
    minor = str(sv.get("minor") or "").rstrip("+")
    check(str(sv.get("major")) == "1" and minor == RUSTKUBE_MINOR, f"RustKube server reports {sv.get('major')}.{sv.get('minor')}, gate pins {K8S_VERSION}")
    info["counts_for_gate"] = not allow_control
    return info


_BIN_SUFFIX = {"Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50, "Ei": 2**60}
_DEC_SUFFIX = {
    "n": fractions.Fraction(1, 10**9),
    "u": fractions.Fraction(1, 10**6),
    "m": fractions.Fraction(1, 10**3),
    "": fractions.Fraction(1),
    "k": fractions.Fraction(10**3),
    "M": fractions.Fraction(10**6),
    "G": fractions.Fraction(10**9),
    "T": fractions.Fraction(10**12),
    "P": fractions.Fraction(10**15),
    "E": fractions.Fraction(10**18),
}
QUANTITY_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)([a-zA-Z]{0,2})$")


def parse_quantity(q: Any) -> fractions.Fraction:
    """Exact Kubernetes quantity value (cores for CPU, bytes for memory)."""
    m = QUANTITY_RE.match(str(q).strip()) if isinstance(q, str) else None
    check(m is not None, f"not a Kubernetes quantity: {q!r}")
    num = fractions.Fraction(m.group(1))  # type: ignore[union-attr]
    suffix = m.group(2)  # type: ignore[union-attr]
    if suffix in _BIN_SUFFIX:
        return num * _BIN_SUFFIX[suffix]
    check(suffix in _DEC_SUFFIX, f"unknown quantity suffix in {q!r}")
    return num * _DEC_SUFFIX[suffix]


PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+?)-----END CERTIFICATE-----")
OID_BASIC_CONSTRAINTS = bytes((0x55, 0x1D, 0x13))


def der_tlv(buf: bytes, off: int) -> tuple[int, int, int]:
    """(tag, content_start, content_end) of the DER TLV at `off`."""
    check(off + 2 <= len(buf), "DER truncated (header)")
    tag = buf[off]
    first = buf[off + 1]
    if first < 0x80:
        length, start = first, off + 2
    else:
        n = first & 0x7F
        check(1 <= n <= 4 and off + 2 + n <= len(buf), "DER bad long-form length")
        length = int.from_bytes(buf[off + 2 : off + 2 + n], "big")
        start = off + 2 + n
    end = start + length
    check(end <= len(buf), "DER truncated (content)")
    return tag, start, end


def der_children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    off = start
    while off < end:
        tag, s, e = der_tlv(buf, off)
        check(e <= end, "DER child overruns its parent")
        out.append((tag, s, e))
        off = e
    return out


def der_time(buf: bytes, tag: int, s: int, e: int) -> int:
    text = buf[s:e].decode("ascii", errors="replace")
    if tag == 0x17:
        check(bool(re.match(r"^[0-9]{12}Z$", text)), f"bad UTCTime {text!r}")
        year = int(text[:2])
        text = ("19" if year >= 50 else "20") + text
    else:
        check(tag == 0x18 and bool(re.match(r"^[0-9]{14}Z$", text)), f"bad certificate time {text!r}")
    return calendar.timegm((int(text[0:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12]), int(text[12:14]), 0, 0, 0))


def parse_certificate(der: bytes) -> dict[str, Any]:
    """Structural X.509 parse: outer SEQUENCE spans the whole DER, tbs /
    signatureAlgorithm / signature present, validity window, and the
    basicConstraints `cA` flag."""
    tag, s, e = der_tlv(der, 0)
    check(tag == 0x30 and e == len(der), "certificate is not one DER SEQUENCE")
    top = der_children(der, s, e)
    check(len(top) == 3 and top[0][0] == 0x30 and top[1][0] == 0x30 and top[2][0] == 0x03, "certificate lacks tbs/signatureAlgorithm/signature")
    tbs = der_children(der, top[0][1], top[0][2])
    idx = 1 if tbs and tbs[0][0] == 0xA0 else 0
    check(len(tbs) >= idx + 6, "tbsCertificate too short")
    validity = der_children(der, tbs[idx + 3][1], tbs[idx + 3][2])
    check(tbs[idx + 3][0] == 0x30 and len(validity) == 2, "tbsCertificate has no validity")
    not_before = der_time(der, *validity[0])
    not_after = der_time(der, *validity[1])
    is_ca = False
    for t, cs, ce in tbs[idx + 6 :]:
        if t != 0xA3:
            continue
        ext_seq = der_children(der, cs, ce)
        check(len(ext_seq) == 1 and ext_seq[0][0] == 0x30, "malformed extensions")
        for et, es, ee in der_children(der, ext_seq[0][1], ext_seq[0][2]):
            check(et == 0x30, "malformed extension")
            parts = der_children(der, es, ee)
            check(len(parts) >= 2 and parts[0][0] == 0x06 and parts[-1][0] == 0x04, "malformed extension fields")
            if der[parts[0][1] : parts[0][2]] != OID_BASIC_CONSTRAINTS:
                continue
            bt, bs, be = der_tlv(der, parts[-1][1])
            check(bt == 0x30, "malformed basicConstraints")
            inner = der_children(der, bs, be)
            is_ca = bool(inner) and inner[0][0] == 0x01 and der[inner[0][1] : inner[0][2]] == b"\xff"
    return {"not_before": not_before, "not_after": not_after, "is_ca": is_ca}


def parse_pem_bundle(text: Any, now: float) -> list[dict[str, Any]]:
    """Every CERTIFICATE block of `text`; each must decode, parse, be a CA
    (basicConstraints cA=TRUE) and be inside its validity window."""
    check(isinstance(text, str) and "-----BEGIN CERTIFICATE-----" in text, "not a PEM certificate bundle")
    blocks = PEM_RE.findall(text)
    check(len(blocks) == text.count("-----BEGIN CERTIFICATE-----") and len(blocks) >= 1, "PEM bundle has malformed CERTIFICATE blocks")
    certs = []
    for b64 in blocks:
        try:
            der = base64.b64decode("".join(b64.split()), validate=True)
        except binascii.Error:
            raise GateError("PEM CERTIFICATE block is not valid base64") from None
        info = parse_certificate(der)
        check(info["is_ca"], "PEM bundle contains a non-CA certificate (basicConstraints cA is not TRUE)")
        check(info["not_before"] <= now <= info["not_after"], "PEM bundle contains a certificate outside its validity window")
        certs.append(info)
    return certs


def validate_auth_configmap(status: int, doc: Any, now: float) -> dict[str, Any]:
    check(status == 200, f"kube-system/extension-apiserver-authentication is missing (HTTP {status})")
    data = (doc or {}).get("data") if isinstance(doc, dict) else None
    check(isinstance(data, dict), "extension-apiserver-authentication has no data")
    out: dict[str, Any] = {"ca_bundles": {}, "lists": {}}
    for key in AUTH_CA_KEYS:
        check(key in data, f"extension-apiserver-authentication lacks `{key}`")
        try:
            certs = parse_pem_bundle(data[key], now)
        except GateError as exc:
            raise GateError(f"extension-apiserver-authentication `{key}`: {exc}") from None
        out["ca_bundles"][key] = len(certs)
    for key in AUTH_LIST_KEYS:
        check(key in data, f"extension-apiserver-authentication lacks `{key}`")
        try:
            val = json.loads(data[key])
        except (TypeError, json.JSONDecodeError):
            raise GateError(f"extension-apiserver-authentication `{key}` is not a JSON list") from None
        check(isinstance(val, list) and all(isinstance(v, str) and v for v in val), f"`{key}` must be a JSON list of non-empty strings")
        if key in AUTH_NONEMPTY_LIST_KEYS:
            check(len(val) >= 1, f"`{key}` must not be empty")
        out["lists"][key] = val
    out["uid_headers_present"] = "requestheader-uid-headers" in data
    return out


def apiservice_available(doc: Any) -> dict[str, Any] | None:
    for c in ((doc or {}).get("status") or {}).get("conditions") or [] if isinstance(doc, dict) else []:
        if isinstance(c, dict) and c.get("type") == "Available":
            return {"status": c.get("status"), "reason": c.get("reason"), "message": tail(str(c.get("message") or ""), 300)}
    return None


def is_native_apiservice(doc: Any) -> bool:
    """A server-local (built-in) APIService: automanaged label and no
    `spec.service`."""
    if not isinstance(doc, dict):
        return False
    labels = (doc.get("metadata") or {}).get("labels") or {}
    return labels.get(AUTOMANAGED_LABEL) in AUTOMANAGED_VALUES and not (doc.get("spec") or {}).get("service")


def classify_existing_apiservice(status: int, doc: Any) -> str:
    if status == 404:
        return "absent"
    check(status == 200, f"cannot read {APISERVICE_PATH} (HTTP {status}); refusing")
    return "native" if is_native_apiservice(doc) else "foreign"


def points_to_stock_service(doc: Any) -> bool:
    spec = (doc or {}).get("spec") or {} if isinstance(doc, dict) else {}
    svc = spec.get("service") or {}
    return (
        svc.get("namespace") == MS_NS
        and svc.get("name") == MS_NAME
        and svc.get("port") in (None, 443)
        and spec.get("group") == "metrics.k8s.io"
        and spec.get("version") == "v1beta1"
    )


def owned_by(doc: Any, uid: str | None, run_id: str) -> bool:
    meta = (doc or {}).get("metadata") or {} if isinstance(doc, dict) else {}
    return (
        bool(uid)
        and meta.get("uid") == uid
        and (meta.get("labels") or {}).get(RUN_ID_KEY) == run_id
        and (meta.get("annotations") or {}).get(RUN_ID_KEY) == run_id
    )


def parse_top_nodes(stdout: str) -> dict[str, dict[str, Any]]:
    """`kubectl top nodes --no-headers`: NAME CPU(cores) CPU% MEMORY(bytes) MEMORY%."""
    rows: dict[str, dict[str, Any]] = {}
    for line in stdout.splitlines():
        cols = line.split()
        if not cols:
            continue
        check(len(cols) >= 5, f"unparseable `top nodes` row {line[:120]!r}")
        rows[cols[0]] = {"cpu": cols[1], "memory": cols[3], "cpu_cores": _qty_or_none(cols[1]), "memory_bytes": _qty_or_none(cols[3])}
    return rows


def parse_top_pods(stdout: str) -> list[dict[str, Any]]:
    """`kubectl top pods -A --no-headers`: NAMESPACE NAME CPU(cores) MEMORY(bytes)."""
    rows = []
    for line in stdout.splitlines():
        cols = line.split()
        if not cols:
            continue
        check(len(cols) >= 4, f"unparseable `top pods -A` row {line[:120]!r}")
        rows.append({"namespace": cols[0], "name": cols[1], "cpu": cols[2], "memory": cols[3], "cpu_cores": _qty_or_none(cols[2]), "memory_bytes": _qty_or_none(cols[3])})
    return rows


def _qty_or_none(q: str) -> fractions.Fraction | None:
    try:
        return parse_quantity(q)
    except GateError:
        return None


def _positive(v: Any) -> bool:
    return isinstance(v, fractions.Fraction) and v > 0


def usage_positive(item: Any) -> bool:
    usage = (item or {}).get("usage") or {} if isinstance(item, dict) else {}
    return _positive(_qty_or_none(usage.get("cpu", ""))) and _positive(_qty_or_none(usage.get("memory", "")))


def ready_node_names(status: int, doc: Any) -> list[str]:
    check(status == 200 and isinstance(doc, dict) and isinstance(doc.get("items"), list), f"cannot list nodes (HTTP {status})")
    names = []
    for item in doc["items"]:
        conds = (item.get("status") or {}).get("conditions") or []
        if any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds):
            names.append((item.get("metadata") or {}).get("name"))
    return sorted(n for n in names if n)


# ---------------------------------------------------------------------------
# Manifests (kubernetes-sigs/metrics-server v0.9.1 components.yaml, verbatim
# but for the digest-pinned image and the ownership label/annotation)
# ---------------------------------------------------------------------------

RBAC = "/apis/rbac.authorization.k8s.io/v1"


@dataclasses.dataclass(frozen=True)
class Planned:
    kind: str
    collection: str
    name: str
    obj: dict[str, Any]

    @property
    def path(self) -> str:
        return f"{self.collection}/{self.name}"


def stamp(obj: dict[str, Any], run_id: str) -> dict[str, Any]:
    meta = obj.setdefault("metadata", {})
    meta.setdefault("labels", {})[RUN_ID_KEY] = run_id
    meta.setdefault("annotations", {})[RUN_ID_KEY] = run_id
    return obj


def stock_objects(image: str, kubelet_insecure_tls: bool = False) -> list[dict[str, Any]]:
    labels = {"k8s-app": "metrics-server"}
    sa_subject = [{"kind": "ServiceAccount", "name": MS_NAME, "namespace": MS_NS}]
    args = [
        "--cert-dir=/tmp",
        "--secure-port=10250",
        "--kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname",
        "--kubelet-use-node-status-port",
        "--metric-resolution=15s",
    ]
    if kubelet_insecure_tls:
        args.append("--kubelet-insecure-tls")
    return [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"labels": dict(labels), "name": MS_NAME, "namespace": MS_NS}},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {
                "labels": {
                    **labels,
                    "rbac.authorization.k8s.io/aggregate-to-admin": "true",
                    "rbac.authorization.k8s.io/aggregate-to-edit": "true",
                    "rbac.authorization.k8s.io/aggregate-to-view": "true",
                },
                "name": AGGREGATED_READER_ROLE,
            },
            "rules": [{"apiGroups": ["metrics.k8s.io"], "resources": ["pods", "nodes"], "verbs": ["get", "list", "watch"]}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"labels": dict(labels), "name": "system:metrics-server"},
            "rules": [
                {"apiGroups": [""], "resources": ["nodes/metrics"], "verbs": ["get"]},
                {"apiGroups": [""], "resources": ["pods", "nodes"], "verbs": ["get", "list", "watch"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"labels": dict(labels), "name": "metrics-server-auth-reader", "namespace": MS_NS},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "extension-apiserver-authentication-reader"},
            "subjects": copy.deepcopy(sa_subject),
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"labels": dict(labels), "name": "metrics-server:system:auth-delegator"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "system:auth-delegator"},
            "subjects": copy.deepcopy(sa_subject),
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"labels": dict(labels), "name": "system:metrics-server"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "system:metrics-server"},
            "subjects": copy.deepcopy(sa_subject),
        },
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"labels": dict(labels), "name": MS_NAME, "namespace": MS_NS},
            "spec": {
                "ports": [{"appProtocol": "https", "name": "https", "port": 443, "protocol": "TCP", "targetPort": "https"}],
                "selector": dict(labels),
            },
        },
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"labels": dict(labels), "name": MS_NAME, "namespace": MS_NS},
            "spec": {
                "selector": {"matchLabels": dict(labels)},
                "strategy": {"rollingUpdate": {"maxUnavailable": 0}},
                "template": {
                    "metadata": {"labels": dict(labels)},
                    "spec": {
                        "containers": [
                            {
                                "args": args,
                                "image": image,
                                "imagePullPolicy": "IfNotPresent",
                                "livenessProbe": {"failureThreshold": 3, "httpGet": {"path": "/livez", "port": "https", "scheme": "HTTPS"}, "periodSeconds": 10},
                                "name": "metrics-server",
                                "ports": [{"containerPort": 10250, "name": "https", "protocol": "TCP"}],
                                "readinessProbe": {
                                    "failureThreshold": 3,
                                    "httpGet": {"path": "/readyz", "port": "https", "scheme": "HTTPS"},
                                    "initialDelaySeconds": 20,
                                    "periodSeconds": 10,
                                },
                                "resources": {"requests": {"cpu": "100m", "memory": "200Mi"}},
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "capabilities": {"drop": ["ALL"]},
                                    "readOnlyRootFilesystem": True,
                                    "runAsNonRoot": True,
                                    "runAsUser": 1000,
                                    "seccompProfile": {"type": "RuntimeDefault"},
                                },
                                "volumeMounts": [{"mountPath": "/tmp", "name": "tmp-dir"}],
                            }
                        ],
                        "nodeSelector": {"kubernetes.io/os": "linux"},
                        "priorityClassName": "system-cluster-critical",
                        "serviceAccountName": MS_NAME,
                        "volumes": [{"emptyDir": {}, "name": "tmp-dir"}],
                    },
                },
            },
        },
        {
            "apiVersion": "apiregistration.k8s.io/v1",
            "kind": "APIService",
            "metadata": {"labels": dict(labels), "name": APISERVICE},
            "spec": {
                "group": "metrics.k8s.io",
                "groupPriorityMinimum": 100,
                "insecureSkipTLSVerify": True,
                "service": {"name": MS_NAME, "namespace": MS_NS},
                "version": "v1beta1",
                "versionPriority": 100,
            },
        },
    ]


def collection_for(obj: dict[str, Any]) -> str:
    kind = obj["kind"]
    ns = (obj.get("metadata") or {}).get("namespace")
    table = {
        "Namespace": "/api/v1/namespaces",
        "ServiceAccount": f"/api/v1/namespaces/{ns}/serviceaccounts",
        "Service": f"/api/v1/namespaces/{ns}/services",
        "Deployment": f"/apis/apps/v1/namespaces/{ns}/deployments",
        "ClusterRole": f"{RBAC}/clusterroles",
        "ClusterRoleBinding": f"{RBAC}/clusterrolebindings",
        "RoleBinding": f"{RBAC}/namespaces/{ns}/rolebindings",
        "APIService": "/apis/apiregistration.k8s.io/v1/apiservices",
    }
    check(kind in table, f"no collection for kind {kind}")
    return table[kind]


def build_plan(image: str, run_id: str, kubelet_insecure_tls: bool = False) -> list[Planned]:
    """Creation order: the per-run gate namespace (the ownership claim), its
    probe ServiceAccounts, the cluster-wide reader binding, the kube-system-
    only scoped binding, the stock objects, the APIService last."""
    check(bool(RUN_ID_RE.match(run_id)), "run id must be 24 lowercase hex")
    ns = gate_ns(run_id)
    gate_objs: list[dict[str, Any]] = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": READER_SA, "namespace": ns}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": DENIED_SA, "namespace": ns}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": SCOPED_SA, "namespace": ns}},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": reader_crb(run_id)},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": AGGREGATED_READER_ROLE},
            "subjects": [{"kind": "ServiceAccount", "name": READER_SA, "namespace": ns}],
        },
        {
            # Namespaced grant of the stock reader role: pods.metrics.k8s.io in
            # kube-system ONLY (nodes are cluster-scoped, so never granted).
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": scoped_rb(run_id), "namespace": MS_NS},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": AGGREGATED_READER_ROLE},
            "subjects": [{"kind": "ServiceAccount", "name": SCOPED_SA, "namespace": ns}],
        },
    ]
    plan = []
    for obj in gate_objs + stock_objects(image, kubelet_insecure_tls):
        stamp(obj, run_id)
        plan.append(Planned(obj["kind"], collection_for(obj), obj["metadata"]["name"], obj))
    check(plan[-1].kind == "APIService", "APIService must be created last")
    return plan


def takeover_fields(native: dict[str, Any], stock: dict[str, Any]) -> dict[str, Any]:
    """Exactly what a takeover changes, with the pre-run value of each field
    (None = absent before): restoration touches nothing else."""
    meta = native.get("metadata") or {}
    labels, annotations = meta.get("labels") or {}, meta.get("annotations") or {}
    touched_labels = sorted(set((stock.get("metadata") or {}).get("labels") or {}) | {RUN_ID_KEY})
    return {
        "uid": meta.get("uid"),
        "spec": copy.deepcopy(native.get("spec") or {}),
        "labels": {k: labels.get(k) for k in touched_labels},
        "annotations": {RUN_ID_KEY: annotations.get(RUN_ID_KEY)},
    }


def takeover_body(native: dict[str, Any], stock: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Replace a native APIService with the stock spec, keeping its identity
    (name, uid, resourceVersion) and labels, adding the ownership token."""
    body = {"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService", "metadata": copy.deepcopy(native.get("metadata") or {}), "spec": copy.deepcopy(stock["spec"])}
    body["metadata"].pop("managedFields", None)
    body["metadata"].setdefault("labels", {}).update(stock["metadata"].get("labels") or {})
    body["metadata"].setdefault("annotations", {})[RUN_ID_KEY] = run_id
    body["metadata"]["labels"][RUN_ID_KEY] = run_id
    return body


def restore_body(fields: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """`current` (its resourceVersion, and any label/annotation someone else
    added during the run) with ONLY the taken-over fields put back: the
    pre-run spec, the pre-run value of each label/annotation the takeover
    set (removed when it was absent before)."""
    meta = copy.deepcopy(current.get("metadata") or {})
    meta.pop("managedFields", None)
    for key in ("labels", "annotations"):
        cur = dict(meta.get(key) or {})
        for k, v in (fields.get(key) or {}).items():
            if v is None:
                cur.pop(k, None)
            else:
                cur[k] = v
        meta[key] = cur
    return {"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService", "metadata": meta, "spec": copy.deepcopy(fields.get("spec") or {})}


def restored_exactly(doc: Any, fields: dict[str, Any]) -> dict[str, bool]:
    """Read-back verdicts for a restored native APIService."""
    meta = (doc or {}).get("metadata") or {} if isinstance(doc, dict) else {}
    labels, annotations = meta.get("labels") or {}, meta.get("annotations") or {}
    spec = (doc or {}).get("spec") if isinstance(doc, dict) else None
    return {
        "original_uid": bool(fields.get("uid")) and meta.get("uid") == fields.get("uid"),
        "spec_exact": isinstance(spec, dict) and spec == fields.get("spec") and not spec.get("service"),
        "run_label_removed": RUN_ID_KEY not in labels,
        "run_annotation_removed": RUN_ID_KEY not in annotations,
        "labels_restored": all(labels.get(k) == v for k, v in (fields.get("labels") or {}).items()),
    }


def native_summary(doc: Any) -> dict[str, Any]:
    """The only facts about a pre-existing native APIService that reach the
    report (its labels/annotations/other metadata never do)."""
    meta = (doc or {}).get("metadata") or {} if isinstance(doc, dict) else {}
    spec = (doc or {}).get("spec") or {} if isinstance(doc, dict) else {}
    return {
        "uid": meta.get("uid"),
        "automanaged": (meta.get("labels") or {}).get(AUTOMANAGED_LABEL),
        "has_service": bool(spec.get("service")),
        **{k: spec.get(k) for k in ("group", "version", "groupPriorityMinimum", "versionPriority")},
    }


# ---------------------------------------------------------------------------
# Gate
# ---------------------------------------------------------------------------


class RealClock:
    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, s: float) -> None:
        time.sleep(s)

    def wall(self) -> float:
        return time.time()


@dataclasses.dataclass
class GateOptions:
    image: str
    run_id: str
    allow_control: bool = False
    no_metrics_api: bool = False
    require_native_yield: bool = False
    kubelet_insecure_tls: bool = False
    available_timeout: float = 240.0
    metrics_timeout: float = 300.0
    authz_timeout: float = 90.0
    teardown_timeout: float = 180.0
    poll_interval: float = 3.0
    clock: Any = dataclasses.field(default_factory=RealClock)


@dataclasses.dataclass
class Ctx:
    api: Any
    top: Callable[[list[str]], dict[str, Any]]
    opts: GateOptions
    #: Optional source of the shipped server's audit records
    #: (`AuditLogForwardingObserver`: `snapshot()` cursor + `records_since()`)
    #: that `judge_forwarding_window` correlates with every identity-scoped
    #: probe. Without one, identity forwarding stays `unproven` and
    #: `counts_for_gate` stays False.
    forwarding_observer: Any = None
    #: True only when this run has exclusive, run-owned isolation of the
    #: cluster (`--node-local`: booted here from a private data dir, its only
    #: client credential is this run's private admin kubeconfig). Only then
    #: may teardown cascade-delete the per-run gate namespace; on a shared
    #: cluster it is never cascade-deleted (see `delete_gate_namespace`).
    exclusive_cluster: bool = False
    #: Run-private state that is NEVER serialized (the native APIService
    #: snapshot and the exact fields a takeover changed).
    private: dict[str, Any] = dataclasses.field(default_factory=dict)


def poll(ctx: Ctx, timeout: float, fn: Callable[[], Any]) -> tuple[Any, int, float]:
    """Call `fn` until it returns a truthy value or `timeout` elapses; returns
    (last value, attempts, elapsed). Never raises on timeout."""
    clock = ctx.opts.clock
    start = clock.monotonic()
    attempts = 0
    while True:
        attempts += 1
        val = fn()
        elapsed = clock.monotonic() - start
        if val or elapsed >= timeout:
            return val, attempts, round(elapsed, 3)
        clock.sleep(ctx.opts.poll_interval)


def preflight(ctx: Ctx, plan: list[Planned], ev: dict[str, Any]) -> dict[str, Any]:
    api, opts = ctx.api, ctx.opts
    pre: dict[str, Any] = {"present": [], "unreadable": []}
    for p in plan[:-1]:
        st, _ = api.request("GET", p.path)
        if st == 200:
            pre["present"].append(p.path)
        elif st != 404:
            pre["unreadable"].append(f"{p.path} (HTTP {st})")
    st, pods = api.request("GET", MS_PODS_PATH)
    items = (pods or {}).get("items") if isinstance(pods, dict) else None
    check(st == 200 and isinstance(items, list), f"cannot list k8s-app=metrics-server pods (HTTP {st}); refusing")
    if items:
        pre["present"].append(f"{len(items)} k8s-app=metrics-server pod(s) in {MS_NS}")
    st, doc = api.request("GET", APISERVICE_PATH)
    pre["apiservice"] = classify_existing_apiservice(st, doc)
    if pre["apiservice"] == "foreign":
        pre["present"].append(f"{APISERVICE_PATH} (spec.service={((doc or {}).get('spec') or {}).get('service')!r}, not a native built-in)")
    for path in PREREQ_RBAC:
        st, _ = api.request("GET", path)
        pre.setdefault("prereq_rbac", {})[path] = st
    ev["preflight"] = pre
    check(not pre["unreadable"], f"cannot prove these objects are absent; refusing: {pre['unreadable']}")
    check(
        not pre["present"],
        f"refusing: pre-existing objects not created by this run (nothing was deleted; clean them up by hand): {pre['present']}",
    )
    missing = [p for p, s in pre["prereq_rbac"].items() if s != 200]
    check(not missing, f"bootstrap RBAC objects metrics-server binds to are missing: {missing}")
    if opts.no_metrics_api:
        check(pre["apiservice"] == "absent", "--no-metrics-api was requested but the server still registers a native v1beta1.metrics.k8s.io APIService")
    if opts.require_native_yield:
        check(pre["apiservice"] == "native", "--require-native-yield: the server registers no native v1beta1.metrics.k8s.io APIService to yield")
    if pre["apiservice"] == "native":
        ctx.private["native_snapshot"] = copy.deepcopy(doc)
        pre["native_summary"] = native_summary(doc)
        nodes = native_metrics_proof(*api.request("GET", f"{METRICS_GV}/nodes"), "NodeMetricsList", ev.get("ready_nodes") or [])
        pods = native_metrics_proof(*api.request("GET", f"{METRICS_GV}/pods"), "PodMetricsList", ev.get("ready_nodes") or [])
        pre["native_nodes_status_before"], pre["native_pods_status_before"] = nodes["http"], pods["http"]
        pre["native_nodes_before"], pre["native_pods_before"] = nodes, pods
    return pre


METRICS_API_VERSION = "metrics.k8s.io/v1beta1"


def _usage_sample_ok(usage: Any) -> bool:
    """`usage.cpu` and `usage.memory` present, non-empty, parseable; CPU >= 0
    and memory > 0 (a real sample, not a placeholder)."""
    if not isinstance(usage, dict):
        return False
    cpu, mem = usage.get("cpu"), usage.get("memory")
    if not (isinstance(cpu, str) and cpu and isinstance(mem, str) and mem):
        return False
    qc, qm = _qty_or_none(cpu), _qty_or_none(mem)
    return qc is not None and qm is not None and qc >= 0 and qm > 0


def _pod_sample_ok(item: Any) -> bool:
    meta = item.get("metadata") if isinstance(item, dict) else None
    containers = item.get("containers") if isinstance(item, dict) else None
    return (
        isinstance(meta, dict)
        and isinstance(meta.get("namespace"), str)
        and bool(meta["namespace"])
        and isinstance(meta.get("name"), str)
        and bool(meta["name"])
        and isinstance(containers, list)
        and bool(containers)
        and all(isinstance(c, dict) and _usage_sample_ok(c.get("usage")) for c in containers)
    )


def native_metrics_proof(st: int, doc: Any, kind: str, ready_nodes: list[str]) -> dict[str, Any]:
    """Judge one native metrics response by its BODY, not its status code:
    HTTP 200 with `kind` and `apiVersion: metrics.k8s.io/v1beta1`, an
    `items` list, and every item a well-formed sample. A `NodeMetricsList`
    must also be non-empty and carry a valid sample for a Ready node (a
    `PodMetricsList` may be empty on a cluster with no running pods, but
    never malformed). HTTP 200 `{}` is never valid."""
    out: dict[str, Any] = {"http": st, "kind": kind, "items": 0, "valid": False, "ready_node_samples": []}
    if st != 200 or not isinstance(doc, dict):
        out["reason"] = f"HTTP {st} without a JSON object body"
        return out
    if doc.get("kind") != kind or doc.get("apiVersion") != METRICS_API_VERSION:
        out["reason"] = f"kind/apiVersion {doc.get('kind')!r}/{doc.get('apiVersion')!r}, want {kind!r}/{METRICS_API_VERSION!r}"
        return out
    items = doc.get("items")
    if not isinstance(items, list):
        out["reason"] = "items is not a list"
        return out
    out["items"] = len(items)
    if kind == "NodeMetricsList":
        good = [
            i["metadata"]["name"]
            for i in items
            if isinstance(i, dict) and isinstance(i.get("metadata"), dict) and isinstance(i["metadata"].get("name"), str) and _usage_sample_ok(i.get("usage"))
        ]
        out["ready_node_samples"] = sorted(n for n in good if n in set(ready_nodes))
        if len(good) != len(items) or not out["ready_node_samples"]:
            out["reason"] = f"{len(items)} items, {len(items) - len(good)} malformed, valid Ready-node samples {out['ready_node_samples']} (Ready: {sorted(ready_nodes)})"
            return out
    elif not all(_pod_sample_ok(i) for i in items):
        out["reason"] = "malformed PodMetrics item"
        return out
    out["valid"] = True
    out["reason"] = "ok"
    return out


def safe_status_summary(doc: Any) -> str:
    """Allowlisted summary of an API response body for error messages: ONLY
    `status`, `reason`, and `code` from a `Status` object — never raw
    metadata, labels, annotations, spec, or free-text cluster fields."""
    if not isinstance(doc, dict):
        return "non-object response"
    if doc.get("kind") != "Status":
        kind = doc.get("kind")
        return f"kind={kind!r}" if isinstance(kind, str) and kind else "non-status response"
    parts = []
    for k in ("status", "reason", "code"):
        v = doc.get(k)
        if isinstance(v, (str, int)) and not isinstance(v, bool):
            parts.append(f"{k}={v!r}")
    return ", ".join(parts) if parts else "Status"


def token_of(doc: Any) -> tuple[str | None, str | None]:
    meta = (doc or {}).get("metadata") or {} if isinstance(doc, dict) else {}
    return (meta.get("labels") or {}).get(RUN_ID_KEY), (meta.get("annotations") or {}).get(RUN_ID_KEY)


def reconcile_create(api: Any, rec: dict[str, Any], run_id: str) -> str:
    """Resolve a create whose outcome is unknown (lost/failed response) by
    reading the object back: "ours" (run token on label AND annotation; its
    UID is adopted), "absent", "foreign" or "unreadable"."""
    st, doc = api.request("GET", rec["path"])
    if st == 404:
        return "absent"
    if st != 200 or not isinstance(doc, dict):
        return "unreadable"
    uid = (doc.get("metadata") or {}).get("uid")
    if token_of(doc) == (run_id, run_id) and uid:
        rec["uid"], rec["mode"] = uid, "created"
        return "ours"
    return "foreign"


def reconcile_takeover(api: Any, rec: dict[str, Any], run_id: str) -> str:
    """Resolve a native takeover PUT whose outcome is unknown: "ours" (the
    native UID now carries our token), "untouched" (same UID, no token),
    "foreign" or "unreadable"."""
    st, doc = api.request("GET", rec["path"])
    if st != 200 or not isinstance(doc, dict):
        return "unreadable"
    if owned_by(doc, rec["uid"], run_id):
        rec["mode"] = "took-over"
        return "ours"
    if (doc.get("metadata") or {}).get("uid") == rec["uid"] and token_of(doc) == (None, None):
        return "untouched"
    return "foreign"


def claim(ctx: Ctx, plan: list[Planned], pre: dict[str, Any], owned: list[dict[str, Any]], foreign: list[str] | None = None) -> None:
    """Create every planned object (409 = lost the race: stop, delete nothing
    of anyone else's); the APIService replaces a native one in place. Each
    write is recorded as pending BEFORE it is dispatched; an uncertain outcome
    is reconciled by reading the object back, so a committed write is always
    torn down (or restored) even when its response was lost."""
    api, run_id = ctx.api, ctx.opts.run_id
    foreign = foreign if foreign is not None else []
    for p in plan:
        if p.kind == "APIService" and pre.get("apiservice") == "native":
            snap = ctx.private["native_snapshot"]
            ctx.private["took_over_fields"] = takeover_fields(snap, p.obj)
            rec = {"kind": p.kind, "path": p.path, "uid": (snap.get("metadata") or {}).get("uid"), "mode": "pending-takeover"}
            owned.append(rec)
            st, doc = api.request("PUT", p.path, takeover_body(snap, p.obj, run_id))
            if st == 200 and owned_by(doc, rec["uid"], run_id):
                rec["mode"] = "took-over"
                continue
            outcome = reconcile_takeover(api, rec, run_id)
            if outcome == "ours":
                log(f"takeover of {p.path} committed despite HTTP {st}; reconciled")
                continue
            raise GateError(f"taking over the native APIService failed (HTTP {st}, read-back: {outcome}, {safe_status_summary(doc)})")
        rec = {"kind": p.kind, "path": p.path, "uid": None, "mode": "pending-create"}
        owned.append(rec)
        st, doc = api.request("POST", p.collection, p.obj)
        if st == 409:
            owned.remove(rec)
            foreign.append(p.path)
            raise GateError(f"{p.path} appeared concurrently (409 AlreadyExists); stopping without touching it")
        uid = (doc.get("metadata") or {}).get("uid") if isinstance(doc, dict) else None
        if st in (200, 201) and owned_by(doc, uid, run_id):
            rec["uid"], rec["mode"] = uid, "created"
            continue
        outcome = reconcile_create(api, rec, run_id)
        if outcome == "ours":
            log(f"create {p.path} committed despite HTTP {st}; reconciled")
            continue
        if outcome == "absent":
            rec["mode"] = "pending-create"  # re-checked by teardown: it may still commit
        elif outcome == "foreign":
            owned.remove(rec)
            foreign.append(p.path)
        raise GateError(f"create {p.path} failed (HTTP {st}, read-back: {outcome}, {safe_status_summary(doc)})")


def owned_uid(owned: list[dict[str, Any]], path: str) -> str | None:
    return next((r["uid"] for r in owned if r["path"] == path and r.get("mode") in ("created", "took-over")), None)


# --- check 1 ---------------------------------------------------------------


def service_backed_available(cond: Any) -> bool:
    """A Service-backed `APIService` is proven Available only by a real
    discovery probe: `status: True` with a reason other than `Local`. A
    `Local` reason is the native APIService's condition left over from
    before the takeover (it never describes the metrics-server backend), so
    it never counts here. The restore-to-native check (`native_back`)
    deliberately does NOT use this: a restored native APIService IS
    `Available=True` / `Local`."""
    c = cond if isinstance(cond, dict) else {}
    return c.get("status") == "True" and c.get("reason") != "Local"


def judge_available(e: dict[str, Any]) -> list[str]:
    f = []
    if not e.get("owned"):
        f.append("APIService v1beta1.metrics.k8s.io is not the one this run created/took over")
    if not e.get("points_to_stock_service"):
        f.append(f"APIService spec.service does not point to {MS_NS}/{MS_NAME}: {e.get('service')!r}")
    if (e.get("condition") or {}).get("status") != "True":
        f.append(f"APIService never became Available=True: {e.get('condition')!r}")
    if (e.get("condition") or {}).get("status") == "True" and not service_backed_available(e.get("condition")):
        f.append(f"APIService Available=True only with the stale `Local` reason (no probe of the Service backend): {e.get('condition')!r}")
    return f


def apiservice_evidence(ctx: Ctx, owned: list[dict[str, Any]]) -> dict[str, Any]:
    st, doc = ctx.api.request("GET", APISERVICE_PATH)
    return {
        "http": st,
        "owned": st == 200 and owned_by(doc, owned_uid(owned, APISERVICE_PATH), ctx.opts.run_id),
        "points_to_stock_service": st == 200 and points_to_stock_service(doc),
        "service": ((doc or {}).get("spec") or {}).get("service") if isinstance(doc, dict) else None,
        "condition": apiservice_available(doc) if st == 200 else None,
    }


def check_available(ctx: Ctx, owned: list[dict[str, Any]], want: str = "True") -> dict[str, Any]:
    timeout = ctx.opts.available_timeout
    e, attempts, elapsed = poll(ctx, timeout, lambda: _cond_is(apiservice_evidence(ctx, owned), want))
    if not e:
        e = apiservice_evidence(ctx, owned)
    e = dict(e)
    e.update({"attempts": attempts, "elapsed_s": elapsed})
    return e


def _cond_is(e: dict[str, Any], want: str) -> dict[str, Any] | None:
    cond = e.get("condition") or {}
    ok = service_backed_available(cond) if want == "True" else cond.get("status") == want
    return e if ok else None


# --- check 2 ---------------------------------------------------------------


def judge_top(e: dict[str, Any], ready_nodes: list[str]) -> list[str]:
    f = []
    if not e.get("top_nodes_ok"):
        f.append(f"`kubectl top nodes` failed: {e.get('top_nodes_cmd')}")
    if not e.get("top_pods_ok"):
        f.append(f"`kubectl top pods -A` failed: {e.get('top_pods_cmd')}")
    nodes = e.get("nodes") or {}
    for n in ready_nodes:
        row = nodes.get(n)
        if row is None:
            f.append(f"`kubectl top nodes` has no row for Ready node {n}")
        elif not (_positive(row.get("cpu_cores")) and _positive(row.get("memory_bytes"))):
            f.append(f"`kubectl top nodes` row for {n} is not positive: cpu={row.get('cpu')} memory={row.get('memory')}")
    pods = e.get("pods") or []
    if not pods:
        f.append("`kubectl top pods -A` returned no pods")
    for p in pods:
        if not _positive(p.get("memory_bytes")):
            f.append(f"`kubectl top pods -A` memory for {p.get('namespace')}/{p.get('name')} is not positive: {p.get('memory')}")
    live = set(e.get("ms_pod_names") or [])
    if not live:
        f.append(f"no live k8s-app=metrics-server pod in {MS_NS} to match metrics against (HTTP {e.get('ms_pods_http')})")
    ms = [p for p in pods if p.get("namespace") == MS_NS and p.get("name") in live]
    if not ms:
        f.append("`kubectl top pods -A` has no row for the metrics-server pod itself")
    elif not any(_positive(p.get("cpu_cores")) and _positive(p.get("memory_bytes")) for p in ms):
        f.append(f"metrics-server's own pod has non-positive CPU/memory: {[(p.get('cpu'), p.get('memory')) for p in ms]}")
    if e.get("discovery_http") != 200 or not {"nodes", "pods"} <= set(e.get("discovery_resources") or []):
        f.append(f"{METRICS_GV} discovery is not served with nodes+pods: HTTP {e.get('discovery_http')} {e.get('discovery_resources')}")
    if e.get("raw_nodes_http") != 200:
        f.append(f"GET {METRICS_GV}/nodes -> HTTP {e.get('raw_nodes_http')}")
    missing_raw = sorted(set(ready_nodes) - set(e.get("raw_nodes_positive") or []))
    if missing_raw:
        f.append(f"NodeMetrics missing or non-positive for Ready nodes: {missing_raw}")
    if e.get("raw_pods_http") != 200 or not e.get("raw_pods_count"):
        f.append(f"GET {METRICS_GV}/pods -> HTTP {e.get('raw_pods_http')} with {e.get('raw_pods_count')} items")
    if not (live and set(e.get("raw_ms_pods_positive") or []) & live):
        f.append(f"PodMetrics for the live metrics-server pod ({MS_NS}/{sorted(live)}) missing or non-positive in {METRICS_GV}/pods")
    return f


def pod_metrics_positive(item: Any) -> bool:
    """A PodMetrics item with >= 1 container, every container carrying a
    parseable CPU and memory, and positive summed CPU and memory."""
    containers = (item or {}).get("containers") if isinstance(item, dict) else None
    if not isinstance(containers, list) or not containers:
        return False
    cpu = mem = fractions.Fraction(0)
    for c in containers:
        usage = (c or {}).get("usage") or {} if isinstance(c, dict) else {}
        qc, qm = _qty_or_none(usage.get("cpu", "")), _qty_or_none(usage.get("memory", ""))
        if qc is None or qm is None:
            return False
        cpu, mem = cpu + qc, mem + qm
    return cpu > 0 and mem > 0


def ms_pods_with_metrics(doc: Any, live: set[str]) -> list[str]:
    """Names of live metrics-server pods (kube-system, from the pod list)
    whose PodMetrics in `doc` are positive."""
    items = (doc or {}).get("items") or [] if isinstance(doc, dict) else []
    out = []
    for i in items:
        meta = (i or {}).get("metadata") or {} if isinstance(i, dict) else {}
        if meta.get("namespace") == MS_NS and meta.get("name") in live and pod_metrics_positive(i):
            out.append(meta["name"])
    return sorted(out)


def live_ms_pods(ctx: Ctx) -> tuple[int, set[str]]:
    st, doc = ctx.api.request("GET", MS_PODS_PATH)
    items = (doc or {}).get("items") or [] if st == 200 and isinstance(doc, dict) else []
    names = set()
    for i in items:
        meta = (i or {}).get("metadata") or {} if isinstance(i, dict) else {}
        if meta.get("namespace") == MS_NS and meta.get("name") and not meta.get("deletionTimestamp"):
            names.add(meta["name"])
    return st, names


def top_evidence(ctx: Ctx) -> dict[str, Any]:
    e: dict[str, Any] = {}
    rn = ctx.top(["nodes", "--no-headers"])
    e["top_nodes_ok"] = cmd_ok(rn)
    e["top_nodes_cmd"] = cmd_record(rn)
    e["nodes"] = {}
    if e["top_nodes_ok"]:
        try:
            e["nodes"] = parse_top_nodes(rn["stdout"])
        except GateError as exc:
            e["top_nodes_ok"] = False
            e["parse_error"] = str(exc)
    rp = ctx.top(["pods", "-A", "--no-headers"])
    e["top_pods_ok"] = cmd_ok(rp)
    e["top_pods_cmd"] = cmd_record(rp)
    e["pods"] = []
    if e["top_pods_ok"]:
        try:
            e["pods"] = parse_top_pods(rp["stdout"])
        except GateError as exc:
            e["top_pods_ok"] = False
            e["parse_error"] = str(exc)
    st, disc = ctx.api.request("GET", METRICS_GV)
    e["discovery_http"] = st
    e["discovery_resources"] = sorted(r.get("name") for r in ((disc or {}).get("resources") or []) if isinstance(r, dict)) if isinstance(disc, dict) else []
    st, nodes = ctx.api.request("GET", f"{METRICS_GV}/nodes")
    e["raw_nodes_http"] = st
    items = (nodes or {}).get("items") or [] if isinstance(nodes, dict) else []
    e["raw_nodes_positive"] = sorted((i.get("metadata") or {}).get("name") for i in items if usage_positive(i))
    e["ms_pods_http"], live = live_ms_pods(ctx)
    e["ms_pod_names"] = sorted(live)
    st, pods = ctx.api.request("GET", f"{METRICS_GV}/pods")
    e["raw_pods_http"] = st
    e["raw_pods_count"] = len((pods or {}).get("items") or []) if isinstance(pods, dict) else 0
    e["raw_ms_pods_positive"] = ms_pods_with_metrics(pods, live) if st == 200 else []
    return e


def check_top(ctx: Ctx, ready_nodes: list[str]) -> dict[str, Any]:
    box: dict[str, Any] = {}

    def attempt() -> bool:
        box["e"] = top_evidence(ctx)
        return not judge_top(box["e"], ready_nodes)

    _, attempts, elapsed = poll(ctx, ctx.opts.metrics_timeout, attempt)
    e = box["e"]
    e.update({"attempts": attempts, "elapsed_s": elapsed})
    return e


# --- check 3 ---------------------------------------------------------------


def sa_username(run_id: str, sa: str) -> str:
    return f"system:serviceaccount:{gate_ns(run_id)}:{sa}"


def sa_groups(run_id: str) -> list[str]:
    return ["system:serviceaccounts", f"system:serviceaccounts:{gate_ns(run_id)}", "system:authenticated"]


def scoped_probes(run_id: str) -> list[tuple[str, str, str, bool]]:
    """(path, resource, namespace, expected-allowed) for the SA that may read
    pods.metrics.k8s.io in kube-system ONLY."""
    return [
        (f"{METRICS_GV}/namespaces/{MS_NS}/pods", "pods", MS_NS, True),
        (f"{METRICS_GV}/pods", "pods", "", False),
        (f"{METRICS_GV}/nodes", "nodes", "", False),
        (f"{METRICS_GV}/namespaces/{gate_ns(run_id)}/pods", "pods", gate_ns(run_id), False),
    ]


def all_items_in_namespace(doc: Any, expected_ns: str) -> tuple[bool, list[str]]:
    """Every item in a namespaced PodMetricsList must carry
    `metadata.namespace == expected_ns`; fail closed on malformed lists."""
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        return False, ["<invalid-list>"]
    bad: set[str] = set()
    for item in doc["items"]:
        meta = item.get("metadata") if isinstance(item, dict) else None
        ns = meta.get("namespace") if isinstance(meta, dict) else None
        if ns != expected_ns:
            bad.add("<missing>" if ns is None else str(ns))
    return (not bad), sorted(bad)


#: The shipped server's JSON-lines audit schema, verbatim:
#: `crates/rustkube-server-single/src/audit.rs` `AuditRecord::to_json_line`
#: (every key always present) plus the optional `accessReview` object
#: (`AuditAccessReview::to_json`) the server attaches to an access-review
#: `create`: the reviewed subject, attributes and `status.allowed`.
#: `test_unit.py` cross-checks all three sets against the Rust source.
AUDIT_RECORD_KEYS = frozenset(
    {"seq", "timestampUnixMs", "user", "verb", "resourceRequest", "apiGroup", "resource", "subresource", "namespace", "name", "path", "decision", "statusCode", "responseStatus", "durationUs", "reason", "annotations"}
)
# Top-level keys `to_json_line` inserts only when set (`obj.insert`).
AUDIT_OPTIONAL_KEYS = frozenset({"apiVersion", "fieldSelector", "labelSelector", "accessReview", "impersonatedUser", "authenticationMetadata"})
# `user`: `username` + `groups` always, `uid` / `extra` only when set.
AUDIT_USER_KEYS = frozenset({"username", "groups"})
AUDIT_USER_OPTIONAL_KEYS = frozenset({"uid", "extra"})
# `responseStatus`: `code` (== `statusCode`) always, `message` only when `reason` is set.
AUDIT_RESPONSE_STATUS_OPTIONAL_KEYS = frozenset({"message"})
AUDIT_ACCESS_REVIEW_KEYS = frozenset({"user", "groups", "resourceRequest", "verb", "apiGroup", "resource", "subresource", "namespace", "name", "path", "allowed"})
AUDIT_DECISIONS = frozenset({"allow", "deny", "not_evaluated"})
_AUDIT_STR_KEYS = ("verb", "apiGroup", "resource", "subresource", "namespace", "name", "path", "decision", "reason")
_REVIEW_STR_KEYS = ("user", "verb", "apiGroup", "resource", "subresource", "namespace", "name", "path")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def parse_audit_record(rec: Any) -> dict[str, Any] | None:
    """One line of the shipped server's audit log, validated against the
    exact `audit.rs` schema: every mandatory key present with its type, no
    unknown key, a known `decision`, and a well-formed `accessReview` when
    present. Anything else is None (it never counts as evidence)."""
    if not isinstance(rec, dict) or not (AUDIT_RECORD_KEYS <= set(rec) <= AUDIT_RECORD_KEYS | AUDIT_OPTIONAL_KEYS):
        return None
    user = rec["user"]
    if not (isinstance(user, dict) and AUDIT_USER_KEYS <= set(user) <= AUDIT_USER_KEYS | AUDIT_USER_OPTIONAL_KEYS):
        return None
    if not (isinstance(user["username"], str) and _str_list(user["groups"]) and isinstance(user.get("uid", ""), str) and isinstance(user.get("extra", {}), dict)):
        return None
    if not (all(_is_int(rec[k]) for k in ("seq", "timestampUnixMs", "statusCode", "durationUs")) and isinstance(rec["resourceRequest"], bool)):
        return None
    if not all(isinstance(rec[k], str) for k in _AUDIT_STR_KEYS) or rec["decision"] not in AUDIT_DECISIONS:
        return None
    rs = rec["responseStatus"]
    if not (isinstance(rs, dict) and {"code"} <= set(rs) <= {"code"} | AUDIT_RESPONSE_STATUS_OPTIONAL_KEYS):
        return None
    if not (_is_int(rs["code"]) and rs["code"] == rec["statusCode"] and isinstance(rs.get("message", ""), str)):
        return None
    if not all(isinstance(rec[k], str) for k in ("apiVersion", "fieldSelector", "labelSelector") if k in rec):
        return None
    if not all(isinstance(rec[k], dict) for k in ("impersonatedUser", "authenticationMetadata") if k in rec):
        return None
    ann = rec["annotations"]
    if not (isinstance(ann, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in ann.items())):
        return None
    review = None
    if "accessReview" in rec:
        ar = rec["accessReview"]
        if not (isinstance(ar, dict) and set(ar) == AUDIT_ACCESS_REVIEW_KEYS and _str_list(ar["groups"])):
            return None
        if not (isinstance(ar["allowed"], bool) and isinstance(ar["resourceRequest"], bool) and all(isinstance(ar[k], str) for k in _REVIEW_STR_KEYS)):
            return None
        review = {k: ar[k] for k in ("user", "resourceRequest", "verb", "apiGroup", "resource", "subresource", "namespace", "allowed")}
        review["groups"] = list(ar["groups"])
    return {
        "seq": rec["seq"],
        "user": user["username"],
        "groups": list(user["groups"]),
        "resource_request": rec["resourceRequest"],
        "verb": rec["verb"],
        "api_group": rec["apiGroup"],
        "resource": rec["resource"],
        "subresource": rec["subresource"],
        "namespace": rec["namespace"],
        "decision": rec["decision"],
        "status": rec["statusCode"],
        "review": review,
    }


def expected_sa_groups(username: str) -> frozenset[str] | None:
    """The exact group set the shipped server authenticates a service-account
    token with (`rk-client-api` `identity.rs`): `system:serviceaccounts`,
    `system:serviceaccounts:<ns>`, `system:authenticated`. None for a
    username that is not a well-formed service account."""
    parts = username.split(":")
    if len(parts) != 4 or parts[:2] != ["system", "serviceaccount"] or not parts[2] or not parts[3]:
        return None
    return frozenset({"system:serviceaccounts", f"system:serviceaccounts:{parts[2]}", "system:authenticated"})


def _is_backend_review(r: dict[str, Any]) -> bool:
    """metrics-server's OWN allowed `create subjectaccessreviews` (its
    delegated authorizer asking about a forwarded identity)."""
    return (
        r["user"] == MS_SA_USER
        and r["resource_request"]
        and r["verb"] == "create"
        and r["api_group"] == "authorization.k8s.io"
        and r["resource"] == "subjectaccessreviews"
        and r["subresource"] == ""
        and r["decision"] == "allow"
        and r["status"] in (200, 201)
    )


def _reviews_target(review: dict[str, Any], resource: str, namespace: str, verb: str) -> bool:
    return (
        review["resourceRequest"] is True
        and review["apiGroup"] == "metrics.k8s.io"
        and review["resource"] == resource
        and review["subresource"] == ""
        and review["namespace"] == namespace
        and review["verb"] == verb
    )


def _is_front_request(r: dict[str, Any], user: str, resource: str, namespace: str, verb: str) -> bool:
    """The front end's (aggregator's) audit record of `user`'s own request."""
    return (
        r["user"] == user
        and r["resource_request"]
        and r["verb"] == verb
        and r["api_group"] == "metrics.k8s.io"
        and r["resource"] == resource
        and r["subresource"] == ""
        and r["namespace"] == namespace
    )


def judge_forwarding_window(raw: list[Any], expected_user: str, resource: str, namespace: str, verb: str, expect_allowed: bool) -> dict[str, Any]:
    """Judge the audit records appended while ONE identity-scoped probe ran.

    Allowed probe -- `proven` only when ALL hold: metrics-server's own
    service account created a SubjectAccessReview whose recorded
    `accessReview` names EXACTLY `expected_user` on the exact target with
    `allowed: true`; the front end audited `expected_user`'s own request on
    that target as `allow` / `200` AFTER it (higher `seq`: the proxied
    response completes after the backend's review); and no backend review of
    the target names any other user (`failed`: a privileged or wrong
    forwarded identity). The forwarded GROUPS are part of the identity: every
    backend review naming `expected_user` must carry EXACTLY the scoped
    service account's groups (`expected_sa_groups`), and the front-end
    record must have authenticated it with that same set; a review whose
    groups were dropped, emptied or widened is `failed`.

    Denied probe -- `proven` when the front end audited `expected_user`'s
    request as `deny` / `403` and nothing was forwarded, or when it was
    forwarded and metrics-server reviewed EXACTLY `expected_user` on the
    target, got `allowed: false`, and the request ended `403`; `failed` when
    a review names another user, a review allowed it, or it was served
    `200`."""
    recs = [p for p in (parse_audit_record(r) for r in raw) if p is not None]
    backend = [r for r in recs if _is_backend_review(r)]
    reviews = [r for r in backend if r["review"] is not None and _reviews_target(r["review"], resource, namespace, verb)]
    front = [r for r in recs if _is_front_request(r, expected_user, resource, namespace, verb)]
    out: dict[str, Any] = {
        "target": f"{verb} {resource}.metrics.k8s.io namespace={namespace or '<all>'}",
        "expect_allowed": expect_allowed,
        "records": len(recs),
        "unparseable": len(raw) - len(recs),
        "backend_reviews": len(reviews),
        "backend_reviews_without_subject": sum(1 for r in backend if r["review"] is None),
        "front": [f"{r['decision']}/{r['status']}" for r in front],
        "mismatched_users": sorted({r["review"]["user"] for r in reviews if r["review"]["user"] != expected_user}),
    }
    want_groups = expected_sa_groups(expected_user)
    mine = [r for r in reviews if r["review"]["user"] == expected_user]
    out["expected_groups"] = sorted(want_groups) if want_groups is not None else None
    out["front_groups"] = sorted({g for r in front for g in r["groups"]})
    out["reviewed_groups"] = [sorted(r["review"]["groups"]) for r in mine]
    bad_groups = [r for r in mine if want_groups is None or frozenset(r["review"]["groups"]) != want_groups]
    if out["mismatched_users"]:
        out["state"], out["reason"] = "failed", "backend delegated SubjectAccessReview observed wrong forwarded identity"
    elif bad_groups:
        out["state"], out["reason"] = "failed", "backend delegated SubjectAccessReview observed wrong forwarded groups (dropped, emptied or widened)"
    elif expect_allowed:
        allowed_reviews = [r for r in mine if r["review"]["allowed"] is True]
        front_ok = [r for r in front if r["decision"] == "allow" and r["status"] == 200 and frozenset(r["groups"]) == want_groups]
        if any(f["seq"] > b["seq"] for b in allowed_reviews for f in front_ok):
            out["state"], out["reason"] = "proven", "backend reviewed exactly the forwarded identity (allowed) before the front end served it"
        else:
            out["state"], out["reason"] = "unproven", "no backend SubjectAccessReview naming the forwarded identity preceded an allowed front-end record"
    elif any(r["review"]["allowed"] is True for r in mine) or any(r["status"] == 200 for r in front):
        out["state"], out["reason"] = "failed", "a request RBAC denies for the real identity was allowed"
    elif not mine and any(r["decision"] == "deny" and r["status"] == 403 for r in front):
        out["state"], out["reason"] = "proven", "front end denied the real identity; nothing was forwarded"
    elif mine and any(r["status"] == 403 for r in front):
        out["state"], out["reason"] = "proven", "backend reviewed exactly the forwarded identity and denied it"
    else:
        out["state"], out["reason"] = "unproven", "no front-end deny/403 or backend denial of the real identity was recorded"
    return out


def evaluate_forwarding(windows: list[dict[str, Any]], source: str) -> dict[str, Any]:
    """Combine per-probe windows: `failed` if any failed; `proven` only when
    at least one allowed and one denied window ran and every window is
    proven; otherwise `unproven`."""
    mismatched = sorted({u for w in windows for u in w.get("mismatched_users") or []})
    states = [w.get("state") for w in windows]
    kinds = {bool(w.get("expect_allowed")) for w in windows}
    if "failed" in states:
        state = "failed"
        reason = next(w["reason"] for w in windows if w.get("state") == "failed")
    elif windows and kinds == {True, False} and all(s == "proven" for s in states):
        state, reason = "proven", "shipped audit log: backend reviews named exactly the forwarded identity; the front end denied it where RBAC denies"
    else:
        state = "unproven"
        reason = next((w["reason"] for w in windows if w.get("state") != "proven"), "no identity-scoped probe window was observed")
    return {
        "state": state,
        "source": source,
        "observed_count": sum(int(w.get("backend_reviews") or 0) for w in windows),
        "matched": state == "proven",
        "mismatched_users": mismatched,
        "reason": reason,
        "windows": windows,
    }


class AuditLogForwardingObserver:
    """Reads the shipped server's JSON-lines audit log (`--audit-log`)
    appended after a pre-request byte-offset cursor. The server writes and
    flushes each request's record before it sends the response, so a probe's
    records are complete once its response arrived."""

    source = "audit-log"

    def __init__(self, path: pathlib.Path) -> None:
        self.path = path

    def snapshot(self) -> int:
        try:
            return os.stat(self.path).st_size
        except OSError:
            return -1

    def records_since(self, cursor: int) -> list[Any]:
        """Decoded records after `cursor` (an undecodable line becomes None,
        which never parses as evidence). Unreadable log or an invalid cursor
        (the log shrank or was replaced) yields no records: fail closed."""
        try:
            st = os.stat(self.path)
            if not 0 <= cursor <= st.st_size:
                return []
            with open(self.path, "rb") as fh:
                fh.seek(cursor)
                raw = fh.read()
        except OSError:
            return []
        records: list[Any] = []
        for line in raw.split(b"\n"):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line.decode("utf-8")))
            except (UnicodeDecodeError, ValueError):
                records.append(None)
        return records


def judge_authz(e: dict[str, Any]) -> list[str]:
    f = []
    reader, denied_user, scoped_user = e.get("reader"), e.get("denied_user"), e.get("scoped_user")
    if e.get("reader_nodes_http") != 200 or not e.get("reader_nodes_items"):
        f.append(f"authorized SA {reader} did not get 200 with items for {METRICS_GV}/nodes: HTTP {e.get('reader_nodes_http')}")
    if e.get("reader_pods_http") != 200:
        f.append(f"authorized SA did not get 200 for {METRICS_GV}/pods: HTTP {e.get('reader_pods_http')}")
    denied = e.get("denied") or []
    if not denied:
        f.append("unauthorized SA was never probed")
    for d in denied:
        if d.get("http") != 403:
            f.append(f"unauthorized SA {denied_user} got HTTP {d.get('http')} (want 403) for {d.get('path')}")
        elif not d.get("forbidden_names_user"):
            f.append(f"403 for {d.get('path')} is not a Forbidden Status naming {denied_user}")
    scoped = e.get("scoped") or []
    if len(scoped) != 4 or not any(s.get("expect_allowed") for s in scoped) or all(s.get("expect_allowed") for s in scoped):
        f.append(f"identity-scoped probes did not all run: {len(scoped)} of 4")
    for sp in scoped:
        if sp.get("sar_allowed") is not sp.get("expect_allowed"):
            f.append(f"delegated SubjectAccessReview for {scoped_user} on {sp.get('path')} answered allowed={sp.get('sar_allowed')} (HTTP {sp.get('sar_http')}), want {sp.get('expect_allowed')}")
        if sp.get("expect_allowed"):
            if sp.get("http") != 200:
                f.append(f"identity-scoped SA {scoped_user} got HTTP {sp.get('http')} (want 200) for {sp.get('path')}")
            if sp.get("http") == 200 and not sp.get("ms_pod_served"):
                f.append(f"identity-scoped 200 for {sp.get('path')} did not carry the live metrics-server pod")
            if sp.get("http") == 200 and not sp.get("all_items_in_namespace"):
                f.append(f"identity-scoped 200 for {sp.get('path')} leaked pod metrics outside namespace {MS_NS}: {sp.get('foreign_namespaces')}")
        elif sp.get("http") != 403:
            f.append(f"identity-scoped SA {scoped_user} got HTTP {sp.get('http')} (want 403: authorized for {MS_NS} pods only) for {sp.get('path')}")
        elif not sp.get("forbidden_names_user"):
            f.append(f"403 for {sp.get('path')} is not a Forbidden Status naming the forwarded identity {scoped_user}")
    fwd = e.get("identity_forwarding") or {}
    if fwd.get("state") == "failed":
        f.append(f"identity forwarding evidence failed: {fwd.get('reason')} {fwd.get('mismatched_users')!r} (want {scoped_user})")
    if e.get("anonymous_http") not in (401, 403):
        f.append(f"anonymous request to {METRICS_GV}/nodes got HTTP {e.get('anonymous_http')} (want 401/403)")
    return f


def request_token(ctx: Ctx, sa: str) -> str:
    body = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": TOKEN_TTL_S}}
    st, doc = ctx.api.request("POST", f"/api/v1/namespaces/{gate_ns(ctx.opts.run_id)}/serviceaccounts/{sa}/token", body)
    token = ((doc or {}).get("status") or {}).get("token") if isinstance(doc, dict) else None
    check(st in (200, 201) and isinstance(token, str) and bool(token), f"TokenRequest for {sa} failed (HTTP {st})")
    register_sensitive(token)
    return token  # type: ignore[return-value]


def forbidden_names_user(doc: Any, user: str) -> bool:
    return isinstance(doc, dict) and doc.get("kind") == "Status" and doc.get("reason") == "Forbidden" and f'"{user}"' in str(doc.get("message") or "")


def subject_access(ctx: Ctx, user: str, resource: str, namespace: str) -> tuple[int, bool | None]:
    """The delegated-authorization question metrics-server asks for the
    forwarded identity, asked of the API server directly."""
    body = {
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": {
            "user": user,
            "groups": sa_groups(ctx.opts.run_id),
            "resourceAttributes": {"group": "metrics.k8s.io", "version": "v1beta1", "resource": resource, "verb": "list", "namespace": namespace},
        },
    }
    st, doc = ctx.api.request("POST", SAR_PATH, body)
    allowed = ((doc or {}).get("status") or {}).get("allowed") if isinstance(doc, dict) else None
    return st, (allowed if st in (200, 201) and isinstance(allowed, bool) else None)


def check_authz(ctx: Ctx) -> dict[str, Any]:
    run_id = ctx.opts.run_id
    reader = ctx.api.with_token(request_token(ctx, READER_SA))
    denied_api = ctx.api.with_token(request_token(ctx, DENIED_SA))
    scoped_api = ctx.api.with_token(request_token(ctx, SCOPED_SA))
    scoped_user = sa_username(run_id, SCOPED_SA)
    e: dict[str, Any] = {"reader": sa_username(run_id, READER_SA), "denied_user": sa_username(run_id, DENIED_SA), "scoped_user": scoped_user}
    box: dict[str, Any] = {}

    def reader_ok() -> bool:
        box["nodes"] = reader.request("GET", f"{METRICS_GV}/nodes")
        return box["nodes"][0] == 200

    _, attempts, elapsed = poll(ctx, ctx.opts.authz_timeout, reader_ok)
    st, doc = box["nodes"]
    e.update({"reader_nodes_http": st, "reader_nodes_items": len((doc or {}).get("items") or []) if isinstance(doc, dict) else 0, "reader_attempts": attempts, "reader_elapsed_s": elapsed})
    e["reader_pods_http"] = reader.request("GET", f"{METRICS_GV}/pods")[0]
    e["denied"] = []
    for path in (f"{METRICS_GV}/nodes", f"{METRICS_GV}/pods", f"{METRICS_GV}/nodes", f"{METRICS_GV}/namespaces/{MS_NS}/pods"):
        st, doc = denied_api.request("GET", path)
        e["denied"].append({"path": path, "http": st, "forbidden_names_user": forbidden_names_user(doc, e["denied_user"])})
    _, live = live_ms_pods(ctx)
    e["scoped"] = []
    observer = ctx.forwarding_observer
    windows: list[dict[str, Any]] = []
    for path, resource, ns, expect in scoped_probes(run_id):
        sar_st, allowed = subject_access(ctx, scoped_user, resource, ns)
        cursor = observer.snapshot() if observer is not None else -1
        st, doc = scoped_api.request("GET", path)
        if observer is not None:
            raw = observer.records_since(cursor) if cursor >= 0 else []
            windows.append(judge_forwarding_window(raw, scoped_user, resource, ns, "list", expect))
        ns_ok, foreign_ns = all_items_in_namespace(doc, ns) if expect and st == 200 else (False, [])
        e["scoped"].append(
            {
                "path": path,
                "expect_allowed": expect,
                "sar_http": sar_st,
                "sar_allowed": allowed,
                "http": st,
                "ms_pod_served": st == 200 and bool(ms_pods_with_metrics(doc, live)),
                "all_items_in_namespace": st == 200 and ns_ok,
                "foreign_namespaces": foreign_ns,
                "forbidden_names_user": st == 403 and forbidden_names_user(doc, scoped_user),
            }
        )
    if observer is None:
        e["identity_forwarding"] = {
            "state": "unproven",
            "source": "none",
            "observed_count": 0,
            "matched": False,
            "mismatched_users": [],
            "reason": "no backend forwarding observer configured (the shipped server's --audit-log)",
            "windows": [],
        }
    else:
        e["identity_forwarding"] = evaluate_forwarding(windows, str(getattr(observer, "source", "hook")))
    e["anonymous_http"] = ctx.api.anonymous().request("GET", f"{METRICS_GV}/nodes")[0]
    return e


# --- check 4 ---------------------------------------------------------------


def judge_scale(e: dict[str, Any]) -> list[str]:
    f = []
    if e.get("scale_down_http") != 200:
        f.append(f"scaling metrics-server to 0 failed: HTTP {e.get('scale_down_http')}")
    if ((e.get("down") or {}).get("condition") or {}).get("status") != "False":
        f.append(f"APIService did not transition to Available=False with metrics-server at 0 replicas: {(e.get('down') or {}).get('condition')!r}")
    if e.get("down_nodes_http") != 503:
        f.append(f"GET {METRICS_GV}/nodes with metrics-server at 0 replicas returned HTTP {e.get('down_nodes_http')} (want 503: no local fallback)")
    if e.get("down_pods_http") != 503:
        f.append(f"GET {METRICS_GV}/pods with metrics-server at 0 replicas returned HTTP {e.get('down_pods_http')} (want 503: no local fallback)")
    if e.get("down_top_ok") is not False:
        f.append("`kubectl top nodes` still succeeded with metrics-server at 0 replicas")
    if e.get("scale_up_http") != 200:
        f.append(f"scaling metrics-server back to 1 failed: HTTP {e.get('scale_up_http')}")
    if not service_backed_available((e.get("up") or {}).get("condition")) or not (e.get("up") or {}).get("owned"):
        f.append(f"APIService did not return to Available=True after scaling back to 1: {(e.get('up') or {}).get('condition')!r}")
    if e.get("up_nodes_http") != 200 or e.get("up_pods_http") != 200:
        f.append(f"metrics endpoints did not recover after scaling back to 1: nodes HTTP {e.get('up_nodes_http')}, pods HTTP {e.get('up_pods_http')}")
    if e.get("up_top_ok") is not True:
        f.append("`kubectl top nodes` did not recover after scaling back to 1")
    return f


def scale_deployment(ctx: Ctx, owned: list[dict[str, Any]], replicas: int) -> int:
    """PUT /scale pinned to the UID AND resourceVersion of the Deployment
    whose ownership was just verified: a replacement Deployment (other UID)
    or one changed since (other resourceVersion) gets 409, and a 409 is only
    retried after re-reading and re-verifying ownership."""
    want_uid = owned_uid(owned, DEPLOY_PATH)
    st = 0
    for _ in range(WRITE_RETRIES):
        st, dep = ctx.api.request("GET", DEPLOY_PATH)
        check(st == 200 and owned_by(dep, want_uid, ctx.opts.run_id), "metrics-server Deployment is no longer the one this run created; refusing to scale it")
        rv = (dep.get("metadata") or {}).get("resourceVersion")
        check(bool(rv), "metrics-server Deployment has no resourceVersion; refusing an unpinned scale")
        body = {
            "apiVersion": "autoscaling/v1",
            "kind": "Scale",
            "metadata": {"name": MS_NAME, "namespace": MS_NS, "uid": want_uid, "resourceVersion": rv},
            "spec": {"replicas": replicas},
        }
        st, _ = ctx.api.request("PUT", SCALE_PATH, body)
        if st != 409:
            return st
    return st


def check_scale(ctx: Ctx, owned: list[dict[str, Any]]) -> dict[str, Any]:
    e: dict[str, Any] = {}
    e["scale_down_http"] = scale_deployment(ctx, owned, 0)
    e["down"] = check_available(ctx, owned, want="False")
    e["down_nodes_http"] = ctx.api.request("GET", f"{METRICS_GV}/nodes")[0]
    e["down_pods_http"] = ctx.api.request("GET", f"{METRICS_GV}/pods")[0]
    down_top = ctx.top(["nodes", "--no-headers"])
    e["down_top_ok"] = cmd_ok(down_top)
    e["down_top_cmd"] = cmd_record(down_top)
    e["scale_up_http"] = scale_deployment(ctx, owned, 1)
    e["up"] = check_available(ctx, owned, want="True")

    def endpoints_back() -> bool:
        e["up_nodes_http"] = ctx.api.request("GET", f"{METRICS_GV}/nodes")[0]
        e["up_pods_http"] = ctx.api.request("GET", f"{METRICS_GV}/pods")[0]
        return e["up_nodes_http"] == 200 and e["up_pods_http"] == 200

    poll(ctx, ctx.opts.metrics_timeout, endpoints_back)
    _, attempts, _ = poll(ctx, ctx.opts.metrics_timeout, lambda: cmd_ok(ctx.top(["nodes", "--no-headers"])))
    e["up_top_ok"] = cmd_ok(ctx.top(["nodes", "--no-headers"]))
    e["up_top_attempts"] = attempts
    return e


# --- check 5: ownership-scoped teardown -------------------------------------


def delete_owned(api: Any, rec: dict[str, Any], run_id: str) -> dict[str, Any]:
    """DELETE with `preconditions` = the UID AND resourceVersion observed in
    the same read that verified the run token; a 409 re-reads and
    re-verifies ownership before retrying, so an object that lost its token
    between the read and the DELETE is never deleted."""
    path = rec["path"]
    for attempt in range(1, WRITE_RETRIES + 1):
        st, cur = api.request("GET", path)
        if st == 404:
            return {"path": path, "action": "vanished" if attempt == 1 else "gone-after-conflict", "attempts": attempt}
        if st != 200:
            return {"path": path, "action": "unreadable", "http": st}
        if not owned_by(cur, rec["uid"], run_id):
            return {"path": path, "action": "skipped-not-ours", "attempts": attempt}
        rv = (cur.get("metadata") or {}).get("resourceVersion")
        if not rv:
            return {"path": path, "action": "delete-failed", "http": None, "reason": "no resourceVersion to pin the DELETE to"}
        body = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": rec["uid"], "resourceVersion": rv}, "propagationPolicy": "Background"}
        st, _ = api.request("DELETE", path, body)
        if st == 409:
            continue
        return {"path": path, "action": "deleted" if st in (200, 202) else "delete-failed", "http": st, "attempts": attempt}
    return {"path": path, "action": "delete-failed", "http": 409, "attempts": WRITE_RETRIES}


def restore_native(api: Any, rec: dict[str, Any], fields: dict[str, Any], run_id: str) -> dict[str, Any]:
    """PUT back only the taken-over fields onto the CURRENT object; a 409
    re-reads, re-verifies the run token + UID and retries."""
    path = rec["path"]
    for attempt in range(1, WRITE_RETRIES + 1):
        st, cur = api.request("GET", path)
        if st != 200 or not isinstance(cur, dict):
            return {"path": path, "action": "unreadable", "http": st}
        if not owned_by(cur, rec["uid"], run_id):
            return {"path": path, "action": "skipped-not-ours", "attempts": attempt}
        st, _ = api.request("PUT", path, restore_body(fields, cur))
        if st == 409:
            continue
        return {"path": path, "action": "restored-native" if st == 200 else "restore-failed", "http": st, "attempts": attempt}
    return {"path": path, "action": "restore-failed", "http": 409, "attempts": WRITE_RETRIES}


def _extract_namespaced_listable(resources: Any, group: str, gv_path: str) -> tuple[list[tuple[str, str, str]], list[str]]:
    if not isinstance(resources, list):
        return [], [f"discovery {gv_path} has non-list resources"]
    cols: list[tuple[str, str, str]] = []
    errs: list[str] = []
    for r in resources:
        if not isinstance(r, dict):
            errs.append(f"discovery {gv_path} contains non-object resource entry")
            continue
        name = r.get("name")
        namespaced = r.get("namespaced")
        verbs = r.get("verbs")
        if not isinstance(name, str) or not name or not isinstance(namespaced, bool) or not isinstance(verbs, list):
            errs.append(f"discovery {gv_path} has malformed resource entry {name!r}")
            continue
        if "/" in name or not namespaced or "list" not in verbs:
            continue
        cols.append((group, name, f"{gv_path}/namespaces/{{ns}}/{name}"))
    return cols, errs


def group_versions(g: dict[str, Any], errs: list[str]) -> list[str]:
    """EVERY served `groupVersion` of one `/apis` group entry (the preferred
    one first, then the rest in served order, deduplicated): a resource
    served only in a non-preferred version is still discovered. Malformed
    entries are recorded in `errs` (fail closed)."""
    gname = g["name"]
    out: list[str] = []
    pref = g.get("preferredVersion")
    if pref is not None:
        pgv = pref.get("groupVersion") if isinstance(pref, dict) else None
        if isinstance(pgv, str) and pgv.startswith(gname + "/"):
            out.append(pgv)
        else:
            errs.append(f"discovery /apis group {gname} has a malformed preferredVersion")
    versions = g.get("versions")
    if not isinstance(versions, list) or not versions:
        errs.append(f"discovery /apis group {gname} has no versions")
        return out
    for v in versions:
        gv = v.get("groupVersion") if isinstance(v, dict) else None
        if not (isinstance(gv, str) and gv.startswith(gname + "/") and len(gv) > len(gname) + 1):
            errs.append(f"discovery /apis group {gname} has malformed version {gv!r}")
        elif gv not in out:
            out.append(gv)
    return out


def discover_namespaced_collections(api: Any) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Discover every namespaced, listable API resource across core `/api`
    (every version) and EVERY served version of every API group in `/apis`
    (not just `preferredVersion`). A resource served in several versions is
    listed once (by `(group, resource)`, preferred version first). Any
    unreadable or malformed discovery response records an error so callers
    fail closed."""
    cols: list[tuple[str, str, str]] = []
    errs: list[str] = []
    seen: set[tuple[str, str]] = set()

    def add_cols(found: list[tuple[str, str, str]]) -> None:
        for item in found:
            if (item[0], item[1]) not in seen:
                seen.add((item[0], item[1]))
                cols.append(item)

    st, core = api.request("GET", "/api")
    versions = (core or {}).get("versions") if st == 200 and isinstance(core, dict) else None
    if not isinstance(versions, list) or "v1" not in versions:
        errs.append(f"discovery /api failed or lacks v1 (HTTP {st})")
    else:
        core_count = 0
        for ver in versions:
            if not isinstance(ver, str) or not ver:
                errs.append(f"discovery /api has malformed version {ver!r}")
                continue
            gv_path = f"/api/{ver}"
            vst, vdoc = api.request("GET", gv_path)
            if vst != 200 or not isinstance(vdoc, dict):
                errs.append(f"discovery {gv_path} failed (HTTP {vst})")
                continue
            found, rerrs = _extract_namespaced_listable(vdoc.get("resources"), "", gv_path)
            errs.extend(rerrs)
            core_count += len(found)
            add_cols(found)
        if core_count == 0:
            errs.append("discovery /api/v1 returned no namespaced listable resources")

    st, groups_doc = api.request("GET", "/apis")
    groups = (groups_doc or {}).get("groups") if st == 200 and isinstance(groups_doc, dict) else None
    if not isinstance(groups, list):
        errs.append(f"discovery /apis failed (HTTP {st})")
    else:
        for g in groups:
            if not isinstance(g, dict) or not isinstance(g.get("name"), str) or not g["name"]:
                errs.append("discovery /apis has malformed group entry")
                continue
            gname = g["name"]
            for gv in group_versions(g, errs):
                gv_path = f"/apis/{gv}"
                gst, gdoc = api.request("GET", gv_path)
                if gst != 200 or not isinstance(gdoc, dict):
                    errs.append(f"discovery {gv_path} failed (HTTP {gst})")
                    continue
                found, rerrs = _extract_namespaced_listable(gdoc.get("resources"), gname, gv_path)
                errs.extend(rerrs)
                add_cols(found)
    return cols, errs


def foreign_children(api: Any, ns: str, run_id: str) -> list[str]:
    """Objects inside the gate namespace that are not this run's (besides the
    core v1 objects controllers put in every namespace), discovered dynamically
    across ALL namespaced listable API resources; incomplete discovery or any
    unreadable/truncated collection fails closed."""
    cols, disc_errs = discover_namespaced_collections(api)
    found = list(disc_errs)
    for group, plural, tmpl in cols:
        base_url = tmpl.format(ns=ns)
        label = f"{group}/{plural}" if group else plural
        cont: str | None = None
        for page in range(DISCOVERY_MAX_PAGES):
            url = base_url if cont is None else f"{base_url}?continue={urllib.parse.quote(cont, safe='')}"
            st, doc = api.request("GET", url)
            items = (doc or {}).get("items") if st == 200 and isinstance(doc, dict) else None
            if not isinstance(items, list):
                found.append(f"{label}: unreadable (HTTP {st})")
                break
            for item in items:
                name = ((item or {}).get("metadata") or {}).get("name") if isinstance(item, dict) else None
                if group == "" and (plural, name) in NS_CONTROLLER_OBJECTS:
                    continue
                if token_of(item) == (run_id, run_id):
                    continue
                found.append(f"{label}/{name}")
            nxt = ((doc or {}).get("metadata") or {}).get("continue") if isinstance(doc, dict) else None
            if not nxt:
                break
            if not isinstance(nxt, str) or page + 1 >= DISCOVERY_MAX_PAGES:
                found.append(f"{label}: truncated list (continue token remained)")
                break
            cont = nxt
    return found


def apiservice_still_targets_backend(api: Any) -> tuple[bool, str]:
    """Read back the live `v1beta1.metrics.k8s.io` APIService. Returns
    `(True, reason)` if it still references `kube-system/metrics-server` or
    cannot be read (fail closed), and `(False, reason)` only when confirmed
    absent or pointing elsewhere / local."""
    st, doc = api.request("GET", APISERVICE_PATH)
    if st == 404:
        return False, "absent"
    if st != 200 or not isinstance(doc, dict):
        return True, f"unreadable (HTTP {st})"
    svc = (doc.get("spec") or {}).get("service")
    if isinstance(svc, dict) and svc.get("namespace") == MS_NS and svc.get("name") == MS_NAME:
        return True, f"still references {MS_NS}/{MS_NAME}"
    return False, "released"


def delete_gate_namespace(api: Any, rec: dict[str, Any], run_id: str, foreign: list[str] | None, exclusive: bool) -> dict[str, Any]:
    """Ownership semantics of the per-run gate namespace.

    A namespace DELETE cascades to EVERYTHING in it, and Kubernetes offers no
    "delete only if empty" precondition (creating a child does not bump the
    namespace's resourceVersion), so no listing can rule out a foreign object
    created between the final scan and the DELETE. Therefore:

    * shared cluster (`exclusive=False`, `--kubeconfig`): the namespace is
      NEVER cascade-deleted. Teardown deletes only this run's individually
      UID+resourceVersion-pinned objects (its probe ServiceAccounts, bindings,
      stock objects); the namespace itself is kept (`kept-shared-namespace`,
      no DELETE sent) and the run does not count for the gate.
    * exclusive run-owned isolation (`exclusive=True`, `--node-local`: the
      cluster was booted by this run from a private data dir and its only
      client credential is this run's private admin kubeconfig, so the only
      other writers are the server's own controllers): the namespace is
      deleted with UID+resourceVersion preconditions only after a complete,
      every-version discovery scan finds nothing but this run's objects and
      the controller-created `NS_CONTROLLER_OBJECTS`; otherwise preserved."""
    if not exclusive:
        return {"path": rec["path"], "action": "kept-shared-namespace"}
    ns = gate_ns(run_id)
    ns_path = f"/api/v1/namespaces/{ns}"
    alien = [p for p in foreign or [] if p.startswith(ns_path + "/") or f"/namespaces/{ns}/" in p] + foreign_children(api, ns, run_id)
    return {"path": rec["path"], "action": "preserved-namespace", "foreign": alien} if alien else delete_owned(api, rec, run_id)


TEARDOWN_ERRORS = {
    "vanished": "{path} vanished before teardown (not deleted by this run)",
    "gone-after-conflict": "{path} was deleted by someone else during teardown",
    "unreadable": "cannot read {path} for teardown (HTTP {http}); left in place",
    "skipped-not-ours": "{path} no longer carries this run's UID/token; NOT touched",
    "delete-failed": "DELETE {path} failed (HTTP {http})",
    "delete-incomplete": "DELETE {path} (HTTP {http}) did not complete before teardown deadline ({reason}); backend preserved",
    "restore-failed": "restoring native {path} failed (HTTP {http})",
    "preserved-namespace": "gate namespace {path} preserved (NOT cascade-deleted): it holds objects that are not this run's: {foreign}",
    "kept-backend": "{path} kept: the APIService still routes to this run's backend and could not be released",
    "unresolved-create": "uncertain create {path} was never observed as committed before teardown deadline (last read-back: {last_outcome})",
    "unresolved-takeover": "uncertain native takeover {path} was never observed as committed before teardown deadline (last read-back: {last_outcome})",
}
#: Teardown outcomes that leave nothing of this run behind for that record.
HANDLED = frozenset({"deleted", "restored-native"})


def kept_shared_namespaces(td: Any) -> list[str]:
    """Gate namespaces a shared-cluster teardown kept by policy (only the
    per-run gate namespace path can be kept this way)."""
    acts = td.get("actions") or [] if isinstance(td, dict) else []
    return [
        str(a.get("path"))
        for a in acts
        if isinstance(a, dict) and a.get("action") == "kept-shared-namespace" and str(a.get("path") or "").startswith(f"/api/v1/namespaces/{GATE_NS_PREFIX}")
    ]


def _record_teardown_error(td: dict[str, Any], path: str, act: dict[str, Any]) -> None:
    a = act.get("action")
    if a in TEARDOWN_ERRORS:
        td["errors"].append(
            TEARDOWN_ERRORS[a].format(
                path=path,
                http=act.get("http"),
                foreign=act.get("foreign"),
                reason=act.get("route_reason") or act.get("reason") or "",
                last_outcome=act.get("last_outcome") or "",
            )
        )


def teardown(ctx: Ctx, owned: list[dict[str, Any]], foreign: list[str] | None = None) -> dict[str, Any]:
    """Undo exactly what this run did, newest first: DELETE (UID +
    resourceVersion preconditions) what it created, restore the taken-over
    fields of what it took over, keep uncertain/pending writes under active
    reconciliation through the teardown deadline, always read back the live
    APIService before deleting the metrics-server Service/Deployment backend,
    and apply full discovery-based foreign-resource preservation to any gate
    namespace (normal or adopted). Then verify."""
    api, run_id = ctx.api, ctx.opts.run_id
    exclusive = ctx.exclusive_cluster is True
    ns_path = f"/api/v1/namespaces/{gate_ns(run_id)}"
    td: dict[str, Any] = {"actions": [], "errors": [], "leftovers": [], "exclusive_cluster": exclusive}
    deleted: list[str] = []
    uncertain: list[tuple[dict[str, Any], dict[str, Any]]] = []
    restored = None
    keep_backend = False

    def reconcile_apiservice_pending(rec: dict[str, Any]) -> dict[str, Any]:
        """Keep an uncertain APIService write under reconciliation through the
        teardown deadline before deciding whether the backend can be touched."""
        path = rec["path"]
        is_create = rec["mode"] == "pending-create"
        state: dict[str, Any] = {"last_outcome": "absent" if is_create else "untouched", "act": None}

        def step() -> bool:
            outcome = reconcile_create(api, rec, run_id) if is_create else reconcile_takeover(api, rec, run_id)
            state["last_outcome"] = outcome
            if outcome == "ours":
                act = delete_owned(api, rec, run_id) if is_create else restore_native(api, rec, ctx.private.get("took_over_fields") or {}, run_id)
                act["reconciled"] = True
                state["act"] = act
                return True
            if outcome == "foreign":
                state["act"] = {"path": path, "action": "skipped-not-ours"}
                return True
            return False

        if not step():
            poll(ctx, ctx.opts.teardown_timeout, step)
        if state["act"] is not None:
            return state["act"]
        return {"path": path, "action": "unresolved-create" if is_create else "unresolved-takeover", "last_outcome": state["last_outcome"]}

    for rec in reversed(owned):
        path = rec["path"]
        if not keep_backend and path in (DEPLOY_PATH, SERVICE_PATH):
            still_targets, why = apiservice_still_targets_backend(api)
            if still_targets:
                keep_backend = True
                act = {"path": path, "action": "kept-backend", "route_reason": why}
                td["actions"].append(act)
                _record_teardown_error(td, path, act)
                continue
        if keep_backend:
            act: dict[str, Any] = {"path": path, "action": "kept-backend"}
        elif rec["mode"] == "pending-create":
            if rec["kind"] == "APIService":
                act = reconcile_apiservice_pending(rec)
            else:
                outcome = reconcile_create(api, rec, run_id)
                if outcome == "ours":
                    act = delete_gate_namespace(api, rec, run_id, foreign, exclusive) if path == ns_path else delete_owned(api, rec, run_id)
                    act["reconciled"] = True
                elif outcome == "foreign":
                    act = {"path": path, "action": "skipped-not-ours"}
                else:
                    act = {"path": path, "action": "pending-reconcile", "last_outcome": outcome}
                    uncertain.append((rec, act))
        elif rec["mode"] == "pending-takeover":
            act = reconcile_apiservice_pending(rec)
        elif rec["mode"] == "took-over":
            act = restore_native(api, rec, ctx.private.get("took_over_fields") or {}, run_id)
        elif path == ns_path:
            act = delete_gate_namespace(api, rec, run_id, foreign, exclusive)
        else:
            act = delete_owned(api, rec, run_id)
        td["actions"].append(act)
        a = act["action"]
        if a == "deleted":
            deleted.append(path)
        elif a == "restored-native":
            restored = rec
        if rec["kind"] == "APIService":
            still_targets, why = apiservice_still_targets_backend(api)
            if a == "deleted" and still_targets:
                poll(ctx, ctx.opts.teardown_timeout, lambda: not apiservice_still_targets_backend(api)[0])
                still_targets, why = apiservice_still_targets_backend(api)
                if still_targets:
                    act["action"] = "delete-incomplete"
                    act["route_reason"] = why
                    a = "delete-incomplete"
            if still_targets:
                keep_backend = True
                act["route_still_active"] = True
            elif a in ("restore-failed", "delete-failed", "unreadable", "unresolved-create", "unresolved-takeover"):
                keep_backend = True
        _record_teardown_error(td, path, act)

    def all_gone() -> bool:
        nonlocal keep_backend
        still_uncertain: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for rec, act in uncertain:
            path = rec["path"]
            outcome = reconcile_create(api, rec, run_id)
            if outcome == "ours":
                if path in (DEPLOY_PATH, SERVICE_PATH) and (keep_backend or apiservice_still_targets_backend(api)[0]):
                    keep_backend = True
                    new_act: dict[str, Any] = {"path": path, "action": "kept-backend", "reconciled": True}
                elif path == ns_path:
                    new_act = delete_gate_namespace(api, rec, run_id, foreign, exclusive)
                    new_act["reconciled"] = True
                else:
                    new_act = delete_owned(api, rec, run_id)
                    new_act["reconciled"] = True
                act.clear()
                act.update(new_act)
                if act["action"] == "deleted":
                    deleted.append(path)
                _record_teardown_error(td, path, act)
            elif outcome == "foreign":
                act.clear()
                act.update({"path": path, "action": "skipped-not-ours"})
                _record_teardown_error(td, path, act)
            else:
                act["last_outcome"] = outcome
                still_uncertain.append((rec, act))
        uncertain[:] = still_uncertain
        remaining = [p for p in deleted if api.request("GET", p)[0] != 404]
        st, pods = api.request("GET", MS_PODS_PATH)
        left_pods = (pods or {}).get("items") if st == 200 and isinstance(pods, dict) else None
        td["leftovers"] = remaining + ([] if left_pods == [] else [f"k8s-app=metrics-server pods: {len(left_pods) if left_pods is not None else f'HTTP {st}'}"])
        return not uncertain and not td["leftovers"]

    _, _, td["verify_elapsed_s"] = poll(ctx, ctx.opts.teardown_timeout, all_gone)
    for rec, act in uncertain:
        path = rec["path"]
        last_outcome = act.get("last_outcome") or "absent"
        act.clear()
        act.update({"path": path, "action": "unresolved-create", "last_outcome": last_outcome})
        _record_teardown_error(td, path, act)
    if restored is not None:
        fields = ctx.private.get("took_over_fields") or {}
        box: dict[str, Any] = {}

        ready_nodes = list(ctx.private.get("ready_nodes") or [])

        def native_back() -> bool:
            st, doc = api.request("GET", APISERVICE_PATH)
            nodes = native_metrics_proof(*api.request("GET", f"{METRICS_GV}/nodes"), "NodeMetricsList", ready_nodes)
            pods = native_metrics_proof(*api.request("GET", f"{METRICS_GV}/pods"), "PodMetricsList", ready_nodes)
            exact = restored_exactly(doc, fields) if st == 200 else {}
            box.update(
                {
                    "apiservice_http": st,
                    "is_native": st == 200 and is_native_apiservice(doc),
                    **exact,
                    "condition": apiservice_available(doc) if st == 200 else None,
                    "nodes_http": nodes["http"],
                    "pods_http": pods["http"],
                    "nodes_proof": nodes,
                    "pods_proof": pods,
                }
            )
            return (
                bool(exact)
                and all(exact.values())
                and box["is_native"]
                and (box["condition"] or {}).get("status") == "True"
                and nodes["valid"] is True
                and pods["valid"] is True
            )

        box["ok"] = bool(poll(ctx, ctx.opts.teardown_timeout, native_back)[0])
        td["native_resumed"] = box
    else:
        td["route_removed"] = {"apiservice_http": api.request("GET", APISERVICE_PATH)[0], "group_http": api.request("GET", METRICS_GV)[0]}
    td["owned_count"] = len(owned)
    return td


def judge_teardown(td: Any, owned: list[dict[str, Any]]) -> list[str]:
    if not isinstance(td, dict):
        return ["teardown did not run"]
    f = list(td.get("errors") or [])
    if td.get("leftovers"):
        f.append(f"left behind after teardown: {td['leftovers']}")
    handled = {a.get("path") for a in td.get("actions") or [] if a.get("action") in HANDLED}
    # The shared-cluster gate namespace is kept by policy (never cascade-
    # deleted); that is not a functional failure, but it never counts for the
    # gate (`kept_shared_namespaces`).
    handled |= set(kept_shared_namespaces(td))
    unhandled = [r["path"] for r in owned if r["path"] not in handled]
    if unhandled:
        f.append(f"owned objects not torn down: {unhandled}")
    if any(r.get("mode") in ("took-over", "pending-takeover") for r in owned):
        nr = td.get("native_resumed") or {}
        if not nr.get("ok"):
            f.append(f"native metrics endpoint did not resume after restoring its APIService: {nr}")
    elif owned:
        rr = td.get("route_removed") or {}
        if rr.get("apiservice_http") != 404 or rr.get("group_http") != 404:
            f.append(f"aggregated route not removed after teardown: {rr}")
    return f


# --- orchestration ------------------------------------------------------------

CHECKS = ("available", "top", "authz", "scale")


def run_gate(ctx: Ctx, ev: dict[str, Any]) -> None:
    """Records evidence into `ev`; raises GateError on the first failing step.
    Teardown always runs once anything was claimed."""
    api, opts = ctx.api, ctx.opts
    ev["identity"] = verify_server_identity(api.request("GET", "/version")[1], opts.allow_control)
    ev["ready_nodes"] = ready_node_names(*api.request("GET", "/api/v1/nodes"))
    check(bool(ev["ready_nodes"]), "no Ready node")
    ctx.private["ready_nodes"] = list(ev["ready_nodes"])
    st, cm = api.request("GET", AUTH_CM_PATH)
    ev["auth_configmap"] = validate_auth_configmap(st, cm, opts.clock.wall())
    plan = build_plan(opts.image, opts.run_id, opts.kubelet_insecure_tls)
    pre = preflight(ctx, plan, ev)
    owned: list[dict[str, Any]] = []
    foreign: list[str] = []
    ev["owned"] = owned
    ev["foreign_observed"] = foreign
    ev["checks"] = {}
    try:
        claim(ctx, plan, pre, owned, foreign)
        steps: list[tuple[str, Callable[[], dict[str, Any]], Callable[[dict[str, Any]], list[str]]]] = [
            ("available", lambda: check_available(ctx, owned), judge_available),
            ("top", lambda: check_top(ctx, ev["ready_nodes"]), lambda e: judge_top(e, ev["ready_nodes"])),
            ("authz", lambda: check_authz(ctx), judge_authz),
            ("scale", lambda: check_scale(ctx, owned), judge_scale),
        ]
        for name, collect, judge in steps:
            log(f"check {name}")
            ev["checks"][name] = collect()
            failures = judge(ev["checks"][name])
            check(not failures, f"check {name} failed: {failures}")
    finally:
        with SIGNALS.deferred():
            if owned:
                log("ownership-scoped teardown")
                ev["teardown"] = teardown(ctx, owned, foreign)
            else:
                ev["teardown"] = {"actions": [], "errors": [], "leftovers": [], "owned_count": 0}


def native_criterion(ev: dict[str, Any]) -> str:
    pre = ev.get("preflight") or {}
    if pre.get("apiservice") != "native":
        return "not-exercised"
    scale = (ev.get("checks") or {}).get("scale") or {}
    nr = (ev.get("teardown") or {}).get("native_resumed") or {}
    # `valid` implies HTTP 200 AND a well-formed metrics body (never `{}`);
    # `native_resumed.ok` requires the same of both post-restore probes.
    ok = (
        (pre.get("native_nodes_before") or {}).get("valid") is True
        and (pre.get("native_pods_before") or {}).get("valid") is True
        and scale.get("down_nodes_http") == 503
        and scale.get("down_pods_http") == 503
        and bool(nr.get("ok"))
    )
    return "proven" if ok else "failed"


def forwarding_criterion(ev: dict[str, Any]) -> str:
    """Front-proxy identity forwarding is `proven` ONLY when check 3 passed AND
    backend-originated delegated SAR evidence matched the forwarded
    `metrics-scoped` identity with zero mismatched forwarded users."""
    authz = (ev.get("checks") or {}).get("authz")
    if authz is None:
        return "not-run"
    if judge_authz(authz):
        return "failed"
    fwd = authz.get("identity_forwarding") or {}
    if fwd.get("state") == "proven" and fwd.get("matched") is True and not fwd.get("mismatched_users"):
        return "proven"
    if fwd.get("state") == "failed":
        return "failed"
    return "unproven"


def evaluate(ev: dict[str, Any], require_native_yield: bool = False) -> list[str]:
    """Pure: every failure the recorded evidence implies (re-judged here, so
    a PASS can never come from a step that was skipped)."""
    f: list[str] = []
    if ev.get("error"):
        f.append(str(ev["error"]))
    checks = ev.get("checks") or {}
    ready = ev.get("ready_nodes") or []
    judges = {"available": judge_available, "top": lambda e: judge_top(e, ready), "authz": judge_authz, "scale": judge_scale}
    for name in CHECKS:
        if name not in checks:
            f.append(f"check {name} did not run")
        else:
            f.extend(judges[name](checks[name]))
    f.extend(judge_teardown(ev.get("teardown"), ev.get("owned") or []))
    if not (ev.get("auth_configmap") or {}).get("ca_bundles"):
        f.append("extension-apiserver-authentication was not validated")
    if (ev.get("identity") or {}).get("identity") not in ("rustkube", "control"):
        f.append("server identity was not verified")
    nc = native_criterion(ev)
    if nc == "failed" or (require_native_yield and nc != "proven"):
        f.append(f"native endpoint yield/resume: {nc}")
    return list(dict.fromkeys(f))


def exit_criteria(ev: dict[str, Any]) -> dict[str, str]:
    checks = ev.get("checks") or {}
    ready = ev.get("ready_nodes") or []

    def state(ok: bool, ran: bool) -> str:
        return "proven" if ran and ok else ("failed" if ran else "not-run")

    avail = checks.get("available")
    top, scale = checks.get("top"), checks.get("scale")
    return {
        "APIService Available=True": state(avail is not None and not judge_available(avail), avail is not None),
        "kubectl top nodes/pods served via the aggregated path": state(
            top is not None and scale is not None and not judge_top(top, ready) and not judge_scale(scale), top is not None
        ),
        "front-proxy identity forwarding": forwarding_criterion(ev),
        "native endpoint yields and resumes cleanly": native_criterion(ev),
    }


PUBLIC_EVIDENCE_KEYS = ("identity", "ready_nodes", "auth_configmap", "preflight", "checks", "teardown", "error", "foreign_observed")
PUBLIC_PREFLIGHT_KEYS = (
    "present",
    "unreadable",
    "apiservice",
    "prereq_rbac",
    "native_nodes_status_before",
    "native_pods_status_before",
    "native_nodes_before",
    "native_pods_before",
    "native_summary",
)
PUBLIC_OWNED_KEYS = ("kind", "path", "uid", "mode")


def public_evidence(ev: dict[str, Any]) -> dict[str, Any]:
    """Explicit allowlist of what the report may carry: harness-generated
    evidence only, never raw objects read from the cluster (the native
    APIService snapshot, foreign metadata, ...)."""
    out: dict[str, Any] = {k: ev[k] for k in PUBLIC_EVIDENCE_KEYS if k in ev}
    if isinstance(ev.get("preflight"), dict):
        out["preflight"] = {k: ev["preflight"][k] for k in PUBLIC_PREFLIGHT_KEYS if k in ev["preflight"]}
    return json.loads(json.dumps(out, default=str))


def gate_ineligible_reasons(ev: dict[str, Any], meta: dict[str, Any]) -> list[str]:
    """Every reason this run cannot count for the gate (empty = it counts)."""
    reasons = []
    ident = ev.get("identity") or {}
    if not ident.get("counts_for_gate"):
        reasons.append(f"server identity {ident.get('identity') or 'unverified'!s} does not count (RustKube without --allow-control required)")
    if meta.get("allow_control"):
        reasons.append("--allow-control baseline run")
    nc = native_criterion(ev)
    if nc != "proven":
        reasons.append(f"native endpoint yields and resumes cleanly: {nc} (must be proven)")
    fc = forwarding_criterion(ev)
    if fc != "proven":
        reasons.append(f"front-proxy identity forwarding: {fc} (backend-originated delegated SAR evidence required)")
    if judge_teardown(ev.get("teardown"), ev.get("owned") or []):
        reasons.append("teardown is unclean")
    kept = kept_shared_namespaces(ev.get("teardown"))
    if kept:
        reasons.append(f"shared cluster: gate namespace kept, never cascade-deleted without exclusive run-owned isolation (delete by hand): {kept}")
    ms = meta.get("metrics_server") or {}
    if ms.get("image_overridden"):
        reasons.append(f"--image overrides the pinned image (ran {ms.get('version')} {ms.get('image')}, pinned {ms.get('pinned_version')})")
    if meta.get("interrupted"):
        reasons.append(f"run cancelled by {meta['interrupted']}")
    return reasons


def finalize_report(ev: dict[str, Any], meta: dict[str, Any], require_native_yield: bool = False) -> dict[str, Any]:
    """`counts_for_gate` is derived FROM the verdict, never beside it: it is
    True only when the verdict is PASS, there are zero failures (gate checks,
    cluster teardown, AND host teardown: process group, runtime/cgroup/work
    dirs), and no other ineligibility reason applies. Every failure is also
    recorded as an ineligibility reason."""
    host_failures = list(meta.get("host_failures") or [])
    failures = list(dict.fromkeys(evaluate(ev, require_native_yield) + host_failures))
    if meta.get("interrupted"):
        failures.append(f"run cancelled by {meta['interrupted']}")
    failures = list(dict.fromkeys(failures))
    ident = ev.get("identity") or {}
    reasons = gate_ineligible_reasons(ev, meta)
    if host_failures:
        reasons.append(f"host teardown is unclean ({len(host_failures)} failure(s))")
    reasons.extend(f"failure: {f}" for f in failures)
    reasons = list(dict.fromkeys(reasons))
    verdict = "PASS" if not failures else "FAIL"
    report = {
        "gate": GATE,
        "verdict": verdict,
        "counts_for_gate": verdict == "PASS" and not failures and not host_failures and not reasons,
        "gate_ineligible_reasons": reasons,
        **{k: v for k, v in meta.items() if k != "host_failures"},
        "server": ident.get("serverVersion"),
        "exit_criteria": exit_criteria(ev),
        "evidence": public_evidence(ev),
        "owned": [{k: r.get(k) for k in PUBLIC_OWNED_KEYS} for r in ev.get("owned") or []],
        "failures": list(dict.fromkeys(failures)),
    }
    return redact_obj(json.loads(json.dumps(report, default=str)))


# ---------------------------------------------------------------------------
# --node-local: the shipped release server on this host
# ---------------------------------------------------------------------------


def load_coredns_gate() -> Any:
    spec = importlib.util.spec_from_file_location("rk_coredns_stock_gate", COREDNS_GATE)
    check(spec is not None and spec.loader is not None, f"cannot load {COREDNS_GATE}")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def metrics_api_flag(no_metrics_api: bool) -> str:
    """The server flag choosing its built-in `metrics.k8s.io/v1beta1`. The
    server's default is ON (`--no-metrics-api` turns it off); the harness
    always passes one explicitly anyway: `--enable-metrics-api` by default (a native
    `v1beta1.metrics.k8s.io` exists, so "native endpoint yields and resumes
    cleanly" is exercised and the run can count for the gate), or
    `--no-metrics-api` under the harness's `--no-metrics-api` (no native
    APIService; the criterion is `not-exercised` and the run never counts)."""
    return "--no-metrics-api" if no_metrics_api else "--enable-metrics-api"


#: Stock, unmodified metrics-server `components.yaml` registers its
#: `APIService` with `spec.insecureSkipTLSVerify: true`. The shipped server
#: refuses to dial such an APIService (it would send the front-proxy client
#: certificate over unverified TLS) unless the operator opts in with this
#: flag; its default stays `false` (`rustkube-server-single` `cli.rs`). The
#: node-local cluster this harness launches is that operator.
INSECURE_APISERVICE_TLS_FLAG = "--allow-insecure-apiservice-tls"


def required_server_flags(no_metrics_api: bool) -> list[str]:
    """Flags `rustkube server --help` must offer before the node-local
    cluster is launched (refuse early instead of a confusing late failure)."""
    return [metrics_api_flag(no_metrics_api), INSECURE_APISERVICE_TLS_FLAG]


def server_argv(bin_dir: pathlib.Path, run: dict[str, Any], no_metrics_api: bool) -> list[str]:
    argv = [
        str(bin_dir / "rustkube"), "server", "--single-node", "--spawn-runtime",
        "--data-dir", str(run["data_dir"]),
        "--bind-addr", f"0.0.0.0:{run['api_port']}",
        "--advertise-host", "127.0.0.1",
        "--metrics-bind-addr", f"127.0.0.1:{run['metrics_port']}",
        "--node-name", NODE_NAME,
        "--node-ip", run["node_ip"],
        "--pod-cidr", DEFAULT_POD_CIDR,
        "--cluster-dns", run["cluster_dns"],
        "--cluster-domain", run["cluster_domain"],
        "--runtime-socket", str(run["rt_dir"] / "rt.sock"),
        "--runtime-bin-dir", str(bin_dir),
        "--rt-cgroup-parent", str(run["cg_parent"]),
        "--cni-conf-dir", str(run["cni_conf_dir"]),
        "--cni-bin-dir", str(run["cni_bin_dir"]),
        "--wal-fdatasync",
        "--allow-volatile-wal",
        # The gate's stop must leave no runtime, pod or mount behind.
        "--stop-runtime-on-exit",
    ]
    if run.get("audit_log"):
        argv.extend(["--audit-log", str(run["audit_log"])])
    argv.append(INSECURE_APISERVICE_TLS_FLAG)
    argv.append(metrics_api_flag(no_metrics_api))
    return argv


def server_supports_flag(help_text: str, flag: str) -> bool:
    """Whether `--help` lists `flag` as an option: `--flag`, `--flag <V>`,
    `--flag=V`, `--flag, ...` or an optional value `--flag[=BOOL]` (the
    shipped `--allow-insecure-apiservice-tls[=BOOL]`), never a longer flag
    that merely starts with it."""
    return re.search(rf"(^|\s){re.escape(flag)}(\s|=|,|\[|$)", help_text, re.M) is not None


_MOUNT_FIELD_RE = re.compile(rb"(?:[^\\]|\\[0-7]{3})+")
_MOUNT_ESCAPE_RE = re.compile(rb"\\([0-7]{3})")


def parse_mount_points(raw: bytes, fmt: str = "mountinfo") -> list[bytes]:
    """Mount points of a raw `/proc/self/mountinfo` (or `mounts`) table, as
    bytes: LF-delimited records, single-ASCII-space-delimited fields, only
    `\\ooo` octal escapes. Anything else is malformed and raises (fail
    closed): no text decoding, no whitespace folding."""
    check(isinstance(raw, bytes) and raw != b"", "mount table is empty")
    check(raw.endswith(b"\n"), "mount table is not LF-terminated")
    points = []
    for n, line in enumerate(raw[:-1].split(b"\n"), 1):
        fields = line.split(b" ")
        check(line != b"" and all(fields), f"mount table record {n} is malformed (empty field)")
        if fmt == "mountinfo":
            sep = fields.index(b"-") if b"-" in fields[6:] else -1
            check(len(fields) >= 10 and sep >= 6 and len(fields) == sep + 4, f"mountinfo record {n} is malformed")
            mp = fields[4]
        else:
            check(len(fields) == 6, f"mounts record {n} is malformed")
            mp = fields[1]
        check(_MOUNT_FIELD_RE.fullmatch(mp) is not None, f"mount table record {n} has a bad escape")
        mp = _MOUNT_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 8) & 0xFF]), mp)
        check(mp.startswith(b"/"), f"mount table record {n} has a relative mount point")
        points.append(mp)
    return points


def read_mount_points(path: pathlib.Path = MOUNTINFO) -> list[bytes]:
    fmt = "mounts" if path.name == "mounts" else "mountinfo"
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise GateError(f"cannot read the mount table ({exc.strerror})") from None
    return parse_mount_points(raw, fmt)


def path_forms(path: pathlib.Path) -> set[bytes]:
    """Literal, absolute-normalized and fully resolved byte forms of `path`."""
    forms = {os.fsencode(str(path)), os.fsencode(os.path.abspath(path)), os.fsencode(os.path.realpath(path))}
    out = {f.rstrip(b"/") for f in forms}
    check(b"" not in out and all(f.startswith(b"/") for f in out), f"refusing a root or relative tree {path}")
    return out


def mounts_beneath(path: pathlib.Path, points: list[bytes]) -> list[str]:
    """Mount points at or beneath any form of `path` (byte comparison)."""
    out = []
    for mp in points:
        mpn = mp.rstrip(b"/") or b"/"
        if any(mpn == t or mpn.startswith(t + b"/") for t in path_forms(path)):
            out.append(os.fsdecode(mp))
    return out


DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_MNT_ID_RE = re.compile(r"^mnt_id:\s*([0-9]+)\s*$", re.M)


def read_fd_mnt_id(fd: int, fdinfo_dir: pathlib.Path = FDINFO_DIR) -> int:
    """Read the kernel mount ID (`mnt_id`) of an open FD from
    `/proc/self/fdinfo/<fd>`. Fails closed if unreadable or malformed."""
    try:
        text = (fdinfo_dir / str(fd)).read_text(encoding="ascii", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise GateError(f"cannot read mount id for fd {fd} ({exc})") from None
    m = _MNT_ID_RE.search(text)
    check(m is not None, f"fdinfo for fd {fd} lacks integer mnt_id")
    return int(m.group(1))  # type: ignore[union-attr]


@dataclasses.dataclass
class WorkDirPin:
    """A directory this run created, pinned by an open
    `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` file descriptor together with its
    `(st_dev, st_ino, mnt_id)` identity taken right after creation. The FD
    stays open until verified unlinking (or explicit close)."""

    path: pathlib.Path
    dev: int
    ino: int
    mnt_id: int = -1
    fd: int = -1

    def close(self) -> None:
        if self.fd >= 0:
            fd, self.fd = self.fd, -1
            with contextlib.suppress(OSError):
                os.close(fd)

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()


PinnedDir = WorkDirPin


def pin_dir(path: pathlib.Path, mnt_id_fn: Callable[[int], int] = read_fd_mnt_id) -> WorkDirPin:
    try:
        fd = os.open(path, DIR_OPEN_FLAGS)
    except OSError as exc:
        raise GateError(f"cannot pin directory {path} ({exc.strerror}; symlink?)") from None
    try:
        st = os.fstat(fd)
        check(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid(), f"{path} is not a directory owned by this user")
        mnt_id = mnt_id_fn(fd)
        check(isinstance(mnt_id, int) and mnt_id >= 0, f"{path}: invalid mount id {mnt_id!r}")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return WorkDirPin(pathlib.Path(path), st.st_dev, st.st_ino, mnt_id, fd)


def make_pinned_tempdir(prefix: str, parent: pathlib.Path, mnt_id_fn: Callable[[int], int] = read_fd_mnt_id) -> WorkDirPin:
    path = pathlib.Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    return pin_dir(path, mnt_id_fn=mnt_id_fn)


def make_pinned_dir(path: pathlib.Path, mnt_id_fn: Callable[[int], int] = read_fd_mnt_id) -> WorkDirPin:
    os.mkdir(path, 0o700)
    return pin_dir(path, mnt_id_fn=mnt_id_fn)


def _remove_dir_contents_fd(
    dir_fd: int,
    expected_dev: int,
    expected_mnt_id: int,
    mnt_id_fn: Callable[[int], int],
    rmdir_only: bool = False,
) -> list[str]:
    """Recursively remove directory entries strictly through `dir_fd`,
    refusing any cross-device mount OR same-device bind mount (`mnt_id`
    mismatch) and closing each child FD only after its `rmdir` succeeds."""
    try:
        os.lseek(dir_fd, 0, os.SEEK_SET)
        names = os.listdir(dir_fd)
    except OSError as exc:
        return [f"cannot list pinned directory ({exc.strerror})"]
    for name in names:
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return [f"cannot stat child {name!r} ({exc.strerror})"]
        if stat.S_ISDIR(st.st_mode):
            if st.st_dev != expected_dev:
                return [f"refusing to cross device boundary at {name!r}"]
            try:
                child_fd = os.open(name, DIR_OPEN_FLAGS, dir_fd=dir_fd)
            except OSError as exc:
                return [f"refusing to descend into {name!r} ({exc.strerror})"]
            unlinked = False
            try:
                cst = os.fstat(child_fd)
                try:
                    child_mnt_id = mnt_id_fn(child_fd)
                except GateError as exc:
                    return [f"refusing to descend into {name!r}: {exc}"]
                if cst.st_dev != expected_dev or child_mnt_id != expected_mnt_id:
                    return [f"refusing to cross mount boundary at {name!r} (same-dev bind mount or mnt_id mismatch)"]
                errs = _remove_dir_contents_fd(child_fd, expected_dev, expected_mnt_id, mnt_id_fn, rmdir_only=rmdir_only)
                if errs:
                    return errs
                try:
                    cst2 = os.fstat(child_fd)
                    child_mnt_id2 = mnt_id_fn(child_fd)
                except (OSError, GateError) as exc:
                    return [f"refusing to remove {name!r}: cannot re-verify identity ({exc})"]
                if cst2.st_dev != expected_dev or child_mnt_id2 != expected_mnt_id:
                    return [f"refusing to remove {name!r}: mount boundary changed before rmdir"]
                try:
                    os.rmdir(name, dir_fd=dir_fd)
                except OSError as exc:
                    return [f"cannot remove directory {name!r} ({exc.strerror})"]
                unlinked = True
            finally:
                with contextlib.suppress(OSError):
                    os.close(child_fd)
            if not unlinked:
                return [f"directory {name!r} was not unlinked"]
        elif not rmdir_only:
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                return [f"cannot unlink {name!r} ({exc.strerror})"]
    return []


def _pin_matches(fd: int, pinned: WorkDirPin, mnt_id_fn: Callable[[int], int]) -> bool:
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino, mnt_id_fn(fd)) == (pinned.dev, pinned.ino, pinned.mnt_id)


def remove_pinned_tree(
    pinned: WorkDirPin,
    mountinfo: pathlib.Path = MOUNTINFO,
    mnt_id_fn: Callable[[int], int] = read_fd_mnt_id,
    rmdir_only: bool = False,
) -> list[str]:
    """Remove a pinned directory tree through its open `O_DIRECTORY|O_NOFOLLOW`
    FD: verifies the mount table (fail closed), verifies `(st_dev, st_ino,
    mnt_id)` on both the open pinned FD and the live directory entry in its
    parent (refusing symlinks, swaps, and same-dev bind mounts), recursively
    unlinks via `dir_fd`, `rmdir`s the root via `parent_fd`, and reports
    success ONLY when `fstat(pinned.fd).st_nlink == 0` (the directory this
    run created is unlinked everywhere, not merely absent at its pathname);
    `pinned.fd` is closed only then.

    `rmdir_only` (a cgroup2 directory on kernfs): kernfs reports a
    directory's link count as its subdirectory count plus two even after a
    successful `rmdir` (Linux 6.12), so `st_nlink` proves nothing there and
    kernfs directories cannot be hard-linked or renamed across parents.
    Success is instead the pinned `rmdir` succeeding AND the entry being
    gone (`lstat(name, dir_fd=parent_fd)` -> ENOENT); an entry still there
    (the pinned directory, or a replacement with another inode) fails.

    A pinned directory that is no longer at its pathname (its name or parent
    vanished, or another directory/symlink now sits there) but is still
    linked elsewhere (`st_nlink > 0`: renamed or moved) is emptied THROUGH
    THE PINNED FD -- staged credentials are unlinked wherever it now lives --
    and reported as a teardown failure, never as removed. Nothing is ever
    removed through the pathname in that case."""
    path = pinned.path
    if pinned.fd < 0 or pinned.mnt_id < 0:
        return [f"refusing to remove {path}: directory pin is not open"]
    try:
        if not _pin_matches(pinned.fd, pinned, mnt_id_fn):
            return [f"refusing to remove {path}: the pinned descriptor no longer matches the directory/mount this run created"]
    except (OSError, GateError) as exc:
        return [f"refusing to remove {path}: cannot verify the pin ({exc})"]
    try:
        left = mounts_beneath(path, read_mount_points(mountinfo))
    except GateError as exc:
        return [f"refusing to remove {path}: {exc}"]
    if left:
        return [f"mounts left beneath {path} (tree kept): {left}"]
    parent_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    try:
        parent_fd = os.open(path.parent, parent_flags)
    except OSError as exc:
        return _remove_moved_pin(pinned, mnt_id_fn, rmdir_only, f"its parent cannot be opened ({exc.strerror})")
    try:
        if not _entry_is_pin(parent_fd, pinned, mnt_id_fn):
            return _remove_moved_pin(pinned, mnt_id_fn, rmdir_only, "its pathname no longer names it")
        errs = _remove_dir_contents_fd(pinned.fd, pinned.dev, pinned.mnt_id, mnt_id_fn, rmdir_only=rmdir_only)
        if errs:
            return [f"{path}: {e}" for e in errs]
        if not _entry_is_pin(parent_fd, pinned, mnt_id_fn):
            return _remove_moved_pin(pinned, mnt_id_fn, rmdir_only, "its pathname changed before rmdir")
        try:
            os.rmdir(path.name, dir_fd=parent_fd)
        except OSError as exc:
            return [f"{path} could not be removed ({exc.strerror})"]
        if rmdir_only:
            gone = _entry_gone_after_rmdir(parent_fd, pinned)
            if gone:
                return [gone]
            pinned.close()
            return []
        try:
            nlink = os.fstat(pinned.fd).st_nlink
        except OSError as exc:
            return [f"{path}: cannot verify removal through the pin ({exc.strerror})"]
        if nlink != 0:
            return [f"{path} is still linked after rmdir (st_nlink={nlink}): not removed"]
        pinned.close()
        return []
    finally:
        os.close(parent_fd)


def _entry_gone_after_rmdir(parent_fd: int, pinned: WorkDirPin) -> str:
    """After a successful pinned `rmdir`: "" when `pinned.path.name` no
    longer exists in `parent_fd` (ENOENT), else why removal is unproven (the
    pinned directory is still there, something replaced it, or it cannot be
    inspected)."""
    path = pinned.path
    try:
        st = os.lstat(path.name, dir_fd=parent_fd)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        return f"{path}: cannot verify removal after rmdir ({exc.strerror})"
    if (st.st_dev, st.st_ino) == (pinned.dev, pinned.ino):
        return f"{path} is still present after rmdir: not removed"
    return f"{path} was replaced by another entry (st_ino={st.st_ino}) right after rmdir: removal of the pinned directory unproven"


def _entry_is_pin(parent_fd: int, pinned: WorkDirPin, mnt_id_fn: Callable[[int], int]) -> bool:
    """True only when `pinned.path.name` inside `parent_fd` opens (without
    following links) as exactly the pinned directory/mount."""
    try:
        fd = os.open(pinned.path.name, DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError:
        return False
    try:
        return _pin_matches(fd, pinned, mnt_id_fn)
    except (OSError, GateError):
        return False
    finally:
        os.close(fd)


def _remove_moved_pin(pinned: WorkDirPin, mnt_id_fn: Callable[[int], int], rmdir_only: bool, why: str) -> list[str]:
    """The pinned directory is not (or no longer) at its pathname. When its
    link count is 0 it was removed and nothing of it remains; otherwise it
    was renamed/moved: empty it through the pinned FD and FAIL."""
    path = pinned.path
    try:
        nlink = os.fstat(pinned.fd).st_nlink
    except OSError as exc:
        return [f"refusing to remove {path}: {why}, and the pin cannot be inspected ({exc.strerror})"]
    if nlink == 0:
        pinned.close()
        return []
    errs = _remove_dir_contents_fd(pinned.fd, pinned.dev, pinned.mnt_id, mnt_id_fn, rmdir_only=rmdir_only)
    done = "its contents were unlinked through the pinned descriptor" if not errs else f"emptying it through the pinned descriptor failed: {errs}"
    return [f"{path} was renamed or moved while pinned ({why}; st_nlink={nlink}): {done}, but the directory itself was NOT removed"]


def safe_rmtree(
    pinned: WorkDirPin,
    mountinfo: pathlib.Path = MOUNTINFO,
    mnt_id_fn: Callable[[int], int] = read_fd_mnt_id,
) -> list[str]:
    """Remove a pinned tree via its open `dir_fd`, or refuse (returning why)."""
    return remove_pinned_tree(pinned, mountinfo=mountinfo, mnt_id_fn=mnt_id_fn, rmdir_only=False)


def process_group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def stop_process_group(proc: subprocess.Popen[Any], td: dict[str, Any], clock: Any = None, grace: float = 45.0) -> None:
    """SIGTERM the leader (recording how it exited), then make sure NOTHING
    of its process group survives (SIGTERM, then SIGKILL, to the group) and
    record `process_group_clear`."""
    clock = clock or RealClock()
    pgid = proc.pid
    if proc.poll() is None:
        try:
            proc.send_signal(signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=grace)
            td["server_exit"] = "sigterm"
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=10)
                td["server_exit"] = "killed"
            except subprocess.TimeoutExpired:
                td["server_exit"] = "unkillable"
    else:
        td["server_exit"] = "exited-early"
    td["server_rc"] = proc.returncode
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if not process_group_alive(pgid):
            break
        td.setdefault("group_signals", []).append(signal_name(sig))
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            break
        deadline = clock.monotonic() + 10.0
        while process_group_alive(pgid) and clock.monotonic() < deadline:
            clock.sleep(0.1)
    td["process_group_clear"] = not process_group_alive(pgid)


class NodeLocalCluster:
    """Single-node RustKube from the shipped release binaries. `stop()`
    undoes exactly what `start()` did."""

    def __init__(self, args: argparse.Namespace, run_dir: pathlib.Path) -> None:
        self.args = args
        self.run_dir = run_dir
        self.bin_dir = pathlib.Path(args.bin_dir).resolve()
        self.cd: Any = None
        self.proc: subprocess.Popen[Any] | None = None
        self.launch_in_progress = False
        self.log_fh: Any = None
        self.rt_dir: WorkDirPin | None = None
        self.mountinfo = MOUNTINFO
        self.cg_root = pathlib.Path("/sys/fs/cgroup")
        self.cg_parent: WorkDirPin | None = None
        self.audit_log: pathlib.Path | None = None
        self.ip_fwd = pathlib.Path("/proc/sys/net/ipv4/ip_forward")
        self.prev_ip_fwd: str | None = None
        self.teardown: dict[str, Any] = {}
        self.kubeconfig = run_dir / "data" / "admin.kubeconfig"

    def create_owned_cgroup(self, name: str) -> WorkDirPin:
        """Create the run's cgroup directory with `exist_ok=False` and record
        `self.cg_parent` ownership (holding a pinned open dir_fd) ONLY AFTER
        `mkdir` succeeds, so a `FileExistsError` on an existing cgroup never
        calls `rmdir` on it."""
        cg_path = self.cg_root / name
        with SIGNALS.deferred():
            os.mkdir(cg_path, 0o755)
            pin = pin_dir(cg_path)
            self.cg_parent = pin
        SIGNALS.check_pending()
        return pin

    def launch_server(self, argv: list[str]) -> subprocess.Popen[Any]:
        """Defer signal cancellation across `Popen` + `self.proc = ...` so
        cancellation during server launch never skips process-group shutdown
        or falsely treats the group as clear."""
        with SIGNALS.deferred():
            self.launch_in_progress = True
            try:
                proc = subprocess.Popen(argv, stdout=self.log_fh, stderr=subprocess.STDOUT, start_new_session=True)
            except OSError:
                self.launch_in_progress = False
                raise
            self.proc = proc
            self.launch_in_progress = False
        SIGNALS.check_pending()
        return proc

    def start(self) -> dict[str, Any]:
        cd = self.cd = load_coredns_gate()
        for b in REQUIRED_BINS:
            check((self.bin_dir / b).is_file(), f"missing release binary {self.bin_dir / b}")
        help_res = run_cmd([str(self.bin_dir / "rustkube"), "server", "--help"], dict(os.environ), 30.0)
        help_text = help_res["stdout"] + help_res["stderr"]
        for flag in required_server_flags(bool(self.args.no_metrics_api)):
            check(server_supports_flag(help_text, flag), f"`rustkube server --help` does not offer {flag}")
        check(not cd.nft_table_exists(), "rk-proxy nftables table exists before this run (not ours; refusing)")
        self.rt_dir = make_pinned_tempdir("rkmsa-", pathlib.Path("/run"))
        cg_pin = self.create_owned_cgroup(self.rt_dir.path.name)
        prev = self.ip_fwd.read_text(encoding="utf-8").strip()
        if prev != "1":
            self.prev_ip_fwd = prev
            self.ip_fwd.write_text("1\n", encoding="utf-8")
        cni_bin = cd.ensure_cni_plugins(self.run_dir, pathlib.Path(self.args.cni_bin_dir) if self.args.cni_bin_dir else None)
        cni_conf, _ = cd.write_cni_config(self.run_dir, bridge=DEFAULT_CNI_BRIDGE)
        if not getattr(self.args, "audit_log", "") and server_supports_flag(help_text, "--audit-log"):
            self.audit_log = self.run_dir / "audit.jsonl"
        run: dict[str, Any] = {
            "data_dir": self.run_dir / "data",
            "api_port": cd.pick_free_port(),
            "metrics_port": cd.pick_free_port(),
            "node_ip": cd.detect_host_ipv4(),
            "cluster_dns": self.args.cluster_dns,
            "cluster_domain": self.args.cluster_domain,
            "rt_dir": self.rt_dir.path,
            "cg_parent": cg_pin.path,
            "cni_conf_dir": cni_conf,
            "cni_bin_dir": cni_bin,
        }
        if self.audit_log is not None:
            run["audit_log"] = self.audit_log
        server_log = self.run_dir / "server.log"
        self.log_fh = open(server_log, "wb")
        log(f"starting release rustkube server --single-node --spawn-runtime (api port {run['api_port']})")
        self.launch_server(server_argv(self.bin_dir, run, self.args.no_metrics_api))

        def ready() -> Any:
            if self.proc is not None and self.proc.poll() is not None:
                raise cd.FatalVerificationError(f"rustkube exited early rc={self.proc.returncode}: {tail(server_log.read_text(errors='replace'), 3000)}")
            if not self.kubeconfig.is_file() or self.kubeconfig.stat().st_size == 0:
                return None
            cli = cd.KubeClient(self.kubeconfig, self.run_dir / "tls")
            return cli if cli.get("/readyz", timeout=3.0)[0] == 200 else None

        kube = cd.wait_until("/readyz == 200", 90.0, 0.25, ready)

        def node_ready() -> Any:
            st, data = kube.get(f"/api/v1/nodes/{NODE_NAME}")
            conds = ((data or {}).get("status") or {}).get("conditions") or [] if st == 200 and isinstance(data, dict) else []
            return any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)

        cd.wait_until("node Ready", 120.0, 0.5, node_ready)
        log("node-local cluster ready: /readyz, node Ready")
        return {
            "node_name": NODE_NAME,
            "server_metrics_api_flag": metrics_api_flag(bool(self.args.no_metrics_api)),
            "server_insecure_apiservice_tls_flag": INSECURE_APISERVICE_TLS_FLAG,
        }

    def stop(self) -> dict[str, Any]:
        """Stop the server and its WHOLE process group (verified gone) BEFORE
        any runtime state is removed; signals are deferred meanwhile."""
        with SIGNALS.deferred():
            return self._stop()

    def _stop(self) -> dict[str, Any]:
        td = self.teardown
        if self.proc is not None:
            stop_process_group(self.proc, td)
            if self.cd is not None:
                try:
                    self.cd.record_nft_teardown(td)
                except Exception as exc:  # noqa: BLE001 - teardown must continue
                    td["nft_error"] = str(exc)
        if self.log_fh is not None:
            self.log_fh.close()
        if self.prev_ip_fwd is not None:
            try:
                self.ip_fwd.write_text(f"{self.prev_ip_fwd}\n", encoding="utf-8")
                td["ip_forward_restored"] = self.prev_ip_fwd
            except OSError as exc:
                td["ip_forward_error"] = str(exc)
        launch_aborted = getattr(self, "launch_in_progress", False) and self.proc is None
        if launch_aborted:
            td["process_group_clear"] = False
        group_clear = (self.proc is None and not launch_aborted) or td.get("process_group_clear") is True
        if self.cg_parent is not None:
            if not group_clear:
                td["cgroup_error"] = "kept: server process group still alive"
            else:
                errs = remove_pinned_tree(self.cg_parent, self.mountinfo, rmdir_only=True)
                if errs:
                    td["cgroup_error"] = "; ".join(errs)
        if self.rt_dir is not None:
            if not group_clear:
                td["runtime_dir_error"] = "kept: server process group still alive"
            else:
                errs = safe_rmtree(self.rt_dir, self.mountinfo)
                if errs:
                    td["runtime_dir_error"] = "; ".join(errs)
        return td


def judge_node_teardown(nt: dict[str, Any] | None) -> list[str]:
    if nt is None:
        return []
    f = []
    if nt.get("server_exit") != "sigterm" or nt.get("server_rc") != 0:
        f.append(f"release server did not exit cleanly on SIGTERM: exit={nt.get('server_exit')} rc={nt.get('server_rc')}")
    if nt.get("nft_table_removed_by_server") is not True:
        f.append("server left its nftables table behind (or it could not be inspected)")
    if nt.get("process_group_clear") is not True:
        f.append("release server process group is not verifiably gone")
    for k in ("ip_forward_error", "cgroup_error", "nft_error", "runtime_dir_error"):
        if nt.get(k):
            f.append(f"node teardown {k}: {nt[k]}")
    return f


def remove_work_dir(
    work: WorkDirPin,
    keep: bool,
    mountinfo: pathlib.Path = MOUNTINFO,
    mnt_id_fn: Callable[[int], int] = read_fd_mnt_id,
) -> list[str]:
    """Remove the per-run dir (`safe_rmtree`) unless `keep`; with `keep` the
    mount check still runs so a lingering mount is reported."""
    if keep:
        try:
            left = mounts_beneath(work.path, read_mount_points(mountinfo))
        except GateError as exc:
            return [f"cannot verify mounts beneath the kept work dir: {exc}"]
        return [f"mounts left beneath the work dir: {left}"] if left else []
    return safe_rmtree(work, mountinfo, mnt_id_fn=mnt_id_fn)


def cleanup_run_dirs(
    work: WorkDirPin,
    creds: WorkDirPin | None,
    cluster: NodeLocalCluster | None,
    meta: dict[str, Any],
    keep_workdir: bool,
    mountinfo: pathlib.Path = MOUNTINFO,
    mnt_id_fn: Callable[[int], int] = read_fd_mnt_id,
) -> list[str]:
    """Clean up child directories (`creds`, node-local `runtime`/`cgroup`)
    before the enclosing `work` directory. If ANY child removal is refused due
    to identity change, mount, or a live process group, keep the enclosing
    `work` directory untouched rather than recursively deleting through it."""
    host_failures: list[str] = []
    child_refused = False
    if creds is not None:
        creds_errs = safe_rmtree(creds, mountinfo, mnt_id_fn=mnt_id_fn)
        if creds_errs:
            child_refused = True
            host_failures.extend(creds_errs)
    if cluster is not None:
        meta["node_teardown"] = cluster.stop()
        host_failures.extend(judge_node_teardown(meta["node_teardown"]))
        if meta["node_teardown"].get("runtime_dir_error") or meta["node_teardown"].get("cgroup_error"):
            child_refused = True
    node_clear = cluster is None or meta["node_teardown"].get("process_group_clear") is True
    if not node_clear:
        host_failures.append("work dir kept: the release server process group is still alive")
    elif child_refused:
        host_failures.append("work dir kept: a child directory could not be safely removed")
    else:
        host_failures.extend(remove_work_dir(work, keep_workdir, mountinfo, mnt_id_fn=mnt_id_fn))
    return host_failures


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class UsageError(Exception):
    pass


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="test_metrics_server_apiservice.py", description=DESCRIPTION)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--kubeconfig", default="", help="existing RustKube cluster (admin kubeconfig)")
    mode.add_argument("--node-local", action="store_true", help="boot the shipped release server here (root, Linux)")
    p.add_argument("--bin-dir", default="", help="release binaries for --node-local")
    p.add_argument("--work-dir", default=DEFAULT_WORK_BASE, help="base for the per-run private work dir")
    p.add_argument("--cni-bin-dir", default="", help="pre-installed CNI plugins (--node-local)")
    p.add_argument("--cluster-dns", default="10.96.0.10")
    p.add_argument("--cluster-domain", default="cluster.local")
    p.add_argument("--cache-dir", default="", help="pinned-download cache (default: XDG cache)")
    p.add_argument("--allow-control", action="store_true", help="permit a non-RustKube server (baseline; counts_for_gate=false)")
    p.add_argument("--no-metrics-api", action="store_true", help="--node-local: start the server with --no-metrics-api instead of the default --enable-metrics-api and require no native APIService (never counts for the gate)")
    p.add_argument("--require-native-yield", action="store_true", help="FAIL unless a native metrics APIService yields and resumes")
    p.add_argument("--kubelet-insecure-tls", action="store_true", help="add --kubelet-insecure-tls to metrics-server (recorded in the report)")
    p.add_argument("--image", default="", help="override the pinned image (must still be the upstream repo, tag@sha256)")
    p.add_argument("--available-timeout", type=float, default=240.0)
    p.add_argument("--metrics-timeout", type=float, default=300.0)
    p.add_argument("--authz-timeout", type=float, default=90.0)
    p.add_argument("--teardown-timeout", type=float, default=180.0)
    p.add_argument("--keep-workdir", action="store_true")
    p.add_argument("--audit-log", default="", help="JSON-lines audit log path for backend-originated delegated SAR observation")
    p.add_argument("--report-out", default="", help="also write the JSON report here")
    return p.parse_args(argv)


def validate_args(args: argparse.Namespace) -> None:
    if not args.kubeconfig and not args.node_local:
        raise UsageError("exactly one of --kubeconfig or --node-local is required")
    if args.node_local and not args.bin_dir:
        raise UsageError("--node-local requires --bin-dir")
    if args.kubeconfig and (args.bin_dir or args.no_metrics_api or args.cni_bin_dir):
        raise UsageError("--bin-dir / --cni-bin-dir / --no-metrics-api only apply to --node-local")
    if args.node_local and args.allow_control:
        raise UsageError("--allow-control only applies to --kubeconfig")
    if args.no_metrics_api and args.require_native_yield:
        raise UsageError("--no-metrics-api and --require-native-yield are mutually exclusive")
    for name in ("available_timeout", "metrics_timeout", "authz_timeout", "teardown_timeout"):
        if not getattr(args, name) > 0:
            raise UsageError(f"--{name.replace('_', '-')} must be > 0")
    if not os.path.isabs(args.work_dir) or os.path.normpath(args.work_dir) == "/":
        raise UsageError("--work-dir must be a non-root absolute path")


def image_meta(pin: dict[str, Any], override: str) -> dict[str, Any]:
    """What actually runs: an `--image` that differs from the pin is recorded
    with ITS OWN tag (never the pinned version) and makes the run
    gate-ineligible."""
    image = override or pin["image"]
    parts = validate_image(image)
    overridden = bool(override) and override != pin["image"]
    return {
        "version": parts["tag"],
        "image": image,
        "digest": parts["digest"],
        "pinned_version": pin["version"],
        "pinned_image": pin["image"],
        "components_yaml_sha256": pin["components_yaml_sha256"],
        "image_overridden": overridden,
    }


def run_local(args: argparse.Namespace) -> dict[str, Any]:
    versions = load_json(VERSIONS_FILE)
    pin = metrics_server_pin(versions)
    ms_meta = image_meta(pin, args.image)
    image = ms_meta["image"]
    meta: dict[str, Any] = {
        "mode": "node-local" if args.node_local else "kubeconfig",
        "allow_control": bool(args.allow_control),
        "metrics_server": ms_meta,
        "kubelet_insecure_tls": bool(args.kubelet_insecure_tls),
        "kubernetes_version": K8S_VERSION,
    }
    ev: dict[str, Any] = {}
    base = pathlib.Path(args.work_dir)
    ensure_private_dir(base)
    work = make_pinned_tempdir(NODE_RUN_PREFIX, base)
    register_sensitive(str(work.path), os.path.realpath(work.path), str(base))
    if args.kubeconfig:
        register_sensitive(os.path.abspath(args.kubeconfig), os.path.realpath(args.kubeconfig))
    if getattr(args, "audit_log", ""):
        register_sensitive(os.path.abspath(args.audit_log), os.path.realpath(args.audit_log))
    cluster: NodeLocalCluster | None = None
    creds: WorkDirPin | None = None
    host_failures: list[str] = []
    try:
        if args.node_local:
            check(os.geteuid() == 0 and platform.system() == "Linux", "--node-local needs root on Linux")
        kpin = kubectl_pin(versions, load_json(SKEW_VERSIONS), host_platform())
        cache = pathlib.Path(args.cache_dir) if args.cache_dir else default_cache_dir()
        kubectl_bin = stage_kubectl(cache, ensure_private_dir(work.path / "bin"), kpin)
        meta["kubectl"] = {"version": kpin.version, "sha256": kpin.sha256}
        if args.node_local:
            cluster = NodeLocalCluster(args, work.path)
            meta["node"] = cluster.start()
            kubeconfig = cluster.kubeconfig
        else:
            kubeconfig = pathlib.Path(args.kubeconfig)
        kubectl = Kubectl(kubectl_bin, kubeconfig)
        view = kubectl.run(["config", "view", "--raw", "--minify", "--flatten", "-o", "json"])
        check(cmd_ok(view), f"kubectl config view failed: {cmd_record(view)}")
        try:
            view_doc = json.loads(view["stdout"])
        except json.JSONDecodeError:
            raise GateError("kubectl config view did not print JSON") from None
        creds = make_pinned_dir(work.path / "creds")
        api = api_from_kubeconfig_doc(view_doc, creds.path)
        register_sensitive(getattr(api, "token", None))
        opts = GateOptions(
            image=image,
            run_id=secrets.token_hex(12),
            allow_control=bool(args.allow_control),
            no_metrics_api=bool(args.no_metrics_api),
            require_native_yield=bool(args.require_native_yield),
            kubelet_insecure_tls=bool(args.kubelet_insecure_tls),
            available_timeout=args.available_timeout,
            metrics_timeout=args.metrics_timeout,
            authz_timeout=args.authz_timeout,
            teardown_timeout=args.teardown_timeout,
        )
        meta["run_id"] = opts.run_id
        audit_path = pathlib.Path(args.audit_log) if getattr(args, "audit_log", "") else (cluster.audit_log if cluster is not None else None)
        observer = AuditLogForwardingObserver(audit_path) if audit_path is not None else None
        run_gate(Ctx(api=api, top=kubectl.top, opts=opts, forwarding_observer=observer, exclusive_cluster=cluster is not None), ev)
    except Interrupted as exc:
        ev["error"] = f"cancelled by {exc.name}; teardown ran"
    except GateError as exc:
        ev["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001 - always report (teardown already ran in run_gate's finally)
        ev["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        # Deferral starts here and is NEVER released by run_local: host
        # cleanup, finalization and report publication (`publish_report`)
        # all run deferred; `main` restores the handlers afterwards.
        SIGNALS.enter_final()
        host_failures.extend(cleanup_run_dirs(work, creds, cluster, meta, args.keep_workdir))
        if creds is not None:
            creds.close()
        work.close()
    if SIGNALS.received:
        meta["interrupted"] = signal_name(SIGNALS.received[0])
        ev.setdefault("error", f"cancelled by {meta['interrupted']}")
    meta["host_failures"] = host_failures
    return finalize_report(ev, meta, bool(args.require_native_yield))


def withdraw_report(dest: str, published: tuple[int, int]) -> None:
    """Remove `dest` only if it is still exactly the file this run published
    (`(st_dev, st_ino)`), so a revoked report never lingers."""
    path = pathlib.Path(os.path.abspath(dest))
    with contextlib.suppress(OSError):
        st = os.lstat(path)
        if stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == published:
            os.unlink(path)
            log("withdrew the --report-out file published earlier in this run")


def write_report(dest: str, text: str) -> tuple[int, int]:
    """Write `text` to `dest` atomically and privately: a symlink (or any
    non-regular file) at `dest` is refused; the bytes go to a fresh 0600 temp
    file in the destination directory (O_CREAT|O_EXCL|O_NOFOLLOW, full-write
    loop on the raw descriptor, fsync) that is then `os.replace`d over `dest`
    (never following links, never inheriting an existing file's broader
    mode). Returns the published file's `(st_dev, st_ino)`."""
    path = pathlib.Path(os.path.abspath(dest))
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None:
        check(not stat.S_ISLNK(st.st_mode), f"--report-out {dest} is a symlink; refusing")
        check(stat.S_ISREG(st.st_mode), f"--report-out {dest} is not a regular file; refusing")
    data = text.encode("utf-8")
    tmp = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp, flags, 0o600)
    replaced = False
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError(f"short write to --report-out temp file ({n})")
            view = view[n:]
        os.fsync(fd)
        fst = os.fstat(fd)
        ident = (fst.st_dev, fst.st_ino)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)  # the commit point: complete new bytes or the old file, never a mix
        replaced = True
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if not replaced:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        raise
    # Durability of the rename (best effort: the report is already published,
    # so a failure here must not turn into a disagreeing "not written").
    with contextlib.suppress(OSError):
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    return ident


def apply_cancellation_to_report(report: dict[str, Any], signum: int) -> dict[str, Any]:
    """Force a report to FAIL and `counts_for_gate: False` when SIGINT/SIGTERM
    arrives before or during report publication."""
    sig_name = signal_name(signum)
    reason = f"run cancelled by {sig_name}"
    out = dict(report)
    out["verdict"] = "FAIL"
    out["counts_for_gate"] = False
    out["interrupted"] = out.get("interrupted") or sig_name
    reasons = list(out.get("gate_ineligible_reasons") or [])
    if reason not in reasons:
        reasons.append(reason)
    out["gate_ineligible_reasons"] = reasons
    failures = list(out.get("failures") or [])
    if reason not in failures:
        failures.append(reason)
    out["failures"] = failures
    return out


def apply_publication_failure(report: dict[str, Any], why: str) -> dict[str, Any]:
    """Force FAIL / `counts_for_gate: False` when `--report-out` could not be
    published, so stdout and the exit status never claim a PASS that the
    requested report file does not carry."""
    reason = f"report publication failed: {why}"
    out = dict(report)
    out["verdict"] = "FAIL"
    out["counts_for_gate"] = False
    out["gate_ineligible_reasons"] = list(dict.fromkeys([*(out.get("gate_ineligible_reasons") or []), reason]))
    out["failures"] = list(dict.fromkeys([*(out.get("failures") or []), reason]))
    return out


def _silence_stdout() -> None:
    """After stdout failed (e.g. a closed pipe), point fd 1 at /dev/null so
    the interpreter's exit-time flush cannot fail again."""
    with contextlib.suppress(Exception):
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)


#: Bound on re-rendering when signals keep arriving during publication (the
#: first one already turns the report into a cancelled FAIL).
PUBLISH_ROUNDS = 4


def publish_report(report: dict[str, Any], report_out: str) -> int:
    """Publish the final report with ONE commit point; call with signals
    deferred. Until the commit, every signal received so far is folded into
    the report (FAIL, `counts_for_gate: False`) and the `--report-out` file is
    (re)published atomically (`write_report`); a publication error turns the
    report into FAIL instead of leaving a PASS on stdout. The commit point is
    the last round in which no new signal arrived: stdout, the report file
    and the exit status all derive from that one report. A signal that
    arrives after it (while stdout is written) is recorded but cannot make
    them disagree. A stdout error (`BrokenPipeError`, ...) is logged; the exit
    status then stays the committed verdict only if the report file carries
    it, otherwise it is 1 (nothing published the verdict)."""
    write_error: str | None = None
    published: tuple[int, int] | None = None
    text = ""
    for _ in range(PUBLISH_ROUNDS):
        seen = len(SIGNALS.received)
        if SIGNALS.received:
            report = apply_cancellation_to_report(report, SIGNALS.received[0])
        if write_error is not None:
            report = apply_publication_failure(report, write_error)
        text = json.dumps(report, indent=2, sort_keys=True, default=str) + "\n"
        if report_out and write_error is None:
            try:
                published = write_report(report_out, text)
            except (GateError, OSError) as exc:
                write_error = redact_text(str(exc))
                log(f"could not write --report-out: {write_error}")
                if published is not None:
                    # An earlier round of THIS run published a report that is
                    # now revoked: withdraw exactly that file (same inode).
                    withdraw_report(report_out, published)
                continue
        if len(SIGNALS.received) == seen:
            break
    if write_error is not None:
        # Nothing more is written to the file; stdout carries the FAIL.
        if SIGNALS.received:
            report = apply_cancellation_to_report(report, SIGNALS.received[0])
        report = apply_publication_failure(report, write_error)
        text = json.dumps(report, indent=2, sort_keys=True, default=str) + "\n"
    committed = len(SIGNALS.received)
    rc = 0 if report.get("verdict") == "PASS" else 1
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except (OSError, ValueError) as exc:
        _silence_stdout()
        log(f"could not write the report to stdout: {redact_text(str(exc))}")
        if not report_out or write_error is not None:
            rc = 1
    if len(SIGNALS.received) != committed:
        log(f"{signal_name(SIGNALS.received[-1])} arrived after the report was committed; outcome unchanged")
    log(f"verdict {report.get('verdict')} (counts_for_gate={report.get('counts_for_gate')})")
    return rc


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        validate_args(args)
    except UsageError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return 2
    SIGNALS.reset()
    previous = SIGNALS.install()
    try:
        try:
            report = run_local(args)
        except Interrupted as exc:
            print(f"[{GATE}] cancelled by {exc.name} before the gate could start", file=sys.stderr)
            return 1
        except GateError as exc:
            print(f"[{GATE}] error before the gate could start: {redact_text(str(exc))}", file=sys.stderr)
            return 1
        SIGNALS.enter()  # run_local already deferred; held through publication
        return publish_report(report, args.report_out)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        SIGNALS.reset()


if __name__ == "__main__":
    sys.exit(main())
