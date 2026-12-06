#!/usr/bin/env python3
"""Phase-3 S test-gate `test-kubectl-debug`: kubectl debug (ephemeral
container, `--copy-to`, `node/<name>`), docs/build-graph/graph.yaml.

Unmodified pinned `kubectl` binaries (default: the v1.36 / v1.37 / v1.38
slots of `tools/kubectl-skew-harness/versions.json`, v1.37 = v1.37.3) drive
the shipped release `rustkube-server-single server --single-node` binary:

1. Discovery serves `pods/ephemeralcontainers` (kind `Pod`, verbs
   `get` / `patch` / `update`).
2. `kubectl debug <pod> --image=... --target=<container> --attach=false`
   PATCHes `pods/<pod>/ephemeralcontainers` (seen in kubectl's own `-v=6`
   request log, `200`), and the stored Pod carries the ephemeral container
   with `targetContainerName`, the debug image and `SYS_PTRACE` (`general`
   profile); a second debugger keeps the first; a bad `--target` is
   rejected by server validation (`targetContainerName` NotFound); the
   ephemeral container cannot be added through the main resource.
3. `kubectl debug <pod> --copy-to=<copy> --set-image=*=<image>
   --share-processes --attach=false` creates the copy with
   `shareProcessNamespace: true`, every container on the new image, no
   ephemeral containers, scheduled and Running; a second copy adds a debug
   container with `--image` / `--container` (the `general` profile also
   drops the probes there).
4. `kubectl debug node/<node> --image=... --attach=false` creates the
   node debugger Pod: `nodeName`, `hostIPC` / `hostNetwork` / `hostPID`,
   the host root (`hostPath: /`) mounted at `/host`, `restartPolicy:
   Never`, tolerate-everything.

Modes:

* `--fake-runtime` (default; unprivileged): the release server with its
  in-memory runtime (`--fake-runtime --no-proxy`). Every API-level proof
  above, reported as `API-PASS` (never `PASS`): no container runs.
* `--node-local` (root, on a real Linux node): `--spawn-runtime` with real
  containers and CNI (the `test-coredns-stock` bring-up). On top of the API
  proofs it verifies container start-up and namespaces from the host's
  `/proc`: the ephemeral container is running in the target container's PID
  namespace, the copy's containers share one PID namespace, the node
  debugger runs in the host PID / network / IPC namespaces with the host
  root at `/host`, and `kubectl debug -i --target` attaches and lists the
  target's processes. Only this mode can report `PASS`.

Runtime verdicts never rely on Python `assert` (safe under
`PYTHONOPTIMIZE=1`). The JSON report goes to stdout (and `--report`).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
COREDNS_STOCK = REPO_ROOT / "tools" / "coredns-stock" / "test_coredns_stock.py"

GATE = "test-kubectl-debug"
DEFAULT_SLOTS = ("1.36", "1.37", "1.38")
NODE_NAME = "rk-debug-node"
SERVER_BIN = "rustkube-server-single"
REAL_EXTRA_BINS = ("rustkube-anchor", "rustkube-rt", "rustkube-launch")

# Upstream e2e images (registry.k8s.io), digest-pinned (OCI index digests
# resolved 2026-12-05). The fake runtime never pulls them; node-local does.
DEBUG_IMAGE = (
    "registry.k8s.io/e2e-test-images/busybox:1.36.1-1"
    "@sha256:a9155b13325b2abef48e71de77bb8ac015412a566829f621d06bfae5c699b1b9"
)
COPY_IMAGE = (
    "registry.k8s.io/e2e-test-images/busybox:1.37.0-1"
    "@sha256:0ffbe172f8d245c83f285c6992b452c53d085661e03ddfd3b484332026e6c8bb"
)
TARGET_CONTAINER = "app"
TARGET_MARKER = "rk-kdebug-target"
EPHEMERAL_VERBS = ["get", "patch", "update"]
CONTAINER_ID_PREFIX = "rustkube://"
CGROUP_POD_CTR_RE = re.compile(r"/pod-([0-9A-Za-z-]+)/ctr-([^/\s]+)$")
NODE_POD_RE = re.compile(r"Creating debugging pod (\S+) with container (\S+) on node (\S+)")
# kubectl `-v=6` request log: structured (`verb="PATCH" url="..." status="200 OK"`)
# and the older plain form (`PATCH https://... 200 OK in 3 milliseconds`).
REQ_LOG_RES = (
    re.compile(r'verb="(?P<verb>[A-Z]+)"\s+url="(?P<url>[^"]+)"\s+status="(?P<code>\d{3})'),
    re.compile(r"\b(?P<verb>GET|POST|PUT|PATCH|DELETE) (?P<url>https?://\S+) (?P<code>\d{3})\b"),
)
VERDICT_PASS = "PASS"
VERDICT_API_PASS = "API-PASS"
VERDICT_FAIL = "FAIL"


class VerificationError(RuntimeError):
    """Explicit gate failure (never elided by `PYTHONOPTIMIZE=1`)."""


def check(condition: bool, message: str) -> None:
    """`assert` replacement that survives `python -O`."""
    if not condition:
        raise VerificationError(message)


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [{GATE}] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# Pure validators (unit-tested in test_unit.py)
# ---------------------------------------------------------------------------


def parse_slots(text: str) -> list[str]:
    slots = [s.strip() for s in text.split(",") if s.strip()]
    check(bool(slots), "--kubectl needs at least one slot")
    for s in slots:
        check(re.fullmatch(r"1\.\d+", s) is not None, f"invalid kubectl slot {s!r} (expected e.g. 1.37)")
    check(len(set(slots)) == len(slots), f"duplicate kubectl slots in {text!r}")
    return slots


def slot_namespace(slot: str) -> str:
    return "kdebug-" + slot.replace(".", "-")


def discovery_problems(core_v1: dict[str, Any]) -> list[str]:
    """`/api/v1` must list `pods/ephemeralcontainers` like upstream."""
    entry = next((r for r in core_v1.get("resources", []) if r.get("name") == "pods/ephemeralcontainers"), None)
    if entry is None:
        return ["/api/v1 does not serve pods/ephemeralcontainers"]
    out = []
    if entry.get("kind") != "Pod":
        out.append(f"pods/ephemeralcontainers kind {entry.get('kind')!r} != 'Pod'")
    if entry.get("namespaced") is not True:
        out.append("pods/ephemeralcontainers is not namespaced")
    if sorted(entry.get("verbs") or []) != EPHEMERAL_VERBS:
        out.append(f"pods/ephemeralcontainers verbs {entry.get('verbs')!r} != {EPHEMERAL_VERBS}")
    return out


def request_log(stderr: str) -> list[tuple[str, str, int]]:
    """`(verb, url, status)` of every request in a kubectl `-v=6` log."""
    out = []
    for line in stderr.splitlines():
        for rx in REQ_LOG_RES:
            m = rx.search(line)
            if m:
                out.append((m.group("verb"), m.group("url"), int(m.group("code"))))
                break
    return out


def ephemeral_patch_problems(stderr: str, ns: str, pod: str) -> list[str]:
    """kubectl must have PATCHed `pods/<pod>/ephemeralcontainers` with 200."""
    want = f"/api/v1/namespaces/{ns}/pods/{pod}/ephemeralcontainers"
    reqs = request_log(stderr)
    hits = [(v, u, c) for v, u, c in reqs if v == "PATCH" and urlpath(u) == want]
    if not hits:
        return [f"kubectl never sent PATCH {want} (requests: {reqs})"]
    if all(c != 200 for _, _, c in hits):
        return [f"PATCH {want} never returned 200: {hits}"]
    return []


def urlpath(url: str) -> str:
    """Path of a request URL, without scheme/authority and query."""
    path = re.sub(r"^https?://[^/]+", "", url)
    return path.split("?", 1)[0]


def ephemeral_containers(pod: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c.get("name", ""): c for c in (pod.get("spec") or {}).get("ephemeralContainers") or []}


def ephemeral_problems(pod: dict[str, Any], name: str, target: str, image: str) -> list[str]:
    """The stored ephemeral container `name` targets `target` with `image`
    and the `general` profile's `SYS_PTRACE`."""
    ec = ephemeral_containers(pod).get(name)
    if ec is None:
        return [f"spec.ephemeralContainers has no {name!r} (have {sorted(ephemeral_containers(pod))})"]
    out = []
    if ec.get("targetContainerName") != target:
        out.append(f"{name}.targetContainerName {ec.get('targetContainerName')!r} != {target!r}")
    if ec.get("image") != image:
        out.append(f"{name}.image {ec.get('image')!r} != {image!r}")
    caps = (((ec.get("securityContext") or {}).get("capabilities") or {}).get("add")) or []
    if "SYS_PTRACE" not in caps:
        out.append(f"{name} lost the general profile's SYS_PTRACE capability (securityContext={ec.get('securityContext')!r})")
    if ec.get("terminationMessagePolicy") != "File":
        out.append(f"{name} was not defaulted (terminationMessagePolicy={ec.get('terminationMessagePolicy')!r})")
    return out


def containers(pod: dict[str, Any]) -> list[dict[str, Any]]:
    return list((pod.get("spec") or {}).get("containers") or [])


def copy_problems(copy: dict[str, Any], source: dict[str, Any], image: str | None, debug_container: str | None) -> list[str]:
    """A `--copy-to` Pod: process namespace shared, `image` (if set) on every
    container, no ephemeral containers, a new UID. With a `debug_container`
    the `general` profile also ran: the container is added and every probe
    is removed. (A `--set-image`-only copy returns before the profile, so
    its probes stay, exactly as kubectl's `generatePodCopyWithDebugContainer`.)"""
    spec = copy.get("spec") or {}
    out = []
    if spec.get("shareProcessNamespace") is not True:
        out.append(f"copy shareProcessNamespace={spec.get('shareProcessNamespace')!r}, want true")
    if spec.get("ephemeralContainers"):
        out.append("copy kept ephemeral containers")
    names = [c.get("name") for c in containers(copy)]
    src_names = [c.get("name") for c in containers(source)]
    for n in src_names:
        if n not in names:
            out.append(f"copy lost container {n!r} (has {names})")
    for c in containers(copy):
        for probe in ("livenessProbe", "readinessProbe", "startupProbe"):
            if debug_container is not None and c.get(probe):
                out.append(f"copy container {c.get('name')!r} kept {probe} (general profile removes probes)")
        if image is not None and c.get("image") != image:
            out.append(f"copy container {c.get('name')!r} image {c.get('image')!r} != {image!r}")
    if debug_container is not None and debug_container not in names:
        out.append(f"copy has no debug container {debug_container!r} (has {names})")
    if (copy.get("metadata") or {}).get("uid") == (source.get("metadata") or {}).get("uid"):
        out.append("copy has the source pod's UID")
    return out


def node_debugger_problems(pod: dict[str, Any], node: str, image: str) -> list[str]:
    """`kubectl debug node/<node>`: host namespaces and the host root at `/host`."""
    spec = pod.get("spec") or {}
    out = []
    if spec.get("nodeName") != node:
        out.append(f"nodeName {spec.get('nodeName')!r} != {node!r}")
    for flag in ("hostIPC", "hostNetwork", "hostPID"):
        if spec.get(flag) is not True:
            out.append(f"{flag}={spec.get(flag)!r}, want true")
    if spec.get("restartPolicy") != "Never":
        out.append(f"restartPolicy {spec.get('restartPolicy')!r} != 'Never'")
    if not any(t.get("operator") == "Exists" and not t.get("key") and not t.get("effect") for t in spec.get("tolerations") or []):
        out.append(f"no tolerate-everything toleration: {spec.get('tolerations')!r}")
    host_vols = {
        v.get("name") for v in spec.get("volumes") or [] if (v.get("hostPath") or {}).get("path") == "/"
    }
    if not host_vols:
        out.append(f"no hostPath '/' volume: {spec.get('volumes')!r}")
    cs = containers(pod)
    if len(cs) != 1:
        out.append(f"node debugger has {len(cs)} containers, want 1")
        return out
    c = cs[0]
    if c.get("image") != image:
        out.append(f"debugger image {c.get('image')!r} != {image!r}")
    if not any(m.get("mountPath") == "/host" and m.get("name") in host_vols for m in c.get("volumeMounts") or []):
        out.append(f"host root not mounted at /host: {c.get('volumeMounts')!r}")
    return out


def parse_node_debug_output(text: str) -> tuple[str, str, str]:
    """`(pod, container, node)` from kubectl's `Creating debugging pod ...` line."""
    m = NODE_POD_RE.search(text)
    check(m is not None, f"kubectl debug node/ did not report the debugging pod: {text!r}")
    return m.group(1), m.group(2), m.group(3).rstrip(".")  # type: ignore[union-attr]


def status_running(pod: dict[str, Any], container: str, ephemeral: bool = False) -> bool:
    key = "ephemeralContainerStatuses" if ephemeral else "containerStatuses"
    for st in (pod.get("status") or {}).get(key) or []:
        if st.get("name") == container:
            return "running" in (st.get("state") or {})
    return False


def container_id(pod: dict[str, Any], container: str, ephemeral: bool = False) -> str | None:
    key = "ephemeralContainerStatuses" if ephemeral else "containerStatuses"
    for st in (pod.get("status") or {}).get(key) or []:
        if st.get("name") == container:
            cid = st.get("containerID") or ""
            return cid[len(CONTAINER_ID_PREFIX):] if cid.startswith(CONTAINER_ID_PREFIX) else None
    return None


def cgroup_pod_ctr(cgroup_text: str) -> tuple[str, str] | None:
    """`(pod_uid, container_id)` of a `/proc/<pid>/cgroup` v2 line whose leaf
    is `.../pod-<uid>/ctr-<id>` (the rustkube-rt layout)."""
    for line in cgroup_text.splitlines():
        if line.startswith("0::"):
            m = CGROUP_POD_CTR_RE.search(line[3:].strip())
            if m:
                return m.group(1), m.group(2)
    return None


def namespace_problems(what: str, got: dict[str, str], want: dict[str, str]) -> list[str]:
    """Each `kind -> ns link` of `want` (e.g. `pid -> pid:[4026531836]`) must match."""
    return [
        f"{what}: {kind} namespace {got.get(kind)!r} != {link!r}"
        for kind, link in sorted(want.items())
        if got.get(kind) != link
    ]


def verdict(mode: str, failures: list[str]) -> str:
    if failures:
        return VERDICT_FAIL
    return VERDICT_PASS if mode == "node-local" else VERDICT_API_PASS


# ---------------------------------------------------------------------------
# Processes and kubectl
# ---------------------------------------------------------------------------


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def wait_until(desc: str, timeout: float, interval: float, fn: Callable[[], Any]) -> Any:
    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while True:
        try:
            value = fn()
            if value:
                return value
        except VerificationError as e:
            last = e
        if time.monotonic() >= deadline:
            raise VerificationError(f"timed out after {timeout:.0f}s waiting for {desc}" + (f": {last}" if last else ""))
        time.sleep(interval)


class Kubectl:
    """One pinned kubectl binary bound to the run's kubeconfig / cache dir."""

    def __init__(self, binary: pathlib.Path, kubeconfig: pathlib.Path, cache_dir: pathlib.Path, slot: str) -> None:
        self.binary, self.kubeconfig, self.cache_dir, self.slot = binary, kubeconfig, cache_dir, slot

    def run(self, *args: str, timeout: float = 60.0, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        argv = [str(self.binary), f"--kubeconfig={self.kubeconfig}", f"--cache-dir={self.cache_dir}", *args]
        env = {k: v for k, v in os.environ.items() if not k.startswith("KUBECTL_")}
        env["KUBECONFIG"] = str(self.kubeconfig)
        return subprocess.run(
            argv, input=stdin, capture_output=True, text=True, timeout=timeout, env=env,
            stdin=None if stdin is not None else subprocess.DEVNULL,
        )  # fmt: skip

    def ok(self, *args: str, timeout: float = 60.0) -> str:
        r = self.run(*args, timeout=timeout)
        check(r.returncode == 0, f"kubectl {self.slot} {' '.join(args)} failed ({r.returncode}): {r.stderr.strip()}")
        return r.stdout

    def json(self, *args: str) -> dict[str, Any]:
        return json.loads(self.ok(*args, "-o", "json"))

    def raw(self, path: str) -> dict[str, Any]:
        return json.loads(self.ok("get", "--raw", path))


def resolve_kubectl(slot: str) -> tuple[pathlib.Path, str]:
    sys.path.insert(0, str(SKEW_DIR))
    try:
        from skewharness import install as skew_install  # noqa: PLC0415
    finally:
        sys.path.remove(str(SKEW_DIR))
    path = skew_install.resolve(skew_install.default_cache_dir(), "kubectl", slot)
    version = skew_install.load_versions()["kubectl"][slot]["version"]
    return pathlib.Path(path), version


def load_coredns_stock() -> Any:
    spec = importlib.util.spec_from_file_location("rk_coredns_stock", COREDNS_STOCK)
    check(spec is not None and spec.loader is not None, f"cannot load {COREDNS_STOCK}")
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


class Server:
    """The shipped `rustkube-server-single server --single-node`."""

    def __init__(self, args: argparse.Namespace, run_dir: pathlib.Path) -> None:
        self.args = args
        self.run_dir = run_dir
        self.bin_dir = pathlib.Path(args.bin_dir).resolve()
        self.binary = self.bin_dir / SERVER_BIN
        self.data_dir = run_dir / "data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.log_path = run_dir / "server.log"
        self.proc: subprocess.Popen[bytes] | None = None
        self.cleanup: list[Callable[[], None]] = []
        self.info: dict[str, Any] = {}

    def argv(self) -> list[str]:
        api_port, metrics_port = pick_free_port(), pick_free_port()
        return [
            str(self.binary), "server", "--single-node",
            "--data-dir", str(self.data_dir),
            "--bind-addr", f"127.0.0.1:{api_port}",
            "--advertise-host", "127.0.0.1",
            "--metrics-bind-addr", f"127.0.0.1:{metrics_port}",
            "--node-name", NODE_NAME,
            "--wal-fdatasync", "--allow-volatile-wal",
        ]  # fmt: skip

    def mode_args(self) -> list[str]:
        return ["--fake-runtime", "--no-proxy"]

    def start(self) -> None:
        check(self.binary.is_file() and os.access(self.binary, os.X_OK), f"missing release binary {self.binary}")
        argv = self.argv() + self.mode_args()
        version = subprocess.run([str(self.binary), "--version"], capture_output=True, text=True, timeout=10)
        self.info.update(
            binary=str(self.binary), binary_sha256=sha256_file(self.binary),
            version=version.stdout.strip(), argv=argv[1:],
        )  # fmt: skip
        log(f"starting {' '.join(argv)}")
        with open(self.log_path, "wb") as fh:
            self.proc = subprocess.Popen(argv, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)

    def alive(self) -> None:
        if self.proc is not None and self.proc.poll() is not None:
            tail = self.log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
            raise VerificationError(f"server exited with {self.proc.returncode}:\n{tail}")

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.info["exit"] = self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.info["exit"] = f"SIGKILL after 60s (rc {self.proc.wait()})"
        for step in reversed(self.cleanup):
            try:
                step()
            except OSError as e:
                log(f"cleanup step failed: {e}")


class RealServer(Server):
    """`--spawn-runtime` with real containers and CNI (root, Linux node)."""

    def mode_args(self) -> list[str]:
        check(os.geteuid() == 0, "--node-local requires root (cgroups, mounts, CNI)")
        for b in REAL_EXTRA_BINS:
            check((self.bin_dir / b).is_file(), f"missing release binary {self.bin_dir / b}")
        cds = load_coredns_stock()
        rt_dir = pathlib.Path(tempfile.mkdtemp(prefix="rk-kdebug-rt-", dir="/run"))
        os.chmod(rt_dir, 0o700)
        self.cleanup.append(lambda: shutil.rmtree(rt_dir, ignore_errors=True))
        cg = pathlib.Path(self.args.cgroup_root) / f"rk-kdebug-{os.getpid()}"
        cg.mkdir()
        self.cleanup.append(lambda: cg.rmdir() if cg.exists() else None)
        self.info["cgroup_parent"] = str(cg)
        cni_bin = cds.ensure_cni_plugins(self.run_dir, pathlib.Path(self.args.cni_bin_dir) if self.args.cni_bin_dir else None)
        cni_conf, _ = cds.write_cni_config(self.run_dir)
        return [
            "--spawn-runtime", "--no-proxy",
            "--node-ip", cds.detect_host_ipv4(),
            "--pod-cidr", cds.DEFAULT_POD_CIDR,
            "--runtime-socket", str(rt_dir / "rt.sock"),
            "--runtime-bin-dir", str(self.bin_dir),
            "--rt-cgroup-parent", str(cg),
            "--cni-conf-dir", str(cni_conf),
            "--cni-bin-dir", str(cni_bin),
        ]  # fmt: skip


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def target_pod(ns: str) -> dict[str, Any]:
    probe = {"exec": {"command": ["true"]}, "periodSeconds": 30}
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "target", "namespace": ns, "labels": {"app": "kdebug-target"}},
        "spec": {
            "terminationGracePeriodSeconds": 1,
            "containers": [{
                "name": TARGET_CONTAINER, "image": DEBUG_IMAGE,
                "command": ["sh", "-c", f"exec -a {TARGET_MARKER} sleep 100000"],
                "readinessProbe": probe,
            }],
        },
    }  # fmt: skip


class Gate:
    def __init__(self, args: argparse.Namespace, server: Server, run_dir: pathlib.Path) -> None:
        self.args, self.server, self.run_dir = args, server, run_dir
        self.mode = "node-local" if args.node_local else "fake-runtime"
        self.checks: list[dict[str, Any]] = []
        self.failures: list[str] = []

    def record(self, slot: str, name: str, fn: Callable[[], Any]) -> Any:
        t0 = time.monotonic()
        try:
            detail = fn()
        except (VerificationError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, OSError) as e:
            self.checks.append({"slot": slot, "check": name, "ok": False, "error": str(e), "s": round(time.monotonic() - t0, 2)})
            self.failures.append(f"[kubectl {slot}] {name}: {e}")
            log(f"FAIL [{slot}] {name}: {e}")
            return None
        self.checks.append({"slot": slot, "check": name, "ok": True, "detail": detail, "s": round(time.monotonic() - t0, 2)})
        log(f"ok   [{slot}] {name}")
        return detail

    def wait_ready(self, k: Kubectl) -> None:
        def ready() -> bool:
            self.server.alive()
            if not self.server.kubeconfig.is_file():
                return False
            return k.run("get", "--raw", "/readyz", timeout=10).stdout.strip() == "ok"

        wait_until("apiserver /readyz", self.args.startup_timeout, 0.25, ready)

        def node_ready() -> bool:
            node = k.json("get", "node", NODE_NAME)
            return any(c.get("type") == "Ready" and c.get("status") == "True" for c in node["status"].get("conditions", []))

        wait_until(f"node {NODE_NAME} Ready", 60.0, 0.5, node_ready)

    def pod(self, k: Kubectl, ns: str, name: str) -> dict[str, Any]:
        return k.json("get", "pod", "-n", ns, name)

    def wait_running(self, k: Kubectl, ns: str, name: str, timeout: float) -> dict[str, Any]:
        def running() -> dict[str, Any] | None:
            self.server.alive()
            p = self.pod(k, ns, name)
            return p if (p.get("status") or {}).get("phase") == "Running" else None

        return wait_until(f"pod {ns}/{name} Running", timeout, 0.5, running)

    def run_slot(self, slot: str, k: Kubectl) -> None:
        ns = slot_namespace(slot)
        timeout = self.args.pod_timeout

        def discovery() -> dict[str, Any]:
            problems = discovery_problems(k.raw("/api/v1"))
            check(not problems, "; ".join(problems))
            return {"pods/ephemeralcontainers": EPHEMERAL_VERBS}

        self.record(slot, "discovery serves pods/ephemeralcontainers", discovery)

        def setup() -> dict[str, Any]:
            k.ok("create", "namespace", ns)
            wait_until(f"{ns}/default ServiceAccount", 30.0, 0.25, lambda: k.run("get", "sa", "-n", ns, "default").returncode == 0)
            manifest = self.run_dir / f"target-{ns}.json"
            manifest.write_text(json.dumps(target_pod(ns)), encoding="utf-8")
            k.ok("apply", "-f", str(manifest))
            p = self.wait_running(k, ns, "target", timeout)
            return {"uid": p["metadata"]["uid"], "generation": p["metadata"].get("generation")}

        base = self.record(slot, "target pod Running", setup)
        if base is None:
            return

        # 1. Ephemeral container (`kubectl debug <pod> --target`).
        def ephemeral() -> dict[str, Any]:
            r = k.run(
                "debug", "target", "-n", ns, f"--image={DEBUG_IMAGE}", f"--target={TARGET_CONTAINER}",
                "--container=debugger", "--profile=general", "--attach=false", "-v=6", "--", "sleep", "100000",
            )  # fmt: skip
            check(r.returncode == 0, f"kubectl debug --target failed ({r.returncode}): {r.stderr.strip()[-2000:]}")
            problems = ephemeral_patch_problems(r.stderr, ns, "target")
            p = self.pod(k, ns, "target")
            problems += ephemeral_problems(p, "debugger", TARGET_CONTAINER, DEBUG_IMAGE)
            via_sub = k.raw(f"/api/v1/namespaces/{ns}/pods/target/ephemeralcontainers")
            if "debugger" not in ephemeral_containers(via_sub):
                problems.append("GET pods/target/ephemeralcontainers does not show the debugger")
            gen = p["metadata"].get("generation")
            if isinstance(base.get("generation"), int) and not (isinstance(gen, int) and gen > base["generation"]):
                problems.append(f"metadata.generation {gen!r} not bumped from {base['generation']!r}")
            if p["metadata"]["uid"] != base["uid"]:
                problems.append("target pod was recreated (UID changed)")
            check(not problems, "; ".join(problems))
            return {"stdout": r.stdout.strip(), "ephemeralContainers": sorted(ephemeral_containers(p)), "generation": gen}

        self.record(slot, "debug --target patches pods/ephemeralcontainers", ephemeral)

        def second_debugger() -> dict[str, Any]:
            r = k.run("debug", "target", "-n", ns, f"--image={COPY_IMAGE}", "--profile=general", "--attach=false", "--", "sleep", "100000")
            check(r.returncode == 0, f"second kubectl debug failed ({r.returncode}): {r.stderr.strip()}")
            names = sorted(ephemeral_containers(self.pod(k, ns, "target")))
            check("debugger" in names and len(names) == 2, f"second debugger did not keep the first: {names}")
            return {"ephemeralContainers": names}

        self.record(slot, "second ephemeral debugger keeps the first", second_debugger)

        def bad_target() -> dict[str, Any]:
            r = k.run("debug", "target", "-n", ns, f"--image={DEBUG_IMAGE}", "--target=no-such-container", "--container=bad", "--attach=false")
            check(r.returncode != 0, f"kubectl debug --target=no-such-container succeeded: {r.stdout}")
            check("targetContainerName" in r.stderr, f"rejection does not name targetContainerName: {r.stderr.strip()}")
            check("bad" not in ephemeral_containers(self.pod(k, ns, "target")), "rejected debugger was stored")
            return {"stderr": r.stderr.strip()[-300:]}

        self.record(slot, "invalid --target rejected by server validation", bad_target)

        def main_resource_blocked() -> dict[str, Any]:
            patch = {"spec": {"ephemeralContainers": [{"name": "sneaky", "image": DEBUG_IMAGE}]}}
            r = k.run("patch", "pod", "target", "-n", ns, "--type=strategic", "-p", json.dumps(patch))
            check(r.returncode != 0, "PATCH of the main pod resource added an ephemeral container")
            check("sneaky" not in ephemeral_containers(self.pod(k, ns, "target")), "main-resource patch stored the ephemeral container")
            return {"stderr": r.stderr.strip()[-300:]}

        self.record(slot, "main pod resource cannot add ephemeral containers", main_resource_blocked)

        # 2. `--copy-to`.
        def copy_set_image() -> dict[str, Any]:
            src = self.pod(k, ns, "target")
            r = k.run(
                "debug", "target", "-n", ns, "--copy-to=target-copy", f"--set-image=*={COPY_IMAGE}",
                "--share-processes", "--profile=general", "--attach=false",
            )  # fmt: skip
            check(r.returncode == 0, f"kubectl debug --copy-to failed ({r.returncode}): {r.stderr.strip()}")
            copy = self.wait_running(k, ns, "target-copy", timeout)
            problems = copy_problems(copy, src, COPY_IMAGE, None)
            check(not problems, "; ".join(problems))
            return {"nodeName": copy["spec"].get("nodeName"), "images": [c["image"] for c in containers(copy)]}

        self.record(slot, "debug --copy-to --set-image --share-processes", copy_set_image)

        def copy_with_debugger() -> dict[str, Any]:
            src = self.pod(k, ns, "target")
            r = k.run(
                "debug", "target", "-n", ns, "--copy-to=target-copy-dbg", f"--image={DEBUG_IMAGE}",
                "--container=dbg", "--share-processes", "--profile=general", "--attach=false", "--", "sleep", "100000",
            )  # fmt: skip
            check(r.returncode == 0, f"kubectl debug --copy-to --image failed ({r.returncode}): {r.stderr.strip()}")
            copy = self.wait_running(k, ns, "target-copy-dbg", timeout)
            problems = copy_problems(copy, src, None, "dbg")
            check(not problems, "; ".join(problems))
            return {"containers": [c["name"] for c in containers(copy)]}

        self.record(slot, "debug --copy-to --image adds a debug container", copy_with_debugger)

        # 3. `node/<name>`.
        def node_debug() -> dict[str, Any]:
            r = k.run("debug", f"node/{NODE_NAME}", "-n", ns, f"--image={DEBUG_IMAGE}", "--profile=general", "--attach=false", "--", "sleep", "100000")
            check(r.returncode == 0, f"kubectl debug node/ failed ({r.returncode}): {r.stderr.strip()}")
            pod_name, ctr, node = parse_node_debug_output(r.stdout + r.stderr)
            check(node == NODE_NAME, f"debugging pod placed on {node!r}")
            p = self.pod(k, ns, pod_name)
            problems = node_debugger_problems(p, NODE_NAME, DEBUG_IMAGE)
            check(not problems, "; ".join(problems))
            p = self.wait_running(k, ns, pod_name, timeout)
            return {"pod": pod_name, "container": ctr}

        node = self.record(slot, "debug node/ creates a host-namespaced pod", node_debug)

        if self.mode == "node-local":
            self.run_node_local_checks(slot, k, ns, node)

    # -- node-local: real containers ------------------------------------------

    def run_node_local_checks(self, slot: str, k: Kubectl, ns: str, node: dict[str, Any] | None) -> None:
        timeout = self.args.pod_timeout

        def ephemeral_running() -> dict[str, Any]:
            def up() -> dict[str, Any] | None:
                p = self.pod(k, ns, "target")
                return p if status_running(p, "debugger", ephemeral=True) else None

            p = wait_until("ephemeral container debugger running", timeout, 1.0, up)
            tgt = self.ns_links(p, TARGET_CONTAINER, False)
            dbg = self.ns_links(p, "debugger", True)
            problems = namespace_problems("debugger vs target", dbg, {"pid": tgt["pid"]})
            check(not problems, "; ".join(problems))
            return {"pid_ns": dbg["pid"]}

        self.record(slot, "ephemeral container runs in the target's PID namespace", ephemeral_running)

        def interactive() -> dict[str, Any]:
            r = k.run(
                "debug", "target", "-n", ns, "-i", "--quiet", f"--image={DEBUG_IMAGE}", f"--target={TARGET_CONTAINER}",
                "--container=interactive", "--profile=general", "--", "sh", "-c", "ps -o pid,args; echo RK_KDEBUG_DONE",
                timeout=timeout,
            )  # fmt: skip
            check(r.returncode == 0, f"kubectl debug -i --target failed ({r.returncode}): {r.stderr.strip()[-2000:]}")
            check("RK_KDEBUG_DONE" in r.stdout, f"no output from the attached debugger: {r.stdout!r}")
            check(TARGET_MARKER in r.stdout, f"target process {TARGET_MARKER} not visible from the debugger: {r.stdout!r}")
            return {"ps": r.stdout.strip().splitlines()[-6:]}

        self.record(slot, "debug -i --target attaches and sees the target's processes", interactive)

        def copy_shared() -> dict[str, Any]:
            p = self.pod(k, ns, "target-copy-dbg")
            a = self.ns_links(p, TARGET_CONTAINER, False)
            b = self.ns_links(p, "dbg", False)
            problems = namespace_problems("copy dbg vs app", b, {"pid": a["pid"]})
            if a["pid"] == host_ns()["pid"]:
                problems.append("copy runs in the host PID namespace")
            check(not problems, "; ".join(problems))
            return {"pid_ns": a["pid"]}

        self.record(slot, "copy containers share one PID namespace", copy_shared)

        def node_host_ns() -> dict[str, Any]:
            check(node is not None, "node debugger pod was not created")
            p = self.pod(k, ns, node["pod"])  # type: ignore[index]
            pid = self.container_pid(p, node["container"], False)  # type: ignore[index]
            links = proc_ns_links(pid)
            problems = namespace_problems("node debugger vs host", links, {kind: host_ns()[kind] for kind in ("pid", "net", "ipc")})
            host_root, mounted = os.stat("/"), os.stat(f"/proc/{pid}/root/host")
            if (host_root.st_dev, host_root.st_ino) != (mounted.st_dev, mounted.st_ino):
                problems.append("/host in the node debugger is not the host root")
            check(not problems, "; ".join(problems))
            return {"pid": pid, "namespaces": links}

        self.record(slot, "node debugger runs in host PID/net/IPC namespaces with / at /host", node_host_ns)

    def container_pid(self, pod: dict[str, Any], container: str, ephemeral: bool) -> int:
        uid = pod["metadata"]["uid"]
        cid = container_id(pod, container, ephemeral)
        check(cid is not None, f"no rustkube containerID for {container!r} in pod status")
        for entry in pathlib.Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                hit = cgroup_pod_ctr((entry / "cgroup").read_text(encoding="utf-8"))
            except OSError:
                continue
            if hit == (uid, cid):
                return int(entry.name)
        raise VerificationError(f"no live process of container {container!r} (ctr-{cid}) in pod {uid}")

    def ns_links(self, pod: dict[str, Any], container: str, ephemeral: bool) -> dict[str, str]:
        return proc_ns_links(self.container_pid(pod, container, ephemeral))


def proc_ns_links(pid: int | str) -> dict[str, str]:
    return {kind: os.readlink(f"/proc/{pid}/ns/{kind}") for kind in ("pid", "net", "ipc")}


def host_ns() -> dict[str, str]:
    return proc_ns_links(1)


def run(args: argparse.Namespace) -> dict[str, Any]:
    slots = parse_slots(args.kubectl)
    kubectls = {}
    for slot in slots:
        path, version = resolve_kubectl(slot)
        kubectls[slot] = (path, version)
    run_dir = pathlib.Path(tempfile.mkdtemp(prefix="rk-kdebug-", dir=args.work_dir))
    server = (RealServer if args.node_local else Server)(args, run_dir)
    gate = Gate(args, server, run_dir)
    report: dict[str, Any] = {"gate": GATE, "mode": gate.mode, "run_dir": str(run_dir), "kubectl": {}}
    t0 = time.monotonic()
    try:
        server.start()
        first = next(iter(kubectls.values()))[0]
        gate.wait_ready(Kubectl(first, server.kubeconfig, run_dir / "kcache", "probe"))
        for slot, (path, version) in kubectls.items():
            report["kubectl"][slot] = {"version": version, "sha256": sha256_file(path)}
            k = Kubectl(path, server.kubeconfig, run_dir / f"kcache-{slot}", slot)
            client = k.run("version", "--client", "-o", "json")
            got = json.loads(client.stdout)["clientVersion"]["gitVersion"] if client.returncode == 0 else None
            check(got == version, f"kubectl slot {slot} reports {got!r}, pinned {version!r}")
            log(f"== kubectl {version} ==")
            gate.run_slot(slot, k)
    except (VerificationError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, OSError) as e:
        gate.failures.append(f"setup: {e}")
        log(f"FAIL setup: {e}")
    finally:
        server.stop()
        report["server"] = server.info
        if not gate.failures and not args.keep:
            shutil.rmtree(run_dir, ignore_errors=True)
            report["run_dir_removed"] = True
    report.update(
        checks=gate.checks, failures=gate.failures, verdict=verdict(gate.mode, gate.failures),
        elapsed_s=round(time.monotonic() - t0, 1),
    )  # fmt: skip
    if gate.mode == "fake-runtime":
        report["not_proven"] = [
            "container start-up of ephemeral / copy / node debugger containers (fake runtime runs nothing)",
            "debug -it --target attach and PID-namespace visibility (needs --node-local)",
        ]
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--fake-runtime", action="store_true", help="unprivileged API-level run (default; reports API-PASS)")
    mode.add_argument("--node-local", action="store_true", help="root on a real node: real containers + namespace checks (reports PASS)")
    p.add_argument("--bin-dir", default=str(REPO_ROOT / "target" / "release"), help="dir with the release rustkube-server-single (default: target/release)")
    p.add_argument("--kubectl", default=",".join(DEFAULT_SLOTS), help="pinned kubectl slots (default: 1.36,1.37,1.38)")
    p.add_argument("--work-dir", default=None, help="parent of the per-run directory (default: $TMPDIR)")
    p.add_argument("--startup-timeout", type=float, default=90.0)
    p.add_argument("--pod-timeout", type=float, default=60.0, help="seconds to wait for a pod / container to run")
    p.add_argument("--cgroup-root", default="/sys/fs/cgroup", help="node-local: cgroup v2 root for the run's parent")
    p.add_argument("--cni-bin-dir", default=None, help="node-local: existing CNI plugin dir (default: download pinned plugins)")
    p.add_argument("--report", default=None, help="also write the JSON report here")
    p.add_argument("--keep", action="store_true", help="keep the run directory even on success")
    args = p.parse_args(argv)
    check(args.startup_timeout > 0 and args.pod_timeout > 0, "timeouts must be positive")
    return args


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        report = run(args)
    except VerificationError as e:
        log(f"FAIL: {e}")
        return 2
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.report:
        pathlib.Path(args.report).write_text(text + "\n", encoding="utf-8")
    log(f"RESULT: {report['verdict']} ({report['mode']}, {sum(c['ok'] for c in report['checks'])}/{len(report['checks'])} checks, {report['elapsed_s']}s)")
    return 0 if report["verdict"] != VERDICT_FAIL else 1


def load_tests(loader: Any, standard_tests: Any, pattern: Any) -> Any:
    """`python3 -m unittest tools/kubectl-debug/test_kubectl_debug.py` runs the unit suite."""
    spec = importlib.util.spec_from_file_location("kdebug_test_unit", pathlib.Path(__file__).with_name("test_unit.py"))
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    standard_tests.addTests(loader.loadTestsFromModule(mod))
    return standard_tests


if __name__ == "__main__":
    sys.exit(main())
