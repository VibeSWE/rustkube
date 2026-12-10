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
  root at `/host`, and `kubectl debug -it --target` attaches over a real
  PTY: a fresh nonce typed after attach is echoed back by the debugger
  (impossible through kubectl's log fallback) together with the live
  `interactive` container's own `/proc/self/ns/pid` — which must be the
  target container's PID namespace (read from the host's `/proc`), not the
  host's — and the target's slot-unique marker process. Only this mode can report `PASS`, and only when all three
  required kubectl slots (1.36, 1.37, 1.38) ran; fewer slots report
  `PARTIAL-PASS` (`counts_for_gate: false`).

Teardown is verified: an early / non-zero / forced server exit, a process
left in the server's group, a managed-runtime process (its anchor leads its
OWN process group) outliving the server, a cgroup or runtime-dir cleanup
error, a mount surviving beneath the run directory, a run directory whose
entry no longer names the pinned `(st_dev, st_ino)` (never removed then),
or one that still exists after removal is a failure (`FAIL`). Survivors are
terminated and reaped; the runtime dir is never removed while one lives.
SIGTERM / SIGINT to the harness run the same verified teardown; they are
deferred across child creation + registration and across the teardown, so
no child is ever orphaned.

Runtime verdicts never rely on Python `assert` (safe under
`PYTHONOPTIMIZE=1` / `-OO`). The JSON report goes to stdout (and
`--report`).
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.util
import json
import os
import pathlib
import pty
import re
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, NamedTuple

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
COREDNS_STOCK = REPO_ROOT / "tools" / "coredns-stock" / "test_coredns_stock.py"

GATE = "test-kubectl-debug"
# argparse description: an explicit constant, not `__doc__` (None under `-OO`).
DESCRIPTION = "Phase-3 S test-gate test-kubectl-debug: kubectl debug (ephemeral container, --copy-to, node/<name>)."
# The graph's gate requires every one of these kubectl slots.
REQUIRED_SLOTS = ("1.36", "1.37", "1.38")
DEFAULT_SLOTS = REQUIRED_SLOTS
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
# The target's long-lived process is BusyBox `sh` itself: `$0` of `sh -c`
# carries the marker into `/proc/<pid>/cmdline` (and `ps -o args`), and
# every program runs under its real applet name (BusyBox dispatches applets
# by argv[0], so `exec -a <marker> sleep` exits 127 "applet not found").
# `sleep` is not the script's last command, so `sh` never execs it away.
# The marker is unique per slot namespace AND per run (see [`target_marker`],
# Astra R2 #8): the target pods of earlier slots keep running, so a fixed
# marker would also be visible from a debugger in the wrong slot's pod.
TARGET_MARKER_PREFIX = "rk-kdebug-target"
TARGET_SLEEP_S = 100000
# `kubectl debug -it --target`: the debugger reports whether its stdin is a
# TTY and its OWN PID namespace (`readlink /proc/self/ns/pid`), then echoes
# every line it reads (after listing processes) — bound to that TTY flag
# and namespace — until the quit token. The echo of a fresh nonce sent over
# the PTY after attach can only come from a live interactive attach, never
# from kubectl's log-streaming fallback; the namespace it carries is the
# live `interactive` container's, compared against the target container's.
ATTACH_PREFIX = "ATTACH_ECHO:"
ATTACH_QUIT = "rk-kdebug-quit"
ATTACH_SCRIPT = (
    "if [ -t 0 ]; then t=tty; else t=notty; fi; "
    "n=$(readlink /proc/self/ns/pid); "
    "while IFS= read -r tok; do "
    f'case "$tok" in *{ATTACH_QUIT}*) exit 0;; esac; '
    "ps -o pid,args; "
    f'printf "{ATTACH_PREFIX}%s:%s:%s\\n" "$tok" "$t" "$n"; '
    "done"
)
PIDNS_RE = re.compile(r"pid:\[\d+\]")
ATTACH_FALLBACK_TEXT = "falling back to streaming logs"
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
VERDICT_PARTIAL_PASS = "PARTIAL-PASS"
VERDICT_API_PASS = "API-PASS"
VERDICT_FAIL = "FAIL"
# Seconds the server gets to exit after SIGTERM before SIGKILL (a failure).
SERVER_STOP_TIMEOUT_S = 60.0


class VerificationError(RuntimeError):
    """Explicit gate failure (never elided by `PYTHONOPTIMIZE=1`)."""


class HarnessInterrupted(BaseException):
    """SIGTERM / SIGINT to the harness, raised from the signal handler so the
    `try` / `finally` verified teardown always runs (a `BaseException`, like
    `KeyboardInterrupt`, so no check's `except` swallows it)."""

    def __init__(self, signum: int) -> None:
        super().__init__(signal.Signals(signum).name)
        self.signum = signum


HARNESS_SIGNALS = (signal.SIGTERM, signal.SIGINT)


class SignalState:
    """Shared by the handler of [`install_signal_handlers`] and every
    [`Deferred`] critical section (Astra R2 #7)."""

    def __init__(self) -> None:
        self.depth = 0  # open `Deferred` sections
        self.interrupted: int | None = None  # the first SIGTERM / SIGINT
        self.pending: int | None = None  # deferred, not yet raised


SIG_STATE = SignalState()


def install_signal_handlers() -> Callable[[], None]:
    """The FIRST SIGTERM / SIGINT becomes [`HarnessInterrupted`]: raised at
    once, or — inside a [`Deferred`] section (child creation + registration,
    teardown and reaping) — recorded and raised only when the outermost
    section ends, so a signal can never fall between `Popen` and the
    registration of the child it created. Later signals are only noted:
    they never cut the teardown short. Dispositions stay a Python handler
    (never `SIG_IGN`, which children would inherit across `exec`). Returns
    a restorer."""
    global SIG_STATE
    previous = {s: signal.getsignal(s) for s in HARNESS_SIGNALS}
    state = SIG_STATE = SignalState()

    def handler(signum: int, _frame: Any) -> None:
        if state.interrupted is not None:
            return  # already interrupted: the verified teardown runs
        state.interrupted = signum
        if state.depth > 0:
            state.pending = signum
            return
        raise HarnessInterrupted(signum)

    for s in HARNESS_SIGNALS:
        signal.signal(s, handler)

    def restore() -> None:
        for s, h in previous.items():
            signal.signal(s, h)

    return restore


class Deferred:
    """Critical section: a SIGTERM / SIGINT arriving inside is held. With
    `raise_pending` the outermost section raises it as
    [`HarnessInterrupted`] on exit (after the body registered whatever it
    created); without, it stays in [`SIG_STATE`] for the caller."""

    def __init__(self, raise_pending: bool = True) -> None:
        self.raise_pending = raise_pending
        self.state = SIG_STATE

    def __enter__(self) -> Deferred:
        self.state = SIG_STATE
        self.state.depth += 1
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        st = self.state
        st.depth -= 1
        if st.depth == 0 and self.raise_pending and st.pending is not None:
            signum, st.pending = st.pending, None
            raise HarnessInterrupted(signum) from exc
        return False


def shielded(fn: Callable[[], Any]) -> Any:
    """Runs `fn` (the teardown) to completion inside a [`Deferred`] section
    that never raises. A first signal landing before the section is open
    (the only point where it can still raise) is caught and `fn` is simply
    started again — nothing ran yet. The interruption stays recorded in
    [`SIG_STATE`]."""
    while True:
        try:
            with Deferred(raise_pending=False):
                return fn()
        except HarnessInterrupted:
            continue


def set_child_subreaper() -> bool:
    """`PR_SET_CHILD_SUBREAPER`: processes orphaned below the harness (the
    managed runtime after a forced server kill) re-parent to it, so their
    exits are observed and reaped here. Best effort (`False` if refused)."""
    try:
        import ctypes  # noqa: PLC0415

        libc = ctypes.CDLL(None, use_errno=True)
        return int(libc.prctl(36, 1, 0, 0, 0)) == 0  # PR_SET_CHILD_SUBREAPER
    except (OSError, AttributeError):
        return False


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


def verdict(mode: str, failures: list[str], completed_slots: list[str] | tuple[str, ...]) -> str:
    """`PASS` only for a failure-free `--node-local` run that completed every
    [`REQUIRED_SLOTS`] kubectl slot; a node-local run of fewer slots is
    `PARTIAL-PASS`, the fake runtime at most `API-PASS`."""
    if failures:
        return VERDICT_FAIL
    if mode != "node-local":
        return VERDICT_API_PASS
    if set(REQUIRED_SLOTS) <= set(completed_slots):
        return VERDICT_PASS
    return VERDICT_PARTIAL_PASS


def counts_for_gate(v: str) -> bool:
    """Only a full `PASS` satisfies the graph's `test-kubectl-debug` gate."""
    return v == VERDICT_PASS


def target_marker(ns: str, run_nonce: str) -> str:
    """The target process marker of slot namespace `ns` in this run: unique
    per slot (earlier slots' target pods keep running) and per run."""
    check(re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", ns) is not None, f"bad namespace {ns!r}")
    check(re.fullmatch(r"[0-9a-f]{8,}", run_nonce) is not None, f"bad run nonce {run_nonce!r}")
    return f"{TARGET_MARKER_PREFIX}-{ns}-{run_nonce}"


def target_command(marker: str, seconds: int = TARGET_SLEEP_S) -> list[str]:
    """The target container's command: `marker` is `$0` of the long-lived
    BusyBox `sh` (see [`TARGET_MARKER_PREFIX`])."""
    check(marker.startswith(TARGET_MARKER_PREFIX + "-") and re.fullmatch(r"[-0-9a-z]+", marker) is not None,
          f"bad target marker {marker!r}")  # fmt: skip
    return ["sh", "-c", f"sleep {int(seconds)}; exit 0", marker]


def attach_debug_args(ns: str, container: str) -> list[str]:
    """`kubectl debug -it --target` running [`ATTACH_SCRIPT`] (no `--quiet`,
    no `--attach=false`: kubectl must attach a TTY to the debugger)."""
    return [
        "debug", "target", "-n", ns, "-it", f"--image={DEBUG_IMAGE}", f"--target={TARGET_CONTAINER}",
        f"--container={container}", "--profile=general", "--", "sh", "-c", ATTACH_SCRIPT,
    ]  # fmt: skip


def attach_echoes(output: str, nonce: str) -> list[tuple[str, str]]:
    """`(tty|notty, pid-namespace link)` of every [`ATTACH_SCRIPT`] echo of
    `nonce` in a PTY transcript."""
    rx = re.compile(re.escape(f"{ATTACH_PREFIX}{nonce}:") + r"(tty|notty)\b(?::([^\s:]*(?::\[\d+\])?))?")
    return [(m.group(1), m.group(2) or "") for m in rx.finditer(output)]


def attach_problems(output: str, nonce: str, marker: str, target_pidns: str, host_pidns: str) -> list[str]:
    """The PTY transcript of an interactive attach must carry the debugger's
    echo of `nonce` from a TTY stdin, reporting the live `interactive`
    container's own PID namespace, which must be exactly the target
    container's (`target_pidns`, read from the host's `/proc`) and NOT the
    host's (`host_pidns`); and the target's unique `marker` process must be
    visible. kubectl's log fallback (static output, no stdin) fails."""
    out = []
    if not re.fullmatch(r"[0-9a-f]{16,}", nonce):
        out.append(f"attach nonce {nonce!r} is not a fresh random token")
    echoes = attach_echoes(output, nonce)
    tty = [ns for t, ns in echoes if t == "tty"]
    if not tty:
        if echoes:
            out.append("the debugger's stdin was not a TTY (kubectl debug -t did not allocate one)")
        else:
            out.append(f"the debugger never echoed the nonce sent over the PTY (no {ATTACH_PREFIX}{nonce}:tty)")
    if not PIDNS_RE.fullmatch(target_pidns or ""):
        out.append(f"target container PID namespace {target_pidns!r} unknown")
    if not PIDNS_RE.fullmatch(host_pidns or ""):
        out.append(f"host PID namespace {host_pidns!r} unknown")
    elif target_pidns == host_pidns:
        out.append(f"the target container runs in the host PID namespace {host_pidns}")
    for got in sorted(set(tty)):
        if not PIDNS_RE.fullmatch(got):
            out.append(f"the interactive debugger did not report its PID namespace (got {got!r})")
        elif got == host_pidns:
            out.append(f"the interactive debugger runs in the host PID namespace {got}")
        elif got != target_pidns:
            out.append(f"the interactive debugger's PID namespace {got} is not the target container's {target_pidns}")
    if ATTACH_FALLBACK_TEXT in output:
        out.append("kubectl fell back to streaming logs instead of attaching")
    if not marker.startswith(TARGET_MARKER_PREFIX + "-"):
        out.append(f"target marker {marker!r} is not a per-slot marker")
    elif marker not in output:
        out.append(f"target process {marker} not visible from the attached debugger")
    return out


def unescape_mount_field(field: str) -> str:
    """`/proc/self/mounts` octal escapes (`\\040` space, `\\011`, `\\012`, `\\134`)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def mounts_under(root: str, mounts_text: str) -> list[str]:
    """Mount points at or beneath the canonical directory `root`."""
    root = root.rstrip("/") or "/"
    prefix = root if root == "/" else root + "/"
    out = []
    for line in mounts_text.splitlines():
        fields = line.split(" ")
        if len(fields) < 2:
            continue
        mp = unescape_mount_field(fields[1])
        if mp == root or mp.startswith(prefix):
            out.append(mp)
    return out


def read_self_mounts() -> str:
    return pathlib.Path("/proc/self/mounts").read_text(encoding="utf-8", errors="replace")


DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def parent_trust_problems(mode: int, uid: int, euid: int) -> list[str]:
    """A parent the run may create its private directory in: a directory
    owned by us or root, not group/other-writable unless sticky (`/tmp`) —
    nobody else can then rename, replace or remove our entry in it."""
    out = []
    if not stat.S_ISDIR(mode):
        out.append("not a directory")
    if uid not in (euid, 0):
        out.append(f"owned by uid {uid} (neither us nor root)")
    if mode & (stat.S_IWGRP | stat.S_IWOTH) and not mode & stat.S_ISVTX:
        out.append(f"group/other-writable without the sticky bit (mode {stat.S_IMODE(mode):o})")
    return out


class PinnedDir:
    """A private (`0700`) directory created by this run and pinned at
    creation (Astra R2 #5): the trusted parent is opened `O_DIRECTORY`, the
    entry is created with `mkdirat` (never reused) and re-opened
    `O_DIRECTORY | O_NOFOLLOW` through the parent fd, and its
    `(st_dev, st_ino)` is recorded. Both fds stay open for the run.

    Cleanup ([`remove_dir_verified`]) re-checks the entry WITHOUT following
    symlinks against the pinned identity (and that the pathname every other
    party uses still names it) and refuses when it was swapped; removal then
    goes only through the pinned fds (`unlinkat` / `rmdirat`, never
    descending a symlink or a different filesystem), so a swapped entry can
    never redirect it outside the run."""

    def __init__(self, parent: str, parent_fd: int, name: str, fd: int) -> None:
        self.parent, self.parent_fd, self.name, self.fd = parent, parent_fd, name, fd
        pst, st = os.fstat(parent_fd), os.fstat(fd)
        self.parent_id = (pst.st_dev, pst.st_ino)
        self.dev, self.ino = st.st_dev, st.st_ino
        self.removed = False

    @property
    def path(self) -> str:
        return os.path.join(self.parent, self.name)

    def __fspath__(self) -> str:
        return self.path

    def __repr__(self) -> str:
        return f"PinnedDir({self.path!r}, dev={self.dev}, ino={self.ino})"

    @classmethod
    def create(cls, parent: str | os.PathLike[str], prefix: str) -> PinnedDir:
        real = os.path.realpath(parent)
        pfd = os.open(real, DIR_OPEN_FLAGS)
        try:
            pst = os.fstat(pfd)
            problems = parent_trust_problems(pst.st_mode, pst.st_uid, os.geteuid())
            check(not problems, f"untrusted parent {real} for the run directory: {'; '.join(problems)}")
            for _ in range(64):
                name = prefix + secrets.token_hex(6)
                try:
                    os.mkdir(name, 0o700, dir_fd=pfd)
                    break
                except FileExistsError:
                    continue
            else:
                raise VerificationError(f"cannot create a fresh {prefix}* directory in {real}")
            fd = os.open(name, DIR_OPEN_FLAGS, dir_fd=pfd)
            try:
                os.fchmod(fd, 0o700)
                st = os.fstat(fd)
                check(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700, f"{real}/{name} is not ours / 0700")
                return cls(real, pfd, name, fd)
            except BaseException:
                os.close(fd)
                raise
        except BaseException:
            os.close(pfd)
            raise

    def identity_problems(self) -> list[str]:
        """`[]` while the directory entry (looked up through the pinned parent
        fd, no symlink follow) and the canonical pathname both still name the
        pinned `(st_dev, st_ino)`."""
        want = (self.dev, self.ino)
        try:
            st = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return [f"{self.path}: the directory entry is gone (pinned {want})"]
        if stat.S_ISLNK(st.st_mode):
            return [f"{self.path} was replaced by a symlink (to {os.readlink(self.name, dir_fd=self.parent_fd)!r})"]
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != want:
            return [f"{self.path} was replaced: entry is {(st.st_dev, st.st_ino)}, pinned {want}"]
        out = []
        try:
            pst = os.stat(self.parent)
            if (pst.st_dev, pst.st_ino) != self.parent_id:
                out.append(f"{self.parent} no longer names the pinned parent directory")
            lst = os.lstat(self.path)
            if (lst.st_dev, lst.st_ino) != want or os.path.realpath(self.path) != self.path:
                out.append(f"the pathname {self.path} no longer names the pinned directory")
        except OSError as e:
            out.append(f"cannot re-check {self.path}: {e}")
        return out

    def entry_exists(self) -> bool:
        try:
            os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def remove_tree(self) -> None:
        """Empties the pinned directory through its fd, then removes the
        entry (re-verified first) from the pinned parent."""
        remove_contents_at(self.fd, self.dev)
        problems = self.identity_problems()
        if problems:
            raise OSError(errno.ESTALE, "; ".join(problems))
        os.rmdir(self.name, dir_fd=self.parent_fd)

    def close(self) -> None:
        for fd in (self.fd, self.parent_fd):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fd = self.parent_fd = -1


def remove_contents_at(dfd: int, dev: int) -> None:
    """Removes everything inside the directory `dfd` with `*at` calls only:
    a symlink is unlinked (never followed), a subdirectory is opened
    `O_NOFOLLOW` and must be the entry just seen and on the same filesystem
    `dev` (a mount point is never descended). Lists through a FRESH
    `openat(dfd, ".")` each pass (a long-lived directory fd can serve a
    stale first `getdents`, e.g. on btrfs) until a pass finds nothing."""
    for _ in range(64):
        lfd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=dfd)
        try:
            with os.scandir(lfd) as it:
                names = [e.name for e in it]
        finally:
            os.close(lfd)
        if not names:
            return
        remove_entries_at(dfd, dev, names)


def remove_entries_at(dfd: int, dev: int, names: list[str]) -> None:
    for name in names:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode):
            os.unlink(name, dir_fd=dfd)
            continue
        if st.st_dev != dev:
            raise OSError(errno.EXDEV, f"{name!r} is on another filesystem (a mount point); not descending")
        cfd = os.open(name, DIR_OPEN_FLAGS, dir_fd=dfd)
        try:
            cst = os.fstat(cfd)
            if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
                raise OSError(errno.ESTALE, f"{name!r} changed while being removed")
            remove_contents_at(cfd, dev)
        finally:
            os.close(cfd)
        os.rmdir(name, dir_fd=dfd)


def remove_dir_verified(
    d: PinnedDir,
    what: str,
    read_mounts: Callable[[], str] = read_self_mounts,
    remove_tree: Callable[[], None] | None = None,
    guard: Callable[[], list[str]] | None = None,
) -> list[str]:
    """Removes the pinned directory `d`. Refused (nothing is touched) when
    its entry no longer names the pinned `(st_dev, st_ino)` (e.g. swapped
    for a symlink to an unrelated directory), when `guard` reports problems
    (e.g. managed-runtime processes still alive), or when a mount survives
    beneath it. `[]` only when the directory is really gone."""
    if d.removed:
        return []
    problems = d.identity_problems()
    if problems:
        return [f"{what}: {p}; refusing to remove anything" for p in problems]
    if guard is not None:
        blocked = guard()
        if blocked:
            return [f"{what}: {b}; refusing to remove {d.path}" for b in blocked]
    try:
        left = mounts_under(d.path, read_mounts())
    except OSError as e:
        return [f"{what}: cannot read /proc/self/mounts ({e}); refusing to remove {d.path}"]
    if left:
        return [f"{what}: mounts survive beneath {d.path}: {left}; refusing to remove it"]
    failures = []
    try:
        (remove_tree or d.remove_tree)()
    except OSError as e:
        failures.append(f"{what}: removing {d.path} failed: {e}")
    if d.entry_exists():
        failures.append(f"{what}: {d.path} still exists after removal")
    else:
        d.removed = True
        d.close()
    return failures


def remove_cgroup_tree(cg: pathlib.Path) -> list[str]:
    """Removes the run's cgroup parent and any (empty) child cgroups left
    under it, deepest first; anything that cannot be removed is a failure."""
    if not cg.exists():
        return []
    failures = []
    for root, dirs, _ in os.walk(cg, topdown=False):
        for d in dirs:
            try:
                (pathlib.Path(root) / d).rmdir()
            except OSError as e:
                failures.append(f"cgroup {pathlib.Path(root) / d} not removed: {e}")
    try:
        cg.rmdir()
    except OSError as e:
        failures.append(f"cgroup {cg} not removed: {e}")
    if cg.exists() and not failures:
        failures.append(f"cgroup {cg} still exists")
    return failures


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


class ProcStat(NamedTuple):
    """The `/proc/<pid>/stat` fields the harness pins processes by."""

    pid: int
    state: str
    ppid: int
    pgid: int
    starttime: int  # clock ticks since boot: (pid, starttime) never repeats


def parse_proc_stat(pid: int, text: str) -> ProcStat | None:
    """`/proc/<pid>/stat` (`comm` may contain spaces / parens: split after
    the LAST `)`)."""
    rest = text[text.rfind(")") + 1:].split()
    if len(rest) < 20:
        return None
    try:
        return ProcStat(pid, rest[0], int(rest[1]), int(rest[2]), int(rest[19]))
    except ValueError:
        return None


def read_proc_stat(pid: int, proc_root: str = "/proc") -> ProcStat | None:
    try:
        text = pathlib.Path(proc_root, str(pid), "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return parse_proc_stat(pid, text)


def proc_alive(st: ProcStat | None) -> bool:
    """Running or stopped, not a zombie (`Z`) / dead (`X`) entry."""
    return st is not None and st.state not in ("Z", "X", "x")


def proc_cmdline(pid: int, proc_root: str = "/proc") -> list[str]:
    try:
        raw = pathlib.Path(proc_root, str(pid), "cmdline").read_bytes()
    except OSError:
        return []
    return [a.decode("utf-8", errors="replace") for a in raw.split(b"\0") if a]


def proc_cgroup(pid: int, proc_root: str = "/proc") -> str:
    """The cgroup v2 path (`0::<path>`) of `pid`, `""` if unknown."""
    try:
        text = pathlib.Path(proc_root, str(pid), "cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:].strip()
    return ""


def all_pids(proc_root: str = "/proc") -> list[int]:
    try:
        return [int(n) for n in os.listdir(proc_root) if n.isdigit()]
    except OSError:
        return []


def try_reap(pid: int) -> None:
    """Reaps `pid` if it is OUR exited child (e.g. re-parented to the
    harness as [`set_child_subreaper`]); a no-op otherwise."""
    try:
        os.waitpid(pid, os.WNOHANG)
    except (ChildProcessError, OSError):
        pass


class Pinned:
    """A process pinned by `(pid, starttime)` plus a `pidfd` (signals go
    through the pidfd: a recycled pid is never hit)."""

    def __init__(self, st: ProcStat, pidfd: int | None, argv: list[str]) -> None:
        self.st, self.pidfd, self.argv = st, pidfd, argv

    @classmethod
    def open(cls, pid: int, proc_root: str = "/proc") -> Pinned | None:
        st = read_proc_stat(pid, proc_root)
        if not proc_alive(st):
            return None
        pidfd = None
        if proc_root == "/proc" and hasattr(os, "pidfd_open"):
            try:
                pidfd = os.pidfd_open(pid)
            except OSError:
                return None  # exited meanwhile
            again = read_proc_stat(pid, proc_root)
            if again is None or again.starttime != st.starttime:  # type: ignore[union-attr]
                os.close(pidfd)
                return None
        return cls(st, pidfd, proc_cmdline(pid, proc_root))  # type: ignore[arg-type]

    def current(self, proc_root: str = "/proc") -> ProcStat | None:
        st = read_proc_stat(self.st.pid, proc_root)
        return st if st is not None and st.starttime == self.st.starttime else None

    def alive(self, proc_root: str = "/proc") -> bool:
        return proc_alive(self.current(proc_root))

    def signal(self, sig: int) -> None:
        try:
            if self.pidfd is not None and hasattr(signal, "pidfd_send_signal"):
                signal.pidfd_send_signal(self.pidfd, sig)
            elif self.alive():
                os.kill(self.st.pid, sig)
        except (ProcessLookupError, OSError):
            pass

    def close(self) -> None:
        if self.pidfd is not None:
            try:
                os.close(self.pidfd)
            except OSError:
                pass
            self.pidfd = None

    def describe(self) -> str:
        return f"pid {self.st.pid} (pgid {self.st.pgid}) {' '.join(self.argv)[:160]!r}"


def runtime_member_matches(argv: list[str], cgroup: str, rt_dir: str, cgroup_rel: str | None) -> bool:
    """Whether a process belongs to this run's managed runtime: its argv
    carries `--run-dir <rt_dir>` (`rustkube-anchor -- rustkube-rt --run-dir
    ...` and every rt generation; `rt_dir` is the run's private, freshly
    created runtime dir), or its cgroup is the run's `--rt-cgroup-parent`
    (`cgroup_rel`, relative to the cgroup2 root) or beneath it."""
    if any(a == "--run-dir" and b == rt_dir for a, b in zip(argv, argv[1:])):
        return True
    if cgroup_rel:
        rel = cgroup_rel.rstrip("/")
        return cgroup == rel or cgroup.startswith(rel + "/")
    return False


class ManagedRuntimeWatch:
    """The managed runtime of `--spawn-runtime` lives OUTSIDE the server's
    process group: `rustkube-anchor` is spawned as the leader of its own
    group (`process_group(0)` in `crates/rustkube-server-single/src/
    managed_rt.rs`), inherited by every `rustkube-rt` generation, and the
    containers live in the run's cgroup. Killing the server's group (a
    forced stop) therefore never reaches it (Astra R2 #6).

    The watch pins every member — a process [`runtime_member_matches`], or
    in the process group of a pinned member — by `(pid, starttime)` and a
    pidfd, before the server is stopped and again after; whatever outlives
    the server is terminated (`SIGTERM` to every member and group, then
    `SIGKILL` + `cgroup.kill`), observed to exit, and reaped when it was
    re-parented to the harness. [`ManagedRuntimeWatch.alive_problems`] guards
    the runtime dir's removal."""

    def __init__(
        self,
        matches: Callable[[list[str], str], bool],
        cgroups: list[pathlib.Path] | tuple[pathlib.Path, ...] = (),
        proc_root: str = "/proc",
        grace: float = 5.0,
        confirm: float = 10.0,
    ) -> None:
        self.matches, self.cgroups, self.proc_root = matches, list(cgroups), proc_root
        self.grace, self.confirm = grace, confirm
        self.pinned: dict[int, Pinned] = {}
        self.ever: dict[int, str] = {}  # pid -> description (report)
        self.terminated: list[str] = []

    def scan(self) -> list[Pinned]:
        """Pins every new member; drops (and reaps) exited ones; returns
        the live members."""
        groups = {p.st.pgid for p in self.pinned.values() if p.alive(self.proc_root)} - self.foreign_groups()
        for pid in all_pids(self.proc_root):
            if pid == os.getpid():
                continue
            known = self.pinned.get(pid)
            st = read_proc_stat(pid, self.proc_root)
            if not proc_alive(st):
                continue
            if known is not None and known.st.starttime == st.starttime:  # type: ignore[union-attr]
                continue
            member = st.pgid in groups or self.matches(proc_cmdline(pid, self.proc_root), proc_cgroup(pid, self.proc_root))  # type: ignore[union-attr]
            if not member:
                continue
            p = Pinned.open(pid, self.proc_root)
            if p is None:
                continue
            if known is not None:
                known.close()
            self.pinned[pid] = p
            self.ever.setdefault(pid, p.describe())
        live = []
        for pid, p in list(self.pinned.items()):
            if p.alive(self.proc_root):
                live.append(p)
            else:
                try_reap(pid)
                p.close()
                del self.pinned[pid]
        return live

    def signal_all(self, sig: int) -> None:
        live = self.scan()
        for p in live:
            p.signal(sig)
        # A live, identity-verified member holds its pgid: the group cannot
        # have been recycled.
        for pgid in sorted({p.st.pgid for p in live if p.alive(self.proc_root)} - self.foreign_groups()):
            try:
                os.killpg(pgid, sig)
            except (ProcessLookupError, PermissionError):
                pass

    @staticmethod
    def foreign_groups() -> set[int]:
        """Process groups never signalled as a whole: the harness's own
        (and init's / the kernel's)."""
        return {0, 1, os.getpgrp()}

    def kill_cgroups(self) -> None:
        for cg in self.cgroups:
            try:
                (cg / "cgroup.kill").write_text("1", encoding="utf-8")
            except OSError:
                pass

    def wait_gone(self, timeout: float, resignal: int | None = None) -> bool:
        end = time.monotonic() + timeout
        while True:
            live = self.scan()
            if not live:
                return True
            if time.monotonic() >= end:
                return False
            if resignal is not None:
                self.signal_all(resignal)
            time.sleep(0.05)

    def terminate(self) -> list[str]:
        """`SIGTERM`, then (past `grace`) `SIGKILL` + `cgroup.kill`, until no
        member is alive; a member that survives `confirm` is a failure."""
        live = self.scan()
        if not live:
            return []
        self.terminated += [p.describe() for p in live]
        self.signal_all(signal.SIGTERM)
        if not self.wait_gone(self.grace):
            self.kill_cgroups()
            self.signal_all(signal.SIGKILL)
            self.wait_gone(self.confirm, resignal=signal.SIGKILL)
        left = self.scan()
        return [f"managed runtime process survived SIGKILL: {p.describe()}" for p in left]

    def alive_problems(self) -> list[str]:
        return [f"managed runtime process still alive: {p.describe()}" for p in self.scan()]

    def report(self) -> dict[str, Any]:
        return {"pinned": sorted(self.ever.values()), "terminated": list(self.terminated)}

    def close(self) -> None:
        for p in self.pinned.values():
            p.close()
        self.pinned.clear()


# Every child the harness starts (see [`spawn`]): `(proc, own_group)`.
CHILDREN: list[tuple[subprocess.Popen[Any], bool]] = []


def spawn(argv: list[str], register: Callable[[subprocess.Popen[Any]], None] | None = None, **kw: Any) -> subprocess.Popen[Any]:
    """`Popen` + registration inside one [`Deferred`] section: a SIGTERM /
    SIGINT arriving while the child is being created is raised only after
    it is registered (in [`CHILDREN`] and through `register`, e.g.
    `Server.proc`), so teardown always sees it (Astra R2 #7)."""
    with Deferred():
        proc = subprocess.Popen(argv, **kw)
        CHILDREN.append((proc, bool(kw.get("start_new_session") or kw.get("process_group") == 0)))
        if register is not None:
            register(proc)
    return proc


def forget_child(proc: subprocess.Popen[Any]) -> None:
    CHILDREN[:] = [(p, g) for p, g in CHILDREN if p is not proc]


def kill_child(proc: subprocess.Popen[Any], own_group: bool) -> int:
    """SIGKILLs (the group of) a still-unreaped child, then reaps it."""
    if proc.returncode is None:
        try:
            if own_group:
                os.killpg(proc.pid, signal.SIGKILL)  # unreaped leader: pgid not recyclable
            else:
                proc.kill()
        except ProcessLookupError:
            pass
    rc = proc.wait()
    forget_child(proc)
    return rc


def reap_children() -> list[str]:
    """Teardown's last step: every registered child still alive is killed
    and reaped — a failure, since every check waits for its own children."""
    failures = []
    for proc, own_group in list(CHILDREN):
        if proc.poll() is None:
            failures.append(f"child {proc.pid} ({' '.join(map(str, proc.args))[:120]!r}) still running at teardown; killed")
            kill_child(proc, own_group)
        forget_child(proc)
    return failures


def run_child(
    argv: list[str], timeout: float, env: dict[str, str] | None = None, input: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """`subprocess.run(capture_output=True, text=True)` through [`spawn`]:
    on a timeout or an interrupt the child is killed and reaped before the
    exception propagates."""
    proc = spawn(
        argv, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    )  # fmt: skip
    try:
        out, err = proc.communicate(input, timeout=timeout)
    except BaseException:
        shielded(lambda: kill_child(proc, False))
        raise
    forget_child(proc)
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


class Kubectl:
    """One pinned kubectl binary bound to the run's kubeconfig / cache dir."""

    def __init__(self, binary: pathlib.Path, kubeconfig: pathlib.Path, cache_dir: pathlib.Path, slot: str) -> None:
        self.binary, self.kubeconfig, self.cache_dir, self.slot = binary, kubeconfig, cache_dir, slot

    def argv(self, *args: str) -> list[str]:
        return [str(self.binary), f"--kubeconfig={self.kubeconfig}", f"--cache-dir={self.cache_dir}", *args]

    def env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("KUBECTL_")}
        env["KUBECONFIG"] = str(self.kubeconfig)
        env.setdefault("TERM", "xterm")
        return env

    def run(self, *args: str, timeout: float = 60.0, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        return run_child(self.argv(*args), timeout, env=self.env(), input=stdin)

    def ok(self, *args: str, timeout: float = 60.0) -> str:
        r = self.run(*args, timeout=timeout)
        check(r.returncode == 0, f"kubectl {self.slot} {' '.join(args)} failed ({r.returncode}): {r.stderr.strip()}")
        return r.stdout

    def json(self, *args: str) -> dict[str, Any]:
        return json.loads(self.ok(*args, "-o", "json"))

    def raw(self, path: str) -> dict[str, Any]:
        return json.loads(self.ok("get", "--raw", path))


class PtySession:
    """A process whose stdin / stdout / stderr are the slave side of a fresh
    pseudo-terminal (`pty.openpty()`), driven through the master side: what
    `kubectl debug -it` needs to see a real terminal."""

    def __init__(self, argv: list[str], env: dict[str, str] | None = None) -> None:
        self.master: int | None = None
        self.buf = bytearray()
        self.rc: int | None = None
        self.killed = False
        master, slave = pty.openpty()
        self.master = master
        try:
            self.proc = spawn(
                argv, stdin=slave, stdout=slave, stderr=slave, env=env, start_new_session=True, close_fds=True,
            )  # fmt: skip
        except BaseException:
            os.close(master)
            self.master = None
            raise
        finally:
            os.close(slave)

    def pump(self, wait: float) -> bool:
        """Reads what is available within `wait`; `False` at EOF."""
        if self.master is None:
            return False
        ready, _, _ = select.select([self.master], [], [], max(wait, 0.0))
        if not ready:
            return True
        try:
            data = os.read(self.master, 65536)
        except OSError:  # EIO: every slave fd is closed.
            data = b""
        if not data:
            return False
        self.buf += data
        return True

    def expect(self, needle: str, timeout: float) -> bool:
        want = needle.encode()
        end = time.monotonic() + timeout
        while want not in self.buf:
            left = end - time.monotonic()
            if left <= 0:
                return False
            if not self.pump(min(left, 0.2)):
                return want in self.buf
        return True

    def send(self, text: str) -> bool:
        if self.master is None:
            return False
        try:
            os.write(self.master, text.encode())
        except OSError:
            return False
        return True

    def text(self) -> str:
        return self.buf.decode("utf-8", errors="replace")

    def close(self, timeout: float) -> int:
        """Waits up to `timeout` for the process to exit (draining output),
        then SIGKILLs its session; returns the exit status."""
        end = time.monotonic() + timeout
        while self.proc.poll() is None and time.monotonic() < end:
            if not self.pump(0.1):
                time.sleep(0.05)
        if self.proc.poll() is None:
            self.killed = True
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.rc = self.proc.wait()
        forget_child(self.proc)
        while self.master is not None and select.select([self.master], [], [], 0)[0]:
            if not self.pump(0.0):
                break
        if self.master is not None:
            os.close(self.master)
            self.master = None
        return self.rc


def drive_attach(session: PtySession, nonce: str, timeout: float) -> bool:
    """Types `nonce` into the attached debugger (re-sent every few seconds
    until the attach is up) until its [`ATTACH_SCRIPT`] echo arrives, then
    the quit token. `True` once the echo was seen."""
    want = f"{ATTACH_PREFIX}{nonce}:"
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        session.send(nonce + "\n")
        if session.expect(want, min(3.0, max(end - time.monotonic(), 0.0))):
            session.send(ATTACH_QUIT + "\n")
            return True
        if session.proc.poll() is not None:
            break
    return False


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


def peek_exit(proc: subprocess.Popen[Any]) -> str | None:
    """How a child exited, WITHOUT reaping it (`waitid(WNOWAIT)`): while the
    exited leader stays a zombie its pid — the id of its process group —
    cannot be recycled, so the group can still be swept safely. `None`
    while it runs."""
    if proc.returncode is not None:
        return f"status {proc.returncode}"
    try:
        r = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:  # reaped elsewhere
        proc.poll()
        return f"status {proc.returncode}"
    if r is None or r.si_pid == 0:
        return None
    return f"status {r.si_status}" if r.si_code == os.CLD_EXITED else f"signal {r.si_status}"


def wait_exit_unreaped(proc: subprocess.Popen[Any], timeout: float) -> bool:
    end = time.monotonic() + timeout
    while peek_exit(proc) is None:
        if time.monotonic() >= end:
            return False
        time.sleep(0.05)
    return True


class Server:
    """The shipped `rustkube-server-single server --single-node`."""

    def __init__(self, args: argparse.Namespace, run_dir: pathlib.Path | str) -> None:
        self.args = args
        self.run_dir = pathlib.Path(run_dir)
        self.bin_dir = pathlib.Path(args.bin_dir).resolve()
        self.binary = self.bin_dir / SERVER_BIN
        self.data_dir = self.run_dir / "data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.log_path = self.run_dir / "server.log"
        self.proc: subprocess.Popen[bytes] | None = None
        self.proc_start: int | None = None  # starttime of the server pid
        # The managed runtime (own process group; `--spawn-runtime` only).
        self.runtime: ManagedRuntimeWatch | None = None
        # Cleanup steps; each returns its failures (`[]` when clean).
        self.cleanup: list[Callable[[], list[str]]] = []
        self.info: dict[str, Any] = {}
        self.stop_timeout = SERVER_STOP_TIMEOUT_S
        self.kill_confirm = 10.0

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

    def register(self, proc: subprocess.Popen[Any]) -> None:
        """Runs inside [`spawn`]'s [`Deferred`] section, right after `Popen`."""
        self.proc = proc
        st = read_proc_stat(proc.pid)
        self.proc_start = st.starttime if st is not None else None
        self.info["pid"] = proc.pid

    def start(self) -> None:
        check(self.binary.is_file() and os.access(self.binary, os.X_OK), f"missing release binary {self.binary}")
        argv = self.argv() + self.mode_args()
        version = run_child([str(self.binary), "--version"], 10)
        self.info.update(
            binary=str(self.binary), binary_sha256=sha256_file(self.binary),
            version=version.stdout.strip(), argv=argv[1:],
        )  # fmt: skip
        log(f"starting {' '.join(argv)}")
        with open(self.log_path, "wb") as fh:
            spawn(argv, register=self.register, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)

    def alive(self) -> None:
        if self.proc is not None:
            how = peek_exit(self.proc)
            if how is not None:
                tail = self.log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
                raise VerificationError(f"server exited with {how}:\n{tail}")

    def group_members(self) -> list[Pinned]:
        """Live processes left in the server's process group (pgid == its
        pid), other than the server itself."""
        leader = self.proc.pid if self.proc is not None else -1
        out = []
        for pid in all_pids():
            st = read_proc_stat(pid)
            if pid == leader or st is None or st.pgid != leader or not proc_alive(st):
                continue
            if self.proc_start is not None and st.starttime < self.proc_start:
                continue  # older than the server: not its group
            p = Pinned.open(pid)
            if p is not None:
                out.append(p)
        return out

    def sweep_group(self, forced: bool) -> list[str]:
        """Kills whatever the server left in its own process group (while
        the exited leader is still unreaped, `killpg` cannot hit a recycled
        group); a straggler after a clean exit is a failure."""
        left = self.group_members()
        if not left:
            return []
        failures = [] if forced else [f"server left {len(left)} process(es) in its process group: " + "; ".join(p.describe() for p in left)]
        end = time.monotonic() + self.kill_confirm
        while left and time.monotonic() < end:
            for p in left:
                p.signal(signal.SIGKILL)
            if self.proc is not None and self.proc.returncode is None:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            time.sleep(0.05)
            for p in left:
                try_reap(p.st.pid)
                p.close()
            left = self.group_members()
        failures += [f"server process-group member survived SIGKILL: {p.describe()}" for p in left]
        for p in left:
            p.close()
        return failures

    def stop_server(self) -> list[str]:
        proc = self.proc
        if proc is None:
            return []
        failures: list[str] = []
        if peek_exit(proc) is not None:
            how = "exited-early"
        else:
            os.kill(proc.pid, signal.SIGTERM)  # unreaped: still our child
            if wait_exit_unreaped(proc, self.stop_timeout):
                how = "sigterm"
            else:
                how = "sigkill"
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                wait_exit_unreaped(proc, self.kill_confirm)
        failures += self.sweep_group(forced=how == "sigkill")
        rc = proc.wait()
        forget_child(proc)
        self.info["exit"] = {"how": how, "rc": rc}
        if how == "exited-early":
            failures.insert(0, f"server exited before teardown with status {rc}")
        elif how == "sigterm" and rc != 0:
            failures.insert(0, f"server exited with status {rc} after SIGTERM")
        elif how == "sigkill":
            failures.insert(0, f"server ignored SIGTERM for {self.stop_timeout:g}s and was SIGKILLed (status {rc})")
        return failures

    def stop(self) -> list[str]:
        """Stops the server, then the managed runtime it may have left
        behind, then runs the cleanup steps. Returns every teardown failure:
        an exit before teardown, a non-zero exit status, a forced SIGKILL,
        a process left in the server's group, a managed-runtime process
        outliving the server (Astra R2 #6: its anchor leads its OWN process
        group, which a forced stop of the server's group never reaches), or
        a failed cleanup step (the runtime dir is never removed while a
        managed-runtime process is alive)."""
        failures: list[str] = []
        rt = self.runtime
        if rt is not None:
            rt.scan()  # pin the runtime while the server still owns it
        failures += self.stop_server()
        if rt is not None:
            survivors = rt.scan()
            if survivors:
                how = (self.info.get("exit") or {}).get("how", "not started")
                failures.append(
                    f"managed runtime outlived the server ({how}); terminating its process groups: "
                    + "; ".join(p.describe() for p in survivors)
                )
                failures += rt.terminate()
            self.info["managed_runtime"] = rt.report()
        for step in reversed(self.cleanup):
            try:
                failures += step()
            except Exception as e:  # noqa: BLE001 — any cleanup error is a teardown failure
                failures.append(f"cleanup step failed: {e!r}")
        self.cleanup.clear()
        if rt is not None:
            rt.close()
        self.info["teardown_failures"] = list(failures)
        for f in failures:
            log(f"teardown FAIL: {f}")
        return failures


class RealServer(Server):
    """`--spawn-runtime` with real containers and CNI (root, Linux node)."""

    def mode_args(self) -> list[str]:
        check(os.geteuid() == 0, "--node-local requires root (cgroups, mounts, CNI)")
        for b in REAL_EXTRA_BINS:
            check((self.bin_dir / b).is_file(), f"missing release binary {self.bin_dir / b}")
        cds = load_coredns_stock()
        cgroup_root = pathlib.Path(self.args.cgroup_root)
        cg = cgroup_root / f"rk-kdebug-{os.getpid()}"
        cgroup_rel = "/" + str(cg.relative_to(cgroup_root))
        # Cleanup runs in reverse: the cgroup first, the runtime dir last —
        # never while a managed-runtime process is alive.
        with Deferred():
            rt_dir = PinnedDir.create("/run", "rk-kdebug-rt-")
            watch = ManagedRuntimeWatch(lambda argv, cgp: runtime_member_matches(argv, cgp, rt_dir.path, cgroup_rel), cgroups=[cg])
            self.runtime = watch
            self.cleanup.append(lambda: remove_dir_verified(rt_dir, "runtime dir", guard=watch.alive_problems))
        with Deferred():
            cg.mkdir()
            self.cleanup.append(lambda: remove_cgroup_tree(cg))
        self.info.update(cgroup_parent=str(cg), runtime_dir=rt_dir.path)
        cni_bin = cds.ensure_cni_plugins(self.run_dir, pathlib.Path(self.args.cni_bin_dir) if self.args.cni_bin_dir else None)
        cni_conf, _ = cds.write_cni_config(self.run_dir)
        return [
            "--spawn-runtime", "--stop-runtime-on-exit", "--no-proxy",
            "--node-ip", cds.detect_host_ipv4(),
            "--pod-cidr", cds.DEFAULT_POD_CIDR,
            "--runtime-socket", os.path.join(rt_dir.path, "rt.sock"),
            "--runtime-bin-dir", str(self.bin_dir),
            "--rt-cgroup-parent", str(cg),
            "--cni-conf-dir", str(cni_conf),
            "--cni-bin-dir", str(cni_bin),
        ]  # fmt: skip


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def target_pod(ns: str, marker: str) -> dict[str, Any]:
    probe = {"exec": {"command": ["true"]}, "periodSeconds": 30}
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "target", "namespace": ns, "labels": {"app": "kdebug-target"}},
        "spec": {
            "terminationGracePeriodSeconds": 1,
            "containers": [{
                "name": TARGET_CONTAINER, "image": DEBUG_IMAGE,
                "command": target_command(marker),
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
        self.completed_slots: list[str] = []
        self.run_nonce = secrets.token_hex(6)
        self.markers: dict[str, str] = {}  # slot namespace -> target marker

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

        marker = self.markers[ns] = target_marker(ns, self.run_nonce)

        def setup() -> dict[str, Any]:
            k.ok("create", "namespace", ns)
            wait_until(f"{ns}/default ServiceAccount", 30.0, 0.25, lambda: k.run("get", "sa", "-n", ns, "default").returncode == 0)
            manifest = self.run_dir / f"target-{ns}.json"
            manifest.write_text(json.dumps(target_pod(ns, marker)), encoding="utf-8")
            k.ok("apply", "-f", str(manifest))
            p = self.wait_running(k, ns, "target", timeout)
            return {"uid": p["metadata"]["uid"], "generation": p["metadata"].get("generation"), "marker": marker}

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
        marker = self.markers[ns]

        def ephemeral_running() -> dict[str, Any]:
            def up() -> dict[str, Any] | None:
                p = self.pod(k, ns, "target")
                return p if status_running(p, "debugger", ephemeral=True) else None

            p = wait_until("ephemeral container debugger running", timeout, 1.0, up)
            tpid = self.target_pid(p, marker)
            tgt = proc_ns_links(tpid)
            dbg = self.ns_links(p, "debugger", True)
            problems = namespace_problems("debugger vs target", dbg, {"pid": tgt["pid"]})
            if tgt["pid"] == host_ns()["pid"]:
                problems.append("the target container runs in the host PID namespace")
            check(not problems, "; ".join(problems))
            return {"pid_ns": dbg["pid"]}

        self.record(slot, "ephemeral container runs in the target's PID namespace", ephemeral_running)

        def interactive() -> dict[str, Any]:
            # The intended target: THIS slot's target pod's `app` container,
            # found in the host's /proc by its pod UID / container ID and
            # carrying this slot's unique marker.
            tpid = self.target_pid(self.pod(k, ns, "target"), marker)
            target_pidns, host_pidns = proc_ns_links(tpid)["pid"], host_ns()["pid"]
            nonce = secrets.token_hex(16)
            session = PtySession(k.argv(*attach_debug_args(ns, "interactive")), k.env())
            try:
                echoed = drive_attach(session, nonce, timeout)
            finally:
                rc = session.close(30.0)
            transcript = session.text()
            # The live `interactive` container's own PID namespace, as it
            # printed it over the TTY, against the target container's.
            problems = attach_problems(transcript, nonce, marker, target_pidns, host_pidns)
            if proc_ns_links(tpid)["pid"] != target_pidns or self.target_pid(self.pod(k, ns, "target"), marker) != tpid:
                problems.append("the target container's process changed during the attach")
            if not echoed:
                problems.append("timed out waiting for the nonce echo")
            if session.killed or rc != 0:
                problems.append(f"kubectl debug -it exited with {rc} (killed={session.killed})")
            check(not problems, "; ".join(problems) + f"; transcript tail: {transcript[-2000:]!r}")
            return {
                "nonce_echoed": True, "tty": True, "pid_ns": target_pidns, "host_pid_ns": host_pidns,
                "marker": marker, "transcript_tail": transcript.strip().splitlines()[-6:],
            }  # fmt: skip

        self.record(slot, "debug -it --target attaches a TTY: nonce echo + target's processes", interactive)

        def copy_shared() -> dict[str, Any]:
            p = self.pod(k, ns, "target-copy-dbg")
            a = self.ns_links(p, TARGET_CONTAINER, False)
            b = self.ns_links(p, "dbg", False)
            problems = namespace_problems("copy dbg vs app", b, {"pid": a["pid"]})
            if a["pid"] == host_ns()["pid"]:
                problems.append("copy runs in the host PID namespace")
            if a["pid"] == proc_ns_links(self.target_pid(self.pod(k, ns, "target"), marker))["pid"]:
                problems.append("copy shares the source pod's PID namespace")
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

    def target_pid(self, pod: dict[str, Any], marker: str) -> int:
        """Host pid of `pod`'s target container, which must be running this
        slot's unique `marker`."""
        pid = self.container_pid(pod, TARGET_CONTAINER, False)
        check(marker in proc_cmdline(pid), f"target container pid {pid} does not run marker {marker}: {proc_cmdline(pid)}")
        return pid


def proc_ns_links(pid: int | str) -> dict[str, str]:
    return {kind: os.readlink(f"/proc/{pid}/ns/{kind}") for kind in ("pid", "net", "ipc")}


def host_ns() -> dict[str, str]:
    return proc_ns_links(1)


def teardown(server: Server, run_dir: PinnedDir, keep: bool, failures: list[str]) -> dict[str, Any]:
    """Verified teardown: stops the server and its managed runtime (see
    [`Server.stop`]), kills and reaps any other child still alive, checks
    the run directory is still the pinned one (Astra R2 #5: a swapped entry
    is never touched) with no mount surviving beneath it and — on a clean
    run without `--keep` — removes it through its pinned fds, reporting
    `run_dir_removed: true` only when it is really gone. Every problem is
    appended to `failures` (→ `FAIL`)."""
    out: dict[str, Any] = {"run_dir_removed": False}
    failures += [f"teardown: {f}" for f in server.stop()]
    failures += [f"teardown: {f}" for f in reap_children()]
    out["server"] = server.info
    ident = run_dir.identity_problems()
    if ident:
        failures += [f"teardown: run dir: {p}; refusing to remove anything" for p in ident]
    else:
        try:
            left = mounts_under(run_dir.path, read_self_mounts())
        except OSError as e:
            left = []
            failures.append(f"teardown: cannot read /proc/self/mounts: {e}")
        if left:
            failures.append(f"teardown: mounts survive beneath {run_dir.path}: {left}")
    if not failures and not keep:
        removal = remove_dir_verified(run_dir, "run dir")
        failures += [f"teardown: {f}" for f in removal]
        out["run_dir_removed"] = not removal and run_dir.removed
    return out


def run(args: argparse.Namespace) -> dict[str, Any]:
    slots = parse_slots(args.kubectl)
    kubectls = {}
    for slot in slots:
        path, version = resolve_kubectl(slot)
        kubectls[slot] = (path, version)
    failures: list[str] = []
    report: dict[str, Any] = {"gate": GATE, "mode": "node-local" if args.node_local else "fake-runtime", "kubectl": {}}
    run_dir: PinnedDir | None = None
    server: Server | None = None
    gate: Gate | None = None
    t0 = time.monotonic()
    try:
        try:
            with Deferred():
                run_dir = PinnedDir.create(args.work_dir or tempfile.gettempdir(), "rk-kdebug-")
                report["run_dir"] = run_dir.path
                server = (RealServer if args.node_local else Server)(args, run_dir.path)
                gate = Gate(args, server, pathlib.Path(run_dir.path))
                gate.failures = failures
            rd = pathlib.Path(run_dir.path)
            server.start()
            first = next(iter(kubectls.values()))[0]
            gate.wait_ready(Kubectl(first, server.kubeconfig, rd / "kcache", "probe"))
            for slot, (path, version) in kubectls.items():
                report["kubectl"][slot] = {"version": version, "sha256": sha256_file(path)}
                k = Kubectl(path, server.kubeconfig, rd / f"kcache-{slot}", slot)
                client = k.run("version", "--client", "-o", "json")
                got = json.loads(client.stdout)["clientVersion"]["gitVersion"] if client.returncode == 0 else None
                check(got == version, f"kubectl slot {slot} reports {got!r}, pinned {version!r}")
                log(f"== kubectl {version} ==")
                gate.run_slot(slot, k)
                gate.completed_slots.append(slot)
        except (VerificationError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, OSError) as e:
            failures.append(f"setup: {e}")
            log(f"FAIL setup: {e}")
    except HarnessInterrupted:
        pass  # recorded in SIG_STATE (also when raised inside the handler above)
    finally:
        if server is not None and run_dir is not None:
            report.update(shielded(lambda: teardown(server, run_dir, args.keep, failures)))
        elif run_dir is not None:
            failures += shielded(lambda: remove_dir_verified(run_dir, "run dir"))
    signum = SIG_STATE.interrupted
    if signum is not None:
        name = signal.Signals(signum).name
        failures.append(f"interrupted by {name}")
        report["interrupted"] = signum
        log(f"FAIL interrupted by {name}; torn down")
    mode = gate.mode if gate is not None else report["mode"]
    completed = gate.completed_slots if gate is not None else []
    v = verdict(mode, failures, completed)
    report.update(
        checks=gate.checks if gate is not None else [], failures=failures, verdict=v, counts_for_gate=counts_for_gate(v),
        required_slots=list(REQUIRED_SLOTS), completed_slots=list(completed),
        elapsed_s=round(time.monotonic() - t0, 1),
    )  # fmt: skip
    if mode == "fake-runtime":
        report["not_proven"] = [
            "container start-up of ephemeral / copy / node debugger containers (fake runtime runs nothing)",
            "debug -it --target attach and PID-namespace visibility (needs --node-local)",
        ]
    elif v == VERDICT_PARTIAL_PASS:
        missing = sorted(set(REQUIRED_SLOTS) - set(completed))
        report["not_proven"] = [f"kubectl slots {missing} were not run (PASS needs all of {list(REQUIRED_SLOTS)})"]
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=DESCRIPTION, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--fake-runtime", action="store_true", help="unprivileged API-level run (default; reports API-PASS)")
    mode.add_argument(
        "--node-local", action="store_true",
        help="root on a real node: real containers + namespace checks (PASS only with all of 1.36,1.37,1.38)",
    )  # fmt: skip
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
    restore = install_signal_handlers()
    try:
        try:
            args = parse_args(argv)
            if not set_child_subreaper():
                log("warning: PR_SET_CHILD_SUBREAPER refused; orphans are reaped by init")
            report = run(args)
        except VerificationError as e:
            log(f"FAIL: {e}")
            return 2
        except HarnessInterrupted as e:  # before the server started
            log(f"FAIL: interrupted by {e}")
            return 128 + e.signum
        text = json.dumps(report, indent=2, sort_keys=True)
        print(text, flush=True)
        if args.report:
            pathlib.Path(args.report).write_text(text + "\n", encoding="utf-8")
        log(
            f"RESULT: {report['verdict']} ({report['mode']}, counts_for_gate={report['counts_for_gate']}, "
            f"{sum(c['ok'] for c in report['checks'])}/{len(report['checks'])} checks, {report['elapsed_s']}s)"
        )
        if "interrupted" in report:
            return 128 + int(report["interrupted"])
        return 0 if report["verdict"] != VERDICT_FAIL else 1
    finally:
        restore()


def load_tests(loader: Any, standard_tests: Any, pattern: Any) -> Any:
    """`python3 -m unittest tools/kubectl-debug/test_kubectl_debug.py` runs the unit suite."""
    spec = importlib.util.spec_from_file_location("kdebug_test_unit", pathlib.Path(__file__).with_name("test_unit.py"))
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    standard_tests.addTests(loader.loadTestsFromModule(mod))
    return standard_tests


if __name__ == "__main__":
    sys.exit(main())
