#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-watch`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) watch streaming, resourceVersion resume,
410 Expired handling, WatchList/progress bookmarks, and `kubectl wait`
verification against `rk-apiserver`.

Verifies every exit criterion of `test-kubectl-watch`:
  1. `kubectl get -w`, `kubectl get -w --output-watch-events -o json`,
     `kubectl get -w -o json`, and table `-w` stream `ADDED`, `MODIFIED`,
     and `DELETED` events in exact causal order with strictly increasing
     resourceVersions; `--watch-only` skips the initial list.
  2. Watch resumes cleanly from a captured `resourceVersion` (via real
     `kubectl get --raw ...?watch=1&resourceVersion=<rv>` and `kubectl get -w`
     automatic list-then-watch RV resume), streaming only mutations strictly
     AFTER `<rv>` with zero duplicates or pre-`<rv>` events; resuming from a
     compacted RV triggers `410 Expired` verified via real `kubectl` and
     `/requests`, followed by relist + resume.
  3. Selector transitions (`ADDED` when entering label selector, `MODIFIED`
     while matching, `DELETED` when leaving) and named single-object watch.
  4. `kubectl wait --for=condition=<Cond>` (on `Pod` and `Deployment` updated
     via `--subresource=status` while `kubectl wait` is actively waiting, plus
     already-met and `=False`), `kubectl wait --for=jsonpath='{.data.k}'=v`
     (live transition + already-met + timeout), `kubectl wait --for=delete`
     (live deletion + already-absent + timeout), `kubectl wait --for=create`
     (live creation), and `--timeout` expiry returning nonzero with explicit
     timeout diagnostics.
  5. WatchList (`sendInitialEvents=true&resourceVersionMatch=NotOlderThan&
     allowWatchBookmarks=true`) emitting initial `ADDED` events followed by
     a `BOOKMARK` annotated `k8s.io/initial-events-end=true`, validation errors
     for missing WatchList flags, periodic `allowWatchBookmarks=true` progress
     bookmarks advancing across unrelated writes, and protobuf watch framing
     (`application/vnd.kubernetes.protobuf;stream=watch`).
  6. The registered `GROUPS["watch"]` capability group from
     `tools/kubectl-skew-harness` (`--profile apiserver`) for all Phase-1
     (non-CRD) steps across all 3 pinned `kubectl` slots.
"""

from __future__ import annotations

import argparse
import dataclasses
import http.client
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"

sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness.cli import (  # noqa: E402
    Interrupted,
    RunOwner,
    SignalGuard,
    _server_facts,
    base_env,
    execute_plan,
    overall_status,
    render_table,
)
from skewharness.groups import GROUPS  # noqa: E402
from skewharness.groups.watch import parse_watch_body  # noqa: E402
from skewharness.kube import KubeClient  # noqa: E402
from skewharness.normalize import INITIAL_EVENTS_END, parse_json_stream  # noqa: E402
from skewharness.util import (  # noqa: E402
    defer_signals,
    kill_children,
    kill_process_group,
    register_child,
    run_in_group,
    unregister_child,
)

DEFAULT_STARTUP_TIMEOUT_S = 30.0
DEFAULT_BOOKMARK_INTERVAL_MS = 1000

# Phase-2 `rk-crd` steps inside `GROUPS["watch"]` (`apiextensions.k8s.io/v1`
# CustomResourceDefinition is a Phase-2 deliverable; Phase-1 covers the exact
# same `wait --for=condition` and `wait --for=jsonpath` semantics on built-in
# Pod/Deployment/ConfigMap kinds in `Runner`).
PHASE2_CRD_STEPS: frozenset[str] = frozenset(
    {
        "crd-create",
        "crd-established",
        "crd-served",
        "wid-create",
        "wait-condition",
        "wait-condition-settle",
        "wid-ready",
        "wait-condition-done",
        "wait-condition-result",
        "wait-condition-already",
        "wait-jsonpath",
    }
)


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess with
    real mTLS authn, RBAC authz, and built-in admission enabled."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        guard: SignalGuard,
        *,
        bookmark_interval_ms: int = DEFAULT_BOOKMARK_INTERVAL_MS,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.bookmark_interval_ms = bookmark_interval_ms
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
        self.proc: subprocess.Popen[bytes] | None = None
        self.pgid: int | None = None
        self.url = ""
        self.admin_url = ""

    def _read_ready_line(self, proc: subprocess.Popen[bytes]) -> str:
        if proc.stdout is None:
            raise RuntimeError("harness stdout pipe is unavailable")
        fd = proc.stdout.fileno()
        deadline = time.monotonic() + self.startup_timeout
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[: nl + 1])
                break
            buf.extend(chunk)
        return buf.decode("utf-8", errors="replace")

    @staticmethod
    def _drain_stderr(proc: subprocess.Popen[bytes], timeout: float = 0.5) -> str:
        if proc.stderr is None:
            return ""
        fd = proc.stderr.fileno()
        deadline = time.monotonic() + timeout
        chunks: list[bytes] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            data = os.read(fd, 4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _cleanup(self, *, graceful: bool) -> None:
        with self.guard.deferred():
            proc = self.proc
            pgid = self.pgid
            if proc is None:
                return
            try:
                if graceful and self.guard.received is None and self.admin_url and proc.poll() is None:
                    try:
                        self.admin_request("POST", "/shutdown")
                        proc.wait(timeout=10)
                    except Exception:  # noqa: BLE001 - fall back to hard kill
                        pass
                elif proc.poll() is None and pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError):
                        pass
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
                if pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                else:
                    kill_process_group(proc, signal.SIGKILL)
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                self.proc = None
                self.pgid = None

    def __enter__(self) -> HarnessServer:
        try:
            with self.guard.deferred():
                proc = subprocess.Popen(
                    [
                        str(self.binary),
                        "--kubeconfig",
                        str(self.kubeconfig),
                        "--readonly-kubeconfig",
                        str(self.readonly_kubeconfig),
                        "--enable-rbac",
                        "--enable-admission",
                        "--bookmark-interval-ms",
                        str(self.bookmark_interval_ms),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    start_new_session=True,
                )
                self.proc = proc
                self.pgid = proc.pid
            line = self._read_ready_line(self.proc)
            if not line.startswith("READY "):
                stderr = self._drain_stderr(self.proc)
                raise RuntimeError(f"harness failed to start: stdout={line!r} stderr={stderr!r}")
            info = json.loads(line.split("READY ", 1)[1])
            if (
                not isinstance(info, dict)
                or not info.get("url")
                or not info.get("admin_url")
                or not info.get("readonly_kubeconfig")
            ):
                raise RuntimeError(f"malformed READY payload: {info!r}")
            self.url = str(info["url"])
            self.admin_url = str(info["admin_url"])
            return self
        except BaseException:
            self._cleanup(graceful=False)
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._cleanup(graceful=exc_type is None and self.guard.received is None)

    def admin_request(self, method: str, path: str) -> dict | list:
        u = urlsplit(self.admin_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=15)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            if resp.status != 200:
                raise RuntimeError(f"admin {method} {path} returned {resp.status}: {raw}")
            return json.loads(raw)
        finally:
            conn.close()

    def clear_requests(self) -> None:
        self.admin_request("DELETE", "/requests")

    def get_requests(self) -> list[dict]:
        data = self.admin_request("GET", "/requests")
        expect(isinstance(data, list), f"expected request log list, got {type(data).__name__}")
        return data

    def get_stats(self) -> dict:
        data = self.admin_request("GET", "/stats")
        expect(isinstance(data, dict), f"expected stats dict, got {type(data).__name__}")
        return data

    def compact(self) -> dict:
        data = self.admin_request("POST", "/compact")
        expect(isinstance(data, dict), f"expected compact dict, got {type(data).__name__}")
        return data

    def wait_for_request(
        self,
        method: str,
        path_substr: str,
        *,
        status: int | None = None,
        timeout: float = 15.0,
    ) -> dict:
        """Poll `/requests` until a matching HTTP request is observed."""
        deadline = time.monotonic() + timeout
        last_reqs: list[dict] = []
        while True:
            last_reqs = self.get_requests()
            for q in last_reqs:
                if q.get("method") != method:
                    continue
                if status is not None and q.get("status") != status:
                    continue
                if path_substr in urlsplit(q["target"]).path:
                    return q
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out waiting {timeout:.1f}s for {method} matching {path_substr!r} "
                    f"(status={status!r}); saw requests: {last_reqs}"
                )
            time.sleep(0.05)

    def wait_for_watch_request(
        self,
        path_substr: str,
        *,
        query_contains: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> dict:
        """Poll `/requests` until a matching HTTP 200 watch GET has been
        accepted by `rk-apiserver` (registered in MVCC before response headers
        are sent), avoiding racy fixed sleeps."""
        deadline = time.monotonic() + timeout
        last_reqs: list[dict] = []
        while True:
            last_reqs = self.get_requests()
            for q in last_reqs:
                if q.get("method") != "GET" or q.get("status") != 200:
                    continue
                u = urlsplit(q["target"])
                if path_substr not in u.path:
                    continue
                qs = parse_qs(u.query)
                watch_vals = qs.get("watch") or []
                if not any(v.lower() in ("1", "true") for v in watch_vals):
                    continue
                if query_contains:
                    ok = True
                    for k, want in query_contains.items():
                        if want not in (qs.get(k) or []):
                            ok = False
                            break
                    if not ok:
                        continue
                return q
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out waiting {timeout:.1f}s for watch GET matching {path_substr!r} "
                    f"(query={query_contains!r}); saw requests: {last_reqs}"
                )
            time.sleep(0.05)


class BgKubectl:
    """Managed background `kubectl` process in its own session, registered with
    `skewharness.util` so SIGTERM/SIGINT never leaks a process group."""

    def __init__(self, cmd: list[str], env: dict[str, str], cwd: Path, out_file: Path, err_file: Path) -> None:
        self.cmd = cmd
        self.env = env
        self.cwd = cwd
        self.out_file = out_file
        self.err_file = err_file
        self.proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> BgKubectl:
        with open(self.out_file, "w") as so, open(self.err_file, "w") as se:
            with defer_signals():
                p = subprocess.Popen(
                    self.cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=so,
                    stderr=se,
                    text=True,
                    env=self.env,
                    cwd=self.cwd,
                    start_new_session=True,
                )
                register_child(p, pgid=p.pid)
                self.proc = p
        return self

    def stdout(self) -> str:
        return self.out_file.read_text(encoding="utf-8", errors="replace") if self.out_file.exists() else ""

    def stderr(self) -> str:
        return self.err_file.read_text(encoding="utf-8", errors="replace") if self.err_file.exists() else ""

    def poll(self) -> int | None:
        return None if self.proc is None else self.proc.poll()

    def wait_stdout(self, predicate, *, timeout: float = 20.0, desc: str = "stdout predicate") -> str:
        deadline = time.monotonic() + timeout
        while True:
            text = self.stdout()
            if predicate(text):
                return text
            if self.proc is not None and self.proc.poll() is not None:
                text = self.stdout()
                if predicate(text):
                    return text
                raise AssertionError(
                    f"background kubectl exited early (rc={self.proc.returncode}) before {desc}; "
                    f"stdout={text!r} stderr={self.stderr()!r}"
                )
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out after {timeout:.1f}s waiting for {desc}; "
                    f"stdout={text!r} stderr={self.stderr()!r}"
                )
            time.sleep(0.05)

    def wait_exit(self, *, timeout: float = 25.0) -> tuple[int, str, str]:
        proc = self.proc
        if proc is None:
            raise AssertionError("background kubectl was not started")
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                f"background kubectl did not exit within {timeout:.1f}s; "
                f"stdout={self.stdout()!r} stderr={self.stderr()!r}"
            ) from exc
        return rc, self.stdout(), self.stderr()

    def stop(self, *, sig: int = signal.SIGINT, grace: float = 5.0) -> tuple[int | None, str, str]:
        with defer_signals():
            p = self.proc
            if p is None:
                return None, self.stdout(), self.stderr()
            try:
                if p.poll() is None:
                    kill_process_group(p, sig)
                    try:
                        p.wait(timeout=grace)
                    except subprocess.TimeoutExpired:
                        kill_process_group(p, signal.SIGKILL)
                        p.wait(timeout=5)
                kill_process_group(p, signal.SIGKILL)
                if p.poll() is None:
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                rc = p.returncode
            finally:
                unregister_child(p)
                self.proc = None
        return rc, self.stdout(), self.stderr()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop(sig=signal.SIGKILL, grace=1.0)


def _cm(
    name: str,
    data: dict[str, str] | None = None,
    *,
    namespace: str | None = None,
    labels: dict[str, str] | None = None,
) -> dict:
    meta: dict = {"name": name}
    if namespace is not None:
        meta["namespace"] = namespace
    if labels is not None:
        meta["labels"] = labels
    doc: dict = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta}
    if data is not None:
        doc["data"] = data
    return doc


def _pod(
    name: str,
    *,
    namespace: str | None = None,
    labels: dict[str, str] | None = None,
    image: str = "registry.k8s.io/pause:3.10.1",
) -> dict:
    meta: dict = {"name": name}
    if namespace is not None:
        meta["namespace"] = namespace
    if labels is not None:
        meta["labels"] = labels
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": meta,
        "spec": {"containers": [{"name": "app", "image": image}]},
    }


def _deployment(name: str, *, namespace: str | None = None, replicas: int = 2) -> dict:
    meta: dict = {"name": name, "labels": {"app": name}}
    if namespace is not None:
        meta["namespace"] = namespace
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": meta,
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "containers": [
                        {"name": "web", "image": "nginx:1.27-alpine", "ports": [{"containerPort": 80}]}
                    ]
                },
            },
        },
    }


def _non_bookmark_events(events: list[dict]) -> list[dict]:
    return [e for e in events if e.get("type") != "BOOKMARK"]


def _is_initial_events_end(event: object) -> bool:
    if not isinstance(event, dict) or event.get("type") != "BOOKMARK":
        return False
    obj = event.get("object")
    if not isinstance(obj, dict):
        return False
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        return False
    ann = meta.get("annotations")
    return isinstance(ann, dict) and ann.get(INITIAL_EVENTS_END) == "true"


def _assert_watchlist_initial_events(events: list[dict], expected_names: set[str], label: str) -> int:
    """Strictly verify WatchList ordering and completeness:
    - First `len(expected_names)` events are strictly `ADDED` for the exact seeded object set.
    - Event immediately following them (`index == len(expected_names)`) is the unique
      `BOOKMARK` annotated `k8s.io/initial-events-end=true`.
    - Any subsequent events are strictly optional progress `BOOKMARK`s (never seeded `ADDED`s).
    - The end bookmark RV is >= every initial `ADDED` RV.
    """
    want_end_idx = len(expected_names)
    end_indices = [i for i, e in enumerate(events) if _is_initial_events_end(e)]
    expect(
        len(end_indices) == 1 and end_indices[0] == want_end_idx,
        f"{label}: expected unique initial-events-end BOOKMARK at index {want_end_idx}, got indices {end_indices} in: {events}",
    )
    before = events[:want_end_idx]
    after = events[want_end_idx + 1 :]
    expect(
        all(e.get("type") == "ADDED" for e in before),
        f"{label}: events before initial-events-end bookmark must all be ADDED, got: {before}",
    )
    names = [e["object"]["metadata"]["name"] for e in before]
    expect(
        len(names) == len(expected_names) and set(names) == expected_names,
        f"{label}: expected exact initial ADDED set {sorted(expected_names)}, got {names} (all={events})",
    )
    expect(
        all(e.get("type") == "BOOKMARK" and not _is_initial_events_end(e) for e in after),
        f"{label}: unexpected non-progress events after initial-events-end bookmark: {after}",
    )
    max_added_rv = max(int(e["object"]["metadata"]["resourceVersion"]) for e in before)
    end_bm_rv = int(events[want_end_idx]["object"]["metadata"]["resourceVersion"])
    expect(
        end_bm_rv >= max_added_rv,
        f"{label}: initial-events-end bookmark RV {end_bm_rv} < max initial ADDED RV {max_added_rv}",
    )
    return end_bm_rv


def _strictly_increasing_rvs(events: list[dict]) -> list[int]:
    rvs: list[int] = []
    for e in events:
        obj = e.get("object") or {}
        rv = int(obj["metadata"]["resourceVersion"])
        rvs.append(rv)
    expect(all(a < b for a, b in zip(rvs, rvs[1:])), f"expected strictly increasing RVs, got {rvs}")
    return rvs


def _find_list_before_watch(
    reqs: list[dict],
    collection_path: str,
    label_selector: str,
) -> tuple[dict, dict] | None:
    """Return `(list_req, watch_req)` when `reqs` contains an HTTP 200 non-watch
    collection LIST `GET` strictly before the first matching HTTP 200 `WATCH`
    `GET` on exact `collection_path` with `labelSelector == [label_selector]`."""
    watch_idx: int | None = None
    for idx, q in enumerate(reqs):
        if q.get("method") != "GET" or q.get("status") != 200:
            continue
        u = urlsplit(q.get("target", ""))
        if u.path != collection_path:
            continue
        qs = parse_qs(u.query, keep_blank_values=True)
        if qs.get("labelSelector") != [label_selector]:
            continue
        if any(v.lower() in ("1", "true") for v in (qs.get("watch") or [])):
            watch_idx = idx
            break
    if watch_idx is None:
        return None
    for q in reqs[:watch_idx]:
        if q.get("method") != "GET" or q.get("status") != 200:
            continue
        u = urlsplit(q.get("target", ""))
        if u.path != collection_path:
            continue
        qs = parse_qs(u.query, keep_blank_values=True)
        watch_vals = qs.get("watch")
        if watch_vals and not all(v.lower() in ("0", "false") for v in watch_vals):
            continue
        if qs.get("labelSelector") == [label_selector]:
            return q, reqs[watch_idx]
    return None


class Runner:
    """Executes targeted Phase-1 watch & wait E2E checks for one pinned kubectl slot."""

    def __init__(self, server: HarnessServer, slot: str, version: str, kubectl: Path, workdir: Path) -> None:
        self.server = server
        self.slot = slot
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"watch-{self.slug}"
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.client = KubeClient(
            kubectl,
            server.kubeconfig,
            self.workdir,
            env=self._env(self.workdir / "client-home"),
        )
        self._bg_seq = 0
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(self, home: Path) -> dict[str, str]:
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        return {
            "PATH": f"{self.kubectl.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(self.server.kubeconfig),
        }

    def _kubectl_cmd(self, *args: str) -> list[str]:
        return [
            str(self.kubectl),
            f"--kubeconfig={self.server.kubeconfig}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]

    def run_kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        cmd = self._kubectl_cmd(*args)
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(
            cmd,
            input_text,
            timeout,
            self._env(self.workdir / "admin-home"),
            self.workdir,
        )
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def start_bg(self, label: str, *args: str) -> BgKubectl:
        self._bg_seq += 1
        out_f = self.workdir / f"bg-{self._bg_seq:02d}-{label}.out"
        err_f = self.workdir / f"bg-{self._bg_seq:02d}-{label}.err"
        return BgKubectl(
            self._kubectl_cmd(*args),
            self._env(self.workdir / "admin-home"),
            self.workdir,
            out_f,
            err_f,
        )

    def _ensure_namespace(self) -> None:
        r_ns = self.run_kubectl("create", "namespace", self.ns)
        expect(r_ns.returncode == 0, f"create namespace {self.ns} failed: {r_ns.stderr}")
        r_sa = self.run_kubectl("create", "serviceaccount", "default", "-n", self.ns)
        expect(r_sa.returncode == 0, f"create default sa in {self.ns} failed: {r_sa.stderr}")

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn()
            dt_ms = int((time.monotonic() - t0) * 1000)
            self.passed += 1
            suffix = f" ({detail})" if detail else ""
            print(f"  [PASS] kubectl-{self.slot} ({self.version}) {name}{suffix} [{dt_ms}ms]", flush=True)
        except Exception as e:  # noqa: BLE001
            dt_ms = int((time.monotonic() - t0) * 1000)
            self.failed += 1
            msg = f"kubectl-{self.slot} ({self.version}) {name}: {e}"
            self.failures.append(msg)
            print(f"  [FAIL] {msg} [{dt_ms}ms]", file=sys.stderr, flush=True)

    # ---- Test cases --------------------------------------------------------

    def test_01_get_watch_streaming_and_output_watch_events(self) -> str:
        self._ensure_namespace()

        # 1. `kubectl get -w --output-watch-events -o json`: exact ADDED -> MODIFIED -> MODIFIED -> DELETED order.
        self.server.clear_requests()
        with self.start_bg(
            "watch-events",
            "get",
            "configmaps",
            "-n",
            self.ns,
            "-l",
            "stream=s1",
            "-w",
            "--output-watch-events",
            "-o",
            "json",
        ) as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps")
            r_cr = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_cm("s1-cm", {"k": "1"}, labels={"stream": "s1"}))
            expect(r_cr.returncode == 0, r_cr.stderr)
            r_p1 = self.run_kubectl("patch", "configmap", "s1-cm", "-n", self.ns, "--type=merge", "-p", '{"data":{"k":"2"}}')
            expect(r_p1.returncode == 0, r_p1.stderr)
            r_p2 = self.run_kubectl("patch", "configmap", "s1-cm", "-n", self.ns, "--type=merge", "-p", '{"data":{"k":"3"}}')
            expect(r_p2.returncode == 0, r_p2.stderr)
            r_del = self.run_kubectl("delete", "configmap", "s1-cm", "-n", self.ns)
            expect(r_del.returncode == 0, r_del.stderr)

            bg.wait_stdout(
                lambda t: '"DELETED"' in t,
                timeout=15.0,
                desc="DELETED event in --output-watch-events stream",
            )
            _, out, _ = bg.stop()

        events = _non_bookmark_events(parse_json_stream(out))
        types = [e.get("type") for e in events]
        expect(types == ["ADDED", "MODIFIED", "MODIFIED", "DELETED"], f"wrong event order: {types} (raw={out!r})")
        vals = [e["object"]["data"]["k"] for e in events]
        expect(vals == ["1", "2", "3", "3"], f"wrong causal data evolution: {vals}")
        rvs = _strictly_increasing_rvs(events)

        # 2. `kubectl get -o json -w` (without --output-watch-events): streams full ConfigMap JSON docs in order.
        self.server.clear_requests()
        with self.start_bg(
            "watch-json",
            "get",
            "configmaps",
            "-n",
            self.ns,
            "-l",
            "stream=s2",
            "-o",
            "json",
            "-w",
        ) as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps")
            expect(
                self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_cm("s2-cm", {"v": "a"}, labels={"stream": "s2"})).returncode == 0,
                "create s2-cm",
            )
            expect(
                self.run_kubectl("patch", "configmap", "s2-cm", "-n", self.ns, "--type=merge", "-p", '{"data":{"v":"b"}}').returncode == 0,
                "patch s2-cm",
            )
            expect(self.run_kubectl("delete", "configmap", "s2-cm", "-n", self.ns).returncode == 0, "delete s2-cm")
            bg.wait_stdout(
                lambda t: t.count('"s2-cm"') >= 3,
                timeout=15.0,
                desc="3 JSON objects for s2-cm (create/patch/delete)",
            )
            _, out_json, _ = bg.stop()

        docs = [d for d in parse_json_stream(out_json) if d.get("kind") == "ConfigMap"]
        expect(len(docs) == 3, f"expected 3 ConfigMap docs from -o json -w, got {len(docs)}: {docs}")
        expect([d["data"]["v"] for d in docs] == ["a", "b", "b"], f"wrong -o json -w sequence: {docs}")
        doc_rvs = [int(d["metadata"]["resourceVersion"]) for d in docs]
        expect(all(a < b for a, b in zip(doc_rvs, doc_rvs[1:])), f"non-increasing RVs in -o json -w: {doc_rvs}")

        # 3. Table watch (`kubectl get configmaps -w`): streams header + live rows.
        self.server.clear_requests()
        with self.start_bg("watch-table", "get", "configmaps", "-n", self.ns, "-l", "stream=s3", "-w") as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps")
            expect(
                self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_cm("s3-cm", {"a": "1"}, labels={"stream": "s3"})).returncode == 0,
                "create s3-cm",
            )
            expect(
                self.run_kubectl("patch", "configmap", "s3-cm", "-n", self.ns, "--type=merge", "-p", '{"data":{"b":"2"}}').returncode == 0,
                "patch s3-cm",
            )
            bg.wait_stdout(
                lambda t: any("s3-cm" in ln and " 2 " in f" {ln} " for ln in t.splitlines()),
                timeout=15.0,
                desc="updated table row with DATA=2 for s3-cm",
            )
            _, out_tbl, _ = bg.stop()
        expect("NAME" in out_tbl and "DATA" in out_tbl and "s3-cm" in out_tbl, f"unexpected table watch output: {out_tbl!r}")
        return f"ADDED/MODIFIED/MODIFIED/DELETED (RVs {rvs[0]}..{rvs[-1]}) + -o json -w + table -w OK"

    def test_02_watch_only_skips_initial_list(self) -> str:
        # Seed pre-existing objects BEFORE starting --watch-only.
        seed = {
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                _cm("wo-pre-1", {"stage": "pre"}, labels={"wo": "1"}),
                _cm("wo-pre-2", {"stage": "pre"}, labels={"wo": "1"}),
            ],
        }
        r_seed = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=seed)
        expect(r_seed.returncode == 0, f"seed --watch-only objects failed: {r_seed.stderr}")

        self.server.clear_requests()
        with self.start_bg(
            "watch-only",
            "get",
            "configmaps",
            "-n",
            self.ns,
            "-l",
            "wo=1",
            "--watch-only",
            "--output-watch-events",
            "-o",
            "json",
        ) as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps")
            expect(
                self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_cm("wo-post", {"stage": "1"}, labels={"wo": "1"})).returncode == 0,
                "create wo-post",
            )
            expect(
                self.run_kubectl("patch", "configmap", "wo-post", "-n", self.ns, "--type=merge", "-p", '{"data":{"stage":"2"}}').returncode == 0,
                "patch wo-post",
            )
            expect(self.run_kubectl("delete", "configmap", "wo-post", "-n", self.ns).returncode == 0, "delete wo-post")
            bg.wait_stdout(lambda t: '"DELETED"' in t, timeout=15.0, desc="DELETED event for wo-post")
            _, out, _ = bg.stop()

        events = _non_bookmark_events(parse_json_stream(out))
        names = [e["object"]["metadata"]["name"] for e in events]
        types = [e.get("type") for e in events]
        expect("wo-pre-1" not in names and "wo-pre-2" not in names, f"--watch-only leaked pre-existing items: {names}")
        expect(names == ["wo-post", "wo-post", "wo-post"], f"unexpected --watch-only names: {names}")
        expect(types == ["ADDED", "MODIFIED", "DELETED"], f"unexpected --watch-only types: {types}")
        _strictly_increasing_rvs(events)
        return "pre-existing wo-pre-{1,2} skipped; streamed only post-start ADDED/MODIFIED/DELETED"

    def test_03_watch_resume_from_resource_version(self) -> str:
        r_cr = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_cm("res-cm", {"step": "0"}, labels={"res": "1"}),
        )
        expect(r_cr.returncode == 0, r_cr.stderr)
        rv0 = json.loads(r_cr.stdout)["metadata"]["resourceVersion"]

        r_p1 = self.run_kubectl(
            "patch",
            "configmap",
            "res-cm",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            '{"data":{"step":"1"}}',
            "-o",
            "json",
        )
        expect(r_p1.returncode == 0, r_p1.stderr)
        rv1 = json.loads(r_p1.stdout)["metadata"]["resourceVersion"]

        r_p2 = self.run_kubectl(
            "patch",
            "configmap",
            "res-cm",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            '{"data":{"step":"2"}}',
            "-o",
            "json",
        )
        expect(r_p2.returncode == 0, r_p2.stderr)
        rv2 = json.loads(r_p2.stdout)["metadata"]["resourceVersion"]

        r_del = self.run_kubectl("delete", "configmap", "res-cm", "-n", self.ns)
        expect(r_del.returncode == 0, r_del.stderr)

        # 1. Resume from `rv0` via real `kubectl get --raw` watch: only mutations strictly AFTER rv0!
        self.server.clear_requests()
        r_res0 = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=2&labelSelector=res%3D1&resourceVersion={rv0}",
            timeout=20,
        )
        expect(r_res0.returncode == 0, f"raw watch resume from rv0 failed: {r_res0.stderr}")
        evs0 = _non_bookmark_events(parse_watch_body(r_res0.stdout))
        expect(
            [e["type"] for e in evs0] == ["MODIFIED", "MODIFIED", "DELETED"],
            f"resume from rv0 expected [MODIFIED, MODIFIED, DELETED], got {[e['type'] for e in evs0]}",
        )
        expect([e["object"]["data"]["step"] for e in evs0] == ["1", "2", "2"], f"wrong resume payload: {evs0}")
        rvs0 = _strictly_increasing_rvs(evs0)
        expect(
            rvs0[0] == int(rv1) and rvs0[1] == int(rv2) and rvs0[2] > int(rv2),
            f"unexpected resumed RVs {rvs0} (rv0={rv0}, rv1={rv1}, rv2={rv2})",
        )
        reqs0 = self.server.get_requests()
        expect(
            any(
                q["method"] == "GET"
                and q["status"] == 200
                and parse_qs(urlsplit(q["target"]).query).get("resourceVersion") == [rv0]
                and any(v.lower() in ("1", "true") for v in parse_qs(urlsplit(q["target"]).query).get("watch", []))
                for q in reqs0
            ),
            f"expected watch GET with resourceVersion={rv0} in /requests, got: {reqs0}",
        )

        # 2. Resume from `rv1`: must deliver ONLY [MODIFIED(step=2), DELETED] (zero duplicate step=1!).
        self.server.clear_requests()
        r_res1 = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=2&labelSelector=res%3D1&resourceVersion={rv1}",
            timeout=20,
        )
        expect(r_res1.returncode == 0, f"raw watch resume from rv1 failed: {r_res1.stderr}")
        evs1 = _non_bookmark_events(parse_watch_body(r_res1.stdout))
        expect([e["type"] for e in evs1] == ["MODIFIED", "DELETED"], f"resume from rv1 wrong types: {evs1}")
        expect([e["object"]["data"]["step"] for e in evs1] == ["2", "2"], f"resume from rv1 wrong data: {evs1}")
        rvs1 = _strictly_increasing_rvs(evs1)
        expect(rvs1[0] == int(rv2) and all(rv > int(rv1) for rv in rvs1), f"rv1 resume leaked pre-rv1 event: {rvs1}")

        # 3. `kubectl get -w` automatic list -> watch resume from exact collection snapshot RV (not object RV).
        r_auto = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_cm("res-auto", {"step": "0"}, labels={"res": "auto"}),
        )
        expect(r_auto.returncode == 0, f"create res-auto: {r_auto.stderr}")
        res_auto_rv = json.loads(r_auto.stdout)["metadata"]["resourceVersion"]
        expect(bool(res_auto_rv) and res_auto_rv.isdigit(), f"bad res-auto RV: {res_auto_rv!r}")

        # Advance the collection RV with an unrelated write so collection snapshot RV > res-auto object RV.
        r_bump = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_cm("res-auto-bump", {"bump": "1"}, labels={"res": "unrelated"}),
        )
        expect(r_bump.returncode == 0, f"create res-auto-bump: {r_bump.stderr}")
        bump_rv = json.loads(r_bump.stdout)["metadata"]["resourceVersion"]
        expect(
            bool(bump_rv) and bump_rv.isdigit() and int(bump_rv) > int(res_auto_rv),
            f"expected bump_rv ({bump_rv}) > res_auto_rv ({res_auto_rv})",
        )

        # Capture the exact collection snapshot RV returned by LIST for res=auto.
        r_snap = self.run_kubectl("get", "--raw", f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=res%3Dauto")
        expect(r_snap.returncode == 0, f"snapshot LIST for res=auto failed: {r_snap.stderr}")
        snap_doc = json.loads(r_snap.stdout)
        expected_collection_rv = snap_doc["metadata"]["resourceVersion"]
        expect(
            bool(expected_collection_rv)
            and expected_collection_rv.isdigit()
            and int(expected_collection_rv) >= int(bump_rv)
            and int(expected_collection_rv) > int(res_auto_rv),
            f"collection snapshot RV ({expected_collection_rv!r}) must be > res_auto_rv ({res_auto_rv!r}) and >= bump_rv ({bump_rv!r})",
        )

        self.server.clear_requests()
        with self.start_bg(
            "auto-resume",
            "get",
            "configmaps",
            "-n",
            self.ns,
            "-l",
            "res=auto",
            "-w",
            "--output-watch-events",
            "-o",
            "json",
        ) as bg:
            collection_path = f"/api/v1/namespaces/{self.ns}/configmaps"
            self.server.wait_for_watch_request(
                collection_path,
                query_contains={"labelSelector": "res=auto"},
            )
            reqs_auto = self.server.get_requests()
            matched = _find_list_before_watch(reqs_auto, collection_path, "res=auto")
            if matched is None:
                raise AssertionError(
                    f"expected HTTP 200 collection LIST (labelSelector=res=auto) strictly before WATCH "
                    f"on {collection_path} in /requests, got: {reqs_auto}"
                )
            _, watch_req = matched
            watch_rv = (parse_qs(urlsplit(watch_req["target"]).query).get("resourceVersion") or [""])[0]
            expect(
                watch_rv == expected_collection_rv and watch_rv != res_auto_rv and int(watch_rv) > int(res_auto_rv),
                f"kubectl get -w must resume from exact collection snapshot RV {expected_collection_rv!r} "
                f"(!= object RV {res_auto_rv!r}), got {watch_rv!r} in {watch_req}",
            )
            expect(
                self.run_kubectl("patch", "configmap", "res-auto", "-n", self.ns, "--type=merge", "-p", '{"data":{"step":"1"}}').returncode == 0,
                "patch res-auto",
            )
            expect(self.run_kubectl("delete", "configmap", "res-auto", "-n", self.ns).returncode == 0, "delete res-auto")
            bg.wait_stdout(lambda t: '"DELETED"' in t, timeout=15.0, desc="DELETED for res-auto")
            _, out_auto, _ = bg.stop()

        evs_auto = _non_bookmark_events(parse_json_stream(out_auto))
        expect([e["type"] for e in evs_auto] == ["ADDED", "MODIFIED", "DELETED"], f"auto list->watch wrong events: {evs_auto}")
        expect([e["object"]["data"]["step"] for e in evs_auto] == ["0", "1", "1"], f"auto list->watch wrong data: {evs_auto}")
        _strictly_increasing_rvs(evs_auto)
        return f"resume rv0={rv0} (3 evs), rv1={rv1} (2 evs, 0 dupes), auto list->watch rv={watch_rv} (obj_rv={res_auto_rv}) OK"

    def test_04_watch_410_expired_compacted_rv(self) -> str:
        # Create an object, capture stale_rv, advance head RV strictly past it, then compact to head!
        r_cr = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_cm("exp-cm", {"v": "1"}, labels={"exp": "1"}),
        )
        expect(r_cr.returncode == 0, r_cr.stderr)
        stale_rv = json.loads(r_cr.stdout)["metadata"]["resourceVersion"]

        r_bump = self.run_kubectl("create", "configmap", "exp-bump", "-n", self.ns, "--from-literal=b=1")
        expect(r_bump.returncode == 0, r_bump.stderr)
        comp = self.server.compact()
        expect(int(comp["compacted"]) > int(stale_rv), f"expected compacted > stale_rv ({stale_rv}), got {comp}")

        # 1. Raw watch via `kubectl get --raw` receives HTTP 200 streaming WatchEvent ERROR 410 Expired.
        raw_watch_url = f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=5&labelSelector=exp%3D1&resourceVersion={stale_rv}"
        self.server.clear_requests()
        r_raw = self.run_kubectl("get", "--raw", raw_watch_url, timeout=20)
        expect(r_raw.returncode == 0, f"kubectl get --raw watch failed: rc={r_raw.returncode} stderr={r_raw.stderr!r}")
        evs = parse_watch_body(r_raw.stdout)
        expect(len(evs) == 1 and evs[0]["type"] == "ERROR", f"expected single ERROR WatchEvent, got: {evs}")
        st = evs[0]["object"]
        expect(
            st.get("kind") == "Status" and st.get("code") == 410 and st.get("reason") == "Expired",
            f"expected 410 Expired Status inside ERROR event, got: {st}",
        )
        reqs_raw = self.server.get_requests()
        expect(
            any(
                q["method"] == "GET"
                and q["status"] == 200
                and parse_qs(urlsplit(q["target"]).query).get("resourceVersion") == [stale_rv]
                for q in reqs_raw
            ),
            f"expected raw watch GET with resourceVersion={stale_rv} in /requests: {reqs_raw}",
        )

        # 2. Exact-RV list from compacted RV via `kubectl get --raw` fails nonzero with HTTP 410 Expired!
        exact_url = f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=exp%3D1&resourceVersion={stale_rv}&resourceVersionMatch=Exact"
        self.server.clear_requests()
        r_exact = self.run_kubectl("get", "--raw", exact_url, timeout=15)
        expect(r_exact.returncode != 0, f"kubectl get --raw accepted compacted exact RV {stale_rv}: out={r_exact.stdout!r}")
        err_l = r_exact.stderr.lower()
        expect(
            "expired" in err_l and ("too old" in err_l or "compacted" in err_l or "resourceversion" in err_l),
            f"expected 410 Expired diagnostic in kubectl stderr, got: {r_exact.stderr!r}",
        )
        reqs_ex = self.server.get_requests()
        expect(
            any(
                q["method"] == "GET"
                and q["status"] == 410
                and parse_qs(urlsplit(q["target"]).query).get("resourceVersion") == [stale_rv]
                for q in reqs_ex
            ),
            f"expected HTTP 410 GET with resourceVersion={stale_rv} in /requests: {reqs_ex}",
        )

        # 3. Relist + resume from fresh list RV recovers cleanly without losing new events.
        r_list = self.run_kubectl("get", "--raw", f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=exp%3D1")
        expect(r_list.returncode == 0, r_list.stderr)
        relist_rv = json.loads(r_list.stdout)["metadata"]["resourceVersion"]
        expect(bool(relist_rv) and relist_rv.isdigit() and int(relist_rv) > int(stale_rv), f"bad relist RV: {relist_rv!r}")
        expect(
            self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_cm("exp-after", {"v": "2"}, labels={"exp": "1"})).returncode == 0,
            "create exp-after",
        )
        r_rec = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=2&labelSelector=exp%3D1&resourceVersion={relist_rv}",
            timeout=20,
        )
        expect(r_rec.returncode == 0, f"relist recovery watch failed: {r_rec.stderr}")
        rec_evs = _non_bookmark_events(parse_watch_body(r_rec.stdout))
        expect(
            len(rec_evs) == 1
            and rec_evs[0]["type"] == "ADDED"
            and rec_evs[0]["object"]["metadata"]["name"] == "exp-after",
            f"unexpected relist-recovery events: {rec_evs}",
        )
        return f"compacted rv={stale_rv} -> 410 Expired (watch ERROR + exact list 410) + relist resume rv={relist_rv} OK"

    def test_05_selector_transitions_and_named_watch(self) -> str:
        # 1. Label selector transitions: unrelated create (ignored) -> label add (ADDED) -> data patch (MODIFIED) -> label remove (DELETED).
        self.server.clear_requests()
        with self.start_bg(
            "selector-trans",
            "get",
            "configmaps",
            "-n",
            self.ns,
            "-l",
            "trans=yes",
            "-w",
            "--output-watch-events",
            "-o",
            "json",
        ) as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps")
            expect(
                self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_cm("cm-trans", {"v": "0"})).returncode == 0,
                "create unlabeled cm-trans",
            )
            expect(
                self.run_kubectl("label", "configmap", "cm-trans", "-n", self.ns, "trans=yes").returncode == 0,
                "label cm-trans trans=yes",
            )
            expect(
                self.run_kubectl("patch", "configmap", "cm-trans", "-n", self.ns, "--type=merge", "-p", '{"data":{"v":"1"}}').returncode == 0,
                "patch cm-trans",
            )
            expect(
                self.run_kubectl("label", "configmap", "cm-trans", "-n", self.ns, "trans-").returncode == 0,
                "remove trans label",
            )
            bg.wait_stdout(lambda t: '"DELETED"' in t, timeout=15.0, desc="synthetic DELETED on label removal")
            _, out_t, _ = bg.stop()

        evs_t = _non_bookmark_events(parse_json_stream(out_t))
        expect([e["type"] for e in evs_t] == ["ADDED", "MODIFIED", "DELETED"], f"selector transitions wrong: {evs_t}")
        expect([e["object"]["data"]["v"] for e in evs_t] == ["0", "1", "1"], f"selector transition payloads wrong: {evs_t}")
        _strictly_increasing_rvs(evs_t)

        # 2. Named single-object watch (`kubectl get configmap cm-named --watch-only`): ignores unrelated ConfigMaps.
        expect(
            self.run_kubectl("create", "configmap", "cm-named", "-n", self.ns, "--from-literal=x=1").returncode == 0,
            "create cm-named",
        )
        self.server.clear_requests()
        with self.start_bg(
            "named-watch",
            "get",
            "configmap",
            "cm-named",
            "-n",
            self.ns,
            "--watch-only",
            "--output-watch-events",
            "-o",
            "json",
        ) as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps")
            expect(
                self.run_kubectl("create", "configmap", "cm-other-ignored", "-n", self.ns, "--from-literal=x=9").returncode == 0,
                "create cm-other-ignored",
            )
            expect(
                self.run_kubectl("patch", "configmap", "cm-named", "-n", self.ns, "--type=merge", "-p", '{"data":{"x":"2"}}').returncode == 0,
                "patch cm-named",
            )
            expect(self.run_kubectl("delete", "configmap", "cm-named", "-n", self.ns).returncode == 0, "delete cm-named")
            bg.wait_stdout(lambda t: '"DELETED"' in t, timeout=15.0, desc="DELETED on named watch")
            _, out_n, _ = bg.stop()

        evs_n = _non_bookmark_events(parse_json_stream(out_n))
        expect([e["type"] for e in evs_n] == ["MODIFIED", "DELETED"], f"named watch wrong types: {evs_n}")
        expect(all(e["object"]["metadata"]["name"] == "cm-named" for e in evs_n), f"named watch leaked other object: {evs_n}")
        return "selector enter/update/leave (ADDED/MODIFIED/DELETED) + named single-object watch OK"

    def test_06_wait_for_condition_pod_and_deployment(self) -> str:
        # 1. Pod: create Pending pod -> start `kubectl wait --for=condition=Ready` -> patch `/status` -> exits 0 promptly.
        r_p = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_pod("wait-pod"))
        expect(r_p.returncode == 0, f"create wait-pod failed: {r_p.stderr}")

        self.server.clear_requests()
        with self.start_bg("wait-pod-ready", "wait", "--for=condition=Ready", "pod/wait-pod", "-n", self.ns, "--timeout=20s") as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/pods")
            r_st = self.run_kubectl(
                "patch",
                "pod",
                "wait-pod",
                "-n",
                self.ns,
                "--subresource=status",
                "--type=merge",
                "-p",
                '{"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True","reason":"ContainersReady"}]}}',
            )
            expect(r_st.returncode == 0, f"patch pod/status failed: {r_st.stderr}")
            rc, out, err = bg.wait_exit(timeout=15.0)
            expect(rc == 0 and "pod/wait-pod condition met" in out, f"wait pod Ready failed: rc={rc} out={out!r} err={err!r}")

        # 2. Already-met condition returns 0 immediately.
        r_alr = self.run_kubectl("wait", "--for=condition=Ready", "pod/wait-pod", "-n", self.ns, "--timeout=5s")
        expect(r_alr.returncode == 0 and "pod/wait-pod condition met" in r_alr.stdout, f"already-met wait failed: {r_alr.stdout!r} {r_alr.stderr!r}")

        # 3. `condition=Ready=False` live transition via `/status`.
        self.server.clear_requests()
        with self.start_bg("wait-pod-false", "wait", "--for=condition=Ready=False", "pod/wait-pod", "-n", self.ns, "--timeout=20s") as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/pods")
            r_st2 = self.run_kubectl(
                "patch",
                "pod",
                "wait-pod",
                "-n",
                self.ns,
                "--subresource=status",
                "--type=merge",
                "-p",
                '{"status":{"conditions":[{"type":"Ready","status":"False","reason":"PodCompleted"}]}}',
            )
            expect(r_st2.returncode == 0, f"patch pod/status False failed: {r_st2.stderr}")
            rc, out, err = bg.wait_exit(timeout=15.0)
            expect(rc == 0 and "pod/wait-pod condition met" in out, f"wait Ready=False failed: rc={rc} out={out!r} err={err!r}")

        # 4. Deployment: `wait --for=condition=Available` satisfied by `/status` subresource patch while actively waiting.
        r_d = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_deployment("wait-dep", replicas=2))
        expect(r_d.returncode == 0, f"create wait-dep failed: {r_d.stderr}")

        self.server.clear_requests()
        with self.start_bg(
            "wait-dep-avail",
            "wait",
            "--for=condition=Available",
            "deployment/wait-dep",
            "-n",
            self.ns,
            "--timeout=20s",
        ) as bg:
            self.server.wait_for_watch_request(f"/apis/apps/v1/namespaces/{self.ns}/deployments")
            r_dst = self.run_kubectl(
                "patch",
                "deployment",
                "wait-dep",
                "-n",
                self.ns,
                "--subresource=status",
                "--type=merge",
                "-p",
                '{"status":{"replicas":2,"readyReplicas":2,"availableReplicas":2,"conditions":[{"type":"Available","status":"True","reason":"MinimumReplicasAvailable"}]}}',
            )
            expect(r_dst.returncode == 0, f"patch deployment/status failed: {r_dst.stderr}")
            rc, out, err = bg.wait_exit(timeout=15.0)
            expect(
                rc == 0 and "deployment.apps/wait-dep condition met" in out,
                f"wait deployment Available failed: rc={rc} out={out!r} err={err!r}",
            )
        return "Pod Ready=True/already/False + Deployment Available live /status transitions OK"

    def test_07_wait_for_jsonpath(self) -> str:
        r_cr = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_cm("wait-jp", {"k": "pending"}))
        expect(r_cr.returncode == 0, r_cr.stderr)

        # 1. Actively waiting for `{.data.k}=v`, satisfied by mid-wait patch.
        self.server.clear_requests()
        with self.start_bg("wait-jp", "wait", "--for=jsonpath={.data.k}=v", "configmap/wait-jp", "-n", self.ns, "--timeout=20s") as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps")
            r_p = self.run_kubectl("patch", "configmap", "wait-jp", "-n", self.ns, "--type=merge", "-p", '{"data":{"k":"v"}}')
            expect(r_p.returncode == 0, r_p.stderr)
            rc, out, err = bg.wait_exit(timeout=15.0)
            expect(rc == 0 and "configmap/wait-jp condition met" in out, f"wait jsonpath failed: rc={rc} out={out!r} err={err!r}")

        # 2. Already matched jsonpath returns 0 immediately.
        r_ok = self.run_kubectl("wait", "--for=jsonpath={.data.k}=v", "configmap/wait-jp", "-n", self.ns, "--timeout=5s")
        expect(r_ok.returncode == 0 and "configmap/wait-jp condition met" in r_ok.stdout, f"already-matched jsonpath failed: {r_ok.stderr}")

        # 3. Unmet jsonpath times out nonzero with explicit timeout diagnostic.
        r_to = self.run_kubectl("wait", "--for=jsonpath={.data.k}=never", "configmap/wait-jp", "-n", self.ns, "--timeout=2s", timeout=15)
        expect(r_to.returncode != 0, "unmet jsonpath wait unexpectedly succeeded")
        expect("timed out waiting for the condition" in r_to.stderr.lower(), f"unexpected timeout stderr: {r_to.stderr!r}")
        return "live jsonpath={.data.k}=v + already-met + timeout expiry OK"

    def test_08_wait_for_delete_create_and_timeout(self) -> str:
        # 1. `wait --for=delete` while actively watching -> exits 0 promptly upon deletion.
        expect(self.run_kubectl("create", "configmap", "wait-del", "-n", self.ns, "--from-literal=a=1").returncode == 0, "create wait-del")
        self.server.clear_requests()
        with self.start_bg("wait-del", "wait", "--for=delete", "configmap/wait-del", "-n", self.ns, "--timeout=20s") as bg:
            self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps")
            expect(self.run_kubectl("delete", "configmap", "wait-del", "-n", self.ns).returncode == 0, "delete wait-del")
            rc, out, err = bg.wait_exit(timeout=15.0)
            expect(rc == 0 and "configmap/wait-del condition met" in out, f"wait --for=delete failed: rc={rc} out={out!r} err={err!r}")

        # 2. `wait --for=delete` on already-absent object returns 0 cleanly.
        r_abs = self.run_kubectl("wait", "--for=delete", "configmap/never-existed", "-n", self.ns, "--timeout=5s")
        expect(r_abs.returncode == 0, f"wait --for=delete on absent object failed: rc={r_abs.returncode} err={r_abs.stderr!r}")

        # 3. `wait --for=delete` timeout expiry when object is NOT deleted.
        expect(self.run_kubectl("create", "configmap", "wait-alive", "-n", self.ns, "--from-literal=a=1").returncode == 0, "create wait-alive")
        r_del_to = self.run_kubectl("wait", "--for=delete", "configmap/wait-alive", "-n", self.ns, "--timeout=2s", timeout=15)
        expect(r_del_to.returncode != 0, "wait --for=delete on live object unexpectedly succeeded")
        expect("timed out waiting for the condition" in r_del_to.stderr.lower(), f"unexpected delete timeout stderr: {r_del_to.stderr!r}")

        # 4. `wait --for=create` while actively waiting -> exits 0 promptly when object is created.
        #    Note: upstream `kubectl wait --for=create` polls GET (receiving 404 until creation).
        self.server.clear_requests()
        with self.start_bg("wait-create", "wait", "--for=create", "configmap/wait-future", "-n", self.ns, "--timeout=20s") as bg:
            self.server.wait_for_request("GET", f"/api/v1/namespaces/{self.ns}/configmaps/wait-future", status=404)
            expect(
                self.run_kubectl("create", "configmap", "wait-future", "-n", self.ns, "--from-literal=ok=true").returncode == 0,
                "create wait-future",
            )
            rc, out, err = bg.wait_exit(timeout=15.0)
            expect(rc == 0 and "configmap/wait-future condition met" in out, f"wait --for=create failed: rc={rc} out={out!r} err={err!r}")

        # 5. `wait --for=condition=Ready` timeout expiry on object without condition.
        r_cond_to = self.run_kubectl("wait", "--for=condition=Ready", "configmap/wait-alive", "-n", self.ns, "--timeout=2s", timeout=15)
        expect(r_cond_to.returncode != 0, "unmet condition wait unexpectedly succeeded")
        expect("timed out waiting for the condition" in r_cond_to.stderr.lower(), f"unexpected condition timeout stderr: {r_cond_to.stderr!r}")
        return "wait --for=delete (live/absent/timeout) + --for=create (live) + condition timeout OK"

    def test_09_watchlist_bookmarks_and_protobuf_watch(self) -> str:
        # 1. WatchList (`sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true`).
        seed = {
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                _cm("wl-a", {"n": "1"}, labels={"wl": "1"}),
                _cm("wl-b", {"n": "2"}, labels={"wl": "1"}),
            ],
        }
        expect(self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=seed).returncode == 0, "seed wl-{a,b}")

        wl_path = (
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=2"
            "&labelSelector=wl%3D1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true"
        )
        r_wl = self.run_kubectl("get", "--raw", wl_path, timeout=20)
        expect(r_wl.returncode == 0, f"WatchList raw watch failed: {r_wl.stderr}")
        evs = parse_watch_body(r_wl.stdout)
        end_bm_rv = _assert_watchlist_initial_events(evs, {"wl-a", "wl-b"}, "WatchList")

        # 2. WatchList without `allowWatchBookmarks=true` is permitted by upstream
        #    KEP-3157 / `ValidateListOptions`: streams initial ADDED events and omits
        #    the synthetic `k8s.io/initial-events-end` BOOKMARK.
        #    Missing `resourceVersionMatch=NotOlderThan` still fails with 422.
        r_no_bm = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=2"
            "&labelSelector=wl%3D1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan",
            timeout=20,
        )
        expect(r_no_bm.returncode == 0, f"WatchList without allowWatchBookmarks failed: {r_no_bm.stderr!r}")
        no_bm_evs = parse_watch_body(r_no_bm.stdout)
        expect(
            [e.get("type") for e in no_bm_evs] == ["ADDED", "ADDED"]
            and {e["object"]["metadata"]["name"] for e in no_bm_evs} == {"wl-a", "wl-b"}
            and not any(e.get("type") == "BOOKMARK" for e in no_bm_evs),
            f"expected initial ADDED events without BOOKMARK when allowWatchBookmarks omitted, got: {no_bm_evs}",
        )

        r_no_rvm = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&sendInitialEvents=true&allowWatchBookmarks=true",
        )
        expect(r_no_rvm.returncode != 0 and "resourceversionmatch" in r_no_rvm.stderr.lower(), f"missing resourceVersionMatch err: {r_no_rvm.stderr!r}")

        # 3. Periodic progress bookmarks (`allowWatchBookmarks=true`) advance RV across unrelated writes.
        r_ls = self.run_kubectl("get", "--raw", f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=bm%3Dnone")
        expect(r_ls.returncode == 0, r_ls.stderr)
        start_rv = int(json.loads(r_ls.stdout)["metadata"]["resourceVersion"])

        bm_path = (
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&allowWatchBookmarks=true"
            f"&timeoutSeconds=4&labelSelector=bm%3Dnone&resourceVersion={start_rv}"
        )
        box: dict = {}

        def _watch_bm() -> None:
            try:
                box["res"] = self.client.request("GET", bm_path, timeout=20)
            except Exception as exc:  # noqa: BLE001
                box["err"] = exc

        self.server.clear_requests()
        t = threading.Thread(target=_watch_bm, daemon=True)
        t.start()
        self.server.wait_for_watch_request(f"/api/v1/namespaces/{self.ns}/configmaps", query_contains={"allowWatchBookmarks": "true"})
        r_unrel = self.run_kubectl(
            "create",
            "configmap",
            "bm-unrelated",
            "-n",
            self.ns,
            "--from-literal=x=1",
            "-o",
            "json",
        )
        expect(r_unrel.returncode == 0, r_unrel.stderr)
        unrel_rv = int(json.loads(r_unrel.stdout)["metadata"]["resourceVersion"])
        t.join(25)
        expect("res" in box, f"progress bookmark watch failed: {box.get('err')!r}")
        bm_res = box["res"]
        expect(bm_res.data["status"] == 200, bm_res.data)
        bm_evs = parse_watch_body(bm_res.raw if bm_res.raw is not None else b"")
        expect(bool(bm_evs) and all(e["type"] == "BOOKMARK" for e in bm_evs), f"expected only BOOKMARK events, got: {bm_evs}")
        bm_rvs = [int(e["object"]["metadata"]["resourceVersion"]) for e in bm_evs]
        expect(
            all(rv >= start_rv for rv in bm_rvs) and max(bm_rvs) >= unrel_rv,
            f"progress bookmarks did not advance to unrelated write RV {unrel_rv}: {bm_rvs} (start={start_rv})",
        )

        # 4. Protobuf watch stream framing (`application/vnd.kubernetes.protobuf;stream=watch`).
        pb_res = self.client.request(
            "GET",
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=2&labelSelector=wl%3D1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true",
            headers={"Accept": "application/vnd.kubernetes.protobuf;stream=watch"},
            timeout=20,
        )
        expect(pb_res.data["status"] == 200, pb_res.data)
        expect(
            pb_res.headers.get("content-type", "").startswith("application/vnd.kubernetes.protobuf"),
            f"unexpected protobuf watch content-type: {pb_res.headers}",
        )
        pb_events = (pb_res.data.get("body") or {}).get("events") or []
        _assert_watchlist_initial_events(pb_events, {"wl-a", "wl-b"}, "Protobuf WatchList")
        return f"WatchList (end RV {end_bm_rv}) + 422 guards + progress bookmarks ({start_rv}->{max(bm_rvs)}) + protobuf watch OK"

    def test_10_invalid_resource_version_diagnostics(self) -> str:
        # Non-numeric RV: HTTP 400 with exact upstream strconv.ParseUint invalid syntax diagnostic.
        self.server.clear_requests()
        r_bad = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=2&resourceVersion=notanumber",
            timeout=15,
        )
        expect(r_bad.returncode != 0, f"expected nonzero exit for invalid RV, got out={r_bad.stdout!r}")
        want_bad = 'resourceVersion: Invalid value: "notanumber": strconv.ParseUint: parsing "notanumber": invalid syntax'
        expect(want_bad in r_bad.stderr, f"expected {want_bad!r} in stderr, got: {r_bad.stderr!r}")
        reqs_bad = self.server.get_requests()
        expect(
            any(
                q["method"] == "GET"
                and q["status"] == 400
                and parse_qs(urlsplit(q["target"]).query).get("resourceVersion") == ["notanumber"]
                for q in reqs_bad
            ),
            f"expected HTTP 400 for invalid RV in /requests, got: {reqs_bad}",
        )

        # Overflow RV: HTTP 400 with exact upstream strconv.ParseUint value out of range diagnostic.
        big_rv = "99999999999999999999999999"
        self.server.clear_requests()
        r_ovf = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/configmaps?watch=1&timeoutSeconds=2&resourceVersion={big_rv}",
            timeout=15,
        )
        expect(r_ovf.returncode != 0, f"expected nonzero exit for overflow RV, got out={r_ovf.stdout!r}")
        want_ovf = f'resourceVersion: Invalid value: "{big_rv}": strconv.ParseUint: parsing "{big_rv}": value out of range'
        expect(want_ovf in r_ovf.stderr, f"expected {want_ovf!r} in stderr, got: {r_ovf.stderr!r}")
        reqs_ovf = self.server.get_requests()
        expect(
            any(
                q["method"] == "GET"
                and q["status"] == 400
                and parse_qs(urlsplit(q["target"]).query).get("resourceVersion") == [big_rv]
                for q in reqs_ovf
            ),
            f"expected HTTP 400 for overflow RV in /requests, got: {reqs_ovf}",
        )
        return "invalid syntax + value out of range upstream strconv.ParseUint diagnostics (HTTP 400) OK"

    def run_all(self) -> bool:
        tests = [
            ("get-watch-streaming-and-output-watch-events", self.test_01_get_watch_streaming_and_output_watch_events),
            ("watch-only-skips-initial-list", self.test_02_watch_only_skips_initial_list),
            ("watch-resume-from-resource-version", self.test_03_watch_resume_from_resource_version),
            ("watch-410-expired-compacted-rv", self.test_04_watch_410_expired_compacted_rv),
            ("selector-transitions-and-named-watch", self.test_05_selector_transitions_and_named_watch),
            ("wait-for-condition-pod-and-deployment", self.test_06_wait_for_condition_pod_and_deployment),
            ("wait-for-jsonpath", self.test_07_wait_for_jsonpath),
            ("wait-for-delete-create-and-timeout", self.test_08_wait_for_delete_create_and_timeout),
            ("watchlist-bookmarks-and-protobuf-watch", self.test_09_watchlist_bookmarks_and_protobuf_watch),
            ("invalid-resource-version-diagnostics", self.test_10_invalid_resource_version_diagnostics),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _phase1_watch_group():
    """Project the registered `GROUPS["watch"]` capability group onto Phase-1
    (`rk-apiserver` before Phase-2 `rk-crd`), asserting the excluded CRD step
    set matches `PHASE2_CRD_STEPS` exactly so new upstream steps are never
    silently skipped."""
    base = GROUPS["watch"]
    all_steps = base.build()
    all_ids = {s.id for s in all_steps}
    missing = sorted(PHASE2_CRD_STEPS - all_ids)
    expect(not missing, f"GROUPS['watch'] no longer contains expected Phase-2 CRD steps: {missing}")
    phase1_steps = [s for s in all_steps if s.id not in PHASE2_CRD_STEPS]
    expect(len(phase1_steps) == len(all_steps) - len(PHASE2_CRD_STEPS), "step filter mismatch")
    return dataclasses.replace(base, build=lambda: phase1_steps, uses_crd=False), len(phase1_steps)


def run_registered_watch_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `watch` capability group from
    `tools/kubectl-skew-harness` (`--profile apiserver`, Phase-1 non-CRD steps)
    against the live `HarnessServer` for every selected kubectl slot."""
    group, expected_steps = _phase1_watch_group()
    skew_work = workdir / "skew-watch-work"
    skew_out = workdir / "skew-watch-out"
    skew_work.mkdir(parents=True, exist_ok=True)
    skew_out.mkdir(parents=True, exist_ok=True)

    aux_kubectl = bins[slots[0]][1]
    skew_bins = {f"kubectl@{s}": bins[s][1] for s in slots}
    skew_client = KubeClient(
        aux_kubectl,
        server.kubeconfig,
        skew_work,
        env=base_env(skew_work / "client-home"),
    )
    facts = _server_facts(aux_kubectl, server.kubeconfig, base_env(skew_work / "facts-home"))
    owner = RunOwner(skew_client)
    skew_args = argparse.Namespace(
        profile="apiserver",
        helm_kubectl=slots[0],
        namespace="skew",
        workdir=skew_work,
        images={k: v for k, v in versions["images"].items() if k != "comment"},
        verbose=verbose,
        keep_namespaces=False,
        reclaim_stale_namespaces=False,
        fail_fast=False,
        keep_workdir=False,
    )
    plan = [(group, slot) for slot in slots]
    print(
        f"==> [test-kubectl-watch] running registered skew-harness group '{group.name}' "
        f"(--profile apiserver, {expected_steps} Phase-1 steps/slot; {len(PHASE2_CRD_STEPS)} Phase-2 CRD steps deferred to rk-crd)",
        flush=True,
    )
    results, interrupted = execute_plan(
        plan,
        skew_args,
        skew_bins,
        server.kubeconfig,
        skew_client,
        facts,
        versions,
        skew_out,
        owner,
        guard,
    )
    if interrupted is not None:
        raise interrupted

    summary = {
        "profile": "apiserver",
        "server": {"version": facts.get("serverVersion")},
        "results": results,
        "overall": overall_status(results),
        **({"cleanup_errors": owner.errors} if owner.errors else {}),
    }
    print(render_table(summary), flush=True)

    passed = 0
    failed = 0
    failures: list[str] = []
    if len(results) != len(slots):
        failed += 1
        failures.append(f"skew-watch: expected {len(slots)} slot results, got {len(results)}")

    for row in results:
        client_id = row["client"]
        ver = row["version"]
        passed += int(row["pass"])
        transcript_path = skew_out / group.name / f"{client_id}.json"
        step_failures = 0
        if transcript_path.is_file():
            transcript = json.loads(transcript_path.read_text())
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-watch prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                if step.get("status") == "fail":
                    step_failures += 1
                    bad_checks = [
                        f"{c['check']} ({c.get('detail', '')})".strip()
                        for c in step.get("checks", [])
                        if not c.get("ok")
                    ]
                    err_snip = str(step.get("stderr") or "").strip().replace("\n", " | ")[:240]
                    detail = "; ".join(bad_checks) if bad_checks else "step failed"
                    if err_snip:
                        detail = f"{detail} [stderr: {err_snip}]"
                    failures.append(f"{client_id} ({ver}) skew-watch/{step['id']}: {detail}")
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-watch cleanup: {ce}")
        if row["status"] != "PASS" or int(row["pass"]) != expected_steps:
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]))
                failures.append(
                    f"{client_id} ({ver}) skew-watch status={row['status']} "
                    f"(pass={row['pass']}/{expected_steps}, fail={row['fail']})"
                )
        failed += step_failures

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-watch overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-watch gate")
    ap.add_argument("--harness-bin", required=True, help="Path to built rk-apiserver client_go_harness binary")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned in versions.json)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache directory")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose output for registered skew-harness steps")
    args = ap.parse_args(argv)

    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    bad = [s for s in slots if s not in versions["kubectl"]]
    if bad:
        raise SystemExit(f"unknown kubectl slot(s) {bad}; pinned: {', '.join(versions['kubectl'])}")

    cache = Path(args.cache_dir)
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    total_pass = 0
    total_fail = 0
    all_failures: list[str] = []
    t0 = time.monotonic()

    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-watch-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(f"==> [test-kubectl-watch] live rk-apiserver (RBAC + admission) ready at {server.url}", flush=True)
                    # Run registered `GROUPS["watch"]` BEFORE targeted tests compact the store,
                    # then run targeted E2E tests (including deterministic compaction + 410 Expired).
                    skew_pass, skew_fail, skew_failures = run_registered_watch_group(
                        server,
                        slots,
                        bins,
                        versions,
                        workdir,
                        guard,
                        verbose=args.verbose,
                    )
                    total_pass += skew_pass
                    total_fail += skew_fail
                    all_failures.extend(skew_failures)

                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(f"==> [test-kubectl-watch] testing kubectl {slot} ({ver})", flush=True)
                        runner = Runner(server, slot, ver, kbin, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)
        except Interrupted as exc:
            with guard.deferred():
                kill_children()
            print(
                f"test-kubectl-watch: interrupted by {signal.Signals(exc.signum).name}; harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(f"==> [test-kubectl-watch] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) [{tested}]")
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
