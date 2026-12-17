#!/usr/bin/env python3
"""Rehearse single-node recovery and optionally an upgrade in a private fake-runtime cluster."""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
from pathlib import Path

from run import NEXT_LINE, node_ready


def invoke(*args: str | Path, expected: int = 0) -> str:
    result = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
    if result.returncode != expected:
        raise RuntimeError(f"{args[0]} {args[1]} exited {result.returncode}, expected {expected}. "
                           f"{result.stderr[-1000:]}")
    return result.stdout.strip()


@contextlib.contextmanager
def server(binary: Path, data: Path):
    """Wait for the printed next command. Never fall back to the caller's cluster."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = f"127.0.0.1:{sock.getsockname()[1]}"
    config = data / "admin.kubeconfig"
    ready = threading.Event()
    startup_done = threading.Event()
    with (data.parent / f"{data.name}.log").open("w+") as log:
        proc = subprocess.Popen([binary, "server", "--fake-runtime", "--data-dir", data,
                                 "--bind-addr", addr, "--no-metrics"], text=True,
                                stdout=subprocess.PIPE, stderr=log)

        def read_stdout() -> None:
            try:
                for line in proc.stdout:
                    match = NEXT_LINE.fullmatch(line.strip())
                    if match and Path(match[1]) == config:
                        ready.set()
                        startup_done.set()
            finally:
                startup_done.set()

        reader = threading.Thread(target=read_stdout, daemon=True)
        reader.start()
        try:
            if not startup_done.wait(45) or not ready.is_set() or proc.poll() is not None:
                log.seek(0)
                raise RuntimeError(f"server failed to become ready. {log.read()[-1000:]}")
            yield config
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            finally:
                reader.join(timeout=5)
                proc.stdout.close()
        if proc.returncode != 0:
            raise RuntimeError(f"unclean shutdown with exit {proc.returncode}")


def check_metrics(kubectl: Path, config: Path) -> None:
    """Exercise real watch setup and scheduling before checking the scrape."""
    client = (kubectl, "--kubeconfig", config)
    path = ("/api/v1/namespaces/default/configmaps?watch=true&sendInitialEvents=true"
            "&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true&timeoutSeconds=2")
    stream = invoke(*client, "get", f"--raw={path}")
    events = [json.loads(line) for line in stream.splitlines() if line]
    if not any(event["type"] == "BOOKMARK" and
               event["object"]["metadata"].get("annotations", {}).get("k8s.io/initial-events-end") == "true"
               for event in events):
        raise RuntimeError("WatchList did not send the initial-events-end bookmark")
    invoke(*client, "run", "schedule-check", "--restart=Never", "--image=registry.k8s.io/pause:3.10")
    invoke(*client, "wait", "--for=condition=Ready", "pod/schedule-check", "--timeout=30s")
    scrape = invoke(*client, "get", "--raw=/metrics")
    required = {
        "apiserver_watch_list_duration_seconds_count": {"resource": "configmaps", "scope": "namespace"},
        "apiserver_init_events_total": {"resource": "configmaps"},
        "apiserver_resource_objects": {"resource": "configmaps"},
        "apiserver_resource_size_estimate_bytes": {"resource": "configmaps"},
        "scheduler_scheduling_algorithm_duration_seconds_count": {},
        "scheduler_pod_scheduling_sli_duration_seconds_count": {},
        "scheduler_framework_extension_point_duration_seconds_count": {"extension_point": "Bind", "status": "Success"},
        "scheduler_scheduling_attempt_duration_seconds_count": {"result": "scheduled"},
    }
    for line in scrape.splitlines():
        sample, _, value = line.rpartition(" ")
        name = sample.partition("{")[0]
        if name in required and value.isdecimal() and int(value) > 0:
            labels = dict(re.findall(r'(\w+)="([^"]*)"', sample))
            if required[name].items() <= labels.items():
                del required[name]
    if required:
        raise RuntimeError(f"metrics missing or zero after scheduling and WatchList: {sorted(required)}")
    print(json.dumps({"gate": "watch-and-scheduler-metrics", "ok": True}))


def check_state(kubectl: Path, config: Path, expected: str) -> None:
    client = (kubectl, "--kubeconfig", config)
    if invoke(*client, "get", "--raw=/readyz") != "ok" or not node_ready(str(kubectl), str(config)):
        raise RuntimeError("API or node is not ready")
    state = invoke(*client, "get", "configmap", "recovery-check", "-o", "jsonpath={.data.state}")
    if state != expected:
        raise RuntimeError(f"expected ConfigMap state {expected!r}, got {state!r}")


def rehearse(binary: Path, kubectl: Path, root: Path, previous: Path | None = None) -> None:
    data, restored, archive = root / "demo", root / "restored", root / "state.rksnap"
    source = previous or binary
    snapshot = (source, "ctl", "snapshot")
    with server(source, data) as config:
        if not node_ready(str(kubectl), str(config)):
            raise RuntimeError("node was not Ready at the next command")
        invoke(kubectl, "--kubeconfig", config, "create", "configmap", "recovery-check",
               "--from-literal=state=before-backup")
        invoke(*snapshot, "save", archive, "--data-dir", data, expected=4)
        if archive.exists():
            raise RuntimeError("refused live save left an archive")
        if previous is None:
            online_archive = root / "online.rksnap"
            online_info = json.loads(
                invoke(*snapshot, "save", online_archive, "--kubeconfig", config, "-o", "json")
            )
            if not online_info.get("ok") or online_info["header"]["source"] != "live":
                raise RuntimeError(f"unexpected online snapshot report: {online_info}")
            invoke(*snapshot, "verify", online_archive)
            print(json.dumps({
                "gate": "online-snapshot",
                "ok": True,
                "head_rev": online_info["header"]["head_rev"],
                "file_len": online_info["file_len"],
            }))
    invoke(*snapshot, "save", archive, "--data-dir", data)
    invoke(*snapshot, "verify", archive)
    info = json.loads(invoke(*snapshot, "status", archive, "-o", "json"))
    if not info["verified"] or info["header"]["key_count"] <= 0:
        raise RuntimeError("snapshot has no verified objects")
    if previous:
        # Exercise both an in-place upgrade and a cold rollback. Never point
        # the previous executable at state written by the candidate.
        with server(binary, data) as config:
            check_state(kubectl, config, "before-backup")
            invoke(kubectl, "--kubeconfig", config, "patch", "configmap", "recovery-check",
                   "--type=merge", "-p", '{"data":{"state":"after-upgrade"}}')
        with server(binary, data) as config:
            check_state(kubectl, config, "after-upgrade")
        rollback = root / "rollback"
        invoke(*snapshot, "restore", archive, "--data-dir", rollback)
        with server(previous, rollback) as config:
            check_state(kubectl, config, "before-backup")
        print(json.dumps({"gate": "upgrade-and-rollback", "ok": True}))
    invoke(binary, "ctl", "snapshot", "restore", archive, "--data-dir", restored)
    with server(binary, restored) as config:
        check_state(kubectl, config, "before-backup")
        check_metrics(kubectl, config)
    print(json.dumps({"gate": "snapshot-recovery", "ok": True, "head_rev": info["header"]["head_rev"]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustkube", required=True, type=Path)
    parser.add_argument("--kubectl", required=True, type=Path)
    parser.add_argument("--previous-rustkube", type=Path,
                        help="create the source with this build, test the upgrade and restore the old state")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rk-recovery-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
        previous = args.previous_rustkube.absolute() if args.previous_rustkube else None
        rehearse(args.rustkube.absolute(), args.kubectl.absolute(), Path(tmp).absolute(), previous)
