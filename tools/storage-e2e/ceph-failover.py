#!/usr/bin/env python3
"""Crash one lab daemon at a time. Prove failover before restarting it."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import itertools
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import time
import uuid


def run(*args, timeout=120):
    return subprocess.check_output(args, timeout=timeout, text=True).strip()


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def ceph(*args, timeout=40):
    return json.loads(run("sudo", "ceph", *args, "-f", "json", timeout=timeout))


def pod(node, *args):
    return run(*shlex.split(os.environ["KUBECTL"]), "-n", "rk-replica",
               "exec", "client-" + node, "--", *args)


def healthy():
    return complete(ceph("status"))


def complete(status):
    # The monitor can answer before the manager publishes its first pgmap.
    pgmap = status.get("pgmap", {})
    groups = pgmap.get("pgs_by_state", [])
    fs = status.get("fsmap", {})
    osds = status.get("osdmap", {})
    return (status.get("health", {}).get("status") == "HEALTH_OK"
            and set(status.get("quorum_names", [])) == {"a", "b", "c"}
            and osds.get("num_up_osds") == osds.get("num_in_osds") == 3
            and fs.get("up") == 1 and fs.get("up:standby", 0) >= 1
            and pgmap.get("num_pgs", 0) > 0
            and all(pg.get("state_name") == "active+clean" for pg in groups)
            and sum(pg.get("count", 0) for pg in groups) == pgmap["num_pgs"])


def check_recovery(events, deadline):
    # Probe on startup, log events and watch expiry. Buffered events
    # and monitor timeouts must not extend the recovery deadline.
    reason = "no monitor response"
    for _ in itertools.chain((None,), events, (None,)):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            status = ceph("status", timeout=min(remaining, 40))
        except subprocess.TimeoutExpired:
            continue
        if complete(status):
            return
        checks = status.get("health", {}).get("checks", {})
        reason = ", ".join(sorted(checks)) or "incomplete quorum, OSD, MDS or PG state"
    raise RuntimeError(f"cluster did not return to healthy, fully replicated state ({reason})")


def wait_clean():
    # Remote monitors need not write the coordinator's local ceph.log.
    # Use cluster events only as wakeups. Always verify the full JSON state.
    # Reserve the last ten seconds for a final probe if the log goes quiet.
    deadline = time.monotonic() + 180
    with subprocess.Popen(["sudo", "timeout", "170", "stdbuf", "-oL", "ceph", "-w"],
                          stdout=subprocess.PIPE, text=True) as watch:
        try:
            # Skip the initial multi-line status banner.
            events = (line for line in watch.stdout if line[:1].isdigit())
            check_recovery(events, deadline)
        finally:
            watch.terminate()


def active_mds():
    fs, = ceph("fs", "dump")["filesystems"]
    name, = [m["name"] for m in fs["mdsmap"]["info"].values() if m["state"] == "up:active"]
    return name


def leader():
    q = ceph("quorum_status")
    require(len(q["quorum_names"]) >= 2, "monitor quorum lost")
    return q["quorum_leader_name"]


@contextlib.contextmanager
def crash(role, daemon, on_restart=None):
    unit = f"rk-{role}-{daemon}.service"
    require(re.fullmatch(r"rk-(osd-[012]|mon-[abc]|mds-[ab])\.service", unit), "unexpected unit")
    path = run("sudo", "systemctl", "show", "-p", "FragmentPath", "--value", unit)
    require(path == "/run/systemd/transient/" + unit, "refusing non-lab service")
    require(healthy(), "do not inject failures into a degraded cluster")
    print(f"Crashing {unit}", flush=True)
    measured = False
    try:
        run("sudo", "systemctl", "kill", "--signal=KILL", "--kill-whom=main", unit)
        yield
        state = run("sudo", "systemctl", "show", "-p", "ActiveState", "--value", unit)
        require(state == "failed", f"unexpected daemon state {state}")
        measured = True
    finally:
        restart = time.monotonic()
        run("sudo", "systemctl", "start", unit)
        if not measured or on_restart is None:
            wait_clean()
        else:
            # A blocked client must not delay the first health probe or
            # extend the recovery deadline. Join both before another fault.
            with ThreadPoolExecutor(max_workers=1) as pool:
                try:
                    sample = pool.submit(on_restart)
                finally:
                    # Even thread creation can fail on a loaded guest.
                    wait_clean()
                elapsed = time.monotonic() - restart
                print(f"Full recovery verified after {elapsed:.2f}s", flush=True)
                sample.result()
            require(healthy(), "cluster degraded during rejoin measurement")


def measure_phase(phase):
    # Do not query daemon counters during peering. The extra monitor
    # round trips can miss the first blocked write after the restart.
    script = Path(__file__).with_name("ceph-latency.py")
    result = json.loads(run("python3", "-IB", str(script), "--client-only", timeout=200))
    require(result["fsync_count"] == 64, "incomplete latency sample")
    print(json.dumps({"phase": phase, **result}), flush=True)


def rejoin():
    """Measure an isolated OSD restart on mounted clients without a pod dependency."""
    root = "/mnt/rkshare"
    for node in ("rkA", "rkB"):
        run("ssh", node, "findmnt", "-n", "-t", "ceph", "--mountpoint", root)
    path = root + "/data/rejoin-" + uuid.uuid4().hex
    # Clean placement groups may precede MDS recovery after a cold boot.
    # Never start a fault while the baseline or the load probe is degraded.
    wait_clean()
    measure_phase("healthy")
    require(healthy(), "cluster degraded during baseline measurement")
    with crash("osd", 2, lambda: measure_phase("rejoining")):
        run("sudo", "ceph", "osd", "down", "2")
        measure_phase("degraded")
        run("ssh", "rkA", "sudo", "dd", "if=/dev/urandom", f"of={path}", "bs=4096",
            "count=64", "conv=fsync,excl", "status=none")
        expected = run("ssh", "rkA", "sudo", "sha256sum", path)
        print("Committed:", expected, flush=True)
    require(run("ssh", "rkB", "sudo", "sha256sum", path) == expected,
            "peer checksum mismatch after rejoin")
    measure_phase("recovered")
    require(healthy(), "cluster degraded after recovery measurement")
    run("ssh", "rkA", "sudo", "rm", "--", path)
    print("Verified cross-client checksum and full recovery", flush=True)


def probe(role):
    token = uuid.uuid4().hex
    path = "/share/" + token
    write = "printf %s \"$1\" | dd of=\"$2\" conv=fsync 2>/dev/null && cat \"$2\""
    require(pod("cp", "sh", "-ec", write, "write", token, path) == token, "initial write failed")
    inode = int(pod("cp", "stat", "-c", "%i", path))
    obj = f"{inode:x}.00000000"
    run("sudo", "rados", "-p", "rkdata", "stat", obj)
    mapping = ceph("osd", "map", "rkdata", obj)
    require(len(set(mapping["acting"])) == 3, "expected three distinct replicas")
    primary = {"mon": leader, "mds": active_mds,
               "osd": lambda: ceph("osd", "map", "rkdata", obj)["acting_primary"]}[role]
    old = primary()
    start = time.monotonic()
    with crash(role, old):
        require(pod("wk", "cat", path) == token, "lost committed data")
        # Force a fresh directory operation and durable write across clients.
        pod("wk", "mkdir", path + ".dir")
        expected = token + "-after"
        actual = pod("wk", "sh", "-ec", write, "write", expected, path)
        require(actual == expected, f"write did not complete: {actual!r}")
        observed = pod("cp", "cat", path)
        require(observed == expected, f"peer saw {observed!r}, expected {expected!r}")
        if role == "mon":
            # A quorum_status read can return the previous election until
            # the leader lease expires. Require a committed monitor write.
            key = "rk-replica-probe/" + token
            try:
                run("sudo", "ceph", "config-key", "set", key, token)
                require(run("sudo", "ceph", "config-key", "get", key) == token,
                        "monitor quorum did not persist the probe")
            finally:
                run("sudo", "ceph", "config-key", "rm", key)
        new = primary()
        require(new != old and new != -1, f"no replacement {role} primary")
        print(f"{role}: {old} -> {new}, read/write verified in {time.monotonic()-start:.2f}s", flush=True)
    require(pod("wk", "cat", path) == token + "-after", "stale data after rejoin")
    pod("cp", "rm", path)
    pod("cp", "rmdir", path + ".dir")
    print(role, "rejoined, all placement groups clean", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roles", nargs="+", choices=["osd", "mds", "mon", "rejoin"])
    args = parser.parse_args()
    require(socket.gethostname() == "rkextlab", "disposable lab only")
    pools = {p["pool_name"]: (p["size"], p["min_size"])
             for p in ceph("osd", "pool", "ls", "detail")}
    require(all(pools.get(n) == (3, 2) for n in ["rkdata", "rkmeta"]), "unsafe replica policy")
    for role in args.roles:
        if role == "rejoin":
            rejoin()
        else:
            probe(role)
