#!/usr/bin/env python3
"""Measure BlueStore commits and synchronous CephFS writes on the lab mount."""
import argparse
import contextlib
import json
import math
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time


def profile(osd, value=None):
    """Use the local admin socket only. Never change the cluster config DB."""
    action = ["get", "osd_mclock_profile"] if value is None else ["set", "osd_mclock_profile", value]
    reply = subprocess.check_output(["sudo", "ceph", "daemon", f"osd.{osd}", "config", *action],
                                    text=True, timeout=60)
    if value is None:
        return json.loads(reply)["osd_mclock_profile"]
    if profile(osd) != value:
        raise RuntimeError(f"osd.{osd} did not activate {value}")


def compare_profiles(rounds):
    """Bracket two client-priority batches with the same balanced baseline."""
    def batch(mode):
        if any(profile(i) != mode for i in range(3)):
            raise RuntimeError(f"expected three local OSDs running {mode}")
        raw = subprocess.check_output([sys.executable, "-IB", __file__, "--client-only",
                                       "--rounds", str(rounds)], text=True, timeout=180 * rounds + 120)
        result = json.loads(raw)
        if any(profile(i) != mode for i in range(3)):
            raise RuntimeError("profile changed during the sample")
        print(json.dumps({"profile": mode, **result}), flush=True)

    batch("balanced")
    with contextlib.ExitStack() as restore:
        for i in range(3):
            # Register before setting: a timeout can occur after a successful write.
            restore.callback(profile, i, "balanced")
            profile(i, "high_client_ops")
        batch("high_client_ops")
        batch("high_client_ops")
    batch("balanced")


def device_counters():
    """Sample only the dedicated data devices attached by ceph-lab-disks.sh."""
    result = {}
    for i in range(3):
        serial = f"rk-data-{i + 3}"
        disk = Path(f"/dev/disk/by-id/virtio-{serial}").resolve(strict=True)
        root = Path("/sys/block") / disk.name
        if (root / "serial").read_text().strip() != serial:
            raise ValueError("unexpected data device")
        result[serial] = (disk.name, (root / "queue/write_cache").read_text().strip(),
                          list(map(int, (root / "stat").read_text().split())))
    return result


def device_delta(before, after):
    """Linux block stats count completed writes and flushes separately."""
    disk, policy, start = before
    other, current, end = after
    if (disk, policy) != (other, current) or min(len(start), len(end)) < 17:
        raise ValueError("device or cache mode changed, or missing flush counters")
    row = {"device": disk, "write_cache": policy}
    for key, index, duration in (("write", 4, 7), ("flush", 15, 16)):
        count = end[index] - start[index]
        elapsed = end[duration] - start[duration]
        if count < 0 or elapsed < 0:
            raise ValueError("device counters reset")
        row[key + "_count"] = count
        row[key + "_mean_ms"] = elapsed / count if count else None
    return row


def counters(offline=None):
    result = {}
    for i in range(3):
        if i == offline:
            continue
        raw = subprocess.check_output(["sudo", "ceph", "tell", f"osd.{i}", "perf",
                                       "dump", "-f", "json"], timeout=40)
        result[i] = json.loads(raw)["bluestore"]["kv_commit_lat"]
    return result


def mean_ms(start, end):
    count = end["avgcount"] - start["avgcount"]
    elapsed = end["sum"] - start["sum"]
    if count <= 0 or elapsed < 0:
        raise ValueError("missing commits or counters reset during measurement")
    return 1000 * elapsed / count


def summary(samples):
    if not samples or any(not math.isfinite(x) or x < 0 for x in samples):
        raise ValueError("invalid or missing fsync measurements")
    ordered = sorted(samples)
    return {"fsync_count": len(samples), "fsync_median_ms": statistics.median(ordered),
            "fsync_p95_ms": ordered[math.ceil(.95 * len(ordered)) - 1],
            "fsync_p99_ms": ordered[math.ceil(.99 * len(ordered)) - 1],
            "fsync_max_ms": ordered[-1]}


writer = """
import json, os, sys, tempfile, time
samples = []
writes = []
started = time.monotonic_ns()
with tempfile.TemporaryFile(dir=sys.argv[2] if len(sys.argv) == 3 else '/mnt/rkshare/data', buffering=0) as f:
    opened = time.monotonic_ns()
    for i in range(int(sys.argv[1])):
        payload = os.urandom(4096)
        start = time.monotonic_ns()
        if f.write(payload) != len(payload):
            raise OSError('short write')
        written = time.monotonic_ns()
        os.fsync(f.fileno())
        samples.append((time.monotonic_ns() - start) / 1e6)
        writes.append((written - start) / 1e6)
    done = time.monotonic_ns()
closed = time.monotonic_ns()
print(json.dumps({"samples": samples, "writes": writes, "open_ms": (opened-started)/1e6,
                  "close_ms": (closed-done)/1e6, "elapsed_ms": (closed-started)/1e6}))
"""


def breakdown(samples, writes):
    """Attribute the worst durable write without subtracting unrelated percentiles."""
    if not samples or len(writes) != len(samples):
        raise ValueError("incomplete write timings")
    syncs = [total - write for total, write in zip(samples, writes)]
    result = {}
    for phase, times in (("write", writes), ("sync", syncs)):
        result.update({key.replace("fsync_", phase + "_"): value
                       for key, value in summary(times).items()})
    worst = max(range(len(samples)), key=samples.__getitem__)
    result["slowest"] = {"index": worst, "write_ms": writes[worst], "sync_ms": syncs[worst]}
    return result


def compare_allocation(directory, rounds):
    """Compare first writes to sparse and reserved blocks with identical flushes."""
    modes = ("sparse", "reserved", "overwrite")
    samples = {mode: [] for mode in modes}
    size = 64 * 4096
    for turn in range(rounds):
        with (tempfile.TemporaryFile(dir=directory) as sparse,
              tempfile.TemporaryFile(dir=directory) as reserved,
              tempfile.TemporaryFile(dir=directory) as overwrite):
            sparse.truncate(size)
            os.posix_fallocate(reserved.fileno(), 0, size)
            overwrite.write(os.urandom(size))
            files = [sparse, reserved, overwrite]
            for f in files:
                f.flush()
                os.fsync(f.fileno())
            for block in range(64):
                data = os.urandom(4096)
                for step in range(3):
                    index = (step + block + turn) % 3
                    fd = files[index].fileno()
                    start = time.monotonic_ns()
                    if os.pwrite(fd, data, block * 4096) != len(data):
                        raise OSError("short write")
                    os.fsync(fd)
                    elapsed = time.monotonic_ns() - start
                    samples[modes[index]].append(elapsed / 1e6)
    return {name: summary(values) for name, values in samples.items()}


def compare_disks(first, second, rounds):
    """Alternate placement to reduce time bias. Never open an existing file."""
    if os.stat(first).st_dev == os.stat(second).st_dev:
        raise ValueError("expected two distinct guest filesystems")
    samples = [[], []]
    batches = [[], []]
    for turn in range(rounds):
        for index in ((0, 1) if turn % 2 == 0 else (1, 0)):
            path = (first, second)[index]
            data = json.loads(subprocess.check_output(
                [sys.executable, "-I", "-", "64", path], input=writer, text=True, timeout=180))
            batch = data["samples"]
            if len(batch) != 64:
                raise ValueError("incomplete disk measurements")
            batches[index].append(summary(batch))
            samples[index].extend(batch)
    return {key: {**summary(samples[i]), "rounds": batches[i]}
            for i, key in enumerate(("baseline", "candidate"))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-fsync-ms", type=int, help="fail on any slower client write")
    parser.add_argument("--rounds", type=int, default=1,
                        help="continuous batches of 64 synchronous writes (1-64)")
    parser.add_argument("--p95-fsync-ms", type=int, help="maximum sustained p95 in each batch")
    parser.add_argument("--client-only", action="store_true",
                        help="measure the mounted client during peering without querying daemons")
    parser.add_argument("--device-stats", action="store_true",
                        help="record dedicated raw disk cache modes and write/flush timing")
    parser.add_argument("--offline", type=int, choices=range(3),
                        help="skip counters on a stopped peer during degraded writes")
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--compare-profiles", action="store_true",
                            help="temporarily test client priority on three local balanced OSDs")
    comparison.add_argument("--compare-allocation", metavar="DIR",
                            help="compare sparse, preallocated and initialized scratch files")
    comparison.add_argument("--compare-disks", nargs=2, metavar=("BASE", "CANDIDATE"),
                        help="compare scratch directories on distinct guest disks, without Ceph")
    args = parser.parse_args()
    if not 1 <= args.rounds <= 64:
        parser.error("rounds must be in [1,64]")
    if args.p95_fsync_ms is not None and args.p95_fsync_ms <= 0:
        parser.error("expected positive p95 limit")
    if args.max_fsync_ms is not None and args.max_fsync_ms <= 0:
        parser.error("expected positive millisecond limit")
    if socket.gethostname() != "rkextlab":
        raise SystemExit("isolated lab only")
    if args.compare_profiles or args.compare_disks or args.compare_allocation is not None:
        if (args.offline is not None or args.client_only or args.device_stats or args.p95_fsync_ms or args.max_fsync_ms):
            parser.error("comparison cannot use single-run options")
        if args.compare_profiles:
            compare_profiles(args.rounds)
            sys.exit(0)
        result = (compare_disks(*args.compare_disks, args.rounds) if args.compare_disks
                  else compare_allocation(args.compare_allocation, args.rounds))
        print(json.dumps(result))
        sys.exit(0)
    subprocess.run(["ssh", "rkA", "findmnt -n -t ceph --mountpoint /mnt/rkshare >/dev/null"],
                   check=True)
    before = {} if args.client_only else counters(args.offline)
    devices = device_counters() if args.device_stats else {}
    timing = json.loads(subprocess.check_output(["ssh", "rkA", f"sudo python3 -I - {64 * args.rounds}"],
                                                 input=writer, text=True, timeout=180 * args.rounds))
    samples = timing.pop("samples")
    timing["components"] = breakdown(samples, timing.pop("writes"))
    if devices:
        final = device_counters()
        timing["devices"] = {name: device_delta(start, final[name]) for name, start in devices.items()}
    after = {} if args.client_only else counters(args.offline)
    if len(samples) != 64 * args.rounds:
        raise SystemExit("incomplete fsync measurements")
    batches = [summary(samples[i:i + 64]) for i in range(0, len(samples), 64)]
    print(json.dumps({"kv_commit_mean_ms": {i: mean_ms(before[i], after[i]) for i in before},
                      **timing, **summary(samples), "rounds": batches}))
    if args.p95_fsync_ms is not None and any(
            row["fsync_p95_ms"] > args.p95_fsync_ms for row in batches):
        raise SystemExit(f"batch p95 exceeded {args.p95_fsync_ms} ms")
    if args.max_fsync_ms is not None and max(samples) > args.max_fsync_ms:
        raise SystemExit(f"fsync exceeded {args.max_fsync_ms} ms")
