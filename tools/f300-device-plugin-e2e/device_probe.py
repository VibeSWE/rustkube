"""F-300 CI observer. Change only this short-lived process's cgroup, keeping
the same mount namespace, credentials and two read-only loop-device probes.
Both loop descriptors close before migration. The observer exits in the leaf.
"""

import errno
import json
import os
from pathlib import Path
import re
import stat
import sys


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def check_open(dev, marker):
    """Only an error from open itself can be evidence for the device policy."""
    try:
        fd = os.open(dev, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))
    try:
        require(os.read(fd, len(marker)) == marker, f"{dev}: wrong loop marker")
    finally:
        os.close(fd)
    return "OK"


def observe(base, pid, uid, cid, work, devices):
    require(pid > 0 and re.fullmatch(r"[a-zA-Z0-9._-]+", uid), "invalid PID or pod UID")
    require(re.fullmatch(r"[a-zA-Z0-9._-]+", cid), "missing or invalid container ID")
    cgroup = Path(f"/proc/{pid}/cgroup")
    target = cgroup.read_text()
    require(target.startswith("0::/") and len(target.splitlines()) == 1, "expected unified cgroup")
    leaf = Path("/sys/fs/cgroup") / target.strip().removeprefix("0::/")
    # --rt-cgroup-parent contains one private subtree per managed runtime instance.
    instance = leaf.parent.parent
    require(instance.parent == Path(base) / "rustkube"
            and re.fullmatch(r"rk-managed-[1-9][0-9]*-[0-9a-f]{32}", instance.name)
            and leaf.parent.name == f"pod-{uid}" and leaf.name == f"ctr-{cid}",
            f"wrong leaf for pod {uid}, container {cid}: {leaf}")
    membership = leaf / "cgroup.procs"
    require(str(pid) in membership.read_text().split(), "container process not in the leaf")
    require(Path("/proc/self/cgroup").read_text() != target, "observer already in target")

    a, b = devices
    require(a[0] != b[0] and a[2] != b[2], "expected two different loop devices")
    for (dev, major, minor, marker), image in zip(devices, ("a.img", "b.img")):
        require(major == 7 and dev == f"/dev/loop{minor}", f"unexpected loop path {dev}")
        st = os.lstat(dev)
        require(stat.S_ISBLK(st.st_mode) and st.st_rdev == os.makedev(major, minor),
                f"wrong device identity for {dev}")
        backing = Path(f"/sys/dev/block/{major}:{minor}/loop/backing_file").read_text().strip()
        require(os.path.samefile(backing, Path(work) / image), f"foreign loop device {dev}")
        require(check_open(dev, marker.encode()) == "OK", f"baseline read failed on {dev}")
    print(f"F300 observer baseline A={a[0]} B={b[0]} both markers OK", flush=True)

    # Migrate the observer alone. Never move the pod or alter mounts or BPF rules.
    membership.write_text(str(os.getpid()))
    require(Path("/proc/self/cgroup").read_text() == target, "observer migration failed")
    results = [check_open(dev, marker.encode()) for dev, _, _, marker in devices]
    members = membership.read_text().split()
    require(str(pid) in members and str(os.getpid()) in members and cgroup.read_text() == target,
            "lost container or observer during measurement")
    print(f"F300 observer leaf={leaf} pid={pid} A={results[0]} B={results[1]}", flush=True)
    require(results == ["OK", "EPERM"], f"expected A=OK B=EPERM, got {results}")


if __name__ == "__main__":
    observe(*json.loads(sys.argv[1]))
