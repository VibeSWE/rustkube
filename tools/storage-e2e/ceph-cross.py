#!/usr/bin/env python3
"""Stage before peer loss, verify while offline, then check after rejoin.

Set KUBECTL to the lab wrapper. Run on the surviving side of ceph-lab.sh
split (start with mds.b active), or use 'stage --peer ID' for a three-peer
lab. Stop only the staged guest, run 'offline', boot that same guest, and
run 'rejoined' once the cluster has recovered. No step promotes a daemon.
"""
import argparse
import ipaddress
import json
import runpy
import socket
import uuid
from pathlib import Path

helpers = runpy.run_path(str(Path(__file__).with_name("ceph-failover.py")))
pod, ceph, require, active_mds, healthy = (
    helpers[k] for k in ("pod", "ceph", "require", "active_mds", "healthy"))
state = Path.home() / ".rk-peer-probe"


def write(node, path, token):
    script = 'printf %s "$1" | dd of="$2" conv=fsync 2>/dev/null && cat "$2"'
    require(pod(node, "sh", "-ec", script, "write", token, path) == token, "write failed")


def stage(index=None):
    require(not state.exists(), "finish previous recovery first")
    require(healthy(), "need healthy cluster")
    if index is None:
        require(active_mds() == "b", "need remote active MDS")
    else:
        for i in range(3):
            addr = ceph("osd", "find", str(i))["addrs"]["addrvec"][0]["addr"]
            require(ipaddress.ip_address(addr.split(":")[0]).packed[-1] == i + 2,
                    "each OSD must be on its own storage guest")
    victim = 2 if index is None else index
    peer = ceph("osd", "find", str(victim))["addrs"]["addrvec"][0]["addr"].split(":")[0]
    require(ipaddress.ip_address(peer).packed[-1] == victim + 2, "OSD not on peer")
    token = uuid.uuid4().hex
    for i in range(32):
        path = f"/share/{token}-{i}"
        write("cp", path, token)
        inode = int(pod("cp", "stat", "-c", "%i", path))
        obj = f"{inode:x}.00000000"
        mapping = ceph("osd", "map", "rkdata", obj)
        if mapping["acting_primary"] == victim and set(mapping["acting"]) == {0, 1, 2}:
            state.write_text(json.dumps([token, path, obj, index]))
            print("Staged on peer", peer, obj)
            return
        pod("cp", "rm", path)
    raise RuntimeError("could not select a peer-primary object")


def verify(rejoined):
    token, path, obj, *extra = json.loads(state.read_text())
    index = extra[0] if extra else None
    victim = 2 if index is None else index
    survivors = {0, 1, 2} - {victim}
    monitors = {"a", "b", "c"} - {"abc"[victim]}
    if rejoined:
        require(healthy(), "cluster has not resynchronized")
        require(set(ceph("osd", "map", "rkdata", obj)["acting"]) == {0, 1, 2}, "missing replica")
        require(pod("wk", "cat", path) == token + "-after", "rejoin lost the update")
        pod("cp", "rm", path, path + ".new")
        state.unlink()
        print("Three replicas healthy, update retained")
        return
    require(pod("wk", "cat", path) == token, "lost pre-crash data")
    write("wk", path + ".new", token)
    write("wk", path, token + "-after")
    require(pod("cp", "cat", path) == token + "-after", "peer stale")
    mds = active_mds()
    allowed = {"a"} if index is None else {"a", "b"} & monitors
    require(mds in allowed, "metadata not promoted")
    require(set(ceph("quorum_status")["quorum_names"]) == monitors, "expected majority only")
    mapping = ceph("osd", "map", "rkdata", obj)
    require(mapping["acting_primary"] in survivors and set(mapping["acting"]) == survivors,
            f"unexpected replica map {mapping}")
    print(f"OSD {victim} offline, mds.{mds} active, quorum {sorted(monitors)}, both pods verified durable writes")


if __name__ == "__main__":
    require(socket.gethostname() == "rkextlab", "lab only")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["stage", "offline", "rejoined"])
    parser.add_argument("--peer", type=int, choices=range(3), help="three-machine stage target")
    args = parser.parse_args()
    step = args.step
    if step == "stage":
        stage(args.peer)
    else:
        verify(step == "rejoined")
