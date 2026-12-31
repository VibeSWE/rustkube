#!/usr/bin/env python3
"""Check the single-writer Service from sleep-a in the two-node lab.

Run once with the initial worker name, save stdout, then pass that file
with --before and the surviving node name after a worker crash.
"""
import argparse
import json
import os
import re
import shlex
import subprocess


def verify(pods, node, service, receipt, owner, before, endpoints, *, recovered=None):
    ready = [p for p in pods if not p["metadata"].get("deletionTimestamp")
             and any(c["type"] == "Ready" and c["status"] == "True"
                     for c in p.get("status", {}).get("conditions", []))]
    if len(ready) != 1 or ready[0]["spec"]["nodeName"] != node:
        raise ValueError("expected one ready writer on " + node)
    uid = ready[0]["metadata"]["uid"]
    if [e["targetRef"]["uid"] for e in endpoints if e["conditions"].get("ready") is not False] != [uid]:
        raise ValueError("Service must route exclusively to the current writer")
    if any(e["conditions"].get("terminating") and e["conditions"].get("ready") is not False
           for e in endpoints):
        raise ValueError("terminating writer is still routable")
    if recovered is not None and recovered != {"node": node, "service": service, "uid": uid}:
        raise ValueError("writer or Service changed during recovery")
    if before and (before["node"] == node or before["uid"] == uid or before["service"] != service):
        raise ValueError("expected a different pod and node behind the same Service")
    if receipt.split() != [uid, before["uid"] if before else "empty"] or owner.strip() != uid:
        raise ValueError("service receipt or durable owner mismatch")
    return {"node": node, "service": service, "uid": uid}


def storage(osdmap, quorum, pgs, offline, *, local_osds=False):
    if local_osds and offline is not None:
        raise ValueError("local OSD checks cannot certify physical storage peer loss")
    expected = {0, 1, 2} - {offline}
    peers = {o["osd"]: o for o in osdmap["osds"]}
    if set(peers) != {0, 1, 2} or {i for i, o in peers.items() if o["up"]} != expected:
        raise ValueError("unexpected storage membership")
    ports = set()
    for i in expected:
        if peers[i]["in"] != 1:
            raise ValueError("live OSD excluded from placement")
        if local_osds:
            match = re.fullmatch(r"10\.77\.0\.1:(\d+)(?:/\d+)?", peers[i]["public_addr"])
            if not match or not 1 <= int(match[1]) <= 65535 or int(match[1]) in ports:
                raise ValueError("expected distinct local OSD ports on the driver")
            ports.add(int(match[1]))
        elif peers[i]["public_addr"].split(":")[0] != f"10.77.0.{i + 2}":
            raise ValueError("expected independent peer addresses")
    if set(quorum) != {"abc"[i] for i in expected}:
        raise ValueError("unexpected monitor quorum")
    pools = {p["pool_name"]: p for p in osdmap["pools"]}
    for name in ("rkmeta", "rkdata"):
        pool = pools[name]
        if (pool["size"], pool["min_size"]) != (3, 2):
            raise ValueError("expected three replicas and two required writes")
        groups = [g for g in pgs if g["pgid"].split(".")[0] == str(pool["pool"])]
        if not groups or len(groups) != pool["pg_num"] or len({g["pgid"] for g in groups}) != len(groups):
            raise ValueError("incomplete placement group report")
        for group in groups:
            states = group["state"].split("+")
            if len(group["acting"]) != len(expected) or set(group["acting"]) != expected or "active" not in states or (
                    offline is None and set(states) != {"active", "clean"}):
                raise ValueError("replica placement or health mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node")
    parser.add_argument("--before", type=argparse.FileType("r"))
    parser.add_argument("--offline", type=int, choices=range(3))
    parser.add_argument("--local-osds", action="store_true",
                        help="compute-only drill with three healthy OSDs in one rkextlab guest")
    parser.add_argument("--recovered", type=argparse.FileType("r"),
                        help="require the same writer and Service as the saved post-failover result")
    args = parser.parse_args()
    if args.recovered and args.offline is not None:
        parser.error("recovery requires all replicas online")
    recovered = json.load(args.recovered) if args.recovered else None
    if args.recovered and not isinstance(recovered, dict):
        parser.error("invalid post-failover result")

    def ceph(*argv):
        return json.loads(subprocess.check_output(["sudo", "ceph", *argv, "-f", "json"], timeout=60))

    storage(ceph("osd", "dump"), ceph("quorum_status")["quorum_names"],
            ceph("pg", "dump", "pgs_brief")["pg_stats"], args.offline, local_osds=args.local_osds)
    if not re.fullmatch(r"rk2n-[a-z0-9]{8}-(cp|wk2?)", args.node):
        parser.error("expected a two-node lab hostname")
    before = json.load(args.before) if args.before else None
    cmd = shlex.split(os.environ["KUBECTL"])

    def k(*argv, ns="rk-replica"):
        return subprocess.check_output([*cmd, "-n", ns, *argv], text=True, timeout=60)

    pods = json.loads(k("get", "pods", "-l", "app=rk-writer", "-o", "json"))["items"]
    svc = json.loads(k("get", "svc", "rk-writer", "-o", "json"))
    service = {"ip": svc["spec"]["clusterIP"], "uid": svc["metadata"]["uid"]}
    receipt = k("exec", "sleep-a", "--", "wget", "-qO-", "-T", "15",
                "http://" + service["ip"] + ":8080/", ns=args.node.rsplit("-", 1)[0])
    owner = k("exec", "client-cp", "--", "cat", "/share/owner")
    slices = json.loads(k("get", "endpointslices", "-l", "kubernetes.io/service-name=rk-writer",
                          "-o", "json"))["items"]
    endpoints = [e for s in slices for e in s["endpoints"]]
    result = verify(pods, args.node, service, receipt, owner, before, endpoints, recovered=recovered)
    lock = subprocess.run(["ssh", "rkA", "sudo", "flock", "-n", "-E", "77",
                           "/mnt/rkshare/data/writer.lock", "true"], timeout=60)
    if lock.returncode != 77:
        raise RuntimeError("could not prove writer lock exclusion")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
