"""Run on the throwaway Ginkgo SSH bastion to resolve this run's node names."""
import fcntl
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys


def node_addresses(nodes, run_id, count):
    prefix = f"rk2n-{run_id}-"
    expected = {prefix + "cp", prefix + "wk"}
    expected.update(prefix + f"wk{i}" for i in range(2, count))
    addresses = {}
    for node in nodes:
        name = node["metadata"]["name"]
        if name not in expected:
            raise ValueError(f"unexpected or duplicate node {name!r}")
        expected.remove(name)
        # The two-node harness always uses IPv4 for SSH, including on dual-stack nodes.
        for addr in node["status"]["addresses"]:
            if addr["type"] == "InternalIP" and ":" not in addr["address"]:
                addresses[name] = ipaddress.IPv4Address(addr["address"])
                break
        else:
            raise ValueError(f"missing IPv4 InternalIP for {name}")
    if expected:
        raise ValueError(f"missing nodes: {sorted(expected)}")
    return addresses


def update_hosts(path, run_id, addresses):
    if not re.fullmatch(r"[a-z0-9]{8}", run_id):
        raise ValueError("invalid run ID")
    marker = f" # rk-e2e-ssh-{run_id}".encode()
    with path.open("r+b") as hosts:
        fcntl.flock(hosts, fcntl.LOCK_EX)
        old = hosts.read()
        other = b"".join(line for line in old.splitlines(keepends=True) if not line.rstrip().endswith(marker))
        entries = (f"{ip} {name}".encode() + marker + b"\n" for name, ip in addresses.items())
        new = b"".join(entries) + other
        if new != old:
            hosts.seek(0)
            hosts.write(new)
            hosts.truncate()


if __name__ == "__main__":
    # With only the run ID, remove our entries even if the API is already down.
    run_id, *args = sys.argv[1:]
    addresses = {}
    if args:
        kubectl, config, count, expected = args
        data = subprocess.check_output([kubectl, "--kubeconfig", config, "get", "nodes", "-o", "json"], timeout=60)
        addresses = node_addresses(json.loads(data)["items"], run_id, int(count))
        if expected:
            planned = dict(pair.split("=") for pair in expected.split(","))
            if {name: str(ip) for name, ip in addresses.items()} != planned:
                raise ValueError("node addresses differ from the cluster plan")
    update_hosts(Path("/etc/hosts"), run_id, addresses)
