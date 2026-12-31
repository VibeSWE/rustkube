#!/usr/bin/env python3
"""Partition one disposable lab client's storage traffic, preserving SSH and API access."""
import ipaddress
import json
import os
import runpy
import socket
import subprocess
import uuid
from pathlib import Path


def main():
    if socket.gethostname() != "rkextlab":
        raise RuntimeError("only supported in the isolated storage lab")
    helpers = runpy.run_path(str(Path(__file__).with_name("ceph-failover.py")))
    pod, run, require = (helpers[k] for k in ("pod", "run", "require"))
    require(helpers["healthy"](), "cluster must be healthy")
    addr, = json.loads(run("ssh", "rkB", "ip", "-j", "-4", "addr", "show", "host0"))
    info, = addr["addr_info"]
    ip = ipaddress.IPv4Address(info["local"])
    bridge, = json.loads(run("ip", "-j", "-4", "addr", "show", "br-rk"))
    require(any(a["prefixlen"] == 24 and ip in ipaddress.ip_network(a["local"] + "/24", strict=False)
                for a in bridge["addr_info"]), "unexpected client network")
    token = uuid.uuid4().hex
    table = "rk_cut_" + token[:12]
    rules = f"""add table inet {table}
add chain inet {table} cut {{ type filter hook input priority -50; policy accept; }}
add rule inet {table} cut ip saddr {ip} tcp dport {{ 3300, 6789, 6800-7568 }} counter drop
"""
    path = "/share/" + token
    script = 'echo "$1" | dd of="$2" conv=fsync 2>/dev/null && cat "$2"'
    require(pod("wk", "sh", "-ec", script, "write", token, path) == token, "baseline write")
    require(pod("cp", "cat", path) == token, "baseline visibility")
    # Give each active writer its own directory. Creating two entries in
    # the same directory can require revoking a disconnected client's
    # exclusive directory capability, even on the connected client.
    pod("cp", "mkdir", path + ".cp", path + ".wk")
    cp, wk = path + ".cp/data", path + ".wk/data"
    require(pod("cp", "sh", "-ec", script, "write", "before", cp) == "before", "cp setup")
    require(pod("wk", "sh", "-ec", script, "write", "before", wk) == "before", "wk setup")
    # A timer also heals the partition if the test process is killed.
    run("sudo", "systemd-run", "--on-active=90s", "--unit=" + table,
        "/usr/sbin/nft", "delete", "table", "inet", table)
    def heal():
        subprocess.run(["sudo", "nft", "delete", "table", "inet", table], check=True)

    try:
        subprocess.run(["sudo", "nft", "-f", "-"], text=True, input=rules, check=True)
        with subprocess.Popen([os.environ["KUBECTL"], "-n", "rk-replica", "exec", "client-wk",
                               "--", "sh", "-ec", script, "write", token, wk],
                              stdout=subprocess.PIPE, text=True) as pending:
            try:
                try:
                    pending.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                else:
                    raise RuntimeError("isolated writer did not block")
                stats = json.loads(run("sudo", "nft", "-j", "list", "table", "inet", table))
                require(any(expr.get("counter", {}).get("packets", 0) > 0
                            for item in stats["nftables"]
                            for expr in item.get("rule", {}).get("expr", [])), "no packets dropped")
                require(pod("cp", "sh", "-ec", script, "write", token, cp) == token,
                        "healthy client unavailable")
                run("sudo", "nft", "list", "table", "inet", table)
                require(pending.poll() is None, "isolated writer exited during partition")
                print("Storage packets dropped, isolated writer blocked, healthy writer committed", flush=True)
            finally:
                heal()
            output, _ = pending.communicate(timeout=90)
            require(pending.returncode == 0 and output.strip() == token, "pending write lost")
    finally:
        # If spawning kubectl or healing fails, leave the safety timer armed.
        tables = json.loads(run("sudo", "nft", "-j", "list", "tables"))
        if not any(t.get("table", {}).get("name") == table for t in tables["nftables"]):
            subprocess.run(["sudo", "systemctl", "stop", table + ".timer"], check=False)
    for client, peer in [("wk", "cp"), ("cp", "wk")]:
        require(pod(client, "cat", path + "." + peer + "/data") == token, "divergent data after healing")
    pod("cp", "rm", path, wk, cp)
    pod("cp", "rmdir", path + ".wk", path + ".cp")
    print("Both clients saw both committed writes after healing")


if __name__ == "__main__":
    main()
