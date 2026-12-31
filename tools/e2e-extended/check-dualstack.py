#!/usr/bin/env python3
"""Fail setup on either side if the two-node venue is actually single-stack."""
import ipaddress
import json
import os
import shlex
import subprocess


def check_nodes(nodes):
    if len(nodes) != 2:
        raise ValueError("expected two isolated nodes")
    for node in nodes:
        name = node["metadata"]["name"]
        ips = [ipaddress.ip_address(a["address"]) for a in node["status"]["addresses"]
               if a["type"] == "InternalIP"]
        blocks = [ipaddress.ip_network(c) for c in node["spec"]["podCIDRs"]]
        if [ip.version for ip in ips] != [4, 6] or [b.version for b in blocks] != [4, 6]:
            raise ValueError(f"{name}: expected IPv4 then IPv6 InternalIPs and podCIDRs, got {ips} {blocks}")
        if any(ip.is_loopback or ip.is_link_local or ip.is_unspecified for ip in ips):
            raise ValueError(f"{name}: unroutable InternalIP in {ips}")


if __name__ == "__main__":
    kubectl = shlex.split(os.environ.get("KUBECTL", "kubectl"))
    check_nodes(json.loads(subprocess.check_output([*kubectl, "get", "nodes", "-o", "json"]))["items"])
