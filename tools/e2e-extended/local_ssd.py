#!/usr/bin/env python3
"""Validate pre-mounted disposable SCSI volumes before starting nspawn nodes.

Attach one non-rotating SCSI disk per node with serial rk-local-1 for rkA,
rk-local-2 for rkB, etc. Mount each ext4 volume at /mnt/rk-local/NODE/UUID.
Never provision, reformat or expose the host's other volumes.
"""
import json
import re
import subprocess
import sys
import uuid


def bindings(nodes, devices):
    seen = set()
    result = {}
    for node in nodes:
        if not re.fullmatch("rk[A-H]", node) or node in result:
            raise ValueError("invalid or repeated node")
        serial = f"rk-local-{ord(node[-1]) - ord('A') + 1}"
        matches = [d for d in devices if d.get("serial") == serial]
        if len(matches) != 1:
            raise ValueError(f"{node}: expected exactly one {serial} disk")
        d = matches[0]
        fs = str(uuid.UUID(d.get("uuid") or ""))
        path = f"/mnt/rk-local/{node}/{fs}"
        if (d.get("type") != "disk" or d.get("rota") is not False or
                d.get("fstype") != "ext4" or d.get("mountpoints") != [path] or
                d.get("children") or fs in seen):
            raise ValueError(f"{node}: expected an independent non-rotating ext4 disk at {path}")
        seen.add(fs)
        result[node] = f"Bind={path}:/mnt/disks/by-uuid/google-local-ssds-scsi-fs/{fs}"
    return result


if __name__ == "__main__":
    inventory = subprocess.check_output(
        ["lsblk", "-J", "-o", "NAME,TYPE,SERIAL,ROTA,UUID,FSTYPE,MOUNTPOINTS"], timeout=30)
    try:
        for name, directive in bindings(sys.argv[1:], json.loads(inventory)["blockdevices"]).items():
            print(name, directive)
    except ValueError as exc:
        sys.exit(f"local SSD setup failed: {exc}")
