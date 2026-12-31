#!/usr/bin/env python3
"""Render a prebound RWX volume for two independent CephFS clients.

Mount the same quota-limited CephFS subvolume on every listed node first.
Only create the data directory *inside* the mounted filesystem. The underlying
mount point must stay empty, so a missing mount cannot divert writes to disk.
Use one subvolume per claim. Retain data if the namespace or claim is deleted.
"""
import argparse
import json
import re


def manifests(nodes, namespace, name, size_mib):
    if len(set(nodes)) != len(nodes) or len(nodes) < 2:
        raise ValueError("two or more distinct node hostnames required")
    for node in nodes:
        if not re.fullmatch(r"[a-z0-9](?:[-.a-z0-9]{0,61}[a-z0-9])?", node):
            raise ValueError("invalid hostname label")
    if size_mib < 1:
        raise ValueError("positive subvolume quota required")
    for value in [namespace, name]:
        if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", value):
            raise ValueError("invalid namespace or volume label")
    pv = f"{namespace}.{name}"
    capacity = {"storage": f"{size_mib}Mi"}
    common = {"storageClassName": "", "volumeMode": "Filesystem", "accessModes": ["ReadWriteMany"]}
    return [
        {"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": pv},
         "spec": {**common, "capacity": capacity, "persistentVolumeReclaimPolicy": "Retain",
                  "claimRef": {"namespace": namespace, "name": name},
                  "local": {"path": f"/mnt/{name}/data"},
                  "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                      {"key": "kubernetes.io/hostname", "operator": "In", "values": nodes}
                  ]}]}}}},
        {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
         "metadata": {"name": name, "namespace": namespace},
         "spec": {**common, "volumeName": pv, "resources": {"requests": capacity}}},
    ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--size-mib", required=True, type=int)
    parser.add_argument("nodes", nargs="+")
    args = parser.parse_args()
    print(json.dumps({"apiVersion": "v1", "kind": "List", "items": manifests(**vars(args))}))
