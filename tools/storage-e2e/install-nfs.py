#!/usr/bin/env python3
"""Install the NFS CSI driver on a disposable two-node-cluster lab.

Run as RK_2N_SETUP_CMD after install-snapshots.sh. Pass the IP of a writable
NFSv4 export accessible to every node. Requires PyYAML, curl and KUBECTL.
RustKube isolates each node's kubelet tree beneath its run directory.
"""
import copy
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys


# kubernetes-csi/csi-driver-nfs v4.12.1
REV = "c220ebec63f171bb2e56b3112f9756e1164e47b2"


def manifest(name):
    import yaml

    url = f"https://raw.githubusercontent.com/kubernetes-csi/csi-driver-nfs/{REV}/deploy/{name}.yaml"
    data = subprocess.check_output(["curl", "-fsSL", "--retry", "4", url])
    return list(yaml.safe_load_all(data))


def paths(name):
    match = re.fullmatch(r"(rk2n-[a-z0-9]+)-(cp|wk([0-9]*))", name)
    if not match:
        raise ValueError(f"expected a two-node-cluster node, got {name}")
    role = "server" if match[2] == "cp" else "agent" + match[3]
    data = "server" if role == "server" else "agent"
    return f"/var/lib/rk-two-node/{match[1]}-{role}/{data}-data/kubelet"


def plugin(template, node):
    obj = copy.deepcopy(template)
    root = paths(node)
    pod = obj["spec"]["template"]
    spec = pod["spec"]
    spec.setdefault("nodeSelector", {})["kubernetes.io/hostname"] = node
    if obj["kind"] == "Deployment":
        # One controller on this disposable cluster. Avoid expiring leases
        # when nested guests pause under load, including during image pulls.
        if obj["spec"]["replicas"] != 1:
            raise ValueError("singleton NFS controller required")
        obj["spec"]["strategy"] = {"type": "Recreate"}
        for c in spec["containers"]:
            args = c.get("args", [])
            for i, arg in enumerate(args):
                if arg in ("-leader-election", "--leader-election"):
                    args[i] = "--leader-election=false"
    if obj["kind"] == "DaemonSet":
        # Each node needs distinct host paths and a disjoint controller selector.
        obj["metadata"]["name"] += "-" + node
        obj["spec"]["selector"]["matchLabels"]["rk-node"] = node
        pod["metadata"]["labels"]["rk-node"] = node
    for vol in spec["volumes"]:
        if "hostPath" not in vol:
            continue
        host = vol["hostPath"]
        if host["path"] == "/var/lib/kubelet/pods":
            host.update(path=root + "/csi/pods", type="DirectoryOrCreate")
        else:
            host["path"] = host["path"].replace("/var/lib/kubelet/", root + "/")
    for container in spec["containers"]:
        for var in container.get("env", []):
            if var["name"] == "DRIVER_REG_SOCK_PATH":
                var["value"] = var["value"].replace("/var/lib/kubelet/", root + "/")
        for mount in container.get("volumeMounts", []):
            if mount["mountPath"] == "/var/lib/kubelet/pods":
                mount["mountPath"] = root + "/csi/pods"
    return obj


def driver_info(objects):
    # Root-squashed exports reject kubelet chgrp. Leave ownership with the
    # server and publish that limitation in nfs-csi.testdriver.yaml.
    driver, = objects
    if driver["kind"] != "CSIDriver" or driver["metadata"]["name"] != "nfs.csi.k8s.io":
        raise ValueError("expected the upstream NFS CSIDriver")
    driver["spec"]["fsGroupPolicy"] = "None"
    return driver


def install(server):
    import yaml

    command = shlex.split(os.environ["KUBECTL"])

    def k(*args, data=None):
        return subprocess.check_output([*command, *args], input=data, text=True)

    nodes = sorted(n["metadata"]["name"] for n in json.loads(k("get", "nodes", "-o", "json"))["items"])
    if len(nodes) < 2:
        raise ValueError("shared storage testing needs at least two nodes")
    objects = manifest("rbac-csi-nfs")
    objects.append(driver_info(manifest("csi-nfs-driverinfo")))
    objects.append(plugin(manifest("csi-nfs-controller")[0], nodes[0]))
    template = manifest("csi-nfs-node")[0]
    objects.extend(plugin(template, node) for node in nodes)
    objects.append(dict(apiVersion="storage.k8s.io/v1", kind="StorageClass",
                        metadata={"name": "rk-nfs"}, provisioner="nfs.csi.k8s.io",
                        parameters={"server": str(server), "share": "/"},
                        volumeBindingMode="Immediate", allowVolumeExpansion=True))
    print(k("apply", "-f", "-", data=yaml.safe_dump_all(objects)), flush=True)
    print(k("rollout", "status", "-n", "kube-system", "deployment/csi-nfs-controller", "--timeout=240s"))
    print(k("wait", "--for=condition=Ready", "--timeout=240s", "nodes", "--all"))
    for node in nodes:
        print(k("rollout", "status", "-n", "kube-system", f"daemonset/csi-nfs-node-{node}", "--timeout=240s"))
        print(k("wait", "--for=jsonpath={.spec.drivers[?(@.name==\"nfs.csi.k8s.io\")].name}=nfs.csi.k8s.io",
                f"csinode/{node}", "--timeout=180s"))


if __name__ == "__main__":
    install(ipaddress.IPv4Address(sys.argv[1]))
