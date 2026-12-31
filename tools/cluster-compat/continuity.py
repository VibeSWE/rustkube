#!/usr/bin/env python3
"""Compare read-only K3s or kubeadm inventories across cutover and rollback.

Capture after quiescing writers. Use an explicit trusted lab kubeconfig for
each capture. Only digests of selected fields leave the process. Resource
versions, generated Pod identities and volatile controller status are excluded.
This is a continuity check, not a substitute for application read/write probes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

RESOURCES = {
    "namespaces": "Namespace", "nodes": "Node", "services": "Service",
    "persistentvolumes": "PersistentVolume", "persistentvolumeclaims": "PersistentVolumeClaim",
    "storageclasses.storage.k8s.io": "StorageClass", "csidrivers.storage.k8s.io": "CSIDriver",
    "csinodes.storage.k8s.io": "CSINode", "daemonsets.apps": "DaemonSet",
    "deployments.apps": "Deployment", "statefulsets.apps": "StatefulSet",
    "roles.rbac.authorization.k8s.io": "Role", "rolebindings.rbac.authorization.k8s.io": "RoleBinding",
    "clusterroles.rbac.authorization.k8s.io": "ClusterRole",
    "clusterrolebindings.rbac.authorization.k8s.io": "ClusterRoleBinding",
    "networkpolicies.networking.k8s.io": "NetworkPolicy",
    "customresourcedefinitions.apiextensions.k8s.io": "CustomResourceDefinition",
    "validatingwebhookconfigurations.admissionregistration.k8s.io": "ValidatingWebhookConfiguration",
    "mutatingwebhookconfigurations.admissionregistration.k8s.io": "MutatingWebhookConfiguration",
    "serviceaccounts": "ServiceAccount",
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def project(obj):
    meta = obj["metadata"]
    key = digest([obj["kind"], meta.get("namespace"), meta["name"]])
    if not meta.get("uid") or meta.get("deletionTimestamp"):
        raise ValueError("missing UID or deletion in progress")
    body = {k: v for k, v in obj.items() if k not in ("metadata", "status", "apiVersion")}
    body["owners"] = meta.get("ownerReferences", [])
    body["labels"] = meta.get("labels", {})
    body["annotations"] = {k: v for k, v in meta.get("annotations", {}).items()
                           if k.startswith(("meta.helm.sh/", "volume.", "pv.", "service.beta.kubernetes.io/"))}
    status = obj.get("status", {})
    if obj["kind"] == "CustomResourceDefinition":
        body["storedVersions"] = sorted(status["storedVersions"])
        if not any(c["type"] == "Established" and c["status"] == "True" for c in status["conditions"]):
            raise ValueError("unestablished CRD")
    if obj["kind"] in ("PersistentVolumeClaim", "PersistentVolume"):
        body["phase"] = status["phase"]
    if obj["kind"] == "Node" and not any(c["type"] == "Ready" and c["status"] == "True"
                                         for c in status.get("conditions", [])):
        raise ValueError("node is not ready")
    return key, [digest(meta["uid"]), digest(body)]


def capture(distribution, get):
    result = {}
    for resource, kind in RESOURCES.items():
        listing = get(resource)
        if listing.get("metadata", {}).get("continue"):
            raise ValueError("incomplete list for " + resource)
        rows = {}
        for item in listing["items"]:
            if item["kind"] != kind:
                raise ValueError("unexpected kind for " + resource)
            key, signature = project(item)
            if key in rows:
                raise ValueError("duplicate object in " + resource)
            rows[key] = signature
        result[resource] = rows
    report = {"schema": 1, "distribution": distribution, "resources": result}
    validate(report)
    return report


def validate(report):
    resources = report["resources"]
    if (report["schema"] != 1 or report["distribution"] not in ("k3s", "kubeadm")
            or resources.keys() != RESOURCES.keys()
            or not all(resources[k] for k in ("nodes", "namespaces", "services"))):
        raise ValueError("incomplete inventory")
    for rows in resources.values():
        for key, pair in rows.items():
            if (not isinstance(pair, list) or len(pair) != 2 or
                    any(len(x) != 64 or any(c not in "0123456789abcdef" for c in x)
                        for x in (key, *pair))):
                raise ValueError("invalid signature")


def compare(before, after):
    for report in (before, after):
        validate(report)
    if before["distribution"] != after["distribution"]:
        raise ValueError("source profiles differ")
    changes = {}
    for kind, old in before["resources"].items():
        new = after["resources"][kind]
        common = old.keys() & new.keys()
        counts = {"missing": len(old.keys() - new.keys()), "added": len(new.keys() - old.keys()),
                  "recreated": sum(old[k][0] != new[k][0] for k in common),
                  "changed": sum(old[k][1] != new[k][1] for k in common)}
        if any(counts.values()):
            changes[kind] = counts
    return changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    collect = sub.add_parser("capture")
    collect.add_argument("--distribution", choices=["k3s", "kubeadm"], required=True)
    collect.add_argument("--kubeconfig", type=Path, required=True)
    collect.add_argument("--kubectl", default="kubectl")
    verify = sub.add_parser("compare")
    verify.add_argument("baseline", type=Path)
    verify.add_argument("candidate", type=Path, nargs="+")
    args = parser.parse_args()
    if args.action == "capture":
        if not args.kubeconfig.is_file():
            parser.error("explicit kubeconfig required")

        def get(resource):
            command = [args.kubectl, "--kubeconfig", str(args.kubeconfig.resolve()),
                       "--request-timeout=30s", "get", resource, "-A", "-o", "json"]
            proc = subprocess.run(command, capture_output=True, timeout=120)
            if proc.returncode:
                raise ValueError("unable to inventory " + resource)
            return json.loads(proc.stdout)
        print(json.dumps(capture(args.distribution, get), sort_keys=True))
        return 0
    baseline = json.loads(args.baseline.read_bytes())
    results = [compare(baseline, json.loads(p.read_bytes())) for p in args.candidate]
    print(json.dumps(results, sort_keys=True))
    return int(any(results))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, AttributeError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit("inventory rejected: " + type(exc).__name__)
