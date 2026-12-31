#!/usr/bin/env python3
"""Single-writer Kubernetes workload for the disposable replicated-volume lab.

Use the claim from ceph-pods.sh. Mount the same CephFS subvolume independently
on each eligible node. The pod must take the distributed lock before serving.
The durable owner record names the last writer to commit, even across restarts.
This is a cooperative lock, not a substitute for fencing an untrusted writer.

On rkextlab with the three-peer Ceph lab, fresh rkshare data directory,
ceph-pods.sh clients and two-node cluster sleep-a pod already running:

    export KUBECTL="$PWD/k"
    id=rk2n-$(cat rid)
    python3 tools/storage-e2e/workload-failover.py "$id-wk" | "$KUBECTL" create -f -
    "$KUBECTL" -n rk-replica rollout status deployment/rk-writer
    python3 tools/storage-e2e/workload-check.py "$id-wk" > before.json

Crash a single isolated storage peer, e.g. peer 0. Once the majority has
recovered, verify with workload-check.py "$id-wk" --offline 0. Stop the
disposable worker guest. Leave the pod, Service and replica count untouched.
After the replacement is Ready and the EndpointSlice converges, run:

    python3 tools/storage-e2e/workload-check.py "$id-cp" --before before.json --offline 0
    # Restart the same peer on its own disks and wait for active+clean.
    python3 tools/storage-e2e/workload-check.py "$id-cp" --before before.json

Physical worker mode uses a third node and separate guest kernels. With
the control plane on rkA, use compute-pack.sh for stopped rkB and rkC,
and boot the copies on distinct hosts with compute-guest.sh. Keep each
private staging directory and its QMP socket separate. The control-plane
and bridge VM must remain running throughout this worker-failure test.

    export RK_SECOND_WORKER=1 KUBECTL="$PWD/k"
    id=rk2n-$(cat rid)
    bash tools/storage-e2e/ceph-mount.sh
    bash tools/storage-e2e/ceph-pods.sh
    python3 tools/storage-e2e/workload-failover.py --workers-only "$id-wk" | ./k create -f -
    ./k -n rk-replica rollout status deployment/rk-writer
    python3 tools/storage-e2e/workload-check.py "$id-wk" > before.json

On the worker host, run guest-stop.py rkB and guest-stop.py peer from
their staging directories. With both guests still off, wait for the
replacement to be Ready and for the remaining storage quorum to converge.

    python3 tools/storage-e2e/workload-check.py "$id-wk2" --offline 1 --before before.json > moved.json

Restart the same guests and run compute-rejoin.sh "$(cat rid)" rkB.
After 25 clean PGs and three Ready nodes, repeat the check without
--offline, adding --recovered moved.json. For the reverse fault, stop rkC
and peer 0, then check "$id-wk" --offline 0 --before moved.json.

For a compute-only run with all three OSDs inside rkextlab, add
--local-osds to every workload-check.py invocation. Stop only the worker
guest and omit --offline. This checks replica placement across OSDs and
writer relocation across hosts. It cannot demonstrate storage host loss.
Keep the default Alpine image for the cluster's HTTPS probes.

Run from the lab checkout with the k wrapper and rid file at its root.
The initial check intentionally rejects an old receipt or unexpected placement.
"""
import argparse
import json
import re


WRITER = r"""
set -eu
cd /share
exec 9>>writer.lock
flock -x 9
previous=empty
if test -f owner; then
    read -r previous < owner
fi
printf '%s\n' "$POD_UID" > owner.next
sync owner.next
mv owner.next owner
sync -f .
printf '%s %s\n' "$POD_UID" "$previous" > /tmp/receipt
cat > /tmp/respond <<'SH'
#!/bin/sh
read -r request || exit 1
cr=$(printf '\r')
while IFS= read -r header && [ "$header" != "$cr" ] && [ -n "$header" ]; do :; done
printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n'
cat /tmp/receipt
SH
chmod 700 /tmp/respond
exec nc -lk -p 8080 -e /tmp/respond
"""


def resources(preferred, *, workers_only=False):
    if not re.fullmatch(r"rk2n-[a-z0-9]{8}-(cp|wk2?)", preferred):
        raise ValueError("expected a two-node lab hostname")
    labels = {"app": "rk-writer"}
    meta = {"name": "rk-writer", "namespace": "rk-replica"}
    pod = {
        "terminationGracePeriodSeconds": 5,
        "tolerations": [{"key": "node.kubernetes.io/" + key, "operator": "Exists",
                         "effect": "NoExecute", "tolerationSeconds": 0}
                        for key in ("not-ready", "unreachable")],
        "affinity": {"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [{
            "weight": 100, "preference": {"matchExpressions": [{
                "key": "kubernetes.io/hostname", "operator": "In", "values": [preferred]}]}}]}},
        "volumes": [{"name": "shared", "persistentVolumeClaim": {"claimName": "rkshare"}}],
        "containers": [{
            "name": "writer", "image": "docker.io/library/alpine:3.21",
            "command": ["sh", "-ec", WRITER],
            "env": [{"name": "POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}}],
            "volumeMounts": [{"name": "shared", "mountPath": "/share"}],
            "readinessProbe": {"tcpSocket": {"port": 8080}, "periodSeconds": 2, "failureThreshold": 2},
        }],
    }
    if workers_only:
        prefix, role = preferred.rsplit("-", 1)
        if role == "cp":
            raise ValueError("expected a compute worker")
        # Keep the control plane available for observation only. Both
        # workers must have independent kernels and Ceph client sessions.
        pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"] = {
            "nodeSelectorTerms": [{"matchExpressions": [{
                "key": "kubernetes.io/hostname", "operator": "In",
                "values": [prefix + "-wk", prefix + "-wk2"]}]}]}
    return [
        {"apiVersion": "v1", "kind": "Service", "metadata": meta,
         "spec": {"selector": labels, "ports": [{"port": 8080, "targetPort": 8080}]}},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta,
         "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": labels},
                  "template": {"metadata": {"labels": labels}, "spec": pod}}},
    ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preferred")
    parser.add_argument("--workers-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps({"apiVersion": "v1", "kind": "List",
                      "items": resources(args.preferred, workers_only=args.workers_only)}))
