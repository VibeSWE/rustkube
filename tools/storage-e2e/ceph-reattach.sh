#!/usr/bin/env bash
# Exercise loss of a client mount separately from storage daemon failover.
set -euo pipefail
[[ $(hostname) == rkextlab ]]
read -ra cmd <<< "${KUBECTL:?supply the two-node cluster kubectl wrapper}"
k() { "${cmd[@]}" -n rk-replica "$@"; }
mount_clients() { bash "$(dirname "$0")/ceph-mount.sh"; }
spec=$(k get pod client-wk -o json | python3 -c '
import json,sys
p=json.load(sys.stdin)
s=p["spec"]
assert s["nodeName"].endswith("-wk")
print(json.dumps({"kind":"Pod","apiVersion":"v1","metadata":{"name":"client-wk"},
  "spec":{key:s[key] for key in ("nodeSelector","containers","volumes","terminationGracePeriodSeconds")}}))')
token=$(cat /proc/sys/kernel/random/uuid)
k exec client-cp -- sh -ec 'echo "$1" > "/share/$1"; sync' sh "$token"
k delete pod client-wk --timeout=90s
ssh rkB sudo umount /mnt/rkshare
trap mount_clients EXIT
ssh rkB sudo test ! -e /mnt/rkshare/data
uid=$(k create -f - -o jsonpath='{.metadata.uid}' <<<"$spec")
[[ -n $uid ]]
# A readiness timeout alone could be an unrelated scheduling or image problem.
if result=$(k wait --for=condition=Ready pod/client-wk --timeout=15s 2>&1); then
    echo 'client started without its CephFS mount' >&2
    exit 1
fi
[[ $result == *"timed out"* ]] || { echo "$result" >&2; exit 1; }
ssh rkB sudo test ! -e /mnt/rkshare/data
k get events -o json | python3 -c '
import json,sys
for event in json.load(sys.stdin)["items"]:
    if (event["involvedObject"]["uid"] == sys.argv[1] and event["reason"] == "FailedMount"
            and "/mnt/rkshare/data" in event["message"]):
        print(event["message"])
        break
else:
    sys.exit("expected a missing mount event for the replacement pod")' "$uid"
mount_clients
trap - EXIT
k wait --for=condition=Ready pod/client-wk --timeout=120s
test "$(k exec client-wk -- cat "/share/$token")" = "$token"
k exec client-wk -- rm "/share/$token"
echo 'Replacement pod recovered the original data after remount'
