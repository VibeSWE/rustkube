#!/usr/bin/env bash
# Reproduce an unreachable exclusive directory-capability holder. No
# uncommitted work on the isolated client. A fenced client must remount.
set -euo pipefail
[[ $(hostname) == rkextlab ]]
k() { "${KUBECTL:?}" -n rk-replica "$@"; }
wk() { ssh rkB sudo "$@"; }
token=$(cat /proc/sys/kernel/random/uuid)
table=rk_dir_${token:0:8}
dir=/share/$token
[[ $(sudo ceph config get mds.a mds_session_blocklist_on_evict) == true ]]
[[ $(sudo ceph config get mds.a mds_cap_revoke_eviction_timeout) == 12.000000 ]]
spec=$(k get pod client-wk -o json | python3 -c '
import json,sys
s=json.load(sys.stdin)["spec"]
assert s["nodeName"].endswith("-wk")
print(json.dumps({"kind":"Pod","apiVersion":"v1","metadata":{"name":"client-wk"},
  "spec":{key:s[key] for key in ("nodeSelector","containers","volumes","terminationGracePeriodSeconds")}}))')
session=$(sudo ceph tell mds.rkfs:0 client ls -f json | python3 -c '
import json,sys
client, = [c for c in json.load(sys.stdin) if c["client_metadata"].get("entity_id") == "rksharerkb"]
print(client["inst"].split()[-1])')
wk systemd-run --on-active=100s --unit="$table" /usr/sbin/nft delete table inet "$table"
heal() {
    wk nft delete table inet "$table" && wk systemctl stop "$table.timer"
}
k exec client-wk -- sh -ec 'mkdir "$1"; echo "$2" > "$1/old"; sync' writer "$dir" "$token"
wk nft -f - <<RULES
add table inet $table
add chain inet $table cut { type filter hook output priority -50; policy accept; }
add rule inet $table cut tcp dport { 3300, 6789, 6800-7568 } counter drop
RULES
trap heal EXIT
start=$SECONDS
timeout 80 "$KUBECTL" -n rk-replica exec client-cp -- sh -ec '
    echo "$2" | dd of="$1/new" conv=fsync 2>/dev/null
    test "$(cat "$1/old")" = "$2"
    test "$(cat "$1/new")" = "$2"' writer "$dir" "$token"
wk nft list table inet "$table" | grep -E 'counter packets [1-9]'
sudo ceph osd blocklist ls -f json | python3 -c '
import json,sys
# Squid emits the address list followed by a separate range list.
entries, _ = json.JSONDecoder().raw_decode(sys.stdin.read().lstrip())
if not any(e["addr"] == sys.argv[1] for e in entries):
    sys.exit("isolated session was not fenced")' "$session"
echo "Same-directory create and fsync verified during isolation in $((SECONDS-start)) seconds"
heal
trap - EXIT
# Use a new session, never silently discard dirty cached data or reuse locks.
k delete pod client-wk --timeout=90s
wk umount /mnt/rkshare
bash "$(dirname "$0")/ceph-mount.sh"
k create -f - <<<"$spec"
k wait --for=condition=Ready pod/client-wk --timeout=120s
for file in old new; do
    test "$(k exec client-wk -- cat "$dir/$file")" = "$token"
done
k exec client-cp -- rm "$dir/old" "$dir/new"
k exec client-cp -- rmdir "$dir"
echo 'Both files verified on fresh client'
