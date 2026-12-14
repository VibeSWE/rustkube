#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2034,SC2154
set -euo pipefail
source ./fn.sh
O=$(mktemp -d); W=$(mktemp -d); KC=/dev/null; export FK_CTR=$W/ctr
sleep() { :; }
PATH=$PWD/fakebin:$PATH dns_sampler 1 oldboot
cat "$O/dns-samples-1.txt" | cut -d' ' -f3-6
echo "first new-boot ok end: $(awk -v b="boot=newboot" '$3=="ok" && $5==b {print $2; exit}' "$O/dns-samples-1.txt") (exec calls: $(cat $FK_CTR))"
echo "outgoing-boot successes: $(grep -c ' ok-oldboot ' "$O/dns-samples-1.txt")"
rm -rf "${O:?}" "${W:?}"
