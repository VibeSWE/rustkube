#!/usr/bin/env bash
# certify-2n.sh - CNCF certified-conformance run of RustKube on a fresh two-node cluster, packaged as a
# cncf/k8s-conformance submission with its evidence (tools/certify/certify.py).
#
# Usage:
#   certify-2n.sh --server-node <ssh-host> --agent-node <ssh-host> --bin-dir <dir> --out <dir>
#                 --product-version <v> [--sha <rev>] [--venue "<one line>"] [--wait-minutes N]
#   certify-2n.sh -h | --help
#
# DEDICATED venue only (a GitHub-hosted runner or a throwaway VM with two systemd-nspawn nodes from
# tools/nightly-conformance/setup-nspawn.sh): it refuses a host or node that runs K3s and has none of the
# homelab guards of nightly-2n.sh.
#
# Steps:
#   (a) verify the 5 multicall names in <bin-dir>/SHA256SUMS; both nodes reachable and idle
#   (b) stage the binaries to /opt/rk-cert-<sha8>/bin on both nodes and the pinned kubectl + CNI plugins
#       (tools/nightly-conformance/setup-node.sh)
#   (c) tools/two-node-cluster `up --cni-profile conformance`: the release server (control plane + kubelet)
#       on --server-node, a joined `rustkube agent` on --agent-node, the same cluster nightly-2n.sh tests;
#       its `plan` (every server / runtime / agent argv and CNI config) is saved for README.md
#   (d) stock CoreDNS (tools/nightly-conformance/coredns.json at the harness cluster DNS IP), Ready
#   (e) tools/certify/certify.py run: unmodified Sonobuoy `--mode=certified-conformance`, retrieve,
#       package v1.37/rustkube/{PRODUCT.yaml,README.md,e2e.log,junit_01.xml} + evidence + provenance
#   (f) always: tear the cluster down. The admin kubeconfig is copied to a private temp dir, never to --out.
#
# Exit codes: 0 PASS, 1 FAIL (ran, did not pass), 2 usage, 3 binaries, 4 venue / stage / cluster / Sonobuoy
# setup, 6 verify mismatch after packaging.
# Environment: RK_2N_IFACE (node interface, e.g. host0 on nspawn nodes), RK_2N_RESOLV_CONF (server
# --resolv-conf; default /run/systemd/resolve/resolv.conf when present on the server node),
# RK_CERTIFY_SKIP_PREFLIGHT=1 (pass --skip-preflight to sonobuoy run; recorded in README and provenance).
set -uo pipefail
T=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
H=$(cd "$T/../two-node-cluster" && pwd)
N=$(cd "$T/../nightly-conformance" && pwd)
C=/var/tmp/rk-conf-nightly
SN=""; AN=""; BIN=""; OUT=""; PV=""; REV=HEAD; VENUE="two systemd-nspawn nodes on one Linux host"; WAIT=330
show_help() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }
need() { [ "$2" -ge 2 ] || { echo "$1 needs a value"; exit 2; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --server-node) need "$1" $#; SN=$2; shift 2 ;;
    --agent-node) need "$1" $#; AN=$2; shift 2 ;;
    --bin-dir) need "$1" $#; BIN=$2; shift 2 ;;
    --out) need "$1" $#; OUT=$2; shift 2 ;;
    --product-version) need "$1" $#; PV=$2; shift 2 ;;
    --sha) need "$1" $#; REV=$2; shift 2 ;;
    --venue) need "$1" $#; VENUE=$2; shift 2 ;;
    --wait-minutes) need "$1" $#; WAIT=$2; shift 2 ;;
    -h|--help) show_help; exit 0 ;;
    *) echo "unknown arg $1 (see --help)"; exit 2 ;;
  esac
done
[ -n "$SN" ] && [ -n "$AN" ] && [ -n "$BIN" ] && [ -n "$OUT" ] && [ -n "$PV" ] \
  || { echo "need --server-node, --agent-node, --bin-dir, --out and --product-version"; exit 2; }
[ "$SN" != "$AN" ] || { echo "--server-node and --agent-node must differ"; exit 2; }
for n in "$SN" "$AN"; do [[ "$n" =~ ^[A-Za-z0-9_.@:-]+$ ]] || { echo "bad node name '$n'"; exit 2; }; done
[[ "$WAIT" =~ ^[0-9]{2,3}$ ]] || { echo "bad --wait-minutes '$WAIT'"; exit 2; }
[[ "$PV" =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$ ]] || { echo "bad --product-version '$PV'"; exit 2; }
IFACE=${RK_2N_IFACE:-}
[ -z "$IFACE" ] || [[ "$IFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo "bad RK_2N_IFACE '$IFACE'"; exit 2; }
SHA=$(git -C "$T" rev-parse --verify "$REV^{commit}" 2>/dev/null) || { echo "cannot resolve $REV"; exit 2; }
S8=${SHA:0:8}
if systemctl cat k3s >/dev/null 2>&1; then
  echo "refusing: k3s runs on this host; certify-2n.sh is for a dedicated venue (use nightly-2n.sh's guards here)"; exit 2
fi
mkdir -p "$OUT" && [ -z "$(ls -A "$OUT")" ] || { echo "--out $OUT must be empty"; exit 2; }
OUT=$(cd "$OUT" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/rk-certify-2n.XXXXXXXX"); chmod 0700 "$W"
say() { echo "[$(date +%FT%T)] $*"; }
SSHO=(-o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=10)
ssn() { ssh "${SSHO[@]}" "$SN" "$@"; }
RID=""
teardown() {
  [ -n "$RID" ] || return 0
  say "teardown run $RID"
  "$H/run.sh" teardown --server-host "$SN" --agent-host "$AN" --run-id "$RID" > "$W/cluster-teardown.log" 2>&1
  say "teardown rc=$? $(grep -E 'teardown (server|agent):' "$W/cluster-teardown.log" | tr '\n' ' ')"
  RID=""
}
finish() { # exit-code
  teardown
  # Printed, not copied into --out: the packaged directory is sealed by its SHA256SUMS.
  [ -s "$W/cluster-teardown.log" ] && tail -5 "$W/cluster-teardown.log"
  rm -rf "$W"
  exit "$1"
}
trap 'say "signal: tearing down"; finish 130' TERM INT HUP

# --- (a) binaries and nodes
BINS="rustkube-server-single rustkube rustkube-anchor rustkube-rt rustkube-launch"
for b in $BINS; do grep -qE "  $b\$" "$BIN/SHA256SUMS" 2>/dev/null || { say "$BIN/SHA256SUMS does not list $b"; finish 3; }; done
(cd "$BIN" && sha256sum -c --quiet SHA256SUMS) || { say "binaries in $BIN do not verify"; finish 3; }
say "certify @ $S8: server=$SN agent=$AN bins=$BIN"
for n in "$SN" "$AN"; do
  pre=$(ssh "${SSHO[@]}" "$n" "pgrep -x rustkube-server >/dev/null && echo BUSY_RK; systemctl cat k3s >/dev/null 2>&1 && echo K3S; systemctl list-units --no-legend 'rk2n-*' | grep -q . && echo BUSY_RK2N; true" 2>&1) \
    || { say "node $n unreachable: $pre"; finish 4; }
  echo "$pre" | grep -qE 'BUSY_|K3S' && { say "node $n not dedicated/idle: $(echo "$pre" | tr '\n' ' ')"; finish 4; }
done

# --- (b) stage
P=/opt/rk-cert-$S8/bin
(cd "$BIN" && tar -cJf "$W/rkbin.tar.xz" $BINS SHA256SUMS)
for n in "$SN" "$AN"; do
  scp -q "${SSHO[@]}" "$W/rkbin.tar.xz" "$n:/var/tmp/rkbin-cert-$S8.tar.xz" || { say "stage to $n failed"; finish 4; }
  ssh "${SSHO[@]}" "$n" "set -e; sudo -n rm -rf $P; sudo -n mkdir -p $P; sudo -n tar -xJf /var/tmp/rkbin-cert-$S8.tar.xz -C $P; sudo -n chown -R root:root /opt/rk-cert-$S8; cd $P; sha256sum -c --quiet SHA256SUMS; rm -f /var/tmp/rkbin-cert-$S8.tar.xz" \
    || { say "binary stage/verify failed on $n"; finish 4; }
  scp -q "${SSHO[@]}" "$N/setup-node.sh" "$n:/var/tmp/rk-setup-node.sh" && ssh "${SSHO[@]}" "$n" "bash /var/tmp/rk-setup-node.sh >/dev/null && echo SETUP_OK" | grep -q SETUP_OK \
    || { say "node setup failed on $n"; finish 4; }
done
DNS_IP=$(python3 -I -c "import sys; sys.path.insert(0, '$H'); import two_node_cluster as t; print(t.DEFAULT_CLUSTER_DNS)")
sed "s/\"clusterIP\": \"[0-9.]*\"/\"clusterIP\": \"$DNS_IP\"/" "$N/coredns.json" > "$W/coredns.json"
grep -q "\"clusterIP\": \"$DNS_IP\"" "$W/coredns.json" || { say "coredns.json has no clusterIP to rewrite"; finish 4; }
scp -q "${SSHO[@]}" "$W/coredns.json" "$SN:$C/coredns-cert.json" || finish 4

# --- (c) cluster
RCONF=${RK_2N_RESOLV_CONF:-}
[ -n "$RCONF" ] || { ssn "test -s /run/systemd/resolve/resolv.conf" && RCONF=/run/systemd/resolve/resolv.conf; }
RID=$(python3 -I -c 'import secrets, string; a = string.ascii_lowercase + string.digits; print("".join(secrets.choice(a) for _ in range(8)))')
UP=(--server-host "$SN" --agent-host "$AN" --server-bin-dir "$P" --agent-bin-dir "$P"
    --server-cni-bin-dir "$C/cni" --agent-cni-bin-dir "$C/cni" --kubectl "$C/upstream/bin/kubectl" --run-id "$RID"
    --cni-profile conformance ${RCONF:+--resolv-conf "$RCONF"} ${IFACE:+--iface "$IFACE"})
say "cluster up (run $RID)"
"$H/run.sh" up "${UP[@]}" --report "$W/cluster-up.json" > "$W/cluster-up.log" 2>&1 \
  || { tail -20 "$W/cluster-up.log"; say "cluster up failed"; finish 4; }
# The plan is recomputed with the node IPs the cluster actually used, for README.md.
SIP=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["plan"].get("server_ip") or "")' "$W/cluster-up.json")
AIP=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["plan"].get("agent_ip") or "")' "$W/cluster-up.json")
"$H/run.sh" plan "${UP[@]}" ${SIP:+--server-ip "$SIP"} ${AIP:+--agent-ip "$AIP"} --report "$W/cluster-plan.json" >/dev/null 2>&1 \
  || { say "cluster plan failed"; finish 4; }
KC=/var/lib/rk-two-node/rk2n-$RID-server/server-data/admin.kubeconfig
K="sudo -n $C/upstream/bin/kubectl --kubeconfig $KC"

# --- (d) CoreDNS
ssn "$K apply -f $C/coredns-cert.json >/dev/null && for i in \$(seq 1 90); do [ \"\$($K get pods -n kube-system -l k8s-app=kube-dns -o jsonpath='{.items[*].status.containerStatuses[*].ready}' 2>/dev/null)\" = true ] && exit 0; sleep 2; done; exit 1" \
  || { say "CoreDNS not Ready"; finish 4; }
ssn "sudo -n cat $KC" > "$W/admin.kubeconfig" 2>/dev/null && chmod 0600 "$W/admin.kubeconfig" && [ -s "$W/admin.kubeconfig" ] \
  || { say "cannot read the admin kubeconfig"; finish 4; }
say "cluster $RID up, CoreDNS Ready"

# --- (e) the certified run
X=(); [ "${RK_CERTIFY_SKIP_PREFLIGHT:-0}" = 1 ] && X+=(--skip-preflight)
python3 -I -B "$T/certify.py" run --kubeconfig "$W/admin.kubeconfig" --out "$OUT" --commit "$SHA" --bin-dir "$BIN" \
  --product-version "$PV" --venue "$VENUE" --wait-minutes "$WAIT" --expect-nodes 2 \
  --cluster-plan "$W/cluster-plan.json" --cluster-report "$W/cluster-up.json" --coredns "$W/coredns.json" "${X[@]}"
rc=$?
case $rc in
  0|1) python3 -I -B "$T/certify.py" verify "$OUT" || rc=6 ;;
  *) mkdir -p "$OUT/evidence"; cp "$W/cluster-up.log" "$W/cluster-up.json" "$OUT/evidence/" 2>/dev/null ;;
esac
finish "$rc"
