#!/usr/bin/env bash
# Run one serial Sonobuoy certified-conformance pass against the frozen package.
# Usage: certify-2n.sh --candidate DIR --commit FULL_SHA --out NEW_DIR
#   [--server-node rkA] [--agent-node rkB]
# DEDICATED venue only. See tools/nightly-conformance/setup-nspawn.sh.
# Exit codes: 0 verified pass, 1 failed tests, 2 usage, 3 package mismatch,
# 4 setup or teardown failed, 6 incomplete or inconsistent evidence.
set -euo pipefail
umask 077
T=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
H=$(cd "$T/../two-node-cluster" && pwd)
N=$(cd "$T/../nightly-conformance" && pwd)
C=/var/tmp/rk-conf-nightly
SN=rkA AN=rkB OUT="" CANDIDATE="" SHA=""
while (( $# )); do
  case "$1" in
    --server-node) SN=${2:?} ;;
    --agent-node) AN=${2:?} ;;
    --candidate) CANDIDATE=${2:?} ;;
    --out) OUT=${2:?} ;;
    --commit) SHA=${2:?} ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "unknown arg $1 (see --help)" >&2; exit 2 ;;
  esac
  shift 2
done
[[ -n "$CANDIDATE" && -n "$OUT" && "$SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "See --help" >&2; exit 2; }
[[ "$SN" != "$AN" ]] || { echo "--server-node and --agent-node must differ" >&2; exit 2; }
for n in "$SN" "$AN"; do [[ "$n" =~ ^[a-zA-Z0-9_][A-Za-z0-9_.@:-]*$ ]] || exit 2; done
IFACE=${RK_2N_IFACE:-host0}
[[ "$IFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || exit 2
S8=${SHA:0:8}
if systemctl cat k3s >/dev/null 2>&1; then
  echo "Refusing to use a K3s host. Use a dedicated venue." >&2; exit 2
fi
mkdir "$OUT"
OUT=$(realpath "$OUT")
W=$(mktemp -d)
say() { echo "[$(date +%FT%T)] $*"; }
SSHO=(-o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=30 -o ServerAliveCountMax=10)
# Only locally constructed commands with validated run IDs are passed to the nodes.
# shellcheck disable=SC2029
remote() { ssh "${SSHO[@]}" "$@"; }
ssn() { remote "$SN" "$@"; }
RID=""
cleanup() {
  local code=$?
  trap - EXIT INT TERM HUP
  if [[ -n "$RID" ]]; then
    say "teardown run $RID"
    "$H/run.sh" teardown --server-host "$SN" --agent-host "$AN" --run-id "$RID" > "$W/teardown.log" 2>&1 || {
      tail -5 "$W/teardown.log" >&2
      code=4
    }
  fi
  rm -rf "$W"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' TERM INT HUP
BIN=$W/bin
python3 -IB "$T/proof.py" stage --candidate "$CANDIDATE" --commit "$SHA" --out "$BIN" || exit 3
BINS=(rustkube-server-single rustkube rustkube-anchor rustkube-rt rustkube-launch)
say "certify @ $S8: server=$SN agent=$AN bins=$BIN"
for n in "$SN" "$AN"; do
  pre=$(remote "$n" "pgrep -x rustkube-server >/dev/null && echo BUSY_RK; systemctl cat k3s >/dev/null 2>&1 && echo K3S; systemctl list-units --no-legend 'rk2n-*' | grep -q . && echo BUSY_RK2N; true" 2>&1) \
    || { say "node $n unreachable: $pre"; exit 4; }
  if [[ "$pre" =~ BUSY_|K3S ]]; then say "node $n is in use"; exit 4; fi
done

# Stage the same bytes on both nodes and keep the hosts' measurements.
P=/opt/rk-cert-$S8/bin
(cd "$BIN" && tar -cJf "$W/rkbin.tar.xz" "${BINS[@]}" SHA256SUMS)
for n in "$SN" "$AN"; do
  scp -q "${SSHO[@]}" "$W/rkbin.tar.xz" "$n:/var/tmp/rkbin-cert-$S8.tar.xz" || { say "stage to $n failed"; exit 4; }
  remote "$n" "set -e; sudo -n mkdir -p $P; sudo -n tar -xJf /var/tmp/rkbin-cert-$S8.tar.xz -C $P; sudo -n chown -R root:root /opt/rk-cert-$S8; cd $P; sha256sum -c --quiet SHA256SUMS; rm -f /var/tmp/rkbin-cert-$S8.tar.xz" \
    || { say "binary stage/verify failed on $n"; exit 4; }
  role=agent
  if [[ "$n" == "$SN" ]]; then role=server; fi
  remote "$n" "cd $P && sha256sum ${BINS[*]}" > "$OUT/$role.sha256"
  scp -q "${SSHO[@]}" "$N/setup-node.sh" "$n:/var/tmp/rk-setup-node.sh"
  remote "$n" "bash /var/tmp/rk-setup-node.sh" \
    || { say "node setup failed on $n"; exit 4; }
done
DNS_IP=$(python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import two_node_cluster as t; print(t.DEFAULT_CLUSTER_DNS)' "$H")
sed "s/\"clusterIP\": \"[0-9.]*\"/\"clusterIP\": \"$DNS_IP\"/" "$N/coredns.json" > "$W/coredns.json"
grep -q "\"clusterIP\": \"$DNS_IP\"" "$W/coredns.json" || { say "coredns.json has no clusterIP to rewrite"; exit 4; }
scp -q "${SSHO[@]}" "$W/coredns.json" "$SN:$C/coredns-cert.json" || exit 4

# Bring up the two-node cluster.
RCONF=${RK_2N_RESOLV_CONF:-}
if [[ -z "$RCONF" ]] && ssn "test -s /run/systemd/resolve/resolv.conf"; then RCONF=/run/systemd/resolve/resolv.conf; fi
RID=$(python3 -I -c 'import secrets, string; a = string.ascii_lowercase + string.digits; print("".join(secrets.choice(a) for _ in range(8)))')
UP=(--server-host "$SN" --agent-host "$AN" --server-bin-dir "$P" --agent-bin-dir "$P"
    --server-cni-bin-dir "$C/cni" --agent-cni-bin-dir "$C/cni" --kubectl "$C/upstream/bin/kubectl" --run-id "$RID"
    --cni-profile conformance ${RCONF:+--resolv-conf "$RCONF"} --iface "$IFACE")
say "cluster up (run $RID)"
"$H/run.sh" up "${UP[@]}" --report "$W/cluster-up.json" > "$W/cluster-up.log" 2>&1 \
  || {
    # The final log lines normally describe teardown. Preserve the failed
    # step and elapsed time without publishing command output or credentials.
    if [[ -s "$W/cluster-up.json" ]]; then
      python3 -IB - "$W/cluster-up.json" "$OUT/startup-failure.json" <<'PYFAIL'
import json, sys
with open(sys.argv[1]) as stream:
    checks = json.load(stream)["checks"]
summary = [{key: step[key] for key in ("name", "status", "secs")} for step in checks]
with open(sys.argv[2], "x") as stream:
    json.dump(summary, stream, indent=2)
for step in summary:
    if step["status"] == "fail":
        print("Failed cluster check {name} after {secs}s".format(**step))
PYFAIL
    fi
    tail -20 "$W/cluster-up.log"
    say "cluster up failed"
    exit 4
  }
# The plan is recomputed with the node IPs the cluster actually used, for README.md.
SIP=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["plan"].get("server_ip") or "")' "$W/cluster-up.json")
AIP=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["plan"].get("agent_ip") or "")' "$W/cluster-up.json")
"$H/run.sh" plan "${UP[@]}" ${SIP:+--server-ip "$SIP"} ${AIP:+--agent-ip "$AIP"} --report "$W/cluster-plan.json" >/dev/null 2>&1 \
  || { say "cluster plan failed"; exit 4; }
KC=/var/lib/rk-two-node/rk2n-$RID-server/server-data/admin.kubeconfig
K="sudo -n $C/upstream/bin/kubectl --kubeconfig $KC"

# CoreDNS must be serving before Sonobuoy starts.
ssn "$K apply -f $C/coredns-cert.json && $K -n kube-system rollout status deployment/coredns --timeout=180s" \
  || { say "CoreDNS not Ready"; exit 4; }
ssn "sudo -n cat $KC" > "$W/admin.kubeconfig"
[[ -s "$W/admin.kubeconfig" ]] || exit 4
say "cluster $RID up, CoreDNS Ready"

python3 -IB "$T/certify.py" --kubeconfig "$W/admin.kubeconfig" --out "$OUT" --candidate "$CANDIDATE" \
  --bin-dir "$BIN" --cluster-plan "$W/cluster-plan.json" --cluster-report "$W/cluster-up.json" --coredns "$W/coredns.json"
python3 -IB "$T/proof.py" check --candidate "$CANDIDATE" --commit "$SHA" --run "$OUT"
