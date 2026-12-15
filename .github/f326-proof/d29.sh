#!/usr/bin/env bash
# f326-proof r11 D29: the scheduler-term gate on a fresh 3-voter HA control plane (RELEASE rustkube bytes, one runner).
#   d29.sh <bin-dir> neg|pos <out-dir> ctl|noctl        (as root; never a homelab)
# Coordinator 2026-12-15 (option b): the r11 gate applies to every Node that exists when a scheduler term starts, so no HA import
# path is needed. Staging: 3 voters (`server --ha-cluster --disable-agent`, shared ha-pki); through the API an untainted worker
# Node (Ready=True with a 1 h old heartbeat, capacity, spec.podCIDR) + its kube-node-lease Lease (same-UID owner, renewTime 1 h
# old), no kubelet; a ValidatingAdmissionPolicy refuses any update leaving that worker tainted. Then a NEW scheduler term:
#   leg i  restart all three voters            -> submit the hostname-selected Pod
#   leg ii SIGKILL the scheduler-leader voter  -> submit the hostname-selected Pod (another worker, created before the kill)
#   f326_d29_restart_pod_pending  / f326_d29_failover_pod_pending   [F-326-D29]  the Pod stays unbound for 60 s (no renewal)
#   f326_d29_restart_binds_after_renewal / f326_d29_failover_binds_after_renewal [F-326-D31]  the Lease renewed through the
#        API (renewTime = now) -> the Pod binds within 60 s (also proves the worker was otherwise schedulable)
# Guards (FAIL "harness: ..."): the VAP must have refused a probe taint, the worker must still be untainted, and the
# kube-scheduler Lease must show a new term (holder / acquireTime / leaseTransitions changed). Mode noctl (--no-controllers):
# the same legs reported INFO only (the counted run is ctl). NEG r10b binds before any renewal; kind is not used here.
set -uo pipefail
B=$1; SIDE=$2; O=$3; MODE=${4:-ctl}
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
declare -A TAG=([f326_d29_restart_pod_pending]="[F-326-D29]" [f326_d29_failover_pod_pending]="[F-326-D29]"
  [f326_d29_restart_binds_after_renewal]="[F-326-D31]" [f326_d29_failover_binds_after_renewal]="[F-326-D31]")
case_line() { # id PASS|FAIL detail: in noctl mode every line is INFO (<id>_noctl_info)
  if [ "$MODE" = noctl ]; then echo "CASE ${1}_noctl_info INFO ${TAG[$1]:-[parity]} --no-controllers: $2: ${*:3}" | tee -a "$O/cases.txt"
  else echo "CASE $1 $2 ${TAG[$1]:-[parity]} ${*:3}" | tee -a "$O/cases.txt"; fi; }
val() { local k=$1; shift; printf 'VAL %s %s\n' "$k" "$*" >>"$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
W=/var/lib/rk-f326ha; declare -A PID API RAFT
for i in 1 2 3; do API[$i]=$((16440 + i)); RAFT[$i]=$((16450 + i)); PID[$i]=; done
cleanup() { rc=$?; set +e; for i in 1 2 3; do [ -n "${PID[$i]}" ] && kill -KILL "${PID[$i]}" 2>/dev/null; done; wait 2>/dev/null
  for i in 1 2 3; do cp "$W/node-$i.log" "$O/voter-$i.log" 2>/dev/null; done; exit $rc; }
trap cleanup EXIT
rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')
[ -n "$IP" ] || die "no non-loopback IPv4"
log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64); 3-voter HA, mode $MODE"
"$B/rustkube" ha-pki --out "$W/pki" --voters 1,2,3 >"$O/ha-pki.log" 2>&1 || die "ha-pki: $(tail -c 300 "$O/ha-pki.log")"
IC="1=127.0.0.1:${RAFT[1]},2=127.0.0.1:${RAFT[2]},3=127.0.0.1:${RAFT[3]}"
EXTRA=(); [ "$MODE" = noctl ] && EXTRA=(--no-controllers)
start_voter() { # id
  "$B/rustkube" server --ha-cluster --disable-agent --no-metrics --wal-fdatasync --wal-segment-mib 4 --wal-slots 4 --allow-volatile-wal --raft-tick-ms 50 \
    --leader-elect-lease-duration-ms 2000 --leader-elect-renew-deadline-ms 1500 --leader-elect-retry-period-ms 400 \
    --node-id "$1" --node-name "cp-$1" --initial-cluster "$IC" --bind-addr "0.0.0.0:${API[$1]}" --node-ip "$IP" \
    --data-dir "$W/node-$1" --pki-dir "$W/pki" "${EXTRA[@]}" >>"$W/node-$1.log" 2>&1 & PID[$1]=$!; }
kcf() { echo "$W/voter-$1.kubeconfig"; }
mk_kcs() { # per-voter kubeconfigs from voter 1's admin.kubeconfig (server URL rewritten)
  local src=; for i in 1 2 3; do [ -s "$W/node-$i/admin.kubeconfig" ] && { src=$W/node-$i/admin.kubeconfig; break; }; done
  [ -n "$src" ] || return 1
  for i in 1 2 3; do sed -E "s#^( *server: ).*#\\1https://127.0.0.1:${API[$i]}#" "$src" >"$(kcf "$i")"; done; }
live() { local i; for i in 1 2 3; do [ -n "${PID[$i]}" ] && kill -0 "${PID[$i]}" 2>/dev/null && kubectl --kubeconfig "$(kcf "$i")" --request-timeout=5s get --raw=/readyz >/dev/null 2>&1 && { echo "$i"; return 0; }; done; return 1; }
kc() { local i; i=$(live) || i=1; kubectl --kubeconfig "$(kcf "$i")" --request-timeout=20s "$@"; }
all_ready() { local i n=0; for i in 1 2 3; do [ -n "${PID[$i]}" ] || continue; kubectl --kubeconfig "$(kcf "$i")" --request-timeout=5s get --raw=/readyz >/dev/null 2>&1 && n=$((n + 1)); done; [ "$n" -ge "$1" ]; }
wait_ready() { # min-voters seconds
  local _; for _ in $(seq 1 "$2"); do mk_kcs 2>/dev/null && all_ready "$1" && return 0; sleep 1; done; return 1; }
sched() { kc get lease -n kube-system kube-scheduler -o 'jsonpath={.spec.holderIdentity}|{.spec.acquireTime}|{.spec.leaseTransitions}' 2>/dev/null || true; }
wait_sched() { local s _; for _ in $(seq 1 90); do s=$(sched); [ -n "${s%%|*}" ] && { echo "$s"; return 0; }; sleep 1; done; echo "$s"; }
for i in 1 2 3; do start_voter "$i"; done
wait_ready 3 240 || die "3 voters never ready: $(tail -c 300 "$W/node-1.log")"
S0=$(wait_sched); log "[1] HA ready; scheduler Lease $S0"

# ---- VAP: a worker labelled rkd29/notaint must stay untainted (the CEL checks the label: no objectSelector dependency)
kc apply -f - >"$O/vap.log" 2>&1 <<'EOF' || die "vap: $(tail -c 300 "$O/vap.log")"
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: rkd29-notaint}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules: [{apiGroups: [""], apiVersions: [v1], operations: [UPDATE], resources: [nodes]}]
  validations:
  - expression: "!(has(object.metadata.labels) && 'rkd29/notaint' in object.metadata.labels) || !has(object.spec.taints) || size(object.spec.taints) == 0"
    message: "rkd29: this worker must stay untainted"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: rkd29-notaint}
spec: {policyName: rkd29-notaint, validationActions: [Deny]}
EOF
mknode() { # name podCIDR: untainted stale worker + its Lease (same-UID owner, renewTime 1 h old)
  local hb rt uid; hb=$(date -u -d '-1 hour' +%FT%TZ); rt=$(date -u -d '-1 hour' +%FT%T.000000Z)
  kc apply -f - <<EOF || return 1
apiVersion: v1
kind: Node
metadata: {name: $1, labels: {kubernetes.io/hostname: $1, kubernetes.io/os: linux, kubernetes.io/arch: amd64, rkd29/notaint: "yes"}}
spec: {podCIDR: $2, podCIDRs: [$2]}
EOF
  kc patch node "$1" --subresource=status --type=merge -p "{\"status\":{\"capacity\":{\"cpu\":\"4\",\"memory\":\"8Gi\",\"pods\":\"110\"},\"allocatable\":{\"cpu\":\"4\",\"memory\":\"8Gi\",\"pods\":\"110\"},\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\",\"reason\":\"KubeletReady\",\"message\":\"stale\",\"lastHeartbeatTime\":\"$hb\",\"lastTransitionTime\":\"$hb\"}],\"addresses\":[{\"type\":\"InternalIP\",\"address\":\"$IP\"},{\"type\":\"Hostname\",\"address\":\"$1\"}]}}" || return 1
  uid=$(kc get node "$1" -o 'jsonpath={.metadata.uid}')
  kc apply -f - <<EOF
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata:
  name: $1
  namespace: kube-node-lease
  ownerReferences: [{apiVersion: v1, kind: Node, name: $1, uid: "$uid"}]
spec: {holderIdentity: $1, leaseDurationSeconds: 40, renewTime: "$rt"}
EOF
}
taints() { kc get node "$1" -o 'jsonpath={range .spec.taints[*]}{.key}:{.effect} {end}' 2>/dev/null || true; }
podnode() { kc get pod "$1" -o 'jsonpath={.spec.nodeName}' 2>/dev/null || true; }
pinned_pod() { kc apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default}
spec:
  nodeSelector: {kubernetes.io/hostname: $2}
  containers: [{name: c, image: "docker.io/library/busybox:1.37.0", command: ["sleep", "3600"]}]
EOF
}
# the default ServiceAccount must exist before any Pod is created (r10 run 49433449015 raced it on K3s)
for _ in $(seq 1 120); do kc get serviceaccount default -n default >/dev/null 2>&1 && break; sleep 1; done
# probe: the VAP must refuse a taint before any worker exists (up to 30 s for the policy to go live)
mknode rkd29-probe 10.244.200.0/24 >>"$O/apply.log" 2>&1 || die "probe node"
vap=no; for _ in $(seq 1 30); do out=$(kc taint node rkd29-probe rkd29=probe:NoSchedule 2>&1) || { grep -q 'rkd29' <<<"$out" && { vap=yes; break; }; }
  kc taint node rkd29-probe rkd29=probe:NoSchedule- >/dev/null 2>&1; sleep 1; done
log "VAP refuses a taint on the probe: $vap ($out)"; val vap_live "$vap"
kc delete node rkd29-probe >>"$O/apply.log" 2>&1 || true

leg() { # <leg-name i|ii> <worker> <pod> <scheduler-lease-before>
  local w=$2 p=$3 s0=$4 s1 t0 early='' tt late='' why guard=''
  s1=$(wait_sched)
  [ "$s1" != "$s0" ] || guard+=" no new scheduler term (kube-scheduler Lease unchanged: $s1)"
  [ "$vap" = yes ] || guard+=" the VAP never refused the probe taint"
  pinned_pod "$p" "$w" >>"$O/apply.log" 2>&1 || guard+=" pod $p not created"
  t0=$(date +%s)
  for _ in $(seq 1 60); do n=$(podnode "$p"); [ -n "$n" ] && { early="$n after $(( $(date +%s) - t0 )) s"; break; }; sleep 1; done
  [ -z "$(taints "$w")" ] || guard+=" worker tainted [$(taints "$w")] (the VAP did not hold)"
  val "d29_${1}_pod_bound_before_renewal" "${early:+yes}${early:-no}"
  why="leg $1: scheduler Lease before [$s0] after [$s1]; $w taints [$(taints "$w")], Lease renewTime $(kc get lease -n kube-node-lease "$w" -o 'jsonpath={.spec.renewTime}' 2>/dev/null); $p bound before any renewal (60 s): ${early:-no}"
  local id; [ "$1" = i ] && id=f326_d29_restart_pod_pending || id=f326_d29_failover_pod_pending
  if [ -n "$guard" ]; then case_line "$id" FAIL "harness:$guard; $why"
  elif [ -z "$early" ]; then case_line "$id" PASS "$why"
  else case_line "$id" FAIL "$why (want Pending until the Lease is renewed)"; fi
  # tail: renew the Lease through the API -> the Pod binds
  tt=$(date -u +%FT%T.000000Z); kc patch lease -n kube-node-lease "$w" --type=merge -p "{\"spec\":{\"renewTime\":\"$tt\",\"holderIdentity\":\"$w\"}}" >>"$O/apply.log" 2>&1
  t0=$(date +%s)
  for _ in $(seq 1 60); do n=$(podnode "$p"); [ -n "$n" ] && { late="$n after $(( $(date +%s) - t0 )) s"; break; }; sleep 1; done
  val "d29_${1}_pod_bound_after_renewal" "${late:+yes}${late:-no}"
  [ "$1" = i ] && id=f326_d29_restart_binds_after_renewal || id=f326_d29_failover_binds_after_renewal
  why="leg $1: Lease $w renewed through the API at $tt; $p bound: ${late:-no (60 s)}; before the renewal: ${early:-unbound}"
  if [ -n "$late" ]; then case_line "$id" PASS "$why"; else case_line "$id" FAIL "$why (want the bind after the renewal)"; fi; }

log "[2] leg i: worker rkd29-wk1, restart all three voters, then the Pod"
mknode rkd29-wk1 10.244.201.0/24 >>"$O/apply.log" 2>&1 || die "node wk1"
sleep 5; SA=$(sched)
for i in 1 2 3; do kill -TERM "${PID[$i]}" 2>/dev/null; done
for i in 1 2 3; do for _ in $(seq 1 60); do kill -0 "${PID[$i]}" 2>/dev/null || break; sleep 1; done; kill -KILL "${PID[$i]}" 2>/dev/null; wait "${PID[$i]}" 2>/dev/null; PID[$i]=; done
for i in 1 2 3; do start_voter "$i"; done
wait_ready 3 240 || die "voters not ready after the full restart: $(tail -c 300 "$W/node-1.log")"
leg i rkd29-wk1 p-d29-1 "$SA"

log "[3] leg ii: worker rkd29-wk2, SIGKILL the scheduler-leader voter, then the Pod"
mknode rkd29-wk2 10.244.202.0/24 >>"$O/apply.log" 2>&1 || die "node wk2"
sleep 5; SB=$(sched); h=${SB%%|*}; vid=$(sed -nE 's/^node-([123])[-_].*/\1/p; s/^cp-([123])([-_].*)?$/\1/p' <<<"$h" | head -n 1)
if [ -z "$vid" ]; then for i in 1 2 3; do grep -q "$h" "$W/node-$i.log" 2>/dev/null && { vid=$i; break; }; done; fi
log "scheduler holder '$h' -> voter '${vid:-?}'"; val d29_ii_killed_voter "${vid:-unknown}"
if [ -n "$vid" ]; then kill -KILL "${PID[$vid]}" 2>/dev/null; wait "${PID[$vid]}" 2>/dev/null; PID[$vid]=
  wait_ready 2 120 || log "2 voters not ready after the kill"
  s=; for _ in $(seq 1 60); do s=$(sched); [ -n "${s%%|*}" ] && [ "${s%%|*}" != "$h" ] && break; sleep 1; done
  leg ii rkd29-wk2 p-d29-2 "$SB"
else case_line f326_d29_failover_pod_pending FAIL "harness: the kube-scheduler Lease holder '$h' maps to no voter"; fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE $MODE)"
exit 0
