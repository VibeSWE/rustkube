#!/usr/bin/env bash
# Disposable rollback rehearsal (gate rollback-rehearsal, policy 20) on ONE GitHub-hosted runner, as root.
#   rehearsal.sh <rc-tree> <bin-dir> <manifest.json> <out-dir>
# Flow (mirrors the production cutover + rollback, compressed onto one host; never a homelab):
#   1. fresh K3s (embedded etcd, secrets-encryption <K3S_SECRETS>, agent on) -> etcd-snapshot save -> stop K3s
#   2. rustkube migrate import-snapshot -> rustkube-server-single (RC bytes, --spawn-runtime, KMS) = "after cutover"
#   3. rollback_rehearsal.py seed (API objects + local-path PVC writer pods, every write acknowledged, RC-pinned)
#   4. fence (fence_at) -> stop RustKube -> ctl snapshot save -> migrate export-snapshot + verify-export
#   5. k3s --cluster-reset --cluster-reset-restore-path <export> -> K3s again (agent on, same node name,
#      SA key bundle so RustKube-minted tokens still validate, as in the production runbook)
#   6. rollback_rehearsal.py verify --rc (RPO 0: uids + digests + PVC bytes + TokenReview; RTO <= 15 min)
# Volume + i915 device-plugin hazard cases: hazards.sh (fake plugin binary pre-built at /opt/rk-fake-i915/bin).
set -euo pipefail
RC=$1; B=$2; M=$3; O=$4
. "$(dirname "$0")/params.env"
mkdir -p "$O"; W=/var/lib/rk-rehearsal; rm -rf "$W" /var/lib/rancher/k3s; mkdir -p "$W"; chmod 0700 "$W"
# default K3s data dir: --adopt-k3s-local-path adopts /var/lib/rancher/k3s/storage (the homelab layout)
. "$(dirname "$0")/hazards.sh"; : >"$O/cases.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/rehearsal.log"; }
K3S=/usr/local/bin/k3s; K3S_DATA=/var/lib/rancher/k3s; K3S_KC=$W/k3s.yaml; RK_DATA=$W/rk; RK_KC=$W/rk.yaml
NODE=$(hostname); IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
ENC=(); [ "$K3S_SECRETS" = identity ] || ENC=(--secrets-encryption --secrets-encryption-provider "$K3S_SECRETS")
K3S_COMMON=(--data-dir "$K3S_DATA" --disable traefik,servicelb,metrics-server --node-name "$NODE" "${ENC[@]}")
RR=(python3 -B "$RC/tools/rollback-rehearsal/rollback_rehearsal.py")
K3S_PID=; RK_PID=
diag() { for f in "$O"/k3s*.log "$O"/rk.log; do [ -s "$f" ] && { echo "=== tail $f"; tail -n 60 "$f"; }; done; }
cleanup() { rc=$?; journalctl -u rustkube.service --no-pager >"$O/rk.log" 2>/dev/null; cp /opt/rk-fake-i915/plugin.log "$O/i915-plugin.log" 2>/dev/null; cp /opt/rk-fake-i915/seen/log "$O/i915-seen.log" 2>/dev/null; [ $rc -ne 0 ] && diag; [ -n "$RK_PID" ] && "$B/rustkube" uninstall --keep-data --bin "$W/rcbin/rustkube" -o json >"$O/uninstall-cleanup.json" 2>&1; [ -n "$K3S_PID" ] && kill "$K3S_PID" 2>/dev/null; wait 2>/dev/null; exit $rc; }
trap cleanup EXIT
kc() { "$K3S" kubectl --kubeconfig "$1" --request-timeout=20s "${@:2}"; }
wait_api() { # kubeconfig label pid|unit:<name>
  for _ in $(seq 1 240); do
    case $3 in unit:*) systemctl is-active -q "${3#unit:}" || { log "$2 exited ($(systemctl is-active "${3#unit:}"))"; return 1; } ;;
               *) kill -0 "$3" 2>/dev/null || { log "$2 exited"; return 1; } ;; esac
    [ -s "$1" ] && kc "$1" get --raw=/readyz >/dev/null 2>&1 && kc "$1" get ns default >/dev/null 2>&1 && return 0
    sleep 1
  done; log "$2 never ready"; return 1; }
wait_node() { for _ in $(seq 1 300); do [ "$(kc "$1" get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ] && return 0; sleep 1; done; log "node $NODE never Ready"; return 1; }

log "[0] install K3s $K3S_VERSION (sha256-checked) on $NODE ($IP)"
U=https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}
curl -fsSLo "$W/k3s" "$U/k3s"; curl -fsSLo "$W/sha256sum-amd64.txt" "$U/sha256sum-amd64.txt"
want=$(awk '$2=="k3s"{print $1}' "$W/sha256sum-amd64.txt"); got=$(sha256sum "$W/k3s" | cut -c1-64)
[ -n "$want" ] && [ "$want" = "$got" ] || { log "k3s sha mismatch $got != $want"; exit 1; }
install -m 0755 "$W/k3s" "$K3S"; ln -sf k3s /usr/local/bin/kubectl   # the harness runs `kubectl`: K3s's own build
# RustKube pod network for the rehearsal: upstream CNI plugins + a ptp conflist on the imported node's podCIDR
CNI_BIN=/opt/rk-rehearsal-cni; CNI_CONF=/etc/rk-rehearsal-cni/net.d; mkdir -p "$CNI_BIN" "$CNI_CONF"
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$CNI_BIN"

log "[1] fresh K3s (agent on), pre-cutover snapshot"
"$K3S" server --cluster-init --write-kubeconfig "$K3S_KC" "${K3S_COMMON[@]}" >>"$O/k3s-1.log" 2>&1 & K3S_PID=$!
wait_api "$K3S_KC" "K3s (pre-cutover)" "$K3S_PID"; wait_node "$K3S_KC"
kc "$K3S_KC" create configmap pre-cutover-cm --from-literal=origin=k3s
log "[1b] volume hazards on K3s (lp_ok Retain, lp_delete Delete, foreign hostPath present/absent)"
hazards_on_k3s >>"$O/rehearsal.log" 2>&1
log "[1d] synthetic gpu.intel.com/i915 device plugin + GPU-limited workload on K3s"
i915_on_k3s >>"$O/rehearsal.log" 2>&1
log "[1e] pod network: node podCIDRs + pod rr-ipkeep, Service rr-ipkeep-svc, DNS client rr-dnsclient"
net_on_k3s >>"$O/rehearsal.log" 2>&1
"$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name pre-cutover --etcd-snapshot-compress=false >>"$O/k3s-1.log" 2>&1
PRE_SNAP=$(ls -1 "$K3S_DATA"/server/db/snapshots/pre-cutover* | head -1)
kill "$K3S_PID"; wait "$K3S_PID" 2>/dev/null || true; K3S_PID=
log "[1c] strict import (no --skip-rejects) must refuse the non-local-path PV"
hazards_strict_import
pkill -f containerd-shim 2>/dev/null || true; sleep 3   # K3s leaves its pod shims running after the server stops
ip link del cni0 2>/dev/null || true; ip link del flannel.1 2>/dev/null || true
i915_cutover_prep >>"$O/rehearsal.log" 2>&1

log "[2] cutover: import into RustKube, start rustkube-server-single (RC bytes)"
"$B/rustkube" migrate import-snapshot "$PRE_SNAP" --data-dir "$RK_DATA" --skip-rejects -o json >"$O/import.json"
KMS=$W/rk-kms.key; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$KMS"; echo >>"$KMS"; chmod 0600 "$KMS"
install -d -m 0700 /run/rk-rehearsal-rt; mkdir -p /sys/fs/cgroup/rk-rehearsal   # rustkube-rt requires its run dir 0700 (refuses 0755)
PODCIDR=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("pod_cidr",""))' "$O/import.json" 2>/dev/null || true)
# No pod_cidr in the import report: use the node's own pre-cutover K3s podCIDR (what the real cutover keeps).
[ -n "$PODCIDR" ] || PODCIDR=$(awk -v n="$NODE" '$1 == n {print $2}' "$O/podcidr.k3s0" 2>/dev/null || true)
PODCIDR=${PODCIDR:-10.42.0.0/24}
cat >"$CNI_CONF/10-rk-rehearsal.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rk-rehearsal", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "ranges": [[{"subnet": "$PODCIDR"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
# Started the way the real cutover runs it: the unit `rustkube install-service` generates (KillMode from `rustkube
# features`: process for a binary that detaches its runtime on stop), flags from /etc/rustkube/config.yaml. The unit runs
# a sha-checked copy of the RC bytes ($W/rcbin): the rollback's `rustkube uninstall` removes the binary it ran.
# K3s ranges (service 10.43.0.0/16, DNS 10.43.0.10, pods 10.42.0.0/16): the server refuses persisted ClusterIPs outside --service-cidr.
RCB=$W/rcbin; rm -rf "$RCB"; cp -a "$B" "$RCB"; cmp "$B/rustkube" "$RCB/rustkube"
mkdir -p /etc/rustkube
cat >/etc/rustkube/config.yaml <<EOC
single-node: true
spawn-runtime: true
adopt-k3s-local-path: true
data-dir: $RK_DATA
bind-addr: 127.0.0.1:6443
kubeconfig: $RK_KC
kms-key-file: $KMS
node-name: $NODE
node-ip: $IP
runtime-socket: /run/rk-rehearsal-rt/rt.sock
runtime-bin-dir: $RCB
service-cidr: 10.43.0.0/16
cluster-dns: 10.43.0.10
pod-cidr: 10.42.0.0/16
rt-cgroup-parent: /sys/fs/cgroup/rk-rehearsal
cni-conf-dir: $CNI_CONF
cni-bin-dir: $CNI_BIN
service-account-issuer: https://kubernetes.default.svc.cluster.local
EOC
cp /etc/rustkube/config.yaml "$O/config.yaml"
"$B/rustkube" install-service --bin "$RCB/rustkube" >"$O/install-service.log" 2>&1 || { cat "$O/install-service.log"; exit 1; }
RK_PID=unit:rustkube.service
systemctl cat rustkube.service >"$O/rustkube.service" 2>&1 || true
if grep -qx 'KillMode=process' "$O/rustkube.service" && grep -qx 'Delegate=yes' "$O/rustkube.service" && ! grep -v '^[[:space:]]*#' "$O/rustkube.service" | grep -q -- 'stop-runtime-on-exit' && ! grep -q 'stop-runtime-on-exit' /etc/rustkube/config.yaml; then
  case_line cutover_unit PASS "install-service unit: KillMode=process, Delegate=yes, no --stop-runtime-on-exit ($("$B/rustkube" features 2>/dev/null | tr '\n' ' ' | cut -c1-120))"
else case_line cutover_unit FAIL "install-service unit lacks KillMode=process/Delegate=yes or stops the runtime on exit: $(grep -E 'KillMode|Delegate|ExecStart' "$O/rustkube.service" | tr '\n' ' ')"; fi
wait_api "$RK_KC" "RustKube" "$RK_PID"; wait_node "$RK_KC"
kc "$RK_KC" get cm pre-cutover-cm -o jsonpath='{.data.origin}' | grep -qx k3s
log "[2b] volume hazards on RustKube (hand off lp_ok only)"
hazards_on_rustkube >>"$O/rehearsal.log" 2>&1
log "[2c] i915: workload held while the plugin is gated, runs with the device after re-registration"
i915_on_rustkube >>"$O/rehearsal.log" 2>&1
log "[2d] pod network: podCIDRs unchanged; recreated pod in its podCIDR, endpoints, ClusterIP and DNS answer"
net_on_rustkube >>"$O/rehearsal.log" 2>&1
openssl pkey -in "$K3S_DATA/server/tls/service.key" -pubout >"$W/sa-keys.pem"
openssl pkey -in "$RK_DATA/pki/sa.key" -pubout >>"$W/sa-keys.pem"

log "[3] seed on RustKube (RC-pinned)"
mkdir -p "$W/rc"; cp "$M" "$W/rc/manifest.json"
"${RR[@]}" seed --kubeconfig "$RK_KC" --manifest "$W/run.json" --storage-class local-path \
  --rc "$W/rc/manifest.json" --rc-bin-dir "$B" 2>&1 | tee -a "$O/rehearsal.log"

log "[4] FENCE -> stop RustKube -> snapshot -> export"
"${RR[@]}" fence --manifest "$W/run.json" 2>&1 | tee -a "$O/rehearsal.log"
# Rollback stop: the full stop (every pod, runtime, rustkube_* tables, units) keeping the data dir for the snapshot.
journalctl -u rustkube.service --no-pager >"$O/rk.log" 2>/dev/null || true
# An incomplete uninstall is a CASE (it is the operator's rollback step), not the end of the rehearsal: the rollback
# goes on only when the server and its runtime are really gone (the snapshot needs a stopped server).
URC=0; "$B/rustkube" uninstall --keep-data --bin "$RCB/rustkube" -o json >"$O/uninstall.json" 2>&1 || URC=$?
if [ "$URC" = 0 ]; then case_line rollback_uninstall PASS "rustkube uninstall --keep-data: ok, nothing left"
else
  case_line rollback_uninstall FAIL "rustkube uninstall rc=$URC: $(python3 -I - "$O/uninstall.json" <<'PY2'
import collections, json, sys
try:
    d = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])
except (OSError, ValueError, IndexError) as e:
    print(f"no JSON result ({e})"); sys.exit()
bad = collections.Counter((s["action"], s.get("error", "")) for s in d.get("steps", []) if s.get("status") == "failed")
print("; ".join(f"{n}x {a}: {e}" for (a, e), n in bad.items()) or "no failed step", f"| left={len(d.get('left') or [])}",
      f"residue={len(d.get('residue') or [])}")
PY2
)"
  alive=""; for c in rustkube rustkube-anchor rustkube-rt; do pgrep -x "$c" >/dev/null && alive+=" $c"; done
  systemctl is-active --quiet rustkube.service && alive+=" rustkube.service"
  [ -z "$alive" ] || { cat "$O/uninstall.json"; log "server/runtime still running after uninstall:$alive"; exit 1; }
fi
RK_PID=
"$B/rustkube" ctl snapshot save "$W/fence.rksnap" --data-dir "$RK_DATA" -o json >"$O/save.json"
FENCE_REV=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["header"]["head_rev"])' "$O/save.json")
TARGET=(--target-provider identity); [ "$K3S_SECRETS" = identity ] || TARGET=(--k3s-encryption-config "$K3S_DATA/server/cred/encryption-config.json")
"$B/rustkube" migrate export-snapshot "$W/fence.rksnap" --fence-rev "$FENCE_REV" --out "$W/k3s-rollback.db" \
  --kms-key-file "$KMS" "${TARGET[@]}" --k3s-bootstrap-from "$PRE_SNAP" -o json >"$O/export.json"
"$B/rustkube" migrate verify-export "$W/k3s-rollback.db" -o json >"$O/verify-export.json"

log "[5] K3s cluster-reset restore, then K3s (agent on) with the SA key bundle"
"$K3S" server "${K3S_COMMON[@]}" --cluster-reset --cluster-reset-restore-path "$W/k3s-rollback.db" >"$O/k3s-reset.log" 2>&1
"$K3S" server --write-kubeconfig "$K3S_KC" "${K3S_COMMON[@]}" \
  "--kube-apiserver-arg=service-account-key-file=$W/sa-keys.pem" >>"$O/k3s-2.log" 2>&1 & K3S_PID=$!
wait_api "$K3S_KC" "K3s (after rollback)" "$K3S_PID"; wait_node "$K3S_KC"

log "[6] verify on K3s (RPO 0, RTO <= 15 min), record against the RC manifest copy"
set +e
"${RR[@]}" verify --kubeconfig "$K3S_KC" --manifest "$W/run.json" --report-out "$O/report.json" --rc "$W/rc/manifest.json" 2>&1 | tee -a "$O/rehearsal.log"
rc=${PIPESTATUS[0]}; set -e
cp "$W/rc/results.jsonl" "$O/results.jsonl" 2>/dev/null || true
log "[6b] volume hazards after the rollback"
hazards_after_rollback >>"$O/rehearsal.log" 2>&1
i915_after_rollback >>"$O/rehearsal.log" 2>&1
net_after_rollback >>"$O/rehearsal.log" 2>&1
fails=$(grep -c ' FAIL ' "$O/cases.txt" || true); log "hazard cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $fails FAIL"
[ "$fails" -eq 0 ] || { [ "$rc" -eq 0 ] && rc=4; }
python3 -I - "$W/run.json" "$O/run.redacted.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
def scrub(x):
    if isinstance(x,dict): return {k:("<redacted>" if "token" in k.lower() else scrub(v)) for k,v in x.items()}
    if isinstance(x,list): return [scrub(v) for v in x]
    return x
json.dump(scrub(d),open(sys.argv[2],"w"),indent=1)
PY
log "rehearsal verify+cases rc=$rc (4 = verify passed but a hazard case failed)"; exit $rc
