#!/usr/bin/env bash
# F-330 release proof (coordinator 2026-12-14): an IMPORTED pod that cannot get a sandbox must not keep the K3s
# container state (phase Running, containerStatuses[].state.running with the old containerd ID); upstream kubelet marks a
# vanished running container terminated reason ContainerStatusUnknown, exitCode 137. An adopted pod whose container RustKube
# starts must stay running, also across a RustKube server restart.
#   f330.sh <bin-dir> <out-dir>      (as root, on ONE GitHub-hosted runner; never a homelab)
# Venue: the single-node rehearsal flow (K3s, agent on -> etcd-snapshot -> stop K3s -> offline import -> the unit
# `rustkube install-service` writes, server with its own kubelet). The single-node server's kubelet stands in for the
# adopting agent kubelet of the ha3 finding (same pod-status code path; an agent venue is the ha3 rehearsal).
# Pods (namespace f330, both Running on K3s first):
#   f330-nosb  busybox + hostPath /var/lib/rk-f330/marker (type: File); the file is deleted after K3s stops and before
#              RustKube starts, so RustKube's kubelet hits FailedMount and never creates a sandbox (premise checked from the
#              runtime side: no sandbox_created line / sandbox dir for its uid; the FailedMount event is recorded)
#   f330-live  busybox sleep
#   f330-never busybox sleep, restartPolicy: Never (no hostPath): its K3s container is gone from the RustKube runtime
# Expectations follow upstream kubelet_pods.go (convertToAPIContainerStatuses, coordinator ruling 2026-12-14): a container
# that was Running and is missing from the runtime becomes state.waiting with lastState.terminated reason
# ContainerStatusUnknown exitCode 137, restartCount + 1; the phase stays Running under Always/OnFailure and becomes Failed
# under Never (and a Never pod whose containers already ran gets no new sandbox: never started twice).
# Cases:
#   f330_no_sandbox_not_running     over 300 s (15 s samples): no sample after 120 s and not the final sample shows
#                                   state.running or the K3s containerID for f330-nosb
#   f330_no_sandbox_upstream_shape  final f330-nosb: state.waiting, lastState.terminated reason ContainerStatusUnknown
#                                   exitCode 137, restartCount = K3s restartCount + 1, phase Running
#   f330_never_pod_failed_not_restarted  final f330-never: phase Failed; no sandbox_created for its uid, no sample with
#                                   state.running under a non-K3s containerID (restartCount reported, not judged)
#   f330_live_pod_stays_running     final f330-live: state.running, a containerID that is not the K3s one, Ready=True
#   f330_live_pod_survives_restart  systemctl restart rustkube.service, status polled every second for 120 s: never
#                                   terminated/waiting/ContainerStatusUnknown, same containerID, restartCount unchanged
# Held r2 cases (coordinator 2026-12-14, audit2 on v5; t3/rc17-f330-stale-running-status-r2):
#   f330_r2a_token_volume_failing_status_corrected  f330-tok (Never, ServiceAccount f330-sa deleted on K3s before the
#                                   snapshot, so its projected token volume cannot be built): final phase Failed,
#                                   ContainerStatusUnknown/137 in state or lastState, never running again
#   f330_r2b_never_init_record_gone_app_kept  f330-ini (Never, a regular init container + app) created on RustKube; once
#                                   the app runs, rustkube-rt is SIGKILLed (the anchor respawns it): if the exited init
#                                   record is gone after the respawn, the app must keep its containerID running for 90 s,
#                                   restartCount 0, phase Running; if the record survives the respawn the premise is not
#                                   met and the case is INFO NOT_COVERED (no outside way to drop one record)
#   f330_r2c_never_mount_recovery_not_started  f330-nvm (Never, hostPath File removed like f330-nosb): after the status
#                                   correction the file is restored; over 90 s no sandbox_created, no new containerID,
#                                   phase stays Failed
#   f330_r2d_listing_failure_keeps_status  after f330-nosb is corrected, rustkube-rt is SIGSTOPped for 45 s (listing
#                                   fails) and resumed: every readable sample over 90 s keeps lastState.terminated
#                                   ContainerStatusUnknown and the corrected restartCount, never running
# The import uses --skip-rejects: import fidelity is not under test here (K3s CRDs are F-329); rejects are recorded.
# Exit 0 once cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -euo pipefail
B=$1; O=$2
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/params.env"
mkdir -p "$O"; : >"$O/cases.txt"
W=/var/lib/rk-f330w; rm -rf "${W:?}" /var/lib/rancher/k3s; mkdir -p "$W"; chmod 0700 "$W"
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
K3S=/usr/local/bin/k3s; K3S_DATA=/var/lib/rancher/k3s; K3S_KC=$W/k3s.yaml; RK_DATA=$W/rk; RK_KC=$W/rk.yaml
MD=/var/lib/rk-f330; NS=f330
NODE=$(hostname); IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/f330.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
K3S_PID=
RT_STOPPED=
# the rustkube-rt process: argv0 basename rustkube-rt, or the multicall binary with the `rt` role argument
rtpid() { python3 -I - <<'PY2'
import os
for d in sorted(os.listdir("/proc"), key=lambda x: (len(x), x)):
    if not d.isdigit(): continue
    try: a = open(f"/proc/{d}/cmdline", "rb").read().split(b"\0")
    except OSError: continue
    if not a or not a[0]: continue
    b0 = os.path.basename(a[0].decode(errors="replace"))
    if b0 == "rustkube-rt" or (b0 == "rustkube" and len(a) > 1 and a[1] == b"rt"):
        print(d); break
PY2
}
cleanup() { rc=$?
  [ -n "$RT_STOPPED" ] && kill -CONT "$RT_STOPPED" 2>/dev/null
  journalctl -u rustkube.service --no-pager >"$O/rk.log" 2>/dev/null || true
  [ -s "$RK_KC" ] && kc "$RK_KC" get pods -A -o wide >"$O/rk-pods.txt" 2>&1
  [ -s "$RK_KC" ] && kc "$RK_KC" get events -n "$NS" --sort-by=.lastTimestamp >"$O/rk-events.txt" 2>&1
  [ -n "$K3S_PID" ] && kill "$K3S_PID" 2>/dev/null; wait 2>/dev/null; exit $rc; }
trap cleanup EXIT
kc() { "$K3S" kubectl --kubeconfig "$1" --request-timeout=20s "${@:2}"; }
wait_api() { # kubeconfig label pid|unit:<name>
  for _ in $(seq 1 240); do
    case $3 in unit:*) systemctl is-active -q "${3#unit:}" || { log "$2 exited ($(systemctl is-active "${3#unit:}" || true))"; return 1; } ;;
               *) kill -0 "$3" 2>/dev/null || { log "$2 exited"; return 1; } ;; esac
    [ -s "$1" ] && kc "$1" get --raw=/readyz >/dev/null 2>&1 && kc "$1" get ns default >/dev/null 2>&1 && return 0
    sleep 1
  done; log "$2 never ready"; return 1; }
wait_node() { for _ in $(seq 1 300); do [ "$(kc "$1" get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" = True ] && return 0; sleep 1; done; log "node $NODE never Ready"; return 1; }
running_on() { [ "$(kc "$1" get pod -n "$NS" "$2" -o jsonpath='{.status.phase}' 2>/dev/null || true)" = Running ]; }
# one status sample of a pod as JSON: phase, ready, state, containerID, restartCount
sample() { local j; j=$(kc "$1" get pod -n "$NS" "$2" -o json 2>/dev/null) || j=""
  python3 -I -c 'import json, sys
try:
    p = json.load(sys.stdin)
except ValueError:
    print(json.dumps({"error": "unreadable"})); sys.exit()
st = p.get("status", {}); cs = (st.get("containerStatuses") or [{}])[0]
ready = [c.get("status") for c in st.get("conditions", []) if c.get("type") == "Ready"]
print(json.dumps({"phase": st.get("phase"), "ready": ready[0] if ready else None, "state": cs.get("state"), "lastState": cs.get("lastState"),
                  "containerID": cs.get("containerID", ""), "restartCount": cs.get("restartCount")}, sort_keys=True))' <<<"$j" 2>/dev/null \
  || echo '{"error": "unreachable"}'; }
jget() { python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); k = sys.argv[2]
if k == "statekey": print(",".join(sorted((d.get("state") or {}).keys())) or "none")
elif k == "reason":
    t = (d.get("state") or {}).get("terminated") or {}; print(t.get("reason", ""))
elif k == "exit":
    t = (d.get("state") or {}).get("terminated") or {}; print(t.get("exitCode", ""))
elif k == "lastreason":
    t = (d.get("lastState") or {}).get("terminated") or {}; print(t.get("reason", ""))
elif k == "lastexit":
    t = (d.get("lastState") or {}).get("terminated") or {}; print(t.get("exitCode", ""))
else: print(d.get(k) if d.get(k) is not None else "")' "$1" "$2" 2>/dev/null || echo ""; }

log "[0] install K3s $K3S_VERSION (sha256-checked) on $NODE ($IP)"
U=https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}
curl -fsSLo "$W/k3s" "$U/k3s"; curl -fsSLo "$W/sha256sum-amd64.txt" "$U/sha256sum-amd64.txt"
want=$(awk '$2=="k3s"{print $1}' "$W/sha256sum-amd64.txt"); got=$(sha256sum "$W/k3s" | cut -c1-64)
[ -n "$want" ] && [ "$want" = "$got" ] || die "k3s sha mismatch $got != $want"
install -m 0755 "$W/k3s" "$K3S"; ln -sf k3s /usr/local/bin/kubectl
CNI_BIN=/opt/rk-f330-cni; CNI_CONF=/etc/rk-f330-cni/net.d; mkdir -p "$CNI_BIN" "$CNI_CONF"
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$CNI_BIN"

log "[1] K3s (agent on): f330-nosb (hostPath File) + f330-live"
"$K3S" server --cluster-init --write-kubeconfig "$K3S_KC" --data-dir "$K3S_DATA" --disable traefik,servicelb,metrics-server \
  --node-name "$NODE" >>"$O/k3s.log" 2>&1 & K3S_PID=$!
wait_api "$K3S_KC" "K3s" "$K3S_PID" || die "K3s API"; wait_node "$K3S_KC" || die "K3s node"
mkdir -p "$MD"; echo f330 >"$MD/marker"; echo f330 >"$MD/marker-nvm"
kc "$K3S_KC" create namespace "$NS" >/dev/null
# K3s creates the namespace's default ServiceAccount asynchronously; pods created before it
# exists are rejected (run 49284854601), so wait for it.
for _ in $(seq 1 60); do kc "$K3S_KC" -n "$NS" get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
kc "$K3S_KC" -n "$NS" get serviceaccount default >/dev/null 2>&1 || die "K3s default ServiceAccount in $NS"
kc "$K3S_KC" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: f330-nosb, namespace: $NS}
spec:
  nodeName: $NODE
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"], volumeMounts: [{name: m, mountPath: /m}]}]
  volumes: [{name: m, hostPath: {path: $MD/marker, type: File}}]
---
apiVersion: v1
kind: Pod
metadata: {name: f330-live, namespace: $NS}
spec:
  nodeName: $NODE
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"]}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: f330-sa, namespace: $NS}
---
apiVersion: v1
kind: Pod
metadata: {name: f330-tok, namespace: $NS}
spec:
  nodeName: $NODE
  restartPolicy: Never
  serviceAccountName: f330-sa
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"]}]
---
apiVersion: v1
kind: Pod
metadata: {name: f330-nvm, namespace: $NS}
spec:
  nodeName: $NODE
  restartPolicy: Never
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"], volumeMounts: [{name: m, mountPath: /m}]}]
  volumes: [{name: m, hostPath: {path: $MD/marker-nvm, type: File}}]
---
apiVersion: v1
kind: Pod
metadata: {name: f330-never, namespace: $NS}
spec:
  nodeName: $NODE
  restartPolicy: Never
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"]}]
EOF
for p in f330-nosb f330-live f330-never f330-tok f330-nvm; do
  for _ in $(seq 1 240); do running_on "$K3S_KC" "$p" && break; sleep 1; done
  running_on "$K3S_KC" "$p" || die "$p not Running on K3s: $(kc "$K3S_KC" get pod -n "$NS" "$p" -o wide 2>&1 | tail -n 1)"
done
PODCIDR=$(kc "$K3S_KC" get node "$NODE" -o jsonpath='{.spec.podCIDR}' 2>/dev/null || true); PODCIDR=${PODCIDR:-10.42.0.0/24}
NOSB_UID=$(kc "$K3S_KC" get pod -n "$NS" f330-nosb -o jsonpath='{.metadata.uid}')
LIVE_UID=$(kc "$K3S_KC" get pod -n "$NS" f330-live -o jsonpath='{.metadata.uid}')
NOSB_K3S_CID=$(kc "$K3S_KC" get pod -n "$NS" f330-nosb -o 'jsonpath={.status.containerStatuses[0].containerID}')
LIVE_K3S_CID=$(kc "$K3S_KC" get pod -n "$NS" f330-live -o 'jsonpath={.status.containerStatuses[0].containerID}')
NEVER_UID=$(kc "$K3S_KC" get pod -n "$NS" f330-never -o jsonpath='{.metadata.uid}')
NEVER_K3S_CID=$(kc "$K3S_KC" get pod -n "$NS" f330-never -o 'jsonpath={.status.containerStatuses[0].containerID}')
NOSB_K3S_RC=$(kc "$K3S_KC" get pod -n "$NS" f330-nosb -o 'jsonpath={.status.containerStatuses[0].restartCount}')
NEVER_K3S_RC=$(kc "$K3S_KC" get pod -n "$NS" f330-never -o 'jsonpath={.status.containerStatuses[0].restartCount}')
TOK_UID=$(kc "$K3S_KC" get pod -n "$NS" f330-tok -o jsonpath='{.metadata.uid}')
NVM_UID=$(kc "$K3S_KC" get pod -n "$NS" f330-nvm -o jsonpath='{.metadata.uid}')
TOK_K3S_CID=$(kc "$K3S_KC" get pod -n "$NS" f330-tok -o 'jsonpath={.status.containerStatuses[0].containerID}')
NVM_K3S_CID=$(kc "$K3S_KC" get pod -n "$NS" f330-nvm -o 'jsonpath={.status.containerStatuses[0].containerID}')
kc "$K3S_KC" get pod -n "$NS" f330-tok -o 'jsonpath={.spec.volumes[*].name}' | grep -q kube-api-access || die "f330-tok has no projected kube-api-access volume"
kc "$K3S_KC" delete serviceaccount -n "$NS" f330-sa >/dev/null || die "delete f330-sa"
echo "tok uid=$TOK_UID k3s_cid=$TOK_K3S_CID (f330-sa deleted); nvm uid=$NVM_UID k3s_cid=$NVM_K3S_CID" | tee -a "$O/k3s-pods.txt"
echo "never uid=$NEVER_UID k3s_cid=$NEVER_K3S_CID restartCount=$NEVER_K3S_RC; nosb restartCount=$NOSB_K3S_RC" | tee -a "$O/k3s-pods.txt"
{ echo "nosb uid=$NOSB_UID k3s_cid=$NOSB_K3S_CID"; echo "live uid=$LIVE_UID k3s_cid=$LIVE_K3S_CID"; echo "podCIDR=$PODCIDR"; } | tee -a "$O/k3s-pods.txt"
[[ "$NOSB_K3S_CID" == containerd://* ]] && [[ "$LIVE_K3S_CID" == containerd://* ]] || die "no K3s containerIDs recorded"

log "[2] etcd-snapshot, stop K3s, delete the hostPath file (f330-nosb can no longer mount)"
"$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name pre-cutover --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1
SNAP=$(ls -1 "$K3S_DATA"/server/db/snapshots/pre-cutover* | head -n 1)
kill "$K3S_PID"; wait "$K3S_PID" 2>/dev/null || true; K3S_PID=
pkill -x containerd-shim 2>/dev/null || true; sleep 3   # K3s leaves its pod shims (comm "containerd-shim") running
ip link del cni0 2>/dev/null || true; ip link del flannel.1 2>/dev/null || true
rm -f "$MD/marker" "$MD/marker-nvm"; [ ! -e "$MD/marker" ] && [ ! -e "$MD/marker-nvm" ] || die "marker still present"

log "[3] import (--skip-rejects: import fidelity is not under test) + the install-service unit"
"$B/rustkube" migrate import-snapshot "$SNAP" --precheck -o json >"$O/import-precheck.json" 2>&1 || true
"$B/rustkube" migrate import-snapshot "$SNAP" --data-dir "$RK_DATA" --skip-rejects -o json >"$O/import.json" 2>"$O/import.err" || die "import: $(tail -c 300 "$O/import.err")"
nrej=$(python3 -I -c 'import json, sys
try: d = json.load(open(sys.argv[1]))
except (OSError, ValueError): print("?"); sys.exit()
print(len(d.get("rejected", []) if isinstance(d.get("rejected"), list) else d.get("rejected", 0)))' "$O/import.json" 2>/dev/null || echo "?")
note "import with --skip-rejects ($nrej rejected, e.g. K3s CRDs = F-329): import fidelity is not under test in this pair"
install -d -m 0700 /run/rk-f330-rt; mkdir -p /sys/fs/cgroup/rk-f330
cat >"$CNI_CONF/10-rk-f330.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rk-f330", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "ranges": [[{"subnet": "$PODCIDR"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
RCB=$W/rcbin; rm -rf "${RCB:?}"; cp -a "$B" "$RCB"; cmp "$B/rustkube" "$RCB/rustkube"
mkdir -p /etc/rustkube
cat >/etc/rustkube/config.yaml <<EOC
single-node: true
spawn-runtime: true
data-dir: $RK_DATA
bind-addr: 127.0.0.1:6443
kubeconfig: $RK_KC
node-name: $NODE
node-ip: $IP
runtime-socket: /run/rk-f330-rt/rt.sock
runtime-bin-dir: $RCB
service-cidr: 10.43.0.0/16
cluster-dns: 10.43.0.10
pod-cidr: 10.42.0.0/16
rt-cgroup-parent: /sys/fs/cgroup/rk-f330
cni-conf-dir: $CNI_CONF
cni-bin-dir: $CNI_BIN
service-account-issuer: https://kubernetes.default.svc.cluster.local
EOC
cp /etc/rustkube/config.yaml "$O/config.yaml"
"$B/rustkube" install-service --bin "$RCB/rustkube" >"$O/install-service.log" 2>&1 || die "install-service: $(tail -c 300 "$O/install-service.log")"
T_START=$(date -u +%s)
wait_api "$RK_KC" "RustKube" unit:rustkube.service || die "RustKube API"; wait_node "$RK_KC" || die "RustKube node"
for _ in $(seq 1 180); do [ "$(jget "$(sample "$RK_KC" f330-live)" containerID)" != "$LIVE_K3S_CID" ] && [ "$(jget "$(sample "$RK_KC" f330-live)" statekey)" = running ] && break; sleep 1; done

log "[4] status timeline (300 s, 15 s samples) + the no-sandbox premise"
: >"$O/timeline.jsonl"
for k in $(seq 0 20); do
  t=$(( $(date -u +%s) - T_START ))
  printf '{"t": %s, "nosb": %s, "live": %s, "never": %s, "tok": %s, "nvm": %s}\n' "$t" "$(sample "$RK_KC" f330-nosb)" "$(sample "$RK_KC" f330-live)" "$(sample "$RK_KC" f330-never)" "$(sample "$RK_KC" f330-tok)" "$(sample "$RK_KC" f330-nvm)" >>"$O/timeline.jsonl"
  [ "$k" -lt 20 ] && sleep 15
done
journalctl -u rustkube.service --no-pager >"$O/rk-at-verdict.log" 2>/dev/null || true
sb_line=$(grep -c "sandbox_created pod=$NOSB_UID" "$O/rk-at-verdict.log" || true)
sb_dir=$(find /run -maxdepth 4 -type d -name "$NOSB_UID" -path '*sandboxes*' 2>/dev/null | head -n 1)
live_sb=$(grep -c "sandbox_created pod=$LIVE_UID" "$O/rk-at-verdict.log" || true)
kc "$RK_KC" get events -n "$NS" --field-selector involvedObject.name=f330-nosb -o custom-columns=T:.lastTimestamp,R:.reason,N:.count,M:.message >"$O/nosb-events.txt" 2>&1 || true
fm=$(grep -c FailedMount "$O/nosb-events.txt" || true)
premise="sandbox_created lines for f330-nosb=$sb_line, sandbox dir=${sb_dir:-none}, FailedMount events=$fm, live sandbox_created=$live_sb"
note "premise: $premise"

# verdicts from the timeline
read -r late_running late_cid final_nosb final_live < <(python3 -I - "$O/timeline.jsonl" "$NOSB_K3S_CID" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
k3s = sys.argv[2]
late = [r for r in rows if r["t"] >= 120]
lr = sum(1 for r in late if "running" in (r["nosb"].get("state") or {}))
lc = sum(1 for r in late if r["nosb"].get("containerID") == k3s)
fn = rows[-1]["nosb"] if rows else {}
fl = rows[-1]["live"] if rows else {}
print(lr, lc, json.dumps(fn, separators=(",", ":")), json.dumps(fl, separators=(",", ":")))
PY
) || true
EMPTY='{}'
fn_key=$(jget "${final_nosb:-$EMPTY}" statekey); fn_cid=$(jget "${final_nosb:-$EMPTY}" containerID)
if [ "$sb_line" != 0 ] || [ -n "$sb_dir" ]; then
  case_line f330_no_sandbox_not_running FAIL "premise not met (f330-nosb got a sandbox): $premise"
  case_line f330_no_sandbox_upstream_shape FAIL "premise not met: $premise"
else
  if [ "${late_running:-1}" = 0 ] && [ "${late_cid:-1}" = 0 ] && [[ ",$fn_key," != *",running,"* ]] && [ "$fn_cid" != "$NOSB_K3S_CID" ]; then
    case_line f330_no_sandbox_not_running PASS "no sandbox ($premise); final state [$fn_key] containerID '${fn_cid}' (K3s $NOSB_K3S_CID); 0 running samples after 120 s"
  else case_line f330_no_sandbox_not_running FAIL "no sandbox ($premise); samples after 120 s with state.running=${late_running:-?} with the K3s containerID=${late_cid:-?}; final $final_nosb (timeline.jsonl)"; fi
  lr=$(jget "${final_nosb:-$EMPTY}" lastreason); lx=$(jget "${final_nosb:-$EMPTY}" lastexit)
  rc_=$(jget "${final_nosb:-$EMPTY}" restartCount); ph=$(jget "${final_nosb:-$EMPTY}" phase)
  want_rc=$(( ${NOSB_K3S_RC:-0} + 1 ))
  if [ "$fn_key" = waiting ] && [ "$lr" = ContainerStatusUnknown ] && [ "$lx" = 137 ] && [ "$rc_" = "$want_rc" ] && [ "$ph" = Running ]; then
    case_line f330_no_sandbox_upstream_shape PASS "final f330-nosb: state.waiting, lastState.terminated reason=$lr exitCode=$lx, restartCount ${NOSB_K3S_RC:-0} -> $rc_, phase $ph (upstream kubelet shape)"
  else case_line f330_no_sandbox_upstream_shape FAIL "final f330-nosb: state [$fn_key], lastState.terminated reason='$lr' exitCode='$lx', restartCount '$rc_' (want $want_rc), phase '$ph' (upstream: waiting + lastState ContainerStatusUnknown 137, +1, Running): $final_nosb"; fi
fi
nv_sb=$(grep -c "sandbox_created pod=$NEVER_UID" "$O/rk-at-verdict.log" || true)
read -r nv_new nv_maxrc nv_final < <(python3 -I - "$O/timeline.jsonl" "$NEVER_K3S_CID" <<'PY2'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
k3s = sys.argv[2]
nv = [r.get("never") or {} for r in rows]
new = sum(1 for x in nv if "running" in (x.get("state") or {}) and x.get("containerID") not in ("", k3s, None))
mx = max([x.get("restartCount") or 0 for x in nv] or [0])
print(new, mx, json.dumps(nv[-1] if nv else {}, separators=(",", ":")))
PY2
) || true
nv_ph=$(jget "${nv_final:-$EMPTY}" phase)
nv_why="final f330-never phase '$nv_ph'; sandbox_created=$nv_sb; samples running under a new containerID=${nv_new:-?}; max restartCount ${nv_maxrc:-?} (K3s ${NEVER_K3S_RC:-0}; info only: upstream may count the ContainerStatusUnknown transition); final $nv_final"
if [ "$nv_ph" = Failed ] && [ "$nv_sb" = 0 ] && [ "${nv_new:-1}" = 0 ]; then
  case_line f330_never_pod_failed_not_restarted PASS "$nv_why"
else case_line f330_never_pod_failed_not_restarted FAIL "$nv_why (want Failed, never started again)"; fi
fl_key=$(jget "${final_live:-$EMPTY}" statekey); fl_cid=$(jget "${final_live:-$EMPTY}" containerID); fl_rdy=$(jget "${final_live:-$EMPTY}" ready)
if [ "$fl_key" = running ] && [ -n "$fl_cid" ] && [ "$fl_cid" != "$LIVE_K3S_CID" ] && [ "$fl_rdy" = True ] && [ "$live_sb" -ge 1 ]; then
  case_line f330_live_pod_stays_running PASS "f330-live running with RustKube containerID $fl_cid (K3s was $LIVE_K3S_CID), Ready=True, sandbox_created=$live_sb"
else case_line f330_live_pod_stays_running FAIL "final f330-live: $final_live (K3s containerID $LIVE_K3S_CID, sandbox_created=$live_sb)"; fi

# ---- held r2 cases (a), (c), (d)
pod_stats() { # <timeline-field> <k3s-cid> <uid> -> "<late running> <new-cid running> <csu seen> <final json>"
  python3 -I - "$O/timeline.jsonl" "$1" "$2" <<'PY2'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
f, k3s = sys.argv[2], sys.argv[3]
xs = [(r["t"], r.get(f) or {}) for r in rows]
late = sum(1 for t, x in xs if t >= 120 and "running" in (x.get("state") or {}))
new = sum(1 for _, x in xs if "running" in (x.get("state") or {}) and x.get("containerID") not in ("", None, k3s))
fin = xs[-1][1] if xs else {}
csu = any(((fin.get(k) or {}).get("terminated") or {}).get("reason") == "ContainerStatusUnknown"
          and ((fin.get(k) or {}).get("terminated") or {}).get("exitCode") == 137 for k in ("state", "lastState"))
print(late, new, "yes" if csu else "no", json.dumps(fin, separators=(",", ":")))
PY2
}
read -r ta_late ta_new ta_csu ta_fin < <(pod_stats tok "$TOK_K3S_CID") || true
ta_sb=$(grep -c "sandbox_created pod=$TOK_UID" "$O/rk-at-verdict.log" || true)
kc "$RK_KC" get events -n "$NS" --field-selector involvedObject.name=f330-tok -o custom-columns=R:.reason,M:.message >"$O/tok-events.txt" 2>&1 || true
ta_ph=$(jget "${ta_fin:-$EMPTY}" phase)
ta_why="f330-tok (Never, SA deleted): final phase '$ta_ph', ContainerStatusUnknown/137 in state or lastState: ${ta_csu:-?}, running after 120 s: ${ta_late:-?}, running under a new containerID: ${ta_new:-?}, sandbox_created=$ta_sb; events: $(grep -v '^R ' "$O/tok-events.txt" | sort | uniq -c | sort -rn | head -n 3 | tr -s ' ' | tr '\n' ';' | cut -c1-240); final $ta_fin"
if [ "$ta_ph" = Failed ] && [ "${ta_csu:-no}" = yes ] && [ "${ta_late:-1}" = 0 ] && [ "${ta_new:-1}" = 0 ]; then case_line f330_r2a_token_volume_failing_status_corrected PASS "$ta_why"
else case_line f330_r2a_token_volume_failing_status_corrected FAIL "$ta_why (want Failed + ContainerStatusUnknown/137, never running)"; fi

log "[4c] f330-nvm: restore its hostPath file (mount recovery); 90 s"
nvm0=$(sample "$RK_KC" f330-nvm); echo f330 >"$MD/marker-nvm"
nc_new=0; nc_notfailed=0; : >"$O/nvm-recovery.jsonl"
for _ in $(seq 1 30); do sleep 3; s=$(sample "$RK_KC" f330-nvm); echo "$s" >>"$O/nvm-recovery.jsonl"
  case "$s" in *'"error"'*) continue ;; esac
  [ "$(jget "$s" statekey)" = running ] && [ "$(jget "$s" containerID)" != "$NVM_K3S_CID" ] && nc_new=$((nc_new + 1))
  [ "$(jget "$s" phase)" = Failed ] || nc_notfailed=$((nc_notfailed + 1)); done
journalctl -u rustkube.service --no-pager >"$O/rk-after-nvm.log" 2>/dev/null || true
nc_sb=$(grep -c "sandbox_created pod=$NVM_UID" "$O/rk-after-nvm.log" || true)
nc_why="f330-nvm before restore: $nvm0; after the file came back: samples running a new container=$nc_new, samples not Failed=$nc_notfailed, sandbox_created=$nc_sb; final $(tail -n 1 "$O/nvm-recovery.jsonl")"
if [ "$(jget "$nvm0" phase)" = Failed ] && [ "$nc_new" = 0 ] && [ "$nc_notfailed" = 0 ] && [ "$nc_sb" = 0 ]; then case_line f330_r2c_never_mount_recovery_not_started PASS "$nc_why"
else case_line f330_r2c_never_mount_recovery_not_started FAIL "$nc_why (want Failed before and after, never started)"; fi

log "[4d] rustkube-rt SIGSTOP 45 s (listing fails), then SIGCONT; f330-nosb sampled every 3 s for 90 s"
d0=$(sample "$RK_KC" f330-nosb); d_lr=$(jget "$d0" lastreason); d_rc=$(jget "$d0" restartCount)
rtpid=$(rtpid || true)
if [ "$d_lr" != ContainerStatusUnknown ]; then
  case_line f330_r2d_listing_failure_keeps_status FAIL "premise: f330-nosb not corrected before the listing failure (lastState reason '$d_lr'): $d0"
elif [ -z "$rtpid" ]; then
  echo "CASE f330_r2d_listing_failure_keeps_status INFO NOT_COVERED no rustkube-rt process found to stop" | tee -a "$O/cases.txt"
else
  kill -STOP "$rtpid"; RT_STOPPED=$rtpid; d_bad=0; d_seen=0; : >"$O/listing-failure.jsonl"
  for i in $(seq 1 30); do
    [ "$i" = 16 ] && { kill -CONT "$rtpid"; RT_STOPPED=; }
    sleep 3; s=$(sample "$RK_KC" f330-nosb); echo "$i $s" >>"$O/listing-failure.jsonl"
    case "$s" in *'"error"'*) continue ;; esac
    d_seen=$((d_seen + 1))
    { [ "$(jget "$s" lastreason)" = ContainerStatusUnknown ] && [ "$(jget "$s" restartCount)" = "$d_rc" ] && [ "$(jget "$s" statekey)" != running ]; } || d_bad=$((d_bad + 1))
  done
  [ -n "$RT_STOPPED" ] && { kill -CONT "$rtpid"; RT_STOPPED=; }
  d_why="rustkube-rt pid $rtpid stopped 45 s then resumed; $d_bad of $d_seen readable samples lost lastState ContainerStatusUnknown / restartCount $d_rc or showed running (listing-failure.jsonl); before $d0"
  if [ "$d_seen" -ge 10 ] && [ "$d_bad" = 0 ]; then case_line f330_r2d_listing_failure_keeps_status PASS "$d_why"; else case_line f330_r2d_listing_failure_keeps_status FAIL "$d_why"; fi
fi

log "[5] systemctl restart rustkube.service; f330-live polled every second for 120 s"
s0=$(sample "$RK_KC" f330-live); c0=$(jget "$s0" containerID); r0=$(jget "$s0" restartCount)
: >"$O/restart-timeline.jsonl"; t0=$(date -u +%s)
systemctl restart rustkube.service >>"$O/f330.log" 2>&1 || note "systemctl restart returned non-zero"
bad=0; seen=0
for _ in $(seq 1 120); do
  s=$(sample "$RK_KC" f330-live); printf '{"t": %s, "live": %s}\n' "$(( $(date -u +%s) - t0 ))" "$s" >>"$O/restart-timeline.jsonl"
  case "$s" in *'"error"'*) ;; *)
    seen=$((seen + 1)); sk=$(jget "$s" statekey)
    if [ "$sk" != running ] || [ "$(jget "$s" containerID)" != "$c0" ] || [[ "$s" == *ContainerStatusUnknown* ]]; then bad=$((bad + 1)); fi ;; esac
  sleep 1
done
wait_api "$RK_KC" "RustKube (after restart)" unit:rustkube.service || true; wait_node "$RK_KC" || true; sleep 20
s1=$(sample "$RK_KC" f330-live); c1=$(jget "$s1" containerID); r1=$(jget "$s1" restartCount); k1=$(jget "$s1" statekey)
if [ "$bad" = 0 ] && [ "$seen" -ge 30 ] && [ "$k1" = running ] && [ -n "$c0" ] && [ "$c1" = "$c0" ] && [ "$r1" = "$r0" ]; then
  case_line f330_live_pod_survives_restart PASS "containerID $c0 kept, restartCount $r0 -> $r1, $seen readable samples during the restart window, none terminated/waiting/Unknown"
else case_line f330_live_pod_survives_restart FAIL "before $s0 after $s1; $bad/$seen readable samples not running with the same containerID (restart-timeline.jsonl)"; fi
log "[6] held r2 (b): f330-ini (Never, init + app) on RustKube; rustkube-rt SIGKILL once the app runs"
kc "$RK_KC" apply -f - >/dev/null 2>"$O/ini-apply.err" <<EOF || note "f330-ini apply failed: $(tail -c 200 "$O/ini-apply.err")"
apiVersion: v1
kind: Pod
metadata: {name: f330-ini, namespace: $NS}
spec:
  nodeName: $NODE
  restartPolicy: Never
  terminationGracePeriodSeconds: 2
  initContainers: [{name: init, image: "$BUSY", command: ["sh", "-c", "true"]}]
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"]}]
EOF
for _ in $(seq 1 180); do [ "$(jget "$(sample "$RK_KC" f330-ini)" statekey)" = running ] && break; sleep 1; done
b0=$(sample "$RK_KC" f330-ini); b_cid=$(jget "$b0" containerID); INI_UID=$(kc "$RK_KC" get pod -n "$NS" f330-ini -o jsonpath='{.metadata.uid}' 2>/dev/null || true)
ctlps() { "$B/rustkube" ctl ps --runtime-socket /run/rk-f330-rt/rt.sock -a --pod "$INI_UID" -o json 2>&1 || true; }
initrec() { python3 -I -c 'import json, sys
try: d = json.loads(sys.argv[1])
except ValueError: print("?"); sys.exit()
print(sum(1 for c in d.get("containers", []) if c.get("name") == "init"))' "$1"; }
ps0=$(ctlps); echo "$ps0" >"$O/ini-ps-before.json"; n0=$(initrec "$ps0")
rt0=$(rtpid || true)
if [ "$(jget "$b0" statekey)" != running ] || [ -z "$rt0" ]; then
  echo "CASE f330_r2b_never_init_record_gone_app_kept INFO NOT_COVERED setup: app not running ($b0) or no rustkube-rt pid" | tee -a "$O/cases.txt"
else
  kill -KILL "$rt0"; rt1=
  for _ in $(seq 1 60); do sleep 1; rt1=$(rtpid || true); [ -n "$rt1" ] && [ "$rt1" != "$rt0" ] && break; done
  sleep 5; ps1=$(ctlps); echo "$ps1" >"$O/ini-ps-after.json"; n1=$(initrec "$ps1")
  b_bad=0; b_seen=0; : >"$O/ini-timeline.jsonl"
  for _ in $(seq 1 30); do sleep 3; s=$(sample "$RK_KC" f330-ini); echo "$s" >>"$O/ini-timeline.jsonl"
    case "$s" in *'"error"'*) continue ;; esac
    b_seen=$((b_seen + 1))
    { [ "$(jget "$s" statekey)" = running ] && [ "$(jget "$s" containerID)" = "$b_cid" ] && [ "$(jget "$s" restartCount)" = 0 ] && [ "$(jget "$s" phase)" = Running ]; } || b_bad=$((b_bad + 1))
  done
  b_why="rt $rt0 SIGKILLed, respawned as ${rt1:-none}; init records before/after: $n0/$n1; app $b_cid: $b_bad of $b_seen samples not running with the same containerID / restartCount 0 / phase Running (ini-timeline.jsonl)"
  if [ "$n1" != 0 ]; then echo "CASE f330_r2b_never_init_record_gone_app_kept INFO NOT_COVERED premise not met (the init record survived the rt respawn); app: $b_why" | tee -a "$O/cases.txt"
  elif [ "$b_seen" -ge 10 ] && [ "$b_bad" = 0 ]; then case_line f330_r2b_never_init_record_gone_app_kept PASS "$b_why"
  else case_line f330_r2b_never_init_record_gone_app_kept FAIL "$b_why"; fi
fi
log "done: $(grep -c ' PASS' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL' "$O/cases.txt" || true) FAIL"
exit 0
