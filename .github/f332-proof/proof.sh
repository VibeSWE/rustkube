#!/usr/bin/env bash
# f332-proof: F-332 on a RELEASE rustkube binary (single node, fake runtime) with real kubectl v1.37.3: huge user-controlled
# seconds must never kill the server (rc16: a Pod DELETE with gracePeriodSeconds=int64 max panicked in tokio
# "overflow when adding duration to instant", adm-proof run 49253939669).   proof.sh <bin-dir> neg|pos|kind <out-dir> [rc16-bin-dir]
# Every case: apply the huge value, wait, the server must still be alive (process + /readyz). A death is recorded with the
# panic line, then the server is restarted on the same data dir (if it crash-loops, the case's objects are removed
# offline with `store delete-key` and the restart retried) so the remaining cases still run. SIDE=kind runs the same
# steps on upstream v1.37.3 (single-node kind) as the oracle for the object states (reported only).
#   f332_a_pod_delete_grace_max             running pod, DELETE gracePeriodSeconds=int64 max; state at +10 s / +40 s
#   f332_b_pod_tgps_max_delete              pod spec.terminationGracePeriodSeconds=int64 max, plain DELETE
#   f332_b_pod_tgps_max_restart             ... then a server restart with that pod still terminating
#   f332_c_active_deadline_max              pod spec.activeDeadlineSeconds=int64 max
#   f332_c_probe_int32_max                  liveness/readiness/startup probes with periodSeconds/initialDelaySeconds/
#                                           timeoutSeconds=int32 max and a probe terminationGracePeriodSeconds=int64 max
#   f332_c_toleration_seconds_max           NoExecute taint on the node + a pod tolerating it for int64 max seconds
#   f332_c_job_deadlines_max                Job activeDeadlineSeconds=int64 max + ttlSecondsAfterFinished=int32 max
#   f332_c_cronjob_starting_deadline_max    CronJob startingDeadlineSeconds=int64 max
#   f332_c_deployment_deadlines_max         Deployment progressDeadlineSeconds + minReadySeconds=int32 max
#   f332_c_delete_grace_max_configmap / _namespace / _deployment   DeleteOptions gracePeriodSeconds=int64 max
#   f332_c_webhook_timeout_huge             ValidatingWebhookConfiguration timeoutSeconds=int32 max (API: 422 expected)
#   f332_c_lease_duration_max               Lease spec.leaseDurationSeconds=int32 max
# r3 (coordinator 2026-12-14): after (a) and (b) the DELETE must have taken effect
#   f332_a_delete_marked_dts_readable / f332_b_delete_marked_dts_readable   DELETE accepted, and the pod is either gone or
#                                           carries a deletionTimestamp that parses as RFC 3339 (counted)
#   f332_{a,b}_running_pod_fields_info      deletion fields of the RUNNING pods (kubelet/runtime dependent): INFO
# r4 (coordinator 2026-12-14, audit2 on r3: the year-9999 clamp goes, the API pair must EQUAL upstream). Pods f332-af /
#   f332-bf are bound to a Node OBJECT f332-ghost with no kubelet (so no kubelet/runtime acts on them; the node exists, so
#   pod GC leaves them alone) and carry a finalizer (so the object stays readable through a force delete). Each side writes
#   fields.jsonl: per step, deletionTimestamp relative to the first DELETE's client time, deletionGracePeriodSeconds, gone.
#   The verdict job COUNTS f332_a_api_fields / f332_b_api_fields: every step equals the kind oracle (dgps exact, gone exact,
#   relative deletionTimestamp within 2 s).
#     a: s1 DELETE gracePeriodSeconds=int64 max; s2 DELETE grace 5; s3 5 s later DELETE grace 1; s4 DELETE grace 0
#     b: (spec.terminationGracePeriodSeconds=int64 max) s1 plain DELETE; s2 after the server restart; s3 DELETE grace 0
#   f332_r5_cronjob_suspended_months_resumed_creates_job (r5, counted): suspended "* * * 1-4 *" CronJob, lastScheduleTime
#                                           2025-04-30T23:58Z via /status, resumed -> a Job for 2026-04-30T23:59Z, no InvalidSchedule
#   f332_r5_poststart_hook_huge_grace_info  (r5, INFO) grace 1e10 + 5 s postStart exec hook (real only on kind)
#   f332_c_cronjob_last_schedule_far_past   CronJob '@every 1s' (Forbid) whose status.lastScheduleTime is set to
#                                           1970-01-01T00:00:01Z via /status: the server stays up and a control CronJob
#                                           '@every 10s' keeps firing (its lastScheduleTime advances >= 2 times in 45 s)
# r6/r7 (coordinator 2026-12-14; tags in TAG below, [parity] otherwise)
#   f332_fr_api_fields [F-332-R5-1] (verdict, vs kind): a FRESH ghost-node pod deleted with grace 300e9 (Go wraps it to
#     +4852094820.647 s) in the second it was created, re-DELETEd with grace 5 at once (step s2: the whole seconds between
#     its stored deadline and s1's must EQUAL kind's), then grace 3 after 10 s, 0, finalizer removed
#   f332_mn_api_fields [F-332-R5-1]: grace 2^54 (Go wraps it to the Duration minimum), DELETE 5 after 10 s, 0, finalizer off
#   f332_r6_lordhowe_walk_* [F-332-R5-2]: suspended '15 0,8 * * *' CronJobs in Australia/Lord_Howe with lastScheduleTime
#     04:00 local before one / three of the zone's half-hour offset changes, resumed now: exactly one Job, named for the
#     most recent 00:15/08:15 local slot (zoneinfo reference at the Job's creation; with t1 = 08:15 and t2 = 00:15 the
#     upstream walk lands on that slot whatever the time of day). Counted only when kind agrees with the reference.
#   f332_r6_lordhowe_clock_at_offset_change_info: NOT_COVERED (no faked clock for the server or kind's controller-manager)
#   f332_r6_rc16_* / f332_r7_rc16_* (neg/pos only): the rc16 release bytes write ghost-node pods with finalizers and pending
#     deletions on a fresh data dir (grace 1e9: no wrap, control; 1e10: four-digit legacy deadline, Go would wrap it;
#     300e9: five-digit year; int64 max: saturated, rc16 may die), stop; the side binary starts on that dir. Each pod: GET,
#     LIST and WATCH serve the same Go-decodable four-digit RFC 3339 deadline, grace kept, the deadline equal to Go's record
#     for the same start (start = rc16 deadline - grace, +-1 s; creationTimestamp for the saturated one, +-3 s), then
#     DELETE 5 (reported), DELETE 0 and finalizer removal -> gone.
set -Eeuo pipefail
B=$1; SIDE=$2; O=$3; B16=${4:-}
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/states.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
declare -A TAG=([f332_r6_lordhowe_walk_one_change]="[F-332-R5-2]" [f332_r6_lordhowe_walk_three_changes]="[F-332-R5-2]"
  [f332_r6_rc16_five_digit_year_replay]="[F-332-R5-3]" [f332_r6_rc16_saturated_replay]="[F-332-R5-3]"
  [f332_r7_rc16_four_digit_wrapping_replay]="[F-332-R6-TBD]")
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkf332; KC=$R/admin.kubeconfig; NS=f332; RK_PID=; LOGOFF=1
I64MAX=9223372036854775807; I32MAX=2147483647
PAUSE=registry.k8s.io/pause:3.10
BUSYR5="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
cleanup() { rc=$?; [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkf332 >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" | tee -a "$O/proof.log" >&2' ERR
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
rm -rf "$R"; mkdir -p "$R"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl

start_rk() { # -> 0 when /readyz is ok within 120 s (RKBIN / RKDATA override the side's bytes / data dir)
  local bin=${RKBIN:-$B} data=${RKDATA:-$R/data}
  LOGOFF=$(( $(wc -l <"$O/rk.log" 2>/dev/null || echo 0) + 1 ))
  "$bin/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6443 \
    --advertise-host 127.0.0.1 --node-name rkf332-node --data-dir "$data" --kubeconfig "$KC" >>"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 120); do kill -0 "$RK_PID" 2>/dev/null || return 1; [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && return 0; sleep 1; done
  return 1; }
stop_rk() { [ -n "$RK_PID" ] || return 0; kill "$RK_PID" 2>/dev/null || true; for _ in $(seq 1 30); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done
  kill -9 "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=; }
alive() { if [ "$SIDE" = kind ]; then k get --raw=/readyz >/dev/null 2>&1; else [ -n "$RK_PID" ] && kill -0 "$RK_PID" 2>/dev/null && k get --raw=/readyz >/dev/null 2>&1; fi; }
panic_line() { [ "$SIDE" = kind ] && { echo "-"; return; }; tail -n +"$LOGOFF" "$O/rk.log" 2>/dev/null | grep -m2 -E 'panicked|overflow' | tr '\n' ' ' | cut -c1-260; }
# store keys of every object a case creates (offline removal if the server crash-loops); a file, because mk runs at
# the end of a pipeline (a subshell) and an array append there would be lost
KEYF=$R/case-keys.txt; : >"$KEYF"
recover() { # restart after a death; crash loop -> delete this run's objects offline, then retry once
  [ "$SIDE" = kind ] && return 0
  stop_rk; if start_rk; then log "recovered: restart ok"; return 0; fi
  log "restart failed ($(panic_line)); removing $(wc -l <"$KEYF") case objects offline"; stop_rk
  local key; while read -r key; do [ -n "$key" ] || continue
    echo "== $key" >>"$O/offline.log"
    "$B/rustkube-server-single" store delete-key --data-dir "$R/data" "$key" >>"$O/offline.log" 2>&1 \
      || "$B/rustkube-server-single" store delete-key --data-dir "$R/data" --allow-volatile-wal "$key" >>"$O/offline.log" 2>&1 || true
  done <"$KEYF"
  start_rk || die "server does not come back even after removing the case objects: $(panic_line)"; }
surv() { # id what wait-seconds [state-fn] -> PASS if the server is alive after the wait
  sleep "$3"
  if alive; then local st=""; [ -n "${4:-}" ] && st=$("$4" 2>&1 | tr '\n' ' ' | cut -c1-300); case_line "$1" PASS "server alive ${3} s after: $2${st:+; state: $st}"; return 0; fi
  case_line "$1" FAIL "server died after: $2: $(panic_line)"; recover; return 0; }
# dmark id delete-out-file label: the DELETE took effect (pod gone, or a readable RFC 3339 deletionTimestamp)
dmark() { local j gone=no; j=$(k -n "$NS" get pod "$PNAME" -o json 2>"$R/dget.err") || { grep -q NotFound "$R/dget.err" && gone=yes; j='{}'; }
  local dts; dts=$(python3 -I -c 'import json, sys, datetime
m = json.loads(sys.argv[1]).get("metadata", {}); d = m.get("deletionTimestamp")
try: datetime.datetime.strptime(d, "%Y-%m-%dT%H:%M:%SZ"); print("readable:" + d)
except (TypeError, ValueError): print("unreadable:" + repr(d))' "$j" 2>/dev/null || echo "unreadable:?")
  local why; why="DELETE client output: $(head -c 120 "$2" | tr '\n' ' '); pod gone: $gone; deletionTimestamp $dts"
  if [ "$gone" = yes ] || [[ "$dts" == readable:* ]]; then case_line "$1" PASS "$why"; else case_line "$1" FAIL "$why"; fi
  echo "$SIDE $3: gone=$gone $(pstate | tr '\n' ' ')" >>"$O/api-fields-$1.txt"; }
dinfo() { echo "CASE $1 INFO $(tr '\n' ';' <"$O/api-fields-$2.txt" 2>/dev/null) (running pod: kubelet/runtime dependent; the counted comparison is f332_*_api_fields)" | tee -a "$O/cases.txt"; }
pstate() { k -n "$NS" get pod "$PNAME" -o 'jsonpath=phase={.status.phase} dgps={.metadata.deletionGracePeriodSeconds} dts={.metadata.deletionTimestamp} reason={.status.reason}' 2>&1 || true; }
# r4 fields: fobs case step t0 -> one fields.jsonl line (deletionTimestamp relative to t0, the first DELETE's client time)
fobs() { local j gone=no; j=$(k -n "$NS" get pod "f332-${1}f" -o json 2>"$R/fget.err") || { grep -q NotFound "$R/fget.err" && gone=yes; j='{}'; }
  python3 -I -c 'import json, sys, calendar, time
c, s, t0, gone, j = sys.argv[1:6]
m = json.loads(j).get("metadata", {}); d = m.get("deletionTimestamp"); rel = ab = None
try: ab = calendar.timegm(time.strptime(d, "%Y-%m-%dT%H:%M:%SZ")); rel = ab - float(t0)
except (TypeError, ValueError, OverflowError): pass
print(json.dumps({"case": c, "step": s, "gone": gone == "yes", "dgps": m.get("deletionGracePeriodSeconds"), "rel": rel, "abs": ab, "dts": d,
                  "finalizers": m.get("finalizers")}, sort_keys=True))' "$1" "$2" "$3" "$gone" "$j" >>"$O/fields.jsonl" 2>>"$O/fields.err" || echo "{\"case\": \"$1\", \"step\": \"$2\", \"error\": 1}" >>"$O/fields.jsonl"; }
fdel() { # case grace|plain
  if [ "$2" = plain ]; then k -n "$NS" delete pod "f332-${1}f" --wait=false >>"$O/fields-ops.out" 2>&1 || true
  else printf '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":%s}' "$2" >"$R/fdel.json"
    k delete --raw "/api/v1/namespaces/$NS/pods/f332-${1}f" -f "$R/fdel.json" >>"$O/fields-ops.out" 2>&1 || true; fi; }
fpod() { # case tgps
  cat <<EOF | k apply -f - >>"$O/fields-ops.out" 2>&1 || log "fields pod f332-${1}f refused: $(tail -n 2 "$O/fields-ops.out" | tr '\n' ' ')"
apiVersion: v1
kind: Pod
metadata: {name: f332-${1}f, namespace: $NS, finalizers: [example.com/f332-keep]}
spec:
  nodeName: f332-ghost
  terminationGracePeriodSeconds: $2
  containers: [{name: c, image: $PAUSE}]
EOF
  echo "/registry/pods/$NS/f332-${1}f" >>"$KEYF"; }
funfin() { k -n "$NS" patch pod "f332-${1}f" --type=json -p '[{"op":"remove","path":"/metadata/finalizers"}]' >>"$O/fields-ops.out" 2>&1 || true; }
note_state() { echo "$SIDE $1: $("$2" 2>&1 | tr '\n' ' ')" >>"$O/states.txt"; }
waitrun() { for _ in $(seq 1 60); do [ "$(k -n "$NS" get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ] && return 0; sleep 1; done; return 1; }
pod() { # name extra-spec-yaml (indented 2)
  cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 30
  containers: [{name: c, image: $PAUSE}]
$2
EOF
}
mk() { echo "$1" >>"$KEYF"; k apply -f - >>"$O/ops.out" 2>&1 || log "apply refused/failed for $1: $(tail -n 2 "$O/ops.out" | tr '\n' ' ')"; }

if [ "$SIDE" = kind ]; then
  log "[0] kind oracle: upstream $KV"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-f332/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkf332 --image "rk-f332/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
  NODE=rkf332-control-plane
else
  log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"
  start_rk || die "server never ready: $(panic_line)"
  NODE=rkf332-node
fi
k create namespace "$NS" >/dev/null
k apply -f - >>"$O/fields-ops.out" 2>&1 <<EOF || log "ghost node refused: $(tail -n 2 "$O/fields-ops.out" | tr '\n' ' ')"
apiVersion: v1
kind: Node
metadata: {name: f332-ghost, labels: {f332: ghost}}
EOF
: >"$O/fields.jsonl"
for _ in $(seq 1 60); do k -n "$NS" get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done

log "[a] Pod DELETE gracePeriodSeconds=int64 max"
PNAME=f332-a; pod "$PNAME" "" | mk "/registry/pods/$NS/$PNAME"; waitrun "$PNAME" || log "f332-a not Running: $(pstate)"
printf '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":%s}' "$I64MAX" >"$R/del.json"
k delete --raw "/api/v1/namespaces/$NS/pods/$PNAME" -f "$R/del.json" >"$O/a-delete.out" 2>&1 || true
surv f332_a_pod_delete_grace_max "DELETE pod gracePeriodSeconds=$I64MAX (client: $(head -c 120 "$O/a-delete.out" | tr '\n' ' '))" 10 pstate
if alive; then dmark f332_a_delete_marked_dts_readable "$O/a-delete.out" "+10s"; fi
sleep 30; alive && note_state "a +40s" pstate
if alive; then g=no; k -n "$NS" get pod "$PNAME" >/dev/null 2>"$R/dget.err" || { grep -q NotFound "$R/dget.err" && g=yes; true; }; echo "$SIDE +40s: gone=$g $(pstate | tr '\n' ' ')" >>"$O/api-fields-f332_a_delete_marked_dts_readable.txt"; fi
dinfo f332_a_running_pod_fields_info f332_a_delete_marked_dts_readable
log "[a-fields] f332-af on the ghost node: DELETE int64 max, 5, (5 s) 1, 0"
fpod a 30; sleep 2
if alive; then T0=$(date -u +%s.%N); fdel a "$I64MAX"; sleep 1; fobs a s1_grace_max "$T0"
  fdel a 5; sleep 1; fobs a s2_grace_5 "$T0"
  sleep 5; fdel a 1; sleep 1; fobs a s3_grace_1_after_5s "$T0"
  fdel a 0; sleep 1; fobs a s4_grace_0 "$T0"
  funfin a; sleep 2; fobs a s5_finalizer_removed "$T0"
else recover; fi
k -n "$NS" delete pod "$PNAME" --grace-period=0 --force >/dev/null 2>&1 || true
log "[fr-fields] f332-frf: created and DELETEd grace 300e9 in the same second, re-DELETE 5 at once (exact), 3 after 10 s, 0"
fpod fr 30
if alive; then T0=$(date -u +%s.%N); fdel fr 300000000000; fobs fr s1_grace_300e9_fresh "$T0"
  fdel fr 5; fobs fr s2_grace_5_imm_exact "$T0"
  sleep 10; fdel fr 3; sleep 1; fobs fr s3_grace_3_after_10s "$T0"
  fdel fr 0; sleep 1; fobs fr s4_grace_0 "$T0"
  funfin fr; sleep 2; fobs fr s5_finalizer_removed "$T0"
else recover; fi
log "[mn-fields] f332-mnf: DELETE grace 2^54 (Go: Duration minimum), 5 after 10 s, 0"
fpod mn 30
if alive; then T0=$(date -u +%s.%N); fdel mn 18014398509481984; fobs mn s1_grace_2p54 "$T0"
  sleep 10; fdel mn 5; sleep 1; fobs mn s2_grace_5_after_10s "$T0"
  fdel mn 0; sleep 1; fobs mn s3_grace_0 "$T0"
  funfin mn; sleep 2; fobs mn s4_finalizer_removed "$T0"
else recover; fi

log "[b] Pod spec.terminationGracePeriodSeconds=int64 max: plain DELETE, then a server restart"
PNAME=f332-b; pod "$PNAME" "" | sed "s/terminationGracePeriodSeconds: 30/terminationGracePeriodSeconds: $I64MAX/" | mk "/registry/pods/$NS/$PNAME"
waitrun "$PNAME" || log "f332-b not Running: $(pstate)"
fpod b "$I64MAX"; sleep 2
k -n "$NS" delete pod "$PNAME" --wait=false >"$O/b-delete.out" 2>&1 || true
TB0=$(date -u +%s.%N); fdel b plain; sleep 1; fobs b s1_plain_delete "$TB0"
surv f332_b_pod_tgps_max_delete "plain DELETE of a pod with terminationGracePeriodSeconds=$I64MAX" 10 pstate
if alive; then dmark f332_b_delete_marked_dts_readable "$O/b-delete.out" "+10s"; fi
if [ "$SIDE" = kind ]; then docker restart rkf332-control-plane >/dev/null 2>&1 || true; for _ in $(seq 1 120); do k get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
else stop_rk; start_rk || true; fi
surv f332_b_pod_tgps_max_restart "server restart with that pod terminating" 20 pstate
note_state "b after restart" pstate
if alive; then echo "$SIDE after restart: $(pstate | tr '\n' ' ')" >>"$O/api-fields-f332_b_delete_marked_dts_readable.txt"; fi
if alive; then fobs b s2_after_restart "$TB0"; fdel b 0; sleep 1; fobs b s3_grace_0 "$TB0"; funfin b; sleep 2; fobs b s4_finalizer_removed "$TB0"; fi
dinfo f332_b_running_pod_fields_info f332_b_delete_marked_dts_readable
k -n "$NS" delete pod "$PNAME" --grace-period=0 --force >/dev/null 2>&1 || true

log "[c] other huge-int fields"
PNAME=f332-ad; pod "$PNAME" "  activeDeadlineSeconds: $I64MAX" | mk "/registry/pods/$NS/$PNAME"
surv f332_c_active_deadline_max "pod activeDeadlineSeconds=$I64MAX" 15 pstate
PNAME=f332-pr
pr="{exec: {command: [/pause]}, initialDelaySeconds: $I32MAX, periodSeconds: $I32MAX, timeoutSeconds: $I32MAX, failureThreshold: 1}"
cat <<EOF | mk "/registry/pods/$NS/$PNAME"
apiVersion: v1
kind: Pod
metadata: {name: $PNAME, namespace: $NS}
spec:
  containers: [{name: c, image: $PAUSE, livenessProbe: {exec: {command: [/nonexistent]}, periodSeconds: $I32MAX, timeoutSeconds: $I32MAX, failureThreshold: 1, terminationGracePeriodSeconds: $I64MAX}, readinessProbe: $pr, startupProbe: {exec: {command: [/pause]}, periodSeconds: $I32MAX, timeoutSeconds: $I32MAX, failureThreshold: $I32MAX}}]
EOF
surv f332_c_probe_int32_max "probes with int32-max period/delay/timeout + probe terminationGracePeriodSeconds=$I64MAX" 20 pstate
k -n "$NS" delete pod f332-pr --grace-period=0 --force >/dev/null 2>&1 || true
PNAME=f332-tol
k taint node "$NODE" f332=x:NoExecute --overwrite >>"$O/ops.out" 2>&1 || true
pod "$PNAME" "  tolerations: [{key: f332, operator: Equal, value: x, effect: NoExecute, tolerationSeconds: $I64MAX}]" | mk "/registry/pods/$NS/$PNAME"
surv f332_c_toleration_seconds_max "NoExecute taint + toleration tolerationSeconds=$I64MAX" 15 pstate
k taint node "$NODE" f332=x:NoExecute- >>"$O/ops.out" 2>&1 || true
k -n "$NS" delete pod f332-tol f332-ad --grace-period=0 --force >/dev/null 2>&1 || true
cat <<EOF | mk "/registry/jobs/$NS/f332-job"
apiVersion: batch/v1
kind: Job
metadata: {name: f332-job, namespace: $NS}
spec: {activeDeadlineSeconds: $I64MAX, ttlSecondsAfterFinished: $I32MAX, backoffLimit: 0, template: {spec: {restartPolicy: Never, containers: [{name: c, image: $PAUSE}]}}}
EOF
jstate() { k -n "$NS" get job f332-job -o 'jsonpath=active={.status.active} succeeded={.status.succeeded} conditions={.status.conditions[*].type}' 2>&1 || true; }
surv f332_c_job_deadlines_max "Job activeDeadlineSeconds=$I64MAX ttlSecondsAfterFinished=$I32MAX" 15 jstate
cat <<EOF | mk "/registry/cronjobs/$NS/f332-cj"
apiVersion: batch/v1
kind: CronJob
metadata: {name: f332-cj, namespace: $NS}
spec: {schedule: "* * * * *", startingDeadlineSeconds: $I64MAX, jobTemplate: {spec: {template: {spec: {restartPolicy: Never, containers: [{name: c, image: $PAUSE}]}}}}}
EOF
surv f332_c_cronjob_starting_deadline_max "CronJob startingDeadlineSeconds=$I64MAX" 15
k -n "$NS" delete cronjob f332-cj >/dev/null 2>&1 || true
log "[c-cron] CronJob '@every 1s' with status.lastScheduleTime 1970-01-01T00:00:01Z; control '@every 10s'"
cat <<EOF | mk "/registry/cronjobs/$NS/f332-cjold"
apiVersion: batch/v1
kind: CronJob
metadata: {name: f332-cjold, namespace: $NS}
spec: {schedule: "@every 1s", concurrencyPolicy: Forbid, jobTemplate: {spec: {template: {spec: {restartPolicy: Never, containers: [{name: c, image: $PAUSE}]}}}}}
EOF
cat <<EOF | mk "/registry/cronjobs/$NS/f332-cjctl"
apiVersion: batch/v1
kind: CronJob
metadata: {name: f332-cjctl, namespace: $NS}
spec: {schedule: "@every 10s", concurrencyPolicy: Allow, jobTemplate: {spec: {activeDeadlineSeconds: 8, template: {spec: {restartPolicy: Never, containers: [{name: c, image: $PAUSE}]}}}}}
EOF
sleep 3
k -n "$NS" patch cronjob f332-cjold --subresource=status --type=merge -p '{"status":{"lastScheduleTime":"1970-01-01T00:00:01Z"}}' >"$O/c-cron-patch.out" 2>&1 || true
cron_lst=$(k -n "$NS" get cronjob f332-cjold -o 'jsonpath={.status.lastScheduleTime}' 2>&1 || true)
seen=""; nchg=0; prev=""
for _ in $(seq 1 45); do sleep 1
  v=$(k -n "$NS" get cronjob f332-cjctl -o 'jsonpath={.status.lastScheduleTime}' 2>/dev/null || true)
  if [ -n "$v" ] && [ "$v" != "$prev" ]; then [ -n "$prev" ] && nchg=$((nchg + 1)); prev=$v; seen="$seen $v"; fi
done
old_after=$(k -n "$NS" get cronjob f332-cjold -o 'jsonpath=lst={.status.lastScheduleTime} active={.status.active[*].name}' 2>&1 | cut -c1-200 || true)
cwhy="patch: $(tr '\n' ' ' <"$O/c-cron-patch.out" | cut -c1-120); cjold lastScheduleTime right after the patch: $cron_lst; control lastScheduleTime values:${seen:- none} ($nchg advances in 45 s); cjold after: $old_after"
if alive && [ "$nchg" -ge 2 ]; then case_line f332_c_cronjob_last_schedule_far_past PASS "server alive; $cwhy"
elif alive; then case_line f332_c_cronjob_last_schedule_far_past FAIL "server alive but the control CronJob did not keep firing; $cwhy"
else case_line f332_c_cronjob_last_schedule_far_past FAIL "server died: $(panic_line); $cwhy"; recover; fi
k -n "$NS" delete cronjob f332-cjold f332-cjctl >/dev/null 2>&1 || true
# r5 (coordinator 2026-12-14, optional cases for the r5 head)
# (3) f332_r5_cronjob_suspended_months_resumed_creates_job (audit shape, coordinator correction): a suspended '* * * 1-4 *'
#     (UTC) CronJob whose status.lastScheduleTime is set (via /status) to 2025-04-30T23:58:00Z, resumed now (Dec 2026): the
#     missed-run walk crosses Jan-Apr 2026 (~173k matching minutes, above r4's 100k cap). Pass = a Job for the MOST RECENT
#     missed run (2026-04-30T23:59:00Z: scheduled-timestamp annotation or lastScheduleTime) and no InvalidSchedule Event.
#     The next requeue is not observable through the API; it is reported from the server log when present (INFO detail).
cat <<EOF | mk "/registry/cronjobs/$NS/f332-cjsusp"
apiVersion: batch/v1
kind: CronJob
metadata: {name: f332-cjsusp, namespace: $NS}
spec: {schedule: "* * * 1-4 *", suspend: true, concurrencyPolicy: Allow, jobTemplate: {spec: {activeDeadlineSeconds: 30, template: {spec: {restartPolicy: Never, containers: [{name: c, image: $PAUSE}]}}}}}
EOF
sleep 3
k -n "$NS" patch cronjob f332-cjsusp --subresource=status --type=merge -p '{"status":{"lastScheduleTime":"2025-04-30T23:58:00Z"}}' >"$O/r5-cron-status.out" 2>&1 || true
k -n "$NS" patch cronjob f332-cjsusp --type=merge -p '{"spec":{"suspend":false}}' >"$O/r5-cron-resume.out" 2>&1 || true
sjobs=""; for _ in $(seq 1 45); do sleep 1
  sjobs=$(k -n "$NS" get jobs -o json 2>/dev/null | python3 -I -c 'import json, sys
print(" ".join(j["metadata"]["name"] + "@" + j["metadata"].get("annotations", {}).get("batch.kubernetes.io/cronjob-scheduled-timestamp", "?")
               for j in json.load(sys.stdin)["items"] if any(o.get("name") == "f332-cjsusp" for o in j["metadata"].get("ownerReferences", []))))' 2>/dev/null || true)
  [ -n "$sjobs" ] && break; done
slst=$(k -n "$NS" get cronjob f332-cjsusp -o 'jsonpath={.status.lastScheduleTime}' 2>/dev/null || true)
sev=$(k -n "$NS" get events --field-selector involvedObject.name=f332-cjsusp -o 'jsonpath={range .items[*]}{.reason}:{.message}{"\n"}{end}' 2>/dev/null | cut -c1-160 | sort -u | tr '\n' ' ' || true)
swhy="status patch: $(tr '\n' ' ' <"$O/r5-cron-status.out" | cut -c1-80); jobs: ${sjobs:-none}; lastScheduleTime after: ${slst:-none}; events: ${sev:-none}"
[ "$SIDE" != kind ] && swhy+="; server log: $(tail -n +"$LOGOFF" "$O/rk.log" 2>/dev/null | grep -iE 'cronjob.*f332-cjsusp|f332-cjsusp.*(requeue|next|missed)' | tail -2 | tr '\n' ' ' | cut -c1-240)"
if ! alive; then case_line f332_r5_cronjob_suspended_months_resumed_creates_job FAIL "server died: $(panic_line); $swhy"; recover
elif [ -n "$sjobs" ] && [[ "$sev" != *InvalidSchedule* ]] && { [[ "$sjobs" == *2026-04-30T23:59:00Z* ]] || [ "$slst" = 2026-04-30T23:59:00Z ]; }; then case_line f332_r5_cronjob_suspended_months_resumed_creates_job PASS "$swhy"
else case_line f332_r5_cronjob_suspended_months_resumed_creates_job FAIL "want a Job for 2026-04-30T23:59:00Z and no InvalidSchedule within 45 s; $swhy"; fi
k -n "$NS" delete cronjob f332-cjsusp --cascade=foreground --wait=false >/dev/null 2>&1 || true
# r6 (F-332-R5-2): Australia/Lord_Howe '15 0,8 * * *' resumed after months; lastScheduleTime 04:00 local (+10:30) so the
# upstream walk's t1 = 08:15, t2 = 00:15 (16 h) and it lands on the most recent slot at any time of day
log "[r6-cron] Lord_Howe '15 0,8 * * *' CronJobs resumed with lastScheduleTime before one / three offset changes"
for lh in "f332-lh1 2026-09-19T17:30:00Z" "f332-lh3 2025-09-20T17:30:00Z"; do set -- $lh
  cat <<EOF2 | mk "/registry/cronjobs/$NS/$1"
apiVersion: batch/v1
kind: CronJob
metadata: {name: $1, namespace: $NS}
spec: {schedule: "15 0,8 * * *", timeZone: Australia/Lord_Howe, suspend: true, concurrencyPolicy: Allow, jobTemplate: {spec: {activeDeadlineSeconds: 30, template: {spec: {restartPolicy: Never, containers: [{name: c, image: $PAUSE}]}}}}}
EOF2
done
sleep 3
for lh in "f332-lh1 2026-09-19T17:30:00Z" "f332-lh3 2025-09-20T17:30:00Z"; do set -- $lh
  k -n "$NS" patch cronjob "$1" --subresource=status --type=merge -p "{\"status\":{\"lastScheduleTime\":\"$2\"}}" >>"$O/r6-lh-ops.out" 2>&1 || true
  echo "$1 lastScheduleTime after patch: $(k -n "$NS" get cronjob "$1" -o 'jsonpath={.status.lastScheduleTime}' 2>&1)" >>"$O/r6-lh-ops.out"
done
for c in f332-lh1 f332-lh3; do k -n "$NS" patch cronjob "$c" --type=merge -p '{"spec":{"suspend":false}}' >>"$O/r6-lh-ops.out" 2>&1 || true; done
lhjobs() { k -n "$NS" get jobs -o json 2>/dev/null || echo '{"items": []}'; }
for _ in $(seq 1 45); do sleep 1; n=$(lhjobs | python3 -I -c 'import json, sys
print(len({o["name"] for j in json.load(sys.stdin)["items"] for o in j["metadata"].get("ownerReferences", []) if o.get("name") in ("f332-lh1", "f332-lh3")}))' 2>/dev/null || echo 0)
  [ "$n" = 2 ] && break; done
sleep 3; lhjobs >"$O/r6-lh-jobs.json"
for c in f332-lh1 f332-lh3; do
  lev=$(k -n "$NS" get events --field-selector involvedObject.name="$c" -o 'jsonpath={range .items[*]}{.reason}{" "}{end}' 2>/dev/null || true)
  res=$(python3 -I -c 'import json, sys, datetime as dt
from zoneinfo import ZoneInfo
cj, path = sys.argv[1:3]; tz = ZoneInfo("Australia/Lord_Howe"); U = dt.timezone.utc
items = json.load(open(path))["items"]
js = [j for j in items if any(o.get("name") == cj for o in j["metadata"].get("ownerReferences", []))]
if not js: print("FAIL no Job within 45 s"); sys.exit()
out = []
for j in js:
    m = j["metadata"]
    now = dt.datetime.strptime(m["creationTimestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=U) + dt.timedelta(seconds=1)
    loc = now.astimezone(tz); cands = []
    for dd in range(3):
        d = loc.date() - dt.timedelta(days=dd)
        for hh in (0, 8):
            c = dt.datetime(d.year, d.month, d.day, hh, 15, tzinfo=tz).astimezone(U)
            if c <= now: cands.append(c)
    best = max(cands); want = "%s-%d" % (cj, int(best.timestamp()) // 60)
    out.append((m["name"] == want, "job %s (scheduled %s, created %s) want %s (slot %s local)" % (m["name"],
        m.get("annotations", {}).get("batch.kubernetes.io/cronjob-scheduled-timestamp", "?"), m["creationTimestamp"], want, best.astimezone(tz).isoformat())))
ok = len(out) == 1 and out[0][0]
print(("PASS " if ok else "FAIL ") + ("" if len(out) == 1 else "%d Jobs (want exactly 1): " % len(out)) + "; ".join(o[1] for o in out))' "$c" "$O/r6-lh-jobs.json" 2>&1 | tail -1 | cut -c1-600)
  id=f332_r6_lordhowe_walk_one_change; [ "$c" = f332-lh3 ] && id=f332_r6_lordhowe_walk_three_changes
  if ! alive; then case_line "$id" FAIL "server died: $(panic_line); $res"; recover
  elif [[ "$res" == PASS* ]]; then case_line "$id" PASS "${res#PASS }; events: ${lev:-none} ($SIDE)"
  else case_line "$id" FAIL "${res#FAIL }; events: ${lev:-none} ($SIDE)"; fi
done
case_line f332_r6_lordhowe_clock_at_offset_change_info INFO "NOT_COVERED: an activation computed while the clock crosses the Lord_Howe offset change needs a faked clock for the server and kind's controller-manager; the walk cases above cross the changes through lastScheduleTime instead"
k -n "$NS" delete cronjob f332-lh1 f332-lh3 --cascade=foreground --wait=false >/dev/null 2>&1 || true
# (2) INFO: grace 10000000000 + a 5 s postStart exec hook -> the container starts, no 2 s hook timeout. The rustkube sides run
#     --fake-runtime (the hook does not really execute), so only kind's line is a real reference; never counted here.
cat <<EOF | mk "/registry/pods/$NS/f332-hook"
apiVersion: v1
kind: Pod
metadata: {name: f332-hook, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 10000000000
  containers:
  - name: c
    image: $BUSYR5
    command: ["sh", "-c", "sleep 3600"]
    lifecycle: {postStart: {exec: {command: ["sh", "-c", "sleep 5; echo done > /tmp/poststart"]}}}
EOF
hst=""; for _ in $(seq 1 60); do sleep 1; hst=$(k -n "$NS" get pod f332-hook -o 'jsonpath={.status.phase}/{.status.containerStatuses[0].ready}/{.status.containerStatuses[0].restartCount}' 2>/dev/null || true); [[ "$hst" == Running/true/* ]] && break; done
hev=$(k -n "$NS" get events --field-selector involvedObject.name=f332-hook -o 'jsonpath={range .items[*]}{.reason}{" "}{end}' 2>/dev/null || true)
if alive; then case_line f332_r5_poststart_hook_huge_grace_info INFO "phase/ready/restarts ${hst:-none}; events: ${hev:-none}; FailedPostStartHook: $([[ "$hev" == *FailedPostStartHook* ]] && echo yes || echo no) ($SIDE)"
else case_line f332_r5_poststart_hook_huge_grace_info INFO "server died: $(panic_line)"; recover; fi
k -n "$NS" delete pod f332-hook --grace-period=0 --force >/dev/null 2>&1 || true
cat <<EOF | mk "/registry/deployments/$NS/f332-dep"
apiVersion: apps/v1
kind: Deployment
metadata: {name: f332-dep, namespace: $NS}
spec: {replicas: 1, progressDeadlineSeconds: $I32MAX, minReadySeconds: $I32MAX, selector: {matchLabels: {app: f332-dep}}, template: {metadata: {labels: {app: f332-dep}}, spec: {containers: [{name: c, image: $PAUSE}]}}}
EOF
dstate() { k -n "$NS" get deployment f332-dep -o 'jsonpath=replicas={.status.replicas} available={.status.availableReplicas} conditions={.status.conditions[*].type}' 2>&1 || true; }
surv f332_c_deployment_deadlines_max "Deployment progressDeadlineSeconds=minReadySeconds=$I32MAX" 15 dstate
k -n "$NS" create configmap f332-cm --from-literal=k=v >/dev/null 2>&1 || true
k delete --raw "/api/v1/namespaces/$NS/configmaps/f332-cm" -f "$R/del.json" >"$O/c-cm.out" 2>&1 || true
surv f332_c_delete_grace_max_configmap "DELETE configmap gracePeriodSeconds=$I64MAX ($(head -c 100 "$O/c-cm.out" | tr '\n' ' '))" 8
k delete --raw "/apis/apps/v1/namespaces/$NS/deployments/f332-dep" -f "$R/del.json" >"$O/c-dep.out" 2>&1 || true
surv f332_c_delete_grace_max_deployment "DELETE deployment gracePeriodSeconds=$I64MAX ($(head -c 100 "$O/c-dep.out" | tr '\n' ' '))" 10
cat <<EOF | k apply -f - >"$O/c-wh.out" 2>&1 || true
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: f332-wh}
webhooks:
- name: f332.example.com
  clientConfig: {url: "https://f332.invalid/v"}
  rules: [{apiGroups: [""], apiVersions: [v1], resources: [configmaps], operations: [CREATE], scope: Namespaced}]
  namespaceSelector: {matchLabels: {f332-never: "1"}}
  admissionReviewVersions: [v1]
  sideEffects: None
  failurePolicy: Ignore
  timeoutSeconds: $I32MAX
EOF
surv f332_c_webhook_timeout_huge "ValidatingWebhookConfiguration timeoutSeconds=$I32MAX (API: $(tr '\n' ' ' <"$O/c-wh.out" | cut -c1-140))" 8
k delete validatingwebhookconfiguration f332-wh >/dev/null 2>&1 || true
cat <<EOF | mk "/registry/leases/$NS/f332-lease"
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata: {name: f332-lease, namespace: $NS}
spec: {holderIdentity: f332, leaseDurationSeconds: $I32MAX, renewTime: "2026-01-01T00:00:00.000000Z"}
EOF
surv f332_c_lease_duration_max "Lease leaseDurationSeconds=$I32MAX" 8
k create namespace f332-ns2 >/dev/null 2>&1 || true
k delete --raw /api/v1/namespaces/f332-ns2 -f "$R/del.json" >"$O/c-ns.out" 2>&1 || true
surv f332_c_delete_grace_max_namespace "DELETE namespace gracePeriodSeconds=$I64MAX ($(head -c 100 "$O/c-ns.out" | tr '\n' ' '))" 10
fpods() { k -n "$NS" get pods,jobs,deployments -o wide 2>&1 || true; }
alive && note_state "final objects" fpods
# r6/r7 (F-332-R5-3 + the r6 four-digit legacy blocker): rc16-written pending deletions replayed by this side's binary
if [ "$SIDE" != kind ]; then
  log "[r6-rc16] rc16 ($B16) writes legacy pending deletions on $R/data16; $SIDE replays them"
  stop_rk; KC=$R/kc16; P16="r16k:1000000000 r16w:10000000000 r16a:300000000000"
  if [ -z "$B16" ] || [ ! -x "$B16/rustkube-server-single" ]; then log "rc16 bytes missing at '$B16'"; R16UP=no
  elif RKBIN=$B16 RKDATA=$R/data16 start_rk; then R16UP=yes; else log "rc16 never ready: $(panic_line)"; R16UP=no; fi
  if [ "$R16UP" = yes ]; then
    log "rc16 $(sha256sum "$B16/rustkube" | cut -c1-64) up"
    k create namespace "$NS" >>"$O/r16-ops.out" 2>&1 || true
    printf 'apiVersion: v1\nkind: Node\nmetadata: {name: f332-ghost, labels: {f332: ghost}}\n' | k apply -f - >>"$O/r16-ops.out" 2>&1 || true
    for _ in $(seq 1 60); do k -n "$NS" get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
    for pg in $P16; do fpod "${pg%%:*}" 30; fdel "${pg%%:*}" "${pg#*:}"; done
    sleep 2
    for pg in $P16; do k get --raw "/api/v1/namespaces/$NS/pods/f332-${pg%%:*}f" >"$O/${pg%%:*}-rc16.json" 2>&1 || true; done
    fpod r16s 30; fdel r16s "$I64MAX"; sleep 3
    if alive; then k get --raw "/api/v1/namespaces/$NS/pods/f332-r16sf" >"$O/r16s-rc16.json" 2>&1 || true
    else echo "rc16 died after the int64-max DELETE: $(panic_line)" >"$O/r16s-rc16.json"; fi
    stop_rk
  fi
  P16="$P16 r16s:$I64MAX"; R16SIDE=no
  if [ "$R16UP" = yes ] && RKDATA=$R/data16 start_rk; then R16SIDE=yes; sleep 3
    for pg in $P16; do k get --raw "/api/v1/namespaces/$NS/pods/f332-${pg%%:*}f" >"$O/${pg%%:*}-get.json" 2>&1 || true; done
    k get --raw "/api/v1/namespaces/$NS/pods" >"$O/r16-list.json" 2>&1 || true
    k get --raw "/api/v1/namespaces/$NS/pods?watch=1&resourceVersion=0&timeoutSeconds=4" >"$O/r16-watch.json" 2>&1 || true
    for pg in $P16; do p=${pg%%:*}; fdel "$p" 5; k get --raw "/api/v1/namespaces/$NS/pods/f332-${p}f" >"$O/$p-d5.json" 2>&1 || true
      fdel "$p" 0; funfin "$p"; done
    sleep 3
    for pg in $P16; do p=${pg%%:*}; g=no; k -n "$NS" get pod "f332-${p}f" >/dev/null 2>"$R/r16g.err" || { grep -q NotFound "$R/r16g.err" && g=yes; true; }; echo "$g" >"$O/$p-gone.txt"; done
  fi
  R16ALIVE=no; alive && R16ALIVE=yes
  python3 -I - "$O" "$R16UP" "$R16SIDE" "$R16ALIVE" "$(panic_line)" $P16 >"$O/r16-judge.txt" 2>&1 <<'PY' || true
import json, re, sys
O, up, side, alive, panic = sys.argv[1:6]; pods = [a.split(":") for a in sys.argv[6:]]
IDS = {"r16k": "f332_r6_rc16_nonwrapping_grace_unchanged", "r16w": "f332_r7_rc16_four_digit_wrapping_replay",
       "r16a": "f332_r6_rc16_five_digit_year_replay", "r16s": "f332_r6_rc16_saturated_replay"}
def ep(s):  # any-year RFC 3339 UTC -> epoch seconds
    m = re.fullmatch(r"(\d{4,})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?Z", s or "")
    if not m: return None
    y, mo, d, H, M, S = map(int, m.groups()[:6]); y -= mo <= 2; era = y // 400; yoe = y - era * 400
    doe = yoe * 365 + yoe // 4 - yoe // 100 + (153 * (mo - 3 if mo > 2 else mo + 9) + 2) // 5 + d - 1
    return (era * 146097 + doe - 719468) * 86400 + H * 3600 + M * 60 + S
go4 = lambda s: bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z", s or ""))
def wrap(g):  # Go: time.Duration(g) * time.Second (int64 wrapping), in seconds
    ns = (g * 1000000000) & ((1 << 64) - 1)
    return (ns - (1 << 64) if ns >= 1 << 63 else ns) / 1e9
def meta(path):
    try: return json.load(open(path)).get("metadata", {}), ""
    except Exception: return None, open(path, errors="replace").read()[:160].replace("\n", " ") if __import__("os").path.exists(path) else "no file"
def events(path):
    out, dec = [], json.JSONDecoder()
    try: t = open(path).read()
    except OSError: return out
    i = 0
    while True:
        while i < len(t) and t[i].isspace(): i += 1
        if i >= len(t): break
        try: o, i = dec.raw_decode(t, i)
        except ValueError: break
        out.append(o)
    return out
try: listed = {p["metadata"]["name"]: p["metadata"].get("deletionTimestamp") for p in json.load(open(O + "/r16-list.json"))["items"]}
except Exception: listed = None
watched = {e["object"]["metadata"]["name"]: e["object"]["metadata"].get("deletionTimestamp") for e in events(O + "/r16-watch.json")
           if e.get("type") == "ADDED" and isinstance(e.get("object"), dict)}
for p, g in pods:
    g = int(g); cid = IDS[p]
    if up != "yes": print(cid, "FAIL", "harness: the rc16 bytes did not come up, nothing written"); continue
    m16, e16 = meta(f"{O}/{p}-rc16.json"); d16 = (m16 or {}).get("deletionTimestamp")
    pre = f"rc16 wrote dts={d16 if m16 else e16} dgps={(m16 or {}).get('deletionGracePeriodSeconds')}"
    if side != "yes": print(cid, "FAIL", f"side server never ready on the rc16 data dir: {panic}; {pre}"); continue
    mg, eg = meta(f"{O}/{p}-get.json")
    if mg is None:
        print(cid, "INFO" if p == "r16s" else "FAIL", f"GET failed: {eg}; {pre}"); continue
    c = ep(mg.get("creationTimestamp")); dg = mg.get("deletionTimestamp"); e16v = ep(d16) if m16 else None
    if p == "r16s" and mg.get("deletionGracePeriodSeconds") != g:
        print(cid, "INFO", f"rc16 did not leave a saturated pending deletion (side GET dgps={mg.get('deletionGracePeriodSeconds')} dts={dg}); {pre}"); continue
    # premise: what rc16 really stored for this pod
    if p == "r16a": premise = (m16 is None) or bool(re.match(r"\d{5,}-", d16 or ""))
    elif p == "r16s": premise = True
    else: premise = m16 is not None and go4(d16) and e16v is not None and -1 <= e16v - g - c <= 3
    if not premise:
        print(cid, "INFO", f"premise not met (rc16 record not the legacy shape); {pre}"); continue
    if p == "r16s" or e16v is None or len((d16 or "").split("-")[0]) > 9: start, tol, how = c, 3, "creationTimestamp"
    else: start, tol, how = e16v - g, 1, "rc16 deadline - grace"
    want = start + wrap(g); got = ep(dg)
    li = None if listed is None else listed.get(mg.get("name"), "absent")
    wa = watched.get(mg.get("name"), "absent")
    md5, _ = meta(f"{O}/{p}-d5.json")
    try: gone = open(f"{O}/{p}-gone.txt").read().strip()
    except OSError: gone = "?"
    chk = {"GET Go-decodable": go4(dg), "grace kept": mg.get("deletionGracePeriodSeconds") == g,
           "deadline = Go record +-%ds" % tol: got is not None and abs(got - want) <= tol, "LIST same": li == dg, "WATCH ADDED same": wa == dg,
           "deleted": gone == "yes", "server alive": alive == "yes"}
    bad = [k for k, v in chk.items() if not v]
    print(cid, "FAIL" if bad else "PASS", (f"failed: {', '.join(bad)}; " if bad else "") +
          f"GET dts={dg} dgps={mg.get('deletionGracePeriodSeconds')}, want ~{want:.3f} ({how}={start} + Go wrap({g})={wrap(g):.3f}), got {got}; "
          f"LIST {li}; WATCH {wa}; after DELETE 5: dts={(md5 or {}).get('deletionTimestamp')} dgps={(md5 or {}).get('deletionGracePeriodSeconds')}; gone={gone}; {pre}")
PY
  while read -r id res rest; do case "$res" in PASS|FAIL|INFO) case_line "$id" "$res" "$rest" ;; *) log "r16 judge: $id $res $rest" ;; esac; done <"$O/r16-judge.txt"
fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
