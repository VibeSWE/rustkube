#!/usr/bin/env bash
# F-334 release proof (coordinator 2026-12-14): the kubelet must keep running readiness probes on a TERMINATING pod.
# Upstream v1.37 keeps probing during termination: a failing probe turns the pod Ready=False, the EndpointSlice endpoint
# becomes serving=false (terminating=true, still listed), and kube-proxy stops sending it new connections (the
# serving-terminating fallback only uses serving endpoints). rc16 stops probing, so the endpoint stays serving=true.
#   proof.sh <bin-dir> neg|pos|kind <out-dir>        (as root, on ONE GitHub-hosted runner; never a homelab)
# Venue (neg/pos): one `rustkube server --single-node --spawn-runtime` on the runner (the f294 venue: stock CNI bridge,
# local OCI registry serving a static busybox image, own cgroup subtree), the service proxy on, host-side curl to the
# ClusterIP. SIDE=kind runs the same steps on upstream v1.37.3 (single-node kind, kube-proxy iptables; curl from inside
# the node container) as the oracle: reported only, its timings are the reference.
# Pod f334-term (namespace f334, the ONLY endpoint of Service f334, port 80 -> 8080): busybox httpd answering
# "f334-term"; readiness exec `[ -f /r/ready ]` (hostPath /var/tmp/rkf334 -> /r), periodSeconds P, failureThreshold F;
# preStop `sleep 600`, terminationGracePeriodSeconds 900, so it stays terminating for the whole check.
# Steps: ready file present -> Running + Ready -> DELETE (no wait) -> 15 s terminating with the probe passing -> the
# ready file removed at T0 -> 0.5 s polls of the pod Ready condition and the slice endpoint -> new connections ->
# the ready file restored -> 0.5 s polls again.
# Cases (LIMIT = P*F + SLACK seconds after T0):
#   f334_terminating_probe_passing_serving  before T0 (terminating, probe passing): Ready=True, endpoint
#                                           serving=true terminating=true ready=false
#   f334_terminating_ready_false            pod Ready=False within LIMIT of T0
#   f334_endpoint_serving_false             slice endpoint still listed with serving=false terminating=true within LIMIT
#   f334_no_new_flows                       after that (or at T0+LIMIT), 20 new connections to the ClusterIP: none
#                                           answered by f334-term
#   f334_recovers_serving                   the ready file restored: Ready=True and serving=true again within LIMIT
# r2 (audit2 on e352ed966; kind oracle in the same run):
#   f334r2_startup_failing_stays_unready    pod f334-su (Service f334su): startupProbe failing (file never created,
#                                           failureThreshold 300), readiness `true`, preStop sleep 600: after the DELETE
#                                           it stays Ready!=True and never serving=true for 30 s; 10 new flows: none
#   f334r2_two_containers_serving_false_before_sibling_exit
#                                           pod f334-two (Service f334two): container srv (httpd, TCP readiness on 8080,
#                                           exits at once on SIGTERM) + sibling side (preStop sleep 60): serving=false
#                                           within LIMIT of the DELETE and before side exits
# r5 (coordinator 2026-12-14, F-334 r2 head 15bfd8700; r1 cases and r2a kept):
#   f334r5_exited_container_reads_unready   in f334-two, once srv is no longer running its containerStatuses ready is false
#                                           in that same sample and every later one (never "not running + ready=true")
#   f334r5_recovery_during_termination_serving_terminating
#                                           [5] the ready file restored while f334-term is still in its preStop: the slice
#                                           endpoint reads serving=true AND terminating=true (and the pod is still
#                                           terminating) within LIMIT
#   (c) a one-off blocked status write during preStop: NOTE, not run (the single-node venue's kubelet and API server
#       share one process; no external way to drop one write)
# Premises (NOTE lines, never verdicts): the pod is still terminating and its container still running at the end; the
# ClusterIP answered from f334-term before the DELETE; whether the serving-terminating fallback sent flows during the
# terminating-but-serving window.
# Exit 0 once cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -Eeuo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/timeline.jsonl"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkf334; KC=$R/admin.kubeconfig; NS=f334; RK_PID=; REG_PID=
P=2; F=2; SLACK=15; LIMIT=$(( P * F + SLACK ))
HP=/var/tmp/rkf334
REG_PORT=15334; CG=/sys/fs/cgroup/rk-f334; RUN=/run/rk-f334; CNI_BIN=/usr/lib/cni
BUSY_UP="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
cleanup() { rc=$?
  k -n "$NS" get pods,endpointslices -o wide >"$O/final-objects.txt" 2>&1 || true
  k -n "$NS" get events --sort-by=.lastTimestamp >"$O/events.txt" 2>&1 || true
  [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; [ -n "$REG_PID" ] && kill "$REG_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkf334 >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" | tee -a "$O/proof.log" >&2' ERR
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
# node-side commands: the runner itself for RustKube, the kind node container for the oracle
nodesh() { if [ "$SIDE" = kind ]; then docker exec rkf334-control-plane sh -c "$1"; else sh -c "$1"; fi; }
rm -rf "$R" "$HP"; mkdir -p "$R"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl

if [ "$SIDE" = kind ]; then
  log "[0] kind oracle: upstream $KV"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-f334/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkf334 --image "rk-f334/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
  NODE=rkf334-control-plane; IMAGE=$BUSY_UP
else
  log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"
  [ -x /bin/busybox ] && file -L /bin/busybox | grep -q static || die "static busybox missing"
  [ -x "$CNI_BIN/bridge" ] && [ -x "$CNI_BIN/host-local" ] || die "CNI plugins missing in $CNI_BIN"
  OCI="$(cd "$(dirname "$0")/../.." && pwd)/tools/first-pod-single-node/oci_registry.py"
  [ -f "$OCI" ] || die "no $OCI"
  python3 -I "$OCI" build --busybox /bin/busybox --out "$R/image" >"$O/oci-build.log" 2>&1 || die "oci build: $(tail -c 300 "$O/oci-build.log")"
  python3 -I "$OCI" serve --dir "$R/image" --port "$REG_PORT" >"$O/oci-serve.log" 2>&1 & REG_PID=$!
  IMAGE=127.0.0.1:$REG_PORT/rustkube/first-pod:v1
  [ ! -e "$CG" ] || die "$CG exists (stale run?)"; mkdir "$CG"
  for c in memory pids cpu; do echo "+$c" >"$CG/cgroup.subtree_control" 2>/dev/null || true; done
  install -d -m 0700 "$RUN" "$R/cni/net.d" "$R/cni/ipam"
  cat >"$R/cni/net.d/10-rk-f334.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rk-f334", "plugins": [{"type": "bridge", "bridge": "rkf334", "isGateway": true,
  "ipMasq": false, "hairpinMode": true, "ipam": {"type": "host-local", "dataDir": "$R/cni/ipam",
  "ranges": [[{"subnet": "10.244.0.0/24", "gateway": "10.244.0.1"}]], "routes": [{"dst": "0.0.0.0/0"}]}}]}
EOC
  NODE=rkf334-node
  "$B/rustkube" server --single-node --spawn-runtime --data-dir "$R/data" --bind-addr 127.0.0.1:16443 \
    --advertise-host 127.0.0.1 --kubeconfig "$KC" --node-name "$NODE" --pod-cidr 10.244.0.0/16 \
    --runtime-socket "$RUN/rt.sock" --rt-cgroup-parent "$CG/rustkube" --cni-conf-dir "$R/cni/net.d" \
    --cni-bin-dir "$CNI_BIN" --insecure-registry "127.0.0.1:$REG_PORT" --no-metrics --stop-runtime-on-exit >"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || die "server exited: $(tail -c 400 "$O/rk.log")"
    [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  k get --raw=/readyz >/dev/null 2>&1 || die "server never ready: $(tail -c 400 "$O/rk.log")"
fi
for _ in $(seq 1 300); do [ "$(k get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" = True ] && break; sleep 1; done
[ "$(k get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" = True ] || die "node $NODE never Ready"
k create namespace "$NS" >/dev/null
for _ in $(seq 1 60); do k -n "$NS" get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
nodesh "mkdir -p $HP && touch $HP/ready" || die "ready file"

log "[1] f334-term (the only endpoint of Service f334) + Service"
k apply -f - >"$O/apply.out" 2>&1 <<EOF || die "apply: $(tail -c 300 "$O/apply.out")"
apiVersion: v1
kind: Pod
metadata: {name: f334-term, namespace: $NS, labels: {app: f334}}
spec:
  terminationGracePeriodSeconds: 900
  containers:
  - name: c
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "echo f334-term >/w/index.html; exec httpd -f -p 8080 -h /w"]
    ports: [{containerPort: 8080}]
    readinessProbe:
      exec: {command: ["sh", "-c", "[ -f /r/ready ]"]}
      periodSeconds: $P
      failureThreshold: $F
      successThreshold: 1
      timeoutSeconds: 1
    lifecycle:
      preStop:
        exec: {command: ["sleep", "600"]}
    volumeMounts: [{name: w, mountPath: /w}, {name: r, mountPath: /r}]
  volumes:
  - {name: w, emptyDir: {}}
  - {name: r, hostPath: {path: $HP, type: Directory}}
---
apiVersion: v1
kind: Service
metadata: {name: f334, namespace: $NS}
spec:
  selector: {app: f334}
  ports: [{port: 80, targetPort: 8080, protocol: TCP}]
EOF

# one sample: pod Ready + deletionTimestamp + container state, and the slice endpoint of f334-term
sample() {
  local pj sj; pj=$(k -n "$NS" get pod f334-term -o json 2>/dev/null || echo '{}')
  sj=$(k -n "$NS" get endpointslices -l kubernetes.io/service-name=f334 -o json 2>/dev/null || echo '{}')
  python3 -I -c 'import json, sys, time
t0 = float(sys.argv[1])
try: p = json.loads(sys.argv[2])
except ValueError: p = {}
try: s = json.loads(sys.argv[3])
except ValueError: s = {}
st = p.get("status", {}) or {}
ready = [c.get("status") for c in st.get("conditions", []) or [] if c.get("type") == "Ready"]
cs = (st.get("containerStatuses") or [{}])[0]
ep = None; n_eps = 0
for sl in s.get("items", []) or []:
    for e in sl.get("endpoints", []) or []:
        n_eps += 1
        if (e.get("targetRef") or {}).get("name") == "f334-term":
            ep = e.get("conditions", {})
print(json.dumps({"t": round(time.time() - t0, 2), "exists": bool(p), "ready": ready[0] if ready else None,
    "terminating": bool((p.get("metadata") or {}).get("deletionTimestamp")),
    "state": ",".join(sorted((cs.get("state") or {}).keys())) or "none",
    "listed": ep is not None, "ep": ep, "n_eps": n_eps}, sort_keys=True))' "${T0:-0}" "$pj" "$sj"; }
jf() { python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); v = d
for k in sys.argv[2].split("."):
    v = (v or {}).get(k) if isinstance(v, dict) else None
print("" if v is None else str(v).lower())' "$1" "$2" 2>/dev/null || echo ""; }
CIP=
flows() { # n -> "<answers from f334-term>/<n> other=<other answers> fail=<no answer>"
  local a=0 o=0 f=0 out
  for _ in $(seq 1 "$1"); do
    out=$(nodesh "curl -s -m 2 http://$CIP:80/" 2>/dev/null || true)
    case $out in *f334-term*) a=$((a + 1)) ;; "") f=$((f + 1)) ;; *) o=$((o + 1)) ;; esac
  done; echo "$a/$1 other=$o fail=$f"; }

for _ in $(seq 1 180); do [ "$(jf "$(sample)" ready)" = true ] && break; sleep 1; done
s=$(sample); echo "{\"phase\": \"ready\", \"s\": $s}" >>"$O/timeline.jsonl"
[ "$(jf "$s" ready)" = true ] || die "f334-term never Ready: $s; $(k -n "$NS" describe pod f334-term 2>&1 | tail -n 15 | tr '\n' ' ' | cut -c1-600)"
for _ in $(seq 1 60); do [ "$(jf "$(sample)" ep.serving)" = true ] && break; sleep 1; done
CIP=$(k -n "$NS" get svc f334 -o 'jsonpath={.spec.clusterIP}')
pre=$(flows 10); note "premise: ClusterIP $CIP before the DELETE answered by f334-term: $pre"

log "[2] DELETE (no wait); 15 s terminating with the probe passing"
k -n "$NS" delete pod f334-term --wait=false >"$O/delete.out" 2>&1 || die "delete: $(cat "$O/delete.out")"
for _ in $(seq 1 30); do [ "$(jf "$(sample)" terminating)" = true ] && break; sleep 0.5; done
T0=$(date +%s.%N)
last=
for _ in $(seq 1 30); do s=$(sample); last=$s; echo "{\"phase\": \"terminating-passing\", \"s\": $s}" >>"$O/timeline.jsonl"; sleep 0.5; done
fb=$(flows 10)
note "terminating-but-serving window: ClusterIP answered by f334-term $fb (upstream: the serving-terminating fallback keeps sending while it is the only serving endpoint)"
if [ "$(jf "$last" terminating)" != true ]; then die "f334-term not terminating after the DELETE: $last"; fi
# the pre-T0 window: ignore the first 6 samples (3 s) for the slice controller to publish terminating=true
late_bad=$(python3 -I -c 'import json, sys
rows = [json.loads(l)["s"] for l in open(sys.argv[1]) if "terminating-passing" in l][6:]
bad = [r for r in rows if not (r["ready"] == "True" and (r["ep"] or {}).get("serving") is True and (r["ep"] or {}).get("terminating") is True and (r["ep"] or {}).get("ready") is False)]
print(len(bad), len(rows))' "$O/timeline.jsonl")
read -r lb ln <<<"$late_bad"
if [ "$lb" = 0 ] && [ "$ln" -gt 0 ]; then case_line f334_terminating_probe_passing_serving PASS "$ln samples after 3 s: Ready=True, endpoint serving=true terminating=true ready=false; last: $last"
else case_line f334_terminating_probe_passing_serving FAIL "$lb of $ln samples after 3 s off (want Ready=True, serving=true, terminating=true, ready=false); last: $last"; fi

log "[3] the ready file removed (T0); polls every 0.5 s for $((LIMIT + 20)) s"
nodesh "rm -f $HP/ready"; T0=$(date +%s.%N)
t_rf=; t_sf=; t_gone=
for _ in $(seq 1 $(( (LIMIT + 20) * 2 ))); do s=$(sample); echo "{\"phase\": \"failing\", \"s\": $s}" >>"$O/timeline.jsonl"
  t=$(jf "$s" t)
  [ -z "$t_rf" ] && [ "$(jf "$s" ready)" = false ] && t_rf=$t
  [ -z "$t_sf" ] && [ "$(jf "$s" listed)" = true ] && [ "$(jf "$s" ep.serving)" = false ] && [ "$(jf "$s" ep.terminating)" = true ] && t_sf=$t
  [ -z "$t_gone" ] && [ "$(jf "$s" listed)" = false ] && t_gone=$t
  [ -n "$t_rf" ] && [ -n "$t_sf" ] && break
  sleep 0.5; done
last=$s
within() { python3 -I -c 'import sys; print("yes" if sys.argv[1] and float(sys.argv[1]) <= float(sys.argv[2]) else "no")' "${1:-}" "$2"; }
if [ "$(within "$t_rf" "$LIMIT")" = yes ]; then case_line f334_terminating_ready_false PASS "Ready=False ${t_rf} s after the probe started failing (limit ${LIMIT} s = ${P}x${F} + ${SLACK})"
else case_line f334_terminating_ready_false FAIL "Ready=False ${t_rf:-never in $((LIMIT + 20)) s} (limit ${LIMIT} s); last: $last"; fi
if [ "$(within "$t_sf" "$LIMIT")" = yes ]; then case_line f334_endpoint_serving_false PASS "endpoint serving=false terminating=true (still listed) ${t_sf} s after the probe started failing (limit ${LIMIT} s)"
else case_line f334_endpoint_serving_false FAIL "serving=false+terminating=true ${t_sf:-never in $((LIMIT + 20)) s} (limit ${LIMIT} s)${t_gone:+, endpoint dropped from the slice at ${t_gone} s}; last: $last"; fi

log "[4] new connections after serving=false (or T0+LIMIT)"
python3 -I -c 'import sys, time; d = float(sys.argv[1]) + float(sys.argv[2]) - time.time(); time.sleep(max(0.0, d))' "$T0" "${t_sf:-$LIMIT}"
sleep 2   # proxy programming after the slice change
nf=$(flows 20); s=$(sample); echo "{\"phase\": \"flows\", \"flows\": \"$nf\", \"s\": $s}" >>"$O/timeline.jsonl"
if [ "${nf%%/*}" = 0 ]; then case_line f334_no_new_flows PASS "20 new connections to $CIP:80 after serving=false: answered by f334-term $nf"
else case_line f334_no_new_flows FAIL "20 new connections to $CIP:80 after ${t_sf:+serving=false}${t_sf:-T0+${LIMIT} s (serving never false)}: answered by f334-term $nf"; fi

log "[5] the ready file restored; polls every 0.5 s for $((LIMIT + 20)) s"
nodesh "touch $HP/ready"; T0=$(date +%s.%N); t_rt=; t_st=; t_stt=
for _ in $(seq 1 $(( (LIMIT + 20) * 2 ))); do s=$(sample); echo "{\"phase\": \"recovering\", \"s\": $s}" >>"$O/timeline.jsonl"
  t=$(jf "$s" t)
  [ -z "$t_rt" ] && [ "$(jf "$s" ready)" = true ] && t_rt=$t
  [ -z "$t_st" ] && [ "$(jf "$s" ep.serving)" = true ] && t_st=$t
  [ -z "$t_stt" ] && [ "$(jf "$s" ep.serving)" = true ] && [ "$(jf "$s" ep.terminating)" = true ] && [ "$(jf "$s" terminating)" = true ] && t_stt=$t
  [ -n "$t_rt" ] && [ -n "$t_st" ] && [ -n "$t_stt" ] && break
  sleep 0.5; done
last=$s
if [ "$(within "$t_rt" "$LIMIT")" = yes ] && [ "$(within "$t_st" "$LIMIT")" = yes ]; then case_line f334_recovers_serving PASS "Ready=True at ${t_rt} s, serving=true at ${t_st} s after the probe passed again (limit ${LIMIT} s)"
else case_line f334_recovers_serving FAIL "Ready=True ${t_rt:-never}, serving=true ${t_st:-never} (limit ${LIMIT} s); last: $last"; fi
if [ "$(within "$t_stt" "$LIMIT")" = yes ]; then case_line f334r5_recovery_during_termination_serving_terminating PASS "probe recovered inside the preStop: endpoint serving=true terminating=true (pod still terminating) at ${t_stt} s (limit ${LIMIT} s)"
else case_line f334r5_recovery_during_termination_serving_terminating FAIL "serving=true+terminating=true on a terminating pod ${t_stt:-never in $((LIMIT + 20)) s} (limit ${LIMIT} s); last: $last"; fi
note "premise at the end: terminating=$(jf "$last" terminating) container=$(jf "$last" state) (want true / running: still inside the preStop window)"

k -n "$NS" delete pod f334-term --grace-period=0 --force >/dev/null 2>&1 || true

# ---- r2 ----
# sample2 <pod> <svc> <t0>: Ready, terminating, per-container state, and the pod's slice endpoint conditions
sample2() {
  local pj sj; pj=$(k -n "$NS" get pod "$1" -o json 2>/dev/null || echo '{}')
  sj=$(k -n "$NS" get endpointslices -l "kubernetes.io/service-name=$2" -o json 2>/dev/null || echo '{}')
  python3 -I -c 'import json, sys, time
pod, t0 = sys.argv[1], float(sys.argv[2])
try: p = json.loads(sys.argv[3])
except ValueError: p = {}
try: s = json.loads(sys.argv[4])
except ValueError: s = {}
st = p.get("status", {}) or {}
ready = [c.get("status") for c in st.get("conditions", []) or [] if c.get("type") == "Ready"]
states = {c.get("name"): ",".join(sorted((c.get("state") or {}).keys())) or "none" for c in st.get("containerStatuses") or []}
cready = {c.get("name"): c.get("ready") for c in st.get("containerStatuses") or []}
ep = None
for sl in s.get("items", []) or []:
    for e in sl.get("endpoints", []) or []:
        if (e.get("targetRef") or {}).get("name") == pod:
            ep = e.get("conditions", {})
print(json.dumps({"t": round(time.time() - t0, 2), "exists": bool(p), "ready": ready[0] if ready else None,
    "terminating": bool((p.get("metadata") or {}).get("deletionTimestamp")), "states": states, "cready": cready,
    "listed": ep is not None, "ep": ep}, sort_keys=True))' "$1" "$3" "$pj" "$sj"; }
svcflows() { # cip n -> answers count / n
  local a=0 f=0 out; for _ in $(seq 1 "$2"); do out=$(nodesh "curl -s -m 2 http://$1:80/" 2>/dev/null || true)
    case $out in "") f=$((f + 1)) ;; *) a=$((a + 1)) ;; esac; done; echo "$a/$2 fail=$f"; }

log "[r2a] startup probe failing + readiness passing + long preStop: unready throughout the termination"
k apply -f - >"$O/apply-su.out" 2>&1 <<EOF || die "apply su: $(tail -c 300 "$O/apply-su.out")"
apiVersion: v1
kind: Pod
metadata: {name: f334-su, namespace: $NS, labels: {app: f334su}}
spec:
  terminationGracePeriodSeconds: 900
  containers:
  - name: c
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "echo f334-su >/w/index.html; exec httpd -f -p 8080 -h /w"]
    ports: [{containerPort: 8080}]
    startupProbe:
      exec: {command: ["sh", "-c", "[ -f /r/started-never ]"]}
      periodSeconds: $P
      failureThreshold: 300
    readinessProbe:
      exec: {command: ["true"]}
      periodSeconds: $P
      failureThreshold: $F
    lifecycle: {preStop: {exec: {command: ["sleep", "600"]}}}
    volumeMounts: [{name: w, mountPath: /w}, {name: r, mountPath: /r}]
  volumes:
  - {name: w, emptyDir: {}}
  - {name: r, hostPath: {path: $HP, type: Directory}}
---
apiVersion: v1
kind: Service
metadata: {name: f334su, namespace: $NS}
spec: {selector: {app: f334su}, ports: [{port: 80, targetPort: 8080, protocol: TCP}]}
EOF
for _ in $(seq 1 180); do [ "$(jf "$(sample2 f334-su f334su 0)" states.c)" = running ] && break; sleep 1; done
sleep $(( P * 3 ))
pre=$(sample2 f334-su f334su 0); echo "{\"phase\": \"su-pre\", \"s\": $pre}" >>"$O/timeline.jsonl"
SCIP=$(k -n "$NS" get svc f334su -o 'jsonpath={.spec.clusterIP}')
if [ "$(jf "$pre" states.c)" != running ] || [ "$(jf "$pre" ready)" = true ]; then
  case_line f334r2_startup_failing_stays_unready FAIL "setup: before the DELETE want container running and Ready!=True: $pre"
else
  k -n "$NS" delete pod f334-su --wait=false >/dev/null 2>&1 || true
  TS=$(date +%s.%N); bad=0; n=0; last=
  for _ in $(seq 1 60); do s=$(sample2 f334-su f334su "$TS"); last=$s; n=$((n + 1)); echo "{\"phase\": \"su-term\", \"s\": $s}" >>"$O/timeline.jsonl"
    { [ "$(jf "$s" ready)" = true ] || [ "$(jf "$s" ep.serving)" = true ]; } && bad=$((bad + 1)); sleep 0.5; done
  sf=$(svcflows "$SCIP" 10)
  why="$n samples over 30 s after the DELETE: $bad with Ready=True or serving=true; new flows to $SCIP answered: $sf; before: $pre; last: $last"
  if [ "$bad" = 0 ] && [ "${sf%%/*}" = 0 ] && [ "$(jf "$last" terminating)" = true ]; then case_line f334r2_startup_failing_stays_unready PASS "$why"
  else case_line f334r2_startup_failing_stays_unready FAIL "$why (want never Ready/serving, 0 answers, still terminating)"; fi
fi
k -n "$NS" delete pod f334-su --grace-period=0 --force >/dev/null 2>&1 || true

log "[r2b] TCP-probed server that exits on SIGTERM + a sibling with a 60 s preStop"
k apply -f - >"$O/apply-two.out" 2>&1 <<EOF || die "apply two: $(tail -c 300 "$O/apply-two.out")"
apiVersion: v1
kind: Pod
metadata: {name: f334-two, namespace: $NS, labels: {app: f334two}}
spec:
  terminationGracePeriodSeconds: 120
  containers:
  - name: srv
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "echo f334-two >/w/index.html; trap 'exit 0' TERM; httpd -f -p 8080 -h /w & wait"]
    ports: [{containerPort: 8080}]
    readinessProbe:
      tcpSocket: {port: 8080}
      periodSeconds: $P
      failureThreshold: $F
    volumeMounts: [{name: w, mountPath: /w}]
  - name: side
    image: $IMAGE
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap 'exit 0' TERM; sleep 3600 & wait"]
    lifecycle: {preStop: {exec: {command: ["sleep", "60"]}}}
  volumes:
  - {name: w, emptyDir: {}}
---
apiVersion: v1
kind: Service
metadata: {name: f334two, namespace: $NS}
spec: {selector: {app: f334two}, ports: [{port: 80, targetPort: 8080, protocol: TCP}]}
EOF
for _ in $(seq 1 180); do s=$(sample2 f334-two f334two 0); [ "$(jf "$s" ready)" = true ] && [ "$(jf "$s" ep.serving)" = true ] && break; sleep 1; done
pre=$(sample2 f334-two f334two 0); echo "{\"phase\": \"two-pre\", \"s\": $pre}" >>"$O/timeline.jsonl"
if [ "$(jf "$pre" ready)" != true ] || [ "$(jf "$pre" ep.serving)" != true ]; then
  case_line f334r2_two_containers_serving_false_before_sibling_exit FAIL "setup: f334-two never Ready+serving: $pre"
  case_line f334r5_exited_container_reads_unready FAIL "setup: f334-two never Ready+serving: $pre"
else
  k -n "$NS" delete pod f334-two --wait=false >/dev/null 2>&1 || true
  TS=$(date +%s.%N); t_sf=; t_srv=; t_side=; last=; n_xr=0; n_x=0
  for _ in $(seq 1 180); do s=$(sample2 f334-two f334two "$TS"); last=$s; echo "{\"phase\": \"two-term\", \"s\": $s}" >>"$O/timeline.jsonl"
    t=$(jf "$s" t)
    [ -z "$t_sf" ] && { [ "$(jf "$s" ep.serving)" = false ] || [ "$(jf "$s" listed)" = false ]; } && t_sf=$t
    [ -z "$t_srv" ] && [ "$(jf "$s" states.srv)" != running ] && t_srv=$t
    # r5: srv no longer running (pod still listed with a srv status) -> its ready must already be false
    if [ "$(jf "$s" exists)" = true ] && [ -n "$(jf "$s" states.srv)" ] && [ "$(jf "$s" states.srv)" != running ]; then
      n_x=$((n_x + 1)); [ "$(jf "$s" cready.srv)" = true ] && n_xr=$((n_xr + 1)); fi
    [ -z "$t_side" ] && { [ "$(jf "$s" states.side)" != running ] || [ "$(jf "$s" exists)" = false ]; } && t_side=$t
    [ -n "$t_side" ] && break; sleep 0.5; done
  why="after the DELETE: srv not running at ${t_srv:-never} s, endpoint serving=false/unlisted at ${t_sf:-never} s, side exited at ${t_side:-not within 90 s} s (limit ${LIMIT} s); last: $last"
  ok=no
  if [ "$(within "$t_sf" "$LIMIT")" = yes ]; then
    if [ -z "$t_side" ] || python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) < float(sys.argv[2]) else 1)' "$t_sf" "$t_side"; then ok=yes; fi
  fi
  if [ "$ok" = yes ]; then case_line f334r2_two_containers_serving_false_before_sibling_exit PASS "$why"
  else case_line f334r2_two_containers_serving_false_before_sibling_exit FAIL "$why (want serving=false within ${LIMIT} s and before side exits)"; fi
  why="$n_x samples with srv not running (first at ${t_srv:-never} s): $n_xr of them with containerStatuses[srv].ready=true; last: $last"
  if [ "$n_x" -gt 0 ] && [ "$n_xr" = 0 ]; then case_line f334r5_exited_container_reads_unready PASS "$why"
  else case_line f334r5_exited_container_reads_unready FAIL "$why (want >= 1 such sample, none ready=true)"; fi
fi
k -n "$NS" delete pod f334-two --grace-period=0 --force >/dev/null 2>&1 || true
note "(c) a one-off blocked status write during preStop: not run (kubelet and API server share one process in this venue)"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
exit 0
