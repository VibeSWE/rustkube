#!/usr/bin/env bash
# size49-proof.sh <bin-dir> <out-dir>: [SIZE49-POSTMERGE-REVIEW] release-binary regression of PR #49 (binary-size port:
# opt-level z, tracing release_max_level_off, audit/lease_fence/server rework). Root on one runner: three booted
# nspawn nodes rkn1..rkn3 (tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh, 10.77.0.11-13, host bridge 10.77.0.1),
# FRESH 3-voter HA via `rustkube install-service` (shared ha-pki, audit-log on every voter) and ONE joined worker
# (bootstrap-token agent) on a host whose voter is NOT the Raft leader, pointed at that follower voter.
# Leg 1 (fencing + failover), namespace rks49:
#   A validating webhook served by hold.py on the runner (10.77.0.1:18443, CA-pinned) HOLDS pods/binding CREATE and
#   deployments/status UPDATE while armed. A bare pod (scheduler binding) and a replicas-0 Deployment (controller
#   status PUT) are created; once BOTH are held, the kube-scheduler and kube-controller-manager Leases are moved to a
#   stand-in holder (renewTime now, 15 s) and the held requests are released at once.
#     s49_fence_stale_binding_rejected        4 s later, stand-in still holding: pod unbound, pod revision unchanged,
#                                             no 2xx binding audited before the replacement term
#     s49_fence_stale_status_patch_rejected   same for the Deployment: revision + observedGeneration unchanged, no 2xx
#                                             deployments/status audited before the replacement term
#     s49_fence_conflict_audit_binding /      the held request audited 409 (line quoted); INFO when no record exists
#     s49_fence_conflict_audit_status         (request dropped at term drain: nothing completed through the pipeline)
#     s49_replacement_holder_writes           both Leases re-acquired by a voter (leaseTransitions up), the pod binds to
#                                             the worker, the Deployment status is written (2xx audit quoted)
#   Then a true failover: the webhook is deleted and the leader voter's rustkube.service stopped.
#     s49_failover_new_holder_schedules       kube-scheduler Lease moves to another voter, a new pod binds
#     s49_failover_worker_ready               worker Node Ready=True on EVERY 2 s sample from leg start to failover end
# Leg 2 (release service, a non-worker voter):
#     s49_service_pki_refusal_diagnosed       sa.key removed from /etc/rustkube/pki: nonzero ExecMainStatus, and the
#                                             diagnosis + recovery hint in the journal at the unit's default log level
#     s49_service_healthy_audit_and_events    sa.key restored: /readyz, new audit records, Kubernetes Events exist
# Exit 0 after the cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -euo pipefail
B=$1; O=$2
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/params.env"
NODES=(rkn1 rkn2 rkn3); IPS=(10.77.0.11 10.77.0.12 10.77.0.13)
IC="1=${IPS[0]}:2380,2=${IPS[1]}:2380,3=${IPS[2]}:2380"
HIP=10.77.0.1; HPORT=18443; NS=rks49; STANDIN=rk-size49-standin
W=/var/tmp/rk-s49; rm -rf "${W:?}"; mkdir -p "$W/ctl" "$W/hold"; chmod 0700 "$W"
HOLD_PID=""; SAMPLER_PID=""
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/s49.log"; }
case_line() { local t=""; [ "$2" = INFO ] || t="[SIZE49-POSTMERGE-REVIEW] "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
in_node() { echo "[$1] $2" >>"$O/commands.txt"; ssh -o BatchMode=yes -o ConnectTimeout=10 "$1" 'sudo -n bash -euo pipefail -s' <<<"$2"; }
root() { echo "/var/lib/machines/$1"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
now_ms() { date +%s%3N; }
RK_KC=$W/rk.yaml
rk() { "$W/kubectl" --kubeconfig "$RK_KC" --request-timeout=20s "$@"; }
# "<holderIdentity>|<leaseTransitions>|<resourceVersion>"
lease() { rk get lease -n kube-system "$1" -o 'jsonpath={.spec.holderIdentity}{"|"}{.spec.leaseTransitions}{"|"}{.metadata.resourceVersion}' 2>/dev/null; }
lease_h() { lease "$1" | cut -d'|' -f1; }
AUD_ARGS=(); for m in "${NODES[@]}"; do AUD_ARGS+=("$m=/var/lib/machines/$m/var/lib/rustkube/audit.jsonl"); done
cleanup() { rc=$?
  touch "$W/ctl/stop-sampler" 2>/dev/null
  [ -n "$SAMPLER_PID" ] && kill "$SAMPLER_PID" 2>/dev/null
  [ -n "$HOLD_PID" ] && kill "$HOLD_PID" 2>/dev/null
  for m in "${NODES[@]}"; do
    in_node "$m" "journalctl -u rustkube.service --no-pager | tail -c 300000" >"$O/$m-voter.log" 2>&1 || true
    in_node "$m" "journalctl -u rustkube-agent.service -u rustkube-agent-rt.service --no-pager | tail -c 300000" >"$O/$m-agent.log" 2>&1 || true
    tail -c 3000000 "$(root "$m")/var/lib/rustkube/audit.jsonl" >"$O/$m-audit.jsonl" 2>/dev/null || true
  done
  [ -s "$RK_KC" ] && rk get nodes,pods,deployments,leases -A -o wide >"$O/rk-objects.txt" 2>&1
  rm -f "$RK_KC" "$W"/pki/*.key "$W"/hold/*.key 2>/dev/null; exit $rc; }
trap cleanup EXIT

# ------------------------------------------------------------------------------------------------- venue
log "[0] nspawn venue (3 nodes), bytes $(sha256sum "$B/rustkube" | cut -c1-16)"
env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash "$REPO/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh" >"$O/nspawn-setup.log" 2>&1 || true
grep -q '^SETUP_NSPAWN_OK' "$O/nspawn-setup.log" || die "nspawn venue: $(grep -m1 VENUE_BROKEN "$O/nspawn-setup.log" || tail -n 1 "$O/nspawn-setup.log")"
curl -fsSLo "$W/kubectl" "$KUBECTL_URL"; echo "$KUBECTL_SHA256  $W/kubectl" | sha256sum -c --quiet - || die "kubectl sha"; chmod 0755 "$W/kubectl"
curl -fsSLo "$W/cni.tgz" https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz
"$B/rustkube" ha-pki --out "$W/pki" --voters 1,2,3 --san "${IPS[0]}" --san "${IPS[1]}" --san "${IPS[2]}" --san rkn1 --san rkn2 --san rkn3 \
  >"$O/ha-pki.log" 2>&1 || die "ha-pki: $(tail -3 "$O/ha-pki.log")"
ls -l "$W/pki" >"$O/ha-pki-files.txt" 2>&1 || true
BT=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'); BT="${BT:0:6}.${BT:6:16}"
(umask 077; printf '# rk-s49\n%s\n' "$BT" >"$W/bootstrap-tokens")
for i in 0 1 2; do m=${NODES[$i]}; R=$(root "$m")
  install -D -m 0755 "$B/rustkube" "$R/usr/local/bin/rustkube"
  for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$R/usr/local/bin/$a"; done
  install -D -m 0755 "$W/kubectl" "$R/usr/local/bin/kubectl"
  install -d -m 0755 "$R/opt/rk-cni/bin"; tar -xzf "$W/cni.tgz" -C "$R/opt/rk-cni/bin"
  install -d -m 0700 "$R/etc/rustkube"; rm -rf "${R:?}/etc/rustkube/pki"; cp -a "$W/pki" "$R/etc/rustkube/pki"; chmod 0700 "$R/etc/rustkube/pki"
  install -m 0600 "$W/bootstrap-tokens" "$R/etc/rustkube/bootstrap-tokens"
  cat >"$R/etc/rustkube/config.yaml" <<EOC
ha-cluster: true
disable-agent: true
node-id: $((i + 1))
node-name: cp-$m
initial-cluster: "$IC"
data-dir: /var/lib/rustkube
pki-dir: /etc/rustkube/pki
bind-addr: 0.0.0.0:6443
advertise-host: ${IPS[$i]}
bootstrap-token-file: /etc/rustkube/bootstrap-tokens
audit-log: /var/lib/rustkube/audit.jsonl
service-cidr: 10.43.0.0/16
cluster-dns: 10.43.0.10
pod-cidr: 10.42.0.0/16
EOC
  in_node "$m" "command -v conntrack >/dev/null || apt-get install -y -q conntrack >/dev/null 2>&1 || true
    command -v nft >/dev/null || apt-get install -y -q nftables >/dev/null; command -v iptables-save >/dev/null || apt-get install -y -q iptables >/dev/null
    mount --make-rshared / || true" || die "node packages $m"
done

# ------------------------------------------------------------------------------------------------- voters
log "[1] fresh 3-voter HA: install-service on every host"
for m in "${NODES[@]}"; do in_node "$m" "rustkube install-service" >"$O/$m-install-service.log" 2>&1 || { cat "$O/$m-install-service.log"; die "install-service $m"; }; done
voter_ready() { in_node "$1" "test -s /var/lib/rustkube/admin.kubeconfig && kubectl --kubeconfig /var/lib/rustkube/admin.kubeconfig --server https://$2:6443 --request-timeout=5s get --raw /readyz" >/dev/null 2>&1; }
for i in 0 1 2; do until_true 400 voter_ready "${NODES[$i]}" "${IPS[$i]}" || die "voter ${NODES[$i]} /readyz"; done
cp "$(root rkn1)/var/lib/rustkube/admin.kubeconfig" "$RK_KC"; chmod 0600 "$RK_KC"
CLUSTER=$(rk config view -o 'jsonpath={.contexts[0].context.cluster}')
rk config set-cluster "$CLUSTER" --server="https://${IPS[0]}:6443" >/dev/null
until_true 120 rk get --raw /readyz || die "admin kubeconfig from the runner"
in_node rkn1 "systemctl cat rustkube.service; systemctl show -p Environment rustkube.service" >"$O/voter-unit.txt" 2>&1 || true
set +e
# Lease holder identity is node-<raft id>-<node name>; only the Raft leader campaigns.
holder_idx() { local h; h=$(lease_h "$1"); [[ "$h" =~ ^node-([123])- ]] || return 1; echo $(( BASH_REMATCH[1] - 1 )); }
LIDX=""; for _ in $(seq 1 120); do LIDX=$(holder_idx kube-scheduler) && break; sleep 1; done
[ -n "$LIDX" ] || die "no voter holds Lease kube-system/kube-scheduler: '$(lease kube-scheduler)'"
WIDX=$(( (LIDX + 1) % 3 )); WK=${NODES[$WIDX]}; WIP=${IPS[$WIDX]}; L=${NODES[$LIDX]}
note "leader ${NODES[$LIDX]} (scheduler Lease '$(lease kube-scheduler)', controller-manager Lease '$(lease kube-controller-manager)'); worker on $WK -> its own follower voter $WIP"
rk config set-cluster "$CLUSTER" --server="https://$WIP:6443" >/dev/null

# ------------------------------------------------------------------------------------------------- worker
log "[2] worker: bootstrap-token agent on $WK"
R=$(root "$WK")
printf 'RUSTKUBE_AGENT_ARGS="%s"\n' "--server https://$WIP:6443 --ca-cert /etc/rustkube/pki/ca.crt --bootstrap-token $BT --node-name $WK --node-ip $WIP --cni-bin-dir /opt/rk-cni/bin" \
  >"$R/etc/rustkube/rustkube.env"; chmod 0600 "$R/etc/rustkube/rustkube.env"
in_node "$WK" "echo unused | install -m 0600 /dev/stdin /etc/rustkube/join-token; T=\$(mktemp -d)
  rustkube install-service --agent --join https://$WIP:6443 --unit-dir \$T --no-start >/dev/null 2>&1 || true
  test -s \$T/rustkube-agent.service && test -s \$T/rustkube-agent-rt.service
  install -m 0644 \$T/rustkube-agent.service \$T/rustkube-agent-rt.service /etc/systemd/system/
  install -d /etc/systemd/system/rustkube-agent.service.d
  printf '%s\n' '[Service]' 'EnvironmentFile=/etc/rustkube/rustkube.env' 'ExecStart=' 'ExecStart=/usr/local/bin/rustkube agent --data-dir /var/lib/rustkube-agent \$RUSTKUBE_AGENT_ARGS' \
    >/etc/systemd/system/rustkube-agent.service.d/rk-s49.conf
  systemctl daemon-reload; systemctl enable --quiet rustkube-agent-rt.service rustkube-agent.service
  systemctl start rustkube-agent-rt.service rustkube-agent.service" >"$O/$WK-install-agent.log" 2>&1 || { cat "$O/$WK-install-agent.log"; die "agent units $WK"; }
node_ready() { [ "$(rk get node "$1" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
until_true 400 node_ready "$WK" || die "worker $WK not Ready"

# ------------------------------------------------------------------------------------------------- hold webhook
log "[3] hold webhook on $HIP:$HPORT"
H=$W/hold
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=rks49-hold-ca -keyout "$H/ca.key" -out "$H/ca.crt" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >"$O/hold-cert.log" 2>&1 \
  && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$HIP" -keyout "$H/hold.key" -out "$H/hold.csr" >>"$O/hold-cert.log" 2>&1 \
  && printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' "$HIP" >"$H/hold.ext" \
  && openssl x509 -req -in "$H/hold.csr" -CA "$H/ca.crt" -CAkey "$H/ca.key" -CAcreateserial -days 1 -extfile "$H/hold.ext" -out "$H/hold.crt" >>"$O/hold-cert.log" 2>&1 \
  || die "hold webhook cert: $(tail -3 "$O/hold-cert.log")"
python3 -I "$HERE/hold.py" "$HIP" "$HPORT" "$H/hold.crt" "$H/hold.key" "$W/ctl" "$O/hold.jsonl" >"$O/hold.out" 2>&1 &
HOLD_PID=$!
until_true 30 curl -fsS --max-time 3 --cacert "$H/ca.crt" "https://$HIP:$HPORT/healthz" || die "hold webhook not serving: $(tail -c 300 "$O/hold.out")"
note "hold webhook reachable from $L: $(in_node "$L" "curl -sk --max-time 5 https://$HIP:$HPORT/healthz" 2>&1 | head -c 40)"
rk create namespace "$NS" >/dev/null && rk label namespace "$NS" rks49-hold=yes >/dev/null || die "namespace $NS"
CAB=$(base64 -w0 "$H/ca.crt")
rk apply -f - >"$O/webhook.txt" 2>&1 <<YAML
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: rks49-hold}
webhooks:
- name: hold.rks49.rustkube.test
  clientConfig: {url: "https://$HIP:$HPORT/validate", caBundle: "$CAB"}
  rules:
  - {apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods/binding], scope: Namespaced}
  - {apiGroups: [apps], apiVersions: [v1], operations: [UPDATE], resources: [deployments/status], scope: Namespaced}
  namespaceSelector: {matchLabels: {rks49-hold: "yes"}}
  failurePolicy: Fail
  sideEffects: None
  admissionReviewVersions: [v1]
  timeoutSeconds: 30
YAML
[ $? = 0 ] || die "webhook apply: $(tail -c 300 "$O/webhook.txt")"
sleep 5
mkpod() { rk apply -f - >>"$O/objects.txt" 2>&1 <<EOP
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 1
  containers: [{name: c, image: "$POD_IMAGE", command: ["sh", "-c", "exec sleep 1000000"]}]
EOP
}
mkdep() { rk apply -f - >>"$O/objects.txt" 2>&1 <<EOD
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1, namespace: $NS}
spec:
  replicas: 0
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1}}
    spec: {containers: [{name: c, image: "$POD_IMAGE", command: ["sh", "-c", "exec sleep 1000000"]}]}
EOD
}
seen() { grep -F "\"phase\": \"$1\"" "$O/hold.jsonl" 2>/dev/null | grep -F "\"name\": \"$2\"" | grep -qF "\"sub\": \"$3\""; }
bound() { [ "$(rk get pod -n "$NS" "$1" -o 'jsonpath={.spec.nodeName}' 2>/dev/null)" = "$WK" ]; }
dep_og() { rk get deployment -n "$NS" "$1" -o 'jsonpath={.status.observedGeneration}' 2>/dev/null; }
# warm-up (unarmed): the webhook must see the scheduler's binding and the controller's status write
mkpod warm-pod; mkdep warm-dep
until_true 90 seen pass warm-pod binding; WB=$?
until_true 90 seen pass warm-dep status; WS=$?
until_true 60 bound warm-pod
note "warm-up: webhook saw warm-pod binding: $([ $WB = 0 ] && echo yes || echo NO); warm-dep status: $([ $WS = 0 ] && echo yes || echo NO); warm-pod node '$(rk get pod -n "$NS" warm-pod -o 'jsonpath={.spec.nodeName}' 2>/dev/null)'"

# ------------------------------------------------------------------------------------------------- Ready sampler
sampler() { while [ ! -e "$W/ctl/stop-sampler" ]; do
    s=$("$W/kubectl" --kubeconfig "$RK_KC" --request-timeout=5s get node "$WK" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null) || s=ERR
    echo "$(date +%s) ${s:-EMPTY}" >>"$O/ready-samples.txt"; sleep 2; done; }
sampler & SAMPLER_PID=$!
T_LEG=$(date +%s)

# ------------------------------------------------------------------------------------------------- leg 1: hold, transfer, release
log "[4] leg 1: hold binding + status PUT, move both Leases to $STANDIN, release"
IFS='|' read -r S_H0 S_N0 _ <<<"$(lease kube-scheduler)"; IFS='|' read -r C_H0 C_N0 _ <<<"$(lease kube-controller-manager)"
T_ARM=$(now_ms); touch "$W/ctl/arm"
mkpod held-pod; mkdep held-dep
until_true 60 seen held held-pod binding; HB=$?
until_true 60 seen held held-dep status; HS=$?
P_RV0=$(rk get pod -n "$NS" held-pod -o 'jsonpath={.metadata.resourceVersion}{" "}{.spec.nodeName}' 2>/dev/null)
D_RV0=$(rk get deployment -n "$NS" held-dep -o 'jsonpath={.metadata.resourceVersion}{" "}{.status.observedGeneration}' 2>/dev/null)
NOWT=$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)
LP="{\"spec\":{\"holderIdentity\":\"$STANDIN\",\"acquireTime\":\"$NOWT\",\"renewTime\":\"$NOWT\",\"leaseDurationSeconds\":15}}"
rk patch lease -n kube-system kube-scheduler --type merge -p "$LP" >"$O/lease-patch.txt" 2>&1; PS=$?
rk patch lease -n kube-system kube-controller-manager --type merge -p "$LP" >>"$O/lease-patch.txt" 2>&1; PC=$?
T_REL=$(now_ms); touch "$W/ctl/release"
note "held: binding $([ $HB = 0 ] && echo yes || echo NO), status $([ $HS = 0 ] && echo yes || echo NO); pod 'rv nodeName'='$P_RV0'; dep 'rv og'='$D_RV0'; Lease patches rc $PS/$PC; released $(( T_REL - T_ARM )) ms after arming"
sleep 4
P_RV1=$(rk get pod -n "$NS" held-pod -o 'jsonpath={.metadata.resourceVersion}{" "}{.spec.nodeName}' 2>/dev/null)
D_RV1=$(rk get deployment -n "$NS" held-dep -o 'jsonpath={.metadata.resourceVersion}{" "}{.status.observedGeneration}' 2>/dev/null)
S_H1=$(lease_h kube-scheduler); C_H1=$(lease_h kube-controller-manager); T_SAMPLE=$(now_ms)
# replacement term: both Leases re-acquired by a voter (the stand-in is never renewed), then the held objects are written
reacq() { [[ "$(lease_h "$1")" =~ ^node-[123]- ]]; }
until_true 120 reacq kube-scheduler; RS=$?
until_true 120 reacq kube-controller-manager; RC=$?
until_true 120 bound held-pod; RB=$?
og_set() { [ -n "$(dep_og held-dep)" ] && [ "$(dep_og held-dep)" -ge 1 ]; }
until_true 120 og_set; RD=$?
sleep 5
python3 -I "$HERE/audit_pick.py" "$NS" "$T_ARM" "${AUD_ARGS[@]}" >"$O/leg1-audit.txt" 2>&1
grep -E '^(SUM|NOTE)' "$O/leg1-audit.txt" | head -3 | sed 's/^/NOTE audit /' | tee -a "$O/cases.txt"
# stale = a 2xx write of a held object audited before T_SAMPLE, when the stand-in was verified still holding both Leases
stale_2xx() { awk -v k="$1" -v n="$2" -v t="$T_SAMPLE" '$1 == "REC" && $3 ~ /^2/ && $5 == k && $6 == n && $7 + 0 < t + 0 { c++ } END { print c + 0 }' "$O/leg1-audit.txt"; }
first_rec() { awk -v k="$1" -v n="$2" -v c="$3" -v t="$T_SAMPLE" '$1 == "REC" && $5 == k && $6 == n && $3 ~ c && $7 + 0 < t + 0 { print; exit }' "$O/leg1-audit.txt" | cut -c1-420; }
ans() { grep -F '"phase": "answered"' "$O/hold.jsonl" | grep -F "\"name\": \"$1\"" | grep -F '"held_s"' | awk 'BEGIN{ORS=" "} {print}' | grep -oE '"(delivered|held_s|capped)": [a-z0-9.]+' | tr '\n' ' '; }
SB=$(stale_2xx pods/binding held-pod); SD=$(stale_2xx deployments/status held-dep)
w="held binding (webhook) $([ $HB = 0 ] && echo yes || echo NO); 4 s after release with scheduler Lease holder '$S_H1': pod rv/node '$P_RV1' (at hold '$P_RV0'); 2xx bindings audited while the stand-in held: $SB"
if [ $HB != 0 ] || [ $PS != 0 ]; then case_line s49_fence_stale_binding_rejected FAIL "setup: $w; Lease patch rc $PS"
elif [ "$S_H1" != "$STANDIN" ]; then case_line s49_fence_stale_binding_rejected FAIL "$w (stand-in no longer holding at the sample: replacement too early to judge)"
elif [ "$P_RV1" = "$P_RV0" ] && [ -z "$(echo "$P_RV1" | cut -s -d' ' -f2)" ] && [ "$SB" = 0 ]; then case_line s49_fence_stale_binding_rejected PASS "$w"
else case_line s49_fence_stale_binding_rejected FAIL "$w"; fi
w="held status PUT (webhook) $([ $HS = 0 ] && echo yes || echo NO); 4 s after release with controller-manager Lease holder '$C_H1': deployment rv/observedGeneration '$D_RV1' (at hold '$D_RV0'); 2xx status writes audited while the stand-in held: $SD"
if [ $HS != 0 ] || [ $PC != 0 ]; then case_line s49_fence_stale_status_patch_rejected FAIL "setup: $w; Lease patch rc $PC"
elif [ "$C_H1" != "$STANDIN" ]; then case_line s49_fence_stale_status_patch_rejected FAIL "$w (stand-in no longer holding at the sample)"
elif [ "$D_RV1" = "$D_RV0" ] && [ "$SD" = 0 ]; then case_line s49_fence_stale_status_patch_rejected PASS "$w"
else case_line s49_fence_stale_status_patch_rejected FAIL "$w"; fi
for k in binding:pods/binding:held-pod status:deployments/status:held-dep; do
  c=s49_fence_conflict_audit_${k%%:*}; r=${k#*:}; n=${r#*:}; r=${r%%:*}
  q=$(first_rec "$r" "$n" '^409$'); o=$(first_rec "$r" "$n" '^[0-9]+$')
  if [ -n "$q" ]; then case_line "$c" PASS "held $r $n released after the Lease moved: 409 audited: $q"
  elif [ -z "$o" ]; then case_line "$c" INFO "NOT_DETERMINISTIC: no audit record of held $r $n between arm and 4 s after release (request dropped at term drain, nothing completed through the pipeline; hold answer: $(ans "$n"))"
  else case_line "$c" FAIL "held $r $n: first audited record is not 409: $o"; fi
done
q=$(awk -v t="$T_SAMPLE" '$1 == "REC" && $3 ~ /^2/ && $5 == "pods/binding" && $6 == "held-pod" && $7 + 0 >= t + 0 { print; exit }' "$O/leg1-audit.txt" | cut -c1-360)
w="Leases re-acquired (holder|transitions|rv): scheduler '$(lease kube-scheduler)' (before the transfer '$S_H0|$S_N0') rc $RS, controller-manager '$(lease kube-controller-manager)' (before '$C_H0|$C_N0') rc $RC; held-pod bound to '$(rk get pod -n "$NS" held-pod -o 'jsonpath={.spec.nodeName}' 2>/dev/null)' rc $RB; held-dep observedGeneration '$(dep_og held-dep)' rc $RD; binding 2xx audit: ${q:-none}"
[ $RS = 0 ] && [ $RC = 0 ] && [ $RB = 0 ] && [ $RD = 0 ] && case_line s49_replacement_holder_writes PASS "$w" || case_line s49_replacement_holder_writes FAIL "$w"
note "hold answers: held-pod $(ans held-pod); held-dep $(ans held-dep)"

# ------------------------------------------------------------------------------------------------- leg 1b: true failover
log "[5] leg 1b: stop the leader voter's rustkube.service"
rk delete validatingwebhookconfiguration rks49-hold >/dev/null 2>&1
LIDX2=$(holder_idx kube-scheduler); IFS='|' read -r S_H2 S_N2 _ <<<"$(lease kube-scheduler)"
if [ -z "$LIDX2" ] || [ "$LIDX2" = "$WIDX" ]; then
  case_line s49_failover_new_holder_schedules INFO "NOT_COVERED: scheduler Lease holder '$S_H2' is the worker's own voter (or none); stopping it would remove the worker's API endpoint"
  FO=no
else
  FO=yes; L2=${NODES[$LIDX2]}; T_STOP=$(date +%s)
  in_node "$L2" "systemctl stop rustkube.service" >"$O/failover-stop.txt" 2>&1
  moved() { local h; h=$(lease_h kube-scheduler); [[ "$h" =~ ^node-[123]- ]] && [ "$h" != "$S_H2" ]; }
  until_true 180 moved; FM=$?; T_MOVED=$(date +%s)
  mkpod fo-pod; until_true 120 bound fo-pod; FB=$?
  w="stopped $L2 (holder '$S_H2' transitions ${S_N2:-0}); scheduler Lease -> '$(lease kube-scheduler)' after $(( T_MOVED - T_STOP )) s (rc $FM); controller-manager Lease '$(lease kube-controller-manager)'; fo-pod bound to '$(rk get pod -n "$NS" fo-pod -o 'jsonpath={.spec.nodeName}' 2>/dev/null)' (rc $FB)"
  [ $FM = 0 ] && [ $FB = 0 ] && case_line s49_failover_new_holder_schedules PASS "$w" || case_line s49_failover_new_holder_schedules FAIL "$w"
  sleep 20
fi
touch "$W/ctl/stop-sampler"; sleep 3; kill "$SAMPLER_PID" 2>/dev/null; SAMPLER_PID=""
T_END=$(date +%s)
read -r ST SN SE <<<"$(awk -v a="$T_LEG" -v b="$T_END" '$1 >= a && $1 <= b { if ($2 == "True") t++; else if ($2 == "ERR") e++; else n++ } END { print t + 0, n + 0, e + 0 }' "$O/ready-samples.txt" 2>/dev/null)"
BADS=$(awk -v a="$T_LEG" '$1 >= a && $2 != "True" && $2 != "ERR" { print $1 ":" $2 }' "$O/ready-samples.txt" 2>/dev/null | head -5 | tr '\n' ' ')
w="worker $WK Ready sampled every 2 s over $(( T_END - T_LEG )) s (Lease transfer + $([ $FO = yes ] && echo "stop of the leader voter" || echo "no voter stop")): True $ST, not-True $SN ${BADS:+($BADS)}, kubectl error $SE"
if [ "${SN:-1}" = 0 ] && [ "${ST:-0}" -ge 10 ] && [ "${SE:-0}" -le $(( ${ST:-0} / 4 )) ]; then
  if [ $FO = yes ]; then case_line s49_failover_worker_ready PASS "$w"; else case_line s49_failover_worker_ready INFO "NOT_COVERED (no voter stop): $w"; fi
else case_line s49_failover_worker_ready FAIL "$w"; fi
if [ $FO = yes ]; then
  in_node "$L2" "systemctl start rustkube.service" >>"$O/failover-stop.txt" 2>&1
  until_true 300 voter_ready "$L2" "${IPS[$LIDX2]}" || note "restarted voter $L2 not ready within 300 s"
fi

# ------------------------------------------------------------------------------------------------- leg 2: release service refusal + healthy start
VI=$LIDX; [ "$VI" = "$WIDX" ] && VI=$(( (WIDX + 1) % 3 )); V=${NODES[$VI]}; VIP=${IPS[$VI]}
log "[6] leg 2: $V rustkube.service with /etc/rustkube/pki/sa.key removed"
until_true 300 voter_ready "$V" "$VIP" || note "$V not ready before leg 2"
T2=$(date +%s)
in_node "$V" "systemctl stop rustkube.service; mv /etc/rustkube/pki/sa.key /var/tmp/rks49-sa.key.aside
  systemctl reset-failed rustkube.service 2>/dev/null || true; systemctl start rustkube.service" >"$O/leg2.txt" 2>&1
refused() { in_node "$V" "systemctl show -p ExecMainStatus --value rustkube.service" 2>/dev/null | grep -qvx 0; }
until_true 60 refused; RF=$?
SHOW=$(in_node "$V" "systemctl show -p ExecMainStatus -p ExecMainCode -p ActiveState -p SubState -p Result -p NRestarts rustkube.service" 2>/dev/null | tr '\n' ' ')
in_node "$V" "systemctl stop rustkube.service; journalctl -u rustkube.service --since @$T2 --no-pager -o cat | tail -c 200000" >"$O/leg2-refusal-journal.txt" 2>&1
ENVLOG=$(in_node "$V" "{ systemctl show -p Environment --value rustkube.service; cat /etc/rustkube/rustkube.env 2>/dev/null; grep -i log /etc/rustkube/config.yaml; } | grep -ci -E 'RUST_LOG|log-level|verbos'" 2>/dev/null)
DL=$(grep -F 'require the provisioned shared cluster PKI' "$O/leg2-refusal-journal.txt" | head -1 | cut -c1-520)
EST=$(echo "$SHOW" | grep -oE 'ExecMainStatus=[0-9]+' | cut -d= -f2)
w="$V unit (log-level settings in unit env/env file/config: ${ENVLOG:-0}): $SHOW; journal: ${DL:-<no diagnosis line>}"
if [ $RF = 0 ] && [ "${EST:-0}" != 0 ] && [ -n "$DL" ] && echo "$DL" | grep -qF 'ha-pki --out' && echo "$DL" | grep -qE 'missing: .*sa\.key'; then
  case_line s49_service_pki_refusal_diagnosed PASS "$w"
else case_line s49_service_pki_refusal_diagnosed FAIL "$w (want nonzero ExecMainStatus + diagnosis with 'ha-pki --out' hint and 'missing: sa.key')"; fi
in_node "$V" "install -m 0600 /var/tmp/rks49-sa.key.aside /etc/rustkube/pki/sa.key && rm -f /var/tmp/rks49-sa.key.aside
  systemctl reset-failed rustkube.service 2>/dev/null || true; systemctl start rustkube.service" >>"$O/leg2.txt" 2>&1
T3=$(now_ms)
until_true 300 voter_ready "$V" "$VIP"; VR=$?
VK() { "$W/kubectl" --kubeconfig "$RK_KC" --request-timeout=20s --server "https://$VIP:6443" "$@"; }
VK get namespaces >/dev/null 2>&1; VK create configmap -n "$NS" s49-after-restart --from-literal=k=v >/dev/null 2>&1
mkpod ev-pod; until_true 120 bound ev-pod
sleep 10
AUD=$(python3 -I -c 'import json, sys
t, n, q = int(sys.argv[2]), 0, ""
try:
    for l in open(sys.argv[1], encoding="utf-8", errors="replace"):
        try: r = json.loads(l)
        except ValueError: continue
        if isinstance(r, dict) and int(r.get("timestampUnixMs") or 0) >= t:
            n += 1; q = q or json.dumps(r, separators=(",", ":"), sort_keys=True)[:300]
except OSError: pass
print(n, q)' "$(root "$V")/var/lib/rustkube/audit.jsonl" "$T3" 2>&1)
EVJ=$(VK get events -A -o 'jsonpath={range .items[*]}{.metadata.creationTimestamp}{" "}{.reason}{"\n"}{end}' 2>/dev/null)
T3S=$(date -u -d "@$(( T3 / 1000 ))" +%FT%TZ)
EVN=$(echo "$EVJ" | grep -c .); EVNEW=$(echo "$EVJ" | awk -v t="$T3S" '$1 >= t' | grep -c .)
w="$V restarted with sa.key restored: /readyz rc $VR; audit records since restart ${AUD%% *} (first: ${AUD#* }); Events via $V: $EVN total, $EVNEW created since restart ($(echo "$EVJ" | awk -v t="$T3S" '$1 >= t {print $2}' | sort | uniq -c | awk '{print $2"x"$1}' | head -6 | tr '\n' ' '))"
[ $VR = 0 ] && [ "${AUD%% *}" -ge 1 ] 2>/dev/null && [ "$EVN" -ge 1 ] && [ "$EVNEW" -ge 1 ] \
  && case_line s49_service_healthy_audit_and_events PASS "$w" || case_line s49_service_healthy_audit_and_events FAIL "$w"
log "done: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL, $(grep -c ' INFO ' "$O/cases.txt" || true) INFO"
exit 0
