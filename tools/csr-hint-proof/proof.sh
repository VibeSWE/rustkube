#!/usr/bin/env bash
# F-257 / F-260 release-binary proof (Astra rc9 check 1): a joined worker whose kubelet-serving CSR is
# left PENDING (never approved), on two nspawn nodes of tools/multinode-quickstart/setup-nodes.sh
# (RK_NSPAWN_NODES="rkA rkB"), run on the host as the driver user:
#   rkA  $NET.11  single-node `rustkube server` (workers join with a bootstrap token)
#   rkB  $NET.12  worker `rustkube agent`, its serving CSR pending, one pod on it
# Three ServiceAccount pod-log/exec readers (real bound tokens, the public HTTPS listener):
#   r-none   pods/log + pods/exec, no CSR read
#   r-other  the same + `get` on a different CSR name only
#   r-match  the same + `get` on the worker's pending CSR
# Checks: discovery (/api/v1, /apis/certificates.k8s.io/v1); direct named-CSR GET 403 / 403 / 200; pod
# log GET and a normal exec (WebSocket) request: 502 `error dialing backend` for all three, the CSR name
# and state ONLY for r-match, each answered within 3 s; the CSR stays pending. Populated collection:
# POPULATE (default 2000) extra kubelet-serving CSRs for another subject (each one decoded and its PEM
# subject parsed by the hint lookup); the 502 stays prompt and r-none still sees no detail. Times are
# recorded as TIMES lines (baseline vs populated, per caller). The F-260 deadline inside the lookup (a
# delayed list) cannot be forced on release bytes; it is unit-tested (node_proxy csr_hint_tests).
# EXPECT=pass (default) needs every check PASS. EXPECT=fail is the negative control (a pre-F-257
# binary): it succeeds only when the preconditions PASS and LOG_r-none + EXEC_r-none FAIL (the leak).
# Env: KIT (bin/rustkube [+ bin/SHA256SUMS] and kubectl), RK_NSPAWN_NET, RC_BIN_SHA256 (enforced when
# set), EXPECT, POPULATE.
# Output: $KIT/csr-hint-report.txt ("CHECK <name> PASS|FAIL <detail>", "TIMES ...", last line
# CSR_HINT_PROOF_RESULT) and $KIT/logs/.
set -uo pipefail
KIT=${KIT:?set KIT to the kit directory}
NET=${RK_NSPAWN_NET:-10.77.0}
EXPECT=${EXPECT:-pass}
POPULATE=${POPULATE:-2000}
[[ "$POPULATE" =~ ^[0-9]+$ ]] || { echo "bad POPULATE"; exit 2; }
B=$KIT/bin/rustkube
REPORT=$KIT/csr-hint-report.txt
IMG_BB=registry.k8s.io/e2e-test-images/busybox:1.36.1-1
V=$NET.11   # rkB is $NET.12 (setup-nodes.sh numbering)
API=https://$V:6443
TOKEN="csrhnt.$(openssl rand -hex 8)"
EXPECTED_CHECKS=19
PRE="SERVER_READY WORKER_READY SERVING_CSR_PENDING POD_RUNNING CSR_GET_r-none"
FAILS=0
on() { local n=$1; shift; timeout 200 ssh -o BatchMode=yes -o ConnectTimeout=10 "$n" "$@"; }
k() { timeout 120 "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --request-timeout=60s "$@"; }
step() { echo; echo "=== $(date -u +%T) $*"; }
check() { local n=$1 r=$2; shift 2; echo "CHECK $n $r $*" | tee -a "$REPORT"; [ "$r" = PASS ] || FAILS=$((FAILS + 1)); }
pass_if() { local n=$1 d=$2; shift 2; if "$@"; then check "$n" PASS "$d"; else check "$n" FAIL "$d"; fi; }
waitfor() { local end=$((SECONDS + $1)); shift; while :; do "$@" >/dev/null 2>&1 && return 0; [ "$SECONDS" -ge "$end" ] && return 1; sleep 2; done; }
# req <who> <path> [curl args...]: who = admin or a token file; prints "<code> <seconds>", body in $KIT/body.
req() {
  local who=$1 path=$2; shift 2
  local auth=(--cert "$KIT/admin.crt" --key "$KIT/admin.key")
  [ "$who" = admin ] || auth=(-H "Authorization: Bearer $(cat "$who")")
  curl -sS --http1.1 --max-time 30 --cacert "$KIT/ca.crt" "${auth[@]}" -o "$KIT/body" \
    -w '%{http_code} %{time_total}' "$@" "$API$path" 2>/dev/null || echo "000 30"
}
WS=(-H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13"
    -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Sec-WebSocket-Protocol: v5.channel.k8s.io")
msg() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("message",""))' "$KIT/body" 2>/dev/null | tr '\n' ' '; }
finish() {
  step "collect logs"
  mkdir -p "$KIT/logs"
  for M in rkA rkB; do
    for f in rk-server rk-agent rk-rt; do
      sudo test -f "/var/lib/machines/$M/var/log/$f.log" && sudo cat "/var/lib/machines/$M/var/log/$f.log" | tee "$KIT/logs/$M-$f.log" >/dev/null
    done
  done
  { k get nodes -o wide; k get pods -A -o wide; k get csr | head -n 20; k get events -A; } > "$KIT/logs/k.txt" 2>&1
  local total pre=0 c graded
  total=$(grep -c '^CHECK ' "$REPORT")
  echo "CHECKS total=$total expected=$EXPECTED_CHECKS" | tee -a "$REPORT"
  if [ "$EXPECT" = fail ]; then
    for c in $PRE; do grep -q "^CHECK $c PASS" "$REPORT" && pre=$((pre + 1)); done
    # Red only for the leak itself (a slow or non-502 answer is not the control's red).
    graded=$(grep -cE '^CHECK (LOG|EXEC)_r-none FAIL code=502 .* hint=yes ' "$REPORT")
    if [ "$pre" = "$(wc -w <<<"$PRE")" ] && [ "$graded" = 2 ]; then
      echo "CSR_HINT_PROOF_RESULT CONTROL_RED (LOG_r-none + EXEC_r-none leaked as required; preconditions $pre/$(wc -w <<<"$PRE"))" | tee -a "$REPORT"; exit 0
    fi
    echo "CSR_HINT_PROOF_RESULT CONTROL_NOT_RED (preconditions $pre/$(wc -w <<<"$PRE"), r-none leak checks failed: $graded/2)" | tee -a "$REPORT"; exit 1
  fi
  [ "$total" = "$EXPECTED_CHECKS" ] || FAILS=$((FAILS + 1))
  if [ "$FAILS" = 0 ]; then echo "CSR_HINT_PROOF_RESULT PASS fails=0 checks=$total/$EXPECTED_CHECKS" | tee -a "$REPORT"; exit 0; fi
  echo "CSR_HINT_PROOF_RESULT FAIL fails=$FAILS checks=$total/$EXPECTED_CHECKS" | tee -a "$REPORT"; exit 1
}

: > "$REPORT"
SHA=$(sha256sum "$B" | cut -c1-64)
echo "CSR_HINT_PROOF bin_sha256=$SHA expect=$EXPECT populate=$POPULATE started=$(date -u +%FT%TZ) run=${RUN_URL:-local}" | tee -a "$REPORT"
if [ -n "${RC_BIN_SHA256:-}" ]; then
  pass_if BIN_HASH "expected=$RC_BIN_SHA256" [ "$SHA" = "$RC_BIN_SHA256" ]
elif [ -f "$KIT/bin/SHA256SUMS" ]; then
  pass_if BIN_HASH "SHA256SUMS" grep -q "^$SHA  rustkube\$" "$KIT/bin/SHA256SUMS"
else
  check BIN_HASH FAIL "no RC_BIN_SHA256 and no SHA256SUMS"
fi
for M in rkA rkB; do sudo install -m 0755 "$B" "/var/lib/machines/$M/usr/local/bin/rustkube"; done

step "server rkA"
R=/var/lib/machines/rkA
sudo install -d -m 0700 "$R/etc/rustkube"
printf '%s\n' "$TOKEN" | sudo tee "$R/etc/rustkube/bootstrap-tokens" >/dev/null
sudo chmod 0600 "$R/etc/rustkube/bootstrap-tokens"
on rkA "sudo -n bash -c 'rm -rf /var/lib/rustkube; setsid -f /usr/local/bin/rustkube server --advertise-host $V --bootstrap-token-file /etc/rustkube/bootstrap-tokens > /var/log/rk-server.log 2>&1 < /dev/null'"
waitfor 120 sudo test -s "$R/var/lib/rustkube/admin.kubeconfig"
( umask 077; sudo cat "$R/var/lib/rustkube/admin.kubeconfig" | tee "$KIT/admin.kubeconfig" >/dev/null )
kv() { k config view --raw -o jsonpath="{.$1}" | base64 -d; }
kv 'clusters[0].cluster.certificate-authority-data' > "$KIT/ca.crt"
kv 'users[0].user.client-certificate-data' > "$KIT/admin.crt"
( umask 077; kv 'users[0].user.client-key-data' > "$KIT/admin.key" )
readyz_ok() { [ "$(k get --raw /readyz 2>/dev/null)" = ok ]; }
waitfor 120 readyz_ok
pass_if SERVER_READY "readyz" readyz_ok
readyz_ok || { on rkA 'sudo -n tail -n 20 /var/log/rk-server.log'; finish; }

step "worker rkB (its serving CSR is never approved)"
sudo install -m 0644 "$KIT/ca.crt" /var/lib/machines/rkB/etc/rustkube-ca.crt
on rkB "sudo -n bash -c 'rm -rf /var/lib/rustkube-agent /run/rustkube; mkdir -p /var/lib/rustkube-agent/kubelet/pods /var/lib/rustkube-agent/logs; install -d -m 0700 /run/rustkube
setsid -f /usr/local/bin/rustkube __anchor --socket @rk-csrh-anchor -- /usr/local/bin/rustkube __rt --anchor @rk-csrh-anchor --run-dir /run/rustkube --launch /usr/local/bin/rustkube --log-root /var/lib/rustkube-agent/logs --volume-root /var/lib/rustkube-agent/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube > /var/log/rk-rt.log 2>&1 < /dev/null'"
waitfor 30 on rkB 'sudo -n test -S /run/rustkube/rt.sock' || echo "WARN: rkB rt.sock not up"
on rkB "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube agent --server $API --ca-cert /etc/rustkube-ca.crt --bootstrap-token $TOKEN --node-name rkb > /var/log/rk-agent.log 2>&1 < /dev/null'"
node_ready() { [ "$(k get node rkb -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
waitfor 240 node_ready
pass_if WORKER_READY "rkb Ready" node_ready
node_ready || { on rkB 'sudo -n tail -n 20 /var/log/rk-agent.log'; finish; }
serving_csr() {
  k get csr -o jsonpath='{range .items[?(@.spec.signerName=="kubernetes.io/kubelet-serving")]}{.metadata.name} {.spec.username} {.status.certificate}{"\n"}{end}' |
    awk '$2 == "system:node:rkb" {print $1, ($3 == "" ? "pending" : "issued")}' | tail -n 1
}
waitfor 120 eval '[ -n "$(serving_csr)" ]'
read -r CSR CSTATE <<<"$(serving_csr)"
approved() { k get csr "$CSR" -o jsonpath='{.status.conditions[*].type}' 2>/dev/null | grep -qw Approved; }
pending() { [ -n "${CSR:-}" ] && [ "$(serving_csr)" = "$CSR pending" ] && ! approved; }
pass_if SERVING_CSR_PENDING "csr=${CSR:-none} state=${CSTATE:-none}" pending
[ -n "${CSR:-}" ] || finish

step "pod on rkb"
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: held, namespace: default}
spec:
  nodeName: rkb
  terminationGracePeriodSeconds: 1
  containers: [{name: c, image: $IMG_BB, command: [sleep, "3600"]}]
YAML
running() { [ "$(k get pod held -o jsonpath='{.status.phase}' 2>/dev/null)" = Running ]; }
waitfor 240 running
pass_if POD_RUNNING "default/held on rkb: $(k get pod held -o jsonpath='{.status.phase}' 2>/dev/null)" running

step "readers (ServiceAccount tokens) + RBAC"
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: r-none, namespace: default}}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: r-other, namespace: default}}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: r-match, namespace: default}}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: pod-streamer, namespace: default}
  rules:
  - {apiGroups: [""], resources: [pods], verbs: [get]}
  - {apiGroups: [""], resources: [pods/log], verbs: [get]}
  - {apiGroups: [""], resources: [pods/exec], verbs: [get, create]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: pod-streamer, namespace: default}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: pod-streamer}
  subjects:
  - {kind: ServiceAccount, name: r-none, namespace: default}
  - {kind: ServiceAccount, name: r-other, namespace: default}
  - {kind: ServiceAccount, name: r-match, namespace: default}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: csr-get-other}
  rules: [{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests], verbs: [get], resourceNames: [csr-not-this-one]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: csr-get-match}
  rules: [{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests], verbs: [get], resourceNames: [$CSR]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: csr-get-other}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: csr-get-other}
  subjects: [{kind: ServiceAccount, name: r-other, namespace: default}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: csr-get-match}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: csr-get-match}
  subjects: [{kind: ServiceAccount, name: r-match, namespace: default}]
YAML
READERS="r-none r-other r-match"
for r in $READERS; do
  ( umask 077; k create token "$r" --duration=2h > "$KIT/$r.token" ) || echo "WARN: no token for $r"
done
rbac_live() { [ "$(req "$KIT/r-match.token" "/apis/certificates.k8s.io/v1/certificatesigningrequests/$CSR" | cut -d' ' -f1)" = 200 ]; }
waitfor 30 rbac_live

d1=$(req "$KIT/r-none.token" /api/v1 | cut -d' ' -f1); d2=$(req "$KIT/r-none.token" /apis/certificates.k8s.io/v1 | cut -d' ' -f1)
both_200() { [ "$d1" = 200 ] && [ "$d2" = 200 ]; }
pass_if DISCOVERY "/api/v1=$d1 /apis/certificates.k8s.io/v1=$d2 (as r-none)" both_200

LOGP=/api/v1/namespaces/default/pods/held/log
EXECP="/api/v1/namespaces/default/pods/held/exec?command=true&stdout=true"
# graded <check> <reader> <want_hint yes|no> <code> <secs>: 502 + `error dialing backend`, hint only when wanted, < 3 s.
graded() {
  local n=$1 r=$2 want=$3 code=$4 secs=$5 m hint=no ok=1
  m=$(msg)
  grep -qF "$CSR" <<<"$m" && hint=yes
  [ "$code" = 502 ] || ok=0
  [[ "$m" == "error dialing backend"* ]] || ok=0
  if [ "$want" = yes ]; then
    grep -qF "kubelet serving certificate for node \"rkb\" not approved (CSR $CSR pending" <<<"$m" || ok=0
  else
    [ "$hint" = no ] || ok=0
    grep -qE 'kubelet serving certificate for node|not approved|certificate approve' <<<"$m" && ok=0
  fi
  awk -v s="$secs" 'BEGIN { exit !(s < 3) }' || ok=0
  if [ $ok = 1 ]; then check "$n" PASS "code=$code t=${secs}s hint=$hint: $m"; else check "$n" FAIL "code=$code t=${secs}s hint=$hint (want $want): $m"; fi
}
BASE=""
for r in $READERS; do
  want_get=403; want_hint=no
  [ "$r" = r-match ] && { want_get=200; want_hint=yes; }
  g=$(req "$KIT/$r.token" "/apis/certificates.k8s.io/v1/certificatesigningrequests/$CSR" | cut -d' ' -f1)
  pass_if "CSR_GET_$r" "direct GET csr/$CSR = $g (want $want_get)" [ "$g" = "$want_get" ]
  read -r c t <<<"$(req "$KIT/$r.token" "$LOGP")"; graded "LOG_$r" "$r" $want_hint "$c" "$t"; BASE="$BASE log:$r=$t"
  read -r c t <<<"$(req "$KIT/$r.token" "$EXECP" "${WS[@]}")"; graded "EXEC_$r" "$r" $want_hint "$c" "$t"; BASE="$BASE exec:$r=$t"
done
for _ in 1 2 3; do read -r c t <<<"$(req admin "$LOGP")"; BASE="$BASE log:admin=$t/$(grep -qF "$CSR" <<<"$(msg)" && echo hint || echo generic)"; done
echo "TIMES baseline$BASE" | tee -a "$REPORT"

step "populated collection: $POPULATE kubelet-serving CSRs of another subject"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null \
  -subj "/O=system:nodes/CN=system:node:csr-hint-load" -out "$KIT/load.csr" 2>/dev/null
python3 -I - "$KIT/load.csr" "$POPULATE" > "$KIT/load.json" <<'PY'
import base64, json, sys
req = base64.b64encode(open(sys.argv[1], "rb").read()).decode()
items = [{"apiVersion": "certificates.k8s.io/v1", "kind": "CertificateSigningRequest",
          "metadata": {"name": f"csr-hint-load-{i:05d}"},
          "spec": {"request": req, "signerName": "kubernetes.io/kubelet-serving",
                   "usages": ["digital signature", "server auth"]}} for i in range(int(sys.argv[2]))]
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
PY
t0=$SECONDS
timeout 1200 "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --request-timeout=60s create -f "$KIT/load.json" >/dev/null 2>"$KIT/logs-load.err"
n=$(k get csr -o name 2>/dev/null | grep -c 'csr-hint-load-')
pass_if POPULATED_CREATED "$n/$POPULATE load CSRs in $((SECONDS - t0)) s" [ "$n" = "$POPULATE" ]
POP=""; ok=1; leak=0
for _ in 1 2 3 4 5; do
  read -r c t <<<"$(req admin "$LOGP")"; POP="$POP log:admin=$t/$(grep -qF "$CSR" <<<"$(msg)" && echo hint || echo generic)"
  [ "$c" = 502 ] || ok=0; awk -v s="$t" 'BEGIN { exit !(s < 3) }' || ok=0
done
for r in $READERS; do
  read -r c t <<<"$(req "$KIT/$r.token" "$LOGP")"; m=$(msg); POP="$POP log:$r=$t"
  [ "$c" = 502 ] || ok=0; awk -v s="$t" 'BEGIN { exit !(s < 3) }' || ok=0
  if [ "$r" != r-match ] && { grep -qF "$CSR" <<<"$m" || grep -q 'kubelet serving certificate for node' <<<"$m"; }; then leak=1; fi
done
echo "TIMES populated(n=$n)$POP" | tee -a "$REPORT"
pass_if POPULATED_PROMPT "every 502 within 3 s with $n extra CSRs:$POP" [ $ok = 1 ]
pass_if POPULATED_NO_LEAK "r-none / r-other still see no CSR detail" [ $leak = 0 ]
pass_if SERVING_CSR_STILL_PENDING "csr=$CSR $(serving_csr)" pending
finish
