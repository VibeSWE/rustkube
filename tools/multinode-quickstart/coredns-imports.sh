#!/usr/bin/env bash
# CoreDNS K3s-style import fixture (F-250 / F-259; Astra rc9 verifier check 3), run on the host as the driver
# user AFTER proof.sh, on the cluster it leaves running (HA voters rkA-rkC + workers rkD/rkE, single-node rkF).
# Real CoreDNS (the add-on image) serves a K3s-migrated layout: the Corefile gains a top-level
# `import $DIR/*.server` and the Deployment mounts the optional ConfigMap kube-system/coredns-custom at $DIR.
# DIR is K3s's own /etc/coredns/custom, nested inside the read-only /etc/coredns ConfigMap mount (F-265: before
# e7c63653 rustkube-rt could not create that mount point, "mkdirat mount target: Read-only file system", and the
# CoreDNS pod never started); CDI_K3S_NESTED=0 uses a non-nested /etc/coredns-custom instead (RustKube's
# publication follows either mount the same way). Its a.server is a forward-only `cluster.local:53` block that shadows the cluster domain;
# its b.server has a nested `import` (which RustKube does not follow) and an unrelated block.
# For the HA cluster (publication on a controller-manager term change: the lease holder is stopped, then
# restarted) and the single-node server (publication at startup: the server is restarted), each:
#   *_SHADOW_REAL         a pod's `nslookup kubernetes.default.svc.cluster.local` fails: CoreDNS really routes the
#                         name to the shadowing block (the evidence the shadow is real, not modelled);
#   *_FIRST_PUB_REFUSED   with kube-system/rustkube-node-config deleted first (a first publication), the shadowed
#                         domain is NOT published (F-259 / rc9 RC9-01: the unfollowable nested import in b.server
#                         must not drop the readable shadow in a.server);
#   *_FIRST_PUB_EVENT     the Warning Event coredns.rk-corefile-routing-unchecked names the nested import;
#   *_UNSHADOWED_CONFIRMED  coredns-custom deleted, CoreDNS restarted, next term / start: cluster.local published
#                         and a pod resolves kubernetes.default.svc.cluster.local.
# HA also: ORDINARY_CUSTOM_GET_403 / ORDINARY_EVENT_POST_403: a client without the add-on grants
# (system:serviceaccount:default:default, impersonated) gets 403 for GET kube-system/coredns-custom and a
# dry-run core Event POST in kube-system.
# Env: KIT (as proof.sh: kubectl, admin.kubeconfig, sn.kubeconfig), RK_NSPAWN_NET.
# Output: $KIT/coredns-imports-report.txt ("CHECK <name> PASS|FAIL <detail>", last line COREDNS_IMPORTS_RESULT)
# and $KIT/logs/coredns-imports/; exit 0 only when every check passed.
set -uo pipefail
KIT=${KIT:?set KIT to the kit directory}
NET=${RK_NSPAWN_NET:-10.77.0}
REPORT=$KIT/coredns-imports-report.txt
LOGS=$KIT/logs/coredns-imports
IMG_BB=registry.k8s.io/e2e-test-images/busybox:1.36.1-1
V1=$NET.11; V2=$NET.12; V3=$NET.13; SN=$NET.16
IC="1=$V1:2380,2=$V2:2380,3=$V3:2380"
VOTERS=(rkA rkB rkC)
EXPECTED_CHECKS=10
FAILS=0
EV=coredns.rk-corefile-routing-unchecked
DIR=/etc/coredns/custom; [ "${CDI_K3S_NESTED:-1}" = 0 ] && DIR=/etc/coredns-custom
on() { local n=$1; shift; ssh -o BatchMode=yes -o ConnectTimeout=10 "$n" "$@"; }
API=""
k() { "$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --request-timeout=20s ${API:+--server "https://$API:6443"} "$@"; }
ks() { "$KIT/kubectl" --kubeconfig "$KIT/sn.kubeconfig" --request-timeout=20s "$@"; }
step() { echo; echo "=== $(date -u +%T) $*"; }
check() { local n=$1 r=$2; shift 2; echo "CHECK $n $r $*" | tee -a "$REPORT"; [ "$r" = PASS ] || FAILS=$((FAILS + 1)); }
pass_if() { local n=$1 d=$2; shift 2; if "$@"; then check "$n" PASS "$d"; else check "$n" FAIL "$d"; fi; }
waitfor() { local t=$1 i; shift; for ((i = 0; i < t; i += 2)); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
finish() {
  step "collect logs"
  local total M f r
  total=$(grep -c '^CHECK ' "$REPORT")
  echo "CHECKS total=$total expected=$EXPECTED_CHECKS" | tee -a "$REPORT"
  [ "$total" = "$EXPECTED_CHECKS" ] || FAILS=$((FAILS + 1))
  { k -n kube-system get cm,deploy,pods,events -o wide; k -n kube-system get cm coredns coredns-custom -o yaml
    ks -n kube-system get cm,deploy,pods,events -o wide; } > "$LOGS/diagnostics.txt" 2>&1
  for M in rkA rkB rkC rkF; do
    f=/var/lib/machines/$M/var/log/rk-server.log
    # The copy is the driver user's (the redirect is meant to run unprivileged).
    # shellcheck disable=SC2024
    sudo test -f "$f" && sudo cat "$f" > "$LOGS/$M-rk-server.log"
  done
  if [ "$FAILS" = 0 ]; then r=PASS; else r=FAIL; fi
  echo "COREDNS_IMPORTS_RESULT $r fails=$FAILS checks=$total/$EXPECTED_CHECKS" | tee -a "$REPORT"
  exit $((FAILS > 0))
}
: > "$REPORT"; mkdir -p "$LOGS"
echo "COREDNS_IMPORTS bin_sha256=$(sha256sum "$KIT/bin/rustkube" | cut -c1-64) import_dir=$DIR started=$(date -u +%FT%TZ)" | tee -a "$REPORT"

A_SERVER=$'cluster.local:53 {\n    errors\n    forward . 1.1.1.1\n}\n'
B_SERVER=$'import '"$DIR"$'/nested/*.conf\nunrelated.test:53 {\n    errors\n    forward . 1.1.1.1\n}\n'
json_str() { python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'; }

# k3s_layout <kubectl fn>: the import line, the coredns-custom ConfigMap and the Deployment mount (idempotent).
k3s_layout() {
  local K=$1 cf
  cf=$($K -n kube-system get cm coredns -o jsonpath='{.data.Corefile}') || return 1
  grep -qF "import $DIR/*.server" <<<"$cf" || cf="$cf"$'\nimport '"$DIR"$'/*.server\n'
  $K -n kube-system patch cm coredns --type merge -p "{\"data\":{\"Corefile\":$(printf '%s' "$cf" | json_str)}}" || return 1
  $K -n kube-system delete cm coredns-custom --ignore-not-found >/dev/null
  $K -n kube-system create cm coredns-custom --from-literal=a.server="$A_SERVER" --from-literal=b.server="$B_SERVER" || return 1
  if ! $K -n kube-system get deploy coredns -o jsonpath='{.spec.template.spec.volumes[*].name}' | grep -qw custom-config-volume; then
    $K -n kube-system patch deploy coredns --type json -p '[
      {"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"custom-config-volume","configMap":{"name":"coredns-custom","optional":true}}},
      {"op":"add","path":"/spec/template/spec/containers/0/volumeMounts/-","value":{"name":"custom-config-volume","mountPath":"'"$DIR"'","readOnly":true}}]' || return 1
  fi
}
# restart_coredns <kubectl fn>: new pods read the current ConfigMaps; wait until a fresh pod is Ready.
restart_coredns() {
  local K=$1
  $K -n kube-system patch deploy coredns --type merge \
    -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"rk.test/restarted\":\"$(date +%s%N)\"}}}}}" >/dev/null || return 1
  $K -n kube-system rollout status deploy/coredns --timeout=240s
}
resolves() { local K=$1 pod=$2; $K exec "$pod" -- nslookup kubernetes.default.svc.cluster.local; }
nc_domain() { $1 -n kube-system get cm rustkube-node-config -o jsonpath='{.data.clusterDomain}' 2>/dev/null; }
nc_absent() { $1 -n kube-system get cm rustkube-node-config >/dev/null 2>&1 && return 1; $1 -n kube-system get cm coredns >/dev/null; }
event_msg() { $1 -n kube-system get event "$EV" -o jsonpath='{.message}' 2>/dev/null; }
event_names_nested() { event_msg "$1" | grep -q 'b.server imports further files'; }

# A controller-manager term change: stop the lease holder, wait for a new one, restart the stopped voter.
term_change() {
  local H0 HID HM H1
  H0=$(k -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.holderIdentity}' 2>/dev/null)
  HID=$(sed -nE 's/^node-([123])-.*/\1/p' <<<"$H0")
  [ -n "$HID" ] || { echo "no controller-manager lease holder ($H0)"; return 1; }
  HM=${VOTERS[$((HID - 1))]}
  API=$NET.$((11 + HID % 3))
  on "$HM" 'sudo -n pkill -TERM -f "^/usr/local/bin/rustkube server --ha-cluster"'
  new_holder() { local h; h=$(k -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.holderIdentity}' 2>/dev/null); [ -n "$h" ] && [ "$h" != "$H0" ]; }
  waitfor 120 new_holder || { API=""; return 1; }
  H1=$(k -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.holderIdentity}' 2>/dev/null)
  local ip=$NET.$((10 + HID))
  on "$HM" "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube server --ha-cluster --disable-agent --node-id $HID --node-name cp-$HID --initial-cluster $IC --bind-addr 0.0.0.0:6443 --advertise-host $ip --data-dir /var/lib/rustkube --pki-dir /var/lib/rk-pki --kms-key-file /etc/rustkube/kms.key --bootstrap-token-file /etc/rustkube/bootstrap-tokens >> /var/log/rk-server.log 2>&1 < /dev/null'"
  readyz_back() { [ "$("$KIT/kubectl" --kubeconfig "$KIT/admin.kubeconfig" --server "https://$ip:6443" --request-timeout=5s get --raw /readyz 2>/dev/null)" = ok ]; }
  waitfor 120 readyz_back
  API=""
  echo "term change: $H0 -> $H1 (cp-$HID restarted)"
}
# A single-node restart: with agent join on (node_config::at_bootstrap) the server publishes the worker
# settings at startup.
sn_restart() {
  on rkF 'sudo -n pkill -TERM -f "^/usr/local/bin/rustkube server"'
  gone() { ! on rkF 'pgrep -f "^/usr/local/bin/rustkube server" >/dev/null'; }
  waitfor 60 gone || return 1
  on rkF "sudo -n bash -c 'setsid -f /usr/local/bin/rustkube server --pod-cidr 10.245.0.0/16 --advertise-host $SN --enable-agent-join >> /var/log/rk-server.log 2>&1 < /dev/null'"
  sn_readyz() { [ "$(ks get --raw /readyz 2>/dev/null)" = ok ]; }
  waitfor 180 sn_readyz
}

step "HA: K3s-style imports on real CoreDNS"
k run cdi-q --image=$IMG_BB --restart=Never --overrides='{"spec":{"nodeName":"rkd"}}' --command -- sleep 3600 >/dev/null
k wait --for=condition=Ready pod/cdi-q --timeout=240s >/dev/null
k3s_layout k && restart_coredns k; setup=$?
[ $setup = 0 ] || echo "HA layout/rollout failed rc=$setup"
# The old pod may answer until the Service's endpoints move to the new one: wait (bounded) for the shadow,
# then judge and report the same single answer.
shadowed() { ! resolves k cdi-q; }
waitfor 60 shadowed
OUT=$(resolves k cdi-q 2>&1); RC=$?
pass_if HA_SHADOW_REAL "setup rc=$setup; pod on rkd (rc=$RC): $(tr '\n' ' ' <<<"$OUT" | head -c 300)" [ "$RC" != 0 ]

step "HA: first publication with the shadow and a nested import (F-259)"
k -n kube-system delete cm rustkube-node-config --ignore-not-found
k -n kube-system delete event "$EV" --ignore-not-found >/dev/null 2>&1
term_change
waitfor 120 event_names_nested k
sleep 20   # the reconcile publishes right after the Event: give a wrong publication time to appear
pass_if HA_FIRST_PUB_REFUSED "rustkube-node-config clusterDomain='$(nc_domain k)' (must stay absent)" nc_absent k
pass_if HA_FIRST_PUB_EVENT "$(event_msg k | head -c 300)" event_names_nested k

step "HA: ordinary client lacking the add-on grants"
AS=(--as=system:serviceaccount:default:default)
OUT=$(k "${AS[@]}" -n kube-system get cm coredns-custom 2>&1)
pass_if ORDINARY_CUSTOM_GET_403 "$(head -c 200 <<<"$OUT")" grep -q Forbidden <<<"$OUT"
OUT=$(k "${AS[@]}" -n kube-system create --dry-run=server -f - 2>&1 <<'EOF'
apiVersion: v1
kind: Event
metadata:
  generateName: cdi-probe-
involvedObject:
  kind: ConfigMap
  namespace: kube-system
  name: coredns
reason: Probe
message: probe
type: Normal
EOF
)
pass_if ORDINARY_EVENT_POST_403 "$(head -c 200 <<<"$OUT")" grep -q Forbidden <<<"$OUT"

step "HA: no coredns-custom -> cluster.local confirmed on the next term"
k -n kube-system delete cm coredns-custom
restart_coredns k
term_change
confirmed() { [ "$(nc_domain "$1")" = cluster.local ]; }
waitfor 120 confirmed k
waitfor 60 resolves k cdi-q
both() { confirmed k && resolves k cdi-q; }
pass_if HA_UNSHADOWED_CONFIRMED "clusterDomain='$(nc_domain k)'" both
k delete pod cdi-q --wait=false >/dev/null 2>&1

step "single node: K3s-style imports on real CoreDNS"
ks run cdi-q --image=$IMG_BB --restart=Never --command -- sleep 3600 >/dev/null
ks wait --for=condition=Ready pod/cdi-q --timeout=240s >/dev/null
k3s_layout ks && restart_coredns ks; setup=$?
sn_shadowed() { ! resolves ks cdi-q; }
waitfor 60 sn_shadowed
OUT=$(resolves ks cdi-q 2>&1); RC=$?
pass_if SN_SHADOW_REAL "setup rc=$setup; pod on rkf (rc=$RC): $(tr '\n' ' ' <<<"$OUT" | head -c 300)" [ "$RC" != 0 ]

step "single node: first publication at startup (F-259)"
ks -n kube-system delete cm rustkube-node-config --ignore-not-found
ks -n kube-system delete event "$EV" --ignore-not-found >/dev/null 2>&1
sn_restart || echo "WARN: single-node restart not ready"
waitfor 60 event_names_nested ks
sleep 10
pass_if SN_FIRST_PUB_REFUSED "rustkube-node-config clusterDomain='$(nc_domain ks)' (must stay absent)" nc_absent ks
pass_if SN_FIRST_PUB_EVENT "$(event_msg ks | head -c 300)" event_names_nested ks

step "single node: no coredns-custom -> cluster.local confirmed at the next start"
ks -n kube-system delete cm coredns-custom
restart_coredns ks
sn_restart || echo "WARN: single-node restart not ready"
waitfor 60 confirmed ks
waitfor 60 resolves ks cdi-q
sn_both() { confirmed ks && resolves ks cdi-q; }
pass_if SN_UNSHADOWED_CONFIRMED "clusterDomain='$(nc_domain ks)'" sn_both
ks delete pod cdi-q --wait=false >/dev/null 2>&1

finish
