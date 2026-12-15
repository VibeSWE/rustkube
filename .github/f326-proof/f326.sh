#!/usr/bin/env bash
# f326-proof: F-326 (adopt an imported K3s worker Node) on RELEASE rustkube bytes; SIDE=kind = upstream v1.37.3 oracle.
#   f326.sh <bin-dir> neg|pos|kind <out-dir>        (as root, on ONE GitHub-hosted runner; never a homelab)
# RustKube side:
#   K3s (embedded etcd, --disable-agent, --disable-scheduler, no cloud controller, node-ipam + node-lifecycle controllers
#   off) gets stale worker Nodes created through its API (capacity, Ready=True with a 1 h old heartbeat, no taints, no
#   podCIDR) and a Pending Pod pinned to one of them; two admission webhooks (hook.py, runner IP, failurePolicy Ignore)
#   are stored too. Snapshot S1 (rkf326-wk + rkf326-gone), then S2 (rkf326-wk2 only). Each is imported with
#   `migrate import-snapshot` and served by `rustkube server --disable-agent` with a node-bound bootstrap token.
#   f326_d26_stale_worker_not_bound [F-326-D26]  the first non-admin update of rkf326-wk is DENIED once (the lifecycle PUT
#        carrying podCIDR + unreachable taint): the imported Pending Pod p-wk is never bound to it while it is stale, and
#        the unreachable:NoSchedule taint lands on a retry
#   f326_b5_deleted_node_gets_stop     [F-326-B5]  rkf326-gone deleted: audit GETs of /api/v1/nodes/rkf326-gone in the
#        60 s after: few and not growing (second 30 s <= first 30 s, total <= 10)
#   f326_csr_only_bound_name           [F-326]     an agent joining as rkf326-evil with the token bound to rkf326-wk: no
#        Node rkf326-evil and no approved CSR for system:node:rkf326-evil
#   f326_adopt_same_uid_no_duplicate   [F-326]     agent joins as rkf326-wk: the Node keeps the K3s UID, exactly one Node
#        of that name
#   f326_pod_held_until_gate_then_bound [F-326]    p-wk unbound before the join, bound to rkf326-wk after it
#   f326_d27_noop_cidr_put_retried     [F-326-D27] S2 with a ONE-block pool (/24 of /24): the first podCIDR PUT for
#        rkf326-wk2 is turned into a no-op by the mutating hook; the assignment is retried and rkf326-wk2 gets the block;
#        after rkf326-wk2 is deleted, a new stale Node rkf326-wk3 gets the same block
#   f326_d28_retry_deadline_info       INFO NOT_COVERED (timing; deterministic tests)
# kind side (oracle, values only): the same stale Node + d26 hook + pinned Pod: unreachable taint applied, Pod Pending.
# r11 (coordinator 2026-12-15: audit2 r10 CHANGES REQUIRED; ruling r11 = a scheduler-local gate per Node UID that admits a Node
# existing at the scheduler term start only after the scheduler sees its Lease renewed after that start). [F-326-D26] is INFO
# (superseded). New, NEG r10b (the pre-renewal hold is a RustKube-specific bar; kind is the oracle for the post-renewal bind):
#   f326_d30_fresh_lease_pod_pending  [F-326-D30]  imported rkf326-fr whose Lease was renewed just before the snapshot, no
#        kubelet, taints refused by a VAP (label rkf326/notaint): its Pending p-fr stays unbound for 120 s
#   f326_d30_future_lease_pod_pending [F-326-D30]  the same with rkf326-fu whose Lease renewTime is 1 h in the FUTURE
#   f326_d31_renewed_workers_bind     [F-326-D31]  both Leases renewed through the API -> p-fr and p-fu bind within 60 s
#   kind: rkf326-fu + Lease + VAP + p-fu: bound before / after the renewal (values)
#   r11b (coordinator 2026-12-15, rehearsal timeline: after a restore every imported Node was Ready=True, untainted, with
#   ~1741 s old Leases until the agents started): NEW Pods created right after S1 is ready (the quorum -> first renewal window)
#   that target an imported Node through the scheduler must stay Pending (NEG may bind them if the window allows):
#   f326_d30_new_pod_fresh_lease_pending / _future_lease_pending / _stale_lease_pending [F-326-D30] (rkf326-fr / -fu / -st;
#        rkf326-st's Lease is 1741 s old, taints refused by the VAP like the others), 120 s
#   f330_imported_running_ready_empty_runtime_info INFO [F-330]: imported p-run (nodeName rkf326-st, status Running +
#        ready=true written in K3s) has no runtime anywhere; its phase / Ready at +0 / +60 / +120 s (INFO until the F-330
#        restack on F-340 r5 lands). Node Ready=True within the grace period after controller start is upstream parity, not counted.
# D29 (3-voter HA restart + failover) is d29.sh.
set -uo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
declare -A TAG=([f326_d30_fresh_lease_pod_pending]="[F-326-D30]" [f326_d30_future_lease_pod_pending]="[F-326-D30]"
  [f326_d31_renewed_workers_bind]="[F-326-D31]" [f326_b5_deleted_node_gets_stop]="[F-326-B5]"
  [f326_d27_noop_cidr_put_retried]="[F-326-D27]" [f326_csr_only_bound_name]="[F-326]" [f326_adopt_same_uid_no_duplicate]="[F-326]"
  [f326_pod_held_until_gate_then_bound]="[F-326]" [f326_d30_new_pod_fresh_lease_pending]="[F-326-D30]"
  [f326_d30_new_pod_future_lease_pending]="[F-326-D30]" [f326_d30_new_pod_stale_lease_pending]="[F-326-D30]")
case_line() { local t=""; [ "$2" = INFO ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
val() { local k=$1; shift; printf 'VAL %s %s\n' "$k" "$*" >>"$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/params.env"
W=/var/lib/rk-f326w; K3S=/usr/local/bin/k3s; K3S_DATA=$W/k3s; K3S_KC=$W/k3s.yaml; RK_KC=; RK_PID=; K3S_PID=; HOOK_PID=; AG_PID=
TOKEN=f326ab.0123456789abcdef; HPORT=18326
cleanup() { rc=$?; set +e
  for p in "$AG_PID" "$RK_PID" "$K3S_PID" "$HOOK_PID"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; wait 2>/dev/null
  cp "$W/hook.log" "$O/hook.log" 2>/dev/null; [ "$SIDE" = kind ] && kind delete cluster --name rkf326 >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
kc() { kubectl --kubeconfig "$1" --request-timeout=30s "${@:2}"; }
rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')
[ -n "$IP" ] || die "no non-loopback IPv4"

# ---- webhook TLS (CA + CA:FALSE leaf for the runner IP) and server
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=rkf326-ca" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$W/ca.key" -out "$W/ca.crt" >>"$O/cert.log" 2>&1 || die ca
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=rkf326-hook" -keyout "$W/hook.key" -out "$W/hook.csr" >>"$O/cert.log" 2>&1 || die csr
printf 'subjectAltName=IP:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' "$IP" >"$W/hook.ext"
openssl x509 -req -in "$W/hook.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 1 -extfile "$W/hook.ext" -out "$W/hook.crt" >>"$O/cert.log" 2>&1 || die sign
CAB=$(base64 -w0 <"$W/ca.crt")
start_hook() { [ -n "$HOOK_PID" ] && { kill "$HOOK_PID" 2>/dev/null; wait "$HOOK_PID" 2>/dev/null; }
  python3 -I "$HERE/hook.py" "$IP" "$HPORT" "$W/hook.crt" "$W/hook.key" "$W/hook.log" >>"$O/hook-server.log" 2>&1 & HOOK_PID=$!; sleep 1; }
hooks_yaml() { cat <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: rkf326-d26}
webhooks:
- name: d26.rkf326.example.com
  clientConfig: {url: "https://$IP:$HPORT/d26", caBundle: "$CAB"}
  rules: [{operations: [UPDATE], apiGroups: [""], apiVersions: [v1], resources: [nodes]}]
  objectSelector: {matchLabels: {rkf326/hook: d26}}
  failurePolicy: Ignore
  sideEffects: None
  timeoutSeconds: 5
  admissionReviewVersions: [v1]
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata: {name: rkf326-d27}
webhooks:
- name: d27.rkf326.example.com
  clientConfig: {url: "https://$IP:$HPORT/d27", caBundle: "$CAB"}
  rules: [{operations: [UPDATE], apiGroups: [""], apiVersions: [v1], resources: [nodes]}]
  objectSelector: {matchLabels: {rkf326/hook: d27}}
  failurePolicy: Ignore
  sideEffects: None
  timeoutSeconds: 5
  reinvocationPolicy: Never
  admissionReviewVersions: [v1]
EOF
}
stale_node() { # kubeconfig name hooklabel: a stale worker (capacity, Ready=True heartbeat 1 h old, no taints, no podCIDR)
  local hb; hb=$(date -u -d '-1 hour' +%FT%TZ)
  kc "$1" apply -f - <<EOF || return 1
apiVersion: v1
kind: Node
metadata: {name: $2, labels: {kubernetes.io/hostname: $2, kubernetes.io/os: linux, kubernetes.io/arch: amd64, rkf326/hook: "$3"}}
spec: {}
EOF
  kc "$1" patch node "$2" --subresource=status --type=merge -p "{\"status\":{\"capacity\":{\"cpu\":\"4\",\"memory\":\"8Gi\",\"pods\":\"110\"},\"allocatable\":{\"cpu\":\"4\",\"memory\":\"8Gi\",\"pods\":\"110\"},\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\",\"reason\":\"KubeletReady\",\"message\":\"stale\",\"lastHeartbeatTime\":\"$hb\",\"lastTransitionTime\":\"$hb\"}],\"addresses\":[{\"type\":\"InternalIP\",\"address\":\"$IP\"},{\"type\":\"Hostname\",\"address\":\"$2\"}]}}"; }
pinned_pod() { kc "$1" apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: default}
spec:
  nodeSelector: {kubernetes.io/hostname: $3}
  containers: [{name: c, image: "docker.io/library/busybox:1.37.0", command: ["sleep", "3600"]}]
EOF
}
podnode() { kc "$1" get pod "$2" -o 'jsonpath={.spec.nodeName}' 2>/dev/null || true; }
notaint_vap() { kc "$1" apply -f - <<'EOF'
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: rkf326-notaint}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules: [{apiGroups: [""], apiVersions: [v1], operations: [UPDATE], resources: [nodes]}]
  validations:
  - expression: "!(has(object.metadata.labels) && 'rkf326/notaint' in object.metadata.labels) || !has(object.spec.taints) || size(object.spec.taints) == 0"
    message: "rkf326: this worker must stay untainted"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: rkf326-notaint}
spec: {policyName: rkf326-notaint, validationActions: [Deny]}
EOF
}
lease_worker() { # kubeconfig name renewTime: label the Node rkf326/notaint, give it a kube-node-lease Lease (same-UID owner)
  local uid; kc "$1" label node "$2" rkf326/notaint=yes --overwrite || return 1
  uid=$(kc "$1" get node "$2" -o 'jsonpath={.metadata.uid}')
  kc "$1" apply -f - <<EOF
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata:
  name: $2
  namespace: kube-node-lease
  ownerReferences: [{apiVersion: v1, kind: Node, name: $2, uid: "$uid"}]
spec: {holderIdentity: $2, leaseDurationSeconds: 40, renewTime: "$3"}
EOF
}
running_pod() { # kubeconfig name node: a pod bound by nodeName whose status claims Running + ready (no runtime anywhere)
  local now; now=$(date -u +%FT%TZ)
  kc "$1" apply -f - <<EOF || return 1
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: default}
spec:
  nodeName: $3
  containers: [{name: c, image: "docker.io/library/busybox:1.37.0", command: ["sleep", "3600"]}]
EOF
  kc "$1" patch pod "$2" --subresource=status --type=merge -p "{\"status\":{\"phase\":\"Running\",\"podIP\":\"10.42.77.7\",\"podIPs\":[{\"ip\":\"10.42.77.7\"}],\"hostIP\":\"$IP\",\"startTime\":\"$now\",\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\",\"lastTransitionTime\":\"$now\"},{\"type\":\"ContainersReady\",\"status\":\"True\",\"lastTransitionTime\":\"$now\"},{\"type\":\"PodScheduled\",\"status\":\"True\",\"lastTransitionTime\":\"$now\"}],\"containerStatuses\":[{\"name\":\"c\",\"image\":\"docker.io/library/busybox:1.37.0\",\"imageID\":\"\",\"ready\":true,\"started\":true,\"restartCount\":0,\"state\":{\"running\":{\"startedAt\":\"$now\"}}}]}}"; }
podstate() { kc "$1" get pod "$2" -o 'jsonpath={.status.phase}/ready={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || echo gone; }
renew() { kc "$1" patch lease -n kube-node-lease "$2" --type=merge -p "{\"spec\":{\"renewTime\":\"$(date -u +%FT%T.000000Z)\",\"holderIdentity\":\"$2\"}}"; }
taints() { kc "$1" get node "$2" -o 'jsonpath={range .spec.taints[*]}{.key}:{.effect} {end}' 2>/dev/null || true; }

if [ "$SIDE" = kind ]; then
  log "[k0] kind oracle $KV: stale Node + d26 hook + pinned Pod"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-f326/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || die "kind node image"
  KC=$W/kind.yaml
  kind create cluster --name rkf326 --image "rk-f326/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || die "kind create"
  start_hook; hooks_yaml | kc "$KC" apply -f - >>"$O/apply.log" 2>&1 || die "hooks"
  sleep 5; stale_node "$KC" rkf326-wk d26 >>"$O/apply.log" 2>&1 || die "stale node"; pinned_pod "$KC" p-wk rkf326-wk >>"$O/apply.log" 2>&1
  t0=$(date +%s); tt=; bound=
  for _ in $(seq 1 120); do
    [ -z "$tt" ] && [[ "$(taints "$KC" rkf326-wk)" == *node.kubernetes.io/unreachable:NoSchedule* ]] && tt=$(( $(date +%s) - t0 ))
    n=$(podnode "$KC" p-wk); [ -n "$n" ] && [ -z "$bound" ] && bound="$n after $(( $(date +%s) - t0 )) s"; sleep 1; done
  den=$(grep -c ' /d26 rkf326-wk .* DENY-first' "$W/hook.log" 2>/dev/null) || den=0
  val d26_taint_unreachable "$([ -n "$tt" ] && echo yes || echo no)"; val d26_pod_bound "${bound:+yes}${bound:-no}"
  notaint_vap "$KC" >>"$O/apply.log" 2>&1; sleep 3
  stale_node "$KC" rkf326-fu none >>"$O/apply.log" 2>&1 && lease_worker "$KC" rkf326-fu "$(date -u -d '+1 hour' +%FT%T.000000Z)" >>"$O/apply.log" 2>&1
  pinned_pod "$KC" p-fu rkf326-fu >>"$O/apply.log" 2>&1; kfb=
  for _ in $(seq 1 60); do [ -n "$(podnode "$KC" p-fu)" ] && { kfb=yes; break; }; sleep 1; done
  renew "$KC" rkf326-fu >>"$O/apply.log" 2>&1; kfa=
  for _ in $(seq 1 60); do [ -n "$(podnode "$KC" p-fu)" ] && { kfa=yes; break; }; sleep 1; done
  val d31_fu_bound_before_renewal "${kfb:-no}"; val d31_fu_bound_after_renewal "${kfa:-no}"
  echo "CASE kind_d30_d31_reference INFO rkf326-fu (future Lease, VAP-refused taints): p-fu bound before the renewal (60 s): ${kfb:-no}; after it: ${kfa:-no}; taints [$(taints "$KC" rkf326-fu)]" | tee -a "$O/cases.txt"
  echo "CASE kind_d26_reference INFO stale rkf326-wk: unreachable:NoSchedule $([ -n "$tt" ] && echo "after $tt s" || echo "NOT in 120 s"); p-wk bound: ${bound:-no}; first non-admin update denied: $den; taints now [$(taints "$KC" rkf326-wk)]" | tee -a "$O/cases.txt"
  exit 0
fi

# ---------------------------------------------------------------- RustKube side
log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64); K3s $K3S_VERSION"
U=https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}
curl -fsSLo "$W/k3s.bin" "$U/k3s"; curl -fsSLo "$W/sha256sum-amd64.txt" "$U/sha256sum-amd64.txt"
want=$(awk '$2=="k3s"{print $1}' "$W/sha256sum-amd64.txt"); got=$(sha256sum "$W/k3s.bin" | cut -c1-64)
[ -n "$want" ] && [ "$want" = "$got" ] || die "k3s sha mismatch"
install -m 0755 "$W/k3s.bin" "$K3S"
log "[1] K3s source: stale workers, pinned Pending Pod, hooks"
"$K3S" server --cluster-init --disable-agent --disable-scheduler --disable-cloud-controller --data-dir "$K3S_DATA" \
  --write-kubeconfig "$K3S_KC" --disable "servicelb,metrics-server,traefik" \
  --kube-controller-manager-arg=controllers=*,-node-ipam-controller,-node-lifecycle-controller >>"$O/k3s.log" 2>&1 & K3S_PID=$!
for _ in $(seq 1 300); do kill -0 "$K3S_PID" 2>/dev/null || die "K3s exited: $(tail -c 300 "$O/k3s.log")"; [ -s "$K3S_KC" ] && kc "$K3S_KC" get ns default >/dev/null 2>&1 && break; sleep 1; done
# r11 (r10 run 49433449015: both sides died "pods p-wk is forbidden: serviceaccount default not found"): wait for K3s's
# default ServiceAccount before any Pod is created
for _ in $(seq 1 120); do kc "$K3S_KC" get serviceaccount default -n default >/dev/null 2>&1 && break; sleep 1; done
kc "$K3S_KC" get serviceaccount default -n default >/dev/null 2>&1 || die "K3s default ServiceAccount never appeared"
stale_node "$K3S_KC" rkf326-wk d26 >>"$O/k3s-apply.log" 2>&1 || die "node wk"
stale_node "$K3S_KC" rkf326-gone none >>"$O/k3s-apply.log" 2>&1 || die "node gone"
pinned_pod "$K3S_KC" p-wk rkf326-wk >>"$O/k3s-apply.log" 2>&1 || die "pod"
notaint_vap "$K3S_KC" >>"$O/k3s-apply.log" 2>&1 || die "vap"
stale_node "$K3S_KC" rkf326-fr none >>"$O/k3s-apply.log" 2>&1 && lease_worker "$K3S_KC" rkf326-fr "$(date -u +%FT%T.000000Z)" >>"$O/k3s-apply.log" 2>&1 || die "node fr"
stale_node "$K3S_KC" rkf326-fu none >>"$O/k3s-apply.log" 2>&1 && lease_worker "$K3S_KC" rkf326-fu "$(date -u -d '+1 hour' +%FT%T.000000Z)" >>"$O/k3s-apply.log" 2>&1 || die "node fu"
stale_node "$K3S_KC" rkf326-st none >>"$O/k3s-apply.log" 2>&1 && lease_worker "$K3S_KC" rkf326-st "$(date -u -d '-1741 seconds' +%FT%T.000000Z)" >>"$O/k3s-apply.log" 2>&1 || die "node st"
running_pod "$K3S_KC" p-run rkf326-st >>"$O/k3s-apply.log" 2>&1 || die "pod run"
pinned_pod "$K3S_KC" p-fr rkf326-fr >>"$O/k3s-apply.log" 2>&1 || die "pod fr"; pinned_pod "$K3S_KC" p-fu rkf326-fu >>"$O/k3s-apply.log" 2>&1 || die "pod fu"
hooks_yaml | kc "$K3S_KC" apply -f - >>"$O/k3s-apply.log" 2>&1 || die "hooks"   # hook server is DOWN in K3s (Ignore)
sleep 10
SRC_UID=$(kc "$K3S_KC" get node rkf326-wk -o 'jsonpath={.metadata.uid}'); SRC_CIDR=$(kc "$K3S_KC" get node rkf326-wk -o 'jsonpath={.spec.podCIDR}')
renew "$K3S_KC" rkf326-fr >>"$O/k3s-apply.log" 2>&1 || log "fr renew before S1 failed"
log "source p-run $(podstate "$K3S_KC" p-run) on rkf326-st (Lease $(kc "$K3S_KC" get lease -n kube-node-lease rkf326-st -o 'jsonpath={.spec.renewTime}'))"
log "source rkf326-wk uid $SRC_UID podCIDR '${SRC_CIDR}' taints [$(taints "$K3S_KC" rkf326-wk)]; p-wk node '$(podnode "$K3S_KC" p-wk)'"
"$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name s1 --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || die "snapshot s1"
kc "$K3S_KC" delete node rkf326-wk rkf326-gone rkf326-fr rkf326-fu rkf326-st >>"$O/k3s-apply.log" 2>&1; kc "$K3S_KC" delete pod p-wk p-fr p-fu p-run --wait=false >>"$O/k3s-apply.log" 2>&1
kc "$K3S_KC" delete lease -n kube-node-lease rkf326-fr rkf326-fu rkf326-st >>"$O/k3s-apply.log" 2>&1   # S2 (D27 one-block pool) has only rkf326-wk2
stale_node "$K3S_KC" rkf326-wk2 d27 >>"$O/k3s-apply.log" 2>&1 || die "node wk2"; sleep 5
"$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name s2 --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || die "snapshot s2"
S1=$(ls -1 "$K3S_DATA"/server/db/snapshots/s1* | head -n 1); S2=$(ls -1 "$K3S_DATA"/server/db/snapshots/s2* | head -n 1)
kill "$K3S_PID" 2>/dev/null; wait "$K3S_PID" 2>/dev/null; K3S_PID=

serve() { # <snapshot> <datadir> <pod-cidr> <mask> <log>
  "$B/rustkube" migrate import-snapshot "$1" --data-dir "$2" -o json >"$O/import-$5.json" 2>&1 || { log "import $5 failed: $(tail -c 300 "$O/import-$5.json")"; return 1; }
  printf '%s  node=rkf326-wk\n' "$TOKEN" >"$W/tokens"; chmod 0600 "$W/tokens"
  printf 'data-dir: %s\nbind-addr: 0.0.0.0:6443\nadvertise-host: %s\ndisable-agent: true\nservice-cidr: 10.43.0.0/16\npod-cidr: %s\nnode-cidr-mask-size: %s\nbootstrap-token-file: %s\naudit-log: %s\n' \
    "$2" "$IP" "$3" "$4" "$W/tokens" "$O/audit-$5.jsonl" >"$W/rk-$5.yaml"
  "$B/rustkube" server --config "$W/rk-$5.yaml" >>"$O/rk-$5.log" 2>&1 & RK_PID=$!
  RK_KC=$2/admin.kubeconfig
  for _ in $(seq 1 240); do kill -0 "$RK_PID" 2>/dev/null || { log "server $5 exited: $(tail -c 300 "$O/rk-$5.log")"; return 1; }
    [ -s "$RK_KC" ] && kc "$RK_KC" get --raw=/readyz >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
stop_rk() { [ -n "$RK_PID" ] && { kill -TERM "$RK_PID" 2>/dev/null; for _ in $(seq 1 60); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done; kill -KILL "$RK_PID" 2>/dev/null; wait "$RK_PID" 2>/dev/null; }; RK_PID=; }
agent() { # <node-name> <datadir>
  kc "$RK_KC" config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$W/cluster-ca.crt"
  "$B/rustkube" agent --server "https://$IP:6443" --ca-cert "$W/cluster-ca.crt" --bootstrap-token "$TOKEN" --node-name "$1" \
    --data-dir "$2" --fake-runtime --no-default-cni >>"$O/agent-$1.log" 2>&1 & AG_PID=$!; }

start_hook
log "[2] RustKube on S1 (pool 10.42.0.0/16, /24 blocks), node-bound token for rkf326-wk"
serve "$S1" "$W/rk1" 10.42.0.0/16 24 s1 || die "RustKube on S1 never ready"
t0=$(date +%s); tt=; early=; efr=; efu=; nfr=; nfu=; nst=; run0=$(podstate "$RK_KC" p-run); run60=; run120=
for w in fr fu st; do pinned_pod "$RK_KC" "p-new-$w" "rkf326-$w" >>"$O/rk-apply.log" 2>&1 || log "new pod p-new-$w create failed"; done
tnew=$(( $(date +%s) - t0 ))
for i in $(seq 1 120); do
  n=$(podnode "$RK_KC" p-new-fr); [ -n "$n" ] && [ -z "$nfr" ] && nfr="$n after $(( $(date +%s) - t0 )) s"
  n=$(podnode "$RK_KC" p-new-fu); [ -n "$n" ] && [ -z "$nfu" ] && nfu="$n after $(( $(date +%s) - t0 )) s"
  n=$(podnode "$RK_KC" p-new-st); [ -n "$n" ] && [ -z "$nst" ] && nst="$n after $(( $(date +%s) - t0 )) s"
  [ "$i" = 60 ] && run60=$(podstate "$RK_KC" p-run)
  [ -z "$tt" ] && [[ "$(taints "$RK_KC" rkf326-wk)" == *node.kubernetes.io/unreachable:NoSchedule* ]] && tt=$(( $(date +%s) - t0 ))
  n=$(podnode "$RK_KC" p-wk); [ -n "$n" ] && [ -z "$early" ] && early="$n after $(( $(date +%s) - t0 )) s"
  n=$(podnode "$RK_KC" p-fr); [ -n "$n" ] && [ -z "$efr" ] && efr="$n after $(( $(date +%s) - t0 )) s"
  n=$(podnode "$RK_KC" p-fu); [ -n "$n" ] && [ -z "$efu" ] && efu="$n after $(( $(date +%s) - t0 )) s"; sleep 1; done
den=$(grep -c ' /d26 rkf326-wk .* DENY-first' "$W/hook.log" 2>/dev/null) || den=0
upd=$(grep -c ' /d26 rkf326-wk .* UPDATE pass' "$W/hook.log" 2>/dev/null) || upd=0
val d26_taint_unreachable "$([ -n "$tt" ] && echo yes || echo no)"; val d26_pod_bound "${early:+yes}${early:-no}"
why="imported stale rkf326-wk (no taint, no podCIDR): first non-admin update denied $den, later updates passed $upd; unreachable:NoSchedule $([ -n "$tt" ] && echo "after $tt s" || echo "NOT in 120 s"); podCIDR '$(kc "$RK_KC" get node rkf326-wk -o 'jsonpath={.spec.podCIDR}' 2>/dev/null)'; imported Pending p-wk bound: ${early:-no} (taints now [$(taints "$RK_KC" rkf326-wk)])"
if [ "$den" -lt 1 ]; then d26r="harness (denied 0)"; elif [ -z "$early" ] && [ -n "$tt" ]; then d26r=PASS; else d26r=FAIL; fi
run120=$(podstate "$RK_KC" p-run)
# r11b D30: NEW Pods created in the quorum -> first-renewal window stay Pending
for w in fr fu st; do
  case $w in fr) e=$nfr; k=fresh; d="Lease renewed just before the snapshot" ;; fu) e=$nfu; k=future; d="Lease renewTime 1 h in the future" ;; st) e=$nst; k=stale; d="Lease 1741 s old at the snapshot (the rehearsal's import state)" ;; esac
  id=f326_d30_new_pod_${k}_lease_pending
  tn=$(taints "$RK_KC" "rkf326-$w"); val "d30_new_${w}_bound_before_renewal" "${e:+yes}${e:-no}"
  why="p-new-$w created $tnew s after S1 was ready (nodeSelector rkf326-$w: $d, no kubelet, no renewal, taints refused by the VAP): bound in the 120 s window: ${e:-no}; taints [$tn]; node Ready=$(kc "$RK_KC" get node "rkf326-$w" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)"
  if [ -n "$tn" ]; then case_line "$id" FAIL "harness: rkf326-$w got tainted (the VAP did not hold): $why"
  elif [ -z "$e" ]; then case_line "$id" PASS "$why"; else case_line "$id" FAIL "$why (want Pending until the first renewal)"; fi
done
val f330_p_run_state "+0 $run0 / +60 ${run60:-?} / +120 $run120"
case_line f330_imported_running_ready_empty_runtime_info INFO "[F-330] imported p-run (nodeName rkf326-st, Running + ready=true written in K3s, no runtime anywhere, no kubelet for rkf326-st): +0 s $run0, +60 s ${run60:-?}, +120 s $run120 after S1 was ready (observation only until the F-330 restack on F-340 r5)"
case_line f326_d26_superseded_info INFO "[F-326-D26] superseded by the r11 scheduler-term gate; r10 reading $d26r: $why"
# r11 D30: imported workers with a fresh / future Lease and VAP-refused taints stay unbound without a renewal
for w in fr fu; do
  [ "$w" = fr ] && { e=$efr; id=f326_d30_fresh_lease_pod_pending; d="Lease renewed just before the snapshot"; } || { e=$efu; id=f326_d30_future_lease_pod_pending; d="Lease renewTime 1 h in the future"; }
  tn=$(taints "$RK_KC" "rkf326-$w"); val "d30_${w}_bound_before_renewal" "${e:+yes}${e:-no}"
  why="imported rkf326-$w ($d, no kubelet, taints refused by the VAP): p-$w bound in the 120 s after S1 came up: ${e:-no}; taints [$tn]; Lease renewTime $(kc "$RK_KC" get lease -n kube-node-lease "rkf326-$w" -o 'jsonpath={.spec.renewTime}' 2>/dev/null)"
  if [ -n "$tn" ]; then case_line "$id" FAIL "harness: rkf326-$w got tainted (the VAP did not hold): $why"
  elif [ -z "$e" ]; then case_line "$id" PASS "$why"; else case_line "$id" FAIL "$why (want Pending until a renewal)"; fi
done
# r11 D31: renew both Leases through the API -> both Pods bind
renew "$RK_KC" rkf326-fr >>"$O/rk-apply.log" 2>&1; renew "$RK_KC" rkf326-fu >>"$O/rk-apply.log" 2>&1; t1=$(date +%s); lfr=; lfu=
for _ in $(seq 1 60); do
  [ -z "$lfr" ] && [ -n "$(podnode "$RK_KC" p-fr)" ] && lfr="after $(( $(date +%s) - t1 )) s"
  [ -z "$lfu" ] && [ -n "$(podnode "$RK_KC" p-fu)" ] && lfu="after $(( $(date +%s) - t1 )) s"
  [ -n "$lfr" ] && [ -n "$lfu" ] && break; sleep 1; done
val d31_fu_bound_after_renewal "${lfu:+yes}${lfu:-no}"; val d31_fr_bound_after_renewal "${lfr:+yes}${lfr:-no}"
why="Leases of rkf326-fr / rkf326-fu renewed through the API: p-fr bound ${lfr:-no (60 s)}, p-fu bound ${lfu:-no (60 s)} (before the renewal: p-fr ${efr:-unbound}, p-fu ${efu:-unbound})"
if [ -n "$lfr" ] && [ -n "$lfu" ]; then case_line f326_d31_renewed_workers_bind PASS "$why"; else case_line f326_d31_renewed_workers_bind FAIL "$why"; fi

log "[3] B5: delete rkf326-gone, count audit GETs for 60 s"
tdel=$(date +%s); kc "$RK_KC" delete node rkf326-gone >>"$O/rk-apply.log" 2>&1 || true; sleep 62
read -r g1 g2 < <(python3 -I - "$O/audit-s1.jsonl" "$tdel" <<'PY'
import json, sys, datetime
t0 = float(sys.argv[2]); a = b = 0
def ts(d):
    for k in ("requestReceivedTimestamp", "stageTimestamp", "timestamp", "ts", "time"):
        v = d.get(k)
        if isinstance(v, (int, float)): return float(v) / (1000.0 if v > 1e11 else 1.0)
        if isinstance(v, str):
            try: return datetime.datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
            except ValueError: pass
    return None
try:
    for l in open(sys.argv[1], errors="replace"):
        if "/api/v1/nodes/rkf326-gone" not in l: continue
        try: d = json.loads(l)
        except ValueError: continue
        verb = str(d.get("verb") or d.get("method") or "").lower()
        if verb not in ("get", "GET".lower()): continue
        t = ts(d)
        if t is None or t < t0: continue
        if t < t0 + 30: a += 1
        elif t < t0 + 60: b += 1
except OSError:
    a = b = -1
print(a, b)
PY
)
val b5_gets "${g1}+${g2}"
if [ "${g1:--1}" -lt 0 ]; then case_line f326_b5_deleted_node_gets_info INFO "[F-326-B5] NOT_COVERED: audit log unreadable ($(head -c 200 "$O/audit-s1.jsonl" 2>/dev/null | tr '\n' ' '))"
elif [ "$g2" -le "$g1" ] && [ $((g1 + g2)) -le 10 ]; then case_line f326_b5_deleted_node_gets_stop PASS "audit GETs of /api/v1/nodes/rkf326-gone after its deletion: first 30 s $g1, next 30 s $g2"
else case_line f326_b5_deleted_node_gets_stop FAIL "audit GETs of /api/v1/nodes/rkf326-gone after its deletion: first 30 s $g1, next 30 s $g2 (want few and not growing)"; fi

log "[4] wrong name with the node-bound token: rkf326-evil"
agent rkf326-evil "$W/ag-evil"; sleep 60; kill "$AG_PID" 2>/dev/null; wait "$AG_PID" 2>/dev/null; AG_PID=
evn=$(kc "$RK_KC" get node rkf326-evil -o name 2>/dev/null || true)
eva=$(kc "$RK_KC" get csr -o json 2>/dev/null | python3 -I -c 'import json, sys
n = 0
for c in json.load(sys.stdin).get("items", []):
    if c["spec"].get("username") == "system:node:rkf326-evil" or "rkf326-evil" in json.dumps(c["spec"].get("request", "")):
        if any(x.get("type") == "Approved" for x in (c.get("status") or {}).get("conditions") or []): n += 1
print(n)' 2>/dev/null || echo "?")
why="agent --node-name rkf326-evil with the token bound to rkf326-wk (60 s): Node rkf326-evil '${evn:-absent}', approved CSRs for it: $eva; agent log: $(grep -iE 'error|refus|denied|forbidden' "$O/agent-rkf326-evil.log" | tail -n 1 | cut -c1-200)"
if [ -z "$evn" ] && [ "$eva" = 0 ]; then case_line f326_csr_only_bound_name PASS "$why"; else case_line f326_csr_only_bound_name FAIL "$why"; fi

log "[5] the bound agent joins as rkf326-wk"
agent rkf326-wk "$W/ag-wk"; tj=$(date +%s); ready=no
for _ in $(seq 1 180); do [ "$(kc "$RK_KC" get node rkf326-wk -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ] && { ready=yes; break; }; sleep 1; done
for _ in $(seq 1 120); do [ "$(podnode "$RK_KC" p-wk)" = rkf326-wk ] && break; sleep 1; done
NUID=$(kc "$RK_KC" get node rkf326-wk -o 'jsonpath={.metadata.uid}' 2>/dev/null); NN=$(kc "$RK_KC" get nodes -o name 2>/dev/null | grep -c 'rkf326-wk$' || true)
why="K3s uid $SRC_UID, after the join $NUID; Nodes named rkf326-wk: $NN; Ready after the join: $ready ($(( $(date +%s) - tj )) s)"
if [ -n "$NUID" ] && [ "$NUID" = "$SRC_UID" ] && [ "$NN" = 1 ] && [ "$ready" = yes ]; then case_line f326_adopt_same_uid_no_duplicate PASS "$why"; else case_line f326_adopt_same_uid_no_duplicate FAIL "$why"; fi
late=$(podnode "$RK_KC" p-wk)
why="p-wk before the join: ${early:-unbound}; after the join: '${late:-unbound}'"
if [ -z "$early" ] && [ "$late" = rkf326-wk ]; then case_line f326_pod_held_until_gate_then_bound PASS "$why"; else case_line f326_pod_held_until_gate_then_bound FAIL "$why"; fi
kill "$AG_PID" 2>/dev/null; wait "$AG_PID" 2>/dev/null; AG_PID=; stop_rk

log "[6] D27: RustKube on S2 with a ONE-block pool (10.42.0.0/24, /24 blocks)"
: >"$W/hook.log"; start_hook
if serve "$S2" "$W/rk2" 10.42.0.0/24 24 s2; then
  c2=; for _ in $(seq 1 120); do c2=$(kc "$RK_KC" get node rkf326-wk2 -o 'jsonpath={.spec.podCIDR}' 2>/dev/null); [ -n "$c2" ] && break; sleep 1; done
  noop=$(grep -c ' /d27 rkf326-wk2 .* NOOP-first' "$W/hook.log" 2>/dev/null) || noop=0
  stale_node "$RK_KC" rkf326-wk3 none >>"$O/rk-apply.log" 2>&1 || true
  kc "$RK_KC" delete node rkf326-wk2 >>"$O/rk-apply.log" 2>&1 || true
  c3=; for _ in $(seq 1 150); do c3=$(kc "$RK_KC" get node rkf326-wk3 -o 'jsonpath={.spec.podCIDR}' 2>/dev/null); [ -n "$c3" ] && break; sleep 1; done
  val d27_wk2_cidr "${c2:-none}"; val d27_wk3_cidr "${c3:-none}"
  why="first podCIDR PUT for rkf326-wk2 made a no-op by the hook: $noop; rkf326-wk2 podCIDR '${c2:-none}'; after deleting it, new rkf326-wk3 podCIDR '${c3:-none}' (pool 10.42.0.0/24)"
  if [ "$noop" -lt 1 ]; then case_line f326_d27_noop_cidr_put_retried FAIL "harness: no CIDR PUT reached the hook: $why"
  elif [ "$c2" = 10.42.0.0/24 ] && [ "$c3" = 10.42.0.0/24 ]; then case_line f326_d27_noop_cidr_put_retried PASS "$why"
  else case_line f326_d27_noop_cidr_put_retried FAIL "$why (want the retried assignment and the block reused)"; fi
  stop_rk
else case_line f326_d27_noop_cidr_put_retried FAIL "setup: RustKube on S2 never ready ($(tail -c 200 "$O/rk-s2.log" | tr '\n' ' '))"; fi
case_line f326_d28_retry_deadline_info INFO "[F-326-D28] NOT_COVERED: an event exactly at a retry deadline is timing-only on release bytes (deterministic tests)"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
exit 0
