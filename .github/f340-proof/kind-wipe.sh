#!/usr/bin/env bash
# f340-proof oracle: the runtime-wipe + kubelet-restart pods of reboot.sh on upstream v1.37.3 (single-node kind), reported
# only (never counted). Wipe = kubelet stopped, every default-namespace pod sandbox stopped and removed with crictl (the
# runtime keeps no container of those pods), kubelet started; the boot marker the beat lines carry changes from
# kind-before to kind-after at the wipe. Same ids and criteria as the RustKube legs; each line carries [kind].
#   kind-wipe.sh <out-dir>
set -euo pipefail
O=$1; mkdir -p "$O"; : >"$O/cases.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/kind.log"; }
case_line() { echo "CASE $1 $2 [kind] ${*:3}" | tee -a "$O/cases.txt"; }
KC=$O/kind.kubeconfig; NODE=rkf340-control-plane; HB=/var/lib/rkf340-hb
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
kc() { kubectl --kubeconfig "$KC" --request-timeout=10s "$@"; }
nx() { docker exec "$NODE" sh -c "$1"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
cleanup() { rc=$?; set +e; [ -s "$KC" ] && { kc get pods -A -o wide >"$O/objects.txt" 2>&1; kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1; }
  docker exec "$NODE" journalctl -u kubelet --no-pager 2>/dev/null | tail -c 600000 >"$O/kubelet.log"; kind delete cluster --name rkf340 >/dev/null 2>&1; exit "$rc"; }
trap cleanup EXIT
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet -; chmod 0755 /usr/local/bin/kubectl
KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet -; chmod 0755 /usr/local/bin/kind
kind build node-image --type release "$KV" --image "rk-f340/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; exit 4; }
kind create cluster --name rkf340 --image "rk-f340/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; exit 4; }
nx "install -d -m 0755 /run/rkf340-mark && echo kind-before >/run/rkf340-mark/boot"
until_true 120 kc get serviceaccount default -n default
beat() { printf '["sh", "-c", "while true; do echo \\"$(date +%%s) $(cat /mark/boot) %s\\" >> /hb/beats; sleep 2; done"]' "$1"; }
run_once() { printf '["sh", "-c", "echo \\"$(date +%%s) $(cat /mark/boot)\\" >> /hb/%s; exit 0"]' "$1"; }
run_ok_after_fail() { printf '["sh", "-c", "n=$(cat /hb/%s 2>/dev/null | wc -l); echo \\"$(date +%%s) $(cat /mark/boot)\\" >> /hb/%s; [ \\"$n\\" -ge 1 ] && exit 0; exit 1"]' "$1" "$1"; }
VM='volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]'
vols() { echo "volumes: [{name: hb, hostPath: {path: $HB/$1, type: DirectoryOrCreate}}, {name: mark, hostPath: {path: /run/rkf340-mark, type: Directory}}]"; }
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: f340-nv, namespace: default}
spec:
  restartPolicy: Never
  containers: [{name: c, image: "$BUSY", command: $(run_once nv-runs), $VM}]
  $(vols f340-nv)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-ni, namespace: default}
spec:
  restartPolicy: Never
  initContainers: [{name: i, image: "$BUSY", command: $(run_once ni-init-runs), $VM}]
  containers: [{name: c, image: "docker.io/library/busybox:f340-no-such-tag", command: ["sh", "-c", "sleep 3600"]}]
  $(vols f340-ni)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-oc, namespace: default}
spec:
  restartPolicy: OnFailure
  containers: [{name: c, image: "$BUSY", command: $(run_once oc-runs), $VM}]
  $(vols f340-oc)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-o3, namespace: default}
spec:
  restartPolicy: OnFailure
  terminationGracePeriodSeconds: 2
  containers:
  - {name: a, image: "$BUSY", command: $(run_ok_after_fail o3-a-runs), $VM}
  - {name: b, image: "$BUSY", command: $(beat f340-o3), $VM}
  $(vols f340-o3)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-of, namespace: default}
spec:
  restartPolicy: OnFailure
  terminationGracePeriodSeconds: 2
  containers:
  - {name: a, image: "$BUSY", command: $(run_once a-runs), $VM}
  - {name: b, image: "$BUSY", command: $(beat f340-of), $VM}
  $(vols f340-of)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-bd, namespace: default}
spec:
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: $(beat f340-bd), $VM}]
  $(vols f340-bd)
EOF
cst() { kc get pod "$1" -o json 2>/dev/null | python3 -I -c 'import json, sys
p = json.load(sys.stdin); st = p.get("status") or {}
for pre, key in (("init:", "initContainerStatuses"), ("", "containerStatuses"), ("eph:", "ephemeralContainerStatuses")):
    for c in st.get(key) or []:
        s = c.get("state") or {}; k = next(iter(s), ""); v = s.get(k) or {}; lt = (c.get("lastState") or {}).get("terminated") or {}
        print("|".join(str(x) for x in [pre + c.get("name", ""), k, v.get("exitCode", ""), v.get("reason", ""), c.get("restartCount"), c.get("containerID", ""),
              v.get("startedAt", ""), lt.get("exitCode", ""), lt.get("reason", ""), lt.get("finishedAt", "")]))' 2>/dev/null; }
bd_started() { kc get pod f340-bd -o 'jsonpath={.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null | grep -q .; }
until_true 180 bd_started || log "f340-bd not running"
kc patch pod f340-bd --subresource=ephemeralcontainers --type=strategic -p "{\"spec\":{\"ephemeralContainers\":[{\"name\":\"dbg\",\"image\":\"$BUSY\",\"command\":$(run_once dbg-runs),\"volumeMounts\":[{\"name\":\"hb\",\"mountPath\":\"/hb\"},{\"name\":\"mark\",\"mountPath\":\"/mark\",\"readOnly\":true}]}]}}" >"$O/debug.out" 2>&1 || log "debug container refused: $(tr '\n' ' ' <"$O/debug.out")"
phase() { kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null || true; }
w_ready() { [ "$(phase f340-nv)" = Succeeded ] && [ "$(phase f340-oc)" = Succeeded ] && cst f340-ni | grep -q '^init:i|terminated|0|' \
  && cst f340-o3 | grep -q '^a|terminated|0|' && cst f340-o3 | grep -q '^b|running|' && cst f340-of | grep -q '^a|terminated|0|' \
  && cst f340-of | grep -q '^b|running|' && cst f340-bd | grep -q '^eph:dbg|terminated|0|'; }
until_true 180 w_ready || log "pods not all in their completed states"
sleep 4
WF="f340-nv/nv-runs f340-ni/ni-init-runs f340-oc/oc-runs f340-o3/o3-a-runs f340-bd/dbg-runs f340-of/a-runs"
wcount() { nx "cat $HB/$1 2>/dev/null | wc -l" 2>/dev/null | tail -1; }
w0=""; for f in $WF; do w0+="${f#*/}=$(wcount "$f") "; done
for p in f340-nv f340-ni f340-oc f340-o3 f340-bd f340-of; do cst "$p" | sed "s/^/$p /"; done >"$O/cst-w-0.txt"
log "wipe: kubelet stop, crictl stopp+rmp of every default-namespace sandbox, marker kind-after, kubelet start (counts $w0)"
nx 'systemctl stop kubelet; for p in $(crictl pods --namespace default -q); do crictl stopp "$p"; crictl rmp -f "$p"; done; echo "left: $(crictl pods --namespace default -q | wc -l) sandboxes, $(crictl ps -a -q | wc -l) containers (all namespaces)"; echo kind-after >/run/rkf340-mark/boot; systemctl start kubelet' >"$O/wipe.txt" 2>&1 || true
until_true 120 kc get --raw=/readyz || log "readyz not back"
nbc() { nx "grep -c ' kind-after $1\$' $HB/$1/beats 2>/dev/null || echo 0" 2>/dev/null | tail -1; }
guard=no; for _ in $(seq 1 90); do [ "$(nbc f340-bd)" -ge 2 ] && { guard=yes; break; }; sleep 2; done
sleep 45
w1=""; for f in $WF; do w1+="${f#*/}=$(wcount "$f") "; done
for p in f340-nv f340-ni f340-oc f340-o3 f340-bd f340-of; do cst "$p" | sed "s/^/$p /"; done >"$O/cst-w-1.txt"
cnt() { grep -o "$1=[0-9]*" <<<"$2" | cut -d= -f2; }
gw="kind wipe ($(tail -n 1 "$O/wipe.txt" | cut -c1-120)), kubelet running pods again (f340-bd beats after the wipe): $guard; run counts before [$w0] after [$w1]"
res() { [ "$guard" = yes ] && [ "$1" = yes ] && echo PASS || echo FAIL; }
ok=no; [ "$(cnt nv-runs "$w1")" = 1 ] && [ "$(cnt ni-init-runs "$w1")" = 1 ] && [ "$(phase f340-nv)" = Succeeded ] && ok=yes
case_line f340_w_never_work_not_rerun "$(res $ok)" "$gw; f340-nv phase $(phase f340-nv) [$(cst f340-nv | tr '\n' ' ')]; f340-ni phase $(phase f340-ni) [$(cst f340-ni | tr '\n' ' ')]"
ok=no; [ "$(cnt oc-runs "$w1")" = 1 ] && [ "$(cnt o3-a-runs "$w1")" = 2 ] && [ "$(phase f340-oc)" = Succeeded ] && cst f340-o3 | grep -q '^a|terminated|0|' && ok=yes
case_line f340_w_onfailure_completed_not_rerun "$(res $ok)" "$gw; f340-oc phase $(phase f340-oc) [$(cst f340-oc | tr '\n' ' ')]; f340-o3 [$(cst f340-o3 | tr '\n' ' ')]"
ok=no; [ "$(cnt dbg-runs "$w1")" = 1 ] && ok=yes
case_line f340_w_debug_container_not_rerun "$(res $ok)" "$gw; f340-bd [$(cst f340-bd | tr '\n' ' ')]"
case_line f340_w_onfailure_uncertain_availability_info INFO "$gw; f340-o3 phase $(phase f340-o3) [$(cst f340-o3 | tr '\n' ' ')] after-wipe b beats $(nbc f340-o3); f340-of phase $(phase f340-of) [$(cst f340-of | tr '\n' ' ')] after-wipe b beats $(nbc f340-of); a-runs $(cnt a-runs "$w0") -> $(cnt a-runs "$w1")"
log "done"
