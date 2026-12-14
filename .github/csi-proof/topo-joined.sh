#!/usr/bin/env bash
# topo-joined.sh <bin-dir> <side> <out-dir>: F-321 on a JOINED worker. Two booted nspawn nodes (rkA server, rkB agent
# joined with a bootstrap token; tools/nightly-conformance/setup-nspawn.sh + tools/two-node-cluster), the UNMODIFIED
# upstream csi-driver-host-path pinned to the agent node, NO manual topology label. Cases (CASE lines in cases.txt):
#   topo_joined_label    after the driver registers on the agent's kubelet, the AGENT Node carries
#                        topology.hostpath.csi/node=<agent node> and CSINode <agent node> lists the driver
#   topo_joined_nodeid   the agent Node's csi.volume.kubernetes.io/nodeid maps hostpath.csi.k8s.io to its node id
#   topo_joined_fc01b_*  [RC16FC-01-B] the agent's built-in local.csi.rustkube.io CSINode entry is published, and heals
#                        after an admin removes the entry and after the CSINode object is deleted
#   topo_joined_pvc_binds  an Immediate PVC of a StorageClass whose allowedTopologies name the agent's segment binds,
#                        and its PV's nodeAffinity carries the topology key (a pod using it is reported, not gated:
#                        Bidirectional mounts inside nspawn are not under test)
# Exit 0 after the cases are written, 4 on a setup failure.
set -euo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd); TN=$REPO/tools/two-node-cluster
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/joined.log"; }
declare -A TAG=([topo_joined_fc01b_builtin_published]="[RC16FC-01-B]" [topo_joined_fc01b_builtin_entry_healed]="[RC16FC-01-B]"
  [topo_joined_fc01b_csinode_deleted_healed]="[RC16FC-01-B]")
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
SSHO=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local n=$1; shift; ssh "${SSHO[@]}" "$n" "$@"; }
P=/opt/rk-tj/bin; C=/opt/rk-tj/cni; K=/opt/rk-tj/kubectl
HP_TAG=v1.19.0; HP_COMMIT=6fab18ae4fc4f486193b618114eeb817d9929242; SNAP_TAG=v8.7.0
SNAP_CRDS="volumesnapshotclasses:75e6565aac2c0f2949ed13ea884bbaa388cb7be576b558b709cf1168e011828d
volumesnapshotcontents:895a3c1e73b60f06a0deb566dd123d01bdf1b2efc5d5ff5231ff8bbcf42dafc7
volumesnapshots:b032116e987fb1d7d93cec7d942833adeb9d95c9bdc7e00c10b280c2fe4a6c33"
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
TK=topology.hostpath.csi/node; DRV=hostpath.csi.k8s.io
KCL=$O/.admin.kubeconfig
cleanup() { rc=$?
  kc logs -n default csi-hostpathplugin-0 -c node-driver-registrar >"$O/driver-node-driver-registrar.log" 2>&1 || true
  kc logs -n default csi-hostpathplugin-0 -c csi-provisioner >"$O/driver-csi-provisioner.log" 2>&1 || true
  kc get nodes,csinode -o yaml >"$O/nodes-csinodes.yaml" 2>&1 || true
  kc get pods,pvc,pv -A -o wide >"$O/objects.txt" 2>&1 || true
  kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1 || true
  [ -n "${RID:-}" ] && for r in server agent; do
    on "$( [ $r = server ] && echo rkA || echo rkB)" "sudo -n tail -c 300000 /var/lib/rk-two-node/rk2n-$RID-$r/$r.log" >"$O/$r.log" 2>&1 || true; done
  rm -f "$KCL"; exit $rc; }
trap cleanup EXIT
kc() { kubectl --kubeconfig "$KCL" --request-timeout=20s "$@"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

log "[0] $SIDE: stage $(sha256sum "$B/rustkube" | cut -c1-16) on rkA, rkB"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl" 2>/dev/null \
  || sudo curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
sudo chmod 0755 /usr/local/bin/kubectl
tar -C "$B" -czf "$O/.b1.tgz" .
for n in rkA rkB; do
  scp -q "${SSHO[@]}" "$O/.b1.tgz" "$n:/var/tmp/" || die "scp $n"
  on "$n" "set -e; sudo -n rm -rf /opt/rk-tj; sudo -n mkdir -p $P $C
    sudo -n tar -xzf /var/tmp/.b1.tgz -C $P; sudo -n chown -R root:root /opt/rk-tj; (cd $P && sha256sum -c --quiet SHA256SUMS)
    f() { curl -fsSL --retry 3 -o \"\$3\" \"\$1\" && echo \"\$2  \$3\" | sha256sum -c --quiet -; }
    f https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl 9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c /var/tmp/kubectl
    f https://github.com/containernetworking/plugins/releases/download/v1.9.0/cni-plugins-linux-amd64-v1.9.0.tgz 58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28 /var/tmp/cni.tgz
    sudo -n install -m 0755 /var/tmp/kubectl $K; sudo -n tar -xzf /var/tmp/cni.tgz -C $C
    command -v nft >/dev/null || { sudo -n apt-get install -y -q nftables >/dev/null; }
    sudo -n mount --make-rshared / || true
    echo STAGED" | grep -q STAGED || die "stage $n"
done
RID=$(python3 -I -c 'import secrets, string; a = string.ascii_lowercase + string.digits; print("".join(secrets.choice(a) for _ in range(8)))')
log "[1] cluster up run $RID"
"$TN/run.sh" up --server-host rkA --agent-host rkB --server-bin-dir $P --agent-bin-dir $P --server-cni-bin-dir $C \
  --agent-cni-bin-dir $C --kubectl $K --run-id "$RID" --cni-profile conformance --iface host0 --report "$O/cluster-up.json" \
  >"$O/cluster-up.log" 2>&1 || { tail -30 "$O/cluster-up.log"; die "cluster up"; }
on rkA "sudo -n cat /var/lib/rk-two-node/rk2n-$RID-server/server-data/admin.kubeconfig" >"$KCL" || die "admin kubeconfig"
chmod 0600 "$KCL"
until_true 60 kc get --raw=/readyz || die "API not reachable from the runner"
CP=rk2n-$RID-cp; WK=rk2n-$RID-wk; KR=/var/lib/rk-two-node/rk2n-$RID-agent/agent-data/kubelet
kc get node "$WK" >/dev/null || die "no agent node $WK"
on rkB "sudo -n mkdir -p $KR/csi $KR/plugins $KR/plugins_registry" || die "agent kubelet dirs"
until_true 120 kc get serviceaccount default -n default || die "no default ServiceAccount"
log "[1] server $CP + joined agent $WK ready; agent kubelet root $KR"

log "[2] csi-driver-host-path $HP_TAG pinned to the agent node (nodeSelector), kubelet dir -> $KR"
H=$O/.hp; git clone --quiet --depth 1 --branch "$HP_TAG" https://github.com/kubernetes-csi/csi-driver-host-path "$H" || die clone
[ "$(git -C "$H" rev-parse HEAD)" = "$HP_COMMIT" ] || die "tag moved"
python3 -I - "$H/deploy/kubernetes-latest/hostpath/csi-hostpath-plugin.yaml" "$WK" <<'PY'
import sys
p, wk = sys.argv[1], sys.argv[2]; s = open(p).read()
m = """            - mountPath: /var/lib/kubelet/plugins
              mountPropagation: Bidirectional
              name: plugins-dir
"""
assert s.count(m) == 1, "plugins-dir mount"
s = s.replace(m, m + """            - mountPath: /var/lib/kubelet/csi
              mountPropagation: Bidirectional
              name: rk-csi-dir
""")
v = "        # end csi volumes"
assert s.count(v) == 1
s = s.replace(v, """        - hostPath:
            path: /var/lib/kubelet/csi
            type: Directory
          name: rk-csi-dir
""" + v)
c = "      serviceAccountName: csi-hostpathplugin-sa\n"
assert s.count(c) == 1, "serviceAccountName"
s = s.replace(c, c + "      nodeSelector:\n        kubernetes.io/hostname: " + wk + "\n")
open(p, "w").write(s)
PY
export KUBECONFIG=$KCL
while IFS=: read -r crd sum; do
  f=$O/.$crd.yaml; curl -fsSL --retry 3 -o "$f" "https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/$SNAP_TAG/client/config/crd/snapshot.storage.k8s.io_$crd.yaml" || die "crd $crd"
  echo "$sum  $f" | sha256sum -c --quiet - || die "crd $crd sha"
  kc apply -f "$f" >/dev/null 2>"$O/crd-$crd.err" && continue
  # F-320 (open), as in proof.sh: not under test; only that sibling `type` removed, noted
  grep -q 'x-kubernetes-int-or-string must not also set' "$O/crd-$crd.err" || { cat "$O/crd-$crd.err"; die "crd $crd apply"; }
  python3 -I - "$f" "$f.json" <<'PYX' || die "crd $crd rewrite"
import json, sys, yaml
def strip(n):
    if isinstance(n, dict):
        if n.get("x-kubernetes-int-or-string") is True:
            n.pop("type", None)
        for v in n.values():
            strip(v)
    elif isinstance(n, list):
        for v in n:
            strip(v)
d = yaml.safe_load(open(sys.argv[1])); strip(d); json.dump(d, open(sys.argv[2], "w"))
PYX
  kc apply -f "$f.json" >/dev/null || die "crd $crd apply (F-320 form)"
  echo "NOTE F-320 $crd: upstream CRD rejected by RustKube (int-or-string + type); applied without the sibling type" | tee -a "$O/cases.txt"
done <<< "$SNAP_CRDS"
KUBELET_DATA_DIR=$KR "$H/deploy/kubernetes-latest/deploy.sh" >"$O/deploy.log" 2>&1 || { tail -40 "$O/deploy.log"; die "deploy.sh"; }
listed() { kc get csinode "$WK" -o jsonpath='{.spec.drivers[*].name}' 2>/dev/null | grep -cw "$DRV" || true; }
for _ in $(seq 1 300); do [ "$(listed)" -ge 1 ] && break; sleep 1; done
log "[2] plugin pod on $(kc get pod -n default csi-hostpathplugin-0 -o 'jsonpath={.spec.nodeName} {.status.phase}' 2>/dev/null); CSINode $WK lists $DRV: $(listed)"

lbl() { kc get node "$1" -o jsonpath='{.metadata.labels.topology\.hostpath\.csi/node}' 2>/dev/null || true; }
nid() { kc get node "$1" -o jsonpath='{.metadata.annotations.csi\.volume\.kubernetes\.io/nodeid}' 2>/dev/null || true; }
nid_entry() { nid "$1" | python3 -I -c 'import json,sys
s=sys.stdin.read().strip()
try: print(json.loads(s).get(sys.argv[1], "") if s else "")
except ValueError: print("UNPARSABLE:" + s[:80])' "$DRV"; }
for _ in $(seq 1 60); do [ -n "$(lbl "$WK")" ] && break; sleep 1; done
L=$(lbl "$WK"); E=$(nid_entry "$WK"); LCP=$(lbl "$CP")
why="agent node $WK label $TK='$L', CSINode lists $DRV: $(listed) (server node $CP label: '${LCP}')"
if [ "$L" = "$WK" ] && [ "$(listed)" -ge 1 ]; then case_line topo_joined_label PASS "$why"; else case_line topo_joined_label FAIL "$why"; fi
if [ "$E" = "$WK" ]; then case_line topo_joined_nodeid PASS "agent node csi.volume.kubernetes.io/nodeid=$(nid "$WK")"
else case_line topo_joined_nodeid FAIL "agent node csi.volume.kubernetes.io/nodeid='$(nid "$WK")' (want $DRV -> $WK)"; fi

kc apply -f - >/dev/null <<EOT
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-hp-topo}
provisioner: $DRV
reclaimPolicy: Delete
volumeBindingMode: Immediate
allowedTopologies: [{matchLabelExpressions: [{key: $TK, values: [$WK]}]}]
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: rk-topo, namespace: default}
spec: {accessModes: [ReadWriteOnce], storageClassName: rk-hp-topo, resources: {requests: {storage: 16Mi}}}
EOT
bound() { [ "$(kc get pvc rk-topo -o 'jsonpath={.status.phase}' 2>/dev/null)" = Bound ]; }
if until_true 180 bound; then
  aff=$(kc get pv "$(kc get pvc rk-topo -o 'jsonpath={.spec.volumeName}')" -o 'jsonpath={.spec.nodeAffinity.required.nodeSelectorTerms[*].matchExpressions[*].values[*]} keys={.spec.nodeAffinity.required.nodeSelectorTerms[*].matchExpressions[*].key}' 2>/dev/null || true)
  kc apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: rk-topo, namespace: default}
spec:
  nodeName: $WK
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "echo RESULT MOUNTED; exec sleep 3600"], volumeMounts: [{name: v, mountPath: /data}]}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-topo}}]
EOT
  until_true 120 sh -c "[ \"\$(kubectl --kubeconfig $KCL get pod rk-topo -o jsonpath='{.status.phase}')\" = Running ]" || true
  why="PVC bound; PV nodeAffinity $aff; pod on $WK (reported only): $(kc get pod rk-topo -o 'jsonpath={.status.phase}' 2>/dev/null)"
  case "$aff" in *"$TK"*"$WK"*|*"$WK"*"$TK"*) case_line topo_joined_pvc_binds_posonly PASS "$why";; *) case_line topo_joined_pvc_binds_posonly FAIL "$why (want $TK in [$WK])";; esac
else case_line topo_joined_pvc_binds_posonly FAIL "PVC $(kc get pvc rk-topo -o 'jsonpath={.status.phase}' 2>/dev/null); provisioner: $(kc logs -n default csi-hostpathplugin-0 -c csi-provisioner 2>/dev/null | grep -i 'topolog\|rk-topo' | tail -1 | cut -c1-220)"; fi
# RC16FC-01-B (coordinator F-321 r6): the joined worker publishes its built-in local.csi.rustkube.io CSINode entry and heals it
# after an admin removes that entry, and after the whole CSINode object is deleted (the external driver's entry must survive /
# come back too)
BI=local.csi.rustkube.io
drivers() { kc get csinode "$WK" -o jsonpath='{.spec.drivers[*].name}' 2>/dev/null || true; }
has() { drivers | tr ' ' '\n' | grep -cx "$1" || true; }
for _ in $(seq 1 120); do [ "$(has $BI)" -ge 1 ] && break; sleep 1; done
d0=$(drivers)
if [ "$(has $BI)" -ge 1 ]; then case_line topo_joined_fc01b_builtin_published PASS "CSINode $WK drivers [$d0]"
else case_line topo_joined_fc01b_builtin_published FAIL "CSINode $WK drivers [$d0] (want $BI)"; fi
idx=$(kc get csinode "$WK" -o json 2>/dev/null | python3 -I -c 'import json, sys
d = json.load(sys.stdin)["spec"]["drivers"]; print(next((i for i, x in enumerate(d) if x["name"] == sys.argv[1]), ""))' "$BI" 2>/dev/null || true)
if [ -n "$idx" ]; then
  kc patch csinode "$WK" --type=json -p "[{\"op\": \"remove\", \"path\": \"/spec/drivers/$idx\"}]" >/dev/null 2>"$O/fc01b-patch.err" || true
  sleep 2; d1=$(drivers); t0=$(date +%s); healed=-
  for _ in $(seq 1 240); do [ "$(has $BI)" -ge 1 ] && { healed=$(( $(date +%s) - t0 )); break; }; sleep 1; done
  why="admin removed $BI from CSINode $WK (drivers right after: [$d1]); healed after ${healed} s (limit 240 s); drivers now [$(drivers)]; $DRV kept: $(has $DRV)"
  if [ "$healed" != - ] && [ "${d1/$BI/}" = "$d1" ] && [ "$(has $DRV)" -ge 1 ]; then case_line topo_joined_fc01b_builtin_entry_healed PASS "$why"
  else case_line topo_joined_fc01b_builtin_entry_healed FAIL "$why"; fi
else case_line topo_joined_fc01b_builtin_entry_healed FAIL "setup: $BI not in CSINode $WK [$(drivers)], nothing to remove"; fi
u0=$(kc get csinode "$WK" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)
kc delete csinode "$WK" --wait=true --timeout=60s >/dev/null 2>"$O/fc01b-delete.err" || true
t0=$(date +%s); healed=-
for _ in $(seq 1 240); do [ "$(has $BI)" -ge 1 ] && [ "$(has $DRV)" -ge 1 ] && { healed=$(( $(date +%s) - t0 )); break; }; sleep 1; done
u1=$(kc get csinode "$WK" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)
own=$(kc get csinode "$WK" -o jsonpath='{.metadata.ownerReferences[*].uid}' 2>/dev/null || true); nuid=$(kc get node "$WK" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)
why="CSINode $WK deleted (uid $u0); recreated uid '${u1}', both $BI and $DRV back after ${healed} s (limit 240 s): drivers [$(drivers)]; owner uid '$own' (Node uid $nuid; reported, not gated)"
if [ "$healed" != - ] && [ -n "$u1" ] && [ "$u1" != "$u0" ]; then case_line topo_joined_fc01b_csinode_deleted_healed PASS "$why"
else case_line topo_joined_fc01b_csinode_deleted_healed FAIL "$why"; fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE, joined)"
