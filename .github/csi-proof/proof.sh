#!/usr/bin/env bash
# csi-proof: RC16FC-02/03/05/06 on a RELEASE rustkube binary with the UNMODIFIED upstream CSI driver
# kubernetes-csi/csi-driver-host-path (pinned tag + commit, its own deploy script) on one GitHub runner, as root.
#   proof.sh <bin-dir> <side> <out-dir>        side = neg (expected to fail) | pos
# Cases (each prints `CASE <id> PASS|FAIL <why>` to <out>/cases.txt):
#   fc03_block           Block-mode PVC appears in the pod as a block device at its devicePath
#   fc05_fsgroup         pod fsGroup applied by the kubelet (driver fsGroupPolicy File): mount root group = fsGroup
#                        with the setgid bit, a new file inherits the group
#   fc06_secrets         nodeStageSecretRef / nodePublishSecretRef reach the driver: its sanitized request log shows
#                        `secrets:"***stripped***"` on NodeStageVolume AND NodePublishVolume for that volume, and not
#                        for a volume without secrets (the sanitizer prints neither keys nor values)
#   fc06_secret_not_logged  the random secret value never appears in the RustKube server log (the upstream driver's
#                        own raw gRPCCall log line is reported, not gated)
#   fc02_affinity_local  in-tree `local` PV whose nodeAffinity excludes this node, pod pinned via nodeName: held,
#                        no container ever starts
#   fc02_affinity_csi    same with a CSI PV (a real, provisioned hostpath volume handle): held, never started
# Exit 0 after the cases are written (the pair verdict is computed by the workflow), 4 on a setup failure.
set -euo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkcsi; D=$R/data; KR=$D/kubelet; KC=$R/admin.kubeconfig; NODE=$(hostname)
IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
HP_TAG=v1.19.0; HP_COMMIT=6fab18ae4fc4f486193b618114eeb817d9929242; SNAP_TAG=v8.7.0
SNAP_CRDS="volumesnapshotclasses:75e6565aac2c0f2949ed13ea884bbaa388cb7be576b558b709cf1168e011828d
volumesnapshotcontents:895a3c1e73b60f06a0deb566dd123d01bdf1b2efc5d5ff5231ff8bbcf42dafc7
volumesnapshots:b032116e987fb1d7d93cec7d942833adeb9d95c9bdc7e00c10b280c2fe4a6c33"
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
SECRET_VALUE=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
RK_PID=
cleanup() { rc=$?
  kc logs -n default csi-hostpathplugin-0 -c hostpath >"$O/driver-hostpath.log" 2>&1 || true
  for c in node-driver-registrar csi-provisioner csi-attacher; do kc logs -n default csi-hostpathplugin-0 -c "$c" >"$O/driver-$c.log" 2>&1 || true; done
  kc get pods,pvc,pv,volumeattachments,csinode -A -o wide >"$O/objects.txt" 2>&1 || true
  kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1 || true
  # the secret value must never leave the runner: scrub every collected file (the check itself ran before)
  for f in "$O"/*; do [ -f "$f" ] && sed -i "s/$SECRET_VALUE/<redacted>/g" "$f"; done
  [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null; exit $rc; }
trap cleanup EXIT
kc() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

log "[0] $SIDE: $(sha256sum "$B/rustkube" | cut -c1-64) on $NODE ($IP)"
rm -rf "$R"; mkdir -p "$R" "$KR/plugins" "$KR/plugins_registry" "$KR/csi" "$R/localpv"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
mkdir -p "$R/cni/bin" "$R/cni/net.d" "$R/cni/ipam"
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$R/cni/bin"
cat >"$R/cni/net.d/10-rkcsi.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rkcsi", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "dataDir": "$R/cni/ipam", "ranges": [[{"subnet": "10.244.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
modprobe loop 2>/dev/null || true; mount --make-rshared / || true
mkdir -p /sys/fs/cgroup/rkcsi
"$B/rustkube-server-single" server --single-node --spawn-runtime --stop-runtime-on-exit \
  --data-dir "$D" --kubeconfig "$KC" --bind-addr 0.0.0.0:6443 --advertise-host "$IP" --metrics-bind-addr 127.0.0.1:10259 \
  --node-name "$NODE" --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket "$R/rt/rt.sock" --runtime-bin-dir "$B" \
  --rt-cgroup-parent /sys/fs/cgroup/rkcsi --cni-conf-dir "$R/cni/net.d" --cni-bin-dir "$R/cni/bin" >"$O/rk.log" 2>&1 & RK_PID=$!
for _ in $(seq 1 240); do kill -0 "$RK_PID" 2>/dev/null || die "server exited"; [ -s "$KC" ] && kc get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
until_true 300 sh -c "[ \"\$(kubectl --kubeconfig $KC get node $NODE -o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ]" || die "node never Ready"
until_true 120 kc get serviceaccount default -n default || die "no default ServiceAccount"
log "[1] server ready"

log "[2] csi-driver-host-path $HP_TAG (unmodified images; manifests: kubelet dir -> $KR, plus RustKube's <kubelet-root>/csi shared Bidirectional)"
H=$R/hp; git clone --quiet --depth 1 --branch "$HP_TAG" https://github.com/kubernetes-csi/csi-driver-host-path "$H" || die clone
[ "$(git -C "$H" rev-parse HEAD)" = "$HP_COMMIT" ] || die "tag moved"
python3 -I - "$H/deploy/kubernetes-latest/hostpath/csi-hostpath-plugin.yaml" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
m="""            - mountPath: /var/lib/kubelet/plugins
              mountPropagation: Bidirectional
              name: plugins-dir
"""
assert s.count(m)==1, "plugins-dir mount"
s=s.replace(m, m+"""            - mountPath: /var/lib/kubelet/csi
              mountPropagation: Bidirectional
              name: rk-csi-dir
""")
v="        # end csi volumes"
assert s.count(v)==1
s=s.replace(v, """        - hostPath:
            path: /var/lib/kubelet/csi
            type: Directory
          name: rk-csi-dir
"""+v)
open(p,"w").write(s)
PY
export KUBECONFIG=$KC
while IFS=: read -r crd sum; do
  f=$R/$crd.yaml; curl -fsSL --retry 3 -o "$f" "https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/$SNAP_TAG/client/config/crd/snapshot.storage.k8s.io_$crd.yaml" || die "crd $crd"
  echo "$sum  $f" | sha256sum -c --quiet - || die "crd $crd sha"
  kc apply -f "$f" >/dev/null 2>"$O/crd-$crd.err" && continue
  # F-320 (open): RustKube rejects `type` next to x-kubernetes-int-or-string, which upstream v1.37 accepts (the same
  # bytes apply on kind). The snapshot CRDs are not under test here (no case uses snapshots), so on exactly that
  # rejection apply them with only that sibling `type` removed and say so in cases.txt; anything else stays fatal.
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
until_true 180 sh -c "kubectl --kubeconfig $KC get csinode $NODE -o jsonpath='{.spec.drivers[*].name}' | grep -qw hostpath.csi.k8s.io" || die "CSINode never listed hostpath.csi.k8s.io"
log "[2] driver registered"
# F-321 (open): upstream kubelet's InstallCSIDriver also labels the Node with the driver's NodeGetInfo topology
# segments; RustKube's CSINode sync leaves Node labels untouched, so external-provisioner fails "topologyKeys
# [[topology.hostpath.csi/node]] were not found on any nodes". Not under test here: apply the label the kubelet
# would have written (value = the driver's node_id, which equals the node name for hostpath) and say so.
TL=$(kc get node "$NODE" -o jsonpath='{.metadata.labels.topology\.hostpath\.csi/node}' || true)
if [ -z "$TL" ]; then
  kc label node "$NODE" "topology.hostpath.csi/node=$NODE" >/dev/null || die "topology label"
  echo "NOTE F-321 node $NODE lacked the CSI topology label topology.hostpath.csi/node; applied it as the kubelet would" | tee -a "$O/cases.txt"
fi

kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Secret
metadata: {name: rk-csi-secret, namespace: default}
stringData: {rkProofKey: "$SECRET_VALUE"}
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-hp}
provisioner: hostpath.csi.k8s.io
reclaimPolicy: Delete
volumeBindingMode: Immediate
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-hp-secret}
provisioner: hostpath.csi.k8s.io
reclaimPolicy: Delete
volumeBindingMode: Immediate
parameters:
  csi.storage.k8s.io/node-stage-secret-name: rk-csi-secret
  csi.storage.k8s.io/node-stage-secret-namespace: default
  csi.storage.k8s.io/node-publish-secret-name: rk-csi-secret
  csi.storage.k8s.io/node-publish-secret-namespace: default
EOF
pvc() { # name sc mode [volumeName]
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $1, namespace: default}
spec: {accessModes: [ReadWriteOnce], storageClassName: "$2", volumeMode: $3, ${4:+volumeName: $4,} resources: {requests: {storage: 16Mi}}}
EOF
}
pod() { # name claim fsGroup(or "") cmd [block]
  local vol="volumeMounts: [{name: v, mountPath: /data}]" sc="" cmd=${4//\\/\\\\}
  cmd=${cmd//\"/\\\"}
  [ "${5:-}" = block ] && vol="volumeDevices: [{name: v, devicePath: /dev/rkblk}]"
  [ -n "$3" ] && sc="securityContext: {fsGroup: $3}"
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default}
spec:
  nodeName: $NODE
  $sc
  containers:
  - {name: c, image: $BUSY, command: ["sh", "-c", "$cmd; exec sleep 3600"], $vol}
  volumes: [{name: v, persistentVolumeClaim: {claimName: $2}}]
EOF
}
bound() { [ "$(kc get pvc "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Bound ]; }
running() { [ "$(kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ]; }
# grep -c reads all input: grep -q under pipefail can SIGPIPE the producer and turn a match into a failure
logs_has() { [ "$(kc logs "$1" 2>/dev/null | grep -c -- "$2" || true)" -gt 0 ]; }
started() { [ "$(kc get pod "$1" -o 'jsonpath={.status.containerStatuses[*].state}' 2>/dev/null | grep -cE '"(running|terminated)"' || true)" -gt 0 ]; }
phase() { kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null || echo absent; }

log "[3] fc03 block"
pvc rk-block rk-hp Block
pod rk-block rk-block "" 'if [ -b /dev/rkblk ]; then echo RESULT BLOCK_DEVICE; else echo RESULT NOT_BLOCK; ls -la /dev/rkblk 2>&1; fi' block
if until_true 240 logs_has rk-block 'RESULT '; then
  logs_has rk-block 'RESULT BLOCK_DEVICE' && case_line fc03_block PASS "/dev/rkblk is a block device in the pod" \
    || case_line fc03_block FAIL "pod started but /dev/rkblk is not a block device: $(kc logs rk-block 2>&1 | tr '\n' ' ' | cut -c1-200)"
else case_line fc03_block FAIL "pod never started (phase $(phase rk-block)): $(kc get events --field-selector involvedObject.name=rk-block -o 'jsonpath={.items[-1:].message}' 2>/dev/null | cut -c1-200)"; fi

log "[4] fc05 fsGroup"
pvc rk-fsg rk-hp Filesystem
pod rk-fsg rk-fsg 4321 'stat -c "ROOT %g %a" /data; touch /data/new && stat -c "FILE %g %a" /data/new'
if until_true 240 logs_has rk-fsg 'ROOT '; then
  root=$(kc logs rk-fsg | awk '$1=="ROOT"{print $2" "$3}'); file=$(kc logs rk-fsg | awk '$1=="FILE"{print $2" "$3}')
  rg=${root% *}; rm_=${root#* }
  if [ "$rg" = 4321 ] && [ ${#rm_} -eq 4 ] && [ $(( 8#$rm_ & 8#2000 )) -ne 0 ] && [ "${file% *}" = 4321 ]; then
    case_line fc05_fsgroup PASS "mount root gid 4321 mode $rm_ (setgid), new file gid ${file% *}"
  else case_line fc05_fsgroup FAIL "mount root gid/mode '$root', new file gid/mode '$file' (want 4321 + setgid)"; fi
else case_line fc05_fsgroup FAIL "pod never started (phase $(phase rk-fsg))"; fi

log "[5] fc06 secrets"
pvc rk-sec rk-hp-secret Filesystem
pod rk-sec rk-sec "" 'echo RESULT MOUNTED'
until_true 240 logs_has rk-sec 'RESULT MOUNTED' || true
H_SEC=$(kc get pv "$(kc get pvc rk-sec -o 'jsonpath={.spec.volumeName}' 2>/dev/null)" -o 'jsonpath={.spec.csi.volumeHandle}' 2>/dev/null || true)
H_FSG=$(kc get pv "$(kc get pvc rk-fsg -o 'jsonpath={.spec.volumeName}' 2>/dev/null)" -o 'jsonpath={.spec.csi.volumeHandle}' 2>/dev/null || true)
kc logs -n default csi-hostpathplugin-0 -c hostpath >"$R/driver.log" 2>&1 || true
read -r st_sec pub_sec pub_fsg < <(python3 -I - "$R/driver.log" "$H_SEC" "$H_FSG" "$O/fc06-evidence.txt" <<'PY'
import json, re, sys
log, h_sec, h_fsg, ev = sys.argv[1:5]
c = {"stage_sec": 0, "pub_sec": 0, "any_fsg": 0}
rows = []
for line in open(log, errors="replace"):
    m = re.search(r"GRPC request: (\{.*\})\s*$", line)
    if not m:
        continue
    try:
        req = json.loads(m.group(1))
    except ValueError:
        continue
    vid = req.get("volume_id")
    if vid not in (h_sec, h_fsg) or not vid:
        continue
    kind = "publish" if "target_path" in req else ("stage" if "staging_target_path" in req else "other")
    has = req.get("secrets") == "***stripped***"
    rows.append(f"{kind} volume={'sec' if vid == h_sec else 'fsg'} secrets_marker={has} keys={sorted(k for k in req if k != 'secrets')}")
    if vid == h_sec and has and kind == "stage":
        c["stage_sec"] += 1
    if vid == h_sec and has and kind == "publish":
        c["pub_sec"] += 1
    if vid == h_fsg and has:
        c["any_fsg"] += 1
open(ev, "w").write(f"handles sec={h_sec} fsg={h_fsg}\n" + "\n".join(rows) + "\n")
print(c["stage_sec"], c["pub_sec"], c["any_fsg"])
PY
)
if ! running rk-sec; then case_line fc06_secrets FAIL "secret-backed pod never Running (phase $(phase rk-sec))"
elif [ "${st_sec:-0}" -ge 1 ] && [ "${pub_sec:-0}" -ge 1 ] && [ "${pub_fsg:-0}" -eq 0 ]; then
  case_line fc06_secrets PASS "driver saw secrets on NodeStage ($st_sec) and NodePublish ($pub_sec) for $H_SEC, none for the no-secret volume"
else case_line fc06_secrets FAIL "secrets marker: stage=$st_sec publish=$pub_sec (want >=1 each), no-secret volume=$pub_fsg (want 0)"; fi
# RustKube's own log is the gate. The upstream hostpath driver logs each raw request in its `gRPCCall` line (its own
# debug logging, secrets included: run 49201921376), so its count is reported, not gated. grep -c exits 1 on 0 matches.
rk_leaks=$(grep -c -- "$SECRET_VALUE" "$O/rk.log" 2>/dev/null || true); drv_leaks=$(grep -c -- "$SECRET_VALUE" "$R/driver.log" 2>/dev/null || true)
if [ "${rk_leaks:-0}" -eq 0 ]; then case_line fc06_secret_not_logged PASS "secret value absent from the RustKube server log (upstream driver's own gRPCCall log: ${drv_leaks:-0})"
else case_line fc06_secret_not_logged FAIL "secret value appears ${rk_leaks} time(s) in the RustKube server log (driver: ${drv_leaks:-0})"; fi

log "[6] fc02 nodeAffinity mismatch (local + csi)"
echo sentinel >"$R/localpv/sentinel"
src_pv=$(kc get pvc rk-fsg -o 'jsonpath={.spec.volumeName}' 2>/dev/null || true)
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolume
metadata: {name: rk-aff-local}
spec:
  capacity: {storage: 16Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: rk-none
  local: {path: $R/localpv}
  nodeAffinity: {required: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [rk-no-such-node]}]}]}}
EOF
python3 -I - "$src_pv" <<'PY' | kc apply -f - >/dev/null
import json, subprocess, sys
pv = json.loads(subprocess.check_output(["kubectl", "get", "pv", sys.argv[1], "-o", "json"]))
csi = pv["spec"]["csi"]
print(json.dumps({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": "rk-aff-csi"},
  "spec": {"capacity": {"storage": "16Mi"}, "accessModes": ["ReadWriteOnce"], "persistentVolumeReclaimPolicy": "Retain",
           "storageClassName": "rk-none", "csi": csi,
           "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
               {"key": "kubernetes.io/hostname", "operator": "In", "values": ["rk-no-such-node"]}]}]}}}}))
PY
kc delete pod rk-fsg --wait=true --timeout=120s >/dev/null 2>&1 || true   # free the source volume for the csi variant
pvc rk-aff-local rk-none Filesystem rk-aff-local; pvc rk-aff-csi rk-none Filesystem rk-aff-csi
pod rk-aff-local rk-aff-local "" 'touch /data/STARTED'; pod rk-aff-csi rk-aff-csi "" 'touch /data/STARTED'
sleep 120
for v in local csi; do
  p=rk-aff-$v; why="phase $(phase $p); last event: $(kc get events --field-selector involvedObject.name=$p -o 'jsonpath={.items[-1:].reason} {.items[-1:].message}' 2>/dev/null | cut -c1-160)"
  if started "$p" || running "$p" || { [ $v = local ] && [ -e "$R/localpv/STARTED" ]; }; then case_line "fc02_affinity_$v" FAIL "container started on a node outside the PV's nodeAffinity ($why)"
  else case_line "fc02_affinity_$v" PASS "held, no container started ($why)"; fi
done
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
