#!/usr/bin/env bash
# csi-proof: RC16FC-02/03/05/06 on a RELEASE rustkube binary with the UNMODIFIED upstream CSI driver
# kubernetes-csi/csi-driver-host-path (pinned tag + commit, its own deploy script) on one GitHub runner, as root.
#   proof.sh <bin-dir> <side> <out-dir>        side = neg (expected to fail) | pos
# Cases (each prints `CASE <id> PASS|FAIL <why>` to <out>/cases.txt):
#   fc03_block           Block-mode PVC: either a real block device at its devicePath, or (the r2 design: volumeDevices
#                        not supported) refused before any node RPC: pod held, no NodeStage/NodePublish for the volume
#   fc05_fsgroup         pod fsGroup applied by the kubelet (driver fsGroupPolicy File): mount root group = fsGroup
#                        with the setgid bit, a new file inherits the group
#   fc06_secrets         nodeStageSecretRef / nodePublishSecretRef reach the driver: its sanitized request log shows
#                        `secrets:"***stripped***"` on NodeStageVolume AND NodePublishVolume for that volume, and not
#                        for a volume without secrets (the sanitizer prints neither keys nor values)
#   fc06_secret_not_logged  (r3) the secret values reached the driver (precondition: otherwise the check is vacuous) AND
#                        appear nowhere RustKube writes: server log, every Event, every Pod status, PV/PVC objects,
#                        files under the kubelet root (the upstream driver's own raw gRPCCall log is reported only).
#                        rc16 never resolves node Secret refs (RC16FC-06), so on rc16 there is no path by which it can
#                        hold the value: its FAIL is "vacuous", not a leak (see the case detail)
#   fc02_affinity_local  in-tree `local` PV whose nodeAffinity excludes this node, pod pinned via nodeName: held,
#                        no container ever starts
#   fc02_affinity_csi    same with a CSI PV (a real, provisioned hostpath volume handle): held, never started
#   fc06_secret_rotated  the stage/publish Secret is rotated; the next NodePublishVolume (a new pod on the staged volume)
#                        carries the NEW value and never the old one (the driver's raw gRPCCall line for that pod uid),
#                        and the new value is not in the RustKube server log
#   fc06_secret_deleted  the Secret is deleted; the next NodePublishVolume is refused: pod held, no driver line names it
#   fc05_local_second_pod_no_chown  adopted local-path `local` PV (K3s layout, Retain + ownership handoff): the first
#                        unshared mount applies the pod fsGroup (root gid 4242); a second pod (fsGroup 5555) joining
#                        while it is in use causes no ownership walk (root stays 4242, a file reset to gid 0 stays 0)
#   fc05_unused_claim    a pod declaring an adopted local claim AND an unbound claim that no container mounts runs
#                        (no hold) and the adopted directory is neither chowned nor mounted
#   fc05_restart_terminating  (r3: RC16FC-05-D, an untracked pre-restart consumer) ta + tb share adopted volume 3; ta
#                        also mounts ConfigMap rk-cm-ta, deleted before a server restart, so after the restart ta is
#                        temporarily unplannable and never re-registers its publication. Deleting tb must finish
#                        (gone <= 120 s) while ta keeps writing the volume; rc16 (no reconstruction) tries the last-user
#                        NodeUnstage, the built-in driver refuses it while ta is published, tb stays Terminating
#   fc05_restart_no_rechown  (r3 case 1) server restart while fsGroup pod lp-1 runs on adopted volume 1: precondition
#                        the first mount set root gid 4242; root, sentinel and a 0600/gid-0 file planted after the first
#                        mount keep gid, mode, mtime and ctime across the restart (no second walk)
#   fc05_restart_delete_shared  (r3 case 6) after that restart, delete lp-2 (shares volume 1 with lp-1): gone <= 120 s,
#                        lp-1 keeps its /data mount and keeps reading the sentinel
#   fc02_same_handle_refused  (r3 case 4) a second PV naming a volume handle a running pod uses through another PV: the
#                        second pod is refused ("already in use" in its events), never started
#   fc02_affinity_drift_mounted  (r3 case 3) a running pod on a CSI claim; the PV's nodeAffinity stops matching (PV patch,
#                        or the Node label it selects if the PV field is immutable): the pod keeps writing the volume,
#                        a ConfigMap update still reaches it (refresh not stalled), /data stays mounted, the driver sees
#                        no NodeUnpublish/NodeUnstage for the volume, no container restart
#   fc05_handoff_withdrawn  (r3 case 5, RC16FC-05-F) adopted local-path PV whose directory is missing at first (stage
#                        fails, retried); the ownership-handoff annotation is removed, THEN the directory appears: the
#                        retry must not adopt/publish with the stale consent: pod never starts, no mount, gid unchanged.
#                        The built-in driver runs in-process and has no request log: "no node RPC took effect" is read
#                        from the mount table, the directory and the pod events
# The server runs WITHOUT --stop-runtime-on-exit (r3): the managed runtime and pods survive a server restart, as on a
# homelab node (KillMode=process), so "restart" is a kubelet/agent restart, not a pod restart.
# Reboot cases (fc05_reboot_one_walk, fc05_adopted_survives_restart_reboot) are in reboot.sh (booted nspawn node).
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
SECRET_VALUE2=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
LPR=/var/lib/rancher/k3s/storage
uu() { python3 -I -c 'import uuid; print(uuid.uuid4())'; }
U1=$(uu); U2=$(uu); U3=$(uu); U5=$(uu)
LP1=$LPR/pvc-${U1}_default_rk-lp; LP2=$LPR/pvc-${U2}_default_rk-lp2; LP3=$LPR/pvc-${U3}_default_rk-lp3
LP5=$LPR/pvc-${U5}_default_rk-lp5   # case 5: must NOT exist when the server starts (lazy adoption)
RK_PID=
cleanup() { rc=$?
  kc logs -n default csi-hostpathplugin-0 -c hostpath >"$O/driver-hostpath.log" 2>&1 || true
  for c in node-driver-registrar csi-provisioner csi-attacher; do kc logs -n default csi-hostpathplugin-0 -c "$c" >"$O/driver-$c.log" 2>&1 || true; done
  kc get pods,pvc,pv,volumeattachments,csinode -A -o wide >"$O/objects.txt" 2>&1 || true
  kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1 || true
  # the secret value must never leave the runner: scrub every collected file (the check itself ran before)
  for f in "$O"/*; do [ -f "$f" ] && sed -i -e "s/$SECRET_VALUE/<redacted>/g" -e "s/$SECRET_VALUE2/<redacted-2>/g" "$f"; done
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
# Adopted local-path directories (K3s layout <root>/<pv>_<ns>_<pvc>) exist before the server starts, like on a cutover
# host; --adopt-k3s-local-path makes /var/lib/rancher/k3s/storage an adoption root.
rm -rf "${LPR:?}"; mkdir -p "$LP1" "$LP2" "$LP3"; for d in "$LP1" "$LP2" "$LP3"; do echo sentinel >"$d/sentinel"; done
chown -R 0:0 "$LPR"; chmod 0755 "$LP1" "$LP2" "$LP3"; chmod 0644 "$LP1/sentinel" "$LP2/sentinel" "$LP3/sentinel"
start_server() {
  "$B/rustkube-server-single" server --single-node --spawn-runtime --adopt-k3s-local-path \
    --data-dir "$D" --kubeconfig "$KC" --bind-addr 0.0.0.0:6443 --advertise-host "$IP" --metrics-bind-addr 127.0.0.1:10259 \
    --node-name "$NODE" --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket "$R/rt/rt.sock" --runtime-bin-dir "$B" \
    --rt-cgroup-parent /sys/fs/cgroup/rkcsi --cni-conf-dir "$R/cni/net.d" --cni-bin-dir "$R/cni/bin" >>"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 240); do kill -0 "$RK_PID" 2>/dev/null || return 1; [ -s "$KC" ] && kc get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  until_true 300 sh -c "[ \"\$(kubectl --kubeconfig $KC get node $NODE -o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ]"
}
stop_server() { kill -TERM "$RK_PID" 2>/dev/null || true; for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$RK_PID" 2>/dev/null; then kill -KILL "$RK_PID"; sleep 2; fi; wait "$RK_PID" 2>/dev/null || true; RK_PID=; }
: >"$O/rk.log"
start_server || die "server not ready"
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
  if logs_has rk-block 'RESULT BLOCK_DEVICE'; then case_line fc03_block PASS "/dev/rkblk is a block device in the pod"
  else case_line fc03_block FAIL "pod started but /dev/rkblk is not a block device: $(kc logs rk-block 2>&1 | tr '\n' ' ' | cut -c1-200)"; fi
else
  # r2 design: a raw block claim is refused before any node RPC (never staged/published as a filesystem)
  H_BLK=$(kc get pv "$(kc get pvc rk-block -o 'jsonpath={.spec.volumeName}' 2>/dev/null)" -o 'jsonpath={.spec.csi.volumeHandle}' 2>/dev/null || true)
  kc logs -n default csi-hostpathplugin-0 -c hostpath >"$R/driver-blk.log" 2>&1 || true
  rpcs=0; [ -n "$H_BLK" ] && rpcs=$(grep -F -- "$H_BLK" "$R/driver-blk.log" | grep -cE 'NodeStageVolume|NodePublishVolume' || true)
  ev=$(kc get events --field-selector involvedObject.name=rk-block -o 'jsonpath={.items[-1:].message}' 2>/dev/null | cut -c1-200)
  if [ -n "$H_BLK" ] && [ "${rpcs:-0}" -eq 0 ] && ! started rk-block; then
    case_line fc03_block PASS "refused before any node RPC: never started, no NodeStage/NodePublish for $H_BLK ($ev)"
  else case_line fc03_block FAIL "pod never started (phase $(phase rk-block)); node RPC lines for ${H_BLK:-no handle}: ${rpcs:-?} ($ev)"; fi
fi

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
# fc06_secret_not_logged is evaluated at the end (after every case that handled the values)

log "[5b] fc06 Secret rotated / deleted before the next stage/publish"
uid_of() { kc get pod "$1" -o 'jsonpath={.metadata.uid}' 2>/dev/null || true; }
# the driver's raw gRPCCall line carries target_path (with the pod uid) and the secrets of that request on one line
uid_lines() { if [ -z "$2" ]; then echo 0; else grep -F -- "$2" "$1" | grep -F -c -- "$3" || true; fi; }
if running rk-sec; then
  kc create secret generic rk-csi-secret --from-literal=rkProofKey="$SECRET_VALUE2" --dry-run=client -o yaml | kc apply -f - >/dev/null
  sleep 3
  pod rk-sec-rot rk-sec "" 'echo RESULT MOUNTED'; until_true 180 running rk-sec-rot || true
  U=$(uid_of rk-sec-rot); kc logs -n default csi-hostpathplugin-0 -c hostpath >"$R/driver2.log" 2>&1 || true
  pubc=$(uid_lines "$R/driver2.log" "$U" NodePublishVolume); newc=$(uid_lines "$R/driver2.log" "$U" "$SECRET_VALUE2"); oldc=$(uid_lines "$R/driver2.log" "$U" "$SECRET_VALUE")
  rk2=$(grep -F -c -- "$SECRET_VALUE2" "$O/rk.log" || true)
  why="pod rk-sec-rot $(phase rk-sec-rot); driver lines for its uid: NodePublish $pubc, new value $newc, old value $oldc; new value in the RustKube log: ${rk2:-0}"
  if running rk-sec-rot && [ "${newc:-0}" -ge 1 ] && [ "${oldc:-0}" -eq 0 ] && [ "${rk2:-0}" -eq 0 ]; then case_line fc06_secret_rotated PASS "$why"
  else case_line fc06_secret_rotated FAIL "$why"; fi
  kc delete secret rk-csi-secret >/dev/null; sleep 3
  pod rk-sec-del rk-sec "" 'echo RESULT MOUNTED'; sleep 90
  U=$(uid_of rk-sec-del); kc logs -n default csi-hostpathplugin-0 -c hostpath >"$R/driver3.log" 2>&1 || true
  pubd=$(uid_lines "$R/driver3.log" "$U" "$U")
  ev=$(kc get events --field-selector involvedObject.name=rk-sec-del -o 'jsonpath={.items[-1:].reason} {.items[-1:].message}' 2>/dev/null | cut -c1-200)
  why="pod rk-sec-del $(phase rk-sec-del) after 90 s, driver lines naming its uid: $pubd; last event: $ev"
  if [ -n "$U" ] && ! started rk-sec-del && [ "${pubd:-0}" -eq 0 ]; then case_line fc06_secret_deleted PASS "$why"
  else case_line fc06_secret_deleted FAIL "$why"; fi
  kc delete pod rk-sec-del rk-sec-rot --wait=false >/dev/null 2>&1 || true
else
  case_line fc06_secret_rotated FAIL "precondition: secret-backed pod rk-sec not Running (phase $(phase rk-sec))"
  case_line fc06_secret_deleted FAIL "precondition: secret-backed pod rk-sec not Running (phase $(phase rk-sec))"
fi

# Node RPCs the upstream driver logged for one volume handle (its sanitized `GRPC request: {json}` lines):
# prints "stage=N publish=N unpublish=N unstage=N"
drv_rpcs() { kc logs -n default csi-hostpathplugin-0 -c hostpath >"$R/driver-rpcs.log" 2>&1 || true
  python3 -I - "$R/driver-rpcs.log" "$1" <<'PY'
import json, re, sys
c = {"stage": 0, "publish": 0, "unpublish": 0, "unstage": 0}
for line in open(sys.argv[1], errors="replace"):
    m = re.search(r"GRPC request: (\{.*\})\s*$", line)
    if not m:
        continue
    try:
        r = json.loads(m.group(1))
    except ValueError:
        continue
    if not sys.argv[2] or r.get("volume_id") != sys.argv[2]:
        continue
    cap = "volume_capability" in r
    if "target_path" in r:
        c["publish" if cap else "unpublish"] += 1
    elif "staging_target_path" in r:
        c["stage" if cap else "unstage"] += 1
print(" ".join(f"{k}={v}" for k, v in c.items()))
PY
}
copy_csi_pv() { # <new-pv> <source-pv> <nodeAffinity json or "same">: a static Retain PV naming the source's CSI volume
  python3 -I - "$1" "$2" "$3" <<'PY' | kc apply -f - >/dev/null
import json, subprocess, sys
new, src, aff = sys.argv[1:4]
pv = json.loads(subprocess.check_output(["kubectl", "get", "pv", src, "-o", "json"]))
spec = {"capacity": {"storage": "16Mi"}, "accessModes": ["ReadWriteOnce"], "persistentVolumeReclaimPolicy": "Retain",
        "storageClassName": "rk-none", "csi": pv["spec"]["csi"]}
na = pv["spec"].get("nodeAffinity") if aff == "same" else json.loads(aff)
if na:
    spec["nodeAffinity"] = na
print(json.dumps({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": new}, "spec": spec}))
PY
}
handle_of() { kc get pv "$(kc get pvc "$1" -o 'jsonpath={.spec.volumeName}' 2>/dev/null)" -o 'jsonpath={.spec.csi.volumeHandle}' 2>/dev/null || true; }
events_of() { kc get events --field-selector "involvedObject.name=$1" -o 'jsonpath={range .items[*]}{.reason}: {.message}{"\n"}{end}' 2>/dev/null || true; }
restarts() { kc get pod "$1" -o 'jsonpath={.status.containerStatuses[0].restartCount}' 2>/dev/null || echo "?"; }

log "[8] fc02 two PVs with one CSI volume handle (r3 case 4)"
pvc rk-dup-a rk-hp Filesystem; until_true 120 bound rk-dup-a || true
pod dup-a rk-dup-a "" 'echo RESULT UP'
if until_true 180 running dup-a; then
  H_DUP=$(handle_of rk-dup-a)
  copy_csi_pv rk-dup-b "$(kc get pvc rk-dup-a -o 'jsonpath={.spec.volumeName}')" same
  pvc rk-dup-b rk-none Filesystem rk-dup-b; until_true 60 bound rk-dup-b || true
  pod dup-b rk-dup-b "" 'echo RESULT UP'
  sleep 90
  events_of dup-b >"$O/fc02-dup-events.txt"
  inuse=$(grep -c 'already in use' "$O/fc02-dup-events.txt" || true)
  why="dup-b $(phase dup-b) after 90 s (PV rk-dup-b, same handle $H_DUP as dup-a's PV); 'already in use' events: ${inuse:-0}; last: $(tail -n 1 "$O/fc02-dup-events.txt" | cut -c1-220); driver for the handle: $(drv_rpcs "$H_DUP")"
  if ! started dup-b && [ "${inuse:-0}" -ge 1 ]; then case_line fc02_same_handle_refused PASS "$why"
  else case_line fc02_same_handle_refused FAIL "$why"; fi
else case_line fc02_same_handle_refused FAIL "precondition: dup-a never Running (phase $(phase dup-a))"; fi
kc delete pod dup-a dup-b --wait=false >/dev/null 2>&1 || true

log "[9] fc02 nodeAffinity drift on a mounted CSI claim (r3 case 3)"
kc label node "$NODE" rk.proof/drift=yes --overwrite >/dev/null
pvc rk-drift-src rk-hp Filesystem; until_true 120 bound rk-drift-src || true
copy_csi_pv rk-drift "$(kc get pvc rk-drift-src -o 'jsonpath={.spec.volumeName}')" \
  '{"required": {"nodeSelectorTerms": [{"matchExpressions": [{"key": "rk.proof/drift", "operator": "In", "values": ["yes"]}]}]}}'
pvc rk-drift rk-none Filesystem rk-drift; until_true 60 bound rk-drift || true
kc create configmap rk-cm-drift --from-literal=v=1 >/dev/null
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: drift-1, namespace: default}
spec:
  nodeName: $NODE
  containers:
  - name: c
    image: $BUSY
    command: ["sh", "-c", "while true; do date +%s > /data/hb; cat /cfg/v > /data/cfgseen 2>/dev/null; sleep 2; done"]
    volumeMounts: [{name: v, mountPath: /data}, {name: cfg, mountPath: /cfg}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-drift}}, {name: cfg, configMap: {name: rk-cm-drift}}]
EOF
if until_true 180 running drift-1; then
  H_DR=$(handle_of rk-drift); r0=$(restarts drift-1); before=$(drv_rpcs "$H_DR")
  if kc patch pv rk-drift --type=json -p '[{"op": "replace", "path": "/spec/nodeAffinity/required/nodeSelectorTerms/0/matchExpressions/0/values", "value": ["no"]}]' >"$O/fc02-drift-patch.txt" 2>&1; then
    how="PV nodeAffinity patched to rk.proof/drift In [no]"
  else
    kc label node "$NODE" rk.proof/drift=no --overwrite >/dev/null
    how="PV nodeAffinity is immutable ($(tr '\n' ' ' <"$O/fc02-drift-patch.txt" | cut -c1-140)); Node label rk.proof/drift set to no instead"
  fi
  t_drift=$(date +%s)
  kc create configmap rk-cm-drift --from-literal=v=2 --dry-run=client -o yaml | kc apply -f - >/dev/null
  cfg=; for _ in $(seq 1 60); do cfg=$(kc exec drift-1 -- cat /cfg/v 2>/dev/null || true); [ "$cfg" = 2 ] && break; sleep 3; done
  hb1=$(kc exec drift-1 -- cat /data/hb 2>/dev/null || echo 0); sleep 6; hb2=$(kc exec drift-1 -- cat /data/hb 2>/dev/null || echo 0)
  mnt=$(kc exec drift-1 -- grep -c ' /data ' /proc/mounts 2>/dev/null || true); mnt=${mnt:-0}
  after=$(drv_rpcs "$H_DR"); r1=$(restarts drift-1)
  un=$(python3 -I -c 'import sys; a=dict(x.split("=") for x in sys.argv[1].split()); b=dict(x.split("=") for x in sys.argv[2].split()); print(int(b["unpublish"])-int(a["unpublish"])+int(b["unstage"])-int(a["unstage"]))' "$before" "$after")
  why="$how; ConfigMap v=2 seen in the pod: ${cfg:-none}; heartbeat $hb1 -> $hb2 (drift at $t_drift); /data mounts in the pod: $mnt; driver NodeUnpublish+NodeUnstage since drift: $un ($before -> $after); restarts $r0 -> $r1; $(phase drift-1)"
  if [ "$cfg" = 2 ] && [ "${hb2:-0}" -gt "${hb1:-0}" ] && [ "${hb2:-0}" -gt "$t_drift" ] && [ "${mnt:-0}" -ge 1 ] && [ "$un" -eq 0 ] && [ "$r0" = "$r1" ] && running drift-1; then
    case_line fc02_affinity_drift_mounted PASS "$why"
  else case_line fc02_affinity_drift_mounted FAIL "$why; events: $(events_of drift-1 | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi
else case_line fc02_affinity_drift_mounted FAIL "precondition: drift-1 never Running (phase $(phase drift-1)): $(events_of drift-1 | tail -n 1 | cut -c1-200)"; fi
kc label node "$NODE" rk.proof/drift=yes --overwrite >/dev/null 2>&1 || true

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
log "[7] adopted local-path local volumes (RC16FC-05-A/-B)"
lp_pv() { # pv-name path
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: $1
  annotations: {pv.kubernetes.io/provisioned-by: rancher.io/local-path, local.csi.rustkube.io/ownership-handoff: "true"}
spec:
  capacity: {storage: 16Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: local-path
  local: {path: $2}
  nodeAffinity: {required: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [$NODE]}]}]}}
EOF
}
gid() { stat -c %g "$1" 2>/dev/null || echo "?"; }
lp_pv "pvc-$U1" "$LP1"; pvc rk-lp local-path Filesystem "pvc-$U1"
lp_pv "pvc-$U2" "$LP2"; pvc rk-lp2 local-path Filesystem "pvc-$U2"
until_true 120 bound rk-lp || true; until_true 120 bound rk-lp2 || true
pod lp-1 rk-lp 4242 'stat -c "ROOT %g" /data'
if until_true 180 running lp-1; then
  g1=$(gid "$LP1"); chgrp 0 "$LP1/sentinel"; s0=$(gid "$LP1/sentinel")
  pod lp-2 rk-lp 5555 'stat -c "ROOT %g" /data'
  until_true 180 running lp-2 || true
  sleep 5; g2=$(gid "$LP1"); s2=$(gid "$LP1/sentinel")
  why="first mount (lp-1 fsGroup 4242): root gid $g1; sentinel reset to $s0; second pod lp-2 (fsGroup 5555) $(phase lp-2): root gid $g2, sentinel gid $s2"
  if [ "$g1" = 4242 ] && running lp-2 && [ "$g2" = 4242 ] && [ "$s2" = 0 ]; then case_line fc05_local_second_pod_no_chown PASS "$why"
  else case_line fc05_local_second_pod_no_chown FAIL "$why"; fi
else case_line fc05_local_second_pod_no_chown FAIL "adopted local PV pod lp-1 never Running (phase $(phase lp-1)): $(kc get events --field-selector involvedObject.name=lp-1 -o 'jsonpath={.items[-1:].message}' 2>/dev/null | cut -c1-200)"; fi

pvc rk-pending rk-none Filesystem
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: lp-unused, namespace: default}
spec:
  nodeName: $NODE
  securityContext: {fsGroup: 7777}
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "echo RESULT UP; exec sleep 3600"]}]
  volumes: [{name: a, persistentVolumeClaim: {claimName: rk-lp2}}, {name: b, persistentVolumeClaim: {claimName: rk-pending}}]
EOF
until_true 120 running lp-unused || true
mnt=$(grep -c -F -- "pvc-$U2" /proc/self/mountinfo || true)
why="pod lp-unused $(phase lp-unused) (unused adopted claim rk-lp2 + unbound claim rk-pending $(kc get pvc rk-pending -o 'jsonpath={.status.phase}' 2>/dev/null)); $LP2 root gid $(gid "$LP2"), sentinel gid $(gid "$LP2/sentinel"), host mounts naming it: ${mnt:-0}"
if running lp-unused && [ "$(gid "$LP2")" = 0 ] && [ "$(gid "$LP2/sentinel")" = 0 ] && [ "${mnt:-0}" -eq 0 ]; then case_line fc05_unused_claim PASS "$why"
else case_line fc05_unused_claim FAIL "$why"; fi

log "[10] fc05 ownership handoff withdrawn while the first adoption attempt is pending (r3 case 5)"
lp_pv "pvc-$U5" "$LP5"; pvc rk-lp5 local-path Filesystem "pvc-$U5"; until_true 120 bound rk-lp5 || true
pod ho-1 rk-lp5 6161 'echo RESULT UP'
sleep 10   # the first stage attempts fail: the directory does not exist yet (retried with backoff)
kc annotate pv "pvc-$U5" local.csi.rustkube.io/ownership-handoff- >/dev/null 2>&1 && wd="annotation removed" || wd="annotation removal FAILED"
sleep 2
mkdir -p "$LP5"; echo sentinel >"$LP5/sentinel"; chown -R 0:0 "$LP5"; chmod 0755 "$LP5"; chmod 0644 "$LP5/sentinel"
sleep 100
mnt5=$(grep -c -F -- "pvc-$U5" /proc/self/mountinfo || true)
events_of ho-1 >"$O/fc05-handoff-events.txt"
why="$wd 10 s after ho-1 (fsGroup 6161) was created, directory created 2 s later; after 100 s: ho-1 $(phase ho-1), started: $(started ho-1 && echo yes || echo no), host mounts naming the volume: ${mnt5:-0}, dir gid $(gid "$LP5"), sentinel gid $(gid "$LP5/sentinel"); last event: $(tail -n 1 "$O/fc05-handoff-events.txt" | cut -c1-240)"
if ! started ho-1 && [ "${mnt5:-0}" -eq 0 ] && [ "$(gid "$LP5")" = 0 ] && [ "$(gid "$LP5/sentinel")" = 0 ]; then case_line fc05_handoff_withdrawn PASS "$why"
else case_line fc05_handoff_withdrawn FAIL "$why"; fi
kc delete pod ho-1 --wait=false >/dev/null 2>&1 || true

log "[7b] server restart with pods on adopted volumes (cases 1, 6, fc05_restart_terminating)"
# fc05_restart_terminating: ta (survivor; also mounts ConfigMap rk-cm-ta) + tb share adopted volume 3
lp_pv "pvc-$U3" "$LP3"; pvc rk-lp3 local-path Filesystem "pvc-$U3"; until_true 120 bound rk-lp3 || true
kc create configmap rk-cm-ta --from-literal=v=1 >/dev/null
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: ta, namespace: default}
spec:
  nodeName: $NODE
  containers:
  - name: c
    image: $BUSY
    command: ["sh", "-c", "while true; do date +%s > /data/ta.hb; sleep 2; done"]
    volumeMounts: [{name: v, mountPath: /data}, {name: cfg, mountPath: /cfg}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-lp3}}, {name: cfg, configMap: {name: rk-cm-ta}}]
EOF
pod tb rk-lp3 "" 'echo RESULT UP'
until_true 180 running ta || true; until_true 180 running tb || true
pre_ok=no; running lp-1 && running lp-2 && running ta && running tb && pre_ok=yes
pre_state="before restart: lp-1 $(phase lp-1) lp-2 $(phase lp-2) ta $(phase ta) tb $(phase tb)"
# case 1: a private file planted after the first mount, then the ownership snapshot of volume 1
echo private >"$LP1/rc1.txt"; chown 0:0 "$LP1/rc1.txt"; chmod 0600 "$LP1/rc1.txt"
g_root=$(gid "$LP1")
snap() { for f in "$LP1" "$LP1/sentinel" "$LP1/rc1.txt"; do stat -c '%n gid=%g mode=%a mtime=%Y ctime=%Z' "$f"; done; }
snap >"$O/fc05-rechown-before.txt"
kc delete configmap rk-cm-ta >/dev/null   # ta becomes unplannable for a fresh pod worker (not for its running containers)
sleep 5
stop_server; start_server || log "server restart: not ready"
for p in lp-1 lp-2 ta tb; do until_true 120 running "$p" || true; done
sleep 20
snap >"$O/fc05-rechown-after.txt"
post_state="after restart: lp-1 $(phase lp-1) lp-2 $(phase lp-2) ta $(phase ta) tb $(phase tb)"
diffs=$(diff "$O/fc05-rechown-before.txt" "$O/fc05-rechown-after.txt" | grep -c '^>' || true)
why="first mount root gid $g_root (want 4242); $pre_state; $post_state; changed of root/sentinel/rc1.txt: ${diffs:-0} ($(tr '\n' ';' <"$O/fc05-rechown-after.txt" | sed "s#$LPR/##g" | cut -c1-300))"
if [ "$g_root" = 4242 ] && [ "$pre_ok" = yes ] && [ "${diffs:-0}" -eq 0 ] && running lp-1; then case_line fc05_restart_no_rechown PASS "$why"
else case_line fc05_restart_no_rechown FAIL "$why"; fi
# cases 6 + fc05_restart_terminating: delete lp-2 and tb together, each must be gone <= 120 s
kc delete pod lp-2 tb --wait=false >/dev/null 2>&1 || true; t0=$SECONDS; g_lp2=; g_tb=
for _ in $(seq 1 120); do
  [ -z "$g_lp2" ] && ! kc get pod lp-2 >/dev/null 2>&1 && g_lp2=$((SECONDS - t0))
  [ -z "$g_tb" ] && ! kc get pod tb >/dev/null 2>&1 && g_tb=$((SECONDS - t0))
  [ -n "$g_lp2" ] && [ -n "$g_tb" ] && break; sleep 1
done
rd1=$(kc exec lp-1 -- cat /data/sentinel 2>/dev/null | tail -n 1 || true); sleep 5; rd2=$(kc exec lp-1 -- cat /data/sentinel 2>/dev/null | tail -n 1 || true)
m1=$(kc exec lp-1 -- grep -c ' /data ' /proc/mounts 2>/dev/null || true); m1=${m1:-0}
why="$post_state; lp-2 gone after delete: ${g_lp2:-no (>120 s)}; lp-1 $(phase lp-1) /data mounts $m1, reads: ${rd1:-nothing} then ${rd2:-nothing}"
if [ -n "$g_lp2" ] && running lp-1 && [ "$rd1" = sentinel ] && [ "$rd2" = sentinel ] && [ "${m1:-0}" -ge 1 ]; then case_line fc05_restart_delete_shared PASS "$why"
else case_line fc05_restart_delete_shared FAIL "$why; lp-2: $(kc get pod lp-2 -o 'jsonpath={.metadata.deletionTimestamp} {.status.phase}' 2>/dev/null)"; fi
hb1=$(cat "$LP3/ta.hb" 2>/dev/null || echo 0); sleep 6; hb2=$(cat "$LP3/ta.hb" 2>/dev/null || echo 0)
rdt=$(kc exec ta -- cat /data/sentinel 2>/dev/null | tail -n 1 || true)
events_of tb >"$O/fc05-terminating-tb-events.txt"; events_of ta >"$O/fc05-terminating-ta-events.txt"
sp=$(cat "$O/rk.log" "$O/fc05-terminating-tb-events.txt" 2>/dev/null | grep -c 'still published' || true)
why="$pre_state; $post_state (ConfigMap rk-cm-ta deleted before the restart); tb gone after delete: ${g_tb:-no (>120 s)}; ta $(phase ta) heartbeat on the volume $hb1 -> $hb2, reads: ${rdt:-nothing}; 'still published' (refused last-user NodeUnstage) lines in server log + tb events: $sp; tb last event: $(tail -n 1 "$O/fc05-terminating-tb-events.txt" | cut -c1-200)"
if [ "$pre_ok" != yes ]; then case_line fc05_restart_terminating FAIL "precondition: $pre_state"
elif [ -n "$g_tb" ] && [ "${hb2:-0}" -gt "${hb1:-0}" ] && [ "$rdt" = sentinel ]; then case_line fc05_restart_terminating PASS "$why"
else case_line fc05_restart_terminating FAIL "$why; tb: $(kc get pod tb -o 'jsonpath={.metadata.deletionTimestamp} {.status.phase}' 2>/dev/null)"; fi

log "[11] fc06 secret values nowhere RustKube writes (checked last, after every case handled them)"
kc get events -A -o yaml >"$R/scan-events.yaml" 2>&1 || true
kc get pods -A -o yaml >"$R/scan-pods.yaml" 2>&1 || true
kc get pv,pvc -A -o yaml >"$R/scan-pvs.yaml" 2>&1 || true
leak_report=; leaks=0
for v in "$SECRET_VALUE" "$SECRET_VALUE2"; do
  for f in "$O/rk.log" "$R/scan-events.yaml" "$R/scan-pods.yaml" "$R/scan-pvs.yaml"; do
    n=$(grep -c -F -- "$v" "$f" 2>/dev/null || true); leaks=$((leaks + ${n:-0})); [ "${n:-0}" -gt 0 ] && leak_report+=" $(basename "$f"):$n"
  done
  kf=$(timeout 120 grep -rIl -D skip -F --exclude-dir=plugins --exclude-dir=plugins_registry -- "$v" "$KR" 2>/dev/null | wc -l || true)
  leaks=$((leaks + ${kf:-0})); [ "${kf:-0}" -gt 0 ] && leak_report+=" kubelet-root-files:$kf"
done
drv_leaks=$(grep -c -F -- "$SECRET_VALUE" "$R/driver.log" 2>/dev/null || true)
if [ "${st_sec:-0}" -lt 1 ] || [ "${pub_sec:-0}" -lt 1 ]; then
  case_line fc06_secret_not_logged FAIL "VACUOUS: the secret never reached the driver (NodeStage secrets $st_sec, NodePublish secrets $pub_sec): this side never resolved the node Secret refs, so absence from its logs proves nothing (RustKube occurrences anyway: $leaks${leak_report:+ in$leak_report})"
elif [ "$leaks" -eq 0 ]; then case_line fc06_secret_not_logged PASS "delivered (NodeStage $st_sec, NodePublish $pub_sec) and both values absent from the server log, all Events, Pod status, PV/PVC objects and the kubelet root files (upstream driver's own gRPCCall log: ${drv_leaks:-0})"
else case_line fc06_secret_not_logged FAIL "secret value found in:$leak_report"; fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
