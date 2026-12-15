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
#   fc06_secret_not_logged  the random secret value never appears in the RustKube server log (the upstream driver's
#                        own raw gRPCCall log line is reported, not gated)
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
#   fc05_restart_terminating  two pods share the adopted volume; after a server (node) restart, deleting one of them
#                        lets it finish Terminating (gone <= 120 s) while the other keeps reading the volume
# PROOF_MODE=topo (F-321, params.env) runs ONLY these, with NO manual topology label (the F-320 CRD form stays: it is
# needed to deploy the driver and is not under test):
#   topo_label           after registration the Node carries topology.hostpath.csi/node=<node> (NodeGetInfo segment)
#   topo_nodeid          the Node's csi.volume.kubernetes.io/nodeid annotation maps hostpath.csi.k8s.io to its node id
#   topo_pvc_binds       an Immediate PVC of a StorageClass with allowedTopologies on that key binds via the external
#                        provisioner, its PV carries the topology nodeAffinity, and a pod using it runs
#   topo_unregister      after the driver unregisters (plugin StatefulSet deleted, registration socket gone) CSINode no
#                        longer lists it and the nodeid annotation has no entry for it, while the label stays (upstream)
#   topo_admin_removed   (before topo_unregister) an admin removes the label: it stays removed for 90 s (no convergence
#                        re-add), and comes back only when the driver re-registers (plugin pod deleted, recreated)
#   topo_conflict_restart  (last) the plugin is re-created and registered, the label is set to a conflicting value, the
#                        server restarts: the re-registration is rejected (registrar logs NotifyRegistrationStatus with an error: "Registration process failed with error") and the
#                        driver has no CSINode entry and no nodeid entry; the conflicting label is left as it was
#   r6 (F-321 r6, coordinator 2026-12-14; topo_admin_removed replaced):
#   topo_r6_a2_2_admin_removed_periodic_then_reregistered  [F-321-A2-2] removed label absent after 90 s, absent 30 s after a
#                        second removal following a server restart, back after the plugin pod re-registers; VAL lines
#                        (periodic / after restart / after re-registration) are compared with the kind oracle
#   topo_r6_a2_1_no_local_csi_external_labels  [F-321-A2-1] label removed, restart with --no-local-csi: the re-registration
#                        labels the Node again, nodeid entry + CSINode entry present
#   topo_r6_fc01a_{no_local_csi,failed_local_csi}_external_host_kept  [RC16FC-01-A] with the built-in driver disabled /
#                        failed (r9c: K3s storage root present, --adopt-k3s-local-path dropped) a topology PVC binds and a pod mounts it via the external driver
#   r8/r9 (coordinator 2026-12-14; fake plugins = fake_plugin.py over grpcio):
#   topo_r8_r6_5_late_node_write_repaired  [F-321-A2-4-R6-5] after a restart a late nodeid write (an unregistered driver's
#                        entry) is removed within the 30 s resync; topo_r8_changed_label_value_restored [parity] (r10, uncounted) an
#                        admin-overwritten value of the registered driver's topology label is restored within 30 s
#   topo_r8_r7_4_refused_before_scan_unpublished  [F-321-A2-4-R7-4] a fake driver whose NotifyRegistrationStatus(true)
#                        fails while 12 hold sockets keep the initial scan open: absent from the CSINode and nodeid annotation
#   topo_r8_r7_5_stale_nodeid_pruned_near_full_budget  [F-321-A2-4-R7-5] a fake driver's nodeID left by the previous process
#                        (plugin gone) is pruned after a restart with the annotations at 262128 B; padding kept, no 422
#   topo_conflict_restart is INFO from r8 on (a changed value is restored before the restart can see it)
#   r10 (coordinator 2026-12-15, audit2 r9 CHANGES REQUIRED on 524cd2263): topo_r10_* legs in .github/csi-proof/topo-r10.sh
#   ([F-321-A2-4-R9-1] x2, [F-321-A2-2-R9-2], [F-321-A2-4-R9-3] x2, [F-321-A2-4-R9-4]; regression [F-321-A2-4-R8-4],
#   [F-321-A2-4-R8-5]); every earlier leg is kept as a regression leg (NEG = r9 passes them too)
#   topo_joined_*        the same on a joined agent node: .github/csi-proof/topo-joined.sh (nspawn two-node job)
# Exit 0 after the cases are written (the pair verdict is computed by the workflow), 4 on a setup failure.
set -euo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
# audit2 ledger tags (user rule 2026-12-14; coordinator F-321 r6 READY): untagged counted cases read [parity]; INFO lines untagged
declare -A TAG=([topo_r6_a2_2_admin_removed_periodic_then_reregistered]="[F-321-A2-2]" [topo_r6_a2_1_no_local_csi_external_labels]="[F-321-A2-1]"
  [topo_r6_fc01a_no_local_csi_external_host_kept]="[RC16FC-01-A]" [topo_r6_fc01a_failed_local_csi_external_host_kept]="[RC16FC-01-A]"
  [topo_r8_r6_5_late_node_write_repaired]="[F-321-A2-4-R6-5]" [topo_r8_r7_4_refused_before_scan_unpublished]="[F-321-A2-4-R7-4]"
  [topo_r8_r7_5_stale_nodeid_pruned_near_full_budget]="[F-321-A2-4-R7-5]")
# r10: topo_r8_changed_label_value_restored is [parity] (no audit2 id proves an own-label restore; coordinator 2026-12-15)
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
val() { echo "VAL $1 $2" | tee -a "$O/values.txt"; }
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
U1=$(python3 -I -c 'import uuid; print(uuid.uuid4())'); U2=$(python3 -I -c 'import uuid; print(uuid.uuid4())')
LP1=$LPR/pvc-${U1}_default_rk-lp; LP2=$LPR/pvc-${U2}_default_rk-lp2
RK_PID=; RK_EXTRA=(); RK_ADOPT=(--adopt-k3s-local-path)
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
rm -rf "${LPR:?}"; mkdir -p "$LP1" "$LP2"; echo sentinel >"$LP1/sentinel"; echo sentinel >"$LP2/sentinel"
chown -R 0:0 "$LPR"; chmod 0755 "$LP1" "$LP2"; chmod 0644 "$LP1/sentinel" "$LP2/sentinel"
start_server() {
  "$B/rustkube-server-single" server --single-node --spawn-runtime --stop-runtime-on-exit "${RK_ADOPT[@]}" \
    --data-dir "$D" --kubeconfig "$KC" --bind-addr 0.0.0.0:6443 --advertise-host "$IP" --metrics-bind-addr 127.0.0.1:10259 \
    --node-name "$NODE" --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket "$R/rt/rt.sock" --runtime-bin-dir "$B" \
    --rt-cgroup-parent /sys/fs/cgroup/rkcsi --cni-conf-dir "$R/cni/net.d" --cni-bin-dir "$R/cni/bin" "${RK_EXTRA[@]}" >>"$O/rk.log" 2>&1 & RK_PID=$!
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
if [ "${PROOF_MODE:-csi}" = topo ]; then
  TK=topology.hostpath.csi/node; DRV=hostpath.csi.k8s.io
  lbl() { kc get node "$NODE" -o jsonpath='{.metadata.labels.topology\.hostpath\.csi/node}' 2>/dev/null || true; }
  nid() { kc get node "$NODE" -o jsonpath='{.metadata.annotations.csi\.volume\.kubernetes\.io/nodeid}' 2>/dev/null || true; }
  nid_entry() { nid | python3 -I -c 'import json,sys
s=sys.stdin.read().strip()
try: print(json.loads(s).get(sys.argv[1], "") if s else "")
except ValueError: print("UNPARSABLE:" + s[:80])' "$DRV"; }
  until_true 60 sh -c "[ -n \"\$(kubectl --kubeconfig $KC get node $NODE -o jsonpath='{.metadata.labels.topology\.hostpath\.csi/node}')\" ]" || true
  L=$(lbl); N=$(nid); E=$(nid_entry)
  val label_after_registration "$([ -n "$L" ] && echo present || echo absent)"
  [ "$L" = "$NODE" ] && case_line topo_label PASS "Node label $TK=$L" || case_line topo_label FAIL "Node label $TK='$L' (want $NODE)"
  [ "$E" = "$NODE" ] && case_line topo_nodeid PASS "csi.volume.kubernetes.io/nodeid=$N" || case_line topo_nodeid FAIL "csi.volume.kubernetes.io/nodeid='$N' (want $DRV -> $NODE)"
  kc apply -f - >/dev/null <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-hp-topo}
provisioner: $DRV
reclaimPolicy: Delete
volumeBindingMode: Immediate
allowedTopologies: [{matchLabelExpressions: [{key: $TK, values: [$NODE]}]}]
EOF
  pvc rk-topo rk-hp-topo Filesystem
  pod rk-topo rk-topo "" 'echo RESULT MOUNTED'
  if until_true 180 bound rk-topo && until_true 180 running rk-topo; then
    aff=$(kc get pv "$(kc get pvc rk-topo -o 'jsonpath={.spec.volumeName}')" -o 'jsonpath={.spec.nodeAffinity.required.nodeSelectorTerms[*].matchExpressions[*].key}' 2>/dev/null || true)
    case "$aff" in *"$TK"*) case_line topo_pvc_binds_posonly PASS "PVC bound, PV nodeAffinity keys [$aff], pod Running";;
      *) case_line topo_pvc_binds_posonly FAIL "PVC bound + pod Running but PV nodeAffinity keys [$aff] lack $TK";; esac
  else case_line topo_pvc_binds_posonly FAIL "PVC $(kc get pvc rk-topo -o 'jsonpath={.status.phase}' 2>/dev/null), pod $(phase rk-topo); provisioner: $(kc logs -n default csi-hostpathplugin-0 -c csi-provisioner 2>/dev/null | grep -i 'topolog\|rk-topo' | tail -1 | cut -c1-200)"; fi
  kc logs -n default csi-hostpathplugin-0 -c csi-provisioner >"$O/pre-unregister-provisioner.log" 2>&1 || true
  kc delete pod rk-topo --wait=true --timeout=120s >/dev/null 2>&1 || true
  kc delete pvc rk-topo --wait=true --timeout=120s >/dev/null 2>&1 || true
  log "[3r8a] F-321 r8: a previous process's late Node write is repaired (R6-5); a changed label value is restored"
  # helpers for the r8/r9 legs
  nid_for() { nid | python3 -I -c 'import json,sys
s=sys.stdin.read().strip()
try: print(json.loads(s).get(sys.argv[1], "") if s else "")
except ValueError: print("UNPARSABLE:" + s[:80])' "$1"; }
  csin() { kc get csinode "$NODE" -o jsonpath='{.spec.drivers[*].name}' 2>/dev/null | tr ' ' '\n' | grep -cx -- "$1" || true; }
  csin_n=$(csin "$DRV"); nid_n=$(nid_entry)
  val csinode_entry_after_registration "$([ "$csin_n" -ge 1 ] && echo present || echo absent)"
  val nodeid_entry_after_registration "$([ -n "$nid_n" ] && echo present || echo absent)"
  stop_server; start_server || log "server not ready (r8a restart)"; until_true 240 plugin_up || log "driver not re-registered (r8a)"
  sleep 10
  LATE=rkf-late.csi.example.com
  python3 -I - "$(nid)" "$LATE" >"$R/late-nid.json" <<'PY'
import json, sys
s = sys.argv[1].strip(); d = json.loads(s) if s else {}
d[sys.argv[2]] = "late-1"
print(json.dumps({"metadata": {"annotations": {"csi.volume.kubernetes.io/nodeid": json.dumps(d, separators=(",", ":"))}}}))
PY
  landed=$(kc patch node "$NODE" --type=merge --patch-file "$R/late-nid.json" -o jsonpath='{.metadata.annotations.csi\.volume\.kubernetes\.io/nodeid}' 2>"$O/late-nid.err" || true)
  t0=$SECONDS; gone_at=""
  for _ in $(seq 1 40); do [ -z "$(nid_for "$LATE")" ] && { gone_at=$((SECONDS - t0)); break; }; sleep 1; done
  hpn=$(nid_entry)
  val r8_late_nodeid_after_30s "$([ -n "$gone_at" ] && [ "$gone_at" -le 30 ] && echo absent || echo present)"
  why="after a server restart (registered again: $(csin "$DRV")), a late nodeid write adding $LATE=late-1 landed as '${landed:0:160}' ($(head -c 120 "$O/late-nid.err" | tr '\n' ' ')); removed after: ${gone_at:-never (40 s)} s; $DRV entry '$hpn'"
  if [[ "$landed" == *"$LATE"* ]] && [ -n "$gone_at" ] && [ "$gone_at" -le 30 ] && [ "$hpn" = "$NODE" ]; then case_line topo_r8_r6_5_late_node_write_repaired PASS "$why"
  else case_line topo_r8_r6_5_late_node_write_repaired FAIL "$why (want the late entry gone within the 30 s resync, $DRV kept)"; fi
  [ -n "$(nid_for "$LATE")" ] && kc patch node "$NODE" --type=merge -p "{\"metadata\":{\"annotations\":{\"csi.volume.kubernetes.io/nodeid\":$(nid | python3 -I -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); d.pop(sys.argv[1],None); print(json.dumps(json.dumps(d,separators=(",",":"))))' "$LATE")}}}" >/dev/null 2>&1 || true
  lset=$(kc label node "$NODE" --overwrite "$TK=rk-changed" -o jsonpath='{.metadata.labels.topology\.hostpath\.csi/node}' 2>/dev/null || true)
  t0=$SECONDS; back_at=""
  for _ in $(seq 1 40); do [ "$(lbl)" = "$NODE" ] && { back_at=$((SECONDS - t0)); break; }; sleep 1; done
  val r8_changed_label_after_30s "$([ -n "$back_at" ] && [ "$back_at" -le 30 ] && echo restored || echo changed)"
  why="admin overwrote $TK of the registered $DRV to '${lset}'; value back to $NODE after: ${back_at:-never (40 s)} s; now '$(lbl)'"
  if [ "$lset" = rk-changed ] && [ -n "$back_at" ] && [ "$back_at" -le 30 ]; then case_line topo_r8_changed_label_value_restored PASS "$why"
  else case_line topo_r8_changed_label_value_restored FAIL "$why (want the registered driver's value restored within 30 s)"; fi
  [ "$(lbl)" = "$NODE" ] || kc label node "$NODE" --overwrite "$TK=$NODE" >/dev/null 2>&1 || true
  log "[3a] F-321-A2-2: admin removes the label: a periodic pass must not re-add it; a restart and a re-registration (kind = reference)"
  pres() { [ -n "$1" ] && echo present || echo absent; }
  plugin_up() { [ "$(kc get pod -n default csi-hostpathplugin-0 -o jsonpath='{.status.phase}' 2>/dev/null)" = Running ] && [ "$(listed)" -ge 1 ]; }
  listed() { kc get csinode "$NODE" -o jsonpath='{.spec.drivers[*].name}' 2>/dev/null | grep -cw "$DRV" || true; }
  kc label node "$NODE" "$TK-" >/dev/null 2>&1 || true; sleep 90; La=$(lbl); val a2_2_after_periodic_90s "$(pres "$La")"
  stop_server; start_server || log "server not ready after the A2-2 restart"
  until_true 240 plugin_up || true; sleep 90; Lr=$(lbl); val a2_2_after_restart_90s "$(pres "$Lr")"
  # make the re-registration step discriminating: the label is removed again (if the restart brought it back) first
  kc label node "$NODE" "$TK-" >/dev/null 2>&1 || true; sleep 30; Lp=$(lbl)
  kc delete pod -n default csi-hostpathplugin-0 --wait=false >/dev/null 2>&1 || true
  sleep 5; until_true 240 plugin_up || true
  for _ in $(seq 1 120); do [ "$(lbl)" = "$NODE" ] && break; sleep 1; done; Lb=$(lbl); val a2_2_after_reregistration "$(pres "$Lb")"
  why="label 90 s after the admin removed it: '${La}'; after a server restart + 90 s: '${Lr}' (compared with kind); removed again, 30 s: '${Lp}'; after the plugin pod re-registered: '${Lb}'"
  if [ -z "$La" ] && [ -z "$Lp" ] && [ "$Lb" = "$NODE" ]; then case_line topo_r6_a2_2_admin_removed_periodic_then_reregistered PASS "$why"
  else case_line topo_r6_a2_2_admin_removed_periodic_then_reregistered FAIL "$why"; fi
  log "[3] unregister: delete the plugin StatefulSet (node-driver-registrar removes its registration socket)"
  kc get statefulset -n default csi-hostpathplugin -o json | python3 -I -c 'import json,sys
d=json.load(sys.stdin); m=d["metadata"]
for k in ("resourceVersion","uid","creationTimestamp","generation","managedFields"): m.pop(k,None)
(m.get("annotations") or {}).pop("kubectl.kubernetes.io/last-applied-configuration",None); d.pop("status",None)
print(json.dumps(d))' >"$R/plugin-sts.json" || true
  # the EXIT trap re-collects driver-*.log after the plugin is gone: keep these under their own names
  kc logs -n default csi-hostpathplugin-0 -c hostpath >"$O/pre-unregister-hostpath.log" 2>&1 || true
  kc logs -n default csi-hostpathplugin-0 -c node-driver-registrar >"$O/pre-unregister-registrar.log" 2>&1 || true
  kc delete statefulset -n default csi-hostpathplugin --wait=false >/dev/null 2>&1 || true
  until_true 120 sh -c "! kubectl --kubeconfig $KC get pod -n default csi-hostpathplugin-0" || true
  for _ in $(seq 1 120); do [ "$(listed)" -eq 0 ] && [ -z "$(nid_entry)" ] && break; sleep 1; done
  sock=$(ls "$KR/plugins_registry" 2>/dev/null | tr '\n' ' ' || true); L2=$(lbl); E2=$(nid_entry); C2=$(listed)
  why="plugin pod gone: $(kc get pod -n default csi-hostpathplugin-0 >/dev/null 2>&1 && echo no || echo yes); registry dir [$sock]; CSINode lists $DRV: $C2; nodeid entry '$E2' (annotation '$(nid)'); label $TK='$L2'"
  val after_deregister_csinode_entry "$([ "$C2" -ge 1 ] && echo present || echo absent)"; val after_deregister_nodeid_entry "$([ -n "$E2" ] && echo present || echo absent)"
  val after_deregister_label "$([ -n "$L2" ] && echo present || echo absent)"
  if [ "$C2" -eq 0 ] && [ -z "$E2" ] && [ "$L2" = "$NODE" ]; then case_line topo_unregister PASS "$why"
  else case_line topo_unregister FAIL "$why"; fi
  log "[3b] re-create the plugin for the r6 legs"
  kc create -f "$R/plugin-sts.json" >/dev/null 2>&1 || log "plugin StatefulSet not re-created"
  until_true 240 plugin_up || log "plugin did not re-register after re-creation"
  # rmount <tag>: an Immediate topology PVC + a pod mounting it through the external driver (the CSI host is kept)
  rmount() { local n=rk-topo-$1 r; pvc "$n" rk-hp-topo Filesystem; pod "$n" "$n" "" 'echo RESULT MOUNTED'
    if until_true 180 bound "$n" && until_true 180 running "$n"; then r="PVC $n Bound, pod Running"; else r="PVC $n $(kc get pvc "$n" -o 'jsonpath={.status.phase}' 2>/dev/null), pod $(phase "$n")"; fi
    kc delete pod "$n" --wait=true --timeout=120s >/dev/null 2>&1 || true; kc delete pvc "$n" --wait=true --timeout=120s >/dev/null 2>&1 || true; echo "$r"; }
  # r8/r9 legs with fake plugins (.github/csi-proof/fake_plugin.py, grpcio): registration timing the unmodified hostpath
  # driver cannot produce. The watcher handshakes the sockets of its first scan one by one (BTreeMap order, 10 s RPC
  # deadline), so twelve "hold" sockets whose NodeGetInfo outlives the deadline keep the initial scan open ~120 s.
  FP=$(cd "$(dirname "$0")" && pwd)/fake_plugin.py; FPIDS=(); GRPC_OK=no
  # r9c: the runner image's debian typing_extensions cannot be uninstalled by pip, so pip gets --ignore-installed (and the
  # distro package is tried first)
  { python3 -I -c 'import grpc' 2>/dev/null || { sudo -n apt-get install -y -q python3-grpcio && python3 -I -c 'import grpc'; } ||
    python3 -m pip install --quiet --break-system-packages --ignore-installed grpcio==1.86.1; } >"$O/pip-grpcio.log" 2>&1
  python3 -I -c 'import grpc' 2>>"$O/pip-grpcio.log" && GRPC_OK=yes
  fake() { # mode name node-id tag
    HOLD_S=${HOLD_S:-100} python3 -I "$FP" "$1" "$2" "$3" "$KR/plugins_registry/$4-reg.sock" "$KR/plugins/$4/csi.sock" "$O/fake-$4.log" >>"$O/fake-$4.out" 2>&1 & FPIDS+=($!); }
  fakes_stop() { local p; for p in "${FPIDS[@]}"; do kill "$p" 2>/dev/null || true; done; for p in "${FPIDS[@]}"; do wait "$p" 2>/dev/null || true; done; FPIDS=()
    rm -f "$KR"/plugins_registry/*rkf-*-reg.sock; rm -rf "$KR"/plugins/*rkf-*; }
  if [ "$GRPC_OK" != yes ]; then
    case_line topo_r8_r7_4_refused_before_scan_unpublished FAIL "setup: grpcio could not be installed ($(tail -c 200 "$O/pip-grpcio.log" | tr '\n' ' '))"
    case_line topo_r8_r7_5_stale_nodeid_pruned_near_full_budget FAIL "setup: grpcio could not be installed"
    for c in topo_r10_r9_1_deregistered_withdrawn_under_bad_annotation topo_r10_r9_1_failed_restart_withdrawn_under_bad_annotation \
      topo_r10_r9_2_label_conflict_never_recreates_removed topo_r10_r9_3_lower_version_duplicate_refused_incumbent_kept \
      topo_r10_r9_3_equal_version_duplicate_refused_incumbent_kept topo_r10_r9_4_same_path_replacement_entry_kept_until_node_write \
      topo_r10_r8_4_fresh_drift_repaired_after_label_contention topo_r10_r8_5_prescan_nodegetinfo_failure_withdrawn; do
      case_line "$c" FAIL "setup: grpcio could not be installed"; done
  else
    log "[3r8b] R7-4: a registration refused (NotifyRegistrationStatus(true) fails) while the initial scan is still open"
    F=rkf-f.csi.example.com
    stop_server; fakes_stop
    fake refuse "$F" f-1 0a-rkf-f
    for i in 01 02 03 04 05 06 07 08 09 10 11 12; do HOLD_S=30 fake hold "rkf-h$i.csi.example.com" "h-$i" "0b$i-rkf-h"; done
    sleep 3; ok=yes; start_server || ok="server not ready"
    fseen=0; tref=""
    for _ in $(seq 1 240); do
      [ "$(csin "$F")" -ge 1 ] || [ -n "$(nid_for "$F")" ] && fseen=$((fseen + 1))
      [ -z "$tref" ] && tref=$(awk '/REFUSED/{print int($1); exit}' "$O/fake-0a-rkf-f.log" 2>/dev/null)
      [ -n "$tref" ] && [ $(( $(date +%s) - tref )) -ge 15 ] && break
      sleep 0.5; done
    Cf=$(csin "$F"); Ef=$(nid_for "$F"); tobs=$(date +%s)
    nh=$(cat "$O"/fake-0b*-rkf-h.log 2>/dev/null | grep -c hold-start || true)
    lastst=$(cat "$O"/fake-0b*-rkf-h.log 2>/dev/null | awk '/hold-start/{if (int($1) > t) t = int($1)} END{print t + 0}')
    open=no; if [ "$nh" -lt 12 ] || [ $((tobs - lastst)) -lt 10 ]; then open=yes; fi
    nref=$(grep -c REFUSED "$O/fake-0a-rkf-f.log" 2>/dev/null || true)
    why="$([ "$ok" = yes ] || echo "$ok; ")$F refused its acknowledgement ${nref:-0} time(s) (first at ${tref:-never}); observed $([ -n "$tref" ] && echo $((tobs - tref)) || echo -) s later with the initial scan still open: $open (hold sockets reached: $nh/12, last hold started $((tobs - lastst)) s before); CSINode lists $F: $Cf, nodeid entry '$Ef'; polls that saw $F published: $fseen"
    if [ -z "$tref" ]; then case_line topo_r8_r7_4_refused_before_scan_unpublished FAIL "$why (the watcher never acknowledged $F within 120 s)"
    elif [ "$open" != yes ]; then case_line topo_r8_r7_4_refused_before_scan_unpublished_info INFO "[F-321-A2-4-R7-4] NOT_COVERED: the initial scan had completed before the observation :: $why"
    elif [ "$Cf" -eq 0 ] && [ -z "$Ef" ]; then case_line topo_r8_r7_4_refused_before_scan_unpublished PASS "$why"
    else case_line topo_r8_r7_4_refused_before_scan_unpublished FAIL "$why (want $F absent from the CSINode and the nodeid annotation before the scan completes)"; fi
    case_line topo_r8_r7_4_deregistered_before_scan_info INFO "[F-321-A2-4-R7-4] NOT_COVERED: a socket removed during the initial scan is only processed after it (one watcher task), so a pre-scan deregistration of a published driver cannot be staged from outside; the refused variant above is counted"
    for _ in $(seq 1 180); do [ "$(cat "$O"/fake-0b*-rkf-h.log 2>/dev/null | grep -c hold-start || true)" -ge 12 ] && break; sleep 1; done
    sleep 12; fakes_stop; until_true 240 plugin_up || log "hostpath not registered after the R7-4 leg"
    sleep 5; note_after=$(csin "$F")/$(nid_for "$F"); log "R7-4 after the fakes stopped: $F CSINode/nodeid '$note_after'"

    log "[3r8c] R7-5: a stale nodeID is pruned after a restart while the Node's annotations are 16 bytes under the 256 KiB budget"
    G=rkf-g.csi.example.com; PADK=rkcsi.example.com/pad
    fake ok "$G" g-1 rkf-g
    gpub=no; for _ in $(seq 1 120); do [ "$(nid_for "$G")" = g-1 ] && [ "$(csin "$G")" -ge 1 ] && { gpub=yes; break; }; sleep 1; done
    kc get node "$NODE" -o json >"$R/node-prepad.json" 2>/dev/null || true
    python3 -I - "$R/node-prepad.json" "$PADK" >"$R/pad.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))["metadata"].get("annotations") or {}
tot = sum(len(k.encode()) + len(v.encode()) for k, v in a.items())
n = 262144 - 16 - tot - len(sys.argv[2].encode())
print(json.dumps({"metadata": {"annotations": {sys.argv[2]: "p" * n}}}))
PY
    kc patch node "$NODE" --type=merge --patch-file "$R/pad.json" >"$O/pad.out" 2>&1 || log "pad patch refused: $(tail -c 200 "$O/pad.out")"
    atot() { kc get node "$NODE" -o json 2>/dev/null | python3 -I -c 'import json,sys
a=json.load(sys.stdin)["metadata"].get("annotations") or {}
print(sum(len(k.encode())+len(v.encode()) for k,v in a.items()), len(a.get(sys.argv[1], "")))' "$PADK" 2>/dev/null || echo "? ?"; }
    read -r tot0 pad0 < <(atot)
    stop_server; fakes_stop; ln0=$(wc -l <"$O/rk.log"); ok=yes
    start_server || ok="server not ready"
    until_true 240 plugin_up || ok="${ok/yes/}hostpath not re-registered"
    gone_at=""; t0=$SECONDS; for _ in $(seq 1 120); do [ -z "$(nid_for "$G")" ] && { gone_at=$((SECONDS - t0)); break; }; sleep 1; done
    read -r tot1 pad1 < <(atot)
    e422=$(tail -n +"$((ln0 + 1))" "$O/rk.log" | grep -ciE '422|too long: must have at most 262144|Request entity too large' || true)
    hpn=$(nid_entry)
    why="$([ "$ok" = yes ] || echo "$ok; ")$G published before the restart: $gpub; annotations padded to $tot0 B (budget 262144, pad $pad0 B); after the restart (G's plugin gone) its nodeID removed after: ${gone_at:-never (120 s)} s; annotations now $tot1 B, pad $pad1 B; $DRV entry '$hpn'; 422/too-long lines in the server log since the restart: $e422"
    if [ "$gpub" = yes ] && [ "$tot0" = 262128 ] && [ -n "$gone_at" ] && [ "$pad1" = "$pad0" ] && [ "${e422:-0}" -eq 0 ] && [ "$hpn" = "$NODE" ]; then
      case_line topo_r8_r7_5_stale_nodeid_pruned_near_full_budget PASS "$why"
    elif [ "$gpub" != yes ]; then case_line topo_r8_r7_5_stale_nodeid_pruned_near_full_budget FAIL "precondition: $G was not published before the restart, so pruning was not exercised; $why"
    else case_line topo_r8_r7_5_stale_nodeid_pruned_near_full_budget FAIL "$why (want the stale nodeID pruned, padding kept, no 422)"; fi
    kc patch node "$NODE" --type=merge -p "{\"metadata\":{\"annotations\":{\"$PADK\":null}}}" >/dev/null 2>&1 || log "pad not removed"
    [ -n "$(nid_for "$G")" ] && log "stale $G nodeID still present after the R7-5 leg"
    # r10 (coordinator 2026-12-15): R9-1..R9-4 + R8-4/R8-5 regression legs, INFO lines (.github/csi-proof/topo-r10.sh)
    # shellcheck source=topo-r10.sh
    . "$(cd "$(dirname "$0")" && pwd)/topo-r10.sh"
  fi
  builtin() { kc get csinode "$NODE" -o jsonpath='{.spec.drivers[*].name}' 2>/dev/null | grep -cw local.csi.rustkube.io || true; }
  log "[3c] F-321-A2-1 + RC16FC-01-A (disabled): label removed, restart with --no-local-csi; the registration must label again"
  kc label node "$NODE" "$TK-" >/dev/null 2>&1 || true
  stop_server; RK_EXTRA=(--no-local-csi); pre=""; start_server || pre="server not ready with --no-local-csi; "
  until_true 240 plugin_up || pre="${pre}driver not re-registered; "
  for _ in $(seq 1 120); do [ "$(lbl)" = "$NODE" ] && break; sleep 1; done
  Ld=$(lbl); Ed=$(nid_entry); Cd=$(listed); Bd=$(builtin)
  why="${pre}--no-local-csi: label '$Ld' (want $NODE), nodeid entry '$Ed', CSINode lists $DRV: $Cd, built-in local.csi.rustkube.io listed: $Bd"
  if [ -z "$pre" ] && [ "$Ld" = "$NODE" ] && [ "$Ed" = "$NODE" ] && [ "$Cd" -ge 1 ]; then case_line topo_r6_a2_1_no_local_csi_external_labels PASS "$why"
  else case_line topo_r6_a2_1_no_local_csi_external_labels FAIL "$why"; fi
  m=$(rmount nolocal)
  if [ -z "$pre" ] && [ "${m#*Bound, pod Running}" != "$m" ]; then case_line topo_r6_fc01a_no_local_csi_external_host_kept PASS "${pre}--no-local-csi: $m; CSINode lists $DRV: $Cd"
  else case_line topo_r6_fc01a_no_local_csi_external_host_kept FAIL "${pre}--no-local-csi: $m; CSINode lists $DRV: $Cd"; fi
  # r9c: the r9 symlinked csi-local never reached LocalCsi::Failed: run_csi_preflight (csi.rs) refuses to START the server on
  # symlinked CSI state (intentional fail-closed, run 49449251642). The reachable Failed state is the K3s storage-root guard:
  # the K3s local-path root $LPR is present and --adopt-k3s-local-path is dropped, so open_node returns LocalCsi::Failed
  # while the server, the kubelet and the external driver keep running.
  log "[3d] RC16FC-01-A (failed): K3s storage root present without --adopt-k3s-local-path (LocalCsi::Failed), default flags"
  stop_server; RK_EXTRA=(); RK_ADOPT=(); pre=""; ln0=$(wc -l <"$O/rk.log")
  start_server || pre="server not ready with the built-in driver failed; "
  fl=$(tail -n +"$((ln0 + 1))" "$O/rk.log" | grep -i 'csi-local\|local csi\|local_csi\|K3s local-path' | head -2 | cut -c1-220 | tr '\n' ' ')
  if [ -n "$pre" ] && tail -n +"$((ln0 + 1))" "$O/rk.log" | grep -q 'start server: Config'; then
    case_line topo_r6_fc01a_failed_local_csi_external_host_kept_info INFO "NOT_COVERED [RC16FC-01-A]: a startup preflight refused the restart without --adopt-k3s-local-path, so LocalCsi::Failed was not reached (log: ${fl:-$(tail -n 3 "$O/rk.log" | cut -c1-220 | tr '\n' ' ')})"
  else
    until_true 240 plugin_up || pre="${pre}driver not re-registered; "
    Cf=$(listed); Ef=$(nid_entry); Bf=$(builtin); m=$(rmount failed)
    why="${pre}built-in failed (log: ${fl:-no csi-local line}); CSINode lists $DRV: $Cf, nodeid entry '$Ef', built-in listed: $Bf; $m"
    if [ -z "$pre" ] && [ -n "$fl" ] && [ "$Cf" -ge 1 ] && [ "$Ef" = "$NODE" ] && [ "${m#*Bound, pod Running}" != "$m" ]; then case_line topo_r6_fc01a_failed_local_csi_external_host_kept PASS "$why"
    else case_line topo_r6_fc01a_failed_local_csi_external_host_kept FAIL "$why"; fi
  fi
  stop_server; RK_ADOPT=(--adopt-k3s-local-path)
  start_server || log "server not ready after restoring --adopt-k3s-local-path"
  until_true 240 plugin_up || true
  case_line topo_r6_a2_4_r5_6_rollback_converges_info INFO "NOT_COVERED [F-321-A2-4-R5-6]: an immutable replacement that is published and then rolled back by the registry cannot be staged from outside with the unmodified driver (needs two sockets with one name and a registry rollback hook); covered by the worker's deterministic test"
  log "[4] set a conflicting label, restart the server"
  pre=""
  until_true 240 sh -c "kubectl --kubeconfig $KC get csinode $NODE -o jsonpath='{.spec.drivers[*].name}' | grep -qw $DRV" || pre="${pre}driver did not re-register before the conflict ($(listed)); "
  kc label node "$NODE" --overwrite "$TK=rk-conflict" >/dev/null || pre="${pre}conflicting label not set; "
  stop_server; start_server || pre="${pre}server not ready after restart; "
  until_true 240 kc get pod -n default csi-hostpathplugin-0 || true
  rej=0
  for _ in $(seq 1 180); do
    rej=$( { kc logs -n default csi-hostpathplugin-0 -c node-driver-registrar 2>/dev/null; kc logs -n default csi-hostpathplugin-0 -c node-driver-registrar --previous 2>/dev/null; } | grep -c 'Registration process failed with error' || true)
    [ "${rej:-0}" -ge 1 ] && break; sleep 1; done
  sleep 15
  C3=$(listed); E3=$(nid_entry); L3=$(lbl)
  { kc logs -n default csi-hostpathplugin-0 -c node-driver-registrar 2>/dev/null; kc logs -n default csi-hostpathplugin-0 -c node-driver-registrar --previous 2>/dev/null; } >"$O/registrar-after-conflict.log" || true
  col=$(grep -ci 'collision' "$O/rk.log" || true)
  why="${pre}registrar "Registration process failed" lines: ${rej:-0}; CSINode lists $DRV: $C3; nodeid entry '$E3' (annotation '$(nid)'); label '$L3'; 'collision' lines in the RustKube log: $col"
  # r8 restores a registered driver's changed label value while the server runs, so the conflicting value no longer
  # survives until the restart (single node: the API is down while the server is): reported only
  case_line topo_conflict_restart_info INFO "[parity] superseded by the r8 label-value restore (the conflict is undone before the restart) :: $why"
  log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE, topo)"
  exit 0
fi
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

log "[3] fc03 block"
pvc rk-block rk-hp Block
pod rk-block rk-block "" 'if [ -b /dev/rkblk ]; then echo RESULT BLOCK_DEVICE; else echo RESULT NOT_BLOCK; ls -la /dev/rkblk 2>&1; fi' block
if until_true 240 logs_has rk-block 'RESULT '; then
  logs_has rk-block 'RESULT BLOCK_DEVICE' && case_line fc03_block PASS "/dev/rkblk is a block device in the pod" \
    || case_line fc03_block FAIL "pod started but /dev/rkblk is not a block device: $(kc logs rk-block 2>&1 | tr '\n' ' ' | cut -c1-200)"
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
# RustKube's own log is the gate. The upstream hostpath driver logs each raw request in its `gRPCCall` line (its own
# debug logging, secrets included: run 49201921376), so its count is reported, not gated. grep -c exits 1 on 0 matches.
rk_leaks=$(grep -c -- "$SECRET_VALUE" "$O/rk.log" 2>/dev/null || true); drv_leaks=$(grep -c -- "$SECRET_VALUE" "$R/driver.log" 2>/dev/null || true)
if [ "${rk_leaks:-0}" -eq 0 ]; then case_line fc06_secret_not_logged PASS "secret value absent from the RustKube server log (upstream driver's own gRPCCall log: ${drv_leaks:-0})"
else case_line fc06_secret_not_logged FAIL "secret value appears ${rk_leaks} time(s) in the RustKube server log (driver: ${drv_leaks:-0})"; fi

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

if running lp-1 && running lp-2; then
  log "[7b] server (node) restart with two pods sharing the adopted volume, then delete lp-2"
  stop_server; start_server || log "server restart: not ready"
  until_true 240 running lp-1 || true; until_true 240 running lp-2 || true
  pre="after restart lp-1 $(phase lp-1) lp-2 $(phase lp-2)"
  kc delete pod lp-2 --wait=false >/dev/null 2>&1 || true; t0=$SECONDS; gone=no
  for _ in $(seq 1 120); do kc get pod lp-2 >/dev/null 2>&1 || { gone=yes; break; }; sleep 1; done
  rd=$(kc exec lp-1 -- cat /data/sentinel 2>&1 | tail -1 || true)
  why="$pre; lp-2 gone after delete: $gone ($((SECONDS - t0)) s); lp-1 $(phase lp-1) reads the volume: ${rd:-nothing}"
  if [ "$gone" = yes ] && running lp-1 && [ "$rd" = sentinel ]; then case_line fc05_restart_terminating PASS "$why"
  else case_line fc05_restart_terminating FAIL "$why; lp-2: $(kc get pod lp-2 -o 'jsonpath={.metadata.deletionTimestamp} {.status.phase}' 2>/dev/null)"; fi
else case_line fc05_restart_terminating FAIL "precondition: lp-1 $(phase lp-1), lp-2 $(phase lp-2) not both Running"; fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
