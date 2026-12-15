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
# r4 (prepared for the r4 head; same NEG):
#   fc05_foreign_mount_held  pod fm-1 on adopted volume 6; while the server is stopped a tmpfs is mounted over its
#                        Complete publication target: after the restart the foreign mount, its marker and the adopted
#                        directory are untouched (no walk, no unmount) and the pod is held (FailedMount after restart)
#   fc05_walk_crash_resumes  adopted volume 7 with many gid-0 files, pod cw-1 (fsGroup 7272): the server is killed -9 while
#                        the ownership walk is half done; after the restart every file has gid 7272
#   fc05_unstage_once_across_restart  sha-a + sha-b share a staged hostpath volume: delete sha-a, restart, delete sha-b:
#                        exactly one NodeUnstageVolume for the handle, and only after sha-b is deleted
#   fc02_same_handle_reverse_restart  the pod refused by fc02_same_handle_refused (named to sort first) and the original
#                        pod both exist across a restart: the original keeps writing its volume (mounted, no
#                        NodeUnpublish of its target since the restart), the second is still refused
#   fc02_drift_restart_token  (INFO since 2026-12-14: F-346, counted in the F-346 pair; so is
#                        csi_r4_projections_refresh_while_claim_waits) drift-1 (nodeAffinity drifted, case 3) also mounts a projected SA token (expirationSeconds
#                        600); across the restart the token file content and mtime still change (refresh at ~80%)
#   fc06_republish_rotated  CSIDriver requiresRepublish=true; pod rp-1 on a secret-backed volume; the Secret is rotated
#                        right before the server stops (single-node: the API is offline with the kubelet); after the
#                        restart a NodePublishVolume for rp-1 carries the NEW value and none carries the old one
# r4 head (t3/rc17-csi-bridge-r4 02c5c0cc5; replaces fc06_republish_rotated and fc05_foreign_mount_held above):
#   csi_r4_restart_republish_rotated_secrets  requiresRepublish=true, rp-1 on a publish-secret volume, Secret rotated
#                        right before the stop: after the restart a NodePublishVolume for rp-1 carries the NEW value
#                        (never the old), AND it is republished on every periodic refresh: >= 2 NodePublishVolume for
#                        rp-1's target in a 150 s window (>= 2 x the kubelet's 60 s VOLUME_REFRESH)
#   csi_r4_foreign_cover_held_then_recovers  fm-1 on adopted volume 6; a tmpfs mounted over its publication while the
#                        server is down: after the restart the pod is held (FailedMount), the cover and the publication
#                        beneath it are untouched (mountinfo: both still mounted, same mount IDs), no ownership walk;
#                        once the cover is unmounted the pod recovers: no further FailedMount, /data reads the sentinel
#   csi_r4_pod_deleted_while_down_single_unstage  dw-a + dw-b share a staged hostpath volume; dw-a is removed from the
#                        store while the server is down (offline `store delete-key`); after the restart: no
#                        NodeUnstageVolume (dw-b still uses it); deleting dw-b then gives exactly ONE NodeUnstageVolume
#   csi_r4_projections_refresh_while_claim_waits  drift-1 (claim waiting: PV nodeAffinity drifted) also mounts a
#                        projected ConfigMap + downwardAPI volume: after the restart the ConfigMap and the pod's labels
#                        change, and the plain ConfigMap, the projected ConfigMap and downwardAPI files and the token all
#                        refresh while the claim still waits
#   csi_r4_rc16_r4_rc16_journal  (updown.sh) rc16 -> head -> rc16 on one data dir with vol_data.json journals
# r5 cases ([15]; r4 cases kept):
#   csi_r5_crash_after_unpublish_before_unstage  cr-1 deleted; SIGKILL on the driver's NodeUnpublishVolume answer while
#                        a strace delay (3 s on the driver's state-file writes) holds NodeUnstageVolume; after the restart
#                        exactly one NodeUnstageVolume, volumesInUse dropped only after it, the same-handle PV rk-cr-dup
#                        not staged before it
#   csi_r5_token_600s_rotations_across_restart_backoff  tk-1 crash-loops with a 600 s projected token (API minimum):
#                        >= 2 rotations, each on disk before the previous token's exp, one spanning a server restart
#   csi_r5_mixed_pod_secret_rotation_reaches_driver  mx-1: waiting local claim + publish-secret CSI volume
#                        (requiresRepublish); the rotated Secret reaches a later NodePublishVolume while the claim waits
#   csi_r5_rwo_local_shared_cover_one_target  sh-1 + sh-2 on one RWO local PV; a cover over sh-1's target only:
#                        sh-1 held (FailedMount, cover kept), sh-2 keeps running, no restart, mounts unchanged
#   csi_r5_attach_required_metadata_change_or_detach_during_recovery  VA attachmentMetadata changed (em-1) and
#                        attached=false (ed-1) with the real csi-attacher SIGSTOPped, then a server restart: both held,
#                        mounts kept; recovered after the metadata is restored and the attacher resumes (reattach)
# r6 cases ([16]; r4 + r5 cases kept):
#   csi_r6_slow_failing_publish_does_not_block_healthy_pod  sl-1 + sl-2 share a volume whose NodePublishVolume fails
#                        after 6 s (strace: delayed EIO on the driver's bind mount); hc-3 (adopted local) runs <= 30 s,
#                        hc-4 (other hostpath volume) <= 60 s; times recorded
#   csi_r6_target_failed_precondition_sibling_mounts_and_refreshes  a gRPC proxy answers FAILED_PRECONDITION to fp-2's
#                        NodePublishVolume only; sib-3 on the same staged volume mounts, ConfigMap/label updates reach
#                        sib-3 and fp-1, no unstage
# A setup failure writes FAIL for every case of the script not yet written (expected.txt), so nothing goes uncounted.
# The upstream driver's container output is filtered (its raw `gRPCCall` JSON, which carries Secret values, is dropped
# from what RustKube stores as its container log) and the full raw output goes to a harness-only side file
# ($R/drvraw/raw.log, read for the value checks), so a value found in anything RustKube stores came from RustKube.
# The server runs WITHOUT --stop-runtime-on-exit (r3): the managed runtime and pods survive a server restart, as on a
# homelab node (KillMode=process), so "restart" is a kubelet/agent restart, not a pod restart.
# Reboot cases (fc05_reboot_one_walk, fc05_adopted_survives_restart_reboot) are in reboot.sh (booted nspawn node).
# Exit 0 after the cases are written (the pair verdict is computed by the workflow), 4 on a setup failure.
set -euo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
# audit2 ledger ids (user rule 2026-12-14; coordinator for csi-bridge r6): counted cases without one are [parity]
declare -A TAG=([csi_r6_slow_failing_publish_does_not_block_healthy_pod]="[RC16FC-05-K]"
  [csi_r6_target_failed_precondition_sibling_mounts_and_refreshes]="[RC16FC-05-L]" [csi_r4_foreign_cover_held_then_recovers]="[RC16FC-02-B]"
  [fc02_drift_restart_token]="[RC16FC-02-B]" [csi_r4_projections_refresh_while_claim_waits]="[RC16FC-02-B]"
  [csi_r6_s5_waiting_claim_token_rotates_across_restart]="[RC16FC-02-B]" [csi_r6_d_unpinned_successor_stage_unstaged]="[RC16FC-05-D]"
  [csi_r7_j_lost_target_never_empty_to_container]="[RC16FC-05-J]" [csi_r7_j_replaced_target_never_handed]="[RC16FC-05-J]"
  [csi_r7_j_repair_lost_target_republished]="[RC16FC-05-J-repair][RC16FC-05-I-restart]"
  [csi_p1b_pod_released_volumesinuse_until_unstage]="[P1-1b]" [csi_p1b_shared_volume_unstaged_after_last_user]="[P1-1b][RC16FC-05-D-pin]"
  [csi_r4_pod_deleted_while_down_single_unstage]="[RC16FC-05-D-sync]" [csi_r5_crash_after_unpublish_before_unstage]="[RC16FC-05-D-unstage]"
  [csi_r10_r901_restart_never_shrinks_volumesinuse]="[RC16FC-05-R9-01]" [csi_r10_r902_stage_after_reported_in_use]="[RC16FC-05-R9-02]"
  [csi_r10_r902_staged_va_kept_after_consumer_left]="[RC16FC-05-R9-02]" [csi_r10_r905_unbound_claim_does_not_block_unstage]="[RC16FC-05-R9-05]"
  [csi_r10_r906_departed_journal_lost_stage_kept]="[RC16FC-05-R9-06]" [csi_r10_r906_successor_waits_stage_kept]="[RC16FC-05-R9-06]"
  [csi_r10_r906_stage_path_matches_upstream]="[RC16FC-05-R9-06]")
case_line() { local t=""; [ "$2" = INFO ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
HERE=$(cd "$(dirname "$0")" && pwd)
die() { log "SETUP FAILED: $*"
  local c; for c in $(awk '$1 == "proof" {print $2}' "$HERE/expected.txt" 2>/dev/null); do
    grep -q "^CASE $c " "$O/cases.txt" || case_line "$c" FAIL "setup: $*"; done; exit 4; }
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
U1=$(uu); U2=$(uu); U3=$(uu); U5=$(uu); U6=$(uu); U7=$(uu); U8=$(uu); U9=$(uu); U10=$(uu)
LP1=$LPR/pvc-${U1}_default_rk-lp; LP2=$LPR/pvc-${U2}_default_rk-lp2; LP3=$LPR/pvc-${U3}_default_rk-lp3
LP5=$LPR/pvc-${U5}_default_rk-lp5   # case 5: must NOT exist when the server starts (lazy adoption)
LP6=$LPR/pvc-${U6}_default_rk-lp6; LP7=$LPR/pvc-${U7}_default_rk-lp7
SECRET_VALUE3=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'); SECRET_VALUE4=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
SECRET_VALUE5=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'); SECRET_VALUE6=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
LP8=$LPR/pvc-${U8}_default_rk-lp8   # r5 (c): never created (the local claim waits)
LP9=$LPR/pvc-${U9}_default_rk-lp9   # r5 (d): RWO local volume shared by sh-1 + sh-2
LP10=$LPR/pvc-${U10}_default_rk-lp10   # r6 (a): the healthy pod's adopted local volume
RK_PID=
DRVRAW=$R/drvraw/raw.log
drv_raw() { cat "$DRVRAW" 2>/dev/null || true; }
cleanup() { rc=$?; set +e   # never let a dead server change the exit code here
  kc logs -n default csi-hostpathplugin-0 -c hostpath >"$O/driver-hostpath.log" 2>&1 || true
  drv_raw >"$O/driver-hostpath-raw.log"   # scrubbed below with every other collected file
  umount "${FM_T:-/nonexistent}" 2>/dev/null || true; umount "${SH1_T:-/nonexistent}" 2>/dev/null || true
  [ -n "${TKW_PID:-}" ] && kill "$TKW_PID" 2>/dev/null; [ -n "${STP:-}" ] && kill "$STP" 2>/dev/null; [ -n "${STP6:-}" ] && kill "$STP6" 2>/dev/null
  [ -n "${PXP:-}" ] && { kill "$PXP" 2>/dev/null; rm -f "${SOCK:?}"; mv "$SOCK.real" "$SOCK"; }; for p in ${APIDS:-}; do kill -CONT "$p" 2>/dev/null; done
  for c in node-driver-registrar csi-provisioner csi-attacher; do kc logs -n default csi-hostpathplugin-0 -c "$c" >"$O/driver-$c.log" 2>&1 || true; done
  kc get pods,pvc,pv,volumeattachments,csinode -A -o wide >"$O/objects.txt" 2>&1 || true
  kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1 || true
  # the secret value must never leave the runner: scrub every collected file (the check itself ran before)
  for f in "$O"/*; do [ -f "$f" ] && sed -i -e "s/$SECRET_VALUE/<redacted>/g" -e "s/$SECRET_VALUE2/<redacted-2>/g" -e "s/$SECRET_VALUE3/<redacted-3>/g" -e "s/$SECRET_VALUE4/<redacted-4>/g" -e "s/$SECRET_VALUE5/<redacted-5>/g" -e "s/$SECRET_VALUE6/<redacted-6>/g" "$f"; done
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
rm -rf "${LPR:?}"; mkdir -p "$LP1" "$LP2" "$LP3" "$LP6"; for d in "$LP1" "$LP2" "$LP3" "$LP6"; do echo sentinel >"$d/sentinel"; chmod 0755 "$d"; chmod 0644 "$d/sentinel"; done
chown -R 0:0 "$LPR"
launch_server() {
  "$B/rustkube-server-single" server --single-node --spawn-runtime --adopt-k3s-local-path \
    --data-dir "$D" --kubeconfig "$KC" --bind-addr 0.0.0.0:6443 --advertise-host "$IP" --metrics-bind-addr 127.0.0.1:10259 \
    --node-name "$NODE" --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket "$R/rt/rt.sock" --runtime-bin-dir "$B" \
    --rt-cgroup-parent /sys/fs/cgroup/rkcsi --cni-conf-dir "$R/cni/net.d" --cni-bin-dir "$R/cni/bin" >>"$O/rk.log" 2>&1 & RK_PID=$!
  echo "$(date +%s) start" >>"$O/r5-restarts.txt"
}
start_server() {
  launch_server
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
mkdir -p "$R/drvraw"
python3 -I - "$H/deploy/kubernetes-latest/hostpath/csi-hostpath-plugin.yaml" "$R/drvraw" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
img="""          image: registry.k8s.io/sig-storage/hostpathplugin:v1.18.0
          args:
            - "--drivername=hostpath.csi.k8s.io"
"""
assert s.count(img)==1, "hostpath container"
# raw output (with Secret values in its gRPCCall JSON) -> harness-only side file; RustKube stores only the rest
s=s.replace(img, img.replace("          args:\n", """          command: ["/bin/sh", "-c", "/hostpathplugin \\"$@\\" 2>&1 | tee -a /rkraw/raw.log | grep -v -F gRPCCall", "hostpathplugin"]
          args:
"""))
m="""            - mountPath: /var/lib/kubelet/plugins
              mountPropagation: Bidirectional
              name: plugins-dir
"""
assert s.count(m)==1, "plugins-dir mount"
s=s.replace(m, m+"""            - mountPath: /var/lib/kubelet/csi
              mountPropagation: Bidirectional
              name: rk-csi-dir
            - mountPath: /rkraw
              name: rk-raw-dir
""")
v="        # end csi volumes"
assert s.count(v)==1
s=s.replace(v, """        - hostPath:
            path: /var/lib/kubelet/csi
            type: Directory
          name: rk-csi-dir
        - hostPath:
            path: %s
            type: Directory
          name: rk-raw-dir
""" % sys.argv[2] + v)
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
# r5 (b): tk-1 crash-loops (its container exits) while its projected token (600 s, the API minimum) keeps rotating
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: tk-1, namespace: default}
spec:
  nodeName: $NODE
  restartPolicy: Always
  containers:
  - {name: c, image: $BUSY, command: ["sh", "-c", "head -c 20 /tok/token >/dev/null; sleep 3; exit 1"], volumeMounts: [{name: tok, mountPath: /tok}]}
  volumes: [{name: tok, projected: {sources: [{serviceAccountToken: {path: token, expirationSeconds: 600}}]}}]
EOF
T_TK0=$(date +%s); U_TK=; for _ in $(seq 1 60); do U_TK=$(kc get pod tk-1 -o 'jsonpath={.metadata.uid}' 2>/dev/null || true); [ -n "$U_TK" ] && break; sleep 1; done
: >"$O/r5-token-rotations.txt"
( last=; while :; do
    f=$(find -L "$KR/pods/$U_TK/volumes" -maxdepth 4 -name token -type f 2>/dev/null | head -n 1)
    if [ -n "$f" ]; then h=$(sha256sum "$f" 2>/dev/null | cut -c1-16)
      if [ -n "$h" ] && [ "$h" != "$last" ]; then
        e=$(python3 -I -c 'import base64, json, sys
p = open(sys.argv[1]).read().split(".")[1]; p += "=" * (-len(p) % 4)
c = json.loads(base64.urlsafe_b64decode(p)); w = (c.get("kubernetes.io") or {}).get("warnafter")
print(min(x for x in (c.get("exp"), w) if isinstance(x, int)))' "$f" 2>/dev/null || echo "?")
        echo "$(date +%s) $h $e" >>"$O/r5-token-rotations.txt"; last=$h; fi; fi
    sleep 5; done ) & TKW_PID=$!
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
  drv_raw >"$R/driver-blk.log"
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
drv_raw >"$R/driver.log"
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
  U=$(uid_of rk-sec-rot); drv_raw >"$R/driver2.log"
  pubc=$(uid_lines "$R/driver2.log" "$U" NodePublishVolume); newc=$(uid_lines "$R/driver2.log" "$U" "$SECRET_VALUE2"); oldc=$(uid_lines "$R/driver2.log" "$U" "$SECRET_VALUE")
  rk2=$(grep -F -c -- "$SECRET_VALUE2" "$O/rk.log" || true)
  why="pod rk-sec-rot $(phase rk-sec-rot); driver lines for its uid: NodePublish $pubc, new value $newc, old value $oldc; new value in the RustKube log: ${rk2:-0}"
  if running rk-sec-rot && [ "${newc:-0}" -ge 1 ] && [ "${oldc:-0}" -eq 0 ] && [ "${rk2:-0}" -eq 0 ]; then case_line fc06_secret_rotated PASS "$why"
  else case_line fc06_secret_rotated FAIL "$why"; fi
  kc delete secret rk-csi-secret >/dev/null; sleep 3
  pod rk-sec-del rk-sec "" 'echo RESULT MOUNTED'; sleep 90
  U=$(uid_of rk-sec-del); drv_raw >"$R/driver3.log"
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
drv_rpcs() { drv_raw >"$R/driver-rpcs.log"   # <handle> [from-line] [target-path substring]
  python3 -I - "$R/driver-rpcs.log" "$1" "${2:-0}" "${3:-}" <<'PY'
import json, re, sys
c = {"stage": 0, "publish": 0, "unpublish": 0, "unstage": 0}
start, sub = int(sys.argv[3]), sys.argv[4]
for n, line in enumerate(open(sys.argv[1], errors="replace"), 1):
    if n <= start:
        continue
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
    if sub and sub not in r.get("target_path", r.get("staging_target_path", "")):
        continue
    if "target_path" in r:
        c["publish" if cap else "unpublish"] += 1
    elif "staging_target_path" in r:
        c["stage" if cap else "unstage"] += 1
print(" ".join(f"{k}={v}" for k, v in c.items()))
PY
}
copy_csi_pv() { # <new-pv> <source-pv> <nodeAffinity json or "same"> [claim]: a static Retain PV naming the source's CSI volume
  # r8: [claim] pre-binds the PV (claimRef default/<claim>) so an older unbound rk-none claim (rk-pending) cannot take it
  python3 -I - "$1" "$2" "$3" "${4:-}" <<'PY' | kc apply -f - >/dev/null
import json, subprocess, sys
new, src, aff, claim = sys.argv[1:5]
pv = json.loads(subprocess.check_output(["kubectl", "get", "pv", src, "-o", "json"]))
spec = {"capacity": {"storage": "16Mi"}, "accessModes": ["ReadWriteOnce"], "persistentVolumeReclaimPolicy": "Retain",
        "storageClassName": "rk-none", "csi": pv["spec"]["csi"]}
na = pv["spec"].get("nodeAffinity") if aff == "same" else json.loads(aff)
if na:
    spec["nodeAffinity"] = na
if claim:
    spec["claimRef"] = {"namespace": "default", "name": claim}
print(json.dumps({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": new}, "spec": spec}))
PY
}
handle_of() { kc get pv "$(kc get pvc "$1" -o 'jsonpath={.spec.volumeName}' 2>/dev/null)" -o 'jsonpath={.spec.csi.volumeHandle}' 2>/dev/null || true; }
events_of() { kc get events --field-selector "involvedObject.name=$1" -o 'jsonpath={range .items[*]}{.reason}: {.message}{"\n"}{end}' 2>/dev/null || true; }
restarts() { kc get pod "$1" -o 'jsonpath={.status.containerStatuses[0].restartCount}' 2>/dev/null || echo "?"; }

log "[8] fc02 two PVs with one CSI volume handle (r3 case 4)"
pvc rk-zz-dup-orig rk-hp Filesystem; until_true 120 bound rk-zz-dup-orig || true
pod zz-dup-orig rk-zz-dup-orig "" 'while true; do date +%s > /data/hb; sleep 2; done'
if until_true 180 running zz-dup-orig; then
  H_DUP=$(handle_of rk-zz-dup-orig)
  copy_csi_pv rk-aa-dup-second "$(kc get pvc rk-zz-dup-orig -o 'jsonpath={.spec.volumeName}')" same
  pvc rk-aa-dup-second rk-none Filesystem rk-aa-dup-second; until_true 60 bound rk-aa-dup-second || true
  pod aa-dup-second rk-aa-dup-second "" 'echo RESULT UP'
  sleep 90
  events_of aa-dup-second >"$O/fc02-dup-events.txt"
  inuse=$(grep -c 'already in use' "$O/fc02-dup-events.txt" || true)
  why="aa-dup-second $(phase aa-dup-second) after 90 s (PV rk-aa-dup-second, same handle $H_DUP as zz-dup-orig's PV); 'already in use' events: ${inuse:-0}; last: $(tail -n 1 "$O/fc02-dup-events.txt" | cut -c1-220); driver for the handle: $(drv_rpcs "$H_DUP")"
  if ! started aa-dup-second && [ "${inuse:-0}" -ge 1 ]; then case_line fc02_same_handle_refused PASS "$why"
  else case_line fc02_same_handle_refused FAIL "$why"; fi
else case_line fc02_same_handle_refused FAIL "precondition: zz-dup-orig never Running (phase $(phase zz-dup-orig))"; fi
# both pods stay for fc02_same_handle_reverse_restart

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
metadata: {name: drift-1, namespace: default, labels: {rk.proof/pj: before}}
spec:
  nodeName: $NODE
  containers:
  - name: c
    image: $BUSY
    command: ["sh", "-c", "while true; do date +%s > /data/hb; cat /cfg/v > /data/cfgseen 2>/dev/null; sleep 2; done"]
    volumeMounts: [{name: v, mountPath: /data}, {name: cfg, mountPath: /cfg}, {name: tok, mountPath: /tok}, {name: pj, mountPath: /pj}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-drift}}, {name: cfg, configMap: {name: rk-cm-drift}},
            {name: tok, projected: {sources: [{serviceAccountToken: {path: token, expirationSeconds: 600}}]}},
            {name: pj, projected: {sources: [{configMap: {name: rk-cm-drift, items: [{key: v, path: v}]}}, {downwardAPI: {items: [{path: labels, fieldRef: {fieldPath: metadata.labels}}]}}]}}]
EOF
if until_true 180 running drift-1; then
  H_DR=$(handle_of rk-drift); r0=$(restarts drift-1); before=$(drv_rpcs "$H_DR"); T_TOK=$(date +%s)
  tok0=$(kc exec drift-1 -- sha256sum /tok/token 2>/dev/null | cut -c1-16 || true); tm0=$(kc exec drift-1 -- stat -L -c %Y /tok/token 2>/dev/null || true)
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

# ---- r6p (coordinator 2026-12-14, csi-bridge r6 3b30741f4): S5 waiting-claim restart [RC16FC-02-B] and 05-D [RC16FC-05-D]
fm_count() { kc get events --field-selector "involvedObject.name=$1,reason=FailedMount" -o 'jsonpath={range .items[*]}{.count}{"\n"}{end}' 2>/dev/null | awk '{s += $1} END {print s + 0}'; }
log "[7b] r6 S5: running pod with a non-adopted local Directory claim + a 600 s projected token; source renamed -> claim setup fails"
mkdir -p "$R/s5src"; echo s5 >"$R/s5src/sentinel"
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolume
metadata: {name: rk-s5pv}
spec:
  capacity: {storage: 16Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: rk-none
  local: {path: $R/s5src}
  nodeAffinity: {required: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [$NODE]}]}]}}
EOF
pvc rk-s5 rk-none Filesystem rk-s5pv; until_true 60 bound rk-s5 || true
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: s5-1, namespace: default}
spec:
  nodeName: $NODE
  containers:
  - name: c
    image: $BUSY
    command: ["sh", "-c", "while true; do date +%s > /tmp/hb; sleep 2; done"]
    volumeMounts: [{name: v, mountPath: /data}, {name: tok, mountPath: /tok}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-s5}},
            {name: tok, projected: {sources: [{serviceAccountToken: {path: token, expirationSeconds: 600}}]}}]
EOF
S5_OK=no; S5_FM0=0; S5_TOKA=; S5_R0=
if until_true 180 running s5-1; then
  S5_R0=$(restarts s5-1); mv "$R/s5src" "$R/s5src.moved"
  for _ in $(seq 1 60); do S5_FM0=$(fm_count s5-1); [ "$S5_FM0" -ge 1 ] && break; sleep 3; done
  S5_TOKA=$(kc exec s5-1 -- sha256sum /tok/token 2>/dev/null | cut -c1-16 || true)
  [ "$S5_FM0" -ge 1 ] && [ -n "$S5_TOKA" ] && S5_OK=yes
fi
log "S5 setup: $S5_OK (FailedMount count $S5_FM0, token ${S5_TOKA:-none}, s5-1 $(phase s5-1))"
log "[7c] r6 05-D: d-a alone on a publish-secret hostpath volume (recovered by the next restart)"
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Secret
metadata: {name: rk-d-sec, namespace: default}
stringData: {rkProofKey: d-$SECRET_VALUE6}
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-hp-dsec}
provisioner: hostpath.csi.k8s.io
reclaimPolicy: Delete
volumeBindingMode: Immediate
parameters:
  csi.storage.k8s.io/node-publish-secret-name: rk-d-sec
  csi.storage.k8s.io/node-publish-secret-namespace: default
EOF
pvc rk-d rk-hp-dsec Filesystem; until_true 120 bound rk-d || true
dpod() { kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default}
spec:
  nodeName: $NODE
  containers: [{name: c, image: $BUSY, command: ["sh", "-c", "while true; do date +%s > /data/$1; sleep 2; done"], volumeMounts: [{name: v, mountPath: /data}]}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-d}}]
EOF
}
dpod d-a; D_OK=no; H_D=; D_RAW0=0
if until_true 180 running d-a; then H_D=$(handle_of rk-d); D_RAW0=$(drv_raw | wc -l); [ -n "$H_D" ] && D_OK=yes; fi
log "05-D setup: $D_OK (handle ${H_D:-none})"
# the drift stays in place through the restart (fc02_drift_restart_token); the label is restored at the end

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

log "[12] fc05 ownership walk interrupted by kill -9 (r4)"
mkdir -p "$LP7"
python3 -I - "$LP7" <<'PY'
import os, sys
d = sys.argv[1]
for i in range(200):
    sub = os.path.join(d, f"d{i:03d}")
    os.mkdir(sub)
    for j in range(750):
        with open(os.path.join(sub, f"f{j:04d}"), "w") as f:
            f.write("x")
PY
chown -R 0:0 "$LP7"; chmod 0755 "$LP7"
lp_pv "pvc-$U7" "$LP7"; pvc rk-lp7 local-path Filesystem "pvc-$U7"; until_true 120 bound rk-lp7 || true
pod cw-1 rk-lp7 7272 'echo RESULT UP'
crash=$(python3 -I - "$LP7" "$RK_PID" <<'PY'
import os, random, signal, sys, time
d, pid = sys.argv[1], int(sys.argv[2])
files = [os.path.join(d, f"d{i:03d}", f"f{j:04d}") for i in range(200) for j in range(750)]
sample = random.Random(7).sample(files, 400)
t0 = time.time()
while time.time() - t0 < 150:
    n = sum(1 for f in sample if os.lstat(f).st_gid == 7272)
    if 0 < n < len(sample):
        os.kill(pid, signal.SIGKILL)
        print(f"killed mid-walk at {n}/{len(sample)} sampled files after {time.time() - t0:.1f} s")
        sys.exit(0)
    if n == len(sample):
        print(f"walk finished before the kill could land ({time.time() - t0:.1f} s): inconclusive")
        sys.exit(0)
    time.sleep(0.01)
print("no ownership walk started within 150 s")
PY
)
left_at_kill=$(find "$LP7" ! -group 7272 | wc -l)
if [[ "$crash" == killed* ]]; then wait "$RK_PID" 2>/dev/null || true; RK_PID=; start_server || log "server restart after kill -9: not ready"; fi
until_true 300 running cw-1 || true; sleep 5
left=$(find "$LP7" ! -group 7272 | wc -l)
why="150000 gid-0 files, pod cw-1 fsGroup 7272: $crash; entries not gid 7272 right after: $left_at_kill; after the restart: cw-1 $(phase cw-1), entries not gid 7272: $left, root gid $(gid "$LP7")"
if [[ "$crash" == killed* ]] && [ "$left" -eq 0 ] && running cw-1; then case_line fc05_walk_crash_resumes PASS "$why"
else case_line fc05_walk_crash_resumes FAIL "$why"; fi
kc delete pod cw-1 --wait=false >/dev/null 2>&1 || true

log "[7b] server restart with pods on adopted volumes (cases 1, 6, fc05_restart_terminating; r4 cases)"
# r4 pre-restart setup
lp_pv "pvc-$U6" "$LP6"; pvc rk-lp6 local-path Filesystem "pvc-$U6"; until_true 120 bound rk-lp6 || true
pod fm-1 rk-lp6 7171 'echo RESULT UP'
mkdir -p "$LP9"; echo sentinel >"$LP9/sentinel"; chown -R 0:0 "$LP9"; chmod 0755 "$LP9"
lp_pv "pvc-$U9" "$LP9"; pvc rk-lp9 local-path Filesystem "pvc-$U9"; until_true 120 bound rk-lp9 || true
pod sh-1 rk-lp9 "" 'echo RESULT UP'; pod sh-2 rk-lp9 "" 'while true; do date +%s > /data/sh2.hb; sleep 2; done'
pvc rk-sh rk-hp Filesystem; until_true 120 bound rk-sh || true
pod sha-a rk-sh "" 'echo RESULT UP'; pod sha-b rk-sh "" 'echo RESULT UP'
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Secret
metadata: {name: rk-rp-secret, namespace: default}
stringData: {rkProofKey: "$SECRET_VALUE3"}
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-hp-rp}
provisioner: hostpath.csi.k8s.io
reclaimPolicy: Delete
volumeBindingMode: Immediate
parameters:
  csi.storage.k8s.io/node-publish-secret-name: rk-rp-secret
  csi.storage.k8s.io/node-publish-secret-namespace: default
EOF
kc patch csidriver hostpath.csi.k8s.io --type=merge -p '{"spec": {"requiresRepublish": true}}' >"$O/fc06-republish-patch.txt" 2>&1 && rp_on=yes || rp_on=no
pvc rk-rp rk-hp-rp Filesystem; until_true 120 bound rk-rp || true
pod rp-1 rk-rp "" 'echo RESULT UP'
pvc rk-dw rk-hp Filesystem; until_true 120 bound rk-dw || true
pod dw-a rk-dw "" 'echo RESULT UP'; pod dw-b rk-dw "" 'while true; do date +%s > /data/dwb.hb; sleep 2; done'
for p in fm-1 sha-a sha-b rp-1 dw-a dw-b; do until_true 180 running "$p" || true; done
dw_pre=no; running dw-a && running dw-b && dw_pre=yes
H_DW=$(handle_of rk-dw); U_DWA=$(uid_of dw-a); dw_before=$(drv_rpcs "$H_DW")
U_FM=$(uid_of fm-1)
FM_T=$(awk -v u="/pods/$U_FM/volumes/" -v pv="pvc-$U6" 'index($5, u) && index($5, pv) {print $5}' /proc/self/mountinfo | tail -n 1)
lp6snap() { for f in "$LP6" "$LP6/sentinel"; do stat -c '%n gid=%g mode=%a mtime=%Y ctime=%Z' "$f"; done; }
mounts_at() { awk -v t="$1" '$5 == t {for (i = 7; i <= NF; i++) if ($i == "-") {printf "%s:%s ", $1, $(i + 1); break}}' /proc/self/mountinfo; }
g_lp6=$(gid "$LP6"); lp6snap >"$O/fc05-foreign-lp6-before.txt"
until_true 120 running sh-1 || true; until_true 120 running sh-2 || true
sh_pre=no; running sh-1 && running sh-2 && sh_pre=yes; U_SH1=$(uid_of sh-1); U_SH2=$(uid_of sh-2)
SH1_T=$(awk -v u="/pods/$U_SH1/volumes/" -v pv="pvc-$U9" 'index($5, u) && index($5, pv) {print $5}' /proc/self/mountinfo | tail -n 1)
SH2_T=$(awk -v u="/pods/$U_SH2/volumes/" -v pv="pvc-$U9" 'index($5, u) && index($5, pv) {print $5}' /proc/self/mountinfo | tail -n 1)
r_sh2=$(restarts sh-2)
kc delete pod sha-a --wait=false >/dev/null 2>&1 || true
until_true 120 sh -c "! kubectl --kubeconfig $KC get pod sha-a >/dev/null 2>&1" && g_sha=yes || g_sha=no
H_SH=$(handle_of rk-sh); sh_before=$(drv_rpcs "$H_SH")
H_ORIG=$(handle_of rk-zz-dup-orig); U_ORIG=$(uid_of zz-dup-orig)
U_RP=$(uid_of rp-1)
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
kc create secret generic rk-rp-secret --from-literal=rkProofKey="$SECRET_VALUE4" --dry-run=client -o yaml | kc apply -f - >/dev/null
RAW0=$(drv_raw | wc -l)
sleep 5
stop_server
fm_pub=$(mounts_at "${FM_T:-/nonexistent}")
fm_on=no
if [ -n "$FM_T" ] && mount -t tmpfs -o size=4m,mode=0755 rkforeign "$FM_T"; then
  echo foreign >"$FM_T/marker"; chown 0:0 "$FM_T/marker"; chmod 0600 "$FM_T/marker"; fm_on=yes
fi
fm_cov=$(mounts_at "${FM_T:-/nonexistent}")
# r5 (d): a foreign cover over ONLY sh-1's target of the shared RWO local volume
sh_pub1=$(mounts_at "${SH1_T:-/nonexistent}"); sh_pub2=$(mounts_at "${SH2_T:-/nonexistent}"); sh_on=no
if [ -n "$SH1_T" ] && mount -t tmpfs -o size=4m,mode=0755 rkforeign2 "$SH1_T"; then echo foreign >"$SH1_T/marker"; sh_on=yes; fi
sh_cov1=$(mounts_at "${SH1_T:-/nonexistent}")
# (c) dw-a leaves while the server (and its API) is down: removed from the store offline
dw_rc=0; dw_del=$("$B/rustkube-server-single" store delete-key --data-dir "$D" /registry/pods/default/dw-a 2>&1) || dw_rc=$?
dw_del=$(tail -n 2 <<<"$dw_del" | tr '\n' ' ')
T_RESTART=$(date -u +%FT%TZ)
start_server || log "server restart: not ready"
T_RS_E=$(date +%s)
# S5: the restart rewrite of the token (mtime <= T_RS_E + 30) does not count; sample the in-container token every 15 s
# for 660 s after the restart (background, harness-only file)
if [ "$S5_OK" = yes ]; then
  ( set +e; for _ in $(seq 1 46); do t=$(kc exec s5-1 -- sha256sum /tok/token 2>/dev/null | cut -c1-16); m=$(kc exec s5-1 -- stat -L -c %Y /tok/token 2>/dev/null)
      echo "$(date +%s) ${t:-none} ${m:-0}" >>"$O/s5-token-samples.txt"; [ "$(date +%s)" -ge $((T_RS_E + 660)) ] && break; sleep 15; done ) >/dev/null 2>&1 &
  S5_SAMP=$!
fi
# 05-D: with d-a recovered, its publish Secret goes, d-b (same PV) is desired but cannot preflight; d-a then d-b leave
D_STEPS=
if [ "$D_OK" = yes ]; then
  until_true 120 running d-a || true
  kc delete secret rk-d-sec >/dev/null 2>&1 || true; dpod d-b; sleep 20; D_STEPS="d-b after the Secret delete: $(phase d-b) ($(events_of d-b | tail -n 1 | cut -c1-120))"
  kc delete pod d-a --wait=false >/dev/null 2>&1 || true; for _ in $(seq 1 120); do kc get pod d-a >/dev/null 2>&1 || break; sleep 1; done
  D_STEPS+="; d-a gone: $(kc get pod d-a >/dev/null 2>&1 && echo no || echo yes)"
  kc delete pod d-b --wait=false >/dev/null 2>&1 || true; for _ in $(seq 1 120); do kc get pod d-b >/dev/null 2>&1 || break; sleep 1; done
  D_STEPS+="; d-b gone: $(kc get pod d-b >/dev/null 2>&1 && echo no || echo yes)"
  sleep 60; D_U1=$(drv_rpcs "$H_D" "$D_RAW0"); D_STEPS+="; 60 s later: $D_U1"
fi

kc create configmap rk-cm-drift --from-literal=v=3 --dry-run=client -o yaml | kc apply -f - >/dev/null 2>&1 || true
kc label pod drift-1 rk.proof/pj=after --overwrite >/dev/null 2>&1 || true; T_PJ=$(date +%s)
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

log "[13] r4 restart cases"
sleep 10; dw_mid=$(drv_rpcs "$H_DW"); dwa_api=$(kc get pod dw-a -o name 2>/dev/null || echo gone)
dwa_unp=$(drv_rpcs "$H_DW" 0 "$U_DWA")
kc delete pod dw-b --wait=false >/dev/null 2>&1 || true; t0=$SECONDS; g_dwb=
for _ in $(seq 1 120); do kc get pod dw-b >/dev/null 2>&1 || { g_dwb=$((SECONDS - t0)); break; }; sleep 1; done
sleep 10; dw_after=$(drv_rpcs "$H_DW")
cnt() { sed -n "s/.*$1=\([0-9]*\).*/\1/p" <<<"$2"; }
why="dw-a + dw-b on $H_DW (both Running before: $dw_pre), driver then: $dw_before; dw-a removed from the store while down (rc=$dw_rc: ${dw_del:0:120}); after the restart: dw-a in the API: $dwa_api, driver for the handle: $dw_mid (dw-a's target: $dwa_unp); dw-b deleted, gone: ${g_dwb:-no (>120 s)}; driver now: $dw_after"
if [ "$dw_pre" = yes ] && [ "$dwa_api" = gone ] && [ "$(cnt unstage "$dw_before")" = 0 ] && [ "$(cnt unstage "$dw_mid")" = 0 ] && [ -n "$g_dwb" ] && [ "$(cnt unstage "$dw_after")" = 1 ]; then
  case_line csi_r4_pod_deleted_while_down_single_unstage PASS "$why"
else case_line csi_r4_pod_deleted_while_down_single_unstage FAIL "$why"; fi
kc delete pod sha-b --wait=false >/dev/null 2>&1 || true; t0=$SECONDS; g_shb=
for _ in $(seq 1 120); do kc get pod sha-b >/dev/null 2>&1 || { g_shb=$((SECONDS - t0)); break; }; sleep 1; done
sleep 5; sh_after=$(drv_rpcs "$H_SH")
ub=$(sed -n 's/.*unstage=\([0-9]*\).*/\1/p' <<<"$sh_before"); ua=$(sed -n 's/.*unstage=\([0-9]*\).*/\1/p' <<<"$sh_after")
why="sha-a deleted before the restart (gone: $g_sha), driver for $H_SH then: $sh_before; sha-b deleted after the restart, gone: ${g_shb:-no (>120 s)}; driver now: $sh_after"
if [ "$g_sha" = yes ] && [ -n "$g_shb" ] && [ "${ub:-x}" = 0 ] && [ "${ua:-x}" = 1 ]; then case_line fc05_unstage_once_across_restart PASS "$why"
else case_line fc05_unstage_once_across_restart FAIL "$why"; fi

hb1=$(kc exec zz-dup-orig -- cat /data/hb 2>/dev/null || echo 0); sleep 6; hb2=$(kc exec zz-dup-orig -- cat /data/hb 2>/dev/null || echo 0)
mo=$(kc exec zz-dup-orig -- grep -c ' /data ' /proc/mounts 2>/dev/null || true); mo=${mo:-0}
unp=$(drv_rpcs "$H_ORIG" "$RAW0" "$U_ORIG")
events_of aa-dup-second >"$O/fc02-dup-events-after.txt"
why="after the restart: zz-dup-orig $(phase zz-dup-orig) heartbeat $hb1 -> $hb2, /data mounts $mo, driver RPCs for its target since the restart: $unp; aa-dup-second $(phase aa-dup-second), started: $(started aa-dup-second && echo yes || echo no), last event: $(tail -n 1 "$O/fc02-dup-events-after.txt" | cut -c1-200)"
if running zz-dup-orig && [ "${hb2:-0}" -gt "${hb1:-0}" ] && [ "$mo" -ge 1 ] && [[ "$unp" == *"unpublish=0"* ]] && ! started aa-dup-second; then
  case_line fc02_same_handle_reverse_restart PASS "$why"
else case_line fc02_same_handle_reverse_restart FAIL "$why"; fi

newc=0; oldc=0
if [ "$rp_on" = yes ]; then
  for _ in $(seq 1 36); do
    drv_raw | tail -n +"$((RAW0 + 1))" >"$R/driver-rp.log"
    newc=$(grep -F -- "$U_RP" "$R/driver-rp.log" | grep -F -- NodePublishVolume | grep -c -F -- "$SECRET_VALUE4" || true)
    oldc=$(grep -F -- "$U_RP" "$R/driver-rp.log" | grep -c -F -- "$SECRET_VALUE3" || true)
    [ "${newc:-0}" -ge 1 ] && break; sleep 5
  done
fi
# periodic republish (requiresRepublish): NodePublishVolume calls for rp-1's target over 150 s (>= 2 x VOLUME_REFRESH 60 s)
RPW=$(drv_raw | wc -l); T_RPW=$(date +%s); sleep 150
per=$(drv_raw | tail -n +"$((RPW + 1))" | grep -F -- "$U_RP" | grep -F -c -- NodePublishVolume || true)
pernew=$(drv_raw | tail -n +"$((RPW + 1))" | grep -F -- "$U_RP" | grep -F -- NodePublishVolume | grep -c -F -- "$SECRET_VALUE4" || true)
nh=$(printf '%s' "$SECRET_VALUE4" | sha256sum | cut -c1-12); oh=$(printf '%s' "$SECRET_VALUE3" | sha256sum | cut -c1-12)
why="CSIDriver requiresRepublish patch: $rp_on ($(tr '\n' ' ' <"$O/fc06-republish-patch.txt" | cut -c1-120)); Secret rotated right before the stop (old sha256 $oh.. -> new $nh..); driver lines for rp-1 since the restart: NodePublish with the new value $newc, any line with the old value $oldc; periodic: NodePublishVolume for rp-1 in $(( $(date +%s) - T_RPW )) s: $per (with the new value: $pernew; want >= 2); rp-1 $(phase rp-1)"
if [ "$rp_on" = yes ] && [ "${newc:-0}" -ge 1 ] && [ "${oldc:-0}" -eq 0 ] && [ "${per:-0}" -ge 2 ] && [ "${pernew:-0}" -ge 2 ]; then case_line csi_r4_restart_republish_rotated_secrets PASS "$why"
else case_line csi_r4_restart_republish_rotated_secrets FAIL "$why"; fi
kc patch csidriver hostpath.csi.k8s.io --type=merge -p '{"spec": {"requiresRepublish": false}}' >/dev/null 2>&1 || true

sleep 30   # give the server time to act on the foreign mount before reading the result
lp6snap >"$O/fc05-foreign-lp6-after.txt"
fst=$(awk -v t="$FM_T" '$5 == t {for (i = 7; i <= NF; i++) if ($i == "-") {print $(i + 1); break}}' /proc/self/mountinfo | tail -n 1)
mk=$(cat "$FM_T/marker" 2>/dev/null || true)
events_of fm-1 >"$O/fc05-foreign-events.txt"
fmev=$(kc get events --field-selector involvedObject.name=fm-1 -o json 2>/dev/null | python3 -I -c 'import json, sys; t = sys.argv[1]; print(sum(1 for e in json.load(sys.stdin)["items"] if e.get("reason") == "FailedMount" and (e.get("lastTimestamp") or e.get("eventTime") or "") >= t))' "$T_RESTART" 2>/dev/null || echo 0)
dl6=$(diff "$O/fc05-foreign-lp6-before.txt" "$O/fc05-foreign-lp6-after.txt" | grep -c '^>' || true)
fm_held=$(mounts_at "${FM_T:-/nonexistent}")
why="first mount gid $g_lp6 (want 7171); mounts at the target before the cover [$fm_pub], with it [$fm_cov], after the restart [$fm_held]; tmpfs over the Complete target: $fm_on; after the restart: top mount at the target $fst, marker '$mk' gid $(stat -c %g "$FM_T/marker" 2>/dev/null || echo '?'), tmpfs root gid $(stat -c %g "$FM_T" 2>/dev/null || echo '?'); adopted dir changes: ${dl6:-0}; fm-1 $(phase fm-1), FailedMount events since the restart: $fmev; last: $(tail -n 1 "$O/fc05-foreign-events.txt" | cut -c1-200)"
if [ "$fm_on" = yes ] && [ "$fst" = tmpfs ] && [ "$mk" = foreign ] && [ "$(stat -c %g "$FM_T/marker" 2>/dev/null)" = 0 ] && [ "$(stat -c %g "$FM_T" 2>/dev/null)" = 0 ] \
   && [ "${dl6:-0}" -eq 0 ] && [ "${fmev:-0}" -ge 1 ] && [ -n "$fm_pub" ] && [ "$fm_held" = "$fm_cov" ]; then held=yes; else held=no; fi
# the cover goes away: the pod must recover (verified publication, no more FailedMount, the volume readable)
[ "$fm_on" = yes ] && umount "$FM_T" 2>/dev/null || true
T_UNCOVER=$(date -u +%FT%TZ); TU0=$(date -u +%s); rec=no; rd6=
for _ in $(seq 1 24); do
  sleep 5
  rd6=$(kc exec fm-1 -- cat /data/sentinel 2>/dev/null | tail -n 1 || true)
  [ "$rd6" = sentinel ] && running fm-1 && { rec=yes; break; }
done
rec_s=$(( $(date -u +%s) - TU0 ))
sleep 20
fmev2=$(kc get events --field-selector involvedObject.name=fm-1 -o json 2>/dev/null | python3 -I -c 'import json, sys, datetime; t = (datetime.datetime.utcnow() - datetime.timedelta(seconds=15)).strftime("%Y-%m-%dT%H:%M:%SZ"); print(sum(1 for e in json.load(sys.stdin)["items"] if e.get("reason") == "FailedMount" and (e.get("lastTimestamp") or e.get("eventTime") or "") >= t))' 2>/dev/null || echo "?")
fm_after=$(mounts_at "${FM_T:-/nonexistent}")
why="$why; HELD: $held; cover removed at $T_UNCOVER: recovered: $rec after ${rec_s} s (cap 120 s, the next sync; not the ~11 min FailedMount backoff) (fm-1 $(phase fm-1), /data reads '${rd6:-nothing}'), mounts at the target now [$fm_after] (want the original [$fm_pub]), FailedMount in the last 15 s: $fmev2"
if [ "$held" = yes ] && [ "$rec" = yes ] && [ "$fm_after" = "$fm_pub" ] && [ "$fmev2" = 0 ]; then case_line csi_r4_foreign_cover_held_then_recovers PASS "$why"
else case_line csi_r4_foreign_cover_held_then_recovers FAIL "$why"; fi
# r5 (d) evaluation (well over 60 s after the restart by now)
sh1f=$(kc get events --field-selector involvedObject.name=sh-1 -o json 2>/dev/null | python3 -I -c 'import json, sys; t = sys.argv[1]; print(sum(1 for e in json.load(sys.stdin)["items"] if e.get("reason") == "FailedMount" and (e.get("lastTimestamp") or e.get("eventTime") or "") >= t))' "$T_RESTART" 2>/dev/null || echo "?")
sh2f=$(kc get events --field-selector involvedObject.name=sh-2 -o json 2>/dev/null | python3 -I -c 'import json, sys; t = sys.argv[1]; print(sum(1 for e in json.load(sys.stdin)["items"] if e.get("reason") == "FailedMount" and (e.get("lastTimestamp") or e.get("eventTime") or "") >= t))' "$T_RESTART" 2>/dev/null || echo "?")
sh_held1=$(mounts_at "${SH1_T:-/nonexistent}"); sh_now2=$(mounts_at "${SH2_T:-/nonexistent}"); shmk=$(cat "$SH1_T/marker" 2>/dev/null || true)
shhb1=$(cat "$LP9/sh2.hb" 2>/dev/null || echo 0); sleep 6; shhb2=$(cat "$LP9/sh2.hb" 2>/dev/null || echo 0)
shrd=$(kc exec sh-2 -- cat /data/sentinel 2>/dev/null | tail -n 1 || true)
why="sh-1 + sh-2 on RWO local pvc-$U9 (both Running before: $sh_pre); cover over sh-1's target only: $sh_on (mounts before [$sh_pub1], covered [$sh_cov1], after the restart [$sh_held1], marker '$shmk'); sh-1 $(phase sh-1) FailedMount since the restart $sh1f; sh-2 $(phase sh-2) restarts $r_sh2 -> $(restarts sh-2), FailedMount since the restart $sh2f, mounts [$sh_pub2] -> [$sh_now2], heartbeat $shhb1 -> $shhb2, reads '${shrd:-nothing}'"
if [ "$sh_pre" = yes ] && [ "$sh_on" = yes ] && [ "${sh1f:-0}" != 0 ] && [ "$sh_held1" = "$sh_cov1" ] && [ "$shmk" = foreign ] \
   && running sh-2 && [ "$(restarts sh-2)" = "$r_sh2" ] && [ "$sh2f" = 0 ] && [ -n "$sh_pub2" ] && [ "$sh_now2" = "$sh_pub2" ] && [ "${shhb2:-0}" -gt "${shhb1:-0}" ] && [ "$shrd" = sentinel ]; then
  case_line csi_r5_rwo_local_shared_cover_one_target PASS "$why"
else case_line csi_r5_rwo_local_shared_cover_one_target FAIL "$why"; fi
[ "$sh_on" = yes ] && umount "$SH1_T" 2>/dev/null || true

log "[14] fc02 drift + restart: projected token refresh (waits up to 660 s after the token was first read)"
tok1=$tok0; tm1=$tm0
if [ -n "${T_TOK:-}" ]; then
  while [ "$(date +%s)" -lt $(( ${T_RS_E:-$T_TOK} + 660 )) ]; do
    tok1=$(kc exec drift-1 -- sha256sum /tok/token 2>/dev/null | cut -c1-16 || true); tm1=$(kc exec drift-1 -- stat -L -c %Y /tok/token 2>/dev/null || true)
    [ -n "$tok1" ] && [ "$tok1" != "$tok0" ] && [ "${tm1:-0}" -gt $(( ${T_RS_E:-0} + 30 )) ] && break; sleep 15
  done
fi
why="nodeAffinity drifted since case 3, server restarted since; token sha ${tok0:-none} -> ${tok1:-none}, mtime ${tm0:-?} -> ${tm1:-?} ($(( $(date +%s) - ${T_TOK:-0} )) s after first read); drift-1 $(phase drift-1)"
# r6p (coordinator 2026-12-14): counted again under [RC16FC-02-B]; the restart's own token rewrite (mtime <= restart + 30 s,
# F-346 repro2 49334403609) does not count as a rotation
tokrot=no; [ -n "${tok0:-}" ] && [ -n "$tok1" ] && [ "$tok1" != "$tok0" ] && [ "${tm1:-0}" -gt $(( ${T_RS_E:-0} + 30 )) ] && [ "${tm1:-0}" -le $(( ${T_RS_E:-0} + 660 )) ] && tokrot=yes
why+="; rotation after the restart rewrite (restart at ${T_RS_E:-?}): $tokrot"
if [ "$tokrot" = yes ] && running drift-1; then case_line fc02_drift_restart_token PASS "$why"
else case_line fc02_drift_restart_token FAIL "$why"; fi
cfg3=; pjv=; pjl=
for _ in $(seq 1 40); do
  cfg3=$(kc exec drift-1 -- cat /cfg/v 2>/dev/null || true); pjv=$(kc exec drift-1 -- cat /pj/v 2>/dev/null || true)
  pjl=$(kc exec drift-1 -- cat /pj/labels 2>/dev/null | grep -F 'rk.proof/pj=' | tr -d '\n' || true)
  [ "$cfg3" = 3 ] && [ "$pjv" = 3 ] && [ "$pjl" = 'rk.proof/pj="after"' ] && break; sleep 3
done
wait_state=$(events_of drift-1 | grep -c FailedMount || true)
why="claim rk-drift waiting (PV nodeAffinity drifted; FailedMount events on drift-1: $wait_state); after the restart ConfigMap v=3 + label rk.proof/pj=after at $T_PJ: /cfg/v=${cfg3:-none} /pj/v=${pjv:-none} /pj/labels ${pjl:-none} ($(( $(date +%s) - ${T_PJ:-0} )) s later); token sha ${tok0:-none} -> ${tok1:-none}; drift-1 $(phase drift-1)"
why+="; token rotation after the restart rewrite: $tokrot"
if [ "$cfg3" = 3 ] && [ "$pjv" = 3 ] && [ "$pjl" = 'rk.proof/pj="after"' ] && [ "$tokrot" = yes ] && running drift-1; then
  case_line csi_r4_projections_refresh_while_claim_waits PASS "$why"
else case_line csi_r4_projections_refresh_while_claim_waits FAIL "$why"; fi
# S5 judgment [RC16FC-02-B]: the claim really waits (FailedMount before the stop and more after the restart), the container
# keeps running, and the in-container token rotates by CONTENT after the restart rewrite, within 660 s of the restart
if [ "$S5_OK" = yes ]; then
  [ -n "${S5_SAMP:-}" ] && wait "$S5_SAMP" 2>/dev/null || true
  s5rot=$(awk -v a="$S5_TOKA" -v rs="$T_RS_E" '$2 != "none" && $2 != a && $3 > rs + 30 && $3 <= rs + 660 {print $1 - rs "s:" $2 "@" $3 - rs; exit}' "$O/s5-token-samples.txt" 2>/dev/null)
  s5rw=$(awk -v a="$S5_TOKA" -v rs="$T_RS_E" '$2 != "none" && $2 != a && $3 <= rs + 30 {print $2 "@" $3 - rs; exit}' "$O/s5-token-samples.txt" 2>/dev/null)
  s5fm1=$(fm_count s5-1); s5r1=$(restarts s5-1); s5n=$(wc -l <"$O/s5-token-samples.txt" 2>/dev/null || echo 0)
  why="s5-1 (local claim source renamed, container keeps its bind): FailedMount $S5_FM0 before the stop -> $s5fm1 at the end; restarts $S5_R0 -> $s5r1, $(phase s5-1); token before the stop $S5_TOKA; restart rewrite ${s5rw:-not seen} (relative mtime); rotation after it: ${s5rot:-none} (seen +s:sha@mtime, limit 660 s); $s5n samples"
  if [ -n "$s5rot" ] && [ "$s5fm1" -gt "$S5_FM0" ] && [ "$s5r1" = "$S5_R0" ] && running s5-1; then case_line csi_r6_s5_waiting_claim_token_rotates_across_restart PASS "$why"
  else case_line csi_r6_s5_waiting_claim_token_rotates_across_restart FAIL "$why"; fi
else case_line csi_r6_s5_waiting_claim_token_rotates_across_restart_info INFO "[RC16FC-02-B] NOT_COVERED: the claim never waited / no token (FailedMount $S5_FM0, token ${S5_TOKA:-none}, s5-1 $(phase s5-1)): $(events_of s5-1 | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi
case_line csi_r6_05_i_legacy_republish_policy_change_info INFO "[RC16FC-05-I] NOT_COVERED: needs an rc16 mounted Pending legacy target and an fsGroupPolicy change between two failed NodePublish retries; unit-level (a_failed_legacy_republish_keeps_the_running_pods_ownership_across_a_policy_change)"
case_line csi_r6_05_j_lost_target_info INFO "[RC16FC-05-J] NOT_COVERED here: unit/server-suite (csi_bridge_never_hands_out_a_lost_target_before_it_is_verified)"
case_line csi_r6_05_rate_info INFO "[RC16FC-05-rate] NOT_COVERED: aggregate pacing at ~110 failing volumes; unit-level (retries_of_every_volume_share_one_budget)"
case_line csi_r6_05_retry_state_info INFO "[RC16FC-05-retry-state] NOT_COVERED: retry-state growth is internal; unit-level (departed_held_targets_leave_no_retry_state)"
kc label node "$NODE" rk.proof/drift=yes --overwrite >/dev/null 2>&1 || true

log "[15] r5 cases (crash between unpublish and unstage, mixed-pod Secret rotation, attach metadata/detach during recovery, token rotations)"
gcount() { local n; n=$(grep -c "$@" 2>/dev/null) || true; echo "${n:-0}"; }   # r8: one integer (grep -c || echo 0 gave "0\n0")
pubmounts() { [ -n "$1" ] || { echo none; return 0; }   # mount ID:fstype of a pod's volume mounts on the host
  awk -v u="/pods/$1/volumes/" 'index($5, u) {for (i = 7; i <= NF; i++) if ($i == "-") {printf "%s:%s ", $1, $(i + 1); break}}' /proc/self/mountinfo; }
klog_epoch() { # klog line(s) on stdin -> epoch seconds (float) of the first; the driver container logs in UTC
  python3 -I -c 'import sys, datetime
for l in sys.stdin:
    p = l.split()
    if len(p) > 1 and len(p[0]) == 5 and p[0][0] in "IWEF":
        y = datetime.datetime.now(datetime.timezone.utc).year
        t = datetime.datetime.strptime(f"{y}{p[0][1:]} {p[1]}", "%Y%m%d %H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc)
        print(f"{t.timestamp():.3f}"); break'; }
fails_since() { kc get events --field-selector "involvedObject.name=$1" -o json 2>/dev/null | python3 -I -c 'import json, sys; t = sys.argv[1]; print(sum(1 for e in json.load(sys.stdin)["items"] if e.get("reason") == "FailedMount" and (e.get("lastTimestamp") or e.get("eventTime") or "") >= t))' "$2" 2>/dev/null || echo "?"; }
utc_ago() { date -u -d "@$(( $(date +%s) - $1 ))" +%FT%TZ; }

# (a) SIGKILL after the last NodeUnpublishVolume, before NodeUnstageVolume is answered, the pod deleted. The upstream
# driver has no hook and a release binary has no failpoints; the driver logs NodeUnstage ~2 ms after the unpublish, so
# the hook is a DRIVER-SIDE DELAY: strace (ptrace from the host) delays every open/rename of the driver's state file
# (/csi-data-dir/state.json, written by each Node{Un,}Publish/{Un,}Stage) by 3 s. The server is SIGKILLed on the
# driver's completion line for cr-1's NodeUnpublishVolume (inotify tail of the raw log), so the unstage is either not
# sent yet or held in the driver; the driver finishes that orphaned call after the kill (its answer is lost), so the
# restarted server must still issue exactly ONE NodeUnstageVolume (idempotent) and only then drop volumesInUse.
command -v strace >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace >/dev/null 2>&1 || true
pvc rk-cr rk-hp Filesystem; until_true 120 bound rk-cr || true
pod cr-1 rk-cr "" 'echo RESULT UP'; until_true 180 running cr-1 || true
H_CR=$(handle_of rk-cr); PV_CR=$(kc get pvc rk-cr -o 'jsonpath={.spec.volumeName}' 2>/dev/null || true)
copy_csi_pv rk-cr-dup "$PV_CR" same rk-cr-dup; pvc rk-cr-dup rk-none Filesystem rk-cr-dup; until_true 60 bound rk-cr-dup || true
cr_pre=no; running cr-1 && [ -n "$H_CR" ] && cr_pre=yes
viu() { kc get node "$NODE" -o 'jsonpath={.status.volumesInUse}' 2>/dev/null | grep -c -F -- "$H_CR" || true; }
viu0=$(viu)
DPID=$(for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = hostpathplugin ] && echo "${p#/proc/}"; done | head -n 1 || true)   # r8: || true (pipefail: the loop's last [ ] test is false)
STP=; if [ -n "$DPID" ] && command -v strace >/dev/null 2>&1; then
  strace -f -qq -o "$O/r5-strace.txt" -p "$DPID" -P /csi-data-dir/state.json -e trace=openat,renameat,renameat2 \
    -e inject=openat,renameat,renameat2:delay_enter=3000000 & STP=$!
  sleep 3
fi
RAWCR0=$(drv_raw | wc -l)
( stdbuf -oL tail -n0 -F "$DRVRAW" 2>/dev/null | grep -m1 -F -- "NodeUnpublishVolume\",\"Request\":{\"volume_id\":\"$H_CR\"" >/dev/null
  kill -KILL "$RK_PID" 2>/dev/null; date +%s.%N >"$R/cr-kill.t" ) & CRW=$!
kc delete pod cr-1 --wait=false >/dev/null 2>&1 || true
for _ in $(seq 1 150); do [ -s "$R/cr-kill.t" ] && break; sleep 1; done
kill "$CRW" 2>/dev/null || true; wait "$CRW" 2>/dev/null || true
T_KILL=$(cat "$R/cr-kill.t" 2>/dev/null || echo "")
if [ -n "$T_KILL" ]; then wait "$RK_PID" 2>/dev/null || true; RK_PID=; fi
for _ in $(seq 1 15); do drv_raw | tail -n +"$((RAWCR0 + 1))" | grep -F gRPCCall | grep -F NodeUnstageVolume | grep -q -F -- "$H_CR" && break; sleep 1; done
[ -n "$STP" ] && { kill "$STP" 2>/dev/null || true; wait "$STP" 2>/dev/null || true; }
n_delayed=$(gcount DELAYED "$O/r5-strace.txt")
drv_raw | tail -n +"$((RAWCR0 + 1))" >"$R/cr-at-kill.log"
t_unp=$(grep -F gRPCCall "$R/cr-at-kill.log" | grep -F NodeUnpublishVolume | grep -F -- "$H_CR" | klog_epoch || true)
t_us0=$(awk -v h="$H_CR" 'index($0, "gRPCCall") && index($0, "NodeUnpublishVolume") && index($0, h) {f = 1; next} f && index($0, "GRPC call: /csi.v1.Node/NodeUnstageVolume") {print; exit}' "$R/cr-at-kill.log" | klog_epoch || true)
t_uc0=$(grep -F gRPCCall "$R/cr-at-kill.log" | grep -F NodeUnstageVolume | grep -F -- "$H_CR" | klog_epoch || true)
n_orphan=$(grep -F gRPCCall "$R/cr-at-kill.log" | grep -F NodeUnstageVolume | grep -c -F -- "$H_CR" || true)
cr_win=$(python3 -I -c 'import sys
k, us, uc = (float(x) if x else None for x in sys.argv[1:4])
if k is None: print("no NodeUnpublishVolume completion seen in 150 s (no kill)")
elif uc is not None and uc < k: print(f"window MISSED: NodeUnstageVolume answered at {uc:.3f}, before the kill at {k:.3f}")
elif us is not None and us < k: print(f"killed at {k:.3f} with NodeUnstageVolume (sent {us:.3f}) held in the driver, unanswered")
else: print(f"killed at {k:.3f} before NodeUnstageVolume was sent")' "$T_KILL" "$t_us0" "$t_uc0")
[ -n "$T_KILL" ] || start_server || true
RAWCR=$(drv_raw | wc -l)
if [ -n "$T_KILL" ]; then
  launch_server
  # volumesInUse sampled every 0.5 s from the first API answer; the same-handle second PV's pod created at once
  : >"$R/cr-viu.txt"; dup_made=no
  for _ in $(seq 1 600); do
    if [ -s "$KC" ] && kc get --raw=/readyz >/dev/null 2>&1; then
      [ "$dup_made" = no ] && { pod cr-dup rk-cr-dup "" 'echo RESULT UP'; dup_made=yes; }
      v=$(viu); echo "$(date +%s.%N) $v" >>"$R/cr-viu.txt"
      [ "$v" = 0 ] && drv_raw | tail -n +"$((RAWCR + 1))" | grep -F gRPCCall | grep -F NodeUnstageVolume | grep -q -F -- "$H_CR" && break
    fi
    sleep 0.5
  done
  until_true 300 sh -c "[ \"\$(kubectl --kubeconfig $KC get node $NODE -o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ]" || true
  sleep 30
fi
drv_raw | tail -n +"$((RAWCR + 1))" >"$R/cr-after.log"; cp "$R/cr-viu.txt" "$O/r5-cr-volumesinuse.txt" 2>/dev/null || true
n_unst=$(grep -F gRPCCall "$R/cr-after.log" | grep -F NodeUnstageVolume | grep -c -F -- "$H_CR" || true)
t_unst=$(grep -F gRPCCall "$R/cr-after.log" | grep -F NodeUnstageVolume | grep -F -- "$H_CR" | klog_epoch || true)
t_clear=$(awk '$2 == 0 {print $1; exit}' "$R/cr-viu.txt" 2>/dev/null); t_last=$(awk '$2 != 0 {t = $1} END {print t}' "$R/cr-viu.txt" 2>/dev/null)
t_dupstage=$(grep -F gRPCCall "$R/cr-after.log" | grep -F NodeStageVolume | grep -F -- "$H_CR" | klog_epoch || true)
st_paths=$(grep -F gRPCCall "$R/cr-after.log" | grep -F NodeStageVolume | grep -F -- "$H_CR" | grep -oE '"staging_target_path":"[^"]*"' | sort -u | tr '\n' ' ' || true)
ord=$(python3 -I -c 'import sys
u, c, s = (float(x) if x else None for x in sys.argv[1:4])
o = ["volumesInUse cleared after the unstage" if (u and c and c >= u) else "volumesInUse cleared BEFORE the unstage" if (u and c) else "no unstage/clear time"]
o.append("no NodeStage of the handle before the unstage" if (s is None or (u and s > u)) else "the handle was staged again BEFORE the unstage")
print("; ".join(o))' "$t_unst" "$t_clear" "$t_dupstage")
why="pod cr-1 on $H_CR ($cr_pre), volumesInUse listed it: $viu0; driver delay hook pid ${DPID:-none}, delayed state writes: $n_delayed; NodeUnpublishVolume answered at ${t_unp:-never}; $cr_win; orphaned NodeUnstageVolume answered after the kill: $n_orphan (${t_uc0:-never}); after the restart: NodeUnstageVolume for the handle $n_unst (answered ${t_unst:-never}); volumesInUse last listed it at ${t_last:-never}, cleared at ${t_clear:-never}; same-handle PV rk-cr-dup's pod cr-dup $(phase cr-dup), its NodeStage answered ${t_dupstage:-never} at ${st_paths:-no path}; $ord"
if [ "$cr_pre" = yes ] && [ "${viu0:-0}" -ge 1 ] && [ "${n_delayed:-0}" -ge 1 ] && [[ "$cr_win" == killed* ]] && [ "${n_unst:-0}" = 1 ] \
   && [ "$ord" = "volumesInUse cleared after the unstage; no NodeStage of the handle before the unstage" ]; then
  case_line csi_r5_crash_after_unpublish_before_unstage PASS "$why"
else case_line csi_r5_crash_after_unpublish_before_unstage FAIL "$why"; fi
kc delete pod cr-dup --wait=false >/dev/null 2>&1 || true

# (c) one pod: a WAITING local claim (adopted local-path PV whose directory does not exist yet) + an external CSI volume
# whose CSIDriver has requiresRepublish=true; the nodePublishSecretRef Secret is rotated while the local claim waits
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Secret
metadata: {name: rk-mx-secret, namespace: default}
stringData: {rkProofKey: "$SECRET_VALUE5"}
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: rk-hp-mx}
provisioner: hostpath.csi.k8s.io
reclaimPolicy: Delete
volumeBindingMode: Immediate
parameters:
  csi.storage.k8s.io/node-publish-secret-name: rk-mx-secret
  csi.storage.k8s.io/node-publish-secret-namespace: default
EOF
kc patch csidriver hostpath.csi.k8s.io --type=merge -p '{"spec": {"requiresRepublish": true}}' >/dev/null 2>&1 && mx_rp=yes || mx_rp=no
pvc rk-mx rk-hp-mx Filesystem; until_true 120 bound rk-mx || true
lp_pv "pvc-$U8" "$LP8"; pvc rk-lp8 local-path Filesystem "pvc-$U8"; until_true 60 bound rk-lp8 || true
RAWMX=$(drv_raw | wc -l)
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: mx-1, namespace: default}
spec:
  nodeName: $NODE
  containers:
  - {name: c, image: $BUSY, command: ["sh", "-c", "exec sleep 3600"], volumeMounts: [{name: l, mountPath: /local}, {name: x, mountPath: /ext}]}
  volumes: [{name: l, persistentVolumeClaim: {claimName: rk-lp8}}, {name: x, persistentVolumeClaim: {claimName: rk-mx}}]
EOF
sleep 60; U_MX=$(uid_of mx-1)
mx1=$(drv_raw | tail -n +"$((RAWMX + 1))" | grep -F -- "$U_MX" | grep -F NodePublishVolume | grep -c -F -- "$SECRET_VALUE5" || true)
kc create secret generic rk-mx-secret --from-literal=rkProofKey="$SECRET_VALUE6" --dry-run=client -o yaml | kc apply -f - >/dev/null
RAWMX2=$(drv_raw | wc -l); mx2=0
for _ in $(seq 1 36); do
  mx2=$(drv_raw | tail -n +"$((RAWMX2 + 1))" | grep -F -- "$U_MX" | grep -F NodePublishVolume | grep -c -F -- "$SECRET_VALUE6" || true)
  [ "${mx2:-0}" -ge 1 ] && break; sleep 5
done
mxold=$(drv_raw | tail -n +"$((RAWMX2 + 1))" | grep -F -- "$U_MX" | grep -F NodePublishVolume | grep -c -F -- "$SECRET_VALUE5" || true)
mx_wait=no; ! started mx-1 && [ ! -e "$LP8" ] && mx_wait=yes
why="requiresRepublish: $mx_rp; mx-1 (local claim rk-lp8 waiting: directory absent) + CSI claim rk-mx: NodePublish with the first Secret value before the rotation: $mx1; after the rotation: NodePublish with the NEW value $mx2, with the old value $mxold; local claim still waiting: $mx_wait ($(phase mx-1), last event: $(events_of mx-1 | tail -n 1 | cut -c1-160))"
if [ "$mx_rp" = yes ] && [ "${mx2:-0}" -ge 1 ] && [ "${mxold:-0}" -eq 0 ] && [ "$mx_wait" = yes ]; then case_line csi_r5_mixed_pod_secret_rotation_reaches_driver PASS "$why"
else case_line csi_r5_mixed_pod_secret_rotation_reaches_driver FAIL "$why"; fi
kc delete pod mx-1 --wait=false >/dev/null 2>&1 || true
kc patch csidriver hostpath.csi.k8s.io --type=merge -p '{"spec": {"requiresRepublish": false}}' >/dev/null 2>&1 || true

# (e) attachRequired=true: a VolumeAttachment's attachmentMetadata changed (em-1) and another detached (ed-1,
# attached=false) right before a server stop, recovered on the next start. The venue runs the real external-attacher
# (csi-hostpathplugin's csi-attacher container); it is SIGSTOPped for the change so it cannot reconcile the patched
# status away, and SIGCONTed for the reattach (it re-runs ControllerPublish for the attached=false one).
att=$(kc get csidriver hostpath.csi.k8s.io -o 'jsonpath={.spec.attachRequired}' 2>/dev/null || true)
pvc rk-em rk-hp Filesystem; pvc rk-ed rk-hp Filesystem; until_true 120 bound rk-em || true; until_true 120 bound rk-ed || true
pod em-1 rk-em "" 'echo sentinel > /data/sentinel'; pod ed-1 rk-ed "" 'echo sentinel > /data/sentinel'
until_true 180 running em-1 || true; until_true 180 running ed-1 || true
va_of() { kc get volumeattachments -o json 2>/dev/null | python3 -I -c 'import json, sys
for v in json.load(sys.stdin)["items"]:
    if v["spec"]["source"].get("persistentVolumeName") == sys.argv[1]: print(v["metadata"]["name"]); break' "$(kc get pvc "$1" -o 'jsonpath={.spec.volumeName}' 2>/dev/null)"; }
va_st() { kc get volumeattachment "$1" -o 'jsonpath=attached={.status.attached} meta={.status.attachmentMetadata}' 2>/dev/null || echo absent; }
VA_EM=$(va_of rk-em); VA_ED=$(va_of rk-ed); U_EM=$(uid_of em-1); U_ED=$(uid_of ed-1)
e_pre="em-1 $(phase em-1) VA ${VA_EM:-none} [$(va_st "$VA_EM")]; ed-1 $(phase ed-1) VA ${VA_ED:-none} [$(va_st "$VA_ED")]"
r_em=$(restarts em-1); r_ed=$(restarts ed-1); pm_em=$(pubmounts "$U_EM"); pm_ed=$(pubmounts "$U_ED")
APIDS=$(for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = csi-attacher ] && echo "${p#/proc/}"; done | tr '\n' ' ' || true)
how="real csi-attacher pid(s) ${APIDS:-NONE} SIGSTOPped"; [ -n "$APIDS" ] || how="no csi-attacher process found: EMULATED (status patched as the external-attacher would)"
for p in $APIDS; do kill -STOP "$p" 2>/dev/null || true; done
em_meta0=$(kc get volumeattachment "$VA_EM" -o 'jsonpath={.status.attachmentMetadata}' 2>/dev/null || true)
kc patch volumeattachment "$VA_EM" --subresource=status --type=merge -p '{"status":{"attachmentMetadata":{"rk.proof/meta":"changed"}}}' >"$O/r5-va-em.txt" 2>&1 || true
kc patch volumeattachment "$VA_ED" --subresource=status --type=merge -p '{"status":{"attached":false}}' >"$O/r5-va-ed.txt" 2>&1 || true
e_chg="em VA [$(va_st "$VA_EM")]; ed VA [$(va_st "$VA_ED")]"
stop_server; sleep 10; T_E=$(utc_ago 0)
start_server || log "r5 (e) restart: not ready"
if [ "${D_OK:-no}" = yes ]; then
  sleep 60; D_U2=$(drv_rpcs "$H_D" "$D_RAW0"); D_UN=$(sed -n 's/.*unstage=\([0-9]*\).*/\1/p' <<<"$D_U2")
  why="d-a recovered by a restart, its publish Secret deleted, d-b on the same PV desired (preflight cannot run), then d-a and d-b deleted: $D_STEPS; after a further restart (+60 s): $D_U2 (want exactly unstage=1 since d-a started)"
  if [ "${D_UN:-0}" = 1 ] && [[ "$D_STEPS" == *"d-a gone: yes"*"d-b gone: yes"* ]]; then case_line csi_r6_d_unpinned_successor_stage_unstaged PASS "$why"
  else case_line csi_r6_d_unpinned_successor_stage_unstaged FAIL "$why"; fi
else case_line csi_r6_d_unpinned_successor_stage_unstaged FAIL "precondition: d-a never Running on the publish-secret volume (phase $(phase d-a))"; fi
sleep 60
f_em=$(fails_since em-1 "$T_E"); f_ed=$(fails_since ed-1 "$T_E")
h_em="em-1 $(phase em-1) restarts $r_em -> $(restarts em-1), FailedMount since the restart $f_em, mounts [$(pubmounts "$U_EM")] (before [$pm_em])"
h_ed="ed-1 $(phase ed-1) restarts $r_ed -> $(restarts ed-1), FailedMount since the restart $f_ed, mounts [$(pubmounts "$U_ED")] (before [$pm_ed])"
held=yes
[ "${f_em:-0}" != 0 ] && [ "${f_ed:-0}" != 0 ] || held=no
[ "$(restarts em-1)" = "$r_em" ] && [ "$(restarts ed-1)" = "$r_ed" ] || held=no
[ -n "$pm_em" ] && [ "$(pubmounts "$U_EM")" = "$pm_em" ] && [ -n "$pm_ed" ] && [ "$(pubmounts "$U_ED")" = "$pm_ed" ] || held=no
# recovery: the metadata restored by the attacher's own record (patch back to empty), the attacher resumed (reattach)
# recovery: em's metadata put back as the attacher recorded it, the attacher resumed (it re-runs ControllerPublish for ed)
kc patch volumeattachment "$VA_EM" --subresource=status --type=json -p "$(python3 -I -c 'import json, sys
m = json.loads(sys.argv[1]) if sys.argv[1] else None
print(json.dumps([{"op": "replace", "path": "/status/attachmentMetadata", "value": m}] if m else [{"op": "remove", "path": "/status/attachmentMetadata"}]))' "$em_meta0")" >>"$O/r5-va-em.txt" 2>&1 || true
for p in $APIDS; do kill -CONT "$p" 2>/dev/null || true; done
[ -n "$APIDS" ] || kc patch volumeattachment "$VA_ED" --subresource=status --type=merge -p '{"status":{"attached":true}}' >>"$O/r5-va-ed.txt" 2>&1 || true
rec=no
for i in $(seq 1 24); do
  if [ "$i" = 13 ] && [ -n "$APIDS" ] && [[ "$(va_st "$VA_ED")" != attached=true* ]]; then
    how="$how; the resumed attacher had not reattached ed in 60 s: attached=true EMULATED by a status patch"
    kc patch volumeattachment "$VA_ED" --subresource=status --type=merge -p '{"status":{"attached":true}}' >>"$O/r5-va-ed.txt" 2>&1 || true
  fi
  sleep 5
  [ "$(kc exec em-1 -- cat /data/sentinel 2>/dev/null)" = sentinel ] && [ "$(kc exec ed-1 -- cat /data/sentinel 2>/dev/null)" = sentinel ] \
    && [[ "$(va_st "$VA_ED")" == attached=true* ]] && { rec=yes; break; }
done
sleep 20
q_em=$(fails_since em-1 "$(utc_ago 15)"); q_ed=$(fails_since ed-1 "$(utc_ago 15)")
why="attachRequired=$att; $how; before: $e_pre; changed (then the server stopped): $e_chg; after the restart: $h_em; $h_ed; HELD: $held; reattach: em VA [$(va_st "$VA_EM")] ed VA [$(va_st "$VA_ED")], recovered: $rec, FailedMount in the last 15 s em/ed $q_em/$q_ed, mounts now em [$(pubmounts "$U_EM")] ed [$(pubmounts "$U_ED")]"
if [ "$att" = true ] && [ "$held" = yes ] && [ "$rec" = yes ] && [ "$q_em" = 0 ] && [ "$q_ed" = 0 ] && [ "$(pubmounts "$U_EM")" = "$pm_em" ] && [ "$(pubmounts "$U_ED")" = "$pm_ed" ]; then
  case_line csi_r5_attach_required_metadata_change_or_detach_during_recovery PASS "$why"
else case_line csi_r5_attach_required_metadata_change_or_detach_during_recovery FAIL "$why"; fi

# (b) tk-1 (crash-looping container, projected token expirationSeconds 600 = the API minimum) watched since setup:
# each new token is on disk before the previous token's exp (the JWT exp, or its kubernetes.io.warnafter when the API
# server extended the exp: that is the requested 600 s); >= 2 rotations, one across a server restart
for _ in $(seq 1 90); do [ "$(gcount . "$O/r5-token-rotations.txt")" -ge 3 ] && break; [ $(( $(date +%s) - T_TK0 )) -ge 1150 ] && break; sleep 10; done
kill "$TKW_PID" 2>/dev/null || true; wait "$TKW_PID" 2>/dev/null || true
tk_state=$(kc get pod tk-1 -o 'jsonpath=restarts={.status.containerStatuses[0].restartCount} waiting={.status.containerStatuses[0].state.waiting.reason}' 2>/dev/null || true)
tkv=$(python3 -I - "$O/r5-token-rotations.txt" "$O/r5-restarts.txt" <<'PY'
import sys
rot = [l.split() for l in open(sys.argv[1]) if l.strip()]
starts = [float(l.split()[0]) for l in open(sys.argv[2]) if l.strip()] if __import__("os").path.exists(sys.argv[2]) else []
rot = [(float(t), h, int(e) if e.isdigit() else None) for t, h, e in rot]
late = [i for i in range(1, len(rot)) if rot[i - 1][2] is None or rot[i][0] >= rot[i - 1][2]]
across = [i for i in range(1, len(rot)) if any(rot[i - 1][0] < s < rot[i][0] for s in starts)]
ok = len(rot) >= 3 and not late and bool(across)
desc = "; ".join(f"t={t:.0f} sha={h} exp={e}" for t, h, e in rot)
print(("OK" if ok else "BAD"), f"rotations={len(rot) - 1} late={late} across_restart={across} restarts={[int(s) for s in starts]} tokens: {desc}")
PY
)
why="tk-1 [$tk_state]: ${tkv#* }"
if [[ "$tkv" == OK* ]] && [[ "$tk_state" == *restarts=[2-9]* || "$tk_state" == *restarts=[1-9][0-9]* ]]; then case_line csi_r5_token_600s_rotations_across_restart_backoff PASS "$why"
else case_line csi_r5_token_600s_rotations_across_restart_backoff FAIL "$why"; fi

log "[16] r6 cases (slow failing NodePublish vs a healthy pod; target-specific FailedPrecondition vs a sibling)"
# (a) sl-1 + sl-2 share rk-sl, whose NodePublishVolume fails SLOWLY: strace on the driver makes the bind mount of rk-sl's
# data dir (/csi-data-dir/<handle>, the mount(2) of the driver's `mount` child) wait 6 s and then fail EIO, so every
# publish attempt for rk-sl is a > 5 s failure (Internal). Healthy pods then start: hc-3 on an adopted local volume
# (built-in driver) must run within 30 s; hc-4 on another hostpath volume within 60 s (the upstream driver serializes
# its node calls under one mutex, so hc-4 can queue behind up to two 6 s attempts inside the driver itself).
command -v strace >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace >/dev/null 2>&1 || true
mkdir -p "$LP10"; echo sentinel >"$LP10/sentinel"; chown -R 0:0 "$LP10"; chmod 0755 "$LP10"
lp_pv "pvc-$U10" "$LP10"; pvc rk-lp10 local-path Filesystem "pvc-$U10"
pvc rk-sl rk-hp Filesystem; pvc rk-hc rk-hp Filesystem
until_true 120 bound rk-sl || true; until_true 120 bound rk-hc || true; until_true 60 bound rk-lp10 || true
H_SL=$(handle_of rk-sl)
DPID=$(for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = hostpathplugin ] && echo "${p#/proc/}"; done | head -n 1 || true)   # r8: || true (pipefail: the loop's last [ ] test is false)
STP6=; if [ -n "$DPID" ] && [ -n "$H_SL" ] && command -v strace >/dev/null 2>&1; then
  strace -f -qq -o "$O/r6-strace.txt" -p "$DPID" -P "/csi-data-dir/$H_SL" -e trace=mount \
    -e inject=mount:error=EIO:delay_enter=6000000 & STP6=$!
  sleep 3
fi
RAW6=$(drv_raw | wc -l)
pod sl-1 rk-sl "" 'echo RESULT UP'; pod sl-2 rk-sl "" 'echo RESULT UP'
sl_slow=no; for _ in $(seq 1 90); do grep -q DELAYED "$O/r6-strace.txt" 2>/dev/null && { sl_slow=yes; break; }; sleep 1; done
T6=$(date +%s.%N)
pod hc-3 rk-lp10 "" 'echo RESULT UP'; pod hc-4 rk-hc "" 'echo RESULT UP'
t_hc3=; t_hc4=; sl_ran=no
for _ in $(seq 1 120); do
  [ -z "$t_hc3" ] && running hc-3 && t_hc3=$(python3 -I -c 'import sys, time; print(f"{time.time() - float(sys.argv[1]):.1f}")' "$T6")
  [ -z "$t_hc4" ] && running hc-4 && t_hc4=$(python3 -I -c 'import sys, time; print(f"{time.time() - float(sys.argv[1]):.1f}")' "$T6")
  { running sl-1 || running sl-2; } && sl_ran=yes
  [ -n "$t_hc3" ] && [ -n "$t_hc4" ] && break; sleep 1
done
n6_del=$(gcount DELAYED "$O/r6-strace.txt")
n6_err=$(drv_raw | tail -n +"$((RAW6 + 1))" | grep -F gRPCCall | grep -F NodePublishVolume | grep -F -- "$H_SL" | grep -c -F '"Error":"rpc error' || true)
[ -n "$STP6" ] && { kill "$STP6" 2>/dev/null || true; wait "$STP6" 2>/dev/null || true; }
why="sl-1 + sl-2 on $H_SL: slow failing publishes (6 s then EIO) seen: $sl_slow, delayed mounts $n6_del, failed NodePublishVolume answers $n6_err, either sl pod ran meanwhile: $sl_ran; healthy pods from $T6: hc-3 (adopted local volume) Running after ${t_hc3:-never (>120)} s (want <= 30), hc-4 (other hostpath volume) after ${t_hc4:-never (>120)} s (want <= 60); last sl-1 event: $(events_of sl-1 | tail -n 1 | cut -c1-140)"
if [ "$sl_slow" = yes ] && [ "${n6_err:-0}" -ge 1 ] && [ "$sl_ran" = no ] && [ -n "$t_hc3" ] && [ -n "$t_hc4" ] \
   && python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) <= 30 and float(sys.argv[2]) <= 60 else 1)' "$t_hc3" "$t_hc4"; then
  case_line csi_r6_slow_failing_publish_does_not_block_healthy_pod PASS "$why"
else case_line csi_r6_slow_failing_publish_does_not_block_healthy_pod FAIL "$why"; fi
kc delete pod sl-1 sl-2 hc-3 hc-4 --wait=false >/dev/null 2>&1 || true

# (b) a target-specific FailedPrecondition: the upstream driver has no way to fail one target with FailedPrecondition,
# so a gRPC proxy (python grpcio, raw bytes, every call forwarded unchanged) is put in front of the driver socket
# (the real socket renamed, the proxy listening on the registered path, the server restarted so it dials the proxy).
# The proxy answers FAILED_PRECONDITION to NodePublishVolume for rk-fp's handle when the request names fp-2's pod uid
# (or, before fp-2 exists, any uid not in the allow list). fp-1 (stage + publish done first) and sib-3 (created after
# fp-2 is failing) share the staged volume and mount ConfigMap rk-cm-fp + a downwardAPI label: sib-3 must mount, and
# a ConfigMap/label update must reach sib-3 and fp-1 while fp-2 keeps failing; no NodeUnstageVolume for the handle.
python3 -m venv "$R/gv" >/dev/null 2>&1 && "$R/gv/bin/pip" install -q 'grpcio==1.68.1' >"$O/r6-pip.txt" 2>&1 || true
kc create configmap rk-cm-fp --from-literal=v=1 >/dev/null 2>&1 || true
pvc rk-fp rk-hp Filesystem; until_true 120 bound rk-fp || true
fp_pod() { kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default, labels: {rk.proof/fp: before}}
spec:
  nodeName: $NODE
  containers:
  - {name: c, image: $BUSY, command: ["sh", "-c", "exec sleep 3600"], volumeMounts: [{name: v, mountPath: /data}, {name: pj, mountPath: /pj}]}
  volumes:
  - {name: v, persistentVolumeClaim: {claimName: rk-fp}}
  - {name: pj, projected: {sources: [{configMap: {name: rk-cm-fp, items: [{key: v, path: v}]}}, {downwardAPI: {items: [{path: labels, fieldRef: {fieldPath: metadata.labels}}]}}]}}
EOF
}
fp_pod fp-1; until_true 180 running fp-1 || true
H_FP=$(handle_of rk-fp); U_FP1=$(uid_of fp-1); r_fp1=$(restarts fp-1)
SOCK=$(find "$KR/plugins" -maxdepth 2 -path '*csi-hostpath*' -name csi.sock -type s 2>/dev/null | head -n 1)
cat >"$R/rkfp-proxy.py" <<'PY'
import grpc, os, re, sys, time
from concurrent import futures
real, listen, handle, allow_f, deny_f, log_f = sys.argv[1:7]
ch = grpc.insecure_channel("unix://" + real)
def ids(f):
    try: return {l.strip().encode() for l in open(f) if l.strip()}
    except OSError: return set()
def note(s):
    with open(log_f, "a") as f: f.write(f"{time.time():.3f} {s}\n")
class H(grpc.GenericRpcHandler):
    def service(self, hcd):
        m = hcd.method
        def fn(req, ctx):
            if m.endswith("/NodePublishVolume") and handle.encode() in req:
                u = re.search(rb"/pods/([0-9a-f-]{36})/", req); u = u.group(1) if u else b"?"
                deny, allow = ids(deny_f), ids(allow_f)
                if u in deny or (not deny and u not in allow):
                    note(f"FAILED_PRECONDITION NodePublishVolume pod {u.decode()}")
                    ctx.abort(grpc.StatusCode.FAILED_PRECONDITION, "rk-proof: target-specific precondition not met")
                note(f"forward NodePublishVolume pod {u.decode()}")
            try:
                return ch.unary_unary(m)(req, timeout=170)
            except grpc.RpcError as e:
                ctx.abort(e.code(), e.details() or "")
        return grpc.unary_unary_rpc_method_handler(fn)
s = grpc.server(futures.ThreadPoolExecutor(16)); s.add_generic_rpc_handlers((H(),))
s.add_insecure_port("unix://" + listen); s.start(); note("proxy up"); s.wait_for_termination()
PY
echo "$U_FP1" >"$R/fp-allow.txt"; : >"$R/fp-deny.txt"; : >"$O/r6-proxy.txt"; PXP=
if [ -n "$SOCK" ] && [ -x "$R/gv/bin/python3" ] && [ -n "$H_FP" ]; then
  mv "$SOCK" "$SOCK.real"
  "$R/gv/bin/python3" -I "$R/rkfp-proxy.py" "$SOCK.real" "$SOCK" "$H_FP" "$R/fp-allow.txt" "$R/fp-deny.txt" "$O/r6-proxy.txt" >>"$O/r6-proxy.txt" 2>&1 & PXP=$!
  for _ in $(seq 1 30); do [ -S "$SOCK" ] && break; sleep 1; done
  stop_server; start_server || log "r6 (b) restart: not ready"
fi
RAWFP=$(drv_raw | wc -l)
fp_pod fp-2; U_FP2=$(uid_of fp-2)
fp_den=no; for _ in $(seq 1 90); do grep -q "FAILED_PRECONDITION NodePublishVolume pod $U_FP2" "$O/r6-proxy.txt" 2>/dev/null && { fp_den=yes; break; }; sleep 1; done
echo "$U_FP2" >"$R/fp-deny.txt"
T_SIB=$(date +%s); fp_pod sib-3; t_sib=
for _ in $(seq 1 90); do running sib-3 && { t_sib=$(( $(date +%s) - T_SIB )); break; }; sleep 1; done
kc create configmap rk-cm-fp --from-literal=v=2 --dry-run=client -o yaml | kc apply -f - >/dev/null
kc label pod sib-3 fp-1 rk.proof/fp=after --overwrite >/dev/null 2>&1 || true; T_FPR=$(date +%s)
sv=; sl=; f1v=
for _ in $(seq 1 24); do
  sv=$(kc exec sib-3 -- cat /pj/v 2>/dev/null || true); sl=$(kc exec sib-3 -- cat /pj/labels 2>/dev/null | grep -c 'rk.proof/fp="after"' || true)
  f1v=$(kc exec fp-1 -- cat /pj/v 2>/dev/null || true)
  [ "$sv" = 2 ] && [ "${sl:-0}" -ge 1 ] && [ "$f1v" = 2 ] && break; sleep 5
done
t_ref=$(( $(date +%s) - T_FPR ))
n_fpden=$(gcount "FAILED_PRECONDITION NodePublishVolume pod $U_FP2" "$O/r6-proxy.txt")
fp_unst=$(drv_raw | tail -n +"$((RAWFP + 1))" | grep -F gRPCCall | grep -F NodeUnstageVolume | grep -c -F -- "$H_FP" || true)
fp2_state="$(phase fp-2), started: $(started fp-2 && echo yes || echo no), last event: $(events_of fp-2 | tail -n 1 | cut -c1-140)"
why="fp-1 on $H_FP staged + published first; proxy on ${SOCK:-no socket} (pid ${PXP:-none}); fp-2 refused FAILED_PRECONDITION: $fp_den ($n_fpden answers), fp-2 $fp2_state; sib-3 on the same staged volume Running after ${t_sib:-never (>90)} s; ConfigMap v=2 + label after: sib-3 /pj/v=${sv:-none} label seen $sl, fp-1 /pj/v=${f1v:-none} (${t_ref} s); fp-1 restarts $r_fp1 -> $(restarts fp-1); NodeUnstageVolume for the handle meanwhile: $fp_unst"
if [ "$fp_den" = yes ] && ! started fp-2 && [ -n "$t_sib" ] && [ "$sv" = 2 ] && [ "${sl:-0}" -ge 1 ] && [ "$f1v" = 2 ] \
   && running fp-1 && [ "$(restarts fp-1)" = "$r_fp1" ] && [ "${fp_unst:-0}" = 0 ]; then
  case_line csi_r6_target_failed_precondition_sibling_mounts_and_refreshes PASS "$why"
else case_line csi_r6_target_failed_precondition_sibling_mounts_and_refreshes FAIL "$why"; fi
kc delete pod fp-2 --wait=false >/dev/null 2>&1 || true
if [ -n "$PXP" ]; then kill "$PXP" 2>/dev/null || true; wait "$PXP" 2>/dev/null || true; rm -f "${SOCK:?}"; mv "$SOCK.real" "$SOCK"; PXP=; fi

# r7 (coordinator 2026-12-14, audit2 on csi-bridge r6): RC16FC-05-J / 05-J-repair on real mounts. jr-1 (requiresRepublish OFF)
# writes J-ORIG into its volume, then exits every ~25 s (restartPolicy Always): each start logs SEEN-<content> or FRESH.
# Leg 1: the publish target's bind mount is lost (umount, the empty directory left): the next start must never see an empty
# volume (FRESH) and the target must be set up again (another NodePublishVolume, SEEN-J-ORIG). Leg 2: the target is replaced
# by a symlink to a foreign directory holding j.txt=EVIL: no start may ever see EVIL.
log "[r7] RC16FC-05-J / 05-J-repair: lost and replaced publish targets at container restart (requiresRepublish off)"
kc patch csidriver hostpath.csi.k8s.io --type=merge -p '{"spec": {"requiresRepublish": false}}' >/dev/null 2>&1 || true
pvc rk-jr rk-hp Filesystem
kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: jr-1, namespace: default}
spec:
  nodeName: $NODE
  restartPolicy: Always
  containers:
  - name: c
    image: $BUSY
    command: ["sh", "-c", "if [ -f /data/j.txt ]; then echo \$(date +%s) SEEN-\$(cat /data/j.txt); else echo \$(date +%s) FRESH; echo J-ORIG >/data/j.txt; fi; sleep 25; exit 1"]
    volumeMounts: [{name: v, mountPath: /data}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: rk-jr}}]
EOF
jr_starts() { { kc logs jr-1 --previous 2>/dev/null; kc logs jr-1 2>/dev/null; } | grep -E '^[0-9]+ (SEEN-|FRESH)' || true; }
jr_after() { jr_starts | awk -v t="$1" '$1 > t {print $2; exit}'; }   # first start marker after epoch t (empty: no start)
jr_wait_after() { for _ in $(seq 1 "$2"); do [ -n "$(jr_after "$1")" ] && return 0; sleep 2; done; return 1; }
if until_true 180 bound rk-jr && until_true 180 running jr-1; then
  H_JR=$(handle_of rk-jr); U_JR=$(uid_of jr-1); PV_JR=$(kc get pvc rk-jr -o 'jsonpath={.spec.volumeName}')
  TGT=$KR/pods/$U_JR/volumes/kubernetes.io~csi/$PV_JR/mount
  sleep 3; ALLJ=$R/jr-starts.txt; : >"$ALLJ"
  jr_log() { jr_starts >>"$ALLJ"; }
  jr_log; mp0=$(mountpoint -q "$TGT" && echo yes || echo no); RAWJ=$(drv_raw | wc -l)
  # leg 1: lose the bind (the empty target directory stays)
  r0=$(restarts jr-1); T1=$(date +%s); umount "$TGT" 2>"$O/jr-umount1.err" || umount -l "$TGT" 2>>"$O/jr-umount1.err" || true
  mp1=$(mountpoint -q "$TGT" && echo yes || echo no); ls1=$(ls -A "$TGT" 2>/dev/null | tr '\n' ' ')
  jr_wait_after "$T1" 170 || true; l1=$(jr_after "$T1"); jr_log
  pub1=$(drv_rpcs "$H_JR" "$RAWJ" "$U_JR"); mp1b=$(mountpoint -q "$TGT" && echo yes || echo no)
  why1="target $TGT mounted $mp0; bind lost (mounted after umount: $mp1, left [${ls1:-empty}]); next start (restarts $r0 -> $(restarts jr-1)) logged '${l1:-no start (held)}' (pod $(phase jr-1)); driver RPCs for the target since the loss: $pub1; target mounted again: $mp1b"
  if [ "$mp1" = no ] && [ "$l1" != FRESH ]; then case_line csi_r7_j_lost_target_never_empty_to_container PASS "$why1"; else case_line csi_r7_j_lost_target_never_empty_to_container FAIL "$why1 (want no FRESH start after the loss)"; fi
  if [ "$mp1" = no ] && [ "$l1" = SEEN-J-ORIG ] && [ "$(cnt publish "$pub1")" -ge 1 ]; then case_line csi_r7_j_repair_lost_target_republished PASS "$why1"
  else case_line csi_r7_j_repair_lost_target_republished FAIL "$why1 (want another NodePublishVolume and SEEN-J-ORIG)"; fi
  # leg 2: the target replaced by a symlink to a foreign directory
  EVIL=$R/jr-evil; mkdir -p "$EVIL"; echo EVIL >"$EVIL/j.txt"
  r0=$(restarts jr-1); T2=$(date +%s); umount "$TGT" 2>"$O/jr-umount2.err" || umount -l "$TGT" 2>>"$O/jr-umount2.err" || true
  rmdir "$TGT" 2>>"$O/jr-umount2.err" || true; ln -s "$EVIL" "$TGT" 2>>"$O/jr-umount2.err" || true
  lk=$([ -L "$TGT" ] && echo yes || echo no)
  jr_wait_after "$T2" 170 || true; l2=$(jr_after "$T2"); jr_log
  sleep 60; jr_log; evil=$(grep -c 'SEEN-EVIL' "$ALLJ" || true)
  why2="target replaced by a symlink ($lk) to a foreign dir with j.txt=EVIL; next start (restarts $r0 -> $(restarts jr-1)) logged '${l2:-no start (held)}' (pod $(phase jr-1), last event: $(events_of jr-1 | tail -n 1 | cut -c1-140)); SEEN-EVIL starts in 60 s more: $evil; foreign dir now [$(ls -A "$EVIL" | tr '\n' ' ')]"
  if [ "$lk" = yes ] && [ "$evil" = 0 ] && [ "${l2:-}" != FRESH ]; then case_line csi_r7_j_replaced_target_never_handed PASS "$why2"; else case_line csi_r7_j_replaced_target_never_handed FAIL "$why2"; fi
  log "jr-1 starts: $(tr '\n' ' ' <"$ALLJ")"
else
  for c in csi_r7_j_lost_target_never_empty_to_container csi_r7_j_repair_lost_target_republished csi_r7_j_replaced_target_never_handed; do
    case_line "$c" FAIL "setup: rk-jr $(kc get pvc rk-jr -o 'jsonpath={.status.phase}' 2>/dev/null), jr-1 $(phase jr-1)"; done
fi
kc delete pod jr-1 --wait=false >/dev/null 2>&1 || true
case_line csi_r7_l_loss_stage_secret_absent_info INFO "NOT_COVERED [RC16FC-05-L-loss]: needs the journaled stage lost while the driver keeps its staged record and a stage hold + FAILED_PRECONDITION on A before B is added; not stageable with the unmodified driver (the r6 proxy answers per call, not per staging state)"
case_line csi_r7_d_journal_absent_info INFO "NOT_COVERED [RC16FC-05-D-journal]: needs B's stage preflight held between removing the global vol_data.json and A's removal + restart; no external hold point"
case_line csi_r7_d_record_reconcile_info INFO "NOT_COVERED [RC16FC-05-D-record]/[RC16FC-05-D-reconcile]: need a paused owner write (journal trace sink) / a seeded ownerless TearingDown journal with a held preflight; deterministic tests only"
case_line csi_r9_d_adopt_info INFO "NOT_COVERED [RC16FC-05-D-adopt]: needs a mounted stage whose global journal is gone while a pod journal survives, adopted across a restart; no external hold point with the unmodified driver (unit/server suite)"
case_line csi_r9_l_preflight_info INFO "NOT_COVERED [RC16FC-05-L-preflight] (coordinator r9: INFO): needs the stage lost during the API preflight of a new publish; no external hold point"

log "[16] r9 P1-1b controls: pod released after its own unpublish, volumesInUse keeps the stage until NodeUnstage; shared volume unstaged after the last user (kind reference in csi-j-kind.sh)"
p1b_drvlog() { drv_raw; }; p1b_out() { case_line "$@"; }; P1B_NODE=$NODE; P1B_SC=rk-hp; P1B_BUSY=$BUSY
# shellcheck source=p1b.sh
. "$HERE/p1b.sh"; p1b_run || true

log "[r10] csi-bridge r10 (audit2 r9 R9-01/02/05/06): reportedInUse handshake, population, single teardown path, built-in orphans"
# A gRPC proxy (r6 style, every call forwarded unchanged) in front of the hostpath driver socket fails NodeUnstageVolume
# with INTERNAL for every handle listed in $R/r10-fail-unstage.txt (the driver never sees those calls: its log then shows
# exactly the unstages that really ran). The server is restarted once so it dials the proxy.
cat >"$R/r10-proxy.py" <<'PY'
import grpc, sys, time
from concurrent import futures
real, listen, fail_f, log_f = sys.argv[1:5]
ch = grpc.insecure_channel("unix://" + real)
def handles():
    try: return [l.strip().encode() for l in open(fail_f) if l.strip()]
    except OSError: return []
def note(s):
    with open(log_f, "a") as f: f.write(f"{time.time():.3f} {s}\n")
class H(grpc.GenericRpcHandler):
    def service(self, hcd):
        m = hcd.method
        def fn(req, ctx):
            if m.endswith("/NodeUnstageVolume"):
                for h in handles():
                    if h in req:
                        note(f"FAIL NodeUnstageVolume {h.decode()}")
                        ctx.abort(grpc.StatusCode.INTERNAL, "rk-proof: unstage held")
            try:
                return ch.unary_unary(m)(req, timeout=170)
            except grpc.RpcError as e:
                ctx.abort(e.code(), e.details() or "")
        return grpc.unary_unary_rpc_method_handler(fn)
s = grpc.server(futures.ThreadPoolExecutor(16)); s.add_generic_rpc_handlers((H(),))
s.add_insecure_port("unix://" + listen); s.start(); note("proxy up"); s.wait_for_termination()
PY
R10_CASES=(csi_r10_r901_restart_never_shrinks_volumesinuse csi_r10_r902_stage_after_reported_in_use csi_r10_r902_staged_va_kept_after_consumer_left
  csi_r10_r905_unbound_claim_does_not_block_unstage csi_r10_r906_departed_journal_lost_stage_kept csi_r10_r906_successor_waits_stage_kept)
: >"$R/r10-fail-unstage.txt"; : >"$O/r10-proxy.txt"
[ -x "$R/gv/bin/python3" ] || { python3 -m venv "$R/gv" >/dev/null 2>&1 && "$R/gv/bin/pip" install -q 'grpcio==1.68.1' >"$O/r10-pip.txt" 2>&1; } || true
SOCK=$(find "$KR/plugins" -maxdepth 2 -path '*csi-hostpath*' -name csi.sock -type s 2>/dev/null | head -n 1); PXP=
if [ -n "$SOCK" ] && [ -x "$R/gv/bin/python3" ]; then
  mv "$SOCK" "$SOCK.real"
  "$R/gv/bin/python3" -I "$R/r10-proxy.py" "$SOCK.real" "$SOCK" "$R/r10-fail-unstage.txt" "$O/r10-proxy.txt" >>"$O/r10-proxy.txt" 2>&1 & PXP=$!
  for _ in $(seq 1 30); do [ -S "$SOCK" ] && break; sleep 1; done
  stop_server; start_server || log "r10 proxy restart: not ready"
fi
r10_ok=no; [ -n "$PXP" ] && kill -0 "$PXP" 2>/dev/null && grep -q 'proxy up' "$O/r10-proxy.txt" && r10_ok=yes
viu_has() { kc get node "$NODE" -o 'jsonpath={.status.volumesInUse}' 2>/dev/null | grep -c -F -- "$1" || true; }
va_pv() { kc get volumeattachments -o json 2>/dev/null | python3 -I -c 'import json, sys
print(sum(1 for v in json.load(sys.stdin)["items"] if v["spec"]["source"].get("persistentVolumeName") == sys.argv[1]))' "$1" 2>/dev/null || echo "?"; }
pv_of() { kc get pvc "$1" -o 'jsonpath={.spec.volumeName}' 2>/dev/null || true; }
unst_n() { drv_raw | tail -n +"$(( $2 + 1 ))" | grep -F gRPCCall | grep -F NodeUnstageVolume | grep -c -F -- "$1" || true; }   # handle from-line
stage_n() { drv_raw | tail -n +"$(( $2 + 1 ))" | grep -F gRPCCall | grep -F 'Node/NodeStageVolume' | grep -c -F -- "$1" || true; }
pfail_n() { grep -c -F -- "FAIL NodeUnstageVolume $1" "$O/r10-proxy.txt" || true; }
bad_pod() { # name claim: assigned, the bound claim staged + published, the container never starts (unpullable image)
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: default}
spec:
  nodeName: $NODE
  containers:
  - {name: c, image: "registry.invalid/rk-proof/never:0", command: ["sh"], volumeMounts: [{name: v, mountPath: /data}]}
  volumes: [{name: v, persistentVolumeClaim: {claimName: $2}}]
EOF
}
delkey() { "$B/rustkube-server-single" store delete-key --data-dir "$D" "/registry/pods/default/$1" 2>&1; }
if [ "$r10_ok" != yes ]; then
  for c in "${R10_CASES[@]}"; do case_line "$c" FAIL "setup: the r10 unstage proxy did not come up (socket ${SOCK:-none}, pid ${PXP:-none}; r10-proxy.txt)"; done
else
# ---- R9-01: a mounted tearingDown stage (consumer gone, NodeUnstage failing) across a restart
pvc rk-r901 rk-hp Filesystem; until_true 120 bound rk-r901 || true
pod r901 rk-r901 "" 'echo RESULT UP'; until_true 180 running r901 || true
H901=$(handle_of rk-r901); PV901=$(pv_of rk-r901)
echo "$H901" >"$R/r10-fail-unstage.txt"
kc delete pod r901 --wait=false >/dev/null 2>&1 || true
for _ in $(seq 1 120); do [ "$(pfail_n "$H901")" -ge 1 ] && break; sleep 1; done
pre901="handle ${H901:-none} (PV ${PV901:-none}); failed unstages before the restart: $(pfail_n "$H901"); volumesInUse lists it: $(viu_has "$H901"); VAs: $(va_pv "$PV901")"
RAW901=$(drv_raw | wc -l)
# two samplers (each <= 0.5 s apart): "epoch n" with n = handle count in Node volumesInUse / VAs for the PV, '-' = no answer
( while :; do v=$(kc get node "$NODE" -o 'jsonpath={.status.volumesInUse}' 2>/dev/null) && v=$(grep -c -F -- "$H901" <<<"$v" || true) || v=-
    echo "$(date +%s.%N) $v"; sleep 0.25; done ) >"$O/r10-r901-viu.txt" 2>/dev/null & SMP=$!
( while :; do a=$(kc get volumeattachments -o json 2>/dev/null | python3 -I -c 'import json, sys
print(sum(1 for v in json.load(sys.stdin)["items"] if v["spec"]["source"].get("persistentVolumeName") == sys.argv[1]))' "$PV901" 2>/dev/null) || a=-
    echo "$(date +%s.%N) ${a:--}"; sleep 0.25; done ) >"$O/r10-r901-va.txt" 2>/dev/null & SMP2=$!
sleep 3; stop_server; start_server || log "r901 restart: not ready"
sleep 90
kill "$SMP" "$SMP2" 2>/dev/null || true; wait "$SMP" "$SMP2" 2>/dev/null || true
miss_viu=$(awk '$2 == "0"' "$O/r10-r901-viu.txt" | wc -l); miss_va=$(awk '$2 == "0"' "$O/r10-r901-va.txt" | wc -l)
nsmp=$(awk '$2 != "-"' "$O/r10-r901-viu.txt" | wc -l); nva=$(awk '$2 != "-"' "$O/r10-r901-va.txt" | wc -l)
gap=$(awk '$2 != "-" {if (p != "" && $1 - p > g) g = $1 - p; p = $1} END {printf "%.2f", g}' "$O/r10-r901-viu.txt"); held_unst=$(unst_n "$H901" "$RAW901")
: >"$R/r10-fail-unstage.txt"; T901C=$(date +%s); RAW901C=$(drv_raw | wc -l)
for _ in $(seq 1 120); do [ "$(unst_n "$H901" "$RAW901C")" -ge 1 ] && [ "$(viu_has "$H901")" = 0 ] && [ "$(va_pv "$PV901")" = 0 ] && break; sleep 1; done
sleep 10; n901=$(unst_n "$H901" "$RAW901C"); v901=$(viu_has "$H901"); a901=$(va_pv "$PV901")
why="$pre901; restart (no reconstruction slowdown: the server is not run under ptrace); from before the stop to 90 s after ready: $nsmp answered volumesInUse samples (largest gap between answers ${gap} s, the outage included) without the handle $miss_viu, $nva answered VA samples with the VA absent $miss_va; driver NodeUnstage while held: $held_unst; after clearing the fault: driver NodeUnstage $n901, volumesInUse lists it $v901, VAs $a901 ($(( $(date +%s) - T901C )) s)"
if [ "$nsmp" -ge 90 ] && [ "$nva" -ge 60 ] && [ "$miss_viu" = 0 ] && [ "$miss_va" = 0 ] && [ "$held_unst" = 0 ] && [ "$n901" = 1 ] && [ "$v901" = 0 ] && [ "$a901" = 0 ]; then
  case_line csi_r10_r901_restart_never_shrinks_volumesinuse PASS "$why"
else case_line csi_r10_r901_restart_never_shrinks_volumesinuse FAIL "$why (want the handle and VA kept on every answered sample, then exactly one unstage, volumesInUse and the VA gone)"; fi
case_line csi_r10_r901_reconstruction_slowdown INFO "NOT_COVERED: no reconstruction slowdown leg; the server's startup reconstruction can only be slowed by running the release binary under ptrace/strace, which also slows the API whose samples are the evidence; the restart above runs at native speed"
# ---- R9-02: NodeStage only after Node status lists the handle; a staged volume's VA kept once its consumer left
pvc rk-r902 rk-hp Filesystem; until_true 120 bound rk-r902 || true
H902=$(handle_of rk-r902); PV902=$(pv_of rk-r902)
# apiserver side: a raw Node watch (list + watch from the list's resourceVersion, no gap) through kubectl proxy, each event
# stamped on receipt (host wall clock, us) with its resourceVersion and the event's status.volumesInUse.
cat >"$R/r10-nodewatch.py" <<'PY'
import json, sys, time, urllib.request
base, node, out = sys.argv[1:4]
f = open(out, "a", buffering=1)
u = f"{base}/api/v1/nodes?fieldSelector=metadata.name%3D{node}"
def viu(o):
    return ",".join(o.get("status", {}).get("volumesInUse") or []) or "-"
def relist(tag):
    l = json.load(urllib.request.urlopen(u, timeout=20))
    f.write(f"{time.time():.6f} {tag} {l['metadata']['resourceVersion']} {viu(l['items'][0]) if l['items'] else '-'}\n")
    return l["metadata"]["resourceVersion"]
rv = relist("LIST")
while True:
    try:
        r = urllib.request.urlopen(f"{u}&watch=1&resourceVersion={rv}&timeoutSeconds=900", timeout=960)
        for line in r:
            t = time.time()
            e = json.loads(line)
            o = e.get("object", {})
            if e.get("type") == "ERROR":
                f.write(f"{t:.6f} GAP watch-error {json.dumps(o)[:160]}\n"); rv = relist("RELIST"); break
            rv = o.get("metadata", {}).get("resourceVersion", rv)
            f.write(f"{t:.6f} {e.get('type')} {rv} {viu(o)}\n")
        else:
            f.write(f"{time.time():.6f} RECONNECT end-of-stream {rv}\n")
    except Exception as x:
        f.write(f"{time.time():.6f} GAP {type(x).__name__} {rv}\n"); time.sleep(1)
        try:
            rv = relist("RELIST")
        except Exception:
            pass
PY
: >"$O/r10-r902-proxy.txt"; : >"$O/r10-r902-watch.txt"
kubectl --kubeconfig "$KC" proxy --address=127.0.0.1 --port=0 >"$O/r10-r902-proxy.txt" 2>&1 & KPX=$!
for _ in $(seq 1 20); do grep -q 'Starting to serve on' "$O/r10-r902-proxy.txt" && break; sleep 1; done
KPA=$(sed -n 's/.*Starting to serve on \([0-9.:]*\).*/\1/p' "$O/r10-r902-proxy.txt" | head -n 1); WCH=
[ -n "$KPA" ] && { python3 -I "$R/r10-nodewatch.py" "http://$KPA" "$NODE" "$O/r10-r902-watch.txt" >>"$O/r10-r902-proxy.txt" 2>&1 & WCH=$!; }
for _ in $(seq 1 20); do grep -q ' LIST ' "$O/r10-r902-watch.txt" && break; sleep 1; done
sleep 2; RAW902=$(drv_raw | wc -l); T902P=$(date +%s.%N)
pod r902 rk-r902 "" 'echo RESULT UP'; until_true 180 running r902 || true
sleep 3
[ -n "$WCH" ] && { kill "$WCH" 2>/dev/null || true; wait "$WCH" 2>/dev/null || true; }
kill "$KPX" 2>/dev/null || true; wait "$KPX" 2>/dev/null || true
# driver side: the NodeStageVolume "GRPC call" klog line (us) whose request line carries this handle
drv_raw | tail -n +"$((RAW902 + 1))" | awk -v h="$H902" 'index($0, "GRPC call: ") {c = index($0, "GRPC call: /csi.v1.Node/NodeStageVolume") ? $0 : ""; next}
  c != "" && h != "" && index($0, h) && index($0, "staging_target_path") {print c; exit}' >"$O/r10-r902-stage-line.txt" || true
# PASS: the first watch event listing the handle was received >= EPS before the driver's NodeStageVolume record;
# FAIL: the record precedes that receipt by >= EPS (or the handle was never listed on a gap-free watch while staged);
# INFO (..._info): no handle / no stage record / no sub-second driver time / a watch gap before the stage / |delta| < EPS.
res902=$(python3 -I - "$O/r10-r902-watch.txt" "$O/r10-r902-stage-line.txt" "$H902" "$T902P" <<'PY'
import datetime, sys
wf, sf, h, tp = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
EPS = 0.1   # resolution: watch delivery through kubectl proxy + gRPC delivery to the driver (both well under 0.1 s)
ev = [l.rstrip("\n").split(None, 3) for l in open(wf, errors="replace") if l.strip()]
sl = open(sf, errors="replace").read().split("\n")[0].split()
def out(v, s):
    print(v, s); sys.exit(0)
def has(v):   # volumesInUse entries are unique volume names, kubernetes.io/csi/<driver>^<handle>
    return any(x == h or x.endswith("^" + h) for x in v.split(","))
if not h:
    out("INFO", "no volume handle (claim not bound)")
lst = [e for e in ev if len(e) >= 3 and e[1] == "LIST"]
if not lst:
    out("INFO", "the Node watch never listed (kubectl proxy or watch did not start)")
if lst and len(lst[0]) > 3 and has(lst[0][3]):
    out("INFO", "the fresh handle was already listed before the pod existed")
ts = None
if len(sl) > 1 and len(sl[0]) == 5 and sl[0][0] in "IWEF":
    y = datetime.datetime.now(datetime.timezone.utc).year
    try:
        ts = datetime.datetime.strptime(f"{y}{sl[0][1:]} {sl[1]}", "%Y%m%d %H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        ts = None
    if ts is not None and "." not in sl[1]:
        out("INFO", f"driver NodeStageVolume time {sl[1]} has no sub-second part")
if ts is None:
    out("INFO", "no driver NodeStageVolume record (GRPC call + request line) for the handle")
gaps = [e for e in ev if len(e) >= 2 and e[1] == "GAP" and float(e[0]) <= ts + EPS]
hit = next((e for e in ev if len(e) >= 4 and e[1] in ("ADDED", "MODIFIED", "RELIST") and has(e[3])), None)
nev = sum(1 for e in ev if len(e) >= 2 and e[1] in ("ADDED", "MODIFIED") and tp <= float(e[0]) <= ts)
if gaps:
    out("INFO", f"watch gap before the stage ({' '.join(gaps[0][:3])}); driver NodeStageVolume at {ts:.6f}")
if hit is None:
    out("FAIL", f"driver NodeStageVolume at {ts:.6f} (handle {h}) but no watch event ever listed the handle in status.volumesInUse (gap-free watch, {len(ev)} lines)")
tv = float(hit[0]); d = ts - tv
s = (f"first watch event listing the handle: {hit[1]} rv {hit[2]} received {tv:.6f}; driver NodeStageVolume record {ts:.6f}; "
     f"delta (stage - receipt) {d:+.6f} s, EPS {EPS} s; Node events between pod create and stage: {nev}")
if hit[1] == "RELIST":
    out("INFO", s + " (seen first on a relist, not a watch event)")
out("PASS" if d >= EPS else ("FAIL" if d <= -EPS else "INFO"), s + ("" if abs(d) >= EPS else " (|delta| below resolution)"))
PY
) || res902="INFO decision script failed"
v902=${res902%% *}; why="pod r902 on a fresh claim (handle ${H902:-none}) $(phase r902); apiserver Node watch vs driver log, same host clock: ${res902#* }"
case "$v902" in
  PASS) case_line csi_r10_r902_stage_after_reported_in_use PASS "$why" ;;
  FAIL) case_line csi_r10_r902_stage_after_reported_in_use FAIL "$why (want the handle in a watch event received before the stage)" ;;
  *) case_line csi_r10_r902_stage_after_reported_in_use_info INFO "$why (comparison not reliable: no PASS/FAIL)" ;;
esac
echo "$H902" >"$R/r10-fail-unstage.txt"; RAW902B=$(drv_raw | wc -l)
kc delete pod r902 --wait=false >/dev/null 2>&1 || true
for _ in $(seq 1 120); do [ "$(pfail_n "$H902")" -ge 1 ] && break; sleep 1; done
gone=0; for _ in $(seq 1 60); do [ "$(va_pv "$PV902")" = 0 ] && gone=$((gone + 1)); sleep 1; done
held902=$(unst_n "$H902" "$RAW902B"); pf902=$(pfail_n "$H902")
: >"$R/r10-fail-unstage.txt"
for _ in $(seq 1 120); do [ "$(va_pv "$PV902")" = 0 ] && break; sleep 1; done
why="consumer r902 deleted while NodeUnstage of ${H902:-none} fails ($pf902 failed attempts); 60 s at 1 s: VA absent $gone time(s), driver NodeUnstage while held $held902; after clearing: driver NodeUnstage $(unst_n "$H902" "$RAW902B"), VAs $(va_pv "$PV902")"
if [ "$pf902" -ge 1 ] && [ "$gone" = 0 ] && [ "$held902" = 0 ]; then case_line csi_r10_r902_staged_va_kept_after_consumer_left PASS "$why"
else case_line csi_r10_r902_staged_va_kept_after_consumer_left FAIL "$why (want the VA kept while the stage stays)"; fi
# ---- R9-05: an assigned pod on an UNBOUND claim (B) must not block A's unstage; C (a Pending pod's bound claim) stays staged
pvc rk-r905a rk-hp Filesystem; pvc rk-r905c rk-hp Filesystem; pvc rk-r905b rk-r905-nonexistent Filesystem
pod r905a rk-r905a "" 'echo RESULT UP'; bad_pod r905c rk-r905c; pod r905b rk-r905b "" 'echo RESULT UP'
until_true 180 running r905a || true; until_true 120 bound rk-r905c || true
HA5=$(handle_of rk-r905a); HC5=$(handle_of rk-r905c)
for _ in $(seq 1 120); do [ "$(stage_n "$HC5" 0)" -ge 1 ] && break; sleep 1; done
pre905="A ${HA5:-none} (r905a $(phase r905a)), C ${HC5:-none} (r905c $(phase r905c), staged $(stage_n "$HC5" 0)x), B claim $(kc get pvc rk-r905b -o 'jsonpath={.status.phase}' 2>/dev/null || true) volumeName '$(pv_of rk-r905b)' (r905b $(phase r905b)); volumesInUse A $(viu_has "$HA5") C $(viu_has "$HC5")"
stop_server; dk=$(delkey r905a | tail -c 160 | tr '\n' ' ' || true)
RAW905=$(drv_raw | wc -l); start_server || log "r905 restart: not ready"; T905=$(date +%s)
for _ in $(seq 1 120); do [ "$(unst_n "$HA5" "$RAW905")" -ge 1 ] && [ "$(viu_has "$HA5")" = 0 ] && break; sleep 1; done
tA=$(( $(date +%s) - T905 )); sleep 20
nA=$(unst_n "$HA5" "$RAW905"); vA=$(viu_has "$HA5"); nC=$(unst_n "$HC5" "$RAW905"); vC=$(viu_has "$HC5")
why="$pre905; r905a removed while down ($dk); after the restart: A driver NodeUnstage $nA, volumesInUse lists A $vA (${tA} s); C driver NodeUnstage $nC, volumesInUse lists C $vC, r905c $(phase r905c); r905b $(phase r905b)"
if [ -n "$HA5" ] && [ -n "$HC5" ] && [ "$nA" -ge 1 ] && [ "$vA" = 0 ] && [ "$tA" -le 120 ] && [ "$nC" = 0 ] && [ "$vC" -ge 1 ]; then
  case_line csi_r10_r905_unbound_claim_does_not_block_unstage PASS "$why"
else case_line csi_r10_r905_unbound_claim_does_not_block_unstage FAIL "$why (want A unstaged and out of volumesInUse within 120 s, C kept staged and listed)"; fi
kc delete pod r905b r905c --wait=false >/dev/null 2>&1 || true
# ---- R9-06: built-in local.csi.rustkube.io (StorageClass local-csi): a departed pod's lost journal / an assigned successor
# Stage path from UPSTREAM v1.37.3, not RustKube source: pkg/volume/csi/csi_attacher.go makeDeviceMountPath =
# filepath.Join(GetPluginDir("kubernetes.io/csi"), driver, fmt.Sprintf("%x", sha256(volumeHandle)), "globalmount"), with
# GetPluginDir = <kubelet root>/plugins/<plugin name>; the driver name (from the PV's spec.csi.driver) is NOT escaped.
# Publication = <kubelet root>/pods/<uid>/volumes/kubernetes.io~csi/<pv>/mount. Both judged from the host mount table.
pvc rk-r906 local-csi Filesystem; kc annotate pvc rk-r906 volume.kubernetes.io/selected-node="$NODE" --overwrite >/dev/null 2>&1 || true   # WaitForFirstConsumer + spec.nodeName (no scheduler pass)
pod r906a rk-r906 "" 'echo RESULT UP'; pod r906b rk-r906 "" 'echo RESULT UP'
until_true 180 running r906a || true; until_true 180 running r906b || true
PV906=$(pv_of rk-r906); H906=$(handle_of rk-r906); U6A=$(uid_of r906a); U6B=$(uid_of r906b)
DRV906=$(kc get pv "$PV906" -o 'jsonpath={.spec.csi.driver}' 2>/dev/null || true)
G906="$KR/plugins/kubernetes.io/csi/${DRV906:-none}/$(printf %s "$H906" | sha256sum | cut -d' ' -f1)/globalmount"
stg() { mountpoint -q "$G906" 2>/dev/null && echo 1 || echo 0; }
pub() { [ -n "$1" ] && mountpoint -q "$KR/pods/$1/volumes/kubernetes.io~csi/$PV906/mount" 2>/dev/null && echo 1 || echo 0; }
stg0=$(stg); p6a0=$(pub "$U6A"); p6b0=$(pub "$U6B")
# where RustKube actually mounts the stage, found by SOURCE: the mounts sharing r906a's publication (device, fs root),
# outside the pod dirs; else mounts whose fs root names the handle or the PV; never by path guess
ACT906=$(python3 -I - "$KR" "$KR/pods/$U6A/volumes/kubernetes.io~csi/$PV906/mount" "${H906:-none}" "${PV906:-none}" <<'PY'
import sys
kr, pubp, h, pv = sys.argv[1:5]
un = lambda x: x.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")
ms = [(f[2], un(f[3]), un(f[4])) for f in (l.split() for l in open("/proc/self/mountinfo")) if len(f) > 4]
src = next(((d, r) for d, r, m in ms if m == pubp), None)
pods = kr.rstrip("/") + "/pods/"
if src:
    c = sorted({m for d, r, m in ms if (d, r) == src and not m.startswith(pods)}); how = f"same source as r906a's publication (dev {src[0]} root {src[1]})"
else:
    c = sorted({m for d, r, m in ms if (h in r or pv in r) and not m.startswith(pods)}); how = "fs root names the handle or PV (r906a's publication not in the mount table)"
print((",".join(c) or "none") + " | " + how)
PY
) || ACT906="none | mount-table scan failed"
ACTP906=${ACT906%% | *}
why="upstream v1.37.3 stage path (makeDeviceMountPath, driver ${DRV906:-none} unescaped): $G906 (mounted $stg0); RustKube's stage mount(s) by source: $ACT906"
if [ "$ACTP906" != none ] && [ "$ACTP906" = "$G906" ]; then case_line csi_r10_r906_stage_path_matches_upstream PASS "$why"
else case_line csi_r10_r906_stage_path_matches_upstream FAIL "$why (want exactly the upstream path; the R9-06 legs stay judged on the upstream path)"; fi
pre906="PV ${PV906:-none} handle ${H906:-none} (local-csi); r906a $(phase r906a), r906b $(phase r906b); before the stop: stage mounted $stg0 ($(awk '$5 ~ /local\.csi\.rustkube\.io\/.*\/globalmount$/' /proc/self/mountinfo | wc -l) built-in globalmounts on the host), r906a published $p6a0, r906b published $p6b0"
J6B="$KR/pods/$U6B/volumes/kubernetes.io~csi/$PV906/vol_data.json"
stop_server; jrm=no; [ -n "$U6B" ] && [ -f "$J6B" ] && rm -f "${J6B:?}" && jrm=yes; dk=$(delkey r906b | tail -c 120 | tr '\n' ' ' || true)
start_server || log "r906 restart: not ready"
for _ in $(seq 1 120); do [ "$(pub "$U6B")" = 0 ] && break; sleep 1; done
s_min=1; for _ in $(seq 1 30); do [ "$(stg)" = 0 ] && s_min=0; sleep 1; done
p6a1=$(pub "$U6A"); p6b1=$(pub "$U6B"); r6a=no; running r906a && r6a=yes
why="$pre906; server stopped, r906b's pod journal removed ($jrm) and r906b deleted from the store ($dk), the driver records and the global record kept; after the restart: r906b published $p6b1, r906a published $p6a1 (Running $r6a), stage mounted on every 1 s sample over 30 s: $s_min"
if [ "$stg0" = 1 ] && [ "$p6b0" = 1 ] && [ "$jrm" = yes ] && [ "$p6b1" = 0 ] && [ "$p6a1" = 1 ] && [ "$s_min" = 1 ] && [ "$r6a" = yes ]; then
  case_line csi_r10_r906_departed_journal_lost_stage_kept PASS "$why"
elif [ "$stg0" = 0 ] || [ "$p6b0" = 0 ] || [ "$jrm" = no ]; then case_line csi_r10_r906_departed_journal_lost_stage_kept FAIL "$why (setup: the built-in stage, r906b's publication or its journal was not there before the stop)"
else case_line csi_r10_r906_departed_journal_lost_stage_kept FAIL "$why (want r906b's publication torn down, the stage and r906a's publication kept)"; fi
# variant: the remaining user departs while down (journal removed too) and an assigned successor (never starts) waits
bad_pod r906s rk-r906; sleep 20; U6S=$(uid_of r906s); p6s0=$(pub "$U6S")
J6A="$KR/pods/$U6A/volumes/kubernetes.io~csi/$PV906/vol_data.json"
stop_server; jra=no; [ -n "$U6A" ] && [ -f "$J6A" ] && rm -f "${J6A:?}" && jra=yes; dk=$(delkey r906a | tail -c 120 | tr '\n' ' ' || true)
start_server || log "r906 variant restart: not ready"
for _ in $(seq 1 120); do [ "$(pub "$U6A")" = 0 ] && break; sleep 1; done
s_min=1; for _ in $(seq 1 60); do [ "$(stg)" = 0 ] && s_min=0; sleep 1; done
p6a2=$(pub "$U6A"); p6s2=$(pub "$U6S")
why="successor r906s (assigned, image never pulls) $(phase r906s), published before $p6s0; server stopped, r906a's journal removed ($jra) and r906a deleted from the store ($dk); after the restart: r906a published $p6a2, r906s published $p6s2, stage mounted on every 1 s sample over 60 s: $s_min"
if [ "$jra" = yes ] && [ "$p6a2" = 0 ] && [ "$s_min" = 1 ]; then case_line csi_r10_r906_successor_waits_stage_kept PASS "$why"
else case_line csi_r10_r906_successor_waits_stage_kept FAIL "$why (want r906a's publication torn down and the stage never torn down while r906s waits)"; fi
kc delete pod r906s --wait=false >/dev/null 2>&1 || true
fi
if [ -n "$PXP" ]; then kill "$PXP" 2>/dev/null || true; wait "$PXP" 2>/dev/null || true; rm -f "${SOCK:?}"; mv "$SOCK.real" "$SOCK"; PXP=; fi
log "[11] fc06 secret values nowhere RustKube writes (checked last, after every case handled them)"
kc get events -A -o yaml >"$R/scan-events.yaml" 2>&1 || true
kc get pods -A -o yaml >"$R/scan-pods.yaml" 2>&1 || true
kc get pv,pvc -A -o yaml >"$R/scan-pvs.yaml" 2>&1 || true
leak_report=; leaks=0
for v in "$SECRET_VALUE" "$SECRET_VALUE2" "$SECRET_VALUE3" "$SECRET_VALUE4" "$SECRET_VALUE5" "$SECRET_VALUE6"; do
  for f in "$O/rk.log" "$R/scan-events.yaml" "$R/scan-pods.yaml" "$R/scan-pvs.yaml"; do
    n=$(grep -c -F -- "$v" "$f" 2>/dev/null || true); leaks=$((leaks + ${n:-0})); [ "${n:-0}" -gt 0 ] && leak_report+=" $(basename "$f"):$n"
  done
  kf=$(timeout 120 grep -rIl -D skip -F --exclude-dir=plugins --exclude-dir=plugins_registry -- "$v" "$KR" 2>/dev/null | wc -l || true)
  lf=$(find "$D" -type f -name '*.log' -path '*pod*' -print0 2>/dev/null | timeout 120 xargs -0 -r grep -l -F -- "$v" 2>/dev/null | wc -l || true)   # container logs RustKube stores
  leaks=$((leaks + ${lf:-0})); [ "${lf:-0}" -gt 0 ] && leak_report+=" stored-container-logs:$lf"
  leaks=$((leaks + ${kf:-0})); [ "${kf:-0}" -gt 0 ] && leak_report+=" kubelet-root-files:$kf"
done
drv_leaks=$(grep -c -F -- "$SECRET_VALUE" "$R/driver.log" 2>/dev/null || true)
if [ "${st_sec:-0}" -lt 1 ] || [ "${pub_sec:-0}" -lt 1 ]; then
  case_line fc06_secret_not_logged FAIL "VACUOUS: the secret never reached the driver (NodeStage secrets $st_sec, NodePublish secrets $pub_sec): this side never resolved the node Secret refs, so absence from its logs proves nothing (RustKube occurrences anyway: $leaks${leak_report:+ in$leak_report})"
elif [ "$leaks" -eq 0 ]; then case_line fc06_secret_not_logged PASS "delivered (NodeStage $st_sec, NodePublish $pub_sec) and both values absent from the server log, all Events, Pod status, PV/PVC objects and the kubelet root files (upstream driver's own gRPCCall log: ${drv_leaks:-0})"
else case_line fc06_secret_not_logged FAIL "secret value found in:$leak_report"; fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
