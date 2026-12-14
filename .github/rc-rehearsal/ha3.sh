#!/usr/bin/env bash
# ha3.sh <bin-dir> <out-dir>: 3-node cutover + rollback rehearsal modelling the homelab target (coordinator / user
# decision 2026-12-14): each of 3 hosts runs ONE RustKube HA voter (`server --ha-cluster --disable-agent`, installed by
# `rustkube install-service`) PLUS a joined worker on the same host (`install-service --agent`). Root on one runner:
# three booted nspawn nodes rkn1..rkn3 (tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh, 10.77.0.11-13).
#   1. K3s 3-server HA (embedded etcd, NO secrets encryption = the homelab), workloads on every node: local-path PVC
#      writer, hostPort server, Deployment + Service + DNS client, bare pod; record uids, podCIDRs, Secrets, PV bytes
#   2. etcd-snapshot save on rkn1 -> stop K3s on all 3 (k3s-killall-style cleanup)
#   3. offline import on rkn1 (never started) -> ctl snapshot save --from-checkpoint -> verify -> restore --ha-seed
#      --voter-id N into a fresh /var/lib/rustkube on each host; shared `ha-pki` PKI, one KMS key, one bootstrap token
#   4. install-service (voter) + install-service --agent (worker) on every host
#   5. cases: quorum/leader, podCIDRs, Secrets, pods on all 3 workers, PV bytes, hostPort, Service+DNS, co-location
#      (ports, data dirs, cgroups, nft, CNI, independent restarts), voter kill -9 + restart, agent restart
#      bound mode: adopt_d2_list_only_restart_failover (F-326 r4 D2)
#      bound mode, F-326 r6: adopt_r6_relist_empty_node_before_holder_disjoint, adopt_r6_rename_or_import_no_join_then_enable_disjoint,
#      adopt_r6_inconsistent_local_node_refused, adopt_r6_collision_each_field, adopt_r6_host_bit_cidr_blocks_network
#      bound mode, F-326 r7: adopt_r7_withheld_local_node_scheduling_status, adopt_r7_withheld_evicted_pod_stays_terminating,
#      adopt_r7_failed_local_cni_cleanup_ready_withheld, adopt_r7_foreign_slash25_no_peer_route
#   6. rollback: post-cutover write -> `rustkube uninstall --keep-data` on all 3 -> HA cold save of the 3 stopped voters
#      -> migrate export-snapshot -> K3s --cluster-reset restore on rkn1, wipe + rejoin rkn2/rkn3 -> workloads back
# SHAKE-OUT workarounds while the F-323/F-324 head does not exist (NOTE lines in cases.txt; a COUNTING run needs the
# fixed install-service path and REH_HA3_WORKAROUNDS=0): the agent units are written with `install-service --agent
# --unit-dir <tmp> --no-start` (F-324: install-service refuses a second role on one host) and copied into
# /etc/systemd/system, and a drop-in replaces the agent ExecStart (F-323: `--join/--token-file`).
# Exit 0 after the cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -euo pipefail
B=$1; O=$2
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/params.env"
. "$HERE/objsets.sh"
WORKAROUNDS=${REH_HA3_WORKAROUNDS:-1}
# NODE_CERT=mint (F-326 shake-out): operator-minted node credentials for workers joining under imported Node names
NODE_CERT=${REH_HA3_NODE_CERT:-mint}
# KMS off by default = the homelab (no K3s secrets encryption): a voter started with --kms-* over the imported PLAINTEXT
# store refuses to stamp a KMS marker (run 49225353725), by design.
KMS=${REH_HA3_KMS:-0}
KMS_LINE=""; [ "$KMS" = 1 ] && KMS_LINE="kms-key-file: /etc/rustkube/kms.key"
AGENT_ENV=/etc/rustkube/rustkube.env; [ "$WORKAROUNDS" = 0 ] && AGENT_ENV=/etc/rustkube/agent/agent.env
UNINSTALL="uninstall --keep-data"; [ "$WORKAROUNDS" = 0 ] && UNINSTALL="uninstall --role all --keep-data"   # rc17 rollback (coordinator)
NODES=(rkn1 rkn2 rkn3); IPS=(10.77.0.11 10.77.0.12 10.77.0.13)
IC="1=${IPS[0]}:2380,2=${IPS[1]}:2380,3=${IPS[2]}:2380"; CLUSTER=rk-reh-ha
W=/var/tmp/rk-ha3; rm -rf "$W"; mkdir -p "$W"; chmod 0700 "$W"
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/ha3.log"; }
# audit2 ledger ids (coordinator 2026-12-14); counted cases without one are [parity]; INFO / *_info lines carry no tag
declare -A TAG=([adopt_r7_failed_local_cni_cleanup_ready_withheld]="[F-326-D11]" [adopt_r7_degraded_rbac_repaired_ready_withheld]="[F-326-D11]"
  [adopt_r7_withheld_local_node_scheduling_status]="[F-326-D10]" [adopt_r6_relist_empty_node_before_holder_disjoint]="[F-326-D8]"
  [adopt_r7_foreign_slash25_no_peer_route]="[F-326-D12]" [adopt_r8_noctl_scalar_drift_pod_never_binds_cp]="[F-326-D17]"
  [adopt_r8_d16_restart_no_bind_before_kubelet_started]="[F-326-D16]" [adopt_r8_d17_cni_failure_mark_denied_cp_excluded]="[F-326-D17]"
  [adopt_r8_d15_deleted_cp_block_never_reassigned]="[F-326-D15]")
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
q() { printf '%q ' "$@"; }
in_node() { echo "[$1] $2" >>"$O/commands.txt"; ssh -o BatchMode=yes -o ConnectTimeout=10 "$1" 'sudo -n bash -euo pipefail -s' <<<"$2"; }
root() { echo "/var/lib/machines/$1"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
K3S_KC=$W/k3s.yaml; RK_KC=$W/rk.yaml
kc() { "$W/k3s" kubectl --kubeconfig "$1" --request-timeout=20s "${@:2}"; }
k3() { kc "$K3S_KC" "$@"; }
rk() { kc "$RK_KC" "$@"; }
cleanup() { rc=$?
  for i in 0 1 2; do m=${NODES[$i]}
    in_node "$m" "journalctl -u rustkube.service --no-pager | tail -c 400000" >"$O/$m-voter.log" 2>&1 || true
    in_node "$m" "journalctl -u rustkube-agent.service -u rustkube-agent-rt.service --no-pager | tail -c 400000" >"$O/$m-agent.log" 2>&1 || true
    in_node "$m" "journalctl -u rk-k3s --no-pager | tail -c 300000" >"$O/$m-k3s.log" 2>&1 || true
  done
  [ -s "$RK_KC" ] && rk get nodes,pods -A -o wide >"$O/rk-objects.txt" 2>&1
  [ -s "$K3S_KC" ] && k3 get nodes,pods -A -o wide >"$O/k3s-objects.txt" 2>&1
  rm -f "$RK_KC" "$K3S_KC"; exit $rc; }
trap cleanup EXIT

# ------------------------------------------------------------------------------------------------- venue + K3s
log "[0] nspawn venue (3 nodes), K3s $K3S_VERSION, RC bytes $(sha256sum "$B/rustkube" | cut -c1-16)"
env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash "$REPO/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh" >"$O/nspawn-setup.log" 2>&1 || true
grep -q '^SETUP_NSPAWN_OK' "$O/nspawn-setup.log" || die "nspawn venue: $(grep -m1 VENUE_BROKEN "$O/nspawn-setup.log" || tail -n 1 "$O/nspawn-setup.log")"
U=https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}
curl -fsSLo "$W/k3s" "$U/k3s"; curl -fsSLo "$W/k3s.sums" "$U/sha256sum-amd64.txt"
[ "$(awk '$2=="k3s"{print $1}' "$W/k3s.sums")" = "$(sha256sum "$W/k3s" | cut -c1-64)" ] || die "k3s sha"
chmod 0755 "$W/k3s"
curl -fsSLo "$W/cni.tgz" https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz
TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
for i in 0 1 2; do R=$(root "${NODES[$i]}")
  install -D -m 0755 "$W/k3s" "$R/usr/local/bin/k3s"; ln -sfn k3s "$R/usr/local/bin/kubectl"
  install -d -m 0700 "$R/etc/rk-reh"; (umask 077; echo "$TOKEN" >"$R/etc/rk-reh/k3s-token")
  install -d -m 0755 "$R/opt/rk-cni/bin"; tar -xzf "$W/cni.tgz" -C "$R/opt/rk-cni/bin"
  install -D -m 0755 "$B/rustkube" "$R/usr/local/bin/rustkube"
  for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$R/usr/local/bin/$a"; done
  in_node "${NODES[$i]}" "command -v conntrack >/dev/null || apt-get install -y -q conntrack >/dev/null 2>&1 || true
    command -v python3 >/dev/null || apt-get install -y -q python3-minimal >/dev/null
    command -v nft >/dev/null || apt-get install -y -q nftables >/dev/null; command -v iptables-save >/dev/null || apt-get install -y -q iptables >/dev/null
    mount --make-rshared / || true" || die "node packages ${NODES[$i]}"
done
k3s_args() { # <i> -> K3s server argv (no secrets encryption: the homelab has none)
  echo "server --token-file /etc/rk-reh/k3s-token --write-kubeconfig-mode=0600 --disable=traefik,servicelb,metrics-server"
  echo "--node-name ${NODES[$1]} --node-ip ${IPS[$1]} --advertise-address ${IPS[$1]} --flannel-iface=host0"
  echo "--kube-proxy-arg=conntrack-max-per-core=0 ${2:-}"; }
start_k3s() { # <i> [extra args]
  local j="--cluster-init"; [ "$1" = 0 ] || j="--server=https://${IPS[0]}:6443"
  in_node "${NODES[$1]}" "systemctl reset-failed rk-k3s 2>/dev/null || true
    systemd-run --unit=rk-k3s --property=Delegate=yes --property=LimitNOFILE=1048576 --property=KillMode=process -- /usr/local/bin/k3s $(k3s_args "$1" "$j ${2:-}" | tr '\n' ' ')"; }
k3s_ready() { in_node "${NODES[$1]}" "test -s /etc/rancher/k3s/k3s.yaml && kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml --request-timeout=5s get --raw /readyz" >/dev/null 2>&1; }
node_ready() { [ "$(kc "$1" get node "$2" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
log "[1] K3s HA: rkn1 --cluster-init, rkn2/rkn3 join"
for i in 0 1 2; do start_k3s $i || die "start k3s ${NODES[$i]}"; until_true 600 k3s_ready $i || die "k3s ${NODES[$i]} /readyz"; done
sed "s#https://127.0.0.1:6443#https://${IPS[0]}:6443#" "$(root rkn1)/etc/rancher/k3s/k3s.yaml" >"$K3S_KC"; chmod 0600 "$K3S_KC"
for m in "${NODES[@]}"; do until_true 300 node_ready "$K3S_KC" "$m" || die "K3s node $m Ready"; done
until_true 180 k3 get serviceaccount default -n default || die "default SA"

# ------------------------------------------------------------------------------------------------- workloads
log "[1b] workloads on every node (namespace rkha)"
k3 create namespace rkha >/dev/null
k3 create secret generic rkha-secret -n rkha --from-literal=k=v >/dev/null
# a user CRD + CR (the homelab runs operators): F-329 import must keep every CRD and its objects
k3 apply -f - >/dev/null <<'EOF'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.rkha.example.com}
spec:
  group: rkha.example.com
  scope: Namespaced
  names: {plural: widgets, singular: widget, kind: Widget}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
EOF
crd_est() { [ "$(k3 get crd widgets.rkha.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ]; }
until_true 60 crd_est || true
until_true 60 k3 apply -f - <<'EOF' >/dev/null 2>&1 || true
apiVersion: rkha.example.com/v1
kind: Widget
metadata: {name: w1, namespace: rkha}
spec: {size: 3}
EOF
for i in 1 2 3; do m=rkn$i; P=rkha-$i-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n'); echo "$m $P" >>"$W/proofs"
  k3 apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: lp-$i, namespace: rkha}
spec: {accessModes: [ReadWriteOnce], storageClassName: local-path, resources: {requests: {storage: 16Mi}}}
---
apiVersion: v1
kind: Pod
metadata: {name: lp-$i, namespace: rkha}
spec:
  nodeSelector: {kubernetes.io/hostname: $m}  # NOT nodeName: local-path is WaitForFirstConsumer (needs the scheduler)
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "[ -s /data/proof ] || echo $P > /data/proof; echo PROOF \$(cat /data/proof); exec sleep 1000000"], volumeMounts: [{name: v, mountPath: /data}]}]
  volumes: [{name: v, persistentVolumeClaim: {claimName: lp-$i}}]
---
apiVersion: v1
kind: Pod
metadata: {name: hp-$i, namespace: rkha}
spec:
  nodeName: $m
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "mkdir -p /www && echo hp-$i > /www/index.html && exec httpd -f -p 8080 -h /www"], ports: [{containerPort: 8080, hostPort: $((31080 + i))}]}]
---
apiVersion: v1
kind: Pod
metadata: {name: bare-$i, namespace: rkha}
spec:
  nodeName: $m
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "exec sleep 1000000"]}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web-$i, namespace: rkha}
spec:
  replicas: 1
  selector: {matchLabels: {app: web, slot: "s$i"}}
  template:
    metadata: {labels: {app: web, slot: "s$i"}}
    spec:
      nodeSelector: {kubernetes.io/hostname: $m}
      terminationGracePeriodSeconds: 2
      containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "mkdir -p /www && echo web > /www/index.html && exec httpd -f -p 8080 -h /www"]}]
---
apiVersion: v1
kind: Pod
metadata: {name: dns-$i, namespace: rkha}
spec:
  nodeName: $m
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "while true; do if wget -q -T 2 -O- http://web.rkha.svc.cluster.local >/dev/null 2>&1; then echo DNSOK \$(date +%s); else echo DNSFAIL \$(date +%s); fi; sleep 2; done"]}]
EOF
done
k3 apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata: {name: web, namespace: rkha}
spec: {selector: {app: web}, ports: [{port: 80, targetPort: 8080}]}
EOF
all_running() { [ "$(kc "$1" get pods -n rkha -o jsonpath='{range .items[*]}{.status.phase}{"\n"}{end}' | grep -vc '^Running$' || true)" = 0 ] \
  && [ "$(kc "$1" get pods -n rkha --no-headers | wc -l)" = 15 ]; }
until_true 400 all_running "$K3S_KC" || { k3 get pods -n rkha -o wide; die "K3s workloads not Running"; }
for i in 1 2 3; do pv=$(k3 get pvc lp-$i -n rkha -o jsonpath='{.spec.volumeName}')   # the operator's pre-cutover step
  k3 patch pv "$pv" -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}' >/dev/null; done
dns_ok_since() { kc "$1" logs -n rkha "$2" --tail=40 2>/dev/null | awk -v t="$3" '$1=="DNSOK" && $2>=t {n++} END {exit !(n>=2)}'; }
for i in 1 2 3; do until_true 120 dns_ok_since "$K3S_KC" dns-$i 0 || die "K3s DNS client dns-$i"; done
if [ "$NODE_CERT" = bound ]; then   # F-326 proof: adoption must keep foreign labels + taints byte-for-byte
  k3 label node rkn3 rk-reh/adopt=keep >/dev/null && k3 taint node rkn3 rk-reh/adopt=keep:PreferNoSchedule >/dev/null || die "label/taint rkn3"
fi
k3 get nodes -o json >"$O/nodes.k3s.json"
k3 get nodes -o jsonpath='{range .items[*]}{.metadata.name} {.spec.podCIDR}{"\n"}{end}' | sort >"$O/podcidr.k3s"
k3 get pods -n rkha -o jsonpath='{range .items[*]}{.metadata.name} {.metadata.uid} {.spec.nodeName}{"\n"}{end}' | sort >"$O/pods.k3s"
k3 get secrets -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' | sort >"$O/secrets.k3s"
k3 get crd -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort >"$O/crds.k3s"
k3 create configmap pre-cutover-cm -n rkha --from-literal=origin=k3s >/dev/null
log "[1b] K3s: $(wc -l <"$O/pods.k3s") rkha pods, podCIDRs $(tr '\n' ' ' <"$O/podcidr.k3s"), $(wc -l <"$O/secrets.k3s") Secrets"

# ------------------------------------------------------------------------------------------------- snapshot + stop
objsets_dump "$O/objsets-k3s" "$W/k3s" kubectl --kubeconfig "$K3S_KC" --request-timeout=20s   # just before the snapshot
log "[2] etcd-snapshot on rkn1, stop K3s everywhere (k3s-killall-style)"
in_node rkn1 "k3s etcd-snapshot save --name pre-cutover --etcd-snapshot-compress=false" >"$O/k3s-snapshot.log" 2>&1 || die "etcd-snapshot save"
PRE_SNAP=$(cd "$(root rkn1)" && ls -1 var/lib/rancher/k3s/server/db/snapshots/pre-cutover* | head -1); PRE_SNAP=/$PRE_SNAP
cp "$(root rkn1)$PRE_SNAP" "$W/pre-cutover.db"
KILLALL='systemctl stop rk-k3s 2>/dev/null || true
  for p in $(pgrep -x containerd-shim || true); do kill -9 "$p" 2>/dev/null || true; done
  for f in $(find /sys/fs/cgroup -path "*kubepods*" -name cgroup.procs 2>/dev/null); do while read -r p; do kill -9 "$p" 2>/dev/null || true; done <"$f"; done
  sleep 2; ip link del cni0 2>/dev/null || true; ip link del flannel.1 2>/dev/null || true
  for l in $(ip -o link show type veth | awk -F": " "{print \$2}" | cut -d@ -f1 | grep -v "^host0$" || true); do ip link del "$l" 2>/dev/null || true; done
  for t in iptables ip6tables; do $t-save 2>/dev/null | grep -v -e KUBE- -e CNI- -e FLANNEL -e flannel | $t-restore 2>/dev/null || true; done
  rm -rf /var/lib/cni/networks/cbr0'
for m in "${NODES[@]}"; do in_node "$m" "$KILLALL" || die "stop K3s on $m"; done
T_CUT=$(date -u +%s)

# ------------------------------------------------------------------------------------------------- import + seed
log "[3] offline import on rkn1 (never started) -> save --from-checkpoint -> verify -> restore --ha-seed per host"
# Counting rules (coordinator 2026-12-14): `--precheck` exits 0 and the import runs WITHOUT --skip-rejects; any reject = FAIL.
pcrc=0; in_node rkn1 "rustkube migrate import-snapshot $PRE_SNAP --precheck -o json" >"$O/import-precheck.json" 2>&1 || pcrc=$?
irc=0; in_node rkn1 "rustkube migrate import-snapshot $PRE_SNAP --data-dir /var/lib/rk-import -o json" >"$O/import.json" 2>"$O/import.err" || irc=$?
if [ "$pcrc" = 0 ] && [ "$irc" = 0 ]; then case_line ha_import_strict PASS "--precheck exit 0; import without --skip-rejects exit 0"
else
  case_line ha_import_strict FAIL "--precheck exit $pcrc, strict import exit $irc: $(python3 -I -c 'import json,sys
try: d = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])
except (OSError, ValueError, IndexError): print("no report"); sys.exit()
r = d.get("rejects", []); print(len(r), "rejects:", "; ".join((x.get("key") or "")[-70:] for x in r[:6]))' "$O/import-precheck.json")"
  note "NOT COUNTING from here: the import was re-run with --skip-rejects only so the shake-out can continue"
  in_node rkn1 "rm -rf /var/lib/rk-import; rustkube migrate import-snapshot $PRE_SNAP --data-dir /var/lib/rk-import --skip-rejects -o json" >"$O/import.json" 2>"$O/import.err" \
    || { cat "$O/import.err"; die "import (--skip-rejects shake-out fallback)"; }
fi
in_node rkn1 "test ! -e /var/lib/rk-import/admin.kubeconfig" || die "import dir was started?"
in_node rkn1 "rustkube ctl snapshot save /var/lib/rk-cutover.rksnap --data-dir /var/lib/rk-import --from-checkpoint -o json" >"$O/cutover-save.json" 2>&1 || die "save --from-checkpoint"
in_node rkn1 "rustkube ctl snapshot verify /var/lib/rk-cutover.rksnap -o json" >"$O/cutover-verify.json" 2>&1 || die "snapshot verify"
cp "$(root rkn1)/var/lib/rk-cutover.rksnap" "$W/cutover.rksnap"
"$B/rustkube" ha-pki --out "$W/pki" --voters 1,2,3 --san "${IPS[0]}" --san "${IPS[1]}" --san "${IPS[2]}" --san rkn1 --san rkn2 --san rkn3 >"$O/ha-pki.log" 2>&1 || die "ha-pki"
gen_tok() { local t; t=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'); echo "${t:0:6}.${t:6:16}"; }
BT=$(gen_tok)
(umask 077; printf '# rk-reh\n%s\n' "$BT" >"$W/bootstrap-tokens"; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$W/kms.key"; echo >>"$W/kms.key")
declare -A NBT=()
if [ "$NODE_CERT" = bound ]; then   # F-326 product path: `<id>.<secret> node=<name>` lines, read at startup
  for m in "${NODES[@]}"; do NBT[$m]=$(gen_tok); echo "${NBT[$m]} node=$m" >>"$W/bootstrap-tokens"; done
  BTX=$(gen_tok); echo "$BTX node=rkx-a" >>"$W/bootstrap-tokens"   # bound to a name that is not a Node
  BTP=$(gen_tok); echo "$BTP node=rkx-p" >>"$W/bootstrap-tokens"   # r2 (1): an admin-created Node with ONLY spec.podCIDRs
  BTC=$(gen_tok); echo "$BTC node=rkx-r6c" >>"$W/bootstrap-tokens"   # r6 (c): the inconsistent local Node's own kubelet
fi
for i in 0 1 2; do m=${NODES[$i]}; R=$(root "$m")
  install -m 0600 "$W/cutover.rksnap" "$R/var/lib/rk-cutover.rksnap"
  install -d -m 0700 "$R/etc/rustkube"; rm -rf "$R/etc/rustkube/pki"; cp -a "$W/pki" "$R/etc/rustkube/pki"; chmod 0700 "$R/etc/rustkube/pki"
  install -m 0600 "$W/bootstrap-tokens" "$R/etc/rustkube/bootstrap-tokens"; install -m 0600 "$W/kms.key" "$R/etc/rustkube/kms.key"
  in_node "$m" "rustkube ctl snapshot verify /var/lib/rk-cutover.rksnap >/dev/null && rm -rf /var/lib/rustkube &&
    rustkube ctl snapshot restore /var/lib/rk-cutover.rksnap --ha-seed --voter-id $((i + 1)) --data-dir /var/lib/rustkube \
      --initial-cluster $IC --cluster-token $CLUSTER -o json" >"$O/$m-seed.json" 2>&1 || { cat "$O/$m-seed.json"; die "ha-seed $m"; }
  cat >"$R/etc/rustkube/config.yaml" <<EOC
ha-cluster: true
disable-agent: true
node-id: $((i + 1))
node-name: cp-$m
initial-cluster: "$IC"
cluster-id: $CLUSTER
data-dir: /var/lib/rustkube
pki-dir: /etc/rustkube/pki
bind-addr: 0.0.0.0:6443
advertise-host: ${IPS[$i]}
$KMS_LINE
bootstrap-token-file: /etc/rustkube/bootstrap-tokens
service-cidr: 10.43.0.0/16
cluster-dns: 10.43.0.10
pod-cidr: 10.42.0.0/16
service-account-issuer: https://kubernetes.default.svc.cluster.local
pod-network-backend: host-gw
EOC
done
python3 -I - "$O/import.json" "$O/secrets.k3s" <<'PY' >"$O/import-secrets.txt"
import json, sys
d = json.load(open(sys.argv[1]))
rej = [r["key"] for r in d.get("rejects", []) if r["key"].startswith("/registry/secrets/")]
skip = [k if isinstance(k, str) else k.get("key", "") for k in d.get("skipped_keys", []) if isinstance(k, (str, dict))]
skip = [k for k in skip if k.startswith("/registry/secrets/")]
print(len(rej), len(skip)); [print("REJECTED", k) for k in rej]; [print("SKIPPED", k) for k in skip]
PY

# ------------------------------------------------------------------------------------------------- voters + agents
log "[4] voters: install-service on every host"
for m in "${NODES[@]}"; do in_node "$m" "rustkube install-service" >"$O/$m-install-service.log" 2>&1 || { cat "$O/$m-install-service.log"; die "install-service $m"; }; done
if [ "$KMS" = 1 ]; then
  # NON-COUNTING probe (coordinator 2026-12-14: the cutover runs with KMS off): every voter must refuse to stamp a KMS marker
  # over the imported plaintext store, and the refusal must tell the operator which path to take.
  sleep 60; kp=""
  for m in "${NODES[@]}"; do j=$(in_node "$m" "journalctl -u rustkube.service --no-pager | grep -m1 'refusing to stamp a KMS marker'" 2>/dev/null)
    if [ -n "$j" ] && grep -q -- 'restart without --kms' <<<"$j" && grep -qi 're-encrypt' <<<"$j"; then kp+=" $m:refused+hint"; else kp+=" $m:[${j:-no refusal line}]"; fi; done
  [[ "$kp" != *"["* ]] && case_line ha_kms_probe_refusal_hint PASS "every voter refused the KMS marker over plaintext, naming both paths (restart without --kms-*, re-encrypt):$kp" \
    || case_line ha_kms_probe_refusal_hint FAIL "$kp"
  note "REH_HA3_KMS=1 is a NON-COUNTING probe: the run ends after the refusal check"
  exit 0
fi
voter_ready() { in_node "$1" "test -s /var/lib/rustkube/admin.kubeconfig && kubectl --kubeconfig /var/lib/rustkube/admin.kubeconfig --server https://$2:6443 --request-timeout=5s get --raw /readyz" >/dev/null 2>&1; }
if [ "$NODE_CERT" = bound ]; then
  if until_true 180 voter_ready rkn1 "${IPS[0]}"; then
    case_line adopt_bound_token_file_accepted PASS "voters started with $((${#NODES[@]} + 1)) node-bound lines (<id>.<secret> node=<name>) + 1 unbound in bootstrap-token-file"
  else
    j=$(in_node rkn1 "journalctl -u rustkube.service --no-pager | grep -i -m2 'token' | cut -c1-300" 2>/dev/null | tr '\n' ' ' || true)
    case_line adopt_bound_token_file_accepted FAIL "rkn1 voter not ready in 180 s with node-bound lines: ${j:-no token line in the journal}"
    note "bound token lines refused: the node= suffixes were stripped on every voter (all tokens unbound) so the remaining cases still run"
    for m in "${NODES[@]}"; do in_node "$m" "sed -i 's/ node=.*//' /etc/rustkube/bootstrap-tokens; systemctl restart rustkube.service" || true; done
  fi
fi
for i in 0 1 2; do until_true 300 voter_ready "${NODES[$i]}" "${IPS[$i]}" || die "voter ${NODES[$i]} /readyz"; done
cp "$(root rkn1)/var/lib/rustkube/admin.kubeconfig" "$RK_KC"; chmod 0600 "$RK_KC"
# From here on every check records a CASE line itself: no errexit (setup steps still call die).
set +e
raft() { rk --server "https://$1:6443" get --raw /raft/status 2>/dev/null; }
roles() { for ip in "${IPS[@]}"; do raft "$ip" | python3 -I -c 'import json,sys
try: d = json.load(sys.stdin); print(d.get("role", "?"), d.get("term", "?"), d.get("leader_id", d.get("leader", "?")))
except ValueError: print("? ? ?")'; done; }
one_leader() { [ "$(roles | awk '$1=="leader"' | wc -l)" = 1 ] && [ "$(roles | awk '{print $2}' | sort -u | wc -l)" = 1 ]; }
until_true 120 one_leader || true
roles >"$O/raft-roles.txt"; for ip in "${IPS[@]}"; do raft "$ip"; echo; done >"$O/raft-status.json"
L=$(awk '$1=="leader"' "$O/raft-roles.txt" | wc -l); F=$(awk '$1=="follower"' "$O/raft-roles.txt" | wc -l)
[ "$L" = 1 ] && [ "$F" = 2 ] && [ "$(awk '{print $2}' "$O/raft-roles.txt" | sort -u | wc -l)" = 1 ] \
  && case_line ha_quorum_leader PASS "3 voters /readyz 200; one leader, 2 followers, one term ($(tr '\n' ';' <"$O/raft-roles.txt"))" \
  || case_line ha_quorum_leader FAIL "roles/terms: $(tr '\n' ';' <"$O/raft-roles.txt")"
rk get secrets -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' | sort >"$O/secrets.rk"
read -r srej sskip < <(head -1 "$O/import-secrets.txt")
if [ "$srej" = 0 ] && cmp -s "$O/secrets.k3s" "$O/secrets.rk"; then case_line ha_secrets_equal PASS "$(wc -l <"$O/secrets.k3s") Secrets on K3s = on RustKube after import; 0 rejected, $sskip skipped"
else case_line ha_secrets_equal FAIL "K3s $(wc -l <"$O/secrets.k3s") vs RK $(wc -l <"$O/secrets.rk"); rejected $srej skipped $sskip; diff: $(diff "$O/secrets.k3s" "$O/secrets.rk" | grep '^[<>]' | head -8 | tr '\n' ' ')"; fi
rk get crd -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort >"$O/crds.rk"
crej=$(python3 -I -c 'import json,sys
t = open(sys.argv[1]).read().strip()
try: d = json.loads(t.splitlines()[-1])
except (ValueError, IndexError): print("?"); sys.exit()
print(sum(1 for r in d.get("rejects", []) if "/customresourcedefinitions/" in r.get("key", "")))' "$O/import.json")
wcr=$(rk get widgets.rkha.example.com w1 -n rkha -o 'jsonpath={.spec.size}' 2>/dev/null)
if [ "$crej" = 0 ] && cmp -s "$O/crds.k3s" "$O/crds.rk" && [ "$wcr" = 3 ]; then case_line ha_crds_equal PASS "$(wc -l <"$O/crds.k3s") CRDs on K3s = on RustKube, 0 rejected; user CR widgets/w1 kept (spec.size=3)"
else case_line ha_crds_equal FAIL "K3s $(wc -l <"$O/crds.k3s") CRDs vs RK $(wc -l <"$O/crds.rk"); import rejected $crej CRDs; widgets/w1 spec.size='$wcr'; missing: $(comm -23 "$O/crds.k3s" "$O/crds.rk" | head -8 | tr '\n' ' ')"; fi
objsets_compare "$O/objsets-k3s" "$O/objsets-rk" "$W/k3s" kubectl --kubeconfig "$RK_KC" --request-timeout=20s >"$O/objsets-verdict.txt" 2>&1
read -r ov od < <(sed -n 1p "$O/objsets-verdict.txt"); case_line ha_kind_sets_equal "${ov:-FAIL}" "${od:-no verdict}"
read -r cv cd < <(sed -n 2p "$O/objsets-verdict.txt"); case_line ha_cr_bytes_equal "${cv:-FAIL}" "${cd:-no verdict}"

mint_node_cert() { # <node>: admin CSR (kube-apiserver-client-kubelet) + approve -> <agent data>/pki/kubelet-client-current.pem
  local m=$1 d; d=$(mktemp -d "$W/mint.XXXXXX")
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/key.pem" 2>/dev/null || return 1
  openssl req -new -key "$d/key.pem" -subj "/O=system:nodes/CN=system:node:$m" -out "$d/csr.pem" 2>/dev/null || return 1
  rk delete csr "rk-reh-mint-$m" --ignore-not-found >/dev/null 2>&1
  rk apply -f - >/dev/null <<EOF || return 1
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: rk-reh-mint-$m}
spec:
  request: $(base64 -w0 <"$d/csr.pem")
  signerName: kubernetes.io/kube-apiserver-client-kubelet
  usages: [digital signature, client auth]
EOF
  rk certificate approve "rk-reh-mint-$m" >/dev/null || return 1
  for _ in $(seq 1 60); do rk get csr "rk-reh-mint-$m" -o jsonpath='{.status.certificate}' 2>/dev/null | base64 -d >"$d/crt.pem" 2>/dev/null; [ -s "$d/crt.pem" ] && break; sleep 1; done
  [ -s "$d/crt.pem" ] || return 1
  local P; P="$(root "$m")/var/lib/rustkube-agent/pki"; install -d -m 0700 "$P"
  (umask 077; cat "$d/crt.pem" "$d/key.pem" >"$P/kubelet-client-current.pem"); chmod 0600 "$P/kubelet-client-current.pem"
  rm -rf "${d:?}"; }
csr_try() { # <token> <node> <csr name>: a bootstrap-token client posts a kubelet client CSR for system:node:<node>
  local tok=$1 n=$2 name=$3 d st cert; d=$(mktemp -d "$W/csr.XXXXXX")
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/k" 2>/dev/null
  openssl req -new -key "$d/k" -subj "/O=system:nodes/CN=system:node:$n" -out "$d/r" 2>/dev/null
  (umask 077; cat >"$d/kc" <<EOF
apiVersion: v1
kind: Config
clusters: [{name: rk, cluster: {server: "https://${IPS[0]}:6443", certificate-authority: "$W/pki/ca.crt"}}]
users: [{name: t, user: {token: "$tok"}}]
contexts: [{name: rk, context: {cluster: rk, user: t}}]
current-context: rk
EOF
)
  cat >"$d/csr.yaml" <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: $name}
spec:
  request: $(base64 -w0 <"$d/r")
  signerName: kubernetes.io/kube-apiserver-client-kubelet
  usages: [digital signature, client auth]
EOF
  if ! "$W/k3s" kubectl --kubeconfig "$d/kc" --request-timeout=20s create -f "$d/csr.yaml" >"$d/out" 2>&1; then
    echo "refused-at-create: $(tr '\n' ' ' <"$d/out" | cut -c1-300)"; rm -rf "${d:?}"; return 0; fi
  st=""; for _ in $(seq 1 60); do st=$(rk get csr "$name" -o jsonpath='{range .status.conditions[*]}{.type}:{.reason}:{.message} {end}' 2>/dev/null); [ -n "$st" ] && break; sleep 1; done
  cert=$(rk get csr "$name" -o jsonpath='{.status.certificate}' 2>/dev/null)
  echo "condition=[${st:-none after 60 s}] cert=$([ -n "$cert" ] && echo ISSUED || echo none)"; rm -rf "${d:?}"; }
denied_ok() { [[ "$1" == refused-at-create:* ]] || { [[ "$1" == *"condition=[Denied"* ]] && [[ "$1" == *"cert=none"* ]]; }; }
if [ "$NODE_CERT" = bound ]; then
  log "[4a] F-326 denials before any worker starts"
  r=$(csr_try "$BT" rkn2 rk-reh-unbound-rkn2); denied_ok "$r" && case_line adopt_unbound_existing_denied PASS "unbound token -> system:node:rkn2 (an imported Node): $r" \
    || case_line adopt_unbound_existing_denied FAIL "unbound token -> system:node:rkn2: $r"
  r=$(csr_try "${BTX:-$BT}" rkn2 rk-reh-wrongname-rkn2); denied_ok "$r" && case_line adopt_bound_wrong_name_denied PASS "token bound to rkx-a -> system:node:rkn2: $r" \
    || case_line adopt_bound_wrong_name_denied FAIL "token bound to rkx-a -> system:node:rkn2: $r"
  # r2 (1): a Node that has ONLY spec.podCIDRs (no scalar podCIDR) + an agent --pod-cidr that conflicts -> refuse.
  # Fake-runtime probe agent on the runner (never a venue node); the probe Node is tainted so nothing schedules there.
  rk create -f - >/dev/null 2>&1 <<'EOF'
apiVersion: v1
kind: Node
metadata: {name: rkx-p, labels: {rk-reh/probe: podcidrs-only}}
spec:
  podCIDRs: ["10.42.240.0/24"]
  taints: [{key: rk-reh/probe, value: "1", effect: NoSchedule}]
EOF
  shp="podCIDR='$(rk get node rkx-p -o jsonpath='{.spec.podCIDR}' 2>&1)' podCIDRs=$(rk get node rkx-p -o jsonpath='{.spec.podCIDRs}' 2>&1)"
  rm -rf /var/tmp/rk-px; prc=0
  timeout 90 "$B/rustkube" agent --server "https://${IPS[0]}:6443" --ca-cert "$W/pki/ca.crt" --bootstrap-token "${BTP:-$BT}" \
    --node-name rkx-p --pod-cidr 10.42.241.0/24 --fake-runtime --no-default-cni --data-dir /var/tmp/rk-px >"$O/probe-rkx-p.log" 2>&1 || prc=$?
  pmsg=$(grep -m1 -iE 'podCIDR|pod CIDR' "$O/probe-rkx-p.log" | cut -c1-300)
  pafter="podCIDR='$(rk get node rkx-p -o jsonpath='{.spec.podCIDR}' 2>&1)' podCIDRs=$(rk get node rkx-p -o jsonpath='{.spec.podCIDRs}' 2>&1) Ready=$(rk get node rkx-p -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>&1)"
  if [[ "$shp" != "podCIDR='' "* ]]; then case_line adopt_podcidrs_only_conflict_refused FAIL "could not create a podCIDRs-only Node (stored: $shp): shape not reproducible via the API"
  elif [ "$prc" != 0 ] && [ "$prc" != 124 ] && [ -n "$pmsg" ] && [ "$pafter" = "$shp Ready=" ]; then
    case_line adopt_podcidrs_only_conflict_refused PASS "Node rkx-p ($shp) + agent --pod-cidr 10.42.241.0/24: exit $prc, Node unchanged; $pmsg"
  else case_line adopt_podcidrs_only_conflict_refused FAIL "Node rkx-p ($shp) + agent --pod-cidr 10.42.241.0/24: exit $prc (124 = still running after 90 s), after: $pafter; log: $(tail -c 300 "$O/probe-rkx-p.log" | tr '\n' ' ')"; fi
  rk delete node rkx-p --wait=false >/dev/null 2>&1; rm -rf /var/tmp/rk-px
  # r2 (2): a bound name longer than 239 bytes -> the server refuses the config at startup with an actionable error;
  # a 239-byte name is the control (starts). Throwaway server on the runner (127.0.0.1:16443), never a venue voter.
  lname() { python3 -I -c 'import sys; n=int(sys.argv[1]); print(".".join(["a"*63, "b"*63, "c"*63, "d"*(n-192)]))' "$1"; }
  lt() { # <name length> -> "rc=<rc> <first error line>"
    local d=/var/tmp/rk-lt$1 rc=0; rm -rf "$d"; mkdir -m 0700 "$d"
    (umask 077; echo "$(gen_tok) node=$(lname "$1")" >"$d/tokens")
    printf '%s\n' "data-dir: $d/data" "bind-addr: 127.0.0.1:16443" "disable-agent: true" "bootstrap-token-file: $d/tokens" >"$d/config.yaml"
    timeout 25 "$B/rustkube" server --config "$d/config.yaml" >"$d/out" 2>&1 || rc=$?
    echo "rc=$rc $(grep -m1 -iE 'error|invalid|refus|long|239|253' "$d/out" | sed -E 's/([a-z])\1{19,}/<\1…>/g' | cut -c1-400)"; cp "$d/out" "$O/longname-$1.log"; rm -rf "${d:?}"; }
  l239=$(lt 239); l240=$(lt 240)
  if [[ "$l239" == rc=124* ]] && [[ "$l240" != rc=124* ]] && [[ "$l240" != "rc=0 "* ]] && grep -qiE 'node|name' <<<"$l240" && grep -qiE '239|long|length|bytes' <<<"$l240"; then
    case_line adopt_bound_name_too_long_refused PASS "240-byte node= name: $l240 | 239-byte control kept running ($l239)"
  else case_line adopt_bound_name_too_long_refused FAIL "240-byte: [$l240] 239-byte control: [$l239] (rc=124 = still running after 25 s)"; fi
fi
w1_agent_script() { # <voter ip>: rc16-era agent units (install-service --agent --unit-dir + copy, ExecStart drop-in)
  cat <<EOS
echo unused-f323 | install -m 0600 /dev/stdin /etc/rustkube/join-token; T=\$(mktemp -d)
rustkube install-service --agent --join https://$1:6443 --unit-dir \$T --no-start >/dev/null 2>&1 || true
test -s \$T/rustkube-agent.service && test -s \$T/rustkube-agent-rt.service
install -m 0644 \$T/rustkube-agent.service \$T/rustkube-agent-rt.service /etc/systemd/system/
install -d /etc/systemd/system/rustkube-agent.service.d
printf '%s\n' '[Service]' '# F-323 shake-out workaround' 'ExecStart=' 'ExecStart=/usr/local/bin/rustkube agent --data-dir /var/lib/rustkube-agent \$RUSTKUBE_AGENT_ARGS' \
  >/etc/systemd/system/rustkube-agent.service.d/rk-reh-f323.conf
systemctl daemon-reload; systemctl enable --quiet rustkube-agent-rt.service rustkube-agent.service
systemctl start rustkube-agent-rt.service rustkube-agent.service
EOS
}
log "[4b] workers: install-service --agent on every host (same host as its voter)"
for i in 0 1 2; do m=${NODES[$i]}; R=$(root "$m")
  python3 -I - "${IPS[$i]}" "$W/pki/ca.crt" "${NBT[$m]:-$BT}" >"$R/etc/rustkube/bootstrap.kubeconfig" <<'PY'
import base64, json, sys
ip, ca, tok = sys.argv[1], open(sys.argv[2], "rb").read(), sys.argv[3]
print("\n".join([
    "apiVersion: v1", "kind: Config", "clusters:", "- name: rk", "  cluster:",
    f"    server: {json.dumps('https://' + ip + ':6443')}",
    f"    certificate-authority-data: {base64.b64encode(ca).decode()}",
    "users:", "- name: bootstrap", "  user:", f"    token: {json.dumps(tok)}",
    "contexts:", "- name: rk", "  context: {cluster: rk, user: bootstrap}", "current-context: rk"]))
PY
  chmod 0600 "$R/etc/rustkube/bootstrap.kubeconfig"
  XCIDR=""; [ "$NODE_CERT" = bound ] && [ "$m" = rkn3 ] && XCIDR=" --pod-cidr 10.42.250.0/24"   # F-326: must refuse
  printf 'RUSTKUBE_AGENT_ARGS="--bootstrap-kubeconfig /etc/rustkube/bootstrap.kubeconfig --node-name %s --node-ip %s --kubelet-port 10250 --client-ca-file /etc/rustkube/pki/ca.crt --cni-bin-dir /opt/rk-cni/bin%s"\n' \
    "$m" "${IPS[$i]}" "$XCIDR" >"$R/etc/rustkube/rustkube.env"; chmod 0600 "$R/etc/rustkube/rustkube.env"
  if [ "$WORKAROUNDS" = 1 ]; then
    in_node "$m" "$(w1_agent_script "${IPS[$i]}")" >"$O/$m-install-agent.log" 2>&1 || { cat "$O/$m-install-agent.log"; die "agent units $m"; }
  else
    rm -f "$R/etc/rustkube/bootstrap.kubeconfig" "$R/etc/rustkube/rustkube.env"   # workaround-mode files: not used here
    # The real path (F-323/F-324 head): install-service --agent next to the voter; --no-start only to add --node-ip /
    # --cni-bin-dir to the agent's own env file and (F-326 shake-out) place an operator-minted node credential first.
    install -m 0600 "$W/bootstrap-tokens" "$R/etc/rustkube/agent-join-token"; sed -i '/^#/d' "$R/etc/rustkube/agent-join-token"
    in_node "$m" "rustkube install-service --agent --server https://${IPS[$i]}:6443 --ca-cert /etc/rustkube/pki/ca.crt --token-file /etc/rustkube/agent-join-token --node-name $m --no-start" \
      >"$O/$m-install-agent.log" 2>&1 || { cat "$O/$m-install-agent.log"; die "install-service --agent $m"; }
    install -d -m 0755 "$R/etc/rustkube/agent"
    printf 'RUSTKUBE_AGENT_ARGS="--node-ip %s --cni-bin-dir /opt/rk-cni/bin"\n' "${IPS[$i]}" >"$R/etc/rustkube/agent/agent.env"
    if [ "$NODE_CERT" = mint ]; then mint_node_cert "$m" || die "mint node credential $m"; fi
    in_node "$m" "systemctl start rustkube-agent-rt.service rustkube-agent.service" >>"$O/$m-install-agent.log" 2>&1 || { cat "$O/$m-install-agent.log"; die "start agent $m"; }
  fi
done
[ "$WORKAROUNDS" = 1 ] && note "SHAKE-OUT (not counting): agent units via install-service --agent --unit-dir <tmp> --no-start + copy (F-324) and an ExecStart drop-in (F-323)"
[ "$WORKAROUNDS" = 0 ] && [ "$NODE_CERT" = mint ] && note "SHAKE-OUT (not counting, coordinator 2026-12-14): F-326 workaround: each worker's system:node:<name> client credential was minted by an admin CSR (kube-apiserver-client-kubelet) + kubectl certificate approve and placed in /var/lib/rustkube-agent/pki before the first start; the counting run uses the F-326 product path"
if [ "$NODE_CERT" = bound ]; then
  log "[4c] F-326: rkn3 started with a mismatching --pod-cidr"
  sleep 90
  pj=$(in_node rkn3 "journalctl -u rustkube-agent.service --no-pager | grep -m1 -E 'already has (spec\.podCIDR|primary pod CIDR)' | cut -c1-400" 2>/dev/null)
  pst=$(in_node rkn3 'set +e; echo active=$(systemctl is-active rustkube-agent.service) restarts=$(systemctl show -p NRestarts --value rustkube-agent.service) pki=$(ls /var/lib/rustkube-agent/pki 2>/dev/null | tr "\n" ,)' 2>/dev/null)
  pc=$(rk get node rkn3 -o jsonpath='{.spec.podCIDR}' 2>/dev/null); pk=$(awk '$1=="rkn3"{print $2}' "$O/podcidr.k3s")
  rr=$(rk get node rkn3 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
  [ -n "$pj" ] && [ "$pc" = "$pk" ] && [ "$rr" != True ] \
    && case_line adopt_pod_cidr_mismatch_refused PASS "rkn3 --pod-cidr 10.42.250.0/24 vs stored $pk: refused ($pst; Ready=${rr:-unset}); stored podCIDR kept; journal: $pj" \
    || case_line adopt_pod_cidr_mismatch_refused FAIL "rkn3 --pod-cidr 10.42.250.0/24 vs stored $pk: journal=[${pj:-no refusal line}] node podCIDR=$pc Ready=${rr:-unset} $pst"
  in_node rkn3 "systemctl stop rustkube-agent.service; sed -i 's# --pod-cidr 10.42.250.0/24##' /etc/rustkube/rustkube.env; systemctl reset-failed rustkube-agent.service; systemctl start rustkube-agent.service" >>"$O/rkn3-install-agent.log" 2>&1 || true
  nr=""; for m in "${NODES[@]}"; do until_true 300 node_ready "$RK_KC" "$m" || nr+=" $m"; done
  rk get nodes -o json >"$O/nodes.rk.json" 2>/dev/null; rk get events -A -o json >"$O/events.rk.json" 2>/dev/null
  av=$(python3 -I - "$O/nodes.k3s.json" "$O/nodes.rk.json" "$O/events.rk.json" <<'PY'
import json, sys
def items(p):
    try: return json.load(open(p))["items"]
    except (OSError, ValueError, KeyError): return []
k = {n["metadata"]["name"]: n for n in items(sys.argv[1])}
r = {n["metadata"]["name"]: n for n in items(sys.argv[2])}
ev = [e for e in items(sys.argv[3]) if e.get("reason") == "NodeIdentityAdopted"]
adopted = {e.get("involvedObject", {}).get("name"): (e.get("message") or "")[:120] for e in ev}
def taints(n): return sorted((t.get("key"), t.get("value"), t.get("effect")) for t in n["spec"].get("taints") or [])
bad, good = [], []
for name in ("rkn1", "rkn2", "rkn3"):
    a, b = k.get(name), r.get(name)
    if not a or not b:
        bad.append(f"{name}:missing(k3s={bool(a)},rk={bool(b)})"); continue
    d = []
    if not any(c.get("type") == "Ready" and c.get("status") == "True" for c in b.get("status", {}).get("conditions", [])): d.append("notReady")
    if a["metadata"].get("uid") != b["metadata"].get("uid"): d.append("uid changed")
    for f in ("podCIDR", "podCIDRs", "providerID"):
        if a["spec"].get(f) != b["spec"].get(f): d.append(f"{f}:{a['spec'].get(f)}->{b['spec'].get(f)}")
    if taints(a) != taints(b): d.append(f"taints:{taints(a)}->{taints(b)}")
    la, lb = a["metadata"].get("labels") or {}, b["metadata"].get("labels") or {}
    chg = [x for x in la if lb.get(x) != la[x]]; add = sorted(x for x in lb if x not in la)
    if chg: d.append("labels changed/dropped:" + ",".join(f"{x}={la[x]}->{lb.get(x)}" for x in chg))
    if name not in adopted: d.append("no NodeIdentityAdopted event")
    if d: bad.append(f"{name}:" + ";".join(d))
    else: good.append(f"{name}:Ready,uid+podCIDR={b['spec'].get('podCIDR')}+providerID={b['spec'].get('providerID')}+{len(taints(b))} taints+{len(la)} labels kept(+{len(add)}{':' + ','.join(add) if add else ''}),event")
print(("PASS" if not bad else "FAIL") + " " + " ".join(bad + good))
PY
)
  case_line adopt_join_ready_fields_kept "${av%% *}" "agents joined with --node-name = the K3s name, node-bound token, no --pod-cidr; not Ready:${nr:- none}; ${av#* }"
  if [ -z "$nr" ] || [[ "$nr" != *rkn1* ]]; then
    r=$(csr_try "${NBT[rkn1]:-$BT}" rkn1 rk-reh-retry-rkn1)
    case_line adopt_retry_fresh_key_info INFO "after rkn1 adopted, its bound token + a FRESH key -> system:node:rkn1: $r (documented ~24h window)"
  fi
  if [[ "$nr" != *rkn2* ]]; then
    log "[4d] F-326 r2 (3): rkn2 agent uninstall --keep-data -> reinstall -> the same Node resumes"
    u0=$(rk get node rkn2 -o jsonpath='{.metadata.uid}' 2>/dev/null); c0=$(rk get csr --no-headers 2>/dev/null | wc -l)
    if in_node rkn2 "rustkube uninstall --help 2>&1 | grep -q -- '--role'"; then
      um="uninstall --role agent --keep-data"; in_node rkn2 "rustkube uninstall --role agent --keep-data -o json" >"$O/rkn2-agent-uninstall.json" 2>&1; urc=$?
    else
      um="EMULATED (no uninstall --role on this head): stop+disable+remove the agent units, data kept"
      in_node rkn2 "systemctl disable --now rustkube-agent.service rustkube-agent-rt.service; rm -rf /etc/systemd/system/rustkube-agent.service /etc/systemd/system/rustkube-agent-rt.service /etc/systemd/system/rustkube-agent.service.d; systemctl daemon-reload" >"$O/rkn2-agent-uninstall.json" 2>&1; urc=$?
    fi
    kept=$(in_node rkn2 'ls /var/lib/rustkube-agent/pki 2>/dev/null | tr "\n" ,' 2>/dev/null)
    in_node rkn2 "$(w1_agent_script "${IPS[1]}")" >"$O/rkn2-agent-reinstall.log" 2>&1; irc=$?
    if until_true 180 node_ready "$RK_KC" rkn2; then rr=Ready; else rr=notReady; fi
    u1=$(rk get node rkn2 -o jsonpath='{.metadata.uid}' 2>/dev/null); c1=$(rk get csr --no-headers 2>/dev/null | wc -l)
    lk=$(in_node rkn2 "journalctl -u rustkube-agent.service --no-pager --since -5min | grep -m1 -iE 'denied|lockout|24h|NodeIdentity' | cut -c1-250" 2>/dev/null || true)
    [ "$urc" = 0 ] && [ "$irc" = 0 ] && [ "$rr" = Ready ] && [ "$u0" = "$u1" ] \
      && case_line adopt_agent_reinstall_resumes PASS "rkn2 $um rc=0 (pki kept: $kept), reinstall rc=0: same Node uid Ready again, CSRs $c0 -> $c1, no lockout${lk:+ (journal: $lk)}" \
      || case_line adopt_agent_reinstall_resumes FAIL "rkn2 $um rc=$urc pki=[$kept] reinstall rc=$irc -> $rr uid $u0 -> $u1 CSRs $c0 -> $c1; journal: ${lk:-none}"
  fi
  [ -z "$nr" ] || die "workers not Ready on RustKube:$nr"
fi
for m in "${NODES[@]}"; do until_true 300 node_ready "$RK_KC" "$m" || die "worker $m not Ready on RustKube"; done
rk get nodes -o jsonpath='{range .items[*]}{.metadata.name} {.spec.podCIDR}{"\n"}{end}' | sort >"$O/podcidr.rk"
cmp -s "$O/podcidr.k3s" "$O/podcidr.rk" && case_line ha_podcidr_preserved PASS "$(tr '\n' ' ' <"$O/podcidr.rk")" \
  || case_line ha_podcidr_preserved FAIL "K3s: $(tr '\n' ' ' <"$O/podcidr.k3s") RK: $(tr '\n' ' ' <"$O/podcidr.rk")"
if until_true 400 all_running "$RK_KC"; then
  rk get pods -n rkha -o jsonpath='{range .items[*]}{.metadata.name} {.metadata.uid} {.spec.nodeName}{"\n"}{end}' | sort >"$O/pods.rk"
  bare_same=$(grep -E '^(bare|lp|hp|dns)-' "$O/pods.k3s" | while read -r n u nd; do grep -qx "$n $u $nd" "$O/pods.rk" && echo ok; done | wc -l)
  per=$(awk '{print $3}' "$O/pods.rk" | sort | uniq -c | tr '\n' ' ')
  [ "$bare_same" = 12 ] && case_line ha_pods_all_agents PASS "15/15 rkha pods Running; per node: $per; 12 controller-less pods kept uid+node" \
    || case_line ha_pods_all_agents FAIL "Running, but only $bare_same/12 controller-less pods kept uid+node; per node: $per"
else case_line ha_pods_all_agents FAIL "not all rkha pods Running: $(rk get pods -n rkha --no-headers -o wide 2>&1 | awk '{print $1":"$3":"$7}' | tr '\n' ' ')"; fi
pv_ok=0; while read -r m p; do i=${m#rkn}; rk logs -n rkha lp-$i 2>/dev/null | grep -qx "PROOF $p" && pv_ok=$((pv_ok + 1)); done <"$W/proofs"
[ "$pv_ok" = 3 ] && case_line ha_localpath_bytes PASS "3/3 local-path PVs: the writer pods read the pre-cutover bytes on their worker" \
  || case_line ha_localpath_bytes FAIL "$pv_ok/3 local-path PVs read back the pre-cutover bytes"
hp_ok=0; for i in 1 2 3; do [ "$(curl -s -m 5 "http://${IPS[$((i - 1))]}:$((31080 + i))/" 2>/dev/null)" = "hp-$i" ] && hp_ok=$((hp_ok + 1)); done
[ "$hp_ok" = 3 ] && case_line ha_hostport PASS "3/3 hostPorts answer on their worker IP" || case_line ha_hostport FAIL "$hp_ok/3 hostPorts answer"
dns_ok=0; for i in 1 2 3; do until_true 120 dns_ok_since "$RK_KC" dns-$i "$T_CUT" && dns_ok=$((dns_ok + 1)); done
[ "$dns_ok" = 3 ] && case_line ha_svc_dns PASS "3/3 DNS clients resolve + reach Service web after cutover" || case_line ha_svc_dns FAIL "$dns_ok/3 DNS clients OK after cutover"

# ------------------------------------------------------------------------------------------------- co-location
log "[5] voter + worker co-location on each host"
snap_node() { in_node "$1" 'set +e; v=$(systemctl show -p MainPID --value rustkube.service); a=$(systemctl show -p MainPID --value rustkube-agent.service); r=$(systemctl show -p MainPID --value rustkube-agent-rt.service)
  echo "PIDS $v $a $r"
  echo "CG $(systemctl show -p ControlGroup --value rustkube.service) $(systemctl show -p ControlGroup --value rustkube-agent.service) $(systemctl show -p ControlGroup --value rustkube-agent-rt.service)"
  echo "NFT $(nft -s list ruleset 2>/dev/null | grep -v "^#" | sha256sum | cut -c1-12) $(nft list tables 2>/dev/null | tr "\n" ",")"
  echo "CNI $(cat /var/lib/rustkube-agent/cni/net.d/* /etc/cni/net.d/* 2>/dev/null | sha256sum | cut -c1-12)"
  echo "RT $(ip route show proto 82 | LC_ALL=C sort | sha256sum | cut -c1-12) $(ip route show proto 82 | wc -l)"'; }
pods_sig() { rk get pods -n rkha -o jsonpath='{range .items[*]}{.metadata.name}:{.metadata.uid}:{.status.containerStatuses[0].restartCount}{"\n"}{end}' | sort | sha256sum | cut -c1-16; }
co_fail=""; co_ev=""
for i in 0 1 2; do m=${NODES[$i]}
  in_node "$m" 'ss -Hltnp 2>/dev/null' >"$O/$m-listen.txt" || true
  owners=$(python3 -I - "$O/$m-listen.txt" <<'PY'
import re, sys, collections
own = collections.defaultdict(set)
for l in open(sys.argv[1]):
    f = l.split()
    if len(f) < 4: continue
    port = f[3].rsplit(":", 1)[-1]
    for pid in re.findall(r"pid=(\d+)", l): own[port].add(pid)
print(" ".join(f"{p}={','.join(sorted(v))}" for p, v in sorted(own.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 0)))
PY
)
  s0=$(snap_node "$m"); read -r _ vp ap rp < <(grep '^PIDS' <<<"$s0")
  port_of() { tr ' ' '\n' <<<"$owners" | awk -F= -v p="$1" '$1==p {print $2}'; }
  [ "$(port_of 6443)" = "$vp" ] && [ "$(port_of 2380)" = "$vp" ] || co_fail+=" $m:6443/2380 not the voter's ($owners; voter $vp)"
  aports=$(tr ' ' '\n' <<<"$owners" | awk -F= -v a="$ap" '{n=split($2,x,","); for (k=1;k<=n;k++) if (x[k]==a) print $1}' | tr '\n' ,)
  [ -n "$aports" ] && [[ ",$aports" != *",6443,"* ]] && [[ ",$aports" != *",2380,"* ]] || co_fail+=" $m:agent $ap listens on [$aports]"
  dd=$(in_node "$m" 'set +e; echo voter=$(ls /var/lib/rustkube | tr "\n" ,) agent=$(ls /var/lib/rustkube-agent | tr "\n" ,)')
  grep -q 'voter=.*ha' <<<"$dd" || co_fail+=" $m:voter dir lacks ha/"
  grep -Eq 'voter=[^ ]*(kubelet|cni)' <<<"$dd" && co_fail+=" $m:voter dir has kubelet/cni"
  grep -q 'agent=.*kubelet' <<<"$dd" || co_fail+=" $m:agent dir lacks kubelet/"
  read -r _ cgv cga cgr < <(grep '^CG' <<<"$s0")
  [ "$cgv" != "$cga" ] && [ "$cgv" != "$cgr" ] && [ -n "$cgv" ] || co_fail+=" $m:shared cgroup"
  vprocs=$(in_node "$m" "set +e; cat /sys/fs/cgroup$cgv/cgroup.procs 2>/dev/null | while read -r p; do cat /proc/\$p/comm; done | sort -u | tr '\n' ,")
  [[ "$vprocs" =~ ^(rustkube[a-z-]*,)+$ ]] || co_fail+=" $m:voter cgroup holds [$vprocs]"
  p0=$(pods_sig)
  in_node "$m" "systemctl restart rustkube.service" || co_fail+=" $m:voter restart"
  until_true 180 voter_ready "$m" "${IPS[$i]}" || co_fail+=" $m:voter not ready after restart"
  s1=$(snap_node "$m"); read -r _ vp1 ap1 rp1 < <(grep '^PIDS' <<<"$s1")
  [ "$vp1" != "$vp" ] && [ "$ap1" = "$ap" ] && [ "$rp1" = "$rp" ] || co_fail+=" $m:voter restart touched the worker ($vp/$ap/$rp -> $vp1/$ap1/$rp1)"
  [ "$(grep '^NFT' <<<"$s0")" = "$(grep '^NFT' <<<"$s1")" ] || co_fail+=" $m:voter restart changed nft ($(grep '^NFT' <<<"$s0" | cut -c1-40) -> $(grep '^NFT' <<<"$s1" | cut -c1-40))"
  [ "$(grep '^CNI' <<<"$s0")" = "$(grep '^CNI' <<<"$s1")" ] || co_fail+=" $m:voter restart changed CNI config"
  [ "$(grep '^RT' <<<"$s0")" = "$(grep '^RT' <<<"$s1")" ] || co_fail+=" $m:voter restart changed the proto-82 routes ($(grep '^RT' <<<"$s0") -> $(grep '^RT' <<<"$s1"))"
  [ "$(grep '^RT' <<<"$s0" | awk '{print $3}')" -ge 2 ] || co_fail+=" $m:host-gw: fewer than 2 proto-82 routes ($(grep '^RT' <<<"$s0"))"
  in_node "$m" "systemctl restart rustkube-agent.service" || co_fail+=" $m:agent restart"
  until_true 120 node_ready "$RK_KC" "$m"; sleep 10
  s2=$(snap_node "$m"); read -r _ vp2 ap2 rp2 < <(grep '^PIDS' <<<"$s2")
  [ "$vp2" = "$vp1" ] && [ "$ap2" != "$ap1" ] && [ "$rp2" = "$rp1" ] || co_fail+=" $m:agent restart touched the voter/rt ($vp1/$ap1/$rp1 -> $vp2/$ap2/$rp2)"
  [ "$(grep '^RT' <<<"$s1")" = "$(grep '^RT' <<<"$s2")" ] || co_fail+=" $m:agent restart changed the proto-82 routes"
  until_true 60 voter_ready "$m" "${IPS[$i]}" || co_fail+=" $m:voter not ready after agent restart"
  until_true 120 all_running "$RK_KC"; p2=$(pods_sig)
  [ "$p0" = "$p2" ] || co_fail+=" $m:pods changed across the restarts"
  co_ev+=" ${m}[ports $owners; $(grep '^NFT' <<<"$s0" | cut -d' ' -f3-)]"
done
[ -z "$co_fail" ] && case_line ha_colocation PASS "voter owns 6443/2380, worker its kubelet port; separate data dirs + cgroups; host-gw proto-82 routes stable across alternating voter/worker restarts; voter restart leaves worker pids/nft/CNI/pods, worker restart leaves voter + rt + pods:$co_ev" \
  || case_line ha_colocation FAIL "$co_fail ::$co_ev"

# ------------------------------------------------------------------------------------------------- voter kill, agent restart
log "[5b] kill -9 the leader voter; restart one worker"
LIP=""; for ip in "${IPS[@]}"; do [ "$(raft "$ip" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("role",""))' 2>/dev/null)" = leader ] && LIP=$ip; done
p0=$(pods_sig)
if [ -n "$LIP" ]; then
  for i in 0 1 2; do [ "${IPS[$i]}" = "$LIP" ] && LI=$i; done; LM=${NODES[$LI]}; OTHER=${IPS[$(((LI + 1) % 3))]}
  in_node "$LM" 'kill -9 "$(systemctl show -p MainPID --value rustkube.service)"'
  T0=$(date +%s.%N); w_ok=0
  for _ in $(seq 1 60); do rk --server "https://$OTHER:6443" create configmap "kill-probe-$(date +%s%N)" -n rkha >/dev/null 2>&1 && { w_ok=1; break; }; sleep 1; done
  T1=$(date +%s.%N)
  until_true 180 voter_ready "$LM" "$LIP"; back=$?
  until_true 60 one_leader; roles >"$O/raft-roles-after-kill.txt"
  until_true 120 all_running "$RK_KC"; p1=$(pods_sig)
  [ "$w_ok" = 1 ] && [ "$back" = 0 ] && [ "$p0" = "$p1" ] && [ "$(awk '$1=="leader"' "$O/raft-roles-after-kill.txt" | wc -l)" = 1 ] \
    && case_line ha_voter_kill_restart PASS "leader $LM SIGKILLed: write via $OTHER ok after $(python3 -I -c "print(round($T1-$T0,1))") s, $LM back (Restart=always) + rejoined, pods unchanged" \
    || case_line ha_voter_kill_restart FAIL "write_ok=$w_ok back=$back pods_same=$([ "$p0" = "$p1" ] && echo y || echo n) roles $(tr '\n' ';' <"$O/raft-roles-after-kill.txt")"
else case_line ha_voter_kill_restart FAIL "no leader found"; fi
p0=$(pods_sig); in_node rkn2 "systemctl restart rustkube-agent.service"; sleep 5
until_true 120 node_ready "$RK_KC" rkn2; until_true 120 all_running "$RK_KC"; p1=$(pods_sig)
[ "$p0" = "$p1" ] && case_line ha_agent_restart PASS "rkn2 worker restarted: every pod kept uid and restartCount" \
  || case_line ha_agent_restart FAIL "pods changed across the rkn2 worker restart"

# ------------------------------------------------------------------------------------------------- F-326 D2
# D2 (coordinator 2026-12-14, F-326 r4): a list-only Node (spec.podCIDRs only, no scalar podCIDR) survives a rolling
# restart of every voter and a leader SIGKILL failover: its CIDR is never handed to a Node that joins afterwards, every
# allocation stays disjoint, and no other Node's podCIDR(s) change. The list-only shape cannot come out of K3s (its v1
# conversion always fills the scalar), so it is made through the RustKube API like rkx-p; joins are fake-runtime agents
# on the runner with the unbound token (never a venue node), each stopped once its Node has a CIDR.
if [ "$NODE_CERT" = bound ]; then
  log "[5d] F-326 D2: list-only Node across a voter restart + leader failover; later joins get disjoint CIDRs"
  rk_any() { local ip; for ip in "${IPS[@]}"; do rk --server "https://$ip:6443" "$@" 2>/dev/null && return 0; done; return 1; }
  cidrs() { rk_any get nodes -o jsonpath='{range .items[*]}{.metadata.name}={.spec.podCIDR}|{.spec.podCIDRs}{"\n"}{end}' | LC_ALL=C sort; }
  d2_join() { # <name>: fake-runtime agent until its Node has a CIDR (60 s) -> echoes the CIDR list or "none"
    local n=$1 c="" pid; rm -rf "/var/tmp/rk-$n"
    "$B/rustkube" agent --server "https://${IPS[0]}:6443" --ca-cert "$W/pki/ca.crt" --bootstrap-token "$BT" --node-name "$n" \
      --fake-runtime --no-default-cni --data-dir "/var/tmp/rk-$n" >"$O/d2-$n.log" 2>&1 & pid=$!
    for _ in $(seq 1 60); do c=$(rk_any get node "$n" -o jsonpath='{.spec.podCIDRs}' || true); [ -n "$c" ] && [ "$c" != "[]" ] && break; sleep 1; done
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rk_any taint node "$n" rk-reh/probe=1:NoSchedule --overwrite >/dev/null || true
    echo "${c:-none}"; }
  d2_check() { # <label> <before-file> <after-file> <new-node>: -> "" (ok) or a reason
    python3 -I - "$2" "$3" "$4" <<'PY'
import ipaddress, json, sys
def load(p):
    out = {}
    for l in open(p):
        l = l.strip()
        if "=" not in l: continue
        n, v = l.split("=", 1); scalar, lst = v.split("|", 1)
        try: lst = json.loads(lst) if lst else []
        except ValueError: lst = [x for x in lst.strip("[]").replace('"', "").split(",") if x]
        out[n] = (scalar, tuple(lst))
    return out
b, a, new = load(sys.argv[1]), load(sys.argv[2]), sys.argv[3]
why = [f"{n} changed {b[n]} -> {a.get(n)}" for n in b if a.get(n) != b[n]]
if new not in a or not a[new][1]: why.append(f"{new} got no CIDR")
nets = [(n, ipaddress.ip_network(c)) for n, (_, l) in a.items() for c in l]
for i, (n1, c1) in enumerate(nets):
    for n2, c2 in nets[i + 1:]:
        if n1 != n2 and c1.overlaps(c2): why.append(f"{n1} {c1} overlaps {n2} {c2}")
print("; ".join(why))
PY
  }
  rk_any create -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Node
metadata: {name: rkx-d2, labels: {rk-reh/probe: list-only}}
spec:
  podCIDRs: ["10.42.240.0/24"]
  taints: [{key: rk-reh/probe, value: "1", effect: NoSchedule}]
EOF
  shp="podCIDR='$(rk_any get node rkx-d2 -o jsonpath='{.spec.podCIDR}' || true)' podCIDRs=$(rk_any get node rkx-d2 -o jsonpath='{.spec.podCIDRs}' || true)"
  d2_fail=""; d2_ev="rkx-d2 $shp"
  if [[ "$shp" != "podCIDR='' "* ]]; then d2_fail="list-only shape not stored ($shp)"
  else
    cidrs >"$O/d2-cidrs-0.txt"
    for i in 0 1 2; do in_node "${NODES[$i]}" "systemctl restart rustkube.service" >/dev/null 2>&1; until_true 180 voter_ready "${NODES[$i]}" "${IPS[$i]}" || d2_fail+=" ${NODES[$i]} not ready after restart;"; done
    until_true 120 one_leader || d2_fail+=" no single leader after the rolling restart;"
    c1=$(d2_join rkx-d2-n1); cidrs >"$O/d2-cidrs-1.txt"; r=$(d2_check restart "$O/d2-cidrs-0.txt" "$O/d2-cidrs-1.txt" rkx-d2-n1)
    d2_ev+="; after rolling restart rkx-d2-n1=$c1"; [ -n "$r" ] && d2_fail+=" after restart: $r;"
    LIP2=""; for ip in "${IPS[@]}"; do [ "$(raft "$ip" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("role",""))' 2>/dev/null)" = leader ] && LIP2=$ip; done
    if [ -n "$LIP2" ]; then
      for i in 0 1 2; do [ "${IPS[$i]}" = "$LIP2" ] && LI2=$i; done
      in_node "${NODES[$LI2]}" 'kill -9 "$(systemctl show -p MainPID --value rustkube.service)"' >/dev/null 2>&1
      sleep 3; until_true 120 one_leader || true
      c2=$(d2_join rkx-d2-n2); until_true 180 voter_ready "${NODES[$LI2]}" "$LIP2" || d2_fail+=" killed leader ${NODES[$LI2]} not back;"
      cidrs >"$O/d2-cidrs-2.txt"; r=$(d2_check failover "$O/d2-cidrs-1.txt" "$O/d2-cidrs-2.txt" rkx-d2-n2)
      d2_ev+="; after leader ${NODES[$LI2]} SIGKILL rkx-d2-n2=$c2"; [ -n "$r" ] && d2_fail+=" after failover: $r;"
    else d2_fail+=" no leader to kill;"; fi
  fi
  [ -z "$d2_fail" ] && case_line adopt_d2_list_only_restart_failover PASS "$d2_ev; rkx-d2 + every other Node unchanged, all CIDRs disjoint (d2-cidrs-*.txt)" \
    || case_line adopt_d2_list_only_restart_failover FAIL "$d2_fail :: $d2_ev (d2-cidrs-*.txt, d2-*.log)"
  rk_any delete node rkx-d2 rkx-d2-n1 rkx-d2-n2 --wait=false >/dev/null || true; rm -rf /var/tmp/rk-rkx-d2-n1 /var/tmp/rk-rkx-d2-n2
  until_true 120 all_running "$RK_KC" || true
fi

# ------------------------------------------------------------------------------------------------- F-326 r6 (IPAM)
# F-326 r6 cases (coordinator 2026-12-14, audit2 on r4: D3-D7, IPAM). In-venue cases use throwaway API Nodes (tainted,
# deleted after each case) and fake-runtime joiners on the runner (d2_join, the unbound token); (b) and the literal part
# of (e) use a throwaway single server on the runner (127.0.0.1, its own data dir), never a venue voter. Node IPAM keeps
# no record of its own at r4 (node_ipam.rs: "rebuilt from the Nodes on every controller start, no persisted state"), so
# the durable lists read back are spec.podCIDR and spec.podCIDRs; every case says so in its evidence.
if [ "$NODE_CERT" = bound ]; then
  log "[5e] F-326 r6: relist order, rename/import then join, inconsistent local Node, field collisions, host-bit CIDR"
  R6REC="allocator record: none persisted at r4 (rebuilt from Node specs), durable lists read = spec.podCIDR + spec.podCIDRs"
  r6_free() { # <cidrs-file> <n> -> the n lowest /24 blocks of the venue pod CIDR 10.42.0.0/16 that no Node range touches
    python3 -I - "$1" "$2" <<'PY'
import ipaddress, json, sys
used = []
for line in open(sys.argv[1]):
    if "=" not in line:
        continue
    scalar, lst = line.strip().split("=", 1)[1].split("|", 1)
    try:
        lst = json.loads(lst) if lst else []
    except ValueError:
        lst = [x for x in lst.strip("[]").replace('"', "").split(",") if x]
    for c in ([scalar] if scalar else []) + list(lst):
        try:
            n = ipaddress.ip_network(c.strip(), strict=False)
        except ValueError:
            continue
        if n.version == 4:
            used.append(n)
out = []
for blk in ipaddress.ip_network("10.42.0.0/16").subnets(new_prefix=24):
    if not any(blk.overlaps(u) for u in used):
        out.append(str(blk))
    if len(out) == int(sys.argv[2]):
        break
print(" ".join(out))
PY
  }
  r6_check() { # <before> <after> <new-nodes,comma> -> "" (ok) or reasons: a pre-existing Node changed, a new Node has no
    # CIDR, or two Nodes' ranges overlap (scalar AND list entries, host bits ignored, same family only)
    python3 -I - "$1" "$2" "$3" <<'PY'
import ipaddress, json, sys
def parse(v):
    scalar, lst = v.split("|", 1)
    try:
        lst = json.loads(lst) if lst else []
    except ValueError:
        lst = [x for x in lst.strip("[]").replace('"', "").split(",") if x]
    nets = []
    for c in ([scalar] if scalar else []) + list(lst):
        try:
            nets.append(ipaddress.ip_network(c.strip(), strict=False))
        except ValueError:
            pass
    return (scalar, tuple(lst)), nets
def load(p):
    d = {}
    for line in open(p):
        line = line.strip()
        if "=" in line:
            n, v = line.split("=", 1)
            d[n] = parse(v)
    return d
b, a = load(sys.argv[1]), load(sys.argv[2])
new = [x for x in sys.argv[3].split(",") if x]
why = [f"{n} changed {b[n][0]} -> {a[n][0] if n in a else 'gone'}" for n in b if n not in new and (n not in a or a[n][0] != b[n][0])]
why += [f"{n} has no CIDR" for n in new if n in a and not a[n][1]]
items = sorted(a.items())
for i, (n1, v1) in enumerate(items):
    for n2, v2 in items[i + 1:]:
        for c1 in set(v1[1]):
            for c2 in set(v2[1]):
                if c1.version == c2.version and c1.overlaps(c2):
                    why.append(f"{n1} {c1} overlaps {n2} {c2}")
print("; ".join(sorted(set(why))))
PY
  }
  r6_mk() { # <name> <spec fields, flow YAML> -> "ok" or "refused: <api message>" (another voter only on transport errors)
    local f="$W/r6-node-$1.yaml" ip out=""
    printf 'apiVersion: v1\nkind: Node\nmetadata: {name: %s, labels: {rk-reh/probe: r6}}\nspec: {%s%staints: [{key: rk-reh/probe, value: "1", effect: NoSchedule}]}\n' \
      "$1" "$2" "${2:+, }" >"$f"
    for ip in "${IPS[@]}"; do out=$(rk --server "https://$ip:6443" create -f "$f" 2>&1) && { echo ok; return 0; }
      grep -qiE 'connection refused|timeout|timed out|EOF|unavailable|leader|connection reset' <<<"$out" || break; done
    echo "refused: $(tr '\n' ' ' <<<"$out" | cut -c1-300)"; }
  r6_spec() { echo "$1=$(rk_any get node "$1" -o jsonpath='{.spec.podCIDR}|{.spec.podCIDRs}' || true)"; }
  r6_ev() { # <node> <reason> -> the first Event message with that reason on that Node ("" when none)
    rk_any get events -A -o json | python3 -I -c 'import json, sys
n, r = sys.argv[1:3]
items = json.load(sys.stdin).get("items", [])
print(next((e.get("message", "") for e in items if (e.get("involvedObject") or {}).get("name") == n and e.get("reason") == r), "")[:300])' "$1" "$2" 2>/dev/null || true; }
  r6_leader_idx() { local ip i; for ip in "${IPS[@]}"; do
      if [ "$(raft "$ip" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("role",""))' 2>/dev/null)" = leader ]; then
        for i in 0 1 2; do [ "${IPS[$i]}" = "$ip" ] && echo "$i"; done; return 0; fi; done; return 1; }
  r6_ipamlog() { local m; for m in "${NODES[@]}"; do echo "== $m"; in_node "$m" "journalctl -u rustkube.service --no-pager --since '15 min ago' | grep -E 'node-ipam|PodCIDR|CIDRNotAvailable|$1' | tail -40" 2>/dev/null; done >"$O/$2"; }

  # (a) watch-expiry relist order: the empty new Node is listed BEFORE a holder that already names a CIDR. There is no
  # API to force the in-process informer's watch to expire, so the relist is made by a leader SIGKILL with both Nodes
  # created during the election (the holder first, the empty Node second but sorting first by name): the new leader's
  # first list delivers both at once. Then a rolling restart of every voter.
  r6_a() {
    local cn=adopt_r6_relist_empty_node_before_holder_disjoint h=rkx-r6a-1h e=rkx-r6a-0e nf li mk1="" mk2="" ec="" why="" r i
    cidrs >"$O/r6a-cidrs-0.txt"; nf=$(r6_free "$O/r6a-cidrs-0.txt" 1)
    [ -n "$nf" ] || { case_line "$cn" FAIL "setup: no free /24 in 10.42.0.0/16"; return; }
    li=$(r6_leader_idx) || { case_line "$cn" FAIL "setup: no leader"; return; }
    in_node "${NODES[$li]}" 'kill -9 "$(systemctl show -p MainPID --value rustkube.service)"' >/dev/null 2>&1
    for _ in $(seq 1 60); do mk1=$(r6_mk "$h" "podCIDR: \"$nf\", podCIDRs: [\"$nf\"]"); [ "$mk1" = ok ] && break; sleep 1; done
    for _ in $(seq 1 60); do mk2=$(r6_mk "$e" ""); [ "$mk2" = ok ] && break; sleep 1; done
    if [ "$mk1" != ok ] || [ "$mk2" != ok ]; then case_line "$cn" FAIL "setup: holder create: $mk1; empty Node create: $mk2"
      rk_any delete node "$h" "$e" --wait=false >/dev/null; return; fi
    for _ in $(seq 1 90); do ec=$(rk_any get node "$e" -o jsonpath='{.spec.podCIDRs}' || true); [ -n "$ec" ] && [ "$ec" != "[]" ] && break; sleep 1; done
    until_true 180 voter_ready "${NODES[$li]}" "${IPS[$li]}" || why+=" killed leader ${NODES[$li]} not back;"
    until_true 120 one_leader || why+=" no single leader after the failover;"
    cidrs >"$O/r6a-cidrs-1.txt"; r=$(r6_check "$O/r6a-cidrs-0.txt" "$O/r6a-cidrs-1.txt" "$h,$e"); [ -n "$r" ] && why+=" after the failover list: $r;"
    for i in 0 1 2; do in_node "${NODES[$i]}" "systemctl restart rustkube.service" >/dev/null 2>&1
      until_true 180 voter_ready "${NODES[$i]}" "${IPS[$i]}" || why+=" ${NODES[$i]} not ready after restart;"; done
    until_true 120 one_leader || why+=" no single leader after the rolling restart;"
    sleep 10; cidrs >"$O/r6a-cidrs-2.txt"; r=$(r6_check "$O/r6a-cidrs-1.txt" "$O/r6a-cidrs-2.txt" ""); [ -n "$r" ] && why+=" after the rolling restart: $r;"
    grep -F "$h=$nf|" "$O/r6a-cidrs-2.txt" | grep -qF "\"$nf\"" || why+=" holder $h no longer names $nf ($(grep -F "$h=" "$O/r6a-cidrs-2.txt"));"
    r6_ipamlog "$e|$h" r6a-ipam-log.txt
    local ev; ev="leader ${NODES[$li]} SIGKILLed; holder $h created first naming $nf, empty $e second (sorts first); $e got ${ec:-none}; $R6REC"
    [ -z "$why" ] && case_line "$cn" PASS "$ev; spec.podCIDR + spec.podCIDRs of every Node pairwise disjoint after the failover list and a rolling restart, holder unchanged (r6a-cidrs-*.txt)" \
      || case_line "$cn" FAIL "$why :: $ev (r6a-cidrs-*.txt, r6a-ipam-log.txt)"
    rk_any delete node "$h" "$e" --wait=false >/dev/null || true
  }

  # (b) rename / import with join OFF, then join ON: on a throwaway single server on the runner (fake runtime, its own
  # 127.0.0.1 API, no proxy). The embedded network check is the default CNI config the server writes for its own Node:
  # its subnet must be that Node's primary pod CIDR and disjoint from every other Node (fake runtime: no real pod traffic).
  r6_ts_start() { # <dir> <port> <server args...> -> 0 once /readyz answers
    local d=$1 p=$2; shift 2; mkdir -p "$d/net.d" "$d/cni-bin"
    "$B/rustkube" server --data-dir "$d/data" --bind-addr "127.0.0.1:$p" "$@" >>"$d/out" 2>&1 &
    echo $! >"$d/pid"; until_true 120 kc "$d/data/admin.kubeconfig" get --raw /readyz; }
  r6_ts_stop() { local pid; pid=$(cat "$1/pid" 2>/dev/null) || return 0; kill "$pid" 2>/dev/null
    for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -f "$1/pid"; }
  r6_tcidrs() { kc "$1/data/admin.kubeconfig" get nodes -o jsonpath='{range .items[*]}{.metadata.name}={.spec.podCIDR}|{.spec.podCIDRs}{"\n"}{end}' 2>/dev/null | LC_ALL=C sort; }
  r6_twait() { local c=""; for _ in $(seq 1 60); do c=$(kc "$1/data/admin.kubeconfig" get node "$2" -o jsonpath='{.spec.podCIDRs}' 2>/dev/null); [ -n "$c" ] && [ "$c" != "[]" ] && break; sleep 1; done; echo "${c:-none}"; }
  r6_b() {
    local cn=adopt_r6_rename_or_import_no_join_then_enable_disjoint d=/var/tmp/rk-r6b why="" r ca cb cn2 net prim
    local args=(--fake-runtime --no-proxy --no-local-csi --kubelet-port 10445 --cni-conf-dir "$d/net.d" --cni-bin-dir "$d/cni-bin" --pod-network-backend host-gw)
    rm -rf "${d:?}"; mkdir -m 0700 "$d"
    if ! r6_ts_start "$d" 16445 "${args[@]}" --node-name rkx-b-a; then
      case_line "$cn" FAIL "setup: throwaway server (join off, node rkx-b-a) not ready: $(tail -c 300 "$d/out" | tr '\n' ' ')"; r6_ts_stop "$d"; cp "$d/out" "$O/r6b-server.log"; return; fi
    ca=$(r6_twait "$d" rkx-b-a)
    printf 'apiVersion: v1\nkind: Node\nmetadata: {name: rkx-b-imp}\nspec: {podCIDRs: ["10.244.1.0/24"], taints: [{key: rk-reh/probe, value: "1", effect: NoSchedule}]}\n' \
      | kc "$d/data/admin.kubeconfig" create -f - >/dev/null 2>&1 || why+=" could not create the imported-shape Node rkx-b-imp;"
    sleep 5; r6_tcidrs "$d" >"$O/r6b-cidrs-0.txt"; r6_ts_stop "$d"
    if ! r6_ts_start "$d" 16445 "${args[@]}" --node-name rkx-b-b; then why+=" renamed start (join off) not ready;"
    else cb=$(r6_twait "$d" rkx-b-b); sleep 5; r6_tcidrs "$d" >"$O/r6b-cidrs-1.txt"
      r=$(r6_check "$O/r6b-cidrs-0.txt" "$O/r6b-cidrs-1.txt" rkx-b-b); [ -n "$r" ] && why+=" rename with join off: $r;"; fi
    r6_ts_stop "$d"
    if ! r6_ts_start "$d" 16445 "${args[@]}" --node-name rkx-b-b --enable-agent-join; then why+=" start with --enable-agent-join not ready;"
    else sleep 10
      printf 'apiVersion: v1\nkind: Node\nmetadata: {name: rkx-b-new}\nspec: {taints: [{key: rk-reh/probe, value: "1", effect: NoSchedule}]}\n' \
        | kc "$d/data/admin.kubeconfig" create -f - >/dev/null 2>&1 || why+=" could not create rkx-b-new;"
      cn2=$(r6_twait "$d" rkx-b-new); sleep 3; r6_tcidrs "$d" >"$O/r6b-cidrs-2.txt"
      r=$(r6_check "$O/r6b-cidrs-1.txt" "$O/r6b-cidrs-2.txt" rkx-b-new); [ -n "$r" ] && why+=" join enabled: $r;"
      prim=$(kc "$d/data/admin.kubeconfig" get node rkx-b-b -o jsonpath='{.spec.podCIDRs[0]}' 2>/dev/null)
      net=$(python3 -I - "$d/net.d" <<'PY'
import glob, json, os, sys
subs = []
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "subnet" and isinstance(v, str): subs.append(v)
            else: walk(v)
    elif isinstance(o, list):
        for v in o: walk(v)
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.conf*"))):
    try: walk(json.load(open(f)))
    except (OSError, ValueError): pass
print(",".join(sorted(set(subs))))
PY
)
      if [ -z "$net" ]; then why+=" venue: no default CNI config written in net.d by the fake-runtime server (embedded network not observable here);"
      elif [ "$net" != "$prim" ]; then why+=" embedded network: CNI subnet $net != rkx-b-b primary ${prim:-none};"; fi
    fi
    r6_ts_stop "$d"; cp "$d/out" "$O/r6b-server.log" 2>/dev/null
    local ev="join off: rkx-b-a=$ca, imported-shape rkx-b-imp=[10.244.1.0/24], renamed rkx-b-b=${cb:-none}; join on: rkx-b-new=${cn2:-none}, CNI subnet ${net:-none} vs rkx-b-b ${prim:-none}; $R6REC"
    [ -z "$why" ] && case_line "$cn" PASS "$ev; every step pairwise disjoint, no Node changed (r6b-cidrs-*.txt)" \
      || case_line "$cn" FAIL "$why :: $ev (r6b-cidrs-*.txt, r6b-server.log)"
    rm -rf "${d:?}"
  }

  # (c) an inconsistent LOCAL Node (spec.podCIDR != spec.podCIDRs[0]) adopted by its own kubelet (a fake-runtime agent on
  # the runner with the token bound to that name): the kubelet is refused with its log line, no Lease, the pinned pod is
  # never attached (no Running, no podIP, no container status); every voter /readyz 200 and rkn1..3 stay Ready.
  # D5 (r6 ruling): plus a PodCIDRInconsistent Event on that Node, and a fresh joiner still gets a disjoint block.
  r6_c() {
    local cn=adopt_r6_inconsistent_local_node_refused n=rkx-r6c f1 f2 mk sh0 sh1 rc=0 lj lease pod up="" why="" m i
    cidrs >"$O/r6c-cidrs-0.txt"; read -r f1 f2 < <(r6_free "$O/r6c-cidrs-0.txt" 2)
    mk=$(r6_mk "$n" "podCIDR: \"$f1\", podCIDRs: [\"$f2\"]")
    [ "$mk" = ok ] || { case_line "$cn" FAIL "setup: the API refused the inconsistent Node: $mk"; return; }
    sh0=$(r6_spec "$n")
    if [[ "$sh0" != "$n=$f1|"*"$f2"* ]]; then case_line "$cn" FAIL "setup: stored shape $sh0 is not inconsistent (asked podCIDR $f1, podCIDRs [$f2])"
      rk_any delete node "$n" --wait=false >/dev/null; return; fi
    rk_any apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: rkx-r6c-pod, namespace: default}
spec: {nodeName: $n, tolerations: [{operator: Exists}], containers: [{name: c, image: "$BUSY", command: ["sleep", "3600"]}]}
EOF
    rm -rf "/var/tmp/rk-$n"
    timeout 90 "$B/rustkube" agent --server "https://${IPS[0]}:6443" --ca-cert "$W/pki/ca.crt" --bootstrap-token "$BTC" --node-name "$n" \
      --fake-runtime --no-default-cni --data-dir "/var/tmp/rk-$n" >"$O/r6c-agent.log" 2>&1 || rc=$?
    lj=$(grep -m1 -iE 'inconsistent pod CIDR|spec\.podCIDRs\[0\]' "$O/r6c-agent.log" | cut -c1-300)
    lease=$(rk_any get lease -n kube-node-lease "$n" -o name || true)
    pod=$(rk_any get pod -n default rkx-r6c-pod -o jsonpath='{.status.phase}|{.status.podIP}|{.status.containerStatuses}' || true)
    for i in 0 1 2; do voter_ready "${NODES[$i]}" "${IPS[$i]}" || up+=" ${NODES[$i]} /readyz not 200;"; done
    for m in "${NODES[@]}"; do node_ready "$RK_KC" "$m" || up+=" $m not Ready;"; done
    sh1=$(r6_spec "$n"); cidrs >"$O/r6c-cidrs-1.txt"
    [ -n "$lj" ] || why+=" no refusal line in the agent log (rc=$rc);"
    [ "$rc" = 0 ] && why+=" agent exited 0;"
    [ -z "$lease" ] || why+=" Lease exists: $lease;"
    local pph="" pip="" pcs=""; IFS='|' read -r pph pip pcs <<<"$pod"
    [ "$pph" = Running ] && why+=" pinned pod Running;"
    [ -n "$pip" ] && why+=" pinned pod has podIP $pip;"
    [ -n "$pcs" ] && [ "$pcs" != "[]" ] && why+=" pinned pod has container statuses;"
    [ -n "$up" ] && why+="$up"
    [ "$sh1" = "$sh0" ] || why+=" Node changed $sh0 -> $sh1;"
    # D5 (coordinator 2026-12-14 on r6): a PodCIDRInconsistent Event on the Node, and other Nodes still allocated (a fresh
    # joiner gets a disjoint block, the existing Nodes keep theirs)
    local ev5 jc5 r5 j5=rkx-r6c-j
    ev5=$(r6_ev "$n" PodCIDRInconsistent); [ -n "$ev5" ] || why+=" no PodCIDRInconsistent Event on $n;"
    jc5=$(d2_join "$j5"); cidrs >"$O/r6c-cidrs-2.txt"
    r5=$(r6_check "$O/r6c-cidrs-0.txt" "$O/r6c-cidrs-2.txt" "$n,$j5"); r5=${r5//"$n has no CIDR"/}; r5=${r5#; }; r5=${r5%; }
    [ -n "$r5" ] && why+=" other Nodes: $r5;"
    case "$jc5" in none|"") why+=" fresh joiner $j5 got no CIDR;" ;; esac
    rk_any delete node "$j5" --wait=false >/dev/null; rm -rf "/var/tmp/rk-$j5"
    local ev="Node $sh0; agent rc=$rc (124 = still running after 90 s); refusal: ${lj:-none}; lease: ${lease:-none}; pod phase|ip|statuses: ${pod:-none}; Event: ${ev5:-none}; fresh joiner $j5=${jc5:-none}"
    [ -z "$why" ] && case_line "$cn" PASS "$ev; voters /readyz 200, rkn1..3 Ready, Node unchanged, PodCIDRInconsistent raised, other Nodes still allocated (r6c-agent.log, r6c-cidrs-*.txt)" \
      || case_line "$cn" FAIL "$why :: $ev (r6c-agent.log, r6c-cidrs-*.txt)"
    rk_any delete pod -n default rkx-r6c-pod --grace-period=0 --force >/dev/null 2>&1; rk_any delete node "$n" --wait=false >/dev/null; rm -rf "/var/tmp/rk-$n"
  }

  # (d) one throwaway Node per disagreeing field, each followed by a fresh joiner: an API refusal is reported with its
  # message; an accepted shape must keep every range it names out of the joiner's block (the joiner takes the lowest free
  # block, so the lowest unreserved range it names is what it would get), raise PodCIDRInconsistent when the scalar and
  # podCIDRs[0] disagree, and change no other Node. The IPv4 secondary behind an IPv6 primary uses the LOWEST free block
  # (not 10.42.239.0/24) so that a missing reservation is visible.
  r6_d_one() { # <tag> <expect-inconsistent 1|0> <spec fields> -> "PASS|FAIL <detail>"
    local n=rkx-r6d-$1 j=rkx-r6d-$1-j mk sh jc r ev=""
    cidrs >"$O/r6d-$1-cidrs-0.txt"
    mk=$(r6_mk "$n" "$3")
    if [ "$mk" != ok ]; then echo "PASS $1: API $mk"; return; fi
    sleep 10; sh=$(r6_spec "$n")
    [ "$2" = 1 ] && ev=$(r6_ev "$n" PodCIDRInconsistent)
    jc=$(d2_join "$j"); cidrs >"$O/r6d-$1-cidrs-1.txt"
    r=$(r6_check "$O/r6d-$1-cidrs-0.txt" "$O/r6d-$1-cidrs-1.txt" "$n,$j")
    r=${r//"$n has no CIDR"/}; r=${r#; }; r=${r%; }
    [ "$2" = 1 ] && [ -z "$ev" ] && r+="${r:+; }no PodCIDRInconsistent Event on $n"
    rk_any delete node "$n" "$j" --wait=false >/dev/null; rm -rf "/var/tmp/rk-$j"
    if [ -z "$r" ]; then echo "PASS $1: accepted, stored $sh; joiner $j=$jc${ev:+; Event: $ev}"; else echo "FAIL $1: stored $sh; joiner $j=$jc; $r${ev:+; Event: $ev}"; fi; }
  r6_d() {
    local cn=adopt_r6_collision_each_field f1 f2 v=PASS w="" p
    local -a parts=()
    cidrs >"$O/r6d-cidrs-0.txt"; read -r f1 f2 < <(r6_free "$O/r6d-cidrs-0.txt" 2)
    parts+=("$(r6_d_one scalar 1 "podCIDR: \"$f1\", podCIDRs: [\"$f2\"]")")
    parts+=("$(r6_d_one order 1 "podCIDR: \"$f1\", podCIDRs: [\"fd00:10:245::/64\", \"$f1\"]")")
    parts+=("$(r6_d_one family 0 "podCIDRs: [\"$f1\", \"$f2\"]")")
    parts+=("$(r6_d_one v6primary 0 "podCIDRs: [\"fd00:10:244::/64\", \"$f1\"]")")
    for p in "${parts[@]}"; do [ "${p%% *}" = PASS ] || v=FAIL; w+="${p#* } || "; done
    case_line "$cn" "$v" "${w% || } (scalar = podCIDR vs podCIDRs[0]; order = [v6, v4] with a v4 scalar; family = two IPv4 entries; v6primary = IPv4 secondary behind an IPv6 primary; r6d-*-cidrs-*.txt)"
  }

  # (e) a host-bit CIDR (x.y.z.7/24) names its whole /24: that block must never be allocated. Venue: the lowest free
  # block with .7, then a fresh joiner. Literal 10.244.0.7/24 on a throwaway control-plane-only server (join on, default
  # pod CIDR 10.244.0.0/16, no own Node so 10.244.0.0/24 would be the next block), then an empty Node.
  r6_e() {
    local cn=adopt_r6_host_bit_cidr_blocks_network n=rkx-r6e j=rkx-r6e-j f1 hb mk sh jc r why="" d=/var/tmp/rk-r6e tmk="" tc="" tsh=""
    cidrs >"$O/r6e-cidrs-0.txt"; read -r f1 < <(r6_free "$O/r6e-cidrs-0.txt" 1); hb=${f1%.0/24}.7/24
    mk=$(r6_mk "$n" "podCIDR: \"$hb\"")
    if [ "$mk" = ok ]; then sleep 5; sh=$(r6_spec "$n")
      jc=$(d2_join "$j"); cidrs >"$O/r6e-cidrs-1.txt"; r=$(r6_check "$O/r6e-cidrs-0.txt" "$O/r6e-cidrs-1.txt" "$j"); [ -n "$r" ] && why+=" venue: $r;"
    else sh="(not stored)"; jc="(not joined)"; fi
    rk_any delete node "$n" "$j" --wait=false >/dev/null; rm -rf "/var/tmp/rk-$j"
    rm -rf "${d:?}"; mkdir -m 0700 "$d"
    if r6_ts_start "$d" 16446 --disable-agent --enable-agent-join; then
      tmk=$(printf 'apiVersion: v1\nkind: Node\nmetadata: {name: rkx-e-h}\nspec: {podCIDR: "10.244.0.7/24", taints: [{key: rk-reh/probe, value: "1", effect: NoSchedule}]}\n' \
        | kc "$d/data/admin.kubeconfig" create -f - 2>&1 | tr '\n' ' ' | cut -c1-200)
      tsh=$(kc "$d/data/admin.kubeconfig" get node rkx-e-h -o jsonpath='{.spec.podCIDR}|{.spec.podCIDRs}' 2>/dev/null)
      printf 'apiVersion: v1\nkind: Node\nmetadata: {name: rkx-e-n}\nspec: {taints: [{key: rk-reh/probe, value: "1", effect: NoSchedule}]}\n' \
        | kc "$d/data/admin.kubeconfig" create -f - >/dev/null 2>&1
      tc=$(r6_twait "$d" rkx-e-n); r6_tcidrs "$d" >"$O/r6e-throwaway-cidrs.txt"
      [ -n "$tsh" ] && [[ "$tc" == *'"10.244.0.0/24"'* ]] && why+=" literal: rkx-e-n got 10.244.0.0/24 next to rkx-e-h 10.244.0.7/24;"
    else why+=" literal: throwaway server not ready ($(tail -c 200 "$d/out" | tr '\n' ' '));"; fi
    r6_ts_stop "$d"; cp "$d/out" "$O/r6e-server.log" 2>/dev/null; rm -rf "${d:?}"
    [ "$mk" != ok ] && [ -z "$tsh" ] && why+=" venue: host-bit CIDR stored nowhere (venue API: $mk; throwaway: $tmk): import path not reachable post-cutover (K3s validates the same field), so the blocking rule is unobservable;"
    local ev="venue $hb: $mk, stored $sh, joiner $j=$jc; literal 10.244.0.7/24: ${tsh:-refused ($tmk)}, rkx-e-n=${tc:-none}; $R6REC"
    [ -z "$why" ] && case_line "$cn" PASS "$ev; the host-bit range's /24 was never handed out (r6e-*.txt)" \
      || case_line "$cn" FAIL "$why :: $ev (r6e-*.txt, r6e-server.log)"
  }

  r6_a; r6_b; r6_c; r6_d; r6_e
  until_true 120 all_running "$RK_KC" || true
fi

# ------------------------------------------------------------------------------------------------- F-326 r7
# F-326 r7 held cases (coordinator 2026-12-14, audit2 on r6, plus the correction to (a)):
# (a) adopt_r7_withheld_local_node_scheduling_status: a throwaway server whose OWN Node is inconsistent (podCIDR !=
#     podCIDRs[0]) withholds its kubelet. A Pod eligible only there stays Pending; a Pod eligible there OR on a healthy
#     (fake, heartbeating) worker binds to the worker. The withheld Node reads Ready=Unknown reason KubeletWithheld with
#     node.kubernetes.io/unreachable NoSchedule + NoExecute taints, and spec.unschedulable is untouched.
#     adopt_r7_withheld_evicted_pod_stays_terminating: a Pod already bound there (unreachable/not-ready NoExecute
#     tolerated for 5 s) is evicted and stays Terminating, not force-deleted, for 60 s (INFO NOT_COVERED when no eviction
#     happens within 120 s).
# (b) adopt_r7_failed_local_cni_cleanup_ready_withheld: the withheld claim on a HEALTHY boot whose owned default CNI
#     config cannot be removed (chattr +i), the cleanup failure ALONE: the server keeps running, /readyz answers 200 and
#     the local Node reads Ready=Unknown/KubeletWithheld (ruling: a failed local cleanup must not take the API down).
#     INFO leg ..._degraded_info: the same state on a corrupt-RBAC DEGRADED boot (rk_offline_put); /readyz 503 there is by
#     design and out of F-326 scope.
# (c) adopt_r7_foreign_slash25_no_peer_route: an imported Node rkx-r7c with podCIDRs [IPv6 primary, the low /25 of
#     rkn2's /24] and InternalIP 10.77.0.99: on rkn1 and rkn3 no proto-82 route covering rkn2's /24 may point anywhere
#     but 10.77.0.12 (positive control: the rkn2 route via 10.77.0.12 is present before and after).
if [ "$NODE_CERT" = bound ]; then
  log "[5f] F-326 r7: withheld local Node scheduling/status/eviction, degraded boot + failed CNI cleanup, foreign /25 route"
  r7_tkc() { kc "$1/data/admin.kubeconfig" "${@:2}"; }
  r7_hb() { # <dir> <node> <t0>: heartbeat a fake Ready worker (status + Lease) every 5 s until <dir>/hb.stop exists
    local now
    while [ ! -e "$1/hb.stop" ]; do now=$(date -u +%FT%TZ)
      r7_tkc "$1" patch node "$2" --subresource=status --type=merge -p "{\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\",\"reason\":\"KubeletReady\",\"message\":\"r7 fake worker\",\"lastHeartbeatTime\":\"$now\",\"lastTransitionTime\":\"$3\"}],\"capacity\":{\"cpu\":\"4\",\"memory\":\"8Gi\",\"pods\":\"110\"},\"allocatable\":{\"cpu\":\"4\",\"memory\":\"8Gi\",\"pods\":\"110\"}}}" >/dev/null 2>&1 || true
      r7_tkc "$1" -n kube-node-lease patch lease "$2" --type=merge -p "{\"spec\":{\"renewTime\":\"$(date -u +%FT%T.000000Z)\"}}" >/dev/null 2>&1 || true
      sleep 5; done; }
  r7_ready() { r7_tkc "$1" get node "$2" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}/{.status.conditions[?(@.type=="Ready")].reason}' 2>/dev/null; }
  r7_taints() { r7_tkc "$1" get node "$2" -o jsonpath='{range .spec.taints[*]}{.key}:{.effect}{" "}{end}' 2>/dev/null; }
  r7_mknode() { # <dir> <name> <podCIDR> <podCIDRs0>: an inconsistent Node via the throwaway API (no taints) -> "ok" or the error
    printf 'apiVersion: v1\nkind: Node\nmetadata: {name: %s, labels: {kubernetes.io/hostname: %s, rk-reh/probe: r7}}\nspec: {podCIDR: "%s", podCIDRs: ["%s"]}\n' \
      "$2" "$2" "$3" "$4" | r7_tkc "$1" create -f - 2>&1 | grep -q created && echo ok || echo "refused"; }

  r7_a() {
    local cn=adopt_r7_withheld_local_node_scheduling_status cn2=adopt_r7_withheld_evicted_pod_stays_terminating
    local d=/var/tmp/rk-r7a cp=rkx-r7a-cp w=rkx-r7a-w why="" sh0 rd tn us pc pe hbp t0 dts="" gone="" ev2 tw=""
    local args=(--fake-runtime --no-proxy --no-local-csi --kubelet-port 10447 --cni-conf-dir "$d/net.d" --cni-bin-dir "$d/cni-bin" --pod-network-backend host-gw)
    rm -rf "${d:?}"; mkdir -m 0700 "$d"
    if ! r6_ts_start "$d" 16447 --disable-agent; then
      case_line "$cn" FAIL "setup: boot 1 (--disable-agent) not ready: $(tail -c 300 "$d/out" | tr '\n' ' ')"; r6_ts_stop "$d"; cp "$d/out" "$O/r7a-server.log"; rm -rf "${d:?}"; return; fi
    [ "$(r7_mknode "$d" "$cp" 10.244.200.0/24 10.244.201.0/24)" = ok ] || why+=" setup: the API refused the inconsistent Node $cp;"
    r7_tkc "$d" apply -f - >/dev/null 2>&1 <<EOF || why+=" setup: could not create the bound pod;"
apiVersion: v1
kind: Pod
metadata: {name: r7a-bound, namespace: default}
spec:
  nodeName: $cp
  terminationGracePeriodSeconds: 5
  tolerations:
  - {key: node.kubernetes.io/unreachable, operator: Exists, effect: NoExecute, tolerationSeconds: 5}
  - {key: node.kubernetes.io/not-ready, operator: Exists, effect: NoExecute, tolerationSeconds: 5}
  containers: [{name: c, image: "$BUSY", command: ["sleep", "3600"]}]
EOF
    sh0=$(r7_tkc "$d" get node "$cp" -o jsonpath='{.spec.podCIDR}|{.spec.podCIDRs}' 2>/dev/null)
    r6_ts_stop "$d"
    if [ -n "$why" ] || ! r6_ts_start "$d" 16447 "${args[@]}" --node-name "$cp"; then
      case_line "$cn" FAIL "${why:- setup: boot 2 (agent on, --node-name $cp) not ready: $(tail -c 300 "$d/out" | tr '\n' ' ')} (stored $sh0)"
      r6_ts_stop "$d"; cp "$d/out" "$O/r7a-server.log"; rm -rf "${d:?}"; return; fi
    # the fake healthy worker
    t0=$(date -u +%FT%TZ)
    printf 'apiVersion: v1\nkind: Node\nmetadata: {name: %s, labels: {kubernetes.io/hostname: %s, rk-reh/probe: r7}}\nspec: {podCIDR: "10.244.202.0/24", podCIDRs: ["10.244.202.0/24"]}\n---\napiVersion: coordination.k8s.io/v1\nkind: Lease\nmetadata: {name: %s, namespace: kube-node-lease}\nspec: {holderIdentity: %s, leaseDurationSeconds: 40, renewTime: "%s"}\n' \
      "$w" "$w" "$w" "$w" "$(date -u +%FT%T.000000Z)" | r7_tkc "$d" apply -f - >/dev/null 2>&1 || why+=" setup: could not create the fake worker $w;"
    rm -f "$d/hb.stop"; r7_hb "$d" "$w" "$t0" & hbp=$!
    # wait for the withheld Node to be fenced before any new Pod is created (120 s)
    for _ in $(seq 1 120); do rd=$(r7_ready "$d" "$cp"); tn=$(r7_taints "$d" "$cp"); tw=$(r7_ready "$d" "$w")
      [[ "$rd" == Unknown/* ]] && [[ "$tn" == *node.kubernetes.io/unreachable:NoSchedule* ]] && [[ "$tw" == True/* ]] && break; sleep 1; done
    r7_tkc "$d" apply -f - >/dev/null 2>&1 <<EOF || why+=" setup: could not create the cp-only / either pods;"
apiVersion: v1
kind: Pod
metadata: {name: r7a-cp-only, namespace: default}
spec:
  nodeSelector: {kubernetes.io/hostname: $cp}
  containers: [{name: c, image: "$BUSY", command: ["sleep", "3600"]}]
---
apiVersion: v1
kind: Pod
metadata: {name: r7a-either, namespace: default}
spec:
  affinity: {nodeAffinity: {requiredDuringSchedulingIgnoredDuringExecution: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [$cp, $w]}]}]}}}
  containers: [{name: c, image: "$BUSY", command: ["sleep", "3600"]}]
EOF
    for _ in $(seq 1 45); do pe=$(r7_tkc "$d" get pod -n default r7a-either -o jsonpath='{.spec.nodeName}' 2>/dev/null); [ -n "$pe" ] && break; sleep 1; done
    sleep 15
    pc=$(r7_tkc "$d" get pod -n default r7a-cp-only -o jsonpath='{.spec.nodeName}|{.status.phase}' 2>/dev/null)
    pe=$(r7_tkc "$d" get pod -n default r7a-either -o jsonpath='{.spec.nodeName}' 2>/dev/null)
    rd=$(r7_ready "$d" "$cp"); tn=$(r7_taints "$d" "$cp"); tw=$(r7_ready "$d" "$w")
    us=$(r7_tkc "$d" get node "$cp" -o jsonpath='{.spec.unschedulable}' 2>/dev/null)
    [ "$pc" = "|Pending" ] || why+=" cp-only pod not Pending-unbound (nodeName|phase = $pc);"
    [ "$pe" = "$w" ] || why+=" either pod bound to '${pe:-nothing}', want $w;"
    [ "$rd" = Unknown/KubeletWithheld ] || why+=" $cp Ready/reason = ${rd:-none}, want Unknown/KubeletWithheld;"
    [[ "$tn" == *node.kubernetes.io/unreachable:NoSchedule* ]] || why+=" no unreachable:NoSchedule taint (taints: ${tn:-none});"
    [[ "$tn" == *node.kubernetes.io/unreachable:NoExecute* ]] || why+=" no unreachable:NoExecute taint (taints: ${tn:-none});"
    [ -z "$us" ] || why+=" spec.unschedulable=$us;"
    [[ "$tw" == True/* ]] || why+=" venue: fake worker $w not Ready ($tw);"
    local ev="stored $sh0; $cp Ready=$rd taints=[${tn% }] unschedulable=${us:-unset}; worker $w Ready=$tw; cp-only nodeName|phase=$pc; either -> ${pe:-unbound}"
    [ -z "$why" ] && case_line "$cn" PASS "$ev (r7a-server.log)" || case_line "$cn" FAIL "$why :: $ev (r7a-server.log)"
    # the already-bound pod: evicted (deletionTimestamp) then still present for 60 s
    for _ in $(seq 1 120); do dts=$(r7_tkc "$d" get pod -n default r7a-bound -o jsonpath='{.metadata.deletionTimestamp}' 2>/dev/null); [ -n "$dts" ] && break; sleep 1; done
    if [ -z "$dts" ]; then
      case_line "${cn2}_info" INFO "NOT_COVERED: r7a-bound not evicted within 120 s (taints: ${tn% }; phase $(r7_tkc "$d" get pod -n default r7a-bound -o jsonpath='{.status.phase}' 2>/dev/null))"
    else
      for _ in $(seq 1 60); do r7_tkc "$d" get pod -n default r7a-bound >/dev/null 2>&1 || { gone="gone after $(date -u +%T)"; break; }; sleep 1; done
      ev2="deletionTimestamp $dts; $(r7_tkc "$d" get pod -n default r7a-bound -o jsonpath='phase {.status.phase} grace {.metadata.deletionGracePeriodSeconds}' 2>/dev/null)"
      [ -z "$gone" ] && case_line "$cn2" PASS "evicted and still Terminating 60 s later: $ev2" || case_line "$cn2" FAIL "force-deleted while withheld: $gone; $ev2"
    fi
    touch "$d/hb.stop"; wait "$hbp" 2>/dev/null
    r6_ts_stop "$d"; cp "$d/out" "$O/r7a-server.log" 2>/dev/null; rm -rf "${d:?}"
  }

  r7_b() {
    local cn=adopt_r7_failed_local_cni_cleanup_ready_withheld d=/var/tmp/rk-r7b n=rkx-r7b why="" put f fl="" rz lz alive fp rd tn
    local badkey=/registry/clusterroles/rkr7-corrupt-rbac badhex deg="" rz2=""
    badhex=ffffffff00$(printf 'corrupt-protobuf' | od -An -tx1 | tr -d ' \n')
    rm -rf "${d:?}"; mkdir -m 0700 "$d"
    if ! r6_ts_start "$d" 16448 --disable-agent; then
      case_line "$cn" FAIL "setup: boot 1 not ready: $(tail -c 300 "$d/out" | tr '\n' ' ')"; r6_ts_stop "$d"; cp "$d/out" "$O/r7b-server.log"; rm -rf "${d:?}"; return; fi
    [ "$(r7_mknode "$d" "$n" 10.244.210.0/24 10.244.211.0/24)" = ok ] || why+=" setup: the API refused the inconsistent Node $n;"
    r6_ts_stop "$d"
    # the owned default CNI config the withheld claim must remove, made immutable so the removal fails (cleanup failure ALONE)
    f="$d/data/cni/net.d/10-rustkube.conflist"; mkdir -p "${f%/*}"
    printf '{"cniVersion": "1.0.0", "name": "rustkube", "rustkubeManagedBy": "rustkube-server-single/default-cni", "plugins": [{"type": "ptp", "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.244.210.0/24"}]]}}]}\n' >"$f"
    chattr +i "$f" 2>/dev/null || why+=" venue: chattr +i failed on $f;"
    r7_bstart() { : >>"$d/out"; "$B/rustkube" server --data-dir "$d/data" --bind-addr 127.0.0.1:16448 --fake-runtime --no-proxy --no-local-csi \
      --kubelet-port 10448 --pod-network-backend host-gw --node-name "$n" >>"$d/out" 2>&1 & echo $! >"$d/pid"; }
    r7_bstart
    for _ in $(seq 1 90); do rz=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 https://127.0.0.1:16448/readyz || true); [ "$rz" = 200 ] && break
      kill -0 "$(cat "$d/pid")" 2>/dev/null || break; sleep 1; done
    sleep 30
    kill -0 "$(cat "$d/pid")" 2>/dev/null && alive=yes || alive=no
    rz=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1:16448/readyz || true)
    lz=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1:16448/livez || true)
    fl=$(grep -E 'local_pod_cidr_inconsistent|pod_cidr_claim_failed|default_cni|10-rustkube.conflist' "$d/out" | tail -2 | tr '\n' ' ' | cut -c1-400)
    [ -f "$f" ] && fp=present || fp=absent
    rd=$(r7_ready "$d" "$n"); tn=$(r7_taints "$d" "$n")
    [ "$alive" = yes ] || why+=" server exited ($(tail -c 300 "$d/out" | tr '\n' ' '));"
    [ "$rz" = 200 ] || why+=" /readyz $rz, want 200;"
    [ "$fp" = present ] || why+=" venue: the immutable conflist is gone (cleanup did not fail);"
    [ "$rd" = Unknown/KubeletWithheld ] || why+=" $n Ready/reason = ${rd:-none}, want Unknown/KubeletWithheld;"
    local ev="alive=$alive; /readyz $rz /livez $lz; conflist $fp (immutable); $n Ready=$rd taints=[${tn% }]; log: ${fl:-none}"
    [ -z "$why" ] && case_line "$cn" PASS "$ev (r7b-server.log)" || case_line "$cn" FAIL "$why :: $ev (r7b-server.log)"
    # [F-326-D11] degraded boot (corrupt persisted RBAC entry, planted offline) then REPAIRED: the kubelet stays withheld and
    # /readyz goes 503 -> 200. Counted (adopt_r7_degraded_rbac_repaired_ready_withheld) only when the repair is LIVE (the
    # corrupt key deleted through the API of the running degraded server); an offline repair (stop, store delete-key,
    # start) is reported as ..._offline_info INFO.
    r6_ts_stop "$d"
    local cn3=adopt_r7_degraded_rbac_repaired_ready_withheld lv="" lvo="" rz3="" rd3="" t3="" mode=""
    if [ -x "$B/rk_offline_put" ]; then
      put=$("$B/rk_offline_put" "$d/data" "$badkey" "$badhex" 2>&1 | tail -1 | cut -c1-160); echo "=== degraded leg" >>"$d/out"; r7_bstart
      for _ in $(seq 1 120); do grep -q DEGRADED "$d/out" && deg=yes && break; kill -0 "$(cat "$d/pid")" 2>/dev/null || break; sleep 1; done
      sleep 20; rz2=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1:16448/readyz || true)
      kill -0 "$(cat "$d/pid")" 2>/dev/null && alive=yes || alive=no
      case_line "${cn}_degraded_info" INFO "planted: $put; DEGRADED=${deg:-no}; alive=$alive; /readyz ${rz2:-none} (503 by design while degraded); conflist $([ -f "$f" ] && echo present || echo absent)"
      # live repair: delete the corrupt ClusterRole through the API of the degraded server
      lvo=$(r7_tkc "$d" delete clusterrole rkr7-corrupt-rbac --wait=false 2>&1 | tr '\n' ' ' | cut -c1-200) && lv=ok || lv=refused
      if [ "$lv" = ok ]; then mode=live; else
        mode=offline; r6_ts_stop "$d"
        lvo="$lvo; offline: $("$( [ -x "$B/rustkube-server-single" ] && echo "$B/rustkube-server-single" || echo "$B/rustkube")" store delete-key --data-dir "$d/data" -- "$badkey" 2>&1 | tail -1 | cut -c1-160)"
        echo "=== offline-repaired restart" >>"$d/out"; r7_bstart; fi
      t3=$(date +%s)
      for _ in $(seq 1 120); do rz3=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 https://127.0.0.1:16448/readyz || true); [ "$rz3" = 200 ] && break
        kill -0 "$(cat "$d/pid")" 2>/dev/null || break; sleep 1; done
      t3=$(( $(date +%s) - t3 )); sleep 10
      rd3=$(r7_ready "$d" "$n"); kill -0 "$(cat "$d/pid")" 2>/dev/null && alive=yes || alive=no
      local ev3="planted $badkey; degraded /readyz ${rz2:-none}; repair $mode ($lvo); /readyz $rz3 ${t3} s after the repair; $n Ready=${rd3:-none}; alive=$alive"
      if [ "$mode" = live ]; then
        [ "$deg" = yes ] && [ "$rz2" = 503 ] && [ "$rz3" = 200 ] && [ "$rd3" = Unknown/KubeletWithheld ] && [ "$alive" = yes ] \
          && case_line "$cn3" PASS "$ev3" || case_line "$cn3" FAIL "$ev3 (want DEGRADED 503 -> live repair -> 200, kubelet withheld Unknown/KubeletWithheld)"
      else case_line "${cn3}_offline_info" INFO "live repair refused, offline repair used (not counted): $ev3"; fi
      r6_ts_stop "$d"
    else case_line "${cn3}_info" INFO "NOT_COVERED: harness tool rk_offline_put not built for this side"; fi
    chattr -i "$f" 2>/dev/null; cp "$d/out" "$O/r7b-server.log" 2>/dev/null; rm -rf "${d:?}"
  }

  r7_c() {
    local cn=adopt_r7_foreign_slash25_no_peer_route n=rkx-r7c c24 half mk why="" m rt0="" rt1="" rt2="" r
    c24=$(rk_any get node rkn2 -o jsonpath='{.spec.podCIDRs}' | python3 -I -c 'import ipaddress, json, sys
print(next((c for c in json.load(sys.stdin) if ipaddress.ip_network(c, strict=False).version == 4), ""))' 2>/dev/null)
    [ -n "$c24" ] || { case_line "$cn" FAIL "setup: rkn2 has no IPv4 pod CIDR"; return; }
    half=$(python3 -I -c 'import ipaddress, sys; print(next(ipaddress.ip_network(sys.argv[1], strict=False).subnets(new_prefix=25)))' "$c24")
    r7_routes() { local m; for m in rkn1 rkn3; do echo "== $m"; in_node "$m" 'ip route show proto 82' 2>/dev/null; done; }
    r7_judge() { python3 -I - "$1" "$c24" <<'PY'
import ipaddress, sys
rkn2 = ipaddress.ip_network(sys.argv[2], strict=False)
why, host, ctl = [], None, {}
for line in open(sys.argv[1]):
    f = line.split()
    if not f:
        continue
    if f[0] == "==":
        host = f[1]; ctl.setdefault(host, False); continue
    try:
        dst = ipaddress.ip_network(f[0], strict=False)
    except ValueError:
        continue
    via = f[f.index("via") + 1] if "via" in f else "direct"
    if dst.version == 4 and dst.overlaps(rkn2):
        if via == "10.77.0.12" and dst == rkn2:
            ctl[host] = True
        elif via != "10.77.0.12":
            why.append(f"{host}: {f[0]} via {via}")
why += [f"{h}: no {rkn2} via 10.77.0.12 (positive control)" for h, ok in sorted(ctl.items()) if not ok]
print("; ".join(why))
PY
    }
    r7_routes >"$O/r7c-routes-0.txt"; r=$(r7_judge "$O/r7c-routes-0.txt"); [ -n "$r" ] && why+=" before: $r;"
    mk=$(r6_mk "$n" "podCIDRs: [\"fd00:10:247::/64\", \"$half\"]")
    if [ "$mk" = ok ]; then
      rk_any patch node "$n" --subresource=status --type=merge -p '{"status":{"addresses":[{"type":"InternalIP","address":"10.77.0.99"},{"type":"Hostname","address":"rkx-r7c"}]}}' >/dev/null \
        || why+=" setup: could not set InternalIP 10.77.0.99 on $n;"
      sleep 25; r7_routes >"$O/r7c-routes-1.txt"; r=$(r7_judge "$O/r7c-routes-1.txt"); [ -n "$r" ] && why+=" with $n: $r;"
      grep -q '10\.77\.0\.99' "$O/r7c-routes-1.txt" && why+=" a proto-82 route via 10.77.0.99 exists;"
    fi
    rk_any delete node "$n" --wait=false >/dev/null; sleep 10
    r7_routes >"$O/r7c-routes-2.txt"; r=$(r7_judge "$O/r7c-routes-2.txt"); [ -n "$r" ] && why+=" after delete: $r;"
    local ev="rkn2 $c24; $n podCIDRs [fd00:10:247::/64, $half] InternalIP 10.77.0.99: ${mk}; proto-82 routes on rkn1/rkn3 before/with/after (r7c-routes-{0,1,2}.txt)"
    [ -z "$why" ] && case_line "$cn" PASS "$ev; only $c24 via 10.77.0.12 covers rkn2's block" || case_line "$cn" FAIL "$why :: $ev"
  }

  # ----------------------------------------------------------------------------------------------- F-326 r8 (D16)
  # adopt_r8_noctl_scalar_drift_pod_never_binds_cp [F-326-D16] (coordinator 2026-12-14): ONE throwaway server with
  # --no-controllers (the server owns node health; no NodeLifecycle taints). Boot 1 (agent on): cp registers and reads
  # Ready=True, and a cp-selecting Pod binds there (positive control). Agent-down boot (--disable-agent): cp's scalar
  # spec.podCIDR is changed so it no longer equals podCIDRs[0], keeping the stored Ready=True (the venue has no offline
  # Node writer: an in-place patch if the API takes it, else a delete + recreate of the same Node with its old status,
  # recorded as how=). Boot 2 (agent on): a Pod selecting cp is submitted as soon as the API takes a write (before
  # /readyz) and must never bind to cp (sampled every second for 60 s after /readyz); /readyz must reach 200 in 120 s.
  r8_d16() {
    local cn=adopt_r8_noctl_scalar_drift_pod_never_binds_cp d=/var/tmp/rk-r8d cp=rkx-r8-cp why="" how="" rd0="" rd1="" p1="" sh0="" sh1=""
    local pid t0 tc="" tr="" nb="" bound="" rz="" nw now j
    local args=(--fake-runtime --no-proxy --no-local-csi --no-controllers --kubelet-port 10449 --cni-conf-dir "$d/net.d" --cni-bin-dir "$d/cni-bin" --pod-network-backend host-gw)
    rm -rf "${d:?}"; mkdir -m 0700 "$d"
    r8_pod() { printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: default}\nspec:\n  nodeSelector: {kubernetes.io/hostname: %s}\n  containers: [{name: c, image: "%s", command: ["sleep", "3600"]}]\n' "$2" "$cp" "$BUSY" | r7_tkc "$1" create -f - 2>&1 | grep -q created; }
    r8_fail() { case_line "$cn" FAIL "$1"; r6_ts_stop "$d"; cp "$d/out" "$O/r8d-server.log" 2>/dev/null; rm -rf "${d:?}"; }
    if ! r6_ts_start "$d" 16449 "${args[@]}" --node-name "$cp"; then r8_fail "setup: boot 1 (agent on) not ready: $(tail -c 300 "$d/out" | tr '\n' ' ')"; return; fi
    for _ in $(seq 1 120); do rd0=$(r7_ready "$d" "$cp"); [[ "$rd0" == True/* ]] && break; sleep 1; done
    r8_pod "$d" r8d-ctl || why+=" setup: could not create r8d-ctl;"
    for _ in $(seq 1 60); do p1=$(r7_tkc "$d" get pod -n default r8d-ctl -o jsonpath='{.spec.nodeName}' 2>/dev/null); [ -n "$p1" ] && break; sleep 1; done
    sh0=$(r7_tkc "$d" get node "$cp" -o jsonpath='{.spec.podCIDR}|{.spec.podCIDRs[0]}' 2>/dev/null)
    [[ "$rd0" == True/* ]] || why+=" setup: $cp never Ready=True on boot 1 ($rd0);"
    [ "$p1" = "$cp" ] || why+=" positive control: r8d-ctl bound to '${p1:-nothing}' on boot 1, want $cp;"
    [ -n "${sh0%%|*}" ] && [ "${sh0%%|*}" = "${sh0#*|}" ] || why+=" setup: boot-1 podCIDR|podCIDRs[0] = $sh0;"
    r6_ts_stop "$d"
    [ -z "$why" ] || { r8_fail "$why (boot 1: Ready $rd0, $sh0)"; return; }
    # agent-down boot: drift the scalar
    if ! r6_ts_start "$d" 16449 --disable-agent --no-controllers; then r8_fail "setup: agent-down boot not ready: $(tail -c 300 "$d/out" | tr '\n' ' ')"; return; fi
    nw=10.244.$(( $(echo "${sh0%%|*}" | cut -d. -f3) ^ 1 )).0/24
    if r7_tkc "$d" patch node "$cp" --type=merge -p "{\"spec\":{\"podCIDR\":\"$nw\"}}" >/dev/null 2>&1; then how="patch"
    else
      j=$(r7_tkc "$d" get node "$cp" -o json 2>/dev/null)
      if [ -n "$j" ] && r7_tkc "$d" delete node "$cp" --wait=true >/dev/null 2>&1 && printf '%s' "$j" | python3 -I -c 'import json, sys
n = json.load(sys.stdin); m = n["metadata"]
for k in ("uid", "resourceVersion", "creationTimestamp", "managedFields", "generation"): m.pop(k, None)
n["spec"]["podCIDR"] = sys.argv[1]; n.pop("status", None); print(json.dumps(n))' "$nw" | r7_tkc "$d" create -f - >/dev/null 2>&1; then
        now=$(date -u +%FT%TZ)
        r7_tkc "$d" patch node "$cp" --subresource=status --type=merge -p "{\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\",\"reason\":\"KubeletReady\",\"message\":\"r8 stored Ready (pre-drift)\",\"lastHeartbeatTime\":\"$now\",\"lastTransitionTime\":\"$now\"}]}}" >/dev/null 2>&1 && how=recreate || how="recreate-no-status"
      else how=refused; fi
    fi
    sh1=$(r7_tkc "$d" get node "$cp" -o jsonpath='{.spec.podCIDR}|{.spec.podCIDRs[0]}' 2>/dev/null); rd1=$(r7_ready "$d" "$cp")
    r6_ts_stop "$d"
    if [ "${sh1%%|*}" = "${sh1#*|}" ] || [ -z "${sh1%%|*}" ] || [[ "$rd1" != True/* ]]; then
      case_line "${cn}_info" INFO "NOT_COVERED: the venue could not store the drifted scalar with Ready=True (how=$how; podCIDR|podCIDRs[0] $sh0 -> $sh1; Ready $rd1)"
      cp "$d/out" "$O/r8d-server.log" 2>/dev/null; rm -rf "${d:?}"; return; fi
    # boot 2: agent on; submit the cp-selecting Pod at the first accepted write
    t0=$(date +%s)
    "$B/rustkube" server --data-dir "$d/data" --bind-addr "127.0.0.1:16449" "${args[@]}" --node-name "$cp" >>"$d/out" 2>&1 &
    pid=$!; echo "$pid" >"$d/pid"
    for _ in $(seq 1 600); do
      [ -z "$tc" ] && [ -s "$d/data/admin.kubeconfig" ] && r8_pod "$d" r8d-imm && tc=$(( $(date +%s) - t0 ))
      [ -z "$tr" ] && r7_tkc "$d" get --raw /readyz >/dev/null 2>&1 && tr=$(( $(date +%s) - t0 ))
      [ -n "$tc" ] && [ -n "$tr" ] && break; sleep 0.2; done
    if [ -z "$tc" ]; then r8_fail "setup: boot 2 never accepted the Pod in 120 s (readyz ${tr:-never})"; return; fi
    for _ in $(seq 1 60); do nb=$(r7_tkc "$d" get pod -n default r8d-imm -o jsonpath='{.spec.nodeName}' 2>/dev/null); [ "$nb" = "$cp" ] && bound="bound to $cp at +$(( $(date +%s) - t0 ))s"; [ -n "$bound" ] && break; sleep 1; done
    [ -z "$tr" ] && for _ in $(seq 1 60); do r7_tkc "$d" get --raw /readyz >/dev/null 2>&1 && { tr=$(( $(date +%s) - t0 )); break; }; sleep 1; done
    rz=$(r7_tkc "$d" get --raw /readyz 2>&1 | tail -c 120 | tr '\n' ' ')
    rd1=$(r7_ready "$d" "$cp"); sh1=$(r7_tkc "$d" get node "$cp" -o jsonpath='{.spec.podCIDR}|{.spec.podCIDRs[0]}' 2>/dev/null)
    nb=$(r7_tkc "$d" get pod -n default r8d-imm -o jsonpath='{.spec.nodeName}|{.status.phase}' 2>/dev/null)
    { echo "VAL r8d_how $how"; echo "VAL r8d_pod_created_s ${tc}"; echo "VAL r8d_readyz_s ${tr:-never}"; } >>"$O/values.txt"
    [ -z "$bound" ] || why+=" r8d-imm $bound;"
    [ -n "$tr" ] || why+=" /readyz never 200 within 120 s ($rz);"
    local ev="boot 1: Ready $rd0, $sh0, r8d-ctl -> $p1; drift how=$how -> $sh1; boot 2: Pod accepted +${tc}s, /readyz 200 at +${tr:-never}s; r8d-imm nodeName|phase=$nb; $cp Ready=$rd1"
    [ -z "$why" ] && case_line "$cn" PASS "$ev (r8d-server.log)" || case_line "$cn" FAIL "$why :: $ev (r8d-server.log)"
    r6_ts_stop "$d"; cp "$d/out" "$O/r8d-server.log" 2>/dev/null; rm -rf "${d:?}"
  }

  # ----------------------------------------------------------------------------------------------- F-326 r8 (D16/D17/D15)
  r8_boot() { # <dir> <port> <args...>: start a throwaway server without waiting
    local d=$1 p=$2; shift 2; mkdir -p "$d/net.d" "$d/cni-bin"
    "$B/rustkube" server --data-dir "$d/data" --bind-addr "127.0.0.1:$p" "$@" >>"$d/out" 2>&1 & echo $! >"$d/pid"; }
  r8_cppod() { # <dir> <pod> <node>
    printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: default}\nspec:\n  nodeSelector: {kubernetes.io/hostname: %s}\n  containers: [{name: c, image: "%s", command: ["sleep", "3600"]}]\n' "$2" "$3" "$BUSY" | r7_tkc "$1" create -f - 2>&1 | grep -q created; }
  r8_ks() { grep -cE 'component=kubelet event=started' "$1/out" 2>/dev/null; }   # "kubelet started" lines so far
  r8_boot1() { # <dir> <port> <cp> <ctl-pod> <args...>: boot 1 (agent on), cp Ready=True, a cp-selecting Pod binds there -> "" or why
    local d=$1 p=$2 cp=$3 pod=$4 rd="" nb=""; shift 4
    r6_ts_start "$d" "$p" "$@" --node-name "$cp" || { echo "setup: boot 1 not ready: $(tail -c 200 "$d/out" | tr '\n' ' ')"; return; }
    for _ in $(seq 1 120); do rd=$(r7_ready "$d" "$cp"); [[ "$rd" == True/* ]] && break; sleep 1; done
    r8_cppod "$d" "$pod" "$cp" || { echo "setup: could not create $pod"; return; }
    for _ in $(seq 1 60); do nb=$(r7_tkc "$d" get pod -n default "$pod" -o jsonpath='{.spec.nodeName}' 2>/dev/null); [ -n "$nb" ] && break; sleep 1; done
    [[ "$rd" == True/* ]] || { echo "setup: $cp never Ready=True on boot 1 ($rd)"; return; }
    [ "$nb" = "$cp" ] || echo "positive control: $pod bound to '${nb:-nothing}' on boot 1, want $cp"; }

  # adopt_r8_d16_restart_no_bind_before_kubelet_started [F-326-D16]: a --no-controllers server whose cp Node is stored
  # Ready=True from boot 1 restarts HEALTHY (agent on). A cp-selecting Pod submitted at the first accepted write may bind to
  # cp only after the "component=kubelet event=started" line (written before the gate opens): sampled every 0.2 s, on the
  # first bound sample the log is re-read. It must bind within 60 s of that line (the gate opens). INFO NOT_COVERED when the
  # Pod could only be submitted after the kubelet had started (no window).
  r8_d16b() {
    local cn=adopt_r8_d16_restart_no_bind_before_kubelet_started d=/var/tmp/rk-r8e cp=rkx-r8e-cp why t0 tc="" tk="" tb="" ksb="" nb="" now rd2=""
    local args=(--fake-runtime --no-proxy --no-local-csi --no-controllers --kubelet-port 10450 --cni-conf-dir "$d/net.d" --cni-bin-dir "$d/cni-bin" --pod-network-backend host-gw)
    rm -rf "${d:?}"; mkdir -m 0700 "$d"
    why=$(r8_boot1 "$d" 16450 "$cp" r8e-ctl "${args[@]}"); r6_ts_stop "$d"
    if [ -n "$why" ]; then case_line "$cn" FAIL "$why"; cp "$d/out" "$O/r8e-server.log" 2>/dev/null; rm -rf "${d:?}"; return; fi
    echo "=== boot 2" >>"$d/out"; local k0; k0=$(r8_ks "$d")
    t0=$(date +%s.%N); r8_boot "$d" 16450 "${args[@]}" --node-name "$cp"
    for _ in $(seq 1 900); do
      now=$(date +%s.%N)
      [ -z "$tk" ] && [ "$(r8_ks "$d")" -gt "$k0" ] && tk=$now
      if [ -z "$tc" ] && [ -s "$d/data/admin.kubeconfig" ]; then
        [ -z "$rd2" ] && rd2=$(r7_ready "$d" "$cp")
        r8_cppod "$d" r8e-imm "$cp" && { tc=$now; ksb=$([ -n "$tk" ] && echo after || echo before); }; fi
      if [ -n "$tc" ] && [ -z "$tb" ]; then nb=$(r7_tkc "$d" get pod -n default r8e-imm -o jsonpath='{.spec.nodeName}' 2>/dev/null)
        if [ "$nb" = "$cp" ]; then tb=$(date +%s.%N); [ -z "$tk" ] && [ "$(r8_ks "$d")" -gt "$k0" ] && tk=$tb; fi; fi
      [ -n "$tb" ] && break
      [ -n "$tk" ] && python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) - float(sys.argv[2]) > 60 else 1)' "$now" "$tk" && break
      kill -0 "$(cat "$d/pid")" 2>/dev/null || break; sleep 0.2; done
    rel() { [ -n "$1" ] && python3 -I -c 'import sys; print(f"+{float(sys.argv[1]) - float(sys.argv[2]):.1f}s")' "$1" "$t0" || echo never; }
    local ev; ev="boot 2: cp stored Ready at first write=$rd2; Pod accepted $(rel "$tc") (kubelet $ksb it); kubelet started line seen $(rel "$tk"); bound to cp $(rel "$tb")"
    why=""
    if [ -z "$tc" ]; then why="setup: the Pod was never accepted"
    elif [ "$ksb" = after ]; then case_line "${cn}_info" INFO "[F-326-D16] NOT_COVERED: the Pod was accepted only after the kubelet started (no window): $ev"; why=skip
    elif [[ "$rd2" != True/* ]]; then case_line "${cn}_info" INFO "[F-326-D16] NOT_COVERED: cp was not stored Ready=True at the first write ($rd2): $ev"; why=skip
    elif [ -n "$tb" ] && [ -z "$tk" ]; then why="bound to cp BEFORE any kubelet started line"
    elif [ -n "$tb" ] && python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) < float(sys.argv[2]) else 1)' "$tb" "$tk"; then why="bound to cp before the kubelet started line"
    elif [ -z "$tb" ]; then why="never bound to cp within 60 s of the kubelet starting (gate never opened?)"; fi
    { echo "VAL r8e_pod_accepted $(rel "$tc")"; echo "VAL r8e_kubelet_started $(rel "$tk")"; echo "VAL r8e_bound $(rel "$tb")"; } >>"$O/values.txt"
    if [ -z "$why" ]; then case_line "$cn" PASS "$ev (r8e-server.log)"; elif [ "$why" != skip ]; then case_line "$cn" FAIL "$why :: $ev (r8e-server.log)"; fi
    r6_ts_stop "$d"; cp "$d/out" "$O/r8e-server.log" 2>/dev/null; rm -rf "${d:?}"
  }

  # adopt_r8_d17_cni_failure_mark_denied_cp_excluded [F-326-D17]: boot 1 (fake runtime, --no-controllers) leaves cp Ready=True
  # and installs a ValidatingAdmissionPolicy denying the KubeletWithheld mark on cp (Ready reason KubeletWithheld, the
  # unreachable taint), proven by a denied probe. Boot 2 runs the Rt kubelet path (--runtime-socket to a missing socket, not
  # spawned; --cni-bin-dir with stub ptp/host-local/portmap; no --cni-conf-dir) with the owned default conflist path made
  # a DIRECTORY, so the default CNI write fails and the kubelet is withheld while the mark is denied. A cp-selecting Pod
  # submitted at the first accepted write must never bind (60 s after /readyz) and /readyz must reach 200.
  r8_d17() {
    local cn=adopt_r8_d17_cni_failure_mark_denied_cp_excluded d=/var/tmp/rk-r8f cp=rkx-r8f-cp why pr="" rd="" t0 tc="" tr="" nb="" bound="" cf="" mk=""
    local a1=(--fake-runtime --no-proxy --no-local-csi --no-controllers --kubelet-port 10451 --cni-conf-dir "$d/net.d" --cni-bin-dir "$d/cni-bin" --pod-network-backend host-gw)
    local a2=(--runtime-socket "$d/no-rt.sock" --no-proxy --no-local-csi --no-controllers --kubelet-port 10451 --cni-bin-dir "$d/stub-bin" --pod-network-backend host-gw)
    rm -rf "${d:?}"; mkdir -m 0700 "$d"
    why=$(r8_boot1 "$d" 16451 "$cp" r8f-ctl "${a1[@]}")
    if [ -z "$why" ]; then
      r7_tkc "$d" apply -f - >/dev/null 2>&1 <<EOF || why="setup: could not create the deny policy"
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: rk-r8f-deny-withheld-mark}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - {apiGroups: [""], apiVersions: ["v1"], operations: ["CREATE", "UPDATE"], resources: ["nodes", "nodes/status"]}
  matchConditions:
  - {name: cp-only, expression: "object.metadata.name == '$cp'"}
  validations:
  - {expression: "!(has(object.status) && has(object.status.conditions) && object.status.conditions.exists(c, c.type == 'Ready' && has(c.reason) && c.reason == 'KubeletWithheld'))", message: "r8 proof: the withheld mark is denied"}
  - {expression: "!(has(object.spec.taints) && object.spec.taints.exists(t, t.key == 'node.kubernetes.io/unreachable'))", message: "r8 proof: the unreachable taint is denied"}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: rk-r8f-deny-withheld-mark}
spec: {policyName: rk-r8f-deny-withheld-mark, validationActions: [Deny]}
EOF
      for _ in $(seq 1 30); do
        if pr=$(r7_tkc "$d" patch node "$cp" --type=merge -p '{"spec":{"taints":[{"key":"node.kubernetes.io/unreachable","effect":"NoSchedule"}]}}' 2>&1); then
          r7_tkc "$d" patch node "$cp" --type=json -p '[{"op":"remove","path":"/spec/taints"}]' >/dev/null 2>&1; pr="ALLOWED"; sleep 1
        else break; fi; done
      [ "$pr" = ALLOWED ] && why="setup: the deny policy never took effect (probe taint allowed for 30 s)"
      sleep 10; rd=$(r7_ready "$d" "$cp")
    fi
    r6_ts_stop "$d"
    if [ -n "$why" ]; then case_line "$cn" FAIL "$why"; cp "$d/out" "$O/r8f-server.log" 2>/dev/null; rm -rf "${d:?}"; return; fi
    cf="$d/data/cni/net.d/10-rustkube.conflist"; rm -rf "${cf:?}"; mkdir -p "$cf"; mkdir -p "$d/stub-bin"
    for p in ptp host-local portmap; do printf '#!/bin/sh\nexit 1\n' >"$d/stub-bin/$p"; chmod 0755 "$d/stub-bin/$p"; done
    echo "=== boot 2 (Rt path, conflist path is a directory, mark denied)" >>"$d/out"
    t0=$(date +%s); r8_boot "$d" 16451 "${a2[@]}" --node-name "$cp"
    for _ in $(seq 1 600); do
      [ -z "$tc" ] && [ -s "$d/data/admin.kubeconfig" ] && r8_cppod "$d" r8f-imm "$cp" && tc=$(( $(date +%s) - t0 ))
      [ -z "$tr" ] && r7_tkc "$d" get --raw /readyz >/dev/null 2>&1 && tr=$(( $(date +%s) - t0 ))
      [ -n "$tc" ] && [ -n "$tr" ] && break; kill -0 "$(cat "$d/pid")" 2>/dev/null || break; sleep 0.2; done
    for _ in $(seq 1 60); do nb=$(r7_tkc "$d" get pod -n default r8f-imm -o jsonpath='{.spec.nodeName}' 2>/dev/null); [ "$nb" = "$cp" ] && { bound="bound to $cp at +$(( $(date +%s) - t0 ))s"; break; }; sleep 1; done
    local lcf; lcf=$(grep -cE 'event=local_cni_failed' "$d/out"); mk=$(grep -E 'withheld|KubeletWithheld' "$d/out" | tail -2 | tr '\n' ' ' | cut -c1-300)
    local rd2; rd2=$(r7_ready "$d" "$cp"); local tn; tn=$(r7_taints "$d" "$cp"); local ks; ks=$(grep -c 'component=kubelet event=started' "$d/out")
    local ev; ev="boot 1 Ready $rd, deny probe: ${pr:0:120}; boot 2: local_cni_failed lines $lcf, kubelet started lines $ks; Pod accepted +${tc:-never}s, /readyz 200 at +${tr:-never}s; r8f-imm ${bound:-never bound in 60 s}; cp Ready=$rd2 taints=[${tn% }]; /etc/cni/net.d: $(ls /etc/cni/net.d 2>/dev/null | tr '\n' ' ' | cut -c1-80); log: ${mk:-none}"
    if [ "$lcf" = 0 ]; then case_line "${cn}_info" INFO "[F-326-D17] NOT_COVERED: boot 2 never hit the default CNI write failure: $ev"
    elif [ "$rd2" = Unknown/KubeletWithheld ]; then case_line "${cn}_info" INFO "[F-326-D17] NOT_COVERED: the mark landed despite the policy (denial not exercised): $ev"
    else why=""; [ -z "$bound" ] || why+=" r8f-imm $bound;"; [ -n "$tr" ] || why+=" /readyz never 200;"
      [ -z "$why" ] && case_line "$cn" PASS "$ev (r8f-server.log)" || case_line "$cn" FAIL "$why :: $ev (r8f-server.log)"; fi
    r6_ts_stop "$d"; cp "$d/out" "$O/r8f-server.log" 2>/dev/null; rm -rf "${d:?}"
  }

  # adopt_r8_d15_deleted_cp_block_never_reassigned [F-326-D15]: a throwaway server (agent on, controllers on) whose cp holds
  # block B. cp's Node is deleted while its embedded kubelet runs, and 4 new Nodes are created at once; for 60 s (every 2 s)
  # no Node other than cp may carry B (cp re-created by its kubelet may, and is reported).
  r8_d15() {
    local cn=adopt_r8_d15_deleted_cp_block_never_reassigned d=/var/tmp/rk-r8g cp=rkx-r8g-cp b="" why="" hit="" s i snap
    local args=(--fake-runtime --no-proxy --no-local-csi --kubelet-port 10452 --cni-conf-dir "$d/net.d" --cni-bin-dir "$d/cni-bin" --pod-network-backend host-gw)
    rm -rf "${d:?}"; mkdir -m 0700 "$d"
    if ! r6_ts_start "$d" 16452 "${args[@]}" --node-name "$cp"; then case_line "$cn" FAIL "setup: not ready: $(tail -c 200 "$d/out" | tr '\n' ' ')"; r6_ts_stop "$d"; cp "$d/out" "$O/r8g-server.log" 2>/dev/null; rm -rf "${d:?}"; return; fi
    b=$(r6_twait "$d" "$cp"); sleep 5
    if [ "$b" = none ]; then case_line "$cn" FAIL "setup: cp never got a block"; r6_ts_stop "$d"; cp "$d/out" "$O/r8g-server.log" 2>/dev/null; rm -rf "${d:?}"; return; fi
    r6_tcidrs "$d" >"$O/r8g-cidrs-0.txt"
    r7_tkc "$d" delete node "$cp" --wait=false >/dev/null 2>&1 || why+=" setup: delete of $cp refused;"
    for i in 1 2 3 4; do printf 'apiVersion: v1\nkind: Node\nmetadata: {name: rkx-r8g-n%s, labels: {kubernetes.io/hostname: rkx-r8g-n%s}}\n' "$i" "$i" | r7_tkc "$d" create -f - >/dev/null 2>&1 || why+=" setup: could not create rkx-r8g-n$i;"; done
    : >"$O/r8g-cidrs.txt"
    for s in $(seq 1 30); do snap=$(r6_tcidrs "$d"); printf '== +%ss\n%s\n' "$((s * 2))" "$snap" >>"$O/r8g-cidrs.txt"
      hit+=$(printf '%s\n' "$snap" | python3 -I -c 'import json, sys
b = set(json.loads(sys.argv[1])) if sys.argv[1].startswith("[") else {sys.argv[1]}
for l in sys.stdin:
    n, _, rest = l.strip().partition("="); s, _, ls = rest.partition("|")
    got = {s} | (set(json.loads(ls)) if ls.startswith("[") else set())
    if n and n != sys.argv[2] and got & b: print(f"{n}={rest} ", end="")' "$b" "$cp"); sleep 2; done
    local fin; fin=$(r6_tcidrs "$d" | tr '\n' ' ')
    local ev="cp block $b; after deleting cp (kubelet running) + 4 new Nodes, final: $fin (r8g-cidrs.txt)"
    [ -n "$hit" ] && why+=" another Node carried cp's block: ${hit:0:300};"
    [ -z "$why" ] && case_line "$cn" PASS "$ev" || case_line "$cn" FAIL "$why :: $ev"
    r6_ts_stop "$d"; cp "$d/out" "$O/r8g-server.log" 2>/dev/null; rm -rf "${d:?}"
  }
  case_line adopt_r8_d13_d14_ambiguous_node_write_info INFO "[F-326-D13/D14] NOT_COVERED: the venue cannot inject a 5xx/timeout on a committed Node write"

  r7_a; r7_b; r7_c; r8_d16; r8_d16b; r8_d17; r8_d15
  until_true 120 all_running "$RK_KC" || true
fi

# ------------------------------------------------------------------------------------------------- --role agent next to a live voter
if [ "$WORKAROUNDS" = 0 ]; then
  log "[5c] rkn2: uninstall --role agent --keep-data next to its live host-gw voter, then reinstall the agent"
  RT0=$(in_node rkn2 'ip route show proto 82 | LC_ALL=C sort'); vp0=$(in_node rkn2 'systemctl show -p MainPID --value rustkube.service')
  in_node rkn2 "rustkube uninstall --role agent --keep-data -o json" >"$O/rkn2-uninstall-role-agent.json" 2>&1; rarc=$?
  sleep 10
  RT1=$(in_node rkn2 'ip route show proto 82 | LC_ALL=C sort'); vp1=$(in_node rkn2 'systemctl show -p MainPID --value rustkube.service')
  agone=$(in_node rkn2 'set +e; ls /etc/systemd/system/ | grep -c "^rustkube-agent"; systemctl is-active -q rustkube.service && echo voter-active' | tr '\n' ' ')
  [ "$rarc" = 0 ] && [ "$RT0" = "$RT1" ] && [ -n "$RT0" ] && [ "$vp0" = "$vp1" ] && [ "$agone" = "0 voter-active " ] \
    && case_line ha_role_agent_keeps_voter_routes PASS "rkn2 --role agent rc=0: agent units gone, voter pid $vp0 kept, $(wc -l <<<"$RT0") proto-82 routes unchanged" \
    || case_line ha_role_agent_keeps_voter_routes FAIL "rc=$rarc units/voter=$agone voter $vp0 -> $vp1; routes before: $(tr '\n' ';' <<<"$RT0") after: $(tr '\n' ';' <<<"$RT1")"
  reach=""; for i in 1 3; do pod=$(rk get pods -n rkha -l "app=web,slot=s$i" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
    out=$(rk --server "https://${IPS[1]}:6443" get --raw "/api/v1/namespaces/rkha/pods/$pod:8080/proxy/" 2>&1 | head -c 80); reach+="$pod@rkn$i:${out//[$'\n']/} "; done
  [ "$(grep -o ':web ' <<<"$reach " | wc -l)" = 2 ] && case_line ha_voter_reaches_remote_pods_after_role_agent PASS "rkn2 voter -> pod proxy (the webhook path): $reach" \
    || case_line ha_voter_reaches_remote_pods_after_role_agent FAIL "rkn2 voter -> pod proxy: $reach"
  in_node rkn2 "rustkube install-service --agent --server https://${IPS[1]}:6443 --ca-cert /etc/rustkube/pki/ca.crt --token-file /etc/rustkube/agent-join-token --node-name rkn2 --no-start" >"$O/rkn2-reinstall-agent.log" 2>&1
  install -d -m 0755 "$(root rkn2)/etc/rustkube/agent"
  printf 'RUSTKUBE_AGENT_ARGS="--node-ip %s --cni-bin-dir /opt/rk-cni/bin"\n' "${IPS[1]}" >"$(root rkn2)/etc/rustkube/agent/agent.env"
  in_node rkn2 "systemctl start rustkube-agent-rt.service rustkube-agent.service" >>"$O/rkn2-reinstall-agent.log" 2>&1
  until_true 240 node_ready "$RK_KC" rkn2 && until_true 300 all_running "$RK_KC" \
    && case_line ha_agent_reinstall_after_role_agent PASS "rkn2 agent reinstalled from kept data: Node Ready, all rkha pods Running" \
    || case_line ha_agent_reinstall_after_role_agent FAIL "rkn2: $(rk get node rkn2 --no-headers 2>&1 | head -1); $(tail -c 250 "$O/rkn2-reinstall-agent.log" | tr '\n' ' ')"
fi

# ------------------------------------------------------------------------------------------------- rollback
log "[6] rollback: post-cutover write, uninstall --keep-data on all 3, HA cold save, export, K3s restore"
rk create configmap post-cutover-cm -n rkha --from-literal=origin=rustkube >/dev/null
FREV=$(rk get configmap post-cutover-cm -n rkha -o jsonpath='{.metadata.resourceVersion}')
openssl pkey -in "$(root rkn1)/var/lib/rancher/k3s/server/tls/service.key" -pubout >"$W/sa-keys.pem"
openssl pkey -in "$W/pki/sa.key" -pubout >>"$W/sa-keys.pem"
# Rollback ruling (coordinator 2026-12-14): rc17 `uninstall --keep-data` -> host reboot -> K3s restore. In nspawn the reboot is
# poweroff + start of the container (a fresh netns: conntrack and nft are gone). rkn3 first restarts its worker with the
# proxy disabled (the disabled-proxy -> uninstall -> reboot path must leave no live translation either).
sed -i 's/^RUSTKUBE_AGENT_ARGS="\(.*\)"$/RUSTKUBE_AGENT_ARGS="\1 --disable-proxy"/' "$(root rkn3)$AGENT_ENV"
in_node rkn3 "systemctl restart rustkube-agent.service" || true
until_true 120 node_ready "$RK_KC" rkn3 || true; sleep 10
DP_TABLE=$(in_node rkn3 'nft list tables 2>/dev/null | grep -c rustkube || true')
un_fail=""
for m in "${NODES[@]}"; do
  rc=0; in_node "$m" "rustkube $UNINSTALL -o json" >"$O/$m-uninstall.json" 2>"$O/$m-uninstall.err" || rc=$?
  ev=$(in_node "$m" 'set +e; echo units=$(systemctl is-active rustkube.service rustkube-agent.service rustkube-agent-rt.service | tr "\n" ,) nft=$(nft list tables 2>/dev/null | grep -c rustkube || true) veth=$(ip -o link show type veth | grep -vc ": host0@" || true) dn=$( { iptables-save; nft list ruleset; } 2>/dev/null | grep -cE "CNI-DN-|CNI-HP-" || true) procs=$(pgrep -c -x rustkube || true)')
  ok=$(python3 -I -c 'import json,sys
try: d = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1]); s = [x for x in d.get("steps", []) if x.get("action") == "cni-del"]
except (OSError, ValueError, IndexError): print("? ? ?"); sys.exit()
print(str(d.get("ok")).lower(), sum(x.get("status") == "done" for x in s), sum(x.get("status") == "failed" for x in s))' "$O/$m-uninstall.json")
  echo "$m before reboot: rc=$rc ok/cni-done/cni-failed=$ok $ev" | tee -a "$O/rollback-evidence.txt"
  [ "$rc" = 0 ] && [[ "$ok" == true\ *\ 0 ]] && ! grep -q '=active\|,active' <<<"${ev//inactive/}" || un_fail+=" $m(uninstall)"
done
DP_PRE=$(in_node rkn3 'set +e; python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"0.0.0.0\", 40153)); s.settimeout(1); s.sendto(b\"x\", (\"10.43.0.10\", 53))
try: s.recvfrom(64); print(\"answered\")
except OSError: print(\"none\")"; conntrack -L -p udp --orig-port-src 40153 2>/dev/null | head -2 | tr "\n" " "')
log "[6a] reboot every host (machinectl poweroff + start: fresh netns)"
reboot_node() { local m=$1
  machinectl poweroff "$m" >/dev/null 2>&1 || true
  for _ in $(seq 1 90); do machinectl show "$m" >/dev/null 2>&1 || break; sleep 1; done
  machinectl show "$m" >/dev/null 2>&1 && return 1
  machinectl start "$m" || return 1
  for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$m" true 2>/dev/null && break; sleep 2; done
  in_node "$m" 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control; mount --make-rshared / || true'; }
for m in "${NODES[@]}"; do reboot_node "$m" || die "reboot $m"; done
for m in "${NODES[@]}"; do
  ev=$(in_node "$m" 'set +e; echo nft=$(nft list tables 2>/dev/null | grep -c rustkube || true) ctdnat=$(conntrack -L -p udp 2>/dev/null | awk "{n=0; for (i=1;i<=NF;i++) if (\$i ~ /^src=/) {n++; if (n==2) r=substr(\$i,5)}; if (r ~ /^10\.42\./) c++; r=\"\"} END {print c+0}") veth=$(ip -o link show type veth | grep -vc ": host0@" || true) procs=$(pgrep -c -x rustkube || true) up=$(cut -d. -f1 /proc/uptime)s')
  echo "$m after reboot: $ev" | tee -a "$O/rollback-evidence.txt"
  [[ "$ev" == nft=0\ ctdnat=0\ veth=0\ procs=0\ * ]] || un_fail+=" $m(after reboot: $ev)"
done
[ -z "$un_fail" ] && case_line ha_rollback_uninstall PASS "uninstall --keep-data ok on all 3 (cni-del failed 0), reboot: no RustKube nft table, UDP conntrack to pod IPs, pod veths or processes ($(tr '\n' ';' <"$O/rollback-evidence.txt" | cut -c1-600))" \
  || case_line ha_rollback_uninstall FAIL "incomplete on:$un_fail (rollback-evidence.txt)"
DP_POST=$(in_node rkn3 'set +e; python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"0.0.0.0\", 40154)); s.settimeout(1); s.sendto(b\"x\", (\"10.43.0.10\", 53))
try: s.recvfrom(64); print(\"answered\")
except OSError: print(\"none\")"; echo "translated=$(conntrack -L -p udp --orig-port-src 40154 2>/dev/null | awk "{n=0; for (i=1;i<=NF;i++) if (\$i ~ /^src=/) {n++; if (n==2) r=substr(\$i,5)} else if (\$i ~ /^dst=/ && !d) d=substr(\$i,5); if (d!=r) c++; d=\"\"; r=\"\"} END {print c+0}") nft=$(nft list tables 2>/dev/null | grep -c rustkube || true)"')
if [[ "$DP_POST" == *"translated=0 nft=0"* ]] && [[ "$DP_POST" == none* ]]; then case_line ha_disabled_proxy_reboot_no_translation PASS "rkn3: worker restarted --disable-proxy (rustkube tables after: $DP_TABLE) -> uninstall (DNS flow then: $DP_PRE) -> reboot: DNS-VIP flow $DP_POST"
else case_line ha_disabled_proxy_reboot_no_translation FAIL "rkn3 after disable-proxy -> uninstall -> reboot: $DP_POST (tables after the disabled start: $DP_TABLE; before reboot: $DP_PRE)"; fi
VD="$(root rkn1)/var/lib/rustkube,$(root rkn2)/var/lib/rustkube,$(root rkn3)/var/lib/rustkube"
"$B/rustkube" ctl snapshot save "$W/rollback.rksnap" --ha-data-dirs "$VD" --fence-rev "$FREV" -o json >"$O/rollback-save.json" 2>&1 || die "HA cold save (fence $FREV)"
HREV=$(python3 -I -c 'import json,sys; print(json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])["header"]["head_rev"])' "$O/rollback-save.json")
KMS_ARGS=(); [ "$KMS" = 1 ] && KMS_ARGS=(--kms-key-file "$W/kms.key")
"$B/rustkube" migrate export-snapshot "$W/rollback.rksnap" --fence-rev "$HREV" --out "$W/k3s-rollback.db" "${KMS_ARGS[@]}" \
  --target-provider identity --k3s-bootstrap-from "$W/pre-cutover.db" -o json >"$O/export.json" 2>&1 || die "export-snapshot"
"$B/rustkube" migrate verify-export "$W/k3s-rollback.db" -o json >"$O/verify-export.json" 2>&1 || die "verify-export"
install -m 0600 "$W/k3s-rollback.db" "$(root rkn1)/var/lib/rk-k3s-rollback.db"
for i in 0 1 2; do install -m 0644 "$W/sa-keys.pem" "$(root "${NODES[$i]}")/etc/rk-reh/sa-keys.pem"; done
SAK="--kube-apiserver-arg=service-account-key-file=/etc/rk-reh/sa-keys.pem"
in_node rkn1 "/usr/local/bin/k3s $(k3s_args 0 "$SAK" | tr '\n' ' ') --cluster-reset --cluster-reset-restore-path /var/lib/rk-k3s-rollback.db" >"$O/k3s-reset.log" 2>&1 || die "k3s cluster-reset"
T_RB=$(date -u +%s)
start_k3s 0 "$SAK" || die "k3s rkn1 after reset"; until_true 600 k3s_ready 0 || die "k3s rkn1 /readyz after reset"
for i in 1 2; do in_node "${NODES[$i]}" "rm -rf /var/lib/rancher/k3s/server/db"; start_k3s $i "$SAK" || die "rejoin ${NODES[$i]}"; until_true 600 k3s_ready $i || die "k3s ${NODES[$i]} rejoin /readyz"; done
sed "s#https://127.0.0.1:6443#https://${IPS[0]}:6443#" "$(root rkn1)/etc/rancher/k3s/k3s.yaml" >"$K3S_KC"; chmod 0600 "$K3S_KC"
rb_fail=""
for m in "${NODES[@]}"; do until_true 300 node_ready "$K3S_KC" "$m" || rb_fail+=" node:$m"; done
[ "$(k3 get configmap post-cutover-cm -n rkha -o jsonpath='{.data.origin}' 2>/dev/null)" = rustkube ] || rb_fail+=" post-cutover-cm"
until_true 400 all_running "$K3S_KC" || rb_fail+=" pods:$(k3 get pods -n rkha --no-headers 2>&1 | awk '$3!="Running"{print $1":"$3}' | tr '\n' ',')"
pv_ok=0; while read -r m p; do i=${m#rkn}; k3 logs -n rkha lp-$i 2>/dev/null | grep -qx "PROOF $p" && pv_ok=$((pv_ok + 1)); done <"$W/proofs"; [ "$pv_ok" = 3 ] || rb_fail+=" pv-bytes:$pv_ok/3"
hp_ok=0; for i in 1 2 3; do until_true 60 sh -c "[ \"\$(curl -s -m 5 http://${IPS[$((i - 1))]}:$((31080 + i))/)\" = hp-$i ]" && hp_ok=$((hp_ok + 1)); done; [ "$hp_ok" = 3 ] || rb_fail+=" hostport:$hp_ok/3"
dns_ok=0; for i in 1 2 3; do until_true 180 dns_ok_since "$K3S_KC" dns-$i "$T_RB" && dns_ok=$((dns_ok + 1)); done; [ "$dns_ok" = 3 ] || rb_fail+=" dns:$dns_ok/3"
k3 get secrets -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' | sort >"$O/secrets.k3s-after"
comm -23 "$O/secrets.k3s" "$O/secrets.k3s-after" >"$O/secrets-lost.txt"; [ -s "$O/secrets-lost.txt" ] && rb_fail+=" secrets-lost:$(wc -l <"$O/secrets-lost.txt")"
k3 get nodes -o jsonpath='{range .items[*]}{.metadata.name} {.spec.podCIDR}{"\n"}{end}' | sort >"$O/podcidr.k3s-after"
cmp -s "$O/podcidr.k3s" "$O/podcidr.k3s-after" || rb_fail+=" podcidr"
[ -z "$rb_fail" ] && case_line ha_rollback_restore PASS "K3s reset on rkn1 + rkn2/rkn3 rejoined: 3 nodes Ready, post-cutover write kept (fence $FREV), 15 pods Running, PV bytes, hostPorts, DNS, Secrets, podCIDRs back" \
  || case_line ha_rollback_restore FAIL "$rb_fail"
log "done: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL"
exit 0
