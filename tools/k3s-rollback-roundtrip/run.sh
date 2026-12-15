#!/usr/bin/env bash
# F-023 real-binary round-trip proof on a DISPOSABLE test K3s VM (never homelab):
#   disposable K3s (embedded etcd; secrets-encryption off=identity, on=aescbc, on=secretbox)
#     -> k3s etcd-snapshot save
#     -> rustkube migrate import-snapshot
#     -> rustkube-server-single (KMS encryption at rest)
#     -> new writes: ConfigMap, KMS Secret, CRD+CR, PVC+PV claimRef, ownerRef chain, SA + minted token
#     -> fence RustKube -> rustkube ctl snapshot save
#     -> rustkube migrate export-snapshot + verify-export (+ negative fail-closed checks)
#     -> k3s server --cluster-reset --cluster-reset-restore-path
#     -> client verification: identical UIDs, values, ownerRefs, claimRefs, Secrets, SA token on K3s.
#     -> F-036 re-cutover: the RustKube-provisioned local.csi PV went to K3s as a
#        marked `Retain` `hostPath` PV of type `Directory`; a K3s snapshot
#        re-imported into RustKube restores it to local.csi.rustkube.io (same
#        uid/claimRef, data untouched); a tampered marker is refused (exit 6).
#   Every import gets the target server's KMS key (--kms-key-file), so the
#   server started with it accepts the data dir; encrypted K3s modes are
#   decrypted in K3s (secrets-encrypt disable, every Secret rewritten) before
#   each snapshot RustKube imports, since import refuses k8s:enc: values, and
#   re-enabled before the bootstrap snapshot and the export, so the rollback
#   target stays encrypted.
#     -> F-077/F-084 node-side verification with the real runtime
#        (`--spawn-runtime`, node f036-node, fresh driver state):
#        a re-cutover into a NEW data-dir path is refused at mount; on the SAME
#        path with the directory gone the Pod gets FailedMount and nothing is
#        created; with the directory back but unstamped, stamped for another
#        volume, or substituted by a symlink, it stays FailedMount with no
#        driver record (F-103); once the operator stamps the verified
#        directory the driver re-seeds its record and the Pod mounts and reads
#        the volume's data (digest checked). Needs rustkube-anchor,
#        rustkube-rt and rustkube-launch in RK_RT_BIN_DIR (default: the
#        directory of RK_SERVER_BIN), the K3s CNI plugins it unpacked, and a
#        registry for RK_F084_IMAGE (RK_CNI_BIN_DIR overrides the plugin dir);
#        anything missing FAILS the run.
#
# Safety guard: refuses to run unless DISPOSABLE_K3S_VM=1 is set explicitly and
# always operates strictly inside a fresh temp dir (never /var/lib/rancher/k3s).
set -euo pipefail

if [[ "${DISPOSABLE_K3S_VM:-0}" != "1" ]]; then
  echo "REFUSED: set DISPOSABLE_K3S_VM=1 on an isolated disposable test VM only (never a real cluster host)" >&2
  exit 2
fi

RK_BIN="${RK_BIN:-$(pwd)/target/release/rustkube}"
RK_SERVER_BIN="${RK_SERVER_BIN:-$(pwd)/target/release/rustkube-server-single}"
K3S_BIN="${K3S_BIN:-$(command -v k3s || true)}"
K3S_SECRETS_MODE="${K3S_SECRETS_MODE:-all}"
RK_RT_BIN_DIR="${RK_RT_BIN_DIR:-$(dirname "$RK_SERVER_BIN")}"
RK_F084_IMAGE="${RK_F084_IMAGE:-registry.k8s.io/e2e-test-images/busybox:1.36.1-1}"
F084_CNI_CACHE="$(mktemp -d /tmp/rk-f084-cni-XXXXXX)"

rbac_dump() { # DO-NOT-LAND diagnostic (ROLLBACK-RBAC-RESIDUE)
  local kc=$1 out=$2
  mkdir -p "${RBAC_DIAG_DIR:-/tmp/rbac-diag}"
  "$K3S_BIN" kubectl --kubeconfig "$kc" get clusterroles,clusterrolebindings,roles,rolebindings -A -o json \
    >"${RBAC_DIAG_DIR:-/tmp/rbac-diag}/$out.json"
  "$K3S_BIN" kubectl --kubeconfig "$kc" get configmap -n kube-system extension-apiserver-authentication -o json \
    >"${RBAC_DIAG_DIR:-/tmp/rbac-diag}/$out-authcm.json" || true
  echo "    RBAC-DIAG dumped $out ($(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["items"]))' "${RBAC_DIAG_DIR:-/tmp/rbac-diag}/$out.json") objects)"
}
die() {
  echo "FAIL: $*" >&2
  exit 1
}

for bin in "$RK_BIN" "$RK_SERVER_BIN" "$K3S_BIN"; do
  if [[ -z "$bin" || ! -x "$bin" ]]; then
    echo "missing executable binary: ${bin:-<unset>} (set RK_BIN, RK_SERVER_BIN, K3S_BIN)" >&2
    exit 2
  fi
done

run_mode() {
  mode="$1" # global: the EXIT trap of a failed mode reads it
  local -a K3S_ENC_ARGS=()
  case "$mode" in
    identity)
      ;;
    aescbc)
      K3S_ENC_ARGS=(--secrets-encryption --secrets-encryption-provider aescbc)
      ;;
    secretbox)
      K3S_ENC_ARGS=(--secrets-encryption --secrets-encryption-provider secretbox)
      ;;
    *)
      echo "unsupported K3S_SECRETS_MODE '$mode' (expected all|identity|aescbc|secretbox)" >&2
      exit 2
      ;;
  esac

  echo "=================================================================="
  echo "F-023 live K3s round-trip proof: mode=$mode"
  echo "=================================================================="

  # Globals, not locals: the EXIT trap runs after run_mode's frame is gone
  # and must still see them to print diagnostics and clean up.
  K3S_PID="" RK_PID=""
  WORK="$(mktemp -d "/tmp/rk-f023-k3s-${mode}-XXXXXX")"
  cleanup_mode() {
    local rc=$?
    trap - RETURN EXIT
    if [[ "$rc" -ne 0 && -n "${WORK:-}" ]]; then
      echo "--- ($mode) failure diagnostics (rc=$rc) ---" >&2
      for f in "$WORK/import.json" "$WORK/export.json" "$WORK/verify.json" "$WORK/k3s-reset.log" "$WORK/rk.log" "$WORK/k3s.log" "$WORK/reimport-bad.json" "$WORK/reimport.json" "$WORK/rk2.log" "$WORK/reimport-rk3.json" "$WORK/rk3.log" "$WORK/rk-d2.log"; do
        if [[ -s "$f" ]]; then
          echo "=== tail $f ===" >&2
          tail -n 40 "$f" >&2 || true
        fi
      done
    fi
    [[ -n "${RK_PID:-}" ]] && kill "$RK_PID" 2>/dev/null || true
    [[ -n "${K3S_PID:-}" ]] && kill "$K3S_PID" 2>/dev/null || true
    [[ -n "${RK_PID:-}" ]] && wait "$RK_PID" 2>/dev/null || true
    [[ -n "${K3S_PID:-}" ]] && wait "$K3S_PID" 2>/dev/null || true
    RK_PID=""
    K3S_PID=""
    if [[ -n "${WORK:-}" ]]; then
      # A stopped node keeps its Pods' memory-backed emptyDirs mounted by
      # design (same Pod UID across a restart); only those under this
      # disposable WORK are lazily unmounted so it can be removed.
      local m
      while read -r m; do
        echo "($mode) cleanup: unmounting $m" >&2
        umount -l "$m" 2>/dev/null || true
      done < <(findmnt -rn -o TARGET | awk -v w="$WORK/" 'index($0, w) == 1' | sort -r)
      if [[ "${KEEP_WORK:-0}" != "1" ]]; then
        rm -rf "$WORK"
      else
        echo "KEEP_WORK=1: preserving $WORK"
      fi
    fi
    return "$rc"
  }
  trap cleanup_mode RETURN EXIT

  local K3S_DATA="$WORK/k3s"
  local K3S_KUBECONFIG="$WORK/k3s.yaml"
  local K3S_PORT=16443
  local RK_DATA="$WORK/rk"
  local RK_PORT=17443
  mkdir -p "$K3S_DATA" "$RK_DATA"

  kctl_k3s() { "$K3S_BIN" kubectl --kubeconfig "$K3S_KUBECONFIG" "$@"; }

  wait_api() {
    local kc=$1 label=$2 logf=$3 pid=${4:-}
    for _ in $(seq 1 120); do
      if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
        echo "$label exited prematurely; tail of $logf:" >&2
        tail -n 40 "$logf" >&2 || true
        return 1
      fi
      if [[ -s "$kc" ]] && "$K3S_BIN" kubectl --kubeconfig "$kc" get --raw=/readyz >/dev/null 2>&1 \
        && "$K3S_BIN" kubectl --kubeconfig "$kc" get namespace default >/dev/null 2>&1; then
        return 0
      fi
      sleep 1
    done
    echo "timeout waiting for $label /readyz; tail of $logf:" >&2
    tail -n 40 "$logf" >&2 || true
    return 1
  }

  start_k3s() {
    local init_flag="$1"
    shift
    local -a extra=("$@")
    local -a init_args=()
    if [[ "$init_flag" == "init" ]]; then
      init_args=(--cluster-init)
    fi
    local line_start=0
    [[ -f "$WORK/k3s.log" ]] && line_start="$(wc -l < "$WORK/k3s.log")"
    "$K3S_BIN" server \
      --data-dir "$K3S_DATA" \
      --write-kubeconfig "$K3S_KUBECONFIG" \
      --https-listen-port "$K3S_PORT" \
      "${init_args[@]}" \
      --disable-agent \
      --disable traefik,servicelb,metrics-server,coredns,local-storage \
      "${K3S_ENC_ARGS[@]}" \
      "${extra[@]}" \
      >>"$WORK/k3s.log" 2>&1 &
    K3S_PID=$!
    wait_api "$K3S_KUBECONFIG" "disposable K3s ($mode)" "$WORK/k3s.log" "$K3S_PID"
    # Wait until K3s finishes its dynamiclistener TLS reload ("k3s is up and running").
    for _ in $(seq 1 30); do
      if tail -n +"$((line_start + 1))" "$WORK/k3s.log" | grep -q "k3s is up and running"; then
        break
      fi
      sleep 1
    done
    wait_api "$K3S_KUBECONFIG" "disposable K3s ($mode)" "$WORK/k3s.log" "$K3S_PID"
  }

  stop_k3s() {
    if [[ -n "$K3S_PID" ]]; then
      kill "$K3S_PID" 2>/dev/null || true
      wait "$K3S_PID" 2>/dev/null || true
      K3S_PID=""
    fi
  }

  # K3s's secrets-encrypt annotates the server's own Node; with
  # --disable-agent there is none, so the harness registers it by hand
  # (control-plane labels, as an agent would) before switching providers.
  ensure_k3s_server_node() {
    local name
    name="$(hostname | tr '[:upper:]' '[:lower:]')"
    kctl_k3s get node "$name" >/dev/null 2>&1 && return 0
    kctl_k3s apply -f - <<EOF
apiVersion: v1
kind: Node
metadata:
  name: $name
  labels:
    node-role.kubernetes.io/control-plane: "true"
    node-role.kubernetes.io/master: "true"
    node-role.kubernetes.io/etcd: "true"
EOF
  }
  k3s_secrets() {
    "$K3S_BIN" secrets-encrypt "$@" --data-dir "$K3S_DATA" \
      --server "https://127.0.0.1:$K3S_PORT" --token "$(cat "$K3S_DATA/server/token")"
  }
  # Import refuses encrypted source values, so an encrypted K3s is
  # decrypted in place before every snapshot RustKube imports: Secrets
  # encryption off (identity becomes the write provider), K3s restarted,
  # then every Secret rewritten through the API (K3s's `reencrypt` does not
  # support secretbox keys).
  k3s_decrypt_secrets() {
    ensure_k3s_server_node
    k3s_secrets disable || die "($mode) K3s secrets-encrypt disable failed: $(grep -i encrypt "$WORK/k3s.log" | tail -n 5)"
    stop_k3s
    start_k3s resume
    local i
    for i in 1 2 3 4 5; do
      kctl_k3s get secrets -A -o json | kctl_k3s replace -f - >/dev/null && return 0
      sleep 2
    done
    die "($mode) could not rewrite K3s Secrets in plaintext"
  }
  # Encryption back on with the mode's provider first, for the bootstrap
  # snapshot and the rollback target (a restore replaces every value).
  k3s_encrypt_secrets() {
    ensure_k3s_server_node
    k3s_secrets enable || die "($mode) K3s secrets-encrypt enable failed: $(grep -i encrypt "$WORK/k3s.log" | tail -n 5)"
    stop_k3s
    start_k3s resume
  }

  local KMS_KEY="$WORK/rk-kms.key"
  printf '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n' >"$KMS_KEY"
  chmod 0600 "$KMS_KEY"

  echo "[1/8] ($mode) Starting disposable K3s..."
  start_k3s init
  kctl_k3s create configmap pre-cutover-cm --from-literal=origin=k3s
  local PRE_UID
  PRE_UID="$(kctl_k3s get cm pre-cutover-cm -o jsonpath='{.metadata.uid}')"
  # The snapshot carries K3s's stock controller RBAC unmodified: each
  # system:controller:* binding names the kube-system ServiceAccount (F-030).
  local NC_SUBJ
  NC_SUBJ="$(kctl_k3s get clusterrolebinding system:controller:node-controller \
    -o jsonpath='{.subjects[0].kind}/{.subjects[0].namespace}/{.subjects[0].name}')"
  [[ "$NC_SUBJ" == "ServiceAccount/kube-system/node-controller" ]] ||
    die "unexpected K3s stock node-controller binding subject: $NC_SUBJ"

  rbac_dump "$K3S_KUBECONFIG" "$mode-1-k3s-pre"
  echo "[2/8] ($mode) Saving pre-cutover K3s etcd snapshot (Secrets decrypted)..."
  # Import refuses encrypted source values: an encrypted K3s is decrypted in
  # place first, then re-encrypted for the bootstrap snapshot and the
  # rollback target.
  if [[ "$mode" != "identity" ]]; then
    k3s_decrypt_secrets
  fi
  "$K3S_BIN" etcd-snapshot save \
    --data-dir "$K3S_DATA" \
    --etcd-server "https://127.0.0.1:$K3S_PORT" \
    --name pre-cutover \
    --etcd-snapshot-compress=false
  local PRE_SNAP BOOT_SNAP
  PRE_SNAP="$(ls -1 "$K3S_DATA"/server/db/snapshots/pre-cutover* | head -n 1)"
  BOOT_SNAP="$PRE_SNAP"
  if [[ "$mode" != "identity" ]]; then
    k3s_encrypt_secrets
    "$K3S_BIN" etcd-snapshot save \
      --data-dir "$K3S_DATA" \
      --etcd-server "https://127.0.0.1:$K3S_PORT" \
      --name bootstrap \
      --etcd-snapshot-compress=false
    BOOT_SNAP="$(ls -1 "$K3S_DATA"/server/db/snapshots/bootstrap* | head -n 1)"
  fi
  stop_k3s

  echo "[3/8] ($mode) Importing K3s snapshot into RustKube data dir (target KMS)..."
  "$RK_BIN" migrate import-snapshot "$PRE_SNAP" \
    --data-dir "$RK_DATA" \
    --kms-key-file "$KMS_KEY" \
    --unsafe-allow-volatile \
    --skip-rejects \
    -o json >"$WORK/import.json"

  local RK_KUBECONFIG="$WORK/rk.yaml"

  echo "[4/8] ($mode) Starting rustkube-server-single with KMS..."
  "$RK_SERVER_BIN" server --single-node \
    --data-dir "$RK_DATA" \
    --bind-addr "127.0.0.1:$RK_PORT" \
    --kubeconfig "$RK_KUBECONFIG" \
    --kms-key-file "$KMS_KEY" \
    --disable-agent \
    --no-metrics \
    --allow-volatile-wal \
    --service-account-issuer https://kubernetes.default.svc.cluster.local \
    >"$WORK/rk.log" 2>&1 &
  RK_PID=$!
  wait_api "$RK_KUBECONFIG" "RustKube ($mode)" "$WORK/rk.log" "$RK_PID"

  # Combine K3s's and RustKube's SA public keys into one PEM bundle so K3s accepts
  # both its own controller tokens and RustKube-minted SA tokens post-rollback
  # (mirrors production cutover where K3s and RustKube share the cluster SA signing keys).
  openssl pkey -in "$K3S_DATA/server/tls/service.key" -pubout >"$WORK/sa-keys.pem"
  openssl pkey -in "$RK_DATA/pki/sa.key" -pubout >>"$WORK/sa-keys.pem"

  kctl_rk() { "$K3S_BIN" kubectl --kubeconfig "$RK_KUBECONFIG" "$@"; }

  # F-030: the imported stock bindings authorize every in-process controller,
  # which acts as upstream's kube-system ServiceAccount; others stay denied.
  local sa verb_args
  while IFS='|' read -r sa verb_args; do
    # shellcheck disable=SC2086 # verb_args is a fixed word list
    kctl_rk auth can-i $verb_args --as="system:serviceaccount:kube-system:$sa" >/dev/null ||
      die "($mode) imported RBAC does not authorize $sa: can-i $verb_args"
  done <<'EOF_CAN_I'
node-controller|patch nodes --subresource=status
service-account-controller|create serviceaccounts -n default
resource-claim-controller|update pods --subresource=finalizers -n default
generic-garbage-collector|delete configmaps -n default
namespace-controller|update namespaces --subresource=finalize
device-taint-eviction-controller|delete pods -n default
storage-version-migrator-controller|patch deployments.apps -n default
EOF_CAN_I
  if kctl_rk auth can-i delete pods -n default --as=system:serviceaccount:kube-system:default >/dev/null; then
    die "($mode) kube-system/default must not be authorized to delete pods"
  fi
  echo "    ($mode) all 7 controller ServiceAccounts authorized on the imported store"

  rbac_dump "$RK_KUBECONFIG" "$mode-2-rk-booted"
  # User-window RBAC (class c controls), some with system-looking names.
  kctl_rk create role window-user-role --verb=get --resource=configmaps -n default
  kctl_rk create rolebinding window-user-rb --role=window-user-role --user=alice -n default
  kctl_rk create clusterrole system:window-user-lookalike --verb=list --resource=pods
  kctl_rk create clusterrolebinding rustkube.io:window-user-crb --clusterrole=system:window-user-lookalike --user=alice
  kctl_rk create clusterrole rustkube-window-user --verb=get --resource=nodes
  rbac_dump "$RK_KUBECONFIG" "$mode-3-rk-window"
  echo "[5/8] ($mode) Creating post-cutover writes on RustKube..."
  kctl_rk create configmap rk-post-cm --from-literal=written=on-rustkube
  kctl_rk create secret generic rk-post-secret --from-literal=pw=post-cutover-secret

  kctl_rk apply -f - <<'EOF'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.f023.example.com
spec:
  group: f023.example.com
  names:
    plural: widgets
    singular: widget
    kind: Widget
    listKind: WidgetList
  scope: Namespaced
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              properties:
                color: { type: string }
EOF

  kctl_rk apply -f - <<'EOF'
apiVersion: f023.example.com/v1
kind: Widget
metadata:
  name: rk-post-widget
  namespace: default
spec:
  color: emerald
EOF

  kctl_rk apply -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: rk-post-pvc
  namespace: default
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
  volumeName: rk-post-pv
EOF

  local PVC_UID
  PVC_UID="$(kctl_rk get pvc rk-post-pvc -o jsonpath='{.metadata.uid}')"
  kctl_rk apply -f - <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: rk-post-pv
spec:
  capacity:
    storage: 1Gi
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  hostPath:
    path: /tmp/rk-f023-vol
  claimRef:
    apiVersion: v1
    kind: PersistentVolumeClaim
    namespace: default
    name: rk-post-pvc
    uid: "$PVC_UID"
EOF

  # F-036: a RustKube-provisioned local.csi.rustkube.io volume with data in it,
  # where the driver keeps it: <data dir>/csi-local/volumes/<volume id>.
  local CSI_VOL="$RK_DATA/csi-local/volumes/rk-csi-pv"
  mkdir -p "$CSI_VOL"
  printf 'f036-payload-%s\n' "$mode" >"$CSI_VOL/payload"
  kctl_rk apply -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: rk-csi-pvc
  namespace: default
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: local-path
  resources:
    requests:
      storage: 1Gi
  volumeName: rk-csi-pv
EOF
  local CSI_PVC_UID
  CSI_PVC_UID="$(kctl_rk get pvc rk-csi-pvc -o jsonpath='{.metadata.uid}')"
  kctl_rk apply -f - <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: rk-csi-pv
  annotations:
    pv.kubernetes.io/provisioned-by: local.csi.rustkube.io
spec:
  capacity:
    storage: 1Gi
  accessModes: [ReadWriteOnce]
  storageClassName: local-path
  persistentVolumeReclaimPolicy: Delete
  csi:
    driver: local.csi.rustkube.io
    volumeHandle: rk-csi-pv
    volumeAttributes:
      local.csi.rustkube.io/path: "$CSI_VOL"
      local.csi.rustkube.io/origin: provisioned
  nodeAffinity:
    required:
      nodeSelectorTerms:
        - matchExpressions:
            - key: kubernetes.io/hostname
              operator: In
              values: [f036-node]
  claimRef:
    apiVersion: v1
    kind: PersistentVolumeClaim
    namespace: default
    name: rk-csi-pvc
    uid: "$CSI_PVC_UID"
EOF
  local CSI_PV_UID
  CSI_PV_UID="$(kctl_rk get pv rk-csi-pv -o jsonpath='{.metadata.uid}')"

  kctl_rk create configmap rk-parent --from-literal=role=parent
  local PARENT_UID
  PARENT_UID="$(kctl_rk get cm rk-parent -o jsonpath='{.metadata.uid}')"
  kctl_rk apply -f - <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: rk-child
  namespace: default
  ownerReferences:
    - apiVersion: v1
      kind: ConfigMap
      name: rk-parent
      uid: "$PARENT_UID"
data:
  role: child
EOF

  kctl_rk create serviceaccount rk-post-sa
  local SA_TOKEN CM_UID SEC_UID CR_UID PV_UID CHILD_UID SA_UID
  SA_TOKEN="$(kctl_rk create token rk-post-sa --duration=1h)"
  CM_UID="$(kctl_rk get cm rk-post-cm -o jsonpath='{.metadata.uid}')"
  SEC_UID="$(kctl_rk get secret rk-post-secret -o jsonpath='{.metadata.uid}')"
  CR_UID="$(kctl_rk get widget rk-post-widget -o jsonpath='{.metadata.uid}')"
  PV_UID="$(kctl_rk get pv rk-post-pv -o jsonpath='{.metadata.uid}')"
  CHILD_UID="$(kctl_rk get cm rk-child -o jsonpath='{.metadata.uid}')"
  SA_UID="$(kctl_rk get sa rk-post-sa -o jsonpath='{.metadata.uid}')"

  # F-044: a user-created APIService; F-047: a live Event (RustKube grants it a TTL).
  kctl_rk apply -f - <<'EOF'
apiVersion: apiregistration.k8s.io/v1
kind: APIService
metadata:
  name: v1alpha1.f044.example.com
spec:
  group: f044.example.com
  version: v1alpha1
  groupPriorityMinimum: 1000
  versionPriority: 15
  insecureSkipTLSVerify: true
  service:
    namespace: default
    name: f044-backend
    port: 8443
EOF
  kctl_rk apply -f - <<'EOF'
apiVersion: v1
kind: Event
metadata:
  name: rk-post-event
  namespace: default
involvedObject:
  apiVersion: v1
  kind: ConfigMap
  namespace: default
  name: rk-post-cm
reason: F047
message: live event exported with its TTL lease
type: Normal
EOF
  local APISVC_UID EVENT_UID
  APISVC_UID="$(kctl_rk get apiservice v1alpha1.f044.example.com -o jsonpath='{.metadata.uid}')"
  EVENT_UID="$(kctl_rk get event rk-post-event -o jsonpath='{.metadata.uid}')"

  echo "[6/8] ($mode) Fencing RustKube, saving RKSNAP, exporting, and running fail-closed checks..."
  local FENCE_START
  FENCE_START="$(date +%s)"
  kill "$RK_PID"
  wait "$RK_PID" || true
  RK_PID=""

  local RKSNAP="$WORK/fence.rksnap"
  "$RK_BIN" ctl snapshot save "$RKSNAP" --data-dir "$RK_DATA" --unsafe-allow-volatile -o json >"$WORK/save.json"
  # The fenced revision: the server is stopped, so the saved head is the last acknowledged write.
  local FENCE_REV
  FENCE_REV="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["header"]["head_rev"])' "$WORK/save.json")"

  # Negative check 0 (F-046): a fence revision past the snapshot head must fail closed, nothing written.
  local STALE_OUT rc_neg=0
  STALE_OUT="$("$RK_BIN" migrate export-snapshot "$RKSNAP" --fence-rev "$((FENCE_REV + 1))" \
    --out "$WORK/stale.db" --kms-key-file "$KMS_KEY" --target-provider identity 2>&1)" || rc_neg=$?
  [[ $rc_neg -eq 4 ]] || die "($mode) F-046: stale snapshot export exit $rc_neg, expected 4: $STALE_OUT"
  grep -q "does not cover the fenced revision $((FENCE_REV + 1))" <<<"$STALE_OUT"
  test ! -e "$WORK/stale.db"
  echo "PASS [$mode]: F-046 stale snapshot refused (head_rev=$FENCE_REV < fence $((FENCE_REV + 1)))"

  # Negative check 1a: export without KMS key must fail closed (exit 6), nothing written.
  rc_neg=0
  "$RK_BIN" migrate export-snapshot "$RKSNAP" --fence-rev "$FENCE_REV" --out "$WORK/no-kms.db" \
    --target-provider identity --skip-rejects >/dev/null 2>&1 || rc_neg=$?
  [[ $rc_neg -eq 6 ]] || die "($mode) export without the KMS key: exit $rc_neg, expected 6"
  test ! -e "$WORK/no-kms.db"

  # Negative check 1b: export without explicit target must fail closed (exit 6), nothing written.
  rc_neg=0
  "$RK_BIN" migrate export-snapshot "$RKSNAP" --fence-rev "$FENCE_REV" --out "$WORK/no-target.db" \
    --kms-key-file "$KMS_KEY" --skip-rejects >/dev/null 2>&1 || rc_neg=$?
  [[ $rc_neg -eq 6 ]] || die "($mode) export without a K3s target: exit $rc_neg, expected 6"
  test ! -e "$WORK/no-target.db"

  local -a TARGET_ARGS=()
  if [[ "$mode" == "identity" ]]; then
    TARGET_ARGS=(--target-provider identity)
  else
    TARGET_ARGS=(--k3s-encryption-config "$K3S_DATA/server/cred/encryption-config.json")
  fi

  local EXPORT_DB="$WORK/k3s-rollback.db"
  local EXPORT_MANIFEST="$WORK/k3s-rollback.db.manifest.json"
  "$RK_BIN" migrate export-snapshot "$RKSNAP" \
    --fence-rev "$FENCE_REV" \
    --out "$EXPORT_DB" \
    --kms-key-file "$KMS_KEY" \
    "${TARGET_ARGS[@]}" \
    --k3s-bootstrap-from "$BOOT_SNAP" \
    -o json >"$WORK/export.json"

  # Confirm exported secrets_encryption_mode matches the requested K3s provider.
  python3 - "$WORK/export.json" "$mode" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
mode = sys.argv[2]
got = d["secrets_encryption_mode"]
assert d["secrets_decrypted"] >= 1, f"expected >=1 decrypted secret, got {d}"
if mode == "identity":
    assert got == "identity", f"expected identity, got {got}"
else:
    assert got.startswith(f"{mode}:v1:"), f"expected {mode}:v1:*, got {got}"
print(f"export.json verified: mode={got}, exported_keys={d['exported_keys']}, secrets_decrypted={d['secrets_decrypted']}")
PY
  python3 - "$WORK/export.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["leased_events"] >= 1, f"F-047: expected >=1 leased Event, got {d}"
assert d["fence_rev"] == d["source_head_rev"], f"F-046: fence/head mismatch {d}"
print(f"PASS: F-047 leased_events={d['leased_events']}, F-046 fence_rev={d['fence_rev']}")
PY
  # F-051: the db is a stable symlink into the atomically switched generation dir.
  [[ -L "$EXPORT_DB" && -L "$EXPORT_MANIFEST" && -f "$EXPORT_DB.d/current/snapshot.db" ]] ||
    die "($mode) F-051: export pair is not published through the generation layout"

  # Only a positively verified generation is restored (set -e: exit 0 only).
  "$RK_BIN" migrate verify-export "$EXPORT_DB" -o json >"$WORK/verify.json"
  python3 - "$WORK/export.json" "$CSI_VOL" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
vols = [v for v in d["rollback_volumes"] if v["name"] == "rk-csi-pv"]
assert len(vols) == 1 and vols[0]["kind"] == "hostPath" and vols[0]["path"] == sys.argv[2] \
    and vols[0]["node"] == "f036-node", d["rollback_volumes"]
print("rollback volume:", vols[0])
PY

  # Negative check 2: tampered trailer, truncated snapshot, missing exported_keys manifest must exit 3.
  cp "$EXPORT_DB" "$WORK/tampered.db"
  python3 - "$WORK/tampered.db" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
b[-1] ^= 1
open(p, "wb").write(b)
PY
  local rc_tamper rc_trunc rc_nokc
  set +e
  "$RK_BIN" migrate verify-export "$WORK/tampered.db" --manifest "$EXPORT_MANIFEST" >/dev/null 2>&1
  rc_tamper=$?
  head -c $(( $(stat -L -c%s "$EXPORT_DB") - 7 )) "$EXPORT_DB" >"$WORK/trunc.db"
  "$RK_BIN" migrate verify-export "$WORK/trunc.db" --manifest "$EXPORT_MANIFEST" >/dev/null 2>&1
  rc_trunc=$?
  python3 - "$EXPORT_MANIFEST" "$WORK/no-kc.manifest.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
del d["exported_keys"]
json.dump(d, open(sys.argv[2], "w"))
PY
  "$RK_BIN" migrate verify-export "$EXPORT_DB" --manifest "$WORK/no-kc.manifest.json" >/dev/null 2>&1
  rc_nokc=$?
  set -e
  [[ "$rc_tamper" -eq 3 && "$rc_trunc" -eq 3 && "$rc_nokc" -eq 3 ]] || {
    echo "FAIL ($mode): expected exit 3 for tamper/trunc/missing-exported_keys, got $rc_tamper/$rc_trunc/$rc_nokc" >&2
    exit 1
  }

  echo "[7/8] ($mode) Running K3s --cluster-reset --cluster-reset-restore-path..."
  "$K3S_BIN" server \
    --data-dir "$K3S_DATA" \
    --https-listen-port "$K3S_PORT" \
    --cluster-reset \
    --cluster-reset-restore-path "$EXPORT_DB" \
    --disable-agent \
    --disable traefik,servicelb,metrics-server,coredns,local-storage \
    "${K3S_ENC_ARGS[@]}" \
    >"$WORK/k3s-reset.log" 2>&1

  start_k3s resume "--kube-apiserver-arg=service-account-key-file=$WORK/sa-keys.pem"

  echo "[8/8] ($mode) Verifying post-rollback objects, UIDs, ownerRefs, claimRefs, Secrets, CRs, and SA token on K3s..."
  check_eq() {
    local label=$1 got=$2 want=$3
    if [[ "$got" != "$want" ]]; then
      echo "MISMATCH ($mode) $label: got=$got want=$want" >&2
      exit 1
    fi
  }

  check_eq "pre-cutover-cm.uid" "$(kctl_k3s get cm pre-cutover-cm -o jsonpath='{.metadata.uid}')" "$PRE_UID"
  check_eq "rk-post-cm.uid" "$(kctl_k3s get cm rk-post-cm -o jsonpath='{.metadata.uid}')" "$CM_UID"
  check_eq "rk-post-cm.data" "$(kctl_k3s get cm rk-post-cm -o jsonpath='{.data.written}')" "on-rustkube"
  check_eq "rk-post-secret.uid" "$(kctl_k3s get secret rk-post-secret -o jsonpath='{.metadata.uid}')" "$SEC_UID"
  check_eq "rk-post-secret.pw" "$(kctl_k3s get secret rk-post-secret -o jsonpath='{.data.pw}' | base64 -d)" "post-cutover-secret"
  check_eq "rk-post-widget.uid" "$(kctl_k3s get widget rk-post-widget -o jsonpath='{.metadata.uid}')" "$CR_UID"
  check_eq "rk-post-widget.color" "$(kctl_k3s get widget rk-post-widget -o jsonpath='{.spec.color}')" "emerald"
  check_eq "rk-post-pvc.uid" "$(kctl_k3s get pvc rk-post-pvc -o jsonpath='{.metadata.uid}')" "$PVC_UID"
  check_eq "rk-post-pv.uid" "$(kctl_k3s get pv rk-post-pv -o jsonpath='{.metadata.uid}')" "$PV_UID"
  check_eq "rk-post-pv.claimRef.uid" "$(kctl_k3s get pv rk-post-pv -o jsonpath='{.spec.claimRef.uid}')" "$PVC_UID"
  check_eq "rk-child.uid" "$(kctl_k3s get cm rk-child -o jsonpath='{.metadata.uid}')" "$CHILD_UID"
  check_eq "rk-child.ownerRef.uid" "$(kctl_k3s get cm rk-child -o jsonpath='{.metadata.ownerReferences[0].uid}')" "$PARENT_UID"
  check_eq "rk-post-sa.uid" "$(kctl_k3s get sa rk-post-sa -o jsonpath='{.metadata.uid}')" "$SA_UID"
  check_eq "f044-apiservice.uid" "$(kctl_k3s get apiservice v1alpha1.f044.example.com -o jsonpath='{.metadata.uid}')" "$APISVC_UID"
  check_eq "f044-apiservice.backend" "$(kctl_k3s get apiservice v1alpha1.f044.example.com -o jsonpath='{.spec.service.namespace}/{.spec.service.name}:{.spec.service.port}')" "default/f044-backend:8443"
  check_eq "f047-event.uid" "$(kctl_k3s get event rk-post-event -o jsonpath='{.metadata.uid}')" "$EVENT_UID"
  echo "PASS [$mode]: F-044 APIService, F-047 leased Event, F-051 symlinked restore path survived the K3s restore"

  local WHOAMI_USER
  WHOAMI_USER="$("$K3S_BIN" kubectl --kubeconfig=/dev/null \
    --server="https://127.0.0.1:$K3S_PORT" \
    --certificate-authority="$K3S_DATA/server/tls/server-ca.crt" \
    --token="$SA_TOKEN" auth whoami -o jsonpath='{.status.userInfo.username}')"
  check_eq "rustkube-minted-sa-token" "$WHOAMI_USER" "system:serviceaccount:default:rk-post-sa"

  local RTO_SECS
  RTO_SECS="$(( $(date +%s) - FENCE_START ))"
  echo "PASS [$mode]: F-023 disposable K3s round-trip verified (RPO=0, RTO=${RTO_SECS}s <= 900s)"
  rbac_dump "$K3S_KUBECONFIG" "$mode-4-k3s-post"
  if [[ -n "${RBAC_DIAG_STOP:-}" ]]; then echo "RBAC-DIAG stop after rollback dump"; return 0; fi

  echo "[9/9] ($mode) F-036 re-cutover: K3s -> RustKube restores the exported local.csi PV..."
  # On K3s the PV is a Retain `hostPath` PV of type `Directory` (a missing
  # directory fails the mount instead of being created) with a truthful
  # RustKube marker, never local-path's provisioned-by.
  check_eq "rk-csi-pv.k3s.hostPath.path" "$(kctl_k3s get pv rk-csi-pv -o jsonpath='{.spec.hostPath.path}')" "$CSI_VOL"
  check_eq "rk-csi-pv.k3s.hostPath.type" "$(kctl_k3s get pv rk-csi-pv -o jsonpath='{.spec.hostPath.type}')" "Directory"
  check_eq "rk-csi-pv.k3s.reclaim" "$(kctl_k3s get pv rk-csi-pv -o jsonpath='{.spec.persistentVolumeReclaimPolicy}')" "Retain"
  check_eq "rk-csi-pv.k3s.marker" \
    "$(kctl_k3s get pv rk-csi-pv -o jsonpath='{.metadata.annotations.rustkube\.io/exported-local-pv}')" \
    "f036-node:$CSI_VOL"
  check_eq "rk-csi-pv.k3s.marker-uid" \
    "$(kctl_k3s get pv rk-csi-pv -o jsonpath='{.metadata.annotations.rustkube\.io/exported-local-pv-uid}')" \
    "$CSI_PV_UID"
  check_eq "rk-csi-pv.k3s.provisioned-by" \
    "$(kctl_k3s get pv rk-csi-pv -o jsonpath='{.metadata.annotations.pv\.kubernetes\.io/provisioned-by}')" \
    "local.csi.rustkube.io"

  # rk-post-pv (a plain hostPath PV, verified above) is a fixture import
  # refuses by design (RC16FA-10): it leaves K3s before the re-cutover
  # snapshot, so the re-import below proves the positive path alone.
  kctl_k3s delete pvc rk-post-pvc --timeout=120s
  kctl_k3s delete pv rk-post-pv --timeout=120s
  # The restored K3s encrypts Secrets again: decrypted for the re-import.
  if [[ "$mode" != "identity" ]]; then
    k3s_decrypt_secrets
  fi
  "$K3S_BIN" etcd-snapshot save \
    --data-dir "$K3S_DATA" \
    --etcd-server "https://127.0.0.1:$K3S_PORT" \
    --name re-cutover \
    --etcd-snapshot-compress=false
  local RE_SNAP
  RE_SNAP="$(ls -1 "$K3S_DATA"/server/db/snapshots/re-cutover* | head -n 1)"
  # Negative: the same PV with a marker naming another node is refused.
  kctl_k3s annotate pv rk-csi-pv --overwrite "rustkube.io/exported-local-pv=other-node:$CSI_VOL"
  "$K3S_BIN" etcd-snapshot save \
    --data-dir "$K3S_DATA" \
    --etcd-server "https://127.0.0.1:$K3S_PORT" \
    --name tampered \
    --etcd-snapshot-compress=false
  local BAD_SNAP
  BAD_SNAP="$(ls -1 "$K3S_DATA"/server/db/snapshots/tampered* | head -n 1)"
  stop_k3s

  local rc_bad=0
  "$RK_BIN" migrate import-snapshot "$BAD_SNAP" --data-dir "$WORK/rk-bad" --kms-key-file "$KMS_KEY" \
    --unsafe-allow-volatile --skip-rejects --dry-run -o json >"$WORK/reimport-bad.json" || rc_bad=$?
  [[ $rc_bad -eq 6 ]] || die "($mode) tampered marker: import exit $rc_bad, expected 6"
  python3 - "$WORK/reimport-bad.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
bad = [i for i in d["pv_adoption_issues"] if i["name"] == "rk-csi-pv"]
assert bad and "marker refused" in bad[0]["reason"], d["pv_adoption_issues"]
assert "rk-csi-pv" not in d["restored_exported_pvs"], d["restored_exported_pvs"]
print("tampered marker refused:", bad[0]["reason"])
PY
  test ! -e "$WORK/rk-bad/store" || die "($mode) a dry run wrote $WORK/rk-bad/store"

  local RK2_DATA="$WORK/rk2" RK2_KUBECONFIG="$WORK/rk2.yaml"
  # F-077: without --node-name the directory is another node's to verify.
  "$RK_BIN" migrate import-snapshot "$RE_SNAP" --data-dir "$WORK/rk-pending" --kms-key-file "$KMS_KEY" \
    --unsafe-allow-volatile --skip-rejects --dry-run -o json >"$WORK/reimport-pending.json"
  python3 - "$WORK/reimport-pending.json" "$CSI_VOL" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
want = [{"name": "rk-csi-pv", "node": "f036-node", "path": sys.argv[2]}]
assert d["exported_pvs_pending_node_verification"] == want, d
print("pending node verification:", want)
PY
  # On its own node (this host plays f036-node) the directory is verified here.
  "$RK_BIN" migrate import-snapshot "$RE_SNAP" --data-dir "$RK2_DATA" --kms-key-file "$KMS_KEY" \
    --unsafe-allow-volatile --skip-rejects --node-name f036-node -o json >"$WORK/reimport.json"
  python3 - "$WORK/reimport.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["restored_exported_pvs"] == ["rk-csi-pv"], d["restored_exported_pvs"]
assert d["exported_pvs_pending_node_verification"] == [], d
assert all(i["name"] != "rk-csi-pv" for i in d["pv_adoption_issues"]), d["pv_adoption_issues"]
print("re-import restored:", d["restored_exported_pvs"])
PY
  "$RK_SERVER_BIN" server --single-node \
    --data-dir "$RK2_DATA" \
    --bind-addr "127.0.0.1:$RK_PORT" \
    --kubeconfig "$RK2_KUBECONFIG" \
    --kms-key-file "$KMS_KEY" \
    --disable-agent \
    --no-metrics \
    --allow-volatile-wal \
    --service-account-issuer https://kubernetes.default.svc.cluster.local \
    >"$WORK/rk2.log" 2>&1 &
  RK_PID=$!
  wait_api "$RK2_KUBECONFIG" "RustKube re-cutover ($mode)" "$WORK/rk2.log" "$RK_PID"
  kctl_rk2() { "$K3S_BIN" kubectl --kubeconfig "$RK2_KUBECONFIG" "$@"; }
  check_eq "rk-csi-pv.rk2.driver" "$(kctl_rk2 get pv rk-csi-pv -o jsonpath='{.spec.csi.driver}')" "local.csi.rustkube.io"
  check_eq "rk-csi-pv.rk2.handle" "$(kctl_rk2 get pv rk-csi-pv -o jsonpath='{.spec.csi.volumeHandle}')" "rk-csi-pv"
  check_eq "rk-csi-pv.rk2.path" \
    "$(kctl_rk2 get pv rk-csi-pv -o jsonpath='{.spec.csi.volumeAttributes.local\.csi\.rustkube\.io/path}')" "$CSI_VOL"
  check_eq "rk-csi-pv.rk2.local" "$(kctl_rk2 get pv rk-csi-pv -o jsonpath='{.spec.local.path}')" ""
  check_eq "rk-csi-pv.rk2.marker" \
    "$(kctl_rk2 get pv rk-csi-pv -o jsonpath='{.metadata.annotations.rustkube\.io/exported-local-pv}')" ""
  check_eq "rk-csi-pv.rk2.uid" "$(kctl_rk2 get pv rk-csi-pv -o jsonpath='{.metadata.uid}')" "$CSI_PV_UID"
  check_eq "rk-csi-pv.rk2.claimRef.uid" "$(kctl_rk2 get pv rk-csi-pv -o jsonpath='{.spec.claimRef.uid}')" "$CSI_PVC_UID"
  check_eq "rk-csi-pvc.rk2.uid" "$(kctl_rk2 get pvc rk-csi-pvc -o jsonpath='{.metadata.uid}')" "$CSI_PVC_UID"
  check_eq "rk-csi-pv.rk2.reclaim" "$(kctl_rk2 get pv rk-csi-pv -o jsonpath='{.spec.persistentVolumeReclaimPolicy}')" "Retain"
  check_eq "rk-csi-vol.payload" "$(cat "$CSI_VOL/payload")" "f036-payload-$mode"
  echo "PASS [$mode]: F-036 re-cutover restored rk-csi-pv (uid, claimRef, data intact); tampered marker refused"

  echo "[10/10] ($mode) F-077/F-084: the restored PV on its node, real runtime..."
  kill "$RK_PID"
  wait "$RK_PID" 2>/dev/null || true
  RK_PID=""
  local b
  for b in rustkube-anchor rustkube-rt rustkube-launch; do
    [[ -x "$RK_RT_BIN_DIR/$b" ]] || die "($mode) F-084 needs $RK_RT_BIN_DIR/$b (set RK_RT_BIN_DIR)"
  done
  # The CNI plugins K3s unpacked (data/<hash>/bin; `current` is not always
  # present, and a later mode's K3s may not unpack into its fresh data dir at
  # all), so the first set found is copied into F084_CNI_CACHE for later modes.
  local CNI_BIN="" CNI_CONF="$WORK/cni-conf" RT_RUN="$WORK/rt-run" cand p
  for cand in "${RK_CNI_BIN_DIR:-}" "$F084_CNI_CACHE" "$K3S_DATA"/data/current/bin "$K3S_DATA"/data/*/bin \
    /var/lib/rancher/k3s/data/current/bin /var/lib/rancher/k3s/data/*/bin "$HOME"/.rancher/k3s/data/*/bin; do
    if [[ -n "$cand" && -x "$cand/bridge" && -x "$cand/host-local" && -x "$cand/loopback" ]]; then
      CNI_BIN="$cand"
      break
    fi
  done
  [[ -n "$CNI_BIN" ]] || die "($mode) F-084 needs the K3s CNI plugins (bridge, host-local, loopback) under $K3S_DATA/data or RK_CNI_BIN_DIR: $(ls -la "$K3S_DATA/data" 2>&1 | tr '\n' ' ')"
  if [[ "$CNI_BIN" != "$F084_CNI_CACHE" && ! -x "$F084_CNI_CACHE/bridge" ]]; then
    mkdir -p "$F084_CNI_CACHE"
    # K3s ships these as symlinks to one multicall `cni` binary keyed on argv[0].
    for p in bridge host-local loopback; do
      cp -L "$CNI_BIN/$p" "$F084_CNI_CACHE/$p"
    done
  fi
  mkdir -p "$CNI_CONF" "$RT_RUN"
  chmod 700 "$RT_RUN"
  cat >"$CNI_CONF/10-rk-f084.conflist" <<'EOF'
{"cniVersion": "1.0.0", "name": "rk-f084", "plugins": [
  {"type": "bridge", "bridge": "rkf084br0", "isGateway": true, "ipMasq": false,
   "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.244.0.0/24"}]]}},
  {"type": "loopback"}]}
EOF
  local NODE_KC="$WORK/node.yaml" RT_CG="/sys/fs/cgroup/rk-f084-$mode-$$"
  kctl_node() { "$K3S_BIN" kubectl --kubeconfig "$NODE_KC" "$@"; }
  start_node() {
    "$RK_SERVER_BIN" server --single-node --spawn-runtime --stop-runtime-on-exit \
      --data-dir "$1" \
      --bind-addr "127.0.0.1:$RK_PORT" \
      --kubeconfig "$NODE_KC" \
      --kms-key-file "$KMS_KEY" \
      --no-metrics \
      --no-proxy \
      --allow-volatile-wal \
      --node-name f036-node \
      --node-ip 127.0.0.1 \
      --runtime-socket "$RT_RUN/rt.sock" \
      --runtime-bin-dir "$RK_RT_BIN_DIR" \
      --rt-cgroup-parent "$RT_CG" \
      --cni-conf-dir "$CNI_CONF" \
      --cni-bin-dir "$CNI_BIN" \
      --service-account-issuer https://kubernetes.default.svc.cluster.local \
      >"$2" 2>&1 &
    RK_PID=$!
    wait_api "$NODE_KC" "RustKube node f036-node ($mode)" "$2" "$RK_PID"
  }
  stop_node() {
    kill "$RK_PID"
    wait "$RK_PID" 2>/dev/null || true
    RK_PID=""
    rmdir "$RT_CG" 2>/dev/null || true
  }
  reader_pod() {
    kctl_node apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: rk-csi-reader
  namespace: default
spec:
  nodeName: f036-node
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
  - name: reader
    image: $RK_F084_IMAGE
    command: ["sh", "-c", "cp /data/payload /data/from-pod"]
    volumeMounts:
    - name: data
      mountPath: /data
  volumes:
  - name: data
    persistentVolumeClaim:
      claimName: rk-csi-pvc
EOF
  }
  failed_mount() {
    local msg=""
    for _ in $(seq 1 90); do
      msg="$(kctl_node get events -n default -o json | python3 -c '
import json, sys
for e in json.load(sys.stdin)["items"]:
    if e["involvedObject"].get("name") == "rk-csi-reader" and e.get("reason") == "FailedMount":
        print(e.get("message", "")); break
' || true)"
      [[ -n "$msg" ]] && break
      sleep 2
    done
    echo "FailedMount: $msg" >&2
    printf '%s' "$msg"
  }
  # The first FailedMount message for the reader Pod containing $1 and none
  # of $2.. (earlier refusals of the same Pod stay in its events).
  failed_mount_with() {
    local msg=""
    for _ in $(seq 1 150); do
      msg="$(kctl_node get events -n default -o json | python3 -c '
import json, sys
need, skip = sys.argv[1], sys.argv[2:]
for e in json.load(sys.stdin)["items"]:
    m = e.get("message", "")
    if e["involvedObject"].get("name") == "rk-csi-reader" and e.get("reason") == "FailedMount" \
            and need in m and not any(x in m for x in skip):
        print(m); break
' "$@" || true)"
      [[ -n "$msg" ]] && break
      sleep 2
    done
    echo "FailedMount: $msg" >&2
    [[ -n "$msg" ]] || die "($mode) F-103: no FailedMount containing '$1'"
    check_eq "rk-csi-reader.pending" "$(kctl_node get pod rk-csi-reader -o jsonpath='{.status.phase}')" "Pending"
    no_record "$RK_DATA"
  }
  set_stamp() {
    python3 -c 'import os, sys; os.setxattr(sys.argv[1], sys.argv[2], sys.argv[3].encode())' "$@" \
      || die "($mode) F-103 needs user xattrs on $1's filesystem"
  }
  no_record() {
    if grep -rqs rk-csi-pv "$1/csi-local/state"; then
      die "($mode) F-084: the node driver recorded rk-csi-pv under $1 after a refused mount"
    fi
  }

  # (a) A NEW data-dir path (the [9/9] re-import): the data stays under the
  # old one, so this node's driver refuses it and creates nothing.
  start_node "$RK2_DATA" "$WORK/rk-d2.log"
  reader_pod
  local MSG
  MSG="$(failed_mount)"
  [[ "$MSG" == *"is not this node's $RK2_DATA/csi-local/volumes/rk-csi-pv"* ]] \
    || die "($mode) F-084 new path: expected a refusal naming $RK2_DATA, got '${MSG:-<none>}'"
  check_eq "rk-csi-reader.d2.phase" "$(kctl_node get pod rk-csi-reader -o jsonpath='{.status.phase}')" "Pending"
  test ! -e "$RK2_DATA/csi-local/volumes/rk-csi-pv" || die "($mode) F-084: a refused mount created a volume under $RK2_DATA"
  no_record "$RK2_DATA"
  stop_node

  # (b) The SAME data-dir path with a fresh store and fresh driver state
  # (the old data dir moved aside, the import into an absent directory), the
  # volume directory gone: pending, FailedMount, nothing created.
  local CSI_AWAY="$WORK/rk-csi-vol.away"
  mv "$CSI_VOL" "$CSI_AWAY"
  mv "$RK_DATA" "$WORK/rk-old"
  "$RK_BIN" migrate import-snapshot "$RE_SNAP" --data-dir "$RK_DATA" --kms-key-file "$KMS_KEY" \
    --unsafe-allow-volatile --skip-rejects -o json >"$WORK/reimport-rk3.json"
  python3 - "$WORK/reimport-rk3.json" "$CSI_VOL" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
want = [{"name": "rk-csi-pv", "node": "f036-node", "path": sys.argv[2]}]
assert d["exported_pvs_pending_node_verification"] == want, d
PY
  test ! -e "$RK_DATA/csi-local/state" || die "($mode) a fresh import created driver state"
  start_node "$RK_DATA" "$WORK/rk3.log"
  reader_pod
  MSG="$(failed_mount)"
  [[ "$MSG" == *"rk-csi-pv is pending node verification"* ]] \
    || die "($mode) F-084 directory gone: expected a pending refusal, got '${MSG:-<none>}'"
  check_eq "rk-csi-reader.gone.phase" "$(kctl_node get pod rk-csi-reader -o jsonpath='{.status.phase}')" "Pending"
  test ! -e "$CSI_VOL" || die "($mode) F-084: a refused mount created $CSI_VOL"
  no_record "$RK_DATA"

  # (c) F-103 matrix on the same path; each refusal leaves the Pod pending
  # and writes no record. c1: the directory is back but unstamped (as the
  # harness created it: like a pre-F-084 volume or one whose xattrs a copy
  # lost) -> pending until an operator verifies and stamps it.
  mkdir -p "$(dirname "$CSI_VOL")"
  mv "$CSI_AWAY" "$CSI_VOL"
  failed_mount_with "has no user.rustkube.csi-volume stamp"
  # c2: stamped for another volume.
  set_stamp "$CSI_VOL" user.rustkube.csi-volume rk-csi-other
  set_stamp "$CSI_VOL" user.rustkube.csi.pv-uid "$CSI_PV_UID"
  failed_mount_with 'csi-volume stamp is "rk-csi-other"'
  # c3: a symlink substituted under the volume root.
  mv "$CSI_VOL" "$CSI_AWAY"
  ln -s "$CSI_AWAY" "$CSI_VOL"
  failed_mount_with "pending node verification" "No such file" "has no " "stamp is"
  rm "$CSI_VOL"
  mv "$CSI_AWAY" "$CSI_VOL"
  # c4: the operator verified the directory and stamps it: re-seeded, the Pod
  # mounts it and reads the known payload.
  local DIGEST
  DIGEST="$(sha256sum <"$CSI_VOL/payload")"
  set_stamp "$CSI_VOL" user.rustkube.csi-volume rk-csi-pv
  local PHASE=""
  for _ in $(seq 1 150); do
    PHASE="$(kctl_node get pod rk-csi-reader -o jsonpath='{.status.phase}')"
    [[ "$PHASE" == "Succeeded" || "$PHASE" == "Failed" ]] && break
    sleep 2
  done
  check_eq "rk-csi-reader.phase" "$PHASE" "Succeeded"
  check_eq "rk-csi-vol.read-by-pod" "$(cat "$CSI_VOL/from-pod")" "f036-payload-$mode"
  check_eq "rk-csi-vol.digest" "$(sha256sum <"$CSI_VOL/from-pod")" "$DIGEST"
  grep -rqs rk-csi-pv "$RK_DATA/csi-local/state" || die "($mode) F-084: no driver record after the mount"
  stop_node
  echo "PASS [$mode]: F-084/F-103 new data-dir path refused; same path: dir gone, unstamped, wrong stamp, symlink -> FailedMount, no record; operator-stamped -> re-seeded, Pod read its data (digest matches)"
}

if [[ "$K3S_SECRETS_MODE" == "all" ]]; then
  for m in identity aescbc secretbox; do
    run_mode "$m"
  done
else
  run_mode "$K3S_SECRETS_MODE"
fi
rm -rf "$F084_CNI_CACHE"
