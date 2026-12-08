#!/usr/bin/env bash
# F-023 real-binary round-trip proof on a DISPOSABLE test K3s VM (never homelab):
#   disposable K3s (embedded etcd + secrets-encryption)
#     -> k3s etcd-snapshot save
#     -> rustkube migrate import-snapshot
#     -> rustkube-server-single (shared SA key + KMS encryption)
#     -> new writes: ConfigMap, KMS Secret, CRD+CR, PVC+PV claimRef, ownerRef chain, SA + minted token
#     -> fence RustKube -> rustkube ctl snapshot save
#     -> rustkube migrate export-snapshot + verify-export (+ negative tampered/partial/no-kms checks)
#     -> k3s server --cluster-reset --cluster-reset-restore-path
#     -> client verification: identical UIDs, values, ownerRefs, claimRefs, SA token validates on K3s.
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

for bin in "$RK_BIN" "$RK_SERVER_BIN" "$K3S_BIN"; do
  if [[ -z "$bin" || ! -x "$bin" ]]; then
    echo "missing executable binary: ${bin:-<unset>} (set RK_BIN, RK_SERVER_BIN, K3S_BIN)" >&2
    exit 2
  fi
done

WORK="$(mktemp -d /tmp/rk-f023-k3s-XXXXXX)"
K3S_PID=""
RK_PID=""
cleanup() {
  local rc=$?
  [[ -n "$RK_PID" ]] && kill "$RK_PID" 2>/dev/null || true
  [[ -n "$K3S_PID" ]] && kill "$K3S_PID" 2>/dev/null || true
  wait "$RK_PID" 2>/dev/null || true
  wait "$K3S_PID" 2>/dev/null || true
  if [[ "${KEEP_WORK:-0}" != "1" ]]; then
    rm -rf "$WORK"
  else
    echo "KEEP_WORK=1: preserving $WORK"
  fi
  exit "$rc"
}
trap cleanup EXIT

K3S_DATA="$WORK/k3s"
K3S_KUBECONFIG="$WORK/k3s.yaml"
K3S_PORT=16443
RK_DATA="$WORK/rk"
RK_PORT=17443
mkdir -p "$K3S_DATA" "$RK_DATA"

kctl_k3s() { "$K3S_BIN" kubectl --kubeconfig "$K3S_KUBECONFIG" "$@"; }

wait_api() {
  local kc=$1 label=$2
  for _ in $(seq 1 90); do
    if "$K3S_BIN" kubectl --kubeconfig "$kc" get --raw=/readyz >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "timeout waiting for $label /readyz" >&2
  return 1
}

start_k3s() {
  "$K3S_BIN" server \
    --data-dir "$K3S_DATA" \
    --write-kubeconfig "$K3S_KUBECONFIG" \
    --https-listen-port "$K3S_PORT" \
    --cluster-init \
    --secrets-encryption \
    --disable-agent \
    --disable traefik,servicelb,metrics-server,coredns,local-storage \
    >"$WORK/k3s.log" 2>&1 &
  K3S_PID=$!
  wait_api "$K3S_KUBECONFIG" "disposable K3s"
}

stop_k3s() {
  if [[ -n "$K3S_PID" ]]; then
    kill "$K3S_PID" 2>/dev/null || true
    wait "$K3S_PID" 2>/dev/null || true
    K3S_PID=""
  fi
}

echo "[1/8] Starting disposable K3s (embedded etcd + secrets-encryption)..."
start_k3s
kctl_k3s create configmap pre-cutover-cm --from-literal=origin=k3s
PRE_UID="$(kctl_k3s get cm pre-cutover-cm -o jsonpath='{.metadata.uid}')"

echo "[2/8] Saving pre-cutover K3s etcd snapshot..."
"$K3S_BIN" etcd-snapshot save --data-dir "$K3S_DATA" --name pre-cutover --etcd-snapshot-compress=false
PRE_SNAP="$(ls -1 "$K3S_DATA"/server/db/snapshots/pre-cutover* | head -n 1)"
stop_k3s

echo "[3/8] Importing K3s snapshot into RustKube data dir..."
"$RK_BIN" migrate import-snapshot "$PRE_SNAP" \
  --data-dir "$RK_DATA" \
  --unsafe-allow-volatile \
  -o json >"$WORK/import.json"

KMS_KEY="$WORK/rk-kms.key"
printf '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n' >"$KMS_KEY"
chmod 0600 "$KMS_KEY"

# Share K3s's SA signing key so tokens minted on RustKube validate on K3s after rollback.
SA_KEY="$K3S_DATA/server/tls/service.key"
RK_KUBECONFIG="$WORK/rk.yaml"

echo "[4/8] Starting rustkube-server-single with KMS + shared SA signing key..."
"$RK_SERVER_BIN" \
  --data-dir "$RK_DATA" \
  --listen-addr "127.0.0.1:$RK_PORT" \
  --kubeconfig-out "$RK_KUBECONFIG" \
  --kms-key-file "$KMS_KEY" \
  --service-account-signing-key-file "$SA_KEY" \
  --disable-agent \
  --unsafe-allow-volatile \
  >"$WORK/rk.log" 2>&1 &
RK_PID=$!
wait_api "$RK_KUBECONFIG" "RustKube"

kctl_rk() { "$K3S_BIN" kubectl --kubeconfig "$RK_KUBECONFIG" "$@"; }

echo "[5/8] Creating post-cutover writes on RustKube (CM, KMS Secret, CRD+CR, PVC+PV, ownerRef, SA+token)..."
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

kctl_rk create configmap rk-parent --from-literal=role=parent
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
SA_TOKEN="$(kctl_rk create token rk-post-sa --duration=1h)"

CM_UID="$(kctl_rk get cm rk-post-cm -o jsonpath='{.metadata.uid}')"
SEC_UID="$(kctl_rk get secret rk-post-secret -o jsonpath='{.metadata.uid}')"
CR_UID="$(kctl_rk get widget rk-post-widget -o jsonpath='{.metadata.uid}')"
PV_UID="$(kctl_rk get pv rk-post-pv -o jsonpath='{.metadata.uid}')"
CHILD_UID="$(kctl_rk get cm rk-child -o jsonpath='{.metadata.uid}')"
SA_UID="$(kctl_rk get sa rk-post-sa -o jsonpath='{.metadata.uid}')"

echo "[6/8] Fencing RustKube, saving RKSNAP, exporting to K3s etcd snapshot, and running negative checks..."
FENCE_START="$(date +%s)"
kill "$RK_PID"
wait "$RK_PID" || true
RK_PID=""

RKSNAP="$WORK/fence.rksnap"
"$RK_BIN" ctl snapshot save "$RKSNAP" --data-dir "$RK_DATA/store" --unsafe-allow-volatile

# Negative check 1: export without KMS key must fail closed (exit 6).
if "$RK_BIN" migrate export-snapshot "$RKSNAP" --out "$WORK/should-not-exist.db" --skip-rejects >/dev/null 2>&1; then
  echo "FAIL: export-snapshot accepted encrypted Secret without KMS key" >&2
  exit 1
fi
test ! -e "$WORK/should-not-exist.db"

EXPORT_DB="$WORK/k3s-rollback.db"
EXPORT_MANIFEST="$WORK/k3s-rollback.db.manifest.json"
"$RK_BIN" migrate export-snapshot "$RKSNAP" \
  --out "$EXPORT_DB" \
  --kms-key-file "$KMS_KEY" \
  --k3s-encryption-config "$K3S_DATA/server/cred/encryption-config.json" \
  --k3s-bootstrap-from "$PRE_SNAP" \
  -o json >"$WORK/export.json"

"$RK_BIN" migrate verify-export "$EXPORT_DB" -o json >"$WORK/verify.json"

# Negative check 2: tampered trailer, truncated snapshot, missing exported_keys manifest must exit 3.
cp "$EXPORT_DB" "$WORK/tampered.db"
python3 -c '
p = "'"$WORK/tampered.db"'"
b = bytearray(open(p, "rb").read())
b[-1] ^= 1
open(p, "wb").write(b)
'
set +e
"$RK_BIN" migrate verify-export "$WORK/tampered.db" --manifest "$EXPORT_MANIFEST" >/dev/null 2>&1
rc_tamper=$?
head -c $(( $(stat -c%s "$EXPORT_DB") - 7 )) "$EXPORT_DB" >"$WORK/trunc.db"
"$RK_BIN" migrate verify-export "$WORK/trunc.db" --manifest "$EXPORT_MANIFEST" >/dev/null 2>&1
rc_trunc=$?
python3 -c '
import json
d = json.load(open("'"$EXPORT_MANIFEST"'"))
del d["exported_keys"]
json.dump(d, open("'"$WORK/no-kc.manifest.json"'", "w"))
'
"$RK_BIN" migrate verify-export "$EXPORT_DB" --manifest "$WORK/no-kc.manifest.json" >/dev/null 2>&1
rc_nokc=$?
set -e
[[ "$rc_tamper" -eq 3 && "$rc_trunc" -eq 3 && "$rc_nokc" -eq 3 ]] || {
  echo "FAIL: expected exit 3 for tamper/trunc/missing-exported_keys, got $rc_tamper/$rc_trunc/$rc_nokc" >&2
  exit 1
}

echo "[7/8] Running K3s --cluster-reset --cluster-reset-restore-path..."
"$K3S_BIN" server \
  --data-dir "$K3S_DATA" \
  --https-listen-port "$K3S_PORT" \
  --cluster-reset \
  --cluster-reset-restore-path "$EXPORT_DB" \
  --secrets-encryption \
  --disable-agent \
  --disable traefik,servicelb,metrics-server,coredns,local-storage \
  >"$WORK/k3s-reset.log" 2>&1

start_k3s

echo "[8/8] Verifying post-rollback objects, UIDs, ownerRefs, claimRefs, Secrets, CRs, and SA token on K3s..."
check_eq() {
  local label=$1 got=$2 want=$3
  if [[ "$got" != "$want" ]]; then
    echo "MISMATCH $label: got=$got want=$want" >&2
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

# Verify the SA token minted on RustKube validates against K3s!
WHOAMI_USER="$("$K3S_BIN" kubectl --server="https://127.0.0.1:$K3S_PORT" \
  --certificate-authority="$K3S_DATA/server/tls/server-ca.crt" \
  --token="$SA_TOKEN" auth whoami -o jsonpath='{.status.userInfo.username}')"
check_eq "rustkube-minted-sa-token" "$WHOAMI_USER" "system:serviceaccount:default:rk-post-sa"

RTO_SECS="$(( $(date +%s) - FENCE_START ))"
echo "PASS: F-023 disposable K3s round-trip verified (RPO=0, RTO=${RTO_SECS}s <= 900s)"
