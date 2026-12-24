#!/usr/bin/env bash
# Launch an isolated RustKube browser-worker sandbox control plane + Bun gateway.
# Never touches production ports (:6443/:10250/:10260), /var/lib/rustkube, or VNI 3001.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

: "${RK_STATE_DIR:?Set RK_STATE_DIR to an isolated sandbox directory (never /var/lib/rustkube)}"
: "${RK_GUEST_ASSETS_DIR:?Set RK_GUEST_ASSETS_DIR containing rustkube.gz, cni-plugins.tgz, alpine-oci-cache.tgz}"
: "${RK_UNK_DIST:?Set RK_UNK_DIST to unkernel/dist directory}"
: "${RK_ALPINE_EROFS:?Set RK_ALPINE_EROFS to alpine.erofs path}"
: "${RK_TS_API_KEY_FILE:?Set RK_TS_API_KEY_FILE to a Tailscale API key file}"

export RK_CP_BIND_HOST="${RK_CP_BIND_HOST:-127.0.0.1}"
export RK_CP_PORT="${RK_CP_PORT:-27443}"
export RK_CP_METRICS_PORT="${RK_CP_METRICS_PORT:-27260}"
export RK_VXLAN_VNI="${RK_VXLAN_VNI:-3099}"
export RK_VXLAN_PORT="${RK_VXLAN_PORT:-8499}"
export RK_CP_URL="${RK_CP_URL:-https://${RK_CP_BIND_HOST}:${RK_CP_PORT}}"
export RK_ALLOWED_USERS="${RK_ALLOWED_USERS:-}"
export PORT="${PORT:-18795}"

if [ "$RK_CP_PORT" = "6443" ] || [ "$RK_STATE_DIR" = "/var/lib/rustkube" ]; then
  echo "Refusing to run sandbox against production port 6443 or /var/lib/rustkube" >&2
  exit 1
fi

CP_DIR="${RK_STATE_DIR}/cp-browser"
export RK_KUBECONFIG="${CP_DIR}/admin.kubeconfig"
export RK_CA_CERT_PATH="${CP_DIR}/pki/ca.crt"
mkdir -p "$CP_DIR"

if [ ! -f "${CP_DIR}/bootstrap.token" ]; then
  printf 'brwsr1.%s\n' "$(openssl rand -hex 8)" > "${CP_DIR}/bootstrap.token"
  chmod 600 "${CP_DIR}/bootstrap.token"
fi

if ! curl -skf --max-time 2 "${RK_CP_URL}/readyz" >/dev/null 2>&1; then
  echo "[sandbox] starting isolated rustkube server on ${RK_CP_BIND_HOST}:${RK_CP_PORT}..."
  /usr/local/bin/rustkube server \
    --disable-agent --no-default-cni --no-coredns \
    --data-dir "$CP_DIR" \
    --bind-addr "${RK_CP_BIND_HOST}:${RK_CP_PORT}" \
    --advertise-host "${RK_CP_BIND_HOST}" \
    --metrics-bind-addr "127.0.0.1:${RK_CP_METRICS_PORT}" \
    --pod-cidr 10.244.0.0/16 \
    --service-cidr 10.96.0.0/16 \
    --pod-network-backend vxlan \
    --vxlan-vni "${RK_VXLAN_VNI}" \
    --vxlan-port "${RK_VXLAN_PORT}" \
    --network-policy native \
    --wal-segment-mib 4 --wal-slots 2 --wal-fdatasync --allow-volatile-wal \
    --bootstrap-token-file "${CP_DIR}/bootstrap.token" \
    --auto-approve-serving-renewals \
    >"${CP_DIR}/server.log" 2>&1 &
  for _ in $(seq 1 40); do
    curl -skf --max-time 2 "${RK_CP_URL}/readyz" >/dev/null 2>&1 && break
    sleep 0.5
  done
fi

WORKER_TOKEN_FILE="${CP_DIR}/burst-worker.token"
if [ ! -f "$WORKER_TOKEN_FILE" ]; then
  openssl rand -hex 24 > "$WORKER_TOKEN_FILE"
  chmod 600 "$WORKER_TOKEN_FILE"
fi
export RK_WORKER_TOKEN_FILE="$WORKER_TOKEN_FILE"

kubectl --kubeconfig="$RK_KUBECONFIG" create secret generic burst-worker-auth \
  --from-file=token="$WORKER_TOKEN_FILE" \
  --dry-run=client -o yaml | kubectl --kubeconfig="$RK_KUBECONFIG" apply -f -

kubectl --kubeconfig="$RK_KUBECONFIG" apply -f "${SCRIPT_DIR}/phone-monitor.yaml"
kubectl --kubeconfig="$RK_KUBECONFIG" apply -f "${SCRIPT_DIR}/burst-worker.yaml"

exec bun run "${SCRIPT_DIR}/server.ts"
