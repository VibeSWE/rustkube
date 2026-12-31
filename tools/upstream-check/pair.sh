#!/usr/bin/env bash
# Inside a disposable Linux VM only. Run from a directory with the release
# binaries (rustkube, kube-apiserver, etcd). No host kubeconfig is used.
set -euo pipefail
[[ ${DISPOSABLE_GUEST:-} == 1 && $# == 1 ]] || { echo 'DISPOSABLE_GUEST=1 pair.sh OUTPUT.json' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
./kube-apiserver --version | grep -Fx "Kubernetes v1.38.0"
tmp=$(mktemp -d)
pids=()
cleanup() {
    # Keep etcd available while the API server runs its shutdown hooks.
    for ((i=${#pids[@]}-1; i>=0; i--)); do
        p=${pids[i]}
        kill "$p" 2>/dev/null || true
        wait "$p" || true
    done
    rm -rf -- "$tmp"
}
trap cleanup EXIT
pki=$tmp/pki
./rustkube ha-pki --out "$pki" --voters 1
openssl pkey -in "$pki/sa.key" -pubout -out "$tmp/sa.pub"
./etcd --data-dir="$tmp/etcd" --listen-client-urls=http://127.0.0.1:22379 \
    --advertise-client-urls=http://127.0.0.1:22379 --listen-peer-urls=http://127.0.0.1:22380 \
    --initial-advertise-peer-urls=http://127.0.0.1:22380 --initial-cluster=default=http://127.0.0.1:22380 >"$tmp/etcd.log" 2>&1 &
pids+=($!)
./kube-apiserver --bind-address=127.0.0.1 --secure-port=26443 --advertise-address="$(hostname -I | cut -d" " -f1)" \
    --etcd-servers=http://127.0.0.1:22379 --service-cluster-ip-range=10.96.0.0/12 \
    --client-ca-file="$pki/ca.crt" --tls-cert-file="$pki/apiserver.crt" --tls-private-key-file="$pki/apiserver.key" \
    --service-account-issuer=https://kubernetes.default.svc --service-account-key-file="$tmp/sa.pub" \
    --service-account-signing-key-file="$pki/sa.key" --authorization-mode=RBAC --allow-privileged=true >"$tmp/up.log" 2>&1 &
pids+=($!)
./rustkube server --disable-agent --no-metrics --bind-addr 127.0.0.1:26444 \
    --data-dir "$tmp/data" --pki-dir "$pki" --wal-fdatasync --allow-volatile-wal >"$tmp/rk.log" 2>&1 &
pids+=($!)
for port in 26443 26444; do
    curl --silent --show-error --retry 8 --retry-connrefused --retry-max-time 90 --fail \
        --cacert "$pki/ca.crt" --cert "$pki/admin.crt" --key "$pki/admin.key" \
        "https://127.0.0.1:$port/readyz" || { tail -n 6 "$tmp"/*.log; exit 1; }
done
python3 -I "$here/compare.py" "$pki" "$1"
# Optional chart matrix requires ./helm3 and PyYAML with libyaml.
if [[ -n ${CHART_REPORT:-} ]]; then
    python3 -I "$here/charts.py" "$pki" "$CHART_REPORT"
fi
