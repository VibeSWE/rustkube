#!/usr/bin/env bash
# served-reachability (definition of done): the shipped release server answers discovery and real requests,
# including the features new in this RC (NetworkPolicy default on, SA legacy token Secrets, ClusterRole
# aggregation, PVC expansion). Usage: served-checks.sh <bin-dir> <out-dir>
# Every check prints PASS/FAIL into checks.txt; a FAIL is a reported gap, never a silent skip.
set -uo pipefail
B=$1; O=$2; D=$(mktemp -d); mkdir -p "$O"
"$B/rustkube" --version | tee "$O/version.txt"
"$B/rustkube" server --single-node --data-dir "$D/data" --bind-addr 127.0.0.1:16443 \
  --node-name rk-served --fake-runtime --no-proxy > "$O/server.log" 2>&1 &
SP=$!; KC=$D/data/admin.kubeconfig; ok=0
for i in $(seq 1 180); do
  if [ -s "$KC" ] && [ "$(kubectl --kubeconfig "$KC" get --raw /readyz 2>/dev/null)" = ok ]; then ok=1; break; fi
  kill -0 "$SP" 2>/dev/null || { echo "server exited early"; break; }
  sleep 1
done
echo "readyz_ok=$ok after ${i}s" | tee "$O/checks.txt"
[ "$ok" = 1 ] || { tail -50 "$O/server.log"; exit 1; }
K=(kubectl --kubeconfig "$KC"); rc=0; NS=served-check
chk() { local n=$1; shift; if "$@" > "$O/$n.out" 2>&1; then echo "PASS $n" | tee -a "$O/checks.txt"; else echo "FAIL $n" | tee -a "$O/checks.txt"; rc=1; fi; }
# waitfor <secs> <cmd...>: retry the command every second until it succeeds.
waitfor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" && return 0; sleep 1; done; "$@"; }

# --- discovery + basic CRUD ---
chk version "${K[@]}" version -o json
chk raw-version "${K[@]}" get --raw /version
chk api-versions "${K[@]}" api-versions
chk api-resources "${K[@]}" api-resources
chk openapi-v3 "${K[@]}" get --raw /openapi/v3
chk namespace-create "${K[@]}" create namespace "$NS"
chk configmap-create "${K[@]}" -n "$NS" create configmap probe --from-literal=k=v
chk configmap-read bash -c '[ "$("$@" -n served-check get configmap probe -o jsonpath={.data.k})" = v ]' _ "${K[@]}"
chk configmap-list "${K[@]}" -n "$NS" get configmaps -o name
chk configmap-delete "${K[@]}" -n "$NS" delete configmap probe --wait=true
chk node-listed "${K[@]}" get nodes -o wide

# --- NetworkPolicy (native, default on): create / get / delete ---
cat > "$D/np.yaml" <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: probe-deny, namespace: served-check}
spec:
  podSelector: {matchLabels: {app: probe}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {matchLabels: {role: client}}}], ports: [{protocol: TCP, port: 80}]}]
EOF
chk netpol-create "${K[@]}" apply -f "$D/np.yaml"
chk netpol-get bash -c '[ "$("$@" -n served-check get networkpolicy probe-deny -o jsonpath={.spec.ingress[0].ports[0].port})" = 80 ]' _ "${K[@]}"
chk netpol-delete "${K[@]}" -n "$NS" delete networkpolicy probe-deny --wait=true

# --- ServiceAccount + legacy token Secret filled by the controller, used, then revoked ---
chk sa-create "${K[@]}" -n "$NS" create serviceaccount probe-sa
cat > "$D/tok.yaml" <<'EOF'
apiVersion: v1
kind: Secret
metadata: {name: probe-sa-token, namespace: served-check, annotations: {kubernetes.io/service-account.name: probe-sa}}
type: kubernetes.io/service-account-token
EOF
chk sa-token-secret-create "${K[@]}" apply -f "$D/tok.yaml"
tokfilled() { [ -n "$("${K[@]}" -n "$NS" get secret probe-sa-token -o jsonpath='{.data.token}' 2>/dev/null)" ]; }
chk sa-token-filled-by-controller waitfor 60 tokfilled
TOK=$("${K[@]}" -n "$NS" get secret probe-sa-token -o jsonpath='{.data.token}' 2>/dev/null | base64 -d 2>/dev/null)
SRV=$("${K[@]}" config view --raw -o jsonpath='{.clusters[0].cluster.server}')
"${K[@]}" config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$D/ca.crt" 2>/dev/null
T=(kubectl --kubeconfig /dev/null --server "$SRV" --certificate-authority "$D/ca.crt" --token "$TOK")
chk sa-token-whoami bash -c 'out=$("$@" auth whoami -o jsonpath={.status.userInfo.username}) && echo "$out" && [ "$out" = system:serviceaccount:served-check:probe-sa ]' _ "${T[@]}"
chk sa-delete "${K[@]}" -n "$NS" delete serviceaccount probe-sa --wait=true
rejected() { out=$("${T[@]}" auth whoami 2>&1); echo "$out" | grep -qiE 'unauthori[sz]ed|401'; }
chk sa-token-rejected-after-sa-delete waitfor 60 rejected

# --- ClusterRole aggregation ---
cat > "$D/agg.yaml" <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: probe-agg}
aggregationRule:
  clusterRoleSelectors: [{matchLabels: {rbac.served-check.io/aggregate-to-probe: "true"}}]
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: probe-src, labels: {rbac.served-check.io/aggregate-to-probe: "true"}}
rules: [{apiGroups: [""], resources: [configmaps], verbs: [get, list]}]
EOF
chk clusterrole-agg-create "${K[@]}" apply -f "$D/agg.yaml"
aggd() { "${K[@]}" get clusterrole probe-agg -o jsonpath='{.rules[*].resources}' 2>/dev/null | grep -q configmaps; }
chk clusterrole-aggregated-rules waitfor 60 aggd
chk clusterrole-agg-delete "${K[@]}" delete clusterrole probe-agg probe-src --wait=true

# --- PVC expansion on an allowVolumeExpansion StorageClass (API level; pre-bound PV, no provisioner) ---
cat > "$D/pvc.yaml" <<'EOF'
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: probe-expand}
provisioner: served-check.io/none
allowVolumeExpansion: true
volumeBindingMode: Immediate
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: probe-pv}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: probe-expand
  hostPath: {path: /tmp/served-check-pv}
  claimRef: {namespace: served-check, name: probe-pvc}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: probe-pvc, namespace: served-check}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: probe-expand
  volumeName: probe-pv
  resources: {requests: {storage: 1Gi}}
EOF
chk pvc-sc-pv-create "${K[@]}" apply -f "$D/pvc.yaml"
bound() { [ "$("${K[@]}" -n "$NS" get pvc probe-pvc -o jsonpath='{.status.phase}' 2>/dev/null)" = Bound ]; }
chk pvc-bound waitfor 60 bound
chk pvc-expand-accepted "${K[@]}" -n "$NS" patch pvc probe-pvc --type merge -p '{"spec":{"resources":{"requests":{"storage":"2Gi"}}}}'
chk pvc-expand-persisted bash -c '[ "$("$@" -n served-check get pvc probe-pvc -o jsonpath={.spec.resources.requests.storage})" = 2Gi ]' _ "${K[@]}"
chk pvc-cleanup "${K[@]}" delete -f "$D/pvc.yaml" --wait=false

echo "api-resources: $(grep -vc '^NAME' "$O/api-resources.out")  api-versions: $(wc -l < "$O/api-versions.out")" | tee -a "$O/checks.txt"
echo "GAPS (FAIL lines): $(grep -c '^FAIL' "$O/checks.txt")" | tee -a "$O/checks.txt"
kill -TERM "$SP"; wait "$SP"; echo "server exit=$?" | tee -a "$O/checks.txt"
exit $rc
