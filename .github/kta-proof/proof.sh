#!/usr/bin/env bash
# kta-proof.sh <bin-dir> <out-dir>: KUBELET-TOKEN-AUTHN on release bytes. Root on one runner: three booted nspawn nodes
# rkn1..rkn3 (tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh, 10.77.0.11-13), FRESH 3-voter HA (`server --ha-cluster
# --disable-agent` via `rustkube install-service`, shared `ha-pki`, one bootstrap token) and two joined workers:
#   rkn2  bootstrap-token agent (--server/--ca-cert/--bootstrap-token): the kubelet endpoint on its DEFAULT port
#         (ephemeral, published in Node.status.daemonEndpoints.kubeletEndpoint)                       leg "default"
#   rkn3  --bootstrap-kubeconfig agent with the explicit endpoint configuration it requires
#         (--kubelet-port 10250 --client-ca-file)                                                     leg "kubeconfig"
# Every request goes from the runner straight to https://<node-ip>:<kubelet port> (curl -k: the authn/authz path is
# under test, not the serving cert). Per leg:
#   [KUBELET-TOKEN-AUTHN]   kta_<leg>_metrics_resource_token / kta_<leg>_stats_summary_token: a ServiceAccount bound to a
#                           ClusterRole with nodes/metrics + nodes/stats get, projected token (kubectl create token) as a
#                           Bearer: 200 (NEG bytes refuse bearer tokens: 401).
#   [KTA-SECURITY-SIGNOFF]  must refuse on BOTH sides: no credentials 401; garbage JWT 401; tampered JWT (payload sub
#                           edited, signature kept) 401; Basic auth 401; token of an SA with no RBAC 403; the metrics SA
#                           POSTing /run and /exec (nodes/proxy create) 403; an SA deleted after its first successful
#                           scrape: 401 within 150 s (token cache TTL 2m + slack), seconds to refusal recorded.
#                           On bytes whose token scrape did not return 200 (NEG) a refusal is 401 or 403 (no token
#                           authn at all); on bytes that authenticate tokens the exact code is required.
#   INFO (POS evidence)     a client cert CN=kube-apiserver-kubelet-client (minted from the ha-pki CA) still gets 200
#                           on /metrics/resource, and reaches /configz (system:kubelet-api-admin).
# Exit 0 after the cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -euo pipefail
B=$1; O=$2
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/params.env"
NODES=(rkn1 rkn2 rkn3); IPS=(10.77.0.11 10.77.0.12 10.77.0.13)
IC="1=${IPS[0]}:2380,2=${IPS[1]}:2380,3=${IPS[2]}:2380"
W=/var/tmp/rk-kta; rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
declare -A TAG=()
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/kta.log"; }
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
in_node() { echo "[$1] $2" >>"$O/commands.txt"; ssh -o BatchMode=yes -o ConnectTimeout=10 "$1" 'sudo -n bash -euo pipefail -s' <<<"$2"; }
root() { echo "/var/lib/machines/$1"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
RK_KC=$W/rk.yaml
rk() { "$W/kubectl" --kubeconfig "$RK_KC" --request-timeout=20s "$@"; }
cleanup() { rc=$?
  for m in "${NODES[@]}"; do
    in_node "$m" "journalctl -u rustkube.service --no-pager | tail -c 300000" >"$O/$m-voter.log" 2>&1 || true
    in_node "$m" "journalctl -u rustkube-agent.service -u rustkube-agent-rt.service --no-pager | tail -c 300000" >"$O/$m-agent.log" 2>&1 || true
  done
  [ -s "$RK_KC" ] && rk get nodes,pods -A -o wide >"$O/rk-objects.txt" 2>&1
  rm -f "$RK_KC" "$W"/*.token "$W"/pki/*.key 2>/dev/null; exit $rc; }
trap cleanup EXIT

# ------------------------------------------------------------------------------------------------- venue
log "[0] nspawn venue (3 nodes), bytes $(sha256sum "$B/rustkube" | cut -c1-16)"
env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash "$REPO/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh" >"$O/nspawn-setup.log" 2>&1 || true
grep -q '^SETUP_NSPAWN_OK' "$O/nspawn-setup.log" || die "nspawn venue: $(grep -m1 VENUE_BROKEN "$O/nspawn-setup.log" || tail -n 1 "$O/nspawn-setup.log")"
curl -fsSLo "$W/kubectl" "$KUBECTL_URL"; echo "$KUBECTL_SHA256  $W/kubectl" | sha256sum -c --quiet - || die "kubectl sha"; chmod 0755 "$W/kubectl"
curl -fsSLo "$W/cni.tgz" https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz
"$B/rustkube" ha-pki --out "$W/pki" --voters 1,2,3 --san "${IPS[0]}" --san "${IPS[1]}" --san "${IPS[2]}" --san rkn1 --san rkn2 --san rkn3 \
  >"$O/ha-pki.log" 2>&1 || die "ha-pki: $(tail -3 "$O/ha-pki.log")"
ls -l "$W/pki" >"$O/ha-pki-files.txt" 2>&1 || true
BT=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'); BT="${BT:0:6}.${BT:6:16}"
(umask 077; printf '# rk-kta\n%s\n' "$BT" >"$W/bootstrap-tokens")
for i in 0 1 2; do m=${NODES[$i]}; R=$(root "$m")
  install -D -m 0755 "$B/rustkube" "$R/usr/local/bin/rustkube"
  for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$R/usr/local/bin/$a"; done
  install -D -m 0755 "$W/kubectl" "$R/usr/local/bin/kubectl"
  install -d -m 0755 "$R/opt/rk-cni/bin"; tar -xzf "$W/cni.tgz" -C "$R/opt/rk-cni/bin"
  install -d -m 0700 "$R/etc/rustkube"; rm -rf "${R:?}/etc/rustkube/pki"; cp -a "$W/pki" "$R/etc/rustkube/pki"; chmod 0700 "$R/etc/rustkube/pki"
  install -m 0600 "$W/bootstrap-tokens" "$R/etc/rustkube/bootstrap-tokens"
  cat >"$R/etc/rustkube/config.yaml" <<EOC
ha-cluster: true
disable-agent: true
node-id: $((i + 1))
node-name: cp-$m
initial-cluster: "$IC"
data-dir: /var/lib/rustkube
pki-dir: /etc/rustkube/pki
bind-addr: 0.0.0.0:6443
advertise-host: ${IPS[$i]}
bootstrap-token-file: /etc/rustkube/bootstrap-tokens
service-cidr: 10.43.0.0/16
cluster-dns: 10.43.0.10
pod-cidr: 10.42.0.0/16
EOC
  in_node "$m" "command -v conntrack >/dev/null || apt-get install -y -q conntrack >/dev/null 2>&1 || true
    command -v nft >/dev/null || apt-get install -y -q nftables >/dev/null; command -v iptables-save >/dev/null || apt-get install -y -q iptables >/dev/null
    mount --make-rshared / || true" || die "node packages $m"
done

# ------------------------------------------------------------------------------------------------- voters
log "[1] fresh 3-voter HA: install-service on every host"
for m in "${NODES[@]}"; do in_node "$m" "rustkube install-service" >"$O/$m-install-service.log" 2>&1 || { cat "$O/$m-install-service.log"; die "install-service $m"; }; done
voter_ready() { in_node "$1" "test -s /var/lib/rustkube/admin.kubeconfig && kubectl --kubeconfig /var/lib/rustkube/admin.kubeconfig --server https://$2:6443 --request-timeout=5s get --raw /readyz" >/dev/null 2>&1; }
for i in 0 1 2; do until_true 400 voter_ready "${NODES[$i]}" "${IPS[$i]}" || die "voter ${NODES[$i]} /readyz"; done
cp "$(root rkn1)/var/lib/rustkube/admin.kubeconfig" "$RK_KC"; chmod 0600 "$RK_KC"
rk config set-cluster "$(rk config view -o 'jsonpath={.contexts[0].context.cluster}')" --server="https://${IPS[0]}:6443" >/dev/null
until_true 120 rk get --raw /readyz || die "admin kubeconfig from the runner"
set +e
roles=$(for ip in "${IPS[@]}"; do rk --server "https://$ip:6443" get --raw /raft/status 2>/dev/null | python3 -I -c 'import json,sys
try: d = json.load(sys.stdin); print(d.get("role", "?"))
except ValueError: print("?")'; done | tr '\n' ' ')
note "raft roles: $roles"

# ------------------------------------------------------------------------------------------------- workers
log "[2] workers: rkn2 bootstrap-token agent (default endpoint port), rkn3 --bootstrap-kubeconfig agent (--kubelet-port 10250 --client-ca-file)"
for i in 1 2; do m=${NODES[$i]}; R=$(root "$m")
  if [ "$m" = rkn2 ]; then
    args="--server https://${IPS[$i]}:6443 --ca-cert /etc/rustkube/pki/ca.crt --bootstrap-token $BT --node-name $m --node-ip ${IPS[$i]} --cni-bin-dir /opt/rk-cni/bin"
  else
    python3 -I - "${IPS[$i]}" "$W/pki/ca.crt" "$BT" >"$R/etc/rustkube/bootstrap.kubeconfig" <<'PY'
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
    args="--bootstrap-kubeconfig /etc/rustkube/bootstrap.kubeconfig --node-name $m --node-ip ${IPS[$i]} --kubelet-port 10250 --client-ca-file /etc/rustkube/pki/ca.crt --cni-bin-dir /opt/rk-cni/bin"
  fi
  printf 'RUSTKUBE_AGENT_ARGS="%s"\n' "$args" >"$R/etc/rustkube/rustkube.env"; chmod 0600 "$R/etc/rustkube/rustkube.env"
  # Units from install-service --agent (written to a temp dir: this host already runs the voter unit), started with an
  # explicit ExecStart drop-in carrying the leg's agent flags.
  in_node "$m" "echo unused | install -m 0600 /dev/stdin /etc/rustkube/join-token; T=\$(mktemp -d)
    rustkube install-service --agent --join https://${IPS[$i]}:6443 --unit-dir \$T --no-start >/dev/null 2>&1 || true
    test -s \$T/rustkube-agent.service && test -s \$T/rustkube-agent-rt.service
    install -m 0644 \$T/rustkube-agent.service \$T/rustkube-agent-rt.service /etc/systemd/system/
    install -d /etc/systemd/system/rustkube-agent.service.d
    printf '%s\n' '[Service]' 'EnvironmentFile=/etc/rustkube/rustkube.env' 'ExecStart=' 'ExecStart=/usr/local/bin/rustkube agent --data-dir /var/lib/rustkube-agent \$RUSTKUBE_AGENT_ARGS' \
      >/etc/systemd/system/rustkube-agent.service.d/rk-kta.conf
    systemctl daemon-reload; systemctl enable --quiet rustkube-agent-rt.service rustkube-agent.service
    systemctl start rustkube-agent-rt.service rustkube-agent.service" >"$O/$m-install-agent.log" 2>&1 || { cat "$O/$m-install-agent.log"; die "agent units $m"; }
done
node_ready() { [ "$(rk get node "$1" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
for m in rkn2 rkn3; do until_true 400 node_ready "$m" || die "worker $m not Ready"; done
declare -A KIP=([default]=${IPS[1]} [kubeconfig]=${IPS[2]}) KNODE=([default]=rkn2 [kubeconfig]=rkn3) KPORT=()
for L in default kubeconfig; do
  p=""; for _ in $(seq 1 60); do p=$(rk get node "${KNODE[$L]}" -o 'jsonpath={.status.daemonEndpoints.kubeletEndpoint.Port}' 2>/dev/null); [ -n "$p" ] && [ "$p" != 0 ] && break; sleep 2; done
  KPORT[$L]=$p; note "leg $L: node ${KNODE[$L]} ${KIP[$L]} kubelet endpoint port '${p:-none}' (daemonEndpoints)"
done
[ "${KPORT[kubeconfig]}" = 10250 ] || note "kubeconfig leg: published port ${KPORT[kubeconfig]:-none}, want 10250"

# ------------------------------------------------------------------------------------------------- RBAC, SAs, tokens, pods
log "[3] RBAC + ServiceAccounts + tokens + one pod per worker"
rk create namespace kta >/dev/null
rk apply -f - >"$O/rbac.txt" 2>&1 <<'YAML'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: kta-node-metrics}
rules: [{apiGroups: [""], resources: [nodes/metrics, nodes/stats], verbs: [get]}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: kta-metrics, namespace: kube-system}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: kta-norbac, namespace: kube-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: kta-node-metrics}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: kta-node-metrics}
subjects:
- {kind: ServiceAccount, name: kta-metrics, namespace: kube-system}
- {kind: ServiceAccount, name: kta-doomed-default, namespace: kube-system}
- {kind: ServiceAccount, name: kta-doomed-kubeconfig, namespace: kube-system}
YAML
[ $? = 0 ] || die "RBAC apply: $(tail -c 300 "$O/rbac.txt")"
for L in default kubeconfig; do rk create serviceaccount "kta-doomed-$L" -n kube-system >/dev/null || die "SA kta-doomed-$L"; done
tok() { rk create token "$1" -n kube-system --duration=3600s 2>>"$O/tokens.err"; }
until_true 60 tok kta-metrics || die "kubectl create token: $(tail -c 300 "$O/tokens.err")"
(umask 077; tok kta-metrics >"$W/metrics.token"; tok kta-norbac >"$W/norbac.token")
[ -s "$W/metrics.token" ] && [ -s "$W/norbac.token" ] || die "tokens"
TAMPERED=$(python3 -I - "$(cat "$W/metrics.token")" <<'PY'
import base64, json, sys
h, p, s = sys.argv[1].split(".")
d = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
d["sub"] = "system:serviceaccount:kube-system:kta-admin-impostor"
print(h + "." + base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).decode().rstrip("=") + "." + s)
PY
)
for L in default kubeconfig; do
  rk apply -f - >>"$O/pods.txt" 2>&1 <<EOP
apiVersion: v1
kind: Pod
metadata: {name: kta-$L, namespace: kta}
spec:
  nodeName: ${KNODE[$L]}
  terminationGracePeriodSeconds: 1
  containers: [{name: c, image: "$POD_IMAGE", command: ["sh", "-c", "exec sleep 1000000"]}]
EOP
done
for _ in $(seq 1 120); do [ "$(rk get pods -n kta -o 'jsonpath={.items[*].status.phase}' 2>/dev/null)" = "Running Running" ] && break; sleep 2; done
note "pods: $(rk get pods -n kta -o wide --no-headers 2>&1 | awk '{print $1":"$3":"$7}' | tr '\n' ' ')"
# kubelet-api-admin client cert (INFO legs): CN=kube-apiserver-kubelet-client, signed by the ha-pki CA (= both client CAs)
CC=""
if [ -s "$W/pki/ca.key" ]; then
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=kube-apiserver-kubelet-client" -keyout "$W/kc.key" -out "$W/kc.csr" >>"$O/cert.log" 2>&1 \
    && printf 'extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n' >"$W/kc.ext" \
    && openssl x509 -req -in "$W/kc.csr" -CA "$W/pki/ca.crt" -CAkey "$W/pki/ca.key" -CAcreateserial -days 1 -extfile "$W/kc.ext" -out "$W/kc.crt" >>"$O/cert.log" 2>&1 \
    && CC=yes
fi

# ------------------------------------------------------------------------------------------------- cases
# r1b: run 49455505655 got 000 for every request on both sides with curl's error discarded; keep each error, and probe
# every kubelet endpoint from the runner and from inside its node (listeners, loopback, node IP) before the cases
code() { echo "--- $(date -u +%T) ${*: -1}" >>"$O/curl.err"; curl -sSk -o "$W/body" -w '%{http_code}' --max-time 15 "$@" 2>>"$O/curl.err" || true; }
# r1c: run 49467169297 showed every request fail in the TLS handshake (server alert internal_error) on both sides: the
# kubelet endpoint has no serving certificate until its kubelet-serving CSR is approved (agent log: serving_csr_pending
# node-serving-<node>-…). Upstream kubelet with serverTLSBootstrap behaves the same, and kube-controller-manager never
# auto-approves kubernetes.io/kubelet-serving. Approve it as an admin would, after recording signer / requester / SANs,
# then wait for the handshake before any case runs.
log "[4a] approve the workers' kubelet-serving CSRs"
for L in default kubeconfig; do
  n=${KNODE[$L]}; csr=""
  for _ in $(seq 1 90); do
    csr=$(rk get csr -o json 2>/dev/null | python3 -I -c 'import json,sys
n=sys.argv[1]
for c in json.load(sys.stdin).get("items",[]):
    s=c.get("spec",{})
    if s.get("signerName")=="kubernetes.io/kubelet-serving" and s.get("username")=="system:node:"+n and not c.get("status",{}).get("certificate"):
        print(c["metadata"]["name"]); break' "$n" || true)
    [ -n "$csr" ] && break; sleep 2
  done
  if [ -z "$csr" ]; then note "leg $L: no pending kubelet-serving CSR for $n (the endpoint may already be serving)"; continue; fi
  rk get csr "$csr" -o yaml >"$O/csr-$n.yaml" 2>&1 || true
  sans=$(rk get csr "$csr" -o 'jsonpath={.spec.request}' 2>/dev/null | base64 -d 2>/dev/null | openssl req -noout -text 2>/dev/null | grep -A1 'Subject Alternative Name' | tail -n 1 | tr -d ' ' || true)
  rk certificate approve "$csr" >>"$O/kta.log" 2>&1 || note "leg $L: approve $csr failed"
  t0=$(date +%s); hs=000
  for _ in $(seq 1 60); do
    hs=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://${KIP[$L]}:${KPORT[$L]}/healthz" 2>/dev/null || true)
    [ "$hs" != 000 ] && break; sleep 2
  done
  note "leg $L: approved $csr (requester system:node:$n, SANs ${sans:-unread}); first TLS answer /healthz=$hs after $(( $(date +%s) - t0 )) s"
done
for L in default kubeconfig; do
  [ -n "${KPORT[$L]}" ] || continue
  { echo "=== leg $L ${KNODE[$L]} ${KIP[$L]}:${KPORT[$L]}"
    curl -vk --max-time 10 -o /dev/null "https://${KIP[$L]}:${KPORT[$L]}/healthz" 2>&1 | tail -n 25
    in_node "${KNODE[$L]}" "ss -ltnp | grep -E ':${KPORT[$L]}\\b|rustkube' || true; curl -sk -o /dev/null -w 'in-node loopback %{http_code}\\n' --max-time 10 https://127.0.0.1:${KPORT[$L]}/healthz || true; curl -sk -o /dev/null -w 'in-node node-ip %{http_code}\\n' --max-time 10 https://${KIP[$L]}:${KPORT[$L]}/healthz || true" 2>&1
  } >>"$O/kubelet-reach.txt" 2>&1
done
note "kubelet reachability: $(grep -E 'Connected to|Connection refused|timed out|in-node|SSL|alert' "$O/kubelet-reach.txt" 2>/dev/null | tr '\n' ' ' | cut -c1-400)"
for L in default kubeconfig; do
  for c in metrics_resource_token stats_summary_token; do TAG[kta_${L}_$c]="[KUBELET-TOKEN-AUTHN]"; done
  for c in no_credentials_401 garbage_jwt_401 tampered_jwt_401 basic_auth_401 norbac_token_403 metrics_sa_run_403 metrics_sa_exec_403 deleted_sa_token_401_within_ttl; do
    TAG[kta_${L}_$c]="[KTA-SECURITY-SIGNOFF]"; done
done
for L in default kubeconfig; do
  U="https://${KIP[$L]}:${KPORT[$L]}"; pfx=kta_$L
  if [ -z "${KPORT[$L]}" ] || [ "${KPORT[$L]}" = 0 ]; then
    for c in "${!TAG[@]}"; do [ "${c#"$pfx"_}" != "$c" ] && case_line "$c" FAIL "setup: no kubelet endpoint port published for ${KNODE[$L]}"; done; continue
  fi
  MT=$(cat "$W/metrics.token")
  c1=$(code -H "Authorization: Bearer $MT" "$U/metrics/resource"); b1=$(head -c 120 "$W/body" | tr '\n' ' ')
  c2=$(code -H "Authorization: Bearer $MT" "$U/stats/summary"); b2=$(head -c 120 "$W/body" | tr '\n' ' ')
  w="leg $L (${KNODE[$L]} $U), SA kube-system/kta-metrics (nodes/metrics + nodes/stats get), projected token"
  [ "$c1" = 200 ] && case_line "${pfx}_metrics_resource_token" PASS "$w: GET /metrics/resource $c1 ($b1)" \
    || case_line "${pfx}_metrics_resource_token" FAIL "$w: GET /metrics/resource $c1 ($b1) (want 200)"
  [ "$c2" = 200 ] && case_line "${pfx}_stats_summary_token" PASS "$w: GET /stats/summary $c2 ($b2)" \
    || case_line "${pfx}_stats_summary_token" FAIL "$w: GET /stats/summary $c2 ($b2) (want 200)"
  TA=no; [ "$c1" = 200 ] && [ "$c2" = 200 ] && TA=yes
  refused() { # <case> <want> <got> <what>: exact code on token-authenticating bytes, else any 401/403
    local ok=no; if [ "$TA" = yes ]; then [ "$3" = "$2" ] && ok=yes; else case $3 in 401|403) ok=yes ;; esac; fi
    local why="leg $L: $4 -> $3 (want $2; token authn on these bytes: $TA$([ "$TA" = yes ] || echo ', so any 401/403 is a refusal')): $(head -c 120 "$W/body" | tr '\n' ' ')"
    [ $ok = yes ] && case_line "$1" PASS "$why" || case_line "$1" FAIL "$why"; }
  refused "${pfx}_no_credentials_401" 401 "$(code "$U/metrics/resource")" "GET /metrics/resource, no credentials"
  refused "${pfx}_garbage_jwt_401" 401 "$(code -H 'Authorization: Bearer garbage.notajwt.value' "$U/metrics/resource")" "garbage bearer token"
  refused "${pfx}_tampered_jwt_401" 401 "$(code -H "Authorization: Bearer $TAMPERED" "$U/metrics/resource")" "the metrics token with its payload sub edited (signature kept)"
  refused "${pfx}_basic_auth_401" 401 "$(code -u admin:admin "$U/metrics/resource")" "Basic auth admin:admin"
  refused "${pfx}_norbac_token_403" 403 "$(code -H "Authorization: Bearer $(cat "$W/norbac.token")" "$U/metrics/resource")" "valid token of SA kta-norbac (no RBAC)"
  refused "${pfx}_metrics_sa_run_403" 403 "$(code -X POST -H "Authorization: Bearer $MT" "$U/run/kta/kta-$L/c?cmd=id")" "metrics SA POST /run/kta/kta-$L/c (nodes/proxy create)"
  refused "${pfx}_metrics_sa_exec_403" 403 "$(code -X POST -H "Authorization: Bearer $MT" "$U/exec/kta/kta-$L/c?command=id&output=1&error=1")" "metrics SA POST /exec/kta/kta-$L/c (nodes/proxy create)"
  # an SA deleted after its first successful scrape: refused once the token cache (2m) expires
  DT=$(tok "kta-doomed-$L"); d0=$(code -H "Authorization: Bearer $DT" "$U/metrics/resource")
  if [ "$d0" != 200 ]; then case_line "${pfx}_deleted_sa_token_401_within_ttl" FAIL "setup: first scrape not 200 ($d0) for SA kta-doomed-$L"
  else
    rk delete serviceaccount "kta-doomed-$L" -n kube-system >/dev/null 2>&1; t0=$(date +%s); last=200; t=-1; seq_codes=""
    while [ $(( $(date +%s) - t0 )) -le 180 ]; do
      last=$(code -H "Authorization: Bearer $DT" "$U/metrics/resource"); seq_codes+="$last "
      [ "$last" = 401 ] && { t=$(( $(date +%s) - t0 )); break; }; sleep 5; done
    why="leg $L: SA kta-doomed-$L scraped 200, deleted; refused with 401 after ${t}s (poll 5 s, limit 150 s; codes: $(echo "$seq_codes" | tr ' ' '\n' | uniq -c | awk '{print $2"x"$1}' | tr '\n' ' '))"
    [ "$t" -ge 0 ] && [ "$t" -le 150 ] && case_line "${pfx}_deleted_sa_token_401_within_ttl" PASS "$why" \
      || case_line "${pfx}_deleted_sa_token_401_within_ttl" FAIL "$why (last $last)"
  fi
  if [ -n "$CC" ]; then
    m=$(code --cert "$W/kc.crt" --key "$W/kc.key" "$U/metrics/resource"); z=$(code --cert "$W/kc.crt" --key "$W/kc.key" "$U/configz"); zb=$(head -c 100 "$W/body" | tr '\n' ' ')
    case_line "${pfx}_client_cert_metrics_info" INFO "client cert CN=kube-apiserver-kubelet-client (ha-pki CA): /metrics/resource $m (want 200, would-be $([ "$m" = 200 ] && echo PASS || echo FAIL))"
    case_line "${pfx}_kubelet_api_admin_configz_info" INFO "same cert (system:kubelet-api-admin): /configz $z ($zb) (want 200, would-be $([ "$z" = 200 ] && echo PASS || echo FAIL))"
  else case_line "${pfx}_client_cert_info" INFO "NOT_COVERED: no ha-pki CA key to mint the kubelet-client cert ($(tr '\n' ' ' <"$O/ha-pki-files.txt" | cut -c1-200))"; fi
done
log "done: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL"
exit 0
