#!/usr/bin/env bash
# [WEBHOOK-CA-LEAF] (unattached, coordinator 2026-12-14): an admission webhook served with a self-signed certificate
# used directly as the serving cert (caBundle = that same cert). Upstream (Go crypto/x509) accepts a root that is the
# leaf itself, so the hook is called and its verdict applied. Record what RustKube does: skip, 500, or call.
#   proof.sh <bin-dir> rk|kind <out-dir>        (as root, on ONE GitHub-hosted runner; never a homelab)
# Certificate kinds (one TLS listener each, all on the runner's primary non-loopback IPv4):
#   caleaf  CONTROL: a CA (keyCertSign) signs a CA:FALSE serverAuth leaf; caBundle = the CA
#   selfca  `openssl req -x509` default: self-signed, basicConstraints critical CA:TRUE, served directly; caBundle = it
#   helm    Helm `genSelfSignedCert` (sprig; real helm when the runner has it): self-signed CA:FALSE leaf; caBundle = it
# For each kind x {validating, mutating} x {Fail, Ignore}: one webhook configuration scoped by objectSelector
# rkwh-case=<kind>-<type>-<policy>; one ConfigMap create with that label. Outcomes:
#   validating: DENIED_BY_HOOK (verdict applied) | REJECTED (call failure under Fail; message kept) | ADMITTED
#   mutating:   MUTATED (verdict applied) | REJECTED | ADMITTED_UNMUTATED
# PASS = the hook was called and its verdict applied (the kind expectation); the verdict job compares rk with kind.
set -uo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
val() { local k=$1; shift; printf 'VAL %s %s\n' "$k" "$*" >>"$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkwhca; KC=$R/admin.kubeconfig; NS=rkwh; RK_PID=; HOOK_PID=; HERE=$(cd "$(dirname "$0")" && pwd)
cleanup() { rc=$?; set +e
  cp "$R/hook.log" "$O/hook.log" 2>/dev/null
  for f in "$R"/certs/*.crt; do [ -f "$f" ] && { echo "== $f"; openssl x509 -in "$f" -noout -text; } ; done >"$O/certs.txt" 2>&1
  [ -n "$HOOK_PID" ] && kill "$HOOK_PID" 2>/dev/null; [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkwhca >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
k() { kubectl --kubeconfig "$KC" --request-timeout=40s "$@"; }
rm -rf "$R"; mkdir -p "$R/certs"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')
[ -n "$IP" ] || IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -n "$IP" ] || die "no non-loopback IPv4"
log "[0] side $SIDE, hook IP $IP"

# --- certificates -------------------------------------------------------------------------------------------------
C=$R/certs
# control: CA + leaf
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=rkwh-ca" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$C/ca.key" -out "$C/ca.crt" >>"$O/cert.log" 2>&1 || die "ca"
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=rkwh-leaf" -keyout "$C/caleaf.key" -out "$C/caleaf.csr" >>"$O/cert.log" 2>&1 || die "leaf csr"
printf 'subjectAltName=IP:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' "$IP" >"$C/caleaf.ext"
openssl x509 -req -in "$C/caleaf.csr" -CA "$C/ca.crt" -CAkey "$C/ca.key" -CAcreateserial -days 1 -extfile "$C/caleaf.ext" \
  -out "$C/caleaf.crt" >>"$O/cert.log" 2>&1 || die "leaf sign"
cp "$C/ca.crt" "$C/caleaf.bundle"
# the openssl default self-signed cert, served directly
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=rkwh-selfca" -addext "subjectAltName=IP:$IP" \
  -keyout "$C/selfca.key" -out "$C/selfca.crt" >>"$O/cert.log" 2>&1 || die "selfca"
cp "$C/selfca.crt" "$C/selfca.bundle"
# Helm genSelfSignedCert
HELM_SRC=none
if ! command -v helm >/dev/null 2>&1; then
  HV=v3.19.0; curl -fsSLo "$R/helm.tgz" "https://get.helm.sh/helm-$HV-linux-amd64.tar.gz" &&
    echo "$(curl -fsSL "https://get.helm.sh/helm-$HV-linux-amd64.tar.gz.sha256sum" | awk '{print $1}')  $R/helm.tgz" | sha256sum -c --quiet - &&
    tar -C "$R" -xzf "$R/helm.tgz" linux-amd64/helm && install -m 0755 "$R/linux-amd64/helm" /usr/local/bin/helm
fi
if command -v helm >/dev/null 2>&1; then
  mkdir -p "$R/chart/templates"
  printf 'apiVersion: v2\nname: rkwh\nversion: 0.1.0\n' >"$R/chart/Chart.yaml"
  printf '%s\n' '{{- $c := genSelfSignedCert "rkwh-helm" (list .Values.ip) (list) 1 }}' \
    'crt: {{ $c.Cert | b64enc }}' 'key: {{ $c.Key | b64enc }}' >"$R/chart/templates/cert.yaml"
  if helm template rkwh "$R/chart" --set "ip=$IP" >"$R/helm.out" 2>"$O/helm.err"; then
    sed -n 's/^crt: //p' "$R/helm.out" | base64 -d >"$C/helm.crt"; sed -n 's/^key: //p' "$R/helm.out" | base64 -d >"$C/helm.key"
    openssl x509 -in "$C/helm.crt" -noout >/dev/null 2>&1 && HELM_SRC="helm $(helm version --short 2>/dev/null)"
  fi
fi
if [ "$HELM_SRC" = none ]; then   # sprig getBaseCertTemplate emulated: CA:FALSE (BasicConstraintsValid, !IsCA), KU, EKU server+client
  printf '[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3\n[dn]\nCN=rkwh-helm\n[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:%s\n' "$IP" >"$C/helm.cnf"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -config "$C/helm.cnf" \
    -keyout "$C/helm.key" -out "$C/helm.crt" >>"$O/cert.log" 2>&1 && HELM_SRC="openssl emulation of sprig genSelfSignedCert"
fi
cp "$C/helm.crt" "$C/helm.bundle" 2>/dev/null || true
KINDS="caleaf selfca"; [ -s "$C/helm.crt" ] && KINDS="$KINDS helm"
declare -A PORT=([caleaf]=18440 [selfca]=18441 [helm]=18442)
for c in caleaf selfca helm; do
  [ -s "$C/$c.crt" ] || { case_line "whca_${c}_info" INFO "NOT_COVERED: no $c certificate ($(tail -c 200 "$O/cert.log" | tr '\n' ' '))"; continue; }
  bc=$(openssl x509 -in "$C/$c.crt" -noout -ext basicConstraints 2>/dev/null | tail -n +2 | tr -d ' ' | tr '\n' ' ')
  self=no; [ "$(openssl x509 -in "$C/$c.crt" -noout -subject -nameopt compat)" = "$(openssl x509 -in "$C/$c.crt" -noout -issuer -nameopt compat | sed 's/^issuer/subject/')" ] && self=yes
  case_line "whca_cert_${c}_info" INFO "basicConstraints '${bc:-absent}', self-signed $self$([ "$c" = helm ] && echo ", source: $HELM_SRC")"
done

# --- hook server ----------------------------------------------------------------------------------------------------
: >"$R/hook.log"; args=()
for c in $KINDS; do args+=("${PORT[$c]}:$C/$c.crt:$C/$c.key"); done
python3 -I "$HERE/hook.py" "$IP" "$R/hook.log" "${args[@]}" >"$O/hook-server.log" 2>&1 & HOOK_PID=$!
sleep 1; kill -0 "$HOOK_PID" 2>/dev/null || die "hook server: $(tail -c 300 "$O/hook-server.log")"
for c in $KINDS; do   # local trust check of each listener against its own caBundle (Python strict verifier is stricter than Go)
  python3 -I -c 'import ssl,socket,sys; ctx=ssl.create_default_context(cafile=sys.argv[3]); ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
s=ctx.wrap_socket(socket.create_connection((sys.argv[1], int(sys.argv[2])), 5), server_hostname=sys.argv[1]); print("ok", s.version())' \
    "$IP" "${PORT[$c]}" "$C/$c.bundle" >"$O/local-tls-$c.txt" 2>&1 || true
  log "local TLS to $c (python, non-strict): $(tail -1 "$O/local-tls-$c.txt")"
done

# --- cluster --------------------------------------------------------------------------------------------------------
if [ "$SIDE" = kind ]; then
  log "[1] kind oracle: upstream $KV"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-whca/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkwhca --image "rk-whca/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
  docker exec rkwhca-control-plane sh -c "command -v curl >/dev/null && curl -sk -m 5 -o /dev/null -w '%{http_code}' -X POST https://$IP:${PORT[caleaf]}/validate -d '{}'" >"$O/kind-reach.txt" 2>&1 || true
  log "kind node -> hook reachability (http code): $(cat "$O/kind-reach.txt")"
else
  log "[1] rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"
  "$B/rustkube" server --single-node --fake-runtime --no-proxy --no-metrics --data-dir "$R/data" --bind-addr 127.0.0.1:16443 \
    --advertise-host 127.0.0.1 --kubeconfig "$KC" >"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || die "server exited: $(tail -c 400 "$O/rk.log")"
    [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  k get --raw=/readyz >/dev/null 2>&1 || die "server never ready: $(tail -c 400 "$O/rk.log")"
fi
k create namespace "$NS" >/dev/null || die "namespace"

# --- webhook configurations (the control last, so its readiness implies the others were applied before it) ----------
hookcfg() { # kind type policy
  local c=$1 t=$2 p=$3 case="$1-$2-$3" kindname path cab pol
  if [ "$t" = validating ]; then kindname=ValidatingWebhookConfiguration; path=/validate; else kindname=MutatingWebhookConfiguration; path=/mutate; fi
  pol=Fail; [ "$p" = ignore ] && pol=Ignore; cab=$(base64 -w0 <"$C/$c.bundle")
  k apply -f - >>"$O/apply.out" 2>&1 <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: $kindname
metadata: {name: rkwh-$case}
webhooks:
- name: $case.rkwh.example.com
  clientConfig: {url: "https://$IP:${PORT[$c]}$path", caBundle: "$cab"}
  rules: [{operations: [CREATE], apiGroups: [""], apiVersions: [v1], resources: [configmaps]}]
  objectSelector: {matchLabels: {rkwh-case: $case}}
  namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $NS}}
  failurePolicy: $pol
  sideEffects: None
  timeoutSeconds: 10
  admissionReviewVersions: [v1]
EOF
}
CASES=()
for c in $KINDS; do for t in validating mutating; do for p in fail ignore; do
  [ "$c-$t-$p" = caleaf-validating-fail ] || { hookcfg "$c" "$t" "$p" || log "apply rkwh-$c-$t-$p failed"; CASES+=("$c-$t-$p"); }
done; done; done
hookcfg caleaf validating fail || die "control config: $(tail -c 300 "$O/apply.out")"; CASES=(caleaf-validating-fail "${CASES[@]}")
cm() { # case name -> rc + output
  k -n "$NS" create -f - 2>&1 <<EOF
apiVersion: v1
kind: ConfigMap
metadata: {name: $2, labels: {rkwh-case: $1}}
data: {k: v}
EOF
}
ready=no
for i in $(seq 1 45); do
  out=$(cm caleaf-validating-fail "probe-$i"); grep -q "rkwh-deny caleaf-validating-fail" <<<"$out" && { ready=yes; break; }; sleep 2
done
log "control (caleaf validating Fail) denied by the hook: $ready after probe $i: $(tr '\n' ' ' <<<"$out" | cut -c1-200)"
[ "$ready" = yes ] || { case_line whca_control_caleaf_info INFO "NOT_COVERED: the CA+leaf control hook never applied its verdict ($(tr '\n' ' ' <<<"$out" | cut -c1-300))"; exit 3; }
sleep 5

# --- cases ------------------------------------------------------------------------------------------------------------
for case in "${CASES[@]}"; do
  c=${case%%-*}; rest=${case#*-}; t=${rest%%-*}; p=${rest#*-}
  n0=$(wc -l <"$R/hook.log"); e0=$(grep -c "^[0-9.]* ${PORT[$c]} tls-error" "$R/hook.log")
  out=$(cm "$case" "obj-$case"); rc=$?
  sleep 1; calls=$(tail -n +$((n0 + 1)) "$R/hook.log" | awk -v w="$case" '$4 == w' | wc -l)
  tlse=$(( $(grep -c "^[0-9.]* ${PORT[$c]} tls-error" "$R/hook.log") - e0 ))
  msg=$(tr '\n' ' ' <<<"$out" | cut -c1-260)
  if [ "$t" = validating ]; then
    if grep -q "rkwh-deny $case" <<<"$out"; then oc=DENIED_BY_HOOK; elif [ $rc -ne 0 ]; then oc=REJECTED; else oc=ADMITTED; fi
    want=DENIED_BY_HOOK
  else
    if [ $rc -ne 0 ]; then oc=REJECTED
    elif [ "$(k -n "$NS" get configmap "obj-$case" -o 'jsonpath={.metadata.labels.rkwh-mutated}' 2>/dev/null)" = "$case" ]; then oc=MUTATED
    else oc=ADMITTED_UNMUTATED; fi
    want=MUTATED
  fi
  name="whca_${c}_${t}_${p}"; [ "$c" = caleaf ] && name="whca_control_caleaf_${t}_${p}"
  st=FAIL; [ "$oc" = "$want" ] && [ "$calls" -ge 1 ] && st=PASS
  case_line "$name" "$st" "[WEBHOOK-CA-LEAF] outcome=$oc hook_calls=$calls tls_errors_at_hook=$tlse (want $want, hook called) :: kubectl rc=$rc: $msg"
  val "$name" "$oc calls=$([ "$calls" -ge 1 ] && echo yes || echo no)"
done
grep "tls-error" "$R/hook.log" | tail -5 | sed 's/^/  hook: /' | tee -a "$O/proof.log"
exit 0
