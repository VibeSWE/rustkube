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
# pair r1 (coordinator 2026-12-15, WEBHOOK-CA-LEAF r1 READY; NEG = wave5 75adf0c20, POS = r1 merged onto it):
#   other   SAFETY control: a DIFFERENT self-signed CA:TRUE cert is served while caBundle = the selfca cert -> 0 hook calls;
#           Fail -> REJECTED, Ignore -> admitted unchanged (counted, as kind)
#   conversion legs: a CRD conversion webhook served with selfca (caBundle = it) / caleaf control -> GET at v2 converts
#   aggregation legs: an APIService whose backend serves a self-signed CA:TRUE cert for <svc>.<ns>.svc (caBundle = it) /
#           a CA+leaf control -> Available and a GET is served
# pair r2 (coordinator 2026-12-15, RELEASED at r2 READY 4997e8682): every r1 row + [WEBHOOK-CA-LEAF-R1-01] rows (Go
#   VerifyHostname on the direct-root path: wildcard SANs dialled as <svc>.<ns>.svc, IPv4-mapped IPv6 SAN vs IPv4 dial and the
#   reverse), kind = oracle through the VAL comparison
set -uo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
val() { local k=$1; shift; printf 'VAL %s %s\n' "$k" "$*" >>"$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkwhca; KC=$R/admin.kubeconfig; NS=rkwh; RK_PID=; HOOK_PID=; AGG_PIDS=; HERE=$(cd "$(dirname "$0")" && pwd)
cleanup() { rc=$?; set +e
  cp "$R/hook.log" "$O/hook.log" 2>/dev/null
  for f in "$R"/certs/*.crt; do [ -f "$f" ] && { echo "== $f"; openssl x509 -in "$f" -noout -text; } ; done >"$O/certs.txt" 2>&1
  for p in $AGG_PIDS; do kill "$p" 2>/dev/null; done; [ -n "$HOOK_PID" ] && kill "$HOOK_PID" 2>/dev/null; [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null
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
# safety control: a different self-signed CA:TRUE cert served, NOT in the bundle (the bundle is the selfca cert)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=rkwh-other" -addext "subjectAltName=IP:$IP" \
  -keyout "$C/other.key" -out "$C/other.crt" >>"$O/cert.log" 2>&1 || die "other"
cp "$C/selfca.crt" "$C/other.bundle"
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
KINDS="caleaf selfca other"; [ -s "$C/helm.crt" ] && KINDS="$KINDS helm"
declare -A PORT=([caleaf]=18440 [selfca]=18441 [helm]=18442 [other]=18443)
for c in caleaf selfca other helm; do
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
    want=DENIED_BY_HOOK; [ "$c" = other ] && { [ "$p" = fail ] && want=REJECTED || want=ADMITTED; }
  else
    if [ $rc -ne 0 ]; then oc=REJECTED
    elif [ "$(k -n "$NS" get configmap "obj-$case" -o 'jsonpath={.metadata.labels.rkwh-mutated}' 2>/dev/null)" = "$case" ]; then oc=MUTATED
    else oc=ADMITTED_UNMUTATED; fi
    want=MUTATED; [ "$c" = other ] && { [ "$p" = fail ] && want=REJECTED || want=ADMITTED_UNMUTATED; }
  fi
  name="whca_${c}_${t}_${p}"; [ "$c" = caleaf ] && name="whca_control_caleaf_${t}_${p}"; [ "$c" = other ] && name="whca_safety_other_${t}_${p}"
  st=FAIL
  if [ "$c" = other ]; then [ "$oc" = "$want" ] && [ "$calls" -eq 0 ] && st=PASS; wc="0 hook calls"
  else [ "$oc" = "$want" ] && [ "$calls" -ge 1 ] && st=PASS; wc="hook called"; fi
  case_line "$name" "$st" "[WEBHOOK-CA-LEAF] outcome=$oc hook_calls=$calls tls_errors_at_hook=$tlse (want $want, $wc) :: kubectl rc=$rc: $msg"
  val "$name" "$oc calls=$([ "$calls" -ge 1 ] && echo yes || echo no)"
done

# --- conversion legs: a CRD conversion webhook served with selfca (caBundle = it) and the caleaf control ---------------
for c in selfca caleaf; do
  pl="wh${c}s"; kd="Wh${c^}"; cab=$(base64 -w0 <"$C/$c.bundle")
  k apply -f - >>"$O/apply.out" 2>&1 <<EOF || log "conversion CRD $pl apply failed"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: $pl.rkwh.example.com}
spec:
  group: rkwh.example.com
  scope: Namespaced
  names: {plural: $pl, singular: wh$c, kind: $kd, listKind: ${kd}List}
  conversion:
    strategy: Webhook
    webhook: {conversionReviewVersions: [v1], clientConfig: {url: "https://$IP:${PORT[$c]}/convert", caBundle: "$cab"}}
  versions:
  - {name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}
  - {name: v2, served: true, storage: false, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}
EOF
done
for c in selfca caleaf; do
  pl="wh${c}s"; kd="Wh${c^}"
  for _ in $(seq 1 30); do [ "$(k get crd "$pl.rkwh.example.com" -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
  for _ in $(seq 1 15); do printf 'apiVersion: rkwh.example.com/v1\nkind: %s\nmetadata: {name: x, namespace: %s, labels: {rkwh-case: conv-%s}}\nspec: {k: v}\n' "$kd" "$NS" "$c" | k apply -f - >>"$O/apply.out" 2>&1 && break; sleep 1; done
  n0=$(wc -l <"$R/hook.log")
  out=$(k get --raw "/apis/rkwh.example.com/v2/namespaces/$NS/$pl/x" 2>&1); rc=$?
  sleep 1; calls=$(tail -n +$((n0 + 1)) "$R/hook.log" | awk -v w="conv-$c" '$3 == "/convert" && $4 == w' | wc -l)
  av=$(python3 -I -c 'import json,sys
try: print(json.loads(sys.argv[1]).get("apiVersion", "?"))
except ValueError: print("not-json")' "$out" 2>/dev/null)
  if [ $rc -eq 0 ] && [ "$av" = rkwh.example.com/v2 ]; then oc=CONVERTED; else oc=FAILED; fi
  name="whca_conv_${c}"; [ "$c" = caleaf ] && name="whca_control_conv_caleaf"
  st=FAIL; [ "$oc" = CONVERTED ] && [ "$calls" -ge 1 ] && st=PASS
  case_line "$name" "$st" "[WEBHOOK-CA-LEAF:conversion] GET at v2 of a CR stored at v1: outcome=$oc convert_calls=$calls (want CONVERTED, webhook called) :: rc=$rc: $(tr '\n' ' ' <<<"$out" | cut -c1-220)"
  val "$name" "$oc calls=$([ "$calls" -ge 1 ] && echo yes || echo no)"
done

# --- aggregation legs: APIService backends serving a self-signed CA:TRUE cert for <svc>.<ns>.svc, and a CA+leaf control --
declare -A APORT=([selfca]=18450 [caleaf]=18451)
for c in selfca caleaf; do
  svc="rkwh-agg-$c"; grp="wh$c.example.com"
  if [ "$c" = selfca ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$svc" -addext "subjectAltName=DNS:$svc.$NS.svc,IP:$IP" \
      -keyout "$C/agg-$c.key" -out "$C/agg-$c.crt" >>"$O/cert.log" 2>&1 || log "agg $c cert failed"
    cp "$C/agg-$c.crt" "$C/agg-$c.bundle"
  else
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$svc" -keyout "$C/agg-$c.key" -out "$C/agg-$c.csr" >>"$O/cert.log" 2>&1
    printf 'subjectAltName=DNS:%s.%s.svc,IP:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' "$svc" "$NS" "$IP" >"$C/agg-$c.ext"
    openssl x509 -req -in "$C/agg-$c.csr" -CA "$C/ca.crt" -CAkey "$C/ca.key" -CAcreateserial -days 1 -extfile "$C/agg-$c.ext" -out "$C/agg-$c.crt" >>"$O/cert.log" 2>&1 || log "agg $c leaf failed"
    cp "$C/ca.crt" "$C/agg-$c.bundle"
  fi
  python3 -I "$HERE/agg_backend.py" "$IP" "${APORT[$c]}" "$C/agg-$c.crt" "$C/agg-$c.key" "$O/agg-$c.jsonl" "$grp" >"$O/agg-$c.out" 2>&1 & AGG_PIDS="$AGG_PIDS $!"
  k apply -f - >>"$O/apply.out" 2>&1 <<EOF || log "aggregation objects for $c failed"
apiVersion: v1
kind: Service
metadata: {name: $svc, namespace: $NS}
spec: {ports: [{name: https, port: 443, targetPort: ${APORT[$c]}, protocol: TCP}]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: $svc-1, namespace: $NS, labels: {kubernetes.io/service-name: $svc, endpointslice.kubernetes.io/managed-by: rkwh-proof}}
addressType: IPv4
ports: [{name: https, port: ${APORT[$c]}, protocol: TCP}]
endpoints: [{addresses: ["$IP"], conditions: {ready: true}}]
---
apiVersion: apiregistration.k8s.io/v1
kind: APIService
metadata: {name: v1.$grp}
spec: {group: $grp, version: v1, groupPriorityMinimum: 1000, versionPriority: 15, caBundle: "$(base64 -w0 <"$C/agg-$c.bundle")", service: {name: $svc, namespace: $NS, port: 443}}
EOF
done
for c in selfca caleaf; do
  grp="wh$c.example.com"; av=
  for _ in $(seq 1 90); do av=$(k get apiservice "v1.$grp" -o 'jsonpath={.status.conditions[?(@.type=="Available")].status}' 2>/dev/null || true); [ "$av" = True ] && break; sleep 1; done
  why=$(k get apiservice "v1.$grp" -o 'jsonpath={.status.conditions[?(@.type=="Available")].reason}: {.status.conditions[?(@.type=="Available")].message}' 2>&1 | cut -c1-200)
  out=$(k get --raw "/apis/$grp/v1/namespaces/$NS/things/fast" 2>&1); rc=$?
  if [ $rc -eq 0 ] && grep -q '"kind": *"Thing"' <<<"$out"; then oc=SERVED; else oc=FAILED; fi
  name="whca_agg_${c}"; [ "$c" = caleaf ] && name="whca_control_agg_caleaf"
  st=FAIL; [ "$oc" = SERVED ] && [ "$av" = True ] && st=PASS
  case_line "$name" "$st" "[WEBHOOK-CA-LEAF:aggregation] APIService v1.$grp Available=${av:-none} ($why); GET outcome=$oc (want Available + SERVED) :: rc=$rc: $(tr '\n' ' ' <<<"$out" | cut -c1-200)"
  val "$name" "$oc available=${av:-none}"
done
# --- pair r2 (coordinator 2026-12-15, [WEBHOOK-CA-LEAF-R1-01]: Go VerifyHostname on the direct-root path) -----------------
# Every serving cert below is a self-signed CA:TRUE root used directly (caBundle = itself), validating webhooks, Fail + Ignore.
# Hostname rows dial a Service (selectorless, EndpointSlice -> this runner): the server name is <svc>.<ns>.svc.
#   r101_wild_internal      SAN DNS:*.internal only               -> no match: Fail REJECTED, Ignore ADMITTED, 0 hook calls
#   r101_wild_multilabel    SAN DNS:*.svc (one label covers 2)     -> no match (a wildcard covers exactly one label)
#   r101_wild_single_ok     SAN DNS:*.rkwh.svc (control)           -> match: the hook is called (DENIED_BY_HOOK)
# IP rows dial a URL:
#   r101_v4mapped_san_ipv4_dial   SAN IP:::ffff:<ip>, url https://<ip>:port         -> Go: net.IP.Equal maps them: called
#   r101_ipv4_san_v4mapped_dial   SAN IP:<ip>, url https://[::ffff:<ip>]:port        -> Go: called (dial as IPv4)
#   r101_ip_dns_san               SAN DNS:<ip> (an IP literal as a DNS name), url https://<ip>:port -> Go: IP hosts match only
#                                 IP SANs: Fail REJECTED, Ignore ADMITTED, 0 hook calls (worker note, r2 READY)
# PASS = the predicted Go outcome; the verdict job's VAL comparison (POS == kind) is the oracle for every row.
declare -A RPORT=([wild_internal]=18460 [wild_multilabel]=18461 [wild_single_ok]=18462 [v4mapped_san]=18463 [ipv4_san]=18464 [ip_dns_san]=18465)
declare -A RSAN=([wild_internal]="DNS:*.internal" [wild_multilabel]="DNS:*.svc" [wild_single_ok]="DNS:*.$NS.svc"
  [v4mapped_san]="IP:::ffff:$IP" [ipv4_san]="IP:$IP" [ip_dns_san]="DNS:$IP")
rargs=()
for r in wild_internal wild_multilabel wild_single_ok v4mapped_san ipv4_san ip_dns_san; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=rkwh-r101-$r" -addext "subjectAltName=${RSAN[$r]}" \
    -keyout "$C/r101-$r.key" -out "$C/r101-$r.crt" >>"$O/cert.log" 2>&1 || log "r101 $r cert failed"
  rargs+=("${RPORT[$r]}:$C/r101-$r.crt:$C/r101-$r.key")
done
python3 -I "$HERE/hook.py" "$IP" "$R/hook.log" "${rargs[@]}" >"$O/hook-server-r101.log" 2>&1 & HOOK2_PID=$!
AGG_PIDS="$AGG_PIDS $HOOK2_PID"; sleep 1
r101svc() { # svc port: a selectorless Service whose EndpointSlice points at this runner's listener
  k apply -f - >>"$O/apply.out" 2>&1 <<EOF
apiVersion: v1
kind: Service
metadata: {name: $1, namespace: $NS}
spec: {ports: [{name: https, port: 443, targetPort: $2, protocol: TCP}]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: $1-1, namespace: $NS, labels: {kubernetes.io/service-name: $1, endpointslice.kubernetes.io/managed-by: rkwh-proof}}
addressType: IPv4
ports: [{name: https, port: $2, protocol: TCP}]
endpoints: [{addresses: ["$IP"], conditions: {ready: true}}]
EOF
}
r101cfg() { # case client-config-yaml bundle policy
  k apply -f - >>"$O/apply.out" 2>&1 <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: rkwh-$1}
webhooks:
- name: $1.rkwh.example.com
  clientConfig: {$2, caBundle: "$(base64 -w0 <"$3")"}
  rules: [{operations: [CREATE], apiGroups: [""], apiVersions: [v1], resources: [configmaps]}]
  objectSelector: {matchLabels: {rkwh-case: $1}}
  namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $NS}}
  failurePolicy: $4
  sideEffects: None
  timeoutSeconds: 10
  admissionReviewVersions: [v1]
EOF
}
R101=()
for r in wild_internal wild_multilabel wild_single_ok v4mapped_san ipv4_san ip_dns_san; do
  case $r in
    wild_*) s="rkwh-r101-${r//_/-}"; r101svc "$s" "${RPORT[$r]}" || log "r101 service $s failed"
      # r3: the RustKube venue runs --no-proxy, so a Service reference (ClusterIP) never connects (r2: context deadline
      # exceeded on both sides before any TLS check). RustKube sides dial a url with the SAME name the service form
      # verifies (<svc>.<ns>.svc), mapped to this runner in /etc/hosts; kind keeps the service form.
      if [ "$SIDE" = kind ]; then cc="service: {name: $s, namespace: $NS, port: 443, path: /validate}"
      else grep -q " $s.$NS.svc\$" /etc/hosts || echo "$IP $s.$NS.svc" >>/etc/hosts
        cc="url: \"https://$s.$NS.svc:${RPORT[$r]}/validate\""; fi ;;
    v4mapped_san|ip_dns_san) cc="url: \"https://$IP:${RPORT[$r]}/validate\"" ;;
    ipv4_san) cc="url: \"https://[::ffff:$IP]:${RPORT[$r]}/validate\"" ;;
  esac
  for p in fail ignore; do
    pol=Fail; [ "$p" = ignore ] && pol=Ignore
    cs="r101-${r//_/-}-$p"
    r101cfg "$cs" "$cc" "$C/r101-$r.crt" "$pol" || log "r101 config $cs refused: $(tail -c 300 "$O/apply.out" | tr '\n' ' ')"
    R101+=("$r:$p:$cs")
  done
done
sleep 10   # webhook configurations + Service routing live (the r1 control already proved the admission path)
for e in "${R101[@]}"; do
  IFS=: read -r r p cs <<<"$e"
  n0=$(wc -l <"$R/hook.log"); e0=$(grep -c "^[0-9.]* ${RPORT[$r]} tls-error" "$R/hook.log")
  out=$(cm "$cs" "obj-$cs"); rc=$?
  sleep 1; calls=$(tail -n +$((n0 + 1)) "$R/hook.log" | awk -v w="$cs" '$4 == w' | wc -l)
  tlse=$(( $(grep -c "^[0-9.]* ${RPORT[$r]} tls-error" "$R/hook.log") - e0 ))
  if grep -q "rkwh-deny $cs" <<<"$out"; then oc=DENIED_BY_HOOK; elif [ $rc -ne 0 ]; then oc=REJECTED; else oc=ADMITTED; fi
  case $r in
    wild_internal|wild_multilabel|ip_dns_san) want=REJECTED; [ "$p" = ignore ] && want=ADMITTED; wantcalls=0 ;;
    *) want=DENIED_BY_HOOK; wantcalls=1 ;;
  esac
  st=FAIL
  if [ "$wantcalls" = 0 ]; then [ "$oc" = "$want" ] && [ "$calls" -eq 0 ] && st=PASS; else [ "$oc" = "$want" ] && [ "$calls" -ge 1 ] && st=PASS; fi
  name="whca_r101_${r}_validating_$p"
  why=$(tr '\n' ' ' <<<"$out" | sed -n 's/.*failed to call webhook: //p' | cut -c1-400); [ -n "$why" ] || why=$(tr '\n' ' ' <<<"$out" | cut -c1-300)
  dial="url $IP"; [ "$r" = ipv4_san ] && dial="url [::ffff:$IP]"
  if [ "${r#wild}" != "$r" ]; then if [ "$SIDE" = kind ]; then dial="service rkwh-r101-${r//_/-}.$NS.svc"; else dial="url https://rkwh-r101-${r//_/-}.$NS.svc (/etc/hosts -> $IP)"; fi; fi
  case_line "$name" "$st" "[WEBHOOK-CA-LEAF-R1-01] SAN ${RSAN[$r]}, dial $dial: outcome=$oc hook_calls=$calls tls_errors_at_hook=$tlse (predicted Go: $want; the VAL row compares with kind) :: kubectl rc=$rc; refusal: $why"
  val "$name" "$oc calls=$([ "$calls" -ge 1 ] && echo yes || echo no)"
done
grep "tls-error" "$R/hook.log" | tail -5 | sed 's/^/  hook: /' | tee -a "$O/proof.log"
exit 0
