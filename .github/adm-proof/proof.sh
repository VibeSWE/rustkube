#!/usr/bin/env bash
# adm-proof: RC16FB-02 on a RELEASE rustkube binary with real kubectl v1.37.3 and an echo webhook (validating +
# mutating, URL clientConfig on the runner's non-loopback IP) that logs request.options.   proof.sh <bin-dir> <side> <out-dir>
# Cases (`CASE <id> PASS|FAIL <why>` in <out>/cases.txt), every one on BOTH the mutating and validating review:
#   ssa_create / ssa_update        kubectl apply --server-side --field-manager=rc17-check --validate=strict:
#                                  options.fieldManager == rc17-check and options.fieldValidation == Strict
#   ssa_dryrun_create / _update    the same with --dry-run=server (request.dryRun true, nothing persisted)
#   delete_foreground              kubectl delete --cascade=foreground: options.propagationPolicy == Foreground
#   delete_foreground_uid          DELETE with propagationPolicy Foreground + preconditions.uid (kubectl delete --raw -f):
#                                  both present, the uid is the object's
#   vap_field_manager              a ValidatingAdmissionPolicy denying request.options.fieldManager == 'blocked':
#                                  kubectl create --field-manager=blocked gets 422 (an allowed manager gets 201)
# r3 (t3/rc17-admission-options-r3): the FIRST review per hook carries the client's original options:
#   ns_delete_grace_minus1         DELETE Namespace {gracePeriodSeconds:-1} -> -1
#   crd_delete_options             DELETE CRD {propagationPolicy:Background, gracePeriodSeconds:5, preconditions.uid}
#   pod_delete_grace_{0,absent,min,max}  DELETE Pod with 0 / no field / int64 min / int64 max -> exactly that
#   deletecollection_item_options  DELETE configmaps?labelSelector: every item's review has the original options
#   dryrun_{create,update,patch,delete} (+ _persisted)  dryRun=All -> request.dryRun + options.dryRun [All], nothing stored
#   ns_finalizing_retry_no_review  a 2nd DELETE of a Namespace held by a finalizer adds NO admission review
#   vap_pod_delete_grace_*         a Warn VAP's messageExpression reports request.options.gracePeriodSeconds (CEL view)
set -Eeuo pipefail
B=$1; SIDE=$2; O=$3; HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$O"; : >"$O/cases.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x   # run 49199110726 still exited 1 with no ERR line
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
# audit2 ledger tags (user rule 2026-12-14): the PASS/FAIL cases here are [parity]; the r7 ledger ids sit on the verdict's
# POS == kind value rows (r7p)
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="[parity] "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkadm; KC=$R/admin.kubeconfig; WL=$O/webhook.jsonl; NS=rk-adm; PORT=18443
RK_PID=; WH_PID=; AGG_PID=
cleanup() { rc=$?; [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; [ -n "$WH_PID" ] && kill "$WH_PID" 2>/dev/null; [ -n "$AGG_PID" ] && kill "$AGG_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkadm >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" | tee -a "$O/proof.log" >&2' ERR
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
if [ "$SIDE" = kind ]; then log "[0] kind oracle: upstream v1.37.3 kube-apiserver (kind node image built from the release artifacts)"
else log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"; fi
rm -rf "$R"; mkdir -p "$R"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl; kubectl version --client -o json | python3 -c 'import json,sys; print("kubectl", json.load(sys.stdin)["clientVersion"]["gitVersion"])' | tee -a "$O/proof.log"
if [ "$SIDE" = kind ]; then
  # Oracle leg: the same cases against upstream v1.37.3 (single-node kind). Pinned kind binary; node image built from the
  # official release artifacts (no prebuilt kindest/node exists for the exact patch), as tools/e2e-extended does.
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-adm/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkadm --image "rk-adm/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
  k get --raw=/readyz >/dev/null || die "kind apiserver never ready"
  k version -o json >"$O/kind-version.json" 2>&1 || true
else
"$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6443 \
  --advertise-host 127.0.0.1 --node-name rkadm-node --data-dir "$R/data" --kubeconfig "$KC" >"$O/rk.log" 2>&1 & RK_PID=$!
for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || die "server exited"; [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
k get --raw=/readyz >/dev/null || die "server never ready"
fi
# The webhook listens on the runner's primary non-loopback address: the apiserver never dials loopback, link-local,
# unspecified, broadcast or multicast webhook destinations (webhook/client.rs check_destination; both sides).
WH_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}' | head -n 1)
# kind's apiserver runs in a container on the "kind" docker network: the webhook binds the host's address on that bridge
if [ "$SIDE" = kind ]; then WH_IP=$(docker network inspect kind -f '{{range .IPAM.Config}}{{if .Gateway}}{{.Gateway}} {{end}}{{end}}' | tr ' ' '\n' | grep -E '^[0-9.]+$' | head -n 1); fi
[[ "$WH_IP" =~ ^[0-9.]+$ ]] && [[ "$WH_IP" != 127.* ]] || die "no non-loopback IPv4 for the webhook ($WH_IP)"
# A CA plus a CA:FALSE serverAuth leaf: rustls/webpki refuses a CA certificate used as the end entity (r4 run 49246879220:
# CaUsedAsEndEntity on both sides).
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=rk-echo-ca -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$R/ca.key" -out "$R/ca.crt" >/dev/null 2>&1 || die "webhook CA"
openssl req -newkey rsa:2048 -nodes -subj /CN=rk-echo -keyout "$R/wh.key" -out "$R/wh.csr" >/dev/null 2>&1 || die "webhook CSR"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:%s\n' "$WH_IP" >"$R/wh.ext"
openssl x509 -req -in "$R/wh.csr" -CA "$R/ca.crt" -CAkey "$R/ca.key" -CAcreateserial -days 1 -extfile "$R/wh.ext" \
  -out "$R/wh.crt" >/dev/null 2>&1 || die "webhook leaf"
openssl verify -CAfile "$R/ca.crt" "$R/wh.crt" >/dev/null || die "webhook leaf does not verify against the CA"
: >"$WL"; RK_WH_BIND=$WH_IP python3 -I "$HERE/echo_webhook.py" "$PORT" "$R/wh.crt" "$R/wh.key" "$WL" "$R/slow.txt" >"$O/webhook.out" 2>&1 & WH_PID=$!
CA=$(base64 -w0 "$R/ca.crt")
k create namespace "$NS" >/dev/null; k label namespace "$NS" rk-adm=1 >/dev/null
for kind in Validating Mutating; do lk=$(echo "$kind" | tr 'A-Z' 'a-z'); k apply -f - >/dev/null <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ${kind}WebhookConfiguration
metadata: {name: rk-adm-echo-$lk}
webhooks:
- name: $lk.echo.rk-adm.test
  clientConfig: {url: "https://$WH_IP:$PORT/$lk", caBundle: "$CA"}
  rules:
  - {apiGroups: [""], apiVersions: [v1], resources: [configmaps], operations: [CREATE, UPDATE, DELETE], scope: Namespaced}
  - {apiGroups: [""], apiVersions: [v1], resources: [pods], operations: [DELETE], scope: Namespaced}
  - {apiGroups: [rkadm.example.com], apiVersions: [v1], resources: [widgets], operations: [DELETE], scope: Namespaced}
  namespaceSelector: {matchLabels: {rk-adm: "1"}}
  admissionReviewVersions: [v1]
  sideEffects: None
  failurePolicy: Fail
  timeoutSeconds: 10
- name: $lk.cluster.echo.rk-adm.test
  clientConfig: {url: "https://$WH_IP:$PORT/$lk", caBundle: "$CA"}
  rules:
  - {apiGroups: [""], apiVersions: [v1], resources: [namespaces], operations: [DELETE], scope: Cluster}
  - {apiGroups: [apiextensions.k8s.io], apiVersions: [v1], resources: [customresourcedefinitions], operations: [DELETE], scope: Cluster}
  objectSelector: {matchLabels: {rk-adm: "1"}}
  admissionReviewVersions: [v1]
  sideEffects: None
  failurePolicy: Fail
  timeoutSeconds: 10
EOF
done
# Probe until both webhooks have been called; early probes fail until the hook configs are live (set -e: guard them).
for _ in $(seq 1 60); do k -n "$NS" create configmap rk-probe --dry-run=server >/dev/null 2>"$O/probe.err" || true; [ "$(grep -c '"name": "rk-probe"' "$WL" || true)" -ge 2 ] && break; sleep 1; done
[ "$(grep -c '"name": "rk-probe"' "$WL" || true)" -ge 2 ] || { cat "$O/probe.err"; die "webhooks never called (both validating and mutating)"; }
log "[1] webhooks live"

cm() { cat <<EOF
apiVersion: v1
kind: ConfigMap
metadata: {name: $1, namespace: $NS}
data: {k: "$2"}
EOF
}
mark() { wc -l <"$WL"; }
check() { # case mark name operation dry(true|false) python-expr-on-options
  python3 -I - "$WL" "$2" "$3" "$4" "$5" "$6" <<'PY' && return 0 || return 1
import json, sys
wl, mark, name, op, dry, expr = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5] == "true", sys.argv[6]
recs = [json.loads(l) for l in open(wl).read().splitlines()[mark:] if l.strip()]
recs = [r for r in recs if r["name"] == name and r["operation"] == op]
hooks = {}
for r in recs:
    o = r.get("options") or {}
    ok = bool(r.get("dryRun")) == dry and eval(expr, {}, {"o": o, "r": r})
    hooks[r["hook"]] = hooks.get(r["hook"], False) or ok
    print(f"  {r['hook']} {op} dryRun={r.get('dryRun')} options={json.dumps(o, sort_keys=True)}")
sys.exit(0 if hooks.get("validating") and hooks.get("mutating") else 1)
PY
}
run_case() { # id mark name op dry expr
  local out; if out=$(check "$@" 2>&1); then case_line "$1" PASS "$(echo "$out" | head -1 | cut -c1-200)"
  else case_line "$1" FAIL "want options $6 on both hooks; saw: $(echo "$out" | tr '\n' ' ' | cut -c1-300)"; fi; echo "$out" >>"$O/evidence.txt"; }
FM='o.get("fieldManager") == "rc17-check" and o.get("fieldValidation") == "Strict"'
APPLY=(apply --server-side --field-manager=rc17-check --validate=strict -f -)

log "[2] server-side apply create/update (+ dry runs)"
m=$(mark); cm rk-ssa v1 | k "${APPLY[@]}" >/dev/null 2>>"$O/ops.err" || true
run_case ssa_create "$m" rk-ssa CREATE false "$FM"
m=$(mark); cm rk-ssa v2 | k "${APPLY[@]}" >/dev/null 2>>"$O/ops.err" || true
run_case ssa_update "$m" rk-ssa UPDATE false "$FM"
m=$(mark); cm rk-ssa-dry v1 | k "${APPLY[@]}" --dry-run=server >/dev/null 2>>"$O/ops.err" || true
run_case ssa_dryrun_create "$m" rk-ssa-dry CREATE true "$FM"
k -n "$NS" get configmap rk-ssa-dry >/dev/null 2>&1 && case_line ssa_dryrun_create_persisted FAIL "dry-run create persisted the object" \
  || case_line ssa_dryrun_create_persisted PASS "dry-run create persisted nothing"
m=$(mark); cm rk-ssa v3 | k "${APPLY[@]}" --dry-run=server >/dev/null 2>>"$O/ops.err" || true
run_case ssa_dryrun_update "$m" rk-ssa UPDATE true "$FM"
[ "$(k -n "$NS" get configmap rk-ssa -o 'jsonpath={.data.k}')" = v2 ] && case_line ssa_dryrun_update_persisted PASS "dry-run update persisted nothing" \
  || case_line ssa_dryrun_update_persisted FAIL "dry-run update changed the object"

log "[3] delete --cascade=foreground (+ UID precondition)"
k -n "$NS" create configmap rk-del1 >/dev/null; k -n "$NS" create configmap rk-del2 >/dev/null
m=$(mark); k -n "$NS" delete configmap rk-del1 --cascade=foreground --wait=false >/dev/null 2>>"$O/ops.err" || true
run_case delete_foreground "$m" rk-del1 DELETE false 'o.get("propagationPolicy") == "Foreground"'
UID2=$(k -n "$NS" get configmap rk-del2 -o 'jsonpath={.metadata.uid}')
printf '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Foreground","preconditions":{"uid":"%s"}}' "$UID2" >"$R/delopts.json"
m=$(mark); k delete --raw "/api/v1/namespaces/$NS/configmaps/rk-del2" -f "$R/delopts.json" >/dev/null 2>>"$O/ops.err" || true
run_case delete_foreground_uid "$m" rk-del2 DELETE false "o.get('propagationPolicy') == 'Foreground' and (o.get('preconditions') or {}).get('uid') == '$UID2'"

log "[4] ValidatingAdmissionPolicy on request.options.fieldManager"
k apply -f - >/dev/null <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: rk-adm-deny-blocked-manager}
spec:
  failurePolicy: Fail
  matchConstraints:
    namespaceSelector: {matchLabels: {rk-adm: "1"}}
    resourceRules: [{apiGroups: [""], apiVersions: [v1], resources: [configmaps], operations: [CREATE]}]
  validations:
  - expression: "!has(request.options) || !has(request.options.fieldManager) || request.options.fieldManager != 'blocked'"
    message: "fieldManager 'blocked' is denied"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: rk-adm-deny-blocked-manager}
spec:
  policyName: rk-adm-deny-blocked-manager
  validationActions: [Deny]
  matchResources: {namespaceSelector: {matchLabels: {rk-adm: "1"}}}
EOF
code_of() { # HTTP status of the last write request kubectl made (klog text or structured -v=6 lines)
  k -v=6 "$@" 2>&1 | python3 -Ic '
import re, sys
code = ""
for l in sys.stdin:
    m = re.search(r"verb=\"(POST|PUT|PATCH)\".*status=\"(\d{3})", l) or re.search(r"\b(POST|PUT|PATCH) https://\S+ (\d{3}) ", l)
    if m:
        code = m.group(2)
print(code)' || true; }   # kubectl exits non-zero on the 422 under test: pipefail + set -e must not end the run
# activation: the allowed manager must be admitted (proves the policy compiled), then wait up to 60 s for a deny
ok_code=; for _ in $(seq 1 30); do ok_code=$(code_of -n "$NS" create configmap rk-vap-ok --field-manager=allowed --dry-run=server -o name); [ "$ok_code" = 201 ] && break; sleep 2; done
for _ in $(seq 1 30); do c=$(code_of -n "$NS" create configmap rk-vap-blocked --field-manager=blocked --dry-run=server -o name); [ "$c" = 422 ] && break; sleep 2; done
blocked=$(code_of -n "$NS" create configmap rk-vap-blocked --field-manager=blocked -o name)
allowed=$(code_of -n "$NS" create configmap rk-vap-ok --field-manager=allowed -o name)
log "VAP: blocked=$blocked allowed=$allowed (dry-run allowed=$ok_code)"
[ "$blocked" = 422 ] && [ "$allowed" = 201 ] && case_line vap_field_manager PASS "fieldManager=blocked -> 422, allowed -> 201" \
  || case_line vap_field_manager FAIL "fieldManager=blocked -> ${blocked:-?} (want 422), allowed -> ${allowed:-?} (want 201)"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"

# ------------------------------------------------------------------------------------------------- r3
first() { # mark name op python-expr: the FIRST review per hook (validating AND mutating) after mark satisfies expr
  python3 -I - "$WL" "$1" "$2" "$3" "$4" <<'PY' && return 0 || return 1
import json, sys
wl, mark, name, op, expr = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
recs = [json.loads(l) for l in open(wl).read().splitlines()[mark:] if l.strip()]
firsts = {}
for r in recs:
    if r["name"] == name and r["operation"] == op and r["hook"] not in firsts:
        firsts[r["hook"]] = r
ok = True
for h in ("validating", "mutating"):
    r = firsts.get(h)
    if r is None:
        print(f"  {h} {op} {name}: NO review"); ok = False; continue
    o = r.get("options") or {}
    good = bool(eval(expr, {}, {"o": o, "r": r}))
    ok = ok and good
    print(f"  {h} {op} {name} first: dryRun={r.get('dryRun')} options={json.dumps(o, sort_keys=True)}")
sys.exit(0 if ok else 1)
PY
}
fcase() { # id mark name op expr
  local out; if out=$(first "${@:2}" 2>&1); then case_line "$1" PASS "$(echo "$out" | tr '\n' ' ' | cut -c1-300)"
  else case_line "$1" FAIL "want first-review options $5; saw: $(echo "$out" | tr '\n' ' ' | cut -c1-400)"; fi; echo "$1: $out" >>"$O/evidence.txt"; }
nrev() { python3 -I -c 'import json,sys; print(sum(1 for l in open(sys.argv[1]) if l.strip() and (lambda r: r["name"]==sys.argv[2] and r["operation"]=="DELETE" and r["hook"]==sys.argv[3])(json.loads(l))))' "$WL" "$1" "$2"; }
draw() { # path json-body -> stderr+stdout of a raw DELETE (warnings included)
  printf '%s' "$2" >"$R/del.json"; k delete --raw "$1" -f "$R/del.json" 2>&1 || true; }
I64MIN=-9223372036854775808; I64MAX=9223372036854775807

log "[r3-1] Namespace DELETE gracePeriodSeconds=-1"
k create namespace rk-adm-ns1 >/dev/null 2>>"$O/ops.err" || true; k label namespace rk-adm-ns1 rk-adm=1 >/dev/null 2>>"$O/ops.err" || true
m=$(mark); draw /api/v1/namespaces/rk-adm-ns1 '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":-1}' >"$O/ns1-delete.out"
fcase ns_delete_grace_minus1 "$m" rk-adm-ns1 DELETE 'o.get("gracePeriodSeconds") == -1'

log "[r3-2] CRD DELETE with options"
k apply -f - >/dev/null 2>>"$O/ops.err" <<'EOF' || log "CRD apply failed"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: gadgets.rkadm.example.com, labels: {rk-adm: "1"}}
spec:
  group: rkadm.example.com
  scope: Namespaced
  names: {plural: gadgets, singular: gadget, kind: Gadget}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
EOF
for _ in $(seq 1 30); do [ "$(k get crd gadgets.rkadm.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
CUID=$(k get crd gadgets.rkadm.example.com -o 'jsonpath={.metadata.uid}' 2>/dev/null || true)
m=$(mark); draw /apis/apiextensions.k8s.io/v1/customresourcedefinitions/gadgets.rkadm.example.com \
  "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"gracePeriodSeconds\":5,\"propagationPolicy\":\"Background\",\"preconditions\":{\"uid\":\"$CUID\"}}" >"$O/crd-delete.out"
fcase crd_delete_options "$m" gadgets.rkadm.example.com DELETE "o.get('gracePeriodSeconds') == 5 and o.get('propagationPolicy') == 'Background' and (o.get('preconditions') or {}).get('uid') == '$CUID'"

log "[r3-3] Pod DELETE grace 0 / absent / int64 min / int64 max (+ Warn VAP view)"
k apply -f - >/dev/null 2>>"$O/ops.err" <<EOF || log "Warn VAP apply failed"
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: rk-adm-warn-delete-options}
spec:
  failurePolicy: Ignore
  matchConstraints:
    namespaceSelector: {matchLabels: {rk-adm: "1"}}
    resourceRules: [{apiGroups: [""], apiVersions: [v1], resources: [pods], operations: [DELETE]}]
  validations:
  - expression: "false"
    message: "rkopts unavailable"
    messageExpression: "'rkopts grace=' + (has(request.options) && has(request.options.gracePeriodSeconds) ? string(request.options.gracePeriodSeconds) : 'absent')"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: rk-adm-warn-delete-options}
spec:
  policyName: rk-adm-warn-delete-options
  validationActions: [Warn]
  matchResources: {namespaceSelector: {matchLabels: {rk-adm: "1"}}}
EOF
pod() { cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $NS}
spec: {terminationGracePeriodSeconds: 30, containers: [{name: c, image: registry.k8s.io/pause:3.10}]}
EOF
}
for n in rk-vapwarm rk-pg0 rk-pgabs rk-pgmin rk-pgmax; do pod "$n" | k apply -f - >/dev/null 2>>"$O/ops.err" || true; done
# the Warn VAP is live once a warm-up delete reports a warning (up to 60 s)
for _ in $(seq 1 30); do pod rk-vapwarm | k apply -f - >/dev/null 2>&1 || true; w=$(draw "/api/v1/namespaces/$NS/pods/rk-vapwarm" '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0}'); grep -q rkopts <<<"$w" && break; sleep 2; done
pgcase() { # id pod body expr vap-expected
  local m out; m=$(mark); out=$(draw "/api/v1/namespaces/$NS/pods/$2" "$3"); echo "$2: $out" >>"$O/pod-delete.out"
  fcase "$1" "$m" "$2" DELETE "$4"
  if grep -q "rkopts grace=$5\b" <<<"$out"; then case_line "vap_$1" PASS "Warn VAP: $(grep -o 'rkopts grace=[^ "]*' <<<"$out" | head -1)"
  else case_line "vap_$1" FAIL "Warn VAP want 'rkopts grace=$5'; client saw: $(tr '\n' ' ' <<<"$out" | cut -c1-250)"; fi; }
pgcase pod_delete_grace_0 rk-pg0 '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0}' 'o.get("gracePeriodSeconds") == 0' 0
pgcase pod_delete_grace_absent rk-pgabs '{"kind":"DeleteOptions","apiVersion":"v1"}' '"gracePeriodSeconds" not in o' absent
pgcase pod_delete_grace_min rk-pgmin "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"gracePeriodSeconds\":$I64MIN}" "o.get('gracePeriodSeconds') == $I64MIN" "$I64MIN"
# pod_delete_grace_max runs LAST: on rc16 and r4b the int64-max grace killed the server (tokio Instant overflow, run
# 49253939669), which voided every later case

log "[r3-4] DeleteCollection: every item's review has the original options"
for n in rk-dc1 rk-dc2 rk-dc3; do k -n "$NS" create configmap "$n" >/dev/null 2>>"$O/ops.err" || true; k -n "$NS" label configmap "$n" set=dc >/dev/null 2>>"$O/ops.err" || true; done
m=$(mark); draw "/api/v1/namespaces/$NS/configmaps?labelSelector=set%3Ddc" '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0,"propagationPolicy":"Background"}' >"$O/dc-delete.out"
dcok=0; dcwhy=""; for n in rk-dc1 rk-dc2 rk-dc3; do if out=$(first "$m" "$n" DELETE 'o.get("gracePeriodSeconds") == 0 and o.get("propagationPolicy") == "Background"' 2>&1); then dcok=$((dcok + 1)); fi; dcwhy+="$(echo "$out" | tr '\n' ' ' | cut -c1-160) "; done
left=$(k -n "$NS" get configmaps -l set=dc --no-headers 2>/dev/null | wc -l || true)
[ "$dcok" = 3 ] && [ "$left" = 0 ] && case_line deletecollection_item_options PASS "3/3 items: first review per hook has gracePeriodSeconds 0 + Background; 0 left: $dcwhy" \
  || case_line deletecollection_item_options FAIL "$dcok/3 items with the original options, $left left: $dcwhy"

log "[r3-5] dryRun=All on create/update/patch/delete"
k -n "$NS" create configmap rk-dry --from-literal=k=v1 >/dev/null 2>>"$O/ops.err" || true
DRY='r.get("dryRun") is True and o.get("dryRun") == ["All"]'
m=$(mark); k -n "$NS" create configmap rk-dry-new --from-literal=k=v1 --dry-run=server >/dev/null 2>>"$O/ops.err" || true
fcase dryrun_create "$m" rk-dry-new CREATE "$DRY"
k -n "$NS" get configmap rk-dry-new >/dev/null 2>&1 && case_line dryrun_create_persisted FAIL "dry-run create stored rk-dry-new" || case_line dryrun_create_persisted PASS "nothing stored"
k -n "$NS" get configmap rk-dry -o json 2>>"$O/ops.err" | python3 -Ic 'import json,sys; d=json.load(sys.stdin); d["data"]["k"]="v2"; print(json.dumps(d))' >"$R/upd.json" || true
m=$(mark); k replace --dry-run=server -f "$R/upd.json" >/dev/null 2>>"$O/ops.err" || true
fcase dryrun_update "$m" rk-dry UPDATE "$DRY"
m2=$(mark); k -n "$NS" patch configmap rk-dry --type=merge -p '{"data":{"k":"v3"}}' --dry-run=server >/dev/null 2>>"$O/ops.err" || true
fcase dryrun_patch "$m2" rk-dry UPDATE "$DRY"
m3=$(mark); k -n "$NS" delete configmap rk-dry --dry-run=server >/dev/null 2>>"$O/ops.err" || true
fcase dryrun_delete "$m3" rk-dry DELETE "$DRY"
v=$(k -n "$NS" get configmap rk-dry -o 'jsonpath={.data.k}' 2>&1 || true)
[ "$v" = v1 ] && case_line dryrun_update_patch_delete_persisted PASS "rk-dry still exists with k=v1 after dry-run update, patch and delete" \
  || case_line dryrun_update_patch_delete_persisted FAIL "rk-dry after dry-run update/patch/delete: '$v'"

log "[r3-6] finalizing Namespace: a DELETE retry adds no admission review"
k apply -f - >/dev/null 2>>"$O/ops.err" <<'EOF' || log "ns2 apply failed"
apiVersion: v1
kind: Namespace
metadata: {name: rk-adm-ns2, labels: {rk-adm: "1"}, finalizers: [rk-adm.test/hold]}
EOF
k delete namespace rk-adm-ns2 --wait=false >"$O/ns2-delete1.out" 2>&1 || true
sleep 20   # the namespace controller's own work settles first (its final DELETE is not the retry under test)
ph=$(k get namespace rk-adm-ns2 -o 'jsonpath={.status.phase}' 2>&1 || true); v1=$(nrev rk-adm-ns2 validating); u1=$(nrev rk-adm-ns2 mutating)
rc2=0; k delete namespace rk-adm-ns2 --wait=false >"$O/ns2-delete2.out" 2>&1 || rc2=$?
sleep 5; v2=$(nrev rk-adm-ns2 validating); u2=$(nrev rk-adm-ns2 mutating)
[ "$ph" = Terminating ] && [ "$v1" -ge 1 ] && [ "$u1" -ge 1 ] && [ "$v2" = "$v1" ] && [ "$u2" = "$u1" ] \
  && case_line ns_finalizing_retry_no_review PASS "rk-adm-ns2 $ph (finalizer held): reviews validating/mutating $v1/$u1 -> after the retry (kubectl rc=$rc2: $(tr '\n' ' ' <"$O/ns2-delete2.out" | cut -c1-120)) $v2/$u2" \
  || case_line ns_finalizing_retry_no_review FAIL "rk-adm-ns2 phase=$ph reviews v/m $v1/$u1 -> $v2/$u2 after the retry (rc=$rc2: $(tr '\n' ' ' <"$O/ns2-delete2.out" | cut -c1-160))"
k patch namespace rk-adm-ns2 --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true
log "[r4] concurrent deletes: the first is held in the validating webhook, the second commits meanwhile"
cls() { # rc + client text -> HTTP class
  if [ "$1" = 0 ]; then echo 200; elif grep -q NotFound <<<"$2"; then echo 404; elif grep -q Conflict <<<"$2"; then echo 409
  elif grep -qiE 'InternalError|\(500\)|500 Internal' <<<"$2"; then echo 5xx; else echo "other:$(tr '\n' ' ' <<<"$2" | cut -c1-120)"; fi; }
race() { # id path name recreate(0|1) manifest-fn
  local id=$1 path=$2 name=$3 rec=$4 mk=$5 u1 u2 arc brc atext btext ca cb after
  u1=$(k get --raw "$path" 2>/dev/null | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["metadata"]["uid"])' 2>/dev/null || true)
  echo "$name" >>"$R/slow.txt"
  printf '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0}' >"$R/race-$id.json"
  ( arc=0; k delete --raw "$path" -f "$R/race-$id.json" >"$R/race-$id-A.out" 2>&1 || arc=$?; echo "$arc" >"$R/race-$id-A.rc" ) &
  local apid=$!
  sleep 1.5
  brc=0; btext=$(k delete --raw "$path" -f "$R/race-$id.json" 2>&1) || brc=$?
  u2=""
  if [ "$rec" = 1 ]; then
    for _ in $(seq 1 20); do k get --raw "$path" >/dev/null 2>&1 || break; sleep 0.2; done
    "$mk" | k apply -f - >/dev/null 2>>"$O/ops.err" || true
    u2=$(k get --raw "$path" 2>/dev/null | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["metadata"]["uid"])' 2>/dev/null || true)
  fi
  wait "$apid" || true; arc=$(cat "$R/race-$id-A.rc" 2>/dev/null || echo "?"); atext=$(cat "$R/race-$id-A.out" 2>/dev/null)
  ca=$(cls "$arc" "$atext"); cb=$(cls "$brc" "$btext"); sleep 2
  after=$(k get --raw "$path" 2>/dev/null | python3 -Ic 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["uid"], "terminating" if m.get("deletionTimestamp") else "live")' 2>/dev/null || echo gone)
  local held; held=$(python3 -I -c 'import json,sys; print(sum(1 for l in open(sys.argv[1]) if l.strip() and (lambda r: r["name"]==sys.argv[2] and r.get("held"))(json.loads(l))))' "$WL" "$name")
  local why; why="$name uid1=$u1: held A -> $ca, B -> $cb, recreated uid2=${u2:--}; after: $after; held reviews $held; A: $(tr '\n' ' ' <<<"$atext" | cut -c1-140)"
  local ok=1
  [ "$held" = 1 ] || ok=0
  [ "$cb" = 200 ] || ok=0
  [[ "$ca" == 5xx || "$ca" == other:* ]] && ok=0
  if [ "$rec" = 1 ]; then [ -n "$u2" ] && [[ "$after" == "$u2 live" ]] || ok=0; else [[ "$after" == gone || "$after" == *terminating ]] || ok=0; fi
  [ "$ok" = 1 ] && case_line "$id" PASS "$why" || case_line "$id" FAIL "$why"
  echo "$id: $why" >>"$O/evidence.txt"; }
k create namespace rk-race-ns >/dev/null 2>>"$O/ops.err" || true; k label namespace rk-race-ns rk-adm=1 >/dev/null 2>>"$O/ops.err" || true
race race_delete_namespace /api/v1/namespaces/rk-race-ns rk-race-ns 0 true
racepod() { pod rk-race-pod; }
racepod | k apply -f - >/dev/null 2>>"$O/ops.err" || true
race race_delete_pod_recreated "/api/v1/namespaces/$NS/pods/rk-race-pod" rk-race-pod 1 racepod
log "[r5] admission-options r5: orphan-last-finalizer delete (dry / RV-pinned / unpinned), Namespace first-delete retry RV, delayed Pod delete past its deadline, a hold finalizer gained before removal"
# Upstream reference (k8s.io/apiserver registry/generic/registry/store.go Delete, as read for this harness): an object whose
# only finalizer is "orphan" deleted with Background takes the errDeleteNow path: deleteValidation (= mutating + validating
# admission on DELETE) runs once inside the update attempt; a dry run returns right there (ONE review per hook); a live
# unpinned delete runs it again inside Storage.Delete (two per hook); an RV-pinned one conflicts first (one review, 409).
# A pending-graceful retry returns before any deleteValidation. The kind leg (SIDE=kind) is the upstream oracle.
revs() { # mark name -> "<validating> <mutating> dry=[...] held=<n>" DELETE reviews after mark
  python3 -I - "$WL" "$1" "$2" <<'PY'
import json, sys
wl, mark, name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
recs = [json.loads(l) for l in open(wl).read().splitlines()[mark:] if l.strip()]
recs = [r for r in recs if r["name"] == name and r["operation"] == "DELETE"]
v = sum(1 for r in recs if r["hook"] == "validating"); m = sum(1 for r in recs if r["hook"] == "mutating")
print(f"{v} {m} dry={sorted(set(str(r.get('dryRun')) for r in recs))} held={sum(1 for r in recs if r.get('held'))}")
PY
}
getm() { # path -> "rv=<rv> dt=<deletionTimestamp|-> grace=<deletionGracePeriodSeconds|-> fin=<finalizers|->" or "gone"
  local j; j=$(k get --raw "$1" 2>/dev/null) || { echo gone; return 0; }
  python3 -I -c 'import json,sys
m = json.loads(sys.argv[1])["metadata"]
print("rv=%s dt=%s grace=%s fin=%s" % (m.get("resourceVersion"), m.get("deletionTimestamp", "-"), m.get("deletionGracePeriodSeconds", "-"), ",".join(m.get("finalizers") or []) or "-"))' "$j"; }
fld() { sed -nE "s/.*\\b$1=([^ ]*).*/\\1/p" <<<"$2"; }
bsum() { # client output -> short body summary
  python3 -I -c 'import json,sys
t = sys.argv[1]
try: d = json.loads(t)
except ValueError: print("text:" + " ".join(t.split())[:160]); sys.exit()
m = d.get("metadata") or {}
print("kind=%s status=%s details=%s meta=%s" % (d.get("kind"), d.get("status", "-"), json.dumps(d.get("details", "-"), sort_keys=True)[:120], json.dumps({x: m[x] for x in ("name", "uid", "resourceVersion", "finalizers", "deletionTimestamp") if x in m}, sort_keys=True)))' "$1"; }
drc() { printf '%s' "$2" >"$R/del.json"; k delete --raw "$1" -f "$R/del.json" 2>&1; }
CMP=/api/v1/namespaces/$NS/configmaps
orph_cm() { printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: %s, namespace: %s, finalizers: [orphan]}\ndata: {k: v}\n' "$1" "$NS"; }

# (a) orphan as the last finalizer, Background: dryRun=All, then RV-pinned live, then unpinned live
orph_cm rk-orph | k apply -f - >/dev/null 2>>"$O/ops.err" || true
g0=$(getm "$CMP/rk-orph"); rv0=$(fld rv "$g0")
m=$(mark); rc=0; out=$(drc "$CMP/rk-orph" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background","dryRun":["All"]}') || rc=$?
sleep 1; r=$(revs "$m" rk-orph); g1=$(getm "$CMP/rk-orph"); echo "orphan dry: rc=$rc $out" >>"$O/evidence.txt"
why="before: $g0; dryRun=All Background -> rc=$rc body $(bsum "$out"); reviews v/m: $r; GET after: $g1"
[ "$rc" = 0 ] && [[ "$r" == "1 1 dry=['True']"* ]] && [ "$g1" = "$g0" ] && case_line orphan_last_dryrun_one_review PASS "$why" \
  || case_line orphan_last_dryrun_one_review FAIL "$why (want rc 0, exactly 1 dry review per hook, object unchanged)"
m=$(mark); rc=0; out=$(drc "$CMP/rk-orph" "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"propagationPolicy\":\"Background\",\"preconditions\":{\"resourceVersion\":\"$rv0\"}}") || rc=$?
sleep 1; r=$(revs "$m" rk-orph); g2=$(getm "$CMP/rk-orph"); echo "orphan pinned: rc=$rc $out" >>"$O/evidence.txt"
why="preconditions.resourceVersion=$rv0 Background -> rc=$rc body $(bsum "$out"); reviews v/m: $r; GET after: $g2"
# coordinator ruling (audit2 R4-01 reading of upstream): the precondition is replaced by the unfilled output's empty RV, so the
# request conflicts before the removal admission: exactly 1 review per hook, 409, the object still present
[ "$rc" != 0 ] && grep -qiE 'conflict|409' <<<"$out" && [[ "$r" == "1 1 "* ]] && [ "$g2" != gone ] && case_line orphan_last_rv_pinned_live_conflicts PASS "$why" \
  || case_line orphan_last_rv_pinned_live_conflicts FAIL "$why (want 409 Conflict after exactly 1 review per hook, the object still present)"
orph_cm rk-orph2 | k apply -f - >/dev/null 2>>"$O/ops.err" || true
m=$(mark); rc=0; out=$(drc "$CMP/rk-orph2" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}') || rc=$?
sleep 1; r=$(revs "$m" rk-orph2); g3=$(getm "$CMP/rk-orph2"); echo "orphan unpinned: rc=$rc $out" >>"$O/evidence.txt"
why="unpinned Background -> rc=$rc body $(bsum "$out"); reviews v/m: $r; GET after: $g3"
[ "$rc" = 0 ] && [[ "$r" == "2 2 "* ]] && [ "$g3" = gone ] && case_line orphan_last_unpinned_live_deletes PASS "$why" \
  || case_line orphan_last_unpinned_live_deletes FAIL "$why (want 200, exactly 2 reviews per hook = update attempt + Storage.Delete, the object gone)"

# (b) Namespace first-delete retry that changes nothing: B commits the first delete while A is held; A, B and GET agree
k apply -f - >/dev/null 2>>"$O/ops.err" <<'EOF' || log "r5 ns apply failed"
apiVersion: v1
kind: Namespace
metadata: {name: rk-r5-ns, labels: {rk-adm: "1"}, finalizers: [rk-adm.test/hold]}
EOF
echo rk-r5-ns >>"$R/slow.txt"; printf '{"kind":"DeleteOptions","apiVersion":"v1"}' >"$R/r5ns.json"
( arc=0; k delete --raw /api/v1/namespaces/rk-r5-ns -f "$R/r5ns.json" >"$R/r5ns-A.out" 2>&1 || arc=$?; echo "$arc" >"$R/r5ns-A.rc" ) &
apid=$!; sleep 1.5
brc=0; k delete --raw /api/v1/namespaces/rk-r5-ns -f "$R/r5ns.json" >"$R/r5ns-B.out" 2>&1 || brc=$?
wait "$apid" || true; arc=$(cat "$R/r5ns-A.rc" 2>/dev/null || echo "?")
k get --raw /api/v1/namespaces/rk-r5-ns >"$R/r5ns-G.out" 2>&1 || true
cp "$R"/r5ns-*.out "$O/" 2>/dev/null || true
nsv=$(python3 -I - "$R/r5ns-B.out" "$R/r5ns-A.out" "$R/r5ns-G.out" <<'PY'
import json, sys
def load(p):
    try: return json.load(open(p))
    except (ValueError, OSError): return None
b, a, g = (load(p) for p in sys.argv[1:4])
rv = lambda d: (d or {}).get("metadata", {}).get("resourceVersion")
def flat(d, p=""):
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            if k in ("resourceVersion", "managedFields"): continue
            out.update(flat(v, f"{p}.{k}"))
    else: out[p] = json.dumps(d, sort_keys=True)
    return out
fb, fa = flat(b), flat(a)
diff = sorted(k for k in set(fb) | set(fa) if fb.get(k) != fa.get(k))
ctl = all(k.startswith(".spec.finalizers") or k.startswith(".status.conditions") for k in diff)
print(rv(b), rv(a), rv(g), "ctl" if ctl else "other", ",".join(diff)[:200] or "-")
PY
)
read -r rvb rva rvg kindd dpaths <<<"$nsv"
why="B (committed while A held) rc=$brc rv=$rvb; A (held first delete) rc=$arc rv=$rva; GET rv=$rvg; B->A body diff: $dpaths; held reviews $(revs 0 rk-r5-ns | sed -E 's/.*held=//')"
if [ "$brc" = 0 ] && [ "$arc" = 0 ] && [ -n "$rva" ] && [ "$rvb" = "$rva" ] && [ "$rva" = "$rvg" ]; then case_line ns_first_delete_retry_same_rv PASS "$why"
elif [ "$brc" = 0 ] && [ "$arc" = 0 ] && [ -n "$rva" ] && [ "$rva" = "$rvg" ] && [ "$kindd" = ctl ] && [ "$dpaths" != - ]; then case_line ns_first_delete_retry_same_rv PASS "$why (B->A differs only in namespace-controller fields: a controller write between B and A, A itself wrote nothing)"
else case_line ns_first_delete_retry_same_rv FAIL "$why (want B = A = GET resourceVersion: the retry changes nothing)"; fi
k patch namespace rk-r5-ns --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true

# (c) a delayed Pod delete past its grace deadline stores grace 1; a later 1-second retry sends no review
k apply -f - >/dev/null 2>>"$O/ops.err" <<EOF || log "r5 pod apply failed"
apiVersion: v1
kind: Pod
metadata: {name: rk-r5-pg, namespace: $NS, finalizers: [example.com/hold]}
spec: {nodeName: rk-r5-ghost-node, terminationGracePeriodSeconds: 30, containers: [{name: c, image: registry.k8s.io/pause:3.10}]}
EOF
PGP=/api/v1/namespaces/$NS/pods/rk-r5-pg
rc1=0; drc "$PGP" '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":2}' >"$O/r5pg-1.out" || rc1=$?; p1=$(getm "$PGP")
echo rk-r5-pg >>"$R/slow.txt"
m=$(mark); rc2=0; drc "$PGP" '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":1}' >"$O/r5pg-2.out" || rc2=$?
sleep 1; r2=$(revs "$m" rk-r5-pg); p2=$(getm "$PGP")
m=$(mark); rc3=0; out=$(drc "$PGP" '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":1}') || rc3=$?
sleep 2; r3=$(revs "$m" rk-r5-pg); p3=$(getm "$PGP"); echo "r5pg retry: rc=$rc3 $out" >>"$O/evidence.txt"
dts=$(python3 -I -c 'import sys
from datetime import datetime
f = lambda s: datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").timestamp() if s not in ("", "-") else None
a, b = f(sys.argv[1]), f(sys.argv[2])
print("?" if a is None or b is None else int(a - b))' "$(fld dt "$p1")" "$(fld dt "$p2")")
why="first delete grace 2 (rc=$rc1): $p1; delayed delete grace 1 (held in the webhook, rc=$rc2, reviews v/m $r2): $p2 (deadline moved back ${dts} s; upstream: old deadline - 2 + 1 = 1 s back, already past)"
[ "$rc2" = 0 ] && [ "$(fld grace "$p2")" = 1 ] && [ "$dts" = 1 ] && [[ "$r2" == *"held=1" ]] && case_line pod_delayed_delete_past_deadline_grace1 PASS "$why" \
  || case_line pod_delayed_delete_past_deadline_grace1 FAIL "$why (want stored grace 1 with the deadline 1 s back, the delete held once)"
why="1-second retry: rc=$rc3 body $(bsum "$out"); reviews v/m: $r3; after: $p3 (before: $p2)"
[ "$rc3" = 0 ] && [[ "$r3" == "0 0 "* ]] && [ "$p3" = "$p2" ] && case_line pod_retry_one_second_no_review PASS "$why" \
  || case_line pod_retry_one_second_no_review FAIL "$why (want 200, 0 reviews on both hooks, nothing stored)"
k patch pod rk-r5-pg -n "$NS" --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true
k delete pod rk-r5-pg -n "$NS" --grace-period=0 --force >/dev/null 2>&1 || true

# (d) an object that gains example.com/hold while its delete is held in the webhook is retained, not removed
cm rk-r5-hold v1 | k apply -f - >/dev/null 2>>"$O/ops.err" || true
echo rk-r5-hold >>"$R/slow.txt"; printf '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}' >"$R/r5hold.json"
( arc=0; k delete --raw "$CMP/rk-r5-hold" -f "$R/r5hold.json" >"$R/r5hold-A.out" 2>&1 || arc=$?; echo "$arc" >"$R/r5hold-A.rc" ) &
apid=$!; sleep 1.5
prc=0; k patch configmap rk-r5-hold -n "$NS" --type=merge -p '{"metadata":{"finalizers":["example.com/hold"]}}' >"$O/r5hold-patch.out" 2>&1 || prc=$?
wait "$apid" || true; arc=$(cat "$R/r5hold-A.rc" 2>/dev/null || echo "?"); sleep 1; gh=$(getm "$CMP/rk-r5-hold")
why="delete held in the webhook (rc=$arc: $(bsum "$(cat "$R/r5hold-A.out" 2>/dev/null)")); finalizer added meanwhile (patch rc=$prc); reviews v/m $(revs 0 rk-r5-hold); after: $gh"
[ "$prc" = 0 ] && [ "$gh" != gone ] && [[ "$(fld fin "$gh")" == *example.com/hold* ]] && case_line hold_finalizer_gained_before_removal_retained PASS "$why" \
  || case_line hold_finalizer_gained_before_removal_retained FAIL "$why (want the object kept with example.com/hold)"
k patch configmap rk-r5-hold -n "$NS" --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true
# (r5 worker notes, coordinator 2026-12-14; compared with kind, reported as INFO lines, audit2 judges)
# R3-01 CRD first-delete retry: a finalizer-held CRD; A = DELETE ?gracePeriodSeconds=-1 held in its first validating
# review, B = plain DELETE committing meanwhile. In RustKube the CRD finalizer settles inside B, so A's retry really
# changes the object (A rv != B rv); report codes, rvs, review counts and B's deletionTimestamp kept.
k apply -f - >/dev/null 2>>"$O/ops.err" <<'EOF' || log "racers CRD apply failed"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: racers.rkadm.example.com, labels: {rk-adm: "1"}, finalizers: [example.com/hold]}
spec:
  group: rkadm.example.com
  scope: Namespaced
  names: {plural: racers, singular: racer, kind: Racer}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
EOF
for _ in $(seq 1 30); do [ "$(k get crd racers.rkadm.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
RCP=/apis/apiextensions.k8s.io/v1/customresourcedefinitions/racers.rkadm.example.com
m=$(mark); echo racers.rkadm.example.com >>"$R/slow.txt"
( arc=0; k delete --raw "$RCP?gracePeriodSeconds=-1" >"$R/racers-A.out" 2>&1 || arc=$?; echo "$arc" >"$R/racers-A.rc" ) &
apid=$!; sleep 1.5
brc=0; k delete --raw "$RCP" >"$R/racers-B.out" 2>&1 || brc=$?
wait "$apid" || true; arc=$(cat "$R/racers-A.rc" 2>/dev/null || echo "?")
k get --raw "$RCP" >"$R/racers-G.out" 2>&1 || true; cp "$R"/racers-*.out "$O/" 2>/dev/null || true
cv=$(python3 -I - "$R/racers-A.out" "$R/racers-B.out" "$R/racers-G.out" <<'PY2'
import json, sys
def load(p):
    try: return json.load(open(p))
    except (ValueError, OSError): return {}
a, b, g = (load(p) for p in sys.argv[1:4])
m = lambda d: d.get("metadata") or {}
print(m(a).get("resourceVersion", "-"), m(b).get("resourceVersion", "-"), m(g).get("resourceVersion", "-"),
      "yes" if m(g).get("deletionTimestamp") and m(g).get("deletionTimestamp") == m(b).get("deletionTimestamp") else "no",
      ",".join(m(g).get("finalizers") or []) or "-")
PY2
)
read -r crva crvb crvg cdtk cfin <<<"$cv"
echo "CASE crd_first_delete_retry_info INFO A(-1, held) rc=$arc rv=$crva; B rc=$brc rv=$crvb; GET rv=$crvg; A rv != B rv: $([ "$crva" != "$crvb" ] && echo yes || echo no); B's deletionTimestamp kept: $cdtk; finalizers: $cfin; reviews v/m $(revs "$m" racers.rkadm.example.com)" | tee -a "$O/cases.txt"
k patch crd racers.rkadm.example.com --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true

# R4-04 zero-grace Pod relabelled during A's paused removal: A = DELETE gracePeriodSeconds 0 (pinned to the created rv,
# and unpinned) held in its SECOND validating review (the removal step); B relabels the Pod meanwhile. Upstream
# ShouldDeleteDuringUpdate: B's update removes the Pod; A then returns 200 with the object its own update wrote.
for var in pinned free; do
  pn=rk-r5-zg-$var
  k apply -f - >/dev/null 2>>"$O/ops.err" <<EOF || log "$pn apply failed"
apiVersion: v1
kind: Pod
metadata: {name: $pn, namespace: $NS}
spec: {nodeName: rk-r5-ghost-node, terminationGracePeriodSeconds: 30, containers: [{name: c, image: registry.k8s.io/pause:3.10}]}
EOF
  PP=/api/v1/namespaces/$NS/pods/$pn
  crv=$(k get --raw "$PP" 2>/dev/null | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["metadata"]["resourceVersion"])' 2>/dev/null || true)
  if [ "$var" = pinned ]; then body="{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"gracePeriodSeconds\":0,\"preconditions\":{\"resourceVersion\":\"$crv\"}}"
  else body='{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0}'; fi
  printf '%s' "$body" >"$R/zg-$var.json"
  m=$(mark); echo "$pn@2" >>"$R/slow.txt"
  ( arc=0; k delete --raw "$PP" -f "$R/zg-$var.json" >"$R/zg-$var-A.out" 2>&1 || arc=$?; echo "$arc" >"$R/zg-$var-A.rc" ) &
  apid=$!
  for _ in $(seq 1 40); do python3 -I -c 'import json,sys; sys.exit(0 if any(l.strip() and (lambda r: r["name"]==sys.argv[2] and r.get("held"))(json.loads(l)) for l in open(sys.argv[1])) else 1)' "$WL" "$pn" 2>/dev/null && break
    [ "$(k get --raw "$PP" 2>/dev/null | python3 -Ic 'import json,sys; print(bool(json.load(sys.stdin)["metadata"].get("deletionTimestamp")))' 2>/dev/null)" = True ] && break; sleep 0.25; done
  sleep 0.5
  brc=0; k patch pod "$pn" -n "$NS" --type=merge -p '{"metadata":{"labels":{"raced":"yes"}}}' >"$R/zg-$var-B.out" 2>&1 || brc=$?
  wait "$apid" || true; arc=$(cat "$R/zg-$var-A.rc" 2>/dev/null || echo "?"); sleep 1
  cp "$R"/zg-"$var"-*.out "$O/" 2>/dev/null || true
  am=$(python3 -I -c 'import json,sys
try: d = json.load(open(sys.argv[1])); m = d.get("metadata") or {}
except (ValueError, OSError): print("A-body-unreadable"); sys.exit()
print("dt=" + ("set" if m.get("deletionTimestamp") else "-") + " dgps=" + str(m.get("deletionGracePeriodSeconds")) + " raced=" + str((m.get("labels") or {}).get("raced")) + " rv=" + str(m.get("resourceVersion", "ABSENT")))' "$R/zg-$var-A.out")
  echo "CASE pod_zero_grace_relabel_${var}_info INFO A(grace 0, ${var}) rc=$arc [$am]; B relabel rc=$brc ($(tr '\n' ' ' <"$R/zg-$var-B.out" | cut -c1-120)); after: $(getm "$PP"); reviews v/m $(revs "$m" "$pn")" | tee -a "$O/cases.txt"
  zg_after=$(getm "$PP")
  # r6 (c): the disappearance fallback answers 200 with the object A's update wrote, WITHOUT metadata.resourceVersion
  if [ "$arc" = 0 ] && [[ "$am" == *" rv=ABSENT"* ]] && [ "$zg_after" = gone ]; then case_line "pod_zero_grace_fallback_no_rv_$var" PASS "A rc=0 [$am], Pod gone"
  else case_line "pod_zero_grace_fallback_no_rv_$var" FAIL "A rc=$arc [$am], after: $zg_after (want 200 without metadata.resourceVersion, the Pod gone)"; fi
  k delete pod "$pn" -n "$NS" --grace-period=0 --force >/dev/null 2>&1 || true
done
# ---- r6 held cases (coordinator 2026-12-14, audit2 on r5)
# (a) an RV-pinned Background delete of an orphan-held ConfigMap, paused in its first review while B deletes it: A -> 404
orph_cm rk-r6-orph | k apply -f - >/dev/null 2>>"$O/ops.err" || true
g0=$(getm "$CMP/rk-r6-orph"); rv0=$(fld rv "$g0"); m=$(mark); echo rk-r6-orph >>"$R/slow.txt"
printf '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background","preconditions":{"resourceVersion":"%s"}}' "$rv0" >"$R/r6a-A.json"
( arc=0; k delete --raw "$CMP/rk-r6-orph" -f "$R/r6a-A.json" >"$R/r6a-A.out" 2>&1 || arc=$?; echo "$arc" >"$R/r6a-A.rc" ) &
apid=$!; sleep 1.5
brc=0; bout=$(drc "$CMP/rk-r6-orph" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}') || brc=$?
wait "$apid" || true; arc=$(cat "$R/r6a-A.rc" 2>/dev/null || echo "?"); aout=$(cat "$R/r6a-A.out" 2>/dev/null); sleep 1
ca=$(cls "$arc" "$aout"); cb=$(cls "$brc" "$bout"); ga=$(getm "$CMP/rk-r6-orph"); cp "$R"/r6a-A.out "$O/" 2>/dev/null || true
why="before $g0; A (pinned rv=$rv0, held) -> $ca $(bsum "$aout"); B (unpinned) -> $cb; after: $ga; reviews v/m $(revs "$m" rk-r6-orph)"
if [ "$ca" = 404 ] && [ "$cb" = 200 ] && [ "$ga" = gone ]; then case_line orphan_pinned_paused_competing_delete_404 PASS "$why"
else case_line orphan_pinned_paused_competing_delete_404 FAIL "$why (want A 404, not 409; B 200; gone)"; fi

# (b) the orphan matrix on a CR instance (Widget, finalizers [orphan]): dry 1 review, pinned 409 kept, unpinned 2 then gone
k apply -f - >/dev/null 2>>"$O/ops.err" <<'EOF' || log "widgets CRD apply failed"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.rkadm.example.com}
spec:
  group: rkadm.example.com
  scope: Namespaced
  names: {plural: widgets, singular: widget, kind: Widget}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
EOF
for _ in $(seq 1 30); do [ "$(k get crd widgets.rkadm.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
sleep 3   # discovery + webhook matching for the new resource
WDP=/apis/rkadm.example.com/v1/namespaces/$NS/widgets
orph_w() { printf 'apiVersion: rkadm.example.com/v1\nkind: Widget\nmetadata: {name: %s, namespace: %s, finalizers: [orphan]}\nspec: {k: v}\n' "$1" "$NS"; }
orph_w rk-w-orph | k apply -f - >/dev/null 2>>"$O/ops.err" || log "widget rk-w-orph apply failed: $(tail -n 1 "$O/ops.err")"
g0=$(getm "$WDP/rk-w-orph"); rv0=$(fld rv "$g0")
m=$(mark); rc=0; out=$(drc "$WDP/rk-w-orph" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background","dryRun":["All"]}') || rc=$?
sleep 1; r=$(revs "$m" rk-w-orph); g1=$(getm "$WDP/rk-w-orph")
why="Widget before: $g0; dryRun=All Background -> rc=$rc body $(bsum "$out"); reviews v/m: $r; GET after: $g1"
[ "$g0" != gone ] && [ "$rc" = 0 ] && [[ "$r" == "1 1 dry=['True']"* ]] && [ "$g1" = "$g0" ] && case_line cr_orphan_last_dryrun_one_review PASS "$why" \
  || case_line cr_orphan_last_dryrun_one_review FAIL "$why (want rc 0, exactly 1 dry review per hook, object unchanged)"
m=$(mark); rc=0; out=$(drc "$WDP/rk-w-orph" "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"propagationPolicy\":\"Background\",\"preconditions\":{\"resourceVersion\":\"$rv0\"}}") || rc=$?
sleep 1; r=$(revs "$m" rk-w-orph); g2=$(getm "$WDP/rk-w-orph")
why="Widget preconditions.resourceVersion=$rv0 Background -> rc=$rc body $(bsum "$out"); reviews v/m: $r; GET after: $g2"
[ "$rc" != 0 ] && grep -qiE 'conflict|409' <<<"$out" && [[ "$r" == "1 1 "* ]] && [ "$g2" != gone ] && case_line cr_orphan_last_rv_pinned_live_conflicts PASS "$why" \
  || case_line cr_orphan_last_rv_pinned_live_conflicts FAIL "$why (want 409 Conflict after exactly 1 review per hook, the object still present)"
orph_w rk-w-orph2 | k apply -f - >/dev/null 2>>"$O/ops.err" || true
m=$(mark); rc=0; out=$(drc "$WDP/rk-w-orph2" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}') || rc=$?
sleep 1; r=$(revs "$m" rk-w-orph2); g3=$(getm "$WDP/rk-w-orph2")
why="Widget unpinned Background -> rc=$rc body $(bsum "$out"); reviews v/m: $r; GET after: $g3"
[ "$rc" = 0 ] && [[ "$r" == "2 2 "* ]] && [ "$g3" = gone ] && case_line cr_orphan_last_unpinned_live_deletes PASS "$why" \
  || case_line cr_orphan_last_unpinned_live_deletes FAIL "$why (want 200, exactly 2 reviews per hook, the object gone)"
k patch widget rk-w-orph -n "$NS" --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true

# ---- r7 held cases (coordinator 2026-12-14: r7 rewrites the delete path as ONE driver for typed and CR deletes,
# mirroring upstream GuaranteedUpdate; audit2 on r6). The kind leg is the reference for every status code and review count.
rawreq() { # METHOD path body outfile -> prints the HTTP status (000 on a client error); the full body goes to outfile
  k config view --raw --minify -o json >"$R/kc.json" 2>/dev/null || true
  python3 -I - "$R/kc.json" "$1" "$2" "$3" "$4" "$R" <<'PY' || echo 000
import base64, http.client, json, os, ssl, sys, urllib.parse
kc, meth, path, body, outp, tmp = sys.argv[1:7]
c = json.load(open(kc)); cl = c["clusters"][0]["cluster"]; u = c["users"][0]["user"]
ctx = ssl.create_default_context()
if cl.get("insecure-skip-tls-verify"):
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
elif cl.get("certificate-authority-data"):
    ca = os.path.join(tmp, "rr-ca.crt"); open(ca, "wb").write(base64.b64decode(cl["certificate-authority-data"])); ctx.load_verify_locations(ca)
elif cl.get("certificate-authority"):
    ctx.load_verify_locations(cl["certificate-authority"])
if cl.get("tls-server-name"):
    ctx.check_hostname = False
hdr = {"Content-Type": "application/json", "Accept": "application/json"}
if u.get("client-certificate-data"):
    cf, kf = os.path.join(tmp, "rr-c.crt"), os.path.join(tmp, "rr-c.key")
    open(cf, "wb").write(base64.b64decode(u["client-certificate-data"])); open(kf, "wb").write(base64.b64decode(u["client-key-data"]))
    os.chmod(kf, 0o600); ctx.load_cert_chain(cf, kf)
elif u.get("client-certificate"):
    ctx.load_cert_chain(u["client-certificate"], u["client-key"])
if u.get("token"):
    hdr["Authorization"] = "Bearer " + u["token"]
p = urllib.parse.urlparse(cl["server"])
conn = http.client.HTTPSConnection(p.hostname, p.port or 443, context=ctx, timeout=75)   # r8b: the 34 s named-DELETE default
conn.request(meth, path, body=body.encode() if body else None, headers=hdr)
r = conn.getresponse(); data = r.read()
open(outp, "wb").write(data); print(r.status)
PY
}
sbody() { # Status/object JSON file -> one line (code reason details message | kind + keys)
  python3 -I -c 'import json,sys
try: d = json.load(open(sys.argv[1]))
except (ValueError, OSError) as e: print("unreadable:", e); sys.exit()
if d.get("kind") == "Status":
    print("Status code=%s reason=%s details=%s message=%s" % (d.get("code"), d.get("reason"), json.dumps(d.get("details"), sort_keys=True), d.get("message")))
else:
    print("kind=%s keys=%s" % (d.get("kind"), ",".join(sorted(d))))' "$1"; }
rv_of() { fld rv "$(getm "$1")"; }
plain_w() { printf 'apiVersion: rkadm.example.com/v1\nkind: Widget\nmetadata: {name: %s, namespace: %s%s}\nspec: {k: v}\n' "$1" "$NS" "${2:+, finalizers: [$2]}"; }
log "[r7] typed+CR delete driver: pinned vs concurrent delete, removal-review object, dry-run body, cleared orphan + 3rd-review denial, pinned 409 Status"

# (r6-ask 1) an RV-pinned delete held in its first review while B deletes the object: A -> 404 (not 409), typed and CR
r7_pin404() { # id path name create-cmd...
  local id=$1 path=$2 name=$3; shift 3
  "$@" | k apply -f - >/dev/null 2>>"$O/ops.err" || log "$name apply failed"
  local rv0 m acode bout brc after
  rv0=$(rv_of "$path"); m=$(mark); echo "$name" >>"$R/slow.txt"
  ( rawreq DELETE "$path" "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"preconditions\":{\"resourceVersion\":\"$rv0\"}}" "$O/$id-A.json" >"$R/$id-A.code" ) &
  local apid=$!; sleep 1.5
  brc=0; bout=$(drc "$path" '{"kind":"DeleteOptions","apiVersion":"v1"}') || brc=$?
  wait "$apid" || true; acode=$(cat "$R/$id-A.code" 2>/dev/null || echo "?"); sleep 1; after=$(getm "$path")
  local why; why="A (pinned rv=$rv0, held) -> $acode $(sbody "$O/$id-A.json"); B -> $(cls "$brc" "$bout"); after: $after; reviews v/m $(revs "$m" "$name")"
  if [ "$acode" = 404 ] && [ "$brc" = 0 ] && [ "$after" = gone ]; then case_line "$id" PASS "$why"
  else case_line "$id" FAIL "$why (want A 404 NotFound, not 409; B 200; gone)"; fi
  echo "$id: $why" >>"$O/evidence.txt"; }
r7_pin404 r7_pinned_concurrent_delete_404_cm "$CMP/rk-r7-pin-cm" rk-r7-pin-cm cm rk-r7-pin-cm v1
r7_pin404 r7_pinned_concurrent_delete_404_cr "$WDP/rk-r7-pin-w" rk-r7-pin-w plain_w rk-r7-pin-w

# (r6-ask 2) a Widget whose only finalizer is orphan, unpinned Background delete: the update attempt strips orphan in
# memory only, so the REMOVAL review (the last DELETE review per hook) must see the STORED object, still [orphan]
# (upstream: etcd3 Delete hands the current stored object to deleteValidation)
plain_w rk-r7-orphfin orphan | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7-orphfin apply failed"
m=$(mark); rc=0; out=$(drc "$WDP/rk-r7-orphfin" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}') || rc=$?
sleep 1; after=$(getm "$WDP/rk-r7-orphfin")
seq7=$(python3 -I - "$WL" "$m" rk-r7-orphfin <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]).read().splitlines()[int(sys.argv[2]):] if l.strip()]
recs = [r for r in recs if r["name"] == sys.argv[3] and r["operation"] == "DELETE"]
last = {}
for r in recs:
    last[r["hook"]] = r.get("oldFinalizers")
ok = all(last.get(h) == ["orphan"] for h in ("validating", "mutating"))
print("ok" if ok else "bad", "seq=" + ";".join("%s:%s" % (r["hook"][0], ",".join(r.get("oldFinalizers") or []) or "-") for r in recs))
PY
)
why="unpinned Background -> rc=$rc $(bsum "$out"); oldObject finalizers per DELETE review (v/m in order): ${seq7#* }; after: $after"
[ "$rc" = 0 ] && [ "${seq7%% *}" = ok ] && [ "$after" = gone ] && case_line r7_cr_orphan_removal_review_sees_stored_finalizers PASS "$why" \
  || case_line r7_cr_orphan_removal_review_sees_stored_finalizers FAIL "$why (want 200, the last review per hook with oldObject finalizers [orphan], gone)"
echo "CASE r7_cr_orphan_removal_reviews_info INFO reviews v/m $(revs "$m" rk-r7-orphfin)" | tee -a "$O/cases.txt"

# (r6-ask 3) dryRun=All DELETE of a finalizer-free Widget: the body is the empty {apiVersion, kind} object, nothing changes
plain_w rk-r7-dry | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7-dry apply failed"
g0=$(getm "$WDP/rk-r7-dry"); m=$(mark)
dcode=$(rawreq DELETE "$WDP/rk-r7-dry" '{"kind":"DeleteOptions","apiVersion":"v1","dryRun":["All"]}' "$O/r7-dry.json")
sleep 1; g1=$(getm "$WDP/rk-r7-dry")
dshape=$(python3 -I -c 'import json,sys
try: d = json.load(open(sys.argv[1]))
except (ValueError, OSError): print("bad unreadable"); sys.exit()
keys = sorted(x for x in d if d[x] not in ({}, None, ""))
print(("ok" if keys == ["apiVersion", "kind"] and d.get("kind") != "Status" else "bad"), json.dumps(d, sort_keys=True)[:240])' "$O/r7-dry.json")
why="before $g0; dryRun=All DELETE -> $dcode body ${dshape#* }; reviews v/m $(revs "$m" rk-r7-dry); after $g1"
[ "$dcode" = 200 ] && [ "${dshape%% *}" = ok ] && [ "$g0" != gone ] && [ "$g1" = "$g0" ] && case_line r7_cr_dryrun_delete_finalizer_free_empty_object PASS "$why" \
  || case_line r7_cr_dryrun_delete_finalizer_free_empty_object FAIL "$why (want 200 with only {apiVersion, kind}, the Widget unchanged)"

# (r7-ask 1) orphan-held Widget: A = unpinned Background DELETE held in its FIRST validating review; meanwhile a PATCH
# clears the finalizers; the THIRD validating review is denied (upstream: update attempt, retried update attempt on the
# cleared object, then Storage.Delete's removal review) -> the delete fails and the Widget is KEPT
plain_w rk-r7-deny orphan | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7-deny apply failed"
m=$(mark); printf 'rk-r7-deny\nrk-r7-deny!3\n' >>"$R/slow.txt"
( rawreq DELETE "$WDP/rk-r7-deny" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}' "$O/r7-deny-A.json" >"$R/r7-deny-A.code" ) &
apid=$!; sleep 1.5
prc=0; k patch widget rk-r7-deny -n "$NS" --type=merge -p '{"metadata":{"finalizers":null}}' >"$O/r7-deny-patch.out" 2>&1 || prc=$?
wait "$apid" || true; acode=$(cat "$R/r7-deny-A.code" 2>/dev/null || echo "?"); sleep 1; after=$(getm "$WDP/rk-r7-deny")
nden=$(python3 -I -c 'import json,sys; print(sum(1 for l in open(sys.argv[1]).read().splitlines()[int(sys.argv[2]):] if l.strip() and (lambda r: r["name"]=="rk-r7-deny" and r.get("denied"))(json.loads(l))))' "$WL" "$m")
why="A held in review 1 -> $acode $(sbody "$O/r7-deny-A.json"); finalizer-clearing PATCH rc=$prc; denied reviews $nden; reviews v/m $(revs "$m" rk-r7-deny); after: $after"
if [ "$prc" = 0 ] && [ "$after" != gone ] && [[ "$acode" != 2* ]]; then case_line r7_cr_orphan_cleared_third_review_denied_kept PASS "$why"
else case_line r7_cr_orphan_cleared_third_review_denied_kept FAIL "$why (want the 3rd validating review denied, A non-2xx, the Widget kept)"; fi
echo "CASE r7_cr_orphan_cleared_denied_info INFO A=$acode denied=$nden reviews v/m $(revs "$m" rk-r7-deny)" | tee -a "$O/cases.txt"
k delete widget rk-r7-deny -n "$NS" --wait=false >/dev/null 2>&1 || true

# (r7-ask 2) a Widget held by a NON-GC finalizer: A = DELETE pinned to the current rv, held in its first review; B
# relabels it meanwhile; A's guaranteed update re-reads, the precondition fails -> 409 whose message carries the storage
# key /registry/<group>/<plural>/<ns>/<name> (upstream StorageError invalid object); the Widget is kept, not terminating
plain_w rk-r7-hold example.com/hold | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7-hold apply failed"
rv0=$(rv_of "$WDP/rk-r7-hold"); m=$(mark); echo rk-r7-hold >>"$R/slow.txt"
( rawreq DELETE "$WDP/rk-r7-hold" "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"preconditions\":{\"resourceVersion\":\"$rv0\"}}" "$O/r7-409.json" >"$R/r7-409.code" ) &
apid=$!; sleep 1.5
brc=0; k patch widget rk-r7-hold -n "$NS" --type=merge -p '{"metadata":{"labels":{"raced":"yes"}}}' >"$O/r7-409-patch.out" 2>&1 || brc=$?
wait "$apid" || true; acode=$(cat "$R/r7-409.code" 2>/dev/null || echo "?"); sleep 1; after=$(getm "$WDP/rk-r7-hold")
s409=$(python3 -I - "$O/r7-409.json" "/registry/rkadm.example.com/widgets/$NS/rk-r7-hold" <<'PY'
import json, sys
try: d = json.load(open(sys.argv[1]))
except (ValueError, OSError): print("bad unreadable"); sys.exit()
det = d.get("details") or {}
ok = (d.get("kind") == "Status" and d.get("code") == 409 and d.get("reason") == "Conflict" and det.get("name") == "rk-r7-hold"
      and det.get("group") == "rkadm.example.com" and det.get("kind") == "widgets" and sys.argv[2] in (d.get("message") or ""))
print("ok" if ok else "bad", json.dumps(d, sort_keys=True, separators=(",", ":"))[:700])
PY
)
why="A (pinned rv=$rv0, held) -> $acode; relabel rc=$brc; after: $after; reviews v/m $(revs "$m" rk-r7-hold); Status: ${s409#* }"
[ "$acode" = 409 ] && [ "${s409%% *}" = ok ] && [ "$brc" = 0 ] && [ "$(fld dt "$after")" = - ] && case_line r7_cr_hold_finalizer_pinned_409_status_json PASS "$why" \
  || case_line r7_cr_hold_finalizer_pinned_409_status_json FAIL "$why (want 409 Conflict, details {name, group rkadm.example.com, kind widgets}, message with the /registry key; the Widget kept, not terminating)"
cp "$O/r7-409.json" "$O/r7-409-status.json" 2>/dev/null || true
k patch widget rk-r7-hold -n "$NS" --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true

# ---- r7p (coordinator 2026-12-14, admission r7 b8ebc1473 READY): values compared POS == kind in the verdict (VAL lines in
# values.txt; cluster-specific resourceVersions and UIDs normalized to <N1>.. / <UID1>.. by first appearance):
#   [RC16FB-02-A2-R6-03] r6_03_{rv_empty,moved_rv,replaced_uid,hold_conflict}: HTTP code + the full Status (message, status,
#     reason, code, details name/group/kind) of a conflicting Widget DELETE: preconditions rv "" on a stable Widget; rv pinned
#     to a value the Widget moved past; uid pinned to a Widget deleted and recreated under the same name; the hold-finalizer
#     write conflict (pinned DELETE held in review 1 while a relabel lands; the r7 case above)
#   [RC16FB-02-A2-R6-01] r6_01_reviews: DELETE reviews per hook (validating, mutating) when the orphan finalizer is cleared
#     during the held update (kind: 3 per hook)
#   [RC16FB-02-A2-R6-02] r6_02_oldseq: the oldObject label rk-seq per validating DELETE review when the Widget changes twice
#     during the update (reviews 1 and 2 held; label -> "1" during review 1, -> "2" during review 2; kind: [null,"1","2"])
val() { printf 'VAL %s %s\n' "$1" "$2" >>"$O/values.txt"; }
normst() { # code file -> one normalized JSON line {http, status...}
  python3 -I - "$1" "$2" <<'PY'
import json, re, sys
code, p = sys.argv[1], sys.argv[2]
try: d = json.load(open(p))
except (ValueError, OSError) as e: d = {"unreadable": str(e)}
m = {}
def sub(rx, pfx, s):
    def f(x):
        k = x.group(0)
        if k not in m: m[k] = "<%s%d>" % (pfx, sum(1 for v in m.values() if v.startswith("<" + pfx)) + 1)
        return m[k]
    return re.sub(rx, f, s)
UU = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
if isinstance(d, dict):
    if isinstance(d.get("message"), str):   # resourceVersions and UIDs only vary inside the message (and details.uid)
        d["message"] = sub(r"(?<![0-9A-Za-z])[0-9]{3,}(?![0-9A-Za-z])", "N", sub(UU, "UID", d["message"]))
    if isinstance(d.get("details"), dict) and isinstance(d["details"].get("uid"), str):
        d["details"]["uid"] = sub(UU, "UID", d["details"]["uid"])
    if isinstance(d.get("metadata"), dict):
        d["metadata"].pop("resourceVersion", None)
print(json.dumps({"http": code, "body": d}, sort_keys=True, separators=(",", ":")))
PY
}
log "[r7p] R6-03 DELETE conflict Status vs kind, R6-01 review count, R6-02 oldObject sequence"
# R6-03 (a) stable Widget, preconditions resourceVersion ""
plain_w rk-r7p-a | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7p-a apply failed"
c=$(rawreq DELETE "$WDP/rk-r7p-a" '{"kind":"DeleteOptions","apiVersion":"v1","preconditions":{"resourceVersion":""}}' "$O/r7p-a.json"); val r6_03_rv_empty "$(normst "$c" "$O/r7p-a.json")"
# (b) rv pinned to a value the Widget moved past (a relabel before the DELETE)
plain_w rk-r7p-b | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7p-b apply failed"
rvb=$(rv_of "$WDP/rk-r7p-b"); k patch widget rk-r7p-b -n "$NS" --type=merge -p '{"metadata":{"labels":{"moved":"yes"}}}' >/dev/null 2>&1 || log "rk-r7p-b relabel failed"
c=$(rawreq DELETE "$WDP/rk-r7p-b" "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"preconditions\":{\"resourceVersion\":\"$rvb\"}}" "$O/r7p-b.json"); val r6_03_moved_rv "$(normst "$c" "$O/r7p-b.json")"
# (c) uid pinned to a Widget deleted and recreated under the same name
plain_w rk-r7p-c | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7p-c apply failed"
uidc=$(k get widget rk-r7p-c -n "$NS" -o 'jsonpath={.metadata.uid}' 2>/dev/null)
k delete widget rk-r7p-c -n "$NS" --wait=true >/dev/null 2>&1; plain_w rk-r7p-c | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7p-c re-create failed"
c=$(rawreq DELETE "$WDP/rk-r7p-c" "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"preconditions\":{\"uid\":\"$uidc\"}}" "$O/r7p-c.json"); val r6_03_replaced_uid "$(normst "$c" "$O/r7p-c.json")"
# (d) the hold-finalizer write conflict of r7_cr_hold_finalizer_pinned_409_status_json (its body is $O/r7-409.json)
val r6_03_hold_conflict "$(normst "$(cat "$R/r7-409.code" 2>/dev/null || echo '?')" "$O/r7-409.json")"
for w in rk-r7p-a rk-r7p-b rk-r7p-c; do k delete widget "$w" -n "$NS" --wait=false >/dev/null 2>&1 || true; done
# R6-01: orphan-held Widget, DELETE held in review 1, finalizers cleared meanwhile, no denial: reviews per hook
plain_w rk-r7p-cnt orphan | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7p-cnt apply failed"
m=$(mark); echo rk-r7p-cnt >>"$R/slow.txt"
( rawreq DELETE "$WDP/rk-r7p-cnt" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}' "$O/r7p-cnt-A.json" >"$R/r7p-cnt-A.code" ) &
apid=$!; sleep 1.5
k patch widget rk-r7p-cnt -n "$NS" --type=merge -p '{"metadata":{"finalizers":null}}' >"$O/r7p-cnt-patch.out" 2>&1 || log "rk-r7p-cnt clear failed"
wait "$apid" || true; sleep 1
r=$(revs "$m" rk-r7p-cnt); val r6_01_reviews "A=$(cat "$R/r7p-cnt-A.code" 2>/dev/null || echo '?') validating=$(echo "$r" | cut -d' ' -f1) mutating=$(echo "$r" | cut -d' ' -f2) after=$(getm "$WDP/rk-r7p-cnt" | cut -d' ' -f1 | sed 's/rv=[0-9]*/present/')"
# R6-02: two changes during the update; reviews 1 and 2 held (6 s each), relabel at +1.5 s and +7.5 s
plain_w rk-r7p-seq orphan | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r7p-seq apply failed"
m=$(mark); printf 'rk-r7p-seq@1\nrk-r7p-seq@2\n' >>"$R/slow.txt"
( rawreq DELETE "$WDP/rk-r7p-seq" '{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}' "$O/r7p-seq-A.json" >"$R/r7p-seq-A.code" ) &
apid=$!; sleep 1.5
k patch widget rk-r7p-seq -n "$NS" --type=merge -p '{"metadata":{"labels":{"rk-seq":"1"}}}' >/dev/null 2>&1 || log "rk-r7p-seq relabel 1 failed"
sleep 6
k patch widget rk-r7p-seq -n "$NS" --type=merge -p '{"metadata":{"labels":{"rk-seq":"2"}}}' >/dev/null 2>&1 || log "rk-r7p-seq relabel 2 failed"
wait "$apid" || true; sleep 1
sq=$(python3 -I - "$WL" "$m" rk-r7p-seq <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]).read().splitlines()[int(sys.argv[2]):] if l.strip()]
recs = sorted((r for r in recs if r["name"] == sys.argv[3] and r["operation"] == "DELETE" and r["hook"] == "validating"), key=lambda r: r["t"])
print(json.dumps([r.get("oldSeq") for r in recs], separators=(",", ":")))
PY
)
val r6_02_oldseq "A=$(cat "$R/r7p-seq-A.code" 2>/dev/null || echo '?') validating-oldSeq=$sq"
# ---- r8 (coordinator 2026-12-14, audit2 R7-01/R7-02 on b8ebc1473; R7-03 is unit-level): values compared POS == kind
#   [RC16FB-02-A2-R7-01] r7_01_dryrun_pinned_race: dryRun=All DELETE of a finalizer-free Widget pinned to its rv, held in
#     review 1 while a label PATCH lands: HTTP code + normalized body + DELETE reviews per hook (kind: 200, one per hook)
#   [RC16FB-02-A2-R7-02] r7_02_pending_repeat_pinned_race: a Widget already pending deletion (hold finalizer, deletionTimestamp
#     set): a repeated DELETE pinned to its current rv, held in review 1 while a label PATCH lands: HTTP code + normalized
#     Status + DELETE reviews per hook (kind: 409)
log "[r8] R7-01 dry-run pinned DELETE racing a PATCH, R7-02 repeated pinned DELETE of a pending Widget racing a PATCH"
plain_w rk-r8-dry | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r8-dry apply failed"
rv1=$(rv_of "$WDP/rk-r8-dry"); m=$(mark); echo rk-r8-dry >>"$R/slow.txt"
( rawreq DELETE "$WDP/rk-r8-dry" "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"dryRun\":[\"All\"],\"preconditions\":{\"resourceVersion\":\"$rv1\"}}" "$O/r8-dry-A.json" >"$R/r8-dry-A.code" ) &
apid=$!; sleep 1.5
k patch widget rk-r8-dry -n "$NS" --type=merge -p '{"metadata":{"labels":{"raced":"yes"}}}' >/dev/null 2>&1 || log "rk-r8-dry relabel failed"
wait "$apid" || true; sleep 1; r=$(revs "$m" rk-r8-dry)
val r7_01_dryrun_pinned_race "$(normst "$(cat "$R/r8-dry-A.code" 2>/dev/null || echo '?')" "$O/r8-dry-A.json") validating=$(echo "$r" | cut -d' ' -f1) mutating=$(echo "$r" | cut -d' ' -f2) after=$(getm "$WDP/rk-r8-dry" | cut -d' ' -f1 | sed 's/rv=[0-9]*/present/')"
plain_w rk-r8-pend example.com/hold | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r8-pend apply failed"
k delete widget rk-r8-pend -n "$NS" --wait=false >/dev/null 2>&1 || log "rk-r8-pend first delete failed"; sleep 1
rv2=$(rv_of "$WDP/rk-r8-pend"); dt2=$(fld dt "$(getm "$WDP/rk-r8-pend")"); m=$(mark); echo rk-r8-pend >>"$R/slow.txt"
( rawreq DELETE "$WDP/rk-r8-pend" "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"preconditions\":{\"resourceVersion\":\"$rv2\"}}" "$O/r8-pend-A.json" >"$R/r8-pend-A.code" ) &
apid=$!; sleep 1.5
k patch widget rk-r8-pend -n "$NS" --type=merge -p '{"metadata":{"labels":{"raced":"yes"}}}' >/dev/null 2>&1 || log "rk-r8-pend relabel failed"
wait "$apid" || true; sleep 1; r=$(revs "$m" rk-r8-pend)
val r7_02_pending_repeat_pinned_race "$(normst "$(cat "$R/r8-pend-A.code" 2>/dev/null || echo '?')" "$O/r8-pend-A.json") validating=$(echo "$r" | cut -d' ' -f1) mutating=$(echo "$r" | cut -d' ' -f2) pending-before=$([ "$dt2" != - ] && [ -n "$dt2" ] && echo yes || echo no)"
k patch widget rk-r8-pend -n "$NS" --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true
k delete widget rk-r8-dry -n "$NS" --wait=false >/dev/null 2>&1 || true

# ---- r8b (coordinator 2026-12-14, audit2 R7-03): DELETE under endless contention ends with 504 Timeout at the deadline.
#   Every validating DELETE review of the Widget is held 700 ms while a background loop relabels it (kubectl patch, ~5/s),
#   so every attempt's precondition is stale. [RC16FB-02-A2-R7-03] r7_03_timeout_1s: ?timeout=1s; r7_03_named_default: no
#   timeout (named DELETE default 34 s, upstream requestTimeoutUpperBound). HTTP code + normalized body + elapsed class
#   must equal kind's.
log "[r8b] R7-03 DELETE under endless contention: ?timeout=1s and the named-DELETE default"
r83() { # <widget> <query> <value-name>
  local w=$1 q=$2 vn=$3 t0 t1 code el cls n=0
  plain_w "$w" | k apply -f - >/dev/null 2>>"$O/ops.err" || log "$w apply failed"
  echo "$w~700" >>"$R/slow.txt"; rm -f "$R/$w.stop"
  ( while [ ! -e "$R/$w.stop" ]; do n=$((n + 1)); k patch widget "$w" -n "$NS" --type=merge -p "{\"metadata\":{\"labels\":{\"rk-c\":\"$n\"}}}" >/dev/null 2>&1; sleep 0.05; done ) &
  local ppid=$!; sleep 2; local m; m=$(mark)
  t0=$(date +%s.%N)
  code=$(rawreq DELETE "$WDP/$w$q" '{"kind":"DeleteOptions","apiVersion":"v1"}' "$O/r8b-$vn.json")
  t1=$(date +%s.%N); touch "$R/$w.stop"; wait "$ppid" 2>/dev/null || true
  el=$(python3 -I -c 'import sys; print(f"{float(sys.argv[2]) - float(sys.argv[1]):.1f}")' "$t0" "$t1")
  cls=$(python3 -I -c 'import sys
e = float(sys.argv[1]); print("under3s" if e < 3 else ("30to40s" if 30 <= e <= 40 else ("55to65s" if 55 <= e <= 65 else "other")))' "$el")
  local nrev; nrev=$(python3 -I - "$WL" "$m" "$w" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]).read().splitlines()[int(sys.argv[2]):] if l.strip()]
print(sum(1 for r in recs if r["name"] == sys.argv[3] and r["operation"] == "DELETE" and r["hook"] == "validating"))
PY
)
  echo "VAL ${vn}_info_elapsed ${el}s, validating DELETE reviews ${nrev}, after: $(getm "$WDP/$w" | cut -d' ' -f1 | sed 's/rv=[0-9]*/present/')" >>"$O/r8b-detail.txt"
  val "$vn" "$(normst "$code" "$O/r8b-$vn.json") elapsed=$cls after=$(getm "$WDP/$w" | cut -d' ' -f1 | sed 's/rv=[0-9]*/present/')"
  sed -i "/^$w~700\$/d" "$R/slow.txt"; k delete widget "$w" -n "$NS" --wait=false >/dev/null 2>&1 || true
}
r83 rk-r8b-to1 '?timeout=1s' r7_03_timeout_1s
r83 rk-r8b-to34 '' r7_03_named_default
# ---- r9 (coordinator 2026-12-14, audit2 on r8): request deadlines, values compared POS == kind (code + normalized body +
#   elapsed class + what is left):
#   r9_webhook_sleeps_past_timeout_delete: every validating DELETE review of a Widget held 3 s, DELETE ?timeout=2s -> 504,
#     the Widget NOT deleted
#   r9_deletecollection_budget: DELETE collection ?labelSelector&timeout=1s over 5 Widgets whose DELETE reviews are each held
#     700 ms (the per-item work, not the LIST, takes the budget: the venue cannot slow a LIST) -> 504, Widgets left
#   r9_eviction_timeout_1s: POST pods/<p>/eviction?timeout=1s with the Pod's DELETE review held 3 s -> a bounded response
#   r9_bad_timeout_get / r9_bad_timeout_delete: ?timeout=x on a GET and a DELETE -> 400
log "[r9] deadlines: webhook past ?timeout=2s, deletecollection budget, eviction ?timeout=1s, ?timeout=x"
elc() { python3 -I -c 'import sys
e = float(sys.argv[2]) - float(sys.argv[1]); print("under1s" if e < 1 else ("1to3s" if e < 3 else ("3to6s" if e < 6 else "6sup")))' "$1" "$2"; }
r9req() { # <value-name> <METHOD> <path> <body> <after-path...>: val = normst + elapsed class + after state of each after-path
  local vn=$1 meth=$2 path=$3 body=$4 t0 t1 code a=""; shift 4
  t0=$(date +%s.%N); code=$(rawreq "$meth" "$path" "$body" "$O/r9-$vn.json"); t1=$(date +%s.%N)
  for p in "$@"; do a+="$(getm "$p" | cut -d' ' -f1-2 | sed -E 's/rv=[0-9]*/present/; s/dt=[^ -][^ ]*/dt=set/'),"; done
  val "$vn" "$(normst "$code" "$O/r9-$vn.json") elapsed=$(elc "$t0" "$t1") after=${a%,}"; }
plain_w rk-r9-slow | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r9-slow apply failed"
echo "rk-r9-slow~3000" >>"$R/slow.txt"
r9req r9_webhook_sleeps_past_timeout_delete DELETE "$WDP/rk-r9-slow?timeout=2s" '{"kind":"DeleteOptions","apiVersion":"v1"}' "$WDP/rk-r9-slow"
sleep 3; echo "VAL r9_slow_after_5s $(getm "$WDP/rk-r9-slow" | cut -d' ' -f1-2)" >>"$O/r8b-detail.txt"
for i in 1 2 3 4 5; do printf 'apiVersion: rkadm.example.com/v1\nkind: Widget\nmetadata: {name: rk-r9-dc%s, namespace: %s, labels: {rk-r9dc: "1"}}\nspec: {k: v}\n' "$i" "$NS" | k apply -f - >/dev/null 2>>"$O/ops.err"; echo "rk-r9-dc$i~700" >>"$R/slow.txt"; done
r9req r9_deletecollection_budget DELETE "$WDP?labelSelector=rk-r9dc%3D1&timeout=1s" '{"kind":"DeleteOptions","apiVersion":"v1"}' "$WDP/rk-r9-dc1" "$WDP/rk-r9-dc5"
pod rk-r9-ev | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r9-ev apply failed"; echo "rk-r9-ev~3000" >>"$R/slow.txt"
r9req r9_eviction_timeout_1s POST "/api/v1/namespaces/$NS/pods/rk-r9-ev/eviction?timeout=1s" "{\"apiVersion\":\"policy/v1\",\"kind\":\"Eviction\",\"metadata\":{\"name\":\"rk-r9-ev\",\"namespace\":\"$NS\"}}" "/api/v1/namespaces/$NS/pods/rk-r9-ev"
plain_w rk-r9-get | k apply -f - >/dev/null 2>>"$O/ops.err" || log "rk-r9-get apply failed"
r9req r9_bad_timeout_get GET "$WDP/rk-r9-get?timeout=x" '' "$WDP/rk-r9-get"
r9req r9_bad_timeout_delete DELETE "$WDP/rk-r9-get?timeout=x" '{"kind":"DeleteOptions","apiVersion":"v1"}' "$WDP/rk-r9-get"
# R8-02: a CR deletecollection whose LIST is slowed by a conversion webhook (stored v1, requested v2, each conversion
# held 3 s while slow.txt.conv exists), ?timeout=1s -> 504 and nothing deleted (after states read through v1: no conversion)
k apply -f - >/dev/null 2>>"$O/ops.err" <<EOF || log "convs CRD apply failed"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: convs.rkadm.example.com, labels: {rk-adm: "1"}}
spec:
  group: rkadm.example.com
  scope: Namespaced
  names: {plural: convs, singular: conv, kind: Conv, listKind: ConvList}
  conversion:
    strategy: Webhook
    webhook: {conversionReviewVersions: [v1], clientConfig: {url: "https://$WH_IP:$PORT/convert", caBundle: "$CA"}}
  versions:
  - {name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}
  - {name: v2, served: true, storage: false, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}
EOF
for _ in $(seq 1 30); do [ "$(k get crd convs.rkadm.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
CVP1=/apis/rkadm.example.com/v1/namespaces/$NS/convs; CVP2=/apis/rkadm.example.com/v2/namespaces/$NS/convs
for i in 1 2 3; do printf 'apiVersion: rkadm.example.com/v1\nkind: Conv\nmetadata: {name: rk-r9-cv%s, namespace: %s, labels: {rk-r9cv: "1"}}\nspec: {k: v}\n' "$i" "$NS" | k apply -f - >/dev/null 2>>"$O/ops.err"; done
cvpre=$(k get --raw "$CVP2" 2>/dev/null | grep -o '"name":"rk-r9-cv[0-9]"' | sort -u | tr '\n' ' '); log "R8-02 setup: v2 list before the slow window: ${cvpre:-none}"
echo 3000 >"$R/slow.txt.conv"
r9req r9_cr_deletecollection_conversion_slow DELETE "$CVP2?labelSelector=rk-r9cv%3D1&timeout=1s" '{"kind":"DeleteOptions","apiVersion":"v1"}' "$CVP1/rk-r9-cv1" "$CVP1/rk-r9-cv2" "$CVP1/rk-r9-cv3"
sleep 4; rm -f "$R/slow.txt.conv"
echo "VAL r9_cr_dc_conv_after_4s $(for i in 1 2 3; do getm "$CVP1/rk-r9-cv$i" | cut -d' ' -f1-2 | sed -E 's/rv=[0-9]*/present/'; done | tr '\n' ' ')" >>"$O/r8b-detail.txt"
k delete crd convs.rkadm.example.com --wait=false >/dev/null 2>&1 || true
echo "CASE r9_r8_04_clock_step_info INFO [RC16FB-02-A2-R8-04] NOT_COVERED: a wall-clock step during a deadline is not stageable on a hosted runner (deterministic tests)" | tee -a "$O/cases.txt"
sleep 4; sed -i -E '/^rk-r9-(slow|ev|dc[0-9])~[0-9]+$/d' "$R/slow.txt"
k delete widget rk-r9-slow rk-r9-get rk-r9-dc1 rk-r9-dc2 rk-r9-dc3 rk-r9-dc4 rk-r9-dc5 -n "$NS" --wait=false >/dev/null 2>&1 || true
k delete pod rk-r9-ev -n "$NS" --grace-period=0 --force --wait=false >/dev/null 2>&1 || true
# ---- r10 (coordinator 2026-12-15: audit2 on r9 6e9dba87f = CHANGES REQUIRED; r10 takes upstream's contract: 504 at the
#   deadline, measured from HTTP receipt (APF queue + body read included), and aggregated APIService resource verbs get the
#   same deadline). Values compared POS == kind (HTTP code + normalized body + elapsed class vs the deadline + what is left):
#   r10_body_trickle_control           POST ConfigMap ?timeout=3s, body trickled over ~0.75 s, nothing held -> 201
#   r10_body_trickle_past_deadline     POST ConfigMap ?timeout=2s, body trickled over ~3.75 s -> 504 at ~2 s, nothing created
#   r10_body_then_webhook_past_deadline  POST ConfigMap ?timeout=2s, body trickled over ~1.25 s, then its validating CREATE
#                                      review held 6 s -> 504 at ~2 s from receipt (a deadline started after the body would
#                                      answer at ~3.25 s), nothing created once the hold ends
#   r10_agg_get_fast_control           GET an aggregated Thing (no backend delay) ?timeout=1s -> 200
#   r10_agg_get_timeout_1s             GET aggregated things/slow3000 (3 s backend) ?timeout=1s -> 504 at ~1 s
#   r10_agg_list_timeout_1s            LIST aggregated things?labelSelector=slow3000&timeout=1s -> 504 at ~1 s
#   r10_quota_after_deletecollection_timeout  ResourceQuota pods in rk-adm-q; DELETE collection ?timeout=1s (grace 0) over 3 Pods
#                                      whose DELETE reviews are held 700 ms each (the first deletion commits, the deadline lands
#                                      mid-collection) -> 504, then status.used.pods == the live Pod count within 60 s
#   r10_quota_after_raced_delete_timeout  DELETE Pod ?timeout=2s held 6 s in its first review while a 2nd DELETE (grace 0)
#                                      commits -> A 504; then status.used.pods == the live Pod count within 60 s (a sentinel Pod
#                                      stays, so a double release shows as used < live)
log "[r10] deadline from HTTP receipt: trickled bodies, aggregated APIService ?timeout=1s, quota after timed-out Pod deletes"
eld() { python3 -I -c 'import sys
e, d = float(sys.argv[1]), float(sys.argv[2]); print("early" if e < d - 0.5 else ("at_deadline" if e <= d + 0.9 else "late"))' "$1" "$2"; }
afterst() { getm "$1" | cut -d' ' -f1-2 | sed -E 's/rv=[0-9]*/present/; s/dt=[^ -][^ ]*/dt=set/'; }
cmbody() { printf '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"%s","namespace":"%s"},"data":{"k":"v","pad":"%s"}}' "$1" "$NS" "rk-adm-r10-trickled-body-padding-0123456789"; }
tr10() { # <value-name> <configmap> <deadline-s> <chunks> <gap-s> <settle-s>
  local vn=$1 cmn=$2 d=$3 out code el
  k config view --raw --minify -o json >"$R/kc.json" 2>/dev/null || true
  out=$(python3 -I "$HERE/trickle.py" "$R/kc.json" POST "/api/v1/namespaces/$NS/configmaps?timeout=${d}s" "$(cmbody "$cmn")" "$O/r10-$vn.json" "$R" "$4" "$5" 2>>"$O/ops.err") || out="000 0"
  code=${out% *}; el=${out#* }; sleep "$6"
  echo "VAL ${vn}_info elapsed ${el}s; $(tr '\n' ' ' <"$O/r10-$vn.json.log" 2>/dev/null | cut -c1-260)" >>"$O/r10-detail.txt"
  val "$vn" "$(normst "$code" "$O/r10-$vn.json") elapsed=$(eld "$el" "$d") after=$(afterst "/api/v1/namespaces/$NS/configmaps/$cmn")"; }
tr10 r10_body_trickle_control rk-r10-tbc 3 4 0.25 1
tr10 r10_body_trickle_past_deadline rk-r10-tb1 2 16 0.25 3
echo rk-r10-tb2 >>"$R/slow.txt"
tr10 r10_body_then_webhook_past_deadline rk-r10-tb2 2 6 0.25 6
sed -i '/^rk-r10-tb2$/d' "$R/slow.txt"
k delete configmap rk-r10-tbc rk-r10-tb1 rk-r10-tb2 -n "$NS" --wait=false >/dev/null 2>&1 || true

# aggregated APIService: a selector-less Service + a hand-made EndpointSlice on the runner address (kind: ClusterIP via
# kube-proxy; rustkube: endpoint resolution), serving cert for rk-agg.<ns>.svc signed by the webhook CA
AGG_PORT=18444
openssl req -newkey rsa:2048 -nodes -subj /CN=rk-agg -keyout "$R/agg.key" -out "$R/agg.csr" >/dev/null 2>&1 || log "agg CSR failed"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:rk-agg.%s.svc,IP:%s\nauthorityKeyIdentifier=keyid\n' "$NS" "$WH_IP" >"$R/agg.ext"
openssl x509 -req -in "$R/agg.csr" -CA "$R/ca.crt" -CAkey "$R/ca.key" -CAcreateserial -days 1 -extfile "$R/agg.ext" -out "$R/agg.crt" >/dev/null 2>&1 || log "agg leaf failed"
: >"$O/agg.jsonl"; python3 -I "$HERE/agg_backend.py" "$WH_IP" "$AGG_PORT" "$R/agg.crt" "$R/agg.key" "$O/agg.jsonl" >"$O/agg.out" 2>&1 & AGG_PID=$!
k apply -f - >/dev/null 2>>"$O/ops.err" <<EOF || log "aggregated APIService objects apply failed"
apiVersion: v1
kind: Service
metadata: {name: rk-agg, namespace: $NS}
spec: {ports: [{name: https, port: 443, targetPort: $AGG_PORT, protocol: TCP}]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: rk-agg-1, namespace: $NS, labels: {kubernetes.io/service-name: rk-agg, endpointslice.kubernetes.io/managed-by: rk-adm-proof}}
addressType: IPv4
ports: [{name: https, port: $AGG_PORT, protocol: TCP}]
endpoints: [{addresses: ["$WH_IP"], conditions: {ready: true}}]
---
apiVersion: apiregistration.k8s.io/v1
kind: APIService
metadata: {name: v1.rkagg.example.com}
spec: {group: rkagg.example.com, version: v1, groupPriorityMinimum: 1000, versionPriority: 15, caBundle: "$CA", service: {name: rk-agg, namespace: $NS, port: 443}}
EOF
av=
for _ in $(seq 1 90); do av=$(k get apiservice v1.rkagg.example.com -o 'jsonpath={.status.conditions[?(@.type=="Available")].status}' 2>/dev/null || true); [ "$av" = True ] && break; sleep 1; done
echo "VAL r10_agg_info Available=${av:-none} $(k get apiservice v1.rkagg.example.com -o 'jsonpath={.status.conditions[?(@.type=="Available")].reason} {.status.conditions[?(@.type=="Available")].message}' 2>&1 | cut -c1-200)" >>"$O/r10-detail.txt"
log "r10 aggregated APIService Available=${av:-none}"
AGP=/apis/rkagg.example.com/v1/namespaces/$NS/things
aggreq() { # <value-name> <path> <deadline-s>
  local vn=$1 t0 t1 code el
  t0=$(date +%s.%N); code=$(rawreq GET "$2" '' "$O/r10-$vn.json"); t1=$(date +%s.%N)
  el=$(python3 -I -c 'import sys; print(f"{float(sys.argv[2]) - float(sys.argv[1]):.2f}")' "$t0" "$t1")
  echo "VAL ${vn}_info elapsed ${el}s (client-side, incl. ~0.2 s client start-up)" >>"$O/r10-detail.txt"
  val "$vn" "$(normst "$code" "$O/r10-$vn.json") elapsed=$(eld "$el" "$3")"; }
aggreq r10_agg_get_fast_control "$AGP/fast?timeout=1s" 1
aggreq r10_agg_get_timeout_1s "$AGP/slow3000?timeout=1s" 1
aggreq r10_agg_list_timeout_1s "$AGP?labelSelector=slow3000&timeout=1s" 1
echo "VAL r10_agg_backend_info $(python3 -I -c 'import json,sys; print(" ".join("%s?%s held=%s" % (r["path"].rsplit("/", 1)[-1], r["query"], r["held_ms"]) for r in map(json.loads, open(sys.argv[1])) if "things" in r["path"]))' "$O/agg.jsonl" 2>&1 | cut -c1-300)" >>"$O/r10-detail.txt"
k delete apiservice v1.rkagg.example.com --wait=false >/dev/null 2>&1 || true

# ResourceQuota after deadlines that cross committed Pod deletions (own namespace: the quota counts only these Pods)
QNS=rk-adm-q
k create namespace "$QNS" >/dev/null 2>>"$O/ops.err" || log "$QNS create failed"; k label namespace "$QNS" rk-adm=1 >/dev/null 2>&1 || true
printf 'apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: rk-q, namespace: %s}\nspec: {hard: {pods: "20"}}\n' "$QNS" | k apply -f - >/dev/null 2>>"$O/ops.err" || log "quota apply failed"
for _ in $(seq 1 60); do [ "$(k get resourcequota rk-q -n "$QNS" -o 'jsonpath={.status.hard.pods}' 2>/dev/null)" = 20 ] && break; sleep 1; done
mkpod() { # <name> <label-key>: retried while the namespace's default ServiceAccount appears
  for _ in $(seq 1 30); do printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: %s, labels: {%s: "1"}}\nspec: {terminationGracePeriodSeconds: 30, containers: [{name: c, image: registry.k8s.io/pause:3.10}]}\n' "$1" "$QNS" "$2" | k apply -f - >/dev/null 2>>"$O/ops.err" && return 0; sleep 1; done
  log "$1 create failed"; }
qok() { # -> match | mismatch(used=U,live=L): status.used.pods vs the live (non-terminal) Pod count, polled up to 60 s
  local u='' l=''
  for _ in $(seq 1 60); do
    u=$(k get resourcequota rk-q -n "$QNS" -o 'jsonpath={.status.used.pods}' 2>/dev/null || true)
    l=$(k get pods -n "$QNS" -o json 2>/dev/null | python3 -I -c 'import json,sys; print(sum(1 for p in json.load(sys.stdin)["items"] if (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed")))' 2>/dev/null || true)
    [ -n "$u" ] && [ "$u" = "$l" ] && { echo match; return 0; }
    sleep 1
  done
  echo "mismatch(used=${u:-none},live=${l:-?})"; }
mkpod rk-r10-qs rk-r10s
for i in 1 2 3; do mkpod "rk-r10-q$i" rk-r10q; done
mkpod rk-r10-qa rk-r10a
echo "VAL r10_quota_pre_info $(qok) used=$(k get resourcequota rk-q -n "$QNS" -o 'jsonpath={.status.used.pods}' 2>/dev/null)" >>"$O/r10-detail.txt"
QP=/api/v1/namespaces/$QNS/pods
for i in 1 2 3; do echo "rk-r10-q$i~700" >>"$R/slow.txt"; done
t0=$(date +%s.%N); c=$(rawreq DELETE "$QP?labelSelector=rk-r10q%3D1&timeout=1s" '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0}' "$O/r10-qdc.json"); t1=$(date +%s.%N)
el=$(python3 -I -c 'import sys; print(f"{float(sys.argv[2]) - float(sys.argv[1]):.2f}")' "$t0" "$t1")
sleep 3; sed -i -E '/^rk-r10-q[123]~700$/d' "$R/slow.txt"
echo "VAL r10_quota_dc_info elapsed ${el}s; labelled Pods left after 3 s: $(k get pods -n "$QNS" -l rk-r10q=1 -o name 2>/dev/null | tr '\n' ' ')" >>"$O/r10-detail.txt"
val r10_quota_after_deletecollection_timeout "$(normst "$c" "$O/r10-qdc.json") elapsed=$(eld "$el" 1) quota=$(qok)"
echo rk-r10-qa@1 >>"$R/slow.txt"
( t0=$(date +%s.%N); rawreq DELETE "$QP/rk-r10-qa?timeout=2s" '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0}' "$O/r10-qa-A.json" >"$R/r10-qa-A.code"
  python3 -I -c 'import sys,time; print(f"{time.time() - float(sys.argv[1]):.2f}")' "$t0" >"$R/r10-qa-A.el" ) &
apid=$!; sleep 0.7
cb=$(rawreq DELETE "$QP/rk-r10-qa" '{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0}' "$O/r10-qa-B.json")
wait "$apid" || true; sleep 6; sed -i '/^rk-r10-qa@1$/d' "$R/slow.txt"
ael=$(cat "$R/r10-qa-A.el" 2>/dev/null || echo 0)
echo "VAL r10_quota_race_info A elapsed ${ael}s; B $(sbody "$O/r10-qa-B.json" | cut -c1-120)" >>"$O/r10-detail.txt"
val r10_quota_after_raced_delete_timeout "A=$(normst "$(cat "$R/r10-qa-A.code" 2>/dev/null || echo '?')" "$O/r10-qa-A.json") A-elapsed=$(eld "$ael" 2) B=$cb after=$(afterst "$QP/rk-r10-qa") quota=$(qok)"
# [RC16FB-02-A2-R9-06] double conversion: a CR stored at v1, then the CRD's storage version switches to v2, then a DELETE that
#   only sets deletionTimestamp (finalizer held). Count the conversion webhook calls carrying that CR from the DELETE until
#   3 s after it (coordinator: expect 1), plus each call's target version. Once through v1, once through v2; POS == kind.
log "[r10-r906] conversions per finalizer DELETE of a CR stored at v1 after the storage version switched to v2"
k apply -f - >/dev/null 2>>"$O/ops.err" <<EOF || log "dconvs CRD apply failed"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: dconvs.rkadm.example.com}
spec:
  group: rkadm.example.com
  scope: Namespaced
  names: {plural: dconvs, singular: dconv, kind: Dconv, listKind: DconvList}
  conversion:
    strategy: Webhook
    webhook: {conversionReviewVersions: [v1], clientConfig: {url: "https://$WH_IP:$PORT/convert", caBundle: "$CA"}}
  versions:
  - {name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}
  - {name: v2, served: true, storage: false, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}
EOF
for _ in $(seq 1 30); do [ "$(k get crd dconvs.rkadm.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
DCP1=/apis/rkadm.example.com/v1/namespaces/$NS/dconvs; DCP2=/apis/rkadm.example.com/v2/namespaces/$NS/dconvs
for n in rk-r10-dcv1 rk-r10-dcv2; do
  for _ in $(seq 1 20); do printf 'apiVersion: rkadm.example.com/v1\nkind: Dconv\nmetadata: {name: %s, namespace: %s, finalizers: [example.com/hold]}\nspec: {k: v}\n' "$n" "$NS" | k apply -f - >/dev/null 2>>"$O/ops.err" && break; sleep 1; done
done
k patch crd dconvs.rkadm.example.com --type=json -p '[{"op":"replace","path":"/spec/versions/0/storage","value":false},{"op":"replace","path":"/spec/versions/1/storage","value":true}]' >/dev/null 2>>"$O/ops.err" || log "dconvs storage switch failed"
for _ in $(seq 1 30); do [ "$(k get crd dconvs.rkadm.example.com -o 'jsonpath={.status.storedVersions}' 2>/dev/null | tr -d ' ')" = '["v1","v2"]' ] && break; sleep 1; done
sleep 3
r906() { # <value-name> <path> <cr-name>
  local m c; m=$(mark)
  c=$(rawreq DELETE "$2/$3" '{"kind":"DeleteOptions","apiVersion":"v1"}' "$O/r10-$1.json"); sleep 3
  local calls; calls=$(python3 -I - "$WL" "$m" "$3" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]).read().splitlines()[int(sys.argv[2]):] if l.strip()]
hit = [r for r in recs if r.get("hook") == "convert" and sys.argv[3] in (r.get("names") or [])]
print("calls=%d to=%s" % (len(hit), json.dumps([r.get("to") for r in hit], separators=(",", ":"))))
PY
)
  val "$1" "http=$c $calls after=$(afterst "$2/$3")"; }
r906 r10_r9_06_finalizer_delete_conversions_v1 "$DCP1" rk-r10-dcv1
r906 r10_r9_06_finalizer_delete_conversions_v2 "$DCP2" rk-r10-dcv2
echo "VAL r10_r906_info storedVersions=$(k get crd dconvs.rkadm.example.com -o 'jsonpath={.status.storedVersions}' 2>&1 | tr -d ' ')" >>"$O/r10-detail.txt"
for n in rk-r10-dcv1 rk-r10-dcv2; do k patch dconvs.rkadm.example.com "$n" -n "$NS" --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true; done
k delete crd dconvs.rkadm.example.com --wait=false >/dev/null 2>&1 || true
echo "CASE r10_r9_02_r9_05_info INFO [RC16FB-02-A2-R9-02] CRD notification and [RC16FB-02-A2-R9-05] spawned txn: NOT_COVERED on the binary (no external trigger forces them deterministically); unit-level evidence only" | tee -a "$O/cases.txt"
echo "CASE r10_detail_info INFO $(tr '\n' ' ' <"$O/r10-detail.txt" 2>/dev/null | cut -c1-900)" | tee -a "$O/cases.txt"
k delete namespace "$QNS" --wait=false >/dev/null 2>&1 || true
echo "CASE r7_03_detail_info INFO $(tr '\n' ' ' <"$O/r8b-detail.txt" 2>/dev/null | cut -c1-400)" | tee -a "$O/cases.txt"

echo "CASE r7p_values_info INFO $(tr '\n' ' ' <"$O/values.txt" | cut -c1-900)" | tee -a "$O/cases.txt"
k delete widget rk-r7p-cnt rk-r7p-seq -n "$NS" --wait=false >/dev/null 2>&1 || true

log "[last] Pod DELETE gracePeriodSeconds=int64 max (killed the server on rc16 and r4b: run last, then check the server survived)"
pgcase pod_delete_grace_max rk-pgmax "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"gracePeriodSeconds\":$I64MAX}" "o.get('gracePeriodSeconds') == $I64MAX" "$I64MAX"
sleep 5
if k get --raw=/readyz >/dev/null 2>&1 && { [ "$SIDE" = kind ] || kill -0 "$RK_PID" 2>/dev/null; }; then case_line pod_delete_grace_max_server_survives PASS "apiserver /readyz ok 5 s after the int64-max grace delete; pod: $(k -n "$NS" get pod rk-pgmax -o 'jsonpath={.metadata.deletionGracePeriodSeconds} {.metadata.deletionTimestamp}' 2>&1 | head -c 120)"
else case_line pod_delete_grace_max_server_survives FAIL "apiserver gone after a Pod DELETE with gracePeriodSeconds=$I64MAX: $(grep -m2 -E 'panicked|overflow' "$O/rk.log" 2>/dev/null | tr '\n' ' ' | cut -c1-240)"; fi
log "r3 cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
