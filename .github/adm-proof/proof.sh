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
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkadm; KC=$R/admin.kubeconfig; WL=$O/webhook.jsonl; NS=rk-adm; PORT=18443
RK_PID=; WH_PID=
cleanup() { rc=$?; [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; [ -n "$WH_PID" ] && kill "$WH_PID" 2>/dev/null; wait 2>/dev/null; exit $rc; }
trap cleanup EXIT
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" | tee -a "$O/proof.log" >&2' ERR
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"
rm -rf "$R"; mkdir -p "$R"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl; kubectl version --client -o json | python3 -c 'import json,sys; print("kubectl", json.load(sys.stdin)["clientVersion"]["gitVersion"])' | tee -a "$O/proof.log"
"$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6443 \
  --advertise-host 127.0.0.1 --node-name rkadm-node --data-dir "$R/data" --kubeconfig "$KC" >"$O/rk.log" 2>&1 & RK_PID=$!
for _ in $(seq 1 180); do kill -0 "$RK_PID" 2>/dev/null || die "server exited"; [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
k get --raw=/readyz >/dev/null || die "server never ready"
# The webhook listens on the runner's primary non-loopback address: the apiserver never dials loopback, link-local,
# unspecified, broadcast or multicast webhook destinations (webhook/client.rs check_destination; both sides).
WH_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}' | head -n 1)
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
pgcase pod_delete_grace_max rk-pgmax "{\"kind\":\"DeleteOptions\",\"apiVersion\":\"v1\",\"gracePeriodSeconds\":$I64MAX}" "o.get('gracePeriodSeconds') == $I64MAX" "$I64MAX"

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
log "r3 cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
