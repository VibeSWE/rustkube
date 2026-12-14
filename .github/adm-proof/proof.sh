#!/usr/bin/env bash
# adm-proof: RC16FB-02 on a RELEASE rustkube binary with real kubectl v1.37.3 and an echo webhook (validating +
# mutating, URL clientConfig on 127.0.0.1) that logs request.options.   proof.sh <bin-dir> <side> <out-dir>
# Cases (`CASE <id> PASS|FAIL <why>` in <out>/cases.txt), every one on BOTH the mutating and validating review:
#   ssa_create / ssa_update        kubectl apply --server-side --field-manager=rc17-check --validate=strict:
#                                  options.fieldManager == rc17-check and options.fieldValidation == Strict
#   ssa_dryrun_create / _update    the same with --dry-run=server (request.dryRun true, nothing persisted)
#   delete_foreground              kubectl delete --cascade=foreground: options.propagationPolicy == Foreground
#   delete_foreground_uid          DELETE with propagationPolicy Foreground + preconditions.uid (kubectl delete --raw -f):
#                                  both present, the uid is the object's
#   vap_field_manager              a ValidatingAdmissionPolicy denying request.options.fieldManager == 'blocked':
#                                  kubectl create --field-manager=blocked gets 422 (an allowed manager gets 201)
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
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=rk-echo -addext subjectAltName=IP:127.0.0.1 \
  -keyout "$R/wh.key" -out "$R/wh.crt" >/dev/null 2>&1
: >"$WL"; python3 -I "$HERE/echo_webhook.py" "$PORT" "$R/wh.crt" "$R/wh.key" "$WL" >"$O/webhook.out" 2>&1 & WH_PID=$!
CA=$(base64 -w0 "$R/wh.crt")
k create namespace "$NS" >/dev/null; k label namespace "$NS" rk-adm=1 >/dev/null
for kind in Validating Mutating; do lk=$(echo "$kind" | tr 'A-Z' 'a-z'); k apply -f - >/dev/null <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ${kind}WebhookConfiguration
metadata: {name: rk-adm-echo-$lk}
webhooks:
- name: $lk.echo.rk-adm.test
  clientConfig: {url: "https://127.0.0.1:$PORT/$lk", caBundle: "$CA"}
  rules: [{apiGroups: [""], apiVersions: [v1], resources: [configmaps], operations: [CREATE, UPDATE, DELETE], scope: Namespaced}]
  namespaceSelector: {matchLabels: {rk-adm: "1"}}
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
