#!/usr/bin/env bash
# f333-proof r2: F-333 (CRD openAPIV3Schema string formats) on a RELEASE rustkube binary (single node, fake runtime) with
# real kubectl v1.37.3; SIDE=kind runs the same on upstream v1.37.3 (single-node kind) as the oracle.
#   proof.sh <bin-dir> neg|pos|kind <out-dir> [<writer-bin-dir>]
# <writer-bin-dir> = the NEG bytes (pre-fix wave5): on neg/pos they store the "before the format check" objects, then the
# side bytes restart IN PLACE over the same data dir (neg: NEG -> NEG control; pos: NEG -> POS = the cutover shape).
# kind has no in-place upgrade: the same objects are stored under a format-free CRD, then the CRD gains the format.
# CASE lines (counted on POS unless INFO); VAL lines (<out>/values.txt) are compared POS == kind by the verdict job.
# Upgrade / ratcheting (counted availability checks for a cutover with imported data):
#   f333_ratchet_invalid_hostname   CR rat-1 stored with spec.host "bad_host!" before the check: after the upgrade a
#                                   metadata-only (label) update, a status update and an unchanged-field PUT are
#                                   accepted; changing spec.host to another invalid value is 422
#   f333_r01_stored_crd_default_a_b CRD stored with a hostname-format default "a b": after the upgrade it is still served
#                                   (Established, list works) and a CR created with spec:{} is accepted
#   f333_r03_short_name_a_b_updates CR named a.b under a CRD whose metadata.name has format k8s-short-name: after the
#                                   upgrade a label update and a status update are accepted
# Formats (created by the side bytes after the restart):
#   f333_fmt_<format>               a CR with a VALID value is created, one with an INVALID value is 422
#                                   (VAL errtext_<format>: the 422 message, object name normalized; compared with kind)
#   f333_warn_unknown_formats       the CRD carries 2 unrecognized formats: create warns for exactly those two; an update
#                                   adding a third warns for the NEW one only; an update adding none warns for none
#                                   (VAL warn_create / warn_update_new / warn_update_none; compared with kind)
#   f333_r06_bad_hostname_reason    POST of a CR with an invalid hostname through `kubectl proxy`: 422 whose
#                                   details.causes[].reason is FieldValueTypeInvalid (VAL r06_reason; compared with kind)
set -Eeuo pipefail
B=$1; SIDE=$2; O=$3; WB=${4:-}
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
val() { local k=$1; shift; printf 'VAL %s %s\n' "$k" "$*" >>"$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkf333; KC=$R/admin.kubeconfig; NS=f333; RK_PID=; PX_PID=
cleanup() { rc=$?; set +e; [ -n "$PX_PID" ] && kill "$PX_PID" 2>/dev/null; [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkf333 >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" | tee -a "$O/proof.log" >&2' ERR
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
oneline() { tr '\n' ' ' | cut -c1-"${1:-200}"; }
rm -rf "$R"; mkdir -p "$R"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
start_rk() { # <bin-dir> <log>
  "$1/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6443 \
    --advertise-host 127.0.0.1 --node-name rkf333-node --data-dir "$R/data" --kubeconfig "$KC" >>"$O/$2" 2>&1 & RK_PID=$!
  for _ in $(seq 1 120); do kill -0 "$RK_PID" 2>/dev/null || return 1; [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
stop_rk() { kill -TERM "$RK_PID" 2>/dev/null || true; for _ in $(seq 1 60); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done
  kill -KILL "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=; }
established() { [ "$(k get crd "$1" -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ]; }
wait_crd() { for _ in $(seq 1 30); do established "$1" && break; sleep 1; done; for _ in $(seq 1 30); do k -n "$NS" get "${1%%.*}" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
crd() { # <plural> <Kind> <spec-props-json> [<metadata-schema-json>] -> CRD json on stdout (status subresource on)
  local md=${4:-} mdp=; [ -n "$md" ] && mdp="\"metadata\":$md,"
  printf '{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"%s.f333.example.com"},
 "spec":{"group":"f333.example.com","scope":"Namespaced","names":{"plural":"%s","singular":"%s","kind":"%s","listKind":"%sList"},
  "versions":[{"name":"v1","served":true,"storage":true,"subresources":{"status":{}},"schema":{"openAPIV3Schema":{"type":"object","properties":{%s
   "spec":{"type":"object","properties":%s},"status":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}}}]}}\n' \
   "$1" "$1" "${1%s}" "$2" "$2" "$mdp" "$3"; }
cr() { printf '{"apiVersion":"f333.example.com/v1","kind":"%s","metadata":{"name":"%s","namespace":"%s"},"spec":%s}\n' "$1" "$2" "$NS" "$3"; }
rc_of() { local rc=0; "$@" >"$R/op.out" 2>&1 || rc=$?; echo "$rc $(oneline 140 <"$R/op.out")"; }
add_format() { # <crd> <python path expr under openAPIV3Schema> <format>: GET, set .format, replace
  k get crd "$1" -o json | python3 -I -c 'import json, sys; d = json.load(sys.stdin); s = d["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
for p in sys.argv[1].split("."): s = s["properties"][p]
s["format"] = sys.argv[2]; print(json.dumps(d))' "$2" "$3" | k replace -f -; }
HOSTF='{"host":{"type":"string","format":"hostname"}}'; HOSTP='{"host":{"type":"string"}}'
DFLTF='{"h":{"type":"string","format":"hostname","default":"a b"}}'
NAMEF='{"type":"object","properties":{"name":{"type":"string","format":"k8s-short-name"}}}'; NAMEP='{"type":"object","properties":{"name":{"type":"string"}}}'
SET_RAT=ok; SET_NAME=ok; SET_DFLT=ok

# ---------------------------------------------------------------- phase 1: objects stored before the format check
if [ "$SIDE" = kind ]; then
  log "[0] kind oracle: upstream $KV"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-f333/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkf333 --image "rk-f333/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
  k create namespace "$NS" >/dev/null
  # upstream equivalent of "stored before the check": format-free CRDs, the objects, then the CRDs gain the formats
  { crd rats Rat "$HOSTP" | k create -f - && wait_crd rats.f333.example.com && cr Rat rat-1 '{"host":"bad_host!"}' | k create -f - \
    && add_format rats.f333.example.com spec.host hostname; } >"$O/p1-rats.out" 2>&1 || SET_RAT="kind rats setup: $(oneline <"$O/p1-rats.out")"
  { crd names Name '{"x":{"type":"string"}}' "$NAMEP" | k create -f - && wait_crd names.f333.example.com && cr Name a.b '{"x":"y"}' | k create -f - \
    && add_format names.f333.example.com name k8s-short-name; } >"$O/p1-names.out" 2>&1 || SET_NAME="kind names setup: $(oneline <"$O/p1-names.out")"
  drc=0; crd dflts Dflt "$DFLTF" | k create -f - >"$O/p1-dflts.out" 2>&1 || drc=$?
  val kind_dflt_crd_create "rc=$drc $(oneline 160 <"$O/p1-dflts.out")"
  [ $drc = 0 ] && { wait_crd dflts.f333.example.com || SET_DFLT="dflts CRD not served on kind"; }
  sleep 3
else
  [ -n "$WB" ] && [ -x "$WB/rustkube-server-single" ] || die "no writer (NEG) bytes given"
  log "[0] writer (NEG) $(sha256sum "$WB/rustkube" | cut -c1-64); side $SIDE $(sha256sum "$B/rustkube" | cut -c1-64)"
  start_rk "$WB" rk-writer.log || die "writer server never ready"
  k create namespace "$NS" >/dev/null
  { crd rats Rat "$HOSTF" | k create -f - && wait_crd rats.f333.example.com && cr Rat rat-1 '{"host":"bad_host!"}' | k create -f -; } \
    >"$O/p1-rats.out" 2>&1 || SET_RAT="writer (NEG) rats setup: $(oneline <"$O/p1-rats.out")"
  { crd names Name '{"x":{"type":"string"}}' "$NAMEF" | k create -f - && wait_crd names.f333.example.com && cr Name a.b '{"x":"y"}' | k create -f -; } \
    >"$O/p1-names.out" 2>&1 || SET_NAME="writer (NEG) names setup: $(oneline <"$O/p1-names.out")"
  { crd dflts Dflt "$DFLTF" | k create -f - && wait_crd dflts.f333.example.com; } >"$O/p1-dflts.out" 2>&1 || SET_DFLT="writer (NEG) dflts setup: $(oneline <"$O/p1-dflts.out")"
  stop_rk
  log "[1] in-place restart: $SIDE bytes over the writer's data dir"
  start_rk "$B" rk.log || die "side server never ready after the in-place upgrade"
  for c in rats names dflts; do wait_crd "$c.f333.example.com" || log "CRD $c not served after the upgrade"; done
fi
log "phase 1: rats=$SET_RAT names=$SET_NAME dflts=$SET_DFLT"

# ---------------------------------------------------------------- upgrade / ratcheting checks
if [ "$SET_RAT" != ok ]; then case_line f333_ratchet_invalid_hostname FAIL "harness setup: $SET_RAT"; else
  r_lab=$(rc_of k -n "$NS" label rat rat-1 f333/touch=1 --overwrite)
  r_st=$(rc_of k -n "$NS" patch rat rat-1 --subresource=status --type=merge -p '{"status":{"seen":"yes"}}')
  k -n "$NS" get rat rat-1 -o json >"$R/rat-1.json" 2>/dev/null || true
  r_put=$(rc_of k replace -f "$R/rat-1.json")
  r_bad=$(rc_of k -n "$NS" patch rat rat-1 --type=merge -p '{"spec":{"host":"also_bad!"}}')
  host_now=$(k -n "$NS" get rat rat-1 -o 'jsonpath={.spec.host}' 2>/dev/null || true)
  why="rat-1 (spec.host bad_host! stored before the check): label update rc ${r_lab}; status update rc ${r_st}; unchanged PUT rc ${r_put}; spec.host -> also_bad! rc ${r_bad}; spec.host now '$host_now'"
  if [ "${r_lab%% *}" = 0 ] && [ "${r_st%% *}" = 0 ] && [ "${r_put%% *}" = 0 ] && [ "${r_bad%% *}" != 0 ] && grep -qiE 'invalid|unprocessable|422' <<<"$r_bad" && [ "$host_now" = "bad_host!" ]; then
    case_line f333_ratchet_invalid_hostname PASS "$why"; else case_line f333_ratchet_invalid_hostname FAIL "$why"; fi
fi
if [ "$SIDE" = kind ] && ! k get crd dflts.f333.example.com >/dev/null 2>&1; then
  case_line f333_r01_stored_crd_default_a_b INFO "upstream refuses to create a CRD with a hostname default \"a b\" ($(grep -m1 kind_dflt_crd_create "$O/values.txt" | cut -c1-160)): nothing stored to upgrade"
elif [ "$SET_DFLT" != ok ]; then case_line f333_r01_stored_crd_default_a_b FAIL "harness setup: $SET_DFLT"; else
  est=$(established dflts.f333.example.com && echo yes || echo no); lst=$(k -n "$NS" get dflts >/dev/null 2>&1 && echo yes || echo no)
  cr Dflt d-1 '{}' >"$R/d-1.json"; r_d=$(rc_of k create -f "$R/d-1.json")
  dh=$(k -n "$NS" get dflt d-1 -o 'jsonpath={.spec.h}' 2>/dev/null || true)
  why="CRD dflts (default \"a b\", format hostname) stored before the check: Established $est, list $lst; CR d-1 with spec:{} rc ${r_d}; spec.h '$dh'"
  if [ "$est" = yes ] && [ "$lst" = yes ] && [ "${r_d%% *}" = 0 ]; then case_line f333_r01_stored_crd_default_a_b PASS "$why"; else case_line f333_r01_stored_crd_default_a_b FAIL "$why"; fi
fi
if [ "$SET_NAME" != ok ]; then case_line f333_r03_short_name_a_b_updates FAIL "harness setup: $SET_NAME"; else
  n_lab=$(rc_of k -n "$NS" label name a.b f333/touch=1 --overwrite)
  n_st=$(rc_of k -n "$NS" patch name a.b --subresource=status --type=merge -p '{"status":{"seen":"yes"}}')
  why="CR a.b under metadata.name format k8s-short-name, stored before the check: label update rc ${n_lab}; status update rc ${n_st}"
  if [ "${n_lab%% *}" = 0 ] && [ "${n_st%% *}" = 0 ]; then case_line f333_r03_short_name_a_b_updates PASS "$why"; else case_line f333_r03_short_name_a_b_updates FAIL "$why"; fi
fi

# ---------------------------------------------------------------- formats, warnings, reason (side bytes / upstream)
# format|type|valid-json|invalid-json ("-" = no invalid value)
FORMATS=$(cat <<'EOF'
bsonobjectid|string|"507f1f77bcf86cd799439011"|"507f1f77bcf86cd79943901z"
uri|string|"https://example.com/a?b=c"|"http://[::1"
email|string|"a.b@example.com"|"not-an-email"
hostname|string|"host-1.example.com"|"bad_host!name"
ipv4|string|"10.0.0.1"|"10.0.0.256"
ipv6|string|"fd00::1"|"fd00:::1"
cidr|string|"10.0.0.0/24"|"10.0.0.0/33"
mac|string|"01:23:45:67:89:ab"|"01:23:45:67:89"
uuid|string|"123e4567-e89b-12d3-a456-426614174000"|"123e4567-e89b-12d3-a456"
uuid3|string|"6fa459ea-ee8a-3ca4-894e-db77e160355e"|"123e4567-e89b-42d3-a456-426614174000"
uuid4|string|"123e4567-e89b-42d3-a456-426614174000"|"6fa459ea-ee8a-3ca4-894e-db77e160355e"
uuid5|string|"886313e1-3b8a-5372-9b90-0c9aee199e5d"|"123e4567-e89b-42d3-a456-426614174000"
isbn|string|"978-3-16-148410-0"|"123"
isbn10|string|"0-306-40615-2"|"0-306-40615-3"
isbn13|string|"978-0-306-40615-7"|"978-0-306-40615-8"
creditcard|string|"4111111111111111"|"4111111111111112"
ssn|string|"111-11-1111"|"111-1-1111"
hexcolor|string|"#ff0000"|"#ff00zz"
rgbcolor|string|"rgb(255,0,0)"|"rgb(300,0,0)"
byte|string|"aGVsbG8="|"not base64!"
password|string|"any secret"|-
date|string|"2026-12-14"|"2026-13-14"
duration|string|"1h30m"|"abc"
date-time|string|"2026-12-14T10:00:00Z"|"2026-12-14 10:00"
int32|integer|2147483647|2147483648
int64|integer|9223372036854775807|-
EOF
)
props=$(while IFS='|' read -r f t _ _; do printf '"f_%s":{"type":"%s","format":"%s"},' "${f//-/_}" "$t" "$f"; done <<<"$FORMATS")
props+='"f_unk_a":{"type":"string","format":"rk-unknown-a"},"f_unk_b":{"type":"string","format":"rk-unknown-b"}'
# warnings: kubectl prints server Warning headers on stderr as "Warning: ..."; keep the unknown formats they name
warned() { { grep -i '^Warning:' "$1" 2>/dev/null || true; } | { grep -oE 'rk-unknown-[a-z]' || true; } | LC_ALL=C sort -u | tr '\n' ',' | sed 's/,$//'; }
crd fmts Fmt "{${props}}" >"$R/crd.json"
k create -f "$R/crd.json" >"$O/crd.out" 2>"$O/crd.err" || die "CRD create: $(oneline <"$O/crd.err")"
wait_crd fmts.f333.example.com || die "fmts CRD not served"
w1=$(warned "$O/crd.err")
k get crd fmts.f333.example.com -o json | python3 -I -c 'import json, sys; d = json.load(sys.stdin); d["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["f_unk_c"] = {"type": "string", "format": "rk-unknown-c"}; print(json.dumps(d))' >"$R/crd-u1.json"
k replace -f "$R/crd-u1.json" >"$O/crd-u1.out" 2>"$O/crd-u1.err" || log "update 1 refused: $(oneline <"$O/crd-u1.err")"; w2=$(warned "$O/crd-u1.err")
k label crd fmts.f333.example.com f333/touch=1 --overwrite >"$O/crd-u2.out" 2>"$O/crd-u2.err" || log "update 2 refused: $(oneline <"$O/crd-u2.err")"; w3=$(warned "$O/crd-u2.err")
val warn_create "${w1:-none}"; val warn_update_new "${w2:-none}"; val warn_update_none "${w3:-none}"
why="create warned for [${w1:-none}] (want rk-unknown-a,rk-unknown-b); update adding rk-unknown-c warned for [${w2:-none}] (want rk-unknown-c only); relabel update warned for [${w3:-none}] (want none); raw: $({ grep -ih '^Warning:' "$O/crd.err" "$O/crd-u1.err" 2>/dev/null || true; } | oneline 220)"
if [ "$w1" = "rk-unknown-a,rk-unknown-b" ] && [ "$w2" = rk-unknown-c ] && [ -z "$w3" ]; then case_line f333_warn_unknown_formats PASS "$why"; else case_line f333_warn_unknown_formats FAIL "$why"; fi
i=0
while IFS='|' read -r f t good bad; do
  i=$((i + 1)); p=f_${f//-/_}
  cr Fmt "ok-$i" "{\"$p\":$good}" >"$R/ok.json"
  grc=0; gout=$(k create -f "$R/ok.json" 2>&1) || grc=$?
  if [ "$bad" = - ]; then
    [ $grc = 0 ] && case_line "f333_fmt_$f" PASS "valid $good accepted (no invalid value for this format)" \
      || case_line "f333_fmt_$f" FAIL "valid $good refused: $(oneline <<<"$gout")"
    continue
  fi
  cr Fmt "bad-$i" "{\"$p\":$bad}" >"$R/bad.json"
  brc=0; bout=$(k create -f "$R/bad.json" 2>&1) || brc=$?
  bref=no; [ $brc != 0 ] && grep -qiE 'invalid|unprocessable|422' <<<"$bout" && bref=yes
  # the 422 text with the object name normalized: compared with kind's by the verdict
  val "errtext_$f" "$(tr '\n' ' ' <<<"$bout" | sed -e "s/\"bad-$i\"/\"<name>\"/g" -e 's/^error: //' -e 's/  */ /g' -e 's/ $//' | cut -c1-400)"
  why="valid $good -> $([ $grc = 0 ] && echo created || echo "REFUSED ($(oneline 100 <<<"$gout"))"); invalid $bad -> $([ $bref = yes ] && echo "422 ($(tr '\n' ' ' <<<"$bout" | { grep -oE 'spec\.[^ ]+ in body[^"]*' || true; } | head -1 | cut -c1-110))" || echo "NOT refused (rc=$brc $(oneline 80 <<<"$bout"))")"
  [ $grc = 0 ] && [ $bref = yes ] && case_line "f333_fmt_$f" PASS "$why" || case_line "f333_fmt_$f" FAIL "$why"
done <<<"$FORMATS"
# (06) the 422's cause reason for a bad hostname, read from the raw Status through kubectl proxy
kubectl --kubeconfig "$KC" proxy --port 18333 >"$O/proxy.log" 2>&1 & PX_PID=$!
for _ in $(seq 1 20); do curl -fs http://127.0.0.1:18333/version >/dev/null 2>&1 && break; sleep 1; done
cr Fmt r06 '{"f_hostname":"bad_host!name"}' >"$R/r06.json"
code=$(curl -s -o "$O/r06-status.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary @"$R/r06.json" \
  "http://127.0.0.1:18333/apis/f333.example.com/v1/namespaces/$NS/fmts" || echo 000)
reasons=$(python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(",".join(sorted({c.get("reason", "") for c in (d.get("details") or {}).get("causes") or []})))' "$O/r06-status.json" 2>/dev/null || echo "?")
kill "$PX_PID" 2>/dev/null || true; wait "$PX_PID" 2>/dev/null || true; PX_PID=
val r06_reason "$code $reasons"
why="POST CR with f_hostname bad_host!name: HTTP $code, details.causes[].reason [$reasons] (want 422 FieldValueTypeInvalid); body $(head -c 260 "$O/r06-status.json" 2>/dev/null | oneline 260)"
if [ "$code" = 422 ] && [ "$reasons" = FieldValueTypeInvalid ]; then case_line f333_r06_bad_hostname_reason PASS "$why"; else case_line f333_r06_bad_hostname_reason FAIL "$why"; fi
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
