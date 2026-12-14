#!/usr/bin/env bash
# f333-proof: F-333 (CRD openAPIV3Schema string formats not enforced) on a RELEASE rustkube binary (single node, fake
# runtime) with real kubectl v1.37.3; SIDE=kind runs the same on upstream v1.37.3 (single-node kind) as the oracle.
#   proof.sh <bin-dir> neg|pos|kind <out-dir>
# One CRD with a string property per format (+ int32/int64 on integers). Per format: a CR with a VALID value must be
# created, a CR with an INVALID value must be refused (422) -> CASE f333_fmt_<format> PASS|FAIL. Formats with no invalid
# value (password) are valid-only. kind's own rows are the upstream truth: compare them with the POS rows.
set -Eeuo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"
exec 7>"$O/xtrace.log"; BASH_XTRACEFD=7; PS4='+ $(date -u +%T) ${LINENO}: '; set -x
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkf333; KC=$R/admin.kubeconfig; NS=f333; RK_PID=
cleanup() { rc=$?; [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkf333 >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" | tee -a "$O/proof.log" >&2' ERR
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
rm -rf "$R"; mkdir -p "$R"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
if [ "$SIDE" = kind ]; then
  log "[0] kind oracle: upstream $KV"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-f333/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkf333 --image "rk-f333/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
else
  log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"
  "$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6443 \
    --advertise-host 127.0.0.1 --node-name rkf333-node --data-dir "$R/data" --kubeconfig "$KC" >"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 120); do kill -0 "$RK_PID" 2>/dev/null || die "server exited"; [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  k get --raw=/readyz >/dev/null 2>&1 || die "server never ready"
fi
k create namespace "$NS" >/dev/null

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
cat >"$R/crd.json" <<EOF
{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"fmts.f333.example.com"},
 "spec":{"group":"f333.example.com","scope":"Namespaced","names":{"plural":"fmts","singular":"fmt","kind":"Fmt","listKind":"FmtList"},
  "versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{
   "spec":{"type":"object","properties":{${props%,}}}}}}}]}}
EOF
k create -f "$R/crd.json" >"$O/crd.out" 2>&1 || die "CRD create: $(tr '\n' ' ' <"$O/crd.out")"
for _ in $(seq 1 30); do [ "$(k get crd fmts.f333.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
for _ in $(seq 1 30); do k -n "$NS" get fmts >/dev/null 2>&1 && break; sleep 1; done
i=0
while IFS='|' read -r f t good bad; do
  i=$((i + 1)); p=f_${f//-/_}
  printf '{"apiVersion":"f333.example.com/v1","kind":"Fmt","metadata":{"name":"ok-%d","namespace":"%s"},"spec":{"%s":%s}}' "$i" "$NS" "$p" "$good" >"$R/ok.json"
  grc=0; gout=$(k create -f "$R/ok.json" 2>&1) || grc=$?
  if [ "$bad" = - ]; then
    [ $grc = 0 ] && case_line "f333_fmt_$f" PASS "valid $good accepted (no invalid value for this format)" \
      || case_line "f333_fmt_$f" FAIL "valid $good refused: $(tr '\n' ' ' <<<"$gout" | cut -c1-200)"
    continue
  fi
  printf '{"apiVersion":"f333.example.com/v1","kind":"Fmt","metadata":{"name":"bad-%d","namespace":"%s"},"spec":{"%s":%s}}' "$i" "$NS" "$p" "$bad" >"$R/bad.json"
  brc=0; bout=$(k create -f "$R/bad.json" 2>&1) || brc=$?
  bref=no; [ $brc != 0 ] && grep -qiE 'invalid|unprocessable|422' <<<"$bout" && bref=yes
  why="valid $good -> $([ $grc = 0 ] && echo created || echo "REFUSED ($(tr '\n' ' ' <<<"$gout" | cut -c1-100))"); invalid $bad -> $([ $bref = yes ] && echo "422 ($(tr '\n' ' ' <<<"$bout" | grep -oE 'spec\.[^ ]+ in body[^"]*' | head -1 | cut -c1-110))" || echo "NOT refused (rc=$brc $(tr '\n' ' ' <<<"$bout" | cut -c1-80))")"
  [ $grc = 0 ] && [ $bref = yes ] && case_line "f333_fmt_$f" PASS "$why" || case_line "f333_fmt_$f" FAIL "$why"
done <<<"$FORMATS"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL ($SIDE)"
