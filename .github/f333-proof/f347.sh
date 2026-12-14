#!/usr/bin/env bash
# f347.sh: [F-347] CR number serialization on a RELEASE rustkube binary (single node, fake runtime) vs upstream v1.37.3
# (single-node kind), same raw requests on both.
#   f347.sh <bin-dir> rk|kind <out-dir>
# CRD numbers.f347.example.com, spec fields: ios (x-kubernetes-int-or-string), num (type number), pu (object with
# x-kubernetes-preserve-unknown-fields, the value under pu.v). Values: 1.0 0.1 1e21 1e-7 -0.0 123456789012345678
# 9007199254740993 (2^53+1). One CR per field x value, POSTed as RAW JSON bytes through `kubectl proxy` (kubectl itself
# would re-encode the numbers). For each CR the RAW bytes of its "spec" member are cut from the GET, the LIST
# (fieldSelector metadata.name) and the first watch event, without re-parsing, plus the create HTTP code and, on a
# refusal, the Status message (name normalized). VAL lines f347_<field>_<n>_{create,get,list,watch}; the verdict counts
# each as [F-347]: RustKube byte-equal to kind.
set -uo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/values.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
val() { local k=$1; shift; printf 'VAL %s %s\n' "$k" "$*" >>"$O/values.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
R=/var/lib/rkf347; KC=$R/admin.kubeconfig; NS=f347; RK_PID=; PX_PID=; PX=http://127.0.0.1:18347
cleanup() { rc=$?; set +e; [ -n "$PX_PID" ] && kill "$PX_PID" 2>/dev/null; [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; wait 2>/dev/null
  [ "$SIDE" = kind ] && kind delete cluster --name rkf347 >/dev/null 2>&1; exit $rc; }
trap cleanup EXIT
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
rm -rf "$R"; mkdir -p "$R/raw"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
if [ "$SIDE" = kind ]; then
  log "[0] kind oracle: upstream $KV"
  KIND_VER=v0.33.0; KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
  curl -fsSLo /usr/local/bin/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64"
  echo "$KIND_SHA256  /usr/local/bin/kind" | sha256sum -c --quiet - || die "kind sha"; chmod 0755 /usr/local/bin/kind
  kind build node-image --type release "$KV" --image "rk-f347/kind-node:$KV" >"$O/kind-node-image.log" 2>&1 || { tail -30 "$O/kind-node-image.log"; die "kind node image"; }
  kind create cluster --name rkf347 --image "rk-f347/kind-node:$KV" --kubeconfig "$KC" --wait 5m >"$O/kind-create.log" 2>&1 || { tail -30 "$O/kind-create.log"; die "kind create"; }
else
  log "[0] rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"
  "$B/rustkube" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6443 \
    --advertise-host 127.0.0.1 --node-name rkf347-node --data-dir "$R/data" --kubeconfig "$KC" >>"$O/rk.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 120); do kill -0 "$RK_PID" 2>/dev/null || die "server exited: $(tail -c 300 "$O/rk.log")"; [ -s "$KC" ] && k get --raw=/readyz >/dev/null 2>&1 && break; sleep 1; done
  k get --raw=/readyz >/dev/null 2>&1 || die "server never ready"
fi
k create namespace "$NS" >/dev/null || die namespace
k create -f - >"$O/crd.out" 2>&1 <<'EOF' || die "CRD: $(tail -c 300 "$O/crd.out")"
{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"numbers.f347.example.com"},
 "spec":{"group":"f347.example.com","scope":"Namespaced","names":{"plural":"numbers","singular":"number","kind":"Number","listKind":"NumberList"},
  "versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{
   "spec":{"type":"object","properties":{"ios":{"x-kubernetes-int-or-string":true},"num":{"type":"number"},
    "pu":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}}}}}]}}
EOF
for _ in $(seq 1 60); do [ "$(k get crd numbers.f347.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && k -n "$NS" get numbers >/dev/null 2>&1 && break; sleep 1; done
kubectl --kubeconfig "$KC" proxy --port 18347 >"$O/proxy.log" 2>&1 & PX_PID=$!
for _ in $(seq 1 20); do curl -fs "$PX/version" >/dev/null 2>&1 && break; sleep 1; done
curl -fs "$PX/apis/f347.example.com/v1/namespaces/$NS/numbers" >/dev/null || die "CR list not served"
API=$PX/apis/f347.example.com/v1/namespaces/$NS/numbers
# raw "spec" member of the (first) object in a JSON text, cut by brace matching (no re-encoding of the numbers)
spec_raw() { python3 -I -c 'import sys
t = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
if sys.argv[2] == "watch": t = t.split("\n", 1)[0]
i = t.find("\"spec\":")
if i < 0: print("NO_SPEC"); sys.exit()
j = t.index("{", i); d = 0
for n, ch in enumerate(t[j:], j):
    d += ch == "{"; d -= ch == "}"
    if d == 0: print(t[j:n + 1]); break' "$1" "$2" 2>/dev/null || echo PARSE_ERROR; }
VALUES="1.0 0.1 1e21 1e-7 -0.0 123456789012345678 9007199254740993"
total=0; created=0
for f in ios num pu; do
  n=0
  for v in $VALUES; do
    n=$((n + 1)); total=$((total + 1)); name="f347-$f-$n"
    if [ "$f" = pu ]; then sp="{\"pu\":{\"v\":$v}}"; else sp="{\"$f\":$v}"; fi
    printf '{"apiVersion":"f347.example.com/v1","kind":"Number","metadata":{"name":"%s","namespace":"%s"},"spec":%s}' "$name" "$NS" "$sp" >"$R/raw/$name.req"
    code=$(curl -s -o "$R/raw/$name.create" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary @"$R/raw/$name.req" "$API" || echo 000)
    if [ "$code" != 201 ]; then
      msg=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("message", "")[:300])' "$R/raw/$name.create" 2>/dev/null | sed "s/$name/<name>/g")
      val "f347_${f}_${n}_create" "$code ${msg:-?}"
      for w in get list watch; do val "f347_${f}_${n}_$w" "not-created"; done
      continue
    fi
    created=$((created + 1)); val "f347_${f}_${n}_create" "201 $(spec_raw "$R/raw/$name.create" get)"
    curl -s -o "$R/raw/$name.get" "$API/$name"
    curl -s -o "$R/raw/$name.list" "$API?fieldSelector=metadata.name%3D$name"
    curl -s -m 8 -o "$R/raw/$name.watch" "$API?watch=1&fieldSelector=metadata.name%3D$name&timeoutSeconds=3"
    val "f347_${f}_${n}_get" "$(spec_raw "$R/raw/$name.get" get)"
    val "f347_${f}_${n}_list" "$(spec_raw "$R/raw/$name.list" list)"
    val "f347_${f}_${n}_watch" "$(spec_raw "$R/raw/$name.watch" watch)"
  done
done
kill "$PX_PID" 2>/dev/null || true; wait "$PX_PID" 2>/dev/null || true; PX_PID=
echo "CASE f347_values_${SIDE}_info INFO $created of $total CRs created; values in values.txt (the verdict compares each with kind)" | tee -a "$O/cases.txt"
log "done ($SIDE): $created/$total created"
exit 0
