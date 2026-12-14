#!/usr/bin/env bash
# DO-NOT-LAND: upstream v1.37.3 (kind) byte oracle for F-347.
set -u
K8S=v1.37.3
KIND_VER=v0.33.0
KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
KUBECTL_SHA256=9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c
W=${RUNNER_TEMP:-/tmp}/oracle; mkdir -p "$W/bin"; export PATH=$W/bin:$PATH
fetch() { curl -fsSL --retry 3 -o "$3" "$1" && echo "$2  $3" | sha256sum -c --quiet - || { echo "fetch failed $1"; exit 4; }; }
fetch "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VER/kind-linux-amd64" "$KIND_SHA256" "$W/bin/kind"
fetch "https://dl.k8s.io/release/$K8S/bin/linux/amd64/kubectl" "$KUBECTL_SHA256" "$W/bin/kubectl"
chmod 0755 "$W/bin/kind" "$W/bin/kubectl"
kind build node-image --type release "$K8S" --image "oracle/kind-node:$K8S" > "$W/node-image.log" 2>&1 || { tail -40 "$W/node-image.log"; exit 4; }
kind create cluster --name oracle --image "oracle/kind-node:$K8S" --wait 5m || exit 4
kubectl version
kubectl proxy --port=8001 >/dev/null 2>&1 &
sleep 3
A=http://127.0.0.1:8001
req() { # method path [body]
  echo "### $1 $2${3:+ body=$3}"
  if [ -n "${3:-}" ]; then
    curl -s -X "$1" -H 'Content-Type: application/json' --data-binary "$3" -w '\n### code=%{http_code}\n' "$A$2"
  else
    curl -s -X "$1" -w '\n### code=%{http_code}\n' "$A$2"
  fi
}
# Compact replies (the apiserver pretty-prints for a curl User-Agent).
reqc() { # method path [body]
  echo "### $1 $2${3:+ body=$3}"
  if [ -n "${3:-}" ]; then
    curl -s -A rk-oracle -X "$1" -H 'Content-Type: application/json' --data-binary "$3" -w '\n### code=%{http_code}\n' "$A$2"
  else
    curl -s -A rk-oracle -X "$1" -w '\n### code=%{http_code}\n' "$A$2"
  fi
}
rv() { curl -s -A rk-oracle "$A$1" | sed -n 's/.*"resourceVersion":"\([0-9]*\)".*/\1/p' | head -1; }
CRDS=/apis/apiextensions.k8s.io/v1/customresourcedefinitions
G=f347.example.com
reqc POST $CRDS '{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"floats.f347.example.com"},"spec":{"group":"f347.example.com","scope":"Namespaced","names":{"plural":"floats","singular":"float","kind":"Float","listKind":"FloatList"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{"spec":{"type":"object","properties":{"i":{"type":"integer"},"n":{"type":"number"},"q":{"type":"number"},"d":{"type":"number","default":1.0},"p":{"type":"number","default":9223372036854775808}}}}}}}]}}'
kubectl wait --for=condition=Established crd/floats.$G --timeout=60s
C=/apis/$G/v1/namespaces/default/floats
for i in $(seq 30); do [ "$(curl -s -o /dev/null -w '%{http_code}' $A$C)" = 200 ] && break; sleep 1; done
RV0=$(rv $C); echo "### RV0=$RV0"
cr() { printf '{"apiVersion":"f347.example.com/v1","kind":"Float","metadata":{"name":"%s"},"spec":%s}' "$1" "$2"; }
while read -r name spec; do
  reqc POST $C "$(cr "$name" "$spec")"
  reqc GET "$C/$name"
done <<'CASES'
i10 {"i":1.0}
n10 {"n":1.0}
i1e3 {"i":1e3}
n25 {"n":2.5}
i2p53 {"i":9007199254740993}
n1e20 {"n":1e20}
n1e21 {"n":1e21}
n1em6 {"n":0.000001}
n1em7 {"n":1e-7}
q808 {"q":9223372036854775808}
CASES
reqc GET $C
reqc GET "$C?watch=1&resourceVersion=$RV0&timeoutSeconds=2"
echo "### etcd stored bytes"
E="kubectl -n kube-system exec etcd-oracle-control-plane -- etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key"
$E get /registry/$G/floats/default/i10 --print-value-only
# Durability probe: a value spelled 1.0 in etcd (what rc16 wrote), then
# unchanged PUTs.
reqc POST $C "$(cr legacy '{"n":1.0,"i":2}')"
NOW=$($E get /registry/$G/floats/default/legacy --print-value-only)
echo "### legacy now: $NOW"
OLD=$(printf '%s' "$NOW" | sed 's/"n":1,/"n":1.0,/; s/"n":1}/"n":1.0}/')
echo "### legacy rc16-style: $OLD"
RVC=$(rv $C/legacy)
$E put /registry/$G/floats/default/legacy "$OLD"
for i in $(seq 50); do [ "$(rv $C/legacy)" != "$RVC" ] && break; sleep 0.2; done
SEEDED=$(rv $C/legacy); echo "### SEEDED=$SEEDED (created $RVC)"
BODY=$(curl -s -A rk-oracle $A$C/legacy); echo "### GET legacy: $BODY"
P1=$(curl -s -A rk-oracle -X PUT -H 'Content-Type: application/json' --data-binary "$BODY" $A$C/legacy)
echo "### PUT1: $P1"
BODY2=$(curl -s -A rk-oracle $A$C/legacy)
P2=$(curl -s -A rk-oracle -X PUT -H 'Content-Type: application/json' --data-binary "$BODY2" $A$C/legacy)
echo "### PUT2: $P2"
echo "### RV seeded=$SEEDED put1=$(printf '%s' "$P1" | sed -n 's/.*"resourceVersion":"\([0-9]*\)".*/\1/p') put2=$(printf '%s' "$P2" | sed -n 's/.*"resourceVersion":"\([0-9]*\)".*/\1/p')"
echo "### legacy stored after: $($E get /registry/$G/floats/default/legacy --print-value-only)"
reqc GET "$C?watch=1&resourceVersion=$SEEDED&timeoutSeconds=2"
echo "### done"
