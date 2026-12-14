#!/usr/bin/env bash
# DO-NOT-LAND: upstream v1.37.3 (kind) oracle for F-320 r5 / F-347 / F-348.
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
crd() { # plural kind props-json
  printf '{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"%s.oracle.example.com"},"spec":{"group":"oracle.example.com","scope":"Namespaced","names":{"plural":"%s","singular":"%s","kind":"%s","listKind":"%sList"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{"spec":{"type":"object","properties":%s}}}}}]}}' "$1" "$1" "${1%s}" "$2" "$2" "$3"
}
CRDS=/apis/apiextensions.k8s.io/v1/customresourcedefinitions
req POST $CRDS "$(crd u64s U64 '{"p":{"type":"number","default":9223372036854775808},"q":{"type":"number","enum":[9223372036854775808]},"i":{"type":"integer"},"n":{"type":"number"},"d":{"type":"number","default":1.0}}')"
req POST $CRDS "$(crd u64ints U64Int '{"p":{"type":"integer","default":9223372036854775808}}')"
sleep 5
kubectl wait --for=condition=Established crd/u64s.oracle.example.com --timeout=60s
C=/apis/oracle.example.com/v1/namespaces/default/u64s
cr() { printf '{"apiVersion":"oracle.example.com/v1","kind":"U64","metadata":{"name":"%s"},"spec":%s}' "$1" "$2"; }
req POST $C "$(cr d0 '{}')"
req GET $C/d0
req POST $C "$(cr q808 '{"q":9223372036854775808}')"
req POST $C "$(cr q809 '{"q":9223372036854775809}')"
req POST $C "$(cr i10 '{"i":1.0}')"
req GET $C/i10
req POST $C "$(cr n10 '{"n":1.0}')"
req GET $C/n10
req POST $C "$(cr i1e3 '{"i":1e3}')"
req GET $C/i1e3
req POST $C "$(cr n25 '{"n":2.5,"i":9007199254740993}')"
req GET $C/n25
echo "### CRD before PUT"; kubectl get crd u64s.oracle.example.com -o jsonpath='{.metadata.generation}{"\n"}'
curl -s $A$CRDS/u64s.oracle.example.com > "$W/crd.json"
sed 's/"default":9223372036854775808/"default":9223372036854775809/; s/"enum":\[9223372036854775808\]/"enum":[9223372036854775809]/' "$W/crd.json" > "$W/crd2.json"
grep -o '"default":[^,}]*' "$W/crd.json" "$W/crd2.json"
req PUT $CRDS/u64s.oracle.example.com "$(cat "$W/crd2.json")" | grep -o '"generation":[0-9]*\|### code=.*\|"default":[^,}]*\|"enum":\[[^]]*\]'
req POST $C "$(cr d1 '{}')"
req POST $C "$(cr q808b '{"q":9223372036854775808}')"
echo "### done"
