#!/usr/bin/env bash
# Use the guest's explicit disposable context, never the host default.
set -euo pipefail
[[ ${DISPOSABLE_GUEST:-} == 1 && -f ${KUBECONFIG:-} ]] || exit 2
work=$(mktemp -d)
ns="rk-overlay-$(openssl rand -hex 6)"
trap 'rm -rf -- "$work"' EXIT
kubectl create namespace "$ns"
trap 'rm -rf -- "$work"; kubectl delete namespace "$ns" --timeout=60s' EXIT
cd "$work"
cat >kustomization.yaml <<YAML
namespace: $ns
namePrefix: blue-
resources: [deployment.yaml]
configMapGenerator:
- name: settings
  literals: [mode=live]
YAML
cat >deployment.yaml <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: probe
spec:
  replicas: 0
  selector:
    matchLabels: {app: probe}
  template:
    metadata:
      labels: {app: probe}
    spec:
      containers:
      - name: probe
        image: registry.k8s.io/pause:3.10
        envFrom:
        - configMapRef: {name: settings}
YAML
kubectl apply --server-side --dry-run=server -k .
[[ -z $(kubectl get deployment blue-probe -n "$ns" --ignore-not-found -o name) ]]
for value in live updated; do
    sed -i "s/mode=live/mode=$value/" kustomization.yaml
    kubectl apply --server-side -k .
    ref=$(kubectl get deployment blue-probe -n "$ns" -o jsonpath='{.spec.template.spec.containers[0].envFrom[0].configMapRef.name}')
    [[ $ref == blue-settings-* && $ref != "${last:-}" ]]
    [[ $(kubectl get configmap "$ref" -n "$ns" -o jsonpath='{.data.mode}') == "$value" ]]
    last=$ref
done
kubectl delete -k . --timeout=60s
