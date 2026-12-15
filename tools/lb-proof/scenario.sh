#!/usr/bin/env bash
# Allocation scenario run unchanged against RustKube (--lb-mode=l2) and MetalLB, so their answers can be
# diffed (lb-proof.yml `differential`). Uses only kubectl and MetalLB's annotation spellings, which
# RustKube accepts as aliases. Needs a 3-address pool named `diff` starting at $POOL_BASE (a.b.c.d).
# Prints normalized lines `RESULT <step> <svc> <offsets|pending>` (offsets = address - POOL_BASE), so two
# clusters with different pools compare equal; and `EVENT <svc> <reason>` for the warning reasons seen.
# Usage: scenario.sh <kubectl...>  (e.g. scenario.sh kubectl --kubeconfig x)
# Env: POOL_BASE (required), NS (default lb-diff).
set -uo pipefail
POOL_BASE=${POOL_BASE:?pool base address}
NS=${NS:-lb-diff}
K=("$@")
[ "${#K[@]}" -gt 0 ] || K=(kubectl)
k() { timeout 60 "${K[@]}" "$@"; }
base_last=${POOL_BASE##*.}
prefix=${POOL_BASE%.*}

svc() { # svc <name> <port> [annotation=value ...]
  local name=$1 port=$2 ann="" a
  shift 2
  for a in "$@"; do ann="$ann    ${a%%=*}: \"${a#*=}\""$'\n'; done
  k -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata:
  name: $name
  annotations:
    metallb.io/address-pool: diff
$ann
spec:
  type: LoadBalancer
  selector: {app: lb-diff-none}
  ports: [{name: p, port: $port, targetPort: 8080, protocol: TCP}]
YAML
}
offsets() { # the Service's ingress addresses as pool offsets, or `pending`
  local ips o out=""
  ips=$(k -n "$NS" get svc "$1" -o jsonpath='{range .status.loadBalancer.ingress[*]}{.ip}{" "}{end}' 2>/dev/null)
  for ip in $ips; do
    if [ "${ip%.*}" = "$prefix" ]; then o=$(( ${ip##*.} - base_last )); else o="foreign:$ip"; fi
    out="$out${out:+,}$o"
  done
  echo "${out:-pending}"
}
settle() { # wait until every named Service has an address or 20 s passed
  local end=$((SECONDS + 20)) s ok
  while [ "$SECONDS" -lt "$end" ]; do
    ok=1
    for s in "$@"; do [ "$(offsets "$s")" = pending ] && ok=0; done
    [ "$ok" = 1 ] && return 0
    sleep 1
  done
}
result() { local step=$1; shift; for s in "$@"; do echo "RESULT $step $s $(offsets "$s")"; done; }

k create namespace "$NS" >/dev/null 2>&1 || true
# 1. Lowest free address first, in creation order.
svc a 80; settle a; svc b 80; settle b
result fresh a b
# 2. A requested address is honoured exactly.
svc c 80 "metallb.io/loadBalancerIPs=$prefix.$((base_last + 2))"; settle c
result requested c
# 3. Pool exhausted: the Service stays pending.
svc d 80; sleep 5
result exhausted d
# 4. A freed address goes to the waiting Service.
k -n "$NS" delete svc a --wait=true >/dev/null
settle d
result reuse d
# 5. Same sharing key, disjoint ports: one address. (Free one first.)
k -n "$NS" delete svc b --wait=true >/dev/null
svc e 81 "metallb.io/allow-shared-ip=k1"; settle e
svc f 82 "metallb.io/allow-shared-ip=k1"; settle f
result shared e f
# 6. Same key, same port: refused (pending).
svc g 82 "metallb.io/allow-shared-ip=k1"; sleep 5
result shared-port-clash g
# 7. Requested address outside every pool: pending.
svc h 80 "metallb.io/loadBalancerIPs=192.0.2.1"; sleep 5
result out-of-pool h
for s in d g h; do
  k -n "$NS" get events --field-selector "involvedObject.name=$s,type=Warning" \
    -o jsonpath='{range .items[*]}{.reason}{"\n"}{end}' 2>/dev/null | sort -u | sed "s/^/EVENT $s /"
done
k delete namespace "$NS" --wait=false >/dev/null 2>&1 || true
