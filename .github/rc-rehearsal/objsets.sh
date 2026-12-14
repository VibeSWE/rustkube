# shellcheck shell=bash
# Object-set equality across a K3s -> RustKube import (coordinator 2026-12-14, F-329): sourced by ha3.sh and rehearsal.sh.
#   objsets_dump <out dir> <kubectl argv...>    every listable kind of the SOURCE (K3s) api-resources: one file per kind
#                                               with sorted ns/name lines (kinds.txt = "<kind> <count>"), plus, for every
#                                               CRD, the first custom resource's canonical spec/status (crs.jsonl)
#   objsets_compare <k3s dir> <rk dir> <kubectl argv for RustKube...>   prints "<PASS|FAIL> <detail>" for kinds, then crs
# Documented skip classes (import skips them, `migrate import-snapshot --help`): Events (TTL), APIService registrations
# (re-created by the server), server-owned default/kubernetes, lease-bound keys, allocator state. RustKube may hold EXTRA
# server-generated objects only in Leases, Endpoints, EndpointSlices; every K3s object must exist on RustKube.
OBJSETS_SKIP='^(events|events\.events\.k8s\.io|apiservices\.apiregistration\.k8s\.io|componentstatuses)$'
OBJSETS_EXTRA_OK='^(leases\.coordination\.k8s\.io|endpoints|endpointslices\.discovery\.k8s\.io)$'
# RustKube's own bootstrap objects, created by the server itself (run 49230533944): an EXTRA of exactly these names is
# allowed in any kind (never a missing K3s object). One "<kind> <ns/name ERE>" per line.
OBJSETS_SERVER_OWNED='clusterroles.rbac.authorization.k8s.io ^/(system:rk-[a-z0-9:-]+|system:controller:(service-lb-controller|storage-protection-controller))$
clusterrolebindings.rbac.authorization.k8s.io ^/(system:rk-[a-z0-9:-]+|system:controller:(service-lb-controller|storage-protection-controller)|kubeadm:apiserver-kubelet-client)$
csidrivers.storage.k8s.io ^/local\.csi\.rustkube\.io$
storageclasses.storage.k8s.io ^/local-csi$'

objsets_dump() { local out=$1; shift; mkdir -p "$out/kinds"; : >"$out/kinds.txt"; : >"$out/crs.jsonl"
  "$@" api-resources --verbs=list -o name 2>/dev/null | LC_ALL=C sort -u >"$out/resources.txt"
  local r
  while read -r r; do [ -n "$r" ] || continue; [[ "$r" =~ $OBJSETS_SKIP ]] && continue
    if "$@" get "$r" -A -o 'jsonpath={range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' >"$out/kinds/$r.raw" 2>"$out/kinds/$r.err"; then
      LC_ALL=C sort "$out/kinds/$r.raw" >"$out/kinds/$r"; echo "$r $(grep -c . "$out/kinds/$r")" >>"$out/kinds.txt"
    else echo "$r ERR" >>"$out/kinds.txt"; : >"$out/kinds/$r"; fi
    rm -f "$out/kinds/$r.raw"
  done <"$out/resources.txt"
  local crd
  for crd in $("$@" get crd -o 'jsonpath={range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | LC_ALL=C sort); do
    "$@" get "$crd" -A -o json 2>/dev/null | python3 -I -c 'import json, sys
crd = sys.argv[1]
try: items = json.load(sys.stdin).get("items", [])
except ValueError: items = []
items.sort(key=lambda o: (o["metadata"].get("namespace", ""), o["metadata"]["name"]))
if items:
    o = items[0]
    print(json.dumps({"crd": crd, "ns": o["metadata"].get("namespace", ""), "name": o["metadata"]["name"],
                      "spec": o.get("spec"), "status": o.get("status")}, sort_keys=True))
else:
    print(json.dumps({"crd": crd, "ns": None, "name": None}))' "$crd" >>"$out/crs.jsonl"
  done; }

objsets_compare() { local k=$1 r=$2; shift 2; mkdir -p "$r/kinds" "$r/k3s-kinds"
  local kind miss extra bad="" sum="" n=0
  # OBJSETS_IGNORE (ERE on ns/name): documented deliberate rejects of a component test (e.g. the foreign hostPath hazards)
  while read -r kind _; do [ -n "$kind" ] || continue; n=$((n + 1))
    if [ -n "${OBJSETS_IGNORE:-}" ]; then grep -Ev "$OBJSETS_IGNORE" "$k/kinds/$kind" >"$r/k3s-kinds/$kind" || true; else cp "$k/kinds/$kind" "$r/k3s-kinds/$kind"; fi
    if ! "$@" get "$kind" -A -o 'jsonpath={range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' 2>"$r/kinds/$kind.err" | LC_ALL=C sort >"$r/kinds/$kind"; then
      [ -s "$r/k3s-kinds/$kind" ] && bad+=" $kind(not served on RustKube; K3s has $(grep -c . "$r/k3s-kinds/$kind"))"; continue; fi
    local own; own=$(awk -v k="$kind" '$1==k {print $2}' <<<"$OBJSETS_SERVER_OWNED")
    miss=$(LC_ALL=C comm -23 "$r/k3s-kinds/$kind" "$r/kinds/$kind" | grep -c .)
    extra=$(LC_ALL=C comm -13 "$r/k3s-kinds/$kind" "$r/kinds/$kind" | { if [ -n "$own" ]; then grep -Ev "$own"; else cat; fi; } | grep -c .)
    [ "$miss" -gt 0 ] && bad+=" $kind(missing $miss: $(LC_ALL=C comm -23 "$r/k3s-kinds/$kind" "$r/kinds/$kind" | head -3 | tr '\n' ' '))"
    if [ "$extra" -gt 0 ] && ! [[ "$kind" =~ $OBJSETS_EXTRA_OK ]]; then bad+=" $kind(extra $extra: $(LC_ALL=C comm -13 "$r/k3s-kinds/$kind" "$r/kinds/$kind" | { if [ -n "$own" ]; then grep -Ev "$own"; else cat; fi; } | head -3 | tr '\n' ' '))"; fi
    [ -s "$r/k3s-kinds/$kind" ] && sum+="$kind=$(grep -c . "$r/k3s-kinds/$kind") "
  done <"$k/kinds.txt"
  if [ -z "$bad" ]; then echo "PASS $n kinds: every K3s object present on RustKube, no unexpected extras (skip classes: events, APIServices, componentstatuses; extras allowed: leases/endpoints/endpointslices + RustKube's own bootstrap RBAC / local-csi driver+class by name); counts: ${sum:0:900}"
  else echo "FAIL${bad:0:1500}"; fi
  local line crd ns name cbad="" cn=0 got
  while read -r line; do [ -n "$line" ] || continue
    crd=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["crd"])' "$line")
    name=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["name"] or "")' "$line")
    [ -n "$name" ] || continue
    ns=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["ns"] or "")' "$line"); cn=$((cn + 1))
    got=$("$@" get "$crd" "$name" ${ns:+-n "$ns"} -o json 2>/dev/null | python3 -I -c 'import json, sys
try: o = json.load(sys.stdin)
except ValueError: print("absent"); sys.exit()
want = json.loads(sys.argv[1])
same = json.dumps(o.get("spec"), sort_keys=True) == json.dumps(want["spec"], sort_keys=True) and json.dumps(o.get("status"), sort_keys=True) == json.dumps(want["status"], sort_keys=True)
print("same" if same else "differs")' "$line")
    [ "$got" = same ] || cbad+=" $crd/${ns:+$ns/}$name:$got"
  done <"$k/crs.jsonl"
  if [ -z "$cbad" ]; then echo "PASS $cn CRDs with objects: the first CR of each has byte-identical spec+status on RustKube"
  else echo "FAIL ${cbad:0:1500}"; fi; }
