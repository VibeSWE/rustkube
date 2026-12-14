#!/usr/bin/env bash
# cases.sh <side> <side-bin> <rc16-bin> <out-dir> <kubectl> <vs-crd-yaml> [<k3s-bin>]
# F-320 (x-kubernetes-int-or-string structural rules) on release bytes, one control-plane-only
# `rustkube server --no-agent` per phase (as root, its own --data-dir), driven with a pinned kubectl.
# Writes `CASE <id> PASS|FAIL <detail>` to <out>/cases.txt. Case families (the verdict job reads the suffix):
#   vs_*                  (case 1) upstream external-snapshotter v8.7.0 VolumeSnapshot CRD on <side-bin>: apply,
#                         Established, status.restoreSize via /status as int and as "1Gi", a boolean refused
#   upgrade_<shape>_compat (case 2) rc16 bytes create a CRD per shape rc17 now refuses (+ one CR), stop cleanly,
#                         restart <side-bin> over the SAME data dir: readyz, CRD listed + Established + in
#                         discovery, CR get / list / watch (event from an update) / update. NEG runs rc16->rc16
#                         (control); only the POS row tests the upgrade
#   newcrd_<shape>_refused after that restart, a NEW CRD of the same shape is refused (422) by <side-bin>: shows
#                         the shape really is one the side's compiler refuses (NEG/rc16 accepts it)
#   k3s_*                 (case 3) K3s v1.37.3 (sqlite) with the VolumeSnapshot CRD + snapshots, `migrate
#                         import-snapshot` with <side-bin>, start <side-bin>, restoreSize kept
#   crdput_<shape>_refused (r2) a schema-edit PUT of a valid CRD into each refused shape: 422, stored schema unchanged
#   newcrd_celallof_refused (r2) x-kubernetes-validations inside allOf: 422 at create (K3s view: k3s_upstream_celallof_info)
#   k3s_import_strict_zero_rejects (r2) the K3s import with NO --skip-rejects: exit 0, 0 rejects
#   k3s_roundtrip_export_zero_rejects (r2) ctl snapshot save + strict export-snapshot + verify-export of the imported dir
#   legacy_relabel_put_ok_default_change_refused (r3) rc16-stored legacy CRD with spaced/reordered sibling defaults:
#                         relabel-only PUT 200, a real default change 422
#   nested_allof_metadata_refused (r3) nested allOf with properties.metadata: create and a v2-adding PUT both 422
#   legacy_bigint_default_change_refused (r4, audit R3-1) rc16-stored legacy CRD with array default
#                         [9007199254740992]; a PUT to [9007199254740993] (equal as f64, distinct int64) is 422 and
#                         the stored default stays ...992 (K3s view: k3s_upstream_bigint_default_distinct_info)
#   legacy_relabel_keeps_generation_info (r4, audit R3-2, nonblocking) the r3 relabel-only PUT keeps generation
#   legacy_format_only_edit_keeps_generation (r4 pair, coordinator 2026-12-14) the rc16-stored legacy CRD re-PUT with every
#                         schema object's keys in reverse order (semantically identical): 200, generation unchanged,
#                         stored spec deep-equal (K3s view on a valid CRD: k3s_upstream_format_only_keeps_generation_info)
#   newcrd_celallof_deep_refused (r4 pair) x-kubernetes-validations three allOf levels deep: 422 at create
#                         (K3s view: k3s_upstream_celallof_deep_info)
#   u64_same_generation_edit_refresh_equals_cold_load [F-320-A2-R4-1] (r5) a NEW CRD: spec.n integer default 2^63, spec.e
#                         integer enum [2^63]; a raw PUT changes both to 2^63+1 (generation unchanged upstream); CR spec:{},
#                         spec.e=2^63 and spec.e=2^63+1 on the live server (refresh) equal the same probes after a clean
#                         restart (cold load); NOT_COVERED INFO if the PUT bumps generation
#   u64_default_enum_values_match_upstream [parity] the same flow vs K3s v1.37.3, values compared as float64; the
#                         spec.e=2^63+1 outcome is F-348 (u64_enum_2p63p1_f348_info) and spellings F-347 (..._f347_info)
#   r4_3_refused_stored_{deep,wrap}_reported_never_written [F-320-A2-R4-3] (r5) rc16-stored CRDs the side refuses on load:
#                         one WARN crd_not_served line, one Warning Event (CustomResourceDefinitionNotServed, compile
#                         error), resourceVersion/spec as rc16 left them, side GET +5 s == +60 s bytes, CRs not served
#   r6_number_default_exact_bits_match_upstream (r6) spec.x type:number default 9223372036854806528 (2^63+30720): OpenAPI v3
#                         default, POST reply, GET, LIST, GET + POST after a clean restart carry K3s's float64 bits
#   r6_legacy_default_undeclared_property_pruned (r6) an rc16-stored object default {"a":1,"zz":2} (zz undeclared): a served
#                         CR spec:{} gets p={"a":1} in the POST reply, GET and LIST (upstream PruneDefaults)
#   *_info                reported only
# Redirects stay the runner user's files on purpose (results are uploaded without sudo):
# shellcheck disable=SC2024
set -uo pipefail
SIDE=$1; BIN=$2; B16=$3; O=$4; K=$5; VSYAML=$6; K3S=${7:-}
mkdir -p "$O"; : >"$O/cases.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/f320.log"; }
# audit2 ledger ids (user rule 2026-12-14): counted cases without one are [parity]; INFO lines carry none
declare -A TAG=([u64_same_generation_edit_refresh_equals_cold_load]="[F-320-A2-R4-1]"
  [r4_3_refused_stored_deep_reported_never_written]="[F-320-A2-R4-3]" [r4_3_refused_stored_wrap_reported_never_written]="[F-320-A2-R4-3]")
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
PORT=6543
W=${RUNNER_TEMP:?}/f320; sudo rm -rf "${W:?}"; mkdir -p "$W"
DIR=""   # data dir of the running server (k() reads its admin.kubeconfig)
k() { sudo "$K" --kubeconfig "$DIR/admin.kubeconfig" --request-timeout=20s "$@"; }

start_srv() { # <bin> <data-dir> <log-name>
  DIR=$2; sudo mkdir -p "$DIR"
  sudo bash -c 'echo $$ >"$1"; shift; exec "$@"' _ "$W/pid" "$1" server --no-agent --data-dir "$2" \
    --bind-addr "127.0.0.1:$PORT" --disable coredns,metrics-api,csi --no-metrics >>"$O/$3.log" 2>&1 &
  local i
  for i in $(seq 1 180); do
    sleep 1
    if sudo test -s "$DIR/admin.kubeconfig" && [ "$(k get --raw=/readyz 2>/dev/null)" = ok ]; then
      log "server up ($3, ${i}s)"; return 0
    fi
    sudo kill -0 "$(cat "$W/pid" 2>/dev/null)" 2>/dev/null || { log "server exited ($3)"; tail -20 "$O/$3.log"; return 1; }
  done
  log "server not ready after 180s ($3)"; tail -20 "$O/$3.log"; stop_srv; return 1
}
stop_srv() { # clean stop: SIGTERM, wait for exit (the next start reopens the same store)
  local pid i; pid=$(cat "$W/pid" 2>/dev/null) || return 0
  sudo kill -TERM "$pid" 2>/dev/null || return 0
  for i in $(seq 1 90); do sudo kill -0 "$pid" 2>/dev/null || { log "server stopped cleanly (${i}s)"; rm -f "${W:?}/pid"; return 0; }; sleep 1; done
  log "server ignored SIGTERM for 90s: SIGKILL (unclean)"; sudo kill -KILL "$pid"; sleep 2; rm -f "${W:?}/pid"; return 1
}
established() { # <crd-name> -> 0 when Established=True
  [ "$(k get crd "$1" -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ]
}
wait_established() { local i; for i in $(seq 1 30); do established "$1" && return 0; sleep 1; done; return 1; }

log "side=$SIDE bin=$(sha256sum "$BIN" | cut -c1-16) rc16=$(sha256sum "$B16" | cut -c1-16) kubectl=$("$K" version --client -o json | grep -m1 gitVersion)"

# ---------------------------------------------------------------- case 1: upstream VolumeSnapshot CRD
VSCRD=volumesnapshots.snapshot.storage.k8s.io
SNAP='{"apiVersion":"snapshot.storage.k8s.io/v1","kind":"VolumeSnapshot","metadata":{"name":"snap-1","namespace":"default"},"spec":{"source":{"persistentVolumeClaimName":"data-0"}}}'
restore_case() { # <id> <json-value> <expected-stored-jsonpath-output>
  local out got
  if ! out=$(k patch volumesnapshot snap-1 -n default --subresource=status --type=merge -p "{\"status\":{\"readyToUse\":true,\"restoreSize\":$2}}" 2>&1); then
    case_line "$1" FAIL "status patch restoreSize=$2 refused: $(echo "$out" | tr '\n' ' ' | cut -c1-220)"; return; fi
  got=$(k get volumesnapshot snap-1 -n default -o json 2>&1 | jq -c '.status.restoreSize' 2>&1)
  if [ "$got" = "$3" ]; then case_line "$1" PASS "restoreSize=$2 accepted via /status, stored $got"
  else case_line "$1" FAIL "restoreSize=$2 accepted but stored $got (want $3)"; fi
}
log "[case 1] VolumeSnapshot CRD on side bytes"
if start_srv "$BIN" "$W/c1" c1-server; then
  out=$(k apply -f "$VSYAML" 2>&1); rc=$?
  echo "$out" >"$O/c1-apply.txt"
  if [ $rc -eq 0 ] && wait_established "$VSCRD"; then
    case_line vs_crd_apply PASS "kubectl apply of upstream v8.7.0 VolumeSnapshot CRD: Established"
    echo "$SNAP" | k create -f - >"$O/c1-create.txt" 2>&1 \
      || case_line vs_snapshot_create_info FAIL "$(tr '\n' ' ' <"$O/c1-create.txt" | cut -c1-200)"
    restore_case vs_restore_int 1073741824 1073741824
    restore_case vs_restore_string '"1Gi"' '"1Gi"'
    if ! out=$(k patch volumesnapshot snap-1 -n default --subresource=status --type=merge -p '{"status":{"restoreSize":true}}' 2>&1) && echo "$out" | grep -qiE 'invalid|unprocessable'; then
      case_line vs_restore_bool_refused PASS "restoreSize=true refused: $(echo "$out" | tr '\n' ' ' | cut -c1-160)"
    else case_line vs_restore_bool_refused FAIL "restoreSize=true not refused as invalid: $(echo "$out" | tr '\n' ' ' | cut -c1-160)"; fi
  else
    d="apply rc=$rc: $(echo "$out" | tr '\n' ' ' | cut -c1-260)"
    [ $rc -eq 0 ] && d="applied but not Established in 30s"
    case_line vs_crd_apply FAIL "$d"
    for c in vs_restore_int vs_restore_string vs_restore_bool_refused; do case_line "$c" FAIL "no VolumeSnapshot CRD (apply failed)"; done
  fi
  stop_srv || true
else
  for c in vs_crd_apply vs_restore_int vs_restore_string vs_restore_bool_refused; do case_line "$c" FAIL "side server did not boot on a fresh data dir"; done
fi

# ---------------------------------------------------------------- case 2: upgrade compat rc16 -> side
# Shapes rc16 accepts and rc17 (t3/rc17-crd-int-or-string, rk-schema compile.rs) refuses; spec.p is the
# property. plainios (plain int-or-string, accepted by both) is the guard.
declare -A SHAPE=(
  [revarms]='{"x-kubernetes-int-or-string":true,"anyOf":[{"type":"string"},{"type":"integer"}]}'
  [descarm]='{"x-kubernetes-int-or-string":true,"anyOf":[{"type":"integer","description":"an annotated arm"},{"type":"string"}]}'
  [titlearm]='{"x-kubernetes-int-or-string":true,"anyOf":[{"type":"integer"},{"type":"string","title":"t"}]}'
  [allofsecond]='{"x-kubernetes-int-or-string":true,"allOf":[{"minimum":1},{"anyOf":[{"type":"integer"},{"type":"string"}]}]}'
  [allofrev]='{"x-kubernetes-int-or-string":true,"allOf":[{"anyOf":[{"type":"string"},{"type":"integer"}]}]}'
  [iospreserve]='{"x-kubernetes-int-or-string":true,"x-kubernetes-preserve-unknown-fields":true}'
  [plainios]='{"x-kubernetes-int-or-string":true}'
)
SHAPES=(revarms descarm titlearm allofsecond allofrev iospreserve plainios)
crd_json() { # <plural> <kind> <prop-json>
  cat <<EOF
{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"$1.f320.example.com"},
 "spec":{"group":"f320.example.com","scope":"Namespaced","names":{"plural":"$1","singular":"$1","kind":"$2","listKind":"$2List"},
  "versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{
   "spec":{"type":"object","properties":{"p":$3}}}}}}]}}
EOF
}
kind_of() { echo "F320${1^}"; }
log "[case 2] upgrade compat: rc16 creates, $SIDE bytes restart over the same data dir"
declare -A CREATED=() REFUSED=(); PRN=0
if start_srv "$B16" "$W/c2" c2-rc16; then
  for s in "${SHAPES[@]}"; do
    pl="f320${s}s"; kd=$(kind_of "$s")
    if crd_json "$pl" "$kd" "${SHAPE[$s]}" | k create -f - >"$O/c2-crd-$s.txt" 2>&1 && wait_established "$pl.f320.example.com" \
      && printf '{"apiVersion":"f320.example.com/v1","kind":"%s","metadata":{"name":"x","namespace":"default"},"spec":{"p":5}}' "$kd" \
        | k create -f - >>"$O/c2-crd-$s.txt" 2>&1; then
      CREATED[$s]=1; log "rc16 created CRD + CR for $s"
    else
      log "rc16 refused shape $s: $(tr '\n' ' ' <"$O/c2-crd-$s.txt" | cut -c1-200)"
    fi
  done
  # r3 (a): an rc16-stored legacy CRD (refused revarms shape on p) whose siblings carry a spaced array default and an
  # object default with reordered keys
  cat >"$O/c2-leg.json" <<'EOF'
{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"f320legs.f320.example.com"},
 "spec":{"group":"f320.example.com","scope":"Namespaced","names":{"plural":"f320legs","singular":"f320leg","kind":"F320Leg","listKind":"F320LegList"},
  "versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{
   "spec":{"type":"object","properties":{
     "p": {"x-kubernetes-int-or-string": true, "anyOf": [{"type": "string"}, {"type": "integer"}]},
     "q": {"type": "array", "items": {"type": "integer"}, "default": [1, 2]},
     "r": {"type": "object", "properties": {"b": {"type": "integer"}, "a": {"type": "integer"}}, "default": {"b": 1, "a": 2}}}}}}}}]}}
EOF
  if k create -f "$O/c2-leg.json" >"$O/c2-leg-create.txt" 2>&1 && wait_established f320legs.f320.example.com; then LEG=1; log "rc16 created the legacy CRD with sibling defaults"
  else LEG=0; log "rc16 refused the legacy CRD: $(tr '\n' ' ' <"$O/c2-leg-create.txt" | cut -c1-200)"; fi
  # r4 (audit R3-1): a second legacy CRD (same refused p) whose integer array default is 2^53
  cat >"$O/c2-big.json" <<'EOF'
{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"f320bigs.f320.example.com"},
 "spec":{"group":"f320.example.com","scope":"Namespaced","names":{"plural":"f320bigs","singular":"f320big","kind":"F320Big","listKind":"F320BigList"},
  "versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{
   "spec":{"type":"object","properties":{
     "p": {"x-kubernetes-int-or-string": true, "anyOf": [{"type": "string"}, {"type": "integer"}]},
     "q": {"type": "array", "items": {"type": "integer"}, "default": [9007199254740992]}}}}}}}]}}
EOF
  if k create -f "$O/c2-big.json" >"$O/c2-big-create.txt" 2>&1 && wait_established f320bigs.f320.example.com; then BIG=1; log "rc16 created the legacy CRD with a 2^53 default"
  else BIG=0; log "rc16 refused the 2^53 legacy CRD: $(tr '\n' ' ' <"$O/c2-big-create.txt" | cut -c1-200)"; fi
  # r5 (audit2 F-320-A2-R4-3): two CRDs rc16 stores but the fixed compiler refuses even when stored (CEL two allOf levels
  # below an int-or-string pair; a non-pure allOf[0] pair wrapper carrying a rule)
  RSH_deep='{"x-kubernetes-int-or-string":true,"x-kubernetes-validations":[{"rule":"type(self) == int ? self > 0 : size(self) > 0","message":"bad p"}],"allOf":[{"anyOf":[{"type":"integer"},{"type":"string"}],"allOf":[{"x-kubernetes-validations":[{"rule":"false"}]}]}]}'
  RSH_wrap='{"x-kubernetes-int-or-string":true,"x-kubernetes-validations":[{"rule":"type(self) == int ? self > 0 : size(self) > 0","message":"bad p"}],"allOf":[{"anyOf":[{"type":"integer"},{"type":"string"}],"x-kubernetes-validations":[{"rule":"true"}]}]}'
  for r in deep wrap; do v=RSH_$r
    if crd_json "f320${r}rs" "F320${r^}r" "${!v}" | k create -f - >"$O/c2-ref-$r.txt" 2>&1 && wait_established "f320${r}rs.f320.example.com"; then
      REFUSED[$r]=1; log "rc16 stored the R4-3 CRD $r"
    else log "rc16 refused the R4-3 CRD $r: $(tr '\n' ' ' <"$O/c2-ref-$r.txt" | cut -c1-200)"; fi
  done
  # r6 (coordinator 2026-12-14): an rc16-stored legacy CRD whose object default carries an undeclared property (zz);
  # upstream prunes defaults (structuraldefaulting.PruneDefaults), so a served CR spec:{} must get o={"a":1} without zz
  PRN_PROP='{"type":"object","properties":{"a":{"type":"integer"}},"default":{"a":1,"zz":2}}'
  PRN=0; if crd_json f320prns F320Prn "$PRN_PROP" | k create -f - >"$O/c2-prn.txt" 2>&1 && wait_established f320prns.f320.example.com; then PRN=1; log "rc16 stored the undeclared-default CRD"
  else log "rc16 refused the undeclared-default CRD: $(tr '\n' ' ' <"$O/c2-prn.txt" | cut -c1-200)"; fi
  sleep 3; for r in "${!REFUSED[@]}"; do k get --raw "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/f320${r}rs.f320.example.com" >"$O/c2-ref-$r-rc16.json" 2>&1; done
  k get crd -o name >"$O/c2-crds-before.txt" 2>&1
  stop_srv; clean=$?
  [ $clean -eq 0 ] || log "rc16 stop was not clean"
  if start_srv "$BIN" "$W/c2" c2-side; then
    booted=1; case_line upgrade_boot_compat PASS "$SIDE bytes booted (readyz ok) over the rc16 data dir with ${#CREATED[@]} int-or-string CRDs"
  else
    booted=0; case_line upgrade_boot_compat FAIL "$SIDE bytes did not boot over the rc16 data dir: $(tail -3 "$O/c2-side.log" | tr '\n' ' ' | cut -c1-300)"
  fi
  if [ $booted = 1 ]; then
    k get crd -o name >"$O/c2-crds-after.txt" 2>&1
    # discovery: retry up to 30 s (rules out a load race; the guard CRD shows when discovery is up)
    for _ in $(seq 1 30); do
      k api-resources --api-group=f320.example.com --no-headers >"$O/c2-discovery.txt" 2>&1
      [ "$(grep -c . "$O/c2-discovery.txt")" -ge "${#CREATED[@]}" ] && break; sleep 1
    done
  fi
# r5 (audit2 F-320-A2-R4-3): each refused stored CRD is reported once per revision (one WARN crd_not_served line + one
# Warning Event CustomResourceDefinitionNotServed), is not served, and is never written (resourceVersion and spec as rc16
# left them; the side's own GET at +5 s and +60 s byte-identical)
ref_event() { # <crd> -> "n=<events> count=<sum> type=<types> rv=<involvedObject.resourceVersion> msg=<message>"
  k get events -n default -o json 2>/dev/null | python3 -I -c 'import json, sys
try: d = json.load(sys.stdin)
except ValueError: print("n=? (events unreadable)"); sys.exit()
e = [x for x in d.get("items") or [] if x.get("reason") == "CustomResourceDefinitionNotServed" and (x.get("involvedObject") or {}).get("name") == sys.argv[1]]
cnt = sum(int(x.get("count") or 1) for x in e); ty = ",".join(sorted({x.get("type", "") for x in e}))
rv = ",".join((x.get("involvedObject") or {}).get("resourceVersion", "") for x in e); msg = (e[0].get("message") or "")[:220] if e else "-"
print(f"n={len(e)} count={cnt} type={ty} rv={rv} msg={msg}")' "$1"; }
if [ "$booted" = 1 ] && [ ${#REFUSED[@]} -gt 0 ]; then
  T43=$(date +%s); sleep 5
  for r in "${!REFUSED[@]}"; do k get --raw "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/f320${r}rs.f320.example.com" >"$O/c2-ref-$r-side5.json" 2>&1; done
  for _ in $(seq 1 55); do all=1; for r in "${!REFUSED[@]}"; do [ "$(ref_event "f320${r}rs.f320.example.com" | cut -d' ' -f1)" = n=0 ] && all=0; done; [ $all = 1 ] && break; sleep 1; done
  while [ $(( $(date +%s) - T43 )) -lt 60 ]; do sleep 1; done
fi
for r in deep wrap; do
  id=r4_3_refused_stored_${r}_reported_never_written; crd=f320${r}rs.f320.example.com
  if [ -z "${REFUSED[$r]:-}" ]; then case_line "${id}_info" INFO "[F-320-A2-R4-3] NOT_COVERED: rc16 did not store this shape (c2-ref-$r.txt)"; continue; fi
  if [ "$booted" != 1 ]; then case_line "$id" FAIL "server did not boot"; continue; fi
  k get --raw "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/$crd" >"$O/c2-ref-$r-side60.json" 2>&1
  rv0=$(jq -r .metadata.resourceVersion "$O/c2-ref-$r-rc16.json" 2>/dev/null); rv1=$(jq -r .metadata.resourceVersion "$O/c2-ref-$r-side60.json" 2>/dev/null)
  spec_eq=$( [ "$(jq -cS .spec "$O/c2-ref-$r-rc16.json" 2>/dev/null)" = "$(jq -cS .spec "$O/c2-ref-$r-side60.json" 2>/dev/null)" ] && echo yes || echo no)
  side_same=$(cmp -s "$O/c2-ref-$r-side5.json" "$O/c2-ref-$r-side60.json" && echo yes || echo no)
  k get --raw "/apis/f320.example.com/v1/namespaces/default/f320${r}rs" >/dev/null 2>&1 && served=yes || served=no
  ev=$(ref_event "$crd")
  warns=$(grep -E 'crd_not_served([^_]|$)' "$O/c2-side.log" 2>/dev/null | grep -cF "crd=$crd ")
  wl=$(grep -E 'crd_not_served([^_]|$)' "$O/c2-side.log" 2>/dev/null | grep -F "crd=$crd " | head -1 | cut -c1-220)
  w43="WARN lines=$warns (${wl:-none}); event: $ev; resourceVersion rc16 $rv0 -> side +60 s $rv1; spec deep-equal=$spec_eq; side GET +5 s == +60 s bytes: $side_same; CRs served=$served"
  if [ "$warns" = 1 ] && [[ "$ev" == "n=1 count=1 type=Warning "* ]] && [[ "$ev" == *"does not compile"* ]] && [ -n "$rv0" ] && [ "$rv0" = "$rv1" ] \
    && [ "$spec_eq" = yes ] && [ "$side_same" = yes ] && [ "$served" = no ]; then case_line "$id" PASS "$w43"
  else case_line "$id" FAIL "$w43 (want one WARN, one Warning Event naming the compile error, nothing written, not served)"; fi
done
# r6: the rc16-stored default with an undeclared property is pruned when served (CR spec:{} -> p={"a":1})
if [ "$PRN" != 1 ]; then case_line r6_legacy_default_undeclared_property_pruned_info INFO "NOT_COVERED: rc16 did not store it ($(tr '\n' ' ' <"$O/c2-prn.txt" | cut -c1-160))"
elif [ "$booted" != 1 ]; then case_line r6_legacy_default_undeclared_property_pruned FAIL "server did not boot"
else
  PR=/apis/f320.example.com/v1/namespaces/default/f320prns
  for _ in $(seq 1 30); do k get --raw "$PR" >/dev/null 2>&1 && break; sleep 1; done
  printf '{"apiVersion":"f320.example.com/v1","kind":"F320Prn","metadata":{"name":"d","namespace":"default"},"spec":{}}' >"$W/prn-cr.json"
  prc=0; k create --raw "$PR" -f "$W/prn-cr.json" >"$O/c2-prn-post.json" 2>&1 || prc=$?
  pg=$(k get --raw "$PR/d" 2>/dev/null | jq -cS .spec.p 2>/dev/null); pl=$(k get --raw "$PR" 2>/dev/null | jq -cS '.items[] | select(.metadata.name == "d") | .spec.p' 2>/dev/null)
  pp=$(jq -cS .spec.p "$O/c2-prn-post.json" 2>/dev/null)
  wpr="POST rc=$prc spec.p in POST reply=$pp GET=$pg LIST=$pl (upstream PruneDefaults: {\"a\":1})"
  if [ $prc = 0 ] && [ "$pp" = '{"a":1}' ] && [ "$pg" = '{"a":1}' ] && [ "$pl" = '{"a":1}' ]; then case_line r6_legacy_default_undeclared_property_pruned PASS "$wpr"
  else case_line r6_legacy_default_undeclared_property_pruned FAIL "$wpr"; fi
fi
  # Every check runs on its own (REST paths are hit directly, so a discovery miss does not hide the rest).
  for s in "${SHAPES[@]}"; do
    id=upgrade_${s}_compat; pl="f320${s}s"; crd=$pl.f320.example.com
    if [ -z "${CREATED[$s]:-}" ]; then case_line "$id" FAIL "rc16 refused to create this shape (setup; see c2-crd-$s.txt)"; continue; fi
    if [ $booted = 0 ]; then case_line "$id" FAIL "server did not boot"; continue; fi
    R=/apis/f320.example.com/v1/namespaces/default/$pl
    k get crd "$crd" -o json >"$O/c2-crdobj-$s.json" 2>&1 && listed=ok || listed=no
    established "$crd" && est=ok || est=no
    grep -qw "$pl" "$O/c2-discovery.txt" && disc=ok || disc=no
    if k get --raw "$R/x" >"$O/c2-get-$s.json" 2>&1 && [ "$(jq -c .spec.p "$O/c2-get-$s.json" 2>/dev/null)" = 5 ]; then get=ok
    else get="no($(tr '\n' ' ' <"$O/c2-get-$s.json" | cut -c1-90))"; fi
    n=$(k get --raw "$R" 2>"$O/c2-list-$s.err" | jq '.items | length' 2>/dev/null)
    if [ "$n" = 1 ]; then list=ok; else list="no(items=${n:-?} $(tr '\n' ' ' <"$O/c2-list-$s.err" | cut -c1-80))"; fi
    wf=$O/c2-watch-$s.txt; : >"$wf"
    sudo timeout 40 "$K" --kubeconfig "$DIR/admin.kubeconfig" get --raw "$R?watch=1&fieldSelector=metadata.name%3Dx" >"$wf" 2>&1 &
    wp=$!; sleep 3
    if [ "$get" = ok ] && jq '.spec.p = 7' "$O/c2-get-$s.json" >"$O/c2-put-$s.json" \
      && k replace --raw "$R/x" -f "$O/c2-put-$s.json" >"$O/c2-update-$s.txt" 2>&1 \
      && [ "$(k get --raw "$R/x" 2>/dev/null | jq -c .spec.p)" = 7 ]; then upd=ok
    else upd="no($(tr '\n' ' ' <"$O/c2-update-$s.txt" 2>/dev/null | cut -c1-90))"; fi
    for _ in $(seq 1 15); do grep -q '"MODIFIED"' "$wf" && break; sleep 1; done
    grep -q '"MODIFIED"' "$wf" && watch=ok || watch="no($(head -c 80 "$wf" | tr '\n' ' '))"
    sudo kill "$wp" 2>/dev/null; kill "$wp" 2>/dev/null; wait "$wp" 2>/dev/null
    d="listed=$listed established=$est discovery=$disc get=$get list=$list update=$upd watch=$watch"
    if [ "$listed$est$disc$get$list$upd$watch" = okokokokokokok ]; then case_line "$id" PASS "rc16 CRD+CR kept on $SIDE: $d"
    else case_line "$id" FAIL "$d"; fi
    # A new CR of the kept CRD (reported only).
    printf '{"apiVersion":"f320.example.com/v1","kind":"%s","metadata":{"name":"y","namespace":"default"},"spec":{"p":"abc"}}' "$(kind_of "$s")" >"$O/c2-newcr-$s.json"
    if k create --raw "$R" -f "$O/c2-newcr-$s.json" >"$O/c2-newcr-$s.txt" 2>&1; then case_line "upgrade_${s}_newcr_info" PASS "new CR (p=\"abc\") created via $R"
    else case_line "upgrade_${s}_newcr_info" FAIL "new CR refused: $(tr '\n' ' ' <"$O/c2-newcr-$s.txt" | cut -c1-160)"; fi
  done
  # A fresh CRD of each refused shape on the side bytes (plainios is accepted by both: skipped).
  for s in "${SHAPES[@]}"; do
    [ "$s" = plainios ] && continue
    id=newcrd_${s}_refused
    if [ $booted = 0 ]; then case_line "$id" FAIL "server did not boot"; continue; fi
    out=$(crd_json "f320new${s}s" "F320New${s^}" "${SHAPE[$s]}" | k create -f - 2>&1); rc=$?
    if [ $rc -ne 0 ] && echo "$out" | grep -qiE 'invalid|unprocessable|422'; then
      case_line "$id" PASS "new CRD refused: $(echo "$out" | tr '\n' ' ' | cut -c1-200)"
    else
      case_line "$id" FAIL "new CRD not refused (rc=$rc): $(echo "$out" | tr '\n' ' ' | cut -c1-160)"
    fi
  done
  # r2: a schema-edit PUT of a valid CRD INTO each refused shape is refused too (422)
  for s in "${SHAPES[@]}"; do
    [ "$s" = plainios ] && continue
    id=crdput_${s}_refused
    if [ $booted = 0 ]; then case_line "$id" FAIL "server did not boot"; continue; fi
    pl="f320ed${s}s"
    if ! crd_json "$pl" "F320Ed${s^}" "${SHAPE[plainios]}" | k create -f - >"$O/c2-put-$s-create.txt" 2>&1 || ! wait_established "$pl.f320.example.com"; then
      case_line "$id" FAIL "setup: the valid plain int-or-string CRD was not created: $(tr '\n' ' ' <"$O/c2-put-$s-create.txt" | cut -c1-160)"; continue; fi
    k get crd "$pl.f320.example.com" -o json | jq --argjson p "${SHAPE[$s]}" '.spec.versions[0].schema.openAPIV3Schema.properties.spec.properties.p = $p' >"$O/c2-put-$s.json"
    out=$(k replace -f "$O/c2-put-$s.json" 2>&1); rc=$?
    stored=$(k get crd "$pl.f320.example.com" -o json 2>/dev/null | jq -c '.spec.versions[0].schema.openAPIV3Schema.properties.spec.properties.p')
    if [ $rc -ne 0 ] && echo "$out" | grep -qiE 'invalid|unprocessable|422' && [ "$stored" = "$(jq -c . <<<"${SHAPE[plainios]}")" ]; then
      case_line "$id" PASS "schema-edit PUT refused, stored schema unchanged: $(echo "$out" | tr '\n' ' ' | cut -c1-180)"
    else case_line "$id" FAIL "schema-edit PUT not refused (rc=$rc, stored p=$stored): $(echo "$out" | tr '\n' ' ' | cut -c1-160)"; fi
  done
  # r2: x-kubernetes-validations (CEL) inside allOf is refused at create (upstream: not allowed under a logical junctor)
  CELALLOF='{"type":"integer","allOf":[{"x-kubernetes-validations":[{"rule":"self > 0","message":"positive"}]}]}'
  if [ $booted = 1 ]; then
    out=$(crd_json f320celallofs F320Celallof "$CELALLOF" | k create -f - 2>&1); rc=$?
    if [ $rc -ne 0 ] && echo "$out" | grep -qiE 'invalid|unprocessable|422'; then case_line newcrd_celallof_refused PASS "CEL inside allOf refused: $(echo "$out" | tr '\n' ' ' | cut -c1-200)"
    else case_line newcrd_celallof_refused FAIL "CEL inside allOf not refused (rc=$rc): $(echo "$out" | tr '\n' ' ' | cut -c1-160)"; fi
  else case_line newcrd_celallof_refused FAIL "server did not boot"; fi
  # r3 (a): GET the kept legacy CRD, relabel only, PUT -> 200; a real default change -> 422
  if [ "${LEG:-0}" = 1 ] && [ $booted = 1 ]; then
    k get crd f320legs.f320.example.com -o json >"$O/c2-leg-get.json" 2>&1
    jq '.metadata.labels = ((.metadata.labels // {}) + {"f320-relabel": "1"})' "$O/c2-leg-get.json" >"$O/c2-leg-relabel.json"
    r1=0; o1=$(k replace -f "$O/c2-leg-relabel.json" 2>&1) || r1=$?
    k get crd f320legs.f320.example.com -o json >"$O/c2-leg-get2.json" 2>&1
    jq '.spec.versions[0].schema.openAPIV3Schema.properties.spec.properties.q.default = [1, 3]' "$O/c2-leg-get2.json" >"$O/c2-leg-default.json"
    r2=0; o2=$(k replace -f "$O/c2-leg-default.json" 2>&1) || r2=$?
    qd=$(k get crd f320legs.f320.example.com -o json 2>/dev/null | jq -c '.spec.versions[0].schema.openAPIV3Schema.properties.spec.properties.q.default')
    lab=$(jq -r '.metadata.labels["f320-relabel"] // "-"' "$O/c2-leg-get2.json" 2>/dev/null)
    why="relabel-only PUT rc=$r1 (label stored: $lab; $(tr '\n' ' ' <<<"$o1" | cut -c1-100)); default [1, 2] -> [1, 3] PUT rc=$r2 ($(tr '\n' ' ' <<<"$o2" | cut -c1-120)); stored q.default=$qd"
    if [ $r1 = 0 ] && [ "$lab" = 1 ] && [ $r2 != 0 ] && grep -qiE 'invalid|unprocessable|422' <<<"$o2" && [ "$qd" = "[1,2]" ]; then case_line legacy_relabel_put_ok_default_change_refused PASS "$why"
    else case_line legacy_relabel_put_ok_default_change_refused FAIL "$why (want relabel 200, default change 422 with [1,2] kept)"; fi
  else case_line legacy_relabel_put_ok_default_change_refused FAIL "setup: rc16 legacy CRD missing (LEG=${LEG:-0}) or server did not boot"; fi
  # r4 (audit R3-2, nonblocking, INFO): the relabel-only PUT keeps metadata.generation
  if [ "${LEG:-0}" = 1 ] && [ $booted = 1 ]; then
    g1=$(jq -r '.metadata.generation // "-"' "$O/c2-leg-get.json" 2>/dev/null); g2=$(jq -r '.metadata.generation // "-"' "$O/c2-leg-get2.json" 2>/dev/null)
    if [ "$g1" != - ] && [ "$g1" = "$g2" ]; then case_line legacy_relabel_keeps_generation_info PASS "generation $g1 -> $g2 across the relabel-only PUT"
    else case_line legacy_relabel_keeps_generation_info FAIL "generation $g1 -> $g2 across the relabel-only PUT (upstream keeps it)"; fi
  fi
  # r4 pair: a format-only edit (every schema object's keys reversed, same meaning) keeps generation and the spec
  if [ "${LEG:-0}" = 1 ] && [ $booted = 1 ]; then
    k get crd f320legs.f320.example.com -o json >"$O/c2-leg-get3.json" 2>&1
    python3 -I -c 'import json, sys
def rev(x):
    if isinstance(x, dict): return {k: rev(x[k]) for k in reversed(list(x))}
    if isinstance(x, list): return [rev(v) for v in x]
    return x
d = json.load(open(sys.argv[1]))
for v in d["spec"]["versions"]:
    if "schema" in v: v["schema"] = rev(v["schema"])
json.dump(d, open(sys.argv[2], "w"), indent=3)' "$O/c2-leg-get3.json" "$O/c2-leg-format.json" 2>>"$O/c2-leg-format.err"
    r3=0; o3=$(k replace -f "$O/c2-leg-format.json" 2>&1) || r3=$?
    k get crd f320legs.f320.example.com -o json >"$O/c2-leg-get4.json" 2>&1
    g3=$(jq -r '.metadata.generation // "-"' "$O/c2-leg-get3.json" 2>/dev/null); g4=$(jq -r '.metadata.generation // "-"' "$O/c2-leg-get4.json" 2>/dev/null)
    se=$([ "$(jq -S -c .spec "$O/c2-leg-get3.json" 2>/dev/null)" = "$(jq -S -c .spec "$O/c2-leg-get4.json" 2>/dev/null)" ] && echo yes || echo no)
    why="format-only PUT (schema keys reversed) rc=$r3 ($(tr '\n' ' ' <<<"$o3" | cut -c1-120)); generation $g3 -> $g4; stored spec deep-equal: $se"
    if [ $r3 = 0 ] && [ "$g3" != - ] && [ "$g3" = "$g4" ] && [ "$se" = yes ]; then case_line legacy_format_only_edit_keeps_generation PASS "$why"
    else case_line legacy_format_only_edit_keeps_generation FAIL "$why (want 200, generation unchanged, spec unchanged)"; fi
  else case_line legacy_format_only_edit_keeps_generation FAIL "setup: rc16 legacy CRD missing (LEG=${LEG:-0}) or server did not boot"; fi
  # r4 pair: CEL three allOf levels deep is refused at create
  CELDEEP='{"type":"integer","allOf":[{"allOf":[{"allOf":[{"x-kubernetes-validations":[{"rule":"self > 0","message":"positive"}]}]}]}]}'
  if [ $booted = 1 ]; then
    out=$(crd_json f320celdeeps F320Celdeep "$CELDEEP" | k create -f - 2>&1); rc=$?
    if [ $rc -ne 0 ] && echo "$out" | grep -qiE 'invalid|unprocessable|422'; then case_line newcrd_celallof_deep_refused PASS "CEL three allOf levels deep refused: $(echo "$out" | tr '\n' ' ' | cut -c1-200)"
    else case_line newcrd_celallof_deep_refused FAIL "CEL three allOf levels deep not refused (rc=$rc): $(echo "$out" | tr '\n' ' ' | cut -c1-160)"; k delete crd f320celdeeps.f320.example.com >/dev/null 2>&1; fi
  else case_line newcrd_celallof_deep_refused FAIL "server did not boot"; fi
  # r4 (audit R3-1): legacy CRD default [9007199254740992] -> [9007199254740993]: the same f64, different int64. The
  # numbers are edited and read with python (exact ints), never jq.
  bigq() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["q"].get("default"), separators=(",", ":")))'; }
  if [ "${BIG:-0}" = 1 ] && [ $booted = 1 ]; then
    k get crd f320bigs.f320.example.com -o json >"$O/c2-big-get.json" 2>&1
    q0=$(bigq <"$O/c2-big-get.json" 2>&1)
    python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["q"]["default"]=[9007199254740993]; json.dump(d, open(sys.argv[2], "w"))' \
      "$O/c2-big-get.json" "$O/c2-big-put.json"
    grep -q '9007199254740993' "$O/c2-big-put.json" || log "r4 setup: the PUT body lost the ...993 literal"
    rb=0; ob=$(k replace -f "$O/c2-big-put.json" 2>&1) || rb=$?
    q1=$(k get crd f320bigs.f320.example.com -o json 2>/dev/null | bigq 2>&1)
    why="stored default before $q0; PUT [9007199254740993] rc=$rb ($(tr '\n' ' ' <<<"$ob" | cut -c1-140)); stored after $q1"
    if [ $rb != 0 ] && grep -qiE 'invalid|unprocessable|422' <<<"$ob" && [ "$q1" = "[9007199254740992]" ]; then case_line legacy_bigint_default_change_refused PASS "$why"
    else case_line legacy_bigint_default_change_refused FAIL "$why (want 422 with [9007199254740992] kept)"; fi
  else case_line legacy_bigint_default_change_refused FAIL "setup: rc16 2^53 legacy CRD missing (BIG=${BIG:-0}) or server did not boot"; fi
  # r3 (b): a nested allOf branch with properties.metadata, on create and on a changed-version PUT: 422, nothing persisted
  NESTMETA='{"type":"object","properties":{"spec":{"type":"object"}},"allOf":[{"allOf":[{"properties":{"metadata":{"properties":{"name":{"type":"string","maxLength":10}}}}}]}]}'
  if [ $booted = 1 ]; then
    jq -n --argjson sch "$NESTMETA" '{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"f320nms.f320.example.com"},"spec":{"group":"f320.example.com","scope":"Namespaced","names":{"plural":"f320nms","singular":"f320nm","kind":"F320Nm","listKind":"F320NmList"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":$sch}}]}}' >"$O/c2-nm.json"
    c1=0; oc=$(k create -f "$O/c2-nm.json" 2>&1) || c1=$?
    k get crd f320nms.f320.example.com >/dev/null 2>&1 && pc=persisted || pc=absent
    crd_json f320nvs F320Nv "${SHAPE[plainios]}" | k create -f - >"$O/c2-nv-create.txt" 2>&1 || true
    wait_established f320nvs.f320.example.com || true
    k get crd f320nvs.f320.example.com -o json 2>/dev/null | jq --argjson sch "$NESTMETA" '.spec.versions += [{"name":"v2","served":true,"storage":false,"schema":{"openAPIV3Schema":$sch}}]' >"$O/c2-nv-put.json"
    c2=0; op=$(k replace -f "$O/c2-nv-put.json" 2>&1) || c2=$?
    nv=$(k get crd f320nvs.f320.example.com -o json 2>/dev/null | jq -c '[.spec.versions[].name]')
    why="create rc=$c1 ($pc; $(tr '\n' ' ' <<<"$oc" | cut -c1-110)); PUT adding v2 rc=$c2 (versions now $nv; $(tr '\n' ' ' <<<"$op" | cut -c1-110))"
    if [ $c1 != 0 ] && grep -qiE 'invalid|unprocessable|422' <<<"$oc" && [ $pc = absent ] && [ $c2 != 0 ] && grep -qiE 'invalid|unprocessable|422' <<<"$op" && [ "$nv" = '["v1"]' ]; then
      case_line nested_allof_metadata_refused PASS "$why"
    else case_line nested_allof_metadata_refused FAIL "$why (want 422 on both, nothing persisted)"; fi
  else case_line nested_allof_metadata_refused FAIL "server did not boot"; fi
  [ $booted = 1 ] && stop_srv
else
  case_line upgrade_boot_compat FAIL "rc16 server did not boot on a fresh data dir (setup)"
fi

# ---------------------------------------------------------------- r5 (audit2 F-320-A2-R4-1): same-generation u64 default + enum edit
# A NEW CRD (fresh data dir): spec.n integer default 9223372036854775808 (2^63) and spec.e integer enum [9223372036854775808].
# A raw PUT (kubectl replace --raw sends the literal tokens as written) changes both to ...809, which upstream decodes to the
# same float64 (generation unchanged). The live server (refresh path) and the same data dir after a clean restart (cold
# load) must then default (CR spec:{}) and validate (CR spec.e = ...808 / ...809, raw POST) alike. Values from raw bytes.
U64=f320u64s.f320.example.com; U64_CR=/apis/f320.example.com/v1/namespaces/default/f320u64s
U64_CRD=/apis/apiextensions.k8s.io/v1/customresourcedefinitions
U64_JSON='{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"f320u64s.f320.example.com"},
 "spec":{"group":"f320.example.com","scope":"Namespaced","names":{"plural":"f320u64s","singular":"f320u64","kind":"F320U64","listKind":"F320U64List"},
  "versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{
   "spec":{"type":"object","properties":{"n":{"type":"integer","default":9223372036854775808},"e":{"type":"integer","enum":[9223372036854775808]}}}}}}}]}}'
rawv() { # <path a.b.0.c> < json -> num:<literal> | "<string>" | absent | unparsable
  python3 -I -c 'import json, sys
try: d = json.loads(sys.stdin.read(), parse_int=lambda x: "num:" + x, parse_float=lambda x: "num:" + x)
except ValueError: print("unparsable"); sys.exit()
for p in sys.argv[1].split("."):
    if isinstance(d, list) and p.isdigit() and int(p) < len(d): d = d[int(p)]
    elif isinstance(d, dict) and p in d: d = d[p]
    else: print("absent"); sys.exit()
print(d if isinstance(d, str) and d.startswith("num:") else json.dumps(d, separators=(",", ":")))' "$1"; }
U64_P=spec.versions.0.schema.openAPIV3Schema.properties.spec.properties
oc() { [ "$1" = 0 ] && echo accepted || echo refused; }   # outcome class of an exit code
u64_cr() { # <kctl-fn> <name> [<spec.e literal>] -> "accepted|refused" (+ " n=<raw spec.n>" for a spec:{} CR)
  local rc=0 spec='{}'; [ -z "${3:-}" ] || spec="{\"e\":$3}"
  printf '{"apiVersion":"f320.example.com/v1","kind":"F320U64","metadata":{"name":"%s","namespace":"default"},"spec":%s}' "$2" "$spec" >"$W/u64-cr.json"
  "$1" create --raw "$U64_CR" -f "$W/u64-cr.json" >>"$O/u64-$1.txt" 2>&1 || rc=$?
  if [ -n "${3:-}" ]; then oc $rc; else echo "$(oc $rc) n=$("$1" get --raw "$U64_CR/$2" 2>/dev/null | rawv spec.n)"; fi; }
u64_probe() { # <kctl-fn> <suffix> -> "c=[..] e808=[..] e809=[..]"
  echo "c=[$(u64_cr "$1" "c$2")] e808=[$(u64_cr "$1" "e808$2" 9223372036854775808)] e809=[$(u64_cr "$1" "e809$2" 9223372036854775809)]"; }
u64_live() { # <kctl-fn> -> UCR (create outcome), UA0 (CR before the PUT), UPUT, UG (generation before->after), UD (stored after PUT), UL (live probes)
  local rc=0 pr=0 g0 g1 n; UA0=; UPUT=-; UG=-; UD=-; UL=-
  echo "$U64_JSON" >"$W/u64-crd.json"
  "$1" create --raw "$U64_CRD" -f "$W/u64-crd.json" >"$O/u64-$1.txt" 2>&1 || rc=$?
  if [ $rc != 0 ]; then UCR="refused($(tr '\n' ' ' <"$O/u64-$1.txt" | cut -c1-160))"; return 0; fi
  UCR=accepted
  for _ in $(seq 1 30); do "$1" get --raw "$U64_CR" >/dev/null 2>&1 && break; sleep 1; done
  UA0=$(u64_cr "$1" a0)
  "$1" get --raw "$U64_CRD/$U64" >"$W/u64-put.json" 2>>"$O/u64-$1.txt"; g0=$(rawv metadata.generation <"$W/u64-put.json")
  sed -i 's/9223372036854775808/9223372036854775809/g' "$W/u64-put.json"; n=$(grep -o 9223372036854775809 "$W/u64-put.json" | wc -l)
  [ "$n" -ge 2 ] || log "r5 setup ($1): the PUT body carries $n ...809 literals (want default + enum)"
  "$1" replace --raw "$U64_CRD/$U64" -f "$W/u64-put.json" >>"$O/u64-$1.txt" 2>&1 || pr=$?
  sleep 3; "$1" get --raw "$U64_CRD/$U64" >"$O/u64-$1-after-put.json" 2>/dev/null
  g1=$(rawv metadata.generation <"$O/u64-$1-after-put.json")
  UPUT=$(oc $pr); UG="$g0->$g1"
  UD="default $(rawv "$U64_P.n.default" <"$O/u64-$1-after-put.json") enum $(rawv "$U64_P.e.enum" <"$O/u64-$1-after-put.json")"
  UL=$(u64_probe "$1" l); }
u64_cold() { UC=$(u64_probe "$1" r); UC1=$("$1" get --raw "$U64_CR/cl" 2>/dev/null | rawv spec.n); }   # cl = the live c, re-read
log "[r5] u64 default + enum 2^63 -> raw PUT ...809, live (refresh) vs restart (cold load) ($SIDE bytes)"
SCR=; SA0=; SPUT=; SG=; SD=; SL=; SC=; SC1=
if start_srv "$BIN" "$W/c5" c5-side; then
  u64_live k; SCR=$UCR; SA0=$UA0; SPUT=$UPUT; SG=$UG; SD=$UD; SL=$UL
  stop_srv || true
  if [ "$SCR" = accepted ]; then
    if start_srv "$BIN" "$W/c5" c5-side-restart; then u64_cold k; SC=$UC; SC1=$UC1; stop_srv || true; else SC="restart did not boot"; fi
  fi
else SCR="side server did not boot"; fi
SW="create=$SCR a0(before PUT)=[$SA0] put=$SPUT generation $SG; stored after PUT: $SD; live: $SL; after a clean restart: $SC (live c re-read: $SC1)"
log "r5 side: $SW"
if [ "$SCR" != accepted ] || [ "$SPUT" != accepted ]; then case_line u64_same_generation_edit_refresh_equals_cold_load FAIL "setup: $SW"
elif [ "${SG%->*}" != "${SG#*->}" ]; then case_line u64_same_generation_edit_refresh_equals_cold_load_info INFO "[F-320-A2-R4-1] NOT_COVERED: the PUT bumped generation ($SG), not a same-generation edit: $SW"
elif [ "$SL" = "$SC" ]; then case_line u64_same_generation_edit_refresh_equals_cold_load PASS "live (refresh) and cold-load probes identical: $SW"
else case_line u64_same_generation_edit_refresh_equals_cold_load FAIL "live (refresh) $SL vs cold load $SC differ: $SW"; fi

# ---------------------------------------------------------------- r6 (coordinator 2026-12-14): exact float64 bits of a number default
# spec.x type:number default 9223372036854806528 (2^63+30720, exactly representable). The value the side compiles and serves
# (OpenAPI v3 default, CR spec:{} POST reply, GET, LIST, after a clean restart GET + a new POST) must carry the same float64
# bits as K3s v1.37.3. Spellings are F-347 (reported only).
NUM_JSON='{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"f320nums.f320.example.com"},
 "spec":{"group":"f320.example.com","scope":"Namespaced","names":{"plural":"f320nums","singular":"f320num","kind":"F320Num","listKind":"F320NumList"},
  "versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{
   "spec":{"type":"object","properties":{"x":{"type":"number","default":9223372036854806528}}}}}}}]}}'
NUM_CR=/apis/f320.example.com/v1/namespaces/default/f320nums
oapi_default() { # < openapi v3 doc -> literal default of property x (num:<lit>) or absent
  python3 -I -c 'import json, sys
try: d = json.loads(sys.stdin.read(), parse_int=lambda x: "num:" + x, parse_float=lambda x: "num:" + x)
except ValueError: print("unparsable"); sys.exit()
def walk(o):
    if isinstance(o, dict):
        x = (o.get("properties") or {}).get("x") if isinstance(o.get("properties"), dict) else None
        if isinstance(x, dict) and "default" in x: return x["default"]
        for v in o.values():
            r = walk(v)
            if r is not None: return r
    elif isinstance(o, list):
        for v in o:
            r = walk(v)
            if r is not None: return r
    return None
r = walk(d); print(r if r is not None else "absent")'; }
num_post() { # <kctl-fn> <name> -> raw spec.x of the POST reply
  printf '{"apiVersion":"f320.example.com/v1","kind":"F320Num","metadata":{"name":"%s","namespace":"default"},"spec":{}}' "$2" >"$W/num-cr.json"
  "$1" create --raw "$NUM_CR" -f "$W/num-cr.json" 2>>"$O/num-$1.txt" | rawv spec.x; }
num_live() { # <kctl-fn> -> NLV "openapi=.. post=.. get=.. list=.."
  local rc=0; echo "$NUM_JSON" >"$W/num-crd.json"
  "$1" create --raw "$U64_CRD" -f "$W/num-crd.json" >"$O/num-$1.txt" 2>&1 || rc=$?
  if [ $rc != 0 ]; then NLV="create=refused($(tr '\n' ' ' <"$O/num-$1.txt" | cut -c1-120))"; return 0; fi
  for _ in $(seq 1 30); do "$1" get --raw "$NUM_CR" >/dev/null 2>&1 && break; sleep 1; done
  local oa=absent; for _ in $(seq 1 20); do oa=$("$1" get --raw /openapi/v3/apis/f320.example.com/v1 2>/dev/null | oapi_default); [ "$oa" != absent ] && [ "$oa" != unparsable ] && break; sleep 1; done
  local po; po=$(num_post "$1" n1)
  NLV="openapi=$oa post=$po get=$("$1" get --raw "$NUM_CR/n1" 2>/dev/null | rawv spec.x) list=$("$1" get --raw "$NUM_CR" 2>/dev/null | rawv items.0.spec.x)"; }
num_cold() { NCV="get_after_restart=$("$1" get --raw "$NUM_CR/n1" 2>/dev/null | rawv spec.x) post_after_restart=$(num_post "$1" n2)"; }
num_bits() { python3 -I -c 'import re, struct, sys
print(re.sub(r"num:(-?[0-9][0-9eE.+-]*)", lambda m: struct.pack(">d", float(m.group(1))).hex(), sys.argv[1]))' "$1"; }
log "[r6] number default 2^63+30720: exact float64 bits ($SIDE bytes)"
NSV=; NSC=
if start_srv "$BIN" "$W/c6" c6-side; then
  num_live k; NSV=$NLV; stop_srv || true
  if [ "${NSV#create=refused}" = "$NSV" ]; then
    if start_srv "$BIN" "$W/c6" c6-side-restart; then num_cold k; NSC=$NCV; stop_srv || true; else NSC="restart did not boot"; fi
  fi
else NSV="side server did not boot"; fi
log "r6 side: $NSV $NSC"

# ---------------------------------------------------------------- case 3: K3s sqlite import
if [ -z "$K3S" ]; then
  case_line u64_default_enum_values_match_upstream FAIL "no K3s binary: nothing to compare (side: $SW)"
  case_line r6_number_default_exact_bits_match_upstream FAIL "no K3s binary: nothing to compare (side: $NSV $NSC)"
  echo "NOTE case 3 (K3s import) skipped: no k3s binary" | tee -a "$O/cases.txt"
  exit 0
fi
log "[case 3] K3s v1.37.3 sqlite -> migrate import-snapshot ($SIDE bytes)"
KD=$W/k3s; KKC=$W/k3s.kubeconfig
k3s_start() { # -> up=1 when /readyz is ok within 180 s
  sudo bash -c 'echo $$ >"$1"; shift; exec "$@"' _ "$W/k3s.pid" "$K3S" server --disable-agent \
    --disable traefik,servicelb,metrics-server,coredns,local-storage --data-dir "$KD" --https-listen-port 6444 \
    --write-kubeconfig "$KKC" --write-kubeconfig-mode 600 >>"$O/k3s.log" 2>&1 &
  up=0; for _ in $(seq 1 180); do sudo test -s "$KKC" && [ "$(kk get --raw=/readyz 2>/dev/null)" = ok ] && { up=1; break; }; sleep 1; done; }
k3s_stop() { sudo kill -TERM "$(cat "$W/k3s.pid")" 2>/dev/null; for _ in $(seq 1 60); do sudo kill -0 "$(cat "$W/k3s.pid")" 2>/dev/null || break; sleep 1; done; }
kk() { sudo "$K" --kubeconfig "$KKC" --request-timeout=20s "$@"; }
k3s_start
if [ $up = 0 ]; then
  case_line u64_default_enum_values_match_upstream FAIL "K3s not ready: nothing to compare (side: $SW)"
  case_line r6_number_default_exact_bits_match_upstream FAIL "K3s not ready: nothing to compare (side: $NSV $NSC)"
  echo "NOTE case 3 (K3s import) skipped: K3s not ready in 180s (see k3s.log)" | tee -a "$O/cases.txt"
  sudo kill -TERM "$(cat "$W/k3s.pid")" 2>/dev/null; exit 0
fi
k3s_ok=1
kk apply -f "$VSYAML" >"$O/k3s-setup.txt" 2>&1 || k3s_ok=0
for _ in $(seq 1 30); do [ "$(kk get crd "$VSCRD" -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
for pair in "as-int:1073741824" 'as-string:"1Gi"'; do
  n=${pair%%:*}; v=${pair#*:}
  echo "$SNAP" | jq -c ".metadata.name=\"$n\"" | kk create -f - >>"$O/k3s-setup.txt" 2>&1 || k3s_ok=0
  kk patch volumesnapshot "$n" -n default --subresource=status --type=merge -p "{\"status\":{\"restoreSize\":$v}}" >>"$O/k3s-setup.txt" 2>&1 || k3s_ok=0
done
# Upstream (K3s) on the rc17-refused shapes: reported only.
for s in "${SHAPES[@]}"; do
  [ "$s" = plainios ] && continue
  if out=$(crd_json "f320${s}s" "$(kind_of "$s")" "${SHAPE[$s]}" | kk create -f - 2>&1); then
    case_line "k3s_upstream_${s}_info" FAIL "K3s v1.37.3 ACCEPTED this shape"
    kk delete crd "f320${s}s.f320.example.com" >/dev/null 2>&1
  else case_line "k3s_upstream_${s}_info" PASS "K3s v1.37.3 refuses it too: $(echo "$out" | tr '\n' ' ' | cut -c1-140)"; fi
done
if out=$(crd_json f320celallofs F320Celallof '{"type":"integer","allOf":[{"x-kubernetes-validations":[{"rule":"self > 0","message":"positive"}]}]}' | kk create -f - 2>&1); then
  case_line k3s_upstream_celallof_info FAIL "K3s v1.37.3 ACCEPTED CEL inside allOf"; kk delete crd f320celallofs.f320.example.com >/dev/null 2>&1
else case_line k3s_upstream_celallof_info PASS "K3s v1.37.3 refuses CEL inside allOf too: $(echo "$out" | tr '\n' ' ' | cut -c1-140)"; fi
if out=$(crd_json f320celdeeps F320Celdeep '{"type":"integer","allOf":[{"allOf":[{"allOf":[{"x-kubernetes-validations":[{"rule":"self > 0","message":"positive"}]}]}]}]}' | kk create -f - 2>&1); then
  case_line k3s_upstream_celallof_deep_info FAIL "K3s v1.37.3 ACCEPTED CEL three allOf levels deep"; kk delete crd f320celdeeps.f320.example.com >/dev/null 2>&1
else case_line k3s_upstream_celallof_deep_info PASS "K3s v1.37.3 refuses CEL three allOf levels deep too: $(echo "$out" | tr '\n' ' ' | cut -c1-140)"; fi
# K3s view of the format-only edit: a valid int-or-string CRD re-PUT with reversed schema keys keeps generation
if crd_json f320fmts F320Fmt "${SHAPE[plainios]}" | kk create -f - >/dev/null 2>&1; then
  for _ in $(seq 1 30); do [ "$(kk get crd f320fmts.f320.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
  kk get crd f320fmts.f320.example.com -o json >"$O/k3s-fmt-get.json" 2>&1
  python3 -I -c 'import json, sys
def rev(x):
    if isinstance(x, dict): return {k: rev(x[k]) for k in reversed(list(x))}
    if isinstance(x, list): return [rev(v) for v in x]
    return x
d = json.load(open(sys.argv[1]))
for v in d["spec"]["versions"]:
    if "schema" in v: v["schema"] = rev(v["schema"])
json.dump(d, open(sys.argv[2], "w"), indent=3)' "$O/k3s-fmt-get.json" "$O/k3s-fmt-put.json" 2>/dev/null
  kr=0; ko=$(kk replace -f "$O/k3s-fmt-put.json" 2>&1) || kr=$?
  kg0=$(jq -r '.metadata.generation' "$O/k3s-fmt-get.json" 2>/dev/null); kg1=$(kk get crd f320fmts.f320.example.com -o 'jsonpath={.metadata.generation}' 2>/dev/null)
  case_line k3s_upstream_format_only_keeps_generation_info "$([ $kr = 0 ] && [ "$kg0" = "$kg1" ] && echo PASS || echo FAIL)" "K3s v1.37.3: reversed-key PUT rc=$kr, generation $kg0 -> $kg1 ($(tr '\n' ' ' <<<"$ko" | cut -c1-100))"
  kk delete crd f320fmts.f320.example.com >/dev/null 2>&1
else case_line k3s_upstream_format_only_keeps_generation_info FAIL "K3s: valid int-or-string CRD not created"; fi
# r4 (K3s view of audit R3-1): upstream keeps 2^53 and 2^53+1 distinct in a (valid) CRD default: a PUT ...992 -> ...993
# is a real change (200) and reads back exactly ...993. The legacy (invalid) shape cannot be created upstream.
kbigq() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["q"].get("default"), separators=(",", ":")))'; }
sed 's/"x-kubernetes-int-or-string": true, "anyOf": \[{"type": "string"}, {"type": "integer"}\]/"x-kubernetes-int-or-string": true/' "$O/c2-big.json" >"$O/k3s-big.json"
if kk create -f "$O/k3s-big.json" >"$O/k3s-big.txt" 2>&1; then
  for _ in $(seq 1 30); do [ "$(kk get crd f320bigs.f320.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] && break; sleep 1; done
  kk get crd f320bigs.f320.example.com -o json >"$O/k3s-big-get.json" 2>&1
  kq0=$(kbigq <"$O/k3s-big-get.json" 2>&1)
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["q"]["default"]=[9007199254740993]; json.dump(d, open(sys.argv[2], "w"))' \
    "$O/k3s-big-get.json" "$O/k3s-big-put.json"
  kr=0; ko=$(kk replace -f "$O/k3s-big-put.json" 2>&1) || kr=$?
  kq1=$(kk get crd f320bigs.f320.example.com -o json 2>/dev/null | kbigq 2>&1)
  if [ $kr = 0 ] && [ "$kq0" = "[9007199254740992]" ] && [ "$kq1" = "[9007199254740993]" ]; then
    case_line k3s_upstream_bigint_default_distinct_info PASS "K3s v1.37.3: default $kq0 -> PUT [9007199254740993] rc=0 -> stored $kq1 (distinct int64 values)"
  else case_line k3s_upstream_bigint_default_distinct_info FAIL "K3s v1.37.3: default $kq0 -> PUT rc=$kr ($(tr '\n' ' ' <<<"$ko" | cut -c1-120)) -> stored $kq1"; fi
  kk delete crd f320bigs.f320.example.com >/dev/null 2>&1
else case_line k3s_upstream_bigint_default_distinct_info FAIL "K3s refused the valid 2^53 CRD: $(tr '\n' ' ' <"$O/k3s-big.txt" | cut -c1-140)"; fi
# r5: the same u64 flow on K3s (restarted over its own data dir), compared with the side's outcome. Number spellings are
# F-347 (reported only); CR spec.e = 2^63+1 against the enum is F-348 (reported only); every other value is compared
# as the float64 upstream decodes.
u64_live kk; KCR=$UCR; KA0=$UA0; KPUT=$UPUT; KG=$UG; KD5=$UD; KL=$UL; KC=; KC1=
if [ "$KCR" = accepted ]; then
  sleep 3; k3s_stop; k3s_start
  if [ $up = 1 ]; then u64_cold kk; KC=$UC; KC1=$UC1; else KC="restart did not boot"; fi
fi
KW="create=$KCR a0=[$KA0] put=$KPUT generation $KG; stored after PUT: $KD5; live: $KL; after restart: $KC (live c re-read: $KC1)"
u64_norm() { # <side|k3s> "<a0>" "<live>" "<cold>" "<c re-read>" "<generation>" "<create> <put>" -> compared tuple (floats, outcomes; no e809)
  python3 -I - "$@" <<'PY'
import re, sys
_, a0, live, cold, c1, gen, cp = sys.argv[1:]
def nums(s): return re.sub(r"num:(-?[0-9][0-9eE.+-]*)", lambda m: repr(float(m.group(1))), s)
def drop(s): return re.sub(r" ?e809=\[[^]]*\]", "", s)
g = gen.split("->"); same = "same" if len(g) == 2 and g[0] == g[1] else "bumped"
print(nums(f"{cp} gen={same} a0=[{a0}] live: {drop(live)} cold: {drop(cold)} c-reread={c1}"))
PY
}
NS=$(u64_norm side "$SA0" "$SL" "$SC" "$SC1" "$SG" "$SCR $SPUT"); NK=$(u64_norm k3s "$KA0" "$KL" "$KC" "$KC1" "$KG" "$KCR $KPUT")
if [ "$NS" = "$NK" ]; then case_line u64_default_enum_values_match_upstream PASS "as float64 (e809 excluded, F-348): side [$NS] = K3s v1.37.3 [$NK]"
else case_line u64_default_enum_values_match_upstream FAIL "as float64 (e809 excluded, F-348): side [$NS] vs K3s v1.37.3 [$NK]"; fi
e809s() { echo "live $(grep -o 'e809=\[[^]]*\]' <<<"$1") cold $(grep -o 'e809=\[[^]]*\]' <<<"$2")" | tr '\n' ' '; }
case_line u64_enum_2p63p1_f348_info INFO "F-348 (triaged separately): CR spec.e=9223372036854775809 vs enum: side $(e809s "$SL" "$SC") | K3s $(e809s "$KL" "$KC")"
case_line u64_default_byte_spelling_f347_info INFO "F-347 (P1, own branch): raw spellings side: a0=[$SA0] live=[$SL] cold=[$SC] stored=[$SD] | K3s: a0=[$KA0] live=[$KL] cold=[$KC] stored=[$KD5]"
log "r5 K3s: $KW"
kk delete crd "$U64" >/dev/null 2>&1 || true   # keep the strict import below about the r1-r4 objects only
if [ $up = 0 ]; then echo "NOTE case 3 (K3s import) skipped: K3s did not come back after the r5 restart" | tee -a "$O/cases.txt"; exit 0; fi
# r6: the same number-default flow on K3s (restarted), compared by float64 bits
num_live kk; NKV=$NLV; NKC=
if [ "${NKV#create=refused}" = "$NKV" ]; then sleep 3; k3s_stop; k3s_start; if [ $up = 1 ]; then num_cold kk; NKC=$NCV; else NKC="restart did not boot"; fi; fi
BS=$(num_bits "$NSV $NSC"); BK=$(num_bits "$NKV $NKC")
if [ "$BS" = "$BK" ] && [[ "$BS" == *openapi=43e000000000000f* ]]; then case_line r6_number_default_exact_bits_match_upstream PASS "float64 bits side = K3s v1.37.3: $BS (literals side: $NSV $NSC | K3s: $NKV $NKC)"
else case_line r6_number_default_exact_bits_match_upstream FAIL "float64 bits side [$BS] vs K3s v1.37.3 [$BK] (literals side: $NSV $NSC | K3s: $NKV $NKC)"; fi
case_line r6_number_default_spelling_f347_info INFO "F-347: literals side: $NSV $NSC | K3s: $NKV $NKC"
kk delete crd f320nums.f320.example.com >/dev/null 2>&1 || true
[ $up = 1 ] || { echo "NOTE case 3 (K3s import) skipped: K3s did not come back after the r6 restart" | tee -a "$O/cases.txt"; exit 0; }
sleep 3   # let kine flush
k3s_stop
DB=$KD/server/db/state.db
if [ $k3s_ok = 0 ] || ! sudo test -s "$DB"; then
  echo "NOTE case 3 (K3s import) skipped: K3s setup failed (see k3s-setup.txt)" | tee -a "$O/cases.txt"; exit 0
fi
sudo "$BIN" migrate import-snapshot "$DB" --precheck -o json >"$O/k3s-precheck.json" 2>"$O/k3s-precheck.err"
pre=$?
# r2: STRICT import (no --skip-rejects) must succeed with 0 rejects; on failure the import is redone with --skip-rejects
# (marked) only so the serve checks still run
sudo "$BIN" migrate import-snapshot "$DB" --data-dir "$W/c3" -o json >"$O/k3s-import.json" 2>"$O/k3s-import.err"
imp=$?
nrej=$(jq '[.rejects[]?] | length' "$O/k3s-import.json" 2>/dev/null || echo "?")
if [ $imp -eq 0 ] && [ "$nrej" = 0 ]; then case_line k3s_import_strict_zero_rejects PASS "strict import exit 0, 0 rejects"
else
  case_line k3s_import_strict_zero_rejects FAIL "strict import exit $imp, rejects=$nrej: $(jq -c '[.rejects[]? | {key, reason}]' "$O/k3s-import.json" 2>/dev/null | cut -c1-240) $(tail -2 "$O/k3s-import.err" | tr '\n' ' ' | cut -c1-160)"
  sudo rm -rf "${W:?}/c3"
  sudo "$BIN" migrate import-snapshot "$DB" --data-dir "$W/c3" --skip-rejects -o json >"$O/k3s-import.json" 2>"$O/k3s-import.err"
  imp=$?; echo "NOTE serve checks below run on a --skip-rejects import (the strict one failed)" | tee -a "$O/cases.txt"
fi
if [ $imp -ne 0 ]; then
  case_line k3s_roundtrip_export_zero_rejects FAIL "no import to export"
  case_line k3s_import_vs FAIL "import exit $imp: $(tail -3 "$O/k3s-import.err" | tr '\n' ' ' | cut -c1-240)"
  case_line k3s_import_serves FAIL "nothing imported"
  exit 0
fi
if start_srv "$BIN" "$W/c3" c3-side; then
  got=$(k get volumesnapshot -n default -o json 2>/dev/null | jq -c '[.items[] | {n: .metadata.name, r: .status.restoreSize}] | sort_by(.n)')
  want='[{"n":"as-int","r":1073741824},{"n":"as-string","r":"1Gi"}]'
  if established "$VSCRD" && [ "$got" = "$want" ]; then
    case_line k3s_import_vs PASS "import exit 0 (precheck exit $pre); CRD Established after start"
    case_line k3s_import_serves PASS "both snapshots served with restoreSize int and string: $got"
  else
    why=$(jq -r --arg k "/registry/apiextensions.k8s.io/customresourcedefinitions/$VSCRD" '[.rejects[]? | select(.key == $k) | .reason][0] // "not rejected"' "$O/k3s-import.json" 2>/dev/null | cut -c1-200)
    case_line k3s_import_vs FAIL "import exit 0 with --skip-rejects (precheck exit $pre); CRD Established=$(established "$VSCRD" && echo yes || echo no); import reject of the CRD: $why"
    case_line k3s_import_serves FAIL "served snapshots: ${got:-none} (want $want)"
  fi
  stop_srv || true
  # r2 round trip: save the stopped data dir, export it back to a K3s snapshot strictly (no --skip-rejects): exit 0,
  # 0 rejects, the VolumeSnapshot CRD and both snapshots in the export (verify-export reads it back)
  rt=$W/rt; sudo mkdir -p "$rt"
  if sudo "$BIN" ctl snapshot save "$rt/c3.rksnap" --data-dir "$W/c3" --unsafe-allow-volatile -o json >"$O/rt-save.json" 2>"$O/rt-save.err"; then
    fr=$(jq -r '.header.head_rev' "$O/rt-save.json" 2>/dev/null)
    sudo "$BIN" migrate export-snapshot "$rt/c3.rksnap" --fence-rev "$fr" --out "$rt/k3s.db" --target-provider identity -o json >"$O/rt-export.json" 2>"$O/rt-export.err"; ex=$?
    xr=$(jq '[.rejects[]?] | length' "$O/rt-export.json" 2>/dev/null || echo "?")
    sudo "$BIN" migrate verify-export "$rt/k3s.db" -o json >"$O/rt-verify.json" 2>"$O/rt-verify.err"; vx=$?
    if [ $ex -eq 0 ] && [ "$xr" = 0 ] && [ $vx -eq 0 ]; then case_line k3s_roundtrip_export_zero_rejects PASS "save head_rev=$fr; strict export exit 0, 0 rejects; verify-export exit 0 ($(jq -c 'del(.rejects)' "$O/rt-export.json" 2>/dev/null | cut -c1-160))"
    else case_line k3s_roundtrip_export_zero_rejects FAIL "save head_rev=$fr; export exit $ex rejects=$xr ($(jq -c '[.rejects[]? | {key, reason}]' "$O/rt-export.json" 2>/dev/null | cut -c1-160) $(tail -2 "$O/rt-export.err" | tr '\n' ' ' | cut -c1-120)); verify-export exit $vx"; fi
  else case_line k3s_roundtrip_export_zero_rejects FAIL "ctl snapshot save failed: $(tail -2 "$O/rt-save.err" | tr '\n' ' ' | cut -c1-200)"; fi
else
  case_line k3s_import_vs FAIL "import exit 0 but $SIDE bytes did not boot on the imported dir"
  case_line k3s_import_serves FAIL "server did not boot"
fi
exit 0
