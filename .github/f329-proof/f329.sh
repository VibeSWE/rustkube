#!/usr/bin/env bash
# F-329 release proof (coordinator 2026-12-14): kube-apiserver (so K3s) stores every CRD as apiextensions.k8s.io/v1beta1
# JSON; import must convert them to v1 strictly (NO --skip-rejects), serve them and their CRs unchanged, refuse a legacy
# preserveUnknownFields=true CRD as a mandatory reject by name, and export them back so a K3s cluster-reset restore
# serves the same CRDs and CRs.
#   f329.sh <bin-dir> <out-dir>      (as root, on ONE GitHub-hosted runner; never a homelab)
# Venue: single-node K3s (embedded etcd, agent on, traefik ON so its CRD chart installs the gateway API CRDs) with its
# stock CRDs (addons, helmcharts, helmchartconfigs, etcdsnapshotfiles, gateway API) plus widgets.f329.example.com and CRs
# of each (a HelmChartConfig, a GatewayClass + Gateway, 3 Widgets, ETCDSnapshotFiles from a seed snapshot).
# Source lists are recorded through the K3s API just before the pre-cutover snapshot.
# Cases:
#   f329_import_strict_zero_crd_rejects   migrate import-snapshot WITHOUT --skip-rejects exits 0 with 0 CRD rejects
#   f329_crd_cr_counts_equal              served by RustKube: the same CRD names, and per CRD the same CR count
#   f329_preserve_unknown_fields_mandatory_reject
#                                         legacies.f329.example.com with spec.preserveUnknownFields=true written straight
#                                         into K3s's etcd (etcdctl put of the stored v1beta1 JSON; K3s's v1 API refuses
#                                         it), snapshotted on its own: --precheck lists exactly that CRD as a MANDATORY
#                                         reject naming preserveUnknownFields, and --skip-rejects cannot override it
#   f329_served_kubectl_get               kubectl get on RustKube for addons, helmcharts, helmchartconfigs,
#                                         etcdsnapshotfiles, every gateway CRD and widgets: same sorted names as K3s,
#                                         every CR's spec equal (canonical JSON sha256)
#   f329_export_k3s_restore_roundtrip     ctl snapshot save -> migrate export-snapshot -> verify-export -> K3s
#                                         --cluster-reset-restore-path -> K3s serves the same CRDs, CR names and specs
#                                         (etcdsnapshotfiles may gain entries: K3s reconciles them with the files on disk)
#   f329_undecodable_crd_mandatory_reject (r3) brokens.f329.example.com stored as truncated (undecodable) JSON straight
#                                         into etcd, snapshotted on its own: --precheck lists that key as a MANDATORY
#                                         reject, and --skip-rejects cannot override it (nothing written)
#   f329_bigint_exact_import_export       (r3) bigints.f329big.example.com: integer property n with default
#                                         9007199254740993 (a raw JSON default; upstream keeps bounds as float64, so none
#                                         is used) and a CR with spec.n 9007199254740993: exactly those values served by
#                                         RustKube after the strict import and by K3s after the export restore (python
#                                         ints, never jq)
#   f329_empty_crd_value_mandatory_reject (r4) the same with an EMPTY CRD value (and a dependent CR under it)
#   f329_crd_value_missing_brace_mandatory_reject
#                                         (r4) the same with valid CRD JSON missing its opening '{' (and a dependent CR)
#   f329_export_invalid_crd_refused_no_output
#                                         (r4) on a copy of the strict import: widgets.f329.example.com updated with an
#                                         uppercase metadata.generateName (name kept; its CRs and an unrelated ConfigMap
#                                         stay): ctl snapshot save -> export-snapshot --skip-rejects exits 6 and leaves no
#                                         snapshot or manifest in its (empty) output dir
#   f329_r5_bundle_malformed_nonpruning_crd_exit6[_skip_rejects]
#                                         (r5, audit2 on r3 900e05317) `--format bundle` JSON: a v1 CRD with a numeric
#                                         metadata.name and preserveUnknownFields=true, its CR and an unrelated ConfigMap:
#                                         exit 6, no data dir, bundle unchanged -- with --skip-rejects too
#   f329_r5_bundle_beta_form_crd_item_refused[_skip_rejects]
#                                         (r5) the same with the CRD as a v1beta1 CustomResourceDefinitionList item
#                                         (preserveUnknownFields defaulted true): exit 6 exactly (r4 ruling: v1beta1 CRD
#                                         bundle items are a mandatory reject, not converted), nothing installed
#   f329_r5_bundle_duplicate_crd_refused[_skip_rejects]
#                                         (r5) the CRD twice (pruning, then non-pruning): exit 6 exactly (r4 ruling: a
#                                         mandatory SourceReject), nothing installed
#   f329_r6_bundle_untyped_list_nonpruning_crd_exit6[_skip_rejects]
#                                         (r6) an apiextensions.k8s.io/v1 CustomResourceDefinitionList whose item omits
#                                         apiVersion/kind, holding a preserveUnknownFields=true CRD + its CR + a ConfigMap:
#                                         exit 6, no data dir, bundle unchanged -- with --skip-rejects too
#   f329_r6_crd_key_invalid_utf8_exit6    (r6) a valid CRD stored in etcd under a key with an invalid UTF-8 byte (0xff),
#                                         snapshotted on its own: --precheck mandatory reject, plain import and --skip-rejects
#                                         import both exit 6, nothing written
#   f329_r6_leased_crd_key_exit6          (r6) the same with a valid CRD key attached to an etcd lease
#   f329_r9_decimal_bounds_default_exact  (r9, [F-329-A2-1]) decimals.f329dec.example.com: number x with minimum 3.7e-22,
#                                         maximum 0.30000000000000004, default 0.1 and a CR x=0.1: the same Decimal values
#                                         (raw server JSON) on K3s, on RustKube after the strict import and after the restore
#   f329_r9_native_v1_crd_exports_as_upstream_stores  (r9, [F-329-A2-2]) a v1 CRD created on RustKube after the import (+ a
#                                         CR) is exported: K3s serves it Established with exact values, and etcd holds it
#                                         with the apiVersion and key layout K3s uses for its own CRDs
#   f329_r11_crd_value_v1beta1_webhook_port_float_exit6  ([F-329-A2-R6-3]) a v1beta1 webhook-conversion CRD in etcd whose service
#                                         port is the raw token 9443.0: mandatory reject, --skip-rejects and plain refused (exit 6);
#                                         control f329_r11_crd_value_v1beta1_webhook_port_integer_control (port 9443) not rejected
#   f329_r11_bundle_crd_undotted_group_name_exit6[_skip_rejects]  ([F-329-A2-R6-1]) bundle CRD things.example (group example): exit 6
#   r15_k3s_established_crd_imports_and_serves  (r11, [F-329], carried from the integrity pair) a fresh K3s (etcd) with an
#                                         Established CRD crates.r15.example.com + Crate c1: import --skip-rejects exits 0,
#                                         no reject names crates, a reopened server serves c1 with the K3s uid
#   r15_03b_checkpointed_copy_control_imported  (r11, [F-329], carried) a real K3s kine/SQLite state.db (stock v1beta1 CRDs)
#                                         after PRAGMA wal_checkpoint(TRUNCATE) imports (rc 0); the rollback-tail exit-4 leg is INFO
#   f329_rejects_reported_info            INFO: every reject the strict import reported (NEG: the rc16 CRD rejects)
# r13b (coordinator 2026-12-15 READY: audit2 r13 0 blockers; NEG wave5 75adf0c20, NEG12 r12r 8d601fb99, POS r13e 3251a6b61):
#   bundle input with a repeated member anywhere (envelope, list item, definition, CR) = exit 3, error.kind corrupt naming the
#   key, every mode; snapshot (etcd / kine) values with a repeated member = per-CRD mandatory reject, exit 6; every
#   Planner::crd failure is mandatory: exit 6 in --precheck, --precheck --skip-rejects, import and import --skip-rejects, a
#   mandatory reject naming the CRD key, nothing written. Counted:
#   [F-329-A2-R5-1] f329_r13_{etcd,kine}_crd_key_{empty,extra_segment,other_name}_exit6: a valid v1 CRD keyns.f329.example.com
#        under a key whose suffix is empty / keyns.f329.example.com/extra / gizmos.f329.example.com (+ its CR); control
#        f329_r13_etcd_crd_key_matching_control ([parity]): under its matching key nothing rejects keyns
#        + bundle form f329_r13_bundle_crd_name_with_a_slash_exit6[_skip_rejects] (metadata.name gadgets.f329b.example.com/extra)
#   [F-329-A2-R8-1] f329_r13_snapshot_listkind_pending_rename_exit6 (etcd) + f329_r13_kine_listkind_pending_rename_exit6 (the
#        exact K3s-stored values), f329_r13_{etcd,kine}_crd_missing_uid_exit6, f329_r13_bundle_crd_missing_uid_exit6[_skip_rejects]
#   [F-329-A2-R8-2] f329_r13_{etcd,kine}_protobuf_crd_{fieldsv1,schema}_duplicate_exit6: a protobuf CRD whose managedFields
#        fieldsV1 repeats f:spec / whose schema example repeats a member (same-length byte patch of the K3s protobuf)
#   [F-329-A2-R8-3/4] bundle repeated item resourceVersion / two conflicting repeated copies, both orders: exit 3
#   [F-329-A2-R8-5] the literal marker-spelled key imports and is preserved when served
#   [F-329-A2-R8-6] bundle metadata.generation -0 imports (exit 0, zero rejects); -0.0 / -0e0 exit 6
#   [F-329-A2-R7-3] export fixture reachable on every side + repeated-member export (exit 6)
#   [F-329-A2-R6-4] f329_r13_kine_crd_value_duplicate_json_member_exit6 (the etcd row is f329_r11_crd_value_duplicate_json_member_exit6)
#   kine rows ([10]) copy the checkpointed real K3s kine state.db of [9](b) and INSERT the planted rows as kine writes a create.
# r12 (coordinator 2026-12-15 READY, audit2 r11 ids; NEG = wave5 75adf0c20, POS = r12 8d601fb99):
#   f329_r12_crd_empty_plural_name_exit6 / f329_r12_crd_254_byte_name_exit6  ([F-329-A2-R7-1]) a K3s snapshot holding a CRD whose
#        full name is invalid (".f329.example.com" with an empty plural; a 254-byte name): plain import and --skip-rejects both
#        exit 6, nothing written
#   f329_r12_bundle_list_item_duplicate_member_exit6[_skip_rejects]  ([F-329-A2-R7-2]) a CustomResourceDefinitionList item that
#        repeats a member (spec.scope): exit 6, nothing written
#   f329_r12_bundle_list_envelope_duplicate_member_exit3[_skip_rejects]  ([F-329-A2-R7-2]) the List envelope repeats a member
#        (metadata twice): exit 3, nothing written
#   f329_r12_export_crd_repeated_member_exit6  ([F-329-A2-R7-3]) on a copy of the strict import, a CRD created through the API
#        whose schema default object repeats a member (raw JSON the server carries verbatim): export --skip-rejects exits 6 and
#        writes nothing; INFO NOT_COVERED when the served CRD shows no repeated member (the API normalized it: unreachable)
# Exit 0 once cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -euo pipefail
B=$1; O=$2
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=.github/f329-proof/params.env
. "$HERE/params.env"
mkdir -p "$O"; : >"$O/cases.txt"
W=/var/lib/rk-f329w; rm -rf "${W:?}" /var/lib/rancher/k3s; mkdir -p "$W"; chmod 0700 "$W"
K3S=/usr/local/bin/k3s; K3S_DATA=/var/lib/rancher/k3s; K3S_KC=$W/k3s.yaml; RK_DATA=$W/rk; RK_KC=$RK_DATA/admin.kubeconfig
NODE=$(hostname); NS=f329
K3S_COMMON=(--data-dir "$K3S_DATA" --disable "servicelb,metrics-server" --node-name "$NODE")
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/f329.log"; }
# audit2 ledger tags (user rule 2026-12-14; coordinator F-329 r9 READY): untagged counted cases read [parity]; INFO untagged
declare -A TAG=([f329_bigint_exact_import_export]="[F-329-A2-1]" [f329_r9_decimal_bounds_default_exact]="[F-329-A2-1]"
  [f329_r9_native_v1_crd_exports_as_upstream_stores]="[F-329-A2-2]" [f329_export_invalid_crd_refused_no_output]="[F-329-A2-R2-1]"
  [f329_preserve_unknown_fields_mandatory_reject]="[F-329-A2-3]" [f329_r5_bundle_malformed_nonpruning_crd_exit6]="[F-329-A2-3]"
  [f329_r5_bundle_malformed_nonpruning_crd_exit6_skip_rejects]="[F-329-A2-3]" [f329_r6_bundle_untyped_list_nonpruning_crd_exit6]="[F-329-A2-3]"
  [f329_r6_bundle_untyped_list_nonpruning_crd_exit6_skip_rejects]="[F-329-A2-3]" [f329_r5_bundle_beta_form_crd_item_refused]="[F-329-A2-3]"
  [f329_r5_bundle_beta_form_crd_item_refused_skip_rejects]="[F-329-A2-3]"
  [f329_undecodable_crd_mandatory_reject]="[F-329-A2-R4-2]" [f329_empty_crd_value_mandatory_reject]="[F-329-A2-R4-2]"
  [f329_crd_value_missing_brace_mandatory_reject]="[F-329-A2-R4-2]" [f329_r6_crd_key_invalid_utf8_exit6]="[F-329-A2-R4-2]"
  [f329_r6_leased_crd_key_exit6]="[F-329-A2-R4-2]"
  [f329_r11_crd_value_duplicate_json_member_exit6]="[F-329-A2-R6-4]" [f329_r11_bundle_crd_duplicate_json_member_exit6]="[F-329-A2-R7-2]"
  [f329_r11_bundle_crd_duplicate_json_member_exit6_skip_rejects]="[F-329-A2-R7-2]"
  [f329_r11_crd_value_v1beta1_webhook_port_float_exit6]="[F-329-A2-R6-3]" [f329_r11_bundle_crd_undotted_group_name_exit6]="[F-329-A2-R6-1]"
  [f329_r11_bundle_crd_undotted_group_name_exit6_skip_rejects]="[F-329-A2-R6-1]"
  [r15_k3s_established_crd_imports_and_serves]="[F-329]" [r15_03b_checkpointed_copy_control_imported]="[F-329]"
  [f329_r12_crd_empty_plural_name_exit6]="[F-329-A2-R7-1]" [f329_r12_crd_254_byte_name_exit6]="[F-329-A2-R7-1]"
  [f329_r12_bundle_list_item_duplicate_member_exit6]="[F-329-A2-R7-2]" [f329_r12_bundle_list_item_duplicate_member_exit6_skip_rejects]="[F-329-A2-R7-2]"
  [f329_r12_bundle_list_envelope_duplicate_member_exit3]="[F-329-A2-R7-2]" [f329_r12_bundle_list_envelope_duplicate_member_exit3_skip_rejects]="[F-329-A2-R7-2]"
  [f329_r12_export_crd_repeated_member_exit6]="[F-329-A2-R7-3]"
  [f329_r13_bundle_crd_duplicate_json_member_exit3]="[F-329-A2-R7-2]" [f329_r13_bundle_crd_duplicate_json_member_exit3_skip_rejects]="[F-329-A2-R7-2]"
  [f329_r13_bundle_list_item_duplicate_member_exit3]="[F-329-A2-R7-2]" [f329_r13_bundle_list_item_duplicate_member_exit3_skip_rejects]="[F-329-A2-R7-2]"
  [f329_r13_bundle_list_item_repeated_resource_version_11-9_exit3]="[F-329-A2-R8-3]" [f329_r13_bundle_list_item_repeated_resource_version_11-9_exit3_skip_rejects]="[F-329-A2-R8-3]"
  [f329_r13_bundle_list_item_repeated_resource_version_9-11_exit3]="[F-329-A2-R8-3]" [f329_r13_bundle_list_item_repeated_resource_version_9-11_exit3_skip_rejects]="[F-329-A2-R8-3]"
  [f329_r13_bundle_two_conflicting_marked_crds_ab_exit3]="[F-329-A2-R8-4]" [f329_r13_bundle_two_conflicting_marked_crds_ab_exit3_skip_rejects]="[F-329-A2-R8-4]"
  [f329_r13_bundle_two_conflicting_marked_crds_ba_exit3]="[F-329-A2-R8-4]" [f329_r13_bundle_two_conflicting_marked_crds_ba_exit3_skip_rejects]="[F-329-A2-R8-4]"
  [f329_r13_snapshot_listkind_pending_rename_exit6]="[F-329-A2-R8-1]" [f329_r13_bundle_crd_missing_uid_exit6]="[F-329-A2-R8-1]" [f329_r13_bundle_crd_missing_uid_exit6_skip_rejects]="[F-329-A2-R8-1]"
  [f329_r13_bundle_crd_literal_marker_key_imports]="[F-329-A2-R8-5]" [f329_r13_bundle_crd_literal_marker_key_imports_skip_rejects]="[F-329-A2-R8-5]" [f329_r13_bundle_crd_literal_marker_key_preserved]="[F-329-A2-R8-5]"
  [f329_r13_export_crd_repeated_member_fixture_exit6]="[F-329-A2-R7-3]"
  [f329_r13_bundle_cr_duplicate_member_exit3]="[F-329-A2-R7-2]" [f329_r13_bundle_cr_duplicate_member_exit3_skip_rejects]="[F-329-A2-R7-2]"
  [f329_r13_bundle_generation_minus_zero_int_imports]="[F-329-A2-R8-6]" [f329_r13_bundle_generation_minus_zero_int_imports_skip_rejects]="[F-329-A2-R8-6]"
  [f329_r13_bundle_generation_m00_float_exit6]="[F-329-A2-R8-6]" [f329_r13_bundle_generation_m00_float_exit6_skip_rejects]="[F-329-A2-R8-6]"
  [f329_r13_bundle_generation_m0e0_float_exit6]="[F-329-A2-R8-6]" [f329_r13_bundle_generation_m0e0_float_exit6_skip_rejects]="[F-329-A2-R8-6]"
  [f329_r13_etcd_protobuf_crd_fieldsv1_duplicate_exit6]="[F-329-A2-R8-2]" [f329_r13_etcd_protobuf_crd_schema_duplicate_exit6]="[F-329-A2-R8-2]"
  [f329_r13_kine_protobuf_crd_fieldsv1_duplicate_exit6]="[F-329-A2-R8-2]" [f329_r13_kine_protobuf_crd_schema_duplicate_exit6]="[F-329-A2-R8-2]"
  [f329_r13_etcd_crd_key_empty_exit6]="[F-329-A2-R5-1]" [f329_r13_etcd_crd_key_extra_segment_exit6]="[F-329-A2-R5-1]" [f329_r13_etcd_crd_key_other_name_exit6]="[F-329-A2-R5-1]"
  [f329_r13_kine_crd_key_empty_exit6]="[F-329-A2-R5-1]" [f329_r13_kine_crd_key_extra_segment_exit6]="[F-329-A2-R5-1]" [f329_r13_kine_crd_key_other_name_exit6]="[F-329-A2-R5-1]"
  [f329_r13_etcd_crd_missing_uid_exit6]="[F-329-A2-R8-1]" [f329_r13_kine_crd_missing_uid_exit6]="[F-329-A2-R8-1]" [f329_r13_kine_listkind_pending_rename_exit6]="[F-329-A2-R8-1]"
  [f329_r13_kine_crd_value_duplicate_json_member_exit6]="[F-329-A2-R6-4]"
  [f329_r13_bundle_crd_name_with_a_slash_exit6]="[F-329-A2-R5-1]" [f329_r13_bundle_crd_name_with_a_slash_exit6_skip_rejects]="[F-329-A2-R5-1]")
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
K3S_PID=; RK_PID=
cleanup() { rc=$?
  [ -n "$RK_PID" ] && kill "$RK_PID" 2>/dev/null; [ -n "$K3S_PID" ] && kill "$K3S_PID" 2>/dev/null; wait 2>/dev/null; exit $rc; }
trap cleanup EXIT
kc() { "$K3S" kubectl --kubeconfig "$1" --request-timeout=30s "${@:2}"; }
wait_api() { # kubeconfig label pid
  for _ in $(seq 1 300); do
    kill -0 "$3" 2>/dev/null || { log "$2 exited"; return 1; }
    [ -s "$1" ] && kc "$1" get --raw=/readyz >/dev/null 2>&1 && kc "$1" get ns default >/dev/null 2>&1 && return 0
    sleep 1
  done; log "$2 never ready"; return 1; }
wait_node() { for _ in $(seq 1 300); do [ "$(kc "$1" get node "$NODE" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" = True ] && return 0; sleep 1; done; log "node $NODE never Ready"; return 1; }
stop_k3s() { [ -n "$K3S_PID" ] && { kill "$K3S_PID" 2>/dev/null; wait "$K3S_PID" 2>/dev/null || true; }; K3S_PID=
  pkill -x containerd-shim 2>/dev/null || true; sleep 3; ip link del cni0 2>/dev/null || true; ip link del flannel.1 2>/dev/null || true; }
crdnames() { python3 -I -c 'import json, sys
try: print("\n".join(sorted(i["metadata"]["name"] for i in json.load(open(sys.argv[1]))["items"])))
except (OSError, ValueError, KeyError, TypeError): pass' "$1"; }
state_dump() { # kubeconfig dir [crd-list-file]: crds.json + cr-<crd>.json for every CRD (the given list, else its own)
  local kcf=$1 d=$2 c; mkdir -p "$d"
  kc "$kcf" get crd -o json >"$d/crds.json" 2>"$d/crds.err" || true
  if [ -n "${3:-}" ]; then cp "$3" "$d/queried.txt"; else crdnames "$d/crds.json" >"$d/queried.txt"; fi
  while read -r c; do [ -n "$c" ] || continue
    kc "$kcf" get "$c" -A -o json >"$d/cr-$c.json" 2>"$d/cr-$c.err" || true
  done <"$d/queried.txt"; }
cmpstate() { # src-dir other-dir crd-regex extra-ok-regex -> JSON {crds_equal, missing_crds, extra_crds, per: {crd: {...}}}
  python3 -I - "$@" <<'PY'
import hashlib, json, re, sys
src, oth, sel, extra_ok = sys.argv[1], sys.argv[2], re.compile(sys.argv[3]), re.compile(sys.argv[4])
def crds(d):
    try: return {i["metadata"]["name"] for i in json.load(open(f"{d}/crds.json"))["items"]}
    except (OSError, ValueError, KeyError, TypeError): return set()
def items(d, c):
    try: its = json.load(open(f"{d}/cr-{c}.json"))["items"]
    except (OSError, ValueError, KeyError, TypeError):
        try: err = " ".join(open(f"{d}/cr-{c}.err").read().split())[:120]
        except OSError: err = "no list"
        return None, err
    out = {}
    for o in its:
        m = o.get("metadata", {})
        body = o["spec"] if "spec" in o else {k: v for k, v in o.items() if k not in ("metadata", "status", "apiVersion", "kind")}
        out[f"{m.get('namespace', '')}/{m.get('name')}"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:12]
    return out, ""
s, t = crds(src), crds(oth)
res = {"src_crds": len(s), "other_crds": len(t), "missing_crds": sorted(s - t), "extra_crds": sorted(t - s), "per": {}}
for c in sorted(s):
    if not sel.search(c): continue
    a, ea = items(src, c); b, eb = items(oth, c)
    if a is None: res["per"][c] = {"error": "source list: " + ea}; continue
    if b is None: res["per"][c] = {"src": len(a), "error": eb}; continue
    common = set(a) & set(b)
    res["per"][c] = {"src": len(a), "other": len(b), "missing": sorted(set(a) - set(b))[:5], "extra": sorted(set(b) - set(a))[:5],
                     "extra_ok": bool(extra_ok.search(c)), "spec_diff": sorted(k for k in common if a[k] != b[k])[:5],
                     "first": (sorted(common)[0] + "=" + a[sorted(common)[0]]) if common else ""}
print(json.dumps(res, sort_keys=True))
PY
}
# per-CRD verdict over a cmpstate JSON: mode counts (names may differ, counts equal) | names (names + specs equal)
verdict() { python3 -I - "$1" "$2" <<'PY'
import json, sys
r, mode = json.loads(sys.argv[1]), sys.argv[2]
bad, parts = [], []
if r["missing_crds"]: bad.append("missing CRDs " + ",".join(r["missing_crds"]))
if mode == "counts" and r["extra_crds"]: bad.append("extra CRDs " + ",".join(r["extra_crds"]))
for c, p in sorted(r["per"].items()):
    short = c.split(".")[0] + "." + c.split(".")[1] if c.count(".") >= 2 else c
    if "error" in p: bad.append(f"{short}: {p['error']}"); continue
    if mode == "counts":
        ok = p["src"] == p["other"]
    else:
        ok = not p["missing"] and not p["spec_diff"] and (not p["extra"] or p["extra_ok"])
    parts.append(f"{short} {p['src']}/{p['other']}" + ("" if ok else f" missing={p['missing']} extra={p['extra']} spec_diff={p['spec_diff']}"))
    if not ok: bad.append(short)
print(("OK" if not bad else "BAD " + "; ".join(bad)[:400]) + " | CRDs " + f"{r['src_crds']}/{r['other_crds']}: " + "; ".join(parts)[:900])
PY
}
lastjson() { python3 -I -c 'import json, sys
t = open(sys.argv[1]).read()
for i in [i for i, ch in enumerate(t) if ch == "{"]:
    try: d, _ = json.JSONDecoder().raw_decode(t[i:]); print(json.dumps(d)); sys.exit()
    except ValueError: continue
print("{}")' "$1"; }
rej() { # import JSON -> "<n rejects> <n CRD rejects> <crds> <converted> | <crd rejects…>"
  python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); r = d.get("rejects") or []
c = [x for x in r if "customresourcedefinitions/" in x.get("key", "")]
print(len(r), len(c), d.get("crds", "?"), len(d.get("converted_crds") or []), "|",
      "; ".join(x["key"].rsplit("/", 1)[-1] + ("[mandatory]" if x.get("mandatory") else "") + ": " + x.get("reason", "")[:90] for x in c)[:700])' "$1"; }

log "[r5] JSON bundle imports with a malformed / beta-form / duplicate non-pruning CRD (no K3s needed)"
# Each bundle: Namespace, the bad CRD document(s), a CR of that CRD, an unrelated ConfigMap. The import must exit non-zero
# (6 for the malformed CRD) with --skip-rejects too, create no data dir and leave the bundle byte-identical.
mkdir -p "$W/r5"
python3 -I - "$W/r5" <<'PY'
import json, os, sys
d = sys.argv[1]
ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "f329b", "uid": "e0000000-0000-4000-8000-000000000001",
      "resourceVersion": "10", "creationTimestamp": "2026-01-02T03:04:05Z"}, "spec": {"finalizers": ["kubernetes"]},
      "status": {"phase": "Active"}}
names = {"plural": "gadgets", "singular": "gadget", "kind": "Gadget", "listKind": "GadgetList"}
est = {"acceptedNames": names, "storedVersions": ["v1"],
       "conditions": [{"type": "Established", "status": "True", "lastTransitionTime": "2026-01-02T03:04:05Z",
                       "reason": "InitialNamesAccepted", "message": "the initial names have been accepted"}]}
def v1crd(name, puf, rv):
    return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": name, "uid": f"e1000000-0000-4000-8000-0000000000{rv}", "resourceVersion": rv,
                         "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1},
            "spec": {"group": "f329b.example.com", "scope": "Namespaced", "names": names, "preserveUnknownFields": puf,
                     "versions": [{"name": "v1", "served": True, "storage": True,
                                   "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]},
            "status": est}
beta = {"apiVersion": "apiextensions.k8s.io/v1beta1", "kind": "CustomResourceDefinition",
        "metadata": {"name": "gadgets.f329b.example.com", "uid": "e1000000-0000-4000-8000-000000000031", "resourceVersion": "31",
                     "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1},
        "spec": {"group": "f329b.example.com", "version": "v1", "scope": "Namespaced", "names": names,
                 "versions": [{"name": "v1", "served": True, "storage": True}]},   # preserveUnknownFields omitted -> true
        "status": est}
cr = {"apiVersion": "f329b.example.com/v1", "kind": "Gadget",
      "metadata": {"name": "g1", "namespace": "f329b", "uid": "e2000000-0000-4000-8000-000000000001", "resourceVersion": "40",
                   "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1}, "spec": {"size": 1}, "extra": {"unpruned": True}}
cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "f329b-unrelated", "namespace": "f329b",
      "uid": "e3000000-0000-4000-8000-000000000001", "resourceVersion": "41", "creationTimestamp": "2026-01-02T03:04:05Z"},
      "data": {"k": "v"}}
malformed = v1crd("gadgets.f329b.example.com", True, "21"); malformed["metadata"]["name"] = 12345   # numeric metadata.name
bundles = {
    "malformed": [ns, malformed, cr, cm],
    "beta-item": [ns, {"apiVersion": "apiextensions.k8s.io/v1beta1", "kind": "CustomResourceDefinitionList",
                       "metadata": {"resourceVersion": "35"}, "items": [beta]}, cr, cm],
    "duplicate": [ns, v1crd("gadgets.f329b.example.com", False, "22"), v1crd("gadgets.f329b.example.com", True, "23"), cr, cm],
}
untyped = v1crd("gadgets.f329b.example.com", True, "24"); untyped.pop("apiVersion"); untyped.pop("kind")   # r6 (1)
bundles["list-untyped"] = [ns, {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinitionList",
                                "metadata": {"resourceVersion": "36"}, "items": [untyped]}, cr, cm]
for n, docs in bundles.items():
    with open(os.path.join(d, n + ".json"), "w") as f:
        f.write("\n".join(json.dumps(x) for x in docs))
# r11: a duplicate JSON member inside one CRD object (raw text: json.dumps cannot emit one)
line = json.dumps(v1crd("gadgets.f329b.example.com", False, "25"))
assert line.count('"scope": "Namespaced"') == 1
with open(os.path.join(d, "dup-member.json"), "w") as f:
    f.write("\n".join([json.dumps(ns), line.replace('"scope": "Namespaced"', '"scope": "Namespaced", "scope": "Cluster"'), json.dumps(cr), json.dumps(cm)]))
# r11 (A2-R6-1): a v1 CRD named things.example (group "example": not a dotted DNS-1123 group) + its CR + unrelated ConfigMap
tn = {"plural": "things", "singular": "thing", "kind": "Thing", "listKind": "ThingList"}
tcrd = v1crd("things.example", False, "26"); tcrd["spec"]["group"] = "example"; tcrd["spec"]["names"] = tn
tcrd["status"] = dict(est, acceptedNames=tn)
tcr = {"apiVersion": "example/v1", "kind": "Thing", "metadata": {"name": "t1", "namespace": "f329b", "uid": "e2000000-0000-4000-8000-000000000002",
       "resourceVersion": "42", "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1}, "spec": {"size": 1}}
with open(os.path.join(d, "undotted-group.json"), "w") as f:
    f.write("\n".join(json.dumps(x) for x in [ns, tcrd, tcr, cm]))
# r12 (A2-R7-2): a List item repeating spec.scope; a List envelope repeating metadata (raw text)
item = json.dumps(v1crd("gadgets.f329b.example.com", False, "27"))
assert item.count('"scope": "Namespaced"') == 1
lst = '{"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinitionList", "metadata": {"resourceVersion": "37"}, "items": [%s]}'
with open(os.path.join(d, "list-itemdup.json"), "w") as f:
    f.write("\n".join([json.dumps(ns), lst % item.replace('"scope": "Namespaced"', '"scope": "Namespaced", "scope": "Cluster"'), json.dumps(cr), json.dumps(cm)]))
env = lst.replace('"metadata": {"resourceVersion": "37"}', '"metadata": {"resourceVersion": "37"}, "metadata": {"resourceVersion": "38"}')
with open(os.path.join(d, "list-envdup.json"), "w") as f:
    f.write("\n".join([json.dumps(ns), env % item, json.dumps(cr), json.dumps(cm)]))
def raw(path, docs):
    with open(os.path.join(d, path), "w") as f:
        f.write("\n".join(x if isinstance(x, str) else json.dumps(x) for x in docs))
# r13: a repeated member inside a CR (bundle input: corrupt at any depth)
crl = json.dumps(cr); assert crl.count('"size": 1') == 1
raw("cr-dup.json", [ns, v1crd("gadgets.f329b.example.com", False, "28"), crl.replace('"size": 1', '"size": 1, "size": 2'), cm])
# r13 A2-R8-3: List metadata.resourceVersion "10"; the item repeats metadata.resourceVersion ("11","9" / "9","11"); control: unique "11"
it = json.dumps(v1crd("gadgets.f329b.example.com", False, "27")); assert it.count('"resourceVersion": "27"') == 1
l10 = lst.replace('"resourceVersion": "37"', '"resourceVersion": "10"')
for n, rv in (("r83-11-9", '"resourceVersion": "11", "resourceVersion": "9"'), ("r83-9-11", '"resourceVersion": "9", "resourceVersion": "11"'),
              ("r83-ctl", '"resourceVersion": "11"')):
    raw(n + ".json", [ns, l10 % it.replace('"resourceVersion": "27"', rv), cm])
# r13 A2-R8-4: two different marked copies (both repeat spec.scope; the second has another metadata.uid), both orders
ta = json.dumps(v1crd("gadgets.f329b.example.com", False, "29")).replace('"scope": "Namespaced"', '"scope": "Namespaced", "scope": "Cluster"')
tb = ta.replace("e1000000-0000-4000-8000-000000000029", "e1000000-0000-4000-8000-000000000099"); assert ta != tb
raw("r84-ab.json", [ns, ta, tb, cm]); raw("r84-ba.json", [ns, tb, ta, cm])
# r13 A2-R8-1 (second case): things.example-shaped v1 CRD without metadata.uid + its CR in a v1 bundle (dotted group here)
nu = v1crd("gadgets.f329b.example.com", False, "30"); nu["metadata"].pop("uid")
raw("r81-nouid.json", [ns, nu, cr, cm])
# r13 A2-R8-5: one CRD whose schema carries example {"\u0000rk-migrate:repeated-members": 1} once (a legal literal key)
ex = v1crd("gadgets.f329b.example.com", False, "32")
ex["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["example"] = {"\x00rk-migrate:repeated-members": 1}
exl = json.dumps(ex); assert exl.count('"\\u0000rk-migrate:repeated-members": 1') == 1
raw("r85-marker.json", [ns, exl, cr, cm])
# r13 A2-R8-6 (counted): metadata.generation spelled -0 (imports) / -0.0 / -0e0 (exit 6) on a clean v1 CRD
g = json.dumps(v1crd("gadgets.f329b.example.com", False, "33")); assert g.count('"generation": 1') == 1
for n, tok in (("r86-m0", "-0"), ("r86-m00", "-0.0"), ("r86-m0e0", "-0e0")):
    raw(n + ".json", [ns, g.replace('"generation": 1', '"generation": ' + tok), cr, cm])
# r13b A2-R5-1 (bundle form): a pruning v1 CRD whose metadata.name has a slash (keys under an extra path segment) + its CR
sl = v1crd("gadgets.f329b.example.com", False, "34"); sl["metadata"]["name"] = "gadgets.f329b.example.com/extra"
raw("r51-slash.json", [ns, sl, cr, cm])
PY
for v in malformed beta-item duplicate list-untyped dup-member undotted-group list-itemdup list-envdup cr-dup r83-11-9 r83-9-11 r83-ctl r84-ab r84-ba r81-nouid r85-marker r86-m0 r86-m00 r86-m0e0 r51-slash; do
  for m in plain skip-rejects; do
    extra=(); sfx=; [ "$m" = skip-rejects ] && { extra=(--skip-rejects); sfx=_skip_rejects; }
    src=$W/r5/$v.json; dd=$W/r5-dd-$v-$m; before=$(sha256sum "$src" | cut -c1-64)
    brc=0; "$B/rustkube" migrate import-snapshot "$src" --data-dir "$dd" --format bundle "${extra[@]}" --unsafe-allow-volatile -o json \
      >"$O/r5-$v-$m.json" 2>"$O/r5-$v-$m.err" || brc=$?
    bj=$(lastjson "$O/r5-$v-$m.json"); [ "$bj" != "{}" ] || bj=$(lastjson "$O/r5-$v-$m.err")
    [ "$(sha256sum "$src" | cut -c1-64)" = "$before" ] && same=yes || same=no
    [ -e "$dd" ] && created=yes || created=no
    bsum=$(python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); e = d.get("error") or {}
r = d.get("rejects") or e.get("rejects") or []
print("rejects: " + ("; ".join("{}[{}]".format(x.get("key", "?"), "mandatory" if x.get("mandatory") else "optional") for x in r) or "none")[:300]
      + "; error: " + (str(e.get("kind", "")) + ": " + str(e.get("message", "")))[:220].replace("\n", " "))' "$bj" 2>/dev/null || echo "?")
    # r13 bundle rule: a repeated member anywhere is corrupt (exit 3, error.kind corrupt) naming the repeated key
    corrupt() { [ "$brc" = 3 ] && python3 -I -c 'import json, sys
e = json.loads(sys.argv[1]).get("error") or {}
sys.exit(0 if e.get("kind") == "corrupt" and sys.argv[2] in json.dumps(e) else 1)' "$bj" "$1" 2>/dev/null; }
    nrej=$(python3 -I -c 'import json, sys; d = json.loads(sys.argv[1]); print(len(d.get("rejects") or (d.get("error") or {}).get("rejects") or []))' "$bj" 2>/dev/null || echo "?")
    case $v in
      malformed) cn=f329_r5_bundle_malformed_nonpruning_crd_exit6$sfx; ok=no; [ "$brc" = 6 ] && ok=yes
                 what="v1 CRD with numeric metadata.name and preserveUnknownFields=true + its CR + unrelated ConfigMap ($m): want exit 6" ;;
      beta-item) cn=f329_r5_bundle_beta_form_crd_item_refused$sfx; ok=no; [ "$brc" = 6 ] && ok=yes
                 what="CustomResourceDefinitionList (v1beta1) item, preserveUnknownFields defaulted true + its CR + unrelated ConfigMap ($m): want exit 6 (r4 refuses v1beta1 bundle items mandatorily)" ;;
      duplicate) cn=f329_r5_bundle_duplicate_crd_refused$sfx; ok=no; [ "$brc" = 3 ] && grep -q 'error: corrupt' <<<"$bsum" && ok=yes
                 what="the same CRD twice with different content (pruning, then preserveUnknownFields=true) + a CR + unrelated ConfigMap ($m): want exit 3 \"corrupt\" (coordinator r9 ruling: the integrity corruption class, not a source reject)" ;;
      dup-member) cn=f329_r13_bundle_crd_duplicate_json_member_exit3$sfx; ok=no; corrupt scope && ok=yes
                 what="one v1 CRD object carrying a duplicate JSON member (spec.scope twice) + its CR + unrelated ConfigMap ($m): want exit 3 corrupt naming scope (r13 bundle rule; was the r11 exit-6 row)" ;;
      undotted-group) cn=f329_r11_bundle_crd_undotted_group_name_exit6$sfx; ok=no; [ "$brc" = 6 ] && ok=yes
                 what="v1 CRD metadata.name things.example (spec.group example: not a dotted DNS-1123 group) + its Thing CR + unrelated ConfigMap ($m): want exit 6 (r11 A2-R6-1: rk-crd identity rules are mandatory)" ;;
      list-itemdup) cn=f329_r13_bundle_list_item_duplicate_member_exit3$sfx; ok=no; corrupt scope && ok=yes
                 what="v1 CustomResourceDefinitionList whose (pruning) CRD item repeats spec.scope + its CR + unrelated ConfigMap ($m): want exit 3 corrupt naming scope (r13 bundle rule; was the r12 exit-6 row)" ;;
      list-envdup) cn=f329_r12_bundle_list_envelope_duplicate_member_exit3$sfx; ok=no; corrupt metadata && ok=yes
                 what="v1 CustomResourceDefinitionList whose ENVELOPE repeats metadata (valid item) + a CR + unrelated ConfigMap ($m): want exit 3 corrupt naming metadata (r12 A2-R7-2 / r13)" ;;
      cr-dup) cn=f329_r13_bundle_cr_duplicate_member_exit3$sfx; ok=no; corrupt size && ok=yes
                 what="clean v1 CRD + a CR whose spec repeats size + unrelated ConfigMap ($m): want exit 3 corrupt naming size (r13: any depth, CRs too)" ;;
      r83-11-9|r83-9-11) cn=f329_r13_bundle_list_item_repeated_resource_version_${v#r83-}_exit3$sfx; ok=no; corrupt resourceVersion && ok=yes
                 what="v1 CustomResourceDefinitionList (metadata.resourceVersion 10) whose item repeats metadata.resourceVersion (${v#r83-} order) + unrelated ConfigMap ($m): want exit 3 corrupt naming resourceVersion, independent of member order (r13 A2-R8-3)" ;;
      r83-ctl) cn=f329_r13_bundle_list_item_unique_newer_revision_exit3_control$sfx; ok=no; [ "$brc" = 3 ] && ok=yes
                 what="control: the same List with a unique item resourceVersion 11 > the list's 10 ($m): want exit 3" ;;
      r84-ab|r84-ba) cn=f329_r13_bundle_two_conflicting_marked_crds_${v#r84-}_exit3$sfx; ok=no; corrupt scope && ok=yes
                 what="two different copies of one CRD (metadata.uid differs), BOTH repeating spec.scope, order ${v#r84-} + unrelated ConfigMap ($m): want exit 3 corrupt (r13 A2-R8-4)" ;;
      r81-nouid) cn=f329_r13_bundle_crd_missing_uid_exit6$sfx; ok=no; [ "$brc" = 6 ] && ok=yes
                 what="v1 CRD without metadata.uid + its CR + unrelated ConfigMap ($m): want exit 6 mandatory reject, no target (r13 A2-R8-1: every Planner::crd failure is mandatory)" ;;
      r85-marker) cn=f329_r13_bundle_crd_literal_marker_key_imports$sfx; ok=no; [ "$brc" = 0 ] && [ "$nrej" = 0 ] && ok=yes
                 what="one CRD whose schema example holds the literal key \\u0000rk-migrate:repeated-members once + its CR + unrelated ConfigMap ($m): want exit 0, zero rejects (r13 A2-R8-5; preservation checked when served)" ;;
      r86-m0) cn=f329_r13_bundle_generation_minus_zero_int_imports$sfx; ok=no; [ "$brc" = 0 ] && [ "$nrej" = 0 ] && ok=yes
                 what="clean v1 CRD with metadata.generation spelled -0 (an integer token, 0 as upstream reads it) + its CR + unrelated ConfigMap ($m): want exit 0, zero rejects (r13 A2-R8-6)" ;;
      r86-m00|r86-m0e0) cn=f329_r13_bundle_generation_${v#r86-}_float_exit6$sfx; ok=no; [ "$brc" = 6 ] && ok=yes
                 what="clean v1 CRD with metadata.generation spelled ${v#r86-} (a float zero) + its CR + unrelated ConfigMap ($m): want exit 6 mandatory reject, refused like any fraction (r13 A2-R8-6)" ;;
      r51-slash) cn=f329_r13_bundle_crd_name_with_a_slash_exit6$sfx; ok=no; [ "$brc" = 6 ] && grep -q 'gadgets.f329b.example.com/extra\[mandatory\]' <<<"$bsum" && ok=yes
                 what="pruning v1 CRD whose metadata.name is gadgets.f329b.example.com/extra (keys under an extra path segment) + its CR + unrelated ConfigMap ($m): want exit 6 with a mandatory reject naming that key, no target (r13 A2-R5-1)" ;;
      list-untyped) cn=f329_r6_bundle_untyped_list_nonpruning_crd_exit6$sfx; ok=no; [ "$brc" = 6 ] && ok=yes
                 what="apiextensions.k8s.io/v1 CustomResourceDefinitionList whose item omits apiVersion/kind, holding a preserveUnknownFields=true CRD + its CR + unrelated ConfigMap ($m): want exit 6" ;;
    esac
    why="$what; rc=$brc, data dir created: $created, source unchanged: $same; $bsum"
    if [ "$v" = r85-marker ] || [ "$v" = r86-m0 ]; then   # success cases: the import must publish, source unchanged
      [ "$ok" = yes ] && [ "$same" = yes ] && st=PASS || st=FAIL
      case $cn in *_info*) case_line "$cn" INFO "$why (would-be $st)" ;; *) case_line "$cn" $st "$why" ;; esac
      continue
    fi
    case $cn in *_info*) [ "$ok" = yes ] && [ "$created" = no ] && [ "$same" = yes ] && st=PASS || st=FAIL; case_line "$cn" INFO "$why (would-be $st)"; continue ;; esac
    if [ "$ok" = yes ] && [ "$created" = no ] && [ "$same" = yes ]; then case_line "$cn" PASS "$why"; else case_line "$cn" FAIL "$why"; fi
  done
done

log "[0] install K3s $K3S_VERSION and etcdctl $ETCD_VERSION (sha256-checked) on $NODE"
U=https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}
curl -fsSLo "$W/k3s" "$U/k3s"; curl -fsSLo "$W/sha256sum-amd64.txt" "$U/sha256sum-amd64.txt"
want=$(awk '$2=="k3s"{print $1}' "$W/sha256sum-amd64.txt"); got=$(sha256sum "$W/k3s" | cut -c1-64)
[ -n "$want" ] && [ "$want" = "$got" ] || die "k3s sha mismatch $got != $want"
install -m 0755 "$W/k3s" "$K3S"
curl -fsSLo "$W/etcd.tgz" "https://github.com/etcd-io/etcd/releases/download/$ETCD_VERSION/etcd-$ETCD_VERSION-linux-amd64.tar.gz"
echo "$ETCD_SHA256  $W/etcd.tgz" | sha256sum -c --quiet - || die "etcd tarball sha mismatch"
tar -xzf "$W/etcd.tgz" -C "$W" --strip-components=1 "etcd-$ETCD_VERSION-linux-amd64/etcdctl"
ET=$K3S_DATA/server/tls/etcd
ec() { ETCDCTL_API=3 "$W/etcdctl" --endpoints https://127.0.0.1:2379 --cacert "$ET/server-ca.crt" --cert "$ET/client.crt" --key "$ET/client.key" "$@"; }

log "[1] K3s (embedded etcd, agent on, traefik on): stock CRDs + test CRDs and CRs"
"$K3S" server --cluster-init --write-kubeconfig "$K3S_KC" "${K3S_COMMON[@]}" >>"$O/k3s.log" 2>&1 & K3S_PID=$!
wait_api "$K3S_KC" "K3s" "$K3S_PID" || die "K3s API"; wait_node "$K3S_KC" || die "K3s node"
want_crds="addons.k3s.cattle.io helmcharts.helm.cattle.io helmchartconfigs.helm.cattle.io etcdsnapshotfiles.k3s.cattle.io gatewayclasses.gateway.networking.k8s.io gateways.gateway.networking.k8s.io"
prev=""; stable=0
for _ in $(seq 1 100); do
  cur=$(kc "$K3S_KC" get crd -o name 2>/dev/null | sort | tr '\n' ' ' || true); have=1
  for c in $want_crds; do [[ "$cur" == *"/$c "* ]] || have=0; done
  if [ "$cur" = "$prev" ]; then stable=$((stable + 1)); else stable=0; fi; prev=$cur
  [ "$have" = 1 ] && [ "$stable" -ge 6 ] && break; sleep 5
done
for c in $want_crds; do [[ "$prev" == *"/$c "* ]] || note "stock CRD $c never appeared on K3s (K3s CRDs: $prev)"; done
kc "$K3S_KC" create namespace "$NS" >/dev/null
kc "$K3S_KC" apply -f - >>"$O/k3s-apply.log" 2>&1 <<'EOF' || die "test CRDs"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.f329.example.com}
spec:
  group: f329.example.com
  scope: Namespaced
  names: {plural: widgets, singular: widget, kind: Widget, listKind: WidgetList, shortNames: [f329w]}
  versions:
  - name: v1
    served: true
    storage: true
    additionalPrinterColumns: [{name: Size, type: string, jsonPath: .spec.size}]
    subresources: {status: {}}
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              size: {type: string, enum: [S, M, L]}
              replicas: {type: integer, default: 1}
              extra: {type: object, x-kubernetes-preserve-unknown-fields: true}
          status: {type: object, properties: {ok: {type: boolean}}}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: legacies.f329.example.com}
spec:
  group: f329.example.com
  scope: Namespaced
  names: {plural: legacies, singular: legacy, kind: Legacy, listKind: LegacyList}
  versions:
  - name: v1
    served: true
    storage: true
    schema: {openAPIV3Schema: {type: object, properties: {spec: {type: object, x-kubernetes-preserve-unknown-fields: true}}}}
EOF
kc "$K3S_KC" wait --for=condition=Established --timeout=120s crd/widgets.f329.example.com crd/legacies.f329.example.com >/dev/null || die "test CRDs not Established"
kc "$K3S_KC" apply -f - >>"$O/k3s-apply.log" 2>&1 <<EOF || die "test CRs"
apiVersion: f329.example.com/v1
kind: Widget
metadata: {name: w1, namespace: $NS, labels: {f329: "1"}}
spec: {size: S, extra: {nested: {a: 1, b: [x, y]}}}
---
apiVersion: f329.example.com/v1
kind: Widget
metadata: {name: w2, namespace: $NS}
spec: {size: M, replicas: 3}
---
apiVersion: f329.example.com/v1
kind: Widget
metadata: {name: w3, namespace: default}
spec: {size: L}
---
apiVersion: f329.example.com/v1
kind: Legacy
metadata: {name: l1, namespace: $NS}
spec: {anything: goes}
---
apiVersion: helm.cattle.io/v1
kind: HelmChartConfig
metadata: {name: traefik, namespace: kube-system}
spec: {valuesContent: "logs:\n  general:\n    level: INFO\n"}
EOF
if kc "$K3S_KC" get crd gatewayclasses.gateway.networking.k8s.io >/dev/null 2>&1; then
  kc "$K3S_KC" apply -f - >>"$O/k3s-apply.log" 2>&1 <<EOF || note "gateway CRs not created (k3s-apply.log)"
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata: {name: f329-gc}
spec: {controllerName: example.com/f329}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: f329-gw, namespace: $NS}
spec: {gatewayClassName: f329-gc, listeners: [{name: http, protocol: HTTP, port: 80}]}
EOF
fi
# r3: exact big integers (2^53 + 1) in a CRD schema and a CR; group f329big.example.com stays out of the served-spec regex
kc "$K3S_KC" apply -f - >>"$O/k3s-apply.log" 2>&1 <<'EOF' || note "bigints CRD not created (k3s-apply.log)"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: bigints.f329big.example.com}
spec:
  group: f329big.example.com
  scope: Namespaced
  names: {plural: bigints, singular: bigint, kind: Bigint, listKind: BigintList}
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              "n": {type: integer, default: 9007199254740993}   # quoted: YAML 1.1 reads a bare n as false (r9 run 49387748440)
EOF
kc "$K3S_KC" wait --for=condition=Established --timeout=120s crd/bigints.f329big.example.com >/dev/null 2>&1 || note "bigints CRD not Established"
bok=no; for _ in $(seq 1 20); do printf '{"apiVersion":"f329big.example.com/v1","kind":"Bigint","metadata":{"name":"b1","namespace":"%s"},"spec":{"n":9007199254740993}}' "$NS" \
  | kc "$K3S_KC" create -f - >>"$O/k3s-apply.log" 2>&1 && { bok=yes; break; }; sleep 2; done
[ "$bok" = yes ] || note "bigint CR not created (k3s-apply.log)"
# r9 (F-329-A2-1): decimal schema bounds and default + a decimal CR value, read as raw server JSON (Decimal, never float)
kc "$K3S_KC" apply -f - >>"$O/k3s-apply.log" 2>&1 <<'EOF' || note "decimals CRD not created (k3s-apply.log)"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: decimals.f329dec.example.com}
spec:
  group: f329dec.example.com
  scope: Namespaced
  names: {plural: decimals, singular: decimal, kind: Decimal, listKind: DecimalList}
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              x: {type: number, minimum: 3.7e-22, maximum: 0.30000000000000004, default: 0.1}
EOF
kc "$K3S_KC" wait --for=condition=Established --timeout=120s crd/decimals.f329dec.example.com >/dev/null 2>&1 || note "decimals CRD not Established"
printf '{"apiVersion":"f329dec.example.com/v1","kind":"Decimal","metadata":{"name":"d1","namespace":"%s"},"spec":{"x":0.1}}' "$NS" \
  | kc "$K3S_KC" create -f - >>"$O/k3s-apply.log" 2>&1 || note "decimal CR not created (k3s-apply.log)"
# decvals <kubeconfig> [crd group plural]: "min=.. max=.. default=.. cr=.." (Decimal-normalized raw tokens)
decvals() { local g=${2:-f329dec.example.com} pl=${3:-decimals} a b
  a=$(kc "$1" get --raw "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/$pl.$g" 2>/dev/null || true)
  b=$(kc "$1" get --raw "/apis/$g/v1/namespaces/$NS/$pl/d1" 2>/dev/null || true)
  python3 -I -c 'import json, sys
from decimal import Decimal
def n(v): return "absent" if v is None else str(Decimal(v).normalize()) if isinstance(v, Decimal) else repr(v)
try: x = json.loads(sys.argv[1], parse_float=Decimal)["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["x"]
except Exception: x = {}
try: c = json.loads(sys.argv[2], parse_float=Decimal)["spec"].get("x")
except Exception: c = None
print("min=%s max=%s default=%s cr=%s" % (n(x.get("minimum")), n(x.get("maximum")), n(x.get("default")), n(c)))' "$a" "$b"; }
# stored <crd-name>: "<apiVersion> <sorted top-level keys>" of the CRD value in the running K3s etcd
stored() { ec get "/registry/apiextensions.k8s.io/customresourcedefinitions/$1" --print-value-only 2>/dev/null | python3 -I -c 'import json, sys
t = sys.stdin.read().strip()
try: d = json.loads(t); print(d.get("apiVersion"), ",".join(sorted(d)), "spec:" + ",".join(sorted(d.get("spec", {}))))
except ValueError: print("UNDECODABLE", len(t))' 2>/dev/null || echo "?"; }
# bigvals <kubeconfig>: "default=<..> maximum=<..> cr=<..>" as exact JSON numbers
bigvals() {
  local d c
  d=$(kc "$1" get crd bigints.f329big.example.com -o json 2>/dev/null | python3 -I -c 'import json,sys
n = json.load(sys.stdin)["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["n"]
print("default=%s" % json.dumps(n.get("default")))' 2>/dev/null || echo "default=?")
  c=$(kc "$1" get bigints.f329big.example.com b1 -n "$NS" -o json 2>/dev/null | python3 -I -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["spec"].get("n")))' 2>/dev/null || echo "?")
  echo "$d cr=$c"
}
"$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name seed --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || note "seed snapshot failed"
for _ in $(seq 1 60); do [ "$(kc "$K3S_KC" get etcdsnapshotfiles -o name 2>/dev/null | wc -l)" -ge 1 ] && break; sleep 2; done

log "[2] case 3 source: legacies.f329.example.com stored with spec.preserveUnknownFields=true (etcdctl put), own snapshot"
LKEY=/registry/apiextensions.k8s.io/customresourcedefinitions/legacies.f329.example.com
PFU_SNAP=""; PFU_WHY=""
if ec get "$LKEY" --print-value-only >"$O/legacy-crd-stored.json" 2>"$O/etcdctl.err" && [ -s "$O/legacy-crd-stored.json" ]; then
  if python3 -I - "$O/legacy-crd-stored.json" "$W/legacy-pfu.json" <<'PY' 2>>"$O/etcdctl.err"; then
import json, sys
raw = open(sys.argv[1], "rb").read().rstrip(b"\n")
d = json.loads(raw)
assert d.get("apiVersion") == "apiextensions.k8s.io/v1beta1" and d.get("kind") == "CustomResourceDefinition", d.get("apiVersion")
d["spec"]["preserveUnknownFields"] = True
open(sys.argv[2], "w").write(json.dumps(d, separators=(",", ":")))
PY
    ec put "$LKEY" <"$W/legacy-pfu.json" >>"$O/etcdctl.err" 2>&1 || PFU_WHY="etcdctl put failed"
    sleep 3; served=$(kc "$K3S_KC" get crd legacies.f329.example.com -o 'jsonpath={.spec.preserveUnknownFields}' 2>&1 || true)
    stored=$(ec get "$LKEY" --print-value-only 2>/dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["spec"].get("preserveUnknownFields"))' 2>/dev/null || echo "?")
    note "legacy CRD injected: stored preserveUnknownFields=$stored, served by K3s=$served (stored value was $(head -c 120 "$O/legacy-crd-stored.json")...)"
    if [ "$stored" = True ] && [ -z "$PFU_WHY" ]; then
      "$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name pfu --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || PFU_WHY="pfu snapshot failed"
      PFU_SNAP=$(ls -1 "$K3S_DATA"/server/db/snapshots/pfu* 2>/dev/null | head -n 1 || true)
    else PFU_WHY=${PFU_WHY:-"stored value not true after the put ($stored)"}; fi
  else PFU_WHY="stored value is not apiextensions.k8s.io/v1beta1 CRD JSON: $(tail -c 200 "$O/etcdctl.err")"; fi
  # the injected CRD (and its CR) must not be in the clean source
  kc "$K3S_KC" delete crd legacies.f329.example.com --wait=true --timeout=90s >>"$O/k3s-apply.log" 2>&1 \
    || { ec put "$LKEY" <"$O/legacy-crd-stored.json" >/dev/null 2>&1; kc "$K3S_KC" delete crd legacies.f329.example.com --wait=true --timeout=90s >>"$O/k3s-apply.log" 2>&1 || true; }
  for _ in $(seq 1 30); do kc "$K3S_KC" get crd legacies.f329.example.com >/dev/null 2>&1 || break; sleep 2; done
  kc "$K3S_KC" get crd legacies.f329.example.com >/dev/null 2>&1 && die "legacies.f329.example.com could not be removed from the clean source"
else PFU_WHY="etcdctl get of $LKEY failed: $(tail -c 200 "$O/etcdctl.err")"; fi

# ec_val <key> <file>: the exact stored value bytes of one key (etcdctl -w json, base64; print-value-only appends a newline)
ec_val() { ec get "$1" -w json 2>>"$O/etcdctl.err" | python3 -I -c 'import base64, json, sys
kv = json.load(sys.stdin).get("kvs") or []
if len(kv) != 1: sys.exit(1)
sys.stdout.buffer.write(base64.b64decode(kv[0]["value"]))' >"$2"; }
log "[2b] bad CRD values put straight into etcd (each with a dependent CR), one snapshot each, removed again"
# kinds: undec = truncated v1beta1 JSON (r3); empty = an empty value (r4); noopen = valid CRD JSON without its opening '{' (r4)
declare -A BAD_SNAP=() BAD_WHY=()
bad_inject() { # kind
  local kind=$1 plural=${1}s ck rk
  ck=/registry/apiextensions.k8s.io/customresourcedefinitions/$plural.f329.example.com
  rk=/registry/f329.example.com/$plural/$NS/${kind}-1
  # r6 (2): badutf = an otherwise valid CRD under a key carrying an invalid UTF-8 byte (0xff); leased = a valid CRD key
  # attached to an etcd lease (both: a mandatory reject, exit 6)
  [ "$kind" = badutf ] && ck=$ck$'\xff'
  local lid=""
  python3 -I - "$kind" "$NS" "$W/bad-$kind.crd" "$W/bad-$kind.cr" <<'PY' || { BAD_WHY[$kind]="value generation failed"; return; }
import json, sys
kind, ns, crdf, crf = sys.argv[1:5]
plural, Kind = kind + "s", kind.capitalize()
crd = {"apiVersion": "apiextensions.k8s.io/v1beta1", "kind": "CustomResourceDefinition",
       "metadata": {"name": plural + ".f329.example.com", "uid": "f329-" + kind + "-crd", "generation": 1,
                    "creationTimestamp": "2026-12-14T00:00:00Z"},
       "spec": {"group": "f329.example.com", "version": "v1", "scope": "Namespaced",
                "names": {"plural": plural, "singular": kind, "kind": Kind, "listKind": Kind + "List"},
                "versions": [{"name": "v1", "served": True, "storage": True}],
                "validation": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}}
body = json.dumps(crd, separators=(",", ":"))
if kind == "dupmem":   # r11: an otherwise valid v1 CRD whose spec carries "scope" twice (raw text)
    v1 = {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": crd["metadata"],
          "spec": {"group": "f329.example.com", "scope": "Namespaced", "names": crd["spec"]["names"],
                   "versions": [{"name": "v1", "served": True, "storage": True,
                                 "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]}}
    body = json.dumps(v1, separators=(",", ":")).replace('"scope":"Namespaced"', '"scope":"Namespaced","scope":"Cluster"', 1)
if kind in ("fport", "iport"):   # r11 (A2-R6-3): v1beta1 webhook conversion, service port 9443.0 (raw float token) / 9443 (control)
    b = json.loads(body); b["spec"]["preserveUnknownFields"] = False
    b["spec"]["conversion"] = {"strategy": "Webhook", "conversionReviewVersions": ["v1"],
                               "webhookClientConfig": {"service": {"namespace": ns, "name": "f329-conv", "path": "/convert", "port": 9443}}}
    body = json.dumps(b, separators=(",", ":"))
    assert body.count('"port":9443}') == 1
    if kind == "fport": body = body.replace('"port":9443}', '"port":9443.0}')
value = {"undec": body[: len(body) // 2], "empty": "", "noopen": body[1:], "badutf": body, "leased": body, "dupmem": body,
         "fport": body, "iport": body}[kind]
open(crdf, "w").write(value)
cr = {"apiVersion": "f329.example.com/v1", "kind": Kind,
      "metadata": {"name": kind + "-1", "namespace": ns, "uid": "f329-" + kind + "-cr", "creationTimestamp": "2026-12-14T00:00:00Z"},
      "spec": {"a": 1}}
open(crf, "w").write(json.dumps(cr, separators=(",", ":")))
PY
  if [ "$kind" = empty ]; then ec put "$ck" "" >>"$O/etcdctl.err" 2>&1 || BAD_WHY[$kind]="etcdctl put (empty) failed"
  elif [ "$kind" = leased ]; then lid=$(ec lease grant 7200 2>>"$O/etcdctl.err" | awk '{print $2}')
    [ -n "$lid" ] && ec put --lease="$lid" "$ck" <"$W/bad-$kind.crd" >>"$O/etcdctl.err" 2>&1 || BAD_WHY[$kind]="etcdctl lease grant / leased put failed"
  else ec put "$ck" <"$W/bad-$kind.crd" >>"$O/etcdctl.err" 2>&1 || BAD_WHY[$kind]="etcdctl put of the CRD value failed"; fi
  ec put "$rk" <"$W/bad-$kind.cr" >>"$O/etcdctl.err" 2>&1 || BAD_WHY[$kind]="${BAD_WHY[$kind]:-etcdctl put of the dependent CR failed}"
  local got; got=$(ec get "$ck" --print-value-only 2>/dev/null | head -c 40)
  note "bad CRD value $kind at $ck: stored begins '${got}' ($(wc -c <"$W/bad-$kind.crd") bytes planted); CR at $rk"
  if [ -z "${BAD_WHY[$kind]:-}" ]; then
    "$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name "bad-$kind" --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || BAD_WHY[$kind]="snapshot failed"
    BAD_SNAP[$kind]=$(ls -1 "$K3S_DATA"/server/db/snapshots/bad-"$kind"* 2>/dev/null | head -n 1 || true)
  fi
  ec del "$rk" >>"$O/etcdctl.err" 2>&1 || true; ec del "$ck" >>"$O/etcdctl.err" 2>&1 || true
  [ -n "$lid" ] && { ec lease revoke "$lid" >>"$O/etcdctl.err" 2>&1 || true; }
  [ -z "$(ec get "$ck" --keys-only 2>/dev/null)" ] && [ -z "$(ec get "$rk" --keys-only 2>/dev/null)" ] || die "bad $kind keys could not be removed from the clean source"
}
for kind in undec empty noopen badutf leased dupmem fport iport; do bad_inject "$kind"; done
# r12 (A2-R7-1): CRDs whose full name is invalid, each in its own snapshot (key = /registry/.../customresourcedefinitions/<name>)
declare -A R71_SNAP=() R71_WHY=() R71_NAME=()
r71_inject() { # emptypl | longname
  local k=$1 ck
  python3 -I - "$k" "$W/r71-$k.crd" "$W/r71-$k.name" <<'PY' || { R71_WHY[$k]="value generation failed"; return; }
import json, sys
k, crdf, namef = sys.argv[1:4]
if k == "emptypl":
    plural, group = "", "f329.example.com"
else:   # a 254-byte name: every label <= 63 bytes, the whole name one byte over the 253-byte DNS-1123 subdomain limit
    plural = "longs"
    group = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 44]) + ".example.com"
name = plural + "." + group
assert k == "emptypl" or len(name) == 254, len(name)
crd = {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
       "metadata": {"name": name, "uid": "f329-r71-" + k, "generation": 1, "creationTimestamp": "2026-12-15T00:00:00Z"},
       "spec": {"group": group, "scope": "Namespaced",
                "names": {"plural": plural, "singular": "x" + k, "kind": "X" + k, "listKind": "X" + k + "List"},
                "versions": [{"name": "v1", "served": True, "storage": True,
                              "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]}}
open(crdf, "w").write(json.dumps(crd, separators=(",", ":"))); open(namef, "w").write(name)
PY
  R71_NAME[$k]=$(cat "$W/r71-$k.name"); ck=/registry/apiextensions.k8s.io/customresourcedefinitions/${R71_NAME[$k]}
  ec put "$ck" <"$W/r71-$k.crd" >>"$O/etcdctl.err" 2>&1 || { R71_WHY[$k]="etcdctl put failed"; return; }
  note "r12 invalid CRD name $k (${#R71_NAME[$k]} bytes) planted at $ck"
  "$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name "r71-$k" --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || R71_WHY[$k]="snapshot failed"
  R71_SNAP[$k]=$(ls -1 "$K3S_DATA"/server/db/snapshots/r71-"$k"* 2>/dev/null | head -n 1 || true)
  ec del "$ck" >>"$O/etcdctl.err" 2>&1 || true
  [ -z "$(ec get "$ck" --keys-only 2>/dev/null)" ] || die "r71 $k key could not be removed from the clean source"
}
for k in emptypl longname; do r71_inject "$k"; done
# r13 A2-R8-1: a pending listKind rename kept by K3s's naming controller. others.f329r8 takes kind OldieCollection first, so
# when oldies.f329r8 renames spec.names.listKind OldieList -> OldieCollection, K3s keeps status.acceptedNames.listKind
# OldieList (ListKindConflict). Snapshot r81 = that divergence + an Oldie CR + the unrelated objects; removed again.
R81_SNAP=""; R81_WHY=""; R81_NAMES="?"
crd8() { printf '{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"%s.f329r8.example.com"},"spec":{"group":"f329r8.example.com","scope":"Namespaced","names":{"plural":"%s","singular":"%s","kind":"%s","listKind":"%s"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}]}}' "$1" "$1" "$3" "$4" "$5"; }
# r13c: metadata.name must be <plural>.<group>, so the plural is the name argument (r13 passed "pbdup" for "pbdups": K3s
# refused the CRD and the R8-1 listKind + R8-2 fieldsV1 fixtures never existed). kubectl wait errors at once while the new
# CRD has no status.conditions yet ("accessor error: <nil>"), so poll the condition instead.
k3s_established() { local c ok; for _ in $(seq 1 120); do ok=yes
    for c in "$@"; do [ "$(kc "$K3S_KC" get crd "$c" -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null)" = True ] || ok=no; done
    [ "$ok" = yes ] && return 0; sleep 1; done
  for c in "$@"; do echo "not Established: $c $(kc "$K3S_KC" get crd "$c" -o 'jsonpath={.status.conditions}' 2>&1 | cut -c1-300)"; done; return 1; }
if ! crd8 others other other OldieCollection OldieCollectionList | kc "$K3S_KC" create -f - >>"$O/k3s-apply.log" 2>&1 \
   || ! crd8 oldies oldie oldie Oldie OldieList | kc "$K3S_KC" create -f - >>"$O/k3s-apply.log" 2>&1; then R81_WHY="CRD create failed (k3s-apply.log)"
elif ! k3s_established others.f329r8.example.com oldies.f329r8.example.com >>"$O/k3s-apply.log" 2>&1; then R81_WHY="CRDs not Established"
else
  for _ in $(seq 1 20); do printf '{"apiVersion":"f329r8.example.com/v1","kind":"Oldie","metadata":{"name":"o1","namespace":"%s"},"spec":{"a":1}}' "$NS" \
    | kc "$K3S_KC" create -f - >>"$O/k3s-apply.log" 2>&1 && break; sleep 2; done
  kc "$K3S_KC" patch crd oldies.f329r8.example.com --type=merge -p '{"spec":{"names":{"listKind":"OldieCollection"}}}' >>"$O/k3s-apply.log" 2>&1 || R81_WHY="listKind patch refused (k3s-apply.log)"
  sleep 8
  R81_NAMES=$(kc "$K3S_KC" get crd oldies.f329r8.example.com -o 'jsonpath={.spec.names.listKind}/{.status.acceptedNames.listKind}/{.status.conditions[?(@.type=="NamesAccepted")].reason}' 2>/dev/null || echo "?")
  ncr=$(kc "$K3S_KC" get oldies.f329r8.example.com -n "$NS" --no-headers 2>/dev/null | grep -c . || true)
  note "r13 R8-1 K3s state: spec/accepted listKind and NamesAccepted reason = $R81_NAMES; Oldie CRs $ncr"
  if [ -z "$R81_WHY" ] && [ "${R81_NAMES%%/*}" = OldieCollection ] && [ "$(cut -d/ -f2 <<<"$R81_NAMES")" = OldieList ] && [ "$ncr" = 1 ]; then
    "$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name r81 --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || R81_WHY="snapshot failed"
    R81_SNAP=$(ls -1 "$K3S_DATA"/server/db/snapshots/r81* 2>/dev/null | head -n 1 || true)
    # r13b: the exact stored values, reused for the kine copy in [10]
    { ec_val /registry/apiextensions.k8s.io/customresourcedefinitions/oldies.f329r8.example.com "$W/r81-oldies.val" \
      && ec_val /registry/apiextensions.k8s.io/customresourcedefinitions/others.f329r8.example.com "$W/r81-others.val" \
      && ec_val "/registry/f329r8.example.com/oldies/$NS/o1" "$W/r81-o1.val"; } || note "r13b R8-1: stored values not readable for the kine copy"
  else R81_WHY=${R81_WHY:-"K3s did not keep the listKind divergence (spec/accepted/reason $R81_NAMES, CRs $ncr)"}; fi
fi
kc "$K3S_KC" delete crd oldies.f329r8.example.com others.f329r8.example.com --ignore-not-found --wait=true --timeout=120s >>"$O/k3s-apply.log" 2>&1 || true
for _ in $(seq 1 30); do kc "$K3S_KC" get crd oldies.f329r8.example.com others.f329r8.example.com >/dev/null 2>&1 || break; sleep 2; done
kc "$K3S_KC" get crd oldies.f329r8.example.com >/dev/null 2>&1 && die "r81 CRDs could not be removed from the clean source"
kc "$K3S_KC" get crd others.f329r8.example.com >/dev/null 2>&1 && die "r81 CRDs could not be removed from the clean source"

# r13 A2-R8-2 (counted since r13b): a v1 CRD stored as PROTOBUF whose managedFields fieldsV1 repeats f:spec. The bytes come from the K3s
# API (Accept: application/vnd.kubernetes.protobuf = the storage envelope k8s\0 + runtime.Unknown); only the fieldsV1 raw
# JSON is rewritten, then put under the CRD key. Snapshot r82; removed again.
R82_SNAP=""; R82_WHY=""; R82_DESC="?"
PBK=/registry/apiextensions.k8s.io/customresourcedefinitions/pbdups.f329r8.example.com
if ! crd8 pbdups pbdup pbdup Pbdup PbdupList | kc "$K3S_KC" apply --server-side --field-manager=f329-r82 -f - >>"$O/k3s-apply.log" 2>&1; then R82_WHY="CRD apply failed"
elif ! k3s_established pbdups.f329r8.example.com >>"$O/k3s-apply.log" 2>&1; then R82_WHY="CRD not Established"
else
  for _ in $(seq 1 20); do printf '{"apiVersion":"f329r8.example.com/v1","kind":"Pbdup","metadata":{"name":"p1","namespace":"%s"},"spec":{"a":1}}' "$NS" \
    | kc "$K3S_KC" create -f - >>"$O/k3s-apply.log" 2>&1 && break; sleep 2; done
  python3 -I - "$K3S_KC" "$W/r82" <<'PY' >>"$O/r82.err" 2>&1 || R82_WHY="kubeconfig credentials not extractable"
import base64, os, re, sys
t = open(sys.argv[1]).read(); d = sys.argv[2]; os.makedirs(d, exist_ok=True)
for k, f in (("certificate-authority-data", "ca"), ("client-certificate-data", "crt"), ("client-key-data", "key")):
    open(os.path.join(d, f), "wb").write(base64.b64decode(re.search(k + r":\s*(\S+)", t).group(1)))
print(re.search(r"server:\s*(\S+)", t).group(1), file=open(os.path.join(d, "server"), "w"))
PY
  [ -n "$R82_WHY" ] || curl -fsS --cacert "$W/r82/ca" --cert "$W/r82/crt" --key "$W/r82/key" -H 'Accept: application/vnd.kubernetes.protobuf' \
    "$(cat "$W/r82/server")/apis/apiextensions.k8s.io/v1/customresourcedefinitions/pbdups.f329r8.example.com" -o "$W/r82/pb.bin" 2>>"$O/r82.err" \
    || R82_WHY=${R82_WHY:-"protobuf GET failed: $(tail -c 160 "$O/r82.err" | tr '\n' ' ')"}
  if [ -z "$R82_WHY" ]; then
    cat >"$W/r82/rw.py" <<'PY'
import json, sys
def varint(b, i):
    s = v = 0
    while True:
        c = b[i]; i += 1; v |= (c & 0x7F) << s; s += 7
        if c < 0x80: return v, i
def enc(v):
    o = bytearray()
    while True:
        c = v & 0x7F; v >>= 7
        if v: o.append(c | 0x80)
        else: o.append(c); return bytes(o)
def parse(b):   # -> [(field, wiretype, value bytes or int)]
    out, i = [], 0
    while i < len(b):
        k, i = varint(b, i); f, w = k >> 3, k & 7
        if w == 0: v, i = varint(b, i)
        elif w == 2: n, i = varint(b, i); v = b[i:i + n]; i += n
        elif w == 1: v = b[i:i + 8]; i += 8
        elif w == 5: v = b[i:i + 4]; i += 4
        else: raise SystemExit("wiretype %d" % w)
        out.append((f, w, v))
    return out
def ser(fs):
    o = bytearray()
    for f, w, v in fs:
        o += enc(f << 3 | w)
        if w == 0: o += enc(v)
        elif w == 2: o += enc(len(v)) + v
        else: o += v
    return bytes(o)
def sub(b, f):   # first length-delimited field f
    return next(v for g, w, v in parse(b) if g == f and w == 2)
def put(b, f, new, pick=lambda v: True):
    fs, done = parse(b), False
    for j, (g, w, v) in enumerate(fs):
        if not done and g == f and w == 2 and pick(v): fs[j] = (g, w, new(v)); done = True
    if not done: raise SystemExit("field %d not found" % f)
    return ser(fs)
src = open(sys.argv[1], "rb").read()
assert src[:4] == b"k8s\x00", src[:8]
unk = src[4:]
tm = sub(unk, 1); api = sub(tm, 1).decode(); kind = sub(tm, 2).decode()
assert (api, kind) == ("apiextensions.k8s.io/v1", "CustomResourceDefinition"), (api, kind)
def fv_raw(mfe): return sub(sub(mfe, 7), 1)
def has_spec(mfe):
    try: o = json.loads(fv_raw(mfe)); return isinstance(o.get("f:spec"), dict) and len(o["f:spec"]) >= 2
    except Exception: return False
def dup_fv(fv):
    o = json.loads(sub(fv, 1)); sp = list(o["f:spec"].items())
    a, b = dict(sp[:1]), dict(sp[1:]); c = lambda x: json.dumps(x, separators=(",", ":"))
    t = "{" + ",".join(c(k) + ":" + (c(a) + ',"f:spec":' + c(b) if k == "f:spec" else c(v)) for k, v in o.items()) + "}"
    assert t.count('"f:spec"') == 2
    return put(fv, 1, lambda _: t.encode())
def meta(m): return put(m, 17, lambda mfe: put(mfe, 7, dup_fv), has_spec)
def crd(raw): return put(raw, 1, meta)
out = b"k8s\x00" + put(unk, 2, crd)
open(sys.argv[2], "wb").write(out)
mfes = [v for g, w, v in parse(sub(sub(out[4:], 2), 1)) if g == 17 and w == 2]
fv = [fv_raw(m).decode() for m in mfes if b'"f:spec"' in fv_raw(m)]
print("protobuf", api, len(src), "->", len(out), "bytes; fieldsV1:", fv[0][:160])
PY
    R82_DESC=$(python3 -I "$W/r82/rw.py" "$W/r82/pb.bin" "$W/r82/pb-dup.bin" 2>>"$O/r82.err") || R82_WHY="protobuf rewrite failed: $(tail -c 200 "$O/r82.err" | tr '\n' ' ')"
  fi
  if [ -z "$R82_WHY" ]; then
    ec put "$PBK" <"$W/r82/pb-dup.bin" >>"$O/etcdctl.err" 2>&1 || R82_WHY="etcdctl put of the protobuf value failed"
    got=$(ec get "$PBK" --print-value-only 2>/dev/null | head -c 4 | od -An -c | tr -s ' ')
    note "r13 R8-2 planted at $PBK: $R82_DESC; stored value begins '$got'"
    [ -n "$R82_WHY" ] || cmp -s <(ec get "$PBK" --print-value-only 2>/dev/null | head -c "$(stat -c %s "$W/r82/pb-dup.bin")") "$W/r82/pb-dup.bin" \
      || R82_WHY="stored value differs from the planted bytes"
    [ -n "$R82_WHY" ] || { "$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name r82 --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || R82_WHY="snapshot failed"; }
    [ -n "$R82_WHY" ] || R82_SNAP=$(ls -1 "$K3S_DATA"/server/db/snapshots/r82* 2>/dev/null | head -n 1 || true)
    ec_val "/registry/f329r8.example.com/pbdups/$NS/p1" "$W/r82/p1.val" || note "r13b R8-2 fieldsV1: Pbdup p1 not readable for the kine copy"
  fi
fi
kc "$K3S_KC" delete crd pbdups.f329r8.example.com --ignore-not-found --wait=true --timeout=120s >>"$O/k3s-apply.log" 2>&1 \
  || { ec del "$PBK" >>"$O/etcdctl.err" 2>&1; ec del --prefix /registry/f329r8.example.com/ >>"$O/etcdctl.err" 2>&1; }
for _ in $(seq 1 30); do kc "$K3S_KC" get crd pbdups.f329r8.example.com >/dev/null 2>&1 || break; sleep 2; done
[ -z "$(ec get "$PBK" --keys-only 2>/dev/null)" ] || die "r82 CRD key could not be removed from the clean source"
# r13b A2-R8-2 (schema): a v1 CRD stored as PROTOBUF whose schema `example` (raw JSON, carried verbatim) repeats a member.
# Created through the K3s API with example {"spec":{"a":2,"b":1}} (stored as compact sorted JSON), read back as protobuf, and
# that exact JSON patched to {"spec":{"b":2,"b":1}} (the same length: no protobuf length changes). Snapshot r82s; removed again.
R82S_SNAP=""; R82S_WHY=""; R82S_DESC="?"
PBSK=/registry/apiextensions.k8s.io/customresourcedefinitions/pbschemas.f329r8.example.com
mkdir -p "$W/r82s"
if ! printf '{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"pbschemas.f329r8.example.com"},"spec":{"group":"f329r8.example.com","scope":"Namespaced","names":{"plural":"pbschemas","singular":"pbschema","kind":"Pbschema","listKind":"PbschemaList"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","x-kubernetes-preserve-unknown-fields":true,"example":{"spec":{"a":2,"b":1}}}}}]}}' \
     | kc "$K3S_KC" create -f - >>"$O/k3s-apply.log" 2>&1; then R82S_WHY="CRD create failed (k3s-apply.log)"
elif ! k3s_established pbschemas.f329r8.example.com >>"$O/k3s-apply.log" 2>&1; then R82S_WHY="CRD not Established"
else
  for _ in $(seq 1 20); do printf '{"apiVersion":"f329r8.example.com/v1","kind":"Pbschema","metadata":{"name":"s1","namespace":"%s"},"spec":{"a":1}}' "$NS" \
    | kc "$K3S_KC" create -f - >>"$O/k3s-apply.log" 2>&1 && break; sleep 2; done
  python3 -I - "$K3S_KC" "$W/r82s" <<'PY' >>"$O/r82s.err" 2>&1 || R82S_WHY="kubeconfig credentials not extractable"
import base64, os, re, sys
t = open(sys.argv[1]).read(); d = sys.argv[2]; os.makedirs(d, exist_ok=True)
for k, f in (("certificate-authority-data", "ca"), ("client-certificate-data", "crt"), ("client-key-data", "key")):
    open(os.path.join(d, f), "wb").write(base64.b64decode(re.search(k + r":\s*(\S+)", t).group(1)))
print(re.search(r"server:\s*(\S+)", t).group(1), file=open(os.path.join(d, "server"), "w"))
PY
  [ -n "$R82S_WHY" ] || curl -fsS --cacert "$W/r82s/ca" --cert "$W/r82s/crt" --key "$W/r82s/key" -H 'Accept: application/vnd.kubernetes.protobuf' \
    "$(cat "$W/r82s/server")/apis/apiextensions.k8s.io/v1/customresourcedefinitions/pbschemas.f329r8.example.com" -o "$W/r82s/pb.bin" 2>>"$O/r82s.err" \
    || R82S_WHY=${R82S_WHY:-"protobuf GET failed: $(tail -c 160 "$O/r82s.err" | tr '\n' ' ')"}
  if [ -z "$R82S_WHY" ]; then
    R82S_DESC=$(python3 -I -c 'import sys
b = open(sys.argv[1], "rb").read(); old, new = b"{\"spec\":{\"a\":2,\"b\":1}}", b"{\"spec\":{\"b\":2,\"b\":1}}"
assert b[:4] == b"k8s\x00", b[:8]
n = b.count(old)
if n != 1: raise SystemExit("the example JSON occurs %d times in the protobuf (want 1)" % n)
open(sys.argv[2], "wb").write(b.replace(old, new))
print("protobuf %d bytes; schema example %s -> %s" % (len(b), old.decode(), new.decode()))' "$W/r82s/pb.bin" "$W/r82s/pb-dup.bin" 2>>"$O/r82s.err") \
      || R82S_WHY="protobuf patch failed: $(tail -c 200 "$O/r82s.err" | tr '\n' ' ')"
  fi
  if [ -z "$R82S_WHY" ]; then
    ec put "$PBSK" <"$W/r82s/pb-dup.bin" >>"$O/etcdctl.err" 2>&1 || R82S_WHY="etcdctl put of the protobuf value failed"
    note "r13b R8-2 schema planted at $PBSK: $R82S_DESC"
    [ -n "$R82S_WHY" ] || { ec_val "$PBSK" "$W/r82s/stored.bin" && cmp -s "$W/r82s/stored.bin" "$W/r82s/pb-dup.bin"; } || R82S_WHY=${R82S_WHY:-"stored value differs from the planted bytes"}
    ec_val "/registry/f329r8.example.com/pbschemas/$NS/s1" "$W/r82s/s1.val" || note "r13b R8-2 schema: Pbschema s1 not readable for the kine copy"
    [ -n "$R82S_WHY" ] || { "$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name r82s --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || R82S_WHY="snapshot failed"; }
    [ -n "$R82S_WHY" ] || R82S_SNAP=$(ls -1 "$K3S_DATA"/server/db/snapshots/r82s* 2>/dev/null | head -n 1 || true)
  fi
fi
kc "$K3S_KC" delete crd pbschemas.f329r8.example.com --ignore-not-found --wait=true --timeout=120s >>"$O/k3s-apply.log" 2>&1 \
  || { ec del "$PBSK" >>"$O/etcdctl.err" 2>&1; ec del --prefix /registry/f329r8.example.com/pbschemas/ >>"$O/etcdctl.err" 2>&1; }
for _ in $(seq 1 30); do kc "$K3S_KC" get crd pbschemas.f329r8.example.com >/dev/null 2>&1 || break; sleep 2; done
[ -z "$(ec get "$PBSK" --keys-only 2>/dev/null)" ] || die "r82s CRD key could not be removed from the clean source"
# r13b A2-R5-1: a valid (pruning, Established) v1 CRD keyns.f329.example.com whose etcd key suffix is not exactly its name:
# kempty (empty suffix), kextra (keyns.f329.example.com/extra), kother (gizmos.f329.example.com); kok = the matching key
# (control); nouid = a CRD nouids.f329.example.com without metadata.uid under its own key ([F-329-A2-R8-1]). Each with a CR,
# one snapshot each, removed again. The value files are reused for the kine copies in [10].
declare -A R51_SNAP=() R51_WHY=() R51_KEY=() R51_CRK=()
r51_inject() { # kempty | kextra | kother | kok | nouid
  local k=$1 ck rk pl=keyns
  [ "$k" = nouid ] && pl=nouids
  case $k in
    kempty) ck=/registry/apiextensions.k8s.io/customresourcedefinitions/ ;;
    kextra) ck=/registry/apiextensions.k8s.io/customresourcedefinitions/keyns.f329.example.com/extra ;;
    kother) ck=/registry/apiextensions.k8s.io/customresourcedefinitions/gizmos.f329.example.com ;;
    *) ck=/registry/apiextensions.k8s.io/customresourcedefinitions/$pl.f329.example.com ;;
  esac
  rk=/registry/f329.example.com/$pl/$NS/${k}-1; R51_KEY[$k]=$ck; R51_CRK[$k]=$rk
  python3 -I - "$k" "$pl" "$NS" "$W/r51-$k.crd" "$W/r51-$k.cr" <<'PY' || { R51_WHY[$k]="value generation failed"; return; }
import json, sys
k, pl, ns, crdf, crf = sys.argv[1:6]
Kind = pl[:-1].capitalize()
names = {"plural": pl, "singular": pl[:-1], "kind": Kind, "listKind": Kind + "List"}
schema = {"type": "object", "properties": {"spec": {"type": "object", "properties": {"size": {"type": "integer"}}}}}
meta = {"name": pl + ".f329.example.com", "uid": "f329b000-0000-4000-8000-0000000051%02d" % len(k), "generation": 1,
        "creationTimestamp": "2026-12-15T00:00:00Z"}
if k == "nouid": meta.pop("uid")
crd = {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": meta,
       "spec": {"group": "f329.example.com", "scope": "Namespaced", "names": names, "conversion": {"strategy": "None"},
                "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": schema}}]},
       "status": {"acceptedNames": names, "storedVersions": ["v1"],
                  "conditions": [{"type": "NamesAccepted", "status": "True", "reason": "NoConflicts", "message": "",
                                  "lastTransitionTime": "2026-12-15T00:00:00Z"},
                                 {"type": "Established", "status": "True", "reason": "InitialNamesAccepted", "message": "",
                                  "lastTransitionTime": "2026-12-15T00:00:00Z"}]}}
open(crdf, "w").write(json.dumps(crd, separators=(",", ":")))
cr = {"apiVersion": "f329.example.com/v1", "kind": Kind,
      "metadata": {"name": k + "-1", "namespace": ns, "uid": "f329b000-0000-4000-8000-0000000052%02d" % len(k),
                   "creationTimestamp": "2026-12-15T00:00:00Z", "generation": 1}, "spec": {"size": 1}}
open(crf, "w").write(json.dumps(cr, separators=(",", ":")))
PY
  ec put "$ck" <"$W/r51-$k.crd" >>"$O/etcdctl.err" 2>&1 || { R51_WHY[$k]="etcdctl put of the CRD value failed"; }
  ec put "$rk" <"$W/r51-$k.cr" >>"$O/etcdctl.err" 2>&1 || R51_WHY[$k]=${R51_WHY[$k]:-"etcdctl put of the CR failed"}
  note "r13b $k: CRD $pl.f329.example.com planted at key '$ck', CR at $rk"
  if [ -z "${R51_WHY[$k]:-}" ]; then
    "$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name "r51-$k" --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || R51_WHY[$k]="snapshot failed"
    R51_SNAP[$k]=$(ls -1 "$K3S_DATA"/server/db/snapshots/r51-"$k"* 2>/dev/null | head -n 1 || true)
  fi
  ec del "$rk" >>"$O/etcdctl.err" 2>&1 || true; ec del "$ck" >>"$O/etcdctl.err" 2>&1 || true
  # K3s may have reacted to the planted definition: drop anything it wrote under the CRD's own name or group
  ec del "/registry/apiextensions.k8s.io/customresourcedefinitions/$pl.f329.example.com" >>"$O/etcdctl.err" 2>&1 || true
  ec del --prefix "/registry/f329.example.com/$pl/" >>"$O/etcdctl.err" 2>&1 || true
  sleep 2
  [ -z "$(ec get "$ck" --keys-only 2>/dev/null)" ] && [ -z "$(ec get "$rk" --keys-only 2>/dev/null)" ] \
    && [ -z "$(ec get "/registry/apiextensions.k8s.io/customresourcedefinitions/$pl.f329.example.com" --keys-only 2>/dev/null)" ] \
    || die "r51 $k keys could not be removed from the clean source"
}
for k in kempty kextra kother kok nouid; do r51_inject "$k"; done
BIG_SRC=$(bigvals "$K3S_KC"); note "bigints source (K3s API): $BIG_SRC"
DEC_SRC=$(decvals "$K3S_KC"); note "decimals source (K3s API, raw): $DEC_SRC"
STORED_SRC=$(stored bigints.f329big.example.com); note "K3s stores its own CRD (bigints) as: $STORED_SRC"

log "[3] record the source (K3s API), pre-cutover snapshot, stop K3s"
state_dump "$K3S_KC" "$O/src"
crdnames "$O/src/crds.json" >"$W/src-crds.txt"
note "source: $(wc -l <"$W/src-crds.txt") CRDs: $(tr '\n' ' ' <"$W/src-crds.txt")"
"$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name pre-cutover --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || die "pre-cutover snapshot"
PRE_SNAP=$(ls -1 "$K3S_DATA"/server/db/snapshots/pre-cutover* | head -n 1)
stop_k3s

log "[4] strict import (no --skip-rejects)"
irc=0; "$B/rustkube" migrate import-snapshot "$PRE_SNAP" --data-dir "$RK_DATA" -o json >"$O/import.json" 2>"$O/import.err" || irc=$?
IJ=$(lastjson "$O/import.json"); [ "$IJ" != "{}" ] || IJ=$(lastjson "$O/import.err")
read -r nrej ncrdrej ncrds nconv _ crdrej <<<"$(rej "$IJ")"
echo "CASE f329_rejects_reported_info INFO strict import rc=$irc: $nrej reject(s), $ncrdrej of them CRDs: ${crdrej:-none}; all rejects: $(python3 -I -c 'import json,sys; print("; ".join(x["key"] + ": " + x.get("reason","")[:60] for x in json.loads(sys.argv[1]).get("rejects") or [])[:600] or "none")' "$IJ")" | tee -a "$O/cases.txt"
why="migrate import-snapshot (no --skip-rejects) rc=$irc; report: crds=$ncrds converted_crds=$nconv rejected=$nrej (CRD rejects $ncrdrej${crdrej:+: $crdrej})"
if [ "$irc" = 0 ] && [ "$ncrdrej" = 0 ]; then case_line f329_import_strict_zero_crd_rejects PASS "$why"
else case_line f329_import_strict_zero_crd_rejects FAIL "$why; $(tail -c 300 "$O/import.err" | tr '\n' ' ')"; fi
FALLBACK=""
if [ "$irc" != 0 ]; then
  rm -rf "${RK_DATA:?}"
  "$B/rustkube" migrate import-snapshot "$PRE_SNAP" --data-dir "$RK_DATA" --skip-rejects -o json >"$O/import-skip-rejects.json" 2>&1 \
    || die "the --skip-rejects fallback import failed too: $(tail -c 300 "$O/import-skip-rejects.json")"
  FALLBACK=" [NOT COUNTING: served from a --skip-rejects fallback import after the strict import failed]"
  note "strict import failed (rc=$irc): the remaining served/round-trip cases run on a --skip-rejects import and cannot pass on their own"
fi

log "[5] case 3: the preserveUnknownFields=true CRD snapshot"
if [ -z "$PFU_SNAP" ]; then case_line f329_preserve_unknown_fields_mandatory_reject FAIL "setup: injection impossible: ${PFU_WHY:-no pfu snapshot}"
else
  prc=0; "$B/rustkube" migrate import-snapshot "$PFU_SNAP" --precheck -o json >"$O/pfu-precheck.json" 2>"$O/pfu-precheck.err" || prc=$?
  PJ=$(lastjson "$O/pfu-precheck.json"); [ "$PJ" != "{}" ] || PJ=$(lastjson "$O/pfu-precheck.err")
  src=0; "$B/rustkube" migrate import-snapshot "$PFU_SNAP" --data-dir "$W/pfu-data" --skip-rejects -o json >"$O/pfu-skip-rejects.json" 2>&1 || src=$?
  written=$(find "$W/pfu-data" -mindepth 1 2>/dev/null | head -n 3 | tr '\n' ' ' || true)
  pv=$(python3 -I -c 'import json, sys
r = json.loads(sys.argv[1]).get("rejects") or []
c = [x for x in r if "customresourcedefinitions/" in x.get("key", "")]
ok = len(c) == 1 and c[0]["key"].endswith("/legacies.f329.example.com") and c[0].get("mandatory") is True and "preserveUnknownFields" in c[0].get("reason", "")
print("ok" if ok else "bad", len(c), "; ".join(x["key"].rsplit("/", 1)[-1] + " mandatory=" + str(x.get("mandatory")) + ": " + x.get("reason", "")[:160] for x in c)[:600] or "no CRD reject")' "$PJ")
  read -r pok pn pdesc <<<"$pv"
  why="--precheck rc=$prc, CRD rejects $pn: $pdesc; --skip-rejects import rc=$src, written: ${written:-nothing}"
  if [ "$pok" = ok ] && [ "$prc" != 0 ] && [ "$src" != 0 ] && [ -z "$written" ]; then case_line f329_preserve_unknown_fields_mandatory_reject PASS "$why"
  else case_line f329_preserve_unknown_fields_mandatory_reject FAIL "$why (want exactly legacies.f329.example.com as a mandatory reject naming preserveUnknownFields; --skip-rejects refused, nothing written)"; fi
fi

log "[5b] bad CRD value snapshots: mandatory reject, --skip-rejects refused, nothing written"
declare -A BAD_CASE=([undec]=f329_undecodable_crd_mandatory_reject [empty]=f329_empty_crd_value_mandatory_reject [noopen]=f329_crd_value_missing_brace_mandatory_reject
  [badutf]=f329_r6_crd_key_invalid_utf8_exit6 [leased]=f329_r6_leased_crd_key_exit6 [dupmem]=f329_r11_crd_value_duplicate_json_member_exit6
  [fport]=f329_r11_crd_value_v1beta1_webhook_port_float_exit6)
for kind in undec empty noopen badutf leased dupmem fport; do
  cn=${BAD_CASE[$kind]}; snap=${BAD_SNAP[$kind]:-}
  if [ -z "$snap" ]; then case_line "$cn" FAIL "setup: ${BAD_WHY[$kind]:-no snapshot}"; continue; fi
  urc=0; "$B/rustkube" migrate import-snapshot "$snap" --precheck -o json >"$O/bad-$kind-precheck.json" 2>"$O/bad-$kind-precheck.err" || urc=$?
  UJ=$(lastjson "$O/bad-$kind-precheck.json"); [ "$UJ" != "{}" ] || UJ=$(lastjson "$O/bad-$kind-precheck.err")
  usr=0; "$B/rustkube" migrate import-snapshot "$snap" --data-dir "$W/bad-$kind-data" --skip-rejects -o json >"$O/bad-$kind-skip-rejects.json" 2>&1 || usr=$?
  uwritten=$(find "$W/bad-$kind-data" -mindepth 1 2>/dev/null | head -n 3 | tr '\n' ' ' || true)
  uv=$(python3 -I -c 'import json, sys
r = json.loads(sys.argv[1]).get("rejects") or []
c = [x for x in r if ("/" + sys.argv[2] + "s.f329.example.com") in x.get("key", "")]
ok = len(c) == 1 and c[0].get("mandatory") is True
print("ok" if ok else "bad", len(r), "; ".join(x.get("key", "?").rsplit("/", 2)[-2] + "/" + x.get("key", "?").rsplit("/", 1)[-1] + " mandatory=" + str(x.get("mandatory")) + ": " + x.get("reason", "")[:140] for x in r)[:600] or "no reject")' "$UJ" "$kind")
  read -r uok un udesc <<<"$uv"
  why="--precheck rc=$urc, rejects $un: $udesc; --skip-rejects import rc=$usr, written: ${uwritten:-nothing}; stderr: $(tail -c 160 "$O/bad-$kind-precheck.err" | tr '\n' ' ')"
  if [ "$kind" = badutf ] || [ "$kind" = leased ] || [ "$kind" = dupmem ] || [ "$kind" = fport ]; then
    upl=0; "$B/rustkube" migrate import-snapshot "$snap" --data-dir "$W/bad-$kind-plain" -o json >"$O/bad-$kind-plain.json" 2>&1 || upl=$?
    uwritten+=$(find "$W/bad-$kind-plain" -mindepth 1 2>/dev/null | head -n 3 | tr '\n' ' ' || true)
    why+="; plain import rc=$upl"
    [ "$upl" = 6 ] && [ "$usr" = 6 ] || uok=bad
  fi
  if [ "$uok" = ok ] && [ "$urc" != 0 ] && [ "$usr" != 0 ] && [ -z "$uwritten" ]; then case_line "$cn" PASS "$why"
  else case_line "$cn" FAIL "$why (want ${kind}s.f329.example.com as a mandatory reject; --skip-rejects refused, nothing written)"; fi
done
# r11 control for A2-R6-3: the same v1beta1 webhook CRD with an integer port 9443 is not rejected
if [ -n "${BAD_SNAP[iport]:-}" ]; then
  irc=0; "$B/rustkube" migrate import-snapshot "${BAD_SNAP[iport]}" --precheck -o json >"$O/bad-iport-precheck.json" 2>"$O/bad-iport-precheck.err" || irc=$?
  IPJ=$(lastjson "$O/bad-iport-precheck.json"); [ "$IPJ" != "{}" ] || IPJ=$(lastjson "$O/bad-iport-precheck.err")
  ipr=$(python3 -I -c 'import json, sys
r = json.loads(sys.argv[1]).get("rejects") or []
c = [x.get("reason", "")[:160] for x in r if "/iports.f329.example.com" in x.get("key", "")]
print(len(c), "; ".join(c) or "none")' "$IPJ" 2>/dev/null || echo "? unreadable")
  why="v1beta1 webhook-conversion CRD, service port 9443 (integer): --precheck rc=$irc, rejects naming iports: $ipr"
  if [ "${ipr%% *}" = 0 ]; then case_line f329_r11_crd_value_v1beta1_webhook_port_integer_control PASS "$why"; else case_line f329_r11_crd_value_v1beta1_webhook_port_integer_control FAIL "$why"; fi
else case_line f329_r11_crd_value_v1beta1_webhook_port_integer_control FAIL "setup: ${BAD_WHY[iport]:-no snapshot}"; fi
# r12 A2-R7-1: invalid full CRD names -> plain import and --skip-rejects both exit 6, nothing written
for k in emptypl longname; do
  [ "$k" = emptypl ] && cn=f329_r12_crd_empty_plural_name_exit6 || cn=f329_r12_crd_254_byte_name_exit6
  snap=${R71_SNAP[$k]:-}
  if [ -z "$snap" ]; then case_line "$cn" FAIL "setup: ${R71_WHY[$k]:-no snapshot}"; continue; fi
  prc=0; "$B/rustkube" migrate import-snapshot "$snap" --precheck -o json >"$O/r71-$k-precheck.json" 2>"$O/r71-$k-precheck.err" || prc=$?
  PJ=$(lastjson "$O/r71-$k-precheck.json"); [ "$PJ" != "{}" ] || PJ=$(lastjson "$O/r71-$k-precheck.err")
  rj=$(python3 -I -c 'import json, sys
r = json.loads(sys.argv[1]).get("rejects") or []
print("; ".join(x.get("key", "?")[-60:] + " mandatory=" + str(x.get("mandatory")) + ": " + x.get("reason", "")[:120] for x in r)[:500] or "none")' "$PJ" 2>/dev/null || echo "?")
  plr=0; "$B/rustkube" migrate import-snapshot "$snap" --data-dir "$W/r71-$k-plain" -o json >"$O/r71-$k-plain.json" 2>&1 || plr=$?
  skr=0; "$B/rustkube" migrate import-snapshot "$snap" --data-dir "$W/r71-$k-skip" --skip-rejects -o json >"$O/r71-$k-skip.json" 2>&1 || skr=$?
  wr=$(find "$W/r71-$k-plain" "$W/r71-$k-skip" -mindepth 1 2>/dev/null | head -n 3 | tr '\n' ' ' || true)
  pl=longs; [ "$k" = emptypl ] && pl=""
  why="CRD named '$(cut -c1-40 <<<"${R71_NAME[$k]}")...' (${#R71_NAME[$k]} bytes; plural '$pl'): plain import rc=$plr, --skip-rejects rc=$skr, written: ${wr:-nothing}; --precheck rc=$prc rejects: $rj"
  if [ "$plr" = 6 ] && [ "$skr" = 6 ] && [ -z "$wr" ]; then case_line "$cn" PASS "$why"
  else case_line "$cn" FAIL "$why (want exit 6 with and without --skip-rejects, nothing published)"; fi
done
# r13 A2-R8-1 / A2-R8-2 / A2-R5-1 (all counted): snapshot sources -> mandatory reject, exit 6 in every mode, no target
r8snap() { # tag snap why cn crd-name-fragment kind(count|info) desc
  local k=$1 snap=$2 swhy=$3 cn=$4 frag=$5 mode=$6 desc=$7
  if [ -z "$snap" ]; then
    if [ "$mode" = info ]; then case_line "${cn}_info" INFO "NOT_COVERED setup: ${swhy:-no snapshot}"; else case_line "$cn" FAIL "setup: ${swhy:-no snapshot}"; fi
    return; fi
  local prc=0 psr=0 plr=0 skr=0 PJ rj wr ok=no
  "$B/rustkube" migrate import-snapshot "$snap" --precheck -o json >"$O/$k-precheck.json" 2>"$O/$k-precheck.err" || prc=$?
  PJ=$(lastjson "$O/$k-precheck.json"); [ "$PJ" != "{}" ] || PJ=$(lastjson "$O/$k-precheck.err")
  "$B/rustkube" migrate import-snapshot "$snap" --precheck --skip-rejects -o json >"$O/$k-precheck-skip.json" 2>&1 || psr=$?
  "$B/rustkube" migrate import-snapshot "$snap" --data-dir "$W/$k-plain" -o json >"$O/$k-plain.json" 2>&1 || plr=$?
  "$B/rustkube" migrate import-snapshot "$snap" --data-dir "$W/$k-skip" --skip-rejects -o json >"$O/$k-skip.json" 2>&1 || skr=$?
  wr=$(find "$W/$k-plain" "$W/$k-skip" -mindepth 1 2>/dev/null | head -n 3 | tr '\n' ' ' || true)
  rj=$(python3 -I -c 'import json, sys
r = json.loads(sys.argv[1]).get("rejects") or []
f = sys.argv[2]; hit = (lambda k: k == f[1:]) if f.startswith("=") else (lambda k: f in k)
m = [x for x in r if hit(x.get("key", "")) and x.get("mandatory") is True]
print("ok" if m else "bad", "; ".join(x.get("key", "?").rsplit("/", 1)[-1] + " mandatory=" + str(x.get("mandatory")) + ": " + x.get("reason", "")[:140] for x in r)[:500] or "none")' "$PJ" "$frag" 2>/dev/null || echo "bad ?")
  [ "$prc" = 6 ] && [ "$psr" = 6 ] && [ "$plr" = 6 ] && [ "$skr" = 6 ] && [ "${rj%% *}" = ok ] && [ -z "$wr" ] && ok=yes
  local why="$desc: --precheck rc=$prc (rejects: ${rj#* }), --precheck --skip-rejects rc=$psr, import rc=$plr, import --skip-rejects rc=$skr, written: ${wr:-nothing}"
  if [ "$mode" = info ]; then [ "$ok" = yes ] && case_line "${cn}_info" INFO "$why (would-be PASS)" || case_line "${cn}_info" INFO "$why (would-be FAIL; want exit 6 everywhere, a mandatory reject naming $frag, nothing written)"
  elif [ "$ok" = yes ]; then case_line "$cn" PASS "$why"
  else case_line "$cn" FAIL "$why (want exit 6 in precheck / precheck --skip-rejects / import / import --skip-rejects with a mandatory reject naming $frag, nothing written)"; fi
}
r8snap r81 "$R81_SNAP" "$R81_WHY" f329_r13_snapshot_listkind_pending_rename_exit6 oldies.f329r8.example.com count \
  "K3s etcd snapshot: CRD oldies.f329r8 with spec.names.listKind OldieCollection but status.acceptedNames.listKind OldieList (K3s spec/accepted/reason: $R81_NAMES) + an Oldie CR + unrelated objects"
r8snap r82 "$R82_SNAP" "$R82_WHY" f329_r13_etcd_protobuf_crd_fieldsv1_duplicate_exit6 pbdups.f329r8.example.com count \
  "K3s etcd snapshot: v1 CRD pbdups.f329r8 stored as protobuf whose managedFields fieldsV1 repeats f:spec ($R82_DESC) + a Pbdup CR"
r8snap r82s "$R82S_SNAP" "$R82S_WHY" f329_r13_etcd_protobuf_crd_schema_duplicate_exit6 pbschemas.f329r8.example.com count \
  "K3s etcd snapshot: v1 CRD pbschemas.f329r8 stored as protobuf whose schema example repeats b ($R82S_DESC) + a Pbschema CR"
# r13b A2-R5-1 (etcd): a CRD key that does not name exactly its definition; A2-R8-1: a CRD without metadata.uid
r8snap r51-kempty "${R51_SNAP[kempty]:-}" "${R51_WHY[kempty]:-}" f329_r13_etcd_crd_key_empty_exit6 "=${R51_KEY[kempty]}" count \
  "K3s etcd snapshot: valid v1 CRD keyns.f329.example.com stored under the EMPTY key suffix '${R51_KEY[kempty]}' + its CR + every other K3s object"
r8snap r51-kextra "${R51_SNAP[kextra]:-}" "${R51_WHY[kextra]:-}" f329_r13_etcd_crd_key_extra_segment_exit6 keyns.f329.example.com/extra count \
  "K3s etcd snapshot: valid v1 CRD keyns.f329.example.com stored under '${R51_KEY[kextra]}' (an extra path segment) + its CR + every other K3s object"
r8snap r51-kother "${R51_SNAP[kother]:-}" "${R51_WHY[kother]:-}" f329_r13_etcd_crd_key_other_name_exit6 gizmos.f329.example.com count \
  "K3s etcd snapshot: valid v1 CRD keyns.f329.example.com stored under '${R51_KEY[kother]}' (another name) + its CR + every other K3s object"
r8snap r51-nouid "${R51_SNAP[nouid]:-}" "${R51_WHY[nouid]:-}" f329_r13_etcd_crd_missing_uid_exit6 nouids.f329.example.com count \
  "K3s etcd snapshot: v1 CRD nouids.f329.example.com without metadata.uid under its own key + its CR + every other K3s object"
# control: the same keyns definition under its matching key is not what any reject names
if [ -n "${R51_SNAP[kok]:-}" ]; then
  krc=0; "$B/rustkube" migrate import-snapshot "${R51_SNAP[kok]}" --precheck -o json >"$O/r51-kok-precheck.json" 2>"$O/r51-kok-precheck.err" || krc=$?
  KJ=$(lastjson "$O/r51-kok-precheck.json"); [ "$KJ" != "{}" ] || KJ=$(lastjson "$O/r51-kok-precheck.err")
  kr=$(python3 -I -c 'import json, sys
r = json.loads(sys.argv[1]).get("rejects") or []
c = [x.get("key", "?")[-48:] + ": " + x.get("reason", "")[:120] for x in r if "keyns" in x.get("key", "")]
print(len(c), "; ".join(c) or "none")' "$KJ" 2>/dev/null || echo "? unreadable")
  why="valid v1 CRD keyns.f329.example.com under its matching key + its CR: --precheck rc=$krc, rejects naming keyns: $kr"
  if [ "${kr%% *}" = 0 ]; then case_line f329_r13_etcd_crd_key_matching_control PASS "$why"; else case_line f329_r13_etcd_crd_key_matching_control FAIL "$why"; fi
else case_line f329_r13_etcd_crd_key_matching_control FAIL "setup: ${R51_WHY[kok]:-no snapshot}"; fi

log "[6] serve on RustKube (server, no agent) and kubectl get"
# K3s defaults: the imported Service ClusterIPs live in 10.43.0.0/16 (RustKube refuses to serve them outside --service-cidr)
printf 'data-dir: %s\nbind-addr: 127.0.0.1:16443\ndisable-agent: true\nservice-cidr: 10.43.0.0/16\n' "$RK_DATA" >"$W/rk-config.yaml"
"$B/rustkube" server --config "$W/rk-config.yaml" >"$O/rk.log" 2>&1 & RK_PID=$!
SEL='\.(k3s\.cattle\.io|helm\.cattle\.io|gateway\.networking\.k8s\.io|f329\.example\.com)$'
if wait_api "$RK_KC" "RustKube" "$RK_PID"; then
  state_dump "$RK_KC" "$O/rk" "$W/src-crds.txt"
  c2=$(cmpstate "$O/src" "$O/rk" '.' '^$'); echo "$c2" >"$O/cmp-rk.json"
  v=$(verdict "$c2" counts)
  [ "${v%% *}" = OK ] && [ -z "$FALLBACK" ] && case_line f329_crd_cr_counts_equal PASS "$v" || case_line f329_crd_cr_counts_equal FAIL "$v$FALLBACK"
  c4=$(cmpstate "$O/src" "$O/rk" "$SEL" '^$'); echo "$c4" >"$O/cmp-rk-served.json"
  v=$(verdict "$c4" names)
  [ "${v%% *}" = OK ] && [ -z "$FALLBACK" ] && case_line f329_served_kubectl_get PASS "$v" || case_line f329_served_kubectl_get FAIL "$v$FALLBACK"
  BIG_RK=$(bigvals "$RK_KC"); DEC_RK=$(decvals "$RK_KC")
  # r9 (F-329-A2-2): a CRD created natively (v1) on RustKube after the import, with a CR; exported below
  kc "$RK_KC" apply -f - >>"$O/rk-apply.log" 2>&1 <<'EOF' || note "natives CRD not created on RustKube (rk-apply.log)"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: decimals.f329nat.example.com}
spec:
  group: f329nat.example.com
  scope: Namespaced
  names: {plural: decimals, singular: decimal, kind: Decimal, listKind: DecimalList}
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              x: {type: number, minimum: 3.7e-22, maximum: 0.30000000000000004, default: 0.1}
EOF
  kc "$RK_KC" wait --for=condition=Established --timeout=120s crd/decimals.f329nat.example.com >/dev/null 2>&1 || note "natives CRD not Established on RustKube"
  for _ in $(seq 1 20); do printf '{"apiVersion":"f329nat.example.com/v1","kind":"Decimal","metadata":{"name":"d1","namespace":"%s"},"spec":{"x":0.1}}' "$NS" \
    | kc "$RK_KC" create -f - >>"$O/rk-apply.log" 2>&1 && break; sleep 2; done
  NAT_RK=$(decvals "$RK_KC" f329nat.example.com decimals)
else
  case_line f329_crd_cr_counts_equal FAIL "RustKube never served the import: $(tail -c 300 "$O/rk.log" | tr '\n' ' ')$FALLBACK"
  case_line f329_served_kubectl_get FAIL "RustKube never served the import$FALLBACK"
fi
kill "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=

log "[7] export -> K3s cluster-reset restore -> K3s serves the same CRDs and CRs"
xwhy=""
"$B/rustkube" ctl snapshot save "$W/fence.rksnap" --data-dir "$RK_DATA" -o json >"$O/save.json" 2>&1 || xwhy="ctl snapshot save: $(tail -c 200 "$O/save.json")"
if [ -z "$xwhy" ]; then
  REV=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["header"]["head_rev"])' "$(lastjson "$O/save.json")" 2>/dev/null || echo "")
  "$B/rustkube" migrate export-snapshot "$W/fence.rksnap" --fence-rev "$REV" --out "$W/k3s-rollback.db" --target-provider identity \
    --k3s-bootstrap-from "$PRE_SNAP" -o json >"$O/export.json" 2>&1 || xwhy="export-snapshot: $(tail -c 300 "$O/export.json" | tr '\n' ' ')"
fi
[ -n "$xwhy" ] || "$B/rustkube" migrate verify-export "$W/k3s-rollback.db" -o json >"$O/verify-export.json" 2>&1 || xwhy="verify-export: $(tail -c 300 "$O/verify-export.json" | tr '\n' ' ')"
if [ -z "$xwhy" ]; then
  "$K3S" server "${K3S_COMMON[@]}" --cluster-reset --cluster-reset-restore-path "$W/k3s-rollback.db" >"$O/k3s-reset.log" 2>&1 || xwhy="k3s cluster-reset: $(tail -c 300 "$O/k3s-reset.log" | tr '\n' ' ')"
fi
if [ -z "$xwhy" ]; then
  "$K3S" server --write-kubeconfig "$K3S_KC" "${K3S_COMMON[@]}" >>"$O/k3s-2.log" 2>&1 & K3S_PID=$!
  wait_api "$K3S_KC" "K3s (after restore)" "$K3S_PID" || xwhy="K3s never served after the restore: $(tail -c 300 "$O/k3s-2.log" | tr '\n' ' ')"
fi
if [ -z "$xwhy" ]; then
  sleep 10; state_dump "$K3S_KC" "$O/k3s-after" "$W/src-crds.txt"
  c5=$(cmpstate "$O/src" "$O/k3s-after" '.' '^etcdsnapshotfiles\.'); echo "$c5" >"$O/cmp-k3s-after.json"
  v=$(verdict "$c5" names)
  [ "${v%% *}" = OK ] && [ -z "$FALLBACK" ] && case_line f329_export_k3s_restore_roundtrip PASS "$v" || case_line f329_export_k3s_restore_roundtrip FAIL "$v$FALLBACK"
  BIG_K3=$(bigvals "$K3S_KC"); DEC_K3=$(decvals "$K3S_KC"); NAT_K3=$(decvals "$K3S_KC" f329nat.example.com decimals)
  NAT_EST=$(kc "$K3S_KC" get crd decimals.f329nat.example.com -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null || true)
  STORED_NAT=$(stored decimals.f329nat.example.com); STORED_BIG=$(stored bigints.f329big.example.com)
else case_line f329_export_k3s_restore_roundtrip FAIL "$xwhy$FALLBACK"; fi
why="K3s source: ${BIG_SRC:-?}; RustKube after the strict import: ${BIG_RK:-not served}; K3s after the export restore: ${BIG_K3:-not served}"
if [ "${BIG_SRC:-}" = "default=9007199254740993 cr=9007199254740993" ] && [ "${BIG_RK:-}" = "$BIG_SRC" ] && [ "${BIG_K3:-}" = "$BIG_SRC" ] && [ -z "$FALLBACK" ]; then
  case_line f329_bigint_exact_import_export PASS "$why"
else case_line f329_bigint_exact_import_export FAIL "$why (want default and CR exactly 9007199254740993 on the source and on both)$FALLBACK"; fi
DWANT="min=3.7E-22 max=0.30000000000000004 default=0.1 cr=0.1"
why="K3s source: ${DEC_SRC:-?}; RustKube after the strict import: ${DEC_RK:-not served}; K3s after the export restore: ${DEC_K3:-not served} (want $DWANT everywhere)"
if [ "${DEC_SRC:-}" = "$DWANT" ] && [ "${DEC_RK:-}" = "$DWANT" ] && [ "${DEC_K3:-}" = "$DWANT" ] && [ -z "$FALLBACK" ]; then case_line f329_r9_decimal_bounds_default_exact PASS "$why"
else case_line f329_r9_decimal_bounds_default_exact FAIL "$why$FALLBACK"; fi
why="native v1 CRD decimals.f329nat.example.com created on RustKube: served there as ${NAT_RK:-?}; after export + K3s restore: Established '${NAT_EST:-}', served ${NAT_K3:-not served}; stored in K3s etcd as '${STORED_NAT:-?}'; K3s's own CRD stored as '${STORED_SRC:-?}' (source) / '${STORED_BIG:-?}' (after the restore)"
if [ "${NAT_EST:-}" = True ] && [ "${NAT_K3:-}" = "$DWANT" ] && [ "${NAT_RK:-}" = "$DWANT" ] && [ -n "${STORED_SRC:-}" ] && [ "${STORED_SRC%% *}" != "?" ] \
   && [ "${STORED_NAT%% *}" = "${STORED_SRC%% *}" ] && [ "${STORED_NAT#* }" = "${STORED_SRC#* }" ] && [ -z "$FALLBACK" ]; then
  case_line f329_r9_native_v1_crd_exports_as_upstream_stores PASS "$why"
else case_line f329_r9_native_v1_crd_exports_as_upstream_stores FAIL "$why (want the same apiVersion and key layout as K3s's own stored CRD, Established, exact values)$FALLBACK"; fi
stop_k3s

log "[8] r4 case: export/rollback of a CRD that fails export validation (uppercase metadata.generateName, name kept)"
XA=$W/xa-data; XO=$W/xa-out; xawhy=""
rm -rf "${XA:?}" "${XO:?}"; mkdir -p "$XO"
if [ -n "$FALLBACK" ] || [ ! -d "$RK_DATA" ]; then xawhy="no strict import to start from"; else cp -a "$RK_DATA" "$XA"; fi
if [ -z "$xawhy" ]; then
  printf 'data-dir: %s
bind-addr: 127.0.0.1:16443
disable-agent: true
service-cidr: 10.43.0.0/16
' "$XA" >"$W/rk-xa.yaml"
  "$B/rustkube" server --config "$W/rk-xa.yaml" >"$O/rk-xa.log" 2>&1 & RK_PID=$!
  if wait_api "$RK_KC" "RustKube (export-refusal copy)" "$RK_PID"; then
    kc "$RK_KC" get crd widgets.f329.example.com -o json >"$O/xa-crd.json" 2>&1
    python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d["metadata"]["generateName"]="Upper-Widget-"; json.dump(d, open(sys.argv[2], "w"))' "$O/xa-crd.json" "$W/xa-crd-put.json" 2>>"$O/xa.err"
    xr=0; xo=$(kc "$RK_KC" replace -f "$W/xa-crd-put.json" 2>&1) || xr=$?
    gn=$(kc "$RK_KC" get crd widgets.f329.example.com -o 'jsonpath={.metadata.generateName}' 2>/dev/null)
    ncr=$(kc "$RK_KC" get widgets.f329.example.com -A --no-headers 2>/dev/null | grep -c . || true)
    kc "$RK_KC" create configmap f329-xa-unrelated -n "$NS" --from-literal=k=v >/dev/null 2>&1 || true
    note "export-refusal copy: PUT widgets with generateName Upper-Widget- rc=$xr ($(tr '
' ' ' <<<"$xo" | cut -c1-160)); stored generateName '$gn'; dependent widgets $ncr"
    [ "$gn" = Upper-Widget- ] || xawhy="the API refused to store the uppercase generateName (rc=$xr: $(tr '
' ' ' <<<"$xo" | cut -c1-160)); the export path cannot be reached this way"
  else xawhy="RustKube did not serve the copy: $(tail -c 200 "$O/rk-xa.log" | tr '
' ' ')"; fi
  kill "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=
fi
if [ -z "$xawhy" ]; then
  if "$B/rustkube" ctl snapshot save "$W/xa.rksnap" --data-dir "$XA" -o json >"$O/xa-save.json" 2>&1; then
    XREV=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["header"]["head_rev"])' "$(lastjson "$O/xa-save.json")" 2>/dev/null || echo "")
    xrc=0; "$B/rustkube" migrate export-snapshot "$W/xa.rksnap" --fence-rev "$XREV" --out "$XO/k3s-rollback.db" --target-provider identity       --k3s-bootstrap-from "$PRE_SNAP" --skip-rejects -o json >"$O/xa-export.json" 2>"$O/xa-export.err" || xrc=$?
    xleft=$(find "$XO" -mindepth 1 2>/dev/null | head -n 5 | tr '
' ' ' || true)
    XJ=$(lastjson "$O/xa-export.json"); [ "$XJ" != "{}" ] || XJ=$(lastjson "$O/xa-export.err")
    xrej=$(python3 -I -c 'import json,sys; r=json.loads(sys.argv[1]).get("rejects") or []; print("; ".join(x.get("key","?").rsplit("/",1)[-1] + " mandatory=" + str(x.get("mandatory")) + ": " + x.get("reason","")[:120] for x in r)[:400] or "none")' "$XJ" 2>/dev/null || echo "?")
    why="export --skip-rejects rc=$xrc (want 6); left in the output dir: ${xleft:-nothing}; rejects: $xrej; stderr: $(tail -c 200 "$O/xa-export.err" | tr '
' ' ')"
    if [ "$xrc" = 6 ] && [ -z "$xleft" ]; then case_line f329_export_invalid_crd_refused_no_output PASS "$why"
    else case_line f329_export_invalid_crd_refused_no_output FAIL "$why (want exit 6, no snapshot or manifest written)"; fi
  else case_line f329_export_invalid_crd_refused_no_output FAIL "setup: ctl snapshot save of the copy failed: $(tail -c 200 "$O/xa-save.json" | tr '
' ' ')"; fi
else case_line f329_export_invalid_crd_refused_no_output FAIL "setup: $xawhy"; fi
log "[8b] r12 A2-R7-3: export of a CRD whose stored JSON repeats a member (schema default object, created through the API)"
XB=$W/xb; XBO=$W/xb-out; xbwhy=""; rm -rf "${XB:?}" "${XBO:?}"; mkdir -p "$XBO"
if [ -n "$FALLBACK" ] || [ ! -d "$RK_DATA" ]; then xbwhy="no strict import to start from"; else cp -a "$RK_DATA" "$XB"; fi
DUPSEEN=no
if [ -z "$xbwhy" ]; then
  printf 'data-dir: %s\nbind-addr: 127.0.0.1:16443\ndisable-agent: true\nservice-cidr: 10.43.0.0/16\n' "$XB" >"$W/rk-xb.yaml"
  "$B/rustkube" server --config "$W/rk-xb.yaml" >"$O/rk-xb.log" 2>&1 & RK_PID=$!
  if wait_api "$RK_KC" "RustKube (repeated-member export copy)" "$RK_PID"; then
    printf '%s' '{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"dupdefs.f329x.example.com"},"spec":{"group":"f329x.example.com","scope":"Namespaced","names":{"plural":"dupdefs","singular":"dupdef","kind":"Dupdef","listKind":"DupdefList"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{"spec":{"type":"object","properties":{"cfg":{"type":"object","x-kubernetes-preserve-unknown-fields":true,"default":{"rkdup":1,"rkdup":2}}}}}}}}]}}' >"$W/xb-crd.json"
    xbr=0; xbo=$(kc "$RK_KC" create --raw '/apis/apiextensions.k8s.io/v1/customresourcedefinitions?fieldValidation=Ignore' -f "$W/xb-crd.json" 2>&1) || xbr=$?
    served=$(kc "$RK_KC" get --raw /apis/apiextensions.k8s.io/v1/customresourcedefinitions/dupdefs.f329x.example.com 2>&1 || true)
    nd=$(grep -o '"rkdup"' <<<"$served" | wc -l)
    [ "$nd" -ge 2 ] && DUPSEEN=yes
    note "r12 R7-3 copy: raw POST (fieldValidation=Ignore) rc=$xbr ($(tr '\n' ' ' <<<"$xbo" | cut -c1-140)); served CRD carries rkdup $nd time(s)"
    [ "$xbr" = 0 ] || xbwhy="the API refused the CRD with a repeated default member (rc=$xbr: $(tr '\n' ' ' <<<"$xbo" | cut -c1-160))"
  else xbwhy="RustKube did not serve the copy: $(tail -c 200 "$O/rk-xb.log" | tr '\n' ' ')"; fi
  kill "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=
fi
if [ -z "$xbwhy" ]; then
  if "$B/rustkube" ctl snapshot save "$W/xb.rksnap" --data-dir "$XB" -o json >"$O/xb-save.json" 2>&1; then
    XBREV=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["header"]["head_rev"])' "$(lastjson "$O/xb-save.json")" 2>/dev/null || echo "")
    xbrc=0; "$B/rustkube" migrate export-snapshot "$W/xb.rksnap" --fence-rev "$XBREV" --out "$XBO/k3s-rollback.db" --target-provider identity --k3s-bootstrap-from "$PRE_SNAP" --skip-rejects -o json >"$O/xb-export.json" 2>"$O/xb-export.err" || xbrc=$?
    xbleft=$(find "$XBO" -mindepth 1 2>/dev/null | head -n 5 | tr '\n' ' ' || true)
    why="CRD dupdefs.f329x.example.com with schema default {rkdup:1, rkdup:2}, repeated member visible when served: $DUPSEEN; export --skip-rejects rc=$xbrc (want 6), left in the output dir: ${xbleft:-nothing}; stderr: $(tail -c 200 "$O/xb-export.err" | tr '\n' ' ')"
    if [ "$xbrc" = 6 ] && [ -z "$xbleft" ]; then case_line f329_r12_export_crd_repeated_member_exit6 PASS "$why"
    elif [ "$DUPSEEN" = no ]; then case_line f329_r12_export_crd_repeated_member_info INFO "[F-329-A2-R7-3] NOT_COVERED: the API normalized the repeated member before storing (unreachable through the binary): $why"
    else case_line f329_r12_export_crd_repeated_member_exit6 FAIL "$why (want exit 6, no snapshot or manifest written)"; fi
  else case_line f329_r12_export_crd_repeated_member_exit6 FAIL "setup: ctl snapshot save of the copy failed: $(tail -c 200 "$O/xb-save.json" | tr '\n' ' ')"; fi
else case_line f329_r12_export_crd_repeated_member_info INFO "[F-329-A2-R7-3] NOT_COVERED: $xbwhy"; fi
log "[8c] r13 A2-R7-3 reachable on every side: a fixture every head imports (the strict import, else its --skip-rejects fallback), a clean export control, then the repeated-member CRD export"
XC=$W/xc; XCO=$W/xc-out; XCC=$W/xc-ctl; xcwhy=""; rm -rf "${XC:?}" "${XCO:?}" "${XCC:?}"; mkdir -p "$XCO" "$XCC"
XCBASE="strict import"; [ -n "$FALLBACK" ] && XCBASE="--skip-rejects fallback import (the strict import failed on this head)"
[ -d "$RK_DATA" ] && cp -a "$RK_DATA" "$XC" || xcwhy="no imported data dir"
xcexp() { # snap out-dir json-prefix -> rc
  local rv rc=0
  rv=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["header"]["head_rev"])' "$(lastjson "$O/$3-save.json")" 2>/dev/null || echo "")
  "$B/rustkube" migrate export-snapshot "$1" --fence-rev "$rv" --out "$2/k3s-rollback.db" --target-provider identity --k3s-bootstrap-from "$PRE_SNAP" \
    --skip-rejects -o json >"$O/$3-export.json" 2>"$O/$3-export.err" || rc=$?
  echo "$rc"; }
printf '%s' '{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"dupdefs.f329x.example.com"},"spec":{"group":"f329x.example.com","scope":"Namespaced","names":{"plural":"dupdefs","singular":"dupdef","kind":"Dupdef","listKind":"DupdefList"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{"spec":{"type":"object","properties":{"cfg":{"type":"object","x-kubernetes-preserve-unknown-fields":true,"default":{"rkdup":1,"rkdup":2}}}}}}}}]}}' >"$W/xc-crd.json"
XCCRC="-"
if [ -z "$xcwhy" ]; then
  if "$B/rustkube" ctl snapshot save "$W/xc-ctl.rksnap" --data-dir "$XC" -o json >"$O/xc-ctl-save.json" 2>&1; then
    XCCRC=$(xcexp "$W/xc-ctl.rksnap" "$XCC" xc-ctl)
    [ "$XCCRC" = 0 ] || xcwhy="the clean control export of the fixture failed (rc=$XCCRC: $(tail -c 200 "$O/xc-ctl-export.json" | tr '\n' ' '))"
  else xcwhy="ctl snapshot save of the fixture failed: $(tail -c 200 "$O/xc-ctl-save.json" | tr '\n' ' ')"; fi
fi
XDUP=no
if [ -z "$xcwhy" ]; then
  printf 'data-dir: %s\nbind-addr: 127.0.0.1:16443\ndisable-agent: true\nservice-cidr: 10.43.0.0/16\n' "$XC" >"$W/rk-xc.yaml"
  "$B/rustkube" server --config "$W/rk-xc.yaml" >"$O/rk-xc.log" 2>&1 & RK_PID=$!
  if wait_api "$RK_KC" "RustKube (r13 R7-3 fixture)" "$RK_PID"; then
    xcr=0; xco=$(kc "$RK_KC" create --raw '/apis/apiextensions.k8s.io/v1/customresourcedefinitions?fieldValidation=Ignore' -f "$W/xc-crd.json" 2>&1) || xcr=$?
    nd=$(kc "$RK_KC" get --raw /apis/apiextensions.k8s.io/v1/customresourcedefinitions/dupdefs.f329x.example.com 2>&1 | grep -o '"rkdup"' | wc -l)
    [ "$nd" -ge 2 ] && XDUP=yes
    note "r13 R7-3 fixture ($XCBASE): raw POST rc=$xcr ($(tr '\n' ' ' <<<"$xco" | cut -c1-120)); served CRD carries rkdup $nd time(s); control export rc=$XCCRC"
    [ "$xcr" = 0 ] || xcwhy="the API refused the CRD with a repeated default member (rc=$xcr: $(tr '\n' ' ' <<<"$xco" | cut -c1-160))"
  else xcwhy="RustKube did not serve the fixture: $(tail -c 200 "$O/rk-xc.log" | tr '\n' ' ')"; fi
  kill "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=
fi
if [ -z "$xcwhy" ]; then
  if "$B/rustkube" ctl snapshot save "$W/xc.rksnap" --data-dir "$XC" -o json >"$O/xc-save.json" 2>&1; then
    xcrc=$(xcexp "$W/xc.rksnap" "$XCO" xc)
    xcleft=$(find "$XCO" -mindepth 1 2>/dev/null | head -n 5 | tr '\n' ' ' || true)
    why="fixture: $XCBASE; clean control export rc=$XCCRC; + CRD dupdefs.f329x with schema default {rkdup:1, rkdup:2} (repeated when served: $XDUP): export --skip-rejects rc=$xcrc (want 6), left: ${xcleft:-nothing}; $(tail -c 200 "$O/xc-export.json" | tr '\n' ' ')"
    if [ "$xcrc" = 6 ] && [ -z "$xcleft" ]; then case_line f329_r13_export_crd_repeated_member_fixture_exit6 PASS "$why"
    else case_line f329_r13_export_crd_repeated_member_fixture_exit6 FAIL "$why (want exit 6, nothing written; the control proves the fixture itself exports)"; fi
  else case_line f329_r13_export_crd_repeated_member_fixture_exit6 FAIL "setup: ctl snapshot save after the CRD failed: $(tail -c 200 "$O/xc-save.json" | tr '\n' ' ')"; fi
else case_line f329_r13_export_crd_repeated_member_fixture_exit6 FAIL "setup: $xcwhy"; fi

log "[8d] r13 A2-R8-5: the literal marker-key example survives the bundle import when served"
R85D=$W/r5-dd-r85-marker-plain; r85why=""; r85ex="?"
if [ -d "$R85D" ]; then
  printf 'data-dir: %s\nbind-addr: 127.0.0.1:16443\ndisable-agent: true\nservice-cidr: 10.43.0.0/16\n' "$R85D" >"$W/rk-r85.yaml"
  "$B/rustkube" server --config "$W/rk-r85.yaml" >"$O/rk-r85.log" 2>&1 & RK_PID=$!
  if wait_api "$R85D/admin.kubeconfig" "RustKube (r13 R8-5 bundle)" "$RK_PID"; then
    kc "$R85D/admin.kubeconfig" get --raw /apis/apiextensions.k8s.io/v1/customresourcedefinitions/gadgets.f329b.example.com >"$O/r85-crd.json" 2>&1 || true
    r85ex=$(python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1])); e = d["spec"]["versions"][0]["schema"]["openAPIV3Schema"].get("example")
print("preserved" if e == {"\x00rk-migrate:repeated-members": 1} else "changed:" + json.dumps(e)[:120])' "$O/r85-crd.json" 2>/dev/null || echo "unreadable: $(head -c 160 "$O/r85-crd.json" | tr '\n' ' ')")
  else r85why="RustKube did not serve the R8-5 import: $(tail -c 200 "$O/rk-r85.log" | tr '\n' ' ')"; fi
  kill "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=
else r85why="no R8-5 import to serve (the plain bundle import did not publish)"; fi
why="served CRD gadgets.f329b example: ${r85why:-$r85ex}"
if [ "$r85ex" = preserved ]; then case_line f329_r13_bundle_crd_literal_marker_key_preserved PASS "$why"
else case_line f329_r13_bundle_crd_literal_marker_key_preserved FAIL "$why (want the example object back byte-equal)"; fi
log "[9] r15 CRD-availability legs carried from the integrity pair (coordinator 2026-12-14: COUNTED here, POS = F-329 r11)"
# imp15 <case> <src> [import args...] -> R15RC, R15J, R15SAME, R15CREATED, R15REJ ("<key>=<mandatory>;...")
imp15() { local c=$1 src=$2 dd=$W/dd-$1; shift 2
  local before; before=$(sha256sum "$src" | cut -c1-64)
  R15RC=0; "$B/rustkube" migrate import-snapshot "$src" --data-dir "$dd" "$@" --unsafe-allow-volatile -o json >"$O/$c.json" 2>"$O/$c.err" || R15RC=$?
  R15J=$(lastjson "$O/$c.json"); [ "$R15J" != "{}" ] || R15J=$(lastjson "$O/$c.err")
  [ "$(sha256sum "$src" | cut -c1-64)" = "$before" ] && R15SAME=yes || R15SAME=no
  [ -e "$dd" ] && R15CREATED=yes || R15CREATED=no
  R15REJ=$(python3 -I -c 'import json, sys
d = json.loads(sys.argv[1])
r = d.get("rejects") or (d.get("error") or {}).get("rejects") or []
print(";".join("{}={}".format(x.get("key", "?"), x.get("mandatory")) for x in r) or "none")' "$R15J" 2>/dev/null || echo "?"); }
emsg15() { python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); e = d.get("error") or {}
print((str(e.get("kind", "")) + ": " + str(e.get("message", "")))[:260].replace("\n", " "))' "$R15J" 2>/dev/null || echo "?"; }
rescount15() { python3 -I -c 'import json, sys; print(json.loads(sys.argv[1]).get("resources", {}).get(sys.argv[2], 0))' "$R15J" "$1" 2>/dev/null || echo "?"; }
haskey15() { python3 -I -c 'import json, sys; print("yes" if sys.argv[2] in json.dumps(json.loads(sys.argv[1])) else "no")' "$R15J" "$1" 2>/dev/null || echo "?"; }
# serve_uid15 <data-dir> <port> <resource> <ns> <name> -> "<state> <uid|none>" from a throwaway server on an imported data dir
serve_uid15() { local dd=$1 port=$2 kcf=$1/admin.kubeconfig st="no readyz" u=""
  printf 'data-dir: %s\nbind-addr: 127.0.0.1:%s\ndisable-agent: true\nservice-cidr: 10.43.0.0/16\n' "$dd" "$port" >"$W/rk-r15-$port.yaml"
  "$B/rustkube" server --config "$W/rk-r15-$port.yaml" >"$O/serve-$port.log" 2>&1 & RK_PID=$!
  for _ in $(seq 1 120); do [ -s "$kcf" ] && "$K3S" kubectl --kubeconfig "$kcf" --request-timeout=5s get --raw /readyz >/dev/null 2>&1 && { st=ready; break; }; sleep 1; done
  for _ in $(seq 1 60); do u=$("$K3S" kubectl --kubeconfig "$kcf" --request-timeout=5s get "$3" "$5" -n "$4" -o 'jsonpath={.metadata.uid}' 2>/dev/null) && [ -n "$u" ] && break; sleep 1; done
  "$K3S" kubectl --kubeconfig "$kcf" --request-timeout=5s get crd -o name >"$O/serve-$port-crds.txt" 2>&1 || true
  kill "$RK_PID" 2>/dev/null || true; for _ in $(seq 1 30); do kill -0 "$RK_PID" 2>/dev/null || break; sleep 1; done; kill -9 "$RK_PID" 2>/dev/null || true; wait "$RK_PID" 2>/dev/null || true; RK_PID=
  echo "$st ${u:-none}"; }
# (a) an Established real-cluster CRD (acceptedNames = spec names, shortNames/categories, a decimal schema bound) + one CR,
# snapshotted from a fresh K3s in embedded-etcd mode (server only); K3s stores the CRD as apiextensions v1beta1 JSON
R15D=/var/lib/rk-f329-r15; R15_KC=$W/k3s-r15.yaml; rm -rf "${R15D:?}"; R15WHY=""; SN_R15=""; CRATE_UID=""; R15_NAMES="?"
"$K3S" server --cluster-init --disable-agent --write-kubeconfig "$R15_KC" --data-dir "$R15D" --disable "servicelb,metrics-server,traefik" \
  >>"$O/k3s-r15.log" 2>&1 & K3S_PID=$!
if ! wait_api "$R15_KC" "K3s (r15 etcd)" "$K3S_PID"; then R15WHY="K3s (r15 etcd) never served: $(tail -c 200 "$O/k3s-r15.log" | tr '\n' ' ')"
elif ! kc "$R15_KC" apply -f - >>"$O/k3s-r15.log" 2>&1 <<'YAML'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: crates.r15.example.com}
spec:
  group: r15.example.com
  scope: Namespaced
  names: {plural: crates, singular: crate, kind: Crate, listKind: CrateList, shortNames: [crt], categories: [r15]}
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec: {type: object, properties: {size: {type: number, minimum: 3.7e-22}}}
YAML
then R15WHY="r15 CRD apply failed"
elif ! kc "$R15_KC" wait --for condition=established --timeout=90s crd/crates.r15.example.com >>"$O/k3s-r15.log" 2>&1; then R15WHY="r15 CRD never Established"
else
  for _ in $(seq 1 30); do kc "$R15_KC" apply -f - >>"$O/k3s-r15.log" 2>&1 <<'YAML' && break; sleep 2; done
apiVersion: r15.example.com/v1
kind: Crate
metadata: {name: c1, namespace: default}
spec: {size: 2.5}
YAML
  CRATE_UID=$(kc "$R15_KC" get crates.r15.example.com c1 -n default -o jsonpath='{.metadata.uid}' 2>/dev/null || true)
  R15_NAMES=$(kc "$R15_KC" get crd crates.r15.example.com -o json | python3 -I -c 'import json, sys
c = json.load(sys.stdin); s = c["spec"]["names"]; a = c["status"]["acceptedNames"]
print("acceptedNames==spec.names" if s == a else "DIFFER spec=%s accepted=%s" % (json.dumps(s), json.dumps(a)))' 2>&1 || echo "?")
  if [ -z "$CRATE_UID" ]; then R15WHY="r15 Crate default/c1 has no uid"
  elif "$K3S" etcd-snapshot save --data-dir "$R15D" --name r15crd --etcd-snapshot-compress=false >>"$O/k3s-r15.log" 2>&1; then
    SN_R15=$(ls -1 "$R15D"/server/db/snapshots/r15crd* 2>/dev/null | head -n 1); [ -n "$SN_R15" ] || R15WHY="r15 snapshot file missing"
  else R15WHY="r15 etcd-snapshot save failed"; fi
fi
note "r15 premise: K3s CRD crates.r15.example.com, $R15_NAMES, Crate default/c1 uid ${CRATE_UID:-none}, snapshot ${SN_R15:-none}${R15WHY:+; setup: $R15WHY}"
stop_k3s
# (b) RC16FA-03-B staging: a REAL healthy SQLite rollback tail. K3s in its default kine/SQLite mode (no --cluster-init,
# server only), stopped; then on its state.db: a committed write followed by a large transaction whose dirty pages SPILL into
# the WAL (commit size 0) and is ROLLED BACK, copied while that connection is open (so nothing checkpoints them)
SQ_DATA=/var/lib/rk-f329-sqlite; rm -rf "${SQ_DATA:?}"; SQ_KC=$W/k3s-sqlite.yaml
"$K3S" server --disable-agent --write-kubeconfig "$SQ_KC" --data-dir "$SQ_DATA" --disable "servicelb,metrics-server,traefik" \
  >>"$O/k3s-sqlite.log" 2>&1 & K3S_PID=$!
sqok=no
for _ in $(seq 1 240); do kill -0 "$K3S_PID" 2>/dev/null || break
  [ -s "$SQ_KC" ] && "$K3S" kubectl --kubeconfig "$SQ_KC" --request-timeout=5s create configmap -n default r15-sq --from-literal=k=v >/dev/null 2>&1 && { sqok=yes; break; }; sleep 1; done
sleep 5; stop_k3s
rm -rf "${W:?}/sq-tail" "${W:?}/sq-ctl"; mkdir -p "$W/sq-tail" "$W/sq-ctl"
SQP=$(python3 -I - "$SQ_DATA/server/db/state.db" "$W/sq-tail" "$W/sq-ctl" <<'PY' 2>&1
import os, shutil, sqlite3, struct, sys
db, tail, ctl = sys.argv[1:4]
c = sqlite3.connect(db, isolation_level=None)
c.execute("PRAGMA journal_mode=WAL")
c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
c.execute("PRAGMA wal_autocheckpoint=0")
c.execute("PRAGMA cache_size=8")
c.execute("UPDATE kine SET name = name WHERE id = (SELECT max(id) FROM kine)")
committed = os.path.getsize(db + "-wal")
c.execute("BEGIN")
for i in range(4000):
    c.execute("INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value) VALUES (?,1,0,0,0,0,?,?)",
              ("/registry/rk-spill/%d" % i, b"x" * 2000, b""))
spilled = os.path.getsize(db + "-wal")
c.execute("ROLLBACK")
for f in ("", "-wal"):
    shutil.copyfile(db + f, os.path.join(tail, "state.db" + f)); shutil.copyfile(db + f, os.path.join(ctl, "state.db" + f))
w = open(os.path.join(tail, "state.db-wal"), "rb").read()
ps = struct.unpack(">I", w[8:12])[0]; salts = w[16:24]; frames = []
for off in range(32, len(w) - 24 - ps + 1, 24 + ps):
    pg, size = struct.unpack(">II", w[off:off + 8]); frames.append((size, w[off + 8:off + 16] == salts))
last = max((i for i, (s, _) in enumerate(frames) if s), default=-1)
tailn = sum(1 for s, same in frames[last + 1:] if same and s == 0)
print("wal bytes committed=%d after-spill=%d frames=%d last-commit-frame=%d same-salt-uncommitted-tail=%d" % (committed, spilled, len(frames), last, tailn), flush=True)
os._exit(0)
PY
) || true
note "r15 03-B premise: K3s sqlite up+configmap: $sqok; $SQP"
if [ "$sqok" != yes ] || ! grep -q 'same-salt-uncommitted-tail=[1-9]' <<<"$SQP" || ! grep -q 'last-commit-frame=[0-9]' <<<"$SQP"; then
  case_line r15_03b_real_sqlite_rollback_tail_checkpoint_hint_exit4_info INFO "NOT_COVERED: no committed WAL with a spilled rolled-back tail could be staged ($SQP)"
  case_line r15_03b_checkpointed_copy_control_imported FAIL "setup: the K3s sqlite state could not be staged (K3s up+configmap: $sqok; $SQP)"
else
  wb=$(sha256sum "$W/sq-tail/state.db-wal" | cut -c1-64)
  imp15 r15-03b "$W/sq-tail/state.db"
  wsame=no; [ "$(sha256sum "$W/sq-tail/state.db-wal" | cut -c1-64)" = "$wb" ] && wsame=yes
  hint=no; grep -q 'PRAGMA wal_checkpoint(TRUNCATE)' <<<"$R15J" && hint=yes
  ekind=$(python3 -I -c 'import json, sys; print((json.loads(sys.argv[1]).get("error") or {}).get("kind", ""))' "$R15J" 2>/dev/null || echo "?")
  case_line r15_03b_real_sqlite_rollback_tail_checkpoint_hint_exit4_info INFO "[RC16FA-03-B] (proven on the integrity pair; reference only here) real K3s state.db + WAL with a spilled rolled-back tail: rc=$R15RC (integrity wants 4), error kind '$ekind', checkpoint hint: $hint, db unchanged $R15SAME, wal unchanged $wsame, data dir created $R15CREATED"
  # COUNTED control: follow the hint on a copy (checkpoint TRUNCATE drops the uncommitted tail), then import; the stock K3s
  # sqlite state holds its v1beta1-stored CRDs, so a head without the F-329 conversion refuses it
  ck=$(python3 -I -c 'import sqlite3, sys
c = sqlite3.connect(sys.argv[1]); print(c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()); c.close()' "$W/sq-ctl/state.db" 2>&1) || true
  imp15 r15-03b-ctl "$W/sq-ctl/state.db"
  k=$(haskey15 r15-sq)
  why="real K3s sqlite state.db after PRAGMA wal_checkpoint(TRUNCATE) ($ck): rc=$R15RC (want 0), data dir created $R15CREATED, report names configmap r15-sq: $k, rejects ${R15REJ:0:200}, error $(emsg15)"
  if [ "$R15RC" = 0 ] && [ "$R15CREATED" = yes ]; then case_line r15_03b_checkpointed_copy_control_imported PASS "$why"; else case_line r15_03b_checkpointed_copy_control_imported FAIL "$why"; fi
fi
# (c) COUNTED availability: the Established K3s CRD + Crate imports (--skip-rejects as on the integrity pair) and is served
if [ -z "$SN_R15" ]; then case_line r15_k3s_established_crd_imports_and_serves FAIL "setup: $R15WHY"
else
  imp15 r15-crd "$SN_R15" --skip-rejects
  crej=$(tr ';' '\n' <<<"$R15REJ" | grep -c 'crates' || true); cn=$(rescount15 crates.r15.example.com)
  read -r cst cuid < <(if [ "$R15RC" = 0 ] && [ "$R15CREATED" = yes ]; then serve_uid15 "$W/dd-r15-crd" 16452 crates.r15.example.com default c1; else echo "not-started none"; fi)
  why="K3s etcd snapshot with Established CRD crates.r15.example.com ($R15_NAMES) + Crate default/c1, --skip-rejects: rc=$R15RC (want 0), rejects naming crates: $crej, report resources[crates.r15.example.com]=$cn, reopened server $cst, served uid $cuid (want $CRATE_UID), served CRDs: $(grep -c customresourcedefinition "$O/serve-16452-crds.txt" 2>/dev/null || echo 0); all rejects ${R15REJ:0:200}; error $(emsg15)"
  if [ "$R15RC" = 0 ] && [ "$crej" = 0 ] && [ "$cuid" = "$CRATE_UID" ]; then case_line r15_k3s_established_crd_imports_and_serves PASS "$why"; else case_line r15_k3s_established_crd_imports_and_serves FAIL "$why"; fi
  imp15 r15-crd-strict "$SN_R15"
  note "r15 availability, strict (no --skip-rejects) reference: rc=$R15RC, rejects ${R15REJ:0:300}, error $(emsg15)"
fi
log "[10] r13b kine (K3s SQLite) reader: the same refusals in a real K3s kine state.db (both skip settings)"
# Base: the K3s kine/SQLite state staged in [9](b) after PRAGMA wal_checkpoint(TRUNCATE) (its control imports on POS). Each
# case copies it and INSERTs the planted rows the way kine writes a create (created=1, create_revision=0, prev_revision=0,
# lease 0), checkpoints and closes, so no WAL frame is left. The values are the exact bytes planted in etcd in [2b].
KINE_BASE=$W/sq-ctl/state.db
# kine_case <tag> <case> <reject-key-fragment> <description> <premise-why> <key> <file> [<key> <file> ...]
#   the first row (the CRD) is required; later rows (its CR) are added when their file exists
kine_case() { local tag=$1 cn=$2 frag=$3 desc=$4 pwhy=$5 db=$W/kine-$1/state.db kw="" kd; shift 5
  if [ -n "$pwhy" ]; then case_line "$cn" FAIL "setup: $pwhy"; return; fi
  if [ ! -s "$KINE_BASE" ]; then case_line "$cn" FAIL "setup: no clean K3s kine state.db (the [9](b) sqlite staging failed)"; return; fi
  rm -rf "${W:?}/kine-$tag"; mkdir -p "$W/kine-$tag"
  kd=$(python3 -I - "$KINE_BASE" "$db" "$@" <<'PY' 2>&1
import os, shutil, sqlite3, sys
base, out, rows = sys.argv[1], sys.argv[2], sys.argv[3:]
shutil.copyfile(base, out)
if os.path.exists(base + "-wal") and os.path.getsize(base + "-wal"):
    shutil.copyfile(base + "-wal", out + "-wal")
c = sqlite3.connect(out, isolation_level=None)
c.execute("BEGIN")
done = []
for i in range(0, len(rows), 2):
    key, f = rows[i], rows[i + 1]
    if not (os.path.exists(f) and os.path.getsize(f)):
        if i == 0: raise SystemExit("the CRD value file %s is missing" % f)
        done.append("(no %s)" % key.rsplit("/", 1)[-1]); continue
    v = open(f, "rb").read()
    c.execute("INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value) "
              "VALUES (?, 1, 0, 0, 0, 0, ?, ?)", (key, v, b""))
    done.append("%s (%d bytes, id %d)" % (key, len(v), c.execute("SELECT max(id) FROM kine").fetchone()[0]))
c.execute("COMMIT")
ck = c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
c.close()
for x in ("-wal", "-shm"):
    if os.path.exists(out + x):
        if x == "-wal" and os.path.getsize(out + x): raise SystemExit("WAL frames left after the checkpoint %s" % (ck,))
        os.remove(out + x)
print("rows: " + "; ".join(done))
PY
) || kw="kine copy failed: $(tail -c 200 <<<"$kd" | tr '\n' ' ')"
  if [ -n "$kw" ]; then case_line "$cn" FAIL "setup: $kw"; return; fi
  note "r13b kine $tag: $kd"
  r8snap "k-$tag" "$db" "" "$cn" "$frag" count "K3s kine state.db: $desc"
}
CRDK=/registry/apiextensions.k8s.io/customresourcedefinitions
# A2-R5-1: the key-naming refusals through the kine reader
kine_case kempty f329_r13_kine_crd_key_empty_exit6 "=${R51_KEY[kempty]:-$CRDK/}" \
  "valid v1 CRD keyns.f329.example.com under the EMPTY key suffix + its CR + the stock K3s objects" "${R51_WHY[kempty]:-}" \
  "${R51_KEY[kempty]:-$CRDK/}" "$W/r51-kempty.crd" "${R51_CRK[kempty]:-/registry/f329.example.com/keyns/$NS/kempty-1}" "$W/r51-kempty.cr"
kine_case kextra f329_r13_kine_crd_key_extra_segment_exit6 keyns.f329.example.com/extra \
  "valid v1 CRD keyns.f329.example.com under $CRDK/keyns.f329.example.com/extra + its CR + the stock K3s objects" "${R51_WHY[kextra]:-}" \
  "$CRDK/keyns.f329.example.com/extra" "$W/r51-kextra.crd" "/registry/f329.example.com/keyns/$NS/kextra-1" "$W/r51-kextra.cr"
kine_case kother f329_r13_kine_crd_key_other_name_exit6 gizmos.f329.example.com \
  "valid v1 CRD keyns.f329.example.com under $CRDK/gizmos.f329.example.com + its CR + the stock K3s objects" "${R51_WHY[kother]:-}" \
  "$CRDK/gizmos.f329.example.com" "$W/r51-kother.crd" "/registry/f329.example.com/keyns/$NS/kother-1" "$W/r51-kother.cr"
# A2-R8-1: every Planner::crd failure is mandatory (no metadata.uid; a pending listKind rename kept by K3s)
kine_case nouid f329_r13_kine_crd_missing_uid_exit6 nouids.f329.example.com \
  "v1 CRD nouids.f329.example.com without metadata.uid + its CR + the stock K3s objects" "${R51_WHY[nouid]:-}" \
  "$CRDK/nouids.f329.example.com" "$W/r51-nouid.crd" "/registry/f329.example.com/nouids/$NS/nouid-1" "$W/r51-nouid.cr"
r81w=""; [ -n "$R81_SNAP" ] || r81w="the [2b] K3s listKind premise did not hold: ${R81_WHY:-no snapshot}"
kine_case r81 f329_r13_kine_listkind_pending_rename_exit6 oldies.f329r8.example.com \
  "the exact K3s-stored CRD oldies.f329r8 (spec.names.listKind OldieCollection, status.acceptedNames.listKind OldieList: $R81_NAMES), others.f329r8 and the Oldie CR + the stock K3s objects" "$r81w" \
  "$CRDK/oldies.f329r8.example.com" "$W/r81-oldies.val" "$CRDK/others.f329r8.example.com" "$W/r81-others.val" "/registry/f329r8.example.com/oldies/$NS/o1" "$W/r81-o1.val"
# A2-R8-2: protobuf CRD values with a repeated raw-JSON member (fieldsV1; schema example)
kine_case r82 f329_r13_kine_protobuf_crd_fieldsv1_duplicate_exit6 pbdups.f329r8.example.com \
  "v1 CRD pbdups.f329r8 as protobuf whose managedFields fieldsV1 repeats f:spec ($R82_DESC) + a Pbdup CR + the stock K3s objects" "${R82_WHY:-}" \
  "$PBK" "$W/r82/pb-dup.bin" "/registry/f329r8.example.com/pbdups/$NS/p1" "$W/r82/p1.val"
kine_case r82s f329_r13_kine_protobuf_crd_schema_duplicate_exit6 pbschemas.f329r8.example.com \
  "v1 CRD pbschemas.f329r8 as protobuf whose schema example repeats b ($R82S_DESC) + a Pbschema CR + the stock K3s objects" "${R82S_WHY:-}" \
  "$PBSK" "$W/r82s/pb-dup.bin" "/registry/f329r8.example.com/pbschemas/$NS/s1" "$W/r82s/s1.val"
# snapshot duplicates are mandatory (exit 6) in kine too: the r11 dupmem JSON value (spec.scope twice)
kine_case dupmem f329_r13_kine_crd_value_duplicate_json_member_exit6 dupmems.f329.example.com \
  "v1 CRD JSON value dupmems.f329.example.com whose spec repeats scope + its CR + the stock K3s objects" "${BAD_WHY[dupmem]:-}" \
  "$CRDK/dupmems.f329.example.com" "$W/bad-dupmem.crd" "/registry/f329.example.com/dupmems/$NS/dupmem-1" "$W/bad-dupmem.cr"
log "done: $(grep -c ' PASS' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL' "$O/cases.txt" || true) FAIL"
exit 0
