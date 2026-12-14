#!/usr/bin/env bash
# migrate-integrity r10 held cases (coordinator 2026-12-14, after audit2 CHANGES REQUIRED on r9c), release binary only:
#   proof.sh <bin-dir> <out-dir>      (as root, on ONE GitHub-hosted runner; never a homelab)
# Every import: `rustkube migrate import-snapshot <src> --data-dir <fresh> [--format bundle] --unsafe-allow-volatile -o json`.
# A refusal must leave the source byte-identical and create no data dir.
# (a) typed Lists whose items carry no kind/apiVersion (what an API server returns for a typed list), next to a valid
#     sibling: exit 6 with --skip-rejects too, the item's key a MANDATORY reject
#       r10a_apiservicelist_kindless_item      [Namespace, APIServiceList{remote item without kind/apiVersion, valid
#                                              automanaged local sibling}]  -> 6, reject apiservices/v1beta1.kindless...
#       r10a_resourceclaimlist_kindless_item   [Namespace, ResourceClaimList{claim without kind/apiVersion}] -> 6,
#                                              reject resourceclaims/demo/gpu
# (b) one APIService name twice, managed-local and remote, both orders: exit 6 (plain and --skip-rejects)
#       r10b_apiservice_dup_local_then_remote / r10b_apiservice_dup_remote_then_local
# (c) a real K3s v1.37.2 embedded-etcd snapshot (metrics-server, servicelb and traefik disabled) with one APIService
#     key changed by etcdctl, imported with --skip-rejects: exit 6 and that key a MANDATORY reject
#       r10c_apiservice_remote_key_with_lease  a REMOTE v1beta1.metrics.k8s.io (spec.service set) put under a 3600 s
#                                              lease (coordinator re-rule 2026-12-14); INFO NOT_COVERED if the lease
#                                              is gone right after the snapshot
#       r10c_v1apps_leased_skipped_control     the automanaged v1.apps value re-put unchanged under a lease: a
#                                              managed local is SKIPPED leased or not -> exit 0, v1.apps in
#                                              skipped_keys (managed-local reason), not rejected, and its K3s uid not
#                                              in the target store files (a test ConfigMap's uid there = positive control)
#       r10c_apiservice_unreadable_value       garbage bytes at apiservices/v1.garbage.example.com
#       r10c_control_clean_snapshot            the same cluster unchanged, --skip-rejects --dry-run: exit 0 and no
#                                              APIService reject (shows (c) is caused by the lease / the bytes)
# r11 (coordinator 2026-12-14, audit2 on r10):
#   r11a_crd_list_kindless_items_imported      [Namespace, CRD widgets.r11.example.com (listKind WidgetList), WidgetList
#                                              whose items have no apiVersion/kind] -> exit 0, both Widgets imported
#                                              (inferred from the List type), no reject
#   r11a_crd_list_holding_configmap_exit3      the same WidgetList holding a ConfigMap item -> exit 3, nothing written
#   r11b_apiservicelist_nested_configmap_exit3 APIServiceList with items [[<ConfigMap>]] -> exit 3, no target
#   r11c_apiservice_key_percent_slash          K3s snapshot with an APIService key+value named v1.apps%2Fextra
#                                              (--skip-rejects) -> exit 6, that key a MANDATORY reject
#   r11c_apiservice_key_nul                    the same with a NUL in the name (v1.apps<NUL>extra; put through the etcd
#                                              JSON gateway) -> exit 6, a MANDATORY reject of that key
# r12 (coordinator 2026-12-14, audit2 on r11a efbf2d5b4; bundles, plain and --skip-rejects):
#   r12a_crd_list_conflicting_item_kind_exit3  WidgetList holding a Gadget (same group) item -> exit 3
#   r12a_crd_list_nested_array_exit3           WidgetList with items [[Widget]] -> exit 3
#   r12b_two_crds_same_kind_{widgets_then_gizmos,gizmos_then_widgets}_exit3
#                                              two CRDs in one group, same kind Widget, listKinds WidgetList and
#                                              GizmoList (both orders) + a GizmoList CR + an unrelated ConfigMap -> exit 3,
#                                              nothing installed
#   r12c_crd_listkind_no_kind_nested_configmap_exit3
#                                              CRD with names.listKind ThingyList and no kind, a ThingyList holding a
#                                              ConfigMap, an unrelated ConfigMap -> exit 3, nothing installed
#   r12d_bundle_local_apiservice_{percent_slash,nul}
#                                              a bundled automanaged local APIService named v1.apps%2Fextra /
#                                              v1.apps<NUL>extra -> exit 6, that key a MANDATORY reject
# r13 (coordinator 2026-12-14, audit2 on r12a b8b2da189; bundles; each refusal = exit 3 with no data dir):
#   r13l_rbac_group_crd_kind_role_untyped_item_exit3[_skip_rejects]  a CRD in rbac.authorization.k8s.io whose kind is
#                                              Role (L1 listKind RkRoleList, L2 listKind RoleList) and a collection
#                                              holding an UNTYPED item: both variants exit 3
#   r13m_clash_second_crd_no_scope_{widgets_then_gizmos,gizmos_then_widgets}_exit3_skip_rejects  the r12b clash
#                                              fixture with spec.scope removed from the SECOND CRD, --skip-rejects
#   r13m_clash_second_crd_no_plural_{...}_exit3_skip_rejects  the same with names.plural removed instead (r13a)
#   r13o_generic_list_bad_apiversion_nested_exit3[_skip_rejects]  a generic List with apiVersion v2 (O1), with no
#                                              apiVersion (O2) and apiVersion null (O3), items [[ConfigMap]]: all exit 3
# r13a ledger tags (coordinator 2026-12-14): L/M/N/O -> [RC16FA-04-L/M/N/O]; every earlier case is [parity]
# r14 (coordinator 2026-12-14, audit2 on r13a efa7b2dc; bundles):
#   r14p_crd_dup_name_diff_{uid,min}_{a_then_b,b_then_a}_exit3  [RC16FA-04-P] two copies of one CRD name, different uid / a
#                                              different schema minimum (same uid), both orders: exit 3, nothing written
#   r14p_crd_dup_identical_copy_control_imported  [parity] control: two identical copies import (exit 0)
#   r14q_crd_listkind_integer_exit3_{plain,skip_rejects,dry_run,skip_rejects_dry_run}  [RC16FA-04-Q] spec.names.listKind 7
#   r13n_crd_acceptednames_listkind_list_raw_list_imported  (counted POSITIVE) CRD baskets.example.com, spec listKind
#                                              BasketCollection, status.acceptedNames.listKind "List", plus a raw
#                                              example.com/v1 List holding a typed Basket demo/c: exit 0, the report
#                                              names .../example.com/baskets/demo/c, no reject, and a throwaway server on
#                                              the imported dir serves baskets demo/c with the SAME uid
# (d) the offline snapshot dir swapped during the read: NOT run here (no reliable timing window from outside the
#     process); the worker's deterministic test covers it (NOTE line).
# Exit 0 once cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -euo pipefail
B=$1; O=$2
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=.github/mig-r10-proof/params.env
. "$HERE/params.env"
mkdir -p "$O"; : >"$O/cases.txt"
W=/var/lib/rk-migr10w; rm -rf "${W:?}" /var/lib/rancher/k3s; mkdir -p "$W/b"; chmod 0700 "$W"
K3S=/usr/local/bin/k3s; K3S_DATA=/var/lib/rancher/k3s; K3S_KC=$W/k3s.yaml; NODE=$(hostname)
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
# audit2 ledger ids (user rule 2026-12-14): filled in when the coordinator confirms the r13 head; untagged counted cases read [parity]
declare -A TAG=()
for sfx in "" _skip_rejects; do
  TAG[r13l_rbac_group_crd_kind_role_untyped_item_exit3$sfx]="[RC16FA-04-L]"
  TAG[r13o_generic_list_bad_apiversion_nested_exit3$sfx]="[RC16FA-04-O]"
done
for o in widgets_then_gizmos gizmos_then_widgets; do
  TAG[r13m_clash_second_crd_no_scope_${o}_exit3_skip_rejects]="[RC16FA-04-M]"
  TAG[r13m_clash_second_crd_no_plural_${o}_exit3_skip_rejects]="[RC16FA-04-M]"
done
TAG[r13n_crd_acceptednames_listkind_list_raw_list_imported]="[RC16FA-04-N]"
for v in uid min; do for o in a_then_b b_then_a; do TAG[r14p_crd_dup_name_diff_${v}_${o}_exit3]="[RC16FA-04-P]"; done; done
for m in plain skip_rejects dry_run skip_rejects_dry_run; do TAG[r14q_crd_listkind_integer_exit3_$m]="[RC16FA-04-Q]"; done
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
K3S_PID=; N_PID=
cleanup() { rc=$?; set +e; [ -n "$K3S_PID" ] && kill "$K3S_PID" 2>/dev/null; [ -n "$N_PID" ] && kill "$N_PID" 2>/dev/null; wait 2>/dev/null; exit $rc; }
trap cleanup EXIT
kc() { "$K3S" kubectl --kubeconfig "$K3S_KC" --request-timeout=30s "$@"; }
lastjson() { python3 -I -c 'import json, sys
t = open(sys.argv[1]).read()
for i in [i for i, ch in enumerate(t) if ch == "{"]:
    try: d, _ = json.JSONDecoder().raw_decode(t[i:]); print(json.dumps(d)); sys.exit()
    except ValueError: continue
print("{}")' "$1"; }
# imp <case> <src> <want-key-suffix> [import args...] -> sets IRC, IJ, ISAME, ICREATED, IREJ ("<key>=<mandatory>;...")
imp() { local c=$1 src=$2 dd=$W/dd-$1; shift 3
  local before; before=$(sha256sum "$src" | cut -c1-64)
  IRC=0; "$B/rustkube" migrate import-snapshot "$src" --data-dir "$dd" "$@" --unsafe-allow-volatile -o json >"$O/$c.json" 2>"$O/$c.err" || IRC=$?
  IJ=$(lastjson "$O/$c.json"); [ "$IJ" != "{}" ] || IJ=$(lastjson "$O/$c.err")
  [ "$(sha256sum "$src" | cut -c1-64)" = "$before" ] && ISAME=yes || ISAME=no
  [ -e "$dd" ] && ICREATED=yes || ICREATED=no
  IREJ=$(python3 -I -c 'import json, sys
d = json.loads(sys.argv[1])
r = d.get("rejects") or (d.get("error") or {}).get("rejects") or []
print(";".join("{}={}".format(x.get("key", "?"), x.get("mandatory")) for x in r) or "none")' "$IJ" 2>/dev/null || echo "?"); }
emsg() { python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); e = d.get("error") or {}
print((str(e.get("kind", "")) + ": " + str(e.get("message", "")))[:260].replace("\n", " "))' "$IJ" 2>/dev/null || echo "?"; }
# verdict: exit 6, the key a mandatory reject, source unchanged, nothing created
want6() { local c=$1 key=$2 what=$3
  local has=no; case ";$IREJ;" in *";$key=True;"*) has=yes ;; esac
  local why; why="$what: rc=$IRC, mandatory reject of $key: $has, source unchanged: $ISAME, data dir created: $ICREATED; rejects: ${IREJ:0:400}; error: $(emsg)"
  if [ "$IRC" = 6 ] && [ "$has" = yes ] && [ "$ISAME" = yes ] && [ "$ICREATED" = no ]; then case_line "$c" PASS "$why"; else case_line "$c" FAIL "$why"; fi; }

log "[0] $(sha256sum "$B/rustkube" | cut -c1-64) rustkube"
log "[a][b] bundles"
python3 -I - "$W/b" <<'PY'
import json, os, sys
d = sys.argv[1]
ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "demo", "uid": "d0000000-0000-4000-8000-000000000001",
      "resourceVersion": "10", "creationTimestamp": "2026-01-02T03:04:05Z"}, "spec": {"finalizers": ["kubernetes"]},
      "status": {"phase": "Active"}}
def remote(name, group, rv):
    return {"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
            "metadata": {"name": name, "uid": f"c2000000-0000-4000-8000-0000000000{rv}", "resourceVersion": rv,
                         "creationTimestamp": "2026-01-02T03:04:05Z"},
            "spec": {"group": group, "version": "v1beta1", "groupPriorityMinimum": 100, "versionPriority": 100,
                     "insecureSkipTLSVerify": True, "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443}}}
def local(name, group, version, rv):
    return {"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
            "metadata": {"name": name, "uid": f"c2000000-0000-4000-8000-0000000000{rv}", "resourceVersion": rv,
                         "creationTimestamp": "2026-01-02T03:04:05Z",
                         "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"}},
            "spec": {"group": group, "version": version, "groupPriorityMinimum": 17800, "versionPriority": 15}}
def strip(o):
    o = dict(o); o.pop("kind"); o.pop("apiVersion"); return o
claim = {"metadata": {"name": "gpu", "namespace": "demo", "uid": "c3000000-0000-4000-8000-000000000001",
         "resourceVersion": "21", "creationTimestamp": "2026-01-02T03:04:05Z"}, "spec": {"devices": {"requests": []}}}
bundles = {
    "a-apiservicelist": [ns, {"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList", "metadata": {"resourceVersion": "40"},
                              "items": [strip(remote("v1beta1.kindless.example.com", "kindless.example.com", "31")),
                                        local("v1.apps", "apps", "v1", "32")]}],
    "a-resourceclaimlist": [ns, {"apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaimList", "metadata": {"resourceVersion": "30"},
                                 "items": [claim]}],
    "b-local-then-remote": [ns, local("v1beta1.metrics.k8s.io", "metrics.k8s.io", "v1beta1", "33"),
                            remote("v1beta1.metrics.k8s.io", "metrics.k8s.io", "34")],
    "b-remote-then-local": [ns, remote("v1beta1.metrics.k8s.io", "metrics.k8s.io", "35"),
                            local("v1beta1.metrics.k8s.io", "metrics.k8s.io", "v1beta1", "36")],
}
crd = {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
       "metadata": {"name": "widgets.r11.example.com", "uid": "c4000000-0000-4000-8000-000000000001", "resourceVersion": "50",
                    "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1},
       "spec": {"group": "r11.example.com", "scope": "Namespaced",
                "names": {"plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList"},
                "versions": [{"name": "v1", "served": True, "storage": True,
                              "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]},
       "status": {"acceptedNames": {"plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList"},
                  "storedVersions": ["v1"],
                  "conditions": [{"type": "Established", "status": "True", "lastTransitionTime": "2026-01-02T03:04:05Z",
                                  "reason": "InitialNamesAccepted", "message": "the initial names have been accepted"}]}}
def widget(n, rv):
    return {"metadata": {"name": n, "namespace": "demo", "uid": f"c5000000-0000-4000-8000-0000000000{rv}", "resourceVersion": rv,
                         "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1}, "spec": {"size": n}}
cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "stray", "namespace": "demo", "uid": "c6000000-0000-4000-8000-000000000001",
      "resourceVersion": "60", "creationTimestamp": "2026-01-02T03:04:05Z"}, "data": {"k": "v"}}
bundles["r11a-kindless"] = [ns, crd, {"apiVersion": "r11.example.com/v1", "kind": "WidgetList", "metadata": {"resourceVersion": "55"},
                                      "items": [widget("w1", "51"), widget("w2", "52")]}]
bundles["r11a-configmap"] = [ns, crd, {"apiVersion": "r11.example.com/v1", "kind": "WidgetList", "metadata": {"resourceVersion": "55"},
                                       "items": [widget("w1", "51"), cm]}]
bundles["r11b-nested"] = [ns, {"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList", "metadata": {"resourceVersion": "70"},
                               "items": [[cm]]}]
for n, docs in bundles.items():
    with open(os.path.join(d, n + ".json"), "w") as f:
        f.write("\n".join(json.dumps(x) for x in docs))
PY
AS=/registry/apiregistration.k8s.io/apiservices
for m in plain skip-rejects; do
  extra=(); sfx=; [ "$m" = skip-rejects ] && { extra=(--skip-rejects); sfx=_skip_rejects; }
  imp "r10a_apiservicelist_kindless_item-$m" "$W/b/a-apiservicelist.json" - --format bundle "${extra[@]}"
  want6 "r10a_apiservicelist_kindless_item$sfx" "$AS/v1beta1.kindless.example.com" "APIServiceList, remote item without kind/apiVersion + local sibling ($m)"
  imp "r10a_resourceclaimlist_kindless_item-$m" "$W/b/a-resourceclaimlist.json" - --format bundle "${extra[@]}"
  want6 "r10a_resourceclaimlist_kindless_item$sfx" /registry/resourceclaims/demo/gpu "ResourceClaimList, item without kind/apiVersion ($m)"
  for o in local-then-remote remote-then-local; do
    imp "r10b-$o-$m" "$W/b/b-$o.json" - --format bundle "${extra[@]}"
    ok=no; [ "$IRC" = 6 ] && [ "$ISAME" = yes ] && [ "$ICREATED" = no ] && ok=yes
    why="v1beta1.metrics.k8s.io managed-local + remote, $o ($m): rc=$IRC, source unchanged: $ISAME, data dir created: $ICREATED; rejects: ${IREJ:0:300}; error: $(emsg)"
    if [ "$ok" = yes ]; then case_line "r10b_apiservice_dup_${o//-/_}$sfx" PASS "$why"; else case_line "r10b_apiservice_dup_${o//-/_}$sfx" FAIL "$why"; fi
  done
done
# r11 (a)/(b): exit 3 = refused before any write; (a) kindless items of a CRD List are imported
want3() { local c=$1 what=$2
  local why; why="$what: rc=$IRC (want 3), source unchanged: $ISAME, data dir created: $ICREATED; rejects: ${IREJ:0:300}; error: $(emsg)"
  if [ "$IRC" = 3 ] && [ "$ISAME" = yes ] && [ "$ICREATED" = no ]; then case_line "$c" PASS "$why"; else case_line "$c" FAIL "$why"; fi; }
imp r11a-kindless "$W/b/r11a-kindless.json" - --format bundle
wk=$(python3 -I -c 'import json, sys
t = json.dumps(json.loads(sys.argv[1]))
print(sum(1 for n in ("w1", "w2") if "/r11.example.com/widgets/demo/" + n in t))' "$IJ" 2>/dev/null || echo "?")
wrej=$(tr ';' '\n' <<<"$IREJ" | grep -c "widgets" || true)
why="CRD List (WidgetList) items without apiVersion/kind: rc=$IRC, data dir created: $ICREATED, widget keys named in the report: $wk/2, widget rejects: $wrej; rejects: ${IREJ:0:300}; error: $(emsg); report: $(head -c 300 <<<"$IJ")"
if [ "$IRC" = 0 ] && [ "$ICREATED" = yes ] && [ "$wrej" = 0 ]; then case_line r11a_crd_list_kindless_items_imported PASS "$why"
else case_line r11a_crd_list_kindless_items_imported FAIL "$why (want exit 0, both Widgets imported, no reject)"; fi
imp r11a-configmap "$W/b/r11a-configmap.json" - --format bundle
want3 r11a_crd_list_holding_configmap_exit3 "WidgetList holding a ConfigMap item"
imp r11b-nested "$W/b/r11b-nested.json" - --format bundle
want3 r11b_apiservicelist_nested_configmap_exit3 "APIServiceList with items [[ConfigMap]]"

# r12 (coordinator 2026-12-14, audit2 on r11a): bundled CRD collection keying + impossible local APIService names
log "[r12] bundles"
python3 -I - "$W/b" <<'PY'
import json, os, sys
d = sys.argv[1]
ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "demo", "uid": "d0000000-0000-4000-8000-000000000001",
      "resourceVersion": "10", "creationTimestamp": "2026-01-02T03:04:05Z"}, "spec": {"finalizers": ["kubernetes"]},
      "status": {"phase": "Active"}}
def crd(plural, kind, list_kind, rv):
    names = {"plural": plural, "singular": plural[:-1], "listKind": list_kind}
    if kind is not None:
        names["kind"] = kind
    return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": plural + ".r12.example.com", "uid": f"c9000000-0000-4000-8000-0000000000{rv}", "resourceVersion": rv,
                         "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1},
            "spec": {"group": "r12.example.com", "scope": "Namespaced", "names": names,
                     "versions": [{"name": "v1", "served": True, "storage": True,
                                   "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]},
            "status": {"acceptedNames": dict(names), "storedVersions": ["v1"],
                       "conditions": [{"type": "Established", "status": "True", "lastTransitionTime": "2026-01-02T03:04:05Z",
                                       "reason": "InitialNamesAccepted", "message": "the initial names have been accepted"}]}}
def cr(name, rv, kind=None):
    o = {"metadata": {"name": name, "namespace": "demo", "uid": f"ca000000-0000-4000-8000-0000000000{rv}", "resourceVersion": rv,
                      "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1}, "spec": {"size": name}}
    if kind:
        o = {"apiVersion": "r12.example.com/v1", "kind": kind, **o}
    return o
cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "r12-stray", "namespace": "demo", "uid": "cb000000-0000-4000-8000-000000000001",
      "resourceVersion": "90", "creationTimestamp": "2026-01-02T03:04:05Z"}, "data": {"k": "v"}}
unrelated = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "r12-unrelated", "namespace": "demo", "uid": "cb000000-0000-4000-8000-000000000002",
             "resourceVersion": "91", "creationTimestamp": "2026-01-02T03:04:05Z"}, "data": {"k": "v"}}
widgets = crd("widgets", "Widget", "WidgetList", "81")
gizmos = crd("gizmos", "Widget", "GizmoList", "82")          # same kind, distinct listKind
nokind = crd("thingies", None, "ThingyList", "83")           # listKind, no kind
def wl(lk, items, rv="85"):
    return {"apiVersion": "r12.example.com/v1", "kind": lk, "metadata": {"resourceVersion": rv}, "items": items}
def aslocal(name):
    return {"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
            "metadata": {"name": name, "uid": "cc000000-0000-4000-8000-0000000000" + str(len(name)), "resourceVersion": "95",
                         "creationTimestamp": "2026-01-02T03:04:05Z",
                         "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"}},
            "spec": {"group": "apps", "version": "v1", "groupPriorityMinimum": 17800, "versionPriority": 15}}
bundles = {
    # r11a head: a conflicting item kind / a nested array inside a bundled CRD collection
    "r12a-conflicting-kind": [ns, widgets, wl("WidgetList", [cr("w1", "84"), cr("g1", "86", kind="Gadget")])],
    "r12a-nested-array": [ns, widgets, wl("WidgetList", [[cr("w1", "84")]])],
    # r12 (1): two CRDs, same group + kind, distinct listKinds, both orders; plus a CR and an unrelated ConfigMap
    "r12b-widgets-then-gizmos": [ns, widgets, gizmos, wl("GizmoList", [cr("w1", "84")]), unrelated],
    "r12b-gizmos-then-widgets": [ns, gizmos, widgets, wl("GizmoList", [cr("w1", "84")]), unrelated],
    # r12 (2): a CRD with a listKind and no kind; its collection holds a ConfigMap
    "r12c-nokind-configmap": [ns, nokind, wl("ThingyList", [cm]), unrelated],
    # r11a head: bundled automanaged local APIServices with impossible names
    "r12d-local-pct": [ns, aslocal("v1.apps%2Fextra"), unrelated],
    "r12d-local-nul": [ns, aslocal("v1.apps\u0000extra"), unrelated],
}
for n, docs in bundles.items():
    with open(os.path.join(d, n + ".json"), "w") as f:
        f.write("\n".join(json.dumps(x) for x in docs))
PY
for m in plain skip-rejects; do
  extra=(); sfx=; [ "$m" = skip-rejects ] && { extra=(--skip-rejects); sfx=_skip_rejects; }
  imp "r12a-conflicting-$m" "$W/b/r12a-conflicting-kind.json" - --format bundle "${extra[@]}"
  want3 "r12a_crd_list_conflicting_item_kind_exit3$sfx" "WidgetList holding a Gadget item of the same group ($m)"
  imp "r12a-nested-$m" "$W/b/r12a-nested-array.json" - --format bundle "${extra[@]}"
  want3 "r12a_crd_list_nested_array_exit3$sfx" "WidgetList with items [[Widget]] ($m)"
  for o in widgets-then-gizmos gizmos-then-widgets; do
    imp "r12b-$o-$m" "$W/b/r12b-$o.json" - --format bundle "${extra[@]}"
    want3 "r12b_two_crds_same_kind_${o//-/_}_exit3$sfx" "two bundled CRDs (group r12.example.com, kind Widget, listKinds WidgetList/GizmoList), $o, + GizmoList CR + unrelated ConfigMap ($m)"
  done
  imp "r12c-nokind-$m" "$W/b/r12c-nokind-configmap.json" - --format bundle "${extra[@]}"
  want3 "r12c_crd_listkind_no_kind_nested_configmap_exit3$sfx" "CRD thingies (listKind ThingyList, no kind) + ThingyList holding a ConfigMap + unrelated ConfigMap ($m)"
  imp "r12d-pct-$m" "$W/b/r12d-local-pct.json" - --format bundle "${extra[@]}"
  want6 "r12d_bundle_local_apiservice_percent_slash$sfx" "$AS/v1.apps%2Fextra" "bundled automanaged local APIService named v1.apps%2Fextra ($m)"
  imp "r12d-nul-$m" "$W/b/r12d-local-nul.json" - --format bundle "${extra[@]}"
  nulrej=$(python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); r = d.get("rejects") or (d.get("error") or {}).get("rejects") or []
print("yes" if any(x.get("mandatory") is True and x.get("key", "").startswith(sys.argv[2] + "/v1.apps") and "extra" in x.get("key", "") for x in r) else "no")' "$IJ" "$AS" 2>/dev/null || echo "?")
  why="bundled automanaged local APIService named v1.apps<NUL>extra ($m): rc=$IRC, mandatory reject of that key: $nulrej, source unchanged: $ISAME, data dir created: $ICREATED; rejects: ${IREJ:0:300}; error: $(emsg)"
  if [ "$IRC" = 6 ] && [ "$nulrej" = yes ] && [ "$ISAME" = yes ] && [ "$ICREATED" = no ]; then case_line "r12d_bundle_local_apiservice_nul$sfx" PASS "$why"; else case_line "r12d_bundle_local_apiservice_nul$sfx" FAIL "$why"; fi
done

# r13 (coordinator 2026-12-14, audit2 on r12a): (L) rbac-group CRD with kind Role + untyped item, (M) clash with no scope on
# the second CRD, (O) generic List with a bad/absent apiVersion and nested items: each exit 3, no target
log "[r13] bundles"
python3 -I - "$W/b" <<'PY'
import copy, json, os, sys
d = sys.argv[1]
ts = "2026-01-02T03:04:05Z"
ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "demo", "uid": "d0000000-0000-4000-8000-000000000001",
      "resourceVersion": "10", "creationTimestamp": ts}, "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"}}
def crd(group, plural, kind, list_kind, rv, accepted_list_kind=None, scope="Namespaced"):
    names = {"plural": plural, "singular": plural[:-1], "kind": kind, "listKind": list_kind}
    acc = dict(names)
    if accepted_list_kind is not None:
        acc["listKind"] = accepted_list_kind
    spec = {"group": group, "names": names, "versions": [{"name": "v1", "served": True, "storage": True,
            "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]}
    if scope is not None:
        spec["scope"] = scope
    return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": plural + "." + group, "uid": f"c9100000-0000-4000-8000-0000000000{rv}", "resourceVersion": rv,
                         "creationTimestamp": ts, "generation": 1},
            "spec": spec,
            "status": {"acceptedNames": acc, "storedVersions": ["v1"],
                       "conditions": [{"type": "Established", "status": "True", "lastTransitionTime": ts,
                                       "reason": "InitialNamesAccepted", "message": "the initial names have been accepted"}]}}
def meta(name, rv, uid):
    return {"name": name, "namespace": "demo", "uid": uid, "resourceVersion": rv, "creationTimestamp": ts, "generation": 1}
cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "r13-stray", "namespace": "demo", "uid": "cb100000-0000-4000-8000-000000000001",
      "resourceVersion": "90", "creationTimestamp": ts}, "data": {"k": "v"}}
unrelated = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "r13-unrelated", "namespace": "demo", "uid": "cb100000-0000-4000-8000-000000000002",
             "resourceVersion": "91", "creationTimestamp": ts}, "data": {"k": "v"}}
untyped = {"metadata": meta("r1", "84", "ca100000-0000-4000-8000-000000000084"), "rules": []}
ABSENT = object()
def coll(api, kind, items, rv="85"):
    o = {"kind": kind, "metadata": {"resourceVersion": rv}, "items": items}
    if api is not ABSENT:
        o = {"apiVersion": api, **o}
    return o
widgets = crd("r13.example.com", "widgets", "Widget", "WidgetList", "81")
gizmos = crd("r13.example.com", "gizmos", "Widget", "GizmoList", "82")
noscope = lambda c: (lambda x: (x["spec"].pop("scope"), x)[1])(copy.deepcopy(c))
def noplural(c):
    x = copy.deepcopy(c)
    x["spec"]["names"].pop("plural"); x["status"]["acceptedNames"].pop("plural")
    return x
gcr = {"apiVersion": "r13.example.com/v1", "kind": "Widget", "metadata": meta("w1", "86", "ca100000-0000-4000-8000-000000000086"), "spec": {"size": "w1"}}
basket = {"apiVersion": "example.com/v1", "kind": "Basket", "metadata": meta("c", "88", "cd000000-0000-4000-8000-0000000000c1"), "spec": {"size": "c"}}
bundles = {
    "r13l-1": [ns, crd("rbac.authorization.k8s.io", "rkroles", "Role", "RkRoleList", "71"), coll("rbac.authorization.k8s.io/v1", "RkRoleList", [untyped]), unrelated],
    "r13l-2": [ns, crd("rbac.authorization.k8s.io", "rkroles", "Role", "RoleList", "72"), coll("rbac.authorization.k8s.io/v1", "RoleList", [untyped]), unrelated],
    "r13m-widgets-then-gizmos": [ns, widgets, noscope(gizmos), coll("r13.example.com/v1", "GizmoList", [gcr]), unrelated],
    "r13m-gizmos-then-widgets": [ns, gizmos, noscope(widgets), coll("r13.example.com/v1", "GizmoList", [gcr]), unrelated],
    "r13m-noplural-widgets-then-gizmos": [ns, widgets, noplural(gizmos), coll("r13.example.com/v1", "GizmoList", [gcr]), unrelated],
    "r13m-noplural-gizmos-then-widgets": [ns, gizmos, noplural(widgets), coll("r13.example.com/v1", "GizmoList", [gcr]), unrelated],
    "r13o-1": [ns, coll("v2", "List", [[cm]]), unrelated],
    "r13o-2": [ns, coll(ABSENT, "List", [[cm]]), unrelated],
    "r13o-3": [ns, coll(None, "List", [[cm]]), unrelated],
    "r13n": [ns, crd("example.com", "baskets", "Basket", "BasketCollection", "73", accepted_list_kind="List"), coll("example.com/v1", "List", [basket])],
}
for n, docs in bundles.items():
    with open(os.path.join(d, n + ".json"), "w") as f:
        f.write("\n".join(json.dumps(x) for x in docs))
PY
# sub3 <tag> <what>: one exit-3 sub-check after imp -> "PASS|FAIL <what>: ..."
sub3() { local v=FAIL; [ "$IRC" = 3 ] && [ "$ISAME" = yes ] && [ "$ICREATED" = no ] && v=PASS
  echo "$v $1: rc=$IRC (want 3), source unchanged $ISAME, data dir created $ICREATED, rejects ${IREJ:0:160}, error $(emsg)"; }
verdict3() { local c=$1 v=PASS p w=""; shift; for p in "$@"; do [ "${p%% *}" = PASS ] || v=FAIL; w+="${p#* } | "; done; case_line "$c" "$v" "$w"; }
for m in plain skip-rejects; do
  extra=(); sfx=; [ "$m" = skip-rejects ] && { extra=(--skip-rejects); sfx=_skip_rejects; }
  imp "r13l-1-$m" "$W/b/r13l-1.json" - --format bundle "${extra[@]}"; L1=$(sub3 "L1 rkroles.rbac (kind Role, listKind RkRoleList) + RkRoleList with an untyped item ($m)")
  imp "r13l-2-$m" "$W/b/r13l-2.json" - --format bundle "${extra[@]}"; L2=$(sub3 "L2 rkroles.rbac (kind Role, listKind RoleList) + RoleList with an untyped item ($m)")
  verdict3 "r13l_rbac_group_crd_kind_role_untyped_item_exit3$sfx" "$L1" "$L2"
  imp "r13o-1-$m" "$W/b/r13o-1.json" - --format bundle "${extra[@]}"; O1=$(sub3 "O1 List apiVersion v2, items [[ConfigMap]] ($m)")
  imp "r13o-2-$m" "$W/b/r13o-2.json" - --format bundle "${extra[@]}"; O2=$(sub3 "O2 List without apiVersion, items [[ConfigMap]] ($m)")
  imp "r13o-3-$m" "$W/b/r13o-3.json" - --format bundle "${extra[@]}"; O3=$(sub3 "O3 List with apiVersion null, items [[ConfigMap]] ($m)")
  verdict3 "r13o_generic_list_bad_apiversion_nested_exit3$sfx" "$O1" "$O2" "$O3"
done
for o in widgets-then-gizmos gizmos-then-widgets; do
  imp "r13m-$o" "$W/b/r13m-$o.json" - --format bundle --skip-rejects
  want3 "r13m_clash_second_crd_no_scope_${o//-/_}_exit3_skip_rejects" "r12b clash fixture ($o), spec.scope removed from the second CRD, + GizmoList CR + unrelated ConfigMap (--skip-rejects)"
  imp "r13m-noplural-$o" "$W/b/r13m-noplural-$o.json" - --format bundle --skip-rejects
  want3 "r13m_clash_second_crd_no_plural_${o//-/_}_exit3_skip_rejects" "r12b clash fixture ($o), names.plural removed (spec + acceptedNames) from the second CRD, + GizmoList CR + unrelated ConfigMap (--skip-rejects)"
done

# r14 (coordinator 2026-12-14, audit2 on r13a efa7b2dc: 04-P, 04-Q; bundles)
log "[r14] bundles"
python3 -I - "$W/b" <<'PY'
import copy, json, os, sys
d = sys.argv[1]
ts = "2026-01-02T03:04:05Z"
ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "demo", "uid": "d0000000-0000-4000-8000-000000000001",
      "resourceVersion": "10", "creationTimestamp": ts}, "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"}}
unrelated = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "r14-unrelated", "namespace": "demo", "uid": "cb140000-0000-4000-8000-000000000002",
             "resourceVersion": "91", "creationTimestamp": ts}, "data": {"k": "v"}}
def crd(uid, minimum=1, list_kind="PartList"):
    names = {"plural": "parts", "singular": "part", "kind": "Part", "listKind": list_kind}
    schema = {"type": "object", "properties": {"spec": {"type": "object", "properties": {"size": {"type": "integer", "minimum": minimum}}}}}
    return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": "parts.r14.example.com", "uid": uid, "resourceVersion": "81", "creationTimestamp": ts, "generation": 1},
            "spec": {"group": "r14.example.com", "scope": "Namespaced", "names": names,
                     "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": schema}}]},
            "status": {"acceptedNames": {k: v for k, v in names.items()}, "storedVersions": ["v1"],
                       "conditions": [{"type": "Established", "status": "True", "lastTransitionTime": ts,
                                       "reason": "InitialNamesAccepted", "message": "the initial names have been accepted"}]}}
A = crd("c9140000-0000-4000-8000-0000000000a1")
Buid = crd("c9140000-0000-4000-8000-0000000000b2")
Bmin = crd("c9140000-0000-4000-8000-0000000000a1", minimum=2)
Q = crd("c9140000-0000-4000-8000-0000000000c3")
Q["spec"]["names"]["listKind"] = 7
bundles = {
    "r14p-uid-a-then-b": [ns, A, Buid, unrelated], "r14p-uid-b-then-a": [ns, Buid, A, unrelated],
    "r14p-min-a-then-b": [ns, A, Bmin, unrelated], "r14p-min-b-then-a": [ns, Bmin, A, unrelated],
    "r14p-identical": [ns, A, copy.deepcopy(A), unrelated],
    "r14q": [ns, Q, unrelated],
}
for n, docs in bundles.items():
    with open(os.path.join(d, n + ".json"), "w") as f:
        f.write("\n".join(json.dumps(x) for x in docs))
PY
for v in uid min; do for o in a-then-b b-then-a; do
  imp "r14p-$v-$o" "$W/b/r14p-$v-$o.json" - --format bundle
  want3 "r14p_crd_dup_name_diff_${v}_${o//-/_}_exit3" "two copies of CRD parts.r14.example.com, different $([ $v = uid ] && echo metadata.uid || echo 'schema minimum (1 vs 2), same uid'), $o, + unrelated ConfigMap"
done; done
imp r14p-identical "$W/b/r14p-identical.json" - --format bundle
why="two IDENTICAL copies of CRD parts.r14.example.com + unrelated ConfigMap: rc=$IRC (want 0), data dir created $ICREATED, rejects ${IREJ:0:160}, error $(emsg)"
if [ "$IRC" = 0 ] && [ "$ICREATED" = yes ]; then case_line r14p_crd_dup_identical_copy_control_imported PASS "$why"; else case_line r14p_crd_dup_identical_copy_control_imported FAIL "$why"; fi
for m in plain skip-rejects dry-run skip-rejects-dry-run; do
  extra=(); case $m in skip-rejects) extra=(--skip-rejects) ;; dry-run) extra=(--dry-run) ;; skip-rejects-dry-run) extra=(--skip-rejects --dry-run) ;; esac
  imp "r14q-$m" "$W/b/r14q.json" - --format bundle "${extra[@]}"
  want3 "r14q_crd_listkind_integer_exit3_${m//-/_}" "CRD parts.r14.example.com with spec.names.listKind 7 (a number) + unrelated ConfigMap ($m)"
done

log "[c] install K3s $K3S_VERSION and etcdctl $ETCD_VERSION (sha256-checked)"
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
"$K3S" server --cluster-init --write-kubeconfig "$K3S_KC" --data-dir "$K3S_DATA" --disable "servicelb,metrics-server,traefik" \
  --node-name "$NODE" >>"$O/k3s.log" 2>&1 & K3S_PID=$!
for _ in $(seq 1 300); do kill -0 "$K3S_PID" 2>/dev/null || die "K3s exited: $(tail -c 300 "$O/k3s.log")"
  [ -s "$K3S_KC" ] && kc get apiservice v1.apps >/dev/null 2>&1 && break; sleep 1; done
kc get apiservice v1.apps >/dev/null 2>&1 || die "K3s API / v1.apps APIService never ready"
sleep 20   # let the autoregister controller settle before snapshots
kc get apiservices -o wide >"$O/k3s-apiservices.txt" 2>&1 || true
ec get "$AS/v1.apps" --print-value-only >"$W/v1apps.val" 2>"$O/etcdctl.err" && [ -s "$W/v1apps.val" ] || die "etcdctl get v1.apps: $(tail -c 200 "$O/etcdctl.err")"
truncate -s -1 "$W/v1apps.val"   # --print-value-only appends a newline
snap() { "$K3S" etcd-snapshot save --data-dir "$K3S_DATA" --name "$1" --etcd-snapshot-compress=false >>"$O/k3s.log" 2>&1 || die "snapshot $1"
  ls -1 "$K3S_DATA"/server/db/snapshots/"$1"* | head -n 1; }
kc create configmap -n default r10c-uid-control --from-literal=k=v >/dev/null 2>>"$O/etcdctl.err" || die "control configmap"
CTL_UID=$(kc get configmap -n default r10c-uid-control -o jsonpath='{.metadata.uid}' 2>/dev/null || true); [ -n "$CTL_UID" ] || die "control configmap uid"
SN_CLEAN=$(snap clean)
LEASE=$(ec lease grant 3600 2>>"$O/etcdctl.err" | awk '/granted/{print $2}'); [ -n "$LEASE" ] || die "lease grant"
ec put "$AS/v1.apps" --lease="$LEASE" <"$W/v1apps.val" >>"$O/etcdctl.err" 2>&1 || die "put v1.apps with lease"
SN_LEASE=$(snap leased)
lease_at=$(ec get "$AS/v1.apps" -w json 2>/dev/null | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["kvs"][0].get("lease", 0))' 2>/dev/null || echo "?")
note "premise: v1.apps lease right after the leased snapshot = $lease_at (granted $LEASE, decimal in etcd json)"
ec put "$AS/v1.apps" <"$W/v1apps.val" >>"$O/etcdctl.err" 2>&1 || die "re-put v1.apps without lease"
ec lease revoke "$LEASE" >>"$O/etcdctl.err" 2>&1 || true
# re-rule: a REMOTE registration under a lease (metrics-server is disabled, so v1beta1.metrics.k8s.io is free)
V1APPS_UID=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1], "rb"))["metadata"]["uid"])' "$W/v1apps.val") || die "v1.apps uid"
python3 -I - "$W/v1apps.val" "$W/remote.val" <<'PY' || die "remote APIService value"
import json, sys
v = json.loads(open(sys.argv[1], "rb").read())
m = v["metadata"]; m["name"] = "v1beta1.metrics.k8s.io"; m["uid"] = "c8000000-0000-4000-8000-000000000001"
(m.get("labels") or {}).pop("kube-aggregator.kubernetes.io/automanaged", None)
v["spec"] = {"group": "metrics.k8s.io", "version": "v1beta1", "groupPriorityMinimum": 100, "versionPriority": 100,
             "insecureSkipTLSVerify": True, "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443}}
v.pop("status", None)
open(sys.argv[2], "w").write(json.dumps(v, separators=(",", ":")))
PY
LEASE2=$(ec lease grant 3600 2>>"$O/etcdctl.err" | awk '/granted/{print $2}'); [ -n "$LEASE2" ] || die "lease grant 2"
ec put "$AS/v1beta1.metrics.k8s.io" --lease="$LEASE2" <"$W/remote.val" >>"$O/etcdctl.err" 2>&1 || die "put remote APIService with lease"
SN_LREM=$(snap leasedremote)
lrem_at=$(ec get "$AS/v1beta1.metrics.k8s.io" -w json 2>/dev/null | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["kvs"][0].get("lease", 0))' 2>/dev/null || echo "?")
note "premise: v1beta1.metrics.k8s.io lease right after the leasedremote snapshot = $lrem_at (granted $LEASE2; the apiserver drops it on any update)"
ec del "$AS/v1beta1.metrics.k8s.io" >>"$O/etcdctl.err" 2>&1 || true
ec lease revoke "$LEASE2" >>"$O/etcdctl.err" 2>&1 || true
printf '\000\001\377not-an-apiservice' | ec put "$AS/v1.garbage.example.com" >>"$O/etcdctl.err" 2>&1 || die "put garbage"
SN_GARB=$(snap garbage)
ec del "$AS/v1.garbage.example.com" >>"$O/etcdctl.err" 2>&1 || true
# r11 (c): APIService key+value named v1.apps%2Fextra / v1.apps<NUL>extra, put through the etcd v3 JSON gateway (base64 key)
gw_put() { # name-json-string snapshot-name -> snapshot path; deletes the key again
  local body
  body=$(python3 -I - "$W/v1apps.val" "$1" "$AS" <<'PY'
import base64, json, sys
v = json.loads(open(sys.argv[1], "rb").read())
name = json.loads(sys.argv[2])
v["metadata"]["name"] = name
v["metadata"]["uid"] = "c7000000-0000-4000-8000-0000000000" + str(len(name))
key = (sys.argv[3] + "/" + name).encode()
print(json.dumps({"key": base64.b64encode(key).decode(), "value": base64.b64encode(json.dumps(v, separators=(",", ":")).encode()).decode()}))
PY
  ) || die "r11 gateway body for $1"
  curl -fsS --cacert "$ET/server-ca.crt" --cert "$ET/client.crt" --key "$ET/client.key" -H "Content-Type: application/json" -X POST https://127.0.0.1:2379/v3/kv/put -d "$body" >>"$O/etcdctl.err" 2>&1 || die "etcd gateway put of $1"
  local k; k=$(python3 -I -c 'import json, sys; print(json.loads(sys.argv[1])["key"])' "$body")
  curl -fsS --cacert "$ET/server-ca.crt" --cert "$ET/client.crt" --key "$ET/client.key" -H "Content-Type: application/json" -X POST https://127.0.0.1:2379/v3/kv/range -d "{\"key\":\"$k\"}" >"$O/gw-range-$2.json" 2>>"$O/etcdctl.err" || true
  local sn; sn=$(snap "$2")
  curl -fsS --cacert "$ET/server-ca.crt" --cert "$ET/client.crt" --key "$ET/client.key" -H "Content-Type: application/json" -X POST https://127.0.0.1:2379/v3/kv/deleterange -d "{\"key\":\"$k\"}" >>"$O/etcdctl.err" 2>&1 || true
  echo "$sn"; }
SN_PCT=$(gw_put '"v1.apps%2Fextra"' r11pct)
SN_NUL=$(gw_put '"v1.apps\u0000extra"' r11nul)
[ -n "$SN_PCT" ] && [ -n "$SN_NUL" ] || die "r11 (c) snapshots missing (see proof.log / etcdctl.err)"
note "r11 premise: gateway range after the puts: pct $(head -c 160 "$O/gw-range-r11pct.json"), nul $(head -c 160 "$O/gw-range-r11nul.json")"
kill "$K3S_PID" 2>/dev/null; wait "$K3S_PID" 2>/dev/null || true; K3S_PID=
pkill -x containerd-shim 2>/dev/null || true

imp r10c-control "$SN_CLEAN" - --skip-rejects --dry-run
asrej=$(tr ';' '\n' <<<"$IREJ" | grep -c "^$AS/" || true)
why="clean K3s snapshot --skip-rejects --dry-run: rc=$IRC, APIService rejects $asrej; rejects: ${IREJ:0:400}; error: $(emsg)"
if [ "$IRC" = 0 ] && [ "$asrej" = 0 ]; then case_line r10c_control_clean_snapshot PASS "$why"; else case_line r10c_control_clean_snapshot FAIL "$why"; fi
imp r10c-lremote "$SN_LREM" - --skip-rejects
if [ "$lrem_at" = 0 ] || [ "$lrem_at" = "?" ]; then
  echo "CASE r10c_apiservice_remote_key_with_lease INFO NOT_COVERED premise: lease gone right after the snapshot ($lrem_at); import rc=$IRC rejects ${IREJ:0:200}" | tee -a "$O/cases.txt"
else want6 r10c_apiservice_remote_key_with_lease "$AS/v1beta1.metrics.k8s.io" "remote v1beta1.metrics.k8s.io (spec.service) under a 3600 s lease (--skip-rejects)"; fi
imp r10c-lease "$SN_LEASE" - --skip-rejects
v1skip=$(python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); k = sys.argv[2] + "/v1.apps"
s = [x for x in d.get("skipped_keys") or [] if x.get("key") == k]
print(("yes:" + s[0].get("reason", "")[:80].replace(" ", "_")) if s else "no")' "$IJ" "$AS" 2>/dev/null || echo "?")
v1rej=$(tr ';' '\n' <<<"$IREJ" | grep -c "^$AS/v1.apps=" || true)
DDL=$W/dd-r10c-lease; ks_in=no; v1_in=no
[ -d "$DDL" ] && grep -rqaF "$CTL_UID" "$DDL" && ks_in=yes
[ -d "$DDL" ] && grep -rqaF "$V1APPS_UID" "$DDL" && v1_in=yes
why="v1.apps (automanaged local) under a 3600 s lease (--skip-rejects): rc=$IRC, skipped: $v1skip, rejected: $v1rej, data dir created: $ICREATED, K3s v1.apps uid $V1APPS_UID in target files: $v1_in, default/r10c-uid-control uid in target files (positive control): $ks_in; error: $(emsg)"
if [ "$ks_in" != yes ]; then echo "CASE r10c_v1apps_leased_skipped_control INFO NOT_COVERED target store not greppable for uids (control uid absent); $why" | tee -a "$O/cases.txt"
elif [ "$IRC" = 0 ] && [[ "$v1skip" == yes:* ]] && [ "$v1rej" = 0 ] && [ "$ICREATED" = yes ] && [ "$v1_in" = no ]; then case_line r10c_v1apps_leased_skipped_control PASS "$why"
else case_line r10c_v1apps_leased_skipped_control FAIL "$why (want exit 0, skipped with the managed-local reason, not written)"; fi
imp r10c-garbage "$SN_GARB" - --skip-rejects
want6 r10c_apiservice_unreadable_value "$AS/v1.garbage.example.com" "unreadable APIService value (--skip-rejects)"
imp r11c-pct "$SN_PCT" - --skip-rejects
want6 r11c_apiservice_key_percent_slash "$AS/v1.apps%2Fextra" "APIService key+value named v1.apps%2Fextra (--skip-rejects)"
imp r11c-nul "$SN_NUL" - --skip-rejects
# the NUL key cannot be matched textually by want6: accept a mandatory reject of any key starting with .../v1.apps and containing "extra"
nulrej=$(python3 -I -c 'import json, sys
d = json.loads(sys.argv[1]); r = d.get("rejects") or (d.get("error") or {}).get("rejects") or []
print("yes" if any(x.get("mandatory") is True and x.get("key", "").startswith(sys.argv[2] + "/v1.apps") and "extra" in x.get("key", "") for x in r) else "no")' "$IJ" "$AS" 2>/dev/null || echo "?")
why="APIService key+value named v1.apps<NUL>extra (--skip-rejects): rc=$IRC, mandatory reject of that key: $nulrej, source unchanged: $ISAME, data dir created: $ICREATED; rejects: ${IREJ:0:400}; error: $(emsg)"
if [ "$IRC" = 6 ] && [ "$nulrej" = yes ] && [ "$ISAME" = yes ] && [ "$ICREATED" = no ]; then case_line r11c_apiservice_key_nul PASS "$why"; else case_line r11c_apiservice_key_nul FAIL "$why"; fi
# r13 (N), counted positive: raw example.com/v1 List of a typed Basket, CRD acceptedNames.listKind "List": imported at the right
# key with the same uid (read back from a throwaway server on the imported data dir; K3s's kubectl)
imp r13n "$W/b/r13n.json" - --format bundle
nk=$(python3 -I -c 'import json, sys; print("yes" if "/example.com/baskets/demo/c" in json.dumps(json.loads(sys.argv[1])) else "no")' "$IJ" 2>/dev/null || echo "?")
nuid=""; nsrv="not started"
if [ "$IRC" = 0 ] && [ "$ICREATED" = yes ]; then
  "$B/rustkube" server --data-dir "$W/dd-r13n" --bind-addr 127.0.0.1:16449 --disable-agent >"$O/r13n-server.log" 2>&1 & N_PID=$!
  NKC=$W/dd-r13n/admin.kubeconfig; nsrv="no readyz"
  for _ in $(seq 1 120); do [ -s "$NKC" ] && "$K3S" kubectl --kubeconfig "$NKC" --request-timeout=5s get --raw /readyz >/dev/null 2>&1 && { nsrv=ready; break; }; sleep 1; done
  for _ in $(seq 1 60); do nuid=$("$K3S" kubectl --kubeconfig "$NKC" --request-timeout=5s get baskets.example.com c -n demo -o 'jsonpath={.metadata.uid}' 2>/dev/null) && [ -n "$nuid" ] && break; sleep 1; done
  kill "$N_PID" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$N_PID" 2>/dev/null || break; sleep 1; done; kill -9 "$N_PID" 2>/dev/null; wait "$N_PID" 2>/dev/null; N_PID=
fi
why="CRD baskets.example.com (spec listKind BasketCollection, acceptedNames.listKind List) + raw example.com/v1 List holding Basket demo/c: rc=$IRC (want 0), data dir created $ICREATED, report names .../example.com/baskets/demo/c: $nk, rejects ${IREJ:0:200}; throwaway server: $nsrv, served uid '${nuid:-none}' (want cd000000-0000-4000-8000-0000000000c1); error $(emsg)"
if [ "$IRC" = 0 ] && [ "$ICREATED" = yes ] && [ "$nk" = yes ] && [ "$IREJ" = none ] && [ "$nuid" = cd000000-0000-4000-8000-0000000000c1 ]; then case_line r13n_crd_acceptednames_listkind_list_raw_list_imported PASS "$why"
else case_line r13n_crd_acceptednames_listkind_list_raw_list_imported FAIL "$why"; fi
note "(d) offline snapshot dir swapped during the read: not run (no reliable outside timing window); covered by the worker's deterministic test"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL"
exit 0
