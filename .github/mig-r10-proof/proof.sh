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
#       r10c_apiservice_key_with_lease         the automanaged v1.apps value re-put unchanged under a 3600 s lease
#       r10c_apiservice_unreadable_value       garbage bytes at apiservices/v1.garbage.example.com
#       r10c_control_clean_snapshot            the same cluster unchanged, --skip-rejects --dry-run: exit 0 and no
#                                              APIService reject (shows (c) is caused by the lease / the bytes)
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
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
K3S_PID=
cleanup() { rc=$?; [ -n "$K3S_PID" ] && kill "$K3S_PID" 2>/dev/null; wait 2>/dev/null; exit $rc; }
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
  want6 "r10a_resourceclaimlist_kindless_item$sfx" /registry/resource.k8s.io/resourceclaims/demo/gpu "ResourceClaimList, item without kind/apiVersion ($m)"
  for o in local-then-remote remote-then-local; do
    imp "r10b-$o-$m" "$W/b/b-$o.json" - --format bundle "${extra[@]}"
    ok=no; [ "$IRC" = 6 ] && [ "$ISAME" = yes ] && [ "$ICREATED" = no ] && ok=yes
    why="v1beta1.metrics.k8s.io managed-local + remote, $o ($m): rc=$IRC, source unchanged: $ISAME, data dir created: $ICREATED; rejects: ${IREJ:0:300}; error: $(emsg)"
    if [ "$ok" = yes ]; then case_line "r10b_apiservice_dup_${o//-/_}$sfx" PASS "$why"; else case_line "r10b_apiservice_dup_${o//-/_}$sfx" FAIL "$why"; fi
  done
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
SN_CLEAN=$(snap clean)
LEASE=$(ec lease grant 3600 2>>"$O/etcdctl.err" | awk '/granted/{print $2}'); [ -n "$LEASE" ] || die "lease grant"
ec put "$AS/v1.apps" --lease="$LEASE" <"$W/v1apps.val" >>"$O/etcdctl.err" 2>&1 || die "put v1.apps with lease"
SN_LEASE=$(snap leased)
lease_at=$(ec get "$AS/v1.apps" -w json 2>/dev/null | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["kvs"][0].get("lease", 0))' 2>/dev/null || echo "?")
note "premise: v1.apps lease right after the leased snapshot = $lease_at (granted $LEASE, decimal in etcd json)"
ec put "$AS/v1.apps" <"$W/v1apps.val" >>"$O/etcdctl.err" 2>&1 || die "re-put v1.apps without lease"
ec lease revoke "$LEASE" >>"$O/etcdctl.err" 2>&1 || true
printf '\000\001\377not-an-apiservice' | ec put "$AS/v1.garbage.example.com" >>"$O/etcdctl.err" 2>&1 || die "put garbage"
SN_GARB=$(snap garbage)
ec del "$AS/v1.garbage.example.com" >>"$O/etcdctl.err" 2>&1 || true
kill "$K3S_PID" 2>/dev/null; wait "$K3S_PID" 2>/dev/null || true; K3S_PID=
pkill -x containerd-shim 2>/dev/null || true

imp r10c-control "$SN_CLEAN" - --skip-rejects --dry-run
asrej=$(tr ';' '\n' <<<"$IREJ" | grep -c "^$AS/" || true)
why="clean K3s snapshot --skip-rejects --dry-run: rc=$IRC, APIService rejects $asrej; rejects: ${IREJ:0:400}; error: $(emsg)"
if [ "$IRC" = 0 ] && [ "$asrej" = 0 ]; then case_line r10c_control_clean_snapshot PASS "$why"; else case_line r10c_control_clean_snapshot FAIL "$why"; fi
imp r10c-lease "$SN_LEASE" - --skip-rejects
want6 r10c_apiservice_key_with_lease "$AS/v1.apps" "v1.apps under a 3600 s lease (--skip-rejects)"
imp r10c-garbage "$SN_GARB" - --skip-rejects
want6 r10c_apiservice_unreadable_value "$AS/v1.garbage.example.com" "unreadable APIService value (--skip-rejects)"
note "(d) offline snapshot dir swapped during the read: not run (no reliable outside timing window); covered by the worker's deterministic test"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL"
exit 0
