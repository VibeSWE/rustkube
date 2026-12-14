#!/usr/bin/env bash
# csr-vap-proof: RC16FB-01 + RC16FB-03 on a RELEASE rustkube binary with real kubectl v1.37.3, in two topologies:
#   sa_*  standalone `server --single-node --fake-runtime` on 127.0.0.1:6443
#   ha_*  three `server --ha-cluster --disable-agent` voters on one host (127.0.0.11-13, distinct ports + data dirs,
#         shared `ha-pki`); the Raft leader is read from each voter's own `GET /raft/status`.
# proof.sh <bin-dir> <side> <out-dir>; every case writes `CASE <id> PASS|FAIL|INFO <why>` to <out>/cases.txt.
#   csr_client_issued   kube-apiserver-client CSR [client auth, digital signature, key encipherment], approved: within
#                       120 s status.certificate is issued, `openssl verify` against the cluster CA succeeds, the cert
#                       carries the TLS Web Client Authentication EKU, and it authenticates (403/200, never 401)
#                       on every API endpoint. A side that does not issue is watched for the full 120 s.
#   csr_invalid_failed  the same signer with usages incl. server auth, approved: a Failed condition, no certificate.
#   vap_observed_generation  a ValidatingAdmissionPolicy (valid CEL) edited twice: status.observedGeneration ==
#                       metadata.generation after each edit (60 s each).
#   vap_observed_generation_after_leader_kill (HA only)  SIGKILL the Raft leader, wait for a new leader, edit the
#                       policy again: observedGeneration follows (120 s).
#   rbac_sign_only      live SubjectAccessReviews for system:controller:certificate-controller: `sign` on
#                       signers/kubernetes.io/kube-apiserver-client allowed; `approve` on it denied; `sign` on other
#                       signer names denied; no live ClusterRole grants that controller `approve` on that signer, and
#                       the fix's own new ClusterRole never touches signers / certificatesigningrequests.
# r8 cases (RC16FB-03-A / RC16FB-01 I, K, J, L), standalone servers with --audit-log:
#   nv_vap_typecheck_*  status.typeChecking equals upstream v1.37.3's (built-in kind, CRD kind, messageExpression;
#                       {} for a clean policy and for an unresolvable kind) with observedGeneration == generation.
#   nv_vap_recheck_once_per_generation  4 edits of one policy: exactly one /status write per generation (watch on the
#                       policies + audit log), each generation's typeChecking right; untouched policies: one write.
#   nv_csr_*_issued     NumericString postalCode (+ Go-skipped INTEGER/OCTET STRING attrs) and an IPv4-mapped IPv6 +
#                       upper-case-scheme URI SAN: issued with Go's bytes (r8 doc: PrintableString re-encoding, 4-byte
#                       IP, lower-case scheme), compared byte-for-byte with the r8 unit-test vectors.
#   ce_*                a pre-made P-256 CA valid for 170 s: approvals from CA-8 s to CA+2 s (one per second); no
#                       cert is issued at/after the CA's notAfter (issue time = notBefore + 300 s backdate), requests
#                       approved after expiry are retried (controller re-reads in the audit log), a pending request
#                       deleted mid-retry sees no further controller requests or log lines.
# Cases that cannot be shown on a release binary are INFO with the reason.
set -Euo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/evidence.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log" >&2; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
ev() { { echo "----- $*"; cat; } >>"$O/evidence.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
trap 'echo "$(date -u +%FT%TZ) ERR rc=$? line $LINENO: $BASH_COMMAND" >>"$O/proof.log"' ERR
PIDS=()
cleanup() { rc=$?; log "EXIT rc=$rc (line ${BASH_LINENO[0]:-?})"; for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done; wait 2>/dev/null; exit $rc; }
trap cleanup EXIT
R=/var/lib/rkcsrvap; rm -rf "$R"; mkdir -p "$R"
KC=   # current admin kubeconfig used by k()
k() { kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
SIGNER=kubernetes.io/kube-apiserver-client

log "[0] $SIDE rustkube $(sha256sum "$B/rustkube" | cut -c1-64)"
KV=v1.37.3; KSHA=9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c
curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl" || die "kubectl download"
echo "$KSHA  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha256 != pinned $KSHA"
chmod 0755 /usr/local/bin/kubectl
kubectl version --client -o json | python3 -Ic 'import json,sys; print("kubectl", json.load(sys.stdin)["clientVersion"]["gitVersion"])' | tee -a "$O/proof.log"
openssl version | tee -a "$O/proof.log"

wait_ready() { # kubeconfig pid label
  local i; for i in $(seq 1 240); do
    kill -0 "$2" 2>/dev/null || return 1
    [ -s "$1" ] && kubectl --kubeconfig "$1" --request-timeout=5s get --raw=/readyz >/dev/null 2>&1 && return 0; sleep 1
  done; return 1; }

# ---------------------------------------------------------------- CSR cases
# csr_cases <prefix> <ca-candidates...>; uses $KC; authenticates against every URL in ${AUTH_URLS[@]}
csr_cases() {
  local P=$1; shift; local CAS; CAS=("$@"); local d=$R/$P/csr; mkdir -p "$d"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$d/good.key" -out "$d/good.csr" -subj "/CN=rk-csr-alice/O=rk-csr-dev" 2>/dev/null
  openssl req -new -newkey rsa:2048 -nodes -keyout "$d/bad.key" -out "$d/bad.csr" -subj "/CN=rk-csr-bob/O=rk-csr-dev" 2>/dev/null
  mk() { cat <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: $1}
spec:
  request: $(base64 -w0 "$2")
  signerName: $SIGNER
  expirationSeconds: 3600
  usages: $3
EOF
  }
  local out
  out=$( { mk rk-csr-good "$d/good.csr" '[client auth, digital signature, key encipherment]'; echo ---
           mk rk-csr-bad "$d/bad.csr" '[client auth, digital signature, server auth]'; } | k create -f - 2>&1); log "$P create csrs: $out"
  out=$(k certificate approve rk-csr-good rk-csr-bad 2>&1); log "$P approve: $out"
  local t0=$SECONDS gc= bf= bc=
  while [ $((SECONDS - t0)) -lt 120 ]; do
    gc=$(k get csr rk-csr-good -o 'jsonpath={.status.certificate}' 2>/dev/null)
    bf=$(k get csr rk-csr-bad -o 'jsonpath={.status.conditions[?(@.type=="Failed")].status}' 2>/dev/null)
    bc=$(k get csr rk-csr-bad -o 'jsonpath={.status.certificate}' 2>/dev/null)
    if [ -n "$gc" ] && { [ "$bf" = True ] || [ -n "$bc" ]; }; then break; fi
    sleep 2
  done
  log "$P csr wait $((SECONDS - t0)) s: good cert=${gc:+yes} bad Failed=${bf:-none} bad cert=${bc:+yes}"
  k get csr rk-csr-good rk-csr-bad -o yaml 2>&1 | sed 's/^\(    certificate: \).\{60\}.*/\1<elided>/' | ev "$P csr objects"

  # (1a)
  local why=
  if [ -z "$gc" ]; then
    why="no status.certificate within 120 s of approval (conditions: $(k get csr rk-csr-good -o 'jsonpath={range .status.conditions[*]}{.type}={.status}/{.reason} {end}' 2>&1))"
  else
    echo "$gc" | base64 -d >"$d/good.crt" 2>/dev/null
    openssl x509 -in "$d/good.crt" -noout -subject -issuer -dates -ext extendedKeyUsage,keyUsage,basicConstraints 2>&1 | ev "$P issued cert"
    local ca vca=
    for ca in "${CAS[@]}"; do
      [ -s "$ca" ] || continue
      if openssl verify -CAfile "$ca" "$d/good.crt" >>"$O/proof.log" 2>&1; then vca=$ca; break; fi
    done
    if [ -z "$vca" ]; then why="openssl verify failed against every cluster CA candidate (${CAS[*]})"
    elif ! openssl x509 -in "$d/good.crt" -noout -ext extendedKeyUsage 2>/dev/null | grep -q "TLS Web Client Authentication"; then
      why="issued cert lacks the TLS Web Client Authentication EKU"
    else
      local u authbad= authok=() wo
      for u in "${AUTH_URLS[@]}"; do
        local ukc=$d/user-$(echo "$u" | tr -c 'a-z0-9' _).kubeconfig; rm -f "$ukc"
        kubectl config --kubeconfig "$ukc" set-cluster c --server="$u" --certificate-authority="$CA_KC" --embed-certs >/dev/null
        kubectl config --kubeconfig "$ukc" set-credentials u --client-certificate="$d/good.crt" --client-key="$d/good.key" --embed-certs >/dev/null
        kubectl config --kubeconfig "$ukc" set-context c --cluster=c --user=u >/dev/null; kubectl config --kubeconfig "$ukc" use-context c >/dev/null
        out=$(kubectl --kubeconfig "$ukc" --request-timeout=20s get namespaces -o name 2>&1); local rc=$?
        wo=$(kubectl --kubeconfig "$ukc" --request-timeout=20s auth whoami -o 'jsonpath={.status.userInfo.username} {.status.userInfo.groups}' 2>&1)
        log "$P cert auth $u: get ns rc=$rc: $(echo "$out" | head -2 | tr '\n' ' ') | whoami: $wo"
        if [ $rc -eq 0 ] || echo "$out" | grep -q "Forbidden"; then
          case "$wo" in rk-csr-alice\ *) authok+=("$u:$( [ $rc -eq 0 ] && echo 200 || echo 403)");;
            *Forbidden*) authok+=("$u:$( [ $rc -eq 0 ] && echo 200 || echo 403),whoami-403");;
            *) authbad="$u: whoami returned '$wo' (want username rk-csr-alice)";; esac
        else authbad="$u: $(echo "$out" | head -1 | cut -c1-160)"; fi
      done
      [ -n "$authbad" ] && why="issued + verified, but the cert does not authenticate: $authbad"
    fi
  fi
  if [ -z "$why" ]; then case_line "${P}_csr_client_issued" PASS "issued in $((SECONDS - t0))s-window, verifies vs $(basename "$vca"), clientAuth EKU, authenticates as rk-csr-alice (${authok[*]})"
  else case_line "${P}_csr_client_issued" FAIL "$why"; fi

  # (1b)
  local bmsg; bmsg=$(k get csr rk-csr-bad -o 'jsonpath={.status.conditions[?(@.type=="Failed")].reason}: {.status.conditions[?(@.type=="Failed")].message}' 2>&1)
  if [ "$bf" = True ] && [ -z "$bc" ]; then case_line "${P}_csr_invalid_failed" PASS "Failed condition, no certificate ($bmsg)"
  elif [ -n "$bc" ]; then case_line "${P}_csr_invalid_failed" FAIL "a certificate was issued for usages incl. server auth"
  else case_line "${P}_csr_invalid_failed" FAIL "no Failed condition within 120 s of approval (Failed=${bf:-absent})"; fi
}

# ---------------------------------------------------------------- VAP helpers
gen_obs() { k get validatingadmissionpolicy "$1" -o json 2>/dev/null | python3 -Ic '
import json,sys
v=json.load(sys.stdin); print(v["metadata"].get("generation",""), (v.get("status") or {}).get("observedGeneration","none"))'; }
wait_obs() { # name timeout -> echoes "gen obs secs", rc 0 when equal
  local t0=$SECONDS g o; while :; do
    read -r g o < <(gen_obs "$1"); [ -n "$g" ] && [ "$g" = "$o" ] && { echo "$g $o $((SECONDS - t0))"; return 0; }
    [ $((SECONDS - t0)) -ge "$2" ] && { echo "${g:-?} ${o:-?} $((SECONDS - t0))"; return 1; }; sleep 2; done; }
set_expr() { # name expr -> new generation
  local p; p=$(python3 -Ic 'import json,sys; print(json.dumps([{"op":"replace","path":"/spec/validations/0/expression","value":sys.argv[1]}]))' "$2")
  k patch validatingadmissionpolicy "$1" --type=json -p "$p" -o 'jsonpath={.metadata.generation}' 2>>"$O/proof.log"; }
vap_case() { # prefix
  local P=$1 n=rk-vap-$1 r g0 g1 g2 res=PASS why=()
  k create -f - >>"$O/proof.log" 2>&1 <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: $n}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules: [{apiGroups: [""], apiVersions: [v1], resources: [configmaps], operations: [CREATE]}]
  validations:
  - expression: "object.metadata.name != 'rk-vap-x0'"
    message: "rk-vap-x0 is denied"
EOF
  r=$(wait_obs "$n" 60); log "$P vap create: gen/obs/secs $r (informational)"
  for e in 1 2; do
    g1=$(gen_obs "$n" | cut -d' ' -f1); g2=$(set_expr "$n" "object.metadata.name != 'rk-vap-x$e'")
    if [ -z "$g2" ] || [ "$g2" = "$g1" ]; then res=FAIL; why+=("edit$e: generation did not advance ($g1 -> ${g2:-patch failed})"); continue; fi
    if r=$(wait_obs "$n" 60); then why+=("edit$e gen $g2 observed in ${r##* }s")
    else res=FAIL; why+=("edit$e: gen/obs $(echo "$r" | cut -d' ' -f1-2) after 60 s"); fi
    log "$P vap edit$e: gen/obs/secs $r"
  done
  k get validatingadmissionpolicy "$n" -o yaml 2>&1 | ev "$P vap after 2 edits"
  case_line "${P}_vap_observed_generation" "$res" "${why[*]}"
}

# ---------------------------------------------------------------- RBAC case
sar() { # user verb name -> true|false|ERR:...
  local o; o=$(k create -o 'jsonpath={.status.allowed}' -f - 2>&1 <<EOF
apiVersion: authorization.k8s.io/v1
kind: SubjectAccessReview
spec:
  user: $1
  groups: [system:authenticated]
  resourceAttributes: {group: certificates.k8s.io, resource: signers, verb: $2, name: "$3"}
EOF
  ); case "$o" in true) echo true;; false|"") echo false;; *) echo "ERR:$(echo "$o" | head -1 | cut -c1-120)";; esac; }
rbac_case() { # prefix
  local P=$1 C=system:controller:certificate-controller fails=() s
  s=$(sar $C sign $SIGNER);                              [ "$s" = true ]  || fails+=("sign $SIGNER=$s (want true)")
  local a; a=$(sar $C approve $SIGNER);                  [ "$a" = false ] || fails+=("approve $SIGNER=$a (want false)")
  local o1 o2 o3; o1=$(sar $C sign kubernetes.io/legacy-unknown); [ "$o1" = false ] || fails+=("sign legacy-unknown=$o1 (want false)")
  o2=$(sar $C sign example.com/custom);                  [ "$o2" = false ] || fails+=("sign example.com/custom=$o2 (want false)")
  o3=$(sar rk-csr-nobody sign $SIGNER);                  [ "$o3" = false ] || fails+=("rk-csr-nobody sign=$o3 (want false)")
  log "$P SAR $C: sign=$s approve=$a sign(legacy-unknown)=$o1 sign(example.com/custom)=$o2; rk-csr-nobody sign=$o3"
  k get clusterroles -o json >"$R/$P-clusterroles.json" 2>>"$O/proof.log"
  k get clusterrolebindings -o json >"$R/$P-clusterrolebindings.json" 2>>"$O/proof.log"
  local live; live=$(python3 -I - "$R/$P-clusterroles.json" "$R/$P-clusterrolebindings.json" "$SIGNER" 2>"$R/$P-signer-rules.txt" <<'PY'
import json, sys
roles = json.load(open(sys.argv[1]))["items"]; binds = json.load(open(sys.argv[2]))["items"]; signer = sys.argv[3]
ctrl = "system:controller:certificate-controller"; fix_role = "system:controller:validatingadmissionpolicy-status-controller"
bound = set()
for b in binds:
    for s in b.get("subjects") or []:
        if (s.get("kind") == "User" and s.get("name") == ctrl) or (s.get("kind") == "ServiceAccount" and s.get("namespace") == "kube-system" and s.get("name") == "certificate-controller") or (s.get("kind") == "Group" and s.get("name") == "system:authenticated"):
            bound.add(b["roleRef"]["name"])
bad = []
for r in roles:
    n = r["metadata"]["name"]
    for rule in r.get("rules") or []:
        res = rule.get("resources") or []
        groups = rule.get("apiGroups") or []
        if ("certificates.k8s.io" in groups or "*" in groups) and any(x in ("signers", "certificatesigningrequests", "certificatesigningrequests/approval", "certificatesigningrequests/status", "*") for x in res):
            print(f"  role {n}{' [bound to certificate-controller]' if n in bound else ''}: verbs={rule.get('verbs')} resources={res} resourceNames={rule.get('resourceNames')}", file=sys.stderr)
            if n == fix_role:
                bad.append(f"fix role {n} touches {res}")
            if n in bound and n != "cluster-admin" and "signers" in res and any(v in ("approve", "*") for v in rule.get("verbs") or []) and (not rule.get("resourceNames") or signer in rule["resourceNames"]):
                bad.append(f"{n} grants certificate-controller approve on {signer}")
print("fix-role-present" if any(r["metadata"]["name"] == fix_role for r in roles) else "fix-role-absent")
print("; ".join(bad))
PY
  )
  ev "$P live ClusterRole rules on certificates.k8s.io signers/CSRs" <"$R/$P-signer-rules.txt"
  local present bad; present=$(echo "$live" | sed -n 1p); bad=$(echo "$live" | sed -n 2p)
  [ -n "$bad" ] && fails+=("live RBAC: $bad")
  log "$P live RBAC: $present; signer/CSR rules: $(wc -l <"$R/$P-signer-rules.txt"); violations: ${bad:-none}"
  if [ ${#fails[@]} -eq 0 ]; then case_line "${P}_rbac_sign_only" PASS "SAR certificate-controller: sign $SIGNER allowed, approve denied, other signers denied; no live approve grant ($present)"
  else case_line "${P}_rbac_sign_only" FAIL "${fails[*]}"; fi
}

# ---------------------------------------------------------------- r8 cases (RC16FB-03-A typeChecking, RC16FB-01 I/K/J/L)
RKPY=$(cd "$(dirname "$0")" && pwd)/rkproof.py
py() { python3 -I "$RKPY" "$@"; }
VAP_STATUS_USER=system:serviceaccount:kube-system:validatingadmissionpolicy-status-controller
now_ms() { date +%s%3N; }
vap_wait_check() { # name expected-key timeout -> echoes "gen obs match tc secs"; rc 0 when obs == gen and typeChecking matches
  local t0=$SECONDS line g o m; while :; do
    line=$(k get validatingadmissionpolicy "$1" -o json 2>/dev/null | py vapcheck "$P_EXP" "$2"); read -r g o m _ <<<"$line"
    [ -n "$g" ] && [ "$g" = "$o" ] && [ "$m" = 1 ] && { echo "$line $((SECONDS - t0))s"; return 0; }
    [ $((SECONDS - t0)) -ge "$3" ] && { echo "$line $((SECONDS - t0))s"; return 1; }; sleep 1; done; }
crd_widget() { k create -f - >>"$O/proof.log" 2>&1 <<'YAML'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.rc17.example.com}
spec:
  group: rc17.example.com
  names: {plural: widgets, singular: widget, kind: Widget}
  scope: Namespaced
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
              size: {type: integer}
YAML
}
vap_r8_cases() { # prefix (server with --audit-log "$AUDIT")
  local P=$1 d=$R/$1/vap r n; mkdir -p "$d"; py vapcases "$d"; P_EXP=$d/expected.json
  crd_widget; local t0=$SECONDS
  until k get --raw /openapi/v3/apis/rc17.example.com/v1 2>/dev/null | grep -q '\.Widget"'; do
    [ $((SECONDS - t0)) -ge 60 ] && { log "$P widget CRD schema not served after 60 s"; break; }; sleep 1; done
  log "$P widget CRD schema wait $((SECONDS - t0)) s"
  kubectl --kubeconfig "$KC" get validatingadmissionpolicies -w --output-watch-events -o json \
    >"$O/$P-vap-watch.json" 2>"$O/$P-vap-watch.err" & local WPID=$!; PIDS+=("$WPID"); sleep 3
  for n in rk8-typeerr-builtin rk8-typeerr-crd rk8-typeerr-msgexpr rk8-clean rk8-unresolved rk8-gen; do
    k create -f "$d/policies/$n.json" >>"$O/proof.log" 2>&1 || log "$P create $n failed"; done
  local -A CASEOF=([rk8-typeerr-builtin]=vap_typecheck_builtin_warning [rk8-typeerr-crd]=vap_typecheck_crd_warning
    [rk8-typeerr-msgexpr]=vap_typecheck_message_expression_warning [rk8-clean]=vap_typecheck_clean_empty
    [rk8-unresolved]=vap_typecheck_unresolved_empty)
  for n in rk8-typeerr-builtin rk8-typeerr-crd rk8-typeerr-msgexpr rk8-clean rk8-unresolved; do
    if r=$(vap_wait_check "$n" "$n" 30); then case_line "${P}_${CASEOF[$n]}" PASS "$n [gen obs match typeChecking secs]: $(echo "$r" | cut -c1-300)"
    else case_line "${P}_${CASEOF[$n]}" FAIL "$n gen=$(echo "$r" | cut -d' ' -f1) obs=$(echo "$r" | cut -d' ' -f2) match=$(echo "$r" | cut -d' ' -f3) after 30 s; typeChecking=$(echo "$r" | cut -d' ' -f4- | cut -c1-240); want=$(python3 -Ic 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))[sys.argv[2]])[:200])' "$P_EXP" "$n")"; fi
    k get validatingadmissionpolicy "$n" -o yaml 2>&1 | ev "$P $n"
  done
  # (4) edits of rk8-gen: one recheck (status write) per generation
  local why=() res=PASS g
  if r=$(vap_wait_check rk8-gen rk8-gen 30); then why+=("g1 ok"); else res=FAIL; why+=("g1: $(echo "$r" | cut -c1-160)"); fi
  for g in 2 3 4 5; do
    local got; got=$(k patch validatingadmissionpolicy rk8-gen --type=merge -p "$(cat "$d/gen-edit-$g.json")" -o 'jsonpath={.metadata.generation}' 2>>"$O/proof.log")
    [ "$got" = "$g" ] || { res=FAIL; why+=("edit to g$g: generation ${got:-patch failed}"); }
    if r=$(vap_wait_check rk8-gen "rk8-gen@$g" 30); then why+=("g$g ok"); else res=FAIL; why+=("g$g: $(echo "$r" | cut -c1-160)"); fi
  done
  log "$P rk8-gen edits done; quiet 15 s for any extra status writes"; sleep 15
  kill "$WPID" 2>/dev/null; wait "$WPID" 2>/dev/null
  k get validatingadmissionpolicy rk8-gen -o yaml 2>&1 | ev "$P rk8-gen after 4 edits"
  local cnt; cnt=$(py vapcount "$O/$P-vap-watch.json" "$AUDIT" rk8-gen "$VAP_STATUS_USER"); echo "$cnt" | ev "$P rk8-gen status-write counts"
  local sum; sum=$(python3 -Ic '
import json,sys
c=json.loads(sys.argv[1]); pg=c["watch_status_writes_per_gen"]
ok = pg == {str(g): 1 for g in range(1, 6)} and c["audit_status_writes"] == 5 and c["audit_status_writes_ctrl"] == 5
print(("OK" if ok else "BAD"), "watch per-gen", json.dumps(pg, separators=(",",":")), "audit /status 200 writes", c["audit_status_writes"],
      "(status-controller", str(c["audit_status_writes_ctrl"]) + ")", "watch events", c["watch_events"])' "$cnt")
  [ "${sum%% *}" = OK ] || res=FAIL
  local others=() on oc
  for on in rk8-typeerr-builtin rk8-typeerr-crd rk8-typeerr-msgexpr rk8-clean rk8-unresolved; do
    oc=$(py vapcount "$O/$P-vap-watch.json" "$AUDIT" "$on" "$VAP_STATUS_USER" | python3 -Ic 'import json,sys; c=json.load(sys.stdin); print(c["audit_status_writes"], json.dumps(c["watch_status_writes_per_gen"],separators=(",",":")))')
    others+=("$on=$oc"); [ "${oc%% *}" = 1 ] || res=FAIL
  done
  case_line "${P}_vap_recheck_once_per_generation" "$res" "${sum#* }; ${why[*]}; untouched policies (audit writes, watch per-gen): ${others[*]}"
}

csr_r8_cases() { # prefix: RC16FB-01-I NumericString subject + RC16FB-01-K IPv4-mapped IPv6 / URI SAN
  local P=$1 d=$R/$1/csr8 c n out; mkdir -p "$d"
  local GO_SUBJ=3020310e300c060355041113053738373031310e300c06035504031305616c696365
  local GO_SAN=302387040a000007861b7370696666653a2f2f636c75737465722e6c6f63616c2f6e732f61
  # numeric_mapped_ip: CN=alice (PrintableString) + postalCode=78701 as NumericString; raw_go_subject: the r8 unit
  # test's RAW_NUMERIC_SUBJECT_HEX (adds serialNumber as INTEGER and OU as OCTET STRING, which Go skips).
  local -A SUBJ=([numeric_mapped_ip]=3020310e300c06035504031305616c696365310e300c060355041112053738373031
    [raw_go_subject]=303a310e300c06035504031305616c696365310e300c060355041112053738373031310a30080603550405020107310c300a060355040b0403726177)
  for c in numeric_mapped_ip raw_go_subject; do
    n=rk8-csr-${c//_/-}
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/$c.key" 2>/dev/null
    py mkcsr "$d/$c.key" "${SUBJ[$c]}" "$d/$c.csr" ip:::ffff:10.0.0.7 uri:SPIFFE://cluster.local/ns/a
    openssl req -in "$d/$c.csr" -noout -text 2>&1 | ev "$P $n request (openssl may not parse the INTEGER/OCTET STRING subject)"
    out=$(k create -f - 2>&1 <<YAML
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: $n}
spec:
  request: $(base64 -w0 "$d/$c.csr")
  signerName: $SIGNER
  expirationSeconds: 3600
  usages: [client auth, digital signature]
YAML
); log "$P create $n: $out"; echo "$out" >"$d/$c.create"
    out=$(k certificate approve "$n" 2>&1); log "$P approve $n: $out"
  done
  local t0=$SECONDS
  while [ $((SECONDS - t0)) -lt 60 ]; do
    [ -n "$(k get csr rk8-csr-numeric-mapped-ip -o 'jsonpath={.status.certificate}' 2>/dev/null)" ] && \
      [ -n "$(k get csr rk8-csr-raw-go-subject -o 'jsonpath={.status.certificate}' 2>/dev/null)" ] && break; sleep 2; done
  for c in numeric_mapped_ip raw_go_subject; do
    n=rk8-csr-${c//_/-}
    local gc; gc=$(k get csr "$n" -o 'jsonpath={.status.certificate}' 2>/dev/null)
    k get csr "$n" -o yaml 2>&1 | sed 's/^\(    certificate: \).\{60\}.*/\1<elided>/' | ev "$P $n object"
    if [ -z "$gc" ]; then
      case_line "${P}_csr_${c}_issued" FAIL "no certificate within 60 s (create: $(head -1 "$d/$c.create" | cut -c1-140); conditions: $(k get csr "$n" -o 'jsonpath={range .status.conditions[*]}{.type}={.status}/{.reason} {end}' 2>&1 | cut -c1-140))"
      continue
    fi
    echo "$gc" | base64 -d >"$d/$c.crt"
    openssl x509 -in "$d/$c.crt" -noout -text 2>&1 | ev "$P $n issued cert (openssl x509 -text)"
    local j vca=; j=$(py inspect "$d/$c.crt"); echo "$j" | ev "$P $n issued cert fields"
    for ca in "${NV_CAS[@]}"; do [ -s "$ca" ] && openssl verify -CAfile "$ca" "$d/$c.crt" >>"$O/proof.log" 2>&1 && { vca=$ca; break; }; done
    local verdict; verdict=$(python3 -Ic '
import json,sys
j=json.loads(sys.argv[1]); bad=[]
if j["subject_hex"]!=sys.argv[2]: bad.append("subject "+j["subject_hex"]+" != Go "+sys.argv[2])
if j["san_hex"]!=sys.argv[3]: bad.append("SAN "+str(j["san_hex"])+" != Go "+sys.argv[3])
if j["san_critical"]: bad.append("SAN critical with a non-empty subject")
print("; ".join(bad))' "$j" "$GO_SUBJ" "$GO_SAN")
    local subj san; subj=$(openssl x509 -in "$d/$c.crt" -noout -subject -nameopt RFC2253 2>&1); san=$(openssl x509 -in "$d/$c.crt" -noout -ext subjectAltName 2>&1 | tail -1 | sed 's/^ *//')
    [ -z "$vca" ] && verdict="${verdict:+$verdict; }openssl verify failed vs the cluster CA"
    openssl x509 -in "$d/$c.crt" -noout -ext extendedKeyUsage 2>/dev/null | grep -q "TLS Web Client Authentication" || verdict="${verdict:+$verdict; }no clientAuth EKU"
    if [ -z "$verdict" ]; then case_line "${P}_csr_${c}_issued" PASS "Go bytes: $subj (postalCode re-encoded PrintableString), SAN [$san] (::ffff:10.0.0.7 as 4 bytes, URI scheme lowercased), non-critical, verifies"
    else case_line "${P}_csr_${c}_issued" FAIL "$verdict ($subj; SAN $san)"; fi
  done
}

ce_cases() { # short-lived CA server: RC16FB-01-J (no issue at/after CA expiry, retried) + RC16FB-01-L (deleted pending CSR forgotten)
  local P=ce d=$R/ce/csr i n out; mkdir -p "$d"
  local SRV; SRV=$(kubectl --kubeconfig "$KC" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
  # access that outlives the CA: the admin subject re-issued by the CA key as a 1-day leaf (webpki ignores a trust
  # anchor's own validity), and a ServiceAccount token; both with --insecure-skip-tls-verify (the serving cert is clipped).
  kubectl --kubeconfig "$KC" config view --raw --minify -o 'jsonpath={.users[0].user.client-certificate-data}' | base64 -d >"$d/admin-src.crt" 2>/dev/null
  [ -s "$d/admin-src.crt" ] || cp "$(kubectl --kubeconfig "$KC" config view --raw --minify -o 'jsonpath={.users[0].user.client-certificate}')" "$d/admin-src.crt" 2>/dev/null
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/mint.key" 2>/dev/null
  py mkleaf "$CE/ca.crt" "$CE/data/pki/ca.key" "$d/admin-src.crt" "$d/mint.key" $(( $(date +%s) - 60 )) $(( $(date +%s) + 86400 )) "$d/mint.crt" 2>>"$O/proof.log"
  local KC_MINT=$d/mint.kubeconfig KC_TOK=$d/tok.kubeconfig
  for f in "$KC_MINT" "$KC_TOK"; do kubectl config --kubeconfig "$f" set-cluster c --server="$SRV" --insecure-skip-tls-verify=true >/dev/null
    kubectl config --kubeconfig "$f" set-context c --cluster=c --user=u >/dev/null; kubectl config --kubeconfig "$f" use-context c >/dev/null; done
  kubectl config --kubeconfig "$KC_MINT" set-credentials u --client-certificate="$d/mint.crt" --client-key="$d/mint.key" --embed-certs >/dev/null
  k create serviceaccount rk-ce-op -n default >>"$O/proof.log" 2>&1
  k create clusterrolebinding rk-ce-op --clusterrole=cluster-admin --serviceaccount=default:rk-ce-op >>"$O/proof.log" 2>&1
  local TOK; TOK=$(k create token rk-ce-op -n default --duration=2h 2>>"$O/proof.log")
  kubectl config --kubeconfig "$KC_TOK" set-credentials u --token="$TOK" >/dev/null
  local ADMIN_USER SA_USER=system:serviceaccount:default:rk-ce-op
  ADMIN_USER=$(k auth whoami -o 'jsonpath={.status.userInfo.username}' 2>&1)
  log "$P whoami: admin=$ADMIN_USER mint=$(kubectl --kubeconfig "$KC_MINT" --request-timeout=10s auth whoami -o 'jsonpath={.status.userInfo.username}' 2>&1 | head -1) token=$(kubectl --kubeconfig "$KC_TOK" --request-timeout=10s auth whoami -o 'jsonpath={.status.userInfo.username}' 2>&1 | head -1)"
  ck() { local f o; for f in "$KC_MINT" "$KC_TOK" "$KC"; do o=$(kubectl --kubeconfig "$f" --request-timeout=10s "$@" 2>&1) && { echo "$o"; return 0; }; done; echo "$o"; return 1; }
  mkcsr_obj() { openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$d/$1.key" -out "$d/$1.csr" -subj "/CN=$1" 2>/dev/null
    cat >"$d/$1.yaml" <<YAML
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: $1}
spec:
  request: $(base64 -w0 "$d/$1.csr")
  signerName: $SIGNER
  usages: [client auth, digital signature]
YAML
    ck create -f "$d/$1.yaml"; }
  for i in $(seq -w 0 10) post del; do out=$(mkcsr_obj "rk-ce-$i"); log "$P create rk-ce-$i: $out"; done
  local lead=$(( CA_END - $(date +%s) ))
  log "$P setup done; CA notAfter $CA_END ($(date -u -d @"$CA_END" +%T)), $lead s left"
  if [ "$lead" -lt 10 ]; then
    for c in csr_ca_expiry_never_issued_at_expiry csr_ca_expiry_signing_retried csr_deleted_pending_no_retries; do case_line "${P}_$c" FAIL "harness: setup overran the CA window ($lead s left)"; done; return; fi
  local -A APP_MS APP_RC
  for i in $(seq -w 0 10); do
    local at=$(( CA_END - 8 + 10#$i )); while [ "$(date +%s)" -lt "$at" ]; do sleep 0.05; done
    APP_MS[$i]=$(now_ms); out=$(ck certificate approve "rk-ce-$i"); APP_RC[$i]=$?; log "$P approve rk-ce-$i at $(( ${APP_MS[$i]} - CA_END * 1000 )) ms vs CA notAfter (rc ${APP_RC[$i]}): $out"
  done
  while [ "$(date +%s)" -lt $(( CA_END + 3 )) ]; do sleep 0.1; done
  local POST_MS DEL_APP_MS; POST_MS=$(now_ms); out=$(ck certificate approve rk-ce-post rk-ce-del); DEL_APP_MS=$(now_ms); log "$P approve rk-ce-post rk-ce-del: $out"
  sleep 15
  local DEL_MS DEL_DONE_MS LOGOFF; DEL_MS=$(now_ms); LOGOFF=$(stat -c %s "$O/ce-rk.log")
  out=$(ck delete csr rk-ce-del --wait=true); DEL_DONE_MS=$(now_ms); log "$P delete rk-ce-del (pending signing): $out"
  sleep 25
  local REUSE_MS REUSE_LOGOFF; REUSE_LOGOFF=$(stat -c %s "$O/ce-rk.log")
  out=$(mkcsr_obj rk-ce-del); REUSE_MS=$(now_ms); log "$P recreate rk-ce-del: $out; approve: $(ck certificate approve rk-ce-del)"
  sleep 10
  local END_MS; END_MS=$(now_ms)
  log "$P server alive after CA expiry: $(kill -0 "$CE_PID" 2>/dev/null && echo yes || echo NO)"
  # ---- J: certificates vs the CA's notAfter
  local viol=() issued=() none=() lit=0 gc j
  for i in $(seq -w 0 10) post; do
    gc=$(ck get csr "rk-ce-$i" -o 'jsonpath={.status.certificate}' | grep -v '^error' ); local cond; cond=$(ck get csr "rk-ce-$i" -o 'jsonpath={range .status.conditions[*]}{.type}{" "}{end}')
    local rel=n/a; [ -n "${APP_MS[$i]:-}" ] && rel=$(( ${APP_MS[$i]} - CA_END * 1000 ))
    if [ -n "$gc" ] && echo "$gc" | base64 -d >"$d/rk-ce-$i.crt" 2>/dev/null && j=$(py inspect "$d/rk-ce-$i.crt" 2>/dev/null); then
      local nb na; nb=$(echo "$j" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["not_before"])'); na=$(echo "$j" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["not_after"])')
      local at=$(( nb + 300 ))  # the signer backdates notBefore by 300 s
      issued+=("$i(approve${rel}ms,issued@$(( at - CA_END ))s,notAfter$(( na - CA_END ))s)")
      [ "$na" -ge "$CA_END" ] && lit=$((lit + 1))
      [ "$na" -gt "$CA_END" ] && viol+=("rk-ce-$i notAfter $na > CA $CA_END")
      [ "$at" -ge "$CA_END" ] && viol+=("rk-ce-$i issued at CA+$(( at - CA_END ))s (notBefore $nb + 300 s backdate)")
      [ "$rel" != n/a ] && [ "$rel" -ge 0 ] && viol+=("rk-ce-$i approved ${rel} ms after expiry yet issued")
      openssl x509 -in "$d/rk-ce-$i.crt" -noout -subject -dates 2>&1 | ev "$P rk-ce-$i cert"
    else none+=("$i(approve${rel}ms${cond:+,$cond})"); fi
  done
  log "$P issued: ${issued[*]:-none}; no cert: ${none[*]:-none}"
  if [ ${#issued[@]} -eq 0 ]; then case_line "${P}_csr_ca_expiry_never_issued_at_expiry" FAIL "no certificate at all, also for requests approved before expiry (signer inactive): no cert ${none[*]}"
  elif [ ${#viol[@]} -gt 0 ]; then case_line "${P}_csr_ca_expiry_never_issued_at_expiry" FAIL "${viol[*]}; issued ${issued[*]}"
  else case_line "${P}_csr_ca_expiry_never_issued_at_expiry" PASS "every cert issued before CA notAfter (clipped to it: $lit with notAfter == CA notAfter, none later); approved at/after expiry: no cert. issued ${issued[*]}; no cert ${none[*]}"; fi
  # ---- J: retries (no log line exists for a signing retry; the controller's re-reads of the request are audited)
  local EXCL="$ADMIN_USER,$SA_USER" vis post_a logn
  vis=$(py csraudit "$AUDIT" '*rk-ce-' 0 "$END_MS" "$EXCL" | python3 -Ic 'import json,sys; c=json.load(sys.stdin); print(c["gets"], json.dumps(c["groups"],separators=(",",":"))[:300])')
  post_a=$(py csraudit "$AUDIT" rk-ce-post "$POST_MS" "$END_MS" "$EXCL"); echo "$post_a" | ev "$P rk-ce-post controller audit after approve"
  logn=$(grep -c 'rk-ce-post' "$O/ce-rk.log")
  local pg pc; pg=$(echo "$post_a" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["gets"])')
  pc=$(ck get csr rk-ce-post -o 'jsonpath={.status.certificate}{"|"}{range .status.conditions[*]}{.type}{" "}{end}')
  if [ "${vis%% *}" = 0 ]; then case_line "${P}_csr_ca_expiry_signing_retried" INFO "unobservable on a release binary: no controller GET of any rk-ce-* request in the audit log and no signing-retry log line (non-operator records: ${vis#* }); rk-ce-post cert|conditions=$pc"
  elif [ "$pg" -ge 2 ] && [ "${pc%%|*}" = "" ] && ! echo "$pc" | grep -q Failed; then
    case_line "${P}_csr_ca_expiry_signing_retried" PASS "approved at CA+3s: $pg controller re-reads in $(( (END_MS - POST_MS) / 1000 )) s ($(echo "$post_a" | python3 -Ic 'import json,sys; g=json.load(sys.stdin)["get_ms"]; print("gaps ms", [b-a for a,b in zip(g,g[1:])][:12])')), no certificate, no Failed (conditions: ${pc#*|}); server log lines naming it: $logn"
  else local pcc=${pc%%|*}; case_line "${P}_csr_ca_expiry_signing_retried" FAIL "approved at CA+3s: controller re-reads=$pg, cert=${pcc:+present}, conditions=${pc#*|}, log lines=$logn"; fi
  # ---- L: deleted while pending signing
  local pre post2 pl
  pre=$(py csraudit "$AUDIT" rk-ce-del "$DEL_APP_MS" "$DEL_MS" "$EXCL" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["gets"])')
  post2=$(py csraudit "$AUDIT" rk-ce-del $(( DEL_DONE_MS + 1000 )) "$REUSE_MS" "$EXCL"); echo "$post2" | ev "$P rk-ce-del non-operator audit after delete"
  pl=$(tail -c +$(( LOGOFF + 1 )) "$O/ce-rk.log" | head -c $(( REUSE_LOGOFF - LOGOFF )) | grep -c 'rk-ce-del')
  local pn; pn=$(echo "$post2" | python3 -Ic 'import json,sys; c=json.load(sys.stdin); print(c["n"], json.dumps(c["groups"],separators=(",",":")))')
  local reuse; reuse=$(py csraudit "$AUDIT" rk-ce-del "$REUSE_MS" "$END_MS" "$EXCL" | python3 -Ic 'import json,sys; c=json.load(sys.stdin); g=c["get_ms"]; print(f"first controller GET {g[0]-int(sys.argv[1])} ms after recreate, {len(g)} GETs in 10 s" if g else "no controller GET in 10 s")' "$REUSE_MS")
  if [ "${vis%% *}" = 0 ]; then case_line "${P}_csr_deleted_pending_no_retries" INFO "unobservable: controller requests not in the audit log; log lines after delete=$pl; name reuse: $reuse"
  elif [ "$pre" -lt 2 ]; then case_line "${P}_csr_deleted_pending_no_retries" FAIL "precondition: only $pre signing retries (controller GETs) before the delete, so it was never pending signing; after delete: ${pn}, log lines $pl"
  elif [ "${pn%% *}" = 0 ] && [ "$pl" = 0 ]; then case_line "${P}_csr_deleted_pending_no_retries" PASS "$pre retries before delete; 0 controller requests and 0 server log lines naming it in the 24 s after delete (+1 s grace); name reuse: $reuse"
  else case_line "${P}_csr_deleted_pending_no_retries" FAIL "$pre retries before delete; after delete: controller requests ${pn}, server log lines $pl; name reuse: $reuse"; fi
  log "$P all non-operator rk-ce-* GETs/groups: $vis"
}

# ================================================================ standalone
log "[1] standalone"
mkdir -p "$R/sa"; KC=$R/sa/admin.kubeconfig
"$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6443 \
  --advertise-host 127.0.0.1 --node-name rkcsr-node --data-dir "$R/sa/data" --kubeconfig "$KC" >"$O/sa-rk.log" 2>&1 & SA_PID=$!; PIDS+=("$SA_PID")
if wait_ready "$KC" "$SA_PID"; then
  CA_KC=$R/sa/ca-kubeconfig.pem
  kubectl --kubeconfig "$KC" config view --raw --minify -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$CA_KC"
  AUTH_URLS=("$(kubectl --kubeconfig "$KC" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')")
  mapfile -t SA_CAS < <(echo "$CA_KC"; find "$R/sa/data" -name 'ca*.crt' -o -name 'ca*.pem' 2>/dev/null | sort)
  log "sa CA candidates: ${SA_CAS[*]}"
  csr_cases sa "${SA_CAS[@]}"
  vap_case sa
  rbac_case sa
else
  log "standalone server never ready"; tail -40 "$O/sa-rk.log" >&2
  for c in csr_client_issued csr_invalid_failed vap_observed_generation rbac_sign_only; do case_line "sa_$c" FAIL "harness: standalone server never ready"; done
fi
kill -TERM "$SA_PID" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$SA_PID" 2>/dev/null || break; sleep 1; done; kill -9 "$SA_PID" 2>/dev/null; wait "$SA_PID" 2>/dev/null

# ================================================================ standalone, r8 cases (audit log on)
log "[1b] standalone r8 cases: typeChecking, recheck per generation, Go-encoded client subject/SANs"
NV=$R/nv; mkdir -p "$NV"; KC=$NV/admin.kubeconfig; AUDIT=$O/nv-audit.jsonl
"$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6444 \
  --advertise-host 127.0.0.1 --node-name rkcsr-nv --data-dir "$NV/data" --kubeconfig "$KC" --audit-log "$AUDIT" >"$O/nv-rk.log" 2>&1 & NV_PID=$!; PIDS+=("$NV_PID")
if wait_ready "$KC" "$NV_PID"; then
  CA_KC=$NV/ca-kubeconfig.pem
  kubectl --kubeconfig "$KC" config view --raw --minify -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$CA_KC"
  mapfile -t NV_CAS < <(echo "$CA_KC"; find "$NV/data" -name 'ca*.crt' 2>/dev/null | sort)
  vap_r8_cases nv
  csr_r8_cases nv
else
  log "nv server never ready"; tail -40 "$O/nv-rk.log" >&2
  for c in vap_typecheck_builtin_warning vap_typecheck_crd_warning vap_typecheck_message_expression_warning vap_typecheck_clean_empty \
    vap_typecheck_unresolved_empty vap_recheck_once_per_generation csr_numeric_mapped_ip_issued csr_raw_go_subject_issued; do
    case_line "nv_$c" FAIL "harness: nv server never ready"; done
fi
kill -TERM "$NV_PID" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$NV_PID" 2>/dev/null || break; sleep 1; done; kill -9 "$NV_PID" 2>/dev/null; wait "$NV_PID" 2>/dev/null

# ================================================================ 3-voter HA
log "[2] 3-voter HA"
H=$R/ha; mkdir -p "$H"
declare -A IP API RAFT VPID VKC
for i in 1 2 3; do IP[$i]=127.0.0.1$i; API[$i]=1644$i; RAFT[$i]=2380$i; done
"$B/rustkube-server-single" ha-pki --out "$H/pki" --voters 1,2,3 --san "${IP[1]}" --san "${IP[2]}" --san "${IP[3]}" >"$O/ha-pki.log" 2>&1 || die "ha-pki: $(tail -3 "$O/ha-pki.log")"
IC="1=${IP[1]}:${RAFT[1]},2=${IP[2]}:${RAFT[2]},3=${IP[3]}:${RAFT[3]}"
start_voter() {
  "$B/rustkube-server-single" server --ha-cluster --disable-agent --no-metrics --node-id "$1" --node-name "cp-$1" \
    --initial-cluster "$IC" --bind-addr "${IP[$1]}:${API[$1]}" --advertise-host "${IP[$1]}" \
    --data-dir "$H/node-$1" --pki-dir "$H/pki" >>"$O/ha-node-$1.log" 2>&1 & VPID[$1]=$!; PIDS+=("${VPID[$1]}"); }
for i in 1 2 3; do start_voter $i; done
raft_status() { kubectl --kubeconfig "${VKC[$1]}" --request-timeout=5s get --raw /raft/status 2>&1; }
mk_vkc() { # rewrite voter-1's admin kubeconfig per voter
  for i in 1 2 3; do VKC[$i]=$H/voter-$i.kubeconfig
    install -m 0600 "$H/node-1/admin.kubeconfig" "${VKC[$i]}"
    kubectl --kubeconfig "${VKC[$i]}" config set-cluster "$(kubectl --kubeconfig "${VKC[$i]}" config view -o 'jsonpath={.contexts[0].context.cluster}')" \
      --server="https://${IP[$i]}:${API[$i]}" >/dev/null
    log "voter-$i kubeconfig server: $(kubectl --kubeconfig "${VKC[$i]}" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')"; done; }
for _ in $(seq 1 120); do [ -s "$H/node-1/admin.kubeconfig" ] && break; sleep 1; done
HA_OK=1
if [ -s "$H/node-1/admin.kubeconfig" ]; then mk_vkc; for i in 1 2 3; do wait_ready "${VKC[$i]}" "${VPID[$i]}" || { HA_OK=; log "voter $i never ready"; }; done
else HA_OK=; log "voter-1 admin.kubeconfig never appeared"; fi
if [ -n "$HA_OK" ]; then for i in 1 2 3; do  # each per-voter kubeconfig must reach that voter
  got=$(raft_status $i | python3 -Ic 'import json,sys; print(json.load(sys.stdin).get("id"))' 2>&1)
  [ "$got" = "$i" ] || die "voter-$i kubeconfig reaches raft id '$got', not $i"; done; fi
find_leader() { # among the given voter ids: the one whose own /raft/status says role=leader, or the nonzero `leader`
  # id every responding voter agrees on (and that is itself in the set) -> echo its id
  local t0=$SECONDS v raw n=0 ans; while [ $((SECONDS - t0)) -lt "$1" ]; do raw=; n=$((n + 1))
    for v in "${@:2}"; do raw+="$v $(raft_status "$v" | tr -d '\n')"$'\n'; done
    ans=$(printf '%s' "$raw" | python3 -Ic '
import json, sys
want = set(sys.argv[1:]); roles = {}; hints = set()
for line in sys.stdin.read().splitlines():
    v, _, body = line.partition(" ")
    try:
        st = json.loads(body)
    except ValueError:
        continue
    if str(st.get("id")) != v:
        continue  # only the voter own status counts
    roles[v] = st.get("role")
    if st.get("leader"):
        hints.add(str(st["leader"]))
lead = [v for v, r in roles.items() if r == "leader"]
if len(lead) == 1:
    print(lead[0])
elif not lead and len(hints) == 1 and roles and hints <= want:
    print(next(iter(hints)))
' "${@:2}")
    if [ $n -eq 1 ] || [ $((n % 15)) -eq 0 ] || [ -n "$ans" ]; then printf '%s' "$raw" | sed "s/^/  raft\/status try $n voter /" >>"$O/proof.log"; fi
    [ -n "$ans" ] && { echo "$ans"; return 0; }; sleep 1; done; return 1; }
kcm_holder() { k -n kube-system get lease kube-controller-manager -o 'jsonpath={.spec.holderIdentity}' 2>/dev/null; }
LEADER=; [ -n "$HA_OK" ] && LEADER=$(find_leader 60 1 2 3)
if [ -n "$HA_OK" ] && [ -n "$LEADER" ]; then
  for i in 1 2 3; do raft_status $i | ev "ha voter $i /raft/status"; done
  FOLLOWER=$(( LEADER % 3 + 1 )); KC=${VKC[$FOLLOWER]}   # writes go through a follower (forwarded to the leader)
  log "ha leader=voter-$LEADER, admin via follower voter-$FOLLOWER, kcm lease holder=$(kcm_holder)"
  CA_KC=$H/ca-kubeconfig.pem
  kubectl --kubeconfig "$KC" config view --raw --minify -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$CA_KC"
  AUTH_URLS=(); for i in 1 2 3; do AUTH_URLS+=("https://${IP[$i]}:${API[$i]}"); done
  mapfile -t HA_CAS < <(echo "$CA_KC"; echo "$H/pki/ca.crt"; find "$H/pki" "$H/node-1" -name 'ca*.crt' 2>/dev/null | grep -vx "$H/pki/ca.crt" | sort)
  log "ha CA candidates: ${HA_CAS[*]}"
  csr_cases ha "${HA_CAS[@]}"
  vap_case ha
  rbac_case ha

  # (2b) leader SIGKILL
  N=rk-vap-ha; before=$(kcm_holder)
  log "ha (2b) SIGKILL Raft leader voter-$LEADER (pid ${VPID[$LEADER]}); kcm lease holder before=$before"
  kill -9 "${VPID[$LEADER]}"; wait "${VPID[$LEADER]}" 2>/dev/null
  SURV=(); for i in 1 2 3; do [ "$i" != "$LEADER" ] && SURV+=("$i"); done
  if NEWL=$(find_leader 60 "${SURV[@]}"); then
    KC=${VKC[$NEWL]}
    log "ha new Raft leader voter-$NEWL"
    g1=$(gen_obs "$N" | cut -d' ' -f1); g2=$(set_expr "$N" "object.metadata.name != 'rk-vap-x3'")
    if [ -z "$g2" ] || [ "$g2" = "$g1" ]; then case_line ha_vap_observed_generation_after_leader_kill FAIL "edit after failover: generation did not advance ($g1 -> ${g2:-patch failed})"
    elif r=$(wait_obs "$N" 120); then case_line ha_vap_observed_generation_after_leader_kill PASS "leader voter-$LEADER killed, new leader voter-$NEWL; gen $g2 observed in ${r##* }s (kcm lease $before -> $(kcm_holder))"
    else case_line ha_vap_observed_generation_after_leader_kill FAIL "after killing leader voter-$LEADER (new voter-$NEWL), gen/obs $(echo "$r" | cut -d' ' -f1-2) after 120 s (kcm lease $before -> $(kcm_holder))"; fi
    k get validatingadmissionpolicy "$N" -o yaml 2>&1 | ev "ha vap after failover edit"
  else
    case_line ha_vap_observed_generation_after_leader_kill FAIL "harness: no new Raft leader among voters ${SURV[*]} within 60 s"
  fi
else
  log "HA cluster not ready (ready=${HA_OK:-no}, leader=${LEADER:-none})"; for i in 1 2 3; do tail -30 "$O/ha-node-$i.log" >&2; done
  for c in csr_client_issued csr_invalid_failed vap_observed_generation rbac_sign_only vap_observed_generation_after_leader_kill; do case_line "ha_$c" FAIL "harness: HA cluster not ready"; done
fi
for i in 1 2 3; do kill -TERM "${VPID[$i]}" 2>/dev/null; done; sleep 3

# ================================================================ standalone, short-lived signing CA
log "[3] standalone with a pre-made CA that expires mid-run (CSR at CA expiry; CSR deleted while pending signing)"
CE=$R/ce; mkdir -p "$CE/data/pki"; chmod 0700 "$CE/data" "$CE/data/pki"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$CE/data/pki/ca.key" 2>/dev/null; chmod 0600 "$CE/data/pki/ca.key"
CA_LIFE=170; NOW=$(date +%s); CA_END=$((NOW + CA_LIFE))
py mkca "$CE/data/pki/ca.key" rk-ce-short-ca $((NOW - 3600)) "$CA_END" "$CE/data/pki/ca.crt" || die "mkca"
cp "$CE/data/pki/ca.crt" "$CE/ca.crt"; openssl x509 -in "$CE/ca.crt" -noout -subject -dates | ev "ce pre-made CA"
KC=$CE/admin.kubeconfig; AUDIT=$O/ce-audit.jsonl
"$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6445 \
  --advertise-host 127.0.0.1 --node-name rkcsr-ce --data-dir "$CE/data" --kubeconfig "$KC" --audit-log "$AUDIT" >"$O/ce-rk.log" 2>&1 & CE_PID=$!; PIDS+=("$CE_PID")
if wait_ready "$KC" "$CE_PID"; then
  log "ce ready, CA notAfter in $((CA_END - $(date +%s))) s; server CA = pre-made: $(cmp -s "$CE/ca.crt" "$CE/data/pki/ca.crt" && echo yes || echo NO)"
  ce_cases
else
  log "ce server never ready"; tail -40 "$O/ce-rk.log" >&2
  for c in csr_ca_expiry_never_issued_at_expiry csr_ca_expiry_signing_retried csr_deleted_pending_no_retries; do case_line "ce_$c" FAIL "harness: server with the pre-made CA never ready"; done
fi
kill -TERM "$CE_PID" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$CE_PID" 2>/dev/null || break; sleep 1; done; kill -9 "$CE_PID" 2>/dev/null; wait "$CE_PID" 2>/dev/null
log "cases: $(grep -c ' PASS ' "$O/cases.txt") PASS, $(grep -c ' FAIL ' "$O/cases.txt") FAIL, $(grep -c ' INFO ' "$O/cases.txt") INFO ($SIDE)"
exit 0
