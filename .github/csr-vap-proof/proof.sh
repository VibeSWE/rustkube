#!/usr/bin/env bash
# csr-vap-proof: RC16FB-01 + RC16FB-03 on a RELEASE rustkube binary with real kubectl v1.37.3, in two topologies:
#   sa_*  standalone `server --single-node --fake-runtime` on 127.0.0.1:6443
#   ha_*  three `server --ha-cluster --disable-agent` voters on one host (127.0.0.11-13, distinct ports + data dirs,
#         shared `ha-pki`); the Raft leader is read from each voter's own `GET /raft/status`.
# proof.sh <bin-dir> <side> <out-dir>; every case writes `CASE <id> PASS|FAIL <why>` to <out>/cases.txt.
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
log "cases: $(grep -c ' PASS ' "$O/cases.txt") PASS, $(grep -c ' FAIL ' "$O/cases.txt") FAIL ($SIDE)"
exit 0
