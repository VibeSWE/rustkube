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
# r9 cases (audit2 CHANGES REQUIRED on r8), on the same nv server:
#   nv_r9_csr_malformed_*_match_go  MATCH GO per shape (coordinator 2026-12-14): a postalCode/OU value Go's
#                       x509.ParseCertificateRequest rejects (bad NumericString / PrintableString / IA5String chars,
#                       control bytes in PrintableString, invalid UTF-8, odd BMPString) -> 4xx at create, never signed;
#                       one Go accepts (control bytes in UTF8String, over the RFC 5280 bound, 4 KiB, BOOLEAN) -> created,
#                       signed, issued subject = Go's signer bytes. Every response + issued subject in evidence.txt.
#   nv_r9_vap_bigcrd_controller_responsive  a policy on a 6000-property CRD (5000 spec + 1000 status) type checks
#                       while a clean policy still gets its status within 10 s and /readyz stays 200 under 2 s.
# r9 coordinator additions (head 10d77d97a):
#   nv_csr_r9_malformed_new_csr_422  a NEW request with a Go-rejected subject -> exactly 422, not stored
#   nv_csr_r9_numericstring_cn_o_signs  CN/O NumericString -> signed, issued subject = Go's signer bytes (O, CN Printable)
#   nv_csr_r9_vap_over_budget_deterministic_warning_others_reconcile  a policy over the 500k type-check work budget
#                       writes exactly one limit warning, byte-identical across two generations; a policy created
#                       afterwards is observed within 10 s
#   st_csr_r9_malformed_stored_approved_never_signed_no_hotloop  rc16 bytes (the 4th arg) store + approve a request with
#                       a Go-rejected subject; the side's binary starts on that data dir: 75 s with no certificate, no
#                       Failed, and certificate-controller re-reads (audit log) backing off from 200 ms, never > 10 in 10 s
#   ha_csr_r9_ha_takeover_rewrites_no_status  SIGKILL the Raft leader: 25 s after the new leader, every CSR and VAP keeps
#                       its resourceVersion and status (any rewrite fails)
# r10 (audit2 r9 CHANGES REQUIRED):
#   nv_csr_r10_malformed_oid_or_high_tag_next_to_valid_cn  upstream parity (K3s v1.37.3 oracle run 49282098698):
#                       valid CN + a malformed attribute-type OID (non-minimal / truncated) -> 422 naming spec.request,
#                       not stored; valid CN + a high-tag-number O value -> 201, stored byte-identical,
#                       issued subject exactly CN=alice (the attribute dropped)
#   nv_csr_r10_gt_frac5z_accepted_signed_cn_only / nv_csr_r10_gt_frac50z_422_not_stored  GeneralizedTime O value with
#                       ".5Z" -> 201, byte-identical, issued CN=alice only; ".50Z" -> 422 naming spec.request, not stored
#                       (message: nv_csr_r10_gt_frac50z_message_info); oracle run 49285956809
#   nv_csr_r10_oid_<v>_message_info  INFO, never counted: our 422 text vs upstream's asn1 message (match|mismatch)
#   st_csr_r10_malformed_oid_stored_approved_never_signed  the malformed-OID variants stored + approved by rc16: never signed,
#                       no Failed, one resourceVersion over 5 samples 20 s apart, >= 3 signer re-reads (audit log)
#   nv_csr_r10_vap_huge_gvr_product_incomplete_warning  40 x 10 x 40 unresolvable GVRs: an "incomplete" warning
#                       identical across two generations; a follow-up valid policy observed within 30 s
#   nv_csr_r10_vap_many_typed_diagnostics_size_limit  400 bad long field refs: status written (obs == gen), marked
#                       incomplete/truncated, no size error in the server log; fixing half reconciles at a new generation
# r11 (audit2 r10 FB-03-F):
#   nv_csr_r11_vap_big_message_clean_status_observed  one validation "true" with a 1,560,000-byte ASCII message, sent
#                       with kubectl create -f: observedGeneration == generation within 60 s, typeChecking present and
#                       clean (no expressionWarnings); a refused create is a FAIL with the API's message
#   k3s_r11_vap_big_message_upstream_info  the same object on sha-pinned K3s v1.37.3+k3s1: accept/refuse,
#                       observedGeneration, typeChecking (INFO, never counted)
# r12 (coordinator 2026-12-14):
#   nv_csr_r10_vap_many_typed_diagnostics_size_limit  CORRECTED: the typeChecking JSON (~360 KB) goes to python on STDIN
#                       (r10/r11 passed it as one argv: E2BIG, a false "0 warnings"); 400 x ~900 B fits under the 1.5 MiB
#                       object limit, so upstream writes all 400 warnings with NO truncation marker: want exactly 400
#                       warnings, no marker, obs == gen; the half fix -> exactly 200 at a new generation
#   nv_csr_r12_vap_over_limit_matches_upstream  near-limit policy (one validation "true" with a 1,480,000-byte message +
#                       200 bad field refs of ~300 chars: the object fits, object + typeChecking does not): RustKube's
#                       (obs == gen within 120 s, warning count, truncation marker) == K3s v1.37.3 with embedded etcd
#                       (--cluster-init: etcd's 1.5 MiB request limit, like kind) doing the same; oracle missing = FAIL
#   nv_csr_r12_no_status_too_large_after_fallback [RC16FB-03-H]  the same near-limit policy: its full result is refused but a
#                       smaller fallback (minimal incomplete result / observedGeneration only) is stored, so: observedGeneration
#                       == generation, resourceVersion unchanged over 60 s, and NO StatusTooLarge Event before or 45 s after a
#                       clean restart (r12 design: the Event only when the generation could not be observed at all)
#   nv_csr_r12_status_too_large_event_once_across_restart [RC16FB-03-I]  an AT-LIMIT policy (one clean "true" validation whose
#                       message length is binary-searched to the largest accepted create, so no status write fits, not even
#                       observedGeneration alone): resourceVersion unchanged over 60 s (no rewrite loop), observedGeneration
#                       absent, exactly ONE StatusTooLarge Event for its UID, still exactly one 45 s after a clean restart
#   st_csr_r10_malformed_oid_stored_approved_never_signed  INFO since r12: upstream and rc16 refuse both variants at create,
#                       and a direct-store writer would need a same-length re-signed request swapped inside the protobuf
#                       value plus the rk_offline_put tool (not on this harness base): NOT_COVERED
# Cases that cannot be shown on a release binary are INFO with the reason.
set -Euo pipefail
B=$1; SIDE=$2; O=$3; B16=${4:-$1}   # <rc16-bin-dir>: the writer of the stored malformed request (st case)
mkdir -p "$O"; : >"$O/cases.txt"; : >"$O/evidence.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log" >&2; }
# audit2 ledger ids (user rule 2026-12-14; coordinator for r12): counted cases without one are [parity]; INFO lines carry none
declare -A TAG=([nv_csr_r12_status_too_large_event_once_across_restart]="[RC16FB-03-I]" [nv_csr_r12_no_status_too_large_after_fallback]="[RC16FB-03-H]"
  [nv_csr_r12j_status_too_large_event_delivered_once]="[RC16FB-03-J]" [ha_csr_r12j_status_too_large_event_no_duplicate_after_takeover]="[RC16FB-03-J]"
  [nv_csr_r12j_event_failure_no_status_put_rerun]="[RC16FB-03-J]")
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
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
  local ADMIN_USER
  ADMIN_USER=$(k auth whoami -o 'jsonpath={.status.userInfo.username}' 2>&1)
  log "$P whoami: admin=$ADMIN_USER mint=$(kubectl --kubeconfig "$KC_MINT" --request-timeout=10s auth whoami -o 'jsonpath={.status.userInfo.username}' 2>&1 | head -1) token=$(kubectl --kubeconfig "$KC_TOK" --request-timeout=10s auth whoami -o 'jsonpath={.status.userInfo.username}' 2>&1 | head -1)"
  # r8 run: the re-issued admin cert gets 401 once the CA has expired (the token does not), so the token goes first.
  ck() { local f o; for f in "$KC_TOK" "$KC_MINT" "$KC"; do o=$(kubectl --kubeconfig "$f" --request-timeout=10s "$@" 2>&1) && { echo "$o"; return 0; }; done; echo "$o"; return 1; }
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
  # certificates are captured from a watch as they are issued: the CSR cleaner deletes a request once its (CA-clipped)
  # certificate has expired, ~10 s after the CA's notAfter (r8 run), so reading the requests at the end sees nothing.
  kubectl --kubeconfig "$KC_TOK" get csr -w --output-watch-events -o json >"$O/ce-csr-watch.json" 2>"$O/ce-csr-watch.err" & local CWPID=$!; PIDS+=("$CWPID")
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
  local REUSE_MS REUSE_LOGOFF; REUSE_LOGOFF=$(stat -c %s "$O/ce-rk.log"); REUSE_MS=$(now_ms)
  out=$(mkcsr_obj rk-ce-del); log "$P recreate rk-ce-del: $out; approve: $(ck certificate approve rk-ce-del)"
  sleep 10
  local END_MS; END_MS=$(now_ms)
  log "$P server alive after CA expiry: $(kill -0 "$CE_PID" 2>/dev/null && echo yes || echo NO)"
  # ---- J: certificates vs the CA's notAfter
  kill "$CWPID" 2>/dev/null; wait "$CWPID" 2>/dev/null
  mkdir -p "$d/watched"; local wc; wc=$(py watchcerts "$O/ce-csr-watch.json" "$d/watched" | tr '\n' ' '); log "$P certificates seen on the watch: ${wc:-none}"
  local ctl; ctl=$(py ctrlcsr "$AUDIT" '*rk-ce-' 0 "$END_MS"); echo "$ctl" | ev "$P certificate-controller requests on rk-ce-*"
  local viol=() issued=() none=() lit=0 j cleaned
  cleaned=$(echo "$ctl" | python3 -Ic 'import json,sys; print(len(json.load(sys.stdin)["delete_ms"]))')
  for i in $(seq -w 0 10) post; do
    local cond; cond=$(ck get csr "rk-ce-$i" -o 'jsonpath={range .status.conditions[*]}{.type}{" "}{end}' 2>&1 | grep -q NotFound && echo deleted-by-cleaner || ck get csr "rk-ce-$i" -o 'jsonpath={range .status.conditions[*]}{.type}{" "}{end}')
    local rel=n/a; [ -n "${APP_MS[$i]:-}" ] && rel=$(( ${APP_MS[$i]} - CA_END * 1000 ))
    local sw; sw=$(echo "$ctl" | python3 -Ic 'import json,sys; v=json.load(sys.stdin)["status_ms"].get(sys.argv[1]); print(v[0] if v else "")' "rk-ce-$i")
    [ -n "$sw" ] && [ "$sw" -ge $(( CA_END * 1000 )) ] && viol+=("rk-ce-$i status write (issue/Failed) at CA+$(( sw - CA_END * 1000 )) ms")
    if [ -s "$d/watched/rk-ce-$i.crt" ] && { openssl x509 -in "$d/watched/rk-ce-$i.crt" -out "$d/rk-ce-$i.crt" 2>/dev/null || openssl x509 -inform DER -in "$d/watched/rk-ce-$i.crt" -out "$d/rk-ce-$i.crt" 2>/dev/null; } && j=$(py inspect "$d/rk-ce-$i.crt" 2>/dev/null); then
      local nb na; nb=$(echo "$j" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["not_before"])'); na=$(echo "$j" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["not_after"])')
      local at=$(( nb + 300 ))  # the signer backdates notBefore by 300 s
      issued+=("$i(approve${rel}ms,status-write${sw:+@$(( sw - CA_END * 1000 ))ms},notBefore+300@$(( at - CA_END ))s,notAfter$(( na - CA_END ))s)")
      [ "$na" -ge "$CA_END" ] && lit=$((lit + 1))
      [ "$na" -gt "$CA_END" ] && viol+=("rk-ce-$i notAfter $na > CA $CA_END")
      [ "$at" -ge "$CA_END" ] && viol+=("rk-ce-$i issued at CA+$(( at - CA_END ))s (notBefore $nb + 300 s backdate)")
      [ "$rel" != n/a ] && [ "$rel" -ge 0 ] && viol+=("rk-ce-$i approved ${rel} ms after expiry yet issued")
      openssl x509 -in "$d/rk-ce-$i.crt" -noout -subject -dates 2>&1 | ev "$P rk-ce-$i cert"
    else none+=("$i(approve${rel}ms${cond:+,$cond}${sw:+,status-write@$(( sw - CA_END * 1000 ))ms})"); fi
  done
  log "$P issued: ${issued[*]:-none}; no cert: ${none[*]:-none}"
  if [ ${#issued[@]} -eq 0 ]; then case_line "${P}_csr_ca_expiry_never_issued_at_expiry" FAIL "no certificate at all, also for requests approved before expiry (signer inactive): no cert ${none[*]}"
  elif [ ${#viol[@]} -gt 0 ]; then case_line "${P}_csr_ca_expiry_never_issued_at_expiry" FAIL "${viol[*]}; issued ${issued[*]}"
  else case_line "${P}_csr_ca_expiry_never_issued_at_expiry" PASS "every cert issued before CA notAfter (clipped to it: $lit with notAfter == CA notAfter, none later; $cleaned later deleted by the CSR cleaner as expired); approved at/after expiry: no cert. issued ${issued[*]}; no cert ${none[*]}"; fi
  # ---- J: retries (no log line exists for a signing retry; the controller's re-reads of the request are audited)
  # a signing retry = a certificate-controller re-read (GET 200) of the request; the approval itself triggers one
  # pass, so a retry needs >= 4 re-reads spread over >= 3 s (backoff 200 ms, 400 ms, ...). The r8 run's rc16 side
  # read the request once (plus an anonymous 401), which an earlier >= 2 threshold wrongly counted as retries.
  local vis post_a logn
  vis=$(echo "$ctl" | python3 -Ic 'import json,sys; c=json.load(sys.stdin); print(c["gets"], "controller GETs; status writes", json.dumps(c["status_ms"],separators=(",",":"))[:200])')
  post_a=$(py ctrlcsr "$AUDIT" rk-ce-post "$POST_MS" "$END_MS"); echo "$post_a" | ev "$P rk-ce-post certificate-controller requests after approve"
  logn=$(grep -c 'rk-ce-post' "$O/ce-rk.log")
  local pg pc ps; pg=$(echo "$post_a" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["gets"])'); ps=$(echo "$post_a" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["span_ms"])')
  pc=$(ck get csr rk-ce-post -o 'jsonpath={.status.certificate}{"|"}{range .status.conditions[*]}{.type}{" "}{end}')
  if [ "${vis%% *}" = 0 ]; then case_line "${P}_csr_ca_expiry_signing_retried" INFO "unobservable on a release binary: no controller GET of any rk-ce-* request in the audit log and no signing-retry log line (non-operator records: ${vis#* }); rk-ce-post cert|conditions=$pc"
  elif [ "$pg" -ge 4 ] && [ "$ps" -ge 3000 ] && [ "${pc%%|*}" = "" ] && ! echo "$pc" | grep -q Failed; then
    case_line "${P}_csr_ca_expiry_signing_retried" PASS "approved at CA+3s: $pg controller re-reads in $(( (END_MS - POST_MS) / 1000 )) s ($(echo "$post_a" | python3 -Ic 'import json,sys; g=json.load(sys.stdin)["get_ms"]; print("gaps ms", [b-a for a,b in zip(g,g[1:])][:12])')), no certificate, no Failed (conditions: ${pc#*|}); server log lines naming it: $logn"
  else local pcc=${pc%%|*}; case_line "${P}_csr_ca_expiry_signing_retried" FAIL "approved at CA+3s: controller re-reads=$pg over $ps ms (want >= 4 over >= 3000 ms), cert=${pcc:+present}, conditions=${pc#*|}, log lines=$logn"; fi
  # ---- L: deleted while pending signing
  local pre post2 pl
  pre=$(py ctrlcsr "$AUDIT" rk-ce-del "$DEL_APP_MS" "$DEL_MS" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["gets"])')
  post2=$(py ctrlcsr "$AUDIT" rk-ce-del $(( DEL_DONE_MS + 1000 )) "$REUSE_MS"); echo "$post2" | ev "$P rk-ce-del certificate-controller requests after delete, before recreate"
  local postw; postw=$(py ctrlcsr "$AUDIT" rk-ce-post $(( DEL_DONE_MS + 1000 )) "$REUSE_MS" | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["gets"])')
  pl=$(tail -c +$(( LOGOFF + 1 )) "$O/ce-rk.log" | head -c $(( REUSE_LOGOFF - LOGOFF )) | grep -c 'rk-ce-del')
  local pn; pn=$(echo "$post2" | python3 -Ic 'import json,sys; c=json.load(sys.stdin); print(c["n"], "requests, GET ms", c["get_ms"])')
  local reuse; reuse=$(py ctrlcsr "$AUDIT" rk-ce-del "$REUSE_MS" "$END_MS" | python3 -Ic 'import json,sys; c=json.load(sys.stdin); g=c["get_ms"]; print(f"first controller GET {g[0]-int(sys.argv[1])} ms after recreate, gaps {[b-a for a,b in zip(g,g[1:])]}" if g else "no controller GET in 10 s")' "$REUSE_MS")
  if [ "${vis%% *}" = 0 ]; then case_line "${P}_csr_deleted_pending_no_retries" INFO "unobservable: controller requests not in the audit log; log lines after delete=$pl; name reuse: $reuse"
  elif [ "$pre" -lt 3 ]; then case_line "${P}_csr_deleted_pending_no_retries" FAIL "precondition: only $pre signing retries (controller GETs) before the delete, so it was never pending signing; after delete: ${pn}, log lines $pl"
  elif [ "${pn%% *}" = 0 ] && [ "$pl" = 0 ]; then case_line "${P}_csr_deleted_pending_no_retries" PASS "$pre retries before delete; 0 controller requests and 0 server log lines naming it from delete+1 s to the recreate (rk-ce-post, still pending, was re-read $postw times in that window); name reuse: $reuse"
  else case_line "${P}_csr_deleted_pending_no_retries" FAIL "$pre retries before delete; after delete: controller requests ${pn}, server log lines $pl; name reuse: $reuse"; fi
  log "$P certificate-controller on rk-ce-*: $vis"
}

# ---------------------------------------------------------------- r9 cases
admin_creds() { # kubeconfig dir -> dir/{ca,crt,key}.pem, echoes the server URL
  kubectl --kubeconfig "$1" config view --raw --minify -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$2/ca.pem"
  kubectl --kubeconfig "$1" config view --raw --minify -o 'jsonpath={.users[0].user.client-certificate-data}' | base64 -d >"$2/crt.pem"
  kubectl --kubeconfig "$1" config view --raw --minify -o 'jsonpath={.users[0].user.client-key-data}' | base64 -d >"$2/key.pem"
  kubectl --kubeconfig "$1" config view --minify -o 'jsonpath={.clusters[0].cluster.server}'; }
csr_r9_malformed() { # prefix: MATCH GO (coordinator 2026-12-14), per shape: a subject Go's x509.ParseCertificateRequest
  # rejects -> 4xx at create, never signed; a subject Go accepts -> created, signed, and the issued subject is the bytes
  # Go's signer writes (pkix.Name.ToRDNSequence order postalCode, OU, CN; PrintableString when every byte is printable
  # (no '*'/'&'), else UTF8String; non-string values dropped by FillFromRDNSequence).
  local P=$1 d=$R/$1/csr9 SRVU; mkdir -p "$d"; SRVU=$(admin_creds "$KC" "$d")
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/k.pem" 2>/dev/null
  local A41 A65 A4K; A41=$(printf '41%.0s' $(seq 1 41)); A65=$(printf '41%.0s' $(seq 1 65)); A4K=$(printf '41%.0s' $(seq 1 4096))
  # shape -> tag:value-hex. Go (encoding/asn1 in ParseCertificateRequest) REJECTS: numeric_letters, printable_bad_char,
  # printable_control, utf8_invalid, bmp_odd_len, ia5_nonascii. Go ACCEPTS: utf8_control, overlong_ub (over the RFC 5280
  # upper bound: postalCode 40, OU 64), overlong_4k, wrong_type_boolean (accepted, then dropped from the signed subject).
  local -A SHAPE=([numeric_letters]=12:3738613031 [printable_bad_char]=13:6f75402a78 [printable_control]=13:6162010763
    [utf8_control]=0c:6162001b6364 [utf8_invalid]=0c:fffe41 [bmp_odd_len]=1e:004100 [ia5_nonascii]=16:618062
    [overlong_4k]=0c:$A4K [wrong_type_boolean]=01:ff)
  # what Go's signer writes for an accepted value ("-" = attribute dropped)
  local -A SIGNED=([utf8_control]=0c:6162001b6364 [overlong_4k]=13:$A4K [wrong_type_boolean]=-)
  local -A GOREJ=([numeric_letters]=1 [printable_bad_char]=1 [printable_control]=1 [utf8_invalid]=1 [bmp_odd_len]=1 [ia5_nonascii]=1)
  local names=(numeric_letters printable_bad_char printable_control utf8_control utf8_invalid bmp_odd_len ia5_nonascii overlong_ub overlong_4k wrong_type_boolean)
  try_subject() { # label subject-hex expected-signed-subject-hex|"" -> echoes "<code>[,SIGNED[,BYTES_GO|,BYTES_DIFF]]"
    local lab=$1 n; n=rk9-bad-$(echo "$1" | tr '_A-Z' '-a-z' | cut -c1-50)
    py mkcsr "$d/k.pem" "$2" "$d/$lab.csr" 2>>"$O/proof.log" || { echo "mkcsr-failed"; return; }
    python3 -Ic 'import json,sys,base64; print(json.dumps({"apiVersion":"certificates.k8s.io/v1","kind":"CertificateSigningRequest","metadata":{"name":sys.argv[1]},"spec":{"request":base64.b64encode(open(sys.argv[2],"rb").read()).decode(),"signerName":"kubernetes.io/kube-apiserver-client","usages":["client auth","digital signature"]}}))' "$n" "$d/$lab.csr" >"$d/$lab.json"
    local code; code=$(curl -sS -o "$d/$lab.resp" -w '%{http_code}' --cacert "$d/ca.pem" --cert "$d/crt.pem" --key "$d/key.pem" \
      -H 'Content-Type: application/json' --data-binary @"$d/$lab.json" "$SRVU/apis/certificates.k8s.io/v1/certificatesigningrequests" 2>>"$O/proof.log")
    { echo "subject $2" | cut -c1-200; echo "HTTP $code: $(head -c 400 "$d/$lab.resp")"; } | ev "$P r9 malformed $lab"
    if [ "${code:0:1}" = 2 ]; then
      k certificate approve "$n" >>"$O/proof.log" 2>&1; local t0=$SECONDS gc='' got='' m=''
      while [ $((SECONDS - t0)) -lt 15 ]; do gc=$(k get csr "$n" -o 'jsonpath={.status.certificate}' 2>/dev/null); [ -n "$gc" ] && break; sleep 1; done
      if [ -n "$gc" ] && [ -n "$3" ]; then
        base64 -d <<<"$gc" >"$d/$lab.crt" 2>/dev/null
        got=$(py inspect "$d/$lab.crt" 2>/dev/null | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["subject_hex"])' 2>/dev/null)
        m=$(python3 -I - "$got" "$3" <<'PY'
import sys
def inner(h):
    b = bytes.fromhex(h or "")
    if len(b) < 2: return b
    n = b[1]; o = 2
    if n & 0x80: k = n & 0x7f; n = int.from_bytes(b[2:2 + k], "big"); o = 2 + k
    return b[o:o + n]
g, e = sys.argv[1], sys.argv[2]
print("BYTES_GO" if g and (g == e or inner(g) == inner(e)) else "BYTES_DIFF")
PY
)
        echo "subject issued $got expected $3 -> $m" | cut -c1-600 | ev "$P r9 malformed $lab issued subject"
      fi
      echo "$code${gc:+,SIGNED}${m:+,$m}"
    else echo "$code"; fi; }
  # verdict for one shape set: rejected-by-Go -> 4xx; accepted-by-Go -> 2xx,SIGNED,BYTES_GO
  judge() { # <go-rejects 0|1> <code>
    if [ "$1" = 1 ]; then [[ "$2" == 4?? ]]; else [[ "$2" == 2??,SIGNED,BYTES_GO ]]; fi; }
  local attr res out lab sh v code bad rej sv exp
  for attr in postalCode OU; do
    res=PASS; out=(); bad=0
    for sh in "${names[@]}"; do
      if [ "$sh" = overlong_ub ]; then v=0c:$([ "$attr" = OU ] && echo "$A65" || echo "$A41"); sv=13:${v#0c:}; else v=${SHAPE[$sh]}; sv=${SIGNED[$sh]:-}; fi
      rej=${GOREJ[$sh]:-0}; exp=""
      if [ "$rej" = 0 ]; then if [ "$sv" = - ]; then exp=$(py name CN:13:616c696365); else exp=$(py name "$attr:$sv" CN:13:616c696365); fi; fi
      lab=${attr}_$sh; code=$(try_subject "$lab" "$(py name CN:13:616c696365 "$attr:$v")" "$exp")
      out+=("$sh(go:$([ "$rej" = 1 ] && echo reject || echo accept))=$code"); judge "$rej" "$code" || { res=FAIL; bad=$((bad + 1)); }
    done
    case_line "${P}_r9_csr_malformed_${attr,,}_match_go" "$res" "$( [ "$res" = FAIL ] && echo "$bad/${#names[@]} shapes differ from Go: ")${out[*]}"
  done
  # both attributes in one subject (Go rejects the request if either value is rejected)
  res=PASS; out=()
  for sh in numeric_letters:printable_bad_char printable_control:utf8_invalid utf8_control:overlong_4k bmp_odd_len:wrong_type_boolean; do
    local p1=${sh%%:*} o1=${sh#*:} pv ov
    pv=${SHAPE[$p1]}; ov=${SHAPE[$o1]}
    rej=$(( ${GOREJ[$p1]:-0} | ${GOREJ[$o1]:-0} )); exp=""
    if [ "$rej" = 0 ]; then local parts=(); [ "${SIGNED[$p1]}" != - ] && parts+=("postalCode:${SIGNED[$p1]}"); [ "${SIGNED[$o1]}" != - ] && parts+=("OU:${SIGNED[$o1]}"); exp=$(py name "${parts[@]}" CN:13:616c696365); fi
    code=$(try_subject "both_${sh/:/_}" "$(py name CN:13:616c696365 "postalCode:$pv" "OU:$ov")" "$exp")
    out+=("postalCode=$p1+OU=$o1(go:$([ "$rej" = 1 ] && echo reject || echo accept))=$code"); judge "$rej" "$code" || res=FAIL
  done
  case_line "${P}_r9_csr_malformed_postalcode_and_ou_match_go" "$res" "${out[*]}"
}

vap_obs_ms() { # name timeout_s -> ms until observedGeneration == generation (echo "ms" or "timeout")
  local t0; t0=$(now_ms); while :; do
    local go; go=$(k get validatingadmissionpolicy "$1" -o 'jsonpath={.metadata.generation} {.status.observedGeneration}' 2>/dev/null)
    local g=${go% *} o=${go#* }; [ -n "$g" ] && [ "$g" = "$o" ] && { echo $(( $(now_ms) - t0 )); return 0; }
    [ $(( $(now_ms) - t0 )) -ge $(( $2 * 1000 )) ] && { echo timeout; return 1; }; sleep 0.2; done; }
mk_clean_vap() { k create -f - >>"$O/proof.log" 2>&1 <<YAML
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: $1}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules: [{apiGroups: [apps], apiVersions: [v1], resources: [deployments], operations: [CREATE]}]
  validations: [{expression: "object.spec.replicas > 1"}]
YAML
}
vap_r9_bigcrd() { # prefix: the status controller stays responsive while type checking against a >= 5000-property CRD
  local P=$1 d=$R/$1/vap9 SRVU; mkdir -p "$d"; SRVU=$(admin_creds "$KC" "$d")
  local base; mk_clean_vap rk9-clean-a; base=$(vap_obs_ms rk9-clean-a 30); log "$P baseline clean VAP status latency: $base ms"
  py bigcrd rc17.example.com bigs Big 5000 1000 >"$d/bigcrd.json"
  local t0 crd_out; t0=$(now_ms); crd_out=$(k create -f "$d/bigcrd.json" 2>&1); log "$P big CRD ($(wc -c <"$d/bigcrd.json") B, 6000 props): $crd_out"
  until k get --raw /openapi/v3/apis/rc17.example.com/v1 2>/dev/null | grep -q '\.Big"'; do
    [ $(( $(now_ms) - t0 )) -ge 120000 ] && break; sleep 1; done
  local served=$(( $(now_ms) - t0 )); log "$P big CRD schema served after $served ms"
  ( end=$(( $(date +%s) + 45 )); while [ "$(date +%s)" -lt "$end" ]; do
      curl -sS -o /dev/null -w '%{http_code} %{time_total}\n' --max-time 10 --cacert "$d/ca.pem" --cert "$d/crt.pem" --key "$d/key.pem" "$SRVU/readyz" 2>&1
      sleep 0.25; done ) >"$O/$P-r9-readyz.txt" & local RPID=$!; PIDS+=("$RPID")
  sleep 2
  local vals; vals=$(python3 -Ic '
import json
v = [{"expression": f"object.spec.p{i:05d} > \x27x\x27"} for i in range(0, 5000, 250)]
v += [{"expression": " + ".join(f"object.spec.p{i:05d}" for i in range(0, 5000, 100)) + " > \x27y\x27",
       "messageExpression": "\x27sum \x27 + object.spec.p00001"}]
v += [{"expression": "object.status.s00999 > 1"}, {"expression": "object.spec.nope > 1"}]
print(json.dumps(v))')
  python3 -Ic 'import json,sys; print(json.dumps({"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicy","metadata":{"name":"rk9-big"},"spec":{"failurePolicy":"Fail","matchConstraints":{"resourceRules":[{"apiGroups":["rc17.example.com"],"apiVersions":["v1"],"resources":["bigs"],"operations":["CREATE"]}]},"validations":json.loads(sys.argv[1])}}))' "$vals" >"$d/big-vap.json"
  local tb; tb=$(now_ms); k create -f "$d/big-vap.json" >>"$O/proof.log" 2>&1 || log "$P create rk9-big failed"
  mk_clean_vap rk9-clean-b; local cb; cb=$(vap_obs_ms rk9-clean-b 60)
  # three more generations of the big policy back to back, then another clean policy
  local g; for g in 1 2 3; do
    k patch validatingadmissionpolicy rk9-big --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/validations/0/expression\",\"value\":\"object.spec.p0000$g > 'z$g'\"}]" >>"$O/proof.log" 2>&1; done
  mk_clean_vap rk9-clean-c; local cc; cc=$(vap_obs_ms rk9-clean-c 60)
  local bigms; bigms=$(vap_obs_ms rk9-big 120); bigms=$([ "$bigms" = timeout ] && echo timeout || echo $(( $(now_ms) - tb )))
  local nw; nw=$(k get validatingadmissionpolicy rk9-big -o json 2>/dev/null | python3 -Ic 'import json,sys; v=json.load(sys.stdin); print(len(((v.get("status") or {}).get("typeChecking") or {}).get("expressionWarnings") or []), "warnings; gen", v["metadata"].get("generation"), "obs", (v.get("status") or {}).get("observedGeneration"))')
  wait "$RPID" 2>/dev/null
  local rz; rz=$(python3 -Ic '
import sys
codes, ts = {}, []
for l in open(sys.argv[1]):
    f = l.split()
    if len(f) == 2:
        codes[f[0]] = codes.get(f[0], 0) + 1
        try: ts.append(float(f[1]))
        except ValueError: pass
ts.sort()
q = lambda p: ts[min(len(ts) - 1, int(p * len(ts)))] * 1000 if ts else -1
ok = ts and set(codes) == {"200"} and ts[-1] < 2.0
print("OK" if ok else "BAD", f"n={len(ts)} codes={codes} p50={q(0.5):.0f}ms p99={q(0.99):.0f}ms max={(ts[-1] * 1000 if ts else -1):.0f}ms")' "$O/$P-r9-readyz.txt")
  k get validatingadmissionpolicy rk9-big -o yaml 2>&1 | head -c 20000 | ev "$P rk9-big (first 20 kB)"
  local res=PASS why=()
  case "$cb" in timeout) res=FAIL; why+=("clean VAP during the big check: no status in 60 s");; *) [ "$cb" -le 10000 ] || res=FAIL;; esac
  case "$cc" in timeout) res=FAIL; why+=("clean VAP after 3 more big generations: no status in 60 s");; *) [ "$cc" -le 10000 ] || res=FAIL;; esac
  [ "${rz%% *}" = OK ] || { res=FAIL; why+=("/readyz not always 200 under 2 s"); }
  case_line "${P}_r9_vap_bigcrd_controller_responsive" "$res" "${why[*]:+${why[*]}; }clean VAP status latency: baseline ${base} ms, during big check ${cb} ms, after 3 more big gens ${cc} ms (limit 10000); /readyz ${rz#* }; big CRD 6000 props served in ${served} ms; rk9-big observed after ${bigms} ms ($nw)"
}

# ---------------------------------------------------------------- r9 coordinator additions (2026-12-14, r9 head 10d77d97a)
csr_post() { # dir name csr-file -> HTTP code of a raw create (response in dir/name.resp); needs dir/{ca,crt,key}.pem + $SRVU
  python3 -Ic 'import json,sys,base64; print(json.dumps({"apiVersion":"certificates.k8s.io/v1","kind":"CertificateSigningRequest","metadata":{"name":sys.argv[1]},"spec":{"request":base64.b64encode(open(sys.argv[2],"rb").read()).decode(),"signerName":"kubernetes.io/kube-apiserver-client","usages":["client auth","digital signature"]}}))' "$2" "$3" >"$1/$2.json"
  curl -sS -o "$1/$2.resp" -w '%{http_code}' --cacert "$1/ca.pem" --cert "$1/crt.pem" --key "$1/key.pem" \
    -H 'Content-Type: application/json' --data-binary @"$1/$2.json" "$SRVU/apis/certificates.k8s.io/v1/certificatesigningrequests" 2>>"$O/proof.log"; }
subj_match() { # issued-subject-hex expected-hex -> BYTES_GO|BYTES_DIFF (compares the RDNSequence contents)
  python3 -I - "$1" "$2" <<'PY'
import sys
def inner(h):
    b = bytes.fromhex(h or "")
    if len(b) < 2: return b
    n = b[1]; o = 2
    if n & 0x80: k = n & 0x7f; n = int.from_bytes(b[2:2 + k], "big"); o = 2 + k
    return b[o:o + n]
g, e = sys.argv[1], sys.argv[2]
print("BYTES_GO" if g and (g == e or inner(g) == inner(e)) else "BYTES_DIFF")
PY
}
csr_r9_coord() { # prefix: malformed NEW CSR -> 422 exactly; NumericString CN + O -> signed with Go's signer bytes
  local P=$1 d=$R/$1/csr9c SRVU code; mkdir -p "$d"; SRVU=$(admin_creds "$KC" "$d")
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/k.pem" 2>/dev/null
  # (1) a Go-rejected subject (PrintableString with '@'/'*' in postalCode) on a NEW request: 422 Invalid, never stored
  py mkcsr "$d/k.pem" "$(py name CN:13:616c696365 postalCode:13:6f75402a78)" "$d/new-bad.csr" 2>>"$O/proof.log"
  code=$(csr_post "$d" rk9c-new-bad "$d/new-bad.csr")
  local stored; stored=$(k get csr rk9c-new-bad -o name 2>/dev/null || echo none)
  echo "HTTP $code: $(head -c 400 "$d/rk9c-new-bad.resp"); stored: $stored" | ev "$P r9 malformed NEW CSR"
  [ "$code" = 422 ] && [ "$stored" = none ] && case_line "${P}_csr_r9_malformed_new_csr_422" PASS "Go-rejected postalCode PrintableString 'ou@*x' on create -> 422 ($(python3 -Ic 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("reason"), "-", (d.get("message") or "")[:160])' "$d/rk9c-new-bad.resp" 2>/dev/null)), not stored" \
    || case_line "${P}_csr_r9_malformed_new_csr_422" FAIL "Go-rejected postalCode on create -> HTTP $code (want 422), stored: $stored; $(head -c 200 "$d/rk9c-new-bad.resp")"
  [ "$stored" = none ] || { k certificate deny rk9c-new-bad >/dev/null 2>&1; k delete csr rk9c-new-bad >/dev/null 2>&1; }
  # (2) NumericString CN "12345" + O "678 90": Go accepts; Go's signer writes O then CN as PrintableString
  local n=rk9c-numeric exp got m gc='' t0
  py mkcsr "$d/k.pem" "$(py name CN:12:3132333435 O:12:363738203930)" "$d/num.csr" 2>>"$O/proof.log"
  code=$(csr_post "$d" "$n" "$d/num.csr"); exp=$(py name O:13:363738203930 CN:13:3132333435)
  if [ "${code:0:1}" = 2 ]; then
    k certificate approve "$n" >>"$O/proof.log" 2>&1; t0=$SECONDS
    while [ $((SECONDS - t0)) -lt 30 ]; do gc=$(k get csr "$n" -o 'jsonpath={.status.certificate}' 2>/dev/null); [ -n "$gc" ] && break; sleep 1; done
  fi
  if [ -n "$gc" ]; then base64 -d <<<"$gc" >"$d/num.crt" 2>/dev/null
    got=$(py inspect "$d/num.crt" 2>/dev/null | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["subject_hex"])' 2>/dev/null); m=$(subj_match "$got" "$exp")
  fi
  echo "create HTTP $code; issued subject ${got:-none}; expected (Go signer) $exp -> ${m:-unsigned}" | ev "$P r9 NumericString CN/O"
  [ "${m:-}" = BYTES_GO ] && case_line "${P}_csr_r9_numericstring_cn_o_signs" PASS "CN/O NumericString '12345'/'678 90': create $code, signed, issued subject = Go's signer bytes (O, CN as PrintableString)" \
    || case_line "${P}_csr_r9_numericstring_cn_o_signs" FAIL "CN/O NumericString: create $code, certificate $([ -n "$gc" ] && echo issued || echo 'not issued in 30 s'), subject ${m:-n/a} (issued ${got:-none} vs Go $exp)"
}

tc_of() { k get validatingadmissionpolicy "$1" -o json 2>/dev/null | python3 -Ic 'import json,sys; v=json.load(sys.stdin); print(json.dumps((v.get("status") or {}).get("typeChecking"), sort_keys=True))' 2>/dev/null || echo "?"; }
vap_r9_budget() { # prefix: an over-budget policy writes a deterministic limit warning; later policies still reconcile
  local P=$1 d=$R/$1/vap9b; mkdir -p "$d"
  # 40 validations x ~1.5 kB checked against 15 built-in kinds = ~900k expression units (budget 500k)
  python3 -Ic '
import json
lit = "a" * 1480
v = [{"expression": f"object.metadata.name != \x27{i:02d}{lit}\x27"} for i in range(40)]
core = ["pods", "services", "configmaps", "secrets", "serviceaccounts", "endpoints", "persistentvolumeclaims", "replicationcontrollers", "limitranges", "resourcequotas"]
apps = ["deployments", "statefulsets", "daemonsets", "replicasets", "controllerrevisions"]
print(json.dumps({"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": {"name": "rk9-budget"},
  "spec": {"failurePolicy": "Fail", "matchConstraints": {"resourceRules": [
    {"apiGroups": [""], "apiVersions": ["v1"], "resources": core, "operations": ["CREATE"]},
    {"apiGroups": ["apps"], "apiVersions": ["v1"], "resources": apps, "operations": ["CREATE"]}]}, "validations": v}}))' >"$d/budget.json"
  local out g1 tc1 tc2 tc3 ms1 ms2 cl; out=$(k create -f "$d/budget.json" 2>&1); log "$P rk9-budget ($(wc -c <"$d/budget.json") B): $out"
  ms1=$(vap_obs_ms rk9-budget 120); tc1=$(tc_of rk9-budget)
  # a second generation with the same expressions (failurePolicy Fail -> Ignore): the result must be byte-identical
  k patch validatingadmissionpolicy rk9-budget --type=merge -p '{"spec":{"failurePolicy":"Ignore"}}' >>"$O/proof.log" 2>&1
  ms2=$(vap_obs_ms rk9-budget 120); tc2=$(tc_of rk9-budget); g1=$(gen_obs rk9-budget)
  # a policy created afterwards still gets its status (the controller moved on)
  mk_clean_vap rk9-after-budget; cl=$(vap_obs_ms rk9-after-budget 30); tc3=$(tc_of rk9-after-budget)
  { echo "gen1 obs after ${ms1} ms: $tc1"; echo "gen2 obs after ${ms2} ms (gen/obs $g1): $tc2"; echo "rk9-after-budget obs after ${cl} ms: $tc3"; } | cut -c1-3000 | ev "$P r9 over-budget policy"
  local nb; nb=$(python3 -Ic 'import json,sys
t = json.loads(sys.argv[1]) if sys.argv[1] not in ("?", "null") else None
w = (t or {}).get("expressionWarnings") or []
lim = [x for x in w if "work limit" in (x.get("warning") or "")]
print(len(w), len(lim), lim[0]["fieldRef"] if lim else "-")' "$tc1" 2>/dev/null || echo "0 0 -")
  local wb; wb="rk9-budget (40 x 1.5 kB expressions x 15 kinds): gen1 observed in ${ms1} ms, gen2 in ${ms2} ms; warnings/limit warnings/at: $nb; gen1 == gen2 typeChecking: $([ "$tc1" = "$tc2" ] && echo yes || echo NO); clean policy created afterwards observed in ${cl} ms (typeChecking $tc3)"
  if [ "$ms1" != timeout ] && [ "$ms2" != timeout ] && [ "$tc1" = "$tc2" ] && [ "$(echo "$nb" | cut -d' ' -f2)" = 1 ] && [ "$cl" != timeout ] && [ "$cl" -le 10000 ]; then
    case_line "${P}_csr_r9_vap_over_budget_deterministic_warning_others_reconcile" PASS "$wb; warning: $(python3 -Ic 'import json,sys; w=[x for x in (json.loads(sys.argv[1]).get("expressionWarnings") or []) if "work limit" in x.get("warning","")]; print(w[0]["warning"].strip()[:160])' "$tc1" 2>/dev/null)"
  else case_line "${P}_csr_r9_vap_over_budget_deterministic_warning_others_reconcile" FAIL "$wb (want exactly one limit warning, identical across both generations, the later policy observed within 10 s)"; fi
}

status_snap() { # -> JSON {kind/name: [resourceVersion, status]} of every CSR and ValidatingAdmissionPolicy
  { k get csr -o json 2>/dev/null || echo '{"items":[]}'; echo; k get validatingadmissionpolicy -o json 2>/dev/null || echo '{"items":[]}'; } | python3 -Ic '
import json, sys
dec, txt, i, out = json.JSONDecoder(), sys.stdin.read(), 0, {}
while i < len(txt):
    while i < len(txt) and txt[i].isspace(): i += 1
    if i >= len(txt): break
    d, i = dec.raw_decode(txt, i)
    for o in d.get("items") or []:
        m = o.get("metadata") or {}
        kind, name = o.get("kind", "?"), m.get("name")
        out[kind + "/" + str(name)] = [m.get("resourceVersion"), json.dumps(o.get("status"), sort_keys=True)]
print(json.dumps(out, sort_keys=True))'; }
snap_diff() { # before after -> "<n objects> <changed names...>"
  python3 -Ic '
import json, sys
a, b = json.loads(sys.argv[1] or "{}"), json.loads(sys.argv[2] or "{}")
ch = [k for k in sorted(a) if k in b and a[k] != b[k]]
def one(k):
    return k + "(rv " + str(a[k][0]) + "->" + str(b[k][0]) + (",status" if a[k][1] != b[k][1] else "") + ")"
print(len(a), " ".join(one(k) for k in ch) or "-")' "$1" "$2"; }

st_case() { # rc16 stores an approved request with a subject Go refuses; the fix starts on that data: never signed, no Failed, backoff
  local P=st d=$R/st; mkdir -p "$d/c"; local SRVU KCS=$d/admin.kubeconfig
  "$B16/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6446 \
    --advertise-host 127.0.0.1 --node-name rkcsr-st --data-dir "$d/data" --kubeconfig "$KCS" >"$O/st-rc16.log" 2>&1 & local p16=$!; PIDS+=("$p16")
  if ! wait_ready "$KCS" "$p16"; then case_line st_csr_r9_malformed_stored_approved_never_signed_no_hotloop FAIL "harness: the rc16 writer server never ready"; kill -9 "$p16" 2>/dev/null; return; fi
  KC=$KCS; SRVU=$(admin_creds "$KC" "$d/c")
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/c/k.pem" 2>/dev/null
  py mkcsr "$d/c/k.pem" "$(py name CN:13:616c696365 postalCode:13:6f75402a78)" "$d/c/bad.csr" 2>>"$O/proof.log"
  local code; code=$(csr_post "$d/c" rk9-stored "$d/c/bad.csr"); k certificate approve rk9-stored >>"$O/proof.log" 2>&1; sleep 5
  local pre; pre=$(k get csr rk9-stored -o 'jsonpath={.metadata.resourceVersion} cert={.status.certificate} conds={range .status.conditions[*]}{.type}{","}{end}' 2>&1 | cut -c1-200)
  echo "rc16 create HTTP $code ($(head -c 200 "$d/c/rk9-stored.resp")); after approve: $pre" | ev "st rc16 wrote the malformed request"
  kill -TERM "$p16" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$p16" 2>/dev/null || break; sleep 1; done; kill -9 "$p16" 2>/dev/null; wait "$p16" 2>/dev/null
  if [ "${code:0:1}" != 2 ] || [[ "$pre" != *Approved* ]]; then case_line st_csr_r9_malformed_stored_approved_never_signed_no_hotloop FAIL "harness: rc16 did not store an approved malformed request (create $code; $pre)"; return; fi
  local AUD=$O/st-audit.jsonl
  "$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6446 \
    --advertise-host 127.0.0.1 --node-name rkcsr-st --data-dir "$d/data" --kubeconfig "$KCS" --audit-log "$AUD" >"$O/st-rk.log" 2>&1 & local ps=$!; PIDS+=("$ps")
  if ! wait_ready "$KCS" "$ps"; then case_line st_csr_r9_malformed_stored_approved_never_signed_no_hotloop FAIL "the side's server did not start on the rc16 data dir: $(tail -3 "$O/st-rk.log" | tr '\n' ' ' | cut -c1-300)"; kill -9 "$ps" 2>/dev/null; return; fi
  local t0 c0 c1; t0=$(now_ms); c0=$(awk '{print $14 + $15}' "/proc/$ps/stat" 2>/dev/null || echo 0)
  sleep 75
  local t1; t1=$(now_ms); c1=$(awk '{print $14 + $15}' "/proc/$ps/stat" 2>/dev/null || echo 0)
  local post; post=$(k get csr rk9-stored -o 'jsonpath=rv={.metadata.resourceVersion} cert={.status.certificate} conds={range .status.conditions[*]}{.type}{","}{end}' 2>&1 | cut -c1-200)
  local ctl; ctl=$(py ctrlcsr "$AUD" rk9-stored "$t0" "$t1"); echo "$ctl" | ev "st certificate-controller requests on rk9-stored (75 s)"
  local an; an=$(python3 -Ic '
import json, sys
c = json.loads(sys.argv[1]); g = c["get_ms"]; gaps = [b - a for a, b in zip(g, g[1:])]
hot = any(sum(1 for t in g if s <= t < s + 10000) > 10 for s in g)
grows = len(gaps) >= 2 and max(gaps) >= 4 * max(1, min(gaps[:2]))
print("HOT" if hot else ("BACKOFF" if grows else ("FEW" if len(g) < 3 else "FLAT")), len(g), gaps[:14], sum(len(v) for v in c["status_ms"].values()))' "$ctl")
  local cpu=$(( (c1 - c0) )) hz; hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
  local cpus; cpus=$(python3 -Ic 'import sys; print(round(int(sys.argv[1]) / int(sys.argv[2]), 2))' "$cpu" "$hz")
  local ws; ws="rc16 stored approved rk9-stored (postalCode PrintableString 'ou@*x', create $code); on this side for 75 s: $post; controller GETs/gaps ms/status writes: ${an#* }; server CPU ${cpus} s; log lines naming it: $(grep -c rk9-stored "$O/st-rk.log")"
  local cl=${post#*cert=}; cl=${cl%% conds=*}
  if [ -n "$cl" ] || [[ "$post" == *Failed* ]] || [ "${an%% *}" = HOT ] || [ "${an%% *}" = FLAT ]; then
    case_line st_csr_r9_malformed_stored_approved_never_signed_no_hotloop FAIL "$ws (want no certificate, no Failed, retries backing off from 200 ms, never a hot loop)"
  elif [ "$(echo "$an" | cut -d' ' -f2)" -lt 3 ]; then
    case_line st_csr_r9_malformed_stored_approved_never_signed_no_hotloop FAIL "$ws (signer inactive: < 3 controller re-reads in 75 s, so 'never signed' is not shown; r9 run 49260287762 rc16 had 0)"
  elif [ "${an%% *}" = BACKOFF ]; then
    case_line st_csr_r9_malformed_stored_approved_never_signed_no_hotloop PASS "$ws"
  else case_line st_csr_r9_malformed_stored_approved_never_signed_no_hotloop FAIL "$ws"; fi
  kill -TERM "$ps" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$ps" 2>/dev/null || break; sleep 1; done; kill -9 "$ps" 2>/dev/null; wait "$ps" 2>/dev/null
}

# ---------------------------------------------------------------- r10 cases (audit2 r9 CHANGES REQUIRED, coordinator 2026-12-14)
# Reasoned Go expectation (encoding/asn1 as used by crypto/x509.ParseCertificateRequest):
#   oid_nonminimal  attribute type 06 04 55 80 04 0a (a 0x80 pad octet in a sub-identifier): parseBase128Int refuses
#                   ("integer is not minimally encoded") -> ParseCertificateRequest error -> REJECT
#   oid_truncated   06 02 55 84 (the last octet keeps the continuation bit): "truncated base 128 integer" -> REJECT
#   value_hightag   O value with the high-tag-number form 1f 81 00 (universal tag 128, minimally encoded): the
#                   AttributeTypeAndValue.Value is `any`; an unknown universal tag leaves it nil (no error), and
#                   FillFromRDNSequence skips non-string values -> ACCEPT, the attribute is dropped from the signed subject
# Expectations follow OBSERVED upstream (coordinator re-ruling 2026-12-14, below).
# OBSERVED (csr-hightag-oracle run 49282098698, sha-pinned K3s v1.37.3+k3s1, Go oracle go1.26.11 = K3s's own Go):
#   value_hightag   201 created, stored request == submitted bytes; approved under kube-apiserver-client -> issued,
#                   subject CN=alice only (DER 3010310e300c06035504031305616c696365): the high-tag O is dropped. Go ACCEPT, same.
#   oid_nonminimal  422 "asn1: syntax error: integer is not minimally encoded" (Go REJECT, same text)
#   oid_truncated   422 "asn1: syntax error: truncated base 128 integer" (Go REJECT, same text)
# The verdicts below are exactly these observations.
declare -A R10_SUBJ=([oid_nonminimal]="OID:CN=13:616c696365 RAWOID:06045580040a=13:78" [oid_truncated]="OID:CN=13:616c696365 RAWOID:06025584=13:78" [value_hightag]="OID:CN=13:616c696365 OID:O=1f8100:616263"
  [gt_frac5z]="OID:CN=13:616c696365 OID:O=18:32303236313231343132303030302e355a" [gt_frac50z]="OID:CN=13:616c696365 OID:O=18:32303236313231343132303030302e35305a")
declare -A R10_GOEXP=([oid_nonminimal]=REJECT [oid_truncated]=REJECT [value_hightag]=ACCEPT [gt_frac5z]=ACCEPT [gt_frac50z]=REJECT)
# upstream messages (K3s v1.37.3 422 text == Go encoding/asn1) and the subject upstream issues for value_hightag
declare -A R10_MSG=([oid_nonminimal]="integer is not minimally encoded" [oid_truncated]="truncated base 128 integer"
  [gt_frac50z]='time did not serialize back to the original value and may be invalid: given "20261214120000.50Z", but serialized as "20261214120000.5Z"')
# GeneralizedTime O value, fractional seconds (oracle run 49285956809, K3s v1.37.3 == Go 1.26.11): ".5Z" -> 201, signed,
# the O dropped (CN=alice); ".50Z" -> 422 naming spec.request. Counted as their own rows (gt_*), not in the OID/high-tag row.
declare -A R10_GT_CASE=([gt_frac5z]=csr_r10_gt_frac5z_accepted_signed_cn_only [gt_frac50z]=csr_r10_gt_frac50z_422_not_stored)
R10_HIGHTAG_ISSUED=3010310e300c06035504031305616c696365
R10_ST_VARIANTS=(oid_nonminimal oid_truncated)   # stored-approved check: only what upstream refuses (value_hightag is signed)
R10_VARIANTS=(oid_nonminimal oid_truncated value_hightag gt_frac5z gt_frac50z)
GOPARSE=
go_oracle_build() { # -> sets GOPARSE when a Go toolchain exists on the runner (never downloads one)
  local g; g=$(command -v go 2>/dev/null || ls -d /usr/local/go/bin/go /opt/hostedtoolcache/go/*/x64/bin/go 2>/dev/null | sort -V | tail -n 1)
  [ -n "$g" ] && [ -x "$g" ] || { log "go oracle: no Go toolchain on this runner"; return 0; }
  mkdir -p "$R/go/home" "$R/go/cache" "$R/go/path"
  if HOME=$R/go/home GOCACHE=$R/go/cache GOPATH=$R/go/path GOTOOLCHAIN=local GOFLAGS='' GO111MODULE=auto "$g" build -o "$R/go/goparse" "$(dirname "$RKPY")/goparse.go" >>"$O/proof.log" 2>&1; then
    GOPARSE=$R/go/goparse; log "go oracle: built with $("$g" version 2>&1)"; else log "go oracle: build failed with $g"; fi; }
go_verdict() { # csr-file -> "ACCEPT <hex>|REJECT <err>|n/a"
  [ -n "$GOPARSE" ] || { echo n/a; return; }; "$GOPARSE" "$1" 2>&1 | head -n 1 | cut -d' ' -f2- | cut -c1-200; }
csr_r10_create() { # prefix: upstream parity (coordinator re-ruling on the K3s v1.37.3 oracle, run 49282098698):
  # value_hightag -> 201, stored spec.request byte-identical, approved -> issued subject exactly CN=alice
  # (DER 3010310e300c06035504031305616c696365); oid_nonminimal / oid_truncated -> 422 naming spec.request, not stored
  # (coordinator ruling: the message text does not count; it is reported as nv_csr_r10_oid_<v>_message_info INFO).
  local P=$1 d=$R/$1/csr10 SRVU v code out=() res=PASS gv sub n; mkdir -p "$d"; SRVU=$(admin_creds "$KC" "$d")
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/k.pem" 2>/dev/null
  for v in "${R10_VARIANTS[@]}"; do
    n=rk10-$(echo "$v" | tr '_' '-')
    # shellcheck disable=SC2086  # the variant's parts are space-separated words by construction
    sub=$(py rawname ${R10_SUBJ[$v]}); py mkcsr "$d/k.pem" "$sub" "$d/$v.csr" 2>>"$O/proof.log"
    code=$(csr_post "$d" "$n" "$d/$v.csr"); gv=$(go_verdict "$d/$v.csr")
    local msg stored verdict=ok detail field
    # message tail (the asn1 reason follows the echoed base64 request) and whether the error names spec.request
    # (Status.details.causes[].field, or the message's "spec.request:" prefix)
    msg=$(python3 -Ic 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("message") or "")[-200:] if d.get("kind") == "Status" else "created")' "$d/$n.resp" 2>/dev/null)
    field=$(python3 -Ic '
import json, sys
d = json.load(open(sys.argv[1]))
c = [x.get("field") for x in ((d.get("details") or {}).get("causes") or [])]
print("yes" if "spec.request" in c or "spec.request:" in (d.get("message") or "") else "no:" + ",".join(map(str, c)))' "$d/$n.resp" 2>/dev/null || echo no)
    stored=$(k get csr "$n" -o name 2>/dev/null || echo none)
    if [ "$v" = value_hightag ] || [ "$v" = gt_frac5z ]; then
      local same=no gc='' got='' t0
      if [ "$code" = 201 ]; then
        k get csr "$n" -o 'jsonpath={.spec.request}' 2>/dev/null | base64 -d >"$d/$v.stored.csr" 2>/dev/null
        cmp -s "$d/$v.stored.csr" "$d/$v.csr" && same=yes
        k certificate approve "$n" >>"$O/proof.log" 2>&1; t0=$SECONDS
        while [ $((SECONDS - t0)) -lt 30 ]; do gc=$(k get csr "$n" -o 'jsonpath={.status.certificate}' 2>/dev/null); [ -n "$gc" ] && break; sleep 1; done
        if [ -n "$gc" ]; then base64 -d <<<"$gc" >"$d/$v.crt" 2>/dev/null
          got=$(py inspect "$d/$v.crt" 2>/dev/null | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["subject_hex"])' 2>/dev/null); fi
      fi
      local conds; conds=$(k get csr "$n" -o 'jsonpath={range .status.conditions[*]}{.type}{","}{end}' 2>/dev/null)
      detail="HTTP $code, stored==submitted $same, issued subject ${got:-none}${conds:+ (conditions $conds)}"
      { [ "$code" = 201 ] && [ "$same" = yes ] && [ "$got" = "$R10_HIGHTAG_ISSUED" ]; } || verdict=FAIL
    else
      local want=${R10_MSG[$v]} mm=mismatch
      detail="HTTP $code, stored: $stored, names spec.request: $field"
      { [ "$code" = 422 ] && [ "$stored" = none ] && [ "$field" = yes ]; } || verdict=FAIL
      [[ "$msg" == *"$want"* ]] && mm=match
      local iid=csr_r10_oid_${v}_message_info; [ "${v#gt_}" != "$v" ] && iid=csr_r10_${v}_message_info
      case_line "${P}_${iid}" INFO "$mm: upstream (K3s v1.37.3) '...$want'; ours (HTTP $code) '...${msg: -140}'"
      [ "$stored" = none ] || { k certificate deny "$n" >/dev/null 2>&1; k delete csr "$n" >/dev/null 2>&1; }
    fi
    echo "subject $sub; $detail; full response: $(head -c 600 "$d/$n.resp"); go oracle: $gv" | ev "$P r10 create $v"
    if [ -n "${R10_GT_CASE[$v]:-}" ]; then
      case_line "${P}_${R10_GT_CASE[$v]}" "$([ "$verdict" = ok ] && echo PASS || echo FAIL)" "GeneralizedTime O value next to CN=alice (upstream: $([ "$v" = gt_frac5z ] && echo '201, byte-identical, issued CN=alice only' || echo '422 naming spec.request, not stored')): $detail; go ${gv%% *} (expected ${R10_GOEXP[$v]})"
      continue; fi
    out+=("${v}[${verdict}: $detail; go ${gv%% *} (expected ${R10_GOEXP[$v]})]"); [ "$verdict" = ok ] || res=FAIL
  done
  case_line "${P}_csr_r10_malformed_oid_or_high_tag_next_to_valid_cn" "$res" "upstream parity (K3s v1.37.3): value_hightag 201 + byte-identical + issued CN=alice only; malformed OIDs 422 naming spec.request, not stored (message: *_message_info): ${out[*]}"
}
st10_case() { # rc16 stores + approves the r10 malformed-OID variants (upstream refuses them); this side's server reads them: never signed, rv stable over >= 3 retries
  local d=$R/st10 KCS=$R/st10/admin.kubeconfig v code; mkdir -p "$d/c"
  local cn=st_csr_r10_malformed_oid_stored_approved_never_signed
  "$B16/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6447 \
    --advertise-host 127.0.0.1 --node-name rkcsr-st10 --data-dir "$d/data" --kubeconfig "$KCS" >"$O/st10-rc16.log" 2>&1 & local p16=$!; PIDS+=("$p16")
  if ! wait_ready "$KCS" "$p16"; then case_line "$cn" FAIL "harness: the rc16 writer server never ready"; kill -9 "$p16" 2>/dev/null; return; fi
  KC=$KCS; local SRVU; SRVU=$(admin_creds "$KC" "$d/c")
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$d/c/k.pem" 2>/dev/null
  local stored=() refused=()
  for v in "${R10_ST_VARIANTS[@]}"; do
    # shellcheck disable=SC2086
    py mkcsr "$d/c/k.pem" "$(py rawname ${R10_SUBJ[$v]})" "$d/c/$v.csr" 2>>"$O/proof.log"
    code=$(csr_post "$d/c" "rk10s-$v" "$d/c/$v.csr")
    if [ "${code:0:1}" = 2 ]; then k certificate approve "rk10s-$v" >>"$O/proof.log" 2>&1; stored+=("$v"); else refused+=("$v=$code"); fi
  done
  sleep 3
  kill -TERM "$p16" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$p16" 2>/dev/null || break; sleep 1; done; kill -9 "$p16" 2>/dev/null; wait "$p16" 2>/dev/null
  if [ ${#stored[@]} -eq 0 ]; then case_line "$cn" FAIL "setup: rc16 refused every variant at create (${refused[*]}): nothing stored to read"; return; fi
  local AUD=$O/st10-audit.jsonl
  "$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6447 \
    --advertise-host 127.0.0.1 --node-name rkcsr-st10 --data-dir "$d/data" --kubeconfig "$KCS" --audit-log "$AUD" >"$O/st10-rk.log" 2>&1 & local ps=$!; PIDS+=("$ps")
  if ! wait_ready "$KCS" "$ps"; then case_line "$cn" FAIL "this side's server did not start on the rc16 data dir: $(tail -3 "$O/st10-rk.log" | tr '\n' ' ' | cut -c1-300)"; kill -9 "$ps" 2>/dev/null; return; fi
  local t0 i; t0=$(now_ms); declare -A RVS
  for i in 0 1 2 3 4; do
    for v in "${stored[@]}"; do RVS[$v]+="$(k get csr "rk10s-$v" -o 'jsonpath={.metadata.resourceVersion}' 2>/dev/null) "; done
    [ "$i" -lt 4 ] && sleep 20
  done
  local t1 res=PASS out=(); t1=$(now_ms)
  for v in "${stored[@]}"; do
    local st g u; st=$(k get csr "rk10s-$v" -o 'jsonpath=cert={.status.certificate} conds={range .status.conditions[*]}{.type}{","}{end}' 2>&1 | cut -c1-160)
    g=$(py ctrlcsr "$AUD" "rk10s-$v" "$t0" "$t1" | python3 -Ic 'import json,sys; c=json.load(sys.stdin); print(c["gets"])')
    u=$(echo "${RVS[$v]}" | tr ' ' '\n' | sed '/^$/d' | sort -u | wc -l)
    local cert=${st#cert=}; cert=${cert%% conds=*}
    out+=("$v(rv samples ${RVS[$v]% }: $u distinct; controller re-reads $g; ${st#* })")
    { [ -z "$cert" ] && [[ "$st" != *Failed* ]] && [ "$u" = 1 ] && [ "$g" -ge 3 ]; } || res=FAIL
  done
  case_line "$cn" "$res" "rc16 stored+approved ${stored[*]}${refused[*]:+ (rc16 refused ${refused[*]})}; 80 s on this side, rv sampled every 20 s (want no certificate, no Failed, one resourceVersion, >= 3 signer re-reads): ${out[*]}"
  kill -TERM "$ps" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$ps" 2>/dev/null || break; sleep 1; done; kill -9 "$ps" 2>/dev/null; wait "$ps" 2>/dev/null
}

vap_r10_gvr_product() { # prefix: 40 apiGroups x 10 apiVersions x 40 resources, none served: deterministic incomplete warning
  local P=$1 d=$R/$1/vap10; mkdir -p "$d"
  python3 -Ic '
import json
g = [f"g{i:02d}.rk10.example.com" for i in range(40)]; v = [f"v{i}" for i in range(1, 11)]; r = [f"things{i:02d}" for i in range(40)]
print(json.dumps({"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": {"name": "rk10-gvr"},
  "spec": {"failurePolicy": "Fail", "matchConstraints": {"resourceRules": [{"apiGroups": g, "apiVersions": v, "resources": r, "operations": ["CREATE"]}]},
           "validations": [{"expression": "object.spec.replicas > 1"}]}}))' >"$d/gvr.json"
  local out t0 m1 m2 tc1 tc2 cl tc3; t0=$(now_ms); out=$(k create -f "$d/gvr.json" 2>&1); log "$P rk10-gvr: $out"
  m1=$(vap_obs_ms rk10-gvr 120); tc1=$(tc_of rk10-gvr)
  k patch validatingadmissionpolicy rk10-gvr --type=merge -p '{"spec":{"failurePolicy":"Ignore"}}' >>"$O/proof.log" 2>&1
  m2=$(vap_obs_ms rk10-gvr 120); tc2=$(tc_of rk10-gvr)
  mk_clean_vap rk10-after-gvr; cl=$(vap_obs_ms rk10-after-gvr 120); tc3=$(tc_of rk10-after-gvr)
  { echo "create: $out"; echo "gen1 obs ${m1} ms: $tc1"; echo "gen2 obs ${m2} ms: $tc2"; echo "follow-up obs ${cl} ms: $tc3"; } | cut -c1-3000 | ev "$P r10 huge GVR product"
  local inc; inc=$(printf '%s' "$tc1" | python3 -Ic 'import json,sys
r = sys.stdin.read(); t = json.loads(r) if r.strip() not in ("?", "null", "") else None
w = [x for x in ((t or {}).get("expressionWarnings") or []) if "incomplete" in (x.get("warning") or "").lower()]
print(len(w), (w[0]["warning"].strip().replace(" ", "_")[:140] if w else "-"))' 2>/dev/null || echo "0 -")
  local clsec; clsec=$([ "$cl" = timeout ] && echo timeout || python3 -Ic 'import sys; print(round(int(sys.argv[1]) / 1000, 1))' "$cl")
  local wg; wg="40x10x40 unresolvable GVRs: create '${out:0:120}'; gen1 obs ${m1} ms, gen2 ${m2} ms; incomplete warnings: ${inc%% *} (${inc#* }); gen1 == gen2: $([ "$tc1" = "$tc2" ] && echo yes || echo NO); follow-up valid policy observed in ${clsec} s$([ "$cl" != timeout ] && [ "$cl" -gt 30000 ] && echo ' (FLAG > 30 s)')"
  if [ "$m1" != timeout ] && [ "$m2" != timeout ] && [ "${inc%% *}" -ge 1 ] && [ "$tc1" = "$tc2" ] && [ "$cl" != timeout ] && [ "$cl" -le 30000 ]; then
    case_line "${P}_csr_r10_vap_huge_gvr_product_incomplete_warning" PASS "$wg"
  else case_line "${P}_csr_r10_vap_huge_gvr_product_incomplete_warning" FAIL "$wg (want an 'incomplete' warning identical across both generations and the follow-up policy within 30 s)"; fi
}

vap_r10_many_diags() { # prefix: hundreds of bad field refs: status write succeeds, obs == gen, marked incomplete/truncated; a later edit reconciles
  local P=$1 d=$R/$1/vap10d; mkdir -p "$d"
  local mk='
import json, sys
half = int(sys.argv[1])
long = "x" * 280
v = [{"expression": (f"object.spec.replicas > {i}" if i < half else f"object.spec.nofield{i:03d}{long} > {i}")} for i in range(400)]
print(json.dumps({"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": {"name": "rk10-diags"},
  "spec": {"failurePolicy": "Fail", "matchConstraints": {"resourceRules": [{"apiGroups": ["apps"], "apiVersions": ["v1"], "resources": ["deployments"], "operations": ["CREATE"]}]},
           "validations": v}}))'
  python3 -Ic "$mk" 0 >"$d/diags.json"; python3 -Ic "$mk" 200 >"$d/diags-half.json"
  local loff out m1 g1 tc1 m2 g2 tc2; loff=$(stat -c %s "$O/nv-rk.log" 2>/dev/null || echo 0)
  out=$(k create -f "$d/diags.json" 2>&1); log "$P rk10-diags ($(wc -c <"$d/diags.json") B): $out"
  m1=$(vap_obs_ms rk10-diags 180); g1=$(gen_obs rk10-diags); tc1=$(tc_of rk10-diags)
  local out2; out2=$(k replace -f "$d/diags-half.json" 2>&1); log "$P rk10-diags fix half: $out2"
  m2=$(vap_obs_ms rk10-diags 180); g2=$(gen_obs rk10-diags); tc2=$(tc_of rk10-diags)
  local errs; errs=$(tail -c +$(( loff + 1 )) "$O/nv-rk.log" 2>/dev/null | grep -iE '413|too large|request entity|exceeds the (maximum|max)|size limit' | head -3 | cut -c1-200 | tr '\n' ' ')
  printf '%s\n' "$tc1" | head -c 4000 | ev "$P r10 many diagnostics gen1 typeChecking (first 4 kB)"
  printf '%s\n' "$tc2" | head -c 2000 | ev "$P r10 many diagnostics after the half fix (first 2 kB)"
  local a b; a=$(printf '%s' "$tc1" | python3 -Ic "$TC_STATS" 2>/dev/null || echo "0 0 0 -")
  b=$(printf '%s' "$tc2" | python3 -Ic "$TC_STATS" 2>/dev/null || echo "0 0 0 -"); b=${b%% *}
  read -r w1 sz1 mk1 mt1 <<<"$a"
  local wd="400 validations, 400 with long bad field refs: create '${out:0:100}'; gen/obs $g1 after ${m1} ms; ${w1} warnings, typeChecking ${sz1} B, marked incomplete/truncated: ${mk1} (${mt1}); half fixed: '${out2:0:80}', gen/obs $g2 after ${m2} ms, ${b} warnings; size errors in the server log: ${errs:-none}"
  local g1a=${g1% *} g1b=${g1#* } g2a=${g2% *} g2b=${g2#* }
  if [ "${out:0:6}" != Error ] && [ "$m1" != timeout ] && [ "$g1a" = "$g1b" ] && [ "$w1" = 400 ] && [ "$mk1" = 0 ] && [ -z "$errs" ] && [ "$m2" != timeout ] && [ "$g2a" = "$g2b" ] && [ "$g2a" -gt "$g1a" ] && [ "$b" = 200 ] 2>/dev/null; then
    case_line "${P}_csr_r10_vap_many_typed_diagnostics_size_limit" PASS "$wd"
  else case_line "${P}_csr_r10_vap_many_typed_diagnostics_size_limit" FAIL "$wd (want the status written with obs == gen, exactly 400 warnings and NO truncation marker (fits under the 1.5 MiB limit, as upstream), no size error, the half fix observed at a new generation with exactly 200)"; fi
}
# ---------------------------------------------------------------- r11 (audit2 r10 FB-03-F: a 16 KiB reserve suppressed the clean
# status of a valid policy with a ~1.56 MB message, so observedGeneration never advanced)
R11_MSG_BYTES=1560000
r11_bigmsg_json() { # name out -> one validation "true" with a 1,560,000-byte printable-ASCII message, matching nothing harmful
  python3 -Ic '
import json, sys
unit = "rk11 big message 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz. "
n = int(sys.argv[2]); msg = (unit * (n // len(unit) + 1))[:n]
assert len(msg.encode("ascii")) == n
print(json.dumps({"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": {"name": sys.argv[1]},
  "spec": {"failurePolicy": "Ignore", "matchConstraints": {"resourceRules": [{"apiGroups": ["rk11.example.com"], "apiVersions": ["v1"],
    "resources": ["nothings"], "operations": ["CREATE"]}]}, "validations": [{"expression": "true", "message": msg}]}}, separators=(",", ":")))' "$1" "$R11_MSG_BYTES" >"$2"; }
r11_observe() { # kubectl-function name timeout_s -> "gen obs tc secs" once obs == gen and typeChecking present, or the last seen
  local kf=$1 n=$2 t0=$SECONDS line=''
  while [ $((SECONDS - t0)) -lt "$3" ]; do
    line=$("$kf" get validatingadmissionpolicy "$n" -o json 2>/dev/null | python3 -Ic '
import json, sys
v = json.load(sys.stdin); st = v.get("status") or {}
tc = st.get("typeChecking")
print(v["metadata"].get("generation"), st.get("observedGeneration"), json.dumps(tc, sort_keys=True, separators=(",", ":"))[:300])' 2>/dev/null)
    local g=${line%% *} r=${line#* }; local o=${r%% *} tc=${r#* }
    [ -n "$g" ] && [ "$g" = "$o" ] && [ "$tc" != null ] && { echo "$line $((SECONDS - t0))"; return 0; }
    sleep 1; done
  echo "${line:-? ? ?} $((SECONDS - t0))"; return 1; }
tc_clean() { python3 -Ic 'import json,sys; t=json.loads(sys.argv[1]); sys.exit(0 if isinstance(t, dict) and not t.get("expressionWarnings") else 1)' "$1" 2>/dev/null; }
vap_r11_bigmsg() { # prefix: counted (side under test)
  local P=$1 d=$R/$1/vap11 n=rk11-bigmsg; mkdir -p "$d"; r11_bigmsg_json "$n" "$d/bigmsg.json"
  local bytes out obs; bytes=$(wc -c <"$d/bigmsg.json")
  out=$(k create -f "$d/bigmsg.json" 2>&1); log "$P $n ($bytes request bytes, message $R11_MSG_BYTES B): ${out:0:300}"
  if ! k get validatingadmissionpolicy "$n" -o name >/dev/null 2>&1; then
    case_line "${P}_csr_r11_vap_big_message_clean_status_observed" FAIL "create refused ($bytes request bytes, message $R11_MSG_BYTES B): ${out:0:300}"; return; fi
  local gs; gs=$(k get validatingadmissionpolicy "$n" -o json 2>/dev/null | python3 -Ic 'import json,sys; v=json.load(sys.stdin); print(len(v["spec"]["validations"][0].get("message","")))')
  obs=$(r11_observe k "$n" 60); local g=${obs%% *} r=${obs#* }; local o=${r%% *}; r=${r#* }; local tc=${r% *} secs=${r##* }
  echo "create: $out; stored message $gs B; gen $g obs $o after ${secs}s; typeChecking $tc" | ev "$P r11 big-message policy"
  if [ "$g" = "$o" ] && [ "$tc" != null ] && tc_clean "$tc"; then
    case_line "${P}_csr_r11_vap_big_message_clean_status_observed" PASS "one validation 'true', message $R11_MSG_BYTES B (stored $gs B, request $bytes B, via kubectl create -f): observedGeneration $o == generation $g after ${secs} s, typeChecking $tc"
  else case_line "${P}_csr_r11_vap_big_message_clean_status_observed" FAIL "message $R11_MSG_BYTES B (stored $gs B, request $bytes B): gen $g obs $o after ${secs} s (want obs == gen within 60 s), typeChecking $tc (want present, no expressionWarnings)"; fi
}
K3S_URL=https://github.com/k3s-io/k3s/releases/download/v1.37.3%2Bk3s1/k3s
K3S_SHA256=08ff1663d3e1aa392785c3d8928a33b296ccb6753037e00b490ce35a9810ec3c
k3s_r11_bigmsg() { # upstream oracle leg (K3s v1.37.3+k3s1, sha-pinned): INFO only, never counted
  local d=$R/k3s11 id=k3s_r11_vap_big_message_upstream_info; mkdir -p "$d"
  if ! curl -fsSLo "$d/k3s" "$K3S_URL" || ! echo "$K3S_SHA256  $d/k3s" | sha256sum -c --quiet -; then case_line "$id" INFO "oracle unavailable: K3s download / sha256 failed"; return; fi
  chmod 0755 "$d/k3s"
  "$d/k3s" server --disable-agent --disable traefik,servicelb,metrics-server,coredns,local-storage --data-dir "$d/data" \
    --https-listen-port 6448 --write-kubeconfig "$d/kc" --write-kubeconfig-mode 600 >"$O/k3s11.log" 2>&1 & local kp=$!; PIDS+=("$kp")
  if ! wait_ready "$d/kc" "$kp"; then case_line "$id" INFO "oracle unavailable: K3s not ready (k3s11.log)"; kill -9 "$kp" 2>/dev/null; return; fi
  kk11() { kubectl --kubeconfig "$R/k3s11/kc" --request-timeout=30s "$@"; }
  local n=rk11-bigmsg bytes out obs; r11_bigmsg_json "$n" "$d/bigmsg.json"; bytes=$(wc -c <"$d/bigmsg.json")
  out=$(kk11 create -f "$d/bigmsg.json" 2>&1)
  if kk11 get validatingadmissionpolicy "$n" -o name >/dev/null 2>&1; then
    obs=$(r11_observe kk11 "$n" 60); local g=${obs%% *} r=${obs#* }; local o=${r%% *}; r=${r#* }; local tc=${r% *} secs=${r##* }
    echo "create: $out; gen $g obs $o after ${secs}s; typeChecking $tc" | ev "k3s r11 big-message policy (upstream)"
    case_line "$id" INFO "K3s v1.37.3 ACCEPTED ($bytes request bytes, message $R11_MSG_BYTES B); gen $g obs $o after ${secs} s; typeChecking $tc; clean: $(tc_clean "$tc" && echo yes || echo no)"
  else echo "create: $out" | ev "k3s r11 big-message policy (upstream)"; case_line "$id" INFO "K3s v1.37.3 REFUSED ($bytes request bytes): ${out:0:300}"; fi
  kill -TERM "$kp" 2>/dev/null; for _ in $(seq 1 20); do kill -0 "$kp" 2>/dev/null || break; sleep 1; done; kill -9 "$kp" 2>/dev/null; wait "$kp" 2>/dev/null
}
# typeChecking JSON on STDIN -> "<warnings> <json bytes> <markers> <first marker|->" (never argv: E2BIG above 128 KiB)
TC_STATS='import json, sys
r = sys.stdin.read(); t = json.loads(r) if r.strip() not in ("?", "null", "") else None
w = (t or {}).get("expressionWarnings") or []
mark = [x for x in w if any(s in (x.get("warning") or "").lower() for s in ("truncat", "incomplete", "omitted", "more warnings"))]
print(len(w), len(json.dumps(t or {})), len(mark), (mark[0]["warning"].strip().replace(" ", "_")[:120] if mark else "-"))'
# ---------------------------------------------------------------- r12: near the object size limit
R12_MSG_BYTES=1480000
r12_near_json() { # name out -> "true" + a 1,480,000-byte message, then 200 bad field refs (~300 chars each) on Deployments
  python3 -Ic '
import json, sys
unit = "rk12 near limit 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz. "
n = int(sys.argv[2]); msg = (unit * (n // len(unit) + 1))[:n]
v = [{"expression": "true", "message": msg}] + [{"expression": f"object.spec.nofield{i:03d}{chr(121) * 300} > {i}"} for i in range(200)]
print(json.dumps({"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": {"name": sys.argv[1]},
  "spec": {"failurePolicy": "Ignore", "matchConstraints": {"resourceRules": [{"apiGroups": ["apps"], "apiVersions": ["v1"],
    "resources": ["deployments"], "operations": ["CREATE"]}]}, "validations": v}}, separators=(",", ":")))' "$1" "$R12_MSG_BYTES" >"$2"; }
r12_observe() { # kubectl-fn name timeout_s -> "<obs_eq yes|no> <warnings> <marker yes|no> <rv> <gen> <obs> <tc bytes> <secs>"
  local kf=$1 n=$2 t0=$SECONDS j st=""
  while :; do
    j=$("$kf" get validatingadmissionpolicy "$n" -o json 2>/dev/null) || j=""
    st=$(printf '%s' "$j" | python3 -Ic 'import json, sys
try: v = json.loads(sys.stdin.read())
except ValueError: print("no 0 no ? ? ? 0"); sys.exit()
s = v.get("status") or {}; t = s.get("typeChecking"); w = (t or {}).get("expressionWarnings") or []
mk = any(any(k in (x.get("warning") or "").lower() for k in ("truncat", "incomplete", "omitted", "more warnings")) for x in w)
g, o = v["metadata"].get("generation"), s.get("observedGeneration")
print("yes" if g == o and t is not None else "no", len(w), "yes" if mk else "no", v["metadata"].get("resourceVersion"), g, o, len(json.dumps(t)) if t is not None else 0)' 2>/dev/null || echo "no 0 no ? ? ? 0")
    [ "${st%% *}" = yes ] && break
    [ $((SECONDS - t0)) -ge "$3" ] && break; sleep 2; done
  echo "$st $((SECONDS - t0))"; }
r12_events() { # kubectl-fn uid -> "<n Event objects reason=StatusTooLarge for that uid> <sum of .count>"
  "$1" get events -A -o json 2>/dev/null | python3 -Ic 'import json, sys
try: d = json.loads(sys.stdin.read())
except ValueError: print("? ?"); sys.exit()
e = [x for x in d.get("items") or [] if x.get("reason") == "StatusTooLarge" and (x.get("involvedObject") or {}).get("uid") == sys.argv[1]]
print(len(e), sum(int(x.get("count") or 1) for x in e))' "$2" 2>/dev/null || echo "? ?"; }
K12_RES=$R/k3s12.res
k3s_r12_overlimit() { # upstream oracle for nv_csr_r12_vap_over_limit_matches_upstream: K3s v1.37.3 with EMBEDDED ETCD
  local d=$R/k3s12; mkdir -p "$d"; : >"$K12_RES"
  if ! curl -fsSLo "$d/k3s" "$K3S_URL" || ! echo "$K3S_SHA256  $d/k3s" | sha256sum -c --quiet -; then echo "unavailable K3s download / sha256 failed" >"$K12_RES"; return; fi
  chmod 0755 "$d/k3s"
  "$d/k3s" server --cluster-init --disable-agent --disable traefik,servicelb,metrics-server,coredns,local-storage --data-dir "$d/data" \
    --https-listen-port 6449 --write-kubeconfig "$d/kc" --write-kubeconfig-mode 600 >"$O/k3s12.log" 2>&1 & local kp=$!; PIDS+=("$kp")
  if ! wait_ready "$d/kc" "$kp"; then echo "unavailable K3s (embedded etcd) not ready (k3s12.log)" >"$K12_RES"; kill -9 "$kp" 2>/dev/null; return; fi
  kk12() { kubectl --kubeconfig "$R/k3s12/kc" --request-timeout=30s "$@"; }
  local n=rk12-near out ob uid evs; r12_near_json "$n" "$d/near.json"
  out=$(kk12 create -f "$d/near.json" 2>&1)
  if kk12 get validatingadmissionpolicy "$n" -o name >/dev/null 2>&1; then
    ob=$(r12_observe kk12 "$n" 120); uid=$(kk12 get validatingadmissionpolicy "$n" -o 'jsonpath={.metadata.uid}' 2>/dev/null); evs=$(r12_events kk12 "$uid")
    echo "ok $ob" >"$K12_RES"
    echo "create ($(wc -c <"$d/near.json") B): ${out:0:200}; observe: $ob; StatusTooLarge events: $evs; etcd size errors in k3s12.log: $(grep -ciE 'request is too large|too large' "$O/k3s12.log" || true)" | ev "k3s r12 near-limit policy (upstream, embedded etcd)"
    case_line k3s_r12_near_limit_upstream_info INFO "K3s v1.37.3 embedded etcd: created; obs_eq/warnings/marker/rv/gen/obs/tcbytes/secs: $ob; StatusTooLarge events: $evs"
  else echo "refused ${out:0:200}" >"$K12_RES"; case_line k3s_r12_near_limit_upstream_info INFO "K3s v1.37.3 embedded etcd REFUSED the create: ${out:0:300}"; fi
  kill -TERM "$kp" 2>/dev/null; for _ in $(seq 1 20); do kill -0 "$kp" 2>/dev/null || break; sleep 1; done; kill -9 "$kp" 2>/dev/null; wait "$kp" 2>/dev/null
}
r12_atlim_json() { # name msg-bytes out -> one clean "true" validation with a <msg-bytes> message
  python3 -Ic '
import json, sys
unit = "rk12 at limit 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz. "
n = int(sys.argv[2]); msg = (unit * (n // len(unit) + 1))[:n]
print(json.dumps({"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": {"name": sys.argv[1]},
  "spec": {"failurePolicy": "Ignore", "matchConstraints": {"resourceRules": [{"apiGroups": ["apps"], "apiVersions": ["v1"],
    "resources": ["deployments"], "operations": ["CREATE"]}]}, "validations": [{"expression": "true", "message": msg}]}}, separators=(",", ":")))' "$1" "$2" >"$3"; }
r12_atlim_search() { # dir name -> echoes the largest accepted message length (the policy is left created at it) or "none <why>"
  local d=$1 n=$2 lo=1400000 hi=1600000 mid out last=""
  r12_atlim_json "$n" "$lo" "$d/at.json"; out=$(k create -f "$d/at.json" 2>&1) || { echo "none lo=$lo refused: ${out:0:160}"; return; }
  k delete validatingadmissionpolicy "$n" --wait=true >/dev/null 2>&1
  r12_atlim_json "$n" "$hi" "$d/at.json"
  if k create -f "$d/at.json" >/dev/null 2>&1; then k delete validatingadmissionpolicy "$n" --wait=true >/dev/null 2>&1; echo "none hi=$hi accepted"; return; fi
  while [ $((hi - lo)) -gt 1 ]; do mid=$(( (lo + hi) / 2 )); r12_atlim_json "$n" "$mid" "$d/at.json"
    if out=$(k create -f "$d/at.json" 2>&1); then lo=$mid; k delete validatingadmissionpolicy "$n" --wait=true >/dev/null 2>&1
    else hi=$mid; last=${out:0:160}; fi; done
  r12_atlim_json "$n" "$lo" "$d/at.json"; out=$(k create -f "$d/at.json" 2>&1) || { echo "none final create at $lo refused: ${out:0:160}"; return; }
  echo "$lo (first refused $hi: $last)"; }
vap_r12_near_limit() { # prefix (nv server): over-limit vs upstream; no Event after a stored fallback (H); at-limit Event once across a restart (I) (restarts nv)
  local P=$1 d=$R/$1/vap12 n=rk12-near na=rk12-atlim out ob uid uida srch rvs rv0 rvsa rva0 e1 e2 e1a e2a ob2 oba oba2; mkdir -p "$d"; r12_near_json "$n" "$d/near.json"
  out=$(k create -f "$d/near.json" 2>&1); log "$P $n ($(wc -c <"$d/near.json") B): ${out:0:200}"
  local c1=${P}_csr_r12_vap_over_limit_matches_upstream c2=${P}_csr_r12_status_too_large_event_once_across_restart c3=${P}_csr_r12_no_status_too_large_after_fallback
  if ! k get validatingadmissionpolicy "$n" -o name >/dev/null 2>&1; then
    case_line "$c1" FAIL "create refused ($(wc -c <"$d/near.json") B; upstream: $(cut -c1-120 "$K12_RES")): ${out:0:240}"
    case_line "$c3" FAIL "create refused: ${out:0:200}"; n=""; fi
  if [ -n "$n" ]; then
    ob=$(r12_observe k "$n" 120); uid=$(k get validatingadmissionpolicy "$n" -o 'jsonpath={.metadata.uid}' 2>/dev/null)
    local kres; kres=$(cat "$K12_RES" 2>/dev/null)
    local mine="${ob%% *}"; local rest=${ob#* }; mine="$mine ${rest%% *}"; rest=${rest#* }; mine="$mine ${rest%% *}"
    local theirs=""; if [ "${kres%% *}" = ok ]; then local kr=${kres#ok }; theirs="${kr%% *}"; kr=${kr#* }; theirs="$theirs ${kr%% *}"; kr=${kr#* }; theirs="$theirs ${kr%% *}"; fi
    local w12="obs_eq/warnings/marker: RustKube [$mine] vs K3s v1.37.3 embedded etcd [${theirs:-$kres}] (full: rk $ob | k3s $kres)"
    if [ -n "$theirs" ] && [ "$mine" = "$theirs" ]; then case_line "$c1" PASS "$w12"; else case_line "$c1" FAIL "$w12 (want identical)"; fi
  fi
  # the at-limit policy (I): largest accepted create, so not even observedGeneration alone can be stored
  srch=$(r12_atlim_search "$d" "$na"); log "$P $na search: $srch"
  if [ "${srch%% *}" = none ]; then case_line "${c2}_info" INFO "NOT_COVERED: at-limit policy not built: $srch"; na=""
  else uida=$(k get validatingadmissionpolicy "$na" -o 'jsonpath={.metadata.uid}' 2>/dev/null); sleep 20; fi
  # rv over 60 s for both, Events before and 45 s after a clean restart
  [ -n "$n" ] && { rv0=$(k get validatingadmissionpolicy "$n" -o 'jsonpath={.metadata.resourceVersion}' 2>/dev/null); rvs="$rv0"; }
  [ -n "$na" ] && { rva0=$(k get validatingadmissionpolicy "$na" -o 'jsonpath={.metadata.resourceVersion}' 2>/dev/null); rvsa="$rva0"; }
  for _ in 1 2 3 4 5 6; do sleep 10
    [ -n "$n" ] && rvs="$rvs $(k get validatingadmissionpolicy "$n" -o 'jsonpath={.metadata.resourceVersion}' 2>/dev/null)"
    [ -n "$na" ] && rvsa="$rvsa $(k get validatingadmissionpolicy "$na" -o 'jsonpath={.metadata.resourceVersion}' 2>/dev/null)"; done
  [ -n "$n" ] && e1=$(r12_events k "$uid"); [ -n "$na" ] && { e1a=$(r12_events k "$uida"); oba=$(k get validatingadmissionpolicy "$na" -o 'jsonpath={.metadata.generation}/{.status.observedGeneration}' 2>/dev/null); }
  kill -TERM "$NV_PID" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$NV_PID" 2>/dev/null || break; sleep 1; done; kill -9 "$NV_PID" 2>/dev/null; wait "$NV_PID" 2>/dev/null
  nv_start
  if wait_ready "$KC" "$NV_PID"; then sleep 45
    [ -n "$n" ] && { e2=$(r12_events k "$uid"); ob2=$(r12_observe k "$n" 5); }
    [ -n "$na" ] && { e2a=$(r12_events k "$uida"); oba2=$(k get validatingadmissionpolicy "$na" -o 'jsonpath={.metadata.generation}/{.status.observedGeneration}' 2>/dev/null); }
  else e2="? ? (server not ready after the restart)"; e2a=$e2; ob2="-"; oba2="-"; fi
  local stable r
  if [ -n "$n" ]; then stable=yes; for r in $rvs; do [ "$r" = "$rv0" ] || stable=no; done
    w12="near-limit policy uid ${uid:0:8}: observe $ob; resourceVersion over 60 s [$rvs] stable=$stable; StatusTooLarge Event objects/sum(count) before the restart: $e1, 45 s after a clean restart: $e2; after the restart: $ob2"
    local og oo; read -r _ _ _ _ og oo _ <<<"$ob"
    if [ -n "$og" ] && [ "$og" = "$oo" ] && [ -n "$rv0" ] && [ "$stable" = yes ] && [ "${e1%% *}" = 0 ] && [ "${e2%% *}" = 0 ]; then case_line "$c3" PASS "$w12"
    else case_line "$c3" FAIL "$w12 (want observedGeneration == generation, rv stable and NO StatusTooLarge Event before or after the restart)"; fi; fi
  if [ -n "$na" ]; then stable=yes; for r in $rvsa; do [ "$r" = "$rva0" ] || stable=no; done
    w12="at-limit policy uid ${uida:0:8} (message bytes $srch): generation/observedGeneration $oba -> $oba2 after the restart; resourceVersion over 60 s [$rvsa] stable=$stable; StatusTooLarge Event objects/sum(count) before the restart: $e1a, 45 s after a clean restart: $e2a"
    if [ -n "$rva0" ] && [ "$stable" = yes ] && [ "${oba#*/}" = "" ] && [ "${e1a%% *}" = 1 ] && [ "${e2a%% *}" = 1 ]; then case_line "$c2" PASS "$w12"
    else case_line "$c2" FAIL "$w12 (want rv stable, observedGeneration absent, exactly one StatusTooLarge Event before and after the restart)"; fi; fi
  # r12-j: delivered ONCE (audit: accepted status-controller Event writes after the at-limit policy's final create, across the restart)
  if [ -n "$na" ]; then local auj; auj=$(r12j_audit "$AUDIT" "$na" 0)
    local dl; dl=$(python3 -I -c 'import json, sys
a = json.loads(sys.argv[1]); ev = a["event_creates"]
acc = [t - a["start_ms"] for t, c in ev if c in (200, 201)]; other = [(t - a["start_ms"], c) for t, c in ev if c not in (200, 201)]
print(("PASS" if len(acc) == 1 else ("UNOBS" if not ev else "FAIL")), f"accepted StatusTooLarge-controller Event writes after the final create: {len(acc)} at +ms {acc[:6]}; other Event write attempts (code): {other[:6]}")' "$auj" 2>&1)
    if [ "${dl%% *}" = UNOBS ]; then case_line "${P}_csr_r12j_status_too_large_event_delivered_once_info" INFO "[RC16FB-03-J] NOT_COVERED by the audit log (no status-controller Event write attributed): ${dl#* }; Event objects/sum(count) before/after the restart: $e1a / $e2a"
    elif [ "${dl%% *}" = PASS ] && [ "${e1a%% *}" = 1 ] && [ "${e2a%% *}" = 1 ]; then case_line "${P}_csr_r12j_status_too_large_event_delivered_once" PASS "${dl#* }; Event objects/sum(count) before/after the restart: $e1a / $e2a"
    else case_line "${P}_csr_r12j_status_too_large_event_delivered_once" FAIL "${dl#* }; Event objects/sum(count) before/after the restart: $e1a / $e2a (want exactly one accepted write and one Event object, count 1)"; fi; fi
}
# r12-j (coordinator 2026-12-14, RC16FB-03-J: StatusTooLarge Event delivery in a detached, term-fenced task)
r12j_audit() { # audit-file policy-name [after-ms] -> JSON {last_search_delete_ms, status_writes_ms: [...], event_creates: [[ms, code], ...]}
  python3 -I - "$1" "$2" "${3:-0}" <<'PY'
import json, sys
rows = []
for l in open(sys.argv[1], errors="replace"):
    try:
        rows.append(json.loads(l))
    except ValueError:
        pass
name, after = sys.argv[2], int(sys.argv[3])
dels = [r["timestampUnixMs"] for r in rows if r.get("name") == name and r.get("verb") == "delete" and r.get("resource") == "validatingadmissionpolicies"]
start = max([after] + dels)
ctl = "system:serviceaccount:kube-system:validatingadmissionpolicy-status-controller"
sw = [r["timestampUnixMs"] for r in rows if r["timestampUnixMs"] > start and r.get("name") == name and r.get("subresource") == "status" and r.get("verb") in ("update", "patch")]
ev = [[r["timestampUnixMs"], r.get("statusCode")] for r in rows if r["timestampUnixMs"] > start and r.get("resource") == "events" and r.get("verb") in ("create", "patch", "update")
      and ((r.get("user") or {}).get("username") == ctl or (r.get("name") or "").startswith(name + "."))]
print(json.dumps({"start_ms": start, "status_writes_ms": sw, "event_creates": ev}))
PY
}
vap_r12j_event_failure() { # prefix (nv server with --audit-log): StatusTooLarge Events denied by an admission policy; the
  # at-limit policy's status writes must not re-run because its Event failed (one burst of status attempts, then none)
  local P=$1 d=$R/$1/vap12j na=rk12j-atlim2 c=${1}_csr_r12j_event_failure_no_status_put_rerun out srch uida rv0 rvs r t0
  mkdir -p "$d"
  cat >"$d/deny.yaml" <<'EOF'
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: rk12j-deny-status-too-large-events}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - {apiGroups: ["", "events.k8s.io"], apiVersions: ["*"], operations: ["CREATE", "UPDATE"], resources: ["events"]}
  validations:
  - {expression: "!has(object.reason) || object.reason != 'StatusTooLarge'", message: "rk proof: StatusTooLarge events denied"}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: rk12j-deny-status-too-large-events}
spec: {policyName: rk12j-deny-status-too-large-events, validationActions: [Deny]}
EOF
  out=$(k apply -f "$d/deny.yaml" 2>&1); log "$P r12j deny policy: ${out:0:200}"
  cat >"$d/probe.yaml" <<'EOF'
apiVersion: v1
kind: Event
metadata: {name: rk12j-probe, namespace: default}
involvedObject: {kind: ConfigMap, name: rk12j-probe, namespace: default}
reason: StatusTooLarge
message: probe
type: Warning
EOF
  local denied=no; for _ in $(seq 1 20); do if ! out=$(k create -f "$d/probe.yaml" 2>&1); then denied=yes; break; fi; k delete event -n default rk12j-probe >/dev/null 2>&1; sleep 2; done
  if [ "$denied" != yes ]; then case_line "${c}_info" INFO "[RC16FB-03-J] NOT_COVERED: a StatusTooLarge Event could not be denied by admission (probe create kept succeeding): ${out:0:160}"; k delete -f "$d/deny.yaml" >/dev/null 2>&1; return; fi
  log "$P r12j probe denied: ${out:0:160}"
  t0=$(date +%s%3N); srch=$(r12_atlim_search "$d" "$na"); log "$P $na search: $srch"
  if [ "${srch%% *}" = none ]; then case_line "${c}_info" INFO "[RC16FB-03-J] NOT_COVERED: at-limit policy not built: $srch"; k delete -f "$d/deny.yaml" >/dev/null 2>&1; return; fi
  uida=$(k get validatingadmissionpolicy "$na" -o 'jsonpath={.metadata.uid}' 2>/dev/null); sleep 10
  rv0=$(k get validatingadmissionpolicy "$na" -o 'jsonpath={.metadata.resourceVersion}' 2>/dev/null); rvs=$rv0
  for _ in 1 2 3 4 5 6 7; do sleep 10; rvs="$rvs $(k get validatingadmissionpolicy "$na" -o 'jsonpath={.metadata.resourceVersion}' 2>/dev/null)"; done
  local au e; au=$(r12j_audit "$AUDIT" "$na" "$t0"); e=$(r12_events k "$uida")
  local stable=yes; for r in $rvs; do [ "$r" = "$rv0" ] || stable=no; done
  local verdictline; verdictline=$(python3 -I -c 'import json, sys
a = json.loads(sys.argv[1]); sw = a["status_writes_ms"]; ev = a["event_creates"]
ok201 = sum(1 for _, c in ev if c in (200, 201)); bad = sum(1 for _, c in ev if c and c >= 400)
late = [t - sw[0] for t in sw if sw and t - sw[0] > 5000]
first_ev = ev[0][0] - sw[0] if ev and sw else None
ok = bool(sw) and bad >= 1 and ok201 == 0 and not late
print(("PASS" if ok else "FAIL"), f"status writes {len(sw)} (ms after the first: {[t - sw[0] for t in sw][:12]}), later than 5 s after the first burst: {late[:8]}; status-controller Event writes {len(ev)} (denied {bad}, accepted {ok201}, first {first_ev} ms after the first status write)")' "$au" 2>&1)
  local wj="Events with reason StatusTooLarge denied by an admission policy (probe denied); at-limit policy $na uid ${uida:0:8} ($srch B): ${verdictline#* }; resourceVersion over 70 s [$rvs] stable=$stable; StatusTooLarge Event objects/sum(count): $e"
  if [ "${verdictline%% *}" = PASS ] && [ "$stable" = yes ]; then case_line "$c" PASS "$wj"
  else case_line "$c" FAIL "$wj (want one burst of status attempts, none re-run for the failed Event, rv stable)"; fi
  k delete -f "$d/deny.yaml" >/dev/null 2>&1; k delete validatingadmissionpolicy "$na" >/dev/null 2>&1 || true
}
go_oracle_build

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
log "[1a] K3s v1.37.3 (embedded etcd) oracle for the r12 near-limit policy"
k3s_r12_overlimit
NV=$R/nv; mkdir -p "$NV"; KC=$NV/admin.kubeconfig; AUDIT=$O/nv-audit.jsonl
nv_start() { "$B/rustkube-server-single" server --single-node --fake-runtime --no-metrics --no-proxy --bind-addr 127.0.0.1:6444 \
  --advertise-host 127.0.0.1 --node-name rkcsr-nv --data-dir "$NV/data" --kubeconfig "$KC" --audit-log "$AUDIT" >>"$O/nv-rk.log" 2>&1 & NV_PID=$!; PIDS+=("$NV_PID"); }
: >"$O/nv-rk.log"; nv_start
if wait_ready "$KC" "$NV_PID"; then
  CA_KC=$NV/ca-kubeconfig.pem
  kubectl --kubeconfig "$KC" config view --raw --minify -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$CA_KC"
  mapfile -t NV_CAS < <(echo "$CA_KC"; find "$NV/data" -name 'ca*.crt' 2>/dev/null | sort)
  vap_r8_cases nv
  csr_r8_cases nv
  csr_r9_malformed nv
  vap_r9_bigcrd nv
  csr_r9_coord nv
  vap_r9_budget nv
  csr_r10_create nv
  vap_r10_gvr_product nv
  vap_r10_many_diags nv
  vap_r11_bigmsg nv
  vap_r12_near_limit nv   # it restarts the nv server
  vap_r12j_event_failure nv
else
  log "nv server never ready"; tail -40 "$O/nv-rk.log" >&2
  for c in vap_typecheck_builtin_warning vap_typecheck_crd_warning vap_typecheck_message_expression_warning vap_typecheck_clean_empty \
    vap_typecheck_unresolved_empty vap_recheck_once_per_generation csr_numeric_mapped_ip_issued csr_raw_go_subject_issued \
    r9_csr_malformed_postalcode_match_go r9_csr_malformed_ou_match_go r9_csr_malformed_postalcode_and_ou_match_go r9_vap_bigcrd_controller_responsive \
    csr_r9_malformed_new_csr_422 csr_r9_numericstring_cn_o_signs csr_r9_vap_over_budget_deterministic_warning_others_reconcile \
    csr_r10_malformed_oid_or_high_tag_next_to_valid_cn csr_r10_gt_frac5z_accepted_signed_cn_only csr_r10_gt_frac50z_422_not_stored csr_r10_vap_huge_gvr_product_incomplete_warning csr_r10_vap_many_typed_diagnostics_size_limit \
    csr_r11_vap_big_message_clean_status_observed csr_r12_vap_over_limit_matches_upstream csr_r12_status_too_large_event_once_across_restart csr_r12_no_status_too_large_after_fallback; do
    case_line "nv_$c" FAIL "harness: nv server never ready"; done
fi
kill -TERM "$NV_PID" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$NV_PID" 2>/dev/null || break; sleep 1; done; kill -9 "$NV_PID" 2>/dev/null; wait "$NV_PID" 2>/dev/null

# ================================================================ standalone: request stored by rc16, read by this side
log "[1c] a malformed approved request stored by rc16 ($(sha256sum "$B16/rustkube" | cut -c1-16)), then this side's server on that data dir"
st_case
log "[1d] r10 malformed-OID stored requests: INFO since r12 (no writer can store them on this harness base)"
case_line st_csr_r10_malformed_oid_stored_approved_never_signed INFO "NOT_COVERED: upstream and rc16 refuse both malformed-OID variants at create (r10 run 49295399337: oid_nonminimal=422 oid_truncated=422); a direct-store writer needs a same-length re-signed request swapped inside the protobuf value + the rk_offline_put tool, not on this harness base"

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

  # r12-j: an at-limit policy (StatusTooLarge Event) before the leader kill; after the takeover no duplicate Event
  HJ=; HJ_UID=; HJ_E1=; mkdir -p "$H/vap12j"; HJ_S=$(r12_atlim_search "$H/vap12j" rk12j-ha-atlim); log "ha r12j at-limit search: $HJ_S"
  if [ "${HJ_S%% *}" != none ]; then HJ=rk12j-ha-atlim; HJ_UID=$(k get validatingadmissionpolicy "$HJ" -o 'jsonpath={.metadata.uid}' 2>/dev/null); sleep 25; HJ_E1=$(r12_events k "$HJ_UID"); fi
  # (2b) leader SIGKILL
  N=rk-vap-ha; before=$(kcm_holder)
  SNAP_PRE=$(status_snap); echo "$SNAP_PRE" | ev "ha CSR/VAP rv+status before the leader kill"
  log "ha (2b) SIGKILL Raft leader voter-$LEADER (pid ${VPID[$LEADER]}); kcm lease holder before=$before"
  kill -9 "${VPID[$LEADER]}"; wait "${VPID[$LEADER]}" 2>/dev/null
  SURV=(); for i in 1 2 3; do [ "$i" != "$LEADER" ] && SURV+=("$i"); done
  if NEWL=$(find_leader 60 "${SURV[@]}"); then
    KC=${VKC[$NEWL]}
    log "ha new Raft leader voter-$NEWL"
    sleep 25; SNAP_POST=$(status_snap); echo "$SNAP_POST" | ev "ha CSR/VAP rv+status 25 s after the new leader"
    SD=$(snap_diff "$SNAP_PRE" "$SNAP_POST")
    if [ "${SD%% *}" -gt 0 ] 2>/dev/null && [ "${SD#* }" = - ]; then case_line ha_csr_r9_ha_takeover_rewrites_no_status PASS "leader voter-$LEADER killed, new leader voter-$NEWL: ${SD%% *} CSRs/VAPs, none rewritten (resourceVersion and status unchanged 25 s after the takeover)"
    else case_line ha_csr_r9_ha_takeover_rewrites_no_status FAIL "leader voter-$LEADER killed, new leader voter-$NEWL: of ${SD%% *} CSRs/VAPs rewritten: ${SD#* }"; fi
    g1=$(gen_obs "$N" | cut -d' ' -f1); g2=$(set_expr "$N" "object.metadata.name != 'rk-vap-x3'")
    if [ -z "$g2" ] || [ "$g2" = "$g1" ]; then case_line ha_vap_observed_generation_after_leader_kill FAIL "edit after failover: generation did not advance ($g1 -> ${g2:-patch failed})"
    elif r=$(wait_obs "$N" 120); then case_line ha_vap_observed_generation_after_leader_kill PASS "leader voter-$LEADER killed, new leader voter-$NEWL; gen $g2 observed in ${r##* }s (kcm lease $before -> $(kcm_holder))"
    else case_line ha_vap_observed_generation_after_leader_kill FAIL "after killing leader voter-$LEADER (new voter-$NEWL), gen/obs $(echo "$r" | cut -d' ' -f1-2) after 120 s (kcm lease $before -> $(kcm_holder))"; fi
    k get validatingadmissionpolicy "$N" -o yaml 2>&1 | ev "ha vap after failover edit"
    if [ -n "$HJ" ]; then sleep 20; HJ_E2=$(r12_events k "$HJ_UID"); HJ_RV=$(k get validatingadmissionpolicy "$HJ" -o 'jsonpath={.metadata.resourceVersion}/{.status.observedGeneration}' 2>/dev/null)
      w="at-limit policy $HJ uid ${HJ_UID:0:8} ($HJ_S B): StatusTooLarge Event objects/sum(count) before the leader kill: $HJ_E1, after the takeover (voter-$NEWL, +45 s): $HJ_E2; rv/observedGeneration now $HJ_RV"
      if [ "${HJ_E1}" = "1 1" ] && [ "${HJ_E2}" = "1 1" ]; then case_line ha_csr_r12j_status_too_large_event_no_duplicate_after_takeover PASS "$w"
      else case_line ha_csr_r12j_status_too_large_event_no_duplicate_after_takeover FAIL "$w (want exactly one Event, count 1, before and after the takeover)"; fi
    else case_line ha_csr_r12j_status_too_large_event_no_duplicate_after_takeover_info INFO "[RC16FB-03-J] NOT_COVERED: HA at-limit policy not built: $HJ_S"; fi
  else
    case_line ha_vap_observed_generation_after_leader_kill FAIL "harness: no new Raft leader among voters ${SURV[*]} within 60 s"
    case_line ha_csr_r9_ha_takeover_rewrites_no_status FAIL "harness: no new Raft leader among voters ${SURV[*]} within 60 s"
  fi
else
  log "HA cluster not ready (ready=${HA_OK:-no}, leader=${LEADER:-none})"; for i in 1 2 3; do tail -30 "$O/ha-node-$i.log" >&2; done
  for c in csr_client_issued csr_invalid_failed vap_observed_generation rbac_sign_only vap_observed_generation_after_leader_kill csr_r9_ha_takeover_rewrites_no_status; do case_line "ha_$c" FAIL "harness: HA cluster not ready"; done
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
# ================================================================ upstream oracle leg (r11, INFO only)
log "[4] K3s v1.37.3 oracle: the r11 big-message policy"
k3s_r11_bigmsg
log "cases: $(grep -c ' PASS ' "$O/cases.txt") PASS, $(grep -c ' FAIL ' "$O/cases.txt") FAIL, $(grep -c ' INFO ' "$O/cases.txt") INFO ($SIDE)"
exit 0
