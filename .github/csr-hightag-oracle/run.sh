#!/usr/bin/env bash
# csr-hightag-oracle: OBSERVE upstream v1.37.3 (K3s v1.37.3+k3s1) on the r10 CSR variants, byte-for-byte the subjects
# the csr-vap-proof r10 case builds (rkproof.py rawname): value_hightag (CN=alice + O with the high-tag-number value
# 1f 81 00 "abc"), oid_nonminimal (06 04 55 80 04 0a), oid_truncated (06 02 55 84), plus a plain control CSR.
# GeneralizedTime (tag 0x18) as the O value next to CN=alice, fractional seconds: gt_frac5z ".5Z" and gt_frac50z
# ".50Z" (the two asked for), and for reference gt_frac9z ".123456789Z", gt_frac5p0100 ".5+0100", gt_frac0z ".0Z",
# gt_fracdotz ".Z", gt_frac10z (10 fraction digits); all 20261214120000.<frac><zone>.
# run.sh <k3s-bin> <csr-dir> <out-dir> [<goparse-bin>]
set -uo pipefail
K3S=$1; C=$2; O=$3; GP=${4:-}
mkdir -p "$O"; : >"$O/results.txt"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/run.log" >&2; }
KD=/var/lib/rkhtk3s; KKC=$KD/admin.kubeconfig; rm -rf "$KD"; mkdir -p "$KD"
"$K3S" server --disable-agent --disable traefik,servicelb,metrics-server,coredns,local-storage --data-dir "$KD/data" \
  --write-kubeconfig "$KKC" --write-kubeconfig-mode 600 >"$O/k3s.log" 2>&1 & KP=$!
trap 'kill -TERM $KP 2>/dev/null; sleep 3; kill -9 $KP 2>/dev/null' EXIT
kk() { "$K3S" kubectl --kubeconfig "$KKC" --request-timeout=20s "$@"; }
up=0; for _ in $(seq 1 240); do [ -s "$KKC" ] && [ "$(kk get --raw=/readyz 2>/dev/null)" = ok ] && { up=1; break; }; sleep 1; done
[ $up = 1 ] || { log "K3s never ready"; tail -40 "$O/k3s.log"; exit 4; }
kk version -o json >"$O/k3s-version.json" 2>&1; log "K3s: $(grep -o '"gitVersion": *"[^"]*"' "$O/k3s-version.json" | tr '\n' ' ')"
"$K3S" --version >>"$O/run.log" 2>&1
pgrep -a -f kube-controller-manager >/dev/null 2>&1 || true
grep -o 'cluster-signing[a-z-]*=[^ ]*' "$O/k3s.log" | sort -u | tee "$O/signer-flags.txt" >&2
SRV=$(kk config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
kk config view --raw --minify -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$O/server-ca.pem"
kk config view --raw --minify -o 'jsonpath={.users[0].user.client-certificate-data}' | base64 -d >"$KD/crt.pem"
kk config view --raw --minify -o 'jsonpath={.users[0].user.client-key-data}' | base64 -d >"$KD/key.pem"
# control CSR (normal subject): proves the kube-apiserver-client signer issues on this cluster. Its key is made here:
# the repo's .gitignore drops *.pem, so run 49282098698 had no key and an empty control request (HTTP 400).
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$KD/control-key.pem" 2>>"$O/run.log"
openssl req -new -key "$KD/control-key.pem" -subj "/CN=alice-control" -out "$KD/control.csr" 2>>"$O/run.log" \
  || { log "control CSR generation failed"; exit 4; }
for v in control value_hightag oid_nonminimal oid_truncated gt_frac5z gt_frac50z gt_frac9z gt_frac5p0100 gt_frac0z gt_fracdotz gt_frac10z; do
  f=$C/$v.csr; [ "$v" = control ] && f=$KD/control.csr
  n=rkht-$(echo "$v" | tr '_' '-')
  {
    echo "===== $v ($n) csr sha256 $(sha256sum "$f" | cut -c1-64)"
    echo "--- submitted CSR, openssl asn1parse"; openssl asn1parse -in "$f" -i 2>&1 | head -24
    echo "--- submitted CSR, openssl req -text"; openssl req -in "$f" -noout -text 2>&1 | head -20
    [ -n "$GP" ] && { echo "--- Go x509.ParseCertificateRequest (goparse, $("$GP" -version 2>/dev/null || true))"; "$GP" "$f" 2>&1; }
  } >>"$O/evidence.txt"
  python3 -Ic 'import json,sys,base64; print(json.dumps({"apiVersion":"certificates.k8s.io/v1","kind":"CertificateSigningRequest","metadata":{"name":sys.argv[1]},"spec":{"request":base64.b64encode(open(sys.argv[2],"rb").read()).decode(),"signerName":"kubernetes.io/kube-apiserver-client","usages":["client auth","digital signature"]}}))' "$n" "$f" >"$O/$v.req.json"
  code=$(curl -sS -o "$O/$v.create.json" -w '%{http_code}' --cacert "$O/server-ca.pem" --cert "$KD/crt.pem" --key "$KD/key.pem" \
    -H 'Content-Type: application/json' --data-binary @"$O/$v.req.json" "$SRV/apis/certificates.k8s.io/v1/certificatesigningrequests" 2>>"$O/run.log")
  msg=$(python3 -Ic 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("reason","") + " | " + (d.get("message") or "") if d.get("kind") == "Status" else "created")' "$O/$v.create.json" 2>/dev/null)
  { echo "--- create HTTP $code"; head -c 2000 "$O/$v.create.json"; echo; } >>"$O/evidence.txt"
  stored=- issued=- issued_hex=- gsub=- same=-
  if [ "${code:0:1}" = 2 ]; then
    kk get csr "$n" -o 'jsonpath={.spec.request}' | base64 -d >"$O/$v.stored.csr" 2>/dev/null
    same=$(cmp -s "$O/$v.stored.csr" "$f" && echo yes || echo no)
    stored=$(openssl req -in "$O/$v.stored.csr" -noout -subject -nameopt RFC2253 2>&1 | tr '\n' ' ' | cut -c1-200)
    { echo "--- stored spec (stored request byte-identical to submitted: $same)"; kk get csr "$n" -o yaml 2>&1 | grep -v '^  request:' | head -40
      echo "--- stored CSR, openssl req -text"; openssl req -in "$O/$v.stored.csr" -noout -text 2>&1 | head -20
      echo "--- stored CSR, openssl asn1parse"; openssl asn1parse -in "$O/$v.stored.csr" -i 2>&1 | head -24; } >>"$O/evidence.txt"
    kk certificate approve "$n" >>"$O/run.log" 2>&1
    gc=''; for _ in $(seq 1 60); do gc=$(kk get csr "$n" -o 'jsonpath={.status.certificate}' 2>/dev/null); [ -n "$gc" ] && break; sleep 1; done
    conds=$(kk get csr "$n" -o 'jsonpath={range .status.conditions[*]}{.type}={.reason}:{.message}{"; "}{end}' 2>&1 | cut -c1-300)
    if [ -n "$gc" ]; then
      base64 -d <<<"$gc" >"$O/$v.issued.pem"
      issued=$(openssl x509 -in "$O/$v.issued.pem" -noout -subject -nameopt RFC2253 2>&1 | head -1)
      issued_hex=$(python3 -I - "$O/$v.issued.pem" <<'PY'
import base64, sys
t = open(sys.argv[1]).read()
der = base64.b64decode("".join(l for l in t.split("-----BEGIN CERTIFICATE-----")[1].split("-----END")[0].split()))
def tlv(b, i):
    tag = b[i]; i += 1
    if tag & 0x1f == 0x1f:
        while b[i] & 0x80: i += 1
        i += 1
    n = b[i]; i += 1
    if n & 0x80:
        k = n & 0x7f; n = int.from_bytes(b[i:i + k], "big"); i += k
    return i, n
i, n = tlv(der, 0); i, n = tlv(der, i)          # Certificate, TBSCertificate
j = i; fields = []
while j < i + n:
    s = j; c, l = tlv(der, j); fields.append(der[s:c + l]); j = c + l
k = 1 if fields[0][0] == 0xa0 else 0            # [0] version
print(fields[k + 4].hex())                      # serial, sigalg, issuer, validity, SUBJECT
PY
)
      { echo "--- issued (conditions: $conds)"; openssl x509 -in "$O/$v.issued.pem" -noout -text 2>&1 | head -30; echo "subject DER hex: $issued_hex"; } >>"$O/evidence.txt"
    else issued="none in 60 s (conditions: $conds)"; echo "--- not issued: $conds" >>"$O/evidence.txt"; fi
  fi
  [ -n "$GP" ] && gsub=$("$GP" "$f" 2>&1 | cut -d' ' -f2- | cut -c1-200)
  msg=$(printf '%s' "$msg" | sed -E 's/Invalid value: "[A-Za-z0-9+\/=]{40,}"/Invalid value: "<request>"/')
  printf 'VARIANT %s | HTTP %s | %s | stored identical: %s | stored subject: %s | issued: %s | issued subject hex: %s | go: %s\n' "$v" "$code" "$msg" "$same" "$stored" "$issued" "$issued_hex" "$gsub" | tee -a "$O/results.txt"
done
