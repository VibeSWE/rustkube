#!/usr/bin/env python3
"""csr-vap-proof helpers (stdlib + the openssl CLI only; run with `python3 -I`).

  mkca   <key.pem> <cn> <not_before_unix> <not_after_unix> <out.crt>
         a P-256 CA certificate (BasicConstraints CA=true critical, KeyUsage keyCertSign|cRLSign critical, SKI)
         with an exact validity window, self-signed with <key.pem>.
  mkleaf <ca.crt> <ca.key> <subject-src.crt> <leaf.key> <not_before_unix> <not_after_unix> <out.crt>
         a clientAuth leaf for <leaf.key> carrying <subject-src.crt>'s raw subject, signed by the CA.
  mkcsr  <key.pem> <subject_hex> <out.csr> [ip:<addr> | uri:<uri> ...]
         a PKCS#10 request with the raw subject DER <subject_hex> and a SAN extensionRequest (IPs as given, an
         IPv4-mapped IPv6 address as 16 bytes).
  ctrlcsr <audit.jsonl> <csr-name|*prefix> <since_ms> <until_ms>
         JSON: the certificate-controller's requests on the CSR(s) in the window: successful GETs (re-reads, i.e.
         reconcile passes), status writes (issuance or Failed) per name, deletes, and every request.
  watchcerts <watch.json> <out-dir>   first status.certificate per CSR from `kubectl get csr -w --output-watch-events
         -o json` -> <out-dir>/<name>.crt; prints the names.
  name <attr>:<tag-hex>:<value-hex> ...   a raw subject Name (one RDN per attribute, in order) as hex; attr is
         CN | O | OU | postalCode | serialNumber or a dotted OID; the value bytes go in verbatim (malformed on purpose).
  bigcrd <group> <plural> <kind> <n-spec-props> <n-status-props>   a CRD JSON with that many schema properties.
  inspect <cert.pem>   JSON: subject/issuer hex, SAN value hex + critical, notBefore/notAfter unix.
  vapcases <dir>       policies/<name>.json + expected.json (upstream v1.37.3 TypeChecker warnings, as pinned by
                       the r8 head's rc17_csr_vap.rs) for the typeChecking cases.
  vapcheck <expected.json> <name>   stdin = the policy JSON -> "<gen> <obs> <match 0|1> <typeChecking json>"
  vapcount <watch.json> <audit.jsonl> <name> <status-user>
         status writes per generation from the watch (MODIFIED events that keep the generation) and the audit
         log's successful /status update|patch records (all users and the status-controller user).
  csraudit <audit.jsonl> <csr-name|*prefix> <since_ms> <until_ms> <exclude-users-csv>
         JSON: audit records naming the CSR (or any CSR starting with prefix) with since_ms < ts < until_ms, by
         users not in the exclude list, grouped by user|verb|subresource|status, with get timestamps.
"""
import datetime
import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import tempfile


# ------------------------------------------------------------------ DER
def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def oid(dotted):
    a = [int(x) for x in dotted.split(".")]
    out = bytes([40 * a[0] + a[1]])
    for v in a[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(enc))
    return tlv(0x06, out)


def integer(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    return tlv(0x02, b)


def utctime(unix):
    t = datetime.datetime.fromtimestamp(unix, datetime.timezone.utc)
    if t.year < 2050:
        return tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode())
    return tlv(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


def read_tlv(buf, i):
    """-> (tag, value_start, end)"""
    tag = buf[i]
    ln = buf[i + 1]
    j = i + 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(buf[j:j + k], "big")
        j += k
    return tag, j, j + ln


def children(buf, start, end):
    out = []
    i = start
    while i < end:
        tag, vs, e = read_tlv(buf, i)
        out.append((tag, i, vs, e))
        i = e
    return out


def parse_time(tag, raw):
    s = raw.decode()
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return int(datetime.datetime.strptime(s, fmt).replace(tzinfo=datetime.timezone.utc).timestamp())


ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"))


def pem_to_der(path, label):
    lines, on = [], False
    for line in open(path):
        line = line.strip()
        if line == f"-----BEGIN {label}-----":
            on = True
        elif line == f"-----END {label}-----":
            break
        elif on:
            lines.append(line)
    import base64
    return base64.b64decode("".join(lines))


def der_to_pem(der, label):
    import base64
    b = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + f"\n-----END {label}-----\n"


def spki_der(key_pem):
    return subprocess.run(["openssl", "pkey", "-in", key_pem, "-pubout", "-outform", "DER"],
                          check=True, capture_output=True).stdout


def sign(key_pem, data):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "tbs")
        with open(p, "wb") as f:
            f.write(data)
        return subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_pem, p],
                              check=True, capture_output=True).stdout


def bitstring(b):
    return tlv(0x03, b"\x00" + b)


def ext(oid_s, critical, value):
    parts = [oid(oid_s)]
    if critical:
        parts.append(tlv(0x01, b"\xff"))
    parts.append(tlv(0x04, value))
    return seq(*parts)


def spki_key_bits(spki):
    _, vs, e = read_tlv(spki, 0)
    kids = children(spki, vs, e)
    _, _, bvs, be = kids[1]
    return spki[bvs + 1:be]


def cert_fields(der):
    _, vs, e = read_tlv(der, 0)
    tbs_tag, tbs_i, tbs_vs, tbs_e = children(der, vs, e)[0]
    f = children(der, tbs_vs, tbs_e)
    k = 1 if f[0][0] == 0xA0 else 0
    issuer = der[f[k + 2][1]:f[k + 2][3]]
    validity = f[k + 3]
    subject = der[f[k + 4][1]:f[k + 4][3]]
    vt = children(der, validity[2], validity[3])
    nb = parse_time(vt[0][0], der[vt[0][2]:vt[0][3]])
    na = parse_time(vt[1][0], der[vt[1][2]:vt[1][3]])
    exts = {}
    for t in f[k + 6:]:
        if t[0] != 0xA3:
            continue
        _, svs, se = read_tlv(der, t[2])
        for x in children(der, svs, se):
            xs = children(der, x[2], x[3])
            o = der[xs[0][1]:xs[0][3]]
            crit = len(xs) == 3 and der[xs[1][2]:xs[1][3]] == b"\xff"
            val = der[xs[-1][2]:xs[-1][3]]
            exts[o.hex()] = (crit, val)
    return {"issuer": issuer, "subject": subject, "nb": nb, "na": na, "exts": exts}


def cmd_mkca(key, cn, nb, na, out):
    spki = spki_der(key)
    name = seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, cn.encode()))))
    ski = hashlib.sha1(spki_key_bits(spki)).digest()
    exts = seq(
        ext("2.5.29.19", True, seq(tlv(0x01, b"\xff"))),
        ext("2.5.29.15", True, tlv(0x03, b"\x01\x06")),
        ext("2.5.29.14", False, tlv(0x04, ski)),
    )
    tbs = seq(tlv(0xA0, integer(2)), integer(int.from_bytes(os.urandom(15), "big") | 1), ECDSA_SHA256, name,
              seq(utctime(int(nb)), utctime(int(na))), name, spki, tlv(0xA3, exts))
    cert = seq(tbs, ECDSA_SHA256, bitstring(sign(key, tbs)))
    open(out, "w").write(der_to_pem(cert, "CERTIFICATE"))


def cmd_mkleaf(ca_crt, ca_key, subj_src, leaf_key, nb, na, out):
    ca = cert_fields(pem_to_der(ca_crt, "CERTIFICATE"))
    src = cert_fields(pem_to_der(subj_src, "CERTIFICATE"))
    exts = seq(
        ext("2.5.29.19", True, seq()),
        ext("2.5.29.15", True, tlv(0x03, b"\x07\x80")),
        ext("2.5.29.37", False, seq(oid("1.3.6.1.5.5.7.3.2"))),
    )
    tbs = seq(tlv(0xA0, integer(2)), integer(int.from_bytes(os.urandom(15), "big") | 1), ECDSA_SHA256,
              ca["subject"], seq(utctime(int(nb)), utctime(int(na))), src["subject"], spki_der(leaf_key),
              tlv(0xA3, exts))
    cert = seq(tbs, ECDSA_SHA256, bitstring(sign(ca_key, tbs)))
    open(out, "w").write(der_to_pem(cert, "CERTIFICATE"))


def cmd_mkcsr(key, subject_hex, out, *sans):
    names = b""
    for s in sans:
        kind, _, v = s.partition(":")
        if kind == "ip":
            names += tlv(0x87, ipaddress.ip_address(v).packed)
        elif kind == "uri":
            names += tlv(0x86, v.encode())
        elif kind == "dns":
            names += tlv(0x82, v.encode())
        else:
            raise SystemExit(f"bad SAN {s}")
    attrs = b""
    if names:
        exts = seq(ext("2.5.29.17", False, seq(names)))
        attrs = seq(oid("1.2.840.113549.1.9.14"), tlv(0x31, exts))
    cri = seq(integer(0), bytes.fromhex(subject_hex), spki_der(key), tlv(0xA0, attrs))
    csr = seq(cri, ECDSA_SHA256, bitstring(sign(key, cri)))
    open(out, "w").write(der_to_pem(csr, "CERTIFICATE REQUEST"))


ATTR_OIDS = {"CN": "2.5.4.3", "O": "2.5.4.10", "OU": "2.5.4.11", "postalCode": "2.5.4.17", "serialNumber": "2.5.4.5"}


CSR_CTRL = "system:controller:certificate-controller"


def cmd_ctrlcsr(audit, name, since_ms, until_ms):
    since_ms, until_ms = int(since_ms), int(until_ms)
    gets, status, deletes, alln = [], {}, {}, 0
    try:
        for line in open(audit, errors="replace"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            rn = r.get("name") or ""
            if r.get("resource") != "certificatesigningrequests" or (r.get("user") or {}).get("username") != CSR_CTRL:
                continue
            if not (rn.startswith(name[1:]) if name.startswith("*") else rn == name):
                continue
            ts = r.get("timestampUnixMs") or 0
            if ts <= since_ms or ts >= until_ms:
                continue
            alln += 1
            v, sr, c = r.get("verb"), r.get("subresource") or "", r.get("statusCode")
            if v == "get" and c == 200 and not sr:
                gets.append(ts)
            elif v in ("update", "patch") and sr == "status" and c == 200:
                status.setdefault(rn, []).append(ts)
            elif v == "delete" and c == 200:
                deletes.setdefault(rn, []).append(ts)
    except OSError:
        pass
    gets.sort()
    print(json.dumps({"n": alln, "gets": len(gets), "get_ms": gets, "span_ms": (gets[-1] - gets[0]) if gets else 0,
                      "status_ms": status, "delete_ms": deletes}))


def cmd_watchcerts(watch, outdir):
    import base64
    try:
        text = open(watch, errors="replace").read()
    except OSError:
        text = ""
    dec, i, seen = json.JSONDecoder(), 0, set()
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        try:
            ev, i = dec.raw_decode(text, i)
        except ValueError:
            break
        o = ev.get("object") or {}
        n = (o.get("metadata") or {}).get("name")
        c = (o.get("status") or {}).get("certificate")
        if n and c and n not in seen:
            seen.add(n)
            open(os.path.join(outdir, n + ".crt"), "wb").write(base64.b64decode(c))
            print(n)


def cmd_name(*specs):
    rdns = b""
    for sp in specs:
        attr, tag, val = sp.split(":")
        rdns += tlv(0x31, seq(oid(ATTR_OIDS.get(attr, attr)), tlv(int(tag, 16), bytes.fromhex(val))))
    print(seq(rdns).hex())


def cmd_rawname(*parts):
    """r10: a subject from raw pieces. Each part is "OID:<dotted>|RAWOID:<hex of the full 06 TLV>" + "=" +
    "<tag hex (1 or more bytes, e.g. 13 or 1f8100)>:<value hex>"; one RDN SET per part."""
    rdns = b""
    for pt in parts:
        typ, _, val = pt.partition("=")
        kind, _, t = typ.partition(":")
        o = bytes.fromhex(t) if kind == "RAWOID" else oid(ATTR_OIDS.get(t, t))
        tag, _, vh = val.partition(":")
        v = bytes.fromhex(vh)
        n = len(v)
        ln = bytes([n]) if n < 0x80 else (b"\x81" + bytes([n]) if n < 0x100 else b"\x82" + n.to_bytes(2, "big"))
        atv = bytes.fromhex(tag) + ln + v
        body = o + atv
        rdns += tlv(0x31, seq(body))
    print(seq(rdns).hex())


def cmd_bigcrd(group, plural, kind, n_spec, n_status):
    spec = {f"p{i:05d}": {"type": "integer"} for i in range(int(n_spec))}
    status = {f"s{i:05d}": {"type": "string"} for i in range(int(n_status))}
    print(json.dumps({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": f"{plural}.{group}"},
        "spec": {"group": group, "scope": "Namespaced",
                 "names": {"plural": plural, "singular": kind.lower(), "kind": kind},
                 "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": {
                     "type": "object", "properties": {
                         "spec": {"type": "object", "properties": spec},
                         "status": {"type": "object", "properties": status}}}}}]}}))


def cmd_inspect(path):
    c = cert_fields(pem_to_der(path, "CERTIFICATE"))
    san = c["exts"].get(oid("2.5.29.17").hex())
    print(json.dumps({
        "subject_hex": c["subject"].hex(), "issuer_hex": c["issuer"].hex(),
        "san_hex": san[1].hex() if san else None, "san_critical": san[0] if san else None,
        "not_before": c["nb"], "not_after": c["na"],
    }))


# ------------------------------------------------------------------ VAP
DEPLOYMENTS = ["apps", "v1", "deployments"]
WIDGETS = ["rc17.example.com", "v1", "widgets"]
CONFUSED = ("apps/v1, Kind=Deployment: ERROR: <input>:1:22: found no matching overload for '_>_' applied to "
            "'(int, string)'\n | object.spec.replicas > '1'\n | .....................^\n")
WIDGET = ("rc17.example.com/v1, Kind=Widget: ERROR: <input>:1:18: found no matching overload for '_>_' applied to "
          "'(int, string)'\n | object.spec.size > 'x'\n | .................^\n")
MESSAGE = ("apps/v1, Kind=Deployment: ERROR: <input>:1:28: found no matching overload for '_+_' applied to "
           "'(string, int)'\n | 'wants replicas > 1, got ' + object.spec.replicas\n | ...........................^\n")


def tc(*ws):
    return {"expressionWarnings": [{"fieldRef": f, "warning": w} for f, w in ws]} if ws else {}


VAP_CASES = {
    # case 1 (built-in kind) and its CRD twin
    "rk8-typeerr-builtin": (DEPLOYMENTS, [{"expression": "object.spec.replicas < 100"},
                                          {"expression": "object.spec.replicas > '1'"}],
                            tc(("spec.validations[1].expression", CONFUSED))),
    "rk8-typeerr-crd": (WIDGETS, [{"expression": "object.spec.size > 'x'"}, {"expression": "object.spec.size > 1"}],
                        tc(("spec.validations[0].expression", WIDGET))),
    # extra: messageExpression warning (upstream e2e policy)
    "rk8-typeerr-msgexpr": (DEPLOYMENTS, [{"expression": "object.spec.replicas > '1'",
                                           "messageExpression": "'wants replicas > 1, got ' + object.spec.replicas"}],
                            tc(("spec.validations[0].expression", CONFUSED),
                               ("spec.validations[0].messageExpression", MESSAGE))),
    # case 2
    "rk8-clean": (DEPLOYMENTS, [{"expression": "object.spec.replicas > 1"}], tc()),
    # case 3
    "rk8-unresolved": (["apps", "v1", "nopes"], [{"expression": "object.spec.replicas > '1'"}], tc()),
    # case 4: generation 1 of the edited policy
    "rk8-gen": (DEPLOYMENTS, [{"expression": "object.spec.replicas > '1'"}],
                tc(("spec.validations[0].expression", CONFUSED))),
}
# case 4 edits: expression -> expected typeChecking of that generation
GEN_EDITS = [
    ("object.spec.replicas > 1", tc()),
    ("object.spec.replicas > '1'", tc(("spec.validations[0].expression", CONFUSED))),
    ("object.spec.replicas > 2", tc()),
    ("object.spec.replicas > '1'", tc(("spec.validations[0].expression", CONFUSED))),
]


def policy(name, res, validations):
    g, v, r = res
    return {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": name},
            "spec": {"failurePolicy": "Fail",
                     "matchConstraints": {"resourceRules": [{"apiGroups": [g], "apiVersions": [v],
                                                             "operations": ["CREATE"], "resources": [r]}]},
                     "validations": validations}}


def cmd_vapcases(d):
    os.makedirs(os.path.join(d, "policies"), exist_ok=True)
    exp = {}
    for name, (res, vals, want) in VAP_CASES.items():
        json.dump(policy(name, res, vals), open(os.path.join(d, "policies", name + ".json"), "w"))
        exp[name] = want
    for i, (e, want) in enumerate(GEN_EDITS):
        exp[f"rk8-gen@{i + 2}"] = want
        json.dump({"spec": {"validations": [{"expression": e}]}}, open(os.path.join(d, f"gen-edit-{i + 2}.json"), "w"))
    json.dump(exp, open(os.path.join(d, "expected.json"), "w"), indent=1)


def cmd_vapcheck(expected, key):
    want = json.load(open(expected))[key]
    try:
        v = json.load(sys.stdin)
    except ValueError:
        print("? ? 0 unreadable")
        return
    st = v.get("status") or {}
    has = "typeChecking" in st
    got = st.get("typeChecking")
    print(v["metadata"].get("generation", "?"), st.get("observedGeneration", "none"),
          1 if (has and got == want) else 0, json.dumps(got) if has else "<absent>")


def cmd_vapcount(watch, audit, name, user):
    per_gen, prev, events, rvs = {}, None, 0, []
    try:
        text = open(watch, errors="replace").read()
    except OSError:
        text = ""
    dec, i, stream = json.JSONDecoder(), 0, []
    while True:  # `kubectl get -w --output-watch-events -o json`: concatenated JSON objects
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        try:
            obj, i = dec.raw_decode(text, i)
        except ValueError:
            break
        stream.append(obj)
    for ev in stream:
        o = ev.get("object") or {}
        if (o.get("metadata") or {}).get("name") != name:
            continue
        events += 1
        g = o["metadata"].get("generation")
        rvs.append(f'{ev.get("type")}:{o["metadata"].get("resourceVersion")}:g{g}:'
                   f'obs{(o.get("status") or {}).get("observedGeneration", "-")}')
        if ev.get("type") == "MODIFIED" and g == prev:
            per_gen[g] = per_gen.get(g, 0) + 1
        prev = g
    aud_all = aud_ctrl = 0
    users = {}
    try:
        for line in open(audit, errors="replace"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if (r.get("resource") == "validatingadmissionpolicies" and r.get("subresource") == "status"
                    and r.get("name") == name and r.get("verb") in ("update", "patch") and r.get("statusCode") == 200):
                u = (r.get("user") or {}).get("username", "")
                users[u] = users.get(u, 0) + 1
                aud_all += 1
                aud_ctrl += u == user
    except OSError:
        pass
    print(json.dumps({"watch_status_writes_per_gen": {str(k): v for k, v in sorted(per_gen.items())},
                      "watch_events": events, "audit_status_writes": aud_all, "audit_status_writes_ctrl": aud_ctrl,
                      "audit_users": users, "events": rvs}))


def cmd_csraudit(audit, name, since_ms, until_ms, exclude):
    since_ms, until_ms, exclude = int(since_ms), int(until_ms), set(exclude.split(","))
    groups, first, last, gets = {}, None, None, []
    try:
        for line in open(audit, errors="replace"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("resource") != "certificatesigningrequests":
                continue
            rn = r.get("name") or ""
            if not (rn.startswith(name[1:]) if name.startswith("*") else rn == name):
                continue
            ts = r.get("timestampUnixMs") or 0
            u = (r.get("user") or {}).get("username", "")
            if ts <= since_ms or ts >= until_ms or u in exclude:
                continue
            if r.get("verb") == "get":
                gets.append(ts)
            k = f'{u}|{r.get("verb")}|{r.get("subresource") or "-"}|{r.get("statusCode")}'
            groups[k] = groups.get(k, 0) + 1
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)
    except OSError:
        pass
    print(json.dumps({"n": sum(groups.values()), "gets": len(gets), "groups": groups, "first_ms": first,
                      "last_ms": last, "get_ms": sorted(gets)}))


if __name__ == "__main__":
    fn = {"mkca": cmd_mkca, "mkleaf": cmd_mkleaf, "mkcsr": cmd_mkcsr, "inspect": cmd_inspect,
          "vapcases": cmd_vapcases, "vapcheck": cmd_vapcheck, "vapcount": cmd_vapcount,
          "csraudit": cmd_csraudit, "name": cmd_name, "bigcrd": cmd_bigcrd,
          "ctrlcsr": cmd_ctrlcsr, "rawname": cmd_rawname, "watchcerts": cmd_watchcerts}[sys.argv[1]]
    fn(*sys.argv[2:])
