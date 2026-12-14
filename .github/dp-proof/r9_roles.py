#!/usr/bin/env python3
"""r9_roles.py: role normalizer and kind-oracle comparison for the dp-proof r9 cases (RC16FC-07 r9: stateless UDP
conntrack cleanup, compared EMPIRICALLY with upstream kube-proxy v1.37.3 iptables on kind).

  norm --client IP --sports LO-HI [--role NAME=IP]... [--port NAME=PORT]...      (stdin: `conntrack -L -p udp` output)
      -> one JSON list (sorted) of role strings, one per UDP entry whose original source port is in [LO, HI]:
         "<src>><orig-dst>:<orig-dport>=><reply-src>:<reply-sport>"; <src> is "client" for --client, every address is
         replaced by its --role name ("?<ip>" when unknown), every port by its --port name ("p<n>" when unknown).
         The client's own port (orig sport = reply dport) identifies the injected entry and is dropped.
  record FILE ID (--set JSON | --setup TEXT) [--pre N] [--want N] [--note TEXT] [--version TEXT]
      -> append one JSON line {"id", "set", "setup", "pre", "want", "note", "version"} to FILE
  verdict RK-FILE KIND-FILE ID [--want-version V]
      -> "PASS <text>" when the RustKube role set of ID equals the kind role set (multisets), else "FAIL <text>";
         FAIL too when either record is missing or a setup record, when the kind premise is broken (entries present
         right before the change != entries injected) or when the oracle is not the wanted version.
"""
import argparse
import collections
import json
import sys


def parse_entries(text):
    """conntrack -L lines -> [(proto, [orig src, dst, sport, dport], [reply src, dst, sport, dport])]."""
    out = []
    for line in text.splitlines():
        f = line.split()
        if not f or f[0] != "udp":
            continue
        kv = []
        for tok in f:
            k, _, v = tok.partition("=")
            if k in ("src", "dst", "sport", "dport") and v:
                kv.append((k, v))
        if len(kv) < 8:
            continue
        orig = {k: v for k, v in kv[:4]}
        rep = {k: v for k, v in kv[4:8]}
        if set(orig) != {"src", "dst", "sport", "dport"} or set(rep) != set(orig):
            continue
        out.append((orig, rep))
    return out


def kvmap(items, what):
    m = {}
    for it in items or []:
        name, sep, val = it.partition("=")
        if not sep or not name or not val:
            sys.exit(f"bad --{what} {it!r} (want NAME=VALUE)")
        if val in m and m[val] != name:
            sys.exit(f"--{what} value {val} given two names ({m[val]}, {name})")
        m[val] = name
    return m


def cmd_norm(a):
    lo, _, hi = a.sports.partition("-")
    lo, hi = int(lo), int(hi or lo)
    roles, ports = kvmap(a.role, "role"), kvmap(a.port, "port")
    role = lambda ip: roles.get(ip, "?" + ip)  # noqa: E731
    port = lambda p: ports.get(p, "p" + p)  # noqa: E731
    res = []
    for o, r in parse_entries(sys.stdin.read()):
        if not lo <= int(o["sport"]) <= hi:
            continue
        src = "client" if o["src"] == a.client else role(o["src"])
        res.append(f"{src}>{role(o['dst'])}:{port(o['dport'])}=>{role(r['src'])}:{port(r['sport'])}")
    print(json.dumps(sorted(res)))


def cmd_record(a):
    rec = {"id": a.id, "set": None, "setup": a.setup, "pre": a.pre, "want": a.want, "note": a.note, "version": a.version}
    if a.setup is None:
        try:
            rec["set"] = sorted(json.loads(a.set))
        except (TypeError, ValueError) as e:
            rec["setup"] = f"unparsable role set ({e}): {str(a.set)[:200]}"
    with open(a.file, "a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


def load(path):
    d = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    d[r.get("id")] = r
    except OSError:
        pass
    return d


def fmt(s):
    return "[" + ", ".join(s) + "]"


def cmd_verdict(a):
    rk, kd = load(a.rk).get(a.id), load(a.kind).get(a.id)
    if rk is None:
        print(f"FAIL no RustKube record for {a.id}")
        return
    if kd is None:
        print(f"FAIL no kind oracle record for {a.id} (oracle leg missing or failed: {a.kind}); rk={fmt(rk.get('set') or [])}")
        return
    if rk.get("setup"):
        print(f"FAIL setup (RustKube): {rk['setup']}")
        return
    if kd.get("setup"):
        print(f"FAIL setup (kind oracle): {kd['setup']}; rk={fmt(rk['set'])}")
        return
    ver = kd.get("version") or "?"
    pre = f"present before the change rk {rk.get('pre')}/{rk.get('want')} kind {kd.get('pre')}/{kd.get('want')}"
    notes = f"rk note: {rk.get('note') or '-'}; kind note: {kd.get('note') or '-'}"
    if a.want_version and not ver.startswith(a.want_version):
        print(f"FAIL kind oracle is not {a.want_version} ({ver}); rk={fmt(rk['set'])} kind={fmt(kd['set'])}; {pre}; {notes}")
        return
    if kd.get("pre") != kd.get("want"):
        print(f"FAIL kind oracle premise broken ({pre}): entries were swept before the change; rk={fmt(rk['set'])} kind={fmt(kd['set'])}; {notes}")
        return
    cr, ck = collections.Counter(rk["set"]), collections.Counter(kd["set"])
    only_rk, only_kd = sorted((cr - ck).elements()), sorted((ck - cr).elements())
    head = f"rk={fmt(rk['set'])} kind({ver})={fmt(kd['set'])}"
    if not only_rk and not only_kd:
        print(f"PASS role sets equal ({len(rk['set'])} surviving); {head}; {pre}; {notes}")
    else:
        print(f"FAIL role sets differ: only-rk={fmt(only_rk)} only-kind={fmt(only_kd)}; {head}; {pre}; {notes}")


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    n = sp.add_parser("norm")
    n.add_argument("--client", required=True)
    n.add_argument("--sports", required=True)
    n.add_argument("--role", action="append")
    n.add_argument("--port", action="append")
    r = sp.add_parser("record")
    r.add_argument("file")
    r.add_argument("id")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--set")
    g.add_argument("--setup")
    r.add_argument("--pre", type=int)
    r.add_argument("--want", type=int)
    r.add_argument("--note")
    r.add_argument("--version")
    v = sp.add_parser("verdict")
    v.add_argument("rk")
    v.add_argument("kind")
    v.add_argument("id")
    v.add_argument("--want-version")
    a = ap.parse_args()
    {"norm": cmd_norm, "record": cmd_record, "verdict": cmd_verdict}[a.cmd](a)


if __name__ == "__main__":
    main()
