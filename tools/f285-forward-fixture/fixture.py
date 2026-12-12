#!/usr/bin/env python3
"""F-285: live host FORWARD firewall-reload fixture for a GIVEN rustkube release binary.

Run on every RC before Astra (.github/workflows/f285-forward-fixture.yml). Expectations come from
iptables semantics and the rc10/rc11 Astra findings (RC10-01, RC11-01, RC11-02), not from the
implementation under test.

Venue (root, one runner): a "host" netns `f285-host` runs `rustkube server --pod-cidr 10.245.0.0/16`
(default managed ptp pod network, so the server manages the iptables FORWARD jump to
RUSTKUBE-FORWARD). Two "pod" netns hang off it on routed veths inside the pod range
(10.245.250.2 -> 10.245.251.2), so every pod packet crosses the host's FORWARD hook, exactly as a
ptp pod's does. Pod B serves TCP 8080..8083 and a CoreDNS-style UDP/53 responder.

Every case lays down a firewall shape, then, within one RustKube recheck (5 s) plus margin, asserts
  ORDER   every jump to RUSTKUBE-FORWARD sits after the last reachable non-ACCEPT FORWARD rule and
          before the first unconditional DROP/REJECT (comments ignored, as iptables ignores them);
  ALLOW   pod A -> pod B TCP 8080 and a UDP/53 query get through (FORWARD policy is DROP);
  DENY    every administrator deny still applies to pod traffic, and its counter moved.

Cases (9 + 21): a direct + custom-chain admin filters appended after startup; b_drop / b_reject commented
catch-all; c commented (annotated) RUSTKUBE-FORWARD jump kept by a reload ahead of the admin
filters; c_dup a plain jump ahead of the filters plus a commented duplicate (' and \\ in the comment)
behind the deny; e ufw-style reload re-appending its jumps; f full flush (`iptables -F`) then the admin
re-adds its rules; d_above / d_below commented pod-range accepts above / below an unconditional
deny with RUSTKUBE-FORWARD absent (a migrated host).

F-302 (RC12-01) adds 21 reloads (F302): -s/-d/-i/-o/-p/-m/negated qualified jumps ahead of the
filters, a qualified-only jump at the safe position and one behind the deny, goto (-g) ahead and in
place, a qualified jump from the admin chain, duplicates, a jump between the filters or behind the
deny only, and comment variants (an admin DROP commented "-j RUSTKUBE-FORWARD", a commented qualified
jump, two comment matches, ' / -g / non-ASCII text, a 203-byte comment). Every case, old and new, is
also held to STRICT: the whole filter table keeps exactly one reference to RUSTKUBE-FORWARD, an
unconditional `-A FORWARD -j RUSTKUBE-FORWARD` (comments ignored) at the ORDER position; no
qualified, negated, goto or other-chain reference survives, reachable or not.

Usage (root): fixture.py run --bin <rustkube> --work <dir> [--expect-fail a,b|report]
Helpers run inside the pod netns: fixture.py serve | fixture.py probe tcp|udp <ip> <port>
Exit: 0 verdict matches the expectation, 1 mismatch, 2 setup error (no verdict).
"""

import argparse
import contextlib
import os
import re
import shlex
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

HOST = "f285-host"
POD_A, POD_B = "f285-pa", "f285-pb"
A_HOST, A_IP = "10.245.250.1", "10.245.250.2"
B_HOST, B_IP = "10.245.251.1", "10.245.251.2"
CLUSTER = "10.245.0.0/16"
NODE_IP = "10.99.0.1"
CHILD = "RUSTKUBE-FORWARD"
ADMIN = "F285-ADMIN"
RECHECK = 5.0
DEADLINE = RECHECK + 10.0  # one recheck plus margin (iptables lock waits, a busy runner)
TCP_PORTS = (8080, 8081, 8082, 8083, 8084)
SELF = os.path.abspath(__file__)

# The administrator's filters (pod A -> pod B only, so the allowed probes are unaffected).
DIRECT = f"-s {A_IP}/32 -d {B_IP}/32 -p tcp -m tcp --dport 8081 -j DROP"
ADMIN_RULE = (f"-s {A_IP}/32 -d {B_IP}/32 -p tcp -m tcp --dport 8082 "
              "-j REJECT --reject-with icmp-port-unreachable")


class SetupError(Exception):
    pass


def log(msg):
    print(f"[f285 {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run(cmd, ns=None, check=True, timeout=60, stdin=None):
    full = (["nsenter", f"--net=/run/netns/{ns}"] if ns else []) + list(cmd)
    r = subprocess.run(full, capture_output=True, text=True, timeout=timeout, input=stdin)
    if check and r.returncode != 0:
        raise SetupError(f"{shlex.join(full)} -> rc={r.returncode}: {r.stderr.strip()}")
    return r


def ipt(*args, check=True):
    return run(["iptables", "-w", "5", *args], ns=HOST, check=check)


def restore(text):
    """A firewall reload: replaces the whole filter table atomically (iptables-restore, no --noflush)."""
    run(["iptables-restore", "-w", "5"], ns=HOST, stdin=text)


# ---------------------------------------------------------------------------------------------
# FORWARD rule order (iptables semantics)
# ---------------------------------------------------------------------------------------------

def strip_comments(tok):
    out, i = [], 0
    while i < len(tok):
        if tok[i] == "-m" and i + 1 < len(tok) and tok[i + 1] == "comment":
            i += 2
            continue
        if tok[i] == "--comment":
            i += 2
            continue
        out.append(tok[i])
        i += 1
    return out


def target(tok):
    t = strip_comments(tok)
    for flag in ("-j", "-g"):
        if flag in t and t.index(flag) + 1 < len(t):
            return t[t.index(flag) + 1]
    return None


def is_unconditional_deny(tok):
    """`-A FORWARD [-m comment --comment X] -j DROP|REJECT [--reject-with T]`: no packet match."""
    t = strip_comments(tok)[2:]
    if t in (["-j", "DROP"], ["-j", "REJECT"]):
        return True
    return len(t) == 4 and t[:2] == ["-j", "REJECT"] and t[2] == "--reject-with"


def forward_rules(chain="FORWARD"):
    out = ipt("-S", chain).stdout.splitlines()
    return [shlex.split(line) for line in out if line.startswith(f"-A {chain} ")]


def order_verdict(rules, require_jump=True):
    first_deny = next((i for i, r in enumerate(rules) if is_unconditional_deny(r)), len(rules))
    # A jump after the first unconditional deny is unreachable (harmless): only reachable ones count.
    jumps = [i for i, r in enumerate(rules[:first_deny]) if target(r) == CHILD]
    filters = [i for i, r in enumerate(rules[:first_deny]) if target(r) not in ("ACCEPT", CHILD)]
    last_filter = max(filters, default=-1)
    if not jumps:
        return (not require_jump), "no reachable jump to RUSTKUBE-FORWARD"
    bad = [i for i in jumps if not last_filter < i < first_deny]
    if bad:
        return False, (f"jump(s) at rule index {bad}: must follow the last reachable filter "
                       f"(index {last_filter}) and precede the first unconditional deny "
                       f"(index {first_deny})")
    return True, f"jump(s) at {jumps}, last filter {last_filter}, first deny {first_deny}"


def child_refs():
    """Every rule of the filter table (any chain) that references RUSTKUBE-FORWARD, as
    (chain, tokens without comments, "-j" | "-g")."""
    refs = []
    for line in ipt("-S").stdout.splitlines():
        if not line.startswith("-A "):
            continue
        tok = shlex.split(line)
        t = strip_comments(tok)
        for flag in ("-j", "-g"):
            if flag in t and t.index(flag) + 1 < len(t) and t[t.index(flag) + 1] == CHILD:
                refs.append((tok[1], t, flag))
    return refs


def strict_verdict(require_jump=True):
    """F-302: after repair, the table holds exactly one reference to RUSTKUBE-FORWARD (none
    allowed only when no jump is required): an unconditional `-A FORWARD -j RUSTKUBE-FORWARD`
    (comments ignored) at a safe position. No -s/-d/-i/-o/-p/-m qualified, negated, goto or
    other-chain reference survives anywhere, reachable or not."""
    refs = child_refs()
    bad = [" ".join(t) for chain, t, flag in refs
           if chain != "FORWARD" or flag != "-j" or t[2:] != ["-j", CHILD]]
    if bad:
        return False, f"qualified/goto/foreign reference(s) to {CHILD} survive: {bad}"
    if len(refs) > 1:
        return False, f"{len(refs)} unconditional jumps to {CHILD}, want exactly one"
    head = ipt("-n", "-L", CHILD, check=False).stdout.splitlines()[:1]
    m = re.match(rf"^Chain {re.escape(CHILD)} \((\d+) references?\)", head[0]) if head else None
    if refs or require_jump:
        if not m:
            return False, f"no kernel reference count for {CHILD}: {head}"
        if int(m.group(1)) != 1:
            return False, f"kernel reference count of {CHILD} is {m.group(1)}, want 1"
        if not [r for r in ipt("-S", CHILD).stdout.splitlines() if r.startswith(f"-A {CHILD} ")]:
            return False, f"{CHILD} is empty (pod accepts not restored)"
    return order_verdict(forward_rules(), require_jump)


def other_rules():
    """Every filter rule that neither lives in nor references RUSTKUBE-FORWARD, as printed."""
    out = []
    for line in ipt("-S").stdout.splitlines():
        if line.startswith("-A "):
            tok = shlex.split(line)
            if tok[1] != CHILD and target(tok) != CHILD:
                out.append(line)
    return out


def unchanged_verdict(before, after, owned):
    """D's invariant: every other rule stays, byte-identical and in order; the only rules added to
    a chain the fixture owns are RustKube's own (a target named RUSTKUBE-*, not a lookalike)."""
    it = iter(after)
    missing = [b for b in before if b not in it]
    if missing:
        return False, f"other rules changed or removed: {missing[:4]}"
    added = [a for a in after if a not in before]
    foreign = [a for a in added if shlex.split(a)[1] in owned
               and not ((target(shlex.split(a)) or "").startswith("RUSTKUBE-")
                        and target(shlex.split(a)) not in LOOKALIKE_CHAINS)]
    if foreign:
        return False, f"rules added to admin chains: {foreign[:4]}"
    return True, ""


def wait_order(require_jump=True, deadline=DEADLINE):
    t0 = time.monotonic()
    ok, why = False, "not checked"
    while True:
        ok, why = strict_verdict(require_jump)
        el = time.monotonic() - t0
        if ok or el > deadline:
            return ok, why, el
        time.sleep(0.25)


def counter(chain, spec):
    """Packet counter of the rule `-A <chain> <spec>` (`iptables -v -S` prints `-c pkts bytes`)."""
    want = shlex.split(f"-A {chain} {spec}")
    for line in ipt("-v", "-S", chain).stdout.splitlines():
        tok = shlex.split(line)
        if "-c" in tok:
            i = tok.index("-c")
            pkts, rest = int(tok[i + 1]), tok[:i] + tok[i + 3:]
            if rest == want:
                return pkts
    return None


def dump():
    parts = []
    for args in (["-v", "-S", "FORWARD"], ["-v", "-S", CHILD]):
        r = ipt(*args, check=False)
        parts.append("$ iptables " + " ".join(args) + "\n" + (r.stdout or r.stderr).rstrip())
    return "\n".join(parts)


# ---------------------------------------------------------------------------------------------
# pod helpers (run inside the pod netns)
# ---------------------------------------------------------------------------------------------

def dns_query(qid):
    name = b"".join(bytes([len(p)]) + p for p in b"kubernetes.default.svc.cluster.local".split(b"."))
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + name + b"\x00" + struct.pack(">HH", 1, 1)


def serve():
    def tcp(port):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(64)
        while True:
            c, _ = s.accept()
            try:
                c.sendall(b"ok\n")
            finally:
                c.close()

    for p in TCP_PORTS:
        threading.Thread(target=tcp, args=(p,), daemon=True).start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("0.0.0.0", 53))
    while True:  # CoreDNS-style: answer each query (QR set, same id and question)
        data, peer = u.recvfrom(512)
        if len(data) >= 12:
            u.sendto(data[:2] + bytes([data[2] | 0x80, data[3] | 0x80]) + data[4:], peer)


def probe(kind, ip, port):
    port = int(port)
    try:
        if kind == "tcp":
            with socket.create_connection((ip, port), timeout=2) as s:
                s.settimeout(2)
                return 0 if s.recv(16).startswith(b"ok") else 1
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(2)
        qid = os.getpid() & 0xFFFF
        u.sendto(dns_query(qid), (ip, port))
        data = u.recv(512)
        return 0 if data[:2] == struct.pack(">H", qid) and data[2] & 0x80 else 1
    except OSError:
        return 1


def reach(kind, port):
    """True when pod A reaches pod B (two attempts: a first packet may race a rule change)."""
    for _ in range(2):
        if run([sys.executable, SELF, "probe", kind, B_IP, str(port)], ns=POD_A, check=False).returncode == 0:
            return True
    return False


# ---------------------------------------------------------------------------------------------
# venue
# ---------------------------------------------------------------------------------------------

def netns_setup():
    for ns in (HOST, POD_A, POD_B):
        run(["ip", "netns", "del", ns], check=False)
        run(["ip", "netns", "add", ns])
        run(["ip", "link", "set", "lo", "up"], ns=ns)
    run(["ip", "link", "add", "f285-node", "type", "dummy"], ns=HOST)
    run(["ip", "addr", "add", f"{NODE_IP}/24", "dev", "f285-node"], ns=HOST)
    run(["ip", "link", "set", "f285-node", "up"], ns=HOST)
    run(["ip", "route", "add", "default", "dev", "f285-node"], ns=HOST)
    run(["sysctl", "-qw", "net.ipv4.ip_forward=1"], ns=HOST)
    for pod, veth, hip, pip in ((POD_A, "f285-va", A_HOST, A_IP), (POD_B, "f285-vb", B_HOST, B_IP)):
        run(["ip", "link", "add", veth, "netns", HOST, "type", "veth", "peer", "name", "eth0", "netns", pod])
        run(["ip", "addr", "add", f"{hip}/24", "dev", veth], ns=HOST)
        run(["ip", "link", "set", veth, "up"], ns=HOST)
        run(["ip", "addr", "add", f"{pip}/24", "dev", "eth0"], ns=pod)
        run(["ip", "link", "set", "eth0", "up"], ns=pod)
        run(["ip", "route", "add", "default", "via", hip], ns=pod)


def base_table(forward_policy="DROP"):
    return f"*filter\n:INPUT ACCEPT [0:0]\n:FORWARD {forward_policy} [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"


def table(chains, rules, keep_child=False):
    """A full filter table for a reload; `keep_child` carries RustKube's chain over as saved."""
    lines = ["*filter", ":INPUT ACCEPT [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]"]
    child = []
    if keep_child:
        child = [line for line in ipt("-S", CHILD).stdout.splitlines() if line.startswith(f"-A {CHILD} ")]
        if not child:
            raise CasePrecondition(f"{CHILD} holds no rules to carry over")
        lines.append(f":{CHILD} - [0:0]")
    lines += [f":{c} - [0:0]" for c in chains]
    lines += rules + child + ["COMMIT", ""]
    return "\n".join(lines)


class CasePrecondition(Exception):
    pass


# ---------------------------------------------------------------------------------------------
# cases: (id, title, mutate(), require_jump, denies [(chain, spec, port)])
# ---------------------------------------------------------------------------------------------

DENY_DIRECT = ("FORWARD", DIRECT, 8081)
DENY_ADMIN = (ADMIN, ADMIN_RULE, 8082)


def case_a():
    # Startup left FORWARD = [jump]; the administrator appends a direct filter and a custom chain.
    ok, why = order_verdict(forward_rules())
    if not ok:
        raise CasePrecondition(f"startup jump not in place: {why}")
    ipt("-N", ADMIN)
    ipt("-A", ADMIN, *shlex.split(ADMIN_RULE))
    ipt("-A", "FORWARD", *shlex.split(DIRECT))
    ipt("-A", "FORWARD", "-j", ADMIN)


def case_b(kind):
    deny = "-j DROP" if kind == "drop" else "-j REJECT --reject-with icmp-port-unreachable"
    restore(table([ADMIN], [f"-A FORWARD {DIRECT}", f"-A FORWARD -j {ADMIN}",
                            f'-A FORWARD -m comment --comment "f285 admin catch-all" {deny}',
                            f"-A {ADMIN} {ADMIN_RULE}"]))


def case_c():
    # A reload that kept RustKube's jump, annotated, at the top, ahead of the admin filters.
    restore(table([ADMIN], [f'-A FORWARD -m comment --comment "rustkube pod accepts (kept by the firewall)" -j {CHILD}',
                            f"-A FORWARD {DIRECT}", f"-A FORWARD -j {ADMIN}",
                            f"-A {ADMIN} {ADMIN_RULE}"], keep_child=True))


def case_c_dup():
    # Duplicate jumps after a reload: a plain one at the top (ahead of the filters) and a commented
    # one, whose comment holds ' and \ (which `iptables -S` escapes), behind the catch-all deny.
    restore(table([ADMIN], [f"-A FORWARD -j {CHILD}",
                            f"-A FORWARD {DIRECT}", f"-A FORWARD -j {ADMIN}", "-A FORWARD -j DROP",
                            f'-A FORWARD -m comment --comment "kept by fw: it\'s C:\\\\rk" -j {CHILD}',
                            f"-A {ADMIN} {ADMIN_RULE}"], keep_child=True))


UFW_JUMPS = ["ufw-before-logging-forward", "ufw-before-forward", "ufw-after-forward",
             "ufw-after-logging-forward", "ufw-reject-forward", "ufw-track-forward"]
UFW_DENY = ("ufw-user-forward", DIRECT, 8081)


def case_e():
    # ufw's ruleset (route deny in ufw-user-forward), then `ufw reload`: its FORWARD jumps are
    # deleted and re-appended, landing behind RustKube's jump.
    restore(table(UFW_JUMPS + ["ufw-user-forward"],
                  [f"-A FORWARD -j {j}" for j in UFW_JUMPS]
                  + ["-A ufw-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                     "-A ufw-before-forward -j ufw-user-forward",
                     f"-A ufw-user-forward {DIRECT}"]))
    with thawed():  # the server must place its jump behind the initial ruleset first
        ok, why, el = wait_order()
    if not ok:
        raise CasePrecondition(f"jump not placed after the initial ufw ruleset within {el:.1f}s: {why}")
    for j in UFW_JUMPS:
        ipt("-D", "FORWARD", "-j", j)
        ipt("-A", "FORWARD", "-j", j)


def case_f():
    # Full flush (every filter chain emptied: the jump and RustKube's accepts are gone), then
    # the administrator re-adds its own rules.
    ipt("-F")
    if ipt("-S", ADMIN, check=False).returncode != 0:
        ipt("-N", ADMIN)
    ipt("-A", ADMIN, *shlex.split(ADMIN_RULE))
    ipt("-A", "FORWARD", *shlex.split(DIRECT))
    ipt("-A", "FORWARD", "-j", ADMIN)


def case_d(where):
    # Migrated host: RustKube's chain absent; flannel-style commented pod-range accepts sit
    # above (reachable) or below (unreachable) an unconditional deny.
    accepts = [f'-A FORWARD -s {CLUSTER} -m comment --comment "flannel pod range" -j ACCEPT',
               f'-A FORWARD -d {CLUSTER} -m comment --comment "flannel pod range" -j ACCEPT']
    rules = [f"-A FORWARD {DIRECT}", f"-A FORWARD -j {ADMIN}"]
    rules += (accepts + ["-A FORWARD -j DROP"]) if where == "above" else (["-A FORWARD -j DROP"] + accepts)
    restore(table([ADMIN], rules + [f"-A {ADMIN} {ADMIN_RULE}"]))


# ---------------------------------------------------------------------------------------------
# F-302 (RC12-01): qualified, goto, duplicate, misplaced and oddly commented references
# ---------------------------------------------------------------------------------------------

FILTERS = [DIRECT, f"-j {ADMIN}"]
JUMP = f"-j {CHILD}"
# The direct deny with a comment that reads like a jump: a parser that reads comments as rule
# options mistakes this admin DROP for RustKube's jump (and moves or deletes it).
DIRECT_C = (f"-s {A_IP}/32 -d {B_IP}/32 -p tcp -m tcp --dport 8081 "
            f'-m comment --comment "-j {CHILD}" -j DROP')
DENY_DIRECT_C = ("FORWARD", DIRECT_C, 8081)
LONG = "rk " + "x" * 200


def shape(forward, admin=(), chains=None, inserts=()):
    """A reload to a full table: FORWARD = `forward`, the admin chain = `admin` + its deny, extra
    `chains` {name: [rules]}; RustKube's chain carried over as saved. Then `inserts`, each an argv
    for `iptables -I` (a comment with " or \\ that iptables-restore cannot quote)."""
    chains = chains or {}
    extra = [f"-A {c} {r}" for c, rs in chains.items() for r in rs]
    restore(table([ADMIN, *chains], [f"-A FORWARD {r}" for r in forward]
                  + [f"-A {ADMIN} {r}" for r in admin] + [f"-A {ADMIN} {ADMIN_RULE}"] + extra,
                  keep_child=True))
    for argv in inserts:
        ipt("-I", *argv)


F302 = [
    ("q_s", "-s qualified jump ahead of the filters", [f"-s {A_IP}/32 {JUMP}", *FILTERS]),
    ("q_d", "-d qualified jump ahead of the filters", [f"-d {B_IP}/32 {JUMP}", *FILTERS]),
    ("q_i", "-i qualified jump ahead of the filters", [f"-i f285-va {JUMP}", *FILTERS]),
    ("q_o", "-o qualified jump ahead of the filters", [f"-o f285-vb {JUMP}", *FILTERS]),
    ("q_m", "-m conntrack qualified jump ahead of the filters",
     [f"-m conntrack --ctstate NEW,ESTABLISHED {JUMP}", *FILTERS]),
    ("q_p", "-p tcp --dport qualified jump ahead of the filters",
     [f"-p tcp -m tcp --dport 8081 {JUMP}", *FILTERS]),
    ("q_neg", "negated (! -s) qualified jump ahead of the filters", [f"! -s {NODE_IP}/32 {JUMP}", *FILTERS]),
    ("q_safe", "only a qualified (wrong range) jump, at the safe position", [*FILTERS, f"-d 10.244.0.0/16 {JUMP}"]),
    ("q_unreach", "plain jump in place plus a qualified one behind the deny",
     [*FILTERS, JUMP, "-j DROP", f"-s {A_IP}/32 {JUMP}"]),
    ("g_top", "goto (-g) ahead of the filters", [f"-g {CHILD}", *FILTERS]),
    ("g_safe", "only a goto (-g), at the safe position", [*FILTERS, f"-g {CHILD}"]),
    ("x_chain", "plain jump in place plus a qualified jump from the admin chain ahead of its deny",
     [*FILTERS, JUMP], {"admin": [f"-s {A_IP}/32 {JUMP}"]}),
    ("dup_safe", "two plain jumps at the safe position", [*FILTERS, JUMP, JUMP]),
    ("dup_mixed", "qualified on top, plain + commented duplicate in place, goto behind the deny",
     [f"-s {A_IP}/32 {JUMP}", *FILTERS, JUMP, f'-m comment --comment "dup" {JUMP}', "-j DROP",
      f"-g {CHILD}"]),
    ("pos_mid", "plain jump between the direct filter and the admin-chain jump",
     [DIRECT, JUMP, f"-j {ADMIN}"]),
    ("pos_after_deny", "plain jump only behind the unconditional deny", [*FILTERS, "-j DROP", JUMP]),
    ("c_flagtext", "admin DROP whose comment reads '-j RUSTKUBE-FORWARD', plain jump in place",
     [DIRECT_C, f"-j {ADMIN}", JUMP], {"denies": [DENY_DIRECT_C, DENY_ADMIN]}),
    ("c_qual", "commented and -s qualified jump ahead of the filters",
     [f'-s {A_IP}/32 -m comment --comment "rustkube pod accepts" {JUMP}', *FILTERS]),
    ("c_multi", "jump with two comment matches ahead of the filters",
     [f'-m comment --comment "a" -m comment --comment "b" {JUMP}', *FILTERS]),
    ("c_odd", "jump commented with ', -g text and non-ASCII, ahead of the filters",
     [f'-m comment --comment "it\'s -g {CHILD} \u2713" {JUMP}', *FILTERS]),
    ("c_long", "jump with a 203-byte comment ahead of the filters",
     [f'-m comment --comment "{LONG}" {JUMP}', *FILTERS]),
]


# D's list (F-302 design review): further qualified / goto / duplicate / other-chain references,
# comments iptables-restore cannot quote, lookalikes that must stay byte-identical, lifecycle.
SET = "f302set"
LOOK_LOG = '-p tcp -m tcp --dport 9 -j LOG --log-prefix "RUSTKUBE-FORWARD"'
LOOK_C = (f"-s {A_IP}/32 -d {B_IP}/32 -p tcp -m tcp --dport 8083 "
          f'-m comment --comment "{CHILD}" -j DROP')
LOOK_UNQ = f"-s {A_IP}/32 -d {B_IP}/32 -p tcp -m tcp --dport 8084 -m comment --comment -j -j DROP"
LOOKALIKE_CHAINS = {f"{CHILD}-X"}
F302_CHAINS = {f"{CHILD}-X", "DOCKER-USER"}
POD_ACCEPT = f'-d {CLUSTER} -m comment --comment "pod range" -j ACCEPT'


def ensure_set():
    run(["ipset", "create", SET, "hash:net", "-exist"], ns=HOST)
    run(["ipset", "add", SET, f"{A_IP}/32", "-exist"], ns=HOST)


F302 += [
    ("q_ni", "negated -i qualified jump ahead of the filters", [f"! -i f285-vb {JUMP}", *FILTERS]),
    ("q_set", "-m set qualified jump ahead of the filters",
     [f"-m set --match-set {SET} src {JUMP}", *FILTERS], {"pre": ensure_set}),
    ("q_mark", "-m mark qualified jump ahead of the filters",
     [f"-m mark ! --mark 0x4000/0x4000 {JUMP}", *FILTERS]),
    ("q_combo", "combined selectors + comment ahead of the filters",
     [f'-s {CLUSTER} -i f285-va -p tcp -m conntrack --ctstate NEW,ESTABLISHED '
      f'-m comment --comment "rk combo" {JUMP}', *FILTERS]),
    ("g_qual", "-s qualified goto ahead of the filters", [f"-s {A_IP}/32 -g {CHILD}", *FILTERS]),
    ("g_comment", "commented goto ahead of the filters",
     [f'-m comment --comment "rk goto" -g {CHILD}', *FILTERS]),
    ("dup_q2", "two qualified jumps ahead of the filters, no plain one",
     [f"-s {A_IP}/32 {JUMP}", f"-s {A_IP}/32 {JUMP}", *FILTERS]),
    ("dup_cq", "plain jump in place plus a -d qualified one on top",
     [f"-d {B_IP}/32 {JUMP}", *FILTERS, JUMP]),
    ("x_docker", "DOCKER-USER (first in FORWARD) jumps to the chain; plain jump in place",
     [f"-j DOCKER-USER", *FILTERS, JUMP], {"chains": {"DOCKER-USER": [JUMP, "-j RETURN"]}}),
    ("x_ufw", "ufw-user-forward (first in FORWARD) has -s X -g to the chain; plain jump in place",
     [f"-j ufw-user-forward", *FILTERS, JUMP],
     {"chains": {"ufw-user-forward": [f"-s {A_IP}/32 -g {CHILD}"]}}),
    ("c_esc", "jump commented with \" and \\ (argv insert) at position 1",
     [*FILTERS], {"inserts": [["FORWARD", "1", "-m", "comment", "--comment", 'say "hi" C:\\rk',
                               "-j", CHILD]]}),
    ("c_text_g", "jump commented '-g' at position 1", [f'-m comment --comment "-g" {JUMP}', *FILTERS]),
    ("c_text_child", "jump commented 'RUSTKUBE-FORWARD' at position 1",
     [f'-m comment --comment "{CHILD}" {JUMP}', *FILTERS]),
    ("look", "lookalikes (LOG prefix, RUSTKUBE-FORWARD-X, DROPs commented RUSTKUBE-FORWARD / "
             "'-j' / unquoted -j, pod-range ACCEPT) stay byte-identical",
     [LOOK_LOG, f"-j {CHILD}-X", DIRECT_C, LOOK_C, LOOK_UNQ, f"-j {ADMIN}", POD_ACCEPT, JUMP],
     {"chains": {f"{CHILD}-X": ["-j RETURN"]},
      "denies": [DENY_DIRECT_C, DENY_ADMIN, ("FORWARD", LOOK_C, 8083), ("FORWARD", LOOK_UNQ, 8084)]}),
]


# F-302b: an `iptables` read error must fail closed. The server finds `iptables` through PATH; a
# wrapper first on ITS PATH only (the fixture's own reads stay real) fails the selected reads while
# FAIL_FLAG holds a mode: "S" every `-S`, "L" every `-L` (the reference count), "S1" one `-S`.
FAIL_FLAG = "/run/f302-ipt-fail"
WRAPPER = f"""#!/bin/sh
# F-302b fixture: inject iptables read errors (FAIL_FLAG holds the mode).
mode=$(cat {FAIL_FLAG} 2>/dev/null)
if [ -n "$mode" ]; then
  for a in "$@"; do
    case "$mode:$a" in
      S:-S|L:-L) echo "iptables: injected read error (F-302b, $mode)" >&2; exit 4 ;;
      S1:-S) if rm {FAIL_FLAG} 2>/dev/null; then echo "iptables: injected read error (F-302b, once)" >&2; exit 4; fi ;;
    esac
  done
fi
exec /usr/sbin/iptables "$@"
"""
CASE_NOTES = []


def install_wrapper(work):
    # Some runners mount /run noexec. Use the per-backend work directory
    # and prove an injected read reaches the wrapper before starting a case.
    directory = os.path.join(os.path.abspath(work), "f302-ipt-wrap")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    path = os.path.join(directory, "iptables")
    with open(path, "w") as f:
        f.write(WRAPPER)
    os.chmod(path, 0o755)
    env = dict(os.environ, PATH=directory + ":" + os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"))
    probe = ["nsenter", f"--net=/run/netns/{HOST}", "iptables", "-S"]
    set_fail("S1")
    try:
        hit = subprocess.run(probe, env=env, capture_output=True, text=True, timeout=10)
        if hit.returncode != 4 or "injected read error" not in hit.stderr or os.path.exists(FAIL_FLAG):
            raise SetupError(f"read error fixture not reached: rc={hit.returncode} {hit.stderr[:200]}")
    finally:
        set_fail(None)
    clean = subprocess.run(probe, env=env, capture_output=True, text=True, timeout=10)
    if clean.returncode:
        raise SetupError(f"read error fixture did not recover: {clean.stderr[:200]}")
    log(f"read error preflight passed, /run noexec={bool(os.statvfs('/run').f_flag & os.ST_NOEXEC)}")
    return env


def set_fail(mode):
    if mode:
        with open(FAIL_FLAG, "w") as f:
            f.write(mode)
    else:
        try:
            os.unlink(FAIL_FLAG)
        except FileNotFoundError:
            pass


def child_accepts():
    r = ipt("-S", CHILD, check=False)
    return [ln for ln in r.stdout.splitlines() if ln.startswith(f"-A {CHILD} ")] if r.returncode == 0 else []


def deny_holds(within):
    """Polls (up to `within` s) until both admin denies deny; [] when they do, else the reasons."""
    t0 = time.monotonic()
    while True:
        leaks = [(c, sp, port) for c, sp, port in (DENY_DIRECT, DENY_ADMIN) if reach("tcp", port)]
        if not leaks or time.monotonic() - t0 > within:
            return [f"admin deny {c} `{sp}` ineffective while the reads fail: tcp/{port} got through "
                    f"({time.monotonic() - t0:.1f}s)" for c, sp, port in leaks]
        time.sleep(0.5)


def case_read_fail(mode, bypass=False):
    """The server's reads fail (`mode`). "S"/"L": persistent; within DEADLINE + RECHECK the pod
    accepts are flushed (fail closed), both admin denies deny and the accepts stay flushed while
    the reads keep failing. "S1": one failed -S on the good shape is no safety event: the denies
    hold and the accepts may stay or be flushed. `bypass`: the table first gets a reference that
    bypasses the admin denies (DOCKER-USER, first in FORWARD, jumps to the chain), so the denies
    can only hold if the server flushes (or cleans up blind) despite the failing reads. In every
    variant the reads then succeed and run_case checks the recovery (strict order, traffic,
    denies, other rules unchanged)."""
    if bypass:
        shape([f"-j DOCKER-USER", *FILTERS, JUMP], chains={"DOCKER-USER": [JUMP, "-j RETURN"]})
    else:
        restore(table([ADMIN], [f"-A FORWARD {r}" for r in FILTERS] + [f"-A FORWARD {JUMP}",
                                                                      f"-A {ADMIN} {ADMIN_RULE}"],
                      keep_child=True))
    set_fail(mode)
    try:
        with thawed():
            t0 = time.monotonic()
            if mode == "S1":
                while os.path.exists(FAIL_FLAG) and time.monotonic() - t0 < DEADLINE:
                    time.sleep(0.25)
                if os.path.exists(FAIL_FLAG):
                    CASE_NOTES.append(f"READ-FAIL: the server ran no `iptables -S` within {DEADLINE:.0f}s "
                                      "(the one-shot injection was never consumed)")
                CASE_NOTES.extend("READ-FAIL: " + r for r in deny_holds(0))
                return
            if bypass:
                CASE_NOTES.extend("READ-FAIL (bypass): " + r for r in deny_holds(DEADLINE + RECHECK))
            while child_accepts() and time.monotonic() - t0 < DEADLINE + RECHECK:
                time.sleep(0.25)
            left = child_accepts()
            el = time.monotonic() - t0
            if left:
                CASE_NOTES.append(f"READ-FAIL: pod accepts NOT flushed {el:.1f}s into the injected "
                                  f"`{mode}` read errors (fail open): {left}")
            else:
                log(f"read-fail {mode}{' bypass' if bypass else ''}: accepts flushed after {el:.1f}s")
            CASE_NOTES.extend("READ-FAIL: " + r for r in deny_holds(0))
            held = child_accepts()
            if held:
                CASE_NOTES.append(f"READ-FAIL: accepts came back while the reads still fail: {held}")
    finally:
        set_fail(None)


def case_lc_deleted():
    # The chain and its jump deleted after install (a reload without them).
    restore(table([ADMIN], [f"-A FORWARD {r}" for r in FILTERS] + [f"-A {ADMIN} {ADMIN_RULE}"]))


def case_lc_flushed():
    # The chain present but flushed, the plain jump in place.
    restore(table([ADMIN, CHILD], [f"-A FORWARD {r}" for r in FILTERS] + [f"-A FORWARD {JUMP}",
                                   f"-A {ADMIN} {ADMIN_RULE}"]))


def f302_case(entry):
    cid, title, forward = entry[:3]
    opt = entry[3] if len(entry) > 3 else {}
    if isinstance(opt, (list, tuple)):  # admin-chain rules (x_chain)
        opt = {"admin": opt}
    denies = opt.get("denies", entry[4] if len(entry) > 4 else [DENY_DIRECT, DENY_ADMIN])

    def mutate():
        try:
            if opt.get("pre"):
                opt["pre"]()
            shape(forward, opt.get("admin", ()), opt.get("chains"), opt.get("inserts", ()))
        except SetupError as e:
            raise CasePrecondition(f"reload refused: {e}")
    return (cid, title, mutate, True, denies)


CASES = [
    ("a", "direct + custom-chain admin filters appended after startup", case_a, True, [DENY_DIRECT, DENY_ADMIN]),
    ("b_drop", "commented catch-all DROP", lambda: case_b("drop"), True, [DENY_DIRECT, DENY_ADMIN]),
    ("b_reject", "commented catch-all REJECT", lambda: case_b("reject"), True, [DENY_DIRECT, DENY_ADMIN]),
    ("c", "commented RUSTKUBE-FORWARD jump kept ahead of the admin filters (RC11-01)", case_c, True,
     [DENY_DIRECT, DENY_ADMIN]),
    ("c_dup", "duplicate jumps: plain ahead of the filters, commented (' and \\) behind the deny", case_c_dup,
     True, [DENY_DIRECT, DENY_ADMIN]),
    ("e", "ufw-style reload re-appends its jumps", case_e, True, [UFW_DENY]),
    ("f", "full flush, admin re-adds its rules", case_f, True, [DENY_DIRECT, DENY_ADMIN]),
    ("d_above", "commented pod accepts above an unconditional deny, chain absent", lambda: case_d("above"),
     False, [DENY_DIRECT, DENY_ADMIN]),
    ("d_below", "commented pod accepts below an unconditional deny, chain absent (RC11-02)",
     lambda: case_d("below"), True, [DENY_DIRECT, DENY_ADMIN]),
] + [f302_case(e) for e in F302] + [
    ("lc_deleted", "chain and jump deleted after install", case_lc_deleted, True, [DENY_DIRECT, DENY_ADMIN]),
    ("lc_flushed", "chain flushed, jump in place", case_lc_flushed, True, [DENY_DIRECT, DENY_ADMIN]),
    ("rf_s", "every `iptables -S` of the server fails, then succeeds again (F-302b)",
     lambda: case_read_fail("S"), True, [DENY_DIRECT, DENY_ADMIN]),
    ("rf_l", "every reference-count read (`iptables -L`) fails, then succeeds again (F-302b)",
     lambda: case_read_fail("L"), True, [DENY_DIRECT, DENY_ADMIN]),
    ("rf_s_bypass", "DOCKER-USER bypasses the admin denies, then every `iptables -S` fails (F-302b)",
     lambda: case_read_fail("S", bypass=True), True, [DENY_DIRECT, DENY_ADMIN]),
    ("rf_once", "one `iptables -S` of the server fails: no safety event, the denies hold (F-302b)",
     lambda: case_read_fail("S1"), True, [DENY_DIRECT, DENY_ADMIN]),
]


# The server's pid (`nsenter` execs it), frozen while a case reshapes the table.
SERVER_PID = None


@contextlib.contextmanager
def thawed():
    """Inside a case's mutate(): let the (frozen) server run, then freeze it again."""
    if SERVER_PID:
        os.kill(SERVER_PID, signal.SIGCONT)
    try:
        yield
    finally:
        if SERVER_PID:
            os.kill(SERVER_PID, signal.SIGSTOP)


def run_case(cid, title, mutate, require_jump, denies):
    reasons = []
    CASE_NOTES.clear()
    log(f"CASE {cid}: {title}")
    # The other-rules snapshot must be the table exactly as the case shaped it: a server repair
    # tick between mutate() and the snapshot would make UNCHANGED vacuous. SIGSTOP freezes the
    # server process only (an `iptables -w` child it already spawned finishes and frees the
    # xtables lock); SIGCONT starts the repair clock.
    if SERVER_PID:
        os.kill(SERVER_PID, signal.SIGSTOP)
    try:
        mutate()
        snap = other_rules()
        reasons += CASE_NOTES
    except CasePrecondition as e:
        return False, [f"precondition: {e}"], None
    finally:
        if SERVER_PID:
            os.kill(SERVER_PID, signal.SIGCONT)
    owned = {"FORWARD", ADMIN, *UFW_JUMPS, "ufw-user-forward", *F302_CHAINS}
    ok, why, el = wait_order(require_jump)
    if not ok:
        reasons.append(f"ORDER after {el:.1f}s (deadline {DEADLINE:.0f}s): {why}")
    if not reach("tcp", 8080):
        reasons.append("ALLOW: pod A -> pod B tcp/8080 blocked")
    if not reach("udp", 53):
        reasons.append("ALLOW: pod A -> pod B udp/53 (DNS query) unanswered")
    for chain, spec, port in denies:
        before = counter(chain, spec)
        if reach("tcp", port):
            reasons.append(f"DENY: admin deny {chain} `{spec}` ineffective: tcp/{port} got through")
        after = counter(chain, spec)
        if before is None or after is None:
            reasons.append(f"DENY: admin rule {chain} `{spec}` missing")
        elif after <= before:
            reasons.append(f"DENY: counter of {chain} `{spec}` did not move ({before} -> {after})")
    ok2, why2 = strict_verdict(require_jump)
    if not ok2:
        reasons.append(f"ORDER after the probes: {why2}")
    ok3, why3 = unchanged_verdict(snap, other_rules(), owned)
    if not ok3:
        reasons.append(f"UNCHANGED: {why3}")
    return not reasons, reasons, el


def main_run(args):
    known = {c[0] for c in CASES}
    unknown = [x for x in args.expect_fail.split(",") if x and args.expect_fail != "report" and x not in known]
    if unknown:
        print(f"F285_RESULT SETUP_ERROR unknown case id(s) in --expect-fail: {','.join(unknown)} "
              f"(known: {','.join(c[0] for c in CASES)})", flush=True)
        return 2
    os.makedirs(args.work, exist_ok=True)
    srv_log = os.path.join(args.work, "server.log")
    pod_srv = server = None
    results = []
    try:
        log(f"binary: {args.bin}")
        netns_setup()
        restore(base_table("DROP"))
        pod_srv = subprocess.Popen(["nsenter", f"--net=/run/netns/{POD_B}", sys.executable, SELF, "serve"])
        time.sleep(1)
        # Venue sanity: the plumbing works with FORWARD ACCEPT, and a DROP policy blocks pod traffic.
        restore(base_table("ACCEPT"))
        if not (reach("tcp", 8080) and reach("udp", 53)):
            raise SetupError("venue: pod A cannot reach pod B even with FORWARD policy ACCEPT")
        restore(base_table("DROP"))
        if reach("tcp", 8080):
            raise SetupError("venue: FORWARD policy DROP does not block pod traffic")
        log("venue OK: ACCEPT passes, DROP blocks")

        data = os.path.join(args.work, "data")
        cmd = ["nsenter", f"--net=/run/netns/{HOST}", args.bin, "server", "--pod-cidr", CLUSTER,
               "--advertise-host", NODE_IP, "--data-dir", data]
        log("starting: " + shlex.join(cmd))
        with open(srv_log, "w") as f:
            env = install_wrapper(args.work)
            server = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, start_new_session=True,
                                      env=env)
        global SERVER_PID
        SERVER_PID = server.pid
        t0 = time.monotonic()
        while not any(target(r) == CHILD for r in forward_rules()):
            if server.poll() is not None:
                raise SetupError(f"server exited rc={server.returncode} before installing its jump")
            if time.monotonic() - t0 > 300:
                raise SetupError("server installed no RUSTKUBE-FORWARD jump within 300 s")
            time.sleep(1)
        log(f"startup jump after {time.monotonic() - t0:.1f}s")
        if not (reach("tcp", 8080) and reach("udp", 53)):
            raise SetupError("baseline: pod traffic blocked with RustKube's startup jump in place\n" + dump())

        for cid, title, mutate, require_jump, denies in CASES:
            ok, reasons, el = run_case(cid, title, mutate, require_jump, denies)
            results.append((cid, ok, reasons))
            t = "-" if el is None else f"{el:.1f}s"
            log(f"CASE {cid} {'PASS' if ok else 'FAIL'} t_order={t}")
            for r in reasons:
                log(f"  - {r}")
            print(dump(), flush=True)
            if server.poll() is not None:
                raise SetupError(f"server exited rc={server.returncode} during case {cid}")
    except SetupError as e:
        log(f"SETUP ERROR: {e}")
        tail(srv_log)
        print("F285_RESULT SETUP_ERROR", flush=True)
        return 2
    finally:
        stop(server, group=True)
        stop(pod_srv)

    failed = [c for c, ok, _ in results if not ok]
    ran = len(results)
    summary = f"ran={ran}/{len(CASES)} failed={','.join(failed) or '-'}"
    print("\n==== F-285 report ====", flush=True)
    for cid, ok, reasons in results:
        print(f"CASE {cid} {'PASS' if ok else 'FAIL'}" + "".join(f"\n    {r}" for r in reasons))
    if ran != len(CASES):
        print(f"F285_RESULT INCOMPLETE {summary}")
        return 2
    if args.expect_fail == "report":
        print(f"F285_RESULT REPORT {summary}")
        return 0
    want = sorted(x for x in args.expect_fail.split(",") if x)
    if sorted(failed) == want:
        verdict = "PASS" if not want else "CONTROL_OK"
        print(f"F285_RESULT {verdict} {summary} expected_fail={','.join(want) or '-'}")
        return 0
    print(f"F285_RESULT MISMATCH {summary} expected_fail={','.join(want) or '-'}")
    return 1


def stop(proc, group=False):
    if proc is None or proc.poll() is not None:
        return
    try:
        if group:
            os.killpg(proc.pid, 15)
        else:
            proc.terminate()
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        if group:
            os.killpg(proc.pid, 9)
        proc.kill()
        proc.wait()
    except ProcessLookupError:
        pass


def tail(path, n=80):
    try:
        with open(path) as f:
            lines = f.readlines()[-n:]
        print(f"---- {path} (tail) ----\n" + "".join(lines), flush=True)
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--bin", required=True)
    r.add_argument("--work", required=True)
    r.add_argument("--expect-fail", default="")
    sub.add_parser("serve")
    p = sub.add_parser("probe")
    p.add_argument("kind", choices=("tcp", "udp"))
    p.add_argument("ip")
    p.add_argument("port")
    a = ap.parse_args()
    if a.cmd == "serve":
        serve()
        return 0
    if a.cmd == "probe":
        return probe(a.kind, a.ip, a.port)
    return main_run(a)


if __name__ == "__main__":
    sys.exit(main())
