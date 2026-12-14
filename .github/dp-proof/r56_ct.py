#!/usr/bin/env python3
"""r56_ct.py: R5-6 large-node conntrack probe helper, run as root inside a dp-proof node (its own netns).

  r56_ct.py load --svc-file F --old IP --live IP --entries N --stale S [--port P] [--timeout SEC]
      insert N synthetic IPv4 entries over ctnetlink (IPCTNL_MSG_CT_NEW, batched, every one ACKed):
        S stale UDP   orig dst = a Service ClusterIP:P (F: one IP per line), reply src = OLD:P   (withdrawn backend)
        the rest round-robin:
          UDP kept    same frontend, reply src = LIVE:P (a serving endpoint)
          UDP other   orig dst 203.0.113.x:6000, no NAT (no frontend)
          TCP kept    the stale tuple's frontend + OLD backend, ESTABLISHED (UDP-only reconcile must keep it)
      each kind carries its own ct mark (0x5256000k) so it can be counted and flushed apart from real flows
  r56_ct.py count                per-kind counts of the synthetic entries (kernel-filtered dump by mark)
  r56_ct.py flush                delete every synthetic entry (ctnetlink delete with a mark filter)
  r56_ct.py rss --unit U         VmRSS (kB) of the unit's MainPID
  r56_ct.py monitor --tnc T --rid R --unit U --log L --k K [--drop FLAG]... --stale S [--term-on-sweep] [--limit SEC]
      start the server through node_helper.py and time, from just before that start (t0):
        cm_started / proxy_started   the server log lines `component=controller-manager event=started` (rk-proxy's
                                     informers + initial sync start right after it) and `component=rk-proxy
                                     event=started` (logged only after the initial sync incl. the UDP reconcile)
        ready                        first `/readyz` = ok
        sweep_start / sweep_done     nf_conntrack_count (sampled every 10 ms) falls >= THR within 0.5 s / has fallen
                                     by >= S - TOL from the level before that
        rss_peak / hwm               VmRSS sampled every 100 ms (peak) / VmHWM of the new MainPID
      --term-on-sweep: SIGTERM the MainPID at sweep_start, time until the pid is gone (60 s cap, then SIGKILL)
      output: `R56 <key> <value>` lines
"""
import argparse, collections, os, signal, socket, struct, subprocess, sys, threading, time

NETLINK_NETFILTER = 12
NLM_F_REQUEST, NLM_F_ACK, NLM_F_EXCL, NLM_F_CREATE, NLM_F_DUMP = 0x1, 0x4, 0x200, 0x400, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
CT_NEW, CT_GET, CT_DELETE = (1 << 8) | 0, (1 << 8) | 1, (1 << 8) | 2
CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CTA_PROTOINFO, CTA_TIMEOUT, CTA_MARK, CTA_MARK_MASK = 1, 2, 4, 7, 8, 21
NLA_F_NESTED = 0x8000
MARK_BASE, MARK_MASK = 0x52560000, 0xFFFF0000
KINDS = {1: "stale_udp", 2: "kept_udp", 3: "other_udp", 4: "kept_tcp"}
CT_COUNT = "/proc/sys/net/netfilter/nf_conntrack_count"


def nla(t, payload):
    n = 4 + len(payload)
    return struct.pack("=HH", n, t) + payload + b"\0" * (-n % 4)


def nest(t, *parts):
    return nla(t | NLA_F_NESTED, b"".join(parts))


def tup(t, src, dst, proto, sport, dport):  # src/dst: 4 packed bytes
    return nest(t, nest(1, nla(1, src), nla(2, dst)),
                nest(2, nla(1, struct.pack("B", proto)), nla(2, struct.pack("!H", sport)), nla(3, struct.pack("!H", dport))))


def nlmsg(mtype, flags, seq, attrs):
    body = struct.pack("=BBH", socket.AF_INET, 0, 0) + attrs
    return struct.pack("=IHHII", 16 + len(body), mtype, flags, seq, 0) + body


def mark_filter():
    return nla(CTA_MARK, struct.pack("!I", MARK_BASE)) + nla(CTA_MARK_MASK, struct.pack("!I", MARK_MASK))


def sock():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    for opt in (33, socket.SO_RCVBUF):  # SO_RCVBUFFORCE (root), else the capped one
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, 8 << 20)
            break
        except OSError:
            pass
    s.bind((0, 0))
    s.settimeout(10)
    return s


def messages(data):
    off = 0
    while off + 16 <= len(data):
        n, mtype, _flags, seq, _pid = struct.unpack_from("=IHHII", data, off)
        if n < 16:
            break
        yield mtype, seq, data[off + 16:off + n]
        off += (n + 3) & ~3


def acked(s, pending, errs):
    """Read ACKs until every seq in `pending` is answered; returns the number of successes."""
    ok = 0
    while pending:
        for mtype, seq, body in messages(s.recv(1 << 20)):
            if mtype == NLMSG_ERROR and seq in pending:
                pending.discard(seq)
                e = -struct.unpack_from("=i", body)[0]
                if e == 0:
                    ok += 1
                else:
                    errs[e] += 1
    return ok


def ip4(text):
    return socket.inet_aton(text.strip())


def cmd_load(a):
    svcs = [ip4(x) for x in open(a.svc_file) if x.strip()]
    assert svcs, "no Service IPs"
    old, live, port = ip4(a.old), ip4(a.live), a.port
    tmo = nla(CTA_TIMEOUT, struct.pack("!I", a.timeout))
    est = nest(CTA_PROTOINFO, nest(1, nla(1, struct.pack("B", 3))))  # CTA_PROTOINFO_TCP / _STATE = ESTABLISHED
    s, errs, ok, made, seq = sock(), collections.Counter(), 0, collections.Counter(), 0
    t0 = time.monotonic()
    batch, pending = [], set()
    for i in range(a.entries):
        src = struct.pack("!I", (198 << 24 | 18 << 16) + 1 + (i >> 15))  # 198.18.0.0/15, unique (src, sport) per i
        sport = 1024 + (i & 0x7FFF)
        fe = svcs[i % len(svcs)]
        if i < a.stale:
            kind, proto, dst, dport, rsrc = 1, 17, fe, port, old
        else:
            kind = 2 + (i - a.stale) % 3
            if kind == 2:
                proto, dst, dport, rsrc = 17, fe, port, live
            elif kind == 3:
                proto, dport = 17, 6000
                dst = rsrc = bytes([203, 0, 113, 1 + i % 250])
            else:
                proto, dst, dport, rsrc = 6, fe, port, old
        attrs = (tup(CTA_TUPLE_ORIG, src, dst, proto, sport, dport) + tup(CTA_TUPLE_REPLY, rsrc, src, proto, dport, sport)
                 + tmo + nla(CTA_MARK, struct.pack("!I", MARK_BASE | kind)) + (est if proto == 6 else b""))
        seq += 1
        batch.append(nlmsg(CT_NEW, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq, attrs))
        pending.add(seq)
        made[kind] += 1
        if len(batch) == 200 or i == a.entries - 1:
            s.send(b"".join(batch))
            ok += acked(s, pending, errs)
            batch = []
    dt = time.monotonic() - t0
    print(f"R56 load_ok {ok}")
    print(f"R56 load_err {sum(errs.values())} {dict(errs) or ''}".rstrip())
    print(f"R56 load_s {dt:.2f}")
    for k, name in KINDS.items():
        print(f"R56 made_{name} {made[k]}")


def counts():
    s, seq = sock(), 1
    s.send(nlmsg(CT_GET, NLM_F_REQUEST | NLM_F_DUMP, seq, mark_filter()))
    c = collections.Counter()
    while True:
        for mtype, _seq, body in messages(s.recv(1 << 20)):
            if mtype == NLMSG_DONE:
                return c
            if mtype == NLMSG_ERROR:
                e = -struct.unpack_from("=i", body)[0]
                if e:
                    raise OSError(e, f"ctnetlink dump: {os.strerror(e)}")
                continue
            if mtype != CT_NEW:
                continue
            off, mark = 4, None
            while off + 4 <= len(body):
                n, t = struct.unpack_from("=HH", body, off)
                if n < 4:
                    break
                if t & ~NLA_F_NESTED == CTA_MARK:
                    mark = struct.unpack_from("!I", body, off + 4)[0]
                off += (n + 3) & ~3
            c[KINDS.get((mark or 0) & 0xFFFF, "other")] += 1


def cmd_count(_a):
    c = counts()
    for name in KINDS.values():
        print(f"R56 n_{name} {c[name]}")
    print(f"R56 ct_count {ctcount()}")


def cmd_flush(_a):
    s, errs = sock(), collections.Counter()
    s.send(nlmsg(CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, 1, mark_filter()))
    acked(s, {1}, errs)
    errs.pop(2, None)  # ENOENT: nothing to delete
    left = sum(counts().values())
    print(f"R56 flush_err {sum(errs.values())}")
    print(f"R56 flush_left {left}")
    sys.exit(0 if not errs and left == 0 else 1)


def ctcount():
    with open(CT_COUNT) as f:
        return int(f.read())


def mainpid(unit):
    r = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", unit], capture_output=True, text=True)
    try:
        return int(r.stdout.strip() or 0)
    except ValueError:
        return 0


def status(pid):
    """(alive, rss_kb, hwm_kb); a zombie counts as gone."""
    out = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                out[k] = v.strip()
    except OSError:
        return False, 0, 0
    if out.get("State", "").startswith("Z"):
        return False, 0, 0
    kb = lambda k: int(out.get(k, "0 kB").split()[0])  # noqa: E731
    return True, kb("VmRSS"), kb("VmHWM")


def cmd_rss(a):
    pid = mainpid(a.unit)
    print(f"R56 rss_kb {status(pid)[1] if pid else 0}")


def cmd_monitor(a):
    off = os.path.getsize(a.log) if os.path.exists(a.log) else 0
    thr, tol = 50 if a.stale >= 500 else 10, max(20, a.stale // 100)
    ev = {}
    t0 = time.monotonic()
    now = lambda: time.monotonic() - t0  # noqa: E731
    helper = subprocess.Popen([sys.executable, f"{a.tnc}/node_helper.py", a.tnc, a.rid, "server", "start", *[f"--drop={d}" for d in a.drop]],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    stop_poll = threading.Event()

    def poll_ready():
        while not stop_poll.is_set():
            try:
                r = subprocess.run([a.k, "get", "--raw=/readyz"], capture_output=True, text=True, timeout=20)
                if r.stdout.strip() == "ok":
                    ev["ready"] = now()
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.1)

    rt = threading.Thread(target=poll_ready, daemon=True)
    rt.start()
    pid, rss_peak, hwm, buf = 0, 0, 0, b""
    win = collections.deque()  # (t, count) over the last 0.5 s
    level = None  # count just before the sweep began
    tick = 0
    while True:
        t = now()
        c = ctcount()
        win.append((t, c))
        while win and win[0][0] < t - 0.5:
            win.popleft()
        top = max(x for _, x in win)
        if "sweep_start" not in ev and top - c >= thr:
            ev["sweep_start"], level = t, top
            if a.term_on_sweep and pid:
                os.kill(pid, signal.SIGTERM)
                ev["term"], ev["term_left"] = t, c - (level - a.stale)
        if level is not None and "sweep_done" not in ev and c <= level - a.stale + tol:
            ev["sweep_done"] = t
        if tick % 2 == 0 and os.path.exists(a.log):
            with open(a.log, "rb") as f:
                f.seek(off)
                chunk = f.read()
            off += len(chunk)
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for line in lines:
                for key, pat in (("cm_started", b"component=controller-manager event=started"),
                                 ("proxy_started", b"component=rk-proxy event=started"),
                                 ("proxy_failed", b"component=rk-proxy event=start_failed")):
                    if pat in line and key not in ev:
                        ev[key] = t
        if tick % 10 == 0:
            if not pid:
                pid = mainpid(a.unit)
                if pid:
                    ev["pid_seen"] = t
            if pid:
                alive, rss, h = status(pid)
                if alive:
                    rss_peak, hwm = max(rss_peak, rss), max(hwm, h)
        if "term" in ev:
            if not status(pid)[0]:
                ev["exited"] = t
                break
            if t - ev["term"] > 60:
                os.kill(pid, signal.SIGKILL)
                ev["killed"] = t
                break
        elif a.term_on_sweep and ("proxy_started" in ev or "proxy_failed" in ev) and "sweep_start" not in ev:
            ev["no_sweep_seen"] = t  # the sync finished with no visible sweep: TERM now, reported as such
            if pid:
                os.kill(pid, signal.SIGTERM)
                ev["term"], ev["term_left"] = t, -1
        elif not a.term_on_sweep and "proxy_started" in ev and "ready" in ev and t > max(ev["proxy_started"], ev["ready"]) + 1:
            break
        elif "proxy_failed" in ev and t > ev["proxy_failed"] + 3:
            break
        if t > a.limit and "term" not in ev:
            ev["limit_hit"] = t
            break
        tick += 1
        time.sleep(0.01)
    stop_poll.set()
    try:
        out, _ = helper.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        helper.kill()
        out = "(node_helper still running at the end)"
    for k in ("pid_seen", "cm_started", "sweep_start", "sweep_done", "proxy_started", "proxy_failed", "ready",
              "term", "exited", "killed", "no_sweep_seen", "limit_hit"):
        print(f"R56 {k} {ev[k]:.3f}" if k in ev else f"R56 {k} -")
    print(f"R56 term_left {ev.get('term_left', '-')}")
    print(f"R56 pid {pid}")
    print(f"R56 rss_peak_kb {rss_peak}")
    print(f"R56 hwm_kb {hwm}")
    print(f"R56 sweep_level {level if level is not None else '-'}")
    print(f"R56 ct_count_end {ctcount()}")
    print("R56 helper " + " ".join(out.split())[:300])


ap = argparse.ArgumentParser()
sub = ap.add_subparsers(dest="cmd", required=True)
p = sub.add_parser("load")
p.add_argument("--svc-file", required=True); p.add_argument("--old", required=True); p.add_argument("--live", required=True)
p.add_argument("--entries", type=int, required=True); p.add_argument("--stale", type=int, required=True)
p.add_argument("--port", type=int, default=5353); p.add_argument("--timeout", type=int, default=1800)
sub.add_parser("count"); sub.add_parser("flush")
p = sub.add_parser("rss"); p.add_argument("--unit", required=True)
p = sub.add_parser("monitor")
for opt in ("--tnc", "--rid", "--unit", "--log", "--k"):
    p.add_argument(opt, required=True)
p.add_argument("--drop", action="append", default=[]); p.add_argument("--stale", type=int, required=True)
p.add_argument("--term-on-sweep", action="store_true"); p.add_argument("--limit", type=float, default=90)
a = ap.parse_args()
{"load": cmd_load, "count": cmd_count, "flush": cmd_flush, "rss": cmd_rss, "monitor": cmd_monitor}[a.cmd](a)
