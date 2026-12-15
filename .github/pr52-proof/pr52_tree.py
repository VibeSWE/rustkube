#!/usr/bin/env python3
"""pr52_tree.py: volume-tree fixtures and checks for the PR #52 portable-clone cases (run as root on the runner).

  populate <dir> big        40 directories x 50 files of 4 KiB + one 32 MiB file (a fill that takes seconds)
  populate <dir> fidelity   files, a regular file hard-linked across two directories, a named FIFO     (PR52-A2-09)
  populate <dir> socket     files plus a bound unix socket (an entry kind a portable clone cannot represent)
  populate <dir> rootperm   root dir owned 1000:1000 mode 0770, a FIFO hard-linked as sub/pipe2 (PR52-A2-09-R2-01)
  compare <src> <dst> content|fidelity|rootperm
        one summary line; exit 0 when equal under that mode, 1 otherwise
        content : same entry set, entry types, file sizes and sha256
        fidelity: content + the same FIFOs + the same hard-link groups (names sharing one inode)
        rootperm: fidelity + the root directory's mode and owner
  populate <dir> small      3 directories x 4 files of 4 KiB + one 1 MiB file (the power-loss leg: few flush points)
  manifest <dir> <out.json> save the manifest; `compare @<out.json> <dst> <mode>` compares against it
  barrier <strace-file> <volumes-dir> [full|rename-fsync]
        PR52-A2-10 deciding row, from `strace -f -ttt -y` output, in order: (1) every staged regular file fsynced after
        its last data and attribute change (fdatasync only when no attribute change follows the data; syncfs counts as
        an fsync of everything; FIFOs, symlinks and extra hard-link names need no fsync), (2) every staged directory
        fsynced after its entries and attributes, children before parents, including the staged root <stage>/d (the
        best-effort user.rustkube.* stamp xattr set on the root after the walk is ignored), (3) the install rename
        <stage>/d -> <volumes>/<id>, (4) an fsync of <volumes> after it, (5) before the Ready record rename
        .../state/volumes/<id>.json. Prints barrier=present|absent|unknown, parent_fsync=present|absent, the first
        failing step and every step. Exit 0 present, 1 absent (product), 2 unknown (harness). rename-fsync judges
        (2)-(5) from a trace holding only rename* and fsync* (directories inferred as parents of fsynced paths).
"""
import hashlib, json, os, re, socket, stat, sys


def populate(d, kind):
    os.makedirs(d, exist_ok=True)
    if kind == "big":
        blob = os.urandom(4096)
        for i in range(40):
            sub = os.path.join(d, "dir-%02d" % i)
            os.makedirs(sub, exist_ok=True)
            for j in range(50):
                with open(os.path.join(sub, "f-%03d" % j), "wb") as fh:
                    fh.write(blob[: 4096 - j] + b"%d-%d" % (i, j))
        with open(os.path.join(d, "big.bin"), "wb") as fh:
            for _ in range(32):
                fh.write(os.urandom(1 << 20))
    elif kind == "small":
        blob = os.urandom(4096)
        for i in range(3):
            sub = os.path.join(d, "dir-%d" % i)
            os.makedirs(sub, exist_ok=True)
            for j in range(4):
                with open(os.path.join(sub, "f-%03d" % j), "wb") as fh:
                    fh.write(blob[: 4096 - j] + b"%d-%d" % (i, j))
        with open(os.path.join(d, "mid.bin"), "wb") as fh:
            fh.write(os.urandom(1 << 20))
    elif kind == "fidelity":
        os.makedirs(os.path.join(d, "dir-a"), exist_ok=True)
        os.makedirs(os.path.join(d, "dir-b"), exist_ok=True)
        with open(os.path.join(d, "dir-a", "shared"), "w") as fh:
            fh.write("one inode, two names\n")
        os.link(os.path.join(d, "dir-a", "shared"), os.path.join(d, "dir-b", "shared-link"))
        os.mkfifo(os.path.join(d, "pipe"), 0o644)
        with open(os.path.join(d, "plain"), "w") as fh:
            fh.write("plain\n")
    elif kind == "socket":
        with open(os.path.join(d, "plain"), "w") as fh:
            fh.write("plain\n")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(os.path.join(d, "sock"))
        s.close()
    elif kind == "rootperm":
        os.makedirs(os.path.join(d, "sub"), exist_ok=True)
        os.mkfifo(os.path.join(d, "pipe"), 0o660)
        os.link(os.path.join(d, "pipe"), os.path.join(d, "sub", "pipe2"))
        with open(os.path.join(d, "data"), "w") as fh:
            fh.write("written by uid 1000\n")
        for p in (os.path.join(d, "data"), os.path.join(d, "sub"), os.path.join(d, "pipe")):
            os.lchown(p, 1000, 1000)
        os.chown(d, 1000, 1000)
        os.chmod(d, 0o770)
    else:
        sys.exit("unknown kind " + kind)


def manifest(root):
    ents, groups = {}, {}
    st = os.lstat(root)
    rootinfo = (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid)
    for dp, dns, fns in os.walk(root, followlinks=False):
        for n in dns + fns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, root)
            st = os.lstat(p)
            m = st.st_mode
            t = "d" if stat.S_ISDIR(m) else "f" if stat.S_ISREG(m) else "p" if stat.S_ISFIFO(m) else \
                "s" if stat.S_ISSOCK(m) else "l" if stat.S_ISLNK(m) else "o"
            h = ""
            if t == "f":
                with open(p, "rb") as fh:
                    h = hashlib.sha256(fh.read()).hexdigest()
            ents[rel] = (t, st.st_size if t == "f" else 0, h)
            if t != "d" and st.st_nlink > 1:
                groups.setdefault((st.st_dev, st.st_ino), []).append(rel)
    links = sorted(tuple(sorted(v)) for v in groups.values() if len(v) > 1)
    return ents, links, rootinfo


def save_manifest(root, out):
    ents, links, rootinfo = manifest(root)
    with open(out, "w") as fh:
        json.dump({"ents": ents, "links": links, "root": rootinfo}, fh)
    print("manifest %s: %d entries" % (root, len(ents)))


def load_manifest(path):
    with open(path) as fh:
        d = json.load(fh)
    return ({k: tuple(v) for k, v in d["ents"].items()}, [tuple(x) for x in d["links"]], tuple(d["root"]))


def compare(src, dst, mode):
    if not os.path.isdir(dst):
        print("equal=no dst-missing %s" % dst)
        return 1
    a, la, ra = load_manifest(src[1:]) if src.startswith("@") else manifest(src)
    b, lb, rb = manifest(dst)
    missing = sorted(set(a) - set(b))
    extra = sorted(set(b) - set(a))
    diff = sorted(k for k in set(a) & set(b) if a[k] != b[k])
    ok = not (missing or extra or diff)
    parts = ["entries src=%d dst=%d missing=%d%s extra=%d%s diff=%d%s" % (
        len(a), len(b), len(missing), (" " + ",".join(missing[:4])) if missing else "",
        len(extra), (" " + ",".join(extra[:4])) if extra else "", len(diff), (" " + ",".join(diff[:4])) if diff else "")]
    if mode in ("fidelity", "rootperm"):
        fa = sorted(k for k, v in a.items() if v[0] == "p")
        fb = sorted(k for k, v in b.items() if v[0] == "p")
        parts.append("fifos src=%s dst=%s" % (fa, fb))
        parts.append("linkgroups src=%s dst=%s" % (la, lb))
        ok = ok and fa == fb and la == lb
    if mode == "rootperm":
        parts.append("root src=%o %d:%d dst=%o %d:%d" % (ra + rb))
        ok = ok and ra == rb
    print("equal=%s %s" % ("yes" if ok else "no", "; ".join(parts)))
    return 0 if ok else 1


LINE = re.compile(r"^(\d+)\s+([\d.]+)\s+(.*)$")
FDP = re.compile(r"(?:-?\d+|AT_FDCWD)<([^>]*)>")
STR = re.compile(r'"((?:[^"\\]|\\.)*)"')
DATA_CALLS = {"write", "pwrite64", "writev", "pwritev", "pwritev2", "ftruncate", "fallocate", "copy_file_range",
              "sendfile", "sendfile64", "splice"}
FD_ATTR_CALLS = {"fchmod", "fchown", "fsetxattr", "fremovexattr"}
STAMP_XATTR = "user.rustkube."   # best-effort provisioning stamp written on the staged root after the walk


def _clean(p):
    p = p[:-10] if p.endswith(" (deleted)") else p
    return os.path.normpath(p) if p.startswith("/") else p


def _join(d, name):
    if name.startswith("/"):
        return os.path.normpath(name)
    if name == "":
        return d
    return os.path.normpath(d + "/" + name)


def parse_trace(path):
    """`strace -f -ttt -y` lines -> [(t, name, args, ok)], unfinished/resumed pairs joined (start time kept)"""
    out, pend = [], {}
    with open(path, errors="replace") as fh:
        for line in fh:
            m = LINE.match(line.rstrip("\n"))
            if not m:
                continue
            pid, t, rest = m.group(1), float(m.group(2)), m.group(3)
            if rest.startswith(("+++", "---")):
                continue
            if rest.endswith("<unfinished ...>"):
                pend[pid] = (t, rest[: -len("<unfinished ...>")].rstrip())
                continue
            r = re.match(r"^<\.\.\. ([\w]+) resumed>(.*)$", rest)
            if r:
                if pid not in pend:
                    continue
                t, head = pend.pop(pid)
                rest = head + r.group(2)
            if " = " not in rest or "(" not in rest:
                continue
            call, ret = rest.rsplit(" = ", 1)
            name = call.split("(", 1)[0]
            args = call[len(name) + 1:]
            args = args[:-1] if args.endswith(")") else args
            tok = ret.split()[0] if ret.split() else "?"
            tok = tok.split("<", 1)[0]
            try:
                ok = int(tok) >= 0
            except ValueError:
                ok = tok == "?"
            out.append((t, name, args, ok))
    out.sort(key=lambda r: r[0])
    return out


def events(rows):
    """classify the syscalls the barrier rule needs: (t, kind, path, extra)"""
    ev = []
    for t, name, args, ok in rows:
        if not ok:
            continue
        fds = [_clean(p) for p in FDP.findall(args)]
        strs = STR.findall(args)
        if name in ("mkdirat",) and fds and strs:
            ev.append((t, "mkdir", _join(fds[0], strs[0]), ""))
        elif name == "mkdir" and strs:
            ev.append((t, "mkdir", _join("/", strs[0]), ""))
        elif name in ("openat", "open", "creat") and "O_CREAT" in args or name == "creat":
            if name == "openat" and fds and strs:
                ev.append((t, "create", _join(fds[0], strs[0]), ""))
            elif strs:
                ev.append((t, "create", _join("/", strs[0]), ""))
        elif name == "mknodat" and fds and strs:
            ev.append((t, "mknod", _join(fds[0], strs[0]), "fifo" if "S_IFIFO" in args else "special"))
        elif name == "symlinkat" and fds and len(strs) >= 2:
            ev.append((t, "symlink", _join(fds[0], strs[1]), ""))
        elif name == "linkat" and len(fds) >= 2 and len(strs) >= 2:
            ev.append((t, "link", _join(fds[1], strs[1]), _join(fds[0], strs[0])))
        elif name in DATA_CALLS or (name == "ioctl" and ("FICLONE" in args or "BTRFS_IOC_CLONE" in args)):
            for p in fds:
                ev.append((t, "data", p, name))
        elif name in FD_ATTR_CALLS and fds:
            ev.append((t, "attr", fds[0], (strs[0] if name == "fsetxattr" and strs else name)))
        elif name == "utimensat" and fds:
            if re.match(r"^(?:-?\d+|AT_FDCWD)<[^>]*>,\s*NULL", args):
                ev.append((t, "attr", fds[0], name))
            elif strs:
                ev.append((t, "attr", _join(fds[0], strs[0]), name))
        elif name in ("fchmodat", "fchownat", "fchmodat2") and fds and strs:
            ev.append((t, "attr", _join(fds[0], strs[0]), name))
        elif name in ("setxattr", "lsetxattr") and strs:
            ev.append((t, "attr", _join("/", strs[0]), strs[1] if len(strs) > 1 else name))
        elif name in ("fsync", "fdatasync") and fds:
            ev.append((t, "sync", fds[0], name))
        elif name == "syncfs":
            ev.append((t, "syncfs", fds[0] if fds else "", name))
        elif name in ("rename", "renameat", "renameat2"):
            if name == "rename" and len(strs) >= 2:
                ev.append((t, "rename", _join("/", strs[1]), _join("/", strs[0])))
            elif len(fds) >= 2 and len(strs) >= 2:
                ev.append((t, "rename", _join(fds[1], strs[1]), _join(fds[0], strs[0])))
    return ev


def barrier(path, voldir, mode="full"):
    """PR52-A2-10 deciding row. Ordered rule: (1) each staged file fsynced after its last data and attribute change,
    (2) each staged directory fsynced in postorder incl. the staged root <stage>/d, (3) the install rename
    <stage>/d -> <voldir>/<id>, (4) an fsync of <voldir> after it, (5) then the Ready record rename
    .../state/volumes/<id>.json. mode=rename-fsync judges (2)-(5) from a trace holding only rename* + fsync*."""
    voldir = os.path.normpath(voldir)
    ev = events(parse_trace(path))
    stage_re = re.compile(r"^%s/\.rk-new-v-[0-9a-zA-Z]+/d$" % re.escape(voldir))
    inst = [(i, e) for i, e in enumerate(ev) if e[1] == "rename" and stage_re.match(e[3])
            and os.path.dirname(e[2]) == voldir and not os.path.basename(e[2]).startswith(".")]
    if not inst:
        print("barrier=unknown mode=%s: no install rename <stage>/d -> %s/<id> traced (%d events)" % (mode, voldir, len(ev)))
        return 2
    i0, (t0, _k, dst, T) = inst[-1]
    vid = os.path.basename(dst)
    pre = ev[:i0]
    intree = lambda p: p == T or p.startswith(T + "/")
    syncfs_t = [e[0] for e in pre if e[1] == "syncfs"]
    steps, first = {}, None

    def fail(step, why):
        nonlocal first
        steps[step] = "FAIL " + why
        if first is None:
            first = step

    # ---- directories and their final fsync (needed by (1) too: files must be durable before the root's fsync)
    syncs = {}
    for t, k, p, x in pre:
        if k == "sync" and intree(p):
            syncs.setdefault(p, []).append((t, x))
    kinds, born, entry_t = {T: "dir"}, {}, {}
    data_t, attr_t = {}, {}
    for t, k, p, x in pre:
        if not intree(p):
            continue
        if k in ("mkdir", "create", "mknod", "symlink", "link") and p != T:
            kind = {"mkdir": "dir", "create": "file", "symlink": "symlink", "link": "link"}.get(k) or \
                ("fifo" if x == "fifo" else "special")
            if k == "create" and kinds.get(p) in ("fifo", "special"):
                kind = kinds[p]
            kinds.setdefault(p, kind)
            born.setdefault(p, t)
            entry_t.setdefault(os.path.dirname(p), []).append((t, p))
        elif k == "data":
            data_t.setdefault(p, []).append(t)
        elif k == "attr":
            if p == T and str(x).startswith(STAMP_XATTR):
                continue
            attr_t.setdefault(p, []).append((t, x))
    if mode == "rename-fsync":
        # no create calls traced: a staged path is a directory when it is T or a parent of another fsynced path
        fs = set(syncs)
        for p in fs:
            q = os.path.dirname(p)
            while intree(q) and q != p:
                kinds[q] = "dir"
                if q == T:
                    break
                p, q = q, os.path.dirname(q)
    dirs = sorted(p for p, kd in kinds.items() if kd == "dir")

    def final_sync(p, allow_data=True):
        c = [t for t, x in syncs.get(p, []) if allow_data or x == "fsync"] + syncfs_t
        return max(c) if c else None

    fin = {d: final_sync(d) for d in dirs}
    root_fin = fin.get(T)

    # ---- (1) files
    if mode == "rename-fsync":
        steps[1] = "not judged (the trace holds no data / attribute calls)"
    else:
        files = sorted(p for p, kd in kinds.items() if kd == "file")
        bad, okn = [], 0
        for p in files:
            ld = max([born[p]] + data_t.get(p, []))
            la = max([t for t, _x in attr_t.get(p, [])], default=None)
            need = max(ld, la) if la is not None else ld
            good = [t for t, x in syncs.get(p, []) if t > need and (x == "fsync" or la is None or la <= ld)]
            good += [t for t in syncfs_t if t > need]
            if not good:
                late = [x for t, x in attr_t.get(p, []) if any(t > s for s, _ in syncs.get(p, []))]
                why = ("fsync before its last attribute change (%s)" % late[-1]) if (late and syncs.get(p)) else \
                    ("no fsync after its data" if not syncs.get(p) else "no qualifying fsync")
                bad.append("%s: %s" % (os.path.relpath(p, T), why))
            elif root_fin is not None and min(good) > root_fin:
                bad.append("%s: fsync only after the staged root's fsync" % os.path.relpath(p, T))
            else:
                okn += 1
        other = sum(1 for kd in kinds.values() if kd in ("fifo", "symlink", "link", "special"))
        if not files:
            steps[1] = "unknown: no staged regular file creation traced"
        elif bad:
            fail(1, "%d/%d files fsynced after data+attrs; first: %s" % (okn, len(files), bad[0]))
        else:
            steps[1] = "ok %d/%d files (fifo/symlink/extra hard-link names exempt: %d)" % (okn, len(files), other)

    # ---- (2) directories, postorder, incl. the staged root
    bad2, ok2 = [], 0
    for d in dirs:
        f = fin.get(d)
        rel = "." if d == T else os.path.relpath(d, T)
        if f is None:
            bad2.append("%s: no fsync" % rel)
            continue
        late_child = [p for t, p in entry_t.get(d, []) if t > f]
        late_attr = [x for t, x in attr_t.get(d, []) if t > f]
        kids = [c for c in dirs if os.path.dirname(c) == d and c != d]
        late_kid = [c for c in kids if fin.get(c) is not None and fin[c] > f]
        if late_child:
            bad2.append("%s: fsync before entry %s was created" % (rel, os.path.relpath(late_child[0], T)))
        elif late_attr:
            bad2.append("%s: fsync before its attribute change %s" % (rel, late_attr[0]))
        elif late_kid:
            bad2.append("%s: fsync before child directory %s's fsync (not postorder)" % (rel, os.path.relpath(late_kid[0], T)))
        else:
            ok2 += 1
    if bad2:
        fail(2, "%d/%d directories fsynced in postorder (root included); first: %s" % (ok2, len(dirs), bad2[0]))
    else:
        steps[2] = "ok %d/%d directories in postorder incl. the staged root" % (ok2, len(dirs))

    # ---- (3) install rename
    steps[3] = "ok install %s at %.6f" % (vid, t0)

    # ---- (5) the Ready record: the next record rename for this id after the install
    post = ev[i0 + 1:]
    rec_t = None
    for t, k, p, x in post:
        if k == "rename" and os.path.dirname(p).endswith("/state/volumes") and os.path.basename(p) in (vid, vid + ".json"):
            rec_t = t
            break
    # ---- (4) fsync of the pinned destination parent after the rename, before the record
    par_t = None
    for t, k, p, x in post:
        if rec_t is not None and t >= rec_t:
            break
        if (k == "sync" and p == voldir) or k == "syncfs":
            par_t = t
            break
    parent = "present" if par_t is not None else "absent"
    if par_t is None:
        fail(4, "no fsync of %s between the install rename and %s" % (
            voldir, "the Ready record" if rec_t is not None else "the end of the trace"))
    else:
        steps[4] = "ok fsync(%s) +%.3f ms after the rename" % (voldir, (par_t - t0) * 1000)
    if rec_t is None:
        steps[5] = "unknown: no Ready record rename for %s seen after the install" % vid
    else:
        steps[5] = "ok Ready record %s.json +%.3f ms" % (vid, (rec_t - t0) * 1000)

    failed = [s for s in sorted(steps) if steps[s].startswith("FAIL")]
    unknown = [s for s in sorted(steps) if steps[s].startswith("unknown")]
    verdict = "absent" if failed else ("unknown" if unknown else "present")
    print("barrier=%s mode=%s parent_fsync=%s first_failure=%s; %s" % (
        verdict, mode, parent, ("(%d)" % first) if first else "none",
        "; ".join("(%d) %s" % (s, steps[s]) for s in sorted(steps))))
    return 1 if failed else (2 if unknown else 0)


def scrub(private, out):
    """replace every token recorded by rec_driver.py (second line of <private>/*.tok) in every file under <out>"""
    toks = set()
    for n in os.listdir(private) if os.path.isdir(private) else []:
        if n.endswith(".tok"):
            with open(os.path.join(private, n), errors="replace") as fh:
                lines = fh.read().splitlines()
            if len(lines) > 1 and len(lines[1]) >= 16:
                toks.add(lines[1])
    hit = 0
    for dp, _dns, fns in os.walk(out):
        for n in fns:
            p = os.path.join(dp, n)
            try:
                with open(p, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            new = data
            for t in toks:
                new = new.replace(t.encode(), b"<token-redacted>")
            if new != data:
                hit += 1
                with open(p, "wb") as fh:
                    fh.write(new)
    print("scrub: %d token(s), %d file(s) rewritten" % (len(toks), hit))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "scrub":
        scrub(sys.argv[2], sys.argv[3])
    elif cmd == "populate":
        populate(sys.argv[2], sys.argv[3])
    elif cmd == "compare":
        sys.exit(compare(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif cmd == "manifest":
        save_manifest(sys.argv[2], sys.argv[3])
    elif cmd == "barrier":
        sys.exit(barrier(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "full"))
    else:
        sys.exit("usage: see the module docstring")
