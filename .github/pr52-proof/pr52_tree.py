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
  barrier <strace-file> <volumes-dir>
        PR52-A2-10 install barrier from `strace -f -ttt -y` output: the install rename `<stage>/d -> <volumes>/pvc-*`,
        an fsync of <volumes> after it and before the next record write under .../state/volumes/, and directory
        fsyncs inside the staged tree before the rename. One summary line; exit 0 when the barrier is present.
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


def compare(src, dst, mode):
    if not os.path.isdir(dst):
        print("equal=no dst-missing %s" % dst)
        return 1
    a, la, ra = manifest(src)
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


def barrier(path, voldir):
    voldir = voldir.rstrip("/")
    rows = []
    with open(path, errors="replace") as fh:
        for line in fh:
            m = LINE.match(line.strip())
            if m:
                rows.append((float(m.group(2)), m.group(3)))
    rows.sort(key=lambda r: r[0])
    ren = re.compile(r'renameat2?\(\d+<(%s/\.rk-new-v-[0-9a-f]+)>, "d", \d+<%s>, "(pvc-[^"]+)"' % (
        re.escape(voldir), re.escape(voldir)))
    fs = re.compile(r"^(?:fsync|fdatasync)\(\d+<([^>]*)>")
    inst = None
    for i, (t, call) in enumerate(rows):
        m = ren.search(call)
        if m:
            inst = (i, t, m.group(1), m.group(2))
    if inst is None:
        print("barrier=unknown no install rename <stage>/d -> %s/pvc-* traced (%d syscalls)" % (voldir, len(rows)))
        return 2
    i0, t0, stage, vid = inst
    stage_dirs = sum(1 for t, c in rows[:i0] if (fs.match(c) and fs.match(c).group(1).startswith(stage + "/d")
                                                and not re.search(r"/f-\d+$|\.bin$|/plain$|/shared$|/data$", fs.match(c).group(1))))
    after_parent, rec_t = None, None
    for t, c in rows[i0 + 1:]:
        # the Ready record: a rename-family call naming .../state/volumes and this volume id (fd-relative or absolute)
        if rec_t is None and c.startswith("rename") and "state/volumes" in c and vid in c:
            rec_t = t
        m = fs.match(c)
        if m and m.group(1) == voldir and after_parent is None and rec_t is None:
            after_parent = t
    ok = after_parent is not None and stage_dirs > 0
    print("barrier=%s install %s at %.6f; fsync(%s) after it %s; next state record rename %s; directory fsyncs in the "
          "staged tree before the rename: %d" % (
              "present" if ok else "absent", vid, t0, voldir,
              ("+%.3f ms" % ((after_parent - t0) * 1000)) if after_parent is not None else "none before the record",
              ("+%.3f ms" % ((rec_t - t0) * 1000)) if rec_t is not None else "not seen", stage_dirs))
    return 0 if ok else 1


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
    elif cmd == "barrier":
        sys.exit(barrier(sys.argv[2], sys.argv[3]))
    else:
        sys.exit("usage: see the module docstring")
