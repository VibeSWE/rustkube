#!/usr/bin/env python3
"""pr52_lwreplay.py: dm-log-writes replay for the PR52-A2-10 power-loss row (run as root on the runner).

  info <log-img>
      super block and entry / flush / FUA / mark counts.
  check --log L --data-img D --work W --start-mark M1 --end-mark M2 --clone-id ID --src-manifest J --tree T
        [--max-points N] [--btrfs B]
      Replays the log entry by entry onto W/replay.img (sparse, the size of D). Before M1 nothing is checked. From M1 to
      M2, after every FLUSH or FUA entry and at both marks, the image is copied, the copy is mounted read-write (so the
      filesystem's own log / journal recovery runs, as after a power loss), and the point is judged:
        bad   <mnt>/state/volumes/<ID>.json says phase "ready" while <mnt>/volumes/<ID> differs from the source manifest
              (or is missing)
        ready-complete / not-ready
      Then the rest of the log is replayed and the final image is compared with D (replayer self-check).
      Prints one JSON summary line. Exit 0 PASS (no bad point, at least one ready-complete point), 1 FAIL (a bad
      point), 2 harness (bad log, marks missing, self-check mismatch, every mount failed, never Ready).

On-disk format (kernel Documentation/admin-guide/device-mapper/log-writes.rst, drivers/md/dm-log-writes.c): block 0 is
the super block {le64 magic 0x6a736677736872, le64 version 1, le64 nr_entries, le32 sectorsize}; entries start at byte
<sectorsize>, each one header block {le64 sector, le64 nr_sectors, le64 flags, le64 data_len} (a mark's text inline
after it) followed, unless it is a discard, by nr_sectors blocks of data. sector / nr_sectors count <sectorsize> units.
Flags: FLUSH 1, FUA 2, DISCARD 4, MARK 8, METADATA 16.
"""
import argparse, hashlib, json, os, struct, subprocess, sys

MAGIC = 0x6A736677736872
FLUSH, FUA, DISCARD, MARK = 1, 2, 4, 8


class Log:
    def __init__(self, path):
        self.fh = open(path, "rb")
        magic, version, n, ss = struct.unpack("<QQQI", self.fh.read(28))
        if magic != MAGIC:
            raise ValueError("bad magic %#x (not a dm-log-writes log)" % magic)
        if version != 1:
            raise ValueError("unsupported log version %d" % version)
        if ss not in (512, 1024, 2048, 4096):
            raise ValueError("odd sectorsize %d" % ss)
        self.n, self.ss = n, ss

    def entries(self):
        off = self.ss
        for i in range(self.n):
            self.fh.seek(off)
            hdr = self.fh.read(self.ss)
            if len(hdr) < 32:
                raise ValueError("log truncated at entry %d" % i)
            sector, nr, flags, dlen = struct.unpack("<QQQQ", hdr[:32])
            mark = hdr[32:32 + dlen].split(b"\0", 1)[0].decode(errors="replace") if flags & MARK else ""
            data_off = off + self.ss
            off = data_off + (0 if flags & DISCARD else nr * self.ss)
            yield i, sector, nr, flags, mark, data_off


def info(path):
    lg = Log(path)
    c = {"entries": lg.n, "sectorsize": lg.ss, "flush": 0, "fua": 0, "discard": 0, "marks": []}
    for _i, _s, _n, f, mark, _o in lg.entries():
        c["flush"] += bool(f & FLUSH)
        c["fua"] += bool(f & FUA)
        c["discard"] += bool(f & DISCARD)
        if f & MARK:
            c["marks"].append(mark)
    print(json.dumps(c))
    return 0


def apply(lg, img, sector, nr, flags, data_off):
    if nr == 0:
        return
    pos, ln = sector * lg.ss, nr * lg.ss
    if flags & DISCARD:
        z = b"\0" * min(ln, 1 << 20)
        left = ln
        while left > 0:
            k = min(left, len(z))
            os.pwrite(img, z[:k], pos + ln - left)
            left -= k
        return
    lg.fh.seek(data_off)
    left = ln
    while left > 0:
        buf = lg.fh.read(min(left, 4 << 20))
        if not buf:
            raise ValueError("log data truncated")
        os.pwrite(img, buf, pos + ln - left)
        left -= len(buf)


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def judge(a, img_path, idx, flags):
    chk = os.path.join(a.work, "chk.img")
    mnt = os.path.join(a.work, "mnt")
    os.makedirs(mnt, exist_ok=True)
    r = run(["cp", "--sparse=always", img_path, chk])
    if r.returncode:
        return {"i": idx, "mount": "copy failed: " + r.stdout.strip()[:160]}
    if a.btrfs:
        run([a.btrfs, "device", "scan", "--forget"])
    r = run(["mount", "-o", "loop", chk, mnt])
    if r.returncode:
        os.unlink(chk)
        return {"i": idx, "flags": flags, "mount": "failed: " + r.stdout.strip()[:200]}
    res = {"i": idx, "flags": flags, "mount": "ok"}
    try:
        rec = os.path.join(mnt, "state", "volumes", a.clone_id + ".json")
        phase = None
        if os.path.exists(rec):
            try:
                with open(rec) as fh:
                    phase = json.load(fh).get("phase")
            except (OSError, ValueError) as e:
                phase = "unparsable (%s)" % e.__class__.__name__
        res["record"] = phase or "absent"
        tree = os.path.join(mnt, "volumes", a.clone_id)
        c = run([sys.executable, "-I", a.tree, "compare", "@" + a.src_manifest, tree, "content"])
        res["tree"] = "complete" if c.returncode == 0 else c.stdout.strip()[:240]
        res["verdict"] = ("bad" if c.returncode else "ready-complete") if phase == "ready" else "not-ready"
    finally:
        run(["umount", mnt])
        os.unlink(chk)
    return res


def check(a):
    lg = Log(a.log)
    size = os.path.getsize(a.data_img)
    img_path = os.path.join(a.work, "replay.img")
    fd = os.open(img_path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
    os.ftruncate(fd, size)
    ents = list(lg.entries())
    marks = {m: i for i, _s, _n, f, m, _o in ents if f & MARK}
    if a.start_mark not in marks or a.end_mark not in marks:
        print(json.dumps({"verdict": "harness", "why": "marks not found in the log", "marks": sorted(marks)}))
        return 2
    i1, i2 = marks[a.start_mark], marks[a.end_mark]
    cand = [i for i, _s, _n, f, _m, _o in ents if i1 <= i <= i2 and (f & (FLUSH | FUA) or i in (i1, i2))]
    sampled = len(cand) > a.max_points
    if sampled:
        tail = cand[-(a.max_points * 2 // 3):]
        rest = cand[: len(cand) - len(tail)]
        step = max(1, len(rest) // (a.max_points - len(tail)))
        cand = sorted(set(rest[::step] + tail + [cand[0], cand[-1]]))
    want = set(cand)
    pts = []
    for i, s, n, f, _m, off in ents:
        apply(lg, fd, s, n, f, off)
        if i in want:
            os.fsync(fd)
            pts.append(judge(a, img_path, i, f))
    os.fsync(fd)
    os.close(fd)
    h = []
    for p in (img_path, a.data_img):
        x = hashlib.sha256()
        with open(p, "rb") as fh:
            for b in iter(lambda: fh.read(8 << 20), b""):
                x.update(b)
        h.append(x.hexdigest())
    os.unlink(img_path)
    bad = [p for p in pts if p.get("verdict") == "bad"]
    rc_ = [p for p in pts if p.get("verdict") == "ready-complete"]
    mfail = [p for p in pts if p.get("mount") != "ok"]
    summ = {"entries": lg.n, "sectorsize": lg.ss, "window": [i1, i2], "points": len(pts), "sampled": sampled,
            "bad": len(bad), "ready_complete": len(rc_), "not_ready": sum(1 for p in pts if p.get("verdict") == "not-ready"),
            "mount_failed": len(mfail), "selfcheck": "ok" if h[0] == h[1] else "mismatch",
            "first_bad": bad[0] if bad else None, "first_ready_complete": rc_[0]["i"] if rc_ else None,
            "first_mount_failure": mfail[0] if mfail else None}
    with open(os.path.join(a.work, "points.json"), "w") as fh:
        json.dump(pts, fh)
    if h[0] != h[1]:
        summ["verdict"] = "harness"
        summ["why"] = "replayer self-check: the fully replayed image differs from the data device"
        rc = 2
    elif bad:
        summ["verdict"] = "FAIL"
        rc = 1
    elif not rc_:
        summ["verdict"] = "harness"
        summ["why"] = "no checked point had the clone Ready (window or record name wrong?)" if len(mfail) < len(pts) \
            else "every checked point failed to mount"
        rc = 2
    else:
        summ["verdict"] = "PASS"
        rc = 0
    print(json.dumps(summ))
    return rc


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("info")
    pi.add_argument("log")
    pc = sub.add_parser("check")
    for k in ("--log", "--data-img", "--work", "--start-mark", "--end-mark", "--clone-id", "--src-manifest", "--tree"):
        pc.add_argument(k, required=True)
    pc.add_argument("--max-points", type=int, default=300)
    pc.add_argument("--btrfs", default="")
    a = ap.parse_args()
    try:
        sys.exit(info(a.log) if a.cmd == "info" else check(a))
    except (OSError, ValueError, struct.error) as e:
        print(json.dumps({"verdict": "harness", "why": "%s: %s" % (e.__class__.__name__, e)}))
        sys.exit(2)
