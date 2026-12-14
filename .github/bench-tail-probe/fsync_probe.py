#!/usr/bin/env python3
"""Disk durability-latency probe (bench-tail investigation, scratch branch only, never merged).

Modes (all run against DIR, which must be on the filesystem the venue nodes use):
  bench   <dir> <out.json> [secs]   each pattern x concurrency {1,3} for `secs`, latency percentiles (us)
  sample  <dir> <out.tsv>           forever: one etcd-style 4 KiB append+fdatasync every 100 ms, `ts_unix lat_us`

Patterns (one "op" = what one durable commit costs):
  etcd_wal      buffered 4 KiB append into a preallocated (fallocate) file + fdatasync  (etcd WAL)
  rk_wal        O_DIRECT 4 KiB write + RWF_DSYNC into a fallocated (unwritten) file     (rk-wal direct+rwf_dsync)
  rk_sidecar    create tmp O_EXCL, write 64 B, fsync, rename over target, fsync(dir)    (HA "HL" sidecar publish)
  rk_markslot   in-place 64 B pwrite into a preallocated file + fdatasync               (design-C mark slot)
  rk_ha_batch   rk_wal then rk_sidecar, serially                                         (one HA batch today)
  rk_ha_markc   rk_wal then rk_markslot, serially                                        (one HA batch, design C)
"""
import json
import mmap
import multiprocessing as mp
import os
import sys
import time

BLK = 4096
SEG = 64 << 20


def _pct(xs, q):
    if not xs:
        return None
    i = min(len(xs) - 1, max(0, int(round(q * (len(xs) - 1)))))
    return xs[i]


class Etcd:
    def __init__(self, d, k):
        self.p = os.path.join(d, f"etcd-{k}.wal")
        self.fd = os.open(self.p, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
        os.posix_fallocate(self.fd, 0, SEG)
        os.fsync(self.fd)
        self.off = 0
        self.buf = b"e" * BLK

    def op(self):
        os.pwrite(self.fd, self.buf, self.off)
        os.fdatasync(self.fd)
        self.off = (self.off + BLK) % SEG


class RkWal:
    def __init__(self, d, k):
        self.p = os.path.join(d, f"rk-{k}.wal")
        self.fd = os.open(self.p, os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_DIRECT, 0o600)
        os.posix_fallocate(self.fd, 0, SEG)
        os.fsync(self.fd)
        self.off = 0
        self.m = mmap.mmap(-1, BLK)
        self.m.write(b"r" * BLK)

    def op(self):
        os.pwritev(self.fd, [self.m], self.off, os.RWF_DSYNC)
        self.off = (self.off + BLK) % SEG


class Sidecar:
    def __init__(self, d, k):
        self.dir = os.path.join(d, f"side-{k}")
        os.makedirs(self.dir, exist_ok=True)
        self.dfd = os.open(self.dir, os.O_RDONLY | os.O_DIRECTORY)
        self.buf = b"s" * 64

    def op(self):
        fd = os.open("hs.tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self.dfd)
        os.write(fd, self.buf)
        os.fsync(fd)
        os.close(fd)
        os.rename("hs.tmp", "hs.chk", src_dir_fd=self.dfd, dst_dir_fd=self.dfd)
        os.fsync(self.dfd)


class Mark:
    def __init__(self, d, k):
        self.p = os.path.join(d, f"mark-{k}")
        self.fd = os.open(self.p, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
        os.posix_fallocate(self.fd, 0, BLK)
        os.fsync(self.fd)
        self.g = 0

    def op(self):
        self.g += 1
        os.pwrite(self.fd, b"m" * 64, (self.g % 2) * 64)
        os.fdatasync(self.fd)


class Both:
    def __init__(self, a, b):
        self.a, self.b = a, b

    def op(self):
        self.a.op()
        self.b.op()


def make(pat, d, k):
    if pat == "etcd_wal":
        return Etcd(d, k)
    if pat == "rk_wal":
        return RkWal(d, k)
    if pat == "rk_sidecar":
        return Sidecar(d, k)
    if pat == "rk_markslot":
        return Mark(d, k)
    if pat == "rk_ha_batch":
        return Both(RkWal(d, k), Sidecar(d, k))
    if pat == "rk_ha_markc":
        return Both(RkWal(d, k), Mark(d, k))
    raise SystemExit(f"bad pattern {pat}")


def worker(pat, d, k, secs, q):
    w = make(pat, d, k)
    lat = []
    end = time.monotonic() + secs
    while time.monotonic() < end:
        t = time.perf_counter_ns()
        w.op()
        lat.append((time.perf_counter_ns() - t) // 1000)
    q.put(lat)


def bench(d, out, secs):
    os.makedirs(d, exist_ok=True)
    res = {"dir": d, "secs_per_case": secs, "cases": []}
    for pat in ("etcd_wal", "rk_wal", "rk_sidecar", "rk_markslot", "rk_ha_batch", "rk_ha_markc"):
        for conc in (1, 3):
            q = mp.Queue()
            ps = [mp.Process(target=worker, args=(pat, d, f"{pat}-{i}", secs, q)) for i in range(conc)]
            for p in ps:
                p.start()
            lat = []
            for _ in ps:
                lat.extend(q.get())
            for p in ps:
                p.join()
            lat.sort()
            case = {"pattern": pat, "concurrency": conc, "ops": len(lat),
                    "ops_per_sec": round(len(lat) / secs, 1)}
            for name, qq in (("p50", .5), ("p90", .9), ("p99", .99), ("p999", .999)):
                case[f"{name}_us"] = _pct(lat, qq)
            case["max_us"] = lat[-1] if lat else None
            case["gt_5ms"] = sum(1 for x in lat if x > 5000)
            case["gt_50ms"] = sum(1 for x in lat if x > 50000)
            case["gt_200ms"] = sum(1 for x in lat if x > 200000)
            res["cases"].append(case)
            print(json.dumps(case), flush=True)
    with open(out, "w") as f:
        json.dump(res, f, indent=1)


def sample(d, out):
    os.makedirs(d, exist_ok=True)
    w = Etcd(d, "sampler")
    with open(out, "a", buffering=1) as f:
        while True:
            t = time.perf_counter_ns()
            w.op()
            f.write(f"{time.time():.3f}\t{(time.perf_counter_ns() - t) // 1000}\n")
            time.sleep(0.1)


if __name__ == "__main__":
    if sys.argv[1] == "bench":
        bench(sys.argv[2], sys.argv[3], float(sys.argv[4]) if len(sys.argv) > 4 else 30.0)
    elif sys.argv[1] == "sample":
        sample(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit(__doc__)
