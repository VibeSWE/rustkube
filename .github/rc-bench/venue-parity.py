#!/usr/bin/env python3
"""venue-parity.py <k3s rkvenue-out> <rustkube rkvenue-out>: the K3s and RustKube runs of the compared pair must
come from the SAME runner (rc17 bench tail: rc16's pair ran on an Intel/aws and an AMD/azure runner). Refuses
(exit 1, VENUE MISMATCH) unless the host facts, the backing disk and the runner identity recorded by the pair job
all match. Prints one line per checked field."""
import json
import sys
from pathlib import Path

HOST = ("cpu_model", "vcpus", "mem_total_bytes", "kernel", "dmi_product", "arch", "os")


def load(p: Path):
    return json.loads(p.read_text()) if p.is_file() else None


def main(k: str, r: str) -> int:
    kd, rd = Path(k), Path(r)
    bad, rows = [], []

    def check(field, a, b, required=True):
        ok = a == b and (a is not None or not required)
        rows.append(f"{'MATCH' if ok else 'MISMATCH'} {field}: k3s={a!r} rustkube={b!r}")
        if not ok:
            bad.append(field)
    kf, rf = load(kd / "venue-facts.json"), load(rd / "venue-facts.json")
    if kf is None or rf is None:
        print("VENUE MISMATCH: venue-facts.json missing")
        return 1
    for f in HOST:
        check(f"host.{f}", kf.get(f), rf.get(f))
    kp, rp = load(kd.parent / "pair.json"), load(rd.parent / "pair.json")
    check("pair.runner", (kp or {}).get("runner"), (rp or {}).get("runner"))
    check("pair.job", (kp or {}).get("job"), (rp or {}).get("job"))
    kdisk, rdisk = load(kd / "disk-facts.json"), load(rd / "disk-facts.json")
    if kdisk is None and rdisk is None:
        rows.append("NOTE disk-facts.json absent on both (RC tree predates venue disk facts)")
    else:
        kdisk, rdisk = kdisk or {}, rdisk or {}
        check("disk.backing_disk", kdisk.get("backing_disk"), rdisk.get("backing_disk"))
        check("disk.model", (kdisk.get("queue") or {}).get("model"), (rdisk.get("queue") or {}).get("model"), False)
        check("disk.fstype", (kdisk.get("mount") or {}).get("fstype"), (rdisk.get("mount") or {}).get("fstype"))
        for side, d in (("k3s", kdisk), ("rustkube", rdisk)):
            fp, fio = d.get("fsync_probe") or {}, d.get("fio") or {}
            rows.append(f"INFO {side} fsync baseline: probe p50={fp.get('p50_us')}us p99={fp.get('p99_us')}us "
                        f"fio p99={fio.get('fdatasync_p99_us', fio.get('error'))}")
    print("\n".join(rows))
    if bad:
        print(f"VENUE MISMATCH: {', '.join(bad)} - this pair is not a same-venue comparison (never counts)")
        return 1
    print("VENUE PARITY OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
