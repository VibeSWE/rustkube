#!/usr/bin/env python3
"""gates.py <nightly-dir> [<summary file to append>] : evaluate the clock-based gates from ratchet.log.

Only `mode=full status=complete qualifying=1` lines count (policy 19: a run is qualifying only when its
binaries verified against the policy-18 RC manifest for that commit; older lines without the field
never count).
  conformance-70 : the last 2 consecutive full nightlies both have regressions=0 (and pass >= 324/462).
  conformance-100: the last 2 consecutive full runs are on the SAME build (sha8) and both are 462/462.
Writes <nightly-dir>/gates.txt, appends a "Gates" section to the summary, prints one line."""
import os
import sys

TOTAL = 462
MIN_70 = 324


def load_runs(nb):
    runs = []
    p = os.path.join(nb, "ratchet.log")
    if not os.path.exists(p):
        return runs
    for l in open(p):
        f = l.rstrip("\n").split("\t")
        if len(f) < 9 or f[5] != "mode=full" or f[6] != "status=complete" or f[8] != "qualifying=1":
            continue
        try:
            passed = int(f[2].split("/")[0])
            reg = int(f[3].split("=")[1])
        except (ValueError, IndexError):
            continue
        runs.append({"date": f[0], "sha": f[1], "pass": passed, "reg": reg,
                     "dir": f[7].split("=", 1)[1] if len(f) > 7 else ""})
    return runs


def evaluate(runs):
    last2 = runs[-2:]
    g70 = len(last2) == 2 and all(r["reg"] == 0 and r["pass"] >= MIN_70 for r in last2)
    g100 = len(last2) == 2 and last2[0]["sha"] == last2[1]["sha"] and all(r["pass"] == TOTAL for r in last2)
    why70 = "READY" if g70 else f"not yet ({len(runs)} full run(s); need the last 2 with regressions=0, pass>={MIN_70})"
    if g100:
        why100 = "READY"
    elif runs and runs[-1]["pass"] == TOTAL:
        why100 = f"1 of 2: confirm with a second full run on {runs[-1]['sha']} (nightly.sh --sha {runs[-1]['sha']})"
    else:
        best = max((r["pass"] for r in runs), default=0)
        latest = runs[-1]["pass"] if runs else 0
        why100 = (f"not yet (latest full run {latest}/{TOTAL}, best {best}/{TOTAL}; "
                  "needs 2 consecutive 462/462 full runs on the same build")
        if best < TOTAL:
            why100 += "; 462 needs the 2 multi-node specs, impossible on a single-node venue until a multi-node venue exists"
        why100 += ")"
    return why70, why100


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0 if len(argv) >= 2 else 2
    nb = argv[1]
    runs = load_runs(nb)
    why70, why100 = evaluate(runs)
    line = f"conformance-70: {why70} | conformance-100: {why100}"
    hist = "\n".join(f"  {r['date']} {r['sha']} {r['pass']}/{TOTAL} regressions={r['reg']}" for r in runs[-5:])
    with open(os.path.join(nb, "gates.txt"), "w") as fh:
        fh.write(line + "\nlast full runs:\n" + hist + "\n")
    if len(argv) > 2 and os.path.exists(argv[2]):
        with open(argv[2], "a") as fh:
            fh.write(f"\n## Gates (after this run)\n\n- conformance-70: {why70}\n- conformance-100: {why100}\n")
    print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
