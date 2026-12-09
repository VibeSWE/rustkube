#!/usr/bin/env python3
"""nightly-analyze.py <outdir> <nightly-dir> <tools-dir> <mode:full|partial> <status:complete|stopped|...>

Reads <outdir>/slices/sNN/junit_01.xml, writes <outdir>/results.json, results.tsv, summary.md,
diff.txt. Compares with the previous FULL complete nightly (or <nightly-dir>/seed-results.tsv) and with
the authoritative ledger: the `status = "pass"` entries of conformance/ledger.toml at the commit under
test (<outdir>/ledger.toml), plus the retired <nightly-dir>/pass-ledger.txt (read only, never written).
A complete, QUALIFYING full run writes <outdir>/ledger-proposed.toml (that ledger with this run's counted
passes flipped to pass, since = <sha8>) for a reviewed commit; `cargo xtask ledger-check` enforces the
monotonic rule on it. QUALIFYING (META QUALIFYING=1) is set by the harness only after the binaries
verified against the policy-18 RC manifest for this commit (`rc.py verify --commit`), which pins the
full release profile (fat LTO, CGU 1): iteration builds (`--profile gate`: no LTO, CGU 16) never qualify (R3).

FAIL CLOSED (policy 19). Every in-scope spec gets exactly one disposition: passed, failed, skipped,
vacuous, multinode, interrupted (its slice/suite was interrupted, timed out, launch-failed or gave up, or
the spec itself was interrupted) or notrun (in scope, no result). In scope = every ledger id for a full
run; for a partial one the ids matching META FOCUS (a nightly-2n.sh --focus run; a focus that does not
compile keeps every id in scope) or else the ids owned by META SLICES; the rest are "unscheduled". A
focus run parses the JUnit of every slice in META SLICES and its scope also takes every id ginkgo
reports a non-skipped result for (ginkgo matches FOCUS against the full container + leaf name, which a
search over the ledger id can miss: such a spec is never "unscheduled", F-055). The run is INCOMPLETE
when the requested status is not "complete", a slice is listed in META INCOMPLETE_SLICES, a slice JUnit
is missing/unparseable or reports a SpecialSuiteFailureReason, a partial run's scope is empty (e.g. a
FOCUS typo that matches nothing: "scope-empty", never a green PASS=0), a QUALIFYING full run has no
pass baseline at all (no ledger.toml pass, no retired pass-ledger, no earlier pass: "baseline-empty",
never a vacuous REGRESSIONS=0), or any in-scope spec is interrupted or notrun. An incomplete run reports no regression count, never updates the ledger and never counts:
  complete:   PASS=<n> RAN=<n> REGRESSIONS=<n> NEW=<n>
  incomplete: INCOMPLETE=<reason> PASS=<n> RAN=<n> INTERRUPTED=<n> NOTRUN=<n>
Rules: the 2 ids in <tools-dir>/multinode.txt count only from a two-node run (META TOPOLOGY two-node);
anywhere else any result of theirs is "multinode", never a pass (R2). Ids in <tools-dir>/vacuous.txt
never count as passes. Ids in <tools-dir>/timing-sensitive.txt count only from a SERIAL pass at DEFAULT
flags (META PROCS=1, empty META E2E_EXTRA_ARGS) on the same commit (R1): a parallel pass is
"timing-parallel" (not a pass, not a regression) unless <nightly-dir>/serial-passes.tsv records a
qualifying serial default-flag pass of it at this SHA; complete qualifying serial runs (full or scoped)
append their timing-sensitive passes there. In conformance/ledger.toml those ids stay "pending" until
such a pass exists (xtask ledger-check allows no "fail" entries). An optional one-line
<nightly-dir>/seed-label.txt names the seed results in the summary."""
import glob, json, os, re, sys, tomllib
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict

if len(sys.argv) < 6 or sys.argv[1] in ("-h", "--help"):
    print(__doc__)
    sys.exit(0 if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help") else 2)
out, nb, tools, mode, status = sys.argv[1:6]
meta = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(out, "META")) if "=" in l)
tests = tomllib.load(open(os.path.join(out, "ledger.toml"), "rb"))["tests"]
ids = [t["id"] for t in tests]
ledger_toml_pass = {t["id"] for t in tests if t.get("status") == "pass"}
rd = lambda p: set(l.strip() for l in open(p) if l.strip()) if os.path.exists(p) else set()
multinode = rd(os.path.join(tools, "multinode.txt"))
timing = rd(os.path.join(tools, "timing-sensitive.txt"))
vacuous = rd(os.path.join(tools, "vacuous.txt"))
owner = {}
for f in glob.glob(os.path.join(tools, "slices", "s??.ids")):
    for l in open(f):
        if l.strip(): owner[l.strip()] = os.path.basename(f)[:-4]

two_node = "two-node" in meta.get("TOPOLOGY", "")
qualifying = meta.get("QUALIFYING") == "1"
serial_default = meta.get("PROCS", "") == "1" and not meta.get("E2E_EXTRA_ARGS", "").strip()
serial_p = os.path.join(nb, "serial-passes.tsv")
serial_ok = set()
if os.path.exists(serial_p):
    for l in open(serial_p):
        f = l.rstrip("\n").split("\t")
        if len(f) >= 2 and f[0] == meta.get("SHA"): serial_ok.add(f[1])
focus_re = None
if mode != "full" and meta.get("FOCUS", "").strip():
    try:
        focus_re = re.compile(meta["FOCUS"].strip())
    except re.error:
        focus_re = re.compile("")  # fail closed: every id stays in scope
if mode == "full":
    in_scope = lambda i: True
elif focus_re is not None:
    in_scope = lambda i: bool(focus_re.search(i))
else:
    picked = set(meta.get("SLICES", "").split())
    in_scope = lambda i: owner.get(i) in picked
if mode == "full":
    scope_slices = sorted(set(owner.values()))
else:
    scope_slices = sorted({owner.get(i, "") for i in ids if in_scope(i)} - {""})
    if focus_re is not None:
        # F-055: ginkgo may run specs the ledger-id search misses; read every listed slice.
        scope_slices = sorted(set(scope_slices) | (set(meta.get("SLICES", "").split()) & set(owner.values())))
bad_slices = {}  # slice -> why it did not finish cleanly
for sl in meta.get("INCOMPLETE_SLICES", "").split():
    bad_slices[sl] = "harness marked incomplete"

res = {}
for sl in scope_slices:
    path = os.path.join(out, "slices", sl, "junit_01.xml")
    if not os.path.exists(path):
        bad_slices.setdefault(sl, "no junit_01.xml")
        continue
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        bad_slices.setdefault(sl, "unparseable junit_01.xml")
        continue
    for p in root.iter("property"):
        if p.get("name") == "SpecialSuiteFailureReason" and (p.get("value") or "").strip():
            bad_slices.setdefault(sl, "suite: " + p.get("value").strip()[:120])
    for tc in root.iter("testcase"):
        name = re.sub(r"^\[It\] ", "", tc.get("name", ""))
        if "[Conformance]" not in name or owner.get(name) != sl:
            continue
        node = tc.find("failure") if tc.find("failure") is not None else tc.find("error")
        if tc.get("status") in ("interrupted", "aborted"):
            st, msg = "interrupted", ((node.get("message") or "") if node is not None else "") or tc.get("status")
        elif node is not None:
            st, msg = "failed", ((node.get("message") or "") + "\n" + (node.text or "")).strip()
        elif tc.find("skipped") is not None or tc.get("status") == "skipped":
            st, msg = "skipped", ""
        else:
            st, msg = "passed", ""
        if st in ("failed", "passed") and name in multinode and not two_node: st = "multinode"
        if st == "passed" and name in timing and not serial_default and name not in serial_ok: st = "timing-parallel"
        if st == "passed" and name in vacuous: st = "vacuous"
        res[name] = {"slice": sl, "status": st, "time": float(tc.get("time") or 0), "message": msg[:4000]}

if focus_re is not None:
    # F-055: a spec ginkgo reports a (non-skipped) result for was selected by FOCUS, whatever the
    # ledger-id search says: it is in scope, so its failure is a regression, never "unscheduled".
    focus_match, reported = in_scope, {i for i, r in res.items() if r["status"] != "skipped"}
    in_scope = lambda i: focus_match(i) or i in reported

rows = []
for i in ids:
    sl = owner.get(i, "")
    r = (res.get(i) if in_scope(i) else None) or \
        {"slice": sl, "status": "notrun" if in_scope(i) else "unscheduled", "time": 0.0, "message": ""}
    # An interrupted suite reports every spec it never reached as skipped: those are not results.
    if sl in bad_slices and r["status"] in ("skipped", "notrun"):
        r = {**r, "status": "interrupted", "message": r["message"] or bad_slices[sl]}
    rows.append({"id": i, **r})
json.dump(rows, open(os.path.join(out, "results.json"), "w"), indent=1)
first = lambda m: (m.splitlines() or [""])[0][:300].replace("\t", " ")
with open(os.path.join(out, "results.tsv"), "w") as fh:
    for r in rows:
        fh.write(f"{r['status']}\t{r['slice']}\t{r['time']:.0f}\t{r['id']}\t{first(r['message'])}\n")

# previous full complete nightly (or seed); META keys: the last occurrence wins
def load_tsv(p):
    d = {}
    for l in open(p):
        f = l.rstrip("\n").split("\t")
        if len(f) >= 4: d[f[3]] = f[0]
    return d
def read_meta(p):
    return dict(l.rstrip("\n").split("=", 1) for l in open(p) if "=" in l)
prev_name, prev = "none", {}
cands = []
for d in glob.glob(os.path.join(nb, "20??-??-??-*")):
    if os.path.abspath(d) == os.path.abspath(out): continue
    m = os.path.join(d, "META")
    if os.path.exists(os.path.join(d, "results.tsv")) and os.path.exists(m):
        pm = read_meta(m)
        if pm.get("MODE") == "full" and pm.get("STATUS") == "complete":
            cands.append(d)
if cands:
    p = sorted(cands)[-1]; prev_name, prev = os.path.basename(p), load_tsv(os.path.join(p, "results.tsv"))
elif os.path.exists(os.path.join(nb, "seed-results.tsv")):
    lp = os.path.join(nb, "seed-label.txt")
    label = open(lp).read().strip() if os.path.exists(lp) else ""
    prev_name, prev = f"seed ({label})" if label else "seed", load_tsv(os.path.join(nb, "seed-results.tsv"))
legacy = rd(os.path.join(nb, "pass-ledger.txt"))  # retired: read only
ledger = ledger_toml_pass | legacy

scoped = [r for r in rows if r["status"] != "unscheduled"]
ran = [r for r in scoped if r["status"] not in ("notrun", "interrupted")]
passed = [r for r in rows if r["status"] == "passed"]
interrupted = [r for r in scoped if r["status"] == "interrupted"]
notrun = [r for r in scoped if r["status"] == "notrun"]
why = []
if status != "complete": why.append(f"status-{status}")
if bad_slices:
    why.append("slices-all" if set(scope_slices) <= set(bad_slices) else "slices-" + ",".join(sorted(bad_slices)))
if mode != "full" and not scoped: why.append("scope-empty")  # F-055: a scope typo is never a green run
if interrupted: why.append(f"interrupted-{len(interrupted)}")
if notrun: why.append(f"notrun-{len(notrun)}")
# A qualifying full run with no pass baseline at all (no ledger.toml pass, no retired pass-ledger, no
# earlier pass) would report a vacuous REGRESSIONS=0 (rc1 47501ab1: 0 on the VM, 23 once the 456-id
# pass-ledger was present): never a green gate data point.
if qualifying and mode == "full" and not ledger and "passed" not in prev.values():
    why.append("baseline-empty")
complete = not why
regress, new = [], []
for r in scoped:  # notrun / interrupted are not passes: a previously passing spec there is a regression
    if r["id"] in multinode and not two_node: continue
    if r["status"] == "timing-parallel": continue  # it passed, but only in parallel: neither pass nor regression
    if r["status"] != "passed" and (prev.get(r["id"]) == "passed" or r["id"] in ledger):
        regress.append(r)
    if r["status"] == "passed" and prev.get(r["id"]) != "passed":
        new.append(r)

with open(os.path.join(out, "diff.txt"), "w") as fh:
    fh.write(f"# vs {prev_name} and ledger.toml ({len(ledger_toml_pass)} pass) + retired pass-ledger ({len(legacy)} ids)\n")
    if not complete:
        fh.write(f"# INCOMPLETE ({'; '.join(why)}): not a ratchet data point; pass -> not pass below is informational\n")
        for sl, w in sorted(bad_slices.items()): fh.write(f"INCOMPLETE_SLICE\t{sl}\t{w}\n")
    for r in regress: fh.write(f"{'REGRESSION' if complete else 'NOT_PASSING_NOW'}\t{r['slice']}\t{r['id']}\t{first(r['message'])}\n")
    for r in new: fh.write(f"NEWLY_PASSING\t{r['slice']}\t{r['id']}\n")

sig = defaultdict(Counter)
for r in rows:
    for s in set(re.findall(r"\[(sig-[a-z-]+)\]", r["id"])):
        sig[s][r["status"]] += 1; sig[s]["total"] += 1
def norm(m):
    m = first(m)
    m = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "<uid>", m)
    m = re.sub(r"\b[a-z0-9-]+-[0-9]{2,}\b", "<name>", m)
    m = re.sub(r"[0-9]+(\.[0-9]+)?", "N", m)
    return m[:160]
clusters = Counter(norm(r["message"]) for r in rows if r["status"] == "failed")

L = []
L.append(f"# Nightly conformance {meta.get('DATE')} @ {meta.get('SHA8')}\n")
total = len(ids)
if not complete:
    L.append(f"**Result: INCOMPLETE ({'; '.join(why)}).** {len(passed)} passes among {len(ran)} specs that ran to a result; "
             f"{len(interrupted)} interrupted; {len(notrun)} not run. Not a ratchet data point; no regression count.\n")
elif mode == "full":
    L.append(f"**Result:** **{len(passed)}/{total}** genuine passes; {len(regress)} regressions; {len(new)} newly passing; status {status}.\n")
else:
    L.append(f"**Result (PARTIAL: slices {meta.get('SLICES')}):** {len(passed)}/{len(ran)} of the specs run; {len(regress)} regressions; {len(new)} newly passing; status {status}. Not a ratchet data point.\n")
L.append("| Item | Value |\n|---|---|")
L.append(f"| Commit | `{meta.get('SHA')}` ({meta.get('REV', '?')} at {meta.get('RESOLVED_AT')}) |")
L.append(f"| Binaries | {meta.get('BINARIES_DESC', 'release, thin LTO, CGU 16, --locked')}; server sha256 `{meta.get('SERVER_SHA','?')[:16]}…` ({meta.get('BUILD','?')}) |")
L.append(f"| Venue | {meta.get('NODE')} ({meta.get('OS','?')}, kernel {meta.get('KERNEL','?')}); {meta.get('VENUE_DESC', 'fresh single-node server per slice; data dir /var/lib/rk-conf/data (root, 0700)')} |")
L.append(f"| Suite | upstream v1.37.3 e2e.test + ginkgo, --procs={meta.get('PROCS', '3')}, kubectl v1.37.3, CNI ptp+portmap v1.9.0, CoreDNS v1.13.1 |")
L.append(f"| Compared with | {prev_name}; ledger.toml {len(ledger_toml_pass)} pass + retired pass-ledger {len(legacy)} ids |")
L.append(f"| Qualifying | {'yes: RC ' + meta.get('RC_ID', '?') + ' (release profile, digests verified)' if qualifying else 'no (no verified RC manifest; iteration run, never updates the ledger or gates)'} |")
L.append(f"| Timing-sensitive | {len(timing)} id(s); {'serial at default flags: passes count' if serial_default else 'parallel or non-default flags: passes count only with a serial pass on this SHA'} |")
L.append(f"| Guard | {meta.get('GUARD_SUMMARY','')} |")
L.append(f"| Wall time | {meta.get('WALL','?')} |\n")
L.append("## Regressions (pass → not pass)\n" if complete else "## Previously passing, not passing in this incomplete run (informational)\n")
L += [f"- `{r['slice']}` {r['id']}: {first(r['message'])[:200]}" for r in regress] or ["- none"]
L.append("\n## Newly passing\n")
L += [f"- `{r['slice']}` {r['id']}" for r in new] or ["- none"]
L.append("\n## Per-SIG\n\n| SIG | Passed | Failed | Multi-node | Interrupted | Not run | Pass rate |\n|---|---:|---:|---:|---:|---:|---:|")
for s in sorted(sig):
    c = sig[s]
    L.append(f"| `{s}` | {c['passed']}/{c['total']} | {c['failed']} | {c['multinode']} | {c['interrupted']} | {c['notrun'] + c['unscheduled']} | {100*c['passed']/c['total']:.1f}% |")
L.append("\n## Failure signatures\n\n| Specs | First failure line (normalized) |\n|---:|---|")
L += [f"| {n} | `{k}` |" for k, n in clusters.most_common(15)]
L.append("\n## Failing specs\n")
L += [f"- `{r['slice']}` {r['id']}: {first(r['message'])[:160]}" for r in rows if r["status"] == "failed"] or ["- none"]
L.append("\n## Slices\n")
L += [f"- {l.strip()}" for l in open(os.path.join(out, "slices.txt"))] if os.path.exists(os.path.join(out, "slices.txt")) else []
L.append(("\nMulti-node specs (counted: two-node venue): " if two_node else "\nMulti-node specs (exempt on a single-node venue): ") + "; ".join(sorted(multinode)))
open(os.path.join(out, "summary.md"), "w").write("\n".join(L) + "\n")

timing_rows = [r for r in rows if r["id"] in timing]
if timing_rows:
    L2 = ["\n## Timing-sensitive specs (R1)\n"]
    L2 += [f"- {r['status']}{' (serial pass on this SHA)' if r['id'] in serial_ok else ''}: {r['id']}" for r in timing_rows]
    open(os.path.join(out, "summary.md"), "a").write("\n".join(L2) + "\n")
if complete and qualifying and serial_default:
    got = [r["id"] for r in timing_rows if r["status"] == "passed" and r["id"] not in serial_ok]
    with open(serial_p, "a") as fh:
        for i in got: fh.write(f"{meta.get('SHA')}\t{i}\t{os.path.basename(os.path.abspath(out))}\n")


def propose_ledger(src, dst, to_pass, since):
    """Copy ledger.toml with the ids in to_pass flipped to status "pass" (since = <since>); fail closed."""
    text = open(src).read()
    parts = re.split(r"(?m)^(?=\[\[tests\]\]\s*$)", text)
    flipped = 0
    for k, part in enumerate(parts):
        if not part.startswith("[[tests]]"): continue
        t = tomllib.loads(part)["tests"][0]
        if t["id"] not in to_pass or t.get("status") == "pass": continue
        part, n = re.subn(r'(?m)^status = "[a-z]+"$', 'status = "pass"', part, count=1)
        if n != 1: raise SystemExit(f"ledger entry without a status line: {t['id']}")
        if "since" not in t:
            part = re.sub(r'(?m)^(status = "pass")$', f'\\1\nsince = "{since}"', part, count=1)
        parts[k] = part; flipped += 1
    new = "".join(parts)
    before = {t["id"]: t.get("status") for t in tomllib.loads(text)["tests"]}
    after = {t["id"]: t.get("status") for t in tomllib.loads(new)["tests"]}
    if list(before) != list(after) or any(v == "pass" and after[i] != "pass" for i, v in before.items()):
        raise SystemExit("ledger proposal would change ids or drop a pass")
    open(dst, "w").write(new)
    return flipped


proposed = 0
if mode == "full" and complete and qualifying:
    proposed = propose_ledger(os.path.join(out, "ledger.toml"), os.path.join(out, "ledger-proposed.toml"),
                              {r["id"] for r in passed}, meta.get("SHA8", ""))
    open(os.path.join(out, "summary.md"), "a").write(
        f"\n## Ledger\n\nledger-proposed.toml flips {proposed} spec(s) to pass (commit it; xtask ledger-check).\n")
if complete:
    print(f"PASS={len(passed)} RAN={len(ran)} REGRESSIONS={len(regress)} NEW={len(new)}"
          + (f" QUALIFYING=1 LEDGER_PROPOSED={proposed}" if qualifying else ""))
else:
    print(f"INCOMPLETE={'+'.join(why)} PASS={len(passed)} RAN={len(ran)} INTERRUPTED={len(interrupted)} NOTRUN={len(notrun)}")
