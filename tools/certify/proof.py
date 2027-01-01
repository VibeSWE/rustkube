#!/usr/bin/env python3
"""Check two serial certified-conformance runs against one frozen RustKube release.

stage validates the release before starting a cluster. check rejects a failed or
partial run before the confirmation job can start. pair independently checks
both reports and emits reviewable RC evidence outside the source checkout.
"""

from __future__ import annotations

import argparse
from collections import Counter
import datetime as dt
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parent
NIGHTLY = TOOLS / "nightly-conformance"
sys.path[:0] = [str(HERE), str(TOOLS / "release-candidate"), str(TOOLS / "release-artifact-qualify"), str(NIGHTLY)]
import certify as c
from certify import sq
import gates
import package_rc
import rc

SUB = Path(c.K8S_MINOR_DIR, "rustkube")
SUITE = {
    "SuiteSucceeded": "true", "DryRun": "false", "ParallelTotal": "1",
    "FocusStrings": r"\[Conformance\]", "SkipStrings": "", "FlakeAttempts": "0",
    "SuiteHasProgrammaticFocus": "false", "LabelFilter": "", "SemVerFilter": "", "FocusFiles": "", "SkipFiles": "",
}


def require(ok, message):
    if not ok:
        raise c.CertifyError(message)


def ledger_ids(ledger: Path) -> set[str]:
    doc = tomllib.loads(ledger.read_text())
    require(doc["kubernetes_version"] == c.K8S_VERSION, "ledger version mismatch")
    require(doc["wire_content_type"] == "application/vnd.kubernetes.protobuf", "expected protobuf")
    ids = {t["id"] for t in doc["tests"]}
    require(len(ids) == len(doc["tests"]) == rc.CONFORMANCE_TOTAL == c.load_product()["conformance_specs"],
            "expected the full ledger with unique test IDs")
    return ids


def check_baseline(candidate: Path) -> None:
    """Never interpret a missing or truncated nightly baseline as zero regressions."""
    rows = [line.split("\t") for line in (candidate / "seed-results.tsv").read_text().splitlines()]
    require(all(len(row) >= 4 and row[0] for row in rows)
            and Counter(row[3] for row in rows) == Counter(ledger_ids(candidate / "ledger.toml"))
            and (candidate / "seed-label.txt").read_text().strip(), "expected a complete full-run baseline")


def candidate_info(candidate: Path, commit: str):
    manifest, digest = rc.load_manifest(candidate / "manifest.json")
    pkg = sq.load_json(candidate / "package.json")
    build = c.read_build(candidate)
    require(commit == manifest["commit"] == build["commit"] == pkg["commit"], "wrong candidate commit")
    require(build["profile"] == "release" and digest == pkg["manifest_sha256"], "wrong release manifest")
    require(pkg["ok"] is True and pkg["rc_id"] == manifest["rc_id"] and manifest["results_file"] == "results.jsonl"
            and pkg["binaries"] == package_rc.binary_digests(manifest)
            and pkg["multicall_aliases"] == sorted(rc.MULTICALL_ALIASES),
            "invalid candidate metadata")
    require(pkg["artifact_digest"] == package_rc.artifact_digest(manifest) == sq.sha256_file(candidate / "SHA256SUMS"),
            "artifact digest mismatch")
    require(set(manifest["binaries"]) == {b[0] for b in rc.SHIPPED_BINARIES}
            and set(manifest["multicall_aliases"]) == set(rc.MULTICALL_ALIASES), "unexpected release layout")
    prefix = f"rustkube-{manifest['rc_id']}"
    require(pkg["tarball_sha256"] == build["tarball_sha256"] == sq.sha256_file(candidate / f"{prefix}.tar.gz"),
            "tarball digest mismatch")
    # The README tells readers to rebuild with this list, so it must be the one that was used.
    order, digest = candidate / c.IDLE_ORDER, build.get("idle_layout_sha256")
    named = f"RUSTKUBE_IDLE_LAYOUT={c.IDLE_ORDER}" in build["command"].split()
    require(order.is_file() == named == (digest is not None), "idle layout list and build record disagree")
    require(digest is None or digest == sq.sha256_file(order), "idle layout list digest mismatch")
    if tag := build.get("release_tag"):
        require(tag == "v" + build["product_version"] and manifest["branch"] == f"refs/tags/{tag}"
                and manifest["rc_id"] == f"{tag.lower()}-x86_64-unknown-linux-gnu", "wrong tagged candidate")
    sbom = candidate / f"{prefix}.cdx.json"
    require(pkg["sbom_sha256"] == sq.sha256_file(sbom), "SBOM digest mismatch")
    doc = sq.load_json(sbom)
    _, problems = package_rc.qa.verify_sbom(doc, pkg["binaries"])
    require(not problems and package_rc.qa.sbom_declared_commits(doc) == [commit], "SBOM identity mismatch")
    require(ledger_ids(candidate / "ledger.toml") == ledger_ids(TOOLS.parent / "conformance/ledger.toml"),
            "candidate and harness disagree on conformance IDs")
    require(not c.product_missing(c.product_fields(c.load_product(), build["product_version"])),
            "incomplete product metadata")
    return manifest, pkg


def stage(candidate: Path, commit: str, out: Path) -> None:
    manifest, pkg = candidate_info(candidate, commit)
    tar = candidate / f"rustkube-{manifest['rc_id']}.tar.gz"
    qa = package_rc.qa
    temp = qa._pin_new_dir(out.parent, "unpack-")
    try:
        root, names = qa.extract_tarball_safely(tar.read_bytes(), temp)
        src = temp.path / root
        require(set(names) == set(sq.REQUIRED_BINS) | {"rk-shadow-mirror", "SHA256SUMS"}, "unexpected tar contents")
        require(sq.sha256_file(src / "SHA256SUMS") == pkg["artifact_digest"], "packaged manifest mismatch")
        rc.verify_bin_dir(candidate / "manifest.json", src, list(sq.REQUIRED_BINS) + ["rk-shadow-mirror"])
        out.mkdir(mode=0o700)
        shutil.copyfile(src / "rustkube", out / "rustkube")
        (out / "rustkube").chmod(0o755)
        rc.make_alias_links(out)
        check = rc.verify_bin_dir(candidate / "manifest.json", out, sq.REQUIRED_BINS)
        sums = "".join(f"{check['binaries'][name]['sha256']}  {name}\n" for name in sq.REQUIRED_BINS)
        (out / "SHA256SUMS").write_text(sums)
        (out / "SHA256SUMS").chmod(0o644)
        print(f"Verified {commit}, rustkube sha256 {manifest['binaries']['rustkube']['sha256']}")
    finally:
        temp.close()
        shutil.rmtree(temp.path)


def check_suite(xml: bytes, log: str, ids: set[str], report: dict) -> tuple[str, dt.datetime, dt.timedelta]:
    """Ginkgo reports thousands of unrelated skips. Only ledger IDs must all pass."""
    junit = sq.parse_junit(xml, "junit_01.xml")
    summary = sq.summarize_junit([junit])
    # A failed test also sets SuiteSucceeded=false. Report its identity before
    # the generic suite marker, without dumping potentially private log text.
    if summary["failed"]:
        names = [case["name"] for case in summary["failed_tests"][:8]]
        raise c.CertifyError(f"{summary['failed']} failed test(s), first names: {names}")
    require(not summary["suite_failures"], "Ginkgo suite reported failures")
    require(not summary["suite_markers"], f"invalid Ginkgo suite: {summary['suite_markers']}")
    require(len(junit["suites"]) == 1, "expected exactly one Ginkgo suite")
    suite = next(ET.fromstring(xml).iter("testsuite"))
    props = sq._properties(suite)
    for name, expected in SUITE.items():
        values = [v for k, v in props if k == name]
        require(values == [expected], f"expected {name}={expected!r}, got {values!r}")
    require(suite.get("name") == "Kubernetes e2e suite"
            and int(suite.attrib["tests"]) == summary["total"] and int(suite.attrib["skipped"]) == summary["skipped"],
            "inconsistent Ginkgo suite counts")
    # Sonobuoy includes lifecycle nodes. Compare its counts to all cases, then count only ledger tests below.
    require(report["status"] == "passed" and all(report[k] == summary[k] for k in ("passed", "failed", "total", "skipped")),
            "Sonobuoy e2e plugin disagrees with JUnit")
    actual = Counter()
    for case in junit["cases"]:
        if case["suite_node"]:
            continue
        if case["conformance"]:
            require(case["status"] == "passed", f"{case['status']}: {case['name']}")
            actual[case["name"].removeprefix("[It] ")] += 1
        else:
            require(case["status"] == "skipped", f"unexpected extra test: {case['name']}")
    expected = Counter(ids)
    require(actual == expected, f"missing {list(expected - actual)[:4]}, extra or duplicate {list(actual - expected)[:4]}")
    runs = re.findall(r'\bStarting e2e run "([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})" on Ginkgo node 1\b', log)
    require(len(runs) == 1, "expected a unique upstream e2e run ID")
    require(re.findall(r"Ran (\d+) of \d+ Specs", log) == [str(len(ids))] and "FAIL!" not in log
            and f"SUCCESS! -- {len(ids)} Passed | 0 Failed | 0 Pending |" in log, "e2e.log disagrees with JUnit")
    # The upstream Linux conformance image writes a UTC timestamp without a timezone.
    started = dt.datetime.fromisoformat(suite.attrib["timestamp"])
    if started.tzinfo is None:
        started = started.replace(tzinfo=dt.timezone.utc)
    return runs[0], started, dt.timedelta(seconds=float(suite.attrib["time"]))


def check_run(candidate: Path, commit: str, run: Path) -> dict:
    manifest, pkg = candidate_info(candidate, commit)
    require((run / "SHA256SUMS").read_text() == c.checksums(run), f"{run}: evidence checksums differ")
    prov = sq.load_json(run / "provenance.json")
    require(prov["commit"] == commit and prov["manifest_sha256"] == pkg["manifest_sha256"]
            and prov["build"] == c.read_build(candidate), "wrong run provenance")
    expected = {name: manifest["binaries"]["rustkube"]["sha256"] for name in sq.REQUIRED_BINS}
    require(prov["binaries"] == expected, "run used different binaries")
    for role in ("server", "agent"):
        lines = (run / f"{role}.sha256").read_text().splitlines()
        require(sorted(lines) == sorted(f"{sha}  {name}" for name, sha in expected.items()),
                f"{role} binary measurements disagree with the release")
    versions = sq.load_json(sq.VERSIONS_FILE)
    require(versions.get("kubernetes_version") == c.K8S_VERSION, "pinned Kubernetes version mismatch")
    images = sq.image_pins(versions)
    require(prov["images"] == images and prov["commands"]["sonobuoy_run"] == c.sonobuoy_run_argv(images),
            "expected unmodified certified-conformance with pinned images")
    for pin in (sq.sonobuoy_pin(versions, "linux/amd64"),
                sq.kubectl_pin(versions, sq.load_json(sq.SKEW_VERSIONS), "linux/amd64")):
        require(prov["tools"][pin.name]["binary_sha256"] == pin.binary_sha256, f"wrong {pin.name} digest")
    require(prov["sonobuoy_run_exit"] == 0 and prov["status"] == "complete", "Sonobuoy did not finish cleanly")
    require(re.fullmatch(r"[0-9a-f]{64}", prov["results_tarball_sha256"]), "missing results archive digest")
    require(re.fullmatch(r"[0-9a-f]{40}", prov["harness_commit"]) and
            prov["harness_files"] == {n: sq.sha256_file(HERE / n) for n in c.RUNNER_FILES},
            "use the harness that performed the run")
    server = sq.verify_server_identity(prov["server"], allow_control=False)
    require(server["serverVersion"]["gitVersion"] == c.K8S_VERSION, "wrong server version")
    plan = sq.load_json(run / "evidence/cluster-plan.json")
    cluster = plan["run_id"]
    require(re.fullmatch("[a-z0-9]{8}", cluster), "invalid cluster ID")
    for key, binary in (("server_argv", "rustkube-server-single"), ("agent_argv", "rustkube"),
                        ("rt_argv", "rustkube-anchor")):
        require(plan[key] and plan[key][0] == f"/opt/rk-cert-{commit[:8]}/bin/{binary}",
                f"unexpected {key} in cluster plan")
    nodes = prov["nodes"]
    require(not sq.judge_cluster(nodes, 2) and len(nodes["nodes"]) == 2
            and {n["name"] for n in nodes["nodes"] if n["ready"] and not n["taints"]}
            == {f"rk2n-{cluster}-cp", f"rk2n-{cluster}-wk"}, "expected two Ready untainted nodes on this cluster")
    report = sq.parse_results_report((run / "evidence/sonobuoy-results-e2e.txt").read_text())["e2e"]
    sub = run / SUB
    require(sorted(f.name for f in sub.iterdir()) == sorted(c.SUBMISSION_FILES), "wrong CNCF submission layout")
    prod = c.product_fields(c.load_product(), prov["build"]["product_version"])
    require(prov["product"] == prod and (sub / "PRODUCT.yaml").read_text() == c.render_product_yaml(prod)
            and (sub / "README.md").read_text() == c.render_readme(prov, plan), "incorrect submission metadata")
    junit = sub / "junit_01.xml"
    run_id, started, duration = check_suite(junit.read_bytes(), (sub / "e2e.log").read_text(),
                                            ledger_ids(candidate / "ledger.toml"), report)
    require(dt.datetime.fromisoformat(prov["started"]) <= started < started + duration
            <= dt.datetime.fromisoformat(prov["finished"]) + dt.timedelta(seconds=1), "JUnit outside run interval")
    print(f"PASS {rc.CONFORMANCE_TOTAL}/{rc.CONFORMANCE_TOTAL} serial, cluster {cluster}, e2e {run_id}")
    return {
        "cluster": cluster, "e2e_run": run_id, "junit_sha256": sq.sha256_file(junit),
        "seconds": duration.total_seconds(),
        "evidence_sha256": sq.sha256_file(run / "SHA256SUMS"),
        **{k: prov[k] for k in ("started", "finished", "github", "harness_commit", "harness_modified",
                                "harness_files", "results_tarball_sha256")},
    }


def analyze(candidate: Path, run: Path, info: dict, work: Path) -> None:
    """Feed the actual JUnit through the same analyzer and gates as nightly-2n.sh."""
    manifest, digest = rc.load_manifest(work / "manifest.json")
    sha = manifest["commit"]
    out = work / run.name
    out.mkdir()
    shutil.copyfile(candidate / "ledger.toml", out / "ledger.toml")
    date = info["finished"][:10]
    meta = {
        "DATE": date, "SHA": sha, "SHA8": sha[:8], "MODE": "full", "STATUS": "complete",
        "PROCS": 1, "E2E_EXTRA_ARGS": "", "TOPOLOGY": "two-node", "NODE": info["cluster"],
        "VENUE_DESC": "fresh two-node Sonobuoy certified-conformance cluster",
        "BINARIES_DESC": "release (fat LTO, CGU 1)", "BUILD": manifest["rc_id"],
        "SERVER_SHA": manifest["binaries"]["rustkube"]["sha256"], "RC_ID": manifest["rc_id"],
        "MANIFEST_SHA256": digest, "QUALIFYING": 1, "E2E_RUN_ID": info["e2e_run"],
        "JUNIT_SHA256": info["junit_sha256"],
    }
    (out / "META").write_text("".join(f"{k}={v}\n" for k, v in meta.items()))
    shutil.copyfile(run / "server.sha256", out / "SHA256SUMS")
    # The analyzer selects each slice's IDs from one unmodified suite report.
    for ids in (NIGHTLY / "slices").glob("s??.ids"):
        sl = out / "slices" / ids.stem
        sl.mkdir(parents=True)
        (sl / "junit_01.xml").symlink_to((run / SUB / "junit_01.xml").resolve())
    analysis = subprocess.check_output(
        [sys.executable, "-IB", NIGHTLY / "nightly-analyze.py", out, work, NIGHTLY, "full", "complete"],
        text=True,
    ).strip()
    shutil.rmtree(out / "slices")
    require(analysis.startswith("PASS=") and (out / "ledger-proposed.toml").is_file(), analysis)
    result = package_rc.emit_conformance(work / "manifest.json", out)
    require(result["result"] == "pass" and result["regressions"] == 0, f"{run.name}: {analysis}")
    c.save_json(out / "conformance.json", result)
    for gate in ("conformance-70-run", "conformance-100-run"):
        rc.record_gate_result(work / "manifest.json", gate, "PASS", f"{run.name}/conformance.json",
                              verified_binaries=result["verified_binaries"], date_utc=info["finished"],
                              notes=f"{analysis}, e2e {info['e2e_run']}")
    new = sum(line.startswith("NEWLY_PASSING\t") for line in (out / "diff.txt").read_text().splitlines())
    with (work / "ratchet.log").open("a") as f:
        f.write(f"{date}\t{sha[:8]}\t{result['passed']}/{result['total']}\tregressions=0\tnew={new}"
                f"\tmode=full\tstatus=complete\tdir={run.name}\tqualifying=1\n")
    # Keep the exact serial-only observations visible to reviewers.
    timing = {s.strip() for s in (NIGHTLY / "timing-sensitive.txt").read_text().splitlines()
              if s.strip() and not s.startswith("#")}
    cases = [r for r in json.loads((out / "results.json").read_text()) if r["id"] in timing]
    require({r["id"] for r in cases if r["status"] == "passed"} == timing, "missing serial-only evidence")
    info.update(passed=result["passed"], regressions=result["regressions"], ginkgo_workers=1, timing_sensitive=cases)
    for case in cases:
        print(f"{run.name} PASS ({case['time']:.1f}s) {case['id']}")
    # Compare the confirmation to the first run without borrowing results from the seed.
    shutil.copyfile(out / "results.tsv", work / "seed-results.tsv")
    (work / "seed-label.txt").write_text(run.name + "\n")


def pair(root: Path, commit: str, work: Path) -> None:
    candidate = root / "candidate"
    manifest, pkg = candidate_info(candidate, commit)
    check_baseline(candidate)
    with tempfile.TemporaryDirectory() as temp:
        stage(candidate, commit, Path(temp) / "bin")
    runs = [root / "first", root / "second"]
    first, second = [check_run(candidate, commit, run) for run in runs]
    for key in ("cluster", "e2e_run", "junit_sha256", "results_tarball_sha256"):
        require(first[key] != second[key], f"repeated evidence: {key}")
    for key in ("harness_commit", "harness_modified", "harness_files", "github"):
        require(first[key] == second[key], f"different {key} across the pair")
    require(dt.datetime.fromisoformat(first["finished"]) <= dt.datetime.fromisoformat(second["started"]),
            "runs overlap or are out of order")

    for name in ("manifest.json", "seed-results.tsv", "seed-label.txt"):
        shutil.copyfile(candidate / name, work / name)
    analyze(candidate, runs[0], first, work)
    analyze(candidate, runs[1], second, work)
    for name in ("seed-results.tsv", "seed-label.txt"):
        (work / name).unlink()
    counts = rc.rc_status(work / "manifest.json")["gates"]
    for gate in ("conformance-70", "conformance-100"):
        require(counts[gate]["qualified"] and counts[gate]["counting_passes"] == 2, f"{gate} did not qualify")
    verdict = gates.evaluate(gates.load_runs(work))
    require(verdict == ("READY", "READY"), str(verdict))
    gates.main(["gates.py", str(work)])
    proposed = (work / "second/ledger-proposed.toml").read_bytes()
    require(proposed == (work / "first/ledger-proposed.toml").read_bytes(), "ledger proposals disagree")
    require(all(t["status"] == "pass" for t in tomllib.loads(proposed.decode())["tests"]), "ledger incomplete")
    (work / "ledger-proposed.toml").write_bytes(proposed)
    c.save_json(work / "proof.json", {
        "commit": commit, "rc_id": manifest["rc_id"], "kubernetes_version": c.K8S_VERSION,
        "manifest_sha256": pkg["manifest_sha256"], "artifact_digest": pkg["artifact_digest"],
        "manifest_file_sha256": sq.sha256_file(candidate / "manifest.json"),
        "baseline_sha256": sq.sha256_file(candidate / "seed-results.tsv"),
        "baseline": (candidate / "seed-label.txt").read_text().strip(),
        "tarball_sha256": pkg["tarball_sha256"], "rustkube_sha256": manifest["binaries"]["rustkube"]["sha256"],
        "conformance-100": "READY", "passed_per_run": rc.CONFORMANCE_TOTAL, "runs": [first, second],
    })
    (work / "SHA256SUMS").write_text(c.checksums(work))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("stage", "check", "pair", "verify"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--commit", required=True, help="expected full candidate commit")
        if name in ("stage", "check"):
            cmd.add_argument("--candidate", required=True, type=Path)
            cmd.add_argument("--out" if name == "stage" else "--run", required=True, type=Path)
        else:
            cmd.add_argument("root", type=Path, help="contains candidate/, first/, second/ and (verify) qualification/")
    a = parser.parse_args()
    try:
        if a.command == "stage":
            check_baseline(a.candidate)
            stage(a.candidate, a.commit, a.out)
        elif a.command == "check":
            check_baseline(a.candidate)
            check_run(a.candidate, a.commit, a.run)
        else:
            dest = a.root / "qualification"
            # Only expose a proposed ledger after the entire pair qualified.
            with tempfile.TemporaryDirectory(dir=a.root if a.command == "pair" else None) as temp:
                work = Path(temp)
                pair(a.root, a.commit, work)
                if a.command == "pair":
                    require(not dest.exists(), "qualification already exists, use verify")
                    work.rename(dest)
                else:
                    require((dest / "SHA256SUMS").read_text() == c.checksums(dest) == c.checksums(work),
                            "qualification differs from the verified reports")
            print(f"Verified two serial {rc.CONFORMANCE_TOTAL}/{rc.CONFORMANCE_TOTAL} passes for {a.commit}")
    except (c.CertifyError, sq.GateError, rc.RcError, package_rc.PackageError, package_rc.qa.TarballError,
            OSError, KeyError, TypeError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        print(f"Conformance proof refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
