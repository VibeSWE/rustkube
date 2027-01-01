#!/usr/bin/env python3
"""Bind a verified serial pair to the files going into a tagged GitHub release."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from proof import SUB, TOOLS, c, package_rc, rc, require, sq

AMD64 = "x86_64-unknown-linux-gnu"
REQUIRED = (AMD64, "aarch64-unknown-linux-gnu")
OPTIONAL = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
FILES = {"rc-manifest.json": "manifest.json", "package.json": "package.json", "SHA256SUMS": "SHA256SUMS"}


def check_public_files(root: Path, prefix: str) -> None:
    """Never publish incidental files such as cluster dumps alongside the proof."""
    candidate = {"ledger.toml", "BUILDINFO.txt", "seed-label.txt", "seed-results.tsv",
                 f"{prefix}.tar.gz", f"{prefix}.cdx.json", *FILES.values()}
    if "idle_layout_sha256" in c.read_build(root / "candidate"):  # proof.py checks the digest
        candidate.add(c.IDLE_ORDER)
    report = {"agent.sha256", "server.sha256", "provenance.json", "SHA256SUMS",
              "evidence/cluster-plan.json", "evidence/coredns.json", "evidence/sonobuoy-results-e2e.txt",
              *((SUB / f).as_posix() for f in c.SUBMISSION_FILES)}
    # The qualification directory is reproduced byte for byte by proof.py verify.
    for folder, allowed in (("candidate", candidate), ("first", report), ("second", report)):
        base = root / folder
        paths = {f.relative_to(base).as_posix() for f in base.rglob("*") if f.is_file()}
        require(paths == allowed, f"unexpected public proof layout in {folder}: {paths ^ allowed}")


def check_files(root: Path, dist: Path, tag: str, commit: str) -> str:
    """Refuse stale artifacts, incomplete build matrices and proofs from a different tag or harness."""
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?", tag), "invalid release tag")
    proof = sq.load_json(root / "qualification/proof.json")
    candidate = root / "candidate"
    require(proof["commit"] == commit and proof["rc_id"] == f"{tag.lower()}-{AMD64}"
            and c.read_build(candidate).get("release_tag") == tag, "unexpected tagged candidate")
    require(all(run["harness_commit"] == commit and run["harness_modified"] is False
                for run in proof["runs"]), "release harness must match the tag")
    check_public_files(root, f"rustkube-{proof['rc_id']}")
    expected = set()
    for target in REQUIRED + OPTIONAL:
        rid = f"{tag.lower()}-{target}"
        prefix = f"rustkube-{rid}"
        report = dist / f"{prefix}.qualify.json"
        if target in OPTIONAL and not report.exists():
            continue
        require(report.is_file(), f"missing qualification for {target}")
        expected.add(report)
        q = sq.load_json(report)
        pkg = sq.load_json(dist / f"{prefix}.package.json")
        manifest, digest = rc.load_manifest(dist / f"{prefix}.rc-manifest.json")
        require(q["verdict"] in ("PASS", "PARTIAL-PASS") and not q["failures"] and pkg["ok"] is True
                and q["rc"]["rc_id"] == pkg["rc_id"] == manifest["rc_id"] == rid
                and q["rc"]["commit"] == pkg["commit"] == manifest["commit"] == commit
                and manifest["branch"] == f"refs/tags/{tag}"
                and q["rc"]["manifest_sha256"] == pkg["manifest_sha256"] == digest
                and q["artifact_digest"] == pkg["artifact_digest"] == package_rc.artifact_digest(manifest),
                f"qualification mismatch for {target}")
        checksums = {"tar.gz": pkg["tarball_sha256"], "cdx.json": pkg["sbom_sha256"],
                     "SHA256SUMS": pkg["artifact_digest"]}
        for ext in ("tar.gz", "cdx.json", *FILES):
            asset = dist / f"{prefix}.{ext}"
            expected.add(asset)
            sha = sq.sha256_file(asset)
            if ext in checksums:
                require(sha == checksums[ext], f"corrupt {asset.name}")
            if target == AMD64:
                require(sha == sq.sha256_file(candidate / FILES.get(ext, asset.name)),
                        f"{asset.name} differs from the serial proof")
    require(set(dist.iterdir()) == expected, "unexpected release files")
    return f"rustkube-{proof['rc_id']}"


def bind_evidence(root: Path, dist: Path, prefix: str) -> None:
    """Let the normal qualifier decide which gates remain after adding conformance."""
    digest = sq.load_json(root / "qualification/proof.json")["artifact_digest"]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        # The qualifier records a result next to the manifest. Keep the proof immutable.
        manifest = work / "manifest.json"
        shutil.copyfile(root / "candidate/manifest.json", manifest)
        report = work / "report.json"
        run = subprocess.run([
            TOOLS / "release-artifact-qualify/run.sh",
            "--tarball", dist / f"{prefix}.tar.gz", "--sbom", dist / f"{prefix}.cdx.json",
            "--rc", manifest, "--expect-artifact-digest", digest,
            "--conformance-evidence", root / "qualification/second/conformance.json",
            "--report-out", report, "--work-dir", work,
        ])
        q = sq.load_json(report)
        require((run.returncode, q["verdict"]) in ((0, "PASS"), (1, "PARTIAL-PASS"))
                and q["artifact_digest"] == digest and not q["failures"]
                and q["gates"]["evidence"]["items"]["conformance"]["status"] == "pass"
                and "conformance" not in q["missing_evidence"], "conformance evidence did not qualify")
        shutil.copyfile(report, dist / f"{prefix}.qualify.json")


def assemble(root: Path, dist: Path, tag: str) -> None:
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=HERE, text=True).strip()
    subprocess.run([sys.executable, "-IB", HERE / "proof.py", "verify", "--commit", commit, root], check=True)
    prefix = check_files(root, dist, tag, commit)
    bind_evidence(root, dist, prefix)
    with zipfile.ZipFile(dist / f"rustkube-{tag}-conformance.zip", "x", zipfile.ZIP_DEFLATED) as archive:
        for folder in ("candidate", "first", "second", "qualification"):
            for path in sorted((root / folder).rglob("*")):
                require(not path.is_symlink(), f"unexpected link in proof: {path}")
                if path.is_file():
                    archive.write(path, path.relative_to(root))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: release.py TAG PROOF_DIR DIST_DIR")
    try:
        assemble(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[1])
    except (c.CertifyError, sq.GateError, rc.RcError, OSError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Refusing release: {exc}")
