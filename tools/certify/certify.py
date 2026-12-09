#!/usr/bin/env python3
"""CNCF certified-conformance run of RustKube, the official way, packaged as a
cncf/k8s-conformance submission plus the evidence needed to check and
reproduce it.

    certify.py run     --kubeconfig KC --out DIR --commit SHA --bin-dir D --product-version V
                       [--expect-nodes 2] [--wait-minutes 330] [--cluster-plan F] [--cluster-report F]
                       [--coredns F] [--venue TEXT] [--skip-preflight]
    certify.py package --results TARBALL --out DIR ...same metadata flags...   (re-package offline)
    certify.py verify  DIR                                                     (anyone, offline)

The official way (cncf/k8s-conformance `instructions.md`): UNMODIFIED Sonobuoy
runs `sonobuoy run --mode=certified-conformance`, which runs every
`[Conformance]` spec of the upstream conformance image with no skips, and the
submission is the run's own `plugins/e2e/results/global/{e2e.log,junit_01.xml}`
plus `PRODUCT.yaml` and a `README.md` that says how to reproduce the cluster and
the run. Nothing here filters, re-runs or edits a result.

Pins come from `tools/sonobuoy-quick/versions.json` (the Sonobuoy release
archive + binary SHA-256, digest-pinned conformance / Sonobuoy / systemd-logs
images) and `tools/kubectl-skew-harness/versions.json` (kubectl); each binary
is re-hashed in a private stage directory before it runs (helpers shared with
tools/sonobuoy-quick). Product fields come from `product.json` next to this
file; an empty required field leaves `ready_to_submit: false` and names it.

`run` refuses a cluster that already has a `sonobuoy` namespace, a server that
is not RustKube, or a node count other than `--expect-nodes`. It always runs
`sonobuoy delete --all` at the end (the cluster is a dedicated certify cluster,
never a shared one; tools/certify/certify-2n.sh builds and tears it down).

Output layout (`--out`):
  v1.37/rustkube/{PRODUCT.yaml,README.md,e2e.log,junit_01.xml}   the submission, as CNCF wants it
  evidence/sonobuoy-results.tar.gz   the full `sonobuoy retrieve` tarball
  evidence/*                         status, results report, commands, cluster plan / report, nodes, version
  provenance.json                    commit, binary + tool + image digests, venue, times, exact argv
  verdict.json                       PASS/FAIL with counts and reasons; ready_to_submit + what is missing
  SHA256SUMS                         every file above (relative paths), checked by `verify`

The submission's e2e.log and junit_01.xml must be byte-identical to the
tarball's members; `verify` re-checks that, every digest and the verdict, so a
downloaded artifact can be checked without trusting the run that made it.

Verdict PASS needs ALL of: the Sonobuoy e2e plugin reports `passed` with 0
failed; the JUnit holds no Ginkgo suite-failure / dry-run marker, 0 failed
specs, and exactly `conformance_specs` (product.json; 462 for v1.37) passed
`[Conformance]` specs and nothing else ran; e2e.log reports `Ran N of` with N
equal to that count and `SUCCESS!`; the server identified as RustKube.

Exit codes: 0 PASS, 1 FAIL (the run finished but did not pass), 2 usage,
4 setup / cluster / Sonobuoy error (no verdict), 6 verify found a mismatch.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
TOOLS = HERE.parent
sys.path.insert(0, str(TOOLS / "sonobuoy-quick"))
import test_sonobuoy_quick as sq  # noqa: E402  (shared pins, staging and JUnit parsing)

PRODUCT_FILE = HERE / "product.json"
K8S_VERSION = sq.K8S_VERSION
K8S_MINOR_DIR = "v" + ".".join(K8S_VERSION.lstrip("v").split(".")[:2])
SUBMISSION_FILES = ("PRODUCT.yaml", "README.md", "e2e.log", "junit_01.xml")
E2E_MEMBER_DIR = "plugins/e2e/results/global/"
REQUIRED_PRODUCT = (
    "vendor",
    "name",
    "version",
    "website_url",
    "documentation_url",
    "type",
    "description",
    "contact_email_address",
)
OPTIONAL_PRODUCT = ("repo_url", "product_logo_url")
PRODUCT_TYPES = ("distribution", "hosted platform", "installer")
RAN_RE = re.compile(r"Ran (\d+) of (\d+) Specs")
SAFE_DIR_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class CertifyError(RuntimeError):
    """Setup / tooling problem: no verdict can be given."""


def log(msg: str) -> None:
    print(f"[certify {dt.datetime.now().strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Product metadata (PRODUCT.yaml)
# ---------------------------------------------------------------------------


def load_product(path: pathlib.Path = PRODUCT_FILE) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise CertifyError(f"{path}: top level is not an object")
    return doc


def product_fields(doc: dict[str, Any], version: str) -> dict[str, str]:
    fields = {k: str(doc.get(k) or "").strip() for k in REQUIRED_PRODUCT + OPTIONAL_PRODUCT}
    fields["version"] = version.strip()
    return fields


def product_missing(fields: dict[str, str]) -> list[str]:
    missing = [k for k in REQUIRED_PRODUCT if not fields.get(k)]
    if fields.get("type") and fields["type"] not in PRODUCT_TYPES:
        missing.append(f"type (must be one of {', '.join(PRODUCT_TYPES)})")
    for k in ("website_url", "documentation_url", "repo_url", "product_logo_url"):
        v = fields.get(k)
        if v and not v.startswith("https://"):
            missing.append(f"{k} (must be an https URL)")
    email = fields.get("contact_email_address")
    if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        missing.append("contact_email_address (not an email address)")
    return missing


def yaml_scalar(value: str) -> str:
    return json.dumps(value)  # a JSON string is a valid double-quoted YAML scalar


def render_product_yaml(fields: dict[str, str]) -> str:
    lines = [f"{k}: {yaml_scalar(fields[k])}" for k in REQUIRED_PRODUCT]
    lines += [f"{k}: {yaml_scalar(fields[k])}" for k in OPTIONAL_PRODUCT if fields.get(k)]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Results tarball -> submission files, and the verdict
# ---------------------------------------------------------------------------


def read_e2e_members(tarball: pathlib.Path) -> dict[str, bytes]:
    """Read (never extract) `plugins/e2e/results/global/{e2e.log,junit_01.xml}`."""
    want = {E2E_MEMBER_DIR + n: n for n in ("e2e.log", "junit_01.xml")}
    out: dict[str, bytes] = {}
    try:
        with tarfile.open(tarball, "r:*") as tf:
            for i, m in enumerate(tf):
                if i >= sq.MAX_TAR_MEMBERS:
                    raise CertifyError(f"{tarball}: more than {sq.MAX_TAR_MEMBERS} members")
                name = sq._member_name(m.name)
                if name not in want:
                    continue
                if not m.isfile() or m.size > sq.MAX_MEMBER_BYTES:
                    raise CertifyError(f"{tarball}: {name} is not a regular file under {sq.MAX_MEMBER_BYTES} bytes")
                fh = tf.extractfile(m)
                if fh is None:
                    raise CertifyError(f"{tarball}: cannot read {name}")
                if want[name] in out:
                    raise CertifyError(f"{tarball}: duplicate member {name}")
                out[want[name]] = fh.read()
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise CertifyError(f"cannot read results tarball {tarball}: {exc}") from None
    return out


def parse_e2e_log(text: str) -> dict[str, Any]:
    ran = RAN_RE.findall(text)
    return {
        "ran": int(ran[-1][0]) if ran else None,
        "of": int(ran[-1][1]) if ran else None,
        "success": "SUCCESS!" in text and "FAIL!" not in text,
    }


def judge(
    members: dict[str, bytes],
    expected: int,
    plugin_report: dict[str, Any] | None,
    server: dict[str, Any] | None,
) -> dict[str, Any]:
    """Pure verdict from the run's own evidence. Every failure is a reason string."""
    reasons: list[str] = []
    counts: dict[str, Any] = {"expected_conformance_specs": expected}
    for name in ("e2e.log", "junit_01.xml"):
        if name not in members:
            reasons.append(f"results tarball has no {E2E_MEMBER_DIR}{name}")
    junit: dict[str, Any] | None = None
    if "junit_01.xml" in members:
        try:
            junit = sq.summarize_junit([sq.parse_junit(members["junit_01.xml"], "junit_01.xml")])
        except sq.GateError as exc:
            reasons.append(f"junit_01.xml: {exc}")
    if junit is not None:
        ran = [t for t in junit["tests"] if not sq.SUITE_NODE_RE.match(t["name"])]
        non_conf = [t["name"] for t in ran if sq.CONFORMANCE_TAG not in t["name"]]
        counts.update(
            passed=len(junit["conformance_passed"]),
            failed=junit["failed"],
            skipped=junit["skipped"],
            specs_ran=junit["specs_ran"],
        )
        reasons += [f"JUnit suite marker: {m}" for m in junit["suite_markers"]]
        if junit["failed"] or junit["suite_failures"]:
            names = [t["name"] for t in junit["failed_tests"]][:20]
            reasons.append(f"{junit['failed']} failed spec(s) ({junit['suite_failures']} suite failures/errors): {names}")
        if len(junit["conformance_passed"]) != expected:
            reasons.append(f"{len(junit['conformance_passed'])} [Conformance] specs passed, expected exactly {expected}")
        if non_conf:
            reasons.append(f"{len(non_conf)} non-[Conformance] spec(s) ran (not a certified-conformance run): {non_conf[:5]}")
    if "e2e.log" in members:
        e2e = parse_e2e_log(members["e2e.log"].decode("utf-8", "replace"))
        counts["e2e_log"] = e2e
        if e2e["ran"] != expected:
            reasons.append(f"e2e.log reports Ran {e2e['ran']} specs, expected {expected}")
        if not e2e["success"]:
            reasons.append("e2e.log does not end in SUCCESS! (or reports FAIL!)")
    if plugin_report is None:
        reasons.append("no `sonobuoy results --plugin e2e` report")
    else:
        counts["sonobuoy_e2e"] = plugin_report
        if str(plugin_report.get("status", "")).lower() != "passed":
            reasons.append(f"Sonobuoy e2e plugin status is {plugin_report.get('status')!r}, not passed")
        if plugin_report.get("failed") not in (0, None):
            reasons.append(f"Sonobuoy reports {plugin_report.get('failed')} failed")
    if server is None or server.get("identity") != "rustkube":
        reasons.append(f"server did not identify as RustKube: {server!r}")
    return {"verdict": "PASS" if not reasons else "FAIL", "reasons": reasons, "counts": counts}


# ---------------------------------------------------------------------------
# README.md (how to reproduce)
# ---------------------------------------------------------------------------


def _argv_block(argv: list[str] | None) -> str:
    if not argv:
        return "    (not recorded)\n"
    out, line = [], "    " + argv[0]
    for a in argv[1:]:
        if a.startswith("--") and len(line) > 4:
            out.append(line + " \\")
            line = "      " + a
        else:
            line += " " + (a if re.match(r"^[A-Za-z0-9_./:=,@%+-]+$", a) else json.dumps(a))
    out.append(line)
    return "\n".join(out) + "\n"


def render_readme(prov: dict[str, Any], plan: dict[str, Any] | None) -> str:
    fields = prov["product"]
    commit = prov["commit"]
    repo = fields.get("repo_url") or fields.get("website_url") or "<repo>"
    rk = prov["binaries"].get("rustkube", "<sha256>")
    sono = prov["tools"]["sonobuoy"]
    img = prov["images"]
    p = plan or {}
    cni = json.dumps((p.get("cni") or {}).get("server"), indent=2) if p.get("cni") else "(not recorded)"
    run_argv = prov["commands"]["sonobuoy_run"]
    return f"""# {fields['name']} {fields['version']}: Kubernetes {K8S_MINOR_DIR} conformance

{fields['description']}

These results come from the upstream conformance image `{img['conformance']}`
run unmodified by Sonobuoy {sono['version']} in `certified-conformance` mode on a two-node
{fields['name']} cluster. Generated by `tools/certify/certify.py` at commit `{commit}`;
`provenance.json` and `SHA256SUMS` in the run's artifact record every digest below.

Venue: {prov['venue']}.

## 1. Get the binary

{fields['name']} ships as one static binary, `rustkube`; `rustkube-server-single`, `rustkube-anchor`,
`rustkube-rt` and `rustkube-launch` are symlinks to it (multicall). Build it from source exactly as the
run did (toolchain: `{prov['build'].get('rustc', 'see provenance.json')}`):

    git clone {repo} rustkube && cd rustkube && git checkout {commit}
    cargo build --locked --profile {prov['build'].get('profile', 'release')} -p rustkube --bin rustkube

The tested binary's SHA-256 is `{rk}`.

## 2. Prepare two Linux nodes

Two Linux hosts (x86_64, cgroup v2 with the cpu controller delegated, writable `/proc/sys`, nftables,
root). Install the upstream CNI plugins v1.9.0 and kubectl {K8S_VERSION}. The run used two systemd-nspawn
machines on one Ubuntu 24.04 host, created by `tools/nightly-conformance/setup-nspawn.sh` at the
commit above (`sudo tools/nightly-conformance/setup-nspawn.sh "$USER"`).

## 3. Start the cluster

Node A runs the control plane plus a kubelet. As root:

{_argv_block(p.get('server_argv'))}
The bootstrap token file holds one random `<6 chars>.<16 chars>` token (`[a-z0-9]`). Node B gets the
server's cluster CA and a bootstrap kubeconfig for that token (server URL, CA, token;
`bootstrap_kubeconfig` in `tools/two-node-cluster/two_node_cluster.py`). As upstream, the cluster admin
approves node B's kubelet-serving CSR once node B is Ready.

Node B runs the container runtime and joins as a worker with the bootstrap token
(`rustkube agent`). As root, first the runtime, then the agent:

{_argv_block(p.get('rt_argv'))}
{_argv_block(p.get('agent_argv'))}
Both nodes use this CNI config (`ptp` + `portmap`; node B's differs only in its range):

```json
{cni}
```

Each node routes the other node's pod /24 via the other node's IP. CoreDNS (stock image, digest-pinned
in `tools/nightly-conformance/coredns.json`) is applied as cluster admin and must be Ready. Steps 2-5 are
automated by `tools/certify/certify-2n.sh` at the commit above (one command on the host that runs both
nodes):

    tools/certify/certify-2n.sh --server-node <node A> --agent-node <node B> --bin-dir <dir with rustkube> --out <dir>

## 4. Run the conformance tests

With the cluster admin kubeconfig (node A: `<data-dir>/admin.kubeconfig`):

{_argv_block(run_argv)}
    sonobuoy status
    outfile=$(sonobuoy retrieve)
    mkdir ./results; tar xzf $outfile -C ./results
    sonobuoy delete --all --wait

`e2e.log` and `junit_01.xml` here are `plugins/e2e/results/global/` from that tarball, byte for byte.

## 5. Result

{prov['verdict_line']}
"""


# ---------------------------------------------------------------------------
# Packaging and verification
# ---------------------------------------------------------------------------


def write_file(path: pathlib.Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)


def write_sums(out: pathlib.Path) -> None:
    lines = []
    for f in sorted(p for p in out.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
        lines.append(f"{sq.sha256_file(f)}  {f.relative_to(out).as_posix()}")
    write_file(out / "SHA256SUMS", "\n".join(lines) + "\n")


def submission_dir(out: pathlib.Path, product_dir: str) -> pathlib.Path:
    return out / K8S_MINOR_DIR / product_dir


def package(
    out: pathlib.Path,
    tarball: pathlib.Path,
    prov: dict[str, Any],
    plan: dict[str, Any] | None,
    plugin_report: dict[str, Any] | None,
    server: dict[str, Any] | None,
    expected: int,
    product_dir: str,
) -> dict[str, Any]:
    members = read_e2e_members(tarball)
    verdict = judge(members, expected, plugin_report, server)
    fields = prov["product"]
    missing = product_missing(fields)
    c = verdict["counts"]
    prov["verdict_line"] = (
        f"{verdict['verdict']}: {c.get('passed', 0)} of {expected} [Conformance] specs passed, "
        f"{c.get('failed', 0)} failed (Sonobuoy e2e plugin: {(plugin_report or {}).get('status', 'n/a')})."
    )
    sub = submission_dir(out, product_dir)
    evidence = out / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    if tarball.resolve() != (evidence / "sonobuoy-results.tar.gz").resolve():
        shutil.copyfile(tarball, evidence / "sonobuoy-results.tar.gz")
    for name in ("e2e.log", "junit_01.xml"):
        if name in members:
            write_file(sub / name, members[name])
    write_file(sub / "PRODUCT.yaml", render_product_yaml(fields))
    write_file(sub / "README.md", render_readme(prov, plan))
    prov["results_tarball_sha256"] = sq.sha256_file(evidence / "sonobuoy-results.tar.gz")
    write_file(out / "provenance.json", json.dumps(prov, indent=2, sort_keys=True) + "\n")
    ready = verdict["verdict"] == "PASS" and not missing
    result = {
        **verdict,
        "kubernetes_version": K8S_VERSION,
        "submission_dir": sub.relative_to(out).as_posix(),
        "product_missing": missing,
        "ready_to_submit": ready,
        "pr_title": f"Conformance results for {K8S_MINOR_DIR}/{product_dir}",
    }
    write_file(out / "verdict.json", json.dumps(result, indent=2, sort_keys=True) + "\n")
    write_sums(out)
    return result


def verify(out: pathlib.Path) -> list[str]:
    """Offline re-check of a packaged run. Returns problems (empty = consistent)."""
    problems: list[str] = []
    sums = out / "SHA256SUMS"
    if not sums.is_file():
        return [f"{sums} missing"]
    listed = set()
    for line in sums.read_text(encoding="utf-8").splitlines():
        digest, _, rel = line.partition("  ")
        listed.add(rel)
        f = out / rel
        if ".." in pathlib.PurePosixPath(rel).parts or not f.is_file():
            problems.append(f"{rel}: listed but missing")
        elif sq.sha256_file(f) != digest:
            problems.append(f"{rel}: SHA-256 mismatch")
    extra = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
    problems += [f"{rel}: present but not in SHA256SUMS" for rel in extra if rel not in listed]
    try:
        verdict = json.loads((out / "verdict.json").read_text(encoding="utf-8"))
        prov = json.loads((out / "provenance.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return problems + [f"verdict.json / provenance.json unreadable: {exc}"]
    tarball = out / "evidence" / "sonobuoy-results.tar.gz"
    if prov.get("results_tarball_sha256") != (sq.sha256_file(tarball) if tarball.is_file() else None):
        problems.append("results tarball does not match provenance.json")
    sub = out / verdict.get("submission_dir", "")
    have = sorted(p.name for p in sub.iterdir()) if sub.is_dir() else []
    if have != sorted(SUBMISSION_FILES):
        problems.append(f"{sub.relative_to(out) if sub.is_dir() else sub}: holds {have}, CNCF wants exactly {sorted(SUBMISSION_FILES)}")
    members = read_e2e_members(tarball) if tarball.is_file() else {}
    for name in ("e2e.log", "junit_01.xml"):
        if (sub / name).is_file() and members.get(name) != (sub / name).read_bytes():
            problems.append(f"{name}: not byte-identical to the results tarball member")
    expected = verdict.get("counts", {}).get("expected_conformance_specs", 0)
    again = judge(members, expected, verdict.get("counts", {}).get("sonobuoy_e2e"), prov.get("server"))
    if again["verdict"] != verdict.get("verdict"):
        problems.append(f"re-judged verdict {again['verdict']} != recorded {verdict.get('verdict')}")
    return problems


# ---------------------------------------------------------------------------
# The live run
# ---------------------------------------------------------------------------


def sh(argv: list[str], env: dict[str, str], timeout: float, log_path: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    log("$ " + " ".join(argv))
    if log_path is None:
        return subprocess.run(argv, env=env, timeout=timeout, capture_output=True, text=True, check=False)
    with open(log_path, "a", encoding="utf-8") as fh:
        return subprocess.run(argv, env=env, timeout=timeout, stdout=fh, stderr=subprocess.STDOUT, text=True, check=False)


def sonobuoy_run_argv(images: dict[str, str], wait_minutes: int, skip_preflight: bool) -> list[str]:
    """The run command, as recorded in README.md (no kubeconfig path: it is the reader's own)."""
    argv = [
        "sonobuoy", "run",
        "--mode=certified-conformance",
        f"--kubernetes-version={K8S_VERSION}",
        f"--kube-conformance-image={images['conformance']}",
        f"--sonobuoy-image={images['sonobuoy']}",
        f"--systemd-logs-image={images['systemd_logs']}",
        f"--wait={wait_minutes}",
    ]
    if skip_preflight:
        argv.append("--skip-preflight")
    return argv


def read_bin_dir(bin_dir: pathlib.Path) -> tuple[dict[str, str], dict[str, str]]:
    sums: dict[str, str] = {}
    for line in (bin_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        sums[name.lstrip("*")] = digest
    for name in sq.REQUIRED_BINS:
        if name not in sums:
            raise CertifyError(f"{bin_dir}/SHA256SUMS does not list {name}")
    real = sq.sha256_file(bin_dir / "rustkube")
    if real != sums["rustkube"]:
        raise CertifyError(f"{bin_dir}/rustkube SHA-256 {real} != SHA256SUMS {sums['rustkube']}")
    build: dict[str, str] = {}
    info = bin_dir / "BUILDINFO.txt"
    if info.is_file():
        for line in info.read_text(encoding="utf-8").splitlines():
            k, _, v = line.partition("=")
            if k and v:
                build[k.strip()] = v.strip()
    return sums, build


def base_provenance(a: argparse.Namespace, product: dict[str, Any], images: dict[str, str], tools: dict[str, Any]) -> dict[str, Any]:
    sums, build = read_bin_dir(pathlib.Path(a.bin_dir)) if a.bin_dir else ({}, {})
    return {
        "generator": "tools/certify/certify.py",
        "commit": a.commit,
        "kubernetes_version": K8S_VERSION,
        "product": product_fields(product, a.product_version),
        "binaries": sums,
        "build": build,
        "tools": tools,
        "images": images,
        "venue": a.venue,
        "host": {"kernel": platform.release(), "machine": platform.machine(), "python": platform.python_version()},
        "github": {k: os.environ[k] for k in ("GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW_REF", "RUNNER_OS", "ImageOS", "ImageVersion") if os.environ.get(k)},
        "commands": {},
    }


def load_json_opt(path: str) -> dict[str, Any] | None:
    if not path:
        return None
    try:
        doc = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CertifyError(f"{path}: {exc}") from None
    return doc if isinstance(doc, dict) else None


def cmd_run(a: argparse.Namespace) -> int:
    product = load_product()
    expected = int(product.get("conformance_specs") or 0)
    if expected <= 0:
        raise CertifyError("product.json: conformance_specs must be a positive count")
    out = pathlib.Path(a.out)
    if out.exists() and any(out.iterdir()):
        raise CertifyError(f"{out} is not empty")
    evidence = out / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    versions = sq.load_json(sq.VERSIONS_FILE)
    skew = sq.load_json(sq.SKEW_VERSIONS)
    plat = sq.host_platform()
    images = sq.image_pins(versions)
    cache = pathlib.Path(a.cache_dir) if a.cache_dir else sq.default_cache_dir()
    stage = pathlib.Path(tempfile.mkdtemp(prefix="rk-certify-"))
    try:
        sono, sono_meta = sq.stage_verified_binary(cache, stage, sq.sonobuoy_pin(versions, plat))
        kubectl, kubectl_meta = sq.stage_verified_binary(cache, stage, sq.kubectl_pin(versions, skew, plat))
        prov = base_provenance(a, product, images, {"sonobuoy": sono_meta, "kubectl": kubectl_meta})
        env = {**os.environ, "KUBECONFIG": a.kubeconfig, "PATH": f"{stage}:{os.environ.get('PATH', '')}"}
        kc = [str(kubectl), "--kubeconfig", a.kubeconfig]

        r = sh(kc + ["version", "-o", "json"], env, 60)
        if r.returncode != 0:
            raise CertifyError(f"kubectl version failed: {r.stderr.strip()[-500:]}")
        write_file(evidence / "version.json", r.stdout)
        try:
            # RustKube identity AND the pinned minor (1.37), else GateError: never certify another server.
            prov["server"] = sq.verify_server_identity(json.loads(r.stdout), allow_control=False)
        except ValueError:
            raise CertifyError("kubectl version printed no JSON") from None
        r = sh(kc + ["get", "nodes", "-o", "json"], env, 60)
        nodes = sq.summarize_nodes(json.loads(r.stdout)) if r.returncode == 0 else {}
        problems = sq.judge_cluster(nodes, a.expect_nodes) if nodes else ["cannot list nodes"]
        if problems:
            raise CertifyError(f"cluster not ready for certification: {problems}")
        write_file(evidence / "nodes.txt", sh(kc + ["get", "nodes", "-o", "wide"], env, 60).stdout)
        r = sh(kc + ["get", "namespace", sq.SONOBUOY_NS, "--ignore-not-found", "-o", "name"], env, 60)
        if r.returncode != 0 or r.stdout.strip():
            raise CertifyError("refusing: a sonobuoy namespace already exists (use a fresh cluster)")

        run_argv = sonobuoy_run_argv(images, a.wait_minutes, a.skip_preflight)
        prov["commands"]["sonobuoy_run"] = run_argv
        prov["started"] = now_utc()
        run_log = evidence / "sonobuoy-run.log"
        try:
            rr = sh([str(sono)] + run_argv[1:] + ["--wait-output=progress"], env, a.wait_minutes * 60 + 600, run_log)
            run_rc = rr.returncode
        except subprocess.TimeoutExpired:
            run_rc = 124
        prov["finished"] = now_utc()
        prov["sonobuoy_run_exit"] = run_rc
        st = sh([str(sono), "status", "--json"], env, 120)
        write_file(evidence / "sonobuoy-status.json", st.stdout or st.stderr)
        rt = sh([str(sono), "retrieve", str(evidence), "--filename", "sonobuoy-results.tar.gz"], env, 900)
        tarball = evidence / "sonobuoy-results.tar.gz"
        if rt.returncode != 0 or not tarball.is_file():
            raise CertifyError(f"sonobuoy retrieve failed (run exit {run_rc}): {rt.stderr.strip()[-800:]}")
        rep = sh([str(sono), "results", str(tarball), "--plugin", "e2e"], env, 300)
        write_file(evidence / "sonobuoy-results-e2e.txt", rep.stdout + rep.stderr)
        plugin = sq.parse_results_report(rep.stdout).get("e2e")
        for src, name in ((a.cluster_plan, "cluster-plan.json"), (a.cluster_report, "cluster-up.json"), (a.coredns, "coredns.json")):
            if src:
                shutil.copyfile(src, evidence / name)
        write_file(evidence / "commands.txt", " ".join(run_argv) + "\n")
        result = package(out, tarball, prov, load_json_opt(a.cluster_plan), plugin, prov["server"], expected, a.product_dir)
    finally:
        try:
            if "env" in locals():
                sh([str(stage / "sonobuoy"), "delete", "--all", f"--wait={a.delete_wait_minutes}"], env, a.delete_wait_minutes * 60 + 120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            log(f"sonobuoy delete: {exc}")
        shutil.rmtree(stage, ignore_errors=True)
    log(f"verdict {result['verdict']}: {result['reasons'][:5]}; ready_to_submit={result['ready_to_submit']} missing={result['product_missing']}")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["verdict"] == "PASS" else 1


def cmd_package(a: argparse.Namespace) -> int:
    """Re-package an existing results tarball offline (e.g. after product.json is filled in)."""
    product = load_product()
    versions = sq.load_json(sq.VERSIONS_FILE)
    images = sq.image_pins(versions)
    old = load_json_opt(a.provenance) or {}
    prov = base_provenance(a, product, images, old.get("tools") or {"sonobuoy": {"version": versions["sonobuoy"]["version"]}})
    for k in ("server", "commands", "started", "finished", "sonobuoy_run_exit", "venue", "build", "binaries", "github", "host", "commit"):
        if k in old and (k not in prov or not prov[k]):
            prov[k] = old[k]
    prov["commands"] = prov.get("commands") or {"sonobuoy_run": sonobuoy_run_argv(images, a.wait_minutes, a.skip_preflight)}
    old_verdict = load_json_opt(a.verdict) or {}
    plugin = (old_verdict.get("counts") or {}).get("sonobuoy_e2e")
    result = package(
        pathlib.Path(a.out), pathlib.Path(a.results), prov, load_json_opt(a.cluster_plan), plugin, prov.get("server"),
        int(product.get("conformance_specs") or 0), a.product_dir,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["verdict"] == "PASS" else 1


def cmd_verify(a: argparse.Namespace) -> int:
    problems = verify(pathlib.Path(a.dir))
    for p in problems:
        print(f"MISMATCH: {p}")
    if not problems:
        v = json.loads((pathlib.Path(a.dir) / "verdict.json").read_text(encoding="utf-8"))
        print(f"consistent: verdict {v['verdict']}, ready_to_submit={v['ready_to_submit']}")
    return 6 if problems else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tools/certify/certify.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("run", "package"):
        s = sub.add_parser(name)
        s.add_argument("--out", required=True, help="output directory (must be empty or absent)")
        s.add_argument("--commit", required=True, help="git commit the binaries were built from")
        s.add_argument("--bin-dir", default="", help="dir with rustkube + SHA256SUMS (+ BUILDINFO.txt)")
        s.add_argument("--product-version", required=True, help="PRODUCT.yaml version (the RustKube release)")
        s.add_argument("--product-dir", default="rustkube", help="submission subdirectory under v1.37/")
        s.add_argument("--venue", default="unspecified", help="one line: where the cluster ran")
        s.add_argument("--cluster-plan", default="", help="tools/two-node-cluster `plan` JSON of the run")
        s.add_argument("--cluster-report", default="", help="tools/two-node-cluster `up --report` JSON")
        s.add_argument("--coredns", default="", help="the CoreDNS manifest that was applied")
        s.add_argument("--wait-minutes", type=int, default=330, help="sonobuoy run --wait")
        s.add_argument("--skip-preflight", action="store_true", help="pass --skip-preflight (recorded in README/provenance)")
    r = sub.choices["run"]
    r.add_argument("--kubeconfig", required=True, help="cluster-admin kubeconfig of the dedicated certify cluster")
    r.add_argument("--expect-nodes", type=int, default=2)
    r.add_argument("--delete-wait-minutes", type=int, default=15)
    r.add_argument("--cache-dir", default="", help="download cache for the pinned sonobuoy / kubectl")
    k = sub.choices["package"]
    k.add_argument("--results", required=True, help="a `sonobuoy retrieve` tarball")
    k.add_argument("--provenance", default="", help="provenance.json of the original run (kept fields)")
    k.add_argument("--verdict", default="", help="verdict.json of the original run (Sonobuoy plugin report)")
    v = sub.add_parser("verify")
    v.add_argument("dir", help="a packaged certify output directory")
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    if a.cmd in ("run", "package") and not SAFE_DIR_RE.match(a.product_dir):
        print(f"bad --product-dir {a.product_dir!r}", file=sys.stderr)
        return 2
    try:
        return {"run": cmd_run, "package": cmd_package, "verify": cmd_verify}[a.cmd](a)
    except (CertifyError, sq.GateError) as exc:
        log(f"ERROR: {exc}")
        return 4


if __name__ == "__main__":
    sys.exit(main())
