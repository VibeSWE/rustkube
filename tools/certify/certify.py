#!/usr/bin/env python3
"""Run the pinned Sonobuoy certified-conformance plugin once on a dedicated cluster.

Called by certify-2n.sh. Keep the kubeconfig, raw cluster dump and system logs
private. Only the original two e2e members are copied into the CNCF submission.
The proof checker re-reads those members and the tool, node and build evidence.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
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
RUNNER_FILES = ("certify.py", "certify-2n.sh", "product.json")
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
IDLE_ORDER = "x86_64-unknown-linux-gnu.order"  # written next to BUILDINFO.txt by freeze.sh
# setup-nspawn.sh defaults to a cloud metadata resolver, which a generic host cannot reach.
NSPAWN_DNS = "1.1.1.1 8.8.8.8"
PRODUCT_TYPES = ("distribution", "hosted platform", "installer")


class CertifyError(RuntimeError):
    """Setup / tooling problem: no verdict can be given."""


def log(msg: str) -> None:
    print(f"[certify {dt.datetime.now().strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    if set(out) != set(want.values()):
        missing = sorted(set(want.values()) - set(out))
        raise CertifyError(f"{tarball}: missing e2e files: {', '.join(missing)}")
    for name, data in out.items():
        if not data.strip():
            raise CertifyError(f"{tarball}: empty e2e file: {name}")
    return out


def _argv_block(argv: list[str] | None) -> str:
    if not argv:
        raise CertifyError("missing command in cluster plan")
    out, line = [], "    " + argv[0]
    for a in argv[1:]:
        if a.startswith("--") and len(line) > 4:
            out.append(line + " \\")
            line = "      " + a
        else:
            line += " " + (a if re.match(r"^[A-Za-z0-9_./:=,@%+-]+$", a) else json.dumps(a))
    out.append(line)
    return "\n".join(out) + "\n"


def build_steps(build: dict[str, str]) -> str:
    """The recorded build command, pointed at the order list shipped in the candidate."""
    command = build["command"]
    if not (digest := build.get("idle_layout_sha256")):
        return f"    {command}\n"
    command = command.replace(f"RUSTKUBE_IDLE_LAYOUT={IDLE_ORDER} ", f'RUSTKUBE_IDLE_LAYOUT="$CANDIDATE/{IDLE_ORDER}" ')
    return f"""    (cd "$CANDIDATE" && echo '{digest}  {IDLE_ORDER}' | sha256sum -c -)
    {command}

`{IDLE_ORDER}` is the function order list of the tested build. It is in
`$CANDIDATE` with the package. Without it the build makes a new list, so the bytes can differ.
"""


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
    harness = f"commit `{prov['harness_commit']}`"
    if prov["harness_modified"]:
        harness += " with the local harness changes identified in provenance.json"
    download = "Download the proof artifact from the Actions run and set CANDIDATE to the absolute path of its extracted candidate directory."
    if tag := prov["build"].get("release_tag"):
        bundle = f"rustkube-{tag}-conformance.zip"
        download = f"""Download the proof and tested binary from the [GitHub release]({repo}/releases/tag/{tag}).

    proof=$(mktemp -d)
    curl -fL {repo}/releases/download/{tag}/{bundle} -o "$proof/proof.zip"
    unzip -q "$proof/proof.zip" -d "$proof"
    export CANDIDATE="$proof/candidate"
    (cd "$CANDIDATE" && echo '{prov['build']['tarball_sha256']}  rustkube-{tag.lower()}-x86_64-unknown-linux-gnu.tar.gz' | sha256sum -c -)"""
    return f"""# {fields['name']} {fields['version']} for Kubernetes {K8S_MINOR_DIR}

{fields['description']}

Sonobuoy {sono['version']} ran the unmodified upstream conformance image
`{img['conformance']}` on two Linux nodes. The RustKube commit was `{commit}`.
The tested `rustkube` executable has SHA-256 `{rk}`.

## 1. Get the release binary

{download}

The harness verifies and unpacks the tarball in `$CANDIDATE`. For a manual
installation, unpack it, run `sha256sum -c SHA256SUMS` inside the extracted
directory and keep the four role symlinks next to `rustkube`.

To build from the same source with `{prov['build']['rustc']}`, run

    git clone {repo} rustkube && cd rustkube && git checkout {commit}
{build_steps(prov['build'])}
## 2. Prepare the nodes

Use a dedicated Ubuntu host with cgroup v2 and CPU delegation. The test uses
two systemd-nspawn nodes, upstream CNI plugins v1.9.0 and kubectl {K8S_VERSION}.
To reproduce the whole run, use a checkout of the test harness at
{harness}. Run these commands as a user with passwordless sudo on a disposable host.

    git clone {repo} harness && cd harness && git checkout {prov['harness_commit']}
    sudo env RK_NSPAWN_DNS="{NSPAWN_DNS}" tools/nightly-conformance/setup-nspawn.sh "$USER"
    tools/certify/certify-2n.sh --candidate "$CANDIDATE" --commit {commit} --out "$HOME/reproduction"

`RK_NSPAWN_DNS` lists the DNS servers for both nodes. Use your own if the host cannot reach these.

## 3. Cluster configuration

The harness starts the control plane and kubelet on node A as root.

{_argv_block(p.get('server_argv'))}
The bootstrap token file holds one random `<6 chars>.<16 chars>` token (`[a-z0-9]`). Node B gets the
server's cluster CA and a bootstrap kubeconfig with the server URL, CA and token. The harness
creates it with `bootstrap_kubeconfig` in `tools/two-node-cluster/two_node_cluster.py`. The cluster admin
approves node B's kubelet-serving CSR once node B is Ready.

Node B runs the container runtime and joins as a worker with the bootstrap token
(`rustkube agent`). Run the runtime first, then the agent as root.

{_argv_block(p.get('rt_argv'))}
{_argv_block(p.get('agent_argv'))}
Both nodes use this CNI configuration with separate pod ranges.

```json
{cni}
```

Route the other node's pod range through its node IP. Apply the stock CoreDNS
deployment from `tools/nightly-conformance/coredns.json` with the cluster IP set to
the server's cluster DNS address. Wait for CoreDNS and both nodes to be Ready.

## 4. Run the conformance tests

Set KUBECONFIG to the cluster admin kubeconfig on node A and run

{_argv_block(run_argv)}
    sonobuoy status
    outfile=$(sonobuoy retrieve)
    mkdir ./results && tar xzf "$outfile" -C ./results
    sonobuoy delete --all --wait

`e2e.log` and `junit_01.xml` here are `plugins/e2e/results/global/` from that tarball, byte for byte.
"""


def sonobuoy_run_argv(images: dict[str, str]) -> list[str]:
    # Upstream's certified mode is serial. Confirm ParallelTotal in the actual JUnit.
    return [
        "sonobuoy", "run", "--mode=certified-conformance",
        f"--kubernetes-version={K8S_VERSION}",
        f"--kube-conformance-image={images['conformance']}",
        f"--sonobuoy-image={images['sonobuoy']}",
        f"--systemd-logs-image={images['systemd_logs']}",
        "--wait=270", "--wait-output=progress",
    ]


def save_json(path: pathlib.Path, doc: Any) -> None:
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def checksums(root: pathlib.Path) -> str:
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise CertifyError(f"unexpected evidence symlink {path}")
        if path.is_file() and path != root / "SHA256SUMS":
            entries.append(f"{sq.sha256_file(path)}  {path.relative_to(root).as_posix()}\n")
    return "".join(entries)


def read_build(candidate: pathlib.Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in (candidate / "BUILDINFO.txt").read_text().splitlines())


def run(a: argparse.Namespace, stage: pathlib.Path) -> None:
    candidate, out = a.candidate, a.out
    evidence = out / "evidence"
    evidence.mkdir()
    build = read_build(candidate)
    product = product_fields(load_product(), build["product_version"])
    if missing := product_missing(product):
        raise CertifyError(f"incomplete product information: {missing}")
    versions = sq.load_json(sq.VERSIONS_FILE)
    images = sq.image_pins(versions)
    plat, cache = sq.host_platform(), sq.default_cache_dir()
    _, sono_meta = sq.stage_verified_binary(cache, stage, sq.sonobuoy_pin(versions, plat))
    _, kubectl_meta = sq.stage_verified_binary(cache, stage, sq.kubectl_pin(versions, sq.load_json(sq.SKEW_VERSIONS), plat))
    env = {"KUBECONFIG": str(a.kubeconfig), "PATH": f"{stage}:{os.environ['PATH']}", "HOME": os.environ["HOME"]}

    def capture(*cmd: str, timeout: int = 120) -> str:
        result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
        if result.returncode:
            raise CertifyError(f"{cmd[:2]} exited {result.returncode}: {result.stderr[-500:]}")
        return result.stdout

    server = sq.verify_server_identity(json.loads(capture("kubectl", "version", "-o", "json")), allow_control=False)
    nodes = sq.summarize_nodes(json.loads(capture("kubectl", "get", "nodes", "-o", "json")))
    problems = sq.judge_cluster(nodes, 2)
    if problems or any(n["taints"] for n in nodes["nodes"]):
        raise CertifyError(f"need two Ready, untainted nodes: {problems} {nodes}")
    if capture("kubectl", "get", "namespace", sq.SONOBUOY_NS, "--ignore-not-found", "-o", "name").strip():
        raise CertifyError("a sonobuoy namespace already exists, use a fresh cluster")

    cmd = sonobuoy_run_argv(images)
    plan = sq.load_json(a.cluster_plan)
    report = sq.load_json(a.cluster_report)
    if report.get("verdict") != "pass" or report.get("run_id") != plan["run_id"]:
        raise CertifyError("cluster bootstrap did not pass")
    dirty = subprocess.check_output(["git", "-C", HERE, "status", "--porcelain", "--", *RUNNER_FILES])
    prov = {
        "commit": build["commit"],
        "harness_commit": subprocess.check_output(["git", "-C", HERE, "rev-parse", "HEAD"], text=True).strip(),
        "harness_modified": bool(dirty),
        "harness_files": {name: sq.sha256_file(HERE / name) for name in RUNNER_FILES},
        "manifest_sha256": sq.load_json(candidate / "package.json")["manifest_sha256"],
        "build": build, "product": product, "server": server, "nodes": nodes,
        "binaries": {b: sq.sha256_file(a.bin_dir / b) for b in sq.REQUIRED_BINS},
        "tools": {"sonobuoy": sono_meta, "kubectl": kubectl_meta},
        "images": images, "commands": {"sonobuoy_run": cmd},
        "github": {k: os.environ[k] for k in ("GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT") if k in os.environ},
        "started": now_utc(),
    }
    save_json(evidence / "cluster-plan.json", plan)
    shutil.copyfile(a.coredns, evidence / "coredns.json")
    save_json(out / "provenance.json", prov)
    log(" ".join(cmd))
    try:
        result = subprocess.run(cmd, env=env, timeout=280 * 60)
        prov.update(finished=now_utc(), sonobuoy_run_exit=result.returncode)
        save_json(out / "provenance.json", prov)
        status = json.loads(capture("sonobuoy", "status", "--json"))
        prov["status"] = status["status"]
        capture("sonobuoy", "retrieve", str(stage), "--filename", "sonobuoy-results.tar.gz", timeout=900)
        tarball = stage / "sonobuoy-results.tar.gz"
        prov["results_tarball_sha256"] = sq.sha256_file(tarball)
        # Keep a digest even on incomplete runs. Do not stage a submission
        # directory or emit a passing checksum file until both files exist.
        save_json(out / "provenance.json", prov)
        members = read_e2e_members(tarball)
        # Never publish the raw dump of namespace resources, logs, or a kubeconfig.
        sub = out / K8S_MINOR_DIR / "rustkube"
        sub.mkdir(parents=True)
        for name, data in members.items():
            (sub / name).write_bytes(data)
        (sub / "PRODUCT.yaml").write_text(render_product_yaml(product))
        (sub / "README.md").write_text(render_readme(prov, plan))
        plugin = capture("sonobuoy", "results", str(tarball), "--plugin", "e2e", timeout=300)
        (evidence / "sonobuoy-results-e2e.txt").write_text(plugin)
        save_json(out / "provenance.json", prov)
        (out / "SHA256SUMS").write_text(checksums(out))
    finally:
        capture("sonobuoy", "delete", "--all", "--wait=10", timeout=720)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("candidate", "out", "bin-dir", "kubeconfig", "cluster-plan", "cluster-report", "coredns"):
        parser.add_argument("--" + arg, type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="rk-certify-") as stage:
            run(args, pathlib.Path(stage))
    except (CertifyError, sq.GateError, OSError, ValueError, subprocess.SubprocessError) as exc:
        log(f"ERROR: {exc}")
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
