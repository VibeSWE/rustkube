#!/usr/bin/env bash
# Policy-18 rc cut criterion (F-083): full-workspace nextest as a NON-ROOT user on
# the exact candidate commit, with provenance for `rc.py cut --workspace-evidence`.
#
#   tools/release-candidate/workspace-test.sh <commit> <out-dir> [extra nextest args...]
#
# Run it from a clean RustKube checkout on a host with enough memory for the
# rk-apiserver / rk-dst suites (a 16 GB VM OOMs; use a large+ gboat VM), never as
# root (Colab runs as root and hides uid-dependent reds). Writes
# <out-dir>/{junit.xml,provenance.json,nextest.log}. A red run still writes
# evidence: `cut` decides, from the findings register, whether every red is a
# registered, owned finding.
set -uo pipefail

commit=${1:?usage: workspace-test.sh <commit> <out-dir> [nextest args...]}
out=${2:?usage: workspace-test.sh <commit> <out-dir> [nextest args...]}
shift 2
repo=$(git rev-parse --show-toplevel) || exit 2
cd "$repo"

[ "$(id -u)" -ne 0 ] || { echo "workspace-test: refusing to run as root (policy: non-root evidence only)" >&2; exit 2; }
head=$(git rev-parse HEAD)
want=$(git rev-parse --verify "$commit^{commit}") || exit 2
[ "$head" = "$want" ] || { echo "workspace-test: HEAD $head is not $want; check it out first" >&2; exit 2; }
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "workspace-test: tracked changes in the worktree" >&2; exit 2; }
command -v cargo-nextest >/dev/null || { echo "workspace-test: cargo-nextest is not installed" >&2; exit 2; }

mkdir -p "$out"
cfg=$(mktemp)
trap 'rm -f "$cfg"' EXIT
[ -f .config/nextest.toml ] && cat .config/nextest.toml > "$cfg"
printf '\n[profile.default.junit]\npath = "rc-workspace-junit.xml"\n' >> "$cfg"
junit="${CARGO_TARGET_DIR:-$repo/target}/nextest/default/rc-workspace-junit.xml"
rm -f "$junit"

# Same exclusions as the hourly/Colab workspace run: spikes and the etcd shim.
excl=(--exclude rk-etcd-shim --exclude rk-raft-spike --exclude rk-apigen-spike --exclude rk-runtime-spike
      --exclude rk-wal-spike --exclude rk-proxy-spike)
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cargo nextest run --config-file "$cfg" --locked --no-fail-fast --workspace "${excl[@]}" "$@" > "$out/nextest.log" 2>&1
rc=$?
finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Complete = nextest ran the tests (exit 0 all green, 100 = some tests failed);
# anything else (build failure 101, setup error, signal) is an incomplete run.
complete=false
{ [ "$rc" -eq 0 ] || [ "$rc" -eq 100 ]; } && [ -s "$junit" ] && complete=true
[ -s "$junit" ] && cp "$junit" "$out/junit.xml"
junit_sha=$( [ -s "$out/junit.xml" ] && sha256sum "$out/junit.xml" | cut -c1-64 || echo "")
RCW_COMMIT=$want RCW_EUID=$(id -u) RCW_EXIT=$rc RCW_COMPLETE=$complete RCW_JUNIT_SHA=$junit_sha \
RCW_STARTED=$started RCW_FINISHED=$finished RCW_RUSTC=$(rustc --version 2>/dev/null) \
RCW_NEXTEST=$(cargo nextest --version 2>/dev/null | head -n1) RCW_EXCL="${excl[*]}" \
python3 -I - "$out/provenance.json" <<'PY'
import json, os, sys
e = os.environ
json.dump({"schema": 1, "commit": e["RCW_COMMIT"], "euid": int(e["RCW_EUID"]), "nextest_exit": int(e["RCW_EXIT"]),
           "complete": e["RCW_COMPLETE"] == "true", "junit_sha256": e["RCW_JUNIT_SHA"],
           "started_utc": e["RCW_STARTED"], "finished_utc": e["RCW_FINISHED"], "rustc": e["RCW_RUSTC"],
           "nextest": e["RCW_NEXTEST"], "excluded": e["RCW_EXCL"]},
          open(sys.argv[1], "w"), indent=2, sort_keys=True)
PY
echo "workspace-test: exit=$rc complete=$complete -> $out"
exit "$rc"
