#!/usr/bin/env bash
# Build the ONE shipped executable for a test harness and print its bin dir:
#
#   bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate)
#
# Runs only `cargo build --locked -p rustkube --bin rustkube` (no per-role alias
# targets), then symlinks rustkube-server-single, rustkube-anchor, rustkube-rt and
# rustkube-launch to `rustkube` in that dir (the tools/release-candidate/rc.py
# stage layout). The bin dir is the only stdout line.
#
# Profiles: `gate` (target/gate/) for every non-qualifying build -- gate
# harnesses, MQ checks, smoke/venue/join tests, `--focus` conformance rehearsals;
# `release` (target/release/) only for rc cuts, soaks, conformance-70/100,
# cutover, benchmarks and PSS/size measurements. RK_BUILD_PROFILE=gate|release|dev
# overrides the caller's --default-profile. On Colab, non-qualifying callers use
# RK_COLAB_PROFILE=gate. Implementation and docs: tools/lib/build_rk.py.
set -euo pipefail
exec python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/build_rk.py" "$@"
