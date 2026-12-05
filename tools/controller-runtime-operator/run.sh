#!/usr/bin/env bash
# RustKube Phase-2 build-graph gate `test-controller-runtime-operator`:
# Builds the live `rk-apiserver` TLS/HTTP2 harness example (`client_go_harness`)
# and runs the real Go `sigs.k8s.io/controller-runtime` operator + dynamic &
# metadata client test suite (`go test -v -race ./...`).
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   CARGO_TARGET_DIR=<dir>             Honoured: the binary path comes from cargo's JSON artifacts
#   GO_TEST_FLAGS="..."                Extra flags forwarded to `go test` (default: "-v -race -count=1 -timeout 5m")
#
# Usage:
#   tools/controller-runtime-operator/run.sh [extra go test args...]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

# Ensure Go is discoverable on standard Linux and ephemeral sandbox install paths.
export PATH="$PATH:/usr/local/go/bin:${HOME:-}/.local/go/bin:${HOME:-}/go/bin"

if ! command -v go >/dev/null 2>&1; then
    echo "ERROR: 'go' toolchain not found in PATH (checked PATH, /usr/local/go/bin, ~/.local/go/bin)" >&2
    exit 1
fi

profile="${RK_HARNESS_PROFILE:-debug}"
if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then
    echo "==> [test-controller-runtime-operator] building rk-apiserver example client_go_harness (profile=${profile})"
    cargo_args=(build --locked -p rk-apiserver --example client_go_harness --message-format=json-render-diagnostics)
    target_subdir=debug
    if [[ "$profile" == "release" ]]; then
        cargo_args+=(--release)
        target_subdir=release
    fi
    # Resolve the built executable from Cargo's own JSON artifact messages so a
    # custom CARGO_TARGET_DIR / build.target-dir is honoured; human-readable
    # diagnostics still go to stderr.
    cargo_json=$(cd "$repo_root" && cargo "${cargo_args[@]}")
    harness_bin=$(printf '%s\n' "$cargo_json" \
        | grep '"reason":"compiler-artifact"' \
        | grep '"name":"client_go_harness"' \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' \
        | tail -n 1 || true)
    if [[ -z "$harness_bin" ]]; then
        harness_bin="${CARGO_TARGET_DIR:-${repo_root}/target}/${target_subdir}/examples/client_go_harness"
        echo "WARN: cargo did not report a client_go_harness executable; falling back to ${harness_bin}" >&2
    fi
else
    harness_bin="${RK_APISERVER_HARNESS_BIN}"
fi

if [[ ! -x "$harness_bin" ]]; then
    echo "ERROR: harness binary not found or not executable: ${harness_bin}" >&2
    exit 1
fi

if command -v realpath >/dev/null 2>&1; then
    harness_bin=$(realpath "$harness_bin")
else
    harness_bin="$(cd "$(dirname "$harness_bin")" && pwd)/$(basename "$harness_bin")"
fi

export RK_APISERVER_HARNESS_BIN="$harness_bin"

echo "==> [test-controller-runtime-operator] running controller-runtime operator suite ($(go version))"
# shellcheck disable=SC2086
go_flags="${GO_TEST_FLAGS:--v -race -count=1 -timeout 5m}"
(cd "$script_dir" && go test ${go_flags} ./... "$@")
