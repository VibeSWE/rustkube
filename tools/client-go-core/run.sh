#!/usr/bin/env bash
# RustKube Phase-1 build-graph gate `test-client-go-core`:
# Builds the live `rk-apiserver` TLS/HTTP2 harness example (`client_go_harness`)
# and runs the real Go `k8s.io/client-go` compatibility test suite (`go test -v -race ./...`).
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   CLIENT_GO_SKEW_VERSIONS="..."      Optional space-separated list of extra `k8s.io/*` versions
#                                      (e.g. "v0.36.7") to run in isolated temporary copies
#   GO_TEST_FLAGS="..."                Extra flags forwarded to `go test` (default: "-v -race -count=1")
#
# Usage:
#   tools/client-go-core/run.sh [extra go test args...]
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
    echo "==> [test-client-go-core] building rk-apiserver example client_go_harness (profile=${profile})"
    if [[ "$profile" == "release" ]]; then
        (cd "$repo_root" && cargo build --locked -p rk-apiserver --example client_go_harness --release)
        harness_bin="${repo_root}/target/release/examples/client_go_harness"
    else
        (cd "$repo_root" && cargo build --locked -p rk-apiserver --example client_go_harness)
        harness_bin="${repo_root}/target/debug/examples/client_go_harness"
    fi
else
    harness_bin="${RK_APISERVER_HARNESS_BIN}"
fi

if [[ ! -x "$harness_bin" ]]; then
    echo "ERROR: harness binary not found or not executable: ${harness_bin}" >&2
    exit 1
fi

# Canonicalize to an absolute path before changing into tools/client-go-core or skew temp dirs.
if command -v realpath >/dev/null 2>&1; then
    harness_bin=$(realpath "$harness_bin")
else
    harness_bin="$(cd "$(dirname "$harness_bin")" && pwd)/$(basename "$harness_bin")"
fi

export RK_APISERVER_HARNESS_BIN="$harness_bin"

echo "==> [test-client-go-core] running pinned client-go suite ($(go version))"
# shellcheck disable=SC2086
go_flags="${GO_TEST_FLAGS:--v -race -count=1 -timeout 5m}"
(cd "$script_dir" && go test ${go_flags} ./... "$@")

if [[ -n "${CLIENT_GO_SKEW_VERSIONS:-}" ]]; then
    for ver in ${CLIENT_GO_SKEW_VERSIONS}; do
        echo "==> [test-client-go-core] running skew matrix version ${ver}"
        skew_dir=$(mktemp -d)
        trap 'rm -rf "${skew_dir:-}"' EXIT
        cp "$script_dir"/*.go "$script_dir"/go.mod "$skew_dir/"
        (
            cd "$skew_dir"
            go mod edit \
                -require="k8s.io/api@${ver}" \
                -require="k8s.io/apimachinery@${ver}" \
                -require="k8s.io/client-go@${ver}"
            go mod tidy
            # shellcheck disable=SC2086
            go test ${go_flags} ./... "$@"
        )
        rm -rf "$skew_dir"
        trap - EXIT
    done
fi
