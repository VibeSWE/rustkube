#!/usr/bin/env bash
# Exercise the developer, benchmark and release routes without a network or Rust installation.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bin=$work/bin
pybin=$work/pybin
home=$work/cache/rustkube/forge/fork/v0.3.0-rk2/x86_64-unknown-linux-gnu
up_home=$work/cache/rustkube/forge/upstream/v0.3.0/x86_64-unknown-linux-gnu
plugin=librustc_codegen_forge.so
mkdir -p "$bin" "$pybin" "$home/bin" "$home/backend/1.99.1" "$up_home/bin" "$up_home/backend/1.99.1"

cat > "$bin/uname" <<'EOF'
#!/bin/sh
if [ "$*" = "-sm" ]; then echo "${TEST_PLATFORM:-Linux x86_64}"; else exec /usr/bin/uname "$@"; fi
EOF
cat > "$bin/rustc" <<'EOF'
#!/usr/bin/env bash
case "$*" in
    -vV) printf 'release: %s\nhost: x86_64-unknown-linux-gnu\n' "${VERSION:-${RUSTUP_TOOLCHAIN:-1.100.1}}" ;;
    '--print sysroot') echo "$HOME" ;;
    '--print host-tuple') echo x86_64-unknown-linux-gnu ;;
    *) exit 2 ;;
esac
EOF
cat > "$bin/cargo" <<'EOF'
#!/usr/bin/env bash
[[ $1 == --version ]] && exit 0
if [[ $1 == metadata && -n ${METADATA:-} ]]; then printf '%s\n' "$METADATA"; exit 0; fi
[[ -z ${FORGE_HOME:-} && -z ${CARGO_TARGET_DIR:-} ]] || exit 3
echo "cargo $*"
case "$*" in
    'nextest --version') exit "${PROBE_EXIT:-1}" ;;
    'nextest run '*) exit "${NEXTEST_EXIT:-0}" ;;
    'test --doc '*) exit "${DOC_EXIT:-0}" ;;
    'run --locked --package xtask -- '*) exit "${LOCK_EXIT:-0}" ;;
esac
EOF
cat > "$bin/cargo-nextest" <<'EOF'
#!/usr/bin/env bash
[[ $1 == nextest ]] || exit 4
"$CARGO" --color=auto test --no-run "${@:3}"
EOF
cat > "$home/bin/forge" <<'EOF'
#!/usr/bin/env bash
[[ $FORGE_OFFLINE == 1 && $FORGE_NO_LLVM_FALLBACK == 1 ]] || exit 5
[[ $CARGO_TARGET_DIR == "${EXPECT_TARGET_DIR:-$PWD/target/forge}" && $FORGE_CARGO == "$HOME/bin/cargo" ]] || exit 6
[[ $FORGE_BACKEND == "${EXPECT_BACKEND:-$FORGE_HOME/backend/librustc_codegen_forge.so}" ]] || exit 8
[[ -z ${FORGE_STORE:-}${FORGE_STORE_S3_BUCKET:-}${FORGE_PGO_USE:-} ]] || exit 9
[[ -z ${EXPECT_NO_CARGO_INCREMENTAL:-} || -z ${CARGO_INCREMENTAL+x} ]] || exit 11
echo "forge $*"
[[ $1 != test || -z ${EDIT_DURING_TEST:-} ]] || echo '// edited' >> "$EDIT_DURING_TEST"
case "$*" in
    'test --doc '*) exit "${DOC_EXIT:-0}" ;;
    'run --locked --package xtask -- '*) exit "${LOCK_EXIT:-0}" ;;
esac
exit "${FORGE_EXIT:-0}"
EOF
cat > "$bin/rustup" <<'EOF'
#!/usr/bin/env bash
[[ $1 == --version ]] && exit 0
[[ $1 == run ]] && exit "${MSRV_EXIT:-0}"
[[ $RUSTUP_AUTO_INSTALL == 0 ]] || touch "$HOME/unexpected-install"
[[ $1 == which && " ${INSTALLED-1.100.1} " == *" $3 "* ]]
EOF
printf '#!/bin/sh\nexit 7\n' > "$bin/forge"
cat > "$bin/curl" <<'EOF'
#!/usr/bin/env bash
printf invalid > "${!#}"
EOF
cat > "$pybin/python3" <<'EOF'
#!/usr/bin/env bash
if [[ $2 == */forge_pgo.py ]]; then
    [[ $RUSTKUBE_FORGE_VERSION == "${EXPECT_FORGE_VERSION:-v0.3.0-rk2}" ]] || exit 10
fi
echo "python3 $*"
if [[ $2 == */trace_idle.py && $3 == --out ]]; then echo traced > "$4"; exit "${TRACE_EXIT:-0}"; fi
EOF
touch "$home/backend/$plugin" "$home/backend/1.99.1/$plugin" "$up_home/backend/$plugin" "$up_home/backend/1.99.1/$plugin"
cp "$home/bin/forge" "$up_home/bin/forge"
echo v0.3.0-rk2 > "$home/.rustkube-forge"
echo v0.3.0 > "$up_home/.rustkube-forge"
chmod +x "$bin"/* "$pybin/python3" "$home/bin/forge" "$up_home/bin/forge"
invoke() {
    env -i PATH="$bin:/usr/bin:/bin" HOME="$work" XDG_CACHE_HOME="$work/cache" VERIFY_CRATE_CACHE=0 "$@"
}
expect() {
    local expected=$1 actual
    shift
    if ! actual=$(invoke "$@" 2>"$work/stderr") || [[ $actual != "$expected" ]]; then
        cat "$work/stderr" >&2
        echo "Expected '$expected', got '$actual' for $*" >&2
        exit 1
    fi
}
refuse() { # Forge cannot run: stop with a reason, never run Cargo instead.
    local reason=$1 status=0
    shift
    invoke "$@" >"$work/out" 2>"$work/stderr" || status=$?
    if [[ $status != 2 || -s $work/out ]] || ! grep -q "$reason" "$work/stderr"; then
        cat "$work/out" "$work/stderr" >&2
        echo "Expected refusal '$reason' for $*" >&2
        exit 1
    fi
}

# Local inner loops use Forge.
expect 'forge build --locked -p rustkube --bin rustkube' ./dev
expect 'forge run -- --release' ./dev run -- --release
expect 'forge doc --no-deps' ./dev doc --no-deps
expect 'forge run --locked --package xtask -- ci-fast' ./dev xtask ci-fast
expect 'forge --color=auto test --no-run --locked -p rk-wire' ./dev nextest run --locked -p rk-wire
expect 'forge check' FORGE_STORE_S3_BUCKET=shared FORGE_BACKEND=/elsewhere/$plugin ./dev check
expect 'forge store status' ./dev store status
expect 'forge doctor' ./dev doctor
expect 'forge du' ./dev du
expect 'forge check' EXPECT_BACKEND="$home/backend/1.99.1/$plugin" INSTALLED=1.99.1 ./dev check
expect 'forge check' EXPECT_BACKEND="$home/backend/1.99.1/$plugin" RUSTUP_TOOLCHAIN=1.99.1 ./dev check
expect 'forge check' EXPECT_BACKEND="$home/backend/1.99.1/$plugin" VERSION=1.99.1 RUSTUP_TOOLCHAIN=1.99.1-x86_64-unknown-linux-gnu ./dev check
expect 'forge check' VERSION=1.100.1 RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu ./dev check
# An inherited installation of the same release, such as a benchmark sandbox, is reused.
other=$work/preinstalled
mkdir -p "$other/bin" "$other/backend/1.99.1"
cp "$home/bin/forge" "$other/bin/"
touch "$other/backend/1.99.1/$plugin"
echo '{"name": "forge", "version": "v0.3.0-rk2"}' > "$other/manifest.json"
expect 'forge check' EXPECT_BACKEND="$other/backend/1.99.1/$plugin" FORGE_HOME="$other" RUSTUP_TOOLCHAIN=1.99.1 ./dev check
refuse 'no backend for Rust 1.100.1' FORGE_HOME="$other" ./dev check
echo '{"name": "forge", "version": "v0.2.2"}' > "$other/manifest.json"
expect 'forge check' FORGE_HOME="$other" ./dev check
refuse 'is not a Forge v0.3.0-rk2 installation' RUSTKUBE_FORGE_HOME="$other" ./dev check
# Source toggle selects fork by default and upstream when requested.
expect 'fork' ./dev --print-forge-source
expect 'v0.3.0-rk2' ./dev --print-forge-version
expect 'v0.3.0-rk1' TEST_PLATFORM='Linux aarch64' ./dev --print-forge-version
expect 'v0.3.0-rk1' TEST_PLATFORM='Darwin arm64' ./kubectl/dev --print-forge-version
expect 'v0.3.0-rk2' ./kubectl/dev --print-forge-version
refuse 'has no pinned build' ./scripts/install-forge.sh v0.3.0-rk2 aarch64-unknown-linux-gnu fork
refuse 'has no pinned build' ./scripts/install-forge.sh v0.3.0-rk2 aarch64-apple-darwin fork
expect 'upstream' FORGE_SOURCE=upstream ./dev --print-forge-source
expect 'v0.3.0' RUSTKUBE_FORGE_SOURCE=upstream ./dev --print-forge-version
expect 'forge check' FORGE_SOURCE=upstream ./dev check
refuse 'must be fork or upstream' FORGE_SOURCE=bogus ./dev check

mkdir -p "$work/.cargo/bin"
mv "$bin/cargo-nextest" "$work/.cargo/bin/"
invoke ./scripts/verify-crate.sh rk-wire >"$work/scoped"
grep -Fxq 'cargo fmt -p rk-wire -- --check' "$work/scoped"
grep -Fxq 'forge run --locked --package xtask -- ci-fast --ledger conformance/ledger.toml' "$work/scoped"
grep -Fxq 'forge clippy --locked -p rk-wire --no-deps --all-targets -- -D warnings' "$work/scoped"
grep -Fxq 'forge test --fast --locked -p rk-wire' "$work/scoped"
grep -Fxq 'forge test --doc --locked -p rk-wire' "$work/scoped"
tail -1 "$work/scoped" | grep -q 'ALL CHECKS PASSED .*dev_tool=forge$'
# Explicit opt-in to cargo-nextest on Forge still works when requested.
invoke VERIFY_CRATE_USE_NEXTEST=1 ./scripts/verify-crate.sh rk-wire >"$work/scoped"
grep -Fxq 'forge --color=auto test --no-run --locked -p rk-wire' "$work/scoped"
# CI=true and RUSTKUBE_RELEASE_PIPELINE=1 stay on Forge; Cargo requires explicit RUSTKUBE_DEV_TOOL=cargo.
invoke CI=true ./scripts/verify-crate.sh rk-wire >"$work/scoped"
grep -Fxq 'forge test --fast --locked -p rk-wire' "$work/scoped"
tail -1 "$work/scoped" | grep -q 'ALL CHECKS PASSED .*dev_tool=forge$'
# An sccache config must not export CARGO_INCREMENTAL=1 onto Forge (which disables v0.2.3 incremental packs).
printf '[build]\nrustc-wrapper = "sccache"\n' > "$work/.cargo/config.toml"
invoke EXPECT_NO_CARGO_INCREMENTAL=1 ./scripts/verify-crate.sh rk-wire >"$work/scoped"
tail -1 "$work/scoped" | grep -q 'ALL CHECKS PASSED .*dev_tool=forge$'
rm "$work/.cargo/config.toml"
invoke RUSTKUBE_DEV_TOOL=cargo ./scripts/verify-crate.sh rk-wire >"$work/scoped"
grep -Fxq 'cargo nextest run --locked -p rk-wire' "$work/scoped"
tail -1 "$work/scoped" | grep -q 'ALL CHECKS PASSED .*dev_tool=cargo$'

scoped_failure() {
    local expected=$1 status=0
    shift
    invoke "$@" >"$work/scoped" 2>"$work/stderr" || status=$?
    if [[ $status != "$expected" ]] || grep -q 'ALL CHECKS PASSED' "$work/scoped"; then
        cat "$work/scoped" "$work/stderr" >&2
        echo "Expected exit $expected, got $status for $*" >&2
        exit 1
    fi
}
for builder in forge cargo; do
    scoped_failure 42 RUSTKUBE_DEV_TOOL="$builder" DOC_EXIT=42 ./scripts/verify-crate.sh rk-wire
    scoped_failure 43 RUSTKUBE_DEV_TOOL="$builder" LOCK_EXIT=43 ./scripts/verify-crate.sh rk-wire
    grep -Fq 'run --locked --package xtask -- ci-fast' "$work/scoped"
    scoped_failure 44 RUSTKUBE_DEV_TOOL="$builder" INSTALLED='1.100.1 1.87.0' MSRV_EXIT=44 ./scripts/verify-crate.sh rk-wire --msrv
done

# A Cargo subcommand can be present without a separate executable.
mv "$work/.cargo/bin/cargo-nextest" "$work/nextest"
# A system-wide plugin must not leak into the missing-executable fixtures.
for cmd in bash dirname git date grep sed; do
    ln -s "$(command -v "$cmd")" "$bin/$cmd"
done
scoped_failure 42 PATH="$bin" RUSTKUBE_DEV_TOOL=cargo PROBE_EXIT=0 NEXTEST_EXIT=42 ./scripts/verify-crate.sh rk-wire
grep -Fxq 'cargo nextest run --locked -p rk-wire' "$work/scoped"
scoped_failure 2 PATH="$bin" VERIFY_CRATE_USE_NEXTEST=1 PROBE_EXIT=0 ./scripts/verify-crate.sh rk-wire
grep -q 'Forge needs a cargo-nextest executable' "$work/stderr"
invoke PATH="$bin" RUSTKUBE_DEV_TOOL=forge PROBE_EXIT=1 ./scripts/verify-crate.sh rk-wire >"$work/scoped"
grep -Fxq 'forge test --fast --locked -p rk-wire' "$work/scoped"
grep -Fxq 'forge test --doc --locked -p rk-wire' "$work/scoped"
invoke PATH="$bin" RUSTKUBE_DEV_TOOL=cargo PROBE_EXIT=1 ./scripts/verify-crate.sh rk-wire >"$work/scoped"
grep -Fxq 'cargo test --locked -p rk-wire' "$work/scoped"
mv "$work/nextest" "$work/.cargo/bin/cargo-nextest"

# The test cache, on a small workspace: app -> lib, app reads data/ and tool walks to the root.
ws=$work/ws
pkg() { # name, then path dependencies as name:kind
    local name=$1 deps='' dep kind
    shift
    for dep in "$@"; do
        kind=null
        [[ $dep == *:dev ]] && kind='"dev"'
        deps+="${deps:+,}{\"path\":\"$ws/crates/${dep%%:*}\",\"kind\":$kind}"
    done
    printf '{"name":"%s","manifest_path":"%s/crates/%s/Cargo.toml","dependencies":[%s]}' "$name" "$ws" "$name" "$deps"
}
mkdir -p "$ws/scripts" "$ws/data" "$ws"/crates/{app,lib,leaf,tool}/{src,tests}
ws=$(cd "$ws" && pwd -P)
cp dev "$ws/"
cp scripts/verify-crate.sh scripts/test-cache.py "$ws/scripts/"
touch "$ws/Cargo.toml" "$ws/Cargo.lock" "$ws/data/app.json" "$ws/unrelated"
for name in app lib leaf tool; do touch "$ws/crates/$name/Cargo.toml" "$ws/crates/$name/src/lib.rs" "$ws/crates/$name/tests/t.rs"; done
echo 'const D: &str = include_str!("../../../data/app.json"); // env::var("APP_MODE")' > "$ws/crates/app/tests/t.rs"
echo 'Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")' > "$ws/crates/tool/tests/t.rs"
git -C "$ws" init -q
metadata="{\"packages\":[$(pkg app lib leaf:dev),$(pkg lib),$(pkg leaf),$(pkg tool)]}"
all='app lib leaf tool'
cached() { # expected retested crates, expected cached crates, then environment settings
    local tested=$1 hits=$2 flags='' name
    shift 2
    for name in $tested; do flags+=" -p $name"; done
    # shellcheck disable=SC2086
    if ! invoke VERIFY_CRATE_CACHE=1 METADATA="$metadata" EXPECT_TARGET_DIR="$ws/target/forge" "$@" \
        "$ws/scripts/verify-crate.sh" $all >"$work/scoped" 2>"$work/stderr" \
        || [[ $(grep -c '^forge test --fast ' "$work/scoped") != "$([[ -n $tested ]] && echo 1 || echo 0)" ]] \
        || { [[ -n $tested ]] && ! { grep -Fxq "forge test --fast --locked$flags" "$work/scoped" \
            && grep -Fxq "forge test --doc --locked$flags" "$work/scoped"; }; } \
        || ! grep -Fq 'forge clippy --locked -p app -p lib -p leaf -p tool ' "$work/scoped" \
        || ! tail -1 "$work/scoped" | grep -Eq "ALL CHECKS PASSED in [0-9]+s${hits:+ tests_cached=${hits// /,}} dev_tool=forge$"; then
        cat "$work/scoped" "$work/stderr" >&2
        echo "Expected '$tested' tested and '$hits' cached for: $*" >&2
        exit 1
    fi
}
cached "$all" ''
cached '' "$all"
cached "$all" '' VERIFY_CRATE_CACHE=0
cached "$all" '' CI=true
echo '// edited' >> "$ws/crates/lib/src/lib.rs"      # a dependent is retested, and so is a whole-repo crate
cached 'app lib tool' 'leaf'
echo '// edited' >> "$ws/crates/lib/tests/t.rs"      # a dependency's own tests are not an input
cached 'lib tool' 'app leaf'
echo '// edited' >> "$ws/crates/leaf/src/lib.rs"     # a dev-dependency is
cached 'app leaf tool' 'lib'
touch "$ws/crates/lib/src/untracked.rs"
cached 'app lib tool' 'leaf'
echo '{}' > "$ws/data/app.json"
cached 'app tool' 'lib leaf'
echo edited > "$ws/unrelated"
cached 'tool' 'app lib leaf'
echo edited > "$ws/Cargo.lock"
cached "$all" ''
cached "$all" '' RK_REQUIRE_PRIVILEGED=1
cached 'app' 'lib leaf tool' APP_MODE=x              # named only by app's sources
cached "$all" '' VERSION=1.99.1 EXPECT_BACKEND="$home/backend/1.99.1/$plugin"
cached '' "$all"
# Failures, edits made while the tests run, and expired passes are not reused.
echo '// broken' >> "$ws/crates/leaf/tests/t.rs"
scoped_failure 42 VERIFY_CRATE_CACHE=1 METADATA="$metadata" EXPECT_TARGET_DIR="$ws/target/forge" DOC_EXIT=42 "$ws/scripts/verify-crate.sh" leaf
cached 'leaf tool' 'app lib'
echo '// edited' >> "$ws/crates/leaf/tests/t.rs"
cp "$ws/crates/leaf/tests/t.rs" "$work/before"
cached 'leaf tool' 'app lib' EDIT_DURING_TEST="$ws/crates/leaf/tests/t.rs"
cp "$work/before" "$ws/crates/leaf/tests/t.rs"
cached 'leaf tool' 'app lib'
cached '' "$all"
touch -t 202001010000 "$work/cache/rustkube/verify-crate"/*
cached "$all" ''
# Without Python or usable metadata every crate is tested.
invoke VERIFY_CRATE_CACHE=1 ./scripts/verify-crate.sh rk-wire >"$work/scoped"
grep -Fq 'test cache unavailable' "$work/scoped"
grep -Fxq 'forge test --fast --locked -p rk-wire' "$work/scoped"
invoke PATH="$bin" VERIFY_CRATE_CACHE=1 METADATA="$metadata" ./scripts/verify-crate.sh rk-wire >"$work/scoped"
grep -Fxq 'forge test --fast --locked -p rk-wire' "$work/scoped"

# Forge is used across dev, release, and CI; Cargo stays only for formatting, explicit toolchains,
# and manual RUSTKUBE_DEV_TOOL=cargo overrides.
expect 'cargo check' RUSTKUBE_DEV_TOOL=cargo ./dev check
expect 'cargo fmt --all -- --check' ./dev fmt --all -- --check
expect 'cargo +1.87.0 check' ./dev +1.87.0 check
expect 'forge test' CI=true ./dev test
expect 'forge test' RUSTKUBE_RELEASE_PIPELINE=1 ./dev test
expect 'forge build -r' ./dev build -r
expect 'forge build -qr' ./dev build -qr
expect 'forge build --release' ./dev build --release
expect 'forge build --profile gate' ./dev build --profile gate
expect 'forge build --profile=release-pgo' ./dev build --profile=release-pgo
expect 'forge --color=auto test --no-run --cargo-profile release' ./dev nextest run --cargo-profile release
expect 'forge bench' ./dev bench
expect 'cargo bench' RUSTKUBE_DEV_TOOL=cargo ./dev bench
expect 'forge bench' CI=true ./dev bench
expect 'forge bench' RUSTKUBE_RELEASE_PIPELINE=1 ./dev bench
expect 'cargo publish --dry-run' ./dev publish --dry-run
[[ $(invoke EXPECT_TARGET_DIR="$PWD/target" RUSTKUBE_IDLE_LAYOUT=0 ./scripts/build-release.sh) == 'forge build --locked --workspace '*'--profile release' ]]
# Idle layout: build with symbols, trace, then build the requested binaries in that order.
if [[ $(uname -sm) == 'Linux x86_64' ]]; then
    printf '#!/bin/sh\n' > "$pybin/ld.lld"
    chmod +x "$pybin/ld.lld"
    layout=$(invoke PATH="$pybin:$bin:/usr/bin:/bin" CARGO_TARGET_DIR="$work/t" EXPECT_TARGET_DIR="$work/t" ./scripts/build-release.sh --bin rustkube --bin rk-shadow-mirror 2>/dev/null)
    mapfile -t layout <<<"$layout"
    [[ ${#layout[@]} == 4 && ${layout[0]} == 'forge build '*' --profile release --bin rustkube' ]]
    [[ ${layout[1]} == "python3 -B $PWD/tools/idle-layout/trace_idle.py --out "* ]]
    [[ ${layout[2]} == 'forge build '*' --profile release --bin rustkube --bin rk-shadow-mirror' ]]
    [[ ${layout[3]} == "python3 -B $PWD/tools/idle-layout/trace_idle.py --verify --bin "* ]]
    used=$work/t/idle-layout/x86_64-unknown-linux-gnu.order
    [[ $(cat "$used") == traced ]]
    # A saved list repeats the build without tracing, also when it is the file the last build left.
    order=(PATH="$pybin:$bin:/usr/bin:/bin" CARGO_TARGET_DIR="$work/t" EXPECT_TARGET_DIR="$work/t")
    invoke "${order[@]}" RUSTKUBE_IDLE_LAYOUT="$used" ./scripts/build-release.sh --bin rustkube > "$work/layout" 2>/dev/null
    [[ $(cut -d' ' -f1,2 "$work/layout") == $'forge build\npython3 -B' && $(cat "$used") == traced ]]
    grep -q -- '--verify' "$work/layout"
    # A list that is missing or cannot be used is an error, not a build without it.
    if invoke "${order[@]}" RUSTKUBE_IDLE_LAYOUT="$work/none" ./scripts/build-release.sh > "$work/layout" 2>/dev/null; then exit 1; fi
    if invoke "${order[@]}" RUSTKUBE_IDLE_LAYOUT="$used" RUSTKUBE_USE_LLD=0 ./scripts/build-release.sh >> "$work/layout" 2>/dev/null; then exit 1; fi
    [[ ! -s $work/layout ]]
    # No list, no release: a failed trace must stop the build, and leave no older list behind.
    echo old > "$used"
    if invoke "${order[@]}" TRACE_EXIT=1 ./scripts/build-release.sh > "$work/layout" 2>/dev/null; then exit 1; fi
    [[ $(grep -c '^forge' "$work/layout") == 1 && ! -e $used ]]
    rm "$pybin/ld.lld"
fi

# Release & load-test binaries: Forge PGO by default (including CI=true), with explicit Cargo control.
expect "python3 -B $PWD/tools/forge-pgo/forge_pgo.py --forge $home/bin/forge mixed" PATH="$pybin:$bin:/usr/bin:/bin" RUSTKUBE_FORGE_VERSION=v0.2.2 ./dev release mixed
expect "python3 -B $PWD/tools/forge-pgo/forge_pgo.py --forge $up_home/bin/forge z" PATH="$pybin:$bin:/usr/bin:/bin" FORGE_SOURCE=upstream EXPECT_FORGE_VERSION=v0.3.0 ./dev release z
expect 'cargo build --release --locked -p rustkube --bin rustkube' RUSTKUBE_DEV_TOOL=cargo ./dev release
expect "python3 -B $PWD/tools/forge-pgo/forge_pgo.py --forge $home/bin/forge" PATH="$pybin:$bin:/usr/bin:/bin" RUSTKUBE_RELEASE_PIPELINE=1 ./dev release
refuse 'takes no options' RUSTKUBE_DEV_TOOL=cargo ./dev release mixed
load_path="$pybin:$bin:/usr/bin:/bin"
load="python3 $PWD/tools/load-test/load_test.py"
expect "$load --duration 1" PATH="$load_path" tools/load-test/run.sh --duration 1
grep -Fxq "python3 -B $PWD/tools/forge-pgo/forge_pgo.py --forge $home/bin/forge z" "$work/stderr"
expect "$load" PATH="$load_path" CI=true tools/load-test/run.sh
grep -Fxq "python3 -B $PWD/tools/forge-pgo/forge_pgo.py --forge $home/bin/forge z" "$work/stderr"
expect "$load" PATH="$load_path" RUSTKUBE_DEV_TOOL=cargo RK_LOAD_TEST_BUILD=forge-mixed tools/load-test/run.sh
grep -q 'forge_pgo.py --forge .* mixed$' "$work/stderr"
for override in RK_LOAD_TEST_BUILD=cargo RUSTKUBE_DEV_TOOL=cargo; do
    expect "$load" PATH="$load_path" "$override" tools/load-test/run.sh
    grep -Fxq 'cargo build --release --locked -p rustkube --bin rustkube' "$work/stderr"
done
expect "$load --bin-dir /prebuilt" PATH="$load_path" tools/load-test/run.sh --bin-dir /prebuilt
[[ ! -s $work/stderr ]]
expect "$load" PATH="$load_path" RK_LOAD_TEST_BIN_DIR=/prebuilt tools/load-test/run.sh
[[ ! -s $work/stderr ]]
expect "$load --help" PATH="$load_path" tools/load-test/run.sh --help
[[ ! -s $work/stderr ]]
if invoke RK_LOAD_TEST_BUILD=llvm tools/load-test/run.sh >/dev/null 2>&1; then exit 1; fi

# No silent fallback: unsupported toolchains and a missing Forge stop the build.
refuse 'has no Forge v0.3.0-rk2 backend' VERSION=1.87.0 ./dev build
refuse 'not RUSTUP_TOOLCHAIN=1.87.0' RUSTUP_TOOLCHAIN=1.87.0 ./dev check
refuse 'rustup toolchain install 1.100.1' INSTALLED= ./dev check
refuse 'RUSTKUBE_DEV_TOOL must be' RUSTKUBE_DEV_TOOL=llvm ./dev check
status=0
invoke FORGE_EXIT=42 ./dev check >/dev/null || status=$?
[[ $status == 42 ]]
rm "$home/.rustkube-forge"
refuse 'offline mode was requested' ./dev check --offline
refuse 'offline mode was requested' ./dev test --frozen
refuse 'offline mode was requested' ./dev release --offline
refuse 'offline mode was requested' FORGE_OFFLINE=1 ./dev check
rm "$home/bin/forge"
if invoke ./dev check >"$work/log" 2>&1; then exit 1; fi
grep -q 'checksum mismatch' "$work/log"
if grep -q '^cargo ' "$work/log"; then exit 1; fi
[[ ! -e $home/bin/forge && ! -e $home/.rustkube-forge && ! -e $work/unexpected-install ]]
echo 'Development, benchmark and release routing passed'
