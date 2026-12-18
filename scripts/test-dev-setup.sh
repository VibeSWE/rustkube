#!/usr/bin/env bash
# Exercise `./dev setup` on fresh and partly prepared hosts with fake rustup, rustc and cargo.
# No network, no Rust installation, and nothing outside a temporary directory changes.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bin=$work/bin
home=$work/cache/rustkube/forge/v0.2.3/x86_64-unknown-linux-gnu
plugin=librustc_codegen_forge.so
mkdir -p "$bin" "$home/bin" "$home/backend/1.99.1"
touch "$home/backend/$plugin" "$home/backend/1.99.1/$plugin"
echo v0.2.3 > "$home/.rustkube-forge"

# $STATE lists "<toolchain> <binary>" lines for what is installed; $LOG records every rustup call.
cat > "$bin/rustup" <<'EOF'
#!/usr/bin/env bash
echo "rustup $*" >> "$LOG"
case "$1" in
    --version) exit 0 ;;
    which) [[ $RUSTUP_AUTO_INSTALL == 0 ]] || exit 9
           grep -Fxq "$3 $4" "$STATE" ;;
    toolchain) [[ $2 == install ]] || exit 9
           for b in rustc cargo; do echo "$3 $b"; done >> "$STATE"
           [[ " $* " != *" --component clippy,rustfmt "* ]] || printf '%s cargo-clippy\n%s rustfmt\n' "$3" "$3" >> "$STATE" ;;
    component) [[ "$2 $3 $5 $6" == 'add --toolchain clippy rustfmt' ]] || exit 9
           printf '%s cargo-clippy\n%s rustfmt\n' "$4" "$4" >> "$STATE" ;;
    *) exit 9 ;;
esac
EOF
cat > "$bin/rustc" <<'EOF'
#!/usr/bin/env bash
v=${RUSTUP_TOOLCHAIN:-${DEFAULT:?no default toolchain}}
case "$*" in
    -vV) printf 'release: %s\nhost: x86_64-unknown-linux-gnu\n' "$v" ;;
    -V) echo "rustc $v (fake)" ;;
    '--print sysroot') echo "$HOME" ;;
    *) exit 2 ;;
esac
EOF
cat > "$bin/cargo" <<'EOF'
#!/usr/bin/env bash
v=${RUSTUP_TOOLCHAIN:-${DEFAULT:-}}
if [[ $1 == +* ]]; then v=${1#+}; shift; fi
[[ -n $v ]] || exit 1
[[ $1 == --version ]] && exit 0
echo "cargo[$v] $*"
EOF
cat > "$home/bin/forge" <<'EOF'
#!/usr/bin/env bash
echo "forge[$RUSTUP_TOOLCHAIN] $*"
EOF
chmod +x "$bin"/* "$home/bin/forge"

reset() { : > "$work/state"; : > "$work/log"; for line in "$@"; do echo "$line" >> "$work/state"; done; }
full() { printf '%s\n' "$1 rustc" "$1 cargo" "$1 cargo-clippy" "$1 rustfmt"; }
invoke() {
    env -i PATH="$bin:/usr/bin:/bin" HOME="$work" XDG_CACHE_HOME="$work/cache" \
        STATE="$work/state" LOG="$work/log" "$@"
}
fail() { cat "$work/out" "$work/err" "$work/log" >&2; echo "FAIL: $*" >&2; exit 1; }
ok() { invoke "$@" >"$work/out" 2>"$work/err" || fail "$*"; }
refuse() {
    local reason=$1 status=0
    shift
    invoke "$@" >"$work/out" 2>"$work/err" || status=$?
    if [[ $status == 0 ]] || ! grep -q "$reason" "$work/err"; then
        fail "expected refusal '$reason' for $*"
    fi
}
logged() { grep -Fxq "$1" "$work/log" || fail "rustup call '$1' missing"; }
never() { ! grep -Eq "$1" "$work/log" || fail "unexpected rustup call matching '$1'"; }

# A fresh host whose default toolchain has no Forge backend: setup installs the pinned
# toolchain with clippy and rustfmt, and never touches the default or overrides.
reset "$(full 1.92.0)"
refuse 'Run ./dev setup' DEFAULT=1.92.0 ./dev check
never 'install|component'
ok DEFAULT=1.92.0 ./dev setup
logged 'rustup toolchain install 1.100.1 --profile minimal --no-self-update --component clippy,rustfmt'
never '^rustup (default|override|set|self) '
[[ $(tail -1 "$work/out") == 'rustc 1.100.1 (fake)' ]] || fail 'setup names the toolchain last'
grep -Fq 'ready: Forge v0.2.3' "$work/err" || fail 'setup reports readiness'
ok DEFAULT=1.92.0 ./dev check
[[ $(cat "$work/out") == 'forge[1.100.1] check' ]] || fail 'Forge after setup'
ok DEFAULT=1.92.0 ./dev fmt --all -- --check
[[ $(cat "$work/out") == 'cargo[1.92.0] fmt --all -- --check' ]] || fail 'fmt keeps the default'
# Setup is idempotent and installs nothing more.
: > "$work/log"
ok DEFAULT=1.92.0 ./dev setup
never 'install|component'

# A host with no default toolchain at all: Cargo's own commands use the prepared one.
ok ./dev fmt --all -- --check
[[ $(cat "$work/out") == 'cargo[1.100.1] fmt --all -- --check' ]] || fail 'fmt without a default'
ok ./dev +1.92.0 check
[[ $(cat "$work/out") == 'cargo[1.92.0] check' ]] || fail 'explicit +toolchain is kept'

# An installed supported toolchain is selected; missing components are added to it only.
reset "$(full 1.92.0)" '1.99.1 rustc' '1.99.1 cargo'
ok DEFAULT=1.92.0 ./dev setup
logged 'rustup component add --toolchain 1.99.1 clippy rustfmt'
never 'toolchain install'
[[ $(tail -1 "$work/out") == 'rustc 1.99.1 (fake)' ]] || fail 'selected 1.99.1'

# An explicit supported RUSTUP_TOOLCHAIN is installed as asked; unsupported ones are refused.
reset
ok RUSTUP_TOOLCHAIN=1.99.1 ./dev setup
logged 'rustup toolchain install 1.99.1 --profile minimal --no-self-update --component clippy,rustfmt'
refuse 'not RUSTUP_TOOLCHAIN=stable' RUSTUP_TOOLCHAIN=stable ./dev setup
never 'install 1.100.1'

# --msrv adds 1.87.0 for verify-crate --msrv, which refuses early without it.
reset "$(full 1.100.1)"
refuse 'Run ./dev setup --msrv' ./scripts/verify-crate.sh rk-wire --msrv
[[ ! -s $work/out ]] || fail 'verify-crate stops before running steps'
ok ./dev setup --msrv
logged 'rustup toolchain install 1.87.0 --profile minimal --no-self-update'

# Offline, release-pipeline and Cargo selections: nothing is installed.
reset "$(full 1.92.0)"
refuse 'offline mode was requested' DEFAULT=1.92.0 ./dev setup --offline
refuse 'offline mode was requested' DEFAULT=1.92.0 CARGO_NET_OFFLINE=true ./dev setup
refuse 'offline mode was requested' DEFAULT=1.92.0 FORGE_OFFLINE=1 ./dev setup
ok DEFAULT=1.92.0 RUSTKUBE_RELEASE_PIPELINE=1 ./dev setup
ok DEFAULT=1.92.0 RUSTKUBE_DEV_TOOL=cargo ./dev setup
grep -q 'nothing to set up' "$work/err" || fail 'Cargo selection is a no-op'
refuse 'usage: ./dev setup' DEFAULT=1.92.0 ./dev setup --bogus
never 'install|component'
# A missing Forge download is refused offline after the toolchain is ready.
reset "$(full 1.100.1)"
rm "$home/.rustkube-forge"
refuse 'Forge v0.2.3 is not cached and offline' ./dev setup --offline
never 'install|component'
echo 'Development setup passed'
