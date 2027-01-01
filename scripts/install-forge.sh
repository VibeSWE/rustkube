#!/usr/bin/env bash
# Invoked by ./dev on the first build and by CI workflows. No global install or shell changes.
#
# Usage:
#   FORGE_HOME=/path scripts/install-forge.sh <version> <host> [fork|upstream]
#
# Source defaults to RUSTKUBE_FORGE_SOURCE, then FORGE_SOURCE, then "fork":
#   fork     VibeSWE/forge v0.3.0-rk2 on Linux x86-64, v0.3.0-rk1 on Linux ARM64 and macOS Apple Silicon
#   upstream 0xtlt/forge v0.3.0       (requires glibc >= 2.39 on Linux, SHA-256 + SSH signature)
set -euo pipefail
umask 077
version=$1
host=$2
source=${3:-${RUSTKUBE_FORGE_SOURCE:-${FORGE_SOURCE:-fork}}}

case "$source" in
    fork)
        repo=VibeSWE/forge
        verify_sig=0
        if [[ $version == v0.3.0 ]]; then
            case "$host" in
                x86_64-unknown-linux-gnu) version=v0.3.0-rk2 ;;
                *) version=v0.3.0-rk1 ;;
            esac
        fi
        # Each digest is bound to both a release tag and its host.
        case "$version/$host" in
            v0.3.0-rk2/x86_64-unknown-linux-gnu)
                digest=bd61043ee5c356358560f2eaf233428ea8870af4e861600af038f22d5a2a5ae7 ;;
            v0.3.0-rk1/x86_64-unknown-linux-gnu)
                digest=397eb291fae029ea041e468cf25fb5ebed205aa3dd206dfce09e7645571bbff9 ;;
            v0.3.0-rk1/aarch64-unknown-linux-gnu)
                digest=f2e5988a37f17502a598cb048edf4ac6ca807f0741ffcad7d728c2c37231bfa6 ;;
            v0.3.0-rk1/aarch64-apple-darwin)
                digest=20a23b8ce603b386799c6d8daeb7219f57094260022000474624fea7b0ffb621 ;;
            *) echo "install-forge.sh (fork) has no pinned build for $version on $host" >&2; exit 2 ;;
        esac
        ;;
    upstream)
        [[ $version == v0.3.0 ]] || { echo "install-forge.sh (upstream) only knows the digests for v0.3.0" >&2; exit 2; }
        # Upstream 0xtlt/forge v0.3.0 bin/forge links against GLIBC_2.39.
        if [[ $host == *-linux-gnu ]] && command -v ldd >/dev/null 2>&1; then
            glibc=$(ldd --version 2>&1 | head -n1 | grep -oE '[0-9]+\.[0-9]+$' || true)
            if [[ -n $glibc && $(printf '%s\n2.39\n' "$glibc" | sort -V | head -n1) != "2.39" ]]; then
                echo "Upstream Forge $version requires glibc >= 2.39 (host has glibc $glibc). Use FORGE_SOURCE=fork on Ubuntu 22.04 / glibc 2.35." >&2
                exit 2
            fi
        fi
        repo=0xtlt/forge
        verify_sig=1
        # Signed release manifest for 0xtlt/forge v0.3.0 (8c138bdd0157).
        case "$host" in
            x86_64-unknown-linux-gnu)  digest=e2f921c2a88765954240a2792266e385a6cbb1c0570dd123e7ba763e0b007ceb ;;
            aarch64-unknown-linux-gnu) digest=76e9ace42aec461f8e4ea5b189078f10dde161746b4520e2f121835abbeb47d5 ;;
            aarch64-apple-darwin)      digest=f0a09017ce229f696278d63c19e6d25d1ed1023b75352d53e3baacda987d0e09 ;;
            *) echo "install-forge.sh (upstream) has no pinned build for $host" >&2; exit 2 ;;
        esac
        ;;
    *)
        echo "install-forge.sh: source must be fork or upstream (got '$source')" >&2
        exit 2
        ;;
esac

archive=forge-$version-$host.tar.gz
url=https://github.com/$repo/releases/download/$version/$archive
echo "Installing RustKube's pinned Forge $version ($source: $repo) for $host in ${FORGE_HOME:?}" >&2
mkdir -p "$FORGE_HOME"
stage=$(mktemp -d "$FORGE_HOME/.install.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cd "$stage"
fetch() {
    curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 2 --max-time 180 "$1" -o "$2"
}
fetch "$url" "$archive"
if command -v sha256sum >/dev/null; then
    actual=$(sha256sum "$archive")
else
    actual=$(shasum -a 256 "$archive")
fi
if [[ ${actual%% *} != "$digest" ]]; then
    echo "Forge checksum mismatch. Refusing to install." >&2
    exit 1
fi
if [[ $verify_sig == 1 ]]; then
    fetch "$url.sig" "$archive.sig"
    echo 'releases@forge.prismsdk.dev namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPxKcLxTyESB03w5BRvfMhwcy0bmDVygSPo6IH/Ulu2f' > allowed_signers
    ssh-keygen -Y verify -f allowed_signers -I releases@forge.prismsdk.dev -n file -s "$archive.sig" < "$archive" >&2
fi

ext=so
if [[ $host == *-darwin ]]; then ext=dylib; fi
plugin=librustc_codegen_forge.$ext
mkdir unpacked
tar -xzf "$archive" -C unpacked
# The archive is verified, but still refuse links and unexpected names.
for f in bin/forge "backend/$plugin" LICENSE-APACHE LICENSE-MIT; do
    [[ -f unpacked/$f && ! -L unpacked/$f ]] || { echo "Forge archive has no $f" >&2; exit 1; }
done
mkdir -p "$FORGE_HOME/bin" "$FORGE_HOME/backend"
# Bundled plugins for other toolchains, such as 1.99.1, live in backend/<toolchain>/.
for extra in unpacked/backend/*/"$plugin"; do
    [[ -e $extra ]] || continue
    sub=$(basename "$(dirname "$extra")")
    case "$sub" in
        *[!A-Za-z0-9._+-]*|-*|.*) echo "Forge archive has an invalid backend directory: $sub" >&2; exit 1 ;;
    esac
    [[ -f $extra && ! -L $extra && ! -L unpacked/backend/$sub ]] || { echo "Forge archive has an invalid backend: $sub" >&2; exit 1; }
    mkdir -p "$FORGE_HOME/backend/$sub"
    mv "$extra" "$FORGE_HOME/backend/$sub/"
done
mv "unpacked/backend/$plugin" "$FORGE_HOME/backend/"
mv unpacked/LICENSE-APACHE unpacked/LICENSE-MIT "$FORGE_HOME/"
if [[ -f unpacked/manifest.json && ! -L unpacked/manifest.json ]]; then
    mv unpacked/manifest.json "$FORGE_HOME/"
fi
# Publish the executable and the marker ./dev checks last, after all files they need are in place.
mv unpacked/bin/forge "$FORGE_HOME/bin/"
echo "$version" > "$FORGE_HOME/.rustkube-forge"
