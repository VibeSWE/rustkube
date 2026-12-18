#!/usr/bin/env bash
# Invoked by ./dev on the first build and by CI workflows. No global install or shell changes.
#
# Usage:
#   FORGE_HOME=/path scripts/install-forge.sh <version> <host> [fork|upstream]
#
# Source defaults to RUSTKUBE_FORGE_SOURCE, then FORGE_SOURCE, then "fork":
#   fork     VibeSWE/forge v0.2.3-rk2 (Stage 2 PGO on ubuntu-22.04(-arm), glibc <= 2.35; macOS v0.2.3-rk1)
#   upstream 0xtlt/forge v0.2.3       (requires glibc >= 2.39 on Linux, SHA-256 + SSH signature)
set -euo pipefail
umask 077
version=$1
host=$2
source=${3:-${RUSTKUBE_FORGE_SOURCE:-${FORGE_SOURCE:-fork}}}

case "$source" in
    fork)
        case "$version" in
            v0.2.3|v0.2.3-rk2) version=v0.2.3-rk2 ;;
            v0.2.3-rk1) version=v0.2.3-rk1 ;;
            *) echo "install-forge.sh (fork) only knows the digests for v0.2.3-rk2 (and v0.2.3-rk1 on macOS)" >&2; exit 2 ;;
        esac
        repo=VibeSWE/forge
        verify_sig=0
        # SHA-256 digests for VibeSWE/forge v0.2.3-rk2 (d0470118, Stage 2 PGO on Linux);
        # macOS falls back to v0.2.3-rk1 (49afef94) until macos-15 runner pool completes rk2.
        case "$host" in
            x86_64-unknown-linux-gnu)
                version=v0.2.3-rk2
                digest=110f626fbcf73d3e96c692c4d32b114046245f18567c1ba86eaf30b4ff668c37 ;;
            aarch64-unknown-linux-gnu)
                version=v0.2.3-rk2
                digest=8dafd08747aed105ad5e7f710fd804aea627b45a6fe6d87b55ff3fcf675e194f ;;
            aarch64-apple-darwin)
                version=v0.2.3-rk1
                digest=0ed36c91d6ac84b62573cf5eb12f83b8358171ba2047b005f91875b4622bf62d ;;
            *) echo "install-forge.sh (fork) has no pinned build for $host" >&2; exit 2 ;;
        esac
        ;;
    upstream)
        [[ $version == v0.2.3 ]] || { echo "install-forge.sh (upstream) only knows the digests for v0.2.3" >&2; exit 2; }
        # Upstream 0xtlt/forge v0.2.3 bin/forge links against GLIBC_2.39.
        if [[ $host == *-linux-gnu ]] && command -v ldd >/dev/null 2>&1; then
            glibc=$(ldd --version 2>&1 | head -n1 | grep -oE '[0-9]+\.[0-9]+$' || true)
            if [[ -n $glibc && $(printf '%s\n2.39\n' "$glibc" | sort -V | head -n1) != "2.39" ]]; then
                echo "Upstream Forge $version requires glibc >= 2.39 (host has glibc $glibc). Use FORGE_SOURCE=fork on Ubuntu 22.04 / glibc 2.35." >&2
                exit 2
            fi
        fi
        repo=0xtlt/forge
        verify_sig=1
        # Signed release manifest for 0xtlt/forge at 1a743bd24ca2e8a974fd0e7007f985ef19d27873.
        case "$host" in
            x86_64-unknown-linux-gnu)  digest=6939a0acb84feeb51ce298de09a2f07b8b926da27bd9021d62ca0ac027f6b432 ;;
            aarch64-unknown-linux-gnu) digest=4d71e975668f456607d8bfdfdc415598e4633df59abc3fd3dbc0e37a62ea125a ;;
            aarch64-apple-darwin)      digest=9fd8a1cf9aa30a39a19396dcbc19ee9ab36ffb41aff7a52450598f945d1fffb6 ;;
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
