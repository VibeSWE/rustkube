#!/usr/bin/env bash
# Invoked by ./dev on the first build. No global install or shell changes.
set -euo pipefail
umask 077
version=$1
host=$2
[[ $version == v0.2.1 ]] || { echo "install-forge.sh only knows the digests for v0.2.1" >&2; exit 2; }
# Signed release manifest for 0xtlt/forge at 349bab09df746bb4e036789a39e9a7d60cc1ce93.
case "$host" in
    x86_64-unknown-linux-gnu) digest=c0ef07cbb359d02af875eb5a8d3506b49740d61c0268fc78add5ac572efb0c6d ;;
    aarch64-unknown-linux-gnu) digest=41705071d504c57228c2a0da7f0bfe19184d27ab6843bf226d203a027e2e4076 ;;
    aarch64-apple-darwin) digest=cf33eab8d4299fc9529e4c20165ac5b6ed4c8d30de25bd7bf536dbe3be1e2938 ;;
    *) exit 2 ;;
esac
archive=forge-$version-$host.tar.gz
url=https://github.com/0xtlt/forge/releases/download/$version/$archive
echo "Installing RustKube's pinned Forge $version for $host in ${FORGE_HOME:?}" >&2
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
fetch "$url.sig" "$archive.sig"
echo 'releases@forge.prismsdk.dev namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPxKcLxTyESB03w5BRvfMhwcy0bmDVygSPo6IH/Ulu2f' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@forge.prismsdk.dev -n file -s "$archive.sig" < "$archive" >&2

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
