#!/usr/bin/env bash
# Invoked by ./dev on the first build. No global install or shell changes.
set -euo pipefail
umask 077
version=$1
host=$2
[[ $version == v0.2.0 ]] || { echo "install-forge.sh only knows the digests for v0.2.0" >&2; exit 2; }
# Signed release manifest for 0xtlt/forge at 3d67651fed3d7c99d6664f549d66b2c7a3504063.
case "$host" in
    x86_64-unknown-linux-gnu) digest=d7393143ce863f1f8987c6c6735146918d42846a2f5b22df7fa3643b02dabcd1 ;;
    aarch64-unknown-linux-gnu) digest=f70bd7211f37cbd4bb38960b0fa789ee45fe9c6cf03247ea7138eb18e6de3fee ;;
    aarch64-apple-darwin) digest=fbf9df2e8b109f3241b2130adabb8c2313338194b38fccd4c4a3cb4fab2fefa0 ;;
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
