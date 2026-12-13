#!/usr/bin/env bash
# Reproduce one RC on a disposable Ubuntu runner. rc_ci.py has checked
# the commit against the release branch and the profile against Cargo.toml.
set -euo pipefail

source_dir="$RUNNER_TEMP/ha-source"
manifest="$RUNNER_TEMP/ha-rc/$SIDE/manifest.json"
mkdir -p "$source_dir" stage/bin
git archive "$RC_COMMIT" | tar -x -C "$source_dir"

# GCC startup objects affect the release digest even with the same rustc.
# RC13 and RC14 used different Ubuntu revisions of GCC 13.
sudo apt-get update -qq
sudo apt-get install -y -qq protobuf-compiler "gcc-13=$RC_GCC" \
    "gcc-13-x86-64-linux-gnu=$RC_GCC" "libgcc-13-dev=$RC_GCC"
dpkg-query -W gcc-13 gcc-13-x86-64-linux-gnu libgcc-13-dev libc6-dev
rustup toolchain install "$RC_RUSTC" --profile minimal --no-self-update
toolchain=$(dirname "$(rustup which --toolchain "$RC_RUSTC" rustc)")
"$toolchain/rustc" -V

# Registry paths are embedded in the binaries. Match the RC builder's
# /root/.cargo and build separately to avoid unifying features across packages.
for binary in rustkube rk-shadow-mirror; do
    (
        cd "$source_dir"
        sudo env -i HOME=/root CARGO_HOME=/root/.cargo CARGO_INCREMENTAL=0 \
            PATH="$toolchain:/usr/local/bin:/usr/bin:/bin" \
            cargo build --locked --release -p "$binary" --bin "$binary"
    )
    install -m 0755 "$source_dir/target/release/$binary" "stage/bin/$binary"
done
(
    cd stage/bin
    for alias in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do
        ln -s rustkube "$alias"
    done
    sha256sum rustkube rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch rk-shadow-mirror > SHA256SUMS
)
python3 -IB tools/release-candidate/rc.py verify --rc "$manifest" --commit "$RC_COMMIT" --bin-dir stage/bin
