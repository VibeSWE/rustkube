#!/usr/bin/env bash
# F-205 stress (never lands): one rk-controller-manager suite test, isolated
# and under CPU load; prints each failure's runtime and assert message.
set -u
L=$(( $(nproc) * 2 ))
T=workloads::r2::r2_daemonset_unbound_pods_and_unavailable_old_pods_consume_budget
cargo test --locked -p rk-controller-manager --test suite --no-run > build.log 2>&1
BIN=$(sed -n 's/.*Executable .*(\(.*suite-[0-9a-f]*\)).*/\1/p' build.log | tail -1)
[ -n "$BIN" ] || { tail -30 build.log; exit 1; }
echo "BIN=$BIN nproc=$(nproc)"; "$BIN" --list | grep -F "$T" || exit 1
mkdir -p out
run() {
  local s e; s=$(date +%s%N)
  if "$BIN" "$T" --exact > "out/$1.log" 2>&1; then rm -f "out/$1.log"; else
    e=$(( ($(date +%s%N) - s) / 1000000 ))
    echo "FAIL $1 ${e}ms $(grep -a 'condition violated\|panicked at\|timed out' "out/$1.log" | tail -1)"
  fi
}
export -f run; export BIN T
seq 1 300 | xargs -P 1 -I{} bash -c 'run iso-{}' | tee f-iso.txt
echo "F205 ISOLATED: $(grep -c FAIL f-iso.txt) of 300"
for i in $(seq 1 $L); do (while :; do :; done) & done
seq 1 300 | xargs -P $L -I{} bash -c 'run load-{}' | tee f-load.txt
kill $(jobs -p) 2>/dev/null
echo "F205 LOAD: $(grep -c FAIL f-load.txt) of 300 (-P$L + $L busy loops)"
