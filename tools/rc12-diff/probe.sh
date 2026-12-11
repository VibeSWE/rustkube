#!/usr/bin/env bash
# Branch-only (never lands): F-296 / F-297 minimal inputs against one API server.
# usage: probe.sh <kubectl> <kubeconfig> <label> <outdir>
set -uo pipefail
K="$1"; KC="$2"; L="$3"; O="$4"; mkdir -p "$O"
k() { "$K" --kubeconfig "$KC" "$@"; }
mf() { k -n f296 get cm cm -o json | jq -c '{data:.data, mf:[.metadata.managedFields[]|{m:.manager,op:.operation,f:.fieldsV1}]}'; }
cmy() { # name data-json
  printf '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"%s","namespace":"f296"}%s}\n' "$1" "$2"; }
echo "== F-296 ($L)" | tee "$O/f296.txt"
k create ns f296 >/dev/null
k -n f296 create configmap cm --from-literal=a=2 --field-manager=u0 >/dev/null 2>"$O/s1.err"; echo "step1 update u0 a=2 rc=$? $(mf)" | tee -a "$O/f296.txt"
cmy cm ',"data":{"a":"1"}' | k apply --server-side --force-conflicts --field-manager=m1 -f - >/dev/null 2>"$O/s2.err"; echo "step2 apply m1 force a=1 rc=$? $(mf)" | tee -a "$O/f296.txt"
cmy cm '' | k apply --server-side --field-manager=m1 -f - >/dev/null 2>"$O/s3.err"; echo "step3 apply m1 {} rc=$? $(mf)" | tee -a "$O/f296.txt"
cmy cm ',"data":{"a":"1"}' | k apply --server-side --field-manager=m0 -f - >/dev/null 2>"$O/s4.err"; rc=$?
echo "step4 apply m0 a=1 rc=$rc err=$(tr '\n' ' ' < "$O/s4.err" | cut -c1-300) $(mf)" | tee -a "$O/f296.txt"
[ $rc = 0 ] && r4=OK || r4=CONFLICT
echo "== F-297 ($L)" | tee "$O/f297.txt"
k -n f296 create configmap hot >/dev/null
W=8; E=${F297_EACH:-25}
for w in $(seq 0 $((W-1))); do
  ( for i in $(seq 0 $((E-1))); do
      key="w$w-$i"; t=merge; [ $(( (w+i) % 2 )) = 1 ] && t=strategic
      if ! k -n f296 patch cm hot --type "$t" -p "{\"metadata\":{\"labels\":{\"$key\":\"v\"}},\"data\":{\"$key\":\"v\"}}" >/dev/null 2>"$O/p-$key.err"; then
        echo "FAIL $key $(tr '\n' ' ' < "$O/p-$key.err" | cut -c1-200)"; fi
    done ) > "$O/w$w.txt" &
done
wait
fails=$(cat "$O"/w*.txt | grep -c '^FAIL' || true); conf=$(cat "$O"/w*.txt | grep -ci 'conflict\|modified' || true)
keys=$(k -n f296 get cm hot -o json | jq '.data|length'); labels=$(k -n f296 get cm hot -o json | jq '.metadata.labels|length')
cat "$O"/w*.txt | head -20 | tee -a "$O/f297.txt"
echo "RESULT $L F296_step4=$r4 F297_patches=$((W*E)) failed=$fails conflict_msgs=$conf data_keys=$keys labels=$labels" | tee -a "$O/f297.txt" "$O/result.txt"
