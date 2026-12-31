#!/usr/bin/env bash
# RK_2N_SETUP_CMD in the disposable storage-e2e nspawn job only.
set -euo pipefail
here=$(dirname "$0")
k=${KUBECTL:?expected nightly-2n kubectl wrapper}
case $(cat dl/plan/profile) in
  snapshot|block)
    bash "$here/../e2e-extended/install-snapshots.sh"
    node=$("$k" get nodes -o 'jsonpath={range .items[*]}{.metadata.name}{"\n"}{end}' | grep -- '-cp$')
    bash "$here/install-local-snapshotter.sh" "$node"
    ;;
  modify) "$k" apply -f - < "$here/local-csi-vac.yaml" ;;
  filesystem|performance) ;;
  *) exit 2 ;;
esac
