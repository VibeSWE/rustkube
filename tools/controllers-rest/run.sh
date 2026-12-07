#!/usr/bin/env bash
# Phase-3 build-graph node `rk-controllers-rest`: shipped-server proof.
#
# Starts the RELEASE `rustkube-server-single` binary (`--fake-runtime
# --ephemeral`, in-process controllers on) and drives it with the real,
# pinned `kubectl` v1.37:
#   * CronJob: Allow / Forbid / Replace concurrency policies create (or
#     refuse, or replace) Jobs on schedule;
#   * CSR: a kubelet-serving request is signed once approved; requests the
#     approver / signer / admission must refuse stay unapproved or unsigned;
#   * PVC protection: a claim in use survives `kubectl delete` until its pod
#     is gone;
#   * ResourceQuota: `status.hard` / `status.used` follow the namespace's
#     pods, requests and object counts as they are created and deleted
#     (usage only: nothing enforces `hard`);
#   * HPA: the `autoscaling/v2` (and `v1`) surface, conditions, and live
#     scaling up and down on a resource CPU metric (`metrics.k8s.io/v1beta1`)
#     and an external metric (`external.metrics.k8s.io/v1beta1`) served
#     through `apiregistration.k8s.io/v1` `APIService`s stood up by the gate.
#
# Usage:
#   tools/controllers-rest/run.sh [--bin <rustkube-server-single>] \
#       [--kubectl <kubectl>] [--report <report.json>] [--keep-workdir] \
#       [--only <check>[,<check>...]]
#
# Exit status: 0 all checks passed, 1 a check failed, 2 no check failed but
# at least one is blocked.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_controllers_rest.py" "$@"
