#!/usr/bin/env python3
"""24-hour K3s -> RustKube shadow soak harness for `rk-shadow-mirror`
(build-graph node `dogfood-shadow-control-plane`), with three co-resident
unprivileged user-mode RustKube voters next to K3s (2026-12-07 decision:
24 h live shadow soak - ``soak_target_days`` >= 1 is the floor and the
default, superseding the 2026-12-06 72 h floor - plus a fresh restorable
K3s etcd snapshot gates cutover; no 30-day soak gate).

This module IS the runbook (AGENTS.md forbids standalone `.md` reports): every
operational step, SLO threshold, alert rule and rollback procedure is an
executable subcommand below, configured by flags or by a JSON config whose
keys are the flag names (template: `soak-config.template.json`). Nothing about
a particular cluster or host is hardcoded: kubeconfigs, URLs, state paths and
the service user are always parameters.

Operating sequence (each step exits non-zero and prints JSON on failure):

1. ``preflight``   - read-only gate run BEFORE the mirror is ever started:
   refuses source == target (kubeconfig file+context, normalized endpoint
   URL, and the anchor-Namespace uid proof `rk-shadow-mirror` itself uses),
   refuses a target whose ``/version`` is not a RustKube Kubernetes
   ``version.Info`` (``compiler == "rustc"`` and ``gitCommit == "rustkube"``),
   refuses a RustKube or unidentified *source* (``/version`` must carry a
   consistent ``major``/``minor``/``gitVersion``; ``{}`` is refused), refuses
   source credentials holding ANY effective non-read grant or ANY grant on a
   dangerous subresource (``nodes/proxy``, ``pods/exec``, ... - also through
   a ``*`` resource, so the read-only ServiceAccount must list its resources
   explicitly) - cluster-wide (``kubectl auth can-i``) and in every namespace
   (``kubectl auth can-i --list``, one SelfSubjectRulesReview per namespace of
   a fully paginated namespace list; incomplete/unreadable evaluation fails
   closed) - with NO override: a confirmed write grant AND an incomplete or
   failed authorization review are both refusals, checks the mirror binary and that its
   ``--help`` advertises every flag this harness will pass, checks state-dir /
   target-WAL free space, and requires a loopback status bind. When every
   check passes it pins the (source, target) cluster identities - normalized
   endpoint + anchor Namespace uids - in ``<state-dir>/cluster-identity.json``.
2. ``render-unit`` - prints (or writes) a hardened systemd unit whose
   ``ExecStart=`` is ``shadow_soak.py start-verified ...``: on EVERY start and
   automatic restart it re-runs the preflight cluster gate with the unit's
   effective arguments, requires the live identities to equal the pin, and
   only then ``execv``s ``rk-shadow-mirror mirror ...`` (exactly the CLI flags
   the binary parses; exit 2 = ``RestartPreventExitStatus`` on an identity
   mismatch or any definite safety verdict such as a same-cluster target,
   exit 1 = retried only when a probe could not be evaluated). Plus an
   optional oneshot health service + timer that runs ``check-health``
   periodically. It never installs or starts anything.
3. ``check-health`` - one soak sample: scrapes the mirror ``/readyz`` and
   ``/metrics`` (``--status-addr``), the target ``/readyz``, ``/version`` and
   ``/metrics`` (through ``kubectl get --raw``), the mirror RSS / FD count
   (``/proc``), the target WAL size (MUST be measured and > 0: an
   unconfigured dir or an unpopulated ``0`` gauge is refused) and statvfs free
   space, both cluster identities (checked against the pin), an active unit
   with a real ``MainPID``, optionally runs read-only
   ``rk-shadow-mirror verify --json`` for drift (persistent = same
   ``gvr/namespace/name`` in BOTH of two complete passes, whatever the
   difference kind; a failed second pass is a violation, never a verdict),
   the control-plane gate (target write progress = mirror write counters AND
   target ``etcd_request_duration_seconds`` write commits moving; per-window
   p95 commit latency <= ``max_commit_p95_secs`` <= 250 ms from a COHERENT
   delta of two comparable histogram scrapes, signed off by an EXACT count
   (>= 95 % of the window's commits in the ``le="0.25"`` bucket; no exact
   bucket = refused, never interpolated) - no baseline, a reset or an
   impossible bucket delta fails closed; COMBINED PSS of the 3 voters
   <= 384 MiB (ADR-024 gate; user decision 2026-12-08: 384 MiB combined;
   K3s uses about 2.2 GB) via ``--control-plane-pss NODE=URL`` with 3
   distinct canonical endpoints), stamps the SLO digest,
   evaluates the SLOs, appends one JSONL record to the soak ledger - also when
   a probe fails or crashes - and exits 1 on any violation (that exit status
   is the alert rule: wire it to ``OnFailure=`` or any pager).
4. ``soak-report`` - folds the ledger into a sign-off JSON: uptime %, the
   continuous healthy streak versus the 24-hour target (reset whenever the
   source or target identity changes), max drift / lag, error delta,
   restarts, RSS / WAL growth; samples dated beyond ``max_clock_skew_secs``
   in the future FAIL it, and only samples bound to complete identities
   (endpoint AND anchor uids) count, and only samples whose complete
   evidence (readiness, RSS, measured WAL, write progress, p95 commit latency,
   3-node PSS, SLO digest) re-passes the report's ACTIVE SLOs; drift coverage
   (``checked_gvrs > 0``) at the configured cadence - counted ONLY over the
   qualifying record suffix after the last break - is mandatory, and every
   counted sample is re-verified from RAW ledger measurements (mirror write
   counters and target commit histogram advancing versus the previous
   record, all drift coverage counters), never from stored derived values.
   A latest sample without a valid identity or evidence is FAIL. Exit 0
   PASS, 1 FAIL (also when ``--report-out`` cannot be published), 3
   IN_PROGRESS.
5. ``rollback`` - with termination signals deferred from the start,
   authenticates the local unit file (opened ``O_NOFOLLOW`` under a pinned
   directory fd, ``fstat``-checked and read from that same fd: name,
   render-unit header, ``X-RkShadowSoakManaged`` marker, ``start-verified``
   ExecStart with an ``rk-shadow-mirror`` binary) before ANY ``systemctl``
   call - ``k3s.service`` is never touched - then proves what systemd RUNS
   (``Id``, ``FragmentPath``, no ``DropInPaths``, ``NeedDaemonReload=no``,
   ``ExecStart`` equal to the authenticated command) and stops the mirror
   unit FIRST, even when the state/evidence directory is gone (never touches the source cluster:
   it does not even accept a source kubeconfig), proves zero active writers
   (unit inactive, no non-``verify`` mirror process with full ``/proc``
   visibility, status port closed, every target collection LIST answered
   with HTTP 200 exactly, complete, and with unchanged items AND collection
   ``resourceVersion`` over a quiet window), and only then preserves a
   forensic bundle (ledger, journal, target WAL copy, sha256 manifest) under
   ``<state-dir>/forensics/``.

Co-resident voters (the three mini PCs that also run K3s; every host, path
and port is a parameter of the config ``"voters"`` section - nothing about a
real host lives in this file):

6. ``voter-preflight`` - read-only guardrail gate (also folded into
   ``preflight`` whenever the config has a ``"voters"`` section):
   *Guardrail 1, never touch K3s*: zero ``sudo``/``doas``/``su``/``pkexec``/
   ``run0``, zero ``k3s``/``containerd``/``ctr``/``crictl``/``iptables``/
   ``nft``/``docker`` in any argv the harness builds or is configured with;
   every host runs the voter as a non-root user (``euid != 0``, no ``sudo``
   session); the voter argv carries ``--disable-agent`` (no kubelet, no
   proxy). *Guardrail 2*: the launch command is exactly
   ``systemd-run --user --unit=rk-shadow-<node> -p CPUQuota=<cpu_quota>
   -p MemoryMax=2G -- nice -n 10 ionice -c2 -n7 <server> server --ha-cluster
   --disable-agent --node-id <ID> --initial-cluster <SPEC> --pki-dir <DIR>
   --data-dir <PATH> --bind-addr <ADDR:PORT> --raft-bind-addr <ADDR:PORT>
   --no-metrics`` - the shipped ``rustkube-server-ha`` HA voter CLI; the
   server's ``--help`` must advertise every one of those flags. On each host
   advertising ``--device-plugin-dir``, pass the empty value to leave K3s's
   kubelet socket alone. The CPU cap is per host
   (``cpu_quota`` per voter, default and ceiling ``200%``, e.g. ``150%`` on a
   4-core host, never below ``100%``; no other cgroup property throttles it),
   data dirs strictly under ``$HOME/rk-shadow/``, and every API / Raft /
   mirror-status port is outside the K3s blocklist
   (:data:`K3S_FORBIDDEN_PORTS`) and proven free on EVERY host by a
   read-only ``ss -ltnu`` (TCP and UDP, any address) plus, on the local host,
   a live bind probe - an occupied port is refused, its owner never touched.
   *Guardrail 3*: every configured K3s server reports a scheduled etcd
   snapshot no older than 6 h (:data:`K3S_SNAPSHOT_MAX_AGE_SECS`; missing,
   unreadable, empty, not-ready or future-dated beyond the clock-skew SLO
   fails closed).
7. ``voter-deploy`` - runs that gate and only then starts the three voters
   (``mkdir -m 0700`` of the data dir, ``watchdog-arm`` on that host, then
   the host's K3s watchdog timer - started AND proven active - and only then
   the ``systemd-run --user`` voter line; any failed step stops every voter
   this run started, so no voter ever runs unmonitored).
8. ``kill-switch`` (and the dependency-free ``kill-switch.sh``) - ONE command
   that stops and ``reset-failed``s every ``rk-shadow-<node>`` voter unit and
   the ``rk-shadow-mirror`` user unit on every host (any other unit name is
   refused), and deletes voter data dirs only with ``--purge-data`` (never
   outside ``$HOME/rk-shadow/``). It is the blunt emergency stop; for a
   forensic, zero-writer-proven stop of the mirror use ``rollback``.
9. ``watchdog-arm`` / ``watchdog-tick`` - the K3s-health kill switch, one
   per voter host as the ``rk-shadow-watchdog`` user timer (fires every
   10 s; full checks every 10 s for the first 15 min after the voter start,
   then every 30 s; no sudo, no system unit). ``watchdog-arm`` records the
   K3s ``NRestarts`` baseline and the K3s journal's ``apply request took
   too long`` per-minute rate at soak start; each tick, with read-only
   ``systemctl show k3s`` / ``systemctl is-active k3s``, the 1-minute load
   average and ``journalctl -u k3s --since -60s``, trips when NRestarts
   changed, K3s is not ``active``, load > 1.5 x cores, PRE-EMPTIVELY (before
   K3s etcd loses its leader and restarts) when, within those 60 s, etcd
   logged ONE ``slow fdatasync`` >= ``--fdatasync-max-secs`` (default 3 s)
   OR at least ``--fdatasync-burst-count`` (default 3) of them each strictly
   > ``--fdatasync-burst-secs`` (default 1 s) - single ambient 1-2 s syncs
   on a busy K3s disk are tolerated - or more than max(3 x baseline, 30)
   ``apply request took too long`` lines (any unreadable value trips too;
   the journal after 6 consecutive failed reads). The three fdatasync flags
   are accepted by both ``watchdog-arm`` (persisted in ``baseline.json`` as
   ``fdatasync_rule``) and ``watchdog-tick`` (a flag overrides the persisted
   rule; ``voter-deploy`` passes the `voters` section's
   ``watchdog_fdatasync_*`` values to both), and ``watchdog-arm`` refuses
   under exactly the same rule on its own 60 s journal read (the 300 s
   baseline read only feeds the apply rate). On a trip it FIRST durably records the reason
   (with the matching journal counts and excerpt) in
   ``~/rk-shadow/watchdog/TRIPPED.json``, THEN stops every ``rk-shadow-*``
   voter / mirror / health unit of the host, and stops its OWN timer only
   once every one of them is proven inactive (otherwise the timer keeps
   retrying every 10 s). ``check-health`` marks a sample unhealthy unless all
   3 watchdogs are armed, ticking and untripped, and ``soak-report`` FAILs on a
   trip recorded in the ledger or present on any host at report time.

*Guardrail 4, honest contention*: ``check-health`` annotates each sample
with the host load average and, when the p95 commit latency exceeds
``max_commit_p95_secs`` while the host is loaded, a ``contention_warning`` -
the ``commit_p95`` violation itself is never waived.

Safety invariants (enforced in code, covered by ``test_unit.py`` and by
``mutation_check.py``; none rely on ``assert`` so ``python -O`` keeps them):

* every ``kubectl`` call goes through :class:`ReadOnlyKubectl`, which only
  admits ``get --raw <path>``, ``config view``, ``auth can-i`` and
  ``version`` - this harness cannot write to either cluster;
* ``rollback`` never receives a source kubeconfig;
* the rendered unit never runs as root, only binds loopback, and never starts
  the mirror without ``start-verified`` re-checking clusters and credentials;
* config switches are honoured only as JSON booleans (``"false"`` is refused),
  integer SLOs only as JSON integers, and no NaN/Infinity/``1e999`` reaches an
  SLO, a duration flag, a ledger field or a scraped metric;
* every ``kubectl get --raw`` must be observed (``-v=6``) as HTTP ``200``;
* a WAL directory that cannot be fully traversed is not a size measurement;
* published files (soak report, rollback report, identity pin, units) go
  through ONE signal-deferred atomic publisher (:func:`publish_atomic`):
  written completely, fsynced, never renamed into place with a termination
  signal pending, directory-fsynced or retracted, and stdout is printed only
  after the durable commit.

Exit codes: 0 ok / PASS, 1 check or SLO failure, 2 usage or config error,
3 soak still IN_PROGRESS (``soak-report`` only).
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as _dt
import decimal
import errno
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import posixpath
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable, NamedTuple, Optional

TOOL_NAME = "rk-shadow-soak"
#: Kept out of `__doc__`, which `python -OO` strips.
DESCRIPTION = ("24-hour K3s -> RustKube shadow soak harness for rk-shadow-mirror "
               "(3 co-resident user-mode voters next to K3s)")
LEDGER_SCHEMA = "rk-shadow-soak.ledger/v1"
REPORT_SCHEMA = "rk-shadow-soak.report/v1"
ROLLBACK_SCHEMA = "rk-shadow-soak.rollback/v1"
PREFLIGHT_SCHEMA = "rk-shadow-soak.preflight/v1"
IDENTITY_SCHEMA = "rk-shadow-soak.identity/v1"
#: `<state-dir>/<IDENTITY_PIN_FILE>`: the (source, target) cluster identity a
#: successful `preflight` pins. `start-verified` refuses to exec the mirror and
#: `check-health` marks every sample unhealthy unless the live identities equal it.
IDENTITY_PIN_FILE = "cluster-identity.json"

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_IN_PROGRESS = 3

# ---------------------------------------------------------------------------
# `rk-shadow-mirror` contract (crates/rk-shadow-mirror/src/cli.rs + metrics.rs
# at commit 15eeb060, "R23"). `test_unit.py` re-derives these from the crate
# sources whenever they are present in the checkout.
# ---------------------------------------------------------------------------

MIRROR_CONTRACT_COMMIT = "15eeb060"
#: Leading positional subcommands `parse_args` accepts.
MIRROR_SUBCOMMANDS = ("mirror", "run", "verify")
#: Flags that take a value (`--flag <v>` or `--flag=<v>`).
MIRROR_VALUE_FLAGS = (
    "--source-kubeconfig",
    "--target-kubeconfig",
    "--source-context",
    "--target-context",
    "--exclude-gvr",
    "--include-gvr",
    "--status-addr",
    "--max-concurrency",
    "--list-page-size",
    "--reconcile-interval-secs",
    "--source-qps",
    "--source-burst",
)
#: Boolean switches (`--exclusive-passive-target` also takes `=true|false`).
MIRROR_SWITCH_FLAGS = ("--once", "--verify", "--json", "--exclusive-passive-target", "--help")
MIRROR_ALL_FLAGS = MIRROR_VALUE_FLAGS + MIRROR_SWITCH_FLAGS
#: Mirror defaults (engine.rs `DEFAULT_*`, cli.rs USAGE).
MIRROR_DEFAULT_MAX_CONCURRENCY = 16
MIRROR_DEFAULT_LIST_PAGE_SIZE = 500
MIRROR_DEFAULT_RECONCILE_SECS = 300
#: Mirror unit scheduling (render-unit): the mirror always yields CPU and
#: disk to a co-resident K3s.
MIRROR_UNIT_NICE = 10
MIRROR_UNIT_CPU_QUOTA = "100%"
#: Bounds of `--source-qps` / `--source-burst` (source.rs `MAX_SOURCE_RATE`).
MIRROR_MAX_SOURCE_RATE = 10_000
#: Floor of `--source-qps` (source.rs `MIN_SOURCE_QPS`, F-054).
MIRROR_MIN_SOURCE_QPS = 0.001
#: `rk_shadow_mirror_*` counters from `MirrorMetrics::encode_prometheus`.
MIRROR_COUNTERS = (
    "rk_shadow_mirror_creates_total",
    "rk_shadow_mirror_updates_total",
    "rk_shadow_mirror_deletes_total",
    "rk_shadow_mirror_status_updates_total",
    "rk_shadow_mirror_relists_total",
    "rk_shadow_mirror_orphan_prunes_total",
    "rk_shadow_mirror_errors_total",
    "rk_shadow_mirror_source_gets_total",
    "rk_shadow_mirror_bookmarks_total",
    "rk_shadow_mirror_owner_repairs_total",
    "rk_shadow_mirror_held_retries_total",
    "rk_shadow_mirror_contended_deferrals_total",
)
#: `rk_shadow_mirror_*` gauges from `MirrorMetrics::encode_prometheus`.
MIRROR_GAUGES = (
    "rk_shadow_mirror_crds_mirrored",
    "rk_shadow_mirror_synced_gvrs",
    "rk_shadow_mirror_active_watchers",
    "rk_shadow_mirror_pending_gvrs",
    "rk_shadow_mirror_held_objects",
    "rk_shadow_mirror_unhealthy_watchers",
    "rk_shadow_mirror_bootstrap_complete",
)
#: Counters whose movement proves the source watch/relist loop is alive.
PROGRESS_COUNTERS = ("rk_shadow_mirror_source_gets_total", "rk_shadow_mirror_bookmarks_total")
#: `/readyz` is 200 iff bootstrap complete and these three gauges are 0
#: (`MirrorMetrics::is_ready`).
READINESS_ZERO_GAUGES = (
    "rk_shadow_mirror_pending_gvrs",
    "rk_shadow_mirror_held_objects",
    "rk_shadow_mirror_unhealthy_watchers",
)
#: engine.rs `IDENTITY_ANCHOR_NAMESPACES` (`ensure_distinct_clusters`).
IDENTITY_ANCHOR_NAMESPACES = ("kube-system", "default", "kube-public")
#: rk-apiserver discovery.rs `/version` identity of a RustKube server.
RUSTKUBE_IDENTITY = {"compiler": "rustc", "gitCommit": "rustkube"}
#: RustKube target storage metrics (rk-metrics k8s.rs).
TARGET_STORAGE_METRICS = (
    "apiserver_storage_db_total_size_in_bytes",
    "apiserver_storage_size_bytes",
    "apiserver_storage_objects",
)
#: `verify --json` diff kinds (verify.rs `ObjectDiffKind`) meaning a group or
#: GVR could not be compared at all (incomplete coverage, never "zero drift").
VERIFY_INCOMPLETE_DIFF_KINDS = frozenset((
    "target_gvr_unavailable",
    "source_discovery_failed",
))

#: Mutating verbs the SOURCE credentials must be denied cluster-wide on
#: `*.*` (`kubectl auth can-i <verb> '*.*' --all-namespaces`). This is only
#: the coarse first layer: :func:`effective_source_grants` then inspects every
#: effective rule in every namespace (`kubectl auth can-i --list`).
SOURCE_FORBIDDEN_VERBS = ("create", "update", "patch", "delete", "deletecollection",
                          "impersonate", "bind", "escalate", "*")
#: Verbs the mirror needs on the source.
SOURCE_REQUIRED_VERBS = ("get", "list", "watch")
#: Resources the source credentials must be able to get/list/watch (checked
#: one SelfSubjectAccessReview each). NOT `*.*`: a `*` resource rule also
#: grants every subresource, including the dangerous ones below, so a
#: read-only identity has to enumerate its resources explicitly.
SOURCE_REQUIRED_READ_RESOURCES = (
    "namespaces",
    "configmaps",
    "services",
    "pods",
    "deployments.apps",
    "customresourcedefinitions.apiextensions.k8s.io",
)
#: ``(apiGroup, resource, subresource)`` whose READ verbs are not read-only:
#: `get nodes/proxy` reaches the kubelet API (exec/run/attach on every pod of
#: the node - Kubernetes RBAC good practices, "Access to proxy subresource of
#: Nodes"), the pod/service proxies reach workloads, `get` on
#: pods/exec|attach|portforward upgrades to a websocket stream, and
#: serviceaccounts/token / pods/ephemeralcontainers mint credentials or
#: inject containers. A rule covering one - literally, through a `*`
#: resource, `*/<sub>`, `<res>/*` or a `*` API group - fails the read-only
#: gate whatever its verbs.
SOURCE_DANGEROUS_SUBRESOURCES = (
    ("", "nodes", "proxy"),
    ("", "pods", "proxy"),
    ("", "services", "proxy"),
    ("", "pods", "exec"),
    ("", "pods", "attach"),
    ("", "pods", "portforward"),
    ("", "serviceaccounts", "token"),
    ("", "pods", "ephemeralcontainers"),
)
#: Verbs probed per dangerous subresource with one SelfSubjectAccessReview
#: each (`kubectl auth can-i <verb> <res> --subresource=<sub>`): an
#: authoritative second layer for authorizers that cannot list rules.
SOURCE_DANGEROUS_PROBE_VERBS = ("get", "create")
#: The ONLY resource verbs an effective source rule may grant (allowlist:
#: anything else - create/update/patch/delete/deletecollection/impersonate/
#: bind/escalate/approve/sign/use/`*`/... - makes the credentials writable).
SOURCE_READ_VERBS = frozenset(SOURCE_REQUIRED_VERBS)
#: Non-resource URL verbs a read-only identity may hold (HTTP GET/HEAD).
SOURCE_NONRESOURCE_READ_VERBS = frozenset(("get", "head"))
#: Evaluation-only review resources every authenticated user may `create`
#: (`system:basic-user`); they are evaluated and never persisted.
SELF_REVIEW_RESOURCES = frozenset((
    "selfsubjectaccessreviews.authorization.k8s.io",
    "selfsubjectrulesreviews.authorization.k8s.io",
    "selfsubjectreviews.authentication.k8s.io",
))
#: `kubectl auth can-i --list` header (rbac SelfSubjectRulesReview table).
CAN_I_LIST_HEADER = ["Resources", "Non-Resource", "URLs", "Resource", "Names", "Verbs"]
#: `/proc/<pid>` read errors that only mean "that process just exited".
VANISHED_PID_ERRNOS = frozenset((errno.ENOENT, errno.ESRCH, errno.ENOTDIR))

#: Namespace enumeration is paginated (`?limit=`) and follows
#: `metadata.continue` up to this many pages; a repeated token, a malformed
#: token or more pages fail closed (never "every namespace reviewed").
LIST_PAGE_LIMIT = 500
LIST_MAX_PAGES = 1000
#: kubectl verbosity whose stderr carries the HTTP response status line
#: (`round_trippers.go`): `get --raw` exits 0 on ANY 2xx, so the harness
#: parses the status itself and accepts exactly 200.
KUBECTL_STATUS_VERBOSITY = "-v=6"

#: Target object collections fingerprinted to prove zero active writers.
DEFAULT_QUIESCE_PATHS = (
    "/api/v1/namespaces",
    "/api/v1/configmaps",
    "/api/v1/services",
    "/api/v1/pods",
    "/apis/apps/v1/deployments",
    "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
)

PLACEHOLDER_MARK = "REPLACE_ME"
GIB = 1024 ** 3
MIB = 1024 ** 2
#: ADR-024 build-graph hard gate "combined 3-voter PSS <= 384 MiB": the SUM of
#: the PSS of all three control-plane voters' RustKube servers (not a per-node
#: limit). User decision 2026-12-08: 384 MiB combined; K3s uses about 2.2 GB
#: (was 96 MiB). 384 * MIB == 402_653_184 bytes.
CONTROL_PLANE_PSS_CEILING_BYTES = 384 * MIB

#: 24-hour soak SLOs. Override per key with config `"slo": {...}` or
#: `--slo key=value`. Every snapshot that violates one is UNHEALTHY and
#: resets the continuous-healthy streak `soak-report` measures.
DEFAULT_SLO: dict[str, Any] = {
    # sign-off
    "soak_target_days": 1.0,  # 24 h (2026-12-07 decision); SLO_FLOORS forbids less
    "max_snapshot_gap_secs": 900.0,
    "drift_verify_max_interval_secs": 86400.0,
    # readiness / lag (mirror gauges)
    "max_unhealthy_watchers": 0,
    "max_pending_gvrs": 0,
    "max_held_objects": 0,
    "min_active_watchers": 1,
    "max_watch_stall_secs": 1800.0,
    # drift (`rk-shadow-mirror verify --json`)
    "max_persistent_drift_objects": 0,
    "verify_retry_secs": 60.0,
    "verify_timeout_secs": 1800.0,
    # errors / restarts
    "max_errors_per_hour": 30.0,
    "error_burst_allowance": 5,
    "max_restarts": 0,
    # memory / FDs (mirror process)
    "require_rss_probe": True,
    "max_rss_bytes": 2 * GIB,
    "rss_growth_max_ratio": 0.5,
    "rss_growth_min_bytes": 128 * MIB,
    "rss_baseline_samples": 12,
    "max_open_fds": 16384,
    # storage (a WAL size MUST be measurable: `target_wal_dir` or the target's
    # `apiserver_storage_db_total_size_in_bytes`; free space is statvfs-checked
    # on the WAL dir and on the state dir, in bytes AND percent of the fs)
    "require_wal_probe": True,
    "max_wal_bytes": 32 * GIB,
    "min_wal_free_bytes": 5 * GIB,
    "min_wal_free_pct": 5.0,
    "min_state_free_bytes": 1 * GIB,
    "min_state_free_pct": 2.0,
    # ledger timestamps may lead `soak-report`'s clock by at most this much
    "max_clock_skew_secs": 60.0,
    # control-plane gate (build-graph `dogfood-shadow-control-plane` exit
    # criteria): real target writes, p95 commit latency, 3-node PSS
    "max_target_write_stall_secs": 1800.0,
    "max_commit_p95_secs": 0.25,
    "max_control_plane_pss_bytes": CONTROL_PLANE_PSS_CEILING_BYTES,
}

#: SLO keys that only shape `soak-report` folding (not how a sample is
#: judged). Every OTHER key is bound into each ledger sample via
#: :func:`slo_digest`: a sample judged under different (e.g. looser) SLOs
#: never counts toward the report's healthy streak.
REPORT_ONLY_SLO_KEYS = frozenset(("soak_target_days", "max_snapshot_gap_secs",
                                  "drift_verify_max_interval_secs", "max_clock_skew_secs"))
#: Upper bounds no override may exceed (graph.yaml: "p95 commit <= 250 ms",
#: combined 3-voter PSS <= 384 MiB, user decision 2026-12-08): a CLI/config
#: value above one is refused.
SLO_CEILINGS: dict[str, float] = {"max_commit_p95_secs": 0.25,
                                  "max_control_plane_pss_bytes": CONTROL_PLANE_PSS_CEILING_BYTES}
#: The graph-enforced sign-off floor: the soak runs at least 24 h
#: (``soak_target_days >= 1``, 2026-12-07 decision; was 72 h / 3 days on
#: 2026-12-06); a CLI/config value below it (0, negative, 0.99) is refused.
SOAK_TARGET_FLOOR_DAYS = 1.0
SLO_FLOORS: dict[str, float] = {"soak_target_days": SOAK_TARGET_FLOOR_DAYS}

#: The control-plane gate is a 3-voter cluster: exactly this many
#: `--control-plane-pss NAME=URL` sources, each serving one node's RustKube
#: server ``/proc/<pid>/smaps_rollup`` (kernel format, ``Pss: <n> kB``).
CONTROL_PLANE_NODES = 3
#: RustKube target commit-latency histogram (rk-metrics k8s.rs `EtcdMetrics`)
#: and the write operations whose latency is the "commit" latency.
TARGET_COMMIT_LATENCY_METRIC = "etcd_request_duration_seconds"
TARGET_COMMIT_OPERATIONS = frozenset(("create", "update", "delete", "txn"))
#: Mirror counters that only move when the TARGET acknowledged a write.
MIRROR_WRITE_COUNTERS = (
    "rk_shadow_mirror_creates_total",
    "rk_shadow_mirror_updates_total",
    "rk_shadow_mirror_deletes_total",
    "rk_shadow_mirror_status_updates_total",
)
#: Termination signals held back while the mirror is stopped and while a
#: file is published (:func:`signals_deferred`, :func:`publish_atomic`).
DEFERRED_SIGNALS = tuple(getattr(signal, n) for n in ("SIGTERM", "SIGINT", "SIGHUP", "SIGQUIT")
                         if hasattr(signal, n))
#: Where a sample's WAL size may come from (anything else is unmeasured).
WAL_SOURCES = ("target_wal_dir", "apiserver_storage_db_total_size_in_bytes")

#: The character class of every NEW `rk-shadow-*` unit the harness renders
#: or starts: the mirror renderer (:data:`SHADOW_UNIT_NAME`) and the voter
#: units (:data:`VOTER_UNIT_NAME`) - strict lowercase (no ``_``, no
#: uppercase).
SHADOW_UNIT_CHARS = "a-z0-9"
#: The WIDE class every teardown path (watchdog trip, mirror `rollback`,
#: `kill-switch`, ``kill-switch.sh``) matches when it discovers / stops
#: units: ANY valid systemd unit-name character, so a unit an older
#: renderer created (e.g. R7's ``rk-shadow-mirror-A_B.service``) can never
#: survive a shutdown. A strict superset of :data:`SHADOW_UNIT_CHARS`.
#: It includes the backslash (R9): ``systemd-escape`` names such as
#: ``rk-shadow-mirror-qa\x20soak.service`` are valid unit names and must be
#: found and stopped too (passed only as one argv word / shell-quoted, never
#: word-split or backslash-interpreted). Whitespace, ``/``, NUL and control
#: characters stay excluded.
SHADOW_STOP_UNIT_CHARS = r"A-Za-z0-9_.:@\\-"
#: The ONLY executable name the harness renders, starts, scans for and rolls
#: back (:func:`validate_mirror_bin_name`): `render-unit`, `start-verified`,
#: `preflight` and `rollback` all apply the identical rule, and the
#: zero-writer `/proc` scan matches exactly this basename.
MIRROR_BIN_NAME = "rk-shadow-mirror"
#: `render-unit` only ever renders a mirror unit whose NAME matches this.
SHADOW_UNIT_NAME = re.compile(rf"^rk-shadow-mirror(?:-[{SHADOW_UNIT_CHARS}]+)*\.service$")
#: `rollback` (and every `--mirror-unit` outside `render-unit`) accepts any
#: EXISTING rk-shadow-mirror* unit name - the wide stop class - and still
#: only stops/disables it when its local unit file carries the render-unit
#: provenance below.
MIRROR_STOP_UNIT_NAME = re.compile(rf"^rk-shadow-mirror(?:-[{SHADOW_STOP_UNIT_CHARS}]+)?\.service$")
UNIT_HEADER = "# Generated by tools/shadow-soak/shadow_soak.py render-unit - do not hand-edit."
#: `X-` settings are ignored by systemd; this one marks a managed shadow unit.
SHADOW_UNIT_MARKER_KEY = "X-RkShadowSoakManaged"
SHADOW_UNIT_MARKER_VALUE = "rk-shadow-soak.unit/v1"
SYSTEM_UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                    "/usr/lib/systemd/system", "/lib/systemd/system")

# ---------------------------------------------------------------------------
# Co-resident voter guardrails (2026-12-06: 3 user-mode voters next to K3s)
# ---------------------------------------------------------------------------

#: Ports owned by K3s and its CNI on the shared hosts: 6443 apiserver,
#: 2379/2380 embedded etcd client/peer, 10250 kubelet, 10259 scheduler,
#: 10257 controller-manager, 8472 flannel VXLAN, 51820/51821 flannel
#: WireGuard (v4/v6). No voter API, Raft or mirror-status port may be one.
K3S_FORBIDDEN_PORTS = frozenset((6443, 2379, 2380, 10250, 10259, 10257, 8472, 51820, 51821))
#: Non-colliding defaults (16443 / 17001 were found in LISTEN on the hosts).
DEFAULT_VOTER_API_PORT = 26543
DEFAULT_VOTER_RAFT_PORT = 27101
DEFAULT_STATUS_PORT = 27443
DEFAULT_STATUS_ADDR = f"127.0.0.1:{DEFAULT_STATUS_PORT}"
#: The default per-voter CPU cap (and the CEILING: a per-voter ``cpu_quota``
#: may only tighten it, e.g. ``150%`` on a 4-core host, never below
#: :data:`VOTER_CPU_QUOTA_MIN_PCT` - one full CPU - so an artificially starved
#: voter never masquerades as a RustKube latency regression). No other cgroup
#: property (CPUWeight, MemoryHigh, IOWeight, ...) may throttle a voter.
VOTER_CPU_QUOTA = "200%"
VOTER_CPU_QUOTA_MAX_PCT = 200
VOTER_CPU_QUOTA_MIN_PCT = 100
VOTER_MEMORY_MAX = "2G"
#: `nice -n 10 ionice -c2 -n7`: K3s keeps CPU/IO priority on a contended host.
VOTER_NICE_PREFIX = ("nice", "-n", "10", "ionice", "-c2", "-n7")
VOTER_DISABLE_AGENT_FLAG = "--disable-agent"
#: The shipped HA voter CLI (``rustkube-server-ha``: ``crates/rustkube-server-
#: single/src/cli.rs`` USAGE) - a co-resident voter is ALWAYS exactly
#: ``server --ha-cluster --disable-agent --node-id <ID> --initial-cluster
#: <SPEC> --pki-dir <DIR> --data-dir <PATH> --bind-addr <ADDR:PORT>
#: --raft-bind-addr <ADDR:PORT> --no-metrics``. HA voter mode REQUIRES a
#: ``rustkube-server-single`` built from the ``rustkube-server-ha`` branch
#: (an older single-node binary does not advertise ``--ha-cluster`` /
#: ``--initial-cluster`` and ``voter-preflight`` refuses it).
VOTER_HA_FLAG = "--ha-cluster"
VOTER_API_BIND_FLAG = "--bind-addr"
VOTER_RAFT_BIND_FLAG = "--raft-bind-addr"
VOTER_NO_METRICS_FLAG = "--no-metrics"
VOTER_SERVER_SUBCOMMAND = ("server",)
#: Mandatory voter flags; ``--help`` must advertise ALL of them.
VOTER_REQUIRED_SERVER_FLAGS = (VOTER_HA_FLAG, VOTER_DISABLE_AGENT_FLAG, "--node-id", "--initial-cluster",
                               "--pki-dir", "--data-dir", VOTER_API_BIND_FLAG, VOTER_RAFT_BIND_FLAG,
                               VOTER_NO_METRICS_FLAG)
#: Harness-owned server flags: never taken from `extra_args`.
VOTER_DEVICE_PLUGIN_FLAG = "--device-plugin-dir"
VOTER_HARNESS_SERVER_FLAGS = (*VOTER_REQUIRED_SERVER_FLAGS, VOTER_DEVICE_PLUGIN_FLAG)
#: Server flags a co-resident voter must never carry (container runtime,
#: agent enrolment, an unprobed metrics listener, another server mode,
#: volatile storage).
VOTER_FORBIDDEN_SERVER_FLAGS = ("--spawn-runtime", "--enable-agent-join", "--bootstrap-token",
                                "--bootstrap-token-file", "--metrics-bind-addr", "--ha-voter", "--single-node",
                                "--ephemeral", "--fake-runtime", "--allow-volatile-wal",
                                # D-7: a voter never serves the node-local CSI driver
                                # (agent-side; --disable-agent is asserted separately)
                                "--local-csi")
VOTER_SERVER_BIN_NAMES = ("rustkube-server-single", "rustkube")
#: Startup verification after `systemd-run` (exit 0 only means systemd
#: ACCEPTED the transient unit): poll every VOTER_STARTUP_POLL_SECS, at most
#: VOTER_STARTUP_POLLS times, until the voter is ``active`` AND its API port
#: is LISTENing on its host in VOTER_STARTUP_STABLE_POLLS consecutive polls.
#: ``inactive`` / ``failed`` (exited during initialization, e.g. missing PKI)
#: or an unprovable state fails at once; the deadline failing too.
VOTER_STARTUP_POLL_SECS = 2.0
VOTER_STARTUP_POLLS = 45
VOTER_STARTUP_STABLE_POLLS = 3
#: Staggered voter-deploy (user decision 2026-12-08, after a simultaneous
#: 3-voter start plus the mirror's first sync coincided with a cluster-wide
#: K3s etcd slowdown): voters start ONE at a time, at least
#: STAGGER_MIN_SECS apart, and the next one (and, after the last, the end of
#: voter-deploy, i.e. the mirror) starts only once every launched voter is
#: healthy and the K3s journal of EVERY host shows no etcd ``took`` >=
#: K3S_SLOW_TOOK_SECS in the trailing quiet window (>= STAGGER_MIN_QUIET_SECS).
#: A slow APPLY (``apply request took too long`` >= 1 s) on any host after
#: the first voter started aborts the deploy (every launched voter is
#: stopped); a quiet window that never comes within --stagger-max-wait-secs
#: aborts too. The watchdog thresholds are NOT changed by any of this.
STAGGER_MIN_SECS = 300
STAGGER_MIN_QUIET_SECS = 120
STAGGER_DEFAULT_MAX_WAIT_SECS = 1800
STAGGER_DEFAULT_POLL_SECS = 15.0
K3S_SLOW_TOOK_SECS = 1
#: `systemd-run --unit=` of a voter, and its node-name part.
VOTER_UNIT_NAME = re.compile(rf"^rk-shadow-[{SHADOW_UNIT_CHARS}][{SHADOW_UNIT_CHARS}.-]*$")
VOTER_NODE_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")
#: Node names that would alias the mirror / health units.
VOTER_RESERVED_NODE_PREFIXES = ("mirror", "soak", "watchdog")
#: The ONLY units `kill-switch` / the watchdog / rollbacks ever discover,
#: stop or reset: ANY valid ``rk-shadow-*`` service or timer
#: (:data:`SHADOW_STOP_UNIT_CHARS`), never anything else.
KILL_SWITCH_UNIT = re.compile(rf"^rk-shadow-[{SHADOW_STOP_UNIT_CHARS}]+\.(?:service|timer)$")
#: ``kill-switch.sh``'s ``unit_re`` (ERE: no ``(?:``) - a test proves the
#: script carries exactly this string.
KILL_SWITCH_UNIT_ERE = KILL_SWITCH_UNIT.pattern.replace("(?:", "(")
HEALTH_UNITS = ("rk-shadow-soak-health.timer", "rk-shadow-soak-health.service")
#: K3s-health kill-switch watchdog (one per voter host, user timer, every
#: WATCHDOG_INTERVAL_SECS): stops every rk-shadow-* user unit and durably
#: records why when K3s restarted / is not active / the host is overloaded.
WATCHDOG_UNIT = "rk-shadow-watchdog"
WATCHDOG_UNITS = (f"{WATCHDOG_UNIT}.timer", f"{WATCHDOG_UNIT}.service")
WATCHDOG_INTERVAL_SECS = 30
#: Trip when the 1-minute load average exceeds this many times the core count.
WATCHDOG_LOAD_FACTOR = 1.5
#: A heartbeat older than this (4 missed ticks) means the watchdog is not running.
WATCHDOG_STALE_SECS = 120.0
WATCHDOG_DIRNAME = "watchdog"
WATCHDOG_SCHEMA = "rk-shadow-watchdog/v1"
WATCHDOG_BASELINE = "baseline.json"
WATCHDOG_HEARTBEAT = "heartbeat.json"
WATCHDOG_TRIPPED = "TRIPPED.json"
WATCHDOG_STOP_RESULT = "stop-result.json"
#: ``{"voter_started_at": ts}``, rewritten by EVERY successful
#: ``watchdog-arm`` (deploy arms right before it launches the host's voter).
WATCHDOG_VOTER_START = "voter-start.json"
#: Startup fast-tick cadence: the user timer fires every
#: WATCHDOG_FAST_INTERVAL_SECS. During the first WATCHDOG_FAST_WINDOW_SECS
#: after the voter start every firing runs the full check; afterwards a
#: firing less than WATCHDOG_INTERVAL_SECS - WATCHDOG_FAST_INTERVAL_SECS / 2
#: after the last heartbeat is a cheap no-op (:func:`watchdog_tick_due`), so
#: the steady cadence is WATCHDOG_INTERVAL_SECS. A trip re-stops every firing.
WATCHDOG_FAST_INTERVAL_SECS = 10
WATCHDOG_FAST_WINDOW_SECS = 900
#: Pre-emptive K3s etcd ``slow fdatasync`` rule (read-only ``journalctl -u
#: k3s``, per K3S_JOURNAL_WINDOW_SECS, :func:`fdatasync_trip`): trip on ANY
#: single ``slow fdatasync`` that took >= this many seconds
#: (``--fdatasync-max-secs``) ...
WATCHDOG_FDATASYNC_MAX_SECS = 3.0
#: ... or on at least this many of them (``--fdatasync-burst-count``) ...
WATCHDOG_FDATASYNC_BURST_COUNT = 3
#: ... that each took strictly more than this many seconds
#: (``--fdatasync-burst-secs``). Ambient K3s noise (hundreds of isolated
#: 1.3-1.9 s syncs a day on a healthy host) never trips; a stalling disk does.
WATCHDOG_FDATASYNC_BURST_SECS = 1.0
#: Fail-closed bounds of the rule: 0 < burst_secs <= max_secs <= CAP_SECS
#: and 1 <= burst_count <= COUNT_CAP (:func:`fdatasync_rule_problem`).
WATCHDOG_FDATASYNC_CAP_SECS = 60.0
WATCHDOG_FDATASYNC_COUNT_CAP = 100
#: The default rule (``baseline.json`` ``fdatasync_rule`` shape).
FDATASYNC_RULE_DEFAULTS: dict[str, Any] = {"max_secs": WATCHDOG_FDATASYNC_MAX_SECS,
                                           "burst_count": WATCHDOG_FDATASYNC_BURST_COUNT,
                                           "burst_secs": WATCHDOG_FDATASYNC_BURST_SECS}
#: ... or when the ``apply request took too long`` lines of the last
#: K3S_JOURNAL_WINDOW_SECS exceed max(FACTOR x arm-time per-minute rate, FLOOR).
WATCHDOG_APPLY_SLOW_FACTOR = 3
WATCHDOG_APPLY_SLOW_FLOOR = 30
K3S_JOURNAL_WINDOW_SECS = 60
#: Default arm-time window sampled for the ``apply request took too long``
#: baseline rate (``watchdog-arm --journal-baseline-secs``, 60..3600).
K3S_JOURNAL_BASELINE_SECS = 300
#: Consecutive failed journal probes (exit != 0, no system-journal access)
#: tolerated before the watchdog fails closed (``k3s_journal_unreadable``):
#: one transient journalctl hiccup never kills the soak, a blind trigger does.
WATCHDOG_JOURNAL_MAX_FAILURES = 6
#: The ONLY system-manager commands the harness ever runs, all READ-ONLY
#: queries of the K3s unit (never start/stop/restart/reload/enable), plus the
#: read-only K3s journal read of :func:`k3s_journal_argv`.
K3S_NRESTARTS_ARGV = ("systemctl", "show", "k3s", "-p", "NRestarts", "--value")
K3S_ACTIVE_ARGV = ("systemctl", "is-active", "k3s")
K3S_JOURNAL_ARGV_PREFIX = ("journalctl", "-u", "k3s", "--since")
WATCHDOG_DEFAULT_PYTHON = "/usr/bin/python3"
#: Voter data lives strictly under `$HOME/<VOTER_DATA_ROOT>/`.
VOTER_DATA_ROOT = "rk-shadow"
#: Roots a voter home / data dir can never be under (K3s, system state).
FORBIDDEN_DATA_PREFIXES = ("/etc", "/var/lib/rancher", "/var/lib/kubelet", "/var/lib/containerd",
                           "/var/lib/docker", "/var/lib/cni", "/run", "/proc", "/sys", "/dev", "/boot",
                           "/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt/cni", "/root")
#: Argv words that escalate privilege / touch K3s or the host network. None
#: may appear in any argv the voter section builds or is configured with.
PRIVILEGE_ESCALATION_TOKENS = frozenset(("sudo", "doas", "su", "pkexec", "run0", "setpriv", "machinectl"))
K3S_TOUCH_TOKENS = frozenset(("k3s", "k3s-killall.sh", "k3s-uninstall.sh", "containerd", "ctr", "crictl",
                              "iptables", "ip6tables", "iptables-legacy", "iptables-nft", "iptables-restore",
                              "ip6tables-restore", "nft", "docker", "dockerd", "kubectl", "systemctl"))
#: Guardrail 3: newest scheduled K3s etcd snapshot of EVERY server <= 6 h old.
K3S_SNAPSHOT_MAX_AGE_SECS = 6 * 3600
K3S_SNAPSHOT_PREFIX = "etcd-snapshot-"
K3S_SNAPSHOT_API_PATH = "/apis/k3s.cattle.io/v1/etcdsnapshotfiles"
VOTER_SNAPSHOT_KINDS = ("api", "dir", "json", "cmd")
#: Kinds that list the CLUSTER-WIDE ``ETCDSnapshotFile`` set: each needs its
#: own non-empty ``node_name`` (distinct across voters) and only items with
#: ``spec.nodeName == node_name`` count.
SNAPSHOT_NODE_SCOPED_KINDS = ("api", "cmd")
#: Guardrail 4: 1-min load average per CPU at/above which a p95 violation is
#: annotated as host contention (annotation only - never a waiver).
CONTENTION_LOAD_PER_CPU = 1.0
VOTER_SCHEMA = "rk-shadow-soak.voters/v1"

# ---------------------------------------------------------------------------
# Host-side helpers: ONE source, exec'd here for this host AND shipped as
# `<voters.python> -I -c HOST_HELPERS_PY <op> ...` (through exec_prefix) to
# every remote voter host, so each check runs on the host it is about.
# ---------------------------------------------------------------------------

_HOST_HELPERS_HEAD = r"""
import json, os, stat, sys


def host_identity():
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id", "/proc/sys/kernel/random/boot_id"):
        try:
            with open(path, encoding="ascii") as fh:
                value = fh.read().strip()
        except (OSError, ValueError):
            continue
        if value:
            return os.path.basename(path) + ":" + value
    return ""


def canon_dir(path):
    return {"host": host_identity(), "realpath": os.path.realpath(path)}


def snapshot_dir_entries(path):
    out = []
    with os.scandir(path) as it:
        for de in it:
            st = de.stat(follow_symlinks=False)
            if stat.S_ISREG(st.st_mode):
                out.append({"name": de.name, "created": st.st_mtime, "size": st.st_size, "ready": True})
    return out
"""
#: THE one voter-data remover, shipped verbatim to every voter host inside
#: :data:`HOST_HELPERS_PY` (``purge``) AND embedded byte-identically in
#: ``kill-switch.sh --purge-data`` (a test proves it): :func:`purge_plan`
#: validates the request (canonical ``$HOME``, strictly below
#: ``rk-shadow/``), then ``purge_tree_nofollow`` deletes WITHOUT a pathname:
#: it walks every component from ``/`` with ``O_DIRECTORY | O_NOFOLLOW``
#: directory fds, then removes the tree with ``scandir(fd)`` +
#: ``unlink/rmdir(dir_fd=...)`` - a symlink anywhere (even one swapped in
#: after validation) is refused or unlinked AS a symlink, never followed,
#: and no other filesystem is entered. Never ``rm -rf <pathname>``.
PURGE_HELPER_PY = r"""
import errno, os, stat, sys

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def purge_plan(live_home, home, target):
    # (canonical target, "") to delete; ("", why) nothing there; (None, why) refused
    if not isinstance(live_home, str) or not live_home.startswith("/") or live_home.rstrip("/") == "":
        return None, "$HOME %r is not an absolute non-root directory" % (live_home,)
    canon_home = os.path.realpath(live_home)
    if canon_home == "/" or not os.path.isdir(canon_home) or os.path.islink(canon_home):
        return None, "$HOME %r resolves to %r (not a real non-root directory)" % (live_home, canon_home)
    if not home.startswith("/") or os.path.realpath(home) != canon_home:
        return None, "configured home %r is not the $HOME of this host (%s)" % (home, canon_home)
    if not target.startswith(home.rstrip("/") + "/rk-shadow/"):
        return None, "target %r is not below %s/rk-shadow/" % (target, home)
    parts = target[len(home.rstrip("/")) + 1:].split("/")
    if len(parts) < 2 or any(p in ("", ".", "..") for p in parts):
        return None, "target %r is not a normalized path strictly below rk-shadow/" % (target,)
    root = os.path.join(canon_home, "rk-shadow")
    cur = canon_home
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return None, "%s is a symlink; refusing to purge through it" % cur
        if not os.path.lexists(cur):
            return "", "%s absent: nothing to purge" % cur
    real = os.path.realpath(cur)
    if real != cur or not real.startswith(root + "/") or real in (root, canon_home, "/"):
        return None, "%s resolves to %s, outside %s/" % (cur, real, root)
    return real, ""


def _open_dir_nofollow(name, dir_fd):
    return os.open(name, _DIR_FLAGS, dir_fd=dir_fd)


def _dir_fd_supported():
    return (os.open in os.supports_dir_fd and os.unlink in os.supports_dir_fd and os.rmdir in os.supports_dir_fd
            and os.stat in os.supports_dir_fd and os.scandir in os.supports_fd)


_FDINFO = "/proc/self/fdinfo/%d"
_MOUNTINFO = "/proc/self/mountinfo"


def _fd_mnt_id(fd):
    # the kernel's mount id of an OPEN fd (`mnt_id:` in /proc/self/fdinfo):
    # it differs across a bind mount even on the SAME filesystem (same
    # st_dev); unreadable = refuse (fail closed), never guessed
    try:
        with open(_FDINFO % fd, encoding="ascii") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1])
    except (OSError, ValueError):
        pass
    raise OSError(errno.EPERM, "cannot read the mount id of an open directory (%s); refusing" % (_FDINFO % fd))


def _unoctal(raw):
    # mountinfo path escapes: \040 space, \011 tab, \012 newline, \134 backslash
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == 92 and len(raw) >= i + 4 and all(48 <= c <= 55 for c in raw[i + 1:i + 4]):
            out.append(int(raw[i + 1:i + 4], 8) & 0xFF)
            i += 4
        else:
            out.append(raw[i])
            i += 1
    return os.fsdecode(bytes(out))


def _mount_points(data):
    # every mount point (field 5) of a /proc/self/mountinfo document (bytes)
    points = []
    for line in data.split(b"\n"):
        fields = line.split(b" ")
        if len(fields) >= 5:
            points.append(_unoctal(fields[4]))
    return points


def _read_mount_points():
    # every mount point of this mount namespace; unreadable mountinfo = refuse
    try:
        with open(_MOUNTINFO, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise OSError(errno.EPERM, "cannot read %s (%s); refusing" % (_MOUNTINFO, exc))
    return _mount_points(data)


def _mounts_at_or_below(path):
    # mount points AT or BELOW the canonical path; unreadable mountinfo = refuse
    return [m for m in _read_mount_points() if m == path or m.startswith(path.rstrip("/") + "/")]


def _mounts_between(home, target):
    # mount points ON the path strictly below home and above target
    # ($HOME/rk-shadow itself, every intermediate directory): a bind-mounted
    # $HOME/rk-shadow puts the target AND its parent on the same foreign mount
    home = home.rstrip("/")
    comps = target[len(home) + 1:].split("/")[:-1]
    between = set(home + "/" + "/".join(comps[:i + 1]) for i in range(len(comps)))
    return [m for m in _read_mount_points() if m.rstrip("/") in between]


def _below_home_refusal(fd, path, home_dev, home_mnt):
    # every component below the trusted $HOME fd (rk-shadow, every
    # intermediate, the target) must be on $HOME's OWN mount: same st_dev AND
    # same mnt_id as the $HOME fd opened first - never just its parent's
    if os.fstat(fd).st_dev != home_dev:
        return "refused: %s crosses a mount boundary below $HOME (st_dev differs from $HOME); nothing deleted" % path
    if _fd_mnt_id(fd) != home_mnt:
        return ("refused: %s crosses a mount boundary below $HOME (mnt_id differs from $HOME: bind mount); "
                "nothing deleted" % path)
    return ""


def _lstat_at(name, dfd):
    return os.stat(name, dir_fd=dfd, follow_symlinks=False)


def _enter_dir(name, dfd, st, dev, mnt):
    # open child directory `name` of dfd (O_NOFOLLOW) only when it is the very
    # directory just lstat'ed AND on the target's own mount: same st_dev AND
    # same mnt_id (a nested bind mount of the same filesystem is refused)
    if st.st_dev != dev:
        raise OSError(errno.EXDEV, "refusing to enter another filesystem", name)
    cfd = _open_dir_nofollow(name, dfd)  # ELOOP if swapped for a symlink since the stat
    try:
        cst = os.fstat(cfd)
        if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
            raise OSError(errno.ESTALE, "directory swapped during purge", name)
        if _fd_mnt_id(cfd) != mnt:
            raise OSError(errno.EXDEV, "refusing to enter a mount point / bind mount (mnt_id differs)", name)
    except BaseException:
        os.close(cfd)
        raise
    return cfd


def _scan_at(dfd, dev, mnt):
    # READ-ONLY pre-walk: proves every directory below dfd is on the target's
    # own mount BEFORE anything is unlinked (a nested mount = nothing deleted)
    with os.scandir(dfd) as it:
        names = [de.name for de in it]
    for name in names:
        st = _lstat_at(name, dfd)
        if stat.S_ISDIR(st.st_mode):
            cfd = _enter_dir(name, dfd, st, dev, mnt)
            try:
                _scan_at(cfd, dev, mnt)
            finally:
                os.close(cfd)


def _rmtree_at(dfd, dev, mnt):
    # every child of the OPEN directory dfd, by name relative to dfd only
    with os.scandir(dfd) as it:
        names = [de.name for de in it]
    for name in names:
        st = _lstat_at(name, dfd)
        if not stat.S_ISDIR(st.st_mode):
            os.unlink(name, dir_fd=dfd)  # files AND symlinks: a symlink is removed, never followed
            continue
        cfd = _enter_dir(name, dfd, st, dev, mnt)
        try:
            _rmtree_at(cfd, dev, mnt)
        finally:
            os.close(cfd)
        os.rmdir(name, dir_fd=dfd)


def purge_tree_nofollow(canon_home, rel):
    # delete <canon_home>/<rel...> (rel = ["rk-shadow", <dir>, ...]) through
    # O_NOFOLLOW directory fds walked from "/": (rc, detail)
    comps = [c for c in canon_home.split("/") if c] + list(rel)
    if (not canon_home.startswith("/") or canon_home.rstrip("/") == "" or len(rel) < 2 or rel[0] != "rk-shadow"
            or any(c in ("", ".", "..") or "/" in c for c in comps)):
        return 1, "refused: %r below %r is not strictly inside rk-shadow/" % (list(rel), canon_home)
    if not _dir_fd_supported():
        return 1, "refused: dir_fd / O_NOFOLLOW deletion is unsupported on this platform"
    fds = []
    walked = ""
    nhome = len(comps) - len(rel)  # components of canon_home: fds[nhome] is the trusted $HOME fd
    home_dev = home_mnt = None
    try:
        fds.append(os.open("/", _DIR_FLAGS))
        for depth, comp in enumerate(comps[:-1], 1):
            walked += "/" + comp
            try:
                fds.append(_open_dir_nofollow(comp, fds[-1]))
            except FileNotFoundError:
                return 0, "%s absent: nothing to purge" % walked
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    return 1, "refused: %s is a symlink or not a directory; refusing to purge through it" % walked
                raise
            if depth == nhome:
                home_dev, home_mnt = os.fstat(fds[-1]).st_dev, _fd_mnt_id(fds[-1])
            elif depth > nhome:
                why = _below_home_refusal(fds[-1], walked, home_dev, home_mnt)
                if why:
                    return 1, why
        leaf = comps[-1]
        target = walked + "/" + leaf
        try:
            st = os.stat(leaf, dir_fd=fds[-1], follow_symlinks=False)
        except FileNotFoundError:
            return 0, "%s absent: nothing to purge" % target
        if not stat.S_ISDIR(st.st_mode):
            return 1, "refused: %s is a symlink or not a directory; never followed" % target
        try:
            lfd = _open_dir_nofollow(leaf, fds[-1])
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                return 1, "refused: %s became a symlink; never followed" % target
            raise
        fds.append(lfd)
        lst = os.fstat(lfd)
        if (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino):
            return 1, "refused: %s swapped during purge" % target
        # mount checks BEFORE anything is unlinked: the target must sit on its
        # parent's own mount (st_dev AND mnt_id: a bind-mounted target of the
        # same filesystem is refused), no mount point may lie at/below it
        # (/proc/self/mountinfo), and every subdirectory must be on that same
        # mount (read-only pre-walk; re-checked while deleting)
        if lst.st_dev != os.fstat(fds[-2]).st_dev:
            return 1, "refused: %s is a mount point (st_dev differs from its parent); nothing deleted" % target
        mnt = _fd_mnt_id(lfd)
        if mnt != _fd_mnt_id(fds[-2]):
            return 1, "refused: %s is a mount point / bind mount (mnt_id differs from its parent); nothing deleted" % target
        why = _below_home_refusal(lfd, target, home_dev, home_mnt)
        if why:
            return 1, why
        mounted = _mounts_between("/" + "/".join(comps[:nhome]), target)
        if mounted:
            return 1, "refused: mount point(s) between $HOME and %s: %r; nothing deleted" % (target, mounted[:4])
        mounted = _mounts_at_or_below(target)
        if mounted:
            return 1, "refused: mount point(s) at or below %s: %r; nothing deleted" % (target, mounted[:4])
        try:
            _scan_at(lfd, lst.st_dev, mnt)
        except OSError as exc:
            return 1, "refused: %s spans another mount (%s); nothing deleted" % (target, exc)
        _rmtree_at(lfd, lst.st_dev, mnt)
        os.rmdir(leaf, dir_fd=fds[-2])
    except OSError as exc:
        return 1, "purge of %s/%s failed part-way (nothing outside it touched): %s" % (
            canon_home.rstrip("/"), "/".join(rel), exc)
    finally:
        for fd in reversed(fds):
            os.close(fd)
    return 0, "removed " + target


def purge(live_home, home, target):
    real, why = purge_plan(live_home, home, target)
    if real is None:
        return 1, "refused: " + why
    if real == "":
        return 0, why
    canon_home = os.path.realpath(live_home).rstrip("/")
    if not real.startswith(canon_home + "/rk-shadow/"):
        return 1, "refused: %s is not below %s/rk-shadow/" % (real, canon_home)
    return purge_tree_nofollow(canon_home, real[len(canon_home) + 1:].split("/"))


def purge_main(argv):
    # kill-switch.sh entry: purge_main([HOME, TARGET]) with the live $HOME
    if len(argv) != 2:
        print("usage: purge HOME TARGET", file=sys.stderr)
        return 2
    rc, detail = purge(os.environ.get("HOME", ""), argv[0], argv[1])
    print(detail, file=sys.stdout if rc == 0 else sys.stderr)
    return rc
"""
_HOST_HELPERS_MAIN = r"""


def main(argv):
    op, args = (argv[0], argv[1:]) if argv else ("", [])
    try:
        if op == "canon" and len(args) == 1:
            doc = canon_dir(args[0])
        elif op == "snapdir" and len(args) == 1:
            doc = snapshot_dir_entries(args[0])
        elif op == "purge" and len(args) == 2:
            rc, detail = purge(os.environ.get("HOME", ""), args[0], args[1])
            print(json.dumps({"ok": rc == 0, "detail": detail}))
            return rc
        else:
            print("usage: canon DIR | snapdir DIR | purge HOME TARGET", file=sys.stderr)
            return 2
    except OSError as exc:
        print("%s: %s" % (op, exc), file=sys.stderr)
        return 1
    print(json.dumps(doc))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
"""
#: The shared host-side helpers (``canon`` / ``snapdir`` / ``purge``).
HOST_HELPERS_PY = _HOST_HELPERS_HEAD + PURGE_HELPER_PY + _HOST_HELPERS_MAIN
HOST_HELPER_OPS = ("canon", "snapdir", "purge")
#: The same helpers, for checks about THIS host.
_HOST: dict[str, Any] = {"__name__": "rk_shadow_host_helpers"}
exec(compile(HOST_HELPERS_PY, "<rk-shadow-host-helpers>", "exec"), _HOST)  # noqa: S102 - our own constant source
purge_plan: Callable[[str, str, str], tuple[Optional[str], str]] = _HOST["purge_plan"]
purge_tree_nofollow: Callable[[str, list[str]], tuple[int, str]] = _HOST["purge_tree_nofollow"]


# ---------------------------------------------------------------------------
# Errors and environment seam (everything external is injectable for tests).
# ---------------------------------------------------------------------------


class SoakError(Exception):
    """A configuration or safety refusal (exit 2 unless stated otherwise)."""

    def __init__(self, message: str, code: int = EXIT_USAGE) -> None:
        super().__init__(message)
        self.code = code


def _default_run(argv: list[str], timeout: float) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(  # noqa: S603 - argv list, never a shell
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    return proc.returncode, proc.stdout, proc.stderr


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow a 3xx: `redirect_request` declining makes urllib surface
    the redirect itself as an `HTTPError`, which `_default_http_get` refuses."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


# Every voter / mirror / metrics GET goes through this opener: no redirect is
# ever followed (3 voter PSS URLs redirected to ONE /smaps_rollup must never
# read as 3 voters) and no proxy from the environment is consulted.
_HTTP_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _RefuseRedirects())


def _default_http_get(url: str, timeout: float, accept: str = "") -> tuple[Optional[int], str]:
    """Plain non-redirecting GET; returns (status, body) or (None, error)
    when unreachable. ANY 3xx is refused (fail closed): its status comes
    back with a refusal body and is never followed."""
    req = urllib.request.Request(url, method="GET")
    if accept:
        req.add_header("Accept", accept)
    try:
        with _HTTP_OPENER.open(req, timeout=timeout) as resp:
            if not 200 <= resp.status < 300:
                return resp.status, f"refused non-2xx HTTP {resp.status} from {url}"
            return resp.status, resp.read(4 * MIB).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            exc.close()
            return exc.code, f"refused HTTP {exc.code} redirect from {url} to {exc.headers.get('Location', '?')!r}"
        return exc.code, exc.read(4 * MIB).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return None, str(exc)


def _default_tcp_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _default_port_bindable(port: int) -> tuple[bool, str]:
    """Live probe: can THIS host bind ``port`` on the TCP and UDP wildcard
    (IPv4, and IPv6 when the host has it)? Any failure is "occupied" (fail
    closed). The probe sockets are closed immediately; nothing that already
    owns the port is ever touched."""
    for fam, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                sock = socket.socket(fam, kind)
            except OSError as exc:
                if fam == socket.AF_INET6:
                    break  # no IPv6 on this host: nothing can listen there
                return False, f"cannot create probe socket: {exc}"
            try:
                if fam == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((host, port))
            except OSError as exc:
                return False, f"bind {'tcp' if kind == socket.SOCK_STREAM else 'udp'} [{host}]:{port}: {exc}"
            finally:
                sock.close()
    return True, "bindable"


def _default_loadavg() -> Optional[tuple[float, float, float]]:
    try:
        return os.getloadavg()
    except OSError:
        return None


@dataclasses.dataclass
class Env:
    """Side-effect seam. Tests replace members with fakes."""

    run: Callable[[list[str], float], tuple[int, str, str]] = _default_run
    http_get: Callable[..., tuple[Optional[int], str]] = _default_http_get
    tcp_open: Callable[[str, int, float], bool] = _default_tcp_open
    now: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep
    proc_root: str = "/proc"
    disk_usage: Callable[[str], Any] = shutil.disk_usage
    execv: Callable[[str, list[str]], Any] = os.execv
    kill: Optional[Callable[[int, int], Any]] = None
    #: systemd unit search path per scope ("system"/"user"); None = the
    #: standard systemd directories (see :func:`default_unit_dirs`).
    unit_dirs: Optional[Callable[[str], list[str]]] = None
    #: co-resident voter guardrails (local host identity, ports, load)
    geteuid: Callable[[], int] = os.geteuid
    getenv: Callable[[str], Optional[str]] = os.environ.get
    home: Callable[[], str] = lambda: os.path.expanduser("~")
    port_bindable: Callable[[int], tuple[bool, str]] = _default_port_bindable
    loadavg: Callable[[], Optional[tuple[float, float, float]]] = _default_loadavg
    cpu_count: Callable[[], Optional[int]] = os.cpu_count
    stdout: Any = None
    stderr: Any = None

    def out(self, text: str) -> None:
        (self.stdout or sys.stdout).write(text)

    def flush_out(self) -> None:
        """Flush stdout/stderr NOW (a piped stdout is block-buffered: a
        verdict still in the buffer is lost if a signal ends the process)."""
        for stream in (self.stdout or sys.stdout, self.stderr or sys.stderr):
            try:
                stream.flush()
            except (OSError, ValueError):
                pass

    def exec_replace(self, path: str, argv: list[str]) -> None:
        """`execv` after flushing buffered output (the journal must see the
        verification verdict that authorised this exec)."""
        for stream in (self.stdout or sys.stdout, self.stderr or sys.stderr):
            try:
                stream.flush()
            except (OSError, ValueError):
                pass
        self.execv(path, argv)

    def log(self, text: str) -> None:
        (self.stderr or sys.stderr).write(f"[{TOOL_NAME}] {text}\n")


# ---------------------------------------------------------------------------
# Read-only kubectl (the ONLY way this harness talks to a cluster).
# ---------------------------------------------------------------------------


class ReadOnlyKubectl:
    """`kubectl` restricted to non-mutating verbs.

    Allowed: ``get --raw <absolute path>`` (HTTP GET), ``config view``
    (credentials redacted - ``--raw`` is refused), ``auth can-i`` (a
    SelfSubjectAccessReview, or with ``--list`` a SelfSubjectRulesReview:
    evaluated, never persisted) and ``version``.
    Anything else raises :class:`SoakError` before a process is spawned.
    """

    def __init__(self, env: Env, kubectl: str, kubeconfig: str, context: Optional[str] = None,
                 timeout: float = 30.0) -> None:
        self.env = env
        self.kubectl = kubectl
        self.kubeconfig = kubeconfig
        self.context = context
        self.timeout = timeout

    @staticmethod
    def check_allowed(args: list[str]) -> None:
        if not args:
            raise SoakError("refusing empty kubectl invocation")
        head = args[0]
        if head == "get":
            if len(args) != 3 or args[1] != "--raw" or not args[2].startswith("/"):
                raise SoakError(f"refusing kubectl {args!r}: only `get --raw /<path>` is allowed")
            if "watch=" in args[2]:
                raise SoakError("refusing kubectl watch request")
            return
        if head == "config" and len(args) >= 2 and args[1] == "view":
            if "--raw" in args or any(a.startswith("--flatten") for a in args):
                raise SoakError("refusing `kubectl config view --raw/--flatten` (would expose credentials)")
            return
        if head == "auth" and len(args) >= 2 and args[1] == "can-i":
            return
        if head == "version":
            return
        raise SoakError(f"refusing non-read-only kubectl invocation {args!r}")

    def argv(self, args: list[str], status_log: bool = False) -> list[str]:
        self.check_allowed(args)
        base = [self.kubectl, f"--kubeconfig={self.kubeconfig}"]
        if self.context:
            base.append(f"--context={self.context}")
        base.append(f"--request-timeout={int(self.timeout)}s")
        if status_log:
            base.append(KUBECTL_STATUS_VERBOSITY)
        return base + list(args)

    def run(self, args: list[str], timeout: Optional[float] = None, status_log: bool = False) -> tuple[int, str, str]:
        return self.env.run(self.argv(args, status_log), timeout or self.timeout + 5)

    def get_raw(self, path: str) -> tuple[bool, str]:
        """HTTP GET through `kubectl get --raw`, successful ONLY when every
        observed HTTP response for `path` is exactly ``200``.

        kubectl exits 0 for every 2xx and silently follows 3xx redirects, so
        every response status is read in sequence from kubectl's ``-v=6``
        round-tripper log; any redirect (3xx), non-200 status or missing
        status line fails closed."""
        rc, out, err = self.run(["get", "--raw", path], status_log=True)
        statuses = kubectl_response_statuses(err, path)
        detail = strip_klog(err)
        if rc != 0:
            last = statuses[-1] if statuses else None
            return False, detail or out or f"kubectl exited {rc} (HTTP {last if last is not None else '?'})"
        if not statuses:
            return False, (f"GET {path}: no HTTP response status in kubectl {KUBECTL_STATUS_VERBOSITY} output; "
                           "refusing an unverified response")
        bad = [s for s in statuses if s != 200]
        if bad:
            if any(300 <= s < 400 for s in bad):
                return False, f"GET {path}: refusing redirected HTTP response sequence {statuses}"
            return False, f"GET {path}: HTTP status sequence {statuses} contains non-200 ({bad})"
        return True, out

    def get_raw_json(self, path: str) -> tuple[bool, Any]:
        ok, body = self.get_raw(path)
        if not ok:
            return False, body
        try:
            return True, json.loads(body)
        except (json.JSONDecodeError, ValueError) as exc:
            return False, f"invalid JSON from {path}: {exc}"

    def server_url(self) -> tuple[bool, str]:
        rc, out, err = self.run(["config", "view", "--minify", "-o", "json"])
        if rc != 0:
            return False, err or out
        try:
            cfg = json.loads(out)
            clusters = cfg.get("clusters") or []
            server = clusters[0]["cluster"]["server"]
        except (json.JSONDecodeError, LookupError, TypeError) as exc:
            return False, f"cannot read server URL from kubeconfig: {exc}"
        return True, str(server)

    def can_i(self, verb: str, resource: str = "*.*", subresource: str = "") -> tuple[Optional[bool], str]:
        args = ["auth", "can-i", verb, resource, "--all-namespaces"]
        if subresource:
            args.append(f"--subresource={subresource}")
        rc, out, err = self.run(args)
        answer = (out or "").strip().splitlines()[:1]
        word = answer[0].strip().lower() if answer else ""
        if word == "yes":
            return True, word
        if word == "no":
            return False, word
        return None, (err or out).strip()

    def can_i_list(self, namespace: str) -> tuple[int, str, str]:
        """`kubectl auth can-i --list --namespace=<ns>`: one
        SelfSubjectRulesReview (evaluated, never persisted) = every effective
        rule (cluster-wide bindings AND that namespace's RoleBindings)."""
        return self.run(["auth", "can-i", "--list", f"--namespace={namespace}"])


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

#: kubectl >= 1.30 structured round-tripper log:
#: `"Response" verb="GET" url="https://h:6443/version?timeout=30s" status="200 OK" milliseconds=3`
_KLOG_RESPONSE_STRUCTURED = re.compile(
    r'"Response"\s+verb="GET"\s+url="((?:[^"\\]|\\.)*)"\s+status="(\d{3})(?:\s[^"]*)?"')
#: older kubectl: `GET https://h:6443/version?timeout=30s 200 OK in 3 milliseconds`
_KLOG_RESPONSE_LEGACY = re.compile(r"\]\s+GET\s+(\S+)\s+(\d{3})(?:\s+[A-Za-z][^\n]*?)?\s+in\s+\d+\s+milliseconds")
_KLOG_LINE = re.compile(r"^[IWEF]\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+\S+:\d+\]")


def kubectl_response_statuses(stderr: str, path: str) -> list[int]:
    """Every HTTP status observed in sequence for GET `path` in kubectl's
    ``-v=6`` stderr (either log format). The logged URL carries the server
    prefix and `?timeout=`; its path must end with the requested path and
    every requested query parameter must be present."""
    want = urllib.parse.urlsplit(path)
    want_q = urllib.parse.parse_qs(want.query, keep_blank_values=True)
    statuses: list[int] = []
    for line in (stderr or "").splitlines():
        m = _KLOG_RESPONSE_STRUCTURED.search(line) or _KLOG_RESPONSE_LEGACY.search(line)
        if not m:
            continue
        url = m.group(1).replace('\\"', '"').replace("\\\\", "\\")
        got = urllib.parse.urlsplit(url)
        if not got.path.endswith(want.path):
            continue
        got_q = urllib.parse.parse_qs(got.query, keep_blank_values=True)
        if any(got_q.get(k) != v for k, v in want_q.items()):
            continue
        statuses.append(int(m.group(2)))
    return statuses


def strip_klog(stderr: str) -> str:
    """kubectl stderr without its ``-v`` klog lines (the real error text)."""
    return "\n".join(line for line in (stderr or "").splitlines() if not _KLOG_LINE.match(line)).strip()


def is_finite_number(value: Any) -> bool:
    """A real JSON number representable as a finite IEEE-754 float: int/float,
    never bool, never NaN/+-Inf, never an int overflowing float."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def is_valid_timestamp(value: Any) -> bool:
    """A finite JSON number representable as a UTC ISO-8601 timestamp."""
    if not is_finite_number(value):
        return False
    try:
        iso(float(value))
    except (OverflowError, OSError, ValueError):
        return False
    return True


def non_negative_finite_float(raw: str) -> float:
    """argparse `type=` for seconds/timeouts: rejects `nan`, `inf`, negatives."""
    try:
        value = float(raw)
    except (ValueError, OverflowError):
        raise argparse.ArgumentTypeError(f"invalid number {raw!r}") from None
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError(f"{raw!r} must be a finite number >= 0")
    return value


def normalize_endpoint(raw: str) -> str:
    """Python twin of engine.rs `normalize_endpoint` (loopback collapses,
    default ports made explicit, trailing slash dropped)."""
    trimmed = raw.strip()
    try:
        parsed = urllib.parse.urlsplit(trimmed if "://" in trimmed else f"https://{trimmed}")
        port = parsed.port
    except ValueError:
        return trimmed.rstrip("/").lower()
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").strip("[]").lower()
    if host == "localhost" or host == "::1" or host.startswith("127."):
        host = "loopback"
    if port is None:
        port = 80 if scheme == "http" else 443
    path = parsed.path.rstrip("/")
    return f"{scheme}://{host}:{port}{path}"


_PROM_LINE = re.compile(
    r"^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(?P<labels>[^}]*)\})?\s+(?P<value>\S+)(?:\s+\S+)?$"
)
_PROM_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')


@dataclasses.dataclass
class PromText:
    samples: dict[str, list[tuple[dict[str, str], float]]]
    types: dict[str, str]
    bad_lines: int

    def value(self, name: str) -> Optional[float]:
        """Unlabelled sample, or the sum over all label sets."""
        rows = self.samples.get(name)
        if not rows:
            return None
        return float(sum(v for _, v in rows))


def parse_prometheus(text: str) -> PromText:
    """Prometheus 0.0.4 text exposition parser (counters/gauges only)."""
    samples: dict[str, list[tuple[dict[str, str], float]]] = {}
    types: dict[str, str] = {}
    bad = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            parts = line.split(None, 3)
            if len(parts) >= 4 and parts[1] == "TYPE":
                types[parts[2]] = parts[3].strip()
            continue
        m = _PROM_LINE.match(line)
        if not m:
            bad += 1
            continue
        try:
            value = float(m.group("value"))
        except (ValueError, OverflowError):
            bad += 1
            continue
        labels = dict(_PROM_LABEL.findall(m.group("labels") or ""))
        samples.setdefault(m.group("name"), []).append((labels, value))
    return PromText(samples, types, bad)


def mirror_metrics(prom: PromText) -> tuple[dict[str, float], list[str]]:
    """Extracts every `rk_shadow_mirror_*` metric; returns (values, contract problems)."""
    values: dict[str, float] = {}
    problems: list[str] = []
    for name, kind in [(n, "counter") for n in MIRROR_COUNTERS] + [(n, "gauge") for n in MIRROR_GAUGES]:
        v = prom.value(name)
        if v is None:
            problems.append(f"missing {name}")
            continue
        if not math.isfinite(v) or v < 0:
            # NaN compares False against every SLO bound: never let it through.
            problems.append(f"{name} has non-finite or negative value {v!r}")
            continue
        declared = prom.types.get(name)
        if declared is not None and declared != kind:
            problems.append(f"{name} has TYPE {declared}, expected {kind}")
        values[name] = v
    return values, problems


def parse_usage_flags(usage: str) -> set[str]:
    """Flags advertised in the `Options:` block of `rk-shadow-mirror --help`."""
    flags: set[str] = set()
    for line in usage.splitlines():
        m = re.match(r"^\s{2}(?:-h,\s+)?(--[a-z0-9][a-z0-9-]*)(?=\s|$)", line)
        if m:
            flags.add(m.group(1))
    return flags


def median(values: list[float]) -> float:
    s = sorted(values)
    n = len(s)
    if n == 0:
        return 0.0
    mid = n // 2
    return float(s[mid]) if n % 2 else (s[mid - 1] + s[mid]) / 2.0


def iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_loopback_hostport(addr: str) -> bool:
    host, _, port = addr.rpartition(":")
    host = host.strip("[]")
    if not port.isdigit() or not (0 < int(port) < 65536):
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def url_hostport(url: str) -> tuple[str, int]:
    p = urllib.parse.urlsplit(url)
    return p.hostname or "", p.port or (80 if p.scheme == "http" else 443)


def parse_can_i_list(text: str) -> tuple[Optional[list[tuple[str, list[str], list[str], list[str]]]], str]:
    """Parses the `kubectl auth can-i --list` table into
    ``(resource, non_resource_urls, resource_names, verbs)`` rows.

    Fail-closed: a missing/unknown header or ANY row that is not exactly
    ``<resource?> [urls] [names] [verbs]`` makes the whole table unreadable
    (``(None, reason)``) - never "no rules"."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or lines[0].split() != CAN_I_LIST_HEADER:
        return None, f"unexpected `auth can-i --list` header: {lines[0][:120] if lines else '<empty>'!r}"
    rows = []
    for line in lines[1:]:
        m = re.fullmatch(r"\s*([^\s\[\]]*)\s*\[([^\[\]]*)\]\s+\[([^\[\]]*)\]\s+\[([^\[\]]*)\]\s*", line)
        if not m:
            return None, f"unparseable `auth can-i --list` row {line[:160]!r}"
        resource, urls, names, verbs = m.group(1), m.group(2).split(), m.group(3).split(), m.group(4).split()
        if not verbs or (not resource and not urls):
            return None, f"`auth can-i --list` row without verbs or subject {line[:160]!r}"
        rows.append((resource, urls, names, verbs))
    return rows, ""


def split_rule_resource(column: str) -> tuple[str, str, str]:
    """`kubectl auth can-i --list` "Resources" cell -> ``(resource, group,
    subresource)``. kubectl prints `describe.CombineResourceGroup`:
    ``<resource>[.<group>][/<subresource>]`` (e.g. `nodes/proxy`, `*.*`,
    `pods.*/exec`, `deployments.apps/scale`, `*/proxy`)."""
    base, _, sub = column.partition("/")
    resource, _, group = base.partition(".")
    return resource, group, sub


def dangerous_coverage(column: str) -> list[str]:
    """The :data:`SOURCE_DANGEROUS_SUBRESOURCES` one rule's resource cell
    grants. RBAC `ResourceMatches`: `*` matches every resource AND
    subresource, `*/<sub>` matches `<sub>` of every resource; a `*` API
    group matches every group. `<res>/*` and `*/*` are not RBAC wildcards
    but are treated as covering (fail-closed)."""
    resource, group, sub = split_rule_resource(column)
    hits = []
    for d_group, d_res, d_sub in SOURCE_DANGEROUS_SUBRESOURCES:
        if group not in ("*", d_group):
            continue
        if (resource == "*" and sub in ("", "*")) or (sub == d_sub and resource in ("*", d_res)) \
                or (resource == d_res and sub == "*"):
            hits.append(f"{d_res}/{d_sub}")
    return hits


def disallowed_verbs(resource: str, urls: list[str], verbs: Iterable[str]) -> set[str]:
    """Verbs of one effective rule that a read-only source identity must not
    hold (allowlist: get/list/watch on resources, get/head on URLs, plus
    `create` on the evaluation-only self-review resources). A rule whose
    resource covers a dangerous subresource (`nodes/proxy`, `pods/exec`,
    ... - also through `*`) is disallowed with EVERY verb it grants: there
    `get` alone is a remote-exec/kubelet grant."""
    vs = set(verbs)
    if resource:
        if dangerous_coverage(resource):
            return vs
        bad = vs - SOURCE_READ_VERBS
        if resource in SELF_REVIEW_RESOURCES:
            bad.discard("create")
        return bad
    return vs - SOURCE_NONRESOURCE_READ_VERBS


def _is_not_found(detail: Any) -> bool:
    return isinstance(detail, str) and ("NotFound" in detail or "the server could not find" in detail)


def cluster_identity(kc: ReadOnlyKubectl) -> tuple[Optional[dict[str, Any]], str]:
    """Stable identity of the cluster a kubeconfig reaches: the normalized API
    endpoint plus the uids of the anchor Namespaces (`kube-system`,
    `default`, `kube-public` - the same anchors `rk-shadow-mirror` uses). A
    rebuilt or different cluster gets new uids even behind the same URL.
    ``(None, reason)`` when it cannot be established."""
    ok, url = kc.server_url()
    if not ok:
        return None, f"server URL unreadable: {url}"
    anchors: dict[str, str] = {}
    for ns in IDENTITY_ANCHOR_NAMESPACES:
        ok, doc = kc.get_raw_json(f"/api/v1/namespaces/{ns}")
        if not ok:
            if _is_not_found(doc):
                continue
            return None, f"anchor Namespace {ns!r} unreadable: {str(doc)[:200]}"
        uid = (doc.get("metadata") or {}).get("uid") if isinstance(doc, dict) else None
        if not isinstance(uid, str) or not uid:
            return None, f"anchor Namespace {ns!r} has no metadata.uid"
        anchors[ns] = uid
    if not anchors:
        return None, f"none of the anchor Namespaces {list(IDENTITY_ANCHOR_NAMESPACES)} exists"
    ident = {"endpoint": normalize_endpoint(url), "anchor_uids": anchors}
    if not valid_cluster_identity(ident):
        return None, f"incomplete cluster identity {ident!r}"
    return ident, ""


_IDENTITY_ENDPOINT = re.compile(r"^https?://[^/\s]+:[0-9]{1,5}(?:/\S*)?$")


def valid_cluster_identity(side: Any) -> bool:
    """One side of an identity pair as :func:`cluster_identity` builds it:
    exactly ``{"endpoint": <normalized URL>, "anchor_uids": {<anchor ns>:
    <uid>, ...}}`` with at least one anchor, only known anchor Namespaces and
    non-empty string uids. An endpoint alone proves nothing (a rebuilt
    cluster keeps its URL), so a side without anchor uids is NOT an identity."""
    if not isinstance(side, dict) or set(side) != {"endpoint", "anchor_uids"}:
        return False
    endpoint, anchors = side.get("endpoint"), side.get("anchor_uids")
    if not isinstance(endpoint, str) or not _IDENTITY_ENDPOINT.match(endpoint):
        return False
    if not isinstance(anchors, dict) or not anchors:
        return False
    return all(ns in IDENTITY_ANCHOR_NAMESPACES and isinstance(uid, str) and uid.strip() == uid and uid
               for ns, uid in anchors.items())


def identity_key(ident: Any) -> Optional[str]:
    """Canonical string of a ``{"source": .., "target": ..}`` identity pair, or
    None unless BOTH sides are complete identities (:func:`valid_cluster_identity`)."""
    if not isinstance(ident, dict):
        return None
    src, tgt = ident.get("source"), ident.get("target")
    if not valid_cluster_identity(src) or not valid_cluster_identity(tgt):
        return None
    return json.dumps({"source": src, "target": tgt}, sort_keys=True, separators=(",", ":"))


def identity_pin_path(state_dir: Optional[str]) -> Optional[str]:
    return os.path.join(state_dir, IDENTITY_PIN_FILE) if state_dir else None


def read_identity_pin(state_dir: Optional[str]) -> tuple[Optional[dict[str, Any]], str]:
    path = identity_pin_path(state_dir)
    if path is None:
        return None, "no --state-dir: cannot locate the cluster identity pin"
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        return None, f"{path} missing: run `preflight` to pin the source/target cluster identities"
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return None, f"{path} unreadable: {exc}"
    if not isinstance(doc, dict) or doc.get("schema") != IDENTITY_SCHEMA or identity_key(doc) is None:
        return None, f"{path} is not a valid {IDENTITY_SCHEMA} pin"
    return doc, ""


def write_identity_pin(state_dir: str, ident: dict[str, Any], now: float) -> str:
    path = identity_pin_path(state_dir)
    if path is None or identity_key(ident) is None:
        raise SoakError("internal: refusing to pin an incomplete cluster identity")
    doc = {"schema": IDENTITY_SCHEMA, "pinned_at": iso(now), "source": ident["source"], "target": ident["target"]}
    publish_atomic(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return path


def _parse_uint(raw: Any) -> Optional[int]:
    """ASCII-decimal non-negative integer or None (`str.isdigit` also admits
    e.g. superscripts that `int()` rejects)."""
    if isinstance(raw, str) and re.fullmatch(r"[0-9]{1,19}", raw):
        return int(raw)
    return None


def merge_slo(base: dict[str, Any], overrides: Optional[dict[str, Any]], kv: Iterable[str] = ()) -> dict[str, Any]:
    slo = dict(base)
    for key, value in (overrides or {}).items():
        if key not in base:
            raise SoakError(f"unknown SLO key {key!r}")
        slo[key] = value
    for item in kv:
        key, sep, raw = item.partition("=")
        if not sep or key not in base:
            raise SoakError(f"invalid --slo {item!r} (expected known_key=value)")
        try:
            slo[key] = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            raise SoakError(f"invalid --slo value for {key!r}: {raw!r}") from None
    for key, value in slo.items():
        expected = type(base[key])
        if expected is bool:
            ok = isinstance(value, bool)
        elif expected is int:
            # Counts/bytes: a finite JSON integer only (`1.5`, `true`, `1e999`, `10**309` refused).
            ok = isinstance(value, int) and is_finite_number(value) and value >= 0
        else:
            # Seconds/ratios: a FINITE JSON number (`1e999` decodes to inf and
            # would e.g. disable future-sample rejection; NaN compares False).
            ok = is_finite_number(value) and value >= 0
        if not ok:
            raise SoakError(f"SLO {key!r} must be a non-negative finite {expected.__name__}, got "
                            f"{type(value).__name__} {value!r}")
        if expected is float:
            # `1800` and `1800.0` are the same SLO (and the same digest).
            slo[key] = float(value)
        ceiling = SLO_CEILINGS.get(key)
        if ceiling is not None and slo[key] > ceiling:
            raise SoakError(f"SLO {key!r}={slo[key]!r} exceeds the control-plane gate ceiling {ceiling!r}")
        floor = SLO_FLOORS.get(key)
        if floor is not None and slo[key] < floor:
            raise SoakError(f"SLO {key!r}={slo[key]!r} is below the graph-enforced floor {floor!r} (24 h soak)")
    return slo


def slo_digest(slo: dict[str, Any]) -> str:
    """sha256 of every sample-judging SLO (all but :data:`REPORT_ONLY_SLO_KEYS`).
    `check-health` stamps it on each sample; `soak-report` only counts samples
    stamped with the digest of ITS active SLOs."""
    bound = {k: slo[k] for k in sorted(slo) if k not in REPORT_ONLY_SLO_KEYS}
    return hashlib.sha256(json.dumps(bound, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Ledger:
    records: list[dict[str, Any]]
    malformed_lines: int
    torn_tail: bool


def _reject_json_constant(name: str) -> Any:
    raise ValueError(f"non-finite JSON constant {name}")


def _finite_json_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number {text}")
    return value


def _finite_json_int(text: str) -> int:
    value = int(text)
    if not is_finite_number(value):
        raise ValueError(f"unrepresentable JSON integer {text[:40]!r}")
    return value


def strict_json_loads(raw: Any) -> Any:
    """`json.loads` that refuses `NaN`, `Infinity` and overflowing numbers
    such as `1e999` or `10**309` (Python would otherwise decode them to
    nan/inf or later raise OverflowError on float conversion)."""
    return json.loads(
        raw,
        parse_constant=_reject_json_constant,
        parse_float=_finite_json_float,
        parse_int=_finite_json_int,
    )


def read_ledger(path: str) -> Ledger:
    """Tolerant JSONL reader. A final line without `\\n` is a torn append
    (crash mid-write): reported, not fatal. Any other bad line is malformed,
    including any non-finite/overflowing number and a non-numeric/boolean or
    unrepresentable `ts`."""
    if not path or not os.path.exists(path):
        return Ledger([], 0, False)
    with open(path, "rb") as fh:
        data = fh.read()
    lines = data.split(b"\n")
    tail = lines.pop()  # b"" when the file ends with a newline
    records: list[dict[str, Any]] = []
    malformed = 0
    for raw in lines:
        if not raw.strip():
            continue
        try:
            rec = strict_json_loads(raw)
        except (ValueError, OverflowError):  # JSONDecodeError, UnicodeDecodeError, non-finite/overflowing numbers
            malformed += 1
            continue
        if not isinstance(rec, dict) or rec.get("schema") != LEDGER_SCHEMA or not is_valid_timestamp(rec.get("ts")):
            malformed += 1
            continue
        records.append(rec)
    return Ledger(records, malformed, bool(tail.strip()))


def write_all(fd: int, data: bytes) -> None:
    """`os.write` until EVERY byte is written (a short write is legal on
    regular files, e.g. near ENOSPC or after a signal); a write that makes
    no progress raises instead of silently truncating."""
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if not isinstance(n, int) or n <= 0:
            raise OSError(errno.EIO, f"os.write made no progress ({n!r}) with {len(view)} bytes left")
        view = view[n:]


def append_ledger(path: str, record: dict[str, Any]) -> None:
    line = (json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        # Repair a torn tail so this record starts on its own line.
        size = os.fstat(fd).st_size
        if size:
            with open(path, "rb") as rf:
                rf.seek(size - 1)
                if rf.read(1) != b"\n":
                    line = b"\n" + line
        write_all(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Config loading (`--config file.json`: keys are the flag dest names).
# ---------------------------------------------------------------------------


def _config_path(argv: list[str]) -> Optional[str]:
    for i, a in enumerate(argv):
        if a == "--config" and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--config="):
            return a.split("=", 1)[1]
    return None


def load_config(path: Optional[str]) -> dict[str, Any]:
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SoakError(f"cannot load --config {path!r}: {exc}") from None
    if not isinstance(cfg, dict):
        raise SoakError("--config must hold a JSON object")
    return {k.replace("-", "_"): v for k, v in cfg.items() if not k.startswith("_")}


# ---------------------------------------------------------------------------
# Shared option groups
# ---------------------------------------------------------------------------


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", help="JSON config whose keys are these flag names (flags override it)")
    p.add_argument("--kubectl", default="kubectl", help="kubectl binary (read-only use only)")
    p.add_argument("--slo", action="append", default=[], metavar="KEY=VALUE", help="override one SLO")


def _add_target(p: argparse.ArgumentParser, required: bool = True) -> None:
    p.add_argument("--target-kubeconfig", required=False, default=None,
                   help="target RustKube kubeconfig" + (" (required)" if required else ""))
    p.add_argument("--target-context")


def _add_mirror_shape(p: argparse.ArgumentParser) -> None:
    """Options forwarded verbatim to `rk-shadow-mirror` (unit and verify)."""
    p.add_argument("--mirror-bin", default=None, help="absolute path of the rk-shadow-mirror binary")
    p.add_argument("--source-kubeconfig", default=None, help="source K3s kubeconfig (read-only credentials)")
    p.add_argument("--source-context")
    p.add_argument("--exclude-gvr", action="append", default=[], help="forwarded to rk-shadow-mirror")
    p.add_argument("--include-gvr", action="append", default=[], help="forwarded to rk-shadow-mirror")
    p.add_argument("--max-concurrency", type=int, default=MIRROR_DEFAULT_MAX_CONCURRENCY)
    p.add_argument("--list-page-size", type=int, default=MIRROR_DEFAULT_LIST_PAGE_SIZE)
    p.add_argument("--reconcile-interval-secs", type=int, default=MIRROR_DEFAULT_RECONCILE_SECS)
    p.add_argument("--source-qps", type=float, default=None,
                   help="pace every source GET to this many per second (bounds the first sync's LIST "
                        "load on a co-resident K3s etcd; default unpaced)")
    p.add_argument("--source-burst", type=int, default=None,
                   help="source GETs allowed back-to-back before pacing (requires --source-qps)")
    p.add_argument("--status-addr", default=DEFAULT_STATUS_ADDR,
                   help="mirror /healthz /readyz /metrics bind (loopback only, never a K3s port)")
    p.add_argument("--exclusive-passive-target", action="store_true", default=False,
                   help="operator attestation forwarded as --exclusive-passive-target")


def _add_state(p: argparse.ArgumentParser) -> None:
    p.add_argument("--state-dir", default=None, help="harness state dir (ledger, forensics)")
    p.add_argument("--target-wal-dir", default=None, help="local path of the target WAL (<data-dir>/store/wal)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shadow_soak.py", description=DESCRIPTION)
    sub = parser.add_subparsers(dest="command", required=True)

    pf = sub.add_parser("preflight", help="read-only safety gate before starting the mirror")
    _add_common(pf)
    _add_target(pf)
    _add_mirror_shape(pf)
    _add_state(pf)
    pf.add_argument("--run-as-user", default="rk-shadow")
    pf.add_argument("--target-metrics-path", default="/metrics")
    pf.add_argument("--systemd-scope", choices=("system", "user"), default="system",
                    help="co-resident mode (config `voters`) requires `user`")

    sv = sub.add_parser("start-verified",
                        help="(systemd ExecStart) re-verify clusters + credentials, then exec rk-shadow-mirror")
    _add_common(sv)
    _add_target(sv)
    _add_mirror_shape(sv)
    _add_state(sv)

    ru = sub.add_parser("render-unit", help="render the hardened systemd unit(s)")
    _add_common(ru)
    _add_target(ru)
    _add_mirror_shape(ru)
    _add_state(ru)
    ru.add_argument("--run-as-user", default="rk-shadow")
    ru.add_argument("--run-as-group", default=None)
    ru.add_argument("--mirror-unit", default="rk-shadow-mirror.service")
    ru.add_argument("--memory-max", default="2G")
    ru.add_argument("--memory-high", default="1536M")
    ru.add_argument("--limit-nofile", type=int, default=65536)
    ru.add_argument("--tasks-max", type=int, default=512)
    ru.add_argument("--nice", type=int, default=MIRROR_UNIT_NICE, help="mirror unit Nice= (0..19)")
    ru.add_argument("--io-scheduling-class", default="idle",
                    help="mirror unit IOSchedulingClass= (idle: K3s etcd I/O always wins)")
    ru.add_argument("--cpu-quota", default=MIRROR_UNIT_CPU_QUOTA, help="mirror unit CPUQuota= (1%%..400%%)")
    ru.add_argument("--out", default=None, help="write the mirror unit here instead of stdout")
    ru.add_argument("--health-timer-dir", default=None,
                    help="also write rk-shadow-soak-health.{service,timer} into this directory")
    ru.add_argument("--health-interval", default="5min")
    ru.add_argument("--soak-config-path", default=None,
                    help="config path the health service passes to check-health --config")
    ru.add_argument("--python", default="/usr/bin/python3",
                    help="interpreter for the start-verified wrapper and the health service")

    ch = sub.add_parser("check-health", help="sample health, evaluate SLOs, append ledger")
    _add_common(ch)
    _add_target(ch)
    _add_mirror_shape(ch)
    _add_state(ch)
    ch.add_argument("--metrics-url", default=None, help="mirror /metrics URL (default from --status-addr)")
    ch.add_argument("--readyz-url", default=None, help="mirror /readyz URL (default from --status-addr)")
    ch.add_argument("--target-readyz-path", default="/readyz")
    ch.add_argument("--target-metrics-path", default="/metrics")
    ch.add_argument("--mirror-unit", default=None, help="systemd unit (MainPID, NRestarts)")
    ch.add_argument("--systemd-scope", choices=("system", "user"), default="system")
    ch.add_argument("--mirror-pid", type=int, default=None)
    ch.add_argument("--ledger-out", default=None, help="JSONL ledger (default <state-dir>/soak-ledger.jsonl)")
    ch.add_argument("--verify-drift", action="store_true", default=False,
                    help="run read-only `rk-shadow-mirror verify --json` (at most every --verify-every-secs)")
    ch.add_argument("--verify-every-secs", type=non_negative_finite_float, default=3600.0,
                    help="skip drift verify when the ledger holds one newer than this")
    ch.add_argument("--http-timeout", type=non_negative_finite_float, default=10.0)
    ch.add_argument("--watchdog-dir", action="append", default=[], metavar="DIR",
                    help="a local K3s-watchdog state dir to verify (besides every voter of the config `voters`)")
    ch.add_argument("--control-plane-pss", action="append", default=[], metavar="NODE=URL",
                    help=f"one per control-plane node (exactly {CONTROL_PLANE_NODES}): http(s) URL serving that "
                         "node's RustKube server /proc/<pid>/smaps_rollup")

    sr = sub.add_parser("soak-report", help="fold the ledger into a sign-off report")
    _add_common(sr)
    sr.add_argument("--state-dir", default=None)
    sr.add_argument("--ledger-out", default=None, help="ledger to read (default <state-dir>/soak-ledger.jsonl)")
    sr.add_argument("--report-out", default=None, help="also write the JSON report here")
    sr.add_argument("--watchdog-dir", action="append", default=[], metavar="DIR",
                    help="a local K3s-watchdog state dir to verify (besides every voter of the config `voters`)")
    sr.add_argument("--allow-stale", action="store_true", default=False,
                    help="sign off a ledger whose last sample is older than max_snapshot_gap_secs")
    sr.add_argument("--rc", default=None,
                    help="Policy-18 RC manifest.json: verify --rc-bin-dir against it and record a final "
                         "PASS/FAIL as gate `shadow-soak` (IN_PROGRESS is never recorded)")
    sr.add_argument("--rc-bin-dir", default=None,
                    help="the directory the soak's voter + mirror units execute binaries from (with --rc)")
    sr.add_argument("--harness-override", action="append", default=[], metavar="rk-shadow-mirror=SHA256@COMMIT",
                    help="policy-18 ruling: declare a non-rc mirror build (full-release, sha256 checked "
                         "against --rc-bin-dir); the server must still match the manifest")

    rb = sub.add_parser("rollback", help="stop the mirror, prove zero writers, preserve forensics")
    rb.add_argument("--config")
    rb.add_argument("--kubectl", default="kubectl")
    _add_target(rb)
    _add_state(rb)
    rb.add_argument("--mirror-unit", default="rk-shadow-mirror.service")
    rb.add_argument("--systemd-scope", choices=("system", "user"), default="system")
    rb.add_argument("--status-addr", default=DEFAULT_STATUS_ADDR)
    rb.add_argument("--metrics-url", default=None)
    rb.add_argument("--readyz-url", default=None)
    rb.add_argument("--ledger-out", default=None)
    rb.add_argument("--quiesce-secs", type=non_negative_finite_float, default=20.0)
    rb.add_argument("--quiesce-path", action="append", default=[],
                    help="target collection to fingerprint (repeatable; default: built-in set)")
    rb.add_argument("--disable", action="store_true", default=False, help="also `systemctl disable` the unit")
    rb.add_argument("--dry-run", action="store_true", default=False, help="print the plan; change nothing")
    rb.add_argument("--skip-wal-copy", action="store_true", default=False)

    def _add_voters(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", help="JSON config with a `voters` section (required)")
        p.add_argument("--kubectl", default="kubectl", help="kubectl binary (read-only; `api` snapshot probe)")
        p.add_argument("--slo", action="append", default=[], metavar="KEY=VALUE", help="override one SLO")
        p.add_argument("--status-addr", default=DEFAULT_STATUS_ADDR, help="mirror status bind (port is probed too)")
        p.add_argument("--source-kubeconfig", default=None, help="read-only K3s kubeconfig (`api` snapshot probe)")
        p.add_argument("--source-context")

    vp = sub.add_parser("voter-preflight", help="co-resident voter guardrails (read-only)")
    _add_voters(vp)
    vd = sub.add_parser("voter-deploy", help="voter-preflight, then start the 3 user-mode voters")
    _add_voters(vd)
    vd.add_argument("--dry-run", action="store_true", default=False, help="print the plan; start nothing")
    vd.add_argument("--stagger-secs", type=int, default=STAGGER_MIN_SECS,
                    help=f"min seconds between voter starts (>= {STAGGER_MIN_SECS})")
    vd.add_argument("--stagger-quiet-secs", type=int, default=STAGGER_MIN_QUIET_SECS,
                    help="trailing window with no K3s etcd `took` >= 1 s on ANY host required before the next "
                         f"voter (and the end of deploy) (>= {STAGGER_MIN_QUIET_SECS})")
    vd.add_argument("--stagger-max-wait-secs", type=int, default=STAGGER_DEFAULT_MAX_WAIT_SECS,
                    help="abort (stop every launched voter) when one stagger gate is not met this long")
    vd.add_argument("--stagger-poll-secs", type=float, default=STAGGER_DEFAULT_POLL_SECS)
    ks = sub.add_parser("kill-switch", help="stop + reset every rk-shadow-* user unit on every voter host")
    ks.add_argument("--config", help="JSON config with a `voters` section (required)")
    ks.add_argument("--mirror-unit", default="rk-shadow-mirror.service")
    ks.add_argument("--status-addr", default=DEFAULT_STATUS_ADDR)
    ks.add_argument("--purge-data", action="store_true", default=False,
                    help="also delete each voter data dir (only ever under $HOME/rk-shadow/)")
    ks.add_argument("--dry-run", action="store_true", default=False, help="print the plan; change nothing")
    wa = sub.add_parser("watchdog-arm", help="(per host, at soak start) record the K3s NRestarts baseline")
    wa.add_argument("--home", default=None, help="this user's $HOME (state under <home>/rk-shadow/watchdog)")
    wa.add_argument("--journal-baseline-secs", type=int, default=K3S_JOURNAL_BASELINE_SECS, metavar="SECS",
                    help="K3s journal window sampled for the `apply request took too long` baseline rate "
                         f"(60..3600, default {K3S_JOURNAL_BASELINE_SECS})")
    add_fdatasync_rule_flags(wa)
    wt = sub.add_parser("watchdog-tick", help="(per host, user timer every 10 s: full check every 10 s for the "
                                              "first 15 min after the voter start, then every 30 s) "
                                              "K3s-health kill switch")
    wt.add_argument("--home", default=None, help="this user's $HOME (state under <home>/rk-shadow/watchdog)")
    wt.add_argument("--voter-unit", action="append", default=[], help="this host's voter unit (also stopped)")
    add_fdatasync_rule_flags(wt)
    return parser


def add_fdatasync_rule_flags(p: argparse.ArgumentParser) -> None:
    """The pre-emptive ``slow fdatasync`` rule (:func:`fdatasync_trip`) of
    ``watchdog-arm`` / ``watchdog-tick``. Omitted flags (``None``) resolve to
    the rule persisted in ``baseline.json``, else the defaults
    (:func:`resolve_fdatasync_rule`)."""
    p.add_argument("--fdatasync-max-secs", type=float, default=None, metavar="SECS",
                   help="trip on ANY single `slow fdatasync` >= SECS in the 60 s window "
                        f"(default {WATCHDOG_FDATASYNC_MAX_SECS:g}; (0, {WATCHDOG_FDATASYNC_CAP_SECS:g}])")
    p.add_argument("--fdatasync-burst-count", type=int, default=None, metavar="N",
                   help="... or on >= N of them each > --fdatasync-burst-secs in the 60 s window "
                        f"(default {WATCHDOG_FDATASYNC_BURST_COUNT}; 1..{WATCHDOG_FDATASYNC_COUNT_CAP})")
    p.add_argument("--fdatasync-burst-secs", type=float, default=None, metavar="SECS",
                   help=f"per-event threshold of the burst rule (default {WATCHDOG_FDATASYNC_BURST_SECS:g}; "
                        "(0, --fdatasync-max-secs])")


#: Config keys that are meaningful to ANY subcommand (typo guard).
def _all_dests(parser: argparse.ArgumentParser) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for action in parser._actions:  # noqa: SLF001 - argparse has no public API for this
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            for name, sp in action.choices.items():
                out[name] = {a.dest for a in sp._actions if a.dest != "help"}  # noqa: SLF001
    return out


def _subparsers(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return dict(action.choices)
    return {}


def validate_config_types(parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    """Strict JSON typing of `--config` values (argparse never type-checks
    `set_defaults`). Above all, every switch (`exclusive_passive_target`,
    `verify_drift`, ...) must be a real
    JSON boolean: the string ``"false"`` or the integer ``1`` is truthy in
    Python and would silently flip a safety switch."""
    actions: dict[str, argparse.Action] = {}
    for sp in _subparsers(parser).values():
        for a in sp._actions:  # noqa: SLF001
            actions.setdefault(a.dest, a)
    for key, val in cfg.items():
        a = actions.get(key)
        if a is None:
            continue
        if isinstance(a, (argparse._StoreTrueAction, argparse._StoreFalseAction)):  # noqa: SLF001
            ok, want = isinstance(val, bool), "a JSON boolean (true/false)"
        elif isinstance(a, argparse._AppendAction):  # noqa: SLF001
            ok, want = isinstance(val, list) and all(isinstance(x, str) for x in val), "a list of strings"
        elif a.type is int:
            ok, want = isinstance(val, int) and not isinstance(val, bool) and is_finite_number(val), "a finite JSON integer"
        elif a.type in (float, non_negative_finite_float):
            ok, want = is_finite_number(val) and (a.type is float or val >= 0), "a finite non-negative JSON number"
        else:
            ok, want = val is None or isinstance(val, str), "a string or null"
        if ok and a.choices is not None and val not in a.choices:
            ok, want = False, f"one of {sorted(a.choices)}"
        if not ok:
            raise SoakError(f"config key {key!r} must be {want}, got {type(val).__name__} {val!r}")


def _strict_bool(ns: argparse.Namespace, key: str) -> bool:
    """A safety switch is on only when it is literally ``True``."""
    val = getattr(ns, key, False)
    if not isinstance(val, bool):
        raise SoakError(f"{key} must be a boolean, got {type(val).__name__} {val!r}")
    return val


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = build_parser()
    cfg = load_config(_config_path(argv))
    slo_cfg = cfg.pop("slo", None)
    if slo_cfg is not None and not isinstance(slo_cfg, dict):
        raise SoakError("config key 'slo' must be a JSON object")
    voters_cfg = cfg.pop("voters", None)
    if voters_cfg is not None and not isinstance(voters_cfg, dict):
        raise SoakError("config key 'voters' must be a JSON object")
    if "purge_data" in cfg:
        raise SoakError("--purge-data is a command-line decision only (never a config key)")
    dests = _all_dests(parser)
    known = set().union(*dests.values())
    unknown = sorted(set(cfg) - known)
    if unknown:
        raise SoakError(f"unknown --config keys: {unknown}")
    validate_config_types(parser, cfg)
    if argv and argv[0] in dests:
        sp = None
        for action in parser._actions:  # noqa: SLF001
            if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
                sp = action.choices[argv[0]]
        if sp is not None:
            sp.set_defaults(**{k: v for k, v in cfg.items() if k in dests[argv[0]]})
    ns = parser.parse_args(argv)
    ns.slo_config = slo_cfg
    ns.voters_config = voters_cfg
    validate_unit_names(ns)
    return ns


def validate_unit_names(ns: argparse.Namespace) -> None:
    """Config-time unit-name rule: ``--mirror-unit`` must be an existing-or-new
    rk-shadow-mirror* name (:data:`MIRROR_STOP_UNIT_NAME`, the wide teardown
    class, so an older renderer's unit can still be rolled back / killed;
    `render-unit` additionally enforces the strict :data:`SHADOW_UNIT_NAME`)
    and a watchdog ``--voter-unit`` must be a harness-rendered voter name."""
    mu = getattr(ns, "mirror_unit", None)
    if mu is not None and not (MIRROR_STOP_UNIT_NAME.match(mu) and KILL_SWITCH_UNIT.match(mu)):
        raise SoakError(f"--mirror-unit {mu!r} must match {MIRROR_STOP_UNIT_NAME.pattern} (rollback only stops "
                        f"rk-shadow-mirror units; render-unit additionally needs {SHADOW_UNIT_NAME.pattern})")
    for unit in getattr(ns, "voter_unit", None) or []:
        if not (KILL_SWITCH_UNIT.match(unit) and unit.endswith(".service")
                and VOTER_UNIT_NAME.match(unit[:-len(".service")])):
            raise SoakError(f"--voter-unit {unit!r} must match {VOTER_UNIT_NAME.pattern}.service")


# ---------------------------------------------------------------------------
# Check plumbing
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    warning: bool = False
    #: A failed fatal check is a DEFINITE safety verdict (same cluster,
    #: wrong/unidentified cluster, writable credentials, bad config) rather
    #: than an unreachable probe: `start-verified` exits 2
    #: (`RestartPreventExitStatus=2`) so systemd stops retrying it.
    fatal: bool = False

    def as_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "ok": self.ok, "detail": self.detail}
        if self.warning:
            d["warning"] = True
        if self.fatal and not self.ok:
            d["fatal"] = True
        return d


def _placeholder_paths(ns: argparse.Namespace, keys: Iterable[str]) -> list[str]:
    bad = []
    for k in keys:
        v = getattr(ns, k, None)
        if isinstance(v, str) and PLACEHOLDER_MARK in v:
            bad.append(k)
    return bad


def _version_identity(doc: Any) -> dict[str, str]:
    if not isinstance(doc, dict):
        return {}
    return {k: str(doc.get(k, "")) for k in ("compiler", "gitCommit", "gitVersion")}


_K8S_GIT_VERSION = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)(?:[-+][0-9A-Za-z.+-]*)?$")


def is_kubernetes_version(doc: Any) -> bool:
    """A recognizable Kubernetes `/version` (`version.Info`): non-empty
    string `major` (digits), `minor` (digits, optional trailing `+` as on
    EKS/GKE) and a semver `gitVersion` (`v1.33.4+k3s1`) whose major/minor
    agree with them. `{}`, an HTML page or any other JSON object is NOT a
    Kubernetes API server and must never be classified as a valid source."""
    if not isinstance(doc, dict):
        return False
    major, minor, git = doc.get("major"), doc.get("minor"), doc.get("gitVersion")
    if not all(isinstance(v, str) and v for v in (major, minor, git)):
        return False
    m = _K8S_GIT_VERSION.match(git)
    if not m or not re.fullmatch(r"[0-9]+", major) or not re.fullmatch(r"[0-9]+\+?", minor):
        return False
    return int(m.group(1)) == int(major) and int(m.group(2)) == int(minor.rstrip("+"))


def is_rustkube_version(doc: Any) -> bool:
    ident = _version_identity(doc)
    return is_kubernetes_version(doc) and all(ident.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())


def looks_like_rustkube(doc: Any) -> bool:
    ident = _version_identity(doc)
    return any(ident.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())


def check_distinct_clusters(src: ReadOnlyKubectl, tgt: ReadOnlyKubectl) -> list[Check]:
    """Mirrors `ensure_distinct_clusters` plus file/context identity."""
    checks: list[Check] = []
    same_file = os.path.realpath(src.kubeconfig) == os.path.realpath(tgt.kubeconfig)
    if same_file and (src.context or "") == (tgt.context or ""):
        checks.append(Check("distinct_kubeconfig", False,
                            "source and target use the same kubeconfig file and context; refusing", fatal=True))
        return checks
    checks.append(Check("distinct_kubeconfig", True,
                        "same file, different contexts" if same_file else "different files"))
    ok_s, s_url = src.server_url()
    ok_t, t_url = tgt.server_url()
    if not (ok_s and ok_t):
        checks.append(Check("distinct_endpoints", False, f"cannot read server URLs: source={s_url!r} target={t_url!r}"))
        return checks
    if normalize_endpoint(s_url) == normalize_endpoint(t_url):
        checks.append(Check("distinct_endpoints", False,
                            f"source and target endpoints are identical ({normalize_endpoint(s_url)}); refusing",
                            fatal=True))
        return checks
    checks.append(Check("distinct_endpoints", True, "normalized endpoints differ"))
    proven = False
    for ns in IDENTITY_ANCHOR_NAMESPACES:
        ok1, a = src.get_raw_json(f"/api/v1/namespaces/{ns}")
        ok2, b = tgt.get_raw_json(f"/api/v1/namespaces/{ns}")
        if not (ok1 and ok2 and isinstance(a, dict) and isinstance(b, dict)):
            continue
        ua = str((a.get("metadata") or {}).get("uid") or "")
        ub = str((b.get("metadata") or {}).get("uid") or "")
        if not ua or not ub:
            continue
        if ua == ub:
            checks.append(Check("distinct_cluster_uids", False,
                                f"Namespace {ns!r} has identical uid on source and target: same cluster; refusing",
                                fatal=True))
            return checks
        proven = True
    checks.append(Check("distinct_cluster_uids", proven,
                        "anchor Namespace uids differ" if proven else
                        f"cannot prove distinct clusters: no anchor of {list(IDENTITY_ANCHOR_NAMESPACES)} "
                        "exists on both sides with non-empty uids"))
    return checks


def _read_version_doc(kc: ReadOnlyKubectl) -> tuple[bool, bool, Any]:
    """``(http_200, valid_json, doc_or_detail)`` for ``GET /version``.

    Distinguishes an unreachable/non-200 probe (``http_200=False``, retryable)
    from an HTTP 200 endpoint answering with non-JSON / HTML (``http_200=True,
    valid_json=False``, definite non-Kubernetes server -> exit 2)."""
    ok, raw = kc.get_raw("/version")
    if not ok:
        return False, False, raw
    try:
        return True, True, strict_json_loads(raw)
    except (ValueError, OverflowError) as exc:
        return True, False, f"HTTP 200 non-JSON payload ({exc}): {raw.strip()[:200]}"


def check_identities(src: ReadOnlyKubectl, tgt: ReadOnlyKubectl) -> list[Check]:
    checks = []
    ok, valid_json, doc = _read_version_doc(tgt)
    if not ok:
        checks.append(Check("target_is_rustkube", False, f"target /version failed: {doc}"))
    elif not valid_json:
        checks.append(Check("target_is_rustkube", False,
                            f"target /version returned non-JSON payload ({doc}); refusing a non-RustKube target",
                            fatal=True))
    elif not is_rustkube_version(doc):
        checks.append(Check("target_is_rustkube", False,
                            f"target /version is not RustKube (need a Kubernetes version.Info with "
                            f"{RUSTKUBE_IDENTITY}, got {_version_identity(doc)})", fatal=True))
    else:
        checks.append(Check("target_is_rustkube", True, json.dumps(_version_identity(doc), sort_keys=True)))
    ok, valid_json, doc = _read_version_doc(src)
    if not ok:
        checks.append(Check("source_not_rustkube", False, f"source /version failed: {doc}"))
    elif not valid_json:
        checks.append(Check("source_not_rustkube", False,
                            f"source /version returned non-JSON payload ({doc}); refusing a non-Kubernetes source",
                            fatal=True))
    elif looks_like_rustkube(doc):
        checks.append(Check("source_not_rustkube", False,
                            "source /version identifies as RustKube - source/target swapped? refusing", fatal=True))
    elif not is_kubernetes_version(doc):
        checks.append(Check("source_not_rustkube", False,
                            f"source /version is not a recognizable Kubernetes version.Info "
                            f"(major/minor/gitVersion): {str(doc)[:200]}; refusing an unidentified source",
                            fatal=True))
    else:
        checks.append(Check("source_not_rustkube", True, json.dumps(_version_identity(doc), sort_keys=True)))
    return checks


def effective_source_grants(src: ReadOnlyKubectl) -> tuple[list[str], list[str], int]:
    """Every effective source RBAC rule, cluster-wide AND per namespace.

    `kubectl auth can-i <verb> '*.*' --all-namespaces` answers "may it <verb>
    EVERYTHING everywhere?" and says ``no`` for an identity that can patch the
    ConfigMaps of one namespace. So this lists the namespaces and runs one
    SelfSubjectRulesReview per namespace (`auth can-i --list`; its result
    contains the cluster-wide bindings too), rejecting any rule outside the
    read-only allowlist. Returns ``(writable, unverifiable, namespaces)``;
    an unlistable namespace set, a failed or unparseable review, or a review
    kubectl flags as incomplete is *unverifiable* (fail-closed)."""
    writable: list[str] = []
    unverifiable: list[str] = []
    items, lerr = list_all_items(src, "/api/v1/namespaces")
    if items is None:
        return writable, [f"cannot list source namespaces: {lerr}"], 0
    names = []
    for item in items:
        name = (item.get("metadata") or {}).get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name:
            return writable, ["source namespace list holds an item without metadata.name"], 0
        names.append(name)
    if not names:
        return writable, ["source namespace list is empty: cannot evaluate namespace-scoped grants"], 0
    for ns in sorted(set(names)):
        rc, out, err = src.can_i_list(ns)
        if rc != 0:
            unverifiable.append(f"{ns}: `auth can-i --list` exited {rc}: {(err or out).strip()[:200]}")
            continue
        incomplete = False
        if "incomplete" in (err or "").lower():
            incomplete = True
            unverifiable.append(f"{ns}: rules evaluation incomplete: {err.strip()[:200]}")
        # Always inspect any rules table printed even when marked incomplete so
        # a disclosed write/dangerous grant still triggers a definite (exit 2)
        # refusal rather than being misclassified as a transient failure.
        rows, perr = parse_can_i_list(out)
        if rows is None:
            if not incomplete:
                unverifiable.append(f"{ns}: {perr}")
            continue
        for resource, urls, rnames, verbs in rows:
            bad = disallowed_verbs(resource, urls, verbs)
            if bad:
                subject = resource or " ".join(urls)
                scope = f"[{' '.join(rnames)}]" if rnames else ""
                covers = dangerous_coverage(resource) if resource else []
                writable.append(f"{ns}: {sorted(bad)} on {subject}{scope}"
                                + (f" (covers {', '.join(covers)})" if covers else ""))
    return writable, unverifiable, len(set(names))


def list_all_items(kc: ReadOnlyKubectl, path: str) -> tuple[Optional[list[Any]], str]:
    """Every item of a collection, following `metadata.continue` pages
    (``?limit=LIST_PAGE_LIMIT``). Fail-closed: a failed page, a page without
    an `items` list, a malformed `metadata`/`continue` (including JSON `null`:
    only absent key or ``""`` is terminal), a terminal page with present
    non-zero or non-integer `metadata.remainingItemCount`, a repeated continue
    token (cycle) or more than ``LIST_MAX_PAGES`` pages -> ``(None, reason)``,
    never a truncated list."""
    items: list[Any] = []
    token = ""
    seen: set[str] = set()
    for _page in range(LIST_MAX_PAGES):
        query = {"limit": str(LIST_PAGE_LIMIT)}
        if token:
            query["continue"] = token
        ok, doc = kc.get_raw_json(f"{path}?{urllib.parse.urlencode(query)}")
        if not ok or not isinstance(doc, dict):
            return None, f"{path}: LIST page {_page + 1} failed: {str(doc)[:200]}"
        page = doc.get("items")
        if not isinstance(page, list):
            return None, f"{path}: LIST page has no items list"
        md = doc.get("metadata", {})
        if not isinstance(md, dict):
            return None, f"{path}: LIST page has malformed metadata {md!r:.80}"
        nxt = md["continue"] if "continue" in md else ""
        if not isinstance(nxt, str):
            return None, f"{path}: malformed metadata.continue {nxt!r:.80}"
        items.extend(page)
        if not nxt:
            if "remainingItemCount" in md:
                rem = md["remainingItemCount"]
                if not isinstance(rem, int) or isinstance(rem, bool) or rem != 0:
                    return None, f"{path}: terminal LIST page has invalid metadata.remainingItemCount {rem!r:.80}"
            return items, ""
        if nxt in seen:
            return None, f"{path}: metadata.continue token repeated (pagination cycle)"
        seen.add(nxt)
        token = nxt
    return None, f"{path}: still paginating after {LIST_MAX_PAGES} pages of {LIST_PAGE_LIMIT}; refusing a truncated list"


def dangerous_subresource_grants(src: ReadOnlyKubectl) -> tuple[list[str], list[str]]:
    """SelfSubjectAccessReview per dangerous subresource and probe verb
    (`kubectl auth can-i get nodes --subresource=proxy --all-namespaces`).
    Returns ``(granted, unverifiable)``."""
    granted: list[str] = []
    unknown: list[str] = []
    for group, res, sub in SOURCE_DANGEROUS_SUBRESOURCES:
        resource = f"{res}.{group}" if group else res
        for verb in SOURCE_DANGEROUS_PROBE_VERBS:
            ans, detail = src.can_i(verb, resource, sub)
            if ans is True:
                granted.append(f"*: {verb!r} on {res}/{sub}")
            elif ans is None:
                unknown.append(f"can-i {verb} {res}/{sub}: {detail}")
    return granted, unknown


def check_source_readonly(src: ReadOnlyKubectl) -> list[Check]:
    """Read-only source RBAC gate. There is deliberately NO override: a
    confirmed non-read/dangerous grant fails (``fatal``: exit 2 at
    `start-verified`) and an incomplete, failed or unparseable authorization
    review fails too (exit 1: retried, never started) - neither can ever be
    converted into a passing check, here or in the rendered unit."""
    checks = []
    writable: list[str] = []
    unknown: list[str] = []
    for verb in SOURCE_FORBIDDEN_VERBS:
        ans, detail = src.can_i(verb)
        if ans is True:
            writable.append(f"*: {verb!r} on '*.*'")
        elif ans is None:
            unknown.append(f"can-i {verb}: {detail}")
    rule_writable, rule_unknown, n_ns = effective_source_grants(src)
    writable += rule_writable
    unknown += rule_unknown
    sub_granted, sub_unknown = dangerous_subresource_grants(src)
    writable += sub_granted
    unknown += sub_unknown
    if writable or unknown:
        parts = []
        if writable:
            parts.append(f"source credentials hold non-read grants {writable[:20]}"
                         + (f" (+{len(writable) - 20} more)" if len(writable) > 20 else ""))
        if unknown:
            parts.append(f"cannot verify source RBAC {unknown[:10]}")
        msg = "; ".join(parts) + " (use a get/list/watch-only ServiceAccount)"
        checks.append(Check("source_credentials_readonly", False, msg + "; refusing", fatal=bool(writable)))
    else:
        checks.append(Check("source_credentials_readonly", True,
                            f"only get/list/watch granted, no dangerous subresource "
                            f"(cluster-wide + {n_ns} namespaces)"))
    denied_read: list[str] = []
    unknown_read: list[str] = []
    for r in SOURCE_REQUIRED_READ_RESOURCES:
        for v in SOURCE_REQUIRED_VERBS:
            ans, detail = src.can_i(v, r)
            if ans is False:
                denied_read.append(f"{v} {r}")
            elif ans is None:
                unknown_read.append(f"{v} {r}: {detail[:100]}" if detail else f"{v} {r}")
    if denied_read or unknown_read:
        parts = []
        if denied_read:
            parts.append(f"denied {denied_read}")
        if unknown_read:
            parts.append(f"unverifiable {unknown_read[:10]}")
        checks.append(Check("source_credentials_can_read", False, "; ".join(parts), fatal=bool(denied_read)))
    else:
        checks.append(Check("source_credentials_can_read", True,
                            f"get/list/watch allowed on {len(SOURCE_REQUIRED_READ_RESOURCES)} probe resources"))
    return checks


def source_rate_args(ns: argparse.Namespace) -> list[str]:
    """``--source-qps`` / ``--source-burst`` for the mirror, validated
    exactly like ``SourceRateLimit::new`` (fail closed: a NaN, zero or
    out-of-range value, or a burst without a rate, is refused here rather
    than discovered when systemd restarts the mirror)."""
    qps, burst = getattr(ns, "source_qps", None), getattr(ns, "source_burst", None)
    if qps is None:
        if burst is not None:
            raise SoakError("--source-burst requires --source-qps")
        return []
    if not is_finite_number(qps) or not MIRROR_MIN_SOURCE_QPS <= qps <= MIRROR_MAX_SOURCE_RATE:
        raise SoakError(f"--source-qps must be a finite number in [{MIRROR_MIN_SOURCE_QPS}, "
                        f"{MIRROR_MAX_SOURCE_RATE}], got {qps!r}")
    args = ["--source-qps", repr(float(qps))]
    if burst is not None:
        if not isinstance(burst, int) or isinstance(burst, bool) or not 1 <= burst <= MIRROR_MAX_SOURCE_RATE:
            raise SoakError(f"--source-burst must be an integer in [1, {MIRROR_MAX_SOURCE_RATE}], got {burst!r}")
        args += ["--source-burst", str(burst)]
    return args


def mirror_flag_args(ns: argparse.Namespace, mode: str) -> list[str]:
    """Exact argv tail for `rk-shadow-mirror` (mode: "mirror" or "verify")."""
    if mode not in ("mirror", "verify"):
        raise SoakError(f"unsupported mirror mode {mode!r}")
    args = [mode, "--source-kubeconfig", ns.source_kubeconfig, "--target-kubeconfig", ns.target_kubeconfig]
    if ns.source_context:
        args += ["--source-context", ns.source_context]
    if ns.target_context:
        args += ["--target-context", ns.target_context]
    for pat in ns.exclude_gvr or []:
        args += ["--exclude-gvr", pat]
    for pat in ns.include_gvr or []:
        args += ["--include-gvr", pat]
    if ns.max_concurrency < 1 or ns.list_page_size < 1 or ns.reconcile_interval_secs < 0:
        raise SoakError("--max-concurrency and --list-page-size must be >= 1, --reconcile-interval-secs >= 0")
    args += ["--list-page-size", str(ns.list_page_size)]
    args += source_rate_args(ns)
    if mode == "verify":
        return args + ["--json"]
    args += [
        "--max-concurrency", str(ns.max_concurrency),
        "--reconcile-interval-secs", str(ns.reconcile_interval_secs),
        "--status-addr", ns.status_addr,
    ]
    if _strict_bool(ns, "exclusive_passive_target"):
        args.append("--exclusive-passive-target")
    return args


def used_mirror_flags(argv_tail: list[str]) -> set[str]:
    return {a for a in argv_tail if a.startswith("--")}


def validate_mirror_bin_name(path: Any) -> str:
    """The ONE executable-name rule shared by `render-unit`
    (:func:`render_mirror_unit`), `preflight` / `start-verified`
    (:func:`check_mirror_binary`) and `rollback`
    (:func:`authenticate_shadow_unit`): an absolute path whose basename is
    exactly :data:`MIRROR_BIN_NAME` - the same name the zero-writer `/proc`
    scan looks for, so no renderable unit can ever be one rollback refuses or
    a mirror the writer scan cannot see. Returns "" or the refusal reason."""
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        return f"--mirror-bin {path!r} must be an absolute path"
    if os.path.basename(path) != MIRROR_BIN_NAME:
        return (f"--mirror-bin {path!r}: the executable must be named exactly {MIRROR_BIN_NAME!r} "
                "(render-unit, start-verified, preflight and rollback enforce the same name)")
    return ""


def check_mirror_binary(env: Env, path: Optional[str], needed: set[str]) -> list[Check]:
    name_problem = validate_mirror_bin_name(path)
    if name_problem or path is None:
        return [Check("mirror_binary", False, name_problem, fatal=True)]
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        return [Check("mirror_binary", False, f"{path} is not an executable file", fatal=True)]
    st = os.stat(path)
    if st.st_mode & 0o002:
        return [Check("mirror_binary", False, f"{path} is world-writable; refusing", fatal=True)]
    rc, out, err = env.run([path, "--help"], 30.0)
    if rc != 0:
        return [Check("mirror_binary", False, f"`{path} --help` exited {rc}: {err.strip()[:200]}")]
    advertised = parse_usage_flags(out)
    missing = sorted(needed - advertised)
    checks = [Check("mirror_binary", True, path)]
    checks.append(Check("mirror_flags_match", not missing,
                        f"binary does not advertise {missing}" if missing else
                        f"all {len(needed)} flags advertised", fatal=True))
    return checks


def free_space_problem(env: Env, path: str, min_free: float, min_pct: float) -> tuple[Optional[int], str]:
    """statvfs (`shutil.disk_usage`) of `path` against a byte AND a percent
    floor. Returns ``(free_bytes or None, problem or "")``."""
    try:
        du = env.disk_usage(path)
        free, total = int(du.free), int(du.total)
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        return None, f"statvfs({path}) failed: {exc}"
    if total <= 0 or free < 0:
        return None, f"statvfs({path}) reported total={total} free={free}"
    pct = 100.0 * free / total
    if free < min_free:
        return free, f"{path} has {free} bytes free, need >= {int(min_free)}"
    if pct < min_pct:
        return free, f"{path} has {pct:.2f}% free, need >= {min_pct:g}%"
    return free, ""


def check_dir_space(env: Env, name: str, path: Optional[str], min_free: int, must_write: bool,
                    min_pct: float = 0.0) -> Check:
    if not path:
        return Check(name, False, "not configured")
    if not os.path.isdir(path):
        return Check(name, False, f"{path} does not exist (create it, owned by the service user)")
    if must_write and not os.access(path, os.W_OK):
        return Check(name, False, f"{path} is not writable")
    free, problem = free_space_problem(env, path, min_free, min_pct)
    if problem:
        return Check(name, False, problem)
    return Check(name, True, f"{free} bytes free")


def dir_size(path: str) -> tuple[Optional[int], str]:
    """Total apparent size of every entry under `path`, or ``(None, reason)``.

    Fail-closed: ANY traversal error (an unreadable directory reported by
    `os.walk(onerror=...)`) or `lstat` failure invalidates the whole
    measurement - a partially readable WAL is never reported as small."""
    errors: list[str] = []
    total = 0
    for root, dirs, files in os.walk(path, onerror=lambda exc: errors.append(f"{exc.filename}: {exc.strerror}")):
        # Symlinked directories are not followed but their link inode counts.
        for name in files + [d for d in dirs if os.path.islink(os.path.join(root, d))]:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError as exc:
                errors.append(f"{os.path.join(root, name)}: {exc.strerror or exc}")
    if errors:
        return None, f"cannot size {path}: {'; '.join(errors[:5])}" + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else "")
    return total, ""


WAL_SEGMENT_PREFIX = "seg-"  # rk-wal device::SEGMENT_PREFIX
WAL_SEGMENT_SUFFIX = ".wal"  # rk-wal device::SEGMENT_SUFFIX
U32_MAX = 2**32 - 1


def wal_segment_slot(name: str) -> Optional[int]:
    """Ring slot of a CANONICAL rk-wal segment entry name, else ``None``.

    Mirrors `rk_wal::device::parse_segment_name`: ``seg-`` + >= 4 ASCII
    digits + ``.wal``, the digits a u32 whose ``{:04}`` rendering is exactly
    the digits (so ``seg-000001.wal``, ``seg-1.wal``, ``seg-0001.wal.tmp`` and
    ``.rk-wal-probe-*`` are all NOT segments)."""
    if not (name.startswith(WAL_SEGMENT_PREFIX) and name.endswith(WAL_SEGMENT_SUFFIX)):
        return None
    digits = name[len(WAL_SEGMENT_PREFIX):len(name) - len(WAL_SEGMENT_SUFFIX)]
    if len(digits) < 4 or any(c not in "0123456789" for c in digits):
        return None
    slot = int(digits)
    if slot > U32_MAX or f"{slot:04d}" != digits:
        return None
    return slot


def has_wal_bytes(path: str) -> bool:
    """True when `path` DIRECTLY holds at least one canonical rk-wal segment
    (``seg-NNNN.wal``, see `wal_segment_slot`) that is a non-empty REGULAR
    file (lstat: a symlink never counts). Probe files (``.rk-wal-probe-*``),
    temp segments, junk and anything in a subdirectory never satisfy it - a
    directory without a real ring segment is not a RustKube WAL."""
    try:
        with os.scandir(path) as it:
            entries = list(it)
    except OSError:
        return False
    for ent in entries:
        if wal_segment_slot(ent.name) is None:
            continue
        try:
            st = os.lstat(os.path.join(path, ent.name))
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_size > 0:
            return True
    return False


def _require(ns: argparse.Namespace, *keys: str) -> None:
    missing = [k for k in keys if not getattr(ns, k, None)]
    if missing:
        raise SoakError("missing required option(s): " + ", ".join("--" + k.replace("_", "-") for k in missing))


def cluster_gate(ns: argparse.Namespace, env: Env) -> tuple[list[Check], Optional[dict[str, Any]]]:
    """The cluster-facing safety gate shared by `preflight` and
    `start-verified` (i.e. run again before EVERY mirror start/restart):
    kubeconfig files, loopback status bind, source != target (file+context,
    endpoint, anchor uids), target is RustKube / source is not, source
    credentials read-only in every namespace, and both cluster identities.
    Returns ``(checks, {"source": .., "target": ..} or None)``."""
    checks: list[Check] = []
    bad = _placeholder_paths(ns, ("source_kubeconfig", "target_kubeconfig", "mirror_bin", "state_dir",
                                  "target_wal_dir", "source_context", "target_context"))
    checks.append(Check("no_placeholders", not bad, f"{PLACEHOLDER_MARK} left in {bad}" if bad else "ok", fatal=True))
    for key in ("source_kubeconfig", "target_kubeconfig"):
        path = getattr(ns, key)
        if not os.path.isfile(path):
            checks.append(Check(f"{key}_file", False, f"{path} is not a file", fatal=True))
        elif os.stat(path).st_mode & 0o004:
            checks.append(Check(f"{key}_file", False, f"{path} is world-readable (holds credentials); chmod 0600",
                                fatal=True))
        else:
            checks.append(Check(f"{key}_file", True, "ok"))
    checks.append(Check("status_addr_loopback", is_loopback_hostport(ns.status_addr),
                        f"--status-addr {ns.status_addr} must be a loopback ip:port", fatal=True))
    sproblem = port_problem("--status-addr port", hostport_port(ns.status_addr))
    checks.append(Check("status_port_not_k3s", not sproblem, sproblem or "ok", fatal=True))
    if not all(c.ok for c in checks if c.name.endswith("_kubeconfig_file")) or bad:
        return checks, None
    src = ReadOnlyKubectl(env, ns.kubectl, ns.source_kubeconfig, ns.source_context)
    tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
    distinct = check_distinct_clusters(src, tgt)
    checks += distinct
    if not all(c.ok for c in distinct):
        if all(c.ok for c in distinct if c.name in ("distinct_kubeconfig", "distinct_endpoints")) \
                and not any(not c.ok and c.fatal for c in distinct):
            checks += check_identities(src, tgt)
        return checks, None
    checks += check_identities(src, tgt)
    checks += check_source_readonly(src)
    s_id, s_err = cluster_identity(src)
    t_id, t_err = cluster_identity(tgt)
    ident = {"source": s_id, "target": t_id} if s_id is not None and t_id is not None else None
    checks.append(Check("cluster_identity", ident is not None,
                        identity_key(ident) or f"source: {s_err or 'ok'}; target: {t_err or 'ok'}"))
    return checks, ident


def cmd_preflight(ns: argparse.Namespace, env: Env) -> int:
    _require(ns, "source_kubeconfig", "target_kubeconfig", "mirror_bin", "state_dir")
    slo = merge_slo(DEFAULT_SLO, ns.slo_config, ns.slo)
    checks, ident = cluster_gate(ns, env)
    user_ok = ns.run_as_user not in ("root", "0") and bool(ns.run_as_user)
    checks.append(Check("run_as_non_root", user_ok, f"run-as user {ns.run_as_user!r}"))
    if ident is not None:
        tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
        ok, body = tgt.get_raw("/readyz")
        checks.append(Check("target_readyz", ok and body.strip().startswith("ok"), body.strip()[:200]))
    try:
        needed = used_mirror_flags(mirror_flag_args(ns, "mirror")) | used_mirror_flags(mirror_flag_args(ns, "verify"))
        unknown = sorted(needed - set(MIRROR_ALL_FLAGS))
        checks.append(Check("harness_flags_known", not unknown, f"unknown {unknown}" if unknown else "ok"))
        checks += check_mirror_binary(env, ns.mirror_bin, needed)
    except SoakError as exc:
        checks.append(Check("mirror_flags_valid", False, str(exc)))
    checks.append(check_dir_space(env, "state_dir_space", ns.state_dir, int(slo["min_state_free_bytes"]), True,
                                  float(slo["min_state_free_pct"])))
    if ns.target_wal_dir:
        c = check_dir_space(env, "target_wal_space", ns.target_wal_dir, int(slo["min_wal_free_bytes"]), False,
                            float(slo["min_wal_free_pct"]))
        checks.append(c)
        if c.ok:
            size, serr = dir_size(ns.target_wal_dir)
            if size is None:
                checks.append(Check("target_wal_size", False, serr))
            elif size <= 0 or not has_wal_bytes(ns.target_wal_dir):
                # A running RustKube target always has WAL records (bootstrap
                # namespaces): 0 bytes is a wrong/unpopulated dir, never "small".
                checks.append(Check("target_wal_size", False,
                                    f"{ns.target_wal_dir} holds {size} bytes and no non-empty canonical "
                                    "seg-NNNN.wal segment: not a populated RustKube WAL (refused)"))
            else:
                checks.append(Check("target_wal_size", size <= slo["max_wal_bytes"],
                                    f"{size} bytes" + (f" (> max_wal_bytes {slo['max_wal_bytes']})"
                                                       if size > slo["max_wal_bytes"] else "")))
    elif slo["require_wal_probe"] and ident is not None:
        tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
        metrics_path = getattr(ns, "target_metrics_path", "/metrics")
        mok, mbody = tgt.get_raw(metrics_path)
        if not mok:
            checks.append(Check("target_wal_size", False,
                                f"no --target-wal-dir and target {metrics_path} unreadable: {mbody.strip()[:200]}"))
        else:
            metric = parse_prometheus(mbody).value("apiserver_storage_db_total_size_in_bytes")
            # 0 = the gauge was never populated: an unmeasured zero, refused.
            if is_finite_number(metric) and metric > 0:
                wal_bytes = int(metric)
                checks.append(Check("target_wal_size", wal_bytes <= slo["max_wal_bytes"],
                                    f"{wal_bytes} bytes via apiserver_storage_db_total_size_in_bytes"
                                    + (f" (> max_wal_bytes {slo['max_wal_bytes']})"
                                       if wal_bytes > slo["max_wal_bytes"] else "")))
            else:
                checks.append(Check("target_wal_size", False,
                                    f"no --target-wal-dir and target {metrics_path} lacks a populated (> 0, finite) "
                                    f"apiserver_storage_db_total_size_in_bytes (got {metric!r}); set --target-wal-dir"))
    if ns.voters_config is not None:
        # co-resident mode (3 voters next to K3s): user scope, non-root, free
        # mirror status port, fresh K3s etcd snapshots on every server
        checks += coresident_mirror_checks(ns, env)
    ok = all(c.ok for c in checks)
    pin_path = None
    if ok and ident is not None:
        # Re-pinned ONLY by an all-green preflight: the operator attests this
        # (source, target) pair; every mirror start and every soak sample is
        # then bound to it.
        try:
            pin_path = write_identity_pin(ns.state_dir, ident, env.now())
        except OSError as exc:
            checks.append(Check("identity_pin_written", False, f"cannot write identity pin: {exc}"))
            ok = False
    env.out(json.dumps({"schema": PREFLIGHT_SCHEMA, "ok": ok, "mirror_contract": MIRROR_CONTRACT_COMMIT,
                        "identity": ident, "identity_pin": pin_path,
                        "checks": [c.as_dict() for c in checks]}, indent=2, sort_keys=True) + "\n")
    return EXIT_OK if ok else EXIT_FAIL


def cmd_start_verified(ns: argparse.Namespace, env: Env) -> int:
    """systemd `ExecStart=` of the mirror unit: re-runs the cluster gate with
    the service's own effective arguments, requires the live (source, target)
    identities to equal the preflight pin, re-checks the binary's flag
    contract, and only then `execv`s `rk-shadow-mirror mirror ...` (same PID,
    so systemd supervises the mirror). Every start AND every automatic restart
    goes through here: a kubeconfig edited after preflight can never redirect
    the mirror to another cluster.

    Exit 2 (``RestartPreventExitStatus=2``: systemd stops retrying) on an
    identity mismatch, a missing pin, bad config, or ANY definite safety
    verdict (``Check.fatal``: same kubeconfig/endpoint/cluster uid, target not
    RustKube, source RustKube or unidentified, writable source credentials,
    binary flag mismatch); exit 1 (retried) only when a check could not be
    evaluated, e.g. an unreachable API server."""
    _require(ns, "source_kubeconfig", "target_kubeconfig", "mirror_bin", "state_dir")
    checks, ident = cluster_gate(ns, env)
    argv = [ns.mirror_bin] + mirror_flag_args(ns, "mirror")
    needed = used_mirror_flags(argv[1:])
    checks.append(Check("harness_flags_known", needed <= set(MIRROR_ALL_FLAGS),
                        f"unknown {sorted(needed - set(MIRROR_ALL_FLAGS))}", fatal=True))
    checks += check_mirror_binary(env, ns.mirror_bin, needed)
    pin, perr = read_identity_pin(ns.state_dir)
    pin_ok = False
    if pin is None:
        checks.append(Check("identity_pin_match", False, perr))
    elif ident is None:
        checks.append(Check("identity_pin_match", False, "live cluster identity unavailable"))
    else:
        pin_ok = identity_key(pin) == identity_key(ident)
        checks.append(Check("identity_pin_match", pin_ok,
                            "live source/target identities equal the preflight pin" if pin_ok else
                            f"live identity {identity_key(ident)} != pinned {identity_key(pin)}; refusing "
                            "(re-run preflight only if this cluster change is intended)"))
    ok = all(c.ok for c in checks)
    env.out(json.dumps({"schema": PREFLIGHT_SCHEMA, "mode": "start-verified", "ok": ok,
                        "exec": argv if ok else None, "checks": [c.as_dict() for c in checks]},
                       sort_keys=True) + "\n")
    if not ok:
        hard = pin is None or (ident is not None and not pin_ok) or any(not c.ok and c.fatal for c in checks)
        env.log("refusing to start rk-shadow-mirror: " + "; ".join(f"{c.name}: {c.detail}" for c in checks if not c.ok))
        return EXIT_USAGE if hard else EXIT_FAIL
    try:
        env.exec_replace(ns.mirror_bin, argv)
    except OSError as exc:
        env.log(f"exec {ns.mirror_bin} failed: {exc}")
        return EXIT_FAIL
    return EXIT_OK  # only reachable with a test double for execv


# ---------------------------------------------------------------------------
# render-unit
# ---------------------------------------------------------------------------

_SYSTEMD_SAFE = re.compile(r"^[A-Za-z0-9_./:=,@+\-]+$")


def systemd_quote(arg: str) -> str:
    if not arg or any(c in arg for c in "\"'\\\n\r\t") or any(ord(c) < 0x20 for c in arg):
        raise SoakError(f"refusing to place {arg!r} in a unit file (quotes, backslashes, control chars)")
    escaped = arg.replace("%", "%%").replace("$", "$$")
    return escaped if _SYSTEMD_SAFE.match(arg) else f'"{escaped}"'


def _validate_unit_name(name: str, suffix: str) -> None:
    if not re.match(r"^[A-Za-z0-9@_.\-]+$", name) or not name.endswith(suffix):
        raise SoakError(f"invalid unit name {name!r}")


def start_verified_argv(ns: argparse.Namespace) -> list[str]:
    """`ExecStart=` argv: the `start-verified` wrapper with EXACTLY the
    service's effective mirror arguments (no config-file indirection), so
    what is verified is what gets exec'd."""
    argv = [ns.python, os.path.abspath(__file__), "start-verified", "--kubectl", ns.kubectl,
            "--source-kubeconfig", ns.source_kubeconfig, "--target-kubeconfig", ns.target_kubeconfig,
            "--mirror-bin", ns.mirror_bin, "--state-dir", ns.state_dir]
    if ns.source_context:
        argv += ["--source-context", ns.source_context]
    if ns.target_context:
        argv += ["--target-context", ns.target_context]
    for pat in ns.exclude_gvr or []:
        argv += ["--exclude-gvr", pat]
    for pat in ns.include_gvr or []:
        argv += ["--include-gvr", pat]
    argv += ["--max-concurrency", str(ns.max_concurrency), "--list-page-size", str(ns.list_page_size),
             "--reconcile-interval-secs", str(ns.reconcile_interval_secs), "--status-addr", ns.status_addr]
    argv += source_rate_args(ns)
    if _strict_bool(ns, "exclusive_passive_target"):
        argv.append("--exclusive-passive-target")
    return argv


def render_mirror_unit(ns: argparse.Namespace) -> str:
    _require(ns, "mirror_bin", "source_kubeconfig", "target_kubeconfig", "state_dir")
    render_bin_problem = validate_mirror_bin_name(ns.mirror_bin)
    if render_bin_problem:
        raise SoakError(render_bin_problem)
    for key in ("state_dir", "python"):
        if not os.path.isabs(getattr(ns, key)):
            raise SoakError(f"--{key.replace('_', '-')} must be absolute")
    for key in ("source_kubeconfig", "target_kubeconfig"):
        if not os.path.isabs(getattr(ns, key)):
            raise SoakError(f"--{key.replace('_', '-')} must be absolute")
    if os.path.realpath(ns.source_kubeconfig) == os.path.realpath(ns.target_kubeconfig) and \
            (ns.source_context or "") == (ns.target_context or ""):
        raise SoakError("source and target kubeconfig/context are identical; refusing")
    if not is_loopback_hostport(ns.status_addr):
        raise SoakError(f"--status-addr {ns.status_addr} must bind loopback")
    render_port_problem = port_problem("--status-addr port", hostport_port(ns.status_addr))
    if render_port_problem:
        raise SoakError(render_port_problem)
    if not ns.run_as_user or ns.run_as_user in ("root", "0"):
        raise SoakError("refusing to render a unit running as root")
    if not re.match(r"^[a-z_][a-z0-9_-]*$", ns.run_as_user):
        raise SoakError(f"invalid --run-as-user {ns.run_as_user!r}")
    if ns.run_as_group is not None and (ns.run_as_group in ("root", "0")
                                        or not re.match(r"^[a-z_][a-z0-9_-]*$", ns.run_as_group)):
        raise SoakError(f"invalid --run-as-group {ns.run_as_group!r}")
    _validate_unit_name(ns.mirror_unit, ".service")
    if not SHADOW_UNIT_NAME.match(ns.mirror_unit):
        raise SoakError(f"--mirror-unit {ns.mirror_unit!r} must match {SHADOW_UNIT_NAME.pattern} "
                        "(rollback only ever stops rk-shadow-mirror units)")
    for key in ("memory_max", "memory_high"):
        if not re.match(r"^[0-9]+[KMGT]?$", getattr(ns, key)):
            raise SoakError(f"invalid --{key.replace('_', '-')}")
    if ns.limit_nofile < 1024 or ns.tasks_max < 16:
        raise SoakError("--limit-nofile must be >= 1024 and --tasks-max >= 16")
    if isinstance(ns.nice, bool) or not isinstance(ns.nice, int) or not 0 <= ns.nice <= 19:
        raise SoakError(f"--nice must be an integer in [0, 19], got {ns.nice!r}")
    if ns.io_scheduling_class not in ("idle", "best-effort"):
        raise SoakError(f"--io-scheduling-class must be idle or best-effort, got {ns.io_scheduling_class!r}")
    if not isinstance(ns.cpu_quota, str) or not re.fullmatch(r"[1-9][0-9]{0,2}%", ns.cpu_quota) \
            or int(ns.cpu_quota[:-1]) > 400:
        raise SoakError(f"--cpu-quota must be a whole percentage in [1%, 400%], got {ns.cpu_quota!r}")
    mirror_argv = [ns.mirror_bin] + mirror_flag_args(ns, "mirror")
    unknown = sorted(used_mirror_flags(mirror_argv[1:]) - set(MIRROR_ALL_FLAGS))
    if unknown:
        raise SoakError(f"internal: unknown mirror flags {unknown}")
    exec_start = " \\\n    ".join(systemd_quote(a) for a in start_verified_argv(ns))
    ro_paths = " ".join(systemd_quote(p) for p in (ns.source_kubeconfig, ns.target_kubeconfig))
    group = f"Group={ns.run_as_group}\n" if ns.run_as_group else ""
    here = os.path.abspath(__file__)
    doc_line = f"Documentation=file://{here}\n" if _SYSTEMD_SAFE.match(here) else ""
    isolation = ("exclusive-passive (operator attested)" if _strict_bool(ns, "exclusive_passive_target")
                 else "unverified (cross-object CRD child writes and excluded cascades held fail-closed)")
    return f"""{UNIT_HEADER}
# rk-shadow-mirror contract: {MIRROR_CONTRACT_COMMIT}; target isolation: {isolation}.
# Mutating continuous mode: the target is overwritten/pruned to equal the source;
# the source is only ever read (GET list/watch).
# ExecStart runs `shadow_soak.py start-verified`, which re-verifies source/target
# cluster identity (against the preflight pin {IDENTITY_PIN_FILE}), the RustKube
# target /version and read-only source RBAC on EVERY start and restart, then
# execs: {' '.join(mirror_argv)}
# Source RBAC is never overridable: no bypass flag exists or is forwarded.
# {SHADOW_UNIT_MARKER_KEY} is the provenance `shadow_soak.py rollback` authenticates
# (from this local file) before it will ever stop or disable this unit.
[Unit]
Description=rk-shadow-mirror K3s to RustKube shadow soak (read-only source)
{SHADOW_UNIT_MARKER_KEY}={SHADOW_UNIT_MARKER_VALUE}
{doc_line}After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=3600
StartLimitBurst=5

[Service]
Type=simple
User={ns.run_as_user}
{group}Environment=KUBECACHEDIR=/tmp/kubectl-cache
ExecStart={exec_start}
KillSignal=SIGTERM
TimeoutStopSec=60
Restart=on-failure
RestartSec=30s
RestartPreventExitStatus=2
MemoryHigh={ns.memory_high}
MemoryMax={ns.memory_max}
LimitNOFILE={ns.limit_nofile}
TasksMax={ns.tasks_max}
Nice={ns.nice}
IOSchedulingClass={ns.io_scheduling_class}
CPUQuota={ns.cpu_quota}
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=
ReadOnlyPaths={ro_paths}

[Install]
WantedBy=multi-user.target
"""


def render_health_units(ns: argparse.Namespace) -> tuple[str, str]:
    _require(ns, "soak_config_path", "state_dir")
    for key in ("soak_config_path", "state_dir", "python"):
        if not os.path.isabs(getattr(ns, key)):
            raise SoakError(f"--{key.replace('_', '-')} must be absolute")
    if not re.match(r"^[0-9]+(s|min|h)$", ns.health_interval):
        raise SoakError("invalid --health-interval (e.g. 5min)")
    group = f"Group={ns.run_as_group}\n" if ns.run_as_group else ""
    argv = [ns.python, os.path.abspath(__file__), "check-health", "--config", ns.soak_config_path,
            "--mirror-unit", ns.mirror_unit]
    exec_start = " ".join(systemd_quote(a) for a in argv)
    service = f"""# Generated by tools/shadow-soak/shadow_soak.py render-unit - do not hand-edit.
# Exit 1 = SLO violation (alert rule): route OnFailure= to your notifier.
[Unit]
Description=rk-shadow-soak health sample (SLO evaluation + ledger append)
After={ns.mirror_unit}

[Service]
Type=oneshot
User={ns.run_as_user}
{group}ExecStart={exec_start}
TimeoutStartSec=2400
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths={systemd_quote(ns.state_dir)}
Environment=HOME={systemd_quote(ns.state_dir)}
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
"""
    timer = f"""# Generated by tools/shadow-soak/shadow_soak.py render-unit - do not hand-edit.
[Unit]
Description=rk-shadow-soak periodic health sample

[Timer]
OnActiveSec=2min
OnUnitActiveSec={ns.health_interval}
AccuracySec=15s
Persistent=true

[Install]
WantedBy=timers.target
"""
    return service, timer


def _fsync_dir(path: str) -> None:
    dfd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class PublishInterrupted(OSError):
    """A deferred termination signal was pending before the rename: the
    publication was abandoned (temp file removed, destination untouched)."""


def deferred_signals_pending() -> list[int]:
    """Deferred termination signals (:data:`DEFERRED_SIGNALS`) currently
    pending on this thread (blocked by :func:`signals_deferred`)."""
    if not hasattr(signal, "sigpending"):
        return []
    return sorted(int(s) for s in signal.sigpending() if s in DEFERRED_SIGNALS)


def consume_deferred_signals() -> list[int]:
    """Consume (``sigtimedwait``, zero timeout) every deferred termination
    signal pending on this thread; returns their numbers.

    Called ONLY inside :func:`signals_deferred` and only AFTER a publication's
    commit point (``os.replace`` + directory ``fsync`` + verdict emitted and
    flushed): the published verdict is final, so a SIGTERM that arrived after
    the rename must not turn the run into a ``-15`` exit that contradicts the
    file on disk - the command returns the verdict's exit code instead."""
    if not hasattr(signal, "sigtimedwait"):
        return []
    got: list[int] = []
    while True:
        pending = deferred_signals_pending()
        if not pending:
            return got
        info = signal.sigtimedwait(pending, 0)
        if info is None:
            return got
        got.append(int(info.si_signo))


def _retract_publication(path: str, parent: str) -> None:
    """Best effort after a failure AFTER the rename (e.g. directory `fsync`
    EIO): remove the just-published file so no verdict survives on disk
    that the command's exit status contradicts; when it cannot be unlinked,
    truncate it to zero bytes (an empty file is never a verdict)."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        return
    except OSError:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass
        return
    try:
        _fsync_dir(parent)
    except OSError:
        pass


def publish_atomic(path: str, content: str, exclusive: bool = False, mode: int = 0o644,
                   abort_on_signal: bool = True) -> None:
    """THE publisher of every harness output file (soak report, rollback
    report, identity pin, rendered units).

    With SIGTERM/SIGINT/SIGHUP/SIGQUIT deferred (:func:`signals_deferred`)
    across the whole sequence: every byte to a fresh temp file in the SAME
    directory (:func:`write_all`), `fsync`; a termination signal already
    pending at that point abandons the publication (:class:`PublishInterrupted`)
    BEFORE anything replaces `path`; then `os.replace` (or, `exclusive`, a
    no-clobber `os.link` that fails if `path` exists) and `fsync` of the
    directory. Any failure unlinks the temp file; a failure after the rename
    retracts the destination (:func:`_retract_publication`). Every failure
    propagates as OSError - callers turn it into a non-zero exit and print
    their stdout only after this returns (durable commit). With
    ``abort_on_signal=False`` (the K3s watchdog's trip record) a pending
    signal never abandons the write: the safety record always lands."""
    data = content.encode()
    parent = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(parent, f".{os.path.basename(path)}.tmp.{os.getpid()}")
    with signals_deferred():
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), mode)
        committed = False
        try:
            try:
                write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            pending = deferred_signals_pending() if abort_on_signal else []
            if pending:
                raise PublishInterrupted(errno.EINTR, f"termination signal(s) {pending} pending: "
                                                      f"{path} not published")
            if exclusive:
                os.link(tmp, path)
            else:
                os.replace(tmp, path)
            committed = True
            _fsync_dir(parent)
        except BaseException:
            if committed:
                _retract_publication(path, parent)
            raise
        finally:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass


def cmd_render_unit(ns: argparse.Namespace, env: Env) -> int:
    unit = render_mirror_unit(ns)
    try:
        if ns.out:
            publish_atomic(ns.out, unit)
            env.log(f"wrote {ns.out}")
        else:
            env.out(unit)
        if ns.health_timer_dir:
            service, timer = render_health_units(ns)
            publish_atomic(os.path.join(ns.health_timer_dir, "rk-shadow-soak-health.service"), service)
            publish_atomic(os.path.join(ns.health_timer_dir, "rk-shadow-soak-health.timer"), timer)
            env.log(f"wrote health service + timer into {ns.health_timer_dir}")
    except OSError as exc:
        raise SoakError(f"cannot write unit file: {exc}", EXIT_FAIL) from None
    if not _strict_bool(ns, "exclusive_passive_target"):
        env.log("note: rendered WITHOUT --exclusive-passive-target (TargetIsolation::Unverified)")
    return EXIT_OK


# ---------------------------------------------------------------------------
# check-health
# ---------------------------------------------------------------------------


def _systemctl(scope: str) -> list[str]:
    return ["systemctl", "--user"] if scope == "user" else ["systemctl"]


def systemd_show(env: Env, scope: str, unit: str, props: Iterable[str]) -> tuple[Optional[dict[str, str]], str]:
    """``(properties, "")`` or ``(None, reason)`` when `systemctl show` fails
    or omits a requested property - callers must treat None as a failed probe,
    never as "no data"."""
    wanted = list(props)
    rc, out, err = env.run(_systemctl(scope) + ["show", unit, "--no-pager"] + [f"--property={p}" for p in wanted], 15.0)
    if rc != 0:
        return None, f"`systemctl show {unit}` exited {rc}: {(err or out).strip()[:200]}"
    res: dict[str, str] = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            # A property printed more than once (e.g. two `ExecStart=`
            # commands) keeps EVERY value, newline-joined - never the last.
            k, v = k.strip(), v.strip()
            res[k] = f"{res[k]}\n{v}" if k in res else v
    missing = [p for p in wanted if p not in res]
    if missing:
        return None, f"`systemctl show {unit}` omitted {missing}"
    return res, ""


def check_pid_alive(env: Env, pid: int) -> tuple[bool, str]:
    """Verify `pid` exists and is alive (not missing/dead/zombie).

    Checks `os.kill(pid, 0)` (via `env.kill` or real `os.kill` when
    `env.proc_root == "/proc"`) and `/proc/<pid>/stat` so an explicit
    `--mirror-pid` pointing at an exited, invalid or zombie process is ALWAYS
    caught regardless of `require_rss_probe`."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False, f"invalid PID {pid!r} (must be > 0)"
    kill_fn = env.kill if env.kill is not None else (os.kill if env.proc_root == "/proc" else None)
    other_user = False
    if kill_fn is not None:
        try:
            kill_fn(pid, 0)
        except ProcessLookupError:
            return False, f"pid {pid} is not running (ESRCH)"
        except PermissionError:
            other_user = True
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return False, f"pid {pid} is not running (ESRCH)"
            if exc.errno == errno.EPERM:
                other_user = True
            else:
                return False, f"cannot probe pid {pid}: {exc}"
    stat_path = os.path.join(env.proc_root, str(pid), "stat")
    try:
        with open(stat_path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        if exc.errno in VANISHED_PID_ERRNOS:
            if kill_fn is not None and other_user:
                return True, f"pid {pid} exists (EPERM; {env.proc_root} hidden)"
            return False, f"pid {pid} does not exist in {env.proc_root} ({exc.strerror or exc})"
        if kill_fn is not None:
            return True, f"pid {pid} exists ({stat_path} unreadable: {exc.strerror or exc})"
        return False, f"pid {pid} stat unreadable: {exc.strerror or exc}"
    after = text.rpartition(")")[2].strip().split()
    state = after[0] if after else ""
    if not state or state in ("Z", "X", "x"):
        return False, f"pid {pid} is not alive (state={state or '?'!r})"
    return True, f"pid {pid} alive (state={state})"


def read_proc_stats(env: Env, pid: int) -> tuple[Optional[int], Optional[int], str]:
    rss = None
    fds = None
    note = ""
    try:
        with open(os.path.join(env.proc_root, str(pid), "status"), encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
                    break
    except (OSError, ValueError, IndexError) as exc:
        note = f"rss unreadable: {exc}"
    try:
        fds = len(os.listdir(os.path.join(env.proc_root, str(pid), "fd")))
    except OSError as exc:
        note = (note + "; " if note else "") + f"fds unreadable: {exc}"
    return rss, fds, note


def incomplete_verify_diffs(report: Any) -> list[str]:
    """Coverage-failure diffs in a `verify --json` report
    (`target_gvr_unavailable`, `source_discovery_failed`). Any such diff means
    that pass did not compare every resource and must NEVER certify zero drift
    or clear a prior pass's drift."""
    hits: list[str] = []
    for d in (report or {}).get("diffs", []) if isinstance(report, dict) else []:
        if not isinstance(d, dict):
            continue
        detail = d.get("detail") or {}
        kind = detail.get("kind") if isinstance(detail, dict) else None
        if kind in VERIFY_INCOMPLETE_DIFF_KINDS:
            gvr = d.get("gvr") or "?"
            reason = detail.get("reason") or ""
            hits.append(f"{kind} on {gvr}" + (f": {reason}" if reason else ""))
    return hits


def drift_keys(report: Any) -> dict[str, set[str]]:
    """Drifted objects keyed ONLY by ``gvr|namespace|name``, each with the set
    of difference kinds seen. The kind must not be part of the key: an object
    `missing` on pass 1 and `content_mismatch` on pass 2 is the SAME object
    drifting persistently, not two transient differences."""
    keys: dict[str, set[str]] = {}
    for d in (report or {}).get("diffs", []) if isinstance(report, dict) else []:
        if isinstance(d, dict):
            detail = d.get("detail") or {}
            kind = detail.get("kind", "?") if isinstance(detail, dict) else "?"
            obj = f"{d.get('gvr', '')}|{d.get('namespace', '')}|{d.get('name', '')}"
            keys.setdefault(obj, set()).add(str(kind))
    return keys


def run_verify(env: Env, ns: argparse.Namespace, timeout: float) -> tuple[Optional[dict[str, Any]], str]:
    argv = [ns.mirror_bin] + mirror_flag_args(ns, "verify")
    rc, out, err = env.run(argv, timeout)
    if rc not in (0, 1):
        return None, f"verify exited {rc}: {err.strip()[:300]}"
    try:
        doc = json.loads(out)
    except json.JSONDecodeError as exc:
        return None, f"verify produced invalid JSON: {exc}"
    if not isinstance(doc, dict) or not isinstance(doc.get("diffs"), list):
        return None, "verify JSON lacks a diffs list"
    if (rc == 0) != (not doc["diffs"]):
        return None, f"verify exit {rc} disagrees with {len(doc['diffs'])} diffs"
    cerr = verify_coverage_problem(doc)
    if cerr:
        return None, cerr
    return doc, ""


#: `verify --json` coverage counters (verify.rs `VerifyReport`).
VERIFY_COUNTERS = ("checked_gvrs", "checked_source_objects", "checked_target_objects")


def verify_coverage_problem(doc: Any) -> str:
    """"" when a verify pass proves it compared something: every coverage
    counter a non-negative JSON integer (never bool/float/missing) and
    ``checked_gvrs > 0``. A pass that compared zero GVRs (exit 0, no diffs)
    is NOT zero drift."""
    if not isinstance(doc, dict):
        return "verify JSON is not an object"
    for key in VERIFY_COUNTERS:
        v = doc.get(key)
        if not isinstance(v, int) or isinstance(v, bool) or not is_finite_number(v) or v < 0:
            return f"verify JSON {key}={v!r:.40} is not a non-negative integer: coverage unproven"
    if doc["checked_gvrs"] <= 0:
        return "verify compared 0 GVRs (checked_gvrs=0): no drift coverage"
    return ""


def _last_with_metrics(records: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    for rec in reversed(records):
        if isinstance((rec.get("mirror") or {}).get("metrics"), dict) and rec["mirror"]["metrics"]:
            return rec
    return None


def _prior_progress_ts(prev: dict[str, Any]) -> float:
    """`derived.progress_ts` of a prior sample when it is a finite number no
    later than that sample, else that sample's own `ts` (a bool/NaN/future
    value from a damaged ledger must never hide a watch stall)."""
    return _prior_ts_field(prev, "progress_ts")


def _ledger_path(ns: argparse.Namespace) -> str:
    if ns.ledger_out:
        return ns.ledger_out
    if ns.state_dir:
        return os.path.join(ns.state_dir, "soak-ledger.jsonl")
    raise SoakError("need --ledger-out or --state-dir")


def _status_urls(ns: argparse.Namespace) -> tuple[str, str]:
    base = f"http://{ns.status_addr}"
    return ns.metrics_url or f"{base}/metrics", ns.readyz_url or f"{base}/readyz"


def commit_histogram(prom: PromText) -> tuple[Optional[dict[str, Any]], str]:
    """Cumulative `etcd_request_duration_seconds_bucket` and `_count` of the
    target's write operations (:data:`TARGET_COMMIT_OPERATIONS`), summed over
    every group/resource: ``({"buckets": [[le, count], ...], "count": n}, "")``
    sorted by bound (``le`` kept as the exposition string so ``+Inf`` stays
    JSON), or ``(None, reason)`` when absent or incoherent - whole-number
    counts, cumulative buckets and ``+Inf`` == ``_count`` (never "zero
    latency")."""
    name = f"{TARGET_COMMIT_LATENCY_METRIC}_bucket"
    acc: dict[str, float] = {}
    for labels, value in prom.samples.get(name, []):
        if labels.get("operation") not in TARGET_COMMIT_OPERATIONS:
            continue
        le = labels.get("le")
        if le is None or not math.isfinite(value) or value < 0:
            return None, f"{name} has a malformed bucket {labels!r:.120} = {value!r}"
        acc[le] = acc.get(le, 0.0) + value
    if not acc:
        return None, f"target /metrics has no {name} for operations {sorted(TARGET_COMMIT_OPERATIONS)}"
    count_name = f"{TARGET_COMMIT_LATENCY_METRIC}_count"
    count = 0.0
    seen_count = False
    for labels, value in prom.samples.get(count_name, []):
        if labels.get("operation") not in TARGET_COMMIT_OPERATIONS:
            continue
        if not math.isfinite(value) or value < 0:
            return None, f"{count_name} has a malformed value {labels!r:.120} = {value!r}"
        count += value
        seen_count = True
    if not seen_count:
        return None, f"target /metrics has no {count_name} for operations {sorted(TARGET_COMMIT_OPERATIONS)}"
    try:
        bounds = sorted(acc, key=float)
    except ValueError:
        return None, f"{name} has a non-numeric le bound"
    if bounds[-1] != "+Inf" or any(not math.isfinite(float(b)) for b in bounds[:-1]):
        return None, f"{name} lacks a +Inf bucket"
    hist = {"buckets": [[b, int(acc[b]) if float(acc[b]).is_integer() else acc[b]] for b in bounds],
            "count": int(count) if float(count).is_integer() else count}
    problem = hist_problem(hist)
    return (None, f"{name}: {problem}") if problem else (hist, "")


def hist_problem(h: Any) -> str:
    """"" when `h` is a coherent cumulative histogram snapshot as
    :func:`commit_histogram` records it: string bounds strictly increasing
    and ending in ``+Inf``, whole-number non-negative counts, cumulative
    (non-decreasing) buckets and the ``+Inf`` bucket equal to ``count``."""
    if not isinstance(h, dict) or not isinstance(h.get("buckets"), list) or not h["buckets"]:
        return "no buckets"
    count = h.get("count")
    if not (is_finite_number(count) and count >= 0 and float(count).is_integer()):
        return f"_count {count!r:.40} is not a whole number"
    prev_bound = -math.inf
    prev_c = 0.0
    for row in h["buckets"]:
        if not (isinstance(row, list) and len(row) == 2 and isinstance(row[0], str)
                and is_finite_number(row[1]) and row[1] >= 0 and float(row[1]).is_integer()):
            return f"malformed bucket {row!r:.80}"
        try:
            bound = float(row[0])
        except ValueError:
            return f"non-numeric le {row[0]!r:.40}"
        if not bound > prev_bound:
            return "bucket bounds not strictly increasing"
        if row[1] < prev_c:
            return "buckets are not cumulative"
        prev_bound, prev_c = bound, row[1]
    if h["buckets"][-1][0] != "+Inf":
        return "no +Inf bucket"
    if h["buckets"][-1][1] != count:
        return f"+Inf bucket {h['buckets'][-1][1]} != _count {count}"
    return ""


def _valid_hist(h: Any) -> bool:
    return not hist_problem(h)


def _commit_deltas(cur: Any, prev: Any) -> tuple[Optional[list[tuple[str, float]]], float, str]:
    """``(rows, total, problem)``: the per-bucket window delta between two
    coherent snapshots with identical layouts (see :func:`commit_window`)."""
    cerr = hist_problem(cur)
    if cerr:
        return None, 0.0, f"current commit histogram incoherent: {cerr}"
    perr = hist_problem(prev)
    if perr:
        return None, 0.0, f"no comparable baseline commit histogram ({perr}): first sample, probe gap or bad baseline"
    if [b for b, _ in cur["buckets"]] != [b for b, _ in prev["buckets"]]:
        return None, 0.0, "commit histogram bucket layout changed since the baseline"
    deltas = [float(c) - float(p) for (_, c), (_, p) in zip(cur["buckets"], prev["buckets"])]
    d_count = float(cur["count"]) - float(prev["count"])
    if d_count < 0 or any(d < 0 for d in deltas):
        return None, 0.0, "commit histogram reset (negative bucket or _count delta): target restarted?"
    if any(b < a for a, b in zip(deltas, deltas[1:])):
        return None, 0.0, f"impossible commit histogram delta (not cumulative): {deltas}"
    if deltas[-1] != d_count:
        return None, 0.0, f"impossible commit histogram delta: +Inf delta {deltas[-1]:g} != _count delta {d_count:g}"
    return [(b, d) for (b, _), d in zip(cur["buckets"], deltas)], d_count, ""


def commit_slo_count(cur: Any, prev: Any, slo_secs: float) -> tuple[Optional[int], str]:
    """``(commits_within_slo, problem)``: the window's commits in the bucket
    whose bound is EXACTLY ``slo_secs`` (``le="0.25"`` for the 250 ms gate).
    No such bucket -> ``(None, reason)``: a p95 interpolated across a wider
    bucket (e.g. ``0.2..0.4``) can never sign off (fail closed)."""
    rows, _total, problem = _commit_deltas(cur, prev)
    if rows is None:
        return None, problem
    for b, d in rows:
        if b != "+Inf" and float(b) == float(slo_secs):
            return int(d), ""
    return None, (f"commit histogram has no exact le={slo_secs:g} bucket (bounds "
                  f"{[b for b, _ in rows][:30]}): the p95 <= {slo_secs:g}s SLO cannot be counted exactly; refusing")


def p95_within_slo(total: int, within: int) -> bool:
    """At least 95 % of the window's commits are within the SLO bound, i.e.
    at most 5 % exceed it (exact integer arithmetic, no interpolation)."""
    return total > 0 and 0 <= within <= total and 20 * (total - within) <= total


def commit_window(cur: Any, prev: Any) -> tuple[int, Optional[float], str]:
    """``(commits, p95_secs, problem)`` for the window between two scrapes.

    Fail-closed (``problem`` non-empty, never a lifetime/cumulative
    fallback): BOTH snapshots must be coherent (:func:`hist_problem`) with the
    same bucket layout, and the window delta must be possible - no negative
    delta in ANY bucket or in ``_count`` (a reset/restart), cumulative bucket
    deltas (``0 <= d[i] <= d[i+1]``) and the ``+Inf`` delta EQUAL to the
    ``_count`` delta. p95 is `histogram_quantile`-style linear interpolation
    over that delta; ``None`` when the window has no commits or the p95 lies
    in the ``+Inf`` bucket (unbounded). The interpolated p95 is an ESTIMATE
    for the ledger only: sign-off counts commits in the exact SLO bucket
    (:func:`commit_slo_count`, :func:`p95_within_slo`)."""
    rows, total, problem = _commit_deltas(cur, prev)
    if rows is None:
        return 0, None, problem
    if total <= 0:
        return 0, None, ""
    rank = 0.95 * total
    lo_bound, lo_count = 0.0, 0.0
    for b, c in rows:
        if c >= rank:
            if b == "+Inf":
                return int(total), None, ""
            hi = float(b)
            width = c - lo_count
            frac = (rank - lo_count) / width if width > 0 else 1.0
            return int(total), lo_bound + (hi - lo_bound) * frac, ""
        lo_bound, lo_count = float(b), c
    return int(total), None, ""  # unreachable: the +Inf bucket holds `total`


_CP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")


def canonical_pss_url(url: str) -> Optional[str]:
    """The EFFECTIVE endpoint of a PSS source, or None when it is not a plain
    http(s) URL: the ``#fragment`` dropped (never sent), scheme/host
    lower-cased, a trailing host dot removed, IP literals in canonical form
    (IPv4-mapped IPv6 as IPv4), every loopback form (``localhost``,
    ``127.0.0.0/8``, ``::1``) collapsed to one host, the default port made
    explicit, percent-encoding and dot segments of the path normalized
    (empty path = ``/``) and query parameters sorted. Two sources with the
    same canonical URL are ONE voter, however they are spelled. Userinfo
    (credentials in a URL) is refused."""
    try:
        p = urllib.parse.urlsplit(url.strip())
        port = p.port
    except ValueError:
        return None
    scheme = p.scheme.lower()
    if scheme not in ("http", "https") or not p.hostname or p.username is not None or p.password is not None:
        return None
    host = p.hostname.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        mapped = getattr(ip, "ipv4_mapped", None)
        ip = mapped if mapped is not None else ip
        host = "loopback" if ip.is_loopback else (f"[{ip.compressed}]" if ip.version == 6 else ip.compressed)
    elif host == "localhost" or host.endswith(".localhost"):
        host = "loopback"
    if not host:
        return None
    port = port if port is not None else (443 if scheme == "https" else 80)
    raw_path = urllib.parse.unquote(p.path or "/")
    path = posixpath.normpath(raw_path) if raw_path not in ("", "/") else "/"
    if raw_path.endswith("/") and path != "/":
        path += "/"
    path = urllib.parse.quote(path, safe="/:@!$&'()*+,;=-._~")
    query = urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(p.query, keep_blank_values=True)))
    return f"{scheme}://{host}:{port}{path}" + (f"?{query}" if query else "")


def control_plane_sources(specs: Iterable[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Parses ``NODE=URL`` PSS sources; returns ``(sources, problems)``.
    Exactly :data:`CONTROL_PLANE_NODES` distinct voter names AND distinct
    EFFECTIVE endpoints (:func:`canonical_pss_url`: one endpoint spelled three
    ways - ``#a``/``#b`` fragments, ``localhost`` vs ``127.0.0.1``, default
    port - is ONE voter, never three), http(s) only."""
    specs = list(specs)
    out: list[tuple[str, str]] = []
    problems: list[str] = []
    for spec in specs:
        name, sep, url = str(spec).partition("=")
        canon = canonical_pss_url(url) if sep else None
        if not sep or not _CP_NAME.match(name) or canon is None or PLACEHOLDER_MARK in url:
            problems.append(f"invalid --control-plane-pss {str(spec)[:120]!r} (want NODE=http(s)://host:port/path)")
            continue
        out.append((name, url))
    names = [n for n, _ in out]
    endpoints = [canonical_pss_url(u) for _, u in out]
    if len(set(names)) != len(names) or len(set(endpoints)) != len(endpoints):
        problems.append("--control-plane-pss voter names and effective (canonical) endpoints must be distinct: "
                        f"{sorted(zip(names, map(str, endpoints)))}")
    if len(specs) != CONTROL_PLANE_NODES:
        problems.append(f"need exactly {CONTROL_PLANE_NODES} --control-plane-pss sources (3-voter control plane), "
                        f"got {len(out)} valid")
    return out, problems


def parse_smaps_pss(text: str) -> Optional[int]:
    """``Pss:`` of a ``/proc/<pid>/smaps_rollup`` document, in bytes."""
    for line in text.splitlines():
        m = re.match(r"^Pss:\s+([0-9]{1,15})\s+kB\s*$", line)
        if m:
            return int(m.group(1)) * 1024
    return None


def _prior_ts_field(prev: dict[str, Any], key: str) -> float:
    """`derived[key]` of a prior sample when it is a finite number no later
    than that sample, else that sample's own `ts`."""
    ts = float(prev["ts"])
    cand = (prev.get("derived") or {}).get(key)
    return float(cand) if is_finite_number(cand) and cand <= ts else ts


def evaluate_health(ns: argparse.Namespace, env: Env, prior: list[dict[str, Any]]) -> dict[str, Any]:
    """Takes one sample and returns the ledger record (with `violations`)."""
    slo = merge_slo(DEFAULT_SLO, ns.slo_config, ns.slo)
    now = env.now()
    metrics_url, readyz_url = _status_urls(ns)
    violations: list[dict[str, str]] = []

    def violate(name: str, detail: str) -> None:
        violations.append({"slo": name, "detail": detail})

    rec: dict[str, Any] = {"schema": LEDGER_SCHEMA, "ts": now, "time": iso(now), "mirror": {}, "target": {},
                           "process": {}, "storage": {}, "control_plane": {}, "drift": None, "derived": {},
                           "slo_digest": slo_digest(slo)}
    # -- mirror /readyz
    st, body = env.http_get(readyz_url, ns.http_timeout)
    rec["mirror"]["readyz_status"] = st
    rec["mirror"]["readyz_detail"] = "\n".join(body.splitlines()[:20])[:2000]
    if st != 200:
        violate("mirror_readyz", f"{readyz_url} -> {st if st is not None else 'unreachable'}: "
                                 f"{body.strip().splitlines()[0][:200] if body.strip() else ''}")
    # -- mirror /metrics
    st, body = env.http_get(metrics_url, ns.http_timeout)
    values: dict[str, float] = {}
    if st != 200:
        violate("mirror_metrics", f"{metrics_url} -> {st if st is not None else 'unreachable'}")
    else:
        values, problems = mirror_metrics(parse_prometheus(body))
        if problems:
            violate("mirror_metrics_contract", "; ".join(problems))
    rec["mirror"]["metrics"] = values
    if values:
        g = values.get
        if g("rk_shadow_mirror_bootstrap_complete") != 1:
            violate("mirror_bootstrap", "rk_shadow_mirror_bootstrap_complete != 1")
        for name, key in (("rk_shadow_mirror_unhealthy_watchers", "max_unhealthy_watchers"),
                          ("rk_shadow_mirror_pending_gvrs", "max_pending_gvrs"),
                          ("rk_shadow_mirror_held_objects", "max_held_objects")):
            v = g(name)
            if v is not None and v > slo[key]:
                violate(name.replace("rk_shadow_mirror_", ""), f"{name}={v:g} > {slo[key]}")
        aw = g("rk_shadow_mirror_active_watchers")
        if aw is not None and aw < slo["min_active_watchers"]:
            violate("active_watchers", f"rk_shadow_mirror_active_watchers={aw:g} < {slo['min_active_watchers']}")
        ready_by_metrics = g("rk_shadow_mirror_bootstrap_complete") == 1 and all(
            g(n) == 0 for n in READINESS_ZERO_GAUGES)
        if rec["mirror"]["readyz_status"] in (200, 503) and ready_by_metrics != (rec["mirror"]["readyz_status"] == 200):
            # The two scrapes are not atomic: re-read /readyz once before alerting.
            st2, _ = env.http_get(readyz_url, ns.http_timeout)
            rec["mirror"]["readyz_recheck_status"] = st2
        if rec["mirror"]["readyz_status"] in (200, 503) and \
                ready_by_metrics != (rec["mirror"].get("readyz_recheck_status", rec["mirror"]["readyz_status"]) == 200):
            violate("mirror_readyz_metrics_inconsistent",
                    f"/readyz {rec['mirror']['readyz_status']} but metrics imply ready={ready_by_metrics}")

    # -- target (always via read-only kubectl with the target kubeconfig)
    if ns.target_kubeconfig:
        tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
        ok, vdoc = tgt.get_raw_json("/version")
        rec["target"]["version"] = _version_identity(vdoc) if ok else None
        if not ok or not is_rustkube_version(vdoc):
            violate("target_identity", f"target /version not RustKube: {vdoc if not ok else _version_identity(vdoc)}")
        ok, rbody = tgt.get_raw(ns.target_readyz_path)
        rec["target"]["readyz_ok"] = ok and rbody.strip().startswith("ok")
        if not rec["target"]["readyz_ok"]:
            violate("target_readyz", rbody.strip()[:200])
        ok, mbody = tgt.get_raw(ns.target_metrics_path)
        if ok:
            prom = parse_prometheus(mbody)
            rec["target"]["storage"] = {m: prom.value(m) for m in TARGET_STORAGE_METRICS
                                        if is_finite_number(prom.value(m))}
            hist, herr = commit_histogram(prom)
            rec["target"]["commit_hist"] = hist
            if hist is None:
                violate("commit_latency_unmonitored", herr)
        else:
            violate("target_metrics", mbody.strip()[:200])
            violate("commit_latency_unmonitored", "target /metrics unreadable")
    else:
        violate("target_unmonitored", "--target-kubeconfig not set")

    # -- cluster identities: every sample is bound to (source, target); the
    # report resets the healthy streak whenever the pair changes.
    s_id = t_id = None
    s_err = t_err = "kubeconfig not set"
    if ns.source_kubeconfig:
        s_id, s_err = cluster_identity(ReadOnlyKubectl(env, ns.kubectl, ns.source_kubeconfig, ns.source_context))
    if ns.target_kubeconfig:
        t_id, t_err = cluster_identity(ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context))
    rec["identity"] = {"source": s_id, "target": t_id}
    cur_key = identity_key(rec["identity"])
    if cur_key is None:
        violate("cluster_identity_unknown", f"source: {s_err or 'ok'}; target: {t_err or 'ok'}")
    else:
        pin, perr = read_identity_pin(ns.state_dir)
        if pin is None:
            violate("cluster_identity_unpinned", perr)
        elif identity_key(pin) != cur_key:
            violate("cluster_identity_mismatch", f"live {cur_key} != preflight pin {identity_key(pin)}")
        prev_key = identity_key(prior[-1].get("identity")) if prior else None
        if prev_key is not None and prev_key != cur_key:
            violate("cluster_identity_changed", "source/target identity differs from the previous sample")

    # -- process (RSS / FDs / restarts)
    pid = ns.mirror_pid
    if ns.mirror_unit:
        props, perr = systemd_show(env, ns.systemd_scope, ns.mirror_unit, ("MainPID", "NRestarts", "ActiveState"))
        if props is None:
            # A failed probe is an explicit unhealthy sample (recorded in the
            # ledger below), never a silently skipped one.
            rec["process"]["unit_probe_error"] = perr
            violate("mirror_unit_probe", perr)
        else:
            rec["process"]["unit_active_state"] = props["ActiveState"]
            n_restarts = _parse_uint(props["NRestarts"])
            if n_restarts is not None:
                rec["process"]["n_restarts"] = n_restarts
            main_pid = _parse_uint(props["MainPID"])
            rec["process"]["main_pid"] = main_pid
            if main_pid is None:
                violate("mirror_unit_probe", f"{ns.mirror_unit} MainPID={props['MainPID']!r} is not a PID")
            elif main_pid <= 0:
                # A running mirror ALWAYS has a main process; MainPID=0 means
                # systemd tracks none (stopped, or a stale/forking state),
                # whether or not the RSS probe is required.
                violate("mirror_unit_no_mainpid", f"{ns.mirror_unit} MainPID={main_pid} "
                                                  f"(ActiveState={props['ActiveState']!r}): no mirror process")
            elif pid is None:
                pid = main_pid
            if props["ActiveState"] != "active":
                violate("mirror_unit_inactive", f"{ns.mirror_unit} ActiveState={props['ActiveState']!r}")
    elif pid is None:
        violate("mirror_process_unmonitored", "neither --mirror-unit nor --mirror-pid: mirror liveness unmeasured")
    if ns.mirror_pid is not None:
        alive, alive_detail = check_pid_alive(env, ns.mirror_pid)
        rec["process"]["pid"] = ns.mirror_pid
        rec["process"]["pid_alive"] = alive
        if not alive:
            violate("mirror_pid_dead", alive_detail)
    rss = fds = None
    if pid is not None and pid > 0:
        rss, fds, note = read_proc_stats(env, pid)
        rec["process"].update({"pid": pid, "rss_bytes": rss, "open_fds": fds})
        if note:
            rec["process"]["note"] = note
    if rss is None and slo["require_rss_probe"]:
        violate("rss_unmonitored", "no readable mirror RSS (set --mirror-unit or --mirror-pid)")
    if rss is not None and rss > slo["max_rss_bytes"]:
        violate("rss_max", f"rss {rss} > {slo['max_rss_bytes']}")
    if fds is not None and fds > slo["max_open_fds"]:
        violate("open_fds", f"{fds} open fds > {slo['max_open_fds']}")

    # -- control-plane memory: PSS of every voter's RustKube server (ADR-024
    # gate), never just this host's mirror RSS.
    sources, cp_problems = control_plane_sources(ns.control_plane_pss or [])
    cp_pss: dict[str, Optional[int]] = {}
    rec["control_plane"]["pss_bytes"] = cp_pss
    # every reading is bound to its voter's canonical endpoint (the report
    # re-verifies 3 distinct voters from these)
    rec["control_plane"]["pss_endpoints"] = {name: canonical_pss_url(url) for name, url in sources}
    for problem in cp_problems:
        violate("control_plane_pss_unmonitored", problem)
    for name, url in sources:
        st, body = env.http_get(url, ns.http_timeout)
        pss = parse_smaps_pss(body) if st == 200 else None
        cp_pss[name] = pss
        if pss is None or pss <= 0:
            violate("control_plane_pss_unmonitored",
                    f"{name}: {url} -> {st if st is not None else 'unreachable'}: no positive smaps_rollup Pss")
    measured = [v for v in cp_pss.values() if isinstance(v, int) and v > 0]
    if not cp_problems and len(measured) == CONTROL_PLANE_NODES:
        # The graph gate is the COMBINED PSS of the 3 voters, never per node.
        total_pss = sum(measured)
        rec["control_plane"]["pss_total_bytes"] = total_pss
        if total_pss > slo["max_control_plane_pss_bytes"]:
            violate("control_plane_pss", f"combined {CONTROL_PLANE_NODES}-node PSS {total_pss} > "
                                         f"{slo['max_control_plane_pss_bytes']} (combined 3-node PSS <= "
                                         f"{CONTROL_PLANE_PSS_CEILING_BYTES // MIB} MiB gate)")

    # -- storage: the WAL size must be MEASURED (never "unknown = fine") and
    # free space is statvfs-checked in bytes and percent. A CONFIGURED
    # `target_wal_dir` is THE measurement: when it is missing, unreadable or
    # empty the sample is unhealthy - the target gauge never stands in for it.
    wal_bytes: Optional[int] = None
    wal_source = None
    if ns.target_wal_dir:
        if os.path.isdir(ns.target_wal_dir):
            wal_bytes, werr = dir_size(ns.target_wal_dir)
            if wal_bytes is None:
                # Invalid measurement - never a silent partial sum.
                rec["storage"]["wal_dir_error"] = werr[:500]
                violate("wal_dir_unmeasurable", werr[:300])
            elif wal_bytes <= 0 or not has_wal_bytes(ns.target_wal_dir):
                # A live RustKube WAL is never empty: 0 is a wrong/unpopulated
                # dir (unmeasured), not a small WAL.
                rec["storage"]["wal_dir_error"] = (f"{ns.target_wal_dir} holds {wal_bytes} bytes and no non-empty "
                                                   "canonical seg-NNNN.wal segment (unpopulated)")
                violate("wal_dir_empty", rec["storage"]["wal_dir_error"])
                wal_bytes = None
            else:
                wal_source = "target_wal_dir"
            free, problem = free_space_problem(env, ns.target_wal_dir, slo["min_wal_free_bytes"],
                                               slo["min_wal_free_pct"])
            rec["storage"]["wal_free_bytes"] = free
            if problem:
                violate("wal_free", problem)
        else:
            violate("wal_dir_missing", f"{ns.target_wal_dir} missing")
    elif wal_bytes is None:
        metric = (rec["target"].get("storage") or {}).get("apiserver_storage_db_total_size_in_bytes")
        # 0 = a never-populated gauge: an unmeasured zero is not a WAL size.
        if is_finite_number(metric) \
                and metric > 0:
            wal_bytes, wal_source = int(metric), "apiserver_storage_db_total_size_in_bytes"
    rec["storage"].update({"wal_bytes": wal_bytes, "wal_source": wal_source})
    if wal_bytes is None:
        if slo["require_wal_probe"]:
            violate("wal_unmonitored", "no measured (> 0) WAL size: set --target-wal-dir to the populated target WAL "
                                       "or expose a populated apiserver_storage_db_total_size_in_bytes")
    elif wal_bytes > slo["max_wal_bytes"]:
        violate("wal_size", f"{wal_bytes} > {slo['max_wal_bytes']}")
    state_path = ns.state_dir or (os.path.dirname(os.path.abspath(ns.ledger_out)) if ns.ledger_out else None)
    if not state_path or not os.path.isdir(state_path):
        violate("state_free_unmonitored", f"state dir {state_path!r} missing: free space unmeasurable")
    else:
        sfree, problem = free_space_problem(env, state_path, slo["min_state_free_bytes"], slo["min_state_free_pct"])
        rec["storage"]["state_free_bytes"] = sfree
        if problem:
            violate("state_free", problem)

    # -- drift (read-only verify, retried once to separate lag from drift)
    last_verify = max((float(p["ts"]) for p in prior if (p.get("drift") or {}).get("checked") is True),
                      default=None)
    verify_due = ns.verify_drift and (last_verify is None or now - last_verify >= ns.verify_every_secs)
    if verify_due:
        if not (ns.mirror_bin and ns.source_kubeconfig and ns.target_kubeconfig):
            violate("drift_verify", "--verify-drift needs --mirror-bin, --source-kubeconfig, --target-kubeconfig")
        else:
            first, err = run_verify(env, ns, slo["verify_timeout_secs"])
            if first is None:
                violate("drift_verify", err)
                rec["drift"] = {"checked": False, "error": err}
            else:
                inc1 = incomplete_verify_diffs(first)
                if inc1:
                    msg = f"first verify pass incomplete drift coverage: {'; '.join(inc1[:10])}"
                    violate("drift_verify", msg)
                    rec["drift"] = {"checked": False, "passes": 1, "incomplete_coverage": inc1[:20], "error": msg}
                else:
                    k1 = drift_keys(first)
                    k2: dict[str, set[str]] = {}
                    second: Optional[dict[str, Any]] = None
                    if k1:
                        # Persistence is ONLY ever the intersection of two complete
                        # passes: any pass-1 difference forces pass 2, whatever the
                        # threshold. A clean pass 1 needs no pass 2 (empty ∩ x = ∅).
                        env.sleep(float(slo["verify_retry_secs"]))
                        second, err = run_verify(env, ns, slo["verify_timeout_secs"])
                    if k1 and second is None:
                        violate("drift_verify", f"second verify pass failed: {err}")
                        rec["drift"] = {"checked": False, "passes": 1, "pass1_objects": len(k1),
                                        "error": f"second verify pass failed: {err}"}
                    else:
                        inc2 = incomplete_verify_diffs(second) if second is not None else []
                        if inc2:
                            msg = f"second verify pass incomplete drift coverage: {'; '.join(inc2[:10])}"
                            violate("drift_verify", msg)
                            rec["drift"] = {"checked": False, "passes": 2, "pass1_objects": len(k1),
                                            "incomplete_coverage": inc2[:20], "error": msg}
                        else:
                            if second is not None:
                                k2 = drift_keys(second)
                            persistent = set(k1) & set(k2)
                            rec["drift"] = {
                                "checked": True,
                                "passes": 2 if second is not None else 1,
                                "checked_gvrs": min(p["checked_gvrs"] for p in (first, second) if p is not None),
                                "checked_source_objects": first["checked_source_objects"],
                                "checked_target_objects": first["checked_target_objects"],
                                "transient_objects": len(set(k1) - persistent),
                                "persistent_objects": len(persistent),
                                "persistent_sample": [
                                    {"object": obj, "pass1_kinds": sorted(k1[obj]), "pass2_kinds": sorted(k2[obj])}
                                    for obj in sorted(persistent)[:20]],
                            }
                            if len(persistent) > slo["max_persistent_drift_objects"]:
                                violate("persistent_drift", f"{len(persistent)} objects differ across two verify passes")

    # -- derived from the previous sample: restarts, error rate, stall, leak
    prev = _last_with_metrics(prior)
    derived = rec["derived"]
    restarted = False
    if prior and now <= float(prior[-1]["ts"]):
        violate("clock_regression", f"ts {now} <= previous {prior[-1]['ts']}")
    if values and prev is not None:
        pm = {k: v for k, v in prev["mirror"]["metrics"].items() if is_finite_number(v)}
        restarted = any(name in pm and name in values and values[name] < pm[name] for name in MIRROR_COUNTERS)
        dt_h = max(now - float(prev["ts"]), 1.0) / 3600.0
        if not restarted:
            delta = values.get("rk_shadow_mirror_errors_total", 0) - pm.get("rk_shadow_mirror_errors_total", 0)
            derived["errors_delta"] = delta
            derived["errors_per_hour"] = delta / dt_h
            if delta > slo["error_burst_allowance"] and delta > slo["max_errors_per_hour"] * dt_h:
                violate("error_rate", f"{delta:g} new errors in {dt_h * 60:.1f} min "
                                      f"({delta / dt_h:.1f}/h > {slo['max_errors_per_hour']}/h)")
    prev_nr = (prior[-1].get("process") or {}).get("n_restarts") if prior else None
    cur_nr = rec["process"].get("n_restarts")
    if is_finite_number(prev_nr) and is_finite_number(cur_nr) and cur_nr > prev_nr:
        restarted = True
    derived["restart_detected"] = restarted
    if restarted:
        violate("mirror_restarted", "counters reset or NRestarts increased since the previous sample")
    # progress (lag proxy): source GETs or bookmarks must keep moving
    progress = [values.get(n) for n in PROGRESS_COUNTERS] if values else None
    progress_ts = now
    if progress is not None and prev is not None and not restarted:
        prev_progress = [prev["mirror"]["metrics"].get(n) for n in PROGRESS_COUNTERS]
        if prev_progress == progress:
            progress_ts = _prior_progress_ts(prev)
    if progress is None and prev is not None:
        progress_ts = _prior_progress_ts(prev)
    derived["progress_ts"] = progress_ts
    derived["watch_stall_secs"] = now - progress_ts
    if derived["watch_stall_secs"] > slo["max_watch_stall_secs"]:
        violate("watch_stall", f"no source GET/bookmark progress for {derived['watch_stall_secs']:.0f}s")
    # control-plane write load: source GETs/bookmarks only prove the WATCH is
    # alive. Sign-off needs TARGET writes: mirror write counters AND target
    # commits both moving, with a measured p95 commit latency per window.
    hist = rec["target"].get("commit_hist")
    prev_rec = prior[-1] if prior else None
    commits = 0
    if hist is not None:
        prev_hist = ((prev_rec.get("target") or {}).get("commit_hist")) if isinstance(prev_rec, dict) else None
        commits, p95, cproblem = commit_window(hist, prev_hist)
        derived["commit_window_writes"] = commits
        derived["commit_p95_secs"] = p95
        derived["commit_window"] = cproblem or "window"
        if cproblem:
            violate("commit_window_invalid", cproblem)
        elif commits <= 0:
            violate("commit_p95_unmeasured", "no target commits in this window: idle target")
        else:
            # Sign-off is an exact COUNT in the SLO bucket, never interpolation.
            within, werr = commit_slo_count(hist, prev_hist, slo["max_commit_p95_secs"])
            derived["commit_within_slo"] = within
            if within is None:
                violate("commit_slo_bucket_missing", werr)
            elif not p95_within_slo(commits, within):
                est = f"{p95:.4f}s" if p95 is not None else "unbounded (+Inf bucket)"
                violate("commit_p95", f"{commits - within}/{commits} commits above {slo['max_commit_p95_secs']:g}s "
                                      f"(> 5%): p95 commit latency exceeds the SLO (interpolated estimate {est})")
    writes = None
    if values and all(n in values for n in MIRROR_WRITE_COUNTERS):
        writes = sum(values[n] for n in MIRROR_WRITE_COUNTERS)
    derived["mirror_writes_total"] = writes
    write_ts = now
    if prev is not None and not restarted:
        pm_w = [prev["mirror"]["metrics"].get(n) for n in MIRROR_WRITE_COUNTERS]
        prev_writes = sum(pm_w) if all(is_finite_number(v) for v in pm_w) else None
        moved = writes is not None and prev_writes is not None and writes > prev_writes and commits > 0
        derived["mirror_writes_delta"] = (writes - prev_writes) if writes is not None and prev_writes is not None \
            else None
        if not moved:
            write_ts = _prior_ts_field(prev, "target_write_progress_ts")
    elif writes is None or hist is None:
        write_ts = _prior_ts_field(prev, "target_write_progress_ts") if prev is not None else now
    derived["target_write_progress_ts"] = write_ts
    derived["target_write_stall_secs"] = now - write_ts
    if writes is None:
        violate("target_writes_unmonitored", "mirror write counters unavailable: target write load unmeasured")
    if derived["target_write_stall_secs"] > slo["max_target_write_stall_secs"]:
        violate("target_write_stall", f"no acknowledged target writes (mirror write counters + target commits) for "
                                      f"{derived['target_write_stall_secs']:.0f}s: idle control plane")
    # memory leak versus this incarnation's baseline
    if rss is not None and not restarted:
        incarnation: list[int] = []
        for p in prior:
            if (p.get("derived") or {}).get("restart_detected"):
                incarnation = []
            r = (p.get("process") or {}).get("rss_bytes")
            if isinstance(r, int) and not isinstance(r, bool) and is_finite_number(r) and r >= 0:
                incarnation.append(r)
        n = int(slo["rss_baseline_samples"])
        if n and len(incarnation) >= n:
            base = median([float(x) for x in incarnation[:n]])
            derived["rss_baseline_bytes"] = int(base)
            if rss > base * (1 + slo["rss_growth_max_ratio"]) and rss - base > slo["rss_growth_min_bytes"]:
                violate("rss_leak", f"rss {rss} grew > {slo['rss_growth_max_ratio'] * 100:.0f}% over baseline {int(base)}")
    # Guardrail 4: honest contention reporting. The host load is telemetry;
    # a p95 breach on a loaded (co-resident build) host is ANNOTATED, never
    # waived - the `commit_p95` violation above stands either way.
    # K3s-health kill switch: every voter host's watchdog must be armed and
    # ticking; a recorded trip makes this (and every later) sample unhealthy.
    wd = watchdog_evidence(env, ns, require_fresh=True)
    rec["watchdog"] = wd
    if wd["tripped"]:
        violate("k3s_watchdog_tripped", watchdog_problems(wd, True)[0])
    elif watchdog_problems(wd, True):
        violate("k3s_watchdog_unmonitored", "; ".join(watchdog_problems(wd, True))[:500])
    rec["host"] = host_load_sample(env)
    warning = contention_warning(rec["host"], violations, derived.get("commit_p95_secs"),
                                 float(slo["max_commit_p95_secs"]))
    if warning is not None:
        rec["contention_warning"] = warning
    rec["violations"] = violations
    rec["healthy"] = not violations
    return rec


def host_load_sample(env: Env) -> dict[str, Any]:
    """``{"loadavg": [1m, 5m, 15m], "ncpu": n, "load_per_cpu": 1m/n}`` of the
    host running check-health, or ``{"error": ...}`` (telemetry only)."""
    try:
        load = env.loadavg()
        ncpu = env.cpu_count()
    except OSError as exc:
        return {"error": f"load average unavailable: {exc}"[:200]}
    if load is None or len(load) != 3 or not all(is_finite_number(x) and x >= 0 for x in load):
        return {"error": "load average unavailable"}
    if not isinstance(ncpu, int) or isinstance(ncpu, bool) or ncpu <= 0:
        return {"loadavg": [float(x) for x in load], "error": "cpu count unavailable"}
    return {"loadavg": [float(x) for x in load], "ncpu": ncpu, "load_per_cpu": float(load[0]) / ncpu}


def contention_warning(host: dict[str, Any], violations: list[dict[str, str]], p95: Any,
                       limit: float) -> Optional[dict[str, Any]]:
    """A ``contention_warning`` when (and only when) this sample breached
    ``commit_p95`` while the host's 1-minute load per CPU was at least
    :data:`CONTENTION_LOAD_PER_CPU`. Pure annotation: never removes or
    softens a violation."""
    if not any(v.get("slo") == "commit_p95" for v in violations):
        return None
    lpc = host.get("load_per_cpu")
    if not is_finite_number(lpc) or lpc < CONTENTION_LOAD_PER_CPU:
        return None
    return {"commit_p95_secs": p95 if is_finite_number(p95) else None, "max_commit_p95_secs": limit,
            "load_per_cpu": lpc, "loadavg": host.get("loadavg"),
            "detail": (f"p95 commit latency above {limit:g}s while host load is {lpc:.2f}/CPU "
                       f"(>= {CONTENTION_LOAD_PER_CPU:g}): co-resident contention likely; the commit_p95 "
                       "violation is NOT waived")}


def cmd_check_health(ns: argparse.Namespace, env: Env) -> int:
    ledger_path = _ledger_path(ns)
    prior = read_ledger(ledger_path).records
    try:
        rec = evaluate_health(ns, env, prior)
    except SoakError:
        raise
    except Exception as exc:  # noqa: BLE001 - a crashed probe is an UNHEALTHY sample, never a dropped one
        now = env.now()
        rec = {"schema": LEDGER_SCHEMA, "ts": now, "time": iso(now), "healthy": False,
               "violations": [{"slo": "probe_exception", "detail": f"{type(exc).__name__}: {exc}"[:500]}]}
    try:
        json.dumps(rec, allow_nan=False)
    except ValueError as exc:  # a non-finite number slipped through: still an UNHEALTHY sample
        rec = {"schema": LEDGER_SCHEMA, "ts": rec["ts"], "time": rec.get("time"), "healthy": False,
               "violations": [{"slo": "probe_exception", "detail": f"non-finite value in sample: {exc}"[:500]}]}
    append_ledger(ledger_path, rec)
    env.out(json.dumps(rec, indent=2, sort_keys=True) + "\n")
    if not rec["healthy"]:
        env.log("SLO VIOLATION: " + "; ".join(f"{v['slo']}: {v['detail']}" for v in rec["violations"]))
    return EXIT_OK if rec["healthy"] else EXIT_FAIL


# ---------------------------------------------------------------------------
# soak-report
# ---------------------------------------------------------------------------


def _pos_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and is_finite_number(v) and v > 0


def _num_le(v: Any, limit: float) -> bool:
    return is_finite_number(v) and 0 <= v <= limit


def _whole(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and is_finite_number(v) and v >= 0


#: Whole-number counters (besides `checked_gvrs > 0`) every counted drift
#: record must carry: source/target object coverage and drifted objects.
DRIFT_RECORD_COUNTERS = ("checked_source_objects", "checked_target_objects", "transient_objects",
                         "persistent_objects")


def valid_drift_check(drift: Any, slo: dict[str, Any]) -> bool:
    """A drift record that proves coverage: ``checked`` with a positive
    integer ``checked_gvrs``, EVERY coverage/drift counter of
    :data:`DRIFT_RECORD_COUNTERS` a whole number, and the persistent count
    within SLO. A record stripped of its object counters proves nothing."""
    if not (isinstance(drift, dict) and drift.get("checked") is True and _pos_int(drift.get("checked_gvrs"))):
        return False
    if not all(_whole(drift.get(k)) for k in DRIFT_RECORD_COUNTERS):
        return False
    return drift["persistent_objects"] <= slo["max_persistent_drift_objects"]


def _raw_metrics(rec: dict[str, Any]) -> dict[str, Any]:
    mirror = rec.get("mirror") if isinstance(rec.get("mirror"), dict) else {}
    m = mirror.get("metrics")
    return m if isinstance(m, dict) else {}


def _raw_hist(rec: dict[str, Any]) -> Any:
    target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
    return target.get("commit_hist")


def raw_window_problems(rec: dict[str, Any], prev: Optional[dict[str, Any]], slo: dict[str, Any]) -> list[str]:
    """Re-derives a sample's window from the RAW measurements of it and of the
    PREVIOUS ledger record - never from its stored `derived` values: the same
    identity, a later timestamp, every mirror counter present and
    non-decreasing, the mirror WRITE counters strictly advancing, a coherent
    target commit-histogram delta (:func:`commit_window`) with commits > 0
    and its p95 within the active SLO, and no systemd restart in between. A
    sample without such a baseline (the first record, or after a crashed
    probe) cannot count."""
    if not isinstance(prev, dict):
        return ["no_baseline"]
    p: list[str] = []
    if identity_key(prev.get("identity")) != identity_key(rec.get("identity")):
        p.append("baseline_identity")
    if not float(rec["ts"]) > float(prev["ts"]):
        p.append("baseline_clock")
    cur_m, prev_m = _raw_metrics(rec), _raw_metrics(prev)
    if not all(is_finite_number(cur_m.get(n)) and is_finite_number(prev_m.get(n)) for n in MIRROR_COUNTERS):
        p.append("mirror_counters_raw")
    elif any(cur_m[n] < prev_m[n] for n in MIRROR_COUNTERS):
        p.append("mirror_counters_reset")
    elif sum(cur_m[n] for n in MIRROR_WRITE_COUNTERS) <= sum(prev_m[n] for n in MIRROR_WRITE_COUNTERS):
        p.append("mirror_writes_flat")
    commits, p95, cproblem = commit_window(_raw_hist(rec), _raw_hist(prev))
    if cproblem:
        p.append("commit_window_raw")
    elif commits <= 0:
        p.append("target_commits_flat")
    else:
        within, _werr = commit_slo_count(_raw_hist(rec), _raw_hist(prev),
                                         min(slo["max_commit_p95_secs"], SLO_CEILINGS["max_commit_p95_secs"]))
        if within is None or not p95_within_slo(commits, within):
            p.append("commit_p95_raw")
    prev_nr = (prev.get("process") or {}).get("n_restarts") if isinstance(prev.get("process"), dict) else None
    cur_nr = (rec.get("process") or {}).get("n_restarts") if isinstance(rec.get("process"), dict) else None
    if is_finite_number(prev_nr) and is_finite_number(cur_nr) and cur_nr > prev_nr:
        p.append("restarted")
    return p


def pss_voters_problem(pss: Any, endpoints: Any) -> bool:
    """True unless the PSS readings are bound to exactly
    :data:`CONTROL_PLANE_NODES` voters with distinct canonical endpoints
    (:func:`canonical_pss_url`, re-derived here from the ledger)."""
    if not (isinstance(pss, dict) and isinstance(endpoints, dict) and set(pss) == set(endpoints)
            and len(endpoints) == CONTROL_PLANE_NODES):
        return True
    canon = [canonical_pss_url(e) if isinstance(e, str) else None for e in endpoints.values()]
    return any(c is None for c in canon) or len(set(canon)) != CONTROL_PLANE_NODES


def sample_evidence_problems(rec: dict[str, Any], slo: dict[str, Any],
                             prev: Optional[dict[str, Any]] = None) -> list[str]:
    """Why a `healthy` ledger sample still cannot count toward sign-off.

    A sample counts only when it carries COMPLETE, non-null evidence and that
    evidence is re-evaluated here against the report's ACTIVE SLOs (the
    ledger's own `healthy` flag may have been computed under looser SLOs or
    by an older harness): mirror readiness/lag gauges, target identity and
    readiness, mirror RSS, a measured (> 0) WAL size, state free space,
    source-watch progress, target write progress, a measured p95 commit
    latency, the COMBINED PSS of :data:`CONTROL_PLANE_NODES` distinct voters
    within the 384 MiB gate, the sample's :func:`slo_digest` equal to the
    active one, a valid identity, and its window RE-DERIVED from raw ledger
    measurements against `prev` (:func:`raw_window_problems`)."""
    p: list[str] = []
    if identity_key(rec.get("identity")) is None:
        p.append("identity")
    if rec.get("contention_warning") is not None:
        # Guardrail 4: a contention annotation never turns a p95 breach
        # into healthy soak time, whatever the record's own flag says.
        p.append("contention_warning")
    if rec.get("slo_digest") != slo_digest(slo):
        p.append("slo_digest")
    if watchdog_problems(rec.get("watchdog"), True):
        p.append("k3s_watchdog")
    mirror = rec.get("mirror") if isinstance(rec.get("mirror"), dict) else {}
    m = mirror.get("metrics") if isinstance(mirror.get("metrics"), dict) else {}
    if mirror.get("readyz_status") != 200:
        p.append("mirror_readyz")
    if not all(is_finite_number(m.get(n)) for n in MIRROR_COUNTERS + MIRROR_GAUGES):
        p.append("mirror_metrics")
    else:
        if m["rk_shadow_mirror_bootstrap_complete"] != 1:
            p.append("mirror_bootstrap")
        for name, key in (("rk_shadow_mirror_unhealthy_watchers", "max_unhealthy_watchers"),
                          ("rk_shadow_mirror_pending_gvrs", "max_pending_gvrs"),
                          ("rk_shadow_mirror_held_objects", "max_held_objects")):
            if m[name] > slo[key]:
                p.append(name.replace("rk_shadow_mirror_", ""))
        if m["rk_shadow_mirror_active_watchers"] < slo["min_active_watchers"]:
            p.append("active_watchers")
    target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
    tv = target.get("version")
    if not (isinstance(tv, dict) and all(tv.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())):
        p.append("target_identity")
    if target.get("readyz_ok") is not True:
        p.append("target_readyz")
    proc = rec.get("process") if isinstance(rec.get("process"), dict) else {}
    if not (_pos_int(proc.get("rss_bytes")) and proc["rss_bytes"] <= slo["max_rss_bytes"]):
        p.append("rss")
    if proc.get("open_fds") is not None and not _num_le(proc.get("open_fds"), slo["max_open_fds"]):
        p.append("open_fds")
    storage = rec.get("storage") if isinstance(rec.get("storage"), dict) else {}
    if not (_pos_int(storage.get("wal_bytes")) and storage["wal_bytes"] <= slo["max_wal_bytes"]
            and storage.get("wal_source") in WAL_SOURCES):
        p.append("wal")
    if not (is_finite_number(storage.get("state_free_bytes"))
            and storage["state_free_bytes"] >= slo["min_state_free_bytes"]):
        p.append("state_free")
    derived = rec.get("derived") if isinstance(rec.get("derived"), dict) else {}
    if derived.get("restart_detected") is not False:
        p.append("restart_unknown")
    if not _num_le(derived.get("watch_stall_secs"), slo["max_watch_stall_secs"]):
        p.append("watch_stall")
    if not _num_le(derived.get("target_write_stall_secs"), slo["max_target_write_stall_secs"]):
        p.append("target_write_stall")
    if not _pos_int(derived.get("commit_window_writes")):
        p.append("target_writes")
    if not _num_le(derived.get("commit_p95_secs"), min(slo["max_commit_p95_secs"], SLO_CEILINGS["max_commit_p95_secs"])):
        p.append("commit_p95")
    cp = rec.get("control_plane") if isinstance(rec.get("control_plane"), dict) else {}
    pss = cp.get("pss_bytes")
    pss_limit = min(slo["max_control_plane_pss_bytes"], SLO_CEILINGS["max_control_plane_pss_bytes"])
    if not (isinstance(pss, dict) and len(pss) == CONTROL_PLANE_NODES
            and all(_pos_int(v) for v in pss.values())):
        p.append("control_plane_pss")
    elif sum(pss.values()) > pss_limit:
        p.append("control_plane_pss_total")
    if pss_voters_problem(pss, cp.get("pss_endpoints")):
        p.append("control_plane_voters")
    if rec.get("drift") is not None and not valid_drift_check(rec["drift"], slo):
        p.append("drift")
    p += raw_window_problems(rec, prev, slo)
    return p


def build_report(ledger: Ledger, slo: dict[str, Any], now: float, allow_stale: bool = False,
                 watchdog: Any = None) -> dict[str, Any]:
    recs = ledger.records
    target_secs = float(slo["soak_target_days"]) * 86400.0
    max_gap = float(slo["max_snapshot_gap_secs"])
    report: dict[str, Any] = {"schema": REPORT_SCHEMA, "generated": iso(now), "snapshots": len(recs),
                              "malformed_lines": ledger.malformed_lines, "torn_tail": ledger.torn_tail,
                              "soak_target_secs": target_secs, "mirror_contract": MIRROR_CONTRACT_COMMIT}
    reasons: list[str] = []
    if not recs:
        report.update({"verdict": "FAIL", "reasons": ["ledger has no snapshots"]})
        return report
    first, last = float(recs[0]["ts"]), float(recs[-1]["ts"])
    observed = max(last - first, 0.0)
    healthy_secs = 0.0
    unknown_secs = 0.0
    gaps = 0
    clock_breaks = 0
    identity_changes = 0
    skew = float(slo["max_clock_skew_secs"])
    future = [float(r["ts"]) for r in recs if float(r["ts"]) > now + skew]
    streak_start: Optional[float] = None
    #: ledger INDEX where the current streak begins (cadence is counted over
    #: `recs[streak_idx:]` only - never by scanning timestamps).
    streak_idx: Optional[int] = None
    longest = 0.0
    violation_counts: dict[str, int] = {}
    evidence_counts: dict[str, int] = {}
    healthy_count = 0
    qualified: list[bool] = []
    for i, rec in enumerate(recs):
        # A sample counts only when it is bound to a known (source, target)
        # identity pair (see `cluster_identity`) AND carries complete evidence
        # that passes the ACTIVE SLOs, re-derived from raw measurements versus
        # the PREVIOUS record - both decided by `sample_evidence_problems`.
        ok = rec.get("healthy") is True and not rec.get("violations")
        if ok:
            problems = sample_evidence_problems(rec, slo, recs[i - 1] if i > 0 else None)
            for prob in problems:
                evidence_counts[prob] = evidence_counts.get(prob, 0) + 1
            ok = not problems
        qualified.append(ok)
    for i, rec in enumerate(recs):
        ts = float(rec["ts"])
        healthy = qualified[i]
        if healthy:
            healthy_count += 1
        for v in rec.get("violations") or []:
            violation_counts[v.get("slo", "?")] = violation_counts.get(v.get("slo", "?"), 0) + 1
        broken = False
        if i > 0:
            prev_ts = float(recs[i - 1]["ts"])
            gap = ts - prev_ts
            prev_key = identity_key(recs[i - 1].get("identity"))
            prev_healthy = qualified[i - 1]
            if identity_key(rec.get("identity")) != prev_key:
                # Different source or target cluster (or a reused state dir):
                # soak time never carries across the change.
                identity_changes += 1
                broken = True
            if gap <= 0:
                clock_breaks += 1
                broken = True
            elif gap > max_gap:
                gaps += 1
                unknown_secs += gap
                broken = True
            elif prev_healthy and not broken:
                healthy_secs += gap
        if not healthy or broken:
            if streak_start is not None and i > 0:
                longest = max(longest, float(recs[i - 1]["ts"]) - streak_start)
            streak_start = ts if healthy else None
            streak_idx = i if healthy else None
        elif streak_start is None:
            streak_start = ts
            streak_idx = i
    current = (last - streak_start) if streak_start is not None else 0.0
    longest = max(longest, current)

    def series(path: tuple[str, ...]) -> list[float]:
        out = []
        for r in recs:
            cur: Any = r
            for p in path:
                cur = cur.get(p) if isinstance(cur, dict) else None
            if is_finite_number(cur):
                out.append(float(cur))
        return out

    def mx(path: tuple[str, ...]) -> Optional[float]:
        s = series(path)
        return max(s) if s else None

    # reset-aware error delta + restarts
    err_delta = 0.0
    restarts = 0
    prev_err: Optional[float] = None
    for r in recs:
        if (r.get("derived") or {}).get("restart_detected"):
            restarts += 1
        e = ((r.get("mirror") or {}).get("metrics") or {}).get("rk_shadow_mirror_errors_total")
        if is_finite_number(e):
            err_delta += (e - prev_err) if prev_err is not None and e >= prev_err else (0.0 if prev_err is None else e)
            prev_err = float(e)
    # drift verify cadence: ONLY over the qualifying record suffix after the
    # last break / identity change / clock regression (by ledger index; a
    # prior identity's checks dated inside this streak never count).
    interval = float(slo["drift_verify_max_interval_secs"])
    suffix = recs[streak_idx:] if streak_idx is not None else []
    in_streak = [float(r["ts"]) for r in suffix if valid_drift_check(r.get("drift"), slo)]
    if interval <= 0:
        # Sign-off REQUIRES drift coverage: a disabled cadence can never pass.
        drift_ok = False
        drift_detail = "drift_verify_max_interval_secs=0 disables drift coverage: sign-off requires it"
    elif streak_start is None or not in_streak:
        drift_ok = False
        drift_detail = "no complete drift verification (checked_gvrs > 0) inside the current healthy streak"
    else:
        points = [streak_start] + in_streak + [last]
        worst = max(b - a for a, b in zip(points, points[1:]))
        drift_ok = worst <= interval
        drift_detail = f"{len(in_streak)} verify runs, max spacing {worst:.0f}s (limit {interval:.0f}s)"
    node_pss: list[int] = []
    total_pss: list[int] = []
    for r in recs:
        pss = (r.get("control_plane") or {}).get("pss_bytes") if isinstance(r.get("control_plane"), dict) else None
        if isinstance(pss, dict):
            node_pss += [v for v in pss.values() if _pos_int(v)]
            if len(pss) == CONTROL_PLANE_NODES and all(_pos_int(v) for v in pss.values()):
                total_pss.append(sum(pss.values()))
    stale_secs = now - last
    stale = stale_secs > max_gap
    report.update({
        "first_snapshot": iso(first),
        "last_snapshot": iso(last),
        "observed_secs": observed,
        "healthy_snapshots": healthy_count,
        "healthy_secs": healthy_secs,
        "unknown_gap_secs": unknown_secs,
        "monitoring_gaps": gaps,
        "clock_regressions": clock_breaks,
        "identity_changes": identity_changes,
        "current_identity": (json.loads(identity_key(recs[-1].get("identity")) or "null")),
        "future_samples": len(future),
        "uptime_pct": round(100.0 * healthy_secs / observed, 4) if observed > 0 else 0.0,
        "current_healthy_streak_secs": current,
        "current_healthy_streak_start": iso(streak_start) if streak_start is not None else None,
        "longest_healthy_streak_secs": longest,
        "soak_progress_pct": round(min(100.0, 100.0 * current / target_secs), 4) if target_secs else 100.0,
        "last_sample_age_secs": stale_secs,
        "stale": stale,
        "drift": {
            "max_persistent_objects": mx(("drift", "persistent_objects")),
            "max_transient_objects": mx(("drift", "transient_objects")),
            "verify_runs": len([r for r in recs if valid_drift_check(r.get("drift"), slo)]),
            "verify_runs_in_streak": len(in_streak),
            "cadence_ok": drift_ok,
            "cadence_detail": drift_detail,
        },
        "lag": {
            "max_watch_stall_secs": mx(("derived", "watch_stall_secs")),
            "max_pending_gvrs": mx(("mirror", "metrics", "rk_shadow_mirror_pending_gvrs")),
            "max_held_objects": mx(("mirror", "metrics", "rk_shadow_mirror_held_objects")),
            "max_unhealthy_watchers": mx(("mirror", "metrics", "rk_shadow_mirror_unhealthy_watchers")),
        },
        "errors": {
            "errors_total_delta": err_delta,
            "max_errors_per_hour": mx(("derived", "errors_per_hour")),
            "restarts": restarts,
        },
        "resources": {
            "rss_first_bytes": (series(("process", "rss_bytes")) or [None])[0],
            "rss_max_bytes": mx(("process", "rss_bytes")),
            "rss_last_bytes": (series(("process", "rss_bytes")) or [None])[-1],
            "max_open_fds": mx(("process", "open_fds")),
            "wal_max_bytes": mx(("storage", "wal_bytes")),
            "target_storage_db_max_bytes": mx(("target", "storage", "apiserver_storage_db_total_size_in_bytes")),
        },
        "violation_counts": violation_counts,
        "evidence_rejections": evidence_counts,
        # Guardrail 4: contention is surfaced, never subtracted from failures
        "contention": {
            "samples_with_warning": sum(1 for r in recs if r.get("contention_warning") is not None),
            "commit_p95_violations": violation_counts.get("commit_p95", 0),
            "latest_warning": next((r["contention_warning"] for r in reversed(recs)
                                    if r.get("contention_warning") is not None), None),
        },
        "control_plane": {
            "max_commit_p95_secs": mx(("derived", "commit_p95_secs")),
            "max_target_write_stall_secs": mx(("derived", "target_write_stall_secs")),
            "max_node_pss_bytes": max(node_pss, default=None),
            "max_combined_pss_bytes": max(total_pss, default=None),
            "combined_pss_limit_bytes": min(slo["max_control_plane_pss_bytes"],
                                            SLO_CEILINGS["max_control_plane_pss_bytes"]),
        },
    })
    last_healthy = recs[-1].get("healthy") is True and not recs[-1].get("violations")
    if not last_healthy:
        reasons.append("latest snapshot is unhealthy: " + ", ".join(v.get("slo", "?") for v in recs[-1].get("violations") or []))
    elif not qualified[-1]:
        # Includes a missing/corrupt latest identity: that is a FAIL, never
        # "IN_PROGRESS" with a silently reset streak.
        reasons.append("latest snapshot lacks sign-off evidence under the active SLOs: "
                       + ", ".join(sample_evidence_problems(recs[-1], slo, recs[-2] if len(recs) > 1 else None)))
    if interval <= 0:
        reasons.append(drift_detail)
    # K3s-health kill switch: a trip recorded in ANY sample, or present on
    # any voter host now (verified at report time), is a FAIL - never PASS.
    ledger_trips = [r for r in recs if isinstance(r.get("watchdog"), dict) and r["watchdog"].get("tripped")]
    if ledger_trips:
        reasons.append(f"{len(ledger_trips)} sample(s) recorded a TRIPPED K3s-health kill switch (first at "
                       f"{iso(float(ledger_trips[0]['ts']))}): {watchdog_problems(ledger_trips[0]['watchdog'], False)[0]}")
    report["watchdog"] = watchdog
    for problem in watchdog_problems(watchdog, False):
        reasons.append(f"K3s watchdog at report time: {problem}")
    if ledger.malformed_lines:
        reasons.append(f"{ledger.malformed_lines} malformed ledger lines")
    if stale and not allow_stale:
        reasons.append(f"last sample is {stale_secs:.0f}s old (> {max_gap:.0f}s): monitoring stopped")
    if future:
        reasons.append(f"{len(future)} ledger samples are dated after now + {skew:g}s clock-skew tolerance "
                       f"(latest {iso(max(future))}): untrustworthy timestamps")
    if reasons:
        verdict = "FAIL"
    elif current >= target_secs and drift_ok:
        verdict = "PASS"
    else:
        verdict = "IN_PROGRESS"
        if current >= target_secs and not drift_ok:
            reasons.append(drift_detail)
        else:
            reasons.append(f"healthy streak {current / 86400:.2f}d of {target_secs / 86400:.2f}d")
    report["verdict"] = verdict
    report["reasons"] = reasons
    return report


RC_GATE = "shadow-soak"
RC_BINARIES = ("rustkube-server-single", "rk-shadow-mirror")


def _rc_hook() -> Any:
    import importlib.util
    hp = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "release-candidate", "hook.py")
    spec = importlib.util.spec_from_file_location("rk_rc_hook", hp)
    if spec is None or spec.loader is None:
        raise SoakError(f"cannot load RC hook at {hp}", EXIT_FAIL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rc_pin(ns: argparse.Namespace) -> Optional[dict[str, Any]]:
    """Verify the soak's staged binaries against the RC manifest before any report is built."""
    if (ns.rc is None) != (ns.rc_bin_dir is None):
        raise SoakError("--rc and --rc-bin-dir go together", EXIT_USAGE)
    if len(ns.harness_override) > 1:
        raise SoakError("--harness-override given more than once: declare the mirror once", EXIT_USAGE)
    spec = ns.harness_override[0] if ns.harness_override else None
    if ns.rc is None:
        if spec:
            raise SoakError("--harness-override needs --rc", EXIT_USAGE)
        return None
    try:
        hook = _rc_hook()
        overrides = hook.harness_override(RC_GATE, spec, ns.rc_bin_dir) if spec else {}
        info = hook.verify_rc(ns.rc, ns.rc_bin_dir, [b for b in RC_BINARIES if b not in overrides])
    except Exception as exc:  # noqa: BLE001 - any RC failure refuses the sign-off
        raise SoakError(f"RC manifest verification failed: {exc}", EXIT_FAIL) from None
    pin = {k: info[k] for k in ("rc_id", "commit", "manifest_sha256", "verified_binaries")}
    if overrides:
        pin["harness_overrides"] = overrides
    return pin


def _rc_record(ns: argparse.Namespace, env: Env, pin: Optional[dict[str, Any]], report: dict[str, Any]) -> int:
    """Append a final verdict to the RC results; 0 on success (or nothing to record)."""
    if pin is None or report["verdict"] not in ("PASS", "FAIL"):
        if pin is not None:
            env.log(f"{report['verdict']}: not recorded against {pin['rc_id']} (only final verdicts are)")
        return 0
    try:
        _rc_hook().record_rc(ns.rc, RC_GATE, report["verdict"], ns.report_out or _ledger_path(ns),
                             counts_for_gate=report["verdict"] == "PASS",
                             verified_binaries=pin["verified_binaries"],
                             notes="binaries verified at sign-off time against the units' bin dir",
                             harness_overrides=pin.get("harness_overrides"))
    except Exception as exc:  # noqa: BLE001
        env.log(f"error: RC result not recorded against {pin['rc_id']}: {exc}")
        return EXIT_FAIL
    return 0


def cmd_soak_report(ns: argparse.Namespace, env: Env) -> int:
    slo = merge_slo(DEFAULT_SLO, ns.slo_config, ns.slo)
    path = _ledger_path(ns)
    if not os.path.exists(path):
        raise SoakError(f"ledger {path} does not exist", EXIT_FAIL)
    pin = _rc_pin(ns)
    report = build_report(read_ledger(path), slo, env.now(), ns.allow_stale,
                          watchdog_evidence(env, ns, require_fresh=False))
    if pin is not None:
        report["rc"] = pin
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    # ONE definitive commit point, with termination signals deferred across
    # all of it: temp write + fsync -> (a signal pending HERE aborts: nothing
    # published, FAIL) -> os.replace -> directory fsync -> verdict emitted AND
    # flushed -> signals that arrived after the replace consumed. A run either
    # prints FAIL with nothing (new) published, or publishes, prints that same
    # verdict and exits with ITS code - never a -15 with an empty stdout after
    # a PASS reached the disk.
    late: list[int] = []
    with signals_deferred():
        if ns.report_out:
            try:
                publish_atomic(ns.report_out, text)
            except OSError as exc:
                # The published file and the exit status must never disagree: an
                # unpublished (or retracted) report is a FAIL.
                report["verdict"] = "FAIL"
                report["reasons"] = list(report.get("reasons") or []) + [f"cannot publish {ns.report_out}: {exc}"]
                report["report_out_error"] = str(exc)
                env.out(json.dumps(report, indent=2, sort_keys=True) + "\n")
                env.log(f"error: report not published to {ns.report_out}: {exc}")
                env.flush_out()
                return EXIT_FAIL
        env.out(text)
        env.flush_out()
        if ns.report_out:
            late = consume_deferred_signals()
    if late:
        env.log(f"termination signal(s) {late} arrived after {ns.report_out} was committed; "
                f"exiting with the published {report['verdict']} verdict")
    if _rc_record(ns, env, pin, report):
        return EXIT_FAIL
    return {"PASS": EXIT_OK, "IN_PROGRESS": EXIT_IN_PROGRESS}.get(report["verdict"], EXIT_FAIL)


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------


def find_mirror_writers(env: Env) -> tuple[list[dict[str, Any]], list[str]]:
    """Running `rk-shadow-mirror` processes in a mutating mode (anything but
    `verify` / `--verify` / `--help`), plus visibility errors.

    Only a PID that vanished mid-scan (ENOENT/ESRCH/ENOTDIR) is skipped; a
    failed `/proc` enumeration or an unreadable `/proc/<pid>/cmdline`
    (EACCES/EPERM/anything else) is returned as an error, so the caller can
    never certify "zero writers" from incomplete visibility."""
    found: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        pids = [p for p in os.listdir(env.proc_root) if p.isdigit()]
    except OSError as exc:
        return found, [f"cannot enumerate {env.proc_root}: {exc}"]
    for pid in pids:
        try:
            with open(os.path.join(env.proc_root, pid, "cmdline"), "rb") as fh:
                argv = [a.decode("utf-8", "replace") for a in fh.read().split(b"\0") if a]
        except OSError as exc:
            if exc.errno in VANISHED_PID_ERRNOS:
                continue
            errors.append(f"{env.proc_root}/{pid}/cmdline unreadable: {exc}")
            continue
        if not argv or os.path.basename(argv[0]) != MIRROR_BIN_NAME:
            continue
        rest = argv[1:]
        if (rest[:1] == ["verify"]) or "--verify" in rest or any(a in ("-h", "--help", "help") for a in rest[:1]):
            continue
        found.append({"pid": int(pid), "argv": argv})
    return found, errors


def target_fingerprint(tgt: ReadOnlyKubectl, paths: Iterable[str]) -> tuple[Optional[str], str]:
    """Fingerprint of the target collections, or ``(None, reason)``.

    Every LIST must succeed with HTTP exactly 200 (:meth:`ReadOnlyKubectl.get_raw`:
    a 206/204/3xx/4xx/5xx or an unobserved status fails closed; an absent
    collection proves nothing), be complete (no `metadata.continue`) and carry a collection
    ``metadata.resourceVersion``, which is hashed too: a create+delete inside
    the quiet window leaves the item set unchanged but advances it."""
    h = hashlib.sha256()
    count = 0
    for path in paths:
        ok, doc = tgt.get_raw_json(path)
        if not ok or not isinstance(doc, dict):
            return None, f"{path}: LIST failed: {str(doc)[:200]}"
        items = doc.get("items")
        if not isinstance(items, list):
            return None, f"{path}: LIST response has no items list"
        md = doc.get("metadata")
        if not isinstance(md, dict):
            return None, f"{path}: LIST response has no collection metadata.resourceVersion"
        crv = md.get("resourceVersion")
        if not isinstance(crv, str) or not crv:
            return None, f"{path}: LIST response has no collection metadata.resourceVersion"
        nxt = md["continue"] if "continue" in md else ""
        if not isinstance(nxt, str):
            return None, f"{path}: LIST response has malformed metadata.continue {nxt!r:.80}"
        if nxt:
            return None, f"{path}: LIST response is a truncated page (metadata.continue set)"
        if "remainingItemCount" in md:
            rem = md["remainingItemCount"]
            if not isinstance(rem, int) or isinstance(rem, bool) or rem != 0:
                return None, f"{path}: LIST response has invalid metadata.remainingItemCount {rem!r:.80}"
        h.update(f"{path}|collection-rv|{crv}\n".encode())
        for item in items:
            if not isinstance(item, dict):
                return None, f"{path}: non-object item in LIST response"
            md = item.get("metadata") or {}
            h.update(f"{path}|{md.get('namespace', '')}|{md.get('name', '')}|{md.get('uid', '')}|"
                     f"{md.get('resourceVersion', '')}\n".encode())
            count += 1
    return h.hexdigest(), f"{count} objects"


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_excl(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def default_unit_dirs(scope: str) -> list[str]:
    """systemd unit search path (highest precedence first) for `scope`."""
    if scope != "user":
        return list(SYSTEM_UNIT_DIRS)
    home = os.path.expanduser("~")
    cfg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    data = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    dirs = [os.path.join(cfg, "systemd", "user"), "/etc/systemd/user"]
    if os.environ.get("XDG_RUNTIME_DIR"):
        dirs.append(os.path.join(os.environ["XDG_RUNTIME_DIR"], "systemd", "user"))
    return dirs + [os.path.join(data, "systemd", "user"), "/usr/local/lib/systemd/user", "/usr/lib/systemd/user"]


def _parse_unit_file(text: str) -> dict[str, dict[str, list[str]]]:
    """Minimal systemd unit parser: ``{section: {key: [values...]}}`` with
    backslash line continuations joined and comment lines skipped."""
    out: dict[str, dict[str, list[str]]] = {}
    section = ""
    buf = ""
    for raw in text.splitlines():
        if not buf and raw.lstrip().startswith(("#", ";")):
            continue
        line = buf + (raw.strip() if buf else raw.rstrip())
        if line.endswith("\\"):
            buf = line[:-1] + " "
            continue
        buf = ""
        line = line.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            out.setdefault(section, {})
            continue
        key, sep, value = line.partition("=")
        if sep:
            out.setdefault(section, {}).setdefault(key.strip(), []).append(value.strip())
    return out


class AuthenticatedUnit(NamedTuple):
    """A unit file :func:`authenticate_shadow_unit` proved to be ours."""

    #: canonical path of the authenticated unit file
    path: str
    detail: str
    #: its single `ExecStart=` argv (specifiers/escapes decoded)
    argv: list[str]


def _trusted_owner(st: os.stat_result) -> bool:
    return st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022


def _read_pinned_unit(dfd: int, directory: str, unit: str) -> str:
    """Reads `unit` relative to the PINNED directory fd `dfd`: opened
    ``O_NOFOLLOW`` (a symlink - e.g. an alias of ``k3s.service`` - is refused,
    whatever its basename), `fstat` of THAT fd (regular file, owned by root or
    this euid, not group/world-writable) and the bytes read from THAT fd -
    the checked inode is the authenticated content, no path re-resolution."""
    path = os.path.join(directory, unit)
    dst = os.fstat(dfd)
    if not _trusted_owner(dst):
        raise SoakError(f"cannot authenticate {unit}: unit directory {directory} is not owned by root/euid or is "
                        "group/world-writable; refusing")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(unit, flags, dir_fd=dfd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SoakError(f"cannot authenticate {unit}: {path} is a symlink (an alias of another unit?); "
                            "refusing") from None
        raise SoakError(f"cannot authenticate {unit}: cannot open {path}: {exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SoakError(f"cannot authenticate {unit}: {path} is not a regular file; refusing")
        if st.st_uid not in (0, os.geteuid()):
            raise SoakError(f"cannot authenticate {unit}: {path} is owned by uid {st.st_uid}, not root/euid; refusing")
        if st.st_mode & 0o022:
            raise SoakError(f"cannot authenticate {unit}: {path} is group/world-writable; refusing")
        chunks: list[bytes] = []
        size = 0
        while size <= MIB:
            chunk = os.read(fd, 64 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > MIB:
            raise SoakError(f"cannot authenticate {unit}: {path} is larger than {MIB} bytes; refusing")
        return b"".join(chunks).decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SoakError(f"cannot authenticate {unit}: cannot read {path}: {exc}") from None
    finally:
        os.close(fd)


def read_unit_file_pinned(dirs: list[str], unit: str) -> tuple[str, str]:
    """``(path, text)`` of the highest-precedence `unit` file on the systemd
    search path `dirs`, read through :func:`_read_pinned_unit`."""
    o_dir = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    for directory in dirs:
        try:
            dfd = os.open(directory, o_dir)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise SoakError(f"cannot authenticate {unit}: cannot open unit directory {directory}: {exc}") from None
        try:
            try:
                os.lstat(unit, dir_fd=dfd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise SoakError(f"cannot authenticate {unit}: cannot stat {unit} in {directory}: {exc}") from None
            return os.path.join(directory, unit), _read_pinned_unit(dfd, directory, unit)
        finally:
            os.close(dfd)
    raise SoakError(f"cannot authenticate {unit}: no unit file in {dirs}; refusing to stop an unverified unit")


def authenticate_shadow_unit(env: Env, scope: str, unit: str) -> AuthenticatedUnit:
    """Proves from the LOCAL unit file - no `systemctl`, no cluster - that
    `unit` is a shadow-soak mirror unit before rollback may stop/disable it:
    the name matches :data:`MIRROR_STOP_UNIT_NAME`; the first unit file found on
    the systemd search path is read through a pinned directory fd with
    ``O_NOFOLLOW`` and `fstat`-checked on the opened fd
    (:func:`read_unit_file_pinned`: a regular, root/euid-owned, not
    group/world-writable file, never a symlink alias of e.g. ``k3s.service``);
    it starts with :data:`UNIT_HEADER`, carries exactly one
    ``X-RkShadowSoakManaged=rk-shadow-soak.unit/v1`` in ``[Unit]``, and its
    single ``ExecStart=`` is ``<python> .../shadow_soak.py start-verified ...
    --mirror-bin <dir>/rk-shadow-mirror`` (:func:`validate_mirror_bin_name`).
    Returns the :class:`AuthenticatedUnit`; raises :class:`SoakError` (exit 2)
    otherwise - `k3s.service` or any other unit is NEVER stopped."""
    if not (MIRROR_STOP_UNIT_NAME.match(unit) and KILL_SWITCH_UNIT.match(unit)):
        raise SoakError(f"refusing to touch unit {unit!r}: rollback only stops rk-shadow-mirror units "
                        f"({MIRROR_STOP_UNIT_NAME.pattern}); never k3s.service or any other unit")
    dirs = (env.unit_dirs or default_unit_dirs)(scope)
    found, text = read_unit_file_pinned(dirs, unit)
    real = os.path.realpath(found)
    problems = []
    if text.split("\n", 1)[0] != UNIT_HEADER:
        problems.append("missing render-unit header")
    parsed = _parse_unit_file(text)
    marker = (parsed.get("Unit") or {}).get(SHADOW_UNIT_MARKER_KEY, [])
    if marker != [SHADOW_UNIT_MARKER_VALUE]:
        problems.append(f"[Unit] {SHADOW_UNIT_MARKER_KEY}={marker!r}, need [{SHADOW_UNIT_MARKER_VALUE!r}]")
    execs = (parsed.get("Service") or {}).get("ExecStart", [])
    argv: list[str] = []
    if len(execs) != 1 or not execs[0] or execs[0][0] in "-@+!:":
        problems.append(f"need exactly one plain ExecStart=, got {len(execs)}")
    else:
        try:
            argv = [a.replace("%%", "%").replace("$$", "$") for a in shlex.split(execs[0])]
        except ValueError as exc:
            problems.append(f"unparseable ExecStart: {exc}")
    if argv:
        mirror_bin = argv[argv.index("--mirror-bin") + 1] if "--mirror-bin" in argv[:-1] else ""
        if len(argv) < 3 or os.path.basename(argv[1]) != "shadow_soak.py" or argv[2] != "start-verified":
            problems.append("ExecStart is not `shadow_soak.py start-verified`")
        elif validate_mirror_bin_name(mirror_bin):
            problems.append(f"ExecStart {validate_mirror_bin_name(mirror_bin)}")
    if problems:
        raise SoakError(f"cannot authenticate {unit} ({real}) as a shadow-soak mirror unit: "
                        + "; ".join(problems) + "; refusing to stop or disable it")
    return AuthenticatedUnit(real, f"{real}: render-unit header, {SHADOW_UNIT_MARKER_KEY}, ExecStart start-verified "
                                   f"({argv[1]})", argv)


#: What `rollback` reads from systemd about the RUNNING unit before stopping it.
LOADED_UNIT_PROPS = ("Id", "FragmentPath", "DropInPaths", "NeedDaemonReload", "ExecStart")
#: One `systemctl show -p ExecStart` command (`ExecStatusInfo`).
_SHOW_EXEC = re.compile(r"\{ path=(?P<path>.*?) ; argv\[\]=(?P<argv>.*?) ; ignore_errors=(?:yes|no) ; .*\}")


def loaded_unit_problems(props: dict[str, str], unit: str, auth: AuthenticatedUnit) -> list[str]:
    """Why what systemd has LOADED for `unit` is not exactly the authenticated
    file: another `Id` (alias), another `FragmentPath`, ANY drop-in
    (`DropInPaths` can override `ExecStart=`/`User=` while `Id` and
    `FragmentPath` still match), an edited-but-not-reloaded file
    (`NeedDaemonReload` != `no`: systemd still runs the OLD content) or an
    `ExecStart` that is not the single authenticated command."""
    problems = []
    if props["Id"] != unit:
        problems.append(f"Id={props['Id']!r}")
    frag = props["FragmentPath"]
    if not frag or os.path.realpath(frag) != auth.path:
        problems.append(f"FragmentPath={frag!r} is not {auth.path}")
    if props["DropInPaths"].strip():
        problems.append(f"DropInPaths={props['DropInPaths']!r} (drop-ins can change what runs)")
    if props["NeedDaemonReload"] != "no":
        problems.append(f"NeedDaemonReload={props['NeedDaemonReload']!r} (systemd runs content other than the file)")
    entries = props["ExecStart"].split("\n")
    m = _SHOW_EXEC.fullmatch(entries[0].strip()) if len(entries) == 1 else None
    # `%%` is resolved when systemd loads the unit; `$$` stays until exec.
    want = {" ".join(auth.argv), " ".join(a.replace("$", "$$") for a in auth.argv)}
    if m is None:
        problems.append(f"ExecStart is not exactly one command: {props['ExecStart'][:300]!r}")
    elif m.group("argv") not in want or m.group("path") not in (auth.argv[0], auth.argv[0].replace("$", "$$")):
        problems.append(f"loaded ExecStart {m.group('argv')[:300]!r} != authenticated {' '.join(auth.argv)[:300]!r}")
    return problems


def confirm_loaded_unit(env: Env, scope: str, unit: str, auth: AuthenticatedUnit) -> None:
    """After :func:`authenticate_shadow_unit` (and only then): establishes
    what systemd is actually RUNNING for `unit` (:func:`loaded_unit_problems`)
    before it is stopped or disabled."""
    props, perr = systemd_show(env, scope, unit, LOADED_UNIT_PROPS)
    if props is None:
        raise SoakError(f"cannot confirm the loaded {unit}: {perr}; not stopping an unconfirmed unit", EXIT_FAIL)
    problems = loaded_unit_problems(props, unit, auth)
    if problems:
        raise SoakError(f"systemd's loaded {unit} is not the authenticated {auth.path}: "
                        + "; ".join(problems) + "; refusing to stop it")


@contextlib.contextmanager
def signals_deferred() -> Any:
    """Blocks SIGTERM/SIGINT/SIGHUP/SIGQUIT (also for children, e.g. the
    `systemctl stop` they would otherwise kill) so the mirror stop and every
    publication always complete; pending signals are delivered when the
    block ends (nesting restores the outer mask)."""
    sigs = set(DEFERRED_SIGNALS)
    if not hasattr(signal, "pthread_sigmask"):
        yield
        return
    old = signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def collect_forensics(ns: argparse.Namespace, env: Env, fdir: str, steps: list[Check]) -> dict[str, Any]:
    """Ledger, journal, target WAL copy and sha256 manifest into `fdir`
    (runs only AFTER the mirror was stopped; may raise OSError)."""
    ledger_path = ns.ledger_out or os.path.join(ns.state_dir, "soak-ledger.jsonl")
    if os.path.isfile(ledger_path):
        dst = os.path.join(fdir, "soak-ledger.jsonl")
        shutil.copy2(ledger_path, dst)
        steps.append(Check("ledger_preserved", _sha256_file(dst) == _sha256_file(ledger_path), dst))
    else:
        steps.append(Check("ledger_preserved", False, f"{ledger_path} missing"))
    jargv = ["journalctl", "--no-pager", "-n", "20000", "-o", "short-iso"]
    jargv += (["--user-unit", ns.mirror_unit] if ns.systemd_scope == "user" else ["-u", ns.mirror_unit])
    rc, out, err = env.run(jargv, 120.0)
    _write_excl(os.path.join(fdir, "journal.txt"), (out if rc == 0 else f"# journalctl exit {rc}: {err}").encode())
    if ns.target_wal_dir and not ns.skip_wal_copy:
        if not os.path.isdir(ns.target_wal_dir):
            steps.append(Check("wal_snapshot", False, f"{ns.target_wal_dir} missing"))
        else:
            need, serr = dir_size(ns.target_wal_dir)
            free = env.disk_usage(fdir).free
            if need is None:
                steps.append(Check("wal_snapshot", False, f"{serr}; not copied"))
            elif need <= 0 or not has_wal_bytes(ns.target_wal_dir):
                # An empty configured WAL dir is a wrong/unpopulated path: a
                # 0-byte copy is never a certified forensic backup.
                steps.append(Check("wal_snapshot", False,
                                   f"{ns.target_wal_dir} holds no WAL bytes ({need} bytes, no non-empty canonical "
                                   "seg-NNNN.wal segment): refusing an empty WAL backup"))
            elif free < need * 1.1 + 64 * MIB:
                steps.append(Check("wal_snapshot", False, f"need {need} bytes (+10%), only {free} free; not copied"))
            else:
                wal_copy = os.path.join(fdir, "target-wal")
                try:
                    shutil.copytree(ns.target_wal_dir, wal_copy, symlinks=True)
                except (shutil.Error, OSError) as exc:
                    steps.append(Check("wal_snapshot", False, f"WAL copy incomplete: {str(exc)[:300]}"))
                else:
                    copied, cerr = dir_size(wal_copy)
                    if copied is None or copied <= 0 or not has_wal_bytes(wal_copy):
                        steps.append(Check("wal_snapshot", False, "WAL copy holds no non-empty canonical "
                                                                  f"seg-NNNN.wal segment ({copied!r} {cerr})"))
                    else:
                        steps.append(Check("wal_snapshot", True,
                                           f"{copied} bytes copied after the mirror stopped (crash-consistent; "
                                           "stop the target first for a byte-exact image)"))
    manifest: dict[str, Any] = {}
    for root, _dirs, files in os.walk(fdir):
        for f in sorted(files):
            p = os.path.join(root, f)
            manifest[os.path.relpath(p, fdir)] = {"sha256": _sha256_file(p), "bytes": os.path.getsize(p)}
    return manifest


def evidence_dir_problem(state_dir: str) -> str:
    """Why `--state-dir` cannot hold forensic evidence ("" when it can).
    Checked only AFTER the mirror was stopped: lost evidence storage must
    never prevent an emergency stop."""
    if not os.path.isdir(state_dir):
        return f"--state-dir {state_dir} does not exist"
    if not os.access(state_dir, os.W_OK | os.X_OK):
        return f"--state-dir {state_dir} is not writable"
    return ""


def cmd_rollback(ns: argparse.Namespace, env: Env) -> int:
    """Stop FIRST, prove zero writers, then preserve forensics.

    Order (each step is load-bearing): with SIGTERM/SIGINT/SIGHUP/SIGQUIT
    deferred from the very start (:func:`signals_deferred`): (1) authenticate
    the local unit file (:func:`authenticate_shadow_unit`) - no `systemctl`
    runs for an unauthenticated unit; (2) prove what systemd RUNS
    (:func:`confirm_loaded_unit`: Id, FragmentPath, no drop-ins, no pending
    daemon-reload, the authenticated ExecStart); (3) `systemctl stop`
    (+`disable`) - unconditionally, BEFORE any state/evidence-dir check,
    scrape or forensic I/O, so a lost evidence directory, an interrupt, a
    crash or a full disk can never leave the mirror writing; (4) prove zero
    writers + target identity + quiescence; (5) only then evidence storage
    and best-effort forensics (a failure there is a failed step, never a
    skipped stop), published through :func:`publish_atomic`."""
    _require(ns, "target_kubeconfig", "state_dir", "mirror_unit")
    _validate_unit_name(ns.mirror_unit, ".service")
    _, readyz_url = _status_urls(ns)
    stamp = _dt.datetime.fromtimestamp(env.now(), tz=_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    fdir = os.path.join(ns.state_dir, "forensics", f"rollback-{stamp}")
    sysctl = _systemctl(ns.systemd_scope)
    plan = [
        "defer SIGTERM/SIGINT/SIGHUP/SIGQUIT until the unit is stopped",
        f"authenticate the local {ns.mirror_unit} unit file (O_NOFOLLOW, fstat, render-unit provenance) - "
        "no systemctl before this",
        "confirm systemd runs exactly that file: Id, FragmentPath, no DropInPaths, NeedDaemonReload=no, ExecStart",
        " ".join(sysctl + ["stop", ns.mirror_unit]) + " (first; even when the evidence directory is gone)",
        *([" ".join(sysctl + ["disable", ns.mirror_unit])] if ns.disable else []),
        "verify unit inactive, no mutating rk-shadow-mirror process, status port closed",
        "re-verify live target endpoint and anchor namespace UIDs against preflight identity pin",
        f"verify target quiescent over {ns.quiesce_secs:g}s (read-only object fingerprint)",
        f"preserve ledger, journal{'' if ns.skip_wal_copy or not ns.target_wal_dir else ', target WAL'} in {fdir}",
        "the source cluster is never contacted",
    ]
    if ns.dry_run:
        auth = authenticate_shadow_unit(env, ns.systemd_scope, ns.mirror_unit)
        env.out(json.dumps({"schema": ROLLBACK_SCHEMA, "dry_run": True, "unit_authenticated": auth.detail,
                            "plan": plan}, indent=2) + "\n")
        return EXIT_OK
    steps: list[Check] = []
    # 1. stop FIRST: signals deferred BEFORE the local authentication and the
    # first `systemctl` call; nothing - no state-dir check, no scrape, no
    # mkdir, no write - precedes the stop.
    with signals_deferred():
        auth = authenticate_shadow_unit(env, ns.systemd_scope, ns.mirror_unit)
        confirm_loaded_unit(env, ns.systemd_scope, ns.mirror_unit, auth)
        steps.append(Check("unit_authenticated", True, auth.detail))
        rc, out, err = env.run(sysctl + ["stop", ns.mirror_unit], 120.0)
        steps.append(Check("systemctl_stop", rc == 0, (err or out).strip()[:300]))
        if ns.disable:
            rc, out, err = env.run(sysctl + ["disable", ns.mirror_unit], 60.0)
            steps.append(Check("systemctl_disable", rc == 0, (err or out).strip()[:300]))
    # 2. no writers left
    props, perr = systemd_show(env, ns.systemd_scope, ns.mirror_unit, ("ActiveState", "MainPID"))
    props = props or {}
    inactive = props.get("ActiveState") in ("inactive", "failed") and props.get("MainPID", "0") in ("0", "")
    steps.append(Check("unit_inactive", inactive, perr or json.dumps(props, sort_keys=True)))
    writers, proc_errors = find_mirror_writers(env)
    steps.append(Check("no_mirror_writer_processes", not writers and not proc_errors,
                       json.dumps({"writers": writers, "visibility_errors": proc_errors})[:800]))
    host, port = url_hostport(readyz_url)
    port_open = env.tcp_open(host, port, 2.0)
    steps.append(Check("status_port_closed", not port_open, f"{host}:{port} {'open' if port_open else 'closed'}"))
    # 3. target identity re-verification + quiescence (read-only GETs via the TARGET kubeconfig only)
    tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
    pin, pin_err = read_identity_pin(ns.state_dir)
    t_id, t_err = cluster_identity(tgt)
    if pin is None:
        id_ok, id_detail = False, pin_err
    elif t_id is None:
        id_ok, id_detail = False, f"live target identity unreadable: {t_err}"
    else:
        pinned_tgt = pin["target"]
        id_ok = (t_id == pinned_tgt)
        id_detail = (
            f"live target identity matches preflight pin ({t_id['endpoint']})"
            if id_ok else
            f"live target identity {json.dumps(t_id, sort_keys=True)} != pinned target "
            f"{json.dumps(pinned_tgt, sort_keys=True)}; refusing to certify quiescence"
        )
    steps.append(Check("target_identity_match", id_ok, id_detail))
    if not id_ok:
        steps.append(Check("target_quiescent", False,
                           "skipped: live target identity did not match preflight pin"))
    else:
        paths = ns.quiesce_path or list(DEFAULT_QUIESCE_PATHS)
        fp1, d1 = target_fingerprint(tgt, paths)
        env.sleep(ns.quiesce_secs)
        fp2, d2 = target_fingerprint(tgt, paths)
        quiet = fp1 is not None and fp1 == fp2
        steps.append(Check("target_quiescent", quiet,
                           f"fingerprint {'unchanged' if quiet else 'changed or unreadable'} ({d1}; {d2})"))
    # 4. evidence storage + forensics: only now, AFTER the stop; failures are failed steps
    manifest: dict[str, Any] = {}
    bundle = False
    storage_problem = evidence_dir_problem(ns.state_dir)
    if storage_problem:
        steps.append(Check("evidence_storage", False,
                           f"{storage_problem}: mirror already stopped; forensics NOT preserved"))
    else:
        try:
            os.makedirs(os.path.join(ns.state_dir, "forensics"), mode=0o700, exist_ok=True)
            os.mkdir(fdir, 0o700)  # never reuse/overwrite an existing bundle
            bundle = True
        except FileExistsError:
            steps.append(Check("forensics_bundle", False, f"forensic bundle {fdir} already exists; refusing to overwrite"))
        except OSError as exc:
            steps.append(Check("forensics_bundle", False, f"cannot create {fdir}: {exc}"))
    if bundle:
        try:
            manifest = collect_forensics(ns, env, fdir, steps)
        except (OSError, shutil.Error) as exc:
            steps.append(Check("forensics_written", False, f"forensic collection failed after the stop: {exc}"[:500]))
    ok = all(c.ok for c in steps)
    report = {"schema": ROLLBACK_SCHEMA, "ok": ok, "time": iso(env.now()), "forensics_dir": fdir if bundle else None,
              "plan": plan, "steps": [c.as_dict() for c in steps], "manifest": manifest}
    # 5. the rollback report goes through the SAME atomic publisher as the
    # soak report (never written in place); stdout follows the durable commit.
    # Same definitive commit point as soak-report: publish, emit + flush, and
    # consume signals that arrived after the rename - all with signals deferred.
    late: list[int] = []
    with signals_deferred():
        published = False
        if bundle:
            try:
                publish_atomic(os.path.join(fdir, "rollback-report.json"),
                               json.dumps(report, indent=2, sort_keys=True) + "\n", exclusive=True, mode=0o600)
                published = True
            except OSError as exc:
                ok = False
                report["ok"] = False
                report["report_write_error"] = str(exc)
        env.out(json.dumps(report, indent=2, sort_keys=True) + "\n")
        env.flush_out()
        if published:
            late = consume_deferred_signals()
    if late:
        env.log(f"termination signal(s) {late} arrived after the rollback report was committed; "
                "exiting with its result")
    if not ok:
        env.log("rollback NOT certified: " + "; ".join(f"{c.name}: {c.detail}" for c in steps if not c.ok)[:2000])
    return EXIT_OK if ok else EXIT_FAIL


# ---------------------------------------------------------------------------
# Co-resident voters: voter-preflight / voter-deploy / kill-switch
# ---------------------------------------------------------------------------


def hostport_port(addr: Any) -> Optional[int]:
    """The port of ``host:port`` / ``[v6]:port`` (None when malformed)."""
    if not isinstance(addr, str):
        return None
    _host, sep, port = addr.rpartition(":")
    return int(port) if sep and re.fullmatch(r"[0-9]{1,5}", port) else None


def port_problem(name: str, port: Any) -> str:
    """Config-time port rule for every voter API / Raft / mirror-status port:
    an unprivileged integer port that is NOT a K3s/flannel port."""
    if not isinstance(port, int) or isinstance(port, bool):
        return f"{name} must be an integer port, got {port!r}"
    if port in K3S_FORBIDDEN_PORTS:
        return f"{name} {port} is a K3s/CNI port (forbidden: {sorted(K3S_FORBIDDEN_PORTS)}); refusing"
    if not 1024 <= port <= 65535:
        return f"{name} {port} must be an unprivileged port in 1024..65535"
    return ""


def _clean_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and not any(ord(c) < 0x20 or c == "\x7f" for c in value)


def forbidden_argv_tokens(argv: Iterable[str]) -> list[str]:
    """Guardrail 1: every word (also inside ``-o Opt=value`` / ``a;b``
    strings) that would escalate privilege or touch K3s / host networking."""
    banned = PRIVILEGE_ESCALATION_TOKENS | K3S_TOUCH_TOKENS
    hits = []
    for arg in argv:
        for word in re.split(r"[\s=;|&`$()<>'\",:]+", str(arg)):
            if word and os.path.basename(word) in banned:
                hits.append(arg)
                break
    return hits


def home_problem(home: Any) -> str:
    if not isinstance(home, str) or not os.path.isabs(home) or posixpath.normpath(home) != home or home == "/":
        return f"home {home!r} must be an absolute, normalized directory other than /"
    for root in FORBIDDEN_DATA_PREFIXES:
        if home == root or home.startswith(root + "/"):
            return f"home {home!r} is under the forbidden system/K3s root {root}"
    return ""


def voter_data_root(home: str) -> str:
    return posixpath.join(home, VOTER_DATA_ROOT)


def voter_data_dir_problem(path: Any, home: Any) -> str:
    """Guardrail 2: a voter data dir is an absolute, normalized path STRICTLY
    below ``<home>/rk-shadow/`` (never the root itself, never `/`, never a
    K3s or system path). Purge applies the same rule before deleting."""
    hp = home_problem(home)
    if hp:
        return hp
    if not isinstance(path, str) or not path:
        return "voter data dir is empty"
    if not _clean_str(path) or not os.path.isabs(path) or posixpath.normpath(path) != path:
        return f"voter data dir {path!r} must be an absolute, normalized path"
    root = voter_data_root(home)
    if not path.startswith(root + "/"):
        return f"voter data dir {path!r} is outside {root}/"
    return ""


def voter_data_dir_live_problem(path: str, home: str) -> str:
    """Local-host extra: no symlink may lead the data dir out of
    ``$HOME/rk-shadow/`` (the root itself may be a symlink to an NVMe mount,
    which must not be a forbidden root either)."""
    root = os.path.realpath(voter_data_root(home))
    real = os.path.realpath(path)
    for bad in FORBIDDEN_DATA_PREFIXES:
        if root == bad or root.startswith(bad + "/"):
            return f"{voter_data_root(home)} resolves into forbidden root {bad}"
    if root == "/" or not real.startswith(root + "/"):
        return f"voter data dir {path!r} resolves to {real!r}, outside {root}/"
    return ""


def exec_prefix_problem(prefix: Any) -> str:
    """``[]`` = this host; otherwise ``["ssh", <options>..., <destination>]``.
    Never a privilege-escalation or K3s word anywhere in it."""
    if not isinstance(prefix, list) or not all(_clean_str(a) for a in prefix):
        return f"exec_prefix must be a list of non-empty strings, got {prefix!r}"
    if not prefix:
        return ""
    if prefix[0] != "ssh" or len(prefix) < 2 or prefix[-1].startswith("-"):
        return f"exec_prefix {prefix!r} must be [] or [\"ssh\", <options>..., <destination>]"
    bad = forbidden_argv_tokens(prefix)
    if bad:
        return f"exec_prefix carries forbidden (privileged / K3s) words: {bad}"
    return ""


@dataclasses.dataclass(frozen=True)
class VoterNode:
    name: str
    exec_prefix: tuple[str, ...]
    home: str
    data_dir: str
    snapshot: dict[str, Any]
    #: systemd ``CPUQuota`` of this voter's unit (:func:`cpu_quota_problem`)
    cpu_quota: str = VOTER_CPU_QUOTA
    #: absolute path of THIS harness on that host (runs its K3s watchdog)
    harness_path: str = ""
    #: ``--node-id`` (a member of ``--initial-cluster``)
    node_id: int = 0
    #: host/IP the OTHER voters reach this voter's Raft port at
    peer_host: str = ""
    #: ``--pki-dir``: the shared ``ha-pki --out`` cluster PKI on that host
    pki_dir: str = ""

    @property
    def unit(self) -> str:
        return f"rk-shadow-{self.name}"

    @property
    def local(self) -> bool:
        return not self.exec_prefix


@dataclasses.dataclass(frozen=True)
class VoterPlan:
    server_bin: str
    server_subcommand: tuple[str, ...]
    bind_host: str
    api_port: int
    raft_port: int
    status_port: int
    extra_args: tuple[str, ...]
    snapshot_max_age_secs: float
    snapshot_prefix: str
    nodes: tuple[VoterNode, ...]
    #: interpreter of each host's K3s-health watchdog timer
    python: str = WATCHDOG_DEFAULT_PYTHON
    #: the watchdog's ``slow fdatasync`` rule (``voters.watchdog_fdatasync_*``),
    #: passed to BOTH ``watchdog-arm`` and the ``watchdog-tick`` timer
    fdatasync_rule: tuple[tuple[str, Any], ...] = tuple(FDATASYNC_RULE_DEFAULTS.items())

    @property
    def fdatasync_flags(self) -> list[str]:
        """``--fdatasync-max-secs X --fdatasync-burst-count N --fdatasync-burst-secs Y``."""
        rule = dict(self.fdatasync_rule)
        return ["--fdatasync-max-secs", repr(float(rule["max_secs"])), "--fdatasync-burst-count",
                str(rule["burst_count"]), "--fdatasync-burst-secs", repr(float(rule["burst_secs"]))]

    @property
    def ports(self) -> dict[str, int]:
        return {"api": self.api_port, "raft": self.raft_port, "mirror_status": self.status_port}

    @property
    def initial_cluster(self) -> str:
        """``--initial-cluster``: ``1=HOST:PORT,2=HOST:PORT,3=HOST:PORT``."""
        return ",".join(f"{n.node_id}={n.peer_host}:{self.raft_port}" for n in self.nodes)


#: Optional `voters` keys: the watchdog ``slow fdatasync`` rule (defaults
#: :data:`FDATASYNC_RULE_DEFAULTS`), validated by :func:`fdatasync_rule_problem`.
VOTER_FDATASYNC_KEYS = {"watchdog_fdatasync_max_secs": "max_secs", "watchdog_fdatasync_burst_count": "burst_count",
                        "watchdog_fdatasync_burst_secs": "burst_secs"}
VOTER_KEYS = frozenset(("server_bin", "server_subcommand", "bind_host", "api_port", "raft_port",
                        "extra_args", "k3s_snapshot_max_age_secs", "k3s_snapshot_name_prefix",
                        "cpu_quota", "python", "harness_path", "nodes", *VOTER_FDATASYNC_KEYS))
VOTER_NODE_KEYS = frozenset(("name", "exec_prefix", "home", "data_dir", "k3s_snapshot", "cpu_quota",
                             "harness_path", "node_id", "peer_host", "pki_dir"))
#: A voter's ``peer_host``: a DNS name / IPv4 literal / bracketed IPv6 the
#: other voters can reach (never a loopback or wildcard address).
_PEER_HOST = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])$")
_NON_PEER_HOSTS = frozenset(("localhost", "0.0.0.0", "[::]", "[::1]", "::", "::1"))


def peer_host_problem(host: Any) -> str:
    if not isinstance(host, str) or not _PEER_HOST.match(host):
        return f"peer_host {host!r} must be a DNS name, IPv4 or [IPv6] address the other voters can reach"
    if host.lower() in _NON_PEER_HOSTS or host.startswith("127.") or host.lower().startswith("localhost."):
        return f"peer_host {host!r} is a loopback / wildcard address (other hosts cannot reach it)"
    return ""


def _nested(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def abs_exec_path_problem(key: str, path: Any, basename: Optional[str] = None) -> str:
    """``""`` for an absolute, normalized, whitespace-free path (with the
    given basename, when set) free of forbidden words."""
    if not _clean_str(path) or not os.path.isabs(path) or posixpath.normpath(path) != path \
            or any(c.isspace() for c in path):
        return f"{key} {path!r} must be an absolute, normalized path without whitespace"
    if basename is not None and posixpath.basename(path) != basename:
        return f"{key} {path!r} must name {basename}"
    if forbidden_argv_tokens([path]):
        return f"{key} {path!r} names a forbidden (privileged / K3s) program"
    return ""


def cpu_quota_problem(quota: Any) -> str:
    """``""`` when `quota` is a whole-percent systemd ``CPUQuota`` within
    [:data:`VOTER_CPU_QUOTA_MIN_PCT`, :data:`VOTER_CPU_QUOTA_MAX_PCT`] %."""
    if not isinstance(quota, str) or not re.fullmatch(r"[1-9][0-9]{0,3}%", quota):
        return f"cpu_quota {quota!r} must be a whole percentage such as '150%'"
    pct = int(quota[:-1])
    if not VOTER_CPU_QUOTA_MIN_PCT <= pct <= VOTER_CPU_QUOTA_MAX_PCT:
        return (f"cpu_quota {quota} outside [{VOTER_CPU_QUOTA_MIN_PCT}%, {VOTER_CPU_QUOTA_MAX_PCT}%] "
                "(Guardrail 2: may only tighten the 200% cap, never below one CPU)")
    return ""


def _placeholders_in(value: Any) -> bool:
    if isinstance(value, str):
        return PLACEHOLDER_MARK in value
    if isinstance(value, dict):
        return any(_placeholders_in(k) or _placeholders_in(v) for k, v in value.items() if not str(k).startswith("_"))
    if isinstance(value, list):
        return any(_placeholders_in(v) for v in value)
    return False


def snapshot_spec_problem(spec: Any) -> str:
    if not isinstance(spec, dict):
        return "k3s_snapshot must be an object with a `kind`"
    kind = spec.get("kind")
    keys = {k for k in spec if not str(k).startswith("_")}
    allowed = {"api": {"kind", "node_name"}, "dir": {"kind", "path"}, "json": {"kind", "path", "node_name"},
               "cmd": {"kind", "argv", "node_name"}}.get(kind)
    if allowed is None:
        return f"k3s_snapshot.kind must be one of {list(VOTER_SNAPSHOT_KINDS)}, got {kind!r}"
    if keys - allowed:
        return f"k3s_snapshot ({kind}) has unknown keys {sorted(keys - allowed)}"
    if "node_name" in spec and not _clean_str(spec["node_name"]):
        return "k3s_snapshot.node_name must be a non-empty string"
    if kind in SNAPSHOT_NODE_SCOPED_KINDS and "node_name" not in spec:
        # a cluster-wide ETCDSnapshotFile list would let one node's fresh
        # snapshot pass every voter: only THIS server's snapshots count
        return f"k3s_snapshot kind `{kind}` needs node_name (the K3s Node of this server)"
    if kind in ("dir", "json") and not (_clean_str(spec.get("path")) and os.path.isabs(spec["path"])):
        return f"k3s_snapshot kind `{kind}` needs an absolute path"
    if kind == "cmd":
        return snapshot_cmd_problem(spec.get("argv"))
    return ""


#: ``cmd`` snapshot probes may ONLY be this read-only query (any order of the
#: allowed ``--kubeconfig=`` / ``--context=`` / ``--request-timeout=`` options).
SNAPSHOT_CMD_RESOURCES = frozenset(("etcdsnapshotfiles", "etcdsnapshotfiles.k3s.cattle.io",
                                    "etcdsnapshotfile", "etcdsnapshotfile.k3s.cattle.io"))
_SNAPSHOT_CMD_OPTION = re.compile(r"^--(?:kubeconfig|context)=[^\s]+$|^--request-timeout=[0-9]{1,4}s?$")


def snapshot_cmd_problem(argv: Any) -> str:
    """``""`` only for EXACTLY ``kubectl [--kubeconfig=P] [--context=C]
    [--request-timeout=N] get etcdsnapshotfiles -o json`` (``kubectl`` bare
    or an absolute path to it): no ``sudo`` / ``doas`` / ``k3s`` / other
    executable, no mutating or other subcommand, no extra argument. Checked
    at config time AND again right before execution."""
    if not isinstance(argv, list) or not argv or not all(_clean_str(a) for a in argv):
        return "k3s_snapshot kind `cmd` needs a non-empty argv list of strings"
    exe = argv[0]
    if not (exe == "kubectl" or (os.path.isabs(exe) and posixpath.normpath(exe) == exe
                                 and posixpath.basename(exe) == "kubectl" and not any(c.isspace() for c in exe))):
        return f"k3s_snapshot `cmd` must run kubectl (read-only `get etcdsnapshotfiles -o json`), got {exe!r}"
    rest = list(argv[1:])
    words = [a for a in rest if not _SNAPSHOT_CMD_OPTION.match(a)]
    options = [a.split("=", 1)[0] for a in rest if _SNAPSHOT_CMD_OPTION.match(a)]
    if len(set(options)) != len(options):
        return f"k3s_snapshot `cmd` repeats an option: {options}"
    if words[:1] != ["get"] or words[1:2] == [] or words[1] not in SNAPSHOT_CMD_RESOURCES \
            or words[2:] not in (["-o", "json"], ["-ojson"], ["-o=json"], ["--output=json"], ["--output", "json"]):
        return (f"k3s_snapshot `cmd` must be exactly `kubectl get etcdsnapshotfiles -o json` (read-only), "
                f"got {argv!r}")
    bad = [a for a in argv if any(os.path.basename(w) in PRIVILEGE_ESCALATION_TOKENS
                                  for w in re.split(r"[\s=;|&`$()<>'\",:]+", a) if w)]
    if bad:
        return f"k3s_snapshot `cmd` carries privilege-escalation words: {bad}"
    return ""


def parse_voter_plan(cfg: Any, status_addr: Any) -> VoterPlan:
    """Strict, fail-closed parse of the config ``voters`` section (raises
    :class:`SoakError`): exactly 3 distinct nodes / hosts, no ``REPLACE_ME``,
    every port outside :data:`K3S_FORBIDDEN_PORTS` and pairwise distinct,
    data dirs under ``<home>/rk-shadow/``, no forbidden argv words."""
    if not isinstance(cfg, dict):
        raise SoakError("co-resident voters need a config `voters` object (see soak-config.template.json)")
    cfg = {k: v for k, v in cfg.items() if not str(k).startswith("_")}
    unknown = sorted(set(cfg) - VOTER_KEYS)
    if unknown:
        raise SoakError(f"unknown voters keys: {unknown}")
    if _placeholders_in(cfg):
        raise SoakError(f"voters section still contains {PLACEHOLDER_MARK}")
    server_bin = cfg.get("server_bin")
    if not _clean_str(server_bin) or not os.path.isabs(server_bin) \
            or os.path.basename(server_bin) not in VOTER_SERVER_BIN_NAMES:
        raise SoakError(f"voters.server_bin {server_bin!r} must be an absolute path to one of {VOTER_SERVER_BIN_NAMES}")
    sub = cfg.get("server_subcommand", list(VOTER_SERVER_SUBCOMMAND))
    extra = cfg.get("extra_args", [])
    for key, val in (("server_subcommand", sub), ("extra_args", extra)):
        if not isinstance(val, list) or not all(_clean_str(a) for a in val):
            raise SoakError(f"voters.{key} must be a list of non-empty strings")
    if tuple(sub) != VOTER_SERVER_SUBCOMMAND:
        raise SoakError(f"voters.server_subcommand must be {list(VOTER_SERVER_SUBCOMMAND)} (the shipped "
                        "rustkube-server-ha `server --ha-cluster` voter CLI)")
    bind_host = cfg.get("bind_host", "0.0.0.0")
    if not _clean_str(bind_host) or any(c.isspace() for c in bind_host):
        raise SoakError("voters.bind_host must be a non-empty string without whitespace")
    if _ss_host_ip(bind_host) is None:
        raise SoakError(f"voters.bind_host {bind_host!r} must be an IP literal (readiness matches the EXACT "
                        "listener address)")
    reserved = set(VOTER_HARNESS_SERVER_FLAGS) | set(VOTER_FORBIDDEN_SERVER_FLAGS)
    for arg in extra:
        flag = arg.split("=", 1)[0]
        if flag in reserved:
            raise SoakError(f"voters.extra_args may not carry {flag} (harness-owned or forbidden for a voter)")
    ports = {"voters.api_port": cfg.get("api_port", DEFAULT_VOTER_API_PORT),
             "voters.raft_port": cfg.get("raft_port", DEFAULT_VOTER_RAFT_PORT),
             "--status-addr port": hostport_port(status_addr)}
    for name, port in ports.items():
        problem = port_problem(name, port)
        if problem:
            raise SoakError(problem)
    if len(set(ports.values())) != len(ports):
        raise SoakError(f"voter API, Raft and mirror-status ports must be distinct, got {ports}")
    max_age = cfg.get("k3s_snapshot_max_age_secs", K3S_SNAPSHOT_MAX_AGE_SECS)
    if not is_finite_number(max_age) or not 0 < max_age <= K3S_SNAPSHOT_MAX_AGE_SECS:
        raise SoakError(f"voters.k3s_snapshot_max_age_secs must be in (0, {K3S_SNAPSHOT_MAX_AGE_SECS}] (6 h), "
                        f"got {max_age!r}")
    prefix = cfg.get("k3s_snapshot_name_prefix", K3S_SNAPSHOT_PREFIX)
    if not _clean_str(prefix):
        raise SoakError("voters.k3s_snapshot_name_prefix must be a non-empty string")
    raw_nodes = cfg.get("nodes")
    if not isinstance(raw_nodes, list) or len(raw_nodes) != CONTROL_PLANE_NODES:
        raise SoakError(f"voters.nodes must list exactly {CONTROL_PLANE_NODES} nodes (one per mini PC)")
    default_quota = cfg.get("cpu_quota", VOTER_CPU_QUOTA)
    qproblem = cpu_quota_problem(default_quota)
    if qproblem:
        raise SoakError(f"voters.{qproblem}")
    python = cfg.get("python", WATCHDOG_DEFAULT_PYTHON)
    fsync_rule = {rk: cfg.get(ck, FDATASYNC_RULE_DEFAULTS[rk]) for ck, rk in VOTER_FDATASYNC_KEYS.items()}
    fproblem = fdatasync_rule_problem(fsync_rule)
    if fproblem:
        raise SoakError(f"voters.watchdog_fdatasync_*: {fproblem}")
    default_harness = cfg.get("harness_path", os.path.abspath(__file__))
    for key, val, base in (("voters.python", python, None), ("voters.harness_path", default_harness,
                                                             "shadow_soak.py")):
        problem = abs_exec_path_problem(key, val, base)
        if problem:
            raise SoakError(problem)
    nodes: list[VoterNode] = []
    for index, raw in enumerate(raw_nodes, 1):
        if not isinstance(raw, dict):
            raise SoakError("each voters.nodes entry must be an object")
        raw = {k: v for k, v in raw.items() if not str(k).startswith("_")}
        unknown = sorted(set(raw) - VOTER_NODE_KEYS)
        if unknown:
            raise SoakError(f"unknown voters.nodes keys: {unknown}")
        name = raw.get("name")
        if not isinstance(name, str) or not VOTER_NODE_NAME.match(name) \
                or name.startswith(VOTER_RESERVED_NODE_PREFIXES) or not VOTER_UNIT_NAME.match(f"rk-shadow-{name}"):
            raise SoakError(f"voter node name {name!r} must match {VOTER_NODE_NAME.pattern} and not start with "
                            f"{VOTER_RESERVED_NODE_PREFIXES}")
        prefix_problem = exec_prefix_problem(raw.get("exec_prefix", []))
        if prefix_problem:
            raise SoakError(f"voter {name}: {prefix_problem}")
        home = raw.get("home")
        data_dir = raw.get("data_dir", posixpath.join(voter_data_root(home), name) if isinstance(home, str) else None)
        problem = voter_data_dir_problem(data_dir, home)
        if problem:
            raise SoakError(f"voter {name}: {problem}")
        sproblem = snapshot_spec_problem(raw.get("k3s_snapshot"))
        if sproblem:
            raise SoakError(f"voter {name}: {sproblem}")
        quota = raw.get("cpu_quota", default_quota)
        qproblem = cpu_quota_problem(quota)
        if qproblem:
            raise SoakError(f"voter {name}: {qproblem}")
        harness = raw.get("harness_path", default_harness)
        hproblem = abs_exec_path_problem("harness_path", harness, "shadow_soak.py")
        if hproblem:
            raise SoakError(f"voter {name}: {hproblem}")
        node_id = raw.get("node_id", index)
        if not isinstance(node_id, int) or isinstance(node_id, bool) or not 1 <= node_id <= 65535:
            raise SoakError(f"voter {name}: node_id {node_id!r} must be an integer in 1..65535")
        peer = raw.get("peer_host")
        pproblem = peer_host_problem(peer)
        if pproblem:
            raise SoakError(f"voter {name}: {pproblem} (--initial-cluster needs every voter's peer address)")
        pki_dir = raw.get("pki_dir", posixpath.join(voter_data_root(home), "pki"))
        kproblem = voter_data_dir_problem(pki_dir, home)
        if kproblem:
            raise SoakError(f"voter {name}: pki_dir: {kproblem}")
        for label, other in (("data_dir", data_dir), ("watchdog dir", watchdog_dir(home))):
            if _nested(pki_dir, other) or (label != "data_dir" and _nested(data_dir, other)):
                raise SoakError(f"voter {name}: pki_dir {pki_dir!r}, data_dir {data_dir!r} and the watchdog dir "
                                "must not overlap (a purge would delete the PKI or the trip record)")
        nodes.append(VoterNode(name, tuple(raw.get("exec_prefix", [])), home, data_dir, dict(raw["k3s_snapshot"]),
                               quota, harness, node_id, peer, pki_dir))
    if len({n.name for n in nodes}) != len(nodes):
        raise SoakError("voter node names must be distinct")
    if len({n.node_id for n in nodes}) != len(nodes):
        raise SoakError("voter node_id values must be distinct")
    if len({n.peer_host.lower() for n in nodes}) != len(nodes):
        raise SoakError("voter peer_host values must be distinct (one voter per host)")
    snap_nodes = [n.snapshot["node_name"] for n in nodes if "node_name" in n.snapshot]
    if len(set(snap_nodes)) != len(snap_nodes):
        raise SoakError(f"voter k3s_snapshot.node_name values must be distinct (one K3s server each), got {snap_nodes}")
    if len({n.exec_prefix for n in nodes}) != len(nodes):
        raise SoakError("each voter must run on its own host (distinct exec_prefix; at most one local node)")
    plan = VoterPlan(server_bin, tuple(sub), bind_host, ports["voters.api_port"], ports["voters.raft_port"],
                     ports["--status-addr port"], tuple(extra), float(max_age), prefix, tuple(nodes), python,
                     tuple(fsync_rule.items()))
    for node in nodes:
        problems = voter_argv_problems(voter_launch_argv(plan, node))
        if problems:
            raise SoakError(f"voter {node.name}: launch command refused: {problems}")
    return plan


def node_argv(node: VoterNode, argv: list[str]) -> list[str]:
    """Run ``argv`` on the node's host: as-is locally, or as ONE shell-quoted
    remote command string after the ssh prefix (no remote word splitting of
    config values)."""
    return list(argv) if node.local else [*node.exec_prefix, shlex.join(argv)]


def voter_server_argv(plan: VoterPlan, node: VoterNode, *, disable_plugins: bool = False) -> list[str]:
    """The shipped ``rustkube-server-ha`` HA voter CLI, flag for flag
    (:data:`VOTER_REQUIRED_SERVER_FLAGS`)."""
    return [plan.server_bin, *plan.server_subcommand, VOTER_HA_FLAG, VOTER_DISABLE_AGENT_FLAG,
            "--node-id", str(node.node_id), "--initial-cluster", plan.initial_cluster, "--pki-dir", node.pki_dir,
            "--data-dir", node.data_dir, VOTER_API_BIND_FLAG, f"{plan.bind_host}:{plan.api_port}",
            VOTER_RAFT_BIND_FLAG, f"{plan.bind_host}:{plan.raft_port}", VOTER_NO_METRICS_FLAG,
            *([VOTER_DEVICE_PLUGIN_FLAG, ""] if disable_plugins else []), *plan.extra_args]


def voter_launch_argv(plan: VoterPlan, node: VoterNode, *, disable_plugins: bool = False) -> list[str]:
    """Guardrail 2: the ONLY way a voter is started."""
    return ["systemd-run", "--user", f"--unit={node.unit}", "-p", f"CPUQuota={node.cpu_quota}",
            "-p", f"MemoryMax={VOTER_MEMORY_MAX}", "--", *VOTER_NICE_PREFIX,
            *voter_server_argv(plan, node, disable_plugins=disable_plugins)]


def voter_argv_problems(argv: list[str]) -> list[str]:
    """Independent validator of a composed voter launch argv (Guardrails 1+2)."""
    problems: list[str] = []
    if "--" not in argv:
        return ["no `--` between systemd-run options and the command"]
    cut = argv.index("--")
    head, tail = argv[:cut], argv[cut + 1:]
    if head[:2] != ["systemd-run", "--user"]:
        problems.append("must start `systemd-run --user` (user manager, never the system one)")
    if any(a in ("--system", "-M", "--machine", "-H", "--host", "--scope", "--uid", "--gid")
           or a.startswith(("--system", "--machine=", "--host=", "--uid=", "--gid=")) for a in head):
        problems.append("system scope / remote / identity-changing systemd-run option refused")
    units = [a for a in head if a.startswith("--unit=")]
    if len(units) != 1 or not VOTER_UNIT_NAME.match(units[0].split("=", 1)[1]):
        problems.append(f"exactly one --unit=rk-shadow-<node> required, got {units}")
    props = [head[i + 1] for i, a in enumerate(head[:-1]) if a == "-p"]
    cpu = [p.split("=", 1)[1] for p in props if p.startswith("CPUQuota=")]
    if len(props) != 2 or props.count(f"MemoryMax={VOTER_MEMORY_MAX}") != 1 or len(cpu) != 1 \
            or cpu_quota_problem(cpu[0]) or any(a.startswith(("--property", "-p")) and a != "-p" for a in head):
        problems.append(f"cgroup properties must be exactly CPUQuota=<{VOTER_CPU_QUOTA_MIN_PCT}%.."
                        f"{VOTER_CPU_QUOTA_MAX_PCT}%> and MemoryMax={VOTER_MEMORY_MAX}, got {props}")
    if tuple(tail[:len(VOTER_NICE_PREFIX)]) != VOTER_NICE_PREFIX:
        problems.append(f"command must start {' '.join(VOTER_NICE_PREFIX)}")
    server = tail[len(VOTER_NICE_PREFIX):]
    if not server or not os.path.isabs(server[0]) or os.path.basename(server[0]) not in VOTER_SERVER_BIN_NAMES:
        problems.append(f"server binary must be an absolute {VOTER_SERVER_BIN_NAMES} path")
    if VOTER_DISABLE_AGENT_FLAG not in server[1:]:
        problems.append(f"voter argv lacks {VOTER_DISABLE_AGENT_FLAG} (no kubelet, no proxy)")
    if server[1:1 + len(VOTER_SERVER_SUBCOMMAND)] != list(VOTER_SERVER_SUBCOMMAND):
        problems.append(f"server subcommand must be {list(VOTER_SERVER_SUBCOMMAND)}")
    words = [a.split("=", 1)[0] for a in server[1:]]
    missing = [f for f in VOTER_REQUIRED_SERVER_FLAGS if words.count(f) != 1]
    if missing:
        problems.append(f"voter argv must carry each HA voter flag exactly once, got {missing} wrong "
                        "(shipped rustkube-server-ha CLI)")
    if VOTER_DEVICE_PLUGIN_FLAG in words:
        i = words.index(VOTER_DEVICE_PLUGIN_FLAG) + 1
        if words.count(VOTER_DEVICE_PLUGIN_FLAG) != 1 or server[i:i + 2] != [VOTER_DEVICE_PLUGIN_FLAG, ""]:
            problems.append(f"{VOTER_DEVICE_PLUGIN_FLAG} must occur once with an empty value")
    bad_flags = sorted({a.split("=", 1)[0] for a in server[1:]} & set(VOTER_FORBIDDEN_SERVER_FLAGS))
    if bad_flags:
        problems.append(f"forbidden voter server flags {bad_flags}")
    bad = forbidden_argv_tokens(argv)
    if bad:
        problems.append(f"forbidden (privileged / K3s) words {bad}")
    for a in server[1:]:
        p = hostport_port(a)
        if p is not None and p in K3S_FORBIDDEN_PORTS:
            problems.append(f"argument {a!r} names K3s port {p}")
    return problems


def parse_ss_listeners(text: str) -> tuple[Optional[dict[int, list[str]]], str]:
    """``ss -ltnu`` -> {port: [socket descriptions]} for EVERY listening TCP /
    bound UDP socket on ANY address (v4, v6, wildcard, scoped). Missing header
    or any unparseable row -> ``(None, reason)`` (fail closed)."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines or lines[0].split()[:1] != ["Netid"]:
        return None, "`ss -ltnu` output has no `Netid` header (unreadable)"
    out: dict[int, list[str]] = {}
    for line in lines[1:]:
        cols = line.split()
        if len(cols) < 6 or cols[0] not in ("tcp", "udp"):
            return None, f"unparseable `ss -ltnu` row {line[:160]!r}"
        _host, sep, port = cols[4].rpartition(":")
        if not sep or not re.fullmatch(r"[0-9]{1,5}", port):
            return None, f"unparseable local address in `ss -ltnu` row {line[:160]!r}"
        out.setdefault(int(port), []).append(f"{cols[0]} {cols[1]} {cols[4]}")
    return out, ""


def check_ports_free_ss(env: Env, node: VoterNode, ports: dict[str, int]) -> Check:
    """Read-only `ss -ltnu` on the node's host: refuse when ANY chosen port
    is already bound/listening there (never stops or alters its owner)."""
    rc, out, err = env.run(node_argv(node, ["ss", "-ltnu"]), 30.0)
    name = f"{node.name}:ports_free_ss"
    if rc != 0:
        return Check(name, False, f"`ss -ltnu` exited {rc}: {(err or out).strip()[:200]} (fail closed)")
    listeners, perr = parse_ss_listeners(out)
    if listeners is None:
        return Check(name, False, perr)
    busy = {f"{label}:{port}": listeners[port] for label, port in ports.items() if port in listeners}
    if busy:
        return Check(name, False, f"port(s) already bound on {node.name}: {busy}; refusing (owner left untouched)")
    return Check(name, True, f"{sorted(ports.values())} free")


def check_ports_bindable(env: Env, node: VoterNode, ports: dict[str, int]) -> Check:
    """Live bind probe (this host only)."""
    busy = {}
    for label, port in ports.items():
        ok, detail = env.port_bindable(port)
        if not ok:
            busy[f"{label}:{port}"] = detail
    return Check(f"{node.name}:ports_bindable", not busy,
                 f"cannot bind {busy}; refusing" if busy else f"{sorted(ports.values())} bindable")


def check_node_non_root(env: Env, node: VoterNode) -> Check:
    name = f"{node.name}:non_root"
    if node.local:
        euid = env.geteuid()
        sudo = [k for k in ("SUDO_UID", "SUDO_USER", "SUDO_COMMAND") if env.getenv(k)]
        ok = euid != 0 and not sudo
        return Check(name, ok, f"euid={euid}" + (f"; running under sudo ({sudo})" if sudo else "")
                     + ("" if ok else "; refusing: voters are unprivileged user units"), fatal=not ok)
    rc, out, err = env.run(node_argv(node, ["id", "-u"]), 30.0)
    uid = out.strip()
    if rc != 0 or not re.fullmatch(r"[0-9]{1,10}", uid):
        return Check(name, False, f"`id -u` on {node.name} failed ({rc}): {(err or out).strip()[:200]}")
    ok = int(uid) != 0
    return Check(name, ok, f"remote euid={uid}" + ("" if ok else "; refusing root"), fatal=not ok)


def check_node_home(env: Env, node: VoterNode) -> Check:
    name = f"{node.name}:home"
    if node.local:
        live = os.path.realpath(env.home())
        ok = live == os.path.realpath(node.home)
        detail = f"$HOME={live}" if ok else f"$HOME={live} != configured home {node.home}"
        if ok:
            lp = voter_data_dir_live_problem(node.data_dir, node.home)
            ok, detail = (False, lp) if lp else (True, f"{detail}; data dir {node.data_dir}")
        return Check(name, ok, detail, fatal=not ok)
    rc, out, err = env.run(node_argv(node, ["printenv", "HOME"]), 30.0)
    live = out.strip()
    if rc != 0:
        return Check(name, False, f"`printenv HOME` on {node.name} failed ({rc}): {(err or out).strip()[:200]}")
    ok = live == node.home
    return Check(name, ok, f"remote $HOME={live!r}" + ("" if ok else f" != configured home {node.home!r}"),
                 fatal=not ok)


def _parse_snapshot_ts(raw: Any) -> Optional[float]:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw) if is_finite_number(raw) else None
    if not isinstance(raw, str):
        return None
    try:
        dt = _dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None  # a zone-less timestamp is ambiguous: refuse
    return dt.timestamp()


_SIZE_UNITS = {"": 1, "k": 1000, "M": 1000 ** 2, "G": 1000 ** 3, "T": 1000 ** 4,
               "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4}


def _parse_snapshot_size(raw: Any) -> Optional[int]:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw if raw >= 0 else None
    if isinstance(raw, str):
        m = re.fullmatch(r"([0-9]{1,19})(Ki|Mi|Gi|Ti|k|M|G|T)?", raw)
        if m:
            return int(m.group(1)) * _SIZE_UNITS[m.group(2) or ""]
    return None


def parse_snapshot_doc(doc: Any, node_name: Optional[str]) -> tuple[Optional[list[dict[str, Any]]], str]:
    """K3s ``ETCDSnapshotFile`` objects (``k3s.cattle.io/v1``: ``spec.
    snapshotName/nodeName``, ``status.creationTime/size/readyToUse/error``)
    as a List, or flat ``{"name", "created", "size"[, "node", "ready"]}``
    entries. With ``node_name`` only that K3s node's snapshots count."""
    items = doc.get("items") if isinstance(doc, dict) else doc
    if not isinstance(items, list):
        return None, "snapshot document is neither a JSON list nor an object with items[]"
    out: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict):
            return None, "snapshot entry is not an object"
        if "spec" in it or "status" in it:
            spec, status = it.get("spec"), it.get("status")
            if not isinstance(spec, dict) or not isinstance(status, dict):
                return None, "ETCDSnapshotFile without spec/status objects"
            name, node = spec.get("snapshotName"), spec.get("nodeName")
            created, size = status.get("creationTime"), status.get("size")
            ready = status.get("readyToUse") is True and not status.get("error")
        else:
            name, node = it.get("name"), it.get("node", it.get("nodeName"))
            created, size = it.get("created"), it.get("size")
            ready = it.get("ready", True) is True and not it.get("error")
        if node_name is not None and node != node_name:
            continue
        out.append({"name": name, "created": _parse_snapshot_ts(created), "size": _parse_snapshot_size(size),
                    "ready": ready})
    return out, ""


def snapshot_entries_from_dir(path: str) -> tuple[Optional[list[dict[str, Any]]], str]:
    """THIS host's snapshot dir (regular files only; mtime = creation)."""
    try:
        return _HOST["snapshot_dir_entries"](path), ""
    except OSError as exc:
        return None, f"cannot read snapshot dir {path}: {exc}"


def remote_snapshot_dir_entries(env: Env, python: str, node: VoterNode,
                                path: str) -> tuple[Optional[list[dict[str, Any]]], str]:
    """A REMOTE voter's snapshot dir, inspected ON THAT HOST (the shared
    :data:`HOST_HELPERS_PY` ``snapdir`` through its exec_prefix) - never the
    coordinator's filesystem. Malformed output fails closed."""
    rc, out, err = env.run(node_argv(node, host_helper_argv(python, "snapdir", path)), 60.0)
    if rc != 0:
        return None, f"snapshot dir {path} on {node.name}: helper exited {rc}: {(err or out).strip()[:200]}"
    try:
        doc = strict_json_loads(out)
    except ValueError as exc:
        return None, f"snapshot dir {path} on {node.name}: unparseable helper output ({exc})"
    if not isinstance(doc, list):
        return None, f"snapshot dir {path} on {node.name}: helper output is not a list"
    entries = []
    for e in doc:
        if not (isinstance(e, dict) and isinstance(e.get("name"), str) and is_finite_number(e.get("created"))
                and isinstance(e.get("size"), int) and not isinstance(e.get("size"), bool) and e.get("ready") is True):
            return None, f"snapshot dir {path} on {node.name}: malformed helper entry {e!r:.200}"
        entries.append({"name": e["name"], "created": float(e["created"]), "size": e["size"], "ready": True})
    return entries, ""


def snapshot_freshness(entries: list[dict[str, Any]], prefix: str, now: float, max_age: float,
                       skew: float) -> tuple[bool, str]:
    """Guardrail 3 verdict for ONE K3s server: its newest scheduled
    (``prefix``-named), ready, non-empty snapshot is at most ``max_age``
    seconds old. No snapshot, only unusable ones, or ANY snapshot dated more
    than ``skew`` into the future (clocks disagree: age ambiguous) fails."""
    cands = [e for e in entries if isinstance(e.get("name"), str) and e["name"].startswith(prefix)]
    if not cands:
        return False, f"no scheduled K3s etcd snapshot ({prefix}*) found"
    future_dated = [e["name"] for e in cands if e["created"] is not None and e["created"] > now + skew]
    if future_dated:
        return False, (f"snapshot(s) {future_dated[:3]} dated more than {skew:g}s in the future: clock skew makes "
                       "freshness ambiguous; refusing")
    usable = [e for e in cands if e["created"] is not None and e["ready"]
              and isinstance(e["size"], int) and e["size"] > 0]
    if not usable:
        return False, (f"{len(cands)} scheduled snapshot(s) but none usable (unparseable/zone-less time, "
                       "missing or zero size, not readyToUse, or error)")
    newest = max(usable, key=lambda e: e["created"])
    age = now - newest["created"]
    if age > max_age:
        return False, f"newest scheduled snapshot {newest['name']} is {age:.0f}s old (> {max_age:.0f}s); refusing"
    return True, f"newest scheduled snapshot {newest['name']} is {max(age, 0.0):.0f}s old (<= {max_age:.0f}s)"


def snapshot_entries(env: Env, ns: argparse.Namespace, node: VoterNode,
                     python: str = WATCHDOG_DEFAULT_PYTHON) -> tuple[Optional[list[dict[str, Any]]], str]:
    spec = node.snapshot
    kind = spec["kind"]
    if kind == "dir":
        if not node.local:
            return remote_snapshot_dir_entries(env, python, node, spec["path"])
        return snapshot_entries_from_dir(spec["path"])
    if kind == "json":
        try:
            with open(spec["path"], encoding="utf-8") as fh:
                doc = strict_json_loads(fh.read())
        except (OSError, ValueError) as exc:
            return None, f"cannot read snapshot JSON {spec['path']}: {exc}"
        return parse_snapshot_doc(doc, spec.get("node_name"))
    if kind in SNAPSHOT_NODE_SCOPED_KINDS and not _clean_str(spec.get("node_name")):
        # re-validated before any probe: never a cluster-wide verdict
        return None, f"refusing snapshot probe: kind `{kind}` needs node_name (the K3s Node of this server)"
    if kind == "cmd":
        problem = snapshot_cmd_problem(spec.get("argv"))
        if problem:  # re-validated right before exec: never runs a non-read-only argv
            return None, f"refusing snapshot probe: {problem}"
        rc, out, err = env.run(list(spec["argv"]), 60.0)
        if rc != 0:
            return None, f"snapshot probe exited {rc}: {(err or out).strip()[:200]}"
        try:
            doc = strict_json_loads(out)
        except ValueError as exc:
            return None, f"snapshot probe output is not JSON: {exc}"
        return parse_snapshot_doc(doc, spec["node_name"])
    # api: ETCDSnapshotFile objects through the read-only source kubeconfig
    if not getattr(ns, "source_kubeconfig", None):
        return None, "k3s_snapshot kind `api` needs --source-kubeconfig (read-only K3s credentials)"
    kc = ReadOnlyKubectl(env, ns.kubectl, ns.source_kubeconfig, getattr(ns, "source_context", None))
    items, lerr = list_all_items(kc, K3S_SNAPSHOT_API_PATH)
    if items is None:
        return None, lerr
    return parse_snapshot_doc({"items": items}, spec["node_name"])


def check_k3s_snapshots(env: Env, ns: argparse.Namespace, plan: VoterPlan, skew: float) -> list[Check]:
    """Guardrail 3 for EVERY configured K3s server (one per voter host)."""
    checks = []
    now = env.now()
    for node in plan.nodes:
        name = f"{node.name}:k3s_snapshot_fresh"
        try:
            entries, err = snapshot_entries(env, ns, node, plan.python)
        except SoakError as exc:
            entries, err = None, str(exc)
        if entries is None:
            checks.append(Check(name, False, f"{err} (fail closed)"))
            continue
        ok, detail = snapshot_freshness(entries, plan.snapshot_prefix, now, plan.snapshot_max_age_secs, skew)
        checks.append(Check(name, ok, detail))
    return checks


def check_server_help(env: Env, plan: VoterPlan, node: VoterNode) -> tuple[Check, list[str]]:
    """The server binary on that host must advertise every flag the voter
    argv passes - ALL of :data:`VOTER_REQUIRED_SERVER_FLAGS` (``--ha-cluster``
    ... ``--raft-bind-addr``: only a ``rustkube-server-ha`` build has them)
    plus any ``extra_args`` flag. One missing flag refuses."""
    rc, out, err = env.run(node_argv(node, [plan.server_bin, *plan.server_subcommand, "--help"]), 30.0)
    name = f"{node.name}:server_flags"
    if rc != 0:
        return Check(name, False, f"`{os.path.basename(plan.server_bin)} --help` exited {rc}: "
                                  f"{(err or out).strip()[:200]}"), []
    advertised = parse_usage_flags(out)
    # The help entry follows the device options. Reject incomplete output
    # instead of mistaking it for a binary predating device plugins.
    needed = set(VOTER_REQUIRED_SERVER_FLAGS) | {"--help"}
    argv = voter_launch_argv(plan, node, disable_plugins=VOTER_DEVICE_PLUGIN_FLAG in advertised)
    server = argv[argv.index("--") + 1 + len(VOTER_NICE_PREFIX):]
    needed.update(a.split("=", 1)[0] for a in server[1:] if a.startswith("--"))
    missing = sorted(needed - advertised)
    return Check(name, not missing, f"server does not advertise {missing}; refusing (HA voter mode needs the "
                                    "rustkube-server-ha build of rustkube-server-single)" if missing
                 else f"all {len(needed)} flags advertised (incl. {VOTER_HA_FLAG} {VOTER_DISABLE_AGENT_FLAG})",
                 fatal=bool(missing)), argv if not missing else []


def check_unit_inactive(env: Env, node: VoterNode) -> Check:
    """The voter unit is not running: ``is-active`` exit 3/4 + ``inactive``
    AND (R9) the user manager that answered is PROVEN reachable
    (:func:`user_manager_reachable`, the same ``show-environment`` probe
    teardown uses) - an exit 4 ``inactive`` from a dead bus is never proof."""
    rc, out, err = env.run(user_systemctl(node, "is-active", f"{node.unit}.service"), 30.0)
    state = out.strip()
    ok = rc in IS_ACTIVE_STOPPED_EXITS and state == "inactive"
    detail = f"{node.unit}.service is {state or (err or '').strip()[:120]!r} (is-active exited {rc})"
    if ok:
        reachable, why = user_manager_reachable(env, node)
        if not reachable:
            ok, detail = False, f"{detail}; {why}: not proof the unit is stopped (fail closed)"
    return Check(f"{node.name}:unit_not_running", ok,
                 detail + ("" if ok else "; refusing to start a second voter (run kill-switch first)"))


def voter_guardrail_checks(ns: argparse.Namespace, env: Env, plan: VoterPlan) -> tuple[list[Check], dict[str, list[str]]]:
    """All voter-preflight checks on every node (read-only)."""
    slo = merge_slo(DEFAULT_SLO, getattr(ns, "slo_config", None), getattr(ns, "slo", []) or [])
    checks: list[Check] = []
    launches: dict[str, list[str]] = {}
    for node in plan.nodes:
        checks.append(check_node_non_root(env, node))
        checks.append(check_node_home(env, node))
        checks.append(check_ports_free_ss(env, node, plan.ports))
        if node.local:
            checks.append(check_ports_bindable(env, node, plan.ports))
        checks.append(check_unit_inactive(env, node))
        probe, argv = check_server_help(env, plan, node)
        checks.append(probe)
        if probe.ok:
            problems = voter_argv_problems(argv)
            checks.append(Check(f"{node.name}:launch_argv", not problems, "; ".join(problems) or shlex.join(argv),
                                fatal=bool(problems)))
            launches[node.name] = argv
    skew = float(slo["max_clock_skew_secs"])
    checks += check_k3s_snapshots(env, ns, plan, skew)
    return checks, launches


def coresident_mirror_checks(ns: argparse.Namespace, env: Env) -> list[Check]:
    """`preflight` in co-resident mode (config has `voters`): user scope,
    non-root, mirror status port free on this host, K3s snapshots fresh."""
    checks = [Check("coresident_user_scope", getattr(ns, "systemd_scope", "system") == "user",
                    f"--systemd-scope {getattr(ns, 'systemd_scope', None)!r} (co-resident mode needs `user`)",
                    fatal=True)]
    euid = env.geteuid()
    sudo = [k for k in ("SUDO_UID", "SUDO_USER", "SUDO_COMMAND") if env.getenv(k)]
    checks.append(Check("coresident_non_root", euid != 0 and not sudo,
                        f"euid={euid}" + (f"; under sudo ({sudo})" if sudo else ""), fatal=True))
    try:
        plan = parse_voter_plan(ns.voters_config, ns.status_addr)
    except SoakError as exc:
        checks.append(Check("voters_config", False, str(exc), fatal=True))
        return checks
    here = VoterNode("local", (), plan.nodes[0].home, plan.nodes[0].data_dir, {})
    status = {"mirror_status": plan.status_port}
    checks.append(check_ports_free_ss(env, here, status))
    checks.append(check_ports_bindable(env, here, status))
    slo = merge_slo(DEFAULT_SLO, ns.slo_config, ns.slo)
    checks += check_k3s_snapshots(env, ns, plan, float(slo["max_clock_skew_secs"]))
    return checks


def _voter_plan(ns: argparse.Namespace) -> VoterPlan:
    return parse_voter_plan(ns.voters_config, getattr(ns, "status_addr", DEFAULT_STATUS_ADDR))


def cmd_voter_preflight(ns: argparse.Namespace, env: Env) -> int:
    plan = _voter_plan(ns)
    checks, launches = voter_guardrail_checks(ns, env, plan)
    ok = all(c.ok for c in checks)
    env.out(json.dumps({"schema": VOTER_SCHEMA, "mode": "voter-preflight", "ok": ok, "ports": plan.ports,
                        "launch": {n.name: node_argv(n, launches[n.name]) for n in plan.nodes if n.name in launches},
                        "checks": [c.as_dict() for c in checks]}, indent=2, sort_keys=True) + "\n")
    return EXIT_OK if ok else EXIT_FAIL


#: ``systemctl --user is-active`` exit statuses that (with state
#: ``inactive`` / ``failed``) prove a unit is not running: 3 (LSB "program
#: is not running") and 4 (systemd >= 262 for a unit that is not loaded at
#: all - an absent mirror or an unloaded transient voter: "no such unit").
IS_ACTIVE_STOPPED_EXITS = (3, 4)


def confirmed_inactive(rc: int, out: str) -> bool:
    """``systemctl --user is-active`` says a unit is not running only with
    exit status 3 or 4 (:data:`IS_ACTIVE_STOPPED_EXITS`) AND state
    ``inactive`` / ``failed``. Anything else - exit 0 (active / reloading),
    ``activating`` / ``deactivating``, an unreachable user manager or D-Bus
    (exit 1, no state), ``unknown``, any other exit - is NOT proof: fail
    closed. Callers ALSO prove the user manager reachable
    (:func:`user_manager_reachable`) before trusting it."""
    return rc in IS_ACTIVE_STOPPED_EXITS and out.strip() in ("inactive", "failed")


def user_manager_argv(node: VoterNode) -> list[str]:
    """``systemctl --user show-environment`` (exit 0 only when the user
    manager answered over D-Bus); its output is discarded, never logged."""
    return node_argv(node, ["systemctl", "--user", "show-environment"])


def user_manager_reachable(env: Env, node: VoterNode) -> tuple[bool, str]:
    rc, _out, err = env.run(user_manager_argv(node), 30.0)
    if rc != 0:
        return False, f"user manager unreachable (show-environment exited {rc}: {err.strip()[:120]!r})"
    return True, ""


def confirmed_stopped(env: Env, node: VoterNode, unit: str) -> tuple[bool, str]:
    """``is-active`` proves ``unit`` stopped (:func:`confirmed_inactive`) AND
    the user manager that answered is reachable: an exit 3/4 + ``inactive``
    from a dead bus is never proof."""
    rc, out, err = env.run(user_systemctl(node, "is-active", unit), 30.0)
    detail = f"is-active exited {rc}: {(out.strip() or err.strip())[:120]!r}"
    if not confirmed_inactive(rc, out):
        return False, detail
    reachable, why = user_manager_reachable(env, node)
    return reachable, detail if reachable else f"{detail}; {why}"


def confirmed_active(rc: int, out: str) -> bool:
    return rc == 0 and out.strip() == "active"


def stop_user_unit(env: Env, node: VoterNode, unit: str, label: str) -> list[Check]:
    """Stop + reset-failed ONE rk-shadow-* user unit and prove it inactive.
    A failed ``stop`` (other than 5 = not loaded) or an unproven state is a
    failed check; ``reset-failed`` is best effort (it never decides)."""
    steps: list[Check] = []
    rc, out, err = env.run(user_systemctl(node, "stop", unit), 120.0)
    if rc not in (0, 5):  # 5 = unit not loaded: nothing to stop
        steps.append(Check(f"{label}stop:{unit}", False, f"exited {rc}: {(err or out).strip()[:200]}"))
    env.run(user_systemctl(node, "reset-failed", unit), 30.0)
    stopped, detail = confirmed_stopped(env, node, unit)
    steps.append(Check(f"{label}inactive:{unit}", stopped, detail))
    return steps


def start_watchdog_timer(env: Env, plan: VoterPlan, node: VoterNode) -> Check:
    """Start (or keep) the host's K3s-health watchdog timer, then PROVE it
    active. Only a proven-active timer lets a voter start on that host."""
    timer = WATCHDOG_UNITS[0]
    rc, out, err = env.run(user_systemctl(node, "is-active", timer), 30.0)
    if confirmed_active(rc, out):
        detail = f"{timer} already active (kept)"
    else:
        rc, out, err = env.run(node_argv(node, watchdog_timer_argv(plan, node)), 60.0)
        if rc != 0:
            return Check(f"{node.name}:watchdog_timer", False,
                         f"systemd-run exited {rc}: {(err or out).strip()[:300]}")
        detail = (err or out).strip()[:200] or f"started {timer}"
    rc, out, err = env.run(user_systemctl(node, "is-active", timer), 30.0)
    if not confirmed_active(rc, out):
        return Check(f"{node.name}:watchdog_timer", False,
                     f"{timer} not proven active (is-active exited {rc}: {(out.strip() or err.strip())[:120]!r})")
    return Check(f"{node.name}:watchdog_timer", True, f"{detail}; {timer} active")


#: ``ss`` socket-owner field: ``users:(("<comm>",pid=<n>,fd=<n>),...)``.
#: Parsed STRICTLY: a comm containing ``"`` (which could fake a
#: ``,pid=<n>,`` sequence) makes the whole field unparseable = no owner.
_SS_USERS_RE = re.compile(r'users:\((?:\("[^"]*",pid=[0-9]+,fd=[0-9]+\),?)+\)')
_SS_PID_RE = re.compile(r'\("[^"]*",pid=([0-9]+),fd=[0-9]+\)')


def parse_ss_owned_listeners(text: str) -> tuple[Optional[list[tuple[str, str, int, frozenset[int]]]], str]:
    """``ss -ltnup`` -> ``[(proto, local_host, port, owner_pids)]`` for every
    listening TCP / bound UDP socket. ``owner_pids`` is empty when ``ss``
    could not attribute the socket (another user's process, or an
    unparseable owner field): such a socket NEVER proves a voter up. Missing
    header or an unparseable row -> ``(None, reason)`` (fail closed)."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines or lines[0].split()[:1] != ["Netid"]:
        return None, "`ss -ltnup` output has no `Netid` header (unreadable)"
    out: list[tuple[str, str, int, frozenset[int]]] = []
    for line in lines[1:]:
        cols = line.split(None, 6)
        if len(cols) < 6 or cols[0] not in ("tcp", "udp"):
            return None, f"unparseable `ss -ltnup` row {line[:160]!r}"
        host, sep, port = cols[4].rpartition(":")
        if not sep or not host or not re.fullmatch(r"[0-9]{1,5}", port):
            return None, f"unparseable local address in `ss -ltnup` row {line[:160]!r}"
        owner = cols[6].strip() if len(cols) > 6 else ""
        pids = frozenset(int(p) for p in _SS_PID_RE.findall(owner)) if _SS_USERS_RE.fullmatch(owner) else frozenset()
        out.append((cols[0], host, int(port), pids))
    return out, ""


def _ss_host_ip(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    h = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        return None


def listen_addr_matches(configured: str, local: str) -> bool:
    """Is an ``ss`` local address (host part) EXACTLY the voter's configured
    bind host? ``127.0.0.1`` never matches ``127.0.0.2`` nor a wildcard; a
    wildcard matches only when the wildcard itself is configured
    (``0.0.0.0`` <-> ``0.0.0.0``; ``::`` <-> ``[::]`` / ``*`` (ss's dual-stack
    wildcard)). A scoped (``%iface``) listener is never the configured one."""
    cfg = _ss_host_ip(configured)
    if local == "*":
        return cfg is not None and cfg.version == 6 and cfg.is_unspecified
    loc = _ss_host_ip(local)
    if cfg is None or loc is None:
        return False
    return cfg == loc


def voter_main_pid_argv(node: VoterNode, unit: str) -> list[str]:
    """`systemctl --user show --property=MainPID -- <rk-shadow-* unit>` (read-only)."""
    if not KILL_SWITCH_UNIT.match(unit):
        raise SoakError(f"refusing to touch unit {unit!r}: only rk-shadow-* user units")
    return node_argv(node, ["systemctl", "--user", "show", "--property=MainPID", "--", unit])


def _voter_poll(env: Env, plan: VoterPlan, node: VoterNode) -> tuple[str, str]:
    """ONE readiness poll of ONE launched voter: ``("up", why)`` = ``active``
    with a TCP listener on EXACTLY its configured ``bind_host:api_port``
    (:func:`listen_addr_matches`) OWNED by the unit's ``MainPID`` (``ss -p``
    socket owner): a listener on another address of the same port, or one
    owned by any other process, never counts (R10); ``("wait", why)`` =
    ``activating`` / ``reloading``, or ``active`` but not listening yet (an HA
    voter binds HTTPS only after its quorum-backed startup check, i.e. once
    a majority of voters runs); ``("fail", why)`` = exited (``inactive`` /
    ``failed``) or an unprovable state / unreadable ``ss`` (fail closed)."""
    unit = f"{node.unit}.service"
    rc, out, err = env.run(user_systemctl(node, "is-active", unit), 30.0)
    state = out.strip()
    if confirmed_inactive(rc, out):
        return "fail", (f"{unit} exited during startup (is-active exited {rc}: {state!r}); "
                        "check its journal (`journalctl --user -u " + unit + "`)")
    if state in ("activating", "reloading") and rc != 1:
        return "wait", f"{unit} still {state}"
    if not confirmed_active(rc, out):
        return "fail", f"{unit} state unprovable (is-active exited {rc}: {(state or err.strip())[:120]!r}); refusing"
    prc, pout, perr0 = env.run(voter_main_pid_argv(node, unit), 30.0)
    pid_s = next((ln.partition("=")[2].strip() for ln in pout.splitlines() if ln.startswith("MainPID=")), "")
    if prc != 0 or not re.fullmatch(r"[0-9]{1,10}", pid_s):
        return "fail", (f"{unit} MainPID unprovable (`systemctl --user show` exited {prc}: "
                        f"{(perr0.strip() or pout.strip())[:120]!r}); refusing")
    main_pid = int(pid_s)
    if main_pid == 0:
        return "fail", f"{unit} is active but has no MainPID; refusing"
    want = f"{plan.bind_host}:{plan.api_port}"
    src, sout, serr = env.run(node_argv(node, ["ss", "-ltnup"]), 30.0)
    rows, perr = parse_ss_owned_listeners(sout) if src == 0 else (None, f"`ss -ltnup` exited {src}: "
                                                                         f"{(serr or sout).strip()[:120]}")
    if rows is None:
        return "fail", f"cannot prove {unit} listening: {perr} (fail closed)"
    on_port = [r for r in rows if r[0] == "tcp" and r[2] == plan.api_port]
    if any(listen_addr_matches(plan.bind_host, h) and main_pid in pids for _, h, _, pids in on_port):
        return "up", f"{unit} active, MainPID {main_pid} listening on {want}"
    if on_port:
        seen = [f"{h}:{p} pids={sorted(pids)}" for _, h, p, pids in on_port][:4]
        return "wait", (f"{unit} active but no listener on exactly {want} owned by MainPID {main_pid} "
                        f"(port {plan.api_port} held by {seen})")
    return "wait", f"{unit} active but {want} not listening yet"


def verify_voters_started(env: Env, plan: VoterPlan, nodes: list[VoterNode]) -> list[Check]:
    """Bounded startup verification of the WHOLE launched voter set (R9): run
    only after EVERY voter was submitted - a fresh HA voter binds its HTTPS
    listener only once a quorum of voters runs, so a per-voter wait before
    launching the next one deadlocks. Each poll (every
    :data:`VOTER_STARTUP_POLL_SECS`, at most :data:`VOTER_STARTUP_POLLS`)
    checks EVERY voter (:func:`_voter_poll`); success needs ALL voters
    ``active`` + listening in the same poll for
    :data:`VOTER_STARTUP_STABLE_POLLS` consecutive polls, so a voter that
    came up and then died while the others stabilized is caught. ANY voter
    exiting or becoming unprovable fails at once; the deadline fails too.
    Returns one ``<node>:startup`` check per voter plus ``voters:startup``
    (the set verdict, ok only when every voter is proven up)."""
    stable = 0
    last: dict[str, tuple[str, str]] = {n.name: ("wait", "never polled") for n in nodes}
    for attempt in range(VOTER_STARTUP_POLLS):
        if attempt:
            env.sleep(VOTER_STARTUP_POLL_SECS)
        for node in nodes:
            last[node.name] = _voter_poll(env, plan, node)
            if last[node.name][0] == "fail":
                break
        failed = [n for n in nodes if last[n.name][0] == "fail"]
        if failed:
            bad = failed[0].name
            return [*(Check(f"{n.name}:startup", n.name != bad and last[n.name][0] == "up",
                            last[n.name][1] if n.name == bad else
                            f"{last[n.name][1]}; voter set aborted: {bad} failed") for n in nodes),
                    Check("voters:startup", False, f"{bad} failed during startup: {last[bad][1]}")]
        if all(last[n.name][0] == "up" for n in nodes):
            stable += 1
            if stable >= VOTER_STARTUP_STABLE_POLLS:
                return [*(Check(f"{n.name}:startup", True,
                                f"{last[n.name][1]} ({stable}/{VOTER_STARTUP_STABLE_POLLS} whole-set polls)")
                          for n in nodes),
                        Check("voters:startup", True, f"all {len(nodes)} voters active + listening in "
                                                      f"{stable} consecutive polls")]
        else:
            stable = 0
    return [*(Check(f"{n.name}:startup", False,
                    f"not proven up within {VOTER_STARTUP_POLLS} polls x {VOTER_STARTUP_POLL_SECS:g}s: "
                    f"{last[n.name][1]}; refusing") for n in nodes),
            Check("voters:startup", False, "voter set not proven up (all active + listening, stable) within "
                                           f"{VOTER_STARTUP_POLLS} polls; refusing")]


def stagger_problem(ns: argparse.Namespace) -> str:
    """``""`` when the stagger knobs respect the user-decided floors."""
    secs, quiet = getattr(ns, "stagger_secs", None), getattr(ns, "stagger_quiet_secs", None)
    wait, poll = getattr(ns, "stagger_max_wait_secs", None), getattr(ns, "stagger_poll_secs", None)
    ints = (secs, quiet, wait)
    if any(isinstance(v, bool) or not isinstance(v, int) for v in ints):
        return f"stagger knobs must be integers, got {ints!r}"
    if secs < STAGGER_MIN_SECS:
        return f"--stagger-secs must be >= {STAGGER_MIN_SECS}, got {secs}"
    if quiet < STAGGER_MIN_QUIET_SECS:
        return f"--stagger-quiet-secs must be >= {STAGGER_MIN_QUIET_SECS}, got {quiet}"
    if wait < secs:
        return f"--stagger-max-wait-secs must be >= --stagger-secs ({secs}), got {wait}"
    if not is_finite_number(poll) or not 1 <= poll <= 60:
        return f"--stagger-poll-secs must be in [1, 60], got {poll!r}"
    return ""


def k3s_slow_took_probe(env: Env, node: VoterNode, secs: int) -> dict[str, Any]:
    """READ-ONLY: the K3s etcd lines of ``node``'s host in the last ``secs``
    whose ``took`` is >= :data:`K3S_SLOW_TOOK_SECS` (any kind: slow
    fdatasync, slow apply, ...), and how many of them are slow APPLIES.
    ``{"ok": False, "error": ...}`` when the journal cannot be read (never a
    quiet K3s: fail closed)."""
    rc, out, err = env.run(node_argv(node, k3s_journal_argv(secs)), 30.0)
    if rc != 0:
        return {"ok": False, "error": f"`journalctl -u k3s` exited {rc}: {(err or out).strip()[:200]}"}
    blind = next((m for m in K3S_JOURNAL_BLIND_MARKERS if m in err or m in out), "")
    if blind:  # a blind read is never a quiet K3s
        return {"ok": False, "error": f"`journalctl -u k3s` cannot read the system journal ({blind!r})"}
    slow = applies = 0
    excerpt = ""
    for line in out.splitlines():
        took = etcd_took_secs(line)
        if took is None or took < K3S_SLOW_TOOK_SECS:
            continue
        slow += 1
        if _APPLY_SLOW_RE.search(line):
            applies += 1
        excerpt = excerpt or line[:WATCHDOG_JOURNAL_EXCERPT_CHARS]
    return {"ok": True, "slow": slow, "slow_applies": applies, "excerpt": excerpt}


def stagger_gate(env: Env, ns: argparse.Namespace, plan: VoterPlan, launched: list[VoterNode],
                 last_launch: Optional[float], first_launch: Optional[float], label: str,
                 require_all_up: bool) -> Check:
    """Block until the next step of a staggered deploy may run: every
    launched voter healthy (never exited; with >= 2 launched, or
    ``require_all_up``, all ``active`` + listening, i.e. quorum formed), at
    least ``--stagger-secs`` since the last launch, and NO K3s etcd ``took``
    >= 1 s on ANY host in the trailing ``--stagger-quiet-secs``. Fails (the
    caller stops every launched voter) at once when a launched voter exits
    or when any host's K3s logs a slow apply (>= 1 s) after the first voter
    started; fails after ``--stagger-max-wait-secs`` without the gate."""
    deadline = env.now() + ns.stagger_max_wait_secs
    while True:
        now = env.now()
        states: dict[str, tuple[str, str]] = {}
        for node in launched:
            states[node.name] = _voter_poll(env, plan, node)
            if states[node.name][0] == "fail":
                return Check(label, False, f"ABORT: {node.name} failed during the staggered deploy: "
                                           f"{states[node.name][1]}")
        waiting: list[str] = []
        for node in plan.nodes:
            probe = k3s_slow_took_probe(env, node, ns.stagger_quiet_secs)
            if probe["ok"] and probe["slow_applies"] and first_launch is not None:
                since = max(1, math.ceil(now - first_launch))
                if since < ns.stagger_quiet_secs:  # only what happened since the first voter start
                    probe = k3s_slow_took_probe(env, node, since)
                if probe["ok"] and probe["slow_applies"]:
                    return Check(label, False, f"ABORT: {node.name}'s K3s logged {probe['slow_applies']} slow "
                                               f"apply(s) >= {K3S_SLOW_TOOK_SECS} s during the staggered deploy: "
                                               f"{probe['excerpt']}")
                probe = k3s_slow_took_probe(env, node, ns.stagger_quiet_secs)
            if not probe["ok"]:
                waiting.append(f"{node.name}: {probe['error']}")
            elif probe["slow"]:
                waiting.append(f"{node.name}: {probe['slow']} K3s etcd `took` >= {K3S_SLOW_TOOK_SECS} s in the "
                               f"last {ns.stagger_quiet_secs}s")
        if require_all_up or len(launched) >= 2:
            waiting += [f"{n}: {why}" for n, (st, why) in states.items() if st != "up"]
        if last_launch is not None and now - last_launch < ns.stagger_secs:
            waiting.append(f"{now - last_launch:.0f}s since the last voter start < --stagger-secs "
                           f"{ns.stagger_secs}")
        if not waiting:
            return Check(label, True, f"{len(launched)} voter(s) healthy, no K3s etcd `took` >= "
                                      f"{K3S_SLOW_TOOK_SECS} s on any host in the last {ns.stagger_quiet_secs}s")
        if now >= deadline:
            return Check(label, False, f"ABORT: gate not met within {ns.stagger_max_wait_secs}s: "
                                       f"{'; '.join(waiting)[:600]}")
        env.sleep(ns.stagger_poll_secs)


def cmd_voter_deploy(ns: argparse.Namespace, env: Env) -> int:
    """voter-preflight; only when EVERY check passes, start the voters. Per
    host: data dir, ``watchdog-arm`` (K3s baseline before any voter can
    disturb K3s), the watchdog timer - started AND proven active - and only
    THEN the voter, so no voter ever runs unmonitored. EVERY voter is
    launched (each ``systemd-run`` must succeed) BEFORE any readiness wait
    (R9: an HA voter binds HTTPS only once a quorum runs), then the WHOLE
    set must pass :func:`verify_voters_started` (all active + listening,
    stable). Any failed step - a launch, a voter exiting at any point, an
    unprovable state, the deadline - stops (and proves inactive) EVERY voter
    this run launched, and deploy exits non-zero with ``ok=false``.

    STAGGERED (:data:`STAGGER_MIN_SECS`): before each voter, and once more
    after the last, :func:`stagger_gate` must pass, so voters start one at a
    time >= ``--stagger-secs`` apart with every host's K3s quiet, and a slow
    K3s apply during the deploy aborts it."""
    plan = _voter_plan(ns)
    checks, launches = voter_guardrail_checks(ns, env, plan)
    stagger_why = stagger_problem(ns)
    checks.append(Check("stagger", not stagger_why, stagger_why or
                        f"voters start one at a time >= {ns.stagger_secs}s apart, each after "
                        f"{ns.stagger_quiet_secs}s with no K3s etcd `took` >= {K3S_SLOW_TOOK_SECS} s on any host"))
    ok = all(c.ok for c in checks)
    started: list[str] = []
    voters_up: list[VoterNode] = []
    steps: list[Check] = []
    failed = False
    proven = False
    if ok and not _strict_bool(ns, "dry_run"):
        first_launch: Optional[float] = None
        last_launch: Optional[float] = None
        for node in plan.nodes:
            gate = stagger_gate(env, ns, plan, voters_up, last_launch, first_launch,
                                f"{node.name}:stagger_gate", require_all_up=False)
            steps.append(gate)
            if not gate.ok:
                failed = True
                break
            argv = launches[node.name]
            problems = voter_argv_problems(argv)
            if problems:  # re-validated right before exec
                steps.append(Check(f"{node.name}:launch", False, "; ".join(problems)))
                failed = True
                break
            rc, out, err = env.run(node_argv(node, ["mkdir", "-p", "-m", "0700", "--", node.data_dir]), 30.0)
            if rc != 0:
                steps.append(Check(f"{node.name}:data_dir", False, f"mkdir exited {rc}: {(err or out).strip()[:200]}"))
                failed = True
                break
            # K3s-health kill switch FIRST: baseline captured before the voter
            # can disturb K3s; a refused arm starts nothing on this host.
            rc, out, err = env.run(node_argv(node, watchdog_arm_argv(plan, node)), 60.0)
            steps.append(Check(f"{node.name}:watchdog_arm", rc == 0, (err or out).strip()[:300]))
            if rc != 0:
                failed = True
                break
            timer = start_watchdog_timer(env, plan, node)
            steps.append(timer)
            if not timer.ok:
                failed = True
                break
            started.append(f"{node.name}:{WATCHDOG_UNIT}")
            rc, out, err = env.run(node_argv(node, argv), 60.0)
            last_launch = env.now()
            first_launch = last_launch if first_launch is None else first_launch
            steps.append(Check(f"{node.name}:launch", rc == 0, (err or out).strip()[:300] or f"started {node.unit}"))
            voters_up.append(node)  # even a failed systemd-run may have left a unit: always stopped on rollback
            if rc != 0:
                failed = True
                break
            started.append(node.unit)
            # NO per-voter readiness wait here: readiness is proven for the WHOLE set below
        if not failed:
            gate = stagger_gate(env, ns, plan, voters_up, last_launch, first_launch, "voters:stagger_gate",
                                require_all_up=True)
            steps.append(gate)
            failed = not gate.ok
        if not failed:
            # systemd-run 0 = unit ACCEPTED, not running: prove the whole set up
            ups = verify_voters_started(env, plan, voters_up)
            steps += ups
            failed = not all(c.ok for c in ups)
            proven = not failed and len(voters_up) == len(plan.nodes)
    rolled_back: list[str] = []
    if failed:
        # never leave a part-deployed (sub-quorum) or half-failed voter set running
        for node in voters_up:
            rb = stop_user_unit(env, node, f"{node.unit}.service", f"{node.name}:rollback:")
            steps += rb
            if all(c.ok for c in rb):
                rolled_back.append(node.unit)
    deployed = (ok and proven and not failed and not _strict_bool(ns, "dry_run")
                and len(started) == 2 * len(plan.nodes) and all(c.ok for c in steps))
    env.out(json.dumps({"schema": VOTER_SCHEMA, "mode": "voter-deploy", "ok": deployed or (ok and ns.dry_run),
                        "dry_run": ns.dry_run, "preflight_ok": ok, "started": started, "rolled_back": rolled_back,
                        "launch": {n.name: node_argv(n, launches[n.name]) for n in plan.nodes if n.name in launches},
                        "watchdog": {n.name: node_argv(n, watchdog_timer_argv(plan, n)) for n in plan.nodes},
                        "checks": [c.as_dict() for c in checks], "steps": [c.as_dict() for c in steps]},
                       indent=2, sort_keys=True) + "\n")
    if steps and not all(c.ok for c in steps):
        env.log("voter deploy stopped part-way (voters started by this run were stopped); run "
                "`shadow_soak.py kill-switch --config ...` to remove the watchdog timers too")
    return EXIT_OK if deployed or (ok and ns.dry_run) else EXIT_FAIL


def list_units_argv(node: VoterNode) -> list[str]:
    """READ-ONLY discovery of every loaded ``rk-shadow-*`` user unit."""
    return node_argv(node, ["systemctl", "--user", "list-units", "--all", "--plain", "--no-legend", "--no-pager",
                            "--", "rk-shadow-*"])


def discover_shadow_units(env: Env, node: VoterNode, label: str) -> tuple[list[str], Optional[Check]]:
    """Every loaded unit on ``node``'s host matching :data:`KILL_SWITCH_UNIT`
    (the WIDE stop class: an older renderer's ``rk-shadow-mirror-A_B.service``
    is found too). A failed discovery is returned as a failed check (fail
    closed: callers then never purge / never drop the watchdog timer)."""
    rc, out, err = env.run(list_units_argv(node), 30.0)
    if rc != 0:
        return [], Check(f"{label}list-units", False,
                         f"rk-shadow-* unit discovery exited {rc}: {(err or out).strip()[:200]}")
    listed: list[str] = []
    for line in out.splitlines():
        words = line.split()
        if words and words[0] in ("●", "*"):
            words = words[1:]
        if words and KILL_SWITCH_UNIT.match(words[0]) and words[0] not in listed:
            listed.append(words[0])
    return listed, None


def kill_switch_units(node: VoterNode, mirror_unit: str) -> list[str]:
    units = [f"{node.unit}.service", mirror_unit, *HEALTH_UNITS, *WATCHDOG_UNITS]
    bad = [u for u in units if not KILL_SWITCH_UNIT.match(u)]
    if bad:
        raise SoakError(f"kill-switch refuses non rk-shadow-* units {bad}")
    return units


def user_systemctl(node: VoterNode, verb: str, unit: str) -> list[str]:
    """`systemctl --user <verb> -- <unit>`: refuses any non-`rk-shadow-*` unit."""
    if not KILL_SWITCH_UNIT.match(unit):
        raise SoakError(f"refusing to touch unit {unit!r}: only rk-shadow-* user units")
    if verb not in ("stop", "reset-failed", "is-active"):
        raise SoakError(f"refusing systemctl verb {verb!r}")
    return node_argv(node, ["systemctl", "--user", verb, "--", unit])


def host_helper_argv(python: str, op: str, *args: str) -> list[str]:
    """``<python> -I -c HOST_HELPERS_PY <op> <args>``: the shared host-side
    helper, run ON the voter host (wrap it with :func:`node_argv`)."""
    if op not in HOST_HELPER_OPS:
        raise SoakError(f"unknown host helper op {op!r}")
    return [python, "-I", "-c", HOST_HELPERS_PY, op, *args]


def purge_argv(plan: VoterPlan, node: VoterNode) -> list[str]:
    """Purge of ONE voter data dir, after the same rule as config time, by
    :data:`HOST_HELPERS_PY` ``purge`` ON THAT HOST: it canonicalizes that
    host's ``$HOME``, refuses any target outside ``<realpath $HOME>/rk-shadow/``
    (:func:`purge_plan`), then deletes through ``O_NOFOLLOW`` directory fds
    walked from ``/`` (:func:`purge_tree_nofollow`, :data:`PURGE_HELPER_PY`):
    no pathname ``rm``, no symlink ever followed, even under a concurrent
    swap."""
    problem = voter_data_dir_problem(node.data_dir, node.home)
    if problem:
        raise SoakError(f"refusing to purge {node.data_dir!r}: {problem}")
    return node_argv(node, host_helper_argv(plan.python, "purge", node.home, node.data_dir))


def cmd_kill_switch(ns: argparse.Namespace, env: Env) -> int:
    """ONE command: on every voter host stop + reset-failed the voter unit,
    the mirror unit and the health timer (user units only), prove none is
    still active, and only with --purge-data delete the voter data dirs."""
    if not isinstance(ns.voters_config, dict):
        raise SoakError("kill-switch needs a config `voters` section")
    if env.geteuid() == 0 or any(env.getenv(k) for k in ("SUDO_UID", "SUDO_USER", "SUDO_COMMAND")):
        raise SoakError("kill-switch refuses root / sudo: the voters are the operator's own user units")
    plan = _voter_plan(ns)
    purge = _strict_bool(ns, "purge_data")
    steps: list[Check] = []
    plans = {n.name: kill_switch_units(n, ns.mirror_unit) for n in plan.nodes}
    if _strict_bool(ns, "dry_run"):
        env.out(json.dumps({"schema": VOTER_SCHEMA, "mode": "kill-switch", "dry_run": True, "ok": True,
                            "units": plans, "purge": [n.data_dir for n in plan.nodes] if purge else []},
                           indent=2, sort_keys=True) + "\n")
        return EXIT_OK
    discovered: dict[str, list[str]] = {}
    for node in plan.nodes:
        # the configured units PLUS every loaded rk-shadow-* unit there (an
        # older renderer's mirror name included); the watchdog timer last
        listed, lcheck = discover_shadow_units(env, node, f"{node.name}:")
        node_steps: list[Check] = [lcheck] if lcheck else []
        discovered[node.name] = [u for u in listed if u not in plans[node.name]]
        units = [*(u for u in plans[node.name] if u not in WATCHDOG_UNITS), *discovered[node.name],
                 *(u for u in plans[node.name] if u in WATCHDOG_UNITS)]
        for unit in units:
            node_steps += stop_user_unit(env, node, unit, f"{node.name}:")
        steps += node_steps
        # a failed stop, an unreachable user manager or any unproven state
        # keeps the data (fail closed)
        node_ok = all(c.ok for c in node_steps)
        if not purge:
            continue
        if not node_ok:
            steps.append(Check(f"{node.name}:purge", False, "units not proven stopped; data kept"))
            continue
        live = check_node_home(env, node)
        if not live.ok:
            steps.append(Check(f"{node.name}:purge", False, f"home check failed, data kept: {live.detail}"))
            continue
        rc, out, err = env.run(purge_argv(plan, node), 300.0)
        steps.append(Check(f"{node.name}:purge", rc == 0, (out.strip() or err.strip())[:300]
                           or f"purge exited {rc}"))
    ok = all(c.ok for c in steps)
    env.out(json.dumps({"schema": VOTER_SCHEMA, "mode": "kill-switch", "dry_run": False, "ok": ok, "units": plans,
                        "discovered": discovered, "purge_data": purge, "steps": [c.as_dict() for c in steps]}, indent=2, sort_keys=True) + "\n")
    return EXIT_OK if ok else EXIT_FAIL


# ---------------------------------------------------------------------------
# K3s-health kill-switch watchdog (one per voter host, user timer)
# ---------------------------------------------------------------------------


def watchdog_dir(home: str) -> str:
    """``<home>/rk-shadow/watchdog``: baseline, heartbeat and trip record."""
    return posixpath.join(voter_data_root(home), WATCHDOG_DIRNAME)


def _refuse_privileged(env: Env, what: str) -> None:
    if env.geteuid() == 0 or any(env.getenv(k) for k in ("SUDO_UID", "SUDO_USER", "SUDO_COMMAND")):
        raise SoakError(f"{what} refuses root / sudo: it only ever touches the operator's own rk-shadow-* user units")


def k3s_state(env: Env) -> dict[str, Any]:
    """READ-ONLY K3s unit state (:data:`K3S_NRESTARTS_ARGV`,
    :data:`K3S_ACTIVE_ARGV`): ``{"nrestarts": int|None, "active": bool,
    "state": str}``. Unreadable output is ``None`` / not active."""
    rc, out, err = env.run(list(K3S_NRESTARTS_ARGV), 15.0)
    raw = out.strip()
    nrestarts = int(raw) if rc == 0 and re.fullmatch(r"[0-9]{1,9}", raw) else None
    rc2, out2, err2 = env.run(list(K3S_ACTIVE_ARGV), 15.0)
    state = (out2.strip().splitlines() or [""])[0][:60]
    return {"nrestarts": nrestarts, "nrestarts_raw": (raw or err.strip())[:120], "active": rc2 == 0 and state == "active",
            "state": state or f"unreadable (is-active exited {rc2}: {err2.strip()[:100]})"}


def k3s_journal_argv(secs: int) -> list[str]:
    """READ-ONLY ``journalctl -u k3s --since -<secs>s --no-pager`` (no
    ``-q``: the "not seeing messages from other users" notice must reach
    :func:`k3s_journal_probe`, a blind read is never an empty one)."""
    return [*K3S_JOURNAL_ARGV_PREFIX, f"-{int(secs)}s", "--no-pager"]


#: Go ``time.Duration`` text (etcd zap's ``"took":"1.623331246s"``):
#: ``[-+]`` then one or more ``<decimal><unit>`` parts (``1m2.5s``).
_GO_DURATION_PART_RE = re.compile(r"([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h)")
_GO_DURATION_UNIT_SECS = {"ns": decimal.Decimal("1e-9"), "us": decimal.Decimal("1e-6"),
                          "µs": decimal.Decimal("1e-6"), "μs": decimal.Decimal("1e-6"),
                          "ms": decimal.Decimal("1e-3"), "s": decimal.Decimal(1), "m": decimal.Decimal(60),
                          "h": decimal.Decimal(3600)}
_GO_DURATION = r"[-+]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:ns|us|µs|μs|ms|s|m|h))+"
#: The ``took`` duration of an etcd log line in every shape K3s emits: zap
#: JSON (``"took":"1.6s"``, also backslash-escaped inside another log
#: line), zap console (``{"took": "1.6s"}``), logfmt (``took=1.6s``) and
#: plain text (``took 1.6s``). Never ``expected-duration``.
_ETCD_TOOK_RE = re.compile(r"\btook\b\\?[\"']?\s*[:=]?\s*\\?[\"']?\s*(" + _GO_DURATION + r")(?![A-Za-z0-9])")
_SLOW_FDATASYNC_RE = re.compile(r"slow fdatasync", re.IGNORECASE)
_APPLY_SLOW_RE = re.compile(r"apply request took too long", re.IGNORECASE)
#: journalctl's notices for a read that cannot see the system journal (exit 0).
K3S_JOURNAL_BLIND_MARKERS = ("not seeing messages from other users and the system", "No journal files were found",
                             "insufficient permissions")
WATCHDOG_JOURNAL_EXCERPT_LINES = 5
WATCHDOG_JOURNAL_EXCERPT_CHARS = 400


def parse_go_duration(text: str) -> Optional[decimal.Decimal]:
    """Exact seconds of a Go ``time.Duration`` string (``1.6s``,
    ``1250ms``, ``1m2s``, ``1.234567s``, ``800µs``, ``0``) or None."""
    s = text.strip()
    sign = -1 if s[:1] == "-" else 1
    s = s[1:] if s[:1] in ("-", "+") else s
    if s == "0":
        return decimal.Decimal(0)
    total = decimal.Decimal(0)
    pos = 0
    for m in _GO_DURATION_PART_RE.finditer(s):
        if m.start() != pos:
            return None
        total += decimal.Decimal(m.group(1)) * _GO_DURATION_UNIT_SECS[m.group(2)]
        pos = m.end()
    if pos == 0 or pos != len(s):
        return None
    return sign * total


def etcd_took_secs(line: str) -> Optional[decimal.Decimal]:
    """The ``took`` duration of one etcd log line (seconds), or None."""
    m = _ETCD_TOOK_RE.search(line)
    return parse_go_duration(m.group(1)) if m else None


def fdatasync_rule_problem(rule: Any) -> str:
    """``""`` for a valid ``slow fdatasync`` rule ``{"max_secs",
    "burst_count", "burst_secs"}``: finite numbers with
    ``0 < burst_secs <= max_secs <= WATCHDOG_FDATASYNC_CAP_SECS`` (a burst
    threshold above the single-event limit would be dead: every such event
    already trips alone) and an integer ``1 <= burst_count <=
    WATCHDOG_FDATASYNC_COUNT_CAP`` (1 = the strict "any sync > burst_secs"
    rule). Anything else (missing, bool, NaN, inf, 0, negative) is refused."""
    if not isinstance(rule, dict):
        return f"fdatasync rule must be an object, got {rule!r:.100}"
    mx, count, bsecs = rule.get("max_secs"), rule.get("burst_count"), rule.get("burst_secs")
    if not is_finite_number(mx) or not 0 < mx <= WATCHDOG_FDATASYNC_CAP_SECS:
        return f"--fdatasync-max-secs must be a finite number in (0, {WATCHDOG_FDATASYNC_CAP_SECS:g}], got {mx!r}"
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= WATCHDOG_FDATASYNC_COUNT_CAP:
        return f"--fdatasync-burst-count must be an integer in [1, {WATCHDOG_FDATASYNC_COUNT_CAP}], got {count!r}"
    if not is_finite_number(bsecs) or not 0 < bsecs <= mx:
        return f"--fdatasync-burst-secs must be a finite number in (0, --fdatasync-max-secs {mx!r}], got {bsecs!r}"
    return ""


def resolve_fdatasync_rule(ns: argparse.Namespace, baseline: Any) -> dict[str, Any]:
    """The effective ``slow fdatasync`` rule, per key: the command-line flag
    when given, else the rule persisted by ``watchdog-arm`` in
    ``baseline.json`` (``fdatasync_rule``), else the default. A baseline
    WITHOUT ``fdatasync_rule`` (none yet, or written before the rule existed:
    its legacy ``fdatasync_max_secs`` meant the old strict "> 1 s" rule and is
    ignored) yields the defaults; a corrupt persisted rule yields ``None``
    values, which :func:`fdatasync_rule_problem` refuses (fail closed). The
    result is NOT validated here."""
    if not isinstance(baseline, dict) or "fdatasync_rule" not in baseline:
        stored: dict[str, Any] = dict(FDATASYNC_RULE_DEFAULTS)
    else:
        raw = baseline["fdatasync_rule"]
        stored = raw if isinstance(raw, dict) else {}
    rule: dict[str, Any] = {}
    for key in FDATASYNC_RULE_DEFAULTS:
        flag = getattr(ns, f"fdatasync_{key}", None)
        rule[key] = flag if flag is not None else stored.get(key)
    return rule


def _rule_decimal(value: Any) -> decimal.Decimal:
    """A rule threshold as the exact decimal the operator wrote (``0.1`` is
    0.1, not the binary float just above it), compared with exact durations."""
    return decimal.Decimal(repr(float(value)))


def scan_k3s_journal(text: str, rule: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Count the etcd warnings that precede a K3s etcd leader loss in a K3s
    journal read, against a valid ``slow fdatasync`` ``rule`` (default
    :data:`FDATASYNC_RULE_DEFAULTS`): every ``slow fdatasync``, those that
    took >= ``max_secs`` and those that took strictly > ``burst_secs``
    separately, with the largest (a line whose duration cannot be parsed is
    counted as ``unparsed``, never as slow), and every ``apply request took
    too long`` line, plus short excerpts of the matching lines (fdatasyncs
    that count toward either condition, then applies) and the rule itself.
    An invalid rule counts nothing against it (``None``: fail closed in
    :func:`fdatasync_trip`)."""
    rule = dict(FDATASYNC_RULE_DEFAULTS) if rule is None else rule
    valid = not fdatasync_rule_problem(rule)
    limit = _rule_decimal(rule["max_secs"]) if valid else decimal.Decimal("Infinity")
    burst = _rule_decimal(rule["burst_secs"]) if valid else decimal.Decimal("Infinity")
    fsync = at_max = over_burst = unparsed = apply_slow = 0
    max_secs: Optional[decimal.Decimal] = None
    fsync_lines: list[str] = []
    apply_lines: list[str] = []
    for line in text.splitlines():
        if _SLOW_FDATASYNC_RE.search(line):
            fsync += 1
            took = etcd_took_secs(line)
            if took is None:
                unparsed += 1
                continue
            max_secs = took if max_secs is None or took > max_secs else max_secs
            hit_max, hit_burst = took >= limit, took > burst
            at_max += hit_max
            over_burst += hit_burst
            if (hit_max or hit_burst) and len(fsync_lines) < WATCHDOG_JOURNAL_EXCERPT_LINES:
                fsync_lines.append(line[:WATCHDOG_JOURNAL_EXCERPT_CHARS])
        elif _APPLY_SLOW_RE.search(line):
            apply_slow += 1
            if len(apply_lines) < WATCHDOG_JOURNAL_EXCERPT_LINES:
                apply_lines.append(line[:WATCHDOG_JOURNAL_EXCERPT_CHARS])
    return {"slow_fdatasync": fsync, "slow_fdatasync_at_or_over_max": at_max if valid else None,
            "slow_fdatasync_over_burst_secs": over_burst if valid else None, "slow_fdatasync_unparsed": unparsed,
            "slow_fdatasync_max_secs": None if max_secs is None else float(max_secs),
            "fdatasync_rule": dict(rule) if isinstance(rule, dict) else rule,
            "apply_slow": apply_slow, "fdatasync_excerpt": fsync_lines, "apply_slow_excerpt": apply_lines}


def k3s_journal_probe(env: Env, secs: int, rule: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """READ-ONLY scan (:func:`scan_k3s_journal`, against ``rule``) of the
    last ``secs`` of the K3s journal: ``{"ok": True, "window_secs": secs,
    ...counts}``, or ``{"ok": False, "error": why}`` when journalctl failed,
    is missing or cannot see the system journal (never mistaken for a quiet
    K3s)."""
    rc, out, err = env.run(k3s_journal_argv(secs), 20.0)
    if rc != 0:
        return {"ok": False, "window_secs": secs,
                "error": f"`journalctl -u k3s` exited {rc}: {(err or out).strip()[:200]}"}
    blind = next((m for m in K3S_JOURNAL_BLIND_MARKERS if m in err or m in out), "")
    if blind:
        return {"ok": False, "window_secs": secs,
                "error": f"`journalctl -u k3s` cannot read the system journal ({blind!r}): {err.strip()[:200]}"}
    return {"ok": True, "window_secs": secs, **scan_k3s_journal(out, rule)}


def fdatasync_trip(journal: dict[str, Any]) -> Optional[dict[str, str]]:
    """THE pre-emptive ``slow fdatasync`` decision, shared by every
    ``watchdog-tick`` and the ``watchdog-arm`` refusal, on one successful
    :data:`K3S_JOURNAL_WINDOW_SECS` journal read (:func:`k3s_journal_probe`):
    ``None`` (healthy) or the ``k3s_etcd_slow_fdatasync`` trigger when ANY
    single sync took >= ``max_secs`` (condition ``single``) or at least
    ``burst_count`` syncs each took > ``burst_secs`` (condition ``burst``;
    both: ``single+burst``). Fail closed: an invalid rule or an unreadable
    count trips."""
    rule = journal.get("fdatasync_rule")
    problem = fdatasync_rule_problem(rule)
    if problem:
        return {"trigger": "k3s_etcd_slow_fdatasync", "condition": "rule_invalid",
                "detail": f"invalid slow fdatasync rule (fail closed): {problem}"[:600]}
    at_max, over = journal.get("slow_fdatasync_at_or_over_max"), journal.get("slow_fdatasync_over_burst_secs")
    conds = []
    if not isinstance(at_max, int) or at_max > 0:
        conds.append("single")
    if not isinstance(over, int) or over >= rule["burst_count"]:
        conds.append("burst")
    if not conds:
        return None
    return {"trigger": "k3s_etcd_slow_fdatasync", "condition": "+".join(conds),
            "detail": (f"K3s etcd slow fdatasync [{'+'.join(conds)}] in the last {journal.get('window_secs')}s: "
                       f"{at_max} single >= {rule['max_secs']:g}s (any trips), {over} > {rule['burst_secs']:g}s "
                       f"(burst limit {rule['burst_count']}), {journal.get('slow_fdatasync')} total, max "
                       f"{journal.get('slow_fdatasync_max_secs')}s: {(journal.get('fdatasync_excerpt') or ['?'])[0]}"
                       )[:600]}


def apply_slow_limit(baseline: Any) -> float:
    """The ``apply request took too long`` lines tolerated per
    :data:`K3S_JOURNAL_WINDOW_SECS`: max(FACTOR x arm-time rate per minute,
    FLOOR). A missing / invalid baseline rate counts as 0 (floor only)."""
    rate = baseline.get("k3s_apply_slow_per_min") if isinstance(baseline, dict) else None
    if not is_finite_number(rate) or rate < 0:
        rate = 0.0
    return max(WATCHDOG_APPLY_SLOW_FACTOR * float(rate), float(WATCHDOG_APPLY_SLOW_FLOOR))


def watchdog_tick_due(now: float, voter_started_at: Any, last_beat_ts: Any) -> tuple[bool, int]:
    """``(run the full check now?, cadence secs)`` for a timer firing (every
    :data:`WATCHDOG_FAST_INTERVAL_SECS`): always due during the first
    :data:`WATCHDOG_FAST_WINDOW_SECS` after the voter start (an unknown or
    future start counts as within it), afterwards only once the last
    heartbeat is :data:`WATCHDOG_INTERVAL_SECS` old (half a fast tick of
    timer jitter allowed; no / future heartbeat = due)."""
    if not is_finite_number(voter_started_at) or now - voter_started_at < WATCHDOG_FAST_WINDOW_SECS:
        return True, WATCHDOG_FAST_INTERVAL_SECS
    if not is_finite_number(last_beat_ts):
        return True, WATCHDOG_INTERVAL_SECS
    since = now - last_beat_ts
    return since < 0 or since >= WATCHDOG_INTERVAL_SECS - WATCHDOG_FAST_INTERVAL_SECS / 2, WATCHDOG_INTERVAL_SECS


def watchdog_triggers(baseline: Any, k3s: dict[str, Any], host: dict[str, Any],
                      journal: Optional[dict[str, Any]] = None) -> list[dict[str, str]]:
    """Every reason to kill the soak NOW (empty = healthy). Fail closed: an
    unreadable K3s state, baseline or load average is itself a trigger, an
    unreadable K3s journal once it failed :data:`WATCHDOG_JOURNAL_MAX_FAILURES`
    reads in a row (``journal["failures"]``). The pre-emptive etcd triggers
    (``journal``, :func:`k3s_journal_probe`) fire on the ``slow fdatasync``
    rule of :func:`fdatasync_trip` and on more ``apply request took too
    long`` lines than :func:`apply_slow_limit`."""
    out: list[dict[str, str]] = []
    base = baseline.get("k3s_nrestarts") if isinstance(baseline, dict) else None
    if not (isinstance(base, int) and not isinstance(base, bool) and base >= 0):
        out.append({"trigger": "watchdog_baseline_missing",
                    "detail": "no valid K3s NRestarts baseline (watchdog-arm never ran or its record is corrupt)"})
    elif k3s["nrestarts"] is None:
        out.append({"trigger": "k3s_nrestarts_unreadable",
                    "detail": f"`systemctl show k3s -p NRestarts --value` unreadable: {k3s['nrestarts_raw']!r}"})
    elif k3s["nrestarts"] != base:
        out.append({"trigger": "k3s_restarted",
                    "detail": f"k3s NRestarts {base} at soak start -> {k3s['nrestarts']} now"})
    if not k3s["active"]:
        out.append({"trigger": "k3s_not_active", "detail": f"`systemctl is-active k3s` = {k3s['state']!r}"})
    lpc = host.get("load_per_cpu")
    if not is_finite_number(lpc):
        out.append({"trigger": "host_load_unreadable", "detail": str(host.get("error", "no load average"))})
    elif lpc > WATCHDOG_LOAD_FACTOR:
        out.append({"trigger": "host_overloaded",
                    "detail": f"1-min load {host['loadavg'][0]:.2f} > {WATCHDOG_LOAD_FACTOR:g} x {host['ncpu']} cores"})
    if journal is None:
        return out
    if not journal.get("ok"):
        failures = journal.get("failures")
        if not isinstance(failures, int) or failures >= WATCHDOG_JOURNAL_MAX_FAILURES:
            out.append({"trigger": "k3s_journal_unreadable",
                        "detail": f"{failures} consecutive K3s journal reads failed (limit "
                                  f"{WATCHDOG_JOURNAL_MAX_FAILURES}): {journal.get('error', '?')}"[:500]})
        return out
    fsync_trip = fdatasync_trip(journal)
    if fsync_trip is not None:
        out.append(fsync_trip)
    applies, limit = journal.get("apply_slow"), apply_slow_limit(baseline)
    if not isinstance(applies, int) or applies > limit:
        out.append({"trigger": "k3s_etcd_apply_slow_burst",
                    "detail": (f"{applies} 'apply request took too long' lines in the last {journal.get('window_secs')}s"
                               f" > max({WATCHDOG_APPLY_SLOW_FACTOR} x baseline "
                               f"{baseline.get('k3s_apply_slow_per_min') if isinstance(baseline, dict) else None}/min, "
                               f"{WATCHDOG_APPLY_SLOW_FLOOR}) = {limit:g}: "
                               f"{(journal.get('apply_slow_excerpt') or ['?'])[0]}")[:600]})
    return out


def _read_local_json(path: str) -> tuple[str, Any]:
    """``("ok", doc)``, ``("missing", None)`` or ``("error", reason)``."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(1 * MIB)
    except FileNotFoundError:
        return "missing", None
    except OSError as exc:
        return "error", f"{path}: {exc}"[:300]
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return "error", f"{path}: corrupt JSON ({exc})"[:300]
    return ("ok", doc) if isinstance(doc, dict) else ("error", f"{path}: not a JSON object")


def _watchdog_stop_units(env: Env, extra: Iterable[str]) -> tuple[list[Check], bool]:
    """Stop + reset-failed every loaded rk-shadow-* user unit of THIS host
    (plus the known voter / mirror / health names) and prove each inactive;
    ONLY when every one of them is proven stopped (and unit discovery itself
    worked) stop the watchdog's own timer too. Otherwise the timer is KEPT
    so the next tick (30 s) retries. Never its own running service; user
    units only. Returns ``(steps, own_timer_stopped)``."""
    local = VoterNode("local", (), env.home(), "", {})
    listed, lcheck = discover_shadow_units(env, local, "")
    steps: list[Check] = []
    if lcheck is not None:
        lcheck.detail += " (fail closed: own timer kept)"
        steps.append(lcheck)
    units: list[str] = []
    for u in [*extra, *listed, "rk-shadow-mirror.service", *HEALTH_UNITS]:
        if u not in units and u not in WATCHDOG_UNITS and KILL_SWITCH_UNIT.match(u):
            units.append(u)
    for unit in units:
        steps += stop_user_unit(env, local, unit, "")
    if not all(c.ok for c in steps):
        return steps, False
    timer = stop_user_unit(env, local, WATCHDOG_UNITS[0], "")
    return steps + timer, all(c.ok for c in timer)


def _watchdog_home(ns: argparse.Namespace, env: Env) -> str:
    home = ns.home or env.home()
    problem = home_problem(home)
    if problem:
        raise SoakError(problem)
    if os.path.realpath(home) != os.path.realpath(env.home()):
        raise SoakError(f"--home {home} is not this user's $HOME ({env.home()})")
    return home


def cmd_watchdog_arm(ns: argparse.Namespace, env: Env) -> int:
    """Capture the K3s baseline (NRestarts while `active`, and the
    ``apply request took too long`` per-minute rate of the last
    ``--journal-baseline-secs`` of the K3s journal) at soak start, then
    record the voter start (:data:`WATCHDOG_VOTER_START`: the 15 min
    fast-tick window). An existing valid baseline is KEPT (it is the
    soak-start value; only its ``fdatasync_rule`` follows the flags); a
    recorded trip, an unhealthy K3s, an unreadable K3s journal or a K3s etcd
    whose disk already stalls refuses to arm.

    The ``slow fdatasync`` refusal applies EXACTLY the tick's rule
    (:func:`fdatasync_trip`, the ``--fdatasync-*`` flags resolved by
    :func:`resolve_fdatasync_rule`) to its OWN read of the last
    :data:`K3S_JOURNAL_WINDOW_SECS` (60 s), never to the
    ``--journal-baseline-secs`` read (default 300 s), which only measures the
    ``apply request took too long`` baseline rate: counting a burst over 300 s
    would refuse a healthy host whose ambient ~0.7/min 1-2 s syncs add up to
    3+ in 5 min although no 60 s tick window would ever trip."""
    _refuse_privileged(env, "watchdog-arm")
    window = getattr(ns, "journal_baseline_secs", K3S_JOURNAL_BASELINE_SECS)
    if not isinstance(window, int) or isinstance(window, bool) or not 60 <= window <= 3600:
        raise SoakError(f"--journal-baseline-secs must be an integer in [60, 3600], got {window!r}")
    d = watchdog_dir(_watchdog_home(ns, env))
    os.makedirs(d, mode=0o700, exist_ok=True)
    result: dict[str, Any] = {"schema": WATCHDOG_SCHEMA, "mode": "watchdog-arm", "dir": d}
    tstatus, trip = _read_local_json(os.path.join(d, WATCHDOG_TRIPPED))
    if tstatus != "missing":
        result.update(ok=False, reason=f"kill switch already tripped ({tstatus}): {trip!r:.300}; investigate, then "
                                       f"remove {WATCHDOG_TRIPPED} deliberately before a new soak")
        env.out(json.dumps(result, indent=2, sort_keys=True) + "\n")
        return EXIT_FAIL
    bstatus, base = _read_local_json(os.path.join(d, WATCHDOG_BASELINE))
    rule = resolve_fdatasync_rule(ns, base if bstatus == "ok" else None)
    problem = fdatasync_rule_problem(rule)
    if problem:
        raise SoakError(f"watchdog-arm: {problem}")
    result["fdatasync_rule"] = rule
    k3s = k3s_state(env)
    journal = k3s_journal_probe(env, window, rule)
    result["journal"] = journal
    fsync_journal = k3s_journal_probe(env, K3S_JOURNAL_WINDOW_SECS, rule)
    result["fdatasync_journal"] = fsync_journal
    fsync_trip = fdatasync_trip(fsync_journal) if fsync_journal["ok"] else None
    if not k3s["active"] or k3s["nrestarts"] is None:
        result.update(ok=False, reason=f"refusing to arm: K3s is not healthy ({k3s})")
    elif not journal["ok"] or not fsync_journal["ok"]:
        result.update(ok=False, reason=f"refusing to arm: the pre-emptive K3s etcd trigger cannot read the K3s "
                                       f"journal: {journal.get('error') or fsync_journal.get('error')}")
    elif fsync_trip is not None:
        result.update(ok=False, fdatasync_trip=fsync_trip,
                      reason=f"refusing to arm (same rule as every tick): {fsync_trip['detail']}: its disk is "
                             "already stalling")
    elif bstatus == "error":
        result.update(ok=False, reason=f"existing baseline unreadable: {base}")
    elif bstatus == "ok":
        # re-deploy of a running soak: the soak-start baseline stays, and a K3s
        # restart since then refuses (the soak was already disturbed)
        same = base.get("k3s_nrestarts") == k3s["nrestarts"] and not isinstance(base.get("k3s_nrestarts"), bool)
        result.update(ok=same, baseline=base, kept=True)
        if not same:
            result["reason"] = (f"K3s NRestarts {base.get('k3s_nrestarts')!r} at soak start != {k3s['nrestarts']} "
                                "now: the soak was disturbed; start a new one deliberately")
        elif base.get("fdatasync_rule") != rule:
            # the soak-start values stay; only the operator's fdatasync rule follows the flags
            updated = {**base, "fdatasync_rule": rule}
            try:
                publish_atomic(os.path.join(d, WATCHDOG_BASELINE), json.dumps(updated, sort_keys=True) + "\n",
                               mode=0o600)
                result.update(baseline=updated, fdatasync_rule_updated=True)
            except OSError as exc:
                result.update(ok=False, reason=f"cannot record the fdatasync rule in the baseline: {exc}")
    else:
        now = env.now()
        base = {"schema": WATCHDOG_SCHEMA, "ts": now, "time": iso(now), "k3s_nrestarts": k3s["nrestarts"],
                "load_factor": WATCHDOG_LOAD_FACTOR, "interval_secs": WATCHDOG_INTERVAL_SECS,
                "fast_interval_secs": WATCHDOG_FAST_INTERVAL_SECS, "fast_window_secs": WATCHDOG_FAST_WINDOW_SECS,
                "k3s_apply_slow_per_min": journal["apply_slow"] * 60.0 / window,
                "k3s_apply_slow_baseline": {"count": journal["apply_slow"], "window_secs": window},
                "fdatasync_rule": rule, "journal_window_secs": K3S_JOURNAL_WINDOW_SECS}
        try:
            publish_atomic(os.path.join(d, WATCHDOG_BASELINE), json.dumps(base, sort_keys=True) + "\n",
                           exclusive=True, mode=0o600)
            result.update(ok=True, baseline=base, kept=False)
        except OSError as exc:
            result.update(ok=False, reason=f"cannot record baseline: {exc}")
    if result["ok"]:
        # the voter starts right after this arm: (re)open the fast-tick window
        now = env.now()
        start = {"schema": WATCHDOG_SCHEMA, "voter_started_at": now, "time": iso(now)}
        try:
            publish_atomic(os.path.join(d, WATCHDOG_VOTER_START), json.dumps(start, sort_keys=True) + "\n",
                           mode=0o600)
            result["voter_start"] = start
        except OSError as exc:
            result.update(ok=False, reason=f"cannot record the voter start: {exc}")
    env.out(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return EXIT_OK if result["ok"] else EXIT_FAIL


def cmd_watchdog_tick(ns: argparse.Namespace, env: Env) -> int:
    """One watchdog pass (the user timer fires every 10 s; a full check runs
    every firing for 15 min after the voter start, then every 30 s:
    :func:`watchdog_tick_due`). Healthy: write the heartbeat. Any trigger
    (:func:`watchdog_triggers`, incl. the pre-emptive K3s journal scan under
    the ``--fdatasync-*`` rule, flags over the persisted ``fdatasync_rule``):
    with termination signals deferred, FIRST durably record the reason
    (``TRIPPED.json``, exclusive: the first reason is never overwritten,
    with the journal counts + excerpt), THEN stop every rk-shadow-* user
    unit of this host. An existing trip re-stops the units every firing."""
    _refuse_privileged(env, "watchdog-tick")
    d = watchdog_dir(_watchdog_home(ns, env))
    os.makedirs(d, mode=0o700, exist_ok=True)
    tripped_path = os.path.join(d, WATCHDOG_TRIPPED)
    tstatus, previous = _read_local_json(tripped_path)
    triggers: list[dict[str, str]] = []
    k3s: dict[str, Any] = {}
    host: dict[str, Any] = {}
    journal: dict[str, Any] = {}
    if tstatus == "missing":
        _bstatus, base = _read_local_json(os.path.join(d, WATCHDOG_BASELINE))
        hstatus, prev_beat = _read_local_json(os.path.join(d, WATCHDOG_HEARTBEAT))
        prev_beat = prev_beat if hstatus == "ok" else {}
        vstatus, vstart = _read_local_json(os.path.join(d, WATCHDOG_VOTER_START))
        started = (vstart.get("voter_started_at") if vstatus == "ok"
                   else base.get("ts") if isinstance(base, dict) else None)
        due, cadence = watchdog_tick_due(env.now(), started, prev_beat.get("ts"))
        if not due:
            env.out(json.dumps({"schema": WATCHDOG_SCHEMA, "mode": "watchdog-tick", "ok": True, "skipped": True,
                                "cadence_secs": cadence, "last_heartbeat_ts": prev_beat.get("ts")},
                               indent=2, sort_keys=True) + "\n")
            return EXIT_OK
        k3s = k3s_state(env)
        host = host_load_sample(env)
        # the --fdatasync-* flags override the rule persisted by watchdog-arm;
        # an invalid resolved rule (flags or baseline) TRIPS (fdatasync_trip:
        # fail closed: a running kill switch never goes blind on a typo)
        journal = k3s_journal_probe(env, K3S_JOURNAL_WINDOW_SECS, resolve_fdatasync_rule(ns, base))
        prev_failures = prev_beat.get("journal_failures")
        prev_failures = prev_failures if isinstance(prev_failures, int) and prev_failures >= 0 else 0
        journal["failures"] = 0 if journal["ok"] else prev_failures + 1
        if not journal["ok"]:
            env.log(f"watchdog: K3s journal read failed ({journal['failures']}/{WATCHDOG_JOURNAL_MAX_FAILURES} "
                    f"before fail-closed): {journal['error']}")
        triggers = watchdog_triggers(base, k3s, host, journal)
        if not triggers:
            now = env.now()
            beat = {"schema": WATCHDOG_SCHEMA, "ts": now, "time": iso(now), "k3s_nrestarts": k3s["nrestarts"],
                    "k3s_state": k3s["state"], "host": host, "journal": journal,
                    "journal_failures": journal["failures"], "cadence_secs": cadence, "voter_started_at": started}
            try:
                publish_atomic(os.path.join(d, WATCHDOG_HEARTBEAT), json.dumps(beat, sort_keys=True) + "\n",
                               mode=0o600)
            except OSError as exc:
                env.log(f"watchdog heartbeat not written: {exc}")
                return EXIT_FAIL
            env.out(json.dumps({"schema": WATCHDOG_SCHEMA, "mode": "watchdog-tick", "ok": True, "heartbeat": beat},
                               indent=2, sort_keys=True) + "\n")
            return EXIT_OK
    with signals_deferred():
        record_error = ""
        if tstatus == "missing":
            now = env.now()
            record = {"schema": WATCHDOG_SCHEMA, "ts": now, "time": iso(now), "trigger": triggers[0]["trigger"],
                      "triggers": triggers, "k3s": k3s, "host": host, "journal": journal}
            try:
                publish_atomic(tripped_path, json.dumps(record, indent=2, sort_keys=True) + "\n",
                               exclusive=True, mode=0o600, abort_on_signal=False)
            except FileExistsError:
                pass  # a concurrent tick recorded first: its reason stands
            except OSError as exc:
                record_error = str(exc)[:300]  # still stop: safety first, check-health sees no heartbeat
        steps, timer_stopped = _watchdog_stop_units(env, ns.voter_unit or [])
        result = {"schema": WATCHDOG_SCHEMA, "mode": "watchdog-tick", "ok": False, "tripped": True,
                  "triggers": triggers or (previous.get("triggers") if isinstance(previous, dict) else previous),
                  "record_error": record_error, "stopped": [c.as_dict() for c in steps],
                  "all_stopped": all(c.ok for c in steps) and timer_stopped,
                  "watchdog_timer_stopped": timer_stopped,
                  "watchdog_timer_kept": not timer_stopped}
        try:
            publish_atomic(os.path.join(d, WATCHDOG_STOP_RESULT), json.dumps(result, indent=2, sort_keys=True)
                           + "\n", mode=0o600, abort_on_signal=False)
        except OSError as exc:
            result["stop_result_error"] = str(exc)[:300]
        env.out(json.dumps(result, indent=2, sort_keys=True) + "\n")
        env.flush_out()
        consume_deferred_signals()
    env.log("K3S WATCHDOG TRIPPED: " + "; ".join(t["trigger"] for t in triggers or [])
            + (" - rk-shadow-* units stopped" if timer_stopped
               else f" - NOT every rk-shadow-* unit proven stopped: {WATCHDOG_UNITS[0]} kept, retrying in "
                    f"{WATCHDOG_FAST_INTERVAL_SECS}s"))
    return EXIT_FAIL


def watchdog_timer_argv(plan: VoterPlan, node: VoterNode) -> list[str]:
    """The watchdog's user timer on `node` (fires every 10 s; the tick itself
    keeps the 10 s / 30 s cadence: :func:`watchdog_tick_due`; user manager only)."""
    return ["systemd-run", "--user", f"--unit={WATCHDOG_UNIT}", f"--on-active={WATCHDOG_FAST_INTERVAL_SECS}s",
            f"--on-unit-active={WATCHDOG_FAST_INTERVAL_SECS}s", "--timer-property=AccuracySec=1s", "--",
            plan.python, "-I", node.harness_path, "watchdog-tick", "--home", node.home,
            "--voter-unit", f"{node.unit}.service", *plan.fdatasync_flags]


def watchdog_arm_argv(plan: VoterPlan, node: VoterNode) -> list[str]:
    """``watchdog-arm`` on `node`, with the SAME ``slow fdatasync`` rule as
    its timer (:func:`watchdog_timer_argv`)."""
    return [plan.python, "-I", node.harness_path, "watchdog-arm", "--home", node.home, *plan.fdatasync_flags]


def _read_node_json(env: Env, node: Optional[VoterNode], path: str) -> tuple[str, Any]:
    if node is None or node.local:
        return _read_local_json(path)
    rc, out, err = env.run(node_argv(node, ["cat", "--", path]), 30.0)
    if rc != 0:
        return ("missing", None) if "No such file" in err else ("error", f"cat {path} exited {rc}: {err.strip()[:200]}")
    try:
        doc = json.loads(out)
    except ValueError as exc:
        return "error", f"{path}: corrupt JSON ({exc})"[:300]
    return ("ok", doc) if isinstance(doc, dict) else ("error", f"{path}: not a JSON object")


def watchdog_sources(ns: argparse.Namespace) -> tuple[list[tuple[str, Optional[VoterNode], str, str]], list[str]]:
    """``([(name, node or None for this host, dir, python)], expected voter
    names)`` of every watchdog to verify: each voter of the config `voters`
    section (all of them EXPECTED), plus ``--watchdog-dir``."""
    out: list[tuple[str, Optional[VoterNode], str, str]] = []
    expected: list[str] = []
    if isinstance(getattr(ns, "voters_config", None), dict):
        plan = parse_voter_plan(ns.voters_config, getattr(ns, "status_addr", None) or DEFAULT_STATUS_ADDR)
        out += [(n.name, n, watchdog_dir(n.home), plan.python) for n in plan.nodes]
        expected = [n.name for n in plan.nodes]
    for d in getattr(ns, "watchdog_dir", None) or []:
        out.append((f"dir:{d}", None, str(d), WATCHDOG_DEFAULT_PYTHON))
    return out, expected


def watchdog_canonical(env: Env, node: Optional[VoterNode], d: str,
                       python: str) -> tuple[Optional[tuple[str, str]], str]:
    """``(host identity, realpath(d))`` evaluated ON the watchdog's host (the
    shared :data:`HOST_HELPERS_PY` ``canon``): two names / ssh aliases /
    symlinked dirs reaching the same state dir collapse to ONE source."""
    if node is None or node.local:
        doc: Any = _HOST["canon_dir"](d)
    else:
        rc, out, err = env.run(node_argv(node, host_helper_argv(python, "canon", d)), 30.0)
        if rc != 0:
            return None, f"canonicalize {d} exited {rc}: {(err or out).strip()[:200]}"
        try:
            doc = strict_json_loads(out)
        except ValueError as exc:
            return None, f"canonicalize {d}: unparseable output ({exc})"
    host = doc.get("host") if isinstance(doc, dict) else None
    real = doc.get("realpath") if isinstance(doc, dict) else None
    if not _clean_str(host) or not _clean_str(real) or not real.startswith("/"):
        return None, f"canonicalize {d}: no host identity / realpath ({doc!r:.200})"
    return (host, real), ""


def watchdog_evidence(env: Env, ns: argparse.Namespace, require_fresh: bool) -> dict[str, Any]:
    """State of every K3s watchdog, PER SOURCE: ``sources[name]`` carries
    its ``canonical`` ``[host identity, realpath(dir)]``, ``armed`` (valid
    baseline), ``fresh`` (heartbeat within :data:`WATCHDOG_STALE_SECS`) and
    any ``trip`` (an unreadable trip record counts as tripped). A source
    aliasing an earlier one's canonical key is an error, never counted.
    The aggregate ``armed`` / ``fresh`` / ``tripped`` are informational:
    :func:`watchdog_problems` derives the sign-off from ``sources``."""
    now = env.now()
    ev: dict[str, Any] = {"sources": {}, "armed": 0, "fresh": 0, "tripped": [], "errors": [], "expected": []}
    try:
        sources, ev["expected"] = watchdog_sources(ns)
    except SoakError as exc:
        ev["errors"].append(f"voters config: {exc}"[:300])
        sources = []
    seen: dict[tuple[str, str], str] = {}
    for name, node, d, python in sources:
        canon, cerr = watchdog_canonical(env, node, d, python)
        if canon is None:
            ev["errors"].append(f"{name}: {cerr}"[:300])
            continue
        if canon in seen:
            ev["errors"].append(f"{name}: watchdog source {d} is the SAME state dir as {seen[canon]} "
                                f"({canon[0]}, {canon[1]}); one heartbeat never counts twice")
            continue
        seen[canon] = name
        src: dict[str, Any] = {"dir": d, "canonical": list(canon)}
        tstatus, trip = _read_node_json(env, node, posixpath.join(d, WATCHDOG_TRIPPED))
        if tstatus != "missing":
            ev["tripped"].append(name)
            src["trip"] = trip if tstatus == "ok" else {"trigger": "trip_record_unreadable", "detail": trip}
        bstatus, base = _read_node_json(env, node, posixpath.join(d, WATCHDOG_BASELINE))
        armed = bstatus == "ok" and isinstance(base.get("k3s_nrestarts"), int) and base["k3s_nrestarts"] >= 0
        src["armed"] = armed
        if armed:
            ev["armed"] += 1
        else:
            ev["errors"].append(f"{name}: not armed ({bstatus}: {base!r:.200})")
        hstatus, beat = _read_node_json(env, node, posixpath.join(d, WATCHDOG_HEARTBEAT))
        age = now - float(beat["ts"]) if hstatus == "ok" and is_finite_number(beat.get("ts")) else None
        src["heartbeat_age_secs"] = age
        fresh = age is not None and abs(age) <= WATCHDOG_STALE_SECS
        src["fresh"] = fresh
        if fresh:
            ev["fresh"] += 1
        elif require_fresh:
            ev["errors"].append(f"{name}: heartbeat {'missing' if age is None else f'{age:.0f}s old'} "
                                f"(watchdog not running every {WATCHDOG_INTERVAL_SECS}s)")
        ev["sources"][name] = src
    return ev


def _trip_trigger(src: Any) -> str:
    trip = src.get("trip") if isinstance(src, dict) else None
    return str(trip.get("trigger", "?")) if isinstance(trip, dict) else "?"


def watchdog_problems(ev: Any, require_fresh: bool) -> list[str]:
    """Why watchdog evidence cannot back a healthy sample / a sign-off.
    Derived from the per-source ``sources`` map ALONE (the aggregate
    counters are never trusted): exactly :data:`CONTROL_PLANE_NODES`
    sources, every expected voter present, each with a distinct canonical
    ``(host, realpath)``, armed, untripped and (``require_fresh``) fresh."""
    if not isinstance(ev, dict):
        return ["k3s watchdog evidence missing"]
    p = []
    sources = ev.get("sources") if isinstance(ev.get("sources"), dict) else {}
    listed = ev.get("tripped") if isinstance(ev.get("tripped"), list) else ["<malformed tripped list>"]
    tripped = sorted({str(n) for n in listed} | {n for n, src in sources.items()
                                                 if not isinstance(src, dict) or "trip" in src})
    if tripped:
        p.append("K3s-health kill switch TRIPPED on " + ", ".join(
            f"{n} ({_trip_trigger(sources.get(n))})" for n in tripped))
    canon: set[tuple[str, str]] = set()
    armed = fresh = 0
    bad: list[str] = []
    for name, src in sources.items():
        c = src.get("canonical") if isinstance(src, dict) else None
        if not (isinstance(c, list) and len(c) == 2 and all(_clean_str(x) for x in c) and c[1].startswith("/")):
            bad.append(f"{name}: no canonical (host, realpath)")
            continue
        if tuple(c) in canon:
            bad.append(f"{name}: aliases another watchdog source {c}")
            continue
        canon.add((c[0], c[1]))
        if src.get("armed") is True and "trip" not in src:
            armed += 1
        if src.get("fresh") is True and src.get("armed") is True and "trip" not in src:
            fresh += 1
    expected = ev.get("expected") if isinstance(ev.get("expected"), list) else []
    missing = [n for n in expected if n not in sources]
    if missing:
        bad.append(f"expected voter watchdog(s) {missing} absent")
    errors = [str(e) for e in ev.get("errors") or []] if isinstance(ev.get("errors"), list) \
        else ["<malformed errors>"]
    if armed != CONTROL_PLANE_NODES or len(sources) != CONTROL_PLANE_NODES or len(canon) != CONTROL_PLANE_NODES \
            or bad or errors:
        p.append(f"{armed}/{CONTROL_PLANE_NODES} K3s watchdogs armed ({len(sources)} source(s), {len(canon)} "
                 f"distinct (host, realpath)): {'; '.join(bad + errors)}"[:600])
    if require_fresh and fresh != CONTROL_PLANE_NODES:
        p.append(f"{fresh}/{CONTROL_PLANE_NODES} K3s watchdog heartbeats fresh")
    return p


COMMANDS: dict[str, Callable[[argparse.Namespace, Env], int]] = {
    "preflight": cmd_preflight,
    "start-verified": cmd_start_verified,
    "render-unit": cmd_render_unit,
    "check-health": cmd_check_health,
    "soak-report": cmd_soak_report,
    "rollback": cmd_rollback,
    "voter-preflight": cmd_voter_preflight,
    "voter-deploy": cmd_voter_deploy,
    "kill-switch": cmd_kill_switch,
    "watchdog-arm": cmd_watchdog_arm,
    "watchdog-tick": cmd_watchdog_tick,
}


def main(argv: Optional[list[str]] = None, env: Optional[Env] = None) -> int:
    env = env or Env()
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        ns = parse_args(argv)
        return COMMANDS[ns.command](ns, env)
    except SoakError as exc:
        env.log(f"error: {exc}")
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
