rk-colab-job: offload RustKube builds and unit tests to a Google Colab CPU runtime
=================================================================================

`rk-colab-job --help` prints the full reference (modes, exit codes, every environment knob and the
orphan-protection design). This file covers installation and operations.

Install
-------
1. Install the Colab CLI and sign in to the Colab account that pays for the runtimes:
     uv tool install google-colab-cli
2. Put the wrapper on PATH, e.g.:
     ln -s <repo>/tools/colab-offload/rk-colab-job ~/.local/bin/rk-colab-job
   With a symlink, the default local checkout is the repo that holds the script.
3. Optional per-host settings go in ${XDG_CONFIG_HOME:-$HOME/.config}/rk-colab/env (mode 0600), or
   in the file named by RK_COLAB_ENV_FILE. The wrapper sources it first. Typical contents:
     RK_COLAB_REPO_URL=https://<public-git-host>/<owner>/rustkube   # if `origin` is not public https
     RK_COLAB_PEERS="<peer-host-1> <peer-host-2>"                   # other hosts on the same account
   Keyring or token settings for a headless colab-cli also belong there. Never commit that file.

Use
---
  rk-colab-job <commit> release-server
  rk-colab-job <commit> release-bin <package> <bin>
  rk-colab-job <commit> crate-test <crate> [<crate>...]
  rk-colab-job <commit> verify-crate <crate> [...] [--msrv]
  rk-colab-job <commit> ci-tier1
  rk-colab-job <commit> workspace-test
  RK_COLAB_LANE=soak|cutover|other rk-colab-job ...   priority lane in the host queue (default other)
  RK_COLAB_PROFILE=<name> rk-colab-job ... release-*  build with --profile <name> (must exist in Cargo.toml)
                                                       Non-qualifying callers (gate harnesses, MQ, smoke/venue/join
                                                       tests, --focus rehearsals) use RK_COLAB_PROFILE=gate; the
                                                       release-* default stays `release` for rc cuts, soaks,
                                                       conformance-70/100, cutover, bench and PSS/size (the same
                                                       policy as tools/lib/build-rk.sh for local builds).
  RK_COLAB_COLD=1 rk-colab-job ...                     clean build: fresh clone + empty target/
  RK_COLAB_NO_CACHE=1 rk-colab-job ...                 re-run even if an identical job finished recently

Results go to ${RK_COLAB_CACHE:-~/.cache/rk-colab}/<job-id>/. The last stdout line is a JSON summary.

Slots, warm runtimes and the result cache
-----------------------------------------
- RK_COLAB_SLOTS (default 2) runtimes run at once per host. Slot 1 shares the lock file of the
  older single-slot wrapper, so mixed versions never overbook it. While a single-slot wrapper is
  still running, newer ones use one slot and keep nothing warm, because the old one waits for an
  account with zero sessions.
- Each slot keeps its runtime ("rkw-<host>-<slot>-<created>") after a job that ran to completion,
  with a persistent clone and target/ under /content/rkwarm, so the next build is incremental.
  It is released on any infra error or signal, by the runtime watchdog after
  RK_COLAB_WARM_IDLE_SECS (default 1800) without a client, and replaced after
  RK_COLAB_WARM_MAX_AGE (default 43200). Use RK_COLAB_COLD=1 for builds that must be clean.
- Scoped development uses Forge when ./dev setup is available. The verify-crate mode
  also needs the checkout's verifier to use ./dev for Nextest. A verifier that calls Cargo
  directly stays on Cargo. The host's CI setting applies to the job and its children.
- Jobs run fresh unless RUSTKUBE_DEV_TOOL=cargo or RUSTKUBE_DEV_TOOL=forge is set explicitly.
  A cached result must match the effective tool, commit, mode, arguments, profile and cold-build
  requirement. It expires after RK_COLAB_CACHE_SECS (default 21600). A cache hit reports
  "cached_from". Check "dev_tool" for the actual builder. Use Cargo for release evidence.
- A follow-up job can keep its predecessor's place in the lane with RK_COLAB_TICKET_TS=<epoch>.
- Upgrading the script while jobs are queued: install with `mv --exchange` and keep the old file
  under another name until its wrappers exit, so they keep a live path.

Scope
-----
Colab runtimes are containers: no cgroup delegation, no /dev/kvm, no /dev/net/tun. They are for
builds and unit tests only. Live gates (release-binary proof on a test VM, conformance) need a VM.

Orphan reaper timer (recommended on every host that runs jobs)
--------------------------------------------------------------
Run `rk-colab-job --reap` every 20 minutes with a user timer:
  ~/.config/systemd/user/rk-colab-reap.service
    [Service]
    Type=oneshot
    ExecStart=%h/.local/bin/rk-colab-job --reap
  ~/.config/systemd/user/rk-colab-reap.timer
    [Timer]
    OnBootSec=5min
    OnUnitActiveSec=20min
    [Install]
    WantedBy=timers.target
  systemctl --user enable --now rk-colab-reap.timer
`rk-colab-job --reap --dry-run` prints the decisions without stopping anything.

Peers
-----
When several hosts share one Colab account, list the others in RK_COLAB_PEERS (ssh destinations
reachable with BatchMode). The reaper asks each peer for `--lease-status` (via RK_COLAB_PEER_CMD,
default $HOME/.local/bin/rk-colab-job on the peer) before it touches a session this host cannot
name. With no peers configured, unnamed sessions are never reaped.

Privacy
-------
Only the public repository URL and, when needed, a git bundle with the missing RustKube commits
leave the host. Nothing else from the host is uploaded.
