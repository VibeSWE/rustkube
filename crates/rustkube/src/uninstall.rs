//! `rustkube uninstall [--role server|agent|all] [--dry-run] [--keep-data]
//! [--bin PATH] [-o json]`: removes everything a RustKube install put on
//! this Linux host, or one role of it.
//!
//! The same command on every platform (the thin `rustkube-uninstall.sh`
//! only calls it). It works in three phases:
//!
//! 1. **scan** ([`scan::scan`], impure, read-only): unit files, mounts,
//!    cgroups, CNI attachments recorded in RustKube's own CNI journals,
//!    `rustkube_*` nf_tables tables, host-gw pod network routes (`proto
//!    82`), the VXLAN overlay's links, FDB entries, reply-path rules and
//!    reply-table routes, stray processes of the installed
//!    binary, and which install paths exist;
//! 2. **plan** ([`plan`], a pure function of [`Layout`], [`Scan`] and
//!    [`Options`]): the ordered [`Step`]s — `--dry-run` prints exactly this
//!    and stops;
//! 3. **execute** ([`exec::execute`]), best effort step by step, then a
//!    rescan: whatever a fresh plan would still remove is reported as left
//!    behind and the exit code is `1`.
//!
//! Order: stop + disable the units → stop every process still running the
//! binary (a detach-adopt server's unit stop leaves its anchor / rt and pods
//! running: this is uninstall's `--stop-runtime-on-exit`-equivalent full
//! stop) →
//! `cgroup.kill` the runtime cgroups (every pod and container) → CNI `DEL`
//! of every attachment RustKube's journals record (veth, IPAM lease,
//! iptables masquerade / hostport rules, by the plugins themselves) → sweep
//! the `portmap` hostport rules / `CNI-DN-*` chains still tagged
//! `dnat name: "rustkube"` (pods killed without a `DEL`; every iptables
//! backend) → unmount
//! everything below the data / run dirs **deepest first** (netns pins,
//! erofs / overlay / tmpfs, volume binds) → remove the cgroups deepest first
//! → delete leftover host interfaces the journals name → delete the
//! host-gw pod network routes (main table, `proto 82` only) → delete the
//! VXLAN overlay's reply-path rule and table-82 routes, then its device
//! (FDB entries and neighbours go with it), all decided by the node
//! reconciler's own ownership checks ([`overlay`]) → delete the
//! `rustkube_*` nf_tables tables (proxy, `inet rustkube_netpol`,
//! `ip rustkube_podnet` pod egress masquerade) → remove
//! the socket-LB bpffs pins → remove the run dir, data dirs and
//! `/etc/rustkube` → remove the unit files, `daemon-reload` → remove the
//! binary's aliases and the binary itself.
//!
//! **Never touched**, even if present (users migrating from K3s have both):
//! `/var/lib/rancher`, `/etc/rancher`, `/run/k3s`, `/var/lib/kubelet`,
//! `/var/lib/cni`, `/etc/cni`, `/opt/cni`, any unit other than RustKube's
//! own three, any interface the RustKube CNI journals do not name, any
//! route without RustKube's `proto 82`, any `vxlan` device that is not a
//! configured `--vxlan-device` with RustKube's vtep MAC prefix (K3s
//! Flannel's `flannel.1` included), any policy rule or table-82 route the
//! overlay did not install (reported as residue, never removed), any
//! iptables rule not tagged with
//! RustKube's CNI network name (K3s / flannel's `cbr0` ones included), any
//! nf_tables table not named `rustkube_*`, and any cgroup outside a
//! `rustkube*`-named runtime cgroup parent (only its `rk-managed-*` children
//! otherwise). A directory is removed without crossing into another
//! filesystem, and never while anything is still mounted below it.
//!
//! The CNI `DEL` searches the plugin dirs the node's `ADD` did (F-322): the
//! search path each node persists durably before it can run an `ADD`
//! (`<data-dir>/cni/node-cni-settings.json`; a node that cannot write it
//! does not start), then its own unit's configured `--cni-bin-dir`s (the
//! server's config from its unit environment, the agent's argv: what a
//! node started by an older binary used), keyed by the data dir of each
//! journal ([`Layout::cni_search_path`]). Each of those dirs is opened
//! through the uninstall's handles ([`handles::Handles::plugin_dir`]: no
//! symlink on the way, not in, at or holding a root by name or through a
//! bind mount), and the plugins run only through those handles; a node with
//! an unsafe one gets no `DEL` ([`cni_bin_problems`]). A plugin it cannot
//! find, or a journal record it cannot read, fails that step and the run:
//! the data dir holding the journal is kept even without `--keep-data`, and
//! so is what a fresh `rustkube uninstall` needs to find it again (the
//! unit files, `/etc/rustkube`, the binary: [`exec::execute`]); the exact
//! command to rerun is printed.
//!
//! **`--keep-data`** keeps the data dirs and `/etc/rustkube` (config, join
//! token), so a reinstall resumes the same cluster; mounts below the data
//! dirs are still unmounted and pods still stopped.
//!
//! **Rollback** (RC16FC-07-R4-5, R5-4): a default stop keeps the Service
//! proxy table `inet rustkube_proxy`, which keeps translating Service
//! traffic. The supported rollback to an **older** release (or a move to K3s)
//! is this release's `rustkube uninstall --keep-data`, **then a host reboot**,
//! then the older release: deleting the table also deletes the UDP conntrack
//! entries it translated (`exec`), and the reboot clears every conntrack and
//! nf_tables state that no inventory names any more (a proxy retired earlier,
//! a table that could not be probed, a failed cleanup). The report says the
//! reboot is required on each of those AND on every run that deleted a proxy
//! table ([`Plan::reboot`]). Rerunning uninstall cannot recover a
//! lost inventory, and starting an older release over a kept table, or
//! without that reboot, is unsupported. Why the reboot matters even after a
//! clean run (verifier `rollback_rc16_proxy_on`): a UDP client that keeps
//! sending across the uninstall gets, from its next packet, a conntrack entry
//! with a NULL NAT binding to the Service address (no table translates it);
//! each packet refreshes it, so it never expires, and the nat chains of a
//! proxy started later are never consulted for it. rc16 only evicts flows to
//! removed backends, so that flow stays unanswered under rc16; upstream
//! kube-proxy and this release's reconcile delete it (the reply source is no
//! serving endpoint, [`rk_proxy::rk_proxy_nft::UdpStaleFilter`]). It lives in
//! kernel memory only: nothing on disk or in `/etc` carries it, and the reboot
//! clears it.
//!
//! **Two roles on one host** (an HA voter with `disable-agent: true` plus an
//! `install-service --agent` worker, F-324): F-324 r6 S1, only `--role all`
//! (with or without `--keep-data`; an omitted `--role` is `all`, A2-1: the
//! rollback `uninstall [--keep-data]` and the `install.sh --uninstall`
//! wrapper keep their meaning). `--role server|agent` there is refused
//! before any step: remove both with `--keep-data`, then reinstall the role
//! to keep. S2: the plan's trees are then ALWAYS the fixed defaults
//! ([`crate::colocation::REMOVED_ROOTS`]), never paths read from
//! configuration, also when the host deviates from the fixed layout (a
//! warning); a fixed tree that fails the D2 / S4 checks
//! ([`crate::colocation::rendered_path_problems`]: a symlink, a mount
//! point, an alias) is skipped and reported ([`skip_unsafe_targets`]).
//! `--keep-data` resolves strictly (D4): a failed discovery, an unreadable
//! unit file or a runtime unit without its agent unit is refused before any
//! step, with a sequence that works (S6). On a single-role host
//! `--role server|agent` keeps its meaning ([`Layout::scope`]), and every
//! removal is checked against what stays before any step
//! ([`guard_removals`]).

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::json;

pub mod exec;
pub mod handles;
pub mod overlay;
pub mod planner;
pub mod scan;
pub mod unit_input;

pub use planner::*;

/// Usage of `rustkube uninstall`.
pub const USAGE: &str = "\
usage: rustkube uninstall [--role server|agent|all] [--dry-run] [--keep-data]
                          [--bin PATH] [-o json]

Stops and removes RustKube from this host (run as root): the systemd units,
every pod and container (cgroups, mounts, CNI interfaces and IPAM leases),
the rustkube_* nftables tables, socket-LB pins, /etc/rustkube, the data dirs
and the binary with its aliases. K3s files, units and interfaces are never
touched.

options:
  --role ROLE     server, agent or all (default: all). On a host with both roles
                  (an HA voter plus a worker) only all: remove both, with
                  --keep-data to keep the cluster state, then reinstall the role
                  to keep
  --dry-run       print what would be removed, change nothing
  --keep-data     keep the data dirs and /etc/rustkube (reinstall resumes the cluster)
  --bin PATH      the installed binary (default: /usr/local/bin/rustkube)
  -o json         one JSON object on stdout

rollback to an older release (or a move to K3s): run this release's
`rustkube uninstall --keep-data`, then REBOOT the host, then install the
older one. A default stop keeps the Service proxy table; uninstall deletes it
and the UDP conntrack entries it translated, and the reboot clears whatever
no table names any more. Without the reboot, existing UDP flows to Service
addresses (ClusterIPs, NodePorts) can stay unanswered under an older proxy:
a client that keeps sending across the uninstall gets an untranslated
conntrack entry an older release never deletes. Every run that deleted a
proxy table reports `reboot required`. Starting an older release over a
kept table, or without the reboot, is unsupported.

exit codes: 0 removed (or dry run), 1 something was left behind, 2 usage,
4 refused (not root, a role scope on a host with both roles, or settings
that cannot be resolved safely).
";

/// Exit code: refused (not root, or an unsafe role scope).
pub const EXIT_REFUSED: u8 = 4;

/// The JSON array of `steps` with a per-step `status` (and `error`).
fn steps_json(steps: &[Step], results: Option<&[Result<(), String>]>) -> String {
    json::array(steps.iter().enumerate().map(|(i, st)| {
        let mut o = json::Obj::new()
            .str("action", st.action())
            .str("target", &st.target());
        match results.and_then(|r| r.get(i)) {
            None => o = o.str("status", "planned"),
            Some(Ok(())) => o = o.str("status", "done"),
            Some(Err(e)) => o = o.str("status", "failed").str("error", e),
        }
        o.finish()
    }))
}

fn kept_json(kept: &[Kept]) -> String {
    json::array(kept.iter().map(|k| {
        json::Obj::new()
            .str("what", &k.what)
            .str("why", &k.why)
            .finish()
    }))
}

#[derive(Default)]
struct Args {
    dry_run: bool,
    keep_data: bool,
    bin: Option<PathBuf>,
    role: Option<Role>,
}

fn parse(args: &[String]) -> Result<Option<Args>, String> {
    let mut a = Args::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--dry-run" => a.dry_run = true,
            "--keep-data" => a.keep_data = true,
            "--role" => {
                let v = it.next().ok_or("--role needs server, agent or all")?;
                a.role = Some(Role::parse(v)?);
            }
            "--bin" => {
                let v = it
                    .next()
                    .filter(|v| !v.starts_with('-'))
                    .ok_or("--bin needs a path")?;
                a.bin = Some(PathBuf::from(v));
            }
            "-o" | "--output" => {
                if it.next().is_none_or(|v| v != "json" && v != "text") {
                    return Err("-o takes json or text".to_owned());
                }
            }
            "-o=json" | "--output=json" | "-o=text" | "--output=text" => {}
            other => match (other.strip_prefix("--bin="), other.strip_prefix("--role=")) {
                (Some(v), _) => a.bin = Some(PathBuf::from(v)),
                (_, Some(v)) => a.role = Some(Role::parse(v)?),
                _ => return Err(format!("unexpected argument {other:?}")),
            },
        }
    }
    if let Some(b) = &a.bin {
        if !is_normalized_absolute(b) {
            return Err("--bin must be a normalized absolute path".to_owned());
        }
    }
    Ok(Some(a))
}

/// Runs `rustkube uninstall <args>`.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = crate::wants_json(args);
    let a = match parse(args) {
        Ok(Some(a)) => a,
        Ok(None) => return crate::help(out, USAGE),
        Err(msg) => return crate::usage_or_json(out, err, as_json, "uninstall", &msg, USAGE),
    };
    if !rustix::process::geteuid().is_root() {
        return refuse(
            out,
            err,
            as_json,
            "rustkube uninstall must run as root: `sudo rustkube uninstall` \
             (add --dry-run to only list what would be removed)",
        );
    }
    let mut layout = Layout::defaults();
    if let Some(b) = a.bin {
        layout.bin = b;
    }
    let mut warnings: Vec<String> = Vec::new();
    let role = choose_role(a.role);
    if let Err(msg) = resolve_host(&mut layout, role, a.keep_data, &mut warnings) {
        return refuse(out, err, as_json, &msg);
    }
    let opts = Options {
        keep_data: a.keep_data,
    };
    // S2 / R6-3 / R6-4: on a dual-role host every path of the table is
    // checked BEFORE the scan: an unsafe one is neither read (CNI
    // journals, cgroups) nor acted on, and is reported.
    let problems = if layout.fixed_layout {
        match crate::colocation::rendered_path_problems(&crate::colocation::Host, None) {
            Ok(p) => p,
            Err(msg) => return refuse(out, err, as_json, &format!("{msg}: nothing was changed")),
        }
    } else {
        Vec::new()
    };
    let pre = match open_handles(&layout) {
        Ok(h) => h,
        Err(msg) => return refuse(out, err, as_json, &format!("{msg}: nothing was changed")),
    };
    // F-322: each node's CNI plugin dirs, through the same handles.
    let bins = cni_bin_problems(&layout, &problems, &pre);
    let problems = [problems, bins.clone()].concat();
    layout.unsafe_paths.clone_from(&problems);
    // The plan as the host is now: the dry-run output, and the guard
    // before anything changes.
    let (mut sc, scan_warnings) = scan::scan(&layout, &pre);
    unread_cni_journals(&mut sc, &bins);
    warnings.extend(scan_warnings);
    warnings.extend(refused_roots(&pre));
    let mut pl = plan(&layout, &sc, opts);
    skip_unsafe_targets(&mut pl, &problems);
    if let Err(msg) = guard_removals(&layout, &pl.steps, a.keep_data) {
        return refuse(out, err, as_json, &format!("{msg}: nothing was changed"));
    }
    if a.dry_run {
        let residue = overlay::overlay_residue(&layout, &sc);
        return report_role(
            out,
            err,
            as_json,
            true,
            role,
            &pl,
            None,
            &[],
            &residue,
            &warnings,
            &Retry::default(),
        );
    }
    drop(pre);
    let (done, results, exec_warnings) =
        match stop_then_act(&layout, &pl, &problems, &bins, opts, err, as_json) {
            Ok(r) => r,
            Err(msg) => return refuse(out, err, as_json, &msg),
        };
    // R8-10: what the execution pass found is reported too.
    for w in exec_warnings {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    }
    let (left, residue, unverified) = match rescan(&mut layout, problems, &bins, opts) {
        Ok(r) => r,
        Err(msg) => {
            warnings.push(msg.clone());
            // Counted as a failure: never "removed from this host".
            let mut results = results;
            results.push(Err(msg));
            return report_role(
                out,
                err,
                as_json,
                false,
                role,
                &done,
                Some(&results),
                &[],
                &[],
                &warnings,
                &Retry {
                    unverified: Vec::new(),
                    command: rerun_command(&layout, role, a.keep_data),
                },
            );
        }
    };
    let retry = Retry {
        unverified,
        command: rerun_command(&layout, role, a.keep_data),
    };
    report_role(
        out,
        err,
        as_json,
        false,
        role,
        &done,
        Some(&results),
        &left,
        &residue,
        &warnings,
        &retry,
    )
}

/// What the act did: the steps run (stops, then the rest), their results
/// and the execution scan's warnings and refused roots.
type Executed = (Plan, Vec<Result<(), String>>, Vec<String>);

/// The rescan after the act: fresh handles and the unsafe paths as they
/// are now (`problems`: as they were before, `bins` the unsafe CNI plugin
/// dirs, [`cni_bin_problems`]); the steps still left, the overlay residue
/// and the unread CNI journals.
///
/// # Errors
/// R8-10: the rescan's roots cannot be opened. A rescan without handles
/// verifies nothing: it is reported and the run fails, never taken for
/// "nothing left".
fn rescan(
    layout: &mut Layout,
    problems: Vec<(PathBuf, String)>,
    bins: &[(PathBuf, String)],
    opts: Options,
) -> Result<Rescanned, String> {
    let problems = if layout.fixed_layout {
        crate::colocation::rendered_path_problems(&crate::colocation::Host, None)
            .map_or(problems, |p| [p, bins.to_vec()].concat())
    } else {
        problems
    };
    layout.unsafe_paths.clone_from(&problems);
    let post = open_handles(layout).map_err(|e| {
        format!("the result could not be verified (the rescan's roots cannot be opened: {e})")
    })?;
    let (mut after, _) = scan::scan(layout, &post);
    unread_cni_journals(&mut after, bins);
    // Tables nothing can list were deleted unconditionally above; a failed
    // delete is already a failed step, so they are never "left behind".
    after.nft_unprobed.clear();
    let mut again = plan(layout, &after, opts);
    skip_unsafe_targets(&mut again, &problems);
    let left: Vec<Step> = again
        .steps
        .into_iter()
        .filter(|s| !s.is_housekeeping())
        .collect();
    let residue = overlay::overlay_residue(layout, &after);
    Ok((left, residue, after.unverified_journals))
}

/// What the rescan found: the steps still left, the overlay residue and
/// the CNI journals it could not read ([`unread_cni_journals`]).
type Rescanned = (Vec<Step>, Vec<String>, Vec<(PathBuf, String)>);

/// U5: opens `layout`'s fixed roots ([`handles::roots`]) once.
fn open_handles(layout: &Layout) -> Result<handles::Handles, String> {
    let t = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("read /proc/self/mountinfo: {e}"))?;
    handles::Handles::open(&handles::roots(layout), &t)
}

fn refused_roots(h: &handles::Handles) -> impl Iterator<Item = String> + '_ {
    h.refused()
        .iter()
        .map(|(p, why)| format!("{}: not removed or read, unsafe: {why}", p.display()))
}

/// F-324 R7-5 (U5): stops the units and processes of `pl` first, then
/// opens the fixed roots, scans, plans and acts in ONE pass through those
/// handles (nothing is re-resolved by name after this plan). R8 (r9): the
/// plan's destructive targets are pinned right after it is made
/// ([`handles::Handles::pin_plan`]). R8-7: destructive execution needs
/// every stop to have succeeded AND the second scan to show no active unit
/// and no stray process of the binary ([`quiescent`]); otherwise nothing
/// is removed, each stop's result is reported and the run fails. Returns
/// the steps run (stops, then the rest) with their results, and the
/// execution scan's warnings and refused roots (R8-10).
///
/// # Errors
/// The roots cannot be opened, the host is not quiescent after the stops,
/// or the new plan fails the guard (the units were stopped, nothing was
/// removed).
fn stop_then_act(
    layout: &Layout,
    pl: &Plan,
    problems: &[(PathBuf, String)],
    bins: &[(PathBuf, String)],
    opts: Options,
    err: &mut dyn Write,
    quiet: bool,
) -> Result<Executed, String> {
    let stops: Vec<Step> = pl.steps.iter().filter(|s| s.is_stop()).cloned().collect();
    let mut results = exec::stop(layout, &stops, err, quiet);
    let stopped = |msg: String| format!("{msg}: the units were stopped, nothing was removed");
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| stopped(format!("read /proc/self/mountinfo: {e}")))?;
    let handles = handles::Handles::open(&handles::roots(layout), &mountinfo).map_err(stopped)?;
    let (mut sc, mut warnings) = scan::scan(layout, &handles);
    unread_cni_journals(&mut sc, bins);
    warnings.extend(refused_roots(&handles));
    quiescent(&stops, &results, &sc)?;
    let mut act = plan(layout, &sc, opts);
    skip_unsafe_targets(&mut act, problems);
    guard_removals(layout, &act.steps, opts.keep_data).map_err(stopped)?;
    act.steps.retain(|s| !s.is_stop());
    let pins = handles.pin_plan(layout, &act.steps, &mountinfo);
    results.extend(exec::execute(
        &handles, &pins, layout, &act.steps, err, quiet,
    ));
    let mut kept = pl.kept.clone();
    kept.extend(act.kept.into_iter().filter(|k| !pl.kept.contains(k)));
    let mut steps = stops;
    steps.extend(act.steps);
    // RC16FC-07-R5-4: a reboot either plan requires is reported.
    let reboot = act.reboot.or(pl.reboot);
    Ok((
        Plan {
            steps,
            kept,
            reboot,
        },
        results,
        warnings,
    ))
}

/// F-324 R8-7: the quiescence gate before any destructive step: every stop
/// (`stops`, with `results`) succeeded, and the scan after them (`sc`)
/// shows no active RustKube unit and no stray process of the binary. A
/// unit FILE left behind is not a live unit (it is removed later).
///
/// # Errors
/// Each stop's result and what is still live: nothing is removed.
pub fn quiescent(stops: &[Step], results: &[Result<(), String>], sc: &Scan) -> Result<(), String> {
    let failed = results.iter().any(Result::is_err);
    if !failed && sc.active_units.is_empty() && sc.stray_pids.is_empty() {
        return Ok(());
    }
    let mut lines: Vec<String> = stops
        .iter()
        .zip(results)
        .map(|(st, r)| match r {
            Ok(()) => format!("{} {}: ok", st.action(), st.target()),
            Err(e) => format!("{} {}: failed: {e}", st.action(), st.target()),
        })
        .collect();
    if !sc.active_units.is_empty() {
        lines.push(format!(
            "still active after the stop: {}",
            sc.active_units.join(", ")
        ));
    }
    if !sc.stray_pids.is_empty() {
        let pids: Vec<String> = sc.stray_pids.iter().map(u32::to_string).collect();
        lines.push(format!(
            "processes of the binary still running: {}",
            pids.join(",")
        ));
    }
    Err(format!(
        "the installed roles did not stop ({}): nothing was removed (data, units and state are \
         kept); stop them (`systemctl stop rustkube rustkube-agent rustkube-agent-rt`), then \
         rerun",
        lines.join("; ")
    ))
}

/// What a failed uninstall tells the operator to retry with.
#[derive(Default)]
struct Retry {
    /// CNI journals that could not be read after the run (their data dirs
    /// were kept): a failure.
    unverified: Vec<(PathBuf, String)>,
    /// The exact command to rerun.
    command: String,
}

/// The exact `rustkube uninstall` that retries this one.
#[must_use]
pub fn rerun_command(layout: &Layout, role: Role, keep_data: bool) -> String {
    let mut c = format!(
        "sudo {} uninstall --role {}",
        layout.bin.display(),
        role_name(role)
    );
    if keep_data {
        c.push_str(" --keep-data");
    }
    if layout.bin != std::path::Path::new(crate::service::DEFAULT_BIN) {
        c.push_str(" --bin ");
        c.push_str(&layout.bin.display().to_string());
    }
    c
}

const fn role_name(role: Role) -> &'static str {
    match role {
        Role::All => "all",
        Role::Server => "server",
        Role::Agent => "agent",
    }
}

/// Reads the installed roles from systemd and their units' own
/// environment ([`crate::hostroles`]) into `layout`, then narrows it to
/// `role` ([`Layout::scope`]): [`resolve_roles`] on this host.
///
/// # Errors
/// As [`resolve_roles`].
pub fn resolve_host(
    layout: &mut Layout,
    role: Role,
    keep_data: bool,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    use crate::hostroles::{file_units, query_units, read_file};
    let units = if crate::service::systemd_booted() {
        query_units()
    } else {
        Ok(file_units(&layout.unit_dir))
    };
    resolve_roles(
        layout,
        role,
        keep_data,
        units,
        &read_file,
        &crate::colocation::Host,
        warnings,
    )
}

/// [`resolve_host`] with the units (`units`: [`crate::hostroles::query_units`]
/// or its error), the file reader and the host probe given.
///
/// Strict (D4) for a role uninstall (`--role server|agent`) and for
/// `--keep-data`: every fact must resolve (a failed discovery, an
/// unreadable unit file, an agent unit this binary cannot read or a
/// runtime unit without its agent unit refuses before a single step runs,
/// S6: with a sequence that works), and no data / run dir of the plan may
/// overlap the staying role's state (A2-2, A2-5, A2-6). Only plain
/// `--role all` (the default) keeps warn-and-continue with the defaults.
///
/// F-324 r6/r7, a host with both roles ([`role_evidence`] for both, or any
/// discovery error: when in doubt, it's dual): S1, only [`Role::All`]; S2,
/// the plan's trees are
/// the fixed defaults of [`Layout::defaults`] ([`Layout::fixed_layout`]),
/// never paths read from configuration; a deviation from the fixed layout
/// ([`colocated_layout`]) is a warning.
///
/// F-322 R3-3, for every `--role`: each present unit's inputs must mean the
/// same to uninstall as to systemd ([`unit_input::check_plain`]), and a
/// present agent unit whose settings do not resolve refuses, on a dual-role
/// host too (it would hide its data root and plugin dirs). The rc16
/// `--join` unit ([`unit_input::is_legacy_join_unit`], never runnable as an
/// agent) is agent evidence for the dual-role decision ([`role_evidence`]);
/// otherwise it is the server role's: its settings are only a warning, it
/// is never a staying agent, `--role server` removes it, and `--role agent`
/// with it alone refuses. A worker runtime unit beside it is an incomplete
/// worker (strict: refused with the S6 sequence; on a dual host only a
/// warning).
///
/// Then each node's CNI search path gets its persisted settings
/// ([`Layout::add_persisted_cni`], F-322).
///
/// # Errors
/// Why the uninstall cannot be planned safely.
pub fn resolve_roles(
    layout: &mut Layout,
    role: Role,
    keep_data: bool,
    units: Result<Vec<crate::hostroles::UnitState>, String>,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
    probe: &dyn crate::colocation::Probe,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let strict = role != Role::All || keep_data;
    // R6-1: each role's evidence comes from the raw unit states and the
    // fixed paths, before anything is parsed.
    let (server_seen, agent_seen) = role_evidence(units.as_deref().ok(), probe);
    let (roles, failed) = match units.and_then(|u| crate::hostroles::discover(u, read)) {
        Ok(r) => (r, None),
        Err(e) => (crate::hostroles::Roles::default(), Some(e)),
    };
    // When in doubt, it's dual: both roles evidenced, or discovery failed.
    let dual = (server_seen && agent_seen) || failed.is_some();
    if dual && role != Role::All {
        return Err(DUAL_ROLE_SCOPE.to_owned());
    }
    let (legacy, picked) = without_legacy_agent(&roles, role)?;
    if let Some(e) = failed {
        soft(strict, warnings, e)?;
    }
    if strict && picked.agent_rt && picked.agent.is_none() && !(dual && legacy) {
        return Err(format!(
            "{}: nothing was changed",
            crate::service::runtime_only_guidance(&roles)
        ));
    }
    for u in roles.units.iter().filter(|u| u.present()) {
        unit_input::check_plain(u, read, probe)?;
        if let Some(f) = &u.fragment {
            layout.unit_files.push((u.name.clone(), f.clone()));
        }
    }
    if dual {
        fixed_layout(layout, &roles, legacy, read, probe, warnings)?;
        layout.add_persisted_cni(warnings);
        return Ok(());
    }
    // The server: its unit's config, else (no unit) the default config file.
    let server_cmd = match &roles.server {
        Some(settings) => crate::hostroles::unit_env(settings, read)
            .and_then(|env| crate::hostroles::server_command(settings, &env)),
        // R8-3: the default configuration through the checked reader (a
        // symlink, FIFO or mount there is refused, never parsed).
        None => crate::hostroles::default_server_command(None, read),
    };
    let mut server_arms_shutdown = false;
    let server = match server_cmd {
        Ok(cmd) => {
            if let rustkube_server_single::cli::Command::RunSingleNode(cfg)
            | rustkube_server_single::cli::Command::ResealEncryptionMarker(cfg) = &cmd
            {
                layout.add_server(cfg);
                server_arms_shutdown = !cfg.disable_agent && cfg.node_shutdown.enabled();
            }
            crate::hostroles::facts_of(&cmd).ok()
        }
        Err(e) => {
            if roles.server.is_some() {
                return Err(e);
            }
            warnings.push(format!("{e}; using the default paths"));
            None
        }
    };
    let agent = match &roles.agent {
        Some(settings) => match crate::hostroles::unit_env(settings, read)
            .and_then(|env| crate::hostroles::agent_facts(settings, &env))
        {
            Ok(f) => {
                layout.add_agent(&f);
                Some(f)
            }
            Err(e) if legacy => {
                warnings.push(rc16_unit_warning(&e));
                None
            }
            Err(e) => return Err(unresolved_agent(&e, &roles)),
        },
        None => None,
    };
    let staying = staying_role(role, layout, &picked, server, agent.as_ref())?;
    layout.scope(role, staying.as_ref());
    // F-342: the logind drop-in stays while a role that stays arms graceful
    // node shutdown (an agent whose settings cannot be read is assumed to).
    layout.keep_logind_dropin = false;
    if legacy {
        target_legacy_unit(layout, role);
    }
    layout.add_persisted_cni(warnings);
    if let Some((ours, theirs)) = layout.overlapping_roots().into_iter().next() {
        return Err(format!(
            "{} would be removed or unmounted, but it overlaps {} of the role that stays \
             installed (the same directory, or one holds the other): nothing was changed. \
             Move one role's data first, or remove both (`rustkube uninstall --role all`)",
            ours.display(),
            theirs.display()
        ));
    }
    Ok(())
}

/// F-324 R6-1: whether each role `(server, agent)` shows any sign of being
/// installed, before any configuration is read: units and fixed data roots
/// ([`crate::hostroles::role_evidence`], shared with install).
#[must_use]
pub fn role_evidence(
    units: Option<&[crate::hostroles::UnitState]>,
    probe: &dyn crate::colocation::Probe,
) -> (bool, bool) {
    let e = crate::hostroles::role_evidence(units, probe);
    (e.server(), e.agent())
}

/// F-322 R3-3: an agent unit whose settings do not resolve would hide its
/// data root and plugin dirs, so every `--role` refuses, dual-role hosts
/// included, naming the sequence that removes the worker's units.
fn unresolved_agent(e: &str, roles: &crate::hostroles::Roles) -> String {
    format!(
        "{}: {e}: its settings cannot be read, so its data root and CNI plugin dirs are \
         unknown: nothing was changed. Fix what is named above (an environment file must be a \
         regular file at that path, with plain values), then rerun; or {}",
        crate::service::AGENT_UNIT,
        crate::service::remove_worker_units(roles)
    )
}

/// The rc16 `--join` unit's settings never resolve as an agent's: a
/// warning, not a refusal.
fn rc16_unit_warning(e: &str) -> String {
    format!(
        "{e}: the rc16 `--join` unit (a joining server's argv) never ran an agent; no data dir \
         is added"
    )
}

/// S1: a role scope on a host with both roles.
pub const DUAL_ROLE_SCOPE: &str = "dual-role host: run `rustkube uninstall --role all \
     --keep-data`, then reinstall the role you want to keep (on a host with both roles \
     uninstall removes both): nothing was changed";

/// S2: on a host with both roles the plan's trees are the fixed defaults
/// already in `layout` ([`Layout::defaults`]): nothing is added from
/// configuration. The agent's facts are kept for the steps that need its
/// own settings (F-322), never for its paths; a deviation from the fixed
/// layout is a warning (only the fixed paths are removed). An agent unit
/// whose settings do not resolve refuses (F-322 R3-3: its plugin dirs are
/// unknown), except the rc16 `--join` unit (`legacy`): a warning.
///
/// # Errors
/// An agent unit (not the rc16 one) whose settings do not resolve.
fn fixed_layout(
    layout: &mut Layout,
    roles: &crate::hostroles::Roles,
    legacy: bool,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
    probe: &dyn crate::colocation::Probe,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    layout.fixed_layout = true;
    layout.server_data_dir = Some(PathBuf::from(crate::colocation::VOTER_DATA_DIR));
    layout.agent_data_dir = Some(PathBuf::from(crate::service::AGENT_DATA_DIR));
    // R7-7 (U6): an unsafe environment or configuration file is not read
    // (a warning; only the fixed paths are removed).
    let read = &|p: &Path| crate::colocation::read_input(p, probe, read);
    if let Some(settings) = &roles.agent {
        match crate::hostroles::unit_env(settings, read)
            .and_then(|env| crate::hostroles::agent_facts(settings, &env))
        {
            Ok(f) => {
                // F-322: its own plugin dirs for its DELs (a search path,
                // never a removal target).
                layout.add_agent_cni(&f);
                layout.agent = Some(f);
            }
            Err(e) if legacy => warnings.push(rc16_unit_warning(&e)),
            // NEGATIVE CONTROL M8: on a dual-role host only a warning.
            Err(e) => warnings.push(unresolved_agent(&e, roles)),
        }
    }
    if let Err(e) = colocated_layout(roles, read, probe) {
        warnings.push(format!(
            "{e}: only the fixed default paths are removed (nothing is read from configuration)"
        ));
    }
    Ok(())
}

/// F-322 / R6-3 (U5/U6): the CNI `DEL` of a node's journals runs the
/// plugins of its search path ([`Layout::cni_search_path`]: persisted,
/// configured or default dirs), so each of those dirs must be safe through
/// `handles` ([`handles::Handles::plugin_dir`]: no symlink at or above it,
/// and neither by name nor by its mount's filesystem location in, at or
/// holding a root of this uninstall), and none may equal, hold or lie in a
/// path of `problems` (the table's findings,
/// [`crate::colocation::rendered_path_problems`]). For each node with an
/// unsafe one and a journal dir: `(<data>/cni, why)`, an unsafe path
/// ([`Layout::unsafe_paths`]): its journals are not read, so no `DEL` runs,
/// and its data dir is kept ([`unread_cni_journals`]). The `DEL` itself
/// opens the dirs through the handles again and runs plugins only through
/// those handles ([`exec::execute`]).
#[must_use]
pub fn cni_bin_problems(
    layout: &Layout,
    problems: &[(PathBuf, String)],
    handles: &handles::Handles,
) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    // NEGATIVE CONTROL M7: no plugin dir is ever unsafe.
    if !problems.is_empty() || problems.is_empty() {
        return out;
    }
    for d in &layout.data_dirs {
        let journal = d.join("cni");
        if matches!(handles.dir(&journal), Ok(None)) {
            continue;
        }
        let unsafe_dir = layout.cni_search_path(&journal).into_iter().find_map(|b| {
            let listed = problems
                .iter()
                .find(|(p, _)| p.starts_with(&b) || b.starts_with(p))
                .map(|(_, why)| why.clone());
            let why = listed.or_else(|| handles.plugin_dir(&b).err())?;
            Some(format!("CNI plugin dir {}: {why}", b.display()))
        });
        if let Some(why) = unsafe_dir {
            out.push((journal, why));
        }
    }
    out
}

/// F-322: the journal dirs of `bins` ([`cni_bin_problems`]) are unverified
/// in `sc`: they were not read and may hold attachments no `DEL` removed,
/// so their data dirs are kept and the uninstall fails, naming why.
pub fn unread_cni_journals(sc: &mut Scan, bins: &[(PathBuf, String)]) {
    sc.unverified_journals.extend(bins.iter().cloned());
}

/// S2 / R6-3 / R6-4: removes from `pl` every step that acts on a path
/// that equals, holds or lies in a path of `problems`
/// ([`crate::colocation::rendered_path_problems`] on a host with both
/// roles: a symlink, a mount point, a file where a directory belongs, or
/// the tree an outside path aliases) and reports it as kept: tree and file
/// removals, cgroup kills and removals, unmounts, and the CNI `DEL` of a
/// journal read there, with the deletion of the host interfaces only such
/// a journal names.
pub fn skip_unsafe_targets(pl: &mut Plan, problems: &[(PathBuf, String)]) {
    let unsafe_why = |t: &Path| {
        problems
            .iter()
            .find(|(p, _)| p.starts_with(t) || t.starts_with(p))
            .map(|(_, why)| why.clone())
    };
    let mut skipped = Vec::new();
    let mut dropped_links: Vec<String> = Vec::new();
    let mut named_links: Vec<String> = Vec::new();
    pl.steps.retain(|st| {
        let (target, what) = match st {
            Step::RemoveTree(t) | Step::RemoveFile(t) | Step::RemoveCgroup(t) => {
                (t.as_path(), "not removed")
            }
            Step::KillCgroup(t) => (t.as_path(), "not killed"),
            Step::Unmount(t) => (t.as_path(), "not unmounted"),
            Step::CniDel(a) => (a.state_dir.as_path(), "no CNI DEL"),
            _ => return true,
        };
        let Some(why) = unsafe_why(target) else {
            if let Step::CniDel(a) = st {
                named_links.extend(a.host_ifaces.iter().cloned());
            }
            return true;
        };
        if let Step::CniDel(a) = st {
            dropped_links.extend(a.host_ifaces.iter().cloned());
        }
        skipped.push(Kept {
            what: st.target(),
            why: format!("{what}, unsafe: {why}"),
        });
        false
    });
    pl.steps.retain(|st| {
        let Step::DeleteLink(l) = st else {
            return true;
        };
        if dropped_links.contains(l) && !named_links.contains(l) {
            skipped.push(Kept {
                what: l.clone(),
                why: "not deleted, unsafe: only an unsafe CNI journal names it".to_owned(),
            });
            return false;
        }
        true
    });
    pl.kept.extend(skipped);
}

/// D3 / R4-1 / R4-3: before any step (and for `--dry-run`), no recursive
/// or file removal of `steps` may equal, hold or lie in a path that stays:
/// the staying role's paths ([`Layout::protect_roots`]) and, with
/// `keep_data`, the data dirs and `/etc` dir. Compared by path through
/// symlinks, by `(st_dev, ino)` on every ancestor and by mount-table
/// location, so bind aliases are caught ([`crate::colocation::aliased`]).
///
/// # Errors
/// The first such removal, or an unreadable mount table.
pub fn guard_removals(layout: &Layout, steps: &[Step], keep_data: bool) -> Result<(), String> {
    let mut kept: Vec<&PathBuf> = layout.protect_roots.iter().collect();
    if keep_data {
        kept.extend(layout.data_dirs.iter().chain([&layout.etc_dir]));
    }
    if kept.is_empty() {
        return Ok(());
    }
    let mounts = crate::colocation::Mount::host()?;
    guard_with(&kept, steps, &mounts)
}

/// [`guard_removals`] for the paths `kept` and the mount table `mounts`.
///
/// # Errors
/// As [`guard_removals`].
pub fn guard_with(
    kept: &[&PathBuf],
    steps: &[Step],
    mounts: &[crate::colocation::Mount],
) -> Result<(), String> {
    for step in steps {
        let (Step::RemoveTree(t) | Step::RemoveFile(t)) = step else {
            continue;
        };
        if let Some(k) = kept
            .iter()
            .find(|k| crate::colocation::aliased(t, k, mounts))
        {
            return Err(format!(
                "uninstall would remove {}, which is, holds or lies in {} (kept: the role that \
                 stays, or --keep-data), also through a symlink or bind mount",
                t.display(),
                k.display()
            ));
        }
    }
    Ok(())
}

/// The layout `rustkube uninstall --role all` (no `--keep-data`) would
/// plan from on this host, with an agent with data root `agent_data_dir`
/// installed: [`resolve_host`] as uninstall runs it (configured and
/// retained server paths included), plus that data root. install-service
/// keeps `--token-file` sources out of its [`Layout::recursive_roots`]
/// (R4-6).
#[must_use]
pub fn removal_layout(agent_data_dir: &Path) -> Layout {
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    // Plain `--role all` never refuses: unresolved facts are warnings.
    drop(resolve_host(&mut layout, Role::All, false, &mut warnings));
    if !layout.data_dirs.iter().any(|d| d == agent_data_dir) {
        layout.data_dirs.push(agent_data_dir.to_path_buf());
    }
    layout
}

/// On a host with both roles: the fixed default layout of
/// [`crate::colocation`] (D1 paths and config file, unit files, D2 / S4
/// rendered paths), each role read from its unit and that unit's
/// environment.
/// The pod network backend is not checked here (an uninstall changes no
/// routes of the staying role).
///
/// # Errors
/// The first deviation, or a role whose settings cannot be read.
pub fn colocated_layout(
    roles: &crate::hostroles::Roles,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
    probe: &dyn crate::colocation::Probe,
) -> Result<(), String> {
    use crate::colocation::{
        AgentLayout, ServerLayout, check_agent, check_rendered_paths, check_server, check_units,
    };
    use crate::hostroles::{agent_config, unit_env};
    let (Some(server), Some(agent)) = (&roles.server, &roles.agent) else {
        return Ok(());
    };
    check_server(
        &ServerLayout::of_unit(server, &unit_env(server, read)?, None)?,
        false,
    )?;
    let (cfg, args) = agent_config(agent, &unit_env(agent, read)?)?;
    check_agent(&AgentLayout::of(&cfg, args), false)?;
    check_units(&roles.units, probe)?;
    check_rendered_paths(probe, None)
}

/// The rc16 `--join` unit runs a joining server's argv: past the dual-role
/// decision ([`role_evidence`] counts it) it is the server role's, never a
/// staying agent. `roles` without it as an agent, and whether it was there.
///
/// # Errors
/// `--role agent` with only that unit: no agent role is installed.
fn without_legacy_agent(
    roles: &crate::hostroles::Roles,
    role: Role,
) -> Result<(bool, crate::hostroles::Roles), String> {
    if !roles
        .agent
        .as_ref()
        .is_some_and(unit_input::is_legacy_join_unit)
    {
        return Ok((false, roles.clone()));
    }
    let picked = crate::hostroles::Roles {
        agent: None,
        ..roles.clone()
    };
    // NEGATIVE CONTROL M5: no rc16 refusal for --role agent.
    if role == Role::Agent && !picked.has_agent() && role != Role::Agent {
        return Err(format!(
            "nothing to uninstall for the agent role: {} is the rc16 `--join` unit, a joining \
             server's, and no agent is installed. Nothing was changed; remove it with \
             `rustkube uninstall --role server` (or `--role all`)",
            crate::service::AGENT_UNIT
        ));
    }
    Ok((true, picked))
}

/// The rc16 `--join` unit is the server's: `--role server` removes it,
/// `--role agent` never does.
fn target_legacy_unit(layout: &mut Layout, role: Role) {
    let unit = crate::service::AGENT_UNIT;
    match role {
        // NEGATIVE CONTROL M5: --role server leaves the rc16 unit.
        Role::Server => {}
        Role::Agent => layout.units.retain(|u| u != unit),
        Role::All => {}
    }
}

/// The cgroup systemd reports for `name`, else its default.
fn unit_cg(roles: &crate::hostroles::Roles, name: &str) -> PathBuf {
    roles
        .unit(name)
        .and_then(|u| u.cgroup.clone())
        .unwrap_or_else(|| unit_cgroup(name))
}

/// F-342: whether the role that stays when `role` is removed arms graceful
/// node shutdown, so the logind drop-in stays (an agent whose settings
/// cannot be read is assumed to).
fn staying_arms_shutdown(
    role: Role,
    roles: &crate::hostroles::Roles,
    server_arms_shutdown: bool,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
) -> bool {
    match role {
        Role::Agent => roles.server.is_some() && server_arms_shutdown,
        Role::Server => {
            roles.has_agent()
                && roles
                    .agent
                    .as_ref()
                    .is_none_or(|a| agent_arms_shutdown(a, read))
        }
        Role::All => false,
    }
}

/// Whether the agent of unit `settings` arms graceful node shutdown
/// (`true` when its settings cannot be read: keep, never guess off).
fn agent_arms_shutdown(
    settings: &crate::hostroles::UnitSettings,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
) -> bool {
    crate::hostroles::unit_env(settings, read)
        .and_then(|env| crate::hostroles::agent_config(settings, &env))
        .map_or(true, |(cfg, _)| cfg.node_shutdown.enabled())
}

/// The role that stays when `role` is removed (`None`: nothing stays),
/// with what uninstall must leave it.
///
/// # Errors
/// The staying role's facts are unknown.
fn staying_role(
    role: Role,
    layout: &Layout,
    roles: &crate::hostroles::Roles,
    server: Option<crate::hostroles::ServerFacts>,
    agent: Option<&crate::hostroles::AgentFacts>,
) -> Result<Option<Staying>, String> {
    Ok(match role {
        Role::Agent if roles.server.is_some() => {
            let server = server.ok_or("the staying server's configuration is unknown")?;
            let agent_cg = std::path::Path::new(crate::service::AGENT_CGROUP_PARENT);
            let mut cgroups: Vec<PathBuf> = layout
                .cgroup_parents
                .iter()
                .filter(|c| c.as_path() != agent_cg)
                .cloned()
                .collect();
            cgroups.push(unit_cg(roles, crate::service::SERVER_UNIT));
            let network = if server.runs_node {
                StayingNetwork::Node
            } else if server.route_only {
                StayingNetwork::Routes {
                    overlay_device: server.backend.uses_overlay(),
                }
            } else {
                StayingNetwork::None
            };
            Some(Staying {
                cgroups,
                state_roots: server.state_roots,
                network,
            })
        }
        Role::Server if roles.has_agent() => {
            let data = match agent {
                Some(a) => a.data_dir.clone(),
                None if roles.agent.is_none() => PathBuf::from(crate::service::AGENT_DATA_DIR),
                None => return Err("the staying agent's data dir is unknown".to_owned()),
            };
            Some(Staying {
                cgroups: vec![
                    PathBuf::from(crate::service::AGENT_CGROUP_PARENT),
                    unit_cg(roles, crate::service::AGENT_UNIT),
                    unit_cg(roles, crate::service::AGENT_RT_UNIT),
                ],
                state_roots: vec![data],
                network: StayingNetwork::Node,
            })
        }
        Role::All | Role::Agent | Role::Server => None,
    })
}

/// `Err(e)` for a role uninstall (`strict`), else a warning.
fn soft(strict: bool, warnings: &mut Vec<String>, e: String) -> Result<(), String> {
    if strict {
        Err(e)
    } else {
        warnings.push(format!("{e}; using the default paths"));
        Ok(())
    }
}

/// The role to remove: `--role`, else [`Role::All`] (both roles on a
/// two-role host, A2-1: omitting `--role` keeps its pre-F-324 meaning).
#[must_use]
pub fn choose_role(given: Option<Role>) -> Role {
    given.unwrap_or(Role::All)
}

#[allow(clippy::too_many_arguments)]
fn report_role(
    out: &mut dyn Write,
    err: &mut dyn Write,
    as_json: bool,
    dry_run: bool,
    role: Role,
    pl: &Plan,
    results: Option<&[Result<(), String>]>,
    left: &[Step],
    residue: &[String],
    warnings: &[String],
    retry: &Retry,
) -> u8 {
    let failed = results.is_some_and(|r| r.iter().any(Result::is_err));
    let ok = left.is_empty() && !failed && retry.unverified.is_empty();
    let proxy_failed = results.is_some_and(|r| {
        pl.steps.iter().zip(r).any(|(st, res)| {
            res.is_err()
                && matches!(st, Step::DeleteNftTable { family, name }
                    if (family.as_str(), name.as_str()) == PROXY_TABLE)
        })
    });
    let reboot = if proxy_failed {
        Some(REBOOT_PROXY_CLEANUP_FAILED)
    } else {
        pl.reboot
    };
    let del_failed = results.is_some_and(|r| {
        pl.steps
            .iter()
            .zip(r)
            .any(|(st, res)| matches!(st, Step::CniDel(_)) && res.is_err())
    }) || !retry.unverified.is_empty();
    let unverified = json::array(retry.unverified.iter().map(|(p, why)| {
        json::Obj::new()
            .str("path", &p.display().to_string())
            .str("error", why)
            .finish()
    }));
    if as_json {
        let mut o = json::Obj::new()
            .bool("ok", ok)
            .str("command", "uninstall")
            .bool("dry_run", dry_run)
            .str("role", role_name(role))
            .raw("steps", &steps_json(&pl.steps, results))
            .raw("kept", &kept_json(&pl.kept))
            .raw("left", &steps_json(left, None))
            .raw(
                "residue",
                &json::array(residue.iter().map(String::as_str).map(json::string)),
            )
            .raw(
                "warnings",
                &json::array(warnings.iter().map(String::as_str).map(json::string)),
            )
            .bool("reboot_required", reboot.is_some())
            .str("reboot_reason", reboot.unwrap_or(""))
            .raw("unverified", &unverified);
        if !ok && !dry_run {
            o = o.str("rerun", &retry.command);
        }
        drop(writeln!(out, "{}", o.finish()));
    } else {
        for w in warnings {
            drop(writeln!(err, "warning: {w}"));
        }
        if dry_run {
            drop(writeln!(out, "rustkube uninstall --dry-run would:"));
            drop(out.write_all(render_plan(pl).as_bytes()));
            for r in residue {
                drop(writeln!(out, "  {:<16} {r}", "not-ours"));
            }
        } else {
            if let Some(r) = results {
                for (st, res) in pl.steps.iter().zip(r) {
                    if let Err(e) = res {
                        drop(writeln!(
                            err,
                            "failed: {} {}: {e}",
                            st.action(),
                            st.target()
                        ));
                    }
                }
            }
            for st in left {
                drop(writeln!(
                    err,
                    "left behind: {} {}",
                    st.action(),
                    st.target()
                ));
            }
            for r in residue {
                drop(writeln!(err, "not removed (not proven RustKube's): {r}"));
            }
            for (p, why) in &retry.unverified {
                drop(writeln!(
                    err,
                    "not verified: CNI journal {}: {why}",
                    p.display()
                ));
            }
            if del_failed {
                drop(writeln!(
                    err,
                    "CNI teardown is unfinished: the data dirs with its journals, the unit \
                     files, /etc/rustkube and the binary were kept so it can be retried. Fix \
                     the cause above (e.g. restore the node's CNI plugins), then run:"
                ));
            } else if !ok {
                drop(writeln!(err, "fix the cause above, then run:"));
            }
            if !ok {
                drop(writeln!(err, "  {}", retry.command));
            }
            if ok {
                let what = match role {
                    Role::All => "RustKube",
                    Role::Server => "The RustKube server",
                    Role::Agent => "The RustKube agent",
                };
                drop(writeln!(out, "{what} removed from this host."));
            }
            for k in &pl.kept {
                drop(writeln!(out, "kept: {} ({})", k.what, k.why));
            }
        }
        if let Some(why) = reboot {
            drop(writeln!(
                err,
                "reboot required before starting K3s or an older RustKube release: {why}"
            ));
        }
    }
    u8::from(!ok)
}

/// [`report_role`] for `--role all`, with RC16FC-07's signature (its
/// tests).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn report(
    out: &mut dyn Write,
    err: &mut dyn Write,
    as_json: bool,
    dry_run: bool,
    pl: &Plan,
    results: Option<&[Result<(), String>]>,
    left: &[Step],
    residue: &[String],
    warnings: &[String],
) -> u8 {
    report_role(
        out,
        err,
        as_json,
        dry_run,
        Role::All,
        pl,
        results,
        left,
        residue,
        warnings,
        &Retry::default(),
    )
}

fn refuse(out: &mut dyn Write, err: &mut dyn Write, as_json: bool, msg: &str) -> u8 {
    if as_json {
        let body = json::Obj::new()
            .str("kind", "refused")
            .num("exit_code", u64::from(EXIT_REFUSED))
            .str("message", msg)
            .finish();
        let o = json::Obj::new()
            .bool("ok", false)
            .str("command", "uninstall")
            .raw("error", &body)
            .finish();
        drop(writeln!(out, "{o}"));
    } else {
        drop(writeln!(err, "rustkube: {msg}"));
    }
    EXIT_REFUSED
}

#[cfg(test)]
mod tests;
