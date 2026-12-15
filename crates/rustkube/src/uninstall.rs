//! `rustkube uninstall [--role server|agent|all] [--dry-run] [--keep-data]
//! [--bin PATH]... [-o json]`: removes everything a RustKube install put on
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
mod managed;
pub mod overlay;
pub(crate) mod pending;
pub mod planner;
pub mod scan;

pub use planner::*;

/// Usage of `rustkube uninstall`.
pub const USAGE: &str = "\
usage: rustkube uninstall [--role server|agent|all] [--dry-run] [--keep-data]
                          [--bin PATH]... [-o json]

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
  --bin PATH      first path: installed binary to remove (default:
                  /usr/local/bin/rustkube). Repeat for other dedicated binaries
                  with custom names in generated units. Those additional paths
                  confirm process ownership only, never extra file removals.
                  Example: --bin /opt/voter/rk-v --bin /opt/worker/rk-w
  -o json         one JSON object on stdout

A detached server anchor or runtime blocks removal, even after a binary
move. If necessary, restart the server with --stop-runtime-on-exit and
stop it cleanly before retrying. This stops its pods.

An interrupted tree removal blocks retries, including --keep-data. Inspect
/var/lib/.rustkube-uninstall.pending for the original and staged paths and
identity. Resolve that entry before clearing the record. Never remove other
similarly named paths. A stopped uninstall may leave masks under
/run/systemd/system.control. After reconciliation a reboot clears runtime
masks. Preserve masks set by others and consult their owner before retrying.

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
    confirmed_bins: Vec<PathBuf>,
    role: Option<Role>,
}

impl Args {
    fn binary(&mut self, value: &str) -> Result<(), String> {
        if !crate::service::is_normal_abs_path(value) || !crate::service::unit_safe(value) {
            return Err("--bin must be a normalized absolute path".to_owned());
        }
        if self.bin.is_some() {
            self.confirmed_bins.push(PathBuf::from(value));
        } else {
            self.bin = Some(PathBuf::from(value));
        }
        Ok(())
    }

    fn layout(&self) -> Layout {
        let mut layout = Layout::defaults();
        if let Some(b) = &self.bin {
            layout.bin.clone_from(b);
        }
        layout.confirmed_bins.clone_from(&self.confirmed_bins);
        layout
    }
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
                a.binary(v)?;
            }
            "-o" | "--output" => {
                if it.next().is_none_or(|v| v != "json" && v != "text") {
                    return Err("-o takes json or text".to_owned());
                }
            }
            "-o=json" | "--output=json" | "-o=text" | "--output=text" => {}
            other => match (other.strip_prefix("--bin="), other.strip_prefix("--role=")) {
                (Some(v), _) => a.binary(v)?,
                (_, Some(v)) => a.role = Some(Role::parse(v)?),
                _ => return Err(format!("unexpected argument {other:?}")),
            },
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
    // F-324 R9-2: no install-service or other uninstall runs from the
    // first read of the host to the last change (a dry run changes
    // nothing and takes no lock).
    let _lock = if a.dry_run {
        None
    } else {
        match crate::quiesce::lock() {
            Ok(l) => Some(l),
            Err(msg) => return refuse(out, err, as_json, &msg),
        }
    };
    if let Err(msg) = pending::check() {
        return refuse(out, err, as_json, &msg);
    }
    let mut layout = a.layout();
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
    layout.unsafe_paths.clone_from(&problems);
    // The plan as the host is now: the dry-run output, and the guard
    // before anything changes.
    let pre = match open_handles(&layout) {
        Ok(h) => h,
        Err(msg) => return refuse(out, err, as_json, &format!("{msg}: nothing was changed")),
    };
    let (sc, scan_warnings) = scan::scan(&layout, &pre);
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
        );
    }
    drop(pre);
    let (done, results, exec_warnings) =
        match stop_then_act(&layout, &pl, &problems, opts, err, as_json) {
            Ok(r) => r,
            Err(msg) => return refuse(out, err, as_json, &msg),
        };
    // R8-10: what the execution pass found is reported too.
    for w in exec_warnings {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    }
    let (left, residue) = match rescan(&mut layout, problems, opts) {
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
            );
        }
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
    )
}

/// What the act did: the steps run (stops, then the rest), their results
/// and the execution scan's warnings and refused roots.
type Executed = (Plan, Vec<Result<(), String>>, Vec<String>);

/// The rescan after the act: fresh handles and the unsafe paths as they
/// are now (`problems`: as they were before); the steps still left and the
/// overlay residue.
///
/// # Errors
/// R8-10: the rescan's roots cannot be opened. A rescan without handles
/// verifies nothing: it is reported and the run fails, never taken for
/// "nothing left".
fn rescan(
    layout: &mut Layout,
    problems: Vec<(PathBuf, String)>,
    opts: Options,
) -> Result<(Vec<Step>, Vec<String>), String> {
    let problems = if layout.fixed_layout {
        crate::colocation::rendered_path_problems(&crate::colocation::Host, None)
            .unwrap_or(problems)
    } else {
        problems
    };
    layout.unsafe_paths.clone_from(&problems);
    let post = open_handles(layout).map_err(|e| {
        format!("the result could not be verified (the rescan's roots cannot be opened: {e})")
    })?;
    let (mut after, _) = scan::scan(layout, &post);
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
    Ok((left, overlay::overlay_residue(layout, &after)))
}

/// U5: opens `layout`'s fixed roots ([`handles::roots`]) once.
fn open_handles(layout: &Layout) -> Result<handles::Handles, String> {
    pending::check()?;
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
/// ([`handles::Handles::pin_plan`]). R9-2: the removed roles' units are
/// disabled, then runtime-masked ([`crate::quiesce::mask`]: no start,
/// restart or install of them can run until this returns; the links go in
/// before the stop and take effect after it, so the stop runs with each
/// unit's own `ExecStop=`/`KillMode=`), then stopped; destructive execution needs every stop to have succeeded AND positive
/// proof of inactivity ([`quiescent`]); otherwise nothing is removed, each
/// stop's result is reported and the run fails. The units of a role that
/// stays are never masked. The mask is removed before this returns (also
/// on every refusal). Returns the steps run (stops, then the rest) with
/// their results, and the execution scan's warnings and refused roots
/// (R8-10).
///
/// # Errors
/// The units cannot be masked, the roots cannot be opened, the host is
/// not quiescent after the stops, or the new plan fails the guard (the
/// units were stopped, nothing was removed).
fn stop_then_act(
    layout: &Layout,
    pl: &Plan,
    problems: &[(PathBuf, String)],
    opts: Options,
    err: &mut dyn Write,
    quiet: bool,
) -> Result<Executed, String> {
    let host = Execution {
        stop: exec::stop,
        query: &crate::hostroles::query_named,
        scan: scan::scan,
        execute: exec::execute,
    };
    stop_then_act_with(layout, pl, problems, opts, err, quiet, host)
}

/// How [`stop_then_act_with`] reads the manager's answer for some units
/// ([`crate::hostroles::query_named`]; tests stand in).
type UnitQuery<'a> = &'a dyn Fn(&[&str]) -> Result<Vec<crate::hostroles::UnitState>, String>;

type StopSteps = fn(&Layout, &[Step], &mut dyn Write, bool) -> Vec<Result<(), String>>;

type Execute = fn(
    &handles::Handles,
    &handles::Pins,
    &Layout,
    &[Step],
    &mut dyn Write,
    bool,
) -> Vec<Result<(), String>>;

/// The execution pass is a fresh scan. Fixtures must supply both halves
/// so that even a planner regression cannot reach a host network backend.
#[derive(Clone, Copy)]
struct Execution<'a> {
    stop: StopSteps,
    query: UnitQuery<'a>,
    scan: fn(&Layout, &handles::Handles) -> (Scan, Vec<String>),
    execute: Execute,
}

fn stop_then_act_with(
    layout: &Layout,
    pl: &Plan,
    problems: &[(PathBuf, String)],
    opts: Options,
    err: &mut dyn Write,
    quiet: bool,
    backend: Execution<'_>,
) -> Result<Executed, String> {
    // Disables first: systemd does not act on a masked unit's install
    // links.
    let (mut stops, halts): (Vec<Step>, Vec<Step>) = pl
        .steps
        .iter()
        .filter(|s| s.is_stop())
        .cloned()
        .partition(|s| matches!(s, Step::DisableUnit(_)));
    let mut results = (backend.stop)(layout, &stops, err, quiet);
    let units: Vec<String> = if scan::systemd_booted() {
        layout.units.clone()
    } else {
        Vec::new()
    };
    // The links go in before the stop and take effect after it (see
    // [`crate::quiesce`]): the stop runs with each unit's own settings.
    // Every exit from here unmasks ([`crate::quiesce::RuntimeMask`]'s drop).
    let mut mask = crate::quiesce::mask(&units)?;
    results.extend((backend.stop)(layout, &halts, err, quiet));
    stops.extend(halts);
    let stopped = |msg: String| format!("{msg}: the units were stopped, nothing was removed");
    mask.apply().map_err(stopped)?;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| stopped(format!("read /proc/self/mountinfo: {e}")))?;
    let handles = handles::Handles::open(&handles::roots(layout), &mountinfo).map_err(stopped)?;
    let (sc, mut warnings) = (backend.scan)(layout, &handles);
    warnings.extend(refused_roots(&handles));
    let names: Vec<&str> = units.iter().map(String::as_str).collect();
    let states = if names.is_empty() {
        Ok(Vec::new())
    } else {
        (backend.query)(&names)
    };
    if let Err(e) = verify_stopped(
        layout,
        Path::new("/proc"),
        &stops,
        &results,
        &units,
        &states,
        &sc.stray_pids,
    ) {
        return Err(match mask.unmask() {
            Ok(()) => e,
            Err(m) => format!("{e}; {m}"),
        });
    }
    let mut act = plan(layout, &sc, opts);
    skip_unsafe_targets(&mut act, problems);
    guard_removals(layout, &act.steps, opts.keep_data).map_err(stopped)?;
    act.steps.retain(|s| !s.is_stop());
    let pins = handles.pin_plan(layout, &act.steps, &mountinfo);
    results.extend((backend.execute)(
        &handles, &pins, layout, &act.steps, err, quiet,
    ));
    if let Err(m) = mask.unmask() {
        warnings.push(m);
    }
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

/// The service manager may report MainPID zero even with a detached
/// anchor running. Check both sources before planning any destructive act.
fn verify_stopped(
    layout: &Layout,
    procfs: &Path,
    stops: &[Step],
    results: &[Result<(), String>],
    units: &[String],
    states: &Result<Vec<crate::hostroles::UnitState>, String>,
    stray: &[u32],
) -> Result<(), String> {
    quiescent(stops, results, units, states, stray)?;
    managed::check(layout, procfs).map_err(|e| {
        format!(
            "cannot confirm the server runtime stopped ({e}): nothing was removed. \
         Shut down the managed runtime fully (server --stop-runtime-on-exit) before retrying"
        )
    })
}

/// F-324 R8-7 / R9-2: the quiescence gate before any destructive step:
/// every stop (`stops`, with `results`) succeeded; for each of `units`
/// (the masked units of the removed roles) the checked manager answer
/// (`states`, [`crate::hostroles::query_named`]) proves it inactive
/// (`ActiveState` `inactive` or `failed`, `MainPID` 0, so no transitional
/// or maintenance state: [`crate::hostroles::UnitState::active`]) and
/// masked (`LoadState=masked`: no start can follow); and no process of an
/// installed executable is left (`stray`, [`Layout::all_exes`]). A query
/// that fails, or that has no answer for a unit, proves nothing. A unit
/// FILE left behind is not a live unit (it is removed later).
///
/// # Errors
/// Each stop's result and what is live or unproven: nothing is removed.
pub fn quiescent(
    stops: &[Step],
    results: &[Result<(), String>],
    units: &[String],
    states: &Result<Vec<crate::hostroles::UnitState>, String>,
    stray: &[u32],
) -> Result<(), String> {
    let mut unproven: Vec<String> = Vec::new();
    match states {
        Err(e) if !units.is_empty() => {
            unproven.push(format!("the units' state could not be established ({e})"));
        }
        Err(_) => {}
        Ok(st) => {
            for u in units {
                match st.iter().find(|s| &s.name == u) {
                    None => unproven.push(format!("systemd gave no answer for {u}")),
                    Some(s) if s.active => unproven.push(format!(
                        "{u} is still active (ActiveState={}, SubState={}, MainPID={})",
                        s.active_state,
                        s.sub_state,
                        s.main_pid.unwrap_or(0)
                    )),
                    Some(s) if s.load_state != "masked" => unproven.push(format!(
                        "{u} is not masked (LoadState={}): a start could follow",
                        s.load_state
                    )),
                    Some(_) => {}
                }
            }
        }
    }
    let failed = results.iter().any(Result::is_err);
    if !failed && unproven.is_empty() && stray.is_empty() {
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
    lines.extend(unproven);
    if !stray.is_empty() {
        let pids: Vec<String> = stray.iter().map(u32::to_string).collect();
        lines.push(format!(
            "processes of an installed executable still running: {}",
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
    )?;
    // A symlink here would select an arbitrary executable by inode,
    // possibly a shared interpreter. A missing executable still matches
    // the kernel's deleted path for detached processes.
    for bin in layout.all_exes() {
        match bin.symlink_metadata() {
            Ok(m) if m.is_file() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                return Err(format!(
                    "{}: cannot establish a regular installed executable: nothing was changed",
                    bin.display()
                ));
            }
        }
    }
    Ok(())
}

/// F-324 R10-2: an unreadable voter may force the fixed plan, but
/// cannot erase the worker, its environment or its executable. Discover
/// worker units independently, including their drop-ins. A failed manager
/// query supplies no evidence that a worker is absent.
fn removal_roles(
    units: Result<Vec<crate::hostroles::UnitState>, String>,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
    strict: bool,
    warnings: &mut Vec<String>,
) -> Result<(crate::hostroles::Roles, bool), String> {
    use crate::hostroles::discover;
    let units = units.map_err(|e| format!("{e}: worker units unknown: nothing was changed"))?;
    crate::hostroles::reject_masks(&units)?;
    let (voter, worker): (Vec<_>, Vec<_>) = units
        .into_iter()
        .partition(|u| u.name == crate::service::SERVER_UNIT);
    let mut roles = discover(worker, read)
        .map_err(|e| format!("{e}: worker settings unknown: nothing was changed"))?;
    let server = match discover(voter, read) {
        Ok(r) => r,
        Err(e) => {
            soft(strict, warnings, e)?;
            return Ok((roles, true));
        }
    };
    roles.server = server.server;
    roles.units.extend(server.units);
    roles.fragments.extend(server.fragments);
    Ok((roles, false))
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
/// `--role all` can use fixed paths for a missing voter fragment.
/// Unknown worker units or an unreadable worker environment always refuse.
///
/// F-324 r6/r7, a host with both roles ([`role_evidence`] for both, or any
/// discovery error: when in doubt, it's dual): S1, only [`Role::All`]; S2,
/// the plan's trees are
/// the fixed defaults of [`Layout::defaults`] ([`Layout::fixed_layout`]),
/// never paths read from configuration; a deviation from the fixed layout
/// ([`colocated_layout`]) is a warning.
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
    let evidence = crate::hostroles::role_evidence(units.as_deref().ok(), probe);
    let both = evidence.server() && evidence.agent();
    if both && role != Role::All {
        return Err(DUAL_ROLE_SCOPE.to_owned());
    }
    let (roles, failed) = removal_roles(units, read, strict, warnings)?;
    let dual = both || failed;
    if dual && role != Role::All {
        return Err(DUAL_ROLE_SCOPE.to_owned());
    }
    if (evidence.agent_unit && roles.agent.is_none()) || (evidence.rt_unit && !roles.agent_rt) {
        return Err(unresolved_agent(
            "worker unit evidence without readable settings",
            &roles,
        ));
    }
    if roles.agent_rt && roles.agent.is_none() {
        return Err(format!(
            "{}: nothing was changed",
            crate::service::runtime_only_guidance(&roles)
        ));
    }
    for u in roles.units.iter().filter(|u| u.present()) {
        if let Some(f) = &u.fragment {
            layout.unit_files.push((u.name.clone(), f.clone()));
        }
    }
    if role != Role::Agent {
        layout.server_unit_group = Some(unit_cg(&roles, crate::service::SERVER_UNIT));
    }
    if dual {
        fixed_layout(layout, &roles, read, probe, warnings)?;
        layout.exes = unit_exes(layout, &roles)?;
        return Ok(());
    }
    // The server: its unit's config, else (no unit) the default config file.
    let server_cmd = match &roles.server {
        Some(settings) => crate::hostroles::unit_env(settings, read)
            .and_then(|env| crate::hostroles::server_input_with(settings, &env, read)?.command()),
        // R8-3: the default configuration through the checked reader (a
        // symlink, FIFO or mount there is refused, never parsed).
        None => crate::hostroles::default_server_command(None, read),
    };
    let server = match server_cmd {
        Ok(cmd) => {
            if let rustkube_server_single::cli::Command::RunSingleNode(cfg)
            | rustkube_server_single::cli::Command::ResealEncryptionMarker(cfg) = &cmd
            {
                layout.add_server(cfg);
            }
            crate::hostroles::facts_of(&cmd).ok()
        }
        Err(e) => {
            if roles.server.is_some() {
                soft(strict, warnings, e)?;
            } else {
                warnings.push(format!("{e}; using the default paths"));
            }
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
            Err(e) => return Err(unresolved_agent(&e, &roles)),
        },
        None => None,
    };
    let staying = staying_role(role, layout, &roles, server, agent.as_ref())?;
    layout.scope(role, staying.as_ref());
    if let Some((ours, theirs)) = layout.overlapping_roots().into_iter().next() {
        return Err(format!(
            "{} would be removed or unmounted, but it overlaps {} of the role that stays \
             installed (the same directory, or one holds the other): nothing was changed. \
             Move one role's data first, or remove both (`rustkube uninstall --role all`)",
            ours.display(),
            theirs.display()
        ));
    }
    layout.exes = unit_exes(layout, &roles)?;
    Ok(())
}

/// F-324 R10-1: only direct invocations of the role's command establish
/// a dedicated executable. An interpreter, wrapper, systemd prefix or
/// expansion cannot establish ownership of all processes of that program.
/// A nonstandard filename must be explicitly identified by `--bin`.
fn unit_exes(layout: &Layout, roles: &crate::hostroles::Roles) -> Result<Vec<PathBuf>, String> {
    use crate::service::{AGENT_RT_UNIT, AGENT_UNIT, SERVER_UNIT};
    let mut out = Vec::new();
    for (name, command, settings) in [
        (SERVER_UNIT, "server", &roles.server),
        (AGENT_UNIT, "agent", &roles.agent),
        (AGENT_RT_UNIT, "__anchor", &roles.runtime),
    ] {
        if !layout.units.iter().any(|u| u == name) {
            continue;
        }
        let Some(settings) = settings else { continue };
        let exec = settings.exec_start.as_deref().unwrap_or_default();
        let mut words = exec.split_whitespace();
        let word = words.next().unwrap_or_default();
        let path = Path::new(word);
        let standard = path.file_name().is_some_and(|n| n == "rustkube");
        let confirmed = path == layout.bin || layout.confirmed_bins.iter().any(|p| p == path);
        let generated = roles.fragments.get(name).is_some_and(|text| {
            text.starts_with(&format!(
                "# {name}\n# Generated by `rustkube install-service` "
            )) && text
                .lines()
                .any(|l| l.strip_prefix("ExecStart=") == Some(exec))
        });
        if words.next() != Some(command)
            || !crate::service::unit_safe(word)
            || !crate::service::is_normal_abs_path(word)
            || !(standard || (confirmed && generated))
        {
            return Err(format!(
                "{name}: cannot identify a dedicated RustKube executable for `{command}`: \
                 restore the generated unit and identify each custom RustKube binary with a separate --bin PATH. \
                 No processes were signalled and nothing was changed"
            ));
        }
        if !out.iter().any(|p: &PathBuf| p == path) {
            out.push(path.to_path_buf());
        }
    }
    Ok(out)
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

/// S1: a role scope on a host with both roles.
pub const DUAL_ROLE_SCOPE: &str = "dual-role host: run `rustkube uninstall --role all \
     --keep-data`, then reinstall the role you want to keep (on a host with both roles \
     uninstall removes both): nothing was changed";

/// S2: on a host with both roles the plan's trees are the fixed defaults
/// already in `layout` ([`Layout::defaults`]): nothing is added from
/// configuration. The agent's facts are kept for the steps that need its
/// own settings (F-322), never for its paths; a deviation from the fixed
/// layout is a warning (only the fixed paths are removed).
///
/// # Errors
/// F-324 R9-1 (R3-3): an agent unit whose settings do not resolve (an
/// unsafe environment file is never read, so its data root and CNI plugin
/// dirs are unknown) refuses before any plan, under every `--keep-data`.
fn fixed_layout(
    layout: &mut Layout,
    roles: &crate::hostroles::Roles,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
    probe: &dyn crate::colocation::Probe,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    layout.fixed_layout = true;
    layout.server_data_dir = Some(PathBuf::from(crate::colocation::VOTER_DATA_DIR));
    layout.agent_data_dir = Some(PathBuf::from(crate::service::AGENT_DATA_DIR));
    // R7-7 (U6): an unsafe environment or configuration file is not read;
    // R9-1: for the agent's unit that refuses (its settings are unknown).
    let read = &|p: &Path| crate::colocation::read_input(p, probe, read);
    if let Some(settings) = &roles.agent {
        let env =
            crate::hostroles::unit_env(settings, read).map_err(|e| unresolved_agent(&e, roles))?;
        match crate::hostroles::agent_facts(settings, &env) {
            Ok(f) => layout.agent = Some(f),
            // The rc16 worker unit (its environment read, its data root
            // the fixed one): a warning, the fixed paths (S6 / R5-9).
            Err(e) if rc16_worker(settings, &env) => warnings.push(format!(
                "{}: {e}: an rc16 worker unit: only the fixed default paths are removed",
                crate::service::AGENT_UNIT
            )),
            Err(e) => return Err(unresolved_agent(&e, roles)),
        }
    }
    if let Err(e) = colocated_layout(roles, read, probe) {
        warnings.push(format!(
            "{e}: only the fixed default paths are removed (nothing is read from configuration)"
        ));
    }
    Ok(())
}

/// The rc16 generated worker unit: `agent --join URL ... --data-dir`
/// [`crate::service::AGENT_DATA_DIR`], with at most a pod network backend
/// in `RUSTKUBE_AGENT_ARGS` (`env`): its data root and plugin dirs are the
/// fixed ones although this release's agent refuses its argv.
fn rc16_worker(
    settings: &crate::hostroles::UnitSettings,
    env: &std::collections::BTreeMap<String, String>,
) -> bool {
    let words: Vec<&str> = settings
        .exec_start
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    let fixed_root = words
        .windows(2)
        .any(|w| w == ["--data-dir", crate::service::AGENT_DATA_DIR]);
    let extra: Vec<&str> = env
        .get("RUSTKUBE_AGENT_ARGS")
        .map(|a| a.split_whitespace().collect())
        .unwrap_or_default();
    let extra_ok =
        extra.is_empty() || (extra.len() == 2 && extra.first() == Some(&"--pod-network-backend"));
    words.get(1) == Some(&"agent") && words.get(2) == Some(&"--join") && fixed_root && extra_ok
}

/// F-324 R9-1 (F-322 R3-3): an agent unit whose settings do not resolve
/// would hide its data root and plugin dirs, so a dual-role uninstall
/// refuses, naming the sequence that removes the worker's units.
fn unresolved_agent(e: &str, roles: &crate::hostroles::Roles) -> String {
    format!(
        "{}: {e}: its settings cannot be read, so its data root and CNI plugin dirs are \
         unknown: nothing was changed. Fix what is named above (an environment file must be a \
         regular file at that path, with plain values), then rerun; or {}",
        crate::service::AGENT_UNIT,
        crate::service::remove_worker_units(roles)
    )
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
    // The fixed plan tolerates an unreadable voter only after worker resolution.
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
    let env = unit_env(server, read)?;
    let input = crate::hostroles::server_input_with(server, &env, read)?;
    check_server(&ServerLayout::of_input(server, &env, &input, None)?, false)?;
    let (cfg, args) = agent_config(agent, &unit_env(agent, read)?)?;
    check_agent(&AgentLayout::of(&cfg, args), false)?;
    check_units(&roles.units, probe)?;
    check_rendered_paths(probe, None)
}

/// The cgroup systemd reports for `name`, else its default.
fn unit_cg(roles: &crate::hostroles::Roles, name: &str) -> PathBuf {
    roles
        .unit(name)
        .and_then(|u| u.cgroup.clone())
        .unwrap_or_else(|| unit_cgroup(name))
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
) -> u8 {
    let failed = results.is_some_and(|r| r.iter().any(Result::is_err));
    let ok = left.is_empty() && !failed;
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
    if as_json {
        let o = json::Obj::new()
            .bool("ok", ok)
            .str("command", "uninstall")
            .bool("dry_run", dry_run)
            .str(
                "role",
                match role {
                    Role::All => "all",
                    Role::Server => "server",
                    Role::Agent => "agent",
                },
            )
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
            .finish();
        drop(writeln!(out, "{o}"));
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
