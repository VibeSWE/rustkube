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
//! `install-service --agent` worker, F-324): `--role server|agent` removes
//! one role and nothing of the other ([`Layout::scope`]): the other role's
//! units, processes, runtime cgroup, data / run dirs and `/etc` files (the
//! server keeps `/etc/rustkube/agent` out of its removal), the shared
//! binary and its aliases, and the node network (the agent's) unless the
//! role being removed owns it. `--role all` removes both. With both
//! installed and no `--role`, uninstall refuses (exit 4) rather than guess.

use std::io::Write;
use std::path::PathBuf;

use crate::json;

pub mod exec;
pub mod overlay;
pub mod planner;
pub mod scan;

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
  --role ROLE     server, agent or all: on a host with both installed (an HA voter
                  plus a worker) remove only that role and keep everything of the
                  other (units, processes, data, /etc files, binary, node network);
                  required when both are installed (default with one: all)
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
4 refused (not root, or both roles installed without --role).
";

/// Exit code: refused (not root, or two roles without `--role`).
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
    layout.add_agent_unit();
    let server_runs_node = match layout.add_server_config() {
        Ok(runs_node) => runs_node,
        Err(e) => {
            warnings.push(format!(
                "server config not readable ({e}); using the default paths"
            ));
            true
        }
    };
    let installed = InstalledRoles::of(&layout.unit_dir);
    let role = match choose_role(a.role, installed) {
        Ok(r) => r,
        Err(msg) => return refuse(out, err, as_json, &msg),
    };
    layout.scope(role, installed.other_than(role), server_runs_node);
    let opts = Options {
        keep_data: a.keep_data,
    };
    let (sc, scan_warnings) = scan::scan(&layout);
    warnings.extend(scan_warnings);
    let pl = plan(&layout, &sc, opts);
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
    let results = exec::execute(&layout, &pl.steps, err, as_json);
    let (mut after, _) = scan::scan(&layout);
    // Tables nothing can list were deleted unconditionally above; a failed
    // delete is already a failed step, so they are never "left behind".
    after.nft_unprobed.clear();
    let left: Vec<Step> = plan(&layout, &after, opts)
        .steps
        .into_iter()
        .filter(|s| !s.is_housekeeping())
        .collect();
    let residue = overlay::overlay_residue(&layout, &after);
    report_role(
        out,
        err,
        as_json,
        false,
        role,
        &pl,
        Some(&results),
        &left,
        &residue,
        &warnings,
    )
}

/// Which roles' units are installed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InstalledRoles {
    /// `rustkube.service`.
    pub server: bool,
    /// `rustkube-agent.service` or `rustkube-agent-rt.service`.
    pub agent: bool,
}

impl InstalledRoles {
    /// The roles whose unit files exist in `unit_dir`.
    #[must_use]
    pub fn of(unit_dir: &std::path::Path) -> Self {
        let has = |u: &str| unit_dir.join(u).symlink_metadata().is_ok();
        Self {
            server: has(crate::service::SERVER_UNIT),
            agent: has(crate::service::AGENT_UNIT) || has(crate::service::AGENT_RT_UNIT),
        }
    }

    /// `true` when the role `role` does not remove stays installed.
    #[must_use]
    pub const fn other_than(self, role: Role) -> bool {
        match role {
            Role::All => false,
            Role::Server => self.agent,
            Role::Agent => self.server,
        }
    }
}

/// The role to remove: `--role`, else `all` unless both roles are
/// installed (then the operator must say which).
///
/// # Errors
/// Both roles installed and no `--role`.
pub fn choose_role(given: Option<Role>, installed: InstalledRoles) -> Result<Role, String> {
    match given {
        Some(r) => Ok(r),
        None if installed.server && installed.agent => Err(
            "both the server (rustkube.service) and an agent (rustkube-agent.service) are \
             installed: pass --role server or --role agent to remove one and keep the other, \
             or --role all to remove both"
                .to_owned(),
        ),
        None => Ok(Role::All),
    }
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
