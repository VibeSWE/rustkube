//! The kubelet's `KUBE-IPTABLES-HINT` chain.
//!
//! A host has one of two `iptables` backends (legacy or nft), and rules in
//! one are invisible to the other. A container that ships both (Calico,
//! Cilium, `kube-proxy`, Istio, most CNI images: the `iptables-wrappers`
//! script) has to pick the one its host uses, and picks it by looking for
//! this chain: upstream's kubelet creates it, empty, in the `mangle` table
//! of the host's own `iptables` and `ip6tables`
//! (`pkg/kubelet/kubelet_network_linux.go`). Without it those images guess
//! from rule counts, and on a host with few rules guess wrong.
//!
//! RustKube itself programs nftables and never reads the chain. No upstream
//! `KUBE-FIREWALL` rule is added: it guards `route_localnet`, which RustKube
//! never enables. Like upstream, a host without `iptables` is not an error,
//! the chain comes back within [`RECHECK`] of a firewall flush, and it stays
//! when the server stops; `rustkube uninstall` removes it ([`remove`]).

use crate::forward_accept::{Iptables, Tool};

/// The chain (upstream `KubeIPTablesHintChain`).
pub const HINT_CHAIN: &str = "KUBE-IPTABLES-HINT";

/// How often the node puts a deleted chain back (upstream's
/// `iptClient.Monitor` interval).
pub const RECHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// The host tools, one per IP family. Never the `-nft` / `-legacy` variants:
/// which of them the plain name runs is what the chain tells.
const TOOLS: [&str; 2] = ["iptables", "ip6tables"];

/// What one [`ensure`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The chain was missing and is there now.
    Created,
    /// It was there already.
    Present,
    /// The host has no such tool, so nothing on it needs the chain.
    NoTool,
}

fn mangle(op: &str) -> Vec<String> {
    ["-t", "mangle", op, HINT_CHAIN].map(str::to_owned).into()
}

/// Creates [`HINT_CHAIN`] unless it exists: one `-N`, which is atomic, so a
/// second kubelet or a reload racing it is not an error.
///
/// # Errors
/// What `iptables` printed when the chain neither was there nor could be made.
pub fn ensure(ipt: &mut impl Iptables) -> Result<Outcome, String> {
    let run = match ipt.run(&mangle("-N")) {
        Ok(run) => run,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Outcome::NoTool),
        Err(e) => return Err(e.to_string()),
    };
    if run.ok {
        Ok(Outcome::Created)
    } else if run.stderr.contains("already exists") {
        Ok(Outcome::Present)
    } else {
        Err(run.stderr.trim().to_owned())
    }
}

/// Deletes [`HINT_CHAIN`] through `tool`; used by `rustkube uninstall`. A
/// chain with rules or references is refused by `iptables`, so nothing of
/// anyone else's goes with it.
///
/// # Errors
/// What `iptables` printed.
pub fn remove(tool: &str) -> Result<(), String> {
    remove_with(&mut Tool(tool)).map_err(|e| format!("{tool} -t mangle -X {HINT_CHAIN}: {e}"))
}

fn remove_with(ipt: &mut impl Iptables) -> Result<(), String> {
    let run = ipt.run(&mangle("-X")).map_err(|e| e.to_string())?;
    if run.ok || run.stderr.contains("No chain") || run.stderr.contains("does not exist") {
        Ok(())
    } else {
        Err(run.stderr.trim().to_owned())
    }
}

/// Keeps the chain in place across passes, logging only what changes.
#[derive(Debug, Default)]
pub struct Keeper {
    /// Per [`TOOLS`] entry: the last result, `None` before the first pass.
    last: [Option<Result<Outcome, String>>; 2],
}

impl Keeper {
    /// One pass over both families (blocking).
    pub fn pass(&mut self) {
        for (tool, last) in TOOLS.iter().zip(&mut self.last) {
            let now = ensure(&mut Tool(tool));
            if let Some((warn, line)) = report(tool, last.as_ref(), &now) {
                if warn {
                    rustkube_server_base::log::warn("node-network", "iptables_hint", line);
                } else {
                    rustkube_server_base::log::info("node-network", "iptables_hint", line);
                }
            }
            *last = Some(now);
        }
    }
}

/// The log line for `now` after `last` (`true`: a warning), if it is news.
fn report(
    tool: &str,
    last: Option<&Result<Outcome, String>>,
    now: &Result<Outcome, String>,
) -> Option<(bool, String)> {
    match now {
        Ok(Outcome::Created) if matches!(last, Some(Ok(Outcome::Created | Outcome::Present))) => {
            let line = format!("tool={tool} chain={HINT_CHAIN} state=recreated");
            Some((false, line))
        }
        Ok(Outcome::Created) => Some((
            false,
            format!("tool={tool} chain={HINT_CHAIN} state=created"),
        )),
        Ok(Outcome::Present | Outcome::NoTool) => None,
        Err(_) if last == Some(now) => None,
        Err(e) => Some((
            true,
            format!(
                "tool={tool} chain={HINT_CHAIN} state=missing error={} detail={}",
                rustkube_server_base::log::quote_value(e),
                rustkube_server_base::log::quote_value(
                    "container images that carry both iptables backends may pick the wrong one"
                )
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward_accept::Run;

    /// Answers each command from a list and records it.
    struct Script(Vec<std::io::Result<Run>>, Vec<String>);

    impl Iptables for Script {
        fn run(&mut self, args: &[String]) -> std::io::Result<Run> {
            self.1.push(args.join(" "));
            self.0.remove(0)
        }
    }

    fn answer(ok: bool, stderr: &str) -> std::io::Result<Run> {
        Ok(Run {
            ok,
            stdout: String::new(),
            stderr: stderr.to_owned(),
        })
    }

    #[test]
    fn the_chain_is_made_once_and_an_existing_one_is_kept() {
        let mut ipt = Script(
            vec![
                answer(true, ""),
                answer(false, "iptables: Chain already exists.\n"),
                answer(
                    false,
                    "iptables v1.8.10 (nf_tables): Chain already exists\n",
                ),
                Err(std::io::ErrorKind::NotFound.into()),
                answer(false, "iptables v1.8.10 (nf_tables): Permission denied\n"),
            ],
            Vec::new(),
        );
        assert_eq!(ensure(&mut ipt), Ok(Outcome::Created));
        assert_eq!(ensure(&mut ipt), Ok(Outcome::Present));
        assert_eq!(ensure(&mut ipt), Ok(Outcome::Present));
        assert_eq!(ensure(&mut ipt), Ok(Outcome::NoTool));
        let denied = ensure(&mut ipt).unwrap_err();
        assert!(denied.ends_with("Permission denied"), "{denied}");
        assert_eq!(ipt.1, vec!["-t mangle -N KUBE-IPTABLES-HINT"; 5]);
    }

    #[test]
    fn removal_accepts_a_chain_that_is_gone_and_reports_one_in_use() {
        let mut ipt = Script(
            vec![
                answer(true, ""),
                answer(false, "iptables: No chain/target/match by that name.\n"),
                answer(false, "iptables: Too many links.\n"),
            ],
            Vec::new(),
        );
        assert_eq!(remove_with(&mut ipt), Ok(()));
        assert_eq!(remove_with(&mut ipt), Ok(()));
        assert_eq!(
            remove_with(&mut ipt),
            Err("iptables: Too many links.".to_owned())
        );
        assert_eq!(ipt.1, vec!["-t mangle -X KUBE-IPTABLES-HINT"; 3]);
    }

    #[test]
    fn only_changes_are_logged() {
        let created = Ok(Outcome::Created);
        let present = Ok(Outcome::Present);
        let failed = Err("no".to_owned());
        let line = |last: Option<&Result<Outcome, String>>, now| {
            report("iptables", last, now).map(|(warn, l)| (warn, l.contains("recreated")))
        };
        assert_eq!(line(None, &created), Some((false, false)));
        assert_eq!(line(Some(&created), &present), None);
        assert_eq!(line(Some(&present), &created), Some((false, true)));
        assert_eq!(line(None, &Ok(Outcome::NoTool)), None);
        assert_eq!(line(None, &failed), Some((true, false)));
        assert_eq!(line(Some(&failed), &failed), None);
    }
}
