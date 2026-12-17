//! Pod traffic through a host FORWARD chain whose policy is DROP.
//!
//! With the default pod network (`default_cni`, ptp), a pod talking
//! to another pod on the same node (a busybox pod querying CoreDNS) goes
//! veth -> host -> veth through the **forward** hook, which neither INPUT
//! nor OUTPUT rules cover. Docker (and ufw / some firewalld setups) set the
//! iptables `filter` FORWARD policy to DROP, and a drop is final at a hook:
//! an accept in RustKube's own nftables table ([`crate::pod_masq`]) cannot
//! override another table's DROP. So on such a host pod DNS silently fails,
//! while it works on hosts (and nspawn nodes) whose FORWARD policy is ACCEPT.
//!
//! Like K3s / flannel, the server then adds accepts for the pod ranges to the
//! host's own FORWARD chain, through the `iptables` binary (so the rules land
//! in whichever backend, nft or legacy, Docker itself uses, and iptables-nft
//! tables are never edited behind iptables' back): a dedicated child chain
//! [`CHILD_CHAIN`] holding `-s <range> -j ACCEPT` and `-d <range> -j ACCEPT`.
//! It never touches Docker's chains, the policy or any other rule, and it is
//! idempotent (an unchanged chain is not rewritten). The rules stay after the
//! server stops, as K3s's do; `rustkube uninstall` removes them ([`remove`]).
//!
//! **Placement (F-270, F-273).** The jump goes at the *end* of FORWARD, or
//! just before its first unconditional DROP/REJECT rule, so it always comes
//! after the host administrator's own FORWARD filters: every rule that can
//! filter ([`is_filter_target`]: any target but a plain `ACCEPT`), so
//! Docker's `DOCKER-USER` / `DOCKER-ISOLATION-*` / `DOCKER-FORWARD`, ufw's
//! `ufw-*`, firewalld's `FORWARD_*`, and an administrator's own
//! `-A FORWARD -s <pod range> ... -j DROP` or custom chain alike. A
//! pod-range packet those rules drop (a `DOCKER-USER` rule closing an
//! unpublished port, a `ufw route deny`) stays dropped; only what would
//! otherwise fall through to the DROP policy is accepted. A jump found ahead
//! of one of them (an earlier build inserted it at the top; a rule appended
//! later; ufw re-appending its jumps on reload) is moved: by the next full
//! pass, and within [`RECHECK`] by [`recheck_logged`], which the node
//! network runs between passes (one `iptables -S FORWARD`), logged at WARN
//! as a repair (F-284). A jump carrying a comment (a firewall reload
//! restoring it annotated) is ours too, and is deleted by its exact spec
//! ([`ChildJump`], F-282). Pod-range accepts already in FORWARD make the
//! jump unnecessary only when packets reach them: before the first
//! unconditional DROP/REJECT (F-283).
//!
//! **Every reference, by its parsed target (F-302).** A reference to
//! [`CHILD_CHAIN`] is any rule of the iptables `filter` table (FORWARD or
//! any other chain of that table; chains are per table, so no other table
//! can reference it) whose `-j` / `-g` target is [`CHILD_CHAIN`], whatever
//! its selectors (`-s`, `-d`, `-i`, `-o`, `-p`, `-m ...`), comments or goto:
//! a firewall restore can leave a packet-qualified one ahead of an
//! administrator's deny, where it accepts pod traffic that deny should
//! drop. Each is deleted by its exact argv; the result must be exactly one
//! unconditional `-A FORWARD -j RUSTKUBE-FORWARD` at the safe position, and
//! the kernel's own reference count (`iptables -L RUSTKUBE-FORWARD -n`,
//! `Chain RUSTKUBE-FORWARD (N references)`) must agree with the parse
//! before anything is deleted and be 1 afterwards. When that cannot be
//! verified (a reference the parser cannot see, an unreadable count, a
//! table that keeps changing) the pass **fails closed**: the accepts are
//! flushed, so no reference can accept anything, and
//! `forward_accept_unverified` is logged at ERROR (rate-limited). Pod
//! forwarding through this node then stops until a pass verifies: security
//! over availability.
//!
//! **IPv4 only.** RustKube's own pod network is IPv4-only (the default
//! conflist's host-local range and `node_ipam` are IPv4), so pods
//! have no IPv6 address that an `ip6tables` FORWARD DROP could drop; with
//! another CNI (`--cni-conf-dir`) this module is not used at all.
//!
//! A forward-hook chain with policy drop that iptables does not manage (a
//! native nftables ruleset such as `inet filter` from `/etc/nftables.conf`)
//! is reported, not edited ([`unfixable_drops`]), with the exact `nft`
//! commands that fix it.

use std::process::Command;

use rk_proxy_nft::{AF_UNSPEC, ChainInfo, NF_INET_FORWARD, NetlinkNftBackend};

use rustkube_server_base::Ipv4Cidr;

/// The child chain (iptables `filter` table) that holds the pod accepts.
pub const CHILD_CHAIN: &str = "RUSTKUBE-FORWARD";
/// `iptables -w <secs>`: wait this long for the xtables lock.
const LOCK_WAIT_SECS: &str = "5";
/// How often the node network re-checks the jump's place between full
/// passes ([`recheck_logged`]; F-273).
pub const RECHECK: std::time::Duration = std::time::Duration::from_secs(5);

/// `true` for a FORWARD rule target that can filter traffic, which the jump
/// to [`CHILD_CHAIN`] must come after: every target but a plain `ACCEPT`
/// and [`CHILD_CHAIN`] itself. F-270 matched only known chain names
/// (Docker, ufw, firewalld, fail2ban); F-273: an administrator's own
/// `-A FORWARD -s <pod range> -d <db> -j DROP` or custom chain counts too.
/// Accepts never count, so flannel-style `-s <range> -j ACCEPT` rules after
/// the jump do not move it.
#[must_use]
pub fn is_filter_target(target: &str) -> bool {
    target != "ACCEPT" && target != CHILD_CHAIN
}

/// What `iptables -S FORWARD` says about the pod ranges.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ForwardChain {
    /// `-P FORWARD DROP`.
    pub policy_drop: bool,
    /// An unconditional `-A FORWARD -j DROP` / `-j REJECT ...` rule (F-275:
    /// a comment on it, `-m comment --comment ...`, keeps it unconditional).
    pub unconditional_drop: bool,
    /// A FORWARD rule references [`CHILD_CHAIN`] (any shape, F-302).
    pub jumps_to_child: bool,
    /// The FORWARD rules referencing [`CHILD_CHAIN`] (`-j` or `-g`, with or
    /// without selectors and comments; F-302), in FORWARD order.
    pub child_jumps: Vec<ChildJump>,
    /// The rules of the `filter` table's other chains referencing
    /// [`CHILD_CHAIN`] (F-302: never wanted; a `DOCKER-USER` or custom
    /// chain reference ahead of that chain's own deny bypasses it).
    pub other_refs: Vec<ChildJump>,
    /// `-N RUSTKUBE-FORWARD`: the chain exists (whole-table input only).
    pub chain_exists: bool,
    /// Rule number of the last [`is_filter_target`] rule before
    /// [`Self::first_drop_at`] (later ones are never reached).
    pub last_guard_at: Option<usize>,
    /// Rule number of the first unconditional `-j DROP` / `-j REJECT` rule.
    pub first_drop_at: Option<usize>,
    /// Ranges of plain `-A FORWARD -s <cidr> -j ACCEPT` rules before
    /// [`Self::first_drop_at`] (F-283: one after it is never reached, so it
    /// accepts nothing, comment or not).
    pub accept_src: Vec<Ipv4Cidr>,
    /// Ranges of plain `-A FORWARD -d <cidr> -j ACCEPT` rules before
    /// [`Self::first_drop_at`] (F-283).
    pub accept_dst: Vec<Ipv4Cidr>,
}

/// One rule of [`ForwardChain`] whose target is [`CHILD_CHAIN`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ChildJump {
    /// Its 1-based rule number in its chain.
    pub at: usize,
    /// Its exact arguments after `-A`, as `iptables -S` printed them
    /// (unquoted): the chain, every match and comment, `-j`/`-g`
    /// [`CHILD_CHAIN`]. F-282/F-302: the kernel deletes a rule only by its
    /// full spec, so [`Self::delete_cmd`] uses this one.
    pub spec: Vec<String>,
    /// `-g` (goto) rather than `-j`: never the managed jump (a goto's
    /// return skips the rest of the calling chain).
    pub goto: bool,
    /// Nothing but comments besides `-j`/`-g` [`CHILD_CHAIN`].
    pub unconditional: bool,
}

impl ChildJump {
    /// `iptables -D <spec>`: deletes exactly this rule (by spec, never by
    /// rule number, so a rule another tool added meanwhile is never hit).
    #[must_use]
    pub fn delete_cmd(&self) -> Vec<String> {
        std::iter::once("-D".to_owned())
            .chain(self.spec.iter().cloned())
            .collect()
    }
}

impl ForwardChain {
    /// Why forwarded pod traffic would be dropped, when it would.
    #[must_use]
    pub const fn blocking_reason(&self) -> Option<&'static str> {
        if self.policy_drop {
            Some("iptables FORWARD policy is DROP (Docker, ufw or firewalld set it)")
        } else if self.unconditional_drop {
            Some("iptables FORWARD ends in an unconditional DROP/REJECT rule")
        } else {
            None
        }
    }

    /// `true` when there is exactly one jump to [`CHILD_CHAIN`], after every
    /// reachable filtering rule and before the first unconditional drop
    /// (F-270, F-273).
    /// F-302: and it is the only reference to [`CHILD_CHAIN`] in the
    /// `filter` table, unconditional and a `-j` (never a goto).
    #[must_use]
    pub fn jump_well_placed(&self) -> bool {
        self.other_refs.is_empty() && self.forward_jump_good()
    }

    /// FORWARD holds exactly one reference, the managed jump, well placed
    /// (other chains not considered).
    fn forward_jump_good(&self) -> bool {
        match self.child_jumps.as_slice() {
            [jump] => {
                jump.unconditional
                    && !jump.goto
                    && self.last_guard_at.is_none_or(|g| g < jump.at)
                    && self.first_drop_at.is_none_or(|d| jump.at < d)
            }
            _ => false,
        }
    }

    /// Parsed references to [`CHILD_CHAIN`] in the `filter` table: what the
    /// kernel's reference count must equal (F-302).
    #[must_use]
    pub fn references(&self) -> usize {
        self.child_jumps.len() + self.other_refs.len()
    }

    /// `true` when other accepts (e.g. flannel's) that packets reach (before
    /// the first unconditional drop, F-283) already cover every range in
    /// both directions.
    #[must_use]
    pub fn covers(&self, ranges: &[Ipv4Cidr]) -> bool {
        let has = |list: &[Ipv4Cidr], r: Ipv4Cidr| list.iter().any(|c| c.contains_cidr(r));
        ranges
            .iter()
            .all(|&r| has(&self.accept_src, r) && has(&self.accept_dst, r))
    }
}

/// The words of one `iptables -S` line. `iptables` double-quotes an
/// argument holding spaces (a `--comment`), escaping `"` and `\` inside with
/// a backslash; a quoted argument is one word.
fn rule_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => word.extend(chars.next()),
            '"' => {
                quoted = !quoted;
                in_word = true;
            }
            c if c.is_whitespace() && !quoted => {
                if in_word {
                    out.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            c => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        out.push(word);
    }
    out
}

/// `words` without the `comment` match (`-m comment`, `--comment <text>`),
/// which selects no packets (F-275). Every other match is kept, so a rule
/// is read as unconditional only when nothing but a comment is on it.
fn without_comments(words: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(words.len());
    let mut it = words.into_iter().peekable();
    while let Some(w) = it.next() {
        // `--comment <text>` and `-m comment`: drop the word after it too.
        if w == "--comment" || (w == "-m" && it.peek().is_some_and(|m| m == "comment")) {
            it.next();
        } else {
            out.push(w);
        }
    }
    out
}

/// A rule's target (`-j`/`-g` and its argument) from its comment-free
/// words: the first `-j`/`-g` after `-A <chain>`. `iptables -S` prints
/// every match before the target and a free-text match argument with a
/// space quoted (one word), so only a match argument that is exactly `-j`
/// or `-g` could mislead this; the kernel reference count check of
/// [`ensure`] catches that (F-302).
fn rule_target(words: &[&str]) -> Option<(bool, String)> {
    let at = words
        .iter()
        .skip(2)
        .position(|w| *w == "-j" || *w == "-g")?
        + 2;
    let target = words.get(at + 1)?;
    Some((words.get(at) == Some(&"-g"), (*target).to_owned()))
}

/// Parses `iptables -S` output: the whole `filter` table (F-302: every
/// chain's references to [`CHILD_CHAIN`]) or `iptables -S FORWARD`.
#[must_use]
pub fn parse_forward(text: &str) -> ForwardChain {
    let mut out = ForwardChain::default();
    let mut rule = 0_usize;
    let mut per_chain: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut guards: Vec<usize> = Vec::new();
    for line in text.lines() {
        // F-275: quote-aware words with the comment match dropped, so a
        // commented catch-all is still unconditional and a comment's text
        // never reads as a target.
        let raw = rule_words(line);
        let words = without_comments(raw.clone());
        let t: Vec<&str> = words.iter().map(String::as_str).collect();
        if let ["-N", chain] = t.as_slice() {
            out.chain_exists |= *chain == CHILD_CHAIN;
        }
        let (Some(&"-A"), Some(&chain)) = (t.first(), t.get(1)) else {
            if let ["-P", "FORWARD", policy] = t.as_slice() {
                out.policy_drop = *policy == "DROP";
            }
            continue;
        };
        let target = rule_target(&t);
        if chain != "FORWARD" {
            let n = per_chain.entry(chain.to_owned()).or_insert(0);
            *n += 1;
            if target.as_ref().is_some_and(|(_, name)| name == CHILD_CHAIN) {
                out.other_refs.push(ChildJump {
                    at: *n,
                    spec: raw.get(1..).map(<[String]>::to_vec).unwrap_or_default(),
                    goto: target.as_ref().is_some_and(|(g, _)| *g),
                    unconditional: t.len() == 4,
                });
            }
            continue;
        }
        rule += 1;
        if target
            .as_ref()
            .is_some_and(|(_, name)| is_filter_target(name))
        {
            guards.push(rule);
        }
        if let Some((goto, name)) = &target {
            if name == CHILD_CHAIN {
                out.jumps_to_child = true;
                out.child_jumps.push(ChildJump {
                    at: rule,
                    spec: raw.get(1..).map(<[String]>::to_vec).unwrap_or_default(),
                    goto: *goto,
                    unconditional: words.len() == 4,
                });
                continue;
            }
        }
        match t.as_slice() {
            ["-A", "FORWARD", "-j", "DROP"] | ["-A", "FORWARD", "-j", "REJECT", ..] => {
                out.unconditional_drop = true;
                out.first_drop_at.get_or_insert(rule);
            }
            // F-283: only an accept packets reach counts as coverage.
            ["-A", "FORWARD", dir @ ("-s" | "-d"), net, "-j", "ACCEPT"]
                if out.first_drop_at.is_none() =>
            {
                if let Ok(c) = net.parse::<Ipv4Cidr>() {
                    if *dir == "-s" {
                        out.accept_src.push(c);
                    } else {
                        out.accept_dst.push(c);
                    }
                }
            }
            _ => {}
        }
    }
    out.last_guard_at = guards
        .into_iter()
        .filter(|g| out.first_drop_at.is_none_or(|d| *g < d))
        .max();
    out
}

/// The `-A RUSTKUBE-FORWARD ...` rules for `ranges`, as `iptables -S` prints them.
#[must_use]
pub fn child_rules(ranges: &[Ipv4Cidr]) -> Vec<String> {
    ranges
        .iter()
        .flat_map(|r| {
            [
                format!("-A {CHILD_CHAIN} -s {r} -j ACCEPT"),
                format!("-A {CHILD_CHAIN} -d {r} -j ACCEPT"),
            ]
        })
        .collect()
}

/// `true` when `child` (the `iptables -S` lines of [`CHILD_CHAIN`]) holds
/// exactly the `want` ([`child_rules`]) accepts, in order.
fn child_holds(child: &str, want: &[String]) -> bool {
    let have: Vec<&str> = child
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("-A "))
        .collect();
    have == want
}

/// What [`plan`] decided.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Plan {
    /// FORWARD does not drop pod traffic (or other accepts cover it) and
    /// [`CHILD_CHAIN`] does not exist: nothing to do.
    NotNeeded,
    /// [`CHILD_CHAIN`] is in place with exactly these ranges.
    Unchanged,
    /// Run these `iptables` argument lists (without the `-w` prefix), in order.
    Apply {
        /// Why (first install: the blocking reason; else a refresh).
        reason: &'static str,
        /// The commands.
        cmds: Vec<Vec<String>>,
        /// F-284: the chain was installed before and its jump had drifted
        /// (misplaced, duplicated or gone): a repair, not a first install.
        repaired: bool,
    },
}

/// Decides what to do given `iptables -S FORWARD` (`forward`) and
/// `iptables -S RUSTKUBE-FORWARD` (`child`, `None` = no such chain).
/// Once the child chain exists it is kept current (ranges change as nodes
/// join) whatever the policy is now.
#[must_use]
pub fn plan(forward: &ForwardChain, child: Option<&str>, ranges: &[Ipv4Cidr]) -> Plan {
    if ranges.is_empty() {
        return Plan::NotNeeded;
    }
    let reason = match (child, forward.blocking_reason()) {
        (None, None) => return Plan::NotNeeded,
        (None, Some(_)) if forward.covers(ranges) => return Plan::NotNeeded,
        (None, Some(why)) => why,
        (Some(_), _) => "refresh pod ranges",
    };
    let want = child_rules(ranges);
    let rules_current = child.is_some_and(|text| child_holds(text, &want));
    let placed = forward.jump_well_placed();
    if rules_current && placed {
        return Plan::Unchanged;
    }
    let s = |v: &[&str]| v.iter().map(|&a| a.to_owned()).collect::<Vec<_>>();
    let mut cmds = Vec::new();
    if !rules_current {
        cmds.push(if child.is_some() {
            s(&["-F", CHILD_CHAIN])
        } else {
            s(&["-N", CHILD_CHAIN])
        });
        cmds.extend(
            want.iter()
                .map(|r| r.split_whitespace().map(str::to_owned).collect()),
        );
    }
    let reason = if rules_current {
        "move the jump after the host firewall chains"
    } else {
        reason
    };
    let repaired =
        !placed && (child.is_some() || forward.jumps_to_child || !forward.other_refs.is_empty());
    if !placed {
        cmds.extend(jump_cmds(forward));
    }
    Plan::Apply {
        reason,
        cmds,
        repaired,
    }
}

/// Puts exactly one `-j` [`CHILD_CHAIN`] where F-270 wants it: every
/// reference in another chain of the `filter` table is deleted by its own
/// exact spec ([`ChildJump::delete_cmd`]; F-282, F-302), and so is every
/// FORWARD one (commented, packet-qualified, goto or duplicated) unless
/// FORWARD already holds exactly the one well-placed managed jump; then
/// one is inserted just before the first unconditional DROP/REJECT, or
/// appended.
fn jump_cmds(forward: &ForwardChain) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|&a| a.to_owned()).collect::<Vec<_>>();
    let mut cmds: Vec<Vec<String>> = forward
        .other_refs
        .iter()
        .map(ChildJump::delete_cmd)
        .collect();
    if forward.forward_jump_good() {
        return cmds;
    }
    cmds.extend(forward.child_jumps.iter().map(ChildJump::delete_cmd));
    match forward.first_drop_at {
        Some(d) => {
            let before = forward.child_jumps.iter().filter(|j| j.at < d).count();
            let at = d.saturating_sub(before).max(1).to_string();
            cmds.push(s(&["-I", "FORWARD", &at, "-j", CHILD_CHAIN]));
        }
        None => cmds.push(s(&["-A", "FORWARD", "-j", CHILD_CHAIN])),
    }
    cmds
}

/// The `iptables` argument lists that remove every trace of [`CHILD_CHAIN`]
/// given `iptables -S` (`forward`) and whether the chain exists: each
/// reference in the `filter` table (by its exact spec, F-282, F-302), then
/// flush and delete the chain.
#[must_use]
pub fn removal_cmds(forward: &ForwardChain, chain_exists: bool) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|&a| a.to_owned()).collect::<Vec<_>>();
    let mut cmds: Vec<Vec<String>> = forward
        .child_jumps
        .iter()
        .chain(&forward.other_refs)
        .map(ChildJump::delete_cmd)
        .collect();
    if chain_exists {
        cmds.push(s(&["-F", CHILD_CHAIN]));
        cmds.push(s(&["-X", CHILD_CHAIN]));
    }
    cmds
}

/// What [`ensure`] did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// No `iptables` binary: only [`unfixable_drops`] can report a drop.
    NoIptables,
    /// [`Plan::NotNeeded`].
    NotNeeded,
    /// [`Plan::Unchanged`].
    Unchanged,
    /// The accepts were (re)written for this reason.
    Applied {
        /// [`Plan::Apply`]'s reason.
        reason: &'static str,
        /// [`Plan::Apply`]'s `repaired` (F-284: logged at WARN), or (F-305)
        /// this process installed the chain before and it is gone.
        repaired: bool,
    },
    /// F-302: the references to [`CHILD_CHAIN`] could not be verified
    /// within [`ATTEMPTS`] passes, so its accepts were flushed (fail
    /// closed; logged at ERROR).
    FailedClosed {
        /// What could not be verified, and whether the flush worked.
        detail: String,
    },
}

/// Read-plan-apply-verify rounds [`ensure`] tries before it fails closed
/// (F-302: a table another tool rewrites meanwhile is re-read, not trusted).
pub const ATTEMPTS: usize = 3;

/// One `iptables` run: success, stdout, stderr.
#[derive(Clone, Debug, Default)]
pub struct Run {
    /// Exit status 0.
    pub ok: bool,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

/// Runs `iptables` argument lists (without `-w`). The real one is
/// [`Tool`]; the unit tests use a model of the `filter` table.
pub trait Iptables {
    /// Runs one command.
    ///
    /// # Errors
    /// The binary could not be run (`NotFound`: no such tool).
    fn run(&mut self, args: &[String]) -> std::io::Result<Run>;

    /// Waits before attempt `attempt` (1-based; never before the first) of
    /// [`ensure_with`] (F-302b): a firewall reload still rewriting the table
    /// gets [`backoff_delay`] to finish instead of three back-to-back reads.
    fn backoff(&mut self, attempt: usize) {
        std::thread::sleep(backoff_delay(attempt));
    }
}

/// The pause before attempt `attempt` of [`ensure_with`]: 200 ms, then
/// 600 ms (F-302b; 0.8 s at most across [`ATTEMPTS`], well inside
/// [`RECHECK`]).
#[must_use]
pub const fn backoff_delay(attempt: usize) -> std::time::Duration {
    match attempt {
        0 => std::time::Duration::ZERO,
        1 => std::time::Duration::from_millis(200),
        _ => std::time::Duration::from_millis(600),
    }
}

/// An `iptables` binary (`iptables`, `iptables-nft`, `iptables-legacy`):
/// every read and mutation passes `-w`, waiting for the xtables lock.
#[derive(Clone, Copy, Debug)]
pub struct Tool<'a>(pub &'a str);

impl Iptables for Tool<'_> {
    fn run(&mut self, args: &[String]) -> std::io::Result<Run> {
        let o = iptables_with(self.0, args)?;
        Ok(Run {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        })
    }
}

const IPTABLES_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn iptables_with(tool: &str, args: &[String]) -> std::io::Result<std::process::Output> {
    use std::io::Read as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = Command::new(tool)
        .arg("-w")
        .arg(LOCK_WAIT_SECS)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_reader = std::thread::Builder::new()
        .name("iptables-stdout".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stdout_pipe {
                drop(r.read_to_end(&mut buf));
            }
            buf
        });
    let stderr_reader = std::thread::Builder::new()
        .name("iptables-stderr".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr_pipe {
                drop(r.read_to_end(&mut buf));
            }
            buf
        });
    let deadline = Instant::now() + IPTABLES_TIMEOUT;
    let mut poll_delay = Duration::from_millis(1);
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                let now = Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    drop(stdout_reader);
                    drop(stderr_reader);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("{tool} timed out after {}s", IPTABLES_TIMEOUT.as_secs()),
                    ));
                }
                std::thread::sleep(poll_delay.min(deadline.saturating_duration_since(now)));
                poll_delay = (poll_delay * 2).min(Duration::from_millis(25));
            }
        }
    };
    let stdout = stdout_reader
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// The kernel's reference count of `chain` from `iptables -L <chain> -n`:
/// its first line, `Chain <chain> (<N> references)` (iptables-nft and
/// iptables-legacy alike). Anything else is `None`, which [`ensure`] treats
/// as unverified, never as a count (F-302).
#[must_use]
pub fn parse_refcount(chain: &str, list: &str) -> Option<usize> {
    let rest = list.lines().next()?.strip_prefix("Chain ")?;
    let rest = rest.strip_prefix(chain)?.strip_prefix(" (")?;
    let n = rest.strip_suffix(" references)")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

/// One read of the `filter` table: `iptables -S` parsed, [`CHILD_CHAIN`]'s
/// own `-S` lines and, when it exists, the kernel's reference count.
#[derive(Clone, Debug)]
struct Observed {
    fwd: ForwardChain,
    /// `iptables -S RUSTKUBE-FORWARD` lines, `None` without the chain.
    child: Option<String>,
    /// [`parse_refcount`]; `Some(0)` without the chain.
    kernel_refs: Option<usize>,
}

impl Observed {
    /// The parse and the kernel agree on the number of references.
    fn consistent(&self) -> bool {
        self.kernel_refs == Some(self.fwd.references())
    }
}

fn run_ok(ipt: &mut impl Iptables, args: &[String]) -> Result<Run, String> {
    let out = ipt
        .run(args)
        .map_err(|e| format!("iptables {}: {e}", args.join(" ")))?;
    if out.ok {
        Ok(out)
    } else {
        Err(format!(
            "iptables {}: {}",
            args.join(" "),
            out.stderr.trim()
        ))
    }
}

/// Reads the `filter` table (`Ok(None)`: no such tool).
fn observe(ipt: &mut impl Iptables) -> Result<Option<Observed>, String> {
    let all = match ipt.run(&["-S".to_owned()]) {
        Ok(o) if o.ok => o.stdout,
        Ok(o) => return Err(format!("iptables -S: {}", o.stderr.trim())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("iptables -S: {e}")),
    };
    let fwd = parse_forward(&all);
    if !fwd.chain_exists {
        return Ok(Some(Observed {
            fwd,
            child: None,
            kernel_refs: Some(0),
        }));
    }
    let own = |l: &&str| {
        l.strip_prefix("-N ")
            .or_else(|| l.strip_prefix("-A "))
            .is_some_and(|r| r.split_whitespace().next() == Some(CHILD_CHAIN))
    };
    let mut child = String::new();
    for line in all.lines().filter(own) {
        child.push_str(line);
        child.push('\n');
    }
    let list = ["-L", CHILD_CHAIN, "-n"].map(str::to_owned);
    let kernel_refs = ipt
        .run(&list)
        .ok()
        .filter(|o| o.ok)
        .and_then(|o| parse_refcount(CHILD_CHAIN, &o.stdout));
    Ok(Some(Observed {
        fwd,
        child: Some(child),
        kernel_refs,
    }))
}

/// F-305: this process installed [`CHILD_CHAIN`] (a later pass that finds
/// it and every jump gone is a repair, logged at WARN; after a restart the
/// flag is false and a missing chain is a first install, logged at INFO).
static INSTALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Adds (or refreshes) the pod-range accepts in the host FORWARD chain when
/// it drops forwarded traffic ([`plan`]); blocking (runs `iptables`).
///
/// # Errors
/// None since F-302b: a read that fails is retried and then fails closed
/// ([`Outcome::FailedClosed`]); the `Result` is kept for the callers.
pub fn ensure(ranges: &[Ipv4Cidr]) -> Result<Outcome, String> {
    // F-273: the node network pass and its between-pass recheck never
    // interleave their read-plan-apply sequences.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    ensure_with(&mut Tool("iptables"), ranges, &INSTALLED)
}

/// [`ensure`] through `ipt` (F-302): read the `filter` table; when the
/// parsed references to [`CHILD_CHAIN`] match the kernel's count, plan and
/// apply; then re-read and require exactly the one managed jump, well
/// placed, current accepts and a kernel count of 1. A round that cannot be
/// verified (count mismatch or unreadable, a failed command, a table
/// changed meanwhile, F-302b: a read that fails) is retried after
/// [`Iptables::backoff`]; after [`ATTEMPTS`] the accepts are flushed
/// ([`Outcome::FailedClosed`]) unless a read proves the chain absent.
///
/// # Errors
/// None since F-302b (see [`ensure`]).
pub fn ensure_with(
    ipt: &mut impl Iptables,
    ranges: &[Ipv4Cidr],
    installed: &std::sync::atomic::AtomicBool,
) -> Result<Outcome, String> {
    let ranges = crate::pod_masq::normalize(ranges);
    let mut problems: Vec<String> = Vec::new();
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            ipt.backoff(attempt);
        }
        // F-302b: a read that fails is a problem like an unverified one,
        // never a reason to keep (or assume) what was there before.
        let obs = match observe(ipt) {
            Ok(Some(obs)) => obs,
            Ok(None) if problems.is_empty() => return Ok(Outcome::NoIptables),
            Ok(None) => {
                problems.push("iptables disappeared mid-pass".to_owned());
                continue;
            }
            Err(e) => {
                problems.push(e);
                continue;
            }
        };
        if !obs.consistent() {
            problems.push(unverified(&obs));
            continue;
        }
        let (reason, cmds, repaired) = match plan(&obs.fwd, obs.child.as_deref(), &ranges) {
            Plan::NotNeeded => return Ok(Outcome::NotNeeded),
            Plan::Unchanged => {
                installed.store(true, std::sync::atomic::Ordering::Relaxed);
                return Ok(Outcome::Unchanged);
            }
            Plan::Apply {
                reason,
                cmds,
                repaired,
            } => (reason, cmds, repaired),
        };
        // F-305: everything of ours vanished after this process installed
        // it (a firewall replaced the whole table): a repair.
        let repaired = repaired
            || (installed.load(std::sync::atomic::Ordering::Relaxed)
                && !obs.fwd.jump_well_placed());
        if let Some(e) = cmds.iter().find_map(|cmd| run_ok(ipt, cmd).err()) {
            problems.push(e);
            continue;
        }
        let after = match observe(ipt) {
            Ok(Some(after)) => after,
            Ok(None) => {
                problems.push("iptables disappeared mid-pass".to_owned());
                continue;
            }
            Err(e) => {
                problems.push(e);
                continue;
            }
        };
        if after.consistent()
            && plan(&after.fwd, after.child.as_deref(), &ranges) == Plan::Unchanged
        {
            installed.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(Outcome::Applied { reason, repaired });
        }
        problems.push(unverified(&after));
    }
    // Flushed unless a read proves the chain absent: an unreadable table
    // may still hold it (F-302b).
    let flushed = match observe(ipt) {
        Ok(Some(o)) if !o.fwd.chain_exists => "the chain does not exist".to_owned(),
        _ => match run_ok(ipt, &["-F", CHILD_CHAIN].map(str::to_owned)) {
            Ok(_) => "its accepts were flushed".to_owned(),
            Err(e) => format!("flushing its accepts failed too: {e}"),
        },
    };
    Ok(Outcome::FailedClosed {
        detail: format!("{}; {flushed}", problems.join("; ")),
    })
}

/// Why a read of the `filter` table does not verify (F-302).
fn unverified(obs: &Observed) -> String {
    let parsed: Vec<String> = obs
        .fwd
        .child_jumps
        .iter()
        .chain(&obs.fwd.other_refs)
        .map(|j| format!("-A {}", j.spec.join(" ")))
        .collect();
    let kernel = obs
        .kernel_refs
        .map_or_else(|| "unreadable".to_owned(), |n| n.to_string());
    format!(
        "filter-table references to {CHILD_CHAIN}: kernel count {kernel}, parsed {} [{}]",
        parsed.len(),
        parsed.join(" | ")
    )
}

/// `true` when FORWARD needs a full [`ensure`] pass now rather than at the
/// next resync (F-273): our jump is there but no longer well placed (a
/// filtering rule was appended after it, ufw re-appended its jumps), or
/// there is none while FORWARD drops pod traffic that nothing accepts.
/// F-302: any reference to [`CHILD_CHAIN`] in the `filter` table other
/// than the one well-placed managed jump is drift too.
#[must_use]
pub fn drifted(forward: &ForwardChain, ranges: &[Ipv4Cidr]) -> bool {
    if forward.jumps_to_child || !forward.other_refs.is_empty() {
        !forward.jump_well_placed()
    } else {
        forward.blocking_reason().is_some() && !forward.covers(ranges)
    }
}

/// The cheap check the node network runs every [`RECHECK`] between
/// full passes (blocking: `iptables -S`, plus `iptables -L RUSTKUBE-FORWARD
/// -n` when the chain exists): [`ensure_logged`] only when
/// [`recheck_needed`] (F-302) or the table cannot be read (F-302b). No
/// `iptables`, or an empty `ranges`: nothing to do.
pub fn recheck_logged(ranges: &[Ipv4Cidr]) {
    let normalized = crate::pod_masq::normalize(ranges);
    if normalized.is_empty() {
        return;
    }
    let needed = match observe(&mut Tool("iptables")) {
        Ok(None) => false,
        Ok(Some(obs)) => recheck_needed(&obs, &normalized),
        // F-302b: an unreadable table is not "unchanged": the full pass
        // re-reads it and fails closed if it still cannot.
        Err(_) => true,
    };
    if needed {
        ensure_logged(ranges);
    }
}

/// What makes [`recheck_logged`] run a full pass: the kernel count
/// disagrees with the parse, FORWARD [`drifted`], or [`CHILD_CHAIN`] exists
/// without exactly the accepts for `ranges` (a reload restored it flushed,
/// or a pass failed closed: the recheck is what retries it within
/// [`RECHECK`] rather than at the next full pass).
fn recheck_needed(obs: &Observed, ranges: &[Ipv4Cidr]) -> bool {
    !obs.consistent()
        || drifted(&obs.fwd, ranges)
        || obs
            .child
            .as_deref()
            .is_some_and(|c| !child_holds(c, &child_rules(ranges)))
}

/// Removes [`CHILD_CHAIN`] and every jump to it through `tool` (`iptables`,
/// `iptables-nft`, `iptables-legacy`); used by `rustkube uninstall`.
/// `Ok(false)`: there was nothing to remove (or no such tool).
///
/// # Errors
/// The failing `iptables` command and its stderr.
pub fn remove(tool: &str) -> Result<bool, String> {
    let Some(all) = iptables_with(tool, &["-S".to_owned()])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    else {
        return Ok(false);
    };
    let fwd = parse_forward(&all);
    let cmds = removal_cmds(&fwd, fwd.chain_exists);
    for cmd in &cmds {
        let out = iptables_with(tool, cmd).map_err(|e| format!("{tool} {}: {e}", cmd.join(" ")))?;
        if !out.status.success() {
            return Err(format!(
                "{tool} {}: {}",
                cmd.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(!cmds.is_empty())
}

/// `nft` family keyword of an `nfgen_family`.
#[must_use]
pub const fn family_name(family: u8) -> &'static str {
    match family {
        1 => "inet",
        2 => "ip",
        3 => "arp",
        5 => "netdev",
        7 => "bridge",
        10 => "ip6",
        _ => "unknown",
    }
}

/// Forward-hook base chains with policy drop that [`ensure`] cannot fix:
/// every one outside iptables' `ip filter` table (and `ip filter` too when
/// there is no `iptables` binary), described as `<family> <table> <chain>`.
#[must_use]
pub fn unfixable_drops(chains: &[ChainInfo], iptables_available: bool) -> Vec<String> {
    chains
        .iter()
        .filter(|c| c.drops_by_policy_on(NF_INET_FORWARD))
        .filter(|c| !(iptables_available && c.family == 2 && c.table == "filter"))
        .filter(|c| matches!(c.family, 1 | 2))
        .map(|c| format!("{} {} {}", family_name(c.family), c.table, c.name))
        .collect()
}

/// The fix for one [`unfixable_drops`] entry: appended (`nft add`), after
/// the chain's own rules, as the iptables jump is (F-270).
#[must_use]
pub fn manual_fix(chain: &str, ranges: &[Ipv4Cidr]) -> String {
    ranges
        .iter()
        .flat_map(|r| {
            [
                format!("nft add rule {chain} ip saddr {r} accept"),
                format!("nft add rule {chain} ip daddr {r} accept"),
            ]
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Reads every nftables chain (netlink; needs `CAP_NET_ADMIN`).
///
/// # Errors
/// The netlink error as text.
pub fn list_chains() -> Result<Vec<ChainInfo>, String> {
    let b = NetlinkNftBackend::open().map_err(|e| e.to_string())?;
    b.list_all_chains(AF_UNSPEC).map_err(|e| e.to_string())
}

/// What a FORWARD check found, for `diagnose::preflight`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ForwardProbe {
    /// Not checked (no `CAP_NET_ADMIN`, not an agent node, or the error path).
    #[default]
    NotProbed,
    /// Nothing drops forwarded pod traffic.
    Clear,
    /// iptables FORWARD drops it; the server adds [`CHILD_CHAIN`] at startup.
    IptablesDrop,
    /// A forward chain the server will not edit drops it.
    NftDrop,
}

/// Read-only probe for preflight (`iptables -S` + nftables chain dump).
#[must_use]
pub fn probe(ranges: &[Ipv4Cidr]) -> ForwardProbe {
    let ranges = crate::pod_masq::normalize(ranges);
    let fwd = iptables_with("iptables", &["-S".to_owned()])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_forward(&String::from_utf8_lossy(&o.stdout)));
    let nft_drop = list_chains().is_ok_and(|c| !unfixable_drops(&c, fwd.is_some()).is_empty());
    if nft_drop {
        ForwardProbe::NftDrop
    } else if fwd.is_some_and(|f| f.blocking_reason().is_some() && !f.covers(&ranges)) {
        ForwardProbe::IptablesDrop
    } else {
        ForwardProbe::Clear
    }
}

/// How often an identical `forward_accept outcome=applied` line (same
/// reason and ranges) is logged at most (F-277): the identical lines
/// between are counted and reported as `repeats=` on the next one.
pub const APPLIED_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

/// F-277: drops a log line repeated within a window, counting the drops.
#[derive(Debug)]
struct RepeatLimit {
    /// The last line logged and when.
    last: Option<(String, std::time::Instant)>,
    /// Identical lines dropped since.
    suppressed: u64,
}

impl RepeatLimit {
    const fn new() -> Self {
        Self {
            last: None,
            suppressed: 0,
        }
    }

    /// `Some(n)`: log the line `key` now, `n` identical ones were dropped
    /// since the last logged; `None`: drop it (the same line was logged
    /// less than `every` ago). A different line is always logged.
    fn admit(
        &mut self,
        key: &str,
        now: std::time::Instant,
        every: std::time::Duration,
    ) -> Option<u64> {
        match &self.last {
            Some((k, at)) if k == key && now.saturating_duration_since(*at) < every => {
                self.suppressed = self.suppressed.saturating_add(1);
                return None;
            }
            Some((k, _)) if k == key => {}
            _ => self.suppressed = 0,
        }
        self.last = Some((key.to_owned(), now));
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// The `forward_accept outcome=applied` line (`outcome=repaired` for a
/// drift repair, F-284); `repeats`: identical ones dropped since the last
/// ([`RepeatLimit`]).
fn applied_line(repaired: bool, reason: &str, shown: &str, repeats: u64) -> String {
    let again = if repeats == 0 {
        String::new()
    } else {
        format!(
            "; placed again {repeats} times since the last line: something keeps adding \
             FORWARD rules after the jump (each is honoured within {}s)",
            RECHECK.as_secs()
        )
    };
    let (outcome, drift) = if repaired {
        (
            "repaired",
            "the jump had drifted (a filtering rule added after it, a deny moved before it, \
             or the jump removed or duplicated), so pod traffic was meanwhile accepted ahead \
             of those filters or dropped; ",
        )
    } else {
        ("applied", "")
    };
    format!(
        "outcome={outcome} chain={CHILD_CHAIN} ranges={shown} reason={} repeats={repeats} \
         detail={}",
        rustkube_server_base::log::quote_value(reason),
        rustkube_server_base::log::quote_value(&format!(
            "{drift}placed `-j {CHILD_CHAIN}` in the iptables FORWARD chain after the host's \
             own filters (DOCKER-USER, ufw, firewalld), accepting the rest of the pod traffic \
             to and from {shown}{again}"
        )),
    )
}

/// [`ensure`] + the nftables check, with one log line per outcome that
/// matters (blocking; called next to [`crate::pod_masq::ensure`]).
pub fn ensure_logged(ranges: &[Ipv4Cidr]) {
    let shown = crate::pod_masq::normalize(ranges)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let outcome = ensure(ranges);
    match &outcome {
        Ok(Outcome::Applied { reason, repaired }) => {
            // F-277: a tool that keeps re-appending FORWARD rules makes the
            // recheck move the jump every RECHECK; say so once per window.
            static APPLIED: std::sync::Mutex<RepeatLimit> =
                std::sync::Mutex::new(RepeatLimit::new());
            let admitted = APPLIED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .admit(
                    &format!("{repaired} {reason} {shown}"),
                    std::time::Instant::now(),
                    APPLIED_LOG_EVERY,
                );
            if let Some(repeats) = admitted {
                let line = applied_line(*repaired, reason, &shown, repeats);
                if *repaired {
                    rustkube_server_base::log::warn("node-network", "forward_accept", line);
                } else {
                    rustkube_server_base::log::info("node-network", "forward_accept", line);
                }
            }
        }
        Ok(Outcome::FailedClosed { detail }) => {
            // Every RECHECK retries; say it once per window, with a count.
            static UNVERIFIED: std::sync::Mutex<RepeatLimit> =
                std::sync::Mutex::new(RepeatLimit::new());
            let admitted = UNVERIFIED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .admit(detail, std::time::Instant::now(), APPLIED_LOG_EVERY);
            if let Some(repeats) = admitted {
                rustkube_server_base::log::error(
                    "node-network",
                    "forward_accept_unverified",
                    format!(
                        "chain={CHILD_CHAIN} ranges={shown} repeats={repeats} error={} detail={}",
                        rustkube_server_base::log::quote_value(detail),
                        rustkube_server_base::log::quote_value(
                            "the iptables filter table could not be read, or its references \
                             to the pod-accept chain could not be verified (one unconditional \
                             FORWARD jump after the host's filters, kernel reference count 1), \
                             so its accepts were \
                             removed rather than risk accepting pod traffic ahead of a deny: \
                             pod traffic through this node is dropped until a pass verifies; \
                             delete the extra references to it (iptables -S | grep -- \
                             RUSTKUBE-FORWARD)"
                        ),
                    ),
                );
            }
        }
        Ok(_) => {}
        Err(e) => rustkube_server_base::log::warn(
            "node-network",
            "forward_accept_failed",
            format!(
                "error={} ranges={shown} detail={}",
                rustkube_server_base::log::quote_value(e),
                rustkube_server_base::log::quote_value(
                    "pod-to-pod traffic through this node may be dropped by the host FORWARD chain"
                ),
            ),
        ),
    }
    let iptables_ok = !matches!(outcome, Ok(Outcome::NoIptables));
    // The agent re-runs this every resync: report a chain it cannot fix once.
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if REPORTED.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    if let Ok(chains) = list_chains() {
        let normalized = crate::pod_masq::normalize(ranges);
        for chain in unfixable_drops(&chains, iptables_ok) {
            REPORTED.store(true, std::sync::atomic::Ordering::Relaxed);
            rustkube_server_base::log::warn(
                "node-network",
                "forward_drop",
                format!(
                    "chain={} ranges={shown} detail={} fix={}",
                    rustkube_server_base::log::quote_value(&chain),
                    rustkube_server_base::log::quote_value(
                        "this nftables forward chain drops by policy and is not managed by \
                         iptables, so RustKube does not edit it: pod-to-pod traffic through \
                         this node is dropped"
                    ),
                    rustkube_server_base::log::quote_value(&manual_fix(&chain, &normalized)),
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_proxy_nft::{NF_ACCEPT, NF_DROP, NFPROTO_INET, NFPROTO_IPV4};

    fn cidr(s: &str) -> Ipv4Cidr {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    /// `iptables -S FORWARD` on a stock Docker 27 host.
    const DOCKER: &str =
        "-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n";

    #[test]
    fn docker_forward_drop_gets_a_child_chain_jumped_after_docker_user() {
        let fwd = parse_forward(DOCKER);
        assert!(fwd.policy_drop && !fwd.jumps_to_child);
        let ranges = [cidr("10.244.0.0/16")];
        let Plan::Apply { reason, cmds, .. } = plan(&fwd, None, &ranges) else {
            panic!("{:?}", plan(&fwd, None, &ranges));
        };
        assert!(reason.contains("policy is DROP"), "{reason}");
        let cmds: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            cmds,
            [
                "-N RUSTKUBE-FORWARD",
                "-A RUSTKUBE-FORWARD -s 10.244.0.0/16 -j ACCEPT",
                "-A RUSTKUBE-FORWARD -d 10.244.0.0/16 -j ACCEPT",
                "-A FORWARD -j RUSTKUBE-FORWARD",
            ]
        );
    }

    /// `iptables -S FORWARD` with Docker (older isolation chains) and ufw.
    const DOCKER_UFW: &str = "-P FORWARD DROP\n\
        -A FORWARD -j DOCKER-USER\n\
        -A FORWARD -j DOCKER-ISOLATION-STAGE-1\n\
        -A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
        -A FORWARD -o docker0 -j DOCKER\n\
        -A FORWARD -j ufw-before-logging-forward\n\
        -A FORWARD -j ufw-before-forward\n\
        -A FORWARD -j ufw-after-forward\n";

    #[test]
    fn f270_the_jump_never_precedes_the_hosts_own_filter_chains() {
        let ranges = [cidr("10.244.0.0/16")];
        let fwd = parse_forward(DOCKER_UFW);
        assert_eq!(fwd.last_guard_at, Some(7));
        let Plan::Apply { cmds, .. } = plan(&fwd, None, &ranges) else {
            panic!();
        };
        assert_eq!(
            cmds.last().map(|c| c.join(" ")).as_deref(),
            Some("-A FORWARD -j RUSTKUBE-FORWARD")
        );
        // Appended: well placed, so the next pass is a no-op.
        let child = format!("-N {CHILD_CHAIN}\n{}\n", child_rules(&ranges).join("\n"));
        let after = parse_forward(&format!("{DOCKER_UFW}-A FORWARD -j {CHILD_CHAIN}\n"));
        assert!(after.jump_well_placed());
        assert_eq!(plan(&after, Some(&child), &ranges), Plan::Unchanged);
        // Docker restarting re-inserts DOCKER-USER at the top: still fine.
        let docker_again = parse_forward(&format!(
            "-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n{}-A FORWARD -j {CHILD_CHAIN}\n",
            DOCKER_UFW.trim_start_matches("-P FORWARD DROP\n")
        ));
        assert_eq!(plan(&docker_again, Some(&child), &ranges), Plan::Unchanged);
    }

    #[test]
    fn f270_a_jump_at_the_top_is_moved_behind_the_guards() {
        let ranges = [cidr("10.244.0.0/16")];
        let child = format!("-N {CHILD_CHAIN}\n{}\n", child_rules(&ranges).join("\n"));
        // What an earlier build left: `-I FORWARD 1`, ahead of DOCKER-USER.
        let top = parse_forward(&format!(
            "-P FORWARD DROP\n-A FORWARD -j {CHILD_CHAIN}\n{}",
            DOCKER_UFW.trim_start_matches("-P FORWARD DROP\n")
        ));
        assert!(!top.jump_well_placed());
        let Plan::Apply { reason, cmds, .. } = plan(&top, Some(&child), &ranges) else {
            panic!();
        };
        assert!(reason.contains("after the host firewall"), "{reason}");
        let cmds: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            cmds,
            [
                "-D FORWARD -j RUSTKUBE-FORWARD",
                "-A FORWARD -j RUSTKUBE-FORWARD"
            ]
        );
        // Two jumps (a race between two passes): one is kept.
        let twice = parse_forward(&format!(
            "{DOCKER_UFW}-A FORWARD -j {CHILD_CHAIN}\n-A FORWARD -j {CHILD_CHAIN}\n"
        ));
        let Plan::Apply { cmds, .. } = plan(&twice, Some(&child), &ranges) else {
            panic!();
        };
        assert_eq!(cmds.len(), 3);
    }

    #[test]
    fn f270_firewalld_iptables_backend_goes_before_its_final_reject() {
        let ranges = [cidr("10.244.0.0/16")];
        let fwd = parse_forward(
            "-P FORWARD ACCEPT\n\
             -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
             -A FORWARD -i lo -j ACCEPT\n\
             -A FORWARD -j FORWARD_direct\n\
             -A FORWARD -j FORWARD_IN_ZONES\n\
             -A FORWARD -j FORWARD_OUT_ZONES\n\
             -A FORWARD -m conntrack --ctstate INVALID -j DROP\n\
             -A FORWARD -j REJECT --reject-with icmp-host-prohibited\n",
        );
        // F-273: the conditional INVALID drop (rule 6) filters too.
        assert_eq!((fwd.last_guard_at, fwd.first_drop_at), (Some(6), Some(7)));
        let Plan::Apply { cmds, .. } = plan(&fwd, None, &ranges) else {
            panic!();
        };
        assert_eq!(
            cmds.last().map(|c| c.join(" ")).as_deref(),
            Some("-I FORWARD 7 -j RUSTKUBE-FORWARD")
        );
        // A jump after the final REJECT is never reached: moved before it.
        let late = parse_forward(
            "-P FORWARD ACCEPT\n-A FORWARD -j FORWARD_direct\n\
             -A FORWARD -j REJECT\n-A FORWARD -j RUSTKUBE-FORWARD\n",
        );
        assert!(!late.jump_well_placed());
        let cmds: Vec<String> = jump_cmds(&late).iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            cmds,
            [
                "-D FORWARD -j RUSTKUBE-FORWARD",
                "-I FORWARD 2 -j RUSTKUBE-FORWARD"
            ]
        );
    }

    #[test]
    fn f273_any_filtering_rule_after_the_jump_moves_it_but_accepts_do_not() {
        let ranges = [cidr("10.244.0.0/16")];
        let child = format!("-N {CHILD_CHAIN}\n{}\n", child_rules(&ranges).join("\n"));
        let placed = format!("{DOCKER}-A FORWARD -j {CHILD_CHAIN}\n");
        assert_eq!(
            plan(&parse_forward(&placed), Some(&child), &ranges),
            Plan::Unchanged
        );
        // An administrator's own drop for pod traffic, appended after the
        // jump, and a custom chain: neither has a known prefix.
        for rule in [
            "-A FORWARD -s 10.244.0.0/16 -d 203.0.113.7/32 -p tcp -m tcp --dport 5432 -j DROP",
            "-A FORWARD -j ADMIN-EGRESS",
            "-A FORWARD -s 10.244.0.0/16 -j REJECT --reject-with icmp-port-unreachable",
        ] {
            let fwd = parse_forward(&format!("{placed}{rule}\n"));
            assert!(!fwd.jump_well_placed(), "{rule}");
            assert!(drifted(&fwd, &ranges), "{rule}");
            let Plan::Apply { cmds, .. } = plan(&fwd, Some(&child), &ranges) else {
                panic!("{rule}: {:?}", plan(&fwd, Some(&child), &ranges));
            };
            let cmds: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
            assert_eq!(
                cmds,
                [
                    "-D FORWARD -j RUSTKUBE-FORWARD",
                    "-A FORWARD -j RUSTKUBE-FORWARD"
                ],
                "{rule}"
            );
        }
        // Accepts after the jump (flannel's, conntrack) leave it in place.
        let accepts = parse_forward(&format!(
            "{placed}-A FORWARD -s 10.244.0.0/16 -j ACCEPT\n\
             -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
        ));
        assert!(accepts.jump_well_placed() && !drifted(&accepts, &ranges));
    }

    #[test]
    fn f273_drift_is_what_a_full_pass_would_fix_now() {
        let ranges = [cidr("10.244.0.0/16")];
        let placed = format!("{DOCKER_UFW}-A FORWARD -j {CHILD_CHAIN}\n");
        assert!(!drifted(&parse_forward(&placed), &ranges));
        // `ufw reload` re-appends its jumps after ours.
        let reloaded = parse_forward(&format!(
            "{placed}-A FORWARD -j ufw-before-logging-forward\n\
             -A FORWARD -j ufw-before-forward\n-A FORWARD -j ufw-after-forward\n"
        ));
        assert!(drifted(&reloaded, &ranges));
        // FORWARD flushed (jump gone) while the policy still drops.
        assert!(drifted(&parse_forward(DOCKER), &ranges));
        // Nothing drops, or other accepts cover the range: not urgent.
        assert!(!drifted(&parse_forward("-P FORWARD ACCEPT\n"), &ranges));
        let covered = parse_forward(
            "-P FORWARD DROP\n-A FORWARD -s 10.244.0.0/16 -j ACCEPT\n\
             -A FORWARD -d 10.244.0.0/16 -j ACCEPT\n",
        );
        assert!(!drifted(&covered, &ranges));
    }

    /// F-277 (audit2 nit on F-273): a tool that keeps re-appending a
    /// filtering rule makes the recheck move the jump every [`RECHECK`];
    /// the identical `outcome=applied` line is logged once per
    /// [`APPLIED_LOG_EVERY`], the next one counting the dropped repeats,
    /// and a different line (other reason or ranges) is logged at once.
    #[test]
    fn f277_a_repeating_applied_line_is_logged_once_per_window_with_its_count() {
        let mut limit = RepeatLimit::new();
        let t0 = std::time::Instant::now();
        let every = APPLIED_LOG_EVERY;
        let line = "jump_after_filters 10.244.0.0/16";
        assert_eq!(limit.admit(line, t0, every), Some(0));
        let ticks =
            u32::try_from(every.as_secs() / RECHECK.as_secs()).unwrap_or_else(|e| panic!("{e}"));
        assert!(ticks > 1, "the window spans several rechecks");
        for i in 1..ticks {
            assert_eq!(
                limit.admit(line, t0 + RECHECK * i, every),
                None,
                "F-277: the same applied line {i} rechecks later must not be logged again"
            );
        }
        assert_eq!(
            limit.admit(line, t0 + every, every),
            Some(u64::from(ticks - 1))
        );
        let other = "missing_accepts 10.244.0.0/16";
        assert_eq!(limit.admit(other, t0 + every + RECHECK, every), Some(0));
        assert_eq!(limit.admit(line, t0 + every + RECHECK * 2, every), Some(0));

        let first = applied_line(false, "jump_after_filters", "10.244.0.0/16", 0);
        assert!(
            first.contains("repeats=0") && !first.contains("placed again"),
            "{first}"
        );
        let again = applied_line(false, "jump_after_filters", "10.244.0.0/16", 59);
        assert!(
            again.contains("repeats=59") && again.contains("placed again 59 times"),
            "{again}"
        );
    }

    /// F-275: a catch-all DROP/REJECT that only carries a comment
    /// (`iptables -A FORWARD -m comment --comment "..." -j DROP`, as
    /// `iptables -S` prints it, quotes included) is still unconditional: on
    /// a FORWARD-ACCEPT host it drops pod traffic, so the jump must go right
    /// before it. A drop with a packet match stays conditional, and a
    /// comment never hides or fakes a target.
    #[test]
    fn f275_commented_catch_all_drop_is_unconditional() {
        let ranges = [cidr("10.244.0.0/16")];
        for catch_all in [
            "-A FORWARD -m comment --comment \"default deny\" -j DROP",
            "-A FORWARD -m comment --comment deny -j DROP",
            "-A FORWARD -m comment --comment \"say \\\"no\\\" -j ACCEPT\" -j REJECT \
             --reject-with icmp-host-prohibited",
        ] {
            let text = format!("-P FORWARD ACCEPT\n-A FORWARD -j DOCKER-USER\n{catch_all}\n");
            let fwd = parse_forward(&text);
            assert_eq!(fwd.first_drop_at, Some(2), "{catch_all}");
            assert!(fwd.unconditional_drop, "{catch_all}");
            assert_eq!(fwd.last_guard_at, Some(1), "{catch_all}");
            assert!(fwd.blocking_reason().is_some(), "{catch_all}");
            let Plan::Apply { cmds, .. } = plan(&fwd, None, &ranges) else {
                panic!("{catch_all}: {:?}", plan(&fwd, None, &ranges));
            };
            assert_eq!(
                cmds.last().map(|c| c.join(" ")).as_deref(),
                Some("-I FORWARD 2 -j RUSTKUBE-FORWARD"),
                "{catch_all}"
            );
            // Placed there, the next pass leaves it alone.
            let placed = parse_forward(&format!(
                "-P FORWARD ACCEPT\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j {CHILD_CHAIN}\n\
                 {catch_all}\n"
            ));
            assert!(placed.jump_well_placed(), "{catch_all}");
            assert!(!drifted(&placed, &ranges), "{catch_all}");
        }
        // A packet match keeps a commented drop conditional: it is a filter
        // the jump must stay behind, not a catch-all.
        let conditional = parse_forward(
            "-P FORWARD ACCEPT\n-A FORWARD -s 10.244.0.0/16 -m comment --comment x -j DROP\n\
             -A FORWARD -m comment --comment \"no -j DROP here\" -i eth9 -j REJECT\n",
        );
        assert_eq!(conditional.first_drop_at, None);
        assert!(!conditional.unconditional_drop);
        assert_eq!(conditional.last_guard_at, Some(2));
        assert_eq!(conditional.blocking_reason(), None);
        // A commented accept still covers its range.
        let covered = parse_forward(
            "-P FORWARD DROP\n\
             -A FORWARD -s 10.244.0.0/16 -m comment --comment \"pods out\" -j ACCEPT\n\
             -A FORWARD -d 10.244.0.0/16 -m comment --comment \"pods in\" -j ACCEPT\n",
        );
        assert!(covered.covers(&ranges));
    }

    #[test]
    fn removal_deletes_every_jump_then_the_chain() {
        let fwd = parse_forward(&format!(
            "{DOCKER_UFW}-A FORWARD -j {CHILD_CHAIN}\n-A FORWARD -j {CHILD_CHAIN}\n"
        ));
        let cmds: Vec<String> = removal_cmds(&fwd, true)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            cmds,
            [
                "-D FORWARD -j RUSTKUBE-FORWARD",
                "-D FORWARD -j RUSTKUBE-FORWARD",
                "-F RUSTKUBE-FORWARD",
                "-X RUSTKUBE-FORWARD",
            ]
        );
        assert!(removal_cmds(&parse_forward(DOCKER_UFW), false).is_empty());
    }

    #[test]
    fn second_run_is_a_no_op_and_new_ranges_refresh_only_the_child_chain() {
        let ranges = [cidr("10.244.0.0/24")];
        let after = format!("{DOCKER}-A FORWARD -j {CHILD_CHAIN}\n");
        let fwd = parse_forward(&after);
        assert!(fwd.jumps_to_child);
        let child = format!("-N {CHILD_CHAIN}\n{}\n", child_rules(&ranges).join("\n"));
        assert_eq!(plan(&fwd, Some(&child), &ranges), Plan::Unchanged);
        // A node joined: flush + refill, no second jump.
        let more = [cidr("10.244.0.0/24"), cidr("10.244.1.0/24")];
        let Plan::Apply { cmds, .. } = plan(&fwd, Some(&child), &more) else {
            panic!();
        };
        assert_eq!(cmds[0], ["-F", CHILD_CHAIN]);
        assert_eq!(cmds.len(), 1 + 4);
        assert!(!cmds.iter().any(|c| c.first().is_some_and(|a| a == "-I")));
        // Docker re-created FORWARD (our jump gone) but the chain is intact:
        // only the jump is re-added, at the end.
        let Plan::Apply { cmds, .. } = plan(&parse_forward(DOCKER), Some(&child), &ranges) else {
            panic!();
        };
        let cmds: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(cmds, ["-A FORWARD -j RUSTKUBE-FORWARD"]);
    }

    #[test]
    fn accept_policy_or_existing_accepts_need_nothing() {
        let ranges = [cidr("10.244.0.0/16")];
        let open = parse_forward("-P FORWARD ACCEPT\n-A FORWARD -j DOCKER-USER\n");
        assert_eq!(plan(&open, None, &ranges), Plan::NotNeeded);
        // flannel / K3s already accept a covering range both ways.
        let flannel = parse_forward(
            "-P FORWARD DROP\n-A FORWARD -s 10.244.0.0/16 -j ACCEPT\n-A FORWARD -d 10.244.0.0/16 -j ACCEPT\n",
        );
        assert!(flannel.covers(&ranges));
        assert_eq!(plan(&flannel, None, &ranges), Plan::NotNeeded);
        // Only one direction covered: still blocked.
        let half = parse_forward("-P FORWARD DROP\n-A FORWARD -s 10.0.0.0/8 -j ACCEPT\n");
        assert!(matches!(plan(&half, None, &ranges), Plan::Apply { .. }));
        assert_eq!(plan(&open, None, &[]), Plan::NotNeeded);
    }

    #[test]
    fn an_unconditional_reject_rule_is_blocking_too() {
        let fwd = parse_forward(
            "-P FORWARD ACCEPT\n-A FORWARD -j REJECT --reject-with icmp-host-prohibited\n",
        );
        assert!(!fwd.policy_drop && fwd.unconditional_drop);
        let Plan::Apply { reason, .. } = plan(&fwd, None, &[cidr("10.244.0.0/16")]) else {
            panic!();
        };
        assert!(reason.contains("unconditional"), "{reason}");
        // A conditional drop is not.
        let cond = parse_forward("-P FORWARD ACCEPT\n-A FORWARD -i docker0 -o docker0 -j DROP\n");
        assert_eq!(cond.blocking_reason(), None);
    }

    /// F-282 (rc11 Astra RC11-01): a jump to [`CHILD_CHAIN`] that carries a
    /// comment is ours, and it is deleted by its exact spec, comment
    /// included; a spec without it matches no kernel rule.
    #[test]
    fn f282_a_commented_jump_is_deleted_by_its_exact_spec() {
        let ranges = [cidr("10.244.0.0/16")];
        let child = format!("-N {CHILD_CHAIN}\n{}\n", child_rules(&ranges).join("\n"));
        let top = parse_forward(&format!(
            "-P FORWARD DROP\n\
             -A FORWARD -m comment --comment \"rustkube \\\"managed\\\" jump\" -j {CHILD_CHAIN}\n\
             -A FORWARD -j DOCKER-USER\n"
        ));
        let want = [
            "-D",
            "FORWARD",
            "-m",
            "comment",
            "--comment",
            "rustkube \"managed\" jump",
            "-j",
            CHILD_CHAIN,
        ];
        assert_eq!(top.child_jumps.len(), 1);
        let Plan::Apply { cmds, repaired, .. } = plan(&top, Some(&child), &ranges) else {
            panic!("{:?}", plan(&top, Some(&child), &ranges));
        };
        assert!(repaired, "F-284: moving a drifted jump is a repair");
        assert_eq!(
            cmds.first().map(Vec::as_slice),
            Some(&want.map(str::to_owned)[..]),
            "F-282: the commented jump must be deleted by its own spec: {cmds:?}"
        );
        assert_eq!(
            removal_cmds(&top, true).first().map(Vec::as_slice),
            Some(&want.map(str::to_owned)[..])
        );
        // `iptables -S` (xtables_save_string) escapes `"`, `'` and `\`.
        let escaped = parse_forward(&format!(
            "-A FORWARD -m comment --comment \"it\\'s \\\\ \\\"x\\\"\" -j {CHILD_CHAIN}\n"
        ));
        assert_eq!(
            escaped.child_jumps.first().map(|j| j.spec.clone()),
            Some(
                [
                    "FORWARD",
                    "-m",
                    "comment",
                    "--comment",
                    "it's \\ \"x\"",
                    "-j",
                    CHILD_CHAIN
                ]
                .map(str::to_owned)
                .to_vec()
            )
        );
    }

    /// F-283 (rc11 Astra RC11-02): pod-range accepts below the first
    /// unconditional deny are never reached, commented or not, so they
    /// never count as coverage: the jump is installed (and re-added by the
    /// recheck), before that deny.
    #[test]
    fn f283_accepts_below_the_first_deny_are_not_coverage() {
        let ranges = [cidr("10.244.0.0/16")];
        for (policy, deny) in [
            (
                "ACCEPT",
                "-A FORWARD -m comment --comment \"deny all\" -j DROP",
            ),
            (
                "ACCEPT",
                "-A FORWARD -j REJECT --reject-with icmp-host-prohibited",
            ),
            ("DROP", "-A FORWARD -j DROP"),
        ] {
            for (src, dst) in [
                (
                    "-A FORWARD -s 10.244.0.0/16 -m comment --comment \"pods out\" -j ACCEPT",
                    "-A FORWARD -d 10.244.0.0/16 -m comment --comment \"pods in\" -j ACCEPT",
                ),
                (
                    "-A FORWARD -s 10.244.0.0/16 -j ACCEPT",
                    "-A FORWARD -d 10.244.0.0/16 -j ACCEPT",
                ),
            ] {
                let text = format!("-P FORWARD {policy}\n{deny}\n{src}\n{dst}\n");
                let fwd = parse_forward(&text);
                assert!(
                    !fwd.covers(&ranges),
                    "F-283: accepts below the deny are no coverage:\n{text}"
                );
                assert!(drifted(&fwd, &ranges), "{text}");
                let Plan::Apply { cmds, repaired, .. } = plan(&fwd, None, &ranges) else {
                    panic!("F-283: the jump must be installed:\n{text}");
                };
                assert!(!repaired, "a first install is no repair");
                assert_eq!(
                    cmds.last().map(|c| c.join(" ")).as_deref(),
                    Some("-I FORWARD 1 -j RUSTKUBE-FORWARD"),
                    "{text}"
                );
                // The same accepts above the deny do cover.
                let above = format!("-P FORWARD {policy}\n{src}\n{dst}\n{deny}\n");
                assert!(parse_forward(&above).covers(&ranges), "{above}");
                assert_eq!(plan(&parse_forward(&above), None, &ranges), Plan::NotNeeded);
            }
        }
    }

    /// F-284 (rc11 Astra RC11-03): a drift repair says so (logged at WARN).
    #[test]
    fn f284_a_drift_repair_is_reported_as_one() {
        let line = applied_line(true, "move the jump", "10.244.0.0/16", 0);
        assert!(
            line.starts_with("outcome=repaired ") && line.contains("had drifted"),
            "{line}"
        );
        let first = applied_line(false, "policy is DROP", "10.244.0.0/16", 0);
        assert!(first.starts_with("outcome=applied ") && !first.contains("drifted"));
    }

    /// A model of the iptables `filter` table for the F-282/F-283/F-302
    /// matrices: FORWARD, [`CHILD_CHAIN`] and other user chains, rules as
    /// argument lists (unquoted, as [`rule_words`] reads them); `-D`
    /// deletes the first rule whose spec is exactly the given one, as the
    /// kernel does, and fails otherwise; `-L RUSTKUBE-FORWARD -n` reports
    /// the true reference count ([`Sim::true_target`], independent of
    /// [`parse_forward`]).
    #[derive(Clone, Debug, Default)]
    struct Sim {
        policy_drop: bool,
        forward: Vec<Vec<String>>,
        child: Option<Vec<Vec<String>>>,
        /// Other user chains of the table, with their rules.
        others: Vec<(String, Vec<Vec<String>>)>,
        /// References to [`CHILD_CHAIN`] the `-S` output does not show
        /// (a parser miss, as the kernel would still count them).
        hidden_refs: usize,
        /// Replaces the `-L` header line (an unreadable count).
        header: Option<String>,
        /// A rule (spec) another tool appends to FORWARD right after our
        /// first jump insert (a reload racing the pass).
        interfere: Option<Vec<String>>,
        /// A spec whose `-D` fails (an argv that does not round-trip).
        undeletable: Option<Vec<String>>,
        /// F-302b: this many `-S` reads fail (exit status, or the binary
        /// cannot run with `read_io`).
        failing_reads: usize,
        /// F-302b: a failing read is an I/O error, not an exit status.
        read_io: bool,
        /// F-302b: `-L` (the kernel count) cannot run.
        list_io: bool,
        /// F-302b: the attempts [`Iptables::backoff`] was called with.
        backoffs: Vec<usize>,
    }

    /// `iptables -S` quoting: a word with a space, quote or backslash (or
    /// none at all) is double-quoted, `"` and `\` escaped.
    fn quote_word(w: &str) -> String {
        if !w.is_empty() && !w.contains([' ', '"', '\\']) {
            return w.to_owned();
        }
        let mut out = String::from("\"");
        for c in w.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    }

    fn words_of(chain: &str, rule: &str) -> Vec<String> {
        let w = rule_words(&format!("-A {chain} {rule}"));
        w.get(1..).map(<[String]>::to_vec).unwrap_or_default()
    }

    impl Sim {
        fn new(policy_drop: bool, rules: &[&str], child: Option<&[Ipv4Cidr]>) -> Self {
            let forward = rules.iter().map(|r| words_of("FORWARD", r)).collect();
            let child = child.map(|ranges| {
                child_rules(ranges)
                    .iter()
                    .map(|r| r.split_whitespace().skip(1).map(str::to_owned).collect())
                    .collect()
            });
            Self {
                policy_drop,
                forward,
                child,
                ..Self::default()
            }
        }

        /// Adds a user chain with these rules (after `-A <name>`).
        fn with_chain(mut self, name: &str, rules: &[&str]) -> Self {
            let rules = rules.iter().map(|r| words_of(name, r)).collect();
            self.others.push((name.to_owned(), rules));
            self
        }

        /// The target a kernel would hold: the word after the *last*
        /// `-j`/`-g` (target options never are one in these shapes; a
        /// match argument can be, `--comment -j`).
        fn true_target(rule: &[String]) -> Option<&str> {
            let at = rule.iter().rposition(|w| w == "-j" || w == "-g")?;
            rule.get(at + 1).map(String::as_str)
        }

        fn all_rules(&self) -> impl Iterator<Item = &Vec<String>> {
            self.forward
                .iter()
                .chain(self.others.iter().flat_map(|(_, r)| r))
                .chain(self.child.iter().flatten())
        }

        fn refcount(&self) -> usize {
            self.all_rules()
                .filter(|r| Self::true_target(r) == Some(CHILD_CHAIN))
                .count()
                + self.hidden_refs
        }

        /// Every rule that is not a reference, per chain in order: what a
        /// pass must never change (F-302 lookalikes included).
        fn non_refs(&self) -> Vec<Vec<String>> {
            self.all_rules()
                .filter(|r| Self::true_target(r) != Some(CHILD_CHAIN))
                .filter(|r| r.first().is_none_or(|c| c != CHILD_CHAIN))
                .cloned()
                .collect()
        }

        fn s_all(&self) -> String {
            let policy = if self.policy_drop { "DROP" } else { "ACCEPT" };
            let mut out = format!("-P INPUT ACCEPT\n-P FORWARD {policy}\n-P OUTPUT ACCEPT\n");
            for (name, _) in &self.others {
                out.push_str("-N ");
                out.push_str(name);
                out.push('\n');
            }
            if self.child.is_some() {
                out.push_str("-N ");
                out.push_str(CHILD_CHAIN);
                out.push('\n');
            }
            for r in self.all_rules() {
                let words: Vec<String> = r.iter().map(|w| quote_word(w)).collect();
                out.push_str("-A ");
                out.push_str(&words.join(" "));
                out.push('\n');
            }
            out
        }

        fn chain_mut(&mut self, name: &str) -> Result<&mut Vec<Vec<String>>, String> {
            match name {
                "FORWARD" => Ok(&mut self.forward),
                n if n == CHILD_CHAIN => self
                    .child
                    .as_mut()
                    .ok_or_else(|| format!("{CHILD_CHAIN}: no chain/target/match by that name")),
                n => self
                    .others
                    .iter_mut()
                    .find(|(c, _)| c == n)
                    .map(|(_, r)| r)
                    .ok_or_else(|| format!("{n}: no chain/target/match by that name")),
            }
        }

        fn apply(&mut self, cmd: &[String]) -> Result<(), String> {
            let words: Vec<&str> = cmd.iter().map(String::as_str).collect();
            let spec = || cmd.get(1..).map(<[String]>::to_vec).unwrap_or_default();
            match words.as_slice() {
                ["-N", c] if *c == CHILD_CHAIN => {
                    if self.child.is_some() {
                        return Err("Chain already exists".to_owned());
                    }
                    self.child = Some(Vec::new());
                }
                ["-F", c] if *c == CHILD_CHAIN => self.chain_mut(c)?.clear(),
                ["-X", c] if *c == CHILD_CHAIN => {
                    if self.refcount() > 0 {
                        return Err("Too many links".to_owned());
                    }
                    self.child.take().ok_or("no such chain")?;
                }
                ["-A", c, ..] => {
                    let rule = spec();
                    self.chain_mut(c)?.push(rule);
                }
                ["-D", c, ..] => {
                    let rule = spec();
                    if self.undeletable.as_ref() == Some(&rule) {
                        return Err("Bad rule (does a matching rule exist in that chain?)".into());
                    }
                    let chain = self.chain_mut(c)?;
                    let at = chain.iter().position(|r| *r == rule).ok_or_else(|| {
                        format!(
                            "iptables {}: Bad rule (does a matching rule exist in that chain?)",
                            cmd.join(" ")
                        )
                    })?;
                    chain.remove(at);
                }
                ["-I", "FORWARD", n, ..] => {
                    let n: usize = n.parse().map_err(|e| format!("{n}: {e}"))?;
                    let mut rule = vec!["FORWARD".to_owned()];
                    rule.extend(cmd.iter().skip(3).cloned());
                    if n == 0 || n > self.forward.len() + 1 {
                        return Err(format!("Index of insertion too big: {n}"));
                    }
                    self.forward.insert(n - 1, rule);
                }
                _ => return Err(format!("unexpected command {cmd:?}")),
            }
            let jump_added = matches!(words.as_slice(), ["-A" | "-I", "FORWARD", ..])
                && words.last() == Some(&CHILD_CHAIN);
            if jump_added {
                if let Some(rule) = self.interfere.take() {
                    self.forward.push(rule);
                }
            }
            Ok(())
        }

        /// [`ensure_with`] against this model, as a process that never
        /// installed the chain before.
        fn ensure(&mut self, ranges: &[Ipv4Cidr]) -> Result<Outcome, String> {
            ensure_with(self, ranges, &std::sync::atomic::AtomicBool::new(false))
        }

        /// A rule's words without its comment match (independent of
        /// [`without_comments`]).
        fn bare(rule: &[String]) -> Vec<&str> {
            let mut out = Vec::new();
            let mut skip = false;
            for (i, w) in rule.iter().enumerate() {
                if skip {
                    skip = false;
                    continue;
                }
                let next = rule.get(i + 1).map(String::as_str);
                if w == "--comment" || (w == "-m" && next == Some("comment")) {
                    skip = true;
                    continue;
                }
                out.push(w.as_str());
            }
            out
        }

        fn is_deny(rule: &[String]) -> bool {
            matches!(
                Self::bare(rule).as_slice(),
                ["FORWARD", "-j", "DROP"] | ["FORWARD", "-j", "REJECT", ..]
            )
        }

        /// Whether a plain pod packet `src -> dst` (no other match applies
        /// to it) is accepted by FORWARD: walked in order, the first
        /// unconditional deny drops it, a `-s`/`-d` accept or our jump's
        /// accepts covering it accept it, anything else does not match.
        fn accepts(&self, src: Ipv4Cidr, dst: Ipv4Cidr) -> bool {
            let hit = |rule: &[&str]| match rule {
                [_, "-s", net, "-j", "ACCEPT"] => {
                    net.parse::<Ipv4Cidr>().is_ok_and(|n| n.contains_cidr(src))
                }
                [_, "-d", net, "-j", "ACCEPT"] => {
                    net.parse::<Ipv4Cidr>().is_ok_and(|n| n.contains_cidr(dst))
                }
                _ => false,
            };
            for rule in &self.forward {
                if Self::is_deny(rule) {
                    return false;
                }
                let bare = Self::bare(rule);
                if hit(&bare) {
                    return true;
                }
                if bare == ["FORWARD", "-j", CHILD_CHAIN]
                    && self.child.as_ref().is_some_and(|c| {
                        c.iter()
                            .any(|r| hit(&r.iter().map(String::as_str).collect::<Vec<_>>()))
                    })
                {
                    return true;
                }
            }
            !self.policy_drop
        }

        /// Pod traffic for every range is accepted both ways (to and from
        /// an outside address) when FORWARD would otherwise drop it.
        fn traffic(&self, ranges: &[Ipv4Cidr]) -> Result<(), String> {
            let outside = cidr("192.0.2.0/24");
            let blocks = self.policy_drop || self.forward.iter().any(|r| Self::is_deny(r));
            for &r in ranges {
                if blocks && !(self.accepts(r, outside) && self.accepts(outside, r)) {
                    return Err(format!("pod traffic of {r} is dropped"));
                }
            }
            Ok(())
        }

        /// Once our chain exists: exactly one reference in the whole table
        /// (F-302, the kernel's count), the managed jump (`-j`, nothing but
        /// comments besides), after every reachable non-ACCEPT rule and
        /// before the first unconditional deny.
        fn placement(&self) -> Result<(), String> {
            if self.child.is_none() {
                return Ok(());
            }
            if self.refcount() != 1 {
                return Err(format!("{} references in the table", self.refcount()));
            }
            let first_deny = self
                .forward
                .iter()
                .position(|r| Self::is_deny(r))
                .unwrap_or(usize::MAX);
            let jumps: Vec<usize> = self
                .forward
                .iter()
                .enumerate()
                .filter(|(_, r)| Self::bare(r) == ["FORWARD", "-j", CHILD_CHAIN])
                .map(|(i, _)| i)
                .collect();
            let [jump] = jumps.as_slice() else {
                return Err(format!("{} unconditional jumps", jumps.len()));
            };
            if first_deny < *jump {
                return Err("the jump is after the first unconditional deny".to_owned());
            }
            let guard_after = self.forward.iter().enumerate().any(|(i, r)| {
                let target = Self::true_target(r);
                i > *jump
                    && i < first_deny
                    && target.is_some_and(|t| t != "ACCEPT" && t != CHILD_CHAIN)
            });
            if guard_after {
                return Err("a reachable filtering rule follows the jump".to_owned());
            }
            Ok(())
        }
    }

    impl Iptables for Sim {
        fn run(&mut self, args: &[String]) -> std::io::Result<Run> {
            let words: Vec<&str> = args.iter().map(String::as_str).collect();
            let ok = |stdout: String| Run {
                ok: true,
                stdout,
                stderr: String::new(),
            };
            let fail = |stderr: String| Run {
                ok: false,
                stdout: String::new(),
                stderr,
            };
            if matches!(words.as_slice(), ["-S"]) && self.failing_reads > 0 {
                self.failing_reads -= 1;
                if self.read_io {
                    return Err(std::io::Error::other(
                        "fork: Resource temporarily unavailable",
                    ));
                }
                return Ok(fail(
                    "iptables v1.8.10 (nf_tables): Could not fetch rule set generation id"
                        .to_owned(),
                ));
            }
            if self.list_io && words.first() == Some(&"-L") {
                return Err(std::io::Error::other(
                    "fork: Resource temporarily unavailable",
                ));
            }
            Ok(match words.as_slice() {
                ["-S"] => ok(self.s_all()),
                ["-L", c, "-n"] if *c == CHILD_CHAIN => match &self.child {
                    None => fail("iptables: No chain/target/match by that name.".to_owned()),
                    Some(rules) => {
                        let header = self.header.clone().unwrap_or_else(|| {
                            format!("Chain {CHILD_CHAIN} ({} references)", self.refcount())
                        });
                        let mut out = format!(
                            "{header}\ntarget     prot opt source               destination\n"
                        );
                        for _ in rules {
                            out.push_str("ACCEPT     all  --  0.0.0.0/0            0.0.0.0/0\n");
                        }
                        ok(out)
                    }
                },
                _ => match self.apply(args) {
                    Ok(()) => ok(String::new()),
                    Err(e) => fail(e),
                },
            })
        }

        fn backoff(&mut self, attempt: usize) {
            self.backoffs.push(attempt);
        }
    }

    /// The F-282/F-283 matrix's FORWARD shapes, as (policy DROP, rules
    /// after `-A`, our chain exists): policy ACCEPT or DROP; no guards,
    /// Docker's, ufw's or an administrator's (a conditional drop and a
    /// commented custom chain); no terminal deny, a plain DROP, a commented
    /// DROP or a REJECT whose comment holds quotes and `-j ACCEPT`; pod
    /// accepts above or below the deny, commented or not, or one direction
    /// only; our jump absent, at the top, well placed or after the deny,
    /// plain or commented, or twice; our chain there or not.
    fn f282_shapes() -> Vec<(bool, Vec<String>, bool)> {
        const GUARDS: [&[&str]; 4] = [
            &[],
            &["-j DOCKER-USER", "-j DOCKER-FORWARD"],
            &[
                "-j ufw-before-logging-forward",
                "-j ufw-before-forward",
                "-j ufw-after-forward",
            ],
            &[
                "-s 10.244.0.0/16 -d 203.0.113.7/32 -p tcp -m tcp --dport 5432 -j DROP",
                "-m comment --comment \"admin egress\" -j ADMIN-EGRESS",
            ],
        ];
        const DENIES: [Option<&str>; 4] = [
            None,
            Some("-j DROP"),
            Some("-m comment --comment \"default deny\" -j DROP"),
            Some(
                "-m comment --comment \"say \\\"no\\\" -j ACCEPT\" -j REJECT \
                 --reject-with icmp-host-prohibited",
            ),
        ];
        const OUT: &str = "-s 10.244.0.0/16 -j ACCEPT";
        const IN: &str = "-d 10.244.0.0/16 -j ACCEPT";
        const OUT_C: &str = "-s 10.244.0.0/16 -m comment --comment \"pods out\" -j ACCEPT";
        const IN_C: &str = "-d 10.244.0.0/16 -m comment --comment \"pods in\" -j ACCEPT";
        // (above the deny, below it)
        const ACCEPTS: [(&[&str], &[&str]); 6] = [
            (&[], &[]),
            (&[OUT, IN], &[]),
            (&[OUT_C, IN_C], &[]),
            (&[], &[OUT, IN]),
            (&[], &[OUT_C, IN_C]),
            (&["-s 10.0.0.0/8 -j ACCEPT"], &[]),
        ];
        const J: &str = "-j RUSTKUBE-FORWARD";
        const J_C: &str = "-m comment --comment \"rustkube managed\" -j RUSTKUBE-FORWARD";
        // (at the top, well placed, after the deny)
        type Jumps = (
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
        );
        const JUMPS: [Jumps; 8] = [
            (None, None, None),
            (Some(J), None, None),
            (Some(J_C), None, None),
            (None, Some(J), None),
            (None, Some(J_C), None),
            (None, None, Some(J)),
            (None, None, Some(J_C)),
            (Some(J), Some(J_C), None),
        ];
        let total = 2 * GUARDS.len() * DENIES.len() * ACCEPTS.len() * JUMPS.len() * 2;
        let mut out = Vec::new();
        for n in 0..total {
            let pick = |len: usize, stride: usize| (n / stride) % len;
            let (gi, di) = (pick(GUARDS.len(), 2), pick(DENIES.len(), 8));
            let (ai, ji) = (pick(ACCEPTS.len(), 32), pick(JUMPS.len(), 192));
            let (policy_drop, child) = (n % 2 == 1, pick(2, 1536) == 1);
            let (Some(guards), Some(deny), Some((above, below)), Some((top, mid, late))) = (
                GUARDS.get(gi),
                DENIES.get(di),
                ACCEPTS.get(ai),
                JUMPS.get(ji),
            ) else {
                panic!("index {n}");
            };
            if ji != 0 && !child {
                continue; // a jump needs its chain
            }
            let mut rules: Vec<&str> = Vec::new();
            rules.extend(top);
            rules.extend_from_slice(guards);
            rules.extend_from_slice(above);
            rules.extend(mid);
            rules.extend(deny);
            rules.extend_from_slice(below);
            rules.extend(late);
            out.push((
                policy_drop,
                rules.into_iter().map(str::to_owned).collect(),
                child,
            ));
        }
        out
    }

    /// One F-282/F-283/F-302 matrix shape: the recheck sees ([`drifted`])
    /// a start whose pod traffic is dropped or whose references are wrong;
    /// one [`ensure_with`] pass on the model applies and verifies (never
    /// fails closed) and ends with [`Sim::traffic`] and [`Sim::placement`]
    /// held (one reference in the whole table) and every rule that is not
    /// a reference unchanged; a second pass changes nothing and nothing has
    /// drifted; F-284's `repaired` is set exactly for drifted references;
    /// uninstall applies and leaves no reference, every other rule intact.
    fn check_shape(start: &Sim, ranges: &[Ipv4Cidr]) {
        let shape = start.s_all();
        let fwd = parse_forward(&shape);
        let refs_wrong =
            (fwd.jumps_to_child || !fwd.other_refs.is_empty()) && start.placement().is_err();
        if start.traffic(ranges).is_err() || refs_wrong {
            assert!(
                drifted(&fwd, ranges),
                "F-283/F-302: the recheck must see {:?} / {:?}:\n{shape}",
                start.traffic(ranges),
                start.placement()
            );
        }
        let mut sim = start.clone();
        let out = sim
            .ensure(ranges)
            .unwrap_or_else(|e| panic!("F-282: every read must work: {e}\n{shape}"));
        if let Outcome::FailedClosed { detail } = &out {
            panic!("F-302: a well-formed shape must verify: {detail}\nstart:\n{shape}");
        }
        if let Err(e) = sim.traffic(ranges).and_then(|()| sim.placement()) {
            panic!(
                "F-282/F-283/F-302 invariant broken after a pass: {e}\n{out:?}\nstart:\n\
                 {shape}\nend:\n{}",
                sim.s_all()
            );
        }
        assert_eq!(
            sim.non_refs(),
            start.non_refs(),
            "F-302: a pass changed a rule that is not a reference:\n{shape}"
        );
        if let Outcome::Applied { repaired, .. } = &out {
            assert_eq!(
                *repaired,
                start.child.is_some() && !fwd.jump_well_placed(),
                "F-284 repaired flag:\n{shape}"
            );
        }
        let again = sim.clone().ensure(ranges);
        assert!(
            matches!(again, Ok(Outcome::Unchanged | Outcome::NotNeeded)),
            "a second pass must change nothing: {again:?}\n{}",
            sim.s_all()
        );
        assert!(
            !drifted(&parse_forward(&sim.s_all()), ranges),
            "no drift after a pass:\n{}",
            sim.s_all()
        );
        let mut gone = sim.clone();
        let cmds = removal_cmds(&parse_forward(&gone.s_all()), gone.child.is_some());
        for cmd in cmds {
            gone.apply(&cmd)
                .unwrap_or_else(|e| panic!("F-282: removal must apply: {e}\n{shape}"));
        }
        assert!(
            gone.child.is_none() && gone.refcount() == 0,
            "{}",
            gone.s_all()
        );
        assert_eq!(gone.non_refs(), start.non_refs(), "uninstall: {shape}");
    }

    /// F-282/F-283 (rc11 Astra RC11-01/02), systematically: every shape of
    /// [`f282_shapes`] passes [`check_shape`].
    #[test]
    fn f282_f283_every_forward_shape_ends_placed_with_pod_traffic_accepted() {
        let ranges = [cidr("10.244.0.0/16")];
        let shapes = f282_shapes();
        for (policy_drop, rules, child) in &shapes {
            let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
            let start = Sim::new(*policy_drop, &rules, child.then_some(&ranges[..]));
            check_shape(&start, &ranges);
        }
        println!("F-282/F-283 matrix: {} shapes", shapes.len());
        assert!(shapes.len() > 1000, "{}", shapes.len());
    }

    /// F-302 (rc12 Astra RC12-01) reference shapes, after `-A FORWARD`:
    /// the managed jump plain and commented (quotes, backslashes, `-j`/`-g`
    /// and the chain's name as comment text, two comments, non-ASCII, 203
    /// bytes), packet-qualified (`-s`, `! -s`, `-d`, `-i`, `! -i`, `-o`,
    /// `-p` with `--dport`, conntrack, set, mark, combined plus a comment)
    /// and goto (plain, qualified, commented).
    fn f302_refs() -> Vec<String> {
        let long = format!("{}{}", "c".repeat(200), "end");
        let mut refs: Vec<String> = [
            "-j RUSTKUBE-FORWARD",
            "-m comment --comment \"rustkube managed\" -j RUSTKUBE-FORWARD",
            "-m comment --comment -j -j RUSTKUBE-FORWARD",
            "-m comment --comment RUSTKUBE-FORWARD -j RUSTKUBE-FORWARD",
            "-m comment --comment \"say \\\"hi\\\" \\\\ -g x\" -j RUSTKUBE-FORWARD",
            "-m comment --comment a -m comment --comment b -j RUSTKUBE-FORWARD",
            "-m comment --comment \"pods \u{fc}n\u{ef}c\u{f6}de \u{2713}\" -j RUSTKUBE-FORWARD",
            "-s 10.0.0.0/8 -j RUSTKUBE-FORWARD",
            "! -s 10.0.0.0/8 -j RUSTKUBE-FORWARD",
            "-d 10.244.0.0/16 -j RUSTKUBE-FORWARD",
            "-i eth0 -j RUSTKUBE-FORWARD",
            "! -i docker0 -j RUSTKUBE-FORWARD",
            "-o cni0 -j RUSTKUBE-FORWARD",
            "-p tcp -m tcp --dport 53 -j RUSTKUBE-FORWARD",
            "-p udp -m udp --dport 53 -j RUSTKUBE-FORWARD",
            "-m conntrack --ctstate RELATED,ESTABLISHED -j RUSTKUBE-FORWARD",
            "-m set --match-set pods src -j RUSTKUBE-FORWARD",
            "-m mark --mark 0x1 -j RUSTKUBE-FORWARD",
            "-s 10.0.0.0/8 -i eth0 -m comment --comment \"restored by firewall\" \
             -j RUSTKUBE-FORWARD",
            "-g RUSTKUBE-FORWARD",
            "-s 10.0.0.0/8 -g RUSTKUBE-FORWARD",
            "-m comment --comment x -g RUSTKUBE-FORWARD",
        ]
        .map(str::to_owned)
        .to_vec();
        refs.push(format!("-m comment --comment {long} -j RUSTKUBE-FORWARD"));
        refs
    }

    /// The F-302 matrix: every [`f302_refs`] shape at the top, between two
    /// guards, at the safe place or after the deny (unreachable); alone,
    /// twice, or next to a well-placed managed jump; with no deny or a
    /// plain one; with references in other chains (`DOCKER-USER` ahead of
    /// its own drop; a custom admin chain ahead of its deny and a ufw goto)
    /// or none; policy DROP or ACCEPT. Lookalikes (another chain's name
    /// sharing the prefix, the name as comment or log-prefix text, `-j` as
    /// comment text) sit among the guards and must survive untouched.
    fn f302_shapes() -> Vec<Sim> {
        const LOOKALIKES: [&str; 6] = [
            "-j RUSTKUBE-FORWARD-X",
            "-s 198.51.100.0/24 -m comment --comment RUSTKUBE-FORWARD -j DROP",
            "-s 198.51.100.0/24 -m comment --comment \"-j RUSTKUBE-FORWARD\" -j DROP",
            "-s 198.51.100.0/24 -j LOG --log-prefix RUSTKUBE-FORWARD",
            "-s 198.51.100.0/24 -m comment --comment -j -j DROP",
            "-s 10.244.0.0/16 -d 198.51.100.9/32 -j ACCEPT",
        ];
        let ranges = [cidr("10.244.0.0/16")];
        let mut out = Vec::new();
        for r in f302_refs() {
            for pos in 0..4 {
                for dup in 0..3 {
                    for deny in [false, true] {
                        for others in 0..3 {
                            for policy_drop in [false, true] {
                                let mut rules: Vec<String> = Vec::new();
                                let at = |p: usize, rules: &mut Vec<String>| {
                                    if p == pos {
                                        rules.push(r.clone());
                                        if dup == 1 {
                                            rules.push(r.clone());
                                        }
                                    }
                                };
                                at(0, &mut rules);
                                rules.push("-j DOCKER-USER".to_owned());
                                at(1, &mut rules);
                                rules.push(
                                    "-s 10.244.0.0/16 -d 203.0.113.7/32 -p tcp -m tcp \
                                     --dport 5432 -j DROP"
                                        .to_owned(),
                                );
                                rules.extend(LOOKALIKES.map(str::to_owned));
                                if others == 2 {
                                    rules.push("-j ADMIN-EGRESS".to_owned());
                                    rules.push("-j ufw-user-forward".to_owned());
                                }
                                at(2, &mut rules);
                                if dup == 2 {
                                    rules.push("-j RUSTKUBE-FORWARD".to_owned());
                                }
                                if deny {
                                    rules.push("-j DROP".to_owned());
                                }
                                at(3, &mut rules);
                                let refs: Vec<&str> = rules.iter().map(String::as_str).collect();
                                let mut sim = Sim::new(policy_drop, &refs, Some(&ranges))
                                    .with_chain("RUSTKUBE-FORWARD-X", &[])
                                    .with_chain("ADMIN-EGRESS", &[]);
                                let docker_user: &[&str] = if others == 1 {
                                    &[
                                        "-j RUSTKUBE-FORWARD",
                                        "-s 10.244.0.0/16 -d 192.0.2.2/32 -p tcp -m tcp \
                                         --dport 8080 -j DROP",
                                        "-j RETURN",
                                    ]
                                } else {
                                    &[
                                        "-s 10.244.0.0/16 -d 192.0.2.2/32 -p tcp -m tcp \
                                         --dport 8080 -j DROP",
                                        "-j RETURN",
                                    ]
                                };
                                sim = sim.with_chain("DOCKER-USER", docker_user);
                                if others == 2 {
                                    sim.others.retain(|(c, _)| c != "ADMIN-EGRESS");
                                    sim = sim
                                        .with_chain(
                                            "ADMIN-EGRESS",
                                            &["-s 10.244.0.0/16 -j RUSTKUBE-FORWARD", "-j DROP"],
                                        )
                                        .with_chain(
                                            "ufw-user-forward",
                                            &["-s 10.0.0.0/8 -g RUSTKUBE-FORWARD"],
                                        );
                                }
                                out.push(sim);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// F-302 (rc12 Astra RC12-01, P0): every reference shape of
    /// [`f302_shapes`] ends as the single managed jump ([`check_shape`]),
    /// lookalikes untouched. Before the fix a packet-qualified or goto
    /// reference was neither a guard nor a jump and survived every pass.
    #[test]
    fn f302_every_reference_shape_ends_as_the_single_managed_jump() {
        let ranges = [cidr("10.244.0.0/16")];
        let shapes = f302_shapes();
        for start in &shapes {
            check_shape(start, &ranges);
        }
        println!("F-302 matrix: {} shapes", shapes.len());
        assert!(shapes.len() > 3000, "{}", shapes.len());
    }

    /// The well-placed managed jump in a DROP-policy FORWARD with our
    /// accepts: the state a verified pass leaves.
    fn f302_verified() -> Sim {
        let ranges = [cidr("10.244.0.0/16")];
        Sim::new(
            true,
            &["-j DOCKER-USER", "-j RUSTKUBE-FORWARD"],
            Some(&ranges),
        )
        .with_chain("DOCKER-USER", &["-j RETURN"])
    }

    /// F-302: the kernel count is the safety net. An unreadable or missing
    /// `(N references)` header, or a count the parse does not explain (a
    /// reference the parser cannot see), fails closed: the accepts are
    /// flushed and no reference is touched.
    #[test]
    fn f302_unverifiable_references_fail_closed() {
        let ranges = [cidr("10.244.0.0/16")];
        let headers = [
            Some("Chain RUSTKUBE-FORWARD (one references)"),
            Some("Chain RUSTKUBE-FORWARD (1 reference)"),
            Some("Chain RUSTKUBE-FORWARD"),
            Some(""),
            Some("Chain RUSTKUBE-FORWARD-X (1 references)"),
            Some("Chain RUSTKUBE-FORWARD (-1 references)"),
            None,
        ];
        for header in headers {
            let mut sim = f302_verified();
            match header {
                Some(h) => sim.header = Some(h.to_owned()),
                // A count the parse does not explain.
                None => sim.hidden_refs = 1,
            }
            let forward = sim.forward.clone();
            let out = sim.ensure(&ranges).unwrap();
            let Outcome::FailedClosed { detail } = &out else {
                panic!("F-302: {header:?} must fail closed, got {out:?}");
            };
            assert!(detail.contains("flushed"), "{detail}");
            assert_eq!(sim.child.as_deref(), Some(&[][..]), "accepts flushed");
            assert_eq!(sim.forward, forward, "no reference touched: {header:?}");
        }
        // The same model with a readable count verifies.
        let mut ok = f302_verified();
        assert_eq!(ok.ensure(&ranges), Ok(Outcome::Unchanged));
        assert_eq!(
            parse_refcount(CHILD_CHAIN, "Chain RUSTKUBE-FORWARD (12 references)\nx"),
            Some(12)
        );
    }

    /// F-302: the recheck also acts on the accepts themselves. A reload
    /// that restores the chain flushed behind a well-placed jump, and a
    /// pass that failed closed, are both retried within [`RECHECK`] (not
    /// only at the next full pass), though FORWARD has not drifted.
    #[test]
    fn f302_recheck_restores_a_flushed_chain() {
        let ranges = [cidr("10.244.0.0/16")];
        let needed = |sim: &mut Sim| {
            let obs = observe(sim).unwrap().expect("iptables");
            (recheck_needed(&obs, &ranges), drifted(&obs.fwd, &ranges))
        };
        let mut sim = f302_verified();
        assert_eq!(sim.ensure(&ranges), Ok(Outcome::Unchanged));
        assert_eq!(needed(&mut sim), (false, false), "a verified table");
        // A reload restores the chain empty; the jump stays well placed.
        sim.child = Some(Vec::new());
        assert_eq!(
            needed(&mut sim),
            (true, false),
            "flushed: FORWARD alone misses it"
        );
        let out = sim.ensure(&ranges).unwrap();
        assert!(matches!(out, Outcome::Applied { .. }), "{out:?}");
        assert_eq!(needed(&mut sim), (false, false), "accepts restored");
        // A stale range (a resize) is refreshed the same way.
        sim.child = Some(vec![words_of(CHILD_CHAIN, "-s 10.99.0.0/16 -j ACCEPT")]);
        assert_eq!(needed(&mut sim), (true, false));
        // A pass that failed closed is retried once the table verifies.
        sim.hidden_refs = 1;
        assert!(matches!(
            sim.ensure(&ranges),
            Ok(Outcome::FailedClosed { .. })
        ));
        sim.hidden_refs = 0;
        assert_eq!(needed(&mut sim), (true, false), "failed closed: retried");
        let out = sim.ensure(&ranges).unwrap();
        assert!(matches!(out, Outcome::Applied { .. }), "{out:?}");
        assert_eq!(needed(&mut sim), (false, false));
    }

    /// F-302b: a read that fails (`iptables -S` exiting non-zero or not
    /// running at all, or the `-L` count not running) fails closed like an
    /// unverified table: retried after a backoff, then the accepts are
    /// flushed and no reference is touched; never an error that keeps the
    /// previous accepts. One failed read followed by a good one verifies.
    #[test]
    fn f302b_a_failed_read_fails_closed_after_backoff() {
        let ranges = [cidr("10.244.0.0/16")];
        for (read_io, list_io) in [(false, false), (true, false), (false, true)] {
            let mut sim = f302_verified();
            if list_io {
                sim.list_io = true;
            } else {
                sim.failing_reads = usize::MAX;
                sim.read_io = read_io;
            }
            let forward = sim.forward.clone();
            let out = sim.ensure(&ranges);
            let Ok(Outcome::FailedClosed { detail }) = &out else {
                panic!("F-302b: io={read_io} list={list_io} must fail closed, got {out:?}");
            };
            assert!(detail.contains("its accepts were flushed"), "{detail}");
            assert_eq!(sim.child.as_deref(), Some(&[][..]), "accepts flushed");
            assert_eq!(sim.forward, forward, "no reference touched");
            assert_eq!(sim.backoffs, [1, 2], "a backoff before each retry");
        }
        // A transient failure: retried after one backoff, then verified.
        let mut sim = f302_verified();
        sim.failing_reads = 1;
        assert_eq!(sim.ensure(&ranges), Ok(Outcome::Unchanged));
        assert_eq!(sim.backoffs, [1]);
        // A clean pass never waits.
        let mut sim = f302_verified();
        assert_eq!(sim.ensure(&ranges), Ok(Outcome::Unchanged));
        assert!(sim.backoffs.is_empty());
        let total: std::time::Duration = (1..ATTEMPTS).map(backoff_delay).sum();
        assert!(total < RECHECK, "{total:?}");
    }

    /// F-302: a table another tool rewrites between our read and our
    /// mutations is re-read and fixed, not reported as done; a delete
    /// whose argv does not round-trip fails closed after [`ATTEMPTS`].
    #[test]
    fn f302_a_changed_table_is_retried_and_a_stuck_delete_fails_closed() {
        let ranges = [cidr("10.244.0.0/16")];
        let mut sim = Sim::new(true, &["-s 10.0.0.0/8 -j RUSTKUBE-FORWARD"], Some(&ranges));
        sim.interfere = Some(words_of("FORWARD", "-j ufw-after-forward"));
        let out = sim.ensure(&ranges).unwrap();
        assert!(matches!(out, Outcome::Applied { .. }), "{out:?}");
        assert!(sim.interfere.is_none(), "the race happened");
        sim.placement().unwrap();
        assert!(
            sim.s_all()
                .contains("-A FORWARD -j ufw-after-forward\n-A FORWARD -j RUSTKUBE-FORWARD"),
            "the jump follows the rule appended meanwhile:\n{}",
            sim.s_all()
        );

        let mut stuck = Sim::new(true, &["-s 10.0.0.0/8 -j RUSTKUBE-FORWARD"], Some(&ranges));
        stuck.undeletable = Some(words_of("FORWARD", "-s 10.0.0.0/8 -j RUSTKUBE-FORWARD"));
        let out = stuck.ensure(&ranges).unwrap();
        let Outcome::FailedClosed { detail } = &out else {
            panic!("a stuck delete must fail closed: {out:?}");
        };
        assert!(
            detail.contains("Bad rule") && detail.contains("flushed"),
            "{detail}"
        );
        assert_eq!(stuck.child.as_deref(), Some(&[][..]));
    }

    /// F-305 (rc12 Astra RC12-04): a pass after the whole managed state
    /// vanished (a firewall replaced the table) is a repair, logged at
    /// WARN, when this process installed it; after a restart (flag false)
    /// the same state is a first install, logged at INFO.
    #[test]
    fn f305_reinstall_after_total_removal_is_a_repair_only_after_install() {
        let ranges = [cidr("10.244.0.0/16")];
        let installed = std::sync::atomic::AtomicBool::new(false);
        let bare = Sim::new(true, &["-j DOCKER-USER"], None);
        let mut sim = bare.clone();
        let first = ensure_with(&mut sim, &ranges, &installed).unwrap();
        assert!(
            matches!(
                first,
                Outcome::Applied {
                    repaired: false,
                    ..
                }
            ),
            "{first:?}"
        );
        assert!(installed.load(std::sync::atomic::Ordering::Relaxed));
        let mut wiped = bare.clone();
        let again = ensure_with(&mut wiped, &ranges, &installed).unwrap();
        assert!(
            matches!(again, Outcome::Applied { repaired: true, .. }),
            "F-305: {again:?}"
        );
        let line = applied_line(true, "x", "10.244.0.0/16", 0);
        assert!(line.starts_with("outcome=repaired "), "{line}");
        let restarted = std::sync::atomic::AtomicBool::new(false);
        let mut wiped = bare;
        let fresh = ensure_with(&mut wiped, &ranges, &restarted).unwrap();
        assert!(
            matches!(
                fresh,
                Outcome::Applied {
                    repaired: false,
                    ..
                }
            ),
            "after a restart a missing chain is a first install: {fresh:?}"
        );
    }

    /// F-282/F-283/F-284 on a real kernel, inside
    /// [`f270_docker_user_still_drops_pod_traffic_netns`] after the F-273
    /// steps (jump well placed behind the 9090 drop and ufw's chain, in host
    /// netns `h`, pod netns `a`).
    fn f282_f283_commented_rules_netns(h: &str, a: &str, child: &dyn Fn(&str) -> String) {
        let ipt = |args: &[&str]| {
            let mut v = vec!["ip", "netns", "exec", h, "iptables", "-w", "5"];
            v.extend_from_slice(args);
            run(&v)
        };
        let jumps = |fwd: &str| parse_forward(fwd).child_jumps;
        // F-282: a firewall reload restores our jump with a comment, at the
        // top, ahead of the administrator's 9090 drop.
        for j in jumps(&ipt(&["-S", "FORWARD"])) {
            let del = j.delete_cmd();
            ipt(&del.iter().map(String::as_str).collect::<Vec<_>>());
        }
        ipt(&[
            "-I",
            "FORWARD",
            "1",
            "-m",
            "comment",
            "--comment",
            // `iptables -S` escapes `"`, `'` and `\` in it.
            "rustkube \"managed\" it's a \\ jump",
            "-j",
            CHILD_CHAIN,
        ]);
        assert!(
            reaches(a, "192.0.2.2", 9090),
            "the commented jump at the top bypasses the drop"
        );
        let out = child("recheck");
        let fwd = ipt(&["-S", "FORWARD"]);
        assert!(
            !reaches(a, "192.0.2.2", 9090),
            "F-282: the recheck must move the commented jump behind the admin's drop: \
             {fwd}\n{out}"
        );
        assert!(
            parse_forward(&fwd).jump_well_placed() && !fwd.contains("managed"),
            "{fwd}"
        );
        assert!(
            out.lines()
                .any(|l| l.contains("level=WARN") && l.contains("outcome=repaired")),
            "F-284: a drift repair is logged at WARN: {out}"
        );
        assert!(
            reaches(a, "10.42.1.2", 80),
            "pod -> pod still passes: {fwd}"
        );
        // F-283: a fresh install where stale commented pod accepts sit
        // below a commented terminal deny (a migrated host).
        child("remove");
        ipt(&[
            "-A",
            "FORWARD",
            "-m",
            "comment",
            "--comment",
            "deny all",
            "-j",
            "DROP",
        ]);
        for dir in ["-s", "-d"] {
            ipt(&[
                "-A",
                "FORWARD",
                dir,
                "10.42.0.0/16",
                "-m",
                "comment",
                "--comment",
                "stale pod accept",
                "-j",
                "ACCEPT",
            ]);
        }
        assert!(
            !reaches(a, "10.42.1.2", 80),
            "the deny drops pod -> pod before RustKube"
        );
        let out = child("ensure");
        let fwd = ipt(&["-S", "FORWARD"]);
        assert!(
            reaches(a, "10.42.1.2", 80),
            "F-283: accepts below the deny are no coverage, the jump must be installed: \
             {fwd}\n{out}"
        );
        assert!(parse_forward(&fwd).jump_well_placed(), "{fwd}");
        assert!(
            !reaches(a, "192.0.2.2", 9090),
            "the admin's drop still applies: {fwd}"
        );
        // A reload that drops only our jump: the recheck re-adds it.
        for j in jumps(&fwd) {
            let del = j.delete_cmd();
            ipt(&del.iter().map(String::as_str).collect::<Vec<_>>());
        }
        assert!(!reaches(a, "10.42.1.2", 80), "jump gone: dropped");
        let out = child("recheck");
        let fwd = ipt(&["-S", "FORWARD"]);
        assert!(
            reaches(a, "10.42.1.2", 80),
            "F-283: the recheck must re-add the jump: {fwd}\n{out}"
        );
    }

    /// Env var naming the step [`f270_netns_child`] runs inside the test's
    /// host namespace (`ensure` / `remove`).
    const NETNS_CHILD_ENV: &str = "RK_F270_NETNS_CHILD";

    /// Run by [`f270_docker_user_still_drops_pod_traffic_netns`] through
    /// `ip netns exec <host> <this test binary>`, so `iptables` runs there.
    #[test]
    #[ignore = "helper: run only by the netns test, inside its host namespace"]
    fn f270_netns_child() {
        let ranges = [cidr("10.42.0.0/16")];
        match std::env::var(NETNS_CHILD_ENV).as_deref() {
            Ok("ensure") => {
                let out = ensure(&ranges).unwrap_or_else(|e| panic!("ensure: {e}"));
                println!("RK_F270_CHILD ensure {out:?}");
            }
            Ok("remove") => {
                let out = remove("iptables").unwrap_or_else(|e| panic!("remove: {e}"));
                println!("RK_F270_CHILD remove {out}");
            }
            Ok("recheck") => {
                recheck_logged(&ranges);
                println!("RK_F270_CHILD recheck");
            }
            _ => {}
        }
    }

    /// Runs [`f270_netns_child`]'s `step` in netns `h` (this test binary,
    /// `exe`) and returns its output; `<step>-unreadable` runs `step` with
    /// `unreadable` as `PATH` ([`unreadable_path`], F-302b).
    fn netns_child(h: &str, exe: &std::path::Path, unreadable: &str, step: &str) -> String {
        let (step, path) = step
            .strip_suffix("-unreadable")
            .map_or((step, None), |s| (s, Some(unreadable)));
        let out = Command::new("ip")
            .envs(path.map(|p| ("PATH", p)))
            .args(["netns", "exec", h])
            .arg(exe)
            .args([
                "forward_accept::tests::f270_netns_child",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env(NETNS_CHILD_ENV, step)
            .output()
            .unwrap_or_else(|e| panic!("{step}: {e}"));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains(&format!("RK_F270_CHILD {step}")),
            "{step}: {text}"
        );
        text
    }

    /// F-302b: writes an `iptables` into a new directory whose `-S` fails
    /// (everything else goes to the real one) and returns the directory and
    /// a `PATH` with it first: a
    /// netns step named `<step>-unreadable` runs `<step>` with it.
    fn unreadable_path() -> (tempfile::TempDir, String) {
        let shim = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let dir = shim.path();
        let real = run(&["sh", "-c", "command -v iptables"]);
        let script = dir.join("iptables");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do\n  [ \"$a\" = -S ] && \
                 {{ echo 'injected: -S fails' >&2; exit 4; }}\ndone\nexec {} \"$@\"\n",
                real.trim()
            ),
        )
        .unwrap_or_else(|e| panic!("shim: {e}"));
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap_or_else(|e| panic!("shim: {e}"));
        let path = format!(
            "{}:{}",
            dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        (shim, path)
    }

    /// Network namespaces made by the netns test, deleted on drop.
    struct Netns(Vec<String>);

    impl Drop for Netns {
        fn drop(&mut self) {
            for ns in &self.0 {
                drop(Command::new("ip").args(["netns", "del", ns]).status());
            }
        }
    }

    fn on_path(tool: &str) -> bool {
        std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
    }

    fn run(args: &[&str]) -> String {
        let (prog, rest) = args
            .split_first()
            .unwrap_or_else(|| panic!("empty command"));
        let out = Command::new(prog)
            .args(rest)
            .output()
            .unwrap_or_else(|e| panic!("{args:?}: {e}"));
        assert!(
            out.status.success(),
            "{args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// `true` when a TCP SYN from netns `from` reaches `ip:port` (refused
    /// or accepted), `false` when it is dropped on the way (2 s timeout).
    fn reaches(from: &str, ip: &str, port: u16) -> bool {
        let st = Command::new("ip")
            .args(["netns", "exec", from, "timeout", "2", "bash", "-c"])
            .arg(format!("exec 3<>/dev/tcp/{ip}/{port}"))
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("connect {from} -> {ip}:{port}: {e}"));
        st.code() != Some(124)
    }

    /// F-273, inside [`f270_docker_user_still_drops_pod_traffic_netns`]
    /// (jump well placed in host netns `h`, pod netns `a`): filtering rules
    /// appended after the jump apply to pods once [`recheck_logged`] ran.
    fn f273_recheck_honours_appended_filters(h: &str, a: &str, child: &dyn Fn(&str) -> String) {
        let ipt = |args: &[&str]| {
            let mut v = vec!["ip", "netns", "exec", h, "iptables", "-w", "5"];
            v.extend_from_slice(args);
            run(&v)
        };
        // F-273: an administrator's drop appended after our jump (no known
        // chain prefix) is bypassed by it until the recheck moves the jump.
        ipt(&[
            "-A",
            "FORWARD",
            "-s",
            "10.42.0.0/16",
            "-d",
            "192.0.2.2",
            "-p",
            "tcp",
            "--dport",
            "9090",
            "-j",
            "DROP",
        ]);
        assert!(
            reaches(a, "192.0.2.2", 9090),
            "the appended drop is behind the jump"
        );
        child("recheck");
        let fwd = ipt(&["-S", "FORWARD"]);
        assert!(
            !reaches(a, "192.0.2.2", 9090),
            "F-273: the admin's appended drop must apply to pods after the recheck: {fwd}"
        );
        assert!(
            reaches(a, "10.42.1.2", 80),
            "pod -> pod still passes: {fwd}"
        );
        assert!(parse_forward(&fwd).jump_well_placed(), "{fwd}");
        // ufw re-appending its jumps (`ufw reload`) after ours.
        ipt(&["-N", "ufw-before-forward"]);
        ipt(&[
            "-A",
            "ufw-before-forward",
            "-s",
            "10.42.0.0/16",
            "-d",
            "192.0.2.2",
            "-p",
            "tcp",
            "--dport",
            "7070",
            "-j",
            "DROP",
        ]);
        ipt(&["-A", "FORWARD", "-j", "ufw-before-forward"]);
        child("recheck");
        let fwd = ipt(&["-S", "FORWARD"]);
        assert!(
            !reaches(a, "192.0.2.2", 7070),
            "F-273: ufw's re-appended chain must apply to pods after the recheck: {fwd}"
        );
        assert!(
            reaches(a, "192.0.2.2", 80),
            "pod -> internet still passes: {fwd}"
        );
        // Well placed: the recheck is a read-only no-op.
        child("recheck");
        assert_eq!(ipt(&["-S", "FORWARD"]), fwd);
        f282_f283_commented_rules_netns(h, a, child);
        f302_references_netns(h, a, child);
        f302_refcount_header_netns(h);
    }

    /// F-302 on a real kernel, after the F-282 steps (verified state, the
    /// administrator's 9090 drop in FORWARD and `DOCKER-USER`'s 8080
    /// drop): a packet-qualified, a goto and a `DOCKER-USER` reference each
    /// bypass a drop until the recheck deletes it by its exact argv,
    /// leaving the kernel's count at 1; the chain's name as comment text
    /// on an administrator's drop is not a reference and stays.
    fn f302_references_netns(h: &str, a: &str, child: &dyn Fn(&str) -> String) {
        let ipt = |args: &[&str]| {
            let mut v = vec!["ip", "netns", "exec", h, "iptables", "-w", "5"];
            v.extend_from_slice(args);
            run(&v)
        };
        let refcount = || parse_refcount(CHILD_CHAIN, &ipt(&["-L", CHILD_CHAIN, "-n"]));
        assert_eq!(refcount(), Some(1), "{}", ipt(&["-S"]));
        let cases: [(&[&str], u16); 3] = [
            (
                &[
                    "-I",
                    "FORWARD",
                    "1",
                    "-s",
                    "10.42.0.0/16",
                    "-m",
                    "comment",
                    "--comment",
                    "restored by firewall",
                    "-j",
                    CHILD_CHAIN,
                ],
                9090,
            ),
            (&["-I", "FORWARD", "1", "-i", "ha", "-g", CHILD_CHAIN], 9090),
            (
                &[
                    "-I",
                    "DOCKER-USER",
                    "1",
                    "-s",
                    "10.42.0.0/16",
                    "-j",
                    CHILD_CHAIN,
                ],
                8080,
            ),
        ];
        for (rule, port) in cases {
            ipt(rule);
            assert!(
                reaches(a, "192.0.2.2", port),
                "F-302: {rule:?} bypasses the drop on {port} before the fix"
            );
            assert_eq!(refcount(), Some(2), "{}", ipt(&["-S"]));
            let out = child("recheck");
            let all = ipt(&["-S"]);
            assert!(
                !reaches(a, "192.0.2.2", port),
                "F-302: the recheck must delete {rule:?}: {all}\n{out}"
            );
            assert!(reaches(a, "10.42.1.2", 80), "pod -> pod: {all}");
            assert_eq!(refcount(), Some(1), "{all}");
            assert!(parse_forward(&all).jump_well_placed(), "{all}");
        }
        let lookalike = [
            "FORWARD",
            "-s",
            "10.42.0.0/16",
            "-d",
            "192.0.2.2",
            "-p",
            "tcp",
            "--dport",
            "7071",
            "-m",
            "comment",
            "--comment",
            CHILD_CHAIN,
            "-j",
            "DROP",
        ];
        ipt(&[&["-I"][..], &lookalike[..1], &["1"], &lookalike[1..]].concat());
        let before = ipt(&["-S"]);
        let out = child("ensure");
        assert!(out.contains("Unchanged"), "{out}");
        assert_eq!(ipt(&["-S"]), before, "a lookalike is not a reference");
        assert!(!reaches(a, "192.0.2.2", 7071));
        ipt(&[&["-D"][..], &lookalike[..]].concat());
        // A reload restoring the chain flushed behind the well-placed jump:
        // the recheck restores the accepts (not only the next full pass).
        ipt(&["-F", CHILD_CHAIN]);
        assert!(!reaches(a, "10.42.1.2", 80), "flushed: pod -> pod dropped");
        let out = child("recheck");
        let all = ipt(&["-S"]);
        assert!(
            reaches(a, "10.42.1.2", 80),
            "F-302: recheck refills: {all}\n{out}"
        );
        assert_eq!(refcount(), Some(1), "{all}");
        // F-302b: a table that cannot be read fails closed (accepts flushed,
        // no reference touched, ERROR logged); the next readable recheck
        // restores the accepts.
        let fwd = ipt(&["-S", "FORWARD"]);
        let out = child("recheck-unreadable");
        let all = ipt(&["-S"]);
        assert!(
            !reaches(a, "10.42.1.2", 80),
            "F-302b: an unreadable table must fail closed: {all}\n{out}"
        );
        assert!(out.contains("forward_accept_unverified"), "{out}");
        assert!(out.contains("injected: -S fails"), "{out}");
        assert_eq!(ipt(&["-S", "FORWARD"]), fwd, "no reference touched");
        let out = child("recheck");
        let all = ipt(&["-S"]);
        assert!(
            reaches(a, "10.42.1.2", 80),
            "F-302b: the next readable recheck restores: {all}\n{out}"
        );
        assert_eq!(refcount(), Some(1), "{all}");
        println!("RK_F302_NETNS ok");
    }

    /// F-302: the `(N references)` header [`parse_refcount`] reads, from
    /// both iptables backends (required under `RK_REQUIRE_NETNS_TESTS`).
    fn f302_refcount_header_netns(h: &str) {
        for tool in ["iptables-nft", "iptables-legacy"] {
            if !on_path(tool) {
                assert!(
                    std::env::var_os("RK_REQUIRE_NETNS_TESTS").is_none(),
                    "RK_REQUIRE_NETNS_TESTS is set but {tool} is missing"
                );
                eprintln!("SKIP F-302 refcount header on {tool}");
                continue;
            }
            let t = |args: &[&str]| {
                let mut v = vec!["ip", "netns", "exec", h, tool, "-w", "5"];
                v.extend_from_slice(args);
                run(&v)
            };
            let count = || parse_refcount("RKF302-T", &t(&["-L", "RKF302-T", "-n"]));
            t(&["-N", "RKF302-T"]);
            assert_eq!(count(), Some(0), "{tool}");
            t(&["-A", "INPUT", "-s", "203.0.113.0/24", "-j", "RKF302-T"]);
            t(&["-A", "INPUT", "-s", "203.0.113.1/32", "-g", "RKF302-T"]);
            let list = t(&["-L", "RKF302-T", "-n"]);
            assert_eq!(parse_refcount("RKF302-T", &list), Some(2), "{tool}: {list}");
            t(&["-D", "INPUT", "-s", "203.0.113.0/24", "-j", "RKF302-T"]);
            t(&["-D", "INPUT", "-s", "203.0.113.1/32", "-g", "RKF302-T"]);
            assert_eq!(count(), Some(0), "{tool}");
            t(&["-X", "RKF302-T"]);
            println!(
                "RK_F302_REFCOUNT {tool} ok: {}",
                list.lines().next().unwrap_or("")
            );
        }
    }

    /// F-270, on a real kernel: a host whose FORWARD policy is DROP with a
    /// `DOCKER-USER` rule that drops pod traffic to one port. With the
    /// accepts installed, pod -> pod and pod -> "internet" pass, but the
    /// `DOCKER-USER` drop still applies; removal leaves no trace. Needs root,
    /// `ip`, `iptables`, `bash` and `timeout`: skipped otherwise, unless
    /// `RK_REQUIRE_NETNS_TESTS=1` (then a missing prerequisite fails).
    #[test]
    fn f270_docker_user_still_drops_pod_traffic_netns() {
        let tools = ["ip", "iptables", "bash", "timeout"];
        let missing: Vec<&str> = tools.into_iter().filter(|t| !on_path(t)).collect();
        if !rustix::process::geteuid().is_root() || !missing.is_empty() {
            let why = format!(
                "root={} missing={missing:?}",
                rustix::process::geteuid().is_root()
            );
            assert!(
                std::env::var_os("RK_REQUIRE_NETNS_TESTS").is_none(),
                "RK_REQUIRE_NETNS_TESTS is set but {why}"
            );
            eprintln!("SKIP f270_docker_user_still_drops_pod_traffic_netns: {why}");
            return;
        }
        let id = std::process::id();
        let names = ["h", "a", "b", "i"].map(|n| format!("rkf270-{n}-{id}"));
        let _guard = Netns(names.to_vec());
        let [h, a, b, i] = names.each_ref().map(String::as_str);
        for ns in [h, a, b, i] {
            run(&["ip", "netns", "add", ns]);
        }
        let wire = |pod: &str, dev: &str, host_ip: &str, pod_ip: &str, gw: &str| {
            run(&[
                "ip", "-n", h, "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns",
                pod,
            ]);
            run(&["ip", "-n", h, "addr", "add", host_ip, "dev", dev]);
            run(&["ip", "-n", h, "link", "set", dev, "up"]);
            run(&["ip", "-n", pod, "addr", "add", pod_ip, "dev", "eth0"]);
            run(&["ip", "-n", pod, "link", "set", "eth0", "up"]);
            run(&["ip", "-n", pod, "link", "set", "lo", "up"]);
            run(&["ip", "-n", pod, "route", "add", "default", "via", gw]);
        };
        wire(a, "ha", "10.42.0.1/24", "10.42.0.2/24", "10.42.0.1");
        wire(b, "hb", "10.42.1.1/24", "10.42.1.2/24", "10.42.1.1");
        wire(i, "hi", "192.0.2.1/24", "192.0.2.2/24", "192.0.2.1");
        run(&[
            "ip",
            "netns",
            "exec",
            h,
            "sh",
            "-c",
            "echo 1 > /proc/sys/net/ipv4/ip_forward",
        ]);
        let ipt = |args: &[&str]| {
            let mut v = vec!["ip", "netns", "exec", h, "iptables", "-w", "5"];
            v.extend_from_slice(args);
            run(&v)
        };
        // Docker's shape: policy DROP, DOCKER-USER first, closing 8080.
        ipt(&["-P", "FORWARD", "DROP"]);
        ipt(&["-N", "DOCKER-USER"]);
        ipt(&[
            "-A",
            "DOCKER-USER",
            "-s",
            "10.42.0.0/16",
            "-d",
            "192.0.2.2",
            "-p",
            "tcp",
            "--dport",
            "8080",
            "-j",
            "DROP",
        ]);
        ipt(&["-A", "DOCKER-USER", "-j", "RETURN"]);
        ipt(&["-A", "FORWARD", "-j", "DOCKER-USER"]);
        assert!(
            !reaches(a, "10.42.1.2", 80),
            "policy DROP must drop pod -> pod before RustKube"
        );

        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
        let (_shim, unreadable) = unreadable_path();
        let child = |step: &str| netns_child(h, &exe, &unreadable, step);
        let applied = child("ensure");
        assert!(applied.contains("Applied"), "{applied}");
        let fwd = ipt(&["-S", "FORWARD"]);
        assert!(reaches(a, "10.42.1.2", 80), "pod -> pod: {fwd}");
        assert!(reaches(a, "192.0.2.2", 80), "pod -> internet: {fwd}");
        assert!(
            !reaches(a, "192.0.2.2", 8080),
            "DOCKER-USER's drop must still apply to pods (F-270): {fwd}"
        );
        assert!(parse_forward(&fwd).jump_well_placed(), "{fwd}");
        // A second pass changes nothing.
        assert!(child("ensure").contains("Unchanged"));

        f273_recheck_honours_appended_filters(h, a, &child);

        child("remove");
        let all = ipt(&["-S"]);
        assert!(!all.contains(CHILD_CHAIN), "residue after remove: {all}");
        assert!(
            !reaches(a, "10.42.1.2", 80),
            "pod -> pod dropped again after remove"
        );
        println!("RK_F270_NETNS ok");
    }

    fn chain(family: u8, table: &str, name: &str, policy: u32) -> ChainInfo {
        ChainInfo {
            family,
            table: table.to_owned(),
            name: name.to_owned(),
            hooknum: Some(NF_INET_FORWARD),
            priority: Some(0),
            policy: Some(policy),
            chain_type: Some("filter".to_owned()),
        }
    }

    #[test]
    fn only_non_iptables_forward_drops_are_reported_with_an_nft_fix() {
        let chains = [
            chain(NFPROTO_IPV4, "filter", "FORWARD", NF_DROP),
            chain(NFPROTO_INET, "filter", "forward", NF_DROP),
            chain(NFPROTO_INET, "firewalld", "filter_FORWARD", NF_ACCEPT),
        ];
        assert_eq!(unfixable_drops(&chains, true), ["inet filter forward"]);
        // No iptables binary: Docker's iptables-nft chain cannot be fixed either.
        assert_eq!(
            unfixable_drops(&chains, false),
            ["ip filter FORWARD", "inet filter forward"]
        );
        assert_eq!(
            manual_fix("inet filter forward", &[cidr("10.244.0.0/16")]),
            "nft add rule inet filter forward ip saddr 10.244.0.0/16 accept; \
             nft add rule inet filter forward ip daddr 10.244.0.0/16 accept"
        );
    }
}
