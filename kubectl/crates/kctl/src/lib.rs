//! Independent high-performance Rust `kubectl` (`kctl`) CLI entry primitives.
//!
//! Enforces RustKube's cold/hot split and zero-allocation argv routing so
//! `kctl version --client`, `kctl --help`, and `kctl __complete` complete in `< 3 ms`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod completion;
mod dispatch;
mod kuberc;
mod parser;
pub mod plugin;
mod tty;

use std::fmt;
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

use kctl_cmd_core::CmdErrorKind;
use kctl_kustomize::{BuildOptions, LoadRestrictions, build_yaml};

use crate::completion::CompletionShell;

/// Client version metadata reported by `kctl version --client`.
pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default maximum retained capacity for [`ScratchBuf`] before shrinking.
pub const SCRATCH_MAX_RETAIN_BYTES: usize = 64 * 1024;

const HELP_HEAD: &str = concat!(
    "kctl ",
    env!("CARGO_PKG_VERSION"),
    " — independent Rust kubectl\n\
Usage:\n  \
kctl [command] [flags]\n\n\
Core Commands:\n  \
get             Display one or many resources\n  \
apply           Apply a configuration to a resource by file name or stdin\n  \
kustomize       Build a kustomization target from a directory\n  \
delete          Delete resources by file names, resources and names, or selectors\n  \
patch           Update fields of a resource\n  \
create          Create a resource from a file or from stdin\n  \
replace         Replace a resource by file name or stdin\n  \
diff            Diff the live version against a would-be applied version\n  \
wait            Wait for a specific condition on one or many resources\n  \
label           Update the labels on a resource\n  \
annotate        Update the annotations on a resource\n  \
config          "
);

/// What `kubectl get --help` prints in upstream v1.37.3.
const HELP_GET: &str = include_str!("help/get.txt");

const HELP_TAIL: &str = "\n  \
api-resources   Print the supported API resources on the server\n  \
api-versions    Print the supported API versions on the server\n  \
version         Print the client and server version information\n  \
completion      Output shell completion code for bash, zsh, fish, or powershell\n  \
plugin          Provides utilities for interacting with plugins\n\n\
Workload & Admin Commands:\n  \
describe        Show details of a specific resource or group of resources\n  \
explain         Documentation of resources, fields, and field paths\n  \
rollout         Manage the rollout of a resource (status, restart, pause, resume, history, undo)\n  \
scale           Set a new size for a resource\n  \
autoscale       Auto-scale a Deployment, ReplicaSet, StatefulSet, or ReplicationController\n  \
set             Set specific features on objects (image, env, resources, selector, serviceaccount, subject)\n  \
expose          Expose a resource as a new Kubernetes service\n  \
run             Run a particular image on the cluster\n  \
top             Display resource usage (nodes, pods)\n  \
events          List events for the cluster\n  \
auth            Inspect authorization (can-i, whoami)\n  \
certificate     Modify certificate signing requests (approve, deny)\n  \
cordon          Mark node as unschedulable\n  \
uncordon        Mark node as schedulable\n  \
drain           Drain node in preparation for maintenance\n  \
taint           Update the taints on one or more nodes\n  \
cluster-info    Display cluster information\n  \
edit            Edit a resource on the server\n\n\
Streaming & Interactive Commands:\n  \
logs            Print the logs for a container in a pod\n  \
exec            Execute a command in a container\n  \
attach          Attach to a running container\n  \
port-forward    Forward one or more local ports to a pod\n  \
cp              Copy files between local filesystem and pods\n  \
debug           Create debugging sessions for workloads and nodes\n  \
proxy           Run a proxy to the Kubernetes API server\n\n\
Global Flags:\n  \
--kubeconfig string          Path to the kubeconfig file to use\n  \
--context string             The name of the kubeconfig context to use\n  \
-n, --namespace string       The namespace scope for this request\n  \
-A, --all-namespaces         Across all namespaces\n  \
-s, --server string          The address and port of the Kubernetes API server\n  \
--token string               Bearer token for authentication\n  \
--insecure-skip-tls-verify   Skip TLS certificate verification\n  \
--request-timeout string     Request timeout (for example 30s)\n  \
--cache-dir string           Discovery cache directory\n  \
--warnings-as-errors         Treat API warnings as errors\n  \
-h, --help                   Help for kctl\n\n\
Examples:\n  \
kctl kustomize overlays/prod\n  \
kctl version --client\n  \
kctl --help\n\n\
Use \"kubectl <command> --help\" for more information about a given command.\n";

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Locale {
    En,
    De,
    Fr,
    It,
    Ja,
    Ko,
    PtBr,
    ZhCn,
    ZhTw,
}

static LOCALE: OnceLock<Locale> = OnceLock::new();

fn warm_locale() {
    let _ = current_locale();
}

fn current_locale() -> Locale {
    *LOCALE.get_or_init(detect_locale)
}

fn detect_locale() -> Locale {
    let non_empty = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    let Some(raw) = non_empty("LC_ALL")
        .or_else(|| non_empty("LC_MESSAGES"))
        .or_else(|| non_empty("LANG"))
    else {
        return Locale::En;
    };
    let Some(text) = raw.to_str() else {
        return Locale::En;
    };
    parse_locale(text)
}

fn parse_locale(raw: &str) -> Locale {
    let base = raw
        .split(['.', '@'])
        .next()
        .unwrap_or(raw)
        .replace('-', "_")
        .to_ascii_lowercase();
    if base.is_empty() || base == "c" || base == "posix" || base.starts_with("en") {
        return Locale::En;
    }
    if base.starts_with("de") {
        return Locale::De;
    }
    if base.starts_with("fr") {
        return Locale::Fr;
    }
    if base.starts_with("it") {
        return Locale::It;
    }
    if base.starts_with("ja") {
        return Locale::Ja;
    }
    if base.starts_with("ko") {
        return Locale::Ko;
    }
    if base.starts_with("pt") {
        return Locale::PtBr;
    }
    if base.starts_with("zh") {
        if base.contains("tw")
            || base.contains("hant")
            || base.contains("hk")
            || base.contains("mo")
        {
            return Locale::ZhTw;
        }
        return Locale::ZhCn;
    }
    Locale::En
}

fn config_description(locale: Locale) -> &'static str {
    match locale {
        Locale::En => "Modify kubeconfig files",
        Locale::De => "Verändere kubeconfig Dateien",
        Locale::Fr => "Modifier des fichiers kubeconfig",
        Locale::It => "Modifica i file kubeconfig",
        Locale::Ja => "kubeconfigを変更する",
        Locale::Ko => "kubeconfig 파일을 수정합니다",
        Locale::PtBr => "Edita o arquivo kubeconfig",
        Locale::ZhCn => "修改 kubeconfig 文件",
        Locale::ZhTw => "修改 kubeconfig 檔案",
    }
}

fn uncordon_description(locale: Locale) -> &'static str {
    match locale {
        Locale::En | Locale::Fr | Locale::Ko | Locale::ZhTw => "Mark node as schedulable.",
        Locale::De => "Markiere Knoten als schedulable.",
        Locale::It => "Contrassegna il nodo come programmabile.",
        Locale::Ja => "Nodeをスケジュール可能な状態としてマークする。",
        Locale::PtBr => "Remove a restrição de execução de workloads no node.",
        Locale::ZhCn => "标记节点为可调度。",
    }
}

/// Compact boxed error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct KctlError(Box<KctlErrorInner>);

#[derive(Debug)]
struct KctlErrorInner {
    exit_code: u8,
    silent: bool,
    detail: String,
}

const _: () = assert!(core::mem::size_of::<KctlError>() <= 24);

impl KctlError {
    /// Exit code to return to the OS shell.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.0.exit_code
    }

    /// Returns `true` when the error should be rendered as `error: ...` on stderr.
    #[must_use]
    pub fn should_report(&self) -> bool {
        !self.0.silent
    }
}

impl fmt::Display for KctlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.detail)
    }
}

impl std::error::Error for KctlError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(exit_code: u8, detail: impl Into<String>) -> KctlError {
    KctlError(Box::new(KctlErrorInner {
        exit_code,
        silent: false,
        detail: detail.into(),
    }))
}

#[cold]
#[inline(never)]
pub(crate) fn err_silent(exit_code: u8) -> KctlError {
    KctlError(Box::new(KctlErrorInner {
        exit_code,
        silent: true,
        detail: String::new(),
    }))
}

impl From<kctl_cmd_core::CmdError> for KctlError {
    fn from(error: kctl_cmd_core::CmdError) -> Self {
        let exit_code = error.exit_code();
        let rendered = error.to_string();
        let silent = rendered.is_empty() || error.kind() == CmdErrorKind::DiffFound;
        KctlError(Box::new(KctlErrorInner {
            exit_code,
            silent,
            detail: rendered,
        }))
    }
}

impl From<kctl_kustomize::KustomizeError> for KctlError {
    fn from(error: kctl_kustomize::KustomizeError) -> Self {
        err_cold(1, format!("kustomize build failed: {error}"))
    }
}

/// Reusable byte buffer that caps retained capacity at [`SCRATCH_MAX_RETAIN_BYTES`].
#[derive(Debug, Default)]
pub struct ScratchBuf(Vec<u8>);

const _: () = assert!(core::mem::size_of::<ScratchBuf>() <= 24);

impl ScratchBuf {
    /// Creates an empty scratch buffer without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Clears the buffer and drops oversized allocations above 64 KiB.
    pub fn reset(&mut self) {
        self.0.clear();
        if self.0.capacity() > SCRATCH_MAX_RETAIN_BYTES {
            self.0 = Vec::new();
        }
    }

    /// Mutable access to the underlying byte buffer.
    #[must_use]
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }

    /// Current buffered bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// Borrowed request for Cobra-compatible `__complete` / `__completeNoDesc`.
#[derive(Debug, Copy, Clone)]
pub struct CompleteRequest<'a> {
    /// Tokens following the completion marker (the final token is the word being completed).
    pub argv: &'a [&'a str],
    /// When `true`, omit tab-separated descriptions (`__completeNoDesc`).
    pub no_desc: bool,
}

/// Full parsed invocation produced by [`parser`] for stateful commands and plugin dispatch.
#[derive(Debug)]
pub struct Invocation(Box<parser::InvocationKind>);

impl Invocation {
    pub(crate) fn new(kind: parser::InvocationKind) -> Self {
        Self(Box::new(kind))
    }

    pub(crate) fn kind(&self) -> &parser::InvocationKind {
        &self.0
    }
}

/// Top-level statically dispatched command (zero `clap` eager tree init).
#[derive(Debug)]
pub enum Command<'a> {
    /// Print top-level usage text.
    Help,
    /// Print usage text for a built-in subcommand topic.
    HelpFor(&'static str),
    /// Print client version (`--client`).
    VersionClient,
    /// Build a Kustomize v5 target directory natively (`kctl kustomize [dir]`).
    Kustomize {
        /// Target kustomization directory (defaults to `.`).
        dir: &'a str,
        /// Path load restriction policy (`LoadRestrictionsRootOnly` default).
        load_restrictions: LoadRestrictions,
    },
    /// Emit Cobra-compatible `__complete` candidates without allocating.
    Complete(CompleteRequest<'a>),
    /// Emit a shell completion hook script.
    Completion {
        /// Target shell.
        shell: CompletionShell,
        /// Invoked binary name embedded into the generated script.
        bin: &'a str,
    },
    /// Full parsed invocation for stateful commands, plugin dispatch, or owned completions.
    Invoke(Invocation),
}

const _: () = assert!(core::mem::size_of::<Command<'_>>() <= 32);

impl PartialEq for Command<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Help, Self::Help) | (Self::VersionClient, Self::VersionClient) => true,
            (Self::HelpFor(left), Self::HelpFor(right)) => left == right,
            (
                Self::Kustomize {
                    dir: left_dir,
                    load_restrictions: left_restrictions,
                },
                Self::Kustomize {
                    dir: right_dir,
                    load_restrictions: right_restrictions,
                },
            ) => left_dir == right_dir && left_restrictions == right_restrictions,
            (
                Self::Completion {
                    shell: left_shell,
                    bin: left_bin,
                },
                Self::Completion {
                    shell: right_shell,
                    bin: right_bin,
                },
            ) => left_shell == right_shell && left_bin == right_bin,
            (Self::Complete(left), Self::Complete(right)) => {
                left.argv == right.argv && left.no_desc == right.no_desc
            }
            _ => false,
        }
    }
}

impl Eq for Command<'_> {}

/// Parses CLI arguments without heap allocation on the happy path.
///
/// # Errors
/// Returns a cold boxed [`KctlError`] on unsupported commands or flags.
pub fn parse_args<'a>(args: &'a [&'a str]) -> Result<Command<'a>, KctlError> {
    parse_args_with_bin("kctl", args)
}

/// Parses CLI arguments using the invoked binary name for generated completion scripts.
///
/// # Errors
/// Returns a cold boxed [`KctlError`] on unsupported commands or flags.
pub fn parse_args_with_bin<'a>(
    bin: &'a str,
    args: &'a [&'a str],
) -> Result<Command<'a>, KctlError> {
    warm_locale();
    let Some((&first, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    match first {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "__complete" => Ok(Command::Complete(CompleteRequest {
            argv: rest,
            no_desc: false,
        })),
        "__completeNoDesc" => Ok(Command::Complete(CompleteRequest {
            argv: rest,
            no_desc: true,
        })),
        "version" if is_fast_client_version(rest) => Ok(Command::VersionClient),
        "completion"
            if rest.len() == 1 && !rest.first().is_some_and(|shell| shell.starts_with('-')) =>
        {
            let Some(raw_shell) = rest.first().copied() else {
                return Ok(Command::Help);
            };
            let shell = CompletionShell::parse(raw_shell)?;
            Ok(Command::Completion { shell, bin })
        }
        "kustomize" if !parser::contains_global_flag(rest) => parse_kustomize_args(rest),
        _ => {
            if let Some(expanded) = kuberc::preprocess(args)? {
                let refs: Vec<&str> = expanded.args.iter().map(String::as_str).collect();
                return parser::parse_full_with_kuberc(
                    bin,
                    &refs,
                    expanded.credential_plugin_policy.as_deref(),
                    &expanded.credential_plugin_allowlist,
                );
            }
            if let Some(request) = parser::help_request(args) {
                return Ok(match request {
                    parser::HelpRequest::Root => Command::Help,
                    parser::HelpRequest::Topic(topic) => Command::HelpFor(topic),
                });
            }
            if !first.starts_with('-') && !parser::is_builtin_command(first) {
                if let Some((program, remaining)) = plugin::find_command(args) {
                    let owned_args: Vec<String> =
                        remaining.iter().map(|token| (*token).to_owned()).collect();
                    let kind = parser::InvocationKind::Plugin {
                        program,
                        args: owned_args,
                    };
                    return Ok(Command::Invoke(Invocation::new(kind)));
                }
            }
            parser::parse_full(bin, args)
        }
    }
}

fn is_fast_client_version(rest: &[&str]) -> bool {
    rest.len() == 1 && matches!(rest.first().copied(), Some("--client" | "--client=true"))
}

fn parse_kustomize_args<'a>(rest: &'a [&'a str]) -> Result<Command<'a>, KctlError> {
    let mut dir: Option<&'a str> = None;
    let mut load_restrictions = LoadRestrictions::RootOnly;
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::HelpFor("kustomize"));
        } else if let Some(val) = arg.strip_prefix("--load-restrictor=") {
            load_restrictions = parse_load_restrictor(val)?;
            idx += 1;
        } else if arg == "--load-restrictor" {
            let Some(&val) = rest.get(idx + 1) else {
                return Err(err_cold(2, "--load-restrictor requires a value"));
            };
            load_restrictions = parse_load_restrictor(val)?;
            idx += 2;
        } else if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `kustomize`")));
        } else if dir.is_none() {
            dir = Some(arg);
            idx += 1;
        } else {
            return Err(err_cold(
                2,
                format!("unexpected extra argument `{arg}` for `kustomize`"),
            ));
        }
    }
    Ok(Command::Kustomize {
        dir: dir.unwrap_or("."),
        load_restrictions,
    })
}

fn parse_load_restrictor(val: &str) -> Result<LoadRestrictions, KctlError> {
    match val {
        "LoadRestrictionsRootOnly" | "RootOnly" => Ok(LoadRestrictions::RootOnly),
        "LoadRestrictionsNone" | "None" => Ok(LoadRestrictions::None),
        other => Err(err_cold(
            2,
            format!(
                "invalid --load-restrictor `{other}` (expected LoadRestrictionsRootOnly or LoadRestrictionsNone)"
            ),
        )),
    }
}

/// Executes a parsed [`Command`] into the provided output stream, writing diagnostics to stderr.
///
/// # Errors
/// Returns a cold boxed [`KctlError`] if command execution or writing fails.
pub fn execute(cmd: Command<'_>, out: &mut impl Write) -> Result<(), KctlError> {
    let mut err = std::io::stderr().lock();
    execute_io(cmd, out, &mut err)
}

/// Executes a parsed [`Command`] with explicit output and error streams.
///
/// Networked commands lazily construct a single-threaded Tokio runtime; offline commands never
/// initialize a runtime.
///
/// # Errors
/// Returns a cold boxed [`KctlError`] if command execution or writing fails.
pub fn execute_io<W: Write, E: Write>(
    cmd: Command<'_>,
    out: &mut W,
    err: &mut E,
) -> Result<(), KctlError> {
    execute_io_inner(cmd, out, err, None)
}

/// Executes a parsed [`Command`] with an explicit invoked `kubectl` path for plugin `KUBECTL_PATH`.
///
/// # Errors
/// Returns a cold boxed [`KctlError`] if command execution or writing fails.
pub fn execute_io_with_kubectl_path<W: Write, E: Write>(
    cmd: Command<'_>,
    out: &mut W,
    err: &mut E,
    kubectl_path: &Path,
) -> Result<(), KctlError> {
    execute_io_inner(cmd, out, err, Some(kubectl_path))
}

fn execute_io_inner<W: Write, E: Write>(
    cmd: Command<'_>,
    out: &mut W,
    err: &mut E,
    kubectl_path: Option<&Path>,
) -> Result<(), KctlError> {
    match cmd {
        Command::Help => write_root_help(out, current_locale()),
        Command::HelpFor(topic) => write_topic_help(out, topic, current_locale()),
        Command::VersionClient => writeln!(
            out,
            "Client Version: v{CLIENT_VERSION}\nKustomize Version: v5.8.1"
        )
        .map_err(|e| err_cold(1, format!("write failed: {e}"))),
        Command::Kustomize {
            dir,
            load_restrictions,
        } => {
            let mut buf = kctl_dyndoc::ScratchBuf::new();
            let opts = BuildOptions {
                load_restrictions,
                ..BuildOptions::default()
            };
            build_yaml(Path::new(dir), opts, &mut buf)?;
            out.write_all(buf.as_slice())
                .map_err(|e| err_cold(1, format!("write failed: {e}")))
        }
        Command::Complete(request) => completion::run_complete(request, out, err),
        Command::Completion { shell, bin } => completion::write_script(shell, bin, out),
        Command::Invoke(invocation) => {
            dispatch::execute_invocation(invocation.kind(), out, err, kubectl_path)
        }
    }
}

fn write_root_help(out: &mut impl Write, locale: Locale) -> Result<(), KctlError> {
    write_static(out, HELP_HEAD)?;
    write_static(out, config_description(locale))?;
    write_static(out, HELP_TAIL)
}

fn write_topic_help(
    out: &mut impl Write,
    topic: &'static str,
    locale: Locale,
) -> Result<(), KctlError> {
    if topic == "get" {
        return write_static(out, HELP_GET);
    }
    write_static(out, "kubectl ")?;
    write_static(out, topic)?;
    write_static(out, "\n\nUsage:\n  kubectl ")?;
    write_static(out, topic)?;
    write_static(out, " [flags]\n\n")?;
    if topic == "uncordon" {
        write_static(out, uncordon_description(locale))?;
        write_static(out, "\n\n")?;
    }
    write_static(out, "Use \"kubectl ")?;
    write_static(out, topic)?;
    write_static(
        out,
        " <command> --help\" for more information about a given command.\n",
    )
}

fn write_static(out: &mut impl Write, text: &str) -> Result<(), KctlError> {
    out.write_all(text.as_bytes())
        .map_err(|e| err_cold(1, format!("write failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_help_version_and_kustomize_without_panic() {
        assert_eq!(parse_args(&[]).unwrap(), Command::Help);
        assert_eq!(parse_args(&["--help"]).unwrap(), Command::Help);
        assert_eq!(
            parse_args(&["version", "--client"]).unwrap(),
            Command::VersionClient
        );
        assert_eq!(
            parse_args(&["create", "cronjob", "--help"]).unwrap(),
            Command::HelpFor("create")
        );
        assert_eq!(
            parse_args(&["create", "secret", "--help"]).unwrap(),
            Command::HelpFor("create secret")
        );
        assert_eq!(parse_args(&["get", "-h"]).unwrap(), Command::HelpFor("get"));
        assert!(matches!(
            parse_args(&["get", "--", "--help"]).unwrap(),
            Command::Invoke(_)
        ));
        assert_eq!(
            parse_args(&["kustomize", "overlays/prod"]).unwrap(),
            Command::Kustomize {
                dir: "overlays/prod",
                load_restrictions: LoadRestrictions::RootOnly,
            }
        );
        assert_eq!(
            parse_args(&[
                "kustomize",
                "--load-restrictor=LoadRestrictionsNone",
                "overlays/prod"
            ])
            .unwrap(),
            Command::Kustomize {
                dir: "overlays/prod",
                load_restrictions: LoadRestrictions::None,
            }
        );
        assert_eq!(parse_args(&["bogus"]).unwrap_err().exit_code(), 1);
    }

    #[test]
    fn scratch_buf_shrinks_above_64kib() {
        let mut buf = ScratchBuf::new();
        buf.as_mut_vec().resize(SCRATCH_MAX_RETAIN_BYTES + 1, b'x');
        buf.reset();
        assert_eq!(buf.as_slice().len(), 0);
        assert_eq!(buf.as_mut_vec().capacity(), 0);
    }
    #[test]
    fn help_localizes_config_and_uncordon_descriptions() {
        assert_eq!(parse_locale("de_DE.UTF8"), Locale::De);
        assert_eq!(parse_locale("de_DE.UTF-8"), Locale::De);
        assert_eq!(parse_locale("fr_FR.UTF8"), Locale::Fr);
        assert_eq!(parse_locale("it_IT.UTF8"), Locale::It);
        assert_eq!(parse_locale("ja_JP.UTF8"), Locale::Ja);
        assert_eq!(parse_locale("ko_KR.UTF8"), Locale::Ko);
        assert_eq!(parse_locale("pt_BR.UTF8"), Locale::PtBr);
        assert_eq!(parse_locale("zh_CN.UTF8"), Locale::ZhCn);
        assert_eq!(parse_locale("zh_TW.UTF8"), Locale::ZhTw);
        assert_eq!(parse_locale("en_US.UTF8"), Locale::En);
        assert_eq!(parse_locale("C"), Locale::En);

        let mut root = Vec::new();
        write_root_help(&mut root, Locale::De).expect("root help");
        let root_text = String::from_utf8(root).expect("utf8 root");
        assert!(root_text.contains("Verändere kubeconfig Dateien"));
        assert!(root_text.contains(
            "Use \"kubectl <command> --help\" for more information about a given command."
        ));

        let mut uncordon = Vec::new();
        write_topic_help(&mut uncordon, "uncordon", Locale::De).expect("uncordon help");
        let uncordon_text = String::from_utf8(uncordon).expect("utf8 uncordon");
        assert!(uncordon_text.contains("Markiere Knoten als schedulable."));
        assert!(uncordon_text.contains(
            "Use \"kubectl uncordon <command> --help\" for more information about a given command."
        ));
    }
}
